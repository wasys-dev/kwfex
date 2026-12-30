/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <alsa/asoundlib.h>
#include "kwfex_asound_preload.h"
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int parse_u32(const char *s, uint32_t *out)
{
	char *end = NULL;
	unsigned long value;
	errno = 0;
	value = strtoul(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0' || value > UINT32_MAX) return -1;
	*out = (uint32_t)value;
	return 0;
}

static int write_exact(const char *path, const uint8_t *data, size_t bytes)
{
	FILE *file = fopen(path, "wb");
	int rc;
	if (file == NULL) return -1;
	rc = fwrite(data, 1, bytes, file) == bytes ? 0 : -1;
	if (fclose(file) != 0) rc = -1;
	return rc;
}

static int count_file(const char *path, const uint8_t *expected, size_t expected_bytes,
	uint64_t *emitted_frames, uint64_t *silent_frames, int *matches)
{
	FILE *file = fopen(path, "rb");
	uint8_t *data;
	size_t bytes;
	size_t i;
	if (file == NULL) return -1;
	if (fseek(file, 0, SEEK_END) != 0) { (void)fclose(file); return -1; }
	long end = ftell(file);
	if (end < 0 || fseek(file, 0, SEEK_SET) != 0) { (void)fclose(file); return -1; }
	bytes = (size_t)end;
	data = (uint8_t *)malloc(bytes == 0 ? 1u : bytes);
	if (data == NULL) { (void)fclose(file); return -1; }
	if (fread(data, 1, bytes, file) != bytes) {
		free(data);
		(void)fclose(file);
		return -1;
	}
	(void)fclose(file);
	*emitted_frames = (uint64_t)(bytes / 4u);
	*silent_frames = 0;
	for (i = 0; i + 3u < bytes; i += 4u) {
		if (data[i] == 0 && data[i + 1u] == 0 && data[i + 2u] == 0 && data[i + 3u] == 0)
			++*silent_frames;
	}
	*matches = bytes == expected_bytes && memcmp(data, expected, bytes) == 0;
	free(data);
	return bytes % 4u == 0 ? 0 : -1;
}

static int verify_route_stats(const char *route)
{
	void *symbol;
	void (*get_stats)(struct kwfex_asound_preload_stats_v1 *);
	struct kwfex_asound_preload_stats_v1 stats;
	if (strcmp(route, "stock") == 0) return 0;
	symbol = dlsym(RTLD_DEFAULT, "kwfex_asound_thunk_get_stats_v1");
	if (symbol == NULL) return -1;
	memcpy(&get_stats, &symbol, sizeof(get_stats));
	memset(&stats, 0, sizeof(stats));
	get_stats(&stats);
	if (stats.version != 1 || stats.struct_bytes != sizeof(stats) || stats.calls_total == 0 ||
		stats.thunk_ok != 0 || stats.native_fallback != stats.calls_total) return -1;
	if (strcmp(route, "disabled") == 0)
		return stats.fallback_disabled == stats.calls_total && stats.unavailable == 0 ? 0 : -1;
	if (strcmp(route, "enabled_unavailable") == 0)
		return stats.fallback_disabled == 0 && stats.unavailable == stats.calls_total ? 0 : -1;
	return -1;
}

static int configure_pcm(snd_pcm_t *pcm, uint32_t requested_period,
	uint32_t requested_frames, snd_pcm_uframes_t *actual_period,
	snd_pcm_uframes_t *actual_buffer)
{
	snd_pcm_hw_params_t *hw;
	snd_pcm_sw_params_t *sw;
	snd_pcm_uframes_t period = requested_period;
	snd_pcm_uframes_t buffer;
	snd_pcm_uframes_t periods;
	snd_pcm_uframes_t start_threshold;
	unsigned rate = 48000;
	int direction = 0;
	int rc;

	snd_pcm_hw_params_alloca(&hw);
	if ((rc = snd_pcm_hw_params_any(pcm, hw)) < 0) return rc;
	if ((rc = snd_pcm_hw_params_set_access(pcm, hw, SND_PCM_ACCESS_RW_INTERLEAVED)) < 0) return rc;
	if ((rc = snd_pcm_hw_params_set_format(pcm, hw, SND_PCM_FORMAT_S16_LE)) < 0) return rc;
	if ((rc = snd_pcm_hw_params_set_channels(pcm, hw, 2)) < 0) return rc;
	if ((rc = snd_pcm_hw_params_set_rate_near(pcm, hw, &rate, &direction)) < 0) return rc;
	if (rate != 48000u) return -EINVAL;
	direction = 0;
	if ((rc = snd_pcm_hw_params_set_period_size_near(pcm, hw, &period, &direction)) < 0) return rc;
	if (period == 0) return -EINVAL;
	periods = ((snd_pcm_uframes_t)requested_frames + period - 1u) / period + 1u;
	if (periods > (snd_pcm_uframes_t)-1 / period) return -EOVERFLOW;
	buffer = periods * period;
	if ((rc = snd_pcm_hw_params_set_buffer_size_near(pcm, hw, &buffer)) < 0) return rc;
	if ((rc = snd_pcm_hw_params(pcm, hw)) < 0) return rc;
	if ((rc = snd_pcm_hw_params_get_period_size(hw, actual_period, &direction)) < 0) return rc;
	if ((rc = snd_pcm_hw_params_get_buffer_size(hw, actual_buffer)) < 0) return rc;
	if (*actual_buffer <= requested_frames || *actual_period == 0) return -EINVAL;

	snd_pcm_sw_params_alloca(&sw);
	if ((rc = snd_pcm_sw_params_current(pcm, sw)) < 0) return rc;
	start_threshold = *actual_buffer;
	if ((rc = snd_pcm_sw_params_set_start_threshold(pcm, sw, start_threshold)) < 0) return rc;
	if ((rc = snd_pcm_sw_params_set_avail_min(pcm, sw, *actual_period)) < 0) return rc;
	return snd_pcm_sw_params(pcm, sw);
}

int main(int argc, char **argv)
{
	const char *device;
	const char *route;
	const char *terminal;
	const char *capture_path;
	const char *expected_path;
	uint32_t period_requested;
	uint32_t frames_requested;
	uint32_t case_id;
	uint8_t *pcm_bytes;
	int16_t *samples;
	size_t byte_count;
	uint32_t accepted = 0;
	uint32_t underruns = 0;
	snd_pcm_uframes_t period_actual = 0;
	snd_pcm_uframes_t buffer_actual = 0;
	snd_pcm_sframes_t delay_before = -1;
	snd_pcm_sframes_t delay_after = -1;
	snd_pcm_state_t state_after = SND_PCM_STATE_OPEN;
	snd_pcm_t *pcm = NULL;
	uint64_t emitted_frames = 0;
	uint64_t silent_frames = 0;
	int matches = 0;
	int rc;

	if (argc != 9 || parse_u32(argv[3], &period_requested) != 0 ||
		parse_u32(argv[4], &frames_requested) != 0 || parse_u32(argv[6], &case_id) != 0 ||
		frames_requested == 0 || frames_requested > 9600u ||
		(period_requested != 256u && period_requested != 480u && period_requested != 512u) ||
		(strcmp(argv[5], "drop") != 0 && strcmp(argv[5], "drain") != 0)) {
		fprintf(stderr, "usage: test_asound_tail_drain device route period frames drop|drain id capture expected\n");
		return 2;
	}
	device = argv[1];
	route = argv[2];
	terminal = argv[5];
	capture_path = argv[7];
	expected_path = argv[8];
	byte_count = (size_t)frames_requested * 4u;
	pcm_bytes = (uint8_t *)malloc(byte_count);
	samples = (int16_t *)pcm_bytes;
	if (pcm_bytes == NULL) return 3;
	int16_t tag = (int16_t)(0x2101u + case_id * 17u);
	for (uint32_t i = 0; i < frames_requested * 2u; ++i) samples[i] = tag;
	if (strcmp(capture_path, "-") != 0) {
		(void)unlink(capture_path);
		if (write_exact(expected_path, pcm_bytes, byte_count) != 0) { free(pcm_bytes); return 4; }
	}

	rc = snd_pcm_open(&pcm, device, SND_PCM_STREAM_PLAYBACK, 0);
	if (rc < 0) {
		printf("ASOUND_TAIL_CASE id=%u route=%s operation=%s available=0 open_rc=%d\n",
			case_id, route, terminal, rc);
		free(pcm_bytes);
		return 77;
	}
	rc = configure_pcm(pcm, period_requested, frames_requested, &period_actual, &buffer_actual);
	if (rc < 0) goto fail;
	if ((rc = snd_pcm_prepare(pcm)) < 0) goto fail;
	while (accepted < frames_requested) {
		snd_pcm_uframes_t count = frames_requested - accepted;
		snd_pcm_sframes_t wrote;
		if (count > period_actual) count = period_actual;
		wrote = snd_pcm_writei(pcm, samples + (size_t)accepted * 2u, count);
		if (wrote == -EINTR) continue;
		if (wrote == -EAGAIN) continue;
		if (wrote == -EPIPE) {
			++underruns;
			if (snd_pcm_recover(pcm, -EPIPE, 1) < 0) { rc = -EPIPE; goto fail; }
			continue;
		}
		if (wrote <= 0 || wrote > (snd_pcm_sframes_t)count) { rc = wrote < 0 ? (int)wrote : -EIO; goto fail; }
		accepted += (uint32_t)wrote;
	}
	if (snd_pcm_state(pcm) != SND_PCM_STATE_PREPARED) { rc = -EIO; goto fail; }
	if ((rc = snd_pcm_start(pcm)) < 0) goto fail;
	if (snd_pcm_delay(pcm, &delay_before) < 0) delay_before = -1;
	if (strcmp(terminal, "drop") == 0) rc = snd_pcm_drop(pcm);
	else rc = snd_pcm_drain(pcm);
	if (rc < 0) goto fail;
	if (snd_pcm_delay(pcm, &delay_after) < 0) delay_after = -1;
	state_after = snd_pcm_state(pcm);
	if (verify_route_stats(route) != 0) { rc = -EPROTO; goto fail; }
	(void)snd_pcm_close(pcm);
	pcm = NULL;
	if (strcmp(capture_path, "-") != 0) {
		if (count_file(capture_path, pcm_bytes, byte_count,
			&emitted_frames, &silent_frames, &matches) != 0) { rc = -EIO; goto fail; }
	}
	printf("ASOUND_TAIL_CASE id=%u route=%s operation=%s available=1 tag=%d period_req=%u period_actual=%lu buffer=%lu requested=%u accepted=%u underruns=%u delay_before=%ld completed_estimate=%lld delay_after=%ld state_after=%u captured_frames=",
		case_id, route, terminal, (int)tag, period_requested,
		(unsigned long)period_actual, (unsigned long)buffer_actual, frames_requested,
		accepted, underruns, (long)delay_before,
		(long long)(delay_before < 0 ? -1 : (snd_pcm_sframes_t)accepted - delay_before),
		(long)delay_after, (unsigned)state_after);
	if (strcmp(capture_path, "-") == 0) printf("sound_sink\n");
	else printf("%llu silent_frames=%llu pcm_match=%u\n",
		(unsigned long long)emitted_frames, (unsigned long long)silent_frames,
		(unsigned)matches);
	free(pcm_bytes);
	return accepted == frames_requested && underruns == 0 ? 0 : 9;

fail:
	fprintf(stderr, "ASOUND_TAIL_FAIL id=%u route=%s op=%s rc=%d accepted=%u/%u\n",
		case_id, route, terminal, rc, accepted, frames_requested);
	if (pcm != NULL) (void)snd_pcm_close(pcm);
	free(pcm_bytes);
	return 10;
}
