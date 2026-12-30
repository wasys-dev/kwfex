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
#include <sys/reboot.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void)
{
	struct timespec ts;
	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int make_pcm(snd_pcm_format_t format, uint32_t frames, uint8_t **out, size_t *out_bytes)
{
	uint32_t sample_bytes = format == SND_PCM_FORMAT_S16_LE ? 2u : 4u;
	uint64_t bytes = (uint64_t)frames * 2u * sample_bytes;
	uint32_t i;
	uint8_t *pcm;
	if (bytes > 1024u * 1024u) return -1;
	pcm = (uint8_t *)malloc((size_t)bytes);
	if (pcm == NULL) return -1;
	if (format == SND_PCM_FORMAT_S16_LE) {
		for (i = 0; i < frames * 2u; ++i) {
			int16_t sample = (int16_t)((i * 97u + 11u) & 0x7fffu);
			memcpy(pcm + (size_t)i * 2u, &sample, 2u);
		}
	} else {
		for (i = 0; i < frames * 2u; ++i) {
			float sample = (float)((int32_t)(i % 2000u) - 1000) / 1000.0f;
			memcpy(pcm + (size_t)i * 4u, &sample, 4u);
		}
	}
	*out = pcm;
	*out_bytes = (size_t)bytes;
	return 0;
}

static int write_bytes(const char *path, const uint8_t *data, size_t bytes)
{
	FILE *file = fopen(path, "wb");
	if (file == NULL) return -1;
	if (fwrite(data, 1, bytes, file) != bytes) { (void)fclose(file); return -1; }
	return fclose(file);
}

static int file_equal(const char *path, const uint8_t *expected, size_t bytes)
{
	FILE *file = fopen(path, "rb");
	uint8_t *actual;
	size_t n;
	int tail;
	if (file == NULL) return 0;
	actual = (uint8_t *)malloc(bytes == 0 ? 1 : bytes);
	if (actual == NULL) { (void)fclose(file); return 0; }
	n = fread(actual, 1, bytes, file);
	tail = fgetc(file);
	(void)fclose(file);
	if (n != bytes || tail != EOF || memcmp(actual, expected, bytes) != 0) {
		free(actual);
		return 0;
	}
	free(actual);
	return 1;
}

static int report_fallback_stats(const char *mode)
{
	void *symbol = dlsym(RTLD_DEFAULT, "kwfex_asound_thunk_get_stats_v1");
	void (*get_stats)(struct kwfex_asound_preload_stats_v1 *);
	struct kwfex_asound_preload_stats_v1 stats;
	if (symbol == NULL)
		return 0;
	memcpy(&get_stats, &symbol, sizeof(get_stats));
	memset(&stats, 0, sizeof(stats));
	get_stats(&stats);
	if (stats.version != 1 || stats.struct_bytes != sizeof(stats) || stats.calls_total == 0)
		return -1;
	if (strcmp(mode, "disabled") == 0) {
		if (stats.thunk_ok != 0 || stats.fallback_disabled != stats.calls_total ||
			stats.unavailable != 0 || stats.native_fallback != stats.calls_total)
			return -1;
	} else if (strcmp(mode, "enabled_unavailable") == 0) {
		if (stats.thunk_ok != 0 || stats.fallback_disabled != 0 ||
			stats.unavailable != stats.calls_total || stats.native_fallback != stats.calls_total)
			return -1;
	}
	printf("ASOUND_GUEST_FALLBACK mode=%s calls_total=%llu thunk_ok=%llu disabled=%llu unavailable=%llu native_fallback=%llu\n",
		mode, (unsigned long long)stats.calls_total, (unsigned long long)stats.thunk_ok,
		(unsigned long long)stats.fallback_disabled, (unsigned long long)stats.unavailable,
		(unsigned long long)stats.native_fallback);
	return 1;
}

static int bench_file(const char *mode, const char *format_name,
	unsigned period, unsigned total_frames)
{
	snd_pcm_format_t format;
	unsigned sample_bytes;
	uint8_t *pcm = NULL;
	size_t bytes = 0;
	snd_pcm_t *pcm_handle = NULL;
	unsigned offset = 0;
	unsigned underruns = 0;
	uint64_t start, elapsed;
	int rc;
	if (strcmp(format_name, "s16") == 0) {
		format = SND_PCM_FORMAT_S16_LE;
		sample_bytes = 2;
	} else if (strcmp(format_name, "float") == 0) {
		format = SND_PCM_FORMAT_FLOAT_LE;
		sample_bytes = 4;
	} else return 2;
	if (make_pcm(format, total_frames, &pcm, &bytes) != 0) return 3;
	(void)unlink("/tmp/asound.capture");
	if (write_bytes("/tmp/asound.expected", pcm, bytes) != 0) { free(pcm); return 4; }
	rc = snd_pcm_open(&pcm_handle, "c1_file", SND_PCM_STREAM_PLAYBACK, 0);
	if (rc != 0) { free(pcm); return 5; }
	rc = snd_pcm_set_params(pcm_handle, format, SND_PCM_ACCESS_RW_INTERLEAVED,
		2, 48000, 0, (period * 2000000u) / 48000u);
	if (rc != 0) { (void)snd_pcm_close(pcm_handle); free(pcm); return 6; }
	rc = snd_pcm_prepare(pcm_handle);
	if (rc != 0) { (void)snd_pcm_close(pcm_handle); free(pcm); return 7; }
	start = now_ns();
	while (offset < total_frames) {
		unsigned count = total_frames - offset;
		snd_pcm_sframes_t written;
		if (count > period) count = period;
		written = snd_pcm_writei(pcm_handle,
			pcm + (size_t)offset * 2u * sample_bytes, count);
		if (written == -EPIPE) {
			++underruns;
			if (snd_pcm_recover(pcm_handle, -EPIPE, 1) < 0) break;
			continue;
		}
		if (written == -EAGAIN) continue;
		if (written <= 0 || written > (snd_pcm_sframes_t)count) break;
		offset += (unsigned)written;
	}
	if (offset != total_frames) rc = -EIO;
	else rc = snd_pcm_drain(pcm_handle);
	(void)snd_pcm_close(pcm_handle);
	elapsed = now_ns() - start;
	if (rc == 0 && !file_equal("/tmp/asound.capture", pcm, bytes)) rc = -EBADMSG;
	if (rc == 0 && report_fallback_stats(mode) < 0) rc = -EPROTO;
	printf("ASOUND_GUEST_CASE mode=%s format=%s period=%u frames=%u elapsed_ms=%.3f frames_per_sec=%.3f underruns=%u bytes=%zu byte_match=%u\n",
		mode, format_name, period, total_frames, (double)elapsed / 1000000.0,
		elapsed == 0 ? 0.0 : (double)total_frames * 1000000000.0 / (double)elapsed,
		underruns, bytes, rc == 0 ? 1u : 0u);
	free(pcm);
	return rc == 0 ? 0 : 8;
}

static int probe_kwsnd(const char *mode)
{
	snd_pcm_t *pcm = NULL;
	uint8_t data[9600u * 2u * 2u] = {0};
	uint64_t start, elapsed;
	unsigned underruns = 0;
	unsigned offset = 0;
	unsigned attempt = 0;
	int rc = snd_pcm_open(&pcm, "hw:0,0", SND_PCM_STREAM_PLAYBACK, 0);
	if (rc != 0) {
		printf("KWSND_GUEST_PROBE mode=%s available=0 open_rc=%d\n", mode, rc);
		return report_fallback_stats(mode) < 0 ? 1 : 0;
	}
	rc = snd_pcm_set_params(pcm, SND_PCM_FORMAT_S16_LE,
		SND_PCM_ACCESS_RW_INTERLEAVED, 2, 48000, 0, 200000);
	if (rc != 0) {
		printf("KWSND_GUEST_PROBE mode=%s available=1 configured=0 rc=%d\n", mode, rc);
		(void)snd_pcm_close(pcm);
		return report_fallback_stats(mode) < 0 ? 1 : 0;
	}
	(void)snd_pcm_prepare(pcm);
	start = now_ns();
	while (offset < 9600u && attempt++ < 10000u) {
		unsigned count = 9600u - offset;
		snd_pcm_sframes_t written;
		if (count > 256u) count = 256u;
		written = snd_pcm_writei(pcm, data + (size_t)offset * 4u, count);
		if (written == -EPIPE) {
			++underruns;
			if (snd_pcm_recover(pcm, -EPIPE, 1) != 0) break;
			continue;
		}
		if (written == -EAGAIN) {
			struct timespec pause = {0, 1000000};
			(void)nanosleep(&pause, NULL);
			continue;
		}
		if (written <= 0 || written > (snd_pcm_sframes_t)count) break;
		offset += (unsigned)written;
	}
	if (offset == 9600u) (void)snd_pcm_drain(pcm);
	(void)snd_pcm_close(pcm);
	elapsed = now_ns() - start;
	printf("KWSND_GUEST_PROBE mode=%s available=1 configured=1 write_frames=%u underruns=%u elapsed_ms=%.3f frames_per_sec=%.3f\n",
		mode, offset, underruns, (double)elapsed / 1000000.0,
		elapsed == 0 ? 0.0 : (double)offset * 1000000000.0 / (double)elapsed);
	return report_fallback_stats(mode) < 0 ? 1 : 0;
}

int main(int argc, char **argv)
{
	if (argc == 2 && strcmp(argv[1], "--poweroff") == 0) {
		puts("ASOUND_GUEST_POWERDOWN=1");
		fflush(stdout);
		sync();
		(void)reboot(RB_POWER_OFF);
		return 0;
	}
	if (argc == 3 && strcmp(argv[1], "--probe-kwsnd") == 0)
		return probe_kwsnd(argv[2]);
	if (argc != 5) return 2;
	return bench_file(argv[1], argv[2], (unsigned)strtoul(argv[3], NULL, 10),
		(unsigned)strtoul(argv[4], NULL, 10));
}
