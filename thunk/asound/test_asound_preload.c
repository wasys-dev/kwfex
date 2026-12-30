/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <alsa/asoundlib.h>
#include "kwfex_asound_preload.h"
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef ASOUND_TEST_WITH_TRANSPORT
extern uint32_t test_asound_transport_active_handles(void);
#endif

static void require(int ok, const char *message)
{
	if (!ok) {
		fprintf(stderr, "ASOUND_PRELOAD_FAIL %s\n", message);
		exit(1);
	}
}

static uint64_t now_ns(void)
{
	struct timespec ts;
	require(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock_gettime");
	return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static void write_expected(const char *path, const uint8_t *data, size_t bytes)
{
	FILE *file = fopen(path, "wb");
	require(file != NULL, "open expected PCM");
	require(fwrite(data, 1, bytes, file) == bytes, "write expected PCM");
	require(fclose(file) == 0, "close expected PCM");
}

static snd_pcm_sframes_t test_write(snd_pcm_t *handle, int write_noninterleaved,
	const uint8_t *pcm, const uint8_t *planar, unsigned sample_bytes,
	unsigned channels, unsigned total_frames, unsigned offset, unsigned frames)
{
	if (!write_noninterleaved) {
		return snd_pcm_writei(handle,
			pcm + (size_t)offset * channels * sample_bytes, frames);
	} else {
		void *planes[2];
		planes[0] = (void *)(planar + (size_t)offset * sample_bytes);
		planes[1] = (void *)(planar + (size_t)total_frames * sample_bytes +
		 (size_t)offset * sample_bytes);
		return snd_pcm_writen(handle, planes, frames);
	}
}

int main(int argc, char **argv)
{
	const char *mode;
	const char *format_name;
	const char *capture_path;
	const char *expected_path;
	snd_pcm_format_t format;
	unsigned period;
	unsigned total_frames;
	unsigned sample_bytes;
	const unsigned channels = 2;
	uint64_t total_bytes;
	uint8_t *pcm;
	uint8_t *planar = NULL;
	snd_pcm_t *handle = NULL;
	uint64_t started;
	uint64_t elapsed;
	unsigned offset = 0;
	unsigned underruns = 0;
	unsigned partials = 0;
	void *stats_symbol;
	void (*get_stats)(struct kwfex_asound_preload_stats_v1 *);
	struct kwfex_asound_preload_stats_v1 stats;
	int service;
	int write_noninterleaved;
	snd_pcm_access_t access;
	int rc;

	require(argc == 7, "usage: test mode format period total_frames capture expected");
	mode = argv[1];
	format_name = argv[2];
	period = (unsigned)strtoul(argv[3], NULL, 10);
	total_frames = (unsigned)strtoul(argv[4], NULL, 10);
	capture_path = argv[5];
	expected_path = (argc > 6) ? argv[6] : NULL;
	if (strcmp(format_name, "s16") == 0) {
		format = SND_PCM_FORMAT_S16_LE;
		sample_bytes = 2;
	} else if (strcmp(format_name, "float") == 0) {
		format = SND_PCM_FORMAT_FLOAT_LE;
		sample_bytes = 4;
	} else {
		require(0, "unknown format");
		return 1;
	}
	require(period >= 2 && total_frames >= period && period <= 8192,
		"period and total frame bounds");
	total_bytes = (uint64_t)total_frames * channels * sample_bytes;
	require(total_bytes <= 1024u * 1024u, "test buffer cap");
	pcm = (uint8_t *)malloc((size_t)total_bytes);
	require(pcm != NULL, "allocate PCM input");
	if (format == SND_PCM_FORMAT_S16_LE) {
		uint32_t i;
		for (i = 0; i < total_frames * channels; ++i) {
			int16_t sample = (int16_t)((i * 97u + 11u) & 0x7fffu);
			memcpy(pcm + (size_t)i * sizeof(sample), &sample, sizeof(sample));
		}
	} else {
		uint32_t i;
		for (i = 0; i < total_frames * channels; ++i) {
			float sample = (float)((int32_t)(i % 2000u) - 1000) / 1000.0f;
			memcpy(pcm + (size_t)i * sizeof(sample), &sample, sizeof(sample));
		}
	}
	write_expected(expected_path, pcm, (size_t)total_bytes);
	write_noninterleaved = strcmp(mode, "transport_writen") == 0;
	service = strcmp(mode, "transport") == 0 || write_noninterleaved;
	access = write_noninterleaved ? SND_PCM_ACCESS_RW_NONINTERLEAVED :
		SND_PCM_ACCESS_RW_INTERLEAVED;
	if (write_noninterleaved) {
		unsigned frame;
		unsigned channel;
		planar = (uint8_t *)malloc((size_t)total_bytes);
		require(planar != NULL, "allocate planar transport input");
		for (frame = 0; frame < total_frames; ++frame) {
			for (channel = 0; channel < channels; ++channel) {
				memcpy(planar + ((size_t)channel * total_frames + frame) * sample_bytes,
					pcm + ((size_t)frame * channels + channel) * sample_bytes,
					sample_bytes);
			}
		}
	}
	if (service)
		require(setenv("KWFEX_ASOUND_CAPTURE", capture_path, 1) == 0,
			"set test transport capture path");
	rc = snd_pcm_open(&handle, service ? "kwfex-test" : "c1_file",
		SND_PCM_STREAM_PLAYBACK, 0);
	require(rc == 0 && handle != NULL, "snd_pcm_open");
	rc = snd_pcm_set_params(handle, format, access,
		channels, 48000, 0, (period * 2000000u) / 48000u);
	require(rc == 0, "snd_pcm_set_params");
	rc = snd_pcm_prepare(handle);
	require(rc == 0, "snd_pcm_prepare");

	if (service) {
		struct pollfd pfd;
		unsigned short revents = 0;
		int poll_count = snd_pcm_poll_descriptors_count(handle);
		require(poll_count == 1, "service poll descriptor count");
		require(snd_pcm_poll_descriptors(handle, &pfd, 1) == 1,
			"service poll descriptor fill");
		require(poll(&pfd, 1, 1000) == 1, "service poll readiness");
		require(snd_pcm_poll_descriptors_revents(handle, &pfd, 1, &revents) == 0 &&
			(revents & POLLOUT) != 0, "service poll revents");
		require(snd_pcm_avail_update(handle) >= 0, "service avail_update");
	}

	started = now_ns();
	while (offset < total_frames) {
		unsigned count = total_frames - offset;
		if (count > period) count = period;
		if (!service) {
			snd_pcm_sframes_t written = test_write(handle, 0, pcm, NULL,
				sample_bytes, channels, total_frames, offset, count);
			require(written == (snd_pcm_sframes_t)count, "native writei exact frames");
			offset += count;
		} else {
			unsigned first = count / 2;
			snd_pcm_sframes_t written = test_write(handle, write_noninterleaved,
				pcm, planar, sample_bytes, channels, total_frames, offset, count);
			require(first != 0 && written == (snd_pcm_sframes_t)first,
				"transport partial write returns exact frames");
			++partials;
			written = test_write(handle, write_noninterleaved, pcm, planar,
				sample_bytes, channels, total_frames, offset + first, count - first);
			require(written == -EAGAIN, "transport nonblocking EAGAIN");
			written = test_write(handle, write_noninterleaved, pcm, planar,
				sample_bytes, channels, total_frames, offset + first, count - first);
			require(written == -EPIPE && snd_pcm_state(handle) == SND_PCM_STATE_XRUN,
				"transport EPIPE enters XRUN");
			++underruns;
			require(snd_pcm_recover(handle, -EPIPE, 1) == 0,
				"transport same-handle EPIPE recover");
			require(snd_pcm_state(handle) == SND_PCM_STATE_PREPARED,
				"recover returns same handle to PREPARED");
			written = test_write(handle, write_noninterleaved, pcm, planar,
				sample_bytes, channels, total_frames, offset + first, count - first);
			require(written == (snd_pcm_sframes_t)(count - first),
				"transport resumed write exact frames");
			offset += count;
		}
	}
	if (service) {
		snd_pcm_sframes_t delay = -1;
		require(snd_pcm_delay(handle, &delay) == 0 && delay == 0,
			"service delay result");
	}
	require(snd_pcm_drain(handle) == 0, "snd_pcm_drain");
	elapsed = now_ns() - started;
	require(snd_pcm_close(handle) == 0, "snd_pcm_close");
	stats_symbol = dlsym(RTLD_DEFAULT, "kwfex_asound_thunk_get_stats_v1");
	if (strcmp(mode, "disabled") == 0 ||
		strcmp(mode, "enabled_unavailable") == 0 ||
		strcmp(mode, "unsupported_hint") == 0 ||
		strcmp(mode, "unsupported_access_hint") == 0 || service)
		require(stats_symbol != NULL, "measurement DSO exports stats query");
	if (stats_symbol != NULL) {
		memset(&stats, 0, sizeof(stats));
		memcpy(&get_stats, &stats_symbol, sizeof(get_stats));
		get_stats(&stats);
		require(stats.version == 1 && stats.struct_bytes == sizeof(stats),
			"preload measurement stats ABI");
		if (strcmp(mode, "disabled") == 0)
			require(stats.calls_total > 0 && stats.thunk_ok == 0 &&
				stats.fallback_disabled == stats.calls_total && stats.unavailable == 0 &&
				stats.native_fallback == stats.calls_total,
				"disabled mode has no service hits or unavailable count");
		else if (strcmp(mode, "enabled_unavailable") == 0)
			require(stats.calls_total > 0 && stats.thunk_ok == 0 &&
				stats.fallback_disabled == 0 && stats.unavailable == stats.calls_total &&
				stats.native_fallback == stats.calls_total,
				"enabled unavailable mode pins all handles native");
		else if (strcmp(mode, "unsupported_hint") == 0 ||
			strcmp(mode, "unsupported_access_hint") == 0) {
			require(stats.calls_total > 0 && stats.thunk_ok == 0 &&
				stats.fallback_disabled == 0 && stats.unavailable == 0 &&
				stats.unsupported == stats.calls_total &&
				stats.native_fallback == stats.calls_total,
				"unsupported format hint selects native at open");
		printf("ASOUND_UNSUPPORTED_HINT_NATIVE_FALLBACK=PASS kind=%s\n",
			strcmp(mode, "unsupported_hint") == 0 ? "format" : "access");
		}
		else if (service)
			require(stats.calls_total == 1 && stats.thunk_ok == 1 &&
				stats.native_fallback == 0, "service transport selected exactly once");
		printf("ASOUND_THUNK_STATS calls_total=%llu thunk_ok=%llu disabled=%llu unavailable=%llu unsupported=%llu native_fallback=%llu\n",
			(unsigned long long)stats.calls_total, (unsigned long long)stats.thunk_ok,
			(unsigned long long)stats.fallback_disabled,
			(unsigned long long)stats.unavailable, (unsigned long long)stats.unsupported,
			(unsigned long long)stats.native_fallback);
	}
	if (service) {
#ifdef ASOUND_TEST_WITH_TRANSPORT
		require(test_asound_transport_active_handles() == 0, "transport handle cleanup");
		require(snd_pcm_close(handle) == -EBADF, "closed transport handle is rejected");
		printf("ASOUND_TRANSPORT_XRUN_POLL=PASS api=%s partials=%u eagain=%u epipe=%u active_handles=0\n",
			write_noninterleaved ? "writen" : "writei", partials, partials, underruns);
#else
		require(0, "transport hook not linked");
#endif
	}
	free(planar);
	printf("ASOUND_HOST_CASE mode=%s format=%s period=%u frames=%u elapsed_ms=%.3f frames_per_sec=%.3f underruns=%u\n",
		mode, format_name, period, total_frames, (double)elapsed / 1000000.0,
		elapsed == 0 ? 0.0 : (double)total_frames * 1000000000.0 / (double)elapsed,
		underruns);
	free(pcm);
	return 0;
}
