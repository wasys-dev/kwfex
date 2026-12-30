/* SPDX-License-Identifier: MIT */
#define _POSIX_C_SOURCE 200809L
#include <alsa/asoundlib.h>

#include <alloca.h>
#include <errno.h>
#include <inttypes.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { RATE = 48000, CHANNELS = 2, ITERATIONS = 512 };

static uint64_t now_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int compare_u64(const void *left, const void *right)
{
	uint64_t a = *(const uint64_t *)left;
	uint64_t b = *(const uint64_t *)right;
	return (a > b) - (a < b);
}

static uint64_t percentile(const uint64_t *values, size_t count, unsigned percent)
{
	size_t index = ((count - 1u) * percent + 99u) / 100u;
	if (index >= count)
		index = count - 1u;
	return values[index];
}

static int run_case(snd_pcm_format_t format, const char *format_name, snd_pcm_uframes_t wanted_period)
{
	snd_pcm_t *pcm = NULL;
	snd_pcm_hw_params_t *params = NULL;
	snd_pcm_uframes_t period = wanted_period;
	snd_pcm_uframes_t buffer_frames = wanted_period * 4u;
	snd_pcm_uframes_t actual_buffer = 0;
	unsigned int rate = RATE;
	int direction = 0;
	int result;
	size_t bytes_per_sample = format == SND_PCM_FORMAT_S16_LE ? 2u : 4u;
	size_t buffer_bytes;
	uint8_t *samples;
	uint64_t call_times[ITERATIONS];
	uint64_t delay_times[ITERATIONS];
	uint64_t started;
	uint64_t finished;
	uint64_t total_frames = 0;
	uint64_t underruns = 0;
	uint64_t bytes_submitted = 0;
	int poll_count;
	int poll_ready;
	unsigned short poll_revents = 0;
	struct pollfd *poll_fds;
	unsigned int i;

	result = snd_pcm_open(&pcm, "null", SND_PCM_STREAM_PLAYBACK, 0);
	if (result < 0) {
		fprintf(stderr, "ALSA_NULL_OPEN_FAILED format=%s error=%d\n", format_name, result);
		return 1;
	}
	snd_pcm_hw_params_alloca(&params);
	if ((result = snd_pcm_hw_params_any(pcm, params)) < 0 ||
		(result = snd_pcm_hw_params_set_access(pcm, params, SND_PCM_ACCESS_RW_INTERLEAVED)) < 0 ||
		(result = snd_pcm_hw_params_set_format(pcm, params, format)) < 0 ||
		(result = snd_pcm_hw_params_set_channels(pcm, params, CHANNELS)) < 0 ||
		(result = snd_pcm_hw_params_set_rate_near(pcm, params, &rate, &direction)) < 0 ||
		(result = snd_pcm_hw_params_set_period_size_near(pcm, params, &period, &direction)) < 0) {
		fprintf(stderr, "ALSA_NULL_CONFIG_FAILED format=%s error=%d\n", format_name, result);
		snd_pcm_close(pcm);
		return 1;
	}
	if (period > (snd_pcm_uframes_t)-1 / 4u) {
		snd_pcm_close(pcm);
		return 1;
	}
	buffer_frames = period * 4u;
	if ((result = snd_pcm_hw_params_set_buffer_size_near(pcm, params, &buffer_frames)) < 0 ||
		(result = snd_pcm_hw_params(pcm, params)) < 0 ||
		(result = snd_pcm_hw_params_get_buffer_size(params, &actual_buffer)) < 0 ||
		(result = snd_pcm_prepare(pcm)) < 0) {
		fprintf(stderr, "ALSA_NULL_APPLY_FAILED format=%s error=%d\n", format_name, result);
		snd_pcm_close(pcm);
		return 1;
	}
	poll_count = snd_pcm_poll_descriptors_count(pcm);
	if (poll_count <= 0 || poll_count > 64) {
		fprintf(stderr, "ALSA_NULL_POLL_COUNT_FAILED format=%s count=%d\n", format_name, poll_count);
		snd_pcm_close(pcm);
		return 1;
	}
	poll_fds = (struct pollfd *)calloc((size_t)poll_count, sizeof(*poll_fds));
	if (poll_fds == NULL || snd_pcm_poll_descriptors(pcm, poll_fds, (unsigned int)poll_count) < 0) {
		free(poll_fds);
		snd_pcm_close(pcm);
		return 1;
	}
	poll_ready = poll(poll_fds, (nfds_t)poll_count, 0);
	if (poll_ready < 0 || snd_pcm_poll_descriptors_revents(pcm, poll_fds,
		(unsigned int)poll_count, &poll_revents) < 0) {
		free(poll_fds);
		snd_pcm_close(pcm);
		return 1;
	}
	free(poll_fds);
	buffer_bytes = (size_t)period * CHANNELS * bytes_per_sample;
	samples = (uint8_t *)malloc(buffer_bytes);
	if (samples == NULL) {
		snd_pcm_close(pcm);
		return 1;
	}
	for (size_t j = 0; j < buffer_bytes; ++j)
		samples[j] = (uint8_t)(j * 13u + wanted_period);

	started = now_ns();
	for (i = 0; i < ITERATIONS; ++i) {
		snd_pcm_sframes_t written;
		snd_pcm_sframes_t delay = 0;
		uint64_t before = now_ns();
		written = snd_pcm_writei(pcm, samples, period);
		call_times[i] = now_ns() - before;
		if (written == -EPIPE) {
			++underruns;
			if (snd_pcm_prepare(pcm) < 0) {
				free(samples);
				snd_pcm_close(pcm);
				return 1;
			}
			written = snd_pcm_writei(pcm, samples, period);
		}
		if (written < 0) {
			fprintf(stderr, "ALSA_NULL_WRITE_FAILED format=%s error=%ld\n", format_name,
				(long)written);
			free(samples);
			snd_pcm_close(pcm);
			return 1;
		}
		total_frames += (uint64_t)written;
		bytes_submitted += (uint64_t)written * CHANNELS * bytes_per_sample;
		if (snd_pcm_delay(pcm, &delay) < 0 || delay < 0)
			delay = 0;
		delay_times[i] = ((uint64_t)delay * UINT64_C(1000000)) / RATE;
	}
	finished = now_ns();
	free(samples);
	if (snd_pcm_drain(pcm) < 0 || snd_pcm_close(pcm) < 0)
		return 1;
	qsort(call_times, ITERATIONS, sizeof(call_times[0]), compare_u64);
	qsort(delay_times, ITERATIONS, sizeof(delay_times[0]), compare_u64);
	printf("{\"scope\":\"host_control_only\",\"device\":\"alsa-null\",\"format\":\"%s\","
		"\"rate_hz\":%u,\"channels\":%u,\"period_frames\":%" PRIu64 ","
		"\"buffer_frames\":%" PRIu64 ",\"frames_per_second\":%.3f,"
		"\"write_call_us_p50\":%.3f,\"write_call_us_p95\":%.3f,"
		"\"alsa_delay_us_p50\":%" PRIu64 ",\"alsa_delay_us_p95\":%" PRIu64 ","
		"\"underruns\":%" PRIu64 ",\"bytes_submitted\":%" PRIu64 ","
		"\"poll_descriptor_count\":%d,\"poll_ready\":%d,\"poll_revents\":%u,"
		"\"iterations\":%u}\n",
		format_name, RATE, CHANNELS, (uint64_t)period, (uint64_t)actual_buffer,
		finished > started ? (double)total_frames * 1.0e9 / (double)(finished - started) : 0.0,
		(double)percentile(call_times, ITERATIONS, 50) / 1000.0,
		(double)percentile(call_times, ITERATIONS, 95) / 1000.0,
		percentile(delay_times, ITERATIONS, 50), percentile(delay_times, ITERATIONS, 95),
		underruns, bytes_submitted, poll_count, poll_ready, (unsigned int)poll_revents, ITERATIONS);
	return 0;
}

int main(void)
{
	static const snd_pcm_uframes_t periods[] = {128, 256, 512, 1024};
	for (size_t i = 0; i < sizeof(periods) / sizeof(periods[0]); ++i) {
		if (run_case(SND_PCM_FORMAT_S16_LE, "S16_LE", periods[i]) != 0 ||
			run_case(SND_PCM_FORMAT_FLOAT_LE, "FLOAT_LE", periods[i]) != 0)
			return 1;
	}
	puts("ASOUND_BUFFERED_NULL_METRICS=PASS scope=host_control_only");
	return 0;
}
