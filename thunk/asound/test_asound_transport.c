/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "kwfex_asound_preload.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t active_handles;
static uint64_t active_token;
static unsigned write_phase;
static unsigned channels;
static unsigned sample_bytes;
static unsigned access_mode;
static int service_state;
static char capture_path[512];

static uint16_t rd16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
		((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
	return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static void wr16(uint8_t *p, uint16_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
}

static void wr32(uint8_t *p, uint32_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
	p[2] = (uint8_t)(value >> 16);
	p[3] = (uint8_t)(value >> 24);
}

static void wr64(uint8_t *p, uint64_t value)
{
	wr32(p, (uint32_t)value);
	wr32(p + 4, (uint32_t)(value >> 32));
}

static void response(uint8_t *out, uint16_t op, uint32_t request_id,
	uint64_t token, int64_t result)
{
	memset(out, 0, KWFEX_ASOUND_SHIM_RESPONSE_BYTES);
	out[0] = 'K'; out[1] = 'A'; out[2] = 'S'; out[3] = '1';
	wr16(out + 4, 1);
	wr16(out + 6, op);
	wr32(out + 8, 0);
	wr32(out + 12, request_id);
	wr64(out + 16, token);
	wr64(out + 24, (uint64_t)result);
}

int kwfex_asound_submit_v1(const uint8_t *request, uint32_t request_bytes,
	uint8_t *out, uint32_t response_capacity)
{
	uint16_t op;
	uint32_t id;
	uint32_t payload_bytes;
	uint64_t token;
	const uint8_t *payload;
	int64_t result = 0;
	if (request == NULL || out == NULL || request_bytes < KWFEX_ASOUND_SHIM_REQUEST_BYTES ||
		response_capacity < KWFEX_ASOUND_SHIM_RESPONSE_BYTES ||
		request[0] != 'K' || request[1] != 'A' || request[2] != 'S' || request[3] != '1' ||
		rd16(request + 4) != 1)
		return -1;
	op = rd16(request + 6);
	id = rd32(request + 8);
	token = rd64(request + 12);
	payload_bytes = rd32(request + 20);
	if ((uint64_t)payload_bytes + KWFEX_ASOUND_SHIM_REQUEST_BYTES != request_bytes ||
		payload_bytes > KWFEX_ASOUND_SHIM_MAX_BYTES)
		return -1;
	payload = request + KWFEX_ASOUND_SHIM_REQUEST_BYTES;
	if (op == KWFEX_ASOUND_SHIM_OPEN) {
		if (payload_bytes != 8 || active_handles != 0 || token == 0) return -1;
		active_token = token;
		active_handles = 1;
		write_phase = 0;
		service_state = 0;
		result = 0;
	} else if (token != active_token || active_handles != 1) {
		return -1;
	} else if (op == KWFEX_ASOUND_SHIM_CLOSE) {
		active_handles = 0;
		active_token = 0;
		result = 0;
	} else if (op == KWFEX_ASOUND_SHIM_SET_PARAMS) {
		if (payload_bytes != 20) return -1;
		access_mode = rd32(payload + 4);
		channels = rd32(payload + 8);
		if (access_mode != KWFEX_ASOUND_SHIM_ACCESS_RW_INTERLEAVED &&
			access_mode != KWFEX_ASOUND_SHIM_ACCESS_RW_NONINTERLEAVED) return -1;
		if (rd32(payload) == 2) sample_bytes = 2;
		else if (rd32(payload) == 14) sample_bytes = 4;
		else return -1;
		if (channels == 0 || channels > 32) return -1;
		service_state = 1;
		result = 0;
	} else if (op == KWFEX_ASOUND_SHIM_PREPARE || op == KWFEX_ASOUND_SHIM_RECOVER ||
		op == KWFEX_ASOUND_SHIM_DRAIN || op == KWFEX_ASOUND_SHIM_DROP ||
		op == KWFEX_ASOUND_SHIM_START) {
		if (op == KWFEX_ASOUND_SHIM_PREPARE) service_state = 2;
		if (op == KWFEX_ASOUND_SHIM_RECOVER) { write_phase = 4; service_state = 2; }
		if (op == KWFEX_ASOUND_SHIM_DRAIN || op == KWFEX_ASOUND_SHIM_DROP) service_state = 1;
		result = 0;
	} else if (op == KWFEX_ASOUND_SHIM_WRITEI || op == KWFEX_ASOUND_SHIM_WRITEN) {
		uint32_t frames;
		uint64_t byte_count;
		uint32_t accepted;
		uint32_t frame;
		unsigned channel;
		FILE *file;
		if (payload_bytes < 8 || sample_bytes == 0 || channels == 0) return -1;
		if ((op == KWFEX_ASOUND_SHIM_WRITEI &&
			access_mode != KWFEX_ASOUND_SHIM_ACCESS_RW_INTERLEAVED) ||
			(op == KWFEX_ASOUND_SHIM_WRITEN &&
			access_mode != KWFEX_ASOUND_SHIM_ACCESS_RW_NONINTERLEAVED)) return -1;
		frames = rd32(payload);
		if (rd16(payload + 4) != channels ||
			rd16(payload + 6) != (sample_bytes == 2 ? 2 : 14)) return -1;
		byte_count = (uint64_t)frames * channels * sample_bytes;
		if (byte_count + 8 != payload_bytes) return -1;
		if (write_phase == 0) {
			accepted = frames / 2;
			if (accepted == 0) accepted = 1;
			write_phase = 1;
		} else if (write_phase == 1) {
			write_phase = 2;
			result = -EAGAIN;
			goto done;
		} else if (write_phase == 2) {
			write_phase = 3;
			service_state = 4;
			result = -EPIPE;
			goto done;
		} else if (write_phase == 4) {
			accepted = frames;
			write_phase = 0;
			service_state = 3;
		} else {
			return -1;
		}
		if (capture_path[0] == '\0') {
			const char *path = getenv("KWFEX_ASOUND_CAPTURE");
			if (path != NULL && strlen(path) < sizeof(capture_path))
				strcpy(capture_path, path);
		}
		if (capture_path[0] == '\0') return -1;
		file = fopen(capture_path, "ab");
		if (file == NULL) return -1;
		if (op == KWFEX_ASOUND_SHIM_WRITEI) {
			if (fwrite(payload + 8, channels * sample_bytes, accepted, file) != accepted) {
				(void)fclose(file);
				return -1;
			}
		} else {
			uint64_t plane_bytes = (uint64_t)frames * sample_bytes;
			for (frame = 0; frame < accepted; ++frame) {
				for (channel = 0; channel < channels; ++channel) {
					const uint8_t *sample = payload + 8 + channel * plane_bytes +
						(uint64_t)frame * sample_bytes;
					if (fwrite(sample, sample_bytes, 1, file) != 1) {
						(void)fclose(file);
						return -1;
					}
				}
			}
		}
		if (fclose(file) != 0) return -1;
		result = accepted;
	} else if (op == KWFEX_ASOUND_SHIM_AVAIL || op == KWFEX_ASOUND_SHIM_DELAY) {
		result = 0;
	} else if (op == KWFEX_ASOUND_SHIM_STATE) {
		result = service_state;
	} else if (op == KWFEX_ASOUND_SHIM_POLL_COUNT ||
		op == KWFEX_ASOUND_SHIM_POLL_DESCRIPTORS) {
		result = 1;
	} else if (op == KWFEX_ASOUND_SHIM_POLL_REVENTS) {
		result = POLLOUT;
	} else {
		return -1;
	}
done:
	response(out, op, id, token, result);
	return 0;
}

uint32_t test_asound_transport_active_handles(void)
{
	return active_handles;
}
