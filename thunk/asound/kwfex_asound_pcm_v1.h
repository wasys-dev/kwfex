/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_ASOUND_PCM_V1_H
#define KWFEX_ASOUND_PCM_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_ASOUND_PCM_V1_MAGIC_BYTES 4u
#define KWFEX_ASOUND_PCM_V1_REQUEST_BYTES 32u
#define KWFEX_ASOUND_PCM_V1_RESPONSE_BYTES 40u
#define KWFEX_ASOUND_PCM_V1_WRITEI_FIXED_BYTES 24u
#define KWFEX_ASOUND_PCM_V1_POLL_RECORD_BYTES 16u
#define KWFEX_ASOUND_PCM_V1_MAX_BYTES (1024u * 1024u)
#define KWFEX_ASOUND_PCM_V1_MAX_PAYLOAD_BYTES (KWFEX_ASOUND_PCM_V1_MAX_BYTES + 4096u)
#define KWFEX_ASOUND_PCM_V1_VERSION 1u

/* Wire magic is the four literal bytes "KAP1". */
#define KWFEX_ASOUND_PCM_V1_MAGIC_0 ((uint8_t)'K')
#define KWFEX_ASOUND_PCM_V1_MAGIC_1 ((uint8_t)'A')
#define KWFEX_ASOUND_PCM_V1_MAGIC_2 ((uint8_t)'P')
#define KWFEX_ASOUND_PCM_V1_MAGIC_3 ((uint8_t)'1')

/* Operation identifiers are wire values. Zero is intentionally invalid. */
enum kwfex_asound_pcm_v1_op {
	KWFEX_ASOUND_PCM_V1_OP_INVALID = 0,
	KWFEX_ASOUND_PCM_V1_OP_OPEN = 1,
	KWFEX_ASOUND_PCM_V1_OP_CLOSE = 2,
	KWFEX_ASOUND_PCM_V1_OP_SET_PARAMS = 3,
	KWFEX_ASOUND_PCM_V1_OP_HW_PARAMS = 4,
	KWFEX_ASOUND_PCM_V1_OP_SW_PARAMS = 5,
	KWFEX_ASOUND_PCM_V1_OP_WRITEI = 6,
	KWFEX_ASOUND_PCM_V1_OP_WRITEN = 7,
	KWFEX_ASOUND_PCM_V1_OP_PREPARE = 8,
	KWFEX_ASOUND_PCM_V1_OP_RECOVER = 9,
	KWFEX_ASOUND_PCM_V1_OP_DRAIN = 10,
	KWFEX_ASOUND_PCM_V1_OP_DROP = 11,
	KWFEX_ASOUND_PCM_V1_OP_AVAIL_UPDATE = 12,
	KWFEX_ASOUND_PCM_V1_OP_DELAY = 13,
	KWFEX_ASOUND_PCM_V1_OP_STATE = 14,
	KWFEX_ASOUND_PCM_V1_OP_POLL_COUNT = 15,
	KWFEX_ASOUND_PCM_V1_OP_POLL_DESCRIPTORS = 16,
	KWFEX_ASOUND_PCM_V1_OP_POLL_REVENTS = 17,
	KWFEX_ASOUND_PCM_V1_OP_START = 18
};

/* Status values describe transport/contract failures; ALSA results remain in result. */
enum kwfex_asound_pcm_v1_status {
	KWFEX_ASOUND_PCM_V1_STATUS_OK = 0,
	KWFEX_ASOUND_PCM_V1_STATUS_DISABLED = 1,
	KWFEX_ASOUND_PCM_V1_STATUS_UNAVAILABLE = 2,
	KWFEX_ASOUND_PCM_V1_STATUS_INVALID_PACKET = 3,
	KWFEX_ASOUND_PCM_V1_STATUS_INVALID_VERSION = 4,
	KWFEX_ASOUND_PCM_V1_STATUS_INVALID_OP = 5,
	KWFEX_ASOUND_PCM_V1_STATUS_INVALID_FLAGS = 6,
	KWFEX_ASOUND_PCM_V1_STATUS_BOUNDS_EXCEEDED = 7,
	KWFEX_ASOUND_PCM_V1_STATUS_GUEST_FAULT = 8,
	KWFEX_ASOUND_PCM_V1_STATUS_INVALID_HANDLE = 9,
	KWFEX_ASOUND_PCM_V1_STATUS_STALE_HANDLE = 10,
	KWFEX_ASOUND_PCM_V1_STATUS_NO_MEMORY = 11,
	KWFEX_ASOUND_PCM_V1_STATUS_UNSUPPORTED = 12,
	KWFEX_ASOUND_PCM_V1_STATUS_BACKEND_FAILURE = 13
};

enum kwfex_asound_pcm_v1_local_error {
	KWFEX_ASOUND_PCM_V1_LOCAL_OK = 0,
	KWFEX_ASOUND_PCM_V1_LOCAL_TRUNCATED = -1,
	KWFEX_ASOUND_PCM_V1_LOCAL_MAGIC = -2,
	KWFEX_ASOUND_PCM_V1_LOCAL_VERSION = -3,
	KWFEX_ASOUND_PCM_V1_LOCAL_HEADER = -4,
	KWFEX_ASOUND_PCM_V1_LOCAL_OPERATION = -5,
	KWFEX_ASOUND_PCM_V1_LOCAL_FLAGS = -6,
	KWFEX_ASOUND_PCM_V1_LOCAL_LENGTH = -7,
	KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS = -8,
	KWFEX_ASOUND_PCM_V1_LOCAL_ADDRESS = -9,
	KWFEX_ASOUND_PCM_V1_LOCAL_FORMAT = -10,
	KWFEX_ASOUND_PCM_V1_LOCAL_HANDLE = -11
};

enum kwfex_asound_pcm_v1_stream {
	KWFEX_ASOUND_PCM_V1_STREAM_PLAYBACK = 1,
	KWFEX_ASOUND_PCM_V1_STREAM_CAPTURE = 2
};

enum kwfex_asound_pcm_v1_open_flag {
	KWFEX_ASOUND_PCM_V1_OPEN_NONBLOCK = 1u << 0,
	KWFEX_ASOUND_PCM_V1_OPEN_MMAP = 1u << 1,
	KWFEX_ASOUND_PCM_V1_OPEN_ASYNC = 1u << 2,
	/* Service opens require a validated format/access hint so fallback is pinned now. */
	KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT = 1u << 3
};

enum kwfex_asound_pcm_v1_format {
	KWFEX_ASOUND_PCM_V1_FORMAT_S16_LE = 1,
	KWFEX_ASOUND_PCM_V1_FORMAT_FLOAT_LE = 2
};

/* Explicit wire state codes, matching ALSA's public state numbering. */
enum kwfex_asound_pcm_v1_state {
	KWFEX_ASOUND_PCM_V1_STATE_OPEN = 0,
	KWFEX_ASOUND_PCM_V1_STATE_SETUP = 1,
	KWFEX_ASOUND_PCM_V1_STATE_PREPARED = 2,
	KWFEX_ASOUND_PCM_V1_STATE_RUNNING = 3,
	KWFEX_ASOUND_PCM_V1_STATE_XRUN = 4,
	KWFEX_ASOUND_PCM_V1_STATE_DRAINING = 5,
	KWFEX_ASOUND_PCM_V1_STATE_PAUSED = 6,
	KWFEX_ASOUND_PCM_V1_STATE_SUSPENDED = 7,
	KWFEX_ASOUND_PCM_V1_STATE_DISCONNECTED = 8
};

enum kwfex_asound_pcm_v1_poll_event {
	KWFEX_ASOUND_PCM_V1_POLL_IN = 1u << 0,
	KWFEX_ASOUND_PCM_V1_POLL_OUT = 1u << 1,
	KWFEX_ASOUND_PCM_V1_POLL_ERR = 1u << 2,
	KWFEX_ASOUND_PCM_V1_POLL_HUP = 1u << 3
};

enum kwfex_asound_pcm_v1_backend {
	KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE = 0,
	KWFEX_ASOUND_PCM_V1_BACKEND_SERVICE = 1
};

/* These are host-side decoded values, never overlaid on wire bytes. */
struct kwfex_asound_pcm_v1_request {
	uint16_t op;
	uint16_t flags;
	uint32_t request_id;
	uint64_t handle;
	uint32_t payload_bytes;
};

struct kwfex_asound_pcm_v1_response {
	uint16_t op;
	uint32_t status;
	uint32_t request_id;
	uint64_t handle;
	int64_t result;
	uint32_t payload_bytes;
};

struct kwfex_asound_pcm_v1_writei {
	uint64_t guest_buf_addr;
	uint32_t frames;
	uint16_t channels;
	uint16_t format;
	uint32_t byte_count;
};

struct kwfex_asound_pcm_v1_writen {
	uint32_t frames;
	uint16_t channels;
	uint16_t format;
	uint32_t byte_count;
};

struct kwfex_asound_pcm_v1_poll_record {
	uint64_t token;
	uint16_t events;
	uint16_t revents;
};

#if defined(KWFEX_ASOUND_PCM_V1_STATIC_INLINE)
#include "kwfex_asound_pcm_v1_inline.h"
#else
int kwfex_asound_pcm_v1_encode_request(uint8_t *out, size_t out_bytes,
	const struct kwfex_asound_pcm_v1_request *request);
int kwfex_asound_pcm_v1_decode_request(const uint8_t *packet, size_t packet_bytes,
	struct kwfex_asound_pcm_v1_request *request);
int kwfex_asound_pcm_v1_encode_response(uint8_t *out, size_t out_bytes,
	const struct kwfex_asound_pcm_v1_response *response);
int kwfex_asound_pcm_v1_decode_response(const uint8_t *packet, size_t packet_bytes,
	struct kwfex_asound_pcm_v1_response *response);
int kwfex_asound_pcm_v1_validate_writei(const uint8_t *payload, size_t payload_bytes,
	uint32_t max_bytes, struct kwfex_asound_pcm_v1_writei *write_info);
int kwfex_asound_pcm_v1_validate_writen(const uint8_t *payload, size_t payload_bytes,
	uint32_t max_bytes, struct kwfex_asound_pcm_v1_writen *write_info);
int kwfex_asound_pcm_v1_encode_poll_record(uint8_t out[KWFEX_ASOUND_PCM_V1_POLL_RECORD_BYTES],
	const struct kwfex_asound_pcm_v1_poll_record *record);
int kwfex_asound_pcm_v1_decode_poll_record(
	const uint8_t in[KWFEX_ASOUND_PCM_V1_POLL_RECORD_BYTES],
	struct kwfex_asound_pcm_v1_poll_record *record);
int kwfex_asound_pcm_v1_make_handle(uint32_t slot_plus_one, uint32_t generation,
	uint64_t *handle);
int kwfex_asound_pcm_v1_split_handle(uint64_t handle, uint32_t *slot_plus_one,
	uint32_t *generation);
uint32_t kwfex_asound_pcm_v1_select_backend(uint32_t enabled, uint32_t available,
	uint32_t stream, uint32_t open_flags, uint32_t configuration_supported);
#endif

#ifdef __cplusplus
}
#endif

#endif
