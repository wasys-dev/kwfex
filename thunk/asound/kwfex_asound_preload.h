/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_ASOUND_PRELOAD_H
#define KWFEX_ASOUND_PRELOAD_H

#include <stdint.h>

/* Private in-process callback packet. No native or guest address is encoded. */
#define KWFEX_ASOUND_SHIM_REQUEST_BYTES 24u
#define KWFEX_ASOUND_SHIM_RESPONSE_BYTES 32u
#define KWFEX_ASOUND_SHIM_MAX_BYTES (1024u * 1024u)

enum kwfex_asound_shim_op {
	KWFEX_ASOUND_SHIM_OPEN = 1,
	KWFEX_ASOUND_SHIM_CLOSE = 2,
	KWFEX_ASOUND_SHIM_SET_PARAMS = 3,
	KWFEX_ASOUND_SHIM_WRITEI = 4,
	KWFEX_ASOUND_SHIM_WRITEN = 5,
	KWFEX_ASOUND_SHIM_PREPARE = 6,
	KWFEX_ASOUND_SHIM_RECOVER = 7,
	KWFEX_ASOUND_SHIM_DRAIN = 8,
	KWFEX_ASOUND_SHIM_DROP = 9,
	KWFEX_ASOUND_SHIM_AVAIL = 10,
	KWFEX_ASOUND_SHIM_DELAY = 11,
	KWFEX_ASOUND_SHIM_STATE = 12,
	KWFEX_ASOUND_SHIM_POLL_COUNT = 13,
	KWFEX_ASOUND_SHIM_POLL_DESCRIPTORS = 14,
	KWFEX_ASOUND_SHIM_POLL_REVENTS = 15,
	KWFEX_ASOUND_SHIM_START = 16
};

enum kwfex_asound_shim_access {
	KWFEX_ASOUND_SHIM_ACCESS_RW_INTERLEAVED = 3,
	KWFEX_ASOUND_SHIM_ACCESS_RW_NONINTERLEAVED = 4
};

/*
 * Request: "KAS1" at 0, version:u16 at 4, op:u16 at 6, request_id:u32 at 8,
 * opaque handle token:u64 at 12, payload_bytes:u32 at 20, staged payload at 24.
 * Response: "KAS1" at 0, version:u16 at 4, op:u16 at 6, status:u32 at 8,
 * request_id:u32 at 12, opaque token:u64 at 16, signed result bits:u64 at 24.
 * All integers are little-endian. The callback is process-local; request and
 * response pointers are valid only for the duration of the call.
 */
int kwfex_asound_submit_v1(const uint8_t *request, uint32_t request_bytes,
	uint8_t *response, uint32_t response_capacity);

struct kwfex_asound_preload_stats_v1 {
	uint32_t version;
	uint32_t struct_bytes;
	uint64_t calls_total;
	uint64_t thunk_ok;
	uint64_t fallback_disabled;
	uint64_t unavailable;
	uint64_t unsupported;
	uint64_t native_fallback;
};

/* Exported only by the measurement-only DSO, never by the production shim. */
void kwfex_asound_thunk_get_stats_v1(struct kwfex_asound_preload_stats_v1 *stats);

#endif
