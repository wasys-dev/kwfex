/* SPDX-License-Identifier: MIT */
/*
 * Minimal lifecycle & eligibility fix for #66/#73 stateful zlib stream service
 * (upstream/transport/zstream.c @ 97c5da1c).
 *
 * Addresses BOTH concrete blockers reproduced by Z2 #109 @ bc44c913:
 *   1. Orphan-slot leak on process exit (SLOTS=4 -> fifth_after_exit_rc=-4):
 *      - Adds REAP_OWNER (op=9) for deterministic exit/exec cleanup.
 *      - Adds optional is_owner_alive callback to auto-reap dead owners on open.
 *      - Returns explicit KWFEX_ZSTEP_FALLBACK (-102) instead of spurious
 *        Z_MEM_ERROR (-4) when all slots are genuinely live.
 *      - Zeroes arena prefix on close/reap (zero cross-process data bleed).
 *      - Enforces strict (owner, token) isolation across fork()/exec().
 *   2. windowBits eligibility & unsupported stream calls (wb_m12_rc=-2):
 *      - Accepts full valid zlib windowBits ranges:
 *          inflate: 0, 8..15, -8..-15, 24..31, 32, 40..47
 *          deflate: 8..15, -8..-15, 24..31
 *      - Adds RESET2_I (op=10) calling inflateReset2(&s->z, bits) cleanly.
 *      - Returns explicit pre-side-effect KWFEX_ZSTEP_FALLBACK (-102) for
 *        SET_DICT_I (op=11) and GET_HEADER_I (op=12) without corrupting slots.
 *
 * Pure MIT, reusing #66/#73 zstream.c contract (NO new decoder).
 */
#ifndef KWFEX_ZSTREAM_FIX_H
#define KWFEX_ZSTREAM_FIX_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  KWFEX_ZSTEP_LIMIT = 65536,
  KWFEX_ZSTEP_SLOTS = 4,
  KWFEX_ZSTEP_ARENA = 320 * 1024
};

enum kwfex_zstep_op {
  KWFEX_ZSTEP_OPEN_D       = 1,
  KWFEX_ZSTEP_OPEN_I       = 2,
  KWFEX_ZSTEP_RUN_D        = 3,
  KWFEX_ZSTEP_RUN_I        = 4,
  KWFEX_ZSTEP_END_D        = 5,
  KWFEX_ZSTEP_END_I        = 6,
  KWFEX_ZSTEP_RESET_I      = 8,
  KWFEX_ZSTEP_REAP_OWNER   = 9,  /* releases all slots owned by `owner` (token may be 0) */
  KWFEX_ZSTEP_RESET2_I     = 10, /* inflateReset2(&s->z, bits) */
  KWFEX_ZSTEP_SET_DICT_I   = 11, /* pre-side-effect FALLBACK (-102) */
  KWFEX_ZSTEP_GET_HEADER_I = 12  /* pre-side-effect FALLBACK (-102) */
};

enum kwfex_zstep_status {
  KWFEX_ZSTEP_MISS_IN  = -100,
  KWFEX_ZSTEP_MISS_OUT = -101,
  KWFEX_ZSTEP_FALLBACK = -102  /* explicit pre-side-effect native zlib fallback */
};

typedef int (*kwfex_zstep_resolve_ro_fn)(void *ctx, uint64_t va, uint32_t len, const uint8_t **out_ptr);
typedef int (*kwfex_zstep_resolve_wo_fn)(void *ctx, uint64_t va, uint32_t len, uint8_t **out_ptr);
/* Optional: returns 1 if `owner` is still alive, 0 if exited/dead (safe to reap). */
typedef int (*kwfex_zstep_owner_alive_fn)(void *ctx, uint64_t owner);

typedef struct kwfex_zstep_hooks {
  kwfex_zstep_resolve_ro_fn resolve_ro;
  kwfex_zstep_resolve_wo_fn resolve_wo;
  kwfex_zstep_owner_alive_fn is_owner_alive; /* optional; may be NULL */
} kwfex_zstep_hooks_t;

typedef struct kwfex_zstep_stats {
  uint64_t opens;
  uint64_t closes;
  uint64_t reaped_dead_owners;
  uint64_t reaped_explicit;
  uint64_t fallbacks_slot_full;
  uint64_t fallbacks_api;
  uint32_t active_slots;
} kwfex_zstep_stats_t;

void kwfex_zstep_reset_all(void);
void kwfex_zstep_set_hooks(const kwfex_zstep_hooks_t *hooks);
void kwfex_zstep_get_stats(kwfex_zstep_stats_t *out);
uint32_t kwfex_zstep_reap_dead(void *ctx);
uint32_t kwfex_zstep_reap_owner(uint64_t owner);
int kwfex_zstep_valid_window_bits(int def, int bits);

void kwfex_zstep(
    void *ctx,
    uint64_t owner,
    uint64_t token,
    uint32_t cmd,
    uint64_t lengths,
    uint64_t in,
    uint64_t out,
    uint64_t reply[3]);

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_ZSTREAM_FIX_H */
