/* SPDX-License-Identifier: MIT */
/*
 * Pure-C11, zero-dependency, reusable In-Wasm Direct C2 ABI 10 DTLB lookup
 * helper for multi-memory `mem1` Wasm64 modules (guest RAM + live 16,384-entry
 * `kwemu` DTLB at `memidx=0`, private runtime state/stack at `memidx=1`).
 *
 * Designed as a clean drop-in for BOTH:
 *   - Verbatim Wine 11.0 LLVM Auto-`mem1`-SIMD (`wine-kpf1-mem1-inline-dtlb.wasm`)
 *   - `KBT1_MEM1` (`#122`) warm scattered-4K sprite batching (Stage B patch!)
 *
 * Layout constants mirror `core/contracts/kwfex_fastmem_tlb_contract_v1.h` and
 * `core/contracts/tlb_layout_v1.json` (16 B entry: `tag@0`, `add@8`, 16,384
 * entries = 262,144 B per table, `pageShift=12`, `CODE_FLAG=1ULL<<63`).
 *
 * ABSOLUTE SAFETY INVARIANTS:
 *   1. Runtime bases (`tlb_r_base`, `tlb_w_base`, `guest_mem_bytes`) MUST be
 *      supplied by the host per dispatch (never hardcoded offsets). Passing
 *      `0, 0, 0` disables direct DTLB cleanly and falls back 100% to host.
 *   2. Any write where `tag == (vpn | KWFEX_TLB_CODE_FLAG)` returns
 *      `KWFEX_FM_ST_CODE_FLAG` (`-6`) IMMEDIATELY — ZERO write, ZERO JS bypass!
 *   3. Any DTLB miss (`tag != vpn`), `INVALID_TAG`, or bounds/overflow check
 *      returns `0` so the caller falls back cleanly to host `page_slice_*_span`!
 *   4. Multi-page coalescing stops strictly before any page whose tag is not
 *      EXACTLY `next_vpn`, whose physical `mem0` offset is not contiguous, or
 *      that falls outside `[0, guest_mem_bytes)`.
 */
#ifndef KWFEX_MEM1_INLINE_DTLB_H
#define KWFEX_MEM1_INLINE_DTLB_H

#include <stdint.h>
#include "../../contracts/kwfex_fastmem_tlb_contract_v1.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct kwfex_mem1_dtlb_stats_v1 {
  uint64_t hits;            /* +0:  direct mem0 DTLB page-0 hits */
  uint64_t coalesced_pages; /* +8:  extra contiguous PFNs merged in-Wasm */
  uint64_t misses;          /* +16: tag != vpn / bounds / overflow -> host fallback */
  uint64_t code_flag_aborts;/* +24: write hit vpn | CODE_FLAG -> immediate -6 */
  uint64_t unbound_calls;   /* +32: lookups while tlb_base == 0 -> host fallback */
} kwfex_mem1_dtlb_stats_v1;

#define KWFEX_MEM1_DTLB_MAX_COALESCE_PAGES 64u

typedef struct kwfex_mem1_dtlb_state_v1 {
  uint64_t tlb_r_base;        /* 0 = disabled (fallback to host) */
  uint64_t tlb_w_base;        /* 0 = disabled (fallback to host) */
  uint64_t guest_mem_bytes;   /* live mem0 byte size at bind time */
  kwfex_mem1_dtlb_stats_v1 stats;
  /* Stage G optional O(1) generation-word invalidation (append-only ABI) */
  uint64_t gen_off;           /* 8B-aligned offset in mem0 (mode 1) or mem1 (mode 2) */
  uint64_t last_gen;          /* last observed generation stamp */
  uint64_t gen_invalidations; /* count of O(1) invalidations triggered */
  uint32_t gen_mode;          /* 0 = disabled, 1 = mem0, 2 = mem1 */
  uint32_t gen_pad;
  /* Stage R multi-ASID / multi-thread dirty-epoch safety (append-only ABI) */
  uint64_t asid_id;           /* monotonic process/address-space id (0 = unspecified) */
  uint64_t asid_switches;     /* count of ASID transitions triggering epoch_bump */
  uint64_t dirty_epoch;       /* monotonic host-observable dirty/invalidation epoch */
} kwfex_mem1_dtlb_state_v1;

static inline uint64_t kwfex_mem1_dtlb_validate_base(uint64_t base, uint64_t guest_mem_bytes) {
  if (base == 0u) return 0u;
  if (guest_mem_bytes < (uint64_t)KWFEX_TLB_TABLE_BYTES) return 0u;
  if (base > guest_mem_bytes) return 0u;
  if ((guest_mem_bytes - base) < (uint64_t)KWFEX_TLB_TABLE_BYTES) return 0u;
  /* Require 8-byte alignment for clean unaligned-free i64.load mem0 reads. */
  if ((base & UINT64_C(7)) != 0u) return 0u;
  return base;
}

static inline void kwfex_mem1_dtlb_bind(
    kwfex_mem1_dtlb_state_v1 *st,
    uint64_t tlb_r_base,
    uint64_t tlb_w_base,
    uint64_t guest_mem_bytes) {
  if (!st) return;
  uint64_t rb = kwfex_mem1_dtlb_validate_base(tlb_r_base, guest_mem_bytes);
  uint64_t wb = kwfex_mem1_dtlb_validate_base(tlb_w_base, guest_mem_bytes);
  st->tlb_r_base = rb;
  st->tlb_w_base = wb;
  st->guest_mem_bytes = (rb != 0u || wb != 0u) ? guest_mem_bytes : 0u;
}

static inline void kwfex_mem1_dtlb_state_reset_stats(kwfex_mem1_dtlb_state_v1 *st) {
  if (!st) return;
  st->stats.hits = 0u;
  st->stats.coalesced_pages = 0u;
  st->stats.misses = 0u;
  st->stats.code_flag_aborts = 0u;
  st->stats.unbound_calls = 0u;
}

/*
 * Direct in-Wasm C2 DTLB lookup with bounded contiguous PFN coalescing.
 *
 * Caller provides `mem0_load_u64(uint64_t off)` (inlined to `i64.load mem0`
 * via `patch_llvm_mem1.mjs` so there is ZERO call overhead).
 *
 * Return value:
 *   > 0 : validated contiguous byte span `[va, va + ret)` at `mem0[*out_off]`
 *   -6  : `KWFEX_FM_ST_CODE_FLAG` (write hit `vpn | CODE_FLAG` — fail closed!)
 *    0  : miss / unbound / out-of-bounds / overflow -> caller MUST fall back
 *         to host `__kwfex_auto_page_slice_{read,write}_span()`.
 */
static inline int32_t kwfex_mem1_dtlb_lookup_span(
    kwfex_mem1_dtlb_state_v1 *st,
    uint64_t (*mem0_load_u64)(uint64_t off),
    uint64_t va,
    int32_t req_bytes,
    int is_write,
    uint64_t *out_off) {
  if (!st || !out_off || req_bytes <= 0) return 0;
  uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  uint64_t mem_bytes = st->guest_mem_bytes;
  if (tlb_base == 0u || mem_bytes < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
    st->stats.unbound_calls++;
    return 0;
  }

  /* Defense in depth: verify table range still fits inside guest_mem_bytes. */
  if (tlb_base > mem_bytes || (mem_bytes - tlb_base) < (uint64_t)KWFEX_TLB_TABLE_BYTES) {
    st->stats.misses++;
    return 0;
  }

  uint64_t page_base = va & ~KWFEX_TLB_PAGE_MASK;
  uint64_t page_off  = va &  KWFEX_TLB_PAGE_MASK;
  uint64_t vpn       = page_base >> KWFEX_TLB_PAGE_SHIFT;
  uint64_t entry_off = tlb_base + ((vpn & (uint64_t)KWFEX_TLB_INDEX_MASK) << 4u);
  uint64_t tag       = mem0_load_u64(entry_off);

  if (is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)) {
    st->stats.code_flag_aborts++;
    return KWFEX_FM_ST_CODE_FLAG; /* -6: ZERO write, ZERO JS bypass! */
  }
  if (tag != vpn) {
    st->stats.misses++;
    return 0;
  }

  uint64_t add       = mem0_load_u64(entry_off + 8u);
  uint64_t host_page = page_base + add; /* mod 2^64 inverse of (host_page - page_base) */
  if (host_page > mem_bytes || (mem_bytes - host_page) < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
    st->stats.misses++;
    return 0;
  }

  st->stats.hits++;
  *out_off = host_page + page_off;

  uint32_t max_len = (uint32_t)req_bytes;
  uint32_t got = (uint32_t)KWFEX_TLB_PAGE_SIZE - (uint32_t)page_off;
  if (got >= max_len) {
    return (int32_t)max_len;
  }

  /* Coalesce consecutive contiguous PFNs strictly inside [va, va + max_len). */
  uint64_t cur_page_base = page_base;
  uint64_t exp_host_page = host_page;
  uint64_t next_vpn = vpn;
  uint64_t slot_idx = vpn & (uint64_t)KWFEX_TLB_INDEX_MASK;
  uint32_t pages_merged = 1u;
  while (got < max_len && pages_merged < KWFEX_MEM1_DTLB_MAX_COALESCE_PAGES) {
    if (cur_page_base > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    if (exp_host_page > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    uint64_t next_page_base = cur_page_base + (uint64_t)KWFEX_TLB_PAGE_SIZE;
    uint64_t next_exp_host  = exp_host_page + (uint64_t)KWFEX_TLB_PAGE_SIZE;
    if (next_exp_host > mem_bytes || (mem_bytes - next_exp_host) < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
      break;
    }
    next_vpn++;
    slot_idx = (slot_idx + 1u) & (uint64_t)KWFEX_TLB_INDEX_MASK;
    uint64_t next_entry = tlb_base + (slot_idx << 4u);
    uint64_t next_tag   = mem0_load_u64(next_entry);
    /* Strict equality excludes INVALID_TAG, wrong VPN, AND vpn | CODE_FLAG! */
    if (next_tag != next_vpn) break;
    uint64_t next_add  = mem0_load_u64(next_entry + 8u);
    uint64_t next_host = next_page_base + next_add;
    if (next_host != next_exp_host) break;

    st->stats.coalesced_pages++;
    got += (uint32_t)KWFEX_TLB_PAGE_SIZE;
    cur_page_base = next_page_base;
    exp_host_page = next_exp_host;
    pages_merged++;
  }

  return (int32_t)(got < max_len ? got : max_len);
}

/*
 * Direct in-Wasm C2 DTLB preflight validation over [va, va + len).
 *
 * Return value:
 *    0 : KWFEX_FM_ST_OK        — ALL 4 KiB pages hit tag == vpn inside mem0 (0 JS calls!)
 *   -6 : KWFEX_FM_ST_CODE_FLAG — write hit vpn | CODE_FLAG (fail closed, 0 JS calls!)
 *    1 : KWFEX_FM_ST_FALLBACK  — unbound / miss / overflow / OOB -> delegate to host!
 */
static inline int32_t kwfex_mem1_dtlb_preflight_span(
    kwfex_mem1_dtlb_state_v1 *st,
    uint64_t (*mem0_load_u64)(uint64_t off),
    uint64_t va,
    uint64_t len,
    int is_write) {
  if (len == 0u) return KWFEX_FM_ST_OK;
  if (!st) return KWFEX_FM_ST_FALLBACK;
  uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  uint64_t mem_bytes = st->guest_mem_bytes;
  if (tlb_base == 0u || mem_bytes < (uint64_t)KWFEX_TLB_TABLE_BYTES ||
      tlb_base > mem_bytes || (mem_bytes - tlb_base) < (uint64_t)KWFEX_TLB_TABLE_BYTES) {
    st->stats.unbound_calls++;
    return KWFEX_FM_ST_FALLBACK;
  }

  uint64_t span_last = len - 1u;
  if (va > UINT64_MAX - span_last) {
    st->stats.misses++;
    return KWFEX_FM_ST_FALLBACK;
  }
  uint64_t start_page = va & ~KWFEX_TLB_PAGE_MASK;
  uint64_t end_page   = (va + span_last) & ~KWFEX_TLB_PAGE_MASK;

  uint64_t p = start_page;
  for (;;) {
    uint64_t vpn       = p >> KWFEX_TLB_PAGE_SHIFT;
    uint64_t entry_off = tlb_base + ((vpn & (uint64_t)KWFEX_TLB_INDEX_MASK) << 4u);
    uint64_t tag       = mem0_load_u64(entry_off);
    if (is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)) {
      st->stats.code_flag_aborts++;
      return KWFEX_FM_ST_CODE_FLAG;
    }
    if (tag != vpn) {
      st->stats.misses++;
      return KWFEX_FM_ST_FALLBACK;
    }
    uint64_t add       = mem0_load_u64(entry_off + 8u);
    uint64_t host_page = p + add;
    if (host_page > mem_bytes || (mem_bytes - host_page) < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
      st->stats.misses++;
      return KWFEX_FM_ST_FALLBACK;
    }
    st->stats.hits++;
    if (p == end_page) break;
    if (p > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) {
      st->stats.misses++;
      return KWFEX_FM_ST_FALLBACK;
    }
    p += (uint64_t)KWFEX_TLB_PAGE_SIZE;
  }
  return KWFEX_FM_ST_OK;
}

#ifdef KWFEX_MEM1_DTLB_LOAD_U64_DIRECT
/*
 * Zero-indirect-call direct-load variants (guaranteed 0 `call_indirect` ops!).
 * Caller defines `#define KWFEX_MEM1_DTLB_LOAD_U64_DIRECT(off) m1_load_u64(off)`
 * before including this header.
 */
static inline int32_t kwfex_mem1_dtlb_lookup_span_direct(
    kwfex_mem1_dtlb_state_v1 *st,
    uint64_t va,
    int32_t req_bytes,
    int is_write,
    uint64_t *out_off) {
  if (!st || !out_off || req_bytes <= 0) return 0;
  uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  uint64_t mem_bytes = st->guest_mem_bytes;
  if (tlb_base == 0u || mem_bytes < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
    st->stats.unbound_calls++;
    return 0;
  }
  if (tlb_base > mem_bytes || (mem_bytes - tlb_base) < (uint64_t)KWFEX_TLB_TABLE_BYTES) {
    st->stats.misses++;
    return 0;
  }

  uint64_t page_base = va & ~KWFEX_TLB_PAGE_MASK;
  uint64_t page_off  = va &  KWFEX_TLB_PAGE_MASK;
  uint64_t vpn       = page_base >> KWFEX_TLB_PAGE_SHIFT;
  uint64_t entry_off = tlb_base + ((vpn & (uint64_t)KWFEX_TLB_INDEX_MASK) << 4u);
  uint64_t tag       = KWFEX_MEM1_DTLB_LOAD_U64_DIRECT(entry_off);

  if (is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)) {
    st->stats.code_flag_aborts++;
    return KWFEX_FM_ST_CODE_FLAG;
  }
  if (tag != vpn) {
    st->stats.misses++;
    return 0;
  }

  uint64_t add       = KWFEX_MEM1_DTLB_LOAD_U64_DIRECT(entry_off + 8u);
  uint64_t host_page = page_base + add;
  if (host_page > mem_bytes || (mem_bytes - host_page) < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
    st->stats.misses++;
    return 0;
  }

  st->stats.hits++;
  *out_off = host_page + page_off;

  uint32_t max_len = (uint32_t)req_bytes;
  uint32_t got = (uint32_t)KWFEX_TLB_PAGE_SIZE - (uint32_t)page_off;
  if (got >= max_len) return (int32_t)max_len;

  uint64_t cur_page_base = page_base;
  uint64_t exp_host_page = host_page;
  uint64_t next_vpn = vpn;
  uint64_t slot_idx = vpn & (uint64_t)KWFEX_TLB_INDEX_MASK;
  uint32_t pages_merged = 1u;
  while (got < max_len && pages_merged < KWFEX_MEM1_DTLB_MAX_COALESCE_PAGES) {
    if (cur_page_base > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    if (exp_host_page > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    uint64_t next_page_base = cur_page_base + (uint64_t)KWFEX_TLB_PAGE_SIZE;
    uint64_t next_exp_host  = exp_host_page + (uint64_t)KWFEX_TLB_PAGE_SIZE;
    if (next_exp_host > mem_bytes || (mem_bytes - next_exp_host) < (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    next_vpn++;
    slot_idx = (slot_idx + 1u) & (uint64_t)KWFEX_TLB_INDEX_MASK;
    uint64_t next_entry = tlb_base + (slot_idx << 4u);
    uint64_t next_tag   = KWFEX_MEM1_DTLB_LOAD_U64_DIRECT(next_entry);
    if (next_tag != next_vpn) break;
    uint64_t next_add   = KWFEX_MEM1_DTLB_LOAD_U64_DIRECT(next_entry + 8u);
    if ((next_page_base + next_add) != next_exp_host) break;
    st->stats.coalesced_pages++;
    got += (uint32_t)KWFEX_TLB_PAGE_SIZE;
    cur_page_base = next_page_base;
    exp_host_page = next_exp_host;
    pages_merged++;
  }
  return (int32_t)(got < max_len ? got : max_len);
}

static inline int32_t kwfex_mem1_dtlb_preflight_span_direct(
    kwfex_mem1_dtlb_state_v1 *st,
    uint64_t va,
    uint64_t len,
    int is_write) {
  if (len == 0u) return KWFEX_FM_ST_OK;
  if (!st) return KWFEX_FM_ST_FALLBACK;
  uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  uint64_t mem_bytes = st->guest_mem_bytes;
  if (tlb_base == 0u || mem_bytes < (uint64_t)KWFEX_TLB_TABLE_BYTES ||
      tlb_base > mem_bytes || (mem_bytes - tlb_base) < (uint64_t)KWFEX_TLB_TABLE_BYTES) {
    st->stats.unbound_calls++;
    return KWFEX_FM_ST_FALLBACK;
  }
  uint64_t span_last = len - 1u;
  if (va > UINT64_MAX - span_last) {
    st->stats.misses++;
    return KWFEX_FM_ST_FALLBACK;
  }
  uint64_t start_page = va & ~KWFEX_TLB_PAGE_MASK;
  uint64_t end_page   = (va + span_last) & ~KWFEX_TLB_PAGE_MASK;
  uint64_t p = start_page;
  for (;;) {
    uint64_t vpn       = p >> KWFEX_TLB_PAGE_SHIFT;
    uint64_t entry_off = tlb_base + ((vpn & (uint64_t)KWFEX_TLB_INDEX_MASK) << 4u);
    uint64_t tag       = KWFEX_MEM1_DTLB_LOAD_U64_DIRECT(entry_off);
    if (is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)) {
      st->stats.code_flag_aborts++;
      return KWFEX_FM_ST_CODE_FLAG;
    }
    if (tag != vpn) {
      st->stats.misses++;
      return KWFEX_FM_ST_FALLBACK;
    }
    uint64_t add       = KWFEX_MEM1_DTLB_LOAD_U64_DIRECT(entry_off + 8u);
    uint64_t host_page = p + add;
    if (host_page > mem_bytes || (mem_bytes - host_page) < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
      st->stats.misses++;
      return KWFEX_FM_ST_FALLBACK;
    }
    st->stats.hits++;
    if (p == end_page) break;
    if (p > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) {
      st->stats.misses++;
      return KWFEX_FM_ST_FALLBACK;
    }
    p += (uint64_t)KWFEX_TLB_PAGE_SIZE;
  }
  return KWFEX_FM_ST_OK;
}
#endif

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_MEM1_INLINE_DTLB_H */
