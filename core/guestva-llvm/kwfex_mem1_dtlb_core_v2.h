/* SPDX-License-Identifier: MIT */
/*
 * Standalone Pure-C11 Inline C2 ABI 10 DTLB Core v2 (`kwfex_mem1_dtlb_core_v2.h`).
 *
 * Drop-in zero-dependency header designed for direct adoption by:
 *   - `#122` (`KBT1` / `KAD1` / `KTX1` coarse pipelines)
 *   - `#123` (LLVM `auto-mem1` SIMD Wine 11.0 primitives)
 *   - `#124` / `#129` / `#130` (live ABI 10 Linux Wine & GE-Proton hosts)
 *   - `#128` (`dibdrv` component `mem1` driver)
 *
 * Key properties:
 *   - Zero new Wasm imports (caller supplies `KWFEX_MEM1_DTLB_V2_LOAD_U64(off)`
 *     inlined to `i64.load mem0`, guaranteeing `call_indirect=0`).
 *   - Multi-ASID + O(1) generation-word invalidation (`asid_id`, `asid_switches`,
 *     `gen_mode` 0=off / 1=mem0 / 2=mem1, `dirty_epoch`) with ZERO epoch churn
 *     on steady-state same-ASID calls.
 *   - Contiguous multi-page coalescing up to 64 pages (256 KiB) via incremental
 *     `next_vpn` + `slot_idx = (slot_idx + 1) & MASK` (no per-page re-hashing).
 *   - Host batch-refill contract constant: `KWFEX_MEM1_DTLB_V2_REFILL_BATCH_PAGES = 32u`
 *     (pairs directly with `core/guestva-llvm/kwfex_dtlb_batch_refill_32p.mjs`).
 *   - Absolute fail-closed safety: write hit on `vpn | KWFEX_TLB_CODE_FLAG`
 *     returns `KWFEX_FM_ST_CODE_FLAG` (-6) immediately with ZERO mutation and
 *     ZERO JS write-slice fallback.
 */
#ifndef KWFEX_MEM1_DTLB_CORE_V2_H
#define KWFEX_MEM1_DTLB_CORE_V2_H

#include <stdint.h>
#include "../contracts/kwfex_fastmem_tlb_contract_v1.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_MEM1_DTLB_V2_MAX_COALESCE_PAGES 64u
#define KWFEX_MEM1_DTLB_V2_REFILL_BATCH_PAGES 32u
#define KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS       4u

typedef struct kwfex_mem1_dtlb_v2_victim {
  uint64_t vpn;
  uint64_t host_page;
  uint64_t epoch;
  uint64_t asid_id;
  uint8_t  valid;
  uint8_t  pad[7];
} kwfex_mem1_dtlb_v2_victim_t;

typedef struct kwfex_mem1_dtlb_v2_stats {
  uint64_t hits;
  uint64_t coalesced_pages;
  uint64_t misses;
  uint64_t code_flag_aborts;
  uint64_t unbound_calls;
  uint64_t victim_hits;
} kwfex_mem1_dtlb_v2_stats_t;

typedef struct kwfex_mem1_dtlb_core_v2 {
  uint64_t tlb_r_base;
  uint64_t tlb_w_base;
  uint64_t guest_mem_bytes;
  kwfex_mem1_dtlb_v2_stats_t stats;
  uint64_t gen_off;
  uint64_t last_gen;
  uint64_t gen_invalidations;
  uint32_t gen_mode; /* 0 = disabled, 1 = mem0, 2 = mem1 */
  uint32_t victim_rr_r;
  uint64_t asid_id;
  uint64_t asid_switches;
  uint64_t dirty_epoch;
  uint64_t range_invalidations;
  uint32_t victim_rr_w;
  uint32_t victim_pad;
  kwfex_mem1_dtlb_v2_victim_t victim_r[KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS];
  kwfex_mem1_dtlb_v2_victim_t victim_w[KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS];
} kwfex_mem1_dtlb_core_v2_t;

static inline uint64_t kwfex_mem1_dtlb_v2_validate_base(uint64_t base, uint64_t guest_mem_bytes) {
  if (base == 0u) return 0u;
  if (guest_mem_bytes < (uint64_t)KWFEX_TLB_TABLE_BYTES) return 0u;
  if (base > guest_mem_bytes) return 0u;
  if ((guest_mem_bytes - base) < (uint64_t)KWFEX_TLB_TABLE_BYTES) return 0u;
  if ((base & UINT64_C(7)) != 0u) return 0u;
  return base;
}

static inline int kwfex_mem1_dtlb_v2_is_bound(const kwfex_mem1_dtlb_core_v2_t *st) {
  return (st != 0 && st->tlb_r_base != 0u && st->tlb_w_base != 0u) ? 1 : 0;
}

static inline int kwfex_mem1_dtlb_v2_has_active_gen(const kwfex_mem1_dtlb_core_v2_t *st) {
  return (st != 0 && st->gen_mode != 0u && st->gen_off != 0u) ? 1 : 0;
}

static inline uint64_t kwfex_mem1_dtlb_v2_bump_epoch(kwfex_mem1_dtlb_core_v2_t *st) {
  if (!st) return 0u;
  st->dirty_epoch++;
  if (st->dirty_epoch == 0u) st->dirty_epoch = 1u;
  return st->dirty_epoch;
}

static inline void kwfex_mem1_dtlb_v2_reset_stats(kwfex_mem1_dtlb_core_v2_t *st) {
  if (!st) return;
  st->stats.hits = 0u;
  st->stats.coalesced_pages = 0u;
  st->stats.misses = 0u;
  st->stats.code_flag_aborts = 0u;
  st->stats.unbound_calls = 0u;
  st->stats.victim_hits = 0u;
}

static inline void kwfex_mem1_dtlb_v2_victim_insert(
    kwfex_mem1_dtlb_core_v2_t *st, uint64_t vpn, uint64_t host_page, int is_write) {
  if (!st) return;
  kwfex_mem1_dtlb_v2_victim_t *tbl = is_write ? st->victim_w : st->victim_r;
  uint32_t *rr = is_write ? &st->victim_rr_w : &st->victim_rr_r;
  for (uint32_t i = 0u; i < KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS; ++i) {
    if (tbl[i].valid && tbl[i].epoch == st->dirty_epoch && tbl[i].asid_id == st->asid_id && tbl[i].vpn == vpn) {
      tbl[i].host_page = host_page;
      return;
    }
  }
  uint32_t idx = (*rr) & (KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS - 1u);
  *rr = idx + 1u;
  tbl[idx].vpn = vpn;
  tbl[idx].host_page = host_page;
  tbl[idx].epoch = st->dirty_epoch;
  tbl[idx].asid_id = st->asid_id;
  tbl[idx].valid = 1u;
}

static inline void kwfex_mem1_dtlb_v2_victim_invalidate_vpn(
    kwfex_mem1_dtlb_core_v2_t *st, uint64_t vpn, int is_write) {
  if (!st) return;
  kwfex_mem1_dtlb_v2_victim_t *tbl = is_write ? st->victim_w : st->victim_r;
  for (uint32_t i = 0u; i < KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS; ++i) {
    if (tbl[i].valid && tbl[i].vpn == vpn) tbl[i].valid = 0u;
  }
}

/*
 * Selectively evict ONLY victim entries overlapping [va, va + len), leaving
 * unrelated hot pages (even 64 MiB-aliased ones!) warm. Falls back to full
 * `dirty_epoch++` shootdown for overflow or spans >= 1024 pages.
 * Returns number of evicted victim slots (or 0xffffffffu on full shootdown).
 */
static inline uint32_t kwfex_mem1_dtlb_v2_invalidate_range(
    kwfex_mem1_dtlb_core_v2_t *st, uint64_t va, uint64_t len) {
  if (!st || len == 0u) return 0u;
  st->range_invalidations++;
  if (va > UINT64_MAX - (len - 1u)) {
    (void)kwfex_mem1_dtlb_v2_bump_epoch(st);
    return 0xffffffffu;
  }
  uint64_t start_vpn = va >> KWFEX_TLB_PAGE_SHIFT;
  uint64_t end_vpn   = (va + (len - 1u)) >> KWFEX_TLB_PAGE_SHIFT;
  if ((end_vpn - start_vpn) >= 1024u) {
    (void)kwfex_mem1_dtlb_v2_bump_epoch(st);
    return 0xffffffffu;
  }
  uint32_t evicted = 0u;
  for (uint32_t i = 0u; i < KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS; ++i) {
    if (st->victim_r[i].valid && st->victim_r[i].vpn >= start_vpn && st->victim_r[i].vpn <= end_vpn) {
      st->victim_r[i].valid = 0u;
      evicted++;
    }
    if (st->victim_w[i].valid && st->victim_w[i].vpn >= start_vpn && st->victim_w[i].vpn <= end_vpn) {
      st->victim_w[i].valid = 0u;
      evicted++;
    }
  }
  return evicted;
}

static inline int kwfex_mem1_dtlb_v2_victim_lookup(
    kwfex_mem1_dtlb_core_v2_t *st, uint64_t vpn, int is_write, uint64_t *out_host_page) {
  if (!st || !out_host_page) return 0;
  const kwfex_mem1_dtlb_v2_victim_t *tbl = is_write ? st->victim_w : st->victim_r;
  uint64_t mem_bytes = st->guest_mem_bytes;
  for (uint32_t i = 0u; i < KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS; ++i) {
    if (tbl[i].valid && tbl[i].epoch == st->dirty_epoch &&
        tbl[i].asid_id == st->asid_id && tbl[i].vpn == vpn) {
      uint64_t hp = tbl[i].host_page;
      if (hp <= mem_bytes && (mem_bytes - hp) >= (uint64_t)KWFEX_TLB_PAGE_SIZE) {
        *out_host_page = hp;
        st->stats.victim_hits++;
        return 1;
      }
    }
  }
  return 0;
}

/* Returns 1 if caller should bump its local MRU/cache epoch, 0 on steady-state same-ASID bind. */
static inline int kwfex_mem1_dtlb_v2_bind(
    kwfex_mem1_dtlb_core_v2_t *st,
    uint64_t tlb_r_base,
    uint64_t tlb_w_base,
    uint64_t guest_mem_bytes,
    uint64_t asid_id) {
  if (!st) return 0;
  uint64_t prev_r = st->tlb_r_base;
  uint64_t prev_w = st->tlb_w_base;
  uint64_t prev_b = st->guest_mem_bytes;
  uint64_t prev_a = st->asid_id;
  uint64_t rb = kwfex_mem1_dtlb_v2_validate_base(tlb_r_base, guest_mem_bytes);
  uint64_t wb = kwfex_mem1_dtlb_v2_validate_base(tlb_w_base, guest_mem_bytes);
  st->tlb_r_base = rb;
  st->tlb_w_base = wb;
  st->guest_mem_bytes = (rb != 0u || wb != 0u) ? guest_mem_bytes : 0u;
  if (rb != prev_r || wb != prev_w || st->guest_mem_bytes != prev_b || asid_id != prev_a) {
    if (asid_id != prev_a) {
      st->asid_id = asid_id;
      st->asid_switches++;
    }
    (void)kwfex_mem1_dtlb_v2_bump_epoch(st);
    return 1;
  }
  return 0;
}

#ifdef KWFEX_MEM1_DTLB_V2_LOAD_U64
/* Returns 1 if generation changed (caller must bump MRU/cache epoch), 0 otherwise. */
static inline int kwfex_mem1_dtlb_v2_sync_gen(kwfex_mem1_dtlb_core_v2_t *st) {
  if (!st || st->gen_mode == 0u || st->gen_off == 0u) return 0;
  uint64_t cur = 0u;
  if (st->gen_mode == 1u) {
    if (st->guest_mem_bytes < 8u || st->gen_off > st->guest_mem_bytes - 8u) return 0;
    cur = KWFEX_MEM1_DTLB_V2_LOAD_U64(st->gen_off);
  } else if (st->gen_mode == 2u) {
    cur = *(const uint64_t *)(uintptr_t)st->gen_off;
  } else {
    return 0;
  }
  if (cur != st->last_gen) {
    st->last_gen = cur;
    st->gen_invalidations++;
    (void)kwfex_mem1_dtlb_v2_bump_epoch(st);
    return 1;
  }
  return 0;
}

/* Returns 1 if caller should bump MRU/cache epoch, 0 on steady-state same-(gen,mode,asid). */
static inline int kwfex_mem1_dtlb_v2_bind_gen(
    kwfex_mem1_dtlb_core_v2_t *st,
    uint64_t gen_off,
    uint32_t mode,
    uint64_t asid_id) {
  if (!st) return 0;
  int asid_changed = (asid_id != st->asid_id);
  if (asid_changed) {
    st->asid_id = asid_id;
    st->asid_switches++;
  }
  if (!asid_changed && mode == st->gen_mode && gen_off == st->gen_off) {
    return kwfex_mem1_dtlb_v2_sync_gen(st);
  }
  if (mode == 0u || gen_off == 0u || (gen_off & UINT64_C(7)) != 0u) {
    st->gen_mode = 0u;
    st->gen_off = 0u;
    st->last_gen = 0u;
    (void)kwfex_mem1_dtlb_v2_bump_epoch(st);
    return 1;
  }
  if (mode == 1u) {
    if (st->guest_mem_bytes < 8u || gen_off > st->guest_mem_bytes - 8u) {
      st->gen_mode = 0u;
      st->gen_off = 0u;
      if (asid_changed) { (void)kwfex_mem1_dtlb_v2_bump_epoch(st); return 1; }
      return 0;
    }
    st->gen_mode = 1u;
    st->gen_off = gen_off;
    st->last_gen = KWFEX_MEM1_DTLB_V2_LOAD_U64(gen_off);
  } else if (mode == 2u) {
    st->gen_mode = 2u;
    st->gen_off = gen_off;
    st->last_gen = *(const uint64_t *)(uintptr_t)gen_off;
  } else {
    st->gen_mode = 0u;
    st->gen_off = 0u;
    if (asid_changed) { (void)kwfex_mem1_dtlb_v2_bump_epoch(st); return 1; }
    return 0;
  }
  (void)kwfex_mem1_dtlb_v2_bump_epoch(st);
  return 1;
}

/*
 * Direct zero-call_indirect DTLB lookup with up to 64-page (256 KiB) coalescing.
 * Returns >0 validated byte span, -6 on CODE_FLAG write, 0 on miss/unbound/OOB.
 */
static inline int32_t kwfex_mem1_dtlb_v2_lookup_span_direct(
    kwfex_mem1_dtlb_core_v2_t *st,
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
  uint64_t slot_idx  = vpn & (uint64_t)KWFEX_TLB_INDEX_MASK;
  uint64_t entry_off = tlb_base + (slot_idx << 4u);
  uint64_t tag       = KWFEX_MEM1_DTLB_V2_LOAD_U64(entry_off);
  if (is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)) {
    kwfex_mem1_dtlb_v2_victim_invalidate_vpn(st, vpn, 1);
    (void)kwfex_mem1_dtlb_v2_bump_epoch(st);
    st->stats.code_flag_aborts++;
    return KWFEX_FM_ST_CODE_FLAG;
  }
  if (tag != vpn) {
    uint64_t vhp = 0u;
    if (kwfex_mem1_dtlb_v2_victim_lookup(st, vpn, is_write, &vhp)) {
      *out_off = vhp + page_off;
      uint32_t max_len = (uint32_t)req_bytes;
      uint32_t avail = (uint32_t)KWFEX_TLB_PAGE_SIZE - (uint32_t)page_off;
      return (int32_t)(avail < max_len ? avail : max_len);
    }
    st->stats.misses++;
    return 0;
  }
  uint64_t add       = KWFEX_MEM1_DTLB_V2_LOAD_U64(entry_off + 8u);
  uint64_t host_page = page_base + add;
  if (host_page > mem_bytes || (mem_bytes - host_page) < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
    st->stats.misses++;
    return 0;
  }
  st->stats.hits++;
  kwfex_mem1_dtlb_v2_victim_insert(st, vpn, host_page, is_write);
  *out_off = host_page + page_off;

  uint32_t max_len = (uint32_t)req_bytes;
  uint32_t got = (uint32_t)KWFEX_TLB_PAGE_SIZE - (uint32_t)page_off;
  if (got >= max_len) return (int32_t)max_len;

  uint64_t cur_page_base = page_base;
  uint64_t exp_host_page = host_page;
  uint64_t next_vpn = vpn;
  uint32_t pages_merged = 1u;
  while (got < max_len && pages_merged < KWFEX_MEM1_DTLB_V2_MAX_COALESCE_PAGES) {
    if (cur_page_base > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    if (exp_host_page > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    uint64_t next_page_base = cur_page_base + (uint64_t)KWFEX_TLB_PAGE_SIZE;
    uint64_t next_exp_host  = exp_host_page + (uint64_t)KWFEX_TLB_PAGE_SIZE;
    if (next_exp_host > mem_bytes || (mem_bytes - next_exp_host) < (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    next_vpn++;
    slot_idx = (slot_idx + 1u) & (uint64_t)KWFEX_TLB_INDEX_MASK;
    uint64_t next_entry = tlb_base + (slot_idx << 4u);
    uint64_t next_tag   = KWFEX_MEM1_DTLB_V2_LOAD_U64(next_entry);
    if (next_tag != next_vpn) break;
    uint64_t next_add   = KWFEX_MEM1_DTLB_V2_LOAD_U64(next_entry + 8u);
    if ((next_page_base + next_add) != next_exp_host) break;
    st->stats.coalesced_pages++;
    got += (uint32_t)KWFEX_TLB_PAGE_SIZE;
    cur_page_base = next_page_base;
    exp_host_page = next_exp_host;
    pages_merged++;
  }
  return (int32_t)(got < max_len ? got : max_len);
}

/* Returns 0 OK, -6 CODE_FLAG write, 1 FALLBACK. */
static inline int32_t kwfex_mem1_dtlb_v2_preflight_span_direct(
    kwfex_mem1_dtlb_core_v2_t *st,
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
  uint64_t p = va & ~KWFEX_TLB_PAGE_MASK;
  uint64_t end_page = (va + span_last) & ~KWFEX_TLB_PAGE_MASK;
  uint64_t vpn = p >> KWFEX_TLB_PAGE_SHIFT;
  uint64_t slot_idx = vpn & (uint64_t)KWFEX_TLB_INDEX_MASK;
  for (;;) {
    uint64_t entry_off = tlb_base + (slot_idx << 4u);
    uint64_t tag = KWFEX_MEM1_DTLB_V2_LOAD_U64(entry_off);
    if (is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)) {
      kwfex_mem1_dtlb_v2_victim_invalidate_vpn(st, vpn, 1);
      (void)kwfex_mem1_dtlb_v2_bump_epoch(st);
      st->stats.code_flag_aborts++;
      return KWFEX_FM_ST_CODE_FLAG;
    }
    if (tag != vpn) {
      uint64_t vhp = 0u;
      if (!kwfex_mem1_dtlb_v2_victim_lookup(st, vpn, is_write, &vhp)) {
        st->stats.misses++;
        return KWFEX_FM_ST_FALLBACK;
      }
      if (p == end_page) break;
      if (p > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) {
        st->stats.misses++;
        return KWFEX_FM_ST_FALLBACK;
      }
      p += (uint64_t)KWFEX_TLB_PAGE_SIZE;
      vpn++;
      slot_idx = (slot_idx + 1u) & (uint64_t)KWFEX_TLB_INDEX_MASK;
      continue;
    }
    uint64_t add = KWFEX_MEM1_DTLB_V2_LOAD_U64(entry_off + 8u);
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
    vpn++;
    slot_idx = (slot_idx + 1u) & (uint64_t)KWFEX_TLB_INDEX_MASK;
  }
  return KWFEX_FM_ST_OK;
}
#endif

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_MEM1_DTLB_CORE_V2_H */
