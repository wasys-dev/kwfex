/* SPDX-License-Identifier: MIT
 *
 * Shared pure-C99/C++20 In-Wasm Direct C2 ABI 10 DTLB Lookup for zero-copy
 * multi-memory (`mem0` = kwfex_guest_mem.memory) coarse pipelines:
 *   KBT1_MEM1, KTX1_MEM1, KAD1_MEM1.
 *
 * Adds ZERO Wasm imports (reuses stripped/inlined `kwfex_mem1_raw.load_u64`
 * -> `i64.load mem0 align=0 off=0`, opcode [0x29, 0x00, 0x00]).
 *
 * Exact C2 #118 ABI 10 layout (verified against kwfex_inline_layout_value_v1):
 *   - 16,384 entries x 16 bytes per table (read table & write table)
 *   - tag @ +0 (u64): equals `vpn` on hit, `vpn | (1ULL<<63)` on CODE_PAGE
 *   - add @ +8 (u64): `host_page_off = (uint64_t)(page_base + add)` (mod 2^64)
 *
 * Safety invariants:
 *   - `tlb_r_base == 0` or `tlb_w_base == 0` => unbound (100% host fallback).
 *   - Write to `tag == (vpn | CODE_FLAG)` => returns -6 IMMEDIATELY (zero writes).
 *   - Any miss / INVALID_TAG / RO / COW / OOB => returns 0 (host fallback).
 */
#ifndef KWFEX_MEM1_INLINE_DTLB_H
#define KWFEX_MEM1_INLINE_DTLB_H

#include <stdint.h>

#define KWFEX_C2_DTLB_ENTRIES     16384ull
#define KWFEX_C2_DTLB_MASK        16383ull
#define KWFEX_C2_DTLB_TABLE_BYTES (KWFEX_C2_DTLB_ENTRIES * 16ull)
#define KWFEX_C2_DTLB_CODE_FLAG   (1ull << 63u)
#define KWFEX_C2_DTLB_MAX_COALESCE_PAGES 64u
#define KWFEX_C2_DTLB_MAX_SLICE          (KWFEX_C2_DTLB_MAX_COALESCE_PAGES * 4096u)
#define KWFEX_C2_DTLB_ST_CODE            (-6)
#define KWFEX_C2_DTLB_VICTIM_SLOTS       4u

struct kwfex_dtlb_victim_slot {
  uint64_t vpn;
  uint64_t host_page;
  uint64_t asid_id;
  uint32_t epoch;
  uint32_t is_write;
};

struct kwfex_inline_dtlb_state {
  uint64_t tlb_r_base;
  uint64_t tlb_w_base;
  uint64_t guest_mem_bytes;
  uint64_t gen_off;
  uint64_t last_gen;
  uint32_t gen_reloads;
  /* Append-only Stage Q/R fields (matches #126 kwfex_mem1_dtlb_core_v2.h): */
  uint64_t asid_id;
  uint32_t asid_switches;
  uint32_t dirty_epoch;
  uint32_t victim_next;
  uint32_t victim_pad;
  struct kwfex_dtlb_victim_slot victim[KWFEX_C2_DTLB_VICTIM_SLOTS];
};

#ifdef __cplusplus
extern "C" {
#endif

/* Stripped & inlined by patch_kbt1_mem1.mjs / common/patch_mem1.mjs -> i64.load mem0. */
__attribute__((import_module("kwfex_mem1_raw"), import_name("load_u64")))
uint64_t m1_load_u64(uint64_t guest_off);

#ifdef __cplusplus
}
#endif

static inline int kwfex_dtlb_valid_table(uint64_t base, uint64_t guest_mem_bytes) {
  return (base != 0u) &&
         ((base & 7ull) == 0u) &&
         (base <= guest_mem_bytes) &&
         ((guest_mem_bytes - base) >= KWFEX_C2_DTLB_TABLE_BYTES);
}

static inline void kwfex_dtlb_clear_victim(struct kwfex_inline_dtlb_state *st) {
  for (uint32_t i = 0u; i < KWFEX_C2_DTLB_VICTIM_SLOTS; ++i) {
    st->victim[i].epoch = 0u;
    st->victim[i].vpn = 0u;
    st->victim[i].host_page = 0u;
  }
  st->victim_next = 0u;
}

static inline void kwfex_dtlb_bump_epoch(struct kwfex_inline_dtlb_state *st) {
  if (!st) return;
  st->dirty_epoch++;
  if (st->dirty_epoch == 0u) st->dirty_epoch = 1u;
  kwfex_dtlb_clear_victim(st);
}

static inline int kwfex_dtlb_is_bound(const struct kwfex_inline_dtlb_state *st) {
  return st != 0 && st->tlb_r_base != 0u && st->tlb_w_base != 0u;
}

static inline int kwfex_dtlb_has_active_gen(const struct kwfex_inline_dtlb_state *st) {
  return kwfex_dtlb_is_bound(st) && st->gen_off != 0u;
}

static inline void kwfex_dtlb_cache_reset(struct kwfex_inline_dtlb_state *st) {
  kwfex_dtlb_bump_epoch(st);
}

/* Writes [asid_id, asid_switches, gen_reloads] (3 x u64 LE, 24 B) to out_ptr in private mem1. */
static inline void kwfex_dtlb_write_asid_info(
    const struct kwfex_inline_dtlb_state *st,
    uint64_t out_ptr) {
  if (out_ptr == 0u) return;
  uint64_t *p = (uint64_t *)(uintptr_t)out_ptr;
  p[0] = st->asid_id;
  p[1] = (uint64_t)st->asid_switches;
  p[2] = (uint64_t)st->gen_reloads;
}

/* Selectively evicts ONLY victim-cache entries overlapping [va, va+len),
 * leaving unrelated hot 64 MiB-aliased surfaces warm. For >=1025 pages
 * (vpn_hi - vpn_lo >= 1024), performs O(1) dirty_epoch shootdown and returns
 * 0xffffffffu (exact #126 CORE_V2_HDR boundary parity). */
static inline uint32_t kwfex_dtlb_invalidate_range(
    struct kwfex_inline_dtlb_state *st,
    uint64_t va,
    uint64_t len) {
  if (len == 0u) return 0u;
  const uint64_t end = va + len;
  if (end < va) {
    kwfex_dtlb_bump_epoch(st);
    return KWFEX_C2_DTLB_VICTIM_SLOTS;
  }
  const uint64_t vpn_lo = va >> 12u;
  const uint64_t vpn_hi = (end - 1ull) >> 12u;
  if (vpn_hi - vpn_lo >= 1024ull) {
    kwfex_dtlb_bump_epoch(st);
    return 0xffffffffu;
  }
  uint32_t evicted = 0u;
  for (uint32_t i = 0u; i < KWFEX_C2_DTLB_VICTIM_SLOTS; ++i) {
    if (st->victim[i].epoch != 0u &&
        st->victim[i].vpn >= vpn_lo &&
        st->victim[i].vpn <= vpn_hi) {
      st->victim[i].epoch = 0u;
      st->victim[i].vpn = 0u;
      st->victim[i].host_page = 0u;
      evicted++;
    }
  }
  return evicted;
}

static inline void kwfex_dtlb_victim_insert(
    struct kwfex_inline_dtlb_state *st,
    uint64_t page_base,
    uint64_t host_page,
    int is_write) {
  if (st->dirty_epoch == 0u) st->dirty_epoch = 1u;
  if (st->guest_mem_bytes < 4096ull ||
      host_page > st->guest_mem_bytes ||
      st->guest_mem_bytes - host_page < 4096ull) {
    return;
  }
  const uint64_t vpn = page_base >> 12u;
  const uint32_t wr = is_write ? 1u : 0u;
  for (uint32_t i = 0u; i < KWFEX_C2_DTLB_VICTIM_SLOTS; ++i) {
    if (st->victim[i].epoch == st->dirty_epoch &&
        st->victim[i].asid_id == st->asid_id &&
        st->victim[i].vpn == vpn &&
        st->victim[i].is_write == wr) {
      st->victim[i].host_page = host_page;
      return;
    }
  }
  const uint32_t idx = st->victim_next & (KWFEX_C2_DTLB_VICTIM_SLOTS - 1u);
  st->victim_next = (idx + 1u) & (KWFEX_C2_DTLB_VICTIM_SLOTS - 1u);
  st->victim[idx].vpn = vpn;
  st->victim[idx].host_page = host_page;
  st->victim[idx].asid_id = st->asid_id;
  st->victim[idx].epoch = st->dirty_epoch;
  st->victim[idx].is_write = wr;
}

static inline int kwfex_dtlb_victim_lookup(
    const struct kwfex_inline_dtlb_state *st,
    uint64_t vpn,
    int is_write,
    uint64_t *out_host_page) {
  if (st->dirty_epoch == 0u || st->tlb_r_base == 0u || st->guest_mem_bytes < 4096ull) return 0;
  const uint32_t wr = is_write ? 1u : 0u;
  for (uint32_t i = 0u; i < KWFEX_C2_DTLB_VICTIM_SLOTS; ++i) {
    const struct kwfex_dtlb_victim_slot *v = &st->victim[i];
    if (v->epoch == st->dirty_epoch &&
        v->asid_id == st->asid_id &&
        v->vpn == vpn &&
        v->is_write == wr &&
        v->host_page <= st->guest_mem_bytes &&
        st->guest_mem_bytes - v->host_page >= 4096ull) {
      *out_host_page = v->host_page;
      return 1;
    }
  }
  return 0;
}

static inline void kwfex_dtlb_bind(
    struct kwfex_inline_dtlb_state *st,
    uint64_t tlb_r_base,
    uint64_t tlb_w_base,
    uint64_t guest_mem_bytes) {
  const int r_ok = kwfex_dtlb_valid_table(tlb_r_base, guest_mem_bytes);
  const int w_ok = kwfex_dtlb_valid_table(tlb_w_base, guest_mem_bytes);
  const uint64_t new_r = r_ok ? tlb_r_base : 0u;
  const uint64_t new_w = w_ok ? tlb_w_base : 0u;
  const uint64_t new_m = (r_ok || w_ok) ? guest_mem_bytes : 0u;
  if (new_r != st->tlb_r_base || new_w != st->tlb_w_base || new_m != st->guest_mem_bytes) {
    kwfex_dtlb_bump_epoch(st);
  }
  st->tlb_r_base = new_r;
  st->tlb_w_base = new_w;
  st->guest_mem_bytes = new_m;
  if (st->dirty_epoch == 0u) st->dirty_epoch = 1u;
}

/* Optional O(1) host generation-word binding (matches #126 contract):
 * gen_off == 0 disables generation polling. */
static inline void kwfex_dtlb_bind_gen(
    struct kwfex_inline_dtlb_state *st,
    uint64_t gen_off,
    uint64_t guest_mem_bytes) {
  const uint64_t lim = st->guest_mem_bytes;
  if (gen_off != 0u &&
      (gen_off & 7ull) == 0u &&
      lim >= 8ull &&
      gen_off <= lim - 8ull &&
      guest_mem_bytes <= lim &&
      (guest_mem_bytes == 0u || (gen_off <= guest_mem_bytes && (guest_mem_bytes - gen_off) >= 8ull))) {
    st->gen_off = gen_off;
    st->last_gen = m1_load_u64(gen_off);
  } else {
    st->gen_off = 0u;
    st->last_gen = 0u;
  }
}

/* Append-only v2 bind with ASID tracking: bumps asid_switches & dirty_epoch
 * ONLY when asid_id changes (zero churn on steady-state same-ASID calls). */
static inline void kwfex_dtlb_bind_v2(
    struct kwfex_inline_dtlb_state *st,
    uint64_t tlb_r_base,
    uint64_t tlb_w_base,
    uint64_t guest_mem_bytes,
    uint64_t asid_id) {
  const uint32_t ep_before = st->dirty_epoch;
  kwfex_dtlb_bind(st, tlb_r_base, tlb_w_base, guest_mem_bytes);
  if (asid_id != st->asid_id) {
    st->asid_id = asid_id;
    st->asid_switches++;
    if (st->dirty_epoch == ep_before) kwfex_dtlb_bump_epoch(st);
  }
}

/* Returns 1 if host bumped the generation word since last observation. */
static inline int kwfex_dtlb_check_gen(struct kwfex_inline_dtlb_state *st) {
  if (st->gen_off == 0u) return 0;
  const uint64_t cur = m1_load_u64(st->gen_off);
  if (cur != st->last_gen) {
    st->last_gen = cur;
    st->gen_reloads++;
    kwfex_dtlb_bump_epoch(st);
    return 1;
  }
  return 0;
}

/* Append-only v2 gen bind with ASID awareness (zero churn if unchanged).
 * Arg 2 accepts EITHER explicit guest_mem_bytes (>= 8) OR #126 mode flag (1 = enable
 * using st->guest_mem_bytes, 0 = disable). Same-(gen_off, eff_bytes, asid) immediately
 * polls live gen word so gen_reloads/dirty_epoch stay synced (CORE_V2 parity). */
static inline void kwfex_dtlb_bind_gen_v2(
    struct kwfex_inline_dtlb_state *st,
    uint64_t gen_off,
    uint64_t guest_mem_bytes_or_mode,
    uint64_t asid_id) {
  const uint64_t prev_gen = st->last_gen;
  const uint64_t prev_off = st->gen_off;
  const uint64_t eff_bytes = (guest_mem_bytes_or_mode == 1u)
      ? st->guest_mem_bytes
      : guest_mem_bytes_or_mode;
  const uint64_t eff_off = (guest_mem_bytes_or_mode == 0u) ? 0u : gen_off;
  if (asid_id == st->asid_id &&
      eff_off != 0u &&
      eff_off == prev_off &&
      eff_bytes == st->guest_mem_bytes) {
    (void)kwfex_dtlb_check_gen(st);
    return;
  }
  kwfex_dtlb_bind_gen(st, eff_off, eff_bytes);
  if (asid_id != st->asid_id) {
    st->asid_id = asid_id;
    st->asid_switches++;
    kwfex_dtlb_bump_epoch(st);
  } else if (st->gen_off != prev_off || st->last_gen != prev_gen) {
    kwfex_dtlb_bump_epoch(st);
  }
}

/* Resolves one 4 KiB guest page directly via C2 ABI 10 DTLB in mem0,
 * with 4-slot epoch+ASID-tagged victim cache fallback for 64 MiB slot aliases.
 * Returns:  1 = hit (*out_host_page valid, >=4096 bytes in bounds)
 *          -6 = write to CODE_FLAG page (fail closed immediately!)
 *           0 = miss / unbound / INVALID_TAG / RO / COW / OOB (host fallback) */
static inline int32_t kwfex_dtlb_lookup_page(
    const struct kwfex_inline_dtlb_state *st,
    uint64_t page_base,
    int is_write,
    uint64_t *out_host_page) {
  const uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  if (tlb_base == 0u || st->guest_mem_bytes < 4096ull) return 0;
  const uint64_t vpn = page_base >> 12u;
  const uint64_t entry_off = tlb_base + ((vpn & KWFEX_C2_DTLB_MASK) << 4u);
  if (entry_off < tlb_base ||
      entry_off > st->guest_mem_bytes ||
      st->guest_mem_bytes - entry_off < 16ull) {
    return 0;
  }
  const uint64_t tag = m1_load_u64(entry_off);
  if (is_write && tag == (vpn | KWFEX_C2_DTLB_CODE_FLAG)) {
    return KWFEX_C2_DTLB_ST_CODE;
  }
  if (tag == vpn) {
    const uint64_t add = m1_load_u64(entry_off + 8u);
    const uint64_t host_page = page_base + add;
    if (host_page > st->guest_mem_bytes || st->guest_mem_bytes - host_page < 4096ull) {
      return 0;
    }
    *out_host_page = host_page;
    return 1;
  }
  return kwfex_dtlb_victim_lookup(st, vpn, is_write, out_host_page);
}

/* Resolves and coalesces up to 64 contiguous DTLB-backed physical pages
 * (256 KiB) using incremental slot_idx = (slot_idx + 1) & MASK (zero per-page
 * shift/mask re-hash). Returns >0 (byte count), -6 (CODE_FLAG write), or 0. */
static inline int32_t kwfex_dtlb_resolve_slice(
    const struct kwfex_inline_dtlb_state *st,
    uint64_t va,
    int32_t max_bytes,
    int is_write,
    uint64_t *out_off) {
  if (max_bytes <= 0) return 0;
  const uint32_t n_max = (uint32_t)max_bytes > KWFEX_C2_DTLB_MAX_SLICE
      ? KWFEX_C2_DTLB_MAX_SLICE : (uint32_t)max_bytes;
  const uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  const uint64_t mem_lim = st->guest_mem_bytes;
  if (tlb_base == 0u || mem_lim < 4096ull) return 0;
  const uint64_t page_base0 = va & ~4095ull;
  const uint32_t page_off0 = (uint32_t)(va & 4095ull);
  uint64_t host_page0 = 0u;
  const int32_t first = kwfex_dtlb_lookup_page(st, page_base0, is_write, &host_page0);
  if (first != 1) return first; /* -6 or 0 */

  *out_off = host_page0 + (uint64_t)page_off0;
  uint32_t total = 4096u - page_off0;
  if (total >= n_max) return (int32_t)n_max;

  const uint64_t vpn0 = page_base0 >> 12u;
  uint64_t next_vpn = vpn0 + 1ull;
  uint64_t slot_idx = (vpn0 + 1ull) & KWFEX_C2_DTLB_MASK;
  uint64_t expected_host = host_page0 + 4096ull;
  uint32_t pages = 1u;
  while (total < n_max && pages < KWFEX_C2_DTLB_MAX_COALESCE_PAGES && next_vpn != 0u) {
    const uint64_t entry_off = tlb_base + (slot_idx << 4u);
    if (entry_off < tlb_base || entry_off > mem_lim || mem_lim - entry_off < 16ull) break;
    const uint64_t tag = m1_load_u64(entry_off);
    if (tag != next_vpn) break;
    const uint64_t next_host = (next_vpn << 12u) + m1_load_u64(entry_off + 8u);
    if (next_host != expected_host || next_host > mem_lim || mem_lim - next_host < 4096ull) break;
    const uint32_t rem = n_max - total;
    total += (rem < 4096u) ? rem : 4096u;
    next_vpn++;
    slot_idx = (slot_idx + 1ull) & KWFEX_C2_DTLB_MASK;
    expected_host += 4096ull;
    pages++;
  }
  return (int32_t)total;
}

/* Preflights [va, va+len) entirely in mem0 DTLB using incremental slot stepping.
 * Returns:  1 = ALL pages authorized (0 JS host calls!)
 *          -6 = write hits CODE_FLAG page (fail closed immediately!)
 *           0 = unbound / overflow / any miss (fall back to host preflight). */
static inline int32_t kwfex_dtlb_preflight_span(
    const struct kwfex_inline_dtlb_state *st,
    uint64_t va,
    uint64_t len,
    int is_write) {
  const uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  const uint64_t mem_lim = st->guest_mem_bytes;
  if (tlb_base == 0u || mem_lim < 4096ull) return 0;
  if (len == 0u) return 1;
  const uint64_t end = va + len;
  if (end < va) return 0;
  uint64_t vpn = va >> 12u;
  const uint64_t vpn_last = (end - 1ull) >> 12u;
  uint64_t slot_idx = vpn & KWFEX_C2_DTLB_MASK;
  for (;;) {
    const uint64_t entry_off = tlb_base + (slot_idx << 4u);
    if (entry_off < tlb_base || entry_off > mem_lim || mem_lim - entry_off < 16ull) return 0;
    const uint64_t tag = m1_load_u64(entry_off);
    if (is_write && tag == (vpn | KWFEX_C2_DTLB_CODE_FLAG)) return KWFEX_C2_DTLB_ST_CODE;
    if (tag == vpn) {
      const uint64_t host_page = (vpn << 12u) + m1_load_u64(entry_off + 8u);
      if (host_page > mem_lim || mem_lim - host_page < 4096ull) return 0;
    } else {
      uint64_t v_hp = 0u;
      if (!kwfex_dtlb_victim_lookup(st, vpn, is_write, &v_hp)) return 0;
    }
    if (vpn == vpn_last) break;
    vpn++;
    slot_idx = (slot_idx + 1ull) & KWFEX_C2_DTLB_MASK;
  }
  return 1;
}

/* Checks BOTH read & write C2 DTLB tables in a single pass per 4 KiB page
 * using incremental slot_idx stepping + 4-slot victim fallback. */
static inline int32_t kwfex_dtlb_preflight_rw_span(
    const struct kwfex_inline_dtlb_state *st,
    uint64_t va,
    uint64_t len) {
  if (st->tlb_r_base == 0u || st->tlb_w_base == 0u || st->guest_mem_bytes < 4096ull) return 0;
  if (len == 0u) return 1;
  const uint64_t end = va + len;
  if (end < va) return 0;
  uint64_t vpn = va >> 12u;
  const uint64_t vpn_last = (end - 1ull) >> 12u;
  uint64_t slot_idx = vpn & KWFEX_C2_DTLB_MASK;
  const uint64_t r_base = st->tlb_r_base;
  const uint64_t w_base = st->tlb_w_base;
  const uint64_t mem_lim = st->guest_mem_bytes;
  for (;;) {
    const uint64_t slot_off = slot_idx << 4u;
    const uint64_t r_ent = r_base + slot_off;
    const uint64_t w_ent = w_base + slot_off;
    if (r_ent < r_base || r_ent > mem_lim || mem_lim - r_ent < 16ull ||
        w_ent < w_base || w_ent > mem_lim || mem_lim - w_ent < 16ull) {
      return 0;
    }
    const uint64_t p = vpn << 12u;
    const uint64_t w_tag = m1_load_u64(w_ent);
    if (w_tag == (vpn | KWFEX_C2_DTLB_CODE_FLAG)) return KWFEX_C2_DTLB_ST_CODE;
    if (w_tag == vpn) {
      const uint64_t w_hp = p + m1_load_u64(w_ent + 8u);
      if (w_hp > mem_lim || mem_lim - w_hp < 4096ull) return 0;
    } else {
      uint64_t v_hp = 0u;
      if (!kwfex_dtlb_victim_lookup(st, vpn, 1, &v_hp)) return 0;
    }
    const uint64_t r_tag = m1_load_u64(r_ent);
    if (r_tag == vpn) {
      const uint64_t r_hp = p + m1_load_u64(r_ent + 8u);
      if (r_hp > mem_lim || mem_lim - r_hp < 4096ull) return 0;
    } else {
      uint64_t v_hp = 0u;
      if (!kwfex_dtlb_victim_lookup(st, vpn, 0, &v_hp)) return 0;
    }
    if (vpn == vpn_last) break;
    vpn++;
    slot_idx = (slot_idx + 1ull) & KWFEX_C2_DTLB_MASK;
  }
  return 1;
}

#endif /* KWFEX_MEM1_INLINE_DTLB_H */
