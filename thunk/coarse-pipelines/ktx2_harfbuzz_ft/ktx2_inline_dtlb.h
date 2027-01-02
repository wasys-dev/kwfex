/* SPDX-License-Identifier: MIT
 *
 * In-Wasm Direct C2 ABI 10 DTLB Lookup for KTX2-MEM1 (mem0 = kwfex_guest_mem.memory).
 *
 * Reuses existing `kwfex_mem1_raw.load_u32` (already stripped & inlined by
 * common/patch_mem1.mjs -> `i32.load mem0 align=0 off=0`) so ZERO changes to
 * common/patch_mem1.mjs and ZERO extra Wasm imports are required (exact 5 imports!).
 *
 * Exact C2 #118 ABI 10 layout (little-endian):
 *   - 16,384 entries x 16 bytes per table (read table & write table)
 *   - tag @ +0 (u64): equals `vpn` on hit, `vpn | (1ULL<<63)` on CODE_PAGE
 *   - add @ +8 (u64): `host_page_off = (uint64_t)(page_base + add)` (mod 2^64)
 *
 * Safety invariants:
 *   - `tlb_r_base == 0` or `tlb_w_base == 0` => unbound (100% host fallback).
 *   - Write to `tag == (vpn | CODE_FLAG)` => returns -6 IMMEDIATELY (0 writes, 0 JS calls).
 *   - Any miss / INVALID_TAG / RO / COW / OOB => returns 0 (host fallback).
 */
#ifndef KWFEX_KTX2_INLINE_DTLB_H
#define KWFEX_KTX2_INLINE_DTLB_H

#include <stdint.h>

#define KTX2_DTLB_ENTRIES     16384ull
#define KTX2_DTLB_MASK        16383ull
#define KTX2_DTLB_TABLE_BYTES (KTX2_DTLB_ENTRIES * 16ull)
#define KTX2_DTLB_CODE_FLAG   (1ull << 63u)
#define KTX2_DTLB_MAX_COALESCE_PAGES 64u
#define KTX2_DTLB_MAX_SLICE   (KTX2_DTLB_MAX_COALESCE_PAGES * 4096u) /* 256 KiB */
#define KTX2_DTLB_ST_CODE     (-6)

struct ktx2_inline_dtlb_state {
  uint64_t tlb_r_base;
  uint64_t tlb_w_base;
  uint64_t guest_mem_bytes;
  uint64_t gen_off;
  uint64_t last_gen;
  uint64_t gen_invalidations;
  uint32_t gen_mode; /* 0=off, 1=mem0, 2=mem1 */
  uint32_t hits;
  uint32_t misses;
  uint32_t code_aborts;
  /* Append-only v2 multi-ASID & dirty-epoch fields (backwards-compatible): */
  uint32_t asid_id;
  uint32_t asid_switches;
  uint32_t dirty_epoch;
};

static inline uint64_t ktx2_dtlb_load_u64_le(uint64_t off, uint32_t (*rd32)(uint64_t)) {
  const uint64_t lo = (uint64_t)rd32(off);
  const uint64_t hi = (uint64_t)rd32(off + 4ull);
  return lo | (hi << 32u);
}

static inline int ktx2_dtlb_valid_table(uint64_t base, uint64_t guest_mem_bytes) {
  return (base != 0u) &&
         ((base & 7ull) == 0u) &&
         (base <= guest_mem_bytes) &&
         ((guest_mem_bytes - base) >= KTX2_DTLB_TABLE_BYTES);
}

static inline void ktx2_dtlb_bind_gen(
    struct ktx2_inline_dtlb_state *st,
    uint64_t gen_off,
    uint32_t mode,
    uint32_t (*rd32)(uint64_t)) {
  if (mode == 0u || gen_off == 0u || (gen_off & 7ull) != 0u) {
    st->gen_mode = 0u;
    st->gen_off = 0u;
    st->last_gen = 0u;
    return;
  }
  if (mode == 1u) {
    if (st->guest_mem_bytes < 8ull || gen_off > st->guest_mem_bytes - 8ull) {
      st->gen_mode = 0u;
      st->gen_off = 0u;
      return;
    }
    st->gen_mode = 1u;
    st->gen_off = gen_off;
    st->last_gen = ktx2_dtlb_load_u64_le(gen_off, rd32);
  } else if (mode == 2u) {
    st->gen_mode = 2u;
    st->gen_off = gen_off;
    st->last_gen = *(const uint64_t *)(uintptr_t)gen_off;
  } else {
    st->gen_mode = 0u;
    st->gen_off = 0u;
    return;
  }
  st->gen_invalidations = 0u;
}

/* Returns 1 if the bound generation word changed (caller should bump cache epoch). */
static inline int ktx2_dtlb_poll_gen(
    struct ktx2_inline_dtlb_state *st,
    uint32_t (*rd32)(uint64_t)) {
  if (st->gen_mode == 0u || st->gen_off == 0u) return 0;
  const uint64_t cur = (st->gen_mode == 1u)
      ? ktx2_dtlb_load_u64_le(st->gen_off, rd32)
      : *(const uint64_t *)(uintptr_t)st->gen_off;
  if (cur != st->last_gen) {
    st->last_gen = cur;
    st->gen_invalidations++;
    st->dirty_epoch++;
    return 1;
  }
  return 0;
}

static inline int ktx2_dtlb_bind_v2(
    struct ktx2_inline_dtlb_state *st,
    uint64_t tlb_r_base,
    uint64_t tlb_w_base,
    uint64_t guest_mem_bytes,
    uint32_t asid_id) {
  const int r_ok = ktx2_dtlb_valid_table(tlb_r_base, guest_mem_bytes);
  const int w_ok = ktx2_dtlb_valid_table(tlb_w_base, guest_mem_bytes);
  const int asid_changed = (asid_id != st->asid_id);
  const int table_changed = (st->tlb_r_base != (r_ok ? tlb_r_base : 0u)) ||
                            (st->tlb_w_base != (w_ok ? tlb_w_base : 0u));
  st->tlb_r_base = r_ok ? tlb_r_base : 0u;
  st->tlb_w_base = w_ok ? tlb_w_base : 0u;
  st->guest_mem_bytes = (r_ok || w_ok) ? guest_mem_bytes : 0u;
  if (asid_changed) {
    st->asid_id = asid_id;
    st->asid_switches++;
  }
  if (asid_changed || table_changed) {
    st->dirty_epoch++;
    return 1;
  }
  return 0;
}

static inline int ktx2_dtlb_bind_gen_v2(
    struct ktx2_inline_dtlb_state *st,
    uint64_t gen_off,
    uint32_t mode,
    uint32_t asid_id,
    uint32_t (*rd32)(uint64_t)) {
  const int asid_changed = (asid_id != st->asid_id);
  if (asid_changed) {
    st->asid_id = asid_id;
    st->asid_switches++;
    st->dirty_epoch++;
  }
  if (!asid_changed && st->gen_mode == mode && st->gen_off == gen_off) {
    return ktx2_dtlb_poll_gen(st, rd32);
  }
  ktx2_dtlb_bind_gen(st, gen_off, mode, rd32);
  return asid_changed ? 1 : 0;
}

static inline void ktx2_dtlb_bind(
    struct ktx2_inline_dtlb_state *st,
    uint64_t tlb_r_base,
    uint64_t tlb_w_base,
    uint64_t guest_mem_bytes) {
  const int r_ok = ktx2_dtlb_valid_table(tlb_r_base, guest_mem_bytes);
  const int w_ok = ktx2_dtlb_valid_table(tlb_w_base, guest_mem_bytes);
  st->tlb_r_base = r_ok ? tlb_r_base : 0u;
  st->tlb_w_base = w_ok ? tlb_w_base : 0u;
  st->guest_mem_bytes = (r_ok || w_ok) ? guest_mem_bytes : 0u;
}

/* Resolves one 4 KiB guest page directly via C2 ABI 10 DTLB in mem0.
 * Returns:  1 = hit (*out_host_page valid, >=4096 bytes in bounds)
 *          -6 = write to CODE_FLAG page (fail closed immediately!)
 *           0 = miss / unbound / INVALID_TAG / RO / COW / OOB (host fallback) */
static inline int32_t ktx2_dtlb_lookup_page(
    struct ktx2_inline_dtlb_state *st,
    uint64_t page_base,
    int is_write,
    uint64_t *out_host_page,
    uint32_t (*rd32)(uint64_t)) {
  const uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  if (tlb_base == 0u || st->guest_mem_bytes < 4096ull) return 0;
  const uint64_t vpn = page_base >> 12u;
  const uint64_t entry_off = tlb_base + ((vpn & KTX2_DTLB_MASK) << 4u);
  if (entry_off < tlb_base ||
      entry_off > st->guest_mem_bytes ||
      (st->guest_mem_bytes - entry_off) < 16ull) {
    st->misses++;
    return 0;
  }
  const uint64_t tag = ktx2_dtlb_load_u64_le(entry_off, rd32);
  if (is_write && tag == (vpn | KTX2_DTLB_CODE_FLAG)) {
    st->code_aborts++;
    return KTX2_DTLB_ST_CODE;
  }
  if (tag != vpn) {
    st->misses++;
    return 0;
  }
  const uint64_t add = ktx2_dtlb_load_u64_le(entry_off + 8ull, rd32);
  const uint64_t host_page = page_base + add;
  if (host_page > st->guest_mem_bytes || (st->guest_mem_bytes - host_page) < 4096ull) {
    st->misses++;
    return 0;
  }
  *out_host_page = host_page;
  st->hits++;
  return 1;
}

/* Resolves & coalesces up to 64 contiguous DTLB-backed physical pages (256 KiB)
 * using incremental VPN + slot wrap (zero per-page shift/mask/table re-hash).
 * Returns >0 byte count, -6 CODE_FLAG write, or 0 miss (host fallback). */
static inline int32_t ktx2_dtlb_resolve_slice(
    struct ktx2_inline_dtlb_state *st,
    uint64_t va,
    int32_t max_bytes,
    int is_write,
    uint64_t *out_off,
    uint32_t (*rd32)(uint64_t)) {
  if (max_bytes <= 0) return 0;
  const uint32_t n_max = (uint32_t)max_bytes > KTX2_DTLB_MAX_SLICE
      ? KTX2_DTLB_MAX_SLICE : (uint32_t)max_bytes;
  const uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  if (tlb_base == 0u || st->guest_mem_bytes < 4096ull) return 0;

  const uint64_t page_base0 = va & ~4095ull;
  const uint32_t page_off0 = (uint32_t)(va & 4095ull);
  uint64_t host_page0 = 0u;
  const int32_t first = ktx2_dtlb_lookup_page(st, page_base0, is_write, &host_page0, rd32);
  if (first != 1) return first;

  *out_off = host_page0 + (uint64_t)page_off0;
  uint32_t total = 4096u - page_off0;
  if (total >= n_max) return (int32_t)n_max;

  uint64_t next_vpn = (page_base0 >> 12u) + 1ull;
  uint64_t slot = next_vpn & KTX2_DTLB_MASK;
  uint64_t expected_host = host_page0 + 4096ull;
  for (uint32_t p = 1u; p < KTX2_DTLB_MAX_COALESCE_PAGES && total < n_max; ++p) {
    const uint64_t entry_off = tlb_base + (slot << 4u);
    if (entry_off < tlb_base || entry_off > st->guest_mem_bytes ||
        (st->guest_mem_bytes - entry_off) < 16ull) break;
    const uint64_t tag = ktx2_dtlb_load_u64_le(entry_off, rd32);
    if (tag != next_vpn) break;
    const uint64_t add = ktx2_dtlb_load_u64_le(entry_off + 8ull, rd32);
    const uint64_t next_host = (next_vpn << 12u) + add;
    if (next_host != expected_host || next_host > st->guest_mem_bytes ||
        (st->guest_mem_bytes - next_host) < 4096ull) break;
    st->hits++;
    const uint32_t rem = n_max - total;
    total += (rem < 4096u) ? rem : 4096u;
    next_vpn++;
    slot = (slot + 1ull) & KTX2_DTLB_MASK;
    expected_host += 4096ull;
  }
  return (int32_t)total;
}

/* Preflights [va, va+len) entirely in mem0 DTLB when all pages are warm.
 * Returns:  1 = ALL pages authorized (0 JS host calls!)
 *          -6 = write hits CODE_FLAG page (fail closed immediately!)
 *           0 = unbound / overflow / any miss (host fallback). */
static inline int32_t ktx2_dtlb_preflight_span(
    struct ktx2_inline_dtlb_state *st,
    uint64_t va,
    uint64_t len,
    int is_write,
    uint32_t (*rd32)(uint64_t)) {
  const uint64_t tlb_base = is_write ? st->tlb_w_base : st->tlb_r_base;
  if (tlb_base == 0u) return 0;
  if (len == 0u) return 1;
  const uint64_t end = va + len;
  if (end < va) return 0;
  const uint64_t p0 = va & ~4095ull;
  const uint64_t p_last = (end - 1ull) & ~4095ull;
  uint64_t hp = 0u;
  for (uint64_t p = p0; ; p += 4096ull) {
    const int32_t rc = ktx2_dtlb_lookup_page(st, p, is_write, &hp, rd32);
    if (rc != 1) return rc;
    if (p == p_last) break;
  }
  return 1;
}

#endif /* KWFEX_KTX2_INLINE_DTLB_H */
