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
#define KTX2_DTLB_VICTIM_SLOTS 4u
#define KTX2_DTLB_RANGE_INV_MAX_PAGES 1024ull /* 4 MiB selective limit */
#define KTX2_DTLB_INVALID_TAG (~0ull)
#define KTX2_DTLB_ST_CODE     (-6)

struct ktx2_dtlb_shadow_slot {
  uint64_t vpn;
  uint64_t host_page;
  uint64_t asid_id;
  uint32_t epoch;
  uint32_t pad;
};

struct ktx2_dtlb_victim_slot {
  uint64_t vpn;
  uint64_t host_page;
  uint64_t asid_id;
  uint32_t epoch;
  uint32_t is_write;
  uint32_t last_use;
  uint32_t pad;
};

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
  uint64_t asid_id;
  uint32_t asid_switches;
  uint32_t dirty_epoch;
  /* Append-only v2 conflict-triggered 4-slot victim cache & targeted range inv: */
  struct ktx2_dtlb_victim_slot victim[KTX2_DTLB_VICTIM_SLOTS];
  struct ktx2_dtlb_shadow_slot shadow[2][KTX2_DTLB_ENTRIES];
  uint32_t victim_clock;
  uint32_t victim_last_idx;
  uint32_t victim_hits;
  uint32_t range_invalidations;
  uint32_t range_evicted_slots;
};

static inline int ktx2_dtlb_is_bound(const struct ktx2_inline_dtlb_state *st) {
  return (st != 0) && (st->tlb_r_base != 0u) && (st->tlb_w_base != 0u);
}

static inline void ktx2_dtlb_clear_victims(struct ktx2_inline_dtlb_state *st) {
  for (uint32_t i = 0u; i < KTX2_DTLB_VICTIM_SLOTS; ++i) {
    st->victim[i].epoch = 0u;
  }
}

static inline void ktx2_dtlb_clear_shadows(struct ktx2_inline_dtlb_state *st) {
  for (uint32_t i = 0u; i < KTX2_DTLB_ENTRIES; ++i) {
    st->shadow[0][i].epoch = 0u;
    st->shadow[1][i].epoch = 0u;
  }
}

static inline uint32_t ktx2_dtlb_bump_epoch(struct ktx2_inline_dtlb_state *st) {
  if (!st) return 0u;
  st->dirty_epoch++;
  if (st->dirty_epoch == 0u) {
    st->dirty_epoch = 1u;
    ktx2_dtlb_clear_shadows(st);
  }
  ktx2_dtlb_clear_victims(st);
  return st->dirty_epoch;
}

static inline void ktx2_dtlb_victim_insert(
    struct ktx2_inline_dtlb_state *st,
    uint64_t vpn,
    uint64_t host_page,
    int is_write) {
  if (st->dirty_epoch == 0u) st->dirty_epoch = 1u;
  const uint32_t w = is_write ? 1u : 0u;
  const uint32_t ep = st->dirty_epoch;
  const uint64_t asid = st->asid_id;
  const uint32_t li = st->victim_last_idx;
  if (li < KTX2_DTLB_VICTIM_SLOTS) {
    const struct ktx2_dtlb_victim_slot *lv = &st->victim[li];
    if (lv->epoch == ep && lv->asid_id == asid && lv->vpn == vpn &&
        lv->is_write == w && lv->host_page == host_page) {
      return;
    }
  }
  uint32_t pick = 0u;
  uint32_t best_use = st->victim[0].last_use;
  int found_free = 0;
  for (uint32_t i = 0u; i < KTX2_DTLB_VICTIM_SLOTS; ++i) {
    struct ktx2_dtlb_victim_slot *v = &st->victim[i];
    if (v->epoch == ep && v->asid_id == asid && v->vpn == vpn && v->is_write == w) {
      v->host_page = host_page;
      v->last_use = ++st->victim_clock;
      st->victim_last_idx = i;
      return;
    }
    if (!found_free && (v->epoch != ep || v->asid_id != asid)) {
      pick = i;
      found_free = 1;
    } else if (!found_free && (int32_t)(v->last_use - best_use) < 0) {
      best_use = v->last_use;
      pick = i;
    }
  }
  struct ktx2_dtlb_victim_slot *dst = &st->victim[pick];
  dst->vpn = vpn;
  dst->host_page = host_page;
  dst->epoch = ep;
  dst->asid_id = asid;
  dst->is_write = w;
  dst->last_use = ++st->victim_clock;
  st->victim_last_idx = pick;
}

static inline int ktx2_dtlb_victim_lookup(
    struct ktx2_inline_dtlb_state *st,
    uint64_t vpn,
    int is_write,
    uint64_t *out_host_page) {
  const uint32_t ep = st->dirty_epoch;
  if (ep == 0u) return 0;
  const uint32_t w = is_write ? 1u : 0u;
  const uint64_t asid = st->asid_id;
  for (uint32_t i = 0u; i < KTX2_DTLB_VICTIM_SLOTS; ++i) {
    struct ktx2_dtlb_victim_slot *v = &st->victim[i];
    if (v->epoch == ep && v->asid_id == asid && v->vpn == vpn && v->is_write == w) {
      if (v->host_page > st->guest_mem_bytes ||
          (st->guest_mem_bytes - v->host_page) < 4096ull) {
        v->epoch = 0u;
        return 0;
      }
      v->last_use = ++st->victim_clock;
      st->victim_last_idx = i;
      st->victim_hits++;
      st->hits++;
      *out_host_page = v->host_page;
      return 1;
    }
  }
  return 0;
}

/* Selectively invalidates victim entries overlapping [va, va + len).
 * Returns >= 0 count of evicted victim slots, or -1 on full shootdown. */
static inline int32_t ktx2_dtlb_invalidate_range(
    struct ktx2_inline_dtlb_state *st,
    uint64_t va,
    uint64_t len) {
  st->range_invalidations++;
  if (len == 0u) return 0;
  const uint64_t end = va + len;
  if (end < va) {
    ktx2_dtlb_bump_epoch(st);
    return -1;
  }
  const uint64_t p0 = va >> 12u;
  const uint64_t p1 = (end - 1ull) >> 12u;
  if ((p1 - p0) >= KTX2_DTLB_RANGE_INV_MAX_PAGES) {
    ktx2_dtlb_bump_epoch(st);
    return -1;
  }
  const uint32_t ep = st->dirty_epoch;
  if (ep == 0u) return 0;
  int32_t evicted = 0;
  for (uint32_t i = 0u; i < KTX2_DTLB_VICTIM_SLOTS; ++i) {
    struct ktx2_dtlb_victim_slot *v = &st->victim[i];
    if (v->epoch == ep && v->vpn >= p0 && v->vpn <= p1) {
      v->epoch = 0u;
      evicted++;
      st->range_evicted_slots++;
    }
  }
  for (uint64_t p = p0; p <= p1; ++p) {
    const uint64_t slot = p & KTX2_DTLB_MASK;
    if (st->shadow[0][slot].epoch == ep && st->shadow[0][slot].vpn == p) {
      st->shadow[0][slot].epoch = 0u;
    }
    if (st->shadow[1][slot].epoch == ep && st->shadow[1][slot].vpn == p) {
      st->shadow[1][slot].epoch = 0u;
    }
  }
  return evicted;
}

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
  ktx2_dtlb_bump_epoch(st);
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
    ktx2_dtlb_bump_epoch(st);
    return 1;
  }
  return 0;
}

static inline int ktx2_dtlb_bind_v2(
    struct ktx2_inline_dtlb_state *st,
    uint64_t tlb_r_base,
    uint64_t tlb_w_base,
    uint64_t guest_mem_bytes,
    uint64_t asid_id) {
  const int r_ok = ktx2_dtlb_valid_table(tlb_r_base, guest_mem_bytes);
  const int w_ok = ktx2_dtlb_valid_table(tlb_w_base, guest_mem_bytes);
  const int asid_changed = (asid_id != st->asid_id);
  const int table_changed = (st->tlb_r_base != (r_ok ? tlb_r_base : 0u)) ||
                            (st->tlb_w_base != (w_ok ? tlb_w_base : 0u)) ||
                            (st->guest_mem_bytes != ((r_ok || w_ok) ? guest_mem_bytes : 0u));
  st->tlb_r_base = r_ok ? tlb_r_base : 0u;
  st->tlb_w_base = w_ok ? tlb_w_base : 0u;
  st->guest_mem_bytes = (r_ok || w_ok) ? guest_mem_bytes : 0u;
  if (asid_changed) {
    st->asid_id = asid_id;
    st->asid_switches++;
  }
  if (asid_changed || table_changed) {
    ktx2_dtlb_bump_epoch(st);
    return 1;
  }
  return 0;
}

static inline int ktx2_dtlb_bind_gen_v2(
    struct ktx2_inline_dtlb_state *st,
    uint64_t gen_off,
    uint32_t mode,
    uint64_t asid_id,
    uint32_t (*rd32)(uint64_t)) {
  const int asid_changed = (asid_id != st->asid_id);
  if (asid_changed) {
    st->asid_id = asid_id;
    st->asid_switches++;
    ktx2_dtlb_bump_epoch(st);
  }
  if (!asid_changed && st->gen_mode == mode && st->gen_off == gen_off) {
    return ktx2_dtlb_poll_gen(st, rd32);
  }
  ktx2_dtlb_bind_gen(st, gen_off, mode, rd32);
  return 1;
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
  ktx2_dtlb_bump_epoch(st);
}

/* Resolves one 4 KiB guest page directly via C2 ABI 10 DTLB in mem0,
 * backed by a 4-slot R/W + ASID + epoch victim cache for 64 MiB slot aliases.
 * CODE_FLAG in the direct-mapped table ALWAYS takes precedence (-6).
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
  const uint64_t slot = vpn & KTX2_DTLB_MASK;
  const uint64_t entry_off = tlb_base + (slot << 4u);
  if (entry_off < tlb_base ||
      entry_off > st->guest_mem_bytes ||
      (st->guest_mem_bytes - entry_off) < 16ull) {
    st->misses++;
    return 0;
  }
  const uint64_t tag = ktx2_dtlb_load_u64_le(entry_off, rd32);
  if (is_write && tag == (vpn | KTX2_DTLB_CODE_FLAG)) {
    st->code_aborts++;
    ktx2_dtlb_bump_epoch(st);
    return KTX2_DTLB_ST_CODE;
  }
  const uint32_t w = is_write ? 1u : 0u;
  if (st->dirty_epoch == 0u) st->dirty_epoch = 1u;
  const uint32_t ep = st->dirty_epoch;
  const uint64_t asid = st->asid_id;
  struct ktx2_dtlb_shadow_slot *sh = &st->shadow[w][slot];
  if (tag != vpn) {
    /* On genuine slot conflict (another valid VPN occupies this slot), promote
     * the displaced shadow entry into the 4-slot victim cache before lookup. */
    if (tag != KTX2_DTLB_INVALID_TAG && (tag & KTX2_DTLB_CODE_FLAG) == 0u) {
      const uint64_t c_add = ktx2_dtlb_load_u64_le(entry_off + 8ull, rd32);
      const uint64_t c_host = (tag << 12u) + c_add;
      if (sh->epoch == ep && sh->asid_id == asid && sh->vpn != tag) {
        ktx2_dtlb_victim_insert(st, sh->vpn, sh->host_page, is_write);
      }
      if (c_host <= st->guest_mem_bytes && (st->guest_mem_bytes - c_host) >= 4096ull) {
        sh->vpn = tag;
        sh->host_page = c_host;
        sh->epoch = ep;
        sh->asid_id = asid;
      }
    }
    if (ktx2_dtlb_victim_lookup(st, vpn, is_write, out_host_page)) {
      return 1;
    }
    st->misses++;
    return 0;
  }
  const uint64_t add = ktx2_dtlb_load_u64_le(entry_off + 8ull, rd32);
  const uint64_t host_page = page_base + add;
  if (host_page > st->guest_mem_bytes || (st->guest_mem_bytes - host_page) < 4096ull) {
    st->misses++;
    return 0;
  }
  if (sh->epoch != ep || sh->asid_id != asid || sh->vpn != vpn || sh->host_page != host_page) {
    if (sh->epoch == ep && sh->asid_id == asid && sh->vpn != vpn) {
      ktx2_dtlb_victim_insert(st, sh->vpn, sh->host_page, is_write);
    }
    sh->vpn = vpn;
    sh->host_page = host_page;
    sh->epoch = ep;
    sh->asid_id = asid;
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
