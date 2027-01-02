// SPDX-License-Identifier: MIT
/*
 * Pure-MIT zero-copy multi-memory `mem1` runtime helpers WITH In-Wasm Direct
 * C2 ABI 10 DTLB lookup on `mem0` (`kwfex_mem1_inline_dtlb.h`).
 *
 * Preserves the EXACT `5` external imports after `patch_llvm_mem1.mjs`:
 *   - `kwfex_guest_mem.memory` (`memidx=0`)
 *   - 4 `kwfex_guestva_raw.*` span/preflight fallback imports
 *
 * ZERO new host imports needed! `m1_load_u64` inlines directly to
 * `i64.load mem0 align=0 off=0`, reading C2's live 16,384-entry DTLB straight
 * out of `mem0` with ZERO JS calls on warm contiguous AND scattered 4 KiB PFNs.
 *
 * Call `kwfex_mem1_bind_dtlb(tlb_r_base, tlb_w_base, guest_mem_bytes)` ONCE
 * per dispatch when `kwfex_inline_binding_allowed_v1(cpu) == 1`; pass
 * `(0, 0, 0)` when disallowed to fall back 100% safely to host imports.
 */
#include <stdint.h>
#include <wasm_simd128.h>

/* Direct mem0 ops inlined by patch_llvm_mem1.mjs (zero call overhead!) */
#define M1_IMP(nm) __attribute__((import_module("kwfex_mem1_raw"), import_name(nm)))
M1_IMP("load_u8")    extern uint32_t m1_load_u8(uint64_t off);
M1_IMP("load_u16")   extern uint32_t m1_load_u16(uint64_t off);
M1_IMP("load_u32")   extern uint32_t m1_load_u32(uint64_t off);
M1_IMP("load_u64")   extern uint64_t m1_load_u64(uint64_t off);
M1_IMP("store_u8")   extern void m1_store_u8(uint64_t off, uint32_t v);
M1_IMP("store_u16")  extern void m1_store_u16(uint64_t off, uint32_t v);
M1_IMP("store_u32")  extern void m1_store_u32(uint64_t off, uint32_t v);
M1_IMP("store_u64")  extern void m1_store_u64(uint64_t off, uint64_t v);
M1_IMP("load_v128")  extern v128_t m1_load_v128(uint64_t off);
M1_IMP("store_v128") extern void m1_store_v128(uint64_t off, v128_t v);
M1_IMP("copy_g2g")   extern void m1_copy_g2g(uint64_t dst, uint64_t src, uint32_t len);
M1_IMP("fill_b")     extern void m1_fill_b(uint64_t off, uint32_t byte_val, uint32_t len);

/* Guarantee zero call_indirect in inline DTLB hot path! */
#define KWFEX_MEM1_DTLB_LOAD_U64_DIRECT(off) m1_load_u64(off)
#include "kwfex_mem1_inline_dtlb.h"

/* 4 kept host imports (plus kwfex_guest_mem.memory inserted at memidx=0) */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t __kwfex_auto_page_slice_read_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t __kwfex_auto_page_slice_write_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t kwfex_raw_preflight_read_span(uint64_t va, uint64_t len);
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t kwfex_raw_preflight_write_span(uint64_t va, uint64_t len);

/* Entry from wine_atomic_preflight_guestva.c (verbatim Wine 11.0 primitives.c) */
extern int32_t kwfex_wine_dib_prim_dispatch_v1(const void *req_ptr, int32_t *status_out);

#define VPN_SHIFT   12u
#define VPN_SIZE    4096u
#define WIN_SIZE    65536u
#define CACHE_SETS  128u

typedef struct {
  uint64_t va_base;
  uint64_t mem_base;
  uint32_t span_len;
  uint32_t epoch;
} win_slot_t;

typedef struct {
  win_slot_t way[2];
  uint32_t   victim;
} win_set_t;

static win_set_t  g_rcache[CACHE_SETS];
static win_set_t  g_wcache[CACHE_SETS];
static win_slot_t g_rmru[2];
static win_slot_t g_wmru[2];
static uint32_t   g_mem1_epoch = 1u;

static uint64_t g_dst_bound_start = 0u, g_dst_bound_end = 0u;
static uint64_t g_src_bound_start = 0u, g_src_bound_end = 0u;

/* Live direct-DTLB binding state (lives in mem1, completely isolated from mem0). */
static kwfex_mem1_dtlb_state_v1 g_dtlb = { 0u, 0u, 0u, { 0u, 0u, 0u, 0u, 0u }, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u };

/* Stage T: 4-slot fully-associative epoch+ASID-tagged victim cache (R/W separated!). */
#define KWFEX_VICTIM_SLOTS 4u
typedef struct {
  uint64_t vpn;
  uint64_t host_page;
  uint64_t epoch;
  uint64_t asid_id;
  uint8_t  valid;
} victim_slot_t;

static victim_slot_t g_victim_r[KWFEX_VICTIM_SLOTS];
static victim_slot_t g_victim_w[KWFEX_VICTIM_SLOTS];
static uint32_t      g_victim_rr_r = 0u;
static uint32_t      g_victim_rr_w = 0u;
static uint64_t      g_victim_hits = 0u;

static inline void victim_insert(uint64_t vpn, uint64_t host_page, int is_write) {
  if (host_page > g_dtlb.guest_mem_bytes || (g_dtlb.guest_mem_bytes - host_page) < (uint64_t)VPN_SIZE) return;
  victim_slot_t *tbl = is_write ? g_victim_w : g_victim_r;
  uint32_t *rr = is_write ? &g_victim_rr_w : &g_victim_rr_r;
  for (uint32_t i = 0u; i < KWFEX_VICTIM_SLOTS; ++i) {
    if (tbl[i].valid && tbl[i].epoch == g_dtlb.dirty_epoch && tbl[i].asid_id == g_dtlb.asid_id && tbl[i].vpn == vpn) {
      tbl[i].host_page = host_page;
      return;
    }
  }
  uint32_t idx = (*rr) & (KWFEX_VICTIM_SLOTS - 1u);
  *rr = idx + 1u;
  tbl[idx].vpn = vpn;
  tbl[idx].host_page = host_page;
  tbl[idx].epoch = g_dtlb.dirty_epoch;
  tbl[idx].asid_id = g_dtlb.asid_id;
  tbl[idx].valid = 1u;
}

static inline int victim_lookup(uint64_t vpn, int is_write, uint64_t *out_host_page) {
  const victim_slot_t *tbl = is_write ? g_victim_w : g_victim_r;
  uint64_t mem_bytes = g_dtlb.guest_mem_bytes;
  for (uint32_t i = 0u; i < KWFEX_VICTIM_SLOTS; ++i) {
    if (tbl[i].valid && tbl[i].epoch == g_dtlb.dirty_epoch &&
        tbl[i].asid_id == g_dtlb.asid_id && tbl[i].vpn == vpn) {
      uint64_t hp = tbl[i].host_page;
      if (hp <= mem_bytes && (mem_bytes - hp) >= (uint64_t)VPN_SIZE) {
        *out_host_page = hp;
        g_victim_hits++;
        return 1;
      }
    }
  }
  return 0;
}

static inline void victim_invalidate_vpn(uint64_t vpn, int is_write) {
  victim_slot_t *tbl = is_write ? g_victim_w : g_victim_r;
  for (uint32_t i = 0u; i < KWFEX_VICTIM_SLOTS; ++i) {
    if (tbl[i].valid && tbl[i].vpn == vpn) tbl[i].valid = 0u;
  }
}

static inline uint32_t vpn_set_idx(uint64_t va) {
  return (uint32_t)(va >> VPN_SHIFT) & (CACHE_SETS - 1u);
}

static inline void set_insert(win_set_t *table, const win_slot_t *entry, uint32_t ep) {
  win_set_t *s = &table[vpn_set_idx(entry->va_base)];
  if (s->way[0].epoch != ep || s->way[0].va_base == entry->va_base) {
    s->way[0] = *entry;
    s->victim = 1u;
  } else if (s->way[1].epoch != ep || s->way[1].va_base == entry->va_base) {
    s->way[1] = *entry;
    s->victim = 0u;
  } else {
    uint32_t v = s->victim & 1u;
    s->way[v] = *entry;
    s->victim = v ^ 1u;
  }
}

static inline void populate_span(
    win_slot_t *mru, win_set_t *table,
    uint64_t va, uint64_t raw_off, uint32_t got, uint32_t ep) {
  win_slot_t entry;
  entry.va_base = va;
  entry.mem_base = raw_off;
  entry.span_len = got;
  entry.epoch = ep;
  mru[1] = mru[0];
  mru[0] = entry;
  set_insert(table, &entry, ep);
  uint32_t first_step = VPN_SIZE - (uint32_t)(va & (VPN_SIZE - 1u));
  uint32_t pos = first_step;
  while (pos < got) {
    win_slot_t pslot;
    pslot.va_base = va + pos;
    pslot.mem_base = raw_off + pos;
    pslot.span_len = got - pos;
    pslot.epoch = ep;
    set_insert(table, &pslot, ep);
    pos += VPN_SIZE;
  }
}

static inline void epoch_bump(void) {
  g_dst_bound_start = g_dst_bound_end = 0u;
  g_src_bound_start = g_src_bound_end = 0u;
  g_dtlb.dirty_epoch++;
  g_mem1_epoch++;
  if (g_mem1_epoch == 0u) {
    for (uint32_t i = 0; i < CACHE_SETS; ++i) {
      g_rcache[i].way[0].epoch = g_rcache[i].way[1].epoch = 0u;
      g_wcache[i].way[0].epoch = g_wcache[i].way[1].epoch = 0u;
    }
    g_rmru[0].epoch = g_rmru[1].epoch = 0u;
    g_wmru[0].epoch = g_wmru[1].epoch = 0u;
    g_mem1_epoch = 1u;
  }
}

/* O(1) generation-word check: bumps epoch whenever host bumps *gen_off. */
static inline void maybe_sync_gen(void) {
  if (g_dtlb.gen_mode == 0u || g_dtlb.gen_off == 0u) return;
  uint64_t cur = 0u;
  if (g_dtlb.gen_mode == 1u) {
    if (g_dtlb.guest_mem_bytes < 8u || g_dtlb.gen_off > g_dtlb.guest_mem_bytes - 8u) return;
    cur = m1_load_u64(g_dtlb.gen_off);
  } else if (g_dtlb.gen_mode == 2u) {
    cur = *(const uint64_t *)(uintptr_t)g_dtlb.gen_off;
  } else {
    return;
  }
  if (cur != g_dtlb.last_gen) {
    g_dtlb.last_gen = cur;
    g_dtlb.gen_invalidations++;
    epoch_bump();
  }
}

/* Always bump epoch on rebind so zero stale VPN entries survive across bindings. */
__attribute__((visibility("default")))
void kwfex_mem1_bind_dtlb(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes) {
  kwfex_mem1_dtlb_bind(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes);
  epoch_bump();
}

/* Optional Stage G single-word generation counter binding (0=off, 1=mem0, 2=mem1). */
__attribute__((visibility("default")))
void kwfex_mem1_bind_gen(uint64_t gen_off, uint32_t mode) {
  if (mode == 0u || gen_off == 0u || (gen_off & UINT64_C(7)) != 0u) {
    g_dtlb.gen_mode = 0u;
    g_dtlb.gen_off = 0u;
    g_dtlb.last_gen = 0u;
    epoch_bump();
    return;
  }
  if (mode == 1u) {
    if (g_dtlb.guest_mem_bytes < 8u || gen_off > g_dtlb.guest_mem_bytes - 8u) {
      g_dtlb.gen_mode = 0u;
      g_dtlb.gen_off = 0u;
      return;
    }
    g_dtlb.gen_mode = 1u;
    g_dtlb.gen_off = gen_off;
    g_dtlb.last_gen = m1_load_u64(gen_off);
  } else if (mode == 2u) {
    g_dtlb.gen_mode = 2u;
    g_dtlb.gen_off = gen_off;
    g_dtlb.last_gen = *(const uint64_t *)(uintptr_t)gen_off;
  } else {
    g_dtlb.gen_mode = 0u;
    g_dtlb.gen_off = 0u;
    return;
  }
  g_dtlb.gen_invalidations = 0u;
  epoch_bump();
}

__attribute__((visibility("default")))
uint64_t kwfex_mem1_dtlb_get_gen_invalidations(void) {
  return g_dtlb.gen_invalidations;
}

/* Stage R: ASID-aware bind_dtlb_v2 — preserves warm MRU/cache on steady-state same-ASID calls! */
__attribute__((visibility("default")))
void kwfex_mem1_bind_dtlb_v2(
    uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes, uint64_t asid_id) {
  uint64_t prev_r = g_dtlb.tlb_r_base;
  uint64_t prev_w = g_dtlb.tlb_w_base;
  uint64_t prev_b = g_dtlb.guest_mem_bytes;
  uint64_t prev_a = g_dtlb.asid_id;
  kwfex_mem1_dtlb_bind(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes);
  if (g_dtlb.tlb_r_base != prev_r || g_dtlb.tlb_w_base != prev_w ||
      g_dtlb.guest_mem_bytes != prev_b || asid_id != prev_a) {
    if (asid_id != prev_a) {
      g_dtlb.asid_id = asid_id;
      g_dtlb.asid_switches++;
    }
    epoch_bump();
  }
}

/* Stage R: ASID-aware bind_gen_v2 — zero epoch churn when (gen_off, mode, asid_id) unchanged! */
__attribute__((visibility("default")))
void kwfex_mem1_bind_gen_v2(uint64_t gen_off, uint32_t mode, uint64_t asid_id) {
  uint64_t prev_a = g_dtlb.asid_id;
  int asid_changed = (asid_id != prev_a);
  if (asid_changed) {
    g_dtlb.asid_id = asid_id;
    g_dtlb.asid_switches++;
  }
  if (!asid_changed && mode == g_dtlb.gen_mode && gen_off == g_dtlb.gen_off) {
    maybe_sync_gen();
    return;
  }
  if (mode == 0u || gen_off == 0u || (gen_off & UINT64_C(7)) != 0u) {
    g_dtlb.gen_mode = 0u;
    g_dtlb.gen_off = 0u;
    g_dtlb.last_gen = 0u;
    epoch_bump();
    return;
  }
  if (mode == 1u) {
    if (g_dtlb.guest_mem_bytes < 8u || gen_off > g_dtlb.guest_mem_bytes - 8u) {
      g_dtlb.gen_mode = 0u;
      g_dtlb.gen_off = 0u;
      if (asid_changed) epoch_bump();
      return;
    }
    g_dtlb.gen_mode = 1u;
    g_dtlb.gen_off = gen_off;
    g_dtlb.last_gen = m1_load_u64(gen_off);
  } else if (mode == 2u) {
    g_dtlb.gen_mode = 2u;
    g_dtlb.gen_off = gen_off;
    g_dtlb.last_gen = *(const uint64_t *)(uintptr_t)gen_off;
  } else {
    g_dtlb.gen_mode = 0u;
    g_dtlb.gen_off = 0u;
    if (asid_changed) epoch_bump();
    return;
  }
  epoch_bump();
}

__attribute__((visibility("default")))
void kwfex_mem1_dtlb_get_asid_info(uint32_t out_ptr) {
  if (!out_ptr) return;
  uint64_t *dst = (uint64_t *)(uintptr_t)out_ptr;
  dst[0] = g_dtlb.asid_id;
  dst[1] = g_dtlb.asid_switches;
  dst[2] = g_dtlb.gen_invalidations;
  dst[3] = g_dtlb.dirty_epoch;
}

__attribute__((visibility("default")))
uint64_t kwfex_mem1_dtlb_get_victim_hits(void) {
  return g_victim_hits;
}

/*
 * Stage U: Targeted range invalidation across MRU, 4-slot victim cache,
 * 2-way cold cache, and bound fast-path intervals — leaves unrelated hot
 * surfaces (even 64 MiB-aliased ones!) completely warm!
 */
static inline void invalidate_slot_if_overlap(win_slot_t *sl, uint64_t start_p, uint64_t end_last, uint32_t ep, uint32_t *ev) {
  if (sl->epoch != ep || sl->span_len == 0u) return;
  uint64_t sl_last = (sl->va_base <= UINT64_MAX - (uint64_t)(sl->span_len - 1u))
      ? (sl->va_base + (uint64_t)(sl->span_len - 1u)) : UINT64_MAX;
  if (!(sl_last < start_p || end_last < sl->va_base)) {
    sl->epoch = 0u;
    (*ev)++;
  }
}

__attribute__((visibility("default")))
uint32_t kwfex_mem1_dtlb_invalidate_range(uint64_t va, uint64_t len) {
  if (len == 0u) return 0u;
  if (va > UINT64_MAX - (len - 1u)) {
    epoch_bump();
    return 0xffffffffu;
  }
  uint64_t start_p = va & ~(uint64_t)(VPN_SIZE - 1u);
  uint64_t end_last = ((va + (len - 1u)) & ~(uint64_t)(VPN_SIZE - 1u)) + (uint64_t)(VPN_SIZE - 1u);
  uint64_t start_vpn = start_p >> VPN_SHIFT;
  uint64_t end_vpn = end_last >> VPN_SHIFT;
  if ((end_vpn - start_vpn) >= 1024u) {
    epoch_bump();
    return 0xffffffffu;
  }
  uint32_t ep = g_mem1_epoch;
  uint32_t evicted = 0u;
  invalidate_slot_if_overlap(&g_rmru[0], start_p, end_last, ep, &evicted);
  invalidate_slot_if_overlap(&g_rmru[1], start_p, end_last, ep, &evicted);
  invalidate_slot_if_overlap(&g_wmru[0], start_p, end_last, ep, &evicted);
  invalidate_slot_if_overlap(&g_wmru[1], start_p, end_last, ep, &evicted);
  for (uint32_t i = 0u; i < KWFEX_VICTIM_SLOTS; ++i) {
    if (g_victim_r[i].valid && g_victim_r[i].vpn >= start_vpn && g_victim_r[i].vpn <= end_vpn) {
      g_victim_r[i].valid = 0u;
      evicted++;
    }
    if (g_victim_w[i].valid && g_victim_w[i].vpn >= start_vpn && g_victim_w[i].vpn <= end_vpn) {
      g_victim_w[i].valid = 0u;
      evicted++;
    }
  }
  uint64_t n_pages = (end_vpn - start_vpn) + 1u;
  uint32_t n_sets = (n_pages > (uint64_t)CACHE_SETS) ? CACHE_SETS : (uint32_t)n_pages;
  uint32_t base_idx = (uint32_t)(start_vpn & (uint64_t)(CACHE_SETS - 1u));
  for (uint32_t k = 0u; k < n_sets; ++k) {
    uint32_t si = (base_idx + k) & (CACHE_SETS - 1u);
    invalidate_slot_if_overlap(&g_rcache[si].way[0], start_p, end_last, ep, &evicted);
    invalidate_slot_if_overlap(&g_rcache[si].way[1], start_p, end_last, ep, &evicted);
    invalidate_slot_if_overlap(&g_wcache[si].way[0], start_p, end_last, ep, &evicted);
    invalidate_slot_if_overlap(&g_wcache[si].way[1], start_p, end_last, ep, &evicted);
  }
  if (g_dst_bound_end > g_dst_bound_start &&
      !((g_dst_bound_end - 1u) < start_p || end_last < g_dst_bound_start)) {
    g_dst_bound_start = g_dst_bound_end = 0u;
  }
  if (g_src_bound_end > g_src_bound_start &&
      !((g_src_bound_end - 1u) < start_p || end_last < g_src_bound_start)) {
    g_src_bound_start = g_src_bound_end = 0u;
  }
  return evicted;
}

/* Stage R+T: Reusable direct 64-page (256 KiB) coalesced span query with 4-slot victim cache. */
__attribute__((visibility("default")))
int32_t kwfex_mem1_dtlb_query_span(uint64_t va, int32_t req_bytes, int32_t is_write, uint32_t out_off_ptr) {
  if (!out_off_ptr || req_bytes <= 0) return 0;
  maybe_sync_gen();
  uint64_t raw_off = 0u;
  uint64_t poff = va & (uint64_t)(VPN_SIZE - 1u);
  uint64_t vpn = va >> VPN_SHIFT;
  int wr = is_write ? 1 : 0;
  int32_t got = kwfex_mem1_dtlb_lookup_span_direct(&g_dtlb, va, req_bytes, wr, &raw_off);
  if (got == KWFEX_FM_ST_CODE_FLAG) {
    victim_invalidate_vpn(vpn, 1);
    epoch_bump();
    return KWFEX_FM_ST_CODE_FLAG;
  }
  if (got > 0) {
    if (raw_off >= poff) victim_insert(vpn, raw_off - poff, wr);
    *(uint64_t *)(uintptr_t)out_off_ptr = raw_off;
    return got;
  }
  uint64_t vhp = 0u;
  if (g_dtlb.tlb_r_base != 0u && victim_lookup(vpn, wr, &vhp)) {
    *(uint64_t *)(uintptr_t)out_off_ptr = vhp + poff;
    uint32_t avail = VPN_SIZE - (uint32_t)poff;
    return (int32_t)((uint32_t)req_bytes < avail ? (uint32_t)req_bytes : avail);
  }
  return 0;
}

__attribute__((visibility("default")))
void kwfex_mem1_dtlb_reset_stats(void) {
  kwfex_mem1_dtlb_state_reset_stats(&g_dtlb);
  g_victim_hits = 0u;
}

__attribute__((visibility("default")))
void kwfex_mem1_dtlb_get_stats(uint32_t out_ptr) {
  if (!out_ptr) return;
  uint64_t *dst = (uint64_t *)(uintptr_t)out_ptr;
  dst[0] = g_dtlb.stats.hits;
  dst[1] = g_dtlb.stats.coalesced_pages;
  dst[2] = g_dtlb.stats.misses;
  dst[3] = g_dtlb.stats.code_flag_aborts;
  dst[4] = g_dtlb.stats.unbound_calls;
}

__attribute__((visibility("default")))
void kwfex_mem1_cache_reset(void) {
  epoch_bump();
}

/* Direct mem0 loads use KWFEX_MEM1_DTLB_LOAD_U64_DIRECT(off) -> m1_load_u64(off),
 * guaranteeing zero call_indirect in the inline DTLB hot path. */

__attribute__((always_inline))
static inline int32_t cached_lookup_span(
    uint64_t va, int32_t max_bytes, uint32_t out_off_ptr,
    win_slot_t *mru, win_set_t *table, int is_write) {
  if (max_bytes <= 0) return 0;
  maybe_sync_gen();
  uint64_t *out_off = (uint64_t *)(uintptr_t)out_off_ptr;
  const uint32_t ep = g_mem1_epoch;

  /* 1. 2-slot MRU fast-hit */
  if (mru[0].epoch == ep && va >= mru[0].va_base) {
    uint64_t delta = va - mru[0].va_base;
    if (delta < (uint64_t)mru[0].span_len) {
      uint32_t avail = mru[0].span_len - (uint32_t)delta;
      *out_off = mru[0].mem_base + delta;
      return (int32_t)((uint32_t)max_bytes < avail ? (uint32_t)max_bytes : avail);
    }
  }
  if (mru[1].epoch == ep && va >= mru[1].va_base) {
    uint64_t delta = va - mru[1].va_base;
    if (delta < (uint64_t)mru[1].span_len) {
      win_slot_t hit = mru[1];
      mru[1] = mru[0];
      mru[0] = hit;
      uint32_t avail = hit.span_len - (uint32_t)delta;
      *out_off = hit.mem_base + delta;
      return (int32_t)((uint32_t)max_bytes < avail ? (uint32_t)max_bytes : avail);
    }
  }

  /* 2. Compute zero-speculation bounded request width */
  int32_t req = max_bytes > (int32_t)WIN_SIZE ? (int32_t)WIN_SIZE : max_bytes;
  uint64_t b_start = is_write ? g_dst_bound_start : g_src_bound_start;
  uint64_t b_end   = is_write ? g_dst_bound_end   : g_src_bound_end;
  if (b_end > b_start && va >= b_start && va < b_end) {
    uint64_t bound_left = b_end - va;
    int32_t cap = bound_left > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)bound_left;
    if (cap > req) req = cap;
  } else if (!is_write && g_dst_bound_end > g_dst_bound_start &&
             va >= g_dst_bound_start && va < g_dst_bound_end) {
    uint64_t bound_left = g_dst_bound_end - va;
    int32_t cap = bound_left > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)bound_left;
    if (cap > req) req = cap;
  } else if (req > 0 && req < (int32_t)VPN_SIZE) {
    int32_t page_left = (int32_t)(VPN_SIZE - (uint32_t)(va & (VPN_SIZE - 1u)));
    if (page_left > req) req = page_left;
  }

  /* 3. Fast path: Direct inlined C2 DTLB lookup on mem0 BEFORE touching the
   *    2-way software cache (ZERO call_indirect, ZERO set_insert loop!).
   *    - Returns KWFEX_FM_ST_CODE_FLAG (-6) immediately on write to CODE_FLAG page.
   *    - Returns >0 on validated hit (coalesced contiguous PFNs up to req).
   *    - Returns 0 on miss / unbound / bounds -> check cold cache, then host. */
  uint64_t raw_off = 0u;
  uint64_t poff = va & (uint64_t)(VPN_SIZE - 1u);
  uint64_t vpn = va >> VPN_SHIFT;
  int32_t dgot = kwfex_mem1_dtlb_lookup_span_direct(&g_dtlb, va, req, is_write, &raw_off);
  if (dgot == KWFEX_FM_ST_CODE_FLAG) {
    victim_invalidate_vpn(vpn, 1);
    epoch_bump();
    return KWFEX_FM_ST_CODE_FLAG; /* -6: fail closed, ZERO write, ZERO JS bypass! */
  }
  if (dgot > 0) {
    *out_off = raw_off;
    win_slot_t entry;
    /* Store full validated 4 KiB page start so ANY offset on this page hits MRU! */
    if (raw_off >= poff && (uint64_t)(uint32_t)dgot <= (uint64_t)UINT32_MAX - poff) {
      entry.va_base = va - poff;
      entry.mem_base = raw_off - poff;
      entry.span_len = (uint32_t)dgot + (uint32_t)poff;
      victim_insert(vpn, raw_off - poff, is_write);
    } else {
      entry.va_base = va;
      entry.mem_base = raw_off;
      entry.span_len = (uint32_t)dgot;
    }
    entry.epoch = ep;
    mru[1] = mru[0];
    mru[0] = entry;
    return (int32_t)((uint32_t)max_bytes < (uint32_t)dgot ? (uint32_t)max_bytes : (uint32_t)dgot);
  }
  /* Stage T: 4-slot epoch+ASID-tagged victim cache on direct-mapped conflict miss */
  uint64_t vhp = 0u;
  if (g_dtlb.tlb_r_base != 0u && victim_lookup(vpn, is_write, &vhp)) {
    uint64_t voff = vhp + poff;
    uint32_t avail = VPN_SIZE - (uint32_t)poff;
    *out_off = voff;
    win_slot_t entry;
    entry.va_base = va - poff;
    entry.mem_base = vhp;
    entry.span_len = VPN_SIZE;
    entry.epoch = ep;
    mru[1] = mru[0];
    mru[0] = entry;
    return (int32_t)((uint32_t)max_bytes < avail ? (uint32_t)max_bytes : avail);
  }

  /* 4. Cold miss fallback: check 2-way 4 KiB VPN software cache (populated by host misses) */
  win_set_t *set = &table[vpn_set_idx(va)];
  for (uint32_t w = 0u; w < 2u; ++w) {
    win_slot_t *sl = &set->way[w];
    if (sl->epoch == ep && va >= sl->va_base) {
      uint64_t delta = va - sl->va_base;
      if (delta < (uint64_t)sl->span_len) {
        win_slot_t hit = *sl;
        set->victim = w ^ 1u;
        mru[1] = mru[0];
        mru[0] = hit;
        uint32_t avail = hit.span_len - (uint32_t)delta;
        *out_off = hit.mem_base + delta;
        return (int32_t)((uint32_t)max_bytes < avail ? (uint32_t)max_bytes : avail);
      }
    }
  }

  /* 5. Cold miss / RO / COW / unmapped / unbound -> host raw import */
  int32_t got = is_write
      ? __kwfex_auto_page_slice_write_span(va, req, (uint32_t)(uintptr_t)&raw_off)
      : __kwfex_auto_page_slice_read_span(va, req, (uint32_t)(uintptr_t)&raw_off);
  if (got <= 0) return got;
  *out_off = raw_off;
  if (raw_off >= poff) victim_insert(vpn, raw_off - poff, is_write);
  if (got <= (int32_t)WIN_SIZE) {
    populate_span(mru, table, va, raw_off, (uint32_t)got, ep);
  }
  return (int32_t)((uint32_t)max_bytes < (uint32_t)got ? (uint32_t)max_bytes : (uint32_t)got);
}

__attribute__((visibility("default"), noinline))
int32_t kwfex_mem1_page_slice_read_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr) {
  return cached_lookup_span(va, max_bytes, out_off_ptr, g_rmru, g_rcache, 0);
}

__attribute__((visibility("default"), noinline))
int32_t kwfex_mem1_page_slice_write_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr) {
  return cached_lookup_span(va, max_bytes, out_off_ptr, g_wmru, g_wcache, 1);
}

/* Stage J: MRU-accelerated single-page preflight fast check (0 mem0 DTLB loads
 * on repeat rows inside the same validated 4 KiB page!). Strictly separates
 * g_rmru (read) vs g_wmru (write) so CODE_FLAG/COW_RO can NEVER be bypassed. */
static inline int32_t preflight_mru_hit(const win_slot_t *mru, uint64_t va, uint64_t len) {
  const uint32_t ep = g_mem1_epoch;
  if (mru[0].epoch == ep && va >= mru[0].va_base) {
    uint64_t delta = va - mru[0].va_base;
    if (delta < (uint64_t)mru[0].span_len && len <= (uint64_t)mru[0].span_len - delta) return 1;
  }
  if (mru[1].epoch == ep && va >= mru[1].va_base) {
    uint64_t delta = va - mru[1].va_base;
    if (delta < (uint64_t)mru[1].span_len && len <= (uint64_t)mru[1].span_len - delta) return 1;
  }
  return 0;
}

static inline int32_t preflight_single_page_fast(win_slot_t *mru, uint64_t va, uint64_t len, int is_write) {
  uint64_t page_off = va & KWFEX_TLB_PAGE_MASK;
  if (len > (uint64_t)KWFEX_TLB_PAGE_SIZE - page_off) return 1; /* multi-page: use full loop */
  uint64_t page_base = va - page_off;
  uint64_t raw_off = 0u;
  int32_t got = kwfex_mem1_dtlb_lookup_span_direct(&g_dtlb, page_base, (int32_t)VPN_SIZE, is_write, &raw_off);
  if (got == (int32_t)VPN_SIZE) {
    win_slot_t e;
    e.va_base = page_base;
    e.mem_base = raw_off;
    e.span_len = (uint32_t)VPN_SIZE;
    e.epoch = g_mem1_epoch;
    mru[1] = mru[0];
    mru[0] = e;
    return KWFEX_FM_ST_OK;
  }
  if (got == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
  return KWFEX_FM_ST_FALLBACK;
}

__attribute__((visibility("default"), noinline))
int32_t kwfex_mem1_preflight_read_span(uint64_t va, uint64_t len) {
  if (len == 0u) return KWFEX_FM_ST_OK;
  maybe_sync_gen();
  if (preflight_mru_hit(g_rmru, va, len)) return KWFEX_FM_ST_OK;
  int32_t fast = preflight_single_page_fast(g_rmru, va, len, 0);
  if (fast == KWFEX_FM_ST_OK) return KWFEX_FM_ST_OK;
  if (fast == KWFEX_FM_ST_FALLBACK && (len <= (uint64_t)KWFEX_TLB_PAGE_SIZE - (va & KWFEX_TLB_PAGE_MASK))) {
    int32_t hrc = kwfex_raw_preflight_read_span(va, len);
    if (hrc == KWFEX_FM_ST_OK) {
      uint64_t pbase = va & ~KWFEX_TLB_PAGE_MASK, raw_off = 0u;
      if (kwfex_mem1_dtlb_lookup_span_direct(&g_dtlb, pbase, (int32_t)VPN_SIZE, 0, &raw_off) == (int32_t)VPN_SIZE) {
        victim_insert(pbase >> VPN_SHIFT, raw_off, 0);
      }
    }
    return hrc;
  }
  int32_t rc = kwfex_mem1_dtlb_preflight_span_direct(&g_dtlb, va, len, 0);
  if (rc == KWFEX_FM_ST_FALLBACK) return kwfex_raw_preflight_read_span(va, len);
  return rc;
}

__attribute__((visibility("default"), noinline))
int32_t kwfex_mem1_preflight_write_span(uint64_t va, uint64_t len) {
  if (len == 0u) return KWFEX_FM_ST_OK;
  maybe_sync_gen();
  if (preflight_mru_hit(g_wmru, va, len)) return KWFEX_FM_ST_OK;
  int32_t fast = preflight_single_page_fast(g_wmru, va, len, 1);
  if (fast == KWFEX_FM_ST_OK || fast == KWFEX_FM_ST_CODE_FLAG) return fast;
  if (fast == KWFEX_FM_ST_FALLBACK && (len <= (uint64_t)KWFEX_TLB_PAGE_SIZE - (va & KWFEX_TLB_PAGE_MASK))) {
    return kwfex_raw_preflight_write_span(va, len);
  }
  int32_t rc = kwfex_mem1_dtlb_preflight_span_direct(&g_dtlb, va, len, 1);
  if (rc == KWFEX_FM_ST_FALLBACK) return kwfex_raw_preflight_write_span(va, len);
  return rc;
}

__attribute__((visibility("default"), noinline))
int32_t kwfex_mem1_page_slice_rw_span(
    uint64_t dst_va, uint64_t src_va, int32_t max_bytes, uint32_t out_off_ptr) {
  if (max_bytes <= 0) return 0;
  uint64_t dst_off = 0u, src_off = 0u;
  int32_t wlen = cached_lookup_span(dst_va, max_bytes, (uint32_t)(uintptr_t)&dst_off, g_wmru, g_wcache, 1);
  if (wlen <= 0) return wlen;
  int32_t rlen = cached_lookup_span(src_va, wlen, (uint32_t)(uintptr_t)&src_off, g_rmru, g_rcache, 0);
  if (rlen <= 0) return rlen;
  int32_t len = rlen < wlen ? rlen : wlen;
  if (dst_off != src_off) {
    uint64_t dist = dst_off > src_off ? (dst_off - src_off) : (src_off - dst_off);
    if (dist < (uint64_t)(uint32_t)len) return 0;
  }
  uint64_t *out = (uint64_t *)(uintptr_t)out_off_ptr;
  out[0] = dst_off;
  out[1] = src_off;
  return len;
}

__attribute__((visibility("default")))
void kwfex_mem1_fill_u32(uint64_t dst_off, uint32_t val, uint32_t count) {
  if (count == 0u) return;
  if (((val & 0xffu) * 0x01010101u) == val) {
    m1_fill_b(dst_off, val & 0xffu, count * 4u);
    return;
  }
  if (count >= 4u) {
    v128_t vec = wasm_i32x4_splat((int32_t)val);
    while (count >= 16u) {
      m1_store_v128(dst_off, vec);
      m1_store_v128(dst_off + 16u, vec);
      m1_store_v128(dst_off + 32u, vec);
      m1_store_v128(dst_off + 48u, vec);
      dst_off += 64u;
      count -= 16u;
    }
    while (count >= 4u) {
      m1_store_v128(dst_off, vec);
      dst_off += 16u;
      count -= 4u;
    }
  }
  while (count > 0u) {
    m1_store_u32(dst_off, val);
    dst_off += 4u;
    count--;
  }
}

static inline uint64_t checked_off(uint64_t va, uint32_t bytes, int is_write) {
  uint64_t off = 0u;
  int32_t got = is_write
      ? kwfex_mem1_page_slice_write_span(va, (int32_t)bytes, (uint32_t)(uintptr_t)&off)
      : kwfex_mem1_page_slice_read_span(va, (int32_t)bytes, (uint32_t)(uintptr_t)&off);
  if (got < (int32_t)bytes) __builtin_trap();
  return off;
}

static inline uint64_t split_load_le(uint64_t va, uint32_t bytes) {
  uint64_t v = 0u;
  uint32_t done = 0u;
  while (done < bytes) {
    uint64_t off = 0u;
    int32_t got = kwfex_mem1_page_slice_read_span(va + done, (int32_t)(bytes - done), (uint32_t)(uintptr_t)&off);
    if (got <= 0) __builtin_trap();
    for (int32_t i = 0; i < got; ++i) {
      v |= ((uint64_t)m1_load_u8(off + (uint32_t)i)) << ((done + (uint32_t)i) * 8u);
    }
    done += (uint32_t)got;
  }
  return v;
}

static inline void split_store_le(uint64_t va, uint32_t bytes, uint64_t v) {
  uint32_t done = 0u;
  while (done < bytes) {
    uint64_t off = 0u;
    int32_t got = kwfex_mem1_page_slice_write_span(va + done, (int32_t)(bytes - done), (uint32_t)(uintptr_t)&off);
    if (got <= 0) __builtin_trap();
    for (int32_t i = 0; i < got; ++i) {
      m1_store_u8(off + (uint32_t)i, (uint32_t)((v >> ((done + (uint32_t)i) * 8u)) & 0xffu));
    }
    done += (uint32_t)got;
  }
}

__attribute__((visibility("default"))) uint32_t __kwfex_gva_raw_load_u8(uint64_t va)  { return m1_load_u8(checked_off(va, 1u, 0)); }
__attribute__((visibility("default"))) uint32_t __kwfex_gva_raw_load_u16(uint64_t va) {
  uint64_t off = 0u;
  if (kwfex_mem1_page_slice_read_span(va, 2, (uint32_t)(uintptr_t)&off) >= 2) return m1_load_u16(off);
  return (uint32_t)split_load_le(va, 2u);
}
__attribute__((visibility("default"))) uint32_t __kwfex_gva_raw_load_u32(uint64_t va) {
  uint64_t off = 0u;
  if (kwfex_mem1_page_slice_read_span(va, 4, (uint32_t)(uintptr_t)&off) >= 4) return m1_load_u32(off);
  return (uint32_t)split_load_le(va, 4u);
}
__attribute__((visibility("default"))) uint64_t __kwfex_gva_raw_load_u64(uint64_t va) {
  uint64_t off = 0u;
  if (kwfex_mem1_page_slice_read_span(va, 8, (uint32_t)(uintptr_t)&off) >= 8) return m1_load_u64(off);
  return split_load_le(va, 8u);
}
__attribute__((visibility("default"))) void __kwfex_gva_raw_store_u8(uint64_t va, uint32_t v)  { m1_store_u8(checked_off(va, 1u, 1), v); }
__attribute__((visibility("default"))) void __kwfex_gva_raw_store_u16(uint64_t va, uint32_t v) {
  uint64_t off = 0u;
  if (kwfex_mem1_page_slice_write_span(va, 2, (uint32_t)(uintptr_t)&off) >= 2) { m1_store_u16(off, v); return; }
  split_store_le(va, 2u, (uint64_t)v);
}
__attribute__((visibility("default"))) void __kwfex_gva_raw_store_u32(uint64_t va, uint32_t v) {
  uint64_t off = 0u;
  if (kwfex_mem1_page_slice_write_span(va, 4, (uint32_t)(uintptr_t)&off) >= 4) { m1_store_u32(off, v); return; }
  split_store_le(va, 4u, (uint64_t)v);
}
__attribute__((visibility("default"))) void __kwfex_gva_raw_store_u64(uint64_t va, uint64_t v) {
  uint64_t off = 0u;
  if (kwfex_mem1_page_slice_write_span(va, 8, (uint32_t)(uintptr_t)&off) >= 8) { m1_store_u64(off, v); return; }
  split_store_le(va, 8u, v);
}

static inline uint32_t rd_u32_p(const uint8_t *p, uint32_t off) {
  uint32_t v; __builtin_memcpy(&v, p + off, 4); return v;
}
static inline int32_t rd_i32_p(const uint8_t *p, uint32_t off) {
  int32_t v; __builtin_memcpy(&v, p + off, 4); return v;
}
static inline uint64_t rd_u64_p(const uint8_t *p, uint32_t off) {
  uint64_t v; __builtin_memcpy(&v, p + off, 8); return v;
}

/*
 * Stage G atomic-preflighted bulk-memory `mem0` fast paths:
 *   - Uses `memory.fill 0` (m1_fill_b) and `memory.copy 0 0` (m1_copy_g2g) on
 *     `kwfex_guest_mem.memory` (`memidx=0`, zero private-buffer bounce!).
 *   - Atomic preflight across ALL touched 4 KiB pages BEFORE writing 1 byte:
 *     returns -6 (CODE_FLAG), -5 (COW_RO), or -1 (UNMAPPED) with 0 mutation.
 *   - Direction-safe overlap handling (memmove semantics) across scattered 4K
 *     PFNs and arbitrary unaligned byte offsets.
 */
/* Internal unchecked span copy (caller MUST preflight all dst & src pages first!) */
static inline int32_t bulk_copy_span_unchecked(uint64_t dst_va, uint64_t src_va, uint64_t len) {
  if (len == 0u || dst_va == src_va) return 0;
  int overlap_backward = (dst_va > src_va) && (dst_va - src_va < len);
  if (!overlap_backward) {
    uint64_t pos = 0u;
    while (pos < len) {
      uint64_t rem = len - pos;
      int32_t ask = rem > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)rem;
      uint64_t dst_off = 0u, src_off = 0u;
      int32_t wg = cached_lookup_span(dst_va + pos, ask, (uint32_t)(uintptr_t)&dst_off, g_wmru, g_wcache, 1);
      if (wg <= 0) return wg;
      int32_t rg = cached_lookup_span(src_va + pos, wg, (uint32_t)(uintptr_t)&src_off, g_rmru, g_rcache, 0);
      if (rg <= 0) return rg;
      uint32_t n = (uint32_t)(rg < wg ? rg : wg);
      m1_copy_g2g(dst_off, src_off, n);
      pos += (uint64_t)n;
    }
  } else {
    uint64_t rem = len;
    while (rem > 0u) {
      uint64_t d_last = dst_va + rem - 1u;
      uint64_t s_last = src_va + rem - 1u;
      uint64_t d_avail = (d_last & (uint64_t)(VPN_SIZE - 1u)) + 1u;
      uint64_t s_avail = (s_last & (uint64_t)(VPN_SIZE - 1u)) + 1u;
      uint64_t chunk = rem;
      if (d_avail < chunk) chunk = d_avail;
      if (s_avail < chunk) chunk = s_avail;
      uint64_t d_start = dst_va + rem - chunk;
      uint64_t s_start = src_va + rem - chunk;
      uint64_t dst_off = 0u, src_off = 0u;
      int32_t wg = cached_lookup_span(d_start, (int32_t)chunk, (uint32_t)(uintptr_t)&dst_off, g_wmru, g_wcache, 1);
      if (wg <= 0) return wg;
      int32_t rg = cached_lookup_span(s_start, wg, (uint32_t)(uintptr_t)&src_off, g_rmru, g_rcache, 0);
      if (rg <= 0) return rg;
      uint32_t n = (uint32_t)(rg < wg ? rg : wg);
      if ((uint64_t)n < chunk) {
        uint64_t step = chunk - (uint64_t)n;
        d_start += step;
        s_start += step;
        wg = cached_lookup_span(d_start, (int32_t)n, (uint32_t)(uintptr_t)&dst_off, g_wmru, g_wcache, 1);
        if (wg <= 0) return wg;
        rg = cached_lookup_span(s_start, wg, (uint32_t)(uintptr_t)&src_off, g_rmru, g_rcache, 0);
        if (rg <= 0) return rg;
        n = (uint32_t)(rg < wg ? rg : wg);
      }
      m1_copy_g2g(dst_off, src_off, n);
      rem -= (uint64_t)n;
    }
  }
  return 0;
}

static inline int32_t bulk_fill_span_unchecked(uint64_t dst_va, uint32_t bv, uint64_t len) {
  uint64_t pos = 0u;
  while (pos < len) {
    uint64_t rem = len - pos;
    int32_t ask = rem > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)rem;
    uint64_t dst_off = 0u;
    int32_t got = cached_lookup_span(dst_va + pos, ask, (uint32_t)(uintptr_t)&dst_off, g_wmru, g_wcache, 1);
    if (got <= 0) return got;
    m1_fill_b(dst_off, bv, (uint32_t)got);
    pos += (uint64_t)(uint32_t)got;
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_bulk_fill_v1(uint64_t dst_va, uint32_t byte_val, uint64_t len) {
  if (len == 0u) return 0;
  if (dst_va > UINT64_MAX - (len - 1u)) return -1;
  maybe_sync_gen();
  epoch_bump();
  int32_t prc = kwfex_mem1_preflight_write_span(dst_va, len);
  if (prc != 0) return prc;
  return bulk_fill_span_unchecked(dst_va, byte_val & 0xffu, len);
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_bulk_copy_v1(uint64_t dst_va, uint64_t src_va, uint64_t len) {
  if (len == 0u || dst_va == src_va) return 0;
  if (dst_va > UINT64_MAX - (len - 1u)) return -1;
  if (src_va > UINT64_MAX - (len - 1u)) return -1;
  maybe_sync_gen();
  epoch_bump();
  int32_t wrc = kwfex_mem1_preflight_write_span(dst_va, len);
  if (wrc != 0) return wrc;
  int32_t rrc = kwfex_mem1_preflight_read_span(src_va, len);
  if (rrc != 0) return rrc;
  return bulk_copy_span_unchecked(dst_va, src_va, len);
}

/*
 * Stage H 2D strided rectangle bulk helpers:
 *   - `kwfex_mem1_bulk_rect_fill32_v1`: memory.fill 0 for uniform-byte BGRA,
 *     v128-unrolled kwfex_mem1_fill_u32 for general BGRA, exact byte-split at
 *     unaligned cross-4K boundaries.
 *   - `kwfex_mem1_bulk_rect_copy_v1`: 4-direction self-overlap safe (up, down,
 *     left, right) + arbitrary src_stride/dst_stride.
 *   - Both perform atomic multi-page preflight across ALL touched rows BEFORE
 *     mutating a single byte (-6 CODE_FLAG, -5 COW_RO, -1 UNMAPPED).
 */
static inline int32_t read_bytes_from_mem0(uint64_t va, uint8_t *dst, uint32_t len) {
  uint32_t done = 0u;
  while (done < len) {
    uint64_t off = 0u;
    int32_t got = cached_lookup_span(va + (uint64_t)done, (int32_t)(len - done),
                                     (uint32_t)(uintptr_t)&off, g_rmru, g_rcache, 0);
    if (got <= 0) return got;
    uint32_t n = (uint32_t)got;
    uint32_t i = 0u;
    while (i + 8u <= n) {
      uint64_t v = m1_load_u64(off + i);
      __builtin_memcpy(dst + done + i, &v, 8);
      i += 8u;
    }
    while (i < n) {
      dst[done + i] = (uint8_t)m1_load_u8(off + i);
      i++;
    }
    done += n;
  }
  return 0;
}

static inline int32_t preflight_rect_plane_no_epoch(
    uint64_t base_va, int32_t stride, uint32_t row_bytes, uint32_t height, int is_write) {
  uint64_t st = (uint64_t)(uint32_t)stride;
  uint64_t last_off = (uint64_t)(height - 1u) * st;
  uint64_t total_span = last_off + (uint64_t)row_bytes;
  if (row_bytes == st) {
    return is_write
        ? kwfex_mem1_preflight_write_span(base_va, total_span)
        : kwfex_mem1_preflight_read_span(base_va, total_span);
  }
  for (uint32_t y = 0u; y < height; ++y) {
    uint64_t row_va = base_va + (uint64_t)y * st;
    int32_t rc = is_write
        ? kwfex_mem1_preflight_write_span(row_va, (uint64_t)row_bytes)
        : kwfex_mem1_preflight_read_span(row_va, (uint64_t)row_bytes);
    if (rc != 0) return rc;
  }
  return 0;
}

static inline int32_t bulk_rect_fill32_exec(
    uint64_t dst_va, int32_t dst_stride, uint32_t width_px, uint32_t height, uint32_t bgra) {
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t row_bytes = (uint64_t)width_px * 4u;
  uint64_t total_span = (uint64_t)(height - 1u) * d_st + row_bytes;
  int packed = (row_bytes == d_st);
  int is_uniform = (((bgra & 0xffu) * 0x01010101u) == bgra);
  if (packed && is_uniform) {
    return bulk_fill_span_unchecked(dst_va, bgra & 0xffu, total_span);
  }
  uint32_t bv = bgra & 0xffu;
  for (uint32_t y = 0u; y < height; ++y) {
    uint64_t row_va = dst_va + (uint64_t)y * d_st;
    uint64_t pos = 0u;
    while (pos < row_bytes) {
      uint64_t rem = row_bytes - pos;
      int32_t ask = rem > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)rem;
      uint64_t dst_off = 0u;
      int32_t got = cached_lookup_span(row_va + pos, ask, (uint32_t)(uintptr_t)&dst_off, g_wmru, g_wcache, 1);
      if (got <= 0) return got;
      uint32_t n = (uint32_t)got;
      if (is_uniform) {
        m1_fill_b(dst_off, bv, n);
      } else if ((pos & 3u) == 0u && n >= 4u) {
        uint32_t cnt = n >> 2u;
        kwfex_mem1_fill_u32(dst_off, bgra, cnt);
        uint32_t done_b = cnt << 2u;
        for (uint32_t i = done_b; i < n; ++i) {
          m1_store_u8(dst_off + i, (bgra >> (((uint32_t)pos + i) & 3u) * 8u) & 0xffu);
        }
      } else {
        for (uint32_t i = 0u; i < n; ++i) {
          m1_store_u8(dst_off + i, (bgra >> (((uint32_t)pos + i) & 3u) * 8u) & 0xffu);
        }
      }
      pos += (uint64_t)n;
    }
  }
  return 0;
}

static inline int32_t bulk_rect_copy_exec(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    uint32_t width_px, uint32_t height) {
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t s_st = (uint64_t)(uint32_t)src_stride;
  if (dst_va == src_va && d_st == s_st) return 0;
  uint64_t row_bytes = (uint64_t)width_px * 4u;
  uint64_t d_last = (uint64_t)(height - 1u) * d_st;
  uint64_t s_last = (uint64_t)(height - 1u) * s_st;
  uint64_t d_total = d_last + row_bytes;
  if (row_bytes == d_st && row_bytes == s_st) {
    return bulk_copy_span_unchecked(dst_va, src_va, d_total);
  }
  if (dst_va >= src_va || (d_st != s_st && (dst_va + d_last) > (src_va + s_last))) {
    for (uint32_t i = height; i > 0u; --i) {
      uint32_t y = i - 1u;
      int32_t rc = bulk_copy_span_unchecked(
          dst_va + (uint64_t)y * d_st, src_va + (uint64_t)y * s_st, row_bytes);
      if (rc != 0) return rc;
    }
  } else {
    for (uint32_t y = 0u; y < height; ++y) {
      int32_t rc = bulk_copy_span_unchecked(
          dst_va + (uint64_t)y * d_st, src_va + (uint64_t)y * s_st, row_bytes);
      if (rc != 0) return rc;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_bulk_rect_fill32_v1(
    uint64_t dst_va, int32_t dst_stride, uint32_t width_px, uint32_t height, uint32_t bgra) {
  if (width_px == 0u || height == 0u) return 0;
  if (dst_stride <= 0 || width_px > 0x1ffffffeu) return -1;
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t row_bytes = (uint64_t)width_px * 4u;
  if (row_bytes > d_st) return -1;
  uint64_t last_off = (uint64_t)(height - 1u) * d_st;
  if (last_off > UINT64_MAX - row_bytes) return -1;
  uint64_t total_span = last_off + row_bytes;
  if (dst_va > UINT64_MAX - (total_span - 1u)) return -1;

  maybe_sync_gen();
  epoch_bump();
  int32_t prc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)row_bytes, height, 1);
  if (prc != 0) return prc;
  return bulk_rect_fill32_exec(dst_va, dst_stride, width_px, height, bgra);
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_bulk_rect_copy_v1(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    uint32_t width_px, uint32_t height) {
  if (width_px == 0u || height == 0u) return 0;
  if (dst_stride <= 0 || src_stride <= 0 || width_px > 0x1ffffffeu) return -1;
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t s_st = (uint64_t)(uint32_t)src_stride;
  uint64_t row_bytes = (uint64_t)width_px * 4u;
  if (row_bytes > d_st || row_bytes > s_st) return -1;
  uint64_t d_last = (uint64_t)(height - 1u) * d_st;
  uint64_t s_last = (uint64_t)(height - 1u) * s_st;
  if (d_last > UINT64_MAX - row_bytes || s_last > UINT64_MAX - row_bytes) return -1;
  uint64_t d_total = d_last + row_bytes;
  uint64_t s_total = s_last + row_bytes;
  if (dst_va > UINT64_MAX - (d_total - 1u) || src_va > UINT64_MAX - (s_total - 1u)) return -1;
  if (dst_va == src_va && d_st == s_st) return 0;

  maybe_sync_gen();
  epoch_bump();
  int32_t wrc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)row_bytes, height, 1);
  if (wrc != 0) return wrc;
  int32_t rrc = preflight_rect_plane_no_epoch(src_va, src_stride, (uint32_t)row_bytes, height, 0);
  if (rrc != 0) return rrc;
  return bulk_rect_copy_exec(dst_va, dst_stride, src_va, src_stride, width_px, height);
}

/*
 * Stage H GuestVA single-threaded atomic-preflighted RMW helpers (ABI 10
 * non-shared memory contract: NOT cross-thread hardware atomics).
 * Fails closed with -6 (CODE_FLAG), -5 (COW_RO), or -1 (UNMAPPED) and 0 write.
 */
__attribute__((visibility("default")))
int32_t kwfex_mem1_guest_atomic_fetch_add_u32_v1(uint64_t va, uint32_t addend, uint64_t out_old_ptr) {
  if (va > UINT64_MAX - 3u) return -1;
  maybe_sync_gen();
  epoch_bump();
  int32_t prc = kwfex_mem1_preflight_write_span(va, 4u);
  if (prc != 0) return prc;
  uint64_t off = 0u;
  uint32_t old_val = 0u;
  if (cached_lookup_span(va, 4, (uint32_t)(uintptr_t)&off, g_wmru, g_wcache, 1) >= 4) {
    old_val = m1_load_u32(off);
    m1_store_u32(off, old_val + addend);
  } else {
    old_val = (uint32_t)split_load_le(va, 4u);
    split_store_le(va, 4u, (uint64_t)(old_val + addend));
  }
  if (out_old_ptr != 0u) *(uint32_t *)(uintptr_t)out_old_ptr = old_val;
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_guest_atomic_cmpxchg_u32_v1(
    uint64_t va, uint32_t expected, uint32_t desired, uint64_t out_old_ptr) {
  if (va > UINT64_MAX - 3u) return -1;
  maybe_sync_gen();
  epoch_bump();
  int32_t prc = kwfex_mem1_preflight_write_span(va, 4u);
  if (prc != 0) return prc;
  uint64_t off = 0u;
  uint32_t old_val = 0u;
  if (cached_lookup_span(va, 4, (uint32_t)(uintptr_t)&off, g_wmru, g_wcache, 1) >= 4) {
    old_val = m1_load_u32(off);
    if (old_val == expected) m1_store_u32(off, desired);
  } else {
    old_val = (uint32_t)split_load_le(va, 4u);
    if (old_val == expected) split_store_le(va, 4u, (uint64_t)desired);
  }
  if (out_old_ptr != 0u) *(uint32_t *)(uintptr_t)out_old_ptr = old_val;
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_dispatch_v1(const void *req_ptr, int32_t *status_out) {
  maybe_sync_gen();
  epoch_bump();
  if (req_ptr && status_out) {
    const uint8_t *p = (const uint8_t *)req_ptr;
    uint32_t magic = rd_u32_p(p, 0);
    uint32_t ver   = rd_u32_p(p, 4);
    uint32_t op    = rd_u32_p(p, 8);
    uint32_t fmt   = rd_u32_p(p, 12);
    uint32_t nrect = rd_u32_p(p, 16);
    uint32_t flags = rd_u32_p(p, 52);
    uint64_t rva   = rd_u64_p(p, 32);
    if (magic == 0x4b504631u && ver == 1u && fmt == 0u && nrect == 1u && rva != 0u &&
        (op == 1u || op == 2u || op == 3u) && (flags & ~3u) == 0u) {
      int32_t dw = rd_i32_p(p, 64 + 16), dh = rd_i32_p(p, 64 + 20), dst = rd_i32_p(p, 64 + 24);
      uint32_t dbpp = rd_u32_p(p, 64 + 28), dfmt = rd_u32_p(p, 64 + 56);
      uint64_t dbits = rd_u64_p(p, 64 + 0);
      if (dbpp == 32u && (dfmt >> 16) == 0u && rd_u32_p(p, 64 + 60) == 0u && dw > 0 && dh > 0 && dst > 0) {
        uint64_t roff = 0u;
        if (cached_lookup_span(rva, 16, (uint32_t)(uintptr_t)&roff, g_rmru, g_rcache, 0) >= 16) {
          int32_t rl = (int32_t)m1_load_u32(roff + 0u);
          int32_t rt = (int32_t)m1_load_u32(roff + 4u);
          int32_t rr = (int32_t)m1_load_u32(roff + 8u);
          int32_t rb = (int32_t)m1_load_u32(roff + 12u);
          int32_t rw = rr - rl, rh = rb - rt;
          if (rl >= 0 && rt >= 0 && rw > 0 && rh > 0 && rr <= dw && rb <= dh) {
            /* Stage I fast path: route pure solid (and_mask==0) and R2_COPYPEN (rop2==13)
             * single-rect 32bpp ops directly through atomic-preflighted Bulk2D mem0 helpers
             * (closes the 112x-127x padded-stride sub-rect copy regression!).
             * Blend (op==3) and all other ops stay 100% on verbatim Wine 11.0 primitives.c. */
            if (op == 1u && rd_u32_p(p, 40) == 0u) {
              uint32_t xor_m = rd_u32_p(p, 44);
              uint64_t dy   = (uint64_t)rt * (uint64_t)(uint32_t)dst;
              uint64_t dx   = (uint64_t)rl * 4u;
              uint64_t dlen = (uint64_t)(rh - 1) * (uint64_t)(uint32_t)dst + (uint64_t)rw * 4u;
              if (dbits <= UINT64_MAX - dy && dbits + dy <= UINT64_MAX - dx &&
                  (dbits + dy + dx) <= UINT64_MAX - (dlen - 1u)) {
                int32_t st = kwfex_mem1_bulk_rect_fill32_v1(
                    dbits + dy + dx, dst, (uint32_t)rw, (uint32_t)rh, xor_m);
                *status_out = st;
                return st == 0 ? 0 : -1;
              }
            }
            if (op == 2u && rd_i32_p(p, 28) == 13 &&
                rd_u32_p(p, 128 + 28) == 32u &&
                (rd_u32_p(p, 128 + 56) >> 16) == 0u && rd_u32_p(p, 128 + 60) == 0u) {
              int32_t sw = rd_i32_p(p, 128 + 16), sh = rd_i32_p(p, 128 + 20), sst = rd_i32_p(p, 128 + 24);
              int32_t ox = rd_i32_p(p, 20), oy = rd_i32_p(p, 24);
              uint64_t sbits = rd_u64_p(p, 128 + 0);
              int64_t sx = (int64_t)rl + ox, sy = (int64_t)rt + oy;
              if (sw > 0 && sh > 0 && sst > 0 && sx >= 0 && sy >= 0 && sx + rw <= sw && sy + rh <= sh) {
                uint64_t dy = (uint64_t)rt * (uint64_t)(uint32_t)dst;
                uint64_t dx = (uint64_t)rl * 4u;
                uint64_t sy_off = (uint64_t)sy * (uint64_t)(uint32_t)sst;
                uint64_t sx_off = (uint64_t)sx * 4u;
                uint64_t dlen = (uint64_t)(rh - 1) * (uint64_t)(uint32_t)dst + (uint64_t)rw * 4u;
                uint64_t slen = (uint64_t)(rh - 1) * (uint64_t)(uint32_t)sst + (uint64_t)rw * 4u;
                if (dbits <= UINT64_MAX - dy && dbits + dy <= UINT64_MAX - dx &&
                    (dbits + dy + dx) <= UINT64_MAX - (dlen - 1u) &&
                    sbits <= UINT64_MAX - sy_off && sbits + sy_off <= UINT64_MAX - sx_off &&
                    (sbits + sy_off + sx_off) <= UINT64_MAX - (slen - 1u)) {
                  uint64_t dva = dbits + dy + dx;
                  uint64_t sva = sbits + sy_off + sx_off;
                  int cross_ov = (dst != sst) && !((dva + dlen <= sva) || (sva + slen <= dva));
                  if (!cross_ov) {
                    int32_t st = kwfex_mem1_bulk_rect_copy_v1(
                        dva, dst, sva, sst, (uint32_t)rw, (uint32_t)rh);
                    *status_out = st;
                    return st == 0 ? 0 : -1;
                  }
                }
              }
            }
            uint64_t dy   = (uint64_t)rt * (uint64_t)(uint32_t)dst;
            uint64_t dx   = (uint64_t)rl * 4u;
            uint64_t dlen = (uint64_t)(rh - 1) * (uint64_t)(uint32_t)dst + (uint64_t)rw * 4u;
            if (dst == rw * 4 && dbits <= UINT64_MAX - dy && dbits + dy <= UINT64_MAX - dx) {
              uint64_t dstart = dbits + dy + dx;
              if (dstart <= UINT64_MAX - dlen) {
                g_dst_bound_start = dstart;
                g_dst_bound_end   = dstart + dlen;
              }
            }
            if ((op == 2u || op == 3u) && rd_u32_p(p, 128 + 28) == 32u &&
                (rd_u32_p(p, 128 + 56) >> 16) == 0u && rd_u32_p(p, 128 + 60) == 0u) {
              int32_t sw = rd_i32_p(p, 128 + 16), sh = rd_i32_p(p, 128 + 20), sst = rd_i32_p(p, 128 + 24);
              int32_t ox = rd_i32_p(p, 20), oy = rd_i32_p(p, 24);
              uint64_t sbits = rd_u64_p(p, 128 + 0);
              int64_t sx = (int64_t)rl + ox, sy = (int64_t)rt + oy;
              if (sw > 0 && sh > 0 && sst > 0 && sx >= 0 && sy >= 0 && sx + rw <= sw && sy + rh <= sh) {
                uint64_t sy_off = (uint64_t)sy * (uint64_t)(uint32_t)sst;
                uint64_t sx_off = (uint64_t)sx * 4u;
                uint64_t slen   = (uint64_t)(rh - 1) * (uint64_t)(uint32_t)sst + (uint64_t)rw * 4u;
                if (sst == rw * 4 && sbits <= UINT64_MAX - sy_off && sbits + sy_off <= UINT64_MAX - sx_off) {
                  uint64_t sstart = sbits + sy_off + sx_off;
                  if (sstart <= UINT64_MAX - slen) {
                    g_src_bound_start = sstart;
                    g_src_bound_end   = sstart + slen;
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  return kwfex_wine_dib_prim_dispatch_v1(req_ptr, status_out);
}

/*
 * Stage L zero-copy GuestVA KPF1 batch entrypoint (`1..256` descriptors):
 *   - Reads 192 B KPF1 descriptors directly from `mem0` (`batch_va`) with ONE
 *     `maybe_sync_gen()` + ONE `epoch_bump()` across the entire batch.
 *   - Phase 1 performs ATOMIC whole-batch preflight across ALL items BEFORE
 *     mutating byte 0 (`-6 CODE_FLAG`, `-5 COW_RO`, `-1 UNMAPPED` on item N-1
 *     leave items 0..N-1 100% untouched with zero JS bypass on CODE_FLAG!).
 *   - Phase 2 executes single-rect 32bpp pure `solid` (`and_mask==0`) and
 *     `R2_COPYPEN` (`rop2==13`) via Bulk2D `memory.fill 0` / `memory.copy 0 0`
 *     (crossing-stride overlapping copies delegate to verbatim Wine 11.0), and
 *     100% of `blend` (`op==3`) via verbatim Wine 11.0 `primitives.c`
 *     (`pixelMathChanges=0`).
 */
#define KWFEX_MEM1_MAX_BATCH_COUNT    256u
#define KWFEX_MEM1_KPF1_BYTES         192u
#define KPF1_GLYPH_PRESERVE_DST_ALPHA 0x1u
#define KPF1_GLYPH_WINE_AA16          0x2u /* op=4: Wine 11.0 0..16 intensity map; mask_va = 128B ranges[17] hdr + mask */
#define KPF1_GLYPH_ZERO_DST_ALPHA     0x4u
#define KPF1_WINE_AA16_HDR_BYTES      128u
#define KPF1_ROP3_PATCOPY             0x00F00021u
#define KPF1_ROP3_PATINVERT           0x005A0049u
#define KPF1_ROP3_DSTINVERT           0x00550009u

typedef struct {
  uint32_t op;
  uint32_t kpf1_flags;
  uint32_t rw, rh;
  uint32_t src_rw, src_rh;
  int32_t  dst_stride, src_stride;
  int32_t  ox, oy;
  uint32_t xor_m;
  uint32_t rop3;
  uint64_t dst_va, src_va, hdr_va;
  uint64_t dlen, slen;
  uint64_t fast_dst_off, fast_src_off;
  uint8_t  fast_ok;
  uint8_t  cross_stride_overlap;
} batch_parsed_t;

static batch_parsed_t g_batch_parsed[KWFEX_MEM1_MAX_BATCH_COUNT];
static uint8_t        g_batch_reqs[KWFEX_MEM1_MAX_BATCH_COUNT][KWFEX_MEM1_KPF1_BYTES];

static inline void bulk_rect_fill32_fast_off(
    uint64_t d_off, int32_t dst_stride, uint32_t width_px, uint32_t height, uint32_t bgra) {
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t row_bytes = (uint64_t)width_px * 4u;
  int is_uniform = (((bgra & 0xffu) * 0x01010101u) == bgra);
  if (row_bytes == d_st && is_uniform) {
    uint32_t total = (uint32_t)((uint64_t)(height - 1u) * d_st + row_bytes);
    m1_fill_b(d_off, bgra & 0xffu, total);
    return;
  }
  uint32_t bv = bgra & 0xffu;
  for (uint32_t y = 0u; y < height; ++y) {
    uint64_t row_off = d_off + (uint64_t)y * d_st;
    if (is_uniform) {
      m1_fill_b(row_off, bv, (uint32_t)row_bytes);
    } else {
      kwfex_mem1_fill_u32(row_off, bgra, width_px);
    }
  }
}

static inline void bulk_rect_copy_fast_off(
    uint64_t d_off, int32_t dst_stride,
    uint64_t s_off, int32_t src_stride,
    uint32_t width_px, uint32_t height) {
  if (d_off == s_off && dst_stride == src_stride) return;
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t s_st = (uint64_t)(uint32_t)src_stride;
  uint64_t row_bytes = (uint64_t)width_px * 4u;
  if (row_bytes == d_st && row_bytes == s_st) {
    uint32_t total = (uint32_t)((uint64_t)(height - 1u) * d_st + row_bytes);
    m1_copy_g2g(d_off, s_off, total);
    return;
  }
  if (d_off >= s_off) {
    for (uint32_t i = height; i > 0u; --i) {
      uint32_t y = i - 1u;
      m1_copy_g2g(d_off + (uint64_t)y * d_st, s_off + (uint64_t)y * s_st, (uint32_t)row_bytes);
    }
  } else {
    for (uint32_t y = 0u; y < height; ++y) {
      m1_copy_g2g(d_off + (uint64_t)y * d_st, s_off + (uint64_t)y * s_st, (uint32_t)row_bytes);
    }
  }
}

static inline int32_t parse_and_validate_kpf1(const uint8_t req[KWFEX_MEM1_KPF1_BYTES], batch_parsed_t *out) {
  uint32_t magic = rd_u32_p(req, 0);
  uint32_t ver   = rd_u32_p(req, 4);
  uint32_t op    = rd_u32_p(req, 8);
  uint32_t fmt   = rd_u32_p(req, 12);
  uint32_t nrect = rd_u32_p(req, 16);
  uint32_t flags = rd_u32_p(req, 52);
  uint64_t rva   = rd_u64_p(req, 32);
  uint32_t flag_mask = (op == 4u || op == 5u) ? ~7u : ~3u;
  if (magic != 0x4b504631u || ver != 1u || fmt != 0u || nrect != 1u || rva == 0u ||
      (op < 1u || op > 7u) || (flags & flag_mask) != 0u) {
    return 1;
  }
  int32_t dw = rd_i32_p(req, 64 + 16), dh = rd_i32_p(req, 64 + 20), dst = rd_i32_p(req, 64 + 24);
  uint32_t dbpp = rd_u32_p(req, 64 + 28), dfmt = rd_u32_p(req, 64 + 56);
  uint64_t dbits = rd_u64_p(req, 64 + 0);
  if (dbpp != 32u || (dfmt >> 16) != 0u || rd_u32_p(req, 64 + 60) != 0u || dw <= 0 || dh <= 0 || dst <= 0) {
    return 1;
  }
  if (rva > UINT64_MAX - 15u) return -1;
  int32_t rc_r = kwfex_mem1_preflight_read_span(rva, 16u);
  if (rc_r != 0) return rc_r;
  uint8_t rb_bytes[16];
  if (read_bytes_from_mem0(rva, rb_bytes, 16u) != 0) return -1;
  int32_t rl = rd_i32_p(rb_bytes, 0);
  int32_t rt = rd_i32_p(rb_bytes, 4);
  int32_t rr = rd_i32_p(rb_bytes, 8);
  int32_t rb = rd_i32_p(rb_bytes, 12);
  int32_t rw = rr - rl, rh = rb - rt;
  if (rl < 0 || rt < 0 || rw <= 0 || rh <= 0 || rr > dw || rb > dh) return 1;
  if ((uint32_t)rw > 0x1ffffffeu) return -1;
  uint64_t row_bytes = (uint64_t)(uint32_t)rw * 4u;
  uint64_t d_st = (uint64_t)(uint32_t)dst;
  if (row_bytes > d_st) return -1;
  uint64_t dy = (uint64_t)rt * d_st;
  uint64_t dx = (uint64_t)rl * 4u;
  uint64_t d_last = (uint64_t)(uint32_t)(rh - 1) * d_st;
  if (d_last > UINT64_MAX - row_bytes) return -1;
  uint64_t dlen = d_last + row_bytes;
  if (dbits > UINT64_MAX - dy || dbits + dy > UINT64_MAX - dx) return -1;
  uint64_t dva = dbits + dy + dx;
  if (dva > UINT64_MAX - (dlen - 1u)) return -1;

  out->op = op;
  out->kpf1_flags = flags;
  out->rw = (uint32_t)rw;
  out->rh = (uint32_t)rh;
  out->src_rw = (uint32_t)rw;
  out->src_rh = (uint32_t)rh;
  out->dst_stride = dst;
  out->src_stride = 0;
  out->ox = rl;
  out->oy = rt;
  out->xor_m = rd_u32_p(req, 44);
  out->rop3 = rd_u32_p(req, 28);
  out->dst_va = dva;
  out->src_va = 0u;
  out->hdr_va = 0u;
  out->dlen = dlen;
  out->slen = 0u;
  out->fast_dst_off = 0u;
  out->fast_src_off = 0u;
  out->fast_ok = 0u;
  out->cross_stride_overlap = 0u;

  if (op == 1u) {
    if (rd_u32_p(req, 40) != 0u) return 1;
    return 0;
  }
  if (op == 6u) {
    uint32_t rop3 = rd_u32_p(req, 28);
    if (rop3 != KPF1_ROP3_PATCOPY && rop3 != KPF1_ROP3_PATINVERT && rop3 != KPF1_ROP3_DSTINVERT) {
      return 1;
    }
    out->rop3 = rop3;
    out->ox = rl - rd_i32_p(req, 20);
    out->oy = rt - rd_i32_p(req, 24);
    if (rop3 == KPF1_ROP3_DSTINVERT) return 0;
    uint32_t sbpp = rd_u32_p(req, 128 + 28);
    int32_t sw = rd_i32_p(req, 128 + 16), sh = rd_i32_p(req, 128 + 20), sst = rd_i32_p(req, 128 + 24);
    uint64_t sbits = rd_u64_p(req, 128 + 0);
    if (sbpp != 32u || sw != 8 || sh != 8 || sst < 32 || sbits == 0u ||
        (rd_u32_p(req, 128 + 56) >> 16) != 0u || rd_u32_p(req, 128 + 60) != 0u) {
      return 1;
    }
    uint64_t slen = (uint64_t)7u * (uint64_t)(uint32_t)sst + 32u;
    if (sbits > UINT64_MAX - (slen - 1u)) return -1;
    out->src_va = sbits;
    out->src_stride = sst;
    out->src_rw = 8u;
    out->src_rh = 8u;
    out->slen = slen;
    return 0;
  }
  if (op == 7u) {
    uint32_t sbpp = rd_u32_p(req, 128 + 28);
    int32_t sw = rd_i32_p(req, 128 + 16), sh = rd_i32_p(req, 128 + 20), sst = rd_i32_p(req, 128 + 24);
    int32_t ox = rd_i32_p(req, 20), oy = rd_i32_p(req, 24);
    uint64_t sbits = rd_u64_p(req, 128 + 0);
    if (sbpp != 32u || sw <= 0 || sh <= 0 || sst <= 0 || sbits == 0u ||
        (rd_u32_p(req, 128 + 56) >> 16) != 0u || rd_u32_p(req, 128 + 60) != 0u) {
      return 1;
    }
    uint32_t packed = rd_u32_p(req, 44);
    uint32_t srw = (packed == 0u) ? (uint32_t)sw : (packed & 0xffffu);
    uint32_t srh = (packed == 0u) ? (uint32_t)sh : (packed >> 16u);
    if (srw == 0u || srh == 0u || ox < 0 || oy < 0 ||
        (uint64_t)(uint32_t)ox + srw > (uint64_t)(uint32_t)sw ||
        (uint64_t)(uint32_t)oy + srh > (uint64_t)(uint32_t)sh) {
      return 1;
    }
    uint64_t s_st = (uint64_t)(uint32_t)sst;
    uint64_t s_row = (uint64_t)srw * 4u;
    if (s_row > s_st) return -1;
    uint64_t sy_off = (uint64_t)(uint32_t)oy * s_st;
    uint64_t sx_off = (uint64_t)(uint32_t)ox * 4u;
    uint64_t s_last = (uint64_t)(srh - 1u) * s_st;
    if (s_last > UINT64_MAX - s_row) return -1;
    uint64_t slen = s_last + s_row;
    if (sbits > UINT64_MAX - sy_off || sbits + sy_off > UINT64_MAX - sx_off) return -1;
    uint64_t sva = sbits + sy_off + sx_off;
    if (sva > UINT64_MAX - (slen - 1u)) return -1;
    uint64_t dend = dva + (dlen - 1u);
    uint64_t send = sva + (slen - 1u);
    if (!(dend < sva || send < dva)) return -7;
    out->src_va = sva;
    out->src_stride = sst;
    out->src_rw = srw;
    out->src_rh = srh;
    out->slen = slen;
    return 0;
  }
  if (op == 2u && rd_i32_p(req, 28) != 13) return 1;
  uint32_t expect_sbpp = (op == 4u) ? 8u : 32u;
  if (rd_u32_p(req, 128 + 28) != expect_sbpp || (rd_u32_p(req, 128 + 56) >> 16) != 0u || rd_u32_p(req, 128 + 60) != 0u) {
    return 1;
  }
  int32_t sw = rd_i32_p(req, 128 + 16), sh = rd_i32_p(req, 128 + 20), sst = rd_i32_p(req, 128 + 24);
  int32_t ox = rd_i32_p(req, 20), oy = rd_i32_p(req, 24);
  uint64_t sbits = rd_u64_p(req, 128 + 0);
  int64_t sx = (int64_t)rl + ox, sy = (int64_t)rt + oy;
  if (sw <= 0 || sh <= 0 || sst <= 0 || sx < 0 || sy < 0 || sx + rw > sw || sy + rh > sh) return 1;
  uint64_t s_st = (uint64_t)(uint32_t)sst;
  uint64_t s_row = (op == 4u) ? (uint64_t)(uint32_t)rw : row_bytes;
  if (s_row > s_st) return -1;
  uint64_t sy_off = (uint64_t)sy * s_st;
  uint64_t sx_off = (op == 4u) ? (uint64_t)sx : ((uint64_t)sx * 4u);
  uint64_t s_last = (uint64_t)(uint32_t)(rh - 1) * s_st;
  if (s_last > UINT64_MAX - s_row) return -1;
  uint64_t slen = s_last + s_row;
  uint64_t hdr_off = 0u;
  if (op == 4u && (flags & KPF1_GLYPH_WINE_AA16) != 0u) {
    if (sbits == 0u || sbits > UINT64_MAX - (uint64_t)KPF1_WINE_AA16_HDR_BYTES) return -1;
    out->hdr_va = sbits;
    hdr_off = (uint64_t)KPF1_WINE_AA16_HDR_BYTES;
  }
  uint64_t sbase = sbits + hdr_off;
  if (sbase > UINT64_MAX - sy_off || sbase + sy_off > UINT64_MAX - sx_off) return -1;
  uint64_t sva = sbase + sy_off + sx_off;
  if (sva > UINT64_MAX - (slen - 1u)) return -1;

  out->src_stride = sst;
  out->src_va = sva;
  out->slen = slen;
  if (op == 2u && d_st != s_st) {
    int disjoint = (dva + dlen <= sva) || (sva + slen <= dva);
    if (!disjoint) out->cross_stride_overlap = 1u;
  }
  return 0;
}

static inline int32_t glyph_alpha8_exec(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t mask_va, int32_t mask_stride,
    uint32_t width_px, uint32_t height,
    uint32_t fg_bgra);
static inline int32_t glyph_wine_aa16_exec(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t hdr_va, uint64_t mask_va, int32_t mask_stride,
    uint32_t width_px, uint32_t height,
    uint32_t fg_bgra);
static inline int32_t glyph_subpixel_lcd_exec(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t lcd_mask_va, int32_t mask_stride,
    uint32_t width_px, uint32_t height,
    uint32_t fg_bgra, uint32_t zero_dst_alpha);
static inline int32_t pat_blt_exec(
    uint64_t dst_va, int32_t dst_stride,
    uint32_t width_px, uint32_t height,
    uint64_t pat_va, int32_t pat_stride,
    int32_t pat_x0, int32_t pat_y0, uint32_t rop3);
static inline int32_t stretch_wine_exact_exec(
    uint64_t dst_va, int32_t dst_stride, uint32_t dst_w, uint32_t dst_h,
    uint64_t src_va, int32_t src_stride, uint32_t src_w, uint32_t src_h);

__attribute__((visibility("default")))
int32_t kwfex_mem1_dispatch_batch_v1(uint64_t batch_va, uint32_t count) {
  if (count == 0u) return 0;
  if (batch_va == 0u || count > KWFEX_MEM1_MAX_BATCH_COUNT) return -1;
  uint64_t total_desc_bytes = (uint64_t)count * (uint64_t)KWFEX_MEM1_KPF1_BYTES;
  if (batch_va > UINT64_MAX - (total_desc_bytes - 1u)) return -1;

  maybe_sync_gen();
  epoch_bump();

  int32_t prc = kwfex_mem1_preflight_read_span(batch_va, total_desc_bytes);
  if (prc != 0) return prc;

  /* Phase 1: Single-pass parse + atomic whole-batch preflight + 1-lookup fast-off cache.
   * Zero bytes mutated on any fault/reject (-6 CODE_FLAG, -5 COW_RO, -1 UNMAPPED)! */
  for (uint32_t i = 0u; i < count; ++i) {
    uint8_t req[KWFEX_MEM1_KPF1_BYTES];
    if (read_bytes_from_mem0(batch_va + (uint64_t)i * (uint64_t)KWFEX_MEM1_KPF1_BYTES, req, KWFEX_MEM1_KPF1_BYTES) != 0) {
      return -1;
    }
    batch_parsed_t *it = &g_batch_parsed[i];
    int32_t vrc = parse_and_validate_kpf1(req, it);
    if (vrc != 0) return vrc;
    uint32_t row_bytes = it->rw * 4u;

    if (it->op == 1u && it->dlen <= (uint64_t)WIN_SIZE) {
      uint64_t doff = 0u;
      int32_t dg = kwfex_mem1_dtlb_lookup_span_direct(&g_dtlb, it->dst_va, (int32_t)it->dlen, 1, &doff);
      if (dg == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
      if (dg == (int32_t)it->dlen) {
        it->fast_dst_off = doff;
        it->fast_ok = 1u;
        continue;
      }
    } else if (it->op == 2u && !it->cross_stride_overlap &&
               it->dlen <= (uint64_t)WIN_SIZE && it->slen <= (uint64_t)WIN_SIZE) {
      uint64_t doff = 0u, soff = 0u;
      int32_t dg = kwfex_mem1_dtlb_lookup_span_direct(&g_dtlb, it->dst_va, (int32_t)it->dlen, 1, &doff);
      if (dg == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
      if (dg == (int32_t)it->dlen) {
        int32_t sg = kwfex_mem1_dtlb_lookup_span_direct(&g_dtlb, it->src_va, (int32_t)it->slen, 0, &soff);
        if (sg == (int32_t)it->slen) {
          it->fast_dst_off = doff;
          it->fast_src_off = soff;
          it->fast_ok = 1u;
          continue;
        }
      }
    }

    int32_t wrc = preflight_rect_plane_no_epoch(it->dst_va, it->dst_stride, row_bytes, it->rh, 1);
    if (wrc != 0) return wrc;
    if (it->op == 3u || it->op == 4u || it->op == 5u || (it->op == 6u && it->rop3 != KPF1_ROP3_PATCOPY)) {
      int32_t drc = preflight_rect_plane_no_epoch(it->dst_va, it->dst_stride, row_bytes, it->rh, 0);
      if (drc != 0) return drc;
    }
    if (it->op >= 2u && !(it->op == 6u && it->rop3 == KPF1_ROP3_DSTINVERT)) {
      if (it->op == 4u && (it->kpf1_flags & KPF1_GLYPH_WINE_AA16) != 0u) {
        int32_t hrc = kwfex_mem1_preflight_read_span(it->hdr_va, (uint64_t)KPF1_WINE_AA16_HDR_BYTES);
        if (hrc != 0) return hrc;
      }
      uint32_t s_row = (it->op == 4u) ? it->rw : (it->op == 6u ? 32u : (it->op == 7u ? it->src_rw * 4u : row_bytes));
      uint32_t s_h = (it->op == 6u) ? 8u : (it->op == 7u ? it->src_rh : it->rh);
      int32_t src_rc = preflight_rect_plane_no_epoch(it->src_va, it->src_stride, s_row, s_h, 0);
      if (src_rc != 0) return src_rc;
    }
    if (it->op == 3u || it->cross_stride_overlap) {
      __builtin_memcpy(g_batch_reqs[i], req, KWFEX_MEM1_KPF1_BYTES);
    }
  }

  /* Phase 2: Commit cached items (ZERO re-parse, ZERO extra epoch_bump()!). */
  for (uint32_t i = 0u; i < count; ++i) {
    const batch_parsed_t *it = &g_batch_parsed[i];
    if (it->op == 1u) {
      if (it->fast_ok) {
        bulk_rect_fill32_fast_off(it->fast_dst_off, it->dst_stride, it->rw, it->rh, it->xor_m);
      } else {
        int32_t rc = bulk_rect_fill32_exec(it->dst_va, it->dst_stride, it->rw, it->rh, it->xor_m);
        if (rc != 0) return rc;
      }
    } else if (it->op == 2u && !it->cross_stride_overlap) {
      if (it->fast_ok) {
        bulk_rect_copy_fast_off(it->fast_dst_off, it->dst_stride, it->fast_src_off, it->src_stride, it->rw, it->rh);
      } else {
        int32_t rc = bulk_rect_copy_exec(it->dst_va, it->dst_stride, it->src_va, it->src_stride, it->rw, it->rh);
        if (rc != 0) return rc;
      }
    } else if (it->op == 4u) {
      int32_t rc = (it->kpf1_flags & KPF1_GLYPH_WINE_AA16) != 0u
          ? glyph_wine_aa16_exec(it->dst_va, it->dst_stride, it->hdr_va, it->src_va, it->src_stride, it->rw, it->rh, it->xor_m)
          : glyph_alpha8_exec(it->dst_va, it->dst_stride, it->src_va, it->src_stride, it->rw, it->rh, it->xor_m);
      if (rc != 0) return rc;
    } else if (it->op == 5u) {
      int32_t rc = glyph_subpixel_lcd_exec(it->dst_va, it->dst_stride, it->src_va, it->src_stride, it->rw, it->rh, it->xor_m,
                                           (it->kpf1_flags & KPF1_GLYPH_ZERO_DST_ALPHA) != 0u);
      if (rc != 0) return rc;
    } else if (it->op == 6u) {
      int32_t rc = pat_blt_exec(it->dst_va, it->dst_stride, it->rw, it->rh,
                                it->src_va, it->src_stride, it->ox, it->oy, it->rop3);
      if (rc != 0) return rc;
    } else if (it->op == 7u) {
      int32_t rc = stretch_wine_exact_exec(it->dst_va, it->dst_stride, it->rw, it->rh,
                                           it->src_va, it->src_stride, it->src_rw, it->src_rh);
      if (rc != 0) return rc;
    } else {
      g_dst_bound_start = g_dst_bound_end = 0u;
      g_src_bound_start = g_src_bound_end = 0u;
      uint32_t row_bytes = it->rw * 4u;
      if ((uint32_t)it->dst_stride == row_bytes && it->dst_va <= UINT64_MAX - it->dlen) {
        g_dst_bound_start = it->dst_va;
        g_dst_bound_end   = it->dst_va + it->dlen;
      }
      if ((uint32_t)it->src_stride == row_bytes && it->src_va <= UINT64_MAX - it->slen) {
        g_src_bound_start = it->src_va;
        g_src_bound_end   = it->src_va + it->slen;
      }
      int32_t st_out = 0;
      int32_t rc = kwfex_wine_dib_prim_dispatch_v1(g_batch_reqs[i], &st_out);
      if (rc != 0 || st_out != 0) return st_out != 0 ? st_out : -1;
    }
  }
  g_dst_bound_start = g_dst_bound_end = 0u;
  g_src_bound_start = g_src_bound_end = 0u;
  return 0;
}

/*
 * Stage M SIMD128 (i16x8) 8-bit grayscale glyph alpha mask compositor directly on `mem0`.
 * Directly unblocks Nuklear's 7,140 glyph barrier flushes (#8470/#8472)!
 *   out_c = (fg_c * a + dst_c * (255 - a) + 127) / 255   (exact overflow-free div255 in i16x8!)
 * Atomic whole-rect preflight (dst W + dst R + mask R) BEFORE mutating byte 0.
 */
static inline v128_t div255_u16x8(v128_t x) {
  v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(128));
  return wasm_u16x8_shr(wasm_i16x8_add(t, wasm_u16x8_shr(t, 8)), 8);
}

static inline uint32_t blend_glyph_ch_scalar(uint32_t fg, uint32_t dst, uint32_t a) {
  uint32_t t = fg * a + dst * (255u - a) + 128u;
  return (t + (t >> 8u)) >> 8u;
}

static inline void glyph_alpha8_blend_4px_simd(
    uint64_t dst_off, uint32_t m4, v128_t fg16, v128_t fg_bgra_splat) {
  if (m4 == 0u) return;
  if (m4 == 0xffffffffu) {
    m1_store_v128(dst_off, fg_bgra_splat);
    return;
  }
  int16_t a0 = (int16_t)(m4 & 0xffu);
  int16_t a1 = (int16_t)((m4 >> 8u) & 0xffu);
  int16_t a2 = (int16_t)((m4 >> 16u) & 0xffu);
  int16_t a3 = (int16_t)(m4 >> 24u);
  v128_t a_lo = wasm_i16x8_make(a0, a0, a0, a0, a1, a1, a1, a1);
  v128_t a_hi = wasm_i16x8_make(a2, a2, a2, a2, a3, a3, a3, a3);
  v128_t c255 = wasm_i16x8_splat(255);
  v128_t d = m1_load_v128(dst_off);
  v128_t d_lo = wasm_u16x8_extend_low_u8x16(d);
  v128_t d_hi = wasm_u16x8_extend_high_u8x16(d);
  v128_t out_lo = div255_u16x8(wasm_i16x8_add(wasm_i16x8_mul(fg16, a_lo), wasm_i16x8_mul(d_lo, wasm_i16x8_sub(c255, a_lo))));
  v128_t out_hi = div255_u16x8(wasm_i16x8_add(wasm_i16x8_mul(fg16, a_hi), wasm_i16x8_mul(d_hi, wasm_i16x8_sub(c255, a_hi))));
  m1_store_v128(dst_off, wasm_u8x16_narrow_i16x8(out_lo, out_hi));
}

static inline int32_t glyph_alpha8_exec(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t mask_va, int32_t mask_stride,
    uint32_t width_px, uint32_t height,
    uint32_t fg_bgra) {
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t m_st = (uint64_t)(uint32_t)mask_stride;
  uint32_t fb = fg_bgra & 0xffu;
  uint32_t fg = (fg_bgra >> 8u) & 0xffu;
  uint32_t fr = (fg_bgra >> 16u) & 0xffu;
  uint32_t fa = (fg_bgra >> 24u) & 0xffu;
  v128_t fg16 = wasm_i16x8_make((int16_t)fb, (int16_t)fg, (int16_t)fr, (int16_t)fa,
                                (int16_t)fb, (int16_t)fg, (int16_t)fr, (int16_t)fa);
  v128_t fg_splat = wasm_i32x4_splat((int32_t)fg_bgra);

  for (uint32_t y = 0u; y < height; ++y) {
    uint64_t dst_row_va = dst_va + (uint64_t)y * d_st;
    uint64_t msk_row_va = mask_va + (uint64_t)y * m_st;
    uint32_t x = 0u;
    while (x < width_px) {
      uint32_t rem_px = width_px - x;
      uint64_t d_off = 0u, m_off = 0u;
      int32_t dg = cached_lookup_span(dst_row_va + (uint64_t)x * 4u, (int32_t)(rem_px * 4u),
                                      (uint32_t)(uintptr_t)&d_off, g_wmru, g_wcache, 1);
      if (dg <= 0) return dg;
      int32_t mg = cached_lookup_span(msk_row_va + (uint64_t)x, (int32_t)rem_px,
                                      (uint32_t)(uintptr_t)&m_off, g_rmru, g_rcache, 0);
      if (mg <= 0) return mg;
      uint32_t n_px = (uint32_t)dg >> 2u;
      if ((uint32_t)mg < n_px) n_px = (uint32_t)mg;
      if (n_px == 0u) {
        uint32_t a = m1_load_u8(m_off);
        if (a == 255u) {
          split_store_le(dst_row_va + (uint64_t)x * 4u, 4u, (uint64_t)fg_bgra);
        } else if (a > 0u) {
          uint32_t dp = (uint32_t)split_load_le(dst_row_va + (uint64_t)x * 4u, 4u);
          uint32_t res = blend_glyph_ch_scalar(fb, dp & 0xffu, a) |
                         (blend_glyph_ch_scalar(fg, (dp >> 8u) & 0xffu, a) << 8u) |
                         (blend_glyph_ch_scalar(fr, (dp >> 16u) & 0xffu, a) << 16u) |
                         (blend_glyph_ch_scalar(fa, dp >> 24u, a) << 24u);
          split_store_le(dst_row_va + (uint64_t)x * 4u, 4u, (uint64_t)res);
        }
        x++;
        continue;
      }
      uint32_t i = 0u;
      while (i + 4u <= n_px) {
        glyph_alpha8_blend_4px_simd(d_off + (uint64_t)i * 4u, m1_load_u32(m_off + i), fg16, fg_splat);
        i += 4u;
      }
      while (i < n_px) {
        uint32_t a = m1_load_u8(m_off + i);
        if (a == 255u) {
          m1_store_u32(d_off + (uint64_t)i * 4u, fg_bgra);
        } else if (a > 0u) {
          uint32_t dp = m1_load_u32(d_off + (uint64_t)i * 4u);
          uint32_t res = blend_glyph_ch_scalar(fb, dp & 0xffu, a) |
                         (blend_glyph_ch_scalar(fg, (dp >> 8u) & 0xffu, a) << 8u) |
                         (blend_glyph_ch_scalar(fr, (dp >> 16u) & 0xffu, a) << 16u) |
                         (blend_glyph_ch_scalar(fa, dp >> 24u, a) << 24u);
          m1_store_u32(d_off + (uint64_t)i * 4u, res);
        }
        i++;
      }
      x += n_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_glyph_alpha8_v1(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t mask_va, int32_t mask_stride,
    uint32_t width_px, uint32_t height,
    uint32_t fg_bgra) {
  if (width_px == 0u || height == 0u) return 0;
  if (dst_stride <= 0 || mask_stride <= 0 || width_px > 0x1ffffffeu) return -1;
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t m_st = (uint64_t)(uint32_t)mask_stride;
  uint64_t d_row = (uint64_t)width_px * 4u;
  uint64_t m_row = (uint64_t)width_px;
  if (d_row > d_st || m_row > m_st) return -1;
  uint64_t d_last = (uint64_t)(height - 1u) * d_st;
  uint64_t m_last = (uint64_t)(height - 1u) * m_st;
  if (d_last > UINT64_MAX - d_row || m_last > UINT64_MAX - m_row) return -1;
  uint64_t d_total = d_last + d_row;
  uint64_t m_total = m_last + m_row;
  if (dst_va > UINT64_MAX - (d_total - 1u) || mask_va > UINT64_MAX - (m_total - 1u)) return -1;

  maybe_sync_gen();
  epoch_bump();

  int32_t wrc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)d_row, height, 1);
  if (wrc != 0) return wrc;
  int32_t drc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)d_row, height, 0);
  if (drc != 0) return drc;
  int32_t mrc = preflight_rect_plane_no_epoch(mask_va, mask_stride, (uint32_t)m_row, height, 0);
  if (mrc != 0) return mrc;
  return glyph_alpha8_exec(dst_va, dst_stride, mask_va, mask_stride, width_px, height, fg_bgra);
}

/*
 * Stage P optimized pure-MIT Wine 11.0 `draw_glyph_8888` 0..16 intensity-range compositor:
 *   - `hdr_va` holds `ranges[17]` (17 * 6 = 102 B, padded to 128 B).
 *   - SIMD128 `i8x16` fast-path skip (all `cov <= 1`) and solid-run fill (all `cov >= 16`)
 *     plus `i8x16_bitmask` sparse-pixel iteration (`__builtin_ctz`).
 *   - Exact division-free `uint32_t` fixed-point multipliers (`(diff * ceil(range*2^16/d)) >> 16`)
 *     precomputed once per glyph call for `cov = 2..15`, proven 100% bit-exact across ALL
 *     `256 x 256 x 14` `(dst, text, cov)` triples against native Wine 11.0 `aa_color`
 *     (falls back to exact `wine_aa_color_u32` if `min_c > text` or `max_c < text`).
 */
static inline uint32_t wine_aa_color_u32(uint32_t dst, uint32_t text, uint32_t min_c, uint32_t max_c) {
  if (dst == text) return dst;
  if (dst > text) {
    uint32_t diff = dst - text;
    uint32_t range = max_c - text;
    return (text + (diff * range) / (255u - text)) & 0xffu;
  } else {
    uint32_t diff = text - dst;
    uint32_t range = text - min_c;
    return (text - (diff * range) / text) & 0xffu;
  }
}

static inline uint32_t wine_aa_ch_fast(uint32_t dc, uint32_t tc, uint32_t hi_m, uint32_t lo_m) {
  if (dc == tc) return dc;
  if (dc > tc)  return (tc + (((dc - tc) * hi_m) >> 16u)) & 0xffu;
  return (tc - (((tc - dc) * lo_m) >> 16u)) & 0xffu;
}

static inline int32_t glyph_wine_aa16_exec(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t hdr_va, uint64_t mask_va, int32_t mask_stride,
    uint32_t width_px, uint32_t height,
    uint32_t fg_bgra) {
  uint8_t raw_ranges[102];
  if (read_bytes_from_mem0(hdr_va, raw_ranges, 102u) != 0) return -1;
  uint32_t tb = fg_bgra & 0xffu;
  uint32_t tg = (fg_bgra >> 8u) & 0xffu;
  uint32_t tr = (fg_bgra >> 16u) & 0xffu;
  uint32_t r_min[17], r_max[17], g_min[17], g_max[17], b_min[17], b_max[17];
  uint32_t r_hi_m[17], r_lo_m[17], g_hi_m[17], g_lo_m[17], b_hi_m[17], b_lo_m[17];
  uint32_t fast_ok = 1u;
  for (uint32_t i = 0u; i < 17u; ++i) {
    uint32_t rmn = raw_ranges[i * 6u + 0u], rmx = raw_ranges[i * 6u + 1u];
    uint32_t gmn = raw_ranges[i * 6u + 2u], gmx = raw_ranges[i * 6u + 3u];
    uint32_t bmn = raw_ranges[i * 6u + 4u], bmx = raw_ranges[i * 6u + 5u];
    r_min[i] = rmn; r_max[i] = rmx;
    g_min[i] = gmn; g_max[i] = gmx;
    b_min[i] = bmn; b_max[i] = bmx;
    if (i >= 2u && i <= 15u) {
      if (rmx < tr || rmn > tr || gmx < tg || gmn > tg || bmx < tb || bmn > tb) {
        fast_ok = 0u;
      } else {
        r_hi_m[i] = (tr < 255u) ? (((rmx - tr) << 16u) + (254u - tr)) / (255u - tr) : 0u;
        r_lo_m[i] = (tr > 0u)   ? (((tr - rmn) << 16u) + (tr - 1u)) / tr : 0u;
        g_hi_m[i] = (tg < 255u) ? (((gmx - tg) << 16u) + (254u - tg)) / (255u - tg) : 0u;
        g_lo_m[i] = (tg > 0u)   ? (((tg - gmn) << 16u) + (tg - 1u)) / tg : 0u;
        b_hi_m[i] = (tb < 255u) ? (((bmx - tb) << 16u) + (254u - tb)) / (255u - tb) : 0u;
        b_lo_m[i] = (tb > 0u)   ? (((tb - bmn) << 16u) + (tb - 1u)) / tb : 0u;
      }
    }
  }
  v128_t v_one = wasm_i8x16_splat(1);
  v128_t v_sixteen = wasm_i8x16_splat(16);
  v128_t fg4 = wasm_i32x4_splat((int32_t)fg_bgra);
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t m_st = (uint64_t)(uint32_t)mask_stride;

  for (uint32_t y = 0u; y < height; ++y) {
    uint64_t dst_row_va = dst_va + (uint64_t)y * d_st;
    uint64_t msk_row_va = mask_va + (uint64_t)y * m_st;
    uint32_t x = 0u;
    while (x < width_px) {
      uint32_t rem_px = width_px - x;
      uint64_t d_off = 0u, m_off = 0u;
      int32_t dg = cached_lookup_span(dst_row_va + (uint64_t)x * 4u, (int32_t)(rem_px * 4u),
                                      (uint32_t)(uintptr_t)&d_off, g_wmru, g_wcache, 1);
      if (dg <= 0) return dg;
      int32_t mg = cached_lookup_span(msk_row_va + (uint64_t)x, (int32_t)rem_px,
                                      (uint32_t)(uintptr_t)&m_off, g_rmru, g_rcache, 0);
      if (mg <= 0) return mg;
      uint32_t n_px = (uint32_t)dg >> 2u;
      if ((uint32_t)mg < n_px) n_px = (uint32_t)mg;
      if (n_px == 0u) {
        uint32_t cov = m1_load_u8(m_off);
        if (cov >= 16u) {
          split_store_le(dst_row_va + (uint64_t)x * 4u, 4u, (uint64_t)fg_bgra);
        } else if (cov >= 2u) {
          uint32_t dp = (uint32_t)split_load_le(dst_row_va + (uint64_t)x * 4u, 4u);
          uint32_t out = fast_ok
              ? (wine_aa_ch_fast(dp & 0xffu, tb, b_hi_m[cov], b_lo_m[cov]) |
                 (wine_aa_ch_fast((dp >> 8u) & 0xffu, tg, g_hi_m[cov], g_lo_m[cov]) << 8u) |
                 (wine_aa_ch_fast((dp >> 16u) & 0xffu, tr, r_hi_m[cov], r_lo_m[cov]) << 16u))
              : (wine_aa_color_u32(dp & 0xffu, tb, b_min[cov], b_max[cov]) |
                 (wine_aa_color_u32((dp >> 8u) & 0xffu, tg, g_min[cov], g_max[cov]) << 8u) |
                 (wine_aa_color_u32((dp >> 16u) & 0xffu, tr, r_min[cov], r_max[cov]) << 16u));
          split_store_le(dst_row_va + (uint64_t)x * 4u, 4u, (uint64_t)out);
        }
        x++;
        continue;
      }
      uint32_t i = 0u;
      if (fast_ok) {
        while (i + 16u <= n_px) {
          v128_t mv = m1_load_v128(m_off + i);
          uint32_t active = (uint32_t)wasm_i8x16_bitmask(wasm_u8x16_gt(mv, v_one));
          if (active == 0u) { i += 16u; continue; }
          uint32_t solid = (uint32_t)wasm_i8x16_bitmask(wasm_u8x16_ge(mv, v_sixteen));
          uint64_t bo = d_off + (uint64_t)i * 4u;
          if (solid == 0xffffu) {
            m1_store_v128(bo, fg4);
            m1_store_v128(bo + 16u, fg4);
            m1_store_v128(bo + 32u, fg4);
            m1_store_v128(bo + 48u, fg4);
            i += 16u;
            continue;
          }
          while (active != 0u) {
            uint32_t k = (uint32_t)__builtin_ctz(active);
            active &= active - 1u;
            uint64_t po = bo + (uint64_t)k * 4u;
            if ((solid >> k) & 1u) {
              m1_store_u32(po, fg_bgra);
            } else {
              uint32_t cov = m1_load_u8(m_off + i + k);
              uint32_t dp = m1_load_u32(po);
              uint32_t out = wine_aa_ch_fast(dp & 0xffu, tb, b_hi_m[cov], b_lo_m[cov]) |
                             (wine_aa_ch_fast((dp >> 8u) & 0xffu, tg, g_hi_m[cov], g_lo_m[cov]) << 8u) |
                             (wine_aa_ch_fast((dp >> 16u) & 0xffu, tr, r_hi_m[cov], r_lo_m[cov]) << 16u);
              m1_store_u32(po, out);
            }
          }
          i += 16u;
        }
        while (i + 4u <= n_px) {
          uint32_t m4 = m1_load_u32(m_off + i);
          if ((m4 & 0xfefefefeu) != 0u) {
            uint32_t c0 = m4 & 0xffu, c1 = (m4 >> 8u) & 0xffu, c2 = (m4 >> 16u) & 0xffu, c3 = m4 >> 24u;
            uint64_t bo = d_off + (uint64_t)i * 4u;
            if (c0 >= 16u && c1 >= 16u && c2 >= 16u && c3 >= 16u) {
              m1_store_v128(bo, fg4);
            } else {
              for (uint32_t k = 0u; k < 4u; ++k) {
                uint32_t cov = (m4 >> (k * 8u)) & 0xffu;
                if (cov <= 1u) continue;
                uint64_t po = bo + (uint64_t)k * 4u;
                if (cov >= 16u) {
                  m1_store_u32(po, fg_bgra);
                } else {
                  uint32_t dp = m1_load_u32(po);
                  uint32_t out = wine_aa_ch_fast(dp & 0xffu, tb, b_hi_m[cov], b_lo_m[cov]) |
                                 (wine_aa_ch_fast((dp >> 8u) & 0xffu, tg, g_hi_m[cov], g_lo_m[cov]) << 8u) |
                                 (wine_aa_ch_fast((dp >> 16u) & 0xffu, tr, r_hi_m[cov], r_lo_m[cov]) << 16u);
                  m1_store_u32(po, out);
                }
              }
            }
          }
          i += 4u;
        }
        while (i < n_px) {
          uint32_t cov = m1_load_u8(m_off + i);
          if (cov >= 16u) {
            m1_store_u32(d_off + (uint64_t)i * 4u, fg_bgra);
          } else if (cov >= 2u) {
            uint64_t po = d_off + (uint64_t)i * 4u;
            uint32_t dp = m1_load_u32(po);
            uint32_t out = wine_aa_ch_fast(dp & 0xffu, tb, b_hi_m[cov], b_lo_m[cov]) |
                           (wine_aa_ch_fast((dp >> 8u) & 0xffu, tg, g_hi_m[cov], g_lo_m[cov]) << 8u) |
                           (wine_aa_ch_fast((dp >> 16u) & 0xffu, tr, r_hi_m[cov], r_lo_m[cov]) << 16u);
            m1_store_u32(po, out);
          }
          i++;
        }
      } else {
        while (i < n_px) {
          uint32_t cov = m1_load_u8(m_off + i);
          if (cov >= 16u) {
            m1_store_u32(d_off + (uint64_t)i * 4u, fg_bgra);
          } else if (cov >= 2u) {
            uint64_t po = d_off + (uint64_t)i * 4u;
            uint32_t dp = m1_load_u32(po);
            uint32_t out = wine_aa_color_u32(dp & 0xffu, tb, b_min[cov], b_max[cov]) |
                           (wine_aa_color_u32((dp >> 8u) & 0xffu, tg, g_min[cov], g_max[cov]) << 8u) |
                           (wine_aa_color_u32((dp >> 16u) & 0xffu, tr, r_min[cov], r_max[cov]) << 16u);
            m1_store_u32(po, out);
          }
          i++;
        }
      }
      x += n_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_glyph_wine_aa16_v1(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t hdr_and_mask_va, int32_t mask_stride,
    uint32_t width_px, uint32_t height,
    uint32_t fg_bgra) {
  if (width_px == 0u || height == 0u) return 0;
  if (hdr_and_mask_va == 0u || dst_stride <= 0 || mask_stride <= 0 || width_px > 0x1ffffffeu) return -1;
  if (hdr_and_mask_va > UINT64_MAX - (uint64_t)KPF1_WINE_AA16_HDR_BYTES) return -1;
  uint64_t mask_va = hdr_and_mask_va + (uint64_t)KPF1_WINE_AA16_HDR_BYTES;
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t m_st = (uint64_t)(uint32_t)mask_stride;
  uint64_t d_row = (uint64_t)width_px * 4u;
  uint64_t m_row = (uint64_t)width_px;
  if (d_row > d_st || m_row > m_st) return -1;
  uint64_t d_last = (uint64_t)(height - 1u) * d_st;
  uint64_t m_last = (uint64_t)(height - 1u) * m_st;
  if (d_last > UINT64_MAX - d_row || m_last > UINT64_MAX - m_row) return -1;
  uint64_t d_total = d_last + d_row;
  uint64_t m_total = m_last + m_row;
  if (dst_va > UINT64_MAX - (d_total - 1u) || mask_va > UINT64_MAX - (m_total - 1u)) return -1;

  maybe_sync_gen();
  epoch_bump();

  int32_t hrc = kwfex_mem1_preflight_read_span(hdr_and_mask_va, (uint64_t)KPF1_WINE_AA16_HDR_BYTES);
  if (hrc != 0) return hrc;
  int32_t wrc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)d_row, height, 1);
  if (wrc != 0) return wrc;
  int32_t drc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)d_row, height, 0);
  if (drc != 0) return drc;
  int32_t mrc = preflight_rect_plane_no_epoch(mask_va, mask_stride, (uint32_t)m_row, height, 0);
  if (mrc != 0) return mrc;
  return glyph_wine_aa16_exec(dst_va, dst_stride, hdr_and_mask_va, mask_va, mask_stride, width_px, height, fg_bgra);
}

/*
 * Stage N SIMD128 (i16x8) ClearType/LCD 32bpp per-channel RGB alpha compositor
 * directly on `mem0` (matches Wine 11.0 draw_subpixel_glyph_8888 per-channel math;
 * preserves dst alpha byte verbatim). Atomic preflight (dst W + dst R + mask R).
 */
static inline int32_t glyph_subpixel_lcd_exec(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t lcd_mask_va, int32_t mask_stride,
    uint32_t width_px, uint32_t height,
    uint32_t fg_bgra, uint32_t zero_dst_alpha) {
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t m_st = (uint64_t)(uint32_t)mask_stride;
  uint32_t fb = fg_bgra & 0xffu;
  uint32_t fg = (fg_bgra >> 8u) & 0xffu;
  uint32_t fr = (fg_bgra >> 16u) & 0xffu;
  v128_t fg16 = wasm_i16x8_make((int16_t)fb, (int16_t)fg, (int16_t)fr, 0,
                                (int16_t)fb, (int16_t)fg, (int16_t)fr, 0);
  v128_t rgb_mask = wasm_i32x4_splat(0x00ffffff);
  v128_t v_zero = wasm_i32x4_splat(0);
  v128_t v_all1 = wasm_i32x4_splat(-1);
  v128_t c255 = wasm_i16x8_splat(255);

  for (uint32_t y = 0u; y < height; ++y) {
    uint64_t dst_row_va = dst_va + (uint64_t)y * d_st;
    uint64_t msk_row_va = lcd_mask_va + (uint64_t)y * m_st;
    uint32_t x = 0u;
    while (x < width_px) {
      uint32_t rem_px = width_px - x;
      uint64_t d_off = 0u, m_off = 0u;
      int32_t dg = cached_lookup_span(dst_row_va + (uint64_t)x * 4u, (int32_t)(rem_px * 4u),
                                      (uint32_t)(uintptr_t)&d_off, g_wmru, g_wcache, 1);
      if (dg <= 0) return dg;
      int32_t mg = cached_lookup_span(msk_row_va + (uint64_t)x * 4u, (int32_t)(rem_px * 4u),
                                      (uint32_t)(uintptr_t)&m_off, g_rmru, g_rcache, 0);
      if (mg <= 0) return mg;
      uint32_t n_px = ((uint32_t)(dg < mg ? dg : mg)) >> 2u;
      if (n_px == 0u) {
        uint32_t mp = (uint32_t)split_load_le(msk_row_va + (uint64_t)x * 4u, 4u) & 0x00ffffffu;
        if (mp != 0u) {
          uint32_t dp = (uint32_t)split_load_le(dst_row_va + (uint64_t)x * 4u, 4u);
          uint32_t res = blend_glyph_ch_scalar(fb, dp & 0xffu, mp & 0xffu) |
                         (blend_glyph_ch_scalar(fg, (dp >> 8u) & 0xffu, (mp >> 8u) & 0xffu) << 8u) |
                         (blend_glyph_ch_scalar(fr, (dp >> 16u) & 0xffu, (mp >> 16u) & 0xffu) << 16u) |
                         (zero_dst_alpha ? 0u : (dp & 0xff000000u));
          split_store_le(dst_row_va + (uint64_t)x * 4u, 4u, (uint64_t)res);
        }
        x++;
        continue;
      }
      uint32_t i = 0u;
      while (i + 4u <= n_px) {
        uint64_t boff = (uint64_t)i * 4u;
        v128_t mv = wasm_v128_and(m1_load_v128(m_off + boff), rgb_mask);
        if (wasm_v128_any_true(mv)) {
          v128_t dv = m1_load_v128(d_off + boff);
          v128_t m_lo = wasm_u16x8_extend_low_u8x16(mv);
          v128_t m_hi = wasm_u16x8_extend_high_u8x16(mv);
          v128_t d_lo = wasm_u16x8_extend_low_u8x16(dv);
          v128_t d_hi = wasm_u16x8_extend_high_u8x16(dv);
          v128_t out_lo = div255_u16x8(wasm_i16x8_add(wasm_i16x8_mul(fg16, m_lo), wasm_i16x8_mul(d_lo, wasm_i16x8_sub(c255, m_lo))));
          v128_t out_hi = div255_u16x8(wasm_i16x8_add(wasm_i16x8_mul(fg16, m_hi), wasm_i16x8_mul(d_hi, wasm_i16x8_sub(c255, m_hi))));
          v128_t res_v = wasm_u8x16_narrow_i16x8(out_lo, out_hi);
          if (zero_dst_alpha) {
            v128_t amask = wasm_v128_bitselect(v_all1, rgb_mask, wasm_i32x4_eq(mv, v_zero));
            res_v = wasm_v128_and(res_v, amask);
          }
          m1_store_v128(d_off + boff, res_v);
        }
        i += 4u;
      }
      while (i < n_px) {
        uint64_t boff = (uint64_t)i * 4u;
        uint32_t mp = m1_load_u32(m_off + boff) & 0x00ffffffu;
        if (mp != 0u) {
          uint32_t dp = m1_load_u32(d_off + boff);
          uint32_t res = blend_glyph_ch_scalar(fb, dp & 0xffu, mp & 0xffu) |
                         (blend_glyph_ch_scalar(fg, (dp >> 8u) & 0xffu, (mp >> 8u) & 0xffu) << 8u) |
                         (blend_glyph_ch_scalar(fr, (dp >> 16u) & 0xffu, (mp >> 16u) & 0xffu) << 16u) |
                         (zero_dst_alpha ? 0u : (dp & 0xff000000u));
          m1_store_u32(d_off + boff, res);
        }
        i++;
      }
      x += n_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_glyph_subpixel_lcd_v1(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t lcd_mask_va, int32_t mask_stride,
    uint32_t width_px, uint32_t height,
    uint32_t fg_bgra) {
  if (width_px == 0u || height == 0u) return 0;
  if (dst_stride <= 0 || mask_stride <= 0 || width_px > 0x1ffffffeu) return -1;
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t m_st = (uint64_t)(uint32_t)mask_stride;
  uint64_t row = (uint64_t)width_px * 4u;
  if (row > d_st || row > m_st) return -1;
  uint64_t d_last = (uint64_t)(height - 1u) * d_st;
  uint64_t m_last = (uint64_t)(height - 1u) * m_st;
  if (d_last > UINT64_MAX - row || m_last > UINT64_MAX - row) return -1;
  uint64_t d_total = d_last + row;
  uint64_t m_total = m_last + row;
  if (dst_va > UINT64_MAX - (d_total - 1u) || lcd_mask_va > UINT64_MAX - (m_total - 1u)) return -1;

  maybe_sync_gen();
  epoch_bump();

  int32_t wrc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)row, height, 1);
  if (wrc != 0) return wrc;
  int32_t drc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)row, height, 0);
  if (drc != 0) return drc;
  int32_t mrc = preflight_rect_plane_no_epoch(lcd_mask_va, mask_stride, (uint32_t)row, height, 0);
  if (mrc != 0) return mrc;
  return glyph_subpixel_lcd_exec(dst_va, dst_stride, lcd_mask_va, mask_stride, width_px, height, fg_bgra, 0u);
}

/*
 * Stage Q SIMD128 (v128) Win32 8x8 tiled pattern/hatch PatBlt directly on `mem0`:
 *   - PATCOPY   (0x00F00021): D = P
 *   - PATINVERT (0x005A0049): D = D ^ P
 *   - DSTINVERT (0x00550009): D = ~D (no pattern surface needed)
 * Exact modulo-8 brush origin `(pat_x0, pat_y0)` matching Win32 SetBrushOrgEx.
 */
static inline int32_t pat_blt_exec(
    uint64_t dst_va, int32_t dst_stride,
    uint32_t width_px, uint32_t height,
    uint64_t pat_va, int32_t pat_stride,
    int32_t pat_x0, int32_t pat_y0, uint32_t rop3) {
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint32_t pat_dbl[8][16];
  if (rop3 != KPF1_ROP3_DSTINVERT) {
    uint8_t row_raw[32];
    uint64_t p_st = (uint64_t)(uint32_t)pat_stride;
    for (uint32_t py = 0u; py < 8u; ++py) {
      if (read_bytes_from_mem0(pat_va + (uint64_t)py * p_st, row_raw, 32u) != 0) return -1;
      for (uint32_t px = 0u; px < 8u; ++px) {
        uint32_t v = rd_u32_p(row_raw, px * 4u);
        pat_dbl[py][px] = v;
        pat_dbl[py][px + 8u] = v;
      }
    }
  }
  v128_t all1 = wasm_i32x4_splat(-1);

  for (uint32_t y = 0u; y < height; ++y) {
    uint64_t dst_row_va = dst_va + (uint64_t)y * d_st;
    uint32_t py = ((uint32_t)pat_y0 + y) & 7u;
    uint32_t x = 0u;
    while (x < width_px) {
      uint32_t rem_px = width_px - x;
      uint64_t d_off = 0u;
      int32_t dg = cached_lookup_span(dst_row_va + (uint64_t)x * 4u, (int32_t)(rem_px * 4u),
                                      (uint32_t)(uintptr_t)&d_off, g_wmru, g_wcache, 1);
      if (dg <= 0) return dg;
      uint32_t n_px = (uint32_t)dg >> 2u;
      uint32_t px0 = ((uint32_t)pat_x0 + x) & 7u;
      if (n_px == 0u) {
        uint64_t pva = dst_row_va + (uint64_t)x * 4u;
        if (rop3 == KPF1_ROP3_DSTINVERT) {
          uint32_t dv = (uint32_t)split_load_le(pva, 4u);
          split_store_le(pva, 4u, (uint64_t)(~dv));
        } else if (rop3 == KPF1_ROP3_PATCOPY) {
          split_store_le(pva, 4u, (uint64_t)pat_dbl[py][px0]);
        } else {
          uint32_t dv = (uint32_t)split_load_le(pva, 4u);
          split_store_le(pva, 4u, (uint64_t)(dv ^ pat_dbl[py][px0]));
        }
        x++;
        continue;
      }
      uint32_t i = 0u;
      if (rop3 == KPF1_ROP3_DSTINVERT) {
        while (i + 4u <= n_px) {
          uint64_t bo = d_off + (uint64_t)i * 4u;
          m1_store_v128(bo, wasm_v128_xor(m1_load_v128(bo), all1));
          i += 4u;
        }
        while (i < n_px) {
          uint64_t bo = d_off + (uint64_t)i * 4u;
          m1_store_u32(bo, ~m1_load_u32(bo));
          i++;
        }
      } else {
        v128_t pv0 = wasm_v128_load(&pat_dbl[py][px0]);
        v128_t pv1 = wasm_v128_load(&pat_dbl[py][px0 + 4u]);
        if (rop3 == KPF1_ROP3_PATCOPY) {
          while (i + 8u <= n_px) {
            uint64_t bo = d_off + (uint64_t)i * 4u;
            m1_store_v128(bo, pv0);
            m1_store_v128(bo + 16u, pv1);
            i += 8u;
          }
          if (i + 4u <= n_px) {
            m1_store_v128(d_off + (uint64_t)i * 4u, pv0);
            i += 4u;
          }
          while (i < n_px) {
            m1_store_u32(d_off + (uint64_t)i * 4u, pat_dbl[py][(px0 + i) & 7u]);
            i++;
          }
        } else {
          while (i + 8u <= n_px) {
            uint64_t bo = d_off + (uint64_t)i * 4u;
            m1_store_v128(bo, wasm_v128_xor(m1_load_v128(bo), pv0));
            m1_store_v128(bo + 16u, wasm_v128_xor(m1_load_v128(bo + 16u), pv1));
            i += 8u;
          }
          if (i + 4u <= n_px) {
            uint64_t bo = d_off + (uint64_t)i * 4u;
            m1_store_v128(bo, wasm_v128_xor(m1_load_v128(bo), pv0));
            i += 4u;
          }
          while (i < n_px) {
            uint64_t bo = d_off + (uint64_t)i * 4u;
            m1_store_u32(bo, m1_load_u32(bo) ^ pat_dbl[py][(px0 + i) & 7u]);
            i++;
          }
        }
      }
      x += n_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_pat_blt_v1(
    uint64_t dst_va, int32_t dst_stride,
    int32_t dst_x, int32_t dst_y,
    uint32_t width_px, uint32_t height,
    uint64_t pat_va, int32_t pat_stride,
    int32_t brush_ox, int32_t brush_oy,
    uint32_t rop3) {
  if (width_px == 0u || height == 0u) return 0;
  if (dst_stride <= 0 || width_px > 0x1ffffffeu) return -1;
  if (rop3 != KPF1_ROP3_PATCOPY && rop3 != KPF1_ROP3_PATINVERT && rop3 != KPF1_ROP3_DSTINVERT) return 1;
  uint64_t row = (uint64_t)width_px * 4u;
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  if (row > d_st) return -1;
  uint64_t d_last = (uint64_t)(height - 1u) * d_st;
  if (d_last > UINT64_MAX - row || dst_va > UINT64_MAX - (d_last + row - 1u)) return -1;
  if (rop3 != KPF1_ROP3_DSTINVERT) {
    if (pat_va == 0u || pat_stride < 32) return 1;
    uint64_t p_last = 7u * (uint64_t)(uint32_t)pat_stride;
    if (p_last > UINT64_MAX - 32u || pat_va > UINT64_MAX - (p_last + 31u)) return -1;
  }

  maybe_sync_gen();
  epoch_bump();

  int32_t wrc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)row, height, 1);
  if (wrc != 0) return wrc;
  if (rop3 != KPF1_ROP3_PATCOPY) {
    int32_t drc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)row, height, 0);
    if (drc != 0) return drc;
  }
  if (rop3 != KPF1_ROP3_DSTINVERT) {
    int32_t prc = preflight_rect_plane_no_epoch(pat_va, pat_stride, 32u, 8u, 0);
    if (prc != 0) return prc;
  }
  return pat_blt_exec(dst_va, dst_stride, width_px, height, pat_va, pat_stride, dst_x - brush_ox, dst_y - brush_oy, rop3);
}

/*
 * Stage Q exact COLORONCOLOR nearest-neighbor 32bpp StretchBlt directly on `mem0`:
 *   - `sx = (dx * src_w) / dst_w`, `sy = (dy * src_h) / dst_h` (exact DDA, zero inner div!)
 *   - Vertical repeat reuses previous destination row via `bulk_rect_copy_exec` (`memory.copy 0 0`).
 *   - Overlap returns `-7` (`OVERLAP`) before mutating byte 0.
 */
static inline int32_t stretch_wine_exact_exec(
    uint64_t dst_va, int32_t dst_stride, uint32_t dst_w, uint32_t dst_h,
    uint64_t src_va, int32_t src_stride, uint32_t src_w, uint32_t src_h) {
  if (dst_w == src_w && dst_h == src_h) {
    return bulk_rect_copy_exec(dst_va, dst_stride, src_va, src_stride, dst_w, dst_h);
  }
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t s_st = (uint64_t)(uint32_t)src_stride;
  uint32_t sx_step = src_w / dst_w;
  uint32_t sx_rem  = src_w % dst_w;
  uint32_t sy_step = src_h / dst_h;
  uint32_t sy_rem  = src_h % dst_h;
  uint32_t sy = 0u, sy_acc = 0u, prev_sy = 0xffffffffu;
  uint64_t prev_dst_row = 0u;

  for (uint32_t dy = 0u; dy < dst_h; ++dy) {
    uint64_t dst_row_va = dst_va + (uint64_t)dy * d_st;
    if (dy > 0u && sy == prev_sy) {
      int32_t crc = bulk_rect_copy_exec(dst_row_va, dst_stride, prev_dst_row, dst_stride, dst_w, 1u);
      if (crc != 0) return crc;
    } else if (dst_w == src_w) {
      uint64_t src_row_va = src_va + (uint64_t)sy * s_st;
      int32_t crc = bulk_rect_copy_exec(dst_row_va, dst_stride, src_row_va, src_stride, dst_w, 1u);
      if (crc != 0) return crc;
    } else {
      uint64_t src_row_va = src_va + (uint64_t)sy * s_st;
      uint32_t dx = 0u, sx = 0u, sx_acc = 0u;
      while (dx < dst_w) {
        uint64_t d_off = 0u, s_off = 0u;
        int32_t dg = cached_lookup_span(dst_row_va + (uint64_t)dx * 4u, (int32_t)((dst_w - dx) * 4u),
                                        (uint32_t)(uintptr_t)&d_off, g_wmru, g_wcache, 1);
        if (dg <= 0) return dg;
        int32_t sg = cached_lookup_span(src_row_va + (uint64_t)sx * 4u, (int32_t)((src_w - sx) * 4u),
                                        (uint32_t)(uintptr_t)&s_off, g_rmru, g_rcache, 0);
        if (sg <= 0) return sg;
        uint32_t d_avail = (uint32_t)dg >> 2u;
        uint32_t s_avail = (uint32_t)sg >> 2u;
        if (d_avail == 0u || s_avail == 0u) {
          uint32_t px = (s_avail > 0u) ? m1_load_u32(s_off)
                                       : (uint32_t)split_load_le(src_row_va + (uint64_t)sx * 4u, 4u);
          if (d_avail > 0u) m1_store_u32(d_off, px);
          else split_store_le(dst_row_va + (uint64_t)dx * 4u, 4u, (uint64_t)px);
          dx++;
          sx += sx_step;
          sx_acc += sx_rem;
          if (sx_acc >= dst_w) { sx_acc -= dst_w; sx++; }
          continue;
        }
        uint32_t sx0 = sx;
        uint32_t i = 0u;
        while (i < d_avail && (sx - sx0) < s_avail) {
          m1_store_u32(d_off + (uint64_t)i * 4u, m1_load_u32(s_off + (uint64_t)(sx - sx0) * 4u));
          i++;
          sx += sx_step;
          sx_acc += sx_rem;
          if (sx_acc >= dst_w) { sx_acc -= dst_w; sx++; }
        }
        dx += i;
      }
    }
    prev_sy = sy;
    prev_dst_row = dst_row_va;
    sy += sy_step;
    sy_acc += sy_rem;
    if (sy_acc >= dst_h) { sy_acc -= dst_h; sy++; }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_stretch_wine_exact_v1(
    uint64_t dst_va, int32_t dst_stride, uint32_t dst_w, uint32_t dst_h,
    uint64_t src_va, int32_t src_stride, uint32_t src_w, uint32_t src_h) {
  if (dst_w == 0u || dst_h == 0u) return 0;
  if (src_w == 0u || src_h == 0u || dst_stride <= 0 || src_stride <= 0) return -1;
  if (dst_w > 0x1ffffffeu || src_w > 0x1ffffffeu) return -1;
  uint64_t d_row = (uint64_t)dst_w * 4u, s_row = (uint64_t)src_w * 4u;
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride, s_st = (uint64_t)(uint32_t)src_stride;
  if (d_row > d_st || s_row > s_st) return -1;
  uint64_t d_last = (uint64_t)(dst_h - 1u) * d_st, s_last = (uint64_t)(src_h - 1u) * s_st;
  if (d_last > UINT64_MAX - d_row || s_last > UINT64_MAX - s_row) return -1;
  uint64_t dlen = d_last + d_row, slen = s_last + s_row;
  if (dst_va > UINT64_MAX - (dlen - 1u) || src_va > UINT64_MAX - (slen - 1u)) return -1;
  if (!((dst_va + (dlen - 1u)) < src_va || (src_va + (slen - 1u)) < dst_va)) return -7;

  maybe_sync_gen();
  epoch_bump();

  int32_t wrc = preflight_rect_plane_no_epoch(dst_va, dst_stride, (uint32_t)d_row, dst_h, 1);
  if (wrc != 0) return wrc;
  int32_t src_rc = preflight_rect_plane_no_epoch(src_va, src_stride, (uint32_t)s_row, src_h, 0);
  if (src_rc != 0) return src_rc;
  return stretch_wine_exact_exec(dst_va, dst_stride, dst_w, dst_h, src_va, src_stride, src_w, src_h);
}
