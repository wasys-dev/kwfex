// SPDX-License-Identifier: MIT
/*
 * Pure-MIT zero-copy multi-memory `mem1` runtime helpers for LLVM auto-hoisted
 * GuestVA modules (guest RAM at `memidx=0`, private stack/data at `memidx=1`).
 *
 * Provides:
 *   - 32-slot 64 KiB-aligned page-window cache + 1-slot MRU fast-hit (separate
 *     read/write tables, O(1) epoch invalidation on every dispatch entry!)
 *   - In-module `kwfex_mem1_page_slice_rw_span` (safe physical alias check!)
 *   - Fast `kwfex_mem1_fill_u32` (uniform-byte `memory.fill mem0` + 4x unrolled `v128.store mem0`)
 *   - Checked scalar fallback stubs (`__kwfex_gva_raw_{load,store}_{u8,u16,u32,u64}`)
 *   - Exact `5` external imports total after `patch_llvm_mem1.mjs`:
 *     `kwfex_guest_mem.memory` + 4 `kwfex_guestva_raw.*` span/preflight imports.
 */
#include <stdint.h>
#include <wasm_simd128.h>
#include "../contracts/kwfex_fastmem_tlb_contract_v1.h"

/* 4 kept host imports (plus kwfex_guest_mem.memory inserted at memidx=0) */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t __kwfex_auto_page_slice_read_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t __kwfex_auto_page_slice_write_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);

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
M1_IMP("store_v128") extern void m1_store_v128(uint64_t off, v128_t v);
M1_IMP("copy_g2g")   extern void m1_copy_g2g(uint64_t dst, uint64_t src, uint32_t len);
M1_IMP("fill_b")     extern void m1_fill_b(uint64_t off, uint32_t byte_val, uint32_t len);

/* Existing atomic preflight helpers from wine_atomic_preflight_guestva.c (zero duplicate imports!) */
extern int32_t kwfex_c1_preflight_rect_write(uint64_t dst_va, int32_t dst_stride, int32_t row_bytes, int32_t height);
extern int32_t kwfex_c1_preflight_rect_rw(
    uint64_t dst_va, int32_t dst_stride, uint64_t src_va, int32_t src_stride, int32_t row_bytes, int32_t height);

/* Entry from wine_atomic_preflight_guestva.c */
extern int32_t kwfex_wine_dib_prim_dispatch_v1(const void *req_ptr, int32_t *status_out);
extern int32_t kwfex_c1_atomic_blend_32_runtime_alpha(
    const void *dst, const void *rect, const void *src, const void *offset,
    uint32_t source_alpha, uint32_t alpha_format);
extern void kwfex_wine_blend_8888_runtime_alpha(
    const void *dst, const void *rect, const void *src, const void *offset,
    uint32_t source_alpha, uint32_t alpha_format);
extern void kwfex_wine_draw_glyph_8888(
    const void *dib, const void *rect, const void *glyph, const void *origin,
    uint32_t text_pixel, const void *ranges);
extern void kwfex_wine_draw_subpixel_glyph_8888(
    const void *dib, const void *rect, const void *glyph, const void *origin,
    uint32_t text_pixel, const void *gamma_ramp);
extern void kwfex_wine_pattern_rects_32(
    const void *dib, int32_t num, const void *rc, const void *origin,
    const void *brush, const void *bits);
extern int32_t kwfex_wine_gradient_rect_8888(
    const void *dib, const void *rc, const void *v, int32_t mode);
extern void kwfex_wine_convert_to_8888(
    void *dst, const void *src, const void *src_rect, int32_t dither);
extern void kwfex_wine_stretch_row_32(
    const void *dst, const void *dst_start, const void *src, const void *src_start,
    const void *params, int32_t mode, int32_t keep_dst);
extern void kwfex_wine_shrink_row_32(
    const void *dst, const void *dst_start, const void *src, const void *src_start,
    const void *params, int32_t mode, int32_t keep_dst);
extern int32_t kwfex_c1_atomic_solid_16(const void *dst, const void *rect, uint32_t and_m, uint32_t xor_m);
extern int32_t kwfex_c1_atomic_solid_24(const void *dst, const void *rect, uint32_t and_m, uint32_t xor_m);
extern int32_t kwfex_c1_atomic_copy_rect_16(
    const void *dst, const void *rect, const void *src, const void *origin, int32_t rop2, int32_t overlap);
extern int32_t kwfex_c1_atomic_copy_rect_24(
    const void *dst, const void *rect, const void *src, const void *origin, int32_t rop2, int32_t overlap);
extern int32_t kwfex_c1_atomic_blend_555_runtime_alpha(
    const void *dst, const void *rect, const void *src, const void *offset,
    uint32_t source_alpha, uint32_t alpha_format);
extern int32_t kwfex_c1_atomic_blend_565_runtime_alpha(
    const void *dst, const void *rect, const void *src, const void *offset,
    uint32_t source_alpha, uint32_t alpha_format);
extern int32_t kwfex_c1_atomic_stretch_row_32(
    const void *dst, const void *dst_start, const void *src, const void *src_start,
    const void *params, int32_t mode, int32_t keep_dst);
extern int32_t kwfex_c1_atomic_shrink_row_32(
    const void *dst, const void *dst_start, const void *src, const void *src_start,
    const void *params, int32_t mode, int32_t keep_dst);

/* 2-way set-associative 4 KiB VPN cache (128 sets x 2 ways = 256 read + 256 write slots)
 * + 2-slot MRU fast-hit.
 *   - 1 MiB conflict-free working set even on 100% scattered Linux 4 KiB PFNs!
 *   - 2 ways guarantee zero DST/SRC eviction when both surfaces share low VPN bits
 *     (e.g. DST_VA=0x7ffff0000000 & SRC_VA=0x555500400000 on 256x256 blend)!
 *   - Single contiguous host span >= 4 KiB populates ALL covered 4 KiB VPN slots. */
#define VPN_SHIFT   12u
#define VPN_SIZE    4096u
#define KWFEX_DTLB_MAX_COALESCE_PAGES 64u
#define WIN_SIZE    (KWFEX_DTLB_MAX_COALESCE_PAGES * VPN_SIZE) /* 262144u (256 KiB) */
#define CACHE_SETS  128u
#define DTLB_VICTIM_SLOTS 4u

typedef struct {
  uint64_t va_base;   /* start VA of covered span */
  uint64_t mem_base;  /* matching mem0 offset */
  uint32_t span_len;  /* validated contiguous byte span (1..65536) */
  uint32_t epoch;     /* matches g_mem1_epoch when valid */
} win_slot_t;

typedef struct {
  win_slot_t way[2];
  uint32_t   victim;
} win_set_t;

static win_set_t  g_rcache[CACHE_SETS];
static win_set_t  g_wcache[CACHE_SETS];
static win_slot_t g_rmru[2]; /* 2-slot MRU so alternating dst/src streams never evict each other! */
static win_slot_t g_wmru[2];
static uint32_t   g_mem1_epoch = 1u;

/* Optional In-Wasm Direct C2 ABI 10 DTLB on mem0 (0 = disabled -> host fallback).
 * Bases MUST be supplied by the host via kwfex_mem1_bind_dtlb (never hardcoded).
 * Calling kwfex_mem1_bind_dtlb(0, 0, 0) disables direct DTLB cleanly. */
typedef struct {
  uint64_t hits;                /* +0:  direct mem0 DTLB page-0 hits */
  uint64_t coalesced_pages;     /* +8:  extra contiguous PFNs merged in-Wasm */
  uint64_t misses;              /* +16: tag != vpn / bounds / overflow -> host fallback */
  uint64_t code_flag_aborts;    /* +24: write hit vpn | CODE_FLAG -> immediate -6 */
  uint64_t unbound_calls;       /* +32: lookups while tlb_base == 0 -> host fallback */
  uint64_t victim_hits;         /* +40: 4-slot victim cache hits (64 MiB alias) */
  uint64_t asid_switches;       /* +48: bind_dtlb_v2/bind_gen_v2 ASID transitions */
  uint64_t range_invalidations; /* +56: targeted invalidate_range() calls */
} mem1_dtlb_stats_t;

typedef struct {
  uint64_t vpn;
  uint64_t host_page;
  uint64_t asid;
  uint32_t epoch;
  uint8_t  is_write;
  uint8_t  valid;
} dtlb_victim_t;

static uint64_t          g_dtlb_r_base = 0u;
static uint64_t          g_dtlb_w_base = 0u;
static uint64_t          g_dtlb_mem_bytes = 0u;
static uint64_t          g_gen_off = 0u;
static uint32_t          g_gen_mode = 0u; /* 0=off, 1=mem0, 2=mem1 */
static uint64_t          g_last_gen = 0u;
static uint64_t          g_gen_invalidations = 0u;
static uint64_t          g_asid_id = 0u;
static uint32_t          g_dtlb_v2_bound = 0u;
static uint32_t          g_victim_epoch = 1u;
static dtlb_victim_t     g_dtlb_victim[DTLB_VICTIM_SLOTS];
static uint32_t          g_dtlb_victim_next = 0u;
static mem1_dtlb_stats_t g_dtlb_stats;

static inline int dtlb_victim_active(void) {
  return (g_dtlb_v2_bound != 0u || g_gen_mode != 0u) && g_dtlb_mem_bytes >= (uint64_t)KWFEX_TLB_PAGE_SIZE;
}

static inline void dtlb_victim_clear(void) {
  g_victim_epoch++;
  if (g_victim_epoch == 0u) {
    for (uint32_t i = 0u; i < DTLB_VICTIM_SLOTS; ++i) g_dtlb_victim[i].valid = 0u;
    g_victim_epoch = 1u;
  }
}

static inline void dtlb_victim_evict_vpn(uint64_t vpn, int is_write) {
  for (uint32_t i = 0u; i < DTLB_VICTIM_SLOTS; ++i) {
    if (g_dtlb_victim[i].valid && g_dtlb_victim[i].epoch == g_victim_epoch &&
        g_dtlb_victim[i].vpn == vpn && g_dtlb_victim[i].is_write == (uint8_t)is_write) {
      g_dtlb_victim[i].valid = 0u;
    }
  }
}

static inline void dtlb_victim_insert(uint64_t vpn, uint64_t host_page, int is_write) {
  if (!dtlb_victim_active()) return;
  uint8_t w = (uint8_t)(is_write ? 1u : 0u);
  for (uint32_t i = 0u; i < DTLB_VICTIM_SLOTS; ++i) {
    if (g_dtlb_victim[i].valid && g_dtlb_victim[i].epoch == g_victim_epoch &&
        g_dtlb_victim[i].asid == g_asid_id && g_dtlb_victim[i].vpn == vpn &&
        g_dtlb_victim[i].is_write == w) {
      g_dtlb_victim[i].host_page = host_page;
      return;
    }
  }
  uint32_t slot = g_dtlb_victim_next & (DTLB_VICTIM_SLOTS - 1u);
  g_dtlb_victim_next = (slot + 1u) & (DTLB_VICTIM_SLOTS - 1u);
  g_dtlb_victim[slot].vpn = vpn;
  g_dtlb_victim[slot].host_page = host_page;
  g_dtlb_victim[slot].asid = g_asid_id;
  g_dtlb_victim[slot].epoch = g_victim_epoch;
  g_dtlb_victim[slot].is_write = w;
  g_dtlb_victim[slot].valid = 1u;
}

static inline int dtlb_victim_find(uint64_t vpn, int is_write, uint64_t *host_page_out) {
  if (!dtlb_victim_active()) return 0;
  uint8_t w = (uint8_t)(is_write ? 1u : 0u);
  for (uint32_t i = 0u; i < DTLB_VICTIM_SLOTS; ++i) {
    const dtlb_victim_t *v = &g_dtlb_victim[i];
    if (v->valid && v->epoch == g_victim_epoch && v->asid == g_asid_id &&
        v->vpn == vpn && v->is_write == w) {
      if (v->host_page <= g_dtlb_mem_bytes &&
          (g_dtlb_mem_bytes - v->host_page) >= (uint64_t)KWFEX_TLB_PAGE_SIZE) {
        *host_page_out = v->host_page;
        return 1;
      }
    }
  }
  return 0;
}

static inline uint64_t dtlb_validate_base(uint64_t base, uint64_t guest_mem_bytes) {
  if (base == 0u) return 0u;
  if (guest_mem_bytes < (uint64_t)KWFEX_TLB_TABLE_BYTES) return 0u;
  if (base > guest_mem_bytes) return 0u;
  if ((guest_mem_bytes - base) < (uint64_t)KWFEX_TLB_TABLE_BYTES) return 0u;
  if ((base & UINT64_C(7)) != 0u) return 0u;
  return base;
}

/* Direct mem0 DTLB lookup using m1_load_u64 directly (inlined to i64.load mem0,
 * zero call_indirect trampoline!). Supports up to 64-page (256 KiB) contiguous
 * coalescing + 4-slot R/W+ASID+epoch victim cache for 64 MiB-aliased VAs.
 *   > 0 : validated contiguous byte span [va, va + ret) at mem0[*out_off]
 *   -6  : KWFEX_FM_ST_CODE_FLAG (write hit vpn | CODE_FLAG — ZERO write, ZERO JS bypass!)
 *    0  : unbound / miss / bounds / overflow -> fall back to host page_slice_*_span. */
static inline int32_t dtlb_lookup_span_direct(
    uint64_t va, int32_t req_bytes, int is_write, uint64_t *out_off) {
  if (!out_off || req_bytes <= 0) return 0;
  uint64_t tlb_base = is_write ? g_dtlb_w_base : g_dtlb_r_base;
  uint64_t mem_bytes = g_dtlb_mem_bytes;
  if (tlb_base == 0u || mem_bytes < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
    g_dtlb_stats.unbound_calls++;
    return 0;
  }
  if (tlb_base > mem_bytes || (mem_bytes - tlb_base) < (uint64_t)KWFEX_TLB_TABLE_BYTES) {
    g_dtlb_stats.misses++;
    return 0;
  }

  uint64_t page_base = va & ~KWFEX_TLB_PAGE_MASK;
  uint64_t page_off  = va &  KWFEX_TLB_PAGE_MASK;
  uint64_t vpn       = page_base >> KWFEX_TLB_PAGE_SHIFT;
  uint64_t entry_off = tlb_base + ((vpn & (uint64_t)KWFEX_TLB_INDEX_MASK) << 4u);
  uint64_t tag       = m1_load_u64(entry_off);
  uint64_t host_page = 0u;

  if (is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)) {
    dtlb_victim_evict_vpn(vpn, 1);
    g_dtlb_stats.code_flag_aborts++;
    return KWFEX_FM_ST_CODE_FLAG; /* -6: ZERO write, ZERO JS bypass! */
  }
  if (tag == vpn) {
    uint64_t add = m1_load_u64(entry_off + 8u);
    host_page = page_base + add; /* mod 2^64 inverse of (host_page - page_base) */
    if (host_page > mem_bytes || (mem_bytes - host_page) < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
      g_dtlb_stats.misses++;
      return 0;
    }
    dtlb_victim_insert(vpn, host_page, is_write);
    g_dtlb_stats.hits++;
  } else if (dtlb_victim_find(vpn, is_write, &host_page)) {
    g_dtlb_stats.victim_hits++;
  } else {
    g_dtlb_stats.misses++;
    return 0;
  }

  *out_off = host_page + page_off;

  uint32_t max_len = (uint32_t)req_bytes;
  uint32_t got = (uint32_t)KWFEX_TLB_PAGE_SIZE - (uint32_t)page_off;
  if (got >= max_len) {
    return (int32_t)max_len;
  }

  /* Coalesce consecutive contiguous PFNs strictly inside [va, va + max_len) up to 64 pages. */
  uint64_t cur_page_base = page_base;
  uint64_t exp_host_page = host_page;
  uint32_t merged = 1u;
  while (got < max_len && merged < KWFEX_DTLB_MAX_COALESCE_PAGES) {
    if (cur_page_base > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    if (exp_host_page > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE) break;
    uint64_t next_page_base = cur_page_base + (uint64_t)KWFEX_TLB_PAGE_SIZE;
    uint64_t next_exp_host  = exp_host_page + (uint64_t)KWFEX_TLB_PAGE_SIZE;
    if (next_exp_host > mem_bytes || (mem_bytes - next_exp_host) < (uint64_t)KWFEX_TLB_PAGE_SIZE) {
      break;
    }
    uint64_t next_vpn   = next_page_base >> KWFEX_TLB_PAGE_SHIFT;
    uint64_t next_entry = tlb_base + ((next_vpn & (uint64_t)KWFEX_TLB_INDEX_MASK) << 4u);
    uint64_t next_tag   = m1_load_u64(next_entry);
    uint64_t next_host  = 0u;
    if (next_tag == next_vpn) {
      uint64_t next_add = m1_load_u64(next_entry + 8u);
      next_host = next_page_base + next_add;
    } else if (!dtlb_victim_find(next_vpn, is_write, &next_host)) {
      break;
    }
    if (next_host != next_exp_host) break;

    g_dtlb_stats.coalesced_pages++;
    got += (uint32_t)KWFEX_TLB_PAGE_SIZE;
    cur_page_base = next_page_base;
    exp_host_page = next_exp_host;
    merged++;
  }

  return (int32_t)(got < max_len ? got : max_len);
}

/* Dispatch-scoped validated active rect bounds (reset on every kwfex_mem1_dispatch_v1 entry).
 * Allows bounded coalescing up to min(WIN_SIZE, bound_end - va) WITHOUT ever probing 1 byte
 * outside the active rectangle (adjacent COW_RO / UNMAPPED guard pages stay 100% untouched!). */
static uint64_t g_dst_bound_start = 0u, g_dst_bound_end = 0u;
static uint64_t g_src_bound_start = 0u, g_src_bound_end = 0u;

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

static inline void epoch_bump(void) {
  g_dst_bound_start = g_dst_bound_end = 0u;
  g_src_bound_start = g_src_bound_end = 0u;
  g_mem1_epoch++;
  if (g_mem1_epoch == 0u) {
    /* Rare wraparound: clear all slots once. */
    for (uint32_t i = 0; i < CACHE_SETS; ++i) {
      g_rcache[i].way[0].epoch = g_rcache[i].way[1].epoch = 0u;
      g_wcache[i].way[0].epoch = g_wcache[i].way[1].epoch = 0u;
    }
    g_rmru[0].epoch = g_rmru[1].epoch = 0u;
    g_wmru[0].epoch = g_wmru[1].epoch = 0u;
    g_mem1_epoch = 1u;
  }
}

__attribute__((visibility("default")))
void kwfex_mem1_cache_reset(void) {
  dtlb_victim_clear();
  epoch_bump();
}

__attribute__((visibility("default")))
void kwfex_mem1_bind_dtlb(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes) {
  uint64_t rb = dtlb_validate_base(tlb_r_base, guest_mem_bytes);
  uint64_t wb = dtlb_validate_base(tlb_w_base, guest_mem_bytes);
  g_dtlb_r_base = rb;
  g_dtlb_w_base = wb;
  g_dtlb_mem_bytes = (rb != 0u || wb != 0u) ? guest_mem_bytes : 0u;
  g_dtlb_v2_bound = 0u;
  dtlb_victim_clear();
  /* Always invalidate cached VPN entries on bind/rebind/unbind. */
  epoch_bump();
}

/* Append-only DTLB v2 binding (matches #126 Stage U / #122 Stage Q ABI):
 * zero churn if (rb, wb, guest_mem_bytes, asid_id) are unchanged; switching
 * ASID bumps victim epoch + increments asid_switches cleanly. */
__attribute__((visibility("default")))
void kwfex_mem1_bind_dtlb_v2(
    uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes, uint64_t asid_id) {
  uint64_t rb = dtlb_validate_base(tlb_r_base, guest_mem_bytes);
  uint64_t wb = dtlb_validate_base(tlb_w_base, guest_mem_bytes);
  uint64_t mb = (rb != 0u || wb != 0u) ? guest_mem_bytes : 0u;
  if (g_dtlb_v2_bound != 0u && g_dtlb_r_base == rb && g_dtlb_w_base == wb &&
      g_dtlb_mem_bytes == mb && g_asid_id == asid_id) {
    return; /* zero churn on unchanged binding + ASID */
  }
  if (g_dtlb_v2_bound != 0u && g_asid_id != asid_id) {
    g_dtlb_stats.asid_switches++;
  }
  g_dtlb_r_base = rb;
  g_dtlb_w_base = wb;
  g_dtlb_mem_bytes = mb;
  g_asid_id = asid_id;
  g_dtlb_v2_bound = (rb != 0u || wb != 0u) ? 1u : 0u;
  dtlb_victim_clear();
  epoch_bump();
}

/* O(1) generation-counter sync (matches #126/#122/#127 kwfex_mem1_bind_gen contract). */
static inline void maybe_sync_gen(void) {
  if (g_gen_mode == 0u || g_gen_off == 0u) return;
  uint64_t cur = 0u;
  if (g_gen_mode == 1u) {
    if (g_dtlb_mem_bytes < 8u || g_gen_off > g_dtlb_mem_bytes - 8u) return;
    cur = m1_load_u64(g_gen_off);
  } else if (g_gen_mode == 2u) {
    cur = *(const uint64_t *)(uintptr_t)g_gen_off;
  } else {
    return;
  }
  if (cur != g_last_gen) {
    g_last_gen = cur;
    g_gen_invalidations++;
    dtlb_victim_clear();
    epoch_bump();
  }
}

__attribute__((visibility("default")))
void kwfex_mem1_bind_gen(uint64_t gen_off, uint32_t mode) {
  if (mode == 0u || gen_off == 0u || (gen_off & UINT64_C(7)) != 0u) {
    g_gen_mode = 0u;
    g_gen_off = 0u;
    g_last_gen = 0u;
    dtlb_victim_clear();
    epoch_bump();
    return;
  }
  if (mode == 1u) {
    if (g_dtlb_mem_bytes < 8u || gen_off > g_dtlb_mem_bytes - 8u) {
      g_gen_mode = 0u;
      g_gen_off = 0u;
      return;
    }
    g_gen_mode = 1u;
    g_gen_off = gen_off;
    g_last_gen = m1_load_u64(gen_off);
  } else if (mode == 2u) {
    g_gen_mode = 2u;
    g_gen_off = gen_off;
    g_last_gen = *(const uint64_t *)(uintptr_t)gen_off;
  } else {
    g_gen_mode = 0u;
    g_gen_off = 0u;
    g_last_gen = 0u;
  }
  dtlb_victim_clear();
  epoch_bump();
}

__attribute__((visibility("default")))
void kwfex_mem1_bind_gen_v2(uint64_t gen_off, uint32_t mode, uint64_t asid_id) {
  if (g_gen_mode == mode && g_gen_off == gen_off && g_asid_id == asid_id) {
    return; /* zero churn on unchanged gen binding + ASID */
  }
  if (g_asid_id != asid_id) {
    g_dtlb_stats.asid_switches++;
    g_asid_id = asid_id;
  }
  kwfex_mem1_bind_gen(gen_off, mode);
}

static inline void cache_invalidate_range_table(win_slot_t *mru, win_set_t *table,
                                                uint64_t start_va, uint64_t end_va) {
  uint32_t ep = g_mem1_epoch;
  for (uint32_t i = 0u; i < 2u; ++i) {
    if (mru[i].epoch == ep && mru[i].va_base < end_va &&
        (mru[i].va_base + (uint64_t)mru[i].span_len) > start_va) {
      mru[i].epoch = 0u;
    }
  }
  for (uint32_t s = 0u; s < CACHE_SETS; ++s) {
    for (uint32_t w = 0u; w < 2u; ++w) {
      win_slot_t *sl = &table[s].way[w];
      if (sl->epoch == ep && sl->va_base < end_va &&
          (sl->va_base + (uint64_t)sl->span_len) > start_va) {
        sl->epoch = 0u;
      }
    }
  }
}

/* Targeted range invalidation (matches #126 Stage U): drops ONLY pages
 * overlapping [va, va + len) from the victim cache + VPN caches, leaving
 * unrelated hot/64 MiB-aliased surfaces warm at 0r/0w/0pf. */
__attribute__((visibility("default")))
int32_t kwfex_mem1_dtlb_invalidate_range(uint64_t va, uint64_t len) {
  g_dtlb_stats.range_invalidations++;
  if (len == 0u) return 0;
  uint64_t start_page = va & ~KWFEX_TLB_PAGE_MASK;
  uint64_t end_va = (va > UINT64_MAX - len) ? UINT64_MAX : (va + len);
  uint64_t last_byte = (end_va > 0u) ? (end_va - 1u) : 0u;
  uint64_t end_page = last_byte & ~KWFEX_TLB_PAGE_MASK;
  uint64_t start_vpn = start_page >> KWFEX_TLB_PAGE_SHIFT;
  uint64_t end_vpn   = end_page >> KWFEX_TLB_PAGE_SHIFT;
  int32_t evicted = 0;
  for (uint32_t i = 0u; i < DTLB_VICTIM_SLOTS; ++i) {
    dtlb_victim_t *v = &g_dtlb_victim[i];
    if (v->valid && v->epoch == g_victim_epoch && v->vpn >= start_vpn && v->vpn <= end_vpn) {
      v->valid = 0u;
      evicted++;
    }
  }
  uint64_t inv_end = (end_page > UINT64_MAX - (uint64_t)KWFEX_TLB_PAGE_SIZE)
      ? UINT64_MAX : (end_page + (uint64_t)KWFEX_TLB_PAGE_SIZE);
  cache_invalidate_range_table(g_rmru, g_rcache, start_page, inv_end);
  cache_invalidate_range_table(g_wmru, g_wcache, start_page, inv_end);
  return evicted;
}

__attribute__((visibility("default")))
uint64_t kwfex_mem1_dtlb_get_victim_hits(void) {
  return g_dtlb_stats.victim_hits;
}

__attribute__((visibility("default")))
uint64_t kwfex_mem1_dtlb_get_asid_switches(void) {
  return g_dtlb_stats.asid_switches;
}

__attribute__((visibility("default")))
uint64_t kwfex_mem1_dtlb_get_range_invalidations(void) {
  return g_dtlb_stats.range_invalidations;
}

__attribute__((visibility("default")))
uint64_t kwfex_mem1_dtlb_get_asid(void) {
  return g_asid_id;
}

__attribute__((visibility("default")))
uint64_t kwfex_mem1_dtlb_get_gen_invalidations(void) {
  return g_gen_invalidations;
}

__attribute__((visibility("default")))
void kwfex_mem1_dtlb_reset_stats(void) {
  g_dtlb_stats.hits = 0u;
  g_dtlb_stats.coalesced_pages = 0u;
  g_dtlb_stats.misses = 0u;
  g_dtlb_stats.code_flag_aborts = 0u;
  g_dtlb_stats.unbound_calls = 0u;
  g_dtlb_stats.victim_hits = 0u;
  g_dtlb_stats.asid_switches = 0u;
  g_dtlb_stats.range_invalidations = 0u;
}

__attribute__((visibility("default")))
uint64_t kwfex_mem1_dtlb_stats_ptr(void) {
  return (uint64_t)(uintptr_t)&g_dtlb_stats;
}

__attribute__((always_inline))
static inline int32_t cached_lookup_span(
    uint64_t va, int32_t max_bytes, uint32_t out_off_ptr,
    win_slot_t *mru, win_set_t *table, int is_write) {
  if (max_bytes <= 0) return 0;
  uint64_t *out_off = (uint64_t *)(uintptr_t)out_off_ptr;
  const uint32_t ep = g_mem1_epoch;

  /* 1. 2-slot page-aligned MRU fast-hit (handles alternating dst/src streams with 0 thrash!) */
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
      uint32_t avail = mru[1].span_len - (uint32_t)delta;
      *out_off = mru[1].mem_base + delta;
      return (int32_t)((uint32_t)max_bytes < avail ? (uint32_t)max_bytes : avail);
    }
  }

  /* 2. Compute zero-speculation bounded request width */
  uint64_t raw_off = 0u;
  int32_t req = max_bytes > (int32_t)WIN_SIZE ? (int32_t)WIN_SIZE : max_bytes;
  uint64_t b_start = is_write ? g_dst_bound_start : g_src_bound_start;
  uint64_t b_end   = is_write ? g_dst_bound_end   : g_src_bound_end;
  if (b_end > b_start && va >= b_start && va < b_end) {
    uint64_t bound_left = b_end - va;
    int32_t cap = bound_left > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)bound_left;
    if (cap > req) req = cap;
  } else if (!is_write && g_dst_bound_end > g_dst_bound_start &&
             va >= g_dst_bound_start && va < g_dst_bound_end) {
    /* blend_8888 reads dst as well as writing it! */
    uint64_t bound_left = g_dst_bound_end - va;
    int32_t cap = bound_left > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)bound_left;
    if (cap > req) req = cap;
  } else if (req > 0 && req < (int32_t)VPN_SIZE) {
    int32_t page_left = (int32_t)(VPN_SIZE - (uint32_t)(va & (VPN_SIZE - 1u)));
    if (page_left > req) req = page_left;
  }

  /* 3. Fast path (Stage J): direct C2 DTLB on mem0 BEFORE touching the 2-way
   *    software cache (skips set_insert loop on direct hits!). Stores the full
   *    page-aligned span start in mru[0] so any offset in the same 4 KiB page
   *    hits MRU immediately on the next row (-21% sprite32x32 overhead!). */
  int32_t dgot = dtlb_lookup_span_direct(va, req, is_write, &raw_off);
  if (dgot == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
  if (dgot > 0) {
    *out_off = raw_off;
    uint64_t poff = va & (uint64_t)(VPN_SIZE - 1u);
    win_slot_t entry;
    if (raw_off >= poff && (uint64_t)(uint32_t)dgot <= (uint64_t)UINT32_MAX - poff) {
      entry.va_base = va - poff;
      entry.mem_base = raw_off - poff;
      entry.span_len = (uint32_t)dgot + (uint32_t)poff;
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

  /* 5. Miss -> call host raw page_slice_{read,write}_span (never caches faults!) */
  int32_t got = is_write
      ? __kwfex_auto_page_slice_write_span(va, req, (uint32_t)(uintptr_t)&raw_off)
      : __kwfex_auto_page_slice_read_span(va, req, (uint32_t)(uintptr_t)&raw_off);
  if (got <= 0) return got;
  *out_off = raw_off;
  {
    uint64_t vpoff = va & KWFEX_TLB_PAGE_MASK;
    if (raw_off >= vpoff) {
      dtlb_victim_insert(va >> KWFEX_TLB_PAGE_SHIFT, raw_off - vpoff, is_write);
    }
  }
  if (got <= (int32_t)WIN_SIZE) {
    win_slot_t entry;
    entry.va_base = va;
    entry.mem_base = raw_off;
    entry.span_len = (uint32_t)got;
    entry.epoch = ep;
    mru[1] = mru[0];
    mru[0] = entry;
    /* Populate ALL 4 KiB VPN slots covered by this single contiguous host span! */
    set_insert(table, &entry, ep);
    uint32_t first_step = VPN_SIZE - (uint32_t)(va & (VPN_SIZE - 1u));
    uint32_t pos = first_step;
    while (pos < (uint32_t)got) {
      win_slot_t pslot;
      pslot.va_base = va + pos;
      pslot.mem_base = raw_off + pos;
      pslot.span_len = (uint32_t)got - pos;
      pslot.epoch = ep;
      set_insert(table, &pslot, ep);
      pos += VPN_SIZE;
    }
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

/* Safe physical alias-aware rw_span built directly over inline cached read+write windows! */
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
  /* Enforce non-overlapping physical ranges (or exact identity dst_off == src_off). */
  if (dst_off != src_off) {
    uint64_t dist = dst_off > src_off ? (dst_off - src_off) : (src_off - dst_off);
    if (dist < (uint64_t)(uint32_t)len) return 0;
  }
  uint64_t *out = (uint64_t *)(uintptr_t)out_off_ptr;
  out[0] = dst_off;
  out[1] = src_off;
  return len;
}

/* Fast direct-mem0 fill_u32: uniform-byte memory.fill or 4x unrolled v128.store! */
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

/* Checked scalar fallback stubs (used only if page_slice rejects an alias/tail). */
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

/* Minimal KPF1 layout reader for zero-speculation active-rect bounds ONLY.
 * Matches core/contracts/kwfex_dibdrv_prim_contract_v1.h (192 B KPF1 request).
 * NO fast-path bypass: 100% of solid, copy, and blend execute verbatim Wine 11.0
 * primitives.c via kwfex_wine_dib_prim_dispatch_v1 (pixel_math_changes=0). */
static inline uint32_t rd_u32_p(const uint8_t *p, uint32_t off) {
  uint32_t v; __builtin_memcpy(&v, p + off, 4); return v;
}
static inline int32_t rd_i32_p(const uint8_t *p, uint32_t off) {
  int32_t v; __builtin_memcpy(&v, p + off, 4); return v;
}
static inline uint64_t rd_u64_p(const uint8_t *p, uint32_t off) {
  uint64_t v; __builtin_memcpy(&v, p + off, 8); return v;
}

/* Atomic-preflighted 2D strided bulk-memory mem0 fast paths (memory.copy 0 0 / memory.fill 0):
 * closes the 112x-127x padded-stride sub-rect BitBlt regression (#8420/#8428).
 * Zero duplicate host imports: preflights route through kwfex_c1_preflight_rect_{write,rw}
 * -> cached_lookup_span -> direct C2 DTLB (0r/0w/0pfR/0pfW warm, -6 CODE_FLAG, -5 COW_RO). */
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

static inline int32_t bulk_rect_fill32_unchecked(
    uint64_t dst_va, uint64_t d_st, uint64_t row_bytes, uint32_t height, uint32_t bgra) {
  int is_uniform = (((bgra & 0xffu) * 0x01010101u) == bgra);
  if (row_bytes == d_st) {
    uint64_t total_span = (uint64_t)(height - 1u) * d_st + row_bytes;
    if (is_uniform) {
      return bulk_fill_span_unchecked(dst_va, bgra & 0xffu, total_span);
    }
    uint64_t pos = 0u;
    while (pos < total_span) {
      uint64_t rem = total_span - pos;
      int32_t ask = rem > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)rem;
      uint64_t dst_off = 0u;
      int32_t got = cached_lookup_span(dst_va + pos, ask, (uint32_t)(uintptr_t)&dst_off, g_wmru, g_wcache, 1);
      if (got <= 0) return got;
      uint32_t n = (uint32_t)got;
      if ((pos & 3u) == 0u && n >= 4u) {
        uint32_t cnt = n >> 2u;
        kwfex_mem1_fill_u32(dst_off, bgra, cnt);
        uint32_t done_b = cnt << 2u;
        for (uint32_t i = done_b; i < n; ++i) {
          m1_store_u8(dst_off + i, (bgra >> ((((uint32_t)pos + i) & 3u) * 8u)) & 0xffu);
        }
      } else {
        for (uint32_t i = 0u; i < n; ++i) {
          m1_store_u8(dst_off + i, (bgra >> ((((uint32_t)pos + i) & 3u) * 8u)) & 0xffu);
        }
      }
      pos += (uint64_t)n;
    }
    return 0;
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
          m1_store_u8(dst_off + i, (bgra >> ((((uint32_t)pos + i) & 3u) * 8u)) & 0xffu);
        }
      } else {
        for (uint32_t i = 0u; i < n; ++i) {
          m1_store_u8(dst_off + i, (bgra >> ((((uint32_t)pos + i) & 3u) * 8u)) & 0xffu);
        }
      }
      pos += (uint64_t)n;
    }
  }
  return 0;
}

static inline int32_t bulk_rect_fill32_internal(
    uint64_t dst_va, int32_t dst_stride, uint64_t d_st, uint64_t row_bytes,
    uint32_t height, uint32_t bgra, uint64_t total_span) {
  int is_uniform = (((bgra & 0xffu) * 0x01010101u) == bgra);
  /* 1-lookup tiny-widget fast path: when one direct C2 DTLB lookup covers the
   * entire widget [dst_va, dst_va + total_span), skip kwfex_c1_preflight_rect_write
   * AND all per-row cached_lookup_span calls (strict CODE_FLAG -> -6 fail-closed!). */
  if (total_span <= (uint64_t)WIN_SIZE) {
    uint64_t dst_off = 0u;
    int32_t dgot;
    if (g_dtlb_r_base != 0u || g_dtlb_w_base != 0u) {
      dgot = dtlb_lookup_span_direct(dst_va, (int32_t)total_span, 1, &dst_off);
    } else {
      dgot = __kwfex_auto_page_slice_write_span(
          dst_va, (int32_t)total_span, (uint32_t)(uintptr_t)&dst_off);
    }
    if (dgot == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
    if (dgot >= (int32_t)total_span) {
      if (row_bytes == d_st) {
        if (is_uniform) m1_fill_b(dst_off, bgra & 0xffu, (uint32_t)total_span);
        else kwfex_mem1_fill_u32(dst_off, bgra, (uint32_t)(total_span >> 2u));
        return 0;
      }
      uint32_t bv = bgra & 0xffu;
      uint32_t cnt = (uint32_t)(row_bytes >> 2u);
      for (uint32_t y = 0u; y < height; ++y) {
        uint64_t roff = dst_off + (uint64_t)y * d_st;
        if (is_uniform) m1_fill_b(roff, bv, (uint32_t)row_bytes);
        else kwfex_mem1_fill_u32(roff, bgra, cnt);
      }
      return 0;
    }
  }
  int32_t prc = kwfex_c1_preflight_rect_write(dst_va, dst_stride, (int32_t)row_bytes, (int32_t)height);
  if (prc != 0) return prc;
  return bulk_rect_fill32_unchecked(dst_va, d_st, row_bytes, height, bgra);
}

static inline int32_t bulk_rect_copy32_internal(
    uint64_t dst_va, int32_t dst_stride, uint64_t d_st,
    uint64_t src_va, int32_t src_stride, uint64_t s_st,
    uint64_t row_bytes, uint32_t height, uint64_t d_total, uint64_t s_total) {
  /* Crossing-stride overlap guard: defer cleanly to verbatim Wine copy_rect_32. */
  if (d_st != s_st) {
    int disjoint = (dst_va + d_total <= src_va) || (src_va + s_total <= dst_va);
    if (!disjoint) return 1;
  }
  /* 1-lookup tiny-widget fast path (contiguous 1..16 pages covering full dst & src). */
  if (d_total <= (uint64_t)WIN_SIZE && s_total <= (uint64_t)WIN_SIZE) {
    uint64_t dst_off = 0u, src_off = 0u;
    int32_t wdgot;
    int dtlb_bound = (g_dtlb_r_base != 0u || g_dtlb_w_base != 0u);
    if (dtlb_bound) {
      wdgot = dtlb_lookup_span_direct(dst_va, (int32_t)d_total, 1, &dst_off);
    } else {
      wdgot = __kwfex_auto_page_slice_write_span(
          dst_va, (int32_t)d_total, (uint32_t)(uintptr_t)&dst_off);
    }
    if (wdgot == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
    if (wdgot >= (int32_t)d_total) {
      int32_t rdgot;
      if (dtlb_bound) {
        rdgot = dtlb_lookup_span_direct(src_va, (int32_t)s_total, 0, &src_off);
      } else {
        rdgot = __kwfex_auto_page_slice_read_span(
            src_va, (int32_t)s_total, (uint32_t)(uintptr_t)&src_off);
      }
      if (rdgot >= (int32_t)s_total) {
        if (dst_va == src_va && d_st == s_st) return 0;
        if (row_bytes == d_st && row_bytes == s_st) {
          m1_copy_g2g(dst_off, src_off, (uint32_t)d_total);
          return 0;
        }
        uint32_t rb = (uint32_t)row_bytes;
        if (dst_va >= src_va) {
          for (uint32_t i = height; i > 0u; --i) {
            uint32_t y = i - 1u;
            m1_copy_g2g(dst_off + (uint64_t)y * d_st, src_off + (uint64_t)y * s_st, rb);
          }
        } else {
          for (uint32_t y = 0u; y < height; ++y) {
            m1_copy_g2g(dst_off + (uint64_t)y * d_st, src_off + (uint64_t)y * s_st, rb);
          }
        }
        return 0;
      }
    }
  }
  int32_t prc = kwfex_c1_preflight_rect_rw(dst_va, dst_stride, src_va, src_stride, (int32_t)row_bytes, (int32_t)height);
  if (prc != 0) return prc;
  if (dst_va == src_va && d_st == s_st) return 0;
  if (row_bytes == d_st && row_bytes == s_st) {
    return bulk_copy_span_unchecked(dst_va, src_va, d_total);
  }
  if (dst_va >= src_va) {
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
  /* Always bump epoch on direct public entry so stale MRU can never bypass CODE_FLAG (#8438). */
  epoch_bump();
  return bulk_rect_fill32_internal(dst_va, dst_stride, d_st, row_bytes, height, bgra, total_span);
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

  maybe_sync_gen();
  /* Always bump epoch on direct public entry so stale MRU can never bypass CODE_FLAG (#8438). */
  epoch_bump();
  return bulk_rect_copy32_internal(dst_va, dst_stride, d_st, src_va, src_stride, s_st, row_bytes, height, d_total, s_total);
}

/* Atomic multi-rect clipped 32bpp Bulk2D copy (private RECT list: l,t,r,b int32[4]).
 * Preflights ALL nrects (dst write + src read) BEFORE writing byte 0! */
__attribute__((visibility("default")))
int32_t kwfex_mem1_bulk_multi_copy32_v1(
    uint64_t dst_bits, int32_t dw, int32_t dh, int32_t dst_stride,
    uint64_t src_bits, int32_t sw, int32_t sh, int32_t src_stride,
    int32_t ox, int32_t oy, uint32_t nrects, const int32_t *rects_priv) {
  if (nrects == 0u) return 0;
  if (!rects_priv || nrects > 256u || dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0 ||
      dst_stride <= 0 || src_stride <= 0) return -1;
  uint64_t d_st = (uint64_t)(uint32_t)dst_stride;
  uint64_t s_st = (uint64_t)(uint32_t)src_stride;
  for (uint32_t i = 0u; i < nrects; ++i) {
    int32_t rl = rects_priv[i * 4u + 0u], rt = rects_priv[i * 4u + 1u];
    int32_t rr = rects_priv[i * 4u + 2u], rb = rects_priv[i * 4u + 3u];
    int32_t rw = rr - rl, rh = rb - rt;
    if (rl < 0 || rt < 0 || rw < 0 || rh < 0 || rr > dw || rb > dh) return -1;
    if (rw == 0 || rh == 0) continue;
    int64_t sx = (int64_t)rl + ox, sy = (int64_t)rt + oy;
    if (sx < 0 || sy < 0 || sx + rw > sw || sy + rh > sh) return -1;
    uint64_t row_bytes = (uint64_t)(uint32_t)rw * 4u;
    if (row_bytes > d_st || row_bytes > s_st) return -1;
    uint64_t dy = (uint64_t)(uint32_t)rt * d_st, dx = (uint64_t)(uint32_t)rl * 4u;
    uint64_t sy_off = (uint64_t)sy * s_st, sx_off = (uint64_t)sx * 4u;
    uint64_t d_tot = (uint64_t)(uint32_t)(rh - 1) * d_st + row_bytes;
    uint64_t s_tot = (uint64_t)(uint32_t)(rh - 1) * s_st + row_bytes;
    if (dst_bits > UINT64_MAX - dy || dst_bits + dy > UINT64_MAX - dx || (dst_bits + dy + dx) > UINT64_MAX - (d_tot - 1u)) return -1;
    if (src_bits > UINT64_MAX - sy_off || src_bits + sy_off > UINT64_MAX - sx_off || (src_bits + sy_off + sx_off) > UINT64_MAX - (s_tot - 1u)) return -1;
    if (d_st != s_st) {
      uint64_t dva = dst_bits + dy + dx, sva = src_bits + sy_off + sx_off;
      if (!((dva + d_tot <= sva) || (sva + s_tot <= dva))) return 1;
    }
  }
  maybe_sync_gen();
  epoch_bump();
  for (uint32_t i = 0u; i < nrects; ++i) {
    int32_t rl = rects_priv[i * 4u + 0u], rt = rects_priv[i * 4u + 1u];
    int32_t rr = rects_priv[i * 4u + 2u], rb = rects_priv[i * 4u + 3u];
    int32_t rw = rr - rl, rh = rb - rt;
    if (rw == 0 || rh == 0) continue;
    int64_t sx = (int64_t)rl + ox, sy = (int64_t)rt + oy;
    uint64_t dva = dst_bits + (uint64_t)(uint32_t)rt * d_st + (uint64_t)(uint32_t)rl * 4u;
    uint64_t sva = src_bits + (uint64_t)sy * s_st + (uint64_t)sx * 4u;
    int32_t prc = kwfex_c1_preflight_rect_rw(dva, dst_stride, sva, src_stride, rw * 4, rh);
    if (prc != 0) return prc;
  }
  for (uint32_t i = 0u; i < nrects; ++i) {
    int32_t rl = rects_priv[i * 4u + 0u], rt = rects_priv[i * 4u + 1u];
    int32_t rr = rects_priv[i * 4u + 2u], rb = rects_priv[i * 4u + 3u];
    int32_t rw = rr - rl, rh = rb - rt;
    if (rw == 0 || rh == 0) continue;
    int64_t sx = (int64_t)rl + ox, sy = (int64_t)rt + oy;
    uint64_t row_bytes = (uint64_t)(uint32_t)rw * 4u;
    uint64_t dva = dst_bits + (uint64_t)(uint32_t)rt * d_st + (uint64_t)(uint32_t)rl * 4u;
    uint64_t sva = src_bits + (uint64_t)sy * s_st + (uint64_t)sx * 4u;
    if (dva == sva && d_st == s_st) continue;
    if (row_bytes == d_st && row_bytes == s_st) {
      int32_t rc = bulk_copy_span_unchecked(dva, sva, (uint64_t)(uint32_t)(rh - 1) * d_st + row_bytes);
      if (rc != 0) return rc;
    } else if (dva >= sva) {
      for (uint32_t k = (uint32_t)rh; k > 0u; --k) {
        uint32_t y = k - 1u;
        int32_t rc = bulk_copy_span_unchecked(dva + (uint64_t)y * d_st, sva + (uint64_t)y * s_st, row_bytes);
        if (rc != 0) return rc;
      }
    } else {
      for (uint32_t y = 0u; y < (uint32_t)rh; ++y) {
        int32_t rc = bulk_copy_span_unchecked(dva + (uint64_t)y * d_st, sva + (uint64_t)y * s_st, row_bytes);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

typedef struct {
  int32_t left, top, right, bottom;
} batch_rect_t;

typedef struct {
  int32_t x, y;
} batch_point_t;

typedef struct {
  uint64_t bits_va;
  uint64_t color_table_va;
  int32_t  bit_count;
  int32_t  width;
  int32_t  height;
  int32_t  stride;
  uint32_t compression;
  uint32_t red_mask;
  uint32_t green_mask;
  uint32_t blue_mask;
  int32_t  red_shift;
  int32_t  green_shift;
  int32_t  blue_shift;
  int32_t  red_len;
  int32_t  green_len;
  int32_t  blue_len;
  uint32_t access_perms;
  uint32_t reserved;
} batch_dib_info_t;

_Static_assert(sizeof(batch_dib_info_t) == 80u, "batch_dib_info_t must match Wine dib_info (80 B)");
_Static_assert(__builtin_offsetof(batch_dib_info_t, bits_va) == 0u, "bits_va ABI");
_Static_assert(__builtin_offsetof(batch_dib_info_t, color_table_va) == 8u, "color_table_va ABI");
_Static_assert(__builtin_offsetof(batch_dib_info_t, stride) == 28u, "stride ABI");

static inline void batch_surface_to_dib(batch_dib_info_t *out, const uint8_t *req, uint32_t base) {
  out->bits_va        = rd_u64_p(req, base + 0u);
  out->color_table_va = rd_u64_p(req, base + 8u);
  out->bit_count      = (int32_t)rd_u32_p(req, base + 28u);
  out->width          = rd_i32_p(req, base + 16u);
  out->height         = rd_i32_p(req, base + 20u);
  out->stride         = rd_i32_p(req, base + 24u);
  out->compression    = rd_u32_p(req, base + 32u);
  out->red_mask       = rd_u32_p(req, base + 36u);
  out->green_mask     = rd_u32_p(req, base + 40u);
  out->blue_mask      = rd_u32_p(req, base + 44u);
  out->red_shift      = (int32_t)req[base + 52u];
  out->green_shift    = (int32_t)req[base + 53u];
  out->blue_shift     = (int32_t)req[base + 54u];
  out->red_len        = (int32_t)req[base + 55u];
  out->green_len      = (int32_t)req[base + 56u];
  out->blue_len       = (int32_t)req[base + 57u];
  out->access_perms   = 3u;
  out->reserved       = 0u;
}

/* Safe entrypoint: syncs optional O(1) gen word, bumps O(1) cache epoch, routes
 * pure single-rect 32bpp solid (and_mask==0) and R2_COPYPEN (rop2==13) copy through
 * atomic-preflighted Bulk2D memory.fill 0 / memory.copy 0 0 fast paths, and delegates
 * 100% of blend + all other ops to verbatim Wine 11.0 primitives.c (pixel_math_changes=0). */
__attribute__((visibility("default")))
int32_t kwfex_mem1_dispatch_v1(const void *req_ptr, int32_t *status_out) {
  maybe_sync_gen();
  epoch_bump();
  if (req_ptr && status_out) {
    const uint8_t *p = (const uint8_t *)req_ptr;
    uint32_t magic = rd_u32_p(p, 0);
    uint32_t ver   = rd_u32_p(p, 4);
    uint32_t op    = rd_u32_p(p, 8);
    uint32_t fmt   = rd_u32_p(p, 12); /* fmt_id (u16) | reserved0 (u16) */
    uint32_t nrect = rd_u32_p(p, 16);
    uint32_t flags = rd_u32_p(p, 52);
    uint64_t rva   = rd_u64_p(p, 32);
    /* Multi-rect clipped pure solid (op==1, and_mask==0, 2 <= nrect <= 256):
     * atomic preflight across ALL rects before writing byte 0! */
    if (magic == 0x4b504631u && ver == 1u && fmt == 0u && op == 1u &&
        nrect > 1u && nrect <= 256u && rva != 0u && (flags & ~3u) == 0u &&
        rd_u32_p(p, 40) == 0u) {
      int32_t dw = rd_i32_p(p, 64 + 16), dh = rd_i32_p(p, 64 + 20), dst = rd_i32_p(p, 64 + 24);
      uint32_t dbpp = rd_u32_p(p, 64 + 28), dfmt = rd_u32_p(p, 64 + 56);
      uint64_t dbits = rd_u64_p(p, 64 + 0);
      uint32_t xor_m = rd_u32_p(p, 44);
      if (dbpp == 32u && (dfmt >> 16) == 0u && rd_u32_p(p, 64 + 60) == 0u && dw > 0 && dh > 0 && dst > 0) {
        int32_t mrects[256 * 4];
        int ok = 1;
        uint32_t rpos = 0u, rbytes = nrect * 16u;
        while (rpos < rbytes) {
          uint64_t roff = 0u;
          int32_t got = cached_lookup_span(rva + rpos, (int32_t)(rbytes - rpos), (uint32_t)(uintptr_t)&roff, g_rmru, g_rcache, 0);
          if (got <= 0) { ok = 0; break; }
          uint8_t *dstp = ((uint8_t *)mrects) + rpos;
          for (int32_t k = 0; k < got; ++k) dstp[k] = (uint8_t)m1_load_u8(roff + (uint32_t)k);
          rpos += (uint32_t)got;
        }
        if (ok) {
          uint64_t d_st = (uint64_t)(uint32_t)dst;
          for (uint32_t i = 0u; i < nrect; ++i) {
            int32_t rl = mrects[i * 4u + 0u], rt = mrects[i * 4u + 1u];
            int32_t rr = mrects[i * 4u + 2u], rb = mrects[i * 4u + 3u];
            int32_t rw = rr - rl, rh = rb - rt;
            if (rl < 0 || rt < 0 || rw < 0 || rh < 0 || rr > dw || rb > dh) { ok = 0; break; }
            if (rw == 0 || rh == 0) continue;
            uint64_t row_bytes = (uint64_t)(uint32_t)rw * 4u;
            uint64_t dy = (uint64_t)(uint32_t)rt * d_st, dx = (uint64_t)(uint32_t)rl * 4u;
            uint64_t dlen = (uint64_t)(uint32_t)(rh - 1) * d_st + row_bytes;
            if (row_bytes > d_st || dbits > UINT64_MAX - dy || dbits + dy > UINT64_MAX - dx ||
                (dbits + dy + dx) > UINT64_MAX - (dlen - 1u)) { ok = 0; break; }
          }
        }
        if (ok) {
          uint64_t d_st = (uint64_t)(uint32_t)dst;
          int32_t prc = 0;
          for (uint32_t i = 0u; i < nrect; ++i) {
            int32_t rl = mrects[i * 4u + 0u], rt = mrects[i * 4u + 1u];
            int32_t rr = mrects[i * 4u + 2u], rb = mrects[i * 4u + 3u];
            int32_t rw = rr - rl, rh = rb - rt;
            if (rw == 0 || rh == 0) continue;
            uint64_t dva = dbits + (uint64_t)(uint32_t)rt * d_st + (uint64_t)(uint32_t)rl * 4u;
            prc = kwfex_c1_preflight_rect_write(dva, dst, rw * 4, rh);
            if (prc != 0) break;
          }
          if (prc != 0) {
            *status_out = prc;
            return -1;
          }
          for (uint32_t i = 0u; i < nrect; ++i) {
            int32_t rl = mrects[i * 4u + 0u], rt = mrects[i * 4u + 1u];
            int32_t rr = mrects[i * 4u + 2u], rb = mrects[i * 4u + 3u];
            int32_t rw = rr - rl, rh = rb - rt;
            if (rw == 0 || rh == 0) continue;
            uint64_t dva = dbits + (uint64_t)(uint32_t)rt * d_st + (uint64_t)(uint32_t)rl * 4u;
            int32_t fr = bulk_rect_fill32_unchecked(dva, d_st, (uint64_t)(uint32_t)rw * 4u, (uint32_t)rh, xor_m);
            if (fr != 0) {
              *status_out = fr;
              return -1;
            }
          }
          *status_out = 0;
          return 0;
        }
      }
    }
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
            uint64_t dy   = (uint64_t)rt * (uint64_t)(uint32_t)dst;
            uint64_t dx   = (uint64_t)rl * 4u;
            uint64_t dlen = (uint64_t)(rh - 1) * (uint64_t)(uint32_t)dst + (uint64_t)rw * 4u;
            /* Fast path 1: pure solid (and_mask == 0) via internal Bulk2D fill
             * (zero duplicate epoch_bump/maybe_sync_gen, 1-lookup 1..16 page path!) */
            uint64_t row_bytes = (uint64_t)(uint32_t)rw * 4u;
            uint64_t d_st = (uint64_t)(uint32_t)dst;
            if (op == 1u && rd_u32_p(p, 40) == 0u && row_bytes <= d_st &&
                dbits <= UINT64_MAX - dy && dbits + dy <= UINT64_MAX - dx &&
                (dbits + dy + dx) <= UINT64_MAX - (dlen - 1u)) {
              int32_t st = bulk_rect_fill32_internal(
                  dbits + dy + dx, dst, d_st, row_bytes, (uint32_t)rh, rd_u32_p(p, 44), dlen);
              *status_out = st;
              return st == 0 ? 0 : -1;
            }
            /* Fast path 2: R2_COPYPEN (rop2 == 13) copy via internal Bulk2D memory.copy 0 0 */
            if (op == 2u && rd_i32_p(p, 28) == 13 &&
                rd_u32_p(p, 128 + 28) == 32u &&
                (rd_u32_p(p, 128 + 56) >> 16) == 0u && rd_u32_p(p, 128 + 60) == 0u) {
              int32_t sw = rd_i32_p(p, 128 + 16), sh = rd_i32_p(p, 128 + 20), sst = rd_i32_p(p, 128 + 24);
              int32_t ox = rd_i32_p(p, 20), oy = rd_i32_p(p, 24);
              uint64_t sbits = rd_u64_p(p, 128 + 0);
              int64_t sx = (int64_t)rl + ox, sy = (int64_t)rt + oy;
              uint64_t s_st = (uint64_t)(uint32_t)sst;
              if (sw > 0 && sh > 0 && sst > 0 && row_bytes <= d_st && row_bytes <= s_st &&
                  sx >= 0 && sy >= 0 && sx + rw <= sw && sy + rh <= sh) {
                uint64_t sy_off = (uint64_t)sy * s_st;
                uint64_t sx_off = (uint64_t)sx * 4u;
                uint64_t slen   = (uint64_t)(rh - 1) * s_st + row_bytes;
                if (dbits <= UINT64_MAX - dy && dbits + dy <= UINT64_MAX - dx &&
                    (dbits + dy + dx) <= UINT64_MAX - (dlen - 1u) &&
                    sbits <= UINT64_MAX - sy_off && sbits + sy_off <= UINT64_MAX - sx_off &&
                    (sbits + sy_off + sx_off) <= UINT64_MAX - (slen - 1u)) {
                  int32_t st = bulk_rect_copy32_internal(
                      dbits + dy + dx, dst, d_st, sbits + sy_off + sx_off, sst, s_st,
                      row_bytes, (uint32_t)rh, dlen, slen);
                  if (st != 1) {
                    *status_out = st;
                    return st == 0 ? 0 : -1;
                  }
                  /* st == 1 (crossing different strides): fall through to Wine copy_rect_32 */
                }
              }
            }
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
                uint64_t s_st   = (uint64_t)(uint32_t)sst;
                /* Fast path 3 (G.29): hoist entire 2D blend rect (contiguous OR strided)
                 * onto ONE span check per plane when <= WIN_SIZE (256 KiB / 64p).
                 * Eliminates 192 blend_preflight probes & 126 dead set_insert calls while
                 * running 100% verbatim Wine 11.0 blend_8888_runtime_alpha! */
                if (op == 3u && p[48] == 0u && p[49] == 0u && p[51] <= 1u &&
                    (flags & 3u) == 0u &&
                    rd_u32_p(p, 64 + 32) == 0u && rd_u32_p(p, 128 + 32) == 0u &&
                    row_bytes <= d_st && row_bytes <= s_st &&
                    dlen <= (uint64_t)WIN_SIZE && slen <= (uint64_t)WIN_SIZE &&
                    dbits <= UINT64_MAX - dy && dbits + dy <= UINT64_MAX - dx &&
                    (dbits + dy + dx) <= UINT64_MAX - (dlen - 1u) &&
                    sbits <= UINT64_MAX - sy_off && sbits + sy_off <= UINT64_MAX - sx_off &&
                    (sbits + sy_off + sx_off) <= UINT64_MAX - (slen - 1u)) {
                  uint64_t dstart = dbits + dy + dx;
                  uint64_t sstart = sbits + sy_off + sx_off;
                  uint64_t doff = 0u, droff = 0u, soff = 0u;
                  int dtlb_b = (g_dtlb_r_base != 0u || g_dtlb_w_base != 0u);
                  int32_t dwg = dtlb_b
                      ? dtlb_lookup_span_direct(dstart, (int32_t)dlen, 1, &doff)
                      : __kwfex_auto_page_slice_write_span(dstart, (int32_t)dlen, (uint32_t)(uintptr_t)&doff);
                  if (dwg == KWFEX_FM_ST_CODE_FLAG) { *status_out = KWFEX_FM_ST_CODE_FLAG; return -1; }
                  if (dwg >= (int32_t)dlen) {
                    int32_t drg = dtlb_b
                        ? dtlb_lookup_span_direct(dstart, (int32_t)dlen, 0, &droff)
                        : __kwfex_auto_page_slice_read_span(dstart, (int32_t)dlen, (uint32_t)(uintptr_t)&droff);
                    if (drg >= (int32_t)dlen && doff == droff) {
                      int32_t srg = dtlb_b
                          ? dtlb_lookup_span_direct(sstart, (int32_t)slen, 0, &soff)
                          : __kwfex_auto_page_slice_read_span(sstart, (int32_t)slen, (uint32_t)(uintptr_t)&soff);
                      if (srg >= (int32_t)slen &&
                          (doff + dlen <= soff || soff + slen <= doff)) {
                        uint32_t ep = g_mem1_epoch;
                        g_wmru[0] = (win_slot_t){ dstart, doff, (uint32_t)dlen, ep };
                        g_rmru[0] = (win_slot_t){ sstart, soff, (uint32_t)slen, ep };
                        g_rmru[1] = (win_slot_t){ dstart, droff, (uint32_t)dlen, ep };
                        g_dst_bound_start = dstart; g_dst_bound_end = dstart + dlen;
                        g_src_bound_start = sstart; g_src_bound_end = sstart + slen;
                        batch_dib_info_t dst_dib, src_dib;
                        batch_surface_to_dib(&dst_dib, p, 64u);
                        batch_surface_to_dib(&src_dib, p, 128u);
                        batch_rect_t r = { rl, rt, rr, rb };
                        batch_point_t off = { ox, oy };
                        kwfex_wine_blend_8888_runtime_alpha(
                            &dst_dib, &r, &src_dib, &off, (uint32_t)p[50], (uint32_t)p[51]);
                        *status_out = 0;
                        return 0;
                      }
                    }
                  }
                }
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

/* Zero-copy GuestVA KPF1 batch dispatch (matches #126 kwfex_mem1_dispatch_batch_v1 ABI)
 * fused with #123's cached batch_parsed_t (zero Phase-2 req[192]/RECT re-parsing!) AND
 * 1-lookup coalesced tiny-widget fast path (caches dst_off/src_off when zero host misses). */
#define KWFEX_MEM1_MAX_BATCH_COUNT 256u
#define KWFEX_MEM1_KPF1_BYTES      192u

typedef struct {
  uint64_t and_va;
  uint64_t xor_va;
} batch_rop_mask_bits_t;

typedef struct {
  int32_t  err_start, err_add_1, err_add_2;
  uint32_t length;
  int32_t  dst_inc, src_inc;
} batch_stretch_params_t;

typedef struct {
  uint64_t dst_va;
  uint64_t src_va;
  uint64_t src_ct_va;
  uint64_t dst_off;
  uint64_t src_off;
  uint64_t dlen;
  uint64_t slen;
  uint32_t op;
  uint32_t rw;
  uint32_t rh;
  uint32_t xor_m;
  int32_t  dst_stride;
  int32_t  src_stride;
  int32_t  rl;
  int32_t  rt;
  int32_t  ox;
  int32_t  oy;
  uint8_t  cross_stride_overlap;
  uint8_t  dst_contig;
  uint8_t  src_contig;
  uint8_t  pad;
} batch_parsed_t;

#define KWFEX_WINE_AA16_RANGES_BYTES 102u /* 17 * 6 B struct intensity_range */
#define KWFEX_WINE_GAMMA_RAMP_BYTES  516u /* 4 B gamma + 256 B encode + 256 B decode */

static batch_parsed_t g_batch_parsed[KWFEX_MEM1_MAX_BATCH_COUNT];
static _Alignas(8) uint8_t g_batch_reqs[KWFEX_MEM1_MAX_BATCH_COUNT][KWFEX_MEM1_KPF1_BYTES];
static _Alignas(4) uint8_t g_batch_gamma[KWFEX_MEM1_MAX_BATCH_COUNT][KWFEX_WINE_GAMMA_RAMP_BYTES];

static inline int32_t batch_read_bytes_mem0(uint64_t va, uint8_t *dst, uint32_t len) {
  uint32_t pos = 0u;
  while (pos < len) {
    uint64_t off = 0u;
    int32_t got = cached_lookup_span(va + pos, (int32_t)(len - pos), (uint32_t)(uintptr_t)&off, g_rmru, g_rcache, 0);
    if (got <= 0) return got < 0 ? got : -1;
    uint32_t n = (uint32_t)got;
    uint32_t i = 0u;
    while (i + 8u <= n) {
      uint64_t v = m1_load_u64(off + i);
      __builtin_memcpy(dst + pos + i, &v, 8u);
      i += 8u;
    }
    while (i < n) {
      dst[pos + i] = (uint8_t)m1_load_u8(off + i);
      i++;
    }
    pos += n;
  }
  return 0;
}

/* Direct-DTLB preflight helpers: zero writes/evictions on 2-slot MRU / 2-way cache! */
static inline int32_t batch_preflight_span_no_epoch(uint64_t va, uint64_t len, int is_write) {
  uint64_t pos = 0u;
  while (pos < len) {
    uint64_t rem = len - pos;
    int32_t ask = rem > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)rem;
    uint64_t cur = va + pos;
    uint64_t off = 0u;
    int32_t got = dtlb_lookup_span_direct(cur, ask, is_write, &off);
    if (got == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
    if (got <= 0) {
      got = is_write
          ? cached_lookup_span(cur, ask, (uint32_t)(uintptr_t)&off, g_wmru, g_wcache, 1)
          : cached_lookup_span(cur, ask, (uint32_t)(uintptr_t)&off, g_rmru, g_rcache, 0);
      if (got < 0) return got;
      if (got == 0) return -1;
    }
    pos += (uint64_t)(uint32_t)got;
  }
  return 0;
}

static inline int32_t batch_preflight_rect_seeded(
    uint64_t va, int32_t stride, uint64_t row_bytes, uint32_t height, int is_write,
    uint64_t checked_start, uint64_t checked_end) {
  uint64_t st = (uint64_t)(uint32_t)stride;
  if (row_bytes == st) {
    uint64_t total = (uint64_t)(height - 1u) * st + row_bytes;
    if (checked_end > checked_start && va == checked_start && total <= checked_end - va) {
      return 0;
    }
    uint64_t skip = (checked_end > checked_start && va == checked_start && checked_end > va)
        ? (checked_end - va) : 0u;
    if (skip >= total) return 0;
    return batch_preflight_span_no_epoch(va + skip, total - skip, is_write);
  }
  for (uint32_t y = 0u; y < height; ++y) {
    uint64_t row_va = va + (uint64_t)y * st;
    if (checked_end > checked_start && row_va >= checked_start && row_va < checked_end &&
        row_bytes <= checked_end - row_va) {
      continue;
    }
    uint64_t pos = 0u;
    if (checked_end > checked_start && row_va >= checked_start && row_va < checked_end) {
      pos = checked_end - row_va;
      if (pos >= row_bytes) continue;
    }
    while (pos < row_bytes) {
      uint64_t cur = row_va + pos;
      uint64_t rem = row_bytes - pos;
      uint64_t ask64 = rem > (uint64_t)WIN_SIZE ? (uint64_t)WIN_SIZE : rem;
      /* Validate through end of the exact same 4 KiB page (zero extra pages probed!)
       * so the next padded-stride row inside this page skips DTLB lookup cleanly. */
      uint64_t page_left = (uint64_t)KWFEX_TLB_PAGE_SIZE - (cur & KWFEX_TLB_PAGE_MASK);
      int32_t ask = (int32_t)(ask64 > page_left ? ask64 : page_left);
      uint64_t off = 0u;
      int32_t got = dtlb_lookup_span_direct(cur, ask, is_write, &off);
      if (got == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
      if (got <= 0) {
        got = is_write
            ? cached_lookup_span(cur, (int32_t)ask64, (uint32_t)(uintptr_t)&off, g_wmru, g_wcache, 1)
            : cached_lookup_span(cur, (int32_t)ask64, (uint32_t)(uintptr_t)&off, g_rmru, g_rcache, 0);
        if (got < 0) return got;
        if (got == 0) return -1;
      }
      checked_start = cur;
      checked_end   = cur + (uint64_t)(uint32_t)got;
      pos += (uint64_t)(uint32_t)got;
    }
  }
  return 0;
}

static inline void bulk_fill32_from_off(
    uint64_t dst_off, uint64_t d_st, uint64_t row_bytes, uint32_t height, uint32_t bgra, uint64_t dlen) {
  int is_uniform = (((bgra & 0xffu) * 0x01010101u) == bgra);
  if (row_bytes == d_st && is_uniform) {
    m1_fill_b(dst_off, bgra & 0xffu, (uint32_t)dlen);
    return;
  }
  uint32_t bv = bgra & 0xffu;
  uint32_t cnt = (uint32_t)(row_bytes >> 2u);
  for (uint32_t y = 0u; y < height; ++y) {
    uint64_t roff = dst_off + (uint64_t)y * d_st;
    if (is_uniform) m1_fill_b(roff, bv, (uint32_t)row_bytes);
    else kwfex_mem1_fill_u32(roff, bgra, cnt);
  }
}

static inline void bulk_copy32_from_off(
    uint64_t dst_off, uint64_t d_st, uint64_t src_off, uint64_t s_st,
    uint64_t row_bytes, uint32_t height, uint64_t dlen, int dst_ge_src) {
  if (dst_off == src_off && d_st == s_st) return;
  if (row_bytes == d_st && row_bytes == s_st) {
    m1_copy_g2g(dst_off, src_off, (uint32_t)dlen);
    return;
  }
  uint32_t rb = (uint32_t)row_bytes;
  if (dst_ge_src) {
    for (uint32_t i = height; i > 0u; --i) {
      uint32_t y = i - 1u;
      m1_copy_g2g(dst_off + (uint64_t)y * d_st, src_off + (uint64_t)y * s_st, rb);
    }
  } else {
    for (uint32_t y = 0u; y < height; ++y) {
      m1_copy_g2g(dst_off + (uint64_t)y * d_st, src_off + (uint64_t)y * s_st, rb);
    }
  }
}

static inline int32_t batch_copy_req_mem0(uint64_t req_va, uint64_t req_off, int req_contig, uint8_t *dst192) {
  if (!req_contig) return batch_read_bytes_mem0(req_va, dst192, KWFEX_MEM1_KPF1_BYTES);
  uint64_t *d64 = (uint64_t *)(void *)dst192;
  for (uint32_t k = 0u; k < (KWFEX_MEM1_KPF1_BYTES / 8u); ++k) {
    d64[k] = m1_load_u64(req_off + (uint64_t)k * 8u);
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_dispatch_batch_v1(uint64_t batch_va, uint32_t count) {
  if (count == 0u) return 0;
  if (batch_va == 0u || count > KWFEX_MEM1_MAX_BATCH_COUNT) return -1;
  uint64_t total_desc_bytes = (uint64_t)count * (uint64_t)KWFEX_MEM1_KPF1_BYTES;
  if (batch_va > UINT64_MAX - (total_desc_bytes - 1u)) return -1;

  maybe_sync_gen();
  epoch_bump();

  /* Track DTLB misses/unbound calls across Phase 1: if zero host fallbacks happen,
   * Phase 2 may reuse pre-resolved dst_off/src_off directly with zero re-lookup! */
  uint64_t misses_before  = g_dtlb_stats.misses;
  uint64_t unbound_before = g_dtlb_stats.unbound_calls;

  uint64_t batch_off = 0u;
  int batch_contig = 0;
  if (total_desc_bytes <= (uint64_t)WIN_SIZE) {
    int32_t dgot = dtlb_lookup_span_direct(batch_va, (int32_t)total_desc_bytes, 0, &batch_off);
    if (dgot >= (int32_t)total_desc_bytes) {
      batch_contig = 1;
    }
  }
  if (!batch_contig) {
    int32_t prc = batch_preflight_span_no_epoch(batch_va, total_desc_bytes, 0);
    if (prc != 0) return prc;
  }

  /* Phase 1: parse, cache into g_batch_parsed[], snapshot blend/cross-stride reqs,
   * and atomically preflight ALL items BEFORE mutating byte 0! */
  for (uint32_t i = 0u; i < count; ++i) {
    uint64_t req_va  = batch_va + (uint64_t)i * (uint64_t)KWFEX_MEM1_KPF1_BYTES;
    uint64_t req_off = batch_off + (uint64_t)i * (uint64_t)KWFEX_MEM1_KPF1_BYTES;
    uint32_t magic, ver, op, fmt, nrect, flags, dbpp, dfmt, drev;
    int32_t  dw, dh, dst;
    uint64_t rva, dbits;
    uint32_t and_m, xor_m;
    if (batch_contig) {
      magic = m1_load_u32(req_off + 0u);
      ver   = m1_load_u32(req_off + 4u);
      op    = m1_load_u32(req_off + 8u);
      fmt   = m1_load_u32(req_off + 12u);
      nrect = m1_load_u32(req_off + 16u);
      rva   = m1_load_u64(req_off + 32u);
      and_m = m1_load_u32(req_off + 40u);
      xor_m = m1_load_u32(req_off + 44u);
      flags = m1_load_u32(req_off + 52u);
      dbits = m1_load_u64(req_off + 64u);
      dw    = (int32_t)m1_load_u32(req_off + 80u);
      dh    = (int32_t)m1_load_u32(req_off + 84u);
      dst   = (int32_t)m1_load_u32(req_off + 88u);
      dbpp  = m1_load_u32(req_off + 92u);
      dfmt  = m1_load_u32(req_off + 120u);
      drev  = m1_load_u32(req_off + 124u);
    } else {
      uint8_t *tmp = g_batch_reqs[i];
      int32_t rrc = batch_read_bytes_mem0(req_va, tmp, KWFEX_MEM1_KPF1_BYTES);
      if (rrc != 0) return rrc;
      magic = rd_u32_p(tmp, 0u);
      ver   = rd_u32_p(tmp, 4u);
      op    = rd_u32_p(tmp, 8u);
      fmt   = rd_u32_p(tmp, 12u);
      nrect = rd_u32_p(tmp, 16u);
      rva   = rd_u64_p(tmp, 32u);
      and_m = rd_u32_p(tmp, 40u);
      xor_m = rd_u32_p(tmp, 44u);
      flags = rd_u32_p(tmp, 52u);
      dbits = rd_u64_p(tmp, 64u);
      dw    = rd_i32_p(tmp, 80u);
      dh    = rd_i32_p(tmp, 84u);
      dst   = rd_i32_p(tmp, 88u);
      dbpp  = rd_u32_p(tmp, 92u);
      dfmt  = rd_u32_p(tmp, 120u);
      drev  = rd_u32_p(tmp, 124u);
    }

    if (magic != 0x4b504631u || ver != 1u) return -1;
    if (fmt != 0u || nrect != 1u || rva == 0u ||
        (op != 1u && op != 2u && op != 3u && op != 4u && op != 5u && op != 6u && op != 7u) ||
        (flags & ~3u) != 0u || dbpp != 32u || (dfmt >> 16) != 0u || drev != 0u) {
      return 1;
    }
    if (dw <= 0 || dh <= 0 || dst <= 0) return -1;

    uint64_t roff = 0u;
    int32_t rl, rt, rr, rb;
    if (cached_lookup_span(rva, 16, (uint32_t)(uintptr_t)&roff, g_rmru, g_rcache, 0) >= 16) {
      rl = (int32_t)m1_load_u32(roff + 0u);
      rt = (int32_t)m1_load_u32(roff + 4u);
      rr = (int32_t)m1_load_u32(roff + 8u);
      rb = (int32_t)m1_load_u32(roff + 12u);
    } else {
      int32_t rbuf[4];
      int32_t rrc = batch_read_bytes_mem0(rva, (uint8_t *)rbuf, 16u);
      if (rrc != 0) return rrc;
      rl = rbuf[0]; rt = rbuf[1]; rr = rbuf[2]; rb = rbuf[3];
    }
    int32_t rw = rr - rl, rh = rb - rt;
    if (rl < 0 || rt < 0 || rw <= 0 || rh <= 0 || rr > dw || rb > dh) return -1;

    uint64_t d_st = (uint64_t)(uint32_t)dst;
    uint64_t row_bytes = (uint64_t)(uint32_t)rw * 4u;
    if (row_bytes > d_st) return -1;
    uint64_t dy = (uint64_t)(uint32_t)rt * d_st;
    uint64_t dx = (uint64_t)(uint32_t)rl * 4u;
    uint64_t d_last = (uint64_t)(uint32_t)(rh - 1) * d_st;
    if (d_last > UINT64_MAX - row_bytes) return -1;
    uint64_t dlen = d_last + row_bytes;
    if (dbits > UINT64_MAX - dy || dbits + dy > UINT64_MAX - dx) return -1;
    uint64_t dva = dbits + dy + dx;
    if (dva > UINT64_MAX - (dlen - 1u)) return -1;

    batch_parsed_t *it = &g_batch_parsed[i];
    it->dst_va = dva;
    it->src_va = 0u;
    it->src_ct_va = 0u;
    it->dst_off = 0u;
    it->src_off = 0u;
    it->dlen = dlen;
    it->slen = 0u;
    it->op = op;
    it->rw = (uint32_t)rw;
    it->rh = (uint32_t)rh;
    it->xor_m = xor_m;
    it->dst_stride = dst;
    it->src_stride = 0;
    it->rl = rl;
    it->rt = rt;
    it->ox = 0;
    it->oy = 0;
    it->cross_stride_overlap = 0u;
    it->dst_contig = 0u;
    it->src_contig = 0u;
    it->pad = 0u;

    if (op == 1u) {
      if (and_m != 0u) return 1;
      uint64_t dw_cs = 0u, dw_ce = 0u;
      if (dlen <= (uint64_t)WIN_SIZE) {
        uint64_t doff = 0u;
        int32_t wdgot = dtlb_lookup_span_direct(dva, (int32_t)dlen, 1, &doff);
        if (wdgot == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
        if (wdgot >= (int32_t)dlen) {
          it->dst_off = doff;
          it->dst_contig = 1u;
        } else if (wdgot > 0) {
          dw_cs = dva;
          dw_ce = dva + (uint64_t)(uint32_t)wdgot;
        }
      }
      if (!it->dst_contig) {
        int32_t wrc = batch_preflight_rect_seeded(dva, dst, row_bytes, (uint32_t)rh, 1, dw_cs, dw_ce);
        if (wrc != 0) return wrc;
      }
      continue;
    }

    int32_t ox, oy, rop2, sw, sh, sst;
    uint32_t sbpp, sfmt, srev, blend_meta;
    uint64_t sbits, sct_va;
    if (batch_contig) {
      ox         = (int32_t)m1_load_u32(req_off + 20u);
      oy         = (int32_t)m1_load_u32(req_off + 24u);
      rop2       = (int32_t)m1_load_u32(req_off + 28u);
      blend_meta = m1_load_u32(req_off + 48u);
      sbits      = m1_load_u64(req_off + 128u);
      sct_va     = m1_load_u64(req_off + 136u);
      sw         = (int32_t)m1_load_u32(req_off + 144u);
      sh         = (int32_t)m1_load_u32(req_off + 148u);
      sst        = (int32_t)m1_load_u32(req_off + 152u);
      sbpp       = m1_load_u32(req_off + 156u);
      sfmt       = m1_load_u32(req_off + 184u);
      srev       = m1_load_u32(req_off + 188u);
    } else {
      const uint8_t *tmp = g_batch_reqs[i];
      ox         = rd_i32_p(tmp, 20u);
      oy         = rd_i32_p(tmp, 24u);
      rop2       = rd_i32_p(tmp, 28u);
      blend_meta = rd_u32_p(tmp, 48u);
      sbits      = rd_u64_p(tmp, 128u);
      sct_va     = rd_u64_p(tmp, 136u);
      sw         = rd_i32_p(tmp, 144u);
      sh         = rd_i32_p(tmp, 148u);
      sst        = rd_i32_p(tmp, 152u);
      sbpp       = rd_u32_p(tmp, 156u);
      sfmt       = rd_u32_p(tmp, 184u);
      srev       = rd_u32_p(tmp, 188u);
    }

    if (op == 2u && rop2 != 13) return 1;
    if (op == 3u) {
      uint32_t b_op = blend_meta & 0xffu;
      uint32_t b_fl = (blend_meta >> 8) & 0xffu;
      uint32_t b_af = (blend_meta >> 24) & 0xffu;
      if (b_op != 0u || b_fl != 0u || b_af > 1u) return 1;
    }
    uint32_t exp_sbpp = (op == 4u) ? 8u : 32u;
    if (sbpp != exp_sbpp || (op != 4u && (sfmt >> 16) != 0u) || srev != 0u) return 1;
    if (op == 4u && sct_va == 0u) return -1;
    uint64_t s_st = (uint64_t)(uint32_t)sst;
    uint64_t s_row_bytes = 0u, slen = 0u, sva = 0u;
    uint32_t s_height = (uint32_t)rh;
    int needs_dst_read = 0;

    if (op == 6u) {
      /* pattern_rects_32: src = brush (bits.xor = sbits, bits.and = sct_va, sw x sh x sst) */
      if (sw <= 0 || sh <= 0 || sst <= 0) return -1;
      s_row_bytes = (uint64_t)(uint32_t)sw * 4u;
      if (s_row_bytes > s_st) return -1;
      uint64_t s_last = (uint64_t)(uint32_t)(sh - 1) * s_st;
      if (s_last > UINT64_MAX - s_row_bytes) return -1;
      slen = s_last + s_row_bytes;
      sva = sbits;
      s_height = (uint32_t)sh;
      if (sva == 0u || sva > UINT64_MAX - (slen - 1u)) return -1;
      if (sct_va != 0u && sct_va > UINT64_MAX - (slen - 1u)) return -1;
      it->src_stride = sst;
      it->src_va = sva;
      it->src_ct_va = sct_va;
      it->slen = slen;
      it->ox = ox;
      it->oy = oy;
      /* Reuse xor_m to carry brush_w | (brush_h << 16) for Phase 2! */
      if (sw > 0xffff || sh > 0xffff) return -1;
      it->xor_m = ((uint32_t)sw) | ((uint32_t)sh << 16u);
      needs_dst_read = (sct_va != 0u);
    } else if (op == 7u) {
      /* stretch_rect_32: and_mask = src_w | (src_h << 16), xor_mask = mode (1..3), flags&1 = keep_dst */
      int32_t srw = (int32_t)(and_m & 0xffffu);
      int32_t srh = (int32_t)((and_m >> 16u) & 0xffffu);
      int32_t mode = (int32_t)xor_m;
      int32_t keep_dst = (int32_t)(flags & 1u);
      if (srw <= 0 || srh <= 0 || (mode < 1 || mode > 3)) return -1;
      if (sw <= 0 || sh <= 0 || sst <= 0 || ox < 0 || oy < 0 || ox + srw > sw || oy + srh > sh) return 1;
      s_row_bytes = (uint64_t)(uint32_t)srw * 4u;
      if (s_row_bytes > s_st) return -1;
      uint64_t sy_off = (uint64_t)(uint32_t)oy * s_st;
      uint64_t sx_off = (uint64_t)(uint32_t)ox * 4u;
      uint64_t s_last = (uint64_t)(uint32_t)(srh - 1) * s_st;
      if (s_last > UINT64_MAX - s_row_bytes) return -1;
      slen = s_last + s_row_bytes;
      if (sbits > UINT64_MAX - sy_off || sbits + sy_off > UINT64_MAX - sx_off) return -1;
      sva = sbits + sy_off + sx_off;
      s_height = (uint32_t)srh;
      if (sva > UINT64_MAX - (slen - 1u)) return -1;
      it->src_stride = sst;
      it->src_va = sva;
      it->src_ct_va = 0u;
      it->slen = slen;
      it->rl = srw;
      it->rt = srh;
      it->ox = keep_dst;
      it->oy = 0;
      it->xor_m = (uint32_t)mode;
      needs_dst_read = (mode != 3 && (rw < srw || rh < srh || keep_dst));
    } else {
      int64_t sx = (int64_t)rl + ox, sy = (int64_t)rt + oy;
      if (sw <= 0 || sh <= 0 || sst <= 0 || sx < 0 || sy < 0 || sx + rw > sw || sy + rh > sh) return 1;
      uint64_t s_px_bytes = (op == 4u) ? 1u : 4u;
      s_row_bytes = (uint64_t)(uint32_t)rw * s_px_bytes;
      if (s_row_bytes > s_st) return -1;
      uint64_t sy_off = (uint64_t)sy * s_st;
      uint64_t sx_off = (uint64_t)sx * s_px_bytes;
      uint64_t s_last = (uint64_t)(uint32_t)(rh - 1) * s_st;
      if (s_last > UINT64_MAX - s_row_bytes) return -1;
      slen = s_last + s_row_bytes;
      if (sbits > UINT64_MAX - sy_off || sbits + sy_off > UINT64_MAX - sx_off) return -1;
      sva = sbits + sy_off + sx_off;
      if (sva > UINT64_MAX - (slen - 1u)) return -1;

      it->src_stride = sst;
      it->src_va = sva;
      it->src_ct_va = (op == 4u || op == 5u) ? sct_va : 0u;
      it->slen = slen;
      it->ox = (op == 4u || op == 5u) ? (int32_t)sx : ox;
      it->oy = (op == 4u || op == 5u) ? (int32_t)sy : oy;
      if (op == 2u && d_st != s_st) {
        int disjoint = (dva + dlen <= sva) || (sva + slen <= dva);
        if (!disjoint) it->cross_stride_overlap = 1u;
      }

      if (op == 3u || it->cross_stride_overlap) {
        if (batch_contig) {
          int32_t crc = batch_copy_req_mem0(req_va, req_off, 1, g_batch_reqs[i]);
          if (crc != 0) return crc;
        }
      } else if (op == 4u) {
        /* Snapshot 102 B struct intensity_range[17] into g_batch_reqs[i] (0 extra BSS!). */
        int32_t rrc = batch_read_bytes_mem0(sct_va, g_batch_reqs[i], KWFEX_WINE_AA16_RANGES_BYTES);
        if (rrc != 0) return rrc;
      } else if (op == 5u && sct_va != 0u) {
        /* Snapshot 516 B struct font_gamma_ramp into g_batch_gamma[i]. */
        int32_t grc = batch_read_bytes_mem0(sct_va, g_batch_gamma[i], KWFEX_WINE_GAMMA_RAMP_BYTES);
        if (grc != 0) return grc;
      }
      needs_dst_read = (op == 3u || op == 4u || op == 5u);
    }

    /* 1-lookup tiny-widget fast path for dst (and dst-read when blend/glyph/pat/stretch) + src,
     * seeding failed partial spans straight into direct-DTLB preflight (0 MRU thrash!). */
    uint64_t dw_cs = 0u, dw_ce = 0u, dr_cs = 0u, dr_ce = 0u, sr_cs = 0u, sr_ce = 0u;
    if (dlen <= (uint64_t)WIN_SIZE) {
      uint64_t doff = 0u;
      int32_t wdgot = dtlb_lookup_span_direct(dva, (int32_t)dlen, 1, &doff);
      if (wdgot == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG;
      if (wdgot >= (int32_t)dlen) {
        if (needs_dst_read) {
          uint64_t droff = 0u;
          int32_t drdgot = dtlb_lookup_span_direct(dva, (int32_t)dlen, 0, &droff);
          if (drdgot >= (int32_t)dlen) {
            it->dst_off = doff;
            it->dst_contig = 1u;
          } else {
            dw_cs = dva;
            dw_ce = dva + dlen;
            if (drdgot > 0) {
              dr_cs = dva;
              dr_ce = dva + (uint64_t)(uint32_t)drdgot;
            }
          }
        } else {
          it->dst_off = doff;
          it->dst_contig = 1u;
        }
      } else if (wdgot > 0) {
        dw_cs = dva;
        dw_ce = dva + (uint64_t)(uint32_t)wdgot;
      }
    }
    if (!it->dst_contig) {
      int32_t wrc = batch_preflight_rect_seeded(dva, dst, row_bytes, (uint32_t)rh, 1, dw_cs, dw_ce);
      if (wrc != 0) return wrc;
      if (needs_dst_read) {
        int32_t drc = batch_preflight_rect_seeded(dva, dst, row_bytes, (uint32_t)rh, 0, dr_cs, dr_ce);
        if (drc != 0) return drc;
      }
    }

    if (slen <= (uint64_t)WIN_SIZE) {
      uint64_t soff = 0u;
      int32_t rdgot = dtlb_lookup_span_direct(sva, (int32_t)slen, 0, &soff);
      if (rdgot >= (int32_t)slen) {
        it->src_off = soff;
        it->src_contig = 1u;
      } else if (rdgot > 0) {
        sr_cs = sva;
        sr_ce = sva + (uint64_t)(uint32_t)rdgot;
      }
    }
    if (!it->src_contig) {
      int32_t src_rc = batch_preflight_rect_seeded(sva, sst, s_row_bytes, s_height, 0, sr_cs, sr_ce);
      if (src_rc != 0) return src_rc;
    }
    if (op == 6u && sct_va != 0u) {
      int32_t arc = batch_preflight_rect_seeded(sct_va, sst, s_row_bytes, s_height, 0, 0u, 0u);
      if (arc != 0) return arc;
    }
  }

  /* Phase 2: Commit ALL items using cached g_batch_parsed[] with ZERO extra
   * epoch_bump(), ZERO req[192]/RECT re-parse, ZERO duplicate blend preflight
   * (direct verbatim Wine kwfex_wine_blend_8888_runtime_alpha when zero host misses),
   * and direct mem0 offsets for contiguous solid/copy! */
  int no_host_miss = (g_dtlb_stats.misses == misses_before && g_dtlb_stats.unbound_calls == unbound_before);
  for (uint32_t i = 0u; i < count; ++i) {
    const batch_parsed_t *it = &g_batch_parsed[i];
    uint64_t row_bytes = (uint64_t)it->rw * 4u;
    uint64_t d_st = (uint64_t)(uint32_t)it->dst_stride;
    if (it->op == 1u) {
      if (no_host_miss && it->dst_contig) {
        bulk_fill32_from_off(it->dst_off, d_st, row_bytes, it->rh, it->xor_m, it->dlen);
      } else {
        int32_t rc = bulk_rect_fill32_unchecked(it->dst_va, d_st, row_bytes, it->rh, it->xor_m);
        if (rc != 0) return rc;
      }
    } else if (it->op == 2u && !it->cross_stride_overlap) {
      uint64_t s_st = (uint64_t)(uint32_t)it->src_stride;
      if (no_host_miss && it->dst_contig && it->src_contig) {
        bulk_copy32_from_off(
            it->dst_off, d_st, it->src_off, s_st, row_bytes, it->rh, it->dlen, it->dst_off >= it->src_off);
      } else if (it->dst_va == it->src_va && d_st == s_st) {
        continue;
      } else if (row_bytes == d_st && row_bytes == s_st) {
        int32_t rc = bulk_copy_span_unchecked(it->dst_va, it->src_va, it->dlen);
        if (rc != 0) return rc;
      } else if (it->dst_va >= it->src_va) {
        for (uint32_t k = it->rh; k > 0u; --k) {
          uint32_t y = k - 1u;
          int32_t rc = bulk_copy_span_unchecked(
              it->dst_va + (uint64_t)y * d_st, it->src_va + (uint64_t)y * s_st, row_bytes);
          if (rc != 0) return rc;
        }
      } else {
        for (uint32_t y = 0u; y < it->rh; ++y) {
          int32_t rc = bulk_copy_span_unchecked(
              it->dst_va + (uint64_t)y * d_st, it->src_va + (uint64_t)y * s_st, row_bytes);
          if (rc != 0) return rc;
        }
      }
    } else {
      g_dst_bound_start = g_dst_bound_end = 0u;
      g_src_bound_start = g_src_bound_end = 0u;
      if ((uint32_t)it->dst_stride == row_bytes && it->dst_va <= UINT64_MAX - it->dlen) {
        g_dst_bound_start = it->dst_va;
        g_dst_bound_end   = it->dst_va + it->dlen;
      }
      if ((uint32_t)it->src_stride == row_bytes && it->src_va <= UINT64_MAX - it->slen) {
        g_src_bound_start = it->src_va;
        g_src_bound_end   = it->src_va + it->slen;
      }
      if (it->op == 4u) {
        /* Verbatim Wine 11.0 primitives.c draw_glyph_8888 (0..16 ranges[17] aa_rgb). */
        batch_dib_info_t dst_dib = {0};
        batch_dib_info_t glyph_dib = {0};
        dst_dib.bits_va   = it->dst_va;
        dst_dib.bit_count = 32;
        dst_dib.width     = (int32_t)it->rw;
        dst_dib.height    = (int32_t)it->rh;
        dst_dib.stride    = it->dst_stride;
        dst_dib.access_perms = 3u;
        glyph_dib.bits_va   = it->src_va;
        glyph_dib.bit_count = 8;
        glyph_dib.width     = (int32_t)it->rw;
        glyph_dib.height    = (int32_t)it->rh;
        glyph_dib.stride    = it->src_stride;
        glyph_dib.access_perms = 1u;
        batch_rect_t r = { 0, 0, (int32_t)it->rw, (int32_t)it->rh };
        batch_point_t org = { 0, 0 };
        kwfex_wine_draw_glyph_8888(&dst_dib, &r, &glyph_dib, &org, it->xor_m, g_batch_reqs[i]);
      } else if (it->op == 5u) {
        /* Verbatim Wine 11.0 primitives.c draw_subpixel_glyph_8888 (NULL & non-NULL gamma_ramp). */
        batch_dib_info_t dst_dib = {0};
        batch_dib_info_t glyph_dib = {0};
        dst_dib.bits_va   = it->dst_va;
        dst_dib.bit_count = 32;
        dst_dib.width     = (int32_t)it->rw;
        dst_dib.height    = (int32_t)it->rh;
        dst_dib.stride    = it->dst_stride;
        dst_dib.access_perms = 3u;
        glyph_dib.bits_va   = it->src_va;
        glyph_dib.bit_count = 32;
        glyph_dib.width     = (int32_t)it->rw;
        glyph_dib.height    = (int32_t)it->rh;
        glyph_dib.stride    = it->src_stride;
        glyph_dib.access_perms = 1u;
        batch_rect_t r = { 0, 0, (int32_t)it->rw, (int32_t)it->rh };
        batch_point_t org = { 0, 0 };
        const void *gr = it->src_ct_va != 0u ? (const void *)g_batch_gamma[i] : (const void *)0;
        kwfex_wine_draw_subpixel_glyph_8888(&dst_dib, &r, &glyph_dib, &org, it->xor_m, gr);
      } else if (it->op == 6u) {
        /* Verbatim Wine 11.0 primitives.c pattern_rects_32 (PATCOPY & AND/XOR brush). */
        uint32_t bw = it->xor_m & 0xffffu;
        uint32_t bh = (it->xor_m >> 16u) & 0xffffu;
        uint64_t base_va = it->dst_va - (uint64_t)(uint32_t)it->rt * d_st - (uint64_t)(uint32_t)it->rl * 4u;
        batch_dib_info_t dst_dib = {0};
        batch_dib_info_t brush_dib = {0};
        dst_dib.bits_va   = base_va;
        dst_dib.bit_count = 32;
        dst_dib.width     = it->rl + (int32_t)it->rw;
        dst_dib.height    = it->rt + (int32_t)it->rh;
        dst_dib.stride    = it->dst_stride;
        dst_dib.access_perms = 3u;
        brush_dib.bits_va   = it->src_va;
        brush_dib.bit_count = 32;
        brush_dib.width     = (int32_t)bw;
        brush_dib.height    = (int32_t)bh;
        brush_dib.stride    = it->src_stride;
        brush_dib.access_perms = 1u;
        batch_rect_t r = { it->rl, it->rt, it->rl + (int32_t)it->rw, it->rt + (int32_t)it->rh };
        batch_point_t org = { it->ox, it->oy };
        batch_rop_mask_bits_t mb = { it->src_ct_va, it->src_va };
        kwfex_wine_pattern_rects_32(&dst_dib, 1, &r, &org, &brush_dib, &mb);
      } else if (it->op == 7u) {
        /* Verbatim Wine 11.0 primitives.c stretch_row_32 / shrink_row_32 vertical-loop rect stretch. */
        int32_t dw = (int32_t)it->rw, dh = (int32_t)it->rh;
        int32_t sw = it->rl, sh = it->rt;
        int32_t mode = (int32_t)it->xor_m;
        int32_t keep_dst = it->ox;
        int is_x_shr = dw < sw;
        batch_dib_info_t dst_dib = {0};
        batch_dib_info_t src_dib = {0};
        dst_dib.bits_va = it->dst_va; dst_dib.bit_count = 32; dst_dib.width = dw; dst_dib.height = dh; dst_dib.stride = it->dst_stride; dst_dib.access_perms = 3u;
        src_dib.bits_va = it->src_va; src_dib.bit_count = 32; src_dib.width = sw; src_dib.height = sh; src_dib.stride = it->src_stride; src_dib.access_perms = 1u;
        batch_stretch_params_t p;
        if (!is_x_shr) {
          p.err_start = 3 * sw - 2 * dw; p.err_add_1 = 2 * sw - 2 * dw; p.err_add_2 = 2 * sw;
          p.length = (uint32_t)dw; p.dst_inc = 1; p.src_inc = 1;
        } else {
          p.err_start = 3 * dw - 2 * sw; p.err_add_1 = 2 * dw - 2 * sw; p.err_add_2 = 2 * dw;
          p.length = (uint32_t)sw; p.dst_inc = 1; p.src_inc = 1;
        }
        if (dh >= sh) {
          int32_t ey = 3 * sh - 2 * dh, a1 = 2 * sh - 2 * dh, a2 = 2 * sh, sy = 0;
          for (int32_t dy = 0; dy < dh; ++dy) {
            batch_point_t dp = { 0, dy }, sp = { 0, sy };
            if (!is_x_shr) kwfex_wine_stretch_row_32(&dst_dib, &dp, &src_dib, &sp, &p, mode, keep_dst);
            else           kwfex_wine_shrink_row_32(&dst_dib, &dp, &src_dib, &sp, &p, mode, keep_dst);
            if (ey >= 0) { sy++; ey += a1; } else { ey += a2; }
          }
        } else {
          int32_t ey = 3 * dh - 2 * sh, a1 = 2 * dh - 2 * sh, a2 = 2 * dh, dy = 0, rk = keep_dst;
          for (int32_t sy = 0; sy < sh; ++sy) {
            batch_point_t dp = { 0, dy }, sp = { 0, sy };
            if (!is_x_shr) kwfex_wine_stretch_row_32(&dst_dib, &dp, &src_dib, &sp, &p, mode, rk);
            else           kwfex_wine_shrink_row_32(&dst_dib, &dp, &src_dib, &sp, &p, mode, rk);
            if (ey >= 0) { dy++; ey += a1; rk = keep_dst; } else { ey += a2; rk = 1; }
          }
        }
      } else if (it->op == 3u && no_host_miss) {
        /* 100% verbatim Wine 11.0 primitives.c blend_8888_runtime_alpha (zero duplicate preflight!) */
        batch_dib_info_t dst_dib, src_dib;
        batch_surface_to_dib(&dst_dib, g_batch_reqs[i], 64u);
        batch_surface_to_dib(&src_dib, g_batch_reqs[i], 128u);
        batch_rect_t r = { it->rl, it->rt, it->rl + (int32_t)it->rw, it->rt + (int32_t)it->rh };
        batch_point_t off = { it->ox, it->oy };
        kwfex_wine_blend_8888_runtime_alpha(
            &dst_dib, &r, &src_dib, &off,
            (uint32_t)g_batch_reqs[i][50u], (uint32_t)g_batch_reqs[i][51u]);
      } else {
        int32_t st_out = 0;
        int32_t rc = kwfex_wine_dib_prim_dispatch_v1(g_batch_reqs[i], &st_out);
        if (rc != 0 || st_out != 0) {
          g_dst_bound_start = g_dst_bound_end = 0u;
          g_src_bound_start = g_src_bound_end = 0u;
          return st_out != 0 ? st_out : -1;
        }
      }
    }
  }
  g_dst_bound_start = g_dst_bound_end = 0u;
  g_src_bound_start = g_src_bound_end = 0u;
  return 0;
}

/* Multi-bpp mem1 entrypoints: always bump O(1) cache epoch before delegating to verbatim Wine 11.0. */
__attribute__((visibility("default")))
int32_t kwfex_mem1_blend_32_runtime_alpha(
    const void *dst, const void *rect, const void *src, const void *offset,
    uint32_t source_alpha, uint32_t alpha_format) {
  epoch_bump();
  return kwfex_c1_atomic_blend_32_runtime_alpha(dst, rect, src, offset, source_alpha, alpha_format);
}
__attribute__((visibility("default")))
int32_t kwfex_mem1_solid_16(const void *dst, const void *rect, uint32_t and_m, uint32_t xor_m) {
  epoch_bump();
  return kwfex_c1_atomic_solid_16(dst, rect, and_m, xor_m);
}
__attribute__((visibility("default")))
int32_t kwfex_mem1_solid_24(const void *dst, const void *rect, uint32_t and_m, uint32_t xor_m) {
  epoch_bump();
  return kwfex_c1_atomic_solid_24(dst, rect, and_m, xor_m);
}
__attribute__((visibility("default")))
int32_t kwfex_mem1_copy_rect_16(
    const void *dst, const void *rect, const void *src, const void *origin, int32_t rop2, int32_t overlap) {
  epoch_bump();
  return kwfex_c1_atomic_copy_rect_16(dst, rect, src, origin, rop2, overlap);
}
__attribute__((visibility("default")))
int32_t kwfex_mem1_copy_rect_24(
    const void *dst, const void *rect, const void *src, const void *origin, int32_t rop2, int32_t overlap) {
  epoch_bump();
  return kwfex_c1_atomic_copy_rect_24(dst, rect, src, origin, rop2, overlap);
}
__attribute__((visibility("default")))
int32_t kwfex_mem1_blend_555_runtime_alpha(
    const void *dst, const void *rect, const void *src, const void *offset,
    uint32_t source_alpha, uint32_t alpha_format) {
  epoch_bump();
  return kwfex_c1_atomic_blend_555_runtime_alpha(dst, rect, src, offset, source_alpha, alpha_format);
}
__attribute__((visibility("default")))
int32_t kwfex_mem1_blend_565_runtime_alpha(
    const void *dst, const void *rect, const void *src, const void *offset,
    uint32_t source_alpha, uint32_t alpha_format) {
  epoch_bump();
  return kwfex_c1_atomic_blend_565_runtime_alpha(dst, rect, src, offset, source_alpha, alpha_format);
}
__attribute__((visibility("default")))
int32_t kwfex_mem1_stretch_row_32(
    const void *dst, const void *dst_start, const void *src, const void *src_start,
    const void *params, int32_t mode, int32_t keep_dst) {
  epoch_bump();
  return kwfex_c1_atomic_stretch_row_32(dst, dst_start, src, src_start, params, mode, keep_dst);
}
__attribute__((visibility("default")))
int32_t kwfex_mem1_shrink_row_32(
    const void *dst, const void *dst_start, const void *src, const void *src_start,
    const void *params, int32_t mode, int32_t keep_dst) {
  epoch_bump();
  return kwfex_c1_atomic_shrink_row_32(dst, dst_start, src, src_start, params, mode, keep_dst);
}

/* Public Stage C entrypoints for verbatim Wine 11.0 draw_glyph_8888 & draw_subpixel_glyph_8888.
 * Always bump epoch on entry (no stale MRU), atomically preflight dst (W+R) and glyph (R)
 * BEFORE mutating byte 0, and return exact -6/-5/-1 on fault. */
static inline int32_t glyph_preflight_entry(
    const batch_dib_info_t *dib, const batch_rect_t *rc,
    const batch_dib_info_t *glyph, const batch_point_t *org,
    uint64_t glyph_px_bytes) {
  if (!dib || !rc || !glyph || !org) return -1;
  int32_t rw = rc->right - rc->left, rh = rc->bottom - rc->top;
  if (rw <= 0 || rh <= 0) return 0;
  if (dib->bit_count != 32 || dib->stride <= 0 || glyph->stride <= 0) return -1;
  if (rc->left < 0 || rc->top < 0 || rc->right > dib->width || rc->bottom > dib->height) return -1;
  if (org->x < 0 || org->y < 0 || org->x + rw > glyph->width || org->y + rh > glyph->height) return -1;
  uint64_t d_st = (uint64_t)(uint32_t)dib->stride;
  uint64_t g_st = (uint64_t)(uint32_t)glyph->stride;
  uint64_t d_rb = (uint64_t)(uint32_t)rw * 4u;
  uint64_t g_rb = (uint64_t)(uint32_t)rw * glyph_px_bytes;
  if (d_rb > d_st || g_rb > g_st) return -1;
  uint64_t dy = (uint64_t)(uint32_t)rc->top * d_st + (uint64_t)(uint32_t)rc->left * 4u;
  uint64_t gy = (uint64_t)(uint32_t)org->y * g_st + (uint64_t)(uint32_t)org->x * glyph_px_bytes;
  uint64_t d_tot = (uint64_t)(uint32_t)(rh - 1) * d_st + d_rb;
  uint64_t g_tot = (uint64_t)(uint32_t)(rh - 1) * g_st + g_rb;
  if (dib->bits_va > UINT64_MAX - dy || dib->bits_va + dy > UINT64_MAX - (d_tot - 1u)) return -1;
  if (glyph->bits_va > UINT64_MAX - gy || glyph->bits_va + gy > UINT64_MAX - (g_tot - 1u)) return -1;
  uint64_t dva = dib->bits_va + dy;
  uint64_t gva = glyph->bits_va + gy;
  int32_t wrc = batch_preflight_rect_seeded(dva, dib->stride, d_rb, (uint32_t)rh, 1, 0u, 0u);
  if (wrc != 0) return wrc;
  int32_t rrc = batch_preflight_rect_seeded(dva, dib->stride, d_rb, (uint32_t)rh, 0, 0u, 0u);
  if (rrc != 0) return rrc;
  return batch_preflight_rect_seeded(gva, glyph->stride, g_rb, (uint32_t)rh, 0, 0u, 0u);
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_glyph_aa16_v1(
    const void *dib, const void *rect, const void *glyph, const void *origin,
    uint32_t text_pixel, const void *ranges) {
  if (!ranges) return -1;
  maybe_sync_gen();
  epoch_bump();
  const batch_dib_info_t *d = (const batch_dib_info_t *)dib;
  const batch_rect_t *rc = (const batch_rect_t *)rect;
  const batch_dib_info_t *g = (const batch_dib_info_t *)glyph;
  const batch_point_t *org = (const batch_point_t *)origin;
  if (!g || g->bit_count != 8) return -1;
  int32_t prc = glyph_preflight_entry(d, rc, g, org, 1u);
  if (prc != 0) return prc;
  if (rc->right - rc->left <= 0 || rc->bottom - rc->top <= 0) return 0;
  kwfex_wine_draw_glyph_8888(dib, rect, glyph, origin, text_pixel, ranges);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_glyph_lcd_v1(
    const void *dib, const void *rect, const void *glyph, const void *origin,
    uint32_t text_pixel, const void *gamma_ramp) {
  maybe_sync_gen();
  epoch_bump();
  const batch_dib_info_t *d = (const batch_dib_info_t *)dib;
  const batch_rect_t *rc = (const batch_rect_t *)rect;
  const batch_dib_info_t *g = (const batch_dib_info_t *)glyph;
  const batch_point_t *org = (const batch_point_t *)origin;
  if (!g || g->bit_count != 32) return -1;
  int32_t prc = glyph_preflight_entry(d, rc, g, org, 4u);
  if (prc != 0) return prc;
  if (rc->right - rc->left <= 0 || rc->bottom - rc->top <= 0) return 0;
  kwfex_wine_draw_subpixel_glyph_8888(dib, rect, glyph, origin, text_pixel, gamma_ramp);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_pattern_rects_32_v1(
    const void *dib, int32_t num, const void *rc_ptr, const void *origin,
    const void *brush, const void *bits_ptr) {
  if (num == 0) return 0;
  if (!dib || num < 0 || !rc_ptr || !origin || !brush || !bits_ptr) return -1;
  maybe_sync_gen();
  epoch_bump();
  const batch_dib_info_t *d = (const batch_dib_info_t *)dib;
  const batch_rect_t *rcs = (const batch_rect_t *)rc_ptr;
  const batch_dib_info_t *b = (const batch_dib_info_t *)brush;
  const batch_rop_mask_bits_t *mb = (const batch_rop_mask_bits_t *)bits_ptr;
  if (d->bit_count != 32 || d->stride <= 0 || b->bit_count != 32 || b->width <= 0 || b->height <= 0 || b->stride <= 0) return -1;
  if (!mb->xor_va) return -1;
  uint64_t b_rb = (uint64_t)(uint32_t)b->width * 4u;
  uint64_t b_st = (uint64_t)(uint32_t)b->stride;
  if (b_rb > b_st) return -1;
  int32_t br_rc = batch_preflight_rect_seeded(mb->xor_va, b->stride, b_rb, (uint32_t)b->height, 0, 0u, 0u);
  if (br_rc != 0) return br_rc;
  if (mb->and_va) {
    int32_t ba_rc = batch_preflight_rect_seeded(mb->and_va, b->stride, b_rb, (uint32_t)b->height, 0, 0u, 0u);
    if (ba_rc != 0) return ba_rc;
  }
  uint64_t d_st = (uint64_t)(uint32_t)d->stride;
  for (int32_t i = 0; i < num; ++i) {
    int32_t rw = rcs[i].right - rcs[i].left, rh = rcs[i].bottom - rcs[i].top;
    if (rw < 0 || rh < 0 || rcs[i].left < 0 || rcs[i].top < 0 || rcs[i].right > d->width || rcs[i].bottom > d->height) return -1;
    if (rw == 0 || rh == 0) continue;
    uint64_t d_rb = (uint64_t)(uint32_t)rw * 4u;
    uint64_t dva = d->bits_va + (uint64_t)(uint32_t)rcs[i].top * d_st + (uint64_t)(uint32_t)rcs[i].left * 4u;
    int32_t wrc = batch_preflight_rect_seeded(dva, d->stride, d_rb, (uint32_t)rh, 1, 0u, 0u);
    if (wrc != 0) return wrc;
    if (mb->and_va) {
      int32_t rrc = batch_preflight_rect_seeded(dva, d->stride, d_rb, (uint32_t)rh, 0, 0u, 0u);
      if (rrc != 0) return rrc;
    }
  }
  kwfex_wine_pattern_rects_32(dib, num, rc_ptr, origin, brush, bits_ptr);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_stretch_rect_32_v1(
    const void *dst_ptr, int32_t dw, int32_t dh,
    const void *src_ptr, int32_t sw, int32_t sh,
    int32_t mode, int32_t keep_dst) {
  if (!dst_ptr || !src_ptr || dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0 || mode < 1 || mode > 3) return -1;
  maybe_sync_gen();
  epoch_bump();
  const batch_dib_info_t *d = (const batch_dib_info_t *)dst_ptr;
  const batch_dib_info_t *s = (const batch_dib_info_t *)src_ptr;
  if (d->bit_count != 32 || s->bit_count != 32 || d->stride <= 0 || s->stride <= 0) return -1;
  if (dw > d->width || dh > d->height || sw > s->width || sh > s->height) return -1;
  uint64_t d_rb = (uint64_t)(uint32_t)dw * 4u, s_rb = (uint64_t)(uint32_t)sw * 4u;
  if (d_rb > (uint64_t)(uint32_t)d->stride || s_rb > (uint64_t)(uint32_t)s->stride) return -1;
  int32_t wrc = batch_preflight_rect_seeded(d->bits_va, d->stride, d_rb, (uint32_t)dh, 1, 0u, 0u);
  if (wrc != 0) return wrc;
  int needs_read = (mode != 3 && (dw < sw || dh < sh || keep_dst));
  if (needs_read) {
    int32_t rrc = batch_preflight_rect_seeded(d->bits_va, d->stride, d_rb, (uint32_t)dh, 0, 0u, 0u);
    if (rrc != 0) return rrc;
  }
  int32_t src_rc = batch_preflight_rect_seeded(s->bits_va, s->stride, s_rb, (uint32_t)sh, 0, 0u, 0u);
  if (src_rc != 0) return src_rc;
  int is_x_shr = dw < sw;
  batch_stretch_params_t p;
  if (!is_x_shr) {
    p.err_start = 3 * sw - 2 * dw; p.err_add_1 = 2 * sw - 2 * dw; p.err_add_2 = 2 * sw;
    p.length = (uint32_t)dw; p.dst_inc = 1; p.src_inc = 1;
  } else {
    p.err_start = 3 * dw - 2 * sw; p.err_add_1 = 2 * dw - 2 * sw; p.err_add_2 = 2 * dw;
    p.length = (uint32_t)sw; p.dst_inc = 1; p.src_inc = 1;
  }
  if (dh >= sh) {
    int32_t ey = 3 * sh - 2 * dh, a1 = 2 * sh - 2 * dh, a2 = 2 * sh, sy = 0;
    for (int32_t dy = 0; dy < dh; ++dy) {
      batch_point_t dp = { 0, dy }, sp = { 0, sy };
      if (!is_x_shr) kwfex_wine_stretch_row_32(dst_ptr, &dp, src_ptr, &sp, &p, mode, keep_dst);
      else           kwfex_wine_shrink_row_32(dst_ptr, &dp, src_ptr, &sp, &p, mode, keep_dst);
      if (ey >= 0) { sy++; ey += a1; } else { ey += a2; }
    }
  } else {
    int32_t ey = 3 * dh - 2 * sh, a1 = 2 * dh - 2 * sh, a2 = 2 * dh, dy = 0, rk = keep_dst;
    for (int32_t sy = 0; sy < sh; ++sy) {
      batch_point_t dp = { 0, dy }, sp = { 0, sy };
      if (!is_x_shr) kwfex_wine_stretch_row_32(dst_ptr, &dp, src_ptr, &sp, &p, mode, rk);
      else           kwfex_wine_shrink_row_32(dst_ptr, &dp, src_ptr, &sp, &p, mode, rk);
      if (ey >= 0) { dy++; ey += a1; rk = keep_dst; } else { ey += a2; rk = 1; }
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_gradient_rect_8888(
    const void *dib, const void *rc_ptr, const void *verts_ptr, int32_t mode) {
  if (!dib || !rc_ptr || !verts_ptr || mode < 0 || mode > 2) return -1;
  maybe_sync_gen();
  epoch_bump();
  const batch_dib_info_t *d = (const batch_dib_info_t *)dib;
  const batch_rect_t *rc = (const batch_rect_t *)rc_ptr;
  if (d->bit_count != 32 || d->stride <= 0) return -1;
  int32_t rw = rc->right - rc->left, rh = rc->bottom - rc->top;
  if (rw < 0 || rh < 0 || rc->left < 0 || rc->top < 0 ||
      rc->right > d->width || rc->bottom > d->height)
    return -1;
  if (rw == 0 || rh == 0) return 0;
  uint64_t d_st = (uint64_t)(uint32_t)d->stride;
  uint64_t d_rb = (uint64_t)(uint32_t)rw * 4u;
  uint64_t dva = d->bits_va + (uint64_t)(uint32_t)rc->top * d_st + (uint64_t)(uint32_t)rc->left * 4u;
  int32_t wrc = batch_preflight_rect_seeded(dva, d->stride, d_rb, (uint32_t)rh, 1, 0u, 0u);
  if (wrc != 0) return wrc;
  kwfex_wine_gradient_rect_8888(dib, rc_ptr, verts_ptr, mode);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_convert_to_8888(
    void *dst, const void *src, const void *src_rect, int32_t dither) {
  if (!dst || !src || !src_rect) return -1;
  maybe_sync_gen();
  epoch_bump();
  const batch_dib_info_t *d = (const batch_dib_info_t *)dst;
  const batch_dib_info_t *s = (const batch_dib_info_t *)src;
  const batch_rect_t *rc = (const batch_rect_t *)src_rect;
  if (d->bit_count != 32 || d->stride <= 0 || s->stride <= 0) return -1;
  int32_t bpp = s->bit_count;
  if (bpp != 32 && bpp != 24 && bpp != 16 && bpp != 8 && bpp != 4 && bpp != 1)
    return -1;
  int32_t rw = rc->right - rc->left, rh = rc->bottom - rc->top;
  if (rw < 0 || rh < 0 || rc->left < 0 || rc->top < 0 ||
      rc->right > s->width || rc->bottom > s->height ||
      rw > d->width || rh > d->height)
    return -1;
  if (rw == 0 || rh == 0) return 0;
  uint64_t d_rb = (uint64_t)(uint32_t)rw * 4u;
  int32_t wrc = batch_preflight_rect_seeded(d->bits_va, d->stride, d_rb, (uint32_t)rh, 1, 0u, 0u);
  if (wrc != 0) return wrc;
  uint64_t s_start_byte = ((uint64_t)(uint32_t)rc->left * (uint64_t)(uint32_t)bpp) >> 3;
  uint64_t s_end_byte = (((uint64_t)(uint32_t)rc->right * (uint64_t)(uint32_t)bpp) + 7u) >> 3;
  uint64_t s_rb = s_end_byte - s_start_byte;
  uint64_t sva = s->bits_va + (uint64_t)(uint32_t)rc->top * (uint64_t)(uint32_t)s->stride + s_start_byte;
  int32_t rrc = batch_preflight_rect_seeded(sva, s->stride, s_rb, (uint32_t)rh, 0, 0u, 0u);
  if (rrc != 0) return rrc;
  if (bpp <= 8) {
    if (!s->color_table_va) return -1;
    uint64_t ct_bytes = (uint64_t)(1u << (uint32_t)bpp) * 4u;
    int32_t crc = batch_preflight_rect_seeded(s->color_table_va, (int32_t)ct_bytes, ct_bytes, 1u, 0, 0u, 0u);
    if (crc != 0) return crc;
  }
  kwfex_wine_convert_to_8888(dst, src, src_rect, dither);
  return 0;
}
