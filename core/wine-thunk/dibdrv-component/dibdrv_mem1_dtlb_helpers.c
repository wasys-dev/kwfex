// SPDX-License-Identifier: MIT
/*
 * Self-contained zero-copy multi-memory `mem1` page-slice cache + C2 ABI 10
 * 16-byte direct-mapped inline DTLB helpers for `wine-dibdrv-component-mem1.wasm`.
 *
 * Strictly does NOT modify shared `core/wine-thunk/wine_mem1_runtime_helpers.c`
 * (owned by #123). Implements:
 *   - 2-way 4 KiB VPN cache (128 sets x 2 ways) + 2-slot MRU fast-hit
 *   - Bounded active-rect coalescing (zero speculation past active rect)
 *   - C2 ABI 10 16-byte inline DTLB (`tag@0`, `add@8` delta where
 *     `host_page = (vpn << 12) + add` mod 2^64, 16,384 entries = 256 KiB)
 *     via `kwfex_mem1_bind_dtlb(tlb_r_base, tlb_w_base, guest_mem_bytes)`
 *   - Strict fail-closed `CODE_FLAG` (`1ULL << 63`) -> `-6` with zero JS call &
 *     zero bytes mutated; `INVALID_TAG` / mismatch -> host fallback for `-5` / `-1`.
 */
#include <stdint.h>
#include <wasm_simd128.h>

/* Kept host imports (plus kwfex_guest_mem.memory inserted at memidx=0) */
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
M1_IMP("fill_b")     extern void m1_fill_b(uint64_t off, uint32_t byte_val, uint32_t len);
M1_IMP("copy_g2g")   extern void m1_copy_g2g(uint64_t dst_off, uint64_t src_off, uint32_t len);

/* Entry from wine_atomic_preflight_guestva.c */
extern int32_t kwfex_wine_dib_prim_dispatch_v1(const void *req_ptr, int32_t *status_out);

/* C2 ABI 10 16-byte direct-mapped inline DTLB constants */
#define KWFEX_TLB_PAGE_SIZE    UINT64_C(4096)
#define KWFEX_TLB_PAGE_MASK    UINT64_C(4095)
#define KWFEX_TLB_ENTRIES      UINT64_C(16384)
#define KWFEX_TLB_MASK         (KWFEX_TLB_ENTRIES - 1u)
#define KWFEX_TLB_ENTRY_BYTES  UINT64_C(16)
#define KWFEX_TLB_TABLE_BYTES  (KWFEX_TLB_ENTRIES * KWFEX_TLB_ENTRY_BYTES)
#define KWFEX_TLB_CODE_FLAG    (UINT64_C(1) << 63)
#define KWFEX_TLB_INVALID_TAG  UINT64_MAX

static uint64_t g_dtlb_r_base = 0u;
static uint64_t g_dtlb_w_base = 0u;
static uint64_t g_dtlb_mem_bytes = 0u;
static uint64_t g_dtlb_asid = 0u;
static uint32_t g_asid_switches = 0u;
static uint32_t g_dtlb_hits = 0u;
static uint32_t g_dtlb_misses = 0u;
static uint32_t g_dtlb_victim_hits = 0u;
static uint32_t g_dtlb_code_flag_blocked = 0u;
static uint64_t g_gen_off = 0u;
static uint64_t g_gen_last = 0u;
static uint32_t g_gen_mode = 0u;
static uint32_t g_gen_invalidations = 0u;
static uint64_t g_test_gen_word = 0u;

/* 2-way set-associative 4 KiB VPN cache (128 sets x 2 ways) + 2-slot MRU +
 * Stage O 4-slot fully-associative ASID/epoch-tagged victim cache + 64-page coalesce. */
#define VPN_SHIFT                12u
#define VPN_SIZE                 4096u
#define DTLB_MAX_COALESCE_PAGES  64u
#define WIN_SIZE                 (DTLB_MAX_COALESCE_PAGES * VPN_SIZE) /* 256 KiB */
#define CACHE_SETS               128u
#define VICTIM_SLOTS             4u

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

typedef struct {
  uint64_t va_base;
  uint64_t mem_base;
  uint32_t span_len;
  uint32_t epoch;
  uint64_t asid;
  uint32_t is_write;
  uint32_t pad;
} victim_slot_t;

static win_set_t     g_rcache[CACHE_SETS];
static win_set_t     g_wcache[CACHE_SETS];
static win_slot_t    g_rmru[2];
static win_slot_t    g_wmru[2];
static victim_slot_t g_victim[VICTIM_SLOTS];
static uint32_t      g_victim_cursor = 0u;
static uint32_t      g_mem1_epoch = 1u;
static uint64_t      g_dst_bound_start = 0u, g_dst_bound_end = 0u;
static uint64_t      g_src_bound_start = 0u, g_src_bound_end = 0u;

static inline void victim_clear(void) {
  for (uint32_t i = 0u; i < VICTIM_SLOTS; ++i) g_victim[i].epoch = 0u;
  g_victim_cursor = 0u;
}

static inline void victim_insert(const win_slot_t *sl, uint32_t is_write) {
  if (sl->epoch != g_mem1_epoch || sl->span_len == 0u) return;
  for (uint32_t i = 0u; i < VICTIM_SLOTS; ++i) {
    if (g_victim[i].epoch == g_mem1_epoch &&
        g_victim[i].asid == g_dtlb_asid &&
        g_victim[i].is_write == is_write &&
        g_victim[i].va_base == sl->va_base) {
      g_victim[i].mem_base = sl->mem_base;
      g_victim[i].span_len = sl->span_len;
      return;
    }
  }
  uint32_t idx = g_victim_cursor & (VICTIM_SLOTS - 1u);
  g_victim_cursor++;
  g_victim[idx].va_base = sl->va_base;
  g_victim[idx].mem_base = sl->mem_base;
  g_victim[idx].span_len = sl->span_len;
  g_victim[idx].epoch = g_mem1_epoch;
  g_victim[idx].asid = g_dtlb_asid;
  g_victim[idx].is_write = is_write;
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

static inline void epoch_bump(void) {
  g_dst_bound_start = g_dst_bound_end = 0u;
  g_src_bound_start = g_src_bound_end = 0u;
  victim_clear();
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

static inline int dtlb_table_valid(uint64_t base, uint64_t mem_bytes) {
  if (base == 0u || (base & 7u) != 0u) return 0;
  if (base > mem_bytes) return 0;
  return (mem_bytes - base) >= KWFEX_TLB_TABLE_BYTES;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_bind_dtlb_v2(
    uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes, uint64_t asid_id) {
  if (tlb_r_base == 0u && tlb_w_base == 0u) {
    epoch_bump();
    g_dtlb_r_base = 0u;
    g_dtlb_w_base = 0u;
    g_dtlb_mem_bytes = 0u;
    if (asid_id != g_dtlb_asid) { g_asid_switches++; g_dtlb_asid = asid_id; }
    return 0;
  }
  if (!dtlb_table_valid(tlb_r_base, guest_mem_bytes) ||
      !dtlb_table_valid(tlb_w_base, guest_mem_bytes)) {
    epoch_bump();
    g_dtlb_r_base = 0u;
    g_dtlb_w_base = 0u;
    g_dtlb_mem_bytes = 0u;
    return -1;
  }
  /* Zero-churn fast return on unchanged ASID + table mapping. */
  if (g_dtlb_r_base == tlb_r_base && g_dtlb_w_base == tlb_w_base &&
      g_dtlb_mem_bytes == guest_mem_bytes && g_dtlb_asid == asid_id) {
    return 0;
  }
  if (g_dtlb_asid != asid_id) {
    g_asid_switches++;
    g_dtlb_asid = asid_id;
  }
  epoch_bump();
  g_dtlb_r_base = tlb_r_base;
  g_dtlb_w_base = tlb_w_base;
  g_dtlb_mem_bytes = guest_mem_bytes;
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_bind_dtlb(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes) {
  epoch_bump();
  if (tlb_r_base == 0u && tlb_w_base == 0u) {
    g_dtlb_r_base = 0u;
    g_dtlb_w_base = 0u;
    g_dtlb_mem_bytes = 0u;
    return 0;
  }
  if (!dtlb_table_valid(tlb_r_base, guest_mem_bytes) ||
      !dtlb_table_valid(tlb_w_base, guest_mem_bytes)) {
    g_dtlb_r_base = 0u;
    g_dtlb_w_base = 0u;
    g_dtlb_mem_bytes = 0u;
    return -1;
  }
  g_dtlb_r_base = tlb_r_base;
  g_dtlb_w_base = tlb_w_base;
  g_dtlb_mem_bytes = guest_mem_bytes;
  return 0;
}

__attribute__((visibility("default"))) void kwfex_mem1_dtlb_stats_reset(void) {
  g_dtlb_hits = 0u; g_dtlb_misses = 0u; g_dtlb_victim_hits = 0u; g_dtlb_code_flag_blocked = 0u;
}
__attribute__((visibility("default"))) uint32_t kwfex_mem1_dtlb_hits(void) { return g_dtlb_hits; }
__attribute__((visibility("default"))) uint32_t kwfex_mem1_dtlb_misses(void) { return g_dtlb_misses; }
__attribute__((visibility("default"))) uint32_t kwfex_mem1_dtlb_victim_hits(void) { return g_dtlb_victim_hits; }
__attribute__((visibility("default"))) uint32_t kwfex_mem1_dtlb_get_asid_switches(void) { return g_asid_switches; }
__attribute__((visibility("default"))) uint32_t kwfex_mem1_dtlb_code_flag_blocked(void) { return g_dtlb_code_flag_blocked; }
__attribute__((visibility("default"))) uint32_t kwfex_mem1_dtlb_get_epoch(void) { return g_mem1_epoch; }
__attribute__((visibility("default"))) void     kwfex_mem1_dtlb_set_epoch_for_test(uint32_t ep) { g_mem1_epoch = ep ? ep : 1u; }

static inline int range_overlaps(uint64_t a_start, uint64_t a_len, uint64_t b_start, uint64_t b_end) {
  if (a_len == 0u) return 0;
  uint64_t a_end = (a_start > UINT64_MAX - a_len) ? UINT64_MAX : (a_start + a_len);
  return (a_start < b_end) && (b_start < a_end);
}

/* Stage P: Selective range invalidation — evicts ONLY MRU, 2-way cache, and
 * victim-cache entries overlapping [va, va + len - 1], leaving unrelated hot
 * 64 MiB-aliased surfaces warm at 0r/0w/0pf JS calls. Falls back to O(1)
 * epoch_bump() shootdown for large ranges (>= 1024 pages), matching core_v2.h. */
__attribute__((visibility("default")))
uint32_t kwfex_mem1_dtlb_invalidate_range(uint64_t va, uint64_t len) {
  if (len == 0u) return 0u;
  uint64_t first_vpn = va >> 12u;
  uint64_t last_va = (len - 1u > UINT64_MAX - va) ? UINT64_MAX : (va + len - 1u);
  uint64_t last_vpn = last_va >> 12u;
  if (last_vpn >= first_vpn && (last_vpn - first_vpn) >= 1024u) {
    epoch_bump();
    g_dst_bound_start = g_dst_bound_end = 0u;
    g_src_bound_start = g_src_bound_end = 0u;
    return 0xffffffffu;
  }
  uint32_t evicted = 0u;
  uint64_t end = (va > UINT64_MAX - len) ? UINT64_MAX : (va + len);
  if (g_dst_bound_end > g_dst_bound_start &&
      range_overlaps(g_dst_bound_start, g_dst_bound_end - g_dst_bound_start, va, end)) {
    g_dst_bound_start = g_dst_bound_end = 0u;
  }
  if (g_src_bound_end > g_src_bound_start &&
      range_overlaps(g_src_bound_start, g_src_bound_end - g_src_bound_start, va, end)) {
    g_src_bound_start = g_src_bound_end = 0u;
  }
  for (uint32_t i = 0u; i < 2u; ++i) {
    if (g_rmru[i].epoch == g_mem1_epoch &&
        range_overlaps(g_rmru[i].va_base, g_rmru[i].span_len, va, end)) {
      g_rmru[i].epoch = 0u;
      evicted++;
    }
    if (g_wmru[i].epoch == g_mem1_epoch &&
        range_overlaps(g_wmru[i].va_base, g_wmru[i].span_len, va, end)) {
      g_wmru[i].epoch = 0u;
      evicted++;
    }
  }
  for (uint32_t i = 0u; i < VICTIM_SLOTS; ++i) {
    if (g_victim[i].epoch == g_mem1_epoch &&
        range_overlaps(g_victim[i].va_base, g_victim[i].span_len, va, end)) {
      g_victim[i].epoch = 0u;
      evicted++;
    }
  }
  for (uint32_t s = 0u; s < CACHE_SETS; ++s) {
    for (uint32_t w = 0u; w < 2u; ++w) {
      if (g_rcache[s].way[w].epoch == g_mem1_epoch &&
          range_overlaps(g_rcache[s].way[w].va_base, g_rcache[s].way[w].span_len, va, end)) {
        g_rcache[s].way[w].epoch = 0u;
        evicted++;
      }
      if (g_wcache[s].way[w].epoch == g_mem1_epoch &&
          range_overlaps(g_wcache[s].way[w].va_base, g_wcache[s].way[w].span_len, va, end)) {
        g_wcache[s].way[w].epoch = 0u;
        evicted++;
      }
    }
  }
  return evicted;
}

__attribute__((visibility("default")))
void kwfex_mem1_cache_reset(void) {
  epoch_bump();
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_has_active_gen(void) {
  return (g_gen_mode != 0u && g_dtlb_r_base != 0u && g_dtlb_w_base != 0u) ? 1 : 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_is_dtlb_bound(void) {
  return (g_dtlb_r_base != 0u && g_dtlb_w_base != 0u) ? 1 : 0;
}

static inline uint64_t read_gen_word(void) {
  if (g_gen_mode == 1u) return m1_load_u64(g_gen_off);
  if (g_gen_mode == 2u) return *(const volatile uint64_t *)(uintptr_t)g_gen_off;
  return g_gen_last;
}

static inline void dtlb_check_gen(void) {
  if (g_gen_mode == 0u) return;
  uint64_t cur = read_gen_word();
  if (cur != g_gen_last) {
    g_gen_last = cur;
    g_gen_invalidations++;
    epoch_bump();
  }
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_bind_gen(uint64_t gen_off, uint32_t mode) {
  epoch_bump();
  if (mode == 0u || gen_off == 0u) {
    g_gen_mode = 0u;
    g_gen_off = 0u;
    return 0;
  }
  if ((gen_off & 7u) != 0u ||
      (mode == 1u && (g_dtlb_mem_bytes < 8u || gen_off > g_dtlb_mem_bytes - 8u)) ||
      (mode != 1u && mode != 2u)) {
    g_gen_mode = 0u;
    g_gen_off = 0u;
    return -1;
  }
  g_gen_off = gen_off;
  g_gen_mode = mode;
  g_gen_last = read_gen_word();
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_mem1_bind_gen_v2(uint64_t gen_off, uint32_t mode, uint64_t asid_id) {
  if (g_gen_off == gen_off && g_gen_mode == mode && g_dtlb_asid == asid_id) {
    dtlb_check_gen();
    return 0;
  }
  if (g_dtlb_asid != asid_id) {
    g_asid_switches++;
    g_dtlb_asid = asid_id;
  }
  return kwfex_mem1_bind_gen(gen_off, mode);
}

__attribute__((visibility("default"))) uint32_t kwfex_mem1_dtlb_get_gen_invalidations(void) {
  return g_gen_invalidations;
}

__attribute__((visibility("default"))) uint64_t kwfex_mem1_test_gen_word_addr(void) {
  return (uint64_t)(uintptr_t)&g_test_gen_word;
}

static inline int32_t dtlb_lookup_span(
    uint64_t va, int32_t req_bytes, int is_write, uint64_t *out_off);

/* Bulk 2D padded-stride memory.copy 0 0 fast path with atomic multi-page
 * CODE_FLAG/COW_RO preflight and 8-direction self-overlap safety. */
__attribute__((visibility("default")))
int32_t kwfex_mem1_bulk_rect_copy_v1(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t width_px, int32_t height_px) {
  dtlb_check_gen();
  if (width_px <= 0 || height_px <= 0 || dst_stride <= 0 || src_stride <= 0) return -1;
  uint64_t row_bytes = (uint64_t)(uint32_t)width_px * 4u;
  if ((uint64_t)(uint32_t)dst_stride < row_bytes || (uint64_t)(uint32_t)src_stride < row_bytes) return -1;
  if (dst_va == src_va && dst_stride == src_stride) return 0;

  /* 1. Atomic preflight across ALL rows before touching byte 0! */
  for (int32_t y = 0; y < height_px; ++y) {
    uint64_t drow = dst_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dst_stride;
    uint64_t srow = src_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)src_stride;
    uint64_t rem = row_bytes, pos = 0u;
    while (rem > 0u) {
      int32_t chunk = rem > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)rem;
      uint64_t tmp_off = 0u;
      int32_t wgot = dtlb_lookup_span(drow + pos, chunk, 1, &tmp_off);
      if (wgot == -6) return -6;
      if (wgot == 0) {
        wgot = __kwfex_auto_page_slice_write_span(drow + pos, chunk, (uint32_t)(uintptr_t)&tmp_off);
        if (wgot <= 0) return wgot < 0 ? wgot : -1;
      }
      int32_t rgot = dtlb_lookup_span(srow + pos, wgot, 0, &tmp_off);
      if (rgot == -6) return -6;
      if (rgot == 0) {
        rgot = __kwfex_auto_page_slice_read_span(srow + pos, wgot, (uint32_t)(uintptr_t)&tmp_off);
        if (rgot <= 0) return rgot < 0 ? rgot : -1;
      }
      uint64_t step = (uint64_t)(uint32_t)(rgot < wgot ? rgot : wgot);
      pos += step;
      rem -= step;
    }
  }

  /* 2. Overlap-safe row order + memmove-safe cross-page column order. */
  uint64_t d_last = dst_va + (uint64_t)(uint32_t)(height_px - 1) * (uint64_t)(uint32_t)dst_stride;
  uint64_t s_last = src_va + (uint64_t)(uint32_t)(height_px - 1) * (uint64_t)(uint32_t)src_stride;
  int rev_y = (dst_stride == src_stride)
      ? (dst_va > src_va)
      : (d_last > s_last && dst_va < s_last + row_bytes);
  for (int32_t yi = 0; yi < height_px; ++yi) {
    int32_t y = rev_y ? (height_px - 1 - yi) : yi;
    uint64_t drow = dst_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dst_stride;
    uint64_t srow = src_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)src_stride;
    int rev_x = (drow > srow) && ((drow - srow) < row_bytes);
    uint64_t rem = row_bytes;
    uint64_t pos = rev_x ? row_bytes : 0u;
    while (rem > 0u) {
      int32_t chunk = rem > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)rem;
      uint64_t d_va_c = rev_x ? (drow + pos - (uint64_t)(uint32_t)chunk) : (drow + pos);
      uint64_t s_va_c = rev_x ? (srow + pos - (uint64_t)(uint32_t)chunk) : (srow + pos);
      /* On reverse cross-page copy, step one page-tail at a time so chunks never collide. */
      if (rev_x) {
        uint64_t d_end = drow + pos;
        uint64_t s_end = srow + pos;
        uint64_t d_left = (d_end & KWFEX_TLB_PAGE_MASK) ? (d_end & KWFEX_TLB_PAGE_MASK) : KWFEX_TLB_PAGE_SIZE;
        uint64_t s_left = (s_end & KWFEX_TLB_PAGE_MASK) ? (s_end & KWFEX_TLB_PAGE_MASK) : KWFEX_TLB_PAGE_SIZE;
        uint64_t min_left = d_left < s_left ? d_left : s_left;
        if (min_left < (uint64_t)(uint32_t)chunk) chunk = (int32_t)min_left;
        d_va_c = d_end - (uint64_t)(uint32_t)chunk;
        s_va_c = s_end - (uint64_t)(uint32_t)chunk;
      }
      uint64_t doff = 0u, soff = 0u;
      int32_t wgot = dtlb_lookup_span(d_va_c, chunk, 1, &doff);
      if (wgot == -6) return -6;
      if (wgot == 0) {
        wgot = __kwfex_auto_page_slice_write_span(d_va_c, chunk, (uint32_t)(uintptr_t)&doff);
        if (wgot <= 0) return wgot < 0 ? wgot : -1;
      }
      int32_t rgot = dtlb_lookup_span(s_va_c, wgot, 0, &soff);
      if (rgot == -6) return -6;
      if (rgot == 0) {
        rgot = __kwfex_auto_page_slice_read_span(s_va_c, wgot, (uint32_t)(uintptr_t)&soff);
        if (rgot <= 0) return rgot < 0 ? rgot : -1;
      }
      int32_t step = rgot < wgot ? rgot : wgot;
      if (rev_x && step < chunk) {
        /* Re-anchor to exact right edge of the smaller span (tail-only inside this page). */
        uint64_t d_end = drow + pos, s_end = srow + pos;
        d_va_c = d_end - (uint64_t)(uint32_t)step;
        s_va_c = s_end - (uint64_t)(uint32_t)step;
        int32_t wd = dtlb_lookup_span(d_va_c, step, 1, &doff);
        if (wd == 0) wd = __kwfex_auto_page_slice_write_span(d_va_c, step, (uint32_t)(uintptr_t)&doff);
        int32_t rd = dtlb_lookup_span(s_va_c, step, 0, &soff);
        if (rd == 0) rd = __kwfex_auto_page_slice_read_span(s_va_c, step, (uint32_t)(uintptr_t)&soff);
        if (wd < step || rd < step) return (wd < 0 ? wd : (rd < 0 ? rd : -1));
      }
      m1_copy_g2g(doff, soff, (uint32_t)step);
      pos = rev_x ? (pos - (uint64_t)(uint32_t)step) : (pos + (uint64_t)(uint32_t)step);
      rem -= (uint64_t)(uint32_t)step;
    }
  }
  return 0;
}

/* Inline DTLB lookup: returns >0 contiguous span bytes, -6 on CODE_FLAG, 0 on miss. */
static inline int32_t dtlb_lookup_span(
    uint64_t va, int32_t req_bytes, int is_write, uint64_t *out_off) {
  uint64_t base = is_write ? g_dtlb_w_base : g_dtlb_r_base;
  uint64_t mem_bytes = g_dtlb_mem_bytes;
  if (base == 0u || req_bytes <= 0) return 0;

  uint64_t vpn = va >> 12;
  uint64_t idx = vpn & KWFEX_TLB_MASK;
  uint64_t ent_off = base + (idx * KWFEX_TLB_ENTRY_BYTES);
  uint64_t tag = m1_load_u64(ent_off);
  if (is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)) {
    g_dtlb_code_flag_blocked++;
    epoch_bump();
    return -6;
  }
  if (tag != vpn || tag == KWFEX_TLB_INVALID_TAG) {
    g_dtlb_misses++;
    return 0;
  }
  uint64_t page_base = vpn << 12u;
  uint64_t add = m1_load_u64(ent_off + 8u);
  uint64_t host_page = page_base + add;
  if (host_page > mem_bytes || (mem_bytes - host_page) < KWFEX_TLB_PAGE_SIZE) {
    g_dtlb_misses++;
    return 0;
  }
  uint64_t po = va & KWFEX_TLB_PAGE_MASK;
  uint64_t off0 = host_page + po;
  uint64_t avail = KWFEX_TLB_PAGE_SIZE - po;
  uint64_t target = (uint64_t)(uint32_t)req_bytes;
  uint64_t next_vpn = vpn;
  uint64_t expect_host = host_page;
  uint32_t pages = 1u;
  while (avail < target && pages < DTLB_MAX_COALESCE_PAGES) {
    if (next_vpn == UINT64_MAX || expect_host > UINT64_MAX - KWFEX_TLB_PAGE_SIZE) break;
    next_vpn += 1u;
    expect_host += KWFEX_TLB_PAGE_SIZE;
    uint64_t ne_off = base + ((next_vpn & KWFEX_TLB_MASK) * KWFEX_TLB_ENTRY_BYTES);
    uint64_t ntag = m1_load_u64(ne_off);
    if (ntag != next_vpn || ntag == KWFEX_TLB_INVALID_TAG) break;
    uint64_t nadd = m1_load_u64(ne_off + 8u);
    uint64_t nhost = (next_vpn << 12u) + nadd;
    if (nhost != expect_host) break;
    if (nhost > mem_bytes || (mem_bytes - nhost) < KWFEX_TLB_PAGE_SIZE) break;
    avail += KWFEX_TLB_PAGE_SIZE;
    pages++;
  }
  *out_off = off0;
  g_dtlb_hits++;
  return (int32_t)(avail < target ? avail : target);
}

__attribute__((always_inline))
static inline int32_t cached_lookup_span(
    uint64_t va, int32_t max_bytes, uint32_t out_off_ptr,
    win_slot_t *mru, win_set_t *table, int is_write) {
  dtlb_check_gen();
  if (max_bytes <= 0) return 0;
  uint64_t *out_off = (uint64_t *)(uintptr_t)out_off_ptr;
  const uint32_t ep = g_mem1_epoch;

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

  /* Stage O: 4-slot fully-associative ASID/epoch/rw-tagged victim cache
   * eliminates 64 MiB modulo direct-mapped conflict thrash with zero JS calls. */
  for (uint32_t vi = 0u; vi < VICTIM_SLOTS; ++vi) {
    victim_slot_t *vs = &g_victim[vi];
    if (vs->epoch == ep && vs->asid == g_dtlb_asid &&
        vs->is_write == (uint32_t)is_write && va >= vs->va_base) {
      uint64_t delta = va - vs->va_base;
      if (delta < (uint64_t)vs->span_len) {
        win_slot_t hit;
        hit.va_base = vs->va_base;
        hit.mem_base = vs->mem_base;
        hit.span_len = vs->span_len;
        hit.epoch = ep;
        victim_insert(&mru[1], (uint32_t)is_write);
        mru[1] = mru[0];
        mru[0] = hit;
        g_dtlb_victim_hits++;
        uint32_t avail = hit.span_len - (uint32_t)delta;
        *out_off = hit.mem_base + delta;
        return (int32_t)((uint32_t)max_bytes < avail ? (uint32_t)max_bytes : avail);
      }
    }
  }

  /* Stage G: Page-aligned MRU direct DTLB fast path (ported from #123 #8461):
   * try inline DTLB BEFORE 2-way software cache loop; skip set_insert on hit. */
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
    uint64_t bound_left = g_dst_bound_end - va;
    int32_t cap = bound_left > (uint64_t)WIN_SIZE ? (int32_t)WIN_SIZE : (int32_t)bound_left;
    if (cap > req) req = cap;
  } else if (req > 0 && req < (int32_t)VPN_SIZE) {
    int32_t page_left = (int32_t)(VPN_SIZE - (uint32_t)(va & (VPN_SIZE - 1u)));
    if (page_left > req) req = page_left;
  }

  int32_t got = dtlb_lookup_span(va, req, is_write, &raw_off);
  if (got == -6) return -6;
  if (got > 0) {
    *out_off = raw_off;
    uint64_t poff = va & (VPN_SIZE - 1u);
    if (raw_off >= poff) {
      win_slot_t entry;
      entry.va_base = va - poff;
      entry.mem_base = raw_off - poff;
      entry.span_len = (uint32_t)got + (uint32_t)poff;
      entry.epoch = ep;
      victim_insert(&mru[1], (uint32_t)is_write);
      mru[1] = mru[0];
      mru[0] = entry;
    }
    return (int32_t)((uint32_t)max_bytes < (uint32_t)got ? (uint32_t)max_bytes : (uint32_t)got);
  }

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

  got = is_write
      ? __kwfex_auto_page_slice_write_span(va, req, (uint32_t)(uintptr_t)&raw_off)
      : __kwfex_auto_page_slice_read_span(va, req, (uint32_t)(uintptr_t)&raw_off);
  if (got <= 0) return got;
  *out_off = raw_off;
  if (got <= (int32_t)WIN_SIZE) {
    win_slot_t entry;
    entry.va_base = va;
    entry.mem_base = raw_off;
    entry.span_len = (uint32_t)got;
    entry.epoch = ep;
    mru[1] = mru[0];
    mru[0] = entry;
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
  for (uint32_t i = 0u; i < bytes; ++i) {
    uint64_t off = checked_off(va + i, 1u, 0);
    v |= ((uint64_t)(m1_load_u8(off) & 0xffu)) << (i * 8u);
  }
  return v;
}

static inline void split_store_le(uint64_t va, uint64_t v, uint32_t bytes) {
  for (uint32_t i = 0u; i < bytes; ++i) {
    uint64_t off = checked_off(va + i, 1u, 1);
    m1_store_u8(off, (uint32_t)((v >> (i * 8u)) & 0xffu));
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
  split_store_le(va, (uint64_t)v, 2u);
}
__attribute__((visibility("default"))) void __kwfex_gva_raw_store_u32(uint64_t va, uint32_t v) {
  uint64_t off = 0u;
  if (kwfex_mem1_page_slice_write_span(va, 4, (uint32_t)(uintptr_t)&off) >= 4) { m1_store_u32(off, v); return; }
  split_store_le(va, (uint64_t)v, 4u);
}
__attribute__((visibility("default"))) void __kwfex_gva_raw_store_u64(uint64_t va, uint64_t v) {
  uint64_t off = 0u;
  if (kwfex_mem1_page_slice_write_span(va, 8, (uint32_t)(uintptr_t)&off) >= 8) { m1_store_u64(off, v); return; }
  split_store_le(va, v, 8u);
}

static inline uint32_t rd_u32_p(const uint8_t *p, uint32_t off) { uint32_t v; __builtin_memcpy(&v, p + off, 4); return v; }
static inline int32_t  rd_i32_p(const uint8_t *p, uint32_t off) { int32_t v;  __builtin_memcpy(&v, p + off, 4); return v; }
static inline uint64_t rd_u64_p(const uint8_t *p, uint32_t off) { uint64_t v; __builtin_memcpy(&v, p + off, 8); return v; }

__attribute__((visibility("default")))
int32_t kwfex_mem1_dispatch_v1(const void *req_ptr, int32_t *status_out) {
  epoch_bump();
  if (req_ptr && status_out) {
    const uint8_t *p = (const uint8_t *)req_ptr;
    uint32_t magic = rd_u32_p(p, 0), ver = rd_u32_p(p, 4), op = rd_u32_p(p, 8);
    uint32_t fmt = rd_u32_p(p, 12), nrect = rd_u32_p(p, 16), flags = rd_u32_p(p, 52);
    uint64_t rva = rd_u64_p(p, 32);
    if (magic == 0x4b504631u && ver == 1u && fmt == 0u && nrect == 1u && rva != 0u &&
        (op == 1u || op == 2u || op == 3u) && (flags & ~3u) == 0u) {
      int32_t dw = rd_i32_p(p, 64 + 16), dh = rd_i32_p(p, 64 + 20), dst = rd_i32_p(p, 64 + 24);
      uint32_t dbpp = rd_u32_p(p, 64 + 28), dfmt = rd_u32_p(p, 64 + 56);
      uint64_t dbits = rd_u64_p(p, 64 + 0);
      if (dbpp == 32u && (dfmt >> 16) == 0u && rd_u32_p(p, 64 + 60) == 0u && dw > 0 && dh > 0 && dst > 0) {
        uint64_t roff = 0u;
        if (cached_lookup_span(rva, 16, (uint32_t)(uintptr_t)&roff, g_rmru, g_rcache, 0) >= 16) {
          int32_t rl = (int32_t)m1_load_u32(roff + 0u), rt = (int32_t)m1_load_u32(roff + 4u);
          int32_t rr = (int32_t)m1_load_u32(roff + 8u), rb = (int32_t)m1_load_u32(roff + 12u);
          int32_t rw = rr - rl, rh = rb - rt;
          if (rl >= 0 && rt >= 0 && rw > 0 && rh > 0 && rr <= dw && rb <= dh) {
            uint64_t drow = (uint64_t)rt * (uint64_t)(uint32_t)dst;
            uint64_t dcol = (uint64_t)rl * 4u;
            uint64_t dlen = (uint64_t)(rh - 1) * (uint64_t)(uint32_t)dst + (uint64_t)rw * 4u;
            if (dst == rw * 4 && dbits <= UINT64_MAX - drow && dbits + drow <= UINT64_MAX - dcol) {
              uint64_t dstart = dbits + drow + dcol;
              if (dstart <= UINT64_MAX - dlen) {
                g_dst_bound_start = dstart;
                g_dst_bound_end   = dstart + dlen;
              }
            }
            /* Stage G: 1-lookup coalesced tiny-widget fast path (solid fill, 32bpp, <= 64 KiB):
             * one DTLB lookup covers the full widget; immediate -6 on CODE_FLAG, zero speculation. */
            if (op == 1u && flags == 0u && rd_u32_p(p, 40) == 0u &&
                dbits <= UINT64_MAX - drow && dbits + drow <= UINT64_MAX - dcol) {
              uint64_t dstart = dbits + drow + dcol;
              if (dstart <= UINT64_MAX - dlen && dlen <= (uint64_t)WIN_SIZE) {
                dtlb_check_gen();
                uint64_t doff = 0u;
                int32_t dgot = dtlb_lookup_span(dstart, (int32_t)dlen, 1, &doff);
                if (dgot == -6) { *status_out = -6; return -6; }
                if (dgot >= (int32_t)dlen) {
                  uint32_t color = rd_u32_p(p, 44);
                  if (dst == rw * 4) {
                    kwfex_mem1_fill_u32(doff, color, (uint32_t)(rw * rh));
                  } else {
                    for (int32_t y = 0; y < rh; ++y) {
                      kwfex_mem1_fill_u32(doff + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dst,
                                          color, (uint32_t)rw);
                    }
                  }
                  *status_out = 0;
                  return 0;
                }
              }
            }
            if ((op == 2u || op == 3u) && rd_u32_p(p, 128 + 28) == 32u &&
                (rd_u32_p(p, 128 + 56) >> 16) == 0u && rd_u32_p(p, 128 + 60) == 0u) {
              int32_t sw = rd_i32_p(p, 128 + 16), sh = rd_i32_p(p, 128 + 20), sst = rd_i32_p(p, 128 + 24);
              int32_t ox = rd_i32_p(p, 20), oy = rd_i32_p(p, 24);
              uint64_t sbits = rd_u64_p(p, 128 + 0);
              int64_t sx = (int64_t)rl + ox, sy = (int64_t)rt + oy;
              if (sw > 0 && sh > 0 && sst > 0 && sx >= 0 && sy >= 0 && sx + rw <= sw && sy + rh <= sh) {
                uint64_t srow = (uint64_t)sy * (uint64_t)(uint32_t)sst;
                uint64_t scol = (uint64_t)sx * 4u;
                uint64_t slen = (uint64_t)(rh - 1) * (uint64_t)(uint32_t)sst + (uint64_t)rw * 4u;
                if (sst == rw * 4 && sbits <= UINT64_MAX - srow && sbits + srow <= UINT64_MAX - scol) {
                  uint64_t sstart = sbits + srow + scol;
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
