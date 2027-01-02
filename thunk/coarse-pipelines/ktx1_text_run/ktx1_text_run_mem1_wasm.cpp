/* SPDX-License-Identifier: MIT
 *
 * KTX1-MEM1 — Zero-Copy Multi-Memory Batched Text-Run Rasterize + DIB Composite
 * (Real upstream FreeType 2.13.3 + wasm64 + SIMD128 + kwfex_guest_mem.memory).
 *
 * Exact 5 imports after patch_mem1.mjs:
 *   1. kwfex_guest_mem.memory  (memory64, min=0, non-shared -> memidx 0)
 *   2. kwfex_guestva_raw.{preflight_read_span,preflight_write_span,
 *                         page_slice_read_span,page_slice_write_span}
 *
 * Eliminates the 1 MiB g_band_buf read/write bounce completely:
 *   - Cached gray & ClearType LCD glyph bitmaps composite DIRECTLY into guest
 *     framebuffer mem0 (`kwfex_guest_mem.memory`) via inline v128.load/store
 *     and a 32-slot 64 KiB-aligned dst window cache with 1-slot MRU fast-hit!
 *   - ZERO copy_b2p / copy_p2b calls (all struct/font/text I/O uses native Wasm
 *     memory.copy via kwfex_mem1_raw.{copy_g2p,copy_p2g}).
 *   - Strict atomic whole-run & whole-batch preflight (COW_RO=-5, CODE_PAGE=-6,
 *     UNMAPPED=-1, OVERLAP=-7 -> 0 bytes mutated!).
 *   - Fragmented 4 KiB PFN split-row fallback via private g_row_buf.
 */
#include <stddef.h>
#include <stdint.h>
#ifdef __wasm_simd128__
#include <wasm_simd128.h>
#endif

#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_SYSTEM_H
#include FT_MODULE_H

#include "ktx1_contract_v1.h"
#include "kwfex_mem1_inline_dtlb.h"

#define KWFEX_CF_ST_OK         0
#define KWFEX_CF_ST_UNMAPPED   1
#define KWFEX_CF_ST_PROT       2
#define KWFEX_CF_ST_OVERFLOW   3
#define KWFEX_CF_ST_COW_RO     5
#define KWFEX_CF_ST_CODE_PAGE  6
#define KWFEX_CF_ST_OVERLAP    7
#define KWFEX_CF_ST_BAD_ARG    8

#define KTX1_MEM1_SPLIT_SLICE  (-99)
#define KTX1_MAX_SLICE_BYTES   65536u
#define KTX1_DST_WIN_SLOTS     1024u /* 4 MiB zero-conflict VPN map for scattered 4 KiB PFNs */

extern "C" {
  void *kwfex_ft_priv_alloc(size_t size);
  void *kwfex_ft_priv_realloc(void *ptr, size_t new_size);
  void  kwfex_ft_priv_free(void *ptr);
  uint32_t kwfex_ft_priv_alloc_count(void);
  uint32_t kwfex_ft_priv_free_count(void);

  __attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
  int32_t kwfex_cf_preflight_read_span(uint64_t va, uint64_t len);

  __attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
  int32_t kwfex_cf_preflight_write_span(uint64_t va, uint64_t len);

  __attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
  int32_t kwfex_cf_page_slice_read_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

  __attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
  int32_t kwfex_cf_page_slice_write_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

  /* Stripped & inlined by patch_mem1.mjs directly as raw memidx=0 instructions. */
  __attribute__((import_module("kwfex_mem1_raw"), import_name("load_u32")))
  uint32_t m1_load_u32(uint64_t guest_off);

  __attribute__((import_module("kwfex_mem1_raw"), import_name("store_u32")))
  void m1_store_u32(uint64_t guest_off, uint32_t val);

#ifdef __wasm_simd128__
  __attribute__((import_module("kwfex_mem1_raw"), import_name("load_v128")))
  v128_t m1_load_v128(uint64_t guest_off);

  __attribute__((import_module("kwfex_mem1_raw"), import_name("store_v128")))
  void m1_store_v128(uint64_t guest_off, v128_t val);
#endif

  __attribute__((import_module("kwfex_mem1_raw"), import_name("copy_g2p")))
  void m1_copy_g2p(void *dst_priv, uint64_t src_guest_off, uint64_t len);

  __attribute__((import_module("kwfex_mem1_raw"), import_name("copy_p2g")))
  void m1_copy_p2g(uint64_t dst_guest_off, const void *src_priv, uint64_t len);
}

static void *bridge_ft_alloc(FT_Memory mem, long size) {
  (void)mem;
  return size > 0 ? kwfex_ft_priv_alloc(static_cast<size_t>(size)) : nullptr;
}
static void bridge_ft_free(FT_Memory mem, void *block) {
  (void)mem;
  kwfex_ft_priv_free(block);
}
static void *bridge_ft_realloc(FT_Memory mem, long cur_size, long new_size, void *block) {
  (void)mem; (void)cur_size;
  return kwfex_ft_priv_realloc(block, new_size > 0 ? static_cast<size_t>(new_size) : 0u);
}

static constexpr uint32_t KTX1_MAX_FACES = 4u;
struct ktx1_face_slot_t {
  uint32_t used;
  uint32_t gen;
  FT_Face  face;
  uint32_t font_size;
  uint32_t last_pixel_size;
  uint8_t *font_buf;
};

static FT_MemoryRec_ g_ft_mem;
static FT_Library g_ft_lib = nullptr;
static ktx1_face_slot_t g_faces[KTX1_MAX_FACES];
static uint32_t g_next_gen = 1u;
static uint32_t g_init_done = 0u;

/* Resident private glyph-bitmap LRU cache */
static constexpr uint32_t KTX1_CACHE_SLOTS = 128u;
static constexpr uint32_t KTX1_CACHE_POOL_BYTES = 512u * 1024u;
struct ktx1_cache_entry_t {
  uint32_t valid;
  uint64_t face_handle;
  uint32_t pixel_size;
  uint32_t codepoint;
  uint32_t mode;
  uint32_t pixel_mode;
  uint32_t width;
  uint32_t rows;
  int32_t  pitch;
  int32_t  bitmap_left;
  int32_t  bitmap_top;
  uint32_t byte_len;
  uint32_t pool_off;
  uint32_t last_use;
};

static constexpr uint32_t KTX1_CACHE_HASH_SLOTS = 256u;
static ktx1_cache_entry_t g_cache[KTX1_CACHE_SLOTS];
static uint8_t g_cache_hash[KTX1_CACHE_HASH_SLOTS];
static uint8_t g_cache_pool[KTX1_CACHE_POOL_BYTES] __attribute__((aligned(16)));
static uint32_t g_cache_pool_top = 0u;
static uint32_t g_cache_clock = 0u;
static uint32_t g_cache_hits_total = 0u;
static uint32_t g_cache_misses_total = 0u;

static ktx1_glyph_item_v1 g_items[KTX1_MAX_ITEMS];
static uint8_t g_row_buf[KTX1_MAX_DIB_W * 4u] __attribute__((aligned(16)));

struct ktx1_resolved_glyph_t {
  uint32_t width;
  uint32_t rows;
  int32_t  pitch;
  int32_t  bitmap_left;
  int32_t  bitmap_top;
  uint32_t pixel_mode;
  uint32_t byte_len;
  const uint8_t *pixels;
};
static ktx1_resolved_glyph_t g_resolved[KTX1_MAX_ITEMS];
static uint8_t g_fallback_bmp[64u * 1024u];
static ktx1_text_run_req_v1 g_batch_runs[KTX1_MAX_BATCH];

/* Per-run direct-mapped 1024-slot 4 KiB VPN dst write-window cache + 2-slot MRU
 * (O(1) epoch-invalidated on every run entry; 0 intra-DIB conflicts up to 4 MiB
 * even on scattered demand-paged Linux 4 KiB PFNs). */
struct slice_win_t {
  uint64_t va0;
  uint64_t va1;
  uint64_t off;
  uint32_t epoch;
};
static uint32_t g_dst_epoch = 0u;
static slice_win_t g_dst_mru[2];
static slice_win_t g_dst_win[KTX1_DST_WIN_SLOTS];
static uint64_t g_dst_base_va = 0u;
static kwfex_inline_dtlb_state g_dtlb = {};

extern "C" void kwfex_mem1_bind_dtlb(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes) {
  kwfex_dtlb_bind(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes);
}

extern "C" void kwfex_mem1_bind_dtlb_v2(
    uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes, uint64_t asid_id) {
  kwfex_dtlb_bind_v2(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes, asid_id);
}

extern "C" void kwfex_mem1_bind_gen(uint64_t gen_off, uint64_t guest_mem_bytes) {
  kwfex_dtlb_bind_gen(&g_dtlb, gen_off, guest_mem_bytes);
}

extern "C" void kwfex_mem1_bind_gen_v2(uint64_t gen_off, uint64_t guest_mem_bytes, uint64_t asid_id) {
  kwfex_dtlb_bind_gen_v2(&g_dtlb, gen_off, guest_mem_bytes, asid_id);
}

extern "C" uint32_t kwfex_mem1_dtlb_invalidate_range(uint64_t va, uint64_t len) {
  return kwfex_dtlb_invalidate_range(&g_dtlb, va, len);
}

extern "C" void kwfex_mem1_cache_reset(void) {
  kwfex_dtlb_cache_reset(&g_dtlb);
}

extern "C" void kwfex_mem1_dtlb_get_asid_info(uint64_t out_ptr) {
  kwfex_dtlb_write_asid_info(&g_dtlb, out_ptr);
}

extern "C" uint32_t ktx1_mem1_gen_reloads(void) { return g_dtlb.gen_reloads; }

static inline int32_t dtlb_preflight_r(uint64_t va, uint64_t len) {
  const int32_t rc = kwfex_dtlb_preflight_span(&g_dtlb, va, len, 0);
  if (rc == 1) return KWFEX_CF_ST_OK;
  if (rc < 0) return rc;
  return kwfex_cf_preflight_read_span(va, len);
}

static inline int32_t dtlb_preflight_w(uint64_t va, uint64_t len) {
  const int32_t rc = kwfex_dtlb_preflight_span(&g_dtlb, va, len, 1);
  if (rc == 1) return KWFEX_CF_ST_OK;
  if (rc < 0) return rc;
  return kwfex_cf_preflight_write_span(va, len);
}

static inline int ranges_overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
  if (alen == 0u || blen == 0u) return 0;
  const uint64_t a_end = a + alen;
  const uint64_t b_end = b + blen;
  if (a_end < a || b_end < b) return 1;
  return (a < b_end) && (b < a_end);
}

static int32_t g_read_all(uint64_t va, void *dst, uint32_t len) {
  uint8_t *out = static_cast<uint8_t *>(dst);
  uint32_t pos = 0u;
  uint64_t off = 0u;
  while (pos < len) {
    const uint32_t rem = len - pos;
    const int32_t req = static_cast<int32_t>(rem > KTX1_MAX_SLICE_BYTES ? KTX1_MAX_SLICE_BYTES : rem);
    const uint64_t cur = va + static_cast<uint64_t>(pos);
    int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, cur, req, 0, &off);
    if (n == 0) n = kwfex_cf_page_slice_read_span(cur, req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    m1_copy_g2p(out + pos, off, static_cast<uint64_t>(static_cast<uint32_t>(n)));
    pos += static_cast<uint32_t>(n);
  }
  return KWFEX_CF_ST_OK;
}

static int32_t g_write_all(uint64_t va, const void *src, uint32_t len) {
  const uint8_t *in = static_cast<const uint8_t *>(src);
  uint32_t pos = 0u;
  uint64_t off = 0u;
  while (pos < len) {
    const uint32_t rem = len - pos;
    const int32_t req = static_cast<int32_t>(rem > KTX1_MAX_SLICE_BYTES ? KTX1_MAX_SLICE_BYTES : rem);
    const uint64_t cur = va + static_cast<uint64_t>(pos);
    int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, cur, req, 1, &off);
    if (n == 0) n = kwfex_cf_page_slice_write_span(cur, req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    m1_copy_p2g(off, in + pos, static_cast<uint64_t>(static_cast<uint32_t>(n)));
    pos += static_cast<uint32_t>(n);
  }
  return KWFEX_CF_ST_OK;
}

static inline void reset_dst_win(uint64_t dib_va) {
  g_dst_epoch++;
  if (g_dst_epoch == 0u) {
    g_dst_epoch = 1u;
    for (uint32_t i = 0u; i < KTX1_DST_WIN_SLOTS; ++i) g_dst_win[i].epoch = 0u;
  }
  g_dst_mru[0].epoch = 0u;
  g_dst_mru[1].epoch = 0u;
  g_dst_base_va = dib_va;
}

static inline int win_hit(const slice_win_t *w, uint64_t va, uint32_t bytes, uint64_t *out_off) {
  if (w->epoch == g_dst_epoch && va >= w->va0 && va < w->va1 && static_cast<uint64_t>(bytes) <= (w->va1 - va)) {
    *out_off = w->off + (va - w->va0);
    return 1;
  }
  return 0;
}

static inline void dst_mru_promote(const slice_win_t *w) {
  if (g_dst_mru[0].epoch != g_dst_epoch || g_dst_mru[0].va0 != w->va0) {
    g_dst_mru[1] = g_dst_mru[0];
    g_dst_mru[0] = *w;
  }
}

static inline void dst_win_insert_span(uint64_t va0, uint64_t va1, uint64_t off) {
  const slice_win_t w = { va0, va1, off, g_dst_epoch };
  const uint64_t p_first = va0 & ~4095ull;
  const uint64_t p_last = (va1 - 1ull) & ~4095ull;
  for (uint64_t p = p_first; ; p += 4096ull) {
    g_dst_win[static_cast<uint32_t>(p >> 12u) & (KTX1_DST_WIN_SLOTS - 1u)] = w;
    if (p == p_last) break;
  }
  dst_mru_promote(&w);
}

static inline int32_t dst_span_slice(uint64_t va, uint32_t bytes, uint64_t dib_end, uint64_t *out_off) {
  if (win_hit(&g_dst_mru[0], va, bytes, out_off)) return KWFEX_CF_ST_OK;
  if (win_hit(&g_dst_mru[1], va, bytes, out_off)) {
    const slice_win_t tmp = g_dst_mru[1];
    g_dst_mru[1] = g_dst_mru[0];
    g_dst_mru[0] = tmp;
    return KWFEX_CF_ST_OK;
  }
  const uint32_t slot = static_cast<uint32_t>(va >> 12u) & (KTX1_DST_WIN_SLOTS - 1u);
  if (win_hit(&g_dst_win[slot], va, bytes, out_off)) {
    dst_mru_promote(&g_dst_win[slot]);
    return KWFEX_CF_ST_OK;
  }
  /* Align miss down ONLY to current 4 KiB page (clamped >= g_dst_base_va):
   * 1 host call per scattered 4 KiB PFN, or 1 call per contiguous 64 KiB run! */
  uint64_t page_va = va & ~4095ull;
  if (page_va < g_dst_base_va) page_va = g_dst_base_va;
  const uint64_t rem = dib_end - page_va;
  const int32_t req = static_cast<int32_t>(rem > KTX1_MAX_SLICE_BYTES ? KTX1_MAX_SLICE_BYTES : rem);
  uint64_t off = 0u;
  int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, page_va, req, 1, &off);
  if (n == 0) n = kwfex_cf_page_slice_write_span(page_va, req, &off);
  if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
  const uint64_t q_end = page_va + static_cast<uint64_t>(static_cast<uint32_t>(n));
  if (va >= page_va && va < q_end) {
    dst_win_insert_span(page_va, q_end, off);
    if (static_cast<uint64_t>(bytes) <= (q_end - va)) {
      *out_off = off + (va - page_va);
      return KWFEX_CF_ST_OK;
    }
    return KTX1_MEM1_SPLIT_SLICE;
  }
  if (page_va == va) return KTX1_MEM1_SPLIT_SLICE;
  const uint64_t rrem = dib_end - va;
  const int32_t rreq = static_cast<int32_t>(rrem > KTX1_MAX_SLICE_BYTES ? KTX1_MAX_SLICE_BYTES : rrem);
  const int32_t rn = kwfex_cf_page_slice_write_span(va, rreq, &off);
  if (rn <= 0) return rn < 0 ? rn : -KWFEX_CF_ST_UNMAPPED;
  if (static_cast<uint32_t>(rn) >= bytes) {
    dst_win_insert_span(va, va + static_cast<uint64_t>(static_cast<uint32_t>(rn)), off);
    *out_off = off;
    return KWFEX_CF_ST_OK;
  }
  return KTX1_MEM1_SPLIT_SLICE;
}

static void zero_bytes(void *p, size_t n) {
  uint8_t *d = static_cast<uint8_t *>(p);
  size_t i = 0u;
#ifdef __wasm_simd128__
  const v128_t z = wasm_i8x16_splat(0);
  for (; i + 16u <= n; i += 16u) wasm_v128_store(d + i, z);
#endif
  for (; i + 8u <= n; i += 8u) {
    typedef uint64_t __attribute__((__aligned__(1))) ktx1_u64_ua;
    *reinterpret_cast<ktx1_u64_ua *>(d + i) = 0u;
  }
  for (; i < n; ++i) d[i] = 0u;
}
static void copy_bytes(void *dst, const void *src, size_t n) {
  uint8_t *d = static_cast<uint8_t *>(dst);
  const uint8_t *s = static_cast<const uint8_t *>(src);
  size_t i = 0u;
#ifdef __wasm_simd128__
  for (; i + 16u <= n; i += 16u) {
    wasm_v128_store(d + i, wasm_v128_load(s + i));
  }
#endif
  for (; i + 4u <= n; i += 4u) {
    typedef uint32_t __attribute__((__aligned__(1))) ktx1_u32_ua;
    *reinterpret_cast<ktx1_u32_ua *>(d + i) = *reinterpret_cast<const ktx1_u32_ua *>(s + i);
  }
  for (; i < n; ++i) d[i] = s[i];
}

static void cache_reset_internal(void) {
  for (uint32_t i = 0u; i < KTX1_CACHE_SLOTS; ++i) g_cache[i].valid = 0u;
  for (uint32_t i = 0u; i < KTX1_CACHE_HASH_SLOTS; ++i) g_cache_hash[i] = 0u;
  g_cache_pool_top = 0u;
}

static inline uint32_t cache_hash_idx(
    uint64_t face_handle, uint32_t pixel_size, uint32_t codepoint, uint32_t mode) {
  uint32_t h = static_cast<uint32_t>(face_handle ^ (face_handle >> 32u)) * 2654435761u;
  h ^= pixel_size * 40503u;
  h ^= codepoint * 2246822519u;
  h ^= mode * 3266489917u;
  return (h ^ (h >> 16u)) & (KTX1_CACHE_HASH_SLOTS - 1u);
}

static void ensure_init(void) {
  if (g_init_done) return;
  g_ft_mem.user = nullptr;
  g_ft_mem.alloc = bridge_ft_alloc;
  g_ft_mem.free = bridge_ft_free;
  g_ft_mem.realloc = bridge_ft_realloc;
  zero_bytes(g_faces, sizeof(g_faces));
  cache_reset_internal();
  g_init_done = 1u;
}

static ktx1_face_slot_t *resolve_face(uint64_t handle) {
  if (handle == 0u) return nullptr;
  const uint32_t idx = static_cast<uint32_t>(handle & 0xffffffffu);
  const uint32_t gen = static_cast<uint32_t>(handle >> 32u);
  if (idx == 0u || idx > KTX1_MAX_FACES) return nullptr;
  ktx1_face_slot_t *fs = &g_faces[idx - 1u];
  if (!fs->used || !fs->face || fs->gen != gen) return nullptr;
  return fs;
}

static int32_t cache_lookup_or_raster(
    uint64_t face_handle, ktx1_face_slot_t *fs,
    uint32_t pixel_size, uint32_t codepoint, uint32_t mode,
    ktx1_resolved_glyph_t *out, uint32_t *run_hits, uint32_t *run_misses) {
  g_cache_clock++;
  const uint32_t hidx = cache_hash_idx(face_handle, pixel_size, codepoint, mode);
  const uint32_t hint = g_cache_hash[hidx];
  if (hint != 0u && hint <= KTX1_CACHE_SLOTS) {
    ktx1_cache_entry_t *e = &g_cache[hint - 1u];
    if (e->valid && e->face_handle == face_handle &&
        e->pixel_size == pixel_size && e->codepoint == codepoint && e->mode == mode) {
      e->last_use = g_cache_clock;
      out->width = e->width; out->rows = e->rows; out->pitch = e->pitch;
      out->bitmap_left = e->bitmap_left; out->bitmap_top = e->bitmap_top;
      out->pixel_mode = e->pixel_mode; out->byte_len = e->byte_len;
      out->pixels = e->byte_len > 0u ? (g_cache_pool + e->pool_off) : nullptr;
      (*run_hits)++; g_cache_hits_total++;
      return KWFEX_CF_ST_OK;
    }
  }
  for (uint32_t i = 0u; i < KTX1_CACHE_SLOTS; ++i) {
    ktx1_cache_entry_t *e = &g_cache[i];
    if (e->valid && e->face_handle == face_handle &&
        e->pixel_size == pixel_size && e->codepoint == codepoint && e->mode == mode) {
      e->last_use = g_cache_clock;
      g_cache_hash[hidx] = static_cast<uint8_t>(i + 1u);
      out->width = e->width; out->rows = e->rows; out->pitch = e->pitch;
      out->bitmap_left = e->bitmap_left; out->bitmap_top = e->bitmap_top;
      out->pixel_mode = e->pixel_mode; out->byte_len = e->byte_len;
      out->pixels = e->byte_len > 0u ? (g_cache_pool + e->pool_off) : nullptr;
      (*run_hits)++; g_cache_hits_total++;
      return KWFEX_CF_ST_OK;
    }
  }

  (*run_misses)++; g_cache_misses_total++;
  const int is_lcd = (mode == KTX1_FLAG_LCD_RGB);
  FT_Error ferr = 0;
  if (fs->last_pixel_size != pixel_size) {
    ferr = FT_Set_Pixel_Sizes(fs->face, 0u, pixel_size);
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    fs->last_pixel_size = pixel_size;
  }
  ferr = FT_Load_Char(fs->face, static_cast<FT_ULong>(codepoint),
                      is_lcd ? (FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LCD) : FT_LOAD_NO_BITMAP);
  if (ferr != 0) return -50 - static_cast<int32_t>(ferr);
  const FT_GlyphSlot s = fs->face->glyph;
  ferr = FT_Render_Glyph(s, is_lcd ? FT_RENDER_MODE_LCD : FT_RENDER_MODE_NORMAL);
  if (ferr != 0) return -60 - static_cast<int32_t>(ferr);

  const uint32_t abs_pitch = s->bitmap.pitch < 0
      ? static_cast<uint32_t>(-s->bitmap.pitch) : static_cast<uint32_t>(s->bitmap.pitch);
  const uint32_t byte_len = s->bitmap.rows * abs_pitch;

  if (byte_len > KTX1_CACHE_POOL_BYTES) {
    if (byte_len > sizeof(g_fallback_bmp)) return -KWFEX_CF_ST_OVERFLOW;
    copy_bytes(g_fallback_bmp, s->bitmap.buffer, byte_len);
    out->width = s->bitmap.width; out->rows = s->bitmap.rows; out->pitch = s->bitmap.pitch;
    out->bitmap_left = s->bitmap_left; out->bitmap_top = s->bitmap_top;
    out->pixel_mode = s->bitmap.pixel_mode; out->byte_len = byte_len;
    out->pixels = g_fallback_bmp;
    return KWFEX_CF_ST_OK;
  }

  uint32_t slot_idx = 0u, oldest = 0xffffffffu;
  for (uint32_t i = 0u; i < KTX1_CACHE_SLOTS; ++i) {
    if (!g_cache[i].valid) { slot_idx = i; break; }
    if (g_cache[i].last_use < oldest) { oldest = g_cache[i].last_use; slot_idx = i; }
  }

  const uint32_t aligned = (byte_len + 15u) & ~15u;
  if (aligned > KTX1_CACHE_POOL_BYTES - g_cache_pool_top) {
    if (byte_len <= sizeof(g_fallback_bmp)) {
      if (byte_len > 0u && s->bitmap.buffer) copy_bytes(g_fallback_bmp, s->bitmap.buffer, byte_len);
      out->width = s->bitmap.width; out->rows = s->bitmap.rows; out->pitch = s->bitmap.pitch;
      out->bitmap_left = s->bitmap_left; out->bitmap_top = s->bitmap_top;
      out->pixel_mode = s->bitmap.pixel_mode; out->byte_len = byte_len;
      out->pixels = byte_len > 0u ? g_fallback_bmp : nullptr;
      return KWFEX_CF_ST_OK;
    }
    return -KWFEX_CF_ST_OVERFLOW;
  }

  const uint32_t pool_off = g_cache_pool_top;
  if (byte_len > 0u && s->bitmap.buffer) {
    copy_bytes(g_cache_pool + pool_off, s->bitmap.buffer, byte_len);
    g_cache_pool_top += aligned;
  }
  ktx1_cache_entry_t *e = &g_cache[slot_idx];
  if (e->valid) {
    const uint32_t old_hidx = cache_hash_idx(
        e->face_handle, e->pixel_size, e->codepoint, e->mode);
    if (g_cache_hash[old_hidx] == static_cast<uint8_t>(slot_idx + 1u)) {
      g_cache_hash[old_hidx] = 0u;
    }
  }
  e->valid = 1u; e->face_handle = face_handle; e->pixel_size = pixel_size;
  e->codepoint = codepoint; e->mode = mode; e->pixel_mode = s->bitmap.pixel_mode;
  e->width = s->bitmap.width; e->rows = s->bitmap.rows; e->pitch = s->bitmap.pitch;
  e->bitmap_left = s->bitmap_left; e->bitmap_top = s->bitmap_top;
  e->byte_len = byte_len; e->pool_off = pool_off; e->last_use = g_cache_clock;
  g_cache_hash[hidx] = static_cast<uint8_t>(slot_idx + 1u);

  out->width = e->width; out->rows = e->rows; out->pitch = e->pitch;
  out->bitmap_left = e->bitmap_left; out->bitmap_top = e->bitmap_top;
  out->pixel_mode = e->pixel_mode; out->byte_len = e->byte_len;
  out->pixels = byte_len > 0u ? (g_cache_pool + pool_off) : nullptr;
  return KWFEX_CF_ST_OK;
}

#ifdef __wasm_simd128__
static inline v128_t ktx1_div255_round_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(128));
  return wasm_u16x8_shr(wasm_i16x8_add(t, wasm_u16x8_shr(t, 8)), 8);
}
static inline v128_t ktx1_blend_pair_u16x8(
    v128_t d16, v128_t fg16, v128_t a_ch, v128_t a_dst, v128_t v255, v128_t alpha_mask) {
  const v128_t inv_ch = wasm_i16x8_sub(v255, a_ch);
  const v128_t inv_dst = wasm_i16x8_sub(v255, a_dst);
  const v128_t rgb = ktx1_div255_round_u16x8(
      wasm_i16x8_add(wasm_i16x8_mul(fg16, a_ch), wasm_i16x8_mul(d16, inv_ch)));
  const v128_t a_out = wasm_i16x8_add(
      a_dst, ktx1_div255_round_u16x8(wasm_i16x8_mul(d16, inv_dst)));
  return wasm_v128_bitselect(a_out, rgb, alpha_mask);
}
#endif

static inline uint32_t ktx1_div255_round_u32(uint32_t x) {
  const uint32_t t = x + 128u;
  return (t + (t >> 8u)) >> 8u;
}

static inline uint32_t blend_px_lcd_u32(
    uint32_t dpx, uint32_t dst_fmt, uint32_t fg_r, uint32_t fg_g, uint32_t fg_b,
    uint32_t ar, uint32_t ag, uint32_t ab, uint32_t amax) {
  const uint32_t dr = (dst_fmt == KTX1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KTX1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  const uint32_t or_ = ktx1_div255_round_u32(fg_r * ar + dr * (255u - ar));
  const uint32_t og_ = ktx1_div255_round_u32(fg_g * ag + dg * (255u - ag));
  const uint32_t ob_ = ktx1_div255_round_u32(fg_b * ab + db * (255u - ab));
  const uint32_t oa_ = amax + ktx1_div255_round_u32(da * (255u - amax));
  if (dst_fmt == KTX1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

static inline uint32_t blend_px_gray_u32(
    uint32_t dpx, uint32_t dst_fmt, uint32_t fg_r, uint32_t fg_g, uint32_t fg_b, uint32_t eff_a) {
  const uint32_t inv_a = 255u - eff_a;
  const uint32_t dr = (dst_fmt == KTX1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KTX1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  const uint32_t or_ = ktx1_div255_round_u32(fg_r * eff_a + dr * inv_a);
  const uint32_t og_ = ktx1_div255_round_u32(fg_g * eff_a + dg * inv_a);
  const uint32_t ob_ = ktx1_div255_round_u32(fg_b * eff_a + db * inv_a);
  const uint32_t oa_ = eff_a + ktx1_div255_round_u32(da * inv_a);
  if (dst_fmt == KTX1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

struct ktx1_dst_pin_t {
  uint64_t dib_va;
  uint64_t va0;
  uint64_t va1;
  uint64_t off;
};

/* Composite one cached glyph DIRECTLY into guest RAM mem0 (`kwfex_guest_mem.memory`)! */
static int32_t blend_glyph_into_mem1(
    uint64_t dib_va, uint64_t dib_end, uint32_t dst_stride, uint32_t dst_fmt,
    int32_t clip_x0, int32_t clip_y0, int32_t clip_x1, int32_t clip_y1,
    uint32_t fg_argb, int32_t pen_x, int32_t pen_y, const ktx1_resolved_glyph_t *g,
    uint32_t *out_pixels_hit, ktx1_dst_pin_t *pin) {
  if (g->width == 0u || g->rows == 0u || !g->pixels) return KWFEX_CF_ST_OK;
  const uint32_t fg_a = (fg_argb >> 24u) & 0xffu;
  const uint32_t fg_r = (fg_argb >> 16u) & 0xffu;
  const uint32_t fg_g = (fg_argb >> 8u) & 0xffu;
  const uint32_t fg_b = fg_argb & 0xffu;
  if (fg_a == 0u) return KWFEX_CF_ST_OK;

  const int is_lcd = (g->pixel_mode == FT_PIXEL_MODE_LCD);
  const uint32_t px_w = is_lcd ? (g->width / 3u) : g->width;
  const int32_t gx0 = pen_x + g->bitmap_left;
  const int32_t gy0 = pen_y - g->bitmap_top;
  const uint32_t abs_pitch = g->pitch < 0 ? static_cast<uint32_t>(-g->pitch) : static_cast<uint32_t>(g->pitch);

  const int32_t y_lo = gy0 < clip_y0 ? clip_y0 : gy0;
  const int32_t y_hi = (gy0 + static_cast<int32_t>(g->rows)) > clip_y1 ? clip_y1 : (gy0 + static_cast<int32_t>(g->rows));
  const int32_t x_lo = gx0 < clip_x0 ? clip_x0 : gx0;
  const int32_t x_hi = (gx0 + static_cast<int32_t>(px_w)) > clip_x1 ? clip_x1 : (gx0 + static_cast<int32_t>(px_w));
  if (x_lo >= x_hi || y_lo >= y_hi) return KWFEX_CF_ST_OK;

#ifdef __wasm_simd128__
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t a_mask = wasm_i16x8_make(0, 0, 0, -1, 0, 0, 0, -1);
  const int16_t c0 = static_cast<int16_t>((dst_fmt == KTX1_FMT_BGRA) ? fg_b : fg_r);
  const int16_t c2 = static_cast<int16_t>((dst_fmt == KTX1_FMT_BGRA) ? fg_r : fg_b);
  const v128_t fg16 = wasm_i16x8_make(c0, static_cast<int16_t>(fg_g), c2, 0, c0, static_cast<int16_t>(fg_g), c2, 0);
#endif

  const uint32_t span_w = static_cast<uint32_t>(x_hi - x_lo);
  const uint32_t span_bytes = span_w * 4u;
  uint32_t pixels_hit = 0u;
  if (pin->dib_va != dib_va) {
    pin->dib_va = dib_va;
    pin->va0 = 0u;
    pin->va1 = 0u;
    pin->off = 0u;
  }
  uint64_t dw_va0 = pin->va0, dw_va1 = pin->va1, dw_off = pin->off;
  const int full_fga = (fg_a == 255u);
#ifdef __wasm_simd128__
  const v128_t sw_lo = wasm_i8x16_make(0, -1, 0, -1, 0, -1, 0, -1, 1, -1, 1, -1, 1, -1, 1, -1);
  const v128_t sw_hi = wasm_i8x16_make(2, -1, 2, -1, 2, -1, 2, -1, 3, -1, 3, -1, 3, -1, 3, -1);
#endif

  /* Stage AK: pinned dst MRU window persists across all glyphs & runs sharing a DIB. */
  for (int32_t dy = y_lo; dy < y_hi; ++dy) {
    const uint32_t src_r = static_cast<uint32_t>(dy - gy0);
    const uint8_t *srow = g->pitch >= 0
        ? (g->pixels + src_r * abs_pitch)
        : (g->pixels + (g->rows - 1u - src_r) * abs_pitch);
    const uint64_t rva = dib_va + static_cast<uint64_t>(static_cast<uint32_t>(dy)) * dst_stride
                       + static_cast<uint64_t>(static_cast<uint32_t>(x_lo)) * 4u;
    uint64_t doff = 0u;
    int32_t drc = 0;
    if (rva >= dw_va0 && rva < dw_va1 && static_cast<uint64_t>(span_bytes) <= (dw_va1 - rva)) {
      doff = dw_off + (rva - dw_va0);
    } else {
      drc = dst_span_slice(rva, span_bytes, dib_end, &doff);
      if (drc < 0 && drc != KTX1_MEM1_SPLIT_SLICE) return drc;
      if (drc == 0 && g_dst_mru[0].epoch == g_dst_epoch) {
        dw_va0 = g_dst_mru[0].va0;
        dw_va1 = g_dst_mru[0].va1;
        dw_off = g_dst_mru[0].off;
        pin->va0 = dw_va0;
        pin->va1 = dw_va1;
        pin->off = dw_off;
      }
    }

    if (drc == 0) {
      int32_t dx = x_lo;
#ifdef __wasm_simd128__
      if (is_lcd) {
        for (; dx + 4 <= x_hi; dx += 4) {
          const uint8_t *sp = srow + static_cast<uint32_t>(dx - gx0) * 3u;
          const uint32_t ar0 = full_fga ? sp[0]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[0])  * fg_a);
          const uint32_t ag0 = full_fga ? sp[1]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[1])  * fg_a);
          const uint32_t ab0 = full_fga ? sp[2]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[2])  * fg_a);
          const uint32_t ar1 = full_fga ? sp[3]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[3])  * fg_a);
          const uint32_t ag1 = full_fga ? sp[4]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[4])  * fg_a);
          const uint32_t ab1 = full_fga ? sp[5]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[5])  * fg_a);
          const uint32_t ar2 = full_fga ? sp[6]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[6])  * fg_a);
          const uint32_t ag2 = full_fga ? sp[7]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[7])  * fg_a);
          const uint32_t ab2 = full_fga ? sp[8]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[8])  * fg_a);
          const uint32_t ar3 = full_fga ? sp[9]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[9])  * fg_a);
          const uint32_t ag3 = full_fga ? sp[10] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[10]) * fg_a);
          const uint32_t ab3 = full_fga ? sp[11] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[11]) * fg_a);
          const uint32_t am0 = ar0 > ag0 ? (ar0 > ab0 ? ar0 : ab0) : (ag0 > ab0 ? ag0 : ab0);
          const uint32_t am1 = ar1 > ag1 ? (ar1 > ab1 ? ar1 : ab1) : (ag1 > ab1 ? ag1 : ab1);
          const uint32_t am2 = ar2 > ag2 ? (ar2 > ab2 ? ar2 : ab2) : (ag2 > ab2 ? ag2 : ab2);
          const uint32_t am3 = ar3 > ag3 ? (ar3 > ab3 ? ar3 : ab3) : (ag3 > ab3 ? ag3 : ab3);
          if ((am0 | am1 | am2 | am3) == 0u) continue;
          pixels_hit += (am0 != 0u) + (am1 != 0u) + (am2 != 0u) + (am3 != 0u);
          const uint64_t poff = doff + static_cast<uint64_t>(static_cast<uint32_t>(dx - x_lo)) * 4u;
          const v128_t dv = m1_load_v128(poff);
          const v128_t ch_lo = (dst_fmt == KTX1_FMT_BGRA)
              ? wasm_i16x8_make(ab0, ag0, ar0, 0, ab1, ag1, ar1, 0)
              : wasm_i16x8_make(ar0, ag0, ab0, 0, ar1, ag1, ab1, 0);
          const v128_t ch_hi = (dst_fmt == KTX1_FMT_BGRA)
              ? wasm_i16x8_make(ab2, ag2, ar2, 0, ab3, ag3, ar3, 0)
              : wasm_i16x8_make(ar2, ag2, ab2, 0, ar3, ag3, ab3, 0);
          const v128_t da_lo = wasm_i16x8_make(0, 0, 0, am0, 0, 0, 0, am1);
          const v128_t da_hi = wasm_i16x8_make(0, 0, 0, am2, 0, 0, 0, am3);
          const v128_t lo = ktx1_blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), fg16, ch_lo, da_lo, v255, a_mask);
          const v128_t hi = ktx1_blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), fg16, ch_hi, da_hi, v255, a_mask);
          m1_store_v128(poff, wasm_u8x16_narrow_i16x8(lo, hi));
        }
      } else {
        for (; dx + 4 <= x_hi; dx += 4) {
          const uint8_t *sp = srow + static_cast<uint32_t>(dx - gx0);
          if ((static_cast<uint32_t>(sp[0]) | sp[1] | sp[2] | sp[3]) == 0u) continue;
          const uint32_t ea0 = full_fga ? sp[0] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[0]) * fg_a);
          const uint32_t ea1 = full_fga ? sp[1] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[1]) * fg_a);
          const uint32_t ea2 = full_fga ? sp[2] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[2]) * fg_a);
          const uint32_t ea3 = full_fga ? sp[3] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[3]) * fg_a);
          if ((ea0 | ea1 | ea2 | ea3) == 0u) continue;
          pixels_hit += (ea0 != 0u) + (ea1 != 0u) + (ea2 != 0u) + (ea3 != 0u);
          const uint64_t poff = doff + static_cast<uint64_t>(static_cast<uint32_t>(dx - x_lo)) * 4u;
          const v128_t dv = m1_load_v128(poff);
          const v128_t ev = wasm_i32x4_splat(static_cast<int32_t>(ea0 | (ea1 << 8u) | (ea2 << 16u) | (ea3 << 24u)));
          const v128_t a_lo = wasm_i8x16_swizzle(ev, sw_lo);
          const v128_t a_hi = wasm_i8x16_swizzle(ev, sw_hi);
          const v128_t lo = ktx1_blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), fg16, a_lo, a_lo, v255, a_mask);
          const v128_t hi = ktx1_blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), fg16, a_hi, a_hi, v255, a_mask);
          m1_store_v128(poff, wasm_u8x16_narrow_i16x8(lo, hi));
        }
      }
#endif
      for (; dx < x_hi; ++dx) {
        const uint32_t sc = static_cast<uint32_t>(dx - gx0);
        const uint64_t poff = doff + static_cast<uint64_t>(static_cast<uint32_t>(dx - x_lo)) * 4u;
        if (is_lcd) {
          const uint32_t ar = full_fga ? srow[sc * 3u + 0u] : ktx1_div255_round_u32(static_cast<uint32_t>(srow[sc * 3u + 0u]) * fg_a);
          const uint32_t ag = full_fga ? srow[sc * 3u + 1u] : ktx1_div255_round_u32(static_cast<uint32_t>(srow[sc * 3u + 1u]) * fg_a);
          const uint32_t ab = full_fga ? srow[sc * 3u + 2u] : ktx1_div255_round_u32(static_cast<uint32_t>(srow[sc * 3u + 2u]) * fg_a);
          const uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
          if (amax == 0u) continue;
          m1_store_u32(poff, blend_px_lcd_u32(m1_load_u32(poff), dst_fmt, fg_r, fg_g, fg_b, ar, ag, ab, amax));
          pixels_hit++;
        } else {
          const uint8_t cov = srow[sc];
          if (cov == 0u) continue;
          const uint32_t eff_a = full_fga ? cov : ktx1_div255_round_u32(static_cast<uint32_t>(cov) * fg_a);
          if (eff_a == 0u) continue;
          m1_store_u32(poff, blend_px_gray_u32(m1_load_u32(poff), dst_fmt, fg_r, fg_g, fg_b, eff_a));
          pixels_hit++;
        }
      }
    } else {
      /* Fragmented 4 KiB PFN split-row fallback via private g_row_buf (zero-JS memory.copy!). */
      int32_t rc = g_read_all(rva, g_row_buf, span_bytes);
      if (rc != 0) return rc;
      uint32_t *dw = reinterpret_cast<uint32_t *>(g_row_buf);
      uint32_t row_hit = 0u;
      int32_t dx = x_lo;
#ifdef __wasm_simd128__
      if (is_lcd) {
        for (; dx + 4 <= x_hi; dx += 4) {
          const uint8_t *sp = srow + static_cast<uint32_t>(dx - gx0) * 3u;
          const uint32_t ar0 = full_fga ? sp[0]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[0])  * fg_a);
          const uint32_t ag0 = full_fga ? sp[1]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[1])  * fg_a);
          const uint32_t ab0 = full_fga ? sp[2]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[2])  * fg_a);
          const uint32_t ar1 = full_fga ? sp[3]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[3])  * fg_a);
          const uint32_t ag1 = full_fga ? sp[4]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[4])  * fg_a);
          const uint32_t ab1 = full_fga ? sp[5]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[5])  * fg_a);
          const uint32_t ar2 = full_fga ? sp[6]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[6])  * fg_a);
          const uint32_t ag2 = full_fga ? sp[7]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[7])  * fg_a);
          const uint32_t ab2 = full_fga ? sp[8]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[8])  * fg_a);
          const uint32_t ar3 = full_fga ? sp[9]  : ktx1_div255_round_u32(static_cast<uint32_t>(sp[9])  * fg_a);
          const uint32_t ag3 = full_fga ? sp[10] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[10]) * fg_a);
          const uint32_t ab3 = full_fga ? sp[11] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[11]) * fg_a);
          const uint32_t am0 = ar0 > ag0 ? (ar0 > ab0 ? ar0 : ab0) : (ag0 > ab0 ? ag0 : ab0);
          const uint32_t am1 = ar1 > ag1 ? (ar1 > ab1 ? ar1 : ab1) : (ag1 > ab1 ? ag1 : ab1);
          const uint32_t am2 = ar2 > ag2 ? (ar2 > ab2 ? ar2 : ab2) : (ag2 > ab2 ? ag2 : ab2);
          const uint32_t am3 = ar3 > ag3 ? (ar3 > ab3 ? ar3 : ab3) : (ag3 > ab3 ? ag3 : ab3);
          if ((am0 | am1 | am2 | am3) == 0u) continue;
          row_hit += (am0 != 0u) + (am1 != 0u) + (am2 != 0u) + (am3 != 0u);
          const uint32_t di = static_cast<uint32_t>(dx - x_lo);
          const v128_t dv = wasm_v128_load(g_row_buf + di * 4u);
          const v128_t ch_lo = (dst_fmt == KTX1_FMT_BGRA)
              ? wasm_i16x8_make(ab0, ag0, ar0, 0, ab1, ag1, ar1, 0)
              : wasm_i16x8_make(ar0, ag0, ab0, 0, ar1, ag1, ab1, 0);
          const v128_t ch_hi = (dst_fmt == KTX1_FMT_BGRA)
              ? wasm_i16x8_make(ab2, ag2, ar2, 0, ab3, ag3, ar3, 0)
              : wasm_i16x8_make(ar2, ag2, ab2, 0, ar3, ag3, ab3, 0);
          const v128_t da_lo = wasm_i16x8_make(0, 0, 0, am0, 0, 0, 0, am1);
          const v128_t da_hi = wasm_i16x8_make(0, 0, 0, am2, 0, 0, 0, am3);
          const v128_t lo = ktx1_blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), fg16, ch_lo, da_lo, v255, a_mask);
          const v128_t hi = ktx1_blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), fg16, ch_hi, da_hi, v255, a_mask);
          wasm_v128_store(g_row_buf + di * 4u, wasm_u8x16_narrow_i16x8(lo, hi));
        }
      } else {
        for (; dx + 4 <= x_hi; dx += 4) {
          const uint8_t *sp = srow + static_cast<uint32_t>(dx - gx0);
          if ((static_cast<uint32_t>(sp[0]) | sp[1] | sp[2] | sp[3]) == 0u) continue;
          const uint32_t ea0 = full_fga ? sp[0] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[0]) * fg_a);
          const uint32_t ea1 = full_fga ? sp[1] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[1]) * fg_a);
          const uint32_t ea2 = full_fga ? sp[2] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[2]) * fg_a);
          const uint32_t ea3 = full_fga ? sp[3] : ktx1_div255_round_u32(static_cast<uint32_t>(sp[3]) * fg_a);
          if ((ea0 | ea1 | ea2 | ea3) == 0u) continue;
          row_hit += (ea0 != 0u) + (ea1 != 0u) + (ea2 != 0u) + (ea3 != 0u);
          const uint32_t di = static_cast<uint32_t>(dx - x_lo);
          const v128_t dv = wasm_v128_load(g_row_buf + di * 4u);
          const v128_t ev = wasm_i32x4_splat(static_cast<int32_t>(ea0 | (ea1 << 8u) | (ea2 << 16u) | (ea3 << 24u)));
          const v128_t a_lo = wasm_i8x16_swizzle(ev, sw_lo);
          const v128_t a_hi = wasm_i8x16_swizzle(ev, sw_hi);
          const v128_t lo = ktx1_blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), fg16, a_lo, a_lo, v255, a_mask);
          const v128_t hi = ktx1_blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), fg16, a_hi, a_hi, v255, a_mask);
          wasm_v128_store(g_row_buf + di * 4u, wasm_u8x16_narrow_i16x8(lo, hi));
        }
      }
#endif
      for (; dx < x_hi; ++dx) {
        const uint32_t sc = static_cast<uint32_t>(dx - gx0);
        const uint32_t di = static_cast<uint32_t>(dx - x_lo);
        if (is_lcd) {
          const uint32_t ar = full_fga ? srow[sc * 3u + 0u] : ktx1_div255_round_u32(static_cast<uint32_t>(srow[sc * 3u + 0u]) * fg_a);
          const uint32_t ag = full_fga ? srow[sc * 3u + 1u] : ktx1_div255_round_u32(static_cast<uint32_t>(srow[sc * 3u + 1u]) * fg_a);
          const uint32_t ab = full_fga ? srow[sc * 3u + 2u] : ktx1_div255_round_u32(static_cast<uint32_t>(srow[sc * 3u + 2u]) * fg_a);
          const uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
          if (amax == 0u) continue;
          dw[di] = blend_px_lcd_u32(dw[di], dst_fmt, fg_r, fg_g, fg_b, ar, ag, ab, amax);
          row_hit++;
        } else {
          const uint8_t cov = srow[sc];
          if (cov == 0u) continue;
          const uint32_t eff_a = full_fga ? cov : ktx1_div255_round_u32(static_cast<uint32_t>(cov) * fg_a);
          if (eff_a == 0u) continue;
          dw[di] = blend_px_gray_u32(dw[di], dst_fmt, fg_r, fg_g, fg_b, eff_a);
          row_hit++;
        }
      }
      pixels_hit += row_hit;
      if (row_hit != 0u) {
        rc = g_write_all(rva, g_row_buf, span_bytes);
        if (rc != 0) return rc;
      }
    }
  }
  *out_pixels_hit += pixels_hit;
  return KWFEX_CF_ST_OK;
}

extern "C" uint32_t ktx1_ptr_size(void) { return static_cast<uint32_t>(sizeof(void *)); }
extern "C" uint32_t ktx1_long_size(void) { return static_cast<uint32_t>(sizeof(long)); }
extern "C" uint32_t ktx1_cache_hits(void) { return g_cache_hits_total; }
extern "C" uint32_t ktx1_cache_misses(void) { return g_cache_misses_total; }
extern "C" uint32_t ktx1_priv_allocs(void) { return kwfex_ft_priv_alloc_count(); }
extern "C" uint32_t ktx1_priv_frees(void) { return kwfex_ft_priv_free_count(); }
extern "C" void ktx1_reset_cache(void) { ensure_init(); cache_reset_internal(); g_cache_hits_total = 0u; g_cache_misses_total = 0u; }

extern "C" int32_t ktx1_init(void) {
  ensure_init();
  if (!g_ft_lib) {
    if (FT_New_Library(&g_ft_mem, &g_ft_lib) != 0) return -20;
    FT_Add_Default_Modules(g_ft_lib);
  }
  return KWFEX_CF_ST_OK;
}

extern "C" int32_t ktx1_load_font_mem(uint64_t font_va, uint32_t font_size, uint64_t out_handle_va) {
  ensure_init();
  if (!g_ft_lib) {
    const int32_t irc = ktx1_init();
    if (irc != 0) return irc;
  }
  if (font_size == 0u || font_size > KTX1_MAX_FONT_SIZE) return -KWFEX_CF_ST_OVERFLOW;
  int32_t rc = 0;
  if ((rc = dtlb_preflight_r(font_va, font_size)) != 0) return rc;
  if ((rc = dtlb_preflight_w(out_handle_va, 8u)) != 0) return rc;

  uint32_t slot = KTX1_MAX_FACES;
  for (uint32_t i = 0u; i < KTX1_MAX_FACES; ++i) {
    if (!g_faces[i].used) { slot = i; break; }
  }
  if (slot == KTX1_MAX_FACES) return -KWFEX_CF_ST_OVERFLOW;

  uint8_t *buf = static_cast<uint8_t *>(kwfex_ft_priv_alloc(font_size));
  if (!buf) return -KWFEX_CF_ST_OVERFLOW;
  if ((rc = g_read_all(font_va, buf, font_size)) != 0) {
    kwfex_ft_priv_free(buf);
    return rc;
  }

  FT_Face face = nullptr;
  const FT_Error ferr = FT_New_Memory_Face(g_ft_lib, buf, static_cast<FT_Long>(font_size), 0, &face);
  if (ferr != 0 || !face) {
    kwfex_ft_priv_free(buf);
    return -30 - static_cast<int32_t>(ferr);
  }

  const uint32_t gen = g_next_gen++;
  if (g_next_gen == 0u) g_next_gen = 1u;
  g_faces[slot].used = 1u; g_faces[slot].gen = gen;
  g_faces[slot].face = face; g_faces[slot].font_size = font_size;
  g_faces[slot].last_pixel_size = 0u; g_faces[slot].font_buf = buf;

  const uint64_t handle = (static_cast<uint64_t>(gen) << 32u) | static_cast<uint64_t>(slot + 1u);
  return g_write_all(out_handle_va, &handle, 8u);
}

extern "C" int32_t ktx1_done_face(uint64_t face_handle) {
  ensure_init();
  ktx1_face_slot_t *fs = resolve_face(face_handle);
  if (!fs) return -KWFEX_CF_ST_PROT;
  FT_Done_Face(fs->face);
  kwfex_ft_priv_free(fs->font_buf);
  zero_bytes(fs, sizeof(*fs));
  return KWFEX_CF_ST_OK;
}

static int32_t validate_and_preflight_run(
    const ktx1_text_run_req_v1 *req, uint64_t req_va, ktx1_face_slot_t **out_fs,
    uint64_t *pf_dib_va, uint64_t *pf_dib_bytes) {
  if (req->magic != KTX1_MAGIC || req->version != KTX1_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req->item_count == 0u || req->item_count > KTX1_MAX_ITEMS) return -KWFEX_CF_ST_BAD_ARG;
  if (req->pixel_size == 0u || req->pixel_size > 128u) return -KWFEX_CF_ST_BAD_ARG;
  if (req->dst_fmt > KTX1_FMT_RGBA) return -KWFEX_CF_ST_BAD_ARG;
  if (req->dst_width == 0u || req->dst_width > KTX1_MAX_DIB_W ||
      req->dst_height == 0u || req->dst_height > KTX1_MAX_DIB_H ||
      req->dst_stride < req->dst_width * 4u) return -KWFEX_CF_ST_BAD_ARG;
  const uint64_t dib_bytes = static_cast<uint64_t>(req->dst_stride) * static_cast<uint64_t>(req->dst_height);
  if (dib_bytes > KTX1_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  const uint64_t items_bytes = static_cast<uint64_t>(req->item_count) * sizeof(ktx1_glyph_item_v1);
  if (ranges_overlap(req->items_va, items_bytes, req->dst_dib_va, dib_bytes)) return -KWFEX_CF_ST_OVERLAP;

  ktx1_face_slot_t *fs = resolve_face(req->face_handle);
  if (!fs) return -KWFEX_CF_ST_PROT;

  int32_t rc = 0;
  if ((rc = dtlb_preflight_w(req_va + offsetof(ktx1_text_run_req_v1, out_glyphs_drawn), 16u)) != 0) return rc;
  if ((rc = dtlb_preflight_r(req->items_va, items_bytes)) != 0) return rc;
  if (!pf_dib_va || *pf_dib_va != req->dst_dib_va || *pf_dib_bytes != dib_bytes) {
    const int32_t rw_rc = kwfex_dtlb_preflight_rw_span(&g_dtlb, req->dst_dib_va, dib_bytes);
    if (rw_rc < 0) return rw_rc;
    if (rw_rc != 1) {
      /* Write-first preflight (Stage AA): resolves COW + mapping in 1 fault/page. */
      if ((rc = dtlb_preflight_w(req->dst_dib_va, dib_bytes)) != 0) return rc;
      if ((rc = dtlb_preflight_r(req->dst_dib_va, dib_bytes)) != 0) return rc;
    }
    if (pf_dib_va) {
      *pf_dib_va = req->dst_dib_va;
      *pf_dib_bytes = dib_bytes;
    }
  }
  *out_fs = fs;
  return KWFEX_CF_ST_OK;
}

static int32_t execute_validated_run_mem1(
    const ktx1_text_run_req_v1 *req, uint64_t req_va, ktx1_face_slot_t *fs,
    uint32_t *sum_glyphs, uint32_t *sum_hits, uint32_t *sum_misses, ktx1_dst_pin_t *pin) {
  const uint64_t items_bytes = static_cast<uint64_t>(req->item_count) * sizeof(ktx1_glyph_item_v1);
  int32_t rc = 0;
  if ((rc = g_read_all(req->items_va, g_items, static_cast<uint32_t>(items_bytes))) != 0) return rc;

  const uint64_t dib_bytes = static_cast<uint64_t>(req->dst_stride) * static_cast<uint64_t>(req->dst_height);
  const uint64_t dib_end = req->dst_dib_va + dib_bytes;
  /* Caller (ktx1_render_text_run / ktx1_render_runs_batch_v1) resets g_dst_epoch
   * once per hypercall entry; update only g_dst_base_va per inner batch run! */
  g_dst_base_va = req->dst_dib_va;

  const int32_t cx0 = req->clip_x0 < 0 ? 0 : req->clip_x0;
  const int32_t cy0 = req->clip_y0 < 0 ? 0 : req->clip_y0;
  const int32_t cx1 = req->clip_x1 > static_cast<int32_t>(req->dst_width) ? static_cast<int32_t>(req->dst_width) : req->clip_x1;
  const int32_t cy1 = req->clip_y1 > static_cast<int32_t>(req->dst_height) ? static_cast<int32_t>(req->dst_height) : req->clip_y1;

  uint32_t run_hits = 0u, run_misses = 0u, glyphs_drawn = 0u, pixels_hit = 0u;
  const uint32_t mode = (req->flags & KTX1_FLAG_LCD_RGB) ? KTX1_FLAG_LCD_RGB : KTX1_FLAG_GRAY;

  for (uint32_t i = 0u; i < req->item_count; ++i) {
    if ((rc = cache_lookup_or_raster(
             req->face_handle, fs, req->pixel_size, g_items[i].codepoint, mode,
             &g_resolved[i], &run_hits, &run_misses)) != 0) {
      return rc;
    }
    if (g_resolved[i].width > 0u && g_resolved[i].rows > 0u) glyphs_drawn++;
  }

  if (cx0 < cx1 && cy0 < cy1) {
    for (uint32_t i = 0u; i < req->item_count; ++i) {
      if ((rc = blend_glyph_into_mem1(
               req->dst_dib_va, dib_end, req->dst_stride, req->dst_fmt,
               cx0, cy0, cx1, cy1, req->fg_argb,
               g_items[i].pen_x, g_items[i].pen_y, &g_resolved[i], &pixels_hit, pin)) != 0) {
        return rc;
      }
    }
  }

  const uint32_t out_stats[4] = { glyphs_drawn, run_hits, run_misses, pixels_hit };
  if ((rc = g_write_all(req_va + offsetof(ktx1_text_run_req_v1, out_glyphs_drawn), out_stats, 16u)) != 0) {
    return rc;
  }
  if (sum_glyphs) *sum_glyphs += glyphs_drawn;
  if (sum_hits)   *sum_hits   += run_hits;
  if (sum_misses) *sum_misses += run_misses;
  return KWFEX_CF_ST_OK;
}

extern "C" int32_t ktx1_render_text_run(uint64_t req_va) {
  ensure_init();
  (void)kwfex_dtlb_check_gen(&g_dtlb);
  int32_t rc = 0;
  if ((rc = dtlb_preflight_r(req_va, sizeof(ktx1_text_run_req_v1))) != 0) return rc;
  ktx1_text_run_req_v1 req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;
  ktx1_face_slot_t *fs = nullptr;
  if ((rc = validate_and_preflight_run(&req, req_va, &fs, nullptr, nullptr)) != 0) return rc;
  reset_dst_win(req.dst_dib_va);
  ktx1_dst_pin_t pin = { ~0ull, 0u, 0u, 0u };
  return execute_validated_run_mem1(&req, req_va, fs, nullptr, nullptr, nullptr, &pin);
}

extern "C" int32_t ktx1_render_runs_batch_v1(uint64_t batch_req_va) {
  ensure_init();
  (void)kwfex_dtlb_check_gen(&g_dtlb);
  int32_t rc = 0;
  if ((rc = dtlb_preflight_r(batch_req_va, sizeof(ktx1_runs_batch_req_v1))) != 0) return rc;
  if ((rc = dtlb_preflight_w(batch_req_va + offsetof(ktx1_runs_batch_req_v1, out_runs_drawn), 20u)) != 0) return rc;

  ktx1_runs_batch_req_v1 breq;
  if ((rc = g_read_all(batch_req_va, &breq, sizeof(breq))) != 0) return rc;
  if (breq.magic != KTX1_BATCH_MAGIC || breq.version != KTX1_VERSION ||
      breq.count == 0u || breq.count > KTX1_MAX_BATCH) {
    rc = -KWFEX_CF_ST_BAD_ARG;
    g_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, status_out), &rc, 4u);
    return rc;
  }

  const uint64_t runs_bytes = static_cast<uint64_t>(breq.count) * sizeof(ktx1_text_run_req_v1);
  if ((rc = dtlb_preflight_r(breq.runs_va, runs_bytes)) != 0 ||
      (rc = g_read_all(breq.runs_va, g_batch_runs, static_cast<uint32_t>(runs_bytes))) != 0) {
    g_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, status_out), &rc, 4u);
    return rc;
  }

  ktx1_face_slot_t *faces[KTX1_MAX_BATCH];
  /* Phase 1: Validate & preflight ALL runs BEFORE mutating run #0!
   * Stage AK: dedup shared (dst_dib_va, dib_bytes) preflight scans across batch runs. */
  uint64_t pf_dib_va = ~0ull, pf_dib_bytes = 0u;
  for (uint32_t i = 0u; i < breq.count; ++i) {
    const uint64_t rva = breq.runs_va + static_cast<uint64_t>(i) * sizeof(ktx1_text_run_req_v1);
    if ((rc = validate_and_preflight_run(&g_batch_runs[i], rva, &faces[i], &pf_dib_va, &pf_dib_bytes)) != 0) {
      g_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, status_out), &rc, 4u);
      return rc;
    }
  }

  /* Phase 2: Render ALL validated runs directly into guest RAM mem0!
   * Bump g_dst_epoch ONCE per batch hypercall so multi-line runs sharing a DIB
   * reuse the 1024-slot 4 KiB VPN cache across all lines (zero cross-call stale tags). */
  reset_dst_win(g_batch_runs[0].dst_dib_va);
  ktx1_dst_pin_t pin = { ~0ull, 0u, 0u, 0u };
  uint32_t sum_glyphs = 0u, sum_hits = 0u, sum_misses = 0u;
  for (uint32_t i = 0u; i < breq.count; ++i) {
    const uint64_t rva = breq.runs_va + static_cast<uint64_t>(i) * sizeof(ktx1_text_run_req_v1);
    if ((rc = execute_validated_run_mem1(&g_batch_runs[i], rva, faces[i], &sum_glyphs, &sum_hits, &sum_misses, &pin)) != 0) {
      g_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, status_out), &rc, 4u);
      return rc;
    }
  }

  const uint32_t out_stats[5] = { breq.count, sum_glyphs, sum_hits, sum_misses, 0u };
  return g_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, out_runs_drawn), out_stats, 20u);
}
