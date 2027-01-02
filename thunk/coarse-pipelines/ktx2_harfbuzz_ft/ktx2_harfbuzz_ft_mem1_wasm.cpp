/* SPDX-License-Identifier: MIT
 *
 * KTX2-MEM1 — Whole-Library Zero-Copy mem1 FreeType 2.13.3 + HarfBuzz 10.1.0
 * Transparent Shared-Object Paragraph Shaping & Rasterization (wasm64 LP64).
 *
 * Exact 5 imports after patch_mem1.mjs:
 *   1. kwfex_guest_mem.memory  (memory64, min=0, non-shared -> memidx 0)
 *   2. kwfex_guestva_raw.{preflight_read_span,preflight_write_span,
 *                         page_slice_read_span,page_slice_write_span}
 *
 * Key engineering invariants:
 *   - 1024-slot 4 KiB VPN-indexed direct-mapped write cache + 2-slot MRU
 *     (ZERO va >> 16 thrashing on scattered demand-paged Linux 4 KiB PFNs!).
 *   - Real upstream HarfBuzz 10.1.0 hb_shape() (hb_ot_font GPOS/GSUB kerning
 *     + ligatures + mark attachment) + real upstream FreeType 2.13.3 glyph
 *     rasterizer + SIMD128 alpha-blend directly into guest mem0.
 *   - ZERO copy_b2p / copy_p2b calls. ZERO env.* / wasi_* imports.
 *   - Strict atomic whole-request preflight (COW_RO=-5, CODE_PAGE=-6,
 *     UNMAPPED=-1, OVERLAP=-7 -> 0 bytes mutated!).
 *   - Published ktx2_shaped_glyph_t & ktx2_glyph_desc_t use fixed LP64 layout
 *     with reserved_zero=0 and CRC-32 (0 private-memory pointer leaks!).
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
#include FT_OUTLINE_H

#include <hb.h>
#include <hb-ot.h>

#include "ktx2_contract_v1.h"
#include "ktx2_core_math.h"
#include "ktx2_inline_dtlb.h"

#define KTX2_MEM1_SPLIT_SLICE  (-99)
#define KTX2_MAX_SLICE_BYTES   KTX2_DTLB_MAX_SLICE /* 256 KiB (64p coalesced DTLB span) */
#define KTX2_DST_WIN_SLOTS     1024u /* 4 MiB zero-conflict 4 KiB VPN cache */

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

static constexpr uint32_t KTX2_MAX_FACES = 64u;
struct ktx2_face_slot_t {
  uint32_t   used;
  uint32_t   gen;
  uint64_t   last_use;
  FT_Face    ft_face;
  hb_blob_t *hb_blob;
  hb_face_t *hb_face;
  hb_font_t *hb_font;
  uint32_t   hb_pixel_size;
  uint32_t   ft_pixel_size;
  uint32_t   last_glyph_valid;
  uint32_t   last_glyph_px;
  uint32_t   last_glyph_gid;
  uint32_t   last_glyph_mode;
  uint32_t   font_size;
  uint8_t   *font_buf;
  uint8_t    ascii_cmap_ready;
  uint16_t   ascii_gid[96]; /* lazy 0x20..0x7F cmap LUT (192 B/face) */
};

static inline uint32_t lookup_char_index(ktx2_face_slot_t *fs, uint32_t cp) {
  if (cp >= 0x20u && cp < 0x80u) {
    if (__builtin_expect(!fs->ascii_cmap_ready, 0)) {
      for (uint32_t k = 0u; k < 96u; ++k) {
        fs->ascii_gid[k] = static_cast<uint16_t>(
            FT_Get_Char_Index(fs->ft_face, static_cast<FT_ULong>(0x20u + k)));
      }
      fs->ascii_cmap_ready = 1u;
    }
    return static_cast<uint32_t>(fs->ascii_gid[cp - 0x20u]);
  }
  return static_cast<uint32_t>(FT_Get_Char_Index(fs->ft_face, static_cast<FT_ULong>(cp)));
}

static FT_MemoryRec_    g_ft_mem;
static FT_Library       g_ft_lib = nullptr;
static hb_buffer_t     *g_hb_buf = nullptr;
static ktx2_face_slot_t g_faces[KTX2_MAX_FACES];
static uint32_t         g_next_gen = 1u;
static uint64_t         g_face_clock = 0u;
static uint64_t         g_last_face_handle = 0u;
static ktx2_face_slot_t *g_last_face_ptr = nullptr;
static uint32_t         g_free_face_hint = 0u;
static uint32_t         g_init_done = 0u;

/* Stage E: Resident 512-slot glyph-bitmap cache (1 MiB pool, 16-slot probe window)
 * keyed by exact (face_handle, pixel_size, glyph_id, mode). */
static constexpr uint32_t KTX2_CACHE_SLOTS = 512u;
static constexpr uint32_t KTX2_CACHE_PROBE = 16u;
static constexpr uint32_t KTX2_CACHE_POOL_BYTES = 1024u * 1024u;
struct ktx2_cache_entry_t {
  uint32_t valid;
  uint64_t face_handle;
  uint32_t pixel_size;
  uint32_t glyph_id;
  uint32_t mode;
  uint32_t pixel_mode;
  uint32_t width;
  uint32_t rows;
  int32_t  pitch;
  int32_t  bitmap_left;
  int32_t  bitmap_top;
  uint32_t byte_len;
  uint32_t bitmap_crc32;
  int32_t  advance_x_26_6;
  uint32_t pool_off;
  uint32_t last_use;
};

static ktx2_cache_entry_t g_cache[KTX2_CACHE_SLOTS];
static uint8_t  g_cache_pool[KTX2_CACHE_POOL_BYTES] __attribute__((aligned(16)));
static uint32_t g_cache_pool_top = 0u;
static uint32_t g_cache_clock = 0u;
static uint32_t g_cache_hits_total = 0u;
static uint32_t g_cache_misses_total = 0u;

/* Stage E: Bounded collision-verified persistent HarfBuzz shaping cache (256 slots:
 * 128 sets x 2 ways). Hash is ONLY a lookup index; every hit compares ALL metadata
 * fields AND the full input text byte-for-byte (ZERO stale hits even under 100% collision!). */
static constexpr uint32_t KTX2_SHAPE_SETS = 128u;
static constexpr uint32_t KTX2_SHAPE_WAYS = 2u;
static constexpr uint32_t KTX2_SHAPE_SLOTS = KTX2_SHAPE_SETS * KTX2_SHAPE_WAYS;
static constexpr uint32_t KTX2_SHAPE_TEXT_POOL_BYTES = 32u * 1024u;
static constexpr uint32_t KTX2_SHAPE_GLYPH_POOL_LEN = 12288u;
static constexpr uint32_t KTX2_SHAPE_MAX_ITEM_BYTES = 512u;

struct ktx2_shape_glyph_rec_t {
  uint32_t glyph_id;
  uint32_t cluster;
  int32_t  x_advance;
  int32_t  y_advance;
  int32_t  x_offset;
  int32_t  y_offset;
};

struct ktx2_shape_entry_t {
  uint32_t valid;
  uint32_t hash;
  uint64_t face_handle;
  uint32_t pixel_size;
  uint32_t feature_flags; /* only NO_LIGATURES | NO_KERNING (GRAY vs LCD shares shaping!) */
  uint32_t direction;
  uint32_t is_utf16;
  uint32_t text_bytes;
  uint32_t text_off;
  uint32_t glyph_count;
  uint32_t glyph_off;
  uint32_t last_use;
};

static ktx2_shape_entry_t     g_shape_cache[KTX2_SHAPE_SLOTS];
static uint8_t                g_shape_text_pool[KTX2_SHAPE_TEXT_POOL_BYTES];
static ktx2_shape_glyph_rec_t g_shape_glyph_pool[KTX2_SHAPE_GLYPH_POOL_LEN];
static uint32_t g_shape_text_top = 0u;
static uint32_t g_shape_glyph_top = 0u;
static uint32_t g_shape_clock = 0u;
static uint32_t g_shape_hits_total = 0u;
static uint32_t g_shape_misses_total = 0u;
static uint32_t g_shape_coll_rejects_total = 0u;
static uint32_t g_shape_force_collide = 0u; /* adversarial test hook: forces hash=0xdeadbeef */
static uint32_t g_shape_evictions_total = 0u;

/* Scratch buffers in private mem1 */
static uint8_t             g_text_buf[KTX2_MAX_TEXT_BYTES];
static uint16_t            g_utf16_buf[KTX2_MAX_UTF16_UNITS] __attribute__((aligned(4)));
static ktx2_utf16_run_t    g_batch_runs[KTX2_MAX_BATCH_RUNS];
static ktx2_shaped_glyph_t g_shaped[KTX2_MAX_GLYPHS];
static ktx2_glyph_desc_t   g_descs[KTX2_MAX_GLYPHS];
static uint8_t             g_fallback_bmp[64u * 1024u];

struct ktx2_resolved_glyph_t {
  uint32_t glyph_id;
  uint32_t pixel_mode;
  uint32_t width;
  uint32_t rows;
  int32_t  pitch;
  int32_t  bitmap_left;
  int32_t  bitmap_top;
  uint32_t byte_len;
  uint32_t bitmap_crc32;
  int32_t  advance_x_26_6;
  const uint8_t *pixels;
};
static ktx2_resolved_glyph_t g_resolved[KTX2_MAX_GLYPHS];

/* Per-call direct-mapped 1024-slot 4 KiB VPN write-window cache + 2-slot MRU */
struct slice_win_t {
  uint64_t va0;
  uint64_t va1;
  uint64_t off;
  uint32_t epoch;
};
static uint32_t    g_dst_epoch = 0u;
static slice_win_t g_dst_mru[2];
static slice_win_t g_dst_win[KTX2_DST_WIN_SLOTS];
static uint64_t    g_dst_base_va = 0u;

static inline int ranges_overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
  if (alen == 0u || blen == 0u) return 0;
  const uint64_t a_end = a + alen;
  const uint64_t b_end = b + blen;
  if (a_end < a || b_end < b) return 1;
  return (a < b_end) && (b < a_end);
}

static void zero_bytes(void *p, size_t n) {
  uint8_t *d = static_cast<uint8_t *>(p);
  size_t i = 0u;
#ifdef __wasm_simd128__
  const v128_t z = wasm_i8x16_splat(0);
  for (; i + 16u <= n; i += 16u) wasm_v128_store(d + i, z);
#endif
  volatile uint8_t *vp = d;
  for (; i < n; ++i) vp[i] = 0u;
}
static void copy_bytes(void *dst, const void *src, size_t n) {
  volatile uint8_t *d = static_cast<volatile uint8_t *>(dst);
  const uint8_t *s = static_cast<const uint8_t *>(src);
  for (size_t i = 0u; i < n; ++i) d[i] = s[i];
}

static ktx2_inline_dtlb_state g_dtlb = {};

static inline int32_t dtlb_pf_read(uint64_t va, uint64_t len) {
  const int32_t d = ktx2_dtlb_preflight_span(&g_dtlb, va, len, 0, m1_load_u32);
  if (d == 1) return KWFEX_CF_ST_OK;
  if (d < 0) return d;
  return kwfex_cf_preflight_read_span(va, len);
}
static inline int32_t dtlb_pf_write(uint64_t va, uint64_t len) {
  const int32_t d = ktx2_dtlb_preflight_span(&g_dtlb, va, len, 1, m1_load_u32);
  if (d == 1) return KWFEX_CF_ST_OK;
  if (d < 0) return d;
  return kwfex_cf_preflight_write_span(va, len);
}
static inline int32_t dtlb_sl_read(uint64_t va, int32_t max_bytes, uint64_t *out_off) {
  const int32_t d = ktx2_dtlb_resolve_slice(&g_dtlb, va, max_bytes, 0, out_off, m1_load_u32);
  if (d > 0 || d < 0) return d;
  return kwfex_cf_page_slice_read_span(va, max_bytes, out_off);
}
static inline int32_t dtlb_sl_write(uint64_t va, int32_t max_bytes, uint64_t *out_off) {
  const int32_t d = ktx2_dtlb_resolve_slice(&g_dtlb, va, max_bytes, 1, out_off, m1_load_u32);
  if (d > 0 || d < 0) return d;
  return kwfex_cf_page_slice_write_span(va, max_bytes, out_off);
}

static int32_t g_read_all(uint64_t va, void *dst, uint32_t len) {
  uint8_t *out = static_cast<uint8_t *>(dst);
  uint32_t pos = 0u;
  uint64_t off = 0u;
  while (pos < len) {
    const uint32_t rem = len - pos;
    const int32_t req = static_cast<int32_t>(rem > KTX2_MAX_SLICE_BYTES ? KTX2_MAX_SLICE_BYTES : rem);
    const int32_t n = dtlb_sl_read(va + static_cast<uint64_t>(pos), req, &off);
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
    const int32_t req = static_cast<int32_t>(rem > KTX2_MAX_SLICE_BYTES ? KTX2_MAX_SLICE_BYTES : rem);
    const int32_t n = dtlb_sl_write(va + static_cast<uint64_t>(pos), req, &off);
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
    for (uint32_t i = 0u; i < KTX2_DST_WIN_SLOTS; ++i) g_dst_win[i].epoch = 0u;
  }
  g_dst_mru[0].epoch = 0u;
  g_dst_mru[1].epoch = 0u;
  g_dst_base_va = dib_va;
}

static inline int win_hit(const slice_win_t *w, uint64_t va, uint32_t bytes, uint64_t *out_off) {
  if (w->epoch == g_dst_epoch && va >= w->va0 && va < w->va1 &&
      static_cast<uint64_t>(bytes) <= (w->va1 - va)) {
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
    g_dst_win[static_cast<uint32_t>(p >> 12u) & (KTX2_DST_WIN_SLOTS - 1u)] = w;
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
  const uint32_t slot = static_cast<uint32_t>(va >> 12u) & (KTX2_DST_WIN_SLOTS - 1u);
  if (win_hit(&g_dst_win[slot], va, bytes, out_off)) {
    dst_mru_promote(&g_dst_win[slot]);
    return KWFEX_CF_ST_OK;
  }
  /* Align miss down ONLY to current 4 KiB page (clamped >= g_dst_base_va):
   * 1 host call per scattered 4 KiB PFN, zero 64 KiB thrashing! */
  uint64_t page_va = va & ~4095ull;
  if (page_va < g_dst_base_va) page_va = g_dst_base_va;
  const uint64_t rem = dib_end - page_va;
  const int32_t req = static_cast<int32_t>(rem > KTX2_MAX_SLICE_BYTES ? KTX2_MAX_SLICE_BYTES : rem);
  uint64_t off = 0u;
  const int32_t n = dtlb_sl_write(page_va, req, &off);
  if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
  const uint64_t q_end = page_va + static_cast<uint64_t>(static_cast<uint32_t>(n));
  if (va >= page_va && va < q_end) {
    dst_win_insert_span(page_va, q_end, off);
    if (static_cast<uint64_t>(bytes) <= (q_end - va)) {
      *out_off = off + (va - page_va);
      return KWFEX_CF_ST_OK;
    }
    return KTX2_MEM1_SPLIT_SLICE;
  }
  if (page_va == va) return KTX2_MEM1_SPLIT_SLICE;
  const uint64_t rrem = dib_end - va;
  const int32_t rreq = static_cast<int32_t>(rrem > KTX2_MAX_SLICE_BYTES ? KTX2_MAX_SLICE_BYTES : rrem);
  const int32_t rn = dtlb_sl_write(va, rreq, &off);
  if (rn <= 0) return rn < 0 ? rn : -KWFEX_CF_ST_UNMAPPED;
  if (static_cast<uint32_t>(rn) >= bytes) {
    dst_win_insert_span(va, va + static_cast<uint64_t>(static_cast<uint32_t>(rn)), off);
    *out_off = off;
    return KWFEX_CF_ST_OK;
  }
  return KTX2_MEM1_SPLIT_SLICE;
}

static inline uint32_t ktx2_glyph_bucket(uint64_t fh, uint32_t px, uint32_t gid, uint32_t mode) {
  uint32_t h = static_cast<uint32_t>(fh ^ (fh >> 32u));
  h ^= px * 0x9e3779b1u;
  h ^= gid * 0x85ebca77u;
  h ^= mode * 0xc2b2ae3du;
  h ^= h >> 16u;
  h *= 0x7feb352du;
  h ^= h >> 15u;
  h *= 0x846ca68bu;
  h ^= h >> 16u;
  return h & (KTX2_CACHE_SLOTS - 1u);
}

static inline uint32_t ktx2_shape_hash(
    uint64_t fh, uint32_t px, uint32_t feat, uint32_t dir, uint32_t is_u16,
    const uint8_t *bytes, uint32_t len) {
  if (g_shape_force_collide) return 0xdeadbeefu;
  uint32_t h = 2166136261u;
  h = (h ^ static_cast<uint32_t>(fh)) * 16777619u;
  h = (h ^ static_cast<uint32_t>(fh >> 32u)) * 16777619u;
  h = (h ^ px) * 16777619u;
  h = (h ^ feat) * 16777619u;
  h = (h ^ dir) * 16777619u;
  h = (h ^ is_u16) * 16777619u;
  h = (h ^ len) * 16777619u;
  for (uint32_t i = 0u; i < len; ++i) h = (h ^ bytes[i]) * 16777619u;
  return h;
}

static inline int bytes_equal(const uint8_t *a, const uint8_t *b, uint32_t n) {
  for (uint32_t i = 0u; i < n; ++i) {
    if (a[i] != b[i]) return 0;
  }
  return 1;
}

static void shape_cache_reset_internal(void) {
  for (uint32_t i = 0u; i < KTX2_SHAPE_SLOTS; ++i) g_shape_cache[i].valid = 0u;
  g_shape_text_top = 0u;
  g_shape_glyph_top = 0u;
}

static void cache_invalidate_face(uint64_t face_handle) {
  for (uint32_t i = 0u; i < KTX2_CACHE_SLOTS; ++i) {
    if (g_cache[i].valid && g_cache[i].face_handle == face_handle) g_cache[i].valid = 0u;
  }
  for (uint32_t i = 0u; i < KTX2_SHAPE_SLOTS; ++i) {
    if (g_shape_cache[i].valid && g_shape_cache[i].face_handle == face_handle) g_shape_cache[i].valid = 0u;
  }
}

static void cache_reset_internal(void) {
  for (uint32_t i = 0u; i < KTX2_CACHE_SLOTS; ++i) g_cache[i].valid = 0u;
  g_cache_pool_top = 0u;
  shape_cache_reset_internal();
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

static ktx2_face_slot_t *resolve_face(uint64_t handle) {
  if (handle == 0u) return nullptr;
  /* O(1) MRU active-font fast path (invalidated on free/evict/overwrite). */
  if (g_last_face_ptr && g_last_face_handle == handle) {
    g_last_face_ptr->last_use = ++g_face_clock;
    return g_last_face_ptr;
  }
  const uint32_t idx = static_cast<uint32_t>(handle & 0xffffffffu);
  const uint32_t gen = static_cast<uint32_t>(handle >> 32u);
  if (idx == 0u || idx > KTX2_MAX_FACES) return nullptr;
  ktx2_face_slot_t *fs = &g_faces[idx - 1u];
  if (!fs->used || !fs->ft_face || !fs->hb_font || fs->gen != gen) return nullptr;
  fs->last_use = ++g_face_clock;
  g_last_face_handle = handle;
  g_last_face_ptr = fs;
  return fs;
}

static int32_t cache_lookup_or_raster_gid(
    uint64_t face_handle, ktx2_face_slot_t *fs,
    uint32_t pixel_size, uint32_t glyph_id, uint32_t mode,
    ktx2_resolved_glyph_t *out, uint32_t *run_hits, uint32_t *run_misses) {
  g_cache_clock++;
  const uint32_t base_slot = ktx2_glyph_bucket(face_handle, pixel_size, glyph_id, mode);
  uint32_t empty_slot = KTX2_CACHE_SLOTS;
  uint32_t oldest_slot = base_slot;
  uint32_t oldest_use = 0xffffffffu;
  for (uint32_t p = 0u; p < KTX2_CACHE_PROBE; ++p) {
    const uint32_t idx = (base_slot + p) & (KTX2_CACHE_SLOTS - 1u);
    ktx2_cache_entry_t *e = &g_cache[idx];
    if (!e->valid) {
      if (empty_slot == KTX2_CACHE_SLOTS) empty_slot = idx;
      continue;
    }
    if (e->face_handle == face_handle &&
        e->pixel_size == pixel_size && e->glyph_id == glyph_id && e->mode == mode) {
      e->last_use = g_cache_clock;
      out->glyph_id = e->glyph_id;
      out->pixel_mode = e->pixel_mode;
      out->width = e->width; out->rows = e->rows; out->pitch = e->pitch;
      out->bitmap_left = e->bitmap_left; out->bitmap_top = e->bitmap_top;
      out->byte_len = e->byte_len;
      out->bitmap_crc32 = e->bitmap_crc32;
      out->advance_x_26_6 = e->advance_x_26_6;
      out->pixels = e->byte_len > 0u ? (g_cache_pool + e->pool_off) : nullptr;
      (*run_hits)++; g_cache_hits_total++;
      return KWFEX_CF_ST_OK;
    }
    if (e->last_use < oldest_use) {
      oldest_use = e->last_use;
      oldest_slot = idx;
    }
  }

  (*run_misses)++; g_cache_misses_total++;
  const int is_lcd = (mode == KTX2_FLAG_LCD_RGB);
  FT_Error ferr = 0;
  if (fs->ft_pixel_size != pixel_size) {
    ferr = FT_Set_Pixel_Sizes(fs->ft_face, 0u, pixel_size);
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    fs->ft_pixel_size = pixel_size;
    fs->last_glyph_valid = 0u;
  }
  fs->last_glyph_valid = 0u;
  ferr = FT_Load_Glyph(fs->ft_face, glyph_id,
                       is_lcd ? (FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LCD) : FT_LOAD_NO_BITMAP);
  if (ferr != 0) return -50 - static_cast<int32_t>(ferr);
  const FT_GlyphSlot s = fs->ft_face->glyph;
  ferr = FT_Render_Glyph(s, is_lcd ? FT_RENDER_MODE_LCD : FT_RENDER_MODE_NORMAL);
  if (ferr != 0) return -60 - static_cast<int32_t>(ferr);

  const uint32_t abs_pitch = s->bitmap.pitch < 0
      ? static_cast<uint32_t>(-s->bitmap.pitch) : static_cast<uint32_t>(s->bitmap.pitch);
  const uint32_t byte_len = s->bitmap.rows * abs_pitch;
  const uint32_t crc = (byte_len > 0u && s->bitmap.buffer)
      ? ktx2_crc32_bytes(s->bitmap.buffer, byte_len) : 0u;
  const int32_t adv_x = static_cast<int32_t>(s->advance.x);

  if (byte_len > KTX2_CACHE_POOL_BYTES) {
    if (byte_len > sizeof(g_fallback_bmp)) return -KWFEX_CF_ST_OVERFLOW;
    if (byte_len > 0u && s->bitmap.buffer) copy_bytes(g_fallback_bmp, s->bitmap.buffer, byte_len);
    out->glyph_id = glyph_id; out->pixel_mode = s->bitmap.pixel_mode;
    out->width = s->bitmap.width; out->rows = s->bitmap.rows; out->pitch = s->bitmap.pitch;
    out->bitmap_left = s->bitmap_left; out->bitmap_top = s->bitmap_top;
    out->byte_len = byte_len; out->bitmap_crc32 = crc; out->advance_x_26_6 = adv_x;
    out->pixels = byte_len > 0u ? g_fallback_bmp : nullptr;
    return KWFEX_CF_ST_OK;
  }

  const uint32_t slot_idx = (empty_slot != KTX2_CACHE_SLOTS) ? empty_slot : oldest_slot;

  const uint32_t aligned = (byte_len + 15u) & ~15u;
  if (aligned > KTX2_CACHE_POOL_BYTES - g_cache_pool_top) {
    if (byte_len <= sizeof(g_fallback_bmp)) {
      if (byte_len > 0u && s->bitmap.buffer) copy_bytes(g_fallback_bmp, s->bitmap.buffer, byte_len);
      out->glyph_id = glyph_id; out->pixel_mode = s->bitmap.pixel_mode;
      out->width = s->bitmap.width; out->rows = s->bitmap.rows; out->pitch = s->bitmap.pitch;
      out->bitmap_left = s->bitmap_left; out->bitmap_top = s->bitmap_top;
      out->byte_len = byte_len; out->bitmap_crc32 = crc; out->advance_x_26_6 = adv_x;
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
  ktx2_cache_entry_t *e = &g_cache[slot_idx];
  e->valid = 1u; e->face_handle = face_handle; e->pixel_size = pixel_size;
  e->glyph_id = glyph_id; e->mode = mode; e->pixel_mode = s->bitmap.pixel_mode;
  e->width = s->bitmap.width; e->rows = s->bitmap.rows; e->pitch = s->bitmap.pitch;
  e->bitmap_left = s->bitmap_left; e->bitmap_top = s->bitmap_top;
  e->byte_len = byte_len; e->bitmap_crc32 = crc; e->advance_x_26_6 = adv_x;
  e->pool_off = pool_off; e->last_use = g_cache_clock;

  out->glyph_id = e->glyph_id; out->pixel_mode = e->pixel_mode;
  out->width = e->width; out->rows = e->rows; out->pitch = e->pitch;
  out->bitmap_left = e->bitmap_left; out->bitmap_top = e->bitmap_top;
  out->byte_len = e->byte_len; out->bitmap_crc32 = e->bitmap_crc32; out->advance_x_26_6 = e->advance_x_26_6;
  out->pixels = byte_len > 0u ? (g_cache_pool + pool_off) : nullptr;
  return KWFEX_CF_ST_OK;
}

#ifdef __wasm_simd128__
static inline v128_t ktx2_div255_round_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(128));
  return wasm_u16x8_shr(wasm_i16x8_add(t, wasm_u16x8_shr(t, 8)), 8);
}
static inline v128_t ktx2_blend_pair_u16x8(
    v128_t d16, v128_t fg16, v128_t a_ch, v128_t a_dst, v128_t v255, v128_t alpha_mask) {
  const v128_t inv_ch = wasm_i16x8_sub(v255, a_ch);
  const v128_t inv_dst = wasm_i16x8_sub(v255, a_dst);
  const v128_t rgb = ktx2_div255_round_u16x8(
      wasm_i16x8_add(wasm_i16x8_mul(fg16, a_ch), wasm_i16x8_mul(d16, inv_ch)));
  const v128_t a_out = wasm_i16x8_add(
      a_dst, ktx2_div255_round_u16x8(wasm_i16x8_mul(d16, inv_dst)));
  return wasm_v128_bitselect(a_out, rgb, alpha_mask);
}
#endif

static int32_t blend_glyph_into_mem1(
    uint64_t dib_va, uint64_t dib_end, uint32_t dst_stride, uint32_t dst_fmt,
    int32_t clip_x0, int32_t clip_y0, int32_t clip_x1, int32_t clip_y1,
    uint32_t fg_argb, int32_t pen_x, int32_t pen_y, const ktx2_resolved_glyph_t *g,
    uint32_t *out_pixels_hit) {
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
  const int16_t c0 = static_cast<int16_t>((dst_fmt == KTX2_FMT_BGRA) ? fg_b : fg_r);
  const int16_t c2 = static_cast<int16_t>((dst_fmt == KTX2_FMT_BGRA) ? fg_r : fg_b);
  const v128_t fg16 = wasm_i16x8_make(c0, static_cast<int16_t>(fg_g), c2, 0, c0, static_cast<int16_t>(fg_g), c2, 0);
#endif

  const uint32_t span_w = static_cast<uint32_t>(x_hi - x_lo);
  const uint32_t span_bytes = span_w * 4u;
  uint32_t pixels_hit = 0u;

  for (int32_t dy = y_lo; dy < y_hi; ++dy) {
    const uint32_t src_r = static_cast<uint32_t>(dy - gy0);
    const uint8_t *srow = g->pitch >= 0
        ? (g->pixels + src_r * abs_pitch)
        : (g->pixels + (g->rows - 1u - src_r) * abs_pitch);
    const uint64_t rva = dib_va + static_cast<uint64_t>(static_cast<uint32_t>(dy)) * dst_stride
                       + static_cast<uint64_t>(static_cast<uint32_t>(x_lo)) * 4u;
    uint64_t doff = 0u;
    const int32_t drc = dst_span_slice(rva, span_bytes, dib_end, &doff);
    if (drc < 0 && drc != KTX2_MEM1_SPLIT_SLICE) return drc;

    if (drc == 0) {
      int32_t dx = x_lo;
#ifdef __wasm_simd128__
      if (is_lcd) {
        for (; dx + 4 <= x_hi; dx += 4) {
          const uint8_t *sp = srow + static_cast<uint32_t>(dx - gx0) * 3u;
          const uint32_t ar0 = ktx2_div255_round(static_cast<uint32_t>(sp[0])  * fg_a);
          const uint32_t ag0 = ktx2_div255_round(static_cast<uint32_t>(sp[1])  * fg_a);
          const uint32_t ab0 = ktx2_div255_round(static_cast<uint32_t>(sp[2])  * fg_a);
          const uint32_t ar1 = ktx2_div255_round(static_cast<uint32_t>(sp[3])  * fg_a);
          const uint32_t ag1 = ktx2_div255_round(static_cast<uint32_t>(sp[4])  * fg_a);
          const uint32_t ab1 = ktx2_div255_round(static_cast<uint32_t>(sp[5])  * fg_a);
          const uint32_t ar2 = ktx2_div255_round(static_cast<uint32_t>(sp[6])  * fg_a);
          const uint32_t ag2 = ktx2_div255_round(static_cast<uint32_t>(sp[7])  * fg_a);
          const uint32_t ab2 = ktx2_div255_round(static_cast<uint32_t>(sp[8])  * fg_a);
          const uint32_t ar3 = ktx2_div255_round(static_cast<uint32_t>(sp[9])  * fg_a);
          const uint32_t ag3 = ktx2_div255_round(static_cast<uint32_t>(sp[10]) * fg_a);
          const uint32_t ab3 = ktx2_div255_round(static_cast<uint32_t>(sp[11]) * fg_a);
          const uint32_t am0 = ar0 > ag0 ? (ar0 > ab0 ? ar0 : ab0) : (ag0 > ab0 ? ag0 : ab0);
          const uint32_t am1 = ar1 > ag1 ? (ar1 > ab1 ? ar1 : ab1) : (ag1 > ab1 ? ag1 : ab1);
          const uint32_t am2 = ar2 > ag2 ? (ar2 > ab2 ? ar2 : ab2) : (ag2 > ab2 ? ag2 : ab2);
          const uint32_t am3 = ar3 > ag3 ? (ar3 > ab3 ? ar3 : ab3) : (ag3 > ab3 ? ag3 : ab3);
          if ((am0 | am1 | am2 | am3) == 0u) continue;
          pixels_hit += (am0 != 0u) + (am1 != 0u) + (am2 != 0u) + (am3 != 0u);
          const uint64_t poff = doff + static_cast<uint64_t>(static_cast<uint32_t>(dx - x_lo)) * 4u;
          const v128_t dv = m1_load_v128(poff);
          const v128_t ch_lo = (dst_fmt == KTX2_FMT_BGRA)
              ? wasm_i16x8_make(ab0, ag0, ar0, 0, ab1, ag1, ar1, 0)
              : wasm_i16x8_make(ar0, ag0, ab0, 0, ar1, ag1, ab1, 0);
          const v128_t ch_hi = (dst_fmt == KTX2_FMT_BGRA)
              ? wasm_i16x8_make(ab2, ag2, ar2, 0, ab3, ag3, ar3, 0)
              : wasm_i16x8_make(ar2, ag2, ab2, 0, ar3, ag3, ab3, 0);
          const v128_t da_lo = wasm_i16x8_make(0, 0, 0, am0, 0, 0, 0, am1);
          const v128_t da_hi = wasm_i16x8_make(0, 0, 0, am2, 0, 0, 0, am3);
          const v128_t lo = ktx2_blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), fg16, ch_lo, da_lo, v255, a_mask);
          const v128_t hi = ktx2_blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), fg16, ch_hi, da_hi, v255, a_mask);
          m1_store_v128(poff, wasm_u8x16_narrow_i16x8(lo, hi));
        }
      } else {
        for (; dx + 4 <= x_hi; dx += 4) {
          const uint8_t *sp = srow + static_cast<uint32_t>(dx - gx0);
          if ((static_cast<uint32_t>(sp[0]) | sp[1] | sp[2] | sp[3]) == 0u) continue;
          const uint32_t ea0 = ktx2_div255_round(static_cast<uint32_t>(sp[0]) * fg_a);
          const uint32_t ea1 = ktx2_div255_round(static_cast<uint32_t>(sp[1]) * fg_a);
          const uint32_t ea2 = ktx2_div255_round(static_cast<uint32_t>(sp[2]) * fg_a);
          const uint32_t ea3 = ktx2_div255_round(static_cast<uint32_t>(sp[3]) * fg_a);
          if ((ea0 | ea1 | ea2 | ea3) == 0u) continue;
          pixels_hit += (ea0 != 0u) + (ea1 != 0u) + (ea2 != 0u) + (ea3 != 0u);
          const uint64_t poff = doff + static_cast<uint64_t>(static_cast<uint32_t>(dx - x_lo)) * 4u;
          const v128_t dv = m1_load_v128(poff);
          const v128_t a_lo = wasm_i16x8_make(ea0, ea0, ea0, ea0, ea1, ea1, ea1, ea1);
          const v128_t a_hi = wasm_i16x8_make(ea2, ea2, ea2, ea2, ea3, ea3, ea3, ea3);
          const v128_t lo = ktx2_blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), fg16, a_lo, a_lo, v255, a_mask);
          const v128_t hi = ktx2_blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), fg16, a_hi, a_hi, v255, a_mask);
          m1_store_v128(poff, wasm_u8x16_narrow_i16x8(lo, hi));
        }
      }
#endif
      for (; dx < x_hi; ++dx) {
        const uint32_t sc = static_cast<uint32_t>(dx - gx0);
        const uint64_t poff = doff + static_cast<uint64_t>(static_cast<uint32_t>(dx - x_lo)) * 4u;
        if (is_lcd) {
          const uint32_t ar = ktx2_div255_round(static_cast<uint32_t>(srow[sc * 3u + 0u]) * fg_a);
          const uint32_t ag = ktx2_div255_round(static_cast<uint32_t>(srow[sc * 3u + 1u]) * fg_a);
          const uint32_t ab = ktx2_div255_round(static_cast<uint32_t>(srow[sc * 3u + 2u]) * fg_a);
          const uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
          if (amax == 0u) continue;
          m1_store_u32(poff, ktx2_blend_px_lcd_u32(m1_load_u32(poff), dst_fmt, fg_r, fg_g, fg_b, ar, ag, ab, amax));
          pixels_hit++;
        } else {
          const uint8_t cov = srow[sc];
          if (cov == 0u) continue;
          const uint32_t eff_a = ktx2_div255_round(static_cast<uint32_t>(cov) * fg_a);
          if (eff_a == 0u) continue;
          m1_store_u32(poff, ktx2_blend_px_gray_u32(m1_load_u32(poff), dst_fmt, fg_r, fg_g, fg_b, eff_a));
          pixels_hit++;
        }
      }
    } else {
      /* Fragmented 4 KiB PFN split-row path: walk per-page slices through the
       * 1024-slot VPN cache directly in mem0 (0 bounce copies, 1.00x slice ratio!). */
      uint32_t pos_px = 0u;
      while (pos_px < span_w) {
        const uint64_t cva = rva + static_cast<uint64_t>(pos_px) * 4u;
        const uint32_t page_rem = static_cast<uint32_t>(4096ull - (cva & 4095ull));
        const uint32_t avail_px = page_rem / 4u;
        if (avail_px == 0u) {
          /* Single unaligned pixel straddling a 4 KiB boundary. */
          uint32_t dpx = 0u;
          int32_t rc = g_read_all(cva, &dpx, 4u);
          if (rc != 0) return rc;
          const uint32_t sc = static_cast<uint32_t>((x_lo + static_cast<int32_t>(pos_px)) - gx0);
          if (is_lcd) {
            const uint32_t ar = ktx2_div255_round(static_cast<uint32_t>(srow[sc * 3u + 0u]) * fg_a);
            const uint32_t ag = ktx2_div255_round(static_cast<uint32_t>(srow[sc * 3u + 1u]) * fg_a);
            const uint32_t ab = ktx2_div255_round(static_cast<uint32_t>(srow[sc * 3u + 2u]) * fg_a);
            const uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
            if (amax != 0u) {
              dpx = ktx2_blend_px_lcd_u32(dpx, dst_fmt, fg_r, fg_g, fg_b, ar, ag, ab, amax);
              rc = g_write_all(cva, &dpx, 4u);
              if (rc != 0) return rc;
              pixels_hit++;
            }
          } else {
            const uint8_t cov = srow[sc];
            if (cov != 0u) {
              const uint32_t eff_a = ktx2_div255_round(static_cast<uint32_t>(cov) * fg_a);
              if (eff_a != 0u) {
                dpx = ktx2_blend_px_gray_u32(dpx, dst_fmt, fg_r, fg_g, fg_b, eff_a);
                rc = g_write_all(cva, &dpx, 4u);
                if (rc != 0) return rc;
                pixels_hit++;
              }
            }
          }
          pos_px++;
          continue;
        }
        const uint32_t rem_px = span_w - pos_px;
        const uint32_t take_px = rem_px < avail_px ? rem_px : avail_px;
        uint64_t coff = 0u;
        const int32_t crc = dst_span_slice(cva, take_px * 4u, dib_end, &coff);
        if (crc != 0) return crc;
        uint32_t k = 0u;
#ifdef __wasm_simd128__
        if (is_lcd) {
          for (; k + 4u <= take_px; k += 4u) {
            const uint8_t *sp = srow + static_cast<uint32_t>((x_lo + static_cast<int32_t>(pos_px + k)) - gx0) * 3u;
            const uint32_t ar0 = ktx2_div255_round(static_cast<uint32_t>(sp[0])  * fg_a);
            const uint32_t ag0 = ktx2_div255_round(static_cast<uint32_t>(sp[1])  * fg_a);
            const uint32_t ab0 = ktx2_div255_round(static_cast<uint32_t>(sp[2])  * fg_a);
            const uint32_t ar1 = ktx2_div255_round(static_cast<uint32_t>(sp[3])  * fg_a);
            const uint32_t ag1 = ktx2_div255_round(static_cast<uint32_t>(sp[4])  * fg_a);
            const uint32_t ab1 = ktx2_div255_round(static_cast<uint32_t>(sp[5])  * fg_a);
            const uint32_t ar2 = ktx2_div255_round(static_cast<uint32_t>(sp[6])  * fg_a);
            const uint32_t ag2 = ktx2_div255_round(static_cast<uint32_t>(sp[7])  * fg_a);
            const uint32_t ab2 = ktx2_div255_round(static_cast<uint32_t>(sp[8])  * fg_a);
            const uint32_t ar3 = ktx2_div255_round(static_cast<uint32_t>(sp[9])  * fg_a);
            const uint32_t ag3 = ktx2_div255_round(static_cast<uint32_t>(sp[10]) * fg_a);
            const uint32_t ab3 = ktx2_div255_round(static_cast<uint32_t>(sp[11]) * fg_a);
            const uint32_t am0 = ar0 > ag0 ? (ar0 > ab0 ? ar0 : ab0) : (ag0 > ab0 ? ag0 : ab0);
            const uint32_t am1 = ar1 > ag1 ? (ar1 > ab1 ? ar1 : ab1) : (ag1 > ab1 ? ag1 : ab1);
            const uint32_t am2 = ar2 > ag2 ? (ar2 > ab2 ? ar2 : ab2) : (ag2 > ab2 ? ag2 : ab2);
            const uint32_t am3 = ar3 > ag3 ? (ar3 > ab3 ? ar3 : ab3) : (ag3 > ab3 ? ag3 : ab3);
            if ((am0 | am1 | am2 | am3) == 0u) continue;
            pixels_hit += (am0 != 0u) + (am1 != 0u) + (am2 != 0u) + (am3 != 0u);
            const uint64_t poff = coff + static_cast<uint64_t>(k) * 4u;
            const v128_t dv = m1_load_v128(poff);
            const v128_t ch_lo = (dst_fmt == KTX2_FMT_BGRA)
                ? wasm_i16x8_make(ab0, ag0, ar0, 0, ab1, ag1, ar1, 0)
                : wasm_i16x8_make(ar0, ag0, ab0, 0, ar1, ag1, ab1, 0);
            const v128_t ch_hi = (dst_fmt == KTX2_FMT_BGRA)
                ? wasm_i16x8_make(ab2, ag2, ar2, 0, ab3, ag3, ar3, 0)
                : wasm_i16x8_make(ar2, ag2, ab2, 0, ar3, ag3, ab3, 0);
            const v128_t da_lo = wasm_i16x8_make(0, 0, 0, am0, 0, 0, 0, am1);
            const v128_t da_hi = wasm_i16x8_make(0, 0, 0, am2, 0, 0, 0, am3);
            const v128_t lo = ktx2_blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), fg16, ch_lo, da_lo, v255, a_mask);
            const v128_t hi = ktx2_blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), fg16, ch_hi, da_hi, v255, a_mask);
            m1_store_v128(poff, wasm_u8x16_narrow_i16x8(lo, hi));
          }
        } else {
          for (; k + 4u <= take_px; k += 4u) {
            const uint8_t *sp = srow + static_cast<uint32_t>((x_lo + static_cast<int32_t>(pos_px + k)) - gx0);
            if ((static_cast<uint32_t>(sp[0]) | sp[1] | sp[2] | sp[3]) == 0u) continue;
            const uint32_t ea0 = ktx2_div255_round(static_cast<uint32_t>(sp[0]) * fg_a);
            const uint32_t ea1 = ktx2_div255_round(static_cast<uint32_t>(sp[1]) * fg_a);
            const uint32_t ea2 = ktx2_div255_round(static_cast<uint32_t>(sp[2]) * fg_a);
            const uint32_t ea3 = ktx2_div255_round(static_cast<uint32_t>(sp[3]) * fg_a);
            if ((ea0 | ea1 | ea2 | ea3) == 0u) continue;
            pixels_hit += (ea0 != 0u) + (ea1 != 0u) + (ea2 != 0u) + (ea3 != 0u);
            const uint64_t poff = coff + static_cast<uint64_t>(k) * 4u;
            const v128_t dv = m1_load_v128(poff);
            const v128_t a_lo = wasm_i16x8_make(ea0, ea0, ea0, ea0, ea1, ea1, ea1, ea1);
            const v128_t a_hi = wasm_i16x8_make(ea2, ea2, ea2, ea2, ea3, ea3, ea3, ea3);
            const v128_t lo = ktx2_blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), fg16, a_lo, a_lo, v255, a_mask);
            const v128_t hi = ktx2_blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), fg16, a_hi, a_hi, v255, a_mask);
            m1_store_v128(poff, wasm_u8x16_narrow_i16x8(lo, hi));
          }
        }
#endif
        for (; k < take_px; ++k) {
          const uint32_t sc = static_cast<uint32_t>((x_lo + static_cast<int32_t>(pos_px + k)) - gx0);
          const uint64_t poff = coff + static_cast<uint64_t>(k) * 4u;
          if (is_lcd) {
            const uint32_t ar = ktx2_div255_round(static_cast<uint32_t>(srow[sc * 3u + 0u]) * fg_a);
            const uint32_t ag = ktx2_div255_round(static_cast<uint32_t>(srow[sc * 3u + 1u]) * fg_a);
            const uint32_t ab = ktx2_div255_round(static_cast<uint32_t>(srow[sc * 3u + 2u]) * fg_a);
            const uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
            if (amax == 0u) continue;
            m1_store_u32(poff, ktx2_blend_px_lcd_u32(m1_load_u32(poff), dst_fmt, fg_r, fg_g, fg_b, ar, ag, ab, amax));
            pixels_hit++;
          } else {
            const uint8_t cov = srow[sc];
            if (cov == 0u) continue;
            const uint32_t eff_a = ktx2_div255_round(static_cast<uint32_t>(cov) * fg_a);
            if (eff_a == 0u) continue;
            m1_store_u32(poff, ktx2_blend_px_gray_u32(m1_load_u32(poff), dst_fmt, fg_r, fg_g, fg_b, eff_a));
            pixels_hit++;
          }
        }
        pos_px += take_px;
      }
    }
  }
  *out_pixels_hit += pixels_hit;
  return KWFEX_CF_ST_OK;
}

extern "C" uint32_t ktx2_ptr_size(void) { return static_cast<uint32_t>(sizeof(void *)); }
extern "C" uint32_t ktx2_long_size(void) { return static_cast<uint32_t>(sizeof(long)); }
extern "C" uint32_t ktx2_max_faces(void) { return KTX2_MAX_FACES; }
extern "C" uint32_t ktx2_cache_hits(void) { return g_cache_hits_total; }
extern "C" uint32_t ktx2_cache_misses(void) { return g_cache_misses_total; }
extern "C" uint32_t ktx2_shape_cache_hits(void) { return g_shape_hits_total; }
extern "C" uint32_t ktx2_shape_cache_misses(void) { return g_shape_misses_total; }
extern "C" uint32_t ktx2_shape_cache_coll_rejects(void) { return g_shape_coll_rejects_total; }
extern "C" uint32_t ktx2_shape_cache_evictions(void) { return g_shape_evictions_total; }
extern "C" void ktx2_test_set_shape_hash_collide(uint32_t on) { g_shape_force_collide = on ? 1u : 0u; }
extern "C" uint32_t ktx2_priv_allocs(void) { return kwfex_ft_priv_alloc_count(); }
extern "C" uint32_t ktx2_priv_frees(void) { return kwfex_ft_priv_free_count(); }
extern "C" void ktx2_reset_cache(void) {
  ensure_init();
  cache_reset_internal();
  g_cache_hits_total = 0u;
  g_cache_misses_total = 0u;
  g_shape_hits_total = 0u;
  g_shape_misses_total = 0u;
  g_shape_coll_rejects_total = 0u;
  g_shape_evictions_total = 0u;
}

extern "C" void kwfex_mem1_bind_dtlb(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes) {
  ktx2_dtlb_bind(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes);
  reset_dst_win(0u);
}
static uint64_t g_test_gen_word __attribute__((aligned(8))) = 0u;

extern "C" void kwfex_mem1_bind_gen(uint64_t gen_off, uint32_t mode) {
  ktx2_dtlb_bind_gen(&g_dtlb, gen_off, mode, m1_load_u32);
  reset_dst_win(0u);
}
extern "C" uint64_t kwfex_mem1_dtlb_get_gen_invalidations(void) {
  return g_dtlb.gen_invalidations;
}
extern "C" void kwfex_mem1_bind_dtlb_v2(
    uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes, uint64_t asid_id) {
  if (ktx2_dtlb_bind_v2(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes, asid_id)) {
    reset_dst_win(0u);
  }
}
extern "C" void kwfex_mem1_bind_gen_v2(uint64_t gen_off, uint32_t mode, uint64_t asid_id) {
  if (ktx2_dtlb_bind_gen_v2(&g_dtlb, gen_off, mode, asid_id, m1_load_u32)) {
    reset_dst_win(0u);
  }
}
extern "C" void kwfex_mem1_cache_reset(void) {
  ktx2_dtlb_bump_epoch(&g_dtlb);
  reset_dst_win(0u);
}
extern "C" uint64_t kwfex_mem1_dtlb_get_asid_info(void) {
  return (static_cast<uint64_t>(g_dtlb.dirty_epoch) << 32u) | static_cast<uint64_t>(g_dtlb.asid_switches);
}
extern "C" uint32_t kwfex_mem1_dtlb_get_victim_hits(void) {
  return g_dtlb.victim_hits;
}
extern "C" uint64_t kwfex_mem1_dtlb_get_range_stats(void) {
  return (static_cast<uint64_t>(g_dtlb.range_evicted_slots) << 32u) |
         static_cast<uint64_t>(g_dtlb.range_invalidations);
}
extern "C" int32_t kwfex_mem1_dtlb_invalidate_range(uint64_t va, uint64_t len) {
  const int32_t evicted = ktx2_dtlb_invalidate_range(&g_dtlb, va, len);
  if (evicted < 0) {
    reset_dst_win(0u);
    return evicted;
  }
  if (len == 0u) return evicted;
  /* Selectively evict any overlapping dst window entries (keep disjoint pages warm). */
  for (uint32_t i = 0u; i < 2u; ++i) {
    if (g_dst_mru[i].epoch == g_dst_epoch &&
        ranges_overlap(g_dst_mru[i].va0, g_dst_mru[i].va1 - g_dst_mru[i].va0, va, len)) {
      g_dst_mru[i].epoch = 0u;
    }
  }
  const uint64_t p0 = va & ~4095ull;
  const uint64_t p_last = (va + len - 1ull) & ~4095ull;
  for (uint64_t p = p0; ; p += 4096ull) {
    const uint32_t slot = static_cast<uint32_t>(p >> 12u) & (KTX2_DST_WIN_SLOTS - 1u);
    if (g_dst_win[slot].epoch == g_dst_epoch &&
        ranges_overlap(g_dst_win[slot].va0, g_dst_win[slot].va1 - g_dst_win[slot].va0, va, len)) {
      const uint64_t w0 = g_dst_win[slot].va0 & ~4095ull;
      const uint64_t w_last = (g_dst_win[slot].va1 - 1ull) & ~4095ull;
      for (uint64_t wp = w0; ; wp += 4096ull) {
        const uint32_t ws = static_cast<uint32_t>(wp >> 12u) & (KTX2_DST_WIN_SLOTS - 1u);
        if (g_dst_win[ws].epoch == g_dst_epoch && g_dst_win[ws].va0 == g_dst_win[slot].va0 &&
            wp != p) {
          g_dst_win[ws].epoch = 0u;
        }
        if (wp == w_last) break;
      }
      g_dst_win[slot].epoch = 0u;
    }
    if (p == p_last) break;
  }
  return evicted;
}
extern "C" int32_t kwfex_mem1_dtlb_query_span(uint64_t va, uint32_t max_bytes, uint32_t is_write) {
  uint64_t dummy_off = 0u;
  return ktx2_dtlb_resolve_slice(&g_dtlb, va, static_cast<int32_t>(max_bytes), is_write ? 1 : 0, &dummy_off, m1_load_u32);
}
extern "C" int32_t kwfex_mem1_dtlb_is_bound(void) {
  return ktx2_dtlb_is_bound(&g_dtlb);
}
extern "C" uint64_t ktx2_test_gen_word_addr(void) {
  return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&g_test_gen_word));
}
extern "C" void ktx2_test_set_dirty_epoch(uint32_t ep) {
  g_dtlb.dirty_epoch = ep;
}
extern "C" uint32_t ktx2_dtlb_hits(void) { return g_dtlb.hits; }
extern "C" uint32_t ktx2_dtlb_misses(void) { return g_dtlb.misses; }
extern "C" uint32_t ktx2_dtlb_code_aborts(void) { return g_dtlb.code_aborts; }
extern "C" void ktx2_dtlb_reset_stats(void) {
  g_dtlb.hits = 0u;
  g_dtlb.misses = 0u;
  g_dtlb.code_aborts = 0u;
}

extern "C" int32_t ktx2_export_layout_report(uint64_t out_va) {
  ensure_init();
  int32_t rc = dtlb_pf_write(out_va, sizeof(ktx2_layout_report_t));
  if (rc != 0) return rc;
  ktx2_layout_report_t rep;
  ktx2_fill_layout_report(&rep);
  return g_write_all(out_va, &rep, sizeof(rep));
}

extern "C" int32_t ktx2_init(void) {
  ensure_init();
  if (!g_ft_lib) {
    if (FT_New_Library(&g_ft_mem, &g_ft_lib) != 0) return -20;
    FT_Add_Default_Modules(g_ft_lib);
  }
  if (!g_hb_buf) {
    g_hb_buf = hb_buffer_create();
    if (!g_hb_buf || !hb_buffer_allocation_successful(g_hb_buf)) return -21;
  }
  return KWFEX_CF_ST_OK;
}

struct ktx2_font_blob_t {
  uint8_t *buf;
  uint32_t size;
  uint32_t refcount;
  uint64_t hash;
};

static ktx2_font_blob_t g_font_blobs[KTX2_MAX_FACES];
static uint32_t g_blob_dedup_hits = 0u;
static uint32_t g_blob_dedup_misses = 0u;

extern "C" uint32_t ktx2_blob_dedup_hits(void) { return g_blob_dedup_hits; }
extern "C" uint32_t ktx2_blob_dedup_misses(void) { return g_blob_dedup_misses; }

/* 64-bit word-at-a-time FNV-1a (8x fewer serial multiply rounds than byte-wise). */
static inline uint64_t ktx2_fnv1a_u64_step(uint64_t h, uint64_t w) {
  h ^= w;
  return h * 1099511628211ull;
}

static inline uint64_t ktx2_read_u64_le_priv(const uint8_t *p) {
  return static_cast<uint64_t>(p[0]) |
         (static_cast<uint64_t>(p[1]) << 8u) |
         (static_cast<uint64_t>(p[2]) << 16u) |
         (static_cast<uint64_t>(p[3]) << 24u) |
         (static_cast<uint64_t>(p[4]) << 32u) |
         (static_cast<uint64_t>(p[5]) << 40u) |
         (static_cast<uint64_t>(p[6]) << 48u) |
         (static_cast<uint64_t>(p[7]) << 56u);
}

static uint64_t ktx2_fnv1a_bytes(const uint8_t *p, uint32_t n) {
  uint64_t h = 14695981039346656037ull;
  uint32_t i = 0u;
  for (; i + 8u <= n; i += 8u) {
    h = ktx2_fnv1a_u64_step(h, ktx2_read_u64_le_priv(p + i));
  }
  if (i < n) {
    uint8_t tail[8] = { 0 };
    for (uint32_t k = 0u; k < n - i; ++k) tail[k] = p[i + k];
    h = ktx2_fnv1a_u64_step(h, ktx2_read_u64_le_priv(tail));
  }
  return h;
}

/* Zero-copy 64-bit word FNV-1a directly over guest mem0 (0 malloc, 0 copy). */
static int32_t ktx2_fnv1a_guest(uint64_t va, uint32_t len, uint64_t *out_hash) {
  uint64_t h = 14695981039346656037ull;
  uint32_t pos = 0u;
  while (pos < len) {
    uint64_t off = 0u;
    const uint32_t rem = len - pos;
    const int32_t req = static_cast<int32_t>(rem > KTX2_MAX_SLICE_BYTES ? KTX2_MAX_SLICE_BYTES : rem);
    const int32_t n = dtlb_sl_read(va + static_cast<uint64_t>(pos), req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    const uint32_t un = static_cast<uint32_t>(n);
    if (pos + un < len && (un & 7u) != 0u) return -2; /* unaligned mid-slice -> safe copy fallback */
    uint32_t i = 0u;
    for (; i + 8u <= un; i += 8u) {
      const uint64_t lo = static_cast<uint64_t>(m1_load_u32(off + i));
      const uint64_t hi = static_cast<uint64_t>(m1_load_u32(off + i + 4u));
      h = ktx2_fnv1a_u64_step(h, lo | (hi << 32u));
    }
    if (i < un) {
      uint8_t tail[8] = { 0 };
      m1_copy_g2p(tail, off + i, static_cast<uint64_t>(un - i));
      h = ktx2_fnv1a_u64_step(h, ktx2_read_u64_le_priv(tail));
    }
    pos += un;
  }
  *out_hash = h;
  return KWFEX_CF_ST_OK;
}

/* Exact byte-for-byte comparison directly between guest mem0 and resident mem1 blob. */
static int32_t ktx2_guest_mem_eq_priv(uint64_t va, const uint8_t *priv, uint32_t len) {
  uint32_t pos = 0u;
  while (pos < len) {
    uint64_t off = 0u;
    const uint32_t rem = len - pos;
    const int32_t req = static_cast<int32_t>(rem > KTX2_MAX_SLICE_BYTES ? KTX2_MAX_SLICE_BYTES : rem);
    const int32_t n = dtlb_sl_read(va + static_cast<uint64_t>(pos), req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    const uint32_t un = static_cast<uint32_t>(n);
    const uint8_t *p = priv + pos;
    uint32_t i = 0u;
#ifdef __wasm_simd128__
    for (; i + 16u <= un; i += 16u) {
      const v128_t gv = m1_load_v128(off + i);
      const v128_t pv = wasm_v128_load(p + i);
      if (wasm_i8x16_bitmask(wasm_i8x16_eq(gv, pv)) != 0xffff) return 0;
    }
#endif
    for (; i + 4u <= un; i += 4u) {
      const uint32_t pw = static_cast<uint32_t>(p[i]) |
                          (static_cast<uint32_t>(p[i + 1u]) << 8u) |
                          (static_cast<uint32_t>(p[i + 2u]) << 16u) |
                          (static_cast<uint32_t>(p[i + 3u]) << 24u);
      if (m1_load_u32(off + i) != pw) return 0;
    }
    if (i < un) {
      uint8_t tail[4] = { 0 };
      m1_copy_g2p(tail, off + i, static_cast<uint64_t>(un - i));
      for (uint32_t k = 0u; k < un - i; ++k) {
        if (tail[k] != p[i + k]) return 0;
      }
    }
    pos += un;
  }
  return 1;
}

static uint8_t *find_resident_blob_guest_zero_copy(uint64_t font_va, uint32_t font_size) {
  int any_same_size = 0;
  for (uint32_t i = 0u; i < KTX2_MAX_FACES; ++i) {
    if (g_font_blobs[i].buf && g_font_blobs[i].refcount > 0u && g_font_blobs[i].size == font_size) {
      any_same_size = 1;
      break;
    }
  }
  if (!any_same_size) return nullptr;
  uint64_t h = 0u;
  if (ktx2_fnv1a_guest(font_va, font_size, &h) != KWFEX_CF_ST_OK) return nullptr;
  for (uint32_t i = 0u; i < KTX2_MAX_FACES; ++i) {
    if (g_font_blobs[i].buf && g_font_blobs[i].refcount > 0u &&
        g_font_blobs[i].size == font_size && g_font_blobs[i].hash == h) {
      if (ktx2_guest_mem_eq_priv(font_va, g_font_blobs[i].buf, font_size) == 1) {
        g_font_blobs[i].refcount++;
        g_blob_dedup_hits++;
        return g_font_blobs[i].buf;
      }
    }
  }
  return nullptr;
}

static void release_font_blob(uint8_t *buf) {
  if (!buf) return;
  for (uint32_t i = 0u; i < KTX2_MAX_FACES; ++i) {
    if (g_font_blobs[i].buf == buf) {
      if (g_font_blobs[i].refcount > 0u) g_font_blobs[i].refcount--;
      if (g_font_blobs[i].refcount == 0u) {
        kwfex_ft_priv_free(g_font_blobs[i].buf);
        zero_bytes(&g_font_blobs[i], sizeof(g_font_blobs[i]));
      }
      return;
    }
  }
  kwfex_ft_priv_free(buf);
}

static uint8_t *dedup_or_register_font_blob(uint8_t *tmp_buf, uint32_t font_size) {
  const uint64_t h = ktx2_fnv1a_bytes(tmp_buf, font_size);
  for (uint32_t i = 0u; i < KTX2_MAX_FACES; ++i) {
    if (g_font_blobs[i].buf && g_font_blobs[i].refcount > 0u &&
        g_font_blobs[i].size == font_size && g_font_blobs[i].hash == h &&
        bytes_equal(g_font_blobs[i].buf, tmp_buf, font_size)) {
      kwfex_ft_priv_free(tmp_buf);
      g_font_blobs[i].refcount++;
      return g_font_blobs[i].buf;
    }
  }
  for (uint32_t i = 0u; i < KTX2_MAX_FACES; ++i) {
    if (g_font_blobs[i].buf == nullptr) {
      g_font_blobs[i].buf = tmp_buf;
      g_font_blobs[i].size = font_size;
      g_font_blobs[i].refcount = 1u;
      g_font_blobs[i].hash = h;
      return tmp_buf;
    }
  }
  return tmp_buf;
}

static void free_face_slot_internal(uint32_t slot) {
  ktx2_face_slot_t *fs = &g_faces[slot];
  if (!fs->used) return;
  const uint64_t fh = (static_cast<uint64_t>(fs->gen) << 32u) | static_cast<uint64_t>(slot + 1u);
  if (g_last_face_handle == fh || g_last_face_ptr == fs) {
    g_last_face_handle = 0u;
    g_last_face_ptr = nullptr;
  }
  cache_invalidate_face(fh);
  if (fs->hb_font) hb_font_destroy(fs->hb_font);
  if (fs->hb_face) hb_face_destroy(fs->hb_face);
  if (fs->hb_blob) hb_blob_destroy(fs->hb_blob);
  if (fs->ft_face) FT_Done_Face(fs->ft_face);
  if (fs->font_buf) release_font_blob(fs->font_buf);
  zero_bytes(fs, sizeof(*fs));
  g_free_face_hint = slot;
}

static int32_t find_lru_face_except(uint32_t skip_slot) {
  int32_t best = -1;
  uint64_t best_use = 0xffffffffffffffffull;
  for (uint32_t i = 0u; i < KTX2_MAX_FACES; ++i) {
    if (i == skip_slot || !g_faces[i].used) continue;
    if (g_faces[i].last_use < best_use) {
      best_use = g_faces[i].last_use;
      best = static_cast<int32_t>(i);
    }
  }
  return best;
}

static int32_t load_font_into_slot(uint32_t slot, uint64_t font_va, uint32_t font_size, uint64_t out_handle_va) {
  if (slot >= KTX2_MAX_FACES) return -KWFEX_CF_ST_BAD_ARG;
  if (font_size == 0u || font_size > KTX2_MAX_FONT_SIZE) return -KWFEX_CF_ST_OVERFLOW;
  int32_t rc = 0;
  if ((rc = dtlb_pf_read(font_va, font_size)) != 0) return rc;
  if ((rc = dtlb_pf_write(out_handle_va, 8u)) != 0) return rc;

  if (g_faces[slot].used) free_face_slot_internal(slot);

  /* Zero-copy in-place mem0 blob dedup pre-check (skips malloc + 759 KiB copy on hit). */
  uint8_t *buf = find_resident_blob_guest_zero_copy(font_va, font_size);
  if (!buf) {
    g_blob_dedup_misses++;
    uint8_t *tmp_buf = static_cast<uint8_t *>(kwfex_ft_priv_alloc(font_size));
    while (!tmp_buf) {
      const int32_t vic = find_lru_face_except(slot);
      if (vic < 0) return -KWFEX_CF_ST_OVERFLOW;
      free_face_slot_internal(static_cast<uint32_t>(vic));
      tmp_buf = static_cast<uint8_t *>(kwfex_ft_priv_alloc(font_size));
    }
    if ((rc = g_read_all(font_va, tmp_buf, font_size)) != 0) {
      kwfex_ft_priv_free(tmp_buf);
      return rc;
    }
    buf = dedup_or_register_font_blob(tmp_buf, font_size);
  }

  FT_Face ft_face = nullptr;
  const FT_Error ferr = FT_New_Memory_Face(g_ft_lib, buf, static_cast<FT_Long>(font_size), 0, &ft_face);
  if (ferr != 0 || !ft_face) {
    release_font_blob(buf);
    return -30 - static_cast<int32_t>(ferr);
  }

  hb_blob_t *blob = hb_blob_create(reinterpret_cast<const char *>(buf), font_size,
                                   HB_MEMORY_MODE_READONLY, nullptr, nullptr);
  hb_face_t *hface = hb_face_create(blob, 0u);
  hb_font_t *hfont = hb_font_create(hface);
  hb_ot_font_set_funcs(hfont);
  if (!blob || !hface || !hfont) {
    if (hfont) hb_font_destroy(hfont);
    if (hface) hb_face_destroy(hface);
    if (blob) hb_blob_destroy(blob);
    FT_Done_Face(ft_face);
    release_font_blob(buf);
    return -35;
  }

  const uint32_t gen = g_next_gen++;
  if (g_next_gen == 0u) g_next_gen = 1u;
  g_faces[slot].used = 1u;
  g_faces[slot].gen = gen;
  g_faces[slot].last_use = ++g_face_clock;
  g_faces[slot].ft_face = ft_face;
  g_faces[slot].hb_blob = blob;
  g_faces[slot].hb_face = hface;
  g_faces[slot].hb_font = hfont;
  g_faces[slot].hb_pixel_size = 0u;
  g_faces[slot].ft_pixel_size = 0u;
  g_faces[slot].last_glyph_valid = 0u;
  g_faces[slot].last_glyph_px = 0u;
  g_faces[slot].last_glyph_gid = 0u;
  g_faces[slot].last_glyph_mode = 0u;
  g_faces[slot].font_size = font_size;
  g_faces[slot].font_buf = buf;
  g_faces[slot].ascii_cmap_ready = 0u;

  const uint64_t handle = (static_cast<uint64_t>(gen) << 32u) | static_cast<uint64_t>(slot + 1u);
  g_last_face_handle = handle;
  g_last_face_ptr = &g_faces[slot];
  g_free_face_hint = (slot + 1u) % KTX2_MAX_FACES;
  return g_write_all(out_handle_va, &handle, 8u);
}

extern "C" int32_t ktx2_load_face_slot(uint32_t slot_id, uint64_t font_va, uint32_t font_size, uint64_t out_handle_va) {
  ensure_init();
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }
  return load_font_into_slot(slot_id, font_va, font_size, out_handle_va);
}

extern "C" int32_t ktx2_load_font_mem(uint64_t font_va, uint32_t font_size, uint64_t out_handle_va) {
  ensure_init();
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }
  uint32_t slot = KTX2_MAX_FACES;
  const uint32_t start = g_free_face_hint < KTX2_MAX_FACES ? g_free_face_hint : 0u;
  for (uint32_t k = 0u; k < KTX2_MAX_FACES; ++k) {
    const uint32_t i = (start + k) % KTX2_MAX_FACES;
    if (!g_faces[i].used) { slot = i; break; }
  }
  if (slot == KTX2_MAX_FACES) {
    /* Resident table full -> evict LRU slot cleanly instead of returning -3! */
    slot = 0u;
    for (uint32_t i = 1u; i < KTX2_MAX_FACES; ++i) {
      if (g_faces[i].last_use < g_faces[slot].last_use) slot = i;
    }
    free_face_slot_internal(slot);
  }
  return load_font_into_slot(slot, font_va, font_size, out_handle_va);
}

extern "C" int32_t ktx2_done_face(uint64_t face_handle) {
  ensure_init();
  ktx2_face_slot_t *fs = resolve_face(face_handle);
  if (!fs) return -KWFEX_CF_ST_PROT;
  free_face_slot_internal(static_cast<uint32_t>((face_handle & 0xffffffffu) - 1u));
  return KWFEX_CF_ST_OK;
}

/* Stage E: Shared collision-verified shaping cache lookup/insert.
 * Copies exact (glyph_id, cluster, x_advance, y_advance, x_offset, y_offset) into out_recs. */
static ktx2_shape_glyph_rec_t g_shape_tmp[KTX2_MAX_GLYPHS];

static int32_t shape_text_cached(
    uint64_t face_handle, ktx2_face_slot_t *fs,
    uint32_t pixel_size, uint32_t req_flags, uint32_t direction,
    int is_utf16, uint32_t text_units_or_bytes, uint32_t text_bytes,
    const uint8_t *raw_bytes,
    const ktx2_shape_glyph_rec_t **out_recs, uint32_t *out_count) {
  const uint32_t feat = req_flags & (KTX2_FLAG_NO_LIGATURES | KTX2_FLAG_NO_KERNING |
                                     KTX2_FLAG_TNUM | KTX2_FLAG_NO_CALT);
  const uint32_t eff_dir = (req_flags & KTX2_FLAG_DIR_RTL) ? KTX2_DIR_RTL
                         : ((req_flags & KTX2_FLAG_DIR_LTR) ? KTX2_DIR_LTR : direction);
  const uint32_t u16_tag = is_utf16 ? 1u : 0u;
  const int cacheable = (text_bytes <= KTX2_SHAPE_MAX_ITEM_BYTES);

  uint32_t h = 0u, base_slot = 0u;
  if (cacheable) {
    g_shape_clock++;
    h = ktx2_shape_hash(face_handle, pixel_size, feat, eff_dir, u16_tag, raw_bytes, text_bytes);
    base_slot = (h & (KTX2_SHAPE_SETS - 1u)) * KTX2_SHAPE_WAYS;
    for (uint32_t w = 0u; w < KTX2_SHAPE_WAYS; ++w) {
      ktx2_shape_entry_t *e = &g_shape_cache[base_slot + w];
      if (!e->valid) continue;
      if (e->hash == h) {
        if (e->face_handle == face_handle &&
            e->pixel_size == pixel_size &&
            e->feature_flags == feat &&
            e->direction == eff_dir &&
            e->is_utf16 == u16_tag &&
            e->text_bytes == text_bytes &&
            bytes_equal(g_shape_text_pool + e->text_off, raw_bytes, text_bytes)) {
          e->last_use = g_shape_clock;
          g_shape_hits_total++;
          *out_recs = g_shape_glyph_pool + e->glyph_off;
          *out_count = e->glyph_count;
          return KWFEX_CF_ST_OK;
        }
        /* Hash matched but key/text differed -> collision safely rejected! */
        g_shape_coll_rejects_total++;
      }
    }
  }

  g_shape_misses_total++;
  if (fs->hb_pixel_size != pixel_size) {
    hb_font_set_scale(fs->hb_font,
                      static_cast<int>(pixel_size * 64u),
                      static_cast<int>(pixel_size * 64u));
    hb_font_set_ppem(fs->hb_font, pixel_size, pixel_size);
    fs->hb_pixel_size = pixel_size;
  }

  hb_buffer_reset(g_hb_buf);
  if (is_utf16) {
    hb_buffer_add_utf16(g_hb_buf, reinterpret_cast<const uint16_t *>(raw_bytes),
                        static_cast<int>(text_units_or_bytes), 0u, static_cast<int>(text_units_or_bytes));
  } else {
    hb_buffer_add_utf8(g_hb_buf, reinterpret_cast<const char *>(raw_bytes),
                       static_cast<int>(text_units_or_bytes), 0u, static_cast<int>(text_units_or_bytes));
  }
  if (!hb_buffer_allocation_successful(g_hb_buf)) return -21;
  hb_buffer_guess_segment_properties(g_hb_buf);
  if (eff_dir == KTX2_DIR_LTR) hb_buffer_set_direction(g_hb_buf, HB_DIRECTION_LTR);
  else if (eff_dir == KTX2_DIR_RTL) hb_buffer_set_direction(g_hb_buf, HB_DIRECTION_RTL);

  hb_feature_t features[5];
  unsigned int num_features = 0u;
  if (feat & KTX2_FLAG_NO_LIGATURES) {
    features[num_features++] = { HB_TAG('l','i','g','a'), 0u, 0u, static_cast<unsigned int>(-1) };
    features[num_features++] = { HB_TAG('c','l','i','g'), 0u, 0u, static_cast<unsigned int>(-1) };
  }
  if (feat & KTX2_FLAG_NO_KERNING) {
    features[num_features++] = { HB_TAG('k','e','r','n'), 0u, 0u, static_cast<unsigned int>(-1) };
  }
  if (feat & KTX2_FLAG_TNUM) {
    features[num_features++] = { HB_TAG('t','n','u','m'), 1u, 0u, static_cast<unsigned int>(-1) };
  }
  if (feat & KTX2_FLAG_NO_CALT) {
    features[num_features++] = { HB_TAG('c','a','l','t'), 0u, 0u, static_cast<unsigned int>(-1) };
  }
  hb_shape(fs->hb_font, g_hb_buf, num_features ? features : nullptr, num_features);

  unsigned int gcount = 0u;
  const hb_glyph_info_t *ginfo = hb_buffer_get_glyph_infos(g_hb_buf, &gcount);
  const hb_glyph_position_t *gpos = hb_buffer_get_glyph_positions(g_hb_buf, &gcount);
  if (gcount > KTX2_MAX_GLYPHS) return -KWFEX_CF_ST_OVERFLOW;

  if (cacheable && gcount <= KTX2_SHAPE_GLYPH_POOL_LEN) {
    if (text_bytes > (KTX2_SHAPE_TEXT_POOL_BYTES - g_shape_text_top) ||
        gcount > (KTX2_SHAPE_GLYPH_POOL_LEN - g_shape_glyph_top)) {
      shape_cache_reset_internal();
      g_shape_evictions_total++;
    }
    const uint32_t text_off = g_shape_text_top;
    const uint32_t glyph_off = g_shape_glyph_top;
    copy_bytes(g_shape_text_pool + text_off, raw_bytes, text_bytes);
    g_shape_text_top += text_bytes;
    for (uint32_t i = 0u; i < gcount; ++i) {
      g_shape_glyph_pool[glyph_off + i].glyph_id  = ginfo[i].codepoint;
      g_shape_glyph_pool[glyph_off + i].cluster   = ginfo[i].cluster;
      g_shape_glyph_pool[glyph_off + i].x_advance = gpos[i].x_advance;
      g_shape_glyph_pool[glyph_off + i].y_advance = gpos[i].y_advance;
      g_shape_glyph_pool[glyph_off + i].x_offset  = gpos[i].x_offset;
      g_shape_glyph_pool[glyph_off + i].y_offset  = gpos[i].y_offset;
    }
    g_shape_glyph_top += gcount;

    uint32_t slot_idx = base_slot;
    if (g_shape_cache[base_slot].valid) {
      if (!g_shape_cache[base_slot + 1u].valid ||
          g_shape_cache[base_slot + 1u].last_use < g_shape_cache[base_slot].last_use) {
        slot_idx = base_slot + 1u;
      } else {
        g_shape_evictions_total++;
      }
    }
    ktx2_shape_entry_t *e = &g_shape_cache[slot_idx];
    e->valid = 1u;
    e->hash = h;
    e->face_handle = face_handle;
    e->pixel_size = pixel_size;
    e->feature_flags = feat;
    e->direction = eff_dir;
    e->is_utf16 = u16_tag;
    e->text_bytes = text_bytes;
    e->text_off = text_off;
    e->glyph_count = gcount;
    e->glyph_off = glyph_off;
    e->last_use = g_shape_clock;

    *out_recs = g_shape_glyph_pool + glyph_off;
    *out_count = gcount;
    return KWFEX_CF_ST_OK;
  }

  for (uint32_t i = 0u; i < gcount; ++i) {
    g_shape_tmp[i].glyph_id  = ginfo[i].codepoint;
    g_shape_tmp[i].cluster   = ginfo[i].cluster;
    g_shape_tmp[i].x_advance = gpos[i].x_advance;
    g_shape_tmp[i].y_advance = gpos[i].y_advance;
    g_shape_tmp[i].x_offset  = gpos[i].x_offset;
    g_shape_tmp[i].y_offset  = gpos[i].y_offset;
  }
  *out_recs = g_shape_tmp;
  *out_count = gcount;
  return KWFEX_CF_ST_OK;
}

static int32_t execute_shape_and_blit_internal(uint64_t req_va, int is_utf16) {
  ensure_init();
  if (ktx2_dtlb_poll_gen(&g_dtlb, m1_load_u32)) reset_dst_win(0u);
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }

  int32_t rc = 0;
  if ((rc = dtlb_pf_read(req_va, sizeof(ktx2_paragraph_req_t))) != 0) return rc;
  ktx2_paragraph_req_t req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;

  /* Validate contract & bounds BEFORE mutating any guest memory. */
  const uint32_t expected_magic = is_utf16 ? KTX2_UTF16_MAGIC : KTX2_MAGIC;
  const uint32_t max_len = is_utf16 ? KTX2_MAX_UTF16_UNITS : KTX2_MAX_TEXT_BYTES;
  if (req.magic != expected_magic || req.version != KTX2_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.text_len == 0u || req.text_len > max_len) return -KWFEX_CF_ST_BAD_ARG;
  if (req.pixel_size == 0u || req.pixel_size > 128u) return -KWFEX_CF_ST_BAD_ARG;
  if (req.dst_fmt > KTX2_FMT_RGBA) return -KWFEX_CF_ST_BAD_ARG;
  if (req.direction > KTX2_DIR_RTL) return -KWFEX_CF_ST_BAD_ARG;
  if (req.dst_width == 0u || req.dst_width > KTX2_MAX_DIB_W ||
      req.dst_height == 0u || req.dst_height > KTX2_MAX_DIB_H ||
      req.dst_stride < req.dst_width * 4u) return -KWFEX_CF_ST_BAD_ARG;

  const uint32_t text_bytes = is_utf16 ? (req.text_len * 2u) : req.text_len;
  const uint64_t dib_bytes = static_cast<uint64_t>(req.dst_stride) * static_cast<uint64_t>(req.dst_height);
  if (dib_bytes > KTX2_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;

  const uint64_t glyphs_bytes = req.out_glyphs_va
      ? (static_cast<uint64_t>(req.out_glyphs_cap) * sizeof(ktx2_shaped_glyph_t)) : 0u;
  const uint64_t descs_bytes = req.out_metrics_va
      ? (static_cast<uint64_t>(req.out_metrics_cap) * sizeof(ktx2_glyph_desc_t)) : 0u;

  /* Overlap checks (zero aliasing between inputs & outputs). */
  if (ranges_overlap(req.text_va, text_bytes, req.dst_dib_va, dib_bytes) ||
      ranges_overlap(req_va, sizeof(req), req.dst_dib_va, dib_bytes) ||
      (glyphs_bytes && ranges_overlap(req.out_glyphs_va, glyphs_bytes, req.dst_dib_va, dib_bytes)) ||
      (descs_bytes && ranges_overlap(req.out_metrics_va, descs_bytes, req.dst_dib_va, dib_bytes)) ||
      (glyphs_bytes && ranges_overlap(req.out_glyphs_va, glyphs_bytes, req.text_va, text_bytes)) ||
      (descs_bytes && ranges_overlap(req.out_metrics_va, descs_bytes, req.text_va, text_bytes))) {
    return -KWFEX_CF_ST_OVERLAP;
  }

  ktx2_face_slot_t *fs = resolve_face(req.face_handle);
  if (!fs) return -KWFEX_CF_ST_PROT;

  /* Atomic whole-request preflight (COW_RO=-5, CODE_PAGE=-6, UNMAPPED=-1 -> 0 mutations!). */
  if ((rc = dtlb_pf_write(req_va + KTX2_REQ_OUT_OFFSET, KTX2_REQ_OUT_BYTES)) != 0) return rc;
  if ((rc = dtlb_pf_read(req.text_va, text_bytes)) != 0) return rc;
  if ((rc = dtlb_pf_read(req.dst_dib_va, dib_bytes)) != 0) return rc;
  if ((rc = dtlb_pf_write(req.dst_dib_va, dib_bytes)) != 0) return rc;
  if (glyphs_bytes && (rc = dtlb_pf_write(req.out_glyphs_va, glyphs_bytes)) != 0) return rc;
  if (descs_bytes && (rc = dtlb_pf_write(req.out_metrics_va, descs_bytes)) != 0) return rc;

  /* Read UTF-8 or UTF-16LE input text directly from mem0 into private buffer. */
  if (is_utf16) {
    if ((rc = g_read_all(req.text_va, g_utf16_buf, text_bytes)) != 0) return rc;
  } else {
    if ((rc = g_read_all(req.text_va, g_text_buf, text_bytes)) != 0) return rc;
  }

  /* Stage G: KTX2_FLAG_GLYPH_INDICES bypasses HarfBuzz shaping (ETO_GLYPH_INDEX). */
  const int raw_gids = is_utf16 && ((req.flags & KTX2_FLAG_GLYPH_INDICES) != 0u);
  const ktx2_shape_glyph_rec_t *recs = nullptr;
  uint32_t glyph_count = 0u;
  if (raw_gids) {
    glyph_count = req.text_len;
    if (glyph_count > KTX2_MAX_GLYPHS) return -KWFEX_CF_ST_OVERFLOW;
  } else {
    const uint8_t *raw_text = is_utf16 ? reinterpret_cast<const uint8_t *>(g_utf16_buf) : g_text_buf;
    if ((rc = shape_text_cached(
             req.face_handle, fs, req.pixel_size, req.flags, req.direction,
             is_utf16, req.text_len, text_bytes, raw_text, &recs, &glyph_count)) != 0) {
      return rc;
    }
  }

  /* Resolve & rasterize glyphs via real upstream FreeType 2.13.3 + 512-slot glyph cache. */
  const uint32_t mode = (req.flags & KTX2_FLAG_LCD_RGB) ? KTX2_FLAG_LCD_RGB : KTX2_FLAG_GRAY;
  const int32_t line_height_px = static_cast<int32_t>(req.pixel_size + (req.pixel_size / 4u) + 2u);
  const int32_t max_w_26_6 = static_cast<int32_t>(req.max_line_width) * 64;

  int32_t cursor_x_26_6 = 0;
  int32_t line_idx = 0;
  uint32_t run_hits = 0u, run_misses = 0u, glyphs_drawn = 0u, pixels_hit = 0u;

  for (uint32_t i = 0u; i < glyph_count; ++i) {
    const uint32_t gid = raw_gids ? static_cast<uint32_t>(g_utf16_buf[i]) : recs[i].glyph_id;
    const uint32_t cl  = raw_gids ? i : recs[i].cluster;
    if ((rc = cache_lookup_or_raster_gid(
             req.face_handle, fs, req.pixel_size, gid, mode,
             &g_resolved[i], &run_hits, &run_misses)) != 0) {
      return rc;
    }
    const int32_t x_adv = raw_gids ? g_resolved[i].advance_x_26_6 : recs[i].x_advance;
    const int32_t y_adv = raw_gids ? 0 : recs[i].y_advance;
    const int32_t x_off = raw_gids ? 0 : recs[i].x_offset;
    const int32_t y_off = raw_gids ? 0 : recs[i].y_offset;

    if (max_w_26_6 > 0 && cursor_x_26_6 > 0 && (cursor_x_26_6 + x_adv) > max_w_26_6) {
      cursor_x_26_6 = 0;
      line_idx++;
    }

    const int32_t pen_x_px = req.pen_x0 + ktx2_round_26_6(cursor_x_26_6 + x_off);
    const int32_t pen_y_px = req.pen_y0 + line_idx * line_height_px - ktx2_round_26_6(y_off);

    g_shaped[i].glyph_id  = gid;
    g_shaped[i].cluster   = cl;
    g_shaped[i].x_advance = x_adv;
    g_shaped[i].y_advance = y_adv;
    g_shaped[i].x_offset  = x_off;
    g_shaped[i].y_offset  = y_off;
    g_shaped[i].pen_x_px  = pen_x_px;
    g_shaped[i].pen_y_px  = pen_y_px;

    cursor_x_26_6 += x_adv;

    if (g_resolved[i].width > 0u && g_resolved[i].rows > 0u) glyphs_drawn++;

    g_descs[i].glyph_id      = g_resolved[i].glyph_id;
    g_descs[i].pixel_mode    = g_resolved[i].pixel_mode;
    g_descs[i].width         = g_resolved[i].width;
    g_descs[i].rows          = g_resolved[i].rows;
    g_descs[i].pitch         = g_resolved[i].pitch;
    g_descs[i].bitmap_left   = g_resolved[i].bitmap_left;
    g_descs[i].bitmap_top    = g_resolved[i].bitmap_top;
    g_descs[i].byte_len      = g_resolved[i].byte_len;
    g_descs[i].reserved_zero = 0u; /* ZERO private-memory pointer leaks! */
    g_descs[i].bitmap_crc32  = g_resolved[i].bitmap_crc32;
  }

  /* Alpha-blend directly into guest mem0 via 1024-slot 4 KiB VPN cache + SIMD128. */
  const uint64_t dib_end = req.dst_dib_va + dib_bytes;
  reset_dst_win(req.dst_dib_va);

  const int32_t cx0 = req.clip_x0 < 0 ? 0 : req.clip_x0;
  const int32_t cy0 = req.clip_y0 < 0 ? 0 : req.clip_y0;
  const int32_t cx1 = req.clip_x1 > static_cast<int32_t>(req.dst_width) ? static_cast<int32_t>(req.dst_width) : req.clip_x1;
  const int32_t cy1 = req.clip_y1 > static_cast<int32_t>(req.dst_height) ? static_cast<int32_t>(req.dst_height) : req.clip_y1;

  if (cx0 < cx1 && cy0 < cy1) {
    for (uint32_t i = 0u; i < glyph_count; ++i) {
      if ((rc = blend_glyph_into_mem1(
               req.dst_dib_va, dib_end, req.dst_stride, req.dst_fmt,
               cx0, cy0, cx1, cy1, req.fg_argb,
               g_shaped[i].pen_x_px, g_shaped[i].pen_y_px,
               &g_resolved[i], &pixels_hit)) != 0) {
        return rc;
      }
    }
  }

  /* Publish shaped glyphs & FreeType descriptors (zero pointer leaks, LP64 transparent). */
  if (req.out_glyphs_va && req.out_glyphs_cap > 0u) {
    const uint32_t n_write = glyph_count < req.out_glyphs_cap ? glyph_count : req.out_glyphs_cap;
    if ((rc = g_write_all(req.out_glyphs_va, g_shaped, n_write * static_cast<uint32_t>(sizeof(ktx2_shaped_glyph_t)))) != 0) {
      return rc;
    }
  }
  if (req.out_metrics_va && req.out_metrics_cap > 0u) {
    const uint32_t n_write = glyph_count < req.out_metrics_cap ? glyph_count : req.out_metrics_cap;
    if ((rc = g_write_all(req.out_metrics_va, g_descs, n_write * static_cast<uint32_t>(sizeof(ktx2_glyph_desc_t)))) != 0) {
      return rc;
    }
  }

  const uint32_t out_stats[8] = {
    glyph_count,
    glyphs_drawn,
    run_hits,
    run_misses,
    pixels_hit,
    static_cast<uint32_t>(cursor_x_26_6),
    static_cast<uint32_t>(line_idx + 1),
    0u /* status_out = KWFEX_CF_ST_OK */
  };
  return g_write_all(req_va + KTX2_REQ_OUT_OFFSET, out_stats, KTX2_REQ_OUT_BYTES);
}

extern "C" int32_t ktx2_shape_and_blit_paragraph(uint64_t req_va) {
  return execute_shape_and_blit_internal(req_va, 0);
}

extern "C" int32_t ktx2_shape_and_blit_utf16_v1(uint64_t req_va) {
  return execute_shape_and_blit_internal(req_va, 1);
}

/* Stage D: Multi-run UTF-16LE document batch in ONE Wasm call.
 * 100% atomic multi-run preflight: if ANY run hits UNMAPPED (-1), COW_RO (-5),
 * CODE_PAGE (-6), or OVERLAP (-7), ZERO bytes are mutated across runs 0..N-1. */
extern "C" int32_t ktx2_shape_and_blit_utf16_batch_v1(uint64_t req_va) {
  ensure_init();
  if (ktx2_dtlb_poll_gen(&g_dtlb, m1_load_u32)) reset_dst_win(0u);
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }

  int32_t rc = 0;
  if ((rc = dtlb_pf_read(req_va, sizeof(ktx2_utf16_batch_req_t))) != 0) return rc;
  ktx2_utf16_batch_req_t req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;

  if (req.magic != KTX2_UTF16_BATCH_MAGIC || req.version != KTX2_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.run_count == 0u || req.run_count > KTX2_MAX_BATCH_RUNS) return -KWFEX_CF_ST_BAD_ARG;
  if (req.dst_fmt > KTX2_FMT_RGBA || req.direction > KTX2_DIR_RTL) return -KWFEX_CF_ST_BAD_ARG;
  if (req.dst_width == 0u || req.dst_width > KTX2_MAX_DIB_W ||
      req.dst_height == 0u || req.dst_height > KTX2_MAX_DIB_H ||
      req.dst_stride < req.dst_width * 4u) return -KWFEX_CF_ST_BAD_ARG;

  const uint64_t dib_bytes = static_cast<uint64_t>(req.dst_stride) * static_cast<uint64_t>(req.dst_height);
  if (dib_bytes > KTX2_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  const uint64_t runs_bytes = static_cast<uint64_t>(req.run_count) * sizeof(ktx2_utf16_run_t);

  if (ranges_overlap(req_va, sizeof(req), req.dst_dib_va, dib_bytes) ||
      ranges_overlap(req.runs_va, runs_bytes, req.dst_dib_va, dib_bytes)) {
    return -KWFEX_CF_ST_OVERLAP;
  }

  ktx2_face_slot_t *fs = resolve_face(req.face_handle);
  if (!fs) return -KWFEX_CF_ST_PROT;

  /* Atomic whole-batch preflight: req_out + runs[] + entire dst DIB. */
  if ((rc = dtlb_pf_write(req_va + KTX2_BATCH_REQ_OUT_OFFSET, KTX2_BATCH_REQ_OUT_BYTES)) != 0) return rc;
  if ((rc = dtlb_pf_read(req.runs_va, runs_bytes)) != 0) return rc;
  if ((rc = dtlb_pf_read(req.dst_dib_va, dib_bytes)) != 0) return rc;
  if ((rc = dtlb_pf_write(req.dst_dib_va, dib_bytes)) != 0) return rc;

  if ((rc = g_read_all(req.runs_va, g_batch_runs, static_cast<uint32_t>(runs_bytes))) != 0) return rc;

  /* Atomic validation & read-preflight across ALL runs BEFORE mutating any DIB byte. */
  for (uint32_t r = 0u; r < req.run_count; ++r) {
    const ktx2_utf16_run_t &run = g_batch_runs[r];
    if (run.text_units == 0u || run.text_units > KTX2_MAX_UTF16_UNITS) return -KWFEX_CF_ST_BAD_ARG;
    if (run.pixel_size == 0u || run.pixel_size > 128u) return -KWFEX_CF_ST_BAD_ARG;
    const uint32_t run_fid = KTX2_UNPACK_FACE_ID(run.flags);
    if (run_fid != 0u &&
        (run_fid >= KTX2_MAX_FACES || !g_faces[run_fid].used || !g_faces[run_fid].ft_face || !g_faces[run_fid].hb_font)) {
      return -KWFEX_CF_ST_PROT;
    }
    const uint32_t tbytes = run.text_units * 2u;
    if (ranges_overlap(run.text_va, tbytes, req.dst_dib_va, dib_bytes)) return -KWFEX_CF_ST_OVERLAP;
    if ((rc = dtlb_pf_read(run.text_va, tbytes)) != 0) return rc;
  }

  /* Execute all runs with ONE shared 1024-slot 4 KiB VPN write window! */
  const uint64_t dib_end = req.dst_dib_va + dib_bytes;
  reset_dst_win(req.dst_dib_va);
  const int32_t max_w_26_6 = static_cast<int32_t>(req.max_line_width) * 64;

  uint32_t total_glyphs = 0u, total_drawn = 0u, total_hits = 0u, total_misses = 0u, total_px = 0u;

  for (uint32_t r = 0u; r < req.run_count; ++r) {
    const ktx2_utf16_run_t &run = g_batch_runs[r];
    const uint32_t run_fid = KTX2_UNPACK_FACE_ID(run.flags);
    ktx2_face_slot_t *run_fs = fs;
    uint64_t run_fh = req.face_handle;
    if (run_fid != 0u) {
      run_fs = &g_faces[run_fid];
      run_fh = (static_cast<uint64_t>(run_fs->gen) << 32u) | static_cast<uint64_t>(run_fid + 1u);
    }
    const uint32_t tbytes = run.text_units * 2u;
    if ((rc = g_read_all(run.text_va, g_utf16_buf, tbytes)) != 0) return rc;

    const ktx2_shape_glyph_rec_t *recs = nullptr;
    uint32_t glyph_count = 0u;
    if ((rc = shape_text_cached(
             run_fh, run_fs, run.pixel_size, run.flags, req.direction,
             1, run.text_units, tbytes,
             reinterpret_cast<const uint8_t *>(g_utf16_buf),
             &recs, &glyph_count)) != 0) {
      return rc;
    }

    const uint32_t mode = (run.flags & KTX2_FLAG_LCD_RGB) ? KTX2_FLAG_LCD_RGB : KTX2_FLAG_GRAY;
    const int32_t line_height_px = static_cast<int32_t>(run.pixel_size + (run.pixel_size / 4u) + 2u);
    const int32_t cx0 = run.clip_x0 < 0 ? 0 : run.clip_x0;
    const int32_t cy0 = run.clip_y0 < 0 ? 0 : run.clip_y0;
    const int32_t cx1 = run.clip_x1 > static_cast<int32_t>(req.dst_width) ? static_cast<int32_t>(req.dst_width) : run.clip_x1;
    const int32_t cy1 = run.clip_y1 > static_cast<int32_t>(req.dst_height) ? static_cast<int32_t>(req.dst_height) : run.clip_y1;

    int32_t cursor_x_26_6 = 0;
    int32_t line_idx = 0;
    total_glyphs += glyph_count;

    for (uint32_t i = 0u; i < glyph_count; ++i) {
      const uint32_t gid = recs[i].glyph_id;
      const int32_t x_adv = recs[i].x_advance;
      const int32_t x_off = recs[i].x_offset;
      const int32_t y_off = recs[i].y_offset;
      if (max_w_26_6 > 0 && cursor_x_26_6 > 0 && (cursor_x_26_6 + x_adv) > max_w_26_6) {
        cursor_x_26_6 = 0;
        line_idx++;
      }
      const int32_t pen_x_px = run.pen_x0 + ktx2_round_26_6(cursor_x_26_6 + x_off);
      const int32_t pen_y_px = run.pen_y0 + line_idx * line_height_px - ktx2_round_26_6(y_off);
      cursor_x_26_6 += x_adv;

      if ((rc = cache_lookup_or_raster_gid(
               run_fh, run_fs, run.pixel_size, gid, mode,
               &g_resolved[i], &total_hits, &total_misses)) != 0) {
        return rc;
      }
      if (g_resolved[i].width > 0u && g_resolved[i].rows > 0u) total_drawn++;

      if (cx0 < cx1 && cy0 < cy1) {
        if ((rc = blend_glyph_into_mem1(
                 req.dst_dib_va, dib_end, req.dst_stride, req.dst_fmt,
                 cx0, cy0, cx1, cy1, run.fg_argb,
                 pen_x_px, pen_y_px, &g_resolved[i], &total_px)) != 0) {
          return rc;
        }
      }
    }
  }

  const uint32_t out_stats[8] = {
    req.run_count,
    total_glyphs,
    total_drawn,
    total_hits,
    total_misses,
    total_px,
    0u,
    0u /* status_out = KWFEX_CF_ST_OK */
  };
  return g_write_all(req_va + KTX2_BATCH_REQ_OUT_OFFSET, out_stats, KTX2_BATCH_REQ_OUT_BYTES);
}

/* Stage F: UTF-16LE text-extent & baseline metrics (GetTextExtentPoint32W / ScriptPlace).
 * ZERO rasterization; reuses Stage E collision-verified shaping cache; 0r/0w inline DTLB. */
static int32_t g_measure_advances[KTX2_MAX_GLYPHS];

extern "C" int32_t ktx2_measure_utf16_v1(uint64_t req_va) {
  ensure_init();
  if (ktx2_dtlb_poll_gen(&g_dtlb, m1_load_u32)) reset_dst_win(0u);
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }

  int32_t rc = 0;
  if ((rc = dtlb_pf_read(req_va, sizeof(ktx2_measure_utf16_req_t))) != 0) return rc;
  ktx2_measure_utf16_req_t req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;

  if (req.magic != KTX2_MEASURE_UTF16_MAGIC || req.version != KTX2_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.text_units == 0u || req.text_units > KTX2_MAX_UTF16_UNITS) return -KWFEX_CF_ST_BAD_ARG;
  if (req.pixel_size == 0u || req.pixel_size > 128u) return -KWFEX_CF_ST_BAD_ARG;
  if (req.direction > KTX2_DIR_RTL) return -KWFEX_CF_ST_BAD_ARG;

  const uint32_t text_bytes = req.text_units * 2u;
  const uint64_t adv_bytes = req.out_advances_va
      ? (static_cast<uint64_t>(req.out_advances_cap) * 4ull) : 0u;
  if (ranges_overlap(req.text_va, text_bytes, req_va + KTX2_MEASURE_REQ_OUT_OFFSET, KTX2_MEASURE_REQ_OUT_BYTES) ||
      (adv_bytes && ranges_overlap(req.text_va, text_bytes, req.out_advances_va, adv_bytes)) ||
      (adv_bytes && ranges_overlap(req_va, sizeof(req), req.out_advances_va, adv_bytes))) {
    return -KWFEX_CF_ST_OVERLAP;
  }

  ktx2_face_slot_t *fs = resolve_face(req.face_handle);
  if (!fs) return -KWFEX_CF_ST_PROT;

  if ((rc = dtlb_pf_write(req_va + KTX2_MEASURE_REQ_OUT_OFFSET, KTX2_MEASURE_REQ_OUT_BYTES)) != 0) return rc;
  if ((rc = dtlb_pf_read(req.text_va, text_bytes)) != 0) return rc;
  if (adv_bytes && (rc = dtlb_pf_write(req.out_advances_va, adv_bytes)) != 0) return rc;

  if ((rc = g_read_all(req.text_va, g_utf16_buf, text_bytes)) != 0) return rc;

  if (fs->ft_pixel_size != req.pixel_size) {
    const FT_Error ferr = FT_Set_Pixel_Sizes(fs->ft_face, 0u, req.pixel_size);
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    fs->ft_pixel_size = req.pixel_size;
    fs->last_glyph_valid = 0u;
  }

  const ktx2_shape_glyph_rec_t *recs = nullptr;
  uint32_t glyph_count = 0u;
  if ((rc = shape_text_cached(
           req.face_handle, fs, req.pixel_size, req.flags, req.direction,
           1, req.text_units, text_bytes,
           reinterpret_cast<const uint8_t *>(g_utf16_buf),
           &recs, &glyph_count)) != 0) {
    return rc;
  }

  int32_t total_adv = 0;
  for (uint32_t i = 0u; i < glyph_count; ++i) {
    total_adv += recs[i].x_advance;
    if (req.out_advances_va && i < req.out_advances_cap) g_measure_advances[i] = recs[i].x_advance;
  }

  if (req.out_advances_va && req.out_advances_cap > 0u) {
    const uint32_t n_write = glyph_count < req.out_advances_cap ? glyph_count : req.out_advances_cap;
    if (n_write > 0u && (rc = g_write_all(req.out_advances_va, g_measure_advances, n_write * 4u)) != 0) {
      return rc;
    }
  }

  const int32_t out_stats[6] = {
    total_adv,
    ktx2_round_26_6(total_adv),
    ktx2_round_26_6(static_cast<int32_t>(fs->ft_face->size->metrics.ascender)),
    ktx2_round_26_6(static_cast<int32_t>(fs->ft_face->size->metrics.descender)),
    static_cast<int32_t>(glyph_count),
    0 /* status_out = KWFEX_CF_ST_OK */
  };
  return g_write_all(req_va + KTX2_MEASURE_REQ_OUT_OFFSET, out_stats, KTX2_MEASURE_REQ_OUT_BYTES);
}

/* Stage G: Batched UTF-16LE measure (KWXC op 17, GetTextExtentPoint32W batch).
 * 100% atomic multi-item preflight; zero rasterizations; 0r/0w/0pfR/0pfW inline DTLB. */
static ktx2_measure_item_t g_measure_items[KTX2_MAX_BATCH_RUNS];

extern "C" int32_t ktx2_measure_utf16_batch_v1(uint64_t req_va) {
  ensure_init();
  if (ktx2_dtlb_poll_gen(&g_dtlb, m1_load_u32)) reset_dst_win(0u);
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }

  int32_t rc = 0;
  if ((rc = dtlb_pf_read(req_va, sizeof(ktx2_measure_batch_req_t))) != 0) return rc;
  ktx2_measure_batch_req_t req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;

  if (req.magic != KTX2_MEASURE_BATCH_MAGIC || req.version != KTX2_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.item_count == 0u || req.item_count > KTX2_MAX_BATCH_RUNS) return -KWFEX_CF_ST_BAD_ARG;

  const uint64_t items_bytes = static_cast<uint64_t>(req.item_count) * sizeof(ktx2_measure_item_t);
  if (ranges_overlap(req_va, sizeof(req), req.items_va, items_bytes)) return -KWFEX_CF_ST_OVERLAP;

  ktx2_face_slot_t *fs = resolve_face(req.face_handle);
  if (!fs) return -KWFEX_CF_ST_PROT;

  if ((rc = dtlb_pf_write(req_va + KTX2_MEASURE_BATCH_REQ_OUT_OFFSET, KTX2_MEASURE_BATCH_REQ_OUT_BYTES)) != 0) return rc;
  if ((rc = dtlb_pf_read(req.items_va, items_bytes)) != 0) return rc;
  if ((rc = dtlb_pf_write(req.items_va, items_bytes)) != 0) return rc;
  if ((rc = g_read_all(req.items_va, g_measure_items, static_cast<uint32_t>(items_bytes))) != 0) return rc;

  /* Atomic validation & read-preflight across ALL items BEFORE mutating any output. */
  for (uint32_t i = 0u; i < req.item_count; ++i) {
    const ktx2_measure_item_t &it = g_measure_items[i];
    if (it.text_units == 0u || it.text_units > KTX2_MAX_UTF16_UNITS) return -KWFEX_CF_ST_BAD_ARG;
    if (it.pixel_size == 0u || it.pixel_size > 128u) return -KWFEX_CF_ST_BAD_ARG;
    if (it.direction > KTX2_DIR_RTL) return -KWFEX_CF_ST_BAD_ARG;
    const uint32_t tbytes = it.text_units * 2u;
    if (ranges_overlap(it.text_va, tbytes, req.items_va, items_bytes) ||
        ranges_overlap(it.text_va, tbytes, req_va + KTX2_MEASURE_BATCH_REQ_OUT_OFFSET, KTX2_MEASURE_BATCH_REQ_OUT_BYTES)) {
      return -KWFEX_CF_ST_OVERLAP;
    }
    if ((rc = dtlb_pf_read(it.text_va, tbytes)) != 0) return rc;
  }

  uint32_t total_glyphs = 0u;
  for (uint32_t i = 0u; i < req.item_count; ++i) {
    ktx2_measure_item_t &it = g_measure_items[i];
    const uint32_t tbytes = it.text_units * 2u;
    if ((rc = g_read_all(it.text_va, g_utf16_buf, tbytes)) != 0) return rc;

    if (fs->ft_pixel_size != it.pixel_size) {
      const FT_Error ferr = FT_Set_Pixel_Sizes(fs->ft_face, 0u, it.pixel_size);
      if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
      fs->ft_pixel_size = it.pixel_size;
      fs->last_glyph_valid = 0u;
    }

    const ktx2_shape_glyph_rec_t *recs = nullptr;
    uint32_t gcount = 0u;
    if ((rc = shape_text_cached(
             req.face_handle, fs, it.pixel_size, it.flags, it.direction,
             1, it.text_units, tbytes,
             reinterpret_cast<const uint8_t *>(g_utf16_buf),
             &recs, &gcount)) != 0) {
      return rc;
    }

    int32_t total_adv = 0;
    for (uint32_t g = 0u; g < gcount; ++g) total_adv += recs[g].x_advance;
    it.out_advance_26_6 = total_adv;
    it.out_width_px = ktx2_round_26_6(total_adv);
    it.out_ascent_px = ktx2_round_26_6(static_cast<int32_t>(fs->ft_face->size->metrics.ascender));
    it.out_descent_px = ktx2_round_26_6(static_cast<int32_t>(fs->ft_face->size->metrics.descender));
    total_glyphs += gcount;
  }

  if ((rc = g_write_all(req.items_va, g_measure_items, static_cast<uint32_t>(items_bytes))) != 0) return rc;
  const uint32_t out_stats[4] = { req.item_count, total_glyphs, 0u, 0u };
  return g_write_all(req_va + KTX2_MEASURE_BATCH_REQ_OUT_OFFSET, out_stats, KTX2_MEASURE_BATCH_REQ_OUT_BYTES);
}

/* Stage J: GetTextMetricsW + GetGlyphIndicesW (KWXC op 18).
 * Exact FreeType metrics (ascent/descent/height/max_advance/underline_pos/underline_thickness)
 * + UTF-16LE (incl. surrogate pairs) -> uint16_t glyph indices straight to mem0 via inline DTLB. */
static uint16_t g_mapped_gids[KTX2_MAX_UTF16_UNITS];

extern "C" int32_t ktx2_get_text_metrics_v1(uint64_t req_va) {
  ensure_init();
  if (ktx2_dtlb_poll_gen(&g_dtlb, m1_load_u32)) reset_dst_win(0u);
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }

  int32_t rc = 0;
  if ((rc = dtlb_pf_read(req_va, sizeof(ktx2_text_metrics_req_t))) != 0) return rc;
  ktx2_text_metrics_req_t req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;

  if (req.magic != KTX2_TEXT_METRICS_MAGIC || req.version != KTX2_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.pixel_size == 0u || req.pixel_size > 4096u) return -KWFEX_CF_ST_BAD_ARG;
  if (req.text_units > KTX2_MAX_UTF16_UNITS) return -KWFEX_CF_ST_BAD_ARG;
  if (req.face_id >= KTX2_MAX_FACES) return -KWFEX_CF_ST_BAD_ARG;

  ktx2_face_slot_t *fs = nullptr;
  if (req.face_id != 0u) {
    fs = &g_faces[req.face_id];
    if (!fs->used || !fs->ft_face) return -KWFEX_CF_ST_PROT;
  } else {
    fs = resolve_face(req.face_handle);
    if (!fs) return -KWFEX_CF_ST_PROT;
  }

  const uint32_t text_bytes = req.text_units * 2u;
  const uint64_t gid_bytes = (req.out_glyph_ids_va && req.text_units > 0u)
      ? (static_cast<uint64_t>(req.out_glyph_ids_cap) * 2ull) : 0u;
  if ((text_bytes && ranges_overlap(req.text_va, text_bytes, req_va + KTX2_METRICS_REQ_OUT_OFFSET, KTX2_METRICS_REQ_OUT_BYTES)) ||
      (gid_bytes && text_bytes && ranges_overlap(req.text_va, text_bytes, req.out_glyph_ids_va, gid_bytes)) ||
      (gid_bytes && ranges_overlap(req_va, sizeof(req), req.out_glyph_ids_va, gid_bytes))) {
    return -KWFEX_CF_ST_OVERLAP;
  }

  /* Atomic preflight BEFORE mutating any guest memory. */
  if ((rc = dtlb_pf_write(req_va + KTX2_METRICS_REQ_OUT_OFFSET, KTX2_METRICS_REQ_OUT_BYTES)) != 0) return rc;
  if (text_bytes && (rc = dtlb_pf_read(req.text_va, text_bytes)) != 0) return rc;
  if (gid_bytes && (rc = dtlb_pf_write(req.out_glyph_ids_va, gid_bytes)) != 0) return rc;

  if (fs->ft_pixel_size != req.pixel_size) {
    const FT_Error ferr = FT_Set_Pixel_Sizes(fs->ft_face, 0u, req.pixel_size);
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    fs->ft_pixel_size = req.pixel_size;
    fs->last_glyph_valid = 0u;
  }

  uint32_t mapped = 0u;
  if (text_bytes > 0u) {
    if ((rc = g_read_all(req.text_va, g_utf16_buf, text_bytes)) != 0) return rc;
    for (uint32_t i = 0u; i < req.text_units; ) {
      uint32_t cp = g_utf16_buf[i++];
      if (cp >= 0xd800u && cp <= 0xdbffu && i < req.text_units) {
        const uint32_t lo = g_utf16_buf[i];
        if (lo >= 0xdc00u && lo <= 0xdfffu) {
          cp = 0x10000u + (((cp - 0xd800u) << 10u) | (lo - 0xdc00u));
          i++;
        }
      }
      const uint16_t gid = static_cast<uint16_t>(lookup_char_index(fs, cp));
      if (req.out_glyph_ids_va && mapped < req.out_glyph_ids_cap) g_mapped_gids[mapped] = gid;
      mapped++;
    }
    if (req.out_glyph_ids_va && req.out_glyph_ids_cap > 0u) {
      const uint32_t n_write = mapped < req.out_glyph_ids_cap ? mapped : req.out_glyph_ids_cap;
      if (n_write > 0u && (rc = g_write_all(req.out_glyph_ids_va, g_mapped_gids, n_write * 2u)) != 0) {
        return rc;
      }
    }
  }

  const FT_Size_Metrics &m = fs->ft_face->size->metrics;
  const int32_t asc = static_cast<int32_t>(m.ascender);
  const int32_t desc = static_cast<int32_t>(m.descender);
  const int32_t height = static_cast<int32_t>(m.height);
  const int32_t max_adv = static_cast<int32_t>(m.max_advance);
  const int32_t ul_pos = static_cast<int32_t>(FT_MulFix(fs->ft_face->underline_position, m.y_scale));
  const int32_t ul_thk = static_cast<int32_t>(FT_MulFix(fs->ft_face->underline_thickness, m.y_scale));

  const int32_t out_stats[12] = {
    ktx2_round_26_6(asc),
    ktx2_round_26_6(desc),
    ktx2_round_26_6(height),
    ktx2_round_26_6(max_adv),
    ktx2_round_26_6(ul_pos),
    ktx2_round_26_6(ul_thk),
    asc,
    desc,
    height,
    max_adv,
    static_cast<int32_t>(mapped),
    0 /* status_out = KWFEX_CF_ST_OK */
  };
  return g_write_all(req_va + KTX2_METRICS_REQ_OUT_OFFSET, out_stats, KTX2_METRICS_REQ_OUT_BYTES);
}

/* Stage K: Win32/Wine GetGlyphOutlineW (KWXC op 19).
 * Supports GGO_METRICS, GGO_NATIVE (bbox/advance), GGO_GRAY8_BITMAP (0..64),
 * GGO_WINE_AA16 (0..16), plus optional KTX2_GGO_GLYPH_INDEX (0x80).
 * Writes DWORD-aligned glyph bitmap straight to GuestVA via inline DTLB. */
static uint8_t g_ggo_buf[KTX2_MAX_GGO_BITMAP];

extern "C" int32_t ktx2_get_glyph_outline_metrics_v1(uint64_t req_va) {
  ensure_init();
  if (ktx2_dtlb_poll_gen(&g_dtlb, m1_load_u32)) reset_dst_win(0u);
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }

  int32_t rc = 0;
  if ((rc = dtlb_pf_read(req_va, sizeof(ktx2_glyph_outline_req_t))) != 0) return rc;
  ktx2_glyph_outline_req_t req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;

  if (req.magic != KTX2_GLYPH_OUTLINE_MAGIC || req.version != KTX2_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.pixel_size == 0u || req.pixel_size > 128u) return -KWFEX_CF_ST_BAD_ARG;
  if (req.face_id >= KTX2_MAX_FACES) return -KWFEX_CF_ST_BAD_ARG;
  if (req.reserved_zero != 0u || req.aux_zero != 0u) return -KWFEX_CF_ST_BAD_ARG;

  const uint32_t fmt = req.format & KTX2_GGO_FMT_MASK;
  if (fmt != KTX2_GGO_METRICS && fmt != KTX2_GGO_BITMAP && fmt != KTX2_GGO_NATIVE &&
      fmt != KTX2_GGO_GRAY2_BITMAP && fmt != KTX2_GGO_GRAY4_BITMAP &&
      fmt != KTX2_GGO_GRAY8_BITMAP && fmt != KTX2_GGO_WINE_AA16) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  const int is_mono = (fmt == KTX2_GGO_BITMAP);
  const int needs_bitmap = (is_mono || fmt == KTX2_GGO_GRAY2_BITMAP ||
                            fmt == KTX2_GGO_GRAY4_BITMAP || fmt == KTX2_GGO_GRAY8_BITMAP ||
                            fmt == KTX2_GGO_WINE_AA16);

  ktx2_face_slot_t *fs = nullptr;
  if (req.face_id != 0u) {
    fs = &g_faces[req.face_id];
    if (!fs->used || !fs->ft_face) return -KWFEX_CF_ST_PROT;
  } else {
    fs = resolve_face(req.face_handle);
    if (!fs) return -KWFEX_CF_ST_PROT;
  }

  /* Atomic overlap & output-header preflight BEFORE mutating guest memory. */
  if (needs_bitmap && req.out_bitmap_va != 0u && req.out_bitmap_cap > 0u) {
    if (ranges_overlap(req_va, sizeof(req), req.out_bitmap_va, req.out_bitmap_cap)) {
      return -KWFEX_CF_ST_OVERLAP;
    }
  }
  if ((rc = dtlb_pf_write(req_va + KTX2_GGO_REQ_OUT_OFFSET, KTX2_GGO_REQ_OUT_BYTES)) != 0) return rc;

  if (fs->ft_pixel_size != req.pixel_size) {
    const FT_Error ferr = FT_Set_Pixel_Sizes(fs->ft_face, 0u, req.pixel_size);
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    fs->ft_pixel_size = req.pixel_size;
    fs->last_glyph_valid = 0u;
  }

  const int wine_exact = (req.format & KTX2_GGO_WINE_EXACT) != 0u;
  const uint32_t load_mode = wine_exact ? (is_mono ? 3u : 1u) : (is_mono ? 4u : 2u);
  const uint32_t gid = (req.format & KTX2_GGO_GLYPH_INDEX)
      ? req.char_or_glyph
      : lookup_char_index(fs, req.char_or_glyph);

  FT_Error ferr = 0;
  if (!(fs->last_glyph_valid && fs->last_glyph_px == req.pixel_size &&
        fs->last_glyph_gid == gid && fs->last_glyph_mode == load_mode)) {
    fs->last_glyph_valid = 0u;
    if (wine_exact) {
      /* Exact match to Wine/GE-Proton dlls/win32u/freetype.c:3073-3081,3155-3167 */
      const FT_Int base_lflags = FT_LOAD_NO_BITMAP | (is_mono ? FT_LOAD_TARGET_MONO : FT_LOAD_TARGET_NORMAL);
      ferr = FT_Load_Glyph(fs->ft_face, gid, base_lflags | FT_LOAD_PEDANTIC);
      if (ferr != 0) ferr = FT_Load_Glyph(fs->ft_face, gid, base_lflags);
      if (ferr != 0) ferr = FT_Load_Glyph(fs->ft_face, gid, base_lflags | FT_LOAD_NO_HINTING);
    } else {
      ferr = FT_Load_Glyph(fs->ft_face, gid, is_mono ? FT_LOAD_TARGET_MONO : FT_LOAD_DEFAULT);
    }
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    fs->last_glyph_valid = 1u;
    fs->last_glyph_px = req.pixel_size;
    fs->last_glyph_gid = gid;
    fs->last_glyph_mode = load_mode;
  }

  FT_GlyphSlot slot = fs->ft_face->glyph;
  FT_BBox cbox = { 0, 0, 0, 0 };
  if (!wine_exact && slot->format == FT_GLYPH_FORMAT_OUTLINE) {
    FT_Outline_Get_CBox(&slot->outline, &cbox);
  }

  int32_t cell_inc_x = 0;
  int32_t cell_inc_y = 0;
  uint32_t bw = 0u, bh = 0u, pitch = 0u, bytes = 0u;
  int32_t origin_x = 0, origin_y = 0;

  if (wine_exact) {
    /* Exact match to Wine freetype.c get_transformed_bbox / compute_metrics / get_antialias_glyph_bitmap */
    const FT_Glyph_Metrics &m = slot->metrics;
    const FT_Pos bx_min = m.horiBearingX & -64;
    const FT_Pos bx_max = (m.horiBearingX + m.width + 63) & -64;
    const FT_Pos by_max = (m.horiBearingY + 63) & -64;
    const FT_Pos by_min = (m.horiBearingY - m.height) & -64;
    const uint32_t wpx = static_cast<uint32_t>((bx_max - bx_min) >> 6);
    const uint32_t hpx = static_cast<uint32_t>((by_max - by_min) >> 6);
    const uint32_t gp = is_mono ? (((wpx + 31u) >> 5u) << 2u) : ((wpx + 3u) & ~3u);
    const uint64_t total64 = static_cast<uint64_t>(gp) * static_cast<uint64_t>(hpx);
    if (needs_bitmap && total64 > KTX2_MAX_GGO_BITMAP) return -KWFEX_CF_ST_OVERFLOW;

    bw = wpx;
    bh = hpx;
    origin_x = static_cast<int32_t>(bx_min >> 6);
    origin_y = static_cast<int32_t>(by_max >> 6);
    cell_inc_x = static_cast<int32_t>(m.horiAdvance >> 6);
    cell_inc_y = 0;
    cbox.xMin = bx_min;
    cbox.yMin = by_min;
    cbox.xMax = bx_max;
    cbox.yMax = by_max;

    if (needs_bitmap) {
      if (slot->format != FT_GLYPH_FORMAT_OUTLINE) return -45;
      pitch = gp;
      bytes = static_cast<uint32_t>(total64);
      if (req.out_bitmap_va != 0u && req.out_bitmap_cap > 0u && bytes > 0u) {
        if (req.out_bitmap_cap < bytes) return -KWFEX_CF_ST_OVERFLOW;
        uint64_t direct_off = 0u;
        const int32_t sl = (bytes <= KTX2_MAX_SLICE_BYTES)
            ? dtlb_sl_write(req.out_bitmap_va, static_cast<int32_t>(bytes), &direct_off) : 0;
        if (sl < 0) return sl;
        const int direct_ok = (sl == static_cast<int32_t>(bytes));
        if (!direct_ok && (rc = dtlb_pf_write(req.out_bitmap_va, bytes)) != 0) return rc;
        zero_bytes(g_ggo_buf, bytes);
        /* FT_Outline_Translate mutates slot->outline in place -> invalidate cached load! */
        fs->last_glyph_valid = 0u;
        FT_Outline_Translate(&slot->outline, -bx_min, -by_min);
        FT_Bitmap ft_bmp;
        ft_bmp.rows = hpx;
        ft_bmp.width = wpx;
        ft_bmp.pitch = static_cast<int>(gp);
        ft_bmp.buffer = g_ggo_buf;
        ft_bmp.num_grays = is_mono ? 1 : 256;
        ft_bmp.pixel_mode = is_mono ? FT_PIXEL_MODE_MONO : FT_PIXEL_MODE_GRAY;
        ft_bmp.palette_mode = 0;
        ft_bmp.palette = nullptr;
        ferr = FT_Outline_Get_Bitmap(g_ft_lib, &slot->outline, &ft_bmp);
        if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
        /* Wine get_max_level(): GRAY2=4 (5/256), GRAY4=16 (17/256), GRAY8=64 (65/256), GRAY16=255 (raw). */
        uint32_t gmul = 0u;
        if (fmt == KTX2_GGO_GRAY2_BITMAP) gmul = 5u;
        else if (fmt == KTX2_GGO_GRAY4_BITMAP) gmul = 17u;
        else if (fmt == KTX2_GGO_GRAY8_BITMAP) gmul = 65u;
        if (direct_ok) {
          /* Single-span DTLB hit: fuse SIMD128 i16x8 scale directly into guest mem0
           * (skips redundant dtlb_pf_write + intermediate g_ggo_buf store + copy_p2g). */
          if (gmul != 0u) {
            uint32_t i = 0u;
#ifdef __wasm_simd128__
            const v128_t vm = wasm_i16x8_splat(static_cast<int16_t>(gmul));
            for (; i + 16u <= bytes; i += 16u) {
              const v128_t v = wasm_v128_load(g_ggo_buf + i);
              const v128_t lo = wasm_u16x8_shr(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(v), vm), 8);
              const v128_t hi = wasm_u16x8_shr(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(v), vm), 8);
              m1_store_v128(direct_off + static_cast<uint64_t>(i), wasm_u8x16_narrow_i16x8(lo, hi));
            }
#endif
            const uint32_t tail = i;
            for (; i < bytes; ++i) {
              g_ggo_buf[i] = static_cast<uint8_t>((static_cast<uint32_t>(g_ggo_buf[i]) * gmul) >> 8u);
            }
            if (tail < bytes) {
              m1_copy_p2g(direct_off + static_cast<uint64_t>(tail),
                          g_ggo_buf + tail,
                          static_cast<uint64_t>(bytes - tail));
            }
          } else {
            m1_copy_p2g(direct_off, g_ggo_buf, static_cast<uint64_t>(bytes));
          }
        } else {
          if (gmul != 0u) {
            uint32_t i = 0u;
#ifdef __wasm_simd128__
            const v128_t vm = wasm_i16x8_splat(static_cast<int16_t>(gmul));
            for (; i + 16u <= bytes; i += 16u) {
              const v128_t v = wasm_v128_load(g_ggo_buf + i);
              const v128_t lo = wasm_u16x8_shr(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(v), vm), 8);
              const v128_t hi = wasm_u16x8_shr(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(v), vm), 8);
              wasm_v128_store(g_ggo_buf + i, wasm_u8x16_narrow_i16x8(lo, hi));
            }
#endif
            for (; i < bytes; ++i) {
              g_ggo_buf[i] = static_cast<uint8_t>((static_cast<uint32_t>(g_ggo_buf[i]) * gmul) >> 8u);
            }
          }
          if ((rc = g_write_all(req.out_bitmap_va, g_ggo_buf, bytes)) != 0) return rc;
        }
      }
    } else {
      /* For GGO_METRICS, stash exact Wine abcB = max(1, (metrics.width + 63) >> 6) in out_pitch. */
      const uint32_t abc_b = static_cast<uint32_t>((m.width + 63) >> 6);
      pitch = abc_b ? abc_b : 1u;
      bytes = 0u;
    }
  } else {
    cell_inc_x = ktx2_round_26_6(static_cast<int32_t>(slot->advance.x));
    cell_inc_y = ktx2_round_26_6(static_cast<int32_t>(slot->advance.y));
    if (needs_bitmap) {
      fs->last_glyph_valid = 0u;
      ferr = FT_Render_Glyph(slot, is_mono ? FT_RENDER_MODE_MONO : FT_RENDER_MODE_NORMAL);
      if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
      const FT_Bitmap &bmp = slot->bitmap;
      bw = bmp.width;
      bh = bmp.rows;
      origin_x = slot->bitmap_left;
      origin_y = slot->bitmap_top;
      pitch = is_mono ? (((bw + 31u) >> 5u) << 2u) : ((bw + 3u) & ~3u);
      const uint64_t total64 = static_cast<uint64_t>(pitch) * static_cast<uint64_t>(bh);
      if (total64 > KTX2_MAX_GGO_BITMAP) return -KWFEX_CF_ST_OVERFLOW;
      bytes = static_cast<uint32_t>(total64);

      if (req.out_bitmap_va != 0u && bytes > 0u) {
        if (req.out_bitmap_cap < bytes) return -KWFEX_CF_ST_OVERFLOW;
        if ((rc = dtlb_pf_write(req.out_bitmap_va, bytes)) != 0) return rc;
        if (is_mono) {
          if (bmp.pixel_mode != FT_PIXEL_MODE_MONO) return -45;
          const uint32_t row_bytes = (bw + 7u) >> 3u;
          for (uint32_t y = 0u; y < bh; ++y) {
            const uint8_t *srow = bmp.buffer +
                (bmp.pitch < 0 ? static_cast<int>(bh - 1u - y) * (-bmp.pitch)
                               : static_cast<int>(y) * bmp.pitch);
            uint8_t *drow = g_ggo_buf + y * pitch;
            for (uint32_t x = 0u; x < row_bytes; ++x) drow[x] = srow[x];
            for (uint32_t x = row_bytes; x < pitch; ++x) drow[x] = 0u;
          }
        } else {
          if (bmp.pixel_mode != FT_PIXEL_MODE_GRAY) return -45;
          uint32_t levels = 64u;
          if (fmt == KTX2_GGO_GRAY2_BITMAP) levels = 4u;
          else if (fmt == KTX2_GGO_GRAY4_BITMAP || fmt == KTX2_GGO_WINE_AA16) levels = 16u;
          for (uint32_t y = 0u; y < bh; ++y) {
            const uint8_t *srow = bmp.buffer +
                (bmp.pitch < 0 ? static_cast<int>(bh - 1u - y) * (-bmp.pitch)
                               : static_cast<int>(y) * bmp.pitch);
            uint8_t *drow = g_ggo_buf + y * pitch;
            for (uint32_t x = 0u; x < bw; ++x) {
              drow[x] = static_cast<uint8_t>((static_cast<uint32_t>(srow[x]) * levels + 127u) / 255u);
            }
            for (uint32_t x = bw; x < pitch; ++x) drow[x] = 0u;
          }
        }
        if ((rc = g_write_all(req.out_bitmap_va, g_ggo_buf, bytes)) != 0) return rc;
      }
    } else {
      bw = static_cast<uint32_t>(ktx2_round_26_6(static_cast<int32_t>(slot->metrics.width)));
      bh = static_cast<uint32_t>(ktx2_round_26_6(static_cast<int32_t>(slot->metrics.height)));
      origin_x = ktx2_round_26_6(static_cast<int32_t>(slot->metrics.horiBearingX));
      origin_y = ktx2_round_26_6(static_cast<int32_t>(slot->metrics.horiBearingY));
      pitch = (bw + 3u) & ~3u;
      bytes = pitch * bh;
    }
  }

  const int32_t out_stats[14] = {
    static_cast<int32_t>(gid),
    static_cast<int32_t>(bw),
    static_cast<int32_t>(bh),
    origin_x,
    origin_y,
    cell_inc_x,
    cell_inc_y,
    static_cast<int32_t>(cbox.xMin),
    static_cast<int32_t>(cbox.yMin),
    static_cast<int32_t>(cbox.xMax),
    static_cast<int32_t>(cbox.yMax),
    static_cast<int32_t>(pitch),
    static_cast<int32_t>(bytes),
    0 /* status_out = KWFEX_CF_ST_OK */
  };
  return g_write_all(req_va + KTX2_GGO_REQ_OUT_OFFSET, out_stats, KTX2_GGO_REQ_OUT_BYTES);
}

/* Stage L: Batched Win32/Wine GetGlyphOutlineW (KWXC op 20).
 * Processes 1..64 glyphs in ONE Wasm call / ONE poll_gen() with 100% atomic preflight
 * (neither items_va nor out_bitmap_va is mutated on any fault/overflow). */
static ktx2_ggo_batch_item_t g_ggo_batch_items[KTX2_MAX_GGO_BATCH];
static uint8_t g_ggo_batch_bmp[KTX2_MAX_GGO_BATCH_BITMAP];

extern "C" int32_t ktx2_get_glyph_outline_batch_v1(uint64_t req_va) {
  ensure_init();
  if (ktx2_dtlb_poll_gen(&g_dtlb, m1_load_u32)) reset_dst_win(0u);
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }

  int32_t rc = 0;
  if ((rc = dtlb_pf_read(req_va, sizeof(ktx2_ggo_batch_req_t))) != 0) return rc;
  ktx2_ggo_batch_req_t req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;

  if (req.magic != KTX2_GGO_BATCH_MAGIC || req.version != KTX2_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.item_count == 0u || req.item_count > KTX2_MAX_GGO_BATCH) return -KWFEX_CF_ST_BAD_ARG;
  if (req.pixel_size == 0u || req.pixel_size > 128u) return -KWFEX_CF_ST_BAD_ARG;

  const uint32_t fmt_raw = req.format_and_face & 0xffu;
  const uint32_t fmt = fmt_raw & KTX2_GGO_FMT_MASK;
  const uint32_t use_gid = fmt_raw & KTX2_GGO_GLYPH_INDEX;
  const uint32_t face_id = (req.format_and_face >> 16u) & 0x7u;
  if ((req.format_and_face & ~0x000700ffu) != 0u) return -KWFEX_CF_ST_BAD_ARG;
  if (fmt != KTX2_GGO_METRICS && fmt != KTX2_GGO_NATIVE &&
      fmt != KTX2_GGO_GRAY8_BITMAP && fmt != KTX2_GGO_WINE_AA16) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  const int needs_bitmap = (fmt == KTX2_GGO_GRAY8_BITMAP || fmt == KTX2_GGO_WINE_AA16);

  ktx2_face_slot_t *fs = nullptr;
  if (face_id != 0u) {
    fs = &g_faces[face_id];
    if (!fs->used || !fs->ft_face) return -KWFEX_CF_ST_PROT;
  } else {
    fs = resolve_face(req.face_handle);
    if (!fs) return -KWFEX_CF_ST_PROT;
  }

  const uint64_t items_bytes = static_cast<uint64_t>(req.item_count) * sizeof(ktx2_ggo_batch_item_t);
  if (ranges_overlap(req_va, sizeof(req), req.items_va, items_bytes) ||
      (needs_bitmap && req.out_bitmap_va != 0u && req.out_bitmap_cap > 0u &&
       (ranges_overlap(req_va, sizeof(req), req.out_bitmap_va, req.out_bitmap_cap) ||
        ranges_overlap(req.items_va, items_bytes, req.out_bitmap_va, req.out_bitmap_cap)))) {
    return -KWFEX_CF_ST_OVERLAP;
  }

  /* Atomic preflight BEFORE mutating any guest memory. */
  if ((rc = dtlb_pf_read(req.items_va, items_bytes)) != 0) return rc;
  if ((rc = dtlb_pf_write(req.items_va, items_bytes)) != 0) return rc;
  if ((rc = dtlb_pf_write(req_va + KTX2_GGO_BATCH_OUT_OFFSET, KTX2_GGO_BATCH_OUT_BYTES)) != 0) return rc;

  if ((rc = g_read_all(req.items_va, g_ggo_batch_items, static_cast<uint32_t>(items_bytes))) != 0) return rc;

  if (fs->ft_pixel_size != req.pixel_size) {
    const FT_Error ferr = FT_Set_Pixel_Sizes(fs->ft_face, 0u, req.pixel_size);
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    fs->ft_pixel_size = req.pixel_size;
    fs->last_glyph_valid = 0u;
  }

  uint32_t cursor = 0u;
  const uint32_t levels = (fmt == KTX2_GGO_WINE_AA16) ? 16u : 64u;
  for (uint32_t i = 0u; i < req.item_count; ++i) {
    ktx2_ggo_batch_item_t &it = g_ggo_batch_items[i];
    const uint32_t gid = use_gid
        ? it.char_or_glyph
        : lookup_char_index(fs, it.char_or_glyph);

    fs->last_glyph_valid = 0u;
    FT_Error ferr = FT_Load_Glyph(fs->ft_face, gid, FT_LOAD_DEFAULT);
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    FT_GlyphSlot slot = fs->ft_face->glyph;
    FT_BBox cbox = { 0, 0, 0, 0 };
    if (slot->format == FT_GLYPH_FORMAT_OUTLINE) FT_Outline_Get_CBox(&slot->outline, &cbox);

    it.out_glyph_index = gid;
    it.out_cell_inc_x = ktx2_round_26_6(static_cast<int32_t>(slot->advance.x));
    it.out_cell_inc_y = ktx2_round_26_6(static_cast<int32_t>(slot->advance.y));
    it.out_cbox_x_min = static_cast<int32_t>(cbox.xMin);
    it.out_cbox_y_min = static_cast<int32_t>(cbox.yMin);
    it.out_cbox_x_max = static_cast<int32_t>(cbox.xMax);
    it.out_cbox_y_max = static_cast<int32_t>(cbox.yMax);

    if (needs_bitmap) {
      fs->last_glyph_valid = 0u;
      ferr = FT_Render_Glyph(slot, FT_RENDER_MODE_NORMAL);
      if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
      const FT_Bitmap &bmp = slot->bitmap;
      const uint32_t bw = bmp.width, bh = bmp.rows;
      const uint32_t pitch = (bw + 3u) & ~3u;
      const uint64_t bytes64 = static_cast<uint64_t>(pitch) * static_cast<uint64_t>(bh);
      if (bytes64 > KTX2_MAX_GGO_BITMAP) return -KWFEX_CF_ST_OVERFLOW;
      const uint32_t bytes = static_cast<uint32_t>(bytes64);
      if (bytes > (KTX2_MAX_GGO_BATCH_BITMAP - cursor)) return -KWFEX_CF_ST_OVERFLOW;
      if (req.out_bitmap_va != 0u && bytes > req.out_bitmap_cap - (cursor <= req.out_bitmap_cap ? cursor : req.out_bitmap_cap)) {
        return -KWFEX_CF_ST_OVERFLOW;
      }
      if (req.out_bitmap_va != 0u && (cursor + bytes) > req.out_bitmap_cap) return -KWFEX_CF_ST_OVERFLOW;

      it.out_black_box_x = bw;
      it.out_black_box_y = bh;
      it.out_origin_x = slot->bitmap_left;
      it.out_origin_y = slot->bitmap_top;
      it.out_bitmap_off = cursor;
      it.out_bitmap_meta = (pitch << 16u) | (bytes & 0xffffu);

      if (req.out_bitmap_va != 0u && bytes > 0u) {
        if (bmp.pixel_mode != FT_PIXEL_MODE_GRAY) return -45;
        for (uint32_t y = 0u; y < bh; ++y) {
          const uint8_t *srow = bmp.buffer +
              (bmp.pitch < 0 ? static_cast<int>(bh - 1u - y) * (-bmp.pitch)
                             : static_cast<int>(y) * bmp.pitch);
          uint8_t *drow = g_ggo_batch_bmp + cursor + y * pitch;
          for (uint32_t x = 0u; x < bw; ++x) {
            drow[x] = static_cast<uint8_t>((static_cast<uint32_t>(srow[x]) * levels + 127u) / 255u);
          }
          for (uint32_t x = bw; x < pitch; ++x) drow[x] = 0u;
        }
      }
      cursor += bytes;
    } else {
      const uint32_t bw = static_cast<uint32_t>(ktx2_round_26_6(static_cast<int32_t>(slot->metrics.width)));
      const uint32_t bh = static_cast<uint32_t>(ktx2_round_26_6(static_cast<int32_t>(slot->metrics.height)));
      const uint32_t pitch = (bw + 3u) & ~3u;
      const uint32_t bytes = pitch * bh;
      it.out_black_box_x = bw;
      it.out_black_box_y = bh;
      it.out_origin_x = ktx2_round_26_6(static_cast<int32_t>(slot->metrics.horiBearingX));
      it.out_origin_y = ktx2_round_26_6(static_cast<int32_t>(slot->metrics.horiBearingY));
      it.out_bitmap_off = cursor;
      it.out_bitmap_meta = (pitch << 16u) | (bytes & 0xffffu);
      cursor += bytes;
    }
  }

  /* Preflight packed bitmap arena BEFORE writing ANY guest buffer (100% atomic!). */
  if (needs_bitmap && req.out_bitmap_va != 0u && cursor > 0u) {
    if ((rc = dtlb_pf_write(req.out_bitmap_va, cursor)) != 0) return rc;
    if ((rc = g_write_all(req.out_bitmap_va, g_ggo_batch_bmp, cursor)) != 0) return rc;
  }
  if ((rc = g_write_all(req.items_va, g_ggo_batch_items, static_cast<uint32_t>(items_bytes))) != 0) return rc;
  const uint32_t out_stats[4] = { req.item_count, cursor, 0u, 0u };
  return g_write_all(req_va + KTX2_GGO_BATCH_OUT_OFFSET, out_stats, KTX2_GGO_BATCH_OUT_BYTES);
}

/* Stage M: GetCharABCWidthsW + GetCharWidth32W + OpenType GPOS kerning-pair batch (KWXC op 21).
 * Zero rasterization; computes exact Win32 ABC invariant (a + b + c == round(adv))
 * and exact HarfBuzz GPOS kern deltas straight to GuestVA via inline DTLB. */
static ktx2_abc_entry_t g_abc_buf[KTX2_MAX_ABC_CHARS];
static ktx2_kern_pair_t g_kern_buf[KTX2_MAX_KERN_PAIRS];

static int32_t shape_pair_adv(hb_font_t *hfont, uint32_t lcp, uint32_t rcp, uint32_t kern_on) {
  const uint32_t cps[2] = { lcp, rcp };
  hb_buffer_reset(g_hb_buf);
  hb_buffer_add_codepoints(g_hb_buf, cps, 2, 0u, 2);
  if (!hb_buffer_allocation_successful(g_hb_buf)) return 0;
  hb_buffer_set_direction(g_hb_buf, HB_DIRECTION_LTR);
  hb_buffer_guess_segment_properties(g_hb_buf);
  const hb_feature_t feats[3] = {
    { HB_TAG('l','i','g','a'), 0u, 0u, static_cast<unsigned int>(-1) },
    { HB_TAG('c','l','i','g'), 0u, 0u, static_cast<unsigned int>(-1) },
    { HB_TAG('k','e','r','n'), kern_on, 0u, static_cast<unsigned int>(-1) },
  };
  hb_shape(hfont, g_hb_buf, feats, 3u);
  unsigned int gcount = 0u;
  const hb_glyph_position_t *gpos = hb_buffer_get_glyph_positions(g_hb_buf, &gcount);
  int32_t adv = 0;
  for (unsigned int i = 0u; i < gcount; ++i) adv += gpos[i].x_advance;
  return adv;
}

extern "C" int32_t ktx2_get_char_abc_widths_v1(uint64_t req_va) {
  ensure_init();
  if (ktx2_dtlb_poll_gen(&g_dtlb, m1_load_u32)) reset_dst_win(0u);
  if (!g_ft_lib || !g_hb_buf) {
    const int32_t irc = ktx2_init();
    if (irc != 0) return irc;
  }

  int32_t rc = 0;
  if ((rc = dtlb_pf_read(req_va, sizeof(ktx2_abc_widths_req_t))) != 0) return rc;
  ktx2_abc_widths_req_t req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;

  if (req.magic != KTX2_ABC_WIDTHS_MAGIC || req.version != KTX2_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.pixel_size == 0u || req.pixel_size > 128u) return -KWFEX_CF_ST_BAD_ARG;
  if (req.char_count > KTX2_MAX_ABC_CHARS || req.kern_pair_count > KTX2_MAX_KERN_PAIRS) return -KWFEX_CF_ST_BAD_ARG;
  if (req.face_id >= KTX2_MAX_FACES || req.flags != 0u || req.aux_zero != 0u) return -KWFEX_CF_ST_BAD_ARG;

  ktx2_face_slot_t *fs = nullptr;
  if (req.face_id != 0u) {
    fs = &g_faces[req.face_id];
    if (!fs->used || !fs->ft_face) return -KWFEX_CF_ST_PROT;
  } else {
    fs = resolve_face(req.face_handle);
    if (!fs) return -KWFEX_CF_ST_PROT;
  }

  const uint64_t abc_bytes = (req.out_abc_va && req.char_count)
      ? (static_cast<uint64_t>(req.char_count) * sizeof(ktx2_abc_entry_t)) : 0u;
  const uint64_t kern_bytes = (req.kern_pairs_va && req.kern_pair_count)
      ? (static_cast<uint64_t>(req.kern_pair_count) * sizeof(ktx2_kern_pair_t)) : 0u;
  if ((abc_bytes && ranges_overlap(req_va, sizeof(req), req.out_abc_va, abc_bytes)) ||
      (kern_bytes && ranges_overlap(req_va, sizeof(req), req.kern_pairs_va, kern_bytes)) ||
      (abc_bytes && kern_bytes && ranges_overlap(req.out_abc_va, abc_bytes, req.kern_pairs_va, kern_bytes))) {
    return -KWFEX_CF_ST_OVERLAP;
  }

  /* Atomic preflight BEFORE mutating any guest memory. */
  if ((rc = dtlb_pf_write(req_va + KTX2_ABC_REQ_OUT_OFFSET, KTX2_ABC_REQ_OUT_BYTES)) != 0) return rc;
  if (abc_bytes && (rc = dtlb_pf_write(req.out_abc_va, abc_bytes)) != 0) return rc;
  if (kern_bytes) {
    if ((rc = dtlb_pf_read(req.kern_pairs_va, kern_bytes)) != 0) return rc;
    if ((rc = dtlb_pf_write(req.kern_pairs_va, kern_bytes)) != 0) return rc;
  }

  uint32_t chars_done = 0u;
  if (abc_bytes > 0u) {
    if (fs->ft_pixel_size != req.pixel_size) {
      const FT_Error ferr = FT_Set_Pixel_Sizes(fs->ft_face, 0u, req.pixel_size);
      if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
      fs->ft_pixel_size = req.pixel_size;
      fs->last_glyph_valid = 0u;
    }
    for (uint32_t i = 0u; i < req.char_count; ++i) {
      const uint32_t cp = req.first_char + i;
      const uint32_t gid = lookup_char_index(fs, cp);
      fs->last_glyph_valid = 0u;
      const FT_Error ferr = FT_Load_Glyph(fs->ft_face, gid, FT_LOAD_DEFAULT);
      if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
      const FT_GlyphSlot slot = fs->ft_face->glyph;
      const int32_t adv = static_cast<int32_t>(slot->advance.x);
      const int32_t a = ktx2_round_26_6(static_cast<int32_t>(slot->metrics.horiBearingX));
      const int32_t b = ktx2_round_26_6(static_cast<int32_t>(slot->metrics.width));
      const int32_t c = ktx2_round_26_6(adv) - a - b;
      g_abc_buf[i] = { a, b, c, adv };
      chars_done++;
    }
  }

  uint32_t pairs_done = 0u, nonzero_kern = 0u;
  if (kern_bytes > 0u) {
    if ((rc = g_read_all(req.kern_pairs_va, g_kern_buf, static_cast<uint32_t>(kern_bytes))) != 0) return rc;
    if (fs->hb_pixel_size != req.pixel_size) {
      hb_font_set_scale(fs->hb_font,
                        static_cast<int>(req.pixel_size * 64u),
                        static_cast<int>(req.pixel_size * 64u));
      hb_font_set_ppem(fs->hb_font, req.pixel_size, req.pixel_size);
      fs->hb_pixel_size = req.pixel_size;
    }
    for (uint32_t i = 0u; i < req.kern_pair_count; ++i) {
      const int32_t ak = shape_pair_adv(fs->hb_font, g_kern_buf[i].left_cp, g_kern_buf[i].right_cp, 1u);
      const int32_t an = shape_pair_adv(fs->hb_font, g_kern_buf[i].left_cp, g_kern_buf[i].right_cp, 0u);
      const int32_t delta = ak - an;
      g_kern_buf[i].kern_26_6 = delta;
      if (delta != 0) nonzero_kern++;
      pairs_done++;
    }
  }

  if (abc_bytes > 0u && (rc = g_write_all(req.out_abc_va, g_abc_buf, static_cast<uint32_t>(abc_bytes))) != 0) return rc;
  if (kern_bytes > 0u && (rc = g_write_all(req.kern_pairs_va, g_kern_buf, static_cast<uint32_t>(kern_bytes))) != 0) return rc;
  const uint32_t out_stats[4] = { chars_done, pairs_done, nonzero_kern, 0u };
  return g_write_all(req_va + KTX2_ABC_REQ_OUT_OFFSET, out_stats, KTX2_ABC_REQ_OUT_BYTES);
}
