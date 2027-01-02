/* SPDX-License-Identifier: MIT
 *
 * KTX1 — Coarse-Grained Batched Text-Run Rasterize + DIB Composite (wasm64).
 *
 * Runs real unmodified upstream FreeType 2.13.3 (FTL license, zero GPL) inside
 * resident wasm64 private memory with:
 *   - Opaque (gen<<32)|(slot+1) face handles (zero mem0 pointer escape!)
 *   - Resident 128-entry LRU glyph-bitmap cache in a 256 KiB private slab pool
 *   - Atomic whole-run GuestVA preflight (COW_RO=-5, CODE_PAGE=-6, UNMAPPED=-1
 *     leave 0 bytes mutated on the guest DIB!)
 *   - Direct alpha-over compositing into guest BGRA/RGBA DIB via page-slices
 *   - ZERO env.* / WASI imports (only the 6 kwfex_guestva_raw/backing_raw imports)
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

#include "coarse_fastmem_v1.h"
#include "ktx1_contract_v1.h"

extern "C" {
  void *kwfex_ft_priv_alloc(size_t size);
  void *kwfex_ft_priv_realloc(void *ptr, size_t new_size);
  void  kwfex_ft_priv_free(void *ptr);
  uint32_t kwfex_ft_priv_alloc_count(void);
  uint32_t kwfex_ft_priv_free_count(void);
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
  uint32_t mode;       /* KTX1_FLAG_GRAY or KTX1_FLAG_LCD_RGB */
  uint32_t pixel_mode; /* FT_PIXEL_MODE_GRAY or FT_PIXEL_MODE_LCD */
  uint32_t width;      /* In bytes/samples (3x pixel width for LCD) */
  uint32_t rows;
  int32_t  pitch;
  int32_t  bitmap_left;
  int32_t  bitmap_top;
  uint32_t byte_len;
  uint32_t pool_off;
  uint32_t last_use;
};

static ktx1_cache_entry_t g_cache[KTX1_CACHE_SLOTS];
static uint8_t g_cache_pool[KTX1_CACHE_POOL_BYTES] __attribute__((aligned(16)));
static uint32_t g_cache_pool_top = 0u;
static uint32_t g_cache_clock = 0u;
static uint32_t g_cache_hits_total = 0u;
static uint32_t g_cache_misses_total = 0u;

/* Scratch buffers in Wasm-private memory (never escaped to GuestVA) */
static ktx1_glyph_item_v1 g_items[KTX1_MAX_ITEMS];
static uint8_t g_row_buf[KTX1_MAX_DIB_W * 4u];
static constexpr uint32_t KTX1_BAND_BYTES = 1024u * 1024u;
static uint8_t g_band_buf[KTX1_BAND_BYTES];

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

static void zero_bytes(void *p, size_t n) {
  volatile uint8_t *vp = static_cast<volatile uint8_t *>(p);
  for (size_t i = 0u; i < n; ++i) vp[i] = 0u;
}
static void copy_bytes(void *dst, const void *src, size_t n) {
  volatile uint8_t *d = static_cast<volatile uint8_t *>(dst);
  const uint8_t *s = static_cast<const uint8_t *>(src);
  for (size_t i = 0u; i < n; ++i) d[i] = s[i];
}

static void cache_reset_internal(void) {
  for (uint32_t i = 0u; i < KTX1_CACHE_SLOTS; ++i) g_cache[i].valid = 0u;
  g_cache_pool_top = 0u;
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
    ktx1_resolved_glyph_t *out, uint32_t *run_hits, uint32_t *run_misses,
    int allow_pool_reset) {
  g_cache_clock++;
  for (uint32_t i = 0u; i < KTX1_CACHE_SLOTS; ++i) {
    ktx1_cache_entry_t *e = &g_cache[i];
    if (e->valid && e->face_handle == face_handle &&
        e->pixel_size == pixel_size && e->codepoint == codepoint && e->mode == mode) {
      e->last_use = g_cache_clock;
      out->width = e->width;
      out->rows = e->rows;
      out->pitch = e->pitch;
      out->bitmap_left = e->bitmap_left;
      out->bitmap_top = e->bitmap_top;
      out->pixel_mode = e->pixel_mode;
      out->byte_len = e->byte_len;
      out->pixels = e->byte_len > 0u ? (g_cache_pool + e->pool_off) : nullptr;
      (*run_hits)++;
      g_cache_hits_total++;
      return KWFEX_CF_ST_OK;
    }
  }

  (*run_misses)++;
  g_cache_misses_total++;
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
      ? static_cast<uint32_t>(-s->bitmap.pitch)
      : static_cast<uint32_t>(s->bitmap.pitch);
  const uint32_t byte_len = s->bitmap.rows * abs_pitch;

  if (byte_len > KTX1_CACHE_POOL_BYTES) {
    if (byte_len > sizeof(g_fallback_bmp)) return -KWFEX_CF_ST_OVERFLOW;
    copy_bytes(g_fallback_bmp, s->bitmap.buffer, byte_len);
    out->width = s->bitmap.width;
    out->rows = s->bitmap.rows;
    out->pitch = s->bitmap.pitch;
    out->bitmap_left = s->bitmap_left;
    out->bitmap_top = s->bitmap_top;
    out->pixel_mode = s->bitmap.pixel_mode;
    out->byte_len = byte_len;
    out->pixels = g_fallback_bmp;
    return KWFEX_CF_ST_OK;
  }

  /* Pick empty or LRU slot */
  uint32_t slot_idx = 0u;
  uint32_t oldest = 0xffffffffu;
  for (uint32_t i = 0u; i < KTX1_CACHE_SLOTS; ++i) {
    if (!g_cache[i].valid) { slot_idx = i; break; }
    if (g_cache[i].last_use < oldest) { oldest = g_cache[i].last_use; slot_idx = i; }
  }

  const uint32_t aligned = (byte_len + 15u) & ~15u;
  if (aligned > KTX1_CACHE_POOL_BYTES - g_cache_pool_top) {
    if (allow_pool_reset) {
      cache_reset_internal();
      slot_idx = 0u;
    } else if (byte_len <= sizeof(g_fallback_bmp)) {
      if (byte_len > 0u && s->bitmap.buffer) copy_bytes(g_fallback_bmp, s->bitmap.buffer, byte_len);
      out->width = s->bitmap.width;
      out->rows = s->bitmap.rows;
      out->pitch = s->bitmap.pitch;
      out->bitmap_left = s->bitmap_left;
      out->bitmap_top = s->bitmap_top;
      out->pixel_mode = s->bitmap.pixel_mode;
      out->byte_len = byte_len;
      out->pixels = byte_len > 0u ? g_fallback_bmp : nullptr;
      return KWFEX_CF_ST_OK;
    } else {
      return -KWFEX_CF_ST_OVERFLOW;
    }
  }

  const uint32_t pool_off = g_cache_pool_top;
  if (byte_len > 0u && s->bitmap.buffer) {
    copy_bytes(g_cache_pool + pool_off, s->bitmap.buffer, byte_len);
    g_cache_pool_top += aligned;
  }

  ktx1_cache_entry_t *e = &g_cache[slot_idx];
  e->valid = 1u;
  e->face_handle = face_handle;
  e->pixel_size = pixel_size;
  e->codepoint = codepoint;
  e->mode = mode;
  e->pixel_mode = s->bitmap.pixel_mode;
  e->width = s->bitmap.width;
  e->rows = s->bitmap.rows;
  e->pitch = s->bitmap.pitch;
  e->bitmap_left = s->bitmap_left;
  e->bitmap_top = s->bitmap_top;
  e->byte_len = byte_len;
  e->pool_off = pool_off;
  e->last_use = g_cache_clock;

  out->width = e->width;
  out->rows = e->rows;
  out->pitch = e->pitch;
  out->bitmap_left = e->bitmap_left;
  out->bitmap_top = e->bitmap_top;
  out->pixel_mode = e->pixel_mode;
  out->byte_len = e->byte_len;
  out->pixels = byte_len > 0u ? (g_cache_pool + pool_off) : nullptr;
  return KWFEX_CF_ST_OK;
}

#ifdef __wasm_simd128__
/* Bit-exact (x + 127) / 255 for all x in [0, 65025] using zero division. */
static inline v128_t ktx1_div255_round_u16x8(v128_t x) {
  const v128_t n = wasm_i16x8_add(x, wasm_i16x8_splat(127));
  const v128_t t = wasm_i16x8_add(wasm_i16x8_add(n, wasm_i16x8_splat(1)), wasm_u16x8_shr(n, 8));
  return wasm_u16x8_shr(t, 8);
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

static uint32_t blend_glyph_into_buf(
    uint8_t *buf, uint32_t buf_y0, uint32_t buf_h, uint32_t dst_stride, uint32_t dst_fmt,
    int32_t clip_x0, int32_t clip_y0, int32_t clip_x1, int32_t clip_y1,
    uint32_t fg_argb, int32_t pen_x, int32_t pen_y, const ktx1_resolved_glyph_t *g) {
  if (g->width == 0u || g->rows == 0u || !g->pixels) return 0u;
  const uint32_t fg_a = (fg_argb >> 24u) & 0xffu;
  const uint8_t fg_r = static_cast<uint8_t>((fg_argb >> 16u) & 0xffu);
  const uint8_t fg_g = static_cast<uint8_t>((fg_argb >> 8u) & 0xffu);
  const uint8_t fg_b = static_cast<uint8_t>(fg_argb & 0xffu);
  if (fg_a == 0u) return 0u;

  const int is_lcd = (g->pixel_mode == FT_PIXEL_MODE_LCD);
  const uint32_t px_w = is_lcd ? (g->width / 3u) : g->width;
  const int32_t gx0 = pen_x + g->bitmap_left;
  const int32_t gy0 = pen_y - g->bitmap_top;
  const uint32_t abs_pitch = g->pitch < 0 ? static_cast<uint32_t>(-g->pitch) : static_cast<uint32_t>(g->pitch);

  int32_t y_lo = gy0 < clip_y0 ? clip_y0 : gy0;
  int32_t y_hi = (gy0 + static_cast<int32_t>(g->rows)) > clip_y1 ? clip_y1 : (gy0 + static_cast<int32_t>(g->rows));
  if (y_lo < static_cast<int32_t>(buf_y0)) y_lo = static_cast<int32_t>(buf_y0);
  if (y_hi > static_cast<int32_t>(buf_y0 + buf_h)) y_hi = static_cast<int32_t>(buf_y0 + buf_h);
  int32_t x_lo = gx0 < clip_x0 ? clip_x0 : gx0;
  int32_t x_hi = (gx0 + static_cast<int32_t>(px_w)) > clip_x1 ? clip_x1 : (gx0 + static_cast<int32_t>(px_w));
  const uint32_t r_i = (dst_fmt == KTX1_FMT_BGRA) ? 2u : 0u;
  const uint32_t b_i = (dst_fmt == KTX1_FMT_BGRA) ? 0u : 2u;

#ifdef __wasm_simd128__
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t a_mask = wasm_i16x8_make(0, 0, 0, -1, 0, 0, 0, -1);
  const int16_t c0 = (dst_fmt == KTX1_FMT_BGRA) ? fg_b : fg_r;
  const int16_t c2 = (dst_fmt == KTX1_FMT_BGRA) ? fg_r : fg_b;
  const v128_t fg16 = wasm_i16x8_make(c0, fg_g, c2, 0, c0, fg_g, c2, 0);
#endif

  uint32_t pixels_hit = 0u;
  for (int32_t dy = y_lo; dy < y_hi; ++dy) {
    const uint32_t src_r = static_cast<uint32_t>(dy - gy0);
    const uint8_t *srow = g->pitch >= 0
        ? (g->pixels + src_r * abs_pitch)
        : (g->pixels + (g->rows - 1u - src_r) * abs_pitch);
    uint8_t *drow = buf + static_cast<uint32_t>(dy - static_cast<int32_t>(buf_y0)) * dst_stride;
    int32_t dx = x_lo;
#ifdef __wasm_simd128__
    if (is_lcd) {
      for (; dx + 4 <= x_hi; dx += 4) {
        const uint32_t sc = static_cast<uint32_t>(dx - gx0) * 3u;
        const uint8_t *sp = srow + sc;
        const uint32_t ar0 = (static_cast<uint32_t>(sp[0])  * fg_a + 127u) / 255u;
        const uint32_t ag0 = (static_cast<uint32_t>(sp[1])  * fg_a + 127u) / 255u;
        const uint32_t ab0 = (static_cast<uint32_t>(sp[2])  * fg_a + 127u) / 255u;
        const uint32_t ar1 = (static_cast<uint32_t>(sp[3])  * fg_a + 127u) / 255u;
        const uint32_t ag1 = (static_cast<uint32_t>(sp[4])  * fg_a + 127u) / 255u;
        const uint32_t ab1 = (static_cast<uint32_t>(sp[5])  * fg_a + 127u) / 255u;
        const uint32_t ar2 = (static_cast<uint32_t>(sp[6])  * fg_a + 127u) / 255u;
        const uint32_t ag2 = (static_cast<uint32_t>(sp[7])  * fg_a + 127u) / 255u;
        const uint32_t ab2 = (static_cast<uint32_t>(sp[8])  * fg_a + 127u) / 255u;
        const uint32_t ar3 = (static_cast<uint32_t>(sp[9])  * fg_a + 127u) / 255u;
        const uint32_t ag3 = (static_cast<uint32_t>(sp[10]) * fg_a + 127u) / 255u;
        const uint32_t ab3 = (static_cast<uint32_t>(sp[11]) * fg_a + 127u) / 255u;
        const uint32_t am0 = ar0 > ag0 ? (ar0 > ab0 ? ar0 : ab0) : (ag0 > ab0 ? ag0 : ab0);
        const uint32_t am1 = ar1 > ag1 ? (ar1 > ab1 ? ar1 : ab1) : (ag1 > ab1 ? ag1 : ab1);
        const uint32_t am2 = ar2 > ag2 ? (ar2 > ab2 ? ar2 : ab2) : (ag2 > ab2 ? ag2 : ab2);
        const uint32_t am3 = ar3 > ag3 ? (ar3 > ab3 ? ar3 : ab3) : (ag3 > ab3 ? ag3 : ab3);
        if ((am0 | am1 | am2 | am3) == 0u) continue;
        pixels_hit += (am0 != 0u) + (am1 != 0u) + (am2 != 0u) + (am3 != 0u);
        uint8_t *dp = drow + static_cast<uint32_t>(dx) * 4u;
        const v128_t dv = wasm_v128_load(dp);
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
        wasm_v128_store(dp, wasm_u8x16_narrow_i16x8(lo, hi));
      }
    } else {
      for (; dx + 4 <= x_hi; dx += 4) {
        const uint8_t *sp = srow + static_cast<uint32_t>(dx - gx0);
        const uint32_t c_or = static_cast<uint32_t>(sp[0]) | sp[1] | sp[2] | sp[3];
        if (c_or == 0u) continue;
        const uint32_t ea0 = (static_cast<uint32_t>(sp[0]) * fg_a + 127u) / 255u;
        const uint32_t ea1 = (static_cast<uint32_t>(sp[1]) * fg_a + 127u) / 255u;
        const uint32_t ea2 = (static_cast<uint32_t>(sp[2]) * fg_a + 127u) / 255u;
        const uint32_t ea3 = (static_cast<uint32_t>(sp[3]) * fg_a + 127u) / 255u;
        if ((ea0 | ea1 | ea2 | ea3) == 0u) continue;
        pixels_hit += (ea0 != 0u) + (ea1 != 0u) + (ea2 != 0u) + (ea3 != 0u);
        uint8_t *dp = drow + static_cast<uint32_t>(dx) * 4u;
        const v128_t dv = wasm_v128_load(dp);
        const v128_t a_lo = wasm_i16x8_make(ea0, ea0, ea0, ea0, ea1, ea1, ea1, ea1);
        const v128_t a_hi = wasm_i16x8_make(ea2, ea2, ea2, ea2, ea3, ea3, ea3, ea3);
        const v128_t lo = ktx1_blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), fg16, a_lo, a_lo, v255, a_mask);
        const v128_t hi = ktx1_blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), fg16, a_hi, a_hi, v255, a_mask);
        wasm_v128_store(dp, wasm_u8x16_narrow_i16x8(lo, hi));
      }
    }
#endif
    for (; dx < x_hi; ++dx) {
      const uint32_t sc = static_cast<uint32_t>(dx - gx0);
      uint8_t *px = drow + static_cast<uint32_t>(dx) * 4u;
      if (is_lcd) {
        const uint32_t ar = (static_cast<uint32_t>(srow[sc * 3u + 0u]) * fg_a + 127u) / 255u;
        const uint32_t ag = (static_cast<uint32_t>(srow[sc * 3u + 1u]) * fg_a + 127u) / 255u;
        const uint32_t ab = (static_cast<uint32_t>(srow[sc * 3u + 2u]) * fg_a + 127u) / 255u;
        const uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
        if (amax == 0u) continue;
        px[r_i] = static_cast<uint8_t>((static_cast<uint32_t>(fg_r) * ar + static_cast<uint32_t>(px[r_i]) * (255u - ar) + 127u) / 255u);
        px[1u]  = static_cast<uint8_t>((static_cast<uint32_t>(fg_g) * ag + static_cast<uint32_t>(px[1u])  * (255u - ag) + 127u) / 255u);
        px[b_i] = static_cast<uint8_t>((static_cast<uint32_t>(fg_b) * ab + static_cast<uint32_t>(px[b_i]) * (255u - ab) + 127u) / 255u);
        px[3u]  = static_cast<uint8_t>(amax + (static_cast<uint32_t>(px[3u]) * (255u - amax) + 127u) / 255u);
        pixels_hit++;
      } else {
        const uint8_t cov = srow[sc];
        if (cov == 0u) continue;
        const uint8_t eff_a = static_cast<uint8_t>((static_cast<uint32_t>(cov) * fg_a + 127u) / 255u);
        if (eff_a == 0u) continue;
        kwfex_cf_blend_px(px, dst_fmt, fg_r, fg_g, fg_b, eff_a);
        pixels_hit++;
      }
    }
  }
  return pixels_hit;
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
  if ((rc = kwfex_cf_preflight_read_span(font_va, font_size)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_write_span(out_handle_va, 8u)) != 0) return rc;

  uint32_t slot = KTX1_MAX_FACES;
  for (uint32_t i = 0u; i < KTX1_MAX_FACES; ++i) {
    if (!g_faces[i].used) { slot = i; break; }
  }
  if (slot == KTX1_MAX_FACES) return -KWFEX_CF_ST_OVERFLOW;

  uint8_t *buf = static_cast<uint8_t *>(kwfex_ft_priv_alloc(font_size));
  if (!buf) return -KWFEX_CF_ST_OVERFLOW;
  if ((rc = kwfex_cf_read_all(font_va, buf, font_size)) != 0) {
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
  g_faces[slot].used = 1u;
  g_faces[slot].gen = gen;
  g_faces[slot].face = face;
  g_faces[slot].font_size = font_size;
  g_faces[slot].last_pixel_size = 0u;
  g_faces[slot].font_buf = buf;

  const uint64_t handle = (static_cast<uint64_t>(gen) << 32u) | static_cast<uint64_t>(slot + 1u);
  return kwfex_cf_write_all(out_handle_va, &handle, 8u);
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

static ktx1_text_run_req_v1 g_batch_runs[KTX1_MAX_BATCH];

static int32_t validate_and_preflight_run(
    const ktx1_text_run_req_v1 *req, uint64_t req_va, ktx1_face_slot_t **out_fs) {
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
  if (kwfex_cf_ranges_overlap(req->items_va, items_bytes, req->dst_dib_va, dib_bytes)) return -KWFEX_CF_ST_OVERLAP;

  ktx1_face_slot_t *fs = resolve_face(req->face_handle);
  if (!fs) return -KWFEX_CF_ST_PROT;

  int32_t rc = 0;
  if ((rc = kwfex_cf_preflight_write_span(req_va + offsetof(ktx1_text_run_req_v1, out_glyphs_drawn), 16u)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_read_span(req->items_va, items_bytes)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_read_span(req->dst_dib_va, dib_bytes)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_write_span(req->dst_dib_va, dib_bytes)) != 0) return rc;
  *out_fs = fs;
  return KWFEX_CF_ST_OK;
}

static int32_t execute_validated_run(
    const ktx1_text_run_req_v1 *req, uint64_t req_va, ktx1_face_slot_t *fs,
    uint32_t *sum_glyphs, uint32_t *sum_hits, uint32_t *sum_misses) {
  const uint64_t items_bytes = static_cast<uint64_t>(req->item_count) * sizeof(ktx1_glyph_item_v1);
  int32_t rc = 0;
  if ((rc = kwfex_cf_read_all(req->items_va, g_items, static_cast<uint32_t>(items_bytes))) != 0) return rc;

  const int32_t cx0 = req->clip_x0 < 0 ? 0 : req->clip_x0;
  const int32_t cy0 = req->clip_y0 < 0 ? 0 : req->clip_y0;
  const int32_t cx1 = req->clip_x1 > static_cast<int32_t>(req->dst_width) ? static_cast<int32_t>(req->dst_width) : req->clip_x1;
  const int32_t cy1 = req->clip_y1 > static_cast<int32_t>(req->dst_height) ? static_cast<int32_t>(req->dst_height) : req->clip_y1;

  uint32_t run_hits = 0u, run_misses = 0u, glyphs_drawn = 0u, pixels_hit = 0u;
  int32_t dirty_y0 = cy1;
  int32_t dirty_y1 = cy0;

  /* Resolve/rasterize ALL glyphs inside resident Wasm memory first! */
  const uint32_t mode = (req->flags & KTX1_FLAG_LCD_RGB) ? KTX1_FLAG_LCD_RGB : KTX1_FLAG_GRAY;
  for (uint32_t i = 0u; i < req->item_count; ++i) {
    if ((rc = cache_lookup_or_raster(
             req->face_handle, fs, req->pixel_size, g_items[i].codepoint, mode,
             &g_resolved[i], &run_hits, &run_misses, 0)) != 0) {
      return rc;
    }
    if (g_resolved[i].width > 0u && g_resolved[i].rows > 0u) {
      const int32_t gy0 = g_items[i].pen_y - g_resolved[i].bitmap_top;
      const int32_t gy1 = gy0 + static_cast<int32_t>(g_resolved[i].rows);
      const int32_t ly0 = gy0 < cy0 ? cy0 : gy0;
      const int32_t ly1 = gy1 > cy1 ? cy1 : gy1;
      if (ly0 < ly1) {
        if (ly0 < dirty_y0) dirty_y0 = ly0;
        if (ly1 > dirty_y1) dirty_y1 = ly1;
      }
      glyphs_drawn++;
    }
  }

  /* Composite ONLY dirty rows using contiguous band read/write page-slices! */
  if (cx0 < cx1 && dirty_y0 < dirty_y1) {
    const uint32_t dirty_h = static_cast<uint32_t>(dirty_y1 - dirty_y0);
    const uint64_t band_bytes = static_cast<uint64_t>(dirty_h) * req->dst_stride;
    if (band_bytes <= KTX1_BAND_BYTES) {
      const uint64_t band_va = req->dst_dib_va + static_cast<uint64_t>(dirty_y0) * req->dst_stride;
      if ((rc = kwfex_cf_read_all(band_va, g_band_buf, static_cast<uint32_t>(band_bytes))) != 0) return rc;
      for (uint32_t i = 0u; i < req->item_count; ++i) {
        pixels_hit += blend_glyph_into_buf(
            g_band_buf, static_cast<uint32_t>(dirty_y0), dirty_h, req->dst_stride, req->dst_fmt,
            cx0, cy0, cx1, cy1, req->fg_argb, g_items[i].pen_x, g_items[i].pen_y, &g_resolved[i]);
      }
      if ((rc = kwfex_cf_write_all(band_va, g_band_buf, static_cast<uint32_t>(band_bytes))) != 0) return rc;
    } else {
      for (int32_t y = dirty_y0; y < dirty_y1; ++y) {
        const uint64_t row_va = req->dst_dib_va + static_cast<uint64_t>(y) * req->dst_stride;
        if ((rc = kwfex_cf_read_all(row_va, g_row_buf, req->dst_stride)) != 0) return rc;
        for (uint32_t i = 0u; i < req->item_count; ++i) {
          pixels_hit += blend_glyph_into_buf(
              g_row_buf, static_cast<uint32_t>(y), 1u, req->dst_stride, req->dst_fmt,
              cx0, cy0, cx1, cy1, req->fg_argb, g_items[i].pen_x, g_items[i].pen_y, &g_resolved[i]);
        }
        if ((rc = kwfex_cf_write_all(row_va, g_row_buf, req->dst_stride)) != 0) return rc;
      }
    }
  }

  const uint32_t out_stats[4] = { glyphs_drawn, run_hits, run_misses, pixels_hit };
  if ((rc = kwfex_cf_write_all(req_va + offsetof(ktx1_text_run_req_v1, out_glyphs_drawn), out_stats, 16u)) != 0) {
    return rc;
  }
  if (sum_glyphs) *sum_glyphs += glyphs_drawn;
  if (sum_hits)   *sum_hits   += run_hits;
  if (sum_misses) *sum_misses += run_misses;
  return KWFEX_CF_ST_OK;
}

/* COARSE-GRAINED PIPELINE: 1 Wasm crossing renders & alpha-composites up to
 * 512 positioned glyphs into the guest DIB with atomic whole-run preflight! */
extern "C" int32_t ktx1_render_text_run(uint64_t req_va) {
  ensure_init();
  int32_t rc = 0;
  if ((rc = kwfex_cf_preflight_read_span(req_va, sizeof(ktx1_text_run_req_v1))) != 0) return rc;
  ktx1_text_run_req_v1 req;
  if ((rc = kwfex_cf_read_all(req_va, &req, sizeof(req))) != 0) return rc;
  ktx1_face_slot_t *fs = nullptr;
  if ((rc = validate_and_preflight_run(&req, req_va, &fs)) != 0) return rc;
  return execute_validated_run(&req, req_va, fs, nullptr, nullptr, nullptr);
}

/* MULTI-RUN BATCH PIPELINE ("KTB1"): 1 Wasm crossing renders up to 32 text runs
 * (an entire UI window: body lines + buttons + status bar) with ATOMIC upfront
 * preflight across ALL runs (COW_RO=-5 on run #10 leaves #0..#9 untouched!). */
extern "C" int32_t ktx1_render_runs_batch_v1(uint64_t batch_req_va) {
  ensure_init();
  int32_t rc = 0;
  if ((rc = kwfex_cf_preflight_read_span(batch_req_va, sizeof(ktx1_runs_batch_req_v1))) != 0) return rc;
  if ((rc = kwfex_cf_preflight_write_span(batch_req_va + offsetof(ktx1_runs_batch_req_v1, out_runs_drawn), 20u)) != 0) return rc;

  ktx1_runs_batch_req_v1 breq;
  if ((rc = kwfex_cf_read_all(batch_req_va, &breq, sizeof(breq))) != 0) return rc;
  if (breq.magic != KTX1_BATCH_MAGIC || breq.version != KTX1_VERSION ||
      breq.count == 0u || breq.count > KTX1_MAX_BATCH) {
    rc = -KWFEX_CF_ST_BAD_ARG;
    kwfex_cf_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, status_out), &rc, 4u);
    return rc;
  }

  const uint64_t runs_bytes = static_cast<uint64_t>(breq.count) * sizeof(ktx1_text_run_req_v1);
  if ((rc = kwfex_cf_preflight_read_span(breq.runs_va, runs_bytes)) != 0 ||
      (rc = kwfex_cf_read_all(breq.runs_va, g_batch_runs, static_cast<uint32_t>(runs_bytes))) != 0) {
    kwfex_cf_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, status_out), &rc, 4u);
    return rc;
  }

  ktx1_face_slot_t *faces[KTX1_MAX_BATCH];
  /* Phase 1: Validate & preflight ALL runs BEFORE mutating run #0! */
  for (uint32_t i = 0u; i < breq.count; ++i) {
    const uint64_t rva = breq.runs_va + static_cast<uint64_t>(i) * sizeof(ktx1_text_run_req_v1);
    if ((rc = validate_and_preflight_run(&g_batch_runs[i], rva, &faces[i])) != 0) {
      kwfex_cf_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, status_out), &rc, 4u);
      return rc;
    }
  }

  /* Phase 2: Render ALL validated runs with the shared 128-entry LRU cache! */
  uint32_t sum_glyphs = 0u, sum_hits = 0u, sum_misses = 0u;
  for (uint32_t i = 0u; i < breq.count; ++i) {
    const uint64_t rva = breq.runs_va + static_cast<uint64_t>(i) * sizeof(ktx1_text_run_req_v1);
    if ((rc = execute_validated_run(&g_batch_runs[i], rva, faces[i], &sum_glyphs, &sum_hits, &sum_misses)) != 0) {
      kwfex_cf_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, status_out), &rc, 4u);
      return rc;
    }
  }

  const uint32_t out_stats[5] = { breq.count, sum_glyphs, sum_hits, sum_misses, 0u };
  return kwfex_cf_write_all(batch_req_va + offsetof(ktx1_runs_batch_req_v1, out_runs_drawn), out_stats, 20u);
}

/* FINE-GRAINED BASELINE: 1 glyph per crossing (exact same FreeType + cache +
 * blend math) for honest apples-to-apples fine-vs-coarse A/B comparison! */
extern "C" int32_t ktx1_render_single_glyph_fine(
    uint64_t face_handle, uint32_t pixel_size, uint32_t codepoint,
    int32_t pen_x, int32_t pen_y, uint32_t fg_argb, uint32_t dst_fmt,
    uint64_t dst_dib_va, uint32_t dst_width, uint32_t dst_height, uint32_t dst_stride) {
  ensure_init();
  ktx1_face_slot_t *fs = resolve_face(face_handle);
  if (!fs) return -KWFEX_CF_ST_PROT;
  if (dst_fmt > KTX1_FMT_RGBA || dst_width == 0u || dst_width > KTX1_MAX_DIB_W ||
      dst_height == 0u || dst_height > KTX1_MAX_DIB_H || dst_stride < dst_width * 4u) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  const uint64_t dib_bytes = static_cast<uint64_t>(dst_stride) * static_cast<uint64_t>(dst_height);
  if (dib_bytes > KTX1_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  int32_t rc = 0;
  if ((rc = kwfex_cf_preflight_read_span(dst_dib_va, dib_bytes)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_write_span(dst_dib_va, dib_bytes)) != 0) return rc;

  ktx1_resolved_glyph_t g;
  uint32_t h = 0u, m = 0u;
  if ((rc = cache_lookup_or_raster(face_handle, fs, pixel_size, codepoint, KTX1_FLAG_GRAY, &g, &h, &m, 1)) != 0) return rc;
  if (g.width == 0u || g.rows == 0u) return 0;

  const int32_t gy0 = pen_y - g.bitmap_top;
  const int32_t y_lo = gy0 < 0 ? 0 : gy0;
  const int32_t y_hi = (gy0 + static_cast<int32_t>(g.rows)) > static_cast<int32_t>(dst_height)
      ? static_cast<int32_t>(dst_height) : (gy0 + static_cast<int32_t>(g.rows));
  uint32_t hit = 0u;
  for (int32_t y = y_lo; y < y_hi; ++y) {
    const uint64_t row_va = dst_dib_va + static_cast<uint64_t>(y) * dst_stride;
    if ((rc = kwfex_cf_read_all(row_va, g_row_buf, dst_stride)) != 0) return rc;
    hit += blend_glyph_into_buf(
        g_row_buf, static_cast<uint32_t>(y), 1u, dst_stride, dst_fmt,
        0, 0, static_cast<int32_t>(dst_width), static_cast<int32_t>(dst_height),
        fg_argb, pen_x, pen_y, &g);
    if ((rc = kwfex_cf_write_all(row_va, g_row_buf, dst_stride)) != 0) return rc;
  }
  return static_cast<int32_t>(hit);
}
