// SPDX-License-Identifier: MIT
/*
 * Minimal freestanding `wasm64` LP64 bridge for real unmodified upstream
 * FreeType 2.13.3 (FTL license, zero `env.*` imports, zero GPL).
 *
 * Key invariants:
 *   1. All font reads use 64 KiB (16-page) span-batched `page_slice_read_span`.
 *   2. `ftc_load_face_batched` and `ftc_render_glyph_publish` publish exact
 *      LP64 `FT_FaceRec` / `FT_GlyphSlotRec` fields (including ALL
 *      `slot->bitmap.{rows,width,pitch,buffer,num_grays,pixel_mode,palette_mode,palette}`)
 *      directly to guest `mem1` (`zero` guest slot backfill, `zero` mem0 pointer escape!).
 *   3. Upfront atomic `preflight_write_span` covers BOTH `slot_out_va` and
 *      `bmp_out_va` before the first guest write (`COW_RO=-5`, `code_flag=-6`,
 *      `unmapped=-1` -> 0 bytes mutated!).
 */
#include <stddef.h>
#include <stdint.h>

#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_MODULE_H

#if !defined(__wasm64__)
#  error "ft_core_bridge.cpp targets wasm64 LP64 only"
#endif

static_assert(sizeof(void *) == 8 && sizeof(long) == 8, "LP64 required");

extern "C" {
void *kwfex_ft_priv_alloc(size_t size);
void *kwfex_ft_priv_realloc(void *ptr, size_t new_size);
void  kwfex_ft_priv_free(void *ptr);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
int32_t gva_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
int32_t gva_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
int32_t gva_ps_read_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
int32_t gva_ps_write_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u8")))
uint32_t back_load_u8(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u8")))
void back_store_u8(uint64_t off, uint32_t val);
}

static void *ft_alloc_cb(FT_Memory, long size) {
  return (size > 0) ? kwfex_ft_priv_alloc((size_t)size) : nullptr;
}
static void ft_free_cb(FT_Memory, void *block) {
  kwfex_ft_priv_free(block);
}
static void *ft_realloc_cb(FT_Memory, long, long new_size, void *block) {
  return (new_size > 0) ? kwfex_ft_priv_realloc(block, (size_t)new_size) : (kwfex_ft_priv_free(block), nullptr);
}

static FT_MemoryRec_ g_ft_mem = { nullptr, ft_alloc_cb, ft_free_cb, ft_realloc_cb };
static FT_Library    g_ft_lib = nullptr;
static FT_Face       g_ft_face = nullptr;
static uint8_t      *g_font_buf = nullptr;
static uint32_t      g_font_len = 0u;
static uint32_t      g_cold_read_slices = 0u;
static uint32_t      g_mem0_escapes = 0u;
static uint32_t      g_pixel_staging_bytes = 0u;

static inline uint32_t priv_out_u32(uint64_t *p) {
  const uintptr_t a = (uintptr_t)p;
  if (a > UINT32_MAX) __builtin_trap();
  return (uint32_t)a;
}

static int32_t read_guest_batched_64k(uint64_t src_va, uint8_t *dst, uint32_t len) {
  if (len == 0u) return 0;
  const int32_t prc = gva_preflight_read_span(src_va, (uint64_t)len);
  if (prc < 0) return prc;
  uint32_t done = 0u;
  while (done < len) {
    uint32_t rem = len - done;
    if (rem > 65536u) rem = 65536u;
    uint64_t off = 0u;
    const int32_t n = gva_ps_read_span(src_va + (uint64_t)done, (int32_t)rem, priv_out_u32(&off));
    g_cold_read_slices++;
    if (n <= 0) return (n < 0) ? n : -1;
    for (int32_t i = 0; i < n; ++i) {
      dst[done + (uint32_t)i] = (uint8_t)back_load_u8(off + (uint64_t)i);
    }
    done += (uint32_t)n;
  }
  return 0;
}

static int32_t write_guest_bytes(uint64_t dst_va, const uint8_t *src, uint32_t len) {
  uint32_t done = 0u;
  while (done < len) {
    uint32_t rem = len - done;
    if (rem > 65536u) rem = 65536u;
    uint64_t off = 0u;
    const int32_t n = gva_ps_write_span(dst_va + (uint64_t)done, (int32_t)rem, priv_out_u32(&off));
    if (n <= 0) return (n < 0) ? n : -1;
    for (int32_t i = 0; i < n; ++i) {
      back_store_u8(off + (uint64_t)i, (uint32_t)src[done + (uint32_t)i]);
    }
    done += (uint32_t)n;
  }
  return 0;
}

static void publish_slot_lp64_bytes(const FT_GlyphSlot slot, uint64_t bmp_va, uint8_t *out) {
  auto put = [&](size_t off, const void *val, size_t sz) {
    const uint8_t *p = (const uint8_t *)val;
    for (size_t i = 0; i < sz; ++i) out[off + i] = p[i];
  };
  for (size_t i = 0; i < sizeof(FT_GlyphSlotRec); ++i) out[i] = 0u;

  const uint64_t zero64 = 0u;
  const uint64_t bmp_buf_va = bmp_va;
  put(offsetof(FT_GlyphSlotRec, library), &zero64, 8);
  put(offsetof(FT_GlyphSlotRec, face), &zero64, 8);
  put(offsetof(FT_GlyphSlotRec, next), &zero64, 8);
  put(offsetof(FT_GlyphSlotRec, glyph_index), &slot->glyph_index, sizeof(slot->glyph_index));
  put(offsetof(FT_GlyphSlotRec, metrics), &slot->metrics, sizeof(slot->metrics));
  put(offsetof(FT_GlyphSlotRec, linearHoriAdvance), &slot->linearHoriAdvance, sizeof(slot->linearHoriAdvance));
  put(offsetof(FT_GlyphSlotRec, linearVertAdvance), &slot->linearVertAdvance, sizeof(slot->linearVertAdvance));
  put(offsetof(FT_GlyphSlotRec, advance), &slot->advance, sizeof(slot->advance));
  put(offsetof(FT_GlyphSlotRec, format), &slot->format, sizeof(slot->format));

  FT_Bitmap bmp = slot->bitmap;
  bmp.buffer = nullptr;
  bmp.palette = nullptr;
  put(offsetof(FT_GlyphSlotRec, bitmap), &bmp, sizeof(bmp));
  put(offsetof(FT_GlyphSlotRec, bitmap) + offsetof(FT_Bitmap, buffer), &bmp_buf_va, 8);
  put(offsetof(FT_GlyphSlotRec, bitmap) + offsetof(FT_Bitmap, palette), &zero64, 8);
  put(offsetof(FT_GlyphSlotRec, bitmap_left), &slot->bitmap_left, sizeof(slot->bitmap_left));
  put(offsetof(FT_GlyphSlotRec, bitmap_top), &slot->bitmap_top, sizeof(slot->bitmap_top));
}

static void publish_face_lp64_bytes(const FT_Face face, uint64_t slot_va, uint8_t *out) {
  auto put = [&](size_t off, const void *val, size_t sz) {
    const uint8_t *p = (const uint8_t *)val;
    for (size_t i = 0; i < sz; ++i) out[off + i] = p[i];
  };
  for (size_t i = 0; i < sizeof(FT_FaceRec); ++i) out[i] = 0u;
  put(offsetof(FT_FaceRec, num_faces), &face->num_faces, sizeof(face->num_faces));
  put(offsetof(FT_FaceRec, face_index), &face->face_index, sizeof(face->face_index));
  put(offsetof(FT_FaceRec, face_flags), &face->face_flags, sizeof(face->face_flags));
  put(offsetof(FT_FaceRec, style_flags), &face->style_flags, sizeof(face->style_flags));
  put(offsetof(FT_FaceRec, num_glyphs), &face->num_glyphs, sizeof(face->num_glyphs));
  put(offsetof(FT_FaceRec, units_per_EM), &face->units_per_EM, sizeof(face->units_per_EM));
  put(offsetof(FT_FaceRec, ascender), &face->ascender, sizeof(face->ascender));
  put(offsetof(FT_FaceRec, descender), &face->descender, sizeof(face->descender));
  put(offsetof(FT_FaceRec, height), &face->height, sizeof(face->height));
  put(offsetof(FT_FaceRec, max_advance_width), &face->max_advance_width, sizeof(face->max_advance_width));
  put(offsetof(FT_FaceRec, max_advance_height), &face->max_advance_height, sizeof(face->max_advance_height));
  put(offsetof(FT_FaceRec, glyph), &slot_va, 8);
}

extern "C" {

__attribute__((visibility("default")))
int32_t ftc_init_library(void) {
  if (g_ft_lib) return 0;
  const FT_Error err = FT_New_Library(&g_ft_mem, &g_ft_lib);
  if (err != 0) return (int32_t)err;
  FT_Add_Default_Modules(g_ft_lib);
  return 0;
}

__attribute__((visibility("default")))
int32_t ftc_load_face_batched(uint64_t font_va, uint32_t font_len, uint32_t pixel_size,
                              uint64_t face_out_va, uint64_t slot_out_va) {
  if (!g_ft_lib) {
    const int32_t irc = ftc_init_library();
    if (irc != 0) return irc;
  }
  if (font_va == 0u || font_len == 0u || face_out_va == 0u || slot_out_va == 0u) return 2;

  // Preflight output face & slot BEFORE mutating any guest byte.
  int32_t prc = gva_preflight_write_span(face_out_va, (uint64_t)sizeof(FT_FaceRec));
  if (prc < 0) return prc;
  prc = gva_preflight_write_span(slot_out_va, (uint64_t)sizeof(FT_GlyphSlotRec));
  if (prc < 0) return prc;

  if (g_ft_face) { FT_Done_Face(g_ft_face); g_ft_face = nullptr; }
  if (g_font_buf) { kwfex_ft_priv_free(g_font_buf); g_font_buf = nullptr; g_font_len = 0u; }
  g_cold_read_slices = 0u;

  g_font_buf = (uint8_t *)kwfex_ft_priv_alloc((size_t)font_len);
  if (!g_font_buf) return -12;
  const int32_t rrc = read_guest_batched_64k(font_va, g_font_buf, font_len);
  if (rrc < 0) {
    kwfex_ft_priv_free(g_font_buf);
    g_font_buf = nullptr;
    return rrc;
  }
  g_font_len = font_len;

  FT_Error err = FT_New_Memory_Face(g_ft_lib, g_font_buf, (FT_Long)font_len, 0, &g_ft_face);
  if (err != 0) return (int32_t)err;
  err = FT_Set_Pixel_Sizes(g_ft_face, 0, pixel_size);
  if (err != 0) return (int32_t)err;

  uint8_t face_bytes[sizeof(FT_FaceRec)];
  uint8_t slot_bytes[sizeof(FT_GlyphSlotRec)];
  publish_face_lp64_bytes(g_ft_face, slot_out_va, face_bytes);
  publish_slot_lp64_bytes(g_ft_face->glyph, 0u, slot_bytes);

  int32_t wrc = write_guest_bytes(face_out_va, face_bytes, (uint32_t)sizeof(face_bytes));
  if (wrc < 0) return wrc;
  return write_guest_bytes(slot_out_va, slot_bytes, (uint32_t)sizeof(slot_bytes));
}

__attribute__((visibility("default")))
int32_t ftc_render_glyph_publish(uint32_t charcode, uint64_t slot_out_va,
                                 uint64_t bmp_out_va, uint32_t bmp_cap) {
  if (!g_ft_face || slot_out_va == 0u || bmp_out_va == 0u) return 2;
  const FT_Error err = FT_Load_Char(g_ft_face, (FT_ULong)charcode, FT_LOAD_RENDER);
  if (err != 0) return (int32_t)err;

  const FT_GlyphSlot slot = g_ft_face->glyph;
  const uint32_t rows = slot->bitmap.rows;
  const uint32_t abs_pitch = (uint32_t)((slot->bitmap.pitch >= 0) ? slot->bitmap.pitch : -slot->bitmap.pitch);
  const uint64_t bmp_bytes64 = (uint64_t)rows * (uint64_t)abs_pitch;
  if (bmp_bytes64 > (uint64_t)bmp_cap) return 2;
  const uint32_t bmp_bytes = (uint32_t)bmp_bytes64;

  // Atomic upfront write preflight of BOTH slot_out_va AND bmp_out_va BEFORE any guest store!
  int32_t prc = gva_preflight_write_span(slot_out_va, (uint64_t)sizeof(FT_GlyphSlotRec));
  if (prc < 0) return prc;
  if (bmp_bytes > 0u) {
    prc = gva_preflight_write_span(bmp_out_va, (uint64_t)bmp_bytes);
    if (prc < 0) return prc;
  }

  if (bmp_bytes > 0u && slot->bitmap.buffer) {
    const int32_t brc = write_guest_bytes(bmp_out_va, slot->bitmap.buffer, bmp_bytes);
    if (brc < 0) return brc;
  }

  uint8_t slot_bytes[sizeof(FT_GlyphSlotRec)];
  publish_slot_lp64_bytes(slot, (bmp_bytes > 0u) ? bmp_out_va : 0u, slot_bytes);
  return write_guest_bytes(slot_out_va, slot_bytes, (uint32_t)sizeof(slot_bytes));
}

__attribute__((visibility("default")))
void ftc_done_face(void) {
  if (g_ft_face) { FT_Done_Face(g_ft_face); g_ft_face = nullptr; }
  if (g_font_buf) { kwfex_ft_priv_free(g_font_buf); g_font_buf = nullptr; g_font_len = 0u; }
}

__attribute__((visibility("default")))
void ftc_done_library(void) {
  ftc_done_face();
  if (g_ft_lib) { FT_Done_Library(g_ft_lib); g_ft_lib = nullptr; }
}

__attribute__((visibility("default"))) uint32_t ftc_cold_read_slices(void) { return g_cold_read_slices; }
__attribute__((visibility("default"))) uint32_t ftc_mem0_escapes(void) { return g_mem0_escapes; }
__attribute__((visibility("default"))) uint32_t ftc_pixel_staging_bytes(void) { return g_pixel_staging_bytes; }
__attribute__((visibility("default"))) uint32_t ftc_sizeof_face_rec(void) { return (uint32_t)sizeof(FT_FaceRec); }
__attribute__((visibility("default"))) uint32_t ftc_sizeof_slot_rec(void) { return (uint32_t)sizeof(FT_GlyphSlotRec); }

} // extern "C"
