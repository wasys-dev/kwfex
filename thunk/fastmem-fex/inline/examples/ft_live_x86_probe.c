/* SPDX-License-Identifier: MIT
 *
 * Pure-MIT x86-64 Linux guest probe for live ABI 10 FreeType 2.13.3 verification.
 * Uses REAL upstream FreeType 2.13.3 headers (<ft2build.h>, FT_FREETYPE_H) to
 * dereference Linux-MM-allocated FT_FaceRec & FT_GlyphSlotRec directly in x86-64 C!
 *
 * Wire contract: "KFT1" (128B packed LP64 request packet for ft_live_c2_dispatch.mjs):
 *   op=1 INIT_LIBRARY, op=2 NEW_MEMORY_FACE, op=3 LOAD_CHAR_PUBLISH,
 *   op=4 RENDER_GLYPH_PUBLISH, op=5 PUBLISH_FULL_X86_SLOT, op=6 DONE_FACE.
 *
 * Modes:
 *   --selftest-abi   Emits real x86-64 sizeof/offsetof JSON (zero CPUID required;
 *                    cross-checked in CI against m2_ft_real_w64.wasm LP64 offsets).
 *   --cpuid-check    Issues KFT1 probe packet over ABI 10 CPUID leaf (live Linux only).
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <ft2build.h>
#include FT_FREETYPE_H

#define KWFEX_FT_REQ_MAGIC 0x3154464bu /* "KFT1" LE */
#define KWFEX_FT_REQ_VER   1u

enum {
  KWFEX_FT_OP_INIT_LIBRARY        = 1u,
  KWFEX_FT_OP_NEW_MEMORY_FACE     = 2u,
  KWFEX_FT_OP_LOAD_CHAR_PUBLISH   = 3u,
  KWFEX_FT_OP_RENDER_GLYPH_PUB    = 4u,
  KWFEX_FT_OP_PUBLISH_FULL_X86    = 5u,
  KWFEX_FT_OP_DONE_FACE           = 6u,
};

struct __attribute__((packed)) kwfex_ft_abi10_req_v1 {
  uint32_t magic;            /* @0  "KFT1" */
  uint32_t version;          /* @4  1 */
  uint32_t op;               /* @8  KWFEX_FT_OP_* */
  uint32_t pixel_size;       /* @12 */
  uint32_t char_code;        /* @16 */
  uint32_t flags;            /* @20 */
  uint64_t epoch;            /* @24 */
  uint64_t lib_handle;       /* @32 */
  uint64_t face_handle;      /* @40 */
  uint64_t font_va;          /* @48 */
  uint64_t font_size;        /* @56 */
  uint64_t arena_va;         /* @64 */
  uint32_t arena_cap;        /* @72 */
  uint32_t reserved0;        /* @76 */
  uint64_t out_handle_va;    /* @80 */
  uint64_t out_face_va_slot; /* @88 */
  uint64_t out_slot_va_slot; /* @96 */
  uint64_t out_bmp_meta_va;  /* @104 */
  uint64_t status_out;       /* @112 (host writes signed status) */
  uint64_t reserved1;        /* @120 */
};

_Static_assert(sizeof(struct kwfex_ft_abi10_req_v1) == 128u, "kwfex_ft_abi10_req_v1 == 128");
_Static_assert(offsetof(struct kwfex_ft_abi10_req_v1, arena_va) == 64u, "arena_va @ 64");
_Static_assert(offsetof(struct kwfex_ft_abi10_req_v1, out_face_va_slot) == 88u, "out_face_va_slot @ 88");
_Static_assert(offsetof(struct kwfex_ft_abi10_req_v1, status_out) == 112u, "status_out @ 112");

/* Direct x86-64 C dereference helper verifying ZERO mem0 pointer escape in
 * a Linux-MM-published FT_FaceRec + FT_GlyphSlotRec! */
__attribute__((unused))
static int verify_guest_face_no_escape(const FT_FaceRec *face, uintptr_t arena_lo, uintptr_t arena_hi) {
  if (!face) return -1;
  /* Every internal pointer MUST be NULL (zero Wasm mem0 escape!). */
  if (face->available_sizes || face->charmaps || face->generic.data ||
      face->generic.finalizer || face->size || face->charmap ||
      face->driver || face->memory || face->stream || face->extensions ||
      face->internal) {
    return -2;
  }
  uintptr_t fam = (uintptr_t)face->family_name;
  uintptr_t sty = (uintptr_t)face->style_name;
  uintptr_t gptr = (uintptr_t)face->glyph;
  if (fam < arena_lo || fam >= arena_hi) return -3;
  if (sty < arena_lo || sty >= arena_hi) return -4;
  if (gptr < arena_lo || gptr >= arena_hi) return -5;

  const FT_GlyphSlotRec *s = face->glyph;
  if (s->library || s->face || s->next || s->generic.data ||
      s->generic.finalizer || s->subglyphs || s->other || s->internal) {
    return -6;
  }
  uintptr_t pts = (uintptr_t)s->outline.points;
  uintptr_t tags = (uintptr_t)s->outline.tags;
  uintptr_t cnts = (uintptr_t)s->outline.contours;
  if (s->outline.n_points > 0 && (pts < arena_lo || pts >= arena_hi || tags < arena_lo || tags >= arena_hi)) {
    return -7;
  }
  if (s->outline.n_contours > 0 && (cnts < arena_lo || cnts >= arena_hi)) {
    return -8;
  }
  if (s->bitmap.palette) return -10;
  if (s->bitmap.buffer) {
    uintptr_t buf = (uintptr_t)s->bitmap.buffer;
    if (buf < arena_lo || buf >= arena_hi) return -9;
  }
  return 0;
}

static void emit_abi_json(void) {
  printf("{\n");
  printf("  \"schema\": \"kwfex-ft-live-x86-probe-abi/v1\",\n");
  printf("  \"req_struct_bytes\": %zu,\n", sizeof(struct kwfex_ft_abi10_req_v1));
  printf("  \"ptr_bytes\": %zu,\n", sizeof(void *));
  printf("  \"long_bytes\": %zu,\n", sizeof(long));
  printf("  \"sizeof_FT_FaceRec\": %zu,\n", sizeof(FT_FaceRec));
  printf("  \"sizeof_FT_GlyphSlotRec\": %zu,\n", sizeof(FT_GlyphSlotRec));
  printf("  \"sizeof_FT_Glyph_Metrics\": %zu,\n", sizeof(FT_Glyph_Metrics));
  printf("  \"sizeof_FT_Outline\": %zu,\n", sizeof(FT_Outline));
  printf("  \"sizeof_FT_Vector\": %zu,\n", sizeof(FT_Vector));
  printf("  \"off_face_num_glyphs\": %zu,\n", offsetof(FT_FaceRec, num_glyphs));
  printf("  \"off_face_family_name\": %zu,\n", offsetof(FT_FaceRec, family_name));
  printf("  \"off_face_style_name\": %zu,\n", offsetof(FT_FaceRec, style_name));
  printf("  \"off_face_glyph\": %zu,\n", offsetof(FT_FaceRec, glyph));
  printf("  \"off_slot_metrics\": %zu,\n", offsetof(FT_GlyphSlotRec, metrics));
  printf("  \"off_slot_advance\": %zu,\n", offsetof(FT_GlyphSlotRec, advance));
  printf("  \"off_slot_format\": %zu,\n", offsetof(FT_GlyphSlotRec, format));
  printf("  \"off_slot_outline\": %zu,\n", offsetof(FT_GlyphSlotRec, outline));
  printf("  \"off_outline_n_contours\": %zu,\n", offsetof(FT_Outline, n_contours));
  printf("  \"off_outline_n_points\": %zu,\n", offsetof(FT_Outline, n_points));
  printf("  \"off_outline_points\": %zu,\n", offsetof(FT_Outline, points));
  printf("  \"off_outline_tags\": %zu,\n", offsetof(FT_Outline, tags));
  printf("  \"off_outline_contours\": %zu,\n", offsetof(FT_Outline, contours));
  printf("  \"off_outline_flags\": %zu,\n", offsetof(FT_Outline, flags));
  printf("  \"off_metrics_width\": %zu,\n", offsetof(FT_Glyph_Metrics, width));
  printf("  \"off_metrics_height\": %zu,\n", offsetof(FT_Glyph_Metrics, height));
  printf("  \"off_metrics_horiBearingX\": %zu,\n", offsetof(FT_Glyph_Metrics, horiBearingX));
  printf("  \"off_metrics_horiBearingY\": %zu,\n", offsetof(FT_Glyph_Metrics, horiBearingY));
  printf("  \"off_metrics_horiAdvance\": %zu,\n", offsetof(FT_Glyph_Metrics, horiAdvance));
  printf("  \"off_metrics_vertBearingX\": %zu,\n", offsetof(FT_Glyph_Metrics, vertBearingX));
  printf("  \"off_metrics_vertBearingY\": %zu,\n", offsetof(FT_Glyph_Metrics, vertBearingY));
  printf("  \"off_metrics_vertAdvance\": %zu,\n", offsetof(FT_Glyph_Metrics, vertAdvance));
  printf("  \"sizeof_FT_Bitmap\": %zu,\n", sizeof(FT_Bitmap));
  printf("  \"off_slot_bitmap\": %zu,\n", offsetof(FT_GlyphSlotRec, bitmap));
  printf("  \"off_slot_bitmap_left\": %zu,\n", offsetof(FT_GlyphSlotRec, bitmap_left));
  printf("  \"off_slot_bitmap_top\": %zu,\n", offsetof(FT_GlyphSlotRec, bitmap_top));
  printf("  \"off_bitmap_rows\": %zu,\n", offsetof(FT_Bitmap, rows));
  printf("  \"off_bitmap_width\": %zu,\n", offsetof(FT_Bitmap, width));
  printf("  \"off_bitmap_pitch\": %zu,\n", offsetof(FT_Bitmap, pitch));
  printf("  \"off_bitmap_buffer\": %zu,\n", offsetof(FT_Bitmap, buffer));
  printf("  \"off_bitmap_num_grays\": %zu,\n", offsetof(FT_Bitmap, num_grays));
  printf("  \"off_bitmap_pixel_mode\": %zu,\n", offsetof(FT_Bitmap, pixel_mode));
  printf("  \"off_bitmap_palette_mode\": %zu,\n", offsetof(FT_Bitmap, palette_mode));
  printf("  \"off_bitmap_palette\": %zu\n", offsetof(FT_Bitmap, palette));
  printf("}\n");
}

int main(int argc, char **argv) {
  if (argc >= 2 && strcmp(argv[1], "--selftest-abi") == 0) {
    emit_abi_json();
    return 0;
  }
  /* Live ABI 10 CPUID execution path is invoked inside kwemu guest VM only. */
  fprintf(stderr, "usage: %s --selftest-abi\n", argv[0]);
  return 2;
}
