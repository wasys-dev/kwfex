/* SPDX-License-Identifier: MIT
 * Native x86-64 FreeType 2.13.3 parity oracle: emits JSON for exact comparison
 * against Wasm32 (up64/up64_shared/up32/up32_shared) & Wasm64 LP64 builds.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <ft2build.h>
#include FT_FREETYPE_H

/* Called by src/smooth/smooth.c (ftgrays.c) when ftdebug.c is omitted. */
void FT_Trace_Disable(void) {}
void FT_Trace_Enable(void) {}

static uint32_t fnv1a_32(uint32_t h, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0; i < len; ++i) {
    h ^= (uint32_t)p[i];
    h *= 16777619u;
  }
  return h;
}

static void put_i64_le(uint8_t *b, int64_t v) {
  uint64_t u = (uint64_t)v;
  for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((u >> (i * 8)) & 0xffu);
}

static void put_i16_le(uint8_t *b, int16_t v) {
  uint16_t u = (uint16_t)v;
  b[0] = (uint8_t)(u & 0xffu);
  b[1] = (uint8_t)((u >> 8) & 0xffu);
}

static void print_size_metrics(const FT_Size_Metrics *m) {
  printf("{\"x_ppem\": %u, \"y_ppem\": %u, \"x_scale\": %lld, \"y_scale\": %lld, \"ascender\": %lld, \"descender\": %lld, \"height\": %lld, \"max_advance\": %lld}",
         (unsigned)m->x_ppem, (unsigned)m->y_ppem, (long long)m->x_scale, (long long)m->y_scale,
         (long long)m->ascender, (long long)m->descender, (long long)m->height, (long long)m->max_advance);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: %s <font.ttf> [pixel_size]\n", argv[0]);
    return 2;
  }
  const unsigned int px = argc >= 3 ? (unsigned int)strtoul(argv[2], NULL, 10) : 32u;
  FILE *f = fopen(argv[1], "rb");
  if (!f) { perror("fopen"); return 1; }
  fseek(f, 0, SEEK_END);
  long fsz = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t *buf = (uint8_t *)malloc((size_t)fsz);
  if (!buf || fread(buf, 1, (size_t)fsz, f) != (size_t)fsz) { fclose(f); free(buf); return 1; }
  fclose(f);

  FT_Library lib = NULL;
  FT_Face face = NULL;
  if (FT_Init_FreeType(&lib) != 0) return 1;
  if (FT_New_Memory_Face(lib, buf, fsz, 0, &face) != 0) return 1;
  if (FT_Set_Pixel_Sizes(face, 0, px) != 0) return 1;

  const unsigned long chars[5] = { 'A', 'g', 'W', '0', '@' };
  printf("{\n");
  printf("  \"freetype_version\": \"%d.%d.%d\",\n", FREETYPE_MAJOR, FREETYPE_MINOR, FREETYPE_PATCH);
  printf("  \"pixel_size\": %u,\n", px);
  printf("  \"size_metrics\": ");
  print_size_metrics(&face->size->metrics);
  const unsigned int alt_px = px == 32u ? 39u : 32u;
  printf(",\n  \"alternate_pixel_size\": %u,\n  \"alternate_size_metrics\": ", alt_px);
  if (FT_Set_Pixel_Sizes(face, 0, alt_px) != 0) return 1;
  print_size_metrics(&face->size->metrics);
  if (FT_Set_Pixel_Sizes(face, 0, px) != 0) return 1;
  printf(",\n");
  printf("  \"num_glyphs\": %lld,\n", (long long)face->num_glyphs);
  printf("  \"face_scalars\": {\"num_faces\": %lld, \"face_index\": %lld, \"units_per_EM\": %u, \"ascender\": %d, \"descender\": %d, \"height\": %d, \"max_advance_width\": %d, \"underline_position\": %d, \"underline_thickness\": %d, \"bbox\": [%lld, %lld, %lld, %lld]},\n",
         (long long)face->num_faces, (long long)face->face_index, (unsigned)face->units_per_EM,
         (int)face->ascender, (int)face->descender, (int)face->height, (int)face->max_advance_width,
         (int)face->underline_position, (int)face->underline_thickness,
         (long long)face->bbox.xMin, (long long)face->bbox.yMin, (long long)face->bbox.xMax, (long long)face->bbox.yMax);
  printf("  \"family_name\": \"%s\",\n", face->family_name ? face->family_name : "");
  printf("  \"style_name\": \"%s\",\n", face->style_name ? face->style_name : "");
  printf("  \"abi_x86_64\": {\n");
  printf("    \"sizeof_FT_FaceRec\": %zu, \"sizeof_FT_GlyphSlotRec\": %zu, \"sizeof_FT_Glyph_Metrics\": %zu, \"sizeof_FT_Outline\": %zu, \"sizeof_FT_Vector\": %zu,\n",
         sizeof(FT_FaceRec), sizeof(FT_GlyphSlotRec), sizeof(FT_Glyph_Metrics), sizeof(FT_Outline), sizeof(FT_Vector));
  printf("    \"off_face_num_glyphs\": %zu, \"off_face_family_name\": %zu, \"off_face_style_name\": %zu, \"off_face_glyph\": %zu,\n",
         offsetof(FT_FaceRec, num_glyphs), offsetof(FT_FaceRec, family_name), offsetof(FT_FaceRec, style_name), offsetof(FT_FaceRec, glyph));
  printf("    \"off_face_num_faces\": %zu, \"off_face_face_index\": %zu, \"off_face_units_per_EM\": %zu, \"off_face_ascender\": %zu, \"off_face_descender\": %zu, \"off_face_height\": %zu, \"off_face_max_advance_width\": %zu, \"off_face_underline_position\": %zu, \"off_face_underline_thickness\": %zu,\n",
         offsetof(FT_FaceRec, num_faces), offsetof(FT_FaceRec, face_index), offsetof(FT_FaceRec, units_per_EM),
         offsetof(FT_FaceRec, ascender), offsetof(FT_FaceRec, descender), offsetof(FT_FaceRec, height),
         offsetof(FT_FaceRec, max_advance_width), offsetof(FT_FaceRec, underline_position), offsetof(FT_FaceRec, underline_thickness));
  printf("    \"off_face_bbox\": %zu, \"off_slot_face\": %zu, \"off_slot_glyph_index\": %zu, \"off_slot_linearHoriAdvance\": %zu, \"off_slot_linearVertAdvance\": %zu,\n",
         offsetof(FT_FaceRec, bbox), offsetof(FT_GlyphSlotRec, face), offsetof(FT_GlyphSlotRec, glyph_index),
         offsetof(FT_GlyphSlotRec, linearHoriAdvance), offsetof(FT_GlyphSlotRec, linearVertAdvance));
  printf("    \"off_face_size\": %zu, \"sizeof_FT_SizeRec\": %zu, \"off_size_face\": %zu, \"off_size_metrics\": %zu, \"off_size_generic_data\": %zu, \"off_size_generic_finalizer\": %zu, \"off_size_internal\": %zu,\n",
         offsetof(FT_FaceRec, size), sizeof(FT_SizeRec), offsetof(FT_SizeRec, face), offsetof(FT_SizeRec, metrics),
         offsetof(FT_SizeRec, generic.data), offsetof(FT_SizeRec, generic.finalizer), offsetof(FT_SizeRec, internal));
  printf("    \"off_size_x_ppem\": %zu, \"off_size_y_ppem\": %zu, \"off_size_x_scale\": %zu, \"off_size_y_scale\": %zu, \"off_size_ascender\": %zu, \"off_size_descender\": %zu, \"off_size_height\": %zu, \"off_size_max_advance\": %zu,\n",
         offsetof(FT_Size_Metrics, x_ppem), offsetof(FT_Size_Metrics, y_ppem), offsetof(FT_Size_Metrics, x_scale), offsetof(FT_Size_Metrics, y_scale),
         offsetof(FT_Size_Metrics, ascender), offsetof(FT_Size_Metrics, descender), offsetof(FT_Size_Metrics, height), offsetof(FT_Size_Metrics, max_advance));
  printf("    \"off_slot_metrics\": %zu, \"off_slot_advance\": %zu, \"off_slot_format\": %zu, \"off_slot_outline\": %zu,\n",
         offsetof(FT_GlyphSlotRec, metrics), offsetof(FT_GlyphSlotRec, advance), offsetof(FT_GlyphSlotRec, format), offsetof(FT_GlyphSlotRec, outline));
  printf("    \"off_outline_n_contours\": %zu, \"off_outline_n_points\": %zu, \"off_outline_points\": %zu, \"off_outline_tags\": %zu, \"off_outline_contours\": %zu, \"off_outline_flags\": %zu,\n",
         offsetof(FT_Outline, n_contours), offsetof(FT_Outline, n_points), offsetof(FT_Outline, points), offsetof(FT_Outline, tags), offsetof(FT_Outline, contours), offsetof(FT_Outline, flags));
  printf("    \"off_metrics_width\": %zu, \"off_metrics_height\": %zu, \"off_metrics_horiBearingX\": %zu, \"off_metrics_horiBearingY\": %zu, \"off_metrics_horiAdvance\": %zu, \"off_metrics_vertBearingX\": %zu, \"off_metrics_vertBearingY\": %zu, \"off_metrics_vertAdvance\": %zu,\n",
         offsetof(FT_Glyph_Metrics, width), offsetof(FT_Glyph_Metrics, height),
         offsetof(FT_Glyph_Metrics, horiBearingX), offsetof(FT_Glyph_Metrics, horiBearingY), offsetof(FT_Glyph_Metrics, horiAdvance),
         offsetof(FT_Glyph_Metrics, vertBearingX), offsetof(FT_Glyph_Metrics, vertBearingY), offsetof(FT_Glyph_Metrics, vertAdvance));
  printf("    \"face_internal_ptrs\": [%zu, %zu, %zu, %zu, %zu, %zu, %zu, %zu, %zu, %zu],\n",
         offsetof(FT_FaceRec, available_sizes), offsetof(FT_FaceRec, charmaps),
         offsetof(FT_FaceRec, generic.data), offsetof(FT_FaceRec, generic.finalizer),
         offsetof(FT_FaceRec, charmap),
         offsetof(FT_FaceRec, driver), offsetof(FT_FaceRec, memory),
         offsetof(FT_FaceRec, stream), offsetof(FT_FaceRec, extensions),
         offsetof(FT_FaceRec, internal));
  printf("    \"slot_internal_ptrs\": [%zu, %zu, %zu, %zu, %zu, %zu, %zu],\n",
         offsetof(FT_GlyphSlotRec, library),
         offsetof(FT_GlyphSlotRec, next), offsetof(FT_GlyphSlotRec, generic.data),
         offsetof(FT_GlyphSlotRec, generic.finalizer), offsetof(FT_GlyphSlotRec, subglyphs),
         offsetof(FT_GlyphSlotRec, other), offsetof(FT_GlyphSlotRec, internal));
  printf("    \"sizeof_FT_Bitmap\": %zu, \"off_slot_bitmap\": %zu, \"off_slot_bitmap_left\": %zu, \"off_slot_bitmap_top\": %zu,\n",
         sizeof(FT_Bitmap), offsetof(FT_GlyphSlotRec, bitmap), offsetof(FT_GlyphSlotRec, bitmap_left), offsetof(FT_GlyphSlotRec, bitmap_top));
  printf("    \"off_bitmap_rows\": %zu, \"off_bitmap_width\": %zu, \"off_bitmap_pitch\": %zu, \"off_bitmap_buffer\": %zu, \"off_bitmap_num_grays\": %zu, \"off_bitmap_pixel_mode\": %zu, \"off_bitmap_palette_mode\": %zu, \"off_bitmap_palette\": %zu\n",
         offsetof(FT_Bitmap, rows), offsetof(FT_Bitmap, width), offsetof(FT_Bitmap, pitch), offsetof(FT_Bitmap, buffer),
         offsetof(FT_Bitmap, num_grays), offsetof(FT_Bitmap, pixel_mode), offsetof(FT_Bitmap, palette_mode), offsetof(FT_Bitmap, palette));
  printf("  },\n");
  printf("  \"glyphs\": [\n");
  for (int i = 0; i < 5; ++i) {
    if (FT_Load_Char(face, chars[i], FT_LOAD_NO_BITMAP) != 0) return 1;
    FT_GlyphSlot s = face->glyph;
    FT_Outline *ol = &s->outline;
    uint32_t ph = 2166136261u;
    for (int p = 0; p < ol->n_points; ++p) {
      uint8_t rec[16];
      put_i64_le(rec, (int64_t)ol->points[p].x);
      put_i64_le(rec + 8, (int64_t)ol->points[p].y);
      ph = fnv1a_32(ph, rec, 16);
    }
    uint32_t th = fnv1a_32(2166136261u, ol->tags, (size_t)ol->n_points);
    uint32_t ch = 2166136261u;
    for (int c = 0; c < ol->n_contours; ++c) {
      uint8_t rec[2];
      put_i16_le(rec, (int16_t)ol->contours[c]);
      ch = fnv1a_32(ch, rec, 2);
    }
    printf("    {\n");
    printf("      \"char\": \"%c\", \"code\": %lu,\n", (char)chars[i], chars[i]);
    printf("      \"metrics\": {\"width\": %lld, \"height\": %lld, \"horiBearingX\": %lld, \"horiBearingY\": %lld, \"horiAdvance\": %lld, \"vertBearingX\": %lld, \"vertBearingY\": %lld, \"vertAdvance\": %lld},\n",
           (long long)s->metrics.width, (long long)s->metrics.height,
           (long long)s->metrics.horiBearingX, (long long)s->metrics.horiBearingY,
           (long long)s->metrics.horiAdvance, (long long)s->metrics.vertBearingX,
           (long long)s->metrics.vertBearingY, (long long)s->metrics.vertAdvance);
    printf("      \"advance_x\": %lld, \"advance_y\": %lld,\n",
           (long long)s->advance.x, (long long)s->advance.y);
    printf("      \"glyph_index\": %u, \"linearHoriAdvance\": %lld, \"linearVertAdvance\": %lld,\n",
           (unsigned)s->glyph_index, (long long)s->linearHoriAdvance, (long long)s->linearVertAdvance);
    printf("      \"outline\": {\"n_contours\": %d, \"n_points\": %d, \"flags\": %d, \"points_fnv32\": %u, \"tags_fnv32\": %u, \"contours_fnv32\": %u},\n",
           (int)ol->n_contours, (int)ol->n_points, (int)ol->flags, ph, th, ch);
    if (FT_Render_Glyph(s, FT_RENDER_MODE_NORMAL) != 0) return 1;
    const unsigned int pitch = s->bitmap.pitch < 0 ? (unsigned int)(-s->bitmap.pitch) : (unsigned int)s->bitmap.pitch;
    const unsigned int bbytes = s->bitmap.rows * pitch;
    printf("      \"bitmap\": {\"width\": %u, \"rows\": %u, \"pitch\": %d, \"bitmap_left\": %d, \"bitmap_top\": %d, \"num_grays\": %u, \"pixel_mode\": %u, \"palette_mode\": %u, \"hex\": \"",
           (unsigned int)s->bitmap.width, (unsigned int)s->bitmap.rows,
           (int)s->bitmap.pitch, (int)s->bitmap_left, (int)s->bitmap_top,
           (unsigned int)s->bitmap.num_grays, (unsigned int)s->bitmap.pixel_mode,
           (unsigned int)s->bitmap.palette_mode);
    if (s->bitmap.buffer && bbytes > 0) {
      for (unsigned int bi = 0; bi < bbytes; ++bi) printf("%02x", (unsigned int)s->bitmap.buffer[bi]);
    }
    printf("\"}\n");
    printf("    }%s\n", i == 4 ? "" : ",");
  }
  printf("  ]\n}\n");
  FT_Done_Face(face);
  FT_Done_FreeType(lib);
  free(buf);
  return 0;
}
