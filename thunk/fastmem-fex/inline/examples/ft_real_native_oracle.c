/* SPDX-License-Identifier: MIT
 * Native x86-64 FreeType 2.13.3 parity oracle: emits JSON for exact comparison
 * against Wasm32 (up64/up64_shared/up32/up32_shared) & Wasm64 LP64 builds.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <ft2build.h>
#include FT_FREETYPE_H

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
  printf("  \"num_glyphs\": %lld,\n", (long long)face->num_glyphs);
  printf("  \"family_name\": \"%s\",\n", face->family_name ? face->family_name : "");
  printf("  \"style_name\": \"%s\",\n", face->style_name ? face->style_name : "");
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
    printf("      \"outline\": {\"n_contours\": %d, \"n_points\": %d, \"flags\": %d, \"points_fnv32\": %u, \"tags_fnv32\": %u, \"contours_fnv32\": %u}\n",
           (int)ol->n_contours, (int)ol->n_points, (int)ol->flags, ph, th, ch);
    printf("    }%s\n", i == 4 ? "" : ",");
  }
  printf("  ]\n}\n");
  FT_Done_Face(face);
  FT_Done_FreeType(lib);
  free(buf);
  return 0;
}
