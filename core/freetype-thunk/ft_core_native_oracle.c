/* SPDX-License-Identifier: MIT
 * Native x86-64 LP64 FreeType 2.13.3 oracle emitting exact struct offsets and
 * rendered AA bitmaps (ASCII 33..96) for bit-exact parity verification.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <ft2build.h>
#include FT_FREETYPE_H

/* Stock FreeType ftdebug stubs when building without ftdebug.c. */
void FT_Trace_Disable(void) {}
void FT_Trace_Enable(void) {}

static uint8_t *read_file(const char *path, long *out_len) {
  FILE *f = fopen(path, "rb");
  if (!f) return NULL;
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t *buf = (uint8_t *)malloc((size_t)n);
  if (!buf || (long)fread(buf, 1, (size_t)n, f) != n) {
    fclose(f);
    free(buf);
    return NULL;
  }
  fclose(f);
  *out_len = n;
  return buf;
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: ft_core_native_oracle <font.ttf> <pixel_size>\n");
    return 2;
  }
  long flen = 0;
  uint8_t *fbuf = read_file(argv[1], &flen);
  if (!fbuf) return 3;
  unsigned int px = (unsigned int)strtoul(argv[2], NULL, 10);

  FT_Library lib = NULL;
  FT_Face face = NULL;
  if (FT_Init_FreeType(&lib) != 0) return 4;
  if (FT_New_Memory_Face(lib, fbuf, flen, 0, &face) != 0) return 5;
  if (FT_Set_Pixel_Sizes(face, 0, px) != 0) return 6;

  printf("{\n");
  printf("  \"schema\": \"kwfex.ft-core-oracle.v1\",\n");
  printf("  \"sizeof_face\": %zu,\n", sizeof(FT_FaceRec));
  printf("  \"sizeof_slot\": %zu,\n", sizeof(FT_GlyphSlotRec));
  printf("  \"off_face_num_glyphs\": %zu,\n", offsetof(FT_FaceRec, num_glyphs));
  printf("  \"off_face_units_per_em\": %zu,\n", offsetof(FT_FaceRec, units_per_EM));
  printf("  \"off_face_glyph\": %zu,\n", offsetof(FT_FaceRec, glyph));
  printf("  \"off_slot_metrics\": %zu,\n", offsetof(FT_GlyphSlotRec, metrics));
  printf("  \"off_slot_advance\": %zu,\n", offsetof(FT_GlyphSlotRec, advance));
  printf("  \"off_slot_format\": %zu,\n", offsetof(FT_GlyphSlotRec, format));
  printf("  \"off_slot_bitmap\": %zu,\n", offsetof(FT_GlyphSlotRec, bitmap));
  printf("  \"off_slot_bitmap_left\": %zu,\n", offsetof(FT_GlyphSlotRec, bitmap_left));
  printf("  \"off_slot_bitmap_top\": %zu,\n", offsetof(FT_GlyphSlotRec, bitmap_top));
  printf("  \"off_bmp_rows\": %zu,\n", offsetof(FT_Bitmap, rows));
  printf("  \"off_bmp_width\": %zu,\n", offsetof(FT_Bitmap, width));
  printf("  \"off_bmp_pitch\": %zu,\n", offsetof(FT_Bitmap, pitch));
  printf("  \"off_bmp_buffer\": %zu,\n", offsetof(FT_Bitmap, buffer));
  printf("  \"off_bmp_num_grays\": %zu,\n", offsetof(FT_Bitmap, num_grays));
  printf("  \"off_bmp_pixel_mode\": %zu,\n", offsetof(FT_Bitmap, pixel_mode));
  printf("  \"off_bmp_palette\": %zu,\n", offsetof(FT_Bitmap, palette));
  printf("  \"num_glyphs\": %ld,\n", face->num_glyphs);
  printf("  \"units_per_em\": %u,\n", (unsigned int)face->units_per_EM);
  printf("  \"glyphs\": [\n");

  for (unsigned int ch = 33u; ch <= 96u; ++ch) {
    if (FT_Load_Char(face, ch, FT_LOAD_RENDER) != 0) return 7;
    FT_GlyphSlot s = face->glyph;
    unsigned int rows = s->bitmap.rows;
    unsigned int ap = (unsigned int)((s->bitmap.pitch >= 0) ? s->bitmap.pitch : -s->bitmap.pitch);
    size_t blen = (size_t)rows * (size_t)ap;
    printf("    {\"ch\":%u,\"rows\":%u,\"width\":%u,\"pitch\":%d,\"num_grays\":%u,\"pixel_mode\":%u,\"left\":%d,\"top\":%d,\"adv_x\":%ld,\"hex\":\"",
           ch, rows, s->bitmap.width, s->bitmap.pitch,
           (unsigned int)s->bitmap.num_grays, (unsigned int)s->bitmap.pixel_mode,
           s->bitmap_left, s->bitmap_top, s->advance.x);
    for (size_t i = 0; i < blen; ++i) {
      printf("%02x", s->bitmap.buffer ? s->bitmap.buffer[i] : 0u);
    }
    printf("\"}%s\n", (ch == 96u) ? "" : ",");
  }

  printf("  ]\n}\n");
  FT_Done_Face(face);
  FT_Done_FreeType(lib);
  free(fbuf);
  return 0;
}
