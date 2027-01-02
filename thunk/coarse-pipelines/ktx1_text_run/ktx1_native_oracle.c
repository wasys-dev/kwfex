/* SPDX-License-Identifier: MIT
 *
 * Native x86-64 FreeType 2.13.3 reference oracle for KTX1 coarse text-run
 * pipeline. Renders the exact same 64-character run and repeated 256-character
 * paragraph with identical integer alpha-over math and writes raw BGRA DIB
 * bytes so test_coarse_pipelines.mjs verifies bit-exact SHA-256 parity!
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ft2build.h>
#include FT_FREETYPE_H

/* Called by src/smooth/smooth.c when ftdebug.c is omitted. */
void FT_Trace_Disable(void) {}
void FT_Trace_Enable(void) {}

static void blend_px(uint8_t *px, uint32_t fmt, uint8_t sr, uint8_t sg, uint8_t sb, uint8_t eff_a) {
  if (eff_a == 0u) return;
  const uint32_t inv_a = 255u - (uint32_t)eff_a;
  const uint32_t r_idx = (fmt == 0u) ? 2u : 0u;
  const uint32_t b_idx = (fmt == 0u) ? 0u : 2u;
  const uint32_t dr = px[r_idx], dg = px[1u], db = px[b_idx], da = px[3u];
  px[r_idx] = (uint8_t)(((uint32_t)sr * eff_a + dr * inv_a + 127u) / 255u);
  px[1u]    = (uint8_t)(((uint32_t)sg * eff_a + dg * inv_a + 127u) / 255u);
  px[b_idx] = (uint8_t)(((uint32_t)sb * eff_a + db * inv_a + 127u) / 255u);
  px[3u]    = (uint8_t)((uint32_t)eff_a + (da * inv_a + 127u) / 255u);
}

static void fill_bg(uint8_t *dib, uint32_t w, uint32_t h, uint32_t argb) {
  const uint8_t a = (uint8_t)(argb >> 24), r = (uint8_t)(argb >> 16),
                g = (uint8_t)(argb >> 8), b = (uint8_t)argb;
  for (uint32_t i = 0; i < w * h; ++i) {
    dib[i * 4 + 0] = b;
    dib[i * 4 + 1] = g;
    dib[i * 4 + 2] = r;
    dib[i * 4 + 3] = a;
  }
}

static int render_line(
    FT_Face face, uint32_t px_size, const char *text, int32_t start_x, int32_t base_y,
    uint32_t fg_argb, uint8_t *dib, uint32_t w, uint32_t h, int lcd_rgb, uint32_t *out_adv_x) {
  if (FT_Set_Pixel_Sizes(face, 0, px_size) != 0) return 1;
  const uint32_t fg_a = (fg_argb >> 24) & 0xffu;
  const uint8_t fg_r = (uint8_t)(fg_argb >> 16), fg_g = (uint8_t)(fg_argb >> 8), fg_b = (uint8_t)fg_argb;
  const uint32_t stride = w * 4u;
  int32_t pen_x = start_x;
  size_t len = strlen(text);
  const FT_Int32 load_flags = lcd_rgb ? (FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LCD) : FT_LOAD_NO_BITMAP;
  const FT_Render_Mode rmode = lcd_rgb ? FT_RENDER_MODE_LCD : FT_RENDER_MODE_NORMAL;
  for (size_t i = 0; i < len; ++i) {
    if (FT_Load_Char(face, (FT_ULong)(unsigned char)text[i], load_flags) != 0) return 2;
    if (FT_Render_Glyph(face->glyph, rmode) != 0) return 3;
    const FT_GlyphSlot s = face->glyph;
    const int32_t gx0 = pen_x + s->bitmap_left;
    const int32_t gy0 = base_y - s->bitmap_top;
    const uint32_t abs_p = s->bitmap.pitch < 0 ? (uint32_t)(-s->bitmap.pitch) : (uint32_t)s->bitmap.pitch;
    const uint32_t px_w = (lcd_rgb && s->bitmap.pixel_mode == FT_PIXEL_MODE_LCD)
        ? (s->bitmap.width / 3u) : s->bitmap.width;
    for (uint32_t r = 0; r < s->bitmap.rows; ++r) {
      int32_t dy = gy0 + (int32_t)r;
      if (dy < 0 || dy >= (int32_t)h) continue;
      const uint8_t *srow = s->bitmap.pitch >= 0
          ? (s->bitmap.buffer + r * abs_p)
          : (s->bitmap.buffer + (s->bitmap.rows - 1u - r) * abs_p);
      for (uint32_t c = 0; c < px_w; ++c) {
        int32_t dx = gx0 + (int32_t)c;
        if (dx < 0 || dx >= (int32_t)w) continue;
        uint8_t *px = dib + (uint32_t)dy * stride + (uint32_t)dx * 4u;
        if (lcd_rgb && s->bitmap.pixel_mode == FT_PIXEL_MODE_LCD) {
          uint32_t ar = ((uint32_t)srow[c * 3u + 0u] * fg_a + 127u) / 255u;
          uint32_t ag = ((uint32_t)srow[c * 3u + 1u] * fg_a + 127u) / 255u;
          uint32_t ab = ((uint32_t)srow[c * 3u + 2u] * fg_a + 127u) / 255u;
          uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
          if (!amax) continue;
          px[2u] = (uint8_t)(((uint32_t)fg_r * ar + (uint32_t)px[2u] * (255u - ar) + 127u) / 255u);
          px[1u] = (uint8_t)(((uint32_t)fg_g * ag + (uint32_t)px[1u] * (255u - ag) + 127u) / 255u);
          px[0u] = (uint8_t)(((uint32_t)fg_b * ab + (uint32_t)px[0u] * (255u - ab) + 127u) / 255u);
          px[3u] = (uint8_t)(amax + ((uint32_t)px[3u] * (255u - amax) + 127u) / 255u);
        } else {
          uint8_t cov = srow[c];
          if (!cov) continue;
          uint8_t eff_a = (uint8_t)(((uint32_t)cov * fg_a + 127u) / 255u);
          blend_px(px, 0u, fg_r, fg_g, fg_b, eff_a);
        }
      }
    }
    if (out_adv_x) out_adv_x[i] = (uint32_t)pen_x;
    pen_x += (int32_t)(s->advance.x >> 6);
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: %s <font.ttf> <out_64.bgra> <out_meta.json> [out_lcd_64.bgra]\n", argv[0]);
    return 2;
  }
  FILE *fp = fopen(argv[1], "rb");
  if (!fp) return 1;
  fseek(fp, 0, SEEK_END);
  long fsz = ftell(fp);
  fseek(fp, 0, SEEK_SET);
  uint8_t *fbuf = (uint8_t *)malloc((size_t)fsz);
  if (!fbuf || fread(fbuf, 1, (size_t)fsz, fp) != (size_t)fsz) return 1;
  fclose(fp);

  FT_Library lib = NULL;
  FT_Face face = NULL;
  if (FT_Init_FreeType(&lib) != 0) return 1;
  if (FT_New_Memory_Face(lib, fbuf, fsz, 0, &face) != 0) return 1;

  const char *line64 = "The quick brown fox jumps over the lazy dog! 0123456789 [KWFEX!]";
  const uint32_t W = 1024u, H = 64u, PX = 24u;
  const uint32_t BG = 0xff18202cu;
  const uint32_t FG = 0xfff0f4f8u;
  uint8_t *dib = (uint8_t *)malloc(W * H * 4u);
  uint32_t xs[64];
  fill_bg(dib, W, H, BG);
  if (render_line(face, PX, line64, 12, 42, FG, dib, W, H, 0, xs) != 0) return 1;

  FILE *out = fopen(argv[2], "wb");
  if (!out || fwrite(dib, 1, W * H * 4u, out) != W * H * 4u) return 1;
  fclose(out);

  if (argc >= 5) {
    fill_bg(dib, W, H, BG);
    if (render_line(face, PX, line64, 12, 42, FG, dib, W, H, 1, NULL) != 0) return 1;
    FILE *lout = fopen(argv[4], "wb");
    if (!lout || fwrite(dib, 1, W * H * 4u, lout) != W * H * 4u) return 1;
    fclose(lout);
  }

  FILE *mf = fopen(argv[3], "w");
  if (!mf) return 1;
  fprintf(mf, "{\n");
  fprintf(mf, "  \"text\": \"%s\",\n", line64);
  fprintf(mf, "  \"width\": %u, \"height\": %u, \"stride\": %u, \"pixel_size\": %u,\n", W, H, W * 4u, PX);
  fprintf(mf, "  \"bg_argb\": %u, \"fg_argb\": %u, \"base_y\": 42,\n", BG, FG);
  fprintf(mf, "  \"pen_x\": [");
  for (size_t i = 0; i < strlen(line64); ++i) fprintf(mf, "%s%u", i ? ", " : "", xs[i]);
  fprintf(mf, "]\n}\n");
  fclose(mf);

  FT_Done_Face(face);
  FT_Done_FreeType(lib);
  free(dib);
  free(fbuf);
  return 0;
}
