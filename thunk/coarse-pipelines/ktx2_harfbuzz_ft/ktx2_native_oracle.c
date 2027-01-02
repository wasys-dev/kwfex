/* SPDX-License-Identifier: MIT
 *
 * Native x86-64 HarfBuzz 10.1.0 + FreeType 2.13.3 Reference Oracle for KTX2.
 * Runs the EXACT same upstream HarfBuzz hb_shape() + FreeType 2.13.3 rasterizer
 * + ktx2_core_math.h integer blending and exports:
 *   1. Grayscale & ClearType LCD BGRA DIB binaries
 *   2. Shaped glyph array (ktx2_shaped_glyph_t[])
 *   3. FreeType descriptor array (ktx2_glyph_desc_t[])
 *   4. LP64 layout report binary (ktx2_layout_report_t)
 *   5. No-ligatures / no-kerning comparison metrics (proving real OpenType GPOS/GSUB!)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_OUTLINE_H

#include <hb.h>
#include <hb-ot.h>

#include "ktx2_contract_v1.h"
#include "ktx2_core_math.h"

/* FreeType smooth.c stubs when ftdebug.c is omitted. */
void FT_Trace_Disable(void) {}
void FT_Trace_Enable(void) {}
/* HarfBuzz 10.1.0 HB_TINY disables file-backed blob creation in hb-blob.cc. */
__attribute__((weak)) hb_blob_t *hb_blob_create_from_file_or_fail(const char *filename) {
  (void)filename;
  return NULL;
}

static uint8_t *read_file_all(const char *path, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  if (!f) return NULL;
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (sz <= 0) { fclose(f); return NULL; }
  uint8_t *buf = (uint8_t *)malloc((size_t)sz);
  if (!buf) { fclose(f); return NULL; }
  if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
    free(buf); fclose(f); return NULL;
  }
  fclose(f);
  *out_len = (size_t)sz;
  return buf;
}

static void write_file_all(const char *path, const void *data, size_t len) {
  FILE *f = fopen(path, "wb");
  if (!f) { perror(path); exit(1); }
  if (len > 0 && fwrite(data, 1, len, f) != len) { perror("fwrite"); exit(1); }
  fclose(f);
}

static void init_bg_dib(uint8_t *dib, uint32_t dib_w, uint32_t dib_h) {
  for (uint32_t i = 0; i < dib_w * dib_h; ++i) {
    dib[i * 4u + 0u] = 0x20u;
    dib[i * 4u + 1u] = 0x1cu;
    dib[i * 4u + 2u] = 0x18u;
    dib[i * 4u + 3u] = 0xffu;
  }
}

static void run_case_onto(
    FT_Face ft_face, hb_font_t *hb_font, hb_buffer_t *hb_buf,
    const char *text, uint32_t pixel_size, uint32_t flags,
    int32_t pen_x0, int32_t pen_y0, uint32_t fg_argb,
    uint32_t dib_w, uint32_t dib_h, uint32_t max_line_width,
    uint8_t *dib, ktx2_shaped_glyph_t *out_sg, ktx2_glyph_desc_t *out_gd,
    uint32_t *out_count, uint32_t *out_drawn, uint32_t *out_px, int32_t *out_adv_x, uint32_t *out_lines) {
  const size_t text_len = strlen(text);

  hb_font_set_scale(hb_font, (int)(pixel_size * 64u), (int)(pixel_size * 64u));
  hb_font_set_ppem(hb_font, pixel_size, pixel_size);

  hb_buffer_reset(hb_buf);
  hb_buffer_add_utf8(hb_buf, text, (int)text_len, 0u, (int)text_len);
  hb_buffer_guess_segment_properties(hb_buf);
  hb_feature_t feats[3];
  unsigned int nfeats = 0u;
  if (flags & KTX2_FLAG_NO_LIGATURES) {
    feats[nfeats++] = (hb_feature_t){ HB_TAG('l','i','g','a'), 0u, 0u, (unsigned int)-1 };
    feats[nfeats++] = (hb_feature_t){ HB_TAG('c','l','i','g'), 0u, 0u, (unsigned int)-1 };
  }
  if (flags & KTX2_FLAG_NO_KERNING) {
    feats[nfeats++] = (hb_feature_t){ HB_TAG('k','e','r','n'), 0u, 0u, (unsigned int)-1 };
  }
  hb_shape(hb_font, hb_buf, nfeats ? feats : NULL, nfeats);

  unsigned int gcount = 0u;
  const hb_glyph_info_t *ginfo = hb_buffer_get_glyph_infos(hb_buf, &gcount);
  const hb_glyph_position_t *gpos = hb_buffer_get_glyph_positions(hb_buf, &gcount);

  const int is_lcd = (flags & KTX2_FLAG_LCD_RGB) != 0u;
  const uint32_t fg_a = (fg_argb >> 24u) & 0xffu;
  const uint32_t fg_r = (fg_argb >> 16u) & 0xffu;
  const uint32_t fg_g = (fg_argb >> 8u) & 0xffu;
  const uint32_t fg_b = fg_argb & 0xffu;
  const int32_t line_h = (int32_t)(pixel_size + (pixel_size / 4u) + 2u);
  const int32_t max_w_26_6 = (int32_t)max_line_width * 64;

  FT_Set_Pixel_Sizes(ft_face, 0u, pixel_size);

  int32_t cursor_x = 0;
  int32_t line_idx = 0;
  uint32_t drawn = 0u, px_hit = 0u;

  for (uint32_t i = 0u; i < gcount; ++i) {
    const uint32_t gid = ginfo[i].codepoint;
    const int32_t x_adv = gpos[i].x_advance;
    const int32_t y_adv = gpos[i].y_advance;
    const int32_t x_off = gpos[i].x_offset;
    const int32_t y_off = gpos[i].y_offset;

    if (max_w_26_6 > 0 && cursor_x > 0 && (cursor_x + x_adv) > max_w_26_6) {
      cursor_x = 0;
      line_idx++;
    }
    const int32_t pen_x = pen_x0 + ktx2_round_26_6(cursor_x + x_off);
    const int32_t pen_y = pen_y0 + line_idx * line_h - ktx2_round_26_6(y_off);

    out_sg[i].glyph_id = gid;
    out_sg[i].cluster = ginfo[i].cluster;
    out_sg[i].x_advance = x_adv;
    out_sg[i].y_advance = y_adv;
    out_sg[i].x_offset = x_off;
    out_sg[i].y_offset = y_off;
    out_sg[i].pen_x_px = pen_x;
    out_sg[i].pen_y_px = pen_y;
    cursor_x += x_adv;

    FT_Load_Glyph(ft_face, gid, is_lcd ? (FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LCD) : FT_LOAD_NO_BITMAP);
    FT_GlyphSlot s = ft_face->glyph;
    FT_Render_Glyph(s, is_lcd ? FT_RENDER_MODE_LCD : FT_RENDER_MODE_NORMAL);

    const uint32_t abs_pitch = s->bitmap.pitch < 0 ? (uint32_t)(-s->bitmap.pitch) : (uint32_t)s->bitmap.pitch;
    const uint32_t byte_len = s->bitmap.rows * abs_pitch;
    const uint32_t crc = (byte_len > 0u && s->bitmap.buffer)
        ? ktx2_crc32_bytes(s->bitmap.buffer, byte_len) : 0u;

    out_gd[i].glyph_id = gid;
    out_gd[i].pixel_mode = s->bitmap.pixel_mode;
    out_gd[i].width = s->bitmap.width;
    out_gd[i].rows = s->bitmap.rows;
    out_gd[i].pitch = s->bitmap.pitch;
    out_gd[i].bitmap_left = s->bitmap_left;
    out_gd[i].bitmap_top = s->bitmap_top;
    out_gd[i].byte_len = byte_len;
    out_gd[i].reserved_zero = 0u;
    out_gd[i].bitmap_crc32 = crc;

    if (s->bitmap.width == 0u || s->bitmap.rows == 0u || !s->bitmap.buffer) continue;
    drawn++;

    const uint32_t px_w = is_lcd ? (s->bitmap.width / 3u) : s->bitmap.width;
    const int32_t gx0 = pen_x + s->bitmap_left;
    const int32_t gy0 = pen_y - s->bitmap_top;
    const int32_t y_lo = gy0 < 0 ? 0 : gy0;
    const int32_t y_hi = (gy0 + (int32_t)s->bitmap.rows) > (int32_t)dib_h ? (int32_t)dib_h : (gy0 + (int32_t)s->bitmap.rows);
    const int32_t x_lo = gx0 < 0 ? 0 : gx0;
    const int32_t x_hi = (gx0 + (int32_t)px_w) > (int32_t)dib_w ? (int32_t)dib_w : (gx0 + (int32_t)px_w);
    uint32_t *dw = (uint32_t *)dib;
    for (int32_t dy = y_lo; dy < y_hi; ++dy) {
      const uint32_t src_r = (uint32_t)(dy - gy0);
      const uint8_t *srow = s->bitmap.pitch >= 0
          ? (s->bitmap.buffer + src_r * abs_pitch)
          : (s->bitmap.buffer + (s->bitmap.rows - 1u - src_r) * abs_pitch);
      for (int32_t dx = x_lo; dx < x_hi; ++dx) {
        const uint32_t sc = (uint32_t)(dx - gx0);
        const uint32_t idx = (uint32_t)dy * dib_w + (uint32_t)dx;
        if (is_lcd) {
          const uint32_t ar = ktx2_div255_round((uint32_t)srow[sc * 3u + 0u] * fg_a);
          const uint32_t ag = ktx2_div255_round((uint32_t)srow[sc * 3u + 1u] * fg_a);
          const uint32_t ab = ktx2_div255_round((uint32_t)srow[sc * 3u + 2u] * fg_a);
          const uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
          if (amax == 0u) continue;
          dw[idx] = ktx2_blend_px_lcd_u32(dw[idx], KTX2_FMT_BGRA, fg_r, fg_g, fg_b, ar, ag, ab, amax);
          px_hit++;
        } else {
          const uint8_t cov = srow[sc];
          if (cov == 0u) continue;
          const uint32_t eff_a = ktx2_div255_round((uint32_t)cov * fg_a);
          if (eff_a == 0u) continue;
          dw[idx] = ktx2_blend_px_gray_u32(dw[idx], KTX2_FMT_BGRA, fg_r, fg_g, fg_b, eff_a);
          px_hit++;
        }
      }
    }
  }

  *out_count = gcount;
  *out_drawn = drawn;
  *out_px = px_hit;
  *out_adv_x = cursor_x;
  *out_lines = (uint32_t)(line_idx + 1);
}

static void run_case_utf16_onto(
    FT_Face ft_face, hb_font_t *hb_font, hb_buffer_t *hb_buf,
    const uint16_t *u16, uint32_t unit_count, uint32_t pixel_size, uint32_t flags,
    int32_t pen_x0, int32_t pen_y0, uint32_t fg_argb,
    int32_t clip_x0, int32_t clip_y0, int32_t clip_x1, int32_t clip_y1,
    uint32_t dib_w, uint32_t dib_h, uint32_t max_line_width, uint8_t *dib) {
  hb_font_set_scale(hb_font, (int)(pixel_size * 64u), (int)(pixel_size * 64u));
  hb_font_set_ppem(hb_font, pixel_size, pixel_size);
  hb_buffer_reset(hb_buf);
  hb_buffer_add_utf16(hb_buf, u16, (int)unit_count, 0u, (int)unit_count);
  hb_buffer_guess_segment_properties(hb_buf);
  if (flags & KTX2_FLAG_DIR_RTL) hb_buffer_set_direction(hb_buf, HB_DIRECTION_RTL);
  else if (flags & KTX2_FLAG_DIR_LTR) hb_buffer_set_direction(hb_buf, HB_DIRECTION_LTR);
  hb_feature_t feats[5];
  unsigned int nfeats = 0u;
  if (flags & KTX2_FLAG_NO_LIGATURES) {
    feats[nfeats++] = (hb_feature_t){ HB_TAG('l','i','g','a'), 0u, 0u, (unsigned int)-1 };
    feats[nfeats++] = (hb_feature_t){ HB_TAG('c','l','i','g'), 0u, 0u, (unsigned int)-1 };
  }
  if (flags & KTX2_FLAG_NO_KERNING) {
    feats[nfeats++] = (hb_feature_t){ HB_TAG('k','e','r','n'), 0u, 0u, (unsigned int)-1 };
  }
  if (flags & KTX2_FLAG_TNUM) {
    feats[nfeats++] = (hb_feature_t){ HB_TAG('t','n','u','m'), 1u, 0u, (unsigned int)-1 };
  }
  if (flags & KTX2_FLAG_NO_CALT) {
    feats[nfeats++] = (hb_feature_t){ HB_TAG('c','a','l','t'), 0u, 0u, (unsigned int)-1 };
  }
  hb_shape(hb_font, hb_buf, nfeats ? feats : NULL, nfeats);

  unsigned int gcount = 0u;
  const hb_glyph_info_t *ginfo = hb_buffer_get_glyph_infos(hb_buf, &gcount);
  const hb_glyph_position_t *gpos = hb_buffer_get_glyph_positions(hb_buf, &gcount);
  const int is_lcd = (flags & KTX2_FLAG_LCD_RGB) != 0u;
  const uint32_t fg_a = (fg_argb >> 24u) & 0xffu;
  const uint32_t fg_r = (fg_argb >> 16u) & 0xffu;
  const uint32_t fg_g = (fg_argb >> 8u) & 0xffu;
  const uint32_t fg_b = fg_argb & 0xffu;
  const int32_t line_h = (int32_t)(pixel_size + (pixel_size / 4u) + 2u);
  const int32_t max_w_26_6 = (int32_t)max_line_width * 64;
  FT_Set_Pixel_Sizes(ft_face, 0u, pixel_size);

  int32_t cursor_x = 0, line_idx = 0;
  uint32_t *dw = (uint32_t *)dib;
  for (uint32_t i = 0u; i < gcount; ++i) {
    const uint32_t gid = ginfo[i].codepoint;
    const int32_t x_adv = gpos[i].x_advance;
    const int32_t x_off = gpos[i].x_offset;
    const int32_t y_off = gpos[i].y_offset;
    if (max_w_26_6 > 0 && cursor_x > 0 && (cursor_x + x_adv) > max_w_26_6) {
      cursor_x = 0;
      line_idx++;
    }
    const int32_t pen_x = pen_x0 + ktx2_round_26_6(cursor_x + x_off);
    const int32_t pen_y = pen_y0 + line_idx * line_h - ktx2_round_26_6(y_off);
    cursor_x += x_adv;
    FT_Load_Glyph(ft_face, gid, is_lcd ? (FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LCD) : FT_LOAD_NO_BITMAP);
    FT_GlyphSlot s = ft_face->glyph;
    FT_Render_Glyph(s, is_lcd ? FT_RENDER_MODE_LCD : FT_RENDER_MODE_NORMAL);
    if (s->bitmap.width == 0u || s->bitmap.rows == 0u || !s->bitmap.buffer) continue;
    const uint32_t abs_pitch = s->bitmap.pitch < 0 ? (uint32_t)(-s->bitmap.pitch) : (uint32_t)s->bitmap.pitch;
    const uint32_t px_w = is_lcd ? (s->bitmap.width / 3u) : s->bitmap.width;
    const int32_t gx0 = pen_x + s->bitmap_left, gy0 = pen_y - s->bitmap_top;
    const int32_t cx0 = clip_x0 < 0 ? 0 : clip_x0;
    const int32_t cy0 = clip_y0 < 0 ? 0 : clip_y0;
    const int32_t cx1 = clip_x1 > (int32_t)dib_w ? (int32_t)dib_w : clip_x1;
    const int32_t cy1 = clip_y1 > (int32_t)dib_h ? (int32_t)dib_h : clip_y1;
    const int32_t y_lo = gy0 < cy0 ? cy0 : gy0;
    const int32_t y_hi = (gy0 + (int32_t)s->bitmap.rows) > cy1 ? cy1 : (gy0 + (int32_t)s->bitmap.rows);
    const int32_t x_lo = gx0 < cx0 ? cx0 : gx0;
    const int32_t x_hi = (gx0 + (int32_t)px_w) > cx1 ? cx1 : (gx0 + (int32_t)px_w);
    if (x_lo >= x_hi || y_lo >= y_hi) continue;
    for (int32_t dy = y_lo; dy < y_hi; ++dy) {
      const uint32_t src_r = (uint32_t)(dy - gy0);
      const uint8_t *srow = s->bitmap.pitch >= 0
          ? (s->bitmap.buffer + src_r * abs_pitch)
          : (s->bitmap.buffer + (s->bitmap.rows - 1u - src_r) * abs_pitch);
      for (int32_t dx = x_lo; dx < x_hi; ++dx) {
        const uint32_t sc = (uint32_t)(dx - gx0);
        const uint32_t idx = (uint32_t)dy * dib_w + (uint32_t)dx;
        if (is_lcd) {
          const uint32_t ar = ktx2_div255_round((uint32_t)srow[sc * 3u + 0u] * fg_a);
          const uint32_t ag = ktx2_div255_round((uint32_t)srow[sc * 3u + 1u] * fg_a);
          const uint32_t ab = ktx2_div255_round((uint32_t)srow[sc * 3u + 2u] * fg_a);
          const uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
          if (amax == 0u) continue;
          dw[idx] = ktx2_blend_px_lcd_u32(dw[idx], KTX2_FMT_BGRA, fg_r, fg_g, fg_b, ar, ag, ab, amax);
        } else {
          const uint8_t cov = srow[sc];
          if (cov == 0u) continue;
          const uint32_t eff_a = ktx2_div255_round((uint32_t)cov * fg_a);
          if (eff_a == 0u) continue;
          dw[idx] = ktx2_blend_px_gray_u32(dw[idx], KTX2_FMT_BGRA, fg_r, fg_g, fg_b, eff_a);
        }
      }
    }
  }
}

static void run_case(
    FT_Face ft_face, hb_font_t *hb_font, hb_buffer_t *hb_buf,
    const char *text, uint32_t pixel_size, uint32_t flags,
    int32_t pen_x0, int32_t pen_y0, uint32_t fg_argb,
    uint32_t dib_w, uint32_t dib_h, uint32_t max_line_width,
    uint8_t *dib, ktx2_shaped_glyph_t *out_sg, ktx2_glyph_desc_t *out_gd,
    uint32_t *out_count, uint32_t *out_drawn, uint32_t *out_px, int32_t *out_adv_x, uint32_t *out_lines) {
  init_bg_dib(dib, dib_w, dib_h);
  run_case_onto(ft_face, hb_font, hb_buf, text, pixel_size, flags, pen_x0, pen_y0, fg_argb,
                dib_w, dib_h, max_line_width, dib, out_sg, out_gd, out_count, out_drawn, out_px, out_adv_x, out_lines);
}

int main(int argc, char **argv) {
  if (argc < 8) {
    fprintf(stderr, "Usage: %s <font.ttf> <out_gray.bgra> <out_lcd.bgra> <out_shaped.bin> <out_descs.bin> <out_layout.bin> <out_meta.json> [out_cyr.bgra out_dia.bgra out_ms.bgra]\n", argv[0]);
    return 1;
  }
  size_t font_len = 0;
  uint8_t *font_buf = read_file_all(argv[1], &font_len);
  if (!font_buf) { fprintf(stderr, "failed to read font\n"); return 1; }

  FT_Library ft_lib = NULL;
  if (FT_Init_FreeType(&ft_lib) != 0) return 2;
  FT_Face ft_face = NULL;
  if (FT_New_Memory_Face(ft_lib, font_buf, (FT_Long)font_len, 0, &ft_face) != 0) return 3;

  hb_blob_t *blob = hb_blob_create((const char *)font_buf, (unsigned int)font_len, HB_MEMORY_MODE_READONLY, NULL, NULL);
  hb_face_t *hface = hb_face_create(blob, 0u);
  hb_font_t *hfont = hb_font_create(hface);
  hb_ot_font_set_funcs(hfont);
  hb_buffer_t *hbuf = hb_buffer_create();

  const char *sample = "WAVE To AV fi fl ffi office waffle KTX2 HarfBuzz+FreeType 2027!";
  const uint32_t dib_w = 640u, dib_h = 96u, px_sz = 20u;
  const uint32_t fg_argb = 0xfff0e6d2u;
  uint8_t *dib_gray = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  uint8_t *dib_lcd  = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  uint8_t *dib_tmp  = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  ktx2_shaped_glyph_t sg[KTX2_MAX_GLYPHS], sg_nolig[KTX2_MAX_GLYPHS], sg_nokern[KTX2_MAX_GLYPHS];
  ktx2_glyph_desc_t gd[KTX2_MAX_GLYPHS], gd_tmp[KTX2_MAX_GLYPHS];

  uint32_t c_gray = 0, d_gray = 0, p_gray = 0, l_gray = 0;
  int32_t ax_gray = 0;
  run_case(ft_face, hfont, hbuf, sample, px_sz, KTX2_FLAG_GRAY, 12, 32, fg_argb, dib_w, dib_h, 480,
           dib_gray, sg, gd, &c_gray, &d_gray, &p_gray, &ax_gray, &l_gray);

  uint32_t c_lcd = 0, d_lcd = 0, p_lcd = 0, l_lcd = 0;
  int32_t ax_lcd = 0;
  run_case(ft_face, hfont, hbuf, sample, px_sz, KTX2_FLAG_LCD_RGB, 12, 32, fg_argb, dib_w, dib_h, 480,
           dib_lcd, sg_nokern, gd_tmp, &c_lcd, &d_lcd, &p_lcd, &ax_lcd, &l_lcd);

  uint32_t c_nolig = 0, d_tmp = 0, p_tmp = 0, l_tmp = 0;
  int32_t ax_nolig = 0;
  run_case(ft_face, hfont, hbuf, sample, px_sz, KTX2_FLAG_NO_LIGATURES, 12, 32, fg_argb, dib_w, dib_h, 480,
           dib_tmp, sg_nolig, gd_tmp, &c_nolig, &d_tmp, &p_tmp, &ax_nolig, &l_tmp);

  uint32_t c_nokern = 0;
  int32_t ax_nokern = 0;
  run_case(ft_face, hfont, hbuf, sample, px_sz, KTX2_FLAG_NO_KERNING, 12, 32, fg_argb, dib_w, dib_h, 480,
           dib_tmp, sg_nokern, gd_tmp, &c_nokern, &d_tmp, &p_tmp, &ax_nokern, &l_tmp);

  /* Multi-script Stage B cases: Cyrillic, combining diacritics (GPOS marks), multi-size cache churn. */
  const char *cyr_sample = "\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82, \xd0\xbc\xd0\xb8\xd1\x80! \xd0\xa8\xd1\x80\xd0\xb8\xd1\x84\xd1\x82\xd1\x8b FreeType \xd0\xb8 HarfBuzz 2027.";
  const char *dia_sample = "e\xcc\x81 a\xcc\x80 o\xcc\x82 n\xcc\x83 u\xcc\x88 cafe\xcc\x81 naive\xcc\x88";
  uint8_t *dib_cyr = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  uint8_t *dib_dia = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  uint8_t *dib_ms  = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  uint32_t c_cyr = 0, d_cyr = 0, p_cyr = 0, l_cyr = 0; int32_t ax_cyr = 0;
  uint32_t c_dia = 0, d_dia = 0, p_dia = 0, l_dia = 0; int32_t ax_dia = 0;
  run_case(ft_face, hfont, hbuf, cyr_sample, 20u, KTX2_FLAG_GRAY, 12, 32, fg_argb, dib_w, dib_h, 0,
           dib_cyr, sg_nokern, gd_tmp, &c_cyr, &d_cyr, &p_cyr, &ax_cyr, &l_cyr);
  run_case(ft_face, hfont, hbuf, dia_sample, 24u, KTX2_FLAG_GRAY, 12, 48, fg_argb, dib_w, dib_h, 0,
           dib_dia, sg_nokern, gd_tmp, &c_dia, &d_dia, &p_dia, &ax_dia, &l_dia);
  init_bg_dib(dib_ms, dib_w, dib_h);
  const uint32_t ms_sizes[4] = { 14u, 20u, 28u, 36u };
  const int32_t  ms_ys[4]    = { 18, 42, 68, 92 };
  for (uint32_t k = 0; k < 4; ++k) {
    uint32_t tc = 0, td = 0, tp = 0, tl = 0; int32_t tax = 0;
    run_case_onto(ft_face, hfont, hbuf, "fi AV \xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82 e\xcc\x81", ms_sizes[k], KTX2_FLAG_GRAY,
                  12, ms_ys[k], fg_argb, dib_w, dib_h, 0,
                  dib_ms, sg_nokern, gd_tmp, &tc, &td, &tp, &tax, &tl);
  }

  /* Stage C: UTF-16LE direct shaping + ClearType/LCD + explicit clip rect (ExtTextOutW parity). */
  static const uint16_t u16_sample[] = {
    'W','A','V','E',' ','T','o',' ','A','V',' ','f','i',' ','f','l',' ','f','f','i',' ',
    0x041F,0x0440,0x0438,0x0432,0x0435,0x0442,' ', /* Cyrillic */
    'c','a','f','e',0x0301,' ','n','a','i','v','e',0x0308,' ', /* combining marks */
    0x20AC,'4','2',0x2014,'o','k','!' /* Euro + em-dash */
  };
  const uint32_t u16_units = (uint32_t)(sizeof(u16_sample) / sizeof(u16_sample[0]));
  const int32_t u16_cx0 = 20, u16_cy0 = 10, u16_cx1 = 560, u16_cy1 = 82;
  uint8_t *dib_u16_gray = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  uint8_t *dib_u16_lcd  = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  run_case_utf16_onto(ft_face, hfont, hbuf, u16_sample, u16_units, 20u, KTX2_FLAG_GRAY,
                      12, 32, fg_argb, u16_cx0, u16_cy0, u16_cx1, u16_cy1, dib_w, dib_h, 480u, (init_bg_dib(dib_u16_gray, dib_w, dib_h), dib_u16_gray));
  run_case_utf16_onto(ft_face, hfont, hbuf, u16_sample, u16_units, 20u, KTX2_FLAG_LCD_RGB,
                      12, 32, fg_argb, u16_cx0, u16_cy0, u16_cx1, u16_cy1, dib_w, dib_h, 480u, (init_bg_dib(dib_u16_lcd, dib_w, dib_h), dib_u16_lcd));

  /* Stage D: Multi-run UTF-16LE document batch oracle (4 mixed-style lines). */
  uint8_t *dib_u16_batch = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  init_bg_dib(dib_u16_batch, dib_w, dib_h);
  struct oracle_batch_run {
    uint32_t pixel_size, flags, fg_argb;
    int32_t pen_x0, pen_y0, clip_x0, clip_y0, clip_x1, clip_y1;
  };
  const struct oracle_batch_run b_runs[4] = {
    { 14u, KTX2_FLAG_GRAY,    0xffffffffu, 10, 18,  8,  4, 600, 28 },
    { 18u, KTX2_FLAG_LCD_RGB, 0xffffd27fu, 16, 40, 12, 24, 560, 50 },
    { 22u, KTX2_FLAG_GRAY,    0xff7fe5ffu, 12, 64, 12, 46, 520, 74 },
    { 16u, KTX2_FLAG_LCD_RGB, 0xffb8ff9eu, 20, 86, 18, 68, 580, 95 },
  };
  for (uint32_t r = 0; r < 4u; ++r) {
    run_case_utf16_onto(ft_face, hfont, hbuf, u16_sample, u16_units,
                        b_runs[r].pixel_size, b_runs[r].flags,
                        b_runs[r].pen_x0, b_runs[r].pen_y0, b_runs[r].fg_argb,
                        b_runs[r].clip_x0, b_runs[r].clip_y0, b_runs[r].clip_x1, b_runs[r].clip_y1,
                        dib_w, dib_h, 0u, dib_u16_batch);
  }

  ktx2_layout_report_t layout;
  ktx2_fill_layout_report(&layout);

  write_file_all(argv[2], dib_gray, (size_t)dib_w * dib_h * 4u);
  write_file_all(argv[3], dib_lcd,  (size_t)dib_w * dib_h * 4u);
  write_file_all(argv[4], sg,       (size_t)c_gray * sizeof(ktx2_shaped_glyph_t));
  write_file_all(argv[5], gd,       (size_t)c_gray * sizeof(ktx2_glyph_desc_t));
  write_file_all(argv[6], &layout,  sizeof(layout));
  if (argc >= 11) {
    write_file_all(argv[8],  dib_cyr, (size_t)dib_w * dib_h * 4u);
    write_file_all(argv[9],  dib_dia, (size_t)dib_w * dib_h * 4u);
    write_file_all(argv[10], dib_ms,  (size_t)dib_w * dib_h * 4u);
  }
  if (argc >= 13) {
    write_file_all(argv[11], dib_u16_gray, (size_t)dib_w * dib_h * 4u);
    write_file_all(argv[12], dib_u16_lcd,  (size_t)dib_w * dib_h * 4u);
  }
  if (argc >= 14) {
    write_file_all(argv[13], dib_u16_batch, (size_t)dib_w * dib_h * 4u);
  }

  /* Stage F: UTF-16LE measure oracle (GetTextExtentPoint32W, zero rasterization). */
  FT_Set_Pixel_Sizes(ft_face, 0u, 20u);
  hb_font_set_scale(hfont, 20 * 64, 20 * 64);
  hb_font_set_ppem(hfont, 20u, 20u);
  hb_buffer_reset(hbuf);
  hb_buffer_add_utf16(hbuf, u16_sample, (int)u16_units, 0u, (int)u16_units);
  hb_buffer_guess_segment_properties(hbuf);
  hb_shape(hfont, hbuf, NULL, 0u);
  unsigned int m_gcount = 0u;
  const hb_glyph_position_t *m_gpos = hb_buffer_get_glyph_positions(hbuf, &m_gcount);
  int32_t m_total_adv = 0;
  int32_t m_advances[KTX2_MAX_GLYPHS];
  for (uint32_t i = 0u; i < m_gcount; ++i) {
    m_advances[i] = m_gpos[i].x_advance;
    m_total_adv += m_gpos[i].x_advance;
  }
  const int32_t m_width_px = ktx2_round_26_6(m_total_adv);
  const int32_t m_ascent_px = ktx2_round_26_6((int32_t)ft_face->size->metrics.ascender);
  const int32_t m_descent_px = ktx2_round_26_6((int32_t)ft_face->size->metrics.descender);
  if (argc >= 15) {
    write_file_all(argv[14], m_advances, (size_t)m_gcount * 4u);
  }

  /* Stage G: KTX2_FLAG_GLYPH_INDICES (ETO_GLYPH_INDEX) FreeType-only oracle! */
  const hb_glyph_info_t *m_ginfo = hb_buffer_get_glyph_infos(hbuf, &m_gcount);
  uint16_t raw_gids[KTX2_MAX_GLYPHS];
  for (uint32_t i = 0u; i < m_gcount; ++i) raw_gids[i] = (uint16_t)m_ginfo[i].codepoint;
  uint8_t *dib_gids = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  init_bg_dib(dib_gids, dib_w, dib_h);
  FT_Set_Pixel_Sizes(ft_face, 0u, 20u);
  {
    const uint32_t fg_a = (fg_argb >> 24u) & 0xffu, fg_r = (fg_argb >> 16u) & 0xffu;
    const uint32_t fg_g = (fg_argb >> 8u) & 0xffu, fg_b = fg_argb & 0xffu;
    int32_t cx = 0;
    uint32_t *dw = (uint32_t *)dib_gids;
    for (uint32_t i = 0u; i < m_gcount; ++i) {
      FT_Load_Glyph(ft_face, (FT_UInt)raw_gids[i], FT_LOAD_NO_BITMAP);
      FT_GlyphSlot s = ft_face->glyph;
      FT_Render_Glyph(s, FT_RENDER_MODE_NORMAL);
      const int32_t px = 12 + ktx2_round_26_6(cx);
      const int32_t py = 32;
      cx += (int32_t)s->advance.x;
      if (s->bitmap.width == 0u || s->bitmap.rows == 0u || !s->bitmap.buffer) continue;
      const uint32_t ap = s->bitmap.pitch < 0 ? (uint32_t)(-s->bitmap.pitch) : (uint32_t)s->bitmap.pitch;
      const int32_t gx0 = px + s->bitmap_left, gy0 = py - s->bitmap_top;
      const int32_t y_lo = gy0 < 0 ? 0 : gy0;
      const int32_t y_hi = (gy0 + (int32_t)s->bitmap.rows) > (int32_t)dib_h ? (int32_t)dib_h : (gy0 + (int32_t)s->bitmap.rows);
      const int32_t x_lo = gx0 < 0 ? 0 : gx0;
      const int32_t x_hi = (gx0 + (int32_t)s->bitmap.width) > (int32_t)dib_w ? (int32_t)dib_w : (gx0 + (int32_t)s->bitmap.width);
      for (int32_t dy = y_lo; dy < y_hi; ++dy) {
        const uint32_t sr = (uint32_t)(dy - gy0);
        const uint8_t *srow = s->bitmap.pitch >= 0 ? (s->bitmap.buffer + sr * ap) : (s->bitmap.buffer + (s->bitmap.rows - 1u - sr) * ap);
        for (int32_t dx = x_lo; dx < x_hi; ++dx) {
          const uint8_t cov = srow[(uint32_t)(dx - gx0)];
          if (cov == 0u) continue;
          const uint32_t ea = ktx2_div255_round((uint32_t)cov * fg_a);
          if (ea == 0u) continue;
          const uint32_t idx = (uint32_t)dy * dib_w + (uint32_t)dx;
          dw[idx] = ktx2_blend_px_gray_u32(dw[idx], KTX2_FMT_BGRA, fg_r, fg_g, fg_b, ea);
        }
      }
    }
  }
  if (argc >= 16) {
    write_file_all(argv[15], dib_gids, (size_t)dib_w * dib_h * 4u);
  }

  /* Stage H: Interleaved Multi-Face (Sans + Bold + Mono) UTF-16LE batch oracle. */
  uint8_t *dib_mf = NULL;
  int has_mf = 0;
  if (argc >= 19) {
    size_t fl1 = 0, fl2 = 0;
    uint8_t *fb1 = read_file_all(argv[17], &fl1);
    uint8_t *fb2 = read_file_all(argv[18], &fl2);
    if (fb1 && fb2) {
      FT_Face ftf[3] = { ft_face, NULL, NULL };
      hb_blob_t *hbb[2] = { NULL, NULL };
      hb_face_t *hbf[2] = { NULL, NULL };
      hb_font_t *hbfo[3] = { hfont, NULL, NULL };
      if (FT_New_Memory_Face(ft_lib, fb1, (FT_Long)fl1, 0, &ftf[1]) == 0 &&
          FT_New_Memory_Face(ft_lib, fb2, (FT_Long)fl2, 0, &ftf[2]) == 0) {
        hbb[0] = hb_blob_create((const char *)fb1, (unsigned int)fl1, HB_MEMORY_MODE_READONLY, NULL, NULL);
        hbf[0] = hb_face_create(hbb[0], 0u);
        hbfo[1] = hb_font_create(hbf[0]);
        hb_ot_font_set_funcs(hbfo[1]);
        hbb[1] = hb_blob_create((const char *)fb2, (unsigned int)fl2, HB_MEMORY_MODE_READONLY, NULL, NULL);
        hbf[1] = hb_face_create(hbb[1], 0u);
        hbfo[2] = hb_font_create(hbf[1]);
        hb_ot_font_set_funcs(hbfo[2]);
        dib_mf = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
        init_bg_dib(dib_mf, dib_w, dib_h);
        static const uint16_t mf_text[] = {
          'U','I',' ','F','a','c','e',' ','f','i',' ','A','V',' ','0','1','2','3','!'
        };
        const uint32_t mf_units = (uint32_t)(sizeof(mf_text) / sizeof(mf_text[0]));
        const struct { uint32_t fid, px, fl, fg; int32_t x, y; } mr[4] = {
          { 0u, 16u, KTX2_FLAG_GRAY,    0xffffffffu, 10, 20 },
          { 1u, 18u, KTX2_FLAG_LCD_RGB, 0xffffd27fu, 12, 44 },
          { 2u, 15u, KTX2_FLAG_GRAY,    0xff7fe5ffu, 10, 68 },
          { 0u, 16u, KTX2_FLAG_LCD_RGB, 0xffb8ff9eu, 14, 90 },
        };
        for (uint32_t r = 0u; r < 4u; ++r) {
          run_case_utf16_onto(ftf[mr[r].fid], hbfo[mr[r].fid], hbuf, mf_text, mf_units,
                              mr[r].px, mr[r].fl, mr[r].x, mr[r].y, mr[r].fg,
                              0, 0, (int32_t)dib_w, (int32_t)dib_h, dib_w, dib_h, 0u, dib_mf);
        }
        write_file_all(argv[16], dib_mf, (size_t)dib_w * dib_h * 4u);
        has_mf = 1;
        hb_font_destroy(hbfo[1]); hb_face_destroy(hbf[0]); hb_blob_destroy(hbb[0]);
        hb_font_destroy(hbfo[2]); hb_face_destroy(hbf[1]); hb_blob_destroy(hbb[1]);
      }
      if (ftf[1]) FT_Done_Face(ftf[1]);
      if (ftf[2]) FT_Done_Face(ftf[2]);
    }
    free(fb1); free(fb2);
  }

  /* Stage I: OpenType feature tags (tnum/calt/liga/kern) + explicit RTL/BiDi oracle. */
  static const uint16_t rtl_text[] = {
    'W','A','V','E',' ','f','i',' ','f','l',' ','0','1','2','3',' ',
    0x05E9,0x05DC,0x05D5,0x05DD /* Hebrew shalom */
  };
  const uint32_t rtl_units = (uint32_t)(sizeof(rtl_text) / sizeof(rtl_text[0]));
  uint8_t *dib_rtl = (uint8_t *)malloc((size_t)dib_w * dib_h * 4u);
  init_bg_dib(dib_rtl, dib_w, dib_h);
  const struct { uint32_t px, fl, fg; int32_t x, y; } rf[4] = {
    { 16u, KTX2_FLAG_GRAY | KTX2_FLAG_DIR_LTR, 0xffffffffu, 12, 18 },
    { 16u, KTX2_FLAG_LCD_RGB | KTX2_FLAG_DIR_LTR | KTX2_FLAG_TNUM, 0xffffd27fu, 12, 42 },
    { 16u, KTX2_FLAG_GRAY | KTX2_FLAG_DIR_RTL, 0xff7fe5ffu, 12, 66 },
    { 16u, KTX2_FLAG_LCD_RGB | KTX2_FLAG_DIR_RTL | KTX2_FLAG_NO_LIGATURES | KTX2_FLAG_NO_KERNING | KTX2_FLAG_NO_CALT, 0xffb8ff9eu, 12, 90 },
  };
  for (uint32_t r = 0u; r < 4u; ++r) {
    run_case_utf16_onto(ft_face, hfont, hbuf, rtl_text, rtl_units,
                        rf[r].px, rf[r].fl, rf[r].x, rf[r].y, rf[r].fg,
                        0, 0, (int32_t)dib_w, (int32_t)dib_h, dib_w, dib_h, 0u, dib_rtl);
  }
  if (argc >= 20) {
    write_file_all(argv[19], dib_rtl, (size_t)dib_w * dib_h * 4u);
  }

  /* Stage J: GetTextMetricsW + GetGlyphIndicesW oracle (20px, includes UTF-16 surrogate pair test!). */
  FT_Set_Pixel_Sizes(ft_face, 0u, 20u);
  const FT_Size_Metrics *jm = &ft_face->size->metrics;
  const int32_t j_asc = (int32_t)jm->ascender, j_desc = (int32_t)jm->descender;
  const int32_t j_h = (int32_t)jm->height, j_max = (int32_t)jm->max_advance;
  const int32_t j_ul_pos = (int32_t)FT_MulFix(ft_face->underline_position, jm->y_scale);
  const int32_t j_ul_thk = (int32_t)FT_MulFix(ft_face->underline_thickness, jm->y_scale);
  uint16_t j_gids[KTX2_MAX_UTF16_UNITS];
  uint32_t j_mapped = 0u;
  for (uint32_t i = 0u; i < u16_units; ) {
    uint32_t cp = u16_sample[i++];
    if (cp >= 0xd800u && cp <= 0xdbffu && i < u16_units) {
      uint32_t lo = u16_sample[i];
      if (lo >= 0xdc00u && lo <= 0xdfffu) { cp = 0x10000u + (((cp - 0xd800u) << 10u) | (lo - 0xdc00u)); i++; }
    }
    j_gids[j_mapped++] = (uint16_t)FT_Get_Char_Index(ft_face, (FT_ULong)cp);
  }
  if (argc >= 21) {
    write_file_all(argv[20], j_gids, (size_t)j_mapped * 2u);
  }

  /* Stage K: GetGlyphOutlineW oracle ('A' @ 24px: GGO_METRICS, GGO_NATIVE CBox, GGO_GRAY8_BITMAP, GGO_WINE_AA16). */
  FT_Set_Pixel_Sizes(ft_face, 0u, 24u);
  const uint32_t k_cp = 0x41u; /* 'A' */
  const uint32_t k_gid = (uint32_t)FT_Get_Char_Index(ft_face, (FT_ULong)k_cp);
  FT_Load_Glyph(ft_face, k_gid, FT_LOAD_DEFAULT);
  FT_GlyphSlot kslot = ft_face->glyph;
  FT_BBox k_cbox = { 0, 0, 0, 0 };
  if (kslot->format == FT_GLYPH_FORMAT_OUTLINE) {
    FT_Outline_Get_CBox(&kslot->outline, &k_cbox);
  }
  const int32_t k_inc_x = ktx2_round_26_6((int32_t)kslot->advance.x);
  const int32_t k_inc_y = ktx2_round_26_6((int32_t)kslot->advance.y);
  const uint32_t k_met_bw = (uint32_t)ktx2_round_26_6((int32_t)kslot->metrics.width);
  const uint32_t k_met_bh = (uint32_t)ktx2_round_26_6((int32_t)kslot->metrics.height);
  const int32_t k_met_ox = ktx2_round_26_6((int32_t)kslot->metrics.horiBearingX);
  const int32_t k_met_oy = ktx2_round_26_6((int32_t)kslot->metrics.horiBearingY);
  FT_Render_Glyph(kslot, FT_RENDER_MODE_NORMAL);
  const FT_Bitmap *kbmp = &kslot->bitmap;
  const uint32_t k_bw = kbmp->width, k_bh = kbmp->rows;
  const uint32_t k_pitch = (k_bw + 3u) & ~3u;
  const uint32_t k_bytes = k_pitch * k_bh;
  const int32_t k_ox = kslot->bitmap_left, k_oy = kslot->bitmap_top;
  uint8_t *k_gray8 = (uint8_t *)calloc(k_bytes ? k_bytes : 1u, 1u);
  uint8_t *k_aa16  = (uint8_t *)calloc(k_bytes ? k_bytes : 1u, 1u);
  for (uint32_t y = 0u; y < k_bh; ++y) {
    const uint8_t *srow = kbmp->buffer +
        (kbmp->pitch < 0 ? (int)(k_bh - 1u - y) * (-kbmp->pitch) : (int)y * kbmp->pitch);
    for (uint32_t x = 0u; x < k_bw; ++x) {
      k_gray8[y * k_pitch + x] = (uint8_t)(((uint32_t)srow[x] * 64u + 127u) / 255u);
      k_aa16[y * k_pitch + x]  = (uint8_t)(((uint32_t)srow[x] * 16u + 127u) / 255u);
    }
  }
  if (argc >= 22) write_file_all(argv[21], k_gray8, k_bytes);
  if (argc >= 23) write_file_all(argv[22], k_aa16, k_bytes);

  /* Stage L: 64-glyph batched GetGlyphOutlineW GGO_WINE_AA16 oracle (20px, ASCII 0x21..0x60). */
  FT_Set_Pixel_Sizes(ft_face, 0u, 20u);
  ktx2_ggo_batch_item_t lb_items[KTX2_MAX_GGO_BATCH];
  memset(lb_items, 0, sizeof(lb_items));
  uint8_t *lb_bmp = (uint8_t *)calloc(KTX2_MAX_GGO_BATCH_BITMAP, 1u);
  uint32_t lb_cursor = 0u;
  for (uint32_t i = 0u; i < KTX2_MAX_GGO_BATCH; ++i) {
    const uint32_t cp = 0x21u + i;
    const uint32_t gid = (uint32_t)FT_Get_Char_Index(ft_face, (FT_ULong)cp);
    FT_Load_Glyph(ft_face, gid, FT_LOAD_DEFAULT);
    FT_GlyphSlot ls = ft_face->glyph;
    FT_BBox lcb = { 0, 0, 0, 0 };
    if (ls->format == FT_GLYPH_FORMAT_OUTLINE) FT_Outline_Get_CBox(&ls->outline, &lcb);
    FT_Render_Glyph(ls, FT_RENDER_MODE_NORMAL);
    const FT_Bitmap *lb = &ls->bitmap;
    const uint32_t bw = lb->width, bh = lb->rows;
    const uint32_t pitch = (bw + 3u) & ~3u;
    const uint32_t bytes = pitch * bh;
    lb_items[i].char_or_glyph = cp;
    lb_items[i].out_glyph_index = gid;
    lb_items[i].out_black_box_x = bw;
    lb_items[i].out_black_box_y = bh;
    lb_items[i].out_origin_x = ls->bitmap_left;
    lb_items[i].out_origin_y = ls->bitmap_top;
    lb_items[i].out_cell_inc_x = ktx2_round_26_6((int32_t)ls->advance.x);
    lb_items[i].out_cell_inc_y = ktx2_round_26_6((int32_t)ls->advance.y);
    lb_items[i].out_cbox_x_min = (int32_t)lcb.xMin;
    lb_items[i].out_cbox_y_min = (int32_t)lcb.yMin;
    lb_items[i].out_cbox_x_max = (int32_t)lcb.xMax;
    lb_items[i].out_cbox_y_max = (int32_t)lcb.yMax;
    lb_items[i].out_bitmap_off = lb_cursor;
    lb_items[i].out_bitmap_meta = (pitch << 16u) | (bytes & 0xffffu);
    if (bytes > 0u && lb_cursor + bytes <= KTX2_MAX_GGO_BATCH_BITMAP) {
      for (uint32_t y = 0u; y < bh; ++y) {
        const uint8_t *srow = lb->buffer +
            (lb->pitch < 0 ? (int)(bh - 1u - y) * (-lb->pitch) : (int)y * lb->pitch);
        for (uint32_t x = 0u; x < bw; ++x) {
          lb_bmp[lb_cursor + y * pitch + x] = (uint8_t)(((uint32_t)srow[x] * 16u + 127u) / 255u);
        }
      }
    }
    lb_cursor += bytes;
  }
  if (argc >= 24) write_file_all(argv[23], lb_bmp, lb_cursor);
  if (argc >= 25) write_file_all(argv[24], lb_items, sizeof(lb_items));

  /* Stage M: GetCharABCWidthsW (95 ASCII chars 0x20..0x7e) + 12 GPOS kerning pairs @ 24px. */
  const uint32_t m_first = 0x20u, m_count = 95u;
  ktx2_abc_entry_t m_abc[95];
  memset(m_abc, 0, sizeof(m_abc));
  FT_Set_Pixel_Sizes(ft_face, 0u, 24u);
  for (uint32_t i = 0u; i < m_count; ++i) {
    const uint32_t gid = (uint32_t)FT_Get_Char_Index(ft_face, (FT_ULong)(m_first + i));
    FT_Load_Glyph(ft_face, gid, FT_LOAD_DEFAULT);
    const FT_GlyphSlot sl = ft_face->glyph;
    const int32_t adv = (int32_t)sl->advance.x;
    const int32_t a = ktx2_round_26_6((int32_t)sl->metrics.horiBearingX);
    const int32_t b = ktx2_round_26_6((int32_t)sl->metrics.width);
    const int32_t c = ktx2_round_26_6(adv) - a - b;
    m_abc[i].abc_a = a; m_abc[i].abc_b = b; m_abc[i].abc_c = c; m_abc[i].advance_26_6 = adv;
  }
  const uint32_t kp_chars[12][2] = {
    {'A','V'}, {'A','W'}, {'A','Y'}, {'T','o'}, {'T','r'}, {'T','u'},
    {'T','w'}, {'V','A'}, {'W','A'}, {'Y','o'}, {'L','T'}, {'T','a'},
  };
  ktx2_kern_pair_t m_kern[12];
  uint32_t m_nz_kern = 0u;
  hb_font_set_scale(hfont, 24 * 64, 24 * 64);
  hb_font_set_ppem(hfont, 24u, 24u);
  for (uint32_t i = 0u; i < 12u; ++i) {
    const uint32_t cps[2] = { kp_chars[i][0], kp_chars[i][1] };
    hb_feature_t fk[3] = {
      { HB_TAG('l','i','g','a'), 0u, 0u, (unsigned int)-1 },
      { HB_TAG('c','l','i','g'), 0u, 0u, (unsigned int)-1 },
      { HB_TAG('k','e','r','n'), 1u, 0u, (unsigned int)-1 },
    };
    hb_buffer_reset(hbuf); hb_buffer_add_codepoints(hbuf, cps, 2, 0u, 2);
    hb_buffer_set_direction(hbuf, HB_DIRECTION_LTR); hb_buffer_guess_segment_properties(hbuf);
    hb_shape(hfont, hbuf, fk, 3u);
    unsigned int gc = 0u; const hb_glyph_position_t *gp = hb_buffer_get_glyph_positions(hbuf, &gc);
    int32_t ak = 0; for (unsigned int g = 0u; g < gc; ++g) ak += gp[g].x_advance;
    fk[2].value = 0u;
    hb_buffer_reset(hbuf); hb_buffer_add_codepoints(hbuf, cps, 2, 0u, 2);
    hb_buffer_set_direction(hbuf, HB_DIRECTION_LTR); hb_buffer_guess_segment_properties(hbuf);
    hb_shape(hfont, hbuf, fk, 3u);
    gc = 0u; gp = hb_buffer_get_glyph_positions(hbuf, &gc);
    int32_t an = 0; for (unsigned int g = 0u; g < gc; ++g) an += gp[g].x_advance;
    m_kern[i].left_cp = cps[0]; m_kern[i].right_cp = cps[1]; m_kern[i].kern_26_6 = ak - an;
    if (ak != an) m_nz_kern++;
  }
  if (argc >= 26) write_file_all(argv[25], m_abc, sizeof(m_abc));
  if (argc >= 27) write_file_all(argv[26], m_kern, sizeof(m_kern));

  if (argc >= 8) {
    FILE *mf = fopen(argv[7], "w");
    if (!mf) return 4;
    fprintf(mf, "{\n");
    fprintf(mf, "  \"sample\": \"%s\",\n", sample);
    fprintf(mf, "  \"cyrillicSample\": \"%s\",\n", cyr_sample);
    fprintf(mf, "  \"diacriticsSample\": \"%s\",\n", dia_sample);
    fprintf(mf, "  \"multiSizeSample\": \"fi AV \\u041f\\u0440\\u0438\\u0432\\u0435\\u0442 e\\u0301\",\n");
    fprintf(mf, "  \"multiSizePx\": [14, 20, 28, 36],\n");
    fprintf(mf, "  \"multiSizeYs\": [18, 42, 68, 92],\n");
    fprintf(mf, "  \"utf16Units\": [");
    for (uint32_t i = 0; i < u16_units; ++i) fprintf(mf, "%s%u", i ? "," : "", (unsigned)u16_sample[i]);
    fprintf(mf, "],\n");
    fprintf(mf, "  \"utf16Clip\": [%d, %d, %d, %d],\n", u16_cx0, u16_cy0, u16_cx1, u16_cy1);
    fprintf(mf, "  \"u16BatchRuns\": [");
    for (uint32_t r = 0; r < 4u; ++r) {
      fprintf(mf, "%s{\"pixelSize\":%u,\"flags\":%u,\"fgArgb\":%u,\"penX0\":%d,\"penY0\":%d,\"clip\":[%d,%d,%d,%d]}",
              r ? "," : "", b_runs[r].pixel_size, b_runs[r].flags, b_runs[r].fg_argb,
              b_runs[r].pen_x0, b_runs[r].pen_y0,
              b_runs[r].clip_x0, b_runs[r].clip_y0, b_runs[r].clip_x1, b_runs[r].clip_y1);
    }
    fprintf(mf, "],\n");
    fprintf(mf, "  \"width\": %u, \"height\": %u, \"pixelSize\": %u, \"maxLineWidth\": 480,\n", dib_w, dib_h, px_sz);
    fprintf(mf, "  \"penX0\": 12, \"penY0\": 32, \"fgArgb\": %u,\n", fg_argb);
    fprintf(mf, "  \"gray\": { \"glyphCount\": %u, \"glyphsDrawn\": %u, \"pixelsHit\": %u, \"advanceX26_6\": %d, \"lines\": %u },\n",
            c_gray, d_gray, p_gray, ax_gray, l_gray);
    fprintf(mf, "  \"lcd\": { \"glyphCount\": %u, \"glyphsDrawn\": %u, \"pixelsHit\": %u, \"advanceX26_6\": %d, \"lines\": %u },\n",
            c_lcd, d_lcd, p_lcd, ax_lcd, l_lcd);
    fprintf(mf, "  \"cyrillic\": { \"glyphCount\": %u, \"glyphsDrawn\": %u, \"pixelsHit\": %u, \"advanceX26_6\": %d },\n",
            c_cyr, d_cyr, p_cyr, ax_cyr);
    fprintf(mf, "  \"diacritics\": { \"glyphCount\": %u, \"glyphsDrawn\": %u, \"pixelsHit\": %u, \"advanceX26_6\": %d },\n",
            c_dia, d_dia, p_dia, ax_dia);
    fprintf(mf, "  \"noLigaturesGlyphCount\": %u,\n", c_nolig);
    fprintf(mf, "  \"noKerningAdvanceX26_6\": %d,\n", ax_nokern);
    fprintf(mf, "  \"u16Measure\": { \"pixelSize\": 20, \"advance26_6\": %d, \"widthPx\": %d, \"ascentPx\": %d, \"descentPx\": %d, \"glyphCount\": %u },\n",
            m_total_adv, m_width_px, m_ascent_px, m_descent_px, m_gcount);
    fprintf(mf, "  \"rawGlyphIndices\": [");
    for (uint32_t i = 0u; i < m_gcount; ++i) fprintf(mf, "%s%u", i ? "," : "", (unsigned)raw_gids[i]);
    fprintf(mf, "],\n");
    if (has_mf) {
      fprintf(mf, "  \"multiFaceText\": \"UI Face fi AV 0123!\",\n");
      fprintf(mf, "  \"multiFaceRuns\": [\n");
      fprintf(mf, "    {\"faceId\":0,\"pixelSize\":16,\"flags\":0,\"fgArgb\":4294967295,\"penX0\":10,\"penY0\":20},\n");
      fprintf(mf, "    {\"faceId\":1,\"pixelSize\":18,\"flags\":1,\"fgArgb\":4294955647,\"penX0\":12,\"penY0\":44},\n");
      fprintf(mf, "    {\"faceId\":2,\"pixelSize\":15,\"flags\":0,\"fgArgb\":4286572031,\"penX0\":10,\"penY0\":68},\n");
      fprintf(mf, "    {\"faceId\":0,\"pixelSize\":16,\"flags\":1,\"fgArgb\":4290314142,\"penX0\":14,\"penY0\":90}\n");
      fprintf(mf, "  ],\n");
    }
    fprintf(mf, "  \"rtlFeatUnits\": [");
    for (uint32_t i = 0u; i < rtl_units; ++i) fprintf(mf, "%s%u", i ? "," : "", (unsigned)rtl_text[i]);
    fprintf(mf, "],\n");
    fprintf(mf, "  \"rtlFeatRuns\": [\n");
    for (uint32_t r = 0u; r < 4u; ++r) {
      fprintf(mf, "    {\"pixelSize\":%u,\"flags\":%u,\"fgArgb\":%u,\"penX0\":%d,\"penY0\":%d}%s\n",
              rf[r].px, rf[r].fl, rf[r].fg, rf[r].x, rf[r].y, r < 3u ? "," : "");
    }
    fprintf(mf, "  ],\n");
    fprintf(mf, "  \"textMetrics20\": { \"ascentPx\": %d, \"descentPx\": %d, \"heightPx\": %d, \"maxAdvancePx\": %d, \"underlinePosPx\": %d, \"underlineThicknessPx\": %d, \"ascent26_6\": %d, \"descent26_6\": %d, \"height26_6\": %d, \"maxAdvance26_6\": %d, \"glyphsMapped\": %u },\n",
            ktx2_round_26_6(j_asc), ktx2_round_26_6(j_desc), ktx2_round_26_6(j_h), ktx2_round_26_6(j_max),
            ktx2_round_26_6(j_ul_pos), ktx2_round_26_6(j_ul_thk),
            j_asc, j_desc, j_h, j_max, j_mapped);
    fprintf(mf, "  \"glyphOutline24\": { \"codepoint\": %u, \"pixelSize\": 24, \"glyphIndex\": %u, \"metricsBw\": %u, \"metricsBh\": %u, \"metricsOx\": %d, \"metricsOy\": %d, \"bw\": %u, \"bh\": %u, \"ox\": %d, \"oy\": %d, \"incX\": %d, \"incY\": %d, \"cbox\": [%d,%d,%d,%d], \"pitch\": %u, \"bytes\": %u },\n",
            k_cp, k_gid, k_met_bw, k_met_bh, k_met_ox, k_met_oy,
            k_bw, k_bh, k_ox, k_oy, k_inc_x, k_inc_y,
            (int)k_cbox.xMin, (int)k_cbox.yMin, (int)k_cbox.xMax, (int)k_cbox.yMax,
            k_pitch, k_bytes);
    fprintf(mf, "  \"ggoBatch64\": { \"itemCount\": %u, \"pixelSize\": 20, \"bitmapBytes\": %u },\n",
            KTX2_MAX_GGO_BATCH, lb_cursor);
    fprintf(mf, "  \"abcWidths24\": { \"pixelSize\": 24, \"firstChar\": %u, \"charCount\": %u, \"kernPairCount\": 12, \"nonzeroKern\": %u },\n",
            m_first, m_count, m_nz_kern);
    fprintf(mf, "  \"ligatureDelta\": %d,\n", (int)c_nolig - (int)c_gray);
    fprintf(mf, "  \"kerningDelta26_6\": %d\n", ax_nokern - ax_gray);
    fprintf(mf, "}\n");
    fclose(mf);
  }

  hb_buffer_destroy(hbuf);
  hb_font_destroy(hfont);
  hb_face_destroy(hface);
  hb_blob_destroy(blob);
  FT_Done_Face(ft_face);
  FT_Done_FreeType(ft_lib);
  free(dib_rtl);
  free(lb_bmp);
  free(k_gray8); free(k_aa16);
  if (dib_mf) free(dib_mf);
  free(dib_gids); free(dib_u16_batch); free(dib_u16_gray); free(dib_u16_lcd);
  free(dib_cyr); free(dib_dia); free(dib_ms);
  free(dib_gray); free(dib_lcd); free(dib_tmp); free(font_buf);
  return 0;
}
