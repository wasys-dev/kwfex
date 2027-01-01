/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Native ground-truth oracle linking against the EXACT SAME unmodified upstream
 * Wine 11.0 (db11d0fe) primitives.c + bitblt.c + dib.c TUs on x86-64 Linux.
 *
 * Commands via stdin first uint32_t op:
 *   1 = blend_rects (kwfex_wine_blend_req_v1 + hdr + rects + src + dst)
 *   2 = solid_rects_8888 (w, h, stride, nrects, and_mask, xor_mask, dst_row0_off, dst_len + rects + dst)
 *   3 = copy_rect_8888 (dst_w, dst_h, dst_stride, dst_row0_off, dst_len, src_w, src_h, src_stride, src_row0_off, src_len, l, t, r, b, ox, oy, rop2 + src + dst)
 *   4 = get_rop_codes (int32_t rop -> writes 16 B {a1,a2,x1,x2})
 *   5 = get_default_color_table (int32_t bpp -> writes 4*(1<<bpp) B palette)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ntgdi_private.h"
#include "dibdrv.h"
#include "kwfex_wine_win32u_abi.h"

static void read_exact(void *buf, size_t n) {
  if (n > 0 && fread(buf, 1, n, stdin) != n) {
    fprintf(stderr, "short stdin read (%zu bytes)\n", n);
    exit(2);
  }
}

static void fill_dib(dib_info *d, uint8_t *row0, const kwfex_wine_dib_surface_v1 *s, const primitive_funcs *f) {
  memset(d, 0, sizeof(*d));
  d->bit_count = (int)s->bit_count;
  d->width = s->width;
  d->height = s->height;
  d->compression = (int)s->compression;
  d->rect.right = s->width;
  d->rect.bottom = s->height;
  d->stride = s->stride;
  d->bits.ptr = row0;
  d->red_mask = s->red_mask;
  d->green_mask = s->green_mask;
  d->blue_mask = s->blue_mask;
  d->red_shift = (int)s->red_shift;
  d->green_shift = (int)s->green_shift;
  d->blue_shift = (int)s->blue_shift;
  d->red_len = (int)s->red_len;
  d->green_len = (int)s->green_len;
  d->blue_len = (int)s->blue_len;
  d->funcs = f;
}

int main(void) {
  uint32_t op = 0u;
  read_exact(&op, 4);

  if (op == 1u) {
    kwfex_wine_blend_req_v1 req;
    uint32_t hdr[4];
    read_exact(&req, sizeof(req));
    read_exact(hdr, sizeof(hdr));
    uint32_t src_len = hdr[0], dst_len = hdr[1], src_r0 = hdr[2], dst_r0 = hdr[3];
    RECT rc[KWFEX_WINE_BLEND_MAX_RECTS];
    for (uint32_t i = 0; i < req.num_rects; ++i) {
      kwfex_wine_rect_v1 w;
      read_exact(&w, sizeof(w));
      rc[i].left = w.left; rc[i].top = w.top; rc[i].right = w.right; rc[i].bottom = w.bottom;
    }
    uint8_t *src = malloc(src_len), *dst = malloc(dst_len);
    read_exact(src, src_len);
    read_exact(dst, dst_len);
    const primitive_funcs *df = &funcs_32;
    if (req.variant == KWFEX_WINE_DIB_BLEND_8888) df = &funcs_8888;
    else if (req.variant == 3u) df = &funcs_24;
    else if (req.variant == 4u) df = &funcs_555;
    else if (req.variant == 5u) df = &funcs_16;
    dib_info dd, sd;
    fill_dib(&dd, dst + dst_r0, &req.dst, df);
    fill_dib(&sd, src + src_r0, &req.src, &funcs_8888);
    POINT off = { req.offset_x, req.offset_y };
    BLENDFUNCTION bf = { req.blend_op, req.blend_flags, req.source_constant_alpha, req.alpha_format };
    df->blend_rects(&dd, (int)req.num_rects, rc, &sd, &off, bf);
    uint32_t ok = 0u;
    fwrite(&ok, 4, 1, stdout);
    fwrite(dst, 1, dst_len, stdout);
    free(src); free(dst);
    return 0;
  }

  if (op == 2u) {
    int32_t hdr[8];
    read_exact(hdr, sizeof(hdr));
    int32_t w = hdr[0], h = hdr[1], stride = hdr[2];
    uint32_t nrects = (uint32_t)hdr[3], and_m = (uint32_t)hdr[4], xor_m = (uint32_t)hdr[5];
    uint32_t dst_r0 = (uint32_t)hdr[6], dst_len = (uint32_t)hdr[7];
    RECT rc[KWFEX_WINE_BLEND_MAX_RECTS];
    for (uint32_t i = 0; i < nrects; ++i) {
      kwfex_wine_rect_v1 r;
      read_exact(&r, sizeof(r));
      rc[i].left = r.left; rc[i].top = r.top; rc[i].right = r.right; rc[i].bottom = r.bottom;
    }
    uint8_t *dst = malloc(dst_len);
    read_exact(dst, dst_len);
    kwfex_wine_dib_surface_v1 s = { 0 };
    s.width = w; s.height = h; s.stride = stride; s.bit_count = 32u;
    s.compression = KWFEX_WINE_BI_RGB;
    s.red_mask = 0x00ff0000u; s.green_mask = 0x0000ff00u; s.blue_mask = 0x000000ffu;
    s.red_shift = 16; s.green_shift = 8; s.blue_shift = 0;
    s.red_len = 8; s.green_len = 8; s.blue_len = 8;
    dib_info dd;
    fill_dib(&dd, dst + dst_r0, &s, &funcs_8888);
    funcs_8888.solid_rects(&dd, (int)nrects, rc, and_m, xor_m);
    uint32_t ok = 0u;
    fwrite(&ok, 4, 1, stdout);
    fwrite(dst, 1, dst_len, stdout);
    free(dst);
    return 0;
  }

  if (op == 3u) {
    int32_t hdr[17];
    read_exact(hdr, sizeof(hdr));
    uint32_t dst_len = (uint32_t)hdr[4], src_len = (uint32_t)hdr[9];
    uint8_t *src = malloc(src_len), *dst = malloc(dst_len);
    read_exact(src, src_len);
    read_exact(dst, dst_len);
    kwfex_wine_dib_surface_v1 ds = { 0 }, ss = { 0 };
    ds.width = hdr[0]; ds.height = hdr[1]; ds.stride = hdr[2]; ds.bit_count = 32u;
    ss.width = hdr[5]; ss.height = hdr[6]; ss.stride = hdr[7]; ss.bit_count = 32u;
    dib_info dd, sd;
    fill_dib(&dd, dst + (uint32_t)hdr[3], &ds, &funcs_8888);
    fill_dib(&sd, src + (uint32_t)hdr[8], &ss, &funcs_8888);
    RECT rc = { hdr[10], hdr[11], hdr[12], hdr[13] };
    POINT org = { hdr[14], hdr[15] };
    funcs_8888.copy_rect(&dd, &rc, &sd, &org, hdr[16], 0);
    uint32_t ok = 0u;
    fwrite(&ok, 4, 1, stdout);
    fwrite(dst, 1, dst_len, stdout);
    free(src); free(dst);
    return 0;
  }

  if (op == 4u) {
    int32_t rop = 0;
    read_exact(&rop, 4);
    struct rop_codes c = { 0 };
    get_rop_codes((INT)rop, &c);
    uint32_t out[5] = { 0u, (uint32_t)c.a1, (uint32_t)c.a2, (uint32_t)c.x1, (uint32_t)c.x2 };
    fwrite(out, 4, 5, stdout);
    return 0;
  }

  if (op == 5u) {
    int32_t bpp = 0;
    read_exact(&bpp, 4);
    const RGBQUAD *pal = get_default_color_table((int)bpp);
    size_t n = (size_t)(1u << (unsigned)bpp) * sizeof(RGBQUAD);
    uint32_t ok = pal ? 0u : 1u;
    fwrite(&ok, 4, 1, stdout);
    if (pal) fwrite(pal, 1, n, stdout);
    return 0;
  }

  if (op == 6u) {
    int32_t hdr[9];
    read_exact(hdr, sizeof(hdr));
    int32_t w = hdr[0], h = hdr[1], stride = hdr[2], bpp = hdr[3];
    uint32_t nrects = (uint32_t)hdr[4], and_m = (uint32_t)hdr[5], xor_m = (uint32_t)hdr[6];
    uint32_t dst_r0 = (uint32_t)hdr[7], dst_len = (uint32_t)hdr[8];
    if (bpp != 15 && bpp != 16 && bpp != 24) return 4;
    RECT rc[KWFEX_WINE_BLEND_MAX_RECTS];
    for (uint32_t i = 0; i < nrects; ++i) {
      kwfex_wine_rect_v1 r;
      read_exact(&r, sizeof(r));
      rc[i].left = r.left; rc[i].top = r.top; rc[i].right = r.right; rc[i].bottom = r.bottom;
    }
    uint8_t *dst = malloc(dst_len);
    read_exact(dst, dst_len);
    const primitive_funcs *df = (bpp == 15) ? &funcs_555 : ((bpp == 16) ? &funcs_16 : &funcs_24);
    kwfex_wine_dib_surface_v1 s = { 0 };
    s.width = w; s.height = h; s.stride = stride; s.bit_count = (bpp == 15) ? 16u : (uint32_t)bpp;
    if (bpp == 15) {
      s.compression = KWFEX_WINE_BI_RGB;
      s.red_mask = 0x7c00u; s.green_mask = 0x03e0u; s.blue_mask = 0x001fu;
      s.red_shift = 10; s.green_shift = 5; s.blue_shift = 0;
      s.red_len = 5; s.green_len = 5; s.blue_len = 5;
    } else if (bpp == 16) {
      s.compression = KWFEX_WINE_BI_BITFIELDS;
      s.red_mask = 0xf800u; s.green_mask = 0x07e0u; s.blue_mask = 0x001fu;
      s.red_shift = 11; s.green_shift = 5; s.blue_shift = 0;
      s.red_len = 5; s.green_len = 6; s.blue_len = 5;
    } else {
      s.compression = KWFEX_WINE_BI_RGB;
      s.red_mask = 0x00ff0000u; s.green_mask = 0x0000ff00u; s.blue_mask = 0x000000ffu;
      s.red_shift = 16; s.green_shift = 8; s.blue_shift = 0;
      s.red_len = 8; s.green_len = 8; s.blue_len = 8;
    }
    dib_info dd;
    fill_dib(&dd, dst + dst_r0, &s, df);
    df->solid_rects(&dd, (int)nrects, rc, and_m, xor_m);
    uint32_t ok = 0u;
    fwrite(&ok, 4, 1, stdout);
    fwrite(dst, 1, dst_len, stdout);
    free(dst);
    return 0;
  }

  if (op == 7u) {
    int32_t hdr[18];
    read_exact(hdr, sizeof(hdr));
    int32_t bpp = hdr[10];
    if (bpp != 15 && bpp != 16 && bpp != 24) return 4;
    uint32_t dst_len = (uint32_t)hdr[4], src_len = (uint32_t)hdr[9];
    uint8_t *src = malloc(src_len), *dst = malloc(dst_len);
    read_exact(src, src_len);
    read_exact(dst, dst_len);
    const primitive_funcs *df = (bpp == 15) ? &funcs_555 : ((bpp == 16) ? &funcs_16 : &funcs_24);
    const uint32_t bc = (bpp == 15) ? 16u : (uint32_t)bpp;
    kwfex_wine_dib_surface_v1 ds = { 0 }, ss = { 0 };
    ds.width = hdr[0]; ds.height = hdr[1]; ds.stride = hdr[2]; ds.bit_count = bc;
    ss.width = hdr[5]; ss.height = hdr[6]; ss.stride = hdr[7]; ss.bit_count = bc;
    dib_info dd, sd;
    fill_dib(&dd, dst + (uint32_t)hdr[3], &ds, df);
    fill_dib(&sd, src + (uint32_t)hdr[8], &ss, df);
    RECT rc = { hdr[11], hdr[12], hdr[13], hdr[14] };
    POINT org = { hdr[15], hdr[16] };
    df->copy_rect(&dd, &rc, &sd, &org, hdr[17], 0);
    uint32_t ok = 0u;
    fwrite(&ok, 4, 1, stdout);
    fwrite(dst, 1, dst_len, stdout);
    free(src); free(dst);
    return 0;
  }

  return 3;
}
