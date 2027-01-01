/* SPDX-License-Identifier: MIT
 *
 * Native x86-64 libpng 1.6.44 + zlib 1.3.1 reference oracle for KAD1.
 * Generates a realistic 128x128 RGBA8 sprite/icon PNG, a raw zlib RGBA8 asset,
 * and expected BGRA overwrite + alpha-blended DIB snapshots for SHA-256 parity!
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <png.h>
#include <zlib.h>

static void blend_px(uint8_t *px, uint8_t sr, uint8_t sg, uint8_t sb, uint8_t sa) {
  if (sa == 0u) return;
  const uint32_t inv_a = 255u - (uint32_t)sa;
  const uint32_t db = px[0], dg = px[1], dr = px[2], da = px[3];
  px[2] = (uint8_t)(((uint32_t)sr * sa + dr * inv_a + 127u) / 255u);
  px[1] = (uint8_t)(((uint32_t)sg * sa + dg * inv_a + 127u) / 255u);
  px[0] = (uint8_t)(((uint32_t)sb * sa + db * inv_a + 127u) / 255u);
  px[3] = (uint8_t)((uint32_t)sa + (da * inv_a + 127u) / 255u);
}

struct mem_writer {
  uint8_t *buf;
  size_t len;
  size_t cap;
};
static void mem_write_cb(png_structp p, png_bytep data, png_size_t n) {
  struct mem_writer *mw = (struct mem_writer *)png_get_io_ptr(p);
  if (mw->len + n > mw->cap) exit(3);
  memcpy(mw->buf + mw->len, data, n);
  mw->len += n;
}
static void mem_flush_cb(png_structp p) { (void)p; }

static void *nat_zalloc(void *op, unsigned int items, unsigned int size) {
  (void)op;
  return calloc((size_t)items, (size_t)size);
}
static void nat_zfree(void *op, void *ptr) {
  (void)op;
  free(ptr);
}

static int write_all(const char *path, const void *buf, size_t n) {
  FILE *fp = fopen(path, "wb");
  if (!fp) return 1;
  if (fwrite(buf, 1, n, fp) != n) { fclose(fp); return 1; }
  fclose(fp);
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 5) {
    fprintf(stderr, "usage: %s <out.png> <out.zlib> <out_overwrite.bgra> <out_blend.bgra>\n", argv[0]);
    return 2;
  }
  const uint32_t W = 128u, H = 128u;
  uint8_t *rgba = (uint8_t *)malloc(W * H * 4u);
  for (uint32_t y = 0; y < H; ++y) {
    for (uint32_t x = 0; x < W; ++x) {
      int dx = (int)x - 64, dy = (int)y - 64;
      uint32_t d2 = (uint32_t)(dx * dx + dy * dy);
      uint8_t *p = rgba + (y * W + x) * 4u;
      p[0] = (uint8_t)((x * 2u + y) & 0xffu);
      p[1] = (uint8_t)((y * 2u + (x >> 1)) & 0xffu);
      p[2] = (uint8_t)(((x ^ y) * 3u) & 0xffu);
      p[3] = d2 < 2400u ? 255u : (d2 < 3600u ? (uint8_t)((3600u - d2) * 255u / 1200u) : 64u);
    }
  }

  /* 1. Encode RGBA8 PNG using real libpng 1.6.44 + zlib 1.3.1 (no stdio dep) */
  struct mem_writer mw;
  mw.cap = 262144u;
  mw.len = 0u;
  mw.buf = (uint8_t *)malloc(mw.cap);
  png_structp png_ptr = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
  png_infop info_ptr = png_create_info_struct(png_ptr);
  png_set_write_fn(png_ptr, &mw, mem_write_cb, mem_flush_cb);
  png_set_IHDR(png_ptr, info_ptr, W, H, 8, PNG_COLOR_TYPE_RGB_ALPHA,
               PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
  png_write_info(png_ptr, info_ptr);
  png_bytep rows[128];
  for (uint32_t y = 0; y < H; ++y) rows[y] = rgba + y * W * 4u;
  png_write_image(png_ptr, rows);
  png_write_end(png_ptr, info_ptr);
  png_destroy_write_struct(&png_ptr, &info_ptr);
  if (write_all(argv[1], mw.buf, mw.len) != 0) return 1;
  free(mw.buf);

  /* 2. Encode raw zlib RGBA8 using real zlib 1.3.1 deflate (-DZ_SOLO compatible) */
  uLong zcap = (uLong)(W * H * 4u + 4096u);
  uint8_t *zbuf = (uint8_t *)malloc((size_t)zcap);
  z_stream strm;
  memset(&strm, 0, sizeof(strm));
  strm.zalloc = nat_zalloc;
  strm.zfree = nat_zfree;
  strm.next_in = rgba;
  strm.avail_in = (uInt)(W * H * 4u);
  strm.next_out = zbuf;
  strm.avail_out = (uInt)zcap;
  if (deflateInit(&strm, 6) != Z_OK) { fprintf(stderr, "deflateInit failed\n"); return 1; }
  if (deflate(&strm, Z_FINISH) != Z_STREAM_END) { fprintf(stderr, "deflate failed\n"); return 1; }
  size_t zlen = (size_t)strm.total_out;
  deflateEnd(&strm);
  if (write_all(argv[2], zbuf, zlen) != 0) return 1;

  /* 3. Expected BGRA overwrite DIB (128x128 @ 0,0) */
  uint8_t *ov = (uint8_t *)malloc(W * H * 4u);
  for (uint32_t i = 0; i < W * H; ++i) {
    ov[i * 4 + 0] = rgba[i * 4 + 2];
    ov[i * 4 + 1] = rgba[i * 4 + 1];
    ov[i * 4 + 2] = rgba[i * 4 + 0];
    ov[i * 4 + 3] = rgba[i * 4 + 3];
  }
  if (write_all(argv[3], ov, W * H * 4u) != 0) return 1;

  /* 4. Expected BGRA alpha-blended DIB (128x128 @ 0,0 over 0xff102030) */
  uint8_t *bl = (uint8_t *)malloc(W * H * 4u);
  for (uint32_t i = 0; i < W * H; ++i) {
    bl[i * 4 + 0] = 0x30u;
    bl[i * 4 + 1] = 0x20u;
    bl[i * 4 + 2] = 0x10u;
    bl[i * 4 + 3] = 0xffu;
    blend_px(bl + i * 4, rgba[i * 4 + 0], rgba[i * 4 + 1], rgba[i * 4 + 2], rgba[i * 4 + 3]);
  }
  if (write_all(argv[4], bl, W * H * 4u) != 0) return 1;

  free(bl); free(ov); free(zbuf); free(rgba);
  return 0;
}
