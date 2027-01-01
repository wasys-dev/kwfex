/* SPDX-License-Identifier: MIT
 * Native x86-64 libpng 1.6.44 + zlib 1.3.1 oracle: emits exact PNG byte stream
 * for the canonical 64x64 RGBA pattern (cross-checked by SHA-256 against Wasm32 & Wasm64).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <png.h>

#define W 64u
#define H 64u
static uint8_t g_png_out[65536];
static size_t g_png_pos = 0;

static void write_cb(png_structp p, png_bytep data, png_size_t len) {
  (void)p;
  if (g_png_pos + len > sizeof(g_png_out)) abort();
  for (size_t i = 0; i < len; ++i) g_png_out[g_png_pos + i] = data[i];
  g_png_pos += len;
}
static void flush_cb(png_structp p) { (void)p; }

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  uint8_t rgba[W * H * 4u];
  for (uint32_t y = 0; y < H; ++y) {
    for (uint32_t x = 0; x < W; ++x) {
      uint32_t i = (y * W + x) * 4u;
      rgba[i + 0] = (uint8_t)((x * 4u + y) & 0xffu);
      rgba[i + 1] = (uint8_t)(((y * 4u) ^ x) & 0xffu);
      rgba[i + 2] = (uint8_t)(((x + y) * 2u) & 0xffu);
      rgba[i + 3] = 255u;
    }
  }
  png_structp png = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
  if (!png) return 1;
  png_infop info = png_create_info_struct(png);
  if (!info) return 1;
  png_set_write_fn(png, NULL, write_cb, flush_cb);
  png_set_IHDR(png, info, W, H, 8, PNG_COLOR_TYPE_RGBA,
               PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
  png_write_info(png, info);
  png_bytep rows[H];
  for (uint32_t y = 0; y < H; ++y) rows[y] = rgba + y * W * 4u;
  png_write_image(png, rows);
  png_write_end(png, info);
  png_destroy_write_struct(&png, &info);
  FILE *f = fopen(argv[1], "wb");
  if (!f) return 1;
  if (fwrite(g_png_out, 1, g_png_pos, f) != g_png_pos) { fclose(f); return 1; }
  fclose(f);
  return 0;
}
