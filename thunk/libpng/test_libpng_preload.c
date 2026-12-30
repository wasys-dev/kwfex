/* SPDX-License-Identifier: MIT */
/*
 * CI-only LD_PRELOAD interposition smoke test linked against real system libpng16.
 * Verifies exact pixel identity with KWFEX_LIBPNG_THUNK_ENABLE=0 and =1 (with
 * absent kwfex_libpng_submit_v1 -> strict fallback to native libpng, thunk_ok==0,
 * fallback_builtin_sw==0) and confirms stateful png_struct APIs remain untouched.
 */
#define _GNU_SOURCE
#include "kwfex_libpng_thunk.h"

#include <dlfcn.h>
#include <png.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void (*get_stats_fn_t)(kwfex_libpng_thunk_stats_t *);

static void check_cond(int cond, const char *expr, int line) {
  if (!cond) {
    fprintf(stderr, "FAIL test_libpng_preload line %d: %s\n", line, expr);
    exit(1);
  }
}
#define CHECK(expr) check_cond((expr), #expr, __LINE__)

typedef struct mbuf {
  uint8_t *data;
  size_t size;
} mbuf_t;

static void wfn(png_structp p, png_bytep d, png_size_t n) {
  mbuf_t *m = (mbuf_t *)png_get_io_ptr(p);
  uint8_t *nb = (uint8_t *)realloc(m->data, m->size + n);
  CHECK(nb != NULL);
  m->data = nb;
  memcpy(m->data + m->size, d, n);
  m->size += n;
}
static void ffn(png_structp p) { (void)p; }

int main(void) {
  const uint32_t dim = 64u;
  uint8_t src_rgba[64 * 64 * 4];
  png_bytep rows[64];
  for (uint32_t y = 0u; y < dim; ++y) {
    rows[y] = src_rgba + (size_t)y * dim * 4u;
    for (uint32_t x = 0u; x < dim; ++x) {
      uint8_t *px = rows[y] + (size_t)x * 4u;
      px[0] = (uint8_t)(x * 4u);
      px[1] = (uint8_t)(y * 4u);
      px[2] = (uint8_t)((x ^ y) * 3u);
      px[3] = 255u;
    }
  }

  mbuf_t mb = {0};
  png_structp wp = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
  png_infop wi = png_create_info_struct(wp);
  CHECK(wp && wi && setjmp(png_jmpbuf(wp)) == 0);
  png_set_write_fn(wp, &mb, wfn, ffn);
  png_set_IHDR(wp, wi, dim, dim, 8, PNG_COLOR_TYPE_RGB_ALPHA, PNG_INTERLACE_NONE,
               PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
  png_write_info(wp, wi);
  png_write_image(wp, rows);
  png_write_end(wp, NULL);
  png_destroy_write_struct(&wp, &wi);

  /* Simplified in-memory API (interposed by libkwfex_libpng_thunk.so). */
  uint8_t out_rgba[64 * 64 * 4];
  png_image img;
  memset(&img, 0, sizeof(img));
  img.version = PNG_IMAGE_VERSION;
  CHECK(png_image_begin_read_from_memory(&img, mb.data, mb.size) == 1);
  img.format = PNG_FORMAT_RGBA;
  CHECK(png_image_finish_read(&img, NULL, out_rgba, 0, NULL) == 1);
  CHECK(memcmp(src_rgba, out_rgba, sizeof(src_rgba)) == 0);

  /* Verify background != NULL bypasses thunk cleanly to native libpng. */
  png_color bg = {0, 0, 0};
  memset(&img, 0, sizeof(img));
  img.version = PNG_IMAGE_VERSION;
  CHECK(png_image_begin_read_from_memory(&img, mb.data, mb.size) == 1);
  img.format = PNG_FORMAT_RGBA;
  CHECK(png_image_finish_read(&img, &bg, out_rgba, 0, NULL) == 1);
  CHECK(memcmp(src_rgba, out_rgba, sizeof(src_rgba)) == 0);

  get_stats_fn_t get_stats = (get_stats_fn_t)dlsym(RTLD_DEFAULT, "kwfex_libpng_thunk_get_stats");
  CHECK(get_stats != NULL);
  kwfex_libpng_thunk_stats_t st;
  get_stats(&st);
  CHECK(st.thunk_ok == 0u && st.fallback_builtin_sw == 0u);

  const char *en = getenv("KWFEX_LIBPNG_THUNK_ENABLE");
  if (en != NULL && strcmp(en, "1") == 0) {
    CHECK(st.fallback_unavailable == 1u);
  } else {
    CHECK(st.calls_total == 0u);
  }

  free(mb.data);
  printf("PASS [H3_LIBPNG_PRELOAD] enabled=%s thunk_ok=0 unavailable=%llu builtin_sw=0\n",
         en ? en : "0", (unsigned long long)st.fallback_unavailable);
  return 0;
}
