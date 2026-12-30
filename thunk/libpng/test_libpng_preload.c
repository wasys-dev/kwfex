/* SPDX-License-Identifier: MIT */
/*
 * CI-only LD_PRELOAD interposition test linked against real system libpng16.
 * Verifies:
 *   1. Exact pixel identity with KWFEX_LIBPNG_THUNK_ENABLE=0 and =1 (absent
 *      transport -> strict fallback, thunk_ok==0, fallback_builtin_sw==0).
 *   2. Opt-in KWFEX_LIBPNG_MIN_PIXELS=16384 gating: 64x64 (4,096 px) bypasses
 *      cleanly to native libpng (below_threshold==1), while 256/512/1024 route
 *      to thunk (unavailable==3 when absent, thunk_ok==3 when mock transport is
 *      active via KWFEX_TEST_MOCK_TRANSPORT).
 *   3. Stateful png_create_read_struct / png_set_read_fn custom-IO read in tiny
 *      37-byte chunks NEVER switches mid-stream and leaves thunk stats untouched.
 */
#define _GNU_SOURCE
#include "kwfex_libpng_thunk.h"

#include <dlfcn.h>
#include <png.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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
  size_t off;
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

static void rfn_chunked(png_structp p, png_bytep out, png_size_t n) {
  mbuf_t *m = (mbuf_t *)png_get_io_ptr(p);
  size_t rem = n;
  size_t pos = 0u;
  while (rem > 0u) {
    size_t step = rem > 37u ? 37u : rem;
    CHECK(m->off + step <= m->size);
    memcpy(out + pos, m->data + m->off, step);
    m->off += step;
    pos += step;
    rem -= step;
  }
}

static void encode_dim(uint32_t dim, mbuf_t *mb, uint8_t **out_src) {
  memset(mb, 0, sizeof(*mb));
  uint8_t *src = (uint8_t *)malloc((size_t)dim * (size_t)dim * 4u);
  png_bytep *rows = (png_bytep *)malloc((size_t)dim * sizeof(png_bytep));
  CHECK(src && rows);
  for (uint32_t y = 0u; y < dim; ++y) {
    rows[y] = src + (size_t)y * (size_t)dim * 4u;
    for (uint32_t x = 0u; x < dim; ++x) {
      uint8_t *px = rows[y] + (size_t)x * 4u;
      px[0] = (uint8_t)((x * 5u + y) & 0xffu);
      px[1] = (uint8_t)((y * 7u + x) & 0xffu);
      px[2] = (uint8_t)(((x ^ y) * 11u) & 0xffu);
      px[3] = 255u;
    }
  }
  png_structp wp = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
  png_infop wi = png_create_info_struct(wp);
  CHECK(wp && wi && setjmp(png_jmpbuf(wp)) == 0);
  png_set_write_fn(wp, mb, wfn, ffn);
  png_set_compression_level(wp, 1);
  png_set_IHDR(wp, wi, dim, dim, 8, PNG_COLOR_TYPE_RGB_ALPHA, PNG_INTERLACE_NONE,
               PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
  png_write_info(wp, wi);
  png_write_image(wp, rows);
  png_write_end(wp, NULL);
  png_destroy_write_struct(&wp, &wi);
  free(rows);
  *out_src = src;
}

static void decode_stateful_custom_io(mbuf_t *mb, uint32_t dim, uint8_t *dst) {
  mb->off = 0u;
  png_structp rp = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
  png_infop ri = png_create_info_struct(rp);
  CHECK(rp && ri && setjmp(png_jmpbuf(rp)) == 0);
  png_set_read_fn(rp, mb, rfn_chunked);
  png_read_info(rp, ri);
  CHECK(png_get_image_width(rp, ri) == dim && png_get_image_height(rp, ri) == dim);
  png_bytep *rows = (png_bytep *)malloc((size_t)dim * sizeof(png_bytep));
  CHECK(rows != NULL);
  for (uint32_t y = 0u; y < dim; ++y) rows[y] = dst + (size_t)y * (size_t)dim * 4u;
  png_read_image(rp, rows);
  png_read_end(rp, NULL);
  free(rows);
  png_destroy_read_struct(&rp, &ri, NULL);
}

#ifdef KWFEX_TEST_MOCK_TRANSPORT
/* Optional weak symbol provider ONLY for CI gating verification binary.
 * Uses libpng directly so zero symbols collide with libkwfex_libpng_thunk.so. */
static uint16_t rd_u16_le(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t rd_u32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd_u64_le(const uint8_t *p) {
  uint64_t v = 0u;
  for (unsigned i = 0u; i < 8u; ++i) v |= ((uint64_t)p[i] << (i * 8u));
  return v;
}
static void wr_u16_le(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
int kwfex_libpng_submit_v1(
    void *ctx,
    const uint8_t req[KWFEX_LIBPNG_V1_REQ_BYTES],
    uint32_t req_len,
    uint8_t resp[KWFEX_LIBPNG_V1_RESP_BYTES],
    uint32_t *resp_bytes_out) {
  (void)ctx;
  if (req_len != KWFEX_LIBPNG_V1_REQ_BYTES) return -1;
  typedef int (*begin_fn_t)(png_imagep, png_const_voidp, size_t);
  typedef int (*finish_fn_t)(png_imagep, png_const_colorp, void *, png_int_32, void *);
  typedef void (*free_fn_t)(png_imagep);
  static begin_fn_t real_begin;
  static finish_fn_t real_finish;
  static free_fn_t real_free;
  if (!real_begin || !real_finish || !real_free) {
    /* Resolve directly from libpng16.so.16 to avoid re-entering LD_PRELOAD shim. */
    void *h = dlopen("libpng16.so.16", RTLD_LAZY | RTLD_NOLOAD);
    if (!h) return -1;
    real_begin = (begin_fn_t)dlsym(h, "png_image_begin_read_from_memory");
    real_finish = (finish_fn_t)dlsym(h, "png_image_finish_read");
    real_free = (free_fn_t)dlsym(h, "png_image_free");
    if (!real_begin || !real_finish || !real_free) return -1;
  }
  const uint8_t *src = (const uint8_t *)(uintptr_t)rd_u64_le(req + 16);
  const uint32_t src_bytes = rd_u32_le(req + 24);
  uint8_t *dst = (uint8_t *)(uintptr_t)rd_u64_le(req + 32);
  const uint32_t dst_stride = rd_u32_le(req + 44);
  const uint16_t dst_fmt = rd_u16_le(req + 50);
  png_image img;
  memset(&img, 0, sizeof(img));
  img.version = PNG_IMAGE_VERSION;
  if (!real_begin(&img, src, src_bytes)) {
    real_free(&img);
    return -1;
  }
  img.format = (dst_fmt == KWFEX_LIBPNG_V1_FMT_BGRA8) ? PNG_FORMAT_BGRA : PNG_FORMAT_RGBA;
  if (!real_finish(&img, NULL, dst, (png_int_32)dst_stride, NULL)) {
    real_free(&img);
    return -1;
  }
  const uint32_t out_w = img.width;
  const uint32_t out_h = img.height;
  real_free(&img);
  memset(resp, 0, KWFEX_LIBPNG_V1_RESP_BYTES);
  resp[0] = 0x4bu; resp[1] = 0x57u; resp[2] = 0x50u; resp[3] = 0x4eu;
  wr_u16_le(resp + 4, KWFEX_LIBPNG_V1_ABI_VERSION);
  wr_u16_le(resp + 6, KWFEX_LIBPNG_V1_STATUS_OK);
  wr_u16_le(resp + 8, KWFEX_LIBPNG_V1_OP_DECODE_PNG_MEMORY);
  wr_u32_le(resp + 12, KWFEX_LIBPNG_V1_RESP_BYTES);
  wr_u32_le(resp + 16, out_w);
  wr_u32_le(resp + 20, out_h);
  wr_u32_le(resp + 24, dst_stride);
  wr_u32_le(resp + 28, dst_stride * out_h);
  *resp_bytes_out = KWFEX_LIBPNG_V1_RESP_BYTES;
  return 0;
}
#endif

int main(void) {
  get_stats_fn_t get_stats = (get_stats_fn_t)dlsym(RTLD_DEFAULT, "kwfex_libpng_thunk_get_stats");
  CHECK(get_stats != NULL);

  const char *en = getenv("KWFEX_LIBPNG_THUNK_ENABLE");
  const char *mp_env = getenv("KWFEX_LIBPNG_MIN_PIXELS");
  const int enabled = (en != NULL && strcmp(en, "1") == 0);
  const uint32_t min_px = mp_env ? (uint32_t)strtoul(mp_env, NULL, 10) : 0u;

  static const uint32_t kDims[] = {64u, 256u, 512u, 1024u};
  for (size_t i = 0u; i < (min_px > 0u ? 4u : 1u); ++i) {
    const uint32_t dim = kDims[i];
    mbuf_t mb;
    uint8_t *src = NULL;
    encode_dim(dim, &mb, &src);
    const size_t nbytes = (size_t)dim * (size_t)dim * 4u;
    uint8_t *out = (uint8_t *)malloc(nbytes);
    CHECK(out != NULL);

    png_image img;
    memset(&img, 0, sizeof(img));
    img.version = PNG_IMAGE_VERSION;
    CHECK(png_image_begin_read_from_memory(&img, mb.data, mb.size) == 1);
    img.format = PNG_FORMAT_RGBA;
    CHECK(png_image_finish_read(&img, NULL, out, 0, NULL) == 1);
    CHECK(memcmp(src, out, nbytes) == 0);

    if (dim == 64u) {
      /* Verify background != NULL bypasses thunk cleanly. */
      png_color bg = {0, 0, 0};
      memset(&img, 0, sizeof(img));
      img.version = PNG_IMAGE_VERSION;
      CHECK(png_image_begin_read_from_memory(&img, mb.data, mb.size) == 1);
      img.format = PNG_FORMAT_RGBA;
      CHECK(png_image_finish_read(&img, &bg, out, 0, NULL) == 1);
      CHECK(memcmp(src, out, nbytes) == 0);
    }

    if (dim == 256u) {
      /* Snapshot stats BEFORE stateful custom-IO png_struct read. */
      kwfex_libpng_thunk_stats_t sb, sa;
      get_stats(&sb);
      memset(out, 0, nbytes);
      decode_stateful_custom_io(&mb, dim, out);
      CHECK(memcmp(src, out, nbytes) == 0);
      get_stats(&sa);
      CHECK(sa.calls_total == sb.calls_total && sa.thunk_ok == sb.thunk_ok &&
            sa.fallback_unavailable == sb.fallback_unavailable &&
            sa.fallback_below_threshold == sb.fallback_below_threshold);
    }

    free(out);
    free(src);
    free(mb.data);
  }

  kwfex_libpng_thunk_stats_t st;
  get_stats(&st);
  CHECK(st.fallback_builtin_sw == 0u);

  if (!enabled) {
    CHECK(st.calls_total == 0u && st.thunk_ok == 0u && st.fallback_unavailable == 0u);
  } else if (min_px == 16384u) {
    CHECK(st.fallback_below_threshold == 1u); /* 64x64 bypassed */
#ifdef KWFEX_TEST_MOCK_TRANSPORT
    CHECK(st.thunk_ok == 3u && st.fallback_unavailable == 0u); /* 256, 512, 1024 thunked */
    /* Disk-asset path test (png_image_begin_read_from_file): valid + truncated + non-regular /dev/null. */
    mbuf_t fmb;
    uint8_t *fsrc = NULL;
    encode_dim(256u, &fmb, &fsrc);
    const char *good_path = "/tmp/kwfex_libpng_good.png";
    const char *bad_path = "/tmp/kwfex_libpng_trunc.png";
    FILE *fp = fopen(good_path, "wb");
    CHECK(fp && fwrite(fmb.data, 1u, fmb.size, fp) == fmb.size && fclose(fp) == 0);
    fp = fopen(bad_path, "wb");
    CHECK(fp && fwrite(fmb.data, 1u, fmb.size / 2u, fp) == fmb.size / 2u && fclose(fp) == 0);
    uint8_t *fout = (uint8_t *)malloc(256u * 256u * 4u);
    CHECK(fout != NULL);
    png_image fimg;
    memset(&fimg, 0, sizeof(fimg));
    fimg.version = PNG_IMAGE_VERSION;
    CHECK(png_image_begin_read_from_file(&fimg, good_path) == 1);
    fimg.format = PNG_FORMAT_RGBA;
    CHECK(png_image_finish_read(&fimg, NULL, fout, 0, NULL) == 1);
    CHECK(memcmp(fsrc, fout, 256u * 256u * 4u) == 0);
    png_image_free(&fimg);
    /* Truncated on-disk PNG negative control: complete finish_read MUST fail cleanly. */
    memset(&fimg, 0, sizeof(fimg));
    fimg.version = PNG_IMAGE_VERSION;
    int bad_ok = png_image_begin_read_from_file(&fimg, bad_path);
    if (bad_ok) {
      fimg.format = PNG_FORMAT_RGBA;
      bad_ok = png_image_finish_read(&fimg, NULL, fout, 0, NULL);
    }
    png_image_free(&fimg);
    CHECK(bad_ok == 0);
    /* Non-regular file (/dev/null) must bypass cleanly without blocking or crashing. */
    memset(&fimg, 0, sizeof(fimg));
    fimg.version = PNG_IMAGE_VERSION;
    CHECK(png_image_begin_read_from_file(&fimg, "/dev/null") == 0);
    png_image_free(&fimg);
    remove(good_path);
    remove(bad_path);
    free(fout);
    free(fsrc);
    free(fmb.data);
    kwfex_libpng_thunk_stats_t st2;
    get_stats(&st2);
    CHECK(st2.thunk_ok == 4u && st2.fallback_builtin_sw == 0u);
    printf("PASS [H3_LIBPNG_MIN_PIXELS] min_pixels=16384 below_threshold=1 thunk_ok=4 file_path_ok=1 disk_trunc_rejected=1 custom_io_untouched=1 builtin_sw=0\n");
    return 0;
#else
    CHECK(st.thunk_ok == 0u && st.fallback_unavailable == 3u);
    printf("PASS [H3_LIBPNG_PRELOAD_GATED] min_pixels=16384 below_threshold=1 thunk_ok=0 unavailable=3 custom_io_untouched=1 builtin_sw=0\n");
    return 0;
#endif
  } else {
    CHECK(st.thunk_ok == 0u && st.fallback_unavailable == 1u);
  }

  printf("PASS [H3_LIBPNG_PRELOAD] enabled=%s thunk_ok=%llu unavailable=%llu builtin_sw=0\n",
         en ? en : "0", (unsigned long long)st.thunk_ok, (unsigned long long)st.fallback_unavailable);
  return 0;
}
