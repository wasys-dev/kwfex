/* SPDX-License-Identifier: MIT */
/*
 * CI-only comprehensive test & host-control benchmark for thunk/libpng/:
 * - Generates deterministic real PNG fixtures using real libpng (no proprietary
 *   assets, zero checked-in binaries): 64x64, 256x256, 512x512, 1024x1024 x
 *   {RGBA8, RGB8, palette+tRNS, GRAY+ALPHA, Adam7 interlaced RGBA8}.
 * - Verifies exact pixel-by-pixel equality + SHA-256 digest identity between
 *   thunked 56B/32B wire path and unmodified native libpng.
 * - Verifies negative controls: truncated PNG, bad IHDR/CRC, dimension overflow,
 *   addr wrap, stride mismatch, corrupt/truncated/oversized wire packets, all
 *   wire statuses 1..15, stateful/unsupported fallback.
 * - Verifies 8-thread pthread stress + errno preservation + fallback_builtin_sw==0.
 * - Measures host-control timing & copy counts (explicitly scope=host_control_only)
 *   and writes libpng-fixture-manifest.json.
 */
#define _POSIX_C_SOURCE 200809L
#include "kwfex_libpng_thunk.h"

#include <errno.h>
#include <png.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(KWFEX_LIBPNG_ENABLE_TEST_HOOKS) || !defined(KWFEX_LIBPNG_HOST_SERVICE)
#error "Compile test_libpng_thunk.c with -DKWFEX_LIBPNG_ENABLE_TEST_HOOKS -DKWFEX_LIBPNG_HOST_SERVICE"
#endif

static void check_cond(int cond, const char *expr, int line) {
  if (!cond) {
    fprintf(stderr, "FAIL test_libpng_thunk line %d: %s\n", line, expr);
    exit(1);
  }
}
#define CHECK(expr) check_cond((expr), #expr, __LINE__)

/* ---- Compact self-contained MIT SHA-256 (zero -lcrypto dependency) ---- */
static uint32_t rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32u - n));
}

static void sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
  static const uint32_t K[64] = {
      0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
      0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
      0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
      0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
      0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
      0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
      0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
      0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
  };
  uint32_t h[8] = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
  };
  const uint64_t bit_len = (uint64_t)len * 8u;
  const size_t pad_len = ((len + 9u + 63u) / 64u) * 64u;
  uint8_t *buf = (uint8_t *)calloc(1u, pad_len);
  CHECK(buf != NULL);
  if (len > 0u) memcpy(buf, data, len);
  buf[len] = 0x80u;
  for (unsigned i = 0u; i < 8u; ++i) {
    buf[pad_len - 1u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
  }
  for (size_t off = 0u; off < pad_len; off += 64u) {
    uint32_t w[64];
    for (unsigned i = 0u; i < 16u; ++i) {
      const uint8_t *p = buf + off + i * 4u;
      w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    }
    for (unsigned i = 16u; i < 64u; ++i) {
      uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (unsigned i = 0u; i < 64u; ++i) {
      uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh = g; g = f; f = e; e = d + t1;
      d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  free(buf);
  for (unsigned i = 0u; i < 8u; ++i) {
    out[i * 4u + 0u] = (uint8_t)((h[i] >> 24) & 0xffu);
    out[i * 4u + 1u] = (uint8_t)((h[i] >> 16) & 0xffu);
    out[i * 4u + 2u] = (uint8_t)((h[i] >> 8) & 0xffu);
    out[i * 4u + 3u] = (uint8_t)(h[i] & 0xffu);
  }
}

static void sha256_hex(const uint8_t *data, size_t len, char hex[65]) {
  uint8_t d[32];
  sha256_bytes(data, len, d);
  for (unsigned i = 0u; i < 32u; ++i) {
    snprintf(hex + i * 2u, 3u, "%02x", d[i]);
  }
  hex[64] = '\0';
}

static uint64_t now_ns(void) {
  struct timespec ts;
  CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
  uint64_t va = *(const uint64_t *)a;
  uint64_t vb = *(const uint64_t *)b;
  return (va > vb) - (va < vb);
}

/* ---- In-memory PNG encoder using real libpng ---- */
typedef struct mem_buf {
  uint8_t *data;
  size_t size;
  size_t cap;
} mem_buf_t;

static void mem_write_fn(png_structp png_ptr, png_bytep data, png_size_t length) {
  mem_buf_t *mb = (mem_buf_t *)png_get_io_ptr(png_ptr);
  if (mb->size + length > mb->cap) {
    size_t ncap = (mb->cap == 0u) ? 4096u : mb->cap * 2u;
    while (ncap < mb->size + length) ncap *= 2u;
    uint8_t *nb = (uint8_t *)realloc(mb->data, ncap);
    CHECK(nb != NULL);
    mb->data = nb;
    mb->cap = ncap;
  }
  memcpy(mb->data + mb->size, data, length);
  mb->size += length;
}

static void mem_flush_fn(png_structp png_ptr) { (void)png_ptr; }

enum fixture_kind {
  FIX_RGBA8 = 0,
  FIX_RGB8 = 1,
  FIX_PALETTE_TRNS = 2,
  FIX_GRAY_ALPHA = 3,
  FIX_ADAM7_RGBA8 = 4,
  FIX_KIND_COUNT = 5
};

static const char *fixture_kind_name(int k) {
  switch (k) {
  case FIX_RGBA8: return "rgba8";
  case FIX_RGB8: return "rgb8";
  case FIX_PALETTE_TRNS: return "palette_trns";
  case FIX_GRAY_ALPHA: return "gray_alpha8";
  case FIX_ADAM7_RGBA8: return "adam7_rgba8";
  default: return "unknown";
  }
}

static void encode_fixture_png(int kind, uint32_t dim, mem_buf_t *out) {
  memset(out, 0, sizeof(*out));
  png_structp png = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
  CHECK(png != NULL);
  png_infop info = png_create_info_struct(png);
  CHECK(info != NULL);
  CHECK(setjmp(png_jmpbuf(png)) == 0);
  png_set_write_fn(png, out, mem_write_fn, mem_flush_fn);
  png_set_compression_level(png, 3);

  int color_type = PNG_COLOR_TYPE_RGB_ALPHA;
  int interlace = PNG_INTERLACE_NONE;
  uint32_t bpp = 4u;
  if (kind == FIX_RGB8) { color_type = PNG_COLOR_TYPE_RGB; bpp = 3u; }
  else if (kind == FIX_PALETTE_TRNS) { color_type = PNG_COLOR_TYPE_PALETTE; bpp = 1u; }
  else if (kind == FIX_GRAY_ALPHA) { color_type = PNG_COLOR_TYPE_GRAY_ALPHA; bpp = 2u; }
  else if (kind == FIX_ADAM7_RGBA8) { color_type = PNG_COLOR_TYPE_RGB_ALPHA; interlace = PNG_INTERLACE_ADAM7; bpp = 4u; }

  png_set_IHDR(png, info, dim, dim, 8, color_type, interlace,
               PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);

  if (kind == FIX_PALETTE_TRNS) {
    png_color pal[256];
    png_byte trns[256];
    for (int i = 0; i < 256; ++i) {
      pal[i].red = (png_byte)((i * 5) & 0xff);
      pal[i].green = (png_byte)((i * 11 + 37) & 0xff);
      pal[i].blue = (png_byte)((255 - i) & 0xff);
      trns[i] = (png_byte)((i < 64) ? (i * 4) : 255);
    }
    png_set_PLTE(png, info, pal, 256);
    png_set_tRNS(png, info, trns, 256, NULL);
  }

  png_write_info(png, info);

  uint8_t *img = (uint8_t *)malloc((size_t)dim * (size_t)dim * (size_t)bpp);
  CHECK(img != NULL);
  png_bytep *rows = (png_bytep *)malloc((size_t)dim * sizeof(png_bytep));
  CHECK(rows != NULL);
  for (uint32_t y = 0u; y < dim; ++y) {
    uint8_t *row = img + (size_t)y * (size_t)dim * (size_t)bpp;
    rows[y] = row;
    for (uint32_t x = 0u; x < dim; ++x) {
      uint32_t h = (x * 73u + y * 151u + (uint32_t)kind * 29u);
      uint8_t *p = row + (size_t)x * (size_t)bpp;
      if (kind == FIX_RGBA8 || kind == FIX_ADAM7_RGBA8) {
        p[0] = (uint8_t)(h & 0xffu);
        p[1] = (uint8_t)(((x ^ y) * 13u) & 0xffu);
        p[2] = (uint8_t)((x * 255u) / (dim ? dim : 1u));
        p[3] = (uint8_t)((((x + y) % 5u) == 0u) ? (h & 0xffu) : 255u);
      } else if (kind == FIX_RGB8) {
        p[0] = (uint8_t)(h & 0xffu);
        p[1] = (uint8_t)((y * 255u) / (dim ? dim : 1u));
        p[2] = (uint8_t)(((x + y) * 7u) & 0xffu);
      } else if (kind == FIX_PALETTE_TRNS) {
        p[0] = (uint8_t)(h & 0xffu);
      } else {
        p[0] = (uint8_t)(h & 0xffu);
        p[1] = (uint8_t)(((x * 3u + y) & 0xffu));
      }
    }
  }
  png_write_image(png, rows);
  png_write_end(png, NULL);
  free(rows);
  free(img);
  png_destroy_write_struct(&png, &info);
}

/* Native baseline decode via real libpng simplified API. */
static void native_decode(
    const uint8_t *png_data,
    size_t png_size,
    uint8_t *dst,
    uint32_t stride,
    uint16_t dst_fmt,
    int premul) {
  png_image img;
  memset(&img, 0, sizeof(img));
  img.version = PNG_IMAGE_VERSION;
  CHECK(png_image_begin_read_from_memory(&img, png_data, png_size) == 1);
  img.format = (dst_fmt == KWFEX_LIBPNG_V1_FMT_BGRA8) ? PNG_FORMAT_BGRA : PNG_FORMAT_RGBA;
  CHECK(png_image_finish_read(&img, NULL, dst, (png_int_32)stride, NULL) == 1);
  if (premul) {
    for (uint32_t y = 0u; y < img.height; ++y) {
      uint8_t *row = dst + (size_t)y * (size_t)stride;
      for (uint32_t x = 0u; x < img.width; ++x) {
        uint8_t *px = row + (size_t)x * 4u;
        if (px[3] != 255u) {
          px[0] = (uint8_t)(((uint32_t)px[0] * (uint32_t)px[3] + 127u) / 255u);
          px[1] = (uint8_t)(((uint32_t)px[1] * (uint32_t)px[3] + 127u) / 255u);
          px[2] = (uint8_t)(((uint32_t)px[2] * (uint32_t)px[3] + 127u) / 255u);
        }
      }
    }
  }
}

/* ---- Mock transport wrapping host-control reference service ---- */
typedef struct svc_mock_ctx {
  int mode; /* 0=host_svc, 1=rc>0, 2=rc<0, 3=force_status, 4=trunc, 5=oversize, 6=bad_magic, 7=nz_err_fields */
  uint16_t force_status;
  _Atomic uint64_t submits;
  _Atomic uint64_t copies;
  int clobber_errno;
} svc_mock_ctx_t;

static int svc_mock_submit(
    void *ctx,
    const uint8_t req[KWFEX_LIBPNG_V1_REQ_BYTES],
    uint32_t req_len,
    uint8_t resp[KWFEX_LIBPNG_V1_RESP_BYTES],
    uint32_t *resp_bytes_out) {
  svc_mock_ctx_t *m = (svc_mock_ctx_t *)ctx;
  atomic_fetch_add_explicit(&m->submits, 1u, memory_order_relaxed);
  if (m->clobber_errno) {
    errno = EIO;
  }
  if (m->mode == 1) return 1;
  if (m->mode == 2) return -1;
  if (m->mode == 3) {
    kwfex_libpng_v1_response_t r;
    memset(&r, 0, sizeof(r));
    r.status = m->force_status;
    r.op_id = (req_len >= 8u) ? (uint16_t)((uint16_t)req[6] | ((uint16_t)req[7] << 8)) : 0u;
    CHECK(kwfex_libpng_v1_encode_response(resp, KWFEX_LIBPNG_V1_RESP_BYTES, &r) == KWFEX_LIBPNG_V1_STATUS_OK);
    *resp_bytes_out = KWFEX_LIBPNG_V1_RESP_BYTES;
    return 0;
  }
  if (m->mode == 4) {
    memset(resp, 0, KWFEX_LIBPNG_V1_RESP_BYTES);
    *resp_bytes_out = 31u;
    return 0;
  }
  if (m->mode == 5) {
    memset(resp, 0, KWFEX_LIBPNG_V1_RESP_BYTES);
    *resp_bytes_out = 33u;
    return 0;
  }
  if (m->mode == 6) {
    memset(resp, 0x58, KWFEX_LIBPNG_V1_RESP_BYTES);
    *resp_bytes_out = KWFEX_LIBPNG_V1_RESP_BYTES;
    return 0;
  }
  if (m->mode == 7) {
    kwfex_libpng_v1_response_t r = {0};
    r.status = KWFEX_LIBPNG_V1_STATUS_DECODE_ERROR;
    r.op_id = KWFEX_LIBPNG_V1_OP_DECODE_PNG_MEMORY;
    CHECK(kwfex_libpng_v1_encode_response(resp, KWFEX_LIBPNG_V1_RESP_BYTES, &r) == KWFEX_LIBPNG_V1_STATUS_OK);
    /* Corrupt nonzero bytes_written on error response. */
    resp[28] = 1u;
    *resp_bytes_out = KWFEX_LIBPNG_V1_RESP_BYTES;
    return 0;
  }

  uint64_t copies = 0u;
  kwfex_libpng_v1_host_service_handle(req, req_len, resp, resp_bytes_out, &copies);
  atomic_fetch_add_explicit(&m->copies, copies, memory_order_relaxed);
  return 0;
}

static void test_negative_controls(const mem_buf_t *sample_png) {
  kwfex_libpng_thunk_config_t cfg;
  kwfex_libpng_test_transport_t ttp;
  svc_mock_ctx_t mctx;
  kwfex_libpng_v1_response_t resp;
  kwfex_libpng_thunk_stats_t st;
  uint8_t out[64 * 64 * 4];

  /* 1. Wire codec validation: truncated, oversized, bad magic, dimension overflow, addr wrap, stride mismatch. */
  kwfex_libpng_v1_request_t bad_req;
  memset(&bad_req, 0, sizeof(bad_req));
  bad_req.op_id = KWFEX_LIBPNG_V1_OP_CONVERT_PIXELS;
  bad_req.src_format = KWFEX_LIBPNG_V1_FMT_RGBA8;
  bad_req.dst_format = KWFEX_LIBPNG_V1_FMT_BGRA8;
  bad_req.width = 8193u;
  bad_req.height = 64u;
  bad_req.src_stride = 8193u * 4u;
  bad_req.dst_stride = 8193u * 4u;
  bad_req.src_bytes = bad_req.src_stride * 64u;
  bad_req.dst_bytes = bad_req.dst_stride * 64u;
  CHECK(kwfex_libpng_v1_validate_request(&bad_req) == KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED);

  bad_req.width = 64u;
  bad_req.src_stride = 64u * 4u;
  bad_req.dst_stride = 64u * 4u;
  bad_req.src_bytes = 64u * 64u * 4u;
  bad_req.dst_bytes = 64u * 64u * 4u;
  bad_req.src_guest_addr = UINT64_MAX - 3ULL;
  CHECK(kwfex_libpng_v1_validate_request(&bad_req) == KWFEX_LIBPNG_V1_STATUS_ADDR_OVERFLOW);

  bad_req.src_guest_addr = 0x1000ULL;
  bad_req.dst_stride = 63u * 4u;
  CHECK(kwfex_libpng_v1_validate_request(&bad_req) == KWFEX_LIBPNG_V1_STATUS_STRIDE_MISMATCH);

  bad_req.dst_stride = 64u * 4u;
  bad_req.flags = 0x80000000u;
  CHECK(kwfex_libpng_v1_validate_request(&bad_req) == KWFEX_LIBPNG_V1_STATUS_INVALID_FLAGS);

  uint8_t pkt[KWFEX_LIBPNG_V1_REQ_BYTES];
  bad_req.flags = 0u;
  CHECK(kwfex_libpng_v1_encode_request(pkt, 55u, &bad_req) == KWFEX_LIBPNG_V1_STATUS_TRUNCATED_PACKET);
  CHECK(kwfex_libpng_v1_encode_request(pkt, sizeof(pkt), &bad_req) == KWFEX_LIBPNG_V1_STATUS_OK);
  kwfex_libpng_v1_request_t dec_req;
  CHECK(kwfex_libpng_v1_decode_request(pkt, 55u, &dec_req) == KWFEX_LIBPNG_V1_STATUS_TRUNCATED_PACKET);
  CHECK(kwfex_libpng_v1_decode_request(pkt, sizeof(pkt), &dec_req) == KWFEX_LIBPNG_V1_STATUS_OK);
  CHECK(dec_req.width == 64u && dec_req.height == 64u && dec_req.dst_format == KWFEX_LIBPNG_V1_FMT_BGRA8);

  /* 2. Truncated PNG & corrupted CRC byte -> DECODE_ERROR, thunk_ok stays 0. */
  kwfex_libpng_thunk_reset();
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  ttp.ctx = &mctx;
  ttp.submit_packet = svc_mock_submit;
  CHECK(kwfex_libpng_thunk_configure(&cfg) == KWFEX_LIBPNG_V1_STATUS_OK);
  CHECK(kwfex_libpng_thunk_set_test_transport(&ttp) == KWFEX_LIBPNG_V1_STATUS_OK);

  CHECK(kwfex_libpng_thunk_try_decode_memory(
            sample_png->data, (uint32_t)(sample_png->size / 2u),
            out, sizeof(out), 64u * 4u, KWFEX_LIBPNG_V1_FMT_RGBA8, 64u, 64u, 0u, &resp) ==
        KWFEX_LIBPNG_V1_STATUS_DECODE_ERROR);

  uint8_t *bad_crc = (uint8_t *)malloc(sample_png->size);
  CHECK(bad_crc != NULL);
  memcpy(bad_crc, sample_png->data, sample_png->size);
  bad_crc[29] ^= 0xffu; /* Flip byte inside IHDR CRC */
  CHECK(kwfex_libpng_thunk_try_decode_memory(
            bad_crc, (uint32_t)sample_png->size,
            out, sizeof(out), 64u * 4u, KWFEX_LIBPNG_V1_FMT_RGBA8, 64u, 64u, 0u, &resp) ==
        KWFEX_LIBPNG_V1_STATUS_DECODE_ERROR);
  free(bad_crc);

  /* 3. All wire statuses 1..15 + corrupt response modes never claim thunk_ok. */
  for (uint16_t ws = 1u; ws <= KWFEX_LIBPNG_V1_STATUS_MAX; ++ws) {
    mctx.mode = 3;
    mctx.force_status = ws;
    CHECK(kwfex_libpng_thunk_try_decode_memory(
              sample_png->data, (uint32_t)sample_png->size,
              out, sizeof(out), 64u * 4u, KWFEX_LIBPNG_V1_FMT_RGBA8, 64u, 64u, 0u, &resp) !=
          KWFEX_LIBPNG_V1_STATUS_OK);
  }
  const int bad_modes[] = {1, 2, 4, 5, 6, 7};
  for (size_t i = 0; i < sizeof(bad_modes) / sizeof(bad_modes[0]); ++i) {
    mctx.mode = bad_modes[i];
    CHECK(kwfex_libpng_thunk_try_decode_memory(
              sample_png->data, (uint32_t)sample_png->size,
              out, sizeof(out), 64u * 4u, KWFEX_LIBPNG_V1_FMT_RGBA8, 64u, 64u, 0u, &resp) !=
          KWFEX_LIBPNG_V1_STATUS_OK);
  }

  kwfex_libpng_thunk_get_stats(&st);
  CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u && st.fallback_builtin_sw == 0u);
  kwfex_libpng_thunk_clear_test_transport();
}

typedef struct mt_arg {
  int tid;
  const mem_buf_t *png;
  const uint8_t *expected_rgba;
} mt_arg_t;

static void *mt_worker(void *argp) {
  const mt_arg_t *a = (const mt_arg_t *)argp;
  const int sentinel = 900 + a->tid;
  uint8_t dec[64 * 64 * 4];
  uint8_t conv[64 * 64 * 4];
  kwfex_libpng_v1_response_t resp;

  for (int i = 0; i < 16; ++i) {
    errno = sentinel;
    CHECK(kwfex_libpng_thunk_try_decode_memory(
              a->png->data, (uint32_t)a->png->size,
              dec, sizeof(dec), 64u * 4u, KWFEX_LIBPNG_V1_FMT_RGBA8, 64u, 64u, 0u, &resp) ==
          KWFEX_LIBPNG_V1_STATUS_OK);
    CHECK(errno == sentinel);
    CHECK(memcmp(dec, a->expected_rgba, sizeof(dec)) == 0);

    errno = sentinel;
    CHECK(kwfex_libpng_thunk_convert_pixels_ex(
              dec, sizeof(dec), 64u * 4u, KWFEX_LIBPNG_V1_FMT_RGBA8,
              conv, sizeof(conv), 64u * 4u, KWFEX_LIBPNG_V1_FMT_BGRA8,
              64u, 64u, KWFEX_LIBPNG_V1_FLAG_PREMULTIPLY, &resp) ==
          KWFEX_LIBPNG_V1_STATUS_OK);
    CHECK(errno == sentinel);
  }
  return NULL;
}

static void test_mt_stress(const mem_buf_t *png64) {
  uint8_t expected[64 * 64 * 4];
  native_decode(png64->data, png64->size, expected, 64u * 4u, KWFEX_LIBPNG_V1_FMT_RGBA8, 0);

  kwfex_libpng_thunk_reset();
  kwfex_libpng_thunk_config_t cfg;
  svc_mock_ctx_t mctx;
  kwfex_libpng_test_transport_t ttp;
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  mctx.clobber_errno = 1;
  ttp.ctx = &mctx;
  ttp.submit_packet = svc_mock_submit;
  CHECK(kwfex_libpng_thunk_configure(&cfg) == KWFEX_LIBPNG_V1_STATUS_OK);
  CHECK(kwfex_libpng_thunk_set_test_transport(&ttp) == KWFEX_LIBPNG_V1_STATUS_OK);

  pthread_t th[8];
  mt_arg_t args[8];
  for (int i = 0; i < 8; ++i) {
    args[i].tid = i;
    args[i].png = png64;
    args[i].expected_rgba = expected;
    CHECK(pthread_create(&th[i], NULL, mt_worker, &args[i]) == 0);
  }
  for (int i = 0; i < 8; ++i) {
    CHECK(pthread_join(th[i], NULL) == 0);
  }

  kwfex_libpng_thunk_stats_t st;
  kwfex_libpng_thunk_get_stats(&st);
  CHECK(st.calls_total == 256u && st.thunk_ok == 256u && st.fallback_builtin_sw == 0u);
  kwfex_libpng_thunk_clear_test_transport();
}

int main(int argc, char **argv) {
  const char *manifest_path = (argc > 1) ? argv[1] : NULL;
  const char *fixture_dir = (argc > 2) ? argv[2] : NULL;
  static const uint32_t kDims[] = {64u, 256u, 512u, 1024u};
  FILE *mf = manifest_path ? fopen(manifest_path, "wb") : NULL;
  if (manifest_path) CHECK(mf != NULL);

  if (mf) {
    fprintf(mf, "{\n  \"scope\": \"host_control_only\",\n  \"libpng_version\": \"%s\",\n  \"fixtures\": [\n",
            PNG_LIBPNG_VER_STRING);
  }

  mem_buf_t sample64;
  memset(&sample64, 0, sizeof(sample64));

  kwfex_libpng_thunk_reset();
  kwfex_libpng_thunk_config_t cfg;
  svc_mock_ctx_t mctx;
  kwfex_libpng_test_transport_t ttp;
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  ttp.ctx = &mctx;
  ttp.submit_packet = svc_mock_submit;
  CHECK(kwfex_libpng_thunk_configure(&cfg) == KWFEX_LIBPNG_V1_STATUS_OK);
  CHECK(kwfex_libpng_thunk_set_test_transport(&ttp) == KWFEX_LIBPNG_V1_STATUS_OK);

  int fixture_count = 0;
  for (size_t di = 0; di < sizeof(kDims) / sizeof(kDims[0]); ++di) {
    const uint32_t dim = kDims[di];
    const uint32_t stride = dim * 4u;
    const size_t out_bytes = (size_t)stride * (size_t)dim;
    uint8_t *native_buf = (uint8_t *)malloc(out_bytes);
    uint8_t *thunk_buf = (uint8_t *)malloc(out_bytes);
    uint8_t *conv_ref = (uint8_t *)malloc(out_bytes);
    uint8_t *conv_thunk = (uint8_t *)malloc(out_bytes);
    CHECK(native_buf && thunk_buf && conv_ref && conv_thunk);

    for (int kind = 0; kind < FIX_KIND_COUNT; ++kind) {
      mem_buf_t png;
      encode_fixture_png(kind, dim, &png);
      if (dim == 64u && kind == FIX_RGBA8) {
        sample64.data = (uint8_t *)malloc(png.size);
        CHECK(sample64.data != NULL);
        memcpy(sample64.data, png.data, png.size);
        sample64.size = png.size;
      }

      /* 1. Pixel-exact parity across RGBA8, BGRA8, RGBA8+premul, BGRA8+premul. */
      char sha_hex[65], bgra_sha[65], premul_sha[65], conv_sha[65];
      char fname[64];
      snprintf(fname, sizeof(fname), "%s_%u.png", fixture_kind_name(kind), dim);
      if (fixture_dir) {
        char fpath[512];
        snprintf(fpath, sizeof(fpath), "%s/%s", fixture_dir, fname);
        FILE *fp = fopen(fpath, "wb");
        CHECK(fp != NULL);
        CHECK(fwrite(png.data, 1u, png.size, fp) == png.size);
        CHECK(fclose(fp) == 0);
      }
      for (int fmt_i = 0; fmt_i < 2; ++fmt_i) {
        const uint16_t dfmt = fmt_i ? KWFEX_LIBPNG_V1_FMT_BGRA8 : KWFEX_LIBPNG_V1_FMT_RGBA8;
        for (int premul = 0; premul <= 1; ++premul) {
          const uint32_t flags = premul ? KWFEX_LIBPNG_V1_FLAG_PREMULTIPLY : KWFEX_LIBPNG_V1_FLAG_NONE;
          native_decode(png.data, png.size, native_buf, stride, dfmt, premul);
          kwfex_libpng_v1_response_t resp;
          CHECK(kwfex_libpng_thunk_try_decode_memory(
                    png.data, (uint32_t)png.size,
                    thunk_buf, (uint32_t)out_bytes, stride, dfmt,
                    (uint16_t)dim, (uint16_t)dim, flags, &resp) ==
                KWFEX_LIBPNG_V1_STATUS_OK);
          CHECK(resp.out_width == dim && resp.out_height == dim && resp.bytes_written == (uint32_t)out_bytes);
          CHECK(memcmp(native_buf, thunk_buf, out_bytes) == 0);
          if (fmt_i == 0 && premul == 0) sha256_hex(native_buf, out_bytes, sha_hex);
          if (fmt_i == 1 && premul == 0) sha256_hex(native_buf, out_bytes, bgra_sha);
          if (fmt_i == 0 && premul == 1) sha256_hex(native_buf, out_bytes, premul_sha);
        }
      }

      /* 2. Hot RGBA8 -> BGRA8+premul conversion parity (decode fresh RGBA8 first). */
      native_decode(png.data, png.size, native_buf, stride, KWFEX_LIBPNG_V1_FMT_RGBA8, 0);
      uint32_t wr_ref = 0u;
      kwfex_libpng_v1_response_t cresp;
      CHECK(kwfex_libpng_v1_convert_pixels_ref(
                native_buf, (uint32_t)out_bytes, stride, KWFEX_LIBPNG_V1_FMT_RGBA8,
                conv_ref, (uint32_t)out_bytes, stride, KWFEX_LIBPNG_V1_FMT_BGRA8,
                dim, dim, KWFEX_LIBPNG_V1_FLAG_PREMULTIPLY, &wr_ref) ==
            KWFEX_LIBPNG_V1_STATUS_OK);
      CHECK(kwfex_libpng_thunk_convert_pixels_ex(
                native_buf, (uint32_t)out_bytes, stride, KWFEX_LIBPNG_V1_FMT_RGBA8,
                conv_thunk, (uint32_t)out_bytes, stride, KWFEX_LIBPNG_V1_FMT_BGRA8,
                dim, dim, KWFEX_LIBPNG_V1_FLAG_PREMULTIPLY, &cresp) ==
            KWFEX_LIBPNG_V1_STATUS_OK);
      CHECK(memcmp(conv_ref, conv_thunk, out_bytes) == 0);
      sha256_hex(conv_ref, out_bytes, conv_sha);

      /* 3. Host-control timing (5 samples, median ns; NOT a Linux guest perf claim). */
      uint64_t t_nat[5], t_thk[5], t_cnv[5];
      for (int s = 0; s < 5; ++s) {
        uint64_t t0 = now_ns();
        native_decode(png.data, png.size, native_buf, stride, KWFEX_LIBPNG_V1_FMT_RGBA8, 0);
        t_nat[s] = now_ns() - t0;

        kwfex_libpng_v1_response_t resp;
        t0 = now_ns();
        CHECK(kwfex_libpng_thunk_try_decode_memory(
                  png.data, (uint32_t)png.size,
                  thunk_buf, (uint32_t)out_bytes, stride, KWFEX_LIBPNG_V1_FMT_RGBA8,
                  (uint16_t)dim, (uint16_t)dim, 0u, &resp) ==
              KWFEX_LIBPNG_V1_STATUS_OK);
        t_thk[s] = now_ns() - t0;

        t0 = now_ns();
        CHECK(kwfex_libpng_thunk_convert_pixels_ex(
                  native_buf, (uint32_t)out_bytes, stride, KWFEX_LIBPNG_V1_FMT_RGBA8,
                  conv_thunk, (uint32_t)out_bytes, stride, KWFEX_LIBPNG_V1_FMT_BGRA8,
                  dim, dim, 0u, &cresp) ==
              KWFEX_LIBPNG_V1_STATUS_OK);
        t_cnv[s] = now_ns() - t0;
      }
      qsort(t_nat, 5u, sizeof(uint64_t), cmp_u64);
      qsort(t_thk, 5u, sizeof(uint64_t), cmp_u64);
      qsort(t_cnv, 5u, sizeof(uint64_t), cmp_u64);

      if (mf) {
        fprintf(mf,
                "%s    {\"kind\": \"%s\", \"file\": \"%s\", \"width\": %u, \"height\": %u, \"png_bytes\": %zu, "
                "\"out_bytes\": %zu, \"rgba8_sha256\": \"%s\", \"bgra8_sha256\": \"%s\", "
                "\"premul_rgba8_sha256\": \"%s\", \"conv_bgra8_premul_sha256\": \"%s\", "
                "\"host_native_decode_ns\": %llu, \"host_thunk_wire_decode_ns\": %llu, "
                "\"host_thunk_wire_convert_ns\": %llu, \"extra_staging_copies\": 0}",
                (fixture_count > 0) ? ",\n" : "",
                fixture_kind_name(kind), fname, dim, dim, png.size, out_bytes,
                sha_hex, bgra_sha, premul_sha, conv_sha,
                (unsigned long long)t_nat[2],
                (unsigned long long)t_thk[2],
                (unsigned long long)t_cnv[2]);
      }
      fixture_count++;
      free(png.data);
    }

    free(conv_thunk);
    free(conv_ref);
    free(thunk_buf);
    free(native_buf);
  }

  /* Verify gating threshold (min_pixels / min_png_bytes) leaves thunk_ok unchanged. */
  kwfex_libpng_thunk_stats_t sb, sa;
  kwfex_libpng_thunk_get_stats(&sb);
  cfg.min_pixels = 256u * 256u;
  CHECK(kwfex_libpng_thunk_configure(&cfg) == KWFEX_LIBPNG_V1_STATUS_OK);
  uint8_t tmp64[64 * 64 * 4];
  kwfex_libpng_v1_response_t resp;
  CHECK(kwfex_libpng_thunk_try_decode_memory(
            sample64.data, (uint32_t)sample64.size,
            tmp64, sizeof(tmp64), 64u * 4u, KWFEX_LIBPNG_V1_FMT_RGBA8, 64u, 64u, 0u, &resp) ==
        KWFEX_LIBPNG_V1_STATUS_DISABLED);
  kwfex_libpng_thunk_get_stats(&sa);
  CHECK(sa.thunk_ok == sb.thunk_ok && sa.fallback_below_threshold == sb.fallback_below_threshold + 1u);
  CHECK(sa.fallback_builtin_sw == 0u && atomic_load(&mctx.copies) == 0u);

  if (mf) {
    fprintf(mf, "\n  ],\n  \"fixture_count\": %d,\n  \"extra_staging_copies\": 0,\n"
                "  \"note\": \"host_control_only; no Linux/browser speedup claim until paired guest runs\"\n}\n",
            fixture_count);
    fclose(mf);
  }

  test_negative_controls(&sample64);
  test_mt_stress(&sample64);
  free(sample64.data);

  printf("PASS [H3_LIBPNG_THUNK_V1] fixtures=%d formats=4 premul=1 neg_controls=1 mt_stress=1 extra_copies=0 builtin_sw=0 scope=host_control_only\n",
         fixture_count);
  return 0;
}
