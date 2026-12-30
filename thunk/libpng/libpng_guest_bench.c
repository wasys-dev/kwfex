/* SPDX-License-Identifier: MIT */
/*
 * Real guest-side libpng baseline benchmark/verifier dynamically linked to
 * system libpng16. Runs unmodified inside official kwemu 3aa13b15 UP64/UP32
 * Linux guest across stock, preload enabled=0, and preload enabled=1 (fallback).
 */
#define _GNU_SOURCE
#include "kwfex_libpng_thunk.h"

#include <dlfcn.h>
#include <png.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/reboot.h>
#include <time.h>
#include <unistd.h>

typedef void (*get_stats_fn_t)(kwfex_libpng_thunk_stats_t *);

static uint32_t rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32u - n));
}

static void sha256_hex(const uint8_t *data, size_t len, char hex[65]) {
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
  if (!buf) exit(2);
  if (len > 0u) memcpy(buf, data, len);
  buf[len] = 0x80u;
  for (unsigned i = 0u; i < 8u; ++i) buf[pad_len - 1u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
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
    snprintf(hex + i * 8u, 9u, "%08x", h[i]);
  }
  hex[64] = '\0';
}

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef struct mbuf {
  uint8_t *data;
  size_t size;
  size_t cap;
} mbuf_t;

static void wfn(png_structp p, png_bytep d, png_size_t n) {
  mbuf_t *m = (mbuf_t *)png_get_io_ptr(p);
  if (m->size + n > m->cap) {
    size_t ncap = m->cap ? m->cap * 2u : 4096u;
    while (ncap < m->size + n) ncap *= 2u;
    uint8_t *nb = (uint8_t *)realloc(m->data, ncap);
    if (!nb) exit(3);
    m->data = nb;
    m->cap = ncap;
  }
  memcpy(m->data + m->size, d, n);
  m->size += n;
}
static void ffn(png_structp p) { (void)p; }

static void encode_rgba8(uint32_t dim, int interlace, mbuf_t *out) {
  memset(out, 0, sizeof(*out));
  png_structp wp = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
  png_infop wi = png_create_info_struct(wp);
  if (!wp || !wi || setjmp(png_jmpbuf(wp))) exit(4);
  png_set_write_fn(wp, out, wfn, ffn);
  png_set_compression_level(wp, 3);
  png_set_IHDR(wp, wi, dim, dim, 8, PNG_COLOR_TYPE_RGB_ALPHA, interlace,
               PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
  png_write_info(wp, wi);
  uint8_t *img_buf = (uint8_t *)malloc((size_t)dim * (size_t)dim * 4u);
  png_bytep *rows = (png_bytep *)malloc((size_t)dim * sizeof(png_bytep));
  if (!img_buf || !rows) exit(5);
  for (uint32_t y = 0u; y < dim; ++y) {
    uint8_t *row = img_buf + (size_t)y * (size_t)dim * 4u;
    rows[y] = row;
    for (uint32_t x = 0u; x < dim; ++x) {
      uint32_t h = x * 73u + y * 151u;
      row[x * 4u + 0u] = (uint8_t)(h & 0xffu);
      row[x * 4u + 1u] = (uint8_t)(((x ^ y) * 13u) & 0xffu);
      row[x * 4u + 2u] = (uint8_t)((x * 255u) / dim);
      row[x * 4u + 3u] = (uint8_t)((((x + y) % 5u) == 0u) ? (h & 0xffu) : 255u);
    }
  }
  png_write_image(wp, rows);
  free(rows);
  free(img_buf);
  png_write_end(wp, NULL);
  png_destroy_write_struct(&wp, &wi);
}

static void rgba_to_bgra_blit(const uint8_t *src, uint8_t *dst, size_t n_px) {
  for (size_t i = 0u; i < n_px; ++i) {
    uint8_t r = src[i * 4u + 0u];
    uint8_t g = src[i * 4u + 1u];
    uint8_t b = src[i * 4u + 2u];
    uint8_t a = src[i * 4u + 3u];
    dst[i * 4u + 0u] = b;
    dst[i * 4u + 1u] = g;
    dst[i * 4u + 2u] = r;
    dst[i * 4u + 3u] = a;
  }
}

int main(int argc, char **argv) {
  const char *mode = (argc > 1) ? argv[1] : "stock";
  if (strcmp(mode, "--poweroff") == 0) {
    puts("H3_LIBPNG_POWERDOWN=1");
    fflush(stdout);
    sync();
    (void)reboot(0x4321fedc);
    return 0;
  }

  static const uint32_t kDims[] = {64u, 256u, 512u, 1024u};
  for (size_t i = 0u; i < sizeof(kDims) / sizeof(kDims[0]); ++i) {
    const uint32_t dim = kDims[i];
    const int interlace = (dim == 256u) ? PNG_INTERLACE_ADAM7 : PNG_INTERLACE_NONE;
    const char *kind = (dim == 256u) ? "adam7_rgba8" : "rgba8";
    mbuf_t png;
    encode_rgba8(dim, interlace, &png);

    const size_t n_px = (size_t)dim * (size_t)dim;
    const size_t out_bytes = n_px * 4u;
    uint8_t *rgba = (uint8_t *)malloc(out_bytes);
    uint8_t *bgra = (uint8_t *)malloc(out_bytes);
    if (!rgba || !bgra) return 6;

    png_image img;
    memset(&img, 0, sizeof(img));
    img.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&img, png.data, png.size)) return 7;
    img.format = PNG_FORMAT_RGBA;
    uint64_t t0 = now_ns();
    if (!png_image_finish_read(&img, NULL, rgba, (png_int_32)(dim * 4u), NULL)) return 8;
    uint64_t dec_ns = now_ns() - t0;

    t0 = now_ns();
    rgba_to_bgra_blit(rgba, bgra, n_px);
    uint64_t blit_ns = now_ns() - t0;

    char hex[65];
    sha256_hex(rgba, out_bytes, hex);
    printf("LIBPNG_BENCH mode=%s kind=%s dim=%u png_bytes=%zu out_bytes=%zu decode_ms=%.3f blit_ms=%.3f sha256=%s\n",
           mode, kind, dim, png.size, out_bytes,
           (double)dec_ns / 1e6, (double)blit_ns / 1e6, hex);

    /* Corrupt-PNG negative control once at 64x64 (mid-stream truncation). */
    if (dim == 64u) {
      memset(&img, 0, sizeof(img));
      img.version = PNG_IMAGE_VERSION;
      int bad_ok = png_image_begin_read_from_memory(&img, png.data, png.size / 2u);
      if (bad_ok) {
        img.format = PNG_FORMAT_RGBA;
        bad_ok = png_image_finish_read(&img, NULL, rgba, (png_int_32)(dim * 4u), NULL);
      }
      png_image_free(&img);
      if (bad_ok) {
        fprintf(stderr, "FAIL: truncated PNG unexpectedly succeeded\n");
        return 9;
      }
      printf("LIBPNG_NEG mode=%s truncated_rejected=1\n", mode);
    }

    free(bgra);
    free(rgba);
    free(png.data);
  }

  get_stats_fn_t get_stats = (get_stats_fn_t)dlsym(RTLD_DEFAULT, "kwfex_libpng_thunk_get_stats");
  if (get_stats) {
    kwfex_libpng_thunk_stats_t st;
    get_stats(&st);
    printf("LIBPNG_STATS mode=%s calls_total=%llu thunk_ok=%llu unavailable=%llu builtin_sw=%llu\n",
           mode,
           (unsigned long long)st.calls_total,
           (unsigned long long)st.thunk_ok,
           (unsigned long long)st.fallback_unavailable,
           (unsigned long long)st.fallback_builtin_sw);
  } else {
    printf("LIBPNG_STATS mode=%s preload=absent\n", mode);
  }
  fflush(stdout);
  return 0;
}
