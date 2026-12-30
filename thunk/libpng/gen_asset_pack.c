/* SPDX-License-Identifier: MIT */
/*
 * Deterministic PNG size-curve + 23-texture game asset-pack generator (CI-only).
 * Outputs:
 *   - Size curve: curve_64.png, curve_128.png, curve_256.png,
 *     curve_256_adam7.png, curve_512.png, curve_1024.png
 *   - 23-texture pack: 16x64 UI icons + 4x256 spritesheets + 2x512 level
 *     textures + 1x1024 atlas
 *   - Truncated negative control: trunc_64.png (half of curve_64.png)
 *   - pack_manifest.json (for Node Wasm32/64 tests)
 *   - pack_index.txt (simple line format for guest C runner)
 */
#include <png.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
  for (unsigned i = 0u; i < 8u; ++i) snprintf(hex + i * 8u, 9u, "%08x", h[i]);
  hex[64] = '\0';
}

typedef struct mbuf { uint8_t *data; size_t size; size_t cap; } mbuf_t;
static void wfn(png_structp p, png_bytep d, png_size_t n) {
  mbuf_t *m = (mbuf_t *)png_get_io_ptr(p);
  if (m->size + n > m->cap) {
    size_t nc = m->cap ? m->cap * 2u : 4096u;
    while (nc < m->size + n) nc *= 2u;
    uint8_t *nb = (uint8_t *)realloc(m->data, nc);
    if (!nb) exit(3);
    m->data = nb; m->cap = nc;
  }
  memcpy(m->data + m->size, d, n);
  m->size += n;
}
static void ffn(png_structp p) { (void)p; }

static void emit_asset(
    const char *dir,
    const char *group,
    const char *name,
    uint32_t dim,
    int interlace,
    uint32_t seed,
    FILE *jf,
    FILE *tf,
    int *first_j,
    int write_trunc) {
  const size_t out_bytes = (size_t)dim * (size_t)dim * 4u;
  uint8_t *px = (uint8_t *)malloc(out_bytes);
  png_bytep *rows = (png_bytep *)malloc((size_t)dim * sizeof(png_bytep));
  if (!px || !rows) exit(4);
  for (uint32_t y = 0u; y < dim; ++y) {
    uint8_t *r = px + (size_t)y * (size_t)dim * 4u;
    rows[y] = r;
    for (uint32_t x = 0u; x < dim; ++x) {
      uint32_t h = x * (73u + seed * 17u) + y * (151u + seed * 31u) + seed * 977u;
      r[x * 4u + 0u] = (uint8_t)(h & 0xffu);
      r[x * 4u + 1u] = (uint8_t)(((x ^ y ^ seed) * 13u) & 0xffu);
      r[x * 4u + 2u] = (uint8_t)(((x + seed * 11u) * 255u) / dim);
      r[x * 4u + 3u] = (uint8_t)((((x + y + seed) % 5u) == 0u) ? (h & 0xffu) : 255u);
    }
  }
  mbuf_t mb = {0};
  png_structp wp = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
  png_infop wi = png_create_info_struct(wp);
  if (!wp || !wi || setjmp(png_jmpbuf(wp))) exit(5);
  png_set_write_fn(wp, &mb, wfn, ffn);
  png_set_compression_level(wp, 3);
  png_set_IHDR(wp, wi, dim, dim, 8, PNG_COLOR_TYPE_RGB_ALPHA, interlace,
               PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
  png_write_info(wp, wi);
  png_write_image(wp, rows);
  png_write_end(wp, NULL);
  png_destroy_write_struct(&wp, &wi);

  char path[512];
  snprintf(path, sizeof(path), "%s/%s", dir, name);
  FILE *fp = fopen(path, "wb");
  if (!fp || fwrite(mb.data, 1u, mb.size, fp) != mb.size || fclose(fp) != 0) exit(6);

  if (write_trunc) {
    snprintf(path, sizeof(path), "%s/trunc_64.png", dir);
    FILE *tp = fopen(path, "wb");
    const size_t half = mb.size / 2u;
    if (!tp || fwrite(mb.data, 1u, half, tp) != half || fclose(tp) != 0) exit(7);
  }

  char hex[65];
  sha256_hex(px, out_bytes, hex);
  fprintf(jf,
          "%s    {\"group\": \"%s\", \"file\": \"%s\", \"width\": %u, \"height\": %u, "
          "\"interlace\": \"%s\", \"png_bytes\": %zu, \"out_bytes\": %zu, \"rgba8_sha256\": \"%s\"}",
          (*first_j) ? "" : ",\n",
          group, name, dim, dim,
          interlace == PNG_INTERLACE_ADAM7 ? "adam7" : "none",
          mb.size, out_bytes, hex);
  *first_j = 0;
  fprintf(tf, "%s %s %u %zu %s\n", group, name, dim, mb.size, hex);

  free(mb.data);
  free(rows);
  free(px);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: gen_asset_pack <out_dir>\n");
    return 2;
  }
  const char *dir = argv[1];
  char jpath[512], tpath[512];
  snprintf(jpath, sizeof(jpath), "%s/pack_manifest.json", dir);
  snprintf(tpath, sizeof(tpath), "%s/pack_index.txt", dir);
  FILE *jf = fopen(jpath, "wb");
  FILE *tf = fopen(tpath, "wb");
  if (!jf || !tf) return 3;

  int first_j = 1;
  fprintf(jf, "{\n  \"assets\": [\n");

  /* Size curve (6 entries: 64, 128, 256, 256_adam7, 512, 1024). */
  emit_asset(dir, "curve", "curve_64.png", 64u, PNG_INTERLACE_NONE, 0u, jf, tf, &first_j, 1);
  emit_asset(dir, "curve", "curve_128.png", 128u, PNG_INTERLACE_NONE, 0u, jf, tf, &first_j, 0);
  emit_asset(dir, "curve", "curve_256.png", 256u, PNG_INTERLACE_NONE, 0u, jf, tf, &first_j, 0);
  emit_asset(dir, "curve", "curve_256_adam7.png", 256u, PNG_INTERLACE_ADAM7, 0u, jf, tf, &first_j, 0);
  emit_asset(dir, "curve", "curve_512.png", 512u, PNG_INTERLACE_NONE, 0u, jf, tf, &first_j, 0);
  emit_asset(dir, "curve", "curve_1024.png", 1024u, PNG_INTERLACE_NONE, 0u, jf, tf, &first_j, 0);

  /* Realistic 23-texture game asset pack (16x64 + 4x256 + 2x512 + 1x1024). */
  char name[64];
  for (uint32_t i = 0u; i < 16u; ++i) {
    snprintf(name, sizeof(name), "icon_%02u.png", i);
    emit_asset(dir, "pack_icon64", name, 64u, PNG_INTERLACE_NONE, 10u + i, jf, tf, &first_j, 0);
  }
  for (uint32_t i = 0u; i < 4u; ++i) {
    snprintf(name, sizeof(name), "sprite_%02u.png", i);
    emit_asset(dir, "pack_sprite256", name, 256u, PNG_INTERLACE_NONE, 40u + i, jf, tf, &first_j, 0);
  }
  for (uint32_t i = 0u; i < 2u; ++i) {
    snprintf(name, sizeof(name), "level_%02u.png", i);
    emit_asset(dir, "pack_level512", name, 512u, PNG_INTERLACE_NONE, 60u + i, jf, tf, &first_j, 0);
  }
  emit_asset(dir, "pack_atlas1024", "atlas_00.png", 1024u, PNG_INTERLACE_NONE, 80u, jf, tf, &first_j, 0);

  fprintf(jf, "\n  ],\n  \"curve_count\": 6,\n  \"pack_count\": 23\n}\n");
  fclose(jf);
  fclose(tf);
  puts("ASSET_PACK_GENERATED curve=6 pack=23");
  return 0;
}
