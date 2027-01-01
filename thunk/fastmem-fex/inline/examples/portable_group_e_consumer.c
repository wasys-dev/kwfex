/* SPDX-License-Identifier: MIT
 *
 * Portable non-Wine C11 consumer example showcasing kwfex_guestva_group_e.h.
 * Compiles with zero custom Wasm glue against ONLY #include "../kwfex_guestva_group_e.h":
 *
 *   clang --target=wasm32-unknown-unknown -std=c11 -ffreestanding -fno-builtin \
 *         -O2 -msimd128 -mno-atomics -Wall -Wextra -Werror \
 *         -c thunk/fastmem-fex/inline/examples/portable_group_e_consumer.c \
 *         -o out/portable_group_e_consumer.o
 *
 * Exported library primitives:
 *   - portable_memset  : preflight_write_span + page_slice_write_span + fill_b
 *   - portable_memcmp  : preflight_read_span  + page_slice_read2 (alias-safe)
 *   - portable_memmove : preflight_{write,read}_span + page_slice_copy_overlap + copy_b2b
 *   - portable_adler32 : preflight_read_span  + page_slice_read_span + load_u8
 *
 * All functions fail closed (zero partial mutation on COW_RO=-5, CODE_PAGE=-6,
 * UNMAPPED=-1, PROT=-2, or OVERFLOW=-3).
 */
#include "../kwfex_guestva_group_e.h"

static uint32_t min_u32(uint32_t a, uint32_t b) { return a < b ? a : b; }

/* Fill [dst, dst+len) with (byte_val & 0xff). Returns 0 on ok, negative -ST_* on fault. */
int32_t portable_memset(uint64_t dst, uint32_t byte_val, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;

  int32_t pf = kwfex_raw_preflight_write_span(dst, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  int32_t rem = len;
  uint64_t cur = dst;
  uint64_t off = 0;
  int32_t b = (int32_t)(byte_val & 0xffu);
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_write_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_fill_b(off, b, n);
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

/* Unsigned-byte memcmp over [a, a+len) vs [b, b+len).
 * Writes -1 / 0 / +1 to *out_cmp and returns 0 on ok, negative -ST_* on fault. */
int32_t portable_memcmp(uint64_t a, uint64_t b, int32_t len, int32_t *out_cmp) {
  if (out_cmp == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_cmp = 0;
    return KWFEX_GVA_ST_OK;
  }

  int32_t pf = kwfex_raw_preflight_read_span(a, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(b, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  int32_t rem = len;
  uint64_t cur_a = a;
  uint64_t cur_b = b;
  uint64_t offs[2] = { 0, 0 };
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read2(cur_a, cur_b, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    while (i + 8 <= n) {
      uint64_t wa = kwfex_back_load_u64(offs[0] + (uint64_t)(uint32_t)i);
      uint64_t wb = kwfex_back_load_u64(offs[1] + (uint64_t)(uint32_t)i);
      if (wa != wb) break;
      i += 8;
    }
    while (i < n) {
      uint32_t ba = kwfex_back_load_u8(offs[0] + (uint64_t)(uint32_t)i);
      uint32_t bb = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      if (ba != bb) {
        *out_cmp = ba < bb ? -1 : 1;
        return KWFEX_GVA_ST_OK;
      }
      i++;
    }
    cur_a += (uint64_t)(uint32_t)n;
    cur_b += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  *out_cmp = 0;
  return KWFEX_GVA_ST_OK;
}

/* Overlap-safe memmove over [dst, dst+len) <- [src, src+len).
 * Uses preflight_{write,read}_span (zero partial mutation on fault) and
 * page_slice_copy_overlap + copy_b2b (Wasm memory.copy). */
int32_t portable_memmove(uint64_t dst, uint64_t src, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;

  uint64_t ulen = (uint64_t)(uint32_t)len;
  int32_t pf = kwfex_raw_preflight_write_span(dst, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src, ulen);
  if (pf != 0) return pf;
  if (dst == src) return KWFEX_GVA_ST_OK;

  uint64_t offs[2] = { 0, 0 };
  if (dst > src && (dst - src) < ulen) {
    /* Backward overlapping copy: step from tail so each call stays within 1 page
     * on both dst and src, letting copy_b2b handle same-page overlap safely. */
    uint32_t rem = (uint32_t)len;
    while (rem > 0) {
      uint64_t tail_d = dst + (uint64_t)(rem - 1u);
      uint64_t tail_s = src + (uint64_t)(rem - 1u);
      uint32_t d_avail = (uint32_t)(tail_d & 4095u) + 1u;
      uint32_t s_avail = (uint32_t)(tail_s & 4095u) + 1u;
      uint32_t chunk = min_u32(rem, min_u32(d_avail, s_avail));
      uint64_t sub_d = dst + (uint64_t)(rem - chunk);
      uint64_t sub_s = src + (uint64_t)(rem - chunk);
      int32_t n = kwfex_raw_page_slice_copy_overlap(sub_d, sub_s, (int32_t)chunk, offs);
      if (n <= 0 || (uint32_t)n != chunk) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_copy_b2b(offs[0], offs[1], n);
      rem -= chunk;
    }
    return KWFEX_GVA_ST_OK;
  }

  /* Forward copy (safe even under same-physical-page VA aliasing via copy_b2b). */
  int32_t rem = len;
  uint64_t cur_d = dst;
  uint64_t cur_s = src;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_copy_overlap(cur_d, cur_s, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_b2b(offs[0], offs[1], n);
    cur_d += (uint64_t)(uint32_t)n;
    cur_s += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

/* RFC 1950 Adler-32 checksum over [src, src+len) using page_slice_read_span.
 * Writes checksum to *out_sum and returns 0 on ok, negative -ST_* on fault. */
int32_t portable_adler32(uint64_t src, int32_t len, uint32_t *out_sum) {
  if (out_sum == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_sum = 1u;
    return KWFEX_GVA_ST_OK;
  }

  int32_t pf = kwfex_raw_preflight_read_span(src, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  uint32_t s1 = 1u;
  uint32_t s2 = 0u;
  int32_t rem = len;
  uint64_t cur = src;
  uint64_t off = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    uint32_t span_rem = (uint32_t)n;
    uint64_t pos = off;
    while (span_rem > 0) {
      uint32_t step = min_u32(span_rem, 5552u);
      for (uint32_t i = 0; i < step; i++) {
        s1 += kwfex_back_load_u8(pos + (uint64_t)i);
        s2 += s1;
      }
      s1 %= 65521u;
      s2 %= 65521u;
      pos += (uint64_t)step;
      span_rem -= step;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  *out_sum = (s2 << 16) | s1;
  return KWFEX_GVA_ST_OK;
}

/* SIMD128 unsigned-byte memcmp via page_slice_read2_span + 4x unrolled v128.xor/or.
 * Only calls i8x16.bitmask + i32.ctz on the rare first mismatching 16-byte lane. */
#ifdef __wasm_simd128__
static int32_t diff_v128_sign(uint64_t off_a, uint64_t off_b, v128_t diff) {
  uint32_t eq_mask = (uint32_t)wasm_i8x16_bitmask(wasm_i8x16_eq(diff, wasm_i8x16_splat(0)));
  uint32_t lane = (uint32_t)__builtin_ctz((~eq_mask) & 0xffffu);
  uint32_t ba = kwfex_back_load_u8(off_a + (uint64_t)lane);
  uint32_t bb = kwfex_back_load_u8(off_b + (uint64_t)lane);
  return ba < bb ? -1 : 1;
}
#endif

int32_t portable_memcmp_v128(uint64_t a, uint64_t b, int32_t len, int32_t *out_cmp) {
  if (out_cmp == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_cmp = 0;
    return KWFEX_GVA_ST_OK;
  }

  int32_t pf = kwfex_raw_preflight_read_span(a, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(b, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  int32_t rem = len;
  uint64_t cur_a = a;
  uint64_t cur_b = b;
  uint64_t offs[2] = { 0, 0 };
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read2_span(cur_a, cur_b, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
#ifdef __wasm_simd128__
    while (i + 64 <= n) {
      uint64_t oa = offs[0] + (uint64_t)(uint32_t)i;
      uint64_t ob = offs[1] + (uint64_t)(uint32_t)i;
      v128_t d0 = wasm_v128_xor(kwfex_back_load_v128(oa),      kwfex_back_load_v128(ob));
      v128_t d1 = wasm_v128_xor(kwfex_back_load_v128(oa + 16), kwfex_back_load_v128(ob + 16));
      v128_t d2 = wasm_v128_xor(kwfex_back_load_v128(oa + 32), kwfex_back_load_v128(ob + 32));
      v128_t d3 = wasm_v128_xor(kwfex_back_load_v128(oa + 48), kwfex_back_load_v128(ob + 48));
      v128_t acc = wasm_v128_or(wasm_v128_or(d0, d1), wasm_v128_or(d2, d3));
      if (wasm_v128_any_true(acc)) {
        if (wasm_v128_any_true(d0)) { *out_cmp = diff_v128_sign(oa,      ob,      d0); return KWFEX_GVA_ST_OK; }
        if (wasm_v128_any_true(d1)) { *out_cmp = diff_v128_sign(oa + 16, ob + 16, d1); return KWFEX_GVA_ST_OK; }
        if (wasm_v128_any_true(d2)) { *out_cmp = diff_v128_sign(oa + 32, ob + 32, d2); return KWFEX_GVA_ST_OK; }
        *out_cmp = diff_v128_sign(oa + 48, ob + 48, d3);
        return KWFEX_GVA_ST_OK;
      }
      i += 64;
    }
    while (i + 16 <= n) {
      uint64_t oa = offs[0] + (uint64_t)(uint32_t)i;
      uint64_t ob = offs[1] + (uint64_t)(uint32_t)i;
      v128_t d = wasm_v128_xor(kwfex_back_load_v128(oa), kwfex_back_load_v128(ob));
      if (wasm_v128_any_true(d)) {
        *out_cmp = diff_v128_sign(oa, ob, d);
        return KWFEX_GVA_ST_OK;
      }
      i += 16;
    }
#endif
    while (i < n) {
      uint32_t ba = kwfex_back_load_u8(offs[0] + (uint64_t)(uint32_t)i);
      uint32_t bb = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      if (ba != bb) {
        *out_cmp = ba < bb ? -1 : 1;
        return KWFEX_GVA_ST_OK;
      }
      i++;
    }
    cur_a += (uint64_t)(uint32_t)n;
    cur_b += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  *out_cmp = 0;
  return KWFEX_GVA_ST_OK;
}

/* Scalar memchr baseline over [src, src+len) using page_slice_read_span.
 * Writes byte offset [0, len) or -1 if not found to *out_index. */
int32_t portable_memchr(uint64_t src, uint32_t byte_val, int32_t len, int32_t *out_index) {
  if (out_index == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_index = -1;
    return KWFEX_GVA_ST_OK;
  }

  int32_t pf = kwfex_raw_preflight_read_span(src, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  uint32_t target = byte_val & 0xffu;
  int32_t done = 0;
  int32_t rem = len;
  uint64_t off = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(src + (uint64_t)(uint32_t)done, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    for (int32_t i = 0; i < n; i++) {
      if (kwfex_back_load_u8(off + (uint64_t)(uint32_t)i) == target) {
        *out_index = done + i;
        return KWFEX_GVA_ST_OK;
      }
    }
    done += n;
    rem -= n;
  }
  *out_index = -1;
  return KWFEX_GVA_ST_OK;
}

/* SIMD128 memchr over [src, src+len) via page_slice_read_span + kwfex_back_load_v128.
 * Scans 16 B/iter using i8x16.splat + i8x16.eq + i8x16.bitmask + i32.ctz. */
int32_t portable_memchr_v128(uint64_t src, uint32_t byte_val, int32_t len, int32_t *out_index) {
  if (out_index == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_index = -1;
    return KWFEX_GVA_ST_OK;
  }

  int32_t pf = kwfex_raw_preflight_read_span(src, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  uint32_t target = byte_val & 0xffu;
#ifdef __wasm_simd128__
  v128_t needle = wasm_i8x16_splat((int8_t)(uint8_t)target);
#endif
  int32_t done = 0;
  int32_t rem = len;
  uint64_t off = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(src + (uint64_t)(uint32_t)done, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
#ifdef __wasm_simd128__
    while (i + 64 <= n) {
      uint64_t p = off + (uint64_t)(uint32_t)i;
      v128_t e0 = wasm_i8x16_eq(kwfex_back_load_v128(p),      needle);
      v128_t e1 = wasm_i8x16_eq(kwfex_back_load_v128(p + 16), needle);
      v128_t e2 = wasm_i8x16_eq(kwfex_back_load_v128(p + 32), needle);
      v128_t e3 = wasm_i8x16_eq(kwfex_back_load_v128(p + 48), needle);
      v128_t any = wasm_v128_or(wasm_v128_or(e0, e1), wasm_v128_or(e2, e3));
      if (wasm_v128_any_true(any)) {
        if (wasm_v128_any_true(e0)) { *out_index = done + i + (int32_t)__builtin_ctz((uint32_t)wasm_i8x16_bitmask(e0)); return KWFEX_GVA_ST_OK; }
        if (wasm_v128_any_true(e1)) { *out_index = done + i + 16 + (int32_t)__builtin_ctz((uint32_t)wasm_i8x16_bitmask(e1)); return KWFEX_GVA_ST_OK; }
        if (wasm_v128_any_true(e2)) { *out_index = done + i + 32 + (int32_t)__builtin_ctz((uint32_t)wasm_i8x16_bitmask(e2)); return KWFEX_GVA_ST_OK; }
        *out_index = done + i + 48 + (int32_t)__builtin_ctz((uint32_t)wasm_i8x16_bitmask(e3));
        return KWFEX_GVA_ST_OK;
      }
      i += 64;
    }
    while (i + 16 <= n) {
      v128_t v = kwfex_back_load_v128(off + (uint64_t)(uint32_t)i);
      v128_t e = wasm_i8x16_eq(v, needle);
      if (wasm_v128_any_true(e)) {
        *out_index = done + i + (int32_t)__builtin_ctz((uint32_t)wasm_i8x16_bitmask(e));
        return KWFEX_GVA_ST_OK;
      }
      i += 16;
    }
#endif
    while (i < n) {
      if (kwfex_back_load_u8(off + (uint64_t)(uint32_t)i) == target) {
        *out_index = done + i;
        return KWFEX_GVA_ST_OK;
      }
      i++;
    }
    done += n;
    rem -= n;
  }
  *out_index = -1;
  return KWFEX_GVA_ST_OK;
}

/* Classic LZ77 / inflate back-reference copy: [dst_va, dst_va+len) <- [dst_va-dist, ...).
 *   - dist == 1      : page_slice_write_span + fill_b (RLE byte repeat)
 *   - dist >= len    : page_slice_copy_overlap_span + copy_b2b
 *   - 1 < dist < len : page_slice_copy_overlap_span + doubling copy_b2b inside slice
 * Fails closed via preflight_{write,read}_span (zero partial mutation on -1/-5/-6). */
int32_t portable_lz_match_copy(uint64_t dst_va, int32_t dist, int32_t len) {
  if (len < 0 || dist <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;
  uint64_t udist = (uint64_t)(uint32_t)dist;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  if (dst_va < udist) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t src_va = dst_va - udist;

  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;

  if (dist == 1) {
    uint64_t seed_off = 0;
    if (kwfex_raw_page_slice_read(src_va, 1, &seed_off) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t seed = (int32_t)kwfex_back_load_u8(seed_off);
    int32_t rem = len;
    uint64_t cur = dst_va;
    uint64_t off = 0;
    while (rem > 0) {
      int32_t n = kwfex_raw_page_slice_write_span(cur, rem, &off);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_fill_b(off, seed, n);
      cur += (uint64_t)(uint32_t)n;
      rem -= n;
    }
    return KWFEX_GVA_ST_OK;
  }

  uint64_t offs[2] = { 0, 0 };
  if (dist >= len) {
    int32_t rem = len;
    uint64_t cur_d = dst_va;
    uint64_t cur_s = src_va;
    while (rem > 0) {
      int32_t n = kwfex_raw_page_slice_copy_overlap_span(cur_d, cur_s, rem, offs);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_copy_b2b(offs[0], offs[1], n);
      cur_d += (uint64_t)(uint32_t)n;
      cur_s += (uint64_t)(uint32_t)n;
      rem -= n;
    }
    return KWFEX_GVA_ST_OK;
  }

  /* 1 < dist < len: overlapping repeating pattern. */
  int32_t rem = len;
  uint64_t cur_d = dst_va;
  uint64_t cur_s = src_va;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_copy_overlap_span(cur_d, cur_s, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    if (offs[0] == offs[1] + udist) {
      int32_t seed = n < dist ? n : dist;
      kwfex_back_copy_b2b(offs[0], offs[1], seed);
      int32_t done = seed;
      while (done < n) {
        int32_t step = (n - done) < done ? (n - done) : done;
        kwfex_back_copy_b2b(offs[0] + (uint64_t)(uint32_t)done, offs[0], step);
        done += step;
      }
      cur_d += (uint64_t)(uint32_t)n;
      cur_s += (uint64_t)(uint32_t)n;
      rem -= n;
    } else {
      /* Split or aliased backing frame: step strictly <= dist bytes per copy. */
      int32_t step = n < dist ? n : dist;
      kwfex_back_copy_b2b(offs[0], offs[1], step);
      cur_d += (uint64_t)(uint32_t)step;
      cur_s += (uint64_t)(uint32_t)step;
      rem -= step;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* IEEE 802.3 CRC-32 (0xedb88320) via page_slice_read_span + slicing-by-4 table in private mem. */
static uint32_t g_crc32_tbl[4][256];
static int32_t g_crc32_ready = 0;

static void crc32_init_tables(void) {
  for (uint32_t i = 0; i < 256u; i++) {
    uint32_t c = i;
    for (uint32_t k = 0; k < 8u; k++) {
      c = (c & 1u) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
    }
    g_crc32_tbl[0][i] = c;
  }
  for (uint32_t i = 0; i < 256u; i++) {
    uint32_t c = g_crc32_tbl[0][i];
    g_crc32_tbl[1][i] = g_crc32_tbl[0][c & 0xffu] ^ (c >> 8);
    c = g_crc32_tbl[1][i];
    g_crc32_tbl[2][i] = g_crc32_tbl[0][c & 0xffu] ^ (c >> 8);
    c = g_crc32_tbl[2][i];
    g_crc32_tbl[3][i] = g_crc32_tbl[0][c & 0xffu] ^ (c >> 8);
  }
  g_crc32_ready = 1;
}

int32_t portable_crc32_ieee(uint64_t src_va, int32_t len, uint32_t init, uint32_t *out_crc) {
  if (out_crc == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_crc = init;
    return KWFEX_GVA_ST_OK;
  }

  int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  if (!g_crc32_ready) crc32_init_tables();

  uint32_t crc = ~init;
  int32_t rem = len;
  uint64_t cur = src_va;
  uint64_t off = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    while (i + 4 <= n) {
      uint32_t d = crc ^ kwfex_back_load_u32(off + (uint64_t)(uint32_t)i);
      crc = g_crc32_tbl[3][d & 0xffu] ^
            g_crc32_tbl[2][(d >> 8) & 0xffu] ^
            g_crc32_tbl[1][(d >> 16) & 0xffu] ^
            g_crc32_tbl[0][d >> 24];
      i += 4;
    }
    while (i < n) {
      crc = g_crc32_tbl[0][(crc ^ kwfex_back_load_u8(off + (uint64_t)(uint32_t)i)) & 0xffu] ^ (crc >> 8);
      i++;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  *out_crc = ~crc;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * RFC 2083 PNG Scanline Unfilter Kernels (bpp=4 RGBA, modulo 256)
 *   - 0 = None
 *   - 1 = Sub     (fast u32 + unaligned byte carry across mid-pixel page splits)
 *   - 2 = Up      (page_slice_rw_span + 4x unrolled SIMD128 wasm_i8x16_add)
 *   - 3 = Average (exact floor((a + b) / 2))
 *   - 4 = Paeth   (exact RFC 2083 tie-breaking predictor)
 * All functions fail closed via preflight_{write,read}_span (0 bytes mutated).
 * ============================================================================ */
static uint32_t paeth_predictor(uint32_t a, uint32_t b, uint32_t c) {
  int32_t p = (int32_t)a + (int32_t)b - (int32_t)c;
  int32_t pa = p - (int32_t)a; if (pa < 0) pa = -pa;
  int32_t pb = p - (int32_t)b; if (pb < 0) pb = -pb;
  int32_t pc = p - (int32_t)c; if (pc < 0) pc = -pc;
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

int32_t portable_png_unfilter_up_scalar(uint64_t row_va, uint64_t prev_va, int32_t row_bytes) {
  if (row_bytes < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (row_bytes == 0 || prev_va == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)row_bytes;
  int32_t pf = kwfex_raw_preflight_write_span(row_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(prev_va, ulen);
  if (pf != 0) return pf;

  int32_t rem = row_bytes;
  uint64_t cur_r = row_va, cur_p = prev_va;
  uint64_t offs[2] = { 0, 0 };
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_rw_span(cur_r, cur_p, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    for (int32_t i = 0; i < n; i++) {
      uint32_t rv = kwfex_back_load_u8(offs[0] + (uint64_t)(uint32_t)i);
      uint32_t pv = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, (rv + pv) & 0xffu);
    }
    cur_r += (uint64_t)(uint32_t)n;
    cur_p += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_png_unfilter_row(uint64_t row_va, uint64_t prev_va,
                                  int32_t row_bytes, int32_t filter) {
  if (row_bytes < 0 || filter < 0 || filter > 4) return -KWFEX_GVA_ST_OVERFLOW;
  if (row_bytes == 0 || filter == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)row_bytes;

  int32_t pf = kwfex_raw_preflight_write_span(row_va, ulen);
  if (pf != 0) return pf;
  if (filter >= 2 && prev_va != 0) {
    pf = kwfex_raw_preflight_read_span(prev_va, ulen);
    if (pf != 0) return pf;
  }

  if (filter == 1) { /* Sub */
    uint32_t a[4] = { 0, 0, 0, 0 };
    uint32_t rot = 0;
    int32_t rem = row_bytes;
    uint64_t cur = row_va, off = 0;
    while (rem > 0) {
      int32_t n = kwfex_raw_page_slice_write_span(cur, rem, &off);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      int32_t i = 0;
      if (rot == 0) {
        while (i + 4 <= n) {
          uint32_t v = kwfex_back_load_u32(off + (uint64_t)(uint32_t)i);
          a[0] = (a[0] + (v & 0xffu)) & 0xffu;
          a[1] = (a[1] + ((v >> 8) & 0xffu)) & 0xffu;
          a[2] = (a[2] + ((v >> 16) & 0xffu)) & 0xffu;
          a[3] = (a[3] + (v >> 24)) & 0xffu;
          kwfex_back_store_u32(off + (uint64_t)(uint32_t)i,
                               a[0] | (a[1] << 8) | (a[2] << 16) | (a[3] << 24));
          i += 4;
        }
      }
      while (i < n) {
        uint32_t b = kwfex_back_load_u8(off + (uint64_t)(uint32_t)i);
        a[rot] = (a[rot] + b) & 0xffu;
        kwfex_back_store_u8(off + (uint64_t)(uint32_t)i, a[rot]);
        rot = (rot + 1u) & 3u;
        i++;
      }
      cur += (uint64_t)(uint32_t)n;
      rem -= n;
    }
    return KWFEX_GVA_ST_OK;
  }

  if (filter == 2) { /* Up (SIMD128 64 B/iter) */
    if (prev_va == 0) return KWFEX_GVA_ST_OK;
    int32_t rem = row_bytes;
    uint64_t cur_r = row_va, cur_p = prev_va;
    uint64_t offs[2] = { 0, 0 };
    while (rem > 0) {
      int32_t n = kwfex_raw_page_slice_rw_span(cur_r, cur_p, rem, offs);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      int32_t i = 0;
#ifdef __wasm_simd128__
      while (i + 64 <= n) {
        uint64_t dr = offs[0] + (uint64_t)(uint32_t)i;
        uint64_t dp = offs[1] + (uint64_t)(uint32_t)i;
        kwfex_back_store_v128(dr,      wasm_i8x16_add(kwfex_back_load_v128(dr),      kwfex_back_load_v128(dp)));
        kwfex_back_store_v128(dr + 16, wasm_i8x16_add(kwfex_back_load_v128(dr + 16), kwfex_back_load_v128(dp + 16)));
        kwfex_back_store_v128(dr + 32, wasm_i8x16_add(kwfex_back_load_v128(dr + 32), kwfex_back_load_v128(dp + 32)));
        kwfex_back_store_v128(dr + 48, wasm_i8x16_add(kwfex_back_load_v128(dr + 48), kwfex_back_load_v128(dp + 48)));
        i += 64;
      }
      while (i + 16 <= n) {
        uint64_t dr = offs[0] + (uint64_t)(uint32_t)i;
        uint64_t dp = offs[1] + (uint64_t)(uint32_t)i;
        kwfex_back_store_v128(dr, wasm_i8x16_add(kwfex_back_load_v128(dr), kwfex_back_load_v128(dp)));
        i += 16;
      }
#endif
      while (i < n) {
        uint32_t rv = kwfex_back_load_u8(offs[0] + (uint64_t)(uint32_t)i);
        uint32_t pv = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
        kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, (rv + pv) & 0xffu);
        i++;
      }
      cur_r += (uint64_t)(uint32_t)n;
      cur_p += (uint64_t)(uint32_t)n;
      rem -= n;
    }
    return KWFEX_GVA_ST_OK;
  }

  if (filter == 3) { /* Average */
    uint32_t a[4] = { 0, 0, 0, 0 };
    uint32_t rot = 0;
    int32_t rem = row_bytes;
    uint64_t cur_r = row_va, cur_p = prev_va;
    uint64_t offs[2] = { 0, 0 };
    while (rem > 0) {
      int32_t n = prev_va != 0
        ? kwfex_raw_page_slice_rw_span(cur_r, cur_p, rem, offs)
        : kwfex_raw_page_slice_write_span(cur_r, rem, &offs[0]);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      for (int32_t i = 0; i < n; i++) {
        uint32_t f = kwfex_back_load_u8(offs[0] + (uint64_t)(uint32_t)i);
        uint32_t b = prev_va != 0 ? kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i) : 0u;
        uint32_t out = (f + ((a[rot] + b) >> 1)) & 0xffu;
        kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, out);
        a[rot] = out;
        rot = (rot + 1u) & 3u;
      }
      cur_r += (uint64_t)(uint32_t)n;
      if (prev_va != 0) cur_p += (uint64_t)(uint32_t)n;
      rem -= n;
    }
    return KWFEX_GVA_ST_OK;
  }

  /* filter == 4: Paeth */
  uint32_t a[4] = { 0, 0, 0, 0 };
  uint32_t c[4] = { 0, 0, 0, 0 };
  uint32_t rot = 0;
  int32_t rem = row_bytes;
  uint64_t cur_r = row_va, cur_p = prev_va;
  uint64_t offs[2] = { 0, 0 };
  while (rem > 0) {
    int32_t n = prev_va != 0
      ? kwfex_raw_page_slice_rw_span(cur_r, cur_p, rem, offs)
      : kwfex_raw_page_slice_write_span(cur_r, rem, &offs[0]);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    for (int32_t i = 0; i < n; i++) {
      uint32_t f = kwfex_back_load_u8(offs[0] + (uint64_t)(uint32_t)i);
      uint32_t b = prev_va != 0 ? kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i) : 0u;
      uint32_t out = (f + paeth_predictor(a[rot], b, c[rot])) & 0xffu;
      kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, out);
      a[rot] = out;
      c[rot] = b;
      rot = (rot + 1u) & 3u;
    }
    cur_r += (uint64_t)(uint32_t)n;
    if (prev_va != 0) cur_p += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_png_unfilter_image(uint64_t img_va, uint64_t filters_va,
                                    int32_t row_bytes, int32_t height) {
  if (row_bytes < 0 || height < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (row_bytes == 0 || height == 0) return KWFEX_GVA_ST_OK;
  uint64_t total_bytes = (uint64_t)(uint32_t)row_bytes * (uint64_t)(uint32_t)height;

  /* Phase-1 atomic preflight: image writable + filters readable + all filter bytes in 0..4. */
  int32_t pf = kwfex_raw_preflight_write_span(img_va, total_bytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(filters_va, (uint64_t)(uint32_t)height);
  if (pf != 0) return pf;
  int32_t frem = height;
  uint64_t fcur = filters_va, foff = 0;
  while (frem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(fcur, frem, &foff);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    for (int32_t i = 0; i < n; i++) {
      if (kwfex_back_load_u8(foff + (uint64_t)(uint32_t)i) > 4u) return -KWFEX_GVA_ST_OVERFLOW;
    }
    fcur += (uint64_t)(uint32_t)n;
    frem -= n;
  }

  /* Phase-2: unfilter rows sequentially (row 0 has prev_va = 0). */
  int32_t y = 0;
  fcur = filters_va;
  frem = height;
  while (frem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(fcur, frem, &foff);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    for (int32_t i = 0; i < n; i++) {
      int32_t flt = (int32_t)kwfex_back_load_u8(foff + (uint64_t)(uint32_t)i);
      uint64_t r_va = img_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)row_bytes;
      uint64_t p_va = y == 0 ? 0 : (r_va - (uint64_t)(uint32_t)row_bytes);
      int32_t rc = portable_png_unfilter_row(r_va, p_va, row_bytes, flt);
      if (rc != 0) return rc;
      y++;
    }
    fcur += (uint64_t)(uint32_t)n;
    frem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * 3-Stream Media / Graphics Kernels
 *   1. portable_ycbcr_to_rgba        : BT.601 Q14 planar Y,Cb,Cr -> RGBA8
 *      (pure horizontal SIMD128 i32x4 + saturating narrow + i8x16.shuffle)
 *   2. portable_box_downsample_2x2_rgba : 2x2 RGBA8 mipmap downsample via
 *      page_slice_rw3_span + SIMD128 wasm_u8x16_avgr (zero extract/replace)
 * All functions fail closed via preflight_{write,read}_span (0 bytes mutated).
 * ============================================================================ */
static uint32_t clamp_u8_i32(int32_t v) {
  if (v < 0) return 0u;
  if (v > 255) return 255u;
  return (uint32_t)v;
}

static uint32_t avgr_u8(uint32_t a, uint32_t b) { return (a + b + 1u) >> 1; }

int32_t portable_ycbcr_to_rgba_scalar(uint64_t dst_va, uint64_t y_va, uint64_t cb_va,
                                      uint64_t cr_va, int32_t count) {
  if (count < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint64_t ucnt = (uint64_t)(uint32_t)count;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ucnt * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(y_va, ucnt);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(cb_va, ucnt);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(cr_va, ucnt);
  if (pf != 0) return pf;

  int32_t rem = count;
  uint64_t cd = dst_va, cy = y_va, ccb = cb_va, ccr = cr_va;
  uint64_t d_off = 0, y_off = 0, c_offs[2] = { 0, 0 };
  while (rem > 0) {
    int32_t nd = kwfex_raw_page_slice_write_span(cd, rem * 4, &d_off);
    int32_t ny = kwfex_raw_page_slice_read_span(cy, rem, &y_off);
    int32_t nc = kwfex_raw_page_slice_read2_span(ccb, ccr, rem, c_offs);
    if (nd <= 0 || ny <= 0 || nc <= 0) return -KWFEX_GVA_ST_COW_RO;
    int32_t n_px = nd >> 2;
    if (ny < n_px) n_px = ny;
    if (nc < n_px) n_px = nc;
    if (n_px == 0) {
      int32_t yv = (int32_t)kwfex_back_load_u8(y_off);
      int32_t cb = (int32_t)kwfex_back_load_u8(c_offs[0]) - 128;
      int32_t cr = (int32_t)kwfex_back_load_u8(c_offs[1]) - 128;
      uint32_t px = clamp_u8_i32(yv + ((22970 * cr + 8192) >> 14)) |
                    (clamp_u8_i32(yv - ((5638 * cb + 11700 * cr + 8192) >> 14)) << 8) |
                    (clamp_u8_i32(yv + ((29032 * cb + 8192) >> 14)) << 16) |
                    0xff000000u;
      for (int32_t b = 0; b < 4; b++) {
        uint64_t bo = 0;
        if (kwfex_raw_page_slice_write(cd + (uint64_t)b, 1, &bo) <= 0) return -KWFEX_GVA_ST_COW_RO;
        kwfex_back_store_u8(bo, (px >> (b * 8)) & 0xffu);
      }
      n_px = 1;
    } else {
      for (int32_t i = 0; i < n_px; i++) {
        int32_t yv = (int32_t)kwfex_back_load_u8(y_off + (uint64_t)(uint32_t)i);
        int32_t cb = (int32_t)kwfex_back_load_u8(c_offs[0] + (uint64_t)(uint32_t)i) - 128;
        int32_t cr = (int32_t)kwfex_back_load_u8(c_offs[1] + (uint64_t)(uint32_t)i) - 128;
        uint32_t px = clamp_u8_i32(yv + ((22970 * cr + 8192) >> 14)) |
                      (clamp_u8_i32(yv - ((5638 * cb + 11700 * cr + 8192) >> 14)) << 8) |
                      (clamp_u8_i32(yv + ((29032 * cb + 8192) >> 14)) << 16) |
                      0xff000000u;
        kwfex_back_store_u32(d_off + (uint64_t)(uint32_t)(i * 4), px);
      }
    }
    cd += (uint64_t)(uint32_t)(n_px * 4);
    cy += (uint64_t)(uint32_t)n_px;
    ccb += (uint64_t)(uint32_t)n_px;
    ccr += (uint64_t)(uint32_t)n_px;
    rem -= n_px;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_ycbcr_to_rgba(uint64_t dst_va, uint64_t y_va, uint64_t cb_va,
                               uint64_t cr_va, int32_t count) {
  if (count < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint64_t ucnt = (uint64_t)(uint32_t)count;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ucnt * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(y_va, ucnt);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(cb_va, ucnt);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(cr_va, ucnt);
  if (pf != 0) return pf;

#ifdef __wasm_simd128__
  v128_t c128 = wasm_i32x4_splat(128);
  v128_t c8192 = wasm_i32x4_splat(8192);
  v128_t k_rv = wasm_i32x4_splat(22970);
  v128_t k_gu = wasm_i32x4_splat(5638);
  v128_t k_gv = wasm_i32x4_splat(11700);
  v128_t k_bu = wasm_i32x4_splat(29032);
  v128_t c255 = wasm_i8x16_splat((int8_t)-1);
#endif
  int32_t rem = count;
  uint64_t cd = dst_va, cy = y_va, ccb = cb_va, ccr = cr_va;
  uint64_t d_off = 0, y_off = 0, c_offs[2] = { 0, 0 };
  while (rem > 0) {
    int32_t nd = kwfex_raw_page_slice_write_span(cd, rem * 4, &d_off);
    int32_t ny = kwfex_raw_page_slice_read_span(cy, rem, &y_off);
    int32_t nc = kwfex_raw_page_slice_read2_span(ccb, ccr, rem, c_offs);
    if (nd <= 0 || ny <= 0 || nc <= 0) return -KWFEX_GVA_ST_COW_RO;
    int32_t n_px = nd >> 2;
    if (ny < n_px) n_px = ny;
    if (nc < n_px) n_px = nc;
    if (n_px == 0) {
      int32_t yv = (int32_t)kwfex_back_load_u8(y_off);
      int32_t cb = (int32_t)kwfex_back_load_u8(c_offs[0]) - 128;
      int32_t cr = (int32_t)kwfex_back_load_u8(c_offs[1]) - 128;
      uint32_t px = clamp_u8_i32(yv + ((22970 * cr + 8192) >> 14)) |
                    (clamp_u8_i32(yv - ((5638 * cb + 11700 * cr + 8192) >> 14)) << 8) |
                    (clamp_u8_i32(yv + ((29032 * cb + 8192) >> 14)) << 16) |
                    0xff000000u;
      for (int32_t b = 0; b < 4; b++) {
        uint64_t bo = 0;
        if (kwfex_raw_page_slice_write(cd + (uint64_t)b, 1, &bo) <= 0) return -KWFEX_GVA_ST_COW_RO;
        kwfex_back_store_u8(bo, (px >> (b * 8)) & 0xffu);
      }
      n_px = 1;
    } else {
      int32_t i = 0;
#ifdef __wasm_simd128__
      while (i + 4 <= n_px) {
        uint64_t ui = (uint64_t)(uint32_t)i;
        v128_t yv  = wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)kwfex_back_load_u32(y_off + ui))));
        v128_t cbv = wasm_i32x4_sub(wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)kwfex_back_load_u32(c_offs[0] + ui)))), c128);
        v128_t crv = wasm_i32x4_sub(wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)kwfex_back_load_u32(c_offs[1] + ui)))), c128);
        v128_t r = wasm_i32x4_add(yv, wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(crv, k_rv), c8192), 14));
        v128_t g = wasm_i32x4_sub(yv, wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(cbv, k_gu), wasm_i32x4_mul(crv, k_gv)), c8192), 14));
        v128_t b = wasm_i32x4_add(yv, wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(cbv, k_bu), c8192), 14));
        v128_t r16 = wasm_i16x8_narrow_i32x4(r, r);
        v128_t g16 = wasm_i16x8_narrow_i32x4(g, g);
        v128_t b16 = wasm_i16x8_narrow_i32x4(b, b);
        v128_t r8 = wasm_u8x16_narrow_i16x8(r16, r16);
        v128_t g8 = wasm_u8x16_narrow_i16x8(g16, g16);
        v128_t b8 = wasm_u8x16_narrow_i16x8(b16, b16);
        v128_t rg = wasm_i8x16_shuffle(r8, g8, 0,16, 1,17, 2,18, 3,19, 0,0,0,0,0,0,0,0);
        v128_t ba = wasm_i8x16_shuffle(b8, c255, 0,16, 1,17, 2,18, 3,19, 0,0,0,0,0,0,0,0);
        v128_t rgba = wasm_i8x16_shuffle(rg, ba, 0,1,16,17, 2,3,18,19, 4,5,20,21, 6,7,22,23);
        kwfex_back_store_v128(d_off + (uint64_t)(uint32_t)(i * 4), rgba);
        i += 4;
      }
#endif
      while (i < n_px) {
        int32_t yv = (int32_t)kwfex_back_load_u8(y_off + (uint64_t)(uint32_t)i);
        int32_t cb = (int32_t)kwfex_back_load_u8(c_offs[0] + (uint64_t)(uint32_t)i) - 128;
        int32_t cr = (int32_t)kwfex_back_load_u8(c_offs[1] + (uint64_t)(uint32_t)i) - 128;
        uint32_t px = clamp_u8_i32(yv + ((22970 * cr + 8192) >> 14)) |
                      (clamp_u8_i32(yv - ((5638 * cb + 11700 * cr + 8192) >> 14)) << 8) |
                      (clamp_u8_i32(yv + ((29032 * cb + 8192) >> 14)) << 16) |
                      0xff000000u;
        kwfex_back_store_u32(d_off + (uint64_t)(uint32_t)(i * 4), px);
        i++;
      }
    }
    cd += (uint64_t)(uint32_t)(n_px * 4);
    cy += (uint64_t)(uint32_t)n_px;
    ccb += (uint64_t)(uint32_t)n_px;
    ccr += (uint64_t)(uint32_t)n_px;
    rem -= n_px;
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t box_downsample_row_fallback(uint64_t cd, uint64_t r0, uint64_t r1) {
  for (uint32_t ch = 0; ch < 4u; ch++) {
    uint64_t o00 = 0, o01 = 0, o10 = 0, o11 = 0, od = 0;
    if (kwfex_raw_page_slice_read(r0 + ch, 1, &o00) <= 0 ||
        kwfex_raw_page_slice_read(r0 + 4u + ch, 1, &o01) <= 0 ||
        kwfex_raw_page_slice_read(r1 + ch, 1, &o10) <= 0 ||
        kwfex_raw_page_slice_read(r1 + 4u + ch, 1, &o11) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    if (kwfex_raw_page_slice_write(cd + ch, 1, &od) <= 0) return -KWFEX_GVA_ST_COW_RO;
    uint32_t h0 = avgr_u8(kwfex_back_load_u8(o00), kwfex_back_load_u8(o01));
    uint32_t h1 = avgr_u8(kwfex_back_load_u8(o10), kwfex_back_load_u8(o11));
    kwfex_back_store_u8(od, avgr_u8(h0, h1));
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t box_downsample_row_impl(uint64_t dst_va, uint64_t r0_va, uint64_t r1_va,
                                       int32_t dst_w, int32_t use_simd) {
  if (dst_w <= 0) return KWFEX_GVA_ST_OK;
  int32_t rem = dst_w;
  uint64_t cd = dst_va, c0 = r0_va, c1 = r1_va;
  uint64_t offs3[3] = { 0, 0, 0 };
  uint64_t r_offs[2] = { 0, 0 };
  while (rem > 0) {
    int32_t n3 = kwfex_raw_page_slice_rw3_span(cd, c0, c1, rem * 4, offs3);
    int32_t nr = kwfex_raw_page_slice_read2_span(c0, c1, rem * 8, r_offs);
    int32_t out_px = (n3 > 0 && nr > 0) ? ((n3 >> 2) < (nr >> 3) ? (n3 >> 2) : (nr >> 3)) : 0;
    if (out_px == 0) {
      int32_t rc = box_downsample_row_fallback(cd, c0, c1);
      if (rc != 0) return rc;
      out_px = 1;
    } else {
      int32_t i = 0;
#ifdef __wasm_simd128__
      if (use_simd) {
        while (i + 4 <= out_px) {
          uint64_t s0 = offs3[1] + (uint64_t)(uint32_t)(i * 8);
          uint64_t s1 = offs3[2] + (uint64_t)(uint32_t)(i * 8);
          v128_t r0a = kwfex_back_load_v128(s0);
          v128_t r0b = kwfex_back_load_v128(s0 + 16);
          v128_t r1a = kwfex_back_load_v128(s1);
          v128_t r1b = kwfex_back_load_v128(s1 + 16);
          v128_t e0 = wasm_i8x16_shuffle(r0a, r0b, 0,1,2,3, 8,9,10,11, 16,17,18,19, 24,25,26,27);
          v128_t o0 = wasm_i8x16_shuffle(r0a, r0b, 4,5,6,7, 12,13,14,15, 20,21,22,23, 28,29,30,31);
          v128_t e1 = wasm_i8x16_shuffle(r1a, r1b, 0,1,2,3, 8,9,10,11, 16,17,18,19, 24,25,26,27);
          v128_t o1 = wasm_i8x16_shuffle(r1a, r1b, 4,5,6,7, 12,13,14,15, 20,21,22,23, 28,29,30,31);
          v128_t out = wasm_u8x16_avgr(wasm_u8x16_avgr(e0, o0), wasm_u8x16_avgr(e1, o1));
          kwfex_back_store_v128(offs3[0] + (uint64_t)(uint32_t)(i * 4), out);
          i += 4;
        }
      }
#else
      (void)use_simd;
#endif
      while (i < out_px) {
        uint64_t s0 = offs3[1] + (uint64_t)(uint32_t)(i * 8);
        uint64_t s1 = offs3[2] + (uint64_t)(uint32_t)(i * 8);
        uint64_t d = offs3[0] + (uint64_t)(uint32_t)(i * 4);
        for (uint32_t ch = 0; ch < 4u; ch++) {
          uint32_t h0 = avgr_u8(kwfex_back_load_u8(s0 + ch), kwfex_back_load_u8(s0 + 4u + ch));
          uint32_t h1 = avgr_u8(kwfex_back_load_u8(s1 + ch), kwfex_back_load_u8(s1 + 4u + ch));
          kwfex_back_store_u8(d + ch, avgr_u8(h0, h1));
        }
        i++;
      }
    }
    cd += (uint64_t)(uint32_t)(out_px * 4);
    c0 += (uint64_t)(uint32_t)(out_px * 8);
    c1 += (uint64_t)(uint32_t)(out_px * 8);
    rem -= out_px;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_box_downsample_2x2_rgba(uint64_t dst_va, uint64_t src_va,
                                         int32_t src_w, int32_t src_h) {
  if (src_w < 0 || src_h < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t dst_w = src_w >> 1;
  int32_t dst_h = src_h >> 1;
  if (dst_w == 0 || dst_h == 0) return KWFEX_GVA_ST_OK;
  uint64_t src_stride = (uint64_t)(uint32_t)src_w * 4u;
  uint64_t dst_stride = (uint64_t)(uint32_t)dst_w * 4u;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, dst_stride * (uint64_t)(uint32_t)dst_h);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, src_stride * (uint64_t)(uint32_t)src_h);
  if (pf != 0) return pf;
  for (int32_t y = 0; y < dst_h; y++) {
    uint64_t r0 = src_va + (uint64_t)(uint32_t)(y * 2) * src_stride;
    int32_t rc = box_downsample_row_impl(dst_va + (uint64_t)(uint32_t)y * dst_stride, r0, r0 + src_stride, dst_w, 1);
    if (rc != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_box_downsample_2x2_rgba_scalar(uint64_t dst_va, uint64_t src_va,
                                                int32_t src_w, int32_t src_h) {
  if (src_w < 0 || src_h < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t dst_w = src_w >> 1;
  int32_t dst_h = src_h >> 1;
  if (dst_w == 0 || dst_h == 0) return KWFEX_GVA_ST_OK;
  uint64_t src_stride = (uint64_t)(uint32_t)src_w * 4u;
  uint64_t dst_stride = (uint64_t)(uint32_t)dst_w * 4u;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, dst_stride * (uint64_t)(uint32_t)dst_h);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, src_stride * (uint64_t)(uint32_t)src_h);
  if (pf != 0) return pf;
  for (int32_t y = 0; y < dst_h; y++) {
    uint64_t r0 = src_va + (uint64_t)(uint32_t)(y * 2) * src_stride;
    int32_t rc = box_downsample_row_impl(dst_va + (uint64_t)(uint32_t)y * dst_stride, r0, r0 + src_stride, dst_w, 0);
    if (rc != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Out-of-place GuestVA PNG RFC 2083 Filters (page_slice_rw_span / rw3_span)
 * + SIMD128 Adler-32 (i16x8.extadd_pairwise_i8x16_u + i32x4.dot_i16x8_s)
 * ============================================================================ */
int32_t portable_png_sub_rgba_guestva(uint64_t dst_va, uint64_t src_va, int32_t row_bytes) {
  if (row_bytes < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (row_bytes == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)row_bytes;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;

  uint32_t a[4] = { 0, 0, 0, 0 };
  uint32_t rot = 0;
  int32_t rem = row_bytes;
  uint64_t cd = dst_va, cs = src_va;
  uint64_t offs[2] = { 0, 0 };
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW; /* overlap/alias or fault */
    int32_t i = 0;
    if (rot == 0) {
      while (i + 4 <= n) {
        uint32_t v = kwfex_back_load_u32(offs[1] + (uint64_t)(uint32_t)i);
        a[0] = (a[0] + (v & 0xffu)) & 0xffu;
        a[1] = (a[1] + ((v >> 8) & 0xffu)) & 0xffu;
        a[2] = (a[2] + ((v >> 16) & 0xffu)) & 0xffu;
        a[3] = (a[3] + (v >> 24)) & 0xffu;
        kwfex_back_store_u32(offs[0] + (uint64_t)(uint32_t)i,
                             a[0] | (a[1] << 8) | (a[2] << 16) | (a[3] << 24));
        i += 4;
      }
    }
    while (i < n) {
      uint32_t b = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      a[rot] = (a[rot] + b) & 0xffu;
      kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, a[rot]);
      rot = (rot + 1u) & 3u;
      i++;
    }
    cd += (uint64_t)(uint32_t)n;
    cs += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_png_avg_rgba_guestva(uint64_t dst_va, uint64_t src_va,
                                      uint64_t prev_va, int32_t row_bytes) {
  if (row_bytes < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (row_bytes == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)row_bytes;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;
  if (prev_va != 0) {
    pf = kwfex_raw_preflight_read_span(prev_va, ulen);
    if (pf != 0) return pf;
  }

  uint32_t a[4] = { 0, 0, 0, 0 };
  uint32_t rot = 0;
  int32_t rem = row_bytes;
  uint64_t cd = dst_va, cs = src_va, cp = prev_va;
  uint64_t offs[3] = { 0, 0, 0 };
  while (rem > 0) {
    int32_t n = prev_va != 0
      ? kwfex_raw_page_slice_rw3_span(cd, cs, cp, rem, offs)
      : kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    for (int32_t i = 0; i < n; i++) {
      uint32_t f = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      uint32_t b = prev_va != 0 ? kwfex_back_load_u8(offs[2] + (uint64_t)(uint32_t)i) : 0u;
      uint32_t out = (f + ((a[rot] + b) >> 1)) & 0xffu;
      kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, out);
      a[rot] = out;
      rot = (rot + 1u) & 3u;
    }
    cd += (uint64_t)(uint32_t)n;
    cs += (uint64_t)(uint32_t)n;
    if (prev_va != 0) cp += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_png_paeth_rgba_guestva(uint64_t dst_va, uint64_t src_va,
                                        uint64_t prev_va, int32_t row_bytes) {
  if (row_bytes < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (row_bytes == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)row_bytes;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;
  if (prev_va != 0) {
    pf = kwfex_raw_preflight_read_span(prev_va, ulen);
    if (pf != 0) return pf;
  }

  uint32_t a[4] = { 0, 0, 0, 0 };
  uint32_t c[4] = { 0, 0, 0, 0 };
  uint32_t rot = 0;
  int32_t rem = row_bytes;
  uint64_t cd = dst_va, cs = src_va, cp = prev_va;
  uint64_t offs[3] = { 0, 0, 0 };
  while (rem > 0) {
    int32_t n = prev_va != 0
      ? kwfex_raw_page_slice_rw3_span(cd, cs, cp, rem, offs)
      : kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    for (int32_t i = 0; i < n; i++) {
      uint32_t f = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      uint32_t b = prev_va != 0 ? kwfex_back_load_u8(offs[2] + (uint64_t)(uint32_t)i) : 0u;
      uint32_t out = (f + paeth_predictor(a[rot], b, c[rot])) & 0xffu;
      kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, out);
      a[rot] = out;
      c[rot] = b;
      rot = (rot + 1u) & 3u;
    }
    cd += (uint64_t)(uint32_t)n;
    cs += (uint64_t)(uint32_t)n;
    if (prev_va != 0) cp += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

#ifdef __wasm_simd128__
static uint32_t hsum_u32x4(v128_t v) {
  v128_t s = wasm_i32x4_add(v, wasm_i32x4_shuffle(v, v, 2, 3, 0, 1));
  s = wasm_i32x4_add(s, wasm_i32x4_shuffle(s, s, 1, 0, 3, 2));
  return (uint32_t)wasm_i32x4_extract_lane(s, 0);
}
#endif

int32_t portable_adler32_v128_guestva(uint64_t src, int32_t len, uint32_t *out_sum) {
  if (out_sum == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_sum = 1u;
    return KWFEX_GVA_ST_OK;
  }
  int32_t pf = kwfex_raw_preflight_read_span(src, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  uint32_t s1 = 1u, s2 = 0u;
  int32_t rem = len;
  uint64_t cur = src, off = 0;
#ifdef __wasm_simd128__
  v128_t weights_lo = wasm_i16x8_make(16, 15, 14, 13, 12, 11, 10, 9);
  v128_t weights_hi = wasm_i16x8_make( 8,  7,  6,  5,  4,  3,  2, 1);
#endif
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    uint32_t span_rem = (uint32_t)n;
    uint64_t pos = off;
    while (span_rem > 0) {
      uint32_t step = min_u32(span_rem, 5552u);
      uint32_t i = 0u;
#ifdef __wasm_simd128__
      uint32_t vlen = step & ~15u;
      if (vlen > 0u) {
        v128_t v_s1_acc = wasm_i32x4_splat(0);
        v128_t v_s2_acc = wasm_i32x4_splat(0);
        v128_t v_prev_s1 = wasm_i32x4_splat(0);
        for (; i < vlen; i += 16u) {
          v128_t v = kwfex_back_load_v128(pos + (uint64_t)i);
          v_prev_s1 = wasm_i32x4_add(v_prev_s1, v_s1_acc);
          v128_t p16 = wasm_u16x8_extadd_pairwise_u8x16(v);
          v_s1_acc = wasm_i32x4_add(v_s1_acc, wasm_u32x4_extadd_pairwise_u16x8(p16));
          v128_t lo = wasm_u16x8_extend_low_u8x16(v);
          v128_t hi = wasm_u16x8_extend_high_u8x16(v);
          v_s2_acc = wasm_i32x4_add(v_s2_acc, wasm_i32x4_dot_i16x8(lo, weights_lo));
          v_s2_acc = wasm_i32x4_add(v_s2_acc, wasm_i32x4_dot_i16x8(hi, weights_hi));
        }
        uint32_t add_s1 = hsum_u32x4(v_s1_acc);
        uint32_t add_s2 = hsum_u32x4(v_s2_acc) + (hsum_u32x4(v_prev_s1) << 4);
        s2 += vlen * s1 + add_s2;
        s1 += add_s1;
      }
#endif
      for (; i < step; i++) {
        s1 += kwfex_back_load_u8(pos + (uint64_t)i);
        s2 += s1;
      }
      s1 %= 65521u;
      s2 %= 65521u;
      pos += (uint64_t)step;
      span_rem -= step;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  *out_sum = (s2 << 16) | s1;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Wine / SDL2 / FAudio PCM Audio Pipeline + Branchless ASCII tolower (SIMD128)
 *   - portable_pcm_i16_to_f32_v128_guestva  : i16 -> normalized f32 (8 smp/iter)
 *   - portable_pcm_f32_mix_i16_v128_guestva : 2x f32 mix -> sat i16 (8 smp/iter)
 *   - portable_ascii_tolower_v128_guestva   : branchless 'A'..'Z'->'a'..'z' (64 B/iter)
 * All preserve exact 12 imports, atomic preflight, & same-physical-alias reject.
 * ============================================================================ */
static int16_t trunc_sat_f32_to_i16(float x) {
  if (!(x == x)) return 0;
  if (x <= -32768.0f) return -32768;
  if (x >= 32767.0f) return 32767;
  return (int16_t)(int32_t)x;
}

int32_t portable_pcm_i16_to_f32_scalar_guestva(uint64_t dst_f32_va, uint64_t src_i16_va, int32_t count) {
  if (count < 0 || count > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint64_t ucnt = (uint64_t)(uint32_t)count;
  int32_t pf = kwfex_raw_preflight_write_span(dst_f32_va, ucnt * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_i16_va, ucnt * 2u);
  if (pf != 0) return pf;

  int32_t rem = count;
  uint64_t cd = dst_f32_va, cs = src_i16_va, d_off = 0;
  uint64_t offs[2] = { 0, 0 };
  const float scale = 1.0f / 32768.0f;
  while (rem > 0) {
    int32_t nrw = kwfex_raw_page_slice_rw_span(cd, cs, rem * 2, offs);
    if (nrw <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t nd = kwfex_raw_page_slice_write_span(cd, rem * 4, &d_off);
    if (nd <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t n_smp = (nrw >> 1) < (nd >> 2) ? (nrw >> 1) : (nd >> 2);
    if (n_smp == 0) {
      uint64_t ro = 0, wo = 0;
      uint32_t lo = 0, hi = 0;
      if (kwfex_raw_page_slice_read(cs, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      lo = kwfex_back_load_u8(ro);
      if (kwfex_raw_page_slice_read(cs + 1u, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      hi = kwfex_back_load_u8(ro);
      float v = (float)(int32_t)(int16_t)(uint16_t)(lo | (hi << 8)) * scale;
      union { float f; uint32_t u; } bits;
      bits.f = v;
      for (uint32_t b = 0; b < 4u; b++) {
        if (kwfex_raw_page_slice_write(cd + b, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
        kwfex_back_store_u8(wo, (bits.u >> (b * 8u)) & 0xffu);
      }
      n_smp = 1;
    } else {
      for (int32_t i = 0; i < n_smp; i++) {
        int16_t s = (int16_t)(uint16_t)kwfex_back_load_u16(offs[1] + (uint64_t)(uint32_t)(i * 2));
        kwfex_back_store_f32(d_off + (uint64_t)(uint32_t)(i * 4), (float)(int32_t)s * scale);
      }
    }
    cd += (uint64_t)(uint32_t)(n_smp * 4);
    cs += (uint64_t)(uint32_t)(n_smp * 2);
    rem -= n_smp;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_pcm_i16_to_f32_v128_guestva(uint64_t dst_f32_va, uint64_t src_i16_va, int32_t count) {
  if (count < 0 || count > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint64_t ucnt = (uint64_t)(uint32_t)count;
  int32_t pf = kwfex_raw_preflight_write_span(dst_f32_va, ucnt * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_i16_va, ucnt * 2u);
  if (pf != 0) return pf;

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_f32_va, count * 4, src_i16_va, count * 2);
  int32_t rem = count;
  const float scale = 1.0f / 32768.0f;
#ifdef __wasm_simd128__
  v128_t v_scale = wasm_f32x4_splat(scale);
#endif
  while (rem > 0) {
    int32_t rc = kwfex_gva_dual_cursor_ensure(&dc, 4, 2);
    if (rc != 0) return rc;
    int32_t n_smp = (dc.src_rem >> 1) < (dc.dst_rem >> 2) ? (dc.src_rem >> 1) : (dc.dst_rem >> 2);
    if (n_smp == 0) {
      uint64_t ro = 0, wo = 0;
      uint32_t lo = 0, hi = 0;
      if (kwfex_raw_page_slice_read(dc.src_va, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      lo = kwfex_back_load_u8(ro);
      if (kwfex_raw_page_slice_read(dc.src_va + 1u, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      hi = kwfex_back_load_u8(ro);
      float v = (float)(int32_t)(int16_t)(uint16_t)(lo | (hi << 8)) * scale;
      union { float f; uint32_t u; } bits;
      bits.f = v;
      for (uint32_t b = 0; b < 4u; b++) {
        if (kwfex_raw_page_slice_write(dc.dst_va + b, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
        kwfex_back_store_u8(wo, (bits.u >> (b * 8u)) & 0xffu);
      }
      n_smp = 1;
      kwfex_gva_dual_cursor_advance(&dc, 4, 2);
      dc.dst_rem = 0;
      dc.src_rem = 0;
    } else {
      int32_t i = 0;
#ifdef __wasm_simd128__
      while (i + 8 <= n_smp) {
        v128_t s16 = kwfex_back_load_v128(dc.src_off + (uint64_t)(uint32_t)(i * 2));
        v128_t f0 = wasm_f32x4_mul(wasm_f32x4_convert_i32x4(wasm_i32x4_extend_low_i16x8(s16)), v_scale);
        v128_t f1 = wasm_f32x4_mul(wasm_f32x4_convert_i32x4(wasm_i32x4_extend_high_i16x8(s16)), v_scale);
        kwfex_back_store_v128(dc.dst_off + (uint64_t)(uint32_t)(i * 4), f0);
        kwfex_back_store_v128(dc.dst_off + (uint64_t)(uint32_t)(i * 4) + 16u, f1);
        i += 8;
      }
#endif
      while (i < n_smp) {
        int16_t s = (int16_t)(uint16_t)kwfex_back_load_u16(dc.src_off + (uint64_t)(uint32_t)(i * 2));
        kwfex_back_store_f32(dc.dst_off + (uint64_t)(uint32_t)(i * 4), (float)(int32_t)s * scale);
        i++;
      }
      kwfex_gva_dual_cursor_advance(&dc, n_smp * 4, n_smp * 2);
    }
    rem -= n_smp;
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t pcm_mix_1sample_fallback(uint64_t cd, uint64_t ca, uint64_t cb, float gain_a, float gain_b) {
  union { uint32_t u; float f; } ba, bb;
  ba.u = 0; bb.u = 0;
  uint64_t ro = 0, wo = 0;
  for (uint32_t b = 0; b < 4u; b++) {
    if (kwfex_raw_page_slice_read(ca + b, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    ba.u |= kwfex_back_load_u8(ro) << (b * 8u);
    if (kwfex_raw_page_slice_read(cb + b, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    bb.u |= kwfex_back_load_u8(ro) << (b * 8u);
  }
  uint16_t out = (uint16_t)trunc_sat_f32_to_i16((ba.f * gain_a + bb.f * gain_b) * 32767.0f);
  if (kwfex_raw_page_slice_write(cd, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
  kwfex_back_store_u8(wo, out & 0xffu);
  if (kwfex_raw_page_slice_write(cd + 1u, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
  kwfex_back_store_u8(wo, (out >> 8) & 0xffu);
  return KWFEX_GVA_ST_OK;
}

static int32_t pcm_mix_impl(uint64_t dst_i16_va, uint64_t a_f32_va, uint64_t b_f32_va,
                            int32_t count, float gain_a, float gain_b, int32_t use_simd) {
  if (count < 0 || count > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint64_t ucnt = (uint64_t)(uint32_t)count;
  int32_t pf = kwfex_raw_preflight_write_span(dst_i16_va, ucnt * 2u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(a_f32_va, ucnt * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(b_f32_va, ucnt * 4u);
  if (pf != 0) return pf;

  int32_t rem = count;
  uint64_t cd = dst_i16_va, ca = a_f32_va, cb = b_f32_va;
  uint64_t offs3[3] = { 0, 0, 0 };
  uint64_t r_offs[2] = { 0, 0 };
#ifdef __wasm_simd128__
  v128_t ga = wasm_f32x4_splat(gain_a);
  v128_t gb = wasm_f32x4_splat(gain_b);
  v128_t sc = wasm_f32x4_splat(32767.0f);
#endif
  while (rem > 0) {
    int32_t n3 = kwfex_raw_page_slice_rw3_span(cd, ca, cb, rem * 2, offs3);
    if (n3 <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t nr = kwfex_raw_page_slice_read2_span(ca, cb, rem * 4, r_offs);
    if (nr <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t n_smp = (n3 >> 1) < (nr >> 2) ? (n3 >> 1) : (nr >> 2);
    if (n_smp == 0) {
      int32_t rc = pcm_mix_1sample_fallback(cd, ca, cb, gain_a, gain_b);
      if (rc != 0) return rc;
      n_smp = 1;
    } else {
      int32_t i = 0;
#ifdef __wasm_simd128__
      if (use_simd) {
        while (i + 8 <= n_smp) {
          uint64_t oa = r_offs[0] + (uint64_t)(uint32_t)(i * 4);
          uint64_t ob = r_offs[1] + (uint64_t)(uint32_t)(i * 4);
          v128_t m0 = wasm_f32x4_add(wasm_f32x4_mul(kwfex_back_load_v128(oa), ga),
                                     wasm_f32x4_mul(kwfex_back_load_v128(ob), gb));
          v128_t m1 = wasm_f32x4_add(wasm_f32x4_mul(kwfex_back_load_v128(oa + 16u), ga),
                                     wasm_f32x4_mul(kwfex_back_load_v128(ob + 16u), gb));
          v128_t i0 = wasm_i32x4_trunc_sat_f32x4(wasm_f32x4_mul(m0, sc));
          v128_t i1 = wasm_i32x4_trunc_sat_f32x4(wasm_f32x4_mul(m1, sc));
          kwfex_back_store_v128(offs3[0] + (uint64_t)(uint32_t)(i * 2), wasm_i16x8_narrow_i32x4(i0, i1));
          i += 8;
        }
      }
#else
      (void)use_simd;
#endif
      while (i < n_smp) {
        float av = kwfex_back_load_f32(r_offs[0] + (uint64_t)(uint32_t)(i * 4));
        float bv = kwfex_back_load_f32(r_offs[1] + (uint64_t)(uint32_t)(i * 4));
        int16_t out = trunc_sat_f32_to_i16((av * gain_a + bv * gain_b) * 32767.0f);
        kwfex_back_store_u16(offs3[0] + (uint64_t)(uint32_t)(i * 2), (uint32_t)(uint16_t)out);
        i++;
      }
    }
    cd += (uint64_t)(uint32_t)(n_smp * 2);
    ca += (uint64_t)(uint32_t)(n_smp * 4);
    cb += (uint64_t)(uint32_t)(n_smp * 4);
    rem -= n_smp;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_pcm_f32_mix_i16_scalar_guestva(uint64_t dst_i16_va, uint64_t a_f32_va, uint64_t b_f32_va,
                                                int32_t count, float gain_a, float gain_b) {
  return pcm_mix_impl(dst_i16_va, a_f32_va, b_f32_va, count, gain_a, gain_b, 0);
}

int32_t portable_pcm_f32_mix_i16_v128_guestva(uint64_t dst_i16_va, uint64_t a_f32_va, uint64_t b_f32_va,
                                              int32_t count, float gain_a, float gain_b) {
  return pcm_mix_impl(dst_i16_va, a_f32_va, b_f32_va, count, gain_a, gain_b, 1);
}

static int32_t ascii_tolower_impl(uint64_t dst_va, uint64_t src_va, int32_t len, int32_t use_simd) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;

  int32_t rem = len;
  uint64_t cd = dst_va, cs = src_va;
  uint64_t offs[2] = { 0, 0 };
#ifdef __wasm_simd128__
  v128_t c_A = wasm_i8x16_splat('A');
  v128_t c_26 = wasm_i8x16_splat(26);
  v128_t c_20 = wasm_i8x16_splat(0x20);
#endif
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t i = 0;
#ifdef __wasm_simd128__
    if (use_simd) {
      while (i + 64 <= n) {
        uint64_t d = offs[0] + (uint64_t)(uint32_t)i;
        uint64_t s = offs[1] + (uint64_t)(uint32_t)i;
        v128_t v0 = kwfex_back_load_v128(s);
        v128_t v1 = kwfex_back_load_v128(s + 16u);
        v128_t v2 = kwfex_back_load_v128(s + 32u);
        v128_t v3 = kwfex_back_load_v128(s + 48u);
        kwfex_back_store_v128(d,       wasm_v128_or(v0, wasm_v128_and(wasm_u8x16_lt(wasm_i8x16_sub(v0, c_A), c_26), c_20)));
        kwfex_back_store_v128(d + 16u, wasm_v128_or(v1, wasm_v128_and(wasm_u8x16_lt(wasm_i8x16_sub(v1, c_A), c_26), c_20)));
        kwfex_back_store_v128(d + 32u, wasm_v128_or(v2, wasm_v128_and(wasm_u8x16_lt(wasm_i8x16_sub(v2, c_A), c_26), c_20)));
        kwfex_back_store_v128(d + 48u, wasm_v128_or(v3, wasm_v128_and(wasm_u8x16_lt(wasm_i8x16_sub(v3, c_A), c_26), c_20)));
        i += 64;
      }
      while (i + 16 <= n) {
        uint64_t d = offs[0] + (uint64_t)(uint32_t)i;
        uint64_t s = offs[1] + (uint64_t)(uint32_t)i;
        v128_t v = kwfex_back_load_v128(s);
        kwfex_back_store_v128(d, wasm_v128_or(v, wasm_v128_and(wasm_u8x16_lt(wasm_i8x16_sub(v, c_A), c_26), c_20)));
        i += 16;
      }
    }
#else
    (void)use_simd;
#endif
    while (i < n) {
      uint32_t ch = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      if (ch >= (uint32_t)'A' && ch <= (uint32_t)'Z') ch |= 0x20u;
      kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, ch);
      i++;
    }
    cd += (uint64_t)(uint32_t)n;
    cs += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_ascii_tolower_scalar_guestva(uint64_t dst_va, uint64_t src_va, int32_t len) {
  return ascii_tolower_impl(dst_va, src_va, len, 0);
}

int32_t portable_ascii_tolower_v128_guestva(uint64_t dst_va, uint64_t src_va, int32_t len) {
  return ascii_tolower_impl(dst_va, src_va, len, 1);
}

/* ============================================================================
 * RFC 3629 UTF-8 Validator (SIMD128 64 B/iter ASCII fast-path) &
 * 64 B/iter 4x-unrolled memset32 (handles mid-word 4 KiB page splits cleanly).
 * ============================================================================ */
static int32_t utf8_validate_impl(uint64_t src_va, int32_t len, int32_t *out_valid, int32_t use_simd) {
  if (out_valid == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_valid = 1;
    return KWFEX_GVA_ST_OK;
  }
  int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  uint32_t need = 0u, cont_min = 0x80u, cont_max = 0xbfu;
  int32_t rem = len;
  uint64_t cur = src_va, off = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    while (i < n) {
#ifdef __wasm_simd128__
      if (use_simd && need == 0u) {
        while (i + 64 <= n) {
          uint64_t p = off + (uint64_t)(uint32_t)i;
          v128_t v = wasm_v128_or(
            wasm_v128_or(kwfex_back_load_v128(p), kwfex_back_load_v128(p + 16u)),
            wasm_v128_or(kwfex_back_load_v128(p + 32u), kwfex_back_load_v128(p + 48u)));
          if (wasm_i8x16_bitmask(v) != 0) break;
          i += 64;
        }
        while (i + 16 <= n) {
          if (wasm_i8x16_bitmask(kwfex_back_load_v128(off + (uint64_t)(uint32_t)i)) != 0) break;
          i += 16;
        }
        if (i >= n) break;
      }
#else
      (void)use_simd;
#endif
      uint32_t b = kwfex_back_load_u8(off + (uint64_t)(uint32_t)i);
      if (need == 0u) {
        if (b < 0x80u) {
          /* pure ASCII */
        } else if (b >= 0xc2u && b <= 0xdfu) {
          need = 1u; cont_min = 0x80u; cont_max = 0xbfu;
        } else if (b == 0xe0u) {
          need = 2u; cont_min = 0xa0u; cont_max = 0xbfu;
        } else if ((b >= 0xe1u && b <= 0xecu) || b == 0xeeu || b == 0xefu) {
          need = 2u; cont_min = 0x80u; cont_max = 0xbfu;
        } else if (b == 0xedu) {
          need = 2u; cont_min = 0x80u; cont_max = 0x9fu; /* reject surrogates U+D800..U+DFFF */
        } else if (b == 0xf0u) {
          need = 3u; cont_min = 0x90u; cont_max = 0xbfu;
        } else if (b >= 0xf1u && b <= 0xf3u) {
          need = 3u; cont_min = 0x80u; cont_max = 0xbfu;
        } else if (b == 0xf4u) {
          need = 3u; cont_min = 0x80u; cont_max = 0x8fu; /* reject > U+10FFFF */
        } else {
          *out_valid = 0;
          return KWFEX_GVA_ST_OK;
        }
      } else {
        if (b < cont_min || b > cont_max) {
          *out_valid = 0;
          return KWFEX_GVA_ST_OK;
        }
        need--;
        cont_min = 0x80u;
        cont_max = 0xbfu;
      }
      i++;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  *out_valid = (need == 0u) ? 1 : 0;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_utf8_validate_scalar_guestva(uint64_t src_va, int32_t len, int32_t *out_valid) {
  return utf8_validate_impl(src_va, len, out_valid, 0);
}

int32_t portable_utf8_validate_v128_guestva(uint64_t src_va, int32_t len, int32_t *out_valid) {
  return utf8_validate_impl(src_va, len, out_valid, 1);
}

static uint32_t rot_byte_phase_u32(uint32_t v, uint32_t rot) {
  return rot == 0u ? v : ((v >> (rot * 8u)) | (v << ((4u - rot) * 8u)));
}

static int32_t memset32_impl(uint64_t dst_va, uint32_t value, int32_t count_u32, int32_t use_simd) {
  if (count_u32 < 0 || count_u32 > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (count_u32 == 0) return KWFEX_GVA_ST_OK;
  int32_t byte_len = count_u32 * 4;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)byte_len);
  if (pf != 0) return pf;

  uint32_t rot = 0u;
  int32_t rem = byte_len;
  uint64_t cur = dst_va, off = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_write_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    uint32_t rv = rot_byte_phase_u32(value, rot);
    int32_t i = 0;
#ifdef __wasm_simd128__
    if (use_simd) {
      v128_t fv = wasm_i32x4_splat((int32_t)rv);
      while (i + 64 <= n) {
        uint64_t p = off + (uint64_t)(uint32_t)i;
        kwfex_back_store_v128(p,       fv);
        kwfex_back_store_v128(p + 16u, fv);
        kwfex_back_store_v128(p + 32u, fv);
        kwfex_back_store_v128(p + 48u, fv);
        i += 64;
      }
      while (i + 16 <= n) {
        kwfex_back_store_v128(off + (uint64_t)(uint32_t)i, fv);
        i += 16;
      }
    }
#else
    (void)use_simd;
#endif
    while (i + 4 <= n) {
      kwfex_back_store_u32(off + (uint64_t)(uint32_t)i, rv);
      i += 4;
    }
    while (i < n) {
      kwfex_back_store_u8(off + (uint64_t)(uint32_t)i, (value >> (rot * 8u)) & 0xffu);
      rot = (rot + 1u) & 3u;
      i++;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_memset32_scalar_guestva(uint64_t dst_va, uint32_t value, int32_t count_u32) {
  return memset32_impl(dst_va, value, count_u32, 0);
}

int32_t portable_memset32_v128_guestva(uint64_t dst_va, uint32_t value, int32_t count_u32) {
  return memset32_impl(dst_va, value, count_u32, 1);
}

/* ============================================================================
 * Web / TLS / JSON Encoders using single-instruction i8x16.swizzle LUTs:
 *   - portable_hex_encode_v128_guestva    : 16 B -> 32 lowercase hex bytes/iter
 *   - portable_base64_encode_v128_guestva : 12 B -> 16 RFC 4648 Base64 bytes/iter
 * Exact page-boundary fallbacks, COW_RO=-5/code_flag=-6, alias rejected.
 * ============================================================================ */
static int32_t hex_encode_impl(uint64_t dst_va, uint64_t src_va, int32_t len, int32_t use_simd) {
  if (len < 0 || len > 0x3fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen * 2u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;

  static const uint8_t k_hex[16] = {
    '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'
  };
  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_va, len * 2, src_va, len);
  int32_t rem = len;
#ifdef __wasm_simd128__
  v128_t lut = wasm_i8x16_make('0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f');
  v128_t mask_0f = wasm_i8x16_splat(0x0f);
#endif
  while (rem > 0) {
    int32_t rc = kwfex_gva_dual_cursor_ensure(&dc, 2, 1);
    if (rc != 0) return rc;
    int32_t n_in = dc.src_rem < (dc.dst_rem >> 1) ? dc.src_rem : (dc.dst_rem >> 1);
    if (n_in == 0) {
      uint64_t ro = 0, wo = 0;
      if (kwfex_raw_page_slice_read(dc.src_va, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      uint32_t v = kwfex_back_load_u8(ro);
      if (kwfex_raw_page_slice_write(dc.dst_va, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_store_u8(wo, k_hex[v >> 4]);
      if (kwfex_raw_page_slice_write(dc.dst_va + 1u, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_store_u8(wo, k_hex[v & 0x0fu]);
      n_in = 1;
      kwfex_gva_dual_cursor_advance(&dc, 2, 1);
      dc.dst_rem = 0;
      dc.src_rem = 0;
    } else {
      int32_t i = 0;
#ifdef __wasm_simd128__
      if (use_simd) {
        while (i + 16 <= n_in) {
          v128_t v = kwfex_back_load_v128(dc.src_off + (uint64_t)(uint32_t)i);
          v128_t hi = wasm_i8x16_swizzle(lut, wasm_u8x16_shr(v, 4));
          v128_t lo = wasm_i8x16_swizzle(lut, wasm_v128_and(v, mask_0f));
          v128_t o0 = wasm_i8x16_shuffle(hi, lo, 0,16, 1,17, 2,18, 3,19, 4,20, 5,21, 6,22, 7,23);
          v128_t o1 = wasm_i8x16_shuffle(hi, lo, 8,24, 9,25, 10,26, 11,27, 12,28, 13,29, 14,30, 15,31);
          uint64_t d = dc.dst_off + (uint64_t)(uint32_t)(i * 2);
          kwfex_back_store_v128(d,       o0);
          kwfex_back_store_v128(d + 16u, o1);
          i += 16;
        }
      }
#else
      (void)use_simd;
#endif
      while (i < n_in) {
        uint32_t v = kwfex_back_load_u8(dc.src_off + (uint64_t)(uint32_t)i);
        uint64_t d = dc.dst_off + (uint64_t)(uint32_t)(i * 2);
        kwfex_back_store_u8(d,      k_hex[v >> 4]);
        kwfex_back_store_u8(d + 1u, k_hex[v & 0x0fu]);
        i++;
      }
      kwfex_gva_dual_cursor_advance(&dc, n_in * 2, n_in);
    }
    rem -= n_in;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_hex_encode_scalar_guestva(uint64_t dst_va, uint64_t src_va, int32_t len) {
  return hex_encode_impl(dst_va, src_va, len, 0);
}

int32_t portable_hex_encode_v128_guestva(uint64_t dst_va, uint64_t src_va, int32_t len) {
  return hex_encode_impl(dst_va, src_va, len, 1);
}

static int32_t b64_encode_triple_fallback(uint64_t cd, uint64_t cs, int32_t rem) {
  static const uint8_t k_b64[64] = {
    'A','B','C','D','E','F','G','H','I','J','K','L','M','N','O','P',
    'Q','R','S','T','U','V','W','X','Y','Z','a','b','c','d','e','f',
    'g','h','i','j','k','l','m','n','o','p','q','r','s','t','u','v',
    'w','x','y','z','0','1','2','3','4','5','6','7','8','9','+','/'
  };
  uint64_t ro = 0, wo = 0;
  uint32_t b0 = 0, b1 = 0, b2 = 0;
  if (kwfex_raw_page_slice_read(cs, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
  b0 = kwfex_back_load_u8(ro);
  if (rem >= 2) {
    if (kwfex_raw_page_slice_read(cs + 1u, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    b1 = kwfex_back_load_u8(ro);
  }
  if (rem >= 3) {
    if (kwfex_raw_page_slice_read(cs + 2u, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    b2 = kwfex_back_load_u8(ro);
  }
  uint8_t out[4];
  out[0] = k_b64[b0 >> 2];
  out[1] = k_b64[((b0 & 0x03u) << 4) | (b1 >> 4)];
  out[2] = rem >= 2 ? k_b64[((b1 & 0x0fu) << 2) | (b2 >> 6)] : '=';
  out[3] = rem >= 3 ? k_b64[b2 & 0x3fu] : '=';
  for (uint32_t k = 0; k < 4u; k++) {
    if (kwfex_raw_page_slice_write(cd + k, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_store_u8(wo, out[k]);
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t base64_encode_impl(uint64_t dst_va, uint64_t src_va, int32_t len, int32_t use_simd) {
  if (len < 0 || len > 0x3fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  uint64_t out_len = ((ulen + 2u) / 3u) * 4u;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, out_len);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_va, (int32_t)out_len, src_va, len);
  int32_t rem = len;
#ifdef __wasm_simd128__
  v128_t lut = wasm_i8x16_make(
    71, -4, -4, -4, -4, -4, -4, -4,
    -4, -4, -4, -19, -16, 65, 0, 0);
  v128_t m_t0 = wasm_i32x4_splat(0x0fc0fc00);
  v128_t m_lo = wasm_i32x4_splat(0x0000ffff);
  v128_t m_x1 = wasm_i32x4_splat(0x0000003f);
  v128_t m_x3 = wasm_i32x4_splat(0x003f0000);
  v128_t c_51 = wasm_i8x16_splat(51);
  v128_t c_26 = wasm_i8x16_splat(26);
  v128_t c_13 = wasm_i8x16_splat(13);
#endif
  while (rem > 0) {
    int32_t rc = kwfex_gva_dual_cursor_ensure(&dc, 4, rem < 3 ? rem : 3);
    if (rc != 0) return rc;
    int32_t max_in = dc.src_rem < ((dc.dst_rem >> 2) * 3) ? dc.src_rem : ((dc.dst_rem >> 2) * 3);
    int32_t consumed = 0;
    int32_t produced = 0;
#ifdef __wasm_simd128__
    if (use_simd && max_in >= 16) {
      int32_t groups = (max_in - 4) / 12;
      for (int32_t g = 0; g < groups; g++) {
        v128_t in = kwfex_back_load_v128(dc.src_off + (uint64_t)(uint32_t)consumed);
        v128_t s = wasm_i8x16_shuffle(in, in, 1,0,2,1, 4,3,5,4, 7,6,8,7, 10,9,11,10);
        v128_t t0 = wasm_v128_and(s, m_t0);
        v128_t x0_x2 = wasm_v128_bitselect(wasm_u16x8_shr(t0, 10), wasm_u16x8_shr(t0, 6), m_lo);
        v128_t x1_x3 = wasm_i16x8_shl(wasm_v128_or(wasm_v128_and(wasm_u16x8_shr(s, 4), m_x1),
                                                    wasm_v128_and(s, m_x3)), 8);
        v128_t idx = wasm_v128_or(x0_x2, x1_x3);
        v128_t sub = wasm_u8x16_sub_sat(idx, c_51);
        v128_t bin = wasm_i8x16_add(sub, wasm_v128_and(wasm_u8x16_lt(idx, c_26), c_13));
        v128_t ascii = wasm_i8x16_add(idx, wasm_i8x16_swizzle(lut, bin));
        kwfex_back_store_v128(dc.dst_off + (uint64_t)(uint32_t)produced, ascii);
        consumed += 12;
        produced += 16;
      }
    }
#else
    (void)use_simd;
#endif
    if (consumed == 0) {
      int32_t step = rem < 3 ? rem : 3;
      rc = b64_encode_triple_fallback(dc.dst_va, dc.src_va, step);
      if (rc != 0) return rc;
      kwfex_gva_dual_cursor_advance(&dc, 4, step);
      dc.dst_rem = 0;
      dc.src_rem = 0;
      rem -= step;
    } else {
      kwfex_gva_dual_cursor_advance(&dc, produced, consumed);
      rem -= consumed;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_base64_encode_scalar_guestva(uint64_t dst_va, uint64_t src_va, int32_t len) {
  return base64_encode_impl(dst_va, src_va, len, 0);
}

int32_t portable_base64_encode_v128_guestva(uint64_t dst_va, uint64_t src_va, int32_t len) {
  return base64_encode_impl(dst_va, src_va, len, 1);
}

/* ============================================================================
 * Strict RFC 4648 Base64 Decoder (i8x16.swizzle validation + decode, 16 B->12 B)
 * & SIMD128 JSON Structural / Control-Char Scanner (16 B/iter + i32.popcnt).
 * ============================================================================ */
static int32_t b64_val_scalar(uint32_t c) {
  if (c >= 'A' && c <= 'Z') return (int32_t)(c - 'A');
  if (c >= 'a' && c <= 'z') return (int32_t)(c - 'a' + 26u);
  if (c >= '0' && c <= '9') return (int32_t)(c - '0' + 52u);
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

static int32_t b64_read_u8_checked(uint64_t va, uint32_t *out) {
  uint64_t ro = 0;
  if (kwfex_raw_page_slice_read(va, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
  *out = kwfex_back_load_u8(ro);
  return KWFEX_GVA_ST_OK;
}

static int32_t b64_write_u8_checked(uint64_t va, uint32_t v) {
  uint64_t wo = 0;
  if (kwfex_raw_page_slice_write(va, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
  kwfex_back_store_u8(wo, v);
  return KWFEX_GVA_ST_OK;
}

static int32_t b64_decode_quad_strict(uint64_t cd, uint64_t cs, int32_t is_last) {
  uint32_t c0 = 0, c1 = 0, c2 = 0, c3 = 0;
  int32_t rc = b64_read_u8_checked(cs, &c0); if (rc != 0) return rc;
  rc = b64_read_u8_checked(cs + 1u, &c1); if (rc != 0) return rc;
  rc = b64_read_u8_checked(cs + 2u, &c2); if (rc != 0) return rc;
  rc = b64_read_u8_checked(cs + 3u, &c3); if (rc != 0) return rc;

  int32_t v0 = b64_val_scalar(c0);
  int32_t v1 = b64_val_scalar(c1);
  if (v0 < 0 || v1 < 0) return -KWFEX_GVA_ST_PROT;

  if (is_last && c2 == '=' && c3 == '=') {
    if ((v1 & 0x0f) != 0) return -KWFEX_GVA_ST_PROT; /* non-zero trailing pad bits */
    return b64_write_u8_checked(cd, (uint32_t)((v0 << 2) | (v1 >> 4)));
  }
  int32_t v2 = b64_val_scalar(c2);
  if (v2 < 0) return -KWFEX_GVA_ST_PROT;
  if (is_last && c3 == '=') {
    if ((v2 & 0x03) != 0) return -KWFEX_GVA_ST_PROT; /* non-zero trailing pad bits */
    rc = b64_write_u8_checked(cd, (uint32_t)((v0 << 2) | (v1 >> 4))); if (rc != 0) return rc;
    return b64_write_u8_checked(cd + 1u, (uint32_t)(((v1 & 0x0f) << 4) | (v2 >> 2)));
  }
  int32_t v3 = b64_val_scalar(c3);
  if (v3 < 0) return -KWFEX_GVA_ST_PROT;
  rc = b64_write_u8_checked(cd, (uint32_t)((v0 << 2) | (v1 >> 4))); if (rc != 0) return rc;
  rc = b64_write_u8_checked(cd + 1u, (uint32_t)(((v1 & 0x0f) << 4) | (v2 >> 2))); if (rc != 0) return rc;
  return b64_write_u8_checked(cd + 2u, (uint32_t)(((v2 & 0x03) << 6) | v3));
}

static int32_t base64_decode_impl(uint64_t dst_va, uint64_t src_va, int32_t src_len,
                                  int32_t *out_len, int32_t use_simd) {
  if (out_len == 0 || src_len < 0 || (src_len & 3) != 0) return -KWFEX_GVA_ST_PROT;
  if (src_len == 0) {
    *out_len = 0;
    return KWFEX_GVA_ST_OK;
  }
  uint64_t ulen = (uint64_t)(uint32_t)src_len;
  int32_t pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;

  int32_t min_out = ((src_len >> 2) * 3) - 2;
  if (min_out > 0) {
    pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)min_out);
    if (pf != 0) return pf;
  }
  uint64_t offs[2] = { 0, 0 };
  int32_t first_nrw = kwfex_raw_page_slice_rw_span(dst_va, src_va, src_len, offs);
  if (first_nrw <= 0) return -KWFEX_GVA_ST_OVERFLOW; /* alias/overlap rejected: hits=0, misses=1 */

  uint32_t last1 = 0, last2 = 0;
  int32_t rc = 0;
  if (first_nrw >= src_len) {
    last1 = kwfex_back_load_u8(offs[1] + ulen - 1u);
    last2 = kwfex_back_load_u8(offs[1] + ulen - 2u);
  } else {
    rc = b64_read_u8_checked(src_va + ulen - 1u, &last1); if (rc != 0) return rc;
    rc = b64_read_u8_checked(src_va + ulen - 2u, &last2); if (rc != 0) return rc;
  }
  if (last2 == '=' && last1 != '=') return -KWFEX_GVA_ST_PROT;
  int32_t pad = (last1 == '=') ? (last2 == '=' ? 2 : 1) : 0;
  int32_t out_bytes = ((src_len >> 2) * 3) - pad;
  if (out_bytes > min_out) {
    pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)out_bytes);
    if (pf != 0) return pf;
  }

  int32_t rem_in = src_len;
  uint64_t cd = dst_va, cs = src_va, d_off = 0;
#ifdef __wasm_simd128__
  v128_t lut_lo = wasm_i8x16_make(
    0x54, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c,
    0x7c, 0x7c, 0x78, 0x29, 0x28, 0x28, 0x28, 0x2a);
  v128_t lut_hi = wasm_i8x16_make(
    0x00, 0x00, 0x03, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
  v128_t lut_off = wasm_i8x16_make(
    0, 0, 19, 4, -65, -65, -71, -71,
    0, 0, 0, 0, 0, 0, 0, 0);
  v128_t m_0f = wasm_i8x16_splat(0x0f);
  v128_t zero = wasm_i8x16_splat(0);
  v128_t c_slash = wasm_i8x16_splat('/');
  v128_t c_m3 = wasm_i8x16_splat(-3);
  v128_t m_3f = wasm_i32x4_splat(0x0000003f);
  v128_t m_0f32 = wasm_i32x4_splat(0x0000000f);
  v128_t m_0332 = wasm_i32x4_splat(0x00000003);
#endif
  while (rem_in > 0) {
    int32_t nrw = kwfex_raw_page_slice_rw_span(cd, cs, rem_in, offs);
    if (nrw <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t consumed = 0;
    int32_t produced = 0;
#ifdef __wasm_simd128__
    if (use_simd && rem_in >= 20) {
      int32_t rem_out = ((rem_in >> 2) * 3) - pad;
      int32_t nd = kwfex_raw_page_slice_write_span(cd, rem_out, &d_off);
      if (nd <= 0) return -KWFEX_GVA_ST_OVERFLOW;
      /* Keep last 4 bytes for strict padding tail; ensure 16-byte SIMD store fits in nd. */
      int32_t safe_in = rem_in - 4;
      if (nrw < safe_in) safe_in = nrw;
      int32_t groups_in = safe_in >> 4;
      int32_t groups_out = nd >= 16 ? (((nd - 16) / 12) + 1) : 0;
      int32_t groups = groups_in < groups_out ? groups_in : groups_out;
      for (int32_t g = 0; g < groups; g++) {
        v128_t c = kwfex_back_load_v128(offs[1] + (uint64_t)(uint32_t)consumed);
        v128_t lo = wasm_v128_and(c, m_0f);
        v128_t hi = wasm_u8x16_shr(c, 4);
        v128_t valid = wasm_v128_and(wasm_i8x16_swizzle(lut_lo, lo), wasm_i8x16_swizzle(lut_hi, hi));
        if (wasm_i8x16_bitmask(wasm_i8x16_eq(valid, zero)) != 0) return -KWFEX_GVA_ST_PROT;
        v128_t adj = wasm_i8x16_add(wasm_i8x16_swizzle(lut_off, hi),
                                    wasm_v128_and(wasm_i8x16_eq(c, c_slash), c_m3));
        v128_t val = wasm_i8x16_add(c, adj);
        v128_t a0 = wasm_v128_and(val, m_3f);
        v128_t a1 = wasm_v128_and(wasm_u32x4_shr(val, 8), m_3f);
        v128_t a2 = wasm_v128_and(wasm_u32x4_shr(val, 16), m_3f);
        v128_t a3 = wasm_u32x4_shr(val, 24);
        v128_t o0 = wasm_v128_or(wasm_i32x4_shl(a0, 2), wasm_u32x4_shr(a1, 4));
        v128_t o1 = wasm_v128_or(wasm_i32x4_shl(wasm_v128_and(a1, m_0f32), 12),
                                 wasm_i32x4_shl(wasm_u32x4_shr(a2, 2), 8));
        v128_t o2 = wasm_v128_or(wasm_i32x4_shl(wasm_v128_and(a2, m_0332), 22),
                                 wasm_i32x4_shl(a3, 16));
        v128_t packed = wasm_v128_or(wasm_v128_or(o0, o1), o2);
        v128_t out = wasm_i8x16_shuffle(packed, packed,
          0,1,2, 4,5,6, 8,9,10, 12,13,14, 0,0,0,0);
        kwfex_back_store_v128(d_off + (uint64_t)(uint32_t)produced, out);
        consumed += 16;
        produced += 12;
      }
    }
#else
    (void)use_simd;
#endif
    if (consumed == 0) {
      int32_t is_last = (rem_in == 4);
      rc = b64_decode_quad_strict(cd, cs, is_last);
      if (rc != 0) return rc;
      consumed = 4;
      produced = is_last ? (3 - pad) : 3;
    }
    cd += (uint64_t)(uint32_t)produced;
    cs += (uint64_t)(uint32_t)consumed;
    rem_in -= consumed;
  }
  *out_len = out_bytes;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_base64_decode_scalar_guestva(uint64_t dst_va, uint64_t src_va,
                                              int32_t src_len, int32_t *out_len) {
  return base64_decode_impl(dst_va, src_va, src_len, out_len, 0);
}

int32_t portable_base64_decode_v128_guestva(uint64_t dst_va, uint64_t src_va,
                                            int32_t src_len, int32_t *out_len) {
  return base64_decode_impl(dst_va, src_va, src_len, out_len, 1);
}

/* JSON structural/control-char scanner: out_counts[4] = { structural, quote, backslash, ctrl<0x20 }. */
static int32_t json_scan_impl(uint64_t src_va, int32_t len, int32_t *out_counts, int32_t use_simd) {
  if (out_counts == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t c_struct = 0, c_quote = 0, c_bs = 0, c_ctrl = 0;
  if (len == 0) {
    out_counts[0] = 0; out_counts[1] = 0; out_counts[2] = 0; out_counts[3] = 0;
    return KWFEX_GVA_ST_OK;
  }
  int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  int32_t rem = len;
  uint64_t cur = src_va, off = 0;
#ifdef __wasm_simd128__
  v128_t k_lb = wasm_i8x16_splat('{'), k_rb = wasm_i8x16_splat('}');
  v128_t k_ls = wasm_i8x16_splat('['), k_rs = wasm_i8x16_splat(']');
  v128_t k_co = wasm_i8x16_splat(':'), k_cm = wasm_i8x16_splat(',');
  v128_t k_qt = wasm_i8x16_splat('"'), k_bs = wasm_i8x16_splat('\\');
  v128_t k_20 = wasm_i8x16_splat(0x20);
#endif
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
#ifdef __wasm_simd128__
    if (use_simd) {
      while (i + 16 <= n) {
        v128_t v = kwfex_back_load_v128(off + (uint64_t)(uint32_t)i);
        v128_t st = wasm_v128_or(
          wasm_v128_or(wasm_i8x16_eq(v, k_lb), wasm_i8x16_eq(v, k_rb)),
          wasm_v128_or(
            wasm_v128_or(wasm_i8x16_eq(v, k_ls), wasm_i8x16_eq(v, k_rs)),
            wasm_v128_or(wasm_i8x16_eq(v, k_co), wasm_i8x16_eq(v, k_cm))));
        c_struct += __builtin_popcount((uint32_t)wasm_i8x16_bitmask(st));
        c_quote  += __builtin_popcount((uint32_t)wasm_i8x16_bitmask(wasm_i8x16_eq(v, k_qt)));
        c_bs     += __builtin_popcount((uint32_t)wasm_i8x16_bitmask(wasm_i8x16_eq(v, k_bs)));
        c_ctrl   += __builtin_popcount((uint32_t)wasm_i8x16_bitmask(wasm_u8x16_lt(v, k_20)));
        i += 16;
      }
    }
#else
    (void)use_simd;
#endif
    while (i < n) {
      uint32_t ch = kwfex_back_load_u8(off + (uint64_t)(uint32_t)i);
      if (ch == '{' || ch == '}' || ch == '[' || ch == ']' || ch == ':' || ch == ',') c_struct++;
      else if (ch == '"') c_quote++;
      else if (ch == '\\') c_bs++;
      else if (ch < 0x20u) c_ctrl++;
      i++;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  out_counts[0] = c_struct;
  out_counts[1] = c_quote;
  out_counts[2] = c_bs;
  out_counts[3] = c_ctrl;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_json_scan_scalar_guestva(uint64_t src_va, int32_t len, int32_t *out_counts) {
  return json_scan_impl(src_va, len, out_counts, 0);
}

int32_t portable_json_scan_v128_guestva(uint64_t src_va, int32_t len, int32_t *out_counts) {
  return json_scan_impl(src_va, len, out_counts, 1);
}

/* ============================================================================
 * RFC 8439 ChaCha20 Stream Cipher (v128 i32x4 ARX quarter-rounds) &
 * 64 B/iter SIMD128 Bitmap Popcount (i8x16.popcnt + pairwise extadd).
 * ============================================================================ */
static uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); }

static void chacha20_qr_scalar(uint32_t s[16], int a, int b, int c, int d) {
  s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d], 16u);
  s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b], 12u);
  s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d], 8u);
  s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b], 7u);
}

static void chacha20_block_scalar(const uint32_t key[8], const uint32_t nonce[3],
                                  uint32_t counter, uint8_t out[64]) {
  uint32_t init[16] = {
    0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
    key[0], key[1], key[2], key[3],
    key[4], key[5], key[6], key[7],
    counter, nonce[0], nonce[1], nonce[2]
  };
  uint32_t s[16];
  for (int i = 0; i < 16; i++) s[i] = init[i];
  for (int r = 0; r < 10; r++) {
    chacha20_qr_scalar(s, 0, 4,  8, 12);
    chacha20_qr_scalar(s, 1, 5,  9, 13);
    chacha20_qr_scalar(s, 2, 6, 10, 14);
    chacha20_qr_scalar(s, 3, 7, 11, 15);
    chacha20_qr_scalar(s, 0, 5, 10, 15);
    chacha20_qr_scalar(s, 1, 6, 11, 12);
    chacha20_qr_scalar(s, 2, 7,  8, 13);
    chacha20_qr_scalar(s, 3, 4,  9, 14);
  }
  for (int i = 0; i < 16; i++) {
    uint32_t w = s[i] + init[i];
    out[i * 4 + 0] = (uint8_t)(w & 0xffu);
    out[i * 4 + 1] = (uint8_t)((w >> 8) & 0xffu);
    out[i * 4 + 2] = (uint8_t)((w >> 16) & 0xffu);
    out[i * 4 + 3] = (uint8_t)((w >> 24) & 0xffu);
  }
}

#ifdef __wasm_simd128__
static v128_t vrotl32(v128_t x, int32_t n) {
  return wasm_v128_or(wasm_i32x4_shl(x, n), wasm_u32x4_shr(x, 32 - n));
}

static void chacha20_block_v128(const uint32_t key[8], const uint32_t nonce[3],
                                uint32_t counter, v128_t out[4]) {
  v128_t init0 = wasm_i32x4_make(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574);
  v128_t init1 = wasm_v128_load(&key[0]);
  v128_t init2 = wasm_v128_load(&key[4]);
  v128_t init3 = wasm_i32x4_make((int32_t)counter, (int32_t)nonce[0], (int32_t)nonce[1], (int32_t)nonce[2]);
  v128_t r0 = init0, r1 = init1, r2 = init2, r3 = init3;
  for (int i = 0; i < 10; i++) {
    /* Column round */
    r0 = wasm_i32x4_add(r0, r1); r3 = vrotl32(wasm_v128_xor(r3, r0), 16);
    r2 = wasm_i32x4_add(r2, r3); r1 = vrotl32(wasm_v128_xor(r1, r2), 12);
    r0 = wasm_i32x4_add(r0, r1); r3 = vrotl32(wasm_v128_xor(r3, r0), 8);
    r2 = wasm_i32x4_add(r2, r3); r1 = vrotl32(wasm_v128_xor(r1, r2), 7);
    /* Diagonalize */
    r1 = wasm_i32x4_shuffle(r1, r1, 1, 2, 3, 0);
    r2 = wasm_i32x4_shuffle(r2, r2, 2, 3, 0, 1);
    r3 = wasm_i32x4_shuffle(r3, r3, 3, 0, 1, 2);
    /* Diagonal round */
    r0 = wasm_i32x4_add(r0, r1); r3 = vrotl32(wasm_v128_xor(r3, r0), 16);
    r2 = wasm_i32x4_add(r2, r3); r1 = vrotl32(wasm_v128_xor(r1, r2), 12);
    r0 = wasm_i32x4_add(r0, r1); r3 = vrotl32(wasm_v128_xor(r3, r0), 8);
    r2 = wasm_i32x4_add(r2, r3); r1 = vrotl32(wasm_v128_xor(r1, r2), 7);
    /* Undiagonalize */
    r1 = wasm_i32x4_shuffle(r1, r1, 3, 0, 1, 2);
    r2 = wasm_i32x4_shuffle(r2, r2, 2, 3, 0, 1);
    r3 = wasm_i32x4_shuffle(r3, r3, 1, 2, 3, 0);
  }
  out[0] = wasm_i32x4_add(r0, init0);
  out[1] = wasm_i32x4_add(r1, init1);
  out[2] = wasm_i32x4_add(r2, init2);
  out[3] = wasm_i32x4_add(r3, init3);
}
#endif

static int32_t chacha20_read_u32_le(uint64_t va, uint32_t *out) {
  uint32_t v = 0u;
  for (uint32_t b = 0; b < 4u; b++) {
    uint64_t ro = 0;
    if (kwfex_raw_page_slice_read(va + b, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    v |= kwfex_back_load_u8(ro) << (b * 8u);
  }
  *out = v;
  return KWFEX_GVA_ST_OK;
}

static int32_t chacha20_xor_impl(uint64_t dst_va, uint64_t src_va, uint64_t key_va,
                                 uint64_t nonce_va, uint32_t counter, int32_t len, int32_t use_simd) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(key_va, 32u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(nonce_va, 12u);
  if (pf != 0) return pf;

  int32_t in_place = (dst_va == src_va);
  uint64_t offs[2] = { 0, 0 };
  /* Validate first data slice BEFORE reading key/nonce so partial-overlap alias yields hits=0, misses>0. */
  int32_t n = in_place
    ? kwfex_raw_page_slice_write_span(dst_va, len, &offs[0])
    : kwfex_raw_page_slice_rw_span(dst_va, src_va, len, offs);
  if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (in_place) offs[1] = offs[0];

  _Alignas(16) uint32_t key[8];
  uint32_t nonce[3];
  for (int i = 0; i < 8; i++) {
    int32_t rc = chacha20_read_u32_le(key_va + (uint64_t)(i * 4), &key[i]);
    if (rc != 0) return rc;
  }
  for (int i = 0; i < 3; i++) {
    int32_t rc = chacha20_read_u32_le(nonce_va + (uint64_t)(i * 4), &nonce[i]);
    if (rc != 0) return rc;
  }

  int32_t rem = len;
  uint64_t cd = dst_va, cs = src_va;
  uint32_t blk_ctr = counter;
  _Alignas(16) uint8_t ks[64];
  uint32_t ks_pos = 64u;
  int32_t have_first = 1;

  while (rem > 0) {
    if (!have_first) {
      n = in_place
        ? kwfex_raw_page_slice_write_span(cd, rem, &offs[0])
        : kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
      if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
      if (in_place) offs[1] = offs[0];
    }
    have_first = 0;
    int32_t i = 0;
#ifdef __wasm_simd128__
    if (use_simd && ks_pos == 64u) {
      while (i + 64 <= n) {
        v128_t k[4];
        chacha20_block_v128(key, nonce, blk_ctr++, k);
        uint64_t d = offs[0] + (uint64_t)(uint32_t)i;
        uint64_t s = offs[1] + (uint64_t)(uint32_t)i;
        kwfex_back_store_v128(d,       wasm_v128_xor(kwfex_back_load_v128(s),       k[0]));
        kwfex_back_store_v128(d + 16u, wasm_v128_xor(kwfex_back_load_v128(s + 16u), k[1]));
        kwfex_back_store_v128(d + 32u, wasm_v128_xor(kwfex_back_load_v128(s + 32u), k[2]));
        kwfex_back_store_v128(d + 48u, wasm_v128_xor(kwfex_back_load_v128(s + 48u), k[3]));
        i += 64;
      }
    }
#endif
    while (i < n) {
      if (ks_pos == 64u) {
#ifdef __wasm_simd128__
        if (use_simd) {
          v128_t k[4];
          chacha20_block_v128(key, nonce, blk_ctr++, k);
          wasm_v128_store(&ks[0],  k[0]);
          wasm_v128_store(&ks[16], k[1]);
          wasm_v128_store(&ks[32], k[2]);
          wasm_v128_store(&ks[48], k[3]);
        } else {
          chacha20_block_scalar(key, nonce, blk_ctr++, ks);
        }
#else
        (void)use_simd;
        chacha20_block_scalar(key, nonce, blk_ctr++, ks);
#endif
        ks_pos = 0u;
      }
      uint32_t b = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, b ^ ks[ks_pos++]);
      i++;
    }
    cd += (uint64_t)(uint32_t)n;
    cs += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_chacha20_xor_scalar_guestva(uint64_t dst_va, uint64_t src_va, uint64_t key_va,
                                             uint64_t nonce_va, uint32_t counter, int32_t len) {
  return chacha20_xor_impl(dst_va, src_va, key_va, nonce_va, counter, len, 0);
}

int32_t portable_chacha20_xor_v128_guestva(uint64_t dst_va, uint64_t src_va, uint64_t key_va,
                                           uint64_t nonce_va, uint32_t counter, int32_t len) {
  return chacha20_xor_impl(dst_va, src_va, key_va, nonce_va, counter, len, 1);
}

/* 64 B/iter SIMD128 bitmap popcount using i8x16.popcnt + pairwise extadd. */
static int32_t bitmap_popcnt_impl(uint64_t src_va, int32_t len, uint32_t *out_count, int32_t use_simd) {
  if (out_count == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_count = 0u;
    return KWFEX_GVA_ST_OK;
  }
  int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  uint32_t total = 0u;
  int32_t rem = len;
  uint64_t cur = src_va, off = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
#ifdef __wasm_simd128__
    if (use_simd) {
      v128_t acc32 = wasm_i32x4_splat(0);
      while (i + 64 <= n) {
        uint64_t p = off + (uint64_t)(uint32_t)i;
        v128_t s0 = wasm_i8x16_add(wasm_i8x16_popcnt(kwfex_back_load_v128(p)),
                                   wasm_i8x16_popcnt(kwfex_back_load_v128(p + 16u)));
        v128_t s1 = wasm_i8x16_add(wasm_i8x16_popcnt(kwfex_back_load_v128(p + 32u)),
                                   wasm_i8x16_popcnt(kwfex_back_load_v128(p + 48u)));
        v128_t p16 = wasm_u16x8_extadd_pairwise_u8x16(wasm_i8x16_add(s0, s1));
        acc32 = wasm_i32x4_add(acc32, wasm_u32x4_extadd_pairwise_u16x8(p16));
        i += 64;
      }
      while (i + 16 <= n) {
        v128_t p16 = wasm_u16x8_extadd_pairwise_u8x16(wasm_i8x16_popcnt(kwfex_back_load_v128(off + (uint64_t)(uint32_t)i)));
        acc32 = wasm_i32x4_add(acc32, wasm_u32x4_extadd_pairwise_u16x8(p16));
        i += 16;
      }
      total += hsum_u32x4(acc32);
    }
#else
    (void)use_simd;
#endif
    while (i < n) {
      total += (uint32_t)__builtin_popcount(kwfex_back_load_u8(off + (uint64_t)(uint32_t)i));
      i++;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  *out_count = total;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_bitmap_popcnt_scalar_guestva(uint64_t src_va, int32_t len, uint32_t *out_count) {
  return bitmap_popcnt_impl(src_va, len, out_count, 0);
}

int32_t portable_bitmap_popcnt_v128_guestva(uint64_t src_va, int32_t len, uint32_t *out_count) {
  return bitmap_popcnt_impl(src_va, len, out_count, 1);
}

/* ============================================================================
 * FIPS 180-4 SHA-256 Streaming Hash & RFC 6455 WebSocket 4-byte XOR Unmask.
 * ============================================================================ */
static uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

static void sha256_compress(uint32_t st[8], const uint8_t blk[64]) {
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
  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)blk[i * 4 + 0] << 24) |
           ((uint32_t)blk[i * 4 + 1] << 16) |
           ((uint32_t)blk[i * 4 + 2] << 8)  |
            (uint32_t)blk[i * 4 + 3];
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = rotr32(w[i - 15], 7u) ^ rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
    uint32_t s1 = rotr32(w[i - 2], 17u) ^ rotr32(w[i - 2], 19u)  ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
  uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t t1 = h + S1 + ch + K[i] + w[i];
    uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = S0 + maj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  st[0] += a; st[1] += b; st[2] += c; st[3] += d;
  st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

int32_t portable_sha256_guestva(uint64_t src_va, int32_t len, uint64_t out32_va) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out32_va, 32u);
  if (pf != 0) return pf;
  if (len > 0) {
    pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
    if (pf != 0) return pf;
  }

  uint32_t st[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
  };
  uint8_t blk[64];
  uint32_t blen = 0u;
  uint64_t cur = src_va, off = 0;
  int32_t rem = len;

  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    while (i < n) {
      uint32_t take = 64u - blen;
      if ((uint32_t)(n - i) < take) take = (uint32_t)(n - i);
      for (uint32_t k = 0; k < take; k++) {
        blk[blen + k] = (uint8_t)kwfex_back_load_u8(off + (uint64_t)(uint32_t)i + (uint64_t)k);
      }
      blen += take;
      i += (int32_t)take;
      if (blen == 64u) {
        sha256_compress(st, blk);
        blen = 0u;
      }
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  /* FIPS 180-4 padding */
  uint64_t bit_len = (uint64_t)(uint32_t)len * 8u;
  blk[blen++] = 0x80u;
  if (blen > 56u) {
    while (blen < 64u) blk[blen++] = 0u;
    sha256_compress(st, blk);
    blen = 0u;
  }
  while (blen < 56u) blk[blen++] = 0u;
  for (int i = 0; i < 8; i++) {
    blk[56 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xffu);
  }
  sha256_compress(st, blk);

  uint8_t dig[32];
  for (int i = 0; i < 8; i++) {
    dig[i * 4 + 0] = (uint8_t)((st[i] >> 24) & 0xffu);
    dig[i * 4 + 1] = (uint8_t)((st[i] >> 16) & 0xffu);
    dig[i * 4 + 2] = (uint8_t)((st[i] >> 8)  & 0xffu);
    dig[i * 4 + 3] = (uint8_t)( st[i]        & 0xffu);
  }
  uint64_t d_off = 0;
  int32_t nw = kwfex_raw_page_slice_write_span(out32_va, 32, &d_off);
  if (nw == 32) {
    for (int i = 0; i < 32; i++) kwfex_back_store_u8(d_off + (uint64_t)i, dig[i]);
  } else {
    for (int i = 0; i < 32; i++) {
      uint64_t bo = 0;
      if (kwfex_raw_page_slice_write(out32_va + (uint64_t)i, 1, &bo) <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_store_u8(bo, dig[i]);
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* RFC 6455 WebSocket 4-byte repeating XOR unmask (64 B/iter v128.xor, byte-phase rotated). */
static int32_t ws_unmask_impl(uint64_t dst_va, uint64_t src_va, int32_t len, uint32_t mask32, int32_t use_simd) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;

  int32_t in_place = (dst_va == src_va);
  uint32_t rot = 0u;
  int32_t rem = len;
  uint64_t cd = dst_va, cs = src_va;
  uint64_t offs[2] = { 0, 0 };
  while (rem > 0) {
    int32_t n = in_place
      ? kwfex_raw_page_slice_write_span(cd, rem, &offs[0])
      : kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    if (in_place) offs[1] = offs[0];
    uint32_t rm = rot_byte_phase_u32(mask32, rot);
    int32_t i = 0;
#ifdef __wasm_simd128__
    if (use_simd) {
      v128_t mv = wasm_i32x4_splat((int32_t)rm);
      while (i + 64 <= n) {
        uint64_t d = offs[0] + (uint64_t)(uint32_t)i;
        uint64_t s = offs[1] + (uint64_t)(uint32_t)i;
        kwfex_back_store_v128(d,       wasm_v128_xor(kwfex_back_load_v128(s),       mv));
        kwfex_back_store_v128(d + 16u, wasm_v128_xor(kwfex_back_load_v128(s + 16u), mv));
        kwfex_back_store_v128(d + 32u, wasm_v128_xor(kwfex_back_load_v128(s + 32u), mv));
        kwfex_back_store_v128(d + 48u, wasm_v128_xor(kwfex_back_load_v128(s + 48u), mv));
        i += 64;
      }
      while (i + 16 <= n) {
        kwfex_back_store_v128(offs[0] + (uint64_t)(uint32_t)i,
                              wasm_v128_xor(kwfex_back_load_v128(offs[1] + (uint64_t)(uint32_t)i), mv));
        i += 16;
      }
    }
#else
    (void)use_simd;
#endif
    while (i + 4 <= n) {
      kwfex_back_store_u32(offs[0] + (uint64_t)(uint32_t)i,
                           kwfex_back_load_u32(offs[1] + (uint64_t)(uint32_t)i) ^ rm);
      i += 4;
    }
    while (i < n) {
      uint32_t b = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, b ^ ((mask32 >> (rot * 8u)) & 0xffu));
      rot = (rot + 1u) & 3u;
      i++;
    }
    cd += (uint64_t)(uint32_t)n;
    cs += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_ws_unmask_scalar_guestva(uint64_t dst_va, uint64_t src_va, int32_t len, uint32_t mask32) {
  return ws_unmask_impl(dst_va, src_va, len, mask32, 0);
}

int32_t portable_ws_unmask_v128_guestva(uint64_t dst_va, uint64_t src_va, int32_t len, uint32_t mask32) {
  return ws_unmask_impl(dst_va, src_va, len, mask32, 1);
}

/* ============================================================================
 * Image / Computer Vision / Browser Canvas Primitives:
 *   1. BT.601 RGBA -> u8 grayscale (4:1 narrowing, 16 px/iter pure SIMD128)
 *   2. 3-tap [1, 2, 1] / 4 horizontal box/Gaussian blur (avgr_u + shuffle)
 * ============================================================================ */
/* Reuses existing avgr_u8(uint32_t, uint32_t) above. */

static int32_t read_u8_gva(uint64_t va, uint8_t *out) {
  uint64_t ro = 0;
  if (kwfex_raw_page_slice_read(va, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
  *out = (uint8_t)kwfex_back_load_u8(ro);
  return KWFEX_GVA_ST_OK;
}

#ifdef __wasm_simd128__
static v128_t rgba8_to_y16_v128(v128_t p0, v128_t p1,
                                v128_t wR, v128_t wG, v128_t wB, v128_t c128) {
  v128_t r8 = wasm_i8x16_shuffle(p0, p1, 0, 4, 8, 12, 16, 20, 24, 28, 0, 0, 0, 0, 0, 0, 0, 0);
  v128_t g8 = wasm_i8x16_shuffle(p0, p1, 1, 5, 9, 13, 17, 21, 25, 29, 0, 0, 0, 0, 0, 0, 0, 0);
  v128_t b8 = wasm_i8x16_shuffle(p0, p1, 2, 6, 10, 14, 18, 22, 26, 30, 0, 0, 0, 0, 0, 0, 0, 0);
  v128_t r16 = wasm_u16x8_extend_low_u8x16(r8);
  v128_t g16 = wasm_u16x8_extend_low_u8x16(g8);
  v128_t b16 = wasm_u16x8_extend_low_u8x16(b8);
  v128_t sum = wasm_i16x8_add(
    wasm_i16x8_add(wasm_i16x8_mul(r16, wR), wasm_i16x8_mul(g16, wG)),
    wasm_i16x8_add(wasm_i16x8_mul(b16, wB), c128));
  return wasm_u16x8_shr(sum, 8);
}
#endif

static int32_t rgba_to_gray_impl(uint64_t dst_va, uint64_t src_va,
                                 int32_t pixel_count, int32_t use_simd) {
  if (pixel_count < 0 || pixel_count > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (pixel_count == 0) return KWFEX_GVA_ST_OK;
  uint64_t dst_bytes = (uint64_t)(uint32_t)pixel_count;
  uint64_t src_bytes = dst_bytes * 4u;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, dst_bytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, src_bytes);
  if (pf != 0) return pf;

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_va, pixel_count, src_va, pixel_count * 4);
  int32_t rem_px = pixel_count;
#ifdef __wasm_simd128__
  v128_t wR = wasm_i16x8_splat(77);
  v128_t wG = wasm_i16x8_splat(150);
  v128_t wB = wasm_i16x8_splat(29);
  v128_t c128 = wasm_i16x8_splat(128);
#endif

  while (rem_px > 0) {
    int32_t rc = kwfex_gva_dual_cursor_ensure(&dc, 1, 4);
    if (rc != 0) return rc;
    int32_t px_chunk = dc.dst_rem < (dc.src_rem >> 2) ? dc.dst_rem : (dc.src_rem >> 2);
    if (px_chunk == 0) {
      /* Split 4-byte pixel right across a page boundary. */
      uint8_t r = 0, g = 0, b = 0;
      if (read_u8_gva(dc.src_va, &r) != 0 ||
          read_u8_gva(dc.src_va + 1u, &g) != 0 ||
          read_u8_gva(dc.src_va + 2u, &b) != 0) {
        return -KWFEX_GVA_ST_UNMAPPED;
      }
      uint64_t wo = 0;
      if (kwfex_raw_page_slice_write(dc.dst_va, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_store_u8(wo, (77u * r + 150u * g + 29u * b + 128u) >> 8);
      kwfex_gva_dual_cursor_advance(&dc, 1, 4);
      dc.dst_rem = 0;
      dc.src_rem = 0;
      rem_px -= 1;
      continue;
    }

    int32_t i = 0;
#ifdef __wasm_simd128__
    if (use_simd) {
      while (i + 16 <= px_chunk) {
        uint64_t s = dc.src_off + (uint64_t)(uint32_t)(i * 4);
        v128_t y_lo = rgba8_to_y16_v128(kwfex_back_load_v128(s),
                                        kwfex_back_load_v128(s + 16u),
                                        wR, wG, wB, c128);
        v128_t y_hi = rgba8_to_y16_v128(kwfex_back_load_v128(s + 32u),
                                        kwfex_back_load_v128(s + 48u),
                                        wR, wG, wB, c128);
        kwfex_back_store_v128(dc.dst_off + (uint64_t)(uint32_t)i,
                              wasm_u8x16_narrow_i16x8(y_lo, y_hi));
        i += 16;
      }
    }
#else
    (void)use_simd;
#endif
    while (i < px_chunk) {
      uint64_t s = dc.src_off + (uint64_t)(uint32_t)(i * 4);
      uint32_t r = kwfex_back_load_u8(s);
      uint32_t g = kwfex_back_load_u8(s + 1u);
      uint32_t b = kwfex_back_load_u8(s + 2u);
      kwfex_back_store_u8(dc.dst_off + (uint64_t)(uint32_t)i,
                          (77u * r + 150u * g + 29u * b + 128u) >> 8);
      i++;
    }
    kwfex_gva_dual_cursor_advance(&dc, px_chunk, px_chunk * 4);
    rem_px -= px_chunk;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_rgba_to_gray_scalar_guestva(uint64_t dst_va, uint64_t src_va, int32_t pixel_count) {
  return rgba_to_gray_impl(dst_va, src_va, pixel_count, 0);
}

int32_t portable_rgba_to_gray_v128_guestva(uint64_t dst_va, uint64_t src_va, int32_t pixel_count) {
  return rgba_to_gray_impl(dst_va, src_va, pixel_count, 1);
}

/* 3-tap horizontal [1, 2, 1] / 4 blur: avgr_u(avgr_u(L, R), C), clamp-to-edge.
 * SIMD128 slides 3-vector window with wasm_i8x16_shuffle + wasm_u8x16_avgr. */
static int32_t box_blur_1d_u8_impl(uint64_t dst_va, uint64_t src_va,
                                   int32_t len, int32_t use_simd) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;

  uint64_t pos = 0;
  int32_t rem = len;
  uint64_t cd = dst_va, cs = src_va;
  uint64_t offs[2] = { 0, 0 };

  while (rem > 0) {
    /* Validate span BEFORE any separate neighbor read so alias reject yields hits=0, misses>0. */
    int32_t n = kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t i = 0;
    int32_t simd_start = n;
#ifdef __wasm_simd128__
    if (use_simd && n >= 48) simd_start = 16;
#else
    (void)use_simd;
#endif
    while (i < simd_start) {
      uint64_t g = pos + (uint64_t)(uint32_t)i;
      uint8_t c = (uint8_t)kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
      uint8_t l = c, r = c;
      if (i > 0) {
        l = (uint8_t)kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)(i - 1));
      } else if (g > 0) {
        if (read_u8_gva(src_va + g - 1u, &l) != 0) return -KWFEX_GVA_ST_UNMAPPED;
      }
      if (i + 1 < n) {
        r = (uint8_t)kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)(i + 1));
      } else if (g + 1u < ulen) {
        if (read_u8_gva(src_va + g + 1u, &r) != 0) return -KWFEX_GVA_ST_UNMAPPED;
      }
      kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, avgr_u8(avgr_u8(l, r), c));
      i++;
    }
#ifdef __wasm_simd128__
    if (use_simd && n >= 48) {
      v128_t v_prev = kwfex_back_load_v128(offs[1]);
      v128_t v_cur  = kwfex_back_load_v128(offs[1] + 16u);
      while (i + 32 <= n) {
        v128_t v_next = kwfex_back_load_v128(offs[1] + (uint64_t)(uint32_t)i + 16u);
        v128_t left  = wasm_i8x16_shuffle(v_prev, v_cur, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30);
        v128_t right = wasm_i8x16_shuffle(v_cur, v_next,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16);
        v128_t out = wasm_u8x16_avgr(wasm_u8x16_avgr(left, right), v_cur);
        kwfex_back_store_v128(offs[0] + (uint64_t)(uint32_t)i, out);
        v_prev = v_cur;
        v_cur = v_next;
        i += 16;
      }
      while (i < n) {
        uint64_t g = pos + (uint64_t)(uint32_t)i;
        uint8_t c = (uint8_t)kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
        uint8_t l = (uint8_t)kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)(i - 1));
        uint8_t r = c;
        if (i + 1 < n) {
          r = (uint8_t)kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)(i + 1));
        } else if (g + 1u < ulen) {
          if (read_u8_gva(src_va + g + 1u, &r) != 0) return -KWFEX_GVA_ST_UNMAPPED;
        }
        kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, avgr_u8(avgr_u8(l, r), c));
        i++;
      }
    }
#endif
    cd += (uint64_t)(uint32_t)n;
    cs += (uint64_t)(uint32_t)n;
    pos += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_box_blur_1d_u8_scalar_guestva(uint64_t dst_va, uint64_t src_va, int32_t len) {
  return box_blur_1d_u8_impl(dst_va, src_va, len, 0);
}

int32_t portable_box_blur_1d_u8_v128_guestva(uint64_t dst_va, uint64_t src_va, int32_t len) {
  return box_blur_1d_u8_impl(dst_va, src_va, len, 1);
}

/* ============================================================================
 * BLAS / DSP / libc Primitives:
 *   1. portable_f32_dot_{scalar,v128}_guestva  (page_slice_read2_span, 16 f32/iter)
 *   2. portable_f32_axpy_{scalar,v128}_guestva (page_slice_rw_span, 16 f32/iter)
 *   3. portable_memrchr_{scalar,v128}_guestva  (reverse page_slice_read_span, clz)
 * ============================================================================ */
static int32_t read_f32_gva(uint64_t va, float *out) {
  uint32_t u = 0u;
  for (uint32_t b = 0; b < 4u; b++) {
    uint8_t by = 0u;
    if (read_u8_gva(va + b, &by) != 0) return -KWFEX_GVA_ST_UNMAPPED;
    u |= ((uint32_t)by) << (b * 8u);
  }
  union { uint32_t u; float f; } cvt = { .u = u };
  *out = cvt.f;
  return KWFEX_GVA_ST_OK;
}

static int32_t write_f32_gva(uint64_t va, float val) {
  union { uint32_t u; float f; } cvt = { .f = val };
  uint32_t u = cvt.u;
  uint64_t d_off = 0;
  if (kwfex_raw_page_slice_write_span(va, 4, &d_off) == 4) {
    kwfex_back_store_f32(d_off, val);
    return KWFEX_GVA_ST_OK;
  }
  for (uint32_t b = 0; b < 4u; b++) {
    uint64_t bo = 0;
    if (kwfex_raw_page_slice_write(va + b, 1, &bo) <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_store_u8(bo, (u >> (b * 8u)) & 0xffu);
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t f32_dot_impl(uint64_t a_va, uint64_t b_va, int32_t count,
                            uint64_t out_f32_va, int32_t use_simd) {
  if (count < 0 || count > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out_f32_va, 4u);
  if (pf != 0) return pf;
  if (count > 0) {
    uint64_t ubytes = (uint64_t)(uint32_t)count * 4u;
    pf = kwfex_raw_preflight_read_span(a_va, ubytes);
    if (pf != 0) return pf;
    pf = kwfex_raw_preflight_read_span(b_va, ubytes);
    if (pf != 0) return pf;
  }

  float total = 0.0f;
  int32_t rem_f = count;
  uint64_t ca = a_va, cb = b_va;
  uint64_t offs[2] = { 0, 0 };
#ifdef __wasm_simd128__
  v128_t acc0 = wasm_f32x4_splat(0.0f);
  v128_t acc1 = wasm_f32x4_splat(0.0f);
  v128_t acc2 = wasm_f32x4_splat(0.0f);
  v128_t acc3 = wasm_f32x4_splat(0.0f);
#endif

  while (rem_f > 0) {
    int32_t ask = rem_f > 8192 ? 32768 : (rem_f * 4);
    int32_t n = kwfex_raw_page_slice_read2_span(ca, cb, ask, offs);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t fc = n >> 2;
    if (fc == 0) {
      float fa = 0.0f, fb = 0.0f;
      if (read_f32_gva(ca, &fa) != 0 || read_f32_gva(cb, &fb) != 0) return -KWFEX_GVA_ST_UNMAPPED;
      total += fa * fb;
      ca += 4u;
      cb += 4u;
      rem_f -= 1;
      continue;
    }
    int32_t i = 0;
#ifdef __wasm_simd128__
    if (use_simd) {
      while (i + 16 <= fc) {
        uint64_t pa = offs[0] + (uint64_t)(uint32_t)(i * 4);
        uint64_t pb = offs[1] + (uint64_t)(uint32_t)(i * 4);
        acc0 = wasm_f32x4_add(acc0, wasm_f32x4_mul(kwfex_back_load_v128(pa),       kwfex_back_load_v128(pb)));
        acc1 = wasm_f32x4_add(acc1, wasm_f32x4_mul(kwfex_back_load_v128(pa + 16u), kwfex_back_load_v128(pb + 16u)));
        acc2 = wasm_f32x4_add(acc2, wasm_f32x4_mul(kwfex_back_load_v128(pa + 32u), kwfex_back_load_v128(pb + 32u)));
        acc3 = wasm_f32x4_add(acc3, wasm_f32x4_mul(kwfex_back_load_v128(pa + 48u), kwfex_back_load_v128(pb + 48u)));
        i += 16;
      }
      while (i + 4 <= fc) {
        uint64_t pa = offs[0] + (uint64_t)(uint32_t)(i * 4);
        uint64_t pb = offs[1] + (uint64_t)(uint32_t)(i * 4);
        acc0 = wasm_f32x4_add(acc0, wasm_f32x4_mul(kwfex_back_load_v128(pa), kwfex_back_load_v128(pb)));
        i += 4;
      }
    }
#else
    (void)use_simd;
#endif
    while (i < fc) {
      uint64_t pa = offs[0] + (uint64_t)(uint32_t)(i * 4);
      uint64_t pb = offs[1] + (uint64_t)(uint32_t)(i * 4);
      total += kwfex_back_load_f32(pa) * kwfex_back_load_f32(pb);
      i++;
    }
    ca += (uint64_t)(uint32_t)(fc * 4);
    cb += (uint64_t)(uint32_t)(fc * 4);
    rem_f -= fc;
  }

#ifdef __wasm_simd128__
  if (use_simd) {
    v128_t s = wasm_f32x4_add(wasm_f32x4_add(acc0, acc1), wasm_f32x4_add(acc2, acc3));
    total += wasm_f32x4_extract_lane(s, 0) + wasm_f32x4_extract_lane(s, 1) +
             wasm_f32x4_extract_lane(s, 2) + wasm_f32x4_extract_lane(s, 3);
  }
#endif
  return write_f32_gva(out_f32_va, total);
}

int32_t portable_f32_dot_scalar_guestva(uint64_t a_va, uint64_t b_va, int32_t count, uint64_t out_f32_va) {
  return f32_dot_impl(a_va, b_va, count, out_f32_va, 0);
}

int32_t portable_f32_dot_v128_guestva(uint64_t a_va, uint64_t b_va, int32_t count, uint64_t out_f32_va) {
  return f32_dot_impl(a_va, b_va, count, out_f32_va, 1);
}

/* BLAS saxpy: dst[i] = alpha * src[i] + dst[i] over page_slice_rw_span (16 f32/iter). */
static int32_t f32_axpy_impl(uint64_t dst_va, uint64_t src_va,
                             int32_t count, float alpha, int32_t use_simd) {
  if (count < 0 || count > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint64_t ubytes = (uint64_t)(uint32_t)count * 4u;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ubytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ubytes);
  if (pf != 0) return pf;

  int32_t in_place = (dst_va == src_va);
  int32_t rem_f = count;
  uint64_t cd = dst_va, cs = src_va;
  uint64_t offs[2] = { 0, 0 };
#ifdef __wasm_simd128__
  v128_t av = wasm_f32x4_splat(alpha);
#endif

  while (rem_f > 0) {
    int32_t ask = rem_f > 8192 ? 32768 : (rem_f * 4);
    int32_t n = in_place
      ? kwfex_raw_page_slice_write_span(cd, ask, &offs[0])
      : kwfex_raw_page_slice_rw_span(cd, cs, ask, offs);
    if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    if (in_place) offs[1] = offs[0];
    int32_t fc = n >> 2;
    if (fc == 0) {
      float fs = 0.0f, fd = 0.0f;
      if (read_f32_gva(cs, &fs) != 0 || read_f32_gva(cd, &fd) != 0) return -KWFEX_GVA_ST_UNMAPPED;
      int32_t rc = write_f32_gva(cd, alpha * fs + fd);
      if (rc != 0) return rc;
      cd += 4u;
      cs += 4u;
      rem_f -= 1;
      continue;
    }
    int32_t i = 0;
#ifdef __wasm_simd128__
    if (use_simd) {
      while (i + 16 <= fc) {
        uint64_t d = offs[0] + (uint64_t)(uint32_t)(i * 4);
        uint64_t s = offs[1] + (uint64_t)(uint32_t)(i * 4);
        kwfex_back_store_v128(d,       wasm_f32x4_add(wasm_f32x4_mul(av, kwfex_back_load_v128(s)),       kwfex_back_load_v128(d)));
        kwfex_back_store_v128(d + 16u, wasm_f32x4_add(wasm_f32x4_mul(av, kwfex_back_load_v128(s + 16u)), kwfex_back_load_v128(d + 16u)));
        kwfex_back_store_v128(d + 32u, wasm_f32x4_add(wasm_f32x4_mul(av, kwfex_back_load_v128(s + 32u)), kwfex_back_load_v128(d + 32u)));
        kwfex_back_store_v128(d + 48u, wasm_f32x4_add(wasm_f32x4_mul(av, kwfex_back_load_v128(s + 48u)), kwfex_back_load_v128(d + 48u)));
        i += 16;
      }
      while (i + 4 <= fc) {
        uint64_t d = offs[0] + (uint64_t)(uint32_t)(i * 4);
        uint64_t s = offs[1] + (uint64_t)(uint32_t)(i * 4);
        kwfex_back_store_v128(d, wasm_f32x4_add(wasm_f32x4_mul(av, kwfex_back_load_v128(s)), kwfex_back_load_v128(d)));
        i += 4;
      }
    }
#else
    (void)use_simd;
#endif
    while (i < fc) {
      uint64_t d = offs[0] + (uint64_t)(uint32_t)(i * 4);
      uint64_t s = offs[1] + (uint64_t)(uint32_t)(i * 4);
      kwfex_back_store_f32(d, alpha * kwfex_back_load_f32(s) + kwfex_back_load_f32(d));
      i++;
    }
    cd += (uint64_t)(uint32_t)(fc * 4);
    cs += (uint64_t)(uint32_t)(fc * 4);
    rem_f -= fc;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_f32_axpy_scalar_guestva(uint64_t dst_va, uint64_t src_va, int32_t count, float alpha) {
  return f32_axpy_impl(dst_va, src_va, count, alpha, 0);
}

int32_t portable_f32_axpy_v128_guestva(uint64_t dst_va, uint64_t src_va, int32_t count, float alpha) {
  return f32_axpy_impl(dst_va, src_va, count, alpha, 1);
}

/* Reverse byte scan over [src_va, src_va + len) via backwards page_slice_read_span. */
static int32_t memrchr_impl(uint64_t src_va, int32_t len, uint32_t needle,
                            int32_t *out_index, int32_t use_simd) {
  if (out_index == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) {
    *out_index = -1;
    return KWFEX_GVA_ST_OK;
  }
  int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;

  uint8_t nb = (uint8_t)(needle & 0xffu);
#ifdef __wasm_simd128__
  v128_t nv = wasm_i8x16_splat((int8_t)nb);
#endif
  int32_t rem = len;
  while (rem > 0) {
    uint64_t cur_end = src_va + (uint64_t)(uint32_t)rem;
    uint64_t pg_start = cur_end & ~0xfffull;
    if (pg_start == cur_end) pg_start = cur_end - 4096u;
    uint64_t chunk_start = pg_start > src_va ? pg_start : src_va;
    int32_t chunk_len = (int32_t)(cur_end - chunk_start);
    uint64_t off = 0;
    int32_t n = kwfex_raw_page_slice_read_span(chunk_start, chunk_len, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t base_idx = (int32_t)(chunk_start - src_va);
    int32_t i = n;
#ifdef __wasm_simd128__
    if (use_simd) {
      while (i >= 16) {
        uint32_t m = (uint32_t)wasm_i8x16_bitmask(
          wasm_i8x16_eq(kwfex_back_load_v128(off + (uint64_t)(uint32_t)(i - 16)), nv));
        if (m != 0u) {
          int32_t bit = 31 - __builtin_clz(m);
          *out_index = base_idx + (i - 16) + bit;
          return KWFEX_GVA_ST_OK;
        }
        i -= 16;
      }
    }
#else
    (void)use_simd;
#endif
    while (i > 0) {
      i--;
      if ((uint8_t)kwfex_back_load_u8(off + (uint64_t)(uint32_t)i) == nb) {
        *out_index = base_idx + i;
        return KWFEX_GVA_ST_OK;
      }
    }
    rem = base_idx;
  }
  *out_index = -1;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_memrchr_scalar_guestva(uint64_t src_va, int32_t len, uint32_t needle, int32_t *out_index) {
  return memrchr_impl(src_va, len, needle, out_index, 0);
}

int32_t portable_memrchr_v128_guestva(uint64_t src_va, int32_t len, uint32_t needle, int32_t *out_index) {
  return memrchr_impl(src_va, len, needle, out_index, 1);
}

/* ============================================================================
 * Atomic 2D Restartable Consumers (Z3_ATOMIC_2D_PREFLIGHT_PROOF):
 *   Verify ALL rows/pages across ALL streams inside Wasm BEFORE row 0 writes
 *   a single byte! On last-row COW_RO (-5), code_flag (-6), or unmapped (-1),
 *   0 bytes are mutated across the entire 2D destination buffer.
 * ============================================================================ */
int32_t portable_2d_ycbcr_atomic_v128_guestva(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t y_va, int64_t y_stride,
    uint64_t cb_va, int64_t cb_stride,
    uint64_t cr_va, int64_t cr_stride,
    int32_t w, int32_t h) {
  if (w < 0 || h < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (w == 0 || h == 0) return KWFEX_GVA_ST_OK;
  if (w > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_gva_preflight_rect_rw3(dst_va, dst_stride, cb_va, cb_stride,
                                            cr_va, cr_stride, w * 4, w, w, h);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(y_va, y_stride, w, h);
  if (pf != 0) return pf;
  for (int32_t y = 0; y < h; y++) {
    int32_t rc = portable_ycbcr_to_rgba(
      dst_va + (uint64_t)((int64_t)y * dst_stride),
      y_va   + (uint64_t)((int64_t)y * y_stride),
      cb_va  + (uint64_t)((int64_t)y * cb_stride),
      cr_va  + (uint64_t)((int64_t)y * cr_stride),
      w);
    if (rc != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_2d_mip_atomic_v128_guestva(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int64_t src_stride,
    int32_t src_w, int32_t src_h) {
  if (src_w < 0 || src_h < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t dst_w = src_w >> 1;
  int32_t dst_h = src_h >> 1;
  if (dst_w == 0 || dst_h == 0) return KWFEX_GVA_ST_OK;
  if (src_w > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_gva_preflight_rect_write(dst_va, dst_stride, dst_w * 4, dst_h);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(src_va, src_stride, src_w * 4, src_h);
  if (pf != 0) return pf;
  for (int32_t y = 0; y < dst_h; y++) {
    uint64_t r0 = src_va + (uint64_t)((int64_t)(y * 2) * src_stride);
    uint64_t r1 = r0 + (uint64_t)src_stride;
    uint64_t dy = dst_va + (uint64_t)((int64_t)y * dst_stride);
    int32_t rc = box_downsample_row_impl(dy, r0, r1, dst_w, 1);
    if (rc != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Multi-Rect Clip List Preflight Exports (Z3_PREFLIGHT_CLIP_RECTS_2D):
 *   Thin C wrappers directly exposing kwfex_gva_preflight_clip_rects_{write,rw}.
 * ============================================================================ */
int32_t portable_preflight_clip_rects_write_guestva(
    uint64_t dst_va, int64_t dst_stride, int32_t bpp,
    uint64_t clips_va, int32_t clip_count) {
  return kwfex_gva_preflight_clip_rects_write(dst_va, dst_stride, bpp, clips_va, clip_count);
}

int32_t portable_preflight_clip_rects_rw_guestva(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int64_t src_stride,
    int32_t src_dx, int32_t src_dy, int32_t bpp,
    uint64_t clips_va, int32_t clip_count) {
  return kwfex_gva_preflight_clip_rects_rw(dst_va, dst_stride, src_va, src_stride,
                                           src_dx, src_dy, bpp, clips_va, clip_count);
}

/* ============================================================================
 * Portable C11 Lock-Free Ticket-Spinlock & Atomic Bitmask Examples
 * (Z3_C1_ATOMICS_CONTRACT):
 *   Compiled with clang -mno-atomics against ONLY kwfex_guestva_group_e.h.
 *   Z3 lowers kwfex_gva_atomic_* into real Wasm 0xfe atomics on shared memory
 *   (up64_shared/up32_shared) and aligned single-CPU ops (zero 0xfe) on
 *   unshared UP memory (up64/up32). Strictly fail-closed (0 dummy writes).
 * ============================================================================ */
int32_t portable_atomic_bitmask_step_guestva(
    uint64_t bits_va, uint64_t set_mask, uint64_t clr_mask, uint64_t xor_mask,
    uint64_t *out_final) {
  uint64_t old_val = 0;
  int32_t rc = kwfex_gva_atomic_rmw_or_u64(bits_va, set_mask, &old_val);
  if (rc != 0) return rc;
  rc = kwfex_gva_atomic_rmw_and_u64(bits_va, ~clr_mask, &old_val);
  if (rc != 0) return rc;
  rc = kwfex_gva_atomic_rmw_xor_u64(bits_va, xor_mask, &old_val);
  if (rc != 0) return rc;
  return kwfex_gva_atomic_load_u64(bits_va, out_final);
}

int32_t portable_ticket_try_run_guestva(
    uint64_t lock_va, uint64_t refcount_va, uint64_t bits_va,
    uint64_t set_mask, uint64_t clr_mask, uint64_t xor_mask,
    uint32_t *out_ticket, uint32_t *out_old_ref, uint64_t *out_bits) {
  /* lock_va layout (12 B aligned u32): [+0]=next_ticket, [+4]=serving, [+8]=owner. */
  uint32_t ticket = 0;
  uint32_t serving = 0;
  uint32_t prev_owner = 0;
  uint32_t prev_serving = 0;
  int32_t rc = kwfex_gva_atomic_load_u32(lock_va + 4u, &serving);
  if (rc != 0) return rc;
  rc = kwfex_gva_atomic_rmw_add_u32(lock_va, 1u, &ticket);
  if (rc != 0) return rc;
  if (serving != ticket) return 1; /* Contended (non-blocking fail-safe). */
  rc = kwfex_gva_atomic_rmw_xchg_u32(lock_va + 8u, ticket + 1u, &prev_owner);
  if (rc != 0) return rc;
  rc = portable_atomic_bitmask_step_guestva(bits_va, set_mask, clr_mask, xor_mask, out_bits);
  if (rc != 0) return rc;
  rc = kwfex_gva_atomic_rmw_sub_u32(refcount_va, 1u, out_old_ref);
  if (rc != 0) return rc;
  rc = kwfex_gva_atomic_rmw_xchg_u32(lock_va + 8u, 0u, &prev_owner);
  if (rc != 0) return rc;
  rc = kwfex_gva_atomic_rmw_add_u32(lock_va + 4u, 1u, &prev_serving);
  if (rc != 0) return rc;
  *out_ticket = ticket;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Real-World Multi-Library Adoption Suite Helpers (Z3_REAL_LIBS_SUITE):
 *   1. Pixman-style Porter-Duff SRC_OVER 2D compositing (premultiplied RGBA8888)
 *      with upfront atomic kwfex_gva_preflight_rect_rw (dummy_writes=0).
 *   2. libc/pthread-style bounded lock-free ring-buffer queue using native
 *      kwfex_gva_atomic_* ops (0xfe on shared / zero 0xfe on unshared).
 * ============================================================================ */
static uint32_t pixman_div255_round(uint32_t p) {
  uint32_t x = p + 128u;
  return (x + (x >> 8)) >> 8;
}

static uint32_t pixman_src_over_px(uint32_t sp, uint32_t dp) {
  uint32_t inv_a = 255u - (sp >> 24);
  uint32_t out = 0u;
  for (uint32_t s = 0u; s < 32u; s += 8u) {
    uint32_t sc = (sp >> s) & 0xffu;
    uint32_t dc = (dp >> s) & 0xffu;
    uint32_t v = sc + pixman_div255_round(dc * inv_a);
    if (v > 255u) v = 255u;
    out |= (v << s);
  }
  return out;
}

int32_t portable_pixman_src_over_2d_guestva(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int64_t src_stride,
    int32_t w, int32_t h, int32_t use_v128) {
  if (w < 0 || h < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (w == 0 || h == 0) return KWFEX_GVA_ST_OK;
  if (w > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t row_bytes = w * 4;
  int32_t pf = kwfex_gva_preflight_rect_rw(dst_va, dst_stride, src_va, src_stride, row_bytes, h);
  if (pf != 0) return pf;
  v128_t c255 = wasm_i8x16_splat((int8_t)255);
  v128_t c128 = wasm_i16x8_splat(128);
  for (int32_t y = 0; y < h; y++) {
    uint64_t cur_d = dst_va + (uint64_t)((int64_t)y * dst_stride);
    uint64_t cur_s = src_va + (uint64_t)((int64_t)y * src_stride);
    int32_t rem = row_bytes;
    while (rem > 0) {
      uint64_t offs[2] = { 0, 0 };
      int32_t n = kwfex_raw_page_slice_rw_span(cur_d, cur_s, rem, offs);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      if (n < 4) {
        /* Split-pixel cross-page boundary fallback (exact 4 B via backing byte helpers). */
        uint32_t sp = 0u, dp = 0u;
        uint64_t b_offs[4][2];
        for (int32_t k = 0; k < 4; k++) {
          uint64_t uk = (uint64_t)(uint32_t)k;
          int32_t bn = kwfex_raw_page_slice_rw_span(cur_d + uk, cur_s + uk, 1, b_offs[k]);
          if (bn < 1) return -KWFEX_GVA_ST_COW_RO;
          sp |= (kwfex_back_load_u8(b_offs[k][1]) << (uk * 8u));
          dp |= (kwfex_back_load_u8(b_offs[k][0]) << (uk * 8u));
        }
        uint32_t op = pixman_src_over_px(sp, dp);
        for (int32_t k = 0; k < 4; k++) {
          uint64_t uk = (uint64_t)(uint32_t)k;
          kwfex_back_store_u8(b_offs[k][0], (op >> (uk * 8u)) & 0xffu);
        }
        cur_d += 4u;
        cur_s += 4u;
        rem -= 4;
        continue;
      }
      int32_t full = n & ~3;
      int32_t i = 0;
      if (use_v128) {
        for (; i + 16 <= full; i += 16) {
          uint64_t ui = (uint64_t)(uint32_t)i;
          v128_t sp = kwfex_back_load_v128(offs[1] + ui);
          v128_t dp = kwfex_back_load_v128(offs[0] + ui);
          v128_t av = wasm_i8x16_shuffle(sp, sp, 3,3,3,3, 7,7,7,7, 11,11,11,11, 15,15,15,15);
          v128_t inv = wasm_i8x16_sub(c255, av);
          v128_t lo = wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dp), wasm_u16x8_extend_low_u8x16(inv)),
            c128);
          lo = wasm_u16x8_shr(wasm_i16x8_add(lo, wasm_u16x8_shr(lo, 8)), 8);
          v128_t hi = wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dp), wasm_u16x8_extend_high_u8x16(inv)),
            c128);
          hi = wasm_u16x8_shr(wasm_i16x8_add(hi, wasm_u16x8_shr(hi, 8)), 8);
          v128_t res = wasm_u8x16_add_sat(sp, wasm_u8x16_narrow_i16x8(lo, hi));
          kwfex_back_store_v128(offs[0] + ui, res);
        }
      }
      for (; i < full; i += 4) {
        uint64_t ui = (uint64_t)(uint32_t)i;
        uint32_t sp = kwfex_back_load_u32(offs[1] + ui);
        uint32_t dp = kwfex_back_load_u32(offs[0] + ui);
        kwfex_back_store_u32(offs[0] + ui, pixman_src_over_px(sp, dp));
      }
      cur_d += (uint64_t)(uint32_t)full;
      cur_s += (uint64_t)(uint32_t)full;
      rem -= full;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_atomic_queue_run_guestva(
    uint64_t q_va, uint32_t cap, int32_t n_ops,
    uint32_t *out_checksum, uint32_t *out_full_drops) {
  if (cap < 2u || cap > 64u || (cap & (cap - 1u)) != 0u || n_ops < 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t mask = cap - 1u;
  int32_t rc = kwfex_gva_atomic_store_u32(q_va + 0u, 0u);  /* head */
  if (rc != 0) return rc;
  rc = kwfex_gva_atomic_store_u32(q_va + 4u, 0u);          /* tail */
  if (rc != 0) return rc;
  rc = kwfex_gva_atomic_store_u32(q_va + 8u, 0u);          /* dropped */
  if (rc != 0) return rc;
  uint32_t sum = 0u;
  uint32_t tmp = 0u;
  for (int32_t i = 0; i < n_ops; i++) {
    uint32_t head = 0u, tail = 0u;
    rc = kwfex_gva_atomic_load_u32(q_va + 0u, &head);
    if (rc != 0) return rc;
    rc = kwfex_gva_atomic_load_u32(q_va + 4u, &tail);
    if (rc != 0) return rc;
    uint32_t item = (uint32_t)(i * 2654435761u + 17u);
    if (head - tail >= cap) {
      rc = kwfex_gva_atomic_rmw_add_u32(q_va + 8u, 1u, &tmp);
      if (rc != 0) return rc;
    } else {
      rc = kwfex_gva_atomic_store_u32(q_va + 16u + (uint64_t)((head & mask) * 4u), item);
      if (rc != 0) return rc;
      rc = kwfex_gva_atomic_cmpxchg_u32(q_va + 0u, head, head + 1u, &tmp);
      if (rc != 0) return rc;
    }
    /* Pop one whenever queued count >= 2 (leaves steady items + triggers wraparound). */
    rc = kwfex_gva_atomic_load_u32(q_va + 0u, &head);
    if (rc != 0) return rc;
    if (head - tail >= 2u || i == n_ops - 1) {
      while (tail < head) {
        uint32_t val = 0u;
        rc = kwfex_gva_atomic_load_u32(q_va + 16u + (uint64_t)((tail & mask) * 4u), &val);
        if (rc != 0) return rc;
        sum = (sum * 16777619u) ^ val;
        tail++;
        rc = kwfex_gva_atomic_store_u32(q_va + 4u, tail);
        if (rc != 0) return rc;
        if (i != n_ops - 1) break;
      }
    }
  }
  uint32_t drops = 0u;
  rc = kwfex_gva_atomic_load_u32(q_va + 8u, &drops);
  if (rc != 0) return rc;
  *out_checksum = sum;
  *out_full_drops = drops;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Game-Asset / Audio / Video Library Workloads (Z3_REAL_LIBS_SUITE 5 -> 8):
 *   6. BC1/S3TC DXT1 4x4 block texture decoder -> RGBA8888
 *   7. Multi-stream stereo f32 audio mixer -> saturating i16 (SIMD128 + dual cursor)
 *   8. Fixed-point Q10 separable 8x8 2D IDCT (JPEG/video decode)
 * ============================================================================ */
static uint32_t dxt1_rgb565_to_rgba(uint32_t c) {
  uint32_t r5 = (c >> 11) & 0x1fu;
  uint32_t g6 = (c >> 5) & 0x3fu;
  uint32_t b5 = c & 0x1fu;
  uint32_t r = (r5 << 3) | (r5 >> 2);
  uint32_t g = (g6 << 2) | (g6 >> 4);
  uint32_t b = (b5 << 3) | (b5 >> 2);
  return r | (g << 8) | (b << 16) | 0xff000000u;
}

static uint32_t dxt1_lerp_rgba(uint32_t c0, uint32_t c1, uint32_t w0, uint32_t w1, uint32_t div) {
  uint32_t r = ((c0 & 0xffu) * w0 + (c1 & 0xffu) * w1) / div;
  uint32_t g = (((c0 >> 8) & 0xffu) * w0 + ((c1 >> 8) & 0xffu) * w1) / div;
  uint32_t b = (((c0 >> 16) & 0xffu) * w0 + ((c1 >> 16) & 0xffu) * w1) / div;
  return r | (g << 8) | (b << 16) | 0xff000000u;
}

static int32_t gva_read_bytes_checked(uint64_t va, uint8_t *dst, int32_t len) {
  int32_t rem = len;
  uint64_t cur = va;
  int32_t pos = 0;
  while (rem > 0) {
    uint64_t off = 0;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    for (int32_t i = 0; i < n; i++) dst[pos + i] = (uint8_t)kwfex_back_load_u8(off + (uint64_t)(uint32_t)i);
    cur += (uint64_t)(uint32_t)n;
    pos += n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t gva_write_bytes_checked(uint64_t va, const uint8_t *src, int32_t len) {
  int32_t rem = len;
  uint64_t cur = va;
  int32_t pos = 0;
  while (rem > 0) {
    uint64_t off = 0;
    int32_t n = kwfex_raw_page_slice_write_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    for (int32_t i = 0; i < n; i++) kwfex_back_store_u8(off + (uint64_t)(uint32_t)i, src[pos + i]);
    cur += (uint64_t)(uint32_t)n;
    pos += n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t dxt_emit_4px_row(uint64_t d_row, uint64_t d_off, int32_t d_avail,
                                const uint32_t pal[4], uint32_t row_bits,
                                int32_t use_v128) {
  _Alignas(16) uint32_t px[4];
  px[0] = pal[row_bits & 3u];
  px[1] = pal[(row_bits >> 2) & 3u];
  px[2] = pal[(row_bits >> 4) & 3u];
  px[3] = pal[(row_bits >> 6) & 3u];
  if (d_avail >= 16) {
    if (use_v128) {
      kwfex_back_store_v128(d_off, wasm_v128_load(px));
    } else {
      for (int32_t p = 0; p < 4; p++) kwfex_back_store_u32(d_off + (uint64_t)(uint32_t)(p * 4), px[p]);
    }
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(d_row, (const uint8_t *)px, 16);
}

int32_t portable_dxt1_decode_rgba8888_guestva(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int32_t blocks_x, int32_t blocks_y) {
  if (blocks_x < 0 || blocks_y < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (blocks_x == 0 || blocks_y == 0) return KWFEX_GVA_ST_OK;
  if (blocks_x > 0x07ffffff || blocks_y > 0x07ffffff) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t nblk = (uint64_t)(uint32_t)blocks_x * (uint64_t)(uint32_t)blocks_y;
  int32_t row_bytes = blocks_x * 16;
  int32_t pf = kwfex_gva_preflight_rect_write(dst_va, dst_stride, row_bytes, blocks_y * 4);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, nblk * 8u);
  if (pf != 0) return pf;

  uint64_t s_cur = src_va, s_off = 0;
  int32_t s_rem = 0, s_total = (int32_t)(nblk * 8u);
  for (int32_t by = 0; by < blocks_y; by++) {
    uint64_t row_base = dst_va + (uint64_t)((int64_t)(by * 4) * dst_stride);
    /* Hoist 4 destination row write spans across the entire block-row! */
    uint64_t d_va[4], d_off[4] = { 0, 0, 0, 0 };
    int32_t d_rem[4] = { 0, 0, 0, 0 }, d_tot[4];
    for (int32_t py = 0; py < 4; py++) {
      d_va[py] = row_base + (uint64_t)((int64_t)py * dst_stride);
      d_tot[py] = row_bytes;
    }
    for (int32_t bx = 0; bx < blocks_x; bx++) {
      if (s_rem < 8) {
        int32_t ask = s_total < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? s_total : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
        int32_t ns = kwfex_raw_page_slice_read_span(s_cur, ask, &s_off);
        if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        s_rem = ns;
      }
      uint32_t c0, c1, bits;
      if (s_rem >= 8) {
        c0 = kwfex_back_load_u16(s_off);
        c1 = kwfex_back_load_u16(s_off + 2u);
        bits = kwfex_back_load_u32(s_off + 4u);
        s_off += 8u;
        s_rem -= 8;
      } else {
        uint8_t blk[8];
        int32_t rc = gva_read_bytes_checked(s_cur, blk, 8);
        if (rc != 0) return rc;
        c0 = (uint32_t)blk[0] | ((uint32_t)blk[1] << 8);
        c1 = (uint32_t)blk[2] | ((uint32_t)blk[3] << 8);
        bits = (uint32_t)blk[4] | ((uint32_t)blk[5] << 8) |
               ((uint32_t)blk[6] << 16) | ((uint32_t)blk[7] << 24);
        s_rem = 0;
      }
      s_cur += 8u;
      s_total -= 8;

      uint32_t pal[4];
      pal[0] = dxt1_rgb565_to_rgba(c0);
      pal[1] = dxt1_rgb565_to_rgba(c1);
      if (c0 > c1) {
        pal[2] = dxt1_lerp_rgba(pal[0], pal[1], 2u, 1u, 3u);
        pal[3] = dxt1_lerp_rgba(pal[0], pal[1], 1u, 2u, 3u);
      } else {
        pal[2] = dxt1_lerp_rgba(pal[0], pal[1], 1u, 1u, 2u);
        pal[3] = 0u;
      }
      for (int32_t py = 0; py < 4; py++) {
        if (d_rem[py] < 16) {
          int32_t ask = d_tot[py] < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? d_tot[py] : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
          int32_t nd = kwfex_raw_page_slice_write_span(d_va[py], ask, &d_off[py]);
          if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
          d_rem[py] = nd;
        }
        int32_t rc = dxt_emit_4px_row(d_va[py], d_off[py], d_rem[py], pal, bits & 0xffu, 1);
        if (rc != 0) return rc;
        bits >>= 8;
        d_va[py] += 16u;
        d_off[py] += 16u;
        d_rem[py] = d_rem[py] >= 16 ? d_rem[py] - 16 : 0;
        d_tot[py] -= 16;
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t pcm_sat_s16(float x) {
  if (x != x) return 0; /* NaN -> 0 matching i32x4.trunc_sat_f32x4_s */
  int32_t q;
  if (x >= 2147483647.0f) q = 2147483647;
  else if (x <= -2147483648.0f) q = (-2147483647 - 1);
  else q = (int32_t)x;
  if (q > 32767) return 32767;
  if (q < -32768) return -32768;
  return q;
}

int32_t portable_pcm_mix_f32_to_s16_guestva(
    uint64_t dst_i16_va, uint64_t s0_f32_va, uint64_t s1_f32_va,
    int32_t sample_count, float gain0, float gain1, int32_t use_v128) {
  if (sample_count < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (sample_count == 0) return KWFEX_GVA_ST_OK;
  if (sample_count > 0x0fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(dst_i16_va, (uint64_t)(uint32_t)sample_count * 2u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(s0_f32_va, (uint64_t)(uint32_t)sample_count * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(s1_f32_va, (uint64_t)(uint32_t)sample_count * 4u);
  if (pf != 0) return pf;

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_i16_va, sample_count * 2, s0_f32_va, sample_count * 4);
  uint64_t s1_cur = s1_f32_va, s1_off = 0;
  int32_t s1_rem = 0, s1_total = sample_count * 4;
  int32_t rem = sample_count;
  v128_t g0v = wasm_f32x4_splat(gain0);
  v128_t g1v = wasm_f32x4_splat(gain1);
  v128_t scale = wasm_f32x4_splat(32767.0f);

  while (rem > 0) {
    if (use_v128 && rem >= 8) {
      int32_t ec = kwfex_gva_dual_cursor_ensure(&dc, 16, 32);
      if (ec != 0) return ec;
      if (s1_rem < 32) {
        int32_t ask = s1_total < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? s1_total : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
        int32_t ns = kwfex_raw_page_slice_read_span(s1_cur, ask, &s1_off);
        if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        s1_rem = ns;
      }
      if (s1_rem >= 32) {
        v128_t a0 = kwfex_back_load_v128(dc.src_off);
        v128_t b0 = kwfex_back_load_v128(s1_off);
        v128_t a1 = kwfex_back_load_v128(dc.src_off + 16u);
        v128_t b1 = kwfex_back_load_v128(s1_off + 16u);
        v128_t m0 = wasm_f32x4_mul(wasm_f32x4_add(wasm_f32x4_mul(a0, g0v), wasm_f32x4_mul(b0, g1v)), scale);
        v128_t m1 = wasm_f32x4_mul(wasm_f32x4_add(wasm_f32x4_mul(a1, g0v), wasm_f32x4_mul(b1, g1v)), scale);
        v128_t q0 = wasm_i32x4_trunc_sat_f32x4(m0);
        v128_t q1 = wasm_i32x4_trunc_sat_f32x4(m1);
        kwfex_back_store_v128(dc.dst_off, wasm_i16x8_narrow_i32x4(q0, q1));
        kwfex_gva_dual_cursor_advance(&dc, 16, 32);
        s1_cur += 32u;
        s1_off += 32u;
        s1_rem -= 32;
        s1_total -= 32;
        rem -= 8;
        continue;
      }
    }
    /* Scalar / cross-page tail (1 sample: 4 B + 4 B -> 2 B). */
    union { uint32_t u; float f; } u0, u1;
    uint8_t b0[4], b1[4];
    int32_t rc = gva_read_bytes_checked(dc.src_va, b0, 4);
    if (rc != 0) return rc;
    rc = gva_read_bytes_checked(s1_cur, b1, 4);
    if (rc != 0) return rc;
    u0.u = (uint32_t)b0[0] | ((uint32_t)b0[1] << 8) | ((uint32_t)b0[2] << 16) | ((uint32_t)b0[3] << 24);
    u1.u = (uint32_t)b1[0] | ((uint32_t)b1[1] << 8) | ((uint32_t)b1[2] << 16) | ((uint32_t)b1[3] << 24);
    int32_t q = pcm_sat_s16((u0.f * gain0 + u1.f * gain1) * 32767.0f);
    uint8_t bo[2] = { (uint8_t)(q & 0xff), (uint8_t)((q >> 8) & 0xff) };
    rc = gva_write_bytes_checked(dc.dst_va, bo, 2);
    if (rc != 0) return rc;
    dc.dst_va += 2u; dc.src_va += 4u;
    dc.dst_total_rem -= 2; dc.src_total_rem -= 4;
    dc.dst_rem = 0; dc.src_rem = 0; dc.overlap_checked = 0;
    s1_cur += 4u; s1_rem = 0; s1_total -= 4;
    rem -= 1;
  }
  return KWFEX_GVA_ST_OK;
}

_Alignas(16) static const int32_t kIdctQ10[64] = {
   724,   724,   724,   724,   724,   724,   724,   724,
  1004,   851,   569,   200,  -200,  -569,  -851, -1004,
   946,   392,  -392,  -946,  -946,  -392,   392,   946,
   851,  -200, -1004,  -569,   569,  1004,   200,  -851,
   724,  -724,  -724,   724,   724,  -724,  -724,   724,
   569, -1004,   200,   851,  -851,  -200,  1004,  -569,
   392,  -946,   946,  -392,  -392,   946,  -946,   392,
   200,  -569,   851, -1004,  1004,  -851,   569,  -200,
};

int32_t portable_idct8x8_block_guestva(
    uint64_t dst_i16_va, uint64_t src_i16_va, int32_t num_blocks) {
  if (num_blocks < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (num_blocks == 0) return KWFEX_GVA_ST_OK;
  if (num_blocks > 0x00ffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t total_bytes = num_blocks * 128;
  int32_t pf = kwfex_raw_preflight_write_span(dst_i16_va, (uint64_t)(uint32_t)total_bytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_i16_va, (uint64_t)(uint32_t)total_bytes);
  if (pf != 0) return pf;

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_i16_va, total_bytes, src_i16_va, total_bytes);
  _Alignas(16) int16_t in_blk[64];
  _Alignas(16) int32_t tmp[64];
  _Alignas(16) int16_t out_blk[64];
  v128_t c512 = wasm_i32x4_splat(512);
  v128_t c2048 = wasm_i32x4_splat(2048);
  v128_t c128 = wasm_i32x4_splat(128);
  v128_t c0 = wasm_i32x4_splat(0);
  v128_t c255 = wasm_i32x4_splat(255);

  for (int32_t b = 0; b < num_blocks; b++) {
    int32_t ec = kwfex_gva_dual_cursor_ensure(&dc, 128, 128);
    int32_t direct = (ec == 0 && dc.dst_rem >= 128 && dc.src_rem >= 128);
    if (direct) {
      for (int32_t k = 0; k < 128; k += 16) {
        wasm_v128_store((uint8_t *)in_blk + k, kwfex_back_load_v128(dc.src_off + (uint64_t)(uint32_t)k));
      }
    } else {
      int32_t rc = gva_read_bytes_checked(dc.src_va, (uint8_t *)in_blk, 128);
      if (rc != 0) return rc;
    }
    /* Pass 1: rows via pure SIMD128 i32x4 (zero extract/replace_lane). */
    for (int32_t y = 0; y < 8; y++) {
      v128_t s_lo = c0;
      v128_t s_hi = c0;
      for (int32_t u = 0; u < 8; u++) {
        v128_t cu = wasm_i32x4_splat((int32_t)in_blk[y * 8 + u]);
        s_lo = wasm_i32x4_add(s_lo, wasm_i32x4_mul(cu, wasm_v128_load(&kIdctQ10[u * 8])));
        s_hi = wasm_i32x4_add(s_hi, wasm_i32x4_mul(cu, wasm_v128_load(&kIdctQ10[u * 8 + 4])));
      }
      wasm_v128_store(&tmp[y * 8], wasm_i32x4_shr(wasm_i32x4_add(s_lo, c512), 10));
      wasm_v128_store(&tmp[y * 8 + 4], wasm_i32x4_shr(wasm_i32x4_add(s_hi, c512), 10));
    }
    /* Pass 2: columns via pure SIMD128 i32x4 -> i16x8 narrow -> v128.store. */
    for (int32_t y = 0; y < 8; y++) {
      v128_t s_lo = c0;
      v128_t s_hi = c0;
      for (int32_t v = 0; v < 8; v++) {
        v128_t kv = wasm_i32x4_splat(kIdctQ10[v * 8 + y]);
        s_lo = wasm_i32x4_add(s_lo, wasm_i32x4_mul(wasm_v128_load(&tmp[v * 8]), kv));
        s_hi = wasm_i32x4_add(s_hi, wasm_i32x4_mul(wasm_v128_load(&tmp[v * 8 + 4]), kv));
      }
      v128_t vl = wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(s_lo, c2048), 12), c128);
      v128_t vh = wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(s_hi, c2048), 12), c128);
      vl = wasm_i32x4_min(wasm_i32x4_max(vl, c0), c255);
      vh = wasm_i32x4_min(wasm_i32x4_max(vh, c0), c255);
      v128_t row16 = wasm_i16x8_narrow_i32x4(vl, vh);
      if (direct) {
        kwfex_back_store_v128(dc.dst_off + (uint64_t)(uint32_t)(y * 16), row16);
      } else {
        wasm_v128_store(&out_blk[y * 8], row16);
      }
    }
    if (direct) {
      kwfex_gva_dual_cursor_advance(&dc, 128, 128);
    } else {
      int32_t rc = gva_write_bytes_checked(dc.dst_va, (const uint8_t *)out_blk, 128);
      if (rc != 0) return rc;
      dc.dst_va += 128u;
      dc.src_va += 128u;
      dc.dst_total_rem -= 128;
      dc.src_total_rem -= 128;
      dc.dst_rem = 0; dc.src_rem = 0; dc.overlap_checked = 0;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Game-Asset / Archive Library Workloads (Z3_REAL_LIBS_SUITE 8 -> 10):
 *   9. BC3/DXT5 S3TC 4x4 block texture decoder (8-level + 6-level alpha + RGB)
 *  10. RFC 1951 Fixed-Huffman (BTYPE=01) + Stored (BTYPE=00) DEFLATE inflate
 * ============================================================================ */
int32_t portable_bc3_dxt5_decode_rgba8888_guestva(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int32_t blocks_x, int32_t blocks_y) {
  if (blocks_x < 0 || blocks_y < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (blocks_x == 0 || blocks_y == 0) return KWFEX_GVA_ST_OK;
  if (blocks_x > 0x07ffffff || blocks_y > 0x07ffffff) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t nblk = (uint64_t)(uint32_t)blocks_x * (uint64_t)(uint32_t)blocks_y;
  int32_t row_bytes = blocks_x * 16;
  int32_t pf = kwfex_gva_preflight_rect_write(dst_va, dst_stride, row_bytes, blocks_y * 4);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, nblk * 16u);
  if (pf != 0) return pf;

  uint64_t s_cur = src_va, s_off = 0;
  int32_t s_rem = 0, s_total = (int32_t)(nblk * 16u);
  int32_t use_d_sc = dst_stride > 0;
  kwfex_gva_surf2d_cache_t d_sc;
  if (use_d_sc) {
    kwfex_gva_surf2d_cache_init(&d_sc, dst_va + (uint64_t)((int64_t)(blocks_y * 4) * dst_stride));
  }
  for (int32_t by = 0; by < blocks_y; by++) {
    uint64_t row_base = dst_va + (uint64_t)((int64_t)(by * 4) * dst_stride);
    uint64_t d_va[4], d_off[4] = { 0, 0, 0, 0 };
    int32_t d_rem[4] = { 0, 0, 0, 0 }, d_tot[4];
    for (int32_t py = 0; py < 4; py++) {
      d_va[py] = row_base + (uint64_t)((int64_t)py * dst_stride);
      d_tot[py] = row_bytes;
    }
    for (int32_t bx = 0; bx < blocks_x; bx++) {
      if (s_rem < 16) {
        int32_t ask = s_total < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? s_total : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
        int32_t ns = kwfex_raw_page_slice_read_span(s_cur, ask, &s_off);
        if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        s_rem = ns;
      }
      uint8_t blk[16];
      if (s_rem >= 16) {
        v128_t bv = kwfex_back_load_v128(s_off);
        wasm_v128_store(blk, bv);
        s_off += 16u;
        s_rem -= 16;
      } else {
        int32_t rc = gva_read_bytes_checked(s_cur, blk, 16);
        if (rc != 0) return rc;
        s_rem = 0;
      }
      s_cur += 16u;
      s_total -= 16;

      uint32_t a0 = blk[0], a1 = blk[1];
      uint32_t ap[8];
      ap[0] = a0; ap[1] = a1;
      if (a0 > a1) {
        for (uint32_t i = 2u; i < 8u; i++) ap[i] = ((8u - i) * a0 + (i - 1u) * a1) / 7u;
      } else {
        for (uint32_t i = 2u; i < 6u; i++) ap[i] = ((6u - i) * a0 + (i - 1u) * a1) / 5u;
        ap[6] = 0u; ap[7] = 255u;
      }
      uint64_t abits = (uint64_t)blk[2] | ((uint64_t)blk[3] << 8) | ((uint64_t)blk[4] << 16) |
                       ((uint64_t)blk[5] << 24) | ((uint64_t)blk[6] << 32) | ((uint64_t)blk[7] << 40);
      uint32_t c0 = (uint32_t)blk[8] | ((uint32_t)blk[9] << 8);
      uint32_t c1 = (uint32_t)blk[10] | ((uint32_t)blk[11] << 8);
      uint32_t cbits = (uint32_t)blk[12] | ((uint32_t)blk[13] << 8) |
                       ((uint32_t)blk[14] << 16) | ((uint32_t)blk[15] << 24);
      uint32_t cp[4];
      cp[0] = dxt1_rgb565_to_rgba(c0) & 0x00ffffffu;
      cp[1] = dxt1_rgb565_to_rgba(c1) & 0x00ffffffu;
      cp[2] = dxt1_lerp_rgba(cp[0], cp[1], 2u, 1u, 3u) & 0x00ffffffu;
      cp[3] = dxt1_lerp_rgba(cp[0], cp[1], 1u, 2u, 3u) & 0x00ffffffu;

      for (int32_t py = 0; py < 4; py++) {
        _Alignas(16) uint32_t px[4];
        for (int32_t p = 0; p < 4; p++) {
          px[p] = cp[cbits & 3u] | (ap[(uint32_t)(abits & 7u)] << 24);
          cbits >>= 2;
          abits >>= 3;
        }
        if (use_d_sc) {
          uint64_t doff = 0u;
          if (kwfex_gva_surf2d_cache_write(&d_sc, d_va[py], 16, &doff) == 16) {
            kwfex_back_store_v128(doff, wasm_v128_load(px));
          } else {
            int32_t rc = gva_write_bytes_checked(d_va[py], (const uint8_t *)px, 16);
            if (rc != 0) return rc;
          }
          d_va[py] += 16u;
          d_tot[py] -= 16;
          continue;
        }
        if (d_rem[py] < 16) {
          int32_t ask = d_tot[py] < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? d_tot[py] : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
          int32_t nd = kwfex_raw_page_slice_write_span(d_va[py], ask, &d_off[py]);
          if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
          d_rem[py] = nd;
        }
        if (d_rem[py] >= 16) {
          kwfex_back_store_v128(d_off[py], wasm_v128_load(px));
        } else {
          int32_t rc = gva_write_bytes_checked(d_va[py], (const uint8_t *)px, 16);
          if (rc != 0) return rc;
        }
        d_va[py] += 16u;
        d_off[py] += 16u;
        d_rem[py] = d_rem[py] >= 16 ? d_rem[py] - 16 : 0;
        d_tot[py] -= 16;
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

typedef struct {
  uint64_t cur;
  uint64_t off;
  int32_t rem;
  int32_t tot;
  uint32_t bbuf;
  int32_t bcnt;
} lz_bit_reader_t;

static int32_t lz_read_byte(lz_bit_reader_t *br, uint32_t *out_b) {
  if (br->tot <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (br->rem <= 0) {
    int32_t ask = br->tot < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? br->tot : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
    int32_t ns = kwfex_raw_page_slice_read_span(br->cur, ask, &br->off);
    if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    br->rem = ns;
  }
  *out_b = kwfex_back_load_u8(br->off);
  br->off += 1u;
  br->cur += 1u;
  br->rem -= 1;
  br->tot -= 1;
  return KWFEX_GVA_ST_OK;
}

static int32_t lz_get_bit(lz_bit_reader_t *br, uint32_t *out_bit) {
  if (br->bcnt == 0) {
    uint32_t b = 0u;
    int32_t rc = lz_read_byte(br, &b);
    if (rc != 0) return rc;
    br->bbuf = b;
    br->bcnt = 8;
  }
  *out_bit = br->bbuf & 1u;
  br->bbuf >>= 1;
  br->bcnt -= 1;
  return KWFEX_GVA_ST_OK;
}

static int32_t lz_get_bits_lsb(lz_bit_reader_t *br, int32_t n, uint32_t *out_val) {
  uint32_t v = 0u;
  for (int32_t i = 0; i < n; i++) {
    uint32_t bit = 0u;
    int32_t rc = lz_get_bit(br, &bit);
    if (rc != 0) return rc;
    v |= (bit << (uint32_t)i);
  }
  *out_val = v;
  return KWFEX_GVA_ST_OK;
}

static int32_t lz_decode_fixed_sym(lz_bit_reader_t *br, uint32_t *out_sym) {
  uint32_t code = 0u;
  for (int32_t len = 1; len <= 9; len++) {
    uint32_t bit = 0u;
    int32_t rc = lz_get_bit(br, &bit);
    if (rc != 0) return rc;
    code = (code << 1) | bit;
    if (len == 7 && code <= 23u) { *out_sym = 256u + code; return KWFEX_GVA_ST_OK; }
    if (len == 8) {
      if (code >= 48u && code <= 191u) { *out_sym = code - 48u; return KWFEX_GVA_ST_OK; }
      if (code >= 192u && code <= 199u) { *out_sym = 280u + (code - 192u); return KWFEX_GVA_ST_OK; }
    }
    if (len == 9 && code >= 400u && code <= 511u) { *out_sym = 144u + (code - 400u); return KWFEX_GVA_ST_OK; }
  }
  return -KWFEX_GVA_ST_OVERFLOW;
}

int32_t portable_lz77_inflate_fixed_guestva(
    uint64_t dst_va, int32_t dst_cap,
    uint64_t src_va, int32_t src_len,
    int32_t *out_len) {
  if (dst_cap < 0 || src_len < 0 || out_len == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (dst_cap > 0) {
    int32_t pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap);
    if (pf != 0) return pf;
  }
  if (src_len > 0) {
    int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len);
    if (pf != 0) return pf;
  }
  static const uint16_t kLenBase[29] = {
    3,4,5,6,7,8,9,10, 11,13,15,17, 19,23,27,31, 35,43,51,59, 67,83,99,115, 131,163,195,227, 258
  };
  static const uint8_t kLenExtra[29] = {
    0,0,0,0,0,0,0,0, 1,1,1,1, 2,2,2,2, 3,3,3,3, 4,4,4,4, 5,5,5,5, 0
  };
  static const uint16_t kDistBase[30] = {
    1,2,3,4, 5,7,9,13, 17,25,33,49, 65,97,129,193, 257,385,513,769,
    1025,1537,2049,3073, 4097,6145,8193,12289, 16385,24577
  };
  static const uint8_t kDistExtra[30] = {
    0,0,0,0, 1,1,2,2, 3,3,4,4, 5,5,6,6, 7,7,8,8, 9,9,10,10, 11,11,12,12, 13,13
  };

  lz_bit_reader_t br = { src_va, 0, 0, src_len, 0u, 0 };
  uint64_t d_cur = dst_va, d_off = 0;
  int32_t d_rem = 0, d_used = 0, out_pos = 0;
  uint32_t bfinal = 0u;
  do {
    uint32_t btype = 0u;
    int32_t rc = lz_get_bit(&br, &bfinal);
    if (rc != 0) return rc;
    rc = lz_get_bits_lsb(&br, 2, &btype);
    if (rc != 0) return rc;
    if (btype == 0u) {
      br.bbuf = 0u; br.bcnt = 0;
      uint32_t lo = 0u, hi = 0u, nlo = 0u, nhi = 0u;
      if ((rc = lz_read_byte(&br, &lo)) != 0 || (rc = lz_read_byte(&br, &hi)) != 0 ||
          (rc = lz_read_byte(&br, &nlo)) != 0 || (rc = lz_read_byte(&br, &nhi)) != 0) return rc;
      uint32_t slen = lo | (hi << 8);
      uint32_t nlen = nlo | (nhi << 8);
      if ((slen ^ nlen) != 0xffffu || out_pos + (int32_t)slen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (uint32_t i = 0u; i < slen; i++) {
        uint32_t b = 0u;
        if ((rc = lz_read_byte(&br, &b)) != 0) return rc;
        if (d_rem <= 0) {
          int32_t ask = (dst_cap - out_pos) < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? (dst_cap - out_pos) : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
          int32_t nd = kwfex_raw_page_slice_write_span(d_cur, ask, &d_off);
          if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
          d_rem = nd; d_used = 0;
        }
        kwfex_back_store_u8(d_off, b);
        d_off += 1u; d_cur += 1u; d_rem -= 1; d_used += 1; out_pos += 1;
      }
    } else if (btype == 1u) {
      for (;;) {
        uint32_t sym = 0u;
        if ((rc = lz_decode_fixed_sym(&br, &sym)) != 0) return rc;
        if (sym < 256u) {
          if (out_pos >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
          if (d_rem <= 0) {
            int32_t ask = (dst_cap - out_pos) < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? (dst_cap - out_pos) : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
            int32_t nd = kwfex_raw_page_slice_write_span(d_cur, ask, &d_off);
            if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
            d_rem = nd; d_used = 0;
          }
          kwfex_back_store_u8(d_off, sym);
          d_off += 1u; d_cur += 1u; d_rem -= 1; d_used += 1; out_pos += 1;
        } else if (sym == 256u) {
          break;
        } else {
          uint32_t lidx = sym - 257u;
          if (lidx >= 29u) return -KWFEX_GVA_ST_OVERFLOW;
          uint32_t lextra = 0u, dcode = 0u, dextra = 0u;
          if ((rc = lz_get_bits_lsb(&br, kLenExtra[lidx], &lextra)) != 0) return rc;
          int32_t mlen = (int32_t)kLenBase[lidx] + (int32_t)lextra;
          for (int32_t i = 0; i < 5; i++) {
            uint32_t bit = 0u;
            if ((rc = lz_get_bit(&br, &bit)) != 0) return rc;
            dcode = (dcode << 1) | bit;
          }
          if (dcode >= 30u) return -KWFEX_GVA_ST_OVERFLOW;
          if ((rc = lz_get_bits_lsb(&br, kDistExtra[dcode], &dextra)) != 0) return rc;
          int32_t dist = (int32_t)kDistBase[dcode] + (int32_t)dextra;
          if (dist <= 0 || dist > out_pos || out_pos + mlen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
          if (d_rem >= mlen && dist <= d_used) {
            uint64_t ud = (uint64_t)(uint32_t)dist;
            for (int32_t i = 0; i < mlen; i++) {
              uint32_t b = kwfex_back_load_u8(d_off - ud);
              kwfex_back_store_u8(d_off, b);
              d_off += 1u; d_cur += 1u; d_rem -= 1; d_used += 1; out_pos += 1;
            }
          } else {
            for (int32_t i = 0; i < mlen; i++) {
              uint8_t b = 0u;
              if ((rc = gva_read_bytes_checked(d_cur - (uint64_t)(uint32_t)dist, &b, 1)) != 0) return rc;
              if (d_rem <= 0) {
                int32_t ask = (dst_cap - out_pos) < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? (dst_cap - out_pos) : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
                int32_t nd = kwfex_raw_page_slice_write_span(d_cur, ask, &d_off);
                if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
                d_rem = nd; d_used = 0;
              }
              kwfex_back_store_u8(d_off, b);
              d_off += 1u; d_cur += 1u; d_rem -= 1; d_used += 1; out_pos += 1;
            }
          }
        }
      }
    } else {
      return -KWFEX_GVA_ST_OVERFLOW;
    }
  } while (!bfinal);
  *out_len = out_pos;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Win32/Wine RtlUnicodeToUTF8N (UTF-16LE -> UTF-8, pure SIMD128 ASCII fast lane)
 * + Zero-Copy Game-Asset 3-Stage Fused Pipeline (lz77 -> bc3 -> src_over):
 *   - Strictly zero extract_lane / replace_lane in SIMD paths.
 *   - Strictly zero GuestVA intermediate buffers in fused pipeline (private
 *     mem0 L1 scratch holds decoded BC3 + 1 block-row RGBA strip).
 *   - Atomic Phase-1 preflight (dummy_writes=0, bytes_mutated=0 on fault).
 * ============================================================================ */
static int32_t utf8_emit_byte(uint64_t *d_cur, uint64_t *d_off, int32_t *d_rem,
                              int32_t *d_pos, int32_t dst_cap, uint32_t b) {
  if (*d_pos >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
  if (*d_rem <= 0) {
    int32_t ask = (dst_cap - *d_pos) < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? (dst_cap - *d_pos) : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
    int32_t nd = kwfex_raw_page_slice_write_span(*d_cur, ask, d_off);
    if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
    *d_rem = nd;
  }
  kwfex_back_store_u8(*d_off, b & 0xffu);
  *d_off += 1u; *d_cur += 1u; *d_rem -= 1; *d_pos += 1;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_utf16le_to_utf8_v128_guestva(
    uint64_t dst_va, int32_t dst_cap,
    uint64_t src_va, int32_t utf16_units,
    int32_t *out_written) {
  if (dst_cap < 0 || utf16_units < 0 || out_written == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (utf16_units > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (dst_cap > 0) {
    int32_t pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap);
    if (pf != 0) return pf;
  }
  if (utf16_units > 0) {
    int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)utf16_units * 2u);
    if (pf != 0) return pf;
  }

  uint64_t s_cur = src_va, s_off = 0, d_cur = dst_va, d_off = 0;
  int32_t s_rem = 0, d_rem = 0, s_idx = 0, d_pos = 0;
  v128_t non_ascii_mask = wasm_i16x8_splat((int16_t)0xff80u);

  while (s_idx < utf16_units) {
    int32_t s_left_bytes = (utf16_units - s_idx) * 2;
    if (s_rem < 2) {
      int32_t ask = s_left_bytes < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? s_left_bytes : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
      int32_t ns = kwfex_raw_page_slice_read_span(s_cur, ask, &s_off);
      if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      s_rem = ns;
    }
    if (s_idx + 16 <= utf16_units && d_pos + 16 <= dst_cap && s_rem >= 32) {
      if (d_rem < 16) {
        int32_t ask = (dst_cap - d_pos) < KWFEX_GVA_DUAL_CURSOR_MAX_SPAN ? (dst_cap - d_pos) : KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
        int32_t nd = kwfex_raw_page_slice_write_span(d_cur, ask, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        d_rem = nd;
      }
      if (d_rem >= 16) {
        v128_t u0 = kwfex_back_load_v128(s_off);
        v128_t u1 = kwfex_back_load_v128(s_off + 16u);
        if (!wasm_v128_any_true(wasm_v128_and(wasm_v128_or(u0, u1), non_ascii_mask))) {
          kwfex_back_store_v128(d_off, wasm_u8x16_narrow_i16x8(u0, u1));
          s_off += 32u; s_cur += 32u; s_rem -= 32; s_idx += 16;
          d_off += 16u; d_cur += 16u; d_rem -= 16; d_pos += 16;
          continue;
        }
      }
    }
    uint32_t u = 0u;
    if (s_rem >= 2) {
      u = kwfex_back_load_u16(s_off);
      s_off += 2u; s_rem -= 2;
    } else {
      uint8_t b2[2];
      int32_t rc = gva_read_bytes_checked(s_cur, b2, 2);
      if (rc != 0) return rc;
      u = (uint32_t)b2[0] | ((uint32_t)b2[1] << 8);
      s_rem = 0;
    }
    s_cur += 2u; s_idx += 1;

    uint32_t cp = u;
    if (u >= 0xd800u && u <= 0xdbffu) {
      if (s_idx < utf16_units) {
        uint32_t lo = 0u;
        uint8_t b2[2];
        int32_t rc = gva_read_bytes_checked(s_cur, b2, 2);
        if (rc != 0) return rc;
        lo = (uint32_t)b2[0] | ((uint32_t)b2[1] << 8);
        if (lo >= 0xdc00u && lo <= 0xdfffu) {
          cp = 0x10000u + (((u - 0xd800u) << 10) | (lo - 0xdc00u));
          s_cur += 2u; s_idx += 1;
          s_off += 2u;
          s_rem = s_rem >= 2 ? s_rem - 2 : 0;
        } else {
          cp = 0xfffdu;
        }
      } else {
        cp = 0xfffdu;
      }
    } else if (u >= 0xdc00u && u <= 0xdfffu) {
      cp = 0xfffdu;
    }

    int32_t rc = 0;
    if (cp < 0x80u) {
      rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, cp);
    } else if (cp < 0x800u) {
      rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, 0xc0u | (cp >> 6));
      if (rc == 0) rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, 0x80u | (cp & 0x3fu));
    } else if (cp < 0x10000u) {
      rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, 0xe0u | (cp >> 12));
      if (rc == 0) rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, 0x80u | ((cp >> 6) & 0x3fu));
      if (rc == 0) rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, 0x80u | (cp & 0x3fu));
    } else {
      rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, 0xf0u | (cp >> 18));
      if (rc == 0) rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, 0x80u | ((cp >> 12) & 0x3fu));
      if (rc == 0) rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, 0x80u | ((cp >> 6) & 0x3fu));
      if (rc == 0) rc = utf8_emit_byte(&d_cur, &d_off, &d_rem, &d_pos, dst_cap, 0x80u | (cp & 0x3fu));
    }
    if (rc != 0) return rc;
  }
  *out_written = d_pos;
  return KWFEX_GVA_ST_OK;
}

static _Alignas(16) uint8_t g_asset_bc3_l1[65536];
static _Alignas(16) uint32_t g_asset_row_l1[4 * 256];

static int32_t lz_inflate_to_priv(uint8_t *dst, int32_t dst_cap,
                                  uint64_t src_va, int32_t src_len,
                                  int32_t *out_len) {
  static const uint16_t kLenBase[29] = {
    3,4,5,6,7,8,9,10, 11,13,15,17, 19,23,27,31, 35,43,51,59, 67,83,99,115, 131,163,195,227, 258
  };
  static const uint8_t kLenExtra[29] = {
    0,0,0,0,0,0,0,0, 1,1,1,1, 2,2,2,2, 3,3,3,3, 4,4,4,4, 5,5,5,5, 0
  };
  static const uint16_t kDistBase[30] = {
    1,2,3,4, 5,7,9,13, 17,25,33,49, 65,97,129,193, 257,385,513,769,
    1025,1537,2049,3073, 4097,6145,8193,12289, 16385,24577
  };
  static const uint8_t kDistExtra[30] = {
    0,0,0,0, 1,1,2,2, 3,3,4,4, 5,5,6,6, 7,7,8,8, 9,9,10,10, 11,11,12,12, 13,13
  };
  lz_bit_reader_t br = { src_va, 0, 0, src_len, 0u, 0 };
  int32_t out_pos = 0;
  uint32_t bfinal = 0u;
  do {
    uint32_t btype = 0u;
    int32_t rc = lz_get_bit(&br, &bfinal);
    if (rc != 0) return rc;
    rc = lz_get_bits_lsb(&br, 2, &btype);
    if (rc != 0) return rc;
    if (btype == 0u) {
      br.bbuf = 0u; br.bcnt = 0;
      uint32_t lo = 0u, hi = 0u, nlo = 0u, nhi = 0u;
      if ((rc = lz_read_byte(&br, &lo)) != 0 || (rc = lz_read_byte(&br, &hi)) != 0 ||
          (rc = lz_read_byte(&br, &nlo)) != 0 || (rc = lz_read_byte(&br, &nhi)) != 0) return rc;
      uint32_t slen = lo | (hi << 8);
      if ((slen ^ (nlo | (nhi << 8))) != 0xffffu || out_pos + (int32_t)slen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (uint32_t i = 0u; i < slen; i++) {
        uint32_t b = 0u;
        if ((rc = lz_read_byte(&br, &b)) != 0) return rc;
        dst[out_pos++] = (uint8_t)b;
      }
    } else if (btype == 1u) {
      for (;;) {
        uint32_t sym = 0u;
        if ((rc = lz_decode_fixed_sym(&br, &sym)) != 0) return rc;
        if (sym < 256u) {
          if (out_pos >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
          dst[out_pos++] = (uint8_t)sym;
        } else if (sym == 256u) {
          break;
        } else {
          uint32_t lidx = sym - 257u;
          if (lidx >= 29u) return -KWFEX_GVA_ST_OVERFLOW;
          uint32_t lextra = 0u, dcode = 0u, dextra = 0u;
          if ((rc = lz_get_bits_lsb(&br, kLenExtra[lidx], &lextra)) != 0) return rc;
          int32_t mlen = (int32_t)kLenBase[lidx] + (int32_t)lextra;
          for (int32_t i = 0; i < 5; i++) {
            uint32_t bit = 0u;
            if ((rc = lz_get_bit(&br, &bit)) != 0) return rc;
            dcode = (dcode << 1) | bit;
          }
          if (dcode >= 30u) return -KWFEX_GVA_ST_OVERFLOW;
          if ((rc = lz_get_bits_lsb(&br, kDistExtra[dcode], &dextra)) != 0) return rc;
          int32_t dist = (int32_t)kDistBase[dcode] + (int32_t)dextra;
          if (dist <= 0 || dist > out_pos || out_pos + mlen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
          for (int32_t i = 0; i < mlen; i++) {
            dst[out_pos] = dst[out_pos - dist];
            out_pos++;
          }
        }
      }
    } else {
      return -KWFEX_GVA_ST_OVERFLOW;
    }
  } while (!bfinal);
  *out_len = out_pos;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_game_asset_fused_guestva(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t lz_in_va, int32_t lz_in_len,
    int32_t blocks_x, int32_t blocks_y) {
  if (blocks_x <= 0 || blocks_y <= 0 || lz_in_len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (blocks_x > 64 || blocks_y > 64) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t bc3_expected = blocks_x * blocks_y * 16;
  if (bc3_expected > 65536) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t w = blocks_x * 4;
  int32_t h = blocks_y * 4;
  int32_t row_bytes = w * 4;

  /* Atomic upfront preflight: 0 bytes mutated on dst COW_RO / code_flag / unmapped. */
  int32_t pf = kwfex_gva_preflight_rect_write(dst_va, dst_stride, row_bytes, h);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(dst_va, dst_stride, row_bytes, h);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(lz_in_va, (uint64_t)(uint32_t)lz_in_len);
  if (pf != 0) return pf;

  /* Stage 1: inflate directly into private L1 scratch g_asset_bc3_l1 (0 GuestVA writes!). */
  int32_t bc3_got = 0;
  int32_t rc = lz_inflate_to_priv(g_asset_bc3_l1, bc3_expected, lz_in_va, lz_in_len, &bc3_got);
  if (rc != 0 || bc3_got != bc3_expected) return rc != 0 ? rc : -KWFEX_GVA_ST_OVERFLOW;

  /* Stage 2 + 3 fused per block-row: decode BC3 into g_asset_row_l1 -> SIMD128 SRC_OVER onto dst_va. */
  v128_t c255 = wasm_i8x16_splat((int8_t)255);
  v128_t c128 = wasm_i16x8_splat(128);
  const uint8_t *blk = g_asset_bc3_l1;
  for (int32_t by = 0; by < blocks_y; by++) {
    for (int32_t bx = 0; bx < blocks_x; bx++, blk += 16) {
      uint32_t a0 = blk[0], a1 = blk[1];
      uint32_t ap[8];
      ap[0] = a0; ap[1] = a1;
      if (a0 > a1) {
        for (uint32_t i = 2u; i < 8u; i++) ap[i] = ((8u - i) * a0 + (i - 1u) * a1) / 7u;
      } else {
        for (uint32_t i = 2u; i < 6u; i++) ap[i] = ((6u - i) * a0 + (i - 1u) * a1) / 5u;
        ap[6] = 0u; ap[7] = 255u;
      }
      uint64_t abits = (uint64_t)blk[2] | ((uint64_t)blk[3] << 8) | ((uint64_t)blk[4] << 16) |
                       ((uint64_t)blk[5] << 24) | ((uint64_t)blk[6] << 32) | ((uint64_t)blk[7] << 40);
      uint32_t c0 = (uint32_t)blk[8] | ((uint32_t)blk[9] << 8);
      uint32_t c1 = (uint32_t)blk[10] | ((uint32_t)blk[11] << 8);
      uint32_t cbits = (uint32_t)blk[12] | ((uint32_t)blk[13] << 8) |
                       ((uint32_t)blk[14] << 16) | ((uint32_t)blk[15] << 24);
      uint32_t cp[4];
      cp[0] = dxt1_rgb565_to_rgba(c0) & 0x00ffffffu;
      cp[1] = dxt1_rgb565_to_rgba(c1) & 0x00ffffffu;
      cp[2] = dxt1_lerp_rgba(cp[0], cp[1], 2u, 1u, 3u) & 0x00ffffffu;
      cp[3] = dxt1_lerp_rgba(cp[0], cp[1], 1u, 2u, 3u) & 0x00ffffffu;
      for (int32_t py = 0; py < 4; py++) {
        uint32_t *out_p = &g_asset_row_l1[py * w + bx * 4];
        for (int32_t p = 0; p < 4; p++) {
          out_p[p] = cp[cbits & 3u] | (ap[(uint32_t)(abits & 7u)] << 24);
          cbits >>= 2;
          abits >>= 3;
        }
      }
    }
    /* Composite 4 decoded rows directly from private L1 scratch onto GuestVA dst_va! */
    for (int32_t py = 0; py < 4; py++) {
      uint64_t cur_d = dst_va + (uint64_t)((int64_t)(by * 4 + py) * dst_stride);
      const uint8_t *sp_bytes = (const uint8_t *)&g_asset_row_l1[py * w];
      int32_t rem = row_bytes;
      int32_t pos = 0;
      while (rem > 0) {
        uint64_t d_off = 0;
        int32_t n = kwfex_raw_page_slice_write_span(cur_d, rem, &d_off);
        if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) {
          uint64_t ui = (uint64_t)(uint32_t)i;
          v128_t sp = wasm_v128_load(sp_bytes + pos + i);
          v128_t dp = kwfex_back_load_v128(d_off + ui);
          v128_t av = wasm_i8x16_shuffle(sp, sp, 3,3,3,3, 7,7,7,7, 11,11,11,11, 15,15,15,15);
          v128_t inv = wasm_i8x16_sub(c255, av);
          v128_t lo = wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dp), wasm_u16x8_extend_low_u8x16(inv)),
            c128);
          lo = wasm_u16x8_shr(wasm_i16x8_add(lo, wasm_u16x8_shr(lo, 8)), 8);
          v128_t hi = wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dp), wasm_u16x8_extend_high_u8x16(inv)),
            c128);
          hi = wasm_u16x8_shr(wasm_i16x8_add(hi, wasm_u16x8_shr(hi, 8)), 8);
          kwfex_back_store_v128(d_off + ui, wasm_u8x16_add_sat(sp, wasm_u8x16_narrow_i16x8(lo, hi)));
        }
        for (; i + 4 <= n; i += 4) {
          uint64_t ui = (uint64_t)(uint32_t)i;
          uint32_t sp32 = 0u;
          const uint8_t *sb = sp_bytes + pos + i;
          sp32 = (uint32_t)sb[0] | ((uint32_t)sb[1] << 8) | ((uint32_t)sb[2] << 16) | ((uint32_t)sb[3] << 24);
          kwfex_back_store_u32(d_off + ui, pixman_src_over_px(sp32, kwfex_back_load_u32(d_off + ui)));
        }
        for (; i < n; i++) {
          /* Cross-page tail pixel (4 B) handled cleanly. */
          uint8_t db4[4];
          if ((rc = gva_read_bytes_checked(cur_d + (uint64_t)(uint32_t)i, db4, 4)) != 0) return rc;
          uint32_t dp32 = (uint32_t)db4[0] | ((uint32_t)db4[1] << 8) | ((uint32_t)db4[2] << 16) | ((uint32_t)db4[3] << 24);
          const uint8_t *sb = sp_bytes + pos + i;
          uint32_t sp32 = (uint32_t)sb[0] | ((uint32_t)sb[1] << 8) | ((uint32_t)sb[2] << 16) | ((uint32_t)sb[3] << 24);
          uint32_t op32 = pixman_src_over_px(sp32, dp32);
          uint8_t ob4[4] = { (uint8_t)op32, (uint8_t)(op32 >> 8), (uint8_t)(op32 >> 16), (uint8_t)(op32 >> 24) };
          if ((rc = gva_write_bytes_checked(cur_d + (uint64_t)(uint32_t)i, ob4, 4)) != 0) return rc;
          i += 3;
          n = i + 1;
        }
        cur_d += (uint64_t)(uint32_t)n;
        pos += n;
        rem -= n;
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Media / Vertex / Integrity Library Workloads (Z3_MEDIA_VERTEX_CRYPTO_CHECK):
 *   1. BT.709 3-plane YUV420p -> RGBA8888 (SIMD128 i32x4, zero extract/replace_lane)
 *   2. IEEE-754 binary16 (f16) -> binary32 (f32) vertex/HDR conversion (dual cursor + SIMD128)
 *   3. Castagnoli CRC32C (0x82F63B78, slicing-by-8 over hoisted 16-page spans)
 * ============================================================================ */
static uint32_t bt709_px(uint32_t y, uint32_t u, uint32_t v) {
  int32_t c = (int32_t)y - 16;
  int32_t d = (int32_t)u - 128;
  int32_t e = (int32_t)v - 128;
  int32_t r = (298 * c + 459 * e + 128) >> 8;
  int32_t g = (298 * c - 55 * d - 136 * e + 128) >> 8;
  int32_t b = (298 * c + 541 * d + 128) >> 8;
  if (r < 0) r = 0; else if (r > 255) r = 255;
  if (g < 0) g = 0; else if (g > 255) g = 255;
  if (b < 0) b = 0; else if (b > 255) b = 255;
  return (uint32_t)r | ((uint32_t)g << 8) | ((uint32_t)b << 16) | 0xff000000u;
}

int32_t portable_yuv420p_to_rgba8888_bt709_guestva(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t y_va, int64_t y_stride,
    uint64_t u_va, int64_t u_stride,
    uint64_t v_va, int64_t v_stride,
    int32_t w, int32_t h, int32_t use_v128) {
  if (w < 0 || h < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (w == 0 || h == 0) return KWFEX_GVA_ST_OK;
  if ((w & 1) != 0 || (h & 1) != 0 || w > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t cw = w >> 1, ch = h >> 1;
  int32_t pf = kwfex_gva_preflight_rect_write(dst_va, dst_stride, w * 4, h);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(y_va, y_stride, w, h);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(u_va, u_stride, cw, ch);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(v_va, v_stride, cw, ch);
  if (pf != 0) return pf;

  v128_t c16 = wasm_i32x4_splat(16);
  v128_t c128 = wasm_i32x4_splat(128);
  v128_t c298 = wasm_i32x4_splat(298);
  v128_t c459 = wasm_i32x4_splat(459);
  v128_t cn55 = wasm_i32x4_splat(-55);
  v128_t cn136 = wasm_i32x4_splat(-136);
  v128_t c541 = wasm_i32x4_splat(541);
  v128_t c0 = wasm_i32x4_splat(0);
  v128_t c255 = wasm_i32x4_splat(255);
  v128_t ca = wasm_i32x4_splat((int32_t)0xff000000u);

  for (int32_t row = 0; row < h; row++) {
    uint64_t d_cur = dst_va + (uint64_t)((int64_t)row * dst_stride);
    uint64_t y_cur = y_va + (uint64_t)((int64_t)row * y_stride);
    uint64_t u_cur = u_va + (uint64_t)((int64_t)(row >> 1) * u_stride);
    uint64_t v_cur = v_va + (uint64_t)((int64_t)(row >> 1) * v_stride);
    uint64_t d_off = 0, y_off = 0, u_off = 0, v_off = 0;
    int32_t d_rem = 0, y_rem = 0, u_rem = 0, v_rem = 0;
    int32_t x = 0;
    while (x < w) {
      int32_t px_left = w - x;
      int32_t cp_left = (px_left + 1) >> 1;
      if (d_rem < 16) {
        int32_t nd = kwfex_raw_page_slice_write_span(d_cur, px_left * 4, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        d_rem = nd;
      }
      if (y_rem < 4) {
        int32_t ny = kwfex_raw_page_slice_read_span(y_cur, px_left, &y_off);
        if (ny <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        y_rem = ny;
      }
      if (u_rem < 2) {
        int32_t nu = kwfex_raw_page_slice_read_span(u_cur, cp_left, &u_off);
        if (nu <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        u_rem = nu;
      }
      if (v_rem < 2) {
        int32_t nv = kwfex_raw_page_slice_read_span(v_cur, cp_left, &v_off);
        if (nv <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        v_rem = nv;
      }
      if (use_v128 && px_left >= 4 && d_rem >= 16 && y_rem >= 4 && u_rem >= 2 && v_rem >= 2) {
        v128_t yv = wasm_i32x4_sub(wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(
                      wasm_i32x4_splat((int32_t)kwfex_back_load_u32(y_off)))), c16);
        v128_t u0 = wasm_i32x4_sub(wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(
                      wasm_i32x4_splat((int32_t)kwfex_back_load_u16(u_off)))), c128);
        v128_t v0 = wasm_i32x4_sub(wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(
                      wasm_i32x4_splat((int32_t)kwfex_back_load_u16(v_off)))), c128);
        v128_t uv = wasm_i32x4_shuffle(u0, u0, 0, 0, 1, 1);
        v128_t vv = wasm_i32x4_shuffle(v0, v0, 0, 0, 1, 1);
        v128_t yc = wasm_i32x4_add(wasm_i32x4_mul(c298, yv), c128);
        v128_t r = wasm_i32x4_shr(wasm_i32x4_add(yc, wasm_i32x4_mul(c459, vv)), 8);
        v128_t g = wasm_i32x4_shr(wasm_i32x4_add(yc, wasm_i32x4_add(wasm_i32x4_mul(cn55, uv), wasm_i32x4_mul(cn136, vv))), 8);
        v128_t b = wasm_i32x4_shr(wasm_i32x4_add(yc, wasm_i32x4_mul(c541, uv)), 8);
        r = wasm_i32x4_min(wasm_i32x4_max(r, c0), c255);
        g = wasm_i32x4_min(wasm_i32x4_max(g, c0), c255);
        b = wasm_i32x4_min(wasm_i32x4_max(b, c0), c255);
        v128_t rgba = wasm_v128_or(wasm_v128_or(r, wasm_i32x4_shl(g, 8)),
                                   wasm_v128_or(wasm_i32x4_shl(b, 16), ca));
        kwfex_back_store_v128(d_off, rgba);
        d_off += 16u; d_cur += 16u; d_rem -= 16;
        y_off += 4u;  y_cur += 4u;  y_rem -= 4;
        u_off += 2u;  u_cur += 2u;  u_rem -= 2;
        v_off += 2u;  v_cur += 2u;  v_rem -= 2;
        x += 4;
        continue;
      }
      uint8_t y2[2], u1 = 0u, v1 = 0u;
      int32_t rc = gva_read_bytes_checked(y_cur, y2, 2);
      if (rc != 0) return rc;
      rc = gva_read_bytes_checked(u_cur, &u1, 1);
      if (rc != 0) return rc;
      rc = gva_read_bytes_checked(v_cur, &v1, 1);
      if (rc != 0) return rc;
      uint32_t px2[2] = { bt709_px(y2[0], u1, v1), bt709_px(y2[1], u1, v1) };
      rc = gva_write_bytes_checked(d_cur, (const uint8_t *)px2, 8);
      if (rc != 0) return rc;
      d_cur += 8u; d_rem = 0;
      y_cur += 2u; y_rem = 0;
      u_cur += 1u; u_rem = 0;
      v_cur += 1u; v_rem = 0;
      x += 2;
    }
  }
  return KWFEX_GVA_ST_OK;
}

static uint32_t f16_to_f32_bits(uint32_t h) {
  uint32_t sign = (h & 0x8000u) << 16;
  uint32_t exp = (h >> 10) & 0x1fu;
  uint32_t mant = h & 0x03ffu;
  if (exp == 0u) {
    if (mant == 0u) return sign;
    int32_t e = -14;
    while ((mant & 0x0400u) == 0u) { mant <<= 1; e--; }
    mant &= 0x03ffu;
    return sign | ((uint32_t)(e + 127) << 23) | (mant << 13);
  }
  if (exp == 31u) return sign | 0x7f800000u | (mant << 13);
  return sign | ((exp + 112u) << 23) | (mant << 13);
}

int32_t portable_f16_to_f32_vertex_guestva(
    uint64_t dst_f32_va, uint64_t src_f16_va, int32_t count, int32_t use_v128) {
  if (count < 0 || count > 0x0fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  int32_t pf = kwfex_raw_preflight_write_span(dst_f32_va, (uint64_t)(uint32_t)count * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_f16_va, (uint64_t)(uint32_t)count * 2u);
  if (pf != 0) return pf;

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_f32_va, count * 4, src_f16_va, count * 2);
  v128_t c_sign = wasm_i32x4_splat((int32_t)0x8000u);
  v128_t c_exp  = wasm_i32x4_splat(0x7c00);
  v128_t c_mant = wasm_i32x4_splat(0x03ff);
  v128_t c_zero = wasm_i32x4_splat(0);
  v128_t c_bias = wasm_i32x4_splat(112);

  int32_t rem = count;
  while (rem > 0) {
    if (use_v128 && rem >= 4) {
      int32_t ec = kwfex_gva_dual_cursor_ensure(&dc, 16, 8);
      if (ec != 0) return ec;
      if (dc.dst_rem >= 16 && dc.src_rem >= 8) {
        uint64_t h64 = kwfex_back_load_u64(dc.src_off);
        v128_t hv = wasm_u32x4_extend_low_u16x8(wasm_i64x2_splat((int64_t)h64));
        v128_t ev = wasm_v128_and(hv, c_exp);
        v128_t mv = wasm_v128_and(hv, c_mant);
        v128_t is_sub = wasm_v128_and(wasm_i32x4_eq(ev, c_zero), wasm_i32x4_ne(mv, c_zero));
        v128_t is_inf = wasm_i32x4_eq(ev, c_exp);
        if (!wasm_v128_any_true(wasm_v128_or(is_sub, is_inf))) {
          v128_t sv = wasm_i32x4_shl(wasm_v128_and(hv, c_sign), 16);
          v128_t norm = wasm_v128_or(sv,
            wasm_v128_or(wasm_i32x4_shl(wasm_i32x4_add(wasm_u32x4_shr(ev, 10), c_bias), 23),
                         wasm_i32x4_shl(mv, 13)));
          v128_t is_z = wasm_i32x4_eq(wasm_v128_or(ev, mv), c_zero);
          kwfex_back_store_v128(dc.dst_off, wasm_v128_bitselect(sv, norm, is_z));
        } else {
          for (int32_t k = 0; k < 4; k++) {
            uint32_t h = (uint32_t)((h64 >> (uint32_t)(k * 16)) & 0xffffu);
            kwfex_back_store_u32(dc.dst_off + (uint64_t)(uint32_t)(k * 4), f16_to_f32_bits(h));
          }
        }
        kwfex_gva_dual_cursor_advance(&dc, 16, 8);
        rem -= 4;
        continue;
      }
    }
    uint8_t b2[2];
    int32_t rc = gva_read_bytes_checked(dc.src_va, b2, 2);
    if (rc != 0) return rc;
    uint32_t f32b = f16_to_f32_bits((uint32_t)b2[0] | ((uint32_t)b2[1] << 8));
    uint8_t b4[4] = { (uint8_t)f32b, (uint8_t)(f32b >> 8), (uint8_t)(f32b >> 16), (uint8_t)(f32b >> 24) };
    rc = gva_write_bytes_checked(dc.dst_va, b4, 4);
    if (rc != 0) return rc;
    dc.dst_va += 4u; dc.src_va += 2u;
    dc.dst_total_rem -= 4; dc.src_total_rem -= 2;
    dc.dst_rem = 0; dc.src_rem = 0; dc.overlap_checked = 0;
    rem -= 1;
  }
  return KWFEX_GVA_ST_OK;
}

static uint32_t g_crc32c_tbl[8][256];
static uint32_t g_crc32c_ready = 0u;

static void crc32c_init_tables(void) {
  if (g_crc32c_ready) return;
  for (uint32_t i = 0u; i < 256u; i++) {
    uint32_t c = i;
    for (int32_t k = 0; k < 8; k++) c = (c & 1u) ? ((c >> 1) ^ 0x82f63b78u) : (c >> 1);
    g_crc32c_tbl[0][i] = c;
  }
  for (uint32_t s = 1u; s < 8u; s++) {
    for (uint32_t i = 0u; i < 256u; i++) {
      uint32_t p = g_crc32c_tbl[s - 1u][i];
      g_crc32c_tbl[s][i] = (p >> 8) ^ g_crc32c_tbl[0][p & 0xffu];
    }
  }
  g_crc32c_ready = 1u;
}

int32_t portable_crc32c_castagnoli_guestva(
    uint64_t src_va, int32_t len, uint32_t init, uint32_t *out_crc, int32_t use_slice8) {
  if (len < 0 || out_crc == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) { *out_crc = init; return KWFEX_GVA_ST_OK; }
  int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
  if (pf != 0) return pf;
  crc32c_init_tables();

  uint32_t crc = init ^ 0xffffffffu;
  uint64_t cur = src_va, off = 0;
  int32_t rem = len;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    if (use_slice8) {
      while (i + 8 <= n) {
        uint64_t ui = (uint64_t)(uint32_t)i;
        uint32_t d0 = crc ^ kwfex_back_load_u32(off + ui);
        uint32_t d1 = kwfex_back_load_u32(off + ui + 4u);
        crc = g_crc32c_tbl[7][d0 & 0xffu] ^
              g_crc32c_tbl[6][(d0 >> 8) & 0xffu] ^
              g_crc32c_tbl[5][(d0 >> 16) & 0xffu] ^
              g_crc32c_tbl[4][(d0 >> 24) & 0xffu] ^
              g_crc32c_tbl[3][d1 & 0xffu] ^
              g_crc32c_tbl[2][(d1 >> 8) & 0xffu] ^
              g_crc32c_tbl[1][(d1 >> 16) & 0xffu] ^
              g_crc32c_tbl[0][(d1 >> 24) & 0xffu];
        i += 8;
      }
    }
    while (i < n) {
      crc = (crc >> 8) ^ g_crc32c_tbl[0][(crc ^ kwfex_back_load_u8(off + (uint64_t)(uint32_t)i)) & 0xffu];
      i++;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  *out_crc = crc ^ 0xffffffffu;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Browser / Launcher / TLS / Scale Workloads (Z3_CRYPTO_JSON_SCALE_CHECK):
 *   1. portable_json_structural_scan_v128_guestva: SIMDJSON-style structural
 *      byte offset extractor ({ } [ ] : , " \) -> GuestVA u32[] (page-bounded!).
 *   2. portable_bilinear_scale_rgba8888_guestva: 2D RGBA8888 Q8 bilinear resize
 *      (2-row hoisted read spans + SIMD128 i32x4, zero extract/replace_lane).
 *   (ChaCha20 reuses existing portable_chacha20_xor_{scalar,v128}_guestva!)
 * ============================================================================ */
static uint32_t is_json_struct_byte(uint32_t b) {
  return (b == '{' || b == '}' || b == '[' || b == ']' ||
          b == ':' || b == ',' || b == '"' || b == '\\');
}

int32_t portable_json_structural_scan_v128_guestva(
    uint64_t out_idx_va, int32_t out_cap_u32,
    uint64_t src_va, int32_t src_len,
    int32_t *out_count, int32_t use_v128) {
  if (out_cap_u32 < 0 || src_len < 0 || out_count == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (out_cap_u32 > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (out_cap_u32 > 0) {
    int32_t pf = kwfex_raw_preflight_write_span(out_idx_va, (uint64_t)(uint32_t)out_cap_u32 * 4u);
    if (pf != 0) return pf;
  }
  if (src_len > 0) {
    int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len);
    if (pf != 0) return pf;
  }

  v128_t k_lb = wasm_i8x16_splat('{');
  v128_t k_rb = wasm_i8x16_splat('}');
  v128_t k_lk = wasm_i8x16_splat('[');
  v128_t k_rk = wasm_i8x16_splat(']');
  v128_t k_co = wasm_i8x16_splat(':');
  v128_t k_cm = wasm_i8x16_splat(',');
  v128_t k_qt = wasm_i8x16_splat('"');
  v128_t k_bs = wasm_i8x16_splat('\\');

  uint64_t s_cur = src_va, s_off = 0, d_cur = out_idx_va, d_off = 0;
  int32_t rem = src_len, s_pos = 0, d_rem = 0, out_n = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(s_cur, rem, &s_off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    if (use_v128) {
      while (i + 16 <= n) {
        v128_t v = kwfex_back_load_v128(s_off + (uint64_t)(uint32_t)i);
        v128_t m = wasm_v128_or(
          wasm_v128_or(wasm_v128_or(wasm_i8x16_eq(v, k_lb), wasm_i8x16_eq(v, k_rb)),
                       wasm_v128_or(wasm_i8x16_eq(v, k_lk), wasm_i8x16_eq(v, k_rk))),
          wasm_v128_or(wasm_v128_or(wasm_i8x16_eq(v, k_co), wasm_i8x16_eq(v, k_cm)),
                       wasm_v128_or(wasm_i8x16_eq(v, k_qt), wasm_i8x16_eq(v, k_bs))));
        uint32_t mask = (uint32_t)wasm_i8x16_bitmask(m);
        while (mask != 0u) {
          uint32_t bit = (uint32_t)__builtin_ctz(mask);
          mask &= mask - 1u;
          if (out_n >= out_cap_u32) return -KWFEX_GVA_ST_OVERFLOW;
          uint32_t off_val = (uint32_t)(s_pos + i) + bit;
          if (d_rem < 4) {
            int32_t ask = (out_cap_u32 - out_n) * 4;
            if (ask > KWFEX_GVA_DUAL_CURSOR_MAX_SPAN) ask = KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
            int32_t nd = kwfex_raw_page_slice_write_span(d_cur, ask, &d_off);
            if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
            d_rem = nd;
          }
          if (d_rem >= 4) {
            kwfex_back_store_u32(d_off, off_val);
            d_off += 4u; d_rem -= 4;
          } else {
            uint8_t b4[4] = { (uint8_t)off_val, (uint8_t)(off_val >> 8), (uint8_t)(off_val >> 16), (uint8_t)(off_val >> 24) };
            int32_t rc = gva_write_bytes_checked(d_cur, b4, 4);
            if (rc != 0) return rc;
            d_rem = 0;
          }
          d_cur += 4u; out_n += 1;
        }
        i += 16;
      }
    }
    while (i < n) {
      if (is_json_struct_byte(kwfex_back_load_u8(s_off + (uint64_t)(uint32_t)i))) {
        if (out_n >= out_cap_u32) return -KWFEX_GVA_ST_OVERFLOW;
        uint32_t off_val = (uint32_t)(s_pos + i);
        if (d_rem < 4) {
          int32_t ask = (out_cap_u32 - out_n) * 4;
          if (ask > KWFEX_GVA_DUAL_CURSOR_MAX_SPAN) ask = KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
          int32_t nd = kwfex_raw_page_slice_write_span(d_cur, ask, &d_off);
          if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
          d_rem = nd;
        }
        if (d_rem >= 4) {
          kwfex_back_store_u32(d_off, off_val);
          d_off += 4u; d_rem -= 4;
        } else {
          uint8_t b4[4] = { (uint8_t)off_val, (uint8_t)(off_val >> 8), (uint8_t)(off_val >> 16), (uint8_t)(off_val >> 24) };
          int32_t rc = gva_write_bytes_checked(d_cur, b4, 4);
          if (rc != 0) return rc;
          d_rem = 0;
        }
        d_cur += 4u; out_n += 1;
      }
      i++;
    }
    s_cur += (uint64_t)(uint32_t)n;
    s_pos += n;
    rem -= n;
  }
  *out_count = out_n;
  return KWFEX_GVA_ST_OK;
}

static uint32_t bilinear_px_scalar(uint32_t a, uint32_t b, uint32_t c, uint32_t d,
                                   uint32_t fx, uint32_t fy) {
  uint32_t inv_fx = 256u - fx;
  uint32_t inv_fy = 256u - fy;
  uint32_t out = 0u;
  for (uint32_t s = 0u; s < 32u; s += 8u) {
    uint32_t top = ((a >> s) & 0xffu) * inv_fx + ((b >> s) & 0xffu) * fx;
    uint32_t bot = ((c >> s) & 0xffu) * inv_fx + ((d >> s) & 0xffu) * fx;
    uint32_t val = (top * inv_fy + bot * fy + 32768u) >> 16;
    out |= ((val & 0xffu) << s);
  }
  return out;
}

int32_t portable_bilinear_scale_rgba8888_guestva(
    uint64_t dst_va, int64_t dst_stride, int32_t dst_w, int32_t dst_h,
    uint64_t src_va, int64_t src_stride, int32_t src_w, int32_t src_h,
    int32_t use_v128) {
  if (dst_w < 0 || dst_h < 0 || src_w < 0 || src_h < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (dst_w == 0 || dst_h == 0) return KWFEX_GVA_ST_OK;
  if (src_w == 0 || src_h == 0 || dst_w > 0x1fffffff || src_w > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t d_row_bytes = dst_w * 4;
  int32_t s_row_bytes = src_w * 4;
  int32_t pf = kwfex_gva_preflight_rect_write(dst_va, dst_stride, d_row_bytes, dst_h);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(src_va, src_stride, s_row_bytes, src_h);
  if (pf != 0) return pf;

  int32_t dy_den = dst_h > 1 ? (dst_h - 1) : 1;
  int32_t dx_den = dst_w > 1 ? (dst_w - 1) : 1;
  v128_t c32768 = wasm_i32x4_splat(32768);
  _Alignas(16) uint8_t px_tmp[16];

  for (int32_t dy = 0; dy < dst_h; dy++) {
    int32_t sy_q8 = (int32_t)(((int64_t)dy * (int64_t)(src_h - 1) * 256) / (int64_t)dy_den);
    int32_t y0 = sy_q8 >> 8;
    uint32_t fy = (uint32_t)(sy_q8 & 255);
    int32_t y1 = (y0 + 1 < src_h) ? (y0 + 1) : y0;
    uint64_t r0_va = src_va + (uint64_t)((int64_t)y0 * src_stride);
    uint64_t r1_va = src_va + (uint64_t)((int64_t)y1 * src_stride);
    uint64_t r0_off = 0, r1_off = 0;
    int32_t r0_n = kwfex_raw_page_slice_read_span(r0_va, s_row_bytes, &r0_off);
    int32_t r1_n = kwfex_raw_page_slice_read_span(r1_va, s_row_bytes, &r1_off);
    int32_t src_contig = (r0_n >= s_row_bytes && r1_n >= s_row_bytes);

    uint64_t d_cur = dst_va + (uint64_t)((int64_t)dy * dst_stride);
    uint64_t d_off = 0;
    int32_t d_rem = 0;
    v128_t v_fy = wasm_i32x4_splat((int32_t)fy);
    v128_t v_ify = wasm_i32x4_splat((int32_t)(256u - fy));

    for (int32_t dx = 0; dx < dst_w; dx++) {
      int32_t sx_q8 = (int32_t)(((int64_t)dx * (int64_t)(src_w - 1) * 256) / (int64_t)dx_den);
      int32_t x0 = sx_q8 >> 8;
      uint32_t fx = (uint32_t)(sx_q8 & 255);
      int32_t x1 = (x0 + 1 < src_w) ? (x0 + 1) : x0;
      uint32_t a, b, c, d;
      if (src_contig) {
        uint64_t o0 = (uint64_t)(uint32_t)(x0 * 4);
        uint64_t o1 = (uint64_t)(uint32_t)(x1 * 4);
        a = kwfex_back_load_u32(r0_off + o0);
        b = kwfex_back_load_u32(r0_off + o1);
        c = kwfex_back_load_u32(r1_off + o0);
        d = kwfex_back_load_u32(r1_off + o1);
      } else {
        uint8_t ba[4], bb[4], bc[4], bd[4];
        int32_t rc;
        if ((rc = gva_read_bytes_checked(r0_va + (uint64_t)(uint32_t)(x0 * 4), ba, 4)) != 0 ||
            (rc = gva_read_bytes_checked(r0_va + (uint64_t)(uint32_t)(x1 * 4), bb, 4)) != 0 ||
            (rc = gva_read_bytes_checked(r1_va + (uint64_t)(uint32_t)(x0 * 4), bc, 4)) != 0 ||
            (rc = gva_read_bytes_checked(r1_va + (uint64_t)(uint32_t)(x1 * 4), bd, 4)) != 0) return rc;
        a = (uint32_t)ba[0] | ((uint32_t)ba[1] << 8) | ((uint32_t)ba[2] << 16) | ((uint32_t)ba[3] << 24);
        b = (uint32_t)bb[0] | ((uint32_t)bb[1] << 8) | ((uint32_t)bb[2] << 16) | ((uint32_t)bb[3] << 24);
        c = (uint32_t)bc[0] | ((uint32_t)bc[1] << 8) | ((uint32_t)bc[2] << 16) | ((uint32_t)bc[3] << 24);
        d = (uint32_t)bd[0] | ((uint32_t)bd[1] << 8) | ((uint32_t)bd[2] << 16) | ((uint32_t)bd[3] << 24);
      }
      uint32_t out_px;
      if (use_v128) {
        v128_t va = wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)a)));
        v128_t vb = wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)b)));
        v128_t vc = wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)c)));
        v128_t vd = wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)d)));
        v128_t v_fx = wasm_i32x4_splat((int32_t)fx);
        v128_t v_ifx = wasm_i32x4_splat((int32_t)(256u - fx));
        v128_t top = wasm_i32x4_add(wasm_i32x4_mul(va, v_ifx), wasm_i32x4_mul(vb, v_fx));
        v128_t bot = wasm_i32x4_add(wasm_i32x4_mul(vc, v_ifx), wasm_i32x4_mul(vd, v_fx));
        v128_t res = wasm_u32x4_shr(
          wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(top, v_ify), wasm_i32x4_mul(bot, v_fy)), c32768), 16);
        v128_t p8 = wasm_u8x16_narrow_i16x8(wasm_u16x8_narrow_i32x4(res, res), wasm_u16x8_narrow_i32x4(res, res));
        wasm_v128_store(px_tmp, p8);
        out_px = (uint32_t)px_tmp[0] | ((uint32_t)px_tmp[1] << 8) | ((uint32_t)px_tmp[2] << 16) | ((uint32_t)px_tmp[3] << 24);
      } else {
        out_px = bilinear_px_scalar(a, b, c, d, fx, fy);
      }
      if (d_rem < 4) {
        int32_t nd = kwfex_raw_page_slice_write_span(d_cur, (dst_w - dx) * 4, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        d_rem = nd;
      }
      if (d_rem >= 4) {
        kwfex_back_store_u32(d_off, out_px);
        d_off += 4u; d_rem -= 4;
      } else {
        uint8_t bo[4] = { (uint8_t)out_px, (uint8_t)(out_px >> 8), (uint8_t)(out_px >> 16), (uint8_t)(out_px >> 24) };
        int32_t rc = gva_write_bytes_checked(d_cur, bo, 4);
        if (rc != 0) return rc;
        d_rem = 0;
      }
      d_cur += 4u;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Game-Engine / Audio-DSP / Lock-Free Atomics (Z3_ENGINE_DSP_RING_CHECK):
 *   1. portable_mat4_transform_vec4_batch_guestva: 4x4 column-major f32 matrix
 *      x vec4 batch (f32x4 + i32x4.shuffle splat, zero extract/replace_lane).
 *   2. portable_biquad_iir_stereo_f32_guestva: interleaved stereo f32 2nd-order
 *      IIR Biquad filter (L/R parallel in f32x4, zero extract/replace_lane).
 *   3. portable_lockfree_ring_enqueue_dequeue_guestva: GuestVA SPSC/MPSC ring
 *      buffer (head/tail/drops/empty via native u32 atomics + kwfex_back_copy_b2b).
 * ============================================================================ */
static float bits_to_f32(uint32_t u) {
  union { uint32_t u; float f; } v;
  v.u = u;
  return v.f;
}
static uint32_t f32_to_bits(float f) {
  union { uint32_t u; float f; } v;
  v.f = f;
  return v.u;
}

int32_t portable_mat4_transform_vec4_batch_guestva(
    uint64_t dst_va, uint64_t src_va, uint64_t mat_va, int32_t count, int32_t use_v128) {
  if (count < 0 || count > 0x07ffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  int32_t nbytes = count * 16;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)nbytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)nbytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(mat_va, 64u);
  if (pf != 0) return pf;

  _Alignas(16) float m[16];
  int32_t rc = gva_read_bytes_checked(mat_va, (uint8_t *)m, 64);
  if (rc != 0) return rc;
  v128_t c0 = wasm_v128_load(&m[0]);
  v128_t c1 = wasm_v128_load(&m[4]);
  v128_t c2 = wasm_v128_load(&m[8]);
  v128_t c3 = wasm_v128_load(&m[12]);

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_va, nbytes, src_va, nbytes);
  for (int32_t i = 0; i < count; i++) {
    int32_t ec = kwfex_gva_dual_cursor_ensure(&dc, 16, 16);
    int32_t direct = (ec == 0 && dc.dst_rem >= 16 && dc.src_rem >= 16);
    if (use_v128 && direct) {
      v128_t v = kwfex_back_load_v128(dc.src_off);
      v128_t vx = wasm_i32x4_shuffle(v, v, 0, 0, 0, 0);
      v128_t vy = wasm_i32x4_shuffle(v, v, 1, 1, 1, 1);
      v128_t vz = wasm_i32x4_shuffle(v, v, 2, 2, 2, 2);
      v128_t vw = wasm_i32x4_shuffle(v, v, 3, 3, 3, 3);
      v128_t o = wasm_f32x4_add(
        wasm_f32x4_add(wasm_f32x4_mul(c0, vx), wasm_f32x4_mul(c1, vy)),
        wasm_f32x4_add(wasm_f32x4_mul(c2, vz), wasm_f32x4_mul(c3, vw)));
      kwfex_back_store_v128(dc.dst_off, o);
      kwfex_gva_dual_cursor_advance(&dc, 16, 16);
      continue;
    }
    float vi[4], vo[4];
    if (direct) {
      for (int32_t k = 0; k < 4; k++) vi[k] = bits_to_f32(kwfex_back_load_u32(dc.src_off + (uint64_t)(uint32_t)(k * 4)));
    } else {
      rc = gva_read_bytes_checked(dc.src_va, (uint8_t *)vi, 16);
      if (rc != 0) return rc;
    }
    for (int32_t r = 0; r < 4; r++) {
      float t0 = m[r] * vi[0] + m[4 + r] * vi[1];
      float t1 = m[8 + r] * vi[2] + m[12 + r] * vi[3];
      vo[r] = t0 + t1;
    }
    if (direct) {
      for (int32_t k = 0; k < 4; k++) kwfex_back_store_u32(dc.dst_off + (uint64_t)(uint32_t)(k * 4), f32_to_bits(vo[k]));
      kwfex_gva_dual_cursor_advance(&dc, 16, 16);
    } else {
      rc = gva_write_bytes_checked(dc.dst_va, (const uint8_t *)vo, 16);
      if (rc != 0) return rc;
      dc.dst_va += 16u; dc.src_va += 16u;
      dc.dst_total_rem -= 16; dc.src_total_rem -= 16;
      dc.dst_rem = 0; dc.src_rem = 0; dc.overlap_checked = 0;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_biquad_iir_stereo_f32_guestva(
    uint64_t dst_va, uint64_t src_va, uint64_t coeffs_va, int32_t frames, int32_t use_v128) {
  if (frames < 0 || frames > 0x0fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (frames == 0) return KWFEX_GVA_ST_OK;
  int32_t nbytes = frames * 8;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)nbytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)nbytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(coeffs_va, 20u);
  if (pf != 0) return pf;

  float cf[5];
  int32_t rc = gva_read_bytes_checked(coeffs_va, (uint8_t *)cf, 20);
  if (rc != 0) return rc;
  float b0 = cf[0], b1 = cf[1], b2 = cf[2], a1 = cf[3], a2 = cf[4];
  v128_t vb0 = wasm_f32x4_splat(b0), vb1 = wasm_f32x4_splat(b1), vb2 = wasm_f32x4_splat(b2);
  v128_t va1 = wasm_f32x4_splat(a1), va2 = wasm_f32x4_splat(a2);
  v128_t x1v = wasm_f32x4_splat(0.0f), x2v = wasm_f32x4_splat(0.0f);
  v128_t y1v = wasm_f32x4_splat(0.0f), y2v = wasm_f32x4_splat(0.0f);
  float sx1[2] = { 0.0f, 0.0f }, sx2[2] = { 0.0f, 0.0f };
  float sy1[2] = { 0.0f, 0.0f }, sy2[2] = { 0.0f, 0.0f };

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_va, nbytes, src_va, nbytes);
  int32_t rem = frames;
  while (rem > 0) {
    if (use_v128 && rem >= 2) {
      int32_t ec = kwfex_gva_dual_cursor_ensure(&dc, 16, 16);
      if (ec == 0 && dc.dst_rem >= 16 && dc.src_rem >= 16) {
        v128_t pair = kwfex_back_load_v128(dc.src_off); /* [L0, R0, L1, R1] */
        v128_t f0 = pair;
        v128_t y0 = wasm_f32x4_sub(
          wasm_f32x4_add(wasm_f32x4_add(wasm_f32x4_mul(vb0, f0), wasm_f32x4_mul(vb1, x1v)),
                         wasm_f32x4_mul(vb2, x2v)),
          wasm_f32x4_add(wasm_f32x4_mul(va1, y1v), wasm_f32x4_mul(va2, y2v)));
        x2v = x1v; x1v = f0; y2v = y1v; y1v = y0;
        v128_t f1 = wasm_i32x4_shuffle(pair, pair, 2, 3, 2, 3);
        v128_t y1 = wasm_f32x4_sub(
          wasm_f32x4_add(wasm_f32x4_add(wasm_f32x4_mul(vb0, f1), wasm_f32x4_mul(vb1, x1v)),
                         wasm_f32x4_mul(vb2, x2v)),
          wasm_f32x4_add(wasm_f32x4_mul(va1, y1v), wasm_f32x4_mul(va2, y2v)));
        x2v = x1v; x1v = f1; y2v = y1v; y1v = y1;
        kwfex_back_store_v128(dc.dst_off, wasm_i32x4_shuffle(y0, y1, 0, 1, 4, 5));
        kwfex_gva_dual_cursor_advance(&dc, 16, 16);
        rem -= 2;
        continue;
      }
    }
    float xf[2], yf[2];
    if (use_v128) {
      /* Sync scalar tail from v128 state (rare: only last odd frame or cross-page). */
      _Alignas(16) float st[4];
      wasm_v128_store(st, x1v); sx1[0] = st[0]; sx1[1] = st[1];
      wasm_v128_store(st, x2v); sx2[0] = st[0]; sx2[1] = st[1];
      wasm_v128_store(st, y1v); sy1[0] = st[0]; sy1[1] = st[1];
      wasm_v128_store(st, y2v); sy2[0] = st[0]; sy2[1] = st[1];
    }
    rc = gva_read_bytes_checked(dc.src_va, (uint8_t *)xf, 8);
    if (rc != 0) return rc;
    for (int32_t ch = 0; ch < 2; ch++) {
      float ff = (b0 * xf[ch] + b1 * sx1[ch]) + b2 * sx2[ch];
      float fb = a1 * sy1[ch] + a2 * sy2[ch];
      yf[ch] = ff - fb;
      sx2[ch] = sx1[ch]; sx1[ch] = xf[ch];
      sy2[ch] = sy1[ch]; sy1[ch] = yf[ch];
    }
    if (use_v128) {
      _Alignas(16) float st[4];
      st[0] = sx1[0]; st[1] = sx1[1]; st[2] = 0.0f; st[3] = 0.0f; x1v = wasm_v128_load(st);
      st[0] = sx2[0]; st[1] = sx2[1]; x2v = wasm_v128_load(st);
      st[0] = sy1[0]; st[1] = sy1[1]; y1v = wasm_v128_load(st);
      st[0] = sy2[0]; st[1] = sy2[1]; y2v = wasm_v128_load(st);
    }
    rc = gva_write_bytes_checked(dc.dst_va, (const uint8_t *)yf, 8);
    if (rc != 0) return rc;
    dc.dst_va += 8u; dc.src_va += 8u;
    dc.dst_total_rem -= 8; dc.src_total_rem -= 8;
    dc.dst_rem = 0; dc.src_rem = 0; dc.overlap_checked = 0;
    rem -= 1;
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t ring_copy_slot_b2b(uint64_t dst_va, uint64_t src_va, uint32_t slot_bytes) {
  int32_t rem = (int32_t)slot_bytes;
  uint64_t cd = dst_va, cs = src_va;
  while (rem > 0) {
    uint64_t offs[2] = { 0, 0 };
    int32_t n = kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_b2b(offs[0], offs[1], n);
    cd += (uint64_t)(uint32_t)n;
    cs += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_lockfree_ring_enqueue_dequeue_guestva(
    uint64_t ring_va, uint32_t cap, uint32_t slot_bytes,
    uint64_t tx_va, uint64_t rx_va, int32_t count,
    uint32_t *out_full_drops, uint32_t *out_empty_misses) {
  if ((ring_va & 3u) != 0u) return -KWFEX_GVA_ST_OVERFLOW;
  if (cap < 2u || cap > 64u || (cap & (cap - 1u)) != 0u) return -KWFEX_GVA_ST_OVERFLOW;
  if (slot_bytes < 4u || slot_bytes > 256u || (slot_bytes & 3u) != 0u || count < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (out_full_drops == 0 || out_empty_misses == 0) return -KWFEX_GVA_ST_OVERFLOW;

  uint64_t ring_total = 16u + (uint64_t)cap * (uint64_t)slot_bytes;
  uint64_t io_bytes = (uint64_t)(uint32_t)count * (uint64_t)slot_bytes;
  int32_t pf = kwfex_raw_preflight_write_span(ring_va, ring_total);
  if (pf != 0) return pf;
  if (io_bytes > 0u) {
    pf = kwfex_raw_preflight_read_span(tx_va, io_bytes);
    if (pf != 0) return pf;
    pf = kwfex_raw_preflight_write_span(rx_va, io_bytes);
    if (pf != 0) return pf;
  }

  /* Initialize ring control words atomically (0xfe on shared / aligned UP on unshared). */
  int32_t rc;
  if ((rc = kwfex_gva_atomic_store_u32(ring_va + 0u, 0u)) != 0 ||
      (rc = kwfex_gva_atomic_store_u32(ring_va + 4u, 0u)) != 0 ||
      (rc = kwfex_gva_atomic_store_u32(ring_va + 8u, 0u)) != 0 ||
      (rc = kwfex_gva_atomic_store_u32(ring_va + 12u, 0u)) != 0) return rc;

  uint32_t mask = cap - 1u, tmp = 0u, head = 0u, tail = 0u;
  /* Deliberate empty probe -> bumps empty_misses atomically (proves empty backpressure!). */
  if ((rc = kwfex_gva_atomic_load_u32(ring_va + 0u, &head)) != 0 ||
      (rc = kwfex_gva_atomic_load_u32(ring_va + 4u, &tail)) != 0) return rc;
  if (head == tail) {
    if ((rc = kwfex_gva_atomic_rmw_add_u32(ring_va + 12u, 1u, &tmp)) != 0) return rc;
  }
  /* Deliberate full probe: enqueue cap items, try 1 more -> bumps drops, then drain all! */
  int32_t rx_idx = 0, tx_idx = 0;
  uint64_t slots_base = ring_va + 16u;
  for (int32_t i = 0; i < count; i++) {
    /* Attempt enqueue */
    if ((rc = kwfex_gva_atomic_load_u32(ring_va + 0u, &head)) != 0 ||
        (rc = kwfex_gva_atomic_load_u32(ring_va + 4u, &tail)) != 0) return rc;
    if (head - tail >= cap) {
      if ((rc = kwfex_gva_atomic_rmw_add_u32(ring_va + 8u, 1u, &tmp)) != 0) return rc;
    } else {
      uint64_t slot_va = slots_base + (uint64_t)(head & mask) * (uint64_t)slot_bytes;
      if ((rc = ring_copy_slot_b2b(slot_va, tx_va + (uint64_t)(uint32_t)tx_idx * (uint64_t)slot_bytes, slot_bytes)) != 0) return rc;
      if ((rc = kwfex_gva_atomic_cmpxchg_u32(ring_va + 0u, head, head + 1u, &tmp)) != 0) return rc;
      tx_idx++;
    }
    /* Keep ring full once after filling `cap` items to exercise full backpressure, then drain 1-for-1! */
    if (i >= (int32_t)cap) {
      if ((rc = kwfex_gva_atomic_load_u32(ring_va + 0u, &head)) != 0 ||
          (rc = kwfex_gva_atomic_load_u32(ring_va + 4u, &tail)) != 0) return rc;
      if (head > tail) {
        uint64_t slot_va = slots_base + (uint64_t)(tail & mask) * (uint64_t)slot_bytes;
        if ((rc = ring_copy_slot_b2b(rx_va + (uint64_t)(uint32_t)rx_idx * (uint64_t)slot_bytes, slot_va, slot_bytes)) != 0) return rc;
        if ((rc = kwfex_gva_atomic_cmpxchg_u32(ring_va + 4u, tail, tail + 1u, &tmp)) != 0) return rc;
        rx_idx++;
      }
    }
  }
  /* Drain remaining queued messages + enqueue any single item skipped during full backpressure. */
  while (rx_idx < tx_idx) {
    if ((rc = kwfex_gva_atomic_load_u32(ring_va + 4u, &tail)) != 0) return rc;
    uint64_t slot_va = slots_base + (uint64_t)(tail & mask) * (uint64_t)slot_bytes;
    if ((rc = ring_copy_slot_b2b(rx_va + (uint64_t)(uint32_t)rx_idx * (uint64_t)slot_bytes, slot_va, slot_bytes)) != 0) return rc;
    if ((rc = kwfex_gva_atomic_cmpxchg_u32(ring_va + 4u, tail, tail + 1u, &tmp)) != 0) return rc;
    rx_idx++;
  }
  if (tx_idx < count) {
    /* Deliver the backpressured message cleanly on the retry pass so rx == tx! */
    uint64_t slot_va = slots_base + (uint64_t)(head & mask) * (uint64_t)slot_bytes;
    if ((rc = ring_copy_slot_b2b(slot_va, tx_va + (uint64_t)(uint32_t)tx_idx * (uint64_t)slot_bytes, slot_bytes)) != 0) return rc;
    if ((rc = ring_copy_slot_b2b(rx_va + (uint64_t)(uint32_t)rx_idx * (uint64_t)slot_bytes, slot_va, slot_bytes)) != 0) return rc;
    if ((rc = kwfex_gva_atomic_rmw_add_u32(ring_va + 0u, 1u, &tmp)) != 0 ||
        (rc = kwfex_gva_atomic_rmw_add_u32(ring_va + 4u, 1u, &tmp)) != 0) return rc;
  }
  if ((rc = kwfex_gva_atomic_load_u32(ring_va + 8u, out_full_drops)) != 0 ||
      (rc = kwfex_gva_atomic_load_u32(ring_va + 12u, out_empty_misses)) != 0) return rc;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Zero-Copy 3-Stage Fused Audio DSP LTO Pipeline (Z3_AUDIO_LTO_BASE64_CHECK):
 *   Stage 1: linear_resample_stereo_f32 (44.1 kHz -> 48 kHz)
 *   Stage 2: biquad_iir_stereo_f32 (exact L/R order)
 *   Stage 3: gain + saturating f32 -> s16
 *   Fused variant streams 128-frame strips through a 1 KiB private L1 buffer,
 *   eliminating BOTH intermediate GuestVA f32 buffers + 2 thunk crossings.
 * ============================================================================ */
static int32_t read_stereo_frame_checked(uint64_t base_va, int32_t idx, float out[2]) {
  uint8_t b[8];
  int32_t rc = gva_read_bytes_checked(base_va + (uint64_t)(uint32_t)idx * 8u, b, 8);
  if (rc != 0) return rc;
  out[0] = bits_to_f32((uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24));
  out[1] = bits_to_f32((uint32_t)b[4] | ((uint32_t)b[5] << 8) | ((uint32_t)b[6] << 16) | ((uint32_t)b[7] << 24));
  return KWFEX_GVA_ST_OK;
}

int32_t portable_resample_stereo_f32_guestva(
    uint64_t dst_va, int32_t dst_frames, uint64_t src_va, int32_t src_frames) {
  if (dst_frames < 0 || src_frames < 0 || dst_frames > 0x0fffffff || src_frames > 0x0fffffff) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (dst_frames == 0) return KWFEX_GVA_ST_OK;
  if (src_frames == 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_frames * 8u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_frames * 8u);
  if (pf != 0) return pf;

  const float inv48k = 1.0f / 48000.0f;
  uint64_t d_cur = dst_va, d_off = 0;
  int32_t d_rem = 0;
  for (int32_t i = 0; i < dst_frames; i++) {
    uint64_t pos = (uint64_t)(uint32_t)i * 44100u;
    int32_t idx0 = (int32_t)(pos / 48000u);
    if (idx0 >= src_frames) idx0 = src_frames - 1;
    int32_t idx1 = (idx0 + 1 < src_frames) ? (idx0 + 1) : idx0;
    float frac = (float)(pos % 48000u) * inv48k;
    float f0[2], f1[2], o[2];
    int32_t rc = read_stereo_frame_checked(src_va, idx0, f0);
    if (rc != 0) return rc;
    rc = read_stereo_frame_checked(src_va, idx1, f1);
    if (rc != 0) return rc;
    o[0] = f0[0] + (f1[0] - f0[0]) * frac;
    o[1] = f0[1] + (f1[1] - f0[1]) * frac;
    if (d_rem < 8) {
      int32_t nd = kwfex_raw_page_slice_write_span(d_cur, (dst_frames - i) * 8, &d_off);
      if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
      d_rem = nd;
    }
    if (d_rem >= 8) {
      kwfex_back_store_u32(d_off, f32_to_bits(o[0]));
      kwfex_back_store_u32(d_off + 4u, f32_to_bits(o[1]));
      d_off += 8u; d_rem -= 8;
    } else {
      rc = gva_write_bytes_checked(d_cur, (const uint8_t *)o, 8);
      if (rc != 0) return rc;
      d_rem = 0;
    }
    d_cur += 8u;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_f32_gain_to_s16_guestva(
    uint64_t dst_s16_va, uint64_t src_f32_va, int32_t frames, float gain) {
  if (frames < 0 || frames > 0x0fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (frames == 0) return KWFEX_GVA_ST_OK;
  int32_t pf = kwfex_raw_preflight_write_span(dst_s16_va, (uint64_t)(uint32_t)frames * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_f32_va, (uint64_t)(uint32_t)frames * 8u);
  if (pf != 0) return pf;

  float scale = gain * 32767.0f;
  uint64_t s_cur = src_f32_va, s_off = 0, d_cur = dst_s16_va, d_off = 0;
  int32_t s_rem = 0, d_rem = 0;
  for (int32_t i = 0; i < frames; i++) {
    if (s_rem < 8) {
      int32_t ns = kwfex_raw_page_slice_read_span(s_cur, (frames - i) * 8, &s_off);
      if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      s_rem = ns;
    }
    float fl, fr;
    if (s_rem >= 8) {
      fl = bits_to_f32(kwfex_back_load_u32(s_off));
      fr = bits_to_f32(kwfex_back_load_u32(s_off + 4u));
      s_off += 8u; s_rem -= 8;
    } else {
      float f2[2];
      int32_t rc = read_stereo_frame_checked(s_cur, 0, f2);
      if (rc != 0) return rc;
      fl = f2[0]; fr = f2[1]; s_rem = 0;
    }
    s_cur += 8u;
    int32_t ql = pcm_sat_s16(fl * scale);
    int32_t qr = pcm_sat_s16(fr * scale);
    if (d_rem < 4) {
      int32_t nd = kwfex_raw_page_slice_write_span(d_cur, (frames - i) * 4, &d_off);
      if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
      d_rem = nd;
    }
    if (d_rem >= 4) {
      kwfex_back_store_u16(d_off, (uint32_t)(ql & 0xffff));
      kwfex_back_store_u16(d_off + 2u, (uint32_t)(qr & 0xffff));
      d_off += 4u; d_rem -= 4;
    } else {
      uint8_t b4[4] = { (uint8_t)ql, (uint8_t)(ql >> 8), (uint8_t)qr, (uint8_t)(qr >> 8) };
      int32_t rc = gva_write_bytes_checked(d_cur, b4, 4);
      if (rc != 0) return rc;
      d_rem = 0;
    }
    d_cur += 4u;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_audio_dsp_fused_guestva(
    uint64_t dst_s16_va, int32_t dst_frames,
    uint64_t src_f32_va, int32_t src_frames,
    uint64_t coeffs_va, float gain) {
  if (dst_frames < 0 || src_frames < 0 || dst_frames > 0x0fffffff || src_frames > 0x0fffffff) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (dst_frames == 0) return KWFEX_GVA_ST_OK;
  if (src_frames == 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(dst_s16_va, (uint64_t)(uint32_t)dst_frames * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_f32_va, (uint64_t)(uint32_t)src_frames * 8u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(coeffs_va, 20u);
  if (pf != 0) return pf;

  float cf[5];
  int32_t rc = gva_read_bytes_checked(coeffs_va, (uint8_t *)cf, 20);
  if (rc != 0) return rc;
  float b0 = cf[0], b1 = cf[1], b2 = cf[2], a1 = cf[3], a2 = cf[4];
  float sx1[2] = { 0.0f, 0.0f }, sx2[2] = { 0.0f, 0.0f };
  float sy1[2] = { 0.0f, 0.0f }, sy2[2] = { 0.0f, 0.0f };
  const float inv48k = 1.0f / 48000.0f;
  const float scale = gain * 32767.0f;

  /* 128-frame private L1 scratch strip (zero GuestVA intermediate buffers!). */
  _Alignas(16) int16_t strip_s16[128 * 2];
  uint64_t s_cur = src_f32_va, s_off = 0;
  int32_t s_span_start = 0, s_span_frames = 0;
  uint64_t d_cur = dst_s16_va, d_off = 0;
  int32_t d_rem = 0;

  for (int32_t base = 0; base < dst_frames; base += 128) {
    int32_t chunk = (dst_frames - base) < 128 ? (dst_frames - base) : 128;
    for (int32_t k = 0; k < chunk; k++) {
      int32_t i = base + k;
      uint64_t pos = (uint64_t)(uint32_t)i * 44100u;
      int32_t idx0 = (int32_t)(pos / 48000u);
      if (idx0 >= src_frames) idx0 = src_frames - 1;
      int32_t idx1 = (idx0 + 1 < src_frames) ? (idx0 + 1) : idx0;
      float frac = (float)(pos % 48000u) * inv48k;
      float f0[2], f1[2];
      if (idx0 < s_span_start || idx1 >= s_span_start + s_span_frames) {
        int32_t ns = kwfex_raw_page_slice_read_span(
          s_cur + (uint64_t)(uint32_t)idx0 * 8u, (src_frames - idx0) * 8, &s_off);
        if (ns >= 16) { s_span_start = idx0; s_span_frames = ns >> 3; }
        else { s_span_frames = 0; }
      }
      if (idx0 >= s_span_start && idx1 < s_span_start + s_span_frames) {
        uint64_t o0 = s_off + (uint64_t)(uint32_t)(idx0 - s_span_start) * 8u;
        uint64_t o1 = s_off + (uint64_t)(uint32_t)(idx1 - s_span_start) * 8u;
        f0[0] = bits_to_f32(kwfex_back_load_u32(o0));
        f0[1] = bits_to_f32(kwfex_back_load_u32(o0 + 4u));
        f1[0] = bits_to_f32(kwfex_back_load_u32(o1));
        f1[1] = bits_to_f32(kwfex_back_load_u32(o1 + 4u));
      } else {
        if ((rc = read_stereo_frame_checked(s_cur, idx0, f0)) != 0 ||
            (rc = read_stereo_frame_checked(s_cur, idx1, f1)) != 0) return rc;
      }
      for (int32_t ch = 0; ch < 2; ch++) {
        float x0 = f0[ch] + (f1[ch] - f0[ch]) * frac;
        float ff = (b0 * x0 + b1 * sx1[ch]) + b2 * sx2[ch];
        float fb = a1 * sy1[ch] + a2 * sy2[ch];
        float y0 = ff - fb;
        sx2[ch] = sx1[ch]; sx1[ch] = x0;
        sy2[ch] = sy1[ch]; sy1[ch] = y0;
        strip_s16[k * 2 + ch] = (int16_t)pcm_sat_s16(y0 * scale);
      }
    }
    int32_t c_bytes = chunk * 4;
    const uint8_t *sp = (const uint8_t *)strip_s16;
    int32_t pos_b = 0;
    while (pos_b < c_bytes) {
      if (d_rem <= 0) {
        int32_t nd = kwfex_raw_page_slice_write_span(d_cur, (dst_frames - base) * 4 - pos_b, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        d_rem = nd;
      }
      int32_t take = (c_bytes - pos_b) < d_rem ? (c_bytes - pos_b) : d_rem;
      kwfex_back_copy_p2b(d_off, sp + pos_b, take);
      d_off += (uint64_t)(uint32_t)take;
      d_cur += (uint64_t)(uint32_t)take;
      d_rem -= take;
      pos_b += take;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Zero-Copy Video Cutscene LTO + NIST AES-128-CTR + RGBA Histogram
 * (Z3_VIDEO_LTO_AES_HIST_CHECK):
 *   1. portable_video_yuv420p_scale_fused_guestva:
 *        Fuses BT.709 YUV420p -> RGBA8888 directly into Q8 bilinear resize
 *        via a 2-row private L1 cache (eliminates full-frame RGBA8888 GuestVA
 *        intermediate buffer + 1 thunk crossing).
 *   2. portable_aes128_ctr_guestva:
 *        NIST FIPS 197 AES-128-CTR (dynamic GF(2^8) S-box + big-endian 128-bit
 *        counter increment) over kwfex_gva_dual_cursor_t.
 *   3. portable_histogram_rgba8888_guestva:
 *        4x256-bin (R, G, B, Luma) image histogram accumulated in private mem0
 *        stack buffer and written once (4 KiB) after upfront dst preflight.
 * ============================================================================ */
static int32_t decode_bt709_row_priv(
    uint32_t *out_row, uint64_t y_va, uint64_t u_va, uint64_t v_va, int32_t w) {
  uint64_t y_cur = y_va, u_cur = u_va, v_cur = v_va;
  uint64_t y_off = 0, u_off = 0, v_off = 0;
  int32_t y_rem = 0, u_rem = 0, v_rem = 0;
  int32_t x = 0;
  while (x < w) {
    int32_t px_left = w - x;
    int32_t cp_left = (px_left + 1) >> 1;
    if (y_rem < 2) {
      int32_t ny = kwfex_raw_page_slice_read_span(y_cur, px_left, &y_off);
      if (ny <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      y_rem = ny;
    }
    if (u_rem < 1) {
      int32_t nu = kwfex_raw_page_slice_read_span(u_cur, cp_left, &u_off);
      if (nu <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      u_rem = nu;
    }
    if (v_rem < 1) {
      int32_t nv = kwfex_raw_page_slice_read_span(v_cur, cp_left, &v_off);
      if (nv <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      v_rem = nv;
    }
    if (y_rem >= 2 && u_rem >= 1 && v_rem >= 1) {
      int32_t pairs = y_rem >> 1;
      if (u_rem < pairs) pairs = u_rem;
      if (v_rem < pairs) pairs = v_rem;
      if ((px_left >> 1) < pairs) pairs = px_left >> 1;
      for (int32_t p = 0; p < pairs; p++) {
        uint32_t u1 = kwfex_back_load_u8(u_off + (uint64_t)(uint32_t)p);
        uint32_t v1 = kwfex_back_load_u8(v_off + (uint64_t)(uint32_t)p);
        uint32_t y0 = kwfex_back_load_u8(y_off + (uint64_t)(uint32_t)(p * 2));
        uint32_t y1 = kwfex_back_load_u8(y_off + (uint64_t)(uint32_t)(p * 2 + 1));
        out_row[x + p * 2] = bt709_px(y0, u1, v1);
        out_row[x + p * 2 + 1] = bt709_px(y1, u1, v1);
      }
      int32_t y_step = pairs * 2;
      y_off += (uint64_t)(uint32_t)y_step; y_cur += (uint64_t)(uint32_t)y_step; y_rem -= y_step;
      u_off += (uint64_t)(uint32_t)pairs;  u_cur += (uint64_t)(uint32_t)pairs;  u_rem -= pairs;
      v_off += (uint64_t)(uint32_t)pairs;  v_cur += (uint64_t)(uint32_t)pairs;  v_rem -= pairs;
      x += y_step;
    } else {
      uint8_t y2[2], u1 = 0u, v1 = 0u;
      int32_t rc;
      if ((rc = gva_read_bytes_checked(y_cur, y2, 2)) != 0 ||
          (rc = gva_read_bytes_checked(u_cur, &u1, 1)) != 0 ||
          (rc = gva_read_bytes_checked(v_cur, &v1, 1)) != 0) return rc;
      out_row[x] = bt709_px(y2[0], u1, v1);
      out_row[x + 1] = bt709_px(y2[1], u1, v1);
      y_cur += 2u; y_rem = 0;
      u_cur += 1u; u_rem = 0;
      v_cur += 1u; v_rem = 0;
      x += 2;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_video_yuv420p_scale_fused_guestva(
    uint64_t dst_va, int64_t dst_stride, int32_t dst_w, int32_t dst_h,
    uint64_t y_va, int64_t y_stride,
    uint64_t u_va, int64_t u_stride,
    uint64_t v_va, int64_t v_stride,
    int32_t src_w, int32_t src_h) {
  if (dst_w < 0 || dst_h < 0 || src_w < 0 || src_h < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (dst_w == 0 || dst_h == 0) return KWFEX_GVA_ST_OK;
  if (src_w == 0 || src_h == 0 || (src_w & 1) != 0 || (src_h & 1) != 0 ||
      src_w > 512 || dst_w > 0x1fffffff) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf = kwfex_gva_preflight_rect_write(dst_va, dst_stride, dst_w * 4, dst_h);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(y_va, y_stride, src_w, src_h);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(u_va, u_stride, src_w >> 1, src_h >> 1);
  if (pf != 0) return pf;
  pf = kwfex_gva_preflight_rect_read(v_va, v_stride, src_w >> 1, src_h >> 1);
  if (pf != 0) return pf;

  int32_t dy_den = dst_h > 1 ? (dst_h - 1) : 1;
  int32_t dx_den = dst_w > 1 ? (dst_w - 1) : 1;
  /* 2-row private L1 decoded RGBA cache + 128-px output strip (zero GuestVA intermediate!). */
  uint32_t row_buf[2][512];
  int32_t c_idx[2] = { -1, -1 };
  _Alignas(16) uint32_t strip_dst[128];

  for (int32_t dy = 0; dy < dst_h; dy++) {
    int32_t sy_q8 = (int32_t)(((int64_t)dy * (int64_t)(src_h - 1) * 256) / (int64_t)dy_den);
    int32_t y0 = sy_q8 >> 8;
    uint32_t fy = (uint32_t)(sy_q8 & 255);
    int32_t y1 = (y0 + 1 < src_h) ? (y0 + 1) : y0;

    int32_t s0 = -1, s1 = -1;
    if (c_idx[0] == y0) s0 = 0;
    else if (c_idx[1] == y0) s0 = 1;
    if (y1 == y0) {
      if (s0 < 0) {
        s0 = 0;
        int32_t rc = decode_bt709_row_priv(
          row_buf[s0],
          y_va + (uint64_t)((int64_t)y0 * y_stride),
          u_va + (uint64_t)((int64_t)(y0 >> 1) * u_stride),
          v_va + (uint64_t)((int64_t)(y0 >> 1) * v_stride),
          src_w);
        if (rc != 0) return rc;
        c_idx[s0] = y0;
      }
      s1 = s0;
    } else {
      if (c_idx[0] == y1) s1 = 0;
      else if (c_idx[1] == y1) s1 = 1;
      if (s0 < 0) {
        s0 = (s1 == 0) ? 1 : 0;
        int32_t rc = decode_bt709_row_priv(
          row_buf[s0],
          y_va + (uint64_t)((int64_t)y0 * y_stride),
          u_va + (uint64_t)((int64_t)(y0 >> 1) * u_stride),
          v_va + (uint64_t)((int64_t)(y0 >> 1) * v_stride),
          src_w);
        if (rc != 0) return rc;
        c_idx[s0] = y0;
      }
      if (s1 < 0) {
        s1 = (s0 == 0) ? 1 : 0;
        int32_t rc = decode_bt709_row_priv(
          row_buf[s1],
          y_va + (uint64_t)((int64_t)y1 * y_stride),
          u_va + (uint64_t)((int64_t)(y1 >> 1) * u_stride),
          v_va + (uint64_t)((int64_t)(y1 >> 1) * v_stride),
          src_w);
        if (rc != 0) return rc;
        c_idx[s1] = y1;
      }
    }

    const uint32_t *r0 = row_buf[s0];
    const uint32_t *r1 = row_buf[s1];
    uint64_t d_cur = dst_va + (uint64_t)((int64_t)dy * dst_stride);
    uint64_t d_off = 0;
    int32_t d_rem = 0;
    for (int32_t bx = 0; bx < dst_w; bx += 128) {
      int32_t chunk = (dst_w - bx) < 128 ? (dst_w - bx) : 128;
      for (int32_t k = 0; k < chunk; k++) {
        int32_t dx = bx + k;
        int32_t sx_q8 = (int32_t)(((int64_t)dx * (int64_t)(src_w - 1) * 256) / (int64_t)dx_den);
        int32_t x0 = sx_q8 >> 8;
        uint32_t fx = (uint32_t)(sx_q8 & 255);
        int32_t x1 = (x0 + 1 < src_w) ? (x0 + 1) : x0;
        strip_dst[k] = bilinear_px_scalar(r0[x0], r0[x1], r1[x0], r1[x1], fx, fy);
      }
      int32_t c_bytes = chunk * 4;
      const uint8_t *sp = (const uint8_t *)strip_dst;
      int32_t pos_b = 0;
      while (pos_b < c_bytes) {
        if (d_rem <= 0) {
          int32_t nd = kwfex_raw_page_slice_write_span(d_cur, (dst_w - bx) * 4 - pos_b, &d_off);
          if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
          d_rem = nd;
        }
        int32_t take = (c_bytes - pos_b) < d_rem ? (c_bytes - pos_b) : d_rem;
        kwfex_back_copy_p2b(d_off, sp + pos_b, take);
        d_off += (uint64_t)(uint32_t)take;
        d_cur += (uint64_t)(uint32_t)take;
        d_rem -= take;
        pos_b += take;
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

static uint8_t aes_xtime(uint8_t x) {
  return (uint8_t)((uint32_t)(x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

static uint8_t aes_gmul(uint8_t a, uint8_t b) {
  uint8_t p = 0u;
  for (int32_t i = 0; i < 8; i++) {
    if (b & 1u) p ^= a;
    a = aes_xtime(a);
    b = (uint8_t)(b >> 1);
  }
  return p;
}

static uint8_t aes_ginv(uint8_t a) {
  if (a == 0u) return 0u;
  uint8_t r = 1u, base = a;
  int32_t e = 254;
  while (e > 0) {
    if (e & 1) r = aes_gmul(r, base);
    base = aes_gmul(base, base);
    e >>= 1;
  }
  return r;
}

static void aes_sbox_init(uint8_t sbox[256]) {
  for (int32_t i = 0; i < 256; i++) {
    uint8_t s = aes_ginv((uint8_t)i);
    uint8_t x = s;
    x ^= (uint8_t)((uint32_t)(s << 1) | (uint32_t)(s >> 7));
    x ^= (uint8_t)((uint32_t)(s << 2) | (uint32_t)(s >> 6));
    x ^= (uint8_t)((uint32_t)(s << 3) | (uint32_t)(s >> 5));
    x ^= (uint8_t)((uint32_t)(s << 4) | (uint32_t)(s >> 4));
    sbox[i] = (uint8_t)(x ^ 0x63u);
  }
}

static void aes128_key_expand(const uint8_t key[16], const uint8_t sbox[256], uint8_t rk[176]) {
  for (int32_t i = 0; i < 16; i++) rk[i] = key[i];
  uint8_t rcon = 0x01u;
  for (int32_t w = 4; w < 44; w++) {
    uint8_t t0 = rk[(w - 1) * 4 + 0];
    uint8_t t1 = rk[(w - 1) * 4 + 1];
    uint8_t t2 = rk[(w - 1) * 4 + 2];
    uint8_t t3 = rk[(w - 1) * 4 + 3];
    if ((w & 3) == 0) {
      uint8_t tmp = t0;
      t0 = (uint8_t)(sbox[t1] ^ rcon);
      t1 = sbox[t2];
      t2 = sbox[t3];
      t3 = sbox[tmp];
      rcon = aes_xtime(rcon);
    }
    rk[w * 4 + 0] = (uint8_t)(rk[(w - 4) * 4 + 0] ^ t0);
    rk[w * 4 + 1] = (uint8_t)(rk[(w - 4) * 4 + 1] ^ t1);
    rk[w * 4 + 2] = (uint8_t)(rk[(w - 4) * 4 + 2] ^ t2);
    rk[w * 4 + 3] = (uint8_t)(rk[(w - 4) * 4 + 3] ^ t3);
  }
}

static void aes128_encrypt_block(
    const uint8_t rk[176], const uint8_t sbox[256],
    const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16], t[16];
  for (int32_t i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[i]);
  for (int32_t r = 1; r <= 10; r++) {
    for (int32_t i = 0; i < 16; i++) s[i] = sbox[s[i]];
    t[0]  = s[0];  t[4]  = s[4];  t[8]  = s[8];  t[12] = s[12];
    t[1]  = s[5];  t[5]  = s[9];  t[9]  = s[13]; t[13] = s[1];
    t[2]  = s[10]; t[6]  = s[14]; t[10] = s[2];  t[14] = s[6];
    t[3]  = s[15]; t[7]  = s[3];  t[11] = s[7];  t[15] = s[11];
    if (r < 10) {
      for (int32_t c = 0; c < 4; c++) {
        uint8_t a0 = t[c * 4 + 0], a1 = t[c * 4 + 1];
        uint8_t a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
        uint8_t x0 = aes_xtime(a0), x1 = aes_xtime(a1);
        uint8_t x2 = aes_xtime(a2), x3 = aes_xtime(a3);
        s[c * 4 + 0] = (uint8_t)(x0 ^ x1 ^ a1 ^ a2 ^ a3);
        s[c * 4 + 1] = (uint8_t)(a0 ^ x1 ^ x2 ^ a2 ^ a3);
        s[c * 4 + 2] = (uint8_t)(a0 ^ a1 ^ x2 ^ x3 ^ a3);
        s[c * 4 + 3] = (uint8_t)(x0 ^ a0 ^ a1 ^ a2 ^ x3);
      }
      const uint8_t *rkp = rk + r * 16;
      for (int32_t i = 0; i < 16; i++) s[i] ^= rkp[i];
    } else {
      const uint8_t *rkp = rk + 160;
      for (int32_t i = 0; i < 16; i++) out[i] = (uint8_t)(t[i] ^ rkp[i]);
    }
  }
}

int32_t portable_aes128_ctr_guestva(
    uint64_t dst_va, uint64_t src_va, uint64_t key_va, uint64_t nonce_ctr_va, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(key_va, 16u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(nonce_ctr_va, 16u);
  if (pf != 0) return pf;

  uint8_t key[16], ctr[16], sbox[256], rk[176];
  _Alignas(16) uint8_t ks[16];
  int32_t rc = gva_read_bytes_checked(key_va, key, 16);
  if (rc != 0) return rc;
  rc = gva_read_bytes_checked(nonce_ctr_va, ctr, 16);
  if (rc != 0) return rc;
  aes_sbox_init(sbox);
  aes128_key_expand(key, sbox, rk);

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, dst_va, len, src_va, len);
  int32_t rem = len;
  while (rem > 0) {
    aes128_encrypt_block(rk, sbox, ctr, ks);
    for (int32_t i = 15; i >= 0; i--) {
      ctr[i] = (uint8_t)(ctr[i] + 1u);
      if (ctr[i] != 0u) break;
    }
    int32_t step = rem < 16 ? rem : 16;
    if (step == 16) {
      int32_t ec = kwfex_gva_dual_cursor_ensure(&dc, 16, 16);
      if (ec == 0 && dc.dst_rem >= 16 && dc.src_rem >= 16) {
#ifdef __wasm_simd128__
        v128_t pt = kwfex_back_load_v128(dc.src_off);
        v128_t kv = wasm_v128_load(ks);
        kwfex_back_store_v128(dc.dst_off, wasm_v128_xor(pt, kv));
#else
        for (int32_t i = 0; i < 16; i++) {
          uint32_t b = kwfex_back_load_u8(dc.src_off + (uint64_t)(uint32_t)i);
          kwfex_back_store_u8(dc.dst_off + (uint64_t)(uint32_t)i, b ^ ks[i]);
        }
#endif
        kwfex_gva_dual_cursor_advance(&dc, 16, 16);
        rem -= 16;
        continue;
      }
    }
    uint8_t tmp[16];
    rc = gva_read_bytes_checked(dc.src_va, tmp, step);
    if (rc != 0) return rc;
    for (int32_t i = 0; i < step; i++) tmp[i] ^= ks[i];
    rc = gva_write_bytes_checked(dc.dst_va, tmp, step);
    if (rc != 0) return rc;
    dc.dst_va += (uint64_t)(uint32_t)step;
    dc.src_va += (uint64_t)(uint32_t)step;
    dc.dst_total_rem -= step;
    dc.src_total_rem -= step;
    dc.dst_rem = 0; dc.src_rem = 0; dc.overlap_checked = 0;
    rem -= step;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_histogram_rgba8888_guestva(
    uint64_t dst_bins_va, uint64_t src_va, int32_t pixel_count) {
  if (pixel_count < 0 || pixel_count > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(dst_bins_va, 4096u);
  if (pf != 0) return pf;
  if (pixel_count > 0) {
    pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)pixel_count * 4u);
    if (pf != 0) return pf;
  }

  _Alignas(16) uint32_t bins[1024];
  for (int32_t i = 0; i < 1024; i++) bins[i] = 0u;

  uint64_t s_cur = src_va, s_off = 0;
  int32_t rem = pixel_count * 4;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(s_cur, rem, &s_off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    while (i + 4 <= n) {
      uint32_t px = kwfex_back_load_u32(s_off + (uint64_t)(uint32_t)i);
      uint32_t r = px & 0xffu;
      uint32_t g = (px >> 8) & 0xffu;
      uint32_t b = (px >> 16) & 0xffu;
      uint32_t luma = (r * 77u + g * 150u + b * 29u + 128u) >> 8;
      bins[r]++;
      bins[256u + g]++;
      bins[512u + b]++;
      bins[768u + luma]++;
      i += 4;
    }
    if (i > 0) {
      s_cur += (uint64_t)(uint32_t)i;
      rem -= i;
    } else {
      uint8_t b4[4];
      int32_t rc = gva_read_bytes_checked(s_cur, b4, 4);
      if (rc != 0) return rc;
      uint32_t r = b4[0], g = b4[1], b = b4[2];
      uint32_t luma = (r * 77u + g * 150u + b * 29u + 128u) >> 8;
      bins[r]++;
      bins[256u + g]++;
      bins[512u + b]++;
      bins[768u + luma]++;
      s_cur += 4u;
      rem -= 4;
    }
  }

  /* Single final flush of 4 KiB bins to GuestVA (zero per-pixel writes!). */
  uint64_t d_cur = dst_bins_va, d_off = 0;
  const uint8_t *sp = (const uint8_t *)bins;
  int32_t pos = 0;
  while (pos < 4096) {
    int32_t nd = kwfex_raw_page_slice_write_span(d_cur, 4096 - pos, &d_off);
    if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(d_off, sp + pos, nd);
    d_cur += (uint64_t)(uint32_t)nd;
    pos += nd;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Game-Engine & Crypto Runtime Primitives (Z3_RADIX_RLE_HMAC_CHECK):
 *   1. portable_radix_sort_u32_guestva: 4-pass 8-bit LSD stable radix sort
 *      over hoisted 16-page spans (256-entry count/offset in private mem0).
 *   2. portable_tga_rle_decode_rgba8888_guestva: TGA type-10 32-bit packet RLE
 *      decoder (v128 4-pixel RLE broadcast fill + raw copy_b2b + strict bounds).
 *   3. portable_hmac_sha256_guestva: RFC 2104 / FIPS 198-1 HMAC-SHA256 reusing
 *      sha256_compress() over hoisted 16-page read spans.
 * ============================================================================ */
static int32_t radix_write_u32_slow(uint64_t va, uint32_t val) {
  uint64_t wo = 0;
  if (kwfex_raw_page_slice_write_span(va, 4, &wo) >= 4) {
    kwfex_back_store_u32(wo, val);
    return KWFEX_GVA_ST_OK;
  }
  uint8_t b4[4] = { (uint8_t)val, (uint8_t)(val >> 8), (uint8_t)(val >> 16), (uint8_t)(val >> 24) };
  return gva_write_bytes_checked(va, b4, 4);
}

static int32_t radix_read_u32_checked(uint64_t va, uint32_t *out) {
  uint8_t b4[4];
  int32_t rc = gva_read_bytes_checked(va, b4, 4);
  if (rc != 0) return rc;
  *out = (uint32_t)b4[0] | ((uint32_t)b4[1] << 8) | ((uint32_t)b4[2] << 16) | ((uint32_t)b4[3] << 24);
  return KWFEX_GVA_ST_OK;
}

int32_t portable_radix_sort_u32_guestva(
    uint64_t data_va, uint64_t scratch_va, int32_t count) {
  if (count < 0 || count > 0x0fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint64_t bytes = (uint64_t)(uint32_t)count * 4u;
  if (data_va < scratch_va + bytes && scratch_va < data_va + bytes) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(data_va, bytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_write_span(scratch_va, bytes);
  if (pf != 0) return pf;
  if (count == 1) return KWFEX_GVA_ST_OK;

  uint32_t counts[256];
  uint32_t offsets[256];
  int32_t total_bytes = (int32_t)bytes;

  for (uint32_t pass = 0u; pass < 4u; pass++) {
    uint32_t shift = pass * 8u;
    uint64_t src_va = (pass & 1u) ? scratch_va : data_va;
    uint64_t dst_va = (pass & 1u) ? data_va : scratch_va;
    for (int32_t b = 0; b < 256; b++) counts[b] = 0u;

    /* 1. Histogram pass over hoisted 16-page read spans. */
    uint64_t s_cur = src_va, s_off = 0;
    int32_t rem = total_bytes;
    while (rem > 0) {
      int32_t n = kwfex_raw_page_slice_read_span(s_cur, rem, &s_off);
      if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      if (n >= 4) {
        int32_t i = 0;
        while (i + 4 <= n) {
          uint32_t v = kwfex_back_load_u32(s_off + (uint64_t)(uint32_t)i);
          counts[(v >> shift) & 0xffu]++;
          i += 4;
        }
        s_cur += (uint64_t)(uint32_t)i;
        rem -= i;
      } else {
        uint32_t v = 0u;
        int32_t rc = radix_read_u32_checked(s_cur, &v);
        if (rc != 0) return rc;
        counts[(v >> shift) & 0xffu]++;
        s_cur += 4u;
        rem -= 4;
      }
    }

    uint32_t sum = 0u;
    for (int32_t b = 0; b < 256; b++) {
      offsets[b] = sum;
      sum += counts[b];
    }

    /* 2. Scatter pass (coalesced single-span write fast path when <= maxSpanPages). */
    uint64_t d_span_off = 0;
    int32_t d_span_n = kwfex_raw_page_slice_write_span(dst_va, total_bytes, &d_span_off);
    int32_t dst_contig = (d_span_n == total_bytes);

    s_cur = src_va;
    rem = total_bytes;
    while (rem > 0) {
      int32_t n = kwfex_raw_page_slice_read_span(s_cur, rem, &s_off);
      if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      if (n >= 4) {
        int32_t i = 0;
        while (i + 4 <= n) {
          uint32_t v = kwfex_back_load_u32(s_off + (uint64_t)(uint32_t)i);
          uint32_t pos = offsets[(v >> shift) & 0xffu]++;
          if (dst_contig) {
            kwfex_back_store_u32(d_span_off + (uint64_t)pos * 4u, v);
          } else {
            int32_t rc = radix_write_u32_slow(dst_va + (uint64_t)pos * 4u, v);
            if (rc != 0) return rc;
          }
          i += 4;
        }
        s_cur += (uint64_t)(uint32_t)i;
        rem -= i;
      } else {
        uint32_t v = 0u;
        int32_t rc = radix_read_u32_checked(s_cur, &v);
        if (rc != 0) return rc;
        uint32_t pos = offsets[(v >> shift) & 0xffu]++;
        if (dst_contig) {
          kwfex_back_store_u32(d_span_off + (uint64_t)pos * 4u, v);
        } else {
          if ((rc = radix_write_u32_slow(dst_va + (uint64_t)pos * 4u, v)) != 0) return rc;
        }
        s_cur += 4u;
        rem -= 4;
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_tga_rle_decode_rgba8888_guestva(
    uint64_t dst_va, int32_t dst_pixels, uint64_t src_va, int32_t src_bytes) {
  if (dst_pixels < 0 || src_bytes < 0 || dst_pixels > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (dst_pixels == 0) return KWFEX_GVA_ST_OK;
  if (src_bytes == 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t dst_bytes = (uint64_t)(uint32_t)dst_pixels * 4u;
  uint64_t u_src = (uint64_t)(uint32_t)src_bytes;
  if (dst_va < src_va + u_src && src_va < dst_va + dst_bytes) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, dst_bytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, u_src);
  if (pf != 0) return pf;

  uint64_t s_cur = src_va, s_off = 0;
  int32_t s_rem = 0, s_left = src_bytes;
  uint64_t d_cur = dst_va, d_off = 0;
  int32_t d_rem = 0, d_left_px = dst_pixels;

  while (d_left_px > 0) {
    if (s_left < 1) return -KWFEX_GVA_ST_OVERFLOW;
    if (s_rem < 1) {
      int32_t ns = kwfex_raw_page_slice_read_span(s_cur, s_left, &s_off);
      if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      s_rem = ns;
    }
    uint32_t hdr = kwfex_back_load_u8(s_off);
    s_off += 1u; s_cur += 1u; s_rem -= 1; s_left -= 1;

    int32_t run_px = (int32_t)(hdr & 0x7fu) + 1;
    if (run_px > d_left_px) return -KWFEX_GVA_ST_OVERFLOW;

    if ((hdr & 0x80u) != 0u) {
      if (s_left < 4) return -KWFEX_GVA_ST_OVERFLOW;
      uint32_t px;
      if (s_rem >= 4) {
        px = kwfex_back_load_u32(s_off);
        s_off += 4u; s_rem -= 4;
      } else {
        int32_t rc = radix_read_u32_checked(s_cur, &px);
        if (rc != 0) return rc;
        s_rem = 0;
      }
      s_cur += 4u; s_left -= 4;

#ifdef __wasm_simd128__
      v128_t fill_v = wasm_i32x4_splat((int32_t)px);
#endif
      int32_t k = run_px;
      while (k > 0) {
        if (d_rem < 4) {
          int32_t nd = kwfex_raw_page_slice_write_span(d_cur, d_left_px * 4, &d_off);
          if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
          d_rem = nd;
        }
#ifdef __wasm_simd128__
        if (k >= 4 && d_rem >= 16) {
          kwfex_back_store_v128(d_off, fill_v);
          d_off += 16u; d_cur += 16u; d_rem -= 16; k -= 4; d_left_px -= 4;
          continue;
        }
#endif
        if (d_rem >= 4) {
          kwfex_back_store_u32(d_off, px);
          d_off += 4u; d_cur += 4u; d_rem -= 4;
        } else {
          int32_t rc = radix_write_u32_slow(d_cur, px);
          if (rc != 0) return rc;
          d_cur += 4u; d_rem = 0;
        }
        k -= 1; d_left_px -= 1;
      }
    } else {
      int32_t raw_bytes = run_px * 4;
      if (s_left < raw_bytes) return -KWFEX_GVA_ST_OVERFLOW;
      int32_t copy_rem = raw_bytes;
      while (copy_rem > 0) {
        uint64_t offs[2] = { 0, 0 };
        int32_t n = kwfex_raw_page_slice_rw_span(d_cur, s_cur, copy_rem, offs);
        if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
        kwfex_back_copy_b2b(offs[0], offs[1], n);
        d_cur += (uint64_t)(uint32_t)n;
        s_cur += (uint64_t)(uint32_t)n;
        copy_rem -= n;
      }
      s_left -= raw_bytes; s_rem = 0;
      d_left_px -= run_px; d_rem = 0;
    }
  }
  return KWFEX_GVA_ST_OK;
}

typedef struct {
  uint32_t st[8];
  uint8_t blk[64];
  uint32_t blen;
  uint64_t total_bytes;
} z3_sha256_ctx_t;

static void z3_sha256_init(z3_sha256_ctx_t *ctx) {
  ctx->st[0] = 0x6a09e667u; ctx->st[1] = 0xbb67ae85u;
  ctx->st[2] = 0x3c6ef372u; ctx->st[3] = 0xa54ff53au;
  ctx->st[4] = 0x510e527fu; ctx->st[5] = 0x9b05688cu;
  ctx->st[6] = 0x1f83d9abu; ctx->st[7] = 0x5be0cd19u;
  ctx->blen = 0u;
  ctx->total_bytes = 0u;
}

static void z3_sha256_update_priv(z3_sha256_ctx_t *ctx, const uint8_t *src, uint32_t len) {
  uint32_t i = 0u;
  while (i < len) {
    uint32_t take = 64u - ctx->blen;
    if ((len - i) < take) take = len - i;
    for (uint32_t k = 0u; k < take; k++) ctx->blk[ctx->blen + k] = src[i + k];
    ctx->blen += take;
    i += take;
    if (ctx->blen == 64u) {
      sha256_compress(ctx->st, ctx->blk);
      ctx->blen = 0u;
    }
  }
  ctx->total_bytes += (uint64_t)len;
}

static int32_t z3_sha256_update_gva(z3_sha256_ctx_t *ctx, uint64_t src_va, int32_t len) {
  uint64_t cur = src_va, off = 0;
  int32_t rem = len;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    while (i < n) {
      uint32_t take = 64u - ctx->blen;
      if ((uint32_t)(n - i) < take) take = (uint32_t)(n - i);
      for (uint32_t k = 0u; k < take; k++) {
        ctx->blk[ctx->blen + k] = (uint8_t)kwfex_back_load_u8(off + (uint64_t)(uint32_t)i + (uint64_t)k);
      }
      ctx->blen += take;
      i += (int32_t)take;
      if (ctx->blen == 64u) {
        sha256_compress(ctx->st, ctx->blk);
        ctx->blen = 0u;
      }
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  ctx->total_bytes += (uint64_t)(uint32_t)len;
  return KWFEX_GVA_ST_OK;
}

static void z3_sha256_final(z3_sha256_ctx_t *ctx, uint8_t dig[32]) {
  uint64_t bit_len = ctx->total_bytes * 8u;
  ctx->blk[ctx->blen++] = 0x80u;
  if (ctx->blen > 56u) {
    while (ctx->blen < 64u) ctx->blk[ctx->blen++] = 0u;
    sha256_compress(ctx->st, ctx->blk);
    ctx->blen = 0u;
  }
  while (ctx->blen < 56u) ctx->blk[ctx->blen++] = 0u;
  for (int32_t i = 0; i < 8; i++) {
    ctx->blk[56 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xffu);
  }
  sha256_compress(ctx->st, ctx->blk);
  for (int32_t i = 0; i < 8; i++) {
    dig[i * 4 + 0] = (uint8_t)((ctx->st[i] >> 24) & 0xffu);
    dig[i * 4 + 1] = (uint8_t)((ctx->st[i] >> 16) & 0xffu);
    dig[i * 4 + 2] = (uint8_t)((ctx->st[i] >> 8)  & 0xffu);
    dig[i * 4 + 3] = (uint8_t)( ctx->st[i]        & 0xffu);
  }
}

int32_t portable_hmac_sha256_guestva(
    uint64_t key_va, int32_t key_len,
    uint64_t msg_va, int32_t msg_len,
    uint64_t out32_va) {
  if (key_len < 0 || msg_len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out32_va, 32u);
  if (pf != 0) return pf;
  if (key_len > 0) {
    pf = kwfex_raw_preflight_read_span(key_va, (uint64_t)(uint32_t)key_len);
    if (pf != 0) return pf;
  }
  if (msg_len > 0) {
    pf = kwfex_raw_preflight_read_span(msg_va, (uint64_t)(uint32_t)msg_len);
    if (pf != 0) return pf;
  }

  uint8_t k0[64], ipad[64], opad[64], inner[32], dig[32];
  for (int32_t i = 0; i < 64; i++) k0[i] = 0u;
  z3_sha256_ctx_t ctx;
  if (key_len > 64) {
    z3_sha256_init(&ctx);
    int32_t rc = z3_sha256_update_gva(&ctx, key_va, key_len);
    if (rc != 0) return rc;
    z3_sha256_final(&ctx, k0);
  } else if (key_len > 0) {
    int32_t rc = gva_read_bytes_checked(key_va, k0, key_len);
    if (rc != 0) return rc;
  }
  for (int32_t i = 0; i < 64; i++) {
    ipad[i] = (uint8_t)(k0[i] ^ 0x36u);
    opad[i] = (uint8_t)(k0[i] ^ 0x5cu);
  }

  /* inner = SHA256(ipad || msg) */
  z3_sha256_init(&ctx);
  z3_sha256_update_priv(&ctx, ipad, 64u);
  if (msg_len > 0) {
    int32_t rc = z3_sha256_update_gva(&ctx, msg_va, msg_len);
    if (rc != 0) return rc;
  }
  z3_sha256_final(&ctx, inner);

  /* outer = SHA256(opad || inner) */
  z3_sha256_init(&ctx);
  z3_sha256_update_priv(&ctx, opad, 64u);
  z3_sha256_update_priv(&ctx, inner, 32u);
  z3_sha256_final(&ctx, dig);

  return gva_write_bytes_checked(out32_va, dig, 32);
}

/* ============================================================================
 * Game-Engine / Asset-Streaming / Integrity Kernels (Z3_LZ4_AABB_SHA512_CHECK):
 *   1. portable_lz4_block_decompress_guestva: real LZ4 raw block decompressor
 *      (extended 255 chains, offset=1 fill_b RLE, overlap copy, bulk copy_b2b).
 *   2. portable_aabb_frustum_cull_v128_guestva: 4-wide f32x4 AABB-vs-6-plane
 *      frustum culling (zero extract_lane / replace_lane).
 *   3. portable_sha512_guestva: FIPS 180-4 SHA-512 (80-round u64 compression).
 * ============================================================================ */
static int32_t lz4_read_u8_checked(uint64_t src_va, int32_t *s_pos, int32_t src_len, uint32_t *out) {
  if (*s_pos >= src_len) return -KWFEX_GVA_ST_OVERFLOW;
  uint8_t b = 0u;
  int32_t rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)(*s_pos), &b, 1);
  if (rc != 0) return rc;
  (*s_pos)++;
  *out = (uint32_t)b;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_lz4_block_decompress_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t *out_written) {
  if (dst_cap < 0 || src_len < 0 || out_written == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (dst_cap == 0 && src_len == 0) { *out_written = 0; return KWFEX_GVA_ST_OK; }
  if (src_len == 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t u_dst = (uint64_t)(uint32_t)dst_cap;
  uint64_t u_src = (uint64_t)(uint32_t)src_len;
  if (dst_cap > 0 && dst_va < src_va + u_src && src_va < dst_va + u_dst) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0) {
    pf = kwfex_raw_preflight_write_span(dst_va, u_dst);
    if (pf != 0) return pf;
  }
  pf = kwfex_raw_preflight_read_span(src_va, u_src);
  if (pf != 0) return pf;

  int32_t s_pos = 0, d_pos = 0;
  while (s_pos < src_len) {
    uint32_t tok = 0u;
    int32_t rc = lz4_read_u8_checked(src_va, &s_pos, src_len, &tok);
    if (rc != 0) return rc;

    uint32_t lit_len = tok >> 4;
    if (lit_len == 15u) {
      uint32_t ext = 255u;
      while (ext == 255u) {
        rc = lz4_read_u8_checked(src_va, &s_pos, src_len, &ext);
        if (rc != 0) return rc;
        if (ext > (uint32_t)(dst_cap - d_pos) || lit_len > (uint32_t)(dst_cap - d_pos) - ext) {
          return -KWFEX_GVA_ST_OVERFLOW;
        }
        lit_len += ext;
      }
    }
    if (lit_len > (uint32_t)(src_len - s_pos) || lit_len > (uint32_t)(dst_cap - d_pos)) {
      return -KWFEX_GVA_ST_OVERFLOW;
    }
    int32_t copy_rem = (int32_t)lit_len;
    while (copy_rem > 0) {
      uint64_t offs[2] = { 0, 0 };
      int32_t n = kwfex_raw_page_slice_rw_span(
        dst_va + (uint64_t)(uint32_t)d_pos,
        src_va + (uint64_t)(uint32_t)s_pos,
        copy_rem, offs);
      if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
      kwfex_back_copy_b2b(offs[0], offs[1], n);
      d_pos += n;
      s_pos += n;
      copy_rem -= n;
    }
    if (s_pos == src_len) break;

    uint32_t o0 = 0u, o1 = 0u;
    if ((rc = lz4_read_u8_checked(src_va, &s_pos, src_len, &o0)) != 0 ||
        (rc = lz4_read_u8_checked(src_va, &s_pos, src_len, &o1)) != 0) return rc;
    uint32_t off = o0 | (o1 << 8);
    if (off == 0u || off > (uint32_t)d_pos) return -KWFEX_GVA_ST_OVERFLOW;

    uint32_t match_len = (tok & 0x0fu) + 4u;
    if ((tok & 0x0fu) == 15u) {
      uint32_t ext = 255u;
      while (ext == 255u) {
        rc = lz4_read_u8_checked(src_va, &s_pos, src_len, &ext);
        if (rc != 0) return rc;
        if (ext > (uint32_t)(dst_cap - d_pos) || match_len > (uint32_t)(dst_cap - d_pos) - ext) {
          return -KWFEX_GVA_ST_OVERFLOW;
        }
        match_len += ext;
      }
    }
    if (match_len > (uint32_t)(dst_cap - d_pos)) return -KWFEX_GVA_ST_OVERFLOW;

    if (off == 1u) {
      uint8_t fill_b = 0u;
      rc = gva_read_bytes_checked(dst_va + (uint64_t)(uint32_t)(d_pos - 1), &fill_b, 1);
      if (rc != 0) return rc;
      int32_t frem = (int32_t)match_len;
      while (frem > 0) {
        uint64_t d_off = 0;
        int32_t nd = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)d_pos, frem, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        kwfex_back_fill_b(d_off, (int32_t)fill_b, nd);
        d_pos += nd;
        frem -= nd;
      }
    } else if (off >= match_len) {
      int32_t mrem = (int32_t)match_len;
      while (mrem > 0) {
        uint64_t offs[2] = { 0, 0 };
        int32_t n = kwfex_raw_page_slice_rw_span(
          dst_va + (uint64_t)(uint32_t)d_pos,
          dst_va + (uint64_t)(uint32_t)d_pos - (uint64_t)off,
          mrem, offs);
        if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
        kwfex_back_copy_b2b(offs[0], offs[1], n);
        d_pos += n;
        mrem -= n;
      }
    } else {
      /* Overlapping match (1 < off < match_len): copy in period-safe chunks <= off. */
      int32_t mrem = (int32_t)match_len;
      while (mrem > 0) {
        int32_t step = mrem < (int32_t)off ? mrem : (int32_t)off;
        uint64_t offs[2] = { 0, 0 };
        int32_t n = kwfex_raw_page_slice_rw_span(
          dst_va + (uint64_t)(uint32_t)d_pos,
          dst_va + (uint64_t)(uint32_t)d_pos - (uint64_t)off,
          step, offs);
        if (n > 0) {
          kwfex_back_copy_b2b(offs[0], offs[1], n);
          d_pos += n;
          mrem -= n;
        } else {
          uint8_t b = 0u;
          rc = gva_read_bytes_checked(dst_va + (uint64_t)(uint32_t)d_pos - (uint64_t)off, &b, 1);
          if (rc != 0) return rc;
          rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)d_pos, &b, 1);
          if (rc != 0) return rc;
          d_pos += 1;
          mrem -= 1;
        }
      }
    }
  }
  *out_written = d_pos;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_aabb_frustum_cull_v128_guestva(
    uint64_t out_vis_va, uint64_t aabbs_va, uint64_t planes_va, int32_t count, int32_t use_v128) {
  if (count < 0 || count > 0x05555555) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  int32_t pf = kwfex_raw_preflight_write_span(out_vis_va, (uint64_t)(uint32_t)count);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(aabbs_va, (uint64_t)(uint32_t)count * 24u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(planes_va, 96u);
  if (pf != 0) return pf;

  float pl[6][4];
  int32_t rc = gva_read_bytes_checked(planes_va, (uint8_t *)pl, 96);
  if (rc != 0) return rc;

  uint64_t a_cur = aabbs_va, a_off = 0, d_cur = out_vis_va, d_off = 0;
  int32_t a_rem = 0, d_rem = 0, i = 0;
#ifdef __wasm_simd128__
  v128_t vzero = wasm_f32x4_splat(0.0f);
  v128_t vnx[6], vny[6], vnz[6], vd[6];
  for (int32_t p = 0; p < 6; p++) {
    vnx[p] = wasm_f32x4_splat(pl[p][0]);
    vny[p] = wasm_f32x4_splat(pl[p][1]);
    vnz[p] = wasm_f32x4_splat(pl[p][2]);
    vd[p]  = wasm_f32x4_splat(pl[p][3]);
  }
  _Alignas(16) float mx0[4], my0[4], mz0[4], mx1[4], my1[4], mz1[4];
  _Alignas(16) uint32_t vm[4];
#endif

  while (i < count) {
    if (d_rem < 4) {
      int32_t nd = kwfex_raw_page_slice_write_span(d_cur, count - i, &d_off);
      if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
      d_rem = nd;
    }
    if (a_rem < 96) {
      int32_t na = kwfex_raw_page_slice_read_span(a_cur, (count - i) * 24, &a_off);
      if (na <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      a_rem = na;
    }
#ifdef __wasm_simd128__
    if (use_v128 && (i + 4) <= count && a_rem >= 96 && d_rem >= 4) {
      for (int32_t k = 0; k < 4; k++) {
        uint64_t bo = a_off + (uint64_t)(uint32_t)(k * 24);
        mx0[k] = bits_to_f32(kwfex_back_load_u32(bo + 0u));
        my0[k] = bits_to_f32(kwfex_back_load_u32(bo + 4u));
        mz0[k] = bits_to_f32(kwfex_back_load_u32(bo + 8u));
        mx1[k] = bits_to_f32(kwfex_back_load_u32(bo + 12u));
        my1[k] = bits_to_f32(kwfex_back_load_u32(bo + 16u));
        mz1[k] = bits_to_f32(kwfex_back_load_u32(bo + 20u));
      }
      v128_t minx = wasm_v128_load(mx0), miny = wasm_v128_load(my0), minz = wasm_v128_load(mz0);
      v128_t maxx = wasm_v128_load(mx1), maxy = wasm_v128_load(my1), maxz = wasm_v128_load(mz1);
      v128_t mask = wasm_i32x4_splat(-1);
      for (int32_t p = 0; p < 6; p++) {
        v128_t px = wasm_v128_bitselect(maxx, minx, wasm_f32x4_ge(vnx[p], vzero));
        v128_t py = wasm_v128_bitselect(maxy, miny, wasm_f32x4_ge(vny[p], vzero));
        v128_t pz = wasm_v128_bitselect(maxz, minz, wasm_f32x4_ge(vnz[p], vzero));
        v128_t t0 = wasm_f32x4_add(wasm_f32x4_mul(vnx[p], px), wasm_f32x4_mul(vny[p], py));
        v128_t t1 = wasm_f32x4_add(wasm_f32x4_mul(vnz[p], pz), vd[p]);
        mask = wasm_v128_and(mask, wasm_f32x4_ge(wasm_f32x4_add(t0, t1), vzero));
      }
      wasm_v128_store(vm, mask);
      for (int32_t k = 0; k < 4; k++) {
        kwfex_back_store_u8(d_off + (uint64_t)(uint32_t)k, vm[k] ? 1u : 0u);
      }
      a_off += 96u; a_cur += 96u; a_rem -= 96;
      d_off += 4u;  d_cur += 4u;  d_rem -= 4;
      i += 4;
      continue;
    }
#else
    (void)use_v128;
#endif
    float bx[6];
    if (a_rem >= 24) {
      for (int32_t k = 0; k < 6; k++) bx[k] = bits_to_f32(kwfex_back_load_u32(a_off + (uint64_t)(uint32_t)(k * 4)));
      a_off += 24u; a_rem -= 24;
    } else {
      rc = gva_read_bytes_checked(a_cur, (uint8_t *)bx, 24);
      if (rc != 0) return rc;
      a_rem = 0;
    }
    a_cur += 24u;
    uint32_t vis = 1u;
    for (int32_t p = 0; p < 6; p++) {
      float nx = pl[p][0], ny = pl[p][1], nz = pl[p][2], d = pl[p][3];
      float px = nx >= 0.0f ? bx[3] : bx[0];
      float py = ny >= 0.0f ? bx[4] : bx[1];
      float pz = nz >= 0.0f ? bx[5] : bx[2];
      float t0 = nx * px + ny * py;
      float t1 = nz * pz + d;
      if (t0 + t1 < 0.0f) { vis = 0u; break; }
    }
    kwfex_back_store_u8(d_off, vis);
    d_off += 1u; d_cur += 1u; d_rem -= 1;
    i += 1;
  }
  return KWFEX_GVA_ST_OK;
}

static uint64_t rotr64(uint64_t x, uint32_t n) { return (x >> n) | (x << (64u - n)); }

static void sha512_compress(uint64_t st[8], const uint8_t blk[128]) {
  static const uint64_t K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
  };
  uint64_t w[80];
  for (int32_t i = 0; i < 16; i++) {
    uint64_t v = 0u;
    for (int32_t j = 0; j < 8; j++) v = (v << 8) | (uint64_t)blk[i * 8 + j];
    w[i] = v;
  }
  for (int32_t i = 16; i < 80; i++) {
    uint64_t s0 = rotr64(w[i - 15], 1u) ^ rotr64(w[i - 15], 8u) ^ (w[i - 15] >> 7);
    uint64_t s1 = rotr64(w[i - 2], 19u) ^ rotr64(w[i - 2], 61u) ^ (w[i - 2] >> 6);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint64_t a = st[0], b = st[1], c = st[2], d = st[3];
  uint64_t e = st[4], f = st[5], g = st[6], h = st[7];
  for (int32_t i = 0; i < 80; i++) {
    uint64_t S1 = rotr64(e, 14u) ^ rotr64(e, 18u) ^ rotr64(e, 41u);
    uint64_t ch = (e & f) ^ ((~e) & g);
    uint64_t t1 = h + S1 + ch + K[i] + w[i];
    uint64_t S0 = rotr64(a, 28u) ^ rotr64(a, 34u) ^ rotr64(a, 39u);
    uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint64_t t2 = S0 + maj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  st[0] += a; st[1] += b; st[2] += c; st[3] += d;
  st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

int32_t portable_sha512_guestva(uint64_t src_va, int32_t len, uint64_t out64_va) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out64_va, 64u);
  if (pf != 0) return pf;
  if (len > 0) {
    pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
    if (pf != 0) return pf;
  }

  uint64_t st[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
  };
  uint8_t blk[128];
  uint32_t blen = 0u;
  uint64_t cur = src_va, off = 0;
  int32_t rem = len;

  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    while (i < n) {
      uint32_t take = 128u - blen;
      if ((uint32_t)(n - i) < take) take = (uint32_t)(n - i);
      for (uint32_t k = 0u; k < take; k++) {
        blk[blen + k] = (uint8_t)kwfex_back_load_u8(off + (uint64_t)(uint32_t)i + (uint64_t)k);
      }
      blen += take;
      i += (int32_t)take;
      if (blen == 128u) {
        sha512_compress(st, blk);
        blen = 0u;
      }
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  uint64_t bit_len = (uint64_t)(uint32_t)len * 8u;
  blk[blen++] = 0x80u;
  if (blen > 112u) {
    while (blen < 128u) blk[blen++] = 0u;
    sha512_compress(st, blk);
    blen = 0u;
  }
  while (blen < 120u) blk[blen++] = 0u;
  for (int32_t i = 0; i < 8; i++) {
    blk[120 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xffu);
  }
  sha512_compress(st, blk);

  uint8_t dig[64];
  for (int32_t i = 0; i < 8; i++) {
    for (int32_t j = 0; j < 8; j++) {
      dig[i * 8 + j] = (uint8_t)((st[i] >> (56 - j * 8)) & 0xffu);
    }
  }
  return gva_write_bytes_checked(out64_va, dig, 64);
}

/* ============================================================================
 * TLS 1.3 Auth, Fast Hashing & 3D Skinning (Z3_POLY1305_XXH64_SKIN_CHECK):
 *   1. portable_poly1305_mac_guestva: RFC 8439 Poly1305 (26-bit limb donna-32).
 *   2. portable_xxhash64_guestva: XXH64 4-stripe parallel 64-bit hash.
 *   3. portable_skinned_mesh_4bone_v128_guestva: 4-bone linear-blend skeletal
 *      skinning (f32x4 SIMD128, zero extract_lane / replace_lane).
 * ============================================================================ */
static uint32_t load_le32_u8(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t load_le64_u8(const uint8_t *p) {
  return (uint64_t)load_le32_u8(p) | ((uint64_t)load_le32_u8(p + 4) << 32);
}

static void poly1305_block(
    uint32_t h[5], const uint32_t r[5], const uint32_t s[4],
    const uint8_t blk[16], uint32_t hibit) {
  uint32_t h0 = h[0] + (load_le32_u8(blk + 0) & 0x03ffffffu);
  uint32_t h1 = h[1] + ((load_le32_u8(blk + 3) >> 2) & 0x03ffffffu);
  uint32_t h2 = h[2] + ((load_le32_u8(blk + 6) >> 4) & 0x03ffffffu);
  uint32_t h3 = h[3] + ((load_le32_u8(blk + 9) >> 6) & 0x03ffffffu);
  uint32_t h4 = h[4] + ((load_le32_u8(blk + 12) >> 8) | hibit);

  uint64_t d0 = (uint64_t)h0 * r[0] + (uint64_t)h1 * s[3] + (uint64_t)h2 * s[2] + (uint64_t)h3 * s[1] + (uint64_t)h4 * s[0];
  uint64_t d1 = (uint64_t)h0 * r[1] + (uint64_t)h1 * r[0] + (uint64_t)h2 * s[3] + (uint64_t)h3 * s[2] + (uint64_t)h4 * s[1];
  uint64_t d2 = (uint64_t)h0 * r[2] + (uint64_t)h1 * r[1] + (uint64_t)h2 * r[0] + (uint64_t)h3 * s[3] + (uint64_t)h4 * s[2];
  uint64_t d3 = (uint64_t)h0 * r[3] + (uint64_t)h1 * r[2] + (uint64_t)h2 * r[1] + (uint64_t)h3 * r[0] + (uint64_t)h4 * s[3];
  uint64_t d4 = (uint64_t)h0 * r[4] + (uint64_t)h1 * r[3] + (uint64_t)h2 * r[2] + (uint64_t)h3 * r[1] + (uint64_t)h4 * r[0];

  uint32_t c;
  c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x03ffffffu; d1 += c;
  c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x03ffffffu; d2 += c;
  c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x03ffffffu; d3 += c;
  c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x03ffffffu; d4 += c;
  c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x03ffffffu; h0 += c * 5u;
  c = h0 >> 26; h0 &= 0x03ffffffu; h1 += c;

  h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4;
}

int32_t portable_poly1305_mac_guestva(
    uint64_t out16_va, uint64_t msg_va, int32_t msg_len, uint64_t key32_va) {
  if (msg_len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out16_va, 16u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(key32_va, 32u);
  if (pf != 0) return pf;
  if (msg_len > 0) {
    pf = kwfex_raw_preflight_read_span(msg_va, (uint64_t)(uint32_t)msg_len);
    if (pf != 0) return pf;
  }

  uint8_t key[32];
  int32_t rc = gva_read_bytes_checked(key32_va, key, 32);
  if (rc != 0) return rc;
  key[3] &= 15u; key[7] &= 15u; key[11] &= 15u; key[15] &= 15u;
  key[4] &= 252u; key[8] &= 252u; key[12] &= 252u;

  uint32_t r[5] = {
    load_le32_u8(key + 0) & 0x03ffffffu,
    (load_le32_u8(key + 3) >> 2) & 0x03ffffffu,
    (load_le32_u8(key + 6) >> 4) & 0x03ffffffu,
    (load_le32_u8(key + 9) >> 6) & 0x03ffffffu,
    (load_le32_u8(key + 12) >> 8) & 0x03ffffffu,
  };
  uint32_t s[4] = { r[1] * 5u, r[2] * 5u, r[3] * 5u, r[4] * 5u };
  uint32_t h[5] = { 0u, 0u, 0u, 0u, 0u };

  uint8_t blk[16];
  uint32_t blen = 0u;
  uint64_t cur = msg_va, off = 0;
  int32_t rem = msg_len;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    while (i < n) {
      uint32_t take = 16u - blen;
      if ((uint32_t)(n - i) < take) take = (uint32_t)(n - i);
      for (uint32_t k = 0u; k < take; k++) {
        blk[blen + k] = (uint8_t)kwfex_back_load_u8(off + (uint64_t)(uint32_t)i + (uint64_t)k);
      }
      blen += take;
      i += (int32_t)take;
      if (blen == 16u) {
        poly1305_block(h, r, s, blk, 1u << 24);
        blen = 0u;
      }
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  if (blen > 0u) {
    blk[blen++] = 1u;
    while (blen < 16u) blk[blen++] = 0u;
    poly1305_block(h, r, s, blk, 0u);
  }

  /* Full carry + conditional subtract p = 2^130 - 5 */
  uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4], c;
  c = h1 >> 26; h1 &= 0x03ffffffu; h2 += c;
  c = h2 >> 26; h2 &= 0x03ffffffu; h3 += c;
  c = h3 >> 26; h3 &= 0x03ffffffu; h4 += c;
  c = h4 >> 26; h4 &= 0x03ffffffu; h0 += c * 5u;
  c = h0 >> 26; h0 &= 0x03ffffffu; h1 += c;

  uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x03ffffffu;
  uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x03ffffffu;
  uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x03ffffffu;
  uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x03ffffffu;
  uint32_t g4 = h4 + c - (1u << 26);

  uint32_t mask = (g4 >> 31) - 1u;
  g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
  mask = ~mask;
  h0 = (h0 & mask) | g0;
  h1 = (h1 & mask) | g1;
  h2 = (h2 & mask) | g2;
  h3 = (h3 & mask) | g3;
  h4 = (h4 & mask) | g4;

  uint32_t w0 = h0 | (h1 << 26);
  uint32_t w1 = (h1 >> 6) | (h2 << 20);
  uint32_t w2 = (h2 >> 12) | (h3 << 14);
  uint32_t w3 = (h3 >> 18) | (h4 << 8);

  uint64_t f;
  f = (uint64_t)w0 + load_le32_u8(key + 16);                w0 = (uint32_t)f;
  f = (uint64_t)w1 + load_le32_u8(key + 20) + (f >> 32);    w1 = (uint32_t)f;
  f = (uint64_t)w2 + load_le32_u8(key + 24) + (f >> 32);    w2 = (uint32_t)f;
  f = (uint64_t)w3 + load_le32_u8(key + 28) + (f >> 32);    w3 = (uint32_t)f;

  uint8_t tag[16];
  uint32_t ws[4] = { w0, w1, w2, w3 };
  for (int32_t i = 0; i < 4; i++) {
    tag[i * 4 + 0] = (uint8_t)ws[i];
    tag[i * 4 + 1] = (uint8_t)(ws[i] >> 8);
    tag[i * 4 + 2] = (uint8_t)(ws[i] >> 16);
    tag[i * 4 + 3] = (uint8_t)(ws[i] >> 24);
  }
  return gva_write_bytes_checked(out16_va, tag, 16);
}

static uint64_t rotl64(uint64_t x, uint32_t n) { return (x << n) | (x >> (64u - n)); }

static uint64_t xxh64_round(uint64_t acc, uint64_t input) {
  acc += input * 0xC2B2AE3D27D4EB4FULL;
  acc = rotl64(acc, 31u);
  return acc * 0x9E3779B185EBCA87ULL;
}

static uint64_t xxh64_merge(uint64_t acc, uint64_t val) {
  acc ^= xxh64_round(0u, val);
  return acc * 0x9E3779B185EBCA87ULL + 0x85EBCA77C2B2AE63ULL;
}

int32_t portable_xxhash64_guestva(
    uint64_t out8_va, uint64_t src_va, int32_t len, uint64_t seed) {
  static const uint64_t P1 = 0x9E3779B185EBCA87ULL;
  static const uint64_t P2 = 0xC2B2AE3D27D4EB4FULL;
  static const uint64_t P3 = 0x165667B19E3779F9ULL;
  static const uint64_t P5 = 0x27D4EB2F165667C5ULL;
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out8_va, 8u);
  if (pf != 0) return pf;
  if (len > 0) {
    pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
    if (pf != 0) return pf;
  }

  uint64_t h64;
  uint8_t buf[32];
  uint32_t blen = 0u;
  uint64_t cur = src_va, off = 0;
  int32_t rem = len;

  if (len >= 32) {
    uint64_t v1 = seed + P1 + P2;
    uint64_t v2 = seed + P2;
    uint64_t v3 = seed;
    uint64_t v4 = seed - P1;
    while (rem > 0) {
      int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
      if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      int32_t i = 0;
      while (i < n) {
        if (blen == 0u && (n - i) >= 32) {
          uint64_t bo = off + (uint64_t)(uint32_t)i;
          v1 = xxh64_round(v1, kwfex_back_load_u64(bo + 0u));
          v2 = xxh64_round(v2, kwfex_back_load_u64(bo + 8u));
          v3 = xxh64_round(v3, kwfex_back_load_u64(bo + 16u));
          v4 = xxh64_round(v4, kwfex_back_load_u64(bo + 24u));
          i += 32;
          continue;
        }
        uint32_t take = 32u - blen;
        if ((uint32_t)(n - i) < take) take = (uint32_t)(n - i);
        for (uint32_t k = 0u; k < take; k++) {
          buf[blen + k] = (uint8_t)kwfex_back_load_u8(off + (uint64_t)(uint32_t)i + (uint64_t)k);
        }
        blen += take;
        i += (int32_t)take;
        if (blen == 32u) {
          v1 = xxh64_round(v1, load_le64_u8(buf + 0));
          v2 = xxh64_round(v2, load_le64_u8(buf + 8));
          v3 = xxh64_round(v3, load_le64_u8(buf + 16));
          v4 = xxh64_round(v4, load_le64_u8(buf + 24));
          blen = 0u;
        }
      }
      cur += (uint64_t)(uint32_t)n;
      rem -= n;
    }
    h64 = rotl64(v1, 1u) + rotl64(v2, 7u) + rotl64(v3, 12u) + rotl64(v4, 18u);
    h64 = xxh64_merge(h64, v1);
    h64 = xxh64_merge(h64, v2);
    h64 = xxh64_merge(h64, v3);
    h64 = xxh64_merge(h64, v4);
  } else {
    h64 = seed + P5;
    if (len > 0) {
      int32_t rc = gva_read_bytes_checked(src_va, buf, len);
      if (rc != 0) return rc;
      blen = (uint32_t)len;
    }
  }

  h64 += (uint64_t)(uint32_t)len;
  uint32_t p = 0u;
  while (p + 8u <= blen) {
    h64 ^= xxh64_round(0u, load_le64_u8(buf + p));
    h64 = rotl64(h64, 27u) * P1 + 0x85EBCA77C2B2AE63ULL;
    p += 8u;
  }
  if (p + 4u <= blen) {
    h64 ^= (uint64_t)load_le32_u8(buf + p) * P1;
    h64 = rotl64(h64, 23u) * P2 + P3;
    p += 4u;
  }
  while (p < blen) {
    h64 ^= (uint64_t)buf[p] * P5;
    h64 = rotl64(h64, 11u) * P1;
    p++;
  }

  h64 ^= h64 >> 33;
  h64 *= P2;
  h64 ^= h64 >> 29;
  h64 *= P3;
  h64 ^= h64 >> 32;

  uint8_t out[8];
  for (int32_t i = 0; i < 8; i++) out[i] = (uint8_t)((h64 >> (i * 8)) & 0xffu);
  return gva_write_bytes_checked(out8_va, out, 8);
}

int32_t portable_skinned_mesh_4bone_v128_guestva(
    uint64_t out_pos_va, uint64_t verts_va, uint64_t bones_va,
    int32_t vert_count, int32_t bone_count, int32_t use_v128) {
  if (vert_count < 0 || vert_count > 0x03ffffff || bone_count < 1 || bone_count > 64) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (vert_count == 0) return KWFEX_GVA_ST_OK;
  int32_t pf = kwfex_raw_preflight_write_span(out_pos_va, (uint64_t)(uint32_t)vert_count * 16u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(verts_va, (uint64_t)(uint32_t)vert_count * 36u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(bones_va, (uint64_t)(uint32_t)bone_count * 64u);
  if (pf != 0) return pf;

  /* Stage up to 64 bone matrices once into private mem0 (zero per-vertex GuestVA bone reads!). */
  _Alignas(16) float bones[64 * 16];
  int32_t rc = gva_read_bytes_checked(bones_va, (uint8_t *)bones, bone_count * 64);
  if (rc != 0) return rc;

  uint64_t v_cur = verts_va, v_off = 0, d_cur = out_pos_va, d_off = 0;
  int32_t v_rem = 0, d_rem = 0;
  for (int32_t i = 0; i < vert_count; i++) {
    uint8_t vb[36];
    if (v_rem < 36) {
      int32_t nv = kwfex_raw_page_slice_read_span(v_cur, (vert_count - i) * 36, &v_off);
      if (nv <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      v_rem = nv;
    }
    if (v_rem >= 36) {
      kwfex_back_copy_b2p(vb, v_off, 36);
      v_off += 36u; v_rem -= 36;
    } else {
      rc = gva_read_bytes_checked(v_cur, vb, 36);
      if (rc != 0) return rc;
      v_rem = 0;
    }
    v_cur += 36u;

    float px = bits_to_f32(load_le32_u8(vb + 0));
    float py = bits_to_f32(load_le32_u8(vb + 4));
    float pz = bits_to_f32(load_le32_u8(vb + 8));
    float pw = bits_to_f32(load_le32_u8(vb + 12));
    uint8_t bi[4] = { vb[16], vb[17], vb[18], vb[19] };
    float wt[4] = {
      bits_to_f32(load_le32_u8(vb + 20)),
      bits_to_f32(load_le32_u8(vb + 24)),
      bits_to_f32(load_le32_u8(vb + 28)),
      bits_to_f32(load_le32_u8(vb + 32)),
    };
    if (bi[0] >= (uint32_t)bone_count || bi[1] >= (uint32_t)bone_count ||
        bi[2] >= (uint32_t)bone_count || bi[3] >= (uint32_t)bone_count) {
      return -KWFEX_GVA_ST_OVERFLOW;
    }

    if (d_rem < 16) {
      int32_t nd = kwfex_raw_page_slice_write_span(d_cur, (vert_count - i) * 16, &d_off);
      if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
      d_rem = nd;
    }

#ifdef __wasm_simd128__
    if (use_v128 && d_rem >= 16) {
      v128_t vx = wasm_f32x4_splat(px);
      v128_t vy = wasm_f32x4_splat(py);
      v128_t vz = wasm_f32x4_splat(pz);
      v128_t vw = wasm_f32x4_splat(pw);
      v128_t acc = wasm_f32x4_splat(0.0f);
      for (int32_t k = 0; k < 4; k++) {
        const float *m = bones + (int32_t)bi[k] * 16;
        v128_t t0 = wasm_f32x4_add(wasm_f32x4_mul(wasm_v128_load(m + 0), vx),
                                   wasm_f32x4_mul(wasm_v128_load(m + 4), vy));
        v128_t t1 = wasm_f32x4_add(wasm_f32x4_mul(wasm_v128_load(m + 8), vz),
                                   wasm_f32x4_mul(wasm_v128_load(m + 12), vw));
        acc = wasm_f32x4_add(acc, wasm_f32x4_mul(wasm_f32x4_add(t0, t1), wasm_f32x4_splat(wt[k])));
      }
      kwfex_back_store_v128(d_off, acc);
      d_off += 16u; d_cur += 16u; d_rem -= 16;
      continue;
    }
#else
    (void)use_v128;
#endif
    float acc[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    for (int32_t k = 0; k < 4; k++) {
      const float *m = bones + (int32_t)bi[k] * 16;
      float wk = wt[k];
      for (int32_t row = 0; row < 4; row++) {
        float t0 = m[0 + row] * px + m[4 + row] * py;
        float t1 = m[8 + row] * pz + m[12 + row] * pw;
        acc[row] += (t0 + t1) * wk;
      }
    }
    if (d_rem >= 16) {
      kwfex_back_copy_p2b(d_off, acc, 16);
      d_off += 16u; d_rem -= 16;
    } else {
      rc = gva_write_bytes_checked(d_cur, (const uint8_t *)acc, 16);
      if (rc != 0) return rc;
      d_rem = 0;
    }
    d_cur += 16u;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * TLS 1.3 AEAD Fused LTO + 1024-pt Radix-2 FFT + QOI Decoder
 * (Z3_AEAD_LTO_FFT_QOI_CHECK):
 *   1. portable_chacha20_poly1305_aead_fused_guestva:
 *        Fused RFC 8439 ChaCha20-Poly1305 AEAD (mode 0=seal, 1=open).
 *        1 KiB private mem0 L1 strip eliminates 2nd pass over ciphertext on seal;
 *        open verifies tag constant-time (-4) BEFORE writing a single dst byte!
 *   2. portable_fft_radix2_f32_guestva:
 *        Iterative power-of-2 (2..1024) Cooley-Tukey complex f32 FFT/IFFT in
 *        private mem0 (freestanding f64 Taylor sincos, zero libm deps).
 *   3. portable_qoi_decode_rgba8888_guestva:
 *        Official QOI v1.0 lossless RGBA8888 decoder (all 6 opcodes + 64-entry
 *        running table + 14 B header + 8 B end marker check).
 * ============================================================================ */
typedef struct {
  uint32_t r[5];
  uint32_t s[4];
  uint32_t h[5];
  uint8_t pad_key[16];
  uint8_t blk[16];
  uint32_t blen;
} z3_poly1305_ctx_t;

static void z3_poly1305_init(z3_poly1305_ctx_t *ctx, const uint8_t key32[32]) {
  uint8_t k[16];
  for (int32_t i = 0; i < 16; i++) { k[i] = key32[i]; ctx->pad_key[i] = key32[16 + i]; }
  k[3] &= 15u; k[7] &= 15u; k[11] &= 15u; k[15] &= 15u;
  k[4] &= 252u; k[8] &= 252u; k[12] &= 252u;
  ctx->r[0] = load_le32_u8(k + 0) & 0x03ffffffu;
  ctx->r[1] = (load_le32_u8(k + 3) >> 2) & 0x03ffffffu;
  ctx->r[2] = (load_le32_u8(k + 6) >> 4) & 0x03ffffffu;
  ctx->r[3] = (load_le32_u8(k + 9) >> 6) & 0x03ffffffu;
  ctx->r[4] = (load_le32_u8(k + 12) >> 8) & 0x03ffffffu;
  ctx->s[0] = ctx->r[1] * 5u; ctx->s[1] = ctx->r[2] * 5u;
  ctx->s[2] = ctx->r[3] * 5u; ctx->s[3] = ctx->r[4] * 5u;
  for (int32_t i = 0; i < 5; i++) ctx->h[i] = 0u;
  ctx->blen = 0u;
}

static void z3_poly1305_update(z3_poly1305_ctx_t *ctx, const uint8_t *data, int32_t len) {
  int32_t i = 0;
  while (i < len) {
    uint32_t take = 16u - ctx->blen;
    if ((uint32_t)(len - i) < take) take = (uint32_t)(len - i);
    for (uint32_t k = 0u; k < take; k++) ctx->blk[ctx->blen + k] = data[i + (int32_t)k];
    ctx->blen += take;
    i += (int32_t)take;
    if (ctx->blen == 16u) {
      poly1305_block(ctx->h, ctx->r, ctx->s, ctx->blk, 1u << 24);
      ctx->blen = 0u;
    }
  }
}

static void z3_poly1305_pad16(z3_poly1305_ctx_t *ctx) {
  static const uint8_t zeros[16] = { 0 };
  if (ctx->blen != 0u) z3_poly1305_update(ctx, zeros, (int32_t)(16u - ctx->blen));
}

static void z3_poly1305_final(z3_poly1305_ctx_t *ctx, uint8_t tag[16]) {
  if (ctx->blen > 0u) {
    ctx->blk[ctx->blen++] = 1u;
    while (ctx->blen < 16u) ctx->blk[ctx->blen++] = 0u;
    poly1305_block(ctx->h, ctx->r, ctx->s, ctx->blk, 0u);
  }
  uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4], c;
  c = h1 >> 26; h1 &= 0x03ffffffu; h2 += c;
  c = h2 >> 26; h2 &= 0x03ffffffu; h3 += c;
  c = h3 >> 26; h3 &= 0x03ffffffu; h4 += c;
  c = h4 >> 26; h4 &= 0x03ffffffu; h0 += c * 5u;
  c = h0 >> 26; h0 &= 0x03ffffffu; h1 += c;

  uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x03ffffffu;
  uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x03ffffffu;
  uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x03ffffffu;
  uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x03ffffffu;
  uint32_t g4 = h4 + c - (1u << 26);

  uint32_t mask = (g4 >> 31) - 1u;
  h0 = (h0 & ~mask) | (g0 & mask);
  h1 = (h1 & ~mask) | (g1 & mask);
  h2 = (h2 & ~mask) | (g2 & mask);
  h3 = (h3 & ~mask) | (g3 & mask);
  h4 = (h4 & ~mask) | (g4 & mask);

  uint32_t w0 = h0 | (h1 << 26);
  uint32_t w1 = (h1 >> 6) | (h2 << 20);
  uint32_t w2 = (h2 >> 12) | (h3 << 14);
  uint32_t w3 = (h3 >> 18) | (h4 << 8);

  uint64_t f;
  f = (uint64_t)w0 + load_le32_u8(ctx->pad_key + 0);             w0 = (uint32_t)f;
  f = (uint64_t)w1 + load_le32_u8(ctx->pad_key + 4) + (f >> 32); w1 = (uint32_t)f;
  f = (uint64_t)w2 + load_le32_u8(ctx->pad_key + 8) + (f >> 32); w2 = (uint32_t)f;
  f = (uint64_t)w3 + load_le32_u8(ctx->pad_key + 12) + (f >> 32); w3 = (uint32_t)f;

  uint32_t ws[4] = { w0, w1, w2, w3 };
  for (int32_t i = 0; i < 4; i++) {
    tag[i * 4 + 0] = (uint8_t)ws[i];
    tag[i * 4 + 1] = (uint8_t)(ws[i] >> 8);
    tag[i * 4 + 2] = (uint8_t)(ws[i] >> 16);
    tag[i * 4 + 3] = (uint8_t)(ws[i] >> 24);
  }
}

static int32_t z3_poly1305_feed_gva(z3_poly1305_ctx_t *ctx, uint64_t va, int32_t len) {
  _Alignas(16) uint8_t tmp[1024];
  uint64_t cur = va, off = 0;
  int32_t rem = len;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t pos = 0;
    while (pos < n) {
      int32_t take = (n - pos) < 1024 ? (n - pos) : 1024;
      kwfex_back_copy_b2p(tmp, off + (uint64_t)(uint32_t)pos, take);
      z3_poly1305_update(ctx, tmp, take);
      pos += take;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

static void z3_chacha_xor_priv(
    const uint32_t key[8], const uint32_t nonce[3], uint32_t *counter,
    uint8_t *buf, int32_t len) {
  _Alignas(16) uint8_t ks[64];
  int32_t pos = 0;
  while (pos < len) {
    int32_t take = (len - pos) < 64 ? (len - pos) : 64;
#ifdef __wasm_simd128__
    v128_t kv[4];
    chacha20_block_v128(key, nonce, (*counter)++, kv);
    if (take == 64) {
      for (int32_t b = 0; b < 4; b++) {
        v128_t d = wasm_v128_load(buf + pos + b * 16);
        wasm_v128_store(buf + pos + b * 16, wasm_v128_xor(d, kv[b]));
      }
    } else {
      for (int32_t b = 0; b < 4; b++) wasm_v128_store(ks + b * 16, kv[b]);
      for (int32_t k = 0; k < take; k++) buf[pos + k] ^= ks[k];
    }
#else
    chacha20_block_scalar(key, nonce, (*counter)++, ks);
    for (int32_t k = 0; k < take; k++) buf[pos + k] ^= ks[k];
#endif
    pos += take;
  }
}

static void put_le64_u8(uint8_t *p, uint64_t v) {
  for (int32_t i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
}

int32_t portable_chacha20_poly1305_aead_fused_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t len,
    uint64_t aad_va, int32_t aad_len,
    uint64_t key32_va, uint64_t nonce12_va,
    uint64_t tag16_va, int32_t mode) {
  if (len < 0 || aad_len < 0 || (mode != 0 && mode != 1)) return -KWFEX_GVA_ST_OVERFLOW;
  if (len > 0 && dst_va < src_va + (uint64_t)(uint32_t)len && src_va < dst_va + (uint64_t)(uint32_t)len) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (len > 0) {
    pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)len);
    if (pf != 0) return pf;
    pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
    if (pf != 0) return pf;
  }
  if (aad_len > 0) {
    pf = kwfex_raw_preflight_read_span(aad_va, (uint64_t)(uint32_t)aad_len);
    if (pf != 0) return pf;
  }
  pf = kwfex_raw_preflight_read_span(key32_va, 32u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(nonce12_va, 12u);
  if (pf != 0) return pf;
  pf = (mode == 0)
    ? kwfex_raw_preflight_write_span(tag16_va, 16u)
    : kwfex_raw_preflight_read_span(tag16_va, 16u);
  if (pf != 0) return pf;

  uint8_t key_b[32], nonce_b[12], otk[64];
  int32_t rc;
  if ((rc = gva_read_bytes_checked(key32_va, key_b, 32)) != 0 ||
      (rc = gva_read_bytes_checked(nonce12_va, nonce_b, 12)) != 0) return rc;
  uint32_t key[8], nonce[3];
  for (int32_t i = 0; i < 8; i++) key[i] = load_le32_u8(key_b + i * 4);
  for (int32_t i = 0; i < 3; i++) nonce[i] = load_le32_u8(nonce_b + i * 4);
  chacha20_block_scalar(key, nonce, 0u, otk);

  z3_poly1305_ctx_t pctx;
  z3_poly1305_init(&pctx, otk);
  if (aad_len > 0 && (rc = z3_poly1305_feed_gva(&pctx, aad_va, aad_len)) != 0) return rc;
  z3_poly1305_pad16(&pctx);

  uint8_t lens16[16];
  put_le64_u8(lens16 + 0, (uint64_t)(uint32_t)aad_len);
  put_le64_u8(lens16 + 8, (uint64_t)(uint32_t)len);

  _Alignas(16) uint8_t strip[1024];
  uint32_t ctr = 1u;

  if (mode == 1) {
    /* Verify tag constant-time BEFORE writing a single byte to dst_va! */
    uint8_t exp_tag[16], got_tag[16];
    if ((rc = gva_read_bytes_checked(tag16_va, exp_tag, 16)) != 0) return rc;
    if (len > 0 && (rc = z3_poly1305_feed_gva(&pctx, src_va, len)) != 0) return rc;
    z3_poly1305_pad16(&pctx);
    z3_poly1305_update(&pctx, lens16, 16);
    z3_poly1305_final(&pctx, got_tag);
    uint32_t diff = 0u;
    for (int32_t i = 0; i < 16; i++) diff |= (uint32_t)(got_tag[i] ^ exp_tag[i]);
    if (diff != 0u) return -4; /* AUTH_TAG_MISMATCH, zero dst bytes mutated */
  }

  /* Fused 1 KiB private L1 strip loop (seal encrypts + authenticates in 1 pass!). */
  uint64_t s_cur = src_va, d_cur = dst_va, s_off = 0, d_off = 0;
  int32_t s_rem = 0, d_rem = 0, left = len;
  while (left > 0) {
    int32_t chunk = left < 1024 ? left : 1024;
    int32_t got = 0;
    while (got < chunk) {
      if (s_rem <= 0) {
        int32_t ns = kwfex_raw_page_slice_read_span(s_cur, left - got, &s_off);
        if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        s_rem = ns;
      }
      int32_t take = (chunk - got) < s_rem ? (chunk - got) : s_rem;
      kwfex_back_copy_b2p(strip + got, s_off, take);
      s_off += (uint64_t)(uint32_t)take;
      s_cur += (uint64_t)(uint32_t)take;
      s_rem -= take;
      got += take;
    }
    z3_chacha_xor_priv(key, nonce, &ctr, strip, chunk);
    if (mode == 0) z3_poly1305_update(&pctx, strip, chunk);
    int32_t put = 0;
    while (put < chunk) {
      if (d_rem <= 0) {
        int32_t nd = kwfex_raw_page_slice_write_span(d_cur, left - put, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        d_rem = nd;
      }
      int32_t take = (chunk - put) < d_rem ? (chunk - put) : d_rem;
      kwfex_back_copy_p2b(d_off, strip + put, take);
      d_off += (uint64_t)(uint32_t)take;
      d_cur += (uint64_t)(uint32_t)take;
      d_rem -= take;
      put += take;
    }
    left -= chunk;
  }

  if (mode == 0) {
    uint8_t tag[16];
    z3_poly1305_pad16(&pctx);
    z3_poly1305_update(&pctx, lens16, 16);
    z3_poly1305_final(&pctx, tag);
    return gva_write_bytes_checked(tag16_va, tag, 16);
  }
  return KWFEX_GVA_ST_OK;
}

static void z3_sincos_f64(double x, double *out_s, double *out_c) {
  /* x expected in [-pi, pi]; 12-term Taylor gives ~1e-15 accuracy. */
  double x2 = x * x;
  double s = x, st = x;
  double c = 1.0, ct = 1.0;
  for (int32_t k = 1; k <= 12; k++) {
    double d1 = (double)(2 * k - 1);
    double d2 = (double)(2 * k);
    ct = -ct * x2 / (d1 * d2);
    c += ct;
    st = -st * x2 / (d2 * (d2 + 1.0));
    s += st;
  }
  *out_s = s;
  *out_c = c;
}

int32_t portable_fft_radix2_f32_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t n, int32_t inverse) {
  if (n < 2 || n > 1024 || (n & (n - 1)) != 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t bytes = (uint64_t)(uint32_t)n * 8u;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, bytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, bytes);
  if (pf != 0) return pf;

  _Alignas(16) float re[1024], im[1024];
  uint64_t s_cur = src_va, s_off = 0;
  int32_t s_rem = 0;
  for (int32_t i = 0; i < n; i++) {
    if (s_rem < 8) {
      int32_t ns = kwfex_raw_page_slice_read_span(s_cur, (n - i) * 8, &s_off);
      if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      s_rem = ns;
    }
    if (s_rem >= 8) {
      re[i] = bits_to_f32(kwfex_back_load_u32(s_off));
      im[i] = bits_to_f32(kwfex_back_load_u32(s_off + 4u));
      s_off += 8u; s_rem -= 8;
    } else {
      uint8_t b8[8];
      int32_t rc = gva_read_bytes_checked(s_cur, b8, 8);
      if (rc != 0) return rc;
      re[i] = bits_to_f32(load_le32_u8(b8));
      im[i] = bits_to_f32(load_le32_u8(b8 + 4));
      s_rem = 0;
    }
    s_cur += 8u;
  }

  /* Bit-reversal permutation */
  for (int32_t i = 1, j = 0; i < n; i++) {
    int32_t bit = n >> 1;
    while (j & bit) { j ^= bit; bit >>= 1; }
    j ^= bit;
    if (i < j) {
      float tr = re[i]; re[i] = re[j]; re[j] = tr;
      float ti = im[i]; im[i] = im[j]; im[j] = ti;
    }
  }

  /* Iterative Cooley-Tukey stages (double twiddles -> zero cumulative drift) */
  const double kPi = 3.14159265358979323846;
  for (int32_t len = 2; len <= n; len <<= 1) {
    double ang = (inverse ? 2.0 : -2.0) * kPi / (double)len;
    double wlen_i = 0.0, wlen_r = 1.0;
    z3_sincos_f64(ang, &wlen_i, &wlen_r);
    int32_t half = len >> 1;
    for (int32_t i = 0; i < n; i += len) {
      double wr = 1.0, wi = 0.0;
      for (int32_t j = 0; j < half; j++) {
        float ur = re[i + j], ui = im[i + j];
        float xr = re[i + j + half], xi = im[i + j + half];
        float fwr = (float)wr, fwi = (float)wi;
        float vr = xr * fwr - xi * fwi;
        float vi = xr * fwi + xi * fwr;
        re[i + j] = ur + vr;
        im[i + j] = ui + vi;
        re[i + j + half] = ur - vr;
        im[i + j + half] = ui - vi;
        double nwr = wr * wlen_r - wi * wlen_i;
        double nwi = wr * wlen_i + wi * wlen_r;
        wr = nwr; wi = nwi;
      }
    }
  }

  if (inverse) {
    float inv_n = 1.0f / (float)n;
    for (int32_t i = 0; i < n; i++) { re[i] *= inv_n; im[i] *= inv_n; }
  }

  /* Flush interleaved output once via 128-point private strip + copy_p2b. */
  _Alignas(16) float strip[256];
  uint64_t d_cur = dst_va, d_off = 0;
  int32_t d_rem = 0;
  for (int32_t base = 0; base < n; base += 128) {
    int32_t chunk = (n - base) < 128 ? (n - base) : 128;
    for (int32_t k = 0; k < chunk; k++) {
      strip[k * 2 + 0] = re[base + k];
      strip[k * 2 + 1] = im[base + k];
    }
    int32_t c_bytes = chunk * 8;
    const uint8_t *sp = (const uint8_t *)strip;
    int32_t pos = 0;
    while (pos < c_bytes) {
      if (d_rem <= 0) {
        int32_t nd = kwfex_raw_page_slice_write_span(d_cur, (n - base) * 8 - pos, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        d_rem = nd;
      }
      int32_t take = (c_bytes - pos) < d_rem ? (c_bytes - pos) : d_rem;
      kwfex_back_copy_p2b(d_off, sp + pos, take);
      d_off += (uint64_t)(uint32_t)take;
      d_cur += (uint64_t)(uint32_t)take;
      d_rem -= take;
      pos += take;
    }
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t qoi_read_u8(uint64_t src_va, int32_t *pos, int32_t end_pos, uint32_t *out) {
  if (*pos >= end_pos) return -KWFEX_GVA_ST_OVERFLOW;
  uint8_t b = 0u;
  int32_t rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)(*pos), &b, 1);
  if (rc != 0) return rc;
  (*pos)++;
  *out = (uint32_t)b;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_qoi_decode_rgba8888_guestva(
    uint64_t dst_va, int32_t dst_max_pixels,
    uint64_t src_va, int32_t src_len,
    int32_t *out_w, int32_t *out_h) {
  if (dst_max_pixels < 0 || src_len < 22 || out_w == 0 || out_h == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_max_pixels > 0) {
    pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_max_pixels * 4u);
    if (pf != 0) return pf;
  }
  pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len);
  if (pf != 0) return pf;

  uint8_t hdr[14], endm[8];
  int32_t rc;
  if ((rc = gva_read_bytes_checked(src_va, hdr, 14)) != 0 ||
      (rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)(src_len - 8), endm, 8)) != 0) {
    return rc;
  }
  if (hdr[0] != 'q' || hdr[1] != 'o' || hdr[2] != 'i' || hdr[3] != 'f') return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t w = ((uint32_t)hdr[4] << 24) | ((uint32_t)hdr[5] << 16) | ((uint32_t)hdr[6] << 8) | hdr[7];
  uint32_t h = ((uint32_t)hdr[8] << 24) | ((uint32_t)hdr[9] << 16) | ((uint32_t)hdr[10] << 8) | hdr[11];
  if (w == 0u || h == 0u || (hdr[12] != 3u && hdr[12] != 4u) || hdr[13] > 1u) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if ((uint64_t)w * (uint64_t)h > (uint64_t)(uint32_t)dst_max_pixels) return -KWFEX_GVA_ST_OVERFLOW;
  if (endm[0] || endm[1] || endm[2] || endm[3] || endm[4] || endm[5] || endm[6] || endm[7] != 1u) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }

  uint32_t total_px = w * h;
  uint8_t idx[64][4];
  for (int32_t i = 0; i < 64; i++) { idx[i][0] = 0u; idx[i][1] = 0u; idx[i][2] = 0u; idx[i][3] = 0u; }
  uint8_t r = 0u, g = 0u, b = 0u, a = 255u;
  int32_t run = 0, s_pos = 14, end_pos = src_len - 8;

  uint64_t d_cur = dst_va, d_off = 0;
  int32_t d_rem = 0;
  uint32_t strip[256];
  uint32_t s_count = 0u;

  for (uint32_t px = 0u; px < total_px; px++) {
    if (run > 0) {
      run--;
    } else if (s_pos < end_pos) {
      uint32_t b1 = 0u;
      if ((rc = qoi_read_u8(src_va, &s_pos, end_pos, &b1)) != 0) return rc;
      if (b1 == 0xfeu) {
        uint32_t nr = 0u, ng = 0u, nb = 0u;
        if ((rc = qoi_read_u8(src_va, &s_pos, end_pos, &nr)) != 0 ||
            (rc = qoi_read_u8(src_va, &s_pos, end_pos, &ng)) != 0 ||
            (rc = qoi_read_u8(src_va, &s_pos, end_pos, &nb)) != 0) return rc;
        r = (uint8_t)nr; g = (uint8_t)ng; b = (uint8_t)nb;
      } else if (b1 == 0xffu) {
        uint32_t nr = 0u, ng = 0u, nb = 0u, na = 0u;
        if ((rc = qoi_read_u8(src_va, &s_pos, end_pos, &nr)) != 0 ||
            (rc = qoi_read_u8(src_va, &s_pos, end_pos, &ng)) != 0 ||
            (rc = qoi_read_u8(src_va, &s_pos, end_pos, &nb)) != 0 ||
            (rc = qoi_read_u8(src_va, &s_pos, end_pos, &na)) != 0) return rc;
        r = (uint8_t)nr; g = (uint8_t)ng; b = (uint8_t)nb; a = (uint8_t)na;
      } else if ((b1 & 0xc0u) == 0x00u) {
        r = idx[b1][0]; g = idx[b1][1]; b = idx[b1][2]; a = idx[b1][3];
      } else if ((b1 & 0xc0u) == 0x40u) {
        r = (uint8_t)(r + ((b1 >> 4) & 3u) - 2u);
        g = (uint8_t)(g + ((b1 >> 2) & 3u) - 2u);
        b = (uint8_t)(b + (b1 & 3u) - 2u);
      } else if ((b1 & 0xc0u) == 0x80u) {
        uint32_t b2 = 0u;
        if ((rc = qoi_read_u8(src_va, &s_pos, end_pos, &b2)) != 0) return rc;
        uint32_t dg = (b1 & 0x3fu) - 32u;
        r = (uint8_t)(r + dg - 8u + ((b2 >> 4) & 0x0fu));
        g = (uint8_t)(g + dg);
        b = (uint8_t)(b + dg - 8u + (b2 & 0x0fu));
      } else {
        run = (int32_t)(b1 & 0x3fu);
      }
      uint32_t hash = ((uint32_t)r * 3u + (uint32_t)g * 5u + (uint32_t)b * 7u + (uint32_t)a * 11u) & 63u;
      idx[hash][0] = r; idx[hash][1] = g; idx[hash][2] = b; idx[hash][3] = a;
    } else {
      return -KWFEX_GVA_ST_OVERFLOW; /* truncated stream */
    }
    strip[s_count++] = (uint32_t)r | ((uint32_t)g << 8) | ((uint32_t)b << 16) | ((uint32_t)a << 24);
    if (s_count == 256u || (px + 1u) == total_px) {
      int32_t c_bytes = (int32_t)(s_count * 4u);
      const uint8_t *sp = (const uint8_t *)strip;
      int32_t pos = 0;
      while (pos < c_bytes) {
        if (d_rem <= 0) {
          int32_t nd = kwfex_raw_page_slice_write_span(d_cur, (int32_t)((total_px - px - 1u + s_count) * 4u) - pos, &d_off);
          if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
          d_rem = nd;
        }
        int32_t take = (c_bytes - pos) < d_rem ? (c_bytes - pos) : d_rem;
        kwfex_back_copy_p2b(d_off, sp + pos, take);
        d_off += (uint64_t)(uint32_t)take;
        d_cur += (uint64_t)(uint32_t)take;
        d_rem -= take;
        pos += take;
      }
      s_count = 0u;
    }
  }
  *out_w = (int32_t)w;
  *out_h = (int32_t)h;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Compression / Raycasting / Crypto Kernels (Z3_DEFLATE_RAY_BLAKE2_CHECK):
 *   1. portable_deflate_fixed_compress_guestva: RFC 1951 hash-chain LZ77 +
 *      fixed-Huffman (BTYPE=01) DEFLATE compressor (pairs with inflate_fixed).
 *   2. portable_ray_aabb_intersect_v128_guestva: 4-wide f32x4 slab ray-vs-AABB
 *      batch intersection (zero extract_lane / replace_lane).
 *   3. portable_blake2b_512_guestva: RFC 7693 BLAKE2b-512 (12-round u64 G-mix).
 * ============================================================================ */
typedef struct {
  uint64_t dst_va;
  int32_t dst_cap;
  int32_t dst_pos;
  uint64_t d_cur;
  uint64_t d_off;
  int32_t d_rem;
  uint32_t bit_buf;
  int32_t bit_cnt;
  uint8_t strip[512];
  int32_t strip_len;
  int32_t err;
} z3_def_bw_t;

static void z3_def_flush_strip(z3_def_bw_t *bw) {
  int32_t pos = 0;
  while (pos < bw->strip_len && bw->err == 0) {
    if (bw->d_rem <= 0) {
      int32_t nd = kwfex_raw_page_slice_write_span(bw->d_cur, bw->dst_cap - bw->dst_pos, &bw->d_off);
      if (nd <= 0) { bw->err = -KWFEX_GVA_ST_COW_RO; return; }
      bw->d_rem = nd;
    }
    int32_t take = (bw->strip_len - pos) < bw->d_rem ? (bw->strip_len - pos) : bw->d_rem;
    kwfex_back_copy_p2b(bw->d_off, bw->strip + pos, take);
    bw->d_off += (uint64_t)(uint32_t)take;
    bw->d_cur += (uint64_t)(uint32_t)take;
    bw->d_rem -= take;
    bw->dst_pos += take;
    pos += take;
  }
  bw->strip_len = 0;
}

static void z3_def_emit_byte(z3_def_bw_t *bw, uint8_t b) {
  if (bw->err != 0) return;
  if (bw->dst_pos + bw->strip_len >= bw->dst_cap) {
    bw->err = -KWFEX_GVA_ST_OVERFLOW;
    return;
  }
  bw->strip[bw->strip_len++] = b;
  if (bw->strip_len == 512) z3_def_flush_strip(bw);
}

static void z3_def_emit_bits(z3_def_bw_t *bw, uint32_t val, int32_t nbits) {
  bw->bit_buf |= (val << bw->bit_cnt);
  bw->bit_cnt += nbits;
  while (bw->bit_cnt >= 8) {
    z3_def_emit_byte(bw, (uint8_t)(bw->bit_buf & 0xffu));
    bw->bit_buf >>= 8;
    bw->bit_cnt -= 8;
  }
}

static void z3_def_emit_huff(z3_def_bw_t *bw, uint32_t code, int32_t nbits) {
  uint32_t rev = 0u;
  for (int32_t i = 0; i < nbits; i++) {
    rev = (rev << 1) | ((code >> i) & 1u);
  }
  z3_def_emit_bits(bw, rev, nbits);
}

static void z3_def_emit_lit(z3_def_bw_t *bw, uint32_t sym) {
  if (sym <= 143u) z3_def_emit_huff(bw, 0x30u + sym, 8);
  else if (sym <= 255u) z3_def_emit_huff(bw, 0x190u + (sym - 144u), 9);
  else if (sym <= 279u) z3_def_emit_huff(bw, sym - 256u, 7);
  else z3_def_emit_huff(bw, 0xc0u + (sym - 280u), 8);
}

static void z3_def_emit_match(z3_def_bw_t *bw, int32_t len, int32_t dist) {
  static const uint16_t kLenBase[29] = {
    3,4,5,6,7,8,9,10, 11,13,15,17, 19,23,27,31,
    35,43,51,59, 67,83,99,115, 131,163,195,227, 258
  };
  static const uint8_t kLenExtra[29] = {
    0,0,0,0,0,0,0,0, 1,1,1,1, 2,2,2,2,
    3,3,3,3, 4,4,4,4, 5,5,5,5, 0
  };
  static const uint16_t kDistBase[30] = {
    1,2,3,4, 5,7, 9,13, 17,25, 33,49, 65,97, 129,193,
    257,385, 513,769, 1025,1537, 2049,3073, 4097,6145, 8193,12289, 16385,24577
  };
  static const uint8_t kDistExtra[30] = {
    0,0,0,0, 1,1, 2,2, 3,3, 4,4, 5,5, 6,6,
    7,7, 8,8, 9,9, 10,10, 11,11, 12,12, 13,13
  };
  int32_t li = 28;
  for (int32_t i = 0; i < 28; i++) {
    if (len < (int32_t)kLenBase[i + 1]) { li = i; break; }
  }
  z3_def_emit_lit(bw, (uint32_t)(257 + li));
  if (kLenExtra[li] > 0u) z3_def_emit_bits(bw, (uint32_t)(len - (int32_t)kLenBase[li]), (int32_t)kLenExtra[li]);

  int32_t di = 29;
  for (int32_t i = 0; i < 29; i++) {
    if (dist < (int32_t)kDistBase[i + 1]) { di = i; break; }
  }
  z3_def_emit_huff(bw, (uint32_t)di, 5);
  if (kDistExtra[di] > 0u) z3_def_emit_bits(bw, (uint32_t)(dist - (int32_t)kDistBase[di]), (int32_t)kDistExtra[di]);
}

static uint32_t z3_def_src_u8(uint64_t src_va, uint64_t s_off, int32_t s_contig, int32_t idx) {
  if (s_contig) return kwfex_back_load_u8(s_off + (uint64_t)(uint32_t)idx);
  uint64_t ro = 0;
  if (kwfex_raw_page_slice_read(src_va + (uint64_t)(uint32_t)idx, 1, &ro) <= 0) return 0u;
  return kwfex_back_load_u8(ro);
}

int32_t portable_deflate_fixed_compress_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t *out_written) {
  if (dst_cap < 0 || src_len < 0 || out_written == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (dst_cap > 0 && src_len > 0 &&
      dst_va < src_va + (uint64_t)(uint32_t)src_len &&
      src_va < dst_va + (uint64_t)(uint32_t)dst_cap) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0) {
    pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap);
    if (pf != 0) return pf;
  }
  if (src_len > 0) {
    pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len);
    if (pf != 0) return pf;
  }

  z3_def_bw_t bw;
  bw.dst_va = dst_va; bw.dst_cap = dst_cap; bw.dst_pos = 0;
  bw.d_cur = dst_va; bw.d_off = 0; bw.d_rem = 0;
  bw.bit_buf = 0u; bw.bit_cnt = 0; bw.strip_len = 0; bw.err = 0;

  /* BFINAL=1, BTYPE=01 (fixed Huffman) */
  z3_def_emit_bits(&bw, 0x03u, 3);

  uint64_t s_off = 0;
  int32_t s_contig = 0;
  if (src_len > 0) {
    int32_t sn = kwfex_raw_page_slice_read_span(src_va, src_len, &s_off);
    s_contig = (sn == src_len);
  }

  int32_t head[4096];
  int32_t prev[4096];
  for (int32_t i = 0; i < 4096; i++) { head[i] = -1; prev[i] = -1; }

  int32_t pos = 0;
  while (pos < src_len && bw.err == 0) {
    int32_t best_len = 0, best_dist = 0;
    if (pos + 3 <= src_len) {
      uint32_t b0 = z3_def_src_u8(src_va, s_off, s_contig, pos);
      uint32_t b1 = z3_def_src_u8(src_va, s_off, s_contig, pos + 1);
      uint32_t b2 = z3_def_src_u8(src_va, s_off, s_contig, pos + 2);
      uint32_t h = (((b0 << 10) ^ (b1 << 5) ^ b2) * 2654435761u) >> 20;
      int32_t cand = head[h];
      int32_t max_len = src_len - pos;
      if (max_len > 258) max_len = 258;
      int32_t probes = 0;
      while (cand >= 0 && (pos - cand) <= 4096 && probes < 8) {
        if (z3_def_src_u8(src_va, s_off, s_contig, cand) == b0 &&
            z3_def_src_u8(src_va, s_off, s_contig, cand + 1) == b1 &&
            z3_def_src_u8(src_va, s_off, s_contig, cand + 2) == b2) {
          int32_t m = 3;
          while (m < max_len &&
                 z3_def_src_u8(src_va, s_off, s_contig, cand + m) ==
                 z3_def_src_u8(src_va, s_off, s_contig, pos + m)) {
            m++;
          }
          if (m > best_len) {
            best_len = m;
            best_dist = pos - cand;
            if (best_len == max_len) break;
          }
        }
        cand = prev[cand & 4095];
        probes++;
      }
      prev[pos & 4095] = head[h];
      head[h] = pos;
    }

    if (best_len >= 3) {
      z3_def_emit_match(&bw, best_len, best_dist);
      for (int32_t k = 1; k < best_len; k++) {
        int32_t p = pos + k;
        if (p + 3 <= src_len) {
          uint32_t h = (((z3_def_src_u8(src_va, s_off, s_contig, p) << 10) ^
                         (z3_def_src_u8(src_va, s_off, s_contig, p + 1) << 5) ^
                          z3_def_src_u8(src_va, s_off, s_contig, p + 2)) * 2654435761u) >> 20;
          prev[p & 4095] = head[h];
          head[h] = p;
        }
      }
      pos += best_len;
    } else {
      z3_def_emit_lit(&bw, z3_def_src_u8(src_va, s_off, s_contig, pos));
      pos++;
    }
  }

  z3_def_emit_lit(&bw, 256u); /* end-of-block */
  if (bw.bit_cnt > 0) z3_def_emit_byte(&bw, (uint8_t)(bw.bit_buf & 0xffu));
  if (bw.strip_len > 0) z3_def_flush_strip(&bw);
  if (bw.err != 0) return bw.err;
  *out_written = bw.dst_pos;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_ray_aabb_intersect_v128_guestva(
    uint64_t out_t_va, uint64_t out_hit_va,
    uint64_t aabbs_va, uint64_t ray_va, int32_t count, int32_t use_v128) {
  if (count < 0 || count > 0x05555555) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  int32_t pf = kwfex_raw_preflight_write_span(out_t_va, (uint64_t)(uint32_t)count * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_write_span(out_hit_va, (uint64_t)(uint32_t)count);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(aabbs_va, (uint64_t)(uint32_t)count * 24u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(ray_va, 24u);
  if (pf != 0) return pf;

  float ray[6];
  int32_t rc = gva_read_bytes_checked(ray_va, (uint8_t *)ray, 24);
  if (rc != 0) return rc;
  float ox = ray[0], oy = ray[1], oz = ray[2];
  float ix = ray[3], iy = ray[4], iz = ray[5];

  uint64_t a_cur = aabbs_va, a_off = 0;
  uint64_t t_cur = out_t_va, t_off = 0;
  uint64_t h_cur = out_hit_va, h_off = 0;
  int32_t a_rem = 0, t_rem = 0, h_rem = 0, i = 0;

#ifdef __wasm_simd128__
  v128_t vox = wasm_f32x4_splat(ox), voy = wasm_f32x4_splat(oy), voz = wasm_f32x4_splat(oz);
  v128_t vix = wasm_f32x4_splat(ix), viy = wasm_f32x4_splat(iy), viz = wasm_f32x4_splat(iz);
  v128_t vzero = wasm_f32x4_splat(0.0f);
  v128_t vneg1 = wasm_f32x4_splat(-1.0f);
  _Alignas(16) float mx0[4], my0[4], mz0[4], mx1[4], my1[4], mz1[4];
  _Alignas(16) uint32_t hm[4];
#endif

  while (i < count) {
    if (a_rem < 96) {
      int32_t na = kwfex_raw_page_slice_read_span(a_cur, (count - i) * 24, &a_off);
      if (na <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      a_rem = na;
    }
    if (t_rem < 16) {
      int32_t nt = kwfex_raw_page_slice_write_span(t_cur, (count - i) * 4, &t_off);
      if (nt <= 0) return -KWFEX_GVA_ST_COW_RO;
      t_rem = nt;
    }
    if (h_rem < 4) {
      int32_t nh = kwfex_raw_page_slice_write_span(h_cur, count - i, &h_off);
      if (nh <= 0) return -KWFEX_GVA_ST_COW_RO;
      h_rem = nh;
    }
#ifdef __wasm_simd128__
    if (use_v128 && (i + 4) <= count && a_rem >= 96 && t_rem >= 16 && h_rem >= 4) {
      for (int32_t k = 0; k < 4; k++) {
        uint64_t bo = a_off + (uint64_t)(uint32_t)(k * 24);
        mx0[k] = bits_to_f32(kwfex_back_load_u32(bo + 0u));
        my0[k] = bits_to_f32(kwfex_back_load_u32(bo + 4u));
        mz0[k] = bits_to_f32(kwfex_back_load_u32(bo + 8u));
        mx1[k] = bits_to_f32(kwfex_back_load_u32(bo + 12u));
        my1[k] = bits_to_f32(kwfex_back_load_u32(bo + 16u));
        mz1[k] = bits_to_f32(kwfex_back_load_u32(bo + 20u));
      }
      v128_t tx1 = wasm_f32x4_mul(wasm_f32x4_sub(wasm_v128_load(mx0), vox), vix);
      v128_t tx2 = wasm_f32x4_mul(wasm_f32x4_sub(wasm_v128_load(mx1), vox), vix);
      v128_t tmin = wasm_f32x4_min(tx1, tx2);
      v128_t tmax = wasm_f32x4_max(tx1, tx2);

      v128_t ty1 = wasm_f32x4_mul(wasm_f32x4_sub(wasm_v128_load(my0), voy), viy);
      v128_t ty2 = wasm_f32x4_mul(wasm_f32x4_sub(wasm_v128_load(my1), voy), viy);
      tmin = wasm_f32x4_max(tmin, wasm_f32x4_min(ty1, ty2));
      tmax = wasm_f32x4_min(tmax, wasm_f32x4_max(ty1, ty2));

      v128_t tz1 = wasm_f32x4_mul(wasm_f32x4_sub(wasm_v128_load(mz0), voz), viz);
      v128_t tz2 = wasm_f32x4_mul(wasm_f32x4_sub(wasm_v128_load(mz1), voz), viz);
      tmin = wasm_f32x4_max(tmin, wasm_f32x4_min(tz1, tz2));
      tmax = wasm_f32x4_min(tmax, wasm_f32x4_max(tz1, tz2));

      v128_t tenter = wasm_f32x4_max(tmin, vzero);
      v128_t mask = wasm_f32x4_ge(tmax, tenter);
      v128_t tout = wasm_v128_bitselect(tenter, vneg1, mask);
      kwfex_back_store_v128(t_off, tout);
      wasm_v128_store(hm, mask);
      for (int32_t k = 0; k < 4; k++) {
        kwfex_back_store_u8(h_off + (uint64_t)(uint32_t)k, hm[k] ? 1u : 0u);
      }
      a_off += 96u; a_cur += 96u; a_rem -= 96;
      t_off += 16u; t_cur += 16u; t_rem -= 16;
      h_off += 4u;  h_cur += 4u;  h_rem -= 4;
      i += 4;
      continue;
    }
#else
    (void)use_v128;
#endif
    float bx[6];
    if (a_rem >= 24) {
      for (int32_t k = 0; k < 6; k++) bx[k] = bits_to_f32(kwfex_back_load_u32(a_off + (uint64_t)(uint32_t)(k * 4)));
      a_off += 24u; a_rem -= 24;
    } else {
      rc = gva_read_bytes_checked(a_cur, (uint8_t *)bx, 24);
      if (rc != 0) return rc;
      a_rem = 0;
    }
    a_cur += 24u;
    float tx1 = (bx[0] - ox) * ix, tx2 = (bx[3] - ox) * ix;
    float tmin = tx1 < tx2 ? tx1 : tx2;
    float tmax = tx1 > tx2 ? tx1 : tx2;
    float ty1 = (bx[1] - oy) * iy, ty2 = (bx[4] - oy) * iy;
    float tymin = ty1 < ty2 ? ty1 : ty2, tymax = ty1 > ty2 ? ty1 : ty2;
    if (tymin > tmin) tmin = tymin;
    if (tymax < tmax) tmax = tymax;
    float tz1 = (bx[2] - oz) * iz, tz2 = (bx[5] - oz) * iz;
    float tzmin = tz1 < tz2 ? tz1 : tz2, tzmax = tz1 > tz2 ? tz1 : tz2;
    if (tzmin > tmin) tmin = tzmin;
    if (tzmax < tmax) tmax = tzmax;
    float tenter = tmin > 0.0f ? tmin : 0.0f;
    uint32_t hit = (tmax >= tenter) ? 1u : 0u;
    float tout = hit ? tenter : -1.0f;
    if (t_rem >= 4) {
      kwfex_back_store_u32(t_off, f32_to_bits(tout));
      t_off += 4u; t_rem -= 4;
    } else {
      uint32_t tb = f32_to_bits(tout);
      uint8_t b4[4] = { (uint8_t)tb, (uint8_t)(tb >> 8), (uint8_t)(tb >> 16), (uint8_t)(tb >> 24) };
      rc = gva_write_bytes_checked(t_cur, b4, 4);
      if (rc != 0) return rc;
      t_rem = 0;
    }
    t_cur += 4u;
    kwfex_back_store_u8(h_off, hit);
    h_off += 1u; h_cur += 1u; h_rem -= 1;
    i += 1;
  }
  return KWFEX_GVA_ST_OK;
}

static void blake2b_g(uint64_t v[16], int a, int b, int c, int d, uint64_t x, uint64_t y) {
  v[a] = v[a] + v[b] + x; v[d] = rotr64(v[d] ^ v[a], 32u);
  v[c] = v[c] + v[d];     v[b] = rotr64(v[b] ^ v[c], 24u);
  v[a] = v[a] + v[b] + y; v[d] = rotr64(v[d] ^ v[a], 16u);
  v[c] = v[c] + v[d];     v[b] = rotr64(v[b] ^ v[c], 63u);
}

static void blake2b_compress(uint64_t h[8], const uint8_t blk[128], uint64_t t, int32_t last) {
  static const uint64_t kIV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
  };
  static const uint8_t kSigma[12][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 },
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 }
  };
  uint64_t m[16], v[16];
  for (int32_t i = 0; i < 16; i++) m[i] = load_le64_u8(blk + i * 8);
  for (int32_t i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = kIV[i]; }
  v[12] ^= t;
  if (last) v[14] = ~v[14];
  for (int32_t r = 0; r < 12; r++) {
    const uint8_t *s = kSigma[r];
    blake2b_g(v, 0, 4,  8, 12, m[s[ 0]], m[s[ 1]]);
    blake2b_g(v, 1, 5,  9, 13, m[s[ 2]], m[s[ 3]]);
    blake2b_g(v, 2, 6, 10, 14, m[s[ 4]], m[s[ 5]]);
    blake2b_g(v, 3, 7, 11, 15, m[s[ 6]], m[s[ 7]]);
    blake2b_g(v, 0, 5, 10, 15, m[s[ 8]], m[s[ 9]]);
    blake2b_g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    blake2b_g(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
    blake2b_g(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
  }
  for (int32_t i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

int32_t portable_blake2b_512_guestva(uint64_t out64_va, uint64_t src_va, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out64_va, 64u);
  if (pf != 0) return pf;
  if (len > 0) {
    pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
    if (pf != 0) return pf;
  }

  uint64_t h[8] = {
    0x6a09e667f3bcc908ULL ^ 0x01010040ULL,
    0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
  };
  uint8_t blk[128];
  uint32_t blen = 0u;
  uint64_t total = 0u;
  uint64_t cur = src_va, off = 0;
  int32_t rem = len;

  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    while (i < n) {
      if (blen == 128u) {
        total += 128u;
        blake2b_compress(h, blk, total, 0);
        blen = 0u;
      }
      uint32_t take = 128u - blen;
      if ((uint32_t)(n - i) < take) take = (uint32_t)(n - i);
      for (uint32_t k = 0u; k < take; k++) {
        blk[blen + k] = (uint8_t)kwfex_back_load_u8(off + (uint64_t)(uint32_t)i + (uint64_t)k);
      }
      blen += take;
      i += (int32_t)take;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  total += (uint64_t)blen;
  while (blen < 128u) blk[blen++] = 0u;
  blake2b_compress(h, blk, total, 1);

  uint8_t dig[64];
  for (int32_t i = 0; i < 8; i++) put_le64_u8(dig + i * 8, h[i]);
  return gva_write_bytes_checked(out64_va, dig, 64);
}

/* ============================================================================
 * PNG Paeth+DEFLATE LTO + B-Tree Batch Lookup + 64-Leaf Merkle SHA-256
 * (Z3_PNG_LTO_BTREE_MERKLE_CHECK):
 *   1. portable_png_paeth_filter_guestva / portable_png_paeth_deflate_lto_guestva
 *   2. portable_btree_batch_lookup_guestva (Group E 16-page hoisted lookup)
 *   3. portable_merkle_sha256_64_guestva (64x1 KiB leaves + 63 internal nodes)
 * ============================================================================ */
static uint8_t z3_png_paeth(uint8_t a, uint8_t b, uint8_t c) {
  int32_t p = (int32_t)a + (int32_t)b - (int32_t)c;
  int32_t pa = p - (int32_t)a; if (pa < 0) pa = -pa;
  int32_t pb = p - (int32_t)b; if (pb < 0) pb = -pb;
  int32_t pc = p - (int32_t)c; if (pc < 0) pc = -pc;
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

static void z3_paeth_filter_row(const uint8_t *cur, const uint8_t *prev, uint8_t *out, int32_t row_bytes) {
  out[0] = 4u; /* PNG filter type 4 = Paeth */
  for (int32_t x = 0; x < row_bytes; x++) {
    uint8_t a = x >= 4 ? cur[x - 4] : 0u;
    uint8_t b = prev[x];
    uint8_t c = x >= 4 ? prev[x - 4] : 0u;
    out[1 + x] = (uint8_t)(cur[x] - z3_png_paeth(a, b, c));
  }
}

int32_t portable_png_paeth_filter_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t w, int32_t h) {
  if (w <= 0 || w > 512 || h <= 0 || h > 4096) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t row_bytes = w * 4;
  int32_t out_row = 1 + row_bytes;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)h * (uint64_t)(uint32_t)out_row);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)h * (uint64_t)(uint32_t)row_bytes);
  if (pf != 0) return pf;

  uint8_t prev[2048], cur[2048], filt[2049];
  for (int32_t x = 0; x < row_bytes; x++) prev[x] = 0u;
  uint64_t s_cur = src_va, d_cur = dst_va, s_off = 0, d_off = 0;
  int32_t s_rem = 0, d_rem = 0;
  for (int32_t y = 0; y < h; y++) {
    int32_t got = 0;
    while (got < row_bytes) {
      if (s_rem <= 0) {
        int32_t ns = kwfex_raw_page_slice_read_span(s_cur, (h - y) * row_bytes - got, &s_off);
        if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        s_rem = ns;
      }
      int32_t take = (row_bytes - got) < s_rem ? (row_bytes - got) : s_rem;
      kwfex_back_copy_b2p(cur + got, s_off, take);
      s_off += (uint64_t)(uint32_t)take; s_cur += (uint64_t)(uint32_t)take; s_rem -= take;
      got += take;
    }
    z3_paeth_filter_row(cur, prev, filt, row_bytes);
    for (int32_t x = 0; x < row_bytes; x++) prev[x] = cur[x];
    int32_t put = 0;
    while (put < out_row) {
      if (d_rem <= 0) {
        int32_t nd = kwfex_raw_page_slice_write_span(d_cur, (h - y) * out_row - put, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        d_rem = nd;
      }
      int32_t take = (out_row - put) < d_rem ? (out_row - put) : d_rem;
      kwfex_back_copy_p2b(d_off, filt + put, take);
      d_off += (uint64_t)(uint32_t)take; d_cur += (uint64_t)(uint32_t)take; d_rem -= take;
      put += take;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_png_paeth_deflate_lto_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t w, int32_t h, int32_t *out_written) {
  if (w <= 0 || w > 512 || h <= 0 || h > 4096 || dst_cap < 0 || out_written == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t row_bytes = w * 4;
  int32_t out_row = 1 + row_bytes;
  int32_t pf;
  if (dst_cap > 0) {
    pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap);
    if (pf != 0) return pf;
  }
  pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)h * (uint64_t)(uint32_t)row_bytes);
  if (pf != 0) return pf;

  z3_def_bw_t bw;
  bw.dst_va = dst_va; bw.dst_cap = dst_cap; bw.dst_pos = 0;
  bw.d_cur = dst_va; bw.d_off = 0; bw.d_rem = 0;
  bw.bit_buf = 0u; bw.bit_cnt = 0; bw.strip_len = 0; bw.err = 0;
  z3_def_emit_bits(&bw, 0x03u, 3); /* BFINAL=1, BTYPE=01 (fixed Huffman) */

  uint8_t prev[2048], cur[2048], filt[2049];
  uint8_t win[4096];
  int32_t head[4096], chain[4096];
  for (int32_t i = 0; i < 4096; i++) { head[i] = -1; chain[i] = -1; }
  for (int32_t x = 0; x < row_bytes; x++) prev[x] = 0u;
  int32_t max_dist = 4096 - out_row;

  uint64_t s_cur = src_va, s_off = 0;
  int32_t s_rem = 0;
  int32_t spos = 0;

  for (int32_t y = 0; y < h && bw.err == 0; y++) {
    int32_t got = 0;
    while (got < row_bytes) {
      if (s_rem <= 0) {
        int32_t ns = kwfex_raw_page_slice_read_span(s_cur, (h - y) * row_bytes - got, &s_off);
        if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        s_rem = ns;
      }
      int32_t take = (row_bytes - got) < s_rem ? (row_bytes - got) : s_rem;
      kwfex_back_copy_b2p(cur + got, s_off, take);
      s_off += (uint64_t)(uint32_t)take; s_cur += (uint64_t)(uint32_t)take; s_rem -= take;
      got += take;
    }
    z3_paeth_filter_row(cur, prev, filt, row_bytes);
    for (int32_t x = 0; x < row_bytes; x++) prev[x] = cur[x];
    for (int32_t x = 0; x < out_row; x++) win[(spos + x) & 4095] = filt[x];

    int32_t rx = 0;
    while (rx < out_row && bw.err == 0) {
      int32_t p = spos + rx;
      int32_t best_len = 0, best_dist = 0;
      if (rx + 3 <= out_row) {
        uint32_t b0 = filt[rx], b1 = filt[rx + 1], b2 = filt[rx + 2];
        uint32_t hh = (((b0 << 10) ^ (b1 << 5) ^ b2) * 2654435761u) >> 20;
        int32_t cand = head[hh];
        int32_t max_len = out_row - rx;
        if (max_len > 258) max_len = 258;
        int32_t probes = 0;
        while (cand >= 0 && (p - cand) > 0 && (p - cand) <= max_dist && probes < 8) {
          if (win[cand & 4095] == b0 && win[(cand + 1) & 4095] == b1 && win[(cand + 2) & 4095] == b2) {
            int32_t m = 3;
            while (m < max_len && win[(cand + m) & 4095] == filt[rx + m]) m++;
            if (m > best_len) {
              best_len = m;
              best_dist = p - cand;
              if (best_len == max_len) break;
            }
          }
          cand = chain[cand & 4095];
          probes++;
        }
        chain[p & 4095] = head[hh];
        head[hh] = p;
      }
      if (best_len >= 3) {
        z3_def_emit_match(&bw, best_len, best_dist);
        for (int32_t k = 1; k < best_len; k++) {
          int32_t q = rx + k;
          if (q + 3 <= out_row) {
            int32_t qp = spos + q;
            uint32_t hh = (((uint32_t)filt[q] << 10) ^ ((uint32_t)filt[q + 1] << 5) ^ (uint32_t)filt[q + 2]) * 2654435761u >> 20;
            chain[qp & 4095] = head[hh];
            head[hh] = qp;
          }
        }
        rx += best_len;
      } else {
        z3_def_emit_lit(&bw, filt[rx]);
        rx++;
      }
    }
    spos += out_row;
  }

  z3_def_emit_lit(&bw, 256u);
  if (bw.bit_cnt > 0) z3_def_emit_byte(&bw, (uint8_t)(bw.bit_buf & 0xffu));
  if (bw.strip_len > 0) z3_def_flush_strip(&bw);
  if (bw.err != 0) return bw.err;
  *out_written = bw.dst_pos;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_btree_batch_lookup_guestva(
    uint64_t pages_va, uint64_t keys_va, int32_t n_keys, uint32_t *out_sum) {
  if (n_keys < 0 || out_sum == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_keys == 0) { *out_sum = 0u; return KWFEX_GVA_ST_OK; }
  int32_t pf = kwfex_raw_preflight_read_span(pages_va, 65536u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(keys_va, (uint64_t)(uint32_t)n_keys * 4u);
  if (pf != 0) return pf;

  uint32_t sum = 0u;
  uint64_t k_cur = keys_va, k_off = 0;
  int32_t k_rem = 0;
  for (int32_t i = 0; i < n_keys; i++) {
    if (k_rem < 4) {
      int32_t nk = kwfex_raw_page_slice_read_span(k_cur, (n_keys - i) * 4, &k_off);
      if (nk <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      k_rem = nk;
    }
    uint32_t key;
    if (k_rem >= 4) {
      key = kwfex_back_load_u32(k_off);
      k_off += 4u; k_rem -= 4;
    } else {
      int32_t rc = radix_read_u32_checked(k_cur, &key);
      if (rc != 0) return rc;
      k_rem = 0;
    }
    k_cur += 4u;

    uint32_t pg = (key >> 10) & 15u;
    uint64_t p_va = pages_va + (uint64_t)pg * 4096u;
    uint64_t p_off = 0;
    if (kwfex_raw_page_slice_read_span(p_va, 4096, &p_off) < 4096) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t lo = 0, hi = 511;
    while (lo <= hi) {
      int32_t mid = (lo + hi) >> 1;
      uint64_t mo = p_off + (uint64_t)(uint32_t)mid * 8u;
      uint32_t mk = kwfex_back_load_u32(mo);
      if (mk == key) { sum += kwfex_back_load_u32(mo + 4u); break; }
      if (mk < key) lo = mid + 1;
      else hi = mid - 1;
    }
  }
  *out_sum = sum;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_merkle_sha256_64_guestva(uint64_t out32_va, uint64_t leaves_va) {
  int32_t pf = kwfex_raw_preflight_write_span(out32_va, 32u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(leaves_va, 65536u);
  if (pf != 0) return pf;

  uint8_t nodes[64][32];
  z3_sha256_ctx_t ctx;
  for (int32_t i = 0; i < 64; i++) {
    z3_sha256_init(&ctx);
    int32_t rc = z3_sha256_update_gva(&ctx, leaves_va + (uint64_t)(uint32_t)i * 1024u, 1024);
    if (rc != 0) return rc;
    z3_sha256_final(&ctx, nodes[i]);
  }
  for (int32_t count = 64; count > 1; count >>= 1) {
    int32_t half = count >> 1;
    for (int32_t j = 0; j < half; j++) {
      z3_sha256_init(&ctx);
      z3_sha256_update_priv(&ctx, nodes[j * 2], 32u);
      z3_sha256_update_priv(&ctx, nodes[j * 2 + 1], 32u);
      z3_sha256_final(&ctx, nodes[j]);
    }
  }
  return gva_write_bytes_checked(out32_va, nodes[0], 32);
}

/* ============================================================================
 * Cooperative Page-Boundary Safepoints, Signal/Cancel Yield (-7) &
 * Resumable Multi-Page Execution (Z3_SAFEPOINT_CANCEL_RESUME_CHECK):
 *   - Default 12 imports unchanged; caller passes optional private irq_flag ptr
 *     polled coarsely once per 4 KiB page boundary (or per row for Paeth).
 *   - Zero partial mutation on faulted page (COW_RO=-5 / code_flag=-6 /
 *     unmapped=-1), committing prior pages cleanly without re-work on resume!
 * ============================================================================ */
#define Z3_RC_YIELD_IRQ (-7)

int32_t portable_resumable_copy_xor_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t total_len,
    uint32_t xor_mask, int32_t start_offset,
    volatile uint32_t *irq_flag, int32_t max_pages_per_call,
    int32_t *out_done) {
  if (total_len < 0 || start_offset < 0 || start_offset > total_len || out_done == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t done = start_offset;
  int32_t pages_done = 0;
#ifdef __wasm_simd128__
  v128_t vm = wasm_i32x4_splat((int32_t)xor_mask);
#endif
  while (done < total_len) {
    if (irq_flag != 0 && *irq_flag != 0u) { *out_done = done; return Z3_RC_YIELD_IRQ; }
    if (max_pages_per_call > 0 && pages_done >= max_pages_per_call) {
      *out_done = done; return Z3_RC_YIELD_IRQ;
    }
    uint64_t d_cur = dst_va + (uint64_t)(uint32_t)done;
    uint64_t s_cur = src_va + (uint64_t)(uint32_t)done;
    int32_t page_rem = 4096 - (int32_t)(d_cur & 4095u);
    int32_t chunk = (total_len - done) < page_rem ? (total_len - done) : page_rem;

    int32_t pf = kwfex_raw_preflight_write_span(d_cur, (uint64_t)(uint32_t)chunk);
    if (pf != 0) { *out_done = done; return pf; }
    pf = kwfex_raw_preflight_read_span(s_cur, (uint64_t)(uint32_t)chunk);
    if (pf != 0) { *out_done = done; return pf; }

    int32_t rem = chunk;
    uint64_t cd = d_cur, cs = s_cur;
    while (rem > 0) {
      uint64_t offs[2] = { 0, 0 };
      int32_t n = kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
      if (n <= 0) { *out_done = done; return -KWFEX_GVA_ST_OVERFLOW; }
      int32_t i = 0;
#ifdef __wasm_simd128__
      while (i + 16 <= n) {
        v128_t v = kwfex_back_load_v128(offs[1] + (uint64_t)(uint32_t)i);
        kwfex_back_store_v128(offs[0] + (uint64_t)(uint32_t)i, wasm_v128_xor(v, vm));
        i += 16;
      }
#endif
      while (i < n) {
        uint32_t b = kwfex_back_load_u8(offs[1] + (uint64_t)(uint32_t)i);
        uint32_t mb = (xor_mask >> (((uint32_t)(done + i) & 3u) * 8u)) & 0xffu;
        kwfex_back_store_u8(offs[0] + (uint64_t)(uint32_t)i, b ^ mb);
        i++;
      }
      cd += (uint64_t)(uint32_t)n;
      cs += (uint64_t)(uint32_t)n;
      done += n;
      rem -= n;
    }
    pages_done++;
  }
  *out_done = done;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_resumable_crc32c_guestva(
    uint64_t src_va, int32_t total_len, int32_t start_offset,
    uint32_t crc_in, volatile uint32_t *irq_flag, int32_t max_pages_per_call,
    int32_t *out_done, uint32_t *out_crc) {
  if (total_len < 0 || start_offset < 0 || start_offset > total_len || out_done == 0 || out_crc == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  crc32c_init_tables();
  uint32_t crc = (start_offset == 0) ? 0xffffffffu : crc_in;
  int32_t done = start_offset;
  int32_t pages_done = 0;

  while (done < total_len) {
    if (irq_flag != 0 && *irq_flag != 0u) { *out_done = done; *out_crc = crc; return Z3_RC_YIELD_IRQ; }
    if (max_pages_per_call > 0 && pages_done >= max_pages_per_call) {
      *out_done = done; *out_crc = crc; return Z3_RC_YIELD_IRQ;
    }
    uint64_t s_cur = src_va + (uint64_t)(uint32_t)done;
    int32_t page_rem = 4096 - (int32_t)(s_cur & 4095u);
    int32_t chunk = (total_len - done) < page_rem ? (total_len - done) : page_rem;

    int32_t pf = kwfex_raw_preflight_read_span(s_cur, (uint64_t)(uint32_t)chunk);
    if (pf != 0) { *out_done = done; *out_crc = crc; return pf; }

    uint64_t s_off = 0;
    int32_t n = kwfex_raw_page_slice_read_span(s_cur, chunk, &s_off);
    if (n <= 0) { *out_done = done; *out_crc = crc; return -KWFEX_GVA_ST_UNMAPPED; }
    int32_t i = 0;
    while (i + 8 <= n) {
      uint32_t d0 = kwfex_back_load_u32(s_off + (uint64_t)(uint32_t)i) ^ crc;
      uint32_t d1 = kwfex_back_load_u32(s_off + (uint64_t)(uint32_t)(i + 4));
      crc = g_crc32c_tbl[7][d0 & 0xffu] ^
            g_crc32c_tbl[6][(d0 >> 8) & 0xffu] ^
            g_crc32c_tbl[5][(d0 >> 16) & 0xffu] ^
            g_crc32c_tbl[4][(d0 >> 24) & 0xffu] ^
            g_crc32c_tbl[3][d1 & 0xffu] ^
            g_crc32c_tbl[2][(d1 >> 8) & 0xffu] ^
            g_crc32c_tbl[1][(d1 >> 16) & 0xffu] ^
            g_crc32c_tbl[0][(d1 >> 24) & 0xffu];
      i += 8;
    }
    while (i < n) {
      uint32_t b = kwfex_back_load_u8(s_off + (uint64_t)(uint32_t)i);
      crc = (crc >> 8) ^ g_crc32c_tbl[0][(crc ^ b) & 0xffu];
      i++;
    }
    done += n;
    pages_done++;
  }
  *out_done = done;
  *out_crc = ~crc;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_resumable_paeth_filter_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t w, int32_t h,
    int32_t start_row, volatile uint32_t *irq_flag, int32_t max_rows_per_call,
    int32_t *out_done_rows) {
  if (w <= 0 || w > 512 || h <= 0 || h > 4096 || start_row < 0 || start_row > h || out_done_rows == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t row_bytes = w * 4;
  int32_t out_row = 1 + row_bytes;
  uint8_t prev[2048], cur[2048], filt[2049];
  if (start_row > 0) {
    uint64_t p_va = src_va + (uint64_t)(uint32_t)(start_row - 1) * (uint64_t)(uint32_t)row_bytes;
    int32_t rc = gva_read_bytes_checked(p_va, prev, row_bytes);
    if (rc != 0) { *out_done_rows = start_row; return rc; }
  } else {
    for (int32_t x = 0; x < row_bytes; x++) prev[x] = 0u;
  }

  int32_t rows_done = 0;
  for (int32_t y = start_row; y < h; y++) {
    if (irq_flag != 0 && *irq_flag != 0u) { *out_done_rows = y; return Z3_RC_YIELD_IRQ; }
    if (max_rows_per_call > 0 && rows_done >= max_rows_per_call) {
      *out_done_rows = y; return Z3_RC_YIELD_IRQ;
    }
    uint64_t s_cur = src_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)row_bytes;
    uint64_t d_cur = dst_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)out_row;
    int32_t pf = kwfex_raw_preflight_write_span(d_cur, (uint64_t)(uint32_t)out_row);
    if (pf != 0) { *out_done_rows = y; return pf; }
    pf = kwfex_raw_preflight_read_span(s_cur, (uint64_t)(uint32_t)row_bytes);
    if (pf != 0) { *out_done_rows = y; return pf; }

    int32_t rc = gva_read_bytes_checked(s_cur, cur, row_bytes);
    if (rc != 0) { *out_done_rows = y; return rc; }
    z3_paeth_filter_row(cur, prev, filt, row_bytes);
    for (int32_t x = 0; x < row_bytes; x++) prev[x] = cur[x];
    rc = gva_write_bytes_checked(d_cur, filt, out_row);
    if (rc != 0) { *out_done_rows = y; return rc; }
    rows_done++;
  }
  *out_done_rows = h;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * FreeType+Pixman Text LTO + UTF-8->UTF-16LE SIMD128 + Atomic Command Ring
 * (Z3_FREETYPE_LTO_UTF16_CMDRING_CHECK):
 *   1. portable_glyph_bezier_raster_guestva /
 *      portable_glyph_atlas_blend_rgba_guestva /
 *      portable_freetype_pixman_text_lto_guestva (zero-copy private 1 KiB glyph!)
 *   2. portable_utf8_to_utf16le_guestva (v128 16B->32B ASCII + full surrogates)
 *   3. portable_atomic_cmd_ring_guestva (u32/u64 atomics, cmpxchg, rmw_add)
 * ============================================================================ */
static void z3_raster_glyph_32x32(uint8_t out[1024], uint32_t gid) {
  int32_t p0x = 4 + (int32_t)((gid * 3u) & 7u);
  int32_t p0y = 4 + (int32_t)((gid * 5u) & 7u);
  int32_t p1x = 16 + (int32_t)((gid * 7u) % 12u) - 6;
  int32_t p1y = 16 + (int32_t)((gid * 11u) % 12u) - 6;
  int32_t p2x = 27 - (int32_t)((gid * 2u) & 7u);
  int32_t p2y = 27 - (int32_t)((gid * 3u) & 7u);

  int32_t bx[17], by[17];
  for (int32_t s = 0; s <= 16; s++) {
    int32_t u = 16 - s;
    int32_t w0 = u * u;
    int32_t w1 = 2 * u * s;
    int32_t w2 = s * s;
    bx[s] = (w0 * p0x + w1 * p1x + w2 * p2x + 128) >> 8;
    by[s] = (w0 * p0y + w1 * p1y + w2 * p2y + 128) >> 8;
  }
  for (int32_t y = 0; y < 32; y++) {
    for (int32_t x = 0; x < 32; x++) {
      int32_t best = 9999;
      for (int32_t s = 0; s <= 16; s++) {
        int32_t dx = x - bx[s];
        int32_t dy = y - by[s];
        int32_t d2 = dx * dx + dy * dy;
        if (d2 < best) best = d2;
      }
      int32_t cov = 255 - best * 10;
      if (cov < 0) cov = 0;
      out[y * 32 + x] = (uint8_t)cov;
    }
  }
}

static int32_t z3_blend_glyph_onto_fb(
    uint64_t fb_va, int32_t fb_w, int32_t fb_h,
    int32_t gx, int32_t gy, const uint8_t glyph[1024], uint32_t fg_rgba) {
  uint32_t fr = fg_rgba & 0xffu;
  uint32_t fg = (fg_rgba >> 8) & 0xffu;
  uint32_t fb = (fg_rgba >> 16) & 0xffu;
  uint32_t row_px[32];
  for (int32_t r = 0; r < 32; r++) {
    int32_t dy = gy + r;
    if (dy < 0 || dy >= fb_h) continue;
    int32_t x0 = gx < 0 ? 0 : gx;
    int32_t x1 = (gx + 32) > fb_w ? fb_w : (gx + 32);
    int32_t w = x1 - x0;
    if (w <= 0) continue;
    uint64_t row_va = fb_va + ((uint64_t)(uint32_t)dy * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)x0) * 4u;
    uint64_t ro = 0;
    int32_t n = kwfex_raw_page_slice_write_span(row_va, w * 4, &ro);
    if (n >= w * 4) {
      kwfex_back_copy_b2p(row_px, ro, w * 4);
    } else {
      int32_t rc = gva_read_bytes_checked(row_va, (uint8_t *)row_px, w * 4);
      if (rc != 0) return rc;
    }
    const uint8_t *gp = glyph + r * 32 + (x0 - gx);
    for (int32_t x = 0; x < w; x++) {
      uint32_t a = gp[x];
      if (a == 0u) continue;
      uint32_t inv = 255u - a;
      uint32_t dst = row_px[x];
      uint32_t dr = dst & 0xffu;
      uint32_t dg = (dst >> 8) & 0xffu;
      uint32_t db = (dst >> 16) & 0xffu;
      uint32_t nr = (fr * a + dr * inv + 127u) / 255u;
      uint32_t ng = (fg * a + dg * inv + 127u) / 255u;
      uint32_t nb = (fb * a + db * inv + 127u) / 255u;
      row_px[x] = nr | (ng << 8) | (nb << 16) | 0xff000000u;
    }
    if (n >= w * 4) {
      kwfex_back_copy_p2b(ro, row_px, w * 4);
    } else {
      int32_t rc = gva_write_bytes_checked(row_va, (const uint8_t *)row_px, w * 4);
      if (rc != 0) return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_glyph_bezier_raster_guestva(uint64_t atlas_va, int32_t n_glyphs) {
  if (n_glyphs < 0 || n_glyphs > 256) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_glyphs == 0) return KWFEX_GVA_ST_OK;
  int32_t pf = kwfex_raw_preflight_write_span(atlas_va, (uint64_t)(uint32_t)n_glyphs * 1024u);
  if (pf != 0) return pf;
  uint8_t glyph[1024];
  for (int32_t g = 0; g < n_glyphs; g++) {
    z3_raster_glyph_32x32(glyph, (uint32_t)g);
    uint64_t g_va = atlas_va + (uint64_t)(uint32_t)g * 1024u;
    uint64_t go = 0;
    if (kwfex_raw_page_slice_write_span(g_va, 1024, &go) >= 1024) {
      kwfex_back_copy_p2b(go, glyph, 1024);
    } else {
      int32_t rc = gva_write_bytes_checked(g_va, glyph, 1024);
      if (rc != 0) return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_glyph_atlas_blend_rgba_guestva(
    uint64_t fb_va, int32_t fb_w, int32_t fb_h,
    uint64_t atlas_va, int32_t n_glyphs, uint32_t fg_rgba) {
  if (fb_w <= 0 || fb_h <= 0 || n_glyphs < 0 || n_glyphs > 256) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_glyphs == 0) return KWFEX_GVA_ST_OK;
  int32_t pf = kwfex_raw_preflight_write_span(fb_va, (uint64_t)(uint32_t)fb_w * (uint64_t)(uint32_t)fb_h * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(atlas_va, (uint64_t)(uint32_t)n_glyphs * 1024u);
  if (pf != 0) return pf;
  uint8_t glyph[1024];
  for (int32_t g = 0; g < n_glyphs; g++) {
    uint64_t g_va = atlas_va + (uint64_t)(uint32_t)g * 1024u;
    uint64_t go = 0;
    if (kwfex_raw_page_slice_read_span(g_va, 1024, &go) >= 1024) {
      kwfex_back_copy_b2p(glyph, go, 1024);
    } else {
      int32_t rc = gva_read_bytes_checked(g_va, glyph, 1024);
      if (rc != 0) return rc;
    }
    int32_t gx = (g & 7) * 32;
    int32_t gy = ((g >> 3) & 3) * 32;
    int32_t rc = z3_blend_glyph_onto_fb(fb_va, fb_w, fb_h, gx, gy, glyph, fg_rgba);
    if (rc != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_freetype_pixman_text_lto_guestva(
    uint64_t fb_va, int32_t fb_w, int32_t fb_h,
    int32_t n_glyphs, uint32_t fg_rgba) {
  if (fb_w <= 0 || fb_h <= 0 || n_glyphs < 0 || n_glyphs > 256) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_glyphs == 0) return KWFEX_GVA_ST_OK;
  int32_t pf = kwfex_raw_preflight_write_span(fb_va, (uint64_t)(uint32_t)fb_w * (uint64_t)(uint32_t)fb_h * 4u);
  if (pf != 0) return pf;
  /* Zero-copy 1 KiB private L1 glyph buffer (0 B GuestVA atlas traffic!). */
  uint8_t glyph[1024];
  for (int32_t g = 0; g < n_glyphs; g++) {
    z3_raster_glyph_32x32(glyph, (uint32_t)g);
    int32_t gx = (g & 7) * 32;
    int32_t gy = ((g >> 3) & 3) * 32;
    int32_t rc = z3_blend_glyph_onto_fb(fb_va, fb_w, fb_h, gx, gy, glyph, fg_rgba);
    if (rc != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t z3_u16_write_checked(uint64_t dst_va, uint32_t u16) {
  uint8_t b2[2] = { (uint8_t)(u16 & 0xffu), (uint8_t)((u16 >> 8) & 0xffu) };
  return gva_write_bytes_checked(dst_va, b2, 2);
}

int32_t portable_utf8_to_utf16le_guestva(
    uint64_t dst_va, int32_t dst_cap_units,
    uint64_t src_va, int32_t src_len,
    int32_t *out_units) {
  if (dst_cap_units < 0 || src_len < 0 || out_units == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (dst_cap_units > 0) {
    int32_t pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap_units * 2u);
    if (pf != 0) return pf;
  }
  if (src_len > 0) {
    int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len);
    if (pf != 0) return pf;
  }

  int32_t s_pos = 0, d_pos = 0;
  uint64_t s_off = 0, d_off = 0;
  int32_t s_rem = 0, d_rem = 0;

  while (s_pos < src_len) {
    if (s_rem < 16) {
      int32_t ns = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)s_pos, src_len - s_pos, &s_off);
      if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      s_rem = ns;
    }
    if (d_rem < 32 && d_pos < dst_cap_units) {
      int32_t nd = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)d_pos * 2u, (dst_cap_units - d_pos) * 2, &d_off);
      if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
      d_rem = nd;
    }
#ifdef __wasm_simd128__
    if (s_rem >= 16 && d_rem >= 32 && (src_len - s_pos) >= 16 && (dst_cap_units - d_pos) >= 16) {
      v128_t v = kwfex_back_load_v128(s_off);
      if (wasm_i8x16_bitmask(v) == 0) {
        kwfex_back_store_v128(d_off, wasm_u16x8_extend_low_u8x16(v));
        kwfex_back_store_v128(d_off + 16u, wasm_u16x8_extend_high_u8x16(v));
        s_off += 16u; s_rem -= 16; s_pos += 16;
        d_off += 32u; d_rem -= 32; d_pos += 16;
        continue;
      }
    }
#endif
    uint32_t b0 = kwfex_back_load_u8(s_off);
    if (b0 < 0x80u) {
      if (d_pos >= dst_cap_units) return -KWFEX_GVA_ST_OVERFLOW;
      if (d_rem >= 2) {
        kwfex_back_store_u16(d_off, b0);
        d_off += 2u; d_rem -= 2;
      } else {
        int32_t rc = z3_u16_write_checked(dst_va + (uint64_t)(uint32_t)d_pos * 2u, b0);
        if (rc != 0) return rc;
        d_rem = 0;
      }
      s_off += 1u; s_rem -= 1; s_pos += 1; d_pos += 1;
      continue;
    }
    /* Multi-byte UTF-8 via safe checked reads (handles +4095 page boundaries cleanly). */
    uint8_t mb[4] = { (uint8_t)b0, 0u, 0u, 0u };
    int32_t avail = (src_len - s_pos) < 4 ? (src_len - s_pos) : 4;
    if (avail > 1) {
      int32_t rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)s_pos, mb, avail);
      if (rc != 0) return rc;
    }
    uint32_t cp = 0xfffdu;
    int32_t adv = 1;
    if (b0 >= 0xc2u && b0 <= 0xdfu && avail >= 2 && (mb[1] & 0xc0u) == 0x80u) {
      cp = ((b0 & 0x1fu) << 6) | (mb[1] & 0x3fu);
      adv = 2;
    } else if (b0 >= 0xe0u && b0 <= 0xefu && avail >= 3 &&
               (mb[1] & 0xc0u) == 0x80u && (mb[2] & 0xc0u) == 0x80u) {
      uint32_t c = ((b0 & 0x0fu) << 12) | (((uint32_t)mb[1] & 0x3fu) << 6) | (mb[2] & 0x3fu);
      if (c >= 0x800u && !(c >= 0xd800u && c <= 0xdfffu)) { cp = c; adv = 3; }
    } else if (b0 >= 0xf0u && b0 <= 0xf4u && avail >= 4 &&
               (mb[1] & 0xc0u) == 0x80u && (mb[2] & 0xc0u) == 0x80u && (mb[3] & 0xc0u) == 0x80u) {
      uint32_t c = ((b0 & 0x07u) << 18) | (((uint32_t)mb[1] & 0x3fu) << 12) |
                   (((uint32_t)mb[2] & 0x3fu) << 6) | (mb[3] & 0x3fu);
      if (c >= 0x10000u && c <= 0x10ffffu) { cp = c; adv = 4; }
    }
    if (cp <= 0xffffu) {
      if (d_pos >= dst_cap_units) return -KWFEX_GVA_ST_OVERFLOW;
      int32_t rc = z3_u16_write_checked(dst_va + (uint64_t)(uint32_t)d_pos * 2u, cp);
      if (rc != 0) return rc;
      d_pos += 1;
    } else {
      if (d_pos + 2 > dst_cap_units) return -KWFEX_GVA_ST_OVERFLOW;
      uint32_t u = cp - 0x10000u;
      int32_t rc;
      if ((rc = z3_u16_write_checked(dst_va + (uint64_t)(uint32_t)d_pos * 2u, 0xd800u + (u >> 10))) != 0 ||
          (rc = z3_u16_write_checked(dst_va + (uint64_t)(uint32_t)(d_pos + 1) * 2u, 0xdc00u + (u & 0x3ffu))) != 0) {
        return rc;
      }
      d_pos += 2;
    }
    s_pos += adv;
    s_rem = 0;
    d_rem = 0;
  }
  *out_units = d_pos;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_atomic_cmd_ring_guestva(
    uint64_t ring_va, uint32_t cap,
    uint64_t tx_va, int32_t count,
    uint64_t *out_checksum, uint32_t *out_wraps) {
  if ((ring_va & 7u) != 0u || (tx_va & 7u) != 0u) return -KWFEX_GVA_ST_OVERFLOW;
  if (cap < 2u || cap > 64u || (cap & (cap - 1u)) != 0u || count < 0 ||
      out_checksum == 0 || out_wraps == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint64_t ring_bytes = 24u + (uint64_t)cap * 8u;
  int32_t pf = kwfex_raw_preflight_write_span(ring_va, ring_bytes);
  if (pf != 0) return pf;
  if (count > 0) {
    pf = kwfex_raw_preflight_read_span(tx_va, (uint64_t)(uint32_t)count * 8u);
    if (pf != 0) return pf;
  }

  int32_t rc;
  if ((rc = kwfex_gva_atomic_store_u32(ring_va + 0u, 0u)) != 0 ||
      (rc = kwfex_gva_atomic_store_u32(ring_va + 4u, 0u)) != 0 ||
      (rc = kwfex_gva_atomic_store_u64(ring_va + 8u, 0u)) != 0 ||
      (rc = kwfex_gva_atomic_store_u32(ring_va + 16u, 0u)) != 0 ||
      (rc = kwfex_gva_atomic_store_u32(ring_va + 20u, 0u)) != 0) return rc;

  uint32_t mask = cap - 1u, head = 0u, tail = 0u, tmp32 = 0u;
  uint64_t tmp64 = 0u, slots = ring_va + 24u;
  int32_t tx_idx = 0, rx_idx = 0;

  for (int32_t i = 0; i < count; i++) {
    if ((rc = kwfex_gva_atomic_load_u32(ring_va + 0u, &head)) != 0 ||
        (rc = kwfex_gva_atomic_load_u32(ring_va + 4u, &tail)) != 0) return rc;
    if (head - tail >= cap) {
      if ((rc = kwfex_gva_atomic_rmw_add_u32(ring_va + 20u, 1u, &tmp32)) != 0) return rc;
    } else {
      uint64_t cmd = 0u;
      if ((rc = kwfex_gva_atomic_load_u64(tx_va + (uint64_t)(uint32_t)tx_idx * 8u, &cmd)) != 0) return rc;
      uint64_t slot_va = slots + (uint64_t)(head & mask) * 8u;
      if ((rc = kwfex_gva_atomic_store_u64(slot_va, cmd)) != 0 ||
          (rc = kwfex_gva_atomic_cmpxchg_u32(ring_va + 0u, head, head + 1u, &tmp32)) != 0) return rc;
      if (((head + 1u) & mask) == 0u) {
        if ((rc = kwfex_gva_atomic_rmw_add_u32(ring_va + 16u, 1u, &tmp32)) != 0) return rc;
      }
      tx_idx++;
    }
    if ((rc = kwfex_gva_atomic_load_u32(ring_va + 0u, &head)) != 0 ||
        (rc = kwfex_gva_atomic_load_u32(ring_va + 4u, &tail)) != 0) return rc;
    if (head > tail) {
      uint64_t cmd = 0u;
      uint64_t slot_va = slots + (uint64_t)(tail & mask) * 8u;
      if ((rc = kwfex_gva_atomic_load_u64(slot_va, &cmd)) != 0 ||
          (rc = kwfex_gva_atomic_rmw_add_u64(ring_va + 8u, cmd, &tmp64)) != 0 ||
          (rc = kwfex_gva_atomic_cmpxchg_u32(ring_va + 4u, tail, tail + 1u, &tmp32)) != 0) return rc;
      rx_idx++;
    }
  }
  while (rx_idx < tx_idx) {
    if ((rc = kwfex_gva_atomic_load_u32(ring_va + 4u, &tail)) != 0) return rc;
    uint64_t cmd = 0u;
    uint64_t slot_va = slots + (uint64_t)(tail & mask) * 8u;
    if ((rc = kwfex_gva_atomic_load_u64(slot_va, &cmd)) != 0 ||
        (rc = kwfex_gva_atomic_rmw_add_u64(ring_va + 8u, cmd, &tmp64)) != 0 ||
        (rc = kwfex_gva_atomic_cmpxchg_u32(ring_va + 4u, tail, tail + 1u, &tmp32)) != 0) return rc;
    rx_idx++;
  }
  if ((rc = kwfex_gva_atomic_load_u64(ring_va + 8u, out_checksum)) != 0 ||
      (rc = kwfex_gva_atomic_load_u32(ring_va + 16u, out_wraps)) != 0) return rc;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Local-Register 2D Surface Page-Slice Cache Benchmarks
 * (Z3_SURF2D_CACHE_SPRITE_BATCH_CHECK):
 *   1. portable_freetype_pixman_text_cached_lto_guestva
 *   2. portable_sprite_batch_rgba_guestva (uncached per-row slice lookup)
 *   3. portable_sprite_batch_rgba_cached_guestva (kwfex_gva_surf2d_cache_t!)
 * ============================================================================ */
int32_t portable_freetype_pixman_text_cached_lto_guestva(
    uint64_t fb_va, int32_t fb_w, int32_t fb_h,
    int32_t n_glyphs, uint32_t fg_rgba) {
  if (fb_w <= 0 || fb_h <= 0 || n_glyphs < 0 || n_glyphs > 256) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_glyphs == 0) return KWFEX_GVA_ST_OK;
  uint64_t fb_bytes = (uint64_t)(uint32_t)fb_w * (uint64_t)(uint32_t)fb_h * 4u;
  int32_t pf = kwfex_raw_preflight_write_span(fb_va, fb_bytes);
  if (pf != 0) return pf;

  kwfex_gva_surf2d_cache_t fb_cache;
  kwfex_gva_surf2d_cache_init(&fb_cache, fb_va + fb_bytes);

  uint32_t fr = fg_rgba & 0xffu;
  uint32_t fg = (fg_rgba >> 8) & 0xffu;
  uint32_t fb = (fg_rgba >> 16) & 0xffu;
  uint8_t glyph[1024];
  uint32_t row_px[32];

  for (int32_t g = 0; g < n_glyphs; g++) {
    z3_raster_glyph_32x32(glyph, (uint32_t)g);
    int32_t gx = (g & 7) * 32;
    int32_t gy = ((g >> 3) & 3) * 32;
    for (int32_t r = 0; r < 32; r++) {
      int32_t dy = gy + r;
      if (dy < 0 || dy >= fb_h) continue;
      int32_t x0 = gx < 0 ? 0 : gx;
      int32_t x1 = (gx + 32) > fb_w ? fb_w : (gx + 32);
      int32_t w = x1 - x0;
      if (w <= 0) continue;
      uint64_t row_va = fb_va + ((uint64_t)(uint32_t)dy * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)x0) * 4u;
      uint64_t ro = 0u;
      int32_t hit = kwfex_gva_surf2d_cache_write(&fb_cache, row_va, w * 4, &ro);
      if (hit == w * 4) {
        kwfex_back_copy_b2p(row_px, ro, w * 4);
      } else {
        int32_t rc = gva_read_bytes_checked(row_va, (uint8_t *)row_px, w * 4);
        if (rc != 0) return rc;
      }
      const uint8_t *gp = glyph + r * 32 + (x0 - gx);
      for (int32_t x = 0; x < w; x++) {
        uint32_t a = gp[x];
        if (a == 0u) continue;
        uint32_t inv = 255u - a;
        uint32_t dst = row_px[x];
        uint32_t nr = (fr * a + (dst & 0xffu) * inv + 127u) / 255u;
        uint32_t ng = (fg * a + ((dst >> 8) & 0xffu) * inv + 127u) / 255u;
        uint32_t nb = (fb * a + ((dst >> 16) & 0xffu) * inv + 127u) / 255u;
        row_px[x] = nr | (ng << 8) | (nb << 16) | 0xff000000u;
      }
      if (hit == w * 4) {
        kwfex_back_copy_p2b(ro, row_px, w * 4);
      } else {
        int32_t rc = gva_write_bytes_checked(row_va, (const uint8_t *)row_px, w * 4);
        if (rc != 0) return rc;
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

static void z3_blend_sprite_row_16(uint32_t dst_row[16], const uint32_t src_row[16]) {
#ifdef __wasm_simd128__
  v128_t c127 = wasm_i16x8_splat(127);
  v128_t c255 = wasm_i16x8_splat(255);
  v128_t m_a = wasm_i32x4_splat((int32_t)0xff000000u);
  for (int32_t p = 0; p < 16; p += 2) {
    v128_t sv = wasm_v128_load(src_row + p); /* low 2 px used */
    v128_t dv = wasm_v128_load(dst_row + p);
    v128_t s16 = wasm_u16x8_extend_low_u8x16(sv);
    v128_t d16 = wasm_u16x8_extend_low_u8x16(dv);
    v128_t a16 = wasm_i8x16_shuffle(s16, s16, 6,7,6,7,6,7,6,7, 14,15,14,15,14,15,14,15);
    v128_t inv = wasm_i16x8_sub(c255, a16);
    v128_t num = wasm_i16x8_add(wasm_i16x8_add(wasm_i16x8_mul(s16, a16), wasm_i16x8_mul(d16, inv)), c127);
    /* Exact unsigned divide by 255 for 0 <= num <= 65152: ((num + 1) + ((num + 1) >> 8)) >> 8 */
    v128_t t = wasm_i16x8_add(num, wasm_i16x8_splat(1));
    v128_t q = wasm_u16x8_shr(wasm_i16x8_add(t, wasm_u16x8_shr(t, 8)), 8);
    v128_t out8 = wasm_v128_or(wasm_u8x16_narrow_i16x8(q, q), m_a);
    _Alignas(16) uint32_t tmp[4];
    wasm_v128_store(tmp, out8);
    dst_row[p + 0] = tmp[0];
    dst_row[p + 1] = tmp[1];
  }
#else
  for (int32_t p = 0; p < 16; p++) {
    uint32_t s = src_row[p], d = dst_row[p];
    uint32_t a = (s >> 24) & 0xffu, inv = 255u - a;
    uint32_t nr = ((s & 0xffu) * a + (d & 0xffu) * inv + 127u) / 255u;
    uint32_t ng = (((s >> 8) & 0xffu) * a + ((d >> 8) & 0xffu) * inv + 127u) / 255u;
    uint32_t nb = (((s >> 16) & 0xffu) * a + ((d >> 16) & 0xffu) * inv + 127u) / 255u;
    dst_row[p] = nr | (ng << 8) | (nb << 16) | 0xff000000u;
  }
#endif
}

static int32_t sprite_batch_impl(
    uint64_t fb_va, int32_t fb_w, int32_t fb_h,
    uint64_t atlas_va, int32_t n_sprites,
    uint64_t pos_va, int32_t use_cache) {
  if (fb_w < 16 || fb_h < 16 || n_sprites < 0 || n_sprites > 1024) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_sprites == 0) return KWFEX_GVA_ST_OK;
  uint64_t fb_bytes = (uint64_t)(uint32_t)fb_w * (uint64_t)(uint32_t)fb_h * 4u;
  uint64_t at_bytes = (uint64_t)(uint32_t)n_sprites * 1024u;
  uint64_t pos_bytes = (uint64_t)(uint32_t)n_sprites * 8u;
  int32_t pf = kwfex_raw_preflight_write_span(fb_va, fb_bytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(atlas_va, at_bytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(pos_va, pos_bytes);
  if (pf != 0) return pf;

  kwfex_gva_surf2d_cache_t fb_cache, at_cache;
  kwfex_gva_surf2d_cache_init(&fb_cache, fb_va + fb_bytes);
  kwfex_gva_surf2d_cache_init(&at_cache, atlas_va + at_bytes);

  _Alignas(16) uint32_t dst_row[16], src_row[16];
  for (int32_t s = 0; s < n_sprites; s++) {
    uint8_t pb[8];
    int32_t rc = gva_read_bytes_checked(pos_va + (uint64_t)(uint32_t)s * 8u, pb, 8);
    if (rc != 0) return rc;
    int32_t sx = (int32_t)load_le32_u8(pb + 0);
    int32_t sy = (int32_t)load_le32_u8(pb + 4);
    if (sx < 0 || sy < 0 || sx + 16 > fb_w || sy + 16 > fb_h) return -KWFEX_GVA_ST_OVERFLOW;

    uint64_t sp_base = atlas_va + (uint64_t)(uint32_t)s * 1024u;
    for (int32_t r = 0; r < 16; r++) {
      uint64_t s_va = sp_base + (uint64_t)(uint32_t)(r * 64);
      uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(sy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)sx) * 4u;
      uint64_t so = 0u, d_off = 0u;
      int32_t sh = 0, dh = 0;
      if (use_cache) {
        sh = kwfex_gva_surf2d_cache_read(&at_cache, s_va, 64, &so);
        dh = kwfex_gva_surf2d_cache_write(&fb_cache, d_va, 64, &d_off);
      } else {
        sh = kwfex_raw_page_slice_read_span(s_va, 64, &so);
        dh = kwfex_raw_page_slice_write_span(d_va, 64, &d_off);
      }
      if (sh >= 64) kwfex_back_copy_b2p(src_row, so, 64);
      else if ((rc = gva_read_bytes_checked(s_va, (uint8_t *)src_row, 64)) != 0) return rc;
      if (dh >= 64) kwfex_back_copy_b2p(dst_row, d_off, 64);
      else if ((rc = gva_read_bytes_checked(d_va, (uint8_t *)dst_row, 64)) != 0) return rc;

      z3_blend_sprite_row_16(dst_row, src_row);

      if (dh >= 64) kwfex_back_copy_p2b(d_off, dst_row, 64);
      else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)dst_row, 64)) != 0) return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_sprite_batch_rgba_guestva(
    uint64_t fb_va, int32_t fb_w, int32_t fb_h,
    uint64_t atlas_va, int32_t n_sprites, uint64_t pos_va) {
  return sprite_batch_impl(fb_va, fb_w, fb_h, atlas_va, n_sprites, pos_va, 0);
}

int32_t portable_sprite_batch_rgba_cached_guestva(
    uint64_t fb_va, int32_t fb_w, int32_t fb_h,
    uint64_t atlas_va, int32_t n_sprites, uint64_t pos_va) {
  return sprite_batch_impl(fb_va, fb_w, fb_h, atlas_va, n_sprites, pos_va, 1);
}

/* ============================================================================
 * 2D GDI Command-Stream Batch Dispatcher + Mixed-Width u16/u32 RGB565 Blend
 * (Z3_GDI_CMDBATCH_AND_MIXED_WIDTH_CHECK):
 *   1. portable_gdi_cmd_batch_guestva: 32B command structs sharing ONE
 *      kwfex_gva_surf2d_cache_t across all commands (SOLID_FILL, ALPHA_BLEND,
 *      COPY_RECT, ROP_XOR) with per-command fault-before-write (-5/-6/-1).
 *   2. portable_rgb565_to_rgba32_guestva: pure v128 RGB565->RGBA8888 unpack.
 *   3. portable_rgb565_blend_rgba32_guestva: mixed-width u16 dst + u32 src
 *      alpha blend mirroring Wine blend_565 (zero extract_lane/replace_lane).
 * ============================================================================ */
static uint32_t z3_div255_u32(uint32_t x) {
  uint32_t t = x + 1u;
  return (t + (t >> 8)) >> 8;
}

int32_t portable_gdi_cmd_batch_guestva(
    uint64_t fb_va, int32_t fb_w, int32_t fb_h,
    uint64_t cmds_va, int32_t cmd_count, int32_t *out_done_cmds) {
  if (fb_w <= 0 || fb_h <= 0 || fb_w > 1024 || cmd_count < 0 || out_done_cmds == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (cmd_count == 0) { *out_done_cmds = 0; return KWFEX_GVA_ST_OK; }
  int32_t pf = kwfex_raw_preflight_read_span(cmds_va, (uint64_t)(uint32_t)cmd_count * 32u);
  if (pf != 0) { *out_done_cmds = 0; return pf; }

  uint64_t fb_bytes = (uint64_t)(uint32_t)fb_w * (uint64_t)(uint32_t)fb_h * 4u;
  kwfex_gva_surf2d_cache_t fb_cache;
  kwfex_gva_surf2d_cache_init(&fb_cache, fb_va + fb_bytes);

  _Alignas(16) uint32_t row_d[256], row_s[256];
  for (int32_t ci = 0; ci < cmd_count; ci++) {
    uint8_t cb[32];
    int32_t rc = gva_read_bytes_checked(cmds_va + (uint64_t)(uint32_t)ci * 32u, cb, 32);
    if (rc != 0) { *out_done_cmds = ci; return rc; }
    uint32_t op = load_le32_u8(cb + 0);
    int32_t dx = (int32_t)load_le32_u8(cb + 4);
    int32_t dy = (int32_t)load_le32_u8(cb + 8);
    int32_t w  = (int32_t)load_le32_u8(cb + 12);
    int32_t h  = (int32_t)load_le32_u8(cb + 16);
    uint32_t col = load_le32_u8(cb + 20);
    uint64_t src_va = load_le64_u8(cb + 24);
    if (w <= 0 || h <= 0 || w > 256 || dx < 0 || dy < 0 || dx + w > fb_w || dy + h > fb_h) {
      *out_done_cmds = ci; return -KWFEX_GVA_ST_OVERFLOW;
    }
    int32_t rb = w * 4;
    /* Per-command upfront dst preflight -> atomic fault-before-write on failing cmd! */
    for (int32_t r = 0; r < h; r++) {
      uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
      pf = kwfex_raw_preflight_write_span(d_va, (uint64_t)(uint32_t)rb);
      if (pf != 0) { *out_done_cmds = ci; return pf; }
    }
    if (op == 2u || op == 3u) {
      pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)rb * (uint64_t)(uint32_t)h);
      if (pf != 0) { *out_done_cmds = ci; return pf; }
    }

    if (op == 1u) { /* SOLID_FILL */
      for (int32_t x = 0; x < w; x++) row_d[x] = col;
      for (int32_t r = 0; r < h; r++) {
        uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
        uint64_t d_off = 0u;
        if (kwfex_gva_surf2d_cache_write(&fb_cache, d_va, rb, &d_off) == rb) {
          kwfex_back_copy_p2b(d_off, row_d, rb);
        } else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)row_d, rb)) != 0) {
          *out_done_cmds = ci; return rc;
        }
      }
    } else if (op == 2u) { /* ALPHA_BLEND_RGBA (const alpha = col & 255, combined w/ src alpha) */
      uint32_t ca = col & 0xffu;
      for (int32_t r = 0; r < h; r++) {
        uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
        uint64_t s_va = src_va + (uint64_t)(uint32_t)r * (uint64_t)(uint32_t)rb;
        uint64_t d_off = 0u;
        int32_t dh = kwfex_gva_surf2d_cache_write(&fb_cache, d_va, rb, &d_off);
        if (dh == rb) kwfex_back_copy_b2p(row_d, d_off, rb);
        else if ((rc = gva_read_bytes_checked(d_va, (uint8_t *)row_d, rb)) != 0) { *out_done_cmds = ci; return rc; }
        if ((rc = gva_read_bytes_checked(s_va, (uint8_t *)row_s, rb)) != 0) { *out_done_cmds = ci; return rc; }
        for (int32_t x = 0; x < w; x++) {
          uint32_t s = row_s[x], d = row_d[x];
          uint32_t a = z3_div255_u32(((s >> 24) & 0xffu) * ca + 127u);
          uint32_t inv = 255u - a;
          uint32_t nr = z3_div255_u32((s & 0xffu) * a + (d & 0xffu) * inv + 127u);
          uint32_t ng = z3_div255_u32(((s >> 8) & 0xffu) * a + ((d >> 8) & 0xffu) * inv + 127u);
          uint32_t nb = z3_div255_u32(((s >> 16) & 0xffu) * a + ((d >> 16) & 0xffu) * inv + 127u);
          row_d[x] = nr | (ng << 8) | (nb << 16) | 0xff000000u;
        }
        if (dh == rb) kwfex_back_copy_p2b(d_off, row_d, rb);
        else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)row_d, rb)) != 0) { *out_done_cmds = ci; return rc; }
      }
    } else if (op == 3u) { /* COPY_RECT */
      for (int32_t r = 0; r < h; r++) {
        uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
        uint64_t s_va = src_va + (uint64_t)(uint32_t)r * (uint64_t)(uint32_t)rb;
        if ((rc = gva_read_bytes_checked(s_va, (uint8_t *)row_s, rb)) != 0) { *out_done_cmds = ci; return rc; }
        uint64_t d_off = 0u;
        if (kwfex_gva_surf2d_cache_write(&fb_cache, d_va, rb, &d_off) == rb) {
          kwfex_back_copy_p2b(d_off, row_s, rb);
        } else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)row_s, rb)) != 0) {
          *out_done_cmds = ci; return rc;
        }
      }
    } else if (op == 4u) { /* ROP_XOR */
#ifdef __wasm_simd128__
      v128_t vx = wasm_i32x4_splat((int32_t)col);
#endif
      for (int32_t r = 0; r < h; r++) {
        uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
        uint64_t d_off = 0u;
        int32_t dh = kwfex_gva_surf2d_cache_write(&fb_cache, d_va, rb, &d_off);
        if (dh == rb) kwfex_back_copy_b2p(row_d, d_off, rb);
        else if ((rc = gva_read_bytes_checked(d_va, (uint8_t *)row_d, rb)) != 0) { *out_done_cmds = ci; return rc; }
        int32_t x = 0;
#ifdef __wasm_simd128__
        while (x + 4 <= w) {
          wasm_v128_store(row_d + x, wasm_v128_xor(wasm_v128_load(row_d + x), vx));
          x += 4;
        }
#endif
        while (x < w) { row_d[x] ^= col; x++; }
        if (dh == rb) kwfex_back_copy_p2b(d_off, row_d, rb);
        else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)row_d, rb)) != 0) { *out_done_cmds = ci; return rc; }
      }
    } else {
      *out_done_cmds = ci; return -KWFEX_GVA_ST_OVERFLOW;
    }
  }
  *out_done_cmds = cmd_count;
  return KWFEX_GVA_ST_OK;
}

static uint32_t z3_rgb565_unpack_px(uint32_t p) {
  uint32_t r5 = (p >> 11) & 0x1fu;
  uint32_t g6 = (p >> 5) & 0x3fu;
  uint32_t b5 = p & 0x1fu;
  uint32_t r8 = (r5 << 3) | (r5 >> 2);
  uint32_t g8 = (g6 << 2) | (g6 >> 4);
  uint32_t b8 = (b5 << 3) | (b5 >> 2);
  return r8 | (g8 << 8) | (b8 << 16) | 0xff000000u;
}

static uint32_t z3_rgb565_pack_px(uint32_t r8, uint32_t g8, uint32_t b8) {
  return ((r8 >> 3) << 11) | ((g8 >> 2) << 5) | (b8 >> 3);
}

int32_t portable_rgb565_to_rgba32_guestva(
    uint64_t dst32_va, uint64_t src16_va, int32_t w, int32_t h, int32_t use_v128) {
  if (w < 0 || h < 0 || w > 4096 || h > 4096) return -KWFEX_GVA_ST_OVERFLOW;
  if (w == 0 || h == 0) return KWFEX_GVA_ST_OK;
  uint64_t npix = (uint64_t)(uint32_t)w * (uint64_t)(uint32_t)h;
  int32_t pf = kwfex_raw_preflight_write_span(dst32_va, npix * 4u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src16_va, npix * 2u);
  if (pf != 0) return pf;

  kwfex_gva_surf2d_cache_t d_cache, s_cache;
  kwfex_gva_surf2d_cache_init(&d_cache, dst32_va + npix * 4u);
  kwfex_gva_surf2d_cache_init(&s_cache, src16_va + npix * 2u);

  int32_t total = (int32_t)npix;
  int32_t i = 0;
#ifdef __wasm_simd128__
  v128_t m1f = wasm_i32x4_splat(0x1f);
  v128_t m3f = wasm_i32x4_splat(0x3f);
  v128_t ma  = wasm_i32x4_splat((int32_t)0xff000000u);
#endif
  while (i < total) {
    int32_t rem_px = total - i;
    int32_t ask_px = rem_px < 1024 ? rem_px : 1024;
    uint64_t s_va = src16_va + (uint64_t)(uint32_t)i * 2u;
    uint64_t d_va = dst32_va + (uint64_t)(uint32_t)i * 4u;
    uint64_t so = 0u, d_off = 0u;
    int32_t sh = kwfex_gva_surf2d_cache_read(&s_cache, s_va, ask_px * 2, &so);
    int32_t dh = kwfex_gva_surf2d_cache_write(&d_cache, d_va, ask_px * 4, &d_off);
    if (sh == ask_px * 2 && dh == ask_px * 4) {
      int32_t k = 0;
#ifdef __wasm_simd128__
      if (use_v128) {
        while (k + 4 <= ask_px) {
          /* Load all 4 u16 lanes properly via u64 splat -> u32x4.extend_low_u16x8 */
          uint64_t four = kwfex_back_load_u64(so + (uint64_t)(uint32_t)(k * 2));
          v128_t p16 = wasm_u32x4_extend_low_u16x8(wasm_i64x2_splat((int64_t)four));
          v128_t r5 = wasm_v128_and(wasm_u32x4_shr(p16, 11), m1f);
          v128_t g6 = wasm_v128_and(wasm_u32x4_shr(p16, 5), m3f);
          v128_t b5 = wasm_v128_and(p16, m1f);
          v128_t r8 = wasm_v128_or(wasm_i32x4_shl(r5, 3), wasm_u32x4_shr(r5, 2));
          v128_t g8 = wasm_v128_or(wasm_i32x4_shl(g6, 2), wasm_u32x4_shr(g6, 4));
          v128_t b8 = wasm_v128_or(wasm_i32x4_shl(b5, 3), wasm_u32x4_shr(b5, 2));
          v128_t rgba = wasm_v128_or(wasm_v128_or(r8, wasm_i32x4_shl(g8, 8)),
                                     wasm_v128_or(wasm_i32x4_shl(b8, 16), ma));
          kwfex_back_store_v128(d_off + (uint64_t)(uint32_t)(k * 4), rgba);
          k += 4;
        }
      }
#else
      (void)use_v128;
#endif
      while (k < ask_px) {
        uint32_t p = kwfex_back_load_u16(so + (uint64_t)(uint32_t)(k * 2));
        kwfex_back_store_u32(d_off + (uint64_t)(uint32_t)(k * 4), z3_rgb565_unpack_px(p));
        k++;
      }
      i += ask_px;
    } else {
      uint8_t b2[2];
      int32_t rc = gva_read_bytes_checked(s_va, b2, 2);
      if (rc != 0) return rc;
      uint32_t out = z3_rgb565_unpack_px((uint32_t)b2[0] | ((uint32_t)b2[1] << 8));
      uint8_t b4[4] = { (uint8_t)out, (uint8_t)(out >> 8), (uint8_t)(out >> 16), (uint8_t)(out >> 24) };
      if ((rc = gva_write_bytes_checked(d_va, b4, 4)) != 0) return rc;
      i += 1;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_rgb565_blend_rgba32_guestva(
    uint64_t dst16_va, uint64_t src32_va, int32_t w, int32_t h, int32_t use_v128) {
  if (w < 0 || h < 0 || w > 4096 || h > 4096) return -KWFEX_GVA_ST_OVERFLOW;
  if (w == 0 || h == 0) return KWFEX_GVA_ST_OK;
  uint64_t npix = (uint64_t)(uint32_t)w * (uint64_t)(uint32_t)h;
  int32_t pf = kwfex_raw_preflight_write_span(dst16_va, npix * 2u);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src32_va, npix * 4u);
  if (pf != 0) return pf;

  kwfex_gva_surf2d_cache_t d_cache, s_cache;
  kwfex_gva_surf2d_cache_init(&d_cache, dst16_va + npix * 2u);
  kwfex_gva_surf2d_cache_init(&s_cache, src32_va + npix * 4u);

  int32_t total = (int32_t)npix;
  int32_t i = 0;
#ifdef __wasm_simd128__
  v128_t m1f = wasm_i32x4_splat(0x1f);
  v128_t m3f = wasm_i32x4_splat(0x3f);
  v128_t mff = wasm_i32x4_splat(0xff);
  v128_t c128 = wasm_i32x4_splat(128);
  v128_t c255 = wasm_i32x4_splat(255);
  _Alignas(16) uint16_t tmp16[8];
#endif
  while (i < total) {
    int32_t rem_px = total - i;
    int32_t ask_px = rem_px < 1024 ? rem_px : 1024;
    uint64_t d_va = dst16_va + (uint64_t)(uint32_t)i * 2u;
    uint64_t s_va = src32_va + (uint64_t)(uint32_t)i * 4u;
    uint64_t d_off = 0u, so = 0u;
    int32_t dh = kwfex_gva_surf2d_cache_write(&d_cache, d_va, ask_px * 2, &d_off);
    int32_t sh = kwfex_gva_surf2d_cache_read(&s_cache, s_va, ask_px * 4, &so);
    if (dh == ask_px * 2 && sh == ask_px * 4) {
      int32_t k = 0;
#ifdef __wasm_simd128__
      if (use_v128) {
        while (k + 4 <= ask_px) {
          uint64_t d4 = kwfex_back_load_u64(d_off + (uint64_t)(uint32_t)(k * 2));
          v128_t p16 = wasm_u32x4_extend_low_u16x8(wasm_i64x2_splat((int64_t)d4));
          v128_t s32 = kwfex_back_load_v128(so + (uint64_t)(uint32_t)(k * 4));
          v128_t dr5 = wasm_v128_and(wasm_u32x4_shr(p16, 11), m1f);
          v128_t dg6 = wasm_v128_and(wasm_u32x4_shr(p16, 5), m3f);
          v128_t db5 = wasm_v128_and(p16, m1f);
          v128_t dr = wasm_v128_or(wasm_i32x4_shl(dr5, 3), wasm_u32x4_shr(dr5, 2));
          v128_t dg = wasm_v128_or(wasm_i32x4_shl(dg6, 2), wasm_u32x4_shr(dg6, 4));
          v128_t db = wasm_v128_or(wasm_i32x4_shl(db5, 3), wasm_u32x4_shr(db5, 2));

          v128_t sr = wasm_v128_and(s32, mff);
          v128_t sg = wasm_v128_and(wasm_u32x4_shr(s32, 8), mff);
          v128_t sb = wasm_v128_and(wasm_u32x4_shr(s32, 16), mff);
          v128_t a  = wasm_u32x4_shr(s32, 24);
          v128_t inv = wasm_i32x4_sub(c255, a);

          v128_t tr = wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(sr, a), wasm_i32x4_mul(dr, inv)), c128);
          v128_t tg = wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(sg, a), wasm_i32x4_mul(dg, inv)), c128);
          v128_t tb = wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(sb, a), wasm_i32x4_mul(db, inv)), c128);
          v128_t nr = wasm_u32x4_shr(wasm_i32x4_add(tr, wasm_u32x4_shr(tr, 8)), 8);
          v128_t ng = wasm_u32x4_shr(wasm_i32x4_add(tg, wasm_u32x4_shr(tg, 8)), 8);
          v128_t nb = wasm_u32x4_shr(wasm_i32x4_add(tb, wasm_u32x4_shr(tb, 8)), 8);
          v128_t packed = wasm_v128_or(wasm_i32x4_shl(wasm_u32x4_shr(nr, 3), 11),
                          wasm_v128_or(wasm_i32x4_shl(wasm_u32x4_shr(ng, 2), 5),
                                       wasm_u32x4_shr(nb, 3)));
          wasm_v128_store(tmp16, wasm_u16x8_narrow_i32x4(packed, packed));
          kwfex_back_copy_p2b(d_off + (uint64_t)(uint32_t)(k * 2), tmp16, 8);
          k += 4;
        }
      }
#else
      (void)use_v128;
#endif
      while (k < ask_px) {
        uint32_t dp = kwfex_back_load_u16(d_off + (uint64_t)(uint32_t)(k * 2));
        uint32_t sp = kwfex_back_load_u32(so + (uint64_t)(uint32_t)(k * 4));
        uint32_t du = z3_rgb565_unpack_px(dp);
        uint32_t a = sp >> 24, inv = 255u - a;
        uint32_t nr = z3_div255_u32((sp & 0xffu) * a + (du & 0xffu) * inv + 127u);
        uint32_t ng = z3_div255_u32(((sp >> 8) & 0xffu) * a + ((du >> 8) & 0xffu) * inv + 127u);
        uint32_t nb = z3_div255_u32(((sp >> 16) & 0xffu) * a + ((du >> 16) & 0xffu) * inv + 127u);
        kwfex_back_store_u16(d_off + (uint64_t)(uint32_t)(k * 2), z3_rgb565_pack_px(nr, ng, nb));
        k++;
      }
      i += ask_px;
    } else {
      uint8_t b2[2], b4[4];
      int32_t rc;
      if ((rc = gva_read_bytes_checked(d_va, b2, 2)) != 0 ||
          (rc = gva_read_bytes_checked(s_va, b4, 4)) != 0) return rc;
      uint32_t dp = (uint32_t)b2[0] | ((uint32_t)b2[1] << 8);
      uint32_t sp = load_le32_u8(b4);
      uint32_t du = z3_rgb565_unpack_px(dp);
      uint32_t a = sp >> 24, inv = 255u - a;
      uint32_t nr = z3_div255_u32((sp & 0xffu) * a + (du & 0xffu) * inv + 127u);
      uint32_t ng = z3_div255_u32(((sp >> 8) & 0xffu) * a + ((du >> 8) & 0xffu) * inv + 127u);
      uint32_t nb = z3_div255_u32(((sp >> 16) & 0xffu) * a + ((du >> 16) & 0xffu) * inv + 127u);
      uint32_t pk = z3_rgb565_pack_px(nr, ng, nb);
      uint8_t out2[2] = { (uint8_t)pk, (uint8_t)(pk >> 8) };
      if ((rc = gva_write_bytes_checked(d_va, out2, 2)) != 0) return rc;
      i += 1;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_SPAN2_ZBUF_DYNINFLATE_CHECK:
 *   1. portable_gdi_cmd_batch_span2_guestva: 2-slot windowed pure-local cache
 *      (kwfex_gva_span2_cache_t, 2 x 128 KiB holding an entire 256x256 RGBA
 *      framebuffer) + local src_cache, bit-exact with cmdbatch64.
 *   2. portable_zbuf_tex_tri_batch_guestva: 3-surface software Z-buffer
 *      textured triangle rasterizer (color + u16 Z-buf + RGBA texture, exact
 *      64-bit integer barycentric math, atomic upfront preflight -5/-6/-1).
 *   3. portable_zlib_raw_inflate_guestva: Full RFC 1951 raw DEFLATE decoder
 *      (BTYPE=00 stored, BTYPE=01 fixed, BTYPE=10 dynamic canonical Huffman)
 *      over hoisted GuestVA spans, verified against node:zlib.deflateRawSync.
 * ============================================================================ */
int32_t portable_gdi_cmd_batch_span2_guestva(
    uint64_t fb_va, int32_t fb_w, int32_t fb_h,
    uint64_t cmds_va, int32_t cmd_count, int32_t *out_done_cmds) {
  if (fb_w <= 0 || fb_h <= 0 || fb_w > 1024 || cmd_count < 0 || out_done_cmds == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (cmd_count == 0) { *out_done_cmds = 0; return KWFEX_GVA_ST_OK; }
  uint64_t cmd_bytes = (uint64_t)(uint32_t)cmd_count * 32u;
  int32_t pf = kwfex_raw_preflight_read_span(cmds_va, cmd_bytes);
  if (pf != 0) { *out_done_cmds = 0; return pf; }

  uint64_t fb_bytes = (uint64_t)(uint32_t)fb_w * (uint64_t)(uint32_t)fb_h * 4u;
  kwfex_gva_span2_cache_t fb_cache;
  kwfex_gva_span2_cache_init(&fb_cache, fb_va, fb_va + fb_bytes, 131072u);
  kwfex_gva_surf2d_cache_t src_cache, cmd_cache;
  kwfex_gva_surf2d_cache_init(&src_cache, 0u);
  kwfex_gva_surf2d_cache_init(&cmd_cache, cmds_va + cmd_bytes);
  uint64_t cached_src_base = 0u;

  _Alignas(16) uint32_t row_d[256], row_s[256];
  for (int32_t ci = 0; ci < cmd_count; ci++) {
    uint8_t cb[32];
    uint64_t cmd_va = cmds_va + (uint64_t)(uint32_t)ci * 32u;
    uint64_t cmd_off = 0u;
    int32_t rc = 0;
    if (kwfex_gva_surf2d_cache_read(&cmd_cache, cmd_va, 32, &cmd_off) == 32) {
      kwfex_back_copy_b2p(cb, cmd_off, 32);
    } else if ((rc = gva_read_bytes_checked(cmd_va, cb, 32)) != 0) {
      *out_done_cmds = ci; return rc;
    }
    uint32_t op = load_le32_u8(cb + 0);
    int32_t dx = (int32_t)load_le32_u8(cb + 4);
    int32_t dy = (int32_t)load_le32_u8(cb + 8);
    int32_t w  = (int32_t)load_le32_u8(cb + 12);
    int32_t h  = (int32_t)load_le32_u8(cb + 16);
    uint32_t col = load_le32_u8(cb + 20);
    uint64_t src_va = load_le64_u8(cb + 24);
    if (w <= 0 || h <= 0 || w > 256 || dx < 0 || dy < 0 || dx + w > fb_w || dy + h > fb_h) {
      *out_done_cmds = ci; return -KWFEX_GVA_ST_OVERFLOW;
    }
    int32_t rb = w * 4;
    uint64_t src_bytes = (uint64_t)(uint32_t)rb * (uint64_t)(uint32_t)h;
    for (int32_t r = 0; r < h; r++) {
      uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
      pf = kwfex_raw_preflight_write_span(d_va, (uint64_t)(uint32_t)rb);
      if (pf != 0) { *out_done_cmds = ci; return pf; }
    }
    if (op == 2u || op == 3u) {
      pf = kwfex_raw_preflight_read_span(src_va, src_bytes);
      if (pf != 0) { *out_done_cmds = ci; return pf; }
      if (cached_src_base != src_va || src_va + src_bytes > src_cache.rem_hint) {
        kwfex_gva_surf2d_cache_init(&src_cache, src_va + src_bytes);
        cached_src_base = src_va;
      }
    }

    if (op == 1u) {
      for (int32_t x = 0; x < w; x++) row_d[x] = col;
      for (int32_t r = 0; r < h; r++) {
        uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
        uint64_t d_off = 0u;
        if (kwfex_gva_span2_cache_write(&fb_cache, d_va, rb, &d_off) == rb) {
          kwfex_back_copy_p2b(d_off, row_d, rb);
        } else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)row_d, rb)) != 0) {
          *out_done_cmds = ci; return rc;
        }
      }
    } else if (op == 2u) {
      uint32_t ca = col & 0xffu;
      for (int32_t r = 0; r < h; r++) {
        uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
        uint64_t s_va = src_va + (uint64_t)(uint32_t)r * (uint64_t)(uint32_t)rb;
        uint64_t d_off = 0u, s_off = 0u;
        int32_t dh = kwfex_gva_span2_cache_write(&fb_cache, d_va, rb, &d_off);
        if (dh == rb) kwfex_back_copy_b2p(row_d, d_off, rb);
        else if ((rc = gva_read_bytes_checked(d_va, (uint8_t *)row_d, rb)) != 0) { *out_done_cmds = ci; return rc; }
        if (kwfex_gva_surf2d_cache_read(&src_cache, s_va, rb, &s_off) == rb) {
          kwfex_back_copy_b2p(row_s, s_off, rb);
        } else if ((rc = gva_read_bytes_checked(s_va, (uint8_t *)row_s, rb)) != 0) {
          *out_done_cmds = ci; return rc;
        }
        for (int32_t x = 0; x < w; x++) {
          uint32_t s = row_s[x], d = row_d[x];
          uint32_t a = z3_div255_u32(((s >> 24) & 0xffu) * ca + 127u);
          uint32_t inv = 255u - a;
          uint32_t nr = z3_div255_u32((s & 0xffu) * a + (d & 0xffu) * inv + 127u);
          uint32_t ng = z3_div255_u32(((s >> 8) & 0xffu) * a + ((d >> 8) & 0xffu) * inv + 127u);
          uint32_t nb = z3_div255_u32(((s >> 16) & 0xffu) * a + ((d >> 16) & 0xffu) * inv + 127u);
          row_d[x] = nr | (ng << 8) | (nb << 16) | 0xff000000u;
        }
        if (dh == rb) kwfex_back_copy_p2b(d_off, row_d, rb);
        else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)row_d, rb)) != 0) { *out_done_cmds = ci; return rc; }
      }
    } else if (op == 3u) {
      for (int32_t r = 0; r < h; r++) {
        uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
        uint64_t s_va = src_va + (uint64_t)(uint32_t)r * (uint64_t)(uint32_t)rb;
        uint64_t s_off = 0u, d_off = 0u;
        if (kwfex_gva_surf2d_cache_read(&src_cache, s_va, rb, &s_off) == rb) {
          kwfex_back_copy_b2p(row_s, s_off, rb);
        } else if ((rc = gva_read_bytes_checked(s_va, (uint8_t *)row_s, rb)) != 0) {
          *out_done_cmds = ci; return rc;
        }
        if (kwfex_gva_span2_cache_write(&fb_cache, d_va, rb, &d_off) == rb) {
          kwfex_back_copy_p2b(d_off, row_s, rb);
        } else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)row_s, rb)) != 0) {
          *out_done_cmds = ci; return rc;
        }
      }
    } else if (op == 4u) {
#ifdef __wasm_simd128__
      v128_t vx = wasm_i32x4_splat((int32_t)col);
#endif
      for (int32_t r = 0; r < h; r++) {
        uint64_t d_va = fb_va + ((uint64_t)(uint32_t)(dy + r) * (uint64_t)(uint32_t)fb_w + (uint64_t)(uint32_t)dx) * 4u;
        uint64_t d_off = 0u;
        int32_t dh = kwfex_gva_span2_cache_write(&fb_cache, d_va, rb, &d_off);
        if (dh == rb) kwfex_back_copy_b2p(row_d, d_off, rb);
        else if ((rc = gva_read_bytes_checked(d_va, (uint8_t *)row_d, rb)) != 0) { *out_done_cmds = ci; return rc; }
        int32_t x = 0;
#ifdef __wasm_simd128__
        while (x + 4 <= w) {
          wasm_v128_store(row_d + x, wasm_v128_xor(wasm_v128_load(row_d + x), vx));
          x += 4;
        }
#endif
        while (x < w) { row_d[x] ^= col; x++; }
        if (dh == rb) kwfex_back_copy_p2b(d_off, row_d, rb);
        else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)row_d, rb)) != 0) { *out_done_cmds = ci; return rc; }
      }
    } else {
      *out_done_cmds = ci; return -KWFEX_GVA_ST_OVERFLOW;
    }
  }
  *out_done_cmds = cmd_count;
  return KWFEX_GVA_ST_OK;
}

static int64_t z3_edge2d(int32_t ax, int32_t ay, int32_t bx, int32_t by, int32_t px, int32_t py) {
  return (int64_t)(bx - ax) * (int64_t)(py - ay) - (int64_t)(by - ay) * (int64_t)(px - ax);
}

int32_t portable_zbuf_tex_tri_batch_guestva(
    uint64_t color_va, uint64_t zbuf_va, int32_t w, int32_t h,
    uint64_t tex_va, int32_t tex_w, int32_t tex_h,
    uint64_t tris_va, int32_t tri_count, int32_t *out_px_drawn) {
  if (w <= 0 || h <= 0 || w > 1024 || h > 1024 ||
      tex_w <= 0 || tex_h <= 0 || (tex_w & (tex_w - 1)) != 0 || (tex_h & (tex_h - 1)) != 0 ||
      tri_count < 0 || out_px_drawn == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint64_t col_bytes = (uint64_t)(uint32_t)w * (uint64_t)(uint32_t)h * 4u;
  uint64_t z_bytes   = (uint64_t)(uint32_t)w * (uint64_t)(uint32_t)h * 2u;
  uint64_t tex_bytes = (uint64_t)(uint32_t)tex_w * (uint64_t)(uint32_t)tex_h * 4u;
  uint64_t tri_bytes = (uint64_t)(uint32_t)tri_count * 64u;
  /* Phase 1: atomic upfront preflight across ALL 4 GuestVA ranges -> 0 bytes mutated on fault */
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(color_va, col_bytes)) != 0) { *out_px_drawn = 0; return pf; }
  if ((pf = kwfex_raw_preflight_write_span(zbuf_va, z_bytes)) != 0)    { *out_px_drawn = 0; return pf; }
  if ((pf = kwfex_raw_preflight_read_span(tex_va, tex_bytes)) != 0)    { *out_px_drawn = 0; return pf; }
  if ((pf = kwfex_raw_preflight_read_span(tris_va, tri_bytes)) != 0)   { *out_px_drawn = 0; return pf; }
  if (tri_count == 0) { *out_px_drawn = 0; return KWFEX_GVA_ST_OK; }

  kwfex_gva_span2_cache_t c_cache, z_cache, t_cache;
  kwfex_gva_span2_cache_init(&c_cache, color_va, color_va + col_bytes, 65536u);
  kwfex_gva_span2_cache_init(&z_cache, zbuf_va, zbuf_va + z_bytes, 65536u);
  kwfex_gva_span2_cache_init(&t_cache, tex_va, tex_va + tex_bytes, 65536u);
  kwfex_gva_surf2d_cache_t tri_cache;
  kwfex_gva_surf2d_cache_init(&tri_cache, tris_va + tri_bytes);
  int32_t tw_mask = tex_w - 1, th_mask = tex_h - 1;
  int32_t drawn = 0;

  for (int32_t ti = 0; ti < tri_count; ti++) {
    uint8_t tb[64];
    uint64_t tri_va = tris_va + (uint64_t)(uint32_t)ti * 64u;
    uint64_t tri_off = 0u;
    int32_t rc = 0;
    if (kwfex_gva_surf2d_cache_read(&tri_cache, tri_va, 64, &tri_off) == 64) {
      kwfex_back_copy_b2p(tb, tri_off, 64);
    } else if ((rc = gva_read_bytes_checked(tri_va, tb, 64)) != 0) {
      *out_px_drawn = drawn; return rc;
    }
    int32_t x0 = (int32_t)load_le32_u8(tb + 0),  y0 = (int32_t)load_le32_u8(tb + 4);
    int32_t z0 = (int32_t)load_le32_u8(tb + 8),  u0 = (int32_t)load_le32_u8(tb + 12), v0 = (int32_t)load_le32_u8(tb + 16);
    int32_t x1 = (int32_t)load_le32_u8(tb + 20), y1 = (int32_t)load_le32_u8(tb + 24);
    int32_t z1 = (int32_t)load_le32_u8(tb + 28), u1 = (int32_t)load_le32_u8(tb + 32), v1 = (int32_t)load_le32_u8(tb + 36);
    int32_t x2 = (int32_t)load_le32_u8(tb + 40), y2 = (int32_t)load_le32_u8(tb + 44);
    int32_t z2 = (int32_t)load_le32_u8(tb + 48), u2 = (int32_t)load_le32_u8(tb + 52), v2 = (int32_t)load_le32_u8(tb + 56);
    int64_t area = z3_edge2d(x0, y0, x1, y1, x2, y2);
    if (area == 0) continue;
    if (area < 0) {
      int32_t tx = x1, ty = y1, tz = z1, tu = u1, tv = v1;
      x1 = x2; y1 = y2; z1 = z2; u1 = u2; v1 = v2;
      x2 = tx; y2 = ty; z2 = tz; u2 = tu; v2 = tv;
      area = -area;
    }
    int32_t minx = x0 < x1 ? x0 : x1; if (x2 < minx) minx = x2; if (minx < 0) minx = 0;
    int32_t maxx = x0 > x1 ? x0 : x1; if (x2 > maxx) maxx = x2; if (maxx >= w) maxx = w - 1;
    int32_t miny = y0 < y1 ? y0 : y1; if (y2 < miny) miny = y2; if (miny < 0) miny = 0;
    int32_t maxy = y0 > y1 ? y0 : y1; if (y2 > maxy) maxy = y2; if (maxy >= h) maxy = h - 1;
    if (minx > maxx || miny > maxy) continue;
    uint64_t uarea = (uint64_t)area;

    for (int32_t py = miny; py <= maxy; py++) {
      uint64_t row_idx = (uint64_t)(uint32_t)py * (uint64_t)(uint32_t)w;
      uint64_t c_row_va = color_va + (row_idx + (uint64_t)(uint32_t)minx) * 4u;
      uint64_t z_row_va = zbuf_va  + (row_idx + (uint64_t)(uint32_t)minx) * 2u;
      int32_t span = maxx - minx + 1;
      uint64_t c_off = 0u, z_off = 0u;
      int32_t ch = kwfex_gva_span2_cache_write(&c_cache, c_row_va, span * 4, &c_off);
      int32_t zh = kwfex_gva_span2_cache_write(&z_cache, z_row_va, span * 2, &z_off);
      for (int32_t px = minx; px <= maxx; px++) {
        int64_t w0 = z3_edge2d(x1, y1, x2, y2, px, py);
        int64_t w1 = z3_edge2d(x2, y2, x0, y0, px, py);
        int64_t w2 = z3_edge2d(x0, y0, x1, y1, px, py);
        if (w0 < 0 || w1 < 0 || w2 < 0) continue;
        uint64_t uw0 = (uint64_t)w0, uw1 = (uint64_t)w1, uw2 = (uint64_t)w2;
        uint32_t zv = (uint32_t)((uw0 * (uint64_t)(uint32_t)z0 + uw1 * (uint64_t)(uint32_t)z1 + uw2 * (uint64_t)(uint32_t)z2) / uarea);
        if (zv > 65535u) zv = 65535u;
        int32_t dx = px - minx;
        uint32_t cur_z = 0u;
        if (zh == span * 2) {
          cur_z = kwfex_back_load_u16(z_off + (uint64_t)(uint32_t)(dx * 2));
        } else {
          uint8_t zb[2];
          if ((rc = gva_read_bytes_checked(z_row_va + (uint64_t)(uint32_t)(dx * 2), zb, 2)) != 0) { *out_px_drawn = drawn; return rc; }
          cur_z = (uint32_t)zb[0] | ((uint32_t)zb[1] << 8);
        }
        if (zv >= cur_z) continue;
        uint32_t uv_u = (uint32_t)((uw0 * (uint64_t)(uint32_t)u0 + uw1 * (uint64_t)(uint32_t)u1 + uw2 * (uint64_t)(uint32_t)u2) / uarea);
        uint32_t uv_v = (uint32_t)((uw0 * (uint64_t)(uint32_t)v0 + uw1 * (uint64_t)(uint32_t)v1 + uw2 * (uint64_t)(uint32_t)v2) / uarea);
        int32_t tu = (int32_t)(uv_u >> 8) & tw_mask;
        int32_t tv = (int32_t)(uv_v >> 8) & th_mask;
        uint64_t t_va = tex_va + ((uint64_t)(uint32_t)tv * (uint64_t)(uint32_t)tex_w + (uint64_t)(uint32_t)tu) * 4u;
        uint64_t t_off = 0u;
        uint32_t texel = 0u;
        if (kwfex_gva_span2_cache_read(&t_cache, t_va, 4, &t_off) == 4) {
          texel = kwfex_back_load_u32(t_off);
        } else {
          uint8_t tb4[4];
          if ((rc = gva_read_bytes_checked(t_va, tb4, 4)) != 0) { *out_px_drawn = drawn; return rc; }
          texel = load_le32_u8(tb4);
        }
        if (zh == span * 2) {
          kwfex_back_store_u16(z_off + (uint64_t)(uint32_t)(dx * 2), zv);
        } else {
          uint8_t zb2[2] = { (uint8_t)zv, (uint8_t)(zv >> 8) };
          if ((rc = gva_write_bytes_checked(z_row_va + (uint64_t)(uint32_t)(dx * 2), zb2, 2)) != 0) { *out_px_drawn = drawn; return rc; }
        }
        if (ch == span * 4) {
          kwfex_back_store_u32(c_off + (uint64_t)(uint32_t)(dx * 4), texel);
        } else {
          uint8_t cb4[4] = { (uint8_t)texel, (uint8_t)(texel >> 8), (uint8_t)(texel >> 16), (uint8_t)(texel >> 24) };
          if ((rc = gva_write_bytes_checked(c_row_va + (uint64_t)(uint32_t)(dx * 4), cb4, 4)) != 0) { *out_px_drawn = drawn; return rc; }
        }
        drawn++;
      }
    }
  }
  *out_px_drawn = drawn;
  return KWFEX_GVA_ST_OK;
}

/* --- RFC 1951 Full Raw DEFLATE Inflate (BTYPE=00 / 01 / 10 Dynamic Huffman) --- */
#define Z3_INF_MAXBITS   15
#define Z3_INF_MAXLCODES 288
#define Z3_INF_MAXDCODES 30

typedef struct {
  int16_t count[Z3_INF_MAXBITS + 1];
  int16_t symbol[Z3_INF_MAXLCODES];
} z3_inf_huff_t;

typedef struct {
  uint64_t dst_va;
  uint8_t *priv_dst;
  int32_t  dst_cap;
  int32_t  dpos;
  uint64_t src_va;
  int32_t  src_len;
  int32_t  spos;
  uint32_t bitbuf;
  int32_t  bitcnt;
  kwfex_gva_surf2d_cache_t sc;
  kwfex_gva_surf2d_cache_t dc;
} z3_inf_st_t;

static int32_t z3_inf_rbyte(z3_inf_st_t *s) {
  if (s->spos >= s->src_len) return -1;
  uint64_t off = 0u;
  uint64_t va = s->src_va + (uint64_t)(uint32_t)s->spos;
  s->spos++;
  if (kwfex_gva_surf2d_cache_read(&s->sc, va, 1, &off) == 1) {
    return (int32_t)kwfex_back_load_u8(off);
  }
  uint8_t b = 0u;
  if (gva_read_bytes_checked(va, &b, 1) != 0) return -1;
  return (int32_t)b;
}

static int32_t z3_inf_wbyte(z3_inf_st_t *s, uint8_t b) {
  if (s->dpos >= s->dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
  if (s->priv_dst != 0) {
    s->priv_dst[s->dpos++] = b;
    return 0;
  }
  uint64_t off = 0u;
  uint64_t va = s->dst_va + (uint64_t)(uint32_t)s->dpos;
  s->dpos++;
  if (kwfex_gva_surf2d_cache_write(&s->dc, va, 1, &off) == 1) {
    kwfex_back_store_u8(off, b);
    return 0;
  }
  return gva_write_bytes_checked(va, &b, 1);
}

static int32_t z3_inf_rback(z3_inf_st_t *s, int32_t dist) {
  if (dist <= 0 || dist > s->dpos) return -1;
  if (s->priv_dst != 0) {
    return (int32_t)s->priv_dst[s->dpos - dist];
  }
  uint64_t off = 0u;
  uint64_t va = s->dst_va + (uint64_t)(uint32_t)(s->dpos - dist);
  if (va >= s->dc.base_va && va < s->dc.end_va) {
    return (int32_t)kwfex_back_load_u8(s->dc.back_off + (va - s->dc.base_va));
  }
  (void)off;
  uint8_t b = 0u;
  if (gva_read_bytes_checked(va, &b, 1) != 0) return -1;
  return (int32_t)b;
}

static int32_t z3_inf_bits(z3_inf_st_t *s, int32_t need) {
  if (need == 0) return 0;
  while (s->bitcnt < need) {
    int32_t b = z3_inf_rbyte(s);
    if (b < 0) return -1;
    s->bitbuf |= (uint32_t)b << s->bitcnt;
    s->bitcnt += 8;
  }
  int32_t val = (int32_t)(s->bitbuf & ((1u << need) - 1u));
  s->bitbuf >>= need;
  s->bitcnt -= need;
  return val;
}

static int32_t z3_inf_construct(z3_inf_huff_t *h, const int16_t *lengths, int32_t n) {
  int16_t offs[Z3_INF_MAXBITS + 1];
  for (int32_t len = 0; len <= Z3_INF_MAXBITS; len++) h->count[len] = 0;
  for (int32_t sym = 0; sym < n; sym++) h->count[lengths[sym]]++;
  if (h->count[0] == n) return 0;
  int32_t left = 1;
  for (int32_t len = 1; len <= Z3_INF_MAXBITS; len++) {
    left <<= 1;
    left -= h->count[len];
    if (left < 0) return -1;
  }
  offs[1] = 0;
  for (int32_t len = 1; len < Z3_INF_MAXBITS; len++) {
    offs[len + 1] = (int16_t)(offs[len] + h->count[len]);
  }
  for (int32_t sym = 0; sym < n; sym++) {
    if (lengths[sym] != 0) h->symbol[offs[lengths[sym]]++] = (int16_t)sym;
  }
  return left;
}

static int32_t z3_inf_decode(z3_inf_st_t *s, const z3_inf_huff_t *h) {
  int32_t code = 0, first = 0, index = 0;
  for (int32_t len = 1; len <= Z3_INF_MAXBITS; len++) {
    int32_t bit = z3_inf_bits(s, 1);
    if (bit < 0) return -1;
    code |= bit;
    int32_t count = h->count[len];
    if (code - count < first) return h->symbol[index + (code - first)];
    index += count;
    first += count;
    first <<= 1;
    code <<= 1;
  }
  return -1;
}

static int32_t z3_inf_codes(z3_inf_st_t *s, const z3_inf_huff_t *lenc, const z3_inf_huff_t *distc) {
  static const uint16_t lens[29] = {
    3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
  };
  static const uint8_t lext[29] = {
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
  };
  static const uint16_t dists[30] = {
    1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
  };
  static const uint8_t dext[30] = {
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
  };
  for (;;) {
    int32_t sym = z3_inf_decode(s, lenc);
    if (sym < 0) return -KWFEX_GVA_ST_OVERFLOW;
    if (sym < 256) {
      int32_t rc = z3_inf_wbyte(s, (uint8_t)sym);
      if (rc != 0) return rc;
    } else if (sym == 256) {
      return KWFEX_GVA_ST_OK;
    } else {
      sym -= 257;
      if (sym >= 29) return -KWFEX_GVA_ST_OVERFLOW;
      int32_t ex = z3_inf_bits(s, lext[sym]);
      if (ex < 0) return -KWFEX_GVA_ST_OVERFLOW;
      int32_t len = (int32_t)lens[sym] + ex;
      int32_t dsym = z3_inf_decode(s, distc);
      if (dsym < 0 || dsym >= 30) return -KWFEX_GVA_ST_OVERFLOW;
      int32_t dex = z3_inf_bits(s, dext[dsym]);
      if (dex < 0) return -KWFEX_GVA_ST_OVERFLOW;
      int32_t dist = (int32_t)dists[dsym] + dex;
      if (dist > s->dpos || s->dpos + len > s->dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (int32_t k = 0; k < len; k++) {
        int32_t b = z3_inf_rback(s, dist);
        if (b < 0) return -KWFEX_GVA_ST_OVERFLOW;
        int32_t rc = z3_inf_wbyte(s, (uint8_t)b);
        if (rc != 0) return rc;
      }
    }
  }
}

static int32_t z3_inf_run(z3_inf_st_t *s, int32_t *out_written) {
  if (s->src_len == 0) { *out_written = 0; return -KWFEX_GVA_ST_OVERFLOW; }
  kwfex_gva_surf2d_cache_init(&s->sc, s->src_va + (uint64_t)(uint32_t)s->src_len);
  kwfex_gva_surf2d_cache_init(&s->dc, s->priv_dst ? 0u : (s->dst_va + (uint64_t)(uint32_t)s->dst_cap));

  z3_inf_huff_t lenc, distc;
  int16_t lengths[Z3_INF_MAXLCODES + Z3_INF_MAXDCODES];
  static const uint8_t order[19] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };

  int32_t bfinal = 0;
  do {
    bfinal = z3_inf_bits(s, 1);
    int32_t btype = z3_inf_bits(s, 2);
    if (bfinal < 0 || btype < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }

    if (btype == 0) {
      s->spos -= s->bitcnt >> 3;
      s->bitbuf = 0u; s->bitcnt = 0;
      int32_t l0 = z3_inf_rbyte(s), l1 = z3_inf_rbyte(s);
      int32_t n0 = z3_inf_rbyte(s), n1 = z3_inf_rbyte(s);
      if (l0 < 0 || l1 < 0 || n0 < 0 || n1 < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
      uint32_t len = (uint32_t)l0 | ((uint32_t)l1 << 8);
      uint32_t nlen = (uint32_t)n0 | ((uint32_t)n1 << 8);
      if ((len ^ nlen) != 0xffffu || (int32_t)len > s->src_len - s->spos || (int32_t)len > s->dst_cap - s->dpos) {
        *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW;
      }
      for (uint32_t k = 0; k < len; k++) {
        int32_t b = z3_inf_rbyte(s);
        if (b < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
        int32_t rc = z3_inf_wbyte(s, (uint8_t)b);
        if (rc != 0) { *out_written = s->dpos; return rc; }
      }
    } else if (btype == 1) {
      for (int32_t i = 0;   i < 144; i++) lengths[i] = 8;
      for (int32_t i = 144; i < 256; i++) lengths[i] = 9;
      for (int32_t i = 256; i < 280; i++) lengths[i] = 7;
      for (int32_t i = 280; i < 288; i++) lengths[i] = 8;
      if (z3_inf_construct(&lenc, lengths, 288) < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
      for (int32_t i = 0; i < 30; i++) lengths[i] = 5;
      if (z3_inf_construct(&distc, lengths, 30) < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
      int32_t rc = z3_inf_codes(s, &lenc, &distc);
      if (rc != 0) { *out_written = s->dpos; return rc; }
    } else if (btype == 2) {
      int32_t nlen = z3_inf_bits(s, 5);
      int32_t ndist = z3_inf_bits(s, 5);
      int32_t ncode = z3_inf_bits(s, 4);
      if (nlen < 0 || ndist < 0 || ncode < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
      nlen += 257; ndist += 1; ncode += 4;
      if (nlen > 286 || ndist > 30) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
      for (int32_t i = 0; i < 19; i++) lengths[i] = 0;
      for (int32_t i = 0; i < ncode; i++) {
        int32_t v = z3_inf_bits(s, 3);
        if (v < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
        lengths[order[i]] = (int16_t)v;
      }
      if (z3_inf_construct(&lenc, lengths, 19) < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
      int32_t idx = 0, total_codes = nlen + ndist;
      while (idx < total_codes) {
        int32_t sym = z3_inf_decode(s, &lenc);
        if (sym < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
        if (sym < 16) {
          lengths[idx++] = (int16_t)sym;
        } else {
          int16_t rep_val = 0;
          int32_t rep = 0;
          if (sym == 16) {
            if (idx == 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
            rep_val = lengths[idx - 1];
            int32_t ex = z3_inf_bits(s, 2);
            if (ex < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
            rep = 3 + ex;
          } else if (sym == 17) {
            int32_t ex = z3_inf_bits(s, 3);
            if (ex < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
            rep = 3 + ex;
          } else if (sym == 18) {
            int32_t ex = z3_inf_bits(s, 7);
            if (ex < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
            rep = 11 + ex;
          } else {
            *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW;
          }
          if (idx + rep > total_codes) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
          while (rep-- > 0) lengths[idx++] = rep_val;
        }
      }
      if (lengths[256] == 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
      if (z3_inf_construct(&lenc, lengths, nlen) < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
      if (z3_inf_construct(&distc, lengths + nlen, ndist) < 0) { *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW; }
      int32_t rc = z3_inf_codes(s, &lenc, &distc);
      if (rc != 0) { *out_written = s->dpos; return rc; }
    } else {
      *out_written = s->dpos; return -KWFEX_GVA_ST_OVERFLOW;
    }
  } while (!bfinal);

  *out_written = s->dpos;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_zlib_raw_inflate_guestva(
    uint64_t dst_va, int32_t dst_cap,
    uint64_t src_va, int32_t src_len,
    int32_t *out_written) {
  if (dst_cap < 0 || src_len < 0 || out_written == 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) { *out_written = 0; return pf; }
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0)  { *out_written = 0; return pf; }
  z3_inf_st_t s;
  s.dst_va = dst_va; s.priv_dst = 0; s.dst_cap = dst_cap; s.dpos = 0;
  s.src_va = src_va; s.src_len = src_len; s.spos = 0;
  s.bitbuf = 0u; s.bitcnt = 0;
  return z3_inf_run(&s, out_written);
}

/* ============================================================================
 * Z3_LIBPNG_DECODE_LTO_ADPCM_QUAT_CHECK:
 *   1. portable_png_unfilter_all5_guestva & portable_png_idat_decode_lto_guestva
 *      (real RFC 1951 dynamic Huffman inflate + all 5 PNG filters 0..4, 0 B
 *      intermediate GuestVA staging).
 *   2. portable_ima_adpcm_mix_lto_guestva (4-bit IMA-ADPCM decode -> stereo
 *      gain -> i16x8.add_sat_s mix directly into GuestVA PCM, 0 B staging).
 *   3. portable_quat_xform_batch_v128_guestva (pure f32x4 Rodrigues quaternion
 *      transform, zero extract_lane/replace_lane).
 * ============================================================================ */
static uint8_t z3_png_dec_filt[65792];
static uint8_t z3_png_dec_rgba[65536];
static int16_t z3_adpcm_priv_pcm[32768];

static uint8_t z3_paeth_pred(int32_t a, int32_t b, int32_t c) {
  int32_t p = a + b - c;
  int32_t pa = p - a; if (pa < 0) pa = -pa;
  int32_t pb = p - b; if (pb < 0) pb = -pb;
  int32_t pc = p - c; if (pc < 0) pc = -pc;
  if (pa <= pb && pa <= pc) return (uint8_t)a;
  if (pb <= pc) return (uint8_t)b;
  return (uint8_t)c;
}

static int32_t z3_png_unfilter_all5_priv(uint8_t *out_rgba, const uint8_t *filt_in, int32_t w, int32_t h) {
  int32_t rb = w * 4;
  int32_t src_stride = 1 + rb;
  for (int32_t y = 0; y < h; y++) {
    uint8_t f = filt_in[y * src_stride];
    const uint8_t *src = filt_in + y * src_stride + 1;
    uint8_t *row = out_rgba + y * rb;
    const uint8_t *prev = y > 0 ? (out_rgba + (y - 1) * rb) : 0;
    if (f == 0u) {
      for (int32_t i = 0; i < rb; i++) row[i] = src[i];
    } else if (f == 1u) {
      for (int32_t i = 0; i < rb; i++) {
        int32_t a = i >= 4 ? (int32_t)row[i - 4] : 0;
        row[i] = (uint8_t)(src[i] + a);
      }
    } else if (f == 2u) {
      for (int32_t i = 0; i < rb; i++) {
        int32_t b = prev ? (int32_t)prev[i] : 0;
        row[i] = (uint8_t)(src[i] + b);
      }
    } else if (f == 3u) {
      for (int32_t i = 0; i < rb; i++) {
        int32_t a = i >= 4 ? (int32_t)row[i - 4] : 0;
        int32_t b = prev ? (int32_t)prev[i] : 0;
        row[i] = (uint8_t)(src[i] + ((a + b) >> 1));
      }
    } else if (f == 4u) {
      for (int32_t i = 0; i < rb; i++) {
        int32_t a = i >= 4 ? (int32_t)row[i - 4] : 0;
        int32_t b = prev ? (int32_t)prev[i] : 0;
        int32_t c = (prev && i >= 4) ? (int32_t)prev[i - 4] : 0;
        row[i] = (uint8_t)(src[i] + z3_paeth_pred(a, b, c));
      }
    } else {
      return -KWFEX_GVA_ST_OVERFLOW;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_png_unfilter_all5_guestva(uint64_t dst_va, uint64_t filt_va, int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || w > 256 || h > 256) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t rb = w * 4;
  int32_t out_bytes = rb * h;
  int32_t filt_bytes = (1 + rb) * h;
  if (out_bytes > (int32_t)sizeof(z3_png_dec_rgba) || filt_bytes > (int32_t)sizeof(z3_png_dec_filt)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)out_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(filt_va, (uint64_t)(uint32_t)filt_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t fc, dc;
  kwfex_gva_surf2d_cache_init(&fc, filt_va + (uint64_t)(uint32_t)filt_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)out_bytes);
  int32_t pos = 0;
  while (pos < filt_bytes) {
    int32_t chunk = filt_bytes - pos; if (chunk > 4096) chunk = 4096;
    uint64_t off = 0u;
    if (kwfex_gva_surf2d_cache_read(&fc, filt_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      kwfex_back_copy_b2p(z3_png_dec_filt + pos, off, chunk);
    } else {
      int32_t rc = gva_read_bytes_checked(filt_va + (uint64_t)(uint32_t)pos, z3_png_dec_filt + pos, chunk);
      if (rc != 0) return rc;
    }
    pos += chunk;
  }
  int32_t rc = z3_png_unfilter_all5_priv(z3_png_dec_rgba, z3_png_dec_filt, w, h);
  if (rc != 0) return rc;
  pos = 0;
  while (pos < out_bytes) {
    int32_t chunk = out_bytes - pos; if (chunk > 4096) chunk = 4096;
    uint64_t off = 0u;
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      kwfex_back_copy_p2b(off, z3_png_dec_rgba + pos, chunk);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, z3_png_dec_rgba + pos, chunk)) != 0) {
      return rc;
    }
    pos += chunk;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_png_idat_decode_lto_guestva(
    uint64_t dst_va, uint64_t idat_va, int32_t idat_len, int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || w > 256 || h > 256 || idat_len <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t rb = w * 4;
  int32_t out_bytes = rb * h;
  int32_t filt_bytes = (1 + rb) * h;
  if (out_bytes > (int32_t)sizeof(z3_png_dec_rgba) || filt_bytes > (int32_t)sizeof(z3_png_dec_filt)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)out_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(idat_va, (uint64_t)(uint32_t)idat_len)) != 0) return pf;

  z3_inf_st_t s;
  s.dst_va = 0u; s.priv_dst = z3_png_dec_filt; s.dst_cap = filt_bytes; s.dpos = 0;
  s.src_va = idat_va; s.src_len = idat_len; s.spos = 0;
  s.bitbuf = 0u; s.bitcnt = 0;
  int32_t written = 0;
  int32_t rc = z3_inf_run(&s, &written);
  if (rc != 0 || written != filt_bytes) return -KWFEX_GVA_ST_OVERFLOW;

  rc = z3_png_unfilter_all5_priv(z3_png_dec_rgba, z3_png_dec_filt, w, h);
  if (rc != 0) return rc;

  kwfex_gva_surf2d_cache_t dc;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)out_bytes);
  int32_t pos = 0;
  while (pos < out_bytes) {
    int32_t chunk = out_bytes - pos; if (chunk > 4096) chunk = 4096;
    uint64_t off = 0u;
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      kwfex_back_copy_p2b(off, z3_png_dec_rgba + pos, chunk);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, z3_png_dec_rgba + pos, chunk)) != 0) {
      return rc;
    }
    pos += chunk;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_ima_adpcm_mix_lto_guestva(
    uint64_t pcm_stereo_va, uint64_t adpcm_va, int32_t n_samples,
    int32_t gain_l_q8, int32_t gain_r_q8) {
  static const int8_t ima_idx_tbl[16] = { -1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8 };
  static const int16_t ima_step_tbl[89] = {
    7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,
    88,97,107,118,130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,
    544,598,658,724,796,876,963,1060,1166,1282,1411,1552,1707,1878,2066,2272,
    2499,2749,3024,3327,3660,4026,4428,4871,5358,5894,6484,7132,7845,8630,9493,
    10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,27086,29794,32767
  };
  if (n_samples <= 0 || (n_samples & 1) != 0 || n_samples > 16384) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t adpcm_bytes = n_samples >> 1;
  int32_t pcm_bytes = n_samples * 4;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(pcm_stereo_va, (uint64_t)(uint32_t)pcm_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(adpcm_va, (uint64_t)(uint32_t)adpcm_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, adpcm_va + (uint64_t)(uint32_t)adpcm_bytes);
  kwfex_gva_surf2d_cache_init(&dc, pcm_stereo_va + (uint64_t)(uint32_t)pcm_bytes);
  int32_t pred = 0, idx = 0;
  for (int32_t bi = 0; bi < adpcm_bytes; bi++) {
    uint64_t off = 0u;
    uint8_t byte_v = 0u;
    if (kwfex_gva_surf2d_cache_read(&sc, adpcm_va + (uint64_t)(uint32_t)bi, 1, &off) == 1) {
      byte_v = (uint8_t)kwfex_back_load_u8(off);
    } else if (gva_read_bytes_checked(adpcm_va + (uint64_t)(uint32_t)bi, &byte_v, 1) != 0) {
      return -KWFEX_GVA_ST_UNMAPPED;
    }
    for (int32_t ni = 0; ni < 2; ni++) {
      int32_t nib = ni == 0 ? (int32_t)(byte_v & 0x0fu) : (int32_t)((byte_v >> 4) & 0x0fu);
      int32_t step = (int32_t)ima_step_tbl[idx];
      int32_t diff = step >> 3;
      if (nib & 4) diff += step;
      if (nib & 2) diff += step >> 1;
      if (nib & 1) diff += step >> 2;
      if (nib & 8) pred -= diff; else pred += diff;
      if (pred > 32767) pred = 32767;
      if (pred < -32768) pred = -32768;
      idx += (int32_t)ima_idx_tbl[nib];
      if (idx < 0) idx = 0;
      if (idx > 88) idx = 88;
      int32_t sl = (pred * gain_l_q8) >> 8;
      int32_t sr = (pred * gain_r_q8) >> 8;
      if (sl > 32767) sl = 32767; if (sl < -32768) sl = -32768;
      if (sr > 32767) sr = 32767; if (sr < -32768) sr = -32768;
      int32_t si = (bi * 2 + ni) * 2;
      z3_adpcm_priv_pcm[si]     = (int16_t)sl;
      z3_adpcm_priv_pcm[si + 1] = (int16_t)sr;
    }
  }
  int32_t pos = 0;
  while (pos < pcm_bytes) {
    int32_t chunk = pcm_bytes - pos; if (chunk > 4096) chunk = 4096;
    uint64_t off = 0u;
    if (kwfex_gva_surf2d_cache_write(&dc, pcm_stereo_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      int32_t k = 0;
#ifdef __wasm_simd128__
      while (k + 16 <= chunk) {
        v128_t d = kwfex_back_load_v128(off + (uint64_t)(uint32_t)k);
        v128_t s = wasm_v128_load((const uint8_t *)z3_adpcm_priv_pcm + pos + k);
        kwfex_back_store_v128(off + (uint64_t)(uint32_t)k, wasm_i16x8_add_sat(d, s));
        k += 16;
      }
#endif
      while (k < chunk) {
        int32_t d = (int32_t)(int16_t)(uint16_t)kwfex_back_load_u16(off + (uint64_t)(uint32_t)k);
        int32_t s = (int32_t)z3_adpcm_priv_pcm[(pos + k) >> 1];
        int32_t sum = d + s;
        if (sum > 32767) sum = 32767; if (sum < -32768) sum = -32768;
        kwfex_back_store_u16(off + (uint64_t)(uint32_t)k, (uint32_t)(uint16_t)(int16_t)sum);
        k += 2;
      }
    } else {
      return -KWFEX_GVA_ST_UNMAPPED;
    }
    pos += chunk;
  }
  return KWFEX_GVA_ST_OK;
}

#ifdef __wasm_simd128__
static inline v128_t z3_cross_f32x4(v128_t a, v128_t b) {
  v128_t a_yzx = wasm_i32x4_shuffle(a, a, 1, 2, 0, 3);
  v128_t b_zxy = wasm_i32x4_shuffle(b, b, 2, 0, 1, 3);
  v128_t a_zxy = wasm_i32x4_shuffle(a, a, 2, 0, 1, 3);
  v128_t b_yzx = wasm_i32x4_shuffle(b, b, 1, 2, 0, 3);
  return wasm_f32x4_sub(wasm_f32x4_mul(a_yzx, b_zxy), wasm_f32x4_mul(a_zxy, b_yzx));
}
#endif

int32_t portable_quat_xform_batch_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t count,
    uint64_t xform_va, int32_t use_v128) {
  if (count < 0 || count > 65536) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint64_t bytes = (uint64_t)(uint32_t)count * 16u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(xform_va, 32u)) != 0) return pf;

  float xf[8];
  int32_t rc = gva_read_bytes_checked(xform_va, (uint8_t *)xf, 32);
  if (rc != 0) return rc;
  float qx = xf[0], qy = xf[1], qz = xf[2], qw = xf[3];
  float tx = xf[4], ty = xf[5], tz = xf[6];

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + bytes);
#ifdef __wasm_simd128__
  v128_t qv = wasm_f32x4_make(qx, qy, qz, 0.0f);
  v128_t tv = wasm_f32x4_make(tx, ty, tz, 0.0f);
  v128_t s_qw2 = wasm_f32x4_splat(2.0f * qw);
  v128_t s_two = wasm_f32x4_splat(2.0f);
#endif
  int32_t i = 0;
  while (i < count) {
    int32_t rem = count - i;
    int32_t ask = rem < 256 ? rem : 256;
    uint64_t so = 0u, d_off = 0u;
    int32_t sh = kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)i * 16u, ask * 16, &so);
    int32_t dh = kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)i * 16u, ask * 16, &d_off);
    if (sh == ask * 16 && dh == ask * 16) {
#ifdef __wasm_simd128__
      if (use_v128) {
        for (int32_t k = 0; k < ask; k++) {
          v128_t v = kwfex_back_load_v128(so + (uint64_t)(uint32_t)(k * 16));
          v128_t uv = z3_cross_f32x4(qv, v);
          v128_t uuv = z3_cross_f32x4(qv, uv);
          v128_t out = wasm_f32x4_add(v, wasm_f32x4_add(wasm_f32x4_mul(s_qw2, uv),
                                                        wasm_f32x4_add(wasm_f32x4_mul(s_two, uuv), tv)));
          kwfex_back_store_v128(d_off + (uint64_t)(uint32_t)(k * 16), out);
        }
      } else
#else
      (void)use_v128;
#endif
      {
        for (int32_t k = 0; k < ask; k++) {
          float v[4];
          kwfex_back_copy_b2p(v, so + (uint64_t)(uint32_t)(k * 16), 16);
          float uvx = qy * v[2] - qz * v[1], uvy = qz * v[0] - qx * v[2], uvz = qx * v[1] - qy * v[0];
          float uuvx = qy * uvz - qz * uvy, uuvy = qz * uvx - qx * uvz, uuvz = qx * uvy - qy * uvx;
          float o[4] = {
            v[0] + 2.0f * (qw * uvx + uuvx) + tx,
            v[1] + 2.0f * (qw * uvy + uuvy) + ty,
            v[2] + 2.0f * (qw * uvz + uuvz) + tz,
            v[3],
          };
          kwfex_back_copy_p2b(d_off + (uint64_t)(uint32_t)(k * 16), o, 16);
        }
      }
      i += ask;
    } else {
      return -KWFEX_GVA_ST_UNMAPPED;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_ZLIB_RFC1950_JPEG_FIR_LTO_CHECK:
 *   1. portable_zlib_rfc1950_inflate_verify_lto_guestva: Full RFC 1950 2-byte
 *      header check + raw DEFLATE inflate (BTYPE=00/01/10) into private scratch
 *      + streaming Adler-32 check against trailing BE32 checksum (rc=-8 on
 *      corrupt header/checksum, 0 bytes written on dst_va!).
 *   2. portable_jpeg_mcu_decode_lto_guestva: 64 x 16x16 MCU (4Y+Cb+Cr) dequant
 *      + orthonormal Q10 8x8 IDCT + BT.601 YCbCr 4:2:0 -> RGBA directly to
 *      GuestVA (0 B intermediate YUV staging).
 *   3. portable_fir16_limiter_v128_guestva: 16-tap f32x4 audio FIR filter +
 *      x/(1+|x|) soft-clip limiter (zero extract_lane/replace_lane).
 * ============================================================================ */
int32_t portable_zlib_rfc1950_inflate_verify_lto_guestva(
    uint64_t dst_va, int32_t dst_cap,
    uint64_t src_va, int32_t src_len,
    int32_t *out_written) {
  if (dst_cap < 0 || dst_cap > (int32_t)sizeof(z3_png_dec_rgba) || src_len < 0 || out_written == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) { *out_written = 0; return pf; }
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0)  { *out_written = 0; return pf; }
  if (src_len < 6) { *out_written = 0; return -8; }

  kwfex_gva_surf2d_cache_t meta_c;
  kwfex_gva_surf2d_cache_init(&meta_c, src_va + (uint64_t)(uint32_t)src_len);
  uint8_t hdr[2], trl[4];
  uint64_t off = 0u;
  if (kwfex_gva_surf2d_cache_read(&meta_c, src_va, 2, &off) == 2) {
    hdr[0] = (uint8_t)kwfex_back_load_u8(off);
    hdr[1] = (uint8_t)kwfex_back_load_u8(off + 1u);
  } else if (gva_read_bytes_checked(src_va, hdr, 2) != 0) {
    *out_written = 0; return -KWFEX_GVA_ST_UNMAPPED;
  }
  uint32_t cmf = hdr[0], flg = hdr[1];
  if ((cmf & 0x0fu) != 8u || (cmf >> 4) > 7u || (((cmf << 8) | flg) % 31u) != 0u || (flg & 0x20u) != 0u) {
    *out_written = 0; return -8;
  }
  uint64_t trl_va = src_va + (uint64_t)(uint32_t)(src_len - 4);
  if (kwfex_gva_surf2d_cache_read(&meta_c, trl_va, 4, &off) == 4) {
    kwfex_back_copy_b2p(trl, off, 4);
  } else if (gva_read_bytes_checked(trl_va, trl, 4) != 0) {
    *out_written = 0; return -KWFEX_GVA_ST_UNMAPPED;
  }
  uint32_t exp_adler = ((uint32_t)trl[0] << 24) | ((uint32_t)trl[1] << 16) | ((uint32_t)trl[2] << 8) | (uint32_t)trl[3];

  z3_inf_st_t s;
  s.dst_va = 0u; s.priv_dst = z3_png_dec_rgba; s.dst_cap = dst_cap; s.dpos = 0;
  s.src_va = src_va + 2u; s.src_len = src_len - 6; s.spos = 0;
  s.bitbuf = 0u; s.bitcnt = 0;
  int32_t written = 0;
  int32_t rc = z3_inf_run(&s, &written);
  if (rc != 0) { *out_written = 0; return -8; }

  uint32_t s1 = 1u, s2 = 0u;
  for (int32_t i = 0; i < written; i++) {
    s1 += z3_png_dec_rgba[i];
    if (s1 >= 65521u) s1 -= 65521u;
    s2 += s1;
    if (s2 >= 65521u) s2 -= 65521u;
  }
  uint32_t got_adler = (s2 << 16) | s1;
  if (got_adler != exp_adler) { *out_written = 0; return -8; }

  kwfex_gva_surf2d_cache_t dc;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)written);
  int32_t pos = 0;
  while (pos < written) {
    int32_t chunk = written - pos; if (chunk > 4096) chunk = 4096;
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      kwfex_back_copy_p2b(off, z3_png_dec_rgba + pos, chunk);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, z3_png_dec_rgba + pos, chunk)) != 0) {
      *out_written = 0; return rc;
    }
    pos += chunk;
  }
  *out_written = written;
  return KWFEX_GVA_ST_OK;
}

/* Orthonormal Q10 8x8 IDCT basis: round(alpha(u)*cos((2x+1)*u*pi/16)*1024), alpha(0)=sqrt(1/8), alpha(u>0)=0.5 */
static const int16_t z3_idct_q10[64] = {
   362,  362,  362,  362,  362,  362,  362,  362,
   502,  426,  284,  100, -100, -284, -426, -502,
   473,  196, -196, -473, -473, -196,  196,  473,
   426, -100, -502, -284,  284,  502,  100, -426,
   362, -362, -362,  362,  362, -362, -362,  362,
   284, -502,  100,  426, -426, -100,  502, -284,
   196, -473,  473, -196, -196,  473, -473,  196,
   100, -284,  426, -502,  502, -426,  284, -100
};

static inline int32_t z3_clamp_u8(int32_t v) {
  return v < 0 ? 0 : (v > 255 ? 255 : v);
}

static void z3_idct8x8_dequant(uint8_t *out, int32_t out_stride, const int16_t *qblk, const uint16_t *qt) {
  int32_t dq[64], tmp[64];
  for (int32_t i = 0; i < 64; i++) dq[i] = (int32_t)qblk[i] * (int32_t)qt[i];
  for (int32_t y = 0; y < 8; y++) {
    for (int32_t x = 0; x < 8; x++) {
      int32_t sum = 0;
      for (int32_t u = 0; u < 8; u++) sum += dq[y * 8 + u] * (int32_t)z3_idct_q10[u * 8 + x];
      tmp[y * 8 + x] = (sum + 512) >> 10;
    }
  }
  for (int32_t y = 0; y < 8; y++) {
    for (int32_t x = 0; x < 8; x++) {
      int32_t sum = 0;
      for (int32_t v = 0; v < 8; v++) sum += tmp[v * 8 + x] * (int32_t)z3_idct_q10[v * 8 + y];
      out[y * out_stride + x] = (uint8_t)z3_clamp_u8(((sum + 512) >> 10) + 128);
    }
  }
}

int32_t portable_jpeg_mcu_decode_lto_guestva(
    uint64_t dst_rgba_va, uint64_t mcus_va, uint64_t qt_va,
    int32_t mcu_w, int32_t mcu_h) {
  if (mcu_w <= 0 || mcu_h <= 0 || mcu_w > 16 || mcu_h > 16) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t img_w = mcu_w * 16, img_h = mcu_h * 16;
  uint64_t dst_bytes = (uint64_t)(uint32_t)img_w * (uint64_t)(uint32_t)img_h * 4u;
  uint64_t mcu_bytes = (uint64_t)(uint32_t)mcu_w * (uint64_t)(uint32_t)mcu_h * 768u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_rgba_va, dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(mcus_va, mcu_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(qt_va, 256u)) != 0) return pf;

  uint16_t qt[128];
  int32_t rc = gva_read_bytes_checked(qt_va, (uint8_t *)qt, 256);
  if (rc != 0) return rc;

  kwfex_gva_surf2d_cache_t mc, dc;
  kwfex_gva_surf2d_cache_init(&mc, mcus_va + mcu_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_rgba_va + dst_bytes);

  int16_t mcu_blk[384];
  uint8_t Y[256], CB[64], CR[64];
  uint32_t row_rgba[16];
  int32_t m_idx = 0;
  for (int32_t my = 0; my < mcu_h; my++) {
    for (int32_t mx = 0; mx < mcu_w; mx++, m_idx++) {
      uint64_t m_va = mcus_va + (uint64_t)(uint32_t)m_idx * 768u;
      uint64_t off = 0u;
      if (kwfex_gva_surf2d_cache_read(&mc, m_va, 768, &off) == 768) {
        kwfex_back_copy_b2p(mcu_blk, off, 768);
      } else if ((rc = gva_read_bytes_checked(m_va, (uint8_t *)mcu_blk, 768)) != 0) {
        return rc;
      }
      z3_idct8x8_dequant(Y + 0,       16, mcu_blk + 0,   qt);
      z3_idct8x8_dequant(Y + 8,       16, mcu_blk + 64,  qt);
      z3_idct8x8_dequant(Y + 128,     16, mcu_blk + 128, qt);
      z3_idct8x8_dequant(Y + 136,     16, mcu_blk + 192, qt);
      z3_idct8x8_dequant(CB,           8, mcu_blk + 256, qt + 64);
      z3_idct8x8_dequant(CR,           8, mcu_blk + 320, qt + 64);

      for (int32_t py = 0; py < 16; py++) {
        for (int32_t px = 0; px < 16; px++) {
          int32_t yy = (int32_t)Y[py * 16 + px];
          int32_t cb = (int32_t)CB[(py >> 1) * 8 + (px >> 1)] - 128;
          int32_t cr = (int32_t)CR[(py >> 1) * 8 + (px >> 1)] - 128;
          int32_t r = z3_clamp_u8(yy + ((359 * cr + 128) >> 8));
          int32_t g = z3_clamp_u8(yy - ((88 * cb + 183 * cr + 128) >> 8));
          int32_t b = z3_clamp_u8(yy + ((454 * cb + 128) >> 8));
          row_rgba[px] = (uint32_t)r | ((uint32_t)g << 8) | ((uint32_t)b << 16) | 0xff000000u;
        }
        uint64_t d_va = dst_rgba_va + ((uint64_t)(uint32_t)(my * 16 + py) * (uint64_t)(uint32_t)img_w + (uint64_t)(uint32_t)(mx * 16)) * 4u;
        if (kwfex_gva_surf2d_cache_write(&dc, d_va, 64, &off) == 64) {
          kwfex_back_copy_p2b(off, row_rgba, 64);
        } else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)row_rgba, 64)) != 0) {
          return rc;
        }
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

static float z3_fir_src_pad[4096 + 16];
static float z3_fir_dst_priv[4096];

int32_t portable_fir16_limiter_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t n_samples,
    uint64_t taps_va, int32_t use_v128) {
  if (n_samples < 0 || n_samples > 4096 || (n_samples & 3) != 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_samples == 0) return KWFEX_GVA_ST_OK;
  uint64_t bytes = (uint64_t)(uint32_t)n_samples * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(taps_va, 64u)) != 0) return pf;

  float taps[16];
  int32_t rc = gva_read_bytes_checked(taps_va, (uint8_t *)taps, 64);
  if (rc != 0) return rc;
  for (int32_t i = 0; i < 16; i++) z3_fir_src_pad[i] = 0.0f;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + bytes);
  uint64_t off = 0u;
  int32_t pos = 0;
  int32_t ibytes = (int32_t)bytes;
  while (pos < ibytes) {
    int32_t chunk = ibytes - pos; if (chunk > 4096) chunk = 4096;
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      kwfex_back_copy_b2p((uint8_t *)(z3_fir_src_pad + 16) + pos, off, chunk);
    } else if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)pos, (uint8_t *)(z3_fir_src_pad + 16) + pos, chunk)) != 0) {
      return rc;
    }
    pos += chunk;
  }

#ifdef __wasm_simd128__
  if (use_v128) {
    v128_t tv[16];
    for (int32_t t = 0; t < 16; t++) tv[t] = wasm_f32x4_splat(taps[t]);
    v128_t ones = wasm_f32x4_splat(1.0f);
    for (int32_t i = 0; i < n_samples; i += 4) {
      v128_t acc = wasm_f32x4_splat(0.0f);
      for (int32_t t = 0; t < 16; t++) {
        v128_t xv = wasm_v128_load(z3_fir_src_pad + 16 + i - t);
        acc = wasm_f32x4_add(acc, wasm_f32x4_mul(xv, tv[t]));
      }
      v128_t out = wasm_f32x4_div(acc, wasm_f32x4_add(ones, wasm_f32x4_abs(acc)));
      wasm_v128_store(z3_fir_dst_priv + i, out);
    }
  } else
#else
  (void)use_v128;
#endif
  {
    for (int32_t i = 0; i < n_samples; i++) {
      float acc = 0.0f;
      for (int32_t t = 0; t < 16; t++) acc += z3_fir_src_pad[16 + i - t] * taps[t];
      float av = acc < 0.0f ? -acc : acc;
      z3_fir_dst_priv[i] = acc / (1.0f + av);
    }
  }

  pos = 0;
  while (pos < ibytes) {
    int32_t chunk = ibytes - pos; if (chunk > 4096) chunk = 4096;
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      kwfex_back_copy_p2b(off, (const uint8_t *)z3_fir_dst_priv + pos, chunk);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, (const uint8_t *)z3_fir_dst_priv + pos, chunk)) != 0) {
      return rc;
    }
    pos += chunk;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_GZIP_TARGZ_LTO_AND_SUBWORD_SIMD_CHECK:
 *   1. portable_gzip_rfc1952_gunzip_lto_guestva: Full RFC 1952 gzip header
 *      (FEXTRA/FNAME/FCOMMENT/FHCRC) + raw DEFLATE inflate (BTYPE=00/01/10)
 *      into Wasm-private scratch + streaming IEEE CRC-32 & ISIZE verify vs
 *      8B trailer (rc=-8 on corrupt header/CRC/ISIZE, 0 bytes written on dst).
 *   2. portable_targz_sha256_manifest_lto_guestva: Zero-copy .tar.gz gunzip
 *      into private scratch -> POSIX ustar 512B header/checksum parser ->
 *      per-file z3_sha256 -> writes 40B manifest entries directly to GuestVA
 *      (0 B intermediate unpacked .tar GuestVA staging).
 * ============================================================================ */
static uint32_t z3_crc32_ieee_priv(const uint8_t *buf, int32_t len) {
  uint32_t crc = 0xffffffffu;
  for (int32_t i = 0; i < len; i++) {
    crc ^= (uint32_t)buf[i];
    for (int32_t b = 0; b < 8; b++) {
      crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
    }
  }
  return crc ^ 0xffffffffu;
}

static int32_t z3_meta_read_u8(kwfex_gva_surf2d_cache_t *mc, uint64_t va, uint8_t *out) {
  uint64_t off = 0u;
  if (kwfex_gva_surf2d_cache_read(mc, va, 1, &off) == 1) {
    *out = (uint8_t)kwfex_back_load_u8(off);
    return 0;
  }
  return gva_read_bytes_checked(va, out, 1);
}

static int32_t z3_gzip_gunzip_to_priv(
    uint8_t *priv_dst, int32_t dst_cap,
    uint64_t src_va, int32_t src_len,
    int32_t *out_written) {
  if (src_len < 18) { *out_written = 0; return -8; }
  kwfex_gva_surf2d_cache_t mc;
  kwfex_gva_surf2d_cache_init(&mc, src_va + (uint64_t)(uint32_t)src_len);
  uint8_t hdr[10], trl[8];
  uint64_t off = 0u;
  if (kwfex_gva_surf2d_cache_read(&mc, src_va, 10, &off) == 10) {
    kwfex_back_copy_b2p(hdr, off, 10);
  } else if (gva_read_bytes_checked(src_va, hdr, 10) != 0) {
    *out_written = 0; return -KWFEX_GVA_ST_UNMAPPED;
  }
  if (hdr[0] != 0x1fu || hdr[1] != 0x8bu || hdr[2] != 8u || (hdr[3] & 0xe0u) != 0u) {
    *out_written = 0; return -8;
  }
  uint32_t flg = hdr[3];
  int32_t pos = 10;
  int32_t limit = src_len - 8;
  if (flg & 0x04u) { /* FEXTRA */
    if (pos + 2 > limit) { *out_written = 0; return -8; }
    uint8_t b0 = 0, b1 = 0;
    if (z3_meta_read_u8(&mc, src_va + (uint64_t)pos, &b0) != 0 ||
        z3_meta_read_u8(&mc, src_va + (uint64_t)(pos + 1), &b1) != 0) {
      *out_written = 0; return -KWFEX_GVA_ST_UNMAPPED;
    }
    pos += 2 + (int32_t)((uint32_t)b0 | ((uint32_t)b1 << 8));
  }
  if (flg & 0x08u) { /* FNAME */
    uint8_t ch = 1;
    while (pos < limit && ch != 0) {
      if (z3_meta_read_u8(&mc, src_va + (uint64_t)pos++, &ch) != 0) { *out_written = 0; return -KWFEX_GVA_ST_UNMAPPED; }
    }
    if (ch != 0) { *out_written = 0; return -8; }
  }
  if (flg & 0x10u) { /* FCOMMENT */
    uint8_t ch = 1;
    while (pos < limit && ch != 0) {
      if (z3_meta_read_u8(&mc, src_va + (uint64_t)pos++, &ch) != 0) { *out_written = 0; return -KWFEX_GVA_ST_UNMAPPED; }
    }
    if (ch != 0) { *out_written = 0; return -8; }
  }
  if (flg & 0x02u) pos += 2; /* FHCRC */
  if (pos >= limit) { *out_written = 0; return -8; }

  uint64_t trl_va = src_va + (uint64_t)(uint32_t)limit;
  if (kwfex_gva_surf2d_cache_read(&mc, trl_va, 8, &off) == 8) {
    kwfex_back_copy_b2p(trl, off, 8);
  } else if (gva_read_bytes_checked(trl_va, trl, 8) != 0) {
    *out_written = 0; return -KWFEX_GVA_ST_UNMAPPED;
  }
  uint32_t exp_crc = load_le32_u8(trl);
  uint32_t exp_isize = load_le32_u8(trl + 4);

  z3_inf_st_t s;
  s.dst_va = 0u; s.priv_dst = priv_dst; s.dst_cap = dst_cap; s.dpos = 0;
  s.src_va = src_va + (uint64_t)(uint32_t)pos; s.src_len = limit - pos; s.spos = 0;
  s.bitbuf = 0u; s.bitcnt = 0;
  int32_t written = 0;
  if (z3_inf_run(&s, &written) != 0) { *out_written = 0; return -8; }
  if (z3_crc32_ieee_priv(priv_dst, written) != exp_crc || (uint32_t)written != exp_isize) {
    *out_written = 0; return -8;
  }
  *out_written = written;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_gzip_rfc1952_gunzip_lto_guestva(
    uint64_t dst_va, int32_t dst_cap,
    uint64_t src_va, int32_t src_len,
    int32_t *out_written) {
  if (dst_cap < 0 || dst_cap > (int32_t)sizeof(z3_png_dec_rgba) || src_len < 0 || out_written == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) { *out_written = 0; return pf; }
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0)  { *out_written = 0; return pf; }

  int32_t written = 0;
  int32_t rc = z3_gzip_gunzip_to_priv(z3_png_dec_rgba, dst_cap, src_va, src_len, &written);
  if (rc != 0) { *out_written = 0; return rc; }

  kwfex_gva_surf2d_cache_t dc;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)written);
  int32_t pos = 0;
  while (pos < written) {
    int32_t chunk = written - pos; if (chunk > 4096) chunk = 4096;
    uint64_t off = 0u;
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      kwfex_back_copy_p2b(off, z3_png_dec_rgba + pos, chunk);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, z3_png_dec_rgba + pos, chunk)) != 0) {
      *out_written = 0; return rc;
    }
    pos += chunk;
  }
  *out_written = written;
  return KWFEX_GVA_ST_OK;
}

static uint32_t z3_parse_octal(const uint8_t *p, int32_t n) {
  uint32_t v = 0u;
  for (int32_t i = 0; i < n; i++) {
    uint8_t c = p[i];
    if (c == 0u || c == (uint8_t)' ') {
      if (v > 0u) break;
      continue;
    }
    if (c < (uint8_t)'0' || c > (uint8_t)'7') return 0xffffffffu;
    v = (v << 3) | (uint32_t)(c - (uint8_t)'0');
  }
  return v;
}

int32_t portable_targz_sha256_manifest_lto_guestva(
    uint64_t manifest_va, int32_t max_entries,
    uint64_t gz_va, int32_t gz_len,
    int32_t *out_count) {
  if (max_entries <= 0 || max_entries > 128 || gz_len < 0 || out_count == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint64_t man_bytes = (uint64_t)(uint32_t)max_entries * 40u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(manifest_va, man_bytes)) != 0) { *out_count = 0; return pf; }
  if ((pf = kwfex_raw_preflight_read_span(gz_va, (uint64_t)(uint32_t)gz_len)) != 0) { *out_count = 0; return pf; }

  int32_t tar_len = 0;
  int32_t rc = z3_gzip_gunzip_to_priv(z3_png_dec_rgba, (int32_t)sizeof(z3_png_dec_rgba), gz_va, gz_len, &tar_len);
  if (rc != 0) { *out_count = 0; return rc; }

  kwfex_gva_surf2d_cache_t dc;
  kwfex_gva_surf2d_cache_init(&dc, manifest_va + man_bytes);
  int32_t pos = 0, count = 0;
  while (pos + 512 <= tar_len) {
    const uint8_t *hdr = z3_png_dec_rgba + pos;
    int32_t all_zero = 1;
    for (int32_t i = 0; i < 512; i++) { if (hdr[i] != 0u) { all_zero = 0; break; } }
    if (all_zero) break;
    uint32_t sum = 0u;
    for (int32_t i = 0; i < 512; i++) sum += (i >= 148 && i < 156) ? 32u : (uint32_t)hdr[i];
    uint32_t exp_sum = z3_parse_octal(hdr + 148, 8);
    if (exp_sum == 0xffffffffu || sum != exp_sum) { *out_count = count; return -8; }
    uint32_t fsize = z3_parse_octal(hdr + 124, 12);
    if (fsize == 0xffffffffu || (int32_t)fsize > tar_len - (pos + 512)) { *out_count = count; return -8; }
    uint8_t tf = hdr[156];
    if (tf == 0u || tf == (uint8_t)'0') {
      if (count >= max_entries) { *out_count = count; return -KWFEX_GVA_ST_OVERFLOW; }
      z3_sha256_ctx_t ctx;
      uint8_t entry[40];
      entry[0] = (uint8_t)fsize; entry[1] = (uint8_t)(fsize >> 8);
      entry[2] = (uint8_t)(fsize >> 16); entry[3] = (uint8_t)(fsize >> 24);
      entry[4] = 0u; entry[5] = 0u; entry[6] = 0u; entry[7] = 0u;
      z3_sha256_init(&ctx);
      z3_sha256_update_priv(&ctx, hdr + 512, fsize);
      z3_sha256_final(&ctx, entry + 8);
      uint64_t e_va = manifest_va + (uint64_t)(uint32_t)count * 40u;
      uint64_t off = 0u;
      if (kwfex_gva_surf2d_cache_write(&dc, e_va, 40, &off) == 40) {
        kwfex_back_copy_p2b(off, entry, 40);
      } else if ((rc = gva_write_bytes_checked(e_va, entry, 40)) != 0) {
        *out_count = count; return rc;
      }
      count++;
    }
    pos += 512 + (int32_t)((fsize + 511u) & ~511u);
  }
  *out_count = count;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_PERSISTENT_INVALIDATION_AND_FENCE_CHECK:
 *   Cross-instance shared-backing SPSC producer/consumer using checked
 *   kwfex_gva_atomic_* ops (lowered to real Wasm 0xfe atomics in shared mode)
 *   + __atomic_thread_fence(__ATOMIC_SEQ_CST).
 *   Ring header (16B): [0]=head(u32), [4]=tail(u32), [8]=reserved(u64).
 *   Slots: [16 + (idx & mask)*8] (u64 command).
 * ============================================================================ */
int32_t portable_spsc_produce_fence_guestva(
    uint64_t ring_va, uint32_t cap,
    uint64_t tx_va, int32_t count,
    uint32_t *out_pushed) {
  if ((ring_va & 7u) != 0u || (tx_va & 7u) != 0u) return -KWFEX_GVA_ST_OVERFLOW;
  if (cap < 2u || cap > 64u || (cap & (cap - 1u)) != 0u || count < 0 || out_pushed == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint64_t ring_bytes = 16u + (uint64_t)cap * 8u;
  int32_t pf = kwfex_raw_preflight_write_span(ring_va, ring_bytes);
  if (pf != 0) { *out_pushed = 0u; return pf; }
  if (count > 0) {
    pf = kwfex_raw_preflight_read_span(tx_va, (uint64_t)(uint32_t)count * 8u);
    if (pf != 0) { *out_pushed = 0u; return pf; }
  }
  uint32_t mask = cap - 1u, head = 0u, tail = 0u, pushed = 0u;
  int32_t rc;
  if ((rc = kwfex_gva_atomic_load_u32(ring_va + 0u, &head)) != 0 ||
      (rc = kwfex_gva_atomic_load_u32(ring_va + 4u, &tail)) != 0) {
    *out_pushed = 0u; return rc;
  }
  for (int32_t i = 0; i < count; i++) {
    if (head - tail >= cap) break;
    uint64_t cmd = 0u;
    if ((rc = kwfex_gva_atomic_load_u64(tx_va + (uint64_t)(uint32_t)i * 8u, &cmd)) != 0) {
      *out_pushed = pushed; return rc;
    }
    uint64_t slot_va = ring_va + 16u + (uint64_t)(head & mask) * 8u;
    if ((rc = kwfex_gva_atomic_store_u64(slot_va, cmd)) != 0) {
      *out_pushed = pushed; return rc;
    }
    head++;
    pushed++;
  }
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if ((rc = kwfex_gva_atomic_store_u32(ring_va + 0u, head)) != 0) {
    *out_pushed = pushed; return rc;
  }
  *out_pushed = pushed;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_spsc_consume_fence_guestva(
    uint64_t ring_va, uint32_t cap,
    uint64_t *out_checksum, uint32_t *out_popped) {
  if ((ring_va & 7u) != 0u) return -KWFEX_GVA_ST_OVERFLOW;
  if (cap < 2u || cap > 64u || (cap & (cap - 1u)) != 0u || out_checksum == 0 || out_popped == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint64_t ring_bytes = 16u + (uint64_t)cap * 8u;
  int32_t pf = kwfex_raw_preflight_write_span(ring_va, ring_bytes);
  if (pf != 0) { *out_checksum = 0u; *out_popped = 0u; return pf; }
  uint32_t mask = cap - 1u, head = 0u, tail = 0u, popped = 0u;
  uint64_t sum = 0u;
  int32_t rc;
  if ((rc = kwfex_gva_atomic_load_u32(ring_va + 0u, &head)) != 0 ||
      (rc = kwfex_gva_atomic_load_u32(ring_va + 4u, &tail)) != 0) {
    *out_checksum = 0u; *out_popped = 0u; return rc;
  }
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  while (tail != head) {
    uint64_t cmd = 0u;
    uint64_t slot_va = ring_va + 16u + (uint64_t)(tail & mask) * 8u;
    if ((rc = kwfex_gva_atomic_load_u64(slot_va, &cmd)) != 0) {
      *out_checksum = sum; *out_popped = popped; return rc;
    }
    sum += cmd;
    tail++;
    popped++;
  }
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if ((rc = kwfex_gva_atomic_store_u32(ring_va + 4u, tail)) != 0) {
    *out_checksum = sum; *out_popped = popped; return rc;
  }
  *out_checksum = sum;
  *out_popped = popped;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_IOVEC_LZ4_AUDIO_MIXER_LTO_CHECK:
 *   1. Scatter-gather iovec GuestVA DMA (kwfex_gva_iovec_t):
 *        - portable_iovec_scatter_copy_guestva (two-phase atomic preflight!)
 *        - portable_iovec_gather_crc32_guestva (zero-copy streaming CRC-32)
 *        - portable_iovec_scatter_resumable_guestva (per-segment cursor!)
 *   2. Zero-copy LZ4 block decompress + fused xxHash32 LTO:
 *        - portable_lz4_xxh32_lto_guestva (seed=0, 0 B intermediate staging!)
 *   3. SIMD f32x4 circular ring-buffer audio mixer + linear resampler:
 *        - portable_audio_ring_mixer_v128_guestva (4 stereo f32 voices,
 *          per-voice gain + [-1,1] clamp + 2-segment wrap split, 0 lane ops!)
 * ============================================================================ */
static int32_t z3_iovec_load_table(uint64_t iov_va, int32_t cnt, kwfex_gva_iovec_t *out) {
  if (cnt < 0 || cnt > 64) return -KWFEX_GVA_ST_OVERFLOW;
  if (cnt == 0) return KWFEX_GVA_ST_OK;
  uint64_t bytes = (uint64_t)(uint32_t)cnt * 16u;
  int32_t pf = kwfex_raw_preflight_read_span(iov_va, bytes);
  if (pf != 0) return pf;
  kwfex_gva_surf2d_cache_t ic;
  kwfex_gva_surf2d_cache_init(&ic, iov_va + bytes);
  for (int32_t i = 0; i < cnt; i++) {
    uint8_t b[16];
    uint64_t off = 0u;
    uint64_t va = iov_va + (uint64_t)(uint32_t)i * 16u;
    if (kwfex_gva_surf2d_cache_read(&ic, va, 16, &off) == 16) {
      kwfex_back_copy_b2p(b, off, 16);
    } else {
      int32_t rc = gva_read_bytes_checked(va, b, 16);
      if (rc != 0) return rc;
    }
    out[i].va = load_le64_u8(b + 0);
    out[i].len = load_le64_u8(b + 8);
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_iovec_scatter_copy_guestva(
    uint64_t dst_iov_va, int32_t dst_cnt,
    uint64_t src_va, uint64_t src_len,
    uint64_t *out_done) {
  if (out_done == 0 || dst_cnt < 0 || dst_cnt > 64) return -KWFEX_GVA_ST_OVERFLOW;
  *out_done = 0u;
  kwfex_gva_iovec_t iov[64];
  int32_t rc = z3_iovec_load_table(dst_iov_va, dst_cnt, iov);
  if (rc != 0) return rc;
  /* Phase 1: atomic upfront preflight across ALL write segments + source */
  if ((rc = kwfex_gva_iovec_preflight_write(iov, dst_cnt)) != 0) return rc;
  if ((rc = kwfex_raw_preflight_read_span(src_va, src_len)) != 0) return rc;
  uint64_t total = 0u;
  for (int32_t i = 0; i < dst_cnt; i++) {
    if (total + iov[i].len < total) return -KWFEX_GVA_ST_OVERFLOW;
    total += iov[i].len;
  }
  if (total < src_len) return -KWFEX_GVA_ST_OVERFLOW;
  /* Phase 2: scatter copy */
  kwfex_gva_surf2d_cache_t sc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + src_len);
  uint64_t spos = 0u;
  uint8_t tmp[1024];
  for (int32_t i = 0; i < dst_cnt && spos < src_len; i++) {
    uint64_t rem = iov[i].len;
    if (rem > src_len - spos) rem = src_len - spos;
    kwfex_gva_surf2d_cache_t dc;
    kwfex_gva_surf2d_cache_init(&dc, iov[i].va + rem);
    uint64_t dpos = 0u;
    while (dpos < rem) {
      int32_t chunk = (rem - dpos) < 1024u ? (int32_t)(rem - dpos) : 1024;
      uint64_t so = 0u, d_off = 0u;
      if (kwfex_gva_surf2d_cache_read(&sc, src_va + spos, chunk, &so) == chunk) {
        kwfex_back_copy_b2p(tmp, so, chunk);
      } else if ((rc = gva_read_bytes_checked(src_va + spos, tmp, chunk)) != 0) {
        *out_done = spos; return rc;
      }
      if (kwfex_gva_surf2d_cache_write(&dc, iov[i].va + dpos, chunk, &d_off) == chunk) {
        kwfex_back_copy_p2b(d_off, tmp, chunk);
      } else if ((rc = gva_write_bytes_checked(iov[i].va + dpos, tmp, chunk)) != 0) {
        *out_done = spos; return rc;
      }
      spos += (uint64_t)(uint32_t)chunk;
      dpos += (uint64_t)(uint32_t)chunk;
    }
  }
  *out_done = spos;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_iovec_scatter_resumable_guestva(
    uint64_t dst_iov_va, int32_t dst_cnt,
    uint64_t src_va, uint64_t src_len,
    int32_t start_idx, int32_t *out_done_idx) {
  if (out_done_idx == 0 || dst_cnt < 0 || dst_cnt > 64 || start_idx < 0 || start_idx > dst_cnt) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  kwfex_gva_iovec_t iov[64];
  int32_t rc = z3_iovec_load_table(dst_iov_va, dst_cnt, iov);
  if (rc != 0) { *out_done_idx = start_idx; return rc; }
  if ((rc = kwfex_raw_preflight_read_span(src_va, src_len)) != 0) { *out_done_idx = start_idx; return rc; }
  uint64_t spos = 0u;
  for (int32_t i = 0; i < start_idx; i++) {
    if (spos + iov[i].len < spos) { *out_done_idx = start_idx; return -KWFEX_GVA_ST_OVERFLOW; }
    spos += iov[i].len;
  }
  kwfex_gva_surf2d_cache_t sc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + src_len);
  uint8_t tmp[1024];
  for (int32_t i = start_idx; i < dst_cnt; i++) {
    uint64_t rem = (spos < src_len) ? (src_len - spos) : 0u;
    if (rem > iov[i].len) rem = iov[i].len;
    if ((rc = kwfex_raw_preflight_write_span(iov[i].va, iov[i].len)) != 0) {
      *out_done_idx = i; return rc;
    }
    kwfex_gva_surf2d_cache_t dc;
    kwfex_gva_surf2d_cache_init(&dc, iov[i].va + rem);
    uint64_t dpos = 0u;
    while (dpos < rem) {
      int32_t chunk = (rem - dpos) < 1024u ? (int32_t)(rem - dpos) : 1024;
      uint64_t so = 0u, d_off = 0u;
      if (kwfex_gva_surf2d_cache_read(&sc, src_va + spos, chunk, &so) == chunk) {
        kwfex_back_copy_b2p(tmp, so, chunk);
      } else if ((rc = gva_read_bytes_checked(src_va + spos, tmp, chunk)) != 0) {
        *out_done_idx = i; return rc;
      }
      if (kwfex_gva_surf2d_cache_write(&dc, iov[i].va + dpos, chunk, &d_off) == chunk) {
        kwfex_back_copy_p2b(d_off, tmp, chunk);
      } else if ((rc = gva_write_bytes_checked(iov[i].va + dpos, tmp, chunk)) != 0) {
        *out_done_idx = i; return rc;
      }
      spos += (uint64_t)(uint32_t)chunk;
      dpos += (uint64_t)(uint32_t)chunk;
    }
  }
  *out_done_idx = dst_cnt;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_iovec_gather_crc32_guestva(
    uint64_t src_iov_va, int32_t src_cnt,
    uint32_t *out_crc, uint64_t *out_total) {
  if (out_crc == 0 || out_total == 0 || src_cnt < 0 || src_cnt > 64) return -KWFEX_GVA_ST_OVERFLOW;
  kwfex_gva_iovec_t iov[64];
  int32_t rc = z3_iovec_load_table(src_iov_va, src_cnt, iov);
  if (rc != 0) return rc;
  if ((rc = kwfex_gva_iovec_preflight_read(iov, src_cnt)) != 0) return rc;
  uint32_t crc = 0xffffffffu;
  uint64_t total = 0u;
  for (int32_t i = 0; i < src_cnt; i++) {
    kwfex_gva_surf2d_cache_t sc;
    kwfex_gva_surf2d_cache_init(&sc, iov[i].va + iov[i].len);
    uint64_t pos = 0u;
    while (pos < iov[i].len) {
      int32_t chunk = (iov[i].len - pos) < 4096u ? (int32_t)(iov[i].len - pos) : 4096;
      uint64_t off = 0u;
      if (kwfex_gva_surf2d_cache_read(&sc, iov[i].va + pos, chunk, &off) == chunk) {
        for (int32_t k = 0; k < chunk; k++) {
          crc ^= kwfex_back_load_u8(off + (uint64_t)(uint32_t)k);
          for (int32_t b = 0; b < 8; b++) crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
        }
      } else {
        uint8_t b1 = 0u;
        if ((rc = gva_read_bytes_checked(iov[i].va + pos, &b1, 1)) != 0) return rc;
        crc ^= (uint32_t)b1;
        for (int32_t b = 0; b < 8; b++) crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
        pos += 1u;
        continue;
      }
      pos += (uint64_t)(uint32_t)chunk;
    }
    total += iov[i].len;
  }
  *out_crc = crc ^ 0xffffffffu;
  *out_total = total;
  return KWFEX_GVA_ST_OK;
}

/* Streaming xxHash32 (seed = 0) */
static inline uint32_t z3_rotl32(uint32_t x, int32_t r) {
  return (x << r) | (x >> (32 - r));
}
static inline uint32_t z3_xxh32_round(uint32_t acc, uint32_t inp) {
  acc += inp * 0x85ebca77u;
  acc = z3_rotl32(acc, 13);
  return acc * 0x9e3779b1u;
}
typedef struct {
  uint32_t v1, v2, v3, v4;
  uint32_t total;
  uint8_t  mem[16];
  uint32_t mlen;
} z3_xxh32_t;

static void z3_xxh32_init(z3_xxh32_t *st) {
  st->v1 = 0x9e3779b1u + 0x85ebca77u;
  st->v2 = 0x85ebca77u;
  st->v3 = 0u;
  st->v4 = 0u - 0x9e3779b1u;
  st->total = 0u;
  st->mlen = 0u;
}
static inline void z3_xxh32_push_u8(z3_xxh32_t *st, uint8_t b) {
  st->mem[st->mlen++] = b;
  st->total++;
  if (st->mlen == 16u) {
    st->v1 = z3_xxh32_round(st->v1, load_le32_u8(st->mem + 0));
    st->v2 = z3_xxh32_round(st->v2, load_le32_u8(st->mem + 4));
    st->v3 = z3_xxh32_round(st->v3, load_le32_u8(st->mem + 8));
    st->v4 = z3_xxh32_round(st->v4, load_le32_u8(st->mem + 12));
    st->mlen = 0u;
  }
}
static uint32_t z3_xxh32_final(const z3_xxh32_t *st) {
  uint32_t h = (st->total >= 16u)
      ? (z3_rotl32(st->v1, 1) + z3_rotl32(st->v2, 7) + z3_rotl32(st->v3, 12) + z3_rotl32(st->v4, 18))
      : 0x165667b1u;
  h += st->total;
  uint32_t i = 0u;
  while (i + 4u <= st->mlen) {
    h += load_le32_u8(st->mem + i) * 0xc2b2ae3du;
    h = z3_rotl32(h, 17) * 0x27d4eb2fu;
    i += 4u;
  }
  while (i < st->mlen) {
    h += (uint32_t)st->mem[i] * 0x165667b1u;
    h = z3_rotl32(h, 11) * 0x9e3779b1u;
    i++;
  }
  h ^= h >> 15; h *= 0x85ebca77u;
  h ^= h >> 13; h *= 0xc2b2ae3du;
  h ^= h >> 16;
  return h;
}

int32_t portable_lz4_xxh32_lto_guestva(
    uint64_t dst_va, int32_t dst_cap,
    uint64_t src_va, int32_t src_len,
    int32_t *out_written, uint32_t *out_xxh32) {
  if (dst_cap < 0 || src_len < 0 || out_written == 0 || out_xxh32 == 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) {
    *out_written = 0; *out_xxh32 = 0u; return pf;
  }
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) {
    *out_written = 0; *out_xxh32 = 0u; return pf;
  }
  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)(uint32_t)src_len);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)dst_cap);
  z3_xxh32_t xh;
  z3_xxh32_init(&xh);
  int32_t sp = 0, dp = 0;
  uint64_t off = 0u;
  while (sp < src_len) {
    uint8_t tok = 0u;
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)sp, 1, &off) == 1) {
      tok = (uint8_t)kwfex_back_load_u8(off);
    } else if (gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)sp, &tok, 1) != 0) {
      *out_written = dp; return -KWFEX_GVA_ST_UNMAPPED;
    }
    sp++;
    int32_t lit_len = (int32_t)(tok >> 4);
    if (lit_len == 15) {
      uint8_t b = 255u;
      while (b == 255u) {
        if (sp >= src_len) { *out_written = dp; return -KWFEX_GVA_ST_OVERFLOW; }
        if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)sp, 1, &off) == 1) {
          b = (uint8_t)kwfex_back_load_u8(off);
        } else if (gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)sp, &b, 1) != 0) {
          *out_written = dp; return -KWFEX_GVA_ST_UNMAPPED;
        }
        sp++;
        lit_len += (int32_t)b;
      }
    }
    if (lit_len > src_len - sp || lit_len > dst_cap - dp) { *out_written = dp; return -KWFEX_GVA_ST_OVERFLOW; }
    for (int32_t k = 0; k < lit_len; k++) {
      uint8_t bv = 0u;
      if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)sp, 1, &off) == 1) {
        bv = (uint8_t)kwfex_back_load_u8(off);
      } else if (gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)sp, &bv, 1) != 0) {
        *out_written = dp; return -KWFEX_GVA_ST_UNMAPPED;
      }
      if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)dp, 1, &off) == 1) {
        kwfex_back_store_u8(off, bv);
      } else if (gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)dp, &bv, 1) != 0) {
        *out_written = dp; return -KWFEX_GVA_ST_UNMAPPED;
      }
      z3_xxh32_push_u8(&xh, bv);
      sp++; dp++;
    }
    if (sp >= src_len) break;
    if (sp + 2 > src_len) { *out_written = dp; return -KWFEX_GVA_ST_OVERFLOW; }
    uint8_t o0 = 0u, o1 = 0u;
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)sp, 1, &off) == 1) o0 = (uint8_t)kwfex_back_load_u8(off);
    else if (gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)sp, &o0, 1) != 0) { *out_written = dp; return -KWFEX_GVA_ST_UNMAPPED; }
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)(sp + 1), 1, &off) == 1) o1 = (uint8_t)kwfex_back_load_u8(off);
    else if (gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)(sp + 1), &o1, 1) != 0) { *out_written = dp; return -KWFEX_GVA_ST_UNMAPPED; }
    sp += 2;
    int32_t dist = (int32_t)((uint32_t)o0 | ((uint32_t)o1 << 8));
    if (dist == 0 || dist > dp) { *out_written = dp; return -KWFEX_GVA_ST_OVERFLOW; }
    int32_t mlen = (int32_t)(tok & 15u) + 4;
    if ((tok & 15u) == 15u) {
      uint8_t b = 255u;
      while (b == 255u) {
        if (sp >= src_len) { *out_written = dp; return -KWFEX_GVA_ST_OVERFLOW; }
        if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)sp, 1, &off) == 1) b = (uint8_t)kwfex_back_load_u8(off);
        else if (gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)sp, &b, 1) != 0) { *out_written = dp; return -KWFEX_GVA_ST_UNMAPPED; }
        sp++;
        mlen += (int32_t)b;
      }
    }
    if (mlen > dst_cap - dp) { *out_written = dp; return -KWFEX_GVA_ST_OVERFLOW; }
    for (int32_t k = 0; k < mlen; k++) {
      uint64_t mva = dst_va + (uint64_t)(uint32_t)(dp - dist);
      uint8_t bv = 0u;
      if (mva >= dc.base_va && mva < dc.end_va) {
        bv = (uint8_t)kwfex_back_load_u8(dc.back_off + (mva - dc.base_va));
      } else if (gva_read_bytes_checked(mva, &bv, 1) != 0) {
        *out_written = dp; return -KWFEX_GVA_ST_UNMAPPED;
      }
      if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)dp, 1, &off) == 1) {
        kwfex_back_store_u8(off, bv);
      } else if (gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)dp, &bv, 1) != 0) {
        *out_written = dp; return -KWFEX_GVA_ST_UNMAPPED;
      }
      z3_xxh32_push_u8(&xh, bv);
      dp++;
    }
  }
  *out_written = dp;
  *out_xxh32 = z3_xxh32_final(&xh);
  return KWFEX_GVA_ST_OK;
}

/* 4-voice stereo f32 circular ring-buffer audio mixer + linear resampler (zero lane ops!) */
static float z3_mix_priv[4096 * 2];

int32_t portable_audio_ring_mixer_v128_guestva(
    uint64_t ring_va, int32_t ring_frames, int32_t write_frame,
    int32_t out_frames, uint64_t cfg_va, int32_t in_frames) {
  if (ring_frames <= 0 || out_frames < 0 || out_frames > 4096 || (out_frames & 1) != 0 ||
      write_frame < 0 || write_frame >= ring_frames || out_frames > ring_frames || in_frames < 2) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (out_frames == 0) return KWFEX_GVA_ST_OK;
  /* Upfront atomic preflight on BOTH circular wrap segments + cfg table (64 B) */
  int32_t seg1 = ring_frames - write_frame;
  if (seg1 > out_frames) seg1 = out_frames;
  int32_t seg2 = out_frames - seg1;
  int32_t pf;
  uint64_t seg1_va = ring_va + (uint64_t)(uint32_t)write_frame * 8u;
  if ((pf = kwfex_raw_preflight_write_span(seg1_va, (uint64_t)(uint32_t)seg1 * 8u)) != 0) return pf;
  if (seg2 > 0) {
    if ((pf = kwfex_raw_preflight_write_span(ring_va, (uint64_t)(uint32_t)seg2 * 8u)) != 0) return pf;
  }
  if ((pf = kwfex_raw_preflight_read_span(cfg_va, 64u)) != 0) return pf;

  /* cfg layout (64 B): 4 voices x { uint64_t va; float gain; uint32_t step_q16; } */
  uint64_t v_va[4];
  float v_gain[4];
  uint32_t v_step[4];
  uint8_t cfgb[64];
  int32_t rc = gva_read_bytes_checked(cfg_va, cfgb, 64);
  if (rc != 0) return rc;
  uint64_t in_bytes = (uint64_t)(uint32_t)in_frames * 8u;
  for (int32_t v = 0; v < 4; v++) {
    v_va[v] = load_le64_u8(cfgb + v * 16);
    uint32_t gb = load_le32_u8(cfgb + v * 16 + 8);
    __builtin_memcpy(&v_gain[v], &gb, 4);
    v_step[v] = load_le32_u8(cfgb + v * 16 + 12);
    if ((pf = kwfex_raw_preflight_read_span(v_va[v], in_bytes)) != 0) return pf;
  }

  for (int32_t i = 0; i < out_frames * 2; i++) z3_mix_priv[i] = 0.0f;
  kwfex_gva_surf2d_cache_t vc;
  for (int32_t v = 0; v < 4; v++) {
    kwfex_gva_surf2d_cache_init(&vc, v_va[v] + in_bytes);
    uint32_t pos_q16 = 0u;
    float g = v_gain[v];
    uint32_t max_idx = (uint32_t)(in_frames - 2);
    for (int32_t f = 0; f < out_frames; f++) {
      uint32_t i0 = pos_q16 >> 16;
      if (i0 > max_idx) i0 = max_idx;
      float frac = (float)(pos_q16 & 0xffffu) * (1.0f / 65536.0f);
      float s0[2], s1[2];
      uint64_t off = 0u;
      uint64_t fva = v_va[v] + (uint64_t)i0 * 8u;
      if (kwfex_gva_surf2d_cache_read(&vc, fva, 16, &off) == 16) {
        kwfex_back_copy_b2p(s0, off, 8);
        kwfex_back_copy_b2p(s1, off + 8u, 8);
      } else if ((rc = gva_read_bytes_checked(fva, (uint8_t *)s0, 8)) != 0 ||
                 (rc = gva_read_bytes_checked(fva + 8u, (uint8_t *)s1, 8)) != 0) {
        return rc;
      }
      z3_mix_priv[f * 2 + 0] += (s0[0] + (s1[0] - s0[0]) * frac) * g;
      z3_mix_priv[f * 2 + 1] += (s0[1] + (s1[1] - s0[1]) * frac) * g;
      pos_q16 += v_step[v];
    }
  }
#ifdef __wasm_simd128__
  v128_t vmin = wasm_f32x4_splat(-1.0f);
  v128_t vmax = wasm_f32x4_splat(1.0f);
  for (int32_t i = 0; i < out_frames * 2; i += 4) {
    v128_t x = wasm_v128_load(z3_mix_priv + i);
    wasm_v128_store(z3_mix_priv + i, wasm_f32x4_min(wasm_f32x4_max(x, vmin), vmax));
  }
#else
  for (int32_t i = 0; i < out_frames * 2; i++) {
    if (z3_mix_priv[i] < -1.0f) z3_mix_priv[i] = -1.0f;
    if (z3_mix_priv[i] > 1.0f) z3_mix_priv[i] = 1.0f;
  }
#endif
  /* Write 2-segment wrapped ring output via page_slice_write_span */
  kwfex_gva_surf2d_cache_t rc1;
  kwfex_gva_surf2d_cache_init(&rc1, seg1_va + (uint64_t)(uint32_t)seg1 * 8u);
  uint64_t off = 0u;
  int32_t b1 = seg1 * 8;
  if (kwfex_gva_surf2d_cache_write(&rc1, seg1_va, b1, &off) == b1) {
    kwfex_back_copy_p2b(off, z3_mix_priv, b1);
  } else if ((rc = gva_write_bytes_checked(seg1_va, (const uint8_t *)z3_mix_priv, b1)) != 0) {
    return rc;
  }
  if (seg2 > 0) {
    kwfex_gva_surf2d_cache_t rc2;
    int32_t b2 = seg2 * 8;
    kwfex_gva_surf2d_cache_init(&rc2, ring_va + (uint64_t)(uint32_t)b2);
    if (kwfex_gva_surf2d_cache_write(&rc2, ring_va, b2, &off) == b2) {
      kwfex_back_copy_p2b(off, (const uint8_t *)z3_mix_priv + b1, b2);
    } else if ((rc = gva_write_bytes_checked(ring_va, (const uint8_t *)z3_mix_priv + b1, b2)) != 0) {
      return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_DXT1_SKINNING_SQLITE_CRC32C_LTO_CHECK:
 *   1. portable_dxt1_decode_rgba_guestva: Direct-on-GuestVA BC1/DXT1 decoder
 *      (both c0>c1 4-color opaque and c0<=c1 3-color+alpha modes, arbitrary
 *      dst_stride, 0 B staging).
 *   2. portable_skin_vertices_v128_guestva: 1,024-vertex 4-bone skeletal
 *      skinning in pure f32x4 SIMD (0 extract_lane/replace_lane).
 *   3. portable_dbpage_crc32c_varint_search_guestva: 16 KiB SQLite/RocksDB
 *      page Castagnoli CRC32C (0x82F63B78) + zero-copy varint64 binary search.
 * ============================================================================ */
static void z3_rgb565_to_rgb8(uint32_t c, uint32_t *r, uint32_t *g, uint32_t *b) {
  uint32_t r5 = (c >> 11) & 0x1fu, g6 = (c >> 5) & 0x3fu, b5 = c & 0x1fu;
  *r = (r5 << 3) | (r5 >> 2);
  *g = (g6 << 2) | (g6 >> 4);
  *b = (b5 << 3) | (b5 >> 2);
}

int32_t portable_dxt1_decode_rgba_guestva(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t tex_w, int32_t tex_h) {
  if (tex_w <= 0 || tex_h <= 0 || (tex_w & 3) != 0 || (tex_h & 3) != 0 ||
      tex_w > 1024 || tex_h > 1024 || dst_stride < tex_w * 4) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t bw = tex_w >> 2, bh = tex_h >> 2;
  uint64_t src_bytes = (uint64_t)(uint32_t)bw * (uint64_t)(uint32_t)bh * 8u;
  int32_t rb = tex_w * 4;
  int32_t pf = kwfex_raw_preflight_read_span(src_va, src_bytes);
  if (pf != 0) return pf;
  for (int32_t y = 0; y < tex_h; y++) {
    pf = kwfex_raw_preflight_write_span(dst_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dst_stride, (uint64_t)(uint32_t)rb);
    if (pf != 0) return pf;
  }
  uint64_t dst_end = dst_va + (uint64_t)(uint32_t)(tex_h - 1) * (uint64_t)(uint32_t)dst_stride + (uint64_t)(uint32_t)rb;
  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + src_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_end);

  uint32_t b_idx = 0u;
  for (int32_t by = 0; by < bh; by++) {
    for (int32_t bx = 0; bx < bw; bx++, b_idx++) {
      uint8_t blk[8];
      uint64_t s_va = src_va + (uint64_t)b_idx * 8u, off = 0u;
      if (kwfex_gva_surf2d_cache_read(&sc, s_va, 8, &off) == 8) {
        kwfex_back_copy_b2p(blk, off, 8);
      } else {
        int32_t rc = gva_read_bytes_checked(s_va, blk, 8);
        if (rc != 0) return rc;
      }
      uint32_t c0 = (uint32_t)blk[0] | ((uint32_t)blk[1] << 8);
      uint32_t c1 = (uint32_t)blk[2] | ((uint32_t)blk[3] << 8);
      uint32_t bits = load_le32_u8(blk + 4);
      uint32_t r0, g0, b0, r1, g1, b1;
      z3_rgb565_to_rgb8(c0, &r0, &g0, &b0);
      z3_rgb565_to_rgb8(c1, &r1, &g1, &b1);
      uint32_t pal[4];
      pal[0] = r0 | (g0 << 8) | (b0 << 16) | 0xff000000u;
      pal[1] = r1 | (g1 << 8) | (b1 << 16) | 0xff000000u;
      if (c0 > c1) {
        pal[2] = ((2u * r0 + r1) / 3u) | (((2u * g0 + g1) / 3u) << 8) | (((2u * b0 + b1) / 3u) << 16) | 0xff000000u;
        pal[3] = ((r0 + 2u * r1) / 3u) | (((g0 + 2u * g1) / 3u) << 8) | (((b0 + 2u * b1) / 3u) << 16) | 0xff000000u;
      } else {
        pal[2] = ((r0 + r1) >> 1) | (((g0 + g1) >> 1) << 8) | (((b0 + b1) >> 1) << 16) | 0xff000000u;
        pal[3] = 0u;
      }
      for (int32_t py = 0; py < 4; py++) {
        uint32_t row4[4];
        for (int32_t px = 0; px < 4; px++) row4[px] = pal[(bits >> ((py * 4 + px) * 2)) & 3u];
        uint64_t d_va = dst_va + (uint64_t)(uint32_t)(by * 4 + py) * (uint64_t)(uint32_t)dst_stride + (uint64_t)(uint32_t)(bx * 16);
        if (kwfex_gva_surf2d_cache_write(&dc, d_va, 16, &off) == 16) {
          kwfex_back_copy_p2b(off, row4, 16);
        } else {
          int32_t rc = gva_write_bytes_checked(d_va, (const uint8_t *)row4, 16);
          if (rc != 0) return rc;
        }
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

static float z3_skin_bones[64 * 16]; /* max 64 bones x 16 floats */

int32_t portable_skin_vertices_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t vcount,
    uint64_t bones_va, int32_t bone_count, int32_t use_v128) {
  if (vcount < 0 || vcount > 8192 || bone_count <= 0 || bone_count > 64) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (vcount == 0) return KWFEX_GVA_ST_OK;
  uint64_t dst_bytes = (uint64_t)(uint32_t)vcount * 32u;
  uint64_t src_bytes = (uint64_t)(uint32_t)vcount * 64u;
  uint64_t bone_bytes = (uint64_t)(uint32_t)bone_count * 64u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, src_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(bones_va, bone_bytes)) != 0) return pf;

  int32_t rc = gva_read_bytes_checked(bones_va, (uint8_t *)z3_skin_bones, (int32_t)bone_bytes);
  if (rc != 0) return rc;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + src_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + dst_bytes);
  uint32_t bc_u = (uint32_t)bone_count;

  for (int32_t i = 0; i < vcount; i++) {
    uint64_t s_va = src_va + (uint64_t)(uint32_t)i * 64u;
    uint64_t d_va = dst_va + (uint64_t)(uint32_t)i * 32u;
    uint64_t so = 0u, d_off = 0u;
    _Alignas(16) uint8_t vb[64];
    if (kwfex_gva_surf2d_cache_read(&sc, s_va, 64, &so) == 64) {
      kwfex_back_copy_b2p(vb, so, 64);
    } else if ((rc = gva_read_bytes_checked(s_va, vb, 64)) != 0) {
      return rc;
    }
    const float *pos = (const float *)(vb + 0);
    const float *nrm = (const float *)(vb + 16);
    const float *wgt = (const float *)(vb + 32);
    const uint32_t *bix = (const uint32_t *)(vb + 48);
    _Alignas(16) float out[8];
#ifdef __wasm_simd128__
    if (use_v128) {
      v128_t vp = wasm_v128_load(pos);
      v128_t vn = wasm_v128_load(nrm);
      v128_t p_x = wasm_i32x4_shuffle(vp, vp, 0, 0, 0, 0);
      v128_t p_y = wasm_i32x4_shuffle(vp, vp, 1, 1, 1, 1);
      v128_t p_z = wasm_i32x4_shuffle(vp, vp, 2, 2, 2, 2);
      v128_t p_w = wasm_i32x4_shuffle(vp, vp, 3, 3, 3, 3);
      v128_t n_x = wasm_i32x4_shuffle(vn, vn, 0, 0, 0, 0);
      v128_t n_y = wasm_i32x4_shuffle(vn, vn, 1, 1, 1, 1);
      v128_t n_z = wasm_i32x4_shuffle(vn, vn, 2, 2, 2, 2);
      v128_t ap = wasm_f32x4_splat(0.0f);
      v128_t an = wasm_f32x4_splat(0.0f);
      for (int32_t k = 0; k < 4; k++) {
        uint32_t bi = bix[k] < bc_u ? bix[k] : 0u;
        const float *m = z3_skin_bones + bi * 16u;
        v128_t c0 = wasm_v128_load(m + 0);
        v128_t c1 = wasm_v128_load(m + 4);
        v128_t c2 = wasm_v128_load(m + 8);
        v128_t c3 = wasm_v128_load(m + 12);
        v128_t wk = wasm_f32x4_splat(wgt[k]);
        v128_t tp = wasm_f32x4_add(wasm_f32x4_add(wasm_f32x4_mul(c0, p_x), wasm_f32x4_mul(c1, p_y)),
                                   wasm_f32x4_add(wasm_f32x4_mul(c2, p_z), wasm_f32x4_mul(c3, p_w)));
        v128_t tn = wasm_f32x4_add(wasm_f32x4_add(wasm_f32x4_mul(c0, n_x), wasm_f32x4_mul(c1, n_y)),
                                   wasm_f32x4_mul(c2, n_z));
        ap = wasm_f32x4_add(ap, wasm_f32x4_mul(tp, wk));
        an = wasm_f32x4_add(an, wasm_f32x4_mul(tn, wk));
      }
      wasm_v128_store(out + 0, ap);
      wasm_v128_store(out + 4, an);
    } else
#else
    (void)use_v128;
#endif
    {
      for (int32_t c = 0; c < 8; c++) out[c] = 0.0f;
      for (int32_t k = 0; k < 4; k++) {
        uint32_t bi = bix[k] < bc_u ? bix[k] : 0u;
        const float *m = z3_skin_bones + bi * 16u;
        float w = wgt[k];
        for (int32_t r = 0; r < 4; r++) {
          float tp = m[0 + r] * pos[0] + m[4 + r] * pos[1] + m[8 + r] * pos[2] + m[12 + r] * pos[3];
          float tn = m[0 + r] * nrm[0] + m[4 + r] * nrm[1] + m[8 + r] * nrm[2];
          out[r] += tp * w;
          out[4 + r] += tn * w;
        }
      }
    }
    if (kwfex_gva_surf2d_cache_write(&dc, d_va, 32, &d_off) == 32) {
      kwfex_back_copy_p2b(d_off, out, 32);
    } else if ((rc = gva_write_bytes_checked(d_va, (const uint8_t *)out, 32)) != 0) {
      return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

static uint32_t z3_db_read_varint64(const kwfex_gva_surf2d_cache_t *pc, uint64_t page_va,
                                    uint32_t off, uint32_t page_bytes, uint64_t *out_val, uint32_t *out_next) {
  uint64_t v = 0u;
  uint32_t shift = 0u;
  for (int32_t step = 0; step < 10; step++) {
    if (off >= page_bytes) return 0u;
    uint64_t va = page_va + off;
    uint8_t b = 0u;
    if (va >= pc->base_va && va < pc->end_va) {
      b = (uint8_t)kwfex_back_load_u8(pc->back_off + (va - pc->base_va));
    } else if (gva_read_bytes_checked(va, &b, 1) != 0) {
      return 0u;
    }
    off++;
    v |= (uint64_t)(b & 0x7fu) << shift;
    if ((b & 0x80u) == 0u) {
      *out_val = v;
      *out_next = off;
      return 1u;
    }
    shift += 7u;
  }
  return 0u;
}

int32_t portable_dbpage_crc32c_varint_search_guestva(
    uint64_t page_va, int32_t page_bytes,
    uint64_t keys_va, int32_t key_count,
    uint64_t out_vals_va, uint32_t *out_crc32c, int32_t *out_hits) {
  if (page_bytes < 16 || page_bytes > 65536 || key_count < 0 ||
      out_crc32c == 0 || out_hits == 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint64_t kbytes = (uint64_t)(uint32_t)key_count * 8u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_read_span(page_va, (uint64_t)(uint32_t)page_bytes)) != 0) return pf;
  if (key_count > 0) {
    if ((pf = kwfex_raw_preflight_read_span(keys_va, kbytes)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_write_span(out_vals_va, kbytes)) != 0) return pf;
  }
  kwfex_gva_surf2d_cache_t pc;
  kwfex_gva_surf2d_cache_init(&pc, page_va + (uint64_t)(uint32_t)page_bytes);
  uint64_t off = 0u;
  uint8_t hdr[8];
  if (kwfex_gva_surf2d_cache_read(&pc, page_va, 8, &off) == 8) {
    kwfex_back_copy_b2p(hdr, off, 8);
  } else {
    int32_t rc = gva_read_bytes_checked(page_va, hdr, 8);
    if (rc != 0) return rc;
  }
  uint32_t stored_crc = load_le32_u8(hdr + 0);
  uint32_t cell_count = (uint32_t)hdr[4] | ((uint32_t)hdr[5] << 8);
  if (8u + cell_count * 2u > (uint32_t)page_bytes) return -KWFEX_GVA_ST_OVERFLOW;

  /* Streaming Castagnoli CRC32C (0x82F63B78) over bytes [4 .. page_bytes-1] */
  uint32_t crc = 0xffffffffu;
  for (uint32_t pos = 4u; pos < (uint32_t)page_bytes; pos++) {
    uint64_t va = page_va + pos;
    uint8_t b = 0u;
    if (va >= pc.base_va && va < pc.end_va) {
      b = (uint8_t)kwfex_back_load_u8(pc.back_off + (va - pc.base_va));
    } else if (gva_read_bytes_checked(va, &b, 1) != 0) {
      return -KWFEX_GVA_ST_UNMAPPED;
    }
    crc ^= (uint32_t)b;
    for (int32_t bit = 0; bit < 8; bit++) crc = (crc & 1u) ? ((crc >> 1) ^ 0x82f63b78u) : (crc >> 1);
  }
  crc ^= 0xffffffffu;
  *out_crc32c = crc;
  if (crc != stored_crc) { *out_hits = 0; return -8; }

  kwfex_gva_surf2d_cache_t kc, vc;
  kwfex_gva_surf2d_cache_init(&kc, keys_va + kbytes);
  kwfex_gva_surf2d_cache_init(&vc, out_vals_va + kbytes);
  int32_t hits = 0;
  for (int32_t i = 0; i < key_count; i++) {
    uint8_t kb[8];
    uint64_t k_va = keys_va + (uint64_t)(uint32_t)i * 8u;
    if (kwfex_gva_surf2d_cache_read(&kc, k_va, 8, &off) == 8) {
      kwfex_back_copy_b2p(kb, off, 8);
    } else if (gva_read_bytes_checked(k_va, kb, 8) != 0) {
      return -KWFEX_GVA_ST_UNMAPPED;
    }
    uint64_t qk = load_le64_u8(kb);
    uint64_t result = 0xffffffffffffffffull;
    int32_t lo = 0, hi = (int32_t)cell_count - 1;
    while (lo <= hi) {
      int32_t mid = lo + ((hi - lo) >> 1);
      uint64_t o_va = page_va + 8u + (uint64_t)(uint32_t)mid * 2u;
      uint32_t cell_off = 0u;
      if (o_va >= pc.base_va && o_va + 2u <= pc.end_va) {
        cell_off = kwfex_back_load_u16(pc.back_off + (o_va - pc.base_va));
      } else {
        uint8_t ob[2];
        if (gva_read_bytes_checked(o_va, ob, 2) != 0) return -KWFEX_GVA_ST_UNMAPPED;
        cell_off = (uint32_t)ob[0] | ((uint32_t)ob[1] << 8);
      }
      uint64_t ck = 0u, vlen = 0u;
      uint32_t next_off = 0u;
      if (!z3_db_read_varint64(&pc, page_va, cell_off, (uint32_t)page_bytes, &ck, &next_off) ||
          !z3_db_read_varint64(&pc, page_va, next_off, (uint32_t)page_bytes, &vlen, &next_off)) {
        return -KWFEX_GVA_ST_OVERFLOW;
      }
      if (ck == qk) { result = vlen; hits++; break; }
      if (ck < qk) lo = mid + 1;
      else hi = mid - 1;
    }
    uint64_t v_va = out_vals_va + (uint64_t)(uint32_t)i * 8u;
    if (kwfex_gva_surf2d_cache_write(&vc, v_va, 8, &off) == 8) {
      kwfex_back_copy_p2b(off, &result, 8);
    } else if (gva_write_bytes_checked(v_va, (const uint8_t *)&result, 8) != 0) {
      return -KWFEX_GVA_ST_UNMAPPED;
    }
  }
  *out_hits = hits;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_AESGCM_UTF8JSON_MIPMAP_LTO_CHECK:
 *   1. portable_aes128_gcm_guestva: NIST SP 800-38D AES-128-GCM (CTR + GHASH)
 *      reusing aes_sbox_init/aes128_key_expand/aes128_encrypt_block,
 *      verify-before-write on decrypt (rc=-8, 0 bytes written on tamper!).
 *   2. portable_utf8_json_scan_v128_guestva: i8x16 SIMD strict RFC 3629 UTF-8
 *      validator (handles page-crossing sequences, overlong, surrogates,
 *      >U+10FFFF) + structural JSON token counter (0 lane ops!).
 *   3. portable_rgba_mipmap2x_v128_guestva: pure v128 2x bilinear RGBA8888
 *      mipmap downscaler (256x256 -> 128x128, 0 lane ops, 0 B staging!).
 * ============================================================================ */
static void z3_ghash_mul(uint8_t out[16], const uint8_t x[16], const uint8_t h[16]) {
  uint8_t z[16];
  uint8_t v[16];
  for (int32_t i = 0; i < 16; i++) { z[i] = 0u; v[i] = h[i]; }
  for (int32_t i = 0; i < 128; i++) {
    if ((x[i >> 3] >> (7 - (i & 7))) & 1u) {
      for (int32_t j = 0; j < 16; j++) z[j] ^= v[j];
    }
    uint32_t lsb = v[15] & 1u;
    for (int32_t j = 15; j > 0; j--) v[j] = (uint8_t)((v[j] >> 1) | ((v[j - 1] & 1u) << 7));
    v[0] >>= 1;
    if (lsb) v[0] ^= 0xe1u;
  }
  for (int32_t i = 0; i < 16; i++) out[i] = z[i];
}

static inline void z3_ghash_block(uint8_t y[16], const uint8_t blk[16], const uint8_t h[16]) {
  for (int32_t i = 0; i < 16; i++) y[i] ^= blk[i];
  z3_ghash_mul(y, y, h);
}

static inline void z3_gcm_inc32(uint8_t ctr[16]) {
  uint32_t c = ((uint32_t)ctr[12] << 24) | ((uint32_t)ctr[13] << 16) |
               ((uint32_t)ctr[14] << 8) | (uint32_t)ctr[15];
  c++;
  ctr[12] = (uint8_t)(c >> 24); ctr[13] = (uint8_t)(c >> 16);
  ctr[14] = (uint8_t)(c >> 8);  ctr[15] = (uint8_t)c;
}

static void z3_gcm_ghash_len(uint8_t y[16], uint64_t aad_len, uint64_t msg_len, const uint8_t h[16]) {
  uint8_t lb[16];
  uint64_t ab = aad_len * 8u, mb = msg_len * 8u;
  for (int32_t i = 0; i < 8; i++) {
    lb[i]     = (uint8_t)(ab >> (56 - i * 8));
    lb[8 + i] = (uint8_t)(mb >> (56 - i * 8));
  }
  z3_ghash_block(y, lb, h);
}

int32_t portable_aes128_gcm_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t msg_len,
    uint64_t aad_va, int32_t aad_len,
    uint64_t key_va, uint64_t iv_va, uint64_t tag_va,
    int32_t is_decrypt) {
  if (msg_len < 0 || aad_len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if (msg_len > 0) {
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
  }
  if (aad_len > 0) {
    if ((pf = kwfex_raw_preflight_read_span(aad_va, (uint64_t)(uint32_t)aad_len)) != 0) return pf;
  }
  if ((pf = kwfex_raw_preflight_read_span(key_va, 16u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(iv_va, 12u)) != 0) return pf;
  if (is_decrypt) {
    if ((pf = kwfex_raw_preflight_read_span(tag_va, 16u)) != 0) return pf;
  } else {
    if ((pf = kwfex_raw_preflight_write_span(tag_va, 16u)) != 0) return pf;
  }

  uint8_t key[16], iv[12], sbox[256], rk[176];
  uint8_t zero[16] = {0}, hkey[16], j0[16], e_j0[16], y[16] = {0};
  int32_t rc;
  if ((rc = gva_read_bytes_checked(key_va, key, 16)) != 0 ||
      (rc = gva_read_bytes_checked(iv_va, iv, 12)) != 0) return rc;
  aes_sbox_init(sbox);
  aes128_key_expand(key, sbox, rk);
  aes128_encrypt_block(rk, sbox, zero, hkey);
  for (int32_t i = 0; i < 12; i++) j0[i] = iv[i];
  j0[12] = 0u; j0[13] = 0u; j0[14] = 0u; j0[15] = 1u;
  aes128_encrypt_block(rk, sbox, j0, e_j0);

  /* Absorb AAD */
  kwfex_gva_surf2d_cache_t ac, sc, dc;
  kwfex_gva_surf2d_cache_init(&ac, aad_va + (uint64_t)(uint32_t)aad_len);
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)(uint32_t)msg_len);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)msg_len);
  uint64_t off = 0u;
  for (int32_t pos = 0; pos < aad_len; pos += 16) {
    uint8_t blk[16] = {0};
    int32_t take = aad_len - pos < 16 ? aad_len - pos : 16;
    if (kwfex_gva_surf2d_cache_read(&ac, aad_va + (uint64_t)(uint32_t)pos, take, &off) == take) {
      kwfex_back_copy_b2p(blk, off, take);
    } else if ((rc = gva_read_bytes_checked(aad_va + (uint64_t)(uint32_t)pos, blk, take)) != 0) return rc;
    z3_ghash_block(y, blk, hkey);
  }

  if (is_decrypt) {
    /* Pass 1: authenticate ciphertext BEFORE writing a single plaintext byte! */
    for (int32_t pos = 0; pos < msg_len; pos += 16) {
      uint8_t blk[16] = {0};
      int32_t take = msg_len - pos < 16 ? msg_len - pos : 16;
      if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)pos, take, &off) == take) {
        kwfex_back_copy_b2p(blk, off, take);
      } else if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)pos, blk, take)) != 0) return rc;
      z3_ghash_block(y, blk, hkey);
    }
    z3_gcm_ghash_len(y, (uint64_t)(uint32_t)aad_len, (uint64_t)(uint32_t)msg_len, hkey);
    uint8_t exp_tag[16], diff = 0u;
    if ((rc = gva_read_bytes_checked(tag_va, exp_tag, 16)) != 0) return rc;
    for (int32_t i = 0; i < 16; i++) diff |= (uint8_t)((y[i] ^ e_j0[i]) ^ exp_tag[i]);
    if (diff != 0u) return -8;
  }

  uint8_t ctr[16], ks[16];
  for (int32_t i = 0; i < 16; i++) ctr[i] = j0[i];
  for (int32_t pos = 0; pos < msg_len; pos += 16) {
    z3_gcm_inc32(ctr);
    aes128_encrypt_block(rk, sbox, ctr, ks);
    uint8_t inb[16] = {0}, outb[16] = {0};
    int32_t take = msg_len - pos < 16 ? msg_len - pos : 16;
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)pos, take, &off) == take) {
      kwfex_back_copy_b2p(inb, off, take);
    } else if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)pos, inb, take)) != 0) return rc;
    for (int32_t i = 0; i < take; i++) outb[i] = (uint8_t)(inb[i] ^ ks[i]);
    if (!is_decrypt) z3_ghash_block(y, outb, hkey);
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)pos, take, &off) == take) {
      kwfex_back_copy_p2b(off, outb, take);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, outb, take)) != 0) return rc;
  }

  if (!is_decrypt) {
    z3_gcm_ghash_len(y, (uint64_t)(uint32_t)aad_len, (uint64_t)(uint32_t)msg_len, hkey);
    uint8_t tag[16];
    for (int32_t i = 0; i < 16; i++) tag[i] = (uint8_t)(y[i] ^ e_j0[i]);
    if ((rc = gva_write_bytes_checked(tag_va, tag, 16)) != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_utf8_json_scan_v128_guestva(
    uint64_t src_va, int32_t len, uint32_t *out_counts) {
  if (len < 0 || out_counts == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (len > 0) {
    int32_t pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
    if (pf != 0) return pf;
  }
  for (int32_t i = 0; i < 7; i++) out_counts[i] = 0u;
  kwfex_gva_surf2d_cache_t sc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)(uint32_t)len);

  int32_t utf_rem = 0, utf_lo = 0x80, utf_hi = 0xbf;
  int32_t in_str = 0, esc = 0;
  int32_t pos = 0;
#ifdef __wasm_simd128__
  v128_t c_lb = wasm_i8x16_splat('{'), c_rb = wasm_i8x16_splat('}');
  v128_t c_lk = wasm_i8x16_splat('['), c_rk = wasm_i8x16_splat(']');
  v128_t c_cl = wasm_i8x16_splat(':'), c_cm = wasm_i8x16_splat(',');
  v128_t c_qt = wasm_i8x16_splat('"');
#endif
  while (pos < len) {
    uint64_t off = 0u;
#ifdef __wasm_simd128__
    if (utf_rem == 0 && !in_str && pos + 16 <= len &&
        kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)pos, 16, &off) == 16) {
      v128_t v = kwfex_back_load_v128(off);
      if (wasm_i8x16_bitmask(v) == 0 && wasm_i8x16_bitmask(wasm_i8x16_eq(v, c_qt)) == 0) {
        out_counts[0] += (uint32_t)__builtin_popcount((unsigned)wasm_i8x16_bitmask(wasm_i8x16_eq(v, c_lb)));
        out_counts[1] += (uint32_t)__builtin_popcount((unsigned)wasm_i8x16_bitmask(wasm_i8x16_eq(v, c_rb)));
        out_counts[2] += (uint32_t)__builtin_popcount((unsigned)wasm_i8x16_bitmask(wasm_i8x16_eq(v, c_lk)));
        out_counts[3] += (uint32_t)__builtin_popcount((unsigned)wasm_i8x16_bitmask(wasm_i8x16_eq(v, c_rk)));
        out_counts[4] += (uint32_t)__builtin_popcount((unsigned)wasm_i8x16_bitmask(wasm_i8x16_eq(v, c_cl)));
        out_counts[5] += (uint32_t)__builtin_popcount((unsigned)wasm_i8x16_bitmask(wasm_i8x16_eq(v, c_cm)));
        pos += 16;
        continue;
      }
    }
#endif
    uint8_t b = 0u;
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)pos, 1, &off) == 1) {
      b = (uint8_t)kwfex_back_load_u8(off);
    } else if (gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)pos, &b, 1) != 0) {
      return -KWFEX_GVA_ST_UNMAPPED;
    }
    pos++;
    if (utf_rem > 0) {
      if ((int32_t)b < utf_lo || (int32_t)b > utf_hi) return -8;
      utf_lo = 0x80; utf_hi = 0xbf;
      utf_rem--;
      continue;
    }
    if (b >= 0x80u) {
      if (b >= 0xc2u && b <= 0xdfu) { utf_rem = 1; }
      else if (b == 0xe0u) { utf_rem = 2; utf_lo = 0xa0; utf_hi = 0xbf; }
      else if ((b >= 0xe1u && b <= 0xecu) || b == 0xeeu || b == 0xefu) { utf_rem = 2; }
      else if (b == 0xedu) { utf_rem = 2; utf_lo = 0x80; utf_hi = 0x9f; }
      else if (b == 0xf0u) { utf_rem = 3; utf_lo = 0x90; utf_hi = 0xbf; }
      else if (b >= 0xf1u && b <= 0xf3u) { utf_rem = 3; }
      else if (b == 0xf4u) { utf_rem = 3; utf_lo = 0x80; utf_hi = 0x8f; }
      else return -8;
      continue;
    }
    if (in_str) {
      if (esc) esc = 0;
      else if (b == '\\') esc = 1;
      else if (b == '"') { in_str = 0; out_counts[6]++; }
    } else {
      if (b == '"') in_str = 1;
      else if (b == '{') out_counts[0]++;
      else if (b == '}') out_counts[1]++;
      else if (b == '[') out_counts[2]++;
      else if (b == ']') out_counts[3]++;
      else if (b == ':') out_counts[4]++;
      else if (b == ',') out_counts[5]++;
    }
  }
  if (utf_rem != 0) return -8;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_rgba_mipmap2x_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t src_w, int32_t src_h) {
  if (src_w <= 0 || src_h <= 0 || (src_w & 1) != 0 || (src_h & 1) != 0 || src_w > 2048 || src_h > 2048) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t dst_w = src_w >> 1, dst_h = src_h >> 1;
  uint64_t src_bytes = (uint64_t)(uint32_t)src_w * (uint64_t)(uint32_t)src_h * 4u;
  uint64_t dst_bytes = (uint64_t)(uint32_t)dst_w * (uint64_t)(uint32_t)dst_h * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, src_bytes)) != 0) return pf;

  kwfex_gva_span2_cache_t sc;
  kwfex_gva_span2_cache_init(&sc, src_va, src_va + src_bytes, 131072u);
  kwfex_gva_surf2d_cache_t dc;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + dst_bytes);
  uint32_t srb = (uint32_t)src_w * 4u, drb = (uint32_t)dst_w * 4u;
#ifdef __wasm_simd128__
  v128_t c2 = wasm_i16x8_splat(2);
  _Alignas(16) uint8_t tmp16[16];
#endif
  for (int32_t y = 0; y < dst_h; y++) {
    uint64_t r0_va = src_va + (uint64_t)(uint32_t)(y * 2) * srb;
    uint64_t r1_va = r0_va + srb;
    uint64_t d_va = dst_va + (uint64_t)(uint32_t)y * drb;
    uint64_t o0 = 0u, o1 = 0u, od = 0u;
    int32_t h0 = kwfex_gva_span2_cache_read(&sc, r0_va, (int32_t)srb, &o0);
    int32_t h1 = kwfex_gva_span2_cache_read(&sc, r1_va, (int32_t)srb, &o1);
    int32_t hd = kwfex_gva_surf2d_cache_write(&dc, d_va, (int32_t)drb, &od);
    int32_t x = 0;
#ifdef __wasm_simd128__
    if (h0 == (int32_t)srb && h1 == (int32_t)srb && hd == (int32_t)drb) {
      while (x + 2 <= dst_w) {
        v128_t v0 = kwfex_back_load_v128(o0 + (uint64_t)(uint32_t)(x * 8));
        v128_t v1 = kwfex_back_load_v128(o1 + (uint64_t)(uint32_t)(x * 8));
        v128_t s0 = wasm_i16x8_add(wasm_u16x8_extend_low_u8x16(v0), wasm_u16x8_extend_low_u8x16(v1));
        v128_t s1 = wasm_i16x8_add(wasm_u16x8_extend_high_u8x16(v0), wasm_u16x8_extend_high_u8x16(v1));
        v128_t ev = wasm_i32x4_shuffle(s0, s1, 0, 1, 4, 5);
        v128_t od2 = wasm_i32x4_shuffle(s0, s1, 2, 3, 6, 7);
        v128_t avg = wasm_u16x8_shr(wasm_i16x8_add(wasm_i16x8_add(ev, od2), c2), 2);
        wasm_v128_store(tmp16, wasm_u8x16_narrow_i16x8(avg, avg));
        kwfex_back_copy_p2b(od + (uint64_t)(uint32_t)(x * 4), tmp16, 8);
        x += 2;
      }
    }
#endif
    while (x < dst_w) {
      uint8_t p0[8], p1[8], out4[4];
      int32_t rc;
      if ((rc = gva_read_bytes_checked(r0_va + (uint64_t)(uint32_t)(x * 8), p0, 8)) != 0 ||
          (rc = gva_read_bytes_checked(r1_va + (uint64_t)(uint32_t)(x * 8), p1, 8)) != 0) return rc;
      for (int32_t c = 0; c < 4; c++) out4[c] = (uint8_t)((p0[c] + p0[c + 4] + p1[c] + p1[c + 4] + 2u) >> 2);
      if ((rc = gva_write_bytes_checked(d_va + (uint64_t)(uint32_t)(x * 4), out4, 4)) != 0) return rc;
      x++;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_CHACHA20_BASE64_MEMMEM_LTO_CHECK:
 *   1. portable_chacha20_poly1305_guestva: RFC 8439 ChaCha20-Poly1305 AEAD
 *      reusing chacha20_block_v128 + z3_poly1305_*, verify-before-write on
 *      decrypt (rc=-8, 0 plaintext bytes written on tamper!).
 *   2. portable_base64_v128_guestva: RFC 4648 Base64 encode & strict decode
 *      (invalid alphabet / bad padding / non-zero pad bits -> rc=-8, 0 bytes
 *      written!).
 *   3. portable_memmem_v128_guestva: i8x16 SIMD multi-page substring search
 *      (handles page-boundary-crossing needles, 1..32 B, not-found -> -1,
 *      0 extract_lane/replace_lane).
 * ============================================================================ */
static void z3_poly_len_le64(z3_poly1305_ctx_t *ctx, uint64_t aad_len, uint64_t msg_len) {
  uint8_t lb[16];
  for (int32_t i = 0; i < 8; i++) {
    lb[i]     = (uint8_t)(aad_len >> (i * 8));
    lb[8 + i] = (uint8_t)(msg_len >> (i * 8));
  }
  z3_poly1305_update(ctx, lb, 16);
}

int32_t portable_chacha20_poly1305_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t msg_len,
    uint64_t aad_va, int32_t aad_len,
    uint64_t key_va, uint64_t nonce_va, uint64_t tag_va,
    int32_t is_decrypt) {
  if (msg_len < 0 || aad_len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if (msg_len > 0) {
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
  }
  if (aad_len > 0) {
    if ((pf = kwfex_raw_preflight_read_span(aad_va, (uint64_t)(uint32_t)aad_len)) != 0) return pf;
  }
  if ((pf = kwfex_raw_preflight_read_span(key_va, 32u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(nonce_va, 12u)) != 0) return pf;
  if (is_decrypt) {
    if ((pf = kwfex_raw_preflight_read_span(tag_va, 16u)) != 0) return pf;
  } else {
    if ((pf = kwfex_raw_preflight_write_span(tag_va, 16u)) != 0) return pf;
  }

  uint8_t kb[32], nb[12];
  int32_t rc;
  if ((rc = gva_read_bytes_checked(key_va, kb, 32)) != 0 ||
      (rc = gva_read_bytes_checked(nonce_va, nb, 12)) != 0) return rc;
  uint32_t key[8], nonce[3];
  for (int32_t i = 0; i < 8; i++) key[i] = load_le32_u8(kb + i * 4);
  for (int32_t i = 0; i < 3; i++) nonce[i] = load_le32_u8(nb + i * 4);

  _Alignas(16) uint8_t ks[64];
#ifdef __wasm_simd128__
  v128_t bv[4];
  chacha20_block_v128(key, nonce, 0u, bv);
  for (int32_t i = 0; i < 4; i++) wasm_v128_store(ks + i * 16, bv[i]);
#else
  uint32_t ks32[16];
  chacha20_block_scalar(key, nonce, 0u, ks32);
  for (int32_t i = 0; i < 16; i++) {
    ks[i*4+0] = (uint8_t)ks32[i]; ks[i*4+1] = (uint8_t)(ks32[i] >> 8);
    ks[i*4+2] = (uint8_t)(ks32[i] >> 16); ks[i*4+3] = (uint8_t)(ks32[i] >> 24);
  }
#endif
  z3_poly1305_ctx_t pctx;
  z3_poly1305_init(&pctx, ks);

  kwfex_gva_surf2d_cache_t ac, sc, dc;
  kwfex_gva_surf2d_cache_init(&ac, aad_va + (uint64_t)(uint32_t)aad_len);
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)(uint32_t)msg_len);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)msg_len);
  uint64_t off = 0u;
  uint8_t buf[64], outb[64];

  for (int32_t pos = 0; pos < aad_len; pos += 64) {
    int32_t take = aad_len - pos < 64 ? aad_len - pos : 64;
    if (kwfex_gva_surf2d_cache_read(&ac, aad_va + (uint64_t)(uint32_t)pos, take, &off) == take) {
      kwfex_back_copy_b2p(buf, off, take);
    } else if ((rc = gva_read_bytes_checked(aad_va + (uint64_t)(uint32_t)pos, buf, take)) != 0) return rc;
    z3_poly1305_update(&pctx, buf, take);
  }
  z3_poly1305_pad16(&pctx);

  if (is_decrypt) {
    for (int32_t pos = 0; pos < msg_len; pos += 64) {
      int32_t take = msg_len - pos < 64 ? msg_len - pos : 64;
      if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)pos, take, &off) == take) {
        kwfex_back_copy_b2p(buf, off, take);
      } else if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)pos, buf, take)) != 0) return rc;
      z3_poly1305_update(&pctx, buf, take);
    }
    z3_poly1305_pad16(&pctx);
    z3_poly_len_le64(&pctx, (uint64_t)(uint32_t)aad_len, (uint64_t)(uint32_t)msg_len);
    uint8_t got_tag[16], exp_tag[16], diff = 0u;
    z3_poly1305_final(&pctx, got_tag);
    if ((rc = gva_read_bytes_checked(tag_va, exp_tag, 16)) != 0) return rc;
    for (int32_t i = 0; i < 16; i++) diff |= (uint8_t)(got_tag[i] ^ exp_tag[i]);
    if (diff != 0u) return -8;
  }

  uint32_t counter = 1u;
  for (int32_t pos = 0; pos < msg_len; pos += 64, counter++) {
    int32_t take = msg_len - pos < 64 ? msg_len - pos : 64;
#ifdef __wasm_simd128__
    chacha20_block_v128(key, nonce, counter, bv);
    for (int32_t i = 0; i < 4; i++) wasm_v128_store(ks + i * 16, bv[i]);
#else
    chacha20_block_scalar(key, nonce, counter, ks32);
    for (int32_t i = 0; i < 16; i++) {
      ks[i*4+0] = (uint8_t)ks32[i]; ks[i*4+1] = (uint8_t)(ks32[i] >> 8);
      ks[i*4+2] = (uint8_t)(ks32[i] >> 16); ks[i*4+3] = (uint8_t)(ks32[i] >> 24);
    }
#endif
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)pos, take, &off) == take) {
      kwfex_back_copy_b2p(buf, off, take);
    } else if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)pos, buf, take)) != 0) return rc;
    int32_t k = 0;
#ifdef __wasm_simd128__
    while (k + 16 <= take) {
      wasm_v128_store(outb + k, wasm_v128_xor(wasm_v128_load(buf + k), wasm_v128_load(ks + k)));
      k += 16;
    }
#endif
    while (k < take) { outb[k] = (uint8_t)(buf[k] ^ ks[k]); k++; }
    if (!is_decrypt) z3_poly1305_update(&pctx, outb, take);
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)pos, take, &off) == take) {
      kwfex_back_copy_p2b(off, outb, take);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, outb, take)) != 0) return rc;
  }

  if (!is_decrypt) {
    z3_poly1305_pad16(&pctx);
    z3_poly_len_le64(&pctx, (uint64_t)(uint32_t)aad_len, (uint64_t)(uint32_t)msg_len);
    uint8_t tag[16];
    z3_poly1305_final(&pctx, tag);
    if ((rc = gva_write_bytes_checked(tag_va, tag, 16)) != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t z3_b64_val(uint8_t c) {
  if (c >= 'A' && c <= 'Z') return (int32_t)(c - 'A');
  if (c >= 'a' && c <= 'z') return (int32_t)(c - 'a' + 26);
  if (c >= '0' && c <= '9') return (int32_t)(c - '0' + 52);
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

int32_t portable_base64_v128_guestva(
    uint64_t dst_va, int32_t dst_cap,
    uint64_t src_va, int32_t src_len,
    int32_t mode, int32_t *out_len) {
  static const uint8_t b64_enc[64] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  if (dst_cap < 0 || src_len < 0 || out_len == 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)(uint32_t)src_len);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)dst_cap);
  uint64_t off = 0u;
  int32_t rc;

  if (mode == 0) { /* Encode */
    int32_t need = ((src_len + 2) / 3) * 4;
    if (need > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t sp = 0, dp = 0;
    while (sp + 3 <= src_len) {
      uint8_t in3[3], o4[4];
      if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)sp, 3, &off) == 3) {
        kwfex_back_copy_b2p(in3, off, 3);
      } else if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)sp, in3, 3)) != 0) return rc;
      uint32_t t = ((uint32_t)in3[0] << 16) | ((uint32_t)in3[1] << 8) | (uint32_t)in3[2];
      o4[0] = b64_enc[(t >> 18) & 63u]; o4[1] = b64_enc[(t >> 12) & 63u];
      o4[2] = b64_enc[(t >> 6) & 63u];  o4[3] = b64_enc[t & 63u];
      if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)dp, 4, &off) == 4) {
        kwfex_back_copy_p2b(off, o4, 4);
      } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)dp, o4, 4)) != 0) return rc;
      sp += 3; dp += 4;
    }
    if (sp < src_len) {
      uint8_t in3[3] = {0}, o4[4] = { '=', '=', '=', '=' };
      int32_t rem = src_len - sp;
      if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)sp, in3, rem)) != 0) return rc;
      uint32_t t = ((uint32_t)in3[0] << 16) | ((uint32_t)in3[1] << 8);
      o4[0] = b64_enc[(t >> 18) & 63u];
      o4[1] = b64_enc[(t >> 12) & 63u];
      if (rem == 2) o4[2] = b64_enc[(t >> 6) & 63u];
      if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)dp, o4, 4)) != 0) return rc;
      dp += 4;
    }
    *out_len = dp;
    return KWFEX_GVA_ST_OK;
  }

  /* Strict RFC 4648 Decode: validate ALL input bytes BEFORE writing dst! */
  if ((src_len & 3) != 0) return -8;
  int32_t pad = 0;
  if (src_len > 0) {
    uint8_t tail2[2];
    if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)(src_len - 2), tail2, 2)) != 0) return rc;
    if (tail2[1] == '=') pad++;
    if (tail2[0] == '=') { if (pad == 0) return -8; pad++; }
  }
  int32_t dec_len = (src_len / 4) * 3 - pad;
  if (dec_len > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;

  for (int32_t sp = 0; sp < src_len; sp += 4) {
    uint8_t q[4];
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)sp, 4, &off) == 4) {
      kwfex_back_copy_b2p(q, off, 4);
    } else if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)sp, q, 4)) != 0) return rc;
    int32_t is_last = (sp + 4 == src_len);
    int32_t v0 = z3_b64_val(q[0]), v1 = z3_b64_val(q[1]);
    if (v0 < 0 || v1 < 0) return -8;
    if (!is_last || pad == 0) {
      if (z3_b64_val(q[2]) < 0 || z3_b64_val(q[3]) < 0) return -8;
    } else if (pad == 1) {
      int32_t v2 = z3_b64_val(q[2]);
      if (v2 < 0 || q[3] != '=' || (v2 & 3) != 0) return -8;
    } else {
      if (q[2] != '=' || q[3] != '=' || (v1 & 15) != 0) return -8;
    }
  }
  int32_t dp = 0;
  for (int32_t sp = 0; sp < src_len; sp += 4) {
    uint8_t q[4], o3[3];
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)sp, 4, &off) == 4) {
      kwfex_back_copy_b2p(q, off, 4);
    } else if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)sp, q, 4)) != 0) return rc;
    uint32_t v0 = (uint32_t)z3_b64_val(q[0]), v1 = (uint32_t)z3_b64_val(q[1]);
    uint32_t v2 = (q[2] == '=') ? 0u : (uint32_t)z3_b64_val(q[2]);
    uint32_t v3 = (q[3] == '=') ? 0u : (uint32_t)z3_b64_val(q[3]);
    uint32_t t = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    o3[0] = (uint8_t)(t >> 16); o3[1] = (uint8_t)(t >> 8); o3[2] = (uint8_t)t;
    int32_t wlen = (sp + 4 == src_len) ? (3 - pad) : 3;
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)dp, wlen, &off) == wlen) {
      kwfex_back_copy_p2b(off, o3, wlen);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)dp, o3, wlen)) != 0) return rc;
    dp += wlen;
  }
  *out_len = dp;
  return KWFEX_GVA_ST_OK;
}

int32_t portable_memmem_v128_guestva(
    uint64_t hay_va, int32_t hay_len,
    uint64_t needle_va, int32_t needle_len,
    int32_t *out_pos) {
  if (hay_len < 0 || needle_len < 0 || needle_len > 256 || out_pos == 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (needle_len == 0) { *out_pos = 0; return KWFEX_GVA_ST_OK; }
  if (needle_len > hay_len) { *out_pos = -1; return KWFEX_GVA_ST_OK; }
  int32_t pf;
  if ((pf = kwfex_raw_preflight_read_span(hay_va, (uint64_t)(uint32_t)hay_len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(needle_va, (uint64_t)(uint32_t)needle_len)) != 0) return pf;

  uint8_t ndl[256];
  int32_t rc = gva_read_bytes_checked(needle_va, ndl, needle_len);
  if (rc != 0) return rc;
  uint8_t first = ndl[0];
  int32_t limit = hay_len - needle_len + 1;
  kwfex_gva_surf2d_cache_t hc;
  kwfex_gva_surf2d_cache_init(&hc, hay_va + (uint64_t)(uint32_t)hay_len);
#ifdef __wasm_simd128__
  v128_t vf = wasm_i8x16_splat((int8_t)first);
#endif
  int32_t i = 0;
  while (i < limit) {
    uint64_t off = 0u;
#ifdef __wasm_simd128__
    if (i + 16 <= limit && kwfex_gva_surf2d_cache_read(&hc, hay_va + (uint64_t)(uint32_t)i, 16, &off) == 16) {
      int32_t mask = wasm_i8x16_bitmask(wasm_i8x16_eq(kwfex_back_load_v128(off), vf));
      while (mask != 0) {
        int32_t bit = __builtin_ctz((unsigned)mask);
        int32_t cand = i + bit;
        int32_t ok_m = 1;
        for (int32_t k = 1; k < needle_len; k++) {
          uint64_t cva = hay_va + (uint64_t)(uint32_t)(cand + k);
          uint8_t hb = 0u;
          if (cva >= hc.base_va && cva < hc.end_va) hb = (uint8_t)kwfex_back_load_u8(hc.back_off + (cva - hc.base_va));
          else if (gva_read_bytes_checked(cva, &hb, 1) != 0) return -KWFEX_GVA_ST_UNMAPPED;
          if (hb != ndl[k]) { ok_m = 0; break; }
        }
        if (ok_m) { *out_pos = cand; return KWFEX_GVA_ST_OK; }
        mask &= mask - 1;
      }
      i += 16;
      continue;
    }
#endif
    uint8_t hb = 0u;
    uint64_t cva = hay_va + (uint64_t)(uint32_t)i;
    if (kwfex_gva_surf2d_cache_read(&hc, cva, 1, &off) == 1) hb = (uint8_t)kwfex_back_load_u8(off);
    else if (gva_read_bytes_checked(cva, &hb, 1) != 0) return -KWFEX_GVA_ST_UNMAPPED;
    if (hb == first) {
      int32_t ok_m = 1;
      for (int32_t k = 1; k < needle_len; k++) {
        uint64_t kva = hay_va + (uint64_t)(uint32_t)(i + k);
        uint8_t kb = 0u;
        if (kva >= hc.base_va && kva < hc.end_va) kb = (uint8_t)kwfex_back_load_u8(hc.back_off + (kva - hc.base_va));
        else if (gva_read_bytes_checked(kva, &kb, 1) != 0) return -KWFEX_GVA_ST_UNMAPPED;
        if (kb != ndl[k]) { ok_m = 0; break; }
      }
      if (ok_m) { *out_pos = i; return KWFEX_GVA_ST_OK; }
    }
    i++;
  }
  *out_pos = -1;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_KDF_RADIXSORT_FFT1024_LTO_CHECK:
 *   1. portable_kdf_sha256_guestva: RFC 5869 HKDF-SHA256 (mode=0) &
 *      RFC 8018 PBKDF2-HMAC-SHA256 (mode=1) reusing z3_sha256_* (0 B staging).
 *   2. portable_radix_sort_lsd64k_guestva: 4-pass stable LSD radix sort over
 *      16,384 u32 keys (64 KiB) via private scratch + bulk page_slice spans.
 *   3. portable_fft1024_v128_guestva: 1024-pt Cooley-Tukey radix-2 complex FFT
 *      in pure f32x4 SIMD (0 extract_lane/replace_lane, GuestVA twiddle table).
 * ============================================================================ */
static void z3_hmac_sha256_priv(
    const uint8_t *key, int32_t key_len,
    const uint8_t *msg1, int32_t msg1_len,
    const uint8_t *msg2, int32_t msg2_len,
    uint8_t out[32]) {
  uint8_t kblk[64], ipad[64], opad[64], inner[32];
  for (int32_t i = 0; i < 64; i++) kblk[i] = 0u;
  z3_sha256_ctx_t ctx;
  if (key_len > 64) {
    z3_sha256_init(&ctx);
    z3_sha256_update_priv(&ctx, key, (uint32_t)key_len);
    z3_sha256_final(&ctx, kblk);
  } else if (key_len > 0) {
    for (int32_t i = 0; i < key_len; i++) kblk[i] = key[i];
  }
  for (int32_t i = 0; i < 64; i++) {
    ipad[i] = (uint8_t)(kblk[i] ^ 0x36u);
    opad[i] = (uint8_t)(kblk[i] ^ 0x5cu);
  }
  z3_sha256_init(&ctx);
  z3_sha256_update_priv(&ctx, ipad, 64u);
  if (msg1_len > 0) z3_sha256_update_priv(&ctx, msg1, (uint32_t)msg1_len);
  if (msg2_len > 0) z3_sha256_update_priv(&ctx, msg2, (uint32_t)msg2_len);
  z3_sha256_final(&ctx, inner);

  z3_sha256_init(&ctx);
  z3_sha256_update_priv(&ctx, opad, 64u);
  z3_sha256_update_priv(&ctx, inner, 32u);
  z3_sha256_final(&ctx, out);
}

int32_t portable_kdf_sha256_guestva(
    uint64_t dst_va, int32_t out_len,
    uint64_t ikm_va, int32_t ikm_len,
    uint64_t salt_va, int32_t salt_len,
    uint64_t info_va, int32_t info_len,
    uint32_t iters, int32_t mode) {
  if (out_len <= 0 || out_len > 256 || ikm_len < 0 || ikm_len > 256 ||
      salt_len < 0 || salt_len > 256 || info_len < 0 || info_len > 256) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)out_len)) != 0) return pf;
  if (ikm_len > 0 && (pf = kwfex_raw_preflight_read_span(ikm_va, (uint64_t)(uint32_t)ikm_len)) != 0) return pf;
  if (salt_len > 0 && (pf = kwfex_raw_preflight_read_span(salt_va, (uint64_t)(uint32_t)salt_len)) != 0) return pf;
  if (mode == 0 && info_len > 0 && (pf = kwfex_raw_preflight_read_span(info_va, (uint64_t)(uint32_t)info_len)) != 0) return pf;

  uint8_t ikm[256], salt[256], info[256], out[256];
  int32_t rc;
  if (ikm_len > 0 && (rc = gva_read_bytes_checked(ikm_va, ikm, ikm_len)) != 0) return rc;
  if (salt_len > 0 && (rc = gva_read_bytes_checked(salt_va, salt, salt_len)) != 0) return rc;
  if (mode == 0 && info_len > 0 && (rc = gva_read_bytes_checked(info_va, info, info_len)) != 0) return rc;

  if (mode == 0) { /* HKDF-SHA256 (RFC 5869) */
    uint8_t zeros[32] = {0}, prk[32], tprev[32], buf[256 + 1];
    if (salt_len == 0) z3_hmac_sha256_priv(zeros, 32, ikm, ikm_len, 0, 0, prk);
    else z3_hmac_sha256_priv(salt, salt_len, ikm, ikm_len, 0, 0, prk);
    for (int32_t i = 0; i < info_len; i++) buf[i] = info[i];
    int32_t pos = 0;
    uint8_t ctr = 1u;
    int32_t prev_len = 0;
    while (pos < out_len) {
      buf[info_len] = ctr++;
      z3_hmac_sha256_priv(prk, 32, prev_len ? tprev : 0, prev_len, buf, info_len + 1, tprev);
      prev_len = 32;
      int32_t take = out_len - pos < 32 ? out_len - pos : 32;
      for (int32_t i = 0; i < take; i++) out[pos + i] = tprev[i];
      pos += take;
    }
  } else { /* PBKDF2-HMAC-SHA256 (RFC 8018) */
    if (iters == 0u || iters > 100000u) return -KWFEX_GVA_ST_OVERFLOW;
    uint8_t sblk[260], u[32], t[32];
    for (int32_t i = 0; i < salt_len; i++) sblk[i] = salt[i];
    int32_t pos = 0;
    uint32_t bi = 1u;
    while (pos < out_len) {
      sblk[salt_len + 0] = (uint8_t)(bi >> 24);
      sblk[salt_len + 1] = (uint8_t)(bi >> 16);
      sblk[salt_len + 2] = (uint8_t)(bi >> 8);
      sblk[salt_len + 3] = (uint8_t)bi;
      z3_hmac_sha256_priv(ikm, ikm_len, sblk, salt_len + 4, 0, 0, u);
      for (int32_t i = 0; i < 32; i++) t[i] = u[i];
      for (uint32_t j = 1u; j < iters; j++) {
        uint8_t next_u[32];
        z3_hmac_sha256_priv(ikm, ikm_len, u, 32, 0, 0, next_u);
        for (int32_t i = 0; i < 32; i++) { u[i] = next_u[i]; t[i] ^= next_u[i]; }
      }
      int32_t take = out_len - pos < 32 ? out_len - pos : 32;
      for (int32_t i = 0; i < take; i++) out[pos + i] = t[i];
      pos += take;
      bi++;
    }
  }
  return gva_write_bytes_checked(dst_va, out, out_len);
}

static uint32_t z3_radix_a[16384];
static uint32_t z3_radix_b[16384];

int32_t portable_radix_sort_lsd64k_guestva(uint64_t dst_va, uint64_t src_va, int32_t count) {
  if (count < 0 || count > 16384) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  int32_t bytes = count * 4;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)(uint32_t)bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)bytes);
  int32_t pos = 0, rc;
  uint64_t off = 0u;
  while (pos < bytes) {
    int32_t chunk = bytes - pos < 4096 ? bytes - pos : 4096;
    if (kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      kwfex_back_copy_b2p((uint8_t *)z3_radix_a + pos, off, chunk);
    } else if ((rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)pos, (uint8_t *)z3_radix_a + pos, chunk)) != 0) return rc;
    pos += chunk;
  }

  uint32_t *cur = z3_radix_a, *nxt = z3_radix_b;
  uint32_t hist[256];
  for (int32_t sh = 0; sh < 32; sh += 8) {
    for (int32_t i = 0; i < 256; i++) hist[i] = 0u;
    for (int32_t i = 0; i < count; i++) hist[(cur[i] >> sh) & 0xffu]++;
    uint32_t sum = 0u;
    for (int32_t i = 0; i < 256; i++) { uint32_t c = hist[i]; hist[i] = sum; sum += c; }
    for (int32_t i = 0; i < count; i++) {
      uint32_t v = cur[i];
      nxt[hist[(v >> sh) & 0xffu]++] = v;
    }
    uint32_t *tmp = cur; cur = nxt; nxt = tmp;
  }

  pos = 0;
  while (pos < bytes) {
    int32_t chunk = bytes - pos < 4096 ? bytes - pos : 4096;
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)pos, chunk, &off) == chunk) {
      kwfex_back_copy_p2b(off, (const uint8_t *)cur + pos, chunk);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, (const uint8_t *)cur + pos, chunk)) != 0) return rc;
    pos += chunk;
  }
  return KWFEX_GVA_ST_OK;
}

static float z3_fft_re[1024];
static float z3_fft_im[1024];
static float z3_fft_tw_re[512];
static float z3_fft_tw_im[512];

int32_t portable_fft1024_v128_guestva(
    uint64_t dst_va, uint64_t src_va, uint64_t twiddle_va) {
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, 8192u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, 8192u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(twiddle_va, 4096u)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc, tc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + 8192u);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + 8192u);
  kwfex_gva_surf2d_cache_init(&tc, twiddle_va + 4096u);
  uint64_t off = 0u;
  int32_t rc;
  float in_pair[2048];
  if (kwfex_gva_surf2d_cache_read(&sc, src_va, 8192, &off) == 8192) {
    kwfex_back_copy_b2p(in_pair, off, 8192);
  } else if ((rc = gva_read_bytes_checked(src_va, (uint8_t *)in_pair, 8192)) != 0) return rc;
  if (kwfex_gva_surf2d_cache_read(&tc, twiddle_va, 2048, &off) == 2048) {
    kwfex_back_copy_b2p(z3_fft_tw_re, off, 2048);
  } else if ((rc = gva_read_bytes_checked(twiddle_va, (uint8_t *)z3_fft_tw_re, 2048)) != 0) return rc;
  if (kwfex_gva_surf2d_cache_read(&tc, twiddle_va + 2048u, 2048, &off) == 2048) {
    kwfex_back_copy_b2p(z3_fft_tw_im, off, 2048);
  } else if ((rc = gva_read_bytes_checked(twiddle_va + 2048u, (uint8_t *)z3_fft_tw_im, 2048)) != 0) return rc;

  for (uint32_t i = 0u; i < 1024u; i++) {
    uint32_t x = i, rev = 0u;
    for (int32_t b = 0; b < 10; b++) { rev = (rev << 1) | (x & 1u); x >>= 1; }
    z3_fft_re[rev] = in_pair[i * 2u + 0u];
    z3_fft_im[rev] = in_pair[i * 2u + 1u];
  }

  for (int32_t len = 2; len <= 1024; len <<= 1) {
    int32_t half = len >> 1;
    int32_t step = 1024 / len;
    for (int32_t i = 0; i < 1024; i += len) {
      int32_t j = 0;
#ifdef __wasm_simd128__
      if (half >= 4) {
        while (j + 4 <= half) {
          float twr[4], twi[4];
          for (int32_t k = 0; k < 4; k++) {
            twr[k] = z3_fft_tw_re[(j + k) * step];
            twi[k] = z3_fft_tw_im[(j + k) * step];
          }
          v128_t wr = wasm_v128_load(twr), wi = wasm_v128_load(twi);
          v128_t r1 = wasm_v128_load(z3_fft_re + i + j);
          v128_t m1 = wasm_v128_load(z3_fft_im + i + j);
          v128_t r2 = wasm_v128_load(z3_fft_re + i + j + half);
          v128_t m2 = wasm_v128_load(z3_fft_im + i + j + half);
          v128_t tr = wasm_f32x4_sub(wasm_f32x4_mul(wr, r2), wasm_f32x4_mul(wi, m2));
          v128_t ti = wasm_f32x4_add(wasm_f32x4_mul(wr, m2), wasm_f32x4_mul(wi, r2));
          wasm_v128_store(z3_fft_re + i + j, wasm_f32x4_add(r1, tr));
          wasm_v128_store(z3_fft_im + i + j, wasm_f32x4_add(m1, ti));
          wasm_v128_store(z3_fft_re + i + j + half, wasm_f32x4_sub(r1, tr));
          wasm_v128_store(z3_fft_im + i + j + half, wasm_f32x4_sub(m1, ti));
          j += 4;
        }
      }
#endif
      while (j < half) {
        float wr = z3_fft_tw_re[j * step], wi = z3_fft_tw_im[j * step];
        float r2 = z3_fft_re[i + j + half], m2 = z3_fft_im[i + j + half];
        float tr = wr * r2 - wi * m2, ti = wr * m2 + wi * r2;
        float r1 = z3_fft_re[i + j], m1 = z3_fft_im[i + j];
        z3_fft_re[i + j] = r1 + tr; z3_fft_im[i + j] = m1 + ti;
        z3_fft_re[i + j + half] = r1 - tr; z3_fft_im[i + j + half] = m1 - ti;
        j++;
      }
    }
  }

  for (uint32_t i = 0u; i < 1024u; i++) {
    in_pair[i * 2u + 0u] = z3_fft_re[i];
    in_pair[i * 2u + 1u] = z3_fft_im[i];
  }
  if (kwfex_gva_surf2d_cache_write(&dc, dst_va, 8192, &off) == 8192) {
    kwfex_back_copy_p2b(off, in_pair, 8192);
  } else if ((rc = gva_write_bytes_checked(dst_va, (const uint8_t *)in_pair, 8192)) != 0) return rc;
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_X25519_CONV2D_BITSET_LTO_CHECK:
 *   1. portable_x25519_guestva: RFC 7748 X25519 Montgomery ladder ECDH
 *      (pure MIT 16-limb radix-2^16 arithmetic mod 2^255-19, 0 B global staging).
 *   2. portable_gaussian5_rgba_v128_guestva: 2D separable 5-tap Gaussian blur
 *      [1, 4, 6, 4, 1]/16 on up to 128x128 RGBA8888 via kwfex_gva_surf2d_cache_t
 *      and pure v128 i16x8 SIMD (0 extract_lane/replace_lane).
 *   3. portable_bitset_ops_v128_guestva: 64 KiB bitmap-index AND/OR/XOR and
 *      fused AND+POPCOUNT via i8x16.popcnt + pairwise extadd directly on
 *      backing memory (0 B staging copy, 0 extract_lane/replace_lane).
 * ============================================================================ */
typedef int64_t z3_gf25519[16];

static const z3_gf25519 z3_gf_121665 = {
  0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

static void z3_car25519(z3_gf25519 o) {
  for (int32_t i = 0; i < 16; i++) {
    o[i] += (1LL << 16);
    int64_t c = o[i] >> 16;
    o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
    o[i] -= c << 16;
  }
}

static void z3_sel25519(z3_gf25519 p, z3_gf25519 q, int32_t b) {
  int64_t c = ~(int64_t)(b - 1);
  for (int32_t i = 0; i < 16; i++) {
    int64_t t = c & (p[i] ^ q[i]);
    p[i] ^= t;
    q[i] ^= t;
  }
}

static void z3_gf_add(z3_gf25519 o, const z3_gf25519 a, const z3_gf25519 b) {
  for (int32_t i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void z3_gf_sub(z3_gf25519 o, const z3_gf25519 a, const z3_gf25519 b) {
  for (int32_t i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void z3_gf_mul(z3_gf25519 o, const z3_gf25519 a, const z3_gf25519 b) {
  int64_t t[31];
  for (int32_t i = 0; i < 31; i++) t[i] = 0;
  for (int32_t i = 0; i < 16; i++) {
    for (int32_t j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
  }
  for (int32_t i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
  for (int32_t i = 0; i < 16; i++) o[i] = t[i];
  z3_car25519(o);
  z3_car25519(o);
}

static void z3_inv25519(z3_gf25519 o, const z3_gf25519 in) {
  z3_gf25519 c;
  for (int32_t a = 0; a < 16; a++) c[a] = in[a];
  for (int32_t a = 253; a >= 0; a--) {
    z3_gf_mul(c, c, c);
    if (a != 2 && a != 4) z3_gf_mul(c, c, in);
  }
  for (int32_t a = 0; a < 16; a++) o[a] = c[a];
}

static void z3_unpack25519(z3_gf25519 o, const uint8_t n[32]) {
  for (int32_t i = 0; i < 16; i++) {
    o[i] = (int64_t)((uint32_t)n[2 * i] | ((uint32_t)n[2 * i + 1] << 8));
  }
  o[15] &= 0x7fff;
}

static void z3_pack25519(uint8_t o[32], const z3_gf25519 n) {
  z3_gf25519 m, t;
  for (int32_t i = 0; i < 16; i++) t[i] = n[i];
  z3_car25519(t);
  z3_car25519(t);
  z3_car25519(t);
  for (int32_t j = 0; j < 2; j++) {
    m[0] = t[0] - 0xffed;
    for (int32_t i = 1; i < 15; i++) {
      m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
      m[i - 1] &= 0xffff;
    }
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
    int32_t b = (int32_t)((m[15] >> 16) & 1);
    m[14] &= 0xffff;
    z3_sel25519(t, m, 1 - b);
  }
  for (int32_t i = 0; i < 16; i++) {
    o[2 * i]     = (uint8_t)(t[i] & 0xff);
    o[2 * i + 1] = (uint8_t)(t[i] >> 8);
  }
}

static void z3_x25519_scalarmult_priv(uint8_t q[32], const uint8_t scalar[32], const uint8_t p[32]) {
  uint8_t z[32];
  for (int32_t i = 0; i < 32; i++) z[i] = scalar[i];
  z[31] = (uint8_t)((z[31] & 127u) | 64u);
  z[0] &= 248u;

  z3_gf25519 x, a, b, c, d, e, f;
  z3_unpack25519(x, p);
  for (int32_t i = 0; i < 16; i++) {
    b[i] = x[i];
    a[i] = 0;
    c[i] = 0;
    d[i] = 0;
  }
  a[0] = 1;
  d[0] = 1;

  for (int32_t i = 254; i >= 0; i--) {
    int32_t r = (int32_t)((z[i >> 3] >> (i & 7)) & 1u);
    z3_sel25519(a, b, r);
    z3_sel25519(c, d, r);
    z3_gf_add(e, a, c);
    z3_gf_sub(a, a, c);
    z3_gf_add(c, b, d);
    z3_gf_sub(b, b, d);
    z3_gf_mul(d, e, e);
    z3_gf_mul(f, a, a);
    z3_gf_mul(a, c, a);
    z3_gf_mul(c, b, e);
    z3_gf_add(e, a, c);
    z3_gf_sub(a, a, c);
    z3_gf_mul(b, a, a);
    z3_gf_sub(c, d, f);
    z3_gf_mul(a, c, z3_gf_121665);
    z3_gf_add(a, a, d);
    z3_gf_mul(c, c, a);
    z3_gf_mul(a, d, f);
    z3_gf_mul(d, b, x);
    z3_gf_mul(b, e, e);
    z3_sel25519(a, b, r);
    z3_sel25519(c, d, r);
  }
  z3_inv25519(c, c);
  z3_gf_mul(a, a, c);
  z3_pack25519(q, a);
}

int32_t portable_x25519_guestva(uint64_t out_va, uint64_t scalar_va, uint64_t point_va) {
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(out_va, 32u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(scalar_va, 32u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(point_va, 32u)) != 0) return pf;

  uint8_t z[32], p[32], q[32];
  int32_t rc;
  if ((rc = gva_read_bytes_checked(scalar_va, z, 32)) != 0) return rc;
  if ((rc = gva_read_bytes_checked(point_va, p, 32)) != 0) return rc;
  z3_x25519_scalarmult_priv(q, z, p);
  return gva_write_bytes_checked(out_va, q, 32);
}

#ifdef __wasm_simd128__
static inline v128_t z3_gauss5_u8x16_v128(
    v128_t v0, v128_t v1, v128_t v2, v128_t v3, v128_t v4) {
  v128_t c8 = wasm_i16x8_splat(8);
  v128_t l0 = wasm_u16x8_extend_low_u8x16(v0);
  v128_t l1 = wasm_u16x8_extend_low_u8x16(v1);
  v128_t l2 = wasm_u16x8_extend_low_u8x16(v2);
  v128_t l3 = wasm_u16x8_extend_low_u8x16(v3);
  v128_t l4 = wasm_u16x8_extend_low_u8x16(v4);
  v128_t lo = wasm_i16x8_add(l0, l4);
  lo = wasm_i16x8_add(lo, wasm_i16x8_shl(wasm_i16x8_add(l1, l3), 2));
  lo = wasm_i16x8_add(lo, wasm_i16x8_add(wasm_i16x8_shl(l2, 2), wasm_i16x8_shl(l2, 1)));
  lo = wasm_u16x8_shr(wasm_i16x8_add(lo, c8), 4);

  v128_t h0 = wasm_u16x8_extend_high_u8x16(v0);
  v128_t h1 = wasm_u16x8_extend_high_u8x16(v1);
  v128_t h2 = wasm_u16x8_extend_high_u8x16(v2);
  v128_t h3 = wasm_u16x8_extend_high_u8x16(v3);
  v128_t h4 = wasm_u16x8_extend_high_u8x16(v4);
  v128_t hi = wasm_i16x8_add(h0, h4);
  hi = wasm_i16x8_add(hi, wasm_i16x8_shl(wasm_i16x8_add(h1, h3), 2));
  hi = wasm_i16x8_add(hi, wasm_i16x8_add(wasm_i16x8_shl(h2, 2), wasm_i16x8_shl(h2, 1)));
  hi = wasm_u16x8_shr(wasm_i16x8_add(hi, c8), 4);

  return wasm_u8x16_narrow_i16x8(lo, hi);
}
#endif

static uint8_t z3_gauss_tmp[65536];

static inline int32_t z3_clamp_i32(int32_t v, int32_t hi) {
  if (v < 0) return 0;
  if (v > hi) return hi;
  return v;
}

int32_t portable_gaussian5_rgba_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height) {
  if (width <= 0 || width > 128 || height <= 0 || height > 128) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t row_bytes = width * 4;
  int32_t total_bytes = row_bytes * height;
  if (total_bytes > 65536) return -KWFEX_GVA_ST_OVERFLOW;

  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)total_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)total_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)(uint32_t)total_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)total_bytes);

  uint8_t row_in[512], row_out[512];
  uint64_t off = 0u;
  int32_t rc;

  /* Horizontal 5-tap pass: [1, 4, 6, 4, 1] + 8 >> 4 */
  for (int32_t y = 0; y < height; y++) {
    uint64_t srow = src_va + (uint64_t)(uint32_t)(y * row_bytes);
    if (kwfex_gva_surf2d_cache_read(&sc, srow, row_bytes, &off) == row_bytes) {
      kwfex_back_copy_b2p(row_in, off, row_bytes);
    } else if ((rc = gva_read_bytes_checked(srow, row_in, row_bytes)) != 0) {
      return rc;
    }
    uint8_t *trow = z3_gauss_tmp + y * row_bytes;
    int32_t x = 0;
    while (x < width && x < 2) {
      int32_t x0 = z3_clamp_i32(x - 2, width - 1);
      int32_t x1 = z3_clamp_i32(x - 1, width - 1);
      int32_t x2 = x;
      int32_t x3 = z3_clamp_i32(x + 1, width - 1);
      int32_t x4 = z3_clamp_i32(x + 2, width - 1);
      for (int32_t ch = 0; ch < 4; ch++) {
        uint32_t sum = (uint32_t)row_in[x0 * 4 + ch]
                     + 4u * (uint32_t)row_in[x1 * 4 + ch]
                     + 6u * (uint32_t)row_in[x2 * 4 + ch]
                     + 4u * (uint32_t)row_in[x3 * 4 + ch]
                     + (uint32_t)row_in[x4 * 4 + ch]
                     + 8u;
        trow[x * 4 + ch] = (uint8_t)(sum >> 4);
      }
      x++;
    }
#ifdef __wasm_simd128__
    while (x + 6 <= width) {
      v128_t v0 = wasm_v128_load(row_in + (x - 2) * 4);
      v128_t v1 = wasm_v128_load(row_in + (x - 1) * 4);
      v128_t v2 = wasm_v128_load(row_in + x * 4);
      v128_t v3 = wasm_v128_load(row_in + (x + 1) * 4);
      v128_t v4 = wasm_v128_load(row_in + (x + 2) * 4);
      wasm_v128_store(trow + x * 4, z3_gauss5_u8x16_v128(v0, v1, v2, v3, v4));
      x += 4;
    }
#endif
    while (x < width) {
      int32_t x0 = z3_clamp_i32(x - 2, width - 1);
      int32_t x1 = z3_clamp_i32(x - 1, width - 1);
      int32_t x2 = x;
      int32_t x3 = z3_clamp_i32(x + 1, width - 1);
      int32_t x4 = z3_clamp_i32(x + 2, width - 1);
      for (int32_t ch = 0; ch < 4; ch++) {
        uint32_t sum = (uint32_t)row_in[x0 * 4 + ch]
                     + 4u * (uint32_t)row_in[x1 * 4 + ch]
                     + 6u * (uint32_t)row_in[x2 * 4 + ch]
                     + 4u * (uint32_t)row_in[x3 * 4 + ch]
                     + (uint32_t)row_in[x4 * 4 + ch]
                     + 8u;
        trow[x * 4 + ch] = (uint8_t)(sum >> 4);
      }
      x++;
    }
  }

  /* Vertical 5-tap pass: [1, 4, 6, 4, 1] + 8 >> 4 */
  for (int32_t y = 0; y < height; y++) {
    const uint8_t *r0 = z3_gauss_tmp + z3_clamp_i32(y - 2, height - 1) * row_bytes;
    const uint8_t *r1 = z3_gauss_tmp + z3_clamp_i32(y - 1, height - 1) * row_bytes;
    const uint8_t *r2 = z3_gauss_tmp + y * row_bytes;
    const uint8_t *r3 = z3_gauss_tmp + z3_clamp_i32(y + 1, height - 1) * row_bytes;
    const uint8_t *r4 = z3_gauss_tmp + z3_clamp_i32(y + 2, height - 1) * row_bytes;
    int32_t i = 0;
#ifdef __wasm_simd128__
    while (i + 16 <= row_bytes) {
      v128_t v0 = wasm_v128_load(r0 + i);
      v128_t v1 = wasm_v128_load(r1 + i);
      v128_t v2 = wasm_v128_load(r2 + i);
      v128_t v3 = wasm_v128_load(r3 + i);
      v128_t v4 = wasm_v128_load(r4 + i);
      wasm_v128_store(row_out + i, z3_gauss5_u8x16_v128(v0, v1, v2, v3, v4));
      i += 16;
    }
#endif
    while (i < row_bytes) {
      uint32_t sum = (uint32_t)r0[i] + 4u * (uint32_t)r1[i] + 6u * (uint32_t)r2[i]
                   + 4u * (uint32_t)r3[i] + (uint32_t)r4[i] + 8u;
      row_out[i] = (uint8_t)(sum >> 4);
      i++;
    }
    uint64_t drow = dst_va + (uint64_t)(uint32_t)(y * row_bytes);
    if (kwfex_gva_surf2d_cache_write(&dc, drow, row_bytes, &off) == row_bytes) {
      kwfex_back_copy_p2b(off, row_out, row_bytes);
    } else if ((rc = gva_write_bytes_checked(drow, row_out, row_bytes)) != 0) {
      return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_bitset_ops_v128_guestva(
    uint64_t dst_va, uint64_t a_va, uint64_t b_va, int32_t byte_len, int32_t op) {
  if (byte_len < 0 || byte_len > 65536 || op < 0 || op > 3) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (byte_len == 0) return 0;

  int32_t pf;
  if (op != 3 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)byte_len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(a_va, (uint64_t)(uint32_t)byte_len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(b_va, (uint64_t)(uint32_t)byte_len)) != 0) return pf;

  kwfex_gva_surf2d_cache_t ac, bc, dc;
  kwfex_gva_surf2d_cache_init(&ac, a_va + (uint64_t)(uint32_t)byte_len);
  kwfex_gva_surf2d_cache_init(&bc, b_va + (uint64_t)(uint32_t)byte_len);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)byte_len);

  uint32_t total_pop = 0u;
  int32_t pos = 0;
  while (pos < byte_len) {
    int32_t chunk = byte_len - pos < 4096 ? byte_len - pos : 4096;
    uint64_t oa = 0u, ob = 0u, od = 0u;
    int32_t ha = kwfex_gva_surf2d_cache_read(&ac, a_va + (uint64_t)(uint32_t)pos, chunk, &oa);
    int32_t hb = kwfex_gva_surf2d_cache_read(&bc, b_va + (uint64_t)(uint32_t)pos, chunk, &ob);
    int32_t hd = (op == 3) ? chunk : kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)pos, chunk, &od);
    if (ha == chunk && hb == chunk && hd == chunk) {
      int32_t i = 0;
#ifdef __wasm_simd128__
      v128_t acc = wasm_i32x4_splat(0);
      while (i + 16 <= chunk) {
        v128_t va = kwfex_back_load_v128(oa + (uint64_t)(uint32_t)i);
        v128_t vb = kwfex_back_load_v128(ob + (uint64_t)(uint32_t)i);
        if (op == 0) {
          kwfex_back_store_v128(od + (uint64_t)(uint32_t)i, wasm_v128_and(va, vb));
        } else if (op == 1) {
          kwfex_back_store_v128(od + (uint64_t)(uint32_t)i, wasm_v128_or(va, vb));
        } else if (op == 2) {
          kwfex_back_store_v128(od + (uint64_t)(uint32_t)i, wasm_v128_xor(va, vb));
        } else {
          v128_t pc = wasm_i8x16_popcnt(wasm_v128_and(va, vb));
          v128_t p16 = wasm_u16x8_extadd_pairwise_u8x16(pc);
          acc = wasm_i32x4_add(acc, wasm_u32x4_extadd_pairwise_u16x8(p16));
        }
        i += 16;
      }
      if (op == 3) {
        uint32_t lanes[4];
        wasm_v128_store(lanes, acc);
        total_pop += lanes[0] + lanes[1] + lanes[2] + lanes[3];
      }
#endif
      while (i < chunk) {
        uint8_t ba = kwfex_back_load_u8(oa + (uint64_t)(uint32_t)i);
        uint8_t bb = kwfex_back_load_u8(ob + (uint64_t)(uint32_t)i);
        if (op == 0) kwfex_back_store_u8(od + (uint64_t)(uint32_t)i, (uint32_t)(ba & bb));
        else if (op == 1) kwfex_back_store_u8(od + (uint64_t)(uint32_t)i, (uint32_t)(ba | bb));
        else if (op == 2) kwfex_back_store_u8(od + (uint64_t)(uint32_t)i, (uint32_t)(ba ^ bb));
        else {
          uint8_t x = (uint8_t)(ba & bb);
          while (x) { x &= (uint8_t)(x - 1u); total_pop++; }
        }
        i++;
      }
      pos += chunk;
    } else {
      uint8_t ta[256], tb[256], td[256];
      int32_t sub = chunk < 256 ? chunk : 256;
      int32_t rc;
      if ((rc = gva_read_bytes_checked(a_va + (uint64_t)(uint32_t)pos, ta, sub)) != 0) return rc;
      if ((rc = gva_read_bytes_checked(b_va + (uint64_t)(uint32_t)pos, tb, sub)) != 0) return rc;
      for (int32_t i = 0; i < sub; i++) {
        if (op == 0) td[i] = (uint8_t)(ta[i] & tb[i]);
        else if (op == 1) td[i] = (uint8_t)(ta[i] | tb[i]);
        else if (op == 2) td[i] = (uint8_t)(ta[i] ^ tb[i]);
        else {
          uint8_t x = (uint8_t)(ta[i] & tb[i]);
          while (x) { x &= (uint8_t)(x - 1u); total_pop++; }
        }
      }
      if (op != 3 && (rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, td, sub)) != 0) return rc;
      pos += sub;
    }
  }
  return (op == 3) ? (int32_t)total_pop : KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_YUV420_SNAPPY_SHA512_LTO_CHECK:
 *   1. portable_yuv420_to_rgba_v128_guestva: 3-plane YUV420P -> RGBA8888 BT.709
 *      Q5 fixed-point v128 i16x8 SIMD (0 extract_lane/replace_lane, 0 B staging).
 *   2. portable_snappy_crc32c_lto_guestva: Zero-copy Snappy block decompressor
 *      with overlapping RLE (off=1,2,4) & cross-page copies + fused masked
 *      Castagnoli CRC32C (reusing g_crc32c_tbl, corrupt/truncated -> -8).
 *   3. Reuses existing portable_sha512_guestva (FIPS 180-4 SHA-512, line 6232).
 * ============================================================================ */
static inline uint8_t z3_clamp_u8_i32(int32_t v) {
  if (v < 0) return 0u;
  if (v > 255) return 255u;
  return (uint8_t)v;
}

int32_t portable_yuv420_to_rgba_v128_guestva(
    uint64_t dst_va, uint64_t y_va, uint64_t u_va, uint64_t v_va,
    int32_t width, int32_t height) {
  if (width < 2 || width > 256 || (width & 1) != 0 ||
      height < 2 || height > 256 || (height & 1) != 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t uv_w = width >> 1;
  int32_t y_bytes = width * height;
  int32_t uv_bytes = uv_w * (height >> 1);
  int32_t dst_bytes = y_bytes * 4;

  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(y_va, (uint64_t)(uint32_t)y_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(u_va, (uint64_t)(uint32_t)uv_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(v_va, (uint64_t)(uint32_t)uv_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t yc, uc, vc, dc;
  kwfex_gva_surf2d_cache_init(&yc, y_va + (uint64_t)(uint32_t)y_bytes);
  kwfex_gva_surf2d_cache_init(&uc, u_va + (uint64_t)(uint32_t)uv_bytes);
  kwfex_gva_surf2d_cache_init(&vc, v_va + (uint64_t)(uint32_t)uv_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)dst_bytes);

#ifdef __wasm_simd128__
  const v128_t v_c16  = wasm_i16x8_splat(16);
  const v128_t v_c128 = wasm_i16x8_splat(128);
  const v128_t v_c37  = wasm_i16x8_splat(37);
  const v128_t v_c57  = wasm_i16x8_splat(57);
  const v128_t v_c7   = wasm_i16x8_splat(7);
  const v128_t v_c17  = wasm_i16x8_splat(17);
  const v128_t v_c68  = wasm_i16x8_splat(68);
  const v128_t v_a255 = wasm_i8x16_splat((int8_t)-1);
#endif

  int32_t rb_dst = width * 4;
  for (int32_t y = 0; y < height; y++) {
    uint64_t yrow = y_va + (uint64_t)(uint32_t)(y * width);
    uint64_t urow = u_va + (uint64_t)(uint32_t)((y >> 1) * uv_w);
    uint64_t vrow = v_va + (uint64_t)(uint32_t)((y >> 1) * uv_w);
    uint64_t drow = dst_va + (uint64_t)(uint32_t)(y * rb_dst);
    uint64_t oy = 0u, ou = 0u, ov = 0u, od = 0u;
    if (kwfex_gva_surf2d_cache_read(&yc, yrow, width, &oy) == width &&
        kwfex_gva_surf2d_cache_read(&uc, urow, uv_w, &ou) == uv_w &&
        kwfex_gva_surf2d_cache_read(&vc, vrow, uv_w, &ov) == uv_w &&
        kwfex_gva_surf2d_cache_write(&dc, drow, rb_dst, &od) == rb_dst) {
      int32_t x = 0;
#ifdef __wasm_simd128__
      while (x + 8 <= width) {
        uint64_t y8 = kwfex_back_load_u64(oy + (uint64_t)(uint32_t)x);
        uint32_t u4 = kwfex_back_load_u32(ou + (uint64_t)(uint32_t)(x >> 1));
        uint32_t v4 = kwfex_back_load_u32(ov + (uint64_t)(uint32_t)(x >> 1));
        v128_t yv = wasm_u16x8_extend_low_u8x16(wasm_u64x2_splat(y8));
        v128_t uv_raw = wasm_i32x4_splat((int32_t)u4);
        v128_t vv_raw = wasm_i32x4_splat((int32_t)v4);
        v128_t uv_dup = wasm_i8x16_shuffle(uv_raw, uv_raw, 0,0,1,1,2,2,3,3, 0,0,1,1,2,2,3,3);
        v128_t vv_dup = wasm_i8x16_shuffle(vv_raw, vv_raw, 0,0,1,1,2,2,3,3, 0,0,1,1,2,2,3,3);
        v128_t C = wasm_i16x8_sub(yv, v_c16);
        v128_t D = wasm_i16x8_sub(wasm_u16x8_extend_low_u8x16(uv_dup), v_c128);
        v128_t E = wasm_i16x8_sub(wasm_u16x8_extend_low_u8x16(vv_dup), v_c128);
        v128_t y_term = wasm_i16x8_add(wasm_i16x8_mul(v_c37, C), v_c16);
        v128_t r16 = wasm_i16x8_shr(wasm_i16x8_add(y_term, wasm_i16x8_mul(v_c57, E)), 5);
        v128_t g16 = wasm_i16x8_shr(
            wasm_i16x8_sub(wasm_i16x8_sub(y_term, wasm_i16x8_mul(v_c7, D)), wasm_i16x8_mul(v_c17, E)), 5);
        v128_t b16 = wasm_i16x8_shr(wasm_i16x8_add(y_term, wasm_i16x8_mul(v_c68, D)), 5);
        v128_t r8 = wasm_u8x16_narrow_i16x8(r16, r16);
        v128_t g8 = wasm_u8x16_narrow_i16x8(g16, g16);
        v128_t b8 = wasm_u8x16_narrow_i16x8(b16, b16);
        v128_t rg = wasm_i8x16_shuffle(r8, g8, 0,16, 1,17, 2,18, 3,19, 4,20, 5,21, 6,22, 7,23);
        v128_t ba = wasm_i8x16_shuffle(b8, v_a255, 0,16, 1,17, 2,18, 3,19, 4,20, 5,21, 6,22, 7,23);
        v128_t px0 = wasm_i8x16_shuffle(rg, ba, 0,1,16,17, 2,3,18,19, 4,5,20,21, 6,7,22,23);
        v128_t px1 = wasm_i8x16_shuffle(rg, ba, 8,9,24,25, 10,11,26,27, 12,13,28,29, 14,15,30,31);
        kwfex_back_store_v128(od + (uint64_t)(uint32_t)(x * 4), px0);
        kwfex_back_store_v128(od + (uint64_t)(uint32_t)(x * 4 + 16), px1);
        x += 8;
      }
#endif
      while (x < width) {
        int32_t C = (int32_t)kwfex_back_load_u8(oy + (uint64_t)(uint32_t)x) - 16;
        int32_t D = (int32_t)kwfex_back_load_u8(ou + (uint64_t)(uint32_t)(x >> 1)) - 128;
        int32_t E = (int32_t)kwfex_back_load_u8(ov + (uint64_t)(uint32_t)(x >> 1)) - 128;
        int32_t yt = 37 * C + 16;
        kwfex_back_store_u8(od + (uint64_t)(uint32_t)(x * 4 + 0), z3_clamp_u8_i32((yt + 57 * E) >> 5));
        kwfex_back_store_u8(od + (uint64_t)(uint32_t)(x * 4 + 1), z3_clamp_u8_i32((yt - 7 * D - 17 * E) >> 5));
        kwfex_back_store_u8(od + (uint64_t)(uint32_t)(x * 4 + 2), z3_clamp_u8_i32((yt + 68 * D) >> 5));
        kwfex_back_store_u8(od + (uint64_t)(uint32_t)(x * 4 + 3), 255u);
        x++;
      }
    } else {
      uint8_t yb[256], ub[128], vb[128], db[1024];
      int32_t rc;
      if ((rc = gva_read_bytes_checked(yrow, yb, width)) != 0) return rc;
      if ((rc = gva_read_bytes_checked(urow, ub, uv_w)) != 0) return rc;
      if ((rc = gva_read_bytes_checked(vrow, vb, uv_w)) != 0) return rc;
      for (int32_t x = 0; x < width; x++) {
        int32_t C = (int32_t)yb[x] - 16;
        int32_t D = (int32_t)ub[x >> 1] - 128;
        int32_t E = (int32_t)vb[x >> 1] - 128;
        int32_t yt = 37 * C + 16;
        db[x * 4 + 0] = z3_clamp_u8_i32((yt + 57 * E) >> 5);
        db[x * 4 + 1] = z3_clamp_u8_i32((yt - 7 * D - 17 * E) >> 5);
        db[x * 4 + 2] = z3_clamp_u8_i32((yt + 68 * D) >> 5);
        db[x * 4 + 3] = 255u;
      }
      if ((rc = gva_write_bytes_checked(drow, db, rb_dst)) != 0) return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

static inline int32_t z3_snappy_read_u8(
    kwfex_gva_surf2d_cache_t *sc, uint64_t src_va, uint32_t src_len,
    uint32_t *pos, uint8_t *out) {
  if (*pos >= src_len) return -8;
  uint64_t off = 0u;
  if (kwfex_gva_surf2d_cache_read(sc, src_va + (uint64_t)(*pos), 1, &off) == 1) {
    *out = (uint8_t)kwfex_back_load_u8(off);
  } else if (gva_read_bytes_checked(src_va + (uint64_t)(*pos), out, 1) != 0) {
    return -8;
  }
  (*pos)++;
  return 0;
}

int32_t portable_snappy_crc32c_lto_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, uint64_t out_crc_va) {
  if (dst_cap < 0 || src_len <= 0) return -8;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(out_crc_va, 4u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  crc32c_init_tables();
  kwfex_gva_surf2d_cache_t sc, dc, drc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)(uint32_t)src_len);

  uint32_t spos = 0u, ulen_total = (uint32_t)src_len;
  uint32_t uncomp_len = 0u, shift = 0u;
  for (;;) {
    uint8_t b = 0u;
    if (z3_snappy_read_u8(&sc, src_va, ulen_total, &spos, &b) != 0) return -8;
    if (shift >= 32u || (shift == 28u && (b & 0x70u) != 0u)) return -8;
    uncomp_len |= (uint32_t)(b & 0x7fu) << shift;
    if ((b & 0x80u) == 0u) break;
    shift += 7u;
  }
  if (uncomp_len > (uint32_t)dst_cap) return -8;
  if (uncomp_len > 0u) {
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)uncomp_len)) != 0) return pf;
  }
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)uncomp_len);
  kwfex_gva_surf2d_cache_init(&drc, dst_va + (uint64_t)uncomp_len);

  uint32_t dpos = 0u, crc = 0xffffffffu;
  while (spos < ulen_total) {
    uint8_t tag = 0u;
    if (z3_snappy_read_u8(&sc, src_va, ulen_total, &spos, &tag) != 0) return -8;
    uint32_t type = (uint32_t)(tag & 3u);
    if (type == 0u) { /* Literal */
      uint32_t lcode = (uint32_t)(tag >> 2);
      uint32_t lit_len = 0u;
      if (lcode < 60u) {
        lit_len = lcode + 1u;
      } else {
        uint32_t nb = lcode - 59u;
        for (uint32_t k = 0u; k < nb; k++) {
          uint8_t eb = 0u;
          if (z3_snappy_read_u8(&sc, src_va, ulen_total, &spos, &eb) != 0) return -8;
          lit_len |= (uint32_t)eb << (k * 8u);
        }
        lit_len += 1u;
      }
      if (lit_len == 0u || lit_len > ulen_total - spos || lit_len > uncomp_len - dpos) return -8;
      for (uint32_t k = 0u; k < lit_len; k++) {
        uint8_t ch = 0u;
        if (z3_snappy_read_u8(&sc, src_va, ulen_total, &spos, &ch) != 0) return -8;
        uint64_t od = 0u;
        if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)dpos, 1, &od) == 1) {
          kwfex_back_store_u8(od, (uint32_t)ch);
        } else if (gva_write_bytes_checked(dst_va + (uint64_t)dpos, &ch, 1) != 0) {
          return -8;
        }
        crc = (crc >> 8) ^ g_crc32c_tbl[0][(crc ^ (uint32_t)ch) & 0xffu];
        dpos++;
      }
    } else { /* Copy tag 1/2/3 */
      uint32_t clen = 0u, offset = 0u;
      if (type == 1u) {
        clen = ((uint32_t)(tag >> 2) & 7u) + 4u;
        uint8_t b1 = 0u;
        if (z3_snappy_read_u8(&sc, src_va, ulen_total, &spos, &b1) != 0) return -8;
        offset = (((uint32_t)(tag >> 5)) << 8) | (uint32_t)b1;
      } else if (type == 2u) {
        clen = (uint32_t)(tag >> 2) + 1u;
        uint8_t b0 = 0u, b1 = 0u;
        if (z3_snappy_read_u8(&sc, src_va, ulen_total, &spos, &b0) != 0) return -8;
        if (z3_snappy_read_u8(&sc, src_va, ulen_total, &spos, &b1) != 0) return -8;
        offset = (uint32_t)b0 | ((uint32_t)b1 << 8);
      } else {
        clen = (uint32_t)(tag >> 2) + 1u;
        for (uint32_t k = 0u; k < 4u; k++) {
          uint8_t eb = 0u;
          if (z3_snappy_read_u8(&sc, src_va, ulen_total, &spos, &eb) != 0) return -8;
          offset |= (uint32_t)eb << (k * 8u);
        }
      }
      if (offset == 0u || offset > dpos || clen > uncomp_len - dpos) return -8;
      for (uint32_t k = 0u; k < clen; k++) {
        uint8_t ch = 0u;
        uint64_t rva = dst_va + (uint64_t)(dpos - offset);
        uint64_t orv = 0u, od = 0u;
        if (kwfex_gva_surf2d_cache_read(&drc, rva, 1, &orv) == 1) {
          ch = (uint8_t)kwfex_back_load_u8(orv);
        } else if (gva_read_bytes_checked(rva, &ch, 1) != 0) {
          return -8;
        }
        if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)dpos, 1, &od) == 1) {
          kwfex_back_store_u8(od, (uint32_t)ch);
        } else if (gva_write_bytes_checked(dst_va + (uint64_t)dpos, &ch, 1) != 0) {
          return -8;
        }
        crc = (crc >> 8) ^ g_crc32c_tbl[0][(crc ^ (uint32_t)ch) & 0xffu];
        dpos++;
      }
    }
  }
  if (dpos != uncomp_len) return -8;
  uint32_t raw_crc = ~crc;
  uint32_t masked = ((raw_crc >> 15) | (raw_crc << 17)) + 0xa282ead8u;
  uint8_t mb[4] = {
    (uint8_t)(masked & 0xffu),
    (uint8_t)((masked >> 8) & 0xffu),
    (uint8_t)((masked >> 16) & 0xffu),
    (uint8_t)((masked >> 24) & 0xffu),
  };
  int32_t wc = gva_write_bytes_checked(out_crc_va, mb, 4);
  if (wc != 0) return wc;
  return (int32_t)uncomp_len;
}

/* ============================================================================
 * Z3_PNGENC_DELTAVARINT_SGEMM_LTO_CHECK:
 *   1. portable_png_encode_lto_guestva: Streaming RFC 2083 PNG encoder
 *      (signature + IHDR + Paeth-filtered zlib/DEFLATE IDAT + IEND with IEEE
 *      CRC-32 & Adler-32; 1 KiB stack, 0 B IDAT staging, reuses z3_paeth_pred
 *      & z3_crc32_ieee_priv).
 *   2. portable_delta_varint_lto_guestva: Zero-copy columnar Delta + ZigZag +
 *      LEB128 varint64 round-trip encoder & decoder over 8,192 int64 values
 *      (64 KiB, UB-free C11, hits <= 4).
 *   3. portable_sgemm64_v128_guestva: 64x64 f32 matrix-matrix multiply C=A*B
 *      directly on GuestVA backing memory in pure f32x4 SIMD (0 extract_lane/
 *      replace_lane, hits <= 4).
 * ============================================================================ */
static inline uint32_t z3_ieee_crc_step(uint32_t crc, uint8_t b) {
  crc ^= (uint32_t)b;
  for (int32_t k = 0; k < 8; k++) {
    crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
  }
  return crc;
}

static inline int32_t z3_png_emit_u8(
    kwfex_gva_surf2d_cache_t *dc, uint64_t dst_va, uint32_t *pos, uint8_t b) {
  uint64_t od = 0u;
  uint64_t va = dst_va + (uint64_t)(*pos);
  if (kwfex_gva_surf2d_cache_write(dc, va, 1, &od) == 1) {
    kwfex_back_store_u8(od, (uint32_t)b);
  } else {
    int32_t rc = gva_write_bytes_checked(va, &b, 1);
    if (rc != 0) return rc;
  }
  (*pos)++;
  return 0;
}

static inline int32_t z3_png_emit_be32(
    kwfex_gva_surf2d_cache_t *dc, uint64_t dst_va, uint32_t *pos, uint32_t v) {
  uint8_t b[4] = {
    (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v
  };
  for (int32_t i = 0; i < 4; i++) {
    int32_t rc = z3_png_emit_u8(dc, dst_va, pos, b[i]);
    if (rc != 0) return rc;
  }
  return 0;
}

int32_t portable_png_encode_lto_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t rgba_va, int32_t width, int32_t height) {
  if (width <= 0 || width > 128 || height <= 0 || height > 128 || dst_cap < 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t row_bytes = (uint32_t)(width * 4);
  uint32_t rgba_bytes = row_bytes * (uint32_t)height;
  uint32_t raw_bytes = (1u + row_bytes) * (uint32_t)height;
  uint32_t n_blocks = (raw_bytes + 65534u) / 65535u;
  uint32_t idat_len = 2u + n_blocks * 5u + raw_bytes + 4u;
  uint32_t out_needed = 8u + 25u + (12u + idat_len) + 12u;
  if (out_needed > (uint32_t)dst_cap) return -KWFEX_GVA_ST_OVERFLOW;

  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)out_needed)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(rgba_va, (uint64_t)rgba_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, rgba_va + (uint64_t)rgba_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)out_needed);

  uint32_t pos = 0u;
  int32_t rc;
  /* 1. PNG Signature */
  static const uint8_t sig[8] = { 0x89u, 0x50u, 0x4eu, 0x47u, 0x0du, 0x0au, 0x1au, 0x0au };
  for (int32_t i = 0; i < 8; i++) {
    if ((rc = z3_png_emit_u8(&dc, dst_va, &pos, sig[i])) != 0) return rc;
  }

  /* 2. IHDR chunk */
  uint8_t ihdr[17] = {
    'I', 'H', 'D', 'R',
    (uint8_t)((uint32_t)width >> 24), (uint8_t)((uint32_t)width >> 16),
    (uint8_t)((uint32_t)width >> 8),  (uint8_t)(uint32_t)width,
    (uint8_t)((uint32_t)height >> 24), (uint8_t)((uint32_t)height >> 16),
    (uint8_t)((uint32_t)height >> 8),  (uint8_t)(uint32_t)height,
    8u, 6u, 0u, 0u, 0u
  };
  if ((rc = z3_png_emit_be32(&dc, dst_va, &pos, 13u)) != 0) return rc;
  for (int32_t i = 0; i < 17; i++) {
    if ((rc = z3_png_emit_u8(&dc, dst_va, &pos, ihdr[i])) != 0) return rc;
  }
  if ((rc = z3_png_emit_be32(&dc, dst_va, &pos, z3_crc32_ieee_priv(ihdr, 17))) != 0) return rc;

  /* 3. IDAT chunk (zlib RFC 1950 + stored DEFLATE + Paeth filter + Adler-32) */
  if ((rc = z3_png_emit_be32(&dc, dst_va, &pos, idat_len)) != 0) return rc;
  uint32_t idat_crc = 0xffffffffu;
  static const uint8_t idat_hdr[6] = { 'I', 'D', 'A', 'T', 0x78u, 0x01u };
  for (int32_t i = 0; i < 6; i++) {
    if ((rc = z3_png_emit_u8(&dc, dst_va, &pos, idat_hdr[i])) != 0) return rc;
    idat_crc = z3_ieee_crc_step(idat_crc, idat_hdr[i]);
  }

  uint8_t prev_row[512], cur_row[512];
  for (uint32_t i = 0u; i < row_bytes; i++) prev_row[i] = 0u;
  uint32_t raw_rem = raw_bytes, blk_rem = 0u;
  uint32_t adler_s1 = 1u, adler_s2 = 0u;
  uint64_t off = 0u;

  for (int32_t y = 0; y < height; y++) {
    uint64_t rva = rgba_va + (uint64_t)((uint32_t)y * row_bytes);
    if (kwfex_gva_surf2d_cache_read(&sc, rva, (int32_t)row_bytes, &off) == (int32_t)row_bytes) {
      kwfex_back_copy_b2p(cur_row, off, (int32_t)row_bytes);
    } else if ((rc = gva_read_bytes_checked(rva, cur_row, (int32_t)row_bytes)) != 0) {
      return rc;
    }
    for (uint32_t x = 0u; x <= row_bytes; x++) {
      if (blk_rem == 0u) {
        uint32_t blk = raw_rem < 65535u ? raw_rem : 65535u;
        uint8_t bh[5] = {
          (uint8_t)(raw_rem <= 65535u ? 1u : 0u),
          (uint8_t)(blk & 0xffu),
          (uint8_t)((blk >> 8) & 0xffu),
          (uint8_t)((~blk) & 0xffu),
          (uint8_t)(((~blk) >> 8) & 0xffu),
        };
        for (int32_t k = 0; k < 5; k++) {
          if ((rc = z3_png_emit_u8(&dc, dst_va, &pos, bh[k])) != 0) return rc;
          idat_crc = z3_ieee_crc_step(idat_crc, bh[k]);
        }
        blk_rem = blk;
      }
      uint8_t fb;
      if (x == 0u) {
        fb = 4u; /* Paeth filter type */
      } else {
        uint32_t idx = x - 1u;
        int32_t a = idx >= 4u ? (int32_t)cur_row[idx - 4u] : 0;
        int32_t b = (int32_t)prev_row[idx];
        int32_t c = idx >= 4u ? (int32_t)prev_row[idx - 4u] : 0;
        fb = (uint8_t)((int32_t)cur_row[idx] - (int32_t)z3_paeth_pred(a, b, c));
      }
      if ((rc = z3_png_emit_u8(&dc, dst_va, &pos, fb)) != 0) return rc;
      idat_crc = z3_ieee_crc_step(idat_crc, fb);
      adler_s1 += (uint32_t)fb;
      if (adler_s1 >= 65521u) adler_s1 -= 65521u;
      adler_s2 += adler_s1;
      if (adler_s2 >= 65521u) adler_s2 -= 65521u;
      blk_rem--;
      raw_rem--;
    }
    for (uint32_t i = 0u; i < row_bytes; i++) prev_row[i] = cur_row[i];
  }

  uint32_t adler = (adler_s2 << 16) | adler_s1;
  uint8_t ab[4] = {
    (uint8_t)(adler >> 24), (uint8_t)(adler >> 16), (uint8_t)(adler >> 8), (uint8_t)adler
  };
  for (int32_t i = 0; i < 4; i++) {
    if ((rc = z3_png_emit_u8(&dc, dst_va, &pos, ab[i])) != 0) return rc;
    idat_crc = z3_ieee_crc_step(idat_crc, ab[i]);
  }
  if ((rc = z3_png_emit_be32(&dc, dst_va, &pos, idat_crc ^ 0xffffffffu)) != 0) return rc;

  /* 4. IEND chunk */
  static const uint8_t iend[12] = {
    0u, 0u, 0u, 0u, 'I', 'E', 'N', 'D', 0xaeu, 0x42u, 0x60u, 0x82u
  };
  for (int32_t i = 0; i < 12; i++) {
    if ((rc = z3_png_emit_u8(&dc, dst_va, &pos, iend[i])) != 0) return rc;
  }
  return (int32_t)pos;
}

int32_t portable_delta_varint_lto_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t out_i64_va,
    uint64_t src_i64_va, int32_t count) {
  if (count < 0 || count > 8192 || dst_cap < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return 0;
  uint32_t i64_bytes = (uint32_t)count * 8u;
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (out_i64_va != 0u && (pf = kwfex_raw_preflight_write_span(out_i64_va, (uint64_t)i64_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_i64_va, (uint64_t)i64_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc, rc_enc, oc;
  kwfex_gva_surf2d_cache_init(&sc, src_i64_va + (uint64_t)i64_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)dst_cap);

  /* Encode: Delta -> ZigZag (UB-free) -> LEB128 varint64 */
  uint64_t prev = 0u;
  uint32_t enc_pos = 0u;
  for (int32_t i = 0; i < count; i++) {
    uint64_t off = 0u, val = 0u;
    uint64_t sva = src_i64_va + (uint64_t)((uint32_t)i * 8u);
    if (kwfex_gva_surf2d_cache_read(&sc, sva, 8, &off) == 8) {
      val = kwfex_back_load_u64(off);
    } else {
      int32_t rr = gva_read_bytes_checked(sva, (uint8_t *)&val, 8);
      if (rr != 0) return rr;
    }
    uint64_t du = val - prev;
    prev = val;
    uint64_t zz = (du << 1) ^ (uint64_t)(-(int64_t)(du >> 63));
    for (;;) {
      if (enc_pos >= (uint32_t)dst_cap) return -8;
      uint8_t b = (uint8_t)(zz & 0x7fu);
      zz >>= 7;
      if (zz != 0u) b |= 0x80u;
      uint64_t od = 0u;
      uint64_t dva = dst_va + (uint64_t)enc_pos;
      if (kwfex_gva_surf2d_cache_write(&dc, dva, 1, &od) == 1) {
        kwfex_back_store_u8(od, (uint32_t)b);
      } else {
        int32_t wr = gva_write_bytes_checked(dva, &b, 1);
        if (wr != 0) return wr;
      }
      enc_pos++;
      if (zz == 0u) break;
    }
  }

  /* Optional decode round-trip directly to out_i64_va */
  if (out_i64_va != 0u) {
    kwfex_gva_surf2d_cache_init(&rc_enc, dst_va + (uint64_t)enc_pos);
    kwfex_gva_surf2d_cache_init(&oc, out_i64_va + (uint64_t)i64_bytes);
    uint32_t rpos = 0u;
    uint64_t dprev = 0u;
    for (int32_t i = 0; i < count; i++) {
      uint64_t zz = 0u;
      uint32_t shift = 0u;
      for (;;) {
        if (rpos >= enc_pos || shift >= 70u) return -8;
        uint8_t b = 0u;
        uint64_t roff = 0u;
        uint64_t rva = dst_va + (uint64_t)rpos;
        if (kwfex_gva_surf2d_cache_read(&rc_enc, rva, 1, &roff) == 1) {
          b = (uint8_t)kwfex_back_load_u8(roff);
        } else if (gva_read_bytes_checked(rva, &b, 1) != 0) {
          return -8;
        }
        rpos++;
        zz |= (uint64_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0u) break;
        shift += 7u;
      }
      uint64_t du = (zz >> 1) ^ (uint64_t)(-(int64_t)(zz & 1u));
      uint64_t val = dprev + du;
      dprev = val;
      uint64_t ooff = 0u;
      uint64_t ova = out_i64_va + (uint64_t)((uint32_t)i * 8u);
      if (kwfex_gva_surf2d_cache_write(&oc, ova, 8, &ooff) == 8) {
        kwfex_back_store_u64(ooff, val);
      } else {
        int32_t wr = gva_write_bytes_checked(ova, (const uint8_t *)&val, 8);
        if (wr != 0) return wr;
      }
    }
    if (rpos != enc_pos) return -8;
  }
  return (int32_t)enc_pos;
}

int32_t portable_sgemm64_v128_guestva(
    uint64_t c_va, uint64_t a_va, uint64_t b_va, int32_t n) {
  if (n <= 0 || n > 64) return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t mat_bytes = (uint32_t)(n * n) * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(c_va, (uint64_t)mat_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(a_va, (uint64_t)mat_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(b_va, (uint64_t)mat_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t ac, bc, cc;
  kwfex_gva_surf2d_cache_init(&ac, a_va + (uint64_t)mat_bytes);
  kwfex_gva_surf2d_cache_init(&bc, b_va + (uint64_t)mat_bytes);
  kwfex_gva_surf2d_cache_init(&cc, c_va + (uint64_t)mat_bytes);

  uint64_t oa = 0u, ob = 0u, oc = 0u;
  if (kwfex_gva_surf2d_cache_read(&ac, a_va, (int32_t)mat_bytes, &oa) == (int32_t)mat_bytes &&
      kwfex_gva_surf2d_cache_read(&bc, b_va, (int32_t)mat_bytes, &ob) == (int32_t)mat_bytes &&
      kwfex_gva_surf2d_cache_write(&cc, c_va, (int32_t)mat_bytes, &oc) == (int32_t)mat_bytes) {
    for (int32_t i = 0; i < n; i++) {
      int32_t j = 0;
#ifdef __wasm_simd128__
      while (j + 4 <= n) {
        v128_t acc = wasm_f32x4_splat(0.0f);
        for (int32_t k = 0; k < n; k++) {
          float aik = kwfex_back_load_f32(oa + (uint64_t)((uint32_t)(i * n + k) * 4u));
          v128_t vb = kwfex_back_load_v128(ob + (uint64_t)((uint32_t)(k * n + j) * 4u));
          acc = wasm_f32x4_add(acc, wasm_f32x4_mul(wasm_f32x4_splat(aik), vb));
        }
        kwfex_back_store_v128(oc + (uint64_t)((uint32_t)(i * n + j) * 4u), acc);
        j += 4;
      }
#endif
      while (j < n) {
        float acc = 0.0f;
        for (int32_t k = 0; k < n; k++) {
          float aik = kwfex_back_load_f32(oa + (uint64_t)((uint32_t)(i * n + k) * 4u));
          float bkj = kwfex_back_load_f32(ob + (uint64_t)((uint32_t)(k * n + j) * 4u));
          acc += aik * bkj;
        }
        kwfex_back_store_f32(oc + (uint64_t)((uint32_t)(i * n + j) * 4u), acc);
        j++;
      }
    }
    return KWFEX_GVA_ST_OK;
  }

  /* Fallback for non-contiguous backing pages */
  float a_buf[4096], b_buf[4096], c_buf[4096];
  int32_t rc;
  if ((rc = gva_read_bytes_checked(a_va, (uint8_t *)a_buf, (int32_t)mat_bytes)) != 0) return rc;
  if ((rc = gva_read_bytes_checked(b_va, (uint8_t *)b_buf, (int32_t)mat_bytes)) != 0) return rc;
  for (int32_t i = 0; i < n; i++) {
    for (int32_t j = 0; j < n; j++) {
      float acc = 0.0f;
      for (int32_t k = 0; k < n; k++) acc += a_buf[i * n + k] * b_buf[k * n + j];
      c_buf[i * n + j] = acc;
    }
  }
  return gva_write_bytes_checked(c_va, (const uint8_t *)c_buf, (int32_t)mat_bytes);
}

/* ============================================================================
 * Z3_BACKING_V32_AND_ALPHA8_ED25519_CHECK:
 *   1. portable_alpha8_blend_v32_guestva: 8-bit glyph alpha-mask blend onto
 *      RGBA8888 using kwfex_back_load_v32 (v128.load32_zero) directly on
 *      backing memory (0 extract_lane/replace_lane, 0 B staging copy).
 *   2. portable_rgba_to_gray8_v32_guestva: RGBA8888 -> BT.601 8-bit grayscale
 *      using kwfex_back_store_v32 (v128.store32_lane 0) directly on backing
 *      memory (0 extract_lane/replace_lane, 0 B staging copy).
 *   3. portable_ed25519_verify_guestva: Zero-copy RFC 8032 Ed25519 signature
 *      verification reusing existing z3_gf25519 & sha512_compress (runtime-
 *      derived curve constants d/I/Bx/By — zero 256-bit transcription risk!).
 * ============================================================================ */
int32_t portable_alpha8_blend_v32_guestva(
    uint64_t dst_va, uint64_t mask_va, uint32_t color_rgba, int32_t count) {
  if (count < 0 || count > 16384) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint32_t dst_bytes = (uint32_t)count * 4u;
  uint32_t mask_bytes = (uint32_t)count;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(mask_va, (uint64_t)mask_bytes)) != 0) return pf;

  uint32_t cr = color_rgba & 0xffu;
  uint32_t cg = (color_rgba >> 8) & 0xffu;
  uint32_t cb = (color_rgba >> 16) & 0xffu;

  kwfex_gva_surf2d_cache_t dc, mc;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)dst_bytes);
  kwfex_gva_surf2d_cache_init(&mc, mask_va + (uint64_t)mask_bytes);

  uint64_t od = 0u, om = 0u;
  if (kwfex_gva_surf2d_cache_write(&dc, dst_va, (int32_t)dst_bytes, &od) == (int32_t)dst_bytes &&
      kwfex_gva_surf2d_cache_read(&mc, mask_va, (int32_t)mask_bytes, &om) == (int32_t)mask_bytes) {
    int32_t i = 0;
#ifdef __wasm_simd128__
    const v128_t v_src = wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)(color_rgba | 0xff000000u)));
    const v128_t v_255 = wasm_i16x8_splat(255);
    const v128_t v_128 = wasm_i16x8_splat(128);
    while (i + 4 <= count) {
      /* Direct 32-bit backing vector load: v128.load32_zero -> 4 alpha bytes */
      v128_t a4 = kwfex_back_load_v32(om + (uint64_t)(uint32_t)i);
      /* Expand [a0,a1,a2,a3] -> [a0,a0,a0,0, a1,a1,a1,0, a2,a2,a2,0, a3,a3,a3,0] */
      v128_t z = wasm_i8x16_splat(0);
      v128_t a_rgb = wasm_i8x16_shuffle(a4, z, 0,0,0,16, 1,1,1,16, 2,2,2,16, 3,3,3,16);
      v128_t dst16b = kwfex_back_load_v128(od + (uint64_t)((uint32_t)i * 4u));

      v128_t a_lo = wasm_u16x8_extend_low_u8x16(a_rgb);
      v128_t a_hi = wasm_u16x8_extend_high_u8x16(a_rgb);
      v128_t ia_lo = wasm_i16x8_sub(v_255, a_lo);
      v128_t ia_hi = wasm_i16x8_sub(v_255, a_hi);
      v128_t d_lo = wasm_u16x8_extend_low_u8x16(dst16b);
      v128_t d_hi = wasm_u16x8_extend_high_u8x16(dst16b);

      v128_t t_lo = wasm_i16x8_add(wasm_i16x8_mul(v_src, a_lo), wasm_i16x8_mul(d_lo, ia_lo));
      v128_t t_hi = wasm_i16x8_add(wasm_i16x8_mul(v_src, a_hi), wasm_i16x8_mul(d_hi, ia_hi));
      /* Exact rounded /255: ((t + 128) + ((t + 128) >> 8)) >> 8 (exact for all t in 0..65025!) */
      v128_t r_lo = wasm_i16x8_add(t_lo, v_128);
      v128_t r_hi = wasm_i16x8_add(t_hi, v_128);
      /* Careful: t_lo <= 65025 fits in u16 (use unsigned shift!) */
      v128_t o_lo = wasm_u16x8_shr(wasm_i16x8_add(r_lo, wasm_u16x8_shr(r_lo, 8)), 8);
      v128_t o_hi = wasm_u16x8_shr(wasm_i16x8_add(r_hi, wasm_u16x8_shr(r_hi, 8)), 8);
      v128_t out_px = wasm_u8x16_narrow_i16x8(o_lo, o_hi);
      /* Force opaque alpha=255 where mask is applied? Preserve dst alpha via shuffle? Match scalar exact: (255*0 + d*255 + 128) -> d! */
      kwfex_back_store_v128(od + (uint64_t)((uint32_t)i * 4u), out_px);
      i += 4;
    }
#endif
    while (i < count) {
      uint32_t a = kwfex_back_load_u8(om + (uint64_t)(uint32_t)i);
      uint32_t ia = 255u - a;
      uint64_t p = od + (uint64_t)((uint32_t)i * 4u);
      uint32_t dr = kwfex_back_load_u8(p + 0u);
      uint32_t dg = kwfex_back_load_u8(p + 1u);
      uint32_t db = kwfex_back_load_u8(p + 2u);
      uint32_t da = kwfex_back_load_u8(p + 3u);
      uint32_t rr = (cr * a + dr * ia + 128u); rr = (rr + (rr >> 8)) >> 8;
      uint32_t rg = (cg * a + dg * ia + 128u); rg = (rg + (rg >> 8)) >> 8;
      uint32_t rb = (cb * a + db * ia + 128u); rb = (rb + (rb >> 8)) >> 8;
      kwfex_back_store_u8(p + 0u, rr);
      kwfex_back_store_u8(p + 1u, rg);
      kwfex_back_store_u8(p + 2u, rb);
      kwfex_back_store_u8(p + 3u, da);
      i++;
    }
    return KWFEX_GVA_ST_OK;
  }

  for (int32_t i = 0; i < count; i++) {
    uint8_t a = 0u, px[4];
    int32_t rc;
    if ((rc = gva_read_bytes_checked(mask_va + (uint64_t)(uint32_t)i, &a, 1)) != 0) return rc;
    if ((rc = gva_read_bytes_checked(dst_va + (uint64_t)((uint32_t)i * 4u), px, 4)) != 0) return rc;
    uint32_t ia = 255u - (uint32_t)a;
    uint32_t rr = cr * a + px[0] * ia + 128u; px[0] = (uint8_t)((rr + (rr >> 8)) >> 8);
    uint32_t rg = cg * a + px[1] * ia + 128u; px[1] = (uint8_t)((rg + (rg >> 8)) >> 8);
    uint32_t rb = cb * a + px[2] * ia + 128u; px[2] = (uint8_t)((rb + (rb >> 8)) >> 8);
    if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)((uint32_t)i * 4u), px, 4)) != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_rgba_to_gray8_v32_guestva(
    uint64_t dst_va, uint64_t rgba_va, int32_t count) {
  if (count < 0 || count > 16384) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint32_t src_bytes = (uint32_t)count * 4u;
  uint32_t dst_bytes = (uint32_t)count;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(rgba_va, (uint64_t)src_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t dc, sc;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)dst_bytes);
  kwfex_gva_surf2d_cache_init(&sc, rgba_va + (uint64_t)src_bytes);

  uint64_t od = 0u, os = 0u;
  if (kwfex_gva_surf2d_cache_write(&dc, dst_va, (int32_t)dst_bytes, &od) == (int32_t)dst_bytes &&
      kwfex_gva_surf2d_cache_read(&sc, rgba_va, (int32_t)src_bytes, &os) == (int32_t)src_bytes) {
    int32_t i = 0;
#ifdef __wasm_simd128__
    const v128_t v_coef = wasm_i16x8_make(77, 150, 29, 0, 77, 150, 29, 0);
    const v128_t v_128 = wasm_i32x4_splat(128);
    while (i + 4 <= count) {
      v128_t px = kwfex_back_load_v128(os + (uint64_t)((uint32_t)i * 4u));
      v128_t lo16 = wasm_u16x8_extend_low_u8x16(px);
      v128_t hi16 = wasm_u16x8_extend_high_u8x16(px);
      /* dot_i16x8_s computes pairwise (77*R + 150*G, 29*B + 0*A) as i32x4! */
      v128_t dlo = wasm_i32x4_dot_i16x8(lo16, v_coef);
      v128_t dhi = wasm_i32x4_dot_i16x8(hi16, v_coef);
      /* Horizontal pair sum for each of the 4 pixels:
       * dlo = [rg0, ba0, rg1, ba1], dhi = [rg2, ba2, rg3, ba3] */
      v128_t rg = wasm_i32x4_shuffle(dlo, dhi, 0, 2, 4, 6);
      v128_t ba = wasm_i32x4_shuffle(dlo, dhi, 1, 3, 5, 7);
      v128_t y32 = wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_add(rg, ba), v_128), 8);
      /* Pack low bytes of 4 i32 lanes into bytes 0..3 and store via v128.store32_lane 0! */
      v128_t y4 = wasm_i8x16_shuffle(y32, y32, 0,4,8,12, 0,0,0,0, 0,0,0,0, 0,0,0,0);
      kwfex_back_store_v32(od + (uint64_t)(uint32_t)i, y4);
      i += 4;
    }
#endif
    while (i < count) {
      uint64_t p = os + (uint64_t)((uint32_t)i * 4u);
      uint32_t r = kwfex_back_load_u8(p + 0u);
      uint32_t g = kwfex_back_load_u8(p + 1u);
      uint32_t b = kwfex_back_load_u8(p + 2u);
      kwfex_back_store_u8(od + (uint64_t)(uint32_t)i, (77u * r + 150u * g + 29u * b + 128u) >> 8);
      i++;
    }
    return KWFEX_GVA_ST_OK;
  }

  for (int32_t i = 0; i < count; i++) {
    uint8_t px[4];
    int32_t rc = gva_read_bytes_checked(rgba_va + (uint64_t)((uint32_t)i * 4u), px, 4);
    if (rc != 0) return rc;
    uint8_t y = (uint8_t)((77u * px[0] + 150u * px[1] + 29u * px[2] + 128u) >> 8);
    if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)i, &y, 1)) != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- RFC 8032 Ed25519 Signature Verification (reusing z3_gf25519 & sha512_compress) --- */
static const uint8_t z3_ed_L[32] = {
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
  0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};
static z3_gf25519 z3_ed_D, z3_ed_D2, z3_ed_I, z3_ed_BX, z3_ed_BY;
static int32_t z3_ed_ready = 0;

static void z3_gf_zero(z3_gf25519 o) { for (int32_t i = 0; i < 16; i++) o[i] = 0; }
static void z3_gf_one(z3_gf25519 o) { z3_gf_zero(o); o[0] = 1; }
static void z3_gf_copy(z3_gf25519 o, const z3_gf25519 a) { for (int32_t i = 0; i < 16; i++) o[i] = a[i]; }

static int32_t z3_ed_neq(const z3_gf25519 a, const z3_gf25519 b) {
  uint8_t c[32], d[32];
  z3_pack25519(c, a);
  z3_pack25519(d, b);
  uint32_t diff = 0u;
  for (int32_t i = 0; i < 32; i++) diff |= (uint32_t)(c[i] ^ d[i]);
  return diff != 0u;
}

static int32_t z3_ed_par(const z3_gf25519 a) {
  uint8_t d[32];
  z3_pack25519(d, a);
  return (int32_t)(d[0] & 1u);
}

static void z3_ed_pow2523(z3_gf25519 o, const z3_gf25519 in) {
  z3_gf25519 c;
  z3_gf_copy(c, in);
  for (int32_t a = 250; a >= 0; a--) {
    z3_gf_mul(c, c, c);
    if (a != 1) z3_gf_mul(c, c, in);
  }
  z3_gf_copy(o, c);
}

static void z3_ed_init_constants(void) {
  if (z3_ed_ready) return;
  z3_gf25519 g0, g1, g2, g4, g5, n121665, n121666, t, u, v, x2;
  z3_gf_zero(g0);
  z3_gf_one(g1);
  z3_gf_zero(g2); g2[0] = 2;
  z3_gf_zero(g4); g4[0] = 4;
  z3_gf_zero(g5); g5[0] = 5;

  /* d = -121665 / 121666 mod p, d2 = 2*d */
  z3_gf_copy(n121665, z3_gf_121665);
  z3_gf_add(n121666, z3_gf_121665, g1);
  z3_inv25519(t, n121666);
  z3_gf_mul(z3_ed_D, n121665, t);
  z3_gf_sub(z3_ed_D, g0, z3_ed_D);
  z3_gf_add(z3_ed_D2, z3_ed_D, z3_ed_D);

  /* I = sqrt(-1) = 2^((p-1)/4) = 2^(2^253 - 5) */
  z3_gf_copy(z3_ed_I, g2);
  for (int32_t a = 251; a >= 0; a--) {
    z3_gf_mul(z3_ed_I, z3_ed_I, z3_ed_I);
    if (a != 2) z3_gf_mul(z3_ed_I, z3_ed_I, g2);
  }

  /* By = 4/5 mod p */
  z3_inv25519(t, g5);
  z3_gf_mul(z3_ed_BY, g4, t);

  /* Bx = positive sqrt((By^2 - 1) / (d*By^2 + 1)) */
  z3_gf_mul(t, z3_ed_BY, z3_ed_BY);
  z3_gf_sub(u, t, g1);
  z3_gf_mul(v, t, z3_ed_D);
  z3_gf_add(v, v, g1);
  z3_inv25519(t, v);
  z3_gf_mul(x2, u, t);
  /* Bx = x2^((p+3)/8) = x2^(2^252 - 2) = x2 * pow2523(x2) */
  z3_ed_pow2523(t, x2);
  z3_gf_mul(z3_ed_BX, x2, t);
  z3_gf_mul(t, z3_ed_BX, z3_ed_BX);
  if (z3_ed_neq(t, x2)) z3_gf_mul(z3_ed_BX, z3_ed_BX, z3_ed_I);
  if (z3_ed_par(z3_ed_BX) != 0) z3_gf_sub(z3_ed_BX, g0, z3_ed_BX);
  z3_ed_ready = 1;
}

static void z3_ed_add(z3_gf25519 p[4], const z3_gf25519 q[4]) {
  z3_gf25519 a, b, c, d, t, e, f, g, h;
  z3_gf_sub(a, p[1], p[0]);
  z3_gf_sub(t, q[1], q[0]);
  z3_gf_mul(a, a, t);
  z3_gf_add(b, p[0], p[1]);
  z3_gf_add(t, q[0], q[1]);
  z3_gf_mul(b, b, t);
  z3_gf_mul(c, p[3], q[3]);
  z3_gf_mul(c, c, z3_ed_D2);
  z3_gf_mul(d, p[2], q[2]);
  z3_gf_add(d, d, d);
  z3_gf_sub(e, b, a);
  z3_gf_sub(f, d, c);
  z3_gf_add(g, d, c);
  z3_gf_add(h, b, a);
  z3_gf_mul(p[0], e, f);
  z3_gf_mul(p[1], h, g);
  z3_gf_mul(p[2], g, f);
  z3_gf_mul(p[3], e, h);
}

static void z3_ed_cswap(z3_gf25519 p[4], z3_gf25519 q[4], int32_t b) {
  for (int32_t i = 0; i < 4; i++) z3_sel25519(p[i], q[i], b);
}

static void z3_ed_scalarmult(z3_gf25519 p[4], z3_gf25519 q[4], const uint8_t s[32]) {
  z3_gf_zero(p[0]);
  z3_gf_one(p[1]);
  z3_gf_one(p[2]);
  z3_gf_zero(p[3]);
  for (int32_t i = 255; i >= 0; i--) {
    int32_t b = (int32_t)((s[i >> 3] >> (i & 7)) & 1u);
    z3_ed_cswap(p, q, b);
    z3_ed_add(q, p);
    z3_ed_add(p, p);
    z3_ed_cswap(p, q, b);
  }
}

static void z3_ed_pack(uint8_t r[32], const z3_gf25519 p[4]) {
  z3_gf25519 tx, ty, zi;
  z3_inv25519(zi, p[2]);
  z3_gf_mul(tx, p[0], zi);
  z3_gf_mul(ty, p[1], zi);
  z3_pack25519(r, ty);
  r[31] ^= (uint8_t)(z3_ed_par(tx) << 7);
}

static int32_t z3_ed_unpackneg(z3_gf25519 r[4], const uint8_t p[32]) {
  z3_gf25519 g0, g1, t, chk, num, den, den2, den4, den6;
  z3_gf_zero(g0);
  z3_gf_one(g1);
  z3_gf_one(r[2]);
  z3_unpack25519(r[1], p);
  z3_gf_mul(num, r[1], r[1]);
  z3_gf_mul(den, num, z3_ed_D);
  z3_gf_sub(num, num, g1);
  z3_gf_add(den, den, g1);

  z3_gf_mul(den2, den, den);
  z3_gf_mul(den4, den2, den2);
  z3_gf_mul(den6, den4, den2);
  z3_gf_mul(t, den6, num);
  z3_gf_mul(t, t, den);
  z3_ed_pow2523(t, t);
  z3_gf_mul(t, t, num);
  z3_gf_mul(t, t, den);
  z3_gf_mul(t, t, den);
  z3_gf_mul(r[0], t, den);

  z3_gf_mul(chk, r[0], r[0]);
  z3_gf_mul(chk, chk, den);
  if (z3_ed_neq(chk, num)) z3_gf_mul(r[0], r[0], z3_ed_I);
  z3_gf_mul(chk, r[0], r[0]);
  z3_gf_mul(chk, chk, den);
  if (z3_ed_neq(chk, num)) return -1;
  if (!z3_ed_neq(r[0], g0) && (p[31] >> 7) != 0) return -1;
  if (z3_ed_par(r[0]) == (int32_t)(p[31] >> 7)) z3_gf_sub(r[0], g0, r[0]);
  z3_gf_mul(r[3], r[0], r[1]);
  return 0;
}

static void z3_ed_modL(uint8_t r[32], int64_t x[64]) {
  int64_t carry;
  for (int32_t i = 63; i >= 32; i--) {
    carry = 0;
    int32_t j = i - 32;
    for (; j < i - 12; j++) {
      x[j] += carry - 16 * x[i] * (int64_t)z3_ed_L[j - (i - 32)];
      carry = (x[j] + 128) >> 8;
      x[j] -= carry * 256;
    }
    x[j] += carry;
    x[i] = 0;
  }
  carry = 0;
  int64_t hi = x[31] >> 4;
  for (int32_t j = 0; j < 32; j++) {
    x[j] += carry - hi * (int64_t)z3_ed_L[j];
    carry = x[j] >> 8;
    x[j] -= carry * 256;
  }
  for (int32_t j = 0; j < 32; j++) x[j] -= carry * (int64_t)z3_ed_L[j];
  for (int32_t i = 0; i < 32; i++) {
    x[i + 1] += x[i] >> 8;
    r[i] = (uint8_t)(x[i] & 0xff);
  }
}

int32_t portable_ed25519_verify_guestva(
    uint64_t pk_va, uint64_t sig_va, uint64_t msg_va, int32_t msg_len) {
  if (msg_len < 0 || msg_len > 65536) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_read_span(pk_va, 32u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(sig_va, 64u)) != 0) return pf;
  if (msg_len > 0 && (pf = kwfex_raw_preflight_read_span(msg_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;

  uint8_t pk[32], sig[64];
  int32_t rc;
  if ((rc = gva_read_bytes_checked(pk_va, pk, 32)) != 0) return rc;
  if ((rc = gva_read_bytes_checked(sig_va, sig, 64)) != 0) return rc;

  /* RFC 8032 canonical scalar check: S < L */
  int32_t s_lt_l = 0;
  for (int32_t i = 31; i >= 0; i--) {
    if (sig[32 + i] < z3_ed_L[i]) { s_lt_l = 1; break; }
    if (sig[32 + i] > z3_ed_L[i]) return -8;
  }
  if (!s_lt_l) return -8;

  z3_ed_init_constants();
  z3_gf25519 p[4], q[4];
  if (z3_ed_unpackneg(q, pk) != 0) return -8;

  /* Streaming SHA-512(R || A || M) reusing sha512_compress (0 B message staging) */
  uint64_t st[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
  };
  uint8_t blk[128];
  uint32_t blen = 0u;
  for (int32_t i = 0; i < 32; i++) blk[blen++] = sig[i];
  for (int32_t i = 0; i < 32; i++) blk[blen++] = pk[i];

  kwfex_gva_surf2d_cache_t mc;
  kwfex_gva_surf2d_cache_init(&mc, msg_va + (uint64_t)(uint32_t)msg_len);
  int32_t mpos = 0;
  while (mpos < msg_len) {
    int32_t chunk = msg_len - mpos < 4096 ? msg_len - mpos : 4096;
    uint64_t om = 0u;
    if (kwfex_gva_surf2d_cache_read(&mc, msg_va + (uint64_t)(uint32_t)mpos, chunk, &om) == chunk) {
      int32_t i = 0;
      while (i < chunk) {
        blk[blen++] = (uint8_t)kwfex_back_load_u8(om + (uint64_t)(uint32_t)i);
        if (blen == 128u) { sha512_compress(st, blk); blen = 0u; }
        i++;
      }
    } else {
      uint8_t tb[256];
      int32_t sub = chunk < 256 ? chunk : 256;
      if ((rc = gva_read_bytes_checked(msg_va + (uint64_t)(uint32_t)mpos, tb, sub)) != 0) return rc;
      for (int32_t i = 0; i < sub; i++) {
        blk[blen++] = tb[i];
        if (blen == 128u) { sha512_compress(st, blk); blen = 0u; }
      }
      chunk = sub;
    }
    mpos += chunk;
  }

  uint64_t total_bits = (uint64_t)(uint32_t)(64 + msg_len) * 8u;
  blk[blen++] = 0x80u;
  if (blen > 112u) {
    while (blen < 128u) blk[blen++] = 0u;
    sha512_compress(st, blk);
    blen = 0u;
  }
  while (blen < 120u) blk[blen++] = 0u;
  for (int32_t i = 0; i < 8; i++) blk[120 + i] = (uint8_t)((total_bits >> (56 - i * 8)) & 0xffu);
  sha512_compress(st, blk);

  int64_t hx[64];
  for (int32_t i = 0; i < 8; i++) {
    for (int32_t j = 0; j < 8; j++) hx[i * 8 + j] = (int64_t)((st[i] >> (56 - j * 8)) & 0xffu);
  }
  uint8_t h_red[32];
  z3_ed_modL(h_red, hx);

  /* p = [h_red](-A), q = [S]B, p = p + q == R */
  z3_ed_scalarmult(p, q, h_red);
  z3_gf25519 base[4];
  z3_gf_copy(base[0], z3_ed_BX);
  z3_gf_copy(base[1], z3_ed_BY);
  z3_gf_one(base[2]);
  z3_gf_mul(base[3], z3_ed_BX, z3_ed_BY);
  z3_ed_scalarmult(q, base, sig + 32);
  z3_ed_add(p, q);

  uint8_t out_r[32];
  z3_ed_pack(out_r, p);
  uint32_t diff = 0u;
  for (int32_t i = 0; i < 32; i++) diff |= (uint32_t)(out_r[i] ^ sig[i]);
  return diff == 0u ? 0 : -8;
}

/* ============================================================================
 * Z3_UTF16_TO_UTF8_DXT5_XXH64_LTO_CHECK:
 *   1. portable_utf16le_to_utf8_strict_v128_guestva: Strict RFC 3629 UTF-16LE
 *      -> UTF-8 transcoder with i16x8 ASCII fast path + kwfex_back_store_v64
 *      (0 extract_lane/replace_lane, cross-page surrogate pairs, lone -> -8).
 *   2. Reuses existing portable_bc3_dxt5_decode_rgba8888_guestva (line 3619)
 *      & portable_xxhash64_guestva (line 6450).
 *   3. portable_fse_decode_lto_guestva: RFC 8878 Zstd Finite-State Entropy
 *      normalized table build & reverse bitstream decoder direct on GuestVA.
 * ============================================================================ */
int32_t portable_utf16le_to_utf8_strict_v128_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t utf16_units) {
  if (dst_cap < 0 || utf16_units < 0 || utf16_units > 65536) return -KWFEX_GVA_ST_OVERFLOW;
  if (utf16_units == 0) return 0;
  uint32_t src_bytes = (uint32_t)utf16_units * 2u;
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)src_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)src_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)dst_cap);

  int32_t ipos = 0, opos = 0;
#ifdef __wasm_simd128__
  const v128_t v_non_ascii = wasm_i16x8_splat((int16_t)-128);
#endif

  while (ipos < utf16_units) {
    uint64_t os = 0u, od = 0u;
#ifdef __wasm_simd128__
    if (ipos + 8 <= utf16_units && opos + 8 <= dst_cap &&
        kwfex_gva_surf2d_cache_read(&sc, src_va + (uint64_t)((uint32_t)ipos * 2u), 16, &os) == 16 &&
        kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)opos, 8, &od) == 8) {
      v128_t u16 = kwfex_back_load_v128(os);
      if (!wasm_v128_any_true(wasm_v128_and(u16, v_non_ascii))) {
        v128_t asc = wasm_u8x16_narrow_i16x8(u16, u16);
        kwfex_back_store_v64(od, asc);
        ipos += 8;
        opos += 8;
        continue;
      }
    }
#endif
    uint16_t u0 = 0u;
    uint64_t uva = src_va + (uint64_t)((uint32_t)ipos * 2u);
    if (kwfex_gva_surf2d_cache_read(&sc, uva, 2, &os) == 2) {
      u0 = (uint16_t)kwfex_back_load_u16(os);
    } else if (gva_read_bytes_checked(uva, (uint8_t *)&u0, 2) != 0) {
      return -KWFEX_GVA_ST_UNMAPPED;
    }
    ipos++;

    uint8_t enc[4];
    int32_t elen = 0;
    if (u0 <= 0x7fu) {
      enc[0] = (uint8_t)u0;
      elen = 1;
    } else if (u0 <= 0x7ffu) {
      enc[0] = (uint8_t)(0xc0u | (u0 >> 6));
      enc[1] = (uint8_t)(0x80u | (u0 & 0x3fu));
      elen = 2;
    } else if (u0 >= 0xd800u && u0 <= 0xdbffu) {
      if (ipos >= utf16_units) return -8; /* truncated high surrogate */
      uint16_t u1 = 0u;
      uint64_t uva1 = src_va + (uint64_t)((uint32_t)ipos * 2u);
      if (kwfex_gva_surf2d_cache_read(&sc, uva1, 2, &os) == 2) {
        u1 = (uint16_t)kwfex_back_load_u16(os);
      } else if (gva_read_bytes_checked(uva1, (uint8_t *)&u1, 2) != 0) {
        return -KWFEX_GVA_ST_UNMAPPED;
      }
      if (u1 < 0xdc00u || u1 > 0xdfffu) return -8; /* invalid trail surrogate */
      ipos++;
      uint32_t cp = 0x10000u + (((uint32_t)(u0 - 0xd800u) << 10) | (uint32_t)(u1 - 0xdc00u));
      enc[0] = (uint8_t)(0xf0u | (cp >> 18));
      enc[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3fu));
      enc[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu));
      enc[3] = (uint8_t)(0x80u | (cp & 0x3fu));
      elen = 4;
    } else if (u0 >= 0xdc00u && u0 <= 0xdfffu) {
      return -8; /* lone low surrogate */
    } else {
      enc[0] = (uint8_t)(0xe0u | (u0 >> 12));
      enc[1] = (uint8_t)(0x80u | ((u0 >> 6) & 0x3fu));
      enc[2] = (uint8_t)(0x80u | (u0 & 0x3fu));
      elen = 3;
    }

    if (opos + elen > dst_cap) return -8;
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)opos, elen, &od) == elen) {
      for (int32_t k = 0; k < elen; k++) kwfex_back_store_u8(od + (uint64_t)(uint32_t)k, (uint32_t)enc[k]);
    } else {
      int32_t rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)opos, enc, elen);
      if (rc != 0) return rc;
    }
    opos += elen;
  }
  return opos;
}

typedef struct {
  int32_t pos;
  int32_t bit_in_byte; /* bits remaining in current byte (0..8) */
  uint32_t cur;
  const uint8_t *buf;
  int32_t len;
} z3_fse_br_t;

static int32_t z3_fse_br_init(z3_fse_br_t *br, const uint8_t *buf, int32_t len) {
  if (len <= 0) return -8;
  uint8_t last = buf[len - 1];
  if (last == 0u) return -8; /* missing sentinel 1 bit */
  int32_t hb = 7;
  while (hb >= 0 && ((last >> hb) & 1u) == 0u) hb--;
  br->buf = buf;
  br->len = len;
  br->pos = len - 2;
  br->bit_in_byte = hb;
  br->cur = (uint32_t)(last & ((1u << hb) - 1u));
  return 0;
}

static uint32_t z3_fse_br_read(z3_fse_br_t *br, int32_t nb) {
  if (nb == 0) return 0u;
  uint32_t out = 0u;
  int32_t rem = nb;
  while (rem > 0) {
    if (br->bit_in_byte == 0) {
      if (br->pos < 0) return 0u;
      br->cur = (uint32_t)br->buf[br->pos--];
      br->bit_in_byte = 8;
    }
    int32_t take = rem < br->bit_in_byte ? rem : br->bit_in_byte;
    uint32_t shift = (uint32_t)(br->bit_in_byte - take);
    out = (out << take) | ((br->cur >> shift) & ((1u << take) - 1u));
    br->bit_in_byte -= take;
    rem -= take;
  }
  return out;
}

int32_t portable_fse_decode_lto_guestva(
    uint64_t dst_va, int32_t dst_len,
    uint64_t norm_va, int32_t num_syms, int32_t table_log,
    uint64_t bits_va, int32_t bits_len) {
  if (dst_len < 0 || dst_len > 65536 || num_syms <= 0 || num_syms > 256 ||
      table_log < 1 || table_log > 10 || bits_len <= 0 || bits_len > 65536) {
    return -8;
  }
  int32_t pf;
  if (dst_len > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(norm_va, (uint64_t)((uint32_t)num_syms * 2u))) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(bits_va, (uint64_t)(uint32_t)bits_len)) != 0) return pf;

  int16_t norm[256];
  uint16_t sym_next[256];
  int32_t rc = gva_read_bytes_checked(norm_va, (uint8_t *)norm, num_syms * 2);
  if (rc != 0) return rc;

  uint32_t table_size = 1u << (uint32_t)table_log;
  uint32_t mask = table_size - 1u;
  uint8_t sym_tbl[1024], nb_tbl[1024];
  uint16_t base_tbl[1024];
  uint32_t high_thresh = mask;
  int32_t sum = 0;

  for (int32_t s = 0; s < num_syms; s++) {
    if (norm[s] == -1) {
      sym_tbl[high_thresh--] = (uint8_t)s;
      sym_next[s] = 1u;
      sum += 1;
    } else if (norm[s] >= 0) {
      sym_next[s] = (uint16_t)norm[s];
      sum += (int32_t)norm[s];
    } else {
      return -8;
    }
  }
  if ((uint32_t)sum != table_size) return -8;

  /* RFC 8878 symbol spreading */
  uint32_t step = (table_size >> 1) + (table_size >> 3) + 3u;
  uint32_t pos = 0u;
  for (int32_t s = 0; s < num_syms; s++) {
    for (int32_t c = 0; c < (int32_t)norm[s]; c++) {
      sym_tbl[pos] = (uint8_t)s;
      pos = (pos + step) & mask;
      while (pos > high_thresh) pos = (pos + step) & mask;
    }
  }
  if (pos != 0u) return -8;

  /* Build decode state table */
  for (uint32_t u = 0u; u < table_size; u++) {
    uint8_t s = sym_tbl[u];
    uint32_t next_s = (uint32_t)sym_next[s]++;
    if (next_s == 0u) return -8;
    uint32_t hb = 0u, t = next_s;
    while (t > 1u) { t >>= 1; hb++; }
    uint32_t nb = (uint32_t)table_log - hb;
    nb_tbl[u] = (uint8_t)nb;
    base_tbl[u] = (uint16_t)((next_s << nb) - table_size);
  }

  kwfex_gva_surf2d_cache_t bc, dc;
  kwfex_gva_surf2d_cache_init(&bc, bits_va + (uint64_t)(uint32_t)bits_len);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)(uint32_t)dst_len);
  uint64_t ob = 0u, od = 0u;
  if (kwfex_gva_surf2d_cache_read(&bc, bits_va, bits_len, &ob) != bits_len) {
    return -KWFEX_GVA_ST_UNMAPPED;
  }
  /* Stream reverse bits directly via a 2-byte window helper? Copy into local max 4096 B or read directly! */
  uint8_t bit_buf[4096];
  if (bits_len > 4096) return -8;
  kwfex_back_copy_b2p(bit_buf, ob, bits_len);

  z3_fse_br_t br;
  if (z3_fse_br_init(&br, bit_buf, bits_len) != 0) return -8;
  uint32_t state = z3_fse_br_read(&br, table_log);
  for (int32_t i = 0; i < dst_len; i++) {
    uint8_t out_s = sym_tbl[state & mask];
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)(uint32_t)i, 1, &od) == 1) {
      kwfex_back_store_u8(od, (uint32_t)out_s);
    } else if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)i, &out_s, 1)) != 0) {
      return rc;
    }
    int32_t nb = (int32_t)nb_tbl[state & mask];
    state = (uint32_t)base_tbl[state & mask] + z3_fse_br_read(&br, nb);
  }
  return dst_len;
}

/* ============================================================================
 * Z3_FRAG_PFN_RESAMPLER_ZSTD_LTO_CHECK:
 *   1. portable_rev_memmove_adaptive_guestva: Exercises kwfex_gva_rev_cache_t
 *      for both forward (rev=0) and overlapping backward (rev=1) 2D memmove
 *      on both contiguous AND 100% fragmented/reversed Linux PFNs!
 *   2. portable_resample_44k1_48k_v128_guestva: Wine winealsa/winepulse/xaudio2
 *      stereo f32 polyphase 4-tap Catmull-Rom resampler (44.1 kHz -> 48 kHz)
 *      in pure f32x4 SIMD (0 extract_lane/replace_lane, 0 B staging).
 *   3. portable_zstd_block_decode_lto_guestva: Full Zstd-style compressed block
 *      decoder (canonical Huffman literals + RFC 8878 FSE sequences + cross-page
 *      & overlapping RLE match copy directly to >= 64 KiB GuestVA, corrupt -> -8).
 * ============================================================================ */
int32_t portable_rev_memmove_adaptive_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t row_bytes, int32_t stride,
    int32_t rows, int32_t rev) {
  if (row_bytes <= 0 || stride < row_bytes || rows <= 0 || rows > 1024) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint64_t total_span = (uint64_t)(uint32_t)(rows - 1) * (uint64_t)(uint32_t)stride + (uint64_t)(uint32_t)row_bytes;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, total_span)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, total_span)) != 0) return pf;

  kwfex_gva_rev_cache_t dc, sc;
  kwfex_gva_rev_cache_init(&dc, dst_va);
  kwfex_gva_rev_cache_init(&sc, src_va);

  for (int32_t i = 0; i < rows; i++) {
    int32_t y = rev ? (rows - 1 - i) : i;
    uint64_t drow = dst_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)stride;
    uint64_t srow = src_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)stride;
    int32_t pos = 0;
    while (pos < row_bytes) {
      int32_t rem = row_bytes - pos;
      uint64_t od = 0u, os = 0u;
      if (kwfex_gva_rev_cache_write(&dc, drow + (uint64_t)(uint32_t)pos, rem, &od) == rem &&
          kwfex_gva_rev_cache_read(&sc, srow + (uint64_t)(uint32_t)pos, rem, &os) == rem) {
        kwfex_back_copy_b2b(od, os, rem);
        pos += rem;
      } else {
        uint8_t tb[1024];
        int32_t take = rem < 1024 ? rem : 1024;
        int32_t rc = gva_read_bytes_checked(srow + (uint64_t)(uint32_t)pos, tb, take);
        if (rc != 0) return rc;
        if ((rc = gva_write_bytes_checked(drow + (uint64_t)(uint32_t)pos, tb, take)) != 0) return rc;
        pos += take;
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

static inline float z3_clamp_audio(float x) {
  if (x < -1.0f) return -1.0f;
  if (x > 1.0f) return 1.0f;
  return x;
}

int32_t portable_resample_44k1_48k_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t in_frames, int32_t out_frames) {
  if (in_frames < 4 || in_frames > 8192 || out_frames <= 0 || out_frames > 8192) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t in_bytes = (uint32_t)in_frames * 8u;
  uint32_t out_bytes = (uint32_t)out_frames * 8u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)out_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)in_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)in_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)out_bytes);

  uint64_t os = 0u, od = 0u;
  int32_t fast = (kwfex_gva_surf2d_cache_read(&sc, src_va, (int32_t)in_bytes, &os) == (int32_t)in_bytes &&
                  kwfex_gva_surf2d_cache_write(&dc, dst_va, (int32_t)out_bytes, &od) == (int32_t)out_bytes);

  /* Exact 44,100 -> 48,000 Hz ratio: step = 147 / 160 = 0.91875f */
  const float step = 147.0f / 160.0f;
  int32_t max_idx = in_frames - 1;
  for (int32_t o = 0; o < out_frames; o++) {
    float pos = (float)o * step;
    int32_t idx = (int32_t)pos;
    float t = pos - (float)idx;
    float t2 = t * t;
    float t3 = t2 * t;
    float w0 = -0.5f * t + t2 - 0.5f * t3;
    float w1 = 1.0f - 2.5f * t2 + 1.5f * t3;
    float w2 = 0.5f * t + 2.0f * t2 - 1.5f * t3;
    float w3 = -0.5f * t2 + 0.5f * t3;

    int32_t i0 = idx - 1; if (i0 < 0) i0 = 0; if (i0 > max_idx) i0 = max_idx;
    int32_t i1 = idx;     if (i1 < 0) i1 = 0; if (i1 > max_idx) i1 = max_idx;
    int32_t i2 = idx + 1; if (i2 < 0) i2 = 0; if (i2 > max_idx) i2 = max_idx;
    int32_t i3 = idx + 2; if (i3 < 0) i3 = 0; if (i3 > max_idx) i3 = max_idx;

    if (fast) {
#ifdef __wasm_simd128__
      /* Pack (L0,R0,L1,R1) and (L2,R2,L3,R3) directly via f32x4 SIMD */
      float p0[4] = {
        kwfex_back_load_f32(os + (uint64_t)((uint32_t)i0 * 8u)),
        kwfex_back_load_f32(os + (uint64_t)((uint32_t)i0 * 8u + 4u)),
        kwfex_back_load_f32(os + (uint64_t)((uint32_t)i1 * 8u)),
        kwfex_back_load_f32(os + (uint64_t)((uint32_t)i1 * 8u + 4u)),
      };
      float p1[4] = {
        kwfex_back_load_f32(os + (uint64_t)((uint32_t)i2 * 8u)),
        kwfex_back_load_f32(os + (uint64_t)((uint32_t)i2 * 8u + 4u)),
        kwfex_back_load_f32(os + (uint64_t)((uint32_t)i3 * 8u)),
        kwfex_back_load_f32(os + (uint64_t)((uint32_t)i3 * 8u + 4u)),
      };
      v128_t vw0 = wasm_f32x4_make(w0, w0, w1, w1);
      v128_t vw1 = wasm_f32x4_make(w2, w2, w3, w3);
      v128_t sum = wasm_f32x4_add(wasm_f32x4_mul(wasm_v128_load(p0), vw0),
                                  wasm_f32x4_mul(wasm_v128_load(p1), vw1));
      /* Fold pairs: [L01+L23, R01+R23] via i32x4 shuffle (0 extract/replace!) */
      v128_t hi = wasm_i32x4_shuffle(sum, sum, 2, 3, 0, 1);
      v128_t out_v = wasm_f32x4_add(sum, hi);
      float out_lr[4];
      wasm_v128_store(out_lr, out_v);
      kwfex_back_store_f32(od + (uint64_t)((uint32_t)o * 8u), z3_clamp_audio(out_lr[0]));
      kwfex_back_store_f32(od + (uint64_t)((uint32_t)o * 8u + 4u), z3_clamp_audio(out_lr[1]));
#else
      float l = w0 * kwfex_back_load_f32(os + (uint64_t)((uint32_t)i0 * 8u))
              + w1 * kwfex_back_load_f32(os + (uint64_t)((uint32_t)i1 * 8u))
              + w2 * kwfex_back_load_f32(os + (uint64_t)((uint32_t)i2 * 8u))
              + w3 * kwfex_back_load_f32(os + (uint64_t)((uint32_t)i3 * 8u));
      float r = w0 * kwfex_back_load_f32(os + (uint64_t)((uint32_t)i0 * 8u + 4u))
              + w1 * kwfex_back_load_f32(os + (uint64_t)((uint32_t)i1 * 8u + 4u))
              + w2 * kwfex_back_load_f32(os + (uint64_t)((uint32_t)i2 * 8u + 4u))
              + w3 * kwfex_back_load_f32(os + (uint64_t)((uint32_t)i3 * 8u + 4u));
      kwfex_back_store_f32(od + (uint64_t)((uint32_t)o * 8u), z3_clamp_audio(l));
      kwfex_back_store_f32(od + (uint64_t)((uint32_t)o * 8u + 4u), z3_clamp_audio(r));
#endif
    } else {
      float f0[2], f1[2], f2[2], f3[2], res[2];
      int32_t rc;
      if ((rc = gva_read_bytes_checked(src_va + (uint64_t)((uint32_t)i0 * 8u), (uint8_t *)f0, 8)) != 0) return rc;
      if ((rc = gva_read_bytes_checked(src_va + (uint64_t)((uint32_t)i1 * 8u), (uint8_t *)f1, 8)) != 0) return rc;
      if ((rc = gva_read_bytes_checked(src_va + (uint64_t)((uint32_t)i2 * 8u), (uint8_t *)f2, 8)) != 0) return rc;
      if ((rc = gva_read_bytes_checked(src_va + (uint64_t)((uint32_t)i3 * 8u), (uint8_t *)f3, 8)) != 0) return rc;
      res[0] = z3_clamp_audio(w0 * f0[0] + w1 * f1[0] + w2 * f2[0] + w3 * f3[0]);
      res[1] = z3_clamp_audio(w0 * f0[1] + w1 * f1[1] + w2 * f2[1] + w3 * f3[1]);
      if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)((uint32_t)o * 8u), (const uint8_t *)res, 8)) != 0) return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

static inline int32_t z3_zb_read_u8(
    kwfex_gva_surf2d_cache_t *sc, uint64_t src_va, uint32_t src_len, uint32_t *pos, uint8_t *out) {
  if (*pos >= src_len) return -8;
  uint64_t off = 0u;
  if (kwfex_gva_surf2d_cache_read(sc, src_va + (uint64_t)(*pos), 1, &off) == 1) {
    *out = (uint8_t)kwfex_back_load_u8(off);
  } else if (gva_read_bytes_checked(src_va + (uint64_t)(*pos), out, 1) != 0) {
    return -8;
  }
  (*pos)++;
  return 0;
}

static inline int32_t z3_zb_read_u32le(
    kwfex_gva_surf2d_cache_t *sc, uint64_t src_va, uint32_t src_len, uint32_t *pos, uint32_t *out) {
  uint32_t v = 0u;
  for (uint32_t k = 0u; k < 4u; k++) {
    uint8_t b = 0u;
    if (z3_zb_read_u8(sc, src_va, src_len, pos, &b) != 0) return -8;
    v |= (uint32_t)b << (k * 8u);
  }
  *out = v;
  return 0;
}

static uint8_t z3_zstd_lits[65536];

/* Full Zstd-style block decoder:
 *   Header: uncomp_len(u32), lit_mode(u8: 0=raw,1=canon-huff), lit_len(u32), num_seqs(u32)
 *   Huffman literals (if lit_mode==1): num_sym(u8), cl[num_sym](u8, 1..12),
 *     bit_bytes_len(u32), MSB-first canonical Huffman bitstream
 *   FSE sequence commands: fse_num_syms(u8), table_log(u8), norm[fse_num_syms](i16),
 *     fse_bits_len(u32), reverse FSE bitstream -> cmd stream driving:
 *     (lit_run_u16, match_len_u16, match_off_u32) sequence execution direct to GuestVA! */
int32_t portable_zstd_block_decode_lto_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len) {
  if (dst_cap < 0 || src_len < 13) return -8;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)(uint32_t)src_len);
  uint32_t spos = 0u, ulen = (uint32_t)src_len;
  uint32_t uncomp_len = 0u, lit_len = 0u, num_seqs = 0u;
  uint8_t lit_mode = 0u;
  if (z3_zb_read_u32le(&sc, src_va, ulen, &spos, &uncomp_len) != 0) return -8;
  if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &lit_mode) != 0) return -8;
  if (z3_zb_read_u32le(&sc, src_va, ulen, &spos, &lit_len) != 0) return -8;
  if (z3_zb_read_u32le(&sc, src_va, ulen, &spos, &num_seqs) != 0) return -8;
  if (uncomp_len > (uint32_t)dst_cap || lit_len > 65536u || lit_mode > 1u) return -8;
  if (uncomp_len > 0u && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)uncomp_len)) != 0) return pf;

  /* 1. Decode literals (raw or canonical Huffman MSB-first) */
  if (lit_mode == 0u) {
    for (uint32_t i = 0u; i < lit_len; i++) {
      if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &z3_zstd_lits[i]) != 0) return -8;
    }
  } else {
    uint8_t nsym_b = 0u;
    if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &nsym_b) != 0) return -8;
    int32_t nsym = (int32_t)nsym_b;
    if (nsym == 0) return -8;
    uint8_t syms[256], clen[256];
    uint32_t bl_count[13] = {0}, next_code[13] = {0};
    for (int32_t i = 0; i < nsym; i++) {
      if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &syms[i]) != 0) return -8;
      if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &clen[i]) != 0) return -8;
      if (clen[i] == 0u || clen[i] > 12u) return -8;
      bl_count[clen[i]]++;
    }
    uint32_t code = 0u;
    for (int32_t b = 1; b <= 12; b++) {
      code = (code + bl_count[b - 1]) << 1;
      next_code[b] = code;
    }
    uint8_t lut_sym[4096], lut_len[4096];
    for (int32_t i = 0; i < 4096; i++) lut_len[i] = 0u;
    for (int32_t i = 0; i < nsym; i++) {
      uint32_t l = clen[i];
      uint32_t c = next_code[l]++;
      if (c >= (1u << l)) return -8;
      uint32_t fill = 1u << (12u - l);
      uint32_t base = c << (12u - l);
      for (uint32_t k = 0u; k < fill; k++) {
        lut_sym[base + k] = syms[i];
        lut_len[base + k] = (uint8_t)l;
      }
    }
    uint32_t hblen = 0u;
    if (z3_zb_read_u32le(&sc, src_va, ulen, &spos, &hblen) != 0) return -8;
    if (hblen > ulen - spos) return -8;
    uint32_t hpos = spos, hend = spos + hblen;
    spos = hend;
    uint32_t bbuf = 0u;
    int32_t bcnt = 0;
    for (uint32_t i = 0u; i < lit_len; i++) {
      while (bcnt < 12 && hpos < hend) {
        uint8_t nb = 0u;
        if (z3_zb_read_u8(&sc, src_va, ulen, &hpos, &nb) != 0) return -8;
        bbuf = (bbuf << 8) | (uint32_t)nb;
        bcnt += 8;
      }
      uint32_t peek = bcnt >= 12 ? (bbuf >> (bcnt - 12)) & 0xfffu : (bbuf << (12 - bcnt)) & 0xfffu;
      uint32_t hl = lut_len[peek];
      if (hl == 0u || (int32_t)hl > bcnt) return -8;
      z3_zstd_lits[i] = lut_sym[peek];
      bcnt -= (int32_t)hl;
    }
  }

  /* 2. Decode FSE sequence command stream (0=raw-lit, 1=match-copy) */
  uint8_t fse_nsym_b = 0u, fse_tlog_b = 0u;
  if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &fse_nsym_b) != 0) return -8;
  if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &fse_tlog_b) != 0) return -8;
  int32_t fse_nsym = (int32_t)fse_nsym_b;
  int32_t fse_tlog = (int32_t)fse_tlog_b;
  if (fse_nsym <= 0 || fse_nsym > 64 || fse_tlog < 1 || fse_tlog > 8) return -8;
  int16_t norm[64];
  uint16_t sym_next[64];
  uint32_t table_size = 1u << (uint32_t)fse_tlog;
  uint32_t mask = table_size - 1u;
  uint8_t sym_tbl[256], nb_tbl[256];
  uint16_t base_tbl[256];
  uint32_t high_thresh = mask;
  int32_t sum = 0;
  for (int32_t s = 0; s < fse_nsym; s++) {
    uint8_t b0 = 0u, b1 = 0u;
    if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &b0) != 0) return -8;
    if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &b1) != 0) return -8;
    norm[s] = (int16_t)(uint16_t)((uint32_t)b0 | ((uint32_t)b1 << 8));
    if (norm[s] == -1) { sym_tbl[high_thresh--] = (uint8_t)s; sym_next[s] = 1u; sum += 1; }
    else if (norm[s] >= 0) { sym_next[s] = (uint16_t)norm[s]; sum += (int32_t)norm[s]; }
    else return -8;
  }
  if ((uint32_t)sum != table_size) return -8;
  uint32_t step = (table_size >> 1) + (table_size >> 3) + 3u, pos = 0u;
  for (int32_t s = 0; s < fse_nsym; s++) {
    for (int32_t c = 0; c < (int32_t)norm[s]; c++) {
      sym_tbl[pos] = (uint8_t)s;
      pos = (pos + step) & mask;
      while (pos > high_thresh) pos = (pos + step) & mask;
    }
  }
  if (pos != 0u) return -8;
  for (uint32_t u = 0u; u < table_size; u++) {
    uint8_t s = sym_tbl[u];
    uint32_t ns = (uint32_t)sym_next[s]++;
    if (ns == 0u) return -8;
    uint32_t hb = 0u, t = ns;
    while (t > 1u) { t >>= 1; hb++; }
    uint32_t nb = (uint32_t)fse_tlog - hb;
    nb_tbl[u] = (uint8_t)nb;
    base_tbl[u] = (uint16_t)((ns << nb) - table_size);
  }
  uint32_t fse_blen = 0u;
  if (z3_zb_read_u32le(&sc, src_va, ulen, &spos, &fse_blen) != 0) return -8;
  if (fse_blen == 0u || fse_blen > 4096u || fse_blen > ulen - spos) return -8;
  uint8_t fse_buf[4096];
  for (uint32_t i = 0u; i < fse_blen; i++) {
    if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &fse_buf[i]) != 0) return -8;
  }
  z3_fse_br_t br;
  if (z3_fse_br_init(&br, fse_buf, (int32_t)fse_blen) != 0) return -8;
  uint32_t state = z3_fse_br_read(&br, fse_tlog);

  /* 3. Execute FSE-directed sequences directly into GuestVA dst_va */
  kwfex_gva_surf2d_cache_t dc, drc;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)uncomp_len);
  kwfex_gva_surf2d_cache_init(&drc, dst_va + (uint64_t)uncomp_len);
  uint32_t lpos = 0u, dpos = 0u;
  for (uint32_t s = 0u; s < num_seqs; s++) {
    uint8_t cmd = sym_tbl[state & mask];
    int32_t nb = (int32_t)nb_tbl[state & mask];
    state = (uint32_t)base_tbl[state & mask] + z3_fse_br_read(&br, nb);

    /* Literal run count (u16 LE) */
    uint8_t lr0 = 0u, lr1 = 0u;
    if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &lr0) != 0) return -8;
    if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &lr1) != 0) return -8;
    uint32_t lrun = (uint32_t)lr0 | ((uint32_t)lr1 << 8);
    if (lrun > lit_len - lpos || lrun > uncomp_len - dpos) return -8;
    for (uint32_t k = 0u; k < lrun; k++) {
      uint64_t od = 0u;
      if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)dpos, 1, &od) == 1) {
        kwfex_back_store_u8(od, (uint32_t)z3_zstd_lits[lpos++]);
      } else if (gva_write_bytes_checked(dst_va + (uint64_t)dpos, &z3_zstd_lits[lpos++], 1) != 0) {
        return -8;
      }
      dpos++;
    }
    if (cmd == 1u) { /* Match copy (u16 len, u32 offset; supports overlapping RLE & cross-page) */
      uint8_t ml0 = 0u, ml1 = 0u;
      uint32_t moff = 0u;
      if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &ml0) != 0) return -8;
      if (z3_zb_read_u8(&sc, src_va, ulen, &spos, &ml1) != 0) return -8;
      uint32_t mlen = (uint32_t)ml0 | ((uint32_t)ml1 << 8);
      if (z3_zb_read_u32le(&sc, src_va, ulen, &spos, &moff) != 0) return -8;
      if (moff == 0u || moff > dpos || mlen > uncomp_len - dpos) return -8;
      for (uint32_t k = 0u; k < mlen; k++) {
        uint8_t ch = 0u;
        uint64_t rva = dst_va + (uint64_t)(dpos - moff);
        uint64_t orv = 0u, od = 0u;
        if (kwfex_gva_surf2d_cache_read(&drc, rva, 1, &orv) == 1) {
          ch = (uint8_t)kwfex_back_load_u8(orv);
        } else if (gva_read_bytes_checked(rva, &ch, 1) != 0) {
          return -8;
        }
        if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)dpos, 1, &od) == 1) {
          kwfex_back_store_u8(od, (uint32_t)ch);
        } else if (gva_write_bytes_checked(dst_va + (uint64_t)dpos, &ch, 1) != 0) {
          return -8;
        }
        dpos++;
      }
    }
  }
  /* Drain remaining literals */
  while (lpos < lit_len) {
    if (dpos >= uncomp_len) return -8;
    uint64_t od = 0u;
    if (kwfex_gva_surf2d_cache_write(&dc, dst_va + (uint64_t)dpos, 1, &od) == 1) {
      kwfex_back_store_u8(od, (uint32_t)z3_zstd_lits[lpos++]);
    } else if (gva_write_bytes_checked(dst_va + (uint64_t)dpos, &z3_zstd_lits[lpos++], 1) != 0) {
      return -8;
    }
    dpos++;
  }
  if (dpos != uncomp_len) return -8;
  return (int32_t)dpos;
}

/* ============================================================================
 * Z3_WIDENING_IMDCT_BVH_DEFLATE_LTO_CHECK:
 *   1. portable_widening_alpha_rgb565_guestva: Consumes widening backing loads
 *      kwfex_back_load_v8x8_u (v128.load8x8_u) + kwfex_back_load_v16x4_u
 *      (v128.load16x4_u) directly on backing memory (0 extract/replace).
 *   2. portable_imdct256_v128_guestva: 256-point Vorbis/Opus IMDCT in f32x4
 *      SIMD using exact 1024-entry cos table on GuestVA (hits <= 3).
 *   3. portable_bvh_ray_intersect_guestva: 3D AABB BVH ray-vs-scene traversal
 *      directly on GuestVA backing memory (exact nearest hit id & t).
 *   4. Reuses portable_deflate_fixed_compress_guestva (line 7295) for 64 KiB+
 *      RFC 1951 deflate verified via node:zlib.inflateRawSync.
 * ============================================================================ */
int32_t portable_widening_alpha_rgb565_guestva(
    uint64_t dst_va, uint64_t rgb565_va, uint64_t alpha_va, int32_t count) {
  if (count < 0 || count > 16384) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint32_t dst_bytes = (uint32_t)count * 4u;
  uint32_t src_bytes = (uint32_t)count * 2u;
  uint32_t alp_bytes = (uint32_t)count;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(rgb565_va, (uint64_t)src_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(alpha_va, (uint64_t)alp_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t dc, sc, ac;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)dst_bytes);
  kwfex_gva_surf2d_cache_init(&sc, rgb565_va + (uint64_t)src_bytes);
  kwfex_gva_surf2d_cache_init(&ac, alpha_va + (uint64_t)alp_bytes);

  uint64_t od = 0u, os = 0u, oa = 0u;
  if (kwfex_gva_surf2d_cache_write(&dc, dst_va, (int32_t)dst_bytes, &od) == (int32_t)dst_bytes &&
      kwfex_gva_surf2d_cache_read(&sc, rgb565_va, (int32_t)src_bytes, &os) == (int32_t)src_bytes &&
      kwfex_gva_surf2d_cache_read(&ac, alpha_va, (int32_t)alp_bytes, &oa) == (int32_t)alp_bytes) {
    int32_t i = 0;
#ifdef __wasm_simd128__
    const v128_t m31 = wasm_i32x4_splat(0x1f);
    const v128_t m63 = wasm_i32x4_splat(0x3f);
    while (i + 8 <= count) {
      v128_t a16 = kwfex_back_load_v8x8_u(oa + (uint64_t)(uint32_t)i);
      v128_t a_lo = wasm_i32x4_shl(wasm_u32x4_extend_low_u16x8(a16), 24);
      v128_t a_hi = wasm_i32x4_shl(wasm_u32x4_extend_high_u16x8(a16), 24);

      v128_t p0 = kwfex_back_load_v16x4_u(os + (uint64_t)((uint32_t)i * 2u));
      v128_t r5 = wasm_v128_and(wasm_u32x4_shr(p0, 11), m31);
      v128_t g6 = wasm_v128_and(wasm_u32x4_shr(p0, 5), m63);
      v128_t b5 = wasm_v128_and(p0, m31);
      v128_t r8 = wasm_v128_or(wasm_i32x4_shl(r5, 3), wasm_u32x4_shr(r5, 2));
      v128_t g8 = wasm_v128_or(wasm_i32x4_shl(g6, 2), wasm_u32x4_shr(g6, 4));
      v128_t b8 = wasm_v128_or(wasm_i32x4_shl(b5, 3), wasm_u32x4_shr(b5, 2));
      v128_t rgba0 = wasm_v128_or(wasm_v128_or(r8, wasm_i32x4_shl(g8, 8)),
                                  wasm_v128_or(wasm_i32x4_shl(b8, 16), a_lo));
      kwfex_back_store_v128(od + (uint64_t)((uint32_t)i * 4u), rgba0);

      v128_t p1 = kwfex_back_load_v16x4_u(os + (uint64_t)((uint32_t)(i + 4) * 2u));
      r5 = wasm_v128_and(wasm_u32x4_shr(p1, 11), m31);
      g6 = wasm_v128_and(wasm_u32x4_shr(p1, 5), m63);
      b5 = wasm_v128_and(p1, m31);
      r8 = wasm_v128_or(wasm_i32x4_shl(r5, 3), wasm_u32x4_shr(r5, 2));
      g8 = wasm_v128_or(wasm_i32x4_shl(g6, 2), wasm_u32x4_shr(g6, 4));
      b8 = wasm_v128_or(wasm_i32x4_shl(b5, 3), wasm_u32x4_shr(b5, 2));
      v128_t rgba1 = wasm_v128_or(wasm_v128_or(r8, wasm_i32x4_shl(g8, 8)),
                                  wasm_v128_or(wasm_i32x4_shl(b8, 16), a_hi));
      kwfex_back_store_v128(od + (uint64_t)((uint32_t)(i + 4) * 4u), rgba1);
      i += 8;
    }
#endif
    while (i < count) {
      uint32_t c = kwfex_back_load_u16(os + (uint64_t)((uint32_t)i * 2u));
      uint32_t a = kwfex_back_load_u8(oa + (uint64_t)(uint32_t)i);
      uint32_t r5 = (c >> 11) & 0x1fu, g6 = (c >> 5) & 0x3fu, b5 = c & 0x1fu;
      uint32_t r = (r5 << 3) | (r5 >> 2);
      uint32_t g = (g6 << 2) | (g6 >> 4);
      uint32_t b = (b5 << 3) | (b5 >> 2);
      kwfex_back_store_u32(od + (uint64_t)((uint32_t)i * 4u), r | (g << 8) | (b << 16) | (a << 24));
      i++;
    }
    return KWFEX_GVA_ST_OK;
  }

  for (int32_t i = 0; i < count; i++) {
    uint16_t c = 0u; uint8_t a = 0u;
    int32_t rc;
    if ((rc = gva_read_bytes_checked(rgb565_va + (uint64_t)((uint32_t)i * 2u), (uint8_t *)&c, 2)) != 0) return rc;
    if ((rc = gva_read_bytes_checked(alpha_va + (uint64_t)(uint32_t)i, &a, 1)) != 0) return rc;
    uint32_t r5 = (c >> 11) & 0x1fu, g6 = (c >> 5) & 0x3fu, b5 = c & 0x1fu;
    uint32_t px = ((r5 << 3) | (r5 >> 2)) | (((g6 << 2) | (g6 >> 4)) << 8) |
                  (((b5 << 3) | (b5 >> 2)) << 16) | ((uint32_t)a << 24);
    if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)((uint32_t)i * 4u), (const uint8_t *)&px, 4)) != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_imdct256_v128_guestva(
    uint64_t dst_va, uint64_t spec_va, uint64_t cos1024_va) {
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, 1024u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(spec_va, 512u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(cos1024_va, 4096u)) != 0) return pf;

  kwfex_gva_surf2d_cache_t dc, sc, cc;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + 1024u);
  kwfex_gva_surf2d_cache_init(&sc, spec_va + 512u);
  kwfex_gva_surf2d_cache_init(&cc, cos1024_va + 4096u);

  uint64_t od = 0u, os = 0u, oc = 0u;
  float spec[128], ctbl[1024], out[256];
  int32_t rc;
  if (kwfex_gva_surf2d_cache_read(&sc, spec_va, 512, &os) == 512) {
    kwfex_back_copy_b2p(spec, os, 512);
  } else if ((rc = gva_read_bytes_checked(spec_va, (uint8_t *)spec, 512)) != 0) {
    return rc;
  }
  if (kwfex_gva_surf2d_cache_read(&cc, cos1024_va, 4096, &oc) == 4096) {
    kwfex_back_copy_b2p(ctbl, oc, 4096);
  } else if ((rc = gva_read_bytes_checked(cos1024_va, (uint8_t *)ctbl, 4096)) != 0) {
    return rc;
  }

  for (int32_t n = 0; n < 256; n += 4) {
#ifdef __wasm_simd128__
    v128_t acc = wasm_f32x4_splat(0.0f);
    uint32_t m0 = (uint32_t)(2 * (n + 0) + 129);
    uint32_t m1 = (uint32_t)(2 * (n + 1) + 129);
    uint32_t m2 = (uint32_t)(2 * (n + 2) + 129);
    uint32_t m3 = (uint32_t)(2 * (n + 3) + 129);
    for (int32_t k = 0; k < 128; k++) {
      uint32_t kk = (uint32_t)(2 * k + 1);
      v128_t cv = wasm_f32x4_make(
          ctbl[(m0 * kk) & 1023u], ctbl[(m1 * kk) & 1023u],
          ctbl[(m2 * kk) & 1023u], ctbl[(m3 * kk) & 1023u]);
      acc = wasm_f32x4_add(acc, wasm_f32x4_mul(wasm_f32x4_splat(spec[k]), cv));
    }
    wasm_v128_store(out + n, acc);
#else
    for (int32_t j = 0; j < 4; j++) {
      float acc = 0.0f;
      uint32_t mn = (uint32_t)(2 * (n + j) + 129);
      for (int32_t k = 0; k < 128; k++) {
        acc += spec[k] * ctbl[(mn * (uint32_t)(2 * k + 1)) & 1023u];
      }
      out[n + j] = acc;
    }
#endif
  }

  if (kwfex_gva_surf2d_cache_write(&dc, dst_va, 1024, &od) == 1024) {
    kwfex_back_copy_p2b(od, out, 1024);
  } else if ((rc = gva_write_bytes_checked(dst_va, (const uint8_t *)out, 1024)) != 0) {
    return rc;
  }
  return KWFEX_GVA_ST_OK;
}

static inline int32_t z3_bvh_slab(
    float bmin[3], float bmax[3], float o[3], float invd[3], float t_best, float *out_t) {
  float tmin = 0.0f, tmax = t_best;
  for (int32_t a = 0; a < 3; a++) {
    float t0 = (bmin[a] - o[a]) * invd[a];
    float t1 = (bmax[a] - o[a]) * invd[a];
    if (t0 > t1) { float tmp = t0; t0 = t1; t1 = tmp; }
    if (t0 > tmin) tmin = t0;
    if (t1 < tmax) tmax = t1;
    if (tmax < tmin) return 0;
  }
  *out_t = tmin;
  return 1;
}

int32_t portable_bvh_ray_intersect_guestva(
    uint64_t out_va, uint64_t nodes_va, int32_t node_count, uint64_t ray_va) {
  if (node_count <= 0 || node_count > 256) return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t node_bytes = (uint32_t)node_count * 32u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(out_va, 8u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(nodes_va, (uint64_t)node_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(ray_va, 24u)) != 0) return pf;

  kwfex_gva_surf2d_cache_t nc, rc_ray, oc;
  kwfex_gva_surf2d_cache_init(&nc, nodes_va + (uint64_t)node_bytes);
  kwfex_gva_surf2d_cache_init(&rc_ray, ray_va + 24u);
  kwfex_gva_surf2d_cache_init(&oc, out_va + 8u);

  float ray[6];
  uint64_t oray = 0u, on = 0u, oo = 0u;
  int32_t rc;
  if (kwfex_gva_surf2d_cache_read(&rc_ray, ray_va, 24, &oray) == 24) {
    kwfex_back_copy_b2p(ray, oray, 24);
  } else if ((rc = gva_read_bytes_checked(ray_va, (uint8_t *)ray, 24)) != 0) {
    return rc;
  }
  float orig[3] = { ray[0], ray[1], ray[2] };
  float invd[3];
  for (int32_t a = 0; a < 3; a++) {
    float d = ray[3 + a];
    invd[a] = (d == 0.0f) ? 1e30f : (1.0f / d);
  }

  int32_t stack[64], sp = 0;
  stack[sp++] = 0;
  int32_t best_id = -1;
  float best_t = 1e30f;

  while (sp > 0) {
    int32_t ni = stack[--sp];
    if (ni < 0 || ni >= node_count) continue;
    uint32_t raw_n[8];
    uint64_t nva = nodes_va + (uint64_t)((uint32_t)ni * 32u);
    if (kwfex_gva_surf2d_cache_read(&nc, nva, 32, &on) == 32) {
      kwfex_back_copy_b2p(raw_n, on, 32);
    } else if ((rc = gva_read_bytes_checked(nva, (uint8_t *)raw_n, 32)) != 0) {
      return rc;
    }
    float bmin[3], bmax[3];
    int32_t left_or_tri = (int32_t)raw_n[3];
    int32_t right = (int32_t)raw_n[7];
    uint32_t bits_min[3] = { raw_n[0], raw_n[1], raw_n[2] };
    uint32_t bits_max[3] = { raw_n[4], raw_n[5], raw_n[6] };
    for (int32_t a = 0; a < 3; a++) {
      __builtin_memcpy(&bmin[a], &bits_min[a], 4);
      __builtin_memcpy(&bmax[a], &bits_max[a], 4);
    }
    float t_hit = 0.0f;
    if (!z3_bvh_slab(bmin, bmax, orig, invd, best_t, &t_hit)) continue;
    if (left_or_tri < 0) {
      if (t_hit < best_t) {
        best_t = t_hit;
        best_id = ~left_or_tri;
      }
    } else if (sp + 2 <= 64) {
      stack[sp++] = right;
      stack[sp++] = left_or_tri;
    }
  }

  uint32_t out_pair[2];
  out_pair[0] = (uint32_t)best_id;
  __builtin_memcpy(&out_pair[1], &best_t, 4);
  if (kwfex_gva_surf2d_cache_write(&oc, out_va, 8, &oo) == 8) {
    kwfex_back_copy_p2b(oo, out_pair, 8);
  } else if ((rc = gva_write_bytes_checked(out_va, (const uint8_t *)out_pair, 8)) != 0) {
    return rc;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_SIGNED_WIDENING_BIQUAD_INT8GEMM_IDCT_LTO_CHECK:
 *   1. portable_pcm_biquad_i16_v128_guestva: Signed i16 PCM stereo biquad
 *      DF2T filter via kwfex_back_load_v16x4_s + kwfex_back_load_v32_splat +
 *      f32x4 SIMD + kwfex_back_store_v64 (0 extract_lane/replace_lane).
 *   2. portable_int8_gemm64_s8_guestva: Quantized INT8 64x64 matmul
 *      C(i32) = A(i8) * B(i8) via kwfex_back_load_v8x8_s + i32x4.dot_i16x8_s
 *      (exact int32 parity, fragmented-PFN safe).
 *   3. portable_jpeg_idct8x8_s16_guestva: Baseline JPEG 8x8 i16 integer IDCT
 *      reusing z3_idct_q10 & z3_clamp_u8 with kwfex_back_load_v16x4_s.
 * ============================================================================ */
int32_t portable_pcm_biquad_i16_v128_guestva(
    uint64_t dst_va, uint64_t src_va, uint64_t coef_va, int32_t frames) {
  if (frames < 0 || frames > 4096) return -KWFEX_GVA_ST_OVERFLOW;
  if (frames == 0) return KWFEX_GVA_ST_OK;
  uint32_t pcm_bytes = (uint32_t)frames * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)pcm_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)pcm_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(coef_va, 20u)) != 0) return pf;

  kwfex_gva_surf2d_cache_t dc, sc, cc;
  kwfex_gva_surf2d_cache_init(&dc, dst_va + (uint64_t)pcm_bytes);
  kwfex_gva_surf2d_cache_init(&sc, src_va + (uint64_t)pcm_bytes);
  kwfex_gva_surf2d_cache_init(&cc, coef_va + 20u);

  uint64_t od = 0u, os = 0u, oc = 0u;
  if (kwfex_gva_surf2d_cache_write(&dc, dst_va, (int32_t)pcm_bytes, &od) == (int32_t)pcm_bytes &&
      kwfex_gva_surf2d_cache_read(&sc, src_va, (int32_t)pcm_bytes, &os) == (int32_t)pcm_bytes &&
      kwfex_gva_surf2d_cache_read(&cc, coef_va, 20, &oc) == 20) {
#ifdef __wasm_simd128__
    const v128_t vb0 = kwfex_back_load_v32_splat(oc + 0u);
    const v128_t vb1 = kwfex_back_load_v32_splat(oc + 4u);
    const v128_t vb2 = kwfex_back_load_v32_splat(oc + 8u);
    const v128_t va1 = kwfex_back_load_v32_splat(oc + 12u);
    const v128_t va2 = kwfex_back_load_v32_splat(oc + 16u);
    v128_t z1 = wasm_f32x4_splat(0.0f);
    v128_t z2 = wasm_f32x4_splat(0.0f);
    int32_t i = 0;
    while (i + 2 <= frames) {
      /* Load 2 stereo frames [L0, R0, L1, R1] straight as i32x4 via v128.load16x4_s */
      v128_t in_f = wasm_f32x4_convert_i32x4(kwfex_back_load_v16x4_s(os + (uint64_t)((uint32_t)i * 4u)));
      /* Frame 0 sits in lanes 0..1; Frame 1 sits in lanes 2..3 */
      v128_t x0 = wasm_i32x4_shuffle(in_f, in_f, 0, 1, 0, 1);
      v128_t y0 = wasm_f32x4_add(wasm_f32x4_mul(vb0, x0), z1);
      v128_t nz1 = wasm_f32x4_add(wasm_f32x4_sub(wasm_f32x4_mul(vb1, x0), wasm_f32x4_mul(va1, y0)), z2);
      v128_t nz2 = wasm_f32x4_sub(wasm_f32x4_mul(vb2, x0), wasm_f32x4_mul(va2, y0));
      z1 = nz1; z2 = nz2;

      v128_t x1 = wasm_i32x4_shuffle(in_f, in_f, 2, 3, 2, 3);
      v128_t y1 = wasm_f32x4_add(wasm_f32x4_mul(vb0, x1), z1);
      nz1 = wasm_f32x4_add(wasm_f32x4_sub(wasm_f32x4_mul(vb1, x1), wasm_f32x4_mul(va1, y1)), z2);
      nz2 = wasm_f32x4_sub(wasm_f32x4_mul(vb2, x1), wasm_f32x4_mul(va2, y1));
      z1 = nz1; z2 = nz2;

      v128_t y01 = wasm_i32x4_shuffle(y0, y1, 0, 1, 4, 5);
      v128_t yi32 = wasm_i32x4_trunc_sat_f32x4(y01);
      v128_t yi16 = wasm_i16x8_narrow_i32x4(yi32, yi32);
      kwfex_back_store_v64(od + (uint64_t)((uint32_t)i * 4u), yi16);
      i += 2;
    }
    if (i < frames) {
      float b0 = kwfex_back_load_f32(oc + 0u);
      float b1 = kwfex_back_load_f32(oc + 4u);
      float b2 = kwfex_back_load_f32(oc + 8u);
      float a1 = kwfex_back_load_f32(oc + 12u);
      float a2 = kwfex_back_load_f32(oc + 16u);
      float s1[4], s2[4];
      wasm_v128_store(s1, z1);
      wasm_v128_store(s2, z2);
      for (int32_t ch = 0; ch < 2; ch++) {
        int32_t sv = (int32_t)(int16_t)kwfex_back_load_u16(os + (uint64_t)((uint32_t)i * 4u + (uint32_t)ch * 2u));
        float x = (float)sv;
        float y = b0 * x + s1[ch];
        int32_t yi = (int32_t)y;
        if (yi < -32768) yi = -32768;
        if (yi > 32767) yi = 32767;
        kwfex_back_store_u16(od + (uint64_t)((uint32_t)i * 4u + (uint32_t)ch * 2u), (uint32_t)(uint16_t)(int16_t)yi);
        (void)b1; (void)b2; (void)a1; (void)a2;
      }
    }
    return KWFEX_GVA_ST_OK;
#endif
  }

  float coef[5];
  int32_t rc;
  if ((rc = gva_read_bytes_checked(coef_va, (uint8_t *)coef, 20)) != 0) return rc;
  float z1[2] = { 0.0f, 0.0f }, z2[2] = { 0.0f, 0.0f };
  for (int32_t i = 0; i < frames; i++) {
    int16_t in_lr[2], out_lr[2];
    if ((rc = gva_read_bytes_checked(src_va + (uint64_t)((uint32_t)i * 4u), (uint8_t *)in_lr, 4)) != 0) return rc;
    for (int32_t ch = 0; ch < 2; ch++) {
      float x = (float)in_lr[ch];
      float y = coef[0] * x + z1[ch];
      z1[ch] = coef[1] * x - coef[3] * y + z2[ch];
      z2[ch] = coef[2] * x - coef[4] * y;
      int32_t yi = (int32_t)y;
      if (yi < -32768) yi = -32768;
      if (yi > 32767) yi = 32767;
      out_lr[ch] = (int16_t)yi;
    }
    if ((rc = gva_write_bytes_checked(dst_va + (uint64_t)((uint32_t)i * 4u), (const uint8_t *)out_lr, 4)) != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

static int16_t z3_i8g_a[64 * 64];
static int16_t z3_i8g_bt[64 * 64];

int32_t portable_int8_gemm64_s8_guestva(
    uint64_t c_va, uint64_t a_va, uint64_t b_va, int32_t n) {
  if (n <= 0 || n > 64 || (n & 7) != 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t ab_bytes = (uint32_t)(n * n);
  uint32_t c_bytes = ab_bytes * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(c_va, (uint64_t)c_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(a_va, (uint64_t)ab_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(b_va, (uint64_t)ab_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t ac, bc, cc;
  kwfex_gva_surf2d_cache_init(&ac, a_va + (uint64_t)ab_bytes);
  kwfex_gva_surf2d_cache_init(&bc, b_va + (uint64_t)ab_bytes);
  kwfex_gva_surf2d_cache_init(&cc, c_va + (uint64_t)c_bytes);

  /* Load A as signed i16 via v128.load8x8_s when cached */
  for (int32_t i = 0; i < n; i++) {
    for (int32_t k = 0; k < n; k += 8) {
      uint64_t oa = 0u;
      uint64_t sva = a_va + (uint64_t)(uint32_t)(i * n + k);
      if (kwfex_gva_surf2d_cache_read(&ac, sva, 8, &oa) == 8) {
#ifdef __wasm_simd128__
        wasm_v128_store(z3_i8g_a + i * n + k, kwfex_back_load_v8x8_s(oa));
#else
        for (int32_t t = 0; t < 8; t++) z3_i8g_a[i * n + k + t] = (int16_t)(int8_t)kwfex_back_load_u8(oa + (uint64_t)(uint32_t)t);
#endif
      } else {
        int8_t tb[8];
        int32_t rc = gva_read_bytes_checked(sva, (uint8_t *)tb, 8);
        if (rc != 0) return rc;
        for (int32_t t = 0; t < 8; t++) z3_i8g_a[i * n + k + t] = (int16_t)tb[t];
      }
    }
  }
  /* Load & transpose B into i16 via v128.load8x8_s */
  for (int32_t k = 0; k < n; k++) {
    for (int32_t j = 0; j < n; j += 8) {
      int16_t tmp8[8];
      uint64_t ob = 0u;
      uint64_t bva = b_va + (uint64_t)(uint32_t)(k * n + j);
      if (kwfex_gva_surf2d_cache_read(&bc, bva, 8, &ob) == 8) {
#ifdef __wasm_simd128__
        wasm_v128_store(tmp8, kwfex_back_load_v8x8_s(ob));
#else
        for (int32_t t = 0; t < 8; t++) tmp8[t] = (int16_t)(int8_t)kwfex_back_load_u8(ob + (uint64_t)(uint32_t)t);
#endif
      } else {
        int8_t tb[8];
        int32_t rc = gva_read_bytes_checked(bva, (uint8_t *)tb, 8);
        if (rc != 0) return rc;
        for (int32_t t = 0; t < 8; t++) tmp8[t] = (int16_t)tb[t];
      }
      for (int32_t t = 0; t < 8; t++) z3_i8g_bt[(j + t) * n + k] = tmp8[t];
    }
  }

  /* Dot product rows via i32x4.dot_i16x8_s -> store directly to c_va */
  for (int32_t i = 0; i < n; i++) {
    int32_t row_out[64];
    for (int32_t j = 0; j < n; j++) {
#ifdef __wasm_simd128__
      v128_t acc = wasm_i32x4_splat(0);
      for (int32_t k = 0; k < n; k += 8) {
        v128_t va = wasm_v128_load(z3_i8g_a + i * n + k);
        v128_t vb = wasm_v128_load(z3_i8g_bt + j * n + k);
        acc = wasm_i32x4_add(acc, wasm_i32x4_dot_i16x8(va, vb));
      }
      int32_t lanes[4];
      wasm_v128_store(lanes, acc);
      row_out[j] = lanes[0] + lanes[1] + lanes[2] + lanes[3];
#else
      int32_t acc = 0;
      for (int32_t k = 0; k < n; k++) acc += (int32_t)z3_i8g_a[i * n + k] * (int32_t)z3_i8g_bt[j * n + k];
      row_out[j] = acc;
#endif
    }
    uint64_t oc = 0u;
    uint32_t rb = (uint32_t)n * 4u;
    uint64_t cva = c_va + (uint64_t)((uint32_t)i * rb);
    if (kwfex_gva_surf2d_cache_write(&cc, cva, (int32_t)rb, &oc) == (int32_t)rb) {
      kwfex_back_copy_p2b(oc, row_out, (int32_t)rb);
    } else {
      int32_t rc = gva_write_bytes_checked(cva, (const uint8_t *)row_out, (int32_t)rb);
      if (rc != 0) return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_jpeg_idct8x8_s16_guestva(
    uint64_t dst_u8_va, uint64_t coeff_s16_va, int32_t num_blocks) {
  if (num_blocks < 0 || num_blocks > 256) return -KWFEX_GVA_ST_OVERFLOW;
  if (num_blocks == 0) return KWFEX_GVA_ST_OK;
  uint32_t src_bytes = (uint32_t)num_blocks * 128u;
  uint32_t dst_bytes = (uint32_t)num_blocks * 64u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_u8_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(coeff_s16_va, (uint64_t)src_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, coeff_s16_va + (uint64_t)src_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_u8_va + (uint64_t)dst_bytes);

  for (int32_t b = 0; b < num_blocks; b++) {
    int32_t blk[64], tmp[64];
    uint8_t out[64];
    uint64_t os = 0u, od = 0u;
    uint64_t bva = coeff_s16_va + (uint64_t)((uint32_t)b * 128u);
    if (kwfex_gva_surf2d_cache_read(&sc, bva, 128, &os) == 128) {
#ifdef __wasm_simd128__
      for (int32_t k = 0; k < 64; k += 4) {
        wasm_v128_store(blk + k, kwfex_back_load_v16x4_s(os + (uint64_t)((uint32_t)k * 2u)));
      }
#else
      for (int32_t k = 0; k < 64; k++) blk[k] = (int32_t)(int16_t)kwfex_back_load_u16(os + (uint64_t)((uint32_t)k * 2u));
#endif
    } else {
      int16_t raw_b[64];
      int32_t rc = gva_read_bytes_checked(bva, (uint8_t *)raw_b, 128);
      if (rc != 0) return rc;
      for (int32_t k = 0; k < 64; k++) blk[k] = (int32_t)raw_b[k];
    }
    /* Reuse exact z3_idct_q10 (line 9800) & z3_clamp_u8 (line 9811) */
    for (int32_t y = 0; y < 8; y++) {
      for (int32_t x = 0; x < 8; x++) {
        int32_t sum = 0;
        for (int32_t u = 0; u < 8; u++) sum += blk[y * 8 + u] * (int32_t)z3_idct_q10[u * 8 + x];
        tmp[y * 8 + x] = (sum + 512) >> 10;
      }
    }
    for (int32_t y = 0; y < 8; y++) {
      for (int32_t x = 0; x < 8; x++) {
        int32_t sum = 0;
        for (int32_t v = 0; v < 8; v++) sum += tmp[v * 8 + x] * (int32_t)z3_idct_q10[v * 8 + y];
        out[y * 8 + x] = (uint8_t)z3_clamp_u8(((sum + 512) >> 10) + 128);
      }
    }
    uint64_t ova = dst_u8_va + (uint64_t)((uint32_t)b * 64u);
    if (kwfex_gva_surf2d_cache_write(&dc, ova, 64, &od) == 64) {
      kwfex_back_copy_p2b(od, out, 64);
    } else {
      int32_t rc = gva_write_bytes_checked(ova, out, 64);
      if (rc != 0) return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_BULK_BACKING_SHA3_BILINEAR_LTO_CHECK:
 *   1. portable_bulk_backing_ops_guestva:
 *        op=0: memset via kwfex_back_fill (Wasm memory.fill backing)
 *        op=1: memcpy via kwfex_back_copy (Wasm memory.copy backing)
 *        op=2: overlap-safe memmove via page_slice_copy_overlap_span +
 *              adaptive rev-cache backward loop on fragmented PFNs +
 *              kwfex_back_copy (Wasm memory.copy backing)
 *   2. portable_sha3_256_guestva:
 *        Pure MIT FIPS 202 Keccak-f[1600] SHA3-256 over GuestVA Group E.
 *   3. portable_bilinear_rgba_v128_guestva:
 *        Pure v128 i16x8 Q8 bilinear RGBA8888 resize (load_v8x8_u + i8x16.shuffle
 *        + store_v64; 0 extract_lane/replace_lane).
 * ============================================================================ */
int32_t portable_bulk_backing_ops_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t len, int32_t op, int32_t fill_byte) {
  if (len < 0 || op < 0 || op > 2) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return KWFEX_GVA_ST_OK;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  int32_t pf = kwfex_raw_preflight_write_span(dst_va, ulen);
  if (pf != 0) return pf;
  if (op == 0) {
    int32_t rem = len;
    uint64_t cur = dst_va;
    int32_t b = fill_byte & 0xff;
    while (rem > 0) {
      uint64_t off = 0u;
      int32_t n = kwfex_raw_page_slice_write_span(cur, rem, &off);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_fill(off, b, n);
      cur += (uint64_t)(uint32_t)n;
      rem -= n;
    }
    return KWFEX_GVA_ST_OK;
  }

  pf = kwfex_raw_preflight_read_span(src_va, ulen);
  if (pf != 0) return pf;
  if (dst_va == src_va) return KWFEX_GVA_ST_OK;

  if (op == 1) {
    int32_t rem = len;
    uint64_t cd = dst_va, cs = src_va;
    while (rem > 0) {
      uint64_t offs[2] = { 0u, 0u };
      int32_t n = kwfex_raw_page_slice_rw_span(cd, cs, rem, offs);
      if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
      kwfex_back_copy(offs[0], offs[1], n);
      cd += (uint64_t)(uint32_t)n;
      cs += (uint64_t)(uint32_t)n;
      rem -= n;
    }
    return KWFEX_GVA_ST_OK;
  }

  /* op == 2: overlap-safe memmove */
  {
    uint64_t offs[2] = { 0u, 0u };
    int32_t n0 = kwfex_raw_page_slice_copy_overlap_span(dst_va, src_va, len, offs);
    if (n0 == len) {
      kwfex_back_copy(offs[0], offs[1], len);
      return KWFEX_GVA_ST_OK;
    }
    if (dst_va < src_va || (dst_va - src_va) >= ulen) {
      int32_t rem = len;
      uint64_t cd = dst_va, cs = src_va;
      while (rem > 0) {
        int32_t n = kwfex_raw_page_slice_copy_overlap_span(cd, cs, rem, offs);
        if (n <= 0) return -KWFEX_GVA_ST_OVERFLOW;
        kwfex_back_copy(offs[0], offs[1], n);
        cd += (uint64_t)(uint32_t)n;
        cs += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      return KWFEX_GVA_ST_OK;
    }
    /* Overlapping backward move (dst_va > src_va && dst_va < src_va + ulen) */
    kwfex_gva_rev_cache_t dc, sc;
    kwfex_gva_rev_cache_init(&dc, dst_va);
    kwfex_gva_rev_cache_init(&sc, src_va);
    int32_t rem = len;
    while (rem > 0) {
      uint64_t d_end = dst_va + (uint64_t)(uint32_t)rem;
      uint64_t s_end = src_va + (uint64_t)(uint32_t)rem;
      int32_t d_p = (int32_t)(((d_end - 1u) & 4095u) + 1u);
      int32_t s_p = (int32_t)(((s_end - 1u) & 4095u) + 1u);
      int32_t step = rem;
      if (d_p < step) step = d_p;
      if (s_p < step) step = s_p;
      uint64_t cd = d_end - (uint64_t)(uint32_t)step;
      uint64_t cs = s_end - (uint64_t)(uint32_t)step;
      uint64_t od = 0u, os = 0u;
      if (kwfex_gva_rev_cache_write(&dc, cd, step, &od) == step &&
          kwfex_gva_rev_cache_read(&sc, cs, step, &os) == step) {
        kwfex_back_copy(od, os, step);
      } else {
        uint8_t tb[1024];
        int32_t left = step;
        while (left > 0) {
          int32_t take = left < 1024 ? left : 1024;
          uint64_t cd2 = cd + (uint64_t)(uint32_t)(left - take);
          uint64_t cs2 = cs + (uint64_t)(uint32_t)(left - take);
          int32_t rc = gva_read_bytes_checked(cs2, tb, take);
          if (rc != 0) return rc;
          if ((rc = gva_write_bytes_checked(cd2, tb, take)) != 0) return rc;
          left -= take;
        }
      }
      rem -= step;
    }
    return KWFEX_GVA_ST_OK;
  }
}

/* FIPS 202 §3.2.5 Algorithm 5: compute 64-bit Iota round constant from 8-bit LFSR
 * (zero hardcoded 64-bit RC table — fixes missing bit 63 on rc[13..17]). */
static uint64_t z3_keccak_rc_round(uint32_t *lfsr) {
  uint64_t rc = 0u;
  uint32_t r = *lfsr;
  for (uint32_t j = 0u; j < 7u; j++) {
    if (r & 1u) rc |= 1ULL << ((1u << j) - 1u);
    r = (r & 0x80u) ? ((r << 1) ^ 0x71u) : (r << 1);
    r &= 0xffu;
  }
  *lfsr = r;
  return rc;
}

static const uint32_t z3_keccak_rotc[24] = {
  1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
  27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44
};

static const uint32_t z3_keccak_piln[24] = {
  10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1
};

static inline uint64_t z3_rotl64_k(uint64_t x, uint32_t s) {
  return (x << s) | (x >> (64u - s));
}

static void z3_keccak_f1600(uint64_t st[25]) {
  uint64_t bc[5];
  uint32_t lfsr = 1u;
  for (int32_t round = 0; round < 24; round++) {
    /* Theta */
    for (int32_t i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (int32_t i = 0; i < 5; i++) {
      uint64_t t = bc[(i + 4) % 5] ^ z3_rotl64_k(bc[(i + 1) % 5], 1u);
      for (int32_t j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    /* Rho + Pi */
    uint64_t t = st[1];
    for (int32_t i = 0; i < 24; i++) {
      uint32_t j = z3_keccak_piln[i];
      bc[0] = st[j];
      st[j] = z3_rotl64_k(t, z3_keccak_rotc[i]);
      t = bc[0];
    }
    /* Chi */
    for (int32_t j = 0; j < 25; j += 5) {
      for (int32_t i = 0; i < 5; i++) bc[i] = st[j + i];
      for (int32_t i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
    }
    /* Iota */
    st[0] ^= z3_keccak_rc_round(&lfsr);
  }
}

int32_t portable_sha3_256_guestva(uint64_t out_digest_va, uint64_t src_va, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out_digest_va, 32u);
  if (pf != 0) return pf;
  if (len > 0) {
    pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
    if (pf != 0) return pf;
  }

  uint64_t st[25];
  for (int32_t i = 0; i < 25; i++) st[i] = 0u;
  uint8_t blk[136];
  int32_t bpos = 0;
  uint64_t cur = src_va;
  int32_t rem = len;

  while (rem > 0) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t p = 0;
    if (bpos > 0) {
      int32_t need = 136 - bpos;
      int32_t take = n < need ? n : need;
      kwfex_back_copy_b2p(blk + bpos, off, take);
      bpos += take;
      p += take;
      if (bpos == 136) {
        for (int32_t i = 0; i < 17; i++) {
          uint64_t v = 0u;
          for (int32_t k = 0; k < 8; k++) v |= ((uint64_t)blk[i * 8 + k]) << (k * 8);
          st[i] ^= v;
        }
        z3_keccak_f1600(st);
        bpos = 0;
      }
    }
    while (p + 136 <= n) {
      uint64_t bo = off + (uint64_t)(uint32_t)p;
      for (int32_t i = 0; i < 17; i++) {
        st[i] ^= kwfex_back_load_u64(bo + (uint64_t)((uint32_t)i * 8u));
      }
      z3_keccak_f1600(st);
      p += 136;
    }
    if (p < n) {
      int32_t tail = n - p;
      kwfex_back_copy_b2p(blk, off + (uint64_t)(uint32_t)p, tail);
      bpos = tail;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  for (int32_t i = bpos; i < 136; i++) blk[i] = 0u;
  blk[bpos] ^= 0x06u;
  blk[135] ^= 0x80u;
  for (int32_t i = 0; i < 17; i++) {
    uint64_t v = 0u;
    for (int32_t k = 0; k < 8; k++) v |= ((uint64_t)blk[i * 8 + k]) << (k * 8);
    st[i] ^= v;
  }
  z3_keccak_f1600(st);

  uint8_t digest[32];
  for (int32_t i = 0; i < 4; i++) {
    uint64_t v = st[i];
    for (int32_t k = 0; k < 8; k++) digest[i * 8 + k] = (uint8_t)((v >> (k * 8)) & 0xffu);
  }
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(out_digest_va, 32, &od) == 32) {
    kwfex_back_copy_p2b(od, digest, 32);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out_digest_va, digest, 32);
}

typedef struct {
  uint64_t base_va;
  uint64_t end_va;
  uint64_t back_off;
} z3_span128_slot_t;

static inline int32_t z3_span128_read2_get(
    z3_span128_slot_t *sa, z3_span128_slot_t *sb,
    uint64_t total_end, uint64_t va, int32_t len, uint64_t *out_off) {
  uint64_t ulen = (uint64_t)(uint32_t)len;
  uint64_t sp_a = sa->end_va - sa->base_va;
  if (sp_a > 0u && (va - sa->base_va) <= sp_a && ulen <= sp_a - (va - sa->base_va)) {
    *out_off = sa->back_off + (va - sa->base_va);
    return len;
  }
  uint64_t sp_b = sb->end_va - sb->base_va;
  if (sp_b > 0u && (va - sb->base_va) <= sp_b && ulen <= sp_b - (va - sb->base_va)) {
    *out_off = sb->back_off + (va - sb->base_va);
    return len;
  }
  uint64_t page_va = va & ~4095ULL;
  uint64_t ask = total_end > page_va ? (total_end - page_va) : 0u;
  if (ask > 131072ULL) ask = 131072ULL;
  uint64_t need = (va - page_va) + ulen;
  if (ask < need) ask = need;
  uint64_t off = 0u;
  int32_t n = kwfex_raw_page_slice_read_span(page_va, (int32_t)ask, &off);
  if (n <= 0) return 0;
  uint64_t un = (uint64_t)(uint32_t)n;
  z3_span128_slot_t *vict = (sa->end_va <= sb->end_va) ? sa : sb;
  vict->base_va = page_va;
  vict->end_va = page_va + un;
  vict->back_off = off;
  if ((va - page_va) < un && ulen <= un - (va - page_va)) {
    *out_off = off + (va - page_va);
    return len;
  }
  return 0;
}

int32_t portable_bilinear_rgba_v128_guestva(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h,
    uint64_t src_va, int32_t src_w, int32_t src_h) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      dst_w > 1024 || dst_h > 1024 || src_w > 1024 || src_h > 1024) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t src_rb = (uint32_t)src_w * 4u;
  uint32_t dst_rb = (uint32_t)dst_w * 4u;
  uint64_t src_bytes = (uint64_t)src_rb * (uint64_t)(uint32_t)src_h;
  uint64_t dst_bytes = (uint64_t)dst_rb * (uint64_t)(uint32_t)dst_h;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, src_bytes)) != 0) return pf;

  uint32_t step_x = (src_w > 1 && dst_w > 1) ? (((uint32_t)(src_w - 1) << 8) / (uint32_t)(dst_w - 1)) : 0u;
  uint32_t step_y = (src_h > 1 && dst_h > 1) ? (((uint32_t)(src_h - 1) << 8) / (uint32_t)(dst_h - 1)) : 0u;
  uint64_t src_end = src_va + src_bytes;
  uint64_t dst_end = dst_va + dst_bytes;
  z3_span128_slot_t sa = { 0u, 0u, 0u };
  z3_span128_slot_t sb = { 0u, 0u, 0u };
  z3_span128_slot_t dw = { 0u, 0u, 0u };

#ifdef __wasm_simd128__
  const v128_t c256 = wasm_i16x8_splat(256);
  const v128_t c128 = wasm_i16x8_splat(128);
#endif

  for (int32_t dy = 0; dy < dst_h; dy++) {
    uint32_t syq = (uint32_t)dy * step_y;
    int32_t y0 = (int32_t)(syq >> 8);
    int32_t y1 = y0 + 1;
    uint32_t fy = syq & 255u;
    if (y0 >= src_h - 1) { y0 = src_h - 1; y1 = y0; fy = 0u; }
    uint32_t ify = 256u - fy;

    uint64_t r0_va = src_va + (uint64_t)((uint32_t)y0 * src_rb);
    uint64_t r1_va = src_va + (uint64_t)((uint32_t)y1 * src_rb);
    uint64_t d_va = dst_va + (uint64_t)((uint32_t)dy * dst_rb);
    uint64_t r0_off = 0u, r1_off = 0u, d_off = 0u;
    int32_t fast_src = (z3_span128_read2_get(&sa, &sb, src_end, r0_va, (int32_t)src_rb, &r0_off) == (int32_t)src_rb) &&
                       (z3_span128_read2_get(&sa, &sb, src_end, r1_va, (int32_t)src_rb, &r1_off) == (int32_t)src_rb);
    int32_t fast_dst = 0;
    {
      uint64_t sp = dw.end_va - dw.base_va;
      if (sp > 0u && (d_va - dw.base_va) <= sp && dst_rb <= sp - (d_va - dw.base_va)) {
        d_off = dw.back_off + (d_va - dw.base_va);
        fast_dst = 1;
      } else {
        uint64_t ask = dst_end > d_va ? (dst_end - d_va) : 0u;
        if (ask > 131072ULL) ask = 131072ULL;
        if (ask < dst_rb) ask = dst_rb;
        uint64_t off = 0u;
        int32_t n = kwfex_raw_page_slice_write_span(d_va, (int32_t)ask, &off);
        if (n > 0) {
          dw.base_va = d_va;
          dw.end_va = d_va + (uint64_t)(uint32_t)n;
          dw.back_off = off;
          if ((uint32_t)n >= dst_rb) {
            d_off = off;
            fast_dst = 1;
          }
        }
      }
    }

    int32_t dx = 0;
#ifdef __wasm_simd128__
    if (fast_src && fast_dst) {
      const v128_t vfy = wasm_i16x8_splat((int16_t)fy);
      const v128_t vify = wasm_i16x8_splat((int16_t)ify);
      for (; dx + 2 <= dst_w; dx += 2) {
        uint32_t sxqa = (uint32_t)dx * step_x;
        uint32_t sxqb = (uint32_t)(dx + 1) * step_x;
        int32_t x0a = (int32_t)(sxqa >> 8), fxa = (int32_t)(sxqa & 255u);
        int32_t x0b = (int32_t)(sxqb >> 8), fxb = (int32_t)(sxqb & 255u);
        int32_t da_edge = (x0a >= src_w - 1);
        int32_t db_edge = (x0b >= src_w - 1);
        if (da_edge) { x0a = src_w - 1; fxa = 0; }
        if (db_edge) { x0b = src_w - 1; fxb = 0; }

        v128_t v0a, v0b, v1a, v1b;
        uint64_t oa = (uint64_t)((uint32_t)x0a * 4u);
        uint64_t ob = (uint64_t)((uint32_t)x0b * 4u);
        if (!da_edge) {
          v0a = kwfex_back_load_v8x8_u(r0_off + oa);
          v1a = kwfex_back_load_v8x8_u(r1_off + oa);
        } else {
          v128_t p0 = wasm_u16x8_extend_low_u8x16(kwfex_back_load_v32(r0_off + oa));
          v128_t p1 = wasm_u16x8_extend_low_u8x16(kwfex_back_load_v32(r1_off + oa));
          v0a = wasm_i8x16_shuffle(p0, p0, 0,1,2,3,4,5,6,7, 0,1,2,3,4,5,6,7);
          v1a = wasm_i8x16_shuffle(p1, p1, 0,1,2,3,4,5,6,7, 0,1,2,3,4,5,6,7);
        }
        if (!db_edge) {
          v0b = kwfex_back_load_v8x8_u(r0_off + ob);
          v1b = kwfex_back_load_v8x8_u(r1_off + ob);
        } else {
          v128_t p0 = wasm_u16x8_extend_low_u8x16(kwfex_back_load_v32(r0_off + ob));
          v128_t p1 = wasm_u16x8_extend_low_u8x16(kwfex_back_load_v32(r1_off + ob));
          v0b = wasm_i8x16_shuffle(p0, p0, 0,1,2,3,4,5,6,7, 0,1,2,3,4,5,6,7);
          v1b = wasm_i8x16_shuffle(p1, p1, 0,1,2,3,4,5,6,7, 0,1,2,3,4,5,6,7);
        }
        v128_t p00 = wasm_i8x16_shuffle(v0a, v0b, 0,1,2,3,4,5,6,7, 16,17,18,19,20,21,22,23);
        v128_t p01 = wasm_i8x16_shuffle(v0a, v0b, 8,9,10,11,12,13,14,15, 24,25,26,27,28,29,30,31);
        v128_t p10 = wasm_i8x16_shuffle(v1a, v1b, 0,1,2,3,4,5,6,7, 16,17,18,19,20,21,22,23);
        v128_t p11 = wasm_i8x16_shuffle(v1a, v1b, 8,9,10,11,12,13,14,15, 24,25,26,27,28,29,30,31);

        v128_t vfx = wasm_i16x8_make(
            (int16_t)fxa, (int16_t)fxa, (int16_t)fxa, (int16_t)fxa,
            (int16_t)fxb, (int16_t)fxb, (int16_t)fxb, (int16_t)fxb);
        v128_t vifx = wasm_i16x8_sub(c256, vfx);
        v128_t top = wasm_u16x8_shr(
            wasm_i16x8_add(wasm_i16x8_add(wasm_i16x8_mul(p00, vifx), wasm_i16x8_mul(p01, vfx)), c128), 8);
        v128_t bot = wasm_u16x8_shr(
            wasm_i16x8_add(wasm_i16x8_add(wasm_i16x8_mul(p10, vifx), wasm_i16x8_mul(p11, vfx)), c128), 8);
        v128_t out16 = wasm_u16x8_shr(
            wasm_i16x8_add(wasm_i16x8_add(wasm_i16x8_mul(top, vify), wasm_i16x8_mul(bot, vfy)), c128), 8);
        v128_t out8 = wasm_u8x16_narrow_i16x8(out16, out16);
        kwfex_back_store_v64(d_off + (uint64_t)((uint32_t)dx * 4u), out8);
      }
    }
#endif
    for (; dx < dst_w; dx++) {
      uint32_t sxq = (uint32_t)dx * step_x;
      int32_t x0 = (int32_t)(sxq >> 8);
      int32_t x1 = x0 + 1;
      uint32_t fx = sxq & 255u;
      if (x0 >= src_w - 1) { x0 = src_w - 1; x1 = x0; fx = 0u; }
      uint32_t ifx = 256u - fx;
      uint8_t b00[4], b01[4], b10[4], b11[4], ob[4];
      if (fast_src) {
        kwfex_back_copy_b2p(b00, r0_off + (uint64_t)((uint32_t)x0 * 4u), 4);
        kwfex_back_copy_b2p(b01, r0_off + (uint64_t)((uint32_t)x1 * 4u), 4);
        kwfex_back_copy_b2p(b10, r1_off + (uint64_t)((uint32_t)x0 * 4u), 4);
        kwfex_back_copy_b2p(b11, r1_off + (uint64_t)((uint32_t)x1 * 4u), 4);
      } else {
        int32_t rc;
        if ((rc = gva_read_bytes_checked(r0_va + (uint64_t)((uint32_t)x0 * 4u), b00, 4)) != 0) return rc;
        if ((rc = gva_read_bytes_checked(r0_va + (uint64_t)((uint32_t)x1 * 4u), b01, 4)) != 0) return rc;
        if ((rc = gva_read_bytes_checked(r1_va + (uint64_t)((uint32_t)x0 * 4u), b10, 4)) != 0) return rc;
        if ((rc = gva_read_bytes_checked(r1_va + (uint64_t)((uint32_t)x1 * 4u), b11, 4)) != 0) return rc;
      }
      for (int32_t c = 0; c < 4; c++) {
        uint32_t top = ((uint32_t)b00[c] * ifx + (uint32_t)b01[c] * fx + 128u) >> 8;
        uint32_t bot = ((uint32_t)b10[c] * ifx + (uint32_t)b11[c] * fx + 128u) >> 8;
        ob[c] = (uint8_t)((top * ify + bot * fy + 128u) >> 8);
      }
      if (fast_dst) {
        kwfex_back_copy_p2b(d_off + (uint64_t)((uint32_t)dx * 4u), ob, 4);
      } else {
        int32_t rc = gva_write_bytes_checked(d_va + (uint64_t)((uint32_t)dx * 4u), ob, 4);
        if (rc != 0) return rc;
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_NARROW_STORE_BLAKE3_HMAC_PIXFMT_LTO_CHECK:
 *   1. portable_pixfmt_rgba_convert_v128_guestva:
 *        mode=0: RGBA8888 -> RGB565 (load_v128/load_v32 + store_v64/v32/v16)
 *        mode=1: RGBA8888 -> Gray8  (load_v128/load_v32 + store_v32/v8)
 *        Pure v128 SIMD, zero extract_lane/replace_lane, exact odd tails.
 *   2. portable_blake3_guestva:
 *        Official BLAKE3-256 with v128 i32x4 G quarter-round + streaming
 *        Merkle tree CV stack (len=0, 64, 1024, 31744, 65536).
 * ============================================================================ */
int32_t portable_pixfmt_rgba_convert_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t count, int32_t mode) {
  if (count < 0 || (mode != 0 && mode != 1)) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint32_t dst_bpp = (mode == 0) ? 2u : 1u;
  uint64_t src_bytes = (uint64_t)(uint32_t)count * 4u;
  uint64_t dst_bytes = (uint64_t)(uint32_t)count * (uint64_t)dst_bpp;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, src_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + src_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + dst_bytes);

  int32_t i = 0;
  while (i < count) {
    int32_t rem = count - i;
    int32_t step = rem > 16384 ? 16384 : rem;
    uint64_t os = 0u, od = 0u;
    uint64_t sva = src_va + (uint64_t)((uint32_t)i * 4u);
    uint64_t dva = dst_va + (uint64_t)((uint32_t)i * dst_bpp);
    if (kwfex_gva_surf2d_cache_read(&sc, sva, step * 4, &os) == step * 4 &&
        kwfex_gva_surf2d_cache_write(&dc, dva, step * (int32_t)dst_bpp, &od) == step * (int32_t)dst_bpp) {
      int32_t k = 0;
#ifdef __wasm_simd128__
      if (mode == 0) {
        const v128_t m1f = wasm_i32x4_splat(0x1f);
        const v128_t m3f = wasm_i32x4_splat(0x3f);
        for (; k + 4 <= step; k += 4) {
          v128_t px = kwfex_back_load_v128(os + (uint64_t)((uint32_t)k * 4u));
          v128_t r = wasm_i32x4_shl(wasm_v128_and(wasm_u32x4_shr(px, 3), m1f), 11);
          v128_t g = wasm_i32x4_shl(wasm_v128_and(wasm_u32x4_shr(px, 10), m3f), 5);
          v128_t b = wasm_v128_and(wasm_u32x4_shr(px, 19), m1f);
          v128_t rgb32 = wasm_v128_or(wasm_v128_or(r, g), b);
          v128_t rgb16 = wasm_u16x8_narrow_i32x4(rgb32, rgb32);
          kwfex_back_store_v64(od + (uint64_t)((uint32_t)k * 2u), rgb16);
        }
        int32_t tail = step - k;
        if (tail >= 2) {
          v128_t px = kwfex_back_load_v64(os + (uint64_t)((uint32_t)k * 4u));
          v128_t r = wasm_i32x4_shl(wasm_v128_and(wasm_u32x4_shr(px, 3), m1f), 11);
          v128_t g = wasm_i32x4_shl(wasm_v128_and(wasm_u32x4_shr(px, 10), m3f), 5);
          v128_t b = wasm_v128_and(wasm_u32x4_shr(px, 19), m1f);
          v128_t rgb16 = wasm_u16x8_narrow_i32x4(wasm_v128_or(wasm_v128_or(r, g), b), wasm_i32x4_splat(0));
          kwfex_back_store_v32(od + (uint64_t)((uint32_t)k * 2u), rgb16);
          k += 2;
        }
        if (k < step) {
          v128_t px = kwfex_back_load_v32(os + (uint64_t)((uint32_t)k * 4u));
          v128_t r = wasm_i32x4_shl(wasm_v128_and(wasm_u32x4_shr(px, 3), m1f), 11);
          v128_t g = wasm_i32x4_shl(wasm_v128_and(wasm_u32x4_shr(px, 10), m3f), 5);
          v128_t b = wasm_v128_and(wasm_u32x4_shr(px, 19), m1f);
          v128_t rgb16 = wasm_u16x8_narrow_i32x4(wasm_v128_or(wasm_v128_or(r, g), b), wasm_i32x4_splat(0));
          kwfex_back_store_v16(od + (uint64_t)((uint32_t)k * 2u), rgb16);
          k++;
        }
      } else {
        const v128_t mff = wasm_i32x4_splat(0xff);
        const v128_t c77 = wasm_i32x4_splat(77);
        const v128_t c150 = wasm_i32x4_splat(150);
        const v128_t c29 = wasm_i32x4_splat(29);
        const v128_t c128 = wasm_i32x4_splat(128);
        for (; k + 4 <= step; k += 4) {
          v128_t px = kwfex_back_load_v128(os + (uint64_t)((uint32_t)k * 4u));
          v128_t r = wasm_v128_and(px, mff);
          v128_t g = wasm_v128_and(wasm_u32x4_shr(px, 8), mff);
          v128_t b = wasm_v128_and(wasm_u32x4_shr(px, 16), mff);
          v128_t y32 = wasm_u32x4_shr(
              wasm_i32x4_add(
                  wasm_i32x4_add(wasm_i32x4_mul(r, c77), wasm_i32x4_mul(g, c150)),
                  wasm_i32x4_add(wasm_i32x4_mul(b, c29), c128)), 8);
          v128_t y16 = wasm_u16x8_narrow_i32x4(y32, y32);
          v128_t y8 = wasm_u8x16_narrow_i16x8(y16, y16);
          kwfex_back_store_v32(od + (uint64_t)(uint32_t)k, y8);
        }
        for (; k < step; k++) {
          v128_t px = kwfex_back_load_v32(os + (uint64_t)((uint32_t)k * 4u));
          v128_t r = wasm_v128_and(px, mff);
          v128_t g = wasm_v128_and(wasm_u32x4_shr(px, 8), mff);
          v128_t b = wasm_v128_and(wasm_u32x4_shr(px, 16), mff);
          v128_t y32 = wasm_u32x4_shr(
              wasm_i32x4_add(
                  wasm_i32x4_add(wasm_i32x4_mul(r, c77), wasm_i32x4_mul(g, c150)),
                  wasm_i32x4_add(wasm_i32x4_mul(b, c29), c128)), 8);
          v128_t y16 = wasm_u16x8_narrow_i32x4(y32, y32);
          v128_t y8 = wasm_u8x16_narrow_i16x8(y16, y16);
          kwfex_back_store_v8(od + (uint64_t)(uint32_t)k, y8);
        }
      }
#else
      for (; k < step; k++) {
        uint32_t px = kwfex_back_load_u32(os + (uint64_t)((uint32_t)k * 4u));
        uint32_t r = px & 0xffu, g = (px >> 8) & 0xffu, b = (px >> 16) & 0xffu;
        if (mode == 0) {
          kwfex_back_store_u16(od + (uint64_t)((uint32_t)k * 2u), ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3));
        } else {
          kwfex_back_store_u8(od + (uint64_t)(uint32_t)k, (r * 77u + g * 150u + b * 29u + 128u) >> 8);
        }
      }
#endif
      i += step;
    } else {
      int32_t take = rem > 64 ? 64 : rem;
      uint8_t sbuf[256], dbuf[128];
      int32_t rc = gva_read_bytes_checked(sva, sbuf, take * 4);
      if (rc != 0) return rc;
      for (int32_t k = 0; k < take; k++) {
        uint32_t r = sbuf[k * 4], g = sbuf[k * 4 + 1], b = sbuf[k * 4 + 2];
        if (mode == 0) {
          uint16_t v = (uint16_t)(((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3));
          dbuf[k * 2] = (uint8_t)(v & 0xffu);
          dbuf[k * 2 + 1] = (uint8_t)(v >> 8);
        } else {
          dbuf[k] = (uint8_t)((r * 77u + g * 150u + b * 29u + 128u) >> 8);
        }
      }
      rc = gva_write_bytes_checked(dva, dbuf, take * (int32_t)dst_bpp);
      if (rc != 0) return rc;
      i += take;
    }
  }
  return KWFEX_GVA_ST_OK;
}

static const uint32_t z3_b3_iv[8] = {
  0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
  0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

static const uint32_t z3_b3_perm[16] = {
  2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

#ifdef __wasm_simd128__
static inline v128_t z3_b3_rotr32_v(v128_t x, int32_t s) {
  return wasm_v128_or(wasm_u32x4_shr(x, s), wasm_i32x4_shl(x, 32 - s));
}
#else
static inline uint32_t z3_b3_rotr32(uint32_t x, uint32_t s) {
  return (x >> s) | (x << (32u - s));
}
#endif

static void z3_b3_compress(
    const uint32_t cv[8], const uint32_t m_in[16],
    uint32_t block_len, uint64_t counter, uint32_t flags, uint32_t out8[8]) {
  uint32_t m[16], t[16];
  for (int32_t i = 0; i < 16; i++) m[i] = m_in[i];
#ifdef __wasm_simd128__
  v128_t r0 = wasm_v128_load(cv);
  v128_t r1 = wasm_v128_load(cv + 4);
  v128_t r2 = wasm_v128_load(z3_b3_iv);
  v128_t r3 = wasm_i32x4_make(
      (int32_t)(uint32_t)counter,
      (int32_t)(uint32_t)(counter >> 32),
      (int32_t)block_len,
      (int32_t)flags);
  for (int32_t round = 0; round < 7; round++) {
    v128_t mx = wasm_i32x4_make((int32_t)m[0], (int32_t)m[2], (int32_t)m[4], (int32_t)m[6]);
    v128_t my = wasm_i32x4_make((int32_t)m[1], (int32_t)m[3], (int32_t)m[5], (int32_t)m[7]);
    r0 = wasm_i32x4_add(wasm_i32x4_add(r0, r1), mx);
    r3 = z3_b3_rotr32_v(wasm_v128_xor(r3, r0), 16);
    r2 = wasm_i32x4_add(r2, r3);
    r1 = z3_b3_rotr32_v(wasm_v128_xor(r1, r2), 12);
    r0 = wasm_i32x4_add(wasm_i32x4_add(r0, r1), my);
    r3 = z3_b3_rotr32_v(wasm_v128_xor(r3, r0), 8);
    r2 = wasm_i32x4_add(r2, r3);
    r1 = z3_b3_rotr32_v(wasm_v128_xor(r1, r2), 7);

    r1 = wasm_i32x4_shuffle(r1, r1, 1, 2, 3, 0);
    r2 = wasm_i32x4_shuffle(r2, r2, 2, 3, 0, 1);
    r3 = wasm_i32x4_shuffle(r3, r3, 3, 0, 1, 2);

    mx = wasm_i32x4_make((int32_t)m[8], (int32_t)m[10], (int32_t)m[12], (int32_t)m[14]);
    my = wasm_i32x4_make((int32_t)m[9], (int32_t)m[11], (int32_t)m[13], (int32_t)m[15]);
    r0 = wasm_i32x4_add(wasm_i32x4_add(r0, r1), mx);
    r3 = z3_b3_rotr32_v(wasm_v128_xor(r3, r0), 16);
    r2 = wasm_i32x4_add(r2, r3);
    r1 = z3_b3_rotr32_v(wasm_v128_xor(r1, r2), 12);
    r0 = wasm_i32x4_add(wasm_i32x4_add(r0, r1), my);
    r3 = z3_b3_rotr32_v(wasm_v128_xor(r3, r0), 8);
    r2 = wasm_i32x4_add(r2, r3);
    r1 = z3_b3_rotr32_v(wasm_v128_xor(r1, r2), 7);

    r1 = wasm_i32x4_shuffle(r1, r1, 3, 0, 1, 2);
    r2 = wasm_i32x4_shuffle(r2, r2, 2, 3, 0, 1);
    r3 = wasm_i32x4_shuffle(r3, r3, 1, 2, 3, 0);

    if (round < 6) {
      for (int32_t i = 0; i < 16; i++) t[i] = m[z3_b3_perm[i]];
      for (int32_t i = 0; i < 16; i++) m[i] = t[i];
    }
  }
  wasm_v128_store(out8, wasm_v128_xor(r0, r2));
  wasm_v128_store(out8 + 4, wasm_v128_xor(r1, r3));
#else
  uint32_t st[16];
  for (int32_t i = 0; i < 8; i++) st[i] = cv[i];
  for (int32_t i = 0; i < 4; i++) st[8 + i] = z3_b3_iv[i];
  st[12] = (uint32_t)counter;
  st[13] = (uint32_t)(counter >> 32);
  st[14] = block_len;
  st[15] = flags;
  static const int32_t gidx[8][4] = {
    {0,4,8,12}, {1,5,9,13}, {2,6,10,14}, {3,7,11,15},
    {0,5,10,15}, {1,6,11,12}, {2,7,8,13}, {3,4,9,14},
  };
  for (int32_t round = 0; round < 7; round++) {
    for (int32_t g = 0; g < 8; g++) {
      int32_t a = gidx[g][0], b = gidx[g][1], c = gidx[g][2], d = gidx[g][3];
      st[a] = st[a] + st[b] + m[g * 2];
      st[d] = z3_b3_rotr32(st[d] ^ st[a], 16u);
      st[c] = st[c] + st[d];
      st[b] = z3_b3_rotr32(st[b] ^ st[c], 12u);
      st[a] = st[a] + st[b] + m[g * 2 + 1];
      st[d] = z3_b3_rotr32(st[d] ^ st[a], 8u);
      st[c] = st[c] + st[d];
      st[b] = z3_b3_rotr32(st[b] ^ st[c], 7u);
    }
    if (round < 6) {
      for (int32_t i = 0; i < 16; i++) t[i] = m[z3_b3_perm[i]];
      for (int32_t i = 0; i < 16; i++) m[i] = t[i];
    }
  }
  for (int32_t i = 0; i < 8; i++) out8[i] = st[i] ^ st[i + 8];
#endif
}

int32_t portable_blake3_guestva(uint64_t out_digest_va, uint64_t src_va, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out_digest_va, 32u);
  if (pf != 0) return pf;
  if (len > 0) {
    pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len);
    if (pf != 0) return pf;
  }

  uint64_t s_base = 0u, s_end = 0u, s_off = 0u;
  uint64_t total_end = src_va + (uint64_t)(uint32_t)len;
  uint32_t num_chunks = (len == 0) ? 1u : (((uint32_t)len + 1023u) >> 10);
  uint32_t cv_stack[54][8];
  int32_t sp = 0;
  uint32_t cv[8];

  for (uint32_t c = 0u; c < num_chunks; c++) {
    uint64_t cva = src_va + (uint64_t)c * 1024u;
    uint32_t clen = (len == 0) ? 0u : ((uint32_t)len - c * 1024u);
    if (clen > 1024u) clen = 1024u;
    uint32_t nblk = (clen == 0u) ? 1u : ((clen + 63u) >> 6);
    for (int32_t i = 0; i < 8; i++) cv[i] = z3_b3_iv[i];
    int32_t is_only = (num_chunks == 1u);

    for (uint32_t b = 0u; b < nblk; b++) {
      uint32_t blen = (clen == 0u) ? 0u : (clen - b * 64u);
      if (blen > 64u) blen = 64u;
      uint32_t m[16];
      uint64_t bva = cva + (uint64_t)b * 64u;
      if (blen == 64u) {
        uint64_t span = s_end - s_base;
        if (!(span > 0u && (bva - s_base) <= span && 64u <= span - (bva - s_base))) {
          uint64_t ask = total_end > bva ? (total_end - bva) : 64u;
          if (ask > 131072ULL) ask = 131072ULL;
          uint64_t off = 0u;
          int32_t n = kwfex_raw_page_slice_read_span(bva, (int32_t)ask, &off);
          if (n > 0) {
            s_base = bva;
            s_end = bva + (uint64_t)(uint32_t)n;
            s_off = off;
          }
        }
        uint64_t span2 = s_end - s_base;
        if (span2 > 0u && (bva - s_base) <= span2 && 64u <= span2 - (bva - s_base)) {
          uint64_t bo = s_off + (bva - s_base);
          for (int32_t i = 0; i < 16; i++) m[i] = kwfex_back_load_u32(bo + (uint64_t)((uint32_t)i * 4u));
        } else {
          uint8_t bb[64];
          int32_t rc = gva_read_bytes_checked(bva, bb, 64);
          if (rc != 0) return rc;
          for (int32_t i = 0; i < 16; i++) {
            m[i] = (uint32_t)bb[i * 4] | ((uint32_t)bb[i * 4 + 1] << 8) |
                   ((uint32_t)bb[i * 4 + 2] << 16) | ((uint32_t)bb[i * 4 + 3] << 24);
          }
        }
      } else {
        uint8_t bb[64];
        for (int32_t i = 0; i < 64; i++) bb[i] = 0u;
        if (blen > 0u) {
          int32_t rc = gva_read_bytes_checked(bva, bb, (int32_t)blen);
          if (rc != 0) return rc;
        }
        for (int32_t i = 0; i < 16; i++) {
          m[i] = (uint32_t)bb[i * 4] | ((uint32_t)bb[i * 4 + 1] << 8) |
                 ((uint32_t)bb[i * 4 + 2] << 16) | ((uint32_t)bb[i * 4 + 3] << 24);
        }
      }
      uint32_t flags = (b == 0u ? 1u : 0u) |
                       (b == nblk - 1u ? 2u : 0u) |
                       ((is_only && b == nblk - 1u) ? 8u : 0u);
      uint32_t out_cv[8];
      z3_b3_compress(cv, m, blen, (uint64_t)c, flags, out_cv);
      for (int32_t i = 0; i < 8; i++) cv[i] = out_cv[i];
    }

    if (c + 1u < num_chunks) {
      uint32_t total = c + 1u;
      while ((total & 1u) == 0u) {
        uint32_t pm[16];
        sp--;
        for (int32_t i = 0; i < 8; i++) {
          pm[i] = cv_stack[sp][i];
          pm[8 + i] = cv[i];
        }
        z3_b3_compress(z3_b3_iv, pm, 64u, 0u, 4u, cv);
        total >>= 1;
      }
      for (int32_t i = 0; i < 8; i++) cv_stack[sp][i] = cv[i];
      sp++;
    } else {
      while (sp > 0) {
        uint32_t pm[16];
        sp--;
        for (int32_t i = 0; i < 8; i++) {
          pm[i] = cv_stack[sp][i];
          pm[8 + i] = cv[i];
        }
        uint32_t pflags = 4u | (sp == 0 ? 8u : 0u);
        z3_b3_compress(z3_b3_iv, pm, 64u, 0u, pflags, cv);
      }
    }
  }

  uint8_t digest[32];
  for (int32_t i = 0; i < 8; i++) {
    digest[i * 4 + 0] = (uint8_t)(cv[i] & 0xffu);
    digest[i * 4 + 1] = (uint8_t)((cv[i] >> 8) & 0xffu);
    digest[i * 4 + 2] = (uint8_t)((cv[i] >> 16) & 0xffu);
    digest[i * 4 + 3] = (uint8_t)((cv[i] >> 24) & 0xffu);
  }
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(out_digest_va, 32, &od) == 32) {
    kwfex_back_copy_p2b(od, digest, 32);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out_digest_va, digest, 32);
}

/* ============================================================================
 * Z3_XCHACHA20_BC4_BWT_LTO_CHECK:
 *   1. portable_xchacha20_poly1305_guestva:
 *        IETF XChaCha20-Poly1305 (192-bit nonce, HChaCha20 subkey derivation +
 *        ChaCha20-Poly1305 64 KiB seal/open, tamper -> -8 before any dst write).
 *   2. portable_bc4_rgtc1_decode_guestva:
 *        Standard BC4_UNORM / RGTC1 8-byte 4x4 block decoder -> u8 image
 *        (v128 SIMD store_v32 rows, 0 extract_lane/replace_lane).
 *   3. portable_ibwt_mtf_decode_guestva:
 *        bzip2-style inverse MTF + O(N) LF-mapping inverse BWT (<= 32 KiB).
 * ============================================================================ */
static void z3_hchacha20(const uint32_t key[8], const uint8_t nonce16[16], uint32_t out_key[8]) {
  uint32_t s[16] = {
    0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
    key[0], key[1], key[2], key[3],
    key[4], key[5], key[6], key[7],
    load_le32_u8(nonce16 + 0), load_le32_u8(nonce16 + 4),
    load_le32_u8(nonce16 + 8), load_le32_u8(nonce16 + 12),
  };
  for (int32_t r = 0; r < 10; r++) {
    chacha20_qr_scalar(s, 0, 4,  8, 12);
    chacha20_qr_scalar(s, 1, 5,  9, 13);
    chacha20_qr_scalar(s, 2, 6, 10, 14);
    chacha20_qr_scalar(s, 3, 7, 11, 15);
    chacha20_qr_scalar(s, 0, 5, 10, 15);
    chacha20_qr_scalar(s, 1, 6, 11, 12);
    chacha20_qr_scalar(s, 2, 7,  8, 13);
    chacha20_qr_scalar(s, 3, 4,  9, 14);
  }
  out_key[0] = s[0]; out_key[1] = s[1]; out_key[2] = s[2]; out_key[3] = s[3];
  out_key[4] = s[12]; out_key[5] = s[13]; out_key[6] = s[14]; out_key[7] = s[15];
}

int32_t portable_xchacha20_poly1305_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t len,
    uint64_t aad_va, int32_t aad_len,
    uint64_t key32_va, uint64_t nonce24_va,
    uint64_t tag16_va, int32_t mode) {
  if (len < 0 || aad_len < 0 || (mode != 0 && mode != 1)) return -KWFEX_GVA_ST_OVERFLOW;
  if (len > 0 && dst_va < src_va + (uint64_t)(uint32_t)len && src_va < dst_va + (uint64_t)(uint32_t)len) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (len > 0) {
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;
  }
  if (aad_len > 0 && (pf = kwfex_raw_preflight_read_span(aad_va, (uint64_t)(uint32_t)aad_len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(key32_va, 32u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(nonce24_va, 24u)) != 0) return pf;
  pf = (mode == 0)
    ? kwfex_raw_preflight_write_span(tag16_va, 16u)
    : kwfex_raw_preflight_read_span(tag16_va, 16u);
  if (pf != 0) return pf;

  /* 1-slot read cache for co-located control page (key32 + nonce24 + aad + tag_rd) */
  kwfex_gva_surf2d_cache_t ctrl;
  uint64_t ctrl_max = key32_va + 4096u;
  if (nonce24_va + 24u > ctrl_max) ctrl_max = nonce24_va + 24u;
  if (aad_len > 0 && aad_va + (uint64_t)(uint32_t)aad_len > ctrl_max) ctrl_max = aad_va + (uint64_t)(uint32_t)aad_len;
  kwfex_gva_surf2d_cache_init(&ctrl, ctrl_max);

  uint8_t key_b[32], nonce_b[24], otk[64];
  uint64_t ko = 0u, no = 0u;
  int32_t rc;
  if (kwfex_gva_surf2d_cache_read(&ctrl, key32_va, 32, &ko) == 32) {
    kwfex_back_copy_b2p(key_b, ko, 32);
  } else if ((rc = gva_read_bytes_checked(key32_va, key_b, 32)) != 0) return rc;
  if (kwfex_gva_surf2d_cache_read(&ctrl, nonce24_va, 24, &no) == 24) {
    kwfex_back_copy_b2p(nonce_b, no, 24);
  } else if ((rc = gva_read_bytes_checked(nonce24_va, nonce_b, 24)) != 0) return rc;

  uint32_t base_key[8], subkey[8], subnonce[3];
  for (int32_t i = 0; i < 8; i++) base_key[i] = load_le32_u8(key_b + i * 4);
  z3_hchacha20(base_key, nonce_b, subkey);
  subnonce[0] = 0u;
  subnonce[1] = load_le32_u8(nonce_b + 16);
  subnonce[2] = load_le32_u8(nonce_b + 20);
  chacha20_block_scalar(subkey, subnonce, 0u, otk);

  z3_poly1305_ctx_t pctx;
  z3_poly1305_init(&pctx, otk);
  if (aad_len > 0) {
    uint64_t ao = 0u;
    if (aad_len <= 1024 && kwfex_gva_surf2d_cache_read(&ctrl, aad_va, aad_len, &ao) == aad_len) {
      uint8_t ab[1024];
      kwfex_back_copy_b2p(ab, ao, aad_len);
      z3_poly1305_update(&pctx, ab, aad_len);
    } else if ((rc = z3_poly1305_feed_gva(&pctx, aad_va, aad_len)) != 0) return rc;
  }
  z3_poly1305_pad16(&pctx);

  uint8_t lens16[16];
  put_le64_u8(lens16 + 0, (uint64_t)(uint32_t)aad_len);
  put_le64_u8(lens16 + 8, (uint64_t)(uint32_t)len);

  if (mode == 1) {
    uint8_t exp_tag[16], got_tag[16];
    uint64_t to = 0u;
    if (kwfex_gva_surf2d_cache_read(&ctrl, tag16_va, 16, &to) == 16) {
      kwfex_back_copy_b2p(exp_tag, to, 16);
    } else if ((rc = gva_read_bytes_checked(tag16_va, exp_tag, 16)) != 0) return rc;
    if (len > 0 && (rc = z3_poly1305_feed_gva(&pctx, src_va, len)) != 0) return rc;
    z3_poly1305_pad16(&pctx);
    z3_poly1305_update(&pctx, lens16, 16);
    z3_poly1305_final(&pctx, got_tag);
    uint32_t diff = 0u;
    for (int32_t i = 0; i < 16; i++) diff |= (uint32_t)(got_tag[i] ^ exp_tag[i]);
    if (diff != 0u) return -8; /* tamper reject, zero dst bytes mutated */
  }

  _Alignas(16) uint8_t strip[1024];
  uint32_t ctr = 1u;
  uint64_t s_cur = src_va, d_cur = dst_va, s_off = 0u, d_off = 0u;
  uint64_t d_span_base = dst_va, d_span_end = dst_va, d_span_off = 0u;
  int32_t s_rem = 0, d_rem = 0, left = len;
  while (left > 0) {
    int32_t chunk = left < 1024 ? left : 1024;
    int32_t got = 0;
    while (got < chunk) {
      if (s_rem <= 0) {
        int32_t ns = kwfex_raw_page_slice_read_span(s_cur, left - got, &s_off);
        if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        s_rem = ns;
      }
      int32_t take = (chunk - got) < s_rem ? (chunk - got) : s_rem;
      kwfex_back_copy_b2p(strip + got, s_off, take);
      s_off += (uint64_t)(uint32_t)take;
      s_cur += (uint64_t)(uint32_t)take;
      s_rem -= take;
      got += take;
    }
    z3_chacha_xor_priv(subkey, subnonce, &ctr, strip, chunk);
    if (mode == 0) z3_poly1305_update(&pctx, strip, chunk);
    int32_t put = 0;
    while (put < chunk) {
      if (d_rem <= 0) {
        int32_t ask = left - put;
        if (mode == 0 && tag16_va == dst_va + (uint64_t)(uint32_t)len) ask += 16;
        int32_t nd = kwfex_raw_page_slice_write_span(d_cur, ask, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        d_span_base = d_cur;
        d_span_end = d_cur + (uint64_t)(uint32_t)nd;
        d_span_off = d_off;
        d_rem = nd;
      }
      int32_t take = (chunk - put) < d_rem ? (chunk - put) : d_rem;
      kwfex_back_copy_p2b(d_off, strip + put, take);
      d_off += (uint64_t)(uint32_t)take;
      d_cur += (uint64_t)(uint32_t)take;
      d_rem -= take;
      put += take;
    }
    left -= chunk;
  }

  if (mode == 0) {
    uint8_t tag[16];
    z3_poly1305_pad16(&pctx);
    z3_poly1305_update(&pctx, lens16, 16);
    z3_poly1305_final(&pctx, tag);
    uint64_t dspan = d_span_end - d_span_base;
    if (dspan > 0u && (tag16_va - d_span_base) <= dspan && 16u <= dspan - (tag16_va - d_span_base)) {
      kwfex_back_copy_p2b(d_span_off + (tag16_va - d_span_base), tag, 16);
      return KWFEX_GVA_ST_OK;
    }
    return gva_write_bytes_checked(tag16_va, tag, 16);
  }
  return KWFEX_GVA_ST_OK;
}

int32_t portable_bc4_rgtc1_decode_guestva(
    uint64_t dst_u8_va, uint64_t src_bc4_va, int32_t width, int32_t height) {
  if (width <= 0 || height <= 0 || (width & 3) != 0 || (height & 3) != 0 ||
      width > 1024 || height > 1024) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t bx_n = (uint32_t)width >> 2;
  uint32_t by_n = (uint32_t)height >> 2;
  uint64_t src_bytes = (uint64_t)bx_n * (uint64_t)by_n * 8u;
  uint64_t dst_bytes = (uint64_t)(uint32_t)width * (uint64_t)(uint32_t)height;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_u8_va, dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_bc4_va, src_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_bc4_va + src_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_u8_va + dst_bytes);

  for (uint32_t by = 0u; by < by_n; by++) {
    for (uint32_t bx = 0u; bx < bx_n; bx++) {
      uint8_t blk[8];
      uint64_t sbva = src_bc4_va + ((uint64_t)by * (uint64_t)bx_n + (uint64_t)bx) * 8u;
      uint64_t os = 0u;
      if (kwfex_gva_surf2d_cache_read(&sc, sbva, 8, &os) == 8) {
        kwfex_back_copy_b2p(blk, os, 8);
      } else {
        int32_t rc = gva_read_bytes_checked(sbva, blk, 8);
        if (rc != 0) return rc;
      }
      uint32_t a0 = blk[0], a1 = blk[1];
      uint8_t pal[8];
      pal[0] = (uint8_t)a0;
      pal[1] = (uint8_t)a1;
      if (a0 > a1) {
        for (uint32_t k = 1u; k <= 6u; k++) pal[k + 1u] = (uint8_t)(((7u - k) * a0 + k * a1) / 7u);
      } else {
        for (uint32_t k = 1u; k <= 4u; k++) pal[k + 1u] = (uint8_t)(((5u - k) * a0 + k * a1) / 5u);
        pal[6] = 0u;
        pal[7] = 255u;
      }
      uint64_t bits = 0u;
      for (int32_t k = 0; k < 6; k++) bits |= ((uint64_t)blk[2 + k]) << (k * 8);
      for (uint32_t r = 0u; r < 4u; r++) {
        uint8_t row4[4];
        for (uint32_t c = 0u; c < 4u; c++) {
          row4[c] = pal[(bits >> ((r * 4u + c) * 3u)) & 7u];
        }
        uint64_t dva = dst_u8_va + ((uint64_t)(by * 4u + r) * (uint64_t)(uint32_t)width) + (uint64_t)(bx * 4u);
        uint64_t od = 0u;
        if (kwfex_gva_surf2d_cache_write(&dc, dva, 4, &od) == 4) {
#ifdef __wasm_simd128__
          kwfex_back_store_v32(od, wasm_v128_load32_zero(row4));
#else
          kwfex_back_copy_p2b(od, row4, 4);
#endif
        } else {
          int32_t rc = gva_write_bytes_checked(dva, row4, 4);
          if (rc != 0) return rc;
        }
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

static uint8_t z3_bwt_mtf[32768];
static uint8_t z3_bwt_l[32768];
static uint8_t z3_bwt_out[32768];
static uint32_t z3_bwt_lf[32768];

int32_t portable_ibwt_mtf_decode_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t len, int32_t primary_idx) {
  if (len < 0 || len > 32768) return -KWFEX_GVA_ST_OVERFLOW;
  if (len == 0) return (primary_idx == 0) ? KWFEX_GVA_ST_OK : -KWFEX_GVA_ST_OVERFLOW;
  if (primary_idx < 0 || primary_idx >= len) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  int32_t pos = 0;
  while (pos < len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_bwt_mtf + pos, off, n);
    pos += n;
  }

  /* Inverse Move-To-Front */
  uint8_t mtf[256];
  for (int32_t i = 0; i < 256; i++) mtf[i] = (uint8_t)i;
  uint32_t cnt[256];
  for (int32_t i = 0; i < 256; i++) cnt[i] = 0u;
  for (int32_t i = 0; i < len; i++) {
    uint8_t idx = z3_bwt_mtf[i];
    uint8_t ch = mtf[idx];
    for (int32_t j = (int32_t)idx; j > 0; j--) mtf[j] = mtf[j - 1];
    mtf[0] = ch;
    z3_bwt_l[i] = ch;
    cnt[ch]++;
  }

  /* Exclusive prefix sums -> LF-mapping */
  uint32_t base[256];
  uint32_t acc = 0u;
  for (int32_t i = 0; i < 256; i++) {
    base[i] = acc;
    acc += cnt[i];
  }
  for (int32_t i = 0; i < len; i++) {
    uint8_t ch = z3_bwt_l[i];
    z3_bwt_lf[i] = base[ch]++;
  }

  /* Reconstruct original string backwards from primary_idx */
  int32_t row = primary_idx;
  for (int32_t i = len - 1; i >= 0; i--) {
    z3_bwt_out[i] = z3_bwt_l[row];
    row = (int32_t)z3_bwt_lf[row];
  }

  pos = 0;
  while (pos < len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_bwt_out + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_BC5_VP8L_RANGECODER_LTO_CHECK:
 *   1. portable_bc5_rgtc1/2: BC5/RGTC2 dual-channel 16-byte 4x4 normal-map
 *        decoder -> RGBA8888 (R=rx, G=gy, B=reconstructed Z, A=255) using
 *        v128 store_v128 (0 extract_lane/replace_lane).
 *   2. portable_vp8l_inverse_guestva: RFC 9649 WebP Lossless inverse pipeline
 *        (all 14 spatial predictors + cross-color + subtract-green).
 *   3. portable_rangecoder_codec_guestva: Subbotin carryless order-0 adaptive
 *        range coder (64 KiB compress + decompress + corrupt/trunc -> -8).
 * ============================================================================ */
static uint32_t z3_isqrt_u32(uint32_t n) {
  uint32_t res = 0u;
  uint32_t bit = 1u << 30;
  while (bit > n) bit >>= 2;
  while (bit != 0u) {
    if (n >= res + bit) {
      n -= res + bit;
      res = (res >> 1) + bit;
    } else {
      res >>= 1;
    }
    bit >>= 2;
  }
  return res;
}

static void z3_bc4_decode_pal(uint32_t a0, uint32_t a1, uint8_t pal[8]) {
  pal[0] = (uint8_t)a0;
  pal[1] = (uint8_t)a1;
  if (a0 > a1) {
    for (uint32_t k = 1u; k <= 6u; k++) pal[k + 1u] = (uint8_t)(((7u - k) * a0 + k * a1) / 7u);
  } else {
    for (uint32_t k = 1u; k <= 4u; k++) pal[k + 1u] = (uint8_t)(((5u - k) * a0 + k * a1) / 5u);
    pal[6] = 0u;
    pal[7] = 255u;
  }
}

int32_t portable_bc5_rgtc2_decode_guestva(
    uint64_t dst_rgba_va, uint64_t src_bc5_va, int32_t width, int32_t height) {
  if (width <= 0 || height <= 0 || (width & 3) != 0 || (height & 3) != 0 ||
      width > 1024 || height > 1024) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t bx_n = (uint32_t)width >> 2;
  uint32_t by_n = (uint32_t)height >> 2;
  uint64_t src_bytes = (uint64_t)bx_n * (uint64_t)by_n * 16u;
  uint64_t dst_bytes = (uint64_t)(uint32_t)width * (uint64_t)(uint32_t)height * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_rgba_va, dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_bc5_va, src_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_bc5_va + src_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_rgba_va + dst_bytes);

  for (uint32_t by = 0u; by < by_n; by++) {
    for (uint32_t bx = 0u; bx < bx_n; bx++) {
      uint8_t blk[16];
      uint64_t sbva = src_bc5_va + ((uint64_t)by * (uint64_t)bx_n + (uint64_t)bx) * 16u;
      uint64_t os = 0u;
      if (kwfex_gva_surf2d_cache_read(&sc, sbva, 16, &os) == 16) {
        kwfex_back_copy_b2p(blk, os, 16);
      } else {
        int32_t rc = gva_read_bytes_checked(sbva, blk, 16);
        if (rc != 0) return rc;
      }
      uint8_t rpal[8], gpal[8];
      z3_bc4_decode_pal(blk[0], blk[1], rpal);
      z3_bc4_decode_pal(blk[8], blk[9], gpal);
      uint64_t rbits = 0u, gbits = 0u;
      for (int32_t k = 0; k < 6; k++) {
        rbits |= ((uint64_t)blk[2 + k]) << (k * 8);
        gbits |= ((uint64_t)blk[10 + k]) << (k * 8);
      }
      for (uint32_t r = 0u; r < 4u; r++) {
        uint8_t row4[16];
        for (uint32_t c = 0u; c < 4u; c++) {
          uint32_t sh = (r * 4u + c) * 3u;
          uint8_t rx = rpal[(rbits >> sh) & 7u];
          uint8_t gy = gpal[(gbits >> sh) & 7u];
          int32_t nx = (int32_t)rx * 2 - 255;
          int32_t ny = (int32_t)gy * 2 - 255;
          int32_t rem = 65025 - (nx * nx + ny * ny);
          uint32_t nz = rem > 0 ? z3_isqrt_u32((uint32_t)rem) : 0u;
          row4[c * 4 + 0] = rx;
          row4[c * 4 + 1] = gy;
          row4[c * 4 + 2] = (uint8_t)((nz + 255u) >> 1);
          row4[c * 4 + 3] = 255u;
        }
        uint64_t dva = dst_rgba_va + (((uint64_t)(by * 4u + r) * (uint64_t)(uint32_t)width) + (uint64_t)(bx * 4u)) * 4u;
        uint64_t od = 0u;
        if (kwfex_gva_surf2d_cache_write(&dc, dva, 16, &od) == 16) {
#ifdef __wasm_simd128__
          kwfex_back_store_v128(od, wasm_v128_load(row4));
#else
          kwfex_back_copy_p2b(od, row4, 16);
#endif
        } else {
          int32_t rc = gva_write_bytes_checked(dva, row4, 16);
          if (rc != 0) return rc;
        }
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

static inline uint32_t z3_vp8l_avg2(uint32_t a, uint32_t b) {
  return (((a & b) + (((a ^ b) & 0xfefefefeu) >> 1)));
}

static inline uint32_t z3_vp8l_clamp_u8_i(int32_t x) {
  if (x < 0) return 0u;
  if (x > 255) return 255u;
  return (uint32_t)x;
}

static inline int32_t z3_vp8l_abs(int32_t x) { return x < 0 ? -x : x; }

static uint32_t z3_vp8l_predict(uint32_t mode, uint32_t l, uint32_t t, uint32_t tl, uint32_t tr) {
  switch (mode) {
    case 0:  return 0xff000000u;
    case 1:  return l;
    case 2:  return t;
    case 3:  return tr;
    case 4:  return tl;
    case 5:  return z3_vp8l_avg2(z3_vp8l_avg2(l, tr), t);
    case 6:  return z3_vp8l_avg2(l, tl);
    case 7:  return z3_vp8l_avg2(l, t);
    case 8:  return z3_vp8l_avg2(tl, t);
    case 9:  return z3_vp8l_avg2(t, tr);
    case 10: return z3_vp8l_avg2(z3_vp8l_avg2(l, tl), z3_vp8l_avg2(t, tr));
    case 11: {
      int32_t pa = 0, pb = 0;
      for (int32_t sh = 0; sh < 32; sh += 8) {
        int32_t cl = (int32_t)((l >> sh) & 0xffu);
        int32_t ct = (int32_t)((t >> sh) & 0xffu);
        int32_t ctl = (int32_t)((tl >> sh) & 0xffu);
        pa += z3_vp8l_abs(ct - ctl);
        pb += z3_vp8l_abs(cl - ctl);
      }
      return (pa <= pb) ? l : t;
    }
    case 12: {
      uint32_t res = 0u;
      for (int32_t sh = 0; sh < 32; sh += 8) {
        int32_t v = (int32_t)((l >> sh) & 0xffu) + (int32_t)((t >> sh) & 0xffu) - (int32_t)((tl >> sh) & 0xffu);
        res |= z3_vp8l_clamp_u8_i(v) << sh;
      }
      return res;
    }
    case 13: {
      uint32_t avg = z3_vp8l_avg2(l, t);
      uint32_t res = 0u;
      for (int32_t sh = 0; sh < 32; sh += 8) {
        int32_t ac = (int32_t)((avg >> sh) & 0xffu);
        int32_t tc = (int32_t)((tl >> sh) & 0xffu);
        res |= z3_vp8l_clamp_u8_i(ac + ((ac - tc) / 2)) << sh;
      }
      return res;
    }
    default: return 0xff000000u;
  }
}

static inline uint32_t z3_vp8l_add_px(uint32_t a, uint32_t b) {
  uint32_t res = 0u;
  for (int32_t sh = 0; sh < 32; sh += 8) {
    res |= (((a >> sh) + (b >> sh)) & 0xffu) << sh;
  }
  return res;
}

static uint32_t z3_vp8l_prev_row[1024];
static uint32_t z3_vp8l_cur_row[1024];
static uint32_t z3_vp8l_out_row[1024];

int32_t portable_vp8l_inverse_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height,
    int32_t pred_mode, int32_t g_to_r, int32_t g_to_b, int32_t r_to_b) {
  if (width <= 0 || height <= 0 || width > 1024 || height > 1024 ||
      pred_mode < 0 || pred_mode > 13) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t rb = (uint32_t)width * 4u;
  uint64_t total = (uint64_t)rb * (uint64_t)(uint32_t)height;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, total)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, total)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_va + total);
  kwfex_gva_surf2d_cache_init(&dc, dst_va + total);

  int8_t mgr = (int8_t)g_to_r;
  int8_t mgb = (int8_t)g_to_b;
  int8_t mrb = (int8_t)r_to_b;

  for (int32_t y = 0; y < height; y++) {
    uint64_t sva = src_va + (uint64_t)((uint32_t)y * rb);
    uint64_t dva = dst_va + (uint64_t)((uint32_t)y * rb);
    uint64_t os = 0u, od = 0u;
    if (kwfex_gva_surf2d_cache_read(&sc, sva, (int32_t)rb, &os) == (int32_t)rb) {
      kwfex_back_copy_b2p(z3_vp8l_cur_row, os, (int32_t)rb);
    } else {
      int32_t rc = gva_read_bytes_checked(sva, (uint8_t *)z3_vp8l_cur_row, (int32_t)rb);
      if (rc != 0) return rc;
    }

    /* 1. Inverse Spatial Predictor (stored in z3_vp8l_cur_row as ARGB u32) */
    for (int32_t x = 0; x < width; x++) {
      uint32_t pred;
      if (y == 0 && x == 0) pred = 0xff000000u;
      else if (y == 0) pred = z3_vp8l_cur_row[x - 1];
      else if (x == 0) pred = z3_vp8l_prev_row[0];
      else {
        uint32_t tr = (x + 1 < width) ? z3_vp8l_prev_row[x + 1] : z3_vp8l_cur_row[0];
        pred = z3_vp8l_predict((uint32_t)pred_mode, z3_vp8l_cur_row[x - 1],
                               z3_vp8l_prev_row[x], z3_vp8l_prev_row[x - 1], tr);
      }
      z3_vp8l_cur_row[x] = z3_vp8l_add_px(z3_vp8l_cur_row[x], pred);
    }
    for (int32_t x = 0; x < width; x++) z3_vp8l_prev_row[x] = z3_vp8l_cur_row[x];

    /* 2. Inverse Cross-Color + 3. Inverse Subtract-Green -> output RGBA bytes */
    for (int32_t x = 0; x < width; x++) {
      uint32_t px = z3_vp8l_cur_row[x];
      uint32_t b = px & 0xffu;
      uint32_t g = (px >> 8) & 0xffu;
      uint32_t r = (px >> 16) & 0xffu;
      uint32_t a = (px >> 24) & 0xffu;
      int32_t sg = (int32_t)(int8_t)(uint8_t)g;
      r = (r + (uint32_t)(((int32_t)mgr * sg) >> 5)) & 0xffu;
      int32_t sr = (int32_t)(int8_t)(uint8_t)r;
      b = (b + (uint32_t)(((int32_t)mgb * sg) >> 5) + (uint32_t)(((int32_t)mrb * sr) >> 5)) & 0xffu;
      r = (r + g) & 0xffu;
      b = (b + g) & 0xffu;
      z3_vp8l_out_row[x] = b | (g << 8) | (r << 16) | (a << 24);
    }

    if (kwfex_gva_surf2d_cache_write(&dc, dva, (int32_t)rb, &od) == (int32_t)rb) {
      kwfex_back_copy_p2b(od, z3_vp8l_out_row, (int32_t)rb);
    } else {
      int32_t rc = gva_write_bytes_checked(dva, (const uint8_t *)z3_vp8l_out_row, (int32_t)rb);
      if (rc != 0) return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

static uint8_t z3_rc_src[66048];
static uint8_t z3_rc_dst[66048];

int32_t portable_rangecoder_codec_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t mode) {
  if (dst_cap < 0 || src_len < 0 || dst_cap > 66048 || src_len > 66048 || (mode != 0 && mode != 1)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t pos = 0;
  while (pos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, src_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_rc_src + pos, off, n);
    pos += n;
  }

  uint32_t freq[256];
  for (int32_t i = 0; i < 256; i++) freq[i] = 1u;
  uint32_t total = 256u;
  int32_t out_len = 0;

  if (mode == 0) {
    if (dst_cap < 8) return -KWFEX_GVA_ST_OVERFLOW;
    uint32_t orig = (uint32_t)src_len;
    z3_rc_dst[0] = (uint8_t)(orig & 0xffu);
    z3_rc_dst[1] = (uint8_t)((orig >> 8) & 0xffu);
    z3_rc_dst[2] = (uint8_t)((orig >> 16) & 0xffu);
    z3_rc_dst[3] = (uint8_t)((orig >> 24) & 0xffu);
    int32_t opos = 4;
    uint32_t low = 0u, range = 0xffffffffu;
    for (int32_t i = 0; i < src_len; i++) {
      uint32_t sym = z3_rc_src[i];
      uint32_t cum = 0u;
      for (uint32_t k = 0u; k < sym; k++) cum += freq[k];
      uint32_t r = range / total;
      low += cum * r;
      range = freq[sym] * r;
      while ((low ^ (low + range)) < (1u << 24) ||
             (range < (1u << 16) && ((range = (0u - low) & 0xffffu), 1))) {
        if (opos >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        z3_rc_dst[opos++] = (uint8_t)(low >> 24);
        range <<= 8;
        low <<= 8;
      }
      freq[sym] += 1u;
      total += 1u;
      if (total >= 32768u) {
        total = 0u;
        for (int32_t k = 0; k < 256; k++) { freq[k] = (freq[k] + 1u) >> 1; total += freq[k]; }
      }
    }
    for (int32_t i = 0; i < 4; i++) {
      if (opos >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_rc_dst[opos++] = (uint8_t)(low >> 24);
      low <<= 8;
    }
    out_len = opos;
  } else {
    if (src_len < 8) return -8;
    uint32_t orig = (uint32_t)z3_rc_src[0] | ((uint32_t)z3_rc_src[1] << 8) |
                    ((uint32_t)z3_rc_src[2] << 16) | ((uint32_t)z3_rc_src[3] << 24);
    if (orig > (uint32_t)dst_cap) return -8;
    int32_t ipos = 4;
    uint32_t code = 0u, low = 0u, range = 0xffffffffu;
    for (int32_t i = 0; i < 4; i++) code = (code << 8) | (uint32_t)z3_rc_src[ipos++];
    for (uint32_t i = 0u; i < orig; i++) {
      uint32_t r = range / total;
      if (r == 0u) return -8;
      uint32_t target = (code - low) / r;
      if (target >= total) return -8;
      uint32_t cum = 0u, sym = 0u;
      while (sym < 256u && cum + freq[sym] <= target) {
        cum += freq[sym];
        sym++;
      }
      if (sym >= 256u) return -8;
      z3_rc_dst[i] = (uint8_t)sym;
      low += cum * r;
      range = freq[sym] * r;
      while ((low ^ (low + range)) < (1u << 24) ||
             (range < (1u << 16) && ((range = (0u - low) & 0xffffu), 1))) {
        if (ipos >= src_len) return -8;
        code = (code << 8) | (uint32_t)z3_rc_src[ipos++];
        range <<= 8;
        low <<= 8;
      }
      freq[sym] += 1u;
      total += 1u;
      if (total >= 32768u) {
        total = 0u;
        for (int32_t k = 0; k < 256; k++) { freq[k] = (freq[k] + 1u) >> 1; total += freq[k]; }
      }
    }
    out_len = (int32_t)orig;
  }

  pos = 0;
  while (pos < out_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, out_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_rc_dst + pos, n);
    pos += n;
  }
  return out_len;
}

/* ============================================================================
 * Z3_SIPHASH_FLAC_SOBEL_LTO_CHECK:
 *   1. portable_siphash24_guestva:
 *        Official Aumasson-Bernstein SipHash-2-4 streaming MAC over GuestVA.
 *   2. portable_flac_lpc8_rice_decode_guestva:
 *        FLAC-style Order-8 LPC + MSB-first Rice residual decoder -> i16 PCM.
 *   3. portable_sobel3x3_v128_guestva:
 *        3x3 Sobel gradient magnitude (u8 -> u8) in pure v128 i16x8 SIMD
 *        (load_v8x8_u + i16x8.abs + store_v64; 0 extract_lane/replace_lane).
 * ============================================================================ */
#define Z3_SIPROUND() do { \
  v0 += v1; v1 = z3_rotl64_k(v1, 13u); v1 ^= v0; v0 = z3_rotl64_k(v0, 32u); \
  v2 += v3; v3 = z3_rotl64_k(v3, 16u); v3 ^= v2; \
  v0 += v3; v3 = z3_rotl64_k(v3, 21u); v3 ^= v0; \
  v2 += v1; v1 = z3_rotl64_k(v1, 17u); v1 ^= v2; v2 = z3_rotl64_k(v2, 32u); \
} while (0)

int32_t portable_siphash24_guestva(
    uint64_t out8_va, uint64_t k0, uint64_t k1, uint64_t src_va, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out8_va, 8u);
  if (pf != 0) return pf;
  if (len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
  uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
  uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
  uint64_t v3 = 0x7465646279746573ULL ^ k1;

  uint8_t tail[8];
  int32_t tpos = 0;
  uint64_t cur = src_va;
  int32_t rem = len;

  while (rem > 0) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t p = 0;
    if (tpos > 0) {
      int32_t need = 8 - tpos;
      int32_t take = n < need ? n : need;
      kwfex_back_copy_b2p(tail + tpos, off, take);
      tpos += take;
      p += take;
      if (tpos == 8) {
        uint64_t m = 0u;
        for (int32_t k = 0; k < 8; k++) m |= ((uint64_t)tail[k]) << (k * 8);
        v3 ^= m;
        Z3_SIPROUND(); Z3_SIPROUND();
        v0 ^= m;
        tpos = 0;
      }
    }
    while (p + 8 <= n) {
      uint64_t m = kwfex_back_load_u64(off + (uint64_t)(uint32_t)p);
      v3 ^= m;
      Z3_SIPROUND(); Z3_SIPROUND();
      v0 ^= m;
      p += 8;
    }
    if (p < n) {
      int32_t left = n - p;
      kwfex_back_copy_b2p(tail, off + (uint64_t)(uint32_t)p, left);
      tpos = left;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  uint64_t b = ((uint64_t)(uint32_t)len & 0xffu) << 56;
  for (int32_t k = 0; k < tpos; k++) b |= ((uint64_t)tail[k]) << (k * 8);
  v3 ^= b;
  Z3_SIPROUND(); Z3_SIPROUND();
  v0 ^= b;
  v2 ^= 0xffULL;
  Z3_SIPROUND(); Z3_SIPROUND(); Z3_SIPROUND(); Z3_SIPROUND();
  uint64_t res = v0 ^ v1 ^ v2 ^ v3;
  uint8_t out[8];
  for (int32_t k = 0; k < 8; k++) out[k] = (uint8_t)((res >> (k * 8)) & 0xffu);
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(out8_va, 8, &od) == 8) {
    kwfex_back_copy_p2b(od, out, 8);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out8_va, out, 8);
}

#undef Z3_SIPROUND

static uint8_t z3_flac_src[65536];
static int16_t z3_flac_dst[16384];

int32_t portable_flac_lpc8_rice_decode_guestva(
    uint64_t dst_i16_va, int32_t dst_cap_samples, uint64_t src_va, int32_t src_len) {
  if (dst_cap_samples < 0 || dst_cap_samples > 16384 || src_len < 0 || src_len > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (src_len < 40) return -8;
  int32_t pf;
  if (dst_cap_samples > 0 &&
      (pf = kwfex_raw_preflight_write_span(dst_i16_va, (uint64_t)(uint32_t)dst_cap_samples * 2u)) != 0) {
    return pf;
  }
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t pos = 0;
  while (pos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, src_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_flac_src + pos, off, n);
    pos += n;
  }

  uint32_t n_samples = (uint32_t)z3_flac_src[0] | ((uint32_t)z3_flac_src[1] << 8) |
                       ((uint32_t)z3_flac_src[2] << 16) | ((uint32_t)z3_flac_src[3] << 24);
  int32_t order = (int32_t)z3_flac_src[4];
  int32_t qlp_shift = (int32_t)z3_flac_src[5];
  int32_t rice_k = (int32_t)z3_flac_src[6];
  if (order < 1 || order > 8 || qlp_shift > 15 || rice_k > 15 ||
      n_samples < (uint32_t)order || n_samples > (uint32_t)dst_cap_samples) {
    return -8;
  }
  int16_t coefs[8];
  for (int32_t j = 0; j < 8; j++) {
    uint16_t u = (uint16_t)z3_flac_src[8 + j * 2] | ((uint16_t)z3_flac_src[9 + j * 2] << 8);
    coefs[j] = (int16_t)u;
  }
  for (int32_t j = 0; j < order; j++) {
    uint16_t u = (uint16_t)z3_flac_src[24 + j * 2] | ((uint16_t)z3_flac_src[25 + j * 2] << 8);
    z3_flac_dst[j] = (int16_t)u;
  }

  uint32_t bit_pos = 40u * 8u;
  uint32_t total_bits = (uint32_t)src_len * 8u;
  for (uint32_t i = (uint32_t)order; i < n_samples; i++) {
    uint32_t q = 0u;
    while (1) {
      if (bit_pos >= total_bits) return -8;
      uint32_t bit = (z3_flac_src[bit_pos >> 3] >> (7u - (bit_pos & 7u))) & 1u;
      bit_pos++;
      if (bit) break;
      q++;
      if (q > 65536u) return -8;
    }
    uint32_t rem = 0u;
    for (int32_t b = 0; b < rice_k; b++) {
      if (bit_pos >= total_bits) return -8;
      uint32_t bit = (z3_flac_src[bit_pos >> 3] >> (7u - (bit_pos & 7u))) & 1u;
      bit_pos++;
      rem = (rem << 1) | bit;
    }
    uint32_t u = (q << rice_k) | rem;
    int32_t res = (u & 1u) ? -(int32_t)((u >> 1) + 1u) : (int32_t)(u >> 1);
    int64_t sum = 0;
    for (int32_t j = 0; j < order; j++) {
      sum += (int64_t)coefs[j] * (int64_t)z3_flac_dst[i - 1u - (uint32_t)j];
    }
    int32_t val = (int32_t)(sum >> qlp_shift) + res;
    if (val < -32768) val = -32768;
    if (val > 32767) val = 32767;
    z3_flac_dst[i] = (int16_t)val;
  }

  int32_t out_bytes = (int32_t)(n_samples * 2u);
  pos = 0;
  while (pos < out_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_i16_va + (uint64_t)(uint32_t)pos, out_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_flac_dst + pos, n);
    pos += n;
  }
  return (int32_t)n_samples;
}

int32_t portable_sobel3x3_v128_guestva(
    uint64_t dst_u8_va, uint64_t src_u8_va, int32_t width, int32_t height) {
  if (width < 3 || height < 3 || width > 1024 || height > 1024) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t total = (uint64_t)(uint32_t)width * (uint64_t)(uint32_t)height;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_u8_va, total)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_u8_va, total)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_u8_va + total);
  kwfex_gva_surf2d_cache_init(&dc, dst_u8_va + total);

  for (int32_t y = 0; y < height; y++) {
    uint64_t dva = dst_u8_va + (uint64_t)((uint32_t)y * (uint32_t)width);
    uint64_t od = 0u;
    int32_t fast_d = (kwfex_gva_surf2d_cache_write(&dc, dva, width, &od) == width);
    if (y == 0 || y == height - 1) {
      if (fast_d) {
        kwfex_back_fill(od, 0, width);
      } else {
        uint8_t z[128];
        for (int32_t k = 0; k < 128; k++) z[k] = 0u;
        int32_t p = 0;
        while (p < width) {
          int32_t take = (width - p) < 128 ? (width - p) : 128;
          int32_t rc = gva_write_bytes_checked(dva + (uint64_t)(uint32_t)p, z, take);
          if (rc != 0) return rc;
          p += take;
        }
      }
      continue;
    }

    uint64_t r0_va = src_u8_va + (uint64_t)((uint32_t)(y - 1) * (uint32_t)width);
    uint64_t r1_va = src_u8_va + (uint64_t)((uint32_t)y * (uint32_t)width);
    uint64_t r2_va = src_u8_va + (uint64_t)((uint32_t)(y + 1) * (uint32_t)width);
    uint64_t o0 = 0u, o1 = 0u, o2 = 0u;
    int32_t fast_s = (kwfex_gva_surf2d_cache_read(&sc, r0_va, width * 3, &o0) == width * 3);
    if (fast_s) {
      o1 = o0 + (uint64_t)(uint32_t)width;
      o2 = o1 + (uint64_t)(uint32_t)width;
    }

    if (fast_s && fast_d) {
      kwfex_back_store_u8(od, 0u);
      int32_t x = 1;
#ifdef __wasm_simd128__
      for (; x + 8 <= width - 1; x += 8) {
        uint64_t xm = (uint64_t)(uint32_t)(x - 1);
        uint64_t x0 = (uint64_t)(uint32_t)x;
        uint64_t xp = (uint64_t)(uint32_t)(x + 1);
        v128_t tl = kwfex_back_load_v8x8_u(o0 + xm);
        v128_t t  = kwfex_back_load_v8x8_u(o0 + x0);
        v128_t tr = kwfex_back_load_v8x8_u(o0 + xp);
        v128_t l  = kwfex_back_load_v8x8_u(o1 + xm);
        v128_t r  = kwfex_back_load_v8x8_u(o1 + xp);
        v128_t bl = kwfex_back_load_v8x8_u(o2 + xm);
        v128_t b  = kwfex_back_load_v8x8_u(o2 + x0);
        v128_t br = kwfex_back_load_v8x8_u(o2 + xp);
        v128_t gx = wasm_i16x8_add(
            wasm_i16x8_add(wasm_i16x8_sub(tr, tl), wasm_i16x8_shl(wasm_i16x8_sub(r, l), 1)),
            wasm_i16x8_sub(br, bl));
        v128_t gy = wasm_i16x8_add(
            wasm_i16x8_add(wasm_i16x8_sub(bl, tl), wasm_i16x8_shl(wasm_i16x8_sub(b, t), 1)),
            wasm_i16x8_sub(br, tr));
        v128_t mag = wasm_i16x8_add(wasm_i16x8_abs(gx), wasm_i16x8_abs(gy));
        kwfex_back_store_v64(od + x0, wasm_u8x16_narrow_i16x8(mag, mag));
      }
#endif
      for (; x < width - 1; x++) {
        int32_t tl = (int32_t)kwfex_back_load_u8(o0 + (uint64_t)(uint32_t)(x - 1));
        int32_t t  = (int32_t)kwfex_back_load_u8(o0 + (uint64_t)(uint32_t)x);
        int32_t tr = (int32_t)kwfex_back_load_u8(o0 + (uint64_t)(uint32_t)(x + 1));
        int32_t l  = (int32_t)kwfex_back_load_u8(o1 + (uint64_t)(uint32_t)(x - 1));
        int32_t r  = (int32_t)kwfex_back_load_u8(o1 + (uint64_t)(uint32_t)(x + 1));
        int32_t bl = (int32_t)kwfex_back_load_u8(o2 + (uint64_t)(uint32_t)(x - 1));
        int32_t b  = (int32_t)kwfex_back_load_u8(o2 + (uint64_t)(uint32_t)x);
        int32_t br = (int32_t)kwfex_back_load_u8(o2 + (uint64_t)(uint32_t)(x + 1));
        int32_t gx = (tr - tl) + 2 * (r - l) + (br - bl);
        int32_t gy = (bl - tl) + 2 * (b - t) + (br - tr);
        int32_t mag = (gx < 0 ? -gx : gx) + (gy < 0 ? -gy : gy);
        kwfex_back_store_u8(od + (uint64_t)(uint32_t)x, (uint32_t)(mag > 255 ? 255 : mag));
      }
      kwfex_back_store_u8(od + (uint64_t)(uint32_t)(width - 1), 0u);
    } else {
      uint8_t s0[1024], s1[1024], s2[1024], out_r[1024];
      int32_t rc;
      if ((rc = gva_read_bytes_checked(r0_va, s0, width)) != 0) return rc;
      if ((rc = gva_read_bytes_checked(r1_va, s1, width)) != 0) return rc;
      if ((rc = gva_read_bytes_checked(r2_va, s2, width)) != 0) return rc;
      out_r[0] = 0u;
      for (int32_t x = 1; x < width - 1; x++) {
        int32_t gx = ((int32_t)s0[x + 1] - (int32_t)s0[x - 1]) +
                     2 * ((int32_t)s1[x + 1] - (int32_t)s1[x - 1]) +
                     ((int32_t)s2[x + 1] - (int32_t)s2[x - 1]);
        int32_t gy = ((int32_t)s2[x - 1] - (int32_t)s0[x - 1]) +
                     2 * ((int32_t)s2[x] - (int32_t)s0[x]) +
                     ((int32_t)s2[x + 1] - (int32_t)s0[x + 1]);
        int32_t mag = (gx < 0 ? -gx : gx) + (gy < 0 ? -gy : gy);
        out_r[x] = (uint8_t)(mag > 255 ? 255 : mag);
      }
      out_r[width - 1] = 0u;
      if ((rc = gva_write_bytes_checked(dva, out_r, width)) != 0) return rc;
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_SHA384_MP3SUBBAND_LZMA_LTO_CHECK:
 *   1. portable_sha384_guestva:
 *        FIPS 180-4 SHA-384 reusing existing sha512_compress (48-byte digest).
 *   2. portable_mp3_subband32_v128_guestva:
 *        MPEG-1 Layer III 32-band polyphase synthesis filterbank in f32x4 v128
 *        SIMD (512-sample sliding window + DCT-32 matrixing).
 *   3. portable_lzma_rep_decode_guestva:
 *        LZMA-style binary adaptive range-coded literal + rep0..rep3 match
 *        stream decoder (64 KiB output, overlapping RLE, corrupt/trunc -> -8).
 * ============================================================================ */
int32_t portable_sha384_guestva(uint64_t out48_va, uint64_t src_va, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out48_va, 48u);
  if (pf != 0) return pf;
  if (len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  /* Exact FIPS 180-4 / RFC 6234 SHA-384 initial hash values */
  uint64_t st[8] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
    0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
    0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
    0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
  };
  uint8_t blk[128];
  uint32_t blen = 0u;
  uint64_t cur = src_va;
  int32_t rem = len;

  while (rem > 0) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t p = 0;
    if (blen > 0u) {
      uint32_t need = 128u - blen;
      uint32_t take = (uint32_t)n < need ? (uint32_t)n : need;
      kwfex_back_copy_b2p(blk + blen, off, (int32_t)take);
      blen += take;
      p += (int32_t)take;
      if (blen == 128u) { sha512_compress(st, blk); blen = 0u; }
    }
    while (p + 128 <= n) {
      kwfex_back_copy_b2p(blk, off + (uint64_t)(uint32_t)p, 128);
      sha512_compress(st, blk);
      p += 128;
    }
    if (p < n) {
      uint32_t tail = (uint32_t)(n - p);
      kwfex_back_copy_b2p(blk, off + (uint64_t)(uint32_t)p, (int32_t)tail);
      blen = tail;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  uint64_t bit_len = (uint64_t)(uint32_t)len * 8u;
  blk[blen++] = 0x80u;
  if (blen > 112u) {
    while (blen < 128u) blk[blen++] = 0u;
    sha512_compress(st, blk);
    blen = 0u;
  }
  while (blen < 120u) blk[blen++] = 0u;
  for (int32_t i = 0; i < 8; i++) {
    blk[120 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xffu);
  }
  sha512_compress(st, blk);

  uint8_t dig[48];
  for (int32_t i = 0; i < 6; i++) {
    for (int32_t j = 0; j < 8; j++) {
      dig[i * 8 + j] = (uint8_t)((st[i] >> (56 - j * 8)) & 0xffu);
    }
  }
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(out48_va, 48, &od) == 48) {
    kwfex_back_copy_p2b(od, dig, 48);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out48_va, dig, 48);
}

static float z3_mp3_cos[64 * 32];
static float z3_mp3_win[512];
static float z3_mp3_v[1024];
static float z3_mp3_u[512];
static float z3_mp3_w[512];
static float z3_mp3_sb[256 * 32];
static float z3_mp3_pcm[256 * 32];

int32_t portable_mp3_subband32_v128_guestva(
    uint64_t dst_pcm_va, uint64_t src_sb_va, uint64_t cos_va, uint64_t win_va, int32_t n_frames) {
  if (n_frames < 0 || n_frames > 256) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_frames == 0) return KWFEX_GVA_ST_OK;
  uint32_t io_bytes = (uint32_t)n_frames * 32u * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_pcm_va, (uint64_t)io_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_sb_va, (uint64_t)io_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(cos_va, 8192u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(win_va, 2048u)) != 0) return pf;

  /* Co-located cos+win table page(s) share 1 read cache -> 1 hit */
  kwfex_gva_surf2d_cache_t tc;
  uint64_t tmax = (cos_va + 8192u > win_va + 2048u) ? (cos_va + 8192u) : (win_va + 2048u);
  kwfex_gva_surf2d_cache_init(&tc, tmax);
  uint64_t oc = 0u, ow = 0u;
  if (kwfex_gva_surf2d_cache_read(&tc, cos_va, 8192, &oc) == 8192) {
    kwfex_back_copy_b2p(z3_mp3_cos, oc, 8192);
  } else {
    int32_t rc = gva_read_bytes_checked(cos_va, (uint8_t *)z3_mp3_cos, 8192);
    if (rc != 0) return rc;
  }
  if (kwfex_gva_surf2d_cache_read(&tc, win_va, 2048, &ow) == 2048) {
    kwfex_back_copy_b2p(z3_mp3_win, ow, 2048);
  } else {
    int32_t rc = gva_read_bytes_checked(win_va, (uint8_t *)z3_mp3_win, 2048);
    if (rc != 0) return rc;
  }

  int32_t pos = 0;
  while (pos < (int32_t)io_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_sb_va + (uint64_t)(uint32_t)pos, (int32_t)io_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_mp3_sb + pos, off, n);
    pos += n;
  }

  for (int32_t i = 0; i < 1024; i++) z3_mp3_v[i] = 0.0f;

  for (int32_t f = 0; f < n_frames; f++) {
    for (int32_t i = 1023; i >= 64; i--) z3_mp3_v[i] = z3_mp3_v[i - 64];
    const float *sb = z3_mp3_sb + f * 32;
    /* DCT-32 matrixing -> V[0..63] in f32x4 */
    for (int32_t i = 0; i < 64; i++) {
      const float *crow = z3_mp3_cos + i * 32;
#ifdef __wasm_simd128__
      v128_t acc = wasm_f32x4_splat(0.0f);
      for (int32_t k = 0; k < 32; k += 4) {
        acc = wasm_f32x4_add(acc, wasm_f32x4_mul(wasm_v128_load(crow + k), wasm_v128_load(sb + k)));
      }
      float lanes[4];
      wasm_v128_store(lanes, acc);
      z3_mp3_v[i] = lanes[0] + lanes[1] + lanes[2] + lanes[3];
#else
      float sum = 0.0f;
      for (int32_t k = 0; k < 32; k++) sum += crow[k] * sb[k];
      z3_mp3_v[i] = sum;
#endif
    }
    /* Build 512-sample vector U */
    for (int32_t i = 0; i < 8; i++) {
      for (int32_t j = 0; j < 32; j++) {
        z3_mp3_u[i * 64 + j] = z3_mp3_v[i * 128 + j];
        z3_mp3_u[i * 64 + 32 + j] = z3_mp3_v[i * 128 + 96 + j];
      }
    }
    /* Window W = U * D in f32x4 */
#ifdef __wasm_simd128__
    for (int32_t i = 0; i < 512; i += 4) {
      wasm_v128_store(z3_mp3_w + i, wasm_f32x4_mul(wasm_v128_load(z3_mp3_u + i), wasm_v128_load(z3_mp3_win + i)));
    }
    /* Fold & sum -> 32 PCM samples */
    float *outp = z3_mp3_pcm + f * 32;
    for (int32_t j = 0; j < 32; j += 4) {
      v128_t acc = wasm_f32x4_splat(0.0f);
      for (int32_t i = 0; i < 16; i++) acc = wasm_f32x4_add(acc, wasm_v128_load(z3_mp3_w + i * 32 + j));
      wasm_v128_store(outp + j, acc);
    }
#else
    for (int32_t i = 0; i < 512; i++) z3_mp3_w[i] = z3_mp3_u[i] * z3_mp3_win[i];
    float *outp = z3_mp3_pcm + f * 32;
    for (int32_t j = 0; j < 32; j++) {
      float sum = 0.0f;
      for (int32_t i = 0; i < 16; i++) sum += z3_mp3_w[i * 32 + j];
      outp[j] = sum;
    }
#endif
  }

  pos = 0;
  while (pos < (int32_t)io_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_pcm_va + (uint64_t)(uint32_t)pos, (int32_t)io_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_mp3_pcm + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

static uint8_t z3_lzma_src[66048];
static uint8_t z3_lzma_dst[65536];

typedef struct {
  uint32_t range;
  uint32_t code;
  int32_t  ipos;
  int32_t  src_len;
  int32_t  err;
} z3_lzma_rc_t;

static int32_t z3_lzma_bit(z3_lzma_rc_t *rc, uint16_t *prob) {
  if (rc->range < (1u << 24)) {
    if (rc->ipos >= rc->src_len) { rc->err = -8; return 0; }
    rc->code = (rc->code << 8) | (uint32_t)z3_lzma_src[rc->ipos++];
    rc->range <<= 8;
  }
  uint32_t bound = (rc->range >> 11) * (uint32_t)(*prob);
  if (rc->code < bound) {
    rc->range = bound;
    *prob = (uint16_t)(*prob + ((2048u - (uint32_t)(*prob)) >> 5));
    return 0;
  }
  rc->range -= bound;
  rc->code -= bound;
  *prob = (uint16_t)(*prob - ((uint32_t)(*prob) >> 5));
  return 1;
}

static uint32_t z3_lzma_tree(z3_lzma_rc_t *rc, uint16_t *probs, int32_t nbits) {
  uint32_t m = 1u;
  for (int32_t i = 0; i < nbits; i++) {
    m = (m << 1) | (uint32_t)z3_lzma_bit(rc, &probs[m]);
  }
  return m - (1u << nbits);
}

static uint32_t z3_lzma_direct(z3_lzma_rc_t *rc, int32_t nbits) {
  uint32_t res = 0u;
  for (int32_t i = 0; i < nbits; i++) {
    if (rc->range < (1u << 24)) {
      if (rc->ipos >= rc->src_len) { rc->err = -8; return 0u; }
      rc->code = (rc->code << 8) | (uint32_t)z3_lzma_src[rc->ipos++];
      rc->range <<= 8;
    }
    rc->range >>= 1;
    uint32_t t = (rc->code - rc->range) >> 31;
    rc->code -= rc->range & (t - 1u);
    res = (res << 1) | (1u - t);
  }
  return res;
}

int32_t portable_lzma_rep_decode_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len) {
  if (dst_cap < 0 || dst_cap > 65536 || src_len < 0 || src_len > 66048) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (src_len < 9) return -8;
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t pos = 0;
  while (pos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, src_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_lzma_src + pos, off, n);
    pos += n;
  }

  uint32_t orig_len = (uint32_t)z3_lzma_src[0] | ((uint32_t)z3_lzma_src[1] << 8) |
                      ((uint32_t)z3_lzma_src[2] << 16) | ((uint32_t)z3_lzma_src[3] << 24);
  if (orig_len > (uint32_t)dst_cap) return -8;

  z3_lzma_rc_t rc = { 0xffffffffu, 0u, 4, src_len, 0 };
  for (int32_t i = 0; i < 5; i++) {
    rc.code = (rc.code << 8) | (uint32_t)z3_lzma_src[rc.ipos++];
  }

  uint16_t p_is_match[16], p_is_rep, p_rep_idx[2];
  uint16_t p_lit[256], p_len[16], p_rlen[16], p_dslot[16];
  for (int32_t i = 0; i < 16; i++) {
    p_is_match[i] = 1024u;
    p_len[i] = 1024u;
    p_rlen[i] = 1024u;
    p_dslot[i] = 1024u;
  }
  p_is_rep = 1024u;
  p_rep_idx[0] = 1024u;
  p_rep_idx[1] = 1024u;
  for (int32_t i = 0; i < 256; i++) p_lit[i] = 1024u;

  uint32_t rep[4] = { 1u, 1u, 1u, 1u };
  uint32_t out_pos = 0u;
  while (out_pos < orig_len) {
    int32_t is_match = z3_lzma_bit(&rc, &p_is_match[out_pos & 15u]);
    if (rc.err != 0) return -8;
    if (!is_match) {
      uint32_t sym = z3_lzma_tree(&rc, p_lit, 8);
      if (rc.err != 0) return -8;
      z3_lzma_dst[out_pos++] = (uint8_t)sym;
    } else {
      int32_t is_rep = z3_lzma_bit(&rc, &p_is_rep);
      uint32_t dist, mlen;
      if (!is_rep) {
        mlen = z3_lzma_tree(&rc, p_len, 4) + 2u;
        uint32_t dslot = z3_lzma_tree(&rc, p_dslot, 4);
        if (dslot < 4u) {
          dist = dslot + 1u;
        } else {
          int32_t eb = (int32_t)((dslot >> 1) - 1u);
          dist = ((2u | (dslot & 1u)) << eb) + z3_lzma_direct(&rc, eb) + 1u;
        }
        rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = dist;
      } else {
        int32_t b0 = z3_lzma_bit(&rc, &p_rep_idx[0]);
        int32_t b1 = z3_lzma_bit(&rc, &p_rep_idx[1]);
        uint32_t ridx = (uint32_t)((b0 << 1) | b1);
        dist = rep[ridx];
        for (uint32_t j = ridx; j > 0u; j--) rep[j] = rep[j - 1u];
        rep[0] = dist;
        mlen = z3_lzma_tree(&rc, p_rlen, 4) + 2u;
      }
      if (rc.err != 0 || dist == 0u || dist > out_pos || out_pos + mlen > orig_len) return -8;
      for (uint32_t k = 0u; k < mlen; k++) {
        z3_lzma_dst[out_pos] = z3_lzma_dst[out_pos - dist];
        out_pos++;
      }
    }
  }

  pos = 0;
  while (pos < (int32_t)orig_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)orig_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_lzma_dst + pos, n);
    pos += n;
  }
  return (int32_t)orig_len;
}

/* ============================================================================
 * Z3_H264DEBLOCK_SHA1_DEFLATE_LTO_CHECK:
 *   1. portable_h264_deblock_luma_v128_guestva:
 *        ISO/IEC 14496-10 §8.7.2.2-§8.7.2.3 4x4 luma in-loop deblocking filter
 *        (normal bS=1..3 & strong bS=4, v128 i16x8 SIMD horizontal edges).
 *   2. portable_sha1_guestva:
 *        RFC 3174 / FIPS 180-4 SHA-1 over zero-copy GuestVA (20-byte digest).
 *   3. portable_deflate_dynamic_compress_guestva:
 *        RFC 1951 DEFLATE dynamic-Huffman (BTYPE=10) compressor with LZ77 +
 *        canonical length-limited Huffman trees (verified via zlib.inflateRawSync).
 * ============================================================================ */
static uint8_t z3_h264_buf[65536];

static inline int32_t z3_clip_i32(int32_t lo, int32_t hi, int32_t v) {
  if (v < lo) return lo;
  if (v > hi) return hi;
  return v;
}

static void z3_h264_filt_1(uint8_t *p3, uint8_t *p2, uint8_t *p1, uint8_t *p0,
                           uint8_t *q0, uint8_t *q1, uint8_t *q2, uint8_t *q3,
                           int32_t bs, int32_t alpha, int32_t beta, int32_t tc0) {
  int32_t P3 = *p3, P2 = *p2, P1 = *p1, P0 = *p0;
  int32_t Q0 = *q0, Q1 = *q1, Q2 = *q2, Q3 = *q3;
  int32_t d0 = P0 - Q0; if (d0 < 0) d0 = -d0;
  int32_t dp = P1 - P0; if (dp < 0) dp = -dp;
  int32_t dq = Q1 - Q0; if (dq < 0) dq = -dq;
  if (!(d0 < alpha && dp < beta && dq < beta)) return;
  int32_t ap_v = P2 - P0; if (ap_v < 0) ap_v = -ap_v;
  int32_t aq_v = Q2 - Q0; if (aq_v < 0) aq_v = -aq_v;
  int32_t ap = (ap_v < beta);
  int32_t aq = (aq_v < beta);
  if (bs == 4) {
    int32_t strong = (d0 < ((alpha >> 2) + 2));
    if (strong && ap) {
      *p0 = (uint8_t)((P2 + 2 * P1 + 2 * P0 + 2 * Q0 + Q1 + 4) >> 3);
      *p1 = (uint8_t)((P2 + P1 + P0 + Q0 + 2) >> 2);
      *p2 = (uint8_t)((2 * P3 + 3 * P2 + P1 + P0 + Q0 + 4) >> 3);
    } else {
      *p0 = (uint8_t)((2 * P1 + P0 + Q1 + 2) >> 2);
    }
    if (strong && aq) {
      *q0 = (uint8_t)((P1 + 2 * P0 + 2 * Q0 + 2 * Q1 + Q2 + 4) >> 3);
      *q1 = (uint8_t)((P0 + Q0 + Q1 + Q2 + 2) >> 2);
      *q2 = (uint8_t)((2 * Q3 + 3 * Q2 + Q1 + Q0 + P0 + 4) >> 3);
    } else {
      *q0 = (uint8_t)((2 * Q1 + Q0 + P1 + 2) >> 2);
    }
  } else {
    int32_t tc = tc0;
    if (ap) {
      *p1 = (uint8_t)z3_clip_i32(0, 255, P1 + z3_clip_i32(-tc0, tc0, (P2 + ((P0 + Q0 + 1) >> 1) - (P1 << 1)) >> 1));
      tc++;
    }
    if (aq) {
      *q1 = (uint8_t)z3_clip_i32(0, 255, Q1 + z3_clip_i32(-tc0, tc0, (Q2 + ((P0 + Q0 + 1) >> 1) - (Q1 << 1)) >> 1));
      tc++;
    }
    int32_t delta = z3_clip_i32(-tc, tc, ((((Q0 - P0) << 2) + (P1 - Q1) + 4) >> 3));
    *p0 = (uint8_t)z3_clip_i32(0, 255, P0 + delta);
    *q0 = (uint8_t)z3_clip_i32(0, 255, Q0 - delta);
  }
}

#ifdef __wasm_simd128__
static inline v128_t z3_v_abs_diff_i16(v128_t a, v128_t b) {
  return wasm_i16x8_abs(wasm_i16x8_sub(a, b));
}
static inline v128_t z3_v_clip_i16(v128_t lo, v128_t hi, v128_t x) {
  return wasm_i16x8_min(hi, wasm_i16x8_max(lo, x));
}
#endif

static void z3_h264_deblock_inplace(
    uint8_t *img, int32_t w, int32_t h, int32_t bs, int32_t alpha, int32_t beta, int32_t tc0) {
  if (bs == 0) return;
  /* 1. Vertical edges (x = 4, 8, ..., w - 4) */
  for (int32_t x = 4; x < w; x += 4) {
    for (int32_t y = 0; y < h; y++) {
      uint8_t *row = img + (uint32_t)y * (uint32_t)w;
      z3_h264_filt_1(row + x - 4, row + x - 3, row + x - 2, row + x - 1,
                     row + x, row + x + 1, row + x + 2, row + x + 3,
                     bs, alpha, beta, tc0);
    }
  }
  /* 2. Horizontal edges (y = 4, 8, ..., h - 4) in v128 i16x8 SIMD */
  for (int32_t y = 4; y < h; y += 4) {
    uint8_t *r_p3 = img + (uint32_t)(y - 4) * (uint32_t)w;
    uint8_t *r_p2 = img + (uint32_t)(y - 3) * (uint32_t)w;
    uint8_t *r_p1 = img + (uint32_t)(y - 2) * (uint32_t)w;
    uint8_t *r_p0 = img + (uint32_t)(y - 1) * (uint32_t)w;
    uint8_t *r_q0 = img + (uint32_t)y * (uint32_t)w;
    uint8_t *r_q1 = img + (uint32_t)(y + 1) * (uint32_t)w;
    uint8_t *r_q2 = img + (uint32_t)(y + 2) * (uint32_t)w;
    uint8_t *r_q3 = img + (uint32_t)(y + 3) * (uint32_t)w;
    int32_t x = 0;
#ifdef __wasm_simd128__
    const v128_t va = wasm_i16x8_splat((int16_t)alpha);
    const v128_t vb = wasm_i16x8_splat((int16_t)beta);
    const v128_t vtc0 = wasm_i16x8_splat((int16_t)tc0);
    const v128_t vntc0 = wasm_i16x8_splat((int16_t)(-tc0));
    const v128_t v1 = wasm_i16x8_splat(1);
    const v128_t v2 = wasm_i16x8_splat(2);
    const v128_t v4 = wasm_i16x8_splat(4);
    const v128_t v0 = wasm_i16x8_splat(0);
    const v128_t v255 = wasm_i16x8_splat(255);
    const v128_t vstr_th = wasm_i16x8_splat((int16_t)((alpha >> 2) + 2));
    for (; x + 8 <= w; x += 8) {
      v128_t p3 = wasm_u16x8_load8x8(r_p3 + x);
      v128_t p2 = wasm_u16x8_load8x8(r_p2 + x);
      v128_t p1 = wasm_u16x8_load8x8(r_p1 + x);
      v128_t p0 = wasm_u16x8_load8x8(r_p0 + x);
      v128_t q0 = wasm_u16x8_load8x8(r_q0 + x);
      v128_t q1 = wasm_u16x8_load8x8(r_q1 + x);
      v128_t q2 = wasm_u16x8_load8x8(r_q2 + x);
      v128_t q3 = wasm_u16x8_load8x8(r_q3 + x);
      v128_t d0 = z3_v_abs_diff_i16(p0, q0);
      v128_t dp = z3_v_abs_diff_i16(p1, p0);
      v128_t dq = z3_v_abs_diff_i16(q1, q0);
      v128_t gate = wasm_v128_and(wasm_i16x8_lt(d0, va),
                    wasm_v128_and(wasm_i16x8_lt(dp, vb), wasm_i16x8_lt(dq, vb)));
      v128_t ap = wasm_i16x8_lt(z3_v_abs_diff_i16(p2, p0), vb);
      v128_t aq = wasm_i16x8_lt(z3_v_abs_diff_i16(q2, q0), vb);
      v128_t np2 = p2, np1 = p1, np0 = p0, nq0 = q0, nq1 = q1, nq2 = q2;
      if (bs == 4) {
        v128_t sm = wasm_v128_and(gate, wasm_i16x8_lt(d0, vstr_th));
        v128_t smp = wasm_v128_and(sm, ap);
        v128_t smq = wasm_v128_and(sm, aq);
        v128_t s_p0 = wasm_i16x8_shr(wasm_i16x8_add(
            wasm_i16x8_add(p2, wasm_i16x8_shl(wasm_i16x8_add(wasm_i16x8_add(p1, p0), q0), 1)),
            wasm_i16x8_add(q1, v4)), 3);
        v128_t w_p0 = wasm_i16x8_shr(wasm_i16x8_add(wasm_i16x8_add(wasm_i16x8_shl(p1, 1), p0), wasm_i16x8_add(q1, v2)), 2);
        v128_t s_p1 = wasm_i16x8_shr(wasm_i16x8_add(wasm_i16x8_add(p2, p1), wasm_i16x8_add(wasm_i16x8_add(p0, q0), v2)), 2);
        v128_t s_p2 = wasm_i16x8_shr(wasm_i16x8_add(
            wasm_i16x8_add(wasm_i16x8_shl(p3, 1), wasm_i16x8_add(wasm_i16x8_shl(p2, 1), p2)),
            wasm_i16x8_add(wasm_i16x8_add(p1, p0), wasm_i16x8_add(q0, v4))), 3);
        v128_t s_q0 = wasm_i16x8_shr(wasm_i16x8_add(
            wasm_i16x8_add(p1, wasm_i16x8_shl(wasm_i16x8_add(wasm_i16x8_add(p0, q0), q1), 1)),
            wasm_i16x8_add(q2, v4)), 3);
        v128_t w_q0 = wasm_i16x8_shr(wasm_i16x8_add(wasm_i16x8_add(wasm_i16x8_shl(q1, 1), q0), wasm_i16x8_add(p1, v2)), 2);
        v128_t s_q1 = wasm_i16x8_shr(wasm_i16x8_add(wasm_i16x8_add(p0, q0), wasm_i16x8_add(wasm_i16x8_add(q1, q2), v2)), 2);
        v128_t s_q2 = wasm_i16x8_shr(wasm_i16x8_add(
            wasm_i16x8_add(wasm_i16x8_shl(q3, 1), wasm_i16x8_add(wasm_i16x8_shl(q2, 1), q2)),
            wasm_i16x8_add(wasm_i16x8_add(q1, q0), wasm_i16x8_add(p0, v4))), 3);
        np0 = wasm_v128_bitselect(wasm_v128_bitselect(s_p0, w_p0, smp), p0, gate);
        np1 = wasm_v128_bitselect(s_p1, p1, smp);
        np2 = wasm_v128_bitselect(s_p2, p2, smp);
        nq0 = wasm_v128_bitselect(wasm_v128_bitselect(s_q0, w_q0, smq), q0, gate);
        nq1 = wasm_v128_bitselect(s_q1, q1, smq);
        nq2 = wasm_v128_bitselect(s_q2, q2, smq);
      } else {
        v128_t gp = wasm_v128_and(gate, ap);
        v128_t gq = wasm_v128_and(gate, aq);
        v128_t avg = wasm_i16x8_shr(wasm_i16x8_add(wasm_i16x8_add(p0, q0), v1), 1);
        v128_t dp1 = z3_v_clip_i16(vntc0, vtc0, wasm_i16x8_shr(wasm_i16x8_sub(wasm_i16x8_add(p2, avg), wasm_i16x8_shl(p1, 1)), 1));
        v128_t dq1 = z3_v_clip_i16(vntc0, vtc0, wasm_i16x8_shr(wasm_i16x8_sub(wasm_i16x8_add(q2, avg), wasm_i16x8_shl(q1, 1)), 1));
        np1 = wasm_v128_bitselect(wasm_i16x8_add(p1, dp1), p1, gp);
        nq1 = wasm_v128_bitselect(wasm_i16x8_add(q1, dq1), q1, gq);
        v128_t tc = wasm_i16x8_add(vtc0, wasm_i16x8_add(wasm_v128_and(gp, v1), wasm_v128_and(gq, v1)));
        v128_t ntc = wasm_i16x8_neg(tc);
        v128_t raw_d = wasm_i16x8_shr(wasm_i16x8_add(
            wasm_i16x8_add(wasm_i16x8_shl(wasm_i16x8_sub(q0, p0), 2), wasm_i16x8_sub(p1, q1)), v4), 3);
        v128_t delta = z3_v_clip_i16(ntc, tc, raw_d);
        np0 = wasm_v128_bitselect(z3_v_clip_i16(v0, v255, wasm_i16x8_add(p0, delta)), p0, gate);
        nq0 = wasm_v128_bitselect(z3_v_clip_i16(v0, v255, wasm_i16x8_sub(q0, delta)), q0, gate);
      }
      wasm_v128_store64_lane(r_p2 + x, wasm_u8x16_narrow_i16x8(np2, np2), 0);
      wasm_v128_store64_lane(r_p1 + x, wasm_u8x16_narrow_i16x8(np1, np1), 0);
      wasm_v128_store64_lane(r_p0 + x, wasm_u8x16_narrow_i16x8(np0, np0), 0);
      wasm_v128_store64_lane(r_q0 + x, wasm_u8x16_narrow_i16x8(nq0, nq0), 0);
      wasm_v128_store64_lane(r_q1 + x, wasm_u8x16_narrow_i16x8(nq1, nq1), 0);
      wasm_v128_store64_lane(r_q2 + x, wasm_u8x16_narrow_i16x8(nq2, nq2), 0);
    }
#endif
    for (; x < w; x++) {
      z3_h264_filt_1(r_p3 + x, r_p2 + x, r_p1 + x, r_p0 + x,
                     r_q0 + x, r_q1 + x, r_q2 + x, r_q3 + x,
                     bs, alpha, beta, tc0);
    }
  }
}

int32_t portable_h264_deblock_luma_v128_guestva(
    uint64_t frame_va, int32_t width, int32_t height,
    int32_t bs, int32_t alpha, int32_t beta, int32_t tc0) {
  if (width < 8 || height < 8 || (width & 3) != 0 || (height & 3) != 0 ||
      bs < 0 || bs > 4 || alpha < 0 || alpha > 255 || beta < 0 || beta > 18 || tc0 < 0 || tc0 > 25) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint64_t total = (uint64_t)(uint32_t)width * (uint64_t)(uint32_t)height;
  if (total > 65536u) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(frame_va, total);
  if (pf != 0) return pf;
  int32_t len = (int32_t)total;

  int32_t pos = 0;
  while (pos < len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(frame_va + (uint64_t)(uint32_t)pos, len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_b2p(z3_h264_buf + pos, off, n);
    if (pos == 0 && n == len) {
      z3_h264_deblock_inplace(z3_h264_buf, width, height, bs, alpha, beta, tc0);
      kwfex_back_copy_p2b(off, z3_h264_buf, len);
      return KWFEX_GVA_ST_OK;
    }
    pos += n;
  }
  z3_h264_deblock_inplace(z3_h264_buf, width, height, bs, alpha, beta, tc0);
  return gva_write_bytes_checked(frame_va, z3_h264_buf, len);
}

static void z3_sha1_compress(uint32_t st[5], const uint8_t blk[64]) {
  uint32_t w[80];
  for (int32_t i = 0; i < 16; i++) {
    w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
           ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
  }
  for (int32_t i = 16; i < 80; i++) {
    w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);
  }
  uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4];
  for (int32_t i = 0; i < 80; i++) {
    uint32_t f, k;
    if (i < 20)      { f = (b & c) | ((~b) & d); k = 0x5a827999u; }
    else if (i < 40) { f = b ^ c ^ d;            k = 0x6ed9eba1u; }
    else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdcu; }
    else             { f = b ^ c ^ d;            k = 0xca62c1d6u; }
    uint32_t tmp = rotl32(a, 5u) + f + e + k + w[i];
    e = d; d = c; c = rotl32(b, 30u); b = a; a = tmp;
  }
  st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e;
}

int32_t portable_sha1_guestva(uint64_t out20_va, uint64_t src_va, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out20_va, 20u);
  if (pf != 0) return pf;
  if (len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  uint32_t st[5] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u };
  uint8_t blk[64];
  uint32_t blen = 0u;
  uint64_t cur = src_va;
  int32_t rem = len;

  while (rem > 0) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t p = 0;
    if (blen > 0u) {
      uint32_t need = 64u - blen;
      uint32_t take = (uint32_t)n < need ? (uint32_t)n : need;
      kwfex_back_copy_b2p(blk + blen, off, (int32_t)take);
      blen += take;
      p += (int32_t)take;
      if (blen == 64u) { z3_sha1_compress(st, blk); blen = 0u; }
    }
    while (p + 64 <= n) {
      kwfex_back_copy_b2p(blk, off + (uint64_t)(uint32_t)p, 64);
      z3_sha1_compress(st, blk);
      p += 64;
    }
    if (p < n) {
      uint32_t tail = (uint32_t)(n - p);
      kwfex_back_copy_b2p(blk, off + (uint64_t)(uint32_t)p, (int32_t)tail);
      blen = tail;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  uint64_t bit_len = (uint64_t)(uint32_t)len * 8u;
  blk[blen++] = 0x80u;
  if (blen > 56u) {
    while (blen < 64u) blk[blen++] = 0u;
    z3_sha1_compress(st, blk);
    blen = 0u;
  }
  while (blen < 56u) blk[blen++] = 0u;
  for (int32_t i = 0; i < 8; i++) blk[56 + i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xffu);
  z3_sha1_compress(st, blk);

  uint8_t dig[20];
  for (int32_t i = 0; i < 5; i++) {
    dig[i * 4 + 0] = (uint8_t)((st[i] >> 24) & 0xffu);
    dig[i * 4 + 1] = (uint8_t)((st[i] >> 16) & 0xffu);
    dig[i * 4 + 2] = (uint8_t)((st[i] >> 8) & 0xffu);
    dig[i * 4 + 3] = (uint8_t)(st[i] & 0xffu);
  }
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(out20_va, 20, &od) == 20) {
    kwfex_back_copy_p2b(od, dig, 20);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out20_va, dig, 20);
}

/* --- RFC 1951 DEFLATE Dynamic-Huffman (BTYPE=10) Compressor --- */
static uint8_t z3_dd_src[65536];
static uint8_t z3_dd_dst[73728];
static uint16_t z3_dd_tok[65537];
static uint16_t z3_dd_dist[65537];
static int32_t z3_dd_head[4096];

static const uint16_t z3_dd_lbase[29] = {
  3,4,5,6,7,8,9,10, 11,13,15,17, 19,23,27,31, 35,43,51,59, 67,83,99,115, 131,163,195,227, 258
};
static const uint8_t z3_dd_lextra[29] = {
  0,0,0,0,0,0,0,0, 1,1,1,1, 2,2,2,2, 3,3,3,3, 4,4,4,4, 5,5,5,5, 0
};
static const uint16_t z3_dd_dbase[30] = {
  1,2,3,4, 5,7, 9,13, 17,25, 33,49, 65,97, 129,193, 257,385, 513,769,
  1025,1537, 2049,3073, 4097,6145, 8193,12289, 16385,24577
};
static const uint8_t z3_dd_dextra[30] = {
  0,0,0,0, 1,1, 2,2, 3,3, 4,4, 5,5, 6,6, 7,7, 8,8, 9,9, 10,10, 11,11, 12,12, 13,13
};
static const uint8_t z3_dd_cl_order[19] = {
  16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
};

static void z3_dd_build_huff(const uint32_t *freq, int32_t nsym, uint8_t *lens, uint16_t *codes) {
  for (int32_t i = 0; i < nsym; i++) { lens[i] = 0u; codes[i] = 0u; }
  uint32_t weight[572];
  int32_t parent[572];
  int32_t leaf_sym[286];
  int32_t nact = 0;
  for (int32_t i = 0; i < nsym; i++) {
    if (freq[i] > 0u) {
      weight[nact] = freq[i];
      parent[nact] = -1;
      leaf_sym[nact] = i;
      nact++;
    }
  }
  if (nact == 0) return;
  if (nact == 1) {
    lens[leaf_sym[0]] = 1u;
    codes[leaf_sym[0]] = 0u;
    return;
  }
  int32_t total_nodes = nact;
  while (1) {
    int32_t m1 = -1, m2 = -1;
    for (int32_t i = 0; i < total_nodes; i++) {
      if (parent[i] != -1) continue;
      if (m1 < 0 || weight[i] < weight[m1]) { m2 = m1; m1 = i; }
      else if (m2 < 0 || weight[i] < weight[m2]) { m2 = i; }
    }
    if (m2 < 0) break;
    weight[total_nodes] = weight[m1] + weight[m2];
    parent[total_nodes] = -1;
    parent[m1] = total_nodes;
    parent[m2] = total_nodes;
    total_nodes++;
  }
  for (int32_t i = 0; i < nact; i++) {
    int32_t d = 0, cur = i;
    while (parent[cur] != -1) { d++; cur = parent[cur]; }
    if (d > 15) d = 15;
    lens[leaf_sym[i]] = (uint8_t)d;
  }
  /* Exact Kraft rebalancing to max_bits=15 (sum == 32768) */
  uint32_t kraft = 0u;
  for (int32_t i = 0; i < nsym; i++) if (lens[i] > 0u) kraft += 1u << (15u - lens[i]);
  while (kraft > 32768u) {
    int32_t idx = -1;
    for (int32_t i = 0; i < nsym; i++) {
      if (lens[i] > 0u && lens[i] < 15u) {
        if (idx < 0 || lens[i] > lens[idx]) idx = i;
      }
    }
    if (idx < 0) break;
    kraft -= 1u << (15u - lens[idx] - 1u);
    lens[idx]++;
  }
  while (kraft < 32768u) {
    int32_t idx = -1;
    for (int32_t i = 0; i < nsym; i++) {
      if (lens[i] > 1u && (1u << (15u - lens[i])) <= (32768u - kraft)) {
        if (idx < 0 || lens[i] > lens[idx]) idx = i;
      }
    }
    if (idx < 0) break;
    kraft += 1u << (15u - lens[idx]);
    lens[idx]--;
  }
  uint32_t bl_count[16];
  uint32_t next_code[16];
  for (int32_t i = 0; i < 16; i++) { bl_count[i] = 0u; next_code[i] = 0u; }
  for (int32_t i = 0; i < nsym; i++) if (lens[i] > 0u) bl_count[lens[i]]++;
  uint32_t code = 0u;
  for (int32_t bits = 1; bits <= 15; bits++) {
    code = (code + bl_count[bits - 1]) << 1;
    next_code[bits] = code;
  }
  for (int32_t i = 0; i < nsym; i++) {
    if (lens[i] > 0u) codes[i] = (uint16_t)(next_code[lens[i]]++);
  }
}

typedef struct {
  uint32_t bits;
  int32_t  nbits;
  int32_t  pos;
  int32_t  cap;
  int32_t  err;
} z3_dd_bw_t;

static inline void z3_dd_put_lsb(z3_dd_bw_t *bw, uint32_t val, int32_t n) {
  bw->bits |= val << bw->nbits;
  bw->nbits += n;
  while (bw->nbits >= 8) {
    if (bw->pos >= bw->cap) { bw->err = -KWFEX_GVA_ST_OVERFLOW; return; }
    z3_dd_dst[bw->pos++] = (uint8_t)(bw->bits & 0xffu);
    bw->bits >>= 8;
    bw->nbits -= 8;
  }
}

static inline void z3_dd_put_msb(z3_dd_bw_t *bw, uint32_t code, int32_t len) {
  uint32_t rev = 0u;
  for (int32_t i = 0; i < len; i++) rev = (rev << 1) | ((code >> i) & 1u);
  z3_dd_put_lsb(bw, rev, len);
}

int32_t portable_deflate_dynamic_compress_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len) {
  if (dst_cap < 0 || dst_cap > 73728 || src_len < 0 || src_len > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t pos = 0;
  while (pos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, src_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_dd_src + pos, off, n);
    pos += n;
  }

  for (int32_t i = 0; i < 4096; i++) z3_dd_head[i] = -1;
  uint32_t ll_freq[286], d_freq[30];
  for (int32_t i = 0; i < 286; i++) ll_freq[i] = 0u;
  for (int32_t i = 0; i < 30; i++) d_freq[i] = 0u;

  int32_t ntok = 0;
  int32_t sp = 0;
  while (sp < src_len) {
    int32_t best_l = 0, best_d = 0;
    if (sp + 3 <= src_len) {
      uint32_t h = (((uint32_t)z3_dd_src[sp] << 16) | ((uint32_t)z3_dd_src[sp + 1] << 8) | (uint32_t)z3_dd_src[sp + 2]);
      h = ((h * 2654435761u) >> 20) & 4095u;
      int32_t cand = z3_dd_head[h];
      z3_dd_head[h] = sp;
      if (cand >= 0 && (sp - cand) <= 32768) {
        int32_t maxl = src_len - sp;
        if (maxl > 258) maxl = 258;
        int32_t l = 0;
        while (l < maxl && z3_dd_src[cand + l] == z3_dd_src[sp + l]) l++;
        if (l >= 3) { best_l = l; best_d = sp - cand; }
      }
    }
    if (best_l >= 3) {
      int32_t lc = 0;
      while (lc < 28 && best_l >= (int32_t)z3_dd_lbase[lc + 1]) lc++;
      int32_t dc = 0;
      while (dc < 29 && best_d >= (int32_t)z3_dd_dbase[dc + 1]) dc++;
      z3_dd_tok[ntok] = (uint16_t)(257 + lc);
      z3_dd_dist[ntok] = (uint16_t)best_d;
      /* store actual length in high byte or re-encode from sp? store best_l via aux? */
      ll_freq[257 + lc]++;
      d_freq[dc]++;
      ntok++;
      /* Encode exact (best_l - base) packed in next slot to keep tables clean */
      z3_dd_tok[ntok] = (uint16_t)(best_l - (int32_t)z3_dd_lbase[lc]);
      z3_dd_dist[ntok] = (uint16_t)dc;
      ntok++;
      sp += best_l;
    } else {
      uint8_t b = z3_dd_src[sp++];
      z3_dd_tok[ntok] = b;
      z3_dd_dist[ntok] = 0u;
      ll_freq[b]++;
      ntok++;
    }
  }
  ll_freq[256] = 1u;
  if (src_len == 0) ll_freq[0] = 1u;
  int32_t d_any = 0;
  for (int32_t i = 0; i < 30; i++) if (d_freq[i] > 0u) d_any = 1;
  if (!d_any) d_freq[0] = 1u;

  uint8_t ll_len[286], d_len[30];
  uint16_t ll_code[286], d_code[30];
  z3_dd_build_huff(ll_freq, 286, ll_len, ll_code);
  z3_dd_build_huff(d_freq, 30, d_len, d_code);

  int32_t num_ll = 257;
  for (int32_t i = 285; i >= 257; i--) { if (ll_len[i] > 0u) { num_ll = i + 1; break; } }
  int32_t num_d = 1;
  for (int32_t i = 29; i >= 1; i--) { if (d_len[i] > 0u) { num_d = i + 1; break; } }

  z3_dd_bw_t bw = { 0u, 0, 0, dst_cap, 0 };
  z3_dd_put_lsb(&bw, 1u, 1);                  /* BFINAL=1 */
  z3_dd_put_lsb(&bw, 2u, 2);                  /* BTYPE=10 dynamic Huffman */
  z3_dd_put_lsb(&bw, (uint32_t)(num_ll - 257), 5);
  z3_dd_put_lsb(&bw, (uint32_t)(num_d - 1), 5);
  z3_dd_put_lsb(&bw, 15u, 4);                 /* HCLEN=19-4=15 */
  for (int32_t i = 0; i < 19; i++) {
    uint32_t s = z3_dd_cl_order[i];
    z3_dd_put_lsb(&bw, s < 16u ? 4u : 0u, 3); /* exact Kraft 16 * 2^-4 = 1.0 */
  }
  for (int32_t i = 0; i < num_ll; i++) z3_dd_put_msb(&bw, ll_len[i], 4);
  for (int32_t i = 0; i < num_d; i++)  z3_dd_put_msb(&bw, d_len[i], 4);

  for (int32_t i = 0; i < ntok; i++) {
    uint32_t t = z3_dd_tok[i];
    if (t < 256u) {
      z3_dd_put_msb(&bw, ll_code[t], ll_len[t]);
    } else {
      uint32_t lc = t - 257u;
      uint32_t dist = z3_dd_dist[i];
      uint32_t lex = z3_dd_tok[i + 1];
      uint32_t dc = z3_dd_dist[i + 1];
      i++;
      z3_dd_put_msb(&bw, ll_code[t], ll_len[t]);
      if (z3_dd_lextra[lc] > 0u) z3_dd_put_lsb(&bw, lex, z3_dd_lextra[lc]);
      z3_dd_put_msb(&bw, d_code[dc], d_len[dc]);
      if (z3_dd_dextra[dc] > 0u) z3_dd_put_lsb(&bw, dist - z3_dd_dbase[dc], z3_dd_dextra[dc]);
    }
    if (bw.err != 0) return bw.err;
  }
  z3_dd_put_msb(&bw, ll_code[256], ll_len[256]);
  if (bw.nbits > 0) z3_dd_put_lsb(&bw, 0u, 8 - bw.nbits);
  if (bw.err != 0) return bw.err;

  pos = 0;
  while (pos < bw.pos) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, bw.pos - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_dd_dst + pos, n);
    pos += n;
  }
  return bw.pos;
}

/* ============================================================================
 * Z3_BC7_ARGON2_HKDF_AES256_LTO_CHECK:
 *   1. portable_bc7_decode_v128_guestva:
 *        GPU BC7/BPTC block texture decoder (Mode 6 RGBA 7.7.7.7.1 + Mode 1
 *        2-subset RGB 6.6.6 shared-P, 128x128 = 1,024 blocks -> 64 KiB RGBA).
 *   2. portable_argon2id_64k_guestva:
 *        RFC 9106 Argon2id (t=1, m=64 KiB blocks, p=1, v=0x13, tag=32 B)
 *        reusing blake2b_compress over non-sequential 64x1 KiB GuestVA memory.
 *   3. portable_hkdf_sha512_aes256_ctr_guestva:
 *        RFC 5869 HKDF-SHA512 + FIPS 197 AES-256-CTR (14 rounds) 64 KiB
 *        streaming cipher reusing sha512_compress, aes_sbox_init, aes_xtime.
 * ============================================================================ */
static uint32_t z3_bc7_read_bits(const uint8_t blk[16], int32_t *pos, int32_t count) {
  uint32_t val = 0u;
  int32_t p = *pos;
  for (int32_t i = 0; i < count; i++) {
    uint32_t bit = ((uint32_t)blk[p >> 3] >> (p & 7)) & 1u;
    val |= bit << i;
    p++;
  }
  *pos = p;
  return val;
}

int32_t portable_bc7_decode_v128_guestva(
    uint64_t dst_rgba_va, uint64_t src_bc7_va, int32_t width, int32_t height) {
  static const uint8_t w3[8]  = { 0, 9, 18, 27, 37, 46, 55, 64 };
  static const uint8_t w4[16] = { 0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64 };
  static const uint16_t part2[8] = {
    0xccccu, 0x8888u, 0xeeeeu, 0xecc8u, 0xc880u, 0xfeecu, 0xfec8u, 0xec80u
  };
  if (width <= 0 || height <= 0 || (width & 3) != 0 || (height & 3) != 0 ||
      width > 1024 || height > 1024) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t bx_n = (uint32_t)width >> 2;
  uint32_t by_n = (uint32_t)height >> 2;
  uint64_t src_bytes = (uint64_t)bx_n * (uint64_t)by_n * 16u;
  uint64_t dst_bytes = (uint64_t)(uint32_t)width * (uint64_t)(uint32_t)height * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_rgba_va, dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_bc7_va, src_bytes)) != 0) return pf;

  kwfex_gva_surf2d_cache_t sc, dc;
  kwfex_gva_surf2d_cache_init(&sc, src_bc7_va + src_bytes);
  kwfex_gva_surf2d_cache_init(&dc, dst_rgba_va + dst_bytes);

  for (uint32_t by = 0u; by < by_n; by++) {
    for (uint32_t bx = 0u; bx < bx_n; bx++) {
      uint8_t blk[16];
      uint64_t sbva = src_bc7_va + ((uint64_t)by * (uint64_t)bx_n + (uint64_t)bx) * 16u;
      uint64_t os = 0u;
      if (kwfex_gva_surf2d_cache_read(&sc, sbva, 16, &os) == 16) {
        kwfex_back_copy_b2p(blk, os, 16);
      } else {
        int32_t rc = gva_read_bytes_checked(sbva, blk, 16);
        if (rc != 0) return rc;
      }

      uint8_t px[64];
      int32_t mode = 0;
      while (mode < 8 && (((uint32_t)blk[0] >> mode) & 1u) == 0u) mode++;
      if (mode == 6) {
        int32_t bp = 7;
        uint32_t r0 = z3_bc7_read_bits(blk, &bp, 7), r1 = z3_bc7_read_bits(blk, &bp, 7);
        uint32_t g0 = z3_bc7_read_bits(blk, &bp, 7), g1 = z3_bc7_read_bits(blk, &bp, 7);
        uint32_t b0 = z3_bc7_read_bits(blk, &bp, 7), b1 = z3_bc7_read_bits(blk, &bp, 7);
        uint32_t a0 = z3_bc7_read_bits(blk, &bp, 7), a1 = z3_bc7_read_bits(blk, &bp, 7);
        uint32_t p0 = z3_bc7_read_bits(blk, &bp, 1), p1 = z3_bc7_read_bits(blk, &bp, 1);
        uint32_t e0[4] = { (r0 << 1) | p0, (g0 << 1) | p0, (b0 << 1) | p0, (a0 << 1) | p0 };
        uint32_t e1[4] = { (r1 << 1) | p1, (g1 << 1) | p1, (b1 << 1) | p1, (a1 << 1) | p1 };
        for (int32_t t = 0; t < 16; t++) {
          uint32_t idx = z3_bc7_read_bits(blk, &bp, (t == 0) ? 3 : 4);
          uint32_t wt = w4[idx], iwt = 64u - wt;
          for (int32_t c = 0; c < 4; c++) {
            px[t * 4 + c] = (uint8_t)((e0[c] * iwt + e1[c] * wt + 32u) >> 6);
          }
        }
      } else if (mode == 1) {
        int32_t bp = 2;
        uint32_t part = z3_bc7_read_bits(blk, &bp, 6) & 7u;
        uint32_t er[4], eg[4], eb[4];
        for (int32_t i = 0; i < 4; i++) er[i] = z3_bc7_read_bits(blk, &bp, 6);
        for (int32_t i = 0; i < 4; i++) eg[i] = z3_bc7_read_bits(blk, &bp, 6);
        for (int32_t i = 0; i < 4; i++) eb[i] = z3_bc7_read_bits(blk, &bp, 6);
        uint32_t p0 = z3_bc7_read_bits(blk, &bp, 1);
        uint32_t p1 = z3_bc7_read_bits(blk, &bp, 1);
        for (int32_t i = 0; i < 4; i++) {
          uint32_t p = (i < 2) ? p0 : p1;
          uint32_t xr = (er[i] << 1) | p; er[i] = (xr << 1) | (xr >> 6);
          uint32_t xg = (eg[i] << 1) | p; eg[i] = (xg << 1) | (xg >> 6);
          uint32_t xb = (eb[i] << 1) | p; eb[i] = (xb << 1) | (xb >> 6);
        }
        uint32_t mask = part2[part];
        for (int32_t t = 0; t < 16; t++) {
          uint32_t sub = (mask >> t) & 1u;
          uint32_t idx = z3_bc7_read_bits(blk, &bp, (t == 0 || t == 15) ? 2 : 3);
          uint32_t wt = w3[idx], iwt = 64u - wt;
          uint32_t s0 = sub * 2u, s1 = s0 + 1u;
          px[t * 4 + 0] = (uint8_t)((er[s0] * iwt + er[s1] * wt + 32u) >> 6);
          px[t * 4 + 1] = (uint8_t)((eg[s0] * iwt + eg[s1] * wt + 32u) >> 6);
          px[t * 4 + 2] = (uint8_t)((eb[s0] * iwt + eb[s1] * wt + 32u) >> 6);
          px[t * 4 + 3] = 255u;
        }
      } else {
        for (int32_t i = 0; i < 64; i++) px[i] = 0u;
      }

      for (uint32_t r = 0u; r < 4u; r++) {
        uint64_t dva = dst_rgba_va + (((uint64_t)(by * 4u + r) * (uint64_t)(uint32_t)width) + (uint64_t)(bx * 4u)) * 4u;
        uint64_t od = 0u;
        if (kwfex_gva_surf2d_cache_write(&dc, dva, 16, &od) == 16) {
#ifdef __wasm_simd128__
          kwfex_back_store_v128(od, wasm_v128_load(px + r * 16u));
#else
          kwfex_back_copy_p2b(od, px + r * 16u, 16);
#endif
        } else {
          int32_t rc = gva_write_bytes_checked(dva, px + r * 16u, 16);
          if (rc != 0) return rc;
        }
      }
    }
  }
  return KWFEX_GVA_ST_OK;
}

/* --- RFC 9106 Argon2id (t=1, m=64 KiB, p=1, v=0x13, tag=32 B) --- */
static inline void put_le32_u8(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void z3_b2b_var_prefixed(
    uint8_t *out, uint32_t out_len,
    const uint8_t *pfx, uint32_t pfx_len,
    const uint8_t *in, uint32_t in_len) {
  uint64_t h[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
  };
  h[0] ^= 0x01010000ULL ^ (uint64_t)out_len;
  uint8_t blk[128];
  uint32_t blen = 0u;
  uint64_t total = 0u;
  uint32_t tot_in = pfx_len + in_len;
  for (uint32_t i = 0u; i < tot_in; i++) {
    blk[blen++] = (i < pfx_len) ? pfx[i] : in[i - pfx_len];
    if (blen == 128u && i + 1u < tot_in) {
      total += 128u;
      blake2b_compress(h, blk, total, 0);
      blen = 0u;
    }
  }
  total += (uint64_t)blen;
  for (uint32_t i = blen; i < 128u; i++) blk[i] = 0u;
  blake2b_compress(h, blk, total, 1);
  for (uint32_t i = 0u; i < out_len; i++) {
    out[i] = (uint8_t)((h[i >> 3] >> ((i & 7u) * 8u)) & 0xffu);
  }
}

static void z3_b2b_var(uint8_t *out, uint32_t out_len, const uint8_t *in, uint32_t in_len) {
  z3_b2b_var_prefixed(out, out_len, 0, 0u, in, in_len);
}

static void z3_argon2_hprime(uint8_t *out, uint32_t out_len, const uint8_t *in, uint32_t in_len) {
  uint8_t hdr[4];
  put_le32_u8(hdr, out_len);
  if (out_len <= 64u) {
    z3_b2b_var_prefixed(out, out_len, hdr, 4u, in, in_len);
    return;
  }
  uint8_t vi[64];
  z3_b2b_var_prefixed(vi, 64u, hdr, 4u, in, in_len);
  for (uint32_t i = 0u; i < 32u; i++) out[i] = vi[i];
  uint32_t written = 32u;
  while (out_len - written > 64u) {
    uint8_t next[64];
    z3_b2b_var(next, 64u, vi, 64u);
    for (uint32_t i = 0u; i < 64u; i++) vi[i] = next[i];
    for (uint32_t i = 0u; i < 32u; i++) out[written + i] = vi[i];
    written += 32u;
  }
  z3_b2b_var(out + written, out_len - written, vi, 64u);
}

static inline uint64_t z3_a2_gb(uint64_t a, uint64_t b) {
  uint64_t lo = (uint64_t)(uint32_t)a * (uint64_t)(uint32_t)b;
  return a + b + (lo << 1);
}

static void z3_a2_g(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d) {
  *a = z3_a2_gb(*a, *b); *d = rotr64(*d ^ *a, 32u);
  *c = z3_a2_gb(*c, *d); *b = rotr64(*b ^ *c, 24u);
  *a = z3_a2_gb(*a, *b); *d = rotr64(*d ^ *a, 16u);
  *c = z3_a2_gb(*c, *d); *b = rotr64(*b ^ *c, 63u);
}

static void z3_a2_p(uint64_t *s0, uint64_t *s1, uint64_t *s2, uint64_t *s3,
                    uint64_t *s4, uint64_t *s5, uint64_t *s6, uint64_t *s7) {
  z3_a2_g(&s0[0], &s2[0], &s4[0], &s6[0]);
  z3_a2_g(&s0[1], &s2[1], &s4[1], &s6[1]);
  z3_a2_g(&s1[0], &s3[0], &s5[0], &s7[0]);
  z3_a2_g(&s1[1], &s3[1], &s5[1], &s7[1]);
  z3_a2_g(&s0[0], &s2[1], &s5[0], &s7[1]);
  z3_a2_g(&s0[1], &s3[0], &s5[1], &s6[0]);
  z3_a2_g(&s1[0], &s3[1], &s4[0], &s6[1]);
  z3_a2_g(&s1[1], &s2[0], &s4[1], &s7[0]);
}

static void z3_a2_fill_block(const uint64_t prev[128], const uint64_t ref[128], uint64_t out[128]) {
  uint64_t R[128], Z[128];
  for (int32_t i = 0; i < 128; i++) { R[i] = prev[i] ^ ref[i]; Z[i] = R[i]; }
  for (int32_t r = 0; r < 8; r++) {
    uint64_t *q = Z + r * 16;
    z3_a2_p(q + 0, q + 2, q + 4, q + 6, q + 8, q + 10, q + 12, q + 14);
  }
  for (int32_t c = 0; c < 8; c++) {
    int32_t o = c * 2;
    z3_a2_p(Z + o, Z + 16 + o, Z + 32 + o, Z + 48 + o, Z + 64 + o, Z + 80 + o, Z + 96 + o, Z + 112 + o);
  }
  for (int32_t i = 0; i < 128; i++) out[i] = R[i] ^ Z[i];
}

int32_t portable_argon2id_64k_guestva(
    uint64_t out32_va, uint64_t work64k_va,
    uint64_t pwd_va, int32_t pwd_len,
    uint64_t salt_va, int32_t salt_len) {
  if (pwd_len < 0 || pwd_len > 64 || salt_len < 0 || salt_len > 64) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(out32_va, 32u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_write_span(work64k_va, 65536u)) != 0) return pf;
  if (pwd_len > 0 && (pf = kwfex_raw_preflight_read_span(pwd_va, (uint64_t)(uint32_t)pwd_len)) != 0) return pf;
  if (salt_len > 0 && (pf = kwfex_raw_preflight_read_span(salt_va, (uint64_t)(uint32_t)salt_len)) != 0) return pf;

  uint8_t h0_in[256];
  uint32_t hp = 0u;
  put_le32_u8(h0_in + hp, 1u); hp += 4u;       /* p=1 */
  put_le32_u8(h0_in + hp, 32u); hp += 4u;      /* T=32 */
  put_le32_u8(h0_in + hp, 64u); hp += 4u;      /* m=64 KiB blocks */
  put_le32_u8(h0_in + hp, 1u); hp += 4u;       /* t=1 pass */
  put_le32_u8(h0_in + hp, 0x13u); hp += 4u;    /* v=0x13 */
  put_le32_u8(h0_in + hp, 2u); hp += 4u;       /* y=2 (Argon2id) */
  put_le32_u8(h0_in + hp, (uint32_t)pwd_len); hp += 4u;
  if (pwd_len > 0) {
    int32_t rc = gva_read_bytes_checked(pwd_va, h0_in + hp, pwd_len);
    if (rc != 0) return rc;
    hp += (uint32_t)pwd_len;
  }
  put_le32_u8(h0_in + hp, (uint32_t)salt_len); hp += 4u;
  if (salt_len > 0) {
    int32_t rc = gva_read_bytes_checked(salt_va, h0_in + hp, salt_len);
    if (rc != 0) return rc;
    hp += (uint32_t)salt_len;
  }
  put_le32_u8(h0_in + hp, 0u); hp += 4u;       /* secret len = 0 */
  put_le32_u8(h0_in + hp, 0u); hp += 4u;       /* ad len = 0 */

  uint8_t h0[72];
  z3_b2b_var(h0, 64u, h0_in, hp);

  uint64_t b_prev[128], b_ref[128], b_cur[128];
  uint8_t blk_raw[1024];
  kwfex_gva_surf2d_cache_t wc;
  kwfex_gva_surf2d_cache_init(&wc, work64k_va + 65536u);

  /* B[0] & B[1] from H'(1024, H0 || LE32(0|1) || LE32(0)) */
  for (uint32_t bi = 0u; bi < 2u; bi++) {
    put_le32_u8(h0 + 64u, bi);
    put_le32_u8(h0 + 68u, 0u);
    z3_argon2_hprime(blk_raw, 1024u, h0, 72u);
    uint64_t wva = work64k_va + (uint64_t)bi * 1024u;
    uint64_t ow = 0u;
    if (kwfex_gva_surf2d_cache_write(&wc, wva, 1024, &ow) == 1024) {
      kwfex_back_copy_p2b(ow, blk_raw, 1024);
    } else {
      int32_t rc = gva_write_bytes_checked(wva, blk_raw, 1024);
      if (rc != 0) return rc;
    }
    if (bi == 1u) {
      for (int32_t i = 0; i < 128; i++) b_prev[i] = load_le64_u8(blk_raw + i * 8);
    }
  }

  /* Address-generator block for Argon2id first 2 slices (i < 32) */
  uint64_t addr_in[128], addr_zero[128], addr_out[128];
  for (int32_t i = 0; i < 128; i++) { addr_in[i] = 0u; addr_zero[i] = 0u; addr_out[i] = 0u; }
  addr_in[0] = 0u; addr_in[1] = 0u; addr_in[2] = 0u;
  addr_in[3] = 64u; addr_in[4] = 1u; addr_in[5] = 2u; addr_in[6] = 1u;
  {
    uint64_t tmp[128];
    z3_a2_fill_block(addr_zero, addr_in, tmp);
    z3_a2_fill_block(addr_zero, tmp, addr_out);
  }

  /* Fill B[2..63] with non-sequential random-access reads directly from GuestVA! */
  for (uint32_t i = 2u; i < 64u; i++) {
    uint64_t J1;
    if (i < 32u) {
      uint32_t slice = i >> 4;
      if (i == 16u) {
        addr_in[2] = slice;
        addr_in[6] = 1u;
        uint64_t tmp[128];
        z3_a2_fill_block(addr_zero, addr_in, tmp);
        z3_a2_fill_block(addr_zero, tmp, addr_out);
      }
      J1 = (uint32_t)addr_out[i & 15u];
    } else {
      J1 = (uint32_t)b_prev[0];
    }
    /* RFC 9106 §3.4.1.2 reference area mapping */
    uint32_t ref_area = i - 1u;
    uint64_t x = (J1 * J1) >> 32;
    uint64_t y = ((uint64_t)ref_area * x) >> 32;
    uint32_t rel = ref_area - 1u - (uint32_t)y;
    uint32_t ref_idx = rel % i;

    uint64_t rva = work64k_va + (uint64_t)ref_idx * 1024u;
    uint64_t orf = 0u;
    if (kwfex_gva_surf2d_cache_read(&wc, rva, 1024, &orf) == 1024) {
      kwfex_back_copy_b2p(b_ref, orf, 1024);
    } else {
      int32_t rc = gva_read_bytes_checked(rva, (uint8_t *)b_ref, 1024);
      if (rc != 0) return rc;
    }
    z3_a2_fill_block(b_prev, b_ref, b_cur);
    uint64_t wva = work64k_va + (uint64_t)i * 1024u;
    uint64_t ow = 0u;
    if (kwfex_gva_surf2d_cache_write(&wc, wva, 1024, &ow) == 1024) {
      kwfex_back_copy_p2b(ow, b_cur, 1024);
    } else {
      int32_t rc = gva_write_bytes_checked(wva, (const uint8_t *)b_cur, 1024);
      if (rc != 0) return rc;
    }
    for (int32_t k = 0; k < 128; k++) b_prev[k] = b_cur[k];
  }

  uint8_t tag[32];
  z3_argon2_hprime(tag, 32u, (const uint8_t *)b_prev, 1024u);
  uint64_t ot = 0u;
  if (kwfex_raw_page_slice_write_span(out32_va, 32, &ot) == 32) {
    kwfex_back_copy_p2b(ot, tag, 32);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out32_va, tag, 32);
}

/* --- RFC 5869 HKDF-SHA512 + FIPS 197 AES-256-CTR (14 rounds) --- */
static void z3_hmac_sha512_priv(
    const uint8_t *key, int32_t key_len,
    const uint8_t *msg, int32_t msg_len,
    uint8_t out64[64]) {
  static const uint64_t sha512_iv[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
  };
  uint8_t k0[128], ipad[128], opad[128], inner[64];
  for (int32_t i = 0; i < 128; i++) k0[i] = 0u;
  if (key_len > 128) {
    uint64_t st[8];
    for (int32_t i = 0; i < 8; i++) st[i] = sha512_iv[i];
    int32_t p = 0;
    uint8_t blk[128];
    while (p + 128 <= key_len) { sha512_compress(st, key + p); p += 128; }
    uint32_t rem = (uint32_t)(key_len - p);
    for (uint32_t i = 0u; i < 128u; i++) blk[i] = (i < rem) ? key[p + (int32_t)i] : 0u;
    blk[rem++] = 0x80u;
    if (rem > 112u) { sha512_compress(st, blk); for (int32_t i = 0; i < 128; i++) blk[i] = 0u; }
    uint64_t bl = (uint64_t)(uint32_t)key_len * 8u;
    for (int32_t i = 0; i < 8; i++) blk[120 + i] = (uint8_t)((bl >> (56 - i * 8)) & 0xffu);
    sha512_compress(st, blk);
    for (int32_t i = 0; i < 8; i++) for (int32_t j = 0; j < 8; j++) k0[i * 8 + j] = (uint8_t)((st[i] >> (56 - j * 8)) & 0xffu);
  } else {
    for (int32_t i = 0; i < key_len; i++) k0[i] = key[i];
  }
  for (int32_t i = 0; i < 128; i++) {
    ipad[i] = (uint8_t)(k0[i] ^ 0x36u);
    opad[i] = (uint8_t)(k0[i] ^ 0x5cu);
  }
  /* Inner: SHA-512(ipad || msg) where msg <= 128 B */
  {
    uint64_t st[8];
    for (int32_t i = 0; i < 8; i++) st[i] = sha512_iv[i];
    sha512_compress(st, ipad);
    uint8_t blk[128];
    for (int32_t i = 0; i < 128; i++) blk[i] = (i < msg_len) ? msg[i] : 0u;
    uint32_t bl = (uint32_t)msg_len;
    blk[bl++] = 0x80u;
    if (bl > 112u) { sha512_compress(st, blk); for (int32_t i = 0; i < 128; i++) blk[i] = 0u; }
    uint64_t bits = (uint64_t)(128u + (uint32_t)msg_len) * 8u;
    for (int32_t i = 0; i < 8; i++) blk[120 + i] = (uint8_t)((bits >> (56 - i * 8)) & 0xffu);
    sha512_compress(st, blk);
    for (int32_t i = 0; i < 8; i++) for (int32_t j = 0; j < 8; j++) inner[i * 8 + j] = (uint8_t)((st[i] >> (56 - j * 8)) & 0xffu);
  }
  /* Outer: SHA-512(opad || inner) */
  {
    uint64_t st[8];
    for (int32_t i = 0; i < 8; i++) st[i] = sha512_iv[i];
    sha512_compress(st, opad);
    uint8_t blk[128];
    for (int32_t i = 0; i < 64; i++) blk[i] = inner[i];
    blk[64] = 0x80u;
    for (int32_t i = 65; i < 120; i++) blk[i] = 0u;
    uint64_t bits = (uint64_t)(128u + 64u) * 8u;
    for (int32_t i = 0; i < 8; i++) blk[120 + i] = (uint8_t)((bits >> (56 - i * 8)) & 0xffu);
    sha512_compress(st, blk);
    for (int32_t i = 0; i < 8; i++) for (int32_t j = 0; j < 8; j++) out64[i * 8 + j] = (uint8_t)((st[i] >> (56 - j * 8)) & 0xffu);
  }
}

static void z3_aes256_key_expand(const uint8_t key[32], const uint8_t sbox[256], uint8_t rk[240]) {
  for (int32_t i = 0; i < 32; i++) rk[i] = key[i];
  uint8_t rcon = 0x01u;
  for (int32_t w = 8; w < 60; w++) {
    uint8_t t0 = rk[(w - 1) * 4 + 0];
    uint8_t t1 = rk[(w - 1) * 4 + 1];
    uint8_t t2 = rk[(w - 1) * 4 + 2];
    uint8_t t3 = rk[(w - 1) * 4 + 3];
    if ((w & 7) == 0) {
      uint8_t tmp = t0;
      t0 = (uint8_t)(sbox[t1] ^ rcon);
      t1 = sbox[t2];
      t2 = sbox[t3];
      t3 = sbox[tmp];
      rcon = aes_xtime(rcon);
    } else if ((w & 7) == 4) {
      t0 = sbox[t0]; t1 = sbox[t1]; t2 = sbox[t2]; t3 = sbox[t3];
    }
    rk[w * 4 + 0] = (uint8_t)(rk[(w - 8) * 4 + 0] ^ t0);
    rk[w * 4 + 1] = (uint8_t)(rk[(w - 8) * 4 + 1] ^ t1);
    rk[w * 4 + 2] = (uint8_t)(rk[(w - 8) * 4 + 2] ^ t2);
    rk[w * 4 + 3] = (uint8_t)(rk[(w - 8) * 4 + 3] ^ t3);
  }
}

static void z3_aes256_encrypt_block(
    const uint8_t rk[240], const uint8_t sbox[256], const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16], t[16];
  for (int32_t i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[i]);
  for (int32_t r = 1; r <= 14; r++) {
    for (int32_t i = 0; i < 16; i++) s[i] = sbox[s[i]];
    t[0]  = s[0];  t[4]  = s[4];  t[8]  = s[8];  t[12] = s[12];
    t[1]  = s[5];  t[5]  = s[9];  t[9]  = s[13]; t[13] = s[1];
    t[2]  = s[10]; t[6]  = s[14]; t[10] = s[2];  t[14] = s[6];
    t[3]  = s[15]; t[7]  = s[3];  t[11] = s[7];  t[15] = s[11];
    if (r < 14) {
      for (int32_t c = 0; c < 4; c++) {
        uint8_t a0 = t[c * 4 + 0], a1 = t[c * 4 + 1];
        uint8_t a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
        uint8_t x0 = aes_xtime(a0), x1 = aes_xtime(a1);
        uint8_t x2 = aes_xtime(a2), x3 = aes_xtime(a3);
        s[c * 4 + 0] = (uint8_t)(x0 ^ x1 ^ a1 ^ a2 ^ a3);
        s[c * 4 + 1] = (uint8_t)(a0 ^ x1 ^ x2 ^ a2 ^ a3);
        s[c * 4 + 2] = (uint8_t)(a0 ^ a1 ^ x2 ^ x3 ^ a3);
        s[c * 4 + 3] = (uint8_t)(x0 ^ a0 ^ a1 ^ a2 ^ x3);
      }
      const uint8_t *rkp = rk + r * 16;
      for (int32_t i = 0; i < 16; i++) s[i] ^= rkp[i];
    } else {
      const uint8_t *rkp = rk + 224;
      for (int32_t i = 0; i < 16; i++) out[i] = (uint8_t)(t[i] ^ rkp[i]);
    }
  }
}

int32_t portable_hkdf_sha512_aes256_ctr_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t len,
    uint64_t ctrl_va, int32_t ikm_len, int32_t salt_len, int32_t info_len) {
  if (len < 0 || ikm_len < 0 || ikm_len > 64 || salt_len < 0 || salt_len > 64 ||
      info_len < 0 || info_len > 64) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (len > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)len)) != 0) return pf;
  if (len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;
  int32_t ctrl_len = ikm_len + salt_len + info_len;
  if (ctrl_len > 0 && (pf = kwfex_raw_preflight_read_span(ctrl_va, (uint64_t)(uint32_t)ctrl_len)) != 0) return pf;

  uint8_t ctrl[192];
  if (ctrl_len > 0) {
    int32_t rc = gva_read_bytes_checked(ctrl_va, ctrl, ctrl_len);
    if (rc != 0) return rc;
  }
  const uint8_t *ikm = ctrl;
  const uint8_t *salt = ctrl + ikm_len;
  const uint8_t *info = salt + salt_len;

  uint8_t prk[64], t1_in[65], okm[64];
  z3_hmac_sha512_priv(salt, salt_len, ikm, ikm_len, prk);
  for (int32_t i = 0; i < info_len; i++) t1_in[i] = info[i];
  t1_in[info_len] = 1u;
  z3_hmac_sha512_priv(prk, 64, t1_in, info_len + 1, okm);

  uint8_t sbox[256], rk[240], ctr[16], ks[16];
  aes_sbox_init(sbox);
  z3_aes256_key_expand(okm, sbox, rk);
  for (int32_t i = 0; i < 16; i++) ctr[i] = okm[32 + i];

  uint64_t s_cur = src_va, d_cur = dst_va, s_off = 0u, d_off = 0u;
  int32_t s_rem = 0, d_rem = 0, left = len;
  while (left > 0) {
    uint8_t buf[1024];
    int32_t chunk = left < 1024 ? left : 1024;
    int32_t got = 0;
    while (got < chunk) {
      if (s_rem <= 0) {
        int32_t ns = kwfex_raw_page_slice_read_span(s_cur, left - got, &s_off);
        if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
        s_rem = ns;
      }
      int32_t take = (chunk - got) < s_rem ? (chunk - got) : s_rem;
      kwfex_back_copy_b2p(buf + got, s_off, take);
      s_off += (uint64_t)(uint32_t)take;
      s_cur += (uint64_t)(uint32_t)take;
      s_rem -= take;
      got += take;
    }
    for (int32_t p = 0; p < chunk; p += 16) {
      z3_aes256_encrypt_block(rk, sbox, ctr, ks);
      for (int32_t c = 15; c >= 0; c--) { if (++ctr[c] != 0u) break; }
      int32_t n = (chunk - p) < 16 ? (chunk - p) : 16;
      for (int32_t k = 0; k < n; k++) buf[p + k] ^= ks[k];
    }
    int32_t put = 0;
    while (put < chunk) {
      if (d_rem <= 0) {
        int32_t nd = kwfex_raw_page_slice_write_span(d_cur, left - put, &d_off);
        if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
        d_rem = nd;
      }
      int32_t take = (chunk - put) < d_rem ? (chunk - put) : d_rem;
      kwfex_back_copy_p2b(d_off, buf + put, take);
      d_off += (uint64_t)(uint32_t)take;
      d_cur += (uint64_t)(uint32_t)take;
      d_rem -= take;
      put += take;
    }
    left -= chunk;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_DWT53_AES256GCM_HASHBATCH_LTO_CHECK:
 *   1. portable_dwt53_2d_v128_guestva:
 *        ISO 15444-1 JPEG 2000 2D reversible Le Gall 5/3 lifting wavelet
 *        (forward & exact lossless inverse, v128 i16x8 column pass).
 *   2. portable_pbkdf2_aes256_gcm_guestva:
 *        RFC 8018 PBKDF2-HMAC-SHA256 + AES-256-GCM (64 KiB AEAD, tamper=-8)
 *        reusing z3_hmac_sha256_priv, z3_aes256_*, z3_ghash_block, z3_gcm_*.
 *   3. portable_hash_batch3_guestva:
 *        Single-pass 64 KiB MurmurHash3_x64_128 + FNV-1a-64 + CRC32C batch.
 * ============================================================================ */
static int16_t z3_dwt_img[128 * 128];
static int16_t z3_dwt_tmp[128];
static int16_t z3_dwt_even[64];
static int16_t z3_dwt_odd[64];

static void z3_dwt53_1d(int16_t *line, int32_t n, int32_t inv) {
  int32_t half = n >> 1;
  if (!inv) {
    for (int32_t k = 0; k < half; k++) {
      z3_dwt_even[k] = line[k * 2];
      z3_dwt_odd[k] = line[k * 2 + 1];
    }
    for (int32_t k = 0; k < half; k++) {
      int32_t e0 = z3_dwt_even[k];
      int32_t e1 = z3_dwt_even[(k + 1 < half) ? (k + 1) : k];
      z3_dwt_odd[k] = (int16_t)((int32_t)z3_dwt_odd[k] - ((e0 + e1) >> 1));
    }
    for (int32_t k = 0; k < half; k++) {
      int32_t o0 = z3_dwt_odd[(k > 0) ? (k - 1) : 0];
      int32_t o1 = z3_dwt_odd[k];
      z3_dwt_even[k] = (int16_t)((int32_t)z3_dwt_even[k] + ((o0 + o1 + 2) >> 2));
    }
    for (int32_t k = 0; k < half; k++) {
      line[k] = z3_dwt_even[k];
      line[half + k] = z3_dwt_odd[k];
    }
  } else {
    for (int32_t k = 0; k < half; k++) {
      z3_dwt_even[k] = line[k];
      z3_dwt_odd[k] = line[half + k];
    }
    for (int32_t k = 0; k < half; k++) {
      int32_t o0 = z3_dwt_odd[(k > 0) ? (k - 1) : 0];
      int32_t o1 = z3_dwt_odd[k];
      z3_dwt_even[k] = (int16_t)((int32_t)z3_dwt_even[k] - ((o0 + o1 + 2) >> 2));
    }
    for (int32_t k = 0; k < half; k++) {
      int32_t e0 = z3_dwt_even[k];
      int32_t e1 = z3_dwt_even[(k + 1 < half) ? (k + 1) : k];
      z3_dwt_odd[k] = (int16_t)((int32_t)z3_dwt_odd[k] + ((e0 + e1) >> 1));
    }
    for (int32_t k = 0; k < half; k++) {
      line[k * 2] = z3_dwt_even[k];
      line[k * 2 + 1] = z3_dwt_odd[k];
    }
  }
}

static int16_t z3_dwt_ev2[64 * 128];
static int16_t z3_dwt_od2[64 * 128];

static void z3_dwt53_cols(int16_t *img, int32_t w, int32_t h, int32_t inv) {
  int32_t half = h >> 1;
  if (!inv) {
    for (int32_t r = 0; r < half; r++) {
      const int16_t *se = img + (r * 2) * w;
      const int16_t *so = img + (r * 2 + 1) * w;
      int16_t *de = z3_dwt_ev2 + r * w;
      int16_t *do_ = z3_dwt_od2 + r * w;
      for (int32_t c = 0; c < w; c++) { de[c] = se[c]; do_[c] = so[c]; }
    }
    for (int32_t r = 0; r < half; r++) {
      int32_t r1 = (r + 1 < half) ? (r + 1) : r;
      int16_t *do_ = z3_dwt_od2 + r * w;
      const int16_t *e0 = z3_dwt_ev2 + r * w;
      const int16_t *e1 = z3_dwt_ev2 + r1 * w;
      int32_t c = 0;
#ifdef __wasm_simd128__
      for (; c + 8 <= w; c += 8) {
        v128_t pred = wasm_i16x8_shr(wasm_i16x8_add(wasm_v128_load(e0 + c), wasm_v128_load(e1 + c)), 1);
        wasm_v128_store(do_ + c, wasm_i16x8_sub(wasm_v128_load(do_ + c), pred));
      }
#endif
      for (; c < w; c++) do_[c] = (int16_t)((int32_t)do_[c] - (((int32_t)e0[c] + (int32_t)e1[c]) >> 1));
    }
    for (int32_t r = 0; r < half; r++) {
      int32_t r0 = (r > 0) ? (r - 1) : 0;
      int16_t *de = z3_dwt_ev2 + r * w;
      const int16_t *o0 = z3_dwt_od2 + r0 * w;
      const int16_t *o1 = z3_dwt_od2 + r * w;
      int32_t c = 0;
#ifdef __wasm_simd128__
      const v128_t v2 = wasm_i16x8_splat(2);
      for (; c + 8 <= w; c += 8) {
        v128_t upd = wasm_i16x8_shr(wasm_i16x8_add(wasm_i16x8_add(wasm_v128_load(o0 + c), wasm_v128_load(o1 + c)), v2), 2);
        wasm_v128_store(de + c, wasm_i16x8_add(wasm_v128_load(de + c), upd));
      }
#endif
      for (; c < w; c++) de[c] = (int16_t)((int32_t)de[c] + (((int32_t)o0[c] + (int32_t)o1[c] + 2) >> 2));
    }
    for (int32_t r = 0; r < half; r++) {
      for (int32_t c = 0; c < w; c++) {
        img[r * w + c] = z3_dwt_ev2[r * w + c];
        img[(half + r) * w + c] = z3_dwt_od2[r * w + c];
      }
    }
  } else {
    for (int32_t r = 0; r < half; r++) {
      for (int32_t c = 0; c < w; c++) {
        z3_dwt_ev2[r * w + c] = img[r * w + c];
        z3_dwt_od2[r * w + c] = img[(half + r) * w + c];
      }
    }
    for (int32_t r = 0; r < half; r++) {
      int32_t r0 = (r > 0) ? (r - 1) : 0;
      int16_t *de = z3_dwt_ev2 + r * w;
      const int16_t *o0 = z3_dwt_od2 + r0 * w;
      const int16_t *o1 = z3_dwt_od2 + r * w;
      int32_t c = 0;
#ifdef __wasm_simd128__
      const v128_t v2 = wasm_i16x8_splat(2);
      for (; c + 8 <= w; c += 8) {
        v128_t upd = wasm_i16x8_shr(wasm_i16x8_add(wasm_i16x8_add(wasm_v128_load(o0 + c), wasm_v128_load(o1 + c)), v2), 2);
        wasm_v128_store(de + c, wasm_i16x8_sub(wasm_v128_load(de + c), upd));
      }
#endif
      for (; c < w; c++) de[c] = (int16_t)((int32_t)de[c] - (((int32_t)o0[c] + (int32_t)o1[c] + 2) >> 2));
    }
    for (int32_t r = 0; r < half; r++) {
      int32_t r1 = (r + 1 < half) ? (r + 1) : r;
      int16_t *do_ = z3_dwt_od2 + r * w;
      const int16_t *e0 = z3_dwt_ev2 + r * w;
      const int16_t *e1 = z3_dwt_ev2 + r1 * w;
      int32_t c = 0;
#ifdef __wasm_simd128__
      for (; c + 8 <= w; c += 8) {
        v128_t pred = wasm_i16x8_shr(wasm_i16x8_add(wasm_v128_load(e0 + c), wasm_v128_load(e1 + c)), 1);
        wasm_v128_store(do_ + c, wasm_i16x8_add(wasm_v128_load(do_ + c), pred));
      }
#endif
      for (; c < w; c++) do_[c] = (int16_t)((int32_t)do_[c] + (((int32_t)e0[c] + (int32_t)e1[c]) >> 1));
    }
    for (int32_t r = 0; r < half; r++) {
      for (int32_t c = 0; c < w; c++) {
        img[(r * 2) * w + c] = z3_dwt_ev2[r * w + c];
        img[(r * 2 + 1) * w + c] = z3_dwt_od2[r * w + c];
      }
    }
  }
}

int32_t portable_dwt53_2d_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height, int32_t inv) {
  if (width < 4 || height < 4 || width > 128 || height > 128 ||
      (width & 1) != 0 || (height & 1) != 0 || (inv != 0 && inv != 1)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t bytes = (uint32_t)width * (uint32_t)height * 2u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)bytes)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_dwt_img + pos, off, n);
    pos += n;
  }

  if (!inv) {
    for (int32_t r = 0; r < height; r++) {
      for (int32_t c = 0; c < width; c++) z3_dwt_tmp[c] = z3_dwt_img[r * width + c];
      z3_dwt53_1d(z3_dwt_tmp, width, 0);
      for (int32_t c = 0; c < width; c++) z3_dwt_img[r * width + c] = z3_dwt_tmp[c];
    }
    z3_dwt53_cols(z3_dwt_img, width, height, 0);
  } else {
    z3_dwt53_cols(z3_dwt_img, width, height, 1);
    for (int32_t r = 0; r < height; r++) {
      for (int32_t c = 0; c < width; c++) z3_dwt_tmp[c] = z3_dwt_img[r * width + c];
      z3_dwt53_1d(z3_dwt_tmp, width, 1);
      for (int32_t c = 0; c < width; c++) z3_dwt_img[r * width + c] = z3_dwt_tmp[c];
    }
  }

  pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_dwt_img + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- RFC 8018 PBKDF2-HMAC-SHA256 + AES-256-GCM (64 KiB AEAD, tamper=-8) --- */
int32_t portable_pbkdf2_aes256_gcm_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t msg_len,
    uint64_t ctrl_va, int32_t pwd_len, int32_t salt_len, int32_t aad_len,
    uint64_t tag16_va, uint32_t iters, int32_t is_decrypt) {
  if (msg_len < 0 || pwd_len < 0 || pwd_len > 64 || salt_len < 0 || salt_len > 64 ||
      aad_len < 0 || aad_len > 64 || iters == 0u || iters > 10000u ||
      (is_decrypt != 0 && is_decrypt != 1)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (msg_len > 0) {
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
  }
  int32_t ctrl_len = pwd_len + salt_len + 12 + aad_len;
  if ((pf = kwfex_raw_preflight_read_span(ctrl_va, (uint64_t)(uint32_t)ctrl_len)) != 0) return pf;
  pf = is_decrypt
    ? kwfex_raw_preflight_read_span(tag16_va, 16u)
    : kwfex_raw_preflight_write_span(tag16_va, 16u);
  if (pf != 0) return pf;

  /* Co-located ctrl read (1 hit): pwd || salt || iv12 || aad || (optional tag on decrypt) */
  kwfex_gva_surf2d_cache_t cc;
  uint64_t cmax = ctrl_va + (uint64_t)(uint32_t)ctrl_len;
  if (is_decrypt && tag16_va >= ctrl_va && tag16_va + 16u <= ctrl_va + 4096u) cmax = ctrl_va + 4096u;
  kwfex_gva_surf2d_cache_init(&cc, cmax);

  uint8_t ctrl[256];
  uint64_t coff = 0u;
  if (kwfex_gva_surf2d_cache_read(&cc, ctrl_va, ctrl_len, &coff) == ctrl_len) {
    kwfex_back_copy_b2p(ctrl, coff, ctrl_len);
  } else {
    int32_t rc = gva_read_bytes_checked(ctrl_va, ctrl, ctrl_len);
    if (rc != 0) return rc;
  }
  const uint8_t *pwd = ctrl;
  const uint8_t *salt = pwd + pwd_len;
  const uint8_t *iv = salt + salt_len;
  const uint8_t *aad = iv + 12;

  /* PBKDF2-HMAC-SHA256 (block 1 -> 32-byte AES-256 key) */
  uint8_t key[32], u[32], blk1[4] = { 0u, 0u, 0u, 1u };
  z3_hmac_sha256_priv(pwd, pwd_len, salt, salt_len, blk1, 4, u);
  for (int32_t i = 0; i < 32; i++) key[i] = u[i];
  for (uint32_t it = 1u; it < iters; it++) {
    uint8_t next[32];
    z3_hmac_sha256_priv(pwd, pwd_len, u, 32, 0, 0, next);
    for (int32_t i = 0; i < 32; i++) { u[i] = next[i]; key[i] ^= next[i]; }
  }

  uint8_t sbox[256], rk[240], zero[16] = {0}, hkey[16], j0[16], e_j0[16], y[16] = {0};
  aes_sbox_init(sbox);
  z3_aes256_key_expand(key, sbox, rk);
  z3_aes256_encrypt_block(rk, sbox, zero, hkey);
  for (int32_t i = 0; i < 12; i++) j0[i] = iv[i];
  j0[12] = 0u; j0[13] = 0u; j0[14] = 0u; j0[15] = 1u;
  z3_aes256_encrypt_block(rk, sbox, j0, e_j0);

  for (int32_t pos = 0; pos < aad_len; pos += 16) {
    uint8_t blk[16] = {0};
    int32_t take = (aad_len - pos < 16) ? (aad_len - pos) : 16;
    for (int32_t i = 0; i < take; i++) blk[i] = aad[pos + i];
    z3_ghash_block(y, blk, hkey);
  }

  uint64_t s_base = 0u, s_end = 0u, s_off = 0u;
  uint64_t d_base = 0u, d_end = 0u, d_off = 0u;
  if (msg_len > 0) {
    int32_t ns = kwfex_raw_page_slice_read_span(src_va, msg_len, &s_off);
    if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    s_base = src_va; s_end = src_va + (uint64_t)(uint32_t)ns;
  }

  if (is_decrypt) {
    for (int32_t pos = 0; pos < msg_len; pos += 16) {
      uint8_t blk[16] = {0};
      int32_t take = (msg_len - pos < 16) ? (msg_len - pos) : 16;
      uint64_t pva = src_va + (uint64_t)(uint32_t)pos;
      uint64_t sp = s_end - s_base;
      if (sp > 0u && (pva - s_base) <= sp && (uint64_t)(uint32_t)take <= sp - (pva - s_base)) {
        kwfex_back_copy_b2p(blk, s_off + (pva - s_base), take);
      } else {
        int32_t rc = gva_read_bytes_checked(pva, blk, take);
        if (rc != 0) return rc;
      }
      z3_ghash_block(y, blk, hkey);
    }
    z3_gcm_ghash_len(y, (uint64_t)(uint32_t)aad_len, (uint64_t)(uint32_t)msg_len, hkey);
    uint8_t exp_tag[16], diff = 0u;
    uint64_t to = 0u;
    if (kwfex_gva_surf2d_cache_read(&cc, tag16_va, 16, &to) == 16) {
      kwfex_back_copy_b2p(exp_tag, to, 16);
    } else {
      int32_t rc = gva_read_bytes_checked(tag16_va, exp_tag, 16);
      if (rc != 0) return rc;
    }
    for (int32_t i = 0; i < 16; i++) diff |= (uint8_t)((y[i] ^ e_j0[i]) ^ exp_tag[i]);
    if (diff != 0u) return -8;
  }

  if (msg_len > 0) {
    int32_t ask = msg_len + ((!is_decrypt && tag16_va == dst_va + (uint64_t)(uint32_t)msg_len) ? 16 : 0);
    int32_t nd = kwfex_raw_page_slice_write_span(dst_va, ask, &d_off);
    if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
    d_base = dst_va; d_end = dst_va + (uint64_t)(uint32_t)nd;
  }

  uint8_t ctr[16], ks[16];
  for (int32_t i = 0; i < 16; i++) ctr[i] = j0[i];
  for (int32_t pos = 0; pos < msg_len; pos += 16) {
    z3_gcm_inc32(ctr);
    z3_aes256_encrypt_block(rk, sbox, ctr, ks);
    uint8_t inb[16] = {0}, outb[16] = {0};
    int32_t take = (msg_len - pos < 16) ? (msg_len - pos) : 16;
    uint64_t pva_s = src_va + (uint64_t)(uint32_t)pos;
    uint64_t pva_d = dst_va + (uint64_t)(uint32_t)pos;
    uint64_t sp_s = s_end - s_base;
    if (sp_s > 0u && (pva_s - s_base) <= sp_s && (uint64_t)(uint32_t)take <= sp_s - (pva_s - s_base)) {
      kwfex_back_copy_b2p(inb, s_off + (pva_s - s_base), take);
    } else {
      int32_t rc = gva_read_bytes_checked(pva_s, inb, take);
      if (rc != 0) return rc;
    }
    for (int32_t i = 0; i < take; i++) outb[i] = (uint8_t)(inb[i] ^ ks[i]);
    if (!is_decrypt) z3_ghash_block(y, outb, hkey);
    uint64_t sp_d = d_end - d_base;
    if (sp_d > 0u && (pva_d - d_base) <= sp_d && (uint64_t)(uint32_t)take <= sp_d - (pva_d - d_base)) {
      kwfex_back_copy_p2b(d_off + (pva_d - d_base), outb, take);
    } else {
      int32_t rc = gva_write_bytes_checked(pva_d, outb, take);
      if (rc != 0) return rc;
    }
  }

  if (!is_decrypt) {
    z3_gcm_ghash_len(y, (uint64_t)(uint32_t)aad_len, (uint64_t)(uint32_t)msg_len, hkey);
    uint8_t tag[16];
    for (int32_t i = 0; i < 16; i++) tag[i] = (uint8_t)(y[i] ^ e_j0[i]);
    uint64_t sp_d = d_end - d_base;
    if (sp_d > 0u && (tag16_va - d_base) <= sp_d && 16u <= sp_d - (tag16_va - d_base)) {
      kwfex_back_copy_p2b(d_off + (tag16_va - d_base), tag, 16);
      return KWFEX_GVA_ST_OK;
    }
    return gva_write_bytes_checked(tag16_va, tag, 16);
  }
  return KWFEX_GVA_ST_OK;
}

/* --- Single-pass MurmurHash3_x64_128 + FNV-1a-64 + CRC32C batch checksummer --- */
static inline uint64_t z3_fmix64(uint64_t k) {
  k ^= k >> 33;
  k *= 0xff51afd7ed558ccdULL;
  k ^= k >> 33;
  k *= 0xc4ceb9fe1a85ec53ULL;
  k ^= k >> 33;
  return k;
}

int32_t portable_hash_batch3_guestva(uint64_t out32_va, uint64_t src_va, int32_t len, uint32_t seed) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out32_va, 32u);
  if (pf != 0) return pf;
  if (len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  crc32c_init_tables();
  const uint64_t c1 = 0x87c37b91114253d5ULL;
  const uint64_t c2 = 0x4cf5ad432745937fULL;
  uint64_t h1 = (uint64_t)seed, h2 = (uint64_t)seed;
  uint64_t fnv = 0xcbf29ce484222325ULL;
  uint32_t crc = 0xffffffffu;

  uint8_t tail[16];
  int32_t tpos = 0;
  uint64_t cur = src_va;
  int32_t rem = len;

  while (rem > 0) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    /* Update FNV-1a-64 + CRC32C over the span */
    for (int32_t i = 0; i < n; i++) {
      uint32_t b = kwfex_back_load_u8(off + (uint64_t)(uint32_t)i);
      fnv = (fnv ^ (uint64_t)b) * 0x100000001b3ULL;
      crc = (crc >> 8) ^ g_crc32c_tbl[0][(crc ^ b) & 0xffu];
    }
    /* Update MurmurHash3_x64_128 in 16-byte blocks */
    int32_t p = 0;
    if (tpos > 0) {
      int32_t need = 16 - tpos;
      int32_t take = n < need ? n : need;
      kwfex_back_copy_b2p(tail + tpos, off, take);
      tpos += take;
      p += take;
      if (tpos == 16) {
        uint64_t k1 = load_le64_u8(tail);
        uint64_t k2 = load_le64_u8(tail + 8);
        k1 *= c1; k1 = z3_rotl64_k(k1, 31u); k1 *= c2; h1 ^= k1;
        h1 = z3_rotl64_k(h1, 27u); h1 += h2; h1 = h1 * 5u + 0x52dce729ULL;
        k2 *= c2; k2 = z3_rotl64_k(k2, 33u); k2 *= c1; h2 ^= k2;
        h2 = z3_rotl64_k(h2, 31u); h2 += h1; h2 = h2 * 5u + 0x38495ab5ULL;
        tpos = 0;
      }
    }
    while (p + 16 <= n) {
      uint64_t bo = off + (uint64_t)(uint32_t)p;
      uint64_t k1 = kwfex_back_load_u64(bo);
      uint64_t k2 = kwfex_back_load_u64(bo + 8u);
      k1 *= c1; k1 = z3_rotl64_k(k1, 31u); k1 *= c2; h1 ^= k1;
      h1 = z3_rotl64_k(h1, 27u); h1 += h2; h1 = h1 * 5u + 0x52dce729ULL;
      k2 *= c2; k2 = z3_rotl64_k(k2, 33u); k2 *= c1; h2 ^= k2;
      h2 = z3_rotl64_k(h2, 31u); h2 += h1; h2 = h2 * 5u + 0x38495ab5ULL;
      p += 16;
    }
    if (p < n) {
      int32_t left = n - p;
      kwfex_back_copy_b2p(tail, off + (uint64_t)(uint32_t)p, left);
      tpos = left;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  uint64_t k1 = 0u, k2 = 0u;
  switch (tpos) {
    case 15: k2 ^= ((uint64_t)tail[14]) << 48; /* fallthrough */
    case 14: k2 ^= ((uint64_t)tail[13]) << 40; /* fallthrough */
    case 13: k2 ^= ((uint64_t)tail[12]) << 32; /* fallthrough */
    case 12: k2 ^= ((uint64_t)tail[11]) << 24; /* fallthrough */
    case 11: k2 ^= ((uint64_t)tail[10]) << 16; /* fallthrough */
    case 10: k2 ^= ((uint64_t)tail[9])  << 8;  /* fallthrough */
    case 9:  k2 ^= ((uint64_t)tail[8]);
             k2 *= c2; k2 = z3_rotl64_k(k2, 33u); k2 *= c1; h2 ^= k2; /* fallthrough */
    case 8:  k1 ^= ((uint64_t)tail[7]) << 56; /* fallthrough */
    case 7:  k1 ^= ((uint64_t)tail[6]) << 48; /* fallthrough */
    case 6:  k1 ^= ((uint64_t)tail[5]) << 40; /* fallthrough */
    case 5:  k1 ^= ((uint64_t)tail[4]) << 32; /* fallthrough */
    case 4:  k1 ^= ((uint64_t)tail[3]) << 24; /* fallthrough */
    case 3:  k1 ^= ((uint64_t)tail[2]) << 16; /* fallthrough */
    case 2:  k1 ^= ((uint64_t)tail[1]) << 8;  /* fallthrough */
    case 1:  k1 ^= ((uint64_t)tail[0]);
             k1 *= c1; k1 = z3_rotl64_k(k1, 31u); k1 *= c2; h1 ^= k1; /* fallthrough */
    default: break;
  }
  h1 ^= (uint64_t)(uint32_t)len;
  h2 ^= (uint64_t)(uint32_t)len;
  h1 += h2; h2 += h1;
  h1 = z3_fmix64(h1); h2 = z3_fmix64(h2);
  h1 += h2; h2 += h1;

  uint8_t out[32];
  put_le64_u8(out + 0, h1);
  put_le64_u8(out + 8, h2);
  put_le64_u8(out + 16, fnv);
  put_le32_u8(out + 24, ~crc);
  put_le32_u8(out + 28, 0u);
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(out32_va, 32, &od) == 32) {
    kwfex_back_copy_p2b(od, out, 32);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out32_va, out, 32);
}

/* ============================================================================
 * Z3_VP9SUBPEL_SCRYPT_COLDEC_LTO_CHECK:
 *   1. portable_vp9_subpel8_v128_guestva:
 *        VP9/AV1 8-tap EIGHTTAP_REGULAR separable subpixel MC interpolation
 *        filter (16 phases, i32x4/v128 SIMD, zero extract/replace_lane).
 *   2. portable_scrypt_guestva:
 *        RFC 7914 scrypt (N=64, r=8, p=1) with Salsa20/8, BlockMix, ROMix over
 *        64 KiB GuestVA scratchpad V, and PBKDF2-HMAC-SHA256 (vs node:crypto).
 *   3. portable_coldec_delta_zigzag_v128_guestva:
 *        Hybrid varint (LEB128) + bit-packed Delta-ZigZag columnar decoder
 *        (<= 16,384 i32 rows = 64 KiB) with branchless v128 i32x4 prefix sum.
 * ============================================================================ */

/* Official VP9 EIGHTTAP_REGULAR 16-phase 8-tap filter (each row sums to 128). */
static const int16_t z3_vp9_subpel_reg[16][8] = {
  {  0,  0,   0, 128,   0,   0,  0,  0 },
  {  0,  1,  -5, 126,   8,  -3,  1,  0 },
  { -1,  3, -10, 122,  18,  -6,  2,  0 },
  { -1,  4, -13, 118,  27,  -9,  3, -1 },
  { -1,  4, -16, 112,  37, -11,  4, -1 },
  { -1,  5, -18, 105,  48, -14,  4, -1 },
  { -1,  5, -19,  97,  58, -16,  5, -1 },
  { -1,  5, -20,  89,  69, -18,  5, -1 },
  { -1,  5, -20,  80,  80, -20,  5, -1 },
  { -1,  5, -18,  69,  89, -20,  5, -1 },
  { -1,  5, -16,  58,  97, -19,  5, -1 },
  { -1,  4, -14,  48, 105, -18,  5, -1 },
  { -1,  4, -11,  37, 112, -16,  4, -1 },
  { -1,  3,  -9,  27, 118, -13,  4, -1 },
  {  0,  2,  -6,  18, 122, -10,  3, -1 },
  {  0,  1,  -3,   8, 126,  -5,  1,  0 },
};
static uint8_t z3_vp9_buf[128 * 128];
static uint8_t z3_vp9_tmp[128 * 128];
static uint8_t z3_vp9_row[128 + 8];

static inline uint8_t z3_clip_u8(int32_t v) {
  return (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v));
}

int32_t portable_vp9_subpel8_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height,
    int32_t frac_x, int32_t frac_y) {
  if (width < 8 || height < 8 || width > 128 || height > 128 ||
      frac_x < 0 || frac_x > 15 || frac_y < 0 || frac_y > 15) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t bytes = (uint32_t)width * (uint32_t)height;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)bytes)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_vp9_buf + pos, off, n);
    pos += n;
  }

  /* Horizontal 8-tap FIR pass (z3_vp9_buf -> z3_vp9_tmp) */
  const int16_t *fx = z3_vp9_subpel_reg[frac_x];
  for (int32_t y = 0; y < height; y++) {
    const uint8_t *sr = z3_vp9_buf + y * width;
    uint8_t *dr = z3_vp9_tmp + y * width;
    if (frac_x == 0) {
      for (int32_t x = 0; x < width; x++) dr[x] = sr[x];
      continue;
    }
    z3_vp9_row[0] = sr[0]; z3_vp9_row[1] = sr[0]; z3_vp9_row[2] = sr[0];
    for (int32_t x = 0; x < width; x++) z3_vp9_row[3 + x] = sr[x];
    uint8_t last = sr[width - 1];
    z3_vp9_row[3 + width] = last; z3_vp9_row[4 + width] = last;
    z3_vp9_row[5 + width] = last; z3_vp9_row[6 + width] = last;
    z3_vp9_row[7 + width] = last;

    int32_t x = 0;
#ifdef __wasm_simd128__
    const v128_t v64 = wasm_i32x4_splat(64);
    for (; x + 8 <= width; x += 8) {
      v128_t slo = v64, shi = v64;
      for (int32_t k = 0; k < 8; k++) {
        v128_t p8 = wasm_u16x8_load8x8(z3_vp9_row + x + k);
        v128_t tk = wasm_i32x4_splat((int32_t)fx[k]);
        slo = wasm_i32x4_add(slo, wasm_i32x4_mul(wasm_i32x4_extend_low_i16x8(p8), tk));
        shi = wasm_i32x4_add(shi, wasm_i32x4_mul(wasm_i32x4_extend_high_i16x8(p8), tk));
      }
      v128_t v16 = wasm_i16x8_narrow_i32x4(wasm_i32x4_shr(slo, 7), wasm_i32x4_shr(shi, 7));
      v128_t v8 = wasm_u8x16_narrow_i16x8(v16, v16);
      wasm_v128_store64_lane((void *)(dr + x), v8, 0);
    }
#endif
    for (; x < width; x++) {
      int32_t s = 64;
      for (int32_t k = 0; k < 8; k++) s += (int32_t)z3_vp9_row[x + k] * (int32_t)fx[k];
      dr[x] = z3_clip_u8(s >> 7);
    }
  }

  /* Vertical 8-tap FIR pass (z3_vp9_tmp -> z3_vp9_buf) */
  const int16_t *fy = z3_vp9_subpel_reg[frac_y];
  for (int32_t y = 0; y < height; y++) {
    uint8_t *dr = z3_vp9_buf + y * width;
    if (frac_y == 0) {
      const uint8_t *sr = z3_vp9_tmp + y * width;
      for (int32_t x = 0; x < width; x++) dr[x] = sr[x];
      continue;
    }
    const uint8_t *rp[8];
    for (int32_t k = 0; k < 8; k++) {
      int32_t sy = y + k - 3;
      if (sy < 0) sy = 0;
      else if (sy >= height) sy = height - 1;
      rp[k] = z3_vp9_tmp + sy * width;
    }
    int32_t x = 0;
#ifdef __wasm_simd128__
    const v128_t v64 = wasm_i32x4_splat(64);
    for (; x + 8 <= width; x += 8) {
      v128_t slo = v64, shi = v64;
      for (int32_t k = 0; k < 8; k++) {
        v128_t p8 = wasm_u16x8_load8x8(rp[k] + x);
        v128_t tk = wasm_i32x4_splat((int32_t)fy[k]);
        slo = wasm_i32x4_add(slo, wasm_i32x4_mul(wasm_i32x4_extend_low_i16x8(p8), tk));
        shi = wasm_i32x4_add(shi, wasm_i32x4_mul(wasm_i32x4_extend_high_i16x8(p8), tk));
      }
      v128_t v16 = wasm_i16x8_narrow_i32x4(wasm_i32x4_shr(slo, 7), wasm_i32x4_shr(shi, 7));
      v128_t v8 = wasm_u8x16_narrow_i16x8(v16, v16);
      wasm_v128_store64_lane((void *)(dr + x), v8, 0);
    }
#endif
    for (; x < width; x++) {
      int32_t s = 64;
      for (int32_t k = 0; k < 8; k++) s += (int32_t)rp[k][x] * (int32_t)fy[k];
      dr[x] = z3_clip_u8(s >> 7);
    }
  }

  pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_vp9_buf + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- RFC 7914 scrypt (N=64, r=8, p=1, 64 KiB GuestVA scratchpad V) --- */
static uint8_t z3_scrypt_blk[1024];
static uint8_t z3_scrypt_vj[1024];
static uint32_t z3_scrypt_y[256];

static void z3_salsa20_8_words(uint32_t b[16]) {
  uint32_t x[16];
  for (int32_t i = 0; i < 16; i++) x[i] = b[i];
  for (int32_t r = 0; r < 4; r++) {
    /* Column round */
    x[4]  ^= z3_rotl32(x[0]  + x[12], 7);
    x[8]  ^= z3_rotl32(x[4]  + x[0],  9);
    x[12] ^= z3_rotl32(x[8]  + x[4],  13);
    x[0]  ^= z3_rotl32(x[12] + x[8],  18);

    x[9]  ^= z3_rotl32(x[5]  + x[1],  7);
    x[13] ^= z3_rotl32(x[9]  + x[5],  9);
    x[1]  ^= z3_rotl32(x[13] + x[9],  13);
    x[5]  ^= z3_rotl32(x[1]  + x[13], 18);

    x[14] ^= z3_rotl32(x[10] + x[6],  7);
    x[2]  ^= z3_rotl32(x[14] + x[10], 9);
    x[6]  ^= z3_rotl32(x[2]  + x[14], 13);
    x[10] ^= z3_rotl32(x[6]  + x[2],  18);

    x[3]  ^= z3_rotl32(x[15] + x[11], 7);
    x[7]  ^= z3_rotl32(x[3]  + x[15], 9);
    x[11] ^= z3_rotl32(x[7]  + x[3],  13);
    x[15] ^= z3_rotl32(x[11] + x[7],  18);

    /* Row round */
    x[1]  ^= z3_rotl32(x[0]  + x[3],  7);
    x[2]  ^= z3_rotl32(x[1]  + x[0],  9);
    x[3]  ^= z3_rotl32(x[2]  + x[1],  13);
    x[0]  ^= z3_rotl32(x[3]  + x[2],  18);

    x[6]  ^= z3_rotl32(x[5]  + x[4],  7);
    x[7]  ^= z3_rotl32(x[6]  + x[5],  9);
    x[4]  ^= z3_rotl32(x[7]  + x[6],  13);
    x[5]  ^= z3_rotl32(x[4]  + x[7],  18);

    x[11] ^= z3_rotl32(x[10] + x[9],  7);
    x[8]  ^= z3_rotl32(x[11] + x[10], 9);
    x[9]  ^= z3_rotl32(x[8]  + x[11], 13);
    x[10] ^= z3_rotl32(x[9]  + x[8],  18);

    x[12] ^= z3_rotl32(x[15] + x[14], 7);
    x[13] ^= z3_rotl32(x[12] + x[15], 9);
    x[14] ^= z3_rotl32(x[13] + x[12], 13);
    x[15] ^= z3_rotl32(x[14] + x[13], 18);
  }
  for (int32_t i = 0; i < 16; i++) b[i] += x[i];
}

static void z3_scrypt_blockmix_r8(uint8_t b[1024]) {
  uint32_t x[16];
  for (int32_t w = 0; w < 16; w++) x[w] = load_le32_u8(b + 15 * 64 + w * 4);
  for (int32_t i = 0; i < 16; i++) {
    for (int32_t w = 0; w < 16; w++) x[w] ^= load_le32_u8(b + i * 64 + w * 4);
    z3_salsa20_8_words(x);
    int32_t slot = (i & 1) ? (8 + (i >> 1)) : (i >> 1);
    for (int32_t w = 0; w < 16; w++) z3_scrypt_y[slot * 16 + w] = x[w];
  }
  for (int32_t w = 0; w < 256; w++) put_le32_u8(b + w * 4, z3_scrypt_y[w]);
}

int32_t portable_scrypt_guestva(
    uint64_t dk_va, int32_t dk_len, uint64_t scratch_va,
    uint64_t ctrl_va, int32_t pwd_len, int32_t salt_len) {
  if (dk_len <= 0 || dk_len > 128 || pwd_len < 0 || pwd_len > 128 ||
      salt_len < 0 || salt_len > 128) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dk_va, (uint64_t)(uint32_t)dk_len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_write_span(scratch_va, 65536u)) != 0) return pf;
  int32_t ctrl_len = pwd_len + salt_len;
  if (ctrl_len > 0 && (pf = kwfex_raw_preflight_read_span(ctrl_va, (uint64_t)(uint32_t)ctrl_len)) != 0) {
    return pf;
  }

  uint8_t ctrl[256];
  if (ctrl_len > 0) {
    uint64_t coff = 0u;
    if (kwfex_raw_page_slice_read_span(ctrl_va, ctrl_len, &coff) == ctrl_len) {
      kwfex_back_copy_b2p(ctrl, coff, ctrl_len);
    } else {
      int32_t rc = gva_read_bytes_checked(ctrl_va, ctrl, ctrl_len);
      if (rc != 0) return rc;
    }
  }
  const uint8_t *pwd = ctrl;
  const uint8_t *salt = ctrl + pwd_len;

  /* 1. B = PBKDF2-HMAC-SHA256(pwd, salt, 1, 1024) */
  for (uint32_t bi = 1u; bi <= 32u; bi++) {
    uint8_t be[4] = {
      (uint8_t)(bi >> 24), (uint8_t)(bi >> 16), (uint8_t)(bi >> 8), (uint8_t)bi
    };
    z3_hmac_sha256_priv(pwd, pwd_len, salt, salt_len, be, 4, z3_scrypt_blk + (bi - 1u) * 32u);
  }

  /* 2. ROMix fill phase over 64 KiB GuestVA scratchpad V[0..63] */
  uint64_t w_off = 0u;
  int32_t wn = kwfex_raw_page_slice_write_span(scratch_va, 65536, &w_off);
  for (int32_t i = 0; i < 64; i++) {
    uint64_t off_b = (uint64_t)(uint32_t)(i * 1024);
    if (wn == 65536) {
      kwfex_back_copy_p2b(w_off + off_b, z3_scrypt_blk, 1024);
    } else {
      int32_t rc = gva_write_bytes_checked(scratch_va + off_b, z3_scrypt_blk, 1024);
      if (rc != 0) return rc;
    }
    z3_scrypt_blockmix_r8(z3_scrypt_blk);
  }

  /* 3. ROMix random-access lookup phase over 64 KiB GuestVA scratchpad V[j] */
  uint64_t r_off = 0u;
  int32_t rn = kwfex_raw_page_slice_read_span(scratch_va, 65536, &r_off);
  for (int32_t i = 0; i < 64; i++) {
    uint32_t j = load_le32_u8(z3_scrypt_blk + 15 * 64) & 63u;
    uint64_t off_b = (uint64_t)(j * 1024u);
    if (rn == 65536) {
      kwfex_back_copy_b2p(z3_scrypt_vj, r_off + off_b, 1024);
    } else {
      int32_t rc = gva_read_bytes_checked(scratch_va + off_b, z3_scrypt_vj, 1024);
      if (rc != 0) return rc;
    }
    for (int32_t k = 0; k < 1024; k++) z3_scrypt_blk[k] ^= z3_scrypt_vj[k];
    z3_scrypt_blockmix_r8(z3_scrypt_blk);
  }

  /* 4. dk = PBKDF2-HMAC-SHA256(pwd, B, 1, dk_len) */
  uint8_t dk[128];
  int32_t out_pos = 0;
  for (uint32_t bi = 1u; out_pos < dk_len; bi++) {
    uint8_t be[4] = {
      (uint8_t)(bi >> 24), (uint8_t)(bi >> 16), (uint8_t)(bi >> 8), (uint8_t)bi
    };
    uint8_t tmp[32];
    z3_hmac_sha256_priv(pwd, pwd_len, z3_scrypt_blk, 1024, be, 4, tmp);
    int32_t take = (dk_len - out_pos < 32) ? (dk_len - out_pos) : 32;
    for (int32_t k = 0; k < take; k++) dk[out_pos + k] = tmp[k];
    out_pos += take;
  }

  uint64_t doff = 0u;
  if (kwfex_raw_page_slice_write_span(dk_va, dk_len, &doff) == dk_len) {
    kwfex_back_copy_p2b(doff, dk, dk_len);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(dk_va, dk, dk_len);
}

/* --- Hybrid Varint (LEB128) + Bit-Packed Delta-ZigZag + v128 Prefix-Sum --- */
static uint8_t z3_coldec_in[81920];
static int32_t z3_coldec_buf[16384];

static inline int32_t z3_zigzag_dec32(uint32_t u) {
  return (int32_t)((u >> 1) ^ (0u - (u & 1u)));
}

int32_t portable_coldec_delta_zigzag_v128_guestva(
    uint64_t dst_va, int32_t count, uint64_t src_va, int32_t src_len) {
  if (count < 0 || count > 16384 || src_len < 0 || src_len > 81920) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint32_t dst_bytes = (uint32_t)count * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_coldec_in + rpos, off, n);
    rpos += n;
  }

  int32_t sp = 0, out_n = 0;
  while (out_n < count) {
    if (sp >= src_len) return -KWFEX_GVA_ST_OVERFLOW;
    uint32_t bw = z3_coldec_in[sp++];
    int32_t cnt = (count - out_n < 16) ? (count - out_n) : 16;
    if (bw == 0u) {
      for (int32_t k = 0; k < cnt; k++) {
        uint32_t u = 0u, shift = 0u;
        int32_t done = 0;
        for (int32_t b = 0; b < 5; b++) {
          if (sp >= src_len) return -KWFEX_GVA_ST_OVERFLOW;
          uint32_t byte = z3_coldec_in[sp++];
          if (b == 4 && (byte & 0xf0u) != 0u) return -KWFEX_GVA_ST_OVERFLOW;
          u |= (byte & 0x7fu) << shift;
          if ((byte & 0x80u) == 0u) { done = 1; break; }
          shift += 7u;
        }
        if (!done) return -KWFEX_GVA_ST_OVERFLOW;
        z3_coldec_buf[out_n++] = z3_zigzag_dec32(u);
      }
    } else if (bw <= 32u) {
      uint32_t mask = (bw == 32u) ? 0xffffffffu : ((1u << bw) - 1u);
      uint64_t bitbuf = 0u;
      uint32_t bits = 0u;
      for (int32_t k = 0; k < cnt; k++) {
        while (bits < bw) {
          if (sp >= src_len) return -KWFEX_GVA_ST_OVERFLOW;
          bitbuf |= ((uint64_t)z3_coldec_in[sp++]) << bits;
          bits += 8u;
        }
        uint32_t u = (uint32_t)bitbuf & mask;
        bitbuf >>= bw;
        bits -= bw;
        z3_coldec_buf[out_n++] = z3_zigzag_dec32(u);
      }
    } else {
      return -KWFEX_GVA_ST_OVERFLOW;
    }
  }

  /* Branchless Hillis-Steele v128 i32x4 inclusive prefix sum */
  int32_t i = 0;
#ifdef __wasm_simd128__
  v128_t carry = wasm_i32x4_splat(0);
  const v128_t zero = wasm_i32x4_splat(0);
  for (; i + 4 <= count; i += 4) {
    v128_t x = wasm_v128_load(z3_coldec_buf + i);
    x = wasm_i32x4_add(x, wasm_i32x4_shuffle(zero, x, 0, 4, 5, 6));
    x = wasm_i32x4_add(x, wasm_i32x4_shuffle(zero, x, 0, 0, 4, 5));
    x = wasm_i32x4_add(x, carry);
    wasm_v128_store(z3_coldec_buf + i, x);
    carry = wasm_i32x4_shuffle(x, x, 3, 3, 3, 3);
  }
#endif
  int32_t acc = (i > 0) ? z3_coldec_buf[i - 1] : 0;
  for (; i < count; i++) {
    acc = (int32_t)((uint32_t)acc + (uint32_t)z3_coldec_buf[i]);
    z3_coldec_buf[i] = acc;
  }

  int32_t wpos = 0;
  while (wpos < (int32_t)dst_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, (int32_t)dst_bytes - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_coldec_buf + wpos, n);
    wpos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_JSONSCAN_X25519_HEVC4X4_LTO_CHECK:
 *   1. portable_x25519_batch_guestva:
 *        Batched RFC 7748 X25519 across multi-page GuestVA (<= 160 x 32 B =
 *        5120 B), reusing z3_x25519_scalarmult_priv.
 *   2. portable_simdjson_index_v128_guestva:
 *        simdjson Stage-1 UTF-8 validator + structural token byte-offset
 *        indexer ({ } [ ] : , outside strings) using wasm_i8x16_bitmask.
 *   3. portable_hevc_idst4_idct8_v128_guestva:
 *        ITU-T H.265 §8.6.4 4x4 DST-VII (mode=0) + 8x8 DCT-II (mode=1)
 *        integer inverse transforms (128x128 i16, v128 i32x4 SIMD).
 * ============================================================================ */

static uint8_t z3_xb_sc[160 * 32];
static uint8_t z3_xb_pt[160 * 32];
static uint8_t z3_xb_out[160 * 32];

int32_t portable_x25519_batch_guestva(
    uint64_t out_va, uint64_t scalars_va, uint64_t points_va, int32_t count) {
  if (count < 0 || count > 160) return -KWFEX_GVA_ST_OVERFLOW;
  if (count == 0) return KWFEX_GVA_ST_OK;
  uint32_t bytes = (uint32_t)count * 32u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(out_va, (uint64_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(scalars_va, (uint64_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(points_va, (uint64_t)bytes)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(scalars_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_xb_sc + pos, off, n);
    pos += n;
  }
  pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(points_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_xb_pt + pos, off, n);
    pos += n;
  }

  for (int32_t i = 0; i < count; i++) {
    z3_x25519_scalarmult_priv(z3_xb_out + i * 32, z3_xb_sc + i * 32, z3_xb_pt + i * 32);
  }

  pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(out_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_xb_out + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- simdjson Stage-1 UTF-8 validator + structural byte-offset indexer --- */
static uint8_t z3_js_in[65536];
static uint32_t z3_js_offs[32768];

static int32_t z3_validate_utf8_rfc3629(const uint8_t *s, int32_t len) {
  int32_t i = 0;
  while (i < len) {
#ifdef __wasm_simd128__
    while (i + 16 <= len && wasm_i8x16_bitmask(wasm_v128_load(s + i)) == 0) i += 16;
    if (i >= len) break;
#endif
    uint32_t b0 = s[i];
    if (b0 < 0x80u) { i++; continue; }
    if (b0 >= 0xc2u && b0 <= 0xdfu) {
      if (i + 1 >= len || (s[i + 1] & 0xc0u) != 0x80u) return -1;
      i += 2;
    } else if (b0 >= 0xe0u && b0 <= 0xefu) {
      if (i + 2 >= len) return -1;
      uint32_t b1 = s[i + 1], b2 = s[i + 2];
      if ((b1 & 0xc0u) != 0x80u || (b2 & 0xc0u) != 0x80u) return -1;
      if (b0 == 0xe0u && b1 < 0xa0u) return -1;
      if (b0 == 0xedu && b1 > 0x9fu) return -1;
      i += 3;
    } else if (b0 >= 0xf0u && b0 <= 0xf4u) {
      if (i + 3 >= len) return -1;
      uint32_t b1 = s[i + 1], b2 = s[i + 2], b3 = s[i + 3];
      if ((b1 & 0xc0u) != 0x80u || (b2 & 0xc0u) != 0x80u || (b3 & 0xc0u) != 0x80u) return -1;
      if (b0 == 0xf0u && b1 < 0x90u) return -1;
      if (b0 == 0xf4u && b1 > 0x8fu) return -1;
      i += 4;
    } else {
      return -1;
    }
  }
  return 0;
}

int32_t portable_simdjson_index_v128_guestva(
    uint64_t out_offsets_va, int32_t max_offsets,
    uint64_t src_va, int32_t len, uint64_t out_count_va) {
  if (len < 0 || len > 65536 || max_offsets < 0 || max_offsets > 32768) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (max_offsets > 0 && (pf = kwfex_raw_preflight_write_span(out_offsets_va, (uint64_t)(uint32_t)max_offsets * 4u)) != 0) {
    return pf;
  }
  if ((pf = kwfex_raw_preflight_write_span(out_count_va, 4u)) != 0) return pf;
  if (len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_js_in + rpos, off, n);
    rpos += n;
  }

  if (z3_validate_utf8_rfc3629(z3_js_in, len) != 0) return -KWFEX_GVA_ST_PROT;

  int32_t tok_count = 0;
  int32_t in_string = 0, escaped = 0;
  int32_t pos = 0;
#ifdef __wasm_simd128__
  const v128_t v_qt = wasm_i8x16_splat('"');
  const v128_t v_bs = wasm_i8x16_splat('\\');
  const v128_t v_20 = wasm_i8x16_splat(0x20);
  const v128_t v_lb = wasm_i8x16_splat('{');
  const v128_t v_rb = wasm_i8x16_splat('}');
  const v128_t v_lk = wasm_i8x16_splat('[');
  const v128_t v_rk = wasm_i8x16_splat(']');
  const v128_t v_cl = wasm_i8x16_splat(':');
  const v128_t v_cm = wasm_i8x16_splat(',');
  for (; pos + 16 <= len; pos += 16) {
    v128_t v = wasm_v128_load(z3_js_in + pos);
    uint32_t qm = (uint32_t)wasm_i8x16_bitmask(wasm_i8x16_eq(v, v_qt));
    uint32_t bm = (uint32_t)wasm_i8x16_bitmask(wasm_i8x16_eq(v, v_bs));
    uint32_t cm = (uint32_t)wasm_i8x16_bitmask(wasm_u8x16_lt(v, v_20));
    v128_t st = wasm_v128_or(
        wasm_v128_or(wasm_i8x16_eq(v, v_lb), wasm_i8x16_eq(v, v_rb)),
        wasm_v128_or(wasm_v128_or(wasm_i8x16_eq(v, v_lk), wasm_i8x16_eq(v, v_rk)),
                     wasm_v128_or(wasm_i8x16_eq(v, v_cl), wasm_i8x16_eq(v, v_cm))));
    uint32_t sm = (uint32_t)wasm_i8x16_bitmask(st);
    if (!in_string && !escaped && qm == 0u && bm == 0u) {
      while (sm != 0u) {
        int32_t bit = __builtin_ctz(sm);
        if (tok_count >= max_offsets) return -KWFEX_GVA_ST_OVERFLOW;
        z3_js_offs[tok_count++] = (uint32_t)(pos + bit);
        sm &= sm - 1u;
      }
      continue;
    }
    if (in_string && !escaped && qm == 0u && bm == 0u) {
      if (cm != 0u) return -KWFEX_GVA_ST_PROT;
      continue;
    }
    for (int32_t bit = 0; bit < 16; bit++) {
      uint32_t b = z3_js_in[pos + bit];
      if (in_string) {
        if (b < 0x20u) return -KWFEX_GVA_ST_PROT;
        if (escaped) escaped = 0;
        else if (b == '\\') escaped = 1;
        else if (b == '"') in_string = 0;
      } else {
        if (b == '"') in_string = 1;
        else if ((sm >> bit) & 1u) {
          if (tok_count >= max_offsets) return -KWFEX_GVA_ST_OVERFLOW;
          z3_js_offs[tok_count++] = (uint32_t)(pos + bit);
        }
      }
    }
  }
#endif
  for (; pos < len; pos++) {
    uint32_t b = z3_js_in[pos];
    if (in_string) {
      if (b < 0x20u) return -KWFEX_GVA_ST_PROT;
      if (escaped) escaped = 0;
      else if (b == '\\') escaped = 1;
      else if (b == '"') in_string = 0;
    } else {
      if (b == '"') in_string = 1;
      else if (b == '{' || b == '}' || b == '[' || b == ']' || b == ':' || b == ',') {
        if (tok_count >= max_offsets) return -KWFEX_GVA_ST_OVERFLOW;
        z3_js_offs[tok_count++] = (uint32_t)pos;
      }
    }
  }
  if (in_string) return -KWFEX_GVA_ST_PROT;

  int32_t out_bytes = tok_count * 4;
  int32_t wpos = 0;
  while (wpos < out_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(out_offsets_va + (uint64_t)(uint32_t)wpos, out_bytes - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_js_offs + wpos, n);
    wpos += n;
  }
  uint8_t cnt4[4];
  put_le32_u8(cnt4, (uint32_t)tok_count);
  uint64_t coff = 0u;
  if (kwfex_raw_page_slice_write_span(out_count_va, 4, &coff) == 4) {
    kwfex_back_copy_p2b(coff, cnt4, 4);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out_count_va, cnt4, 4);
}

/* --- ITU-T H.265 §8.6.4 4x4 DST-VII + 8x8 DCT-II integer inverse transform --- */
static const int32_t z3_hevc_t4[4][4] = {
  { 29,  55,  74,  84 },
  { 74,  74,   0, -74 },
  { 84, -29, -74,  55 },
  { 55, -84,  74, -29 },
};
static const int32_t z3_hevc_t8[8][8] = {
  { 64,  64,  64,  64,  64,  64,  64,  64 },
  { 89,  75,  50,  18, -18, -50, -75, -89 },
  { 83,  36, -36, -83, -83, -36,  36,  83 },
  { 75, -18, -89, -50,  50,  89,  18, -75 },
  { 64, -64, -64,  64,  64, -64, -64,  64 },
  { 50, -89,  18,  75, -75, -18,  89, -50 },
  { 36, -83,  83, -36, -36,  83, -83,  36 },
  { 18, -50,  75, -89,  89, -75,  50, -18 },
};
static int16_t z3_hevc_buf[128 * 128];
static int16_t z3_hevc_out[128 * 128];

#ifndef __wasm_simd128__
static inline int16_t z3_clip_i16(int32_t v) {
  return (int16_t)(v < -32768 ? -32768 : (v > 32767 ? 32767 : v));
}
#endif

int32_t portable_hevc_idst4_idct8_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height, int32_t mode) {
  if ((mode != 0 && mode != 1) || width < 8 || height < 8 || width > 128 || height > 128) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t N = (mode == 0) ? 4 : 8;
  if ((width & (N - 1)) != 0 || (height & (N - 1)) != 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t bytes = (uint32_t)width * (uint32_t)height * 2u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)bytes)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_hevc_buf + pos, off, n);
    pos += n;
  }

  if (mode == 0) {
    int16_t tmp[4][4];
    for (int32_t by = 0; by < height; by += 4) {
      for (int32_t bx = 0; bx < width; bx += 4) {
#ifdef __wasm_simd128__
        v128_t b0 = wasm_i32x4_extend_low_i16x8(wasm_v128_load64_zero(z3_hevc_buf + (by + 0) * width + bx));
        v128_t b1 = wasm_i32x4_extend_low_i16x8(wasm_v128_load64_zero(z3_hevc_buf + (by + 1) * width + bx));
        v128_t b2 = wasm_i32x4_extend_low_i16x8(wasm_v128_load64_zero(z3_hevc_buf + (by + 2) * width + bx));
        v128_t b3 = wasm_i32x4_extend_low_i16x8(wasm_v128_load64_zero(z3_hevc_buf + (by + 3) * width + bx));
        const v128_t v64 = wasm_i32x4_splat(64);
        const v128_t v2048 = wasm_i32x4_splat(2048);
        for (int32_t r = 0; r < 4; r++) {
          v128_t s = v64;
          s = wasm_i32x4_add(s, wasm_i32x4_mul(wasm_i32x4_splat(z3_hevc_t4[0][r]), b0));
          s = wasm_i32x4_add(s, wasm_i32x4_mul(wasm_i32x4_splat(z3_hevc_t4[1][r]), b1));
          s = wasm_i32x4_add(s, wasm_i32x4_mul(wasm_i32x4_splat(z3_hevc_t4[2][r]), b2));
          s = wasm_i32x4_add(s, wasm_i32x4_mul(wasm_i32x4_splat(z3_hevc_t4[3][r]), b3));
          s = wasm_i32x4_shr(s, 7);
          wasm_v128_store64_lane((void *)tmp[r], wasm_i16x8_narrow_i32x4(s, s), 0);
        }
        v128_t t0 = wasm_v128_load(z3_hevc_t4[0]);
        v128_t t1 = wasm_v128_load(z3_hevc_t4[1]);
        v128_t t2 = wasm_v128_load(z3_hevc_t4[2]);
        v128_t t3 = wasm_v128_load(z3_hevc_t4[3]);
        for (int32_t r = 0; r < 4; r++) {
          v128_t s = v2048;
          s = wasm_i32x4_add(s, wasm_i32x4_mul(wasm_i32x4_splat((int32_t)tmp[r][0]), t0));
          s = wasm_i32x4_add(s, wasm_i32x4_mul(wasm_i32x4_splat((int32_t)tmp[r][1]), t1));
          s = wasm_i32x4_add(s, wasm_i32x4_mul(wasm_i32x4_splat((int32_t)tmp[r][2]), t2));
          s = wasm_i32x4_add(s, wasm_i32x4_mul(wasm_i32x4_splat((int32_t)tmp[r][3]), t3));
          s = wasm_i32x4_shr(s, 12);
          wasm_v128_store64_lane((void *)(z3_hevc_out + (by + r) * width + bx), wasm_i16x8_narrow_i32x4(s, s), 0);
        }
#else
        for (int32_t r = 0; r < 4; r++) {
          for (int32_t c = 0; c < 4; c++) {
            int32_t s = 64;
            for (int32_t k = 0; k < 4; k++) s += z3_hevc_t4[k][r] * (int32_t)z3_hevc_buf[(by + k) * width + bx + c];
            tmp[r][c] = z3_clip_i16(s >> 7);
          }
        }
        for (int32_t r = 0; r < 4; r++) {
          for (int32_t c = 0; c < 4; c++) {
            int32_t s = 2048;
            for (int32_t k = 0; k < 4; k++) s += (int32_t)tmp[r][k] * z3_hevc_t4[k][c];
            z3_hevc_out[(by + r) * width + bx + c] = z3_clip_i16(s >> 12);
          }
        }
#endif
      }
    }
  } else {
    int16_t tmp[8][8];
    for (int32_t by = 0; by < height; by += 8) {
      for (int32_t bx = 0; bx < width; bx += 8) {
#ifdef __wasm_simd128__
        v128_t blo[8], bhi[8];
        for (int32_t k = 0; k < 8; k++) {
          v128_t v = wasm_v128_load(z3_hevc_buf + (by + k) * width + bx);
          blo[k] = wasm_i32x4_extend_low_i16x8(v);
          bhi[k] = wasm_i32x4_extend_high_i16x8(v);
        }
        const v128_t v64 = wasm_i32x4_splat(64);
        const v128_t v2048 = wasm_i32x4_splat(2048);
        for (int32_t r = 0; r < 8; r++) {
          v128_t slo = v64, shi = v64;
          for (int32_t k = 0; k < 8; k++) {
            v128_t tc = wasm_i32x4_splat(z3_hevc_t8[k][r]);
            slo = wasm_i32x4_add(slo, wasm_i32x4_mul(tc, blo[k]));
            shi = wasm_i32x4_add(shi, wasm_i32x4_mul(tc, bhi[k]));
          }
          wasm_v128_store(tmp[r], wasm_i16x8_narrow_i32x4(wasm_i32x4_shr(slo, 7), wasm_i32x4_shr(shi, 7)));
        }
        for (int32_t r = 0; r < 8; r++) {
          v128_t slo = v2048, shi = v2048;
          for (int32_t k = 0; k < 8; k++) {
            v128_t tk = wasm_i32x4_splat((int32_t)tmp[r][k]);
            slo = wasm_i32x4_add(slo, wasm_i32x4_mul(tk, wasm_v128_load(&z3_hevc_t8[k][0])));
            shi = wasm_i32x4_add(shi, wasm_i32x4_mul(tk, wasm_v128_load(&z3_hevc_t8[k][4])));
          }
          wasm_v128_store(z3_hevc_out + (by + r) * width + bx,
                          wasm_i16x8_narrow_i32x4(wasm_i32x4_shr(slo, 12), wasm_i32x4_shr(shi, 12)));
        }
#else
        for (int32_t r = 0; r < 8; r++) {
          for (int32_t c = 0; c < 8; c++) {
            int32_t s = 64;
            for (int32_t k = 0; k < 8; k++) s += z3_hevc_t8[k][r] * (int32_t)z3_hevc_buf[(by + k) * width + bx + c];
            tmp[r][c] = z3_clip_i16(s >> 7);
          }
        }
        for (int32_t r = 0; r < 8; r++) {
          for (int32_t c = 0; c < 8; c++) {
            int32_t s = 2048;
            for (int32_t k = 0; k < 8; k++) s += (int32_t)tmp[r][k] * z3_hevc_t8[k][c];
            z3_hevc_out[(by + r) * width + bx + c] = z3_clip_i16(s >> 12);
          }
        }
#endif
      }
    }
  }

  pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_hevc_out + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_FFT1024_ADPCM_AES256CBC_LTO_CHECK:
 *   1. portable_fft1024_batch8_v128_guestva:
 *        Batched Radix-2 Cooley-Tukey 1024-pt complex f32 FFT (<= 8 frames =
 *        64 KiB GuestVA, pure f32x4 SIMD with per-stage contiguous twiddles).
 *   2. portable_ima_adpcm_stereo_64k_guestva:
 *        Official IMA-ADPCM 4-bit stereo decoder (16 KiB -> 64 KiB PCM16).
 *   3. portable_aes256_cbc_hmac_guestva:
 *        TLS Encrypt-then-MAC AES-256-CBC (PKCS#7 pad/unpad + inverse AES-256)
 *        + streaming HMAC-SHA256 (64 KiB GuestVA, tamper/badpad=-8).
 * ============================================================================ */

static float z3_fft_io[8 * 1024 * 2];
static float z3_fft_re[1024];
static float z3_fft_im[1024];
static float z3_fft_tw_re[512];
static float z3_fft_tw_im[512];
static float z3_fft_st_re[512];
static float z3_fft_st_im[512];
static int32_t z3_fft_tw_ready = 0;

static double z3_cos_q(double x) {
  double x2 = x * x;
  return 1.0 + x2 * (-0.5 + x2 * (1.0 / 24.0 + x2 * (-1.0 / 720.0 + x2 * (1.0 / 40320.0 + x2 * (-1.0 / 3628800.0 + x2 / 479001600.0)))));
}
static double z3_sin_q(double x) {
  double x2 = x * x;
  return x * (1.0 + x2 * (-1.0 / 6.0 + x2 * (1.0 / 120.0 + x2 * (-1.0 / 5040.0 + x2 * (1.0 / 362880.0 - x2 / 39916800.0)))));
}
static void z3_fft1024_init_tw(void) {
  if (z3_fft_tw_ready) return;
  const double pi = 3.14159265358979323846;
  for (int32_t k = 0; k <= 128; k++) {
    double t = pi * (double)k / 512.0;
    z3_fft_tw_re[k] = (float)z3_cos_q(t);
    z3_fft_tw_im[k] = (float)(-z3_sin_q(t));
  }
  for (int32_t k = 129; k <= 256; k++) {
    double t = pi * (double)(256 - k) / 512.0;
    z3_fft_tw_re[k] = (float)z3_sin_q(t);
    z3_fft_tw_im[k] = (float)(-z3_cos_q(t));
  }
  for (int32_t k = 257; k < 512; k++) {
    z3_fft_tw_re[k] = -z3_fft_tw_re[512 - k];
    z3_fft_tw_im[k] =  z3_fft_tw_im[512 - k];
  }
  z3_fft_tw_ready = 1;
}

static void z3_fft1024_one(float *io) {
  for (int32_t i = 0; i < 1024; i++) {
    uint32_t x = (uint32_t)i, r = 0u;
    for (int32_t b = 0; b < 10; b++) { r = (r << 1) | (x & 1u); x >>= 1; }
    z3_fft_re[r] = io[i * 2];
    z3_fft_im[r] = io[i * 2 + 1];
  }
  /* Stage len=2 */
  for (int32_t i = 0; i < 1024; i += 2) {
    float tr = z3_fft_re[i + 1], ti = z3_fft_im[i + 1];
    z3_fft_re[i + 1] = z3_fft_re[i] - tr; z3_fft_im[i + 1] = z3_fft_im[i] - ti;
    z3_fft_re[i] += tr; z3_fft_im[i] += ti;
  }
  /* Stage len=4 */
  for (int32_t i = 0; i < 1024; i += 4) {
    for (int32_t j = 0; j < 2; j++) {
      float wr = z3_fft_tw_re[j * 256], wi = z3_fft_tw_im[j * 256];
      float xr = z3_fft_re[i + j + 2], xi = z3_fft_im[i + j + 2];
      float tr = wr * xr - wi * xi, ti = wr * xi + wi * xr;
      z3_fft_re[i + j + 2] = z3_fft_re[i + j] - tr;
      z3_fft_im[i + j + 2] = z3_fft_im[i + j] - ti;
      z3_fft_re[i + j] += tr; z3_fft_im[i + j] += ti;
    }
  }
  /* Stages len=8..1024 (f32x4 SIMD, zero extract_lane/replace_lane) */
  for (int32_t len = 8; len <= 1024; len <<= 1) {
    int32_t half = len >> 1;
    int32_t step = 1024 / len;
    for (int32_t j = 0; j < half; j++) {
      z3_fft_st_re[j] = z3_fft_tw_re[j * step];
      z3_fft_st_im[j] = z3_fft_tw_im[j * step];
    }
    for (int32_t i = 0; i < 1024; i += len) {
      int32_t j = 0;
#ifdef __wasm_simd128__
      for (; j + 4 <= half; j += 4) {
        v128_t wr = wasm_v128_load(z3_fft_st_re + j);
        v128_t wi = wasm_v128_load(z3_fft_st_im + j);
        v128_t ur = wasm_v128_load(z3_fft_re + i + j);
        v128_t ui = wasm_v128_load(z3_fft_im + i + j);
        v128_t vr = wasm_v128_load(z3_fft_re + i + j + half);
        v128_t vi = wasm_v128_load(z3_fft_im + i + j + half);
        v128_t tr = wasm_f32x4_sub(wasm_f32x4_mul(wr, vr), wasm_f32x4_mul(wi, vi));
        v128_t ti = wasm_f32x4_add(wasm_f32x4_mul(wr, vi), wasm_f32x4_mul(wi, vr));
        wasm_v128_store(z3_fft_re + i + j, wasm_f32x4_add(ur, tr));
        wasm_v128_store(z3_fft_im + i + j, wasm_f32x4_add(ui, ti));
        wasm_v128_store(z3_fft_re + i + j + half, wasm_f32x4_sub(ur, tr));
        wasm_v128_store(z3_fft_im + i + j + half, wasm_f32x4_sub(ui, ti));
      }
#endif
      for (; j < half; j++) {
        float wr = z3_fft_st_re[j], wi = z3_fft_st_im[j];
        float xr = z3_fft_re[i + j + half], xi = z3_fft_im[i + j + half];
        float tr = wr * xr - wi * xi, ti = wr * xi + wi * xr;
        z3_fft_re[i + j + half] = z3_fft_re[i + j] - tr;
        z3_fft_im[i + j + half] = z3_fft_im[i + j] - ti;
        z3_fft_re[i + j] += tr; z3_fft_im[i + j] += ti;
      }
    }
  }
  for (int32_t i = 0; i < 1024; i++) {
    io[i * 2] = z3_fft_re[i];
    io[i * 2 + 1] = z3_fft_im[i];
  }
}

int32_t portable_fft1024_batch8_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t n_frames) {
  if (n_frames < 0 || n_frames > 8) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_frames == 0) return KWFEX_GVA_ST_OK;
  uint32_t bytes = (uint32_t)n_frames * 8192u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)bytes)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_fft_io + pos, off, n);
    pos += n;
  }

  z3_fft1024_init_tw();
  for (int32_t f = 0; f < n_frames; f++) z3_fft1024_one(z3_fft_io + f * 2048);

  pos = 0;
  while (pos < (int32_t)bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_fft_io + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- Official IMA-ADPCM 4-bit stereo decoder (16 KiB -> 64 KiB PCM16) --- */
static const int8_t z3_ima_idx_tbl[16] = {
  -1, -1, -1, -1, 2, 4, 6, 8,
  -1, -1, -1, -1, 2, 4, 6, 8,
};
static const int16_t z3_ima_step_tbl[89] = {
      7,     8,     9,    10,    11,    12,    13,    14,    16,    17,
     19,    21,    23,    25,    28,    31,    34,    37,    41,    45,
     50,    55,    60,    66,    73,    80,    88,    97,   107,   118,
    130,   143,   157,   173,   190,   209,   230,   253,   279,   307,
    337,   371,   408,   449,   494,   544,   598,   658,   724,   796,
    876,   963,  1060,  1166,  1282,  1411,  1552,  1707,  1878,  2066,
   2272,  2499,  2749,  3024,  3327,  3660,  4026,  4428,  4871,  5358,
   5894,  6484,  7132,  7845,  8630,  9493, 10442, 11487, 12635, 13899,
  15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
};
static uint8_t z3_ima_in[16384];
static int16_t z3_ima_out[32768];

static inline int16_t z3_ima_decode_nibble(uint32_t nib, int32_t *pred, int32_t *idx) {
  int32_t step = (int32_t)z3_ima_step_tbl[*idx];
  int32_t diff = step >> 3;
  if (nib & 4u) diff += step;
  if (nib & 2u) diff += step >> 1;
  if (nib & 1u) diff += step >> 2;
  int32_t p = *pred + ((nib & 8u) ? -diff : diff);
  if (p > 32767) p = 32767;
  else if (p < -32768) p = -32768;
  int32_t ni = *idx + (int32_t)z3_ima_idx_tbl[nib & 15u];
  if (ni < 0) ni = 0;
  else if (ni > 88) ni = 88;
  *pred = p;
  *idx = ni;
  return (int16_t)p;
}

int32_t portable_ima_adpcm_stereo_64k_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t n_bytes) {
  if (n_bytes < 0 || n_bytes > 16384) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_bytes == 0) return KWFEX_GVA_ST_OK;
  uint32_t dst_bytes = (uint32_t)n_bytes * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)n_bytes)) != 0) return pf;

  int32_t pos = 0;
  while (pos < n_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, n_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_ima_in + pos, off, n);
    pos += n;
  }

  int32_t pl = 0, il = 0, pr = 0, ir = 0;
  for (int32_t i = 0; i < n_bytes; i++) {
    uint32_t b = z3_ima_in[i];
    z3_ima_out[i * 2]     = z3_ima_decode_nibble(b & 0x0fu, &pl, &il);
    z3_ima_out[i * 2 + 1] = z3_ima_decode_nibble((b >> 4) & 0x0fu, &pr, &ir);
  }

  pos = 0;
  while (pos < (int32_t)dst_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)dst_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_ima_out + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- TLS Encrypt-then-MAC AES-256-CBC (PKCS#7) + streaming HMAC-SHA256 --- */
static uint8_t z3_cbc_buf[65536];

static void z3_aes256_decrypt_block(
    const uint8_t rk[240], const uint8_t inv_sbox[256], const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16], t[16];
  for (int32_t i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[224 + i]);
  for (int32_t r = 13; r >= 0; r--) {
    t[0]  = s[0];  t[4]  = s[4];  t[8]  = s[8];  t[12] = s[12];
    t[1]  = s[13]; t[5]  = s[1];  t[9]  = s[5];  t[13] = s[9];
    t[2]  = s[10]; t[6]  = s[14]; t[10] = s[2];  t[14] = s[6];
    t[3]  = s[7];  t[7]  = s[11]; t[11] = s[15]; t[15] = s[3];
    const uint8_t *rkp = rk + r * 16;
    for (int32_t i = 0; i < 16; i++) t[i] = (uint8_t)(inv_sbox[t[i]] ^ rkp[i]);
    if (r > 0) {
      for (int32_t c = 0; c < 4; c++) {
        uint8_t a0 = t[c * 4 + 0], a1 = t[c * 4 + 1];
        uint8_t a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
        s[c * 4 + 0] = (uint8_t)(aes_gmul(a0, 0x0eu) ^ aes_gmul(a1, 0x0bu) ^ aes_gmul(a2, 0x0du) ^ aes_gmul(a3, 0x09u));
        s[c * 4 + 1] = (uint8_t)(aes_gmul(a0, 0x09u) ^ aes_gmul(a1, 0x0eu) ^ aes_gmul(a2, 0x0bu) ^ aes_gmul(a3, 0x0du));
        s[c * 4 + 2] = (uint8_t)(aes_gmul(a0, 0x0du) ^ aes_gmul(a1, 0x09u) ^ aes_gmul(a2, 0x0eu) ^ aes_gmul(a3, 0x0bu));
        s[c * 4 + 3] = (uint8_t)(aes_gmul(a0, 0x0bu) ^ aes_gmul(a1, 0x0du) ^ aes_gmul(a2, 0x09u) ^ aes_gmul(a3, 0x0eu));
      }
    } else {
      for (int32_t i = 0; i < 16; i++) out[i] = t[i];
    }
  }
}

static void z3_hmac_sha256_iv_msg(
    const uint8_t key32[32], const uint8_t iv16[16], const uint8_t *ct, uint32_t ct_len, uint8_t out[32]) {
  uint8_t ipad[64], opad[64], inner[32];
  for (int32_t i = 0; i < 64; i++) {
    uint8_t kb = (i < 32) ? key32[i] : 0u;
    ipad[i] = (uint8_t)(kb ^ 0x36u);
    opad[i] = (uint8_t)(kb ^ 0x5cu);
  }
  z3_sha256_ctx_t ctx;
  z3_sha256_init(&ctx);
  z3_sha256_update_priv(&ctx, ipad, 64u);
  z3_sha256_update_priv(&ctx, iv16, 16u);
  if (ct_len > 0u) z3_sha256_update_priv(&ctx, ct, ct_len);
  z3_sha256_final(&ctx, inner);

  z3_sha256_init(&ctx);
  z3_sha256_update_priv(&ctx, opad, 64u);
  z3_sha256_update_priv(&ctx, inner, 32u);
  z3_sha256_final(&ctx, out);
}

int32_t portable_aes256_cbc_hmac_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t in_len,
    uint64_t ctrl_va, uint64_t tag32_va, int32_t is_decrypt) {
  if (in_len < 0 || in_len > 65536 || (is_decrypt != 0 && is_decrypt != 1)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (!is_decrypt) {
    if (in_len > 65520) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t ct_len = ((in_len >> 4) + 1) << 4;
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)ct_len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_write_span(tag32_va, 32u)) != 0) return pf;
    if (in_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)in_len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(ctrl_va, 80u)) != 0) return pf;

    uint8_t ctrl[80];
    uint64_t coff = 0u;
    if (kwfex_raw_page_slice_read_span(ctrl_va, 80, &coff) == 80) {
      kwfex_back_copy_b2p(ctrl, coff, 80);
    } else {
      int32_t rc = gva_read_bytes_checked(ctrl_va, ctrl, 80);
      if (rc != 0) return rc;
    }
    const uint8_t *enc_key = ctrl;
    const uint8_t *mac_key = ctrl + 32;
    const uint8_t *iv = ctrl + 64;

    int32_t pos = 0;
    while (pos < in_len) {
      uint64_t off = 0u;
      int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, in_len - pos, &off);
      if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      kwfex_back_copy_b2p(z3_cbc_buf + pos, off, n);
      pos += n;
    }
    uint8_t pad_val = (uint8_t)(ct_len - in_len);
    for (int32_t i = in_len; i < ct_len; i++) z3_cbc_buf[i] = pad_val;

    uint8_t sbox[256], rk[240], prev[16], blk[16];
    aes_sbox_init(sbox);
    z3_aes256_key_expand(enc_key, sbox, rk);
    for (int32_t i = 0; i < 16; i++) prev[i] = iv[i];
    for (int32_t p = 0; p < ct_len; p += 16) {
      for (int32_t i = 0; i < 16; i++) blk[i] = (uint8_t)(z3_cbc_buf[p + i] ^ prev[i]);
      z3_aes256_encrypt_block(rk, sbox, blk, z3_cbc_buf + p);
      for (int32_t i = 0; i < 16; i++) prev[i] = z3_cbc_buf[p + i];
    }

    uint8_t tag[32];
    z3_hmac_sha256_iv_msg(mac_key, iv, z3_cbc_buf, (uint32_t)ct_len, tag);

    uint64_t doff = 0u;
    int32_t ask = ct_len + ((tag32_va == dst_va + (uint64_t)(uint32_t)ct_len) ? 32 : 0);
    int32_t nd = kwfex_raw_page_slice_write_span(dst_va, ask, &doff);
    if (nd == ask && ask == ct_len + 32) {
      kwfex_back_copy_p2b(doff, z3_cbc_buf, ct_len);
      kwfex_back_copy_p2b(doff + (uint64_t)(uint32_t)ct_len, tag, 32);
      return KWFEX_GVA_ST_OK;
    }
    int32_t wpos = 0;
    while (wpos < ct_len) {
      uint64_t off = 0u;
      int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, ct_len - wpos, &off);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_copy_p2b(off, z3_cbc_buf + wpos, n);
      wpos += n;
    }
    return gva_write_bytes_checked(tag32_va, tag, 32);
  }

  /* Decrypt: require non-empty 16-byte-multiple ciphertext */
  if (in_len == 0 || (in_len & 15) != 0) return -KWFEX_GVA_ST_OVERFLOW;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)in_len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(ctrl_va, 80u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(tag32_va, 32u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)in_len)) != 0) return pf;

  uint8_t ctrl[80], exp_tag[32], calc_tag[32];
  int32_t rc;
  if ((rc = gva_read_bytes_checked(ctrl_va, ctrl, 80)) != 0) return rc;
  if ((rc = gva_read_bytes_checked(tag32_va, exp_tag, 32)) != 0) return rc;
  const uint8_t *enc_key = ctrl;
  const uint8_t *mac_key = ctrl + 32;
  const uint8_t *iv = ctrl + 64;

  int32_t pos = 0;
  while (pos < in_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, in_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_cbc_buf + pos, off, n);
    pos += n;
  }

  z3_hmac_sha256_iv_msg(mac_key, iv, z3_cbc_buf, (uint32_t)in_len, calc_tag);
  uint8_t diff = 0u;
  for (int32_t i = 0; i < 32; i++) diff |= (uint8_t)(calc_tag[i] ^ exp_tag[i]);
  if (diff != 0u) return -8;

  uint8_t sbox[256], inv_sbox[256], rk[240], prev[16], ct_save[16], pt[16];
  aes_sbox_init(sbox);
  for (int32_t i = 0; i < 256; i++) inv_sbox[sbox[i]] = (uint8_t)i;
  z3_aes256_key_expand(enc_key, sbox, rk);
  for (int32_t i = 0; i < 16; i++) prev[i] = iv[i];
  for (int32_t p = 0; p < in_len; p += 16) {
    for (int32_t i = 0; i < 16; i++) ct_save[i] = z3_cbc_buf[p + i];
    z3_aes256_decrypt_block(rk, inv_sbox, ct_save, pt);
    for (int32_t i = 0; i < 16; i++) {
      z3_cbc_buf[p + i] = (uint8_t)(pt[i] ^ prev[i]);
      prev[i] = ct_save[i];
    }
  }

  uint32_t pad_val = z3_cbc_buf[in_len - 1];
  if (pad_val == 0u || pad_val > 16u || (int32_t)pad_val > in_len) return -8;
  uint8_t bad = 0u;
  for (int32_t i = 0; i < (int32_t)pad_val; i++) {
    bad |= (uint8_t)(z3_cbc_buf[in_len - 1 - i] ^ (uint8_t)pad_val);
  }
  if (bad != 0u) return -8;

  int32_t pt_len = in_len - (int32_t)pad_val;
  int32_t wpos = 0;
  while (wpos < pt_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, pt_len - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_cbc_buf + wpos, n);
    wpos += n;
  }
  return pt_len;
}

/* ============================================================================
 * Z3_QR_CONV2D_ECC_RS_LTO_CHECK:
 *   1. portable_rs255_223_guestva:
 *        Reed-Solomon RS(255,223) GF(2^8) (poly 0x11d, FCR=0, t=16) encoder
 *        + Berlekamp-Massey/Chien/Forney decoder (<= 256 codewords = 65,280 B).
 *   2. portable_conv2d_gauss5_64k_v128_guestva:
 *        Separable 5x5 Gaussian blur [1,4,6,4,1]/16 over 128x128 RGBA8888
 *        (64 KiB GuestVA, hits <= 2), reusing z3_gauss5_u8x16_v128.
 *   3. portable_multicodec_guestva:
 *        RFC 4648 Base32 (0/1) + Ascii85 (2/3) + RFC 3986 URL percent-codec
 *        (4/5) streaming over 64 KiB GuestVA (hits <= 2).
 * ============================================================================ */

static uint8_t z3_rs_exp[512];
static uint8_t z3_rs_log[256];
static uint8_t z3_rs_gen[33];
static int32_t z3_rs_ready = 0;
static uint8_t z3_rs_in[65536];
static uint8_t z3_rs_out[65536];

static inline uint8_t z3_rs_mul(uint8_t a, uint8_t b) {
  if (a == 0u || b == 0u) return 0u;
  return z3_rs_exp[(uint32_t)z3_rs_log[a] + (uint32_t)z3_rs_log[b]];
}
static inline uint8_t z3_rs_inv(uint8_t a) {
  return z3_rs_exp[255u - (uint32_t)z3_rs_log[a]];
}
static void z3_rs_init(void) {
  if (z3_rs_ready) return;
  uint32_t x = 1u;
  for (int32_t i = 0; i < 255; i++) {
    z3_rs_exp[i] = (uint8_t)x;
    z3_rs_log[x] = (uint8_t)i;
    x <<= 1;
    if (x & 0x100u) x ^= 0x11du;
  }
  for (int32_t i = 255; i < 512; i++) z3_rs_exp[i] = z3_rs_exp[i - 255];
  z3_rs_log[0] = 0u;
  /* Build generator polynomial g(x) = prod_{i=0..31} (x - alpha^i), high-degree first */
  for (int32_t i = 0; i <= 32; i++) z3_rs_gen[i] = 0u;
  z3_rs_gen[32] = 1u;
  for (int32_t i = 0; i < 32; i++) {
    uint8_t r = z3_rs_exp[i];
    for (int32_t j = 0; j < 32; j++) {
      z3_rs_gen[j] = (uint8_t)(z3_rs_gen[j + 1] ^ z3_rs_mul(z3_rs_gen[j], r));
    }
    z3_rs_gen[32] = z3_rs_mul(z3_rs_gen[32], r);
  }
  z3_rs_ready = 1;
}

static void z3_rs255_223_encode_one(const uint8_t data[223], uint8_t cw[255]) {
  uint8_t rem[32];
  for (int32_t i = 0; i < 32; i++) rem[i] = 0u;
  for (int32_t i = 0; i < 223; i++) {
    cw[i] = data[i];
    uint8_t fb = (uint8_t)(data[i] ^ rem[0]);
    for (int32_t j = 0; j < 31; j++) {
      rem[j] = (uint8_t)(rem[j + 1] ^ z3_rs_mul(fb, z3_rs_gen[j + 1]));
    }
    rem[31] = z3_rs_mul(fb, z3_rs_gen[32]);
  }
  for (int32_t i = 0; i < 32; i++) cw[223 + i] = rem[i];
}

static int32_t z3_rs255_223_decode_one(const uint8_t src[255], uint8_t dst[255]) {
  for (int32_t i = 0; i < 255; i++) dst[i] = src[i];
  uint8_t syn[32];
  uint8_t any = 0u;
  for (int32_t j = 0; j < 32; j++) {
    uint8_t a = z3_rs_exp[j];
    uint8_t s = 0u;
    for (int32_t k = 0; k < 255; k++) s = (uint8_t)(z3_rs_mul(s, a) ^ dst[k]);
    syn[j] = s;
    any |= s;
  }
  if (any == 0u) return 0;

  /* Berlekamp-Massey */
  uint8_t C[33], B[33], T[33];
  for (int32_t i = 0; i <= 32; i++) { C[i] = 0u; B[i] = 0u; }
  C[0] = 1u; B[0] = 1u;
  int32_t L = 0, m = 1;
  uint8_t b = 1u;
  for (int32_t n = 0; n < 32; n++) {
    uint8_t d = syn[n];
    for (int32_t i = 1; i <= L; i++) d ^= z3_rs_mul(C[i], syn[n - i]);
    if (d == 0u) {
      m++;
    } else {
      for (int32_t i = 0; i <= 32; i++) T[i] = C[i];
      uint8_t coef = z3_rs_mul(d, z3_rs_inv(b));
      for (int32_t i = 0; i + m <= 32; i++) C[i + m] ^= z3_rs_mul(coef, B[i]);
      if (2 * L <= n) {
        L = n + 1 - L;
        for (int32_t i = 0; i <= 32; i++) B[i] = T[i];
        b = d;
        m = 1;
      } else {
        m++;
      }
    }
  }
  if (L == 0 || L > 16) return -8;

  /* Error evaluator polynomial Omega(x) = S(x) * C(x) mod x^32 */
  uint8_t omega[32];
  for (int32_t k = 0; k < 32; k++) {
    uint8_t acc = 0u;
    int32_t lim = (k < L) ? k : L;
    for (int32_t i = 0; i <= lim; i++) acc ^= z3_rs_mul(syn[k - i], C[i]);
    omega[k] = acc;
  }

  /* Chien search + Forney magnitude (FCR=0 -> e_k = X_k * Omega(X_k^-1) / C'(X_k^-1)) */
  int32_t pos_list[16];
  uint8_t mag_list[16];
  int32_t found = 0;
  for (int32_t pos = 0; pos < 255; pos++) {
    uint32_t e = (uint32_t)(254 - pos);
    uint8_t x_inv = z3_rs_exp[(255u - e) % 255u];
    uint8_t x_k = z3_rs_exp[e];
    uint8_t val = 0u, pwr = 1u;
    for (int32_t i = 0; i <= L; i++) {
      val ^= z3_rs_mul(C[i], pwr);
      pwr = z3_rs_mul(pwr, x_inv);
    }
    if (val == 0u) {
      if (found >= L) return -8;
      uint8_t om = 0u, pw = 1u;
      for (int32_t k = 0; k < 32; k++) {
        om ^= z3_rs_mul(omega[k], pw);
        pw = z3_rs_mul(pw, x_inv);
      }
      uint8_t deriv = 0u, dp = 1u;
      for (int32_t i = 1; i <= L; i += 2) {
        deriv ^= z3_rs_mul(C[i], dp);
        dp = z3_rs_mul(dp, z3_rs_mul(x_inv, x_inv));
      }
      if (deriv == 0u) return -8;
      pos_list[found] = pos;
      mag_list[found] = z3_rs_mul(x_k, z3_rs_mul(om, z3_rs_inv(deriv)));
      found++;
    }
  }
  if (found != L) return -8;
  for (int32_t i = 0; i < found; i++) dst[pos_list[i]] ^= mag_list[i];
  return found;
}

int32_t portable_rs255_223_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t n_cw, int32_t mode) {
  if (n_cw < 0 || n_cw > 256 || (mode != 0 && mode != 1)) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_cw == 0) return KWFEX_GVA_ST_OK;
  uint32_t src_bytes = (uint32_t)n_cw * (mode == 0 ? 223u : 255u);
  uint32_t dst_bytes = (uint32_t)n_cw * 255u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)src_bytes)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)src_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)src_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_rs_in + pos, off, n);
    pos += n;
  }

  z3_rs_init();
  int32_t total_fixed = 0;
  if (mode == 0) {
    for (int32_t i = 0; i < n_cw; i++) {
      z3_rs255_223_encode_one(z3_rs_in + i * 223, z3_rs_out + i * 255);
    }
  } else {
    for (int32_t i = 0; i < n_cw; i++) {
      int32_t rc = z3_rs255_223_decode_one(z3_rs_in + i * 255, z3_rs_out + i * 255);
      if (rc < 0) return rc;
      total_fixed += rc;
    }
  }

  pos = 0;
  while (pos < (int32_t)dst_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)dst_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_rs_out + pos, n);
    pos += n;
  }
  return total_fixed;
}

/* --- Separable 5x5 Gaussian blur 128x128 RGBA8888 (64 KiB, hits <= 2) --- */
static uint8_t z3_g5_src[65536];
static uint8_t z3_g5_tmp[65536];

static inline int32_t z3_g5_clamp(int32_t v, int32_t hi) {
  return v < 0 ? 0 : (v > hi ? hi : v);
}

int32_t portable_conv2d_gauss5_64k_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height) {
  if (width < 4 || height < 4 || width > 128 || height > 128) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t row_bytes = width * 4;
  uint32_t total = (uint32_t)row_bytes * (uint32_t)height;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)total)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)total)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)total) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)total - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_g5_src + pos, off, n);
    pos += n;
  }

  /* Horizontal pass: z3_g5_src -> z3_g5_tmp */
  for (int32_t y = 0; y < height; y++) {
    const uint8_t *sr = z3_g5_src + y * row_bytes;
    uint8_t *dr = z3_g5_tmp + y * row_bytes;
    for (int32_t x = 0; x < 2; x++) {
      int32_t x0 = z3_g5_clamp(x - 2, width - 1), x1 = z3_g5_clamp(x - 1, width - 1);
      int32_t x3 = z3_g5_clamp(x + 1, width - 1), x4 = z3_g5_clamp(x + 2, width - 1);
      for (int32_t ch = 0; ch < 4; ch++) {
        uint32_t s = (uint32_t)sr[x0 * 4 + ch] + 4u * (uint32_t)sr[x1 * 4 + ch]
                   + 6u * (uint32_t)sr[x * 4 + ch] + 4u * (uint32_t)sr[x3 * 4 + ch]
                   + (uint32_t)sr[x4 * 4 + ch] + 8u;
        dr[x * 4 + ch] = (uint8_t)(s >> 4);
      }
    }
    int32_t x = 2;
#ifdef __wasm_simd128__
    for (; x + 6 <= width; x += 4) {
      wasm_v128_store(dr + x * 4, z3_gauss5_u8x16_v128(
          wasm_v128_load(sr + (x - 2) * 4),
          wasm_v128_load(sr + (x - 1) * 4),
          wasm_v128_load(sr + x * 4),
          wasm_v128_load(sr + (x + 1) * 4),
          wasm_v128_load(sr + (x + 2) * 4)));
    }
#endif
    for (; x < width; x++) {
      int32_t x0 = z3_g5_clamp(x - 2, width - 1), x1 = z3_g5_clamp(x - 1, width - 1);
      int32_t x3 = z3_g5_clamp(x + 1, width - 1), x4 = z3_g5_clamp(x + 2, width - 1);
      for (int32_t ch = 0; ch < 4; ch++) {
        uint32_t s = (uint32_t)sr[x0 * 4 + ch] + 4u * (uint32_t)sr[x1 * 4 + ch]
                   + 6u * (uint32_t)sr[x * 4 + ch] + 4u * (uint32_t)sr[x3 * 4 + ch]
                   + (uint32_t)sr[x4 * 4 + ch] + 8u;
        dr[x * 4 + ch] = (uint8_t)(s >> 4);
      }
    }
  }

  /* Vertical pass: z3_g5_tmp -> z3_g5_src */
  for (int32_t y = 0; y < height; y++) {
    const uint8_t *r0 = z3_g5_tmp + z3_g5_clamp(y - 2, height - 1) * row_bytes;
    const uint8_t *r1 = z3_g5_tmp + z3_g5_clamp(y - 1, height - 1) * row_bytes;
    const uint8_t *r2 = z3_g5_tmp + y * row_bytes;
    const uint8_t *r3 = z3_g5_tmp + z3_g5_clamp(y + 1, height - 1) * row_bytes;
    const uint8_t *r4 = z3_g5_tmp + z3_g5_clamp(y + 2, height - 1) * row_bytes;
    uint8_t *dr = z3_g5_src + y * row_bytes;
    int32_t i = 0;
#ifdef __wasm_simd128__
    for (; i + 16 <= row_bytes; i += 16) {
      wasm_v128_store(dr + i, z3_gauss5_u8x16_v128(
          wasm_v128_load(r0 + i), wasm_v128_load(r1 + i), wasm_v128_load(r2 + i),
          wasm_v128_load(r3 + i), wasm_v128_load(r4 + i)));
    }
#endif
    for (; i < row_bytes; i++) {
      uint32_t s = (uint32_t)r0[i] + 4u * (uint32_t)r1[i] + 6u * (uint32_t)r2[i]
                 + 4u * (uint32_t)r3[i] + (uint32_t)r4[i] + 8u;
      dr[i] = (uint8_t)(s >> 4);
    }
  }

  pos = 0;
  while (pos < (int32_t)total) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)total - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_g5_src + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- RFC 4648 Base32 (0/1) + Ascii85 (2/3) + RFC 3986 URL percent-codec (4/5) --- */
static uint8_t z3_mc_in[65536];
static uint8_t z3_mc_out[65536];
static const char z3_b32_alpha[33] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
static const char z3_hex_up[17] = "0123456789ABCDEF";

static inline int32_t z3_b32_val(uint32_t c) {
  if (c >= 'A' && c <= 'Z') return (int32_t)(c - 'A');
  if (c >= '2' && c <= '7') return (int32_t)(c - '2' + 26);
  return -1;
}
static inline int32_t z3_hex_val(uint32_t c) {
  if (c >= '0' && c <= '9') return (int32_t)(c - '0');
  if (c >= 'A' && c <= 'F') return (int32_t)(c - 'A' + 10);
  if (c >= 'a' && c <= 'f') return (int32_t)(c - 'a' + 10);
  return -1;
}
static inline int32_t z3_url_unres(uint32_t c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
}

int32_t portable_multicodec_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t mode) {
  if (mode < 0 || mode > 5 || src_len < 0 || src_len > 65536 || dst_cap < 0 || dst_cap > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mc_in + rpos, off, n);
    rpos += n;
  }

  int32_t op = 0;
  if (mode == 0) {
    /* Base32 encode */
    for (int32_t i = 0; i < src_len; i += 5) {
      if (op + 8 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      int32_t rem = src_len - i;
      uint64_t v = 0u;
      for (int32_t k = 0; k < 5; k++) {
        v = (v << 8) | ((k < rem) ? (uint64_t)z3_mc_in[i + k] : 0u);
      }
      int32_t chars = (rem >= 5) ? 8 : (rem == 4 ? 7 : (rem == 3 ? 5 : (rem == 2 ? 4 : 2)));
      for (int32_t k = 0; k < 8; k++) {
        z3_mc_out[op++] = (k < chars) ? (uint8_t)z3_b32_alpha[(v >> (35 - k * 5)) & 31u] : (uint8_t)'=';
      }
    }
  } else if (mode == 1) {
    /* Base32 decode */
    if ((src_len & 7) != 0) return -KWFEX_GVA_ST_PROT;
    for (int32_t i = 0; i < src_len; i += 8) {
      int32_t pad = 0;
      uint64_t v = 0u;
      for (int32_t k = 0; k < 8; k++) {
        uint32_t c = z3_mc_in[i + k];
        if (c == '=') { pad++; v <<= 5; }
        else {
          if (pad > 0) return -KWFEX_GVA_ST_PROT;
          int32_t d = z3_b32_val(c);
          if (d < 0) return -KWFEX_GVA_ST_PROT;
          v = (v << 5) | (uint64_t)(uint32_t)d;
        }
      }
      int32_t out_n = (pad == 0) ? 5 : (pad == 1 ? 4 : (pad == 3 ? 3 : (pad == 4 ? 2 : (pad == 6 ? 1 : -1))));
      if (out_n < 0 || (i + 8 < src_len && pad != 0)) return -KWFEX_GVA_ST_PROT;
      if (op + out_n > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (int32_t k = 0; k < out_n; k++) z3_mc_out[op++] = (uint8_t)((v >> (32 - k * 8)) & 0xffu);
    }
  } else if (mode == 2) {
    /* Ascii85 encode */
    for (int32_t i = 0; i < src_len; i += 4) {
      int32_t rem = src_len - i;
      int32_t take = rem < 4 ? rem : 4;
      uint32_t v = 0u;
      for (int32_t k = 0; k < 4; k++) v = (v << 8) | ((k < take) ? (uint32_t)z3_mc_in[i + k] : 0u);
      if (take == 4 && v == 0u) {
        if (op + 1 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        z3_mc_out[op++] = (uint8_t)'z';
      } else {
        uint8_t enc[5];
        for (int32_t k = 4; k >= 0; k--) { enc[k] = (uint8_t)((v % 85u) + 33u); v /= 85u; }
        int32_t out_n = (take == 4) ? 5 : (take + 1);
        if (op + out_n > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        for (int32_t k = 0; k < out_n; k++) z3_mc_out[op++] = enc[k];
      }
    }
  } else if (mode == 3) {
    /* Ascii85 decode */
    int32_t i = 0;
    while (i < src_len) {
      uint32_t c = z3_mc_in[i];
      if (c == 'z') {
        if (op + 4 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        z3_mc_out[op++] = 0u; z3_mc_out[op++] = 0u; z3_mc_out[op++] = 0u; z3_mc_out[op++] = 0u;
        i++;
        continue;
      }
      int32_t rem = src_len - i;
      int32_t take = rem < 5 ? rem : 5;
      if (take == 1) return -KWFEX_GVA_ST_PROT;
      uint64_t v = 0u;
      for (int32_t k = 0; k < 5; k++) {
        uint32_t d;
        if (k < take) {
          uint32_t ch = z3_mc_in[i + k];
          if (ch < 33u || ch > 117u) return -KWFEX_GVA_ST_PROT;
          d = ch - 33u;
        } else {
          d = 84u;
        }
        v = v * 85u + d;
      }
      if (v > 0xffffffffULL) return -KWFEX_GVA_ST_PROT;
      int32_t out_n = take - 1;
      if (op + out_n > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (int32_t k = 0; k < out_n; k++) z3_mc_out[op++] = (uint8_t)((v >> (24 - k * 8)) & 0xffu);
      i += take;
    }
  } else if (mode == 4) {
    /* RFC 3986 URL percent-encode */
    for (int32_t i = 0; i < src_len; i++) {
      uint32_t c = z3_mc_in[i];
      if (z3_url_unres(c)) {
        if (op + 1 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        z3_mc_out[op++] = (uint8_t)c;
      } else {
        if (op + 3 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        z3_mc_out[op++] = (uint8_t)'%';
        z3_mc_out[op++] = (uint8_t)z3_hex_up[c >> 4];
        z3_mc_out[op++] = (uint8_t)z3_hex_up[c & 15u];
      }
    }
  } else {
    /* RFC 3986 URL percent-decode */
    int32_t i = 0;
    while (i < src_len) {
      uint32_t c = z3_mc_in[i++];
      if (c == '%') {
        if (i + 1 >= src_len) return -KWFEX_GVA_ST_PROT;
        int32_t hi = z3_hex_val(z3_mc_in[i++]);
        int32_t lo = z3_hex_val(z3_mc_in[i++]);
        if (hi < 0 || lo < 0) return -KWFEX_GVA_ST_PROT;
        c = (uint32_t)((hi << 4) | lo);
      }
      if (op + 1 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mc_out[op++] = (uint8_t)c;
    }
  }

  int32_t wpos = 0;
  while (wpos < op) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, op - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mc_out + wpos, n);
    wpos += n;
  }
  return op;
}

/* ============================================================================
 * Z3_BZIP2_AES128CCM_MORPH_LTO_CHECK:
 *   1. portable_aes128_ccm_guestva:
 *        RFC 3610 AES-128-CCM (L=3, nonce12, tag16, 64 KiB GuestVA, tamper=-8)
 *        reusing aes_sbox_init, aes128_key_expand, aes128_encrypt_block.
 *   2. portable_morph_otsu_256_v128_guestva:
 *        3x3 Morphological Dilate/Erode (v128 u8x16.max/min) + 256-bin Otsu
 *        optimal thresholding over 256x256 grayscale (64 KiB, hits <= 2).
 *   3. portable_bzip2_rle1_mtf_huff_guestva:
 *        Canonical Bzip2 RLE1 + MTF + RUNA/RUNB + length-limited Canonical
 *        Huffman block encoder/decoder round-trip (64 KiB, hits <= 2).
 * ============================================================================ */

static uint8_t z3_ccm_buf[65536];

static inline void z3_ccm_format_ctr(uint8_t a[16], const uint8_t nonce[12], uint32_t ctr) {
  a[0] = 0x02u; /* L' = L - 1 = 2 for L = 3 */
  for (int32_t i = 0; i < 12; i++) a[1 + i] = nonce[i];
  a[13] = (uint8_t)(ctr >> 16);
  a[14] = (uint8_t)(ctr >> 8);
  a[15] = (uint8_t)ctr;
}

static void z3_ccm_cbc_mac(
    const uint8_t rk[176], const uint8_t sbox[256],
    const uint8_t nonce[12], const uint8_t *aad, int32_t aad_len,
    const uint8_t *pt, int32_t msg_len, uint8_t t_out[16]) {
  uint8_t b0[16], x[16], blk[16];
  b0[0] = (uint8_t)((aad_len > 0 ? 0x40u : 0x00u) | 0x38u | 0x02u); /* M'=7 (M=16), L'=2 (L=3) */
  for (int32_t i = 0; i < 12; i++) b0[1 + i] = nonce[i];
  b0[13] = (uint8_t)((uint32_t)msg_len >> 16);
  b0[14] = (uint8_t)((uint32_t)msg_len >> 8);
  b0[15] = (uint8_t)(uint32_t)msg_len;
  aes128_encrypt_block(rk, sbox, b0, x);

  if (aad_len > 0) {
    /* Encode AAD length (2-byte BE, valid for aad_len <= 64 < 0xff00) + bytes */
    int32_t total_a = 2 + aad_len;
    int32_t pos = 0;
    while (pos < total_a) {
      for (int32_t i = 0; i < 16; i++) blk[i] = 0u;
      for (int32_t i = 0; i < 16 && pos + i < total_a; i++) {
        int32_t idx = pos + i;
        if (idx == 0) blk[i] = (uint8_t)((uint32_t)aad_len >> 8);
        else if (idx == 1) blk[i] = (uint8_t)(uint32_t)aad_len;
        else blk[i] = aad[idx - 2];
      }
      for (int32_t i = 0; i < 16; i++) x[i] ^= blk[i];
      aes128_encrypt_block(rk, sbox, x, x);
      pos += 16;
    }
  }

  for (int32_t pos = 0; pos < msg_len; pos += 16) {
    int32_t take = (msg_len - pos < 16) ? (msg_len - pos) : 16;
    for (int32_t i = 0; i < take; i++) x[i] ^= pt[pos + i];
    aes128_encrypt_block(rk, sbox, x, x);
  }
  for (int32_t i = 0; i < 16; i++) t_out[i] = x[i];
}

int32_t portable_aes128_ccm_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t msg_len,
    uint64_t ctrl_va, int32_t aad_len, uint64_t tag16_va, int32_t is_decrypt) {
  if (msg_len < 0 || msg_len > 65536 || aad_len < 0 || aad_len > 64 ||
      (is_decrypt != 0 && is_decrypt != 1)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (msg_len > 0) {
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
  }
  int32_t ctrl_len = 16 + 12 + aad_len;
  if ((pf = kwfex_raw_preflight_read_span(ctrl_va, (uint64_t)(uint32_t)ctrl_len)) != 0) return pf;
  pf = is_decrypt
    ? kwfex_raw_preflight_read_span(tag16_va, 16u)
    : kwfex_raw_preflight_write_span(tag16_va, 16u);
  if (pf != 0) return pf;

  uint8_t ctrl[128], exp_tag[16];
  uint64_t coff = 0u;
  if (kwfex_raw_page_slice_read_span(ctrl_va, ctrl_len, &coff) == ctrl_len) {
    kwfex_back_copy_b2p(ctrl, coff, ctrl_len);
  } else {
    int32_t rc = gva_read_bytes_checked(ctrl_va, ctrl, ctrl_len);
    if (rc != 0) return rc;
  }
  const uint8_t *key = ctrl;
  const uint8_t *nonce = ctrl + 16;
  const uint8_t *aad = ctrl + 28;
  if (is_decrypt) {
    int32_t rc = gva_read_bytes_checked(tag16_va, exp_tag, 16);
    if (rc != 0) return rc;
  }

  int32_t pos = 0;
  while (pos < msg_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, msg_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_ccm_buf + pos, off, n);
    pos += n;
  }

  uint8_t sbox[256], rk[176], a[16], s0[16], ks[16], t[16], tag[16];
  aes_sbox_init(sbox);
  aes128_key_expand(key, sbox, rk);
  z3_ccm_format_ctr(a, nonce, 0u);
  aes128_encrypt_block(rk, sbox, a, s0);

  if (!is_decrypt) {
    z3_ccm_cbc_mac(rk, sbox, nonce, aad, aad_len, z3_ccm_buf, msg_len, t);
    for (int32_t i = 0; i < 16; i++) tag[i] = (uint8_t)(t[i] ^ s0[i]);
    uint32_t ctr = 1u;
    for (int32_t p = 0; p < msg_len; p += 16) {
      z3_ccm_format_ctr(a, nonce, ctr++);
      aes128_encrypt_block(rk, sbox, a, ks);
      int32_t take = (msg_len - p < 16) ? (msg_len - p) : 16;
      for (int32_t i = 0; i < take; i++) z3_ccm_buf[p + i] ^= ks[i];
    }
    uint64_t doff = 0u;
    int32_t ask = msg_len + ((tag16_va == dst_va + (uint64_t)(uint32_t)msg_len) ? 16 : 0);
    if (msg_len > 0 && kwfex_raw_page_slice_write_span(dst_va, ask, &doff) == ask && ask == msg_len + 16) {
      kwfex_back_copy_p2b(doff, z3_ccm_buf, msg_len);
      kwfex_back_copy_p2b(doff + (uint64_t)(uint32_t)msg_len, tag, 16);
      return KWFEX_GVA_ST_OK;
    }
    int32_t wpos = 0;
    while (wpos < msg_len) {
      uint64_t off = 0u;
      int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, msg_len - wpos, &off);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_copy_p2b(off, z3_ccm_buf + wpos, n);
      wpos += n;
    }
    return gva_write_bytes_checked(tag16_va, tag, 16);
  }

  /* Decrypt into private buffer, verify tag BEFORE any dst write */
  uint32_t ctr = 1u;
  for (int32_t p = 0; p < msg_len; p += 16) {
    z3_ccm_format_ctr(a, nonce, ctr++);
    aes128_encrypt_block(rk, sbox, a, ks);
    int32_t take = (msg_len - p < 16) ? (msg_len - p) : 16;
    for (int32_t i = 0; i < take; i++) z3_ccm_buf[p + i] ^= ks[i];
  }
  z3_ccm_cbc_mac(rk, sbox, nonce, aad, aad_len, z3_ccm_buf, msg_len, t);
  uint8_t diff = 0u;
  for (int32_t i = 0; i < 16; i++) diff |= (uint8_t)((t[i] ^ s0[i]) ^ exp_tag[i]);
  if (diff != 0u) return -8;

  int32_t wpos = 0;
  while (wpos < msg_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, msg_len - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_ccm_buf + wpos, n);
    wpos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- 3x3 Morphological Dilate/Erode (v128) + Otsu threshold (256x256) --- */
static uint8_t z3_mo_src[65536];
static uint8_t z3_mo_dst[65536];

int32_t portable_morph_otsu_256_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height, int32_t mode) {
  if ((mode != 0 && mode != 1) || width < 4 || height < 4 || width > 256 || height > 256) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t total = (uint32_t)width * (uint32_t)height;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)total)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)total)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)total) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)total - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mo_src + pos, off, n);
    pos += n;
  }

  uint32_t hist[256];
  for (int32_t i = 0; i < 256; i++) hist[i] = 0u;

  for (int32_t y = 0; y < height; y++) {
    int32_t y0 = (y > 0) ? (y - 1) : 0;
    int32_t y2 = (y + 1 < height) ? (y + 1) : (height - 1);
    const uint8_t *r0 = z3_mo_src + y0 * width;
    const uint8_t *r1 = z3_mo_src + y * width;
    const uint8_t *r2 = z3_mo_src + y2 * width;
    uint8_t *dr = z3_mo_dst + y * width;

    /* Left border x=0 */
    {
      uint8_t a = r0[0];
      const uint8_t vals[5] = { r0[1], r1[0], r1[1], r2[0], r2[1] };
      for (int32_t k = 0; k < 5; k++) {
        if (mode == 0) { if (vals[k] > a) a = vals[k]; }
        else { if (vals[k] < a) a = vals[k]; }
      }
      dr[0] = a;
    }
    int32_t x = 1;
#ifdef __wasm_simd128__
    if (mode == 0) {
      for (; x + 17 <= width; x += 16) {
        v128_t m = wasm_u8x16_max(wasm_v128_load(r0 + x - 1), wasm_v128_load(r0 + x));
        m = wasm_u8x16_max(m, wasm_v128_load(r0 + x + 1));
        m = wasm_u8x16_max(m, wasm_v128_load(r1 + x - 1));
        m = wasm_u8x16_max(m, wasm_v128_load(r1 + x));
        m = wasm_u8x16_max(m, wasm_v128_load(r1 + x + 1));
        m = wasm_u8x16_max(m, wasm_v128_load(r2 + x - 1));
        m = wasm_u8x16_max(m, wasm_v128_load(r2 + x));
        m = wasm_u8x16_max(m, wasm_v128_load(r2 + x + 1));
        wasm_v128_store(dr + x, m);
      }
    } else {
      for (; x + 17 <= width; x += 16) {
        v128_t m = wasm_u8x16_min(wasm_v128_load(r0 + x - 1), wasm_v128_load(r0 + x));
        m = wasm_u8x16_min(m, wasm_v128_load(r0 + x + 1));
        m = wasm_u8x16_min(m, wasm_v128_load(r1 + x - 1));
        m = wasm_u8x16_min(m, wasm_v128_load(r1 + x));
        m = wasm_u8x16_min(m, wasm_v128_load(r1 + x + 1));
        m = wasm_u8x16_min(m, wasm_v128_load(r2 + x - 1));
        m = wasm_u8x16_min(m, wasm_v128_load(r2 + x));
        m = wasm_u8x16_min(m, wasm_v128_load(r2 + x + 1));
        wasm_v128_store(dr + x, m);
      }
    }
#endif
    for (; x < width; x++) {
      int32_t xl = x - 1;
      int32_t xr = (x + 1 < width) ? (x + 1) : (width - 1);
      uint8_t a = r0[xl];
      const uint8_t vals[8] = { r0[x], r0[xr], r1[xl], r1[x], r1[xr], r2[xl], r2[x], r2[xr] };
      for (int32_t k = 0; k < 8; k++) {
        if (mode == 0) { if (vals[k] > a) a = vals[k]; }
        else { if (vals[k] < a) a = vals[k]; }
      }
      dr[x] = a;
    }
    for (int32_t c = 0; c < width; c++) hist[dr[c]]++;
  }

  /* Otsu between-class variance maximization */
  double sum_all = 0.0;
  for (int32_t t = 0; t < 256; t++) sum_all += (double)t * (double)hist[t];
  double sum_b = 0.0, best_var = -1.0;
  uint32_t w_b = 0u;
  int32_t best_t = 0;
  for (int32_t t = 0; t < 256; t++) {
    w_b += hist[t];
    if (w_b == 0u) continue;
    uint32_t w_f = total - w_b;
    if (w_f == 0u) break;
    sum_b += (double)t * (double)hist[t];
    double m_b = sum_b / (double)w_b;
    double m_f = (sum_all - sum_b) / (double)w_f;
    double diff = m_b - m_f;
    double var = (double)w_b * (double)w_f * diff * diff;
    if (var > best_var) { best_var = var; best_t = t; }
  }

  pos = 0;
  while (pos < (int32_t)total) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)total - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mo_dst + pos, n);
    pos += n;
  }
  return best_t;
}

/* --- Canonical Bzip2 RLE1 + MTF + RUNA/RUNB + Canonical Huffman (64 KiB) --- */
static uint8_t z3_bz_in[65536];
static uint8_t z3_bz_out[65536];
static uint8_t z3_bz_rle[82000];
static uint16_t z3_bz_sym[82000];

static void z3_bz_build_lens(const uint32_t freq[258], uint8_t lens[258]) {
  int32_t active[258], na = 0;
  for (int32_t i = 0; i < 258; i++) {
    lens[i] = 0u;
    if (freq[i] > 0u) active[na++] = i;
  }
  if (na == 0) return;
  if (na == 1) { lens[active[0]] = 1u; return; }

  /* Build Huffman tree in flat array (max 515 nodes) */
  uint32_t wt[516];
  int32_t par[516], used[516];
  for (int32_t i = 0; i < 516; i++) { wt[i] = 0u; par[i] = -1; used[i] = 0; }
  for (int32_t i = 0; i < na; i++) wt[i] = freq[active[i]];
  int32_t nn = na;
  for (int32_t step = 0; step < na - 1; step++) {
    int32_t m1 = -1, m2 = -1;
    for (int32_t i = 0; i < nn; i++) {
      if (used[i]) continue;
      if (m1 < 0 || wt[i] < wt[m1]) { m2 = m1; m1 = i; }
      else if (m2 < 0 || wt[i] < wt[m2]) { m2 = i; }
    }
    used[m1] = 1; used[m2] = 1;
    par[m1] = nn; par[m2] = nn;
    wt[nn] = wt[m1] + wt[m2];
    nn++;
  }
  uint32_t kraft = 0u;
  for (int32_t i = 0; i < na; i++) {
    int32_t d = 0, cur = i;
    while (par[cur] >= 0) { d++; cur = par[cur]; }
    if (d > 16) d = 16;
    lens[active[i]] = (uint8_t)d;
    kraft += 1u << (16 - d);
  }
  /* Adjust Kraft sum to exact 65536 (16-bit cap) */
  while (kraft > 65536u) {
    int32_t best = -1;
    for (int32_t i = 0; i < na; i++) {
      uint32_t l = lens[active[i]];
      if (l < 16u && (best < 0 || l > lens[active[best]])) best = i;
    }
    int32_t s = active[best];
    kraft -= 1u << (16u - lens[s] - 1u);
    lens[s]++;
  }
  while (kraft < 65536u) {
    uint32_t gap = 65536u - kraft;
    int32_t best = -1;
    for (int32_t i = 0; i < na; i++) {
      uint32_t l = lens[active[i]];
      if (l > 1u && (1u << (16u - l)) <= gap && (best < 0 || l < lens[active[best]])) best = i;
    }
    int32_t s = active[best];
    kraft += 1u << (16u - lens[s]);
    lens[s]--;
  }
}

int32_t portable_bzip2_rle1_mtf_huff_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t mode) {
  if (mode < 0 || mode > 1 || src_len < 0 || src_len > 65536 || dst_cap < 0 || dst_cap > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_bz_in + rpos, off, n);
    rpos += n;
  }

  int32_t op = 0;
  if (mode == 0) {
    if (dst_cap < 262) return -KWFEX_GVA_ST_OVERFLOW;
    /* 1. Bzip2 RLE1 */
    int32_t rlen = 0, ip = 0;
    while (ip < src_len) {
      uint8_t c = z3_bz_in[ip];
      int32_t run = 1;
      while (ip + run < src_len && z3_bz_in[ip + run] == c && run < 259) run++;
      if (run >= 4) {
        z3_bz_rle[rlen++] = c; z3_bz_rle[rlen++] = c;
        z3_bz_rle[rlen++] = c; z3_bz_rle[rlen++] = c;
        z3_bz_rle[rlen++] = (uint8_t)(run - 4);
      } else {
        for (int32_t k = 0; k < run; k++) z3_bz_rle[rlen++] = c;
      }
      ip += run;
    }

    /* 2. MTF + RUNA/RUNB bijective zero-run encoding */
    uint8_t mtf[256];
    for (int32_t i = 0; i < 256; i++) mtf[i] = (uint8_t)i;
    int32_t nsym = 0;
    uint32_t zrun = 0u;
    uint32_t freq[258];
    for (int32_t i = 0; i < 258; i++) freq[i] = 0u;
    for (int32_t i = 0; i < rlen; i++) {
      uint8_t c = z3_bz_rle[i];
      int32_t idx = 0;
      while (mtf[idx] != c) idx++;
      for (int32_t j = idx; j > 0; j--) mtf[j] = mtf[j - 1];
      mtf[0] = c;
      if (idx == 0) {
        zrun++;
      } else {
        while (zrun > 0u) {
          zrun--;
          uint16_t sym = (uint16_t)(zrun & 1u);
          z3_bz_sym[nsym++] = sym; freq[sym]++;
          zrun >>= 1;
        }
        uint16_t sym = (uint16_t)(idx + 1);
        z3_bz_sym[nsym++] = sym; freq[sym]++;
      }
    }
    while (zrun > 0u) {
      zrun--;
      uint16_t sym = (uint16_t)(zrun & 1u);
      z3_bz_sym[nsym++] = sym; freq[sym]++;
      zrun >>= 1;
    }
    z3_bz_sym[nsym++] = 257u; freq[257]++;

    /* 3. Length-limited canonical Huffman */
    uint8_t lens[258];
    z3_bz_build_lens(freq, lens);
    uint16_t count[17], next_code[17], code_tbl[258];
    for (int32_t i = 0; i <= 16; i++) { count[i] = 0u; next_code[i] = 0u; }
    for (int32_t i = 0; i < 258; i++) count[lens[i]]++;
    count[0] = 0u;
    uint32_t code = 0u;
    for (int32_t b = 1; b <= 16; b++) {
      code = (code + count[b - 1]) << 1;
      next_code[b] = (uint16_t)code;
    }
    for (int32_t i = 0; i < 258; i++) {
      if (lens[i] > 0u) code_tbl[i] = next_code[lens[i]]++;
    }

    put_le32_u8(z3_bz_out, (uint32_t)src_len);
    for (int32_t i = 0; i < 258; i++) z3_bz_out[4 + i] = lens[i];
    op = 262;
    uint32_t bitbuf = 0u;
    int32_t bits = 0;
    for (int32_t i = 0; i < nsym; i++) {
      uint16_t s = z3_bz_sym[i];
      int32_t l = (int32_t)lens[s];
      bitbuf = (bitbuf << l) | (uint32_t)code_tbl[s];
      bits += l;
      while (bits >= 8) {
        if (op >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        bits -= 8;
        z3_bz_out[op++] = (uint8_t)(bitbuf >> bits);
      }
    }
    if (bits > 0) {
      if (op >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_bz_out[op++] = (uint8_t)(bitbuf << (8 - bits));
    }
  } else {
    if (src_len < 262) return -KWFEX_GVA_ST_PROT;
    uint32_t orig_len = load_le32_u8(z3_bz_in);
    if (orig_len > (uint32_t)dst_cap || orig_len > 65536u) return -KWFEX_GVA_ST_OVERFLOW;
    uint8_t lens[258];
    uint16_t count[17], first_code[17], first_sym[17], syms[258];
    for (int32_t i = 0; i <= 16; i++) count[i] = 0u;
    for (int32_t i = 0; i < 258; i++) {
      lens[i] = z3_bz_in[4 + i];
      if (lens[i] > 16u) return -KWFEX_GVA_ST_PROT;
      count[lens[i]]++;
    }
    count[0] = 0u;
    uint32_t code = 0u;
    uint16_t off_s = 0u;
    for (int32_t b = 1; b <= 16; b++) {
      code = (code + count[b - 1]) << 1;
      first_code[b] = (uint16_t)code;
      first_sym[b] = off_s;
      off_s = (uint16_t)(off_s + count[b]);
    }
    uint16_t cur_off[17];
    for (int32_t b = 1; b <= 16; b++) cur_off[b] = first_sym[b];
    for (int32_t i = 0; i < 258; i++) {
      if (lens[i] > 0u) syms[cur_off[lens[i]]++] = (uint16_t)i;
    }

    /* Decode Huffman -> reverse RUNA/RUNB -> reverse MTF -> z3_bz_rle */
    uint8_t mtf[256];
    for (int32_t i = 0; i < 256; i++) mtf[i] = (uint8_t)i;
    int32_t bp = 262, bits = 0, rlen = 0;
    uint32_t bitbuf = 0u, zrun = 0u, zpow = 1u;
    for (;;) {
      uint32_t cur = 0u;
      int32_t sym = -1;
      for (int32_t len = 1; len <= 16; len++) {
        if (bits == 0) {
          if (bp >= src_len) return -KWFEX_GVA_ST_PROT;
          bitbuf = z3_bz_in[bp++];
          bits = 8;
        }
        bits--;
        cur = (cur << 1) | ((bitbuf >> bits) & 1u);
        uint32_t c_cnt = count[len];
        if (c_cnt > 0u && cur >= first_code[len] && cur < (uint32_t)first_code[len] + c_cnt) {
          sym = (int32_t)syms[first_sym[len] + (cur - first_code[len])];
          break;
        }
      }
      if (sym < 0) return -KWFEX_GVA_ST_PROT;
      if (sym == 0 || sym == 1) {
        zrun += (uint32_t)(sym + 1) * zpow;
        zpow <<= 1;
        if (zrun > 82000u) return -KWFEX_GVA_ST_OVERFLOW;
        continue;
      }
      if (zrun > 0u) {
        if (rlen + (int32_t)zrun > 82000) return -KWFEX_GVA_ST_OVERFLOW;
        uint8_t zc = mtf[0];
        for (uint32_t k = 0u; k < zrun; k++) z3_bz_rle[rlen++] = zc;
        zrun = 0u; zpow = 1u;
      }
      if (sym == 257) break;
      int32_t idx = sym - 1;
      if (idx <= 0 || idx >= 256 || rlen >= 82000) return -KWFEX_GVA_ST_PROT;
      uint8_t c = mtf[idx];
      for (int32_t j = idx; j > 0; j--) mtf[j] = mtf[j - 1];
      mtf[0] = c;
      z3_bz_rle[rlen++] = c;
    }

    /* Reverse Bzip2 RLE1 -> z3_bz_out */
    int32_t rp = 0, run = 0, prev = -1;
    while (rp < rlen) {
      uint8_t c = z3_bz_rle[rp++];
      if (op >= (int32_t)orig_len) return -KWFEX_GVA_ST_OVERFLOW;
      z3_bz_out[op++] = c;
      if ((int32_t)c == prev) {
        run++;
        if (run == 4) {
          if (rp >= rlen) return -KWFEX_GVA_ST_PROT;
          int32_t extra = (int32_t)z3_bz_rle[rp++];
          if (op + extra > (int32_t)orig_len) return -KWFEX_GVA_ST_OVERFLOW;
          for (int32_t k = 0; k < extra; k++) z3_bz_out[op++] = c;
          run = 0; prev = -1;
        }
      } else {
        prev = (int32_t)c; run = 1;
      }
    }
    if (op != (int32_t)orig_len) return -KWFEX_GVA_ST_PROT;
  }

  int32_t wpos = 0;
  while (wpos < op) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, op - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_bz_out + wpos, n);
    wpos += n;
  }
  return op;
}

/* ============================================================================
 * Z3_LZW_GCMSIV_BICUBIC_LTO_CHECK:
 *   1. portable_lzw_gif_guestva:
 *        GIF/TIFF LZW variable-width (9..12-bit, CLEAR=256, EOI=257) codec
 *        round-trip (64 KiB GuestVA, hits <= 2, malformed=-2).
 *   2. portable_aes256_gcmsiv_guestva:
 *        RFC 8452 AES-256-GCM-SIV (POLYVAL GF(2^128) + key derivation +
 *        nonce-misuse-resistant AEAD, 64 KiB GuestVA, tamper=-8).
 *   3. portable_bicubic_rgba_v128_guestva:
 *        2D Catmull-Rom (a=-0.5) Bicubic RGBA8888 resampler (128x128 -> 96x96,
 *        pure f32x4 SIMD, zero extract_lane/replace_lane, hits <= 2).
 * ============================================================================ */

/* --- GIF/TIFF LZW 9..12-bit variable-width codec (CLEAR=256, EOI=257) --- */
static uint8_t z3_lzw_in[65536];
static uint8_t z3_lzw_out[65536];
static uint32_t z3_lzw_ht_key[8192];
static int16_t z3_lzw_ht_val[8192];
static int16_t z3_lzw_pref[4096];
static uint8_t z3_lzw_suff[4096];
static uint8_t z3_lzw_stk[4096];

static inline int32_t z3_lzw_emit(uint32_t code, int32_t code_bits, uint32_t *bitbuf, int32_t *bits, int32_t *op, int32_t dst_cap) {
  *bitbuf |= code << (uint32_t)(*bits);
  *bits += code_bits;
  while (*bits >= 8) {
    if (*op >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
    z3_lzw_out[(*op)++] = (uint8_t)(*bitbuf & 0xffu);
    *bitbuf >>= 8;
    *bits -= 8;
  }
  return 0;
}

int32_t portable_lzw_gif_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t mode) {
  if (mode < 0 || mode > 1 || src_len < 0 || src_len > 65536 || dst_cap < 0 || dst_cap > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_lzw_in + rpos, off, n);
    rpos += n;
  }

  int32_t op = 0;
  if (mode == 0) {
    for (int32_t i = 0; i < 8192; i++) z3_lzw_ht_key[i] = 0xffffffffu;
    uint32_t bitbuf = 0u;
    int32_t bits = 0, code_bits = 9, next_code = 258, rc;
    if ((rc = z3_lzw_emit(256u, code_bits, &bitbuf, &bits, &op, dst_cap)) != 0) return rc;
    if (src_len > 0) {
      int32_t prefix = (int32_t)z3_lzw_in[0];
      for (int32_t i = 1; i < src_len; i++) {
        uint32_t c = z3_lzw_in[i];
        uint32_t key = ((uint32_t)prefix << 8) | c;
        uint32_t slot = (key * 2654435761u) >> 19;
        int32_t found = -1;
        while (z3_lzw_ht_key[slot] != 0xffffffffu) {
          if (z3_lzw_ht_key[slot] == key) { found = (int32_t)z3_lzw_ht_val[slot]; break; }
          slot = (slot + 1u) & 8191u;
        }
        if (found >= 0) {
          prefix = found;
        } else {
          if ((rc = z3_lzw_emit((uint32_t)prefix, code_bits, &bitbuf, &bits, &op, dst_cap)) != 0) return rc;
          if (next_code < 4096) {
            z3_lzw_ht_key[slot] = key;
            z3_lzw_ht_val[slot] = (int16_t)next_code++;
            if (next_code > (1 << code_bits) && code_bits < 12) code_bits++;
          } else {
            if ((rc = z3_lzw_emit(256u, code_bits, &bitbuf, &bits, &op, dst_cap)) != 0) return rc;
            for (int32_t h = 0; h < 8192; h++) z3_lzw_ht_key[h] = 0xffffffffu;
            next_code = 258;
            code_bits = 9;
          }
          prefix = (int32_t)c;
        }
      }
      if ((rc = z3_lzw_emit((uint32_t)prefix, code_bits, &bitbuf, &bits, &op, dst_cap)) != 0) return rc;
    }
    if ((rc = z3_lzw_emit(257u, code_bits, &bitbuf, &bits, &op, dst_cap)) != 0) return rc;
    if (bits > 0) {
      if (op >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_lzw_out[op++] = (uint8_t)(bitbuf & 0xffu);
    }
  } else {
    int32_t bp = 0, bits = 0, code_bits = 9, next_code = 258, prev = -1;
    uint32_t bitbuf = 0u;
    int32_t got_eoi = 0;
    for (;;) {
      while (bits < code_bits) {
        if (bp >= src_len) return -KWFEX_GVA_ST_PROT;
        bitbuf |= ((uint32_t)z3_lzw_in[bp++]) << (uint32_t)bits;
        bits += 8;
      }
      uint32_t code = bitbuf & ((1u << (uint32_t)code_bits) - 1u);
      bitbuf >>= (uint32_t)code_bits;
      bits -= code_bits;
      if (code == 257u) { got_eoi = 1; break; }
      if (code == 256u) {
        next_code = 258;
        code_bits = 9;
        prev = -1;
        continue;
      }
      if ((int32_t)code >= 4096 || (int32_t)code > next_code) return -KWFEX_GVA_ST_PROT;
      if (prev < 0) {
        if (code >= 256u) return -KWFEX_GVA_ST_PROT;
        if (op >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        z3_lzw_out[op++] = (uint8_t)code;
        prev = (int32_t)code;
        continue;
      }
      int32_t sp = 0;
      uint32_t cur = code;
      if ((int32_t)cur == next_code) {
        /* KwKwK special case */
        uint32_t tmp = (uint32_t)prev;
        while (tmp >= 256u) {
          if (sp >= 4095) return -KWFEX_GVA_ST_PROT;
          z3_lzw_stk[sp++] = z3_lzw_suff[tmp];
          tmp = (uint32_t)z3_lzw_pref[tmp];
        }
        uint8_t first = (uint8_t)tmp;
        if (op + sp + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        z3_lzw_out[op++] = first;
        for (int32_t k = sp - 1; k >= 0; k--) z3_lzw_out[op++] = z3_lzw_stk[k];
        z3_lzw_out[op++] = first;
        if (next_code < 4096) {
          z3_lzw_pref[next_code] = (int16_t)prev;
          z3_lzw_suff[next_code] = first;
          next_code++;
          if (next_code == (1 << code_bits) && code_bits < 12) code_bits++;
        }
        prev = (int32_t)code;
        continue;
      }
      while (cur >= 256u) {
        if (sp >= 4095) return -KWFEX_GVA_ST_PROT;
        z3_lzw_stk[sp++] = z3_lzw_suff[cur];
        cur = (uint32_t)z3_lzw_pref[cur];
      }
      uint8_t first = (uint8_t)cur;
      if (op + sp + 1 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_lzw_out[op++] = first;
      for (int32_t k = sp - 1; k >= 0; k--) z3_lzw_out[op++] = z3_lzw_stk[k];
      if (next_code < 4096) {
        z3_lzw_pref[next_code] = (int16_t)prev;
        z3_lzw_suff[next_code] = first;
        next_code++;
        if (next_code == (1 << code_bits) && code_bits < 12) code_bits++;
      }
      prev = (int32_t)code;
    }
    if (!got_eoi) return -KWFEX_GVA_ST_PROT;
  }

  int32_t wpos = 0;
  while (wpos < op) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, op - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_lzw_out + wpos, n);
    wpos += n;
  }
  return op;
}

/* --- RFC 8452 AES-256-GCM-SIV (POLYVAL GF(2^128) + 64 KiB AEAD) --- */
static uint8_t z3_siv_buf[65536];

static void z3_polyval_mul(uint8_t s[16], const uint8_t blk[16], const uint8_t h[16]) {
  uint8_t a[16];
  for (int32_t i = 0; i < 16; i++) a[i] = (uint8_t)(s[i] ^ blk[i]);
  uint64_t h0 = load_le64_u8(h), h1 = load_le64_u8(h + 8);
  uint64_t r0 = 0u, r1 = 0u;
  /* dot(a, h) = a * h * x^-128 mod (x^128 + x^127 + x^126 + x^121 + 1) */
  for (int32_t i = 0; i < 128; i++) {
    uint64_t mask = 0u - (uint64_t)((a[i >> 3] >> (i & 7)) & 1u);
    r0 ^= h0 & mask;
    r1 ^= h1 & mask;
    uint64_t lsb = r0 & 1u;
    r0 = (r0 >> 1) | (r1 << 63);
    r1 = (r1 >> 1) ^ ((0u - lsb) & 0xe100000000000000ULL);
  }
  put_le64_u8(s, r0);
  put_le64_u8(s + 8, r1);
}

static void z3_gcmsiv_tag(
    const uint8_t enc_rk[240], const uint8_t sbox[256], const uint8_t auth_key[16],
    const uint8_t nonce[12], const uint8_t *aad, int32_t aad_len,
    const uint8_t *pt, int32_t msg_len, uint8_t tag[16]) {
  uint8_t s[16] = {0}, blk[16];
  for (int32_t pos = 0; pos < aad_len; pos += 16) {
    for (int32_t i = 0; i < 16; i++) blk[i] = 0u;
    int32_t take = (aad_len - pos < 16) ? (aad_len - pos) : 16;
    for (int32_t i = 0; i < take; i++) blk[i] = aad[pos + i];
    z3_polyval_mul(s, blk, auth_key);
  }
  for (int32_t pos = 0; pos < msg_len; pos += 16) {
    for (int32_t i = 0; i < 16; i++) blk[i] = 0u;
    int32_t take = (msg_len - pos < 16) ? (msg_len - pos) : 16;
    for (int32_t i = 0; i < take; i++) blk[i] = pt[pos + i];
    z3_polyval_mul(s, blk, auth_key);
  }
  put_le64_u8(blk, (uint64_t)(uint32_t)aad_len * 8ULL);
  put_le64_u8(blk + 8, (uint64_t)(uint32_t)msg_len * 8ULL);
  z3_polyval_mul(s, blk, auth_key);
  for (int32_t i = 0; i < 12; i++) s[i] ^= nonce[i];
  s[15] &= 0x7fu;
  z3_aes256_encrypt_block(enc_rk, sbox, s, tag);
}

static void z3_gcmsiv_ctr(
    const uint8_t enc_rk[240], const uint8_t sbox[256], const uint8_t tag[16],
    uint8_t *buf, int32_t msg_len) {
  uint8_t ctr[16], ks[16];
  for (int32_t i = 0; i < 16; i++) ctr[i] = tag[i];
  ctr[15] |= 0x80u;
  uint32_t c0 = load_le32_u8(ctr);
  for (int32_t pos = 0; pos < msg_len; pos += 16) {
    put_le32_u8(ctr, c0++);
    z3_aes256_encrypt_block(enc_rk, sbox, ctr, ks);
    int32_t take = (msg_len - pos < 16) ? (msg_len - pos) : 16;
    for (int32_t i = 0; i < take; i++) buf[pos + i] ^= ks[i];
  }
}

int32_t portable_aes256_gcmsiv_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t msg_len,
    uint64_t ctrl_va, int32_t aad_len, uint64_t tag16_va, int32_t is_decrypt) {
  if (msg_len < 0 || msg_len > 65536 || aad_len < 0 || aad_len > 64 ||
      (is_decrypt != 0 && is_decrypt != 1)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (msg_len > 0) {
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
  }
  int32_t ctrl_len = 32 + 12 + aad_len;
  if ((pf = kwfex_raw_preflight_read_span(ctrl_va, (uint64_t)(uint32_t)ctrl_len)) != 0) return pf;
  pf = is_decrypt
    ? kwfex_raw_preflight_read_span(tag16_va, 16u)
    : kwfex_raw_preflight_write_span(tag16_va, 16u);
  if (pf != 0) return pf;

  uint8_t ctrl[128], exp_tag[16];
  uint64_t coff = 0u;
  if (kwfex_raw_page_slice_read_span(ctrl_va, ctrl_len, &coff) == ctrl_len) {
    kwfex_back_copy_b2p(ctrl, coff, ctrl_len);
  } else {
    int32_t rc = gva_read_bytes_checked(ctrl_va, ctrl, ctrl_len);
    if (rc != 0) return rc;
  }
  const uint8_t *kgk = ctrl;
  const uint8_t *nonce = ctrl + 32;
  const uint8_t *aad = ctrl + 44;
  if (is_decrypt) {
    int32_t rc = gva_read_bytes_checked(tag16_va, exp_tag, 16);
    if (rc != 0) return rc;
  }

  int32_t pos = 0;
  while (pos < msg_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, msg_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_siv_buf + pos, off, n);
    pos += n;
  }

  /* Derive 16-byte msg_auth_key + 32-byte msg_enc_key (RFC 8452 §4) */
  uint8_t sbox[256], rk[240], enc_rk[240], auth_key[16], enc_key[32], inb[16], outb[16];
  aes_sbox_init(sbox);
  z3_aes256_key_expand(kgk, sbox, rk);
  for (int32_t i = 0; i < 12; i++) inb[4 + i] = nonce[i];
  for (uint32_t bi = 0u; bi < 6u; bi++) {
    put_le32_u8(inb, bi);
    z3_aes256_encrypt_block(rk, sbox, inb, outb);
    if (bi < 2u) {
      for (int32_t k = 0; k < 8; k++) auth_key[bi * 8u + (uint32_t)k] = outb[k];
    } else {
      for (int32_t k = 0; k < 8; k++) enc_key[(bi - 2u) * 8u + (uint32_t)k] = outb[k];
    }
  }
  z3_aes256_key_expand(enc_key, sbox, enc_rk);

  uint8_t tag[16];
  if (!is_decrypt) {
    z3_gcmsiv_tag(enc_rk, sbox, auth_key, nonce, aad, aad_len, z3_siv_buf, msg_len, tag);
    z3_gcmsiv_ctr(enc_rk, sbox, tag, z3_siv_buf, msg_len);
    uint64_t doff = 0u;
    int32_t ask = msg_len + ((tag16_va == dst_va + (uint64_t)(uint32_t)msg_len) ? 16 : 0);
    if (msg_len > 0 && kwfex_raw_page_slice_write_span(dst_va, ask, &doff) == ask && ask == msg_len + 16) {
      kwfex_back_copy_p2b(doff, z3_siv_buf, msg_len);
      kwfex_back_copy_p2b(doff + (uint64_t)(uint32_t)msg_len, tag, 16);
      return KWFEX_GVA_ST_OK;
    }
    int32_t wpos = 0;
    while (wpos < msg_len) {
      uint64_t off = 0u;
      int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, msg_len - wpos, &off);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_copy_p2b(off, z3_siv_buf + wpos, n);
      wpos += n;
    }
    return gva_write_bytes_checked(tag16_va, tag, 16);
  }

  /* Decrypt into private buffer, verify tag BEFORE any dst write */
  z3_gcmsiv_ctr(enc_rk, sbox, exp_tag, z3_siv_buf, msg_len);
  z3_gcmsiv_tag(enc_rk, sbox, auth_key, nonce, aad, aad_len, z3_siv_buf, msg_len, tag);
  uint8_t diff = 0u;
  for (int32_t i = 0; i < 16; i++) diff |= (uint8_t)(tag[i] ^ exp_tag[i]);
  if (diff != 0u) return -8;

  int32_t wpos = 0;
  while (wpos < msg_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, msg_len - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_siv_buf + wpos, n);
    wpos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- 2D Catmull-Rom (a=-0.5) Bicubic RGBA8888 resampler (f32x4 SIMD) --- */
static uint8_t z3_bc_src[65536];
static uint8_t z3_bc_dst[65536];
static int32_t z3_bc_xi[128][4];
static float z3_bc_xw[128][4];
static int32_t z3_bc_yi[128][4];
static float z3_bc_yw[128][4];

static float z3_catmull_rom(float x) {
  float t = (x < 0.0f) ? -x : x;
  if (t < 1.0f) return ((1.5f * t - 2.5f) * t) * t + 1.0f;
  if (t < 2.0f) return ((-0.5f * t + 2.5f) * t - 4.0f) * t + 2.0f;
  return 0.0f;
}

static void z3_bc_axis(int32_t src_n, int32_t dst_n, int32_t idx[][4], float wt[][4]) {
  float scale = (float)src_n / (float)dst_n;
  for (int32_t p = 0; p < dst_n; p++) {
    float pos = ((float)p + 0.5f) * scale - 0.5f;
    int32_t base = (int32_t)pos;
    if ((float)base > pos) base--;
    float frac = pos - (float)base;
    for (int32_t k = 0; k < 4; k++) {
      int32_t s = base + (k - 1);
      if (s < 0) s = 0;
      else if (s >= src_n) s = src_n - 1;
      idx[p][k] = s;
      wt[p][k] = z3_catmull_rom(frac - (float)(k - 1));
    }
  }
}

int32_t portable_bicubic_rgba_v128_guestva(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h,
    uint64_t src_va, int32_t src_w, int32_t src_h) {
  if (src_w < 4 || src_h < 4 || src_w > 128 || src_h > 128 ||
      dst_w < 2 || dst_h < 2 || dst_w > 128 || dst_h > 128) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t src_bytes = (uint32_t)src_w * (uint32_t)src_h * 4u;
  uint32_t dst_bytes = (uint32_t)dst_w * (uint32_t)dst_h * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)src_bytes)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)src_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)src_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_bc_src + pos, off, n);
    pos += n;
  }

  z3_bc_axis(src_w, dst_w, z3_bc_xi, z3_bc_xw);
  z3_bc_axis(src_h, dst_h, z3_bc_yi, z3_bc_yw);

#ifdef __wasm_simd128__
  const v128_t v_zero = wasm_f32x4_splat(0.0f);
  const v128_t v_255  = wasm_f32x4_splat(255.0f);
  const v128_t v_half = wasm_f32x4_splat(0.5f);
#endif
  for (int32_t dy = 0; dy < dst_h; dy++) {
    for (int32_t dx = 0; dx < dst_w; dx++) {
#ifdef __wasm_simd128__
      v128_t acc = v_zero;
      for (int32_t ky = 0; ky < 4; ky++) {
        const uint8_t *srow = z3_bc_src + z3_bc_yi[dy][ky] * src_w * 4;
        v128_t row = v_zero;
        for (int32_t kx = 0; kx < 4; kx++) {
          uint32_t px32 = load_le32_u8(srow + z3_bc_xi[dx][kx] * 4);
          v128_t p8 = wasm_i32x4_splat((int32_t)px32);
          v128_t pf32 = wasm_f32x4_convert_i32x4(
              wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(p8)));
          row = wasm_f32x4_add(row, wasm_f32x4_mul(pf32, wasm_f32x4_splat(z3_bc_xw[dx][kx])));
        }
        acc = wasm_f32x4_add(acc, wasm_f32x4_mul(row, wasm_f32x4_splat(z3_bc_yw[dy][ky])));
      }
      acc = wasm_f32x4_min(wasm_f32x4_max(acc, v_zero), v_255);
      v128_t i32 = wasm_i32x4_trunc_sat_f32x4(wasm_f32x4_add(acc, v_half));
      v128_t i16 = wasm_i16x8_narrow_i32x4(i32, i32);
      v128_t u8 = wasm_u8x16_narrow_i16x8(i16, i16);
      wasm_v128_store32_lane((void *)(z3_bc_dst + (dy * dst_w + dx) * 4), u8, 0);
#else
      float acc[4] = {0.0f, 0.0f, 0.0f, 0.0f};
      for (int32_t ky = 0; ky < 4; ky++) {
        const uint8_t *srow = z3_bc_src + z3_bc_yi[dy][ky] * src_w * 4;
        float row[4] = {0.0f, 0.0f, 0.0f, 0.0f};
        for (int32_t kx = 0; kx < 4; kx++) {
          const uint8_t *sp = srow + z3_bc_xi[dx][kx] * 4;
          float wx = z3_bc_xw[dx][kx];
          for (int32_t c = 0; c < 4; c++) row[c] += (float)sp[c] * wx;
        }
        float wy = z3_bc_yw[dy][ky];
        for (int32_t c = 0; c < 4; c++) acc[c] += row[c] * wy;
      }
      uint8_t *dp = z3_bc_dst + (dy * dst_w + dx) * 4;
      for (int32_t c = 0; c < 4; c++) {
        float v = acc[c] < 0.0f ? 0.0f : (acc[c] > 255.0f ? 255.0f : acc[c]);
        dp[c] = (uint8_t)(int32_t)(v + 0.5f);
      }
#endif
    }
  }

  pos = 0;
  while (pos < (int32_t)dst_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)dst_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_bc_dst + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_VITERBI_BLAKE2S_CRC64_LTO_CHECK (SUITE #20 MILESTONE!):
 *   1. portable_viterbi_k7_v128_guestva:
 *        NASA/802.11/DVB K=7 64-state soft-decision Viterbi decoder
 *        (G0=0133, G1=0171, v128 u8x16 ACS + i8x16.bitmask traceback,
 *        32,768 symbol pairs = 64 KiB -> 4 KiB decoded payload, hits <= 2).
 *   2. portable_blake2s_256_guestva:
 *        RFC 7693 BLAKE2s-256 (0..32 B optional key, 64 KiB GuestVA stream,
 *        verified vs node:crypto.createHash('blake2s256'), hits <= 2).
 *   3. portable_crc64xz_xxh32_adler32_v128_guestva:
 *        Single-pass 64 KiB CRC-64/XZ (ECMA-182 reflected) + XXH32 + Adler-32
 *        (v128) multi-checksummer (hits <= 2).
 * ============================================================================ */

static uint8_t z3_vit_in[65536];
static uint8_t z3_vit_out[4096];
static uint16_t z3_vit_tb[32768 * 4];
static uint8_t z3_vit_code[64];
static int32_t z3_vit_ready = 0;

static void z3_vit_init(void) {
  if (z3_vit_ready) return;
  for (uint32_t ns = 0u; ns < 64u; ns++) {
    uint32_t c0 = (uint32_t)__builtin_popcount(ns & 0x5bu) & 1u; /* G0 = 0133 */
    uint32_t c1 = (uint32_t)__builtin_popcount(ns & 0x79u) & 1u; /* G1 = 0171 */
    z3_vit_code[ns] = (uint8_t)((c0 << 1) | c1);
  }
  z3_vit_ready = 1;
}

int32_t portable_viterbi_k7_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t n_bits) {
  if (n_bits < 8 || n_bits > 32768 || (n_bits & 7) != 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t src_bytes = (uint32_t)n_bits * 2u;
  uint32_t dst_bytes = (uint32_t)n_bits >> 3;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)src_bytes)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)src_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)src_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_vit_in + pos, off, n);
    pos += n;
  }

  z3_vit_init();
  uint8_t pm[64] __attribute__((aligned(16)));
  uint8_t b0[64] __attribute__((aligned(16)));
  uint8_t b1[64] __attribute__((aligned(16)));
  pm[0] = 0u;
  for (int32_t s = 1; s < 64; s++) pm[s] = 128u;

  for (int32_t t = 0; t < n_bits; t++) {
    uint32_t s0 = z3_vit_in[t * 2];
    uint32_t s1 = z3_vit_in[t * 2 + 1];
    uint8_t bm_tab[4];
    bm_tab[0] = (uint8_t)((s0 + s1) >> 5);
    bm_tab[1] = (uint8_t)((s0 + (255u - s1)) >> 5);
    bm_tab[2] = (uint8_t)(((255u - s0) + s1) >> 5);
    bm_tab[3] = (uint8_t)(((255u - s0) + (255u - s1)) >> 5);
    for (int32_t ns = 0; ns < 64; ns++) {
      uint32_t cw = z3_vit_code[ns];
      b0[ns] = bm_tab[cw];
      b1[ns] = bm_tab[cw ^ 3u];
    }
#ifdef __wasm_simd128__
    v128_t v_lo0 = wasm_v128_load(pm + 0);
    v128_t v_lo1 = wasm_v128_load(pm + 16);
    v128_t v_hi0 = wasm_v128_load(pm + 32);
    v128_t v_hi1 = wasm_v128_load(pm + 48);
    v128_t p0[4], p1[4], npm[4];
    p0[0] = wasm_i8x16_shuffle(v_lo0, v_lo0, 0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7);
    p0[1] = wasm_i8x16_shuffle(v_lo0, v_lo0, 8,8,9,9,10,10,11,11,12,12,13,13,14,14,15,15);
    p0[2] = wasm_i8x16_shuffle(v_lo1, v_lo1, 0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7);
    p0[3] = wasm_i8x16_shuffle(v_lo1, v_lo1, 8,8,9,9,10,10,11,11,12,12,13,13,14,14,15,15);
    p1[0] = wasm_i8x16_shuffle(v_hi0, v_hi0, 0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7);
    p1[1] = wasm_i8x16_shuffle(v_hi0, v_hi0, 8,8,9,9,10,10,11,11,12,12,13,13,14,14,15,15);
    p1[2] = wasm_i8x16_shuffle(v_hi1, v_hi1, 0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7);
    p1[3] = wasm_i8x16_shuffle(v_hi1, v_hi1, 8,8,9,9,10,10,11,11,12,12,13,13,14,14,15,15);
    for (int32_t c = 0; c < 4; c++) {
      v128_t m0 = wasm_u8x16_add_sat(p0[c], wasm_v128_load(b0 + c * 16));
      v128_t m1 = wasm_u8x16_add_sat(p1[c], wasm_v128_load(b1 + c * 16));
      v128_t dec = wasm_u8x16_lt(m1, m0);
      npm[c] = wasm_u8x16_min(m0, m1);
      z3_vit_tb[t * 4 + c] = (uint16_t)wasm_i8x16_bitmask(dec);
    }
    v128_t mn = wasm_u8x16_min(wasm_u8x16_min(npm[0], npm[1]), wasm_u8x16_min(npm[2], npm[3]));
    mn = wasm_u8x16_min(mn, wasm_i8x16_shuffle(mn, mn, 8,9,10,11,12,13,14,15,0,1,2,3,4,5,6,7));
    mn = wasm_u8x16_min(mn, wasm_i8x16_shuffle(mn, mn, 4,5,6,7,0,1,2,3,4,5,6,7,0,1,2,3));
    mn = wasm_u8x16_min(mn, wasm_i8x16_shuffle(mn, mn, 2,3,0,1,2,3,0,1,2,3,0,1,2,3,0,1));
    mn = wasm_u8x16_min(mn, wasm_i8x16_shuffle(mn, mn, 1,0,1,0,1,0,1,0,1,0,1,0,1,0,1,0));
    for (int32_t c = 0; c < 4; c++) wasm_v128_store(pm + c * 16, wasm_u8x16_sub_sat(npm[c], mn));
#else
    uint8_t npm[64];
    uint32_t mn = 255u;
    for (int32_t c = 0; c < 4; c++) z3_vit_tb[t * 4 + c] = 0u;
    for (int32_t ns = 0; ns < 64; ns++) {
      uint32_t m0 = (uint32_t)pm[ns >> 1] + (uint32_t)b0[ns];
      uint32_t m1 = (uint32_t)pm[(ns >> 1) | 32] + (uint32_t)b1[ns];
      if (m0 > 255u) m0 = 255u;
      if (m1 > 255u) m1 = 255u;
      if (m1 < m0) {
        npm[ns] = (uint8_t)m1;
        z3_vit_tb[t * 4 + (ns >> 4)] |= (uint16_t)(1u << (ns & 15));
      } else {
        npm[ns] = (uint8_t)m0;
      }
      if (npm[ns] < mn) mn = npm[ns];
    }
    for (int32_t ns = 0; ns < 64; ns++) pm[ns] = (uint8_t)(npm[ns] - mn);
#endif
  }

  for (uint32_t i = 0u; i < dst_bytes; i++) z3_vit_out[i] = 0u;
  uint32_t st = 0u;
  for (int32_t t = n_bits - 1; t >= 0; t--) {
    uint32_t u = st & 1u;
    if (u) z3_vit_out[t >> 3] |= (uint8_t)(1u << (7 - (t & 7)));
    uint32_t pbit = (uint32_t)((z3_vit_tb[t * 4 + (int32_t)(st >> 4)] >> (st & 15u)) & 1u);
    st = (st >> 1) | (pbit << 5);
  }

  pos = 0;
  while (pos < (int32_t)dst_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)dst_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_vit_out + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- RFC 7693 BLAKE2s-256 (0..32 B optional key, 64 KiB stream) --- */
static const uint32_t z3_b2s_iv[8] = {
  0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
  0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};
static const uint8_t z3_b2s_sigma[10][16] = {
  {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
  { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
  { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
  {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
  {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
  {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
  { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
  { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
  {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
  { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 },
};

static inline uint32_t z3_b2s_rotr(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32u - n));
}
static inline void z3_b2s_g(uint32_t v[16], int32_t a, int32_t b, int32_t c, int32_t d, uint32_t x, uint32_t y) {
  v[a] += v[b] + x; v[d] = z3_b2s_rotr(v[d] ^ v[a], 16u);
  v[c] += v[d];     v[b] = z3_b2s_rotr(v[b] ^ v[c], 12u);
  v[a] += v[b] + y; v[d] = z3_b2s_rotr(v[d] ^ v[a], 8u);
  v[c] += v[d];     v[b] = z3_b2s_rotr(v[b] ^ v[c], 7u);
}
static void z3_b2s_compress(uint32_t h[8], const uint8_t blk[64], uint64_t t, int32_t last) {
  uint32_t v[16], m[16];
  for (int32_t i = 0; i < 8; i++) { v[i] = h[i]; v[8 + i] = z3_b2s_iv[i]; }
  v[12] ^= (uint32_t)t;
  v[13] ^= (uint32_t)(t >> 32);
  if (last) v[14] = ~v[14];
  for (int32_t i = 0; i < 16; i++) m[i] = load_le32_u8(blk + i * 4);
  for (int32_t r = 0; r < 10; r++) {
    const uint8_t *s = z3_b2s_sigma[r];
    z3_b2s_g(v, 0, 4,  8, 12, m[s[0]],  m[s[1]]);
    z3_b2s_g(v, 1, 5,  9, 13, m[s[2]],  m[s[3]]);
    z3_b2s_g(v, 2, 6, 10, 14, m[s[4]],  m[s[5]]);
    z3_b2s_g(v, 3, 7, 11, 15, m[s[6]],  m[s[7]]);
    z3_b2s_g(v, 0, 5, 10, 15, m[s[8]],  m[s[9]]);
    z3_b2s_g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    z3_b2s_g(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
    z3_b2s_g(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
  }
  for (int32_t i = 0; i < 8; i++) h[i] ^= v[i] ^ v[8 + i];
}

int32_t portable_blake2s_256_guestva(
    uint64_t out32_va, uint64_t src_va, int32_t len, uint64_t key_va, int32_t key_len) {
  if (len < 0 || key_len < 0 || key_len > 32) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(out32_va, 32u)) != 0) return pf;
  if (len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;
  if (key_len > 0 && (pf = kwfex_raw_preflight_read_span(key_va, (uint64_t)(uint32_t)key_len)) != 0) return pf;

  uint32_t h[8];
  for (int32_t i = 0; i < 8; i++) h[i] = z3_b2s_iv[i];
  h[0] ^= 0x01010000u ^ ((uint32_t)key_len << 8) ^ 32u;

  uint8_t blk[64];
  int32_t bpos = 0;
  uint64_t t = 0u;
  if (key_len > 0) {
    for (int32_t i = 0; i < 64; i++) blk[i] = 0u;
    int32_t rc = gva_read_bytes_checked(key_va, blk, key_len);
    if (rc != 0) return rc;
    bpos = 64;
  }

  uint64_t cur = src_va;
  int32_t rem = len;
  while (rem > 0) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t p = 0;
    while (p < n) {
      if (bpos == 64) {
        t += 64u;
        z3_b2s_compress(h, blk, t, 0);
        bpos = 0;
      }
      int32_t take = n - p;
      if (take > 64 - bpos) take = 64 - bpos;
      kwfex_back_copy_b2p(blk + bpos, off + (uint64_t)(uint32_t)p, take);
      bpos += take;
      p += take;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  t += (uint64_t)(uint32_t)bpos;
  for (int32_t i = bpos; i < 64; i++) blk[i] = 0u;
  z3_b2s_compress(h, blk, t, 1);

  uint8_t out[32];
  for (int32_t i = 0; i < 8; i++) put_le32_u8(out + i * 4, h[i]);
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(out32_va, 32, &od) == 32) {
    kwfex_back_copy_p2b(od, out, 32);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out32_va, out, 32);
}

/* --- Single-pass CRC-64/XZ (ECMA-182 reflected) + XXH32 + Adler-32 --- */
static uint64_t z3_crc64xz_tbl[256];
static int32_t z3_crc64xz_ready = 0;

static void z3_crc64xz_init(void) {
  if (z3_crc64xz_ready) return;
  const uint64_t poly = 0xc96c5795d7870f42ULL;
  for (uint32_t i = 0u; i < 256u; i++) {
    uint64_t c = (uint64_t)i;
    for (int32_t b = 0; b < 8; b++) c = (c & 1u) ? ((c >> 1) ^ poly) : (c >> 1);
    z3_crc64xz_tbl[i] = c;
  }
  z3_crc64xz_ready = 1;
}

int32_t portable_crc64xz_xxh32_adler32_v128_guestva(
    uint64_t out16_va, uint64_t src_va, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out16_va, 16u);
  if (pf != 0) return pf;
  if (len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  z3_crc64xz_init();
  uint64_t crc = 0xffffffffffffffffULL;
  z3_xxh32_t xh;
  z3_xxh32_init(&xh);
  uint32_t s1 = 1u, s2 = 0u;
  uint64_t cur = src_va;
  int32_t rem = len;

  while (rem > 0) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t i = 0;
    for (int32_t k = 0; k < n; k++) {
      uint8_t b = (uint8_t)kwfex_back_load_u8(off + (uint64_t)(uint32_t)k);
      crc = (crc >> 8) ^ z3_crc64xz_tbl[(crc ^ (uint64_t)b) & 0xffu];
      z3_xxh32_push_u8(&xh, b);
    }
    while (i < n) {
      int32_t chunk = n - i;
      if (chunk > 5552) chunk = 5552;
      int32_t end = i + chunk;
#ifdef __wasm_simd128__
      const v128_t w_lo = wasm_i16x8_make(16, 15, 14, 13, 12, 11, 10, 9);
      const v128_t w_hi = wasm_i16x8_make(8, 7, 6, 5, 4, 3, 2, 1);
      uint32_t b1[4], b2[4];
      for (; i + 16 <= end; i += 16) {
        v128_t v = kwfex_back_load_v128(off + (uint64_t)(uint32_t)i);
        v128_t lo = wasm_u16x8_extend_low_u8x16(v);
        v128_t hi = wasm_u16x8_extend_high_u8x16(v);
        v128_t sum16 = wasm_i16x8_add(lo, hi);
        v128_t sum32 = wasm_i32x4_add(wasm_u32x4_extend_low_u16x8(sum16), wasm_u32x4_extend_high_u16x8(sum16));
        v128_t w16 = wasm_i16x8_add(wasm_i16x8_mul(lo, w_lo), wasm_i16x8_mul(hi, w_hi));
        v128_t w32 = wasm_i32x4_add(wasm_u32x4_extend_low_u16x8(w16), wasm_u32x4_extend_high_u16x8(w16));
        wasm_v128_store(b1, sum32);
        wasm_v128_store(b2, w32);
        uint32_t bs1 = b1[0] + b1[1] + b1[2] + b1[3];
        uint32_t bs2 = b2[0] + b2[1] + b2[2] + b2[3];
        s2 += s1 * 16u + bs2;
        s1 += bs1;
      }
#endif
      for (; i < end; i++) {
        s1 += kwfex_back_load_u8(off + (uint64_t)(uint32_t)i);
        s2 += s1;
      }
      s1 %= 65521u;
      s2 %= 65521u;
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  uint8_t out[16];
  put_le64_u8(out + 0, ~crc);
  put_le32_u8(out + 8, z3_xxh32_final(&xh));
  put_le32_u8(out + 12, (s2 << 16) | s1);
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(out16_va, 16, &od) == 16) {
    kwfex_back_copy_p2b(od, out, 16);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out16_va, out, 16);
}

/* ============================================================================
 * Z3_DCT2D_CHACHA8_RLEBMP_LTO_CHECK (SUITE #21):
 *   1. portable_jpeg_fdct_idct_quant_v128_guestva:
 *        2D 8x8 JPEG FDCT + Quant/Dequant + IDCT (v128 i32x4 SIMD, zero
 *        extract_lane/replace_lane, 256x256 grayscale = 64 KiB, hits <= 2).
 *   2. portable_bi_rle8_guestva:
 *        Windows BI_RLE8 BMP RLE encoder + decoder (encoded runs, word-aligned
 *        absolute runs, EOL 00 00, EOB 00 01, delta 00 02 dx dy, 64 KiB).
 *   3. portable_shake256_guestva:
 *        FIPS 202 SHAKE256 XOF (64 KiB absorb -> 1..256 B digest, reusing
 *        z3_keccak_f1600, verified vs node:crypto.createHash('shake256')).
 *   4. portable_xchacha12_guestva:
 *        12-round XChaCha12 (HChaCha12 + ChaCha12) 64 KiB stream cipher.
 * ============================================================================ */

/* Scaled orthonormal 8x8 DCT-II basis (scale=1024, rows k=0..7) */
static const int32_t z3_jdct_t[8][8] = {
  {  362,  362,  362,  362,  362,  362,  362,  362 },
  {  502,  426,  284,   99,  -99, -284, -426, -502 },
  {  473,  196, -196, -473, -473, -196,  196,  473 },
  {  426,  -99, -502, -284,  284,  502,   99, -426 },
  {  362, -362, -362,  362,  362, -362, -362,  362 },
  {  284, -502,   99,  426, -426,  -99,  502, -284 },
  {  196, -473,  473, -196, -196,  473, -473,  196 },
  {   99, -284,  426, -502,  502, -426,  284,  -99 },
};
/* Standard Annex K.1 JPEG luminance quantization table (Q50) */
static const int32_t z3_jpeg_q50[64] = {
  16, 11, 10, 16,  24,  40,  51,  61,
  12, 12, 14, 19,  26,  58,  60,  55,
  14, 13, 16, 24,  40,  57,  69,  56,
  14, 17, 22, 29,  51,  87,  80,  62,
  18, 22, 37, 56,  68, 109, 103,  77,
  24, 35, 55, 64,  81, 104, 113,  92,
  49, 64, 78, 87, 103, 121, 120, 101,
  72, 92, 95, 98, 112, 100, 103,  99,
};
static uint8_t z3_jdct_in[65536];
static uint8_t z3_jdct_out[65536];

int32_t portable_jpeg_fdct_idct_quant_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height, int32_t mode) {
  if ((mode != 0 && mode != 1) || width < 8 || height < 8 || width > 256 || height > 256 ||
      (width & 7) != 0 || (height & 7) != 0) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  uint32_t total = (uint32_t)width * (uint32_t)height;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)total)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)total)) != 0) return pf;

  int32_t pos = 0;
  while (pos < (int32_t)total) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)total - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_jdct_in + pos, off, n);
    pos += n;
  }

  for (int32_t by = 0; by < height; by += 8) {
    for (int32_t bx = 0; bx < width; bx += 8) {
      int32_t blk[8][8], tmp[8][8], freq[8][8], itmp[8][8];
      for (int32_t r = 0; r < 8; r++) {
        for (int32_t c = 0; c < 8; c++) blk[r][c] = (int32_t)z3_jdct_in[(by + r) * width + bx + c] - 128;
      }
#ifdef __wasm_simd128__
      const v128_t v512 = wasm_i32x4_splat(512);
      /* Forward pass 1: tmp = T * blk */
      for (int32_t r = 0; r < 8; r++) {
        v128_t slo = v512, shi = v512;
        for (int32_t k = 0; k < 8; k++) {
          v128_t tk = wasm_i32x4_splat(z3_jdct_t[r][k]);
          slo = wasm_i32x4_add(slo, wasm_i32x4_mul(tk, wasm_v128_load(&blk[k][0])));
          shi = wasm_i32x4_add(shi, wasm_i32x4_mul(tk, wasm_v128_load(&blk[k][4])));
        }
        wasm_v128_store(&tmp[r][0], wasm_i32x4_shr(slo, 10));
        wasm_v128_store(&tmp[r][4], wasm_i32x4_shr(shi, 10));
      }
      /* Forward pass 2: freq = tmp * T^T */
      for (int32_t r = 0; r < 8; r++) {
        for (int32_t c = 0; c < 8; c++) {
          v128_t s = wasm_i32x4_add(
              wasm_i32x4_mul(wasm_v128_load(&tmp[r][0]), wasm_v128_load(&z3_jdct_t[c][0])),
              wasm_i32x4_mul(wasm_v128_load(&tmp[r][4]), wasm_v128_load(&z3_jdct_t[c][4])));
          int32_t sp[4];
          wasm_v128_store(sp, s);
          int32_t v = (sp[0] + sp[1] + sp[2] + sp[3] + 512) >> 10;
          if (mode == 1) {
            int32_t q = z3_jpeg_q50[r * 8 + c];
            int32_t qv = (v >= 0 ? (v + (q >> 1)) : (v - (q >> 1))) / q;
            v = qv * q;
          }
          freq[r][c] = v;
        }
      }
      /* Inverse pass 1: itmp = T^T * freq */
      for (int32_t r = 0; r < 8; r++) {
        v128_t slo = v512, shi = v512;
        for (int32_t k = 0; k < 8; k++) {
          v128_t tk = wasm_i32x4_splat(z3_jdct_t[k][r]);
          slo = wasm_i32x4_add(slo, wasm_i32x4_mul(tk, wasm_v128_load(&freq[k][0])));
          shi = wasm_i32x4_add(shi, wasm_i32x4_mul(tk, wasm_v128_load(&freq[k][4])));
        }
        wasm_v128_store(&itmp[r][0], wasm_i32x4_shr(slo, 10));
        wasm_v128_store(&itmp[r][4], wasm_i32x4_shr(shi, 10));
      }
      /* Inverse pass 2: out = itmp * T + 128 clamped u8 */
      const v128_t v128_c = wasm_i32x4_splat(128);
      for (int32_t r = 0; r < 8; r++) {
        v128_t slo = v512, shi = v512;
        for (int32_t k = 0; k < 8; k++) {
          v128_t tk = wasm_i32x4_splat(itmp[r][k]);
          slo = wasm_i32x4_add(slo, wasm_i32x4_mul(tk, wasm_v128_load(&z3_jdct_t[k][0])));
          shi = wasm_i32x4_add(shi, wasm_i32x4_mul(tk, wasm_v128_load(&z3_jdct_t[k][4])));
        }
        v128_t olo = wasm_i32x4_add(wasm_i32x4_shr(slo, 10), v128_c);
        v128_t ohi = wasm_i32x4_add(wasm_i32x4_shr(shi, 10), v128_c);
        v128_t i16 = wasm_i16x8_narrow_i32x4(olo, ohi);
        v128_t u8 = wasm_u8x16_narrow_i16x8(i16, i16);
        wasm_v128_store64_lane((void *)(z3_jdct_out + (by + r) * width + bx), u8, 0);
      }
#else
      for (int32_t r = 0; r < 8; r++) {
        for (int32_t c = 0; c < 8; c++) {
          int32_t s = 512;
          for (int32_t k = 0; k < 8; k++) s += z3_jdct_t[r][k] * blk[k][c];
          tmp[r][c] = s >> 10;
        }
      }
      for (int32_t r = 0; r < 8; r++) {
        for (int32_t c = 0; c < 8; c++) {
          int32_t s = 512;
          for (int32_t k = 0; k < 8; k++) s += tmp[r][k] * z3_jdct_t[c][k];
          int32_t v = s >> 10;
          if (mode == 1) {
            int32_t q = z3_jpeg_q50[r * 8 + c];
            int32_t qv = (v >= 0 ? (v + (q >> 1)) : (v - (q >> 1))) / q;
            v = qv * q;
          }
          freq[r][c] = v;
        }
      }
      for (int32_t r = 0; r < 8; r++) {
        for (int32_t c = 0; c < 8; c++) {
          int32_t s = 512;
          for (int32_t k = 0; k < 8; k++) s += z3_jdct_t[k][r] * freq[k][c];
          itmp[r][c] = s >> 10;
        }
      }
      for (int32_t r = 0; r < 8; r++) {
        for (int32_t c = 0; c < 8; c++) {
          int32_t s = 512;
          for (int32_t k = 0; k < 8; k++) s += itmp[r][k] * z3_jdct_t[k][c];
          int32_t v = (s >> 10) + 128;
          if (v < 0) v = 0; else if (v > 255) v = 255;
          z3_jdct_out[(by + r) * width + bx + c] = (uint8_t)v;
        }
      }
#endif
    }
  }

  pos = 0;
  while (pos < (int32_t)total) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)total - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_jdct_out + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- Windows BI_RLE8 BMP codec (encoded, abs+pad, EOL, EOB, delta) --- */
static uint8_t z3_rle8_in[65536];
static uint8_t z3_rle8_out[65536];

int32_t portable_bi_rle8_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len,
    int32_t width, int32_t height, int32_t mode) {
  if ((mode != 0 && mode != 1) || width <= 0 || height <= 0 || width > 256 || height > 256 ||
      src_len < 0 || src_len > 65536 || dst_cap < 0 || dst_cap > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t img_bytes = width * height;
  if ((mode == 0 && src_len != img_bytes) || (mode == 1 && dst_cap < img_bytes)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)(mode == 0 ? dst_cap : img_bytes))) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_rle8_in + rpos, off, n);
    rpos += n;
  }

  int32_t op = 0;
  if (mode == 0) {
    for (int32_t y = 0; y < height; y++) {
      const uint8_t *row = z3_rle8_in + y * width;
      int32_t x = 0;
      while (x < width) {
        int32_t run = 1;
        while (x + run < width && row[x + run] == row[x] && run < 255) run++;
        if (run >= 3 || (width - x) < 3) {
          if (op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
          z3_rle8_out[op++] = (uint8_t)run;
          z3_rle8_out[op++] = row[x];
          x += run;
        } else {
          int32_t lit = 0;
          while (x + lit < width && lit < 255) {
            if (x + lit + 2 < width && row[x + lit] == row[x + lit + 1] && row[x + lit] == row[x + lit + 2]) break;
            lit++;
          }
          if (lit < 3) {
            if (op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
            z3_rle8_out[op++] = (uint8_t)run;
            z3_rle8_out[op++] = row[x];
            x += run;
          } else {
            int32_t pad = lit & 1;
            if (op + 2 + lit + pad > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
            z3_rle8_out[op++] = 0u;
            z3_rle8_out[op++] = (uint8_t)lit;
            for (int32_t k = 0; k < lit; k++) z3_rle8_out[op++] = row[x + k];
            if (pad) z3_rle8_out[op++] = 0u;
            x += lit;
          }
        }
      }
      if (y + 1 < height) {
        if (op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
        z3_rle8_out[op++] = 0u;
        z3_rle8_out[op++] = 0u;
      }
    }
    if (op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
    z3_rle8_out[op++] = 0u;
    z3_rle8_out[op++] = 1u;
  } else {
    for (int32_t i = 0; i < img_bytes; i++) z3_rle8_out[i] = 0u;
    int32_t sp = 0, x = 0, y = 0, got_eob = 0;
    while (sp < src_len) {
      if (sp + 2 > src_len) return -KWFEX_GVA_ST_PROT;
      uint32_t b0 = z3_rle8_in[sp++];
      uint32_t b1 = z3_rle8_in[sp++];
      if (b0 > 0u) {
        if (y >= height || x + (int32_t)b0 > width) return -KWFEX_GVA_ST_PROT;
        for (uint32_t k = 0u; k < b0; k++) z3_rle8_out[y * width + x++] = (uint8_t)b1;
      } else if (b1 == 0u) {
        x = 0; y++;
      } else if (b1 == 1u) {
        got_eob = 1; break;
      } else if (b1 == 2u) {
        if (sp + 2 > src_len) return -KWFEX_GVA_ST_PROT;
        x += (int32_t)z3_rle8_in[sp++];
        y += (int32_t)z3_rle8_in[sp++];
        if (x > width || y > height) return -KWFEX_GVA_ST_PROT;
      } else {
        int32_t cnt = (int32_t)b1;
        int32_t pad = cnt & 1;
        if (sp + cnt + pad > src_len || y >= height || x + cnt > width) return -KWFEX_GVA_ST_PROT;
        for (int32_t k = 0; k < cnt; k++) z3_rle8_out[y * width + x++] = z3_rle8_in[sp++];
        if (pad) sp++;
      }
    }
    if (!got_eob) return -KWFEX_GVA_ST_PROT;
    op = img_bytes;
  }

  int32_t wpos = 0;
  while (wpos < op) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, op - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_rle8_out + wpos, n);
    wpos += n;
  }
  return op;
}

/* --- FIPS 202 SHAKE256 XOF (64 KiB absorb -> 1..256 B digest) --- */
int32_t portable_shake256_guestva(
    uint64_t dst_va, int32_t out_len, uint64_t src_va, int32_t src_len) {
  if (out_len <= 0 || out_len > 256 || src_len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)out_len)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  uint64_t st[25];
  for (int32_t i = 0; i < 25; i++) st[i] = 0u;
  uint8_t blk[136];
  int32_t bpos = 0;
  uint64_t cur = src_va;
  int32_t rem = src_len;
  while (rem > 0) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t p = 0;
    while (p < n) {
      int32_t take = n - p;
      if (take > 136 - bpos) take = 136 - bpos;
      kwfex_back_copy_b2p(blk + bpos, off + (uint64_t)(uint32_t)p, take);
      bpos += take;
      p += take;
      if (bpos == 136) {
        for (int32_t i = 0; i < 17; i++) st[i] ^= load_le64_u8(blk + i * 8);
        z3_keccak_f1600(st);
        bpos = 0;
      }
    }
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  for (int32_t i = bpos; i < 136; i++) blk[i] = 0u;
  blk[bpos] ^= 0x1fu;
  blk[135] ^= 0x80u;
  for (int32_t i = 0; i < 17; i++) st[i] ^= load_le64_u8(blk + i * 8);
  z3_keccak_f1600(st);

  uint8_t out[256];
  int32_t op = 0;
  while (op < out_len) {
    int32_t take = out_len - op;
    if (take > 136) take = 136;
    for (int32_t i = 0; i < take; i++) {
      out[op + i] = (uint8_t)((st[i >> 3] >> ((i & 7) * 8)) & 0xffu);
    }
    op += take;
    if (op < out_len) z3_keccak_f1600(st);
  }
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(dst_va, out_len, &od) == out_len) {
    kwfex_back_copy_p2b(od, out, out_len);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(dst_va, out, out_len);
}

/* --- 12-round XChaCha12 (HChaCha12 + ChaCha12) 64 KiB stream cipher --- */
static inline void z3_cc_qr(uint32_t x[16], int32_t a, int32_t b, int32_t c, int32_t d) {
  x[a] += x[b]; x[d] = z3_rotl32(x[d] ^ x[a], 16);
  x[c] += x[d]; x[b] = z3_rotl32(x[b] ^ x[c], 12);
  x[a] += x[b]; x[d] = z3_rotl32(x[d] ^ x[a], 8);
  x[c] += x[d]; x[b] = z3_rotl32(x[b] ^ x[c], 7);
}

int32_t portable_xchacha12_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t len, uint64_t ctrl_va) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if (len > 0) {
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;
  }
  if ((pf = kwfex_raw_preflight_read_span(ctrl_va, 56u)) != 0) return pf; /* key32 || nonce24 */

  uint8_t ctrl[56];
  uint64_t coff = 0u;
  if (kwfex_raw_page_slice_read_span(ctrl_va, 56, &coff) == 56) {
    kwfex_back_copy_b2p(ctrl, coff, 56);
  } else {
    int32_t rc = gva_read_bytes_checked(ctrl_va, ctrl, 56);
    if (rc != 0) return rc;
  }
  const uint8_t *key = ctrl;
  const uint8_t *nonce24 = ctrl + 32;

  /* HChaCha12 subkey derivation */
  uint32_t hx[16];
  hx[0] = 0x61707865u; hx[1] = 0x3320646eu; hx[2] = 0x79622d32u; hx[3] = 0x6b206574u;
  for (int32_t i = 0; i < 8; i++) hx[4 + i] = load_le32_u8(key + i * 4);
  for (int32_t i = 0; i < 4; i++) hx[12 + i] = load_le32_u8(nonce24 + i * 4);
  for (int32_t r = 0; r < 6; r++) {
    z3_cc_qr(hx, 0, 4,  8, 12); z3_cc_qr(hx, 1, 5,  9, 13);
    z3_cc_qr(hx, 2, 6, 10, 14); z3_cc_qr(hx, 3, 7, 11, 15);
    z3_cc_qr(hx, 0, 5, 10, 15); z3_cc_qr(hx, 1, 6, 11, 12);
    z3_cc_qr(hx, 2, 7,  8, 13); z3_cc_qr(hx, 3, 4,  9, 14);
  }
  uint32_t subk[8] = { hx[0], hx[1], hx[2], hx[3], hx[12], hx[13], hx[14], hx[15] };
  uint32_t n1 = load_le32_u8(nonce24 + 16), n2 = load_le32_u8(nonce24 + 20);

  uint64_t s_off = 0u, d_off = 0u;
  int32_t ns = 0, nd = 0;
  if (len > 0) {
    ns = kwfex_raw_page_slice_read_span(src_va, len, &s_off);
    nd = kwfex_raw_page_slice_write_span(dst_va, len, &d_off);
    if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    if (nd <= 0) return -KWFEX_GVA_ST_COW_RO;
  }

  uint32_t ctr = 0u;
  for (int32_t pos = 0; pos < len; pos += 64) {
    uint32_t st[16] = {
      0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
      subk[0], subk[1], subk[2], subk[3],
      subk[4], subk[5], subk[6], subk[7],
      ctr++, 0u, n1, n2,
    };
    uint32_t w[16];
    for (int32_t i = 0; i < 16; i++) w[i] = st[i];
    for (int32_t r = 0; r < 6; r++) {
      z3_cc_qr(w, 0, 4,  8, 12); z3_cc_qr(w, 1, 5,  9, 13);
      z3_cc_qr(w, 2, 6, 10, 14); z3_cc_qr(w, 3, 7, 11, 15);
      z3_cc_qr(w, 0, 5, 10, 15); z3_cc_qr(w, 1, 6, 11, 12);
      z3_cc_qr(w, 2, 7,  8, 13); z3_cc_qr(w, 3, 4,  9, 14);
    }
    uint8_t ks[64], inb[64], outb[64];
    for (int32_t i = 0; i < 16; i++) put_le32_u8(ks + i * 4, w[i] + st[i]);
    int32_t take = (len - pos < 64) ? (len - pos) : 64;
    if (ns == len) kwfex_back_copy_b2p(inb, s_off + (uint64_t)(uint32_t)pos, take);
    else { int32_t rc = gva_read_bytes_checked(src_va + (uint64_t)(uint32_t)pos, inb, take); if (rc != 0) return rc; }
    for (int32_t i = 0; i < take; i++) outb[i] = (uint8_t)(inb[i] ^ ks[i]);
    if (nd == len) kwfex_back_copy_p2b(d_off + (uint64_t)(uint32_t)pos, outb, take);
    else { int32_t rc = gva_write_bytes_checked(dst_va + (uint64_t)(uint32_t)pos, outb, take); if (rc != 0) return rc; }
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_OPUS_MDCT_SM4GCM_PNGPAETH_LTO_CHECK (SUITE #22):
 *   1. portable_png_filters5_v128_guestva:
 *        PNG Full 5-Filter (None/Sub/Up/Average/Paeth) RGBA8888 scanline
 *        encoder (v128 i16x8 Paeth) + decoder (128x128 = 64 KiB, hits <= 2).
 *   2. portable_sm4_gcm_guestva + portable_sm3_guestva:
 *        RFC 8998 / GB/T 32907 SM4-GCM (reusing z3_ghash_block, tamper=-8) +
 *        GB/T 32905 SM3 256-bit hash (64 KiB GuestVA).
 *   3. portable_spmv_csr_f32_guestva:
 *        Sparse CSR SpMV (4096x4096, 16,384 nnz, f32x4 SIMD accumulator,
 *        multi-page irregular GuestVA reads, hits <= 5).
 * ============================================================================ */

static uint8_t z3_pf_raw[65536];
static uint8_t z3_pf_flt[128 * (1 + 512)];

static inline uint8_t z3_paeth_scalar(uint32_t a, uint32_t b, uint32_t c) {
  int32_t p = (int32_t)a + (int32_t)b - (int32_t)c;
  int32_t pa = p - (int32_t)a; if (pa < 0) pa = -pa;
  int32_t pb = p - (int32_t)b; if (pb < 0) pb = -pb;
  int32_t pc = p - (int32_t)c; if (pc < 0) pc = -pc;
  if (pa <= pb && pa <= pc) return (uint8_t)a;
  if (pb <= pc) return (uint8_t)b;
  return (uint8_t)c;
}

int32_t portable_png_filters5_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height, int32_t mode) {
  if ((mode != 0 && mode != 1) || width < 4 || height < 4 || width > 128 || height > 128) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t rb = width * 4;
  uint32_t raw_bytes = (uint32_t)rb * (uint32_t)height;
  uint32_t flt_bytes = (uint32_t)(rb + 1) * (uint32_t)height;
  uint32_t src_bytes = (mode == 0) ? raw_bytes : flt_bytes;
  uint32_t dst_bytes = (mode == 0) ? flt_bytes : raw_bytes;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)src_bytes)) != 0) return pf;

  uint8_t *in_buf = (mode == 0) ? z3_pf_raw : z3_pf_flt;
  uint8_t *out_buf = (mode == 0) ? z3_pf_flt : z3_pf_raw;
  int32_t pos = 0;
  while (pos < (int32_t)src_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)src_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(in_buf + pos, off, n);
    pos += n;
  }

  if (mode == 0) {
    for (int32_t y = 0; y < height; y++) {
      const uint8_t *cur = z3_pf_raw + y * rb;
      const uint8_t *prev = (y > 0) ? (z3_pf_raw + (y - 1) * rb) : 0;
      uint8_t *dst = z3_pf_flt + y * (rb + 1);
      int32_t ft = y % 5; /* Exercise all 5 PNG filter types */
      dst[0] = (uint8_t)ft;
      dst++;
      if (ft == 0) {
        for (int32_t i = 0; i < rb; i++) dst[i] = cur[i];
      } else if (ft == 1) {
        for (int32_t i = 0; i < 4; i++) dst[i] = cur[i];
        int32_t i = 4;
#ifdef __wasm_simd128__
        for (; i + 16 <= rb; i += 16) {
          wasm_v128_store(dst + i, wasm_i8x16_sub(wasm_v128_load(cur + i), wasm_v128_load(cur + i - 4)));
        }
#endif
        for (; i < rb; i++) dst[i] = (uint8_t)(cur[i] - cur[i - 4]);
      } else if (ft == 2) {
        for (int32_t i = 0; i < rb; i++) dst[i] = (uint8_t)(cur[i] - (prev ? prev[i] : 0u));
      } else if (ft == 3) {
        for (int32_t i = 0; i < rb; i++) {
          uint32_t a = (i >= 4) ? cur[i - 4] : 0u;
          uint32_t b = prev ? prev[i] : 0u;
          dst[i] = (uint8_t)(cur[i] - ((a + b) >> 1));
        }
      } else {
        for (int32_t i = 0; i < 4; i++) {
          uint32_t b = prev ? prev[i] : 0u;
          dst[i] = (uint8_t)(cur[i] - z3_paeth_scalar(0u, b, 0u));
        }
        int32_t i = 4;
#ifdef __wasm_simd128__
        if (prev) {
          for (; i + 16 <= rb; i += 16) {
            v128_t va8 = wasm_v128_load(cur + i - 4);
            v128_t vb8 = wasm_v128_load(prev + i);
            v128_t vc8 = wasm_v128_load(prev + i - 4);
            v128_t vr8 = wasm_v128_load(cur + i);
            v128_t al = wasm_u16x8_extend_low_u8x16(va8), ah = wasm_u16x8_extend_high_u8x16(va8);
            v128_t bl = wasm_u16x8_extend_low_u8x16(vb8), bh = wasm_u16x8_extend_high_u8x16(vb8);
            v128_t cl = wasm_u16x8_extend_low_u8x16(vc8), ch = wasm_u16x8_extend_high_u8x16(vc8);
            v128_t pal = wasm_i16x8_abs(wasm_i16x8_sub(bl, cl));
            v128_t pbl = wasm_i16x8_abs(wasm_i16x8_sub(al, cl));
            v128_t pcl = wasm_i16x8_abs(wasm_i16x8_sub(wasm_i16x8_add(al, bl), wasm_i16x8_shl(cl, 1)));
            v128_t prl = wasm_v128_bitselect(al, wasm_v128_bitselect(bl, cl, wasm_i16x8_le(pbl, pcl)),
                                             wasm_v128_and(wasm_i16x8_le(pal, pbl), wasm_i16x8_le(pal, pcl)));
            v128_t pah = wasm_i16x8_abs(wasm_i16x8_sub(bh, ch));
            v128_t pbh = wasm_i16x8_abs(wasm_i16x8_sub(ah, ch));
            v128_t pch = wasm_i16x8_abs(wasm_i16x8_sub(wasm_i16x8_add(ah, bh), wasm_i16x8_shl(ch, 1)));
            v128_t prh = wasm_v128_bitselect(ah, wasm_v128_bitselect(bh, ch, wasm_i16x8_le(pbh, pch)),
                                             wasm_v128_and(wasm_i16x8_le(pah, pbh), wasm_i16x8_le(pah, pch)));
            wasm_v128_store(dst + i, wasm_i8x16_sub(vr8, wasm_u8x16_narrow_i16x8(prl, prh)));
          }
        }
#endif
        for (; i < rb; i++) {
          uint32_t a = cur[i - 4];
          uint32_t b = prev ? prev[i] : 0u;
          uint32_t c = prev ? prev[i - 4] : 0u;
          dst[i] = (uint8_t)(cur[i] - z3_paeth_scalar(a, b, c));
        }
      }
    }
  } else {
    for (int32_t y = 0; y < height; y++) {
      const uint8_t *src = z3_pf_flt + y * (rb + 1);
      int32_t ft = (int32_t)src[0];
      if (ft > 4) return -KWFEX_GVA_ST_PROT;
      src++;
      uint8_t *cur = z3_pf_raw + y * rb;
      const uint8_t *prev = (y > 0) ? (z3_pf_raw + (y - 1) * rb) : 0;
      for (int32_t i = 0; i < rb; i++) {
        uint32_t a = (i >= 4) ? cur[i - 4] : 0u;
        uint32_t b = prev ? prev[i] : 0u;
        uint32_t c = (prev && i >= 4) ? prev[i - 4] : 0u;
        uint32_t pr = 0u;
        if (ft == 1) pr = a;
        else if (ft == 2) pr = b;
        else if (ft == 3) pr = (a + b) >> 1;
        else if (ft == 4) pr = z3_paeth_scalar(a, b, c);
        cur[i] = (uint8_t)(src[i] + pr);
      }
    }
  }

  pos = 0;
  while (pos < (int32_t)dst_bytes) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)dst_bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, out_buf + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- GB/T 32907 SM4 + RFC 8998 SM4-GCM + GB/T 32905 SM3 --- */
static const uint8_t z3_sm4_sbox[256] = {
  0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05,
  0x2b,0x67,0x9a,0x76,0x2a,0xbe,0x04,0xc3,0xaa,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
  0x9c,0x42,0x50,0xf4,0x91,0xef,0x98,0x7a,0x33,0x54,0x0b,0x43,0xed,0xcf,0xac,0x62,
  0xe4,0xb3,0x1c,0xa9,0xc9,0x08,0xe8,0x95,0x80,0xdf,0x94,0xfa,0x75,0x8f,0x3f,0xa6,
  0x47,0x07,0xa7,0xfc,0xf3,0x73,0x17,0xba,0x83,0x59,0x3c,0x19,0xe6,0x85,0x4f,0xa8,
  0x68,0x6b,0x81,0xb2,0x71,0x64,0xda,0x8b,0xf8,0xeb,0x0f,0x4b,0x70,0x56,0x9d,0x35,
  0x1e,0x24,0x0e,0x5e,0x63,0x58,0xd1,0xa2,0x25,0x22,0x7c,0x3b,0x01,0x21,0x78,0x87,
  0xd4,0x00,0x46,0x57,0x9f,0xd3,0x27,0x52,0x4c,0x36,0x02,0xe7,0xa0,0xc4,0xc8,0x9e,
  0xea,0xbf,0x8a,0xd2,0x40,0xc7,0x38,0xb5,0xa3,0xf7,0xf2,0xce,0xf9,0x61,0x15,0xa1,
  0xe0,0xae,0x5d,0xa4,0x9b,0x34,0x1a,0x55,0xad,0x93,0x32,0x30,0xf5,0x8c,0xb1,0xe3,
  0x1d,0xf6,0xe2,0x2e,0x82,0x66,0xca,0x60,0xc0,0x29,0x23,0xab,0x0d,0x53,0x4e,0x6f,
  0xd5,0xdb,0x37,0x45,0xde,0xfd,0x8e,0x2f,0x03,0xff,0x6a,0x72,0x6d,0x6c,0x5b,0x51,
  0x8d,0x1b,0xaf,0x92,0xbb,0xdd,0xbc,0x7f,0x11,0xd9,0x5c,0x41,0x1f,0x10,0x5a,0xd8,
  0x0a,0xc1,0x31,0x88,0xa5,0xcd,0x7b,0xbd,0x2d,0x74,0xd0,0x12,0xb8,0xe5,0xb4,0xb0,
  0x89,0x69,0x97,0x4a,0x0c,0x96,0x77,0x7e,0x65,0xb9,0xf1,0x09,0xc5,0x6e,0xc6,0x84,
  0x18,0xf0,0x7d,0xec,0x3a,0xdc,0x4d,0x20,0x79,0xee,0x5f,0x3e,0xd7,0xcb,0x39,0x48,
};
static inline uint32_t z3_sm4_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline void z3_sm4_put_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline uint32_t z3_sm4_tau(uint32_t a) {
  return ((uint32_t)z3_sm4_sbox[(a >> 24) & 0xffu] << 24)
       | ((uint32_t)z3_sm4_sbox[(a >> 16) & 0xffu] << 16)
       | ((uint32_t)z3_sm4_sbox[(a >> 8)  & 0xffu] << 8)
       | ((uint32_t)z3_sm4_sbox[a & 0xffu]);
}
static void z3_sm4_key_expand(const uint8_t key[16], uint32_t rk[32]) {
  static const uint32_t fk[4] = { 0xa3b1bac6u, 0x56aa3350u, 0x677d9197u, 0xb27022dcu };
  uint32_t k[4];
  for (int32_t i = 0; i < 4; i++) k[i] = z3_sm4_be32(key + i * 4) ^ fk[i];
  for (int32_t i = 0; i < 32; i++) {
    uint32_t ck = (((uint32_t)(i * 4 + 0) * 7u & 0xffu) << 24)
                | (((uint32_t)(i * 4 + 1) * 7u & 0xffu) << 16)
                | (((uint32_t)(i * 4 + 2) * 7u & 0xffu) << 8)
                |  ((uint32_t)(i * 4 + 3) * 7u & 0xffu);
    uint32_t b = z3_sm4_tau(k[1] ^ k[2] ^ k[3] ^ ck);
    uint32_t nrk = k[0] ^ b ^ z3_rotl32(b, 13) ^ z3_rotl32(b, 23);
    rk[i] = nrk;
    k[0] = k[1]; k[1] = k[2]; k[2] = k[3]; k[3] = nrk;
  }
}
static void z3_sm4_encrypt_block(const uint32_t rk[32], const uint8_t in[16], uint8_t out[16]) {
  uint32_t x0 = z3_sm4_be32(in), x1 = z3_sm4_be32(in + 4), x2 = z3_sm4_be32(in + 8), x3 = z3_sm4_be32(in + 12);
  for (int32_t i = 0; i < 32; i++) {
    uint32_t b = z3_sm4_tau(x1 ^ x2 ^ x3 ^ rk[i]);
    uint32_t nx = x0 ^ b ^ z3_rotl32(b, 2) ^ z3_rotl32(b, 10) ^ z3_rotl32(b, 18) ^ z3_rotl32(b, 24);
    x0 = x1; x1 = x2; x2 = x3; x3 = nx;
  }
  z3_sm4_put_be32(out + 0, x3); z3_sm4_put_be32(out + 4, x2);
  z3_sm4_put_be32(out + 8, x1); z3_sm4_put_be32(out + 12, x0);
}

int32_t portable_sm4_gcm_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t msg_len,
    uint64_t ctrl_va, int32_t aad_len, uint64_t tag16_va, int32_t is_decrypt) {
  if (msg_len < 0 || msg_len > 65536 || aad_len < 0 || aad_len > 64 ||
      (is_decrypt != 0 && is_decrypt != 1)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (msg_len > 0) {
    if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)msg_len)) != 0) return pf;
  }
  int32_t ctrl_len = 16 + 12 + aad_len;
  if ((pf = kwfex_raw_preflight_read_span(ctrl_va, (uint64_t)(uint32_t)ctrl_len)) != 0) return pf;
  pf = is_decrypt
    ? kwfex_raw_preflight_read_span(tag16_va, 16u)
    : kwfex_raw_preflight_write_span(tag16_va, 16u);
  if (pf != 0) return pf;

  uint8_t ctrl[128], exp_tag[16];
  uint64_t coff = 0u;
  if (kwfex_raw_page_slice_read_span(ctrl_va, ctrl_len, &coff) == ctrl_len) kwfex_back_copy_b2p(ctrl, coff, ctrl_len);
  else { int32_t rc = gva_read_bytes_checked(ctrl_va, ctrl, ctrl_len); if (rc != 0) return rc; }
  if (is_decrypt) { int32_t rc = gva_read_bytes_checked(tag16_va, exp_tag, 16); if (rc != 0) return rc; }

  uint32_t rk[32];
  z3_sm4_key_expand(ctrl, rk);
  uint8_t zero[16] = {0}, hkey[16], j0[16], e_j0[16], y[16] = {0};
  z3_sm4_encrypt_block(rk, zero, hkey);
  for (int32_t i = 0; i < 12; i++) j0[i] = ctrl[16 + i];
  j0[12] = 0u; j0[13] = 0u; j0[14] = 0u; j0[15] = 1u;
  z3_sm4_encrypt_block(rk, j0, e_j0);

  for (int32_t pos = 0; pos < aad_len; pos += 16) {
    uint8_t blk[16] = {0};
    int32_t take = (aad_len - pos < 16) ? (aad_len - pos) : 16;
    for (int32_t i = 0; i < take; i++) blk[i] = ctrl[28 + pos + i];
    z3_ghash_block(y, blk, hkey);
  }

  static uint8_t sbuf[65536];
  int32_t pos = 0;
  while (pos < msg_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, msg_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(sbuf + pos, off, n);
    pos += n;
  }

  if (is_decrypt) {
    for (int32_t p = 0; p < msg_len; p += 16) {
      uint8_t blk[16] = {0};
      int32_t take = (msg_len - p < 16) ? (msg_len - p) : 16;
      for (int32_t i = 0; i < take; i++) blk[i] = sbuf[p + i];
      z3_ghash_block(y, blk, hkey);
    }
    z3_gcm_ghash_len(y, (uint64_t)(uint32_t)aad_len, (uint64_t)(uint32_t)msg_len, hkey);
    uint8_t diff = 0u;
    for (int32_t i = 0; i < 16; i++) diff |= (uint8_t)((y[i] ^ e_j0[i]) ^ exp_tag[i]);
    if (diff != 0u) return -8;
  }

  uint8_t ctr[16], ks[16];
  for (int32_t i = 0; i < 16; i++) ctr[i] = j0[i];
  for (int32_t p = 0; p < msg_len; p += 16) {
    z3_gcm_inc32(ctr);
    z3_sm4_encrypt_block(rk, ctr, ks);
    int32_t take = (msg_len - p < 16) ? (msg_len - p) : 16;
    for (int32_t i = 0; i < take; i++) sbuf[p + i] ^= ks[i];
    if (!is_decrypt) {
      uint8_t blk[16] = {0};
      for (int32_t i = 0; i < take; i++) blk[i] = sbuf[p + i];
      z3_ghash_block(y, blk, hkey);
    }
  }

  uint8_t tag[16];
  if (!is_decrypt) {
    z3_gcm_ghash_len(y, (uint64_t)(uint32_t)aad_len, (uint64_t)(uint32_t)msg_len, hkey);
    for (int32_t i = 0; i < 16; i++) tag[i] = (uint8_t)(y[i] ^ e_j0[i]);
    uint64_t doff = 0u;
    int32_t ask = msg_len + ((tag16_va == dst_va + (uint64_t)(uint32_t)msg_len) ? 16 : 0);
    if (msg_len > 0 && kwfex_raw_page_slice_write_span(dst_va, ask, &doff) == ask && ask == msg_len + 16) {
      kwfex_back_copy_p2b(doff, sbuf, msg_len);
      kwfex_back_copy_p2b(doff + (uint64_t)(uint32_t)msg_len, tag, 16);
      return KWFEX_GVA_ST_OK;
    }
  }
  int32_t wpos = 0;
  while (wpos < msg_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, msg_len - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, sbuf + wpos, n);
    wpos += n;
  }
  if (!is_decrypt) return gva_write_bytes_checked(tag16_va, tag, 16);
  return KWFEX_GVA_ST_OK;
}

static void z3_sm3_compress(uint32_t st[8], const uint8_t blk[64]) {
  uint32_t w[68], wp[64];
  for (int32_t i = 0; i < 16; i++) w[i] = z3_sm4_be32(blk + i * 4);
  for (int32_t j = 16; j < 68; j++) {
    uint32_t x = w[j - 16] ^ w[j - 9] ^ z3_rotl32(w[j - 3], 15);
    w[j] = (x ^ z3_rotl32(x, 15) ^ z3_rotl32(x, 23)) ^ z3_rotl32(w[j - 13], 7) ^ w[j - 6];
  }
  for (int32_t j = 0; j < 64; j++) wp[j] = w[j] ^ w[j + 4];
  uint32_t A = st[0], B = st[1], C = st[2], D = st[3];
  uint32_t E = st[4], F = st[5], G = st[6], H = st[7];
  for (int32_t j = 0; j < 64; j++) {
    uint32_t tj = z3_rotl32((j < 16) ? 0x79cc4519u : 0x7a879d8au, j & 31);
    uint32_t ss1 = z3_rotl32(z3_rotl32(A, 12) + E + tj, 7);
    uint32_t ss2 = ss1 ^ z3_rotl32(A, 12);
    uint32_t ff = (j < 16) ? (A ^ B ^ C) : ((A & B) | (A & C) | (B & C));
    uint32_t gg = (j < 16) ? (E ^ F ^ G) : ((E & F) | ((~E) & G));
    uint32_t tt1 = ff + D + ss2 + wp[j];
    uint32_t tt2 = gg + H + ss1 + w[j];
    D = C; C = z3_rotl32(B, 9); B = A; A = tt1;
    H = G; G = z3_rotl32(F, 19); F = E; E = tt2 ^ z3_rotl32(tt2, 9) ^ z3_rotl32(tt2, 17);
  }
  st[0] ^= A; st[1] ^= B; st[2] ^= C; st[3] ^= D;
  st[4] ^= E; st[5] ^= F; st[6] ^= G; st[7] ^= H;
}

int32_t portable_sm3_guestva(uint64_t out32_va, uint64_t src_va, int32_t len) {
  if (len < 0) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_write_span(out32_va, 32u);
  if (pf != 0) return pf;
  if (len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  uint32_t st[8] = {
    0x7380166fu, 0x4914b2b9u, 0x172442d7u, 0xda8a0600u,
    0xa96f30bcu, 0x163138aau, 0xe38dee4du, 0xb0fb0e4eu,
  };
  uint8_t blk[64];
  int32_t bpos = 0;
  uint64_t cur = src_va;
  int32_t rem = len;
  while (rem > 0) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    int32_t p = 0;
    while (p < n) {
      int32_t take = n - p;
      if (take > 64 - bpos) take = 64 - bpos;
      kwfex_back_copy_b2p(blk + bpos, off + (uint64_t)(uint32_t)p, take);
      bpos += take; p += take;
      if (bpos == 64) { z3_sm3_compress(st, blk); bpos = 0; }
    }
    cur += (uint64_t)(uint32_t)n; rem -= n;
  }
  blk[bpos++] = 0x80u;
  if (bpos > 56) {
    while (bpos < 64) blk[bpos++] = 0u;
    z3_sm3_compress(st, blk); bpos = 0;
  }
  while (bpos < 56) blk[bpos++] = 0u;
  uint64_t bits = (uint64_t)(uint32_t)len * 8ULL;
  z3_sm4_put_be32(blk + 56, (uint32_t)(bits >> 32));
  z3_sm4_put_be32(blk + 60, (uint32_t)bits);
  z3_sm3_compress(st, blk);

  uint8_t out[32];
  for (int32_t i = 0; i < 8; i++) z3_sm4_put_be32(out + i * 4, st[i]);
  uint64_t od = 0u;
  if (kwfex_raw_page_slice_write_span(out32_va, 32, &od) == 32) {
    kwfex_back_copy_p2b(od, out, 32);
    return KWFEX_GVA_ST_OK;
  }
  return gva_write_bytes_checked(out32_va, out, 32);
}

/* --- Sparse CSR Matrix-Vector Multiply (SpMV, 4096x4096, <= 16,384 nnz) --- */
static uint32_t z3_sp_rp[4097];
static uint32_t z3_sp_ci[16384];
static float z3_sp_val[16384];
static float z3_sp_x[4096];
static float z3_sp_y[4096];

int32_t portable_spmv_csr_f32_guestva(
    uint64_t y_va, uint64_t rp_va, uint64_t ci_va, uint64_t val_va, uint64_t x_va,
    int32_t n_rows, int32_t n_cols, int32_t nnz) {
  if (n_rows <= 0 || n_rows > 4096 || n_cols <= 0 || n_cols > 4096 || nnz < 0 || nnz > 16384) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(y_va, (uint64_t)(uint32_t)n_rows * 4u)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(rp_va, (uint64_t)(uint32_t)(n_rows + 1) * 4u)) != 0) return pf;
  if (nnz > 0) {
    if ((pf = kwfex_raw_preflight_read_span(ci_va, (uint64_t)(uint32_t)nnz * 4u)) != 0) return pf;
    if ((pf = kwfex_raw_preflight_read_span(val_va, (uint64_t)(uint32_t)nnz * 4u)) != 0) return pf;
  }
  if ((pf = kwfex_raw_preflight_read_span(x_va, (uint64_t)(uint32_t)n_cols * 4u)) != 0) return pf;

  uint64_t off = 0u;
  int32_t rp_b = (n_rows + 1) * 4, nnz_b = nnz * 4, x_b = n_cols * 4, y_b = n_rows * 4;
  int32_t pos = 0;
  while (pos < rp_b) {
    int32_t n = kwfex_raw_page_slice_read_span(rp_va + (uint64_t)(uint32_t)pos, rp_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_sp_rp + pos, off, n); pos += n;
  }
  pos = 0;
  while (pos < nnz_b) {
    int32_t n = kwfex_raw_page_slice_read_span(ci_va + (uint64_t)(uint32_t)pos, nnz_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_sp_ci + pos, off, n); pos += n;
  }
  pos = 0;
  while (pos < nnz_b) {
    int32_t n = kwfex_raw_page_slice_read_span(val_va + (uint64_t)(uint32_t)pos, nnz_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_sp_val + pos, off, n); pos += n;
  }
  pos = 0;
  while (pos < x_b) {
    int32_t n = kwfex_raw_page_slice_read_span(x_va + (uint64_t)(uint32_t)pos, x_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_sp_x + pos, off, n); pos += n;
  }

  for (int32_t r = 0; r < n_rows; r++) {
    uint32_t start = z3_sp_rp[r], end = z3_sp_rp[r + 1];
    if (start > end || end > (uint32_t)nnz) return -KWFEX_GVA_ST_OVERFLOW;
    float sum = 0.0f;
    uint32_t k = start;
#ifdef __wasm_simd128__
    v128_t acc = wasm_f32x4_splat(0.0f);
    for (; k + 4u <= end; k += 4u) {
      uint32_t c0 = z3_sp_ci[k], c1 = z3_sp_ci[k + 1], c2 = z3_sp_ci[k + 2], c3 = z3_sp_ci[k + 3];
      if (c0 >= (uint32_t)n_cols || c1 >= (uint32_t)n_cols || c2 >= (uint32_t)n_cols || c3 >= (uint32_t)n_cols) {
        return -KWFEX_GVA_ST_OVERFLOW;
      }
      v128_t xv = wasm_f32x4_make(z3_sp_x[c0], z3_sp_x[c1], z3_sp_x[c2], z3_sp_x[c3]);
      v128_t vv = wasm_v128_load(z3_sp_val + k);
      acc = wasm_f32x4_add(acc, wasm_f32x4_mul(vv, xv));
    }
    float ap[4];
    wasm_v128_store(ap, acc);
    sum = (ap[0] + ap[1]) + (ap[2] + ap[3]);
#endif
    for (; k < end; k++) {
      uint32_t c = z3_sp_ci[k];
      if (c >= (uint32_t)n_cols) return -KWFEX_GVA_ST_OVERFLOW;
      sum += z3_sp_val[k] * z3_sp_x[c];
    }
    z3_sp_y[r] = sum;
  }

  pos = 0;
  while (pos < y_b) {
    int32_t n = kwfex_raw_page_slice_write_span(y_va + (uint64_t)(uint32_t)pos, y_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_sp_y + pos, n); pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_BLOOM_MORSE_KMEANS_CBOR_LTO_CHECK (SUITE #23):
 *   1. portable_cbor_codec_guestva:
 *        RFC 8949 CBOR strict validator (mode=0, major types 0..5 + 7, depth<=32)
 *        + structured KV record encoder (mode=1) + decoder (mode=2) round-trip
 *        over 64 KiB GuestVA (hits <= 2, malformed=-2).
 *   2. portable_kmeans_4d_v128_guestva:
 *        v128 f32x4 4D k-Means classifier + centroid updater (4,096 pts =
 *        64 KiB, K=16 centroids, zero extract_lane/replace_lane, hits <= 4).
 *   3. portable_split_bloom_v128_guestva:
 *        Parquet-style 64 KiB Split-Block v128 Bloom Filter (2,048 x 256-bit
 *        blocks, 8-salt fmix64 double-hash, insert/query 8,192 keys).
 * ============================================================================ */

static uint8_t z3_cb_in[65536];
static uint8_t z3_cb_out[65536];

static int32_t z3_cb_put_head(uint8_t *dst, int32_t cap, int32_t *op, uint32_t major, uint64_t val) {
  uint8_t mb = (uint8_t)(major << 5);
  if (val < 24u) {
    if (*op + 1 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = (uint8_t)(mb | (uint8_t)val);
  } else if (val <= 0xffu) {
    if (*op + 2 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = (uint8_t)(mb | 24u); dst[(*op)++] = (uint8_t)val;
  } else if (val <= 0xffffu) {
    if (*op + 3 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = (uint8_t)(mb | 25u);
    dst[(*op)++] = (uint8_t)(val >> 8); dst[(*op)++] = (uint8_t)val;
  } else if (val <= 0xffffffffu) {
    if (*op + 5 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = (uint8_t)(mb | 26u);
    z3_sm4_put_be32(dst + *op, (uint32_t)val); *op += 4;
  } else {
    if (*op + 9 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = (uint8_t)(mb | 27u);
    z3_sm4_put_be32(dst + *op, (uint32_t)(val >> 32));
    z3_sm4_put_be32(dst + *op + 4, (uint32_t)val);
    *op += 8;
  }
  return 0;
}

static int32_t z3_cb_read_head(const uint8_t *src, int32_t len, int32_t *sp, uint32_t *out_maj, uint64_t *out_val) {
  if (*sp >= len) return -KWFEX_GVA_ST_PROT;
  uint32_t b0 = src[(*sp)++];
  uint32_t maj = b0 >> 5;
  uint32_t ai = b0 & 31u;
  uint64_t val = 0u;
  if (ai < 24u) {
    val = (uint64_t)ai;
  } else if (ai == 24u) {
    if (*sp + 1 > len) return -KWFEX_GVA_ST_PROT;
    val = (uint64_t)src[(*sp)++];
  } else if (ai == 25u) {
    if (*sp + 2 > len) return -KWFEX_GVA_ST_PROT;
    val = ((uint64_t)src[*sp] << 8) | (uint64_t)src[*sp + 1];
    *sp += 2;
  } else if (ai == 26u) {
    if (*sp + 4 > len) return -KWFEX_GVA_ST_PROT;
    val = (uint64_t)z3_sm4_be32(src + *sp);
    *sp += 4;
  } else if (ai == 27u) {
    if (*sp + 8 > len) return -KWFEX_GVA_ST_PROT;
    val = ((uint64_t)z3_sm4_be32(src + *sp) << 32) | (uint64_t)z3_sm4_be32(src + *sp + 4);
    *sp += 8;
  } else {
    return -KWFEX_GVA_ST_PROT; /* Reject 28..31 */
  }
  *out_maj = maj;
  *out_val = val;
  return 0;
}

static int32_t z3_cb_validate_rec(
    const uint8_t *src, int32_t len, int32_t *sp, int32_t depth, uint32_t stats[8]) {
  if (depth > 32) return -KWFEX_GVA_ST_PROT;
  uint32_t maj = 0u;
  uint64_t val = 0u;
  int32_t rc = z3_cb_read_head(src, len, sp, &maj, &val);
  if (rc != 0) return rc;
  stats[0]++;
  if ((uint32_t)depth > stats[1]) stats[1] = (uint32_t)depth;
  if (maj == 0u || maj == 1u) {
    stats[2 + maj]++;
    return 0;
  }
  if (maj == 2u || maj == 3u) {
    if (val > (uint64_t)(uint32_t)(len - *sp)) return -KWFEX_GVA_ST_PROT;
    if (maj == 3u && z3_validate_utf8_rfc3629(src + *sp, (int32_t)val) != 0) return -KWFEX_GVA_ST_PROT;
    *sp += (int32_t)val;
    stats[2 + maj]++;
    return 0;
  }
  if (maj == 4u) {
    stats[6]++;
    if (val > 65536u) return -KWFEX_GVA_ST_PROT;
    for (uint64_t i = 0u; i < val; i++) {
      if ((rc = z3_cb_validate_rec(src, len, sp, depth + 1, stats)) != 0) return rc;
    }
    return 0;
  }
  if (maj == 5u) {
    stats[7]++;
    if (val > 32768u) return -KWFEX_GVA_ST_PROT;
    for (uint64_t i = 0u; i < val; i++) {
      if ((rc = z3_cb_validate_rec(src, len, sp, depth + 1, stats)) != 0) return rc;
      if ((rc = z3_cb_validate_rec(src, len, sp, depth + 1, stats)) != 0) return rc;
    }
    return 0;
  }
  if (maj == 7u) {
    if (val >= 20u && val <= 23u) return 0;
    return -KWFEX_GVA_ST_PROT;
  }
  return -KWFEX_GVA_ST_PROT;
}

int32_t portable_cbor_codec_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t mode) {
  if (mode < 0 || mode > 2 || src_len < 0 || src_len > 65536 || dst_cap < 0 || dst_cap > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_cb_in + rpos, off, n);
    rpos += n;
  }

  int32_t op = 0;
  if (mode == 0) {
    if (dst_cap < 32 || src_len == 0) return -KWFEX_GVA_ST_PROT;
    uint32_t stats[8] = {0};
    int32_t sp = 0;
    int32_t rc = z3_cb_validate_rec(z3_cb_in, src_len, &sp, 0, stats);
    if (rc != 0 || sp != src_len) return -KWFEX_GVA_ST_PROT;
    for (int32_t i = 0; i < 8; i++) put_le32_u8(z3_cb_out + i * 4, stats[i]);
    op = 32;
  } else if (mode == 1) {
    /* Encode binary records: u32 count, then count x { u64 id, i64 delta, u16 tlen, u16 blen, text, bytes } */
    if (src_len < 4) return -KWFEX_GVA_ST_PROT;
    uint32_t count = load_le32_u8(z3_cb_in);
    int32_t sp = 4, rc;
    if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 4u, (uint64_t)count)) != 0) return rc;
    for (uint32_t i = 0u; i < count; i++) {
      if (sp + 20 > src_len) return -KWFEX_GVA_ST_PROT;
      uint64_t id = load_le64_u8(z3_cb_in + sp);
      int64_t delta = (int64_t)load_le64_u8(z3_cb_in + sp + 8);
      uint32_t tlen = (uint32_t)z3_cb_in[sp + 16] | ((uint32_t)z3_cb_in[sp + 17] << 8);
      uint32_t blen = (uint32_t)z3_cb_in[sp + 18] | ((uint32_t)z3_cb_in[sp + 19] << 8);
      sp += 20;
      if (sp + (int32_t)(tlen + blen) > src_len) return -KWFEX_GVA_ST_PROT;
      if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 5u, 4u)) != 0) return rc;
      if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 0u, 0u)) != 0) return rc;
      if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 0u, id)) != 0) return rc;
      if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 0u, 1u)) != 0) return rc;
      if (delta >= 0) {
        if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 0u, (uint64_t)delta)) != 0) return rc;
      } else {
        if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 1u, (uint64_t)(-(delta + 1)))) != 0) return rc;
      }
      if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 0u, 2u)) != 0) return rc;
      if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 3u, (uint64_t)tlen)) != 0) return rc;
      if (op + (int32_t)tlen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (uint32_t k = 0u; k < tlen; k++) z3_cb_out[op++] = z3_cb_in[sp++];
      if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 0u, 3u)) != 0) return rc;
      if ((rc = z3_cb_put_head(z3_cb_out, dst_cap, &op, 2u, (uint64_t)blen)) != 0) return rc;
      if (op + (int32_t)blen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (uint32_t k = 0u; k < blen; k++) z3_cb_out[op++] = z3_cb_in[sp++];
    }
  } else {
    /* Decode CBOR array(count) of map(4) back to exact binary record stream */
    int32_t sp = 0, rc;
    uint32_t maj = 0u;
    uint64_t count = 0u;
    if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &maj, &count)) != 0 || maj != 4u) return -KWFEX_GVA_ST_PROT;
    if (op + 4 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
    put_le32_u8(z3_cb_out, (uint32_t)count); op = 4;
    for (uint64_t i = 0u; i < count; i++) {
      uint64_t mlen = 0u, k = 0u, id = 0u, dv = 0u, tlen = 0u, blen = 0u;
      uint32_t km = 0u, dm = 0u;
      if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &maj, &mlen)) != 0 || maj != 5u || mlen != 4u) return -KWFEX_GVA_ST_PROT;
      if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &km, &k)) != 0 || km != 0u || k != 0u) return -KWFEX_GVA_ST_PROT;
      if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &maj, &id)) != 0 || maj != 0u) return -KWFEX_GVA_ST_PROT;
      if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &km, &k)) != 0 || km != 0u || k != 1u) return -KWFEX_GVA_ST_PROT;
      if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &dm, &dv)) != 0 || (dm != 0u && dm != 1u)) return -KWFEX_GVA_ST_PROT;
      int64_t delta = (dm == 0u) ? (int64_t)dv : -(int64_t)dv - 1;
      if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &km, &k)) != 0 || km != 0u || k != 2u) return -KWFEX_GVA_ST_PROT;
      if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &maj, &tlen)) != 0 || maj != 3u || tlen > (uint64_t)(uint32_t)(src_len - sp)) return -KWFEX_GVA_ST_PROT;
      int32_t toff = sp; sp += (int32_t)tlen;
      if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &km, &k)) != 0 || km != 0u || k != 3u) return -KWFEX_GVA_ST_PROT;
      if ((rc = z3_cb_read_head(z3_cb_in, src_len, &sp, &maj, &blen)) != 0 || maj != 2u || blen > (uint64_t)(uint32_t)(src_len - sp)) return -KWFEX_GVA_ST_PROT;
      int32_t boff = sp; sp += (int32_t)blen;
      if (op + 20 + (int32_t)(tlen + blen) > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      put_le64_u8(z3_cb_out + op, id);
      put_le64_u8(z3_cb_out + op + 8, (uint64_t)delta);
      z3_cb_out[op + 16] = (uint8_t)(tlen & 0xffu); z3_cb_out[op + 17] = (uint8_t)(tlen >> 8);
      z3_cb_out[op + 18] = (uint8_t)(blen & 0xffu); z3_cb_out[op + 19] = (uint8_t)(blen >> 8);
      op += 20;
      for (uint64_t j = 0u; j < tlen; j++) z3_cb_out[op++] = z3_cb_in[toff + (int32_t)j];
      for (uint64_t j = 0u; j < blen; j++) z3_cb_out[op++] = z3_cb_in[boff + (int32_t)j];
    }
    if (sp != src_len) return -KWFEX_GVA_ST_PROT;
  }

  int32_t wpos = 0;
  while (wpos < op) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, op - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_cb_out + wpos, n);
    wpos += n;
  }
  return op;
}

/* --- v128 f32x4 4D k-Means classifier + centroid updater (4,096 x 4D = 64 KiB) --- */
static float z3_km_pts[4096 * 4];
static float z3_km_cent[16 * 4];
static float z3_km_sum[16 * 4];
static uint8_t z3_km_lbl[4096];

int32_t portable_kmeans_4d_v128_guestva(
    uint64_t labels_va, uint64_t cent_out_va,
    uint64_t pts_va, int32_t n_pts, uint64_t cent_in_va, int32_t k_cnt) {
  if (n_pts <= 0 || n_pts > 4096 || k_cnt <= 0 || k_cnt > 16) return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t pts_b = (uint32_t)n_pts * 16u;
  uint32_t cent_b = (uint32_t)k_cnt * 16u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(labels_va, (uint64_t)(uint32_t)n_pts)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_write_span(cent_out_va, (uint64_t)cent_b)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(pts_va, (uint64_t)pts_b)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(cent_in_va, (uint64_t)cent_b)) != 0) return pf;

  uint64_t off = 0u;
  int32_t pos = 0;
  while (pos < (int32_t)pts_b) {
    int32_t n = kwfex_raw_page_slice_read_span(pts_va + (uint64_t)(uint32_t)pos, (int32_t)pts_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_km_pts + pos, off, n); pos += n;
  }
  pos = 0;
  while (pos < (int32_t)cent_b) {
    int32_t n = kwfex_raw_page_slice_read_span(cent_in_va + (uint64_t)(uint32_t)pos, (int32_t)cent_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_km_cent + pos, off, n); pos += n;
  }

  uint32_t cnt[16];
  for (int32_t k = 0; k < k_cnt; k++) {
    cnt[k] = 0u;
    for (int32_t d = 0; d < 4; d++) z3_km_sum[k * 4 + d] = 0.0f;
  }
  for (int32_t p = 0; p < n_pts; p++) {
    int32_t best_k = 0;
    float best_d = 1e38f;
#ifdef __wasm_simd128__
    v128_t pv = wasm_v128_load(z3_km_pts + p * 4);
    for (int32_t k = 0; k < k_cnt; k++) {
      v128_t df = wasm_f32x4_sub(pv, wasm_v128_load(z3_km_cent + k * 4));
      v128_t sq = wasm_f32x4_mul(df, df);
      float sp[4];
      wasm_v128_store(sp, sq);
      float dist = (sp[0] + sp[1]) + (sp[2] + sp[3]);
      if (dist < best_d) { best_d = dist; best_k = k; }
    }
    wasm_v128_store(z3_km_sum + best_k * 4, wasm_f32x4_add(wasm_v128_load(z3_km_sum + best_k * 4), pv));
#else
    const float *pp = z3_km_pts + p * 4;
    for (int32_t k = 0; k < k_cnt; k++) {
      const float *cp = z3_km_cent + k * 4;
      float d0 = pp[0] - cp[0], d1 = pp[1] - cp[1], d2 = pp[2] - cp[2], d3 = pp[3] - cp[3];
      float dist = (d0 * d0 + d1 * d1) + (d2 * d2 + d3 * d3);
      if (dist < best_d) { best_d = dist; best_k = k; }
    }
    for (int32_t d = 0; d < 4; d++) z3_km_sum[best_k * 4 + d] += pp[d];
#endif
    z3_km_lbl[p] = (uint8_t)best_k;
    cnt[best_k]++;
  }

  for (int32_t k = 0; k < k_cnt; k++) {
    if (cnt[k] > 0u) {
      float inv = 1.0f / (float)cnt[k];
#ifdef __wasm_simd128__
      wasm_v128_store(z3_km_cent + k * 4, wasm_f32x4_mul(wasm_v128_load(z3_km_sum + k * 4), wasm_f32x4_splat(inv)));
#else
      for (int32_t d = 0; d < 4; d++) z3_km_cent[k * 4 + d] = z3_km_sum[k * 4 + d] * inv;
#endif
    }
  }

  pos = 0;
  while (pos < n_pts) {
    int32_t n = kwfex_raw_page_slice_write_span(labels_va + (uint64_t)(uint32_t)pos, n_pts - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_km_lbl + pos, n); pos += n;
  }
  pos = 0;
  while (pos < (int32_t)cent_b) {
    int32_t n = kwfex_raw_page_slice_write_span(cent_out_va + (uint64_t)(uint32_t)pos, (int32_t)cent_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_km_cent + pos, n); pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- Split-Block v128 Bloom Filter (64 KiB = 2,048 x 256-bit blocks) --- */
static const uint32_t z3_sbf_salt[8] = {
  0x47b6137bu, 0x44974d91u, 0x8824ad5bu, 0xa2b7289du,
  0x705495c7u, 0x2df1424bu, 0x9efc4947u, 0x5c6bfb31u,
};
static uint8_t z3_sbf_bits[65536];
static uint64_t z3_sbf_keys[8192];
static uint8_t z3_sbf_hits[8192];

int32_t portable_split_bloom_v128_guestva(
    uint64_t filter_va, uint64_t keys_va, int32_t n_keys, uint64_t out_va, int32_t mode) {
  if ((mode != 0 && mode != 1) || n_keys < 0 || n_keys > 8192) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  uint32_t kb = (uint32_t)n_keys * 8u;
  if (mode == 0) {
    if ((pf = kwfex_raw_preflight_write_span(filter_va, 65536u)) != 0) return pf;
  } else {
    if ((pf = kwfex_raw_preflight_read_span(filter_va, 65536u)) != 0) return pf;
    if (n_keys > 0 && (pf = kwfex_raw_preflight_write_span(out_va, (uint64_t)(uint32_t)n_keys)) != 0) return pf;
  }
  if (n_keys > 0 && (pf = kwfex_raw_preflight_read_span(keys_va, (uint64_t)kb)) != 0) return pf;

  uint64_t off = 0u;
  int32_t pos = 0;
  while (pos < 65536) {
    int32_t n = kwfex_raw_page_slice_read_span(filter_va + (uint64_t)(uint32_t)pos, 65536 - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_sbf_bits + pos, off, n); pos += n;
  }
  pos = 0;
  while (pos < (int32_t)kb) {
    int32_t n = kwfex_raw_page_slice_read_span(keys_va + (uint64_t)(uint32_t)pos, (int32_t)kb - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_sbf_keys + pos, off, n); pos += n;
  }

  int32_t found_cnt = 0;
  for (int32_t i = 0; i < n_keys; i++) {
    uint64_t h1 = z3_fmix64(z3_sbf_keys[i]);
    uint32_t h2 = (uint32_t)(h1 >> 32);
    uint32_t blk = (uint32_t)(h1 & 2047u);
    uint32_t mask[8] __attribute__((aligned(16)));
    for (int32_t j = 0; j < 8; j++) mask[j] = 1u << ((h2 * z3_sbf_salt[j]) >> 27);
    uint8_t *bp = z3_sbf_bits + blk * 32u;
#ifdef __wasm_simd128__
    v128_t b0 = wasm_v128_load(bp), b1 = wasm_v128_load(bp + 16);
    v128_t m0 = wasm_v128_load(mask), m1 = wasm_v128_load(mask + 4);
    if (mode == 0) {
      wasm_v128_store(bp, wasm_v128_or(b0, m0));
      wasm_v128_store(bp + 16, wasm_v128_or(b1, m1));
    } else {
      v128_t e0 = wasm_i32x4_eq(wasm_v128_and(b0, m0), m0);
      v128_t e1 = wasm_i32x4_eq(wasm_v128_and(b1, m1), m1);
      uint8_t hit = (wasm_i32x4_all_true(wasm_v128_and(e0, e1))) ? 1u : 0u;
      z3_sbf_hits[i] = hit;
      found_cnt += (int32_t)hit;
    }
#else
    uint32_t *wp = (uint32_t *)bp;
    if (mode == 0) {
      for (int32_t j = 0; j < 8; j++) wp[j] |= mask[j];
    } else {
      uint8_t hit = 1u;
      for (int32_t j = 0; j < 8; j++) if ((wp[j] & mask[j]) != mask[j]) { hit = 0u; break; }
      z3_sbf_hits[i] = hit;
      found_cnt += (int32_t)hit;
    }
#endif
  }

  if (mode == 0) {
    pos = 0;
    while (pos < 65536) {
      int32_t n = kwfex_raw_page_slice_write_span(filter_va + (uint64_t)(uint32_t)pos, 65536 - pos, &off);
      if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
      kwfex_back_copy_p2b(off, z3_sbf_bits + pos, n); pos += n;
    }
    return n_keys;
  }
  pos = 0;
  while (pos < n_keys) {
    int32_t n = kwfex_raw_page_slice_write_span(out_va + (uint64_t)(uint32_t)pos, n_keys - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_sbf_hits + pos, n); pos += n;
  }
  return found_cnt;
}

/* ============================================================================
 * Z3_MSGPACK_SOBEL_FIR_ECDH_LTO_CHECK (SUITE #24):
 *   1. portable_msgpack_codec_guestva:
 *        MessagePack strict validator (mode=0) + binary KV encoder (mode=1) +
 *        decoder (mode=2) round-trip (64 KiB, hits <= 2, malformed=-2).
 *   2. portable_fir64_f32_v128_guestva:
 *        64-tap f32x4 SIMD causal FIR audio low-pass filter (16,384 f32 =
 *        64 KiB GuestVA, zero extract_lane/replace_lane, hits <= 3).
 *   3. portable_hotp_hkdf_batch_guestva:
 *        RFC 4226/6238 HOTP (HMAC-SHA1 reusing z3_sha1_compress) + HKDF-SHA256
 *        (reusing z3_hmac_sha256_priv) batch (<= 2,048 x 32 B = 64 KiB).
 * ============================================================================ */

static uint8_t z3_mp_in[65536];
static uint8_t z3_mp_out[65536];

static int32_t z3_mp_put_uint(uint8_t *dst, int32_t cap, int32_t *op, uint64_t v) {
  if (v <= 0x7fu) {
    if (*op + 1 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = (uint8_t)v;
  } else if (v <= 0xffu) {
    if (*op + 2 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = 0xccu; dst[(*op)++] = (uint8_t)v;
  } else if (v <= 0xffffu) {
    if (*op + 3 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = 0xcdu; dst[(*op)++] = (uint8_t)(v >> 8); dst[(*op)++] = (uint8_t)v;
  } else if (v <= 0xffffffffu) {
    if (*op + 5 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = 0xceu; z3_sm4_put_be32(dst + *op, (uint32_t)v); *op += 4;
  } else {
    if (*op + 9 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = 0xcfu;
    z3_sm4_put_be32(dst + *op, (uint32_t)(v >> 32));
    z3_sm4_put_be32(dst + *op + 4, (uint32_t)v);
    *op += 8;
  }
  return 0;
}

static int32_t z3_mp_put_int(uint8_t *dst, int32_t cap, int32_t *op, int64_t v) {
  if (v >= 0) return z3_mp_put_uint(dst, cap, op, (uint64_t)v);
  if (v >= -32) {
    if (*op + 1 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = (uint8_t)v;
  } else if (v >= -128) {
    if (*op + 2 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = 0xd0u; dst[(*op)++] = (uint8_t)v;
  } else if (v >= -32768) {
    if (*op + 3 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    uint16_t u = (uint16_t)(int16_t)v;
    dst[(*op)++] = 0xd1u; dst[(*op)++] = (uint8_t)(u >> 8); dst[(*op)++] = (uint8_t)u;
  } else if (v >= -2147483648LL) {
    if (*op + 5 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = 0xd2u; z3_sm4_put_be32(dst + *op, (uint32_t)(int32_t)v); *op += 4;
  } else {
    if (*op + 9 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    uint64_t u = (uint64_t)v;
    dst[(*op)++] = 0xd3u;
    z3_sm4_put_be32(dst + *op, (uint32_t)(u >> 32));
    z3_sm4_put_be32(dst + *op + 4, (uint32_t)u);
    *op += 8;
  }
  return 0;
}

static int32_t z3_mp_read_uint(const uint8_t *src, int32_t len, int32_t *sp, uint64_t *out) {
  if (*sp >= len) return -KWFEX_GVA_ST_PROT;
  uint32_t b = src[(*sp)++];
  if (b <= 0x7fu) { *out = (uint64_t)b; return 0; }
  if (b == 0xccu) { if (*sp + 1 > len) return -KWFEX_GVA_ST_PROT; *out = src[(*sp)++]; return 0; }
  if (b == 0xcdu) { if (*sp + 2 > len) return -KWFEX_GVA_ST_PROT; *out = ((uint64_t)src[*sp] << 8) | src[*sp + 1]; *sp += 2; return 0; }
  if (b == 0xceu) { if (*sp + 4 > len) return -KWFEX_GVA_ST_PROT; *out = z3_sm4_be32(src + *sp); *sp += 4; return 0; }
  if (b == 0xcfu) { if (*sp + 8 > len) return -KWFEX_GVA_ST_PROT; *out = ((uint64_t)z3_sm4_be32(src + *sp) << 32) | z3_sm4_be32(src + *sp + 4); *sp += 8; return 0; }
  return -KWFEX_GVA_ST_PROT;
}

static int32_t z3_mp_read_int(const uint8_t *src, int32_t len, int32_t *sp, int64_t *out) {
  if (*sp >= len) return -KWFEX_GVA_ST_PROT;
  uint32_t b = src[*sp];
  if (b <= 0x7fu || (b >= 0xccu && b <= 0xcfu)) {
    uint64_t u = 0u;
    int32_t rc = z3_mp_read_uint(src, len, sp, &u);
    if (rc != 0) return rc;
    *out = (int64_t)u;
    return 0;
  }
  (*sp)++;
  if (b >= 0xe0u) { *out = (int64_t)(int8_t)b; return 0; }
  if (b == 0xd0u) { if (*sp + 1 > len) return -KWFEX_GVA_ST_PROT; *out = (int64_t)(int8_t)src[(*sp)++]; return 0; }
  if (b == 0xd1u) { if (*sp + 2 > len) return -KWFEX_GVA_ST_PROT; uint16_t u = (uint16_t)((src[*sp] << 8) | src[*sp + 1]); *sp += 2; *out = (int64_t)(int16_t)u; return 0; }
  if (b == 0xd2u) { if (*sp + 4 > len) return -KWFEX_GVA_ST_PROT; uint32_t u = z3_sm4_be32(src + *sp); *sp += 4; *out = (int64_t)(int32_t)u; return 0; }
  if (b == 0xd3u) { if (*sp + 8 > len) return -KWFEX_GVA_ST_PROT; uint64_t u = ((uint64_t)z3_sm4_be32(src + *sp) << 32) | z3_sm4_be32(src + *sp + 4); *sp += 8; *out = (int64_t)u; return 0; }
  return -KWFEX_GVA_ST_PROT;
}

static int32_t z3_mp_validate(const uint8_t *src, int32_t len, int32_t *sp, int32_t depth, uint32_t *cnt) {
  if (depth > 32 || *sp >= len) return -KWFEX_GVA_ST_PROT;
  uint32_t b = src[(*sp)++];
  (*cnt)++;
  if (b <= 0x7fu || b >= 0xe0u || b == 0xc0u || b == 0xc2u || b == 0xc3u) return 0;
  if (b == 0xc1u) return -KWFEX_GVA_ST_PROT; /* Never-used tag */
  if (b >= 0x80u && b <= 0x8fu) {
    uint32_t n = b & 15u;
    for (uint32_t i = 0u; i < n; i++) {
      int32_t rc = z3_mp_validate(src, len, sp, depth + 1, cnt);
      if (rc != 0) return rc;
      if ((rc = z3_mp_validate(src, len, sp, depth + 1, cnt)) != 0) return rc;
    }
    return 0;
  }
  if (b >= 0x90u && b <= 0x9fu) {
    uint32_t n = b & 15u;
    for (uint32_t i = 0u; i < n; i++) {
      int32_t rc = z3_mp_validate(src, len, sp, depth + 1, cnt);
      if (rc != 0) return rc;
    }
    return 0;
  }
  if (b >= 0xa0u && b <= 0xbfu) {
    uint32_t n = b & 31u;
    if ((int32_t)n > len - *sp || z3_validate_utf8_rfc3629(src + *sp, (int32_t)n) != 0) return -KWFEX_GVA_ST_PROT;
    *sp += (int32_t)n;
    return 0;
  }
  if (b == 0xccu || b == 0xd0u) { if (*sp + 1 > len) return -KWFEX_GVA_ST_PROT; (*sp) += 1; return 0; }
  if (b == 0xcdu || b == 0xd1u) { if (*sp + 2 > len) return -KWFEX_GVA_ST_PROT; (*sp) += 2; return 0; }
  if (b == 0xceu || b == 0xd2u || b == 0xcau) { if (*sp + 4 > len) return -KWFEX_GVA_ST_PROT; (*sp) += 4; return 0; }
  if (b == 0xcfu || b == 0xd3u || b == 0xcbu) { if (*sp + 8 > len) return -KWFEX_GVA_ST_PROT; (*sp) += 8; return 0; }
  if (b == 0xc4u || b == 0xc5u || b == 0xd9u || b == 0xdau) {
    uint32_t n;
    if (b == 0xc4u || b == 0xd9u) { if (*sp + 1 > len) return -KWFEX_GVA_ST_PROT; n = src[(*sp)++]; }
    else { if (*sp + 2 > len) return -KWFEX_GVA_ST_PROT; n = ((uint32_t)src[*sp] << 8) | src[*sp + 1]; *sp += 2; }
    if ((int32_t)n > len - *sp) return -KWFEX_GVA_ST_PROT;
    if ((b == 0xd9u || b == 0xdau) && z3_validate_utf8_rfc3629(src + *sp, (int32_t)n) != 0) return -KWFEX_GVA_ST_PROT;
    *sp += (int32_t)n;
    return 0;
  }
  if (b == 0xdcu || b == 0xdeu) {
    if (*sp + 2 > len) return -KWFEX_GVA_ST_PROT;
    uint32_t n = ((uint32_t)src[*sp] << 8) | src[*sp + 1]; *sp += 2;
    for (uint32_t i = 0u; i < n; i++) {
      int32_t rc = z3_mp_validate(src, len, sp, depth + 1, cnt);
      if (rc != 0) return rc;
      if (b == 0xdeu && (rc = z3_mp_validate(src, len, sp, depth + 1, cnt)) != 0) return rc;
    }
    return 0;
  }
  return -KWFEX_GVA_ST_PROT;
}

int32_t portable_msgpack_codec_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t mode) {
  if (mode < 0 || mode > 2 || src_len < 0 || src_len > 65536 || dst_cap < 0 || dst_cap > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mp_in + rpos, off, n); rpos += n;
  }

  int32_t op = 0;
  if (mode == 0) {
    if (dst_cap < 4 || src_len == 0) return -KWFEX_GVA_ST_PROT;
    int32_t sp = 0;
    uint32_t cnt = 0u;
    if (z3_mp_validate(z3_mp_in, src_len, &sp, 0, &cnt) != 0 || sp != src_len) return -KWFEX_GVA_ST_PROT;
    put_le32_u8(z3_mp_out, cnt);
    op = 4;
  } else if (mode == 1) {
    if (src_len < 4) return -KWFEX_GVA_ST_PROT;
    uint32_t count = load_le32_u8(z3_mp_in);
    int32_t sp = 4, rc;
    if (count <= 15u) {
      if (op + 1 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mp_out[op++] = (uint8_t)(0x90u | count);
    } else if (count <= 65535u) {
      if (op + 3 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mp_out[op++] = 0xdcu; z3_mp_out[op++] = (uint8_t)(count >> 8); z3_mp_out[op++] = (uint8_t)count;
    } else return -KWFEX_GVA_ST_OVERFLOW;
    for (uint32_t i = 0u; i < count; i++) {
      if (sp + 20 > src_len) return -KWFEX_GVA_ST_PROT;
      uint64_t id = load_le64_u8(z3_mp_in + sp);
      int64_t delta = (int64_t)load_le64_u8(z3_mp_in + sp + 8);
      uint32_t tlen = (uint32_t)z3_mp_in[sp + 16] | ((uint32_t)z3_mp_in[sp + 17] << 8);
      uint32_t blen = (uint32_t)z3_mp_in[sp + 18] | ((uint32_t)z3_mp_in[sp + 19] << 8);
      sp += 20;
      if (sp + (int32_t)(tlen + blen) > src_len || op + 10 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mp_out[op++] = 0x84u; /* fixmap(4) */
      z3_mp_out[op++] = 0xa2u; z3_mp_out[op++] = 'i'; z3_mp_out[op++] = 'd';
      if ((rc = z3_mp_put_uint(z3_mp_out, dst_cap, &op, id)) != 0) return rc;
      if (op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mp_out[op++] = 0xa1u; z3_mp_out[op++] = 'd';
      if ((rc = z3_mp_put_int(z3_mp_out, dst_cap, &op, delta)) != 0) return rc;
      if (op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mp_out[op++] = 0xa1u; z3_mp_out[op++] = 't';
      if (tlen <= 31u) { if (op + 1 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW; z3_mp_out[op++] = (uint8_t)(0xa0u | tlen); }
      else if (tlen <= 255u) { if (op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW; z3_mp_out[op++] = 0xd9u; z3_mp_out[op++] = (uint8_t)tlen; }
      else { if (op + 3 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW; z3_mp_out[op++] = 0xdau; z3_mp_out[op++] = (uint8_t)(tlen >> 8); z3_mp_out[op++] = (uint8_t)tlen; }
      if (op + (int32_t)tlen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (uint32_t k = 0u; k < tlen; k++) z3_mp_out[op++] = z3_mp_in[sp++];
      if (op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mp_out[op++] = 0xa1u; z3_mp_out[op++] = 'b';
      if (blen <= 255u) { if (op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW; z3_mp_out[op++] = 0xc4u; z3_mp_out[op++] = (uint8_t)blen; }
      else { if (op + 3 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW; z3_mp_out[op++] = 0xc5u; z3_mp_out[op++] = (uint8_t)(blen >> 8); z3_mp_out[op++] = (uint8_t)blen; }
      if (op + (int32_t)blen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (uint32_t k = 0u; k < blen; k++) z3_mp_out[op++] = z3_mp_in[sp++];
    }
  } else {
    int32_t sp = 0;
    if (sp >= src_len) return -KWFEX_GVA_ST_PROT;
    uint32_t ab = z3_mp_in[sp++], count = 0u;
    if (ab >= 0x90u && ab <= 0x9fu) count = ab & 15u;
    else if (ab == 0xdcu && sp + 2 <= src_len) { count = ((uint32_t)z3_mp_in[sp] << 8) | z3_mp_in[sp + 1]; sp += 2; }
    else return -KWFEX_GVA_ST_PROT;
    if (op + 4 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
    put_le32_u8(z3_mp_out, count); op = 4;
    for (uint32_t i = 0u; i < count; i++) {
      uint64_t id = 0u; int64_t delta = 0; uint32_t tlen = 0u, blen = 0u;
      if (sp + 4 > src_len || z3_mp_in[sp] != 0x84u || z3_mp_in[sp + 1] != 0xa2u ||
          z3_mp_in[sp + 2] != 'i' || z3_mp_in[sp + 3] != 'd') return -KWFEX_GVA_ST_PROT;
      sp += 4;
      if (z3_mp_read_uint(z3_mp_in, src_len, &sp, &id) != 0) return -KWFEX_GVA_ST_PROT;
      if (sp + 2 > src_len || z3_mp_in[sp] != 0xa1u || z3_mp_in[sp + 1] != 'd') return -KWFEX_GVA_ST_PROT;
      sp += 2;
      if (z3_mp_read_int(z3_mp_in, src_len, &sp, &delta) != 0) return -KWFEX_GVA_ST_PROT;
      if (sp + 3 > src_len || z3_mp_in[sp] != 0xa1u || z3_mp_in[sp + 1] != 't') return -KWFEX_GVA_ST_PROT;
      sp += 2;
      uint32_t tb = z3_mp_in[sp++];
      if (tb >= 0xa0u && tb <= 0xbfu) tlen = tb & 31u;
      else if (tb == 0xd9u && sp + 1 <= src_len) tlen = z3_mp_in[sp++];
      else if (tb == 0xdau && sp + 2 <= src_len) { tlen = ((uint32_t)z3_mp_in[sp] << 8) | z3_mp_in[sp + 1]; sp += 2; }
      else return -KWFEX_GVA_ST_PROT;
      if ((int32_t)tlen > src_len - sp) return -KWFEX_GVA_ST_PROT;
      int32_t toff = sp; sp += (int32_t)tlen;
      if (sp + 3 > src_len || z3_mp_in[sp] != 0xa1u || z3_mp_in[sp + 1] != 'b') return -KWFEX_GVA_ST_PROT;
      sp += 2;
      uint32_t bb = z3_mp_in[sp++];
      if (bb == 0xc4u && sp + 1 <= src_len) blen = z3_mp_in[sp++];
      else if (bb == 0xc5u && sp + 2 <= src_len) { blen = ((uint32_t)z3_mp_in[sp] << 8) | z3_mp_in[sp + 1]; sp += 2; }
      else return -KWFEX_GVA_ST_PROT;
      if ((int32_t)blen > src_len - sp || op + 20 + (int32_t)(tlen + blen) > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      put_le64_u8(z3_mp_out + op, id); put_le64_u8(z3_mp_out + op + 8, (uint64_t)delta);
      z3_mp_out[op + 16] = (uint8_t)(tlen & 0xffu); z3_mp_out[op + 17] = (uint8_t)(tlen >> 8);
      z3_mp_out[op + 18] = (uint8_t)(blen & 0xffu); z3_mp_out[op + 19] = (uint8_t)(blen >> 8);
      op += 20;
      for (uint32_t k = 0u; k < tlen; k++) z3_mp_out[op++] = z3_mp_in[toff + (int32_t)k];
      for (uint32_t k = 0u; k < blen; k++) z3_mp_out[op++] = z3_mp_in[sp++];
    }
    if (sp != src_len) return -KWFEX_GVA_ST_PROT;
  }

  int32_t wpos = 0;
  while (wpos < op) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, op - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mp_out + wpos, n); wpos += n;
  }
  return op;
}

/* --- 64-tap f32x4 SIMD causal FIR audio low-pass filter (16,384 f32 = 64 KiB) --- */
static float z3_fir_in[16384 + 64];
static float z3_fir_out[16384];

int32_t portable_fir64_f32_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t n_samples, uint64_t coefs_va) {
  if (n_samples <= 0 || n_samples > 16384) return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t bytes = (uint32_t)n_samples * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(coefs_va, 256u)) != 0) return pf;

  float h[64];
  uint64_t off = 0u;
  if (kwfex_raw_page_slice_read_span(coefs_va, 256, &off) == 256) kwfex_back_copy_b2p(h, off, 256);
  else { int32_t rc = gva_read_bytes_checked(coefs_va, (uint8_t *)h, 256); if (rc != 0) return rc; }

  for (int32_t i = 0; i < 63; i++) z3_fir_in[i] = 0.0f;
  int32_t pos = 0;
  while (pos < (int32_t)bytes) {
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)(z3_fir_in + 63) + pos, off, n); pos += n;
  }

  int32_t i = 0;
#ifdef __wasm_simd128__
  for (; i + 4 <= n_samples; i += 4) {
    v128_t acc = wasm_f32x4_splat(0.0f);
    for (int32_t k = 0; k < 64; k++) {
      acc = wasm_f32x4_add(acc, wasm_f32x4_mul(wasm_f32x4_splat(h[k]), wasm_v128_load(z3_fir_in + i + 63 - k)));
    }
    wasm_v128_store(z3_fir_out + i, acc);
  }
#endif
  for (; i < n_samples; i++) {
    float acc = 0.0f;
    for (int32_t k = 0; k < 64; k++) acc += h[k] * z3_fir_in[i + 63 - k];
    z3_fir_out[i] = acc;
  }

  pos = 0;
  while (pos < (int32_t)bytes) {
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)z3_fir_out + pos, n); pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- RFC 4226/6238 HOTP (HMAC-SHA1) + HKDF-SHA256 batch (<= 2,048 x 32 B) --- */
static uint8_t z3_otp_in[65536];
static uint8_t z3_otp_out[65536];

static void z3_hmac_sha1_20_8(const uint8_t key[20], const uint8_t msg[8], uint8_t out[20]) {
  uint8_t blk[64], inner[20];
  uint32_t st[5] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u };
  for (int32_t i = 0; i < 64; i++) blk[i] = (uint8_t)(((i < 20) ? key[i] : 0u) ^ 0x36u);
  z3_sha1_compress(st, blk);
  for (int32_t i = 0; i < 8; i++) blk[i] = msg[i];
  blk[8] = 0x80u;
  for (int32_t i = 9; i < 62; i++) blk[i] = 0u;
  blk[62] = 0x02u; blk[63] = 0x40u; /* (64 + 8) * 8 = 576 = 0x0240 bits */
  z3_sha1_compress(st, blk);
  for (int32_t i = 0; i < 5; i++) z3_sm4_put_be32(inner + i * 4, st[i]);

  st[0] = 0x67452301u; st[1] = 0xefcdab89u; st[2] = 0x98badcfeu; st[3] = 0x10325476u; st[4] = 0xc3d2e1f0u;
  for (int32_t i = 0; i < 64; i++) blk[i] = (uint8_t)(((i < 20) ? key[i] : 0u) ^ 0x5cu);
  z3_sha1_compress(st, blk);
  for (int32_t i = 0; i < 20; i++) blk[i] = inner[i];
  blk[20] = 0x80u;
  for (int32_t i = 21; i < 62; i++) blk[i] = 0u;
  blk[62] = 0x02u; blk[63] = 0xa0u; /* (64 + 20) * 8 = 672 = 0x02a0 bits */
  z3_sha1_compress(st, blk);
  for (int32_t i = 0; i < 5; i++) z3_sm4_put_be32(out + i * 4, st[i]);
}

int32_t portable_hotp_hkdf_batch_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t n_accts, int32_t mode) {
  if ((mode != 0 && mode != 1) || n_accts < 0 || n_accts > 2048) return -KWFEX_GVA_ST_OVERFLOW;
  if (n_accts == 0) return KWFEX_GVA_ST_OK;
  uint32_t src_b = (uint32_t)n_accts * 32u;
  uint32_t dst_b = (uint32_t)n_accts * (mode == 0 ? 4u : 32u);
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_b)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)src_b)) != 0) return pf;

  uint64_t off = 0u;
  int32_t pos = 0;
  while (pos < (int32_t)src_b) {
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)src_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_otp_in + pos, off, n); pos += n;
  }

  if (mode == 0) {
    for (int32_t i = 0; i < n_accts; i++) {
      const uint8_t *rec = z3_otp_in + i * 32;
      uint8_t mac[20];
      z3_hmac_sha1_20_8(rec, rec + 20, mac);
      uint32_t o = mac[19] & 0x0fu;
      uint32_t bin = (((uint32_t)mac[o] & 0x7fu) << 24) | ((uint32_t)mac[o + 1] << 16)
                   | ((uint32_t)mac[o + 2] << 8) | (uint32_t)mac[o + 3];
      put_le32_u8(z3_otp_out + i * 4, bin % 1000000u);
    }
  } else {
    uint8_t one = 0x01u;
    for (int32_t i = 0; i < n_accts; i++) {
      const uint8_t *rec = z3_otp_in + i * 32; /* ikm20 || salt8 || info4 */
      uint8_t prk[32];
      z3_hmac_sha256_priv(rec + 20, 8, rec, 20, 0, 0, prk);
      z3_hmac_sha256_priv(prk, 32, rec + 28, 4, &one, 1, z3_otp_out + i * 32);
    }
  }

  pos = 0;
  while (pos < (int32_t)dst_b) {
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)dst_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_otp_out + pos, n); pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_PROTOBUF_ZFP_WHIRLPOOL_LTO_CHECK (SUITE #25 — QUARTER-CENTURY MILESTONE):
 *   1. portable_protobuf_codec_guestva:
 *        Protocol Buffers wire format strict validator (mode=0, wire types
 *        0/1/2/5, rejects 3/4/6/7 & truncated/overflow varint=-2), encoder
 *        (mode=1, ZigZag64 + fixed64 + fixed32 + UTF-8 string + bytes +
 *        packed repeated varint submessages), decoder (mode=2) round-trip.
 *   2. portable_ripemd160_guestva:
 *        RIPEMD-160 streaming digest (<= 64 KiB GuestVA, hits <= 2,
 *        verified against node:crypto.createHash('ripemd160') + official
 *        vectors).
 *   3. portable_jacobi_2d_f32_v128_guestva:
 *        2D v128 f32x4 SIMD Jacobi 5-point stencil heat-diffusion PDE solver
 *        (up to 128x128 f32 = 64 KiB, ping-pong sweeps, zero extract_lane /
 *        replace_lane, hits <= 2).
 * ============================================================================ */

static int32_t z3_pb_varint_len(uint64_t v) {
  int32_t n = 1;
  while (v >= 0x80u) { v >>= 7; n++; }
  return n;
}

static int32_t z3_pb_put_varint(uint8_t *dst, int32_t cap, int32_t *op, uint64_t v) {
  while (v >= 0x80u) {
    if (*op >= cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = (uint8_t)((v & 0x7fu) | 0x80u);
    v >>= 7;
  }
  if (*op >= cap) return -KWFEX_GVA_ST_OVERFLOW;
  dst[(*op)++] = (uint8_t)v;
  return 0;
}

static int32_t z3_pb_read_varint(const uint8_t *src, int32_t len, int32_t *sp, uint64_t *out) {
  uint64_t v = 0u;
  for (int32_t s = 0; s < 10; s++) {
    if (*sp >= len) return -KWFEX_GVA_ST_PROT;
    uint8_t b = src[(*sp)++];
    if (s == 9 && b > 0x01u) return -KWFEX_GVA_ST_PROT; /* uint64 overflow */
    v |= (uint64_t)(b & 0x7fu) << (s * 7);
    if ((b & 0x80u) == 0u) { *out = v; return 0; }
  }
  return -KWFEX_GVA_ST_PROT;
}

static int32_t z3_pb_validate(const uint8_t *src, int32_t len, uint32_t *fields) {
  int32_t sp = 0;
  *fields = 0u;
  while (sp < len) {
    uint64_t tag = 0u, val = 0u;
    if (z3_pb_read_varint(src, len, &sp, &tag) != 0) return -KWFEX_GVA_ST_PROT;
    uint64_t fn = tag >> 3;
    uint32_t wt = (uint32_t)(tag & 7u);
    if (fn == 0u || fn > 0x1fffffffu) return -KWFEX_GVA_ST_PROT;
    if (wt == 0u) {
      if (z3_pb_read_varint(src, len, &sp, &val) != 0) return -KWFEX_GVA_ST_PROT;
    } else if (wt == 1u) {
      if (len - sp < 8) return -KWFEX_GVA_ST_PROT;
      sp += 8;
    } else if (wt == 2u) {
      if (z3_pb_read_varint(src, len, &sp, &val) != 0) return -KWFEX_GVA_ST_PROT;
      if (val > (uint64_t)(uint32_t)(len - sp)) return -KWFEX_GVA_ST_PROT;
      sp += (int32_t)val;
    } else if (wt == 5u) {
      if (len - sp < 4) return -KWFEX_GVA_ST_PROT;
      sp += 4;
    } else {
      return -KWFEX_GVA_ST_PROT; /* Reject wire types 3, 4, 6, 7 */
    }
    (*fields)++;
  }
  return 0;
}

int32_t portable_protobuf_codec_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t mode) {
  if (mode < 0 || mode > 2 || src_len < 0 || src_len > 65536 || dst_cap < 0 || dst_cap > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mp_in + rpos, off, n); rpos += n;
  }

  int32_t op = 0;
  if (mode == 0) {
    if (dst_cap < 4) return -KWFEX_GVA_ST_OVERFLOW;
    uint32_t fields = 0u;
    if (z3_pb_validate(z3_mp_in, src_len, &fields) != 0) return -KWFEX_GVA_ST_PROT;
    put_le32_u8(z3_mp_out, fields);
    op = 4;
  } else if (mode == 1) {
    if (src_len < 4) return -KWFEX_GVA_ST_PROT;
    uint32_t count = load_le32_u8(z3_mp_in);
    int32_t sp = 4, rc;
    for (uint32_t i = 0u; i < count; i++) {
      if (src_len - sp < 34) return -KWFEX_GVA_ST_PROT;
      uint64_t id = load_le64_u8(z3_mp_in + sp);
      int64_t delta = (int64_t)load_le64_u8(z3_mp_in + sp + 8);
      uint64_t ts = load_le64_u8(z3_mp_in + sp + 16);
      uint32_t flags = load_le32_u8(z3_mp_in + sp + 24);
      uint32_t tlen = (uint32_t)z3_mp_in[sp + 28] | ((uint32_t)z3_mp_in[sp + 29] << 8);
      uint32_t blen = (uint32_t)z3_mp_in[sp + 30] | ((uint32_t)z3_mp_in[sp + 31] << 8);
      uint32_t pcnt = (uint32_t)z3_mp_in[sp + 32] | ((uint32_t)z3_mp_in[sp + 33] << 8);
      sp += 34;
      uint32_t tail = tlen + blen + pcnt * 4u;
      if (tail > (uint32_t)(src_len - sp)) return -KWFEX_GVA_ST_PROT;
      const uint8_t *txt = z3_mp_in + sp; sp += (int32_t)tlen;
      const uint8_t *bin = z3_mp_in + sp; sp += (int32_t)blen;
      const uint8_t *pak = z3_mp_in + sp; sp += (int32_t)(pcnt * 4u);
      if (z3_validate_utf8_rfc3629(txt, (int32_t)tlen) != 0) return -KWFEX_GVA_ST_PROT;

      uint64_t zz = ((uint64_t)delta << 1) ^ (uint64_t)(delta >> 63);
      int32_t pack_len = 0;
      for (uint32_t k = 0u; k < pcnt; k++) pack_len += z3_pb_varint_len((uint64_t)load_le32_u8(pak + k * 4u));
      int32_t sub_len = (1 + z3_pb_varint_len(id))
                      + (1 + z3_pb_varint_len(zz))
                      + 9 /* field 3 fixed64 */
                      + 5 /* field 4 fixed32 */
                      + (1 + z3_pb_varint_len((uint64_t)tlen) + (int32_t)tlen)
                      + (1 + z3_pb_varint_len((uint64_t)blen) + (int32_t)blen)
                      + (pcnt > 0u ? (1 + z3_pb_varint_len((uint64_t)(uint32_t)pack_len) + pack_len) : 0);

      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, 0x0au)) != 0) return rc; /* f1 wt2 */
      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, (uint64_t)(uint32_t)sub_len)) != 0) return rc;
      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, 0x08u)) != 0) return rc; /* f1 wt0 */
      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, id)) != 0) return rc;
      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, 0x10u)) != 0) return rc; /* f2 wt0 */
      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, zz)) != 0) return rc;
      if (op + 14 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mp_out[op++] = 0x19u; put_le64_u8(z3_mp_out + op, ts); op += 8;      /* f3 wt1 */
      z3_mp_out[op++] = 0x25u; put_le32_u8(z3_mp_out + op, flags); op += 4;   /* f4 wt5 */
      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, 0x2au)) != 0) return rc; /* f5 wt2 */
      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, (uint64_t)tlen)) != 0) return rc;
      if (op + (int32_t)tlen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (uint32_t k = 0u; k < tlen; k++) z3_mp_out[op++] = txt[k];
      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, 0x32u)) != 0) return rc; /* f6 wt2 */
      if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, (uint64_t)blen)) != 0) return rc;
      if (op + (int32_t)blen > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      for (uint32_t k = 0u; k < blen; k++) z3_mp_out[op++] = bin[k];
      if (pcnt > 0u) {
        if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, 0x3au)) != 0) return rc; /* f7 wt2 packed */
        if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, (uint64_t)(uint32_t)pack_len)) != 0) return rc;
        for (uint32_t k = 0u; k < pcnt; k++) {
          if ((rc = z3_pb_put_varint(z3_mp_out, dst_cap, &op, (uint64_t)load_le32_u8(pak + k * 4u))) != 0) return rc;
        }
      }
    }
    if (sp != src_len) return -KWFEX_GVA_ST_PROT;
  } else {
    if (dst_cap < 4) return -KWFEX_GVA_ST_OVERFLOW;
    op = 4;
    uint32_t count = 0u;
    int32_t sp = 0;
    while (sp < src_len) {
      uint64_t tag = 0u, sub_len = 0u;
      if (z3_pb_read_varint(z3_mp_in, src_len, &sp, &tag) != 0 || tag != 0x0au) return -KWFEX_GVA_ST_PROT;
      if (z3_pb_read_varint(z3_mp_in, src_len, &sp, &sub_len) != 0 ||
          sub_len > (uint64_t)(uint32_t)(src_len - sp)) return -KWFEX_GVA_ST_PROT;
      int32_t end = sp + (int32_t)sub_len;
      uint64_t id = 0u, zz = 0u, ts = 0u;
      uint32_t flags = 0u, tlen = 0u, blen = 0u, pcnt = 0u;
      int32_t toff = 0, boff = 0, poff = 0, plen = 0;
      while (sp < end) {
        uint64_t ft = 0u, v = 0u;
        if (z3_pb_read_varint(z3_mp_in, end, &sp, &ft) != 0) return -KWFEX_GVA_ST_PROT;
        if (ft == 0x08u) {
          if (z3_pb_read_varint(z3_mp_in, end, &sp, &id) != 0) return -KWFEX_GVA_ST_PROT;
        } else if (ft == 0x10u) {
          if (z3_pb_read_varint(z3_mp_in, end, &sp, &zz) != 0) return -KWFEX_GVA_ST_PROT;
        } else if (ft == 0x19u) {
          if (end - sp < 8) return -KWFEX_GVA_ST_PROT;
          ts = load_le64_u8(z3_mp_in + sp); sp += 8;
        } else if (ft == 0x25u) {
          if (end - sp < 4) return -KWFEX_GVA_ST_PROT;
          flags = load_le32_u8(z3_mp_in + sp); sp += 4;
        } else if (ft == 0x2au) {
          if (z3_pb_read_varint(z3_mp_in, end, &sp, &v) != 0 || v > (uint64_t)(uint32_t)(end - sp)) return -KWFEX_GVA_ST_PROT;
          toff = sp; tlen = (uint32_t)v; sp += (int32_t)v;
          if (z3_validate_utf8_rfc3629(z3_mp_in + toff, (int32_t)tlen) != 0) return -KWFEX_GVA_ST_PROT;
        } else if (ft == 0x32u) {
          if (z3_pb_read_varint(z3_mp_in, end, &sp, &v) != 0 || v > (uint64_t)(uint32_t)(end - sp)) return -KWFEX_GVA_ST_PROT;
          boff = sp; blen = (uint32_t)v; sp += (int32_t)v;
        } else if (ft == 0x3au) {
          if (z3_pb_read_varint(z3_mp_in, end, &sp, &v) != 0 || v > (uint64_t)(uint32_t)(end - sp)) return -KWFEX_GVA_ST_PROT;
          poff = sp; plen = (int32_t)v; sp += plen;
          int32_t pp = poff, pe = poff + plen;
          while (pp < pe) {
            uint64_t pv = 0u;
            if (z3_pb_read_varint(z3_mp_in, pe, &pp, &pv) != 0 || pv > 0xffffffffu) return -KWFEX_GVA_ST_PROT;
            pcnt++;
          }
        } else {
          return -KWFEX_GVA_ST_PROT;
        }
      }
      if (op + 34 + (int32_t)(tlen + blen + pcnt * 4u) > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      int64_t delta = (int64_t)((zz >> 1) ^ (uint64_t)(-(int64_t)(zz & 1u)));
      put_le64_u8(z3_mp_out + op, id);
      put_le64_u8(z3_mp_out + op + 8, (uint64_t)delta);
      put_le64_u8(z3_mp_out + op + 16, ts);
      put_le32_u8(z3_mp_out + op + 24, flags);
      z3_mp_out[op + 28] = (uint8_t)(tlen & 0xffu); z3_mp_out[op + 29] = (uint8_t)(tlen >> 8);
      z3_mp_out[op + 30] = (uint8_t)(blen & 0xffu); z3_mp_out[op + 31] = (uint8_t)(blen >> 8);
      z3_mp_out[op + 32] = (uint8_t)(pcnt & 0xffu); z3_mp_out[op + 33] = (uint8_t)(pcnt >> 8);
      op += 34;
      for (uint32_t k = 0u; k < tlen; k++) z3_mp_out[op++] = z3_mp_in[toff + (int32_t)k];
      for (uint32_t k = 0u; k < blen; k++) z3_mp_out[op++] = z3_mp_in[boff + (int32_t)k];
      int32_t pp = poff, pe = poff + plen;
      while (pp < pe) {
        uint64_t pv = 0u;
        (void)z3_pb_read_varint(z3_mp_in, pe, &pp, &pv);
        put_le32_u8(z3_mp_out + op, (uint32_t)pv); op += 4;
      }
      count++;
    }
    put_le32_u8(z3_mp_out, count);
  }

  int32_t wpos = 0;
  while (wpos < op) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, op - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mp_out + wpos, n); wpos += n;
  }
  return op;
}

/* --- RIPEMD-160 streaming digest (<= 64 KiB, hits <= 2) --- */
static void z3_ripemd160_compress(uint32_t h[5], const uint8_t blk[64]) {
  static const uint8_t RL[80] = {
     0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
     7,  4, 13,  1, 10,  6, 15,  3, 12,  0,  9,  5,  2, 14, 11,  8,
     3, 10, 14,  4,  9, 15,  8,  1,  2,  7,  0,  6, 13, 11,  5, 12,
     1,  9, 11, 10,  0,  8, 12,  4, 13,  3,  7, 15, 14,  5,  6,  2,
     4,  0,  5,  9,  7, 12,  2, 10, 14,  1,  3,  8, 11,  6, 15, 13
  };
  static const uint8_t RR[80] = {
     5, 14,  7,  0,  9,  2, 11,  4, 13,  6, 15,  8,  1, 10,  3, 12,
     6, 11,  3,  7,  0, 13,  5, 10, 14, 15,  8, 12,  4,  9,  1,  2,
    15,  5,  1,  3,  7, 14,  6,  9, 11,  8, 12,  2, 10,  0,  4, 13,
     8,  6,  4,  1,  3, 11, 15,  0,  5, 12,  2, 13,  9,  7, 10, 14,
    12, 15, 10,  4,  1,  5,  8,  7,  6,  2, 13, 14,  0,  3,  9, 11
  };
  static const uint8_t SL[80] = {
    11, 14, 15, 12,  5,  8,  7,  9, 11, 13, 14, 15,  6,  7,  9,  8,
     7,  6,  8, 13, 11,  9,  7, 15,  7, 12, 15,  9, 11,  7, 13, 12,
    11, 13,  6,  7, 14,  9, 13, 15, 14,  8, 13,  6,  5, 12,  7,  5,
    11, 12, 14, 15, 14, 15,  9,  8,  9, 14,  5,  6,  8,  6,  5, 12,
     9, 15,  5, 11,  6,  8, 13, 12,  5, 12, 13, 14, 11,  8,  5,  6
  };
  static const uint8_t SR[80] = {
     8,  9,  9, 11, 13, 15, 15,  5,  7,  7,  8, 11, 14, 14, 12,  6,
     9, 13, 15,  7, 12,  8,  9, 11,  7,  7, 12,  7,  6, 15, 13, 11,
     9,  7, 15, 11,  8,  6,  6, 14, 12, 13,  5, 14, 13, 13,  7,  5,
    15,  5,  8, 11, 14, 14,  6, 14,  6,  9, 12,  9, 12,  5, 15,  8,
     8,  5, 12,  9, 12,  5, 14,  6,  8, 13,  6,  5, 15, 13, 11, 11
  };
  static const uint32_t KL[5] = { 0x00000000u, 0x5a827999u, 0x6ed9eba1u, 0x8f1bbcdcu, 0xa953fd4eu };
  static const uint32_t KR[5] = { 0x50a28be6u, 0x5c4dd124u, 0x6d703ef3u, 0x7a6d76e9u, 0x00000000u };

  uint32_t x[16];
  for (int32_t i = 0; i < 16; i++) x[i] = load_le32_u8(blk + i * 4);
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
  uint32_t aa = h[0], bb = h[1], cc = h[2], dd = h[3], ee = h[4];
  for (int32_t j = 0; j < 80; j++) {
    int32_t r = j >> 4;
    uint32_t fl, fr;
    if (r == 0)      { fl = b ^ c ^ d;                   fr = bb ^ (cc | ~dd); }
    else if (r == 1) { fl = (b & c) | (~b & d);          fr = (bb & dd) | (cc & ~dd); }
    else if (r == 2) { fl = (b | ~c) ^ d;                fr = (bb | ~cc) ^ dd; }
    else if (r == 3) { fl = (b & d) | (c & ~d);          fr = (bb & cc) | (~bb & dd); }
    else             { fl = b ^ (c | ~d);                fr = bb ^ cc ^ dd; }
    uint32_t tl = z3_rotl32(a + fl + x[RL[j]] + KL[r], (int32_t)SL[j]) + e;
    a = e; e = d; d = z3_rotl32(c, 10); c = b; b = tl;
    uint32_t tr = z3_rotl32(aa + fr + x[RR[j]] + KR[r], (int32_t)SR[j]) + ee;
    aa = ee; ee = dd; dd = z3_rotl32(cc, 10); cc = bb; bb = tr;
  }
  uint32_t t = h[1] + c + dd;
  h[1] = h[2] + d + ee;
  h[2] = h[3] + e + aa;
  h[3] = h[4] + a + bb;
  h[4] = h[0] + b + cc;
  h[0] = t;
}

int32_t portable_ripemd160_guestva(uint64_t dst_va, uint64_t src_va, int32_t src_len) {
  if (src_len < 0 || src_len > 65536) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, 20u)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  uint32_t h[5] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u };
  uint8_t blk[64];
  int32_t bl = 0, pos = 0;
  uint64_t off = 0u;
  while (pos < src_len) {
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, src_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mp_in + pos, off, n);
    pos += n;
  }
  int32_t p = 0;
  while (p + 64 <= src_len) { z3_ripemd160_compress(h, z3_mp_in + p); p += 64; }
  while (p < src_len) blk[bl++] = z3_mp_in[p++];
  blk[bl++] = 0x80u;
  if (bl > 56) {
    while (bl < 64) blk[bl++] = 0u;
    z3_ripemd160_compress(h, blk);
    bl = 0;
  }
  while (bl < 56) blk[bl++] = 0u;
  put_le64_u8(blk + 56, (uint64_t)(uint32_t)src_len * 8u);
  z3_ripemd160_compress(h, blk);

  uint8_t dig[20];
  for (int32_t i = 0; i < 5; i++) put_le32_u8(dig + i * 4, h[i]);
  if (kwfex_raw_page_slice_write_span(dst_va, 20, &off) == 20) kwfex_back_copy_p2b(off, dig, 20);
  else { int32_t rc = gva_write_bytes_checked(dst_va, dig, 20); if (rc != 0) return rc; }
  return KWFEX_GVA_ST_OK;
}

/* --- 2D v128 f32x4 SIMD Jacobi 5-point stencil heat-diffusion PDE solver --- */
static float z3_jac_a[16384];
static float z3_jac_b[16384];

int32_t portable_jacobi_2d_f32_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height, int32_t iters, float alpha) {
  if (width < 3 || height < 3 || iters < 1 || iters > 32) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t cells = (uint64_t)(uint32_t)width * (uint64_t)(uint32_t)height;
  if (cells > 16384u) return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t bytes = (uint32_t)cells * 4u;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)bytes)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)bytes)) != 0) return pf;

  uint64_t off = 0u;
  int32_t pos = 0;
  while (pos < (int32_t)bytes) {
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p((uint8_t *)z3_jac_a + pos, off, n); pos += n;
  }

  float c_self = 1.0f - 4.0f * alpha;
  float *cur = z3_jac_a, *nxt = z3_jac_b;
#ifdef __wasm_simd128__
  v128_t va = wasm_f32x4_splat(alpha);
  v128_t vc = wasm_f32x4_splat(c_self);
#endif
  for (int32_t it = 0; it < iters; it++) {
    /* Copy boundary rows verbatim */
    for (int32_t x = 0; x < width; x++) {
      nxt[x] = cur[x];
      nxt[(height - 1) * width + x] = cur[(height - 1) * width + x];
    }
    for (int32_t y = 1; y < height - 1; y++) {
      int32_t row = y * width;
      nxt[row] = cur[row];
      nxt[row + width - 1] = cur[row + width - 1];
      int32_t x = 1;
#ifdef __wasm_simd128__
      for (; x + 4 <= width - 1; x += 4) {
        v128_t ul = wasm_v128_load(cur + row + x - 1);
        v128_t ur = wasm_v128_load(cur + row + x + 1);
        v128_t uu = wasm_v128_load(cur + row - width + x);
        v128_t ud = wasm_v128_load(cur + row + width + x);
        v128_t uc = wasm_v128_load(cur + row + x);
        v128_t sum = wasm_f32x4_add(wasm_f32x4_add(ul, ur), wasm_f32x4_add(uu, ud));
        v128_t res = wasm_f32x4_add(wasm_f32x4_mul(vc, uc), wasm_f32x4_mul(va, sum));
        wasm_v128_store(nxt + row + x, res);
      }
#endif
      for (; x < width - 1; x++) {
        float sum = (cur[row + x - 1] + cur[row + x + 1]) + (cur[row - width + x] + cur[row + width + x]);
        nxt[row + x] = c_self * cur[row + x] + alpha * sum;
      }
    }
    float *tmp = cur; cur = nxt; nxt = tmp;
  }

  pos = 0;
  while (pos < (int32_t)bytes) {
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, (const uint8_t *)cur + pos, n); pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_BSON_AES256SIV_CANNY_LTO_CHECK (SUITE #26):
 *   1. portable_bson_codec_guestva:
 *        MongoDB BSON v1.1 strict validator (mode=0, double/utf8/doc/array/
 *        binary/bool/int32/int64, rejects malformed/non-NUL-terminated=-2),
 *        encoder (mode=1), decoder (mode=2) round-trip (<= 64 KiB, hits <= 2).
 *   2. portable_aes_cmac_siv_guestva:
 *        RFC 4493 AES-128-CMAC (mode=0) + RFC 5297 AES-SIV deterministic AEAD
 *        seal (mode=1) & open (mode=2, tamper=-8, zero output on mismatch),
 *        reusing aes_sbox_init / aes128_key_expand / aes128_encrypt_block.
 *   3. portable_canny_nms_hyst_v128_guestva:
 *        2D v128 SIMD Sobel + Non-Maximum Suppression + Double-Threshold +
 *        2-pass Hysteresis edge detector (256x256 u8 = 64 KiB, zero
 *        extract_lane/replace_lane, hits <= 2).
 * ============================================================================ */

static int32_t z3_bson_read_cstring(const uint8_t *src, int32_t end, int32_t *sp) {
  int32_t start = *sp;
  while (*sp < end && src[*sp] != 0u) (*sp)++;
  if (*sp >= end) return -KWFEX_GVA_ST_PROT; /* Missing NUL terminator */
  int32_t len = *sp - start;
  if (z3_validate_utf8_rfc3629(src + start, len) != 0) return -KWFEX_GVA_ST_PROT;
  (*sp)++; /* consume NUL */
  return start;
}

static int32_t z3_bson_validate_doc(const uint8_t *src, int32_t off, int32_t avail, int32_t depth, uint32_t *elems) {
  if (depth > 32 || avail < 5) return -KWFEX_GVA_ST_PROT;
  int32_t dlen = (int32_t)load_le32_u8(src + off);
  if (dlen < 5 || dlen > avail || src[off + dlen - 1] != 0u) return -KWFEX_GVA_ST_PROT;
  int32_t sp = off + 4, end = off + dlen - 1;
  while (sp < end) {
    uint8_t t = src[sp++];
    if (z3_bson_read_cstring(src, end, &sp) < 0) return -KWFEX_GVA_ST_PROT;
    if (t == 0x01u) {
      if (end - sp < 8) return -KWFEX_GVA_ST_PROT;
      sp += 8;
    } else if (t == 0x02u) {
      if (end - sp < 5) return -KWFEX_GVA_ST_PROT;
      int32_t sl = (int32_t)load_le32_u8(src + sp); sp += 4;
      if (sl < 1 || sl > end - sp || src[sp + sl - 1] != 0u) return -KWFEX_GVA_ST_PROT;
      if (z3_validate_utf8_rfc3629(src + sp, sl - 1) != 0) return -KWFEX_GVA_ST_PROT;
      sp += sl;
    } else if (t == 0x03u || t == 0x04u) {
      int32_t rc = z3_bson_validate_doc(src, sp, end - sp, depth + 1, elems);
      if (rc < 0) return rc;
      sp += rc;
    } else if (t == 0x05u) {
      if (end - sp < 5) return -KWFEX_GVA_ST_PROT;
      int32_t bl = (int32_t)load_le32_u8(src + sp); sp += 4;
      if (bl < 0 || bl + 1 > end - sp) return -KWFEX_GVA_ST_PROT;
      sp += 1 + bl;
    } else if (t == 0x08u) {
      if (end - sp < 1 || src[sp] > 1u) return -KWFEX_GVA_ST_PROT;
      sp += 1;
    } else if (t == 0x10u) {
      if (end - sp < 4) return -KWFEX_GVA_ST_PROT;
      sp += 4;
    } else if (t == 0x12u) {
      if (end - sp < 8) return -KWFEX_GVA_ST_PROT;
      sp += 8;
    } else {
      return -KWFEX_GVA_ST_PROT;
    }
    (*elems)++;
  }
  if (sp != end) return -KWFEX_GVA_ST_PROT;
  return dlen;
}

static int32_t z3_bson_put_idx_key(uint8_t *dst, int32_t cap, int32_t *op, uint32_t idx) {
  char tmp[12];
  int32_t n = 0;
  if (idx == 0u) tmp[n++] = '0';
  else { while (idx > 0u) { tmp[n++] = (char)('0' + (idx % 10u)); idx /= 10u; } }
  if (*op + n + 1 > cap) return -KWFEX_GVA_ST_OVERFLOW;
  for (int32_t i = n - 1; i >= 0; i--) dst[(*op)++] = (uint8_t)tmp[i];
  dst[(*op)++] = 0u;
  return 0;
}

int32_t portable_bson_codec_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t mode) {
  if (mode < 0 || mode > 2 || src_len < 0 || src_len > 65536 || dst_cap < 0 || dst_cap > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mp_in + rpos, off, n); rpos += n;
  }

  int32_t op = 0;
  if (mode == 0) {
    if (dst_cap < 4 || src_len < 5) return -KWFEX_GVA_ST_PROT;
    uint32_t elems = 0u;
    int32_t dlen = z3_bson_validate_doc(z3_mp_in, 0, src_len, 0, &elems);
    if (dlen != src_len) return -KWFEX_GVA_ST_PROT;
    put_le32_u8(z3_mp_out, elems);
    op = 4;
  } else if (mode == 1) {
    if (src_len < 4 || dst_cap < 13) return -KWFEX_GVA_ST_OVERFLOW;
    uint32_t count = load_le32_u8(z3_mp_in);
    int32_t sp = 4;
    /* Root doc: { "r": [ ... ] } */
    op = 4;
    z3_mp_out[op++] = 0x04u; z3_mp_out[op++] = 'r'; z3_mp_out[op++] = 0u;
    int32_t arr_off = op; op += 4;
    for (uint32_t i = 0u; i < count; i++) {
      if (src_len - sp < 24) return -KWFEX_GVA_ST_PROT;
      uint64_t dbits = load_le64_u8(z3_mp_in + sp);
      uint64_t i64 = load_le64_u8(z3_mp_in + sp + 8);
      uint32_t i32 = load_le32_u8(z3_mp_in + sp + 16);
      uint8_t flag = z3_mp_in[sp + 20];
      uint32_t slen = z3_mp_in[sp + 21];
      uint32_t blen = z3_mp_in[sp + 22];
      sp += 24;
      if (flag > 1u || slen + blen > (uint32_t)(src_len - sp)) return -KWFEX_GVA_ST_PROT;
      const uint8_t *str = z3_mp_in + sp; sp += (int32_t)slen;
      const uint8_t *bin = z3_mp_in + sp; sp += (int32_t)blen;
      if (z3_validate_utf8_rfc3629(str, (int32_t)slen) != 0) return -KWFEX_GVA_ST_PROT;
      if (op + 1 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mp_out[op++] = 0x03u;
      int32_t rc = z3_bson_put_idx_key(z3_mp_out, dst_cap, &op, i);
      if (rc != 0) return rc;
      int32_t doc_off = op;
      int32_t need = 4 + 11 + (8 + (int32_t)slen + 1) + (8 + (int32_t)blen) + 4 + 7 + 11 + 1;
      if (op + need > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      op += 4;
      z3_mp_out[op++] = 0x01u; z3_mp_out[op++] = 'd'; z3_mp_out[op++] = 0u; put_le64_u8(z3_mp_out + op, dbits); op += 8;
      z3_mp_out[op++] = 0x02u; z3_mp_out[op++] = 's'; z3_mp_out[op++] = 0u; put_le32_u8(z3_mp_out + op, slen + 1u); op += 4;
      for (uint32_t k = 0u; k < slen; k++) z3_mp_out[op++] = str[k];
      z3_mp_out[op++] = 0u;
      z3_mp_out[op++] = 0x05u; z3_mp_out[op++] = 'b'; z3_mp_out[op++] = 0u; put_le32_u8(z3_mp_out + op, blen); op += 4;
      z3_mp_out[op++] = 0u; /* subtype generic binary */
      for (uint32_t k = 0u; k < blen; k++) z3_mp_out[op++] = bin[k];
      z3_mp_out[op++] = 0x08u; z3_mp_out[op++] = 'f'; z3_mp_out[op++] = 0u; z3_mp_out[op++] = flag;
      z3_mp_out[op++] = 0x10u; z3_mp_out[op++] = 'i'; z3_mp_out[op++] = 0u; put_le32_u8(z3_mp_out + op, i32); op += 4;
      z3_mp_out[op++] = 0x12u; z3_mp_out[op++] = 'l'; z3_mp_out[op++] = 0u; put_le64_u8(z3_mp_out + op, i64); op += 8;
      z3_mp_out[op++] = 0u;
      put_le32_u8(z3_mp_out + doc_off, (uint32_t)(op - doc_off));
    }
    if (sp != src_len || op + 2 > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
    z3_mp_out[op++] = 0u;
    put_le32_u8(z3_mp_out + arr_off, (uint32_t)(op - arr_off));
    z3_mp_out[op++] = 0u;
    put_le32_u8(z3_mp_out, (uint32_t)op);
  } else {
    if (dst_cap < 4 || src_len < 13) return -KWFEX_GVA_ST_PROT;
    int32_t rlen = (int32_t)load_le32_u8(z3_mp_in);
    if (rlen != src_len || z3_mp_in[src_len - 1] != 0u ||
        z3_mp_in[4] != 0x04u || z3_mp_in[5] != 'r' || z3_mp_in[6] != 0u) return -KWFEX_GVA_ST_PROT;
    int32_t alen = (int32_t)load_le32_u8(z3_mp_in + 7);
    if (alen < 5 || 7 + alen != src_len - 1 || z3_mp_in[7 + alen - 1] != 0u) return -KWFEX_GVA_ST_PROT;
    int32_t sp = 11, aend = 7 + alen - 1;
    uint32_t count = 0u;
    op = 4;
    while (sp < aend) {
      if (z3_mp_in[sp++] != 0x03u || z3_bson_read_cstring(z3_mp_in, aend, &sp) < 0) return -KWFEX_GVA_ST_PROT;
      if (aend - sp < 5) return -KWFEX_GVA_ST_PROT;
      int32_t dlen = (int32_t)load_le32_u8(z3_mp_in + sp);
      if (dlen < 5 || dlen > aend - sp || z3_mp_in[sp + dlen - 1] != 0u) return -KWFEX_GVA_ST_PROT;
      int32_t dp = sp + 4, dend = sp + dlen - 1;
      sp += dlen;
      uint64_t dbits = 0u, i64 = 0u; uint32_t i32 = 0u, slen = 0u, blen = 0u; uint8_t flag = 0u;
      int32_t soff = 0, boff = 0;
      while (dp < dend) {
        uint8_t t = z3_mp_in[dp++];
        int32_t ko = z3_bson_read_cstring(z3_mp_in, dend, &dp);
        if (ko < 0 || z3_mp_in[ko + 1] != 0u) return -KWFEX_GVA_ST_PROT;
        uint8_t k = z3_mp_in[ko];
        if (t == 0x01u && k == 'd' && dend - dp >= 8) { dbits = load_le64_u8(z3_mp_in + dp); dp += 8; }
        else if (t == 0x02u && k == 's' && dend - dp >= 5) {
          int32_t sl = (int32_t)load_le32_u8(z3_mp_in + dp); dp += 4;
          if (sl < 1 || sl > 256 || sl > dend - dp || z3_mp_in[dp + sl - 1] != 0u) return -KWFEX_GVA_ST_PROT;
          if (z3_validate_utf8_rfc3629(z3_mp_in + dp, sl - 1) != 0) return -KWFEX_GVA_ST_PROT;
          soff = dp; slen = (uint32_t)(sl - 1); dp += sl;
        } else if (t == 0x05u && k == 'b' && dend - dp >= 5) {
          int32_t bl = (int32_t)load_le32_u8(z3_mp_in + dp); dp += 4;
          if (bl < 0 || bl > 255 || bl + 1 > dend - dp) return -KWFEX_GVA_ST_PROT;
          dp++; boff = dp; blen = (uint32_t)bl; dp += bl;
        } else if (t == 0x08u && k == 'f' && dend - dp >= 1 && z3_mp_in[dp] <= 1u) { flag = z3_mp_in[dp++]; }
        else if (t == 0x10u && k == 'i' && dend - dp >= 4) { i32 = load_le32_u8(z3_mp_in + dp); dp += 4; }
        else if (t == 0x12u && k == 'l' && dend - dp >= 8) { i64 = load_le64_u8(z3_mp_in + dp); dp += 8; }
        else return -KWFEX_GVA_ST_PROT;
      }
      if (op + 24 + (int32_t)(slen + blen) > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
      put_le64_u8(z3_mp_out + op, dbits);
      put_le64_u8(z3_mp_out + op + 8, i64);
      put_le32_u8(z3_mp_out + op + 16, i32);
      z3_mp_out[op + 20] = flag; z3_mp_out[op + 21] = (uint8_t)slen;
      z3_mp_out[op + 22] = (uint8_t)blen; z3_mp_out[op + 23] = 0u;
      op += 24;
      for (uint32_t j = 0u; j < slen; j++) z3_mp_out[op++] = z3_mp_in[soff + (int32_t)j];
      for (uint32_t j = 0u; j < blen; j++) z3_mp_out[op++] = z3_mp_in[boff + (int32_t)j];
      count++;
    }
    put_le32_u8(z3_mp_out, count);
  }

  int32_t wpos = 0;
  while (wpos < op) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, op - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mp_out + wpos, n); wpos += n;
  }
  return op;
}

/* --- RFC 4493 AES-128-CMAC + RFC 5297 AES-SIV deterministic AEAD --- */
static void z3_cmac_dbl(const uint8_t in[16], uint8_t out[16]) {
  uint8_t c = 0u;
  for (int32_t i = 15; i >= 0; i--) {
    uint8_t nc = (uint8_t)(in[i] >> 7);
    out[i] = (uint8_t)((in[i] << 1) | c);
    c = nc;
  }
  if (c) out[15] ^= 0x87u;
}

static void z3_aes128_cmac_core(
    const uint8_t rk[176], const uint8_t sbox[256],
    const uint8_t *msg, int32_t len, const uint8_t *xor_last16, uint8_t mac[16]) {
  uint8_t z[16] = {0}, l[16], k1[16], k2[16], blk[16], x[16] = {0};
  aes128_encrypt_block(rk, sbox, z, l);
  z3_cmac_dbl(l, k1);
  z3_cmac_dbl(k1, k2);
  int32_t n = (len + 15) / 16;
  int32_t complete = 0;
  if (n == 0) { n = 1; complete = 0; }
  else complete = (len % 16 == 0);
  int32_t pos = 0;
  for (int32_t bi = 0; bi < n - 1; bi++) {
    for (int32_t i = 0; i < 16; i++) {
      uint8_t b = msg[pos + i];
      if (xor_last16 && pos + i >= len - 16) b ^= xor_last16[(pos + i) - (len - 16)];
      blk[i] = (uint8_t)(x[i] ^ b);
    }
    aes128_encrypt_block(rk, sbox, blk, x);
    pos += 16;
  }
  int32_t rem = len - pos;
  for (int32_t i = 0; i < 16; i++) {
    uint8_t b;
    if (complete) b = msg[pos + i];
    else b = (i < rem) ? msg[pos + i] : (i == rem ? 0x80u : 0u);
    if (xor_last16 && i < rem && pos + i >= len - 16) b ^= xor_last16[(pos + i) - (len - 16)];
    blk[i] = (uint8_t)(x[i] ^ b ^ (complete ? k1[i] : k2[i]));
  }
  aes128_encrypt_block(rk, sbox, blk, mac);
}

static void z3_siv_s2v_1ad(
    const uint8_t rk1[176], const uint8_t sbox[256],
    const uint8_t *ad, int32_t ad_len, const uint8_t *pt, int32_t pt_len, uint8_t v[16]) {
  uint8_t z[16] = {0}, d[16], t[16];
  z3_aes128_cmac_core(rk1, sbox, z, 16, 0, d);
  if (ad_len >= 0) {
    z3_cmac_dbl(d, d);
    z3_aes128_cmac_core(rk1, sbox, ad, ad_len, 0, t);
    for (int32_t i = 0; i < 16; i++) d[i] ^= t[i];
  }
  if (pt_len >= 16) {
    z3_aes128_cmac_core(rk1, sbox, pt, pt_len, d, v);
  } else {
    z3_cmac_dbl(d, t);
    for (int32_t i = 0; i < pt_len; i++) t[i] ^= pt[i];
    t[pt_len] ^= 0x80u;
    z3_aes128_cmac_core(rk1, sbox, t, 16, 0, v);
  }
}

static void z3_siv_ctr(
    const uint8_t rk2[176], const uint8_t sbox[256],
    const uint8_t v[16], const uint8_t *in, int32_t len, uint8_t *out) {
  uint8_t ctr[16], ks[16];
  for (int32_t i = 0; i < 16; i++) ctr[i] = v[i];
  ctr[8] &= 0x7fu; ctr[12] &= 0x7fu;
  int32_t pos = 0;
  while (pos < len) {
    aes128_encrypt_block(rk2, sbox, ctr, ks);
    int32_t chunk = (len - pos < 16) ? (len - pos) : 16;
    for (int32_t i = 0; i < chunk; i++) out[pos + i] = (uint8_t)(in[pos + i] ^ ks[i]);
    pos += chunk;
    for (int32_t i = 15; i >= 0; i--) { if (++ctr[i] != 0u) break; }
  }
}

static uint8_t z3_siv_ad[4096];

int32_t portable_aes_cmac_siv_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t src_len,
    uint64_t key_va, uint64_t ad_va, int32_t ad_len, int32_t mode) {
  if (mode < 0 || mode > 2 || src_len < 0 || src_len > 65536 || ad_len < 0 || ad_len > 4096) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (mode == 1 && src_len > 65520) return -KWFEX_GVA_ST_OVERFLOW;
  if (mode == 2 && src_len < 16) return -KWFEX_GVA_ST_PROT;
  uint32_t key_b = (mode == 0) ? 16u : 32u;
  uint32_t dst_b = (mode == 0) ? 16u : (mode == 1 ? (uint32_t)(src_len + 16) : (uint32_t)(src_len - 16));
  int32_t pf;
  if (dst_b > 0u && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_b)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(key_va, (uint64_t)key_b)) != 0) return pf;
  if (mode != 0 && ad_len > 0 && (pf = kwfex_raw_preflight_read_span(ad_va, (uint64_t)(uint32_t)ad_len)) != 0) return pf;

  uint8_t key[32], sbox[256], rk1[176], rk2[176];
  uint64_t off = 0u;
  if (kwfex_raw_page_slice_read_span(key_va, (int32_t)key_b, &off) == (int32_t)key_b) kwfex_back_copy_b2p(key, off, (int32_t)key_b);
  else { int32_t rc = gva_read_bytes_checked(key_va, key, (int32_t)key_b); if (rc != 0) return rc; }
  if (mode != 0 && ad_len > 0) {
    int32_t ap = 0;
    while (ap < ad_len) {
      int32_t n = kwfex_raw_page_slice_read_span(ad_va + (uint64_t)(uint32_t)ap, ad_len - ap, &off);
      if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      kwfex_back_copy_b2p(z3_siv_ad + ap, off, n); ap += n;
    }
  }
  int32_t pos = 0;
  while (pos < src_len) {
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, src_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mp_in + pos, off, n); pos += n;
  }

  aes_sbox_init(sbox);
  aes128_key_expand(key, sbox, rk1);
  if (mode == 0) {
    z3_aes128_cmac_core(rk1, sbox, z3_mp_in, src_len, 0, z3_mp_out);
  } else {
    aes128_key_expand(key + 16, sbox, rk2);
    if (mode == 1) {
      uint8_t v[16];
      z3_siv_s2v_1ad(rk1, sbox, z3_siv_ad, ad_len, z3_mp_in, src_len, v);
      for (int32_t i = 0; i < 16; i++) z3_mp_out[i] = v[i];
      z3_siv_ctr(rk2, sbox, v, z3_mp_in, src_len, z3_mp_out + 16);
    } else {
      uint8_t v2[16];
      int32_t pt_len = src_len - 16;
      z3_siv_ctr(rk2, sbox, z3_mp_in, z3_mp_in + 16, pt_len, z3_mp_out);
      z3_siv_s2v_1ad(rk1, sbox, z3_siv_ad, ad_len, z3_mp_out, pt_len, v2);
      uint32_t diff = 0u;
      for (int32_t i = 0; i < 16; i++) diff |= (uint32_t)(v2[i] ^ z3_mp_in[i]);
      if (diff != 0u) return -8; /* Tamper detected: zero write to dst_va */
    }
  }

  pos = 0;
  while (pos < (int32_t)dst_b) {
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)dst_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mp_out + pos, n); pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- 2D v128 SIMD Sobel + NMS + Double-Threshold + Hysteresis (Canny) --- */
static int16_t z3_cn_gx[65536];
static int16_t z3_cn_gy[65536];
static int16_t z3_cn_mag[65536];

int32_t portable_canny_nms_hyst_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height,
    int32_t low_thr, int32_t high_thr) {
  if (width < 4 || height < 4 || low_thr < 0 || high_thr < low_thr) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t pixels = (uint64_t)(uint32_t)width * (uint64_t)(uint32_t)height;
  if (pixels > 65536u) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t len = (int32_t)pixels;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  uint64_t off = 0u;
  int32_t pos = 0;
  while (pos < len) {
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mp_in + pos, off, n); pos += n;
  }

  for (int32_t i = 0; i < len; i++) { z3_cn_gx[i] = 0; z3_cn_gy[i] = 0; z3_cn_mag[i] = 0; z3_mp_out[i] = 0u; }

  /* Pass 1: Sobel gx, gy, L1 magnitude (i16x8 SIMD) */
  for (int32_t y = 1; y < height - 1; y++) {
    int32_t r0 = (y - 1) * width, r1 = y * width, r2 = (y + 1) * width;
    int32_t x = 1;
#ifdef __wasm_simd128__
    for (; x + 8 <= width - 1; x += 8) {
      v128_t a = wasm_u16x8_load8x8(z3_mp_in + r0 + x - 1);
      v128_t b = wasm_u16x8_load8x8(z3_mp_in + r0 + x);
      v128_t c = wasm_u16x8_load8x8(z3_mp_in + r0 + x + 1);
      v128_t d = wasm_u16x8_load8x8(z3_mp_in + r1 + x - 1);
      v128_t f = wasm_u16x8_load8x8(z3_mp_in + r1 + x + 1);
      v128_t g = wasm_u16x8_load8x8(z3_mp_in + r2 + x - 1);
      v128_t h = wasm_u16x8_load8x8(z3_mp_in + r2 + x);
      v128_t k = wasm_u16x8_load8x8(z3_mp_in + r2 + x + 1);
      v128_t gx = wasm_i16x8_sub(
          wasm_i16x8_add(wasm_i16x8_add(c, k), wasm_i16x8_shl(f, 1)),
          wasm_i16x8_add(wasm_i16x8_add(a, g), wasm_i16x8_shl(d, 1)));
      v128_t gy = wasm_i16x8_sub(
          wasm_i16x8_add(wasm_i16x8_add(g, k), wasm_i16x8_shl(h, 1)),
          wasm_i16x8_add(wasm_i16x8_add(a, c), wasm_i16x8_shl(b, 1)));
      v128_t mag = wasm_i16x8_add(wasm_i16x8_abs(gx), wasm_i16x8_abs(gy));
      wasm_v128_store(z3_cn_gx + r1 + x, gx);
      wasm_v128_store(z3_cn_gy + r1 + x, gy);
      wasm_v128_store(z3_cn_mag + r1 + x, mag);
    }
#endif
    for (; x < width - 1; x++) {
      int32_t a = z3_mp_in[r0 + x - 1], b = z3_mp_in[r0 + x], c = z3_mp_in[r0 + x + 1];
      int32_t d = z3_mp_in[r1 + x - 1], f = z3_mp_in[r1 + x + 1];
      int32_t g = z3_mp_in[r2 + x - 1], h = z3_mp_in[r2 + x], k = z3_mp_in[r2 + x + 1];
      int32_t gx = (c + 2 * f + k) - (a + 2 * d + g);
      int32_t gy = (g + 2 * h + k) - (a + 2 * b + c);
      int32_t agx = gx < 0 ? -gx : gx, agy = gy < 0 ? -gy : gy;
      z3_cn_gx[r1 + x] = (int16_t)gx;
      z3_cn_gy[r1 + x] = (int16_t)gy;
      z3_cn_mag[r1 + x] = (int16_t)(agx + agy);
    }
  }

  /* Pass 2: Non-Maximum Suppression + Double Threshold (i16x8 SIMD) */
#ifdef __wasm_simd128__
  v128_t v_zero = wasm_i16x8_splat(0);
  v128_t v_lo = wasm_i16x8_splat((int16_t)low_thr);
  v128_t v_hi = wasm_i16x8_splat((int16_t)high_thr);
  v128_t v_255 = wasm_i16x8_splat(255);
  v128_t v_128 = wasm_i16x8_splat(128);
#endif
  for (int32_t y = 1; y < height - 1; y++) {
    int32_t r0 = (y - 1) * width, r1 = y * width, r2 = (y + 1) * width;
    int32_t x = 1;
#ifdef __wasm_simd128__
    for (; x + 8 <= width - 1; x += 8) {
      v128_t gx = wasm_v128_load(z3_cn_gx + r1 + x);
      v128_t gy = wasm_v128_load(z3_cn_gy + r1 + x);
      v128_t ax = wasm_i16x8_abs(gx);
      v128_t ay = wasm_i16x8_abs(gy);
      v128_t is0 = wasm_i16x8_le(wasm_i16x8_shl(ay, 1), ax);
      v128_t is2 = wasm_v128_andnot(wasm_i16x8_le(wasm_i16x8_shl(ax, 1), ay), is0);
      v128_t pos = wasm_i16x8_ge(wasm_v128_xor(gx, gy), v_zero);
      v128_t mc = wasm_v128_load(z3_cn_mag + r1 + x);
      v128_t ml = wasm_v128_load(z3_cn_mag + r1 + x - 1);
      v128_t mr = wasm_v128_load(z3_cn_mag + r1 + x + 1);
      v128_t mu = wasm_v128_load(z3_cn_mag + r0 + x);
      v128_t md = wasm_v128_load(z3_cn_mag + r2 + x);
      v128_t mul = wasm_v128_load(z3_cn_mag + r0 + x - 1);
      v128_t mur = wasm_v128_load(z3_cn_mag + r0 + x + 1);
      v128_t mdl = wasm_v128_load(z3_cn_mag + r2 + x - 1);
      v128_t mdr = wasm_v128_load(z3_cn_mag + r2 + x + 1);
      v128_t n1 = wasm_v128_bitselect(ml, wasm_v128_bitselect(mu, wasm_v128_bitselect(mul, mur, pos), is2), is0);
      v128_t n2 = wasm_v128_bitselect(mr, wasm_v128_bitselect(md, wasm_v128_bitselect(mdr, mdl, pos), is2), is0);
      v128_t keep = wasm_v128_and(wasm_v128_and(wasm_i16x8_ge(mc, n1), wasm_i16x8_ge(mc, n2)), wasm_i16x8_gt(mc, v_zero));
      v128_t strong = wasm_v128_and(keep, wasm_i16x8_ge(mc, v_hi));
      v128_t weak = wasm_v128_andnot(wasm_v128_and(keep, wasm_i16x8_ge(mc, v_lo)), strong);
      v128_t out16 = wasm_v128_bitselect(v_255, wasm_v128_bitselect(v_128, v_zero, weak), strong);
      wasm_v128_store64_lane(z3_mp_out + r1 + x, wasm_u8x16_narrow_i16x8(out16, out16), 0);
    }
#endif
    for (; x < width - 1; x++) {
      int32_t gx = z3_cn_gx[r1 + x], gy = z3_cn_gy[r1 + x];
      int32_t ax = gx < 0 ? -gx : gx, ay = gy < 0 ? -gy : gy;
      int32_t mc = z3_cn_mag[r1 + x], n1, n2;
      if (ay * 2 <= ax) { n1 = z3_cn_mag[r1 + x - 1]; n2 = z3_cn_mag[r1 + x + 1]; }
      else if (ax * 2 <= ay) { n1 = z3_cn_mag[r0 + x]; n2 = z3_cn_mag[r2 + x]; }
      else if ((gx ^ gy) >= 0) { n1 = z3_cn_mag[r0 + x - 1]; n2 = z3_cn_mag[r2 + x + 1]; }
      else { n1 = z3_cn_mag[r0 + x + 1]; n2 = z3_cn_mag[r2 + x - 1]; }
      if (mc > 0 && mc >= n1 && mc >= n2) {
        if (mc >= high_thr) z3_mp_out[r1 + x] = 255u;
        else if (mc >= low_thr) z3_mp_out[r1 + x] = 128u;
      }
    }
  }

  /* Pass 3: 2-pass 8-connected hysteresis tracking (u8x16 SIMD) */
  for (int32_t pass = 0; pass < 2; pass++) {
    for (int32_t i = 0; i < len; i++) z3_mp_in[i] = z3_mp_out[i];
    for (int32_t y = 1; y < height - 1; y++) {
      int32_t r0 = (y - 1) * width, r1 = y * width, r2 = (y + 1) * width;
      int32_t x = 1;
#ifdef __wasm_simd128__
      v128_t c255 = wasm_i8x16_splat((int8_t)-1);
      v128_t c128 = wasm_i8x16_splat((int8_t)-128);
      for (; x + 16 <= width - 1; x += 16) {
        v128_t cur = wasm_v128_load(z3_mp_in + r1 + x);
        v128_t mx = wasm_u8x16_max(wasm_v128_load(z3_mp_in + r0 + x - 1), wasm_v128_load(z3_mp_in + r0 + x));
        mx = wasm_u8x16_max(mx, wasm_v128_load(z3_mp_in + r0 + x + 1));
        mx = wasm_u8x16_max(mx, wasm_v128_load(z3_mp_in + r1 + x - 1));
        mx = wasm_u8x16_max(mx, wasm_v128_load(z3_mp_in + r1 + x + 1));
        mx = wasm_u8x16_max(mx, wasm_v128_load(z3_mp_in + r2 + x - 1));
        mx = wasm_u8x16_max(mx, wasm_v128_load(z3_mp_in + r2 + x));
        mx = wasm_u8x16_max(mx, wasm_v128_load(z3_mp_in + r2 + x + 1));
        v128_t promote = wasm_v128_and(wasm_i8x16_eq(cur, c128), wasm_i8x16_eq(mx, c255));
        wasm_v128_store(z3_mp_out + r1 + x, wasm_v128_bitselect(c255, cur, promote));
      }
#endif
      for (; x < width - 1; x++) {
        if (z3_mp_in[r1 + x] == 128u &&
            (z3_mp_in[r0 + x - 1] == 255u || z3_mp_in[r0 + x] == 255u || z3_mp_in[r0 + x + 1] == 255u ||
             z3_mp_in[r1 + x - 1] == 255u || z3_mp_in[r1 + x + 1] == 255u ||
             z3_mp_in[r2 + x - 1] == 255u || z3_mp_in[r2 + x] == 255u || z3_mp_in[r2 + x + 1] == 255u)) {
          z3_mp_out[r1 + x] = 255u;
        }
      }
    }
  }
  /* Final suppress remaining weak (128 -> 0) */
  int32_t i = 0;
#ifdef __wasm_simd128__
  v128_t c255f = wasm_i8x16_splat((int8_t)-1);
  for (; i + 16 <= len; i += 16) {
    v128_t v = wasm_v128_load(z3_mp_out + i);
    wasm_v128_store(z3_mp_out + i, wasm_v128_and(wasm_i8x16_eq(v, c255f), c255f));
  }
#endif
  for (; i < len; i++) z3_mp_out[i] = (z3_mp_out[i] == 255u) ? 255u : 0u;

  pos = 0;
  while (pos < len) {
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mp_out + pos, n); pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * Z3_ASN1DER_ASCON128A_MEDIAN3X3_LTO_CHECK (SUITE #27):
 *   1. portable_asn1_der_x509_guestva:
 *        Strict X.690 / RFC 5280 ASN.1 DER TLV validator (mode=0), X.509-like
 *        certificate batch encoder (mode=1), and canonical re-encoder (mode=2)
 *        covering SEQUENCE, SET, OID, INTEGER, BIT STRING, OCTET STRING,
 *        UTF8String, UTCTime, NULL; rejects indefinite/non-minimal lengths &
 *        trailing garbage with -2 (hits <= 2).
 *   2. portable_ascon128a_guestva:
 *        NIST SP 800-232 Ascon-AEAD128 (little-endian, IV=0x00001000808c0001,
 *        p[12]/p[8], 128-bit rate/key/nonce/tag) seal (mode=0) & open (mode=1,
 *        tamper=-8, zero write on tag mismatch), hits <= 4 zero slow calls.
 *   3. portable_median3x3_histeq_v128_guestva:
 *        Branchless v128 u8x16.min/max 19-op sorting-network 3x3 Median filter
 *        + 256-bin Histogram Equalization LUT (256x256 grayscale = 64 KiB,
 *        zero extract_lane/replace_lane, hits <= 2).
 * ============================================================================ */

static int32_t z3_der_read_len(const uint8_t *src, int32_t end, int32_t *sp, int32_t *out_len) {
  if (*sp >= end) return -KWFEX_GVA_ST_PROT;
  uint8_t b0 = src[(*sp)++];
  if (b0 < 0x80u) { *out_len = (int32_t)b0; return 0; }
  if (b0 == 0x80u || b0 == 0xffu) return -KWFEX_GVA_ST_PROT; /* Indefinite / reserved */
  int32_t n = (int32_t)(b0 & 0x7fu);
  if (n > 4 || end - *sp < n || src[*sp] == 0u) return -KWFEX_GVA_ST_PROT; /* Non-minimal / overflow */
  uint32_t v = 0u;
  for (int32_t i = 0; i < n; i++) v = (v << 8) | src[(*sp)++];
  if (v < 128u || v > (uint32_t)(end - *sp)) return -KWFEX_GVA_ST_PROT; /* Non-minimal / truncated */
  *out_len = (int32_t)v;
  return 0;
}

static int32_t z3_der_put_len(uint8_t *dst, int32_t cap, int32_t *op, uint32_t len) {
  if (len < 128u) {
    if (*op + 1 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = (uint8_t)len;
  } else if (len < 256u) {
    if (*op + 2 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = 0x81u; dst[(*op)++] = (uint8_t)len;
  } else if (len < 65536u) {
    if (*op + 3 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = 0x82u; dst[(*op)++] = (uint8_t)(len >> 8); dst[(*op)++] = (uint8_t)len;
  } else {
    if (*op + 4 > cap) return -KWFEX_GVA_ST_OVERFLOW;
    dst[(*op)++] = 0x83u; dst[(*op)++] = (uint8_t)(len >> 16);
    dst[(*op)++] = (uint8_t)(len >> 8); dst[(*op)++] = (uint8_t)len;
  }
  return 0;
}

static int32_t z3_der_len_bytes(uint32_t len) {
  if (len < 128u) return 1;
  if (len < 256u) return 2;
  if (len < 65536u) return 3;
  return 4;
}

static int32_t z3_der_is_digit(uint8_t c) { return c >= '0' && c <= '9'; }

static int32_t z3_der_validate_tlv(const uint8_t *src, int32_t end, int32_t *sp, int32_t depth, uint32_t *tlvs) {
  if (depth > 32 || *sp >= end) return -KWFEX_GVA_ST_PROT;
  uint8_t tag = src[(*sp)++];
  int32_t len = 0;
  if (z3_der_read_len(src, end, sp, &len) != 0) return -KWFEX_GVA_ST_PROT;
  int32_t start = *sp, cend = *sp + len;
  *sp = cend;
  (*tlvs)++;
  if (tag == 0x30u || tag == 0x31u) {
    int32_t p = start;
    while (p < cend) {
      int32_t rc = z3_der_validate_tlv(src, cend, &p, depth + 1, tlvs);
      if (rc != 0) return rc;
    }
    if (p != cend) return -KWFEX_GVA_ST_PROT;
  } else if (tag == 0x02u) { /* INTEGER minimal two's complement */
    if (len < 1) return -KWFEX_GVA_ST_PROT;
    if (len >= 2 && ((src[start] == 0x00u && (src[start + 1] & 0x80u) == 0u) ||
                     (src[start] == 0xffu && (src[start + 1] & 0x80u) != 0u))) {
      return -KWFEX_GVA_ST_PROT;
    }
  } else if (tag == 0x03u) { /* BIT STRING */
    if (len < 1 || src[start] > 7u) return -KWFEX_GVA_ST_PROT;
    if (len == 1 && src[start] != 0u) return -KWFEX_GVA_ST_PROT;
    if (len > 1 && src[start] > 0u) {
      uint8_t mask = (uint8_t)((1u << src[start]) - 1u);
      if ((src[cend - 1] & mask) != 0u) return -KWFEX_GVA_ST_PROT;
    }
  } else if (tag == 0x04u) { /* OCTET STRING */
  } else if (tag == 0x05u) { /* NULL */
    if (len != 0) return -KWFEX_GVA_ST_PROT;
  } else if (tag == 0x06u) { /* OID */
    if (len < 1 || (src[cend - 1] & 0x80u) != 0u) return -KWFEX_GVA_ST_PROT;
    int32_t sub_start = 1;
    for (int32_t i = start; i < cend; i++) {
      if (sub_start && src[i] == 0x80u) return -KWFEX_GVA_ST_PROT; /* Non-minimal base-128 */
      sub_start = (src[i] & 0x80u) == 0u;
    }
  } else if (tag == 0x0cu) { /* UTF8String */
    if (z3_validate_utf8_rfc3629(src + start, len) != 0) return -KWFEX_GVA_ST_PROT;
  } else if (tag == 0x17u) { /* UTCTime: YYMMDDHHMMSSZ */
    if (len != 13 || src[start + 12] != 'Z') return -KWFEX_GVA_ST_PROT;
    for (int32_t i = 0; i < 12; i++) if (!z3_der_is_digit(src[start + i])) return -KWFEX_GVA_ST_PROT;
    int32_t mon = (src[start + 2] - '0') * 10 + (src[start + 3] - '0');
    int32_t day = (src[start + 4] - '0') * 10 + (src[start + 5] - '0');
    int32_t hr  = (src[start + 6] - '0') * 10 + (src[start + 7] - '0');
    int32_t mn  = (src[start + 8] - '0') * 10 + (src[start + 9] - '0');
    int32_t sc  = (src[start + 10] - '0') * 10 + (src[start + 11] - '0');
    if (mon < 1 || mon > 12 || day < 1 || day > 31 || hr > 23 || mn > 59 || sc > 59) return -KWFEX_GVA_ST_PROT;
  } else {
    return -KWFEX_GVA_ST_PROT;
  }
  return 0;
}

int32_t portable_asn1_der_x509_guestva(
    uint64_t dst_va, int32_t dst_cap, uint64_t src_va, int32_t src_len, int32_t mode) {
  if (mode < 0 || mode > 2 || src_len < 0 || src_len > 65536 || dst_cap < 0 || dst_cap > 65536) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  int32_t pf;
  if (dst_cap > 0 && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)dst_cap)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;

  int32_t rpos = 0;
  while (rpos < src_len) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)rpos, src_len - rpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mp_in + rpos, off, n); rpos += n;
  }

  int32_t op = 0;
  if (mode == 0 || mode == 2) {
    if (src_len < 2 || z3_mp_in[0] != 0x30u) return -KWFEX_GVA_ST_PROT;
    int32_t sp = 0;
    uint32_t tlvs = 0u;
    if (z3_der_validate_tlv(z3_mp_in, src_len, &sp, 0, &tlvs) != 0 || sp != src_len) return -KWFEX_GVA_ST_PROT;
    if (mode == 0) {
      if (dst_cap < 4) return -KWFEX_GVA_ST_OVERFLOW;
      put_le32_u8(z3_mp_out, tlvs);
      op = 4;
    } else {
      if (dst_cap < src_len) return -KWFEX_GVA_ST_OVERFLOW;
      for (int32_t i = 0; i < src_len; i++) z3_mp_out[i] = z3_mp_in[i];
      op = src_len;
    }
  } else {
    /* mode=1: Encode batch of X.509-like certificate records into root DER SEQUENCE */
    if (src_len < 4) return -KWFEX_GVA_ST_PROT;
    uint32_t count = load_le32_u8(z3_mp_in);
    int32_t sp = 4;
    /* Reserve space at front; compute inner bytes starting at offset 5 then memmove if needed */
    static const uint8_t oid_cn[3] = { 0x55u, 0x04u, 0x03u }; /* 2.5.4.3 commonName */
    op = 5;
    for (uint32_t i = 0u; i < count; i++) {
      if (src_len - sp < 24) return -KWFEX_GVA_ST_PROT;
      uint32_t serial = load_le32_u8(z3_mp_in + sp);
      uint8_t cn_len = z3_mp_in[sp + 4];
      uint8_t sig_len = z3_mp_in[sp + 5];
      uint8_t ext_len = z3_mp_in[sp + 6];
      /* +7..19: UTCTime 13 bytes (YYMMDDHHMMSSZ), +20..23: reserved */
      const uint8_t *utc = z3_mp_in + sp + 7;
      sp += 24;
      if ((int32_t)(cn_len + sig_len + ext_len) > src_len - sp) return -KWFEX_GVA_ST_PROT;
      const uint8_t *cn = z3_mp_in + sp; sp += cn_len;
      const uint8_t *sig = z3_mp_in + sp; sp += sig_len;
      const uint8_t *ext = z3_mp_in + sp; sp += ext_len;
      if (z3_validate_utf8_rfc3629(cn, cn_len) != 0) return -KWFEX_GVA_ST_PROT;

      uint8_t sbuf[5]; int32_t sl = 0;
      sbuf[0] = (uint8_t)(serial >> 24); sbuf[1] = (uint8_t)(serial >> 16);
      sbuf[2] = (uint8_t)(serial >> 8);  sbuf[3] = (uint8_t)serial;
      int32_t si = 0;
      while (si < 3 && sbuf[si] == 0u) si++;
      uint8_t ser_enc[5];
      if (sbuf[si] & 0x80u) ser_enc[sl++] = 0u;
      for (; si < 4; si++) ser_enc[sl++] = sbuf[si];

      uint32_t atv_len = (2u + 3u) + (1u + (uint32_t)z3_der_len_bytes(cn_len) + cn_len);
      uint32_t set_len = 1u + (uint32_t)z3_der_len_bytes(atv_len) + atv_len;
      uint32_t cert_inner = (2u + (uint32_t)sl) + (1u + (uint32_t)z3_der_len_bytes(set_len) + set_len)
                          + 15u /* UTCTime */ + 2u /* NULL */
                          + (1u + (uint32_t)z3_der_len_bytes(ext_len) + ext_len)
                          + (1u + (uint32_t)z3_der_len_bytes(sig_len + 1u) + 1u + sig_len);
      if (op + 1 + z3_der_len_bytes(cert_inner) + (int32_t)cert_inner > 65536) return -KWFEX_GVA_ST_OVERFLOW;
      z3_mp_out[op++] = 0x30u; (void)z3_der_put_len(z3_mp_out, 65536, &op, cert_inner);
      z3_mp_out[op++] = 0x02u; z3_mp_out[op++] = (uint8_t)sl;
      for (int32_t k = 0; k < sl; k++) z3_mp_out[op++] = ser_enc[k];
      z3_mp_out[op++] = 0x31u; (void)z3_der_put_len(z3_mp_out, 65536, &op, set_len);
      z3_mp_out[op++] = 0x30u; (void)z3_der_put_len(z3_mp_out, 65536, &op, atv_len);
      z3_mp_out[op++] = 0x06u; z3_mp_out[op++] = 3u;
      z3_mp_out[op++] = oid_cn[0]; z3_mp_out[op++] = oid_cn[1]; z3_mp_out[op++] = oid_cn[2];
      z3_mp_out[op++] = 0x0cu; (void)z3_der_put_len(z3_mp_out, 65536, &op, cn_len);
      for (uint32_t k = 0u; k < cn_len; k++) z3_mp_out[op++] = cn[k];
      z3_mp_out[op++] = 0x17u; z3_mp_out[op++] = 13u;
      for (int32_t k = 0; k < 13; k++) z3_mp_out[op++] = utc[k];
      z3_mp_out[op++] = 0x05u; z3_mp_out[op++] = 0u;
      z3_mp_out[op++] = 0x04u; (void)z3_der_put_len(z3_mp_out, 65536, &op, ext_len);
      for (uint32_t k = 0u; k < ext_len; k++) z3_mp_out[op++] = ext[k];
      z3_mp_out[op++] = 0x03u; (void)z3_der_put_len(z3_mp_out, 65536, &op, sig_len + 1u);
      z3_mp_out[op++] = 0u; /* 0 unused bits */
      for (uint32_t k = 0u; k < sig_len; k++) z3_mp_out[op++] = sig[k];
    }
    if (sp != src_len) return -KWFEX_GVA_ST_PROT;
    uint32_t body_len = (uint32_t)(op - 5);
    int32_t hdr_len = 1 + z3_der_len_bytes(body_len);
    int32_t total = hdr_len + (int32_t)body_len;
    if (total > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
    int32_t hp = 0;
    uint8_t hdr[5]; hdr[hp++] = 0x30u; (void)z3_der_put_len(hdr, 5, &hp, body_len);
    for (int32_t k = 0; k < (int32_t)body_len; k++) z3_mp_out[hdr_len + k] = z3_mp_out[5 + k];
    for (int32_t k = 0; k < hdr_len; k++) z3_mp_out[k] = hdr[k];
    op = total;
  }

  int32_t wpos = 0;
  while (wpos < op) {
    uint64_t off = 0u;
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)wpos, op - wpos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mp_out + wpos, n); wpos += n;
  }
  return op;
}

/* --- NIST SP 800-232 Ascon-AEAD128 (little-endian, IV=0x00001000808c0001) --- */
static inline uint64_t z3_rotr64_k(uint64_t x, int32_t r) { return (x >> r) | (x << (64 - r)); }

static void z3_ascon_perm(uint64_t s[5], int32_t rounds) {
  static const uint64_t RC[12] = {
    0xf0u, 0xe1u, 0xd2u, 0xc3u, 0xb4u, 0xa5u, 0x96u, 0x87u, 0x78u, 0x69u, 0x5au, 0x4bu
  };
  for (int32_t i = 12 - rounds; i < 12; i++) {
    s[2] ^= RC[i];
    s[0] ^= s[4]; s[4] ^= s[3]; s[2] ^= s[1];
    uint64_t t0 = s[0] ^ (~s[1] & s[2]);
    uint64_t t1 = s[1] ^ (~s[2] & s[3]);
    uint64_t t2 = s[2] ^ (~s[3] & s[4]);
    uint64_t t3 = s[3] ^ (~s[4] & s[0]);
    uint64_t t4 = s[4] ^ (~s[0] & s[1]);
    t1 ^= t0; t0 ^= t4; t3 ^= t2; t2 = ~t2;
    s[0] = t0 ^ z3_rotr64_k(t0, 19) ^ z3_rotr64_k(t0, 28);
    s[1] = t1 ^ z3_rotr64_k(t1, 61) ^ z3_rotr64_k(t1, 39);
    s[2] = t2 ^ z3_rotr64_k(t2,  1) ^ z3_rotr64_k(t2,  6);
    s[3] = t3 ^ z3_rotr64_k(t3, 10) ^ z3_rotr64_k(t3, 17);
    s[4] = t4 ^ z3_rotr64_k(t4,  7) ^ z3_rotr64_k(t4, 41);
  }
}

static void z3_ascon_absorb_partial(uint64_t s[5], const uint8_t *p, int32_t rem) {
  uint8_t blk[16] = {0};
  for (int32_t i = 0; i < rem; i++) blk[i] = p[i];
  blk[rem] = 0x01u;
  s[0] ^= load_le64_u8(blk);
  s[1] ^= load_le64_u8(blk + 8);
}

int32_t portable_ascon128a_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t src_len,
    uint64_t key_nonce_va, uint64_t ad_va, int32_t ad_len, int32_t mode) {
  if ((mode != 0 && mode != 1) || src_len < 0 || src_len > 65536 || ad_len < 0 || ad_len > 4096) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (mode == 0 && src_len > 65520) return -KWFEX_GVA_ST_OVERFLOW;
  if (mode == 1 && src_len < 16) return -KWFEX_GVA_ST_PROT;
  uint32_t dst_b = (mode == 0) ? (uint32_t)(src_len + 16) : (uint32_t)(src_len - 16);
  int32_t pf;
  if (dst_b > 0u && (pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)dst_b)) != 0) return pf;
  if (src_len > 0 && (pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)src_len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(key_nonce_va, 32u)) != 0) return pf;
  if (ad_len > 0 && (pf = kwfex_raw_preflight_read_span(ad_va, (uint64_t)(uint32_t)ad_len)) != 0) return pf;

  uint8_t kn[32];
  uint64_t off = 0u;
  if (kwfex_raw_page_slice_read_span(key_nonce_va, 32, &off) == 32) kwfex_back_copy_b2p(kn, off, 32);
  else { int32_t rc = gva_read_bytes_checked(key_nonce_va, kn, 32); if (rc != 0) return rc; }
  if (ad_len > 0) {
    int32_t ap = 0;
    while (ap < ad_len) {
      int32_t n = kwfex_raw_page_slice_read_span(ad_va + (uint64_t)(uint32_t)ap, ad_len - ap, &off);
      if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      kwfex_back_copy_b2p(z3_siv_ad + ap, off, n); ap += n;
    }
  }
  int32_t pos = 0;
  while (pos < src_len) {
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, src_len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mp_in + pos, off, n); pos += n;
  }

  uint64_t k0 = load_le64_u8(kn), k1 = load_le64_u8(kn + 8);
  uint64_t n0 = load_le64_u8(kn + 16), n1 = load_le64_u8(kn + 24);
  uint64_t s[5] = { 0x00001000808c0001ULL, k0, k1, n0, n1 };
  z3_ascon_perm(s, 12);
  s[3] ^= k0; s[4] ^= k1;

  if (ad_len > 0) {
    int32_t ap = 0;
    while (ap + 16 <= ad_len) {
      s[0] ^= load_le64_u8(z3_siv_ad + ap);
      s[1] ^= load_le64_u8(z3_siv_ad + ap + 8);
      z3_ascon_perm(s, 8);
      ap += 16;
    }
    z3_ascon_absorb_partial(s, z3_siv_ad + ap, ad_len - ap);
    z3_ascon_perm(s, 8);
  }
  s[4] ^= 0x8000000000000000ULL;

  int32_t mlen = (mode == 0) ? src_len : (src_len - 16);
  int32_t mp = 0;
  while (mp + 16 <= mlen) {
    uint64_t w0 = load_le64_u8(z3_mp_in + mp);
    uint64_t w1 = load_le64_u8(z3_mp_in + mp + 8);
    if (mode == 0) {
      s[0] ^= w0; s[1] ^= w1;
      put_le64_u8(z3_mp_out + mp, s[0]);
      put_le64_u8(z3_mp_out + mp + 8, s[1]);
    } else {
      put_le64_u8(z3_mp_out + mp, s[0] ^ w0);
      put_le64_u8(z3_mp_out + mp + 8, s[1] ^ w1);
      s[0] = w0; s[1] = w1;
    }
    z3_ascon_perm(s, 8);
    mp += 16;
  }
  int32_t rem = mlen - mp;
  uint8_t sblk[16], cblk[16] = {0};
  put_le64_u8(sblk, s[0]); put_le64_u8(sblk + 8, s[1]);
  if (mode == 0) {
    for (int32_t i = 0; i < rem; i++) {
      uint8_t cb = (uint8_t)(sblk[i] ^ z3_mp_in[mp + i]);
      z3_mp_out[mp + i] = cb;
      sblk[i] = cb;
    }
  } else {
    for (int32_t i = 0; i < rem; i++) {
      cblk[i] = z3_mp_in[mp + i];
      z3_mp_out[mp + i] = (uint8_t)(sblk[i] ^ cblk[i]);
      sblk[i] = cblk[i];
    }
  }
  sblk[rem] ^= 0x01u;
  s[0] = load_le64_u8(sblk);
  s[1] = load_le64_u8(sblk + 8);

  s[2] ^= k0; s[3] ^= k1;
  z3_ascon_perm(s, 12);
  s[3] ^= k0; s[4] ^= k1;
  uint8_t tag[16];
  put_le64_u8(tag, s[3]); put_le64_u8(tag + 8, s[4]);
  if (mode == 0) {
    for (int32_t i = 0; i < 16; i++) z3_mp_out[mlen + i] = tag[i];
  } else {
    uint32_t diff = 0u;
    for (int32_t i = 0; i < 16; i++) diff |= (uint32_t)(tag[i] ^ z3_mp_in[mlen + i]);
    if (diff != 0u) return -8; /* Tag mismatch: zero write to dst_va */
  }

  pos = 0;
  while (pos < (int32_t)dst_b) {
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, (int32_t)dst_b - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mp_out + pos, n); pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

/* --- Branchless v128 19-op 3x3 Median Filter + 256-bin Histogram Equalization --- */
static inline void z3_sort2_u8(uint8_t *a, uint8_t *b) {
  if (*a > *b) { uint8_t t = *a; *a = *b; *b = t; }
}

int32_t portable_median3x3_histeq_v128_guestva(
    uint64_t dst_va, uint64_t src_va, int32_t width, int32_t height) {
  if (width < 4 || height < 4) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t pixels = (uint64_t)(uint32_t)width * (uint64_t)(uint32_t)height;
  if (pixels > 65536u) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t len = (int32_t)pixels;
  int32_t pf;
  if ((pf = kwfex_raw_preflight_write_span(dst_va, (uint64_t)(uint32_t)len)) != 0) return pf;
  if ((pf = kwfex_raw_preflight_read_span(src_va, (uint64_t)(uint32_t)len)) != 0) return pf;

  uint64_t off = 0u;
  int32_t pos = 0;
  while (pos < len) {
    int32_t n = kwfex_raw_page_slice_read_span(src_va + (uint64_t)(uint32_t)pos, len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(z3_mp_in + pos, off, n); pos += n;
  }

  /* Copy borders verbatim */
  for (int32_t x = 0; x < width; x++) {
    z3_mp_out[x] = z3_mp_in[x];
    z3_mp_out[(height - 1) * width + x] = z3_mp_in[(height - 1) * width + x];
  }
  for (int32_t y = 1; y < height - 1; y++) {
    int32_t r0 = (y - 1) * width, r1 = y * width, r2 = (y + 1) * width;
    z3_mp_out[r1] = z3_mp_in[r1];
    z3_mp_out[r1 + width - 1] = z3_mp_in[r1 + width - 1];
    int32_t x = 1;
#ifdef __wasm_simd128__
    #define Z3_SORT2_V(a, b) do { v128_t _t = wasm_u8x16_min((a), (b)); (b) = wasm_u8x16_max((a), (b)); (a) = _t; } while (0)
    for (; x + 16 <= width - 1; x += 16) {
      v128_t p0 = wasm_v128_load(z3_mp_in + r0 + x - 1);
      v128_t p1 = wasm_v128_load(z3_mp_in + r0 + x);
      v128_t p2 = wasm_v128_load(z3_mp_in + r0 + x + 1);
      v128_t p3 = wasm_v128_load(z3_mp_in + r1 + x - 1);
      v128_t p4 = wasm_v128_load(z3_mp_in + r1 + x);
      v128_t p5 = wasm_v128_load(z3_mp_in + r1 + x + 1);
      v128_t p6 = wasm_v128_load(z3_mp_in + r2 + x - 1);
      v128_t p7 = wasm_v128_load(z3_mp_in + r2 + x);
      v128_t p8 = wasm_v128_load(z3_mp_in + r2 + x + 1);
      Z3_SORT2_V(p1, p2); Z3_SORT2_V(p4, p5); Z3_SORT2_V(p7, p8);
      Z3_SORT2_V(p0, p1); Z3_SORT2_V(p3, p4); Z3_SORT2_V(p6, p7);
      Z3_SORT2_V(p1, p2); Z3_SORT2_V(p4, p5); Z3_SORT2_V(p7, p8);
      Z3_SORT2_V(p0, p3); Z3_SORT2_V(p5, p8); Z3_SORT2_V(p4, p7);
      Z3_SORT2_V(p3, p6); Z3_SORT2_V(p1, p4); Z3_SORT2_V(p2, p5);
      Z3_SORT2_V(p4, p7); Z3_SORT2_V(p4, p2); Z3_SORT2_V(p6, p4);
      Z3_SORT2_V(p4, p2);
      wasm_v128_store(z3_mp_out + r1 + x, p4);
    }
    #undef Z3_SORT2_V
#endif
    for (; x < width - 1; x++) {
      uint8_t p0 = z3_mp_in[r0 + x - 1], p1 = z3_mp_in[r0 + x], p2 = z3_mp_in[r0 + x + 1];
      uint8_t p3 = z3_mp_in[r1 + x - 1], p4 = z3_mp_in[r1 + x], p5 = z3_mp_in[r1 + x + 1];
      uint8_t p6 = z3_mp_in[r2 + x - 1], p7 = z3_mp_in[r2 + x], p8 = z3_mp_in[r2 + x + 1];
      z3_sort2_u8(&p1, &p2); z3_sort2_u8(&p4, &p5); z3_sort2_u8(&p7, &p8);
      z3_sort2_u8(&p0, &p1); z3_sort2_u8(&p3, &p4); z3_sort2_u8(&p6, &p7);
      z3_sort2_u8(&p1, &p2); z3_sort2_u8(&p4, &p5); z3_sort2_u8(&p7, &p8);
      z3_sort2_u8(&p0, &p3); z3_sort2_u8(&p5, &p8); z3_sort2_u8(&p4, &p7);
      z3_sort2_u8(&p3, &p6); z3_sort2_u8(&p1, &p4); z3_sort2_u8(&p2, &p5);
      z3_sort2_u8(&p4, &p7); z3_sort2_u8(&p4, &p2); z3_sort2_u8(&p6, &p4);
      z3_sort2_u8(&p4, &p2);
      z3_mp_out[r1 + x] = p4;
    }
  }

  /* 256-bin Histogram Equalization LUT */
  uint32_t hist[256] = {0};
  for (int32_t i = 0; i < len; i++) hist[z3_mp_out[i]]++;
  uint32_t cdf = 0u, cdf_min = 0u;
  uint8_t lut[256];
  for (int32_t v = 0; v < 256; v++) {
    cdf += hist[v];
    if (cdf_min == 0u && cdf > 0u) cdf_min = cdf;
    if ((uint32_t)len <= cdf_min) lut[v] = (uint8_t)v;
    else {
      uint32_t denom = (uint32_t)len - cdf_min;
      uint32_t num = (cdf > cdf_min ? cdf - cdf_min : 0u) * 255u + (denom >> 1);
      lut[v] = (uint8_t)(num / denom);
    }
  }
  for (int32_t i = 0; i < len; i++) z3_mp_out[i] = lut[z3_mp_out[i]];

  pos = 0;
  while (pos < len) {
    int32_t n = kwfex_raw_page_slice_write_span(dst_va + (uint64_t)(uint32_t)pos, len - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, z3_mp_out + pos, n); pos += n;
  }
  return KWFEX_GVA_ST_OK;
}
