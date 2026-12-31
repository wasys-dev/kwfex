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
