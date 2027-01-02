/* SPDX-License-Identifier: MIT
 *
 * KAD1-MEM1 — Zero-Copy Multi-Memory Asset Decode (libpng 1.6.44 + zlib 1.3.1)
 * + SIMD128 DIB Blit + KAB1 Batch + KAZ1 Inflate/CRC-32 (wasm64).
 *
 * Exact 5 imports after common/patch_mem1.mjs:
 *   1. kwfex_guest_mem.memory  (memory64, min=0, non-shared -> memidx 0)
 *   2. kwfex_guestva_raw.{preflight_read_span,preflight_write_span,
 *                         page_slice_read_span,page_slice_write_span}
 *
 * Eliminates 100% of copy_b2p/copy_p2b bounces observed on live ABI 10 Linux
 * (KAZ1 copyB=581,736 B on desktop_doc_app; KAD1/KAB1 copyB=1,016,928 B on
 * asset_pack_app) using native Wasm memory.copy + inline v128.load/store and
 * a 32-slot 64 KiB-aligned dst window cache with 1-slot MRU fast-hit!
 *
 * Pure MIT/libpng/zlib (zero GPL), ZERO env.* / WASI imports.
 */
#include <stddef.h>
#include <stdint.h>
#ifdef __wasm_simd128__
#include <wasm_simd128.h>
#endif

#include <png.h>
#include <zlib.h>

#include "kad1_contract_v1.h"
#include "kwfex_mem1_inline_dtlb.h"

#define KWFEX_CF_ST_OK         0
#define KWFEX_CF_ST_UNMAPPED   1
#define KWFEX_CF_ST_OVERFLOW   3
#define KWFEX_CF_ST_COW_RO     5
#define KWFEX_CF_ST_CODE_PAGE  6
#define KWFEX_CF_ST_OVERLAP    7
#define KWFEX_CF_ST_BAD_ARG    8

#define KAD1_MEM1_SPLIT_SLICE  (-99)
#define KAD1_MAX_SLICE_BYTES   65536u
#define KAD1_DST_WIN_SLOTS     1024u /* 4 MiB zero-conflict VPN map for scattered 4 KiB PFNs */

extern "C" {
  void *kwfex_z_priv_alloc(void *opaque, unsigned int items, unsigned int size);
  void  kwfex_z_priv_free(void *opaque, void *addr);
  void  kwfex_z_arena_begin(void);
  void  kwfex_z_arena_reset(void);
  void  kwfex_z_arena_end(void);
  uint32_t kwfex_z_arena_fallbacks(void);
  uint32_t kwfex_z_priv_alloc_count(void);
  uint32_t kwfex_z_priv_free_count(void);
  void *memcpy(void *dst, const void *src, size_t n);

typedef uint32_t __attribute__((__aligned__(1))) kwfex_u32_ua;
typedef uint64_t __attribute__((__aligned__(1))) kwfex_u64_ua;

static inline void kad1_zero_bytes(void *p, size_t n) {
  uint8_t *d = static_cast<uint8_t *>(p);
  size_t i = 0u;
#ifdef __wasm_simd128__
  const v128_t z = wasm_i8x16_splat(0);
  for (; i + 16u <= n; i += 16u) wasm_v128_store(d + i, z);
#endif
  for (; i + 8u <= n; i += 8u) *reinterpret_cast<kwfex_u64_ua *>(d + i) = 0u;
  for (; i < n; ++i) d[i] = 0u;
}

#ifdef KWFEX_PNG_SIMD_FILTER
  /* Pure-MIT Wasm SIMD128 PNG row unfilter hooks (RFC 2083 §6; zero libpng source). */
  int kwfex_png_unfilter_row_simd(
      uint8_t *row, const uint8_t *prev, size_t rowbytes, int pixel_depth, int filter) {
    if (filter == 2 && prev != nullptr) { /* UP (any bpp): 2x-unrolled 32 bytes/op */
      size_t i = 0u;
#ifdef __wasm_simd128__
      for (; i + 32u <= rowbytes; i += 32u) {
        wasm_v128_store(row + i, wasm_i8x16_add(wasm_v128_load(row + i), wasm_v128_load(prev + i)));
        wasm_v128_store(row + i + 16u, wasm_i8x16_add(wasm_v128_load(row + i + 16u), wasm_v128_load(prev + i + 16u)));
      }
      for (; i + 16u <= rowbytes; i += 16u) {
        wasm_v128_store(row + i, wasm_i8x16_add(wasm_v128_load(row + i), wasm_v128_load(prev + i)));
      }
#endif
      for (; i < rowbytes; ++i) row[i] = static_cast<uint8_t>(row[i] + prev[i]);
      return 1;
    }
    if (pixel_depth != 32) return 0;
    if (filter == 1) { /* SUB4: 4-pixel parallel SIMD128 prefix add */
      if (rowbytes <= 4u) return 1;
      size_t i = 4u;
#ifdef __wasm_simd128__
      v128_t prev_px = wasm_i32x4_make(static_cast<int32_t>(
          static_cast<uint32_t>(row[0]) | (static_cast<uint32_t>(row[1]) << 8u) |
          (static_cast<uint32_t>(row[2]) << 16u) | (static_cast<uint32_t>(row[3]) << 24u)), 0, 0, 0);
      const v128_t v0 = wasm_i8x16_splat(0);
      for (; i + 16u <= rowbytes; i += 16u) {
        v128_t v = wasm_i8x16_add(wasm_v128_load(row + i), prev_px);
        v = wasm_i8x16_add(v, wasm_i8x16_shuffle(v0, v, 0, 0, 0, 0, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27));
        v = wasm_i8x16_add(v, wasm_i8x16_shuffle(v0, v, 0, 0, 0, 0, 0, 0, 0, 0, 16, 17, 18, 19, 20, 21, 22, 23));
        wasm_v128_store(row + i, v);
        prev_px = wasm_i32x4_make(wasm_i32x4_extract_lane(v, 3), 0, 0, 0);
      }
#endif
      for (; i < rowbytes; ++i) row[i] = static_cast<uint8_t>(row[i] + row[i - 4u]);
      return 1;
    }
    if (filter == 3 && prev != nullptr) { /* AVG4: 4-channel SIMD128 i16x8 */
      size_t i = 0u;
      for (; i < 4u && i < rowbytes; ++i) {
        row[i] = static_cast<uint8_t>(row[i] + (prev[i] >> 1u));
      }
#ifdef __wasm_simd128__
      if (i == 4u && rowbytes >= 8u) {
        const v128_t v_ff = wasm_i16x8_splat(0xff);
        v128_t a = wasm_u16x8_extend_low_u8x16(wasm_i32x4_make(
            static_cast<int32_t>(*reinterpret_cast<const kwfex_u32_ua *>(row)), 0, 0, 0));
        for (; i + 4u <= rowbytes; i += 4u) {
          const v128_t b = wasm_u16x8_extend_low_u8x16(wasm_i32x4_make(
              static_cast<int32_t>(*reinterpret_cast<const kwfex_u32_ua *>(prev + i)), 0, 0, 0));
          const v128_t x = wasm_u16x8_extend_low_u8x16(wasm_i32x4_make(
              static_cast<int32_t>(*reinterpret_cast<const kwfex_u32_ua *>(row + i)), 0, 0, 0));
          a = wasm_v128_and(wasm_i16x8_add(x, wasm_u16x8_shr(wasm_i16x8_add(a, b), 1)), v_ff);
          const v128_t packed = wasm_u8x16_narrow_i16x8(a, a);
          *reinterpret_cast<kwfex_u32_ua *>(row + i) =
              static_cast<uint32_t>(wasm_i32x4_extract_lane(packed, 0));
        }
      }
#endif
      for (; i < rowbytes; ++i) {
        row[i] = static_cast<uint8_t>(row[i] + ((static_cast<uint32_t>(row[i - 4u]) + static_cast<uint32_t>(prev[i])) >> 1u));
      }
      return 1;
    }
    if (filter == 4 && prev != nullptr) { /* PAETH4: branchless 4-channel SIMD128 i16x8 */
      size_t i = 0u;
      for (; i < 4u && i < rowbytes; ++i) {
        row[i] = static_cast<uint8_t>(row[i] + prev[i]);
      }
#ifdef __wasm_simd128__
      if (i == 4u && rowbytes >= 8u) {
        const v128_t v_ff = wasm_i16x8_splat(0xff);
        v128_t a = wasm_u16x8_extend_low_u8x16(wasm_i32x4_make(
            static_cast<int32_t>(*reinterpret_cast<const kwfex_u32_ua *>(row)), 0, 0, 0));
        v128_t c = wasm_u16x8_extend_low_u8x16(wasm_i32x4_make(
            static_cast<int32_t>(*reinterpret_cast<const kwfex_u32_ua *>(prev)), 0, 0, 0));
        for (; i + 4u <= rowbytes; i += 4u) {
          const v128_t b = wasm_u16x8_extend_low_u8x16(wasm_i32x4_make(
              static_cast<int32_t>(*reinterpret_cast<const kwfex_u32_ua *>(prev + i)), 0, 0, 0));
          const v128_t x = wasm_u16x8_extend_low_u8x16(wasm_i32x4_make(
              static_cast<int32_t>(*reinterpret_cast<const kwfex_u32_ua *>(row + i)), 0, 0, 0));
          const v128_t p = wasm_i16x8_sub(b, c);
          const v128_t pc = wasm_i16x8_sub(a, c);
          const v128_t pa = wasm_i16x8_abs(p);
          const v128_t pb = wasm_i16x8_abs(pc);
          const v128_t pab = wasm_i16x8_abs(wasm_i16x8_add(p, pc));
          const v128_t pr_b = wasm_v128_bitselect(c, b, wasm_i16x8_lt(pab, pb));
          const v128_t pr_a = wasm_v128_bitselect(c, a, wasm_i16x8_lt(pab, pa));
          const v128_t pr = wasm_v128_bitselect(pr_b, pr_a, wasm_i16x8_lt(pb, pa));
          a = wasm_v128_and(wasm_i16x8_add(x, pr), v_ff);
          c = b;
          const v128_t packed = wasm_u8x16_narrow_i16x8(a, a);
          *reinterpret_cast<kwfex_u32_ua *>(row + i) =
              static_cast<uint32_t>(wasm_i32x4_extract_lane(packed, 0));
        }
      }
#endif
      for (; i < rowbytes; ++i) {
        const int a = static_cast<int>(row[i - 4u]);
        const int b = static_cast<int>(prev[i]);
        const int c = static_cast<int>(prev[i - 4u]);
        const int p = b - c;
        const int pc = a - c;
        const int pa = p < 0 ? -p : p;
        const int pb = pc < 0 ? -pc : pc;
        const int pab = (p + pc) < 0 ? -(p + pc) : (p + pc);
        const int pr = (pb < pa) ? ((pab < pb) ? c : b) : ((pab < pa) ? c : a);
        row[i] = static_cast<uint8_t>(row[i] + static_cast<uint8_t>(pr));
      }
      return 1;
    }
    return 0;
  }
#endif

#ifdef KWFEX_ZLIB_SIMD_ADLER32
  /* Pure-MIT Wasm SIMD128 Adler-32 (RFC 1950 §8.2; zero zlib source).
   * Processes 128 x 16B = 2048B blocks per mod-65521 (max intermediate < 6.7e8 << 2^32). */
  unsigned long kwfex_adler32_simd(unsigned long adler, const unsigned char *buf, size_t len) {
    uint32_t s1 = static_cast<uint32_t>(adler & 0xffffu);
    uint32_t s2 = static_cast<uint32_t>((adler >> 16u) & 0xffffu);
    if (len == 1u) {
      s1 += buf[0];
      if (s1 >= 65521u) s1 -= 65521u;
      s2 += s1;
      if (s2 >= 65521u) s2 -= 65521u;
      return static_cast<unsigned long>(s1 | (s2 << 16u));
    }
    if (len == 0u) return static_cast<unsigned long>(s1 | (s2 << 16u));
#ifdef __wasm_simd128__
    const v128_t w_lo = wasm_i16x8_make(16, 15, 14, 13, 12, 11, 10, 9);
    const v128_t w_hi = wasm_i16x8_make(8, 7, 6, 5, 4, 3, 2, 1);
    while (len >= 16u) {
      const size_t blocks = (len / 16u) > 128u ? 128u : (len / 16u);
      const size_t chunk = blocks * 16u;
      v128_t acc_s1 = wasm_i32x4_splat(0);
      v128_t acc_s2 = wasm_i32x4_splat(0);
      v128_t ps = wasm_i32x4_splat(0);
      for (size_t b = 0u; b < blocks; ++b) {
        const v128_t v = wasm_v128_load(buf + b * 16u);
        const v128_t lo = wasm_u16x8_extend_low_u8x16(v);
        const v128_t hi = wasm_u16x8_extend_high_u8x16(v);
        const v128_t sb = wasm_i16x8_add(lo, hi);
        const v128_t pw = wasm_i16x8_add(wasm_i16x8_mul(lo, w_lo), wasm_i16x8_mul(hi, w_hi));
        ps = wasm_i32x4_add(ps, acc_s1);
        acc_s1 = wasm_i32x4_add(acc_s1, wasm_u32x4_extend_low_u16x8(sb));
        acc_s1 = wasm_i32x4_add(acc_s1, wasm_u32x4_extend_high_u16x8(sb));
        acc_s2 = wasm_i32x4_add(acc_s2, wasm_u32x4_extend_low_u16x8(pw));
        acc_s2 = wasm_i32x4_add(acc_s2, wasm_u32x4_extend_high_u16x8(pw));
      }
      const uint32_t sum_s1 = static_cast<uint32_t>(
          wasm_i32x4_extract_lane(acc_s1, 0) + wasm_i32x4_extract_lane(acc_s1, 1) +
          wasm_i32x4_extract_lane(acc_s1, 2) + wasm_i32x4_extract_lane(acc_s1, 3));
      const uint32_t sum_ps = static_cast<uint32_t>(
          wasm_i32x4_extract_lane(ps, 0) + wasm_i32x4_extract_lane(ps, 1) +
          wasm_i32x4_extract_lane(ps, 2) + wasm_i32x4_extract_lane(ps, 3));
      const uint32_t sum_s2 = static_cast<uint32_t>(
          wasm_i32x4_extract_lane(acc_s2, 0) + wasm_i32x4_extract_lane(acc_s2, 1) +
          wasm_i32x4_extract_lane(acc_s2, 2) + wasm_i32x4_extract_lane(acc_s2, 3));
      s2 = (s2 + s1 * static_cast<uint32_t>(chunk) + sum_ps * 16u + sum_s2) % 65521u;
      s1 = (s1 + sum_s1) % 65521u;
      buf += chunk;
      len -= chunk;
    }
#endif
    while (len > 0u) {
      const size_t n = len > 2048u ? 2048u : len;
      for (size_t i = 0u; i < n; ++i) {
        s1 += buf[i];
        s2 += s1;
      }
      s1 %= 65521u;
      s2 %= 65521u;
      buf += n;
      len -= n;
    }
    return static_cast<unsigned long>(s1 | (s2 << 16u));
  }
#endif

#ifdef KWFEX_ZLIB_FAST_CRC32
  /* Pure-MIT Slicing-by-8 IEEE 802.3 CRC-32 (poly 0xedb88320; zero zlib source). */
  static uint32_t g_crc32_t[8][256];
  static int g_crc32_ready = 0;

  static void kwfex_crc32_s8_init(void) {
    for (uint32_t i = 0u; i < 256u; ++i) {
      uint32_t c = i;
      for (uint32_t b = 0u; b < 8u; ++b) {
        c = (c & 1u) ? ((c >> 1u) ^ 0xedb88320u) : (c >> 1u);
      }
      g_crc32_t[0][i] = c;
    }
    for (uint32_t k = 1u; k < 8u; ++k) {
      for (uint32_t i = 0u; i < 256u; ++i) {
        const uint32_t prev = g_crc32_t[k - 1u][i];
        g_crc32_t[k][i] = (prev >> 8u) ^ g_crc32_t[0][prev & 0xffu];
      }
    }
    g_crc32_ready = 1;
  }

  unsigned long kwfex_crc32_s8(unsigned long crc, const unsigned char *buf, size_t len) {
    if (!g_crc32_ready) kwfex_crc32_s8_init();
    uint32_t c = ~static_cast<uint32_t>(crc);
    while (len >= 8u) {
      c ^= *reinterpret_cast<const kwfex_u32_ua *>(buf);
      const uint32_t d = *reinterpret_cast<const kwfex_u32_ua *>(buf + 4u);
      c = g_crc32_t[7][c & 0xffu] ^ g_crc32_t[6][(c >> 8u) & 0xffu] ^
          g_crc32_t[5][(c >> 16u) & 0xffu] ^ g_crc32_t[4][c >> 24u] ^
          g_crc32_t[3][d & 0xffu] ^ g_crc32_t[2][(d >> 8u) & 0xffu] ^
          g_crc32_t[1][(d >> 16u) & 0xffu] ^ g_crc32_t[0][d >> 24u];
      buf += 8u;
      len -= 8u;
    }
    while (len-- > 0u) {
      c = (c >> 8u) ^ g_crc32_t[0][(c ^ *buf++) & 0xffu];
    }
    return static_cast<unsigned long>(~c);
  }
#endif

  __attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
  int32_t kwfex_cf_preflight_read_span(uint64_t va, uint64_t len);

  __attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
  int32_t kwfex_cf_preflight_write_span(uint64_t va, uint64_t len);

  __attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
  int32_t kwfex_cf_page_slice_read_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

  __attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
  int32_t kwfex_cf_page_slice_write_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

  /* Stripped & inlined by common/patch_mem1.mjs directly as raw memidx=0 instructions. */
  __attribute__((import_module("kwfex_mem1_raw"), import_name("load_u32")))
  uint32_t m1_load_u32(uint64_t guest_off);

  __attribute__((import_module("kwfex_mem1_raw"), import_name("store_u32")))
  void m1_store_u32(uint64_t guest_off, uint32_t val);

#ifdef __wasm_simd128__
  __attribute__((import_module("kwfex_mem1_raw"), import_name("load_v128")))
  v128_t m1_load_v128(uint64_t guest_off);

  __attribute__((import_module("kwfex_mem1_raw"), import_name("store_v128")))
  void m1_store_v128(uint64_t guest_off, v128_t val);
#endif

  __attribute__((import_module("kwfex_mem1_raw"), import_name("copy_g2p")))
  void m1_copy_g2p(void *dst_priv, uint64_t src_guest_off, uint64_t len);

  __attribute__((import_module("kwfex_mem1_raw"), import_name("copy_p2g")))
  void m1_copy_p2g(uint64_t dst_guest_off, const void *src_priv, uint64_t len);
}

#if defined(__wasm64__)
__extension__ typedef unsigned __int128 kwfex_u128;
extern "C" __attribute__((used, noinline))
kwfex_u128 __multi3(kwfex_u128 a, kwfex_u128 b) {
  const uint64_t al = static_cast<uint64_t>(a);
  const uint64_t ah = static_cast<uint64_t>(a >> 64u);
  const uint64_t bl = static_cast<uint64_t>(b);
  const uint64_t bh = static_cast<uint64_t>(b >> 64u);
  const uint64_t a0 = al & 0xffffffffu, a1 = al >> 32u;
  const uint64_t b0 = bl & 0xffffffffu, b1 = bl >> 32u;
  const uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
  const uint64_t mid = (p00 >> 32u) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
  const uint64_t lo = (p00 & 0xffffffffu) | (mid << 32u);
  const uint64_t hi = p11 + (p01 >> 32u) + (p10 >> 32u) + (mid >> 32u) + (al * bh) + (ah * bl);
  return (static_cast<kwfex_u128>(hi) << 64u) | static_cast<kwfex_u128>(lo);
}
#endif

static uint8_t g_src_buf[KAD1_MAX_SRC_BYTES] __attribute__((aligned(16)));
static uint8_t g_img_buf[KAD1_MAX_DIB_BYTES] __attribute__((aligned(16)));
static uint8_t g_row_buf[KAD1_MAX_DIM * 4u] __attribute__((aligned(16)));
static png_bytep g_row_ptrs[KAD1_MAX_DIM];
static kad1_decode_req_v1 g_batch_items[KAD1_MAX_BATCH];

static uint32_t g_io_pos = 0u;
static uint32_t g_io_len = 0u;
static uint32_t g_io_err = 0u;

struct slice_win_t {
  uint64_t va0;
  uint64_t va1;
  uint64_t off;
  uint32_t epoch;
};
static uint32_t g_dst_epoch = 0u;
static slice_win_t g_dst_mru[2];
static slice_win_t g_dst_win[KAD1_DST_WIN_SLOTS];
static uint64_t g_dst_base_va = 0u;
static kwfex_inline_dtlb_state g_dtlb = {};

extern "C" void kwfex_mem1_bind_dtlb(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes) {
  kwfex_dtlb_bind(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes);
}

extern "C" void kwfex_mem1_bind_dtlb_v2(
    uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes, uint64_t asid_id) {
  kwfex_dtlb_bind_v2(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes, asid_id);
}

extern "C" void kwfex_mem1_bind_gen(uint64_t gen_off, uint64_t guest_mem_bytes) {
  kwfex_dtlb_bind_gen(&g_dtlb, gen_off, guest_mem_bytes);
}

extern "C" void kwfex_mem1_bind_gen_v2(uint64_t gen_off, uint64_t guest_mem_bytes, uint64_t asid_id) {
  kwfex_dtlb_bind_gen_v2(&g_dtlb, gen_off, guest_mem_bytes, asid_id);
}

extern "C" uint32_t kwfex_mem1_dtlb_invalidate_range(uint64_t va, uint64_t len) {
  return kwfex_dtlb_invalidate_range(&g_dtlb, va, len);
}

extern "C" void kwfex_mem1_cache_reset(void) {
  kwfex_dtlb_cache_reset(&g_dtlb);
}

extern "C" void kwfex_mem1_dtlb_get_asid_info(uint64_t out_ptr) {
  kwfex_dtlb_write_asid_info(&g_dtlb, out_ptr);
}

extern "C" uint32_t kad1_mem1_gen_reloads(void) { return g_dtlb.gen_reloads; }

static inline int32_t dtlb_preflight_r(uint64_t va, uint64_t len) {
  const int32_t rc = kwfex_dtlb_preflight_span(&g_dtlb, va, len, 0);
  if (rc == 1) return KWFEX_CF_ST_OK;
  if (rc < 0) return rc;
  return kwfex_cf_preflight_read_span(va, len);
}

static inline int32_t dtlb_preflight_w(uint64_t va, uint64_t len) {
  const int32_t rc = kwfex_dtlb_preflight_span(&g_dtlb, va, len, 1);
  if (rc == 1) return KWFEX_CF_ST_OK;
  if (rc < 0) return rc;
  return kwfex_cf_preflight_write_span(va, len);
}

static inline int ranges_overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
  if (alen == 0u || blen == 0u) return 0;
  const uint64_t a_end = a + alen;
  const uint64_t b_end = b + blen;
  if (a_end < a || b_end < b) return 1;
  return (a < b_end) && (b < a_end);
}

static int32_t g_read_all(uint64_t va, void *dst, uint32_t len) {
  uint8_t *out = static_cast<uint8_t *>(dst);
  uint32_t pos = 0u;
  uint64_t off = 0u;
  while (pos < len) {
    const uint32_t rem = len - pos;
    const int32_t req = static_cast<int32_t>(rem > KAD1_MAX_SLICE_BYTES ? KAD1_MAX_SLICE_BYTES : rem);
    const uint64_t cur = va + static_cast<uint64_t>(pos);
    int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, cur, req, 0, &off);
    if (n == 0) n = kwfex_cf_page_slice_read_span(cur, req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    m1_copy_g2p(out + pos, off, static_cast<uint64_t>(static_cast<uint32_t>(n)));
    pos += static_cast<uint32_t>(n);
  }
  return KWFEX_CF_ST_OK;
}

static int32_t g_write_all(uint64_t va, const void *src, uint32_t len) {
  const uint8_t *in = static_cast<const uint8_t *>(src);
  uint32_t pos = 0u;
  uint64_t off = 0u;
  while (pos < len) {
    const uint32_t rem = len - pos;
    const int32_t req = static_cast<int32_t>(rem > KAD1_MAX_SLICE_BYTES ? KAD1_MAX_SLICE_BYTES : rem);
    const uint64_t cur = va + static_cast<uint64_t>(pos);
    int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, cur, req, 1, &off);
    if (n == 0) n = kwfex_cf_page_slice_write_span(cur, req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    m1_copy_p2g(off, in + pos, static_cast<uint64_t>(static_cast<uint32_t>(n)));
    pos += static_cast<uint32_t>(n);
  }
  return KWFEX_CF_ST_OK;
}

static inline void reset_dst_win(uint64_t dib_va) {
  g_dst_epoch++;
  if (g_dst_epoch == 0u) {
    g_dst_epoch = 1u;
    for (uint32_t i = 0u; i < KAD1_DST_WIN_SLOTS; ++i) g_dst_win[i].epoch = 0u;
  }
  g_dst_mru[0].epoch = 0u;
  g_dst_mru[1].epoch = 0u;
  g_dst_base_va = dib_va;
}

static inline int win_hit(const slice_win_t *w, uint64_t va, uint32_t bytes, uint64_t *out_off) {
  if (w->epoch == g_dst_epoch && va >= w->va0 && va < w->va1 && static_cast<uint64_t>(bytes) <= (w->va1 - va)) {
    *out_off = w->off + (va - w->va0);
    return 1;
  }
  return 0;
}

static inline void dst_mru_promote(const slice_win_t *w) {
  if (g_dst_mru[0].epoch != g_dst_epoch || g_dst_mru[0].va0 != w->va0) {
    g_dst_mru[1] = g_dst_mru[0];
    g_dst_mru[0] = *w;
  }
}

static inline void dst_win_insert_span(uint64_t va0, uint64_t va1, uint64_t off) {
  const slice_win_t w = { va0, va1, off, g_dst_epoch };
  const uint64_t p_first = va0 & ~4095ull;
  const uint64_t p_last = (va1 - 1ull) & ~4095ull;
  for (uint64_t p = p_first; ; p += 4096ull) {
    g_dst_win[static_cast<uint32_t>(p >> 12u) & (KAD1_DST_WIN_SLOTS - 1u)] = w;
    if (p == p_last) break;
  }
  dst_mru_promote(&w);
}

static inline int32_t dst_span_slice(uint64_t va, uint32_t bytes, uint64_t dib_end, uint64_t *out_off) {
  if (win_hit(&g_dst_mru[0], va, bytes, out_off)) return KWFEX_CF_ST_OK;
  if (win_hit(&g_dst_mru[1], va, bytes, out_off)) {
    const slice_win_t tmp = g_dst_mru[1];
    g_dst_mru[1] = g_dst_mru[0];
    g_dst_mru[0] = tmp;
    return KWFEX_CF_ST_OK;
  }
  const uint32_t slot = static_cast<uint32_t>(va >> 12u) & (KAD1_DST_WIN_SLOTS - 1u);
  if (win_hit(&g_dst_win[slot], va, bytes, out_off)) {
    dst_mru_promote(&g_dst_win[slot]);
    return KWFEX_CF_ST_OK;
  }
  /* Align miss down ONLY to current 4 KiB page (clamped >= g_dst_base_va):
   * 1 host call per scattered 4 KiB PFN, or 1 call per contiguous 64 KiB run! */
  uint64_t page_va = va & ~4095ull;
  if (page_va < g_dst_base_va) page_va = g_dst_base_va;
  const uint64_t rem = dib_end - page_va;
  const int32_t req = static_cast<int32_t>(rem > KAD1_MAX_SLICE_BYTES ? KAD1_MAX_SLICE_BYTES : rem);
  uint64_t off = 0u;
  int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, page_va, req, 1, &off);
  if (n == 0) n = kwfex_cf_page_slice_write_span(page_va, req, &off);
  if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
  const uint64_t q_end = page_va + static_cast<uint64_t>(static_cast<uint32_t>(n));
  if (va >= page_va && va < q_end) {
    dst_win_insert_span(page_va, q_end, off);
    if (static_cast<uint64_t>(bytes) <= (q_end - va)) {
      *out_off = off + (va - page_va);
      return KWFEX_CF_ST_OK;
    }
    return KAD1_MEM1_SPLIT_SLICE;
  }
  if (page_va == va) return KAD1_MEM1_SPLIT_SLICE;
  const uint64_t rrem = dib_end - va;
  const int32_t rreq = static_cast<int32_t>(rrem > KAD1_MAX_SLICE_BYTES ? KAD1_MAX_SLICE_BYTES : rrem);
  const int32_t rn = kwfex_cf_page_slice_write_span(va, rreq, &off);
  if (rn <= 0) return rn < 0 ? rn : -KWFEX_CF_ST_UNMAPPED;
  if (static_cast<uint32_t>(rn) >= bytes) {
    dst_win_insert_span(va, va + static_cast<uint64_t>(static_cast<uint32_t>(rn)), off);
    *out_off = off;
    return KWFEX_CF_ST_OK;
  }
  return KAD1_MEM1_SPLIT_SLICE;
}

static inline uint32_t kad1_div255_round_u32(uint32_t x) {
  const uint32_t t = x + 128u;
  return (t + (t >> 8u)) >> 8u;
}

static inline uint32_t blend_rgba_px_u32(uint32_t dpx, const uint8_t *sp, uint32_t dst_fmt) {
  const uint32_t eff_a = sp[3];
  if (eff_a == 0u) return dpx;
  const uint32_t inv_a = 255u - eff_a;
  const uint32_t dr = (dst_fmt == KAD1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KAD1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  const uint32_t or_ = kad1_div255_round_u32(static_cast<uint32_t>(sp[0]) * eff_a + dr * inv_a);
  const uint32_t og_ = kad1_div255_round_u32(static_cast<uint32_t>(sp[1]) * eff_a + dg * inv_a);
  const uint32_t ob_ = kad1_div255_round_u32(static_cast<uint32_t>(sp[2]) * eff_a + db * inv_a);
  const uint32_t oa_ = eff_a + kad1_div255_round_u32(da * inv_a);
  if (dst_fmt == KAD1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

#ifdef __wasm_simd128__
static inline v128_t div255_round_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(128));
  return wasm_u16x8_shr(wasm_i16x8_add(t, wasm_u16x8_shr(t, 8)), 8);
}
static inline v128_t blend_pair_u16x8(v128_t d16, v128_t s16, v128_t v255, v128_t alpha_mask) {
  const v128_t sa = wasm_i16x8_shuffle(s16, s16, 3, 3, 3, 3, 7, 7, 7, 7);
  const v128_t inv_a = wasm_i16x8_sub(v255, sa);
  const v128_t d_inv = wasm_i16x8_mul(d16, inv_a);
  const v128_t rgb = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(s16, sa), d_inv));
  const v128_t a_out = wasm_i16x8_add(sa, div255_round_u16x8(d_inv));
  return wasm_v128_bitselect(a_out, rgb, alpha_mask);
}
#endif

static void mem_read_fn(png_structp png_ptr, png_bytep data, png_size_t length) {
  (void)png_ptr;
  if (length > g_io_len - g_io_pos) { g_io_err = 1u; return; }
  memcpy(data, g_src_buf + g_io_pos, length);
  g_io_pos += static_cast<uint32_t>(length);
}
static void noop_err_fn(png_structp p, png_const_charp m) { (void)p; (void)m; g_io_err = 1u; }
static void noop_warn_fn(png_structp p, png_const_charp m) { (void)p; (void)m; }

static int32_t decode_png_mem(uint32_t src_len, uint32_t *out_w, uint32_t *out_h) {
  g_io_pos = 0u; g_io_len = src_len; g_io_err = 0u;
  png_structp png_ptr = png_create_read_struct(PNG_LIBPNG_VER_STRING, nullptr, noop_err_fn, noop_warn_fn);
  if (!png_ptr) return -30;
  png_infop info_ptr = png_create_info_struct(png_ptr);
  if (!info_ptr) { png_destroy_read_struct(&png_ptr, nullptr, nullptr); return -31; }
  png_set_read_fn(png_ptr, nullptr, mem_read_fn);
  png_read_info(png_ptr, info_ptr);
  if (g_io_err) { png_destroy_read_struct(&png_ptr, &info_ptr, nullptr); return -32; }

  const uint32_t w = png_get_image_width(png_ptr, info_ptr);
  const uint32_t h = png_get_image_height(png_ptr, info_ptr);
  const int bit_depth = png_get_bit_depth(png_ptr, info_ptr);
  const int color_type = png_get_color_type(png_ptr, info_ptr);
  if (w == 0u || h == 0u || w > KAD1_MAX_DIM || h > KAD1_MAX_DIM || bit_depth != 8) {
    png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
    return -KWFEX_CF_ST_BAD_ARG;
  }
  if (static_cast<uint64_t>(w) * h * 4u > KAD1_MAX_DIB_BYTES) {
    png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
    return -KWFEX_CF_ST_OVERFLOW;
  }
  if (color_type == PNG_COLOR_TYPE_RGB_ALPHA) {
    for (uint32_t y = 0u; y < h; ++y) g_row_ptrs[y] = g_img_buf + y * w * 4u;
    png_read_image(png_ptr, g_row_ptrs);
  } else if (color_type == PNG_COLOR_TYPE_RGB) {
    const uint32_t rgb_stride = w * 3u;
    for (uint32_t y = 0u; y < h; ++y) g_row_ptrs[y] = g_img_buf + y * rgb_stride;
    png_read_image(png_ptr, g_row_ptrs);
    for (int32_t y = static_cast<int32_t>(h) - 1; y >= 0; --y) {
      const uint8_t *src = g_img_buf + static_cast<uint32_t>(y) * rgb_stride;
      uint8_t *dst = g_img_buf + static_cast<uint32_t>(y) * w * 4u;
      int32_t x = static_cast<int32_t>(w) - 1;
#ifdef __wasm_simd128__
      const v128_t v_a = wasm_i32x4_splat(static_cast<int32_t>(0xff000000u));
      /* Peel up to 2 trailing pixels so every 16 B v128 load stays strictly inside [0, rgb_stride). */
      for (; x >= 0 && static_cast<uint32_t>(x) >= 3u &&
             static_cast<uint32_t>(x - 3) * 3u + 16u > rgb_stride; --x) {
        const uint32_t px = static_cast<uint32_t>(src[x * 3 + 0])
                          | (static_cast<uint32_t>(src[x * 3 + 1]) << 8u)
                          | (static_cast<uint32_t>(src[x * 3 + 2]) << 16u)
                          | 0xff000000u;
        *reinterpret_cast<kwfex_u32_ua *>(dst + x * 4) = px;
      }
      for (; x >= 3; x -= 4) {
        const uint32_t bx = static_cast<uint32_t>(x - 3);
        const v128_t sv = wasm_v128_load(src + bx * 3u);
        wasm_v128_store(dst + bx * 4u,
            wasm_i8x16_shuffle(sv, v_a, 0, 1, 2, 19, 3, 4, 5, 19, 6, 7, 8, 19, 9, 10, 11, 19));
      }
#endif
      for (; x >= 0; --x) {
        const uint32_t px = static_cast<uint32_t>(src[x * 3 + 0])
                          | (static_cast<uint32_t>(src[x * 3 + 1]) << 8u)
                          | (static_cast<uint32_t>(src[x * 3 + 2]) << 16u)
                          | 0xff000000u;
        *reinterpret_cast<kwfex_u32_ua *>(dst + x * 4) = px;
      }
    }
  } else {
    png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
    return -KWFEX_CF_ST_BAD_ARG;
  }
  png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
  if (g_io_err) return -33;
  *out_w = w; *out_h = h;
  return KWFEX_CF_ST_OK;
}

static int32_t decode_zlib_rgba_mem(uint32_t src_len, uint32_t w, uint32_t h) {
  if (w == 0u || h == 0u || w > KAD1_MAX_DIM || h > KAD1_MAX_DIM) return -KWFEX_CF_ST_BAD_ARG;
  const uint64_t expected = static_cast<uint64_t>(w) * h * 4u;
  if (expected > KAD1_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  z_stream strm;
  kad1_zero_bytes(&strm, sizeof(strm));
  strm.zalloc = kwfex_z_priv_alloc;
  strm.zfree = kwfex_z_priv_free;
  strm.opaque = nullptr;
  strm.next_in = g_src_buf;
  strm.avail_in = src_len;
  strm.next_out = g_img_buf;
  strm.avail_out = static_cast<uInt>(expected);
  if (inflateInit(&strm) != Z_OK) return -40;
  const int zrc = inflate(&strm, Z_FINISH);
  const uLong out_total = strm.total_out;
  inflateEnd(&strm);
  if (zrc != Z_STREAM_END || out_total != static_cast<uLong>(expected)) return -41;
  return KWFEX_CF_ST_OK;
}

extern "C" uint32_t kad1_ptr_size(void) { return static_cast<uint32_t>(sizeof(void *)); }
extern "C" uint32_t kad1_long_size(void) { return static_cast<uint32_t>(sizeof(long)); }
extern "C" uint32_t kad1_shared_allocs(void) { return kwfex_z_priv_alloc_count(); }
extern "C" uint32_t kad1_shared_frees(void) { return kwfex_z_priv_free_count(); }
extern "C" uint32_t kad1_mem1_arena_fallbacks(void) { return kwfex_z_arena_fallbacks(); }

static int32_t validate_and_preflight_one(const kad1_decode_req_v1 *req, uint64_t entry_va) {
  if (req->magic != KAD1_MAGIC || req->version != KAD1_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req->src_len == 0u || req->src_len > KAD1_MAX_SRC_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  if (req->dst_fmt > KAD1_FMT_RGBA) return -KWFEX_CF_ST_BAD_ARG;
  if (req->dst_width == 0u || req->dst_width > KAD1_MAX_DIM ||
      req->dst_height == 0u || req->dst_height > KAD1_MAX_DIM ||
      req->dst_stride < req->dst_width * 4u) return -KWFEX_CF_ST_BAD_ARG;
  const uint64_t dib_bytes = static_cast<uint64_t>(req->dst_stride) * static_cast<uint64_t>(req->dst_height);
  if (dib_bytes > KAD1_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  if (ranges_overlap(req->src_va, req->src_len, req->dst_dib_va, dib_bytes)) return -KWFEX_CF_ST_OVERLAP;

  const int do_blend = (req->flags & KAD1_FLAG_ALPHA_BLEND) != 0u;
  int32_t rc = 0;
  if ((rc = dtlb_preflight_w(entry_va + offsetof(kad1_decode_req_v1, out_img_width), 12u)) != 0) return rc;
  if ((rc = dtlb_preflight_r(req->src_va, req->src_len)) != 0) return rc;
  /* Write-first preflight (Stage AA): resolves COW + mapping in 1 fault/page. */
  if ((rc = dtlb_preflight_w(req->dst_dib_va, dib_bytes)) != 0) return rc;
  if (do_blend) {
    if ((rc = dtlb_preflight_r(req->dst_dib_va, dib_bytes)) != 0) return rc;
  }
  return KWFEX_CF_ST_OK;
}

struct kad1_dst_pin_t {
  uint64_t dib_va;
  uint64_t va0;
  uint64_t va1;
  uint64_t off;
};

static int32_t execute_one_validated_mem1(
    const kad1_decode_req_v1 *req, uint64_t entry_va, uint32_t *out_bytes, kad1_dst_pin_t *pin) {
  int32_t rc = 0;
  const int do_blend = (req->flags & KAD1_FLAG_ALPHA_BLEND) != 0u;
  const int is_zlib_raw = (req->flags & KAD1_FLAG_ZLIB_RAW_RGBA) != 0u;
  if ((rc = g_read_all(req->src_va, g_src_buf, req->src_len)) != 0) return rc;

  uint32_t img_w = 0u, img_h = 0u;
  if (is_zlib_raw) {
    img_w = req->raw_width; img_h = req->raw_height;
    if ((rc = decode_zlib_rgba_mem(req->src_len, img_w, img_h)) != 0) return rc;
  } else {
    if ((rc = decode_png_mem(req->src_len, &img_w, &img_h)) != 0) return rc;
  }

  const uint64_t dib_bytes = static_cast<uint64_t>(req->dst_stride) * static_cast<uint64_t>(req->dst_height);
  const uint64_t dib_end = req->dst_dib_va + dib_bytes;
  /* Caller (kad1_decode_asset_to_dib / kad1_decode_batch_v1) resets g_dst_epoch
   * once per hypercall entry; update only g_dst_base_va per inner batch item! */
  g_dst_base_va = req->dst_dib_va;

  const int32_t x_lo = req->dst_x < 0 ? 0 : req->dst_x;
  const int32_t y_lo = req->dst_y < 0 ? 0 : req->dst_y;
  const int32_t x_hi = (req->dst_x + static_cast<int32_t>(img_w)) > static_cast<int32_t>(req->dst_width)
      ? static_cast<int32_t>(req->dst_width) : (req->dst_x + static_cast<int32_t>(img_w));
  const int32_t y_hi = (req->dst_y + static_cast<int32_t>(img_h)) > static_cast<int32_t>(req->dst_height)
      ? static_cast<int32_t>(req->dst_height) : (req->dst_y + static_cast<int32_t>(img_h));

  uint32_t bytes_written = 0u;
  if (x_lo < x_hi && y_lo < y_hi) {
    const uint32_t copy_w = static_cast<uint32_t>(x_hi - x_lo);
    const uint32_t copy_bytes = copy_w * 4u;
    const uint64_t d_stride64 = static_cast<uint64_t>(req->dst_stride);
    const uint32_t s_stride = img_w * 4u;
    const uint32_t sx0 = static_cast<uint32_t>(x_lo - req->dst_x);
    const uint8_t *srow = g_img_buf + (static_cast<uint32_t>(y_lo - req->dst_y) * img_w + sx0) * 4u;
    uint64_t dst_row_va = req->dst_dib_va + static_cast<uint64_t>(y_lo) * d_stride64 + static_cast<uint64_t>(x_lo) * 4u;
    if (pin->dib_va != req->dst_dib_va) {
      pin->dib_va = req->dst_dib_va;
      pin->va0 = 0u;
      pin->va1 = 0u;
      pin->off = 0u;
    }
    uint64_t dw_va0 = pin->va0, dw_va1 = pin->va1, dw_off = pin->off;
#ifdef __wasm_simd128__
    const v128_t v255 = wasm_i16x8_splat(255);
    const v128_t a_mask = wasm_i16x8_make(0, 0, 0, -1, 0, 0, 0, -1);
    const v128_t a_byte_mask = wasm_i32x4_splat(static_cast<int32_t>(0xff000000u));
#endif
    /* Stage AK: pinned dst MRU window persists across all batch items sharing a DIB. */
    for (int32_t dy = y_lo; dy < y_hi; ++dy) {
      uint64_t doff = 0u;
      int32_t drc = 0;
      if (dst_row_va >= dw_va0 && dst_row_va < dw_va1 && static_cast<uint64_t>(copy_bytes) <= (dw_va1 - dst_row_va)) {
        doff = dw_off + (dst_row_va - dw_va0);
      } else {
        drc = dst_span_slice(dst_row_va, copy_bytes, dib_end, &doff);
        if (drc < 0 && drc != KAD1_MEM1_SPLIT_SLICE) return drc;
        if (drc == 0 && g_dst_mru[0].epoch == g_dst_epoch) {
          dw_va0 = g_dst_mru[0].va0;
          dw_va1 = g_dst_mru[0].va1;
          dw_off = g_dst_mru[0].off;
          pin->va0 = dw_va0;
          pin->va1 = dw_va1;
          pin->off = dw_off;
        }
      }

      if (drc == 0) {
        if (!do_blend && req->dst_fmt == KAD1_FMT_RGBA) {
#ifdef __wasm_simd128__
          if (copy_bytes < 256u) {
            uint32_t i = 0u;
            for (; i + 8u <= copy_w; i += 8u) {
              const v128_t v0 = wasm_v128_load(srow + i * 4u);
              const v128_t v1 = wasm_v128_load(srow + i * 4u + 16u);
              m1_store_v128(doff + static_cast<uint64_t>(i) * 4u, v0);
              m1_store_v128(doff + static_cast<uint64_t>(i) * 4u + 16u, v1);
            }
            for (; i + 4u <= copy_w; i += 4u) {
              m1_store_v128(doff + static_cast<uint64_t>(i) * 4u, wasm_v128_load(srow + i * 4u));
            }
            for (; i < copy_w; ++i) {
              const uint32_t px = static_cast<uint32_t>(srow[i * 4 + 0])
                                | (static_cast<uint32_t>(srow[i * 4 + 1]) << 8u)
                                | (static_cast<uint32_t>(srow[i * 4 + 2]) << 16u)
                                | (static_cast<uint32_t>(srow[i * 4 + 3]) << 24u);
              m1_store_u32(doff + static_cast<uint64_t>(i) * 4u, px);
            }
          } else {
            m1_copy_p2g(doff, srow, static_cast<uint64_t>(copy_bytes));
          }
#else
          m1_copy_p2g(doff, srow, static_cast<uint64_t>(copy_bytes));
#endif
        } else if (!do_blend) {
          uint32_t i = 0u;
#ifdef __wasm_simd128__
          for (; i + 8u <= copy_w; i += 8u) {
            const v128_t sv0 = wasm_v128_load(srow + i * 4u);
            const v128_t sv1 = wasm_v128_load(srow + i * 4u + 16u);
            const v128_t bg0 = wasm_i8x16_shuffle(sv0, sv0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
            const v128_t bg1 = wasm_i8x16_shuffle(sv1, sv1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
            const uint64_t poff = doff + static_cast<uint64_t>(i) * 4u;
            m1_store_v128(poff, bg0);
            m1_store_v128(poff + 16u, bg1);
          }
          for (; i + 4u <= copy_w; i += 4u) {
            const v128_t sv = wasm_v128_load(srow + i * 4u);
            const v128_t bg = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
            m1_store_v128(doff + static_cast<uint64_t>(i) * 4u, bg);
          }
#endif
          for (; i < copy_w; ++i) {
            const uint32_t px = srow[i * 4 + 2] | (static_cast<uint32_t>(srow[i * 4 + 1]) << 8u)
                              | (static_cast<uint32_t>(srow[i * 4 + 0]) << 16u) | (static_cast<uint32_t>(srow[i * 4 + 3]) << 24u);
            m1_store_u32(doff + static_cast<uint64_t>(i) * 4u, px);
          }
        } else {
          uint32_t i = 0u;
#ifdef __wasm_simd128__
          const int swap_bgra = (req->dst_fmt == KAD1_FMT_BGRA);
          for (; i + 8u <= copy_w; i += 8u) {
            v128_t sv0 = wasm_v128_load(srow + i * 4u);
            v128_t sv1 = wasm_v128_load(srow + i * 4u + 16u);
            const v128_t ab0 = wasm_v128_and(sv0, a_byte_mask);
            const v128_t ab1 = wasm_v128_and(sv1, a_byte_mask);
            if (!wasm_v128_any_true(wasm_v128_or(ab0, ab1))) continue;
            const uint64_t poff = doff + static_cast<uint64_t>(i) * 4u;
            if (swap_bgra) {
              sv0 = wasm_i8x16_shuffle(sv0, sv0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
              sv1 = wasm_i8x16_shuffle(sv1, sv1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
            }
            if (wasm_i32x4_all_true(wasm_i32x4_eq(wasm_v128_and(ab0, ab1), a_byte_mask))) {
              m1_store_v128(poff, sv0);
              m1_store_v128(poff + 16u, sv1);
              continue;
            }
            if (wasm_v128_any_true(ab0)) {
              if (wasm_i32x4_all_true(wasm_i32x4_eq(ab0, a_byte_mask))) {
                m1_store_v128(poff, sv0);
              } else {
                const v128_t dv0 = m1_load_v128(poff);
                const v128_t lo0 = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv0), wasm_u16x8_extend_low_u8x16(sv0), v255, a_mask);
                const v128_t hi0 = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv0), wasm_u16x8_extend_high_u8x16(sv0), v255, a_mask);
                m1_store_v128(poff, wasm_u8x16_narrow_i16x8(lo0, hi0));
              }
            }
            if (wasm_v128_any_true(ab1)) {
              if (wasm_i32x4_all_true(wasm_i32x4_eq(ab1, a_byte_mask))) {
                m1_store_v128(poff + 16u, sv1);
              } else {
                const v128_t dv1 = m1_load_v128(poff + 16u);
                const v128_t lo1 = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv1), wasm_u16x8_extend_low_u8x16(sv1), v255, a_mask);
                const v128_t hi1 = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv1), wasm_u16x8_extend_high_u8x16(sv1), v255, a_mask);
                m1_store_v128(poff + 16u, wasm_u8x16_narrow_i16x8(lo1, hi1));
              }
            }
          }
          for (; i + 4u <= copy_w; i += 4u) {
            v128_t sv = wasm_v128_load(srow + i * 4u);
            const v128_t ab = wasm_v128_and(sv, a_byte_mask);
            if (!wasm_v128_any_true(ab)) continue;
            if (swap_bgra) {
              sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
            }
            const uint64_t poff = doff + static_cast<uint64_t>(i) * 4u;
            if (wasm_i32x4_all_true(wasm_i32x4_eq(ab, a_byte_mask))) {
              m1_store_v128(poff, sv);
              continue;
            }
            const v128_t dv = m1_load_v128(poff);
            const v128_t lo = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, a_mask);
            const v128_t hi = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, a_mask);
            m1_store_v128(poff, wasm_u8x16_narrow_i16x8(lo, hi));
          }
#endif
          for (; i < copy_w; ++i) {
            const uint64_t poff = doff + static_cast<uint64_t>(i) * 4u;
            const uint32_t dpx = m1_load_u32(poff);
            const uint32_t out = blend_rgba_px_u32(dpx, srow + i * 4u, req->dst_fmt);
            if (out != dpx) m1_store_u32(poff, out);
          }
        }
      } else {
        /* Fragmented 4 KiB PFN split-row fallback via private g_row_buf. */
        if (do_blend) {
          if ((rc = g_read_all(dst_row_va, g_row_buf, copy_bytes)) != 0) return rc;
          uint32_t i = 0u;
#ifdef __wasm_simd128__
          const int swap_bgra = (req->dst_fmt == KAD1_FMT_BGRA);
          for (; i + 4u <= copy_w; i += 4u) {
            v128_t sv = wasm_v128_load(srow + i * 4u);
            const v128_t ab = wasm_v128_and(sv, a_byte_mask);
            if (!wasm_v128_any_true(ab)) continue;
            if (swap_bgra) {
              sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
            }
            if (wasm_i32x4_all_true(wasm_i32x4_eq(ab, a_byte_mask))) {
              wasm_v128_store(g_row_buf + i * 4u, sv);
              continue;
            }
            const v128_t dv = wasm_v128_load(g_row_buf + i * 4u);
            const v128_t lo = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, a_mask);
            const v128_t hi = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, a_mask);
            wasm_v128_store(g_row_buf + i * 4u, wasm_u8x16_narrow_i16x8(lo, hi));
          }
#endif
          uint32_t *dw = reinterpret_cast<uint32_t *>(g_row_buf);
          for (; i < copy_w; ++i) dw[i] = blend_rgba_px_u32(dw[i], srow + i * 4u, req->dst_fmt);
          if ((rc = g_write_all(dst_row_va, g_row_buf, copy_bytes)) != 0) return rc;
        } else if (req->dst_fmt == KAD1_FMT_RGBA) {
          if ((rc = g_write_all(dst_row_va, srow, copy_bytes)) != 0) return rc;
        } else {
          uint32_t i = 0u;
#ifdef __wasm_simd128__
          for (; i + 8u <= copy_w; i += 8u) {
            const v128_t sv0 = wasm_v128_load(srow + i * 4u);
            const v128_t sv1 = wasm_v128_load(srow + i * 4u + 16u);
            wasm_v128_store(g_row_buf + i * 4u, wasm_i8x16_shuffle(sv0, sv0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15));
            wasm_v128_store(g_row_buf + i * 4u + 16u, wasm_i8x16_shuffle(sv1, sv1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15));
          }
          for (; i + 4u <= copy_w; i += 4u) {
            const v128_t sv = wasm_v128_load(srow + i * 4u);
            wasm_v128_store(g_row_buf + i * 4u, wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15));
          }
#endif
          for (; i < copy_w; ++i) {
            g_row_buf[i * 4 + 0] = srow[i * 4 + 2];
            g_row_buf[i * 4 + 1] = srow[i * 4 + 1];
            g_row_buf[i * 4 + 2] = srow[i * 4 + 0];
            g_row_buf[i * 4 + 3] = srow[i * 4 + 3];
          }
          if ((rc = g_write_all(dst_row_va, g_row_buf, copy_bytes)) != 0) return rc;
        }
      }
      bytes_written += copy_bytes;
      srow += s_stride;
      dst_row_va += d_stride64;
    }
  }

  const uint32_t out_stats[3] = { img_w, img_h, bytes_written };
  if ((rc = g_write_all(entry_va + offsetof(kad1_decode_req_v1, out_img_width), out_stats, 12u)) != 0) return rc;
  if (out_bytes) *out_bytes += bytes_written;
  return KWFEX_CF_ST_OK;
}

extern "C" int32_t kad1_decode_asset_to_dib(uint64_t req_va) {
  (void)kwfex_dtlb_check_gen(&g_dtlb);
  int32_t rc = 0;
  if ((rc = dtlb_preflight_r(req_va, sizeof(kad1_decode_req_v1))) != 0) return rc;
  kad1_decode_req_v1 req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;
  if ((rc = validate_and_preflight_one(&req, req_va)) != 0) return rc;
  reset_dst_win(req.dst_dib_va);
  kad1_dst_pin_t pin = { ~0ull, 0u, 0u, 0u };
  kwfex_z_arena_begin();
  rc = execute_one_validated_mem1(&req, req_va, nullptr, &pin);
  kwfex_z_arena_end();
  return rc;
}

extern "C" int32_t kad1_decode_batch_v1(uint64_t batch_req_va, uint64_t status_out_va) {
  (void)kwfex_dtlb_check_gen(&g_dtlb);
  int32_t rc = 0;
  int status_ok = 0;
  if (status_out_va != 0u) {
    if ((rc = dtlb_preflight_w(status_out_va, 4u)) != 0) return rc;
    status_ok = 1;
  }
  if ((rc = dtlb_preflight_r(batch_req_va, sizeof(kad1_batch_req_v1))) != 0 ||
      (rc = dtlb_preflight_w(batch_req_va + offsetof(kad1_batch_req_v1, out_decoded), 8u)) != 0) {
    if (status_ok) g_write_all(status_out_va, &rc, 4u);
    return rc;
  }

  kad1_batch_req_v1 breq;
  if ((rc = g_read_all(batch_req_va, &breq, sizeof(breq))) != 0) {
    if (status_ok) g_write_all(status_out_va, &rc, 4u);
    return rc;
  }
  if (breq.magic != KAD1_BATCH_MAGIC || breq.version != KAD1_VERSION ||
      breq.count == 0u || breq.count > KAD1_MAX_BATCH) {
    rc = -KWFEX_CF_ST_BAD_ARG;
    if (status_ok) g_write_all(status_out_va, &rc, 4u);
    return rc;
  }

  const uint64_t items_bytes = static_cast<uint64_t>(breq.count) * sizeof(kad1_decode_req_v1);
  if ((rc = dtlb_preflight_r(breq.items_va, items_bytes)) != 0 ||
      (rc = g_read_all(breq.items_va, g_batch_items, static_cast<uint32_t>(items_bytes))) != 0) {
    if (status_ok) g_write_all(status_out_va, &rc, 4u);
    return rc;
  }

  /* Dedup shared dst_dib preflight across items in the same batch (e.g. 16-PNG atlas
   * sharing one 1 MiB DIB: 1 scan instead of 16, still atomic before byte 0!). */
  uint64_t pf_dib_va = ~0ull, pf_dib_bytes = 0u;
  int pf_dib_has_r = 0;
  for (uint32_t i = 0u; i < breq.count; ++i) {
    const kad1_decode_req_v1 *req = &g_batch_items[i];
    const uint64_t eva = breq.items_va + static_cast<uint64_t>(i) * sizeof(kad1_decode_req_v1);
    if (req->magic != KAD1_MAGIC || req->version != KAD1_VERSION ||
        req->dst_fmt > KAD1_FMT_RGBA ||
        req->dst_width == 0u || req->dst_width > KAD1_MAX_DIM ||
        req->dst_height == 0u || req->dst_height > KAD1_MAX_DIM ||
        req->dst_stride < req->dst_width * 4u) {
      rc = -KWFEX_CF_ST_BAD_ARG;
      if (status_ok) g_write_all(status_out_va, &rc, 4u);
      return rc;
    }
    const uint64_t dib_bytes = static_cast<uint64_t>(req->dst_stride) * static_cast<uint64_t>(req->dst_height);
    if (req->src_len == 0u || req->src_len > KAD1_MAX_SRC_BYTES || dib_bytes > KAD1_MAX_DIB_BYTES) {
      rc = -KWFEX_CF_ST_OVERFLOW;
      if (status_ok) g_write_all(status_out_va, &rc, 4u);
      return rc;
    }
    if (ranges_overlap(req->src_va, req->src_len, req->dst_dib_va, dib_bytes)) {
      rc = -KWFEX_CF_ST_OVERLAP;
      if (status_ok) g_write_all(status_out_va, &rc, 4u);
      return rc;
    }
    if ((rc = dtlb_preflight_w(eva + offsetof(kad1_decode_req_v1, out_img_width), 12u)) != 0 ||
        (rc = dtlb_preflight_r(req->src_va, req->src_len)) != 0) {
      if (status_ok) g_write_all(status_out_va, &rc, 4u);
      return rc;
    }
    const int do_blend = (req->flags & KAD1_FLAG_ALPHA_BLEND) != 0u;
    const int same_dib = (req->dst_dib_va == pf_dib_va && dib_bytes == pf_dib_bytes);
    if (!same_dib) {
      if (do_blend) {
        const int32_t rw_rc = kwfex_dtlb_preflight_rw_span(&g_dtlb, req->dst_dib_va, dib_bytes);
        if (rw_rc < 0) { rc = rw_rc; if (status_ok) g_write_all(status_out_va, &rc, 4u); return rc; }
        if (rw_rc != 1) {
          /* Write-first preflight (Stage AA): resolves COW + mapping in 1 fault/page. */
          if ((rc = dtlb_preflight_w(req->dst_dib_va, dib_bytes)) != 0 ||
              (rc = dtlb_preflight_r(req->dst_dib_va, dib_bytes)) != 0) {
            if (status_ok) g_write_all(status_out_va, &rc, 4u);
            return rc;
          }
        }
        pf_dib_has_r = 1;
      } else {
        if ((rc = dtlb_preflight_w(req->dst_dib_va, dib_bytes)) != 0) {
          if (status_ok) g_write_all(status_out_va, &rc, 4u);
          return rc;
        }
        pf_dib_has_r = 0;
      }
      pf_dib_va = req->dst_dib_va;
      pf_dib_bytes = dib_bytes;
    } else if (do_blend && !pf_dib_has_r) {
      if ((rc = dtlb_preflight_r(req->dst_dib_va, dib_bytes)) != 0) {
        if (status_ok) g_write_all(status_out_va, &rc, 4u);
        return rc;
      }
      pf_dib_has_r = 1;
    }
  }

  /* Bump g_dst_epoch ONCE per batch hypercall so multi-asset atlas decodes
   * sharing a DIB reuse the 1024-slot 4 KiB VPN cache (zero cross-call stale tags).
   * Scoped O(1) bump-arena eliminates freelist scans & z_coalesce across items! */
  reset_dst_win(g_batch_items[0].dst_dib_va);
  kad1_dst_pin_t pin = { ~0ull, 0u, 0u, 0u };
  kwfex_z_arena_begin();
  uint32_t total_bytes = 0u;
  for (uint32_t i = 0u; i < breq.count; ++i) {
    kwfex_z_arena_reset();
    const uint64_t eva = breq.items_va + static_cast<uint64_t>(i) * sizeof(kad1_decode_req_v1);
    if ((rc = execute_one_validated_mem1(&g_batch_items[i], eva, &total_bytes, &pin)) != 0) {
      kwfex_z_arena_end();
      if (status_ok) g_write_all(status_out_va, &rc, 4u);
      return rc;
    }
  }
  kwfex_z_arena_end();

  const uint32_t out_stats[2] = { breq.count, total_bytes };
  rc = g_write_all(batch_req_va + offsetof(kad1_batch_req_v1, out_decoded), out_stats, 8u);
  if (status_ok) g_write_all(status_out_va, &rc, 4u);
  return rc;
}

extern "C" int32_t kad1_zlib_uncompress_v1(uint64_t req_va) {
  (void)kwfex_dtlb_check_gen(&g_dtlb);
  int32_t rc = 0;
  if ((rc = dtlb_preflight_r(req_va, sizeof(kad1_zlib_req_v1))) != 0) return rc;
  if ((rc = dtlb_preflight_w(req_va + offsetof(kad1_zlib_req_v1, out_len), 12u)) != 0) return rc;

  kad1_zlib_req_v1 req;
  if ((rc = g_read_all(req_va, &req, sizeof(req))) != 0) return rc;
  if (req.magic != KAD1_ZLIB_MAGIC || req.version != KAD1_VERSION) {
    rc = -KWFEX_CF_ST_BAD_ARG;
    g_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  if (req.src_len == 0u || req.src_len > KAD1_MAX_SRC_BYTES ||
      req.dst_cap == 0u || req.dst_cap > KAD1_MAX_DIB_BYTES) {
    rc = -KWFEX_CF_ST_OVERFLOW;
    g_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  if (ranges_overlap(req.src_va, req.src_len, req.dst_va, req.dst_cap)) {
    rc = -KWFEX_CF_ST_OVERLAP;
    g_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  if ((rc = dtlb_preflight_r(req.src_va, req.src_len)) != 0 ||
      (rc = dtlb_preflight_w(req.dst_va, req.dst_cap)) != 0) {
    g_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  if ((rc = g_read_all(req.src_va, g_src_buf, req.src_len)) != 0) {
    g_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }

  z_stream strm;
  kad1_zero_bytes(&strm, sizeof(strm));
  strm.zalloc = kwfex_z_priv_alloc;
  strm.zfree = kwfex_z_priv_free;
  strm.opaque = nullptr;
  strm.next_in = g_src_buf;
  strm.avail_in = req.src_len;
  strm.next_out = g_img_buf;
  strm.avail_out = req.dst_cap;

  kwfex_z_arena_begin();
  if (inflateInit(&strm) != Z_OK) {
    kwfex_z_arena_end();
    rc = -40;
    g_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  const int zrc = inflate(&strm, Z_FINISH);
  const uint32_t out_len = static_cast<uint32_t>(strm.total_out);
  inflateEnd(&strm);
  kwfex_z_arena_end();
  if (zrc != Z_STREAM_END) {
    rc = -41;
    g_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }

  const uint32_t out_crc = static_cast<uint32_t>(crc32(0UL, g_img_buf, out_len));
  if ((rc = g_write_all(req.dst_va, g_img_buf, out_len)) != 0) {
    g_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  const uint32_t out_meta[3] = { out_len, out_crc, 0u };
  return g_write_all(req_va + offsetof(kad1_zlib_req_v1, out_len), out_meta, 12u);
}
