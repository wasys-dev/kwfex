/* SPDX-License-Identifier: MIT */
/*
 * Browser-capable, synchronous, resident freestanding wasm32 host wrapping:
 *   - VERBATIM FEX thunkgen-generated thunkgen_host_libz_kwfex.inl (#102 @ 19cb423a)
 *   - Real upstream zlib 1.3.1 (-DZ_SOLO, zlib license)
 *   - Frozen #96 @ 68c381da-compatible 64-byte result header + FIPS 180-4 SHA-256
 *
 * ZERO imports (no WASI, no filesystem, no Node APIs, no dynamic memory.grow!).
 * Keeps full x86 LP64 uint64_t lengths & VAs on the wire and validates strictly
 * BEFORE narrowing to wasm32 scratch offsets/sizes.
 */
#include <stddef.h>
#include <stdint.h>

#include "zlib.h"

#include "fex_host_wasm_shim.h"

/* Exact frozen #96 / #102 contract constants. */
#define KWFEX_FT_OP_ZLIB_UNCOMPRESS       UINT32_C(3)
#define KWFEX_FT_OK                       UINT32_C(0)
#define KWFEX_FT_ERR_GUEST_FAULT          UINT32_C(1)
#define KWFEX_FT_ERR_INVALID_ARG          UINT32_C(2)
#define KWFEX_FT_ERR_FALLBACK_UNSUPPORTED UINT32_C(3)
#define KWFEX_FT_OUT_MAGIC                UINT32_C(0x5446574b)

#define KWFEX_ZW_SRC_CAP                  UINT32_C(262144)  /* 256 KiB */
#define KWFEX_ZW_DST_CAP                  UINT32_C(1048576) /* 1 MiB */

extern "C" {
void kwfex_zw_heap_reset(void);
uint32_t kwfex_zw_heap_peak(void);
void *zcalloc(void *opaque, unsigned items, unsigned size);
void zcfree(void *opaque, void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
}

/* Equivalent to zlib uncompr.c with explicit zcalloc/zcfree (required under -DZ_SOLO). */
static int kwfex_zw_uncompress(
    Bytef *dest,
    uLongf *destLen,
    const Bytef *source,
    uLong sourceLen) {
  z_stream stream;
  memset(&stream, 0, sizeof(stream));
  const uLong max = static_cast<uLong>(-1);
  uLong len = *destLen;
  uLong left = len;
  if (left == 0u) {
    left = 1u;
  }
  stream.next_in = const_cast<Bytef *>(source);
  stream.avail_in = 0u;
  stream.zalloc = zcalloc;
  stream.zfree = zcfree;
  stream.opaque = nullptr;

  int err = inflateInit(&stream);
  if (err != Z_OK) return err;

  uint8_t dummy = 0u;
  stream.next_out = dest;
  stream.avail_out = 0u;

  do {
    if (stream.avail_out == 0u) {
      stream.avail_out = left > static_cast<uLong>(max) ? static_cast<uInt>(max) : static_cast<uInt>(left);
      left -= stream.avail_out;
      if (*destLen == 0u) {
        stream.next_out = &dummy;
      }
    }
    if (stream.avail_in == 0u) {
      stream.avail_in = sourceLen > static_cast<uLong>(max) ? static_cast<uInt>(max) : static_cast<uInt>(sourceLen);
      sourceLen -= stream.avail_in;
    }
    err = inflate(&stream, Z_NO_FLUSH);
  } while (err == Z_OK);

  if (*destLen != 0u) {
    *destLen = stream.total_out;
  } else if (err == Z_OK || err == Z_STREAM_END) {
    *destLen = stream.total_out;
  }
  inflateEnd(&stream);

  if (err == Z_STREAM_END) return Z_OK;
  if (err == Z_NEED_DICT) return Z_DATA_ERROR;
  if (err == Z_BUF_ERROR && left + stream.avail_out > 0u) return Z_DATA_ERROR;
  return err;
}

/* Resident scratch & result buffers in linear memory 0 (zero per-call malloc). */
static _Alignas(16) uint8_t g_src_buf[KWFEX_ZW_SRC_CAP];
static _Alignas(16) uint8_t g_dst_buf[KWFEX_ZW_DST_CAP];
static _Alignas(16) uint8_t g_result[64];
static _Alignas(16) uint8_t g_thunk_id_in[32];

/* Per-call synchronous state inside Wasm (cleared before/after every dispatch). */
static uint64_t g_cur_dest_cap = 0u;
static int32_t  g_cur_zlib_rc = -97;
static uint32_t g_cur_transport_rc = KWFEX_FT_ERR_INVALID_ARG;
static uint64_t g_cur_out_len = 0u;

static void wr_u32_le(uint8_t *p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xffu);
  p[1] = static_cast<uint8_t>((v >> 8u) & 0xffu);
  p[2] = static_cast<uint8_t>((v >> 16u) & 0xffu);
  p[3] = static_cast<uint8_t>((v >> 24u) & 0xffu);
}

static void wr_u64_le(uint8_t *p, uint64_t v) {
  for (unsigned i = 0u; i < 8u; ++i) {
    p[i] = static_cast<uint8_t>((v >> (i * 8u)) & 0xffu);
  }
}

static uint32_t zw_rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32u - n));
}

static void zw_sha256(const uint8_t *data, uint32_t len, uint8_t out[32]) {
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
  const uint64_t bit_len = static_cast<uint64_t>(len) * UINT64_C(8);
  uint32_t pos = 0u;
  uint8_t blk[64];
  int done = 0;
  while (!done) {
    uint32_t take = 0u;
    if (pos < len) {
      take = len - pos;
      if (take > 64u) take = 64u;
      memcpy(blk, data + pos, take);
      pos += take;
    }
    if (take < 64u) {
      memset(blk + take, 0, 64u - take);
      blk[take] = 0x80u;
      if (take <= 55u) {
        for (unsigned i = 0u; i < 8u; ++i) {
          blk[63u - i] = static_cast<uint8_t>((bit_len >> (i * 8u)) & 0xffu);
        }
        done = 1;
      } else {
        done = 2;
      }
    }
    for (int ex = 0; ex < (done == 2 ? 2 : 1); ++ex) {
      if (ex == 1) {
        memset(blk, 0, 56u);
        for (unsigned i = 0u; i < 8u; ++i) {
          blk[63u - i] = static_cast<uint8_t>((bit_len >> (i * 8u)) & 0xffu);
        }
        done = 1;
      }
      uint32_t w[64];
      for (unsigned i = 0u; i < 16u; ++i) {
        const uint8_t *p = blk + i * 4u;
        w[i] = (static_cast<uint32_t>(p[0]) << 24u) |
               (static_cast<uint32_t>(p[1]) << 16u) |
               (static_cast<uint32_t>(p[2]) << 8u) |
               static_cast<uint32_t>(p[3]);
      }
      for (unsigned i = 16u; i < 64u; ++i) {
        const uint32_t s0 = zw_rotr32(w[i - 15u], 7u) ^ zw_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        const uint32_t s1 = zw_rotr32(w[i - 2u], 17u) ^ zw_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
      }
      uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
      uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
      for (unsigned i = 0u; i < 64u; ++i) {
        const uint32_t S1 = zw_rotr32(e, 6u) ^ zw_rotr32(e, 11u) ^ zw_rotr32(e, 25u);
        const uint32_t t1 = hh + S1 + ((e & f) ^ ((~e) & g)) + K[i] + w[i];
        const uint32_t S0 = zw_rotr32(a, 2u) ^ zw_rotr32(a, 13u) ^ zw_rotr32(a, 22u);
        const uint32_t t2 = S0 + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d;
      h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
  }
  for (unsigned i = 0u; i < 8u; ++i) {
    out[i * 4u + 0u] = static_cast<uint8_t>((h[i] >> 24u) & 0xffu);
    out[i * 4u + 1u] = static_cast<uint8_t>((h[i] >> 16u) & 0xffu);
    out[i * 4u + 2u] = static_cast<uint8_t>((h[i] >> 8u) & 0xffu);
    out[i * 4u + 3u] = static_cast<uint8_t>(h[i] & 0xffu);
  }
}

static bool va_overflows(uint64_t va, uint64_t len) {
  return (len > 0u) && (len > UINT64_MAX - va);
}

/* Real unmodified FEX thunkgen-generated host unpacker from #102 @ 19cb423a! */
#include "thunkgen_host_libz_kwfex.inl"

extern "C" {
static auto fexfn_impl_libz_kwfex_uncompress(
    guest_layout<uint8_t *> a_0,
    guest_layout<uint64_t *> a_1,
    guest_layout<const uint8_t *> a_2,
    uint64_t a_3) -> int {
  const uint64_t dest_va = a_0.data;
  const uint64_t dest_len_va = a_1.data;
  const uint64_t source_va = a_2.data;
  const uint64_t source_len = a_3;
  const uint64_t dest_cap = g_cur_dest_cap;

  memset(g_result, 0, sizeof(g_result));
  g_cur_out_len = 0u;
  g_cur_transport_rc = KWFEX_FT_ERR_INVALID_ARG;

  /* 64-bit bounds checks strictly BEFORE narrowing to wasm32 uLong/uLongf/uint32_t! */
  if (source_len > static_cast<uint64_t>(UINT32_MAX) ||
      source_len > static_cast<uint64_t>(KWFEX_ZW_SRC_CAP) ||
      dest_cap > static_cast<uint64_t>(UINT32_MAX) ||
      dest_cap > static_cast<uint64_t>(KWFEX_ZW_DST_CAP)) {
    g_cur_transport_rc = KWFEX_FT_ERR_FALLBACK_UNSUPPORTED;
    return -98;
  }
  if (dest_len_va == 0u || va_overflows(dest_len_va, 8u) ||
      (source_len > 0u && (source_va == 0u || va_overflows(source_va, source_len))) ||
      (dest_cap > 0u && (dest_va == 0u || va_overflows(dest_va, dest_cap)))) {
    g_cur_transport_rc = KWFEX_FT_ERR_GUEST_FAULT;
    return -97;
  }

  const uint32_t src_len32 = static_cast<uint32_t>(source_len);
  const uint32_t dst_cap32 = static_cast<uint32_t>(dest_cap);

  kwfex_zw_heap_reset();
  uLongf out_len = static_cast<uLongf>(dst_cap32);
  const int zrc = kwfex_zw_uncompress(
      g_dst_buf,
      &out_len,
      g_src_buf,
      static_cast<uLong>(src_len32));
  kwfex_zw_heap_reset(); /* zero stale inflate state immediately after call */

  uint8_t digest[32];
  memset(digest, 0, sizeof(digest));
  uint64_t written = 0u;
  if (zrc == Z_OK) {
    if (static_cast<uint64_t>(out_len) > dest_cap) {
      g_cur_transport_rc = KWFEX_FT_ERR_INVALID_ARG;
      return -97;
    }
    written = static_cast<uint64_t>(out_len);
    zw_sha256(g_dst_buf, static_cast<uint32_t>(written), digest);
    g_cur_out_len = written;
  }

  /* Seal exact #96-compatible 64-byte result header. */
  wr_u32_le(g_result + 4u, 0u);
  wr_u32_le(g_result + 8u, KWFEX_FT_OUT_MAGIC);
  wr_u32_le(g_result + 12u, KWFEX_FT_OP_ZLIB_UNCOMPRESS);
  wr_u32_le(g_result + 16u, static_cast<uint32_t>(zrc));
  wr_u32_le(g_result + 20u, KWFEX_FT_OK);
  wr_u64_le(g_result + 24u, written);
  memcpy(g_result + 32u, digest, 32u);
  wr_u32_le(g_result + 0u, 1u);

  g_cur_zlib_rc = zrc;
  g_cur_transport_rc = KWFEX_FT_OK;
  return zrc;
}

/* ---- Minimal Exported Resident-Instance API ---- */
__attribute__((visibility("default")))
uint8_t *kwfex_zw_src_ptr(void) { return g_src_buf; }

__attribute__((visibility("default")))
uint32_t kwfex_zw_src_cap(void) { return KWFEX_ZW_SRC_CAP; }

__attribute__((visibility("default")))
uint8_t *kwfex_zw_dst_ptr(void) { return g_dst_buf; }

__attribute__((visibility("default")))
uint32_t kwfex_zw_dst_cap(void) { return KWFEX_ZW_DST_CAP; }

__attribute__((visibility("default")))
uint8_t *kwfex_zw_result_ptr(void) { return g_result; }

__attribute__((visibility("default")))
uint8_t *kwfex_zw_thunk_id_ptr(void) { return exports[0].sha256; }

__attribute__((visibility("default")))
uint8_t *kwfex_zw_thunk_id_in_ptr(void) { return g_thunk_id_in; }

__attribute__((visibility("default")))
int32_t kwfex_zw_last_zlib_rc(void) { return g_cur_zlib_rc; }

__attribute__((visibility("default")))
uint64_t kwfex_zw_last_out_len(void) { return g_cur_out_len; }

__attribute__((visibility("default")))
uint32_t kwfex_zw_heap_peak_bytes(void) { return kwfex_zw_heap_peak(); }

__attribute__((visibility("default")))
void kwfex_zw_reset(void) {
  kwfex_zw_heap_reset();
  memset(g_result, 0, sizeof(g_result));
  memset(g_thunk_id_in, 0, sizeof(g_thunk_id_in));
  g_cur_dest_cap = 0u;
  g_cur_zlib_rc = -97;
  g_cur_transport_rc = KWFEX_FT_ERR_INVALID_ARG;
  g_cur_out_len = 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_zw_dispatch(
    uint64_t dest_va,
    uint64_t dest_len_va,
    uint64_t source_va,
    uint64_t source_len,
    uint64_t dest_cap) {
  memset(g_result, 0, sizeof(g_result));
  g_cur_zlib_rc = -97;
  g_cur_out_len = 0u;
  g_cur_transport_rc = KWFEX_FT_ERR_INVALID_ARG;

  /* Verify caller's 32-byte thunk ID matches FEX thunkgen's exact SHA-256 ID! */
  uint8_t diff = 0u;
  for (unsigned i = 0u; i < 32u; ++i) {
    diff |= static_cast<uint8_t>(g_thunk_id_in[i] ^ exports[0].sha256[i]);
  }
  if (diff != 0u) {
    return KWFEX_FT_ERR_INVALID_ARG;
  }

  /* Dispatch through exact FEX thunkgen-generated unpacker signature (LP64 widths!). */
  fexfn_packed_args_libz_kwfex_uncompress packed{};
  packed.a_0.data = dest_va;
  packed.a_1.data = dest_len_va;
  packed.a_2.data = source_va;
  packed.a_3.data = source_len;
  packed.rv.data = -97;

  g_cur_dest_cap = dest_cap;
  auto unpack_fn = reinterpret_cast<void (*)(fexfn_packed_args_libz_kwfex_uncompress *)>(exports[0].fn);
  unpack_fn(&packed);
  g_cur_dest_cap = 0u;
  g_cur_zlib_rc = packed.rv.data;
  return g_cur_transport_rc;
}

} /* extern "C" */
