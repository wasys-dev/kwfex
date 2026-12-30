/* SPDX-License-Identifier: MIT */
/*
 * Handwritten MIT host implementation around VERBATIM FEX thunkgen-generated
 * thunkgen_host_libz_kwfex.inl.
 *
 * Strictly validates all GuestVA pointers through kwfex_gva_ops_t (Mixed MM),
 * executes real upstream libz uncompress() into bounded host staging buffers,
 * commits outputs atomically (zero partial writes on fault/error), and seals
 * the #96 @ 68c381da-compatible 64-byte kwfex_ft_zlib_result_v1 header + SHA-256.
 */
#include <cstring>
#include <vector>

#include <zlib.h>

#include "fex_host_transport_shim.h"
#include "libz_kwfex_api.h"
#include "kwfex_zlib_contract.h"

/* Pure MIT FIPS 180-4 SHA-256 for result integrity digest. */
static uint32_t host_rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32u - n));
}

static void host_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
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
  size_t pos = 0u;
  uint8_t blk[64];
  int done = 0;
  while (!done) {
    size_t take = 0u;
    if (pos < len) {
      take = len - pos;
      if (take > 64u) take = 64u;
      std::memcpy(blk, data + pos, take);
      pos += take;
    }
    if (take < 64u) {
      std::memset(blk + take, 0, 64u - take);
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
        std::memset(blk, 0, 56u);
        for (unsigned i = 0u; i < 8u; ++i) {
          blk[63u - i] = static_cast<uint8_t>((bit_len >> (i * 8u)) & 0xffu);
        }
        done = 1;
      }
      uint32_t w[64];
      for (unsigned i = 0u; i < 16u; ++i) {
        const uint8_t *p = blk + static_cast<size_t>(i) * 4u;
        w[i] = (static_cast<uint32_t>(p[0]) << 24u) |
               (static_cast<uint32_t>(p[1]) << 16u) |
               (static_cast<uint32_t>(p[2]) << 8u) |
               static_cast<uint32_t>(p[3]);
      }
      for (unsigned i = 16u; i < 64u; ++i) {
        const uint32_t s0 = host_rotr32(w[i - 15u], 7u) ^ host_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        const uint32_t s1 = host_rotr32(w[i - 2u], 17u) ^ host_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
      }
      uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
      uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
      for (unsigned i = 0u; i < 64u; ++i) {
        const uint32_t S1 = host_rotr32(e, 6u) ^ host_rotr32(e, 11u) ^ host_rotr32(e, 25u);
        const uint32_t t1 = hh + S1 + ((e & f) ^ ((~e) & g)) + K[i] + w[i];
        const uint32_t S0 = host_rotr32(a, 2u) ^ host_rotr32(a, 13u) ^ host_rotr32(a, 22u);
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

/* Per-call thread-local Mixed MM & result state scoped strictly to one synchronous dispatch. */
static thread_local const kwfex_gva_ops_t *tls_mm = nullptr;
static thread_local kwfex_ft_zlib_result_v1 *tls_result = nullptr;
static thread_local uint32_t tls_transport_rc = KWFEX_FT_ERR_INVALID_ARG;

/* Real FEX thunkgen output (unmodified!). */
#include "thunkgen_host_libz_kwfex.inl"

static bool va_overflows(uint64_t va, uint64_t len) {
  return (len > 0u) && (len > UINT64_MAX - va);
}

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

  tls_transport_rc = KWFEX_FT_ERR_INVALID_ARG;
  if (!tls_mm || !tls_result ||
      !tls_mm->load_u64 || !tls_mm->store_u64 ||
      !tls_mm->read_span || !tls_mm->write_span) {
    return -97;
  }
  std::memset(tls_result, 0, sizeof(*tls_result));

  /* Pre-side-effect oversized fallback check. */
  if (source_len > KWFEX_FT_ZLIB_MAX_SRC_BYTES) {
    tls_transport_rc = KWFEX_FT_ERR_FALLBACK_UNSUPPORTED;
    return -98;
  }

  /* Validate GuestVA pointers & read *destLen strictly through checked Mixed MM. */
  if (dest_len_va == 0u || va_overflows(dest_len_va, 8u) ||
      (source_len > 0u && (source_va == 0u || va_overflows(source_va, source_len)))) {
    tls_transport_rc = KWFEX_FT_ERR_GUEST_FAULT;
    return -97;
  }

  uint64_t dest_cap = 0u;
  if (tls_mm->load_u64(tls_mm->user, dest_len_va, &dest_cap) != KWFEX_GVA_ST_OK) {
    tls_transport_rc = KWFEX_FT_ERR_GUEST_FAULT;
    return -97;
  }
  if (dest_cap > KWFEX_FT_ZLIB_MAX_DST_BYTES) {
    tls_transport_rc = KWFEX_FT_ERR_FALLBACK_UNSUPPORTED;
    return -98;
  }
  if (dest_cap > 0u && (dest_va == 0u || va_overflows(dest_va, dest_cap))) {
    tls_transport_rc = KWFEX_FT_ERR_GUEST_FAULT;
    return -97;
  }

  /* Read source bytes from checked GuestVA into bounded host staging buffer. */
  std::vector<uint8_t> src_buf(static_cast<size_t>(source_len));
  if (source_len > 0u) {
    if (tls_mm->read_span(tls_mm->user, source_va, src_buf.data(), source_len) != KWFEX_GVA_ST_OK) {
      tls_transport_rc = KWFEX_FT_ERR_GUEST_FAULT;
      return -97;
    }
  }

  /* Run real upstream libz uncompress() into bounded host staging buffer. */
  std::vector<uint8_t> dst_buf(static_cast<size_t>(dest_cap));
  uLongf out_len = static_cast<uLongf>(dest_cap);
  const int zrc = ::uncompress(
      dst_buf.empty() ? nullptr : dst_buf.data(),
      &out_len,
      src_buf.empty() ? nullptr : src_buf.data(),
      static_cast<uLong>(source_len));

  /* Atomicity: write back dest bytes & *destLen ONLY on Z_OK (zero partial writes on error/fault!). */
  if (zrc == Z_OK) {
    const uint64_t written = static_cast<uint64_t>(out_len);
    if (written > dest_cap) {
      tls_transport_rc = KWFEX_FT_ERR_INVALID_ARG;
      return -97;
    }
    if (written > 0u) {
      if (tls_mm->write_span(tls_mm->user, dest_va, dst_buf.data(), written) != KWFEX_GVA_ST_OK) {
        tls_transport_rc = KWFEX_FT_ERR_GUEST_FAULT;
        return -97;
      }
    }
    if (tls_mm->store_u64(tls_mm->user, dest_len_va, written) != KWFEX_GVA_ST_OK) {
      tls_transport_rc = KWFEX_FT_ERR_GUEST_FAULT;
      return -97;
    }
    tls_result->total_bytes = written;
    host_sha256(written > 0u ? dst_buf.data() : nullptr, static_cast<size_t>(written), tls_result->digest);
  } else {
    tls_result->total_bytes = 0u;
    std::memset(tls_result->digest, 0, sizeof(tls_result->digest));
  }

  /* Seal #96-compatible 64-byte result header. */
  tls_result->magic = KWFEX_FT_OUT_MAGIC;
  tls_result->op_id = KWFEX_FT_OP_ZLIB_UNCOMPRESS;
  tls_result->payload_bytes = 0u;
  tls_result->count_a = static_cast<uint32_t>(zrc);
  tls_result->count_b = KWFEX_FT_OK;
  tls_result->committed = 1u;
  tls_transport_rc = KWFEX_FT_OK;
  return zrc;
}
} /* extern "C" */

extern "C" __attribute__((visibility("default")))
const uint8_t *kwfex_host_thunk_id(void) {
  return exports[0].sha256;
}

extern "C" __attribute__((visibility("default")))
int kwfex_host_dispatch_uncompress(
    const uint8_t thunk_sha256[32],
    const kwfex_ft_zlib_uncompress_args_v1 *args,
    const kwfex_gva_ops_t *mm,
    kwfex_ft_zlib_result_v1 *out_result,
    int *out_zlib_rc) {
  if (!thunk_sha256 || !args || !mm || !out_result || !out_zlib_rc) {
    return static_cast<int>(KWFEX_FT_ERR_INVALID_ARG);
  }
  std::memset(out_result, 0, sizeof(*out_result));

  /* Verify exact FEX thunkgen 32-byte SHA-256 ID match before dispatch! */
  if (std::memcmp(thunk_sha256, exports[0].sha256, 32u) != 0) {
    return static_cast<int>(KWFEX_FT_ERR_INVALID_ARG);
  }

  fexfn_packed_args_libz_kwfex_uncompress packed{};
  packed.a_0.data = args->dest_va;
  packed.a_1.data = args->dest_len_va;
  packed.a_2.data = args->source_va;
  packed.a_3.data = args->source_len;
  packed.rv.data = -97;

  tls_mm = mm;
  tls_result = out_result;
  tls_transport_rc = KWFEX_FT_ERR_INVALID_ARG;
  /* Cast back to exact original unpacker type (strict C++20 + UBSan-clean) and dispatch! */
  auto unpack_fn = reinterpret_cast<void (*)(fexfn_packed_args_libz_kwfex_uncompress *)>(exports[0].fn);
  unpack_fn(&packed);
  const uint32_t rc = tls_transport_rc;
  tls_mm = nullptr;
  tls_result = nullptr;

  *out_zlib_rc = packed.rv.data;
  return static_cast<int>(rc);
}
