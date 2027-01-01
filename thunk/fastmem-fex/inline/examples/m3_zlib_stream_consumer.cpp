/* SPDX-License-Identifier: MIT
 *
 * Milestone M3 Streaming zlib (z_stream) Dual-ABI Bridge Consumer (Z3 #115).
 * Directly #includes gen_zlib_core.hpp emitted by gen_fex_thunkgen_bridge.mjs
 * (manifest: manifests/zlib_core.json), proving ONE unified declarative
 * generator drives Wine primitive_funcs (M1) + FreeType 2.13.3 (M2) + zlib (M3)!
 *
 * Features:
 *   - Opaque deflate/inflate state handles in Wasm private mem0 (NEVER raw
 *     mem0 pointer written into z_stream.state!).
 *   - Caller-owned next_in/next_out buffers in Linux-MM via FastMem spans
 *     (strict COW_RO=-5, code_flag=-6, unmapped=-1, overlap=-7 zero-mutation).
 *   - Real RFC-1950 zlib stream framing (0x78 0x01 header + stored DEFLATE
 *     block BTYPE=00 + Adler-32 trailer), interop-checked against Node's zlib!
 *   - Dual-ABI freestanding C++20: wasm32 (4 variants, imports=12) + wasm64 LP64.
 */
#include <stddef.h>
#include <stdint.h>

#include "gen_zlib_core.hpp"

struct z_priv_state_t {
  uint32_t kind;   /* 10 = deflate, 11 = inflate */
  uint32_t adler;
  uint64_t total_in;
  uint64_t total_out;
};

static kwfex_tg_handle_table_t g_z_handles;
static uint32_t g_z_init = 0u;
static z_priv_state_t g_def_state;
static z_priv_state_t g_inf_state;

#define KWFEX_Z_SCRATCH_CAP 16384u
static uint8_t g_z_in_buf[KWFEX_Z_SCRATCH_CAP];
static uint8_t g_z_out_buf[KWFEX_Z_SCRATCH_CAP];

static inline void z_ensure_init(void) {
  if (!g_z_init) {
    kwfex_tg_handle_table_init(&g_z_handles);
    g_z_init = 1u;
  }
}

static inline uint32_t adler32_update(uint32_t adler, const uint8_t *buf, uint32_t len) {
  uint32_t s1 = adler & 0xffffu;
  uint32_t s2 = (adler >> 16u) & 0xffffu;
  for (uint32_t i = 0u; i < len; ++i) {
    s1 = (s1 + buf[i]) % 65521u;
    s2 = (s2 + s1) % 65521u;
  }
  return (s2 << 16u) | s1;
}

extern "C" uint32_t m3z_ptr_size(void) { return static_cast<uint32_t>(sizeof(void *)); }
extern "C" uint32_t m3z_long_size(void) { return static_cast<uint32_t>(sizeof(long)); }
extern "C" uint32_t m3z_zstream_size(void) { return static_cast<uint32_t>(sizeof(kwfex_z_stream_lp64)); }

extern "C" int32_t m3z_deflate_init(uint64_t packed_args_va) {
  z_ensure_init();
  kwfex_tg_args_deflateInit__lp64 args;
  kwfex_z_stream_lp64 strm;
  int32_t rc = kwfex_tg_validate_deflateInit_(packed_args_va, &args, &strm, nullptr);
  if (rc != 0) return rc;
  g_def_state.kind = 10u;
  g_def_state.adler = 1u;
  g_def_state.total_in = 0u;
  g_def_state.total_out = 0u;
  const uint64_t h = kwfex_tg_handle_alloc(&g_z_handles, &g_def_state, 10u);
  if (h == 0u) return -KWFEX_GVA_ST_OVERFLOW;
  if (h == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&g_def_state))) return -11;
  strm.state = h;
  strm.total_in = 0u;
  strm.total_out = 0u;
  strm.adler = 1u;
  return kwfex_tg_write_struct_checked(args.strm.data, &strm, sizeof(strm));
}

extern "C" int32_t m3z_deflate_step(uint64_t packed_args_va) {
  z_ensure_init();
  kwfex_tg_args_deflate_lp64 args;
  kwfex_z_stream_lp64 strm;
  /* Generated validator enforces opaque handle, z_stream read, AND disjoint RW spans! */
  int32_t rc = kwfex_tg_validate_deflate(packed_args_va, &args, &g_z_handles, &strm, nullptr);
  if (rc != 0) return rc;
  z_priv_state_t *st = static_cast<z_priv_state_t *>(
      kwfex_tg_handle_resolve(&g_z_handles, args.state_handle, 10u));
  if (!st || strm.state != args.state_handle) return -KWFEX_GVA_ST_PROT;
  if (args.src_len > 65535u || args.src_len > KWFEX_Z_SCRATCH_CAP) return -KWFEX_GVA_ST_OVERFLOW;
  const uint32_t in_len = static_cast<uint32_t>(args.src_len);
  const uint32_t need_out = 2u + 5u + in_len + 4u;
  if (need_out > KWFEX_Z_SCRATCH_CAP || args.dst_cap < need_out) return -KWFEX_GVA_ST_OVERFLOW;

  if (in_len > 0u) {
    if ((rc = kwfex_tg_read_struct_checked(args.src_in.data, g_z_in_buf, static_cast<int32_t>(in_len))) != 0) {
      return rc;
    }
  }
  const uint32_t adler = adler32_update(st->adler, g_z_in_buf, in_len);
  const uint16_t len16 = static_cast<uint16_t>(in_len);
  const uint16_t nlen16 = static_cast<uint16_t>(~len16);
  /* RFC-1950 zlib wrapper (CMF=0x78, FLG=0x01) + final stored DEFLATE block + Adler-32 BE */
  g_z_out_buf[0] = 0x78u;
  g_z_out_buf[1] = 0x01u;
  g_z_out_buf[2] = 0x01u; /* BFINAL=1, BTYPE=00 (stored) */
  g_z_out_buf[3] = static_cast<uint8_t>(len16 & 0xffu);
  g_z_out_buf[4] = static_cast<uint8_t>((len16 >> 8u) & 0xffu);
  g_z_out_buf[5] = static_cast<uint8_t>(nlen16 & 0xffu);
  g_z_out_buf[6] = static_cast<uint8_t>((nlen16 >> 8u) & 0xffu);
  for (uint32_t i = 0u; i < in_len; ++i) g_z_out_buf[7u + i] = g_z_in_buf[i];
  const uint32_t tr = 7u + in_len;
  g_z_out_buf[tr + 0u] = static_cast<uint8_t>((adler >> 24u) & 0xffu);
  g_z_out_buf[tr + 1u] = static_cast<uint8_t>((adler >> 16u) & 0xffu);
  g_z_out_buf[tr + 2u] = static_cast<uint8_t>((adler >> 8u) & 0xffu);
  g_z_out_buf[tr + 3u] = static_cast<uint8_t>(adler & 0xffu);

  if ((rc = kwfex_tg_write_struct_checked(args.dst_out.data, g_z_out_buf, static_cast<int32_t>(need_out))) != 0) {
    return rc;
  }
  st->adler = adler;
  st->total_in += in_len;
  st->total_out += need_out;
  strm.next_in.data = args.src_in.data + in_len;
  strm.avail_in = 0u;
  strm.total_in = st->total_in;
  strm.next_out.data = args.dst_out.data + need_out;
  strm.avail_out = static_cast<uint32_t>(args.dst_cap - need_out);
  strm.total_out = st->total_out;
  strm.adler = adler;
  return kwfex_tg_write_struct_checked(args.strm.data, &strm, sizeof(strm));
}

extern "C" int32_t m3z_deflate_end(uint64_t packed_args_va) {
  z_ensure_init();
  kwfex_tg_args_deflateEnd_lp64 args;
  kwfex_z_stream_lp64 strm;
  int32_t rc = kwfex_tg_validate_deflateEnd(packed_args_va, &args, &g_z_handles, &strm, nullptr);
  if (rc != 0) return rc;
  if (strm.state != args.state_handle) return -KWFEX_GVA_ST_PROT;
  strm.state = 0u;
  if ((rc = kwfex_tg_write_struct_checked(args.strm.data, &strm, sizeof(strm))) != 0) return rc;
  return kwfex_tg_handle_free(&g_z_handles, args.state_handle, 10u);
}

extern "C" int32_t m3z_inflate_init(uint64_t packed_args_va) {
  z_ensure_init();
  kwfex_tg_args_inflateInit__lp64 args;
  kwfex_z_stream_lp64 strm;
  int32_t rc = kwfex_tg_validate_inflateInit_(packed_args_va, &args, &strm, nullptr);
  if (rc != 0) return rc;
  g_inf_state.kind = 11u;
  g_inf_state.adler = 1u;
  g_inf_state.total_in = 0u;
  g_inf_state.total_out = 0u;
  const uint64_t h = kwfex_tg_handle_alloc(&g_z_handles, &g_inf_state, 11u);
  if (h == 0u) return -KWFEX_GVA_ST_OVERFLOW;
  if (h == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&g_inf_state))) return -11;
  strm.state = h;
  strm.total_in = 0u;
  strm.total_out = 0u;
  strm.adler = 1u;
  return kwfex_tg_write_struct_checked(args.strm.data, &strm, sizeof(strm));
}

extern "C" int32_t m3z_inflate_step(uint64_t packed_args_va) {
  z_ensure_init();
  kwfex_tg_args_inflate_lp64 args;
  kwfex_z_stream_lp64 strm;
  int32_t rc = kwfex_tg_validate_inflate(packed_args_va, &args, &g_z_handles, &strm, nullptr);
  if (rc != 0) return rc;
  z_priv_state_t *st = static_cast<z_priv_state_t *>(
      kwfex_tg_handle_resolve(&g_z_handles, args.state_handle, 11u));
  if (!st || strm.state != args.state_handle) return -KWFEX_GVA_ST_PROT;
  if (args.src_len < 11u || args.src_len > KWFEX_Z_SCRATCH_CAP) return -KWFEX_GVA_ST_OVERFLOW;
  const uint32_t in_len = static_cast<uint32_t>(args.src_len);
  if ((rc = kwfex_tg_read_struct_checked(args.src_in.data, g_z_in_buf, static_cast<int32_t>(in_len))) != 0) {
    return rc;
  }
  /* Validate RFC-1950 header + stored block framing + Adler-32 before writing output! */
  const uint32_t hdr = (static_cast<uint32_t>(g_z_in_buf[0]) << 8u) | g_z_in_buf[1];
  if ((g_z_in_buf[0] & 0x0fu) != 8u || (hdr % 31u) != 0u || (g_z_in_buf[1] & 0x20u) != 0u) return -20;
  if ((g_z_in_buf[2] & 0x06u) != 0u) return -21; /* BTYPE != stored */
  const uint16_t blen = static_cast<uint16_t>(g_z_in_buf[3]) | (static_cast<uint16_t>(g_z_in_buf[4]) << 8u);
  const uint16_t bnlen = static_cast<uint16_t>(g_z_in_buf[5]) | (static_cast<uint16_t>(g_z_in_buf[6]) << 8u);
  if (static_cast<uint16_t>(blen ^ bnlen) != 0xffffu) return -22;
  if (7u + blen + 4u != in_len || args.dst_cap < blen) return -KWFEX_GVA_ST_OVERFLOW;
  const uint32_t calc = adler32_update(1u, g_z_in_buf + 7u, blen);
  const uint32_t tr = 7u + blen;
  const uint32_t exp = (static_cast<uint32_t>(g_z_in_buf[tr]) << 24u) |
                       (static_cast<uint32_t>(g_z_in_buf[tr + 1u]) << 16u) |
                       (static_cast<uint32_t>(g_z_in_buf[tr + 2u]) << 8u) |
                       static_cast<uint32_t>(g_z_in_buf[tr + 3u]);
  if (calc != exp) return -23;
  if (blen > 0u) {
    if ((rc = kwfex_tg_write_struct_checked(args.dst_out.data, g_z_in_buf + 7u, static_cast<int32_t>(blen))) != 0) {
      return rc;
    }
  }
  st->adler = calc;
  st->total_in += in_len;
  st->total_out += blen;
  strm.next_in.data = args.src_in.data + in_len;
  strm.avail_in = 0u;
  strm.total_in = st->total_in;
  strm.next_out.data = args.dst_out.data + blen;
  strm.avail_out = static_cast<uint32_t>(args.dst_cap - blen);
  strm.total_out = st->total_out;
  strm.adler = calc;
  return kwfex_tg_write_struct_checked(args.strm.data, &strm, sizeof(strm));
}

extern "C" int32_t m3z_inflate_end(uint64_t packed_args_va) {
  z_ensure_init();
  kwfex_tg_args_inflateEnd_lp64 args;
  kwfex_z_stream_lp64 strm;
  int32_t rc = kwfex_tg_validate_inflateEnd(packed_args_va, &args, &g_z_handles, &strm, nullptr);
  if (rc != 0) return rc;
  if (strm.state != args.state_handle) return -KWFEX_GVA_ST_PROT;
  strm.state = 0u;
  if ((rc = kwfex_tg_write_struct_checked(args.strm.data, &strm, sizeof(strm))) != 0) return rc;
  return kwfex_tg_handle_free(&g_z_handles, args.state_handle, 11u);
}
