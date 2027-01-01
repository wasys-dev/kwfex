/* SPDX-License-Identifier: MIT
 *
 * Real Upstream zlib 1.3.1 (-DZ_SOLO, zlib license, zero GPL) Streaming Bridge.
 * Directly #includes gen_zlib_core.hpp emitted by gen_fex_thunkgen_bridge.mjs
 * (manifest: manifests/zlib_core.json), proving REAL upstream zlib 1.3.1 runs
 * end-to-end on BOTH wasm32 (4 variants, imports=12) AND wasm64 LP64!
 */
#include <stddef.h>
#include <stdint.h>

#include <zlib.h>
#include "gen_zlib_core.hpp"

extern "C" {
  void *kwfex_z_priv_alloc(void *opaque, unsigned int items, unsigned int size);
  void  kwfex_z_priv_free(void *opaque, void *addr);
  uint32_t kwfex_z_priv_alloc_count(void);
  uint32_t kwfex_z_priv_free_count(void);
}

#if defined(__wasm64__)
static_assert(sizeof(z_stream) == sizeof(kwfex_z_stream_lp64), "wasm64 z_stream == 112B LP64");
#endif

static kwfex_tg_handle_table_t g_zr_handles;
static uint32_t g_zr_init = 0u;
static z_stream g_def_strm;
static z_stream g_inf_strm;

#define KWFEX_ZR_BUF_CAP 32768u
static uint8_t g_zr_in[KWFEX_ZR_BUF_CAP];
static uint8_t g_zr_out[KWFEX_ZR_BUF_CAP];

static inline void zr_ensure_init(void) {
  if (!g_zr_init) {
    kwfex_tg_handle_table_init(&g_zr_handles);
    g_zr_init = 1u;
  }
}

extern "C" uint32_t m3zr_ptr_size(void) { return static_cast<uint32_t>(sizeof(void *)); }
extern "C" uint32_t m3zr_long_size(void) { return static_cast<uint32_t>(sizeof(long)); }
extern "C" uint32_t m3zr_zstream_lp64_size(void) { return static_cast<uint32_t>(sizeof(kwfex_z_stream_lp64)); }
extern "C" uint32_t m3zr_priv_allocs(void) { return kwfex_z_priv_alloc_count(); }
extern "C" uint32_t m3zr_priv_frees(void) { return kwfex_z_priv_free_count(); }

extern "C" int32_t m3zr_deflate_init(uint64_t packed_args_va) {
  zr_ensure_init();
  kwfex_tg_args_deflateInit__lp64 args;
  kwfex_z_stream_lp64 pub;
  int32_t rc = kwfex_tg_validate_deflateInit_(packed_args_va, &args, &pub, nullptr);
  if (rc != 0) return rc;
  volatile uint8_t *vz = reinterpret_cast<volatile uint8_t *>(&g_def_strm);
  for (size_t i = 0u; i < sizeof(g_def_strm); ++i) vz[i] = 0u;
  g_def_strm.zalloc = kwfex_z_priv_alloc;
  g_def_strm.zfree = kwfex_z_priv_free;
  const int zrc = deflateInit_(&g_def_strm, args.level, ZLIB_VERSION, static_cast<int>(sizeof(z_stream)));
  if (zrc != Z_OK) return -20 + zrc;
  const uint64_t h = kwfex_tg_handle_alloc(&g_zr_handles, &g_def_strm, 10u);
  if (h == 0u) { deflateEnd(&g_def_strm); return -KWFEX_GVA_ST_OVERFLOW; }
  if (h == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(g_def_strm.state))) {
    deflateEnd(&g_def_strm);
    return -11;
  }
  pub.state = h; /* OPAQUE handle in mem0, NEVER raw mem0 pointer! */
  pub.total_in = 0u;
  pub.total_out = 0u;
  pub.adler = g_def_strm.adler;
  return kwfex_tg_write_struct_checked(args.strm.data, &pub, sizeof(pub));
}

extern "C" int32_t m3zr_deflate_chunk(uint64_t packed_args_va) {
  zr_ensure_init();
  kwfex_tg_args_deflate_lp64 args;
  kwfex_z_stream_lp64 pub;
  /* Generated validator enforces opaque handle, z_stream read, AND disjoint RW spans! */
  int32_t rc = kwfex_tg_validate_deflate(packed_args_va, &args, &g_zr_handles, &pub, nullptr);
  if (rc != 0) return rc;
  z_stream *zs = static_cast<z_stream *>(kwfex_tg_handle_resolve(&g_zr_handles, args.state_handle, 10u));
  if (!zs || pub.state != args.state_handle) return -KWFEX_GVA_ST_PROT;
  if (args.src_len > KWFEX_ZR_BUF_CAP || args.dst_cap > KWFEX_ZR_BUF_CAP) return -KWFEX_GVA_ST_OVERFLOW;
  /* Whole-request atomic pre-write preflight on z_stream BEFORE mutating dst_out! */
  if ((rc = kwfex_raw_preflight_write_span(args.strm.data, sizeof(pub))) != 0) return rc;
  const uint32_t in_len = static_cast<uint32_t>(args.src_len);
  const uint32_t out_cap = static_cast<uint32_t>(args.dst_cap);
  if (in_len > 0u) {
    if ((rc = kwfex_tg_read_struct_checked(args.src_in.data, g_zr_in, static_cast<int32_t>(in_len))) != 0) return rc;
  }
  zs->next_in = g_zr_in;
  zs->avail_in = in_len;
  zs->next_out = g_zr_out;
  zs->avail_out = out_cap;
  const int zrc = deflate(zs, args.flush);
  if (zrc != Z_OK && zrc != Z_STREAM_END) return -40 + zrc;
  const uint32_t produced = out_cap - zs->avail_out;
  if (produced > 0u) {
    if ((rc = kwfex_tg_write_struct_checked(args.dst_out.data, g_zr_out, static_cast<int32_t>(produced))) != 0) return rc;
  }
  pub.next_in.data = args.src_in.data + (in_len - zs->avail_in);
  pub.avail_in = zs->avail_in;
  pub.total_in = zs->total_in;
  pub.next_out.data = args.dst_out.data + produced;
  pub.avail_out = zs->avail_out;
  pub.total_out = zs->total_out;
  pub.adler = zs->adler;
  if ((rc = kwfex_tg_write_struct_checked(args.strm.data, &pub, sizeof(pub))) != 0) return rc;
  return zrc; /* 0 = Z_OK, 1 = Z_STREAM_END */
}

extern "C" int32_t m3zr_deflate_end(uint64_t packed_args_va) {
  zr_ensure_init();
  kwfex_tg_args_deflateEnd_lp64 args;
  kwfex_z_stream_lp64 pub;
  int32_t rc = kwfex_tg_validate_deflateEnd(packed_args_va, &args, &g_zr_handles, &pub, nullptr);
  if (rc != 0) return rc;
  z_stream *zs = static_cast<z_stream *>(kwfex_tg_handle_resolve(&g_zr_handles, args.state_handle, 10u));
  if (!zs || pub.state != args.state_handle) return -KWFEX_GVA_ST_PROT;
  deflateEnd(zs);
  pub.state = 0u;
  if ((rc = kwfex_tg_write_struct_checked(args.strm.data, &pub, sizeof(pub))) != 0) return rc;
  return kwfex_tg_handle_free(&g_zr_handles, args.state_handle, 10u);
}

extern "C" int32_t m3zr_inflate_init(uint64_t packed_args_va) {
  zr_ensure_init();
  kwfex_tg_args_inflateInit__lp64 args;
  kwfex_z_stream_lp64 pub;
  int32_t rc = kwfex_tg_validate_inflateInit_(packed_args_va, &args, &pub, nullptr);
  if (rc != 0) return rc;
  volatile uint8_t *vz = reinterpret_cast<volatile uint8_t *>(&g_inf_strm);
  for (size_t i = 0u; i < sizeof(g_inf_strm); ++i) vz[i] = 0u;
  g_inf_strm.zalloc = kwfex_z_priv_alloc;
  g_inf_strm.zfree = kwfex_z_priv_free;
  const int zrc = inflateInit_(&g_inf_strm, ZLIB_VERSION, static_cast<int>(sizeof(z_stream)));
  if (zrc != Z_OK) return -30 + zrc;
  const uint64_t h = kwfex_tg_handle_alloc(&g_zr_handles, &g_inf_strm, 11u);
  if (h == 0u) { inflateEnd(&g_inf_strm); return -KWFEX_GVA_ST_OVERFLOW; }
  if (h == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(g_inf_strm.state))) {
    inflateEnd(&g_inf_strm);
    return -11;
  }
  pub.state = h;
  pub.total_in = 0u;
  pub.total_out = 0u;
  pub.adler = g_inf_strm.adler;
  return kwfex_tg_write_struct_checked(args.strm.data, &pub, sizeof(pub));
}

extern "C" int32_t m3zr_inflate_chunk(uint64_t packed_args_va) {
  zr_ensure_init();
  kwfex_tg_args_inflate_lp64 args;
  kwfex_z_stream_lp64 pub;
  int32_t rc = kwfex_tg_validate_inflate(packed_args_va, &args, &g_zr_handles, &pub, nullptr);
  if (rc != 0) return rc;
  z_stream *zs = static_cast<z_stream *>(kwfex_tg_handle_resolve(&g_zr_handles, args.state_handle, 11u));
  if (!zs || pub.state != args.state_handle) return -KWFEX_GVA_ST_PROT;
  if (args.src_len > KWFEX_ZR_BUF_CAP || args.dst_cap > KWFEX_ZR_BUF_CAP) return -KWFEX_GVA_ST_OVERFLOW;
  /* Whole-request atomic pre-write preflight on z_stream BEFORE mutating dst_out! */
  if ((rc = kwfex_raw_preflight_write_span(args.strm.data, sizeof(pub))) != 0) return rc;
  const uint32_t in_len = static_cast<uint32_t>(args.src_len);
  const uint32_t out_cap = static_cast<uint32_t>(args.dst_cap);
  if (in_len > 0u) {
    if ((rc = kwfex_tg_read_struct_checked(args.src_in.data, g_zr_in, static_cast<int32_t>(in_len))) != 0) return rc;
  }
  zs->next_in = g_zr_in;
  zs->avail_in = in_len;
  zs->next_out = g_zr_out;
  zs->avail_out = out_cap;
  const int zrc = inflate(zs, args.flush);
  if (zrc != Z_OK && zrc != Z_STREAM_END) return -50 + zrc;
  const uint32_t produced = out_cap - zs->avail_out;
  if (produced > 0u) {
    if ((rc = kwfex_tg_write_struct_checked(args.dst_out.data, g_zr_out, static_cast<int32_t>(produced))) != 0) return rc;
  }
  pub.next_in.data = args.src_in.data + (in_len - zs->avail_in);
  pub.avail_in = zs->avail_in;
  pub.total_in = zs->total_in;
  pub.next_out.data = args.dst_out.data + produced;
  pub.avail_out = zs->avail_out;
  pub.total_out = zs->total_out;
  pub.adler = zs->adler;
  if ((rc = kwfex_tg_write_struct_checked(args.strm.data, &pub, sizeof(pub))) != 0) return rc;
  return zrc;
}

extern "C" int32_t m3zr_inflate_end(uint64_t packed_args_va) {
  zr_ensure_init();
  kwfex_tg_args_inflateEnd_lp64 args;
  kwfex_z_stream_lp64 pub;
  int32_t rc = kwfex_tg_validate_inflateEnd(packed_args_va, &args, &g_zr_handles, &pub, nullptr);
  if (rc != 0) return rc;
  z_stream *zs = static_cast<z_stream *>(kwfex_tg_handle_resolve(&g_zr_handles, args.state_handle, 11u));
  if (!zs || pub.state != args.state_handle) return -KWFEX_GVA_ST_PROT;
  inflateEnd(zs);
  pub.state = 0u;
  if ((rc = kwfex_tg_write_struct_checked(args.strm.data, &pub, sizeof(pub))) != 0) return rc;
  return kwfex_tg_handle_free(&g_zr_handles, args.state_handle, 11u);
}
