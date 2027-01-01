/* SPDX-License-Identifier: MIT
 *
 * Milestone M3.2 Multi-Library In-Wasm Composition Bridge (Z3 #115):
 *   Real unmodified upstream libpng 1.6.44 (libpng license) linked DIRECTLY
 *   inside the SAME Wasm module against real unmodified upstream zlib 1.3.1
 *   (-DZ_SOLO, zlib license) -> ZERO x86 crossings between libpng and zlib!
 *
 *   Directly #includes gen_libpng_core.hpp emitted by gen_fex_thunkgen_bridge.mjs
 *   (4th real manifest: manifests/libpng_core.json).
 */
#include <stddef.h>
#include <stdint.h>

#include <png.h>
#include "gen_libpng_core.hpp"

extern "C" {
  uint32_t kwfex_z_priv_alloc_count(void);
  uint32_t kwfex_z_priv_free_count(void);
}

#if defined(__wasm64__)
__extension__ typedef unsigned __int128 kwfex_u128;
/* Freestanding 128-bit multiply helper satisfying LLVM wasm64 libcall __multi3
 * using strictly 64-bit ops (zero recursion, zero env.* imports). */
extern "C" __attribute__((used, noinline))
kwfex_u128 __multi3(kwfex_u128 a, kwfex_u128 b) {
  const uint64_t al = static_cast<uint64_t>(a);
  const uint64_t ah = static_cast<uint64_t>(a >> 64u);
  const uint64_t bl = static_cast<uint64_t>(b);
  const uint64_t bh = static_cast<uint64_t>(b >> 64u);
  const uint64_t a0 = al & 0xffffffffu;
  const uint64_t a1 = al >> 32u;
  const uint64_t b0 = bl & 0xffffffffu;
  const uint64_t b1 = bl >> 32u;
  const uint64_t p00 = a0 * b0;
  const uint64_t p01 = a0 * b1;
  const uint64_t p10 = a1 * b0;
  const uint64_t p11 = a1 * b1;
  const uint64_t mid = (p00 >> 32u) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
  const uint64_t lo = (p00 & 0xffffffffu) | (mid << 32u);
  const uint64_t hi = p11 + (p01 >> 32u) + (p10 >> 32u) + (mid >> 32u) + (al * bh) + (ah * bl);
  return (static_cast<kwfex_u128>(hi) << 64u) | static_cast<kwfex_u128>(lo);
}
#endif

#define KWFEX_PNG_BUF_CAP 65536u
static uint8_t g_png_buf[KWFEX_PNG_BUF_CAP];
static uint8_t g_rgba_buf[KWFEX_PNG_BUF_CAP];
static uint32_t g_io_pos = 0u;
static uint32_t g_io_len = 0u;
static uint32_t g_io_err = 0u;

static void mem_write_fn(png_structp png_ptr, png_bytep data, png_size_t length) {
  (void)png_ptr;
  if (length > KWFEX_PNG_BUF_CAP - g_io_pos) { g_io_err = 1u; return; }
  for (png_size_t i = 0u; i < length; ++i) g_png_buf[g_io_pos + static_cast<uint32_t>(i)] = data[i];
  g_io_pos += static_cast<uint32_t>(length);
}
static void mem_flush_fn(png_structp png_ptr) { (void)png_ptr; }

static void mem_read_fn(png_structp png_ptr, png_bytep data, png_size_t length) {
  (void)png_ptr;
  if (length > g_io_len - g_io_pos) { g_io_err = 1u; return; }
  for (png_size_t i = 0u; i < length; ++i) data[i] = g_png_buf[g_io_pos + static_cast<uint32_t>(i)];
  g_io_pos += static_cast<uint32_t>(length);
}

static void noop_err_fn(png_structp p, png_const_charp m) { (void)p; (void)m; g_io_err = 1u; }
static void noop_warn_fn(png_structp p, png_const_charp m) { (void)p; (void)m; }

extern "C" uint32_t m3p_ptr_size(void) { return static_cast<uint32_t>(sizeof(void *)); }
extern "C" uint32_t m3p_long_size(void) { return static_cast<uint32_t>(sizeof(long)); }
extern "C" uint32_t m3p_shared_allocs(void) { return kwfex_z_priv_alloc_count(); }
extern "C" uint32_t m3p_shared_frees(void) { return kwfex_z_priv_free_count(); }

/* Encodes RGBA pixels from Linux-MM -> compressed PNG bytes in Linux-MM.
 * Returns >0 encoded byte length, or negative -KWFEX_GVA_ST_* on fault. */
extern "C" int32_t m3p_encode_rgba(uint64_t packed_args_va, uint64_t out_len_va) {
  kwfex_tg_args_png_encode_rgba_lp64 args;
  int32_t rc = kwfex_tg_validate_png_encode_rgba(packed_args_va, &args, nullptr);
  if (rc != 0) return rc;
  const uint64_t need_rgba = static_cast<uint64_t>(args.width) * static_cast<uint64_t>(args.height) * 4u;
  if (args.width == 0u || args.height == 0u || args.height > 256u ||
      need_rgba == 0u || need_rgba > KWFEX_PNG_BUF_CAP || args.src_len < need_rgba) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if ((rc = kwfex_raw_preflight_write_span(out_len_va, 4u)) != 0) return rc;
  if ((rc = kwfex_tg_read_struct_checked(args.src_rgba.data, g_rgba_buf, static_cast<int32_t>(need_rgba))) != 0) {
    return rc;
  }

  g_io_pos = 0u;
  g_io_len = 0u;
  g_io_err = 0u;
  png_structp png = png_create_write_struct(PNG_LIBPNG_VER_STRING, nullptr, noop_err_fn, noop_warn_fn);
  if (!png) return -30;
  png_infop info = png_create_info_struct(png);
  if (!info) { png_destroy_write_struct(&png, nullptr); return -31; }

  png_set_write_fn(png, nullptr, mem_write_fn, mem_flush_fn);
  png_set_IHDR(png, info, args.width, args.height, 8, PNG_COLOR_TYPE_RGBA,
               PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);
  png_write_info(png, info);

  png_bytep rows[256];
  const uint32_t stride = args.width * 4u;
  for (uint32_t y = 0u; y < args.height; ++y) {
    rows[y] = g_rgba_buf + y * stride;
  }
  png_write_image(png, rows);
  png_write_end(png, info);
  png_destroy_write_struct(&png, &info);

  if (g_io_err || g_io_pos == 0u || g_io_pos > args.dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
  if ((rc = kwfex_tg_write_struct_checked(args.dst_png.data, g_png_buf, static_cast<int32_t>(g_io_pos))) != 0) {
    return rc;
  }
  if ((rc = kwfex_tg_write_u32_checked(out_len_va, g_io_pos)) != 0) return rc;
  return static_cast<int32_t>(g_io_pos);
}

/* Decodes PNG bytes from Linux-MM -> RGBA pixels + dims in Linux-MM.
 * Returns >0 decoded RGBA byte length, or negative -KWFEX_GVA_ST_* on fault. */
extern "C" int32_t m3p_decode_rgba(uint64_t packed_args_va) {
  kwfex_tg_args_png_decode_rgba_lp64 args;
  kwfex_png_dims_lp64 dims;
  int32_t rc = kwfex_tg_validate_png_decode_rgba(packed_args_va, &args, &dims, nullptr);
  if (rc != 0) return rc;
  if (args.src_len < 8u || args.src_len > KWFEX_PNG_BUF_CAP) return -KWFEX_GVA_ST_OVERFLOW;
  if ((rc = kwfex_tg_read_struct_checked(args.src_png.data, g_png_buf, static_cast<int32_t>(args.src_len))) != 0) {
    return rc;
  }
  if (png_sig_cmp(g_png_buf, 0, 8) != 0) return -40;

  g_io_pos = 0u;
  g_io_len = static_cast<uint32_t>(args.src_len);
  g_io_err = 0u;
  png_structp png = png_create_read_struct(PNG_LIBPNG_VER_STRING, nullptr, noop_err_fn, noop_warn_fn);
  if (!png) return -41;
  png_infop info = png_create_info_struct(png);
  if (!info) { png_destroy_read_struct(&png, nullptr, nullptr); return -42; }

  png_set_read_fn(png, nullptr, mem_read_fn);
  png_read_info(png, info);
  const uint32_t w = png_get_image_width(png, info);
  const uint32_t h = png_get_image_height(png, info);
  const uint32_t bd = png_get_bit_depth(png, info);
  const uint32_t ct = png_get_color_type(png, info);
  const uint64_t need_rgba = static_cast<uint64_t>(w) * static_cast<uint64_t>(h) * 4u;
  if (w == 0u || h == 0u || h > 256u || bd != 8u || ct != PNG_COLOR_TYPE_RGBA ||
      need_rgba > KWFEX_PNG_BUF_CAP || need_rgba > args.dst_cap) {
    png_destroy_read_struct(&png, &info, nullptr);
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  png_bytep rows[256];
  const uint32_t stride = w * 4u;
  for (uint32_t y = 0u; y < h; ++y) rows[y] = g_rgba_buf + y * stride;
  png_read_image(png, rows);
  png_read_end(png, info);
  png_destroy_read_struct(&png, &info, nullptr);

  if (g_io_err) return -43;
  if ((rc = kwfex_tg_write_struct_checked(args.dst_rgba.data, g_rgba_buf, static_cast<int32_t>(need_rgba))) != 0) {
    return rc;
  }
  dims.width = w;
  dims.height = h;
  dims.bit_depth = bd;
  dims.color_type = ct;
  if ((rc = kwfex_tg_write_struct_checked(args.out_dims.data, &dims, sizeof(dims))) != 0) return rc;
  return static_cast<int32_t>(need_rgba);
}
