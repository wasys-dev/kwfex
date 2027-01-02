/* SPDX-License-Identifier: MIT
 *
 * KAD1 — Coarse-Grained Asset Decode (libpng 1.6.44 + zlib 1.3.1) + DIB Blit.
 *
 * Single Wasm crossing reads compressed PNG (or raw zlib RGBA8) straight from
 * GuestVA into resident wasm64 private memory, decodes with ZERO intermediate
 * guest staging, performs atomic whole-request preflight (COW_RO=-5,
 * CODE_PAGE=-6, UNMAPPED=-1 -> 0 guest bytes mutated), and blits BGRA/RGBA
 * pixels directly into the guest DIB via FastMem page-slices!
 *
 * Pure MIT/libpng/zlib (zero GPL), ZERO env.* / WASI imports.
 */
#include <stddef.h>
#include <stdint.h>

#include <png.h>
#include <zlib.h>

#include "coarse_fastmem_v1.h"
#include "kad1_contract_v1.h"

extern "C" {
  void *kwfex_z_priv_alloc(void *opaque, unsigned int items, unsigned int size);
  void  kwfex_z_priv_free(void *opaque, void *addr);
  uint32_t kwfex_z_priv_alloc_count(void);
  uint32_t kwfex_z_priv_free_count(void);
}

#if defined(__wasm64__)
__extension__ typedef unsigned __int128 kwfex_u128;
/* Non-recursive 32-bit-limb __multi3 satisfying LLVM wasm64 libcall
 * with zero env.* imports. */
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

static uint8_t g_src_buf[KAD1_MAX_SRC_BYTES];
static uint8_t g_img_buf[KAD1_MAX_DIB_BYTES];
static uint8_t g_row_buf[KAD1_MAX_DIM * 4u];
static png_bytep g_row_ptrs[KAD1_MAX_DIM];
static uint32_t g_io_pos = 0u;
static uint32_t g_io_len = 0u;
static uint32_t g_io_err = 0u;

static void mem_read_fn(png_structp png_ptr, png_bytep data, png_size_t length) {
  (void)png_ptr;
  if (length > g_io_len - g_io_pos) { g_io_err = 1u; return; }
  for (png_size_t i = 0u; i < length; ++i) data[i] = g_src_buf[g_io_pos + static_cast<uint32_t>(i)];
  g_io_pos += static_cast<uint32_t>(length);
}
static void noop_err_fn(png_structp p, png_const_charp m) { (void)p; (void)m; g_io_err = 1u; }
static void noop_warn_fn(png_structp p, png_const_charp m) { (void)p; (void)m; }

static int32_t decode_png_mem(uint32_t src_len, uint32_t *out_w, uint32_t *out_h) {
  g_io_pos = 0u;
  g_io_len = src_len;
  g_io_err = 0u;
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
    /* Expand RGB8 -> RGBA8 backwards in-place (zero extra buffer!) */
    for (int32_t y = static_cast<int32_t>(h) - 1; y >= 0; --y) {
      const uint8_t *src = g_img_buf + static_cast<uint32_t>(y) * rgb_stride;
      uint8_t *dst = g_img_buf + static_cast<uint32_t>(y) * w * 4u;
      for (int32_t x = static_cast<int32_t>(w) - 1; x >= 0; --x) {
        typedef uint32_t __attribute__((__aligned__(1))) u32_ua;
        const uint32_t px = static_cast<uint32_t>(src[x * 3 + 0])
                          | (static_cast<uint32_t>(src[x * 3 + 1]) << 8u)
                          | (static_cast<uint32_t>(src[x * 3 + 2]) << 16u)
                          | 0xff000000u;
        *reinterpret_cast<u32_ua *>(dst + x * 4) = px;
      }
    }
  } else {
    png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
    return -KWFEX_CF_ST_BAD_ARG;
  }

  png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
  if (g_io_err) return -33;
  *out_w = w;
  *out_h = h;
  return KWFEX_CF_ST_OK;
}

static int32_t decode_zlib_rgba_mem(uint32_t src_len, uint32_t w, uint32_t h) {
  if (w == 0u || h == 0u || w > KAD1_MAX_DIM || h > KAD1_MAX_DIM) return -KWFEX_CF_ST_BAD_ARG;
  const uint64_t expected = static_cast<uint64_t>(w) * h * 4u;
  if (expected > KAD1_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;

  z_stream strm;
  volatile uint8_t *vs = reinterpret_cast<volatile uint8_t *>(&strm);
  for (size_t i = 0u; i < sizeof(strm); ++i) vs[i] = 0u;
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

static kad1_decode_req_v1 g_batch_items[KAD1_MAX_BATCH];

static int32_t validate_and_preflight_one(const kad1_decode_req_v1 *req, uint64_t entry_va) {
  if (req->magic != KAD1_MAGIC || req->version != KAD1_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req->src_len == 0u || req->src_len > KAD1_MAX_SRC_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  if (req->dst_fmt > KAD1_FMT_RGBA) return -KWFEX_CF_ST_BAD_ARG;
  if (req->dst_width == 0u || req->dst_width > KAD1_MAX_DIM ||
      req->dst_height == 0u || req->dst_height > KAD1_MAX_DIM ||
      req->dst_stride < req->dst_width * 4u) return -KWFEX_CF_ST_BAD_ARG;
  const uint64_t dib_bytes = static_cast<uint64_t>(req->dst_stride) * static_cast<uint64_t>(req->dst_height);
  if (dib_bytes > KAD1_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  if (kwfex_cf_ranges_overlap(req->src_va, req->src_len, req->dst_dib_va, dib_bytes)) return -KWFEX_CF_ST_OVERLAP;

  const int do_blend = (req->flags & KAD1_FLAG_ALPHA_BLEND) != 0u;
  int32_t rc = 0;
  if ((rc = kwfex_cf_preflight_write_span(entry_va + offsetof(kad1_decode_req_v1, out_img_width), 12u)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_read_span(req->src_va, req->src_len)) != 0) return rc;
  if (do_blend) {
    if ((rc = kwfex_cf_preflight_read_span(req->dst_dib_va, dib_bytes)) != 0) return rc;
  }
  return kwfex_cf_preflight_write_span(req->dst_dib_va, dib_bytes);
}

static int32_t execute_one_validated(const kad1_decode_req_v1 *req, uint64_t entry_va, uint32_t *out_bytes) {
  int32_t rc = 0;
  const int do_blend = (req->flags & KAD1_FLAG_ALPHA_BLEND) != 0u;
  const int is_zlib_raw = (req->flags & KAD1_FLAG_ZLIB_RAW_RGBA) != 0u;
  if ((rc = kwfex_cf_read_all(req->src_va, g_src_buf, req->src_len)) != 0) return rc;

  uint32_t img_w = 0u, img_h = 0u;
  if (is_zlib_raw) {
    img_w = req->raw_width;
    img_h = req->raw_height;
    if ((rc = decode_zlib_rgba_mem(req->src_len, img_w, img_h)) != 0) return rc;
  } else {
    if ((rc = decode_png_mem(req->src_len, &img_w, &img_h)) != 0) return rc;
  }

  /* Blit clipped rows directly to guest DIB via FastMem page-slices */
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
    for (int32_t dy = y_lo; dy < y_hi; ++dy) {
      const uint32_t sy = static_cast<uint32_t>(dy - req->dst_y);
      const uint32_t sx0 = static_cast<uint32_t>(x_lo - req->dst_x);
      const uint8_t *srow = g_img_buf + (sy * img_w + sx0) * 4u;
      const uint64_t dst_row_va = req->dst_dib_va + static_cast<uint64_t>(dy) * req->dst_stride + static_cast<uint64_t>(x_lo) * 4u;
      if (do_blend) {
        if ((rc = kwfex_cf_read_all(dst_row_va, g_row_buf, copy_bytes)) != 0) return rc;
        for (uint32_t i = 0u; i < copy_w; ++i) {
          kwfex_cf_blend_px(g_row_buf + i * 4u, req->dst_fmt,
                            srow[i * 4 + 0], srow[i * 4 + 1], srow[i * 4 + 2], srow[i * 4 + 3]);
        }
      } else if (req->dst_fmt == KAD1_FMT_RGBA) {
        for (uint32_t i = 0u; i < copy_bytes; ++i) g_row_buf[i] = srow[i];
      } else {
        for (uint32_t i = 0u; i < copy_w; ++i) {
          g_row_buf[i * 4 + 0] = srow[i * 4 + 2];
          g_row_buf[i * 4 + 1] = srow[i * 4 + 1];
          g_row_buf[i * 4 + 2] = srow[i * 4 + 0];
          g_row_buf[i * 4 + 3] = srow[i * 4 + 3];
        }
      }
      if ((rc = kwfex_cf_write_all(dst_row_va, g_row_buf, copy_bytes)) != 0) return rc;
      bytes_written += copy_bytes;
    }
  }

  const uint32_t out_stats[3] = { img_w, img_h, bytes_written };
  if ((rc = kwfex_cf_write_all(entry_va + offsetof(kad1_decode_req_v1, out_img_width), out_stats, 12u)) != 0) {
    return rc;
  }
  if (out_bytes) *out_bytes += bytes_written;
  return KWFEX_CF_ST_OK;
}

/* COARSE-GRAINED PIPELINE: 1 Wasm crossing decodes compressed PNG or zlib RGBA
 * wholly inside private memory (ZERO intermediate guest staging) and blits
 * straight into the guest DIB with atomic whole-request preflight! */
extern "C" int32_t kad1_decode_asset_to_dib(uint64_t req_va) {
  int32_t rc = 0;
  if ((rc = kwfex_cf_preflight_read_span(req_va, sizeof(kad1_decode_req_v1))) != 0) return rc;
  kad1_decode_req_v1 req;
  if ((rc = kwfex_cf_read_all(req_va, &req, sizeof(req))) != 0) return rc;
  if ((rc = validate_and_preflight_one(&req, req_va)) != 0) return rc;
  return execute_one_validated(&req, req_va, nullptr);
}

/* MULTI-ASSET BATCH PIPELINE: 1 Wasm crossing decodes & blits up to 32 PNG/zlib
 * assets with ATOMIC upfront write-preflight across ALL entries before mutating
 * a single guest pixel (COW_RO=-5/CODE_PAGE=-6 on asset #3 leaves #0..#2 clean!). */
extern "C" int32_t kad1_decode_batch_v1(uint64_t batch_req_va, uint64_t status_out_va) {
  int32_t rc = 0;
  int status_ok = 0;
  if (status_out_va != 0u) {
    if ((rc = kwfex_cf_preflight_write_span(status_out_va, 4u)) != 0) return rc;
    status_ok = 1;
  }
  if ((rc = kwfex_cf_preflight_read_span(batch_req_va, sizeof(kad1_batch_req_v1))) != 0) {
    if (status_ok) kwfex_cf_write_all(status_out_va, &rc, 4u);
    return rc;
  }
  if ((rc = kwfex_cf_preflight_write_span(batch_req_va + offsetof(kad1_batch_req_v1, out_decoded), 8u)) != 0) {
    if (status_ok) kwfex_cf_write_all(status_out_va, &rc, 4u);
    return rc;
  }

  kad1_batch_req_v1 breq;
  if ((rc = kwfex_cf_read_all(batch_req_va, &breq, sizeof(breq))) != 0) {
    if (status_ok) kwfex_cf_write_all(status_out_va, &rc, 4u);
    return rc;
  }
  if (breq.magic != KAD1_BATCH_MAGIC || breq.version != KAD1_VERSION ||
      breq.count == 0u || breq.count > KAD1_MAX_BATCH) {
    rc = -KWFEX_CF_ST_BAD_ARG;
    if (status_ok) kwfex_cf_write_all(status_out_va, &rc, 4u);
    return rc;
  }

  const uint64_t items_bytes = static_cast<uint64_t>(breq.count) * sizeof(kad1_decode_req_v1);
  if ((rc = kwfex_cf_preflight_read_span(breq.items_va, items_bytes)) != 0 ||
      (rc = kwfex_cf_read_all(breq.items_va, g_batch_items, static_cast<uint32_t>(items_bytes))) != 0) {
    if (status_ok) kwfex_cf_write_all(status_out_va, &rc, 4u);
    return rc;
  }

  /* Phase 1: Validate & preflight ALL entries BEFORE decoding/writing asset #0! */
  for (uint32_t i = 0u; i < breq.count; ++i) {
    const uint64_t eva = breq.items_va + static_cast<uint64_t>(i) * sizeof(kad1_decode_req_v1);
    if ((rc = validate_and_preflight_one(&g_batch_items[i], eva)) != 0) {
      if (status_ok) kwfex_cf_write_all(status_out_va, &rc, 4u);
      return rc;
    }
  }

  /* Phase 2: Execute ALL validated assets in one crossing! */
  uint32_t total_bytes = 0u;
  for (uint32_t i = 0u; i < breq.count; ++i) {
    const uint64_t eva = breq.items_va + static_cast<uint64_t>(i) * sizeof(kad1_decode_req_v1);
    if ((rc = execute_one_validated(&g_batch_items[i], eva, &total_bytes)) != 0) {
      if (status_ok) kwfex_cf_write_all(status_out_va, &rc, 4u);
      return rc;
    }
  }

  const uint32_t out_stats[2] = { breq.count, total_bytes };
  rc = kwfex_cf_write_all(batch_req_va + offsetof(kad1_batch_req_v1, out_decoded), out_stats, 8u);
  if (status_ok) kwfex_cf_write_all(status_out_va, &rc, 4u);
  return rc;
}

/* Raw guest-to-guest zlib 1.3.1 inflate + CRC-32 in ONE crossing (accelerates
 * desktop_doc_app archive_inflate + hash_verify with zero env.* imports!). */
extern "C" int32_t kad1_zlib_uncompress_v1(uint64_t req_va) {
  int32_t rc = 0;
  if ((rc = kwfex_cf_preflight_read_span(req_va, sizeof(kad1_zlib_req_v1))) != 0) return rc;
  if ((rc = kwfex_cf_preflight_write_span(req_va + offsetof(kad1_zlib_req_v1, out_len), 12u)) != 0) return rc;

  kad1_zlib_req_v1 req;
  if ((rc = kwfex_cf_read_all(req_va, &req, sizeof(req))) != 0) return rc;
  if (req.magic != KAD1_ZLIB_MAGIC || req.version != KAD1_VERSION) {
    rc = -KWFEX_CF_ST_BAD_ARG;
    kwfex_cf_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  if (req.src_len == 0u || req.src_len > KAD1_MAX_SRC_BYTES ||
      req.dst_cap == 0u || req.dst_cap > KAD1_MAX_DIB_BYTES) {
    rc = -KWFEX_CF_ST_OVERFLOW;
    kwfex_cf_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  if (kwfex_cf_ranges_overlap(req.src_va, req.src_len, req.dst_va, req.dst_cap)) {
    rc = -KWFEX_CF_ST_OVERLAP;
    kwfex_cf_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  if ((rc = kwfex_cf_preflight_read_span(req.src_va, req.src_len)) != 0 ||
      (rc = kwfex_cf_preflight_write_span(req.dst_va, req.dst_cap)) != 0) {
    kwfex_cf_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  if ((rc = kwfex_cf_read_all(req.src_va, g_src_buf, req.src_len)) != 0) {
    kwfex_cf_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }

  z_stream strm;
  volatile uint8_t *vs = reinterpret_cast<volatile uint8_t *>(&strm);
  for (size_t i = 0u; i < sizeof(strm); ++i) vs[i] = 0u;
  strm.zalloc = kwfex_z_priv_alloc;
  strm.zfree = kwfex_z_priv_free;
  strm.opaque = nullptr;
  strm.next_in = g_src_buf;
  strm.avail_in = req.src_len;
  strm.next_out = g_img_buf;
  strm.avail_out = req.dst_cap;

  if (inflateInit(&strm) != Z_OK) {
    rc = -40;
    kwfex_cf_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  const int zrc = inflate(&strm, Z_FINISH);
  const uint32_t out_len = static_cast<uint32_t>(strm.total_out);
  inflateEnd(&strm);
  if (zrc != Z_STREAM_END) {
    rc = -41;
    kwfex_cf_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }

  const uint32_t out_crc = static_cast<uint32_t>(crc32(0UL, g_img_buf, out_len));
  if ((rc = kwfex_cf_write_all(req.dst_va, g_img_buf, out_len)) != 0) {
    kwfex_cf_write_all(req_va + offsetof(kad1_zlib_req_v1, status_out), &rc, 4u);
    return rc;
  }
  const uint32_t out_meta[3] = { out_len, out_crc, 0u };
  return kwfex_cf_write_all(req_va + offsetof(kad1_zlib_req_v1, out_len), out_meta, 12u);
}
