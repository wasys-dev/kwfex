/* SPDX-License-Identifier: MIT */
#include "kwfex_libpng_thunk.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#ifdef KWFEX_LIBPNG_HOST_SERVICE
#include <png.h>
#endif

_Static_assert(KWFEX_LIBPNG_V1_REQ_BYTES == 56u, "request packet size");
_Static_assert(KWFEX_LIBPNG_V1_RESP_BYTES == 32u, "response packet size");
_Static_assert(KWFEX_LIBPNG_V1_MAX_PIXELS <= KWFEX_LIBPNG_V1_MAX_OUT_BYTES / 4u, "max out bytes");

typedef struct kwfex_libpng_atomic_stats {
  _Atomic uint64_t calls_total;
  _Atomic uint64_t thunk_ok;
  _Atomic uint64_t pixels_thunked;
  _Atomic uint64_t bytes_thunked;
  _Atomic uint64_t fallback_disabled;
  _Atomic uint64_t fallback_below_threshold;
  _Atomic uint64_t fallback_unavailable;
  _Atomic uint64_t fallback_unsupported;
  _Atomic uint64_t fallback_guest_fault;
  _Atomic uint64_t fallback_error;
  _Atomic uint64_t fallback_builtin_sw;
  _Atomic uint64_t bytes_fallback;
  _Atomic uint64_t copies_made;
  _Atomic int last_status;
  _Atomic uint16_t last_wire_status;
} kwfex_libpng_atomic_stats_t;

static pthread_mutex_t g_cfg_lock = PTHREAD_MUTEX_INITIALIZER;
static kwfex_libpng_thunk_config_t g_cfg;
#ifdef KWFEX_LIBPNG_ENABLE_TEST_HOOKS
static kwfex_libpng_test_transport_t g_test_tp;
#endif
static kwfex_libpng_atomic_stats_t g_stats;

static void stat_inc(_Atomic uint64_t *c, uint64_t d) {
  (void)atomic_fetch_add_explicit(c, d, memory_order_relaxed);
}

static void stat_set_status(uint16_t st) {
  atomic_store_explicit(&g_stats.last_status, (int)st, memory_order_relaxed);
  atomic_store_explicit(&g_stats.last_wire_status, st, memory_order_relaxed);
}

static void write_u16_le(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void write_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void write_u64_le(uint8_t *p, uint64_t v) {
  for (unsigned i = 0u; i < 8u; ++i) {
    p[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
  }
}

static uint16_t read_u16_le(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32_le(const uint8_t *p) {
  return (uint32_t)p[0] |
         ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p) {
  uint64_t v = 0u;
  for (unsigned i = 0u; i < 8u; ++i) {
    v |= ((uint64_t)p[i] << (i * 8u));
  }
  return v;
}

uint32_t kwfex_libpng_v1_format_bpp(uint16_t fmt) {
  switch (fmt) {
  case KWFEX_LIBPNG_V1_FMT_RGBA8:
  case KWFEX_LIBPNG_V1_FMT_BGRA8:
    return 4u;
  case KWFEX_LIBPNG_V1_FMT_RGB8:
    return 3u;
  case KWFEX_LIBPNG_V1_FMT_GRAY_ALPHA8:
    return 2u;
  default:
    return 0u;
  }
}

static int addr_wraps(uint64_t addr, uint32_t len) {
  return (len > 0u) && ((uint64_t)len > UINT64_MAX - addr);
}

uint16_t kwfex_libpng_v1_validate_request(const kwfex_libpng_v1_request_t *req) {
  if (!req) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
  }
  if (req->op_id != KWFEX_LIBPNG_V1_OP_DECODE_PNG_MEMORY &&
      req->op_id != KWFEX_LIBPNG_V1_OP_CONVERT_PIXELS) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_OP;
  }
  if ((req->flags & ~KWFEX_LIBPNG_V1_FLAG_PREMULTIPLY) != 0u) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_FLAGS;
  }
  if (req->dst_format != KWFEX_LIBPNG_V1_FMT_RGBA8 &&
      req->dst_format != KWFEX_LIBPNG_V1_FMT_BGRA8) {
    return KWFEX_LIBPNG_V1_STATUS_UNSUPPORTED_FORMAT;
  }
  if (addr_wraps(req->src_guest_addr, req->src_bytes) ||
      addr_wraps(req->dst_guest_addr, req->dst_bytes)) {
    return KWFEX_LIBPNG_V1_STATUS_ADDR_OVERFLOW;
  }
  if (req->dst_bytes == 0u || req->dst_bytes > KWFEX_LIBPNG_V1_MAX_OUT_BYTES) {
    return KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
  }
  if (req->op_id == KWFEX_LIBPNG_V1_OP_DECODE_PNG_MEMORY) {
    if (req->src_bytes == 0u || req->src_bytes > KWFEX_LIBPNG_V1_MAX_PNG_BYTES) {
      return KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
    }
    if (req->src_stride != 0u || req->src_format != KWFEX_LIBPNG_V1_FMT_NONE) {
      return KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
    }
    if ((req->width != 0u) != (req->height != 0u)) {
      return KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
    }
    if (req->width > KWFEX_LIBPNG_V1_MAX_DIM || req->height > KWFEX_LIBPNG_V1_MAX_DIM) {
      return KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
    }
    if (req->width > 0u) {
      uint64_t pixels = (uint64_t)req->width * (uint64_t)req->height;
      if (pixels > (uint64_t)KWFEX_LIBPNG_V1_MAX_PIXELS) {
        return KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
      }
      uint64_t min_row = (uint64_t)req->width * 4u;
      if ((uint64_t)req->dst_stride < min_row) {
        return KWFEX_LIBPNG_V1_STATUS_STRIDE_MISMATCH;
      }
      uint64_t needed = (uint64_t)req->dst_stride * (uint64_t)req->height;
      if (needed > (uint64_t)req->dst_bytes) {
        return KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
      }
    }
    return KWFEX_LIBPNG_V1_STATUS_OK;
  }

  /* OP_CONVERT_PIXELS */
  const uint32_t src_bpp = kwfex_libpng_v1_format_bpp(req->src_format);
  if (src_bpp == 0u) {
    return KWFEX_LIBPNG_V1_STATUS_UNSUPPORTED_FORMAT;
  }
  if (req->width == 0u || req->height == 0u ||
      req->width > KWFEX_LIBPNG_V1_MAX_DIM || req->height > KWFEX_LIBPNG_V1_MAX_DIM) {
    return KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
  }
  uint64_t pixels = (uint64_t)req->width * (uint64_t)req->height;
  if (pixels > (uint64_t)KWFEX_LIBPNG_V1_MAX_PIXELS) {
    return KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
  }
  uint64_t min_src_row = (uint64_t)req->width * (uint64_t)src_bpp;
  uint64_t min_dst_row = (uint64_t)req->width * 4u;
  if ((uint64_t)req->src_stride < min_src_row || (uint64_t)req->dst_stride < min_dst_row) {
    return KWFEX_LIBPNG_V1_STATUS_STRIDE_MISMATCH;
  }
  uint64_t src_need = (uint64_t)req->src_stride * (uint64_t)req->height;
  uint64_t dst_need = (uint64_t)req->dst_stride * (uint64_t)req->height;
  if (src_need > (uint64_t)req->src_bytes || dst_need > (uint64_t)req->dst_bytes ||
      src_need > (uint64_t)KWFEX_LIBPNG_V1_MAX_OUT_BYTES ||
      dst_need > (uint64_t)KWFEX_LIBPNG_V1_MAX_OUT_BYTES) {
    return KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
  }
  return KWFEX_LIBPNG_V1_STATUS_OK;
}

uint16_t kwfex_libpng_v1_encode_request(
    uint8_t *dst,
    uint32_t dst_capacity,
    const kwfex_libpng_v1_request_t *req) {
  if (!dst || !req) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
  }
  if (dst_capacity < KWFEX_LIBPNG_V1_REQ_BYTES) {
    return KWFEX_LIBPNG_V1_STATUS_TRUNCATED_PACKET;
  }
  uint16_t vst = kwfex_libpng_v1_validate_request(req);
  if (vst != KWFEX_LIBPNG_V1_STATUS_OK) {
    return vst;
  }

  dst[0] = KWFEX_LIBPNG_V1_MAGIC_0;
  dst[1] = KWFEX_LIBPNG_V1_MAGIC_1;
  dst[2] = KWFEX_LIBPNG_V1_MAGIC_2;
  dst[3] = KWFEX_LIBPNG_V1_MAGIC_3;
  write_u16_le(dst + 4, KWFEX_LIBPNG_V1_ABI_VERSION);
  write_u16_le(dst + 6, req->op_id);
  write_u32_le(dst + 8, req->flags);
  write_u32_le(dst + 12, KWFEX_LIBPNG_V1_REQ_BYTES);
  write_u64_le(dst + 16, req->src_guest_addr);
  write_u32_le(dst + 24, req->src_bytes);
  write_u32_le(dst + 28, req->src_stride);
  write_u64_le(dst + 32, req->dst_guest_addr);
  write_u32_le(dst + 40, req->dst_bytes);
  write_u32_le(dst + 44, req->dst_stride);
  write_u16_le(dst + 48, req->src_format);
  write_u16_le(dst + 50, req->dst_format);
  write_u16_le(dst + 52, req->width);
  write_u16_le(dst + 54, req->height);
  return KWFEX_LIBPNG_V1_STATUS_OK;
}

uint16_t kwfex_libpng_v1_decode_request(
    const uint8_t *src,
    uint32_t src_bytes,
    kwfex_libpng_v1_request_t *out_req) {
  if (!src || !out_req) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
  }
  if (src_bytes < KWFEX_LIBPNG_V1_REQ_BYTES) {
    return KWFEX_LIBPNG_V1_STATUS_TRUNCATED_PACKET;
  }
  if (src_bytes != KWFEX_LIBPNG_V1_REQ_BYTES) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_PACKET_SIZE;
  }
  if (src[0] != KWFEX_LIBPNG_V1_MAGIC_0 || src[1] != KWFEX_LIBPNG_V1_MAGIC_1 ||
      src[2] != KWFEX_LIBPNG_V1_MAGIC_2 || src[3] != KWFEX_LIBPNG_V1_MAGIC_3) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_MAGIC;
  }
  if (read_u16_le(src + 4) != KWFEX_LIBPNG_V1_ABI_VERSION) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_VERSION;
  }
  if (read_u32_le(src + 12) != KWFEX_LIBPNG_V1_REQ_BYTES) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_PACKET_SIZE;
  }

  kwfex_libpng_v1_request_t r;
  r.op_id = read_u16_le(src + 6);
  r.flags = read_u32_le(src + 8);
  r.src_guest_addr = read_u64_le(src + 16);
  r.src_bytes = read_u32_le(src + 24);
  r.src_stride = read_u32_le(src + 28);
  r.dst_guest_addr = read_u64_le(src + 32);
  r.dst_bytes = read_u32_le(src + 40);
  r.dst_stride = read_u32_le(src + 44);
  r.src_format = read_u16_le(src + 48);
  r.dst_format = read_u16_le(src + 50);
  r.width = read_u16_le(src + 52);
  r.height = read_u16_le(src + 54);

  uint16_t vst = kwfex_libpng_v1_validate_request(&r);
  if (vst != KWFEX_LIBPNG_V1_STATUS_OK) {
    return vst;
  }
  *out_req = r;
  return KWFEX_LIBPNG_V1_STATUS_OK;
}

uint16_t kwfex_libpng_v1_encode_response(
    uint8_t *dst,
    uint32_t dst_capacity,
    const kwfex_libpng_v1_response_t *resp) {
  if (!dst || !resp) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
  }
  if (dst_capacity < KWFEX_LIBPNG_V1_RESP_BYTES) {
    return KWFEX_LIBPNG_V1_STATUS_TRUNCATED_PACKET;
  }
  if (resp->status > KWFEX_LIBPNG_V1_STATUS_MAX) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
  }

  const int ok = (resp->status == KWFEX_LIBPNG_V1_STATUS_OK);
  dst[0] = KWFEX_LIBPNG_V1_MAGIC_0;
  dst[1] = KWFEX_LIBPNG_V1_MAGIC_1;
  dst[2] = KWFEX_LIBPNG_V1_MAGIC_2;
  dst[3] = KWFEX_LIBPNG_V1_MAGIC_3;
  write_u16_le(dst + 4, KWFEX_LIBPNG_V1_ABI_VERSION);
  write_u16_le(dst + 6, resp->status);
  write_u16_le(dst + 8, resp->op_id);
  write_u16_le(dst + 10, 0u);
  write_u32_le(dst + 12, KWFEX_LIBPNG_V1_RESP_BYTES);
  write_u32_le(dst + 16, ok ? resp->out_width : 0u);
  write_u32_le(dst + 20, ok ? resp->out_height : 0u);
  write_u32_le(dst + 24, ok ? resp->out_stride : 0u);
  write_u32_le(dst + 28, ok ? resp->bytes_written : 0u);
  return KWFEX_LIBPNG_V1_STATUS_OK;
}

uint16_t kwfex_libpng_v1_decode_response(
    const uint8_t *src,
    uint32_t src_bytes,
    uint16_t expected_op_id,
    kwfex_libpng_v1_response_t *out_resp) {
  if (!src || !out_resp) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
  }
  memset(out_resp, 0, sizeof(*out_resp));
  out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;

  if (src_bytes < KWFEX_LIBPNG_V1_RESP_BYTES) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_TRUNCATED_PACKET;
    return out_resp->status;
  }
  if (src_bytes != KWFEX_LIBPNG_V1_RESP_BYTES) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_PACKET_SIZE;
    return out_resp->status;
  }
  if (src[0] != KWFEX_LIBPNG_V1_MAGIC_0 || src[1] != KWFEX_LIBPNG_V1_MAGIC_1 ||
      src[2] != KWFEX_LIBPNG_V1_MAGIC_2 || src[3] != KWFEX_LIBPNG_V1_MAGIC_3) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_MAGIC;
    return out_resp->status;
  }
  if (read_u16_le(src + 4) != KWFEX_LIBPNG_V1_ABI_VERSION) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_VERSION;
    return out_resp->status;
  }
  const uint16_t status = read_u16_le(src + 6);
  const uint16_t op_id = read_u16_le(src + 8);
  const uint16_t reserved = read_u16_le(src + 10);
  const uint32_t resp_bytes = read_u32_le(src + 12);
  const uint32_t out_w = read_u32_le(src + 16);
  const uint32_t out_h = read_u32_le(src + 20);
  const uint32_t out_s = read_u32_le(src + 24);
  const uint32_t written = read_u32_le(src + 28);

  if (reserved != 0u) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_FLAGS;
    return out_resp->status;
  }
  if (resp_bytes != KWFEX_LIBPNG_V1_RESP_BYTES) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_PACKET_SIZE;
    return out_resp->status;
  }
  if (status > KWFEX_LIBPNG_V1_STATUS_MAX) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
    return out_resp->status;
  }
  if (status == KWFEX_LIBPNG_V1_STATUS_OK && op_id != expected_op_id) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_OP;
    return out_resp->status;
  }
  if (op_id != 0u && expected_op_id != 0u && op_id != expected_op_id) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_OP;
    return out_resp->status;
  }
  /* Contract rule: all output payload fields MUST be zero when status != OK. */
  if (status != KWFEX_LIBPNG_V1_STATUS_OK &&
      (out_w != 0u || out_h != 0u || out_s != 0u || written != 0u)) {
    out_resp->status = KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
    return out_resp->status;
  }

  out_resp->status = status;
  out_resp->op_id = op_id;
  out_resp->out_width = out_w;
  out_resp->out_height = out_h;
  out_resp->out_stride = out_s;
  out_resp->bytes_written = written;
  return KWFEX_LIBPNG_V1_STATUS_OK;
}

static uint8_t premul_u8(uint8_t c, uint8_t a) {
  return (uint8_t)(((uint32_t)c * (uint32_t)a + 127u) / 255u);
}

uint16_t kwfex_libpng_v1_convert_pixels_ref(
    const uint8_t *src,
    uint32_t src_bytes,
    uint32_t src_stride,
    uint16_t src_format,
    uint8_t *dst,
    uint32_t dst_bytes,
    uint32_t dst_stride,
    uint16_t dst_format,
    uint32_t width,
    uint32_t height,
    uint32_t flags,
    uint32_t *out_bytes_written) {
  if (out_bytes_written) *out_bytes_written = 0u;
  if (!src || !dst) {
    return KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
  }
  if (width > KWFEX_LIBPNG_V1_MAX_DIM || height > KWFEX_LIBPNG_V1_MAX_DIM) {
    return KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
  }

  kwfex_libpng_v1_request_t r;
  r.op_id = KWFEX_LIBPNG_V1_OP_CONVERT_PIXELS;
  r.flags = flags;
  r.src_guest_addr = (uint64_t)(uintptr_t)src;
  r.src_bytes = src_bytes;
  r.src_stride = src_stride;
  r.dst_guest_addr = (uint64_t)(uintptr_t)dst;
  r.dst_bytes = dst_bytes;
  r.dst_stride = dst_stride;
  r.src_format = src_format;
  r.dst_format = dst_format;
  r.width = (uint16_t)width;
  r.height = (uint16_t)height;

  uint16_t vst = kwfex_libpng_v1_validate_request(&r);
  if (vst != KWFEX_LIBPNG_V1_STATUS_OK) {
    return vst;
  }

  const int premul = (flags & KWFEX_LIBPNG_V1_FLAG_PREMULTIPLY) != 0u;
  const int dst_bgra = (dst_format == KWFEX_LIBPNG_V1_FMT_BGRA8);
  const uint32_t src_bpp = kwfex_libpng_v1_format_bpp(src_format);

  for (uint32_t y = 0u; y < height; ++y) {
    const uint8_t *sp = src + (size_t)y * (size_t)src_stride;
    uint8_t *dp = dst + (size_t)y * (size_t)dst_stride;
    for (uint32_t x = 0u; x < width; ++x) {
      uint8_t cr = 0u, cg = 0u, cb = 0u, ca = 255u;
      const uint8_t *px = sp + (size_t)x * (size_t)src_bpp;
      switch (src_format) {
      case KWFEX_LIBPNG_V1_FMT_RGBA8:
        cr = px[0]; cg = px[1]; cb = px[2]; ca = px[3];
        break;
      case KWFEX_LIBPNG_V1_FMT_BGRA8:
        cb = px[0]; cg = px[1]; cr = px[2]; ca = px[3];
        break;
      case KWFEX_LIBPNG_V1_FMT_RGB8:
        cr = px[0]; cg = px[1]; cb = px[2]; ca = 255u;
        break;
      case KWFEX_LIBPNG_V1_FMT_GRAY_ALPHA8:
        cr = cg = cb = px[0]; ca = px[1];
        break;
      default:
        return KWFEX_LIBPNG_V1_STATUS_UNSUPPORTED_FORMAT;
      }
      if (premul && ca != 255u) {
        cr = premul_u8(cr, ca);
        cg = premul_u8(cg, ca);
        cb = premul_u8(cb, ca);
      }
      uint8_t *out = dp + (size_t)x * 4u;
      if (dst_bgra) {
        out[0] = cb; out[1] = cg; out[2] = cr; out[3] = ca;
      } else {
        out[0] = cr; out[1] = cg; out[2] = cb; out[3] = ca;
      }
    }
  }
  if (out_bytes_written) {
    *out_bytes_written = dst_stride * height;
  }
  return KWFEX_LIBPNG_V1_STATUS_OK;
}

static void snapshot_config(
    kwfex_libpng_thunk_config_t *cfg_out,
    kwfex_libpng_transport_t *tp_out) {
  pthread_mutex_lock(&g_cfg_lock);
  *cfg_out = g_cfg;
  *tp_out = g_cfg.transport;
#ifdef KWFEX_LIBPNG_ENABLE_TEST_HOOKS
  if (g_test_tp.submit_packet) {
    tp_out->ctx = g_test_tp.ctx;
    tp_out->submit_packet = g_test_tp.submit_packet;
  }
#endif
  pthread_mutex_unlock(&g_cfg_lock);
}

static void count_fallback_status(uint16_t st, uint64_t bytes) {
  stat_inc(&g_stats.bytes_fallback, bytes);
  stat_set_status(st);
  switch (st) {
  case KWFEX_LIBPNG_V1_STATUS_DISABLED:
    stat_inc(&g_stats.fallback_disabled, 1u);
    break;
  case KWFEX_LIBPNG_V1_STATUS_UNAVAILABLE:
    stat_inc(&g_stats.fallback_unavailable, 1u);
    break;
  case KWFEX_LIBPNG_V1_STATUS_UNSUPPORTED_FORMAT:
    stat_inc(&g_stats.fallback_unsupported, 1u);
    break;
  case KWFEX_LIBPNG_V1_STATUS_GUEST_FAULT:
    stat_inc(&g_stats.fallback_guest_fault, 1u);
    break;
  default:
    stat_inc(&g_stats.fallback_error, 1u);
    break;
  }
}

void kwfex_libpng_thunk_reset(void) {
  pthread_mutex_lock(&g_cfg_lock);
  memset(&g_cfg, 0, sizeof(g_cfg));
#ifdef KWFEX_LIBPNG_ENABLE_TEST_HOOKS
  memset(&g_test_tp, 0, sizeof(g_test_tp));
#endif
  pthread_mutex_unlock(&g_cfg_lock);

  atomic_store_explicit(&g_stats.calls_total, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.thunk_ok, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.pixels_thunked, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.bytes_thunked, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_disabled, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_below_threshold, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_unavailable, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_unsupported, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_guest_fault, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_error, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_builtin_sw, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.bytes_fallback, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.copies_made, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.last_status, 0, memory_order_relaxed);
  atomic_store_explicit(&g_stats.last_wire_status, 0u, memory_order_relaxed);
}

int kwfex_libpng_thunk_configure(const kwfex_libpng_thunk_config_t *cfg) {
  if (!cfg) {
    return (int)KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
  }
  pthread_mutex_lock(&g_cfg_lock);
  g_cfg = *cfg;
  pthread_mutex_unlock(&g_cfg_lock);
  return (int)KWFEX_LIBPNG_V1_STATUS_OK;
}

void kwfex_libpng_thunk_get_stats(kwfex_libpng_thunk_stats_t *out_stats) {
  if (!out_stats) {
    return;
  }
  out_stats->calls_total = atomic_load_explicit(&g_stats.calls_total, memory_order_relaxed);
  out_stats->thunk_ok = atomic_load_explicit(&g_stats.thunk_ok, memory_order_relaxed);
  out_stats->pixels_thunked = atomic_load_explicit(&g_stats.pixels_thunked, memory_order_relaxed);
  out_stats->bytes_thunked = atomic_load_explicit(&g_stats.bytes_thunked, memory_order_relaxed);
  out_stats->fallback_disabled = atomic_load_explicit(&g_stats.fallback_disabled, memory_order_relaxed);
  out_stats->fallback_below_threshold = atomic_load_explicit(&g_stats.fallback_below_threshold, memory_order_relaxed);
  out_stats->fallback_unavailable = atomic_load_explicit(&g_stats.fallback_unavailable, memory_order_relaxed);
  out_stats->fallback_unsupported = atomic_load_explicit(&g_stats.fallback_unsupported, memory_order_relaxed);
  out_stats->fallback_guest_fault = atomic_load_explicit(&g_stats.fallback_guest_fault, memory_order_relaxed);
  out_stats->fallback_error = atomic_load_explicit(&g_stats.fallback_error, memory_order_relaxed);
  out_stats->fallback_builtin_sw = atomic_load_explicit(&g_stats.fallback_builtin_sw, memory_order_relaxed);
  out_stats->bytes_fallback = atomic_load_explicit(&g_stats.bytes_fallback, memory_order_relaxed);
  out_stats->copies_made = atomic_load_explicit(&g_stats.copies_made, memory_order_relaxed);
  out_stats->last_status = atomic_load_explicit(&g_stats.last_status, memory_order_relaxed);
  out_stats->last_wire_status = atomic_load_explicit(&g_stats.last_wire_status, memory_order_relaxed);
}

#ifdef KWFEX_LIBPNG_ENABLE_TEST_HOOKS
int kwfex_libpng_thunk_set_test_transport(const kwfex_libpng_test_transport_t *tp) {
  pthread_mutex_lock(&g_cfg_lock);
  if (tp) {
    g_test_tp = *tp;
  } else {
    memset(&g_test_tp, 0, sizeof(g_test_tp));
  }
  pthread_mutex_unlock(&g_cfg_lock);
  return (int)KWFEX_LIBPNG_V1_STATUS_OK;
}

void kwfex_libpng_thunk_clear_test_transport(void) {
  pthread_mutex_lock(&g_cfg_lock);
  memset(&g_test_tp, 0, sizeof(g_test_tp));
  pthread_mutex_unlock(&g_cfg_lock);
}
#endif /* KWFEX_LIBPNG_ENABLE_TEST_HOOKS */

uint16_t kwfex_libpng_thunk_convert_pixels_ex(
    const uint8_t *src,
    uint32_t src_bytes,
    uint32_t src_stride,
    uint16_t src_format,
    uint8_t *dst,
    uint32_t dst_bytes,
    uint32_t dst_stride,
    uint16_t dst_format,
    uint32_t width,
    uint32_t height,
    uint32_t flags,
    kwfex_libpng_v1_response_t *out_resp) {
  const int saved_errno = errno;
  kwfex_libpng_thunk_config_t cfg;
  kwfex_libpng_transport_t tp;
  kwfex_libpng_v1_response_t local_resp;
  memset(&local_resp, 0, sizeof(local_resp));
  local_resp.op_id = KWFEX_LIBPNG_V1_OP_CONVERT_PIXELS;

  snapshot_config(&cfg, &tp);
  stat_inc(&g_stats.calls_total, 1u);

  if (!src || !dst) {
    local_resp.status = KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
    count_fallback_status(local_resp.status, 0u);
    goto out;
  }
  if (width > KWFEX_LIBPNG_V1_MAX_DIM || height > KWFEX_LIBPNG_V1_MAX_DIM) {
    local_resp.status = KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
    count_fallback_status(local_resp.status, 0u);
    goto out;
  }

  kwfex_libpng_v1_request_t req;
  req.op_id = KWFEX_LIBPNG_V1_OP_CONVERT_PIXELS;
  req.flags = flags;
  req.src_guest_addr = (uint64_t)(uintptr_t)src;
  req.src_bytes = src_bytes;
  req.src_stride = src_stride;
  req.dst_guest_addr = (uint64_t)(uintptr_t)dst;
  req.dst_bytes = dst_bytes;
  req.dst_stride = dst_stride;
  req.src_format = src_format;
  req.dst_format = dst_format;
  req.width = (uint16_t)width;
  req.height = (uint16_t)height;

  uint16_t vst = kwfex_libpng_v1_validate_request(&req);
  if (vst != KWFEX_LIBPNG_V1_STATUS_OK) {
    local_resp.status = vst;
    count_fallback_status(vst, 0u);
    goto out;
  }

  const uint64_t pixels = (uint64_t)width * (uint64_t)height;
  const uint64_t dst_written_est = (uint64_t)dst_stride * (uint64_t)height;

  if (!cfg.enabled) {
    uint32_t written = 0u;
    uint16_t rc = kwfex_libpng_v1_convert_pixels_ref(
        src, src_bytes, src_stride, src_format,
        dst, dst_bytes, dst_stride, dst_format,
        width, height, flags, &written);
    local_resp.status = (rc == KWFEX_LIBPNG_V1_STATUS_OK) ? KWFEX_LIBPNG_V1_STATUS_DISABLED : rc;
    count_fallback_status(local_resp.status, dst_written_est);
    goto out;
  }
  if (cfg.min_pixels > 0u && pixels < (uint64_t)cfg.min_pixels) {
    uint32_t written = 0u;
    (void)kwfex_libpng_v1_convert_pixels_ref(
        src, src_bytes, src_stride, src_format,
        dst, dst_bytes, dst_stride, dst_format,
        width, height, flags, &written);
    stat_inc(&g_stats.fallback_below_threshold, 1u);
    stat_inc(&g_stats.bytes_fallback, dst_written_est);
    local_resp.status = KWFEX_LIBPNG_V1_STATUS_DISABLED;
    stat_set_status(local_resp.status);
    goto out;
  }
  if (!tp.submit_packet) {
    uint32_t written = 0u;
    (void)kwfex_libpng_v1_convert_pixels_ref(
        src, src_bytes, src_stride, src_format,
        dst, dst_bytes, dst_stride, dst_format,
        width, height, flags, &written);
    local_resp.status = KWFEX_LIBPNG_V1_STATUS_UNAVAILABLE;
    count_fallback_status(local_resp.status, dst_written_est);
    goto out;
  }

  uint8_t req_pkt[KWFEX_LIBPNG_V1_REQ_BYTES];
  uint8_t resp_pkt[KWFEX_LIBPNG_V1_RESP_BYTES];
  uint32_t resp_len = 0u;
  uint16_t enc = kwfex_libpng_v1_encode_request(req_pkt, sizeof(req_pkt), &req);
  if (enc != KWFEX_LIBPNG_V1_STATUS_OK) {
    uint32_t written = 0u;
    (void)kwfex_libpng_v1_convert_pixels_ref(
        src, src_bytes, src_stride, src_format,
        dst, dst_bytes, dst_stride, dst_format,
        width, height, flags, &written);
    local_resp.status = enc;
    count_fallback_status(enc, dst_written_est);
    goto out;
  }

  int trc = tp.submit_packet(tp.ctx, req_pkt, KWFEX_LIBPNG_V1_REQ_BYTES, resp_pkt, &resp_len);
  if (trc != 0) {
    uint32_t written = 0u;
    (void)kwfex_libpng_v1_convert_pixels_ref(
        src, src_bytes, src_stride, src_format,
        dst, dst_bytes, dst_stride, dst_format,
        width, height, flags, &written);
    local_resp.status = (trc > 0) ? KWFEX_LIBPNG_V1_STATUS_UNAVAILABLE : KWFEX_LIBPNG_V1_STATUS_DECODE_ERROR;
    count_fallback_status(local_resp.status, dst_written_est);
    goto out;
  }

  uint16_t dec = kwfex_libpng_v1_decode_response(
      resp_pkt, resp_len, KWFEX_LIBPNG_V1_OP_CONVERT_PIXELS, &local_resp);
  if (dec != KWFEX_LIBPNG_V1_STATUS_OK || local_resp.status != KWFEX_LIBPNG_V1_STATUS_OK) {
    uint16_t fail = (dec != KWFEX_LIBPNG_V1_STATUS_OK) ? dec : local_resp.status;
    uint32_t written = 0u;
    (void)kwfex_libpng_v1_convert_pixels_ref(
        src, src_bytes, src_stride, src_format,
        dst, dst_bytes, dst_stride, dst_format,
        width, height, flags, &written);
    local_resp.status = fail;
    count_fallback_status(fail, dst_written_est);
    goto out;
  }

  stat_inc(&g_stats.thunk_ok, 1u);
  stat_inc(&g_stats.pixels_thunked, pixels);
  stat_inc(&g_stats.bytes_thunked, (uint64_t)local_resp.bytes_written);
  stat_set_status(KWFEX_LIBPNG_V1_STATUS_OK);

out:
  if (out_resp) {
    *out_resp = local_resp;
  }
  errno = saved_errno;
  return local_resp.status;
}

uint16_t kwfex_libpng_thunk_try_decode_memory(
    const uint8_t *png_data,
    uint32_t png_bytes,
    uint8_t *dst,
    uint32_t dst_bytes,
    uint32_t dst_stride,
    uint16_t dst_format,
    uint16_t expected_width,
    uint16_t expected_height,
    uint32_t flags,
    kwfex_libpng_v1_response_t *out_resp) {
  const int saved_errno = errno;
  kwfex_libpng_thunk_config_t cfg;
  kwfex_libpng_transport_t tp;
  kwfex_libpng_v1_response_t local_resp;
  memset(&local_resp, 0, sizeof(local_resp));
  local_resp.op_id = KWFEX_LIBPNG_V1_OP_DECODE_PNG_MEMORY;

  snapshot_config(&cfg, &tp);
  stat_inc(&g_stats.calls_total, 1u);

  if (!png_data || !dst) {
    local_resp.status = KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT;
    count_fallback_status(local_resp.status, 0u);
    goto out;
  }

  kwfex_libpng_v1_request_t req;
  req.op_id = KWFEX_LIBPNG_V1_OP_DECODE_PNG_MEMORY;
  req.flags = flags;
  req.src_guest_addr = (uint64_t)(uintptr_t)png_data;
  req.src_bytes = png_bytes;
  req.src_stride = 0u;
  req.dst_guest_addr = (uint64_t)(uintptr_t)dst;
  req.dst_bytes = dst_bytes;
  req.dst_stride = dst_stride;
  req.src_format = KWFEX_LIBPNG_V1_FMT_NONE;
  req.dst_format = dst_format;
  req.width = expected_width;
  req.height = expected_height;

  uint16_t vst = kwfex_libpng_v1_validate_request(&req);
  if (vst != KWFEX_LIBPNG_V1_STATUS_OK) {
    local_resp.status = vst;
    count_fallback_status(vst, 0u);
    goto out;
  }

  if (!cfg.enabled) {
    local_resp.status = KWFEX_LIBPNG_V1_STATUS_DISABLED;
    count_fallback_status(local_resp.status, (uint64_t)dst_bytes);
    goto out;
  }
  const uint64_t pixels = (uint64_t)expected_width * (uint64_t)expected_height;
  if ((cfg.min_png_bytes > 0u && png_bytes < cfg.min_png_bytes) ||
      (cfg.min_pixels > 0u && pixels > 0u && pixels < (uint64_t)cfg.min_pixels)) {
    stat_inc(&g_stats.fallback_below_threshold, 1u);
    stat_inc(&g_stats.bytes_fallback, (uint64_t)dst_bytes);
    local_resp.status = KWFEX_LIBPNG_V1_STATUS_DISABLED;
    stat_set_status(local_resp.status);
    goto out;
  }
  if (!tp.submit_packet) {
    local_resp.status = KWFEX_LIBPNG_V1_STATUS_UNAVAILABLE;
    count_fallback_status(local_resp.status, (uint64_t)dst_bytes);
    goto out;
  }

  uint8_t req_pkt[KWFEX_LIBPNG_V1_REQ_BYTES];
  uint8_t resp_pkt[KWFEX_LIBPNG_V1_RESP_BYTES];
  uint32_t resp_len = 0u;
  uint16_t enc = kwfex_libpng_v1_encode_request(req_pkt, sizeof(req_pkt), &req);
  if (enc != KWFEX_LIBPNG_V1_STATUS_OK) {
    local_resp.status = enc;
    count_fallback_status(enc, (uint64_t)dst_bytes);
    goto out;
  }

  int trc = tp.submit_packet(tp.ctx, req_pkt, KWFEX_LIBPNG_V1_REQ_BYTES, resp_pkt, &resp_len);
  if (trc != 0) {
    local_resp.status = (trc > 0) ? KWFEX_LIBPNG_V1_STATUS_UNAVAILABLE : KWFEX_LIBPNG_V1_STATUS_DECODE_ERROR;
    count_fallback_status(local_resp.status, (uint64_t)dst_bytes);
    goto out;
  }

  uint16_t dec = kwfex_libpng_v1_decode_response(
      resp_pkt, resp_len, KWFEX_LIBPNG_V1_OP_DECODE_PNG_MEMORY, &local_resp);
  if (dec != KWFEX_LIBPNG_V1_STATUS_OK || local_resp.status != KWFEX_LIBPNG_V1_STATUS_OK) {
    uint16_t fail = (dec != KWFEX_LIBPNG_V1_STATUS_OK) ? dec : local_resp.status;
    memset(&local_resp, 0, sizeof(local_resp));
    local_resp.op_id = KWFEX_LIBPNG_V1_OP_DECODE_PNG_MEMORY;
    local_resp.status = fail;
    count_fallback_status(fail, (uint64_t)dst_bytes);
    goto out;
  }

  stat_inc(&g_stats.thunk_ok, 1u);
  stat_inc(&g_stats.pixels_thunked, (uint64_t)local_resp.out_width * (uint64_t)local_resp.out_height);
  stat_inc(&g_stats.bytes_thunked, (uint64_t)local_resp.bytes_written);
  stat_set_status(KWFEX_LIBPNG_V1_STATUS_OK);

out:
  if (out_resp) {
    *out_resp = local_resp;
  }
  errno = saved_errno;
  return local_resp.status;
}

#ifdef KWFEX_LIBPNG_HOST_SERVICE
void kwfex_libpng_v1_host_service_handle(
    const uint8_t *req_bytes,
    uint32_t req_len,
    uint8_t resp_out[KWFEX_LIBPNG_V1_RESP_BYTES],
    uint32_t *resp_len_out,
    uint64_t *out_copies_made) {
  if (out_copies_made) *out_copies_made = 0u;
  if (resp_len_out) *resp_len_out = 0u;
  kwfex_libpng_v1_response_t resp;
  memset(&resp, 0, sizeof(resp));

  kwfex_libpng_v1_request_t req;
  uint16_t dec = kwfex_libpng_v1_decode_request(req_bytes, req_len, &req);
  if (dec != KWFEX_LIBPNG_V1_STATUS_OK) {
    resp.status = dec;
    resp.op_id = (req_len >= 8u) ? read_u16_le(req_bytes + 6) : 0u;
    if (kwfex_libpng_v1_encode_response(resp_out, KWFEX_LIBPNG_V1_RESP_BYTES, &resp) == KWFEX_LIBPNG_V1_STATUS_OK &&
        resp_len_out) {
      *resp_len_out = KWFEX_LIBPNG_V1_RESP_BYTES;
    }
    return;
  }

  resp.op_id = req.op_id;
  const uint8_t *src = (const uint8_t *)(uintptr_t)req.src_guest_addr;
  uint8_t *dst = (uint8_t *)(uintptr_t)req.dst_guest_addr;

  if (req.op_id == KWFEX_LIBPNG_V1_OP_CONVERT_PIXELS) {
    uint32_t written = 0u;
    uint16_t st = kwfex_libpng_v1_convert_pixels_ref(
        src, req.src_bytes, req.src_stride, req.src_format,
        dst, req.dst_bytes, req.dst_stride, req.dst_format,
        req.width, req.height, req.flags, &written);
    resp.status = st;
    if (st == KWFEX_LIBPNG_V1_STATUS_OK) {
      resp.out_width = req.width;
      resp.out_height = req.height;
      resp.out_stride = req.dst_stride;
      resp.bytes_written = written;
      /* Single row-by-row transform directly into caller-owned dst: zero extra staging copy. */
      if (out_copies_made) *out_copies_made = 0u;
    }
  } else {
    /* OP_DECODE_PNG_MEMORY using real libpng simplified API directly into dst (zero extra staging copy when straight). */
    png_image img;
    memset(&img, 0, sizeof(img));
    img.version = PNG_IMAGE_VERSION;
    if (!png_image_begin_read_from_memory(&img, src, (size_t)req.src_bytes)) {
      resp.status = KWFEX_LIBPNG_V1_STATUS_DECODE_ERROR;
    } else if (img.width == 0u || img.height == 0u ||
               img.width > KWFEX_LIBPNG_V1_MAX_DIM || img.height > KWFEX_LIBPNG_V1_MAX_DIM ||
               (uint64_t)img.width * (uint64_t)img.height > (uint64_t)KWFEX_LIBPNG_V1_MAX_PIXELS) {
      png_image_free(&img);
      resp.status = KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
    } else if ((req.width != 0u && img.width != req.width) ||
               (req.height != 0u && img.height != req.height)) {
      png_image_free(&img);
      resp.status = KWFEX_LIBPNG_V1_STATUS_STRIDE_MISMATCH;
    } else {
      const uint32_t out_stride = (req.dst_stride != 0u) ? req.dst_stride : (img.width * 4u);
      const uint64_t need = (uint64_t)out_stride * (uint64_t)img.height;
      if ((uint64_t)out_stride < (uint64_t)img.width * 4u) {
        png_image_free(&img);
        resp.status = KWFEX_LIBPNG_V1_STATUS_STRIDE_MISMATCH;
      } else if (need > (uint64_t)req.dst_bytes || need > (uint64_t)KWFEX_LIBPNG_V1_MAX_OUT_BYTES) {
        png_image_free(&img);
        resp.status = KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED;
      } else {
        img.format = (req.dst_format == KWFEX_LIBPNG_V1_FMT_BGRA8)
            ? PNG_FORMAT_BGRA
            : PNG_FORMAT_RGBA;
        if (!png_image_finish_read(&img, NULL, dst, (png_int_32)out_stride, NULL)) {
          png_image_free(&img);
          resp.status = KWFEX_LIBPNG_V1_STATUS_DECODE_ERROR;
        } else {
          if ((req.flags & KWFEX_LIBPNG_V1_FLAG_PREMULTIPLY) != 0u) {
            /* In-place premultiply directly in caller dst: zero extra buffer copy. */
            for (uint32_t y = 0u; y < img.height; ++y) {
              uint8_t *row = dst + (size_t)y * (size_t)out_stride;
              for (uint32_t x = 0u; x < img.width; ++x) {
                uint8_t *px = row + (size_t)x * 4u;
                if (px[3] != 255u) {
                  px[0] = premul_u8(px[0], px[3]);
                  px[1] = premul_u8(px[1], px[3]);
                  px[2] = premul_u8(px[2], px[3]);
                }
              }
            }
          }
          resp.status = KWFEX_LIBPNG_V1_STATUS_OK;
          resp.out_width = img.width;
          resp.out_height = img.height;
          resp.out_stride = out_stride;
          resp.bytes_written = (uint32_t)need;
          /* 1 logical decode write directly into caller-owned dst buffer (no intermediate staging copy). */
          if (out_copies_made) *out_copies_made = 0u;
        }
      }
    }
  }

  if (kwfex_libpng_v1_encode_response(resp_out, KWFEX_LIBPNG_V1_RESP_BYTES, &resp) == KWFEX_LIBPNG_V1_STATUS_OK &&
      resp_len_out) {
    *resp_len_out = KWFEX_LIBPNG_V1_RESP_BYTES;
  }
}
#endif /* KWFEX_LIBPNG_HOST_SERVICE */
