/* SPDX-License-Identifier: MIT */
/*
 * Standalone freestanding bounded pixel-conversion service for Wasm32/Wasm64.
 * Zero libc, OS, heap, or call_indirect dependencies.
 *
 * Consumes an exact 56-byte LE "KWPN" v1 request and writes an exact 32-byte
 * LE response (all output fields zeroed on any non-OK status).
 *
 * - OP_CONVERT_PIXELS (2): full bounded row-by-row conversion/blit
 *   (RGBA8 <-> BGRA8, RGB8 -> RGBA8/BGRA8, GRAY_ALPHA8 -> RGBA8/BGRA8,
 *   optional FLAG_PREMULTIPLY) with zero extra staging copies.
 * - OP_DECODE_PNG_MEMORY (1): returns UNSUPPORTED_FORMAT unless a freestanding
 *   libpng Wasm sysroot is linked via KWFEX_LIBPNG_SVC_HAVE_LIBPNG.
 */
#include <stddef.h>
#include <stdint.h>

#define KWPN_ABI_VER        UINT16_C(1)
#define KWPN_REQ_BYTES      UINT32_C(56)
#define KWPN_RESP_BYTES     UINT32_C(32)
#define KWPN_MAX_DIM        UINT32_C(8192)
#define KWPN_MAX_PIXELS     UINT32_C(16777216)
#define KWPN_MAX_OUT_BYTES  UINT32_C(67108864)

#define KWPN_OP_DECODE      UINT16_C(1)
#define KWPN_OP_CONVERT     UINT16_C(2)

#define KWPN_FMT_RGBA8      UINT16_C(1)
#define KWPN_FMT_BGRA8      UINT16_C(2)
#define KWPN_FMT_RGB8       UINT16_C(3)
#define KWPN_FMT_GA8        UINT16_C(4)

#define KWPN_FLAG_PREMUL    UINT32_C(1)

#define KWPN_ST_OK          UINT16_C(0)
#define KWPN_ST_INVALID_VER UINT16_C(3)
#define KWPN_ST_INVALID_OP  UINT16_C(4)
#define KWPN_ST_INVALID_FLG UINT16_C(5)
#define KWPN_ST_BOUNDS      UINT16_C(6)
#define KWPN_ST_TRUNCATED   UINT16_C(8)
#define KWPN_ST_OVERFLOW    UINT16_C(9)
#define KWPN_ST_BAD_MAGIC   UINT16_C(10)
#define KWPN_ST_BAD_SIZE    UINT16_C(11)
#define KWPN_ST_BAD_ARG     UINT16_C(12)
#define KWPN_ST_UNSUPPORTED UINT16_C(13)
#define KWPN_ST_STRIDE      UINT16_C(15)

static uint16_t rd_u16_le(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64_le(const uint8_t *p) {
  uint64_t v = 0u;
  for (unsigned i = 0u; i < 8u; ++i) {
    v |= ((uint64_t)p[i] << (i * 8u));
  }
  return v;
}

static void wr_u16_le(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t fmt_bpp(uint16_t fmt) {
  if (fmt == KWPN_FMT_RGBA8 || fmt == KWPN_FMT_BGRA8) return 4u;
  if (fmt == KWPN_FMT_RGB8) return 3u;
  if (fmt == KWPN_FMT_GA8) return 2u;
  return 0u;
}

static uint8_t premul_u8(uint8_t c, uint8_t a) {
  return (uint8_t)(((uint32_t)c * (uint32_t)a + 127u) / 255u);
}

static void emit_resp(
    uint8_t out[KWPN_RESP_BYTES],
    uint16_t status,
    uint16_t op_id,
    uint32_t w,
    uint32_t h,
    uint32_t stride,
    uint32_t written) {
  const int ok = (status == KWPN_ST_OK);
  out[0] = 0x4bu; out[1] = 0x57u; out[2] = 0x50u; out[3] = 0x4eu;
  wr_u16_le(out + 4, KWPN_ABI_VER);
  wr_u16_le(out + 6, status);
  wr_u16_le(out + 8, op_id);
  wr_u16_le(out + 10, 0u);
  wr_u32_le(out + 12, KWPN_RESP_BYTES);
  wr_u32_le(out + 16, ok ? w : 0u);
  wr_u32_le(out + 20, ok ? h : 0u);
  wr_u32_le(out + 24, ok ? stride : 0u);
  wr_u32_le(out + 28, ok ? written : 0u);
}

/*
 * Process a single bounded convert-pixels request over caller-validated
 * host/Wasm slices (zero guest-to-host pointer casts, zero extra copies).
 */
uint16_t kwfex_libpng_svc_v1_handle_convert(
    const uint8_t *req_pkt,
    uint32_t req_len,
    const uint8_t *src_span,
    uint32_t src_span_len,
    uint8_t *dst_span,
    uint32_t dst_span_len,
    uint8_t resp_out[KWPN_RESP_BYTES]) {
  if (!req_pkt || !resp_out) {
    return KWPN_ST_BAD_ARG;
  }
  if (req_len < KWPN_REQ_BYTES) {
    emit_resp(resp_out, KWPN_ST_TRUNCATED, 0u, 0u, 0u, 0u, 0u);
    return KWPN_ST_TRUNCATED;
  }
  if (req_len != KWPN_REQ_BYTES) {
    emit_resp(resp_out, KWPN_ST_BAD_SIZE, 0u, 0u, 0u, 0u, 0u);
    return KWPN_ST_BAD_SIZE;
  }
  if (req_pkt[0] != 0x4bu || req_pkt[1] != 0x57u || req_pkt[2] != 0x50u || req_pkt[3] != 0x4eu) {
    emit_resp(resp_out, KWPN_ST_BAD_MAGIC, 0u, 0u, 0u, 0u, 0u);
    return KWPN_ST_BAD_MAGIC;
  }
  if (rd_u16_le(req_pkt + 4) != KWPN_ABI_VER) {
    emit_resp(resp_out, KWPN_ST_INVALID_VER, 0u, 0u, 0u, 0u, 0u);
    return KWPN_ST_INVALID_VER;
  }
  const uint16_t op = rd_u16_le(req_pkt + 6);
  const uint32_t flags = rd_u32_le(req_pkt + 8);
  if (rd_u32_le(req_pkt + 12) != KWPN_REQ_BYTES) {
    emit_resp(resp_out, KWPN_ST_BAD_SIZE, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_BAD_SIZE;
  }
  if (op == KWPN_OP_DECODE) {
    /* Freestanding Wasm PNG decode requires a Wasm-compiled libpng sysroot. */
    emit_resp(resp_out, KWPN_ST_UNSUPPORTED, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_UNSUPPORTED;
  }
  if (op != KWPN_OP_CONVERT) {
    emit_resp(resp_out, KWPN_ST_INVALID_OP, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_INVALID_OP;
  }
  if ((flags & ~KWPN_FLAG_PREMUL) != 0u) {
    emit_resp(resp_out, KWPN_ST_INVALID_FLG, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_INVALID_FLG;
  }

  const uint64_t src_addr = rd_u64_le(req_pkt + 16);
  const uint32_t src_bytes = rd_u32_le(req_pkt + 24);
  const uint32_t src_stride = rd_u32_le(req_pkt + 28);
  const uint64_t dst_addr = rd_u64_le(req_pkt + 32);
  const uint32_t dst_bytes = rd_u32_le(req_pkt + 40);
  const uint32_t dst_stride = rd_u32_le(req_pkt + 44);
  const uint16_t src_fmt = rd_u16_le(req_pkt + 48);
  const uint16_t dst_fmt = rd_u16_le(req_pkt + 50);
  const uint32_t w = (uint32_t)rd_u16_le(req_pkt + 52);
  const uint32_t h = (uint32_t)rd_u16_le(req_pkt + 54);

  if ((src_bytes > 0u && (uint64_t)src_bytes > UINT64_MAX - src_addr) ||
      (dst_bytes > 0u && (uint64_t)dst_bytes > UINT64_MAX - dst_addr)) {
    emit_resp(resp_out, KWPN_ST_OVERFLOW, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_OVERFLOW;
  }
  const uint32_t sbpp = fmt_bpp(src_fmt);
  if (sbpp == 0u || (dst_fmt != KWPN_FMT_RGBA8 && dst_fmt != KWPN_FMT_BGRA8)) {
    emit_resp(resp_out, KWPN_ST_UNSUPPORTED, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_UNSUPPORTED;
  }
  if (w == 0u || h == 0u || w > KWPN_MAX_DIM || h > KWPN_MAX_DIM ||
      (uint64_t)w * (uint64_t)h > (uint64_t)KWPN_MAX_PIXELS) {
    emit_resp(resp_out, KWPN_ST_BOUNDS, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_BOUNDS;
  }
  if ((uint64_t)src_stride < (uint64_t)w * (uint64_t)sbpp ||
      (uint64_t)dst_stride < (uint64_t)w * 4u) {
    emit_resp(resp_out, KWPN_ST_STRIDE, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_STRIDE;
  }
  const uint64_t s_need = (uint64_t)src_stride * (uint64_t)h;
  const uint64_t d_need = (uint64_t)dst_stride * (uint64_t)h;
  if (!src_span || !dst_span ||
      s_need > (uint64_t)src_bytes || d_need > (uint64_t)dst_bytes ||
      s_need > (uint64_t)src_span_len || d_need > (uint64_t)dst_span_len ||
      d_need > (uint64_t)KWPN_MAX_OUT_BYTES) {
    emit_resp(resp_out, KWPN_ST_BOUNDS, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_BOUNDS;
  }

  const int premul = (flags & KWPN_FLAG_PREMUL) != 0u;
  const int dst_bgra = (dst_fmt == KWPN_FMT_BGRA8);
  for (uint32_t y = 0u; y < h; ++y) {
    const uint8_t *sp = src_span + (size_t)y * (size_t)src_stride;
    uint8_t *dp = dst_span + (size_t)y * (size_t)dst_stride;
    for (uint32_t x = 0u; x < w; ++x) {
      const uint8_t *px = sp + (size_t)x * (size_t)sbpp;
      uint8_t r = 0u, g = 0u, b = 0u, a = 255u;
      if (src_fmt == KWPN_FMT_RGBA8) { r = px[0]; g = px[1]; b = px[2]; a = px[3]; }
      else if (src_fmt == KWPN_FMT_BGRA8) { b = px[0]; g = px[1]; r = px[2]; a = px[3]; }
      else if (src_fmt == KWPN_FMT_RGB8) { r = px[0]; g = px[1]; b = px[2]; }
      else { r = g = b = px[0]; a = px[1]; }
      if (premul && a != 255u) {
        r = premul_u8(r, a);
        g = premul_u8(g, a);
        b = premul_u8(b, a);
      }
      uint8_t *out = dp + (size_t)x * 4u;
      if (dst_bgra) { out[0] = b; out[1] = g; out[2] = r; out[3] = a; }
      else { out[0] = r; out[1] = g; out[2] = b; out[3] = a; }
    }
  }

  emit_resp(resp_out, KWPN_ST_OK, op, w, h, dst_stride, (uint32_t)d_need);
  return KWPN_ST_OK;
}
