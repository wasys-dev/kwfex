/* SPDX-License-Identifier: MIT */
/*
 * Real Wasm32/Wasm64 libpng 1.6.43 + zlib 1.3.1 service wrapper (zero JS/WASI imports).
 * Implements full KWPN v1 56-byte LE request -> 32-byte LE response contract:
 *   - OP_DECODE_PNG_MEMORY (1): real libpng simplified API decode to RGBA8/BGRA8
 *     (+ optional FLAG_PREMULTIPLY), with bounded overflow/stride checks and
 *     guaranteed cleanup (alloc_live == 0 on both OK and error paths).
 *   - OP_CONVERT_PIXELS (2): delegates directly to freestanding
 *     kwfex_libpng_svc_v1_handle_convert() (zero extra copies).
 */
#include <stddef.h>
#include <stdint.h>
#include <png.h>

#define KWPN_ABI_VER        UINT16_C(1)
#define KWPN_REQ_BYTES      UINT32_C(56)
#define KWPN_RESP_BYTES     UINT32_C(32)
#define KWPN_MAX_PNG_BYTES  UINT32_C(16777216)
#define KWPN_MAX_DIM        UINT32_C(8192)
#define KWPN_MAX_PIXELS     UINT32_C(16777216)
#define KWPN_MAX_OUT_BYTES  UINT32_C(67108864)

#define KWPN_OP_DECODE      UINT16_C(1)
#define KWPN_OP_CONVERT     UINT16_C(2)

#define KWPN_FMT_RGBA8      UINT16_C(1)
#define KWPN_FMT_BGRA8      UINT16_C(2)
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
#define KWPN_ST_DECODE_ERR  UINT16_C(14)
#define KWPN_ST_STRIDE      UINT16_C(15)

extern uint16_t kwfex_libpng_svc_v1_handle_convert(
    const uint8_t *req_pkt,
    uint32_t req_len,
    const uint8_t *src_span,
    uint32_t src_span_len,
    uint8_t *dst_span,
    uint32_t dst_span_len,
    uint8_t resp_out[KWPN_RESP_BYTES]);

extern void kwfex_wasm_heap_reset(void);
extern size_t kwfex_wasm_heap_live_bytes(void);
extern size_t kwfex_wasm_heap_live_blocks(void);
extern size_t kwfex_wasm_heap_peak_bytes(void);

/* Read-only service never creates write structs; stub satisfies png_image_free ref. */
void png_destroy_write_struct(png_structpp png_ptr_ptr, png_infopp info_ptr_ptr) {
  (void)png_ptr_ptr;
  (void)info_ptr_ptr;
}

/* Bounded 16 MiB IO staging pool (no dynamic memory.grow needed). */
#define KW_SCRATCH_BYTES (16u * 1024u * 1024u)
static _Alignas(16) uint8_t g_scratch[KW_SCRATCH_BYTES];

static uint16_t rd_u16_le(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t rd_u32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd_u64_le(const uint8_t *p) {
  uint64_t v = 0u;
  for (unsigned i = 0u; i < 8u; ++i) v |= ((uint64_t)p[i] << (i * 8u));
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

__attribute__((visibility("default")))
uint8_t *kwfex_libpng_wasm_scratch_base(void) {
  return g_scratch;
}

__attribute__((visibility("default")))
uint32_t kwfex_libpng_wasm_scratch_cap(void) {
  return KW_SCRATCH_BYTES;
}

__attribute__((visibility("default")))
void kwfex_libpng_wasm_reset(void) {
  kwfex_wasm_heap_reset();
}

__attribute__((visibility("default")))
uint32_t kwfex_libpng_wasm_alloc_live(void) {
  return (uint32_t)kwfex_wasm_heap_live_bytes();
}

__attribute__((visibility("default")))
uint32_t kwfex_libpng_wasm_alloc_blocks(void) {
  return (uint32_t)kwfex_wasm_heap_live_blocks();
}

__attribute__((visibility("default")))
uint32_t kwfex_libpng_wasm_alloc_peak(void) {
  return (uint32_t)kwfex_wasm_heap_peak_bytes();
}

__attribute__((visibility("default")))
uint16_t kwfex_libpng_wasm_handle_v1(
    const uint8_t *req_pkt,
    uint32_t req_len,
    const uint8_t *src_span,
    uint32_t src_span_len,
    uint8_t *dst_span,
    uint32_t dst_span_len,
    uint8_t resp_out[KWPN_RESP_BYTES]) {
  if (!req_pkt || !resp_out) return KWPN_ST_BAD_ARG;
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
  if (op == KWPN_OP_CONVERT) {
    return kwfex_libpng_svc_v1_handle_convert(
        req_pkt, req_len, src_span, src_span_len, dst_span, dst_span_len, resp_out);
  }
  if (op != KWPN_OP_DECODE) {
    emit_resp(resp_out, KWPN_ST_INVALID_OP, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_INVALID_OP;
  }
  if ((flags & ~KWPN_FLAG_PREMUL) != 0u) {
    emit_resp(resp_out, KWPN_ST_INVALID_FLG, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_INVALID_FLG;
  }

  const uint64_t src_addr = rd_u64_le(req_pkt + 16);
  const uint32_t src_bytes = rd_u32_le(req_pkt + 24);
  const uint64_t dst_addr = rd_u64_le(req_pkt + 32);
  const uint32_t dst_bytes = rd_u32_le(req_pkt + 40);
  const uint32_t dst_stride = rd_u32_le(req_pkt + 44);
  const uint16_t dst_fmt = rd_u16_le(req_pkt + 50);
  const uint32_t exp_w = (uint32_t)rd_u16_le(req_pkt + 52);
  const uint32_t exp_h = (uint32_t)rd_u16_le(req_pkt + 54);

  if ((src_bytes > 0u && (uint64_t)src_bytes > UINT64_MAX - src_addr) ||
      (dst_bytes > 0u && (uint64_t)dst_bytes > UINT64_MAX - dst_addr)) {
    emit_resp(resp_out, KWPN_ST_OVERFLOW, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_OVERFLOW;
  }
  if (dst_fmt != KWPN_FMT_RGBA8 && dst_fmt != KWPN_FMT_BGRA8) {
    emit_resp(resp_out, KWPN_ST_UNSUPPORTED, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_UNSUPPORTED;
  }
  if (!src_span || !dst_span ||
      src_bytes == 0u || src_bytes > KWPN_MAX_PNG_BYTES ||
      src_bytes > src_span_len || dst_bytes > dst_span_len) {
    emit_resp(resp_out, KWPN_ST_BOUNDS, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_BOUNDS;
  }
  if (exp_w > KWPN_MAX_DIM || exp_h > KWPN_MAX_DIM ||
      (exp_w > 0u && exp_h > 0u && (uint64_t)exp_w * (uint64_t)exp_h > (uint64_t)KWPN_MAX_PIXELS)) {
    emit_resp(resp_out, KWPN_ST_BOUNDS, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_BOUNDS;
  }

  png_image img;
  uint8_t *p = (uint8_t *)&img;
  for (size_t i = 0u; i < sizeof(img); ++i) p[i] = 0u;
  img.version = PNG_IMAGE_VERSION;

  if (!png_image_begin_read_from_memory(&img, src_span, (size_t)src_bytes)) {
    png_image_free(&img);
    emit_resp(resp_out, KWPN_ST_DECODE_ERR, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_DECODE_ERR;
  }

  const uint32_t w = img.width;
  const uint32_t h = img.height;
  if (w == 0u || h == 0u || w > KWPN_MAX_DIM || h > KWPN_MAX_DIM ||
      (uint64_t)w * (uint64_t)h > (uint64_t)KWPN_MAX_PIXELS) {
    png_image_free(&img);
    emit_resp(resp_out, KWPN_ST_BOUNDS, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_BOUNDS;
  }
  if ((exp_w != 0u && w != exp_w) || (exp_h != 0u && h != exp_h)) {
    png_image_free(&img);
    emit_resp(resp_out, KWPN_ST_BOUNDS, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_BOUNDS;
  }

  const uint32_t eff_stride = (dst_stride == 0u) ? (w * 4u) : dst_stride;
  if ((uint64_t)eff_stride < (uint64_t)w * 4u) {
    png_image_free(&img);
    emit_resp(resp_out, KWPN_ST_STRIDE, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_STRIDE;
  }
  const uint64_t need = (uint64_t)eff_stride * (uint64_t)h;
  if (need > (uint64_t)dst_bytes || need > (uint64_t)KWPN_MAX_OUT_BYTES) {
    png_image_free(&img);
    emit_resp(resp_out, KWPN_ST_BOUNDS, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_BOUNDS;
  }

  img.format = (dst_fmt == KWPN_FMT_BGRA8) ? PNG_FORMAT_BGRA : PNG_FORMAT_RGBA;
  if (!png_image_finish_read(&img, NULL, dst_span, (png_int_32)eff_stride, NULL)) {
    png_image_free(&img);
    emit_resp(resp_out, KWPN_ST_DECODE_ERR, op, 0u, 0u, 0u, 0u);
    return KWPN_ST_DECODE_ERR;
  }
  png_image_free(&img);

  if ((flags & KWPN_FLAG_PREMUL) != 0u) {
    for (uint32_t y = 0u; y < h; ++y) {
      uint8_t *row = dst_span + (size_t)y * (size_t)eff_stride;
      for (uint32_t x = 0u; x < w; ++x) {
        uint8_t *px = row + (size_t)x * 4u;
        const uint8_t a = px[3];
        if (a != 255u) {
          px[0] = premul_u8(px[0], a);
          px[1] = premul_u8(px[1], a);
          px[2] = premul_u8(px[2], a);
        }
      }
    }
  }

  emit_resp(resp_out, KWPN_ST_OK, op, w, h, eff_stride, (uint32_t)need);
  return KWPN_ST_OK;
}
