/* SPDX-License-Identifier: MIT */
/*
 * Native ground-truth oracle harness compiling the EXACT SAME verbatim
 * Wine 11.0 wine_dib_blend_subset.inc (via wine_dib_blend_unit.c) natively
 * so CI verifies byte-for-byte pixel parity between native Wine 11.0 and the
 * resident freestanding wasm32 component.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kwfex_wine_win32u_abi.h"

extern uint32_t kwfex_wine_dib_blend_exec(
    uint32_t variant,
    uint8_t *dst_row0,
    const kwfex_wine_dib_surface_v1 *dst_desc,
    const uint8_t *src_row0,
    const kwfex_wine_dib_surface_v1 *src_desc,
    uint32_t num_rects,
    const kwfex_wine_rect_v1 *rects,
    int32_t offset_x,
    int32_t offset_y,
    uint8_t blend_op,
    uint8_t blend_flags,
    uint8_t source_constant_alpha,
    uint8_t alpha_format);

/* Reads one test case from stdin (raw binary) and writes resulting dst buffer to stdout. */
int main(void) {
  kwfex_wine_blend_req_v1 req;
  if (fread(&req, sizeof(req), 1, stdin) != 1) return 2;

  uint32_t src_buf_len = 0u, dst_buf_len = 0u, src_row0_off = 0u, dst_row0_off = 0u;
  if (fread(&src_buf_len, 4, 1, stdin) != 1 ||
      fread(&dst_buf_len, 4, 1, stdin) != 1 ||
      fread(&src_row0_off, 4, 1, stdin) != 1 ||
      fread(&dst_row0_off, 4, 1, stdin) != 1) {
    return 3;
  }

  kwfex_wine_rect_v1 rects[KWFEX_WINE_BLEND_MAX_RECTS];
  if (req.num_rects > KWFEX_WINE_BLEND_MAX_RECTS) return 4;
  if (req.num_rects > 0u && fread(rects, sizeof(kwfex_wine_rect_v1), req.num_rects, stdin) != req.num_rects) {
    return 5;
  }

  uint8_t *src_buf = (uint8_t *)malloc(src_buf_len ? src_buf_len : 1u);
  uint8_t *dst_buf = (uint8_t *)malloc(dst_buf_len ? dst_buf_len : 1u);
  if (!src_buf || !dst_buf) return 6;
  if (src_buf_len > 0u && fread(src_buf, 1, src_buf_len, stdin) != src_buf_len) return 7;
  if (dst_buf_len > 0u && fread(dst_buf, 1, dst_buf_len, stdin) != dst_buf_len) return 8;

  const uint32_t rc = kwfex_wine_dib_blend_exec(
      req.variant,
      dst_buf + dst_row0_off, &req.dst,
      src_buf + src_row0_off, &req.src,
      req.num_rects, rects,
      req.offset_x, req.offset_y,
      req.blend_op, req.blend_flags,
      req.source_constant_alpha, req.alpha_format);

  if (fwrite(&rc, 4, 1, stdout) != 1) return 9;
  if (dst_buf_len > 0u && fwrite(dst_buf, 1, dst_buf_len, stdout) != dst_buf_len) return 10;
  free(src_buf);
  free(dst_buf);
  return 0;
}
