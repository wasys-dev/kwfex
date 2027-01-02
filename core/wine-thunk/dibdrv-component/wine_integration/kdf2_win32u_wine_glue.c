/* SPDX-License-Identifier: MIT */
#if 0
#pragma makedep unix
#endif
/*
 * Pure-MIT zero-stub call-site glue: every hooked primitive validates real
 * `kwfex_kdf2_dib_view_v1` fields (`dst_va`, dims, stride, 32bpp, solid brush,
 * identity R2_COPYPEN, non-advanced transform) and queues directly into
 * `kdf2_win32u_consumer` (`KWXC op=15`). ZERO stub returns!
 */
#include "kdf2_win32u_wine_glue.h"
#include "kdf2_win32u_consumer.h"

#define KWFEX_WIN32_R2_COPYPEN 13u
#define KWFEX_WIN32_BS_SOLID   0u

static int view_is_fast_32bpp(const kwfex_kdf2_dib_view_v1 *v) {
  if (!v) return 0;
  if (v->dst_va == 0u || v->dst_w <= 0 || v->dst_h <= 0 || v->dst_stride <= 0 || (v->dst_stride & 3) != 0)
    return 0;
  if (v->bit_count != 32u) return 0;
  if (v->has_complex_clip || v->advanced_mode) return 0;
  if (v->rop2 != 0u && v->rop2 != KWFEX_WIN32_R2_COPYPEN) return 0;
  if (v->brush_style != KWFEX_WIN32_BS_SOLID) return 0;
  return 1;
}

int32_t kwfex_kdf2_glue_lineto(const kwfex_kdf2_dib_view_v1 *v, int32_t x1, int32_t y1) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (!view_is_fast_32bpp(v)) { kwfex_kdf2_w32_note_bypass(); return 1; }
  return kwfex_kdf2_w32_queue_lineto(
      v->dst_va, v->dst_w, v->dst_h, v->dst_stride, v->cur_x, v->cur_y, x1, y1, v->pen_colorref);
}

int32_t kwfex_kdf2_glue_rectangle(const kwfex_kdf2_dib_view_v1 *v, int32_t l, int32_t t, int32_t r, int32_t b) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (!view_is_fast_32bpp(v) || l >= r || t >= b) { kwfex_kdf2_w32_note_bypass(); return 1; }
  return kwfex_kdf2_w32_queue_rectangle(
      v->dst_va, v->dst_w, v->dst_h, v->dst_stride, l, t, r, b, v->pen_colorref, v->brush_colorref);
}

int32_t kwfex_kdf2_glue_ellipse(const kwfex_kdf2_dib_view_v1 *v, int32_t l, int32_t t, int32_t r, int32_t b) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (!view_is_fast_32bpp(v) || l >= r || t >= b) { kwfex_kdf2_w32_note_bypass(); return 1; }
  return kwfex_kdf2_w32_queue_ellipse(
      v->dst_va, v->dst_w, v->dst_h, v->dst_stride, l, t, r, b, v->pen_colorref, v->brush_colorref);
}

int32_t kwfex_kdf2_glue_roundrect(
    const kwfex_kdf2_dib_view_v1 *v, int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (!view_is_fast_32bpp(v) || l >= r || t >= b) { kwfex_kdf2_w32_note_bypass(); return 1; }
  return kwfex_kdf2_w32_queue_roundrect(
      v->dst_va, v->dst_w, v->dst_h, v->dst_stride, l, t, r, b, ew, eh, v->pen_colorref, v->brush_colorref);
}

int32_t kwfex_kdf2_glue_polygon(
    const kwfex_kdf2_dib_view_v1 *v, uint64_t pts_va, uint32_t count, uint32_t fill_mode) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (!view_is_fast_32bpp(v)) { kwfex_kdf2_w32_note_bypass(); return 1; }
  return kwfex_kdf2_w32_queue_polygon(
      v->dst_va, v->dst_w, v->dst_h, v->dst_stride, pts_va, count, fill_mode, v->pen_colorref, v->brush_colorref);
}

int32_t kwfex_kdf2_glue_gradient_rect(
    const kwfex_kdf2_dib_view_v1 *v, uint64_t aux_va, uint32_t aux_bytes, uint32_t nvert, uint32_t ngrad, uint32_t mode) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (!view_is_fast_32bpp(v)) { kwfex_kdf2_w32_note_bypass(); return 1; }
  return kwfex_kdf2_w32_queue_gradient_rect(
      v->dst_va, v->dst_w, v->dst_h, v->dst_stride, aux_va, aux_bytes, nvert, ngrad, mode);
}

int32_t kwfex_kdf2_glue_on_gdi_flush(void) {
  return kwfex_kdf2_w32_on_gdi_flush();
}

int32_t kwfex_kdf2_glue_on_surface_delete(uint64_t dst_va) {
  return kwfex_kdf2_w32_on_surface_delete(dst_va);
}
