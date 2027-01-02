/* SPDX-License-Identifier: MIT */
/*
 * Pure-MIT zero-stub call-site glue connecting Wine 11.0 / GE-Proton11-20
 * `dibdrv` primitive entries (`LineTo`, `Rectangle`, `Ellipse`, `RoundRect`,
 * `Polygon`, `GradientFill`, `GdiFlush`, surface teardown) to `kdf2_win32u_consumer`.
 *
 * ZERO Wine LGPL source copied here; callers populate `kwfex_kdf2_dib_view_v1`
 * from real `dibdrv_physdev` (`dib->bits.ptr`, `dib->width`, `dib->height`,
 * `dib->stride`, `dib->bit_count`, pen/brush colors, `cur_pos`, clip state).
 */
#ifndef KWFEX_KDF2_WIN32U_WINE_GLUE_H
#define KWFEX_KDF2_WIN32U_WINE_GLUE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct kwfex_kdf2_dib_view_v1 {
  uint64_t dst_va;
  int32_t  dst_w;
  int32_t  dst_h;
  int32_t  dst_stride;
  uint32_t bit_count;
  uint32_t pen_colorref;
  uint32_t brush_colorref;
  uint32_t brush_style;
  uint32_t rop2;
  int32_t  cur_x;
  int32_t  cur_y;
  int32_t  has_complex_clip;
  int32_t  advanced_mode;
  uint32_t clip_rect_count;
  uint32_t clip_rgndata_bytes;
  uint64_t clip_rgndata_va;
  int32_t  is_dibsection;
} kwfex_kdf2_dib_view_v1;

/* Return 0 if queued/dispatched to KDF2, 1 to fall back to stock Wine dibdrv, <0 on fault. */
int32_t kwfex_kdf2_glue_patblt(const kwfex_kdf2_dib_view_v1 *v, int32_t l, int32_t t, int32_t r, int32_t b, uint32_t rop);
int32_t kwfex_kdf2_glue_lineto(const kwfex_kdf2_dib_view_v1 *v, int32_t x1, int32_t y1);
int32_t kwfex_kdf2_glue_rectangle(const kwfex_kdf2_dib_view_v1 *v, int32_t l, int32_t t, int32_t r, int32_t b);
int32_t kwfex_kdf2_glue_ellipse(const kwfex_kdf2_dib_view_v1 *v, int32_t l, int32_t t, int32_t r, int32_t b);
int32_t kwfex_kdf2_glue_roundrect(const kwfex_kdf2_dib_view_v1 *v, int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh);
int32_t kwfex_kdf2_glue_polygon(const kwfex_kdf2_dib_view_v1 *v, uint64_t pts_va, uint32_t count, uint32_t fill_mode);
int32_t kwfex_kdf2_glue_gradient_rect(const kwfex_kdf2_dib_view_v1 *v, uint64_t aux_va, uint32_t aux_bytes, uint32_t nvert, uint32_t ngrad, uint32_t mode);
int32_t kwfex_kdf2_glue_on_gdi_flush(void);
int32_t kwfex_kdf2_glue_on_surface_delete(uint64_t dst_va);

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_KDF2_WIN32U_WINE_GLUE_H */
