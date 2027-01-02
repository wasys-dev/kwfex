/* SPDX-License-Identifier: MIT */
#if 0
#pragma makedep unix
#endif
/*
 * Pure-MIT live Wine 11.0 / GE-Proton11-20 `win32u/dibdrv` -> KDF2 real-header
 * bridge. ZERO Wine LGPL source copied into git; Wine headers are included
 * only when compiling inside a Wine / GE-Proton tree (or CI header typecheck).
 *
 * Implements ALL 6 `kwfex_kdf2_w32_hook_*` entries referenced by
 * `win32u-dibdrv-kdf2-hook.patch` with real `dibdrv_physdev` / `DC_ATTR`
 * field extraction (ZERO stub returns!).
 */
#include <stdint.h>
#include <string.h>

#include "ntgdi_private.h"
#include "dibdrv.h"
#include "kdf2_win32u_consumer.h"
#include "kdf2_win32u_wine_glue.h"

static int extract_view_common(
    PHYSDEV dev, int require_pen, kwfex_kdf2_dib_view_v1 *out,
    uint8_t clip_buf[KWFEX_KDF2_W32_CLIP_BYTES]) {
  if (!dev || !out) return 0;
  dibdrv_physdev *pdev = get_dibdrv_pdev(dev);
  DC *dc = get_physdev_dc(dev);
  if (!pdev || !dc || !dc->attr) return 0;
  if (require_pen &&
      (pdev->pen_uses_region || pdev->pen_style != PS_SOLID ||
       pdev->pen_width < 0 || pdev->pen_width > 1 ||
       pdev->pen_endcap != PS_ENDCAP_ROUND || pdev->pen_join != PS_JOIN_ROUND ||
       pdev->pen_brush.style != BS_SOLID)) {
    return 0;
  }
  if (dc->attr->map_mode != 0 && dc->attr->map_mode != MM_TEXT) return 0;
  if (dc->attr->graphics_mode == GM_ADVANCED) return 0;
  if (require_pen) {
    if (dc->attr->wnd_org.x != 0 || dc->attr->wnd_org.y != 0 ||
        dc->attr->vport_org.x != 0 || dc->attr->vport_org.y != 0 ||
        (dc->attr->layout & LAYOUT_RTL) != 0) {
      return 0;
    }
    const XFORM *xf = &dc->xformWorld2Vport;
    int xf_zero = (xf->eM11 == 0.0f && xf->eM12 == 0.0f && xf->eM21 == 0.0f &&
                   xf->eM22 == 0.0f && xf->eDx == 0.0f && xf->eDy == 0.0f);
    int xf_id = (xf->eM11 == 1.0f && xf->eM12 == 0.0f && xf->eM21 == 0.0f &&
                 xf->eM22 == 1.0f && xf->eDx == 0.0f && xf->eDy == 0.0f);
    if (!xf_zero && !xf_id) return 0;
  }
  if (dc->attr->rop_mode != 0 && dc->attr->rop_mode != R2_COPYPEN) return 0;
  if (pdev->brush.style != BS_SOLID && pdev->brush.style != BS_NULL) return 0;
  if (pdev->dib.bit_count != 32 || !pdev->dib.bits.ptr ||
      pdev->dib.width <= 0 || pdev->dib.height <= 0 ||
      pdev->dib.stride <= 0 || (pdev->dib.stride & 3) != 0 ||
      pdev->dib.stride < pdev->dib.width * 4) {
    return 0;
  }
  if (pdev->dib.compression == BI_BITFIELDS) {
    if (pdev->dib.red_mask != 0x00ff0000u ||
        pdev->dib.green_mask != 0x0000ff00u ||
        pdev->dib.blue_mask != 0x000000ffu) {
      return 0;
    }
  } else if (pdev->dib.compression != BI_RGB) {
    return 0;
  }
  if (pdev->dib.rect.left != 0 || pdev->dib.rect.top != 0 ||
      !((pdev->dib.rect.right == 0 && pdev->dib.rect.bottom == 0) ||
        (pdev->dib.rect.right == pdev->dib.width && pdev->dib.rect.bottom == pdev->dib.height))) {
    return 0;
  }
  uint32_t clip_n = 0u, clip_bytes = 0u;
  if (pdev->clip != 0) {
    if (!clip_buf) return 0;
    DWORD got = NtGdiGetRegionData(pdev->clip, KWFEX_KDF2_W32_CLIP_BYTES, (RGNDATA *)clip_buf);
    if (got < 32u || got > KWFEX_KDF2_W32_CLIP_BYTES) return 0;
    const RGNDATAHEADER *rdh = (const RGNDATAHEADER *)clip_buf;
    if (rdh->dwSize != 32u || rdh->iType != RDH_RECTANGLES ||
        rdh->nCount == 0u || rdh->nCount > KWFEX_KDF2_W32_CLIP_MAX_RECTS) {
      return 0;
    }
    uint32_t need = 32u + rdh->nCount * 16u;
    if (got < need) return 0;
    clip_n = rdh->nCount;
    clip_bytes = need;
  }
  int32_t is_dibsection = 1; /* Fail-safe: sync-flush unless positively identified as DDB. */
  if (dc->hBitmap) {
    BITMAPOBJ *bmp = GDI_GetObjPtr(dc->hBitmap, NTGDI_OBJ_BITMAP);
    if (bmp) {
      is_dibsection = is_bitmapobj_dib(bmp) ? 1 : 0;
      GDI_ReleaseObj(dc->hBitmap);
    }
  }
  memset(out, 0, sizeof(*out));
  out->dst_va = (uint64_t)(uintptr_t)pdev->dib.bits.ptr;
  out->dst_w = pdev->dib.width;
  out->dst_h = pdev->dib.height;
  out->dst_stride = pdev->dib.stride;
  out->bit_count = (uint32_t)pdev->dib.bit_count;
  out->pen_colorref = (uint32_t)pdev->pen_brush.colorref;
  out->brush_colorref = (uint32_t)pdev->brush.colorref;
  out->brush_style = (uint32_t)pdev->brush.style;
  out->rop2 = (uint32_t)dc->attr->rop_mode;
  out->cur_x = (int32_t)dc->attr->cur_pos.x;
  out->cur_y = (int32_t)dc->attr->cur_pos.y;
  out->has_complex_clip = 0;
  out->advanced_mode = (dc->attr->graphics_mode == GM_ADVANCED) ? 1 : 0;
  out->clip_rect_count = clip_n;
  out->clip_rgndata_bytes = clip_bytes;
  out->clip_rgndata_va = clip_n ? (uint64_t)(uintptr_t)clip_buf : 0u;
  out->is_dibsection = is_dibsection;
  return 1;
}

static int extract_view(
    PHYSDEV dev, kwfex_kdf2_dib_view_v1 *out, uint8_t clip_buf[KWFEX_KDF2_W32_CLIP_BYTES]) {
  return extract_view_common(dev, 1, out, clip_buf);
}

static int maybe_sync_flush(int32_t rc, int32_t is_dibsection) {
  /* Stage AE: DDB targets stay 100% intra-frame batched (flushed on draw-order
   * barriers / GdiFlush / GetImage / surface delete / batch-cap 32).
   * DIBSection (or unidentifiable) targets auto-sync-flush to keep direct-CPU
   * memory reads/writes coherent without requiring KWFEX_KDF2_SYNC_FLUSH=1. */
  if (rc == 0 && (is_dibsection || kwfex_kdf2_w32_sync_flush_enabled())) {
    if (is_dibsection) kwfex_kdf2_w32_note_dib_sync_flush();
    return (int)kwfex_kdf2_w32_flush();
  }
  return (int)rc;
}

int kwfex_kdf2_w32_hook_barrier_dst(PHYSDEV dev);

int kwfex_kdf2_w32_hook_lineto(PHYSDEV dev, INT x, INT y) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (!kwfex_kdf2_w32_op_allowed(KWFEX_KDF2_OPMASK_LINETO, BS_SOLID)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  uint8_t clip_buf[KWFEX_KDF2_W32_CLIP_BYTES];
  kwfex_kdf2_dib_view_v1 v;
  if (!extract_view(dev, &v, clip_buf)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  return maybe_sync_flush(kwfex_kdf2_glue_lineto(&v, (int32_t)x, (int32_t)y), v.is_dibsection);
}

int kwfex_kdf2_w32_hook_rectangle(PHYSDEV dev, INT left, INT top, INT right, INT bottom) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  uint8_t clip_buf[KWFEX_KDF2_W32_CLIP_BYTES];
  kwfex_kdf2_dib_view_v1 v;
  if (!extract_view(dev, &v, clip_buf)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  if (!kwfex_kdf2_w32_op_allowed(KWFEX_KDF2_OPMASK_RECTANGLE, v.brush_style)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  return maybe_sync_flush(kwfex_kdf2_glue_rectangle(&v, (int32_t)left, (int32_t)top, (int32_t)right, (int32_t)bottom), v.is_dibsection);
}

int kwfex_kdf2_w32_hook_ellipse(PHYSDEV dev, INT left, INT top, INT right, INT bottom) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  uint8_t clip_buf[KWFEX_KDF2_W32_CLIP_BYTES];
  kwfex_kdf2_dib_view_v1 v;
  if (!extract_view(dev, &v, clip_buf)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  if (!kwfex_kdf2_w32_op_allowed(KWFEX_KDF2_OPMASK_ELLIPSE, v.brush_style)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  return maybe_sync_flush(kwfex_kdf2_glue_ellipse(&v, (int32_t)left, (int32_t)top, (int32_t)right, (int32_t)bottom), v.is_dibsection);
}

int kwfex_kdf2_w32_hook_roundrect(
    PHYSDEV dev, INT left, INT top, INT right, INT bottom,
    INT ellipse_width, INT ellipse_height) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  uint8_t clip_buf[KWFEX_KDF2_W32_CLIP_BYTES];
  kwfex_kdf2_dib_view_v1 v;
  if (!extract_view(dev, &v, clip_buf)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  if (!kwfex_kdf2_w32_op_allowed(KWFEX_KDF2_OPMASK_ROUNDRECT, v.brush_style)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  return maybe_sync_flush(kwfex_kdf2_glue_roundrect(
      &v, (int32_t)left, (int32_t)top, (int32_t)right, (int32_t)bottom,
      (int32_t)ellipse_width, (int32_t)ellipse_height), v.is_dibsection);
}

int kwfex_kdf2_w32_hook_polypolygon(
    PHYSDEV dev, const POINT *pt, const INT *counts, UINT polygons) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (!pt || !counts || polygons != 1u || counts[0] < 3) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  uint8_t clip_buf[KWFEX_KDF2_W32_CLIP_BYTES];
  kwfex_kdf2_dib_view_v1 v;
  if (!extract_view(dev, &v, clip_buf) || v.clip_rect_count > 0u) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  if (!kwfex_kdf2_w32_op_allowed(KWFEX_KDF2_OPMASK_POLYGON, v.brush_style)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  DC *dc = get_physdev_dc(dev);
  uint32_t pfm = (uint32_t)dc->attr->poly_fill_mode;
  if (pfm != 0u && pfm != ALTERNATE && pfm != WINDING) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  int32_t frc = kwfex_kdf2_w32_flush();
  if (frc < 0) return (int)frc;
  return (int)kwfex_kdf2_w32_try_polygon_ex(
      v.dst_va, v.dst_w, v.dst_h, v.dst_stride,
      (uint64_t)(uintptr_t)pt, (uint32_t)counts[0],
      pfm, v.pen_colorref, v.brush_colorref, v.brush_style);
}

int kwfex_kdf2_w32_hook_gradientfill(
    PHYSDEV dev, TRIVERTEX *vert_array, ULONG nvert,
    void *grad_array, ULONG ngrad, ULONG mode) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (!kwfex_kdf2_w32_op_allowed(KWFEX_KDF2_OPMASK_GRADIENT, BS_SOLID)) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  if (!vert_array || !grad_array ||
      (mode != GRADIENT_FILL_RECT_H && mode != GRADIENT_FILL_RECT_V) ||
      nvert < 2u || nvert > 16u || ngrad == 0u || ngrad > 8u) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  uint8_t clip_buf[KWFEX_KDF2_W32_CLIP_BYTES];
  kwfex_kdf2_dib_view_v1 v;
  if (!extract_view(dev, &v, clip_buf) || v.clip_rect_count > 0u) {
    (void)kwfex_kdf2_w32_hook_barrier_dst(dev);
    kwfex_kdf2_w32_note_bypass();
    return 1;
  }
  uint8_t aux[16u * 16u + 8u * 8u];
  uint32_t vbytes = (uint32_t)nvert * 16u;
  uint32_t gbytes = (uint32_t)ngrad * 8u;
  memcpy(aux, vert_array, vbytes);
  memcpy(aux + vbytes, grad_array, gbytes);
  /* Flush pending batch to preserve draw order and keep stack `aux` live during dispatch. */
  int32_t frc = kwfex_kdf2_w32_flush();
  if (frc < 0) return (int)frc;
  return (int)kwfex_kdf2_w32_try_gradient_rect(
      v.dst_va, v.dst_w, v.dst_h, v.dst_stride,
      (uint64_t)(uintptr_t)aux, vbytes + gbytes,
      (uint32_t)nvert, (uint32_t)ngrad, (uint32_t)mode);
}

int kwfex_kdf2_w32_hook_exttextout(void) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 0;
  if (__builtin_expect(kwfex_kdf2_w32_pending_count() == 0u, 1)) return 0;
  return (int)kwfex_kdf2_w32_flush();
}

static inline int32_t sat_add_i32(int32_t a, int32_t b) {
  int64_t s = (int64_t)a + (int64_t)b;
  if (s < INT32_MIN) return INT32_MIN;
  if (s > INT32_MAX) return INT32_MAX;
  return (int32_t)s;
}
static inline int32_t pad_lo(int32_t v) { return v > INT32_MIN ? v - 1 : INT32_MIN; }
static inline int32_t pad_hi(int32_t v) { return v < INT32_MAX ? v + 1 : INT32_MAX; }

int kwfex_kdf2_w32_hook_barrier_dst(PHYSDEV dev) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 0;
  if (__builtin_expect(kwfex_kdf2_w32_pending_count() == 0u, 1)) return 0;
  dibdrv_physdev *pdev = dev ? get_dibdrv_pdev(dev) : NULL;
  if (!pdev || !pdev->dib.bits.ptr) return (int)kwfex_kdf2_w32_flush_if_dst(0u);
  return (int)kwfex_kdf2_w32_flush_if_dst((uint64_t)(uintptr_t)pdev->dib.bits.ptr);
}

int kwfex_kdf2_w32_hook_barrier_exttextout(
    PHYSDEV dev, UINT flags, const RECT *rect, UINT count) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 0;
  if (__builtin_expect(kwfex_kdf2_w32_pending_count() == 0u, 1)) return 0;
  if (count == 0u && (flags & ETO_OPAQUE) == 0u) return 0;
  dibdrv_physdev *pdev = dev ? get_dibdrv_pdev(dev) : NULL;
  if (!pdev || !pdev->dib.bits.ptr) {
    return (int)kwfex_kdf2_w32_flush_if_dst(0u);
  }
  uint64_t dst_va = (uint64_t)(uintptr_t)pdev->dib.bits.ptr;
  /* Wine's NtGdiExtTextOutW (font.c) already calls lp_to_dp + order_rect on
   * `rect` before calling dibdrv_ExtTextOut, so `rect` is in device coords.
   * Shift by dib.rect.{left,top} to match primitives.c bits.ptr indexing. */
  if (rect && ((flags & ETO_CLIPPED) != 0u || (count == 0u && (flags & ETO_OPAQUE) != 0u))) {
    int32_t l = (int32_t)(rect->left < rect->right ? rect->left : rect->right);
    int32_t r = (int32_t)(rect->left > rect->right ? rect->left : rect->right);
    int32_t t = (int32_t)(rect->top < rect->bottom ? rect->top : rect->bottom);
    int32_t b = (int32_t)(rect->top > rect->bottom ? rect->top : rect->bottom);
    if (l < r && t < b) {
      int32_t ox = (int32_t)pdev->dib.rect.left;
      int32_t oy = (int32_t)pdev->dib.rect.top;
      return (int)kwfex_kdf2_w32_flush_if_dst_overlap(
          dst_va, pad_lo(sat_add_i32(l, ox)), pad_lo(sat_add_i32(t, oy)),
          pad_hi(sat_add_i32(r, ox)), pad_hi(sat_add_i32(b, oy)));
    }
    return 0;
  }
  return (int)kwfex_kdf2_w32_flush_if_dst(dst_va);
}

int kwfex_kdf2_w32_hook_barrier_coords(PHYSDEV dev, const struct bitblt_coords *dst) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 0;
  if (__builtin_expect(kwfex_kdf2_w32_pending_count() == 0u, 1)) return 0;
  dibdrv_physdev *pdev = dev ? get_dibdrv_pdev(dev) : NULL;
  if (!pdev || !pdev->dib.bits.ptr) return (int)kwfex_kdf2_w32_flush_if_dst(0u);
  uint64_t dst_va = (uint64_t)(uintptr_t)pdev->dib.bits.ptr;
  if (dst && dst->visrect.left < dst->visrect.right && dst->visrect.top < dst->visrect.bottom) {
    int32_t ox = (int32_t)pdev->dib.rect.left;
    int32_t oy = (int32_t)pdev->dib.rect.top;
    return (int)kwfex_kdf2_w32_flush_if_dst_overlap(
        dst_va, pad_lo(sat_add_i32((int32_t)dst->visrect.left, ox)),
        pad_lo(sat_add_i32((int32_t)dst->visrect.top, oy)),
        pad_hi(sat_add_i32((int32_t)dst->visrect.right, ox)),
        pad_hi(sat_add_i32((int32_t)dst->visrect.bottom, oy)));
  }
  return (int)kwfex_kdf2_w32_flush_if_dst(dst_va);
}

int kwfex_kdf2_w32_hook_barrier_blt(
    PHYSDEV dst_dev, PHYSDEV src_dev, const struct bitblt_coords *dst) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 0;
  if (__builtin_expect(kwfex_kdf2_w32_pending_count() == 0u, 1)) return 0;
  dibdrv_physdev *dst_pdev = dst_dev ? get_dibdrv_pdev(dst_dev) : NULL;
  if (!dst_pdev || !dst_pdev->dib.bits.ptr) return (int)kwfex_kdf2_w32_flush_if_dst(0u);
  uint64_t dst_va = (uint64_t)(uintptr_t)dst_pdev->dib.bits.ptr;
  uint64_t src_va = 0u;
  if (src_dev) {
    if (src_dev->funcs != dst_dev->funcs) return (int)kwfex_kdf2_w32_flush_if_dst(0u);
    dibdrv_physdev *src_pdev = get_dibdrv_pdev(src_dev);
    if (!src_pdev) return (int)kwfex_kdf2_w32_flush_if_dst(0u);
    src_va = (uint64_t)(uintptr_t)src_pdev->dib.bits.ptr;
  }
  if (dst && dst->visrect.left < dst->visrect.right && dst->visrect.top < dst->visrect.bottom) {
    int32_t ox = (int32_t)dst_pdev->dib.rect.left;
    int32_t oy = (int32_t)dst_pdev->dib.rect.top;
    return (int)kwfex_kdf2_w32_flush_if_blt_overlap(
        dst_va, src_va, pad_lo(sat_add_i32((int32_t)dst->visrect.left, ox)),
        pad_lo(sat_add_i32((int32_t)dst->visrect.top, oy)),
        pad_hi(sat_add_i32((int32_t)dst->visrect.right, ox)),
        pad_hi(sat_add_i32((int32_t)dst->visrect.bottom, oy)));
  }
  return (int)kwfex_kdf2_w32_flush_if_blt_overlap(dst_va, src_va, 0, 0, 0, 0);
}

int kwfex_kdf2_w32_hook_patblt(PHYSDEV dev, const struct bitblt_coords *dst, DWORD rop) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (rop == PATCOPY && dst && kwfex_kdf2_w32_op_allowed(KWFEX_KDF2_OPMASK_PATBLT, BS_SOLID)) {
    uint8_t clip_buf[KWFEX_KDF2_W32_CLIP_BYTES];
    kwfex_kdf2_dib_view_v1 v;
    if (extract_view_common(dev, 0, &v, clip_buf) &&
        v.is_dibsection == 0 && v.brush_style == BS_SOLID) {
      int32_t l = (int32_t)dst->visrect.left;
      int32_t t = (int32_t)dst->visrect.top;
      int32_t r = (int32_t)dst->visrect.right;
      int32_t b = (int32_t)dst->visrect.bottom;
      if (l < 0) l = 0;
      if (t < 0) t = 0;
      if (r > v.dst_w) r = v.dst_w;
      if (b > v.dst_h) b = v.dst_h;
      if (l < r && t < b) {
        return maybe_sync_flush(
            kwfex_kdf2_glue_patblt(&v, l, t, r, b, (uint32_t)rop), v.is_dibsection);
      }
    }
  }
  (void)kwfex_kdf2_w32_hook_barrier_coords(dev, dst);
  return 1;
}

int kwfex_kdf2_w32_hook_gdi_flush(void) {
  return (int)kwfex_kdf2_glue_on_gdi_flush();
}

int kwfex_kdf2_w32_hook_surface_delete(PHYSDEV dev) {
  if (!dev) return 0;
  dibdrv_physdev *pdev = get_dibdrv_pdev(dev);
  if (!pdev) return 0;
  return (int)kwfex_kdf2_glue_on_surface_delete((uint64_t)(uintptr_t)pdev->dib.bits.ptr);
}
