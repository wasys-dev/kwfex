/* SPDX-License-Identifier: MIT */
/*
 * Pure-MIT roundtrip test for `kdf2_win32u_real_bridge.c` compiled against
 * real Wine 11.0 `db11d0fe` `ntgdi_private.h` / `dibdrv.h` structs.
 * ZERO Wine LGPL source copied into git.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ntgdi_private.h"
#include "dibdrv.h"
#include "dibdrv_kdf2_contract.h"
#include "kdf2_win32u_consumer.h"

const struct gdi_dc_funcs null_driver;

/* Test stub for Wine's NtGdiGetRegionData: returns 0 (fail-closed) for unknown
 * HRGNs like (HRGN)1, and a valid 1-rect scissor RGNDATA for (HRGN)0x2002. */
/* Test stubs for Wine's GDI object lock API: 0x3001 = DDB (batched),
 * 0x3002 = DIBSection (auto-sync-flush), anything else = NULL (fail-safe sync-flush). */
static BITMAPOBJ g_mock_ddb_bmp;
static BITMAPOBJ g_mock_dib_bmp;

void *GDI_GetObjPtr(HGDIOBJ handle, DWORD type) {
  if (type != NTGDI_OBJ_BITMAP) return NULL;
  if (handle == (HGDIOBJ)(uintptr_t)0x3001u) { g_mock_ddb_bmp.dib.dsBmih.biSize = 0u; return &g_mock_ddb_bmp; }
  if (handle == (HGDIOBJ)(uintptr_t)0x3002u) { g_mock_dib_bmp.dib.dsBmih.biSize = sizeof(BITMAPINFOHEADER); return &g_mock_dib_bmp; }
  return NULL;
}
void GDI_ReleaseObj(HGDIOBJ handle) { (void)handle; }
void lp_to_dp(DC *dc, POINT *points, INT count) { (void)dc; (void)points; (void)count; }

DWORD WINAPI NtGdiGetRegionData(HRGN hrgn, DWORD count, RGNDATA *data) {
  if (hrgn == (HRGN)(uintptr_t)0x2002u && data && count >= 48u) {
    memset(data, 0, 48u);
    data->rdh.dwSize = 32u;
    data->rdh.iType = RDH_RECTANGLES;
    data->rdh.nCount = 1u;
    data->rdh.nRgnSize = 16u;
    RECT *rc = (RECT *)data->Buffer;
    rc->left = 4; rc->top = 4; rc->right = 40; rc->bottom = 32;
    return 48u;
  }
  return 0u;
}

extern int kwfex_kdf2_w32_hook_lineto(PHYSDEV dev, INT x, INT y);
extern int kwfex_kdf2_w32_hook_rectangle(PHYSDEV dev, INT left, INT top, INT right, INT bottom);
extern int kwfex_kdf2_w32_hook_ellipse(PHYSDEV dev, INT left, INT top, INT right, INT bottom);
extern int kwfex_kdf2_w32_hook_roundrect(PHYSDEV dev, INT l, INT t, INT r, INT b, INT ew, INT eh);
extern int kwfex_kdf2_w32_hook_polypolygon(PHYSDEV dev, const POINT *pt, const INT *counts, UINT polygons);
extern int kwfex_kdf2_w32_hook_gradientfill(PHYSDEV dev, TRIVERTEX *v, ULONG nv, void *g, ULONG ng, ULONG mode);
extern int kwfex_kdf2_w32_hook_exttextout(void);
extern int kwfex_kdf2_w32_hook_gdi_flush(void);
extern int kwfex_kdf2_w32_hook_surface_delete(PHYSDEV dev);

typedef struct capture_ctx {
  uint32_t calls;
  uint32_t total_cmds;
  uint32_t ops[16];
  uint64_t last_dst_va;
  int32_t  last_dst_w;
  int32_t  last_dst_h;
  int32_t  last_dst_stride;
  uint32_t last_pen;
  uint32_t last_brush;
  uint32_t last_aux0;
  uint32_t last_aux1;
  uint32_t last_aux_bytes;
  uint32_t last_rop;
  int32_t  last_l, last_t, last_r, last_b;
  uint32_t grad_color_ok;
} capture_ctx;

static int32_t capture_submit(
    uint32_t kwxc_op, const void *batch_hdr, const void *cmds, uint32_t cmd_count, void *user_ctx) {
  capture_ctx *ctx = (capture_ctx *)user_ctx;
  const kwfex_kdf2_batch_hdr_v1 *h = (const kwfex_kdf2_batch_hdr_v1 *)batch_hdr;
  const kwfex_kdf2_cmd_v1 *c = (const kwfex_kdf2_cmd_v1 *)cmds;
  assert(kwxc_op == KWFEX_KWXC_OP_KDF2_DISPATCH);
  assert(h->magic == KWFEX_KDF2_MAGIC && h->version == KWFEX_KDF2_VERSION);
  assert(h->cmd_count == cmd_count && cmd_count >= 1u);
  ctx->calls++;
  ctx->last_dst_va = h->dst_va;
  ctx->last_dst_w = h->dst_w;
  ctx->last_dst_h = h->dst_h;
  ctx->last_dst_stride = h->dst_stride;
  for (uint32_t i = 0; i < cmd_count; ++i) {
    if (ctx->total_cmds < 16u) ctx->ops[ctx->total_cmds] = c[i].op;
    ctx->total_cmds++;
    ctx->last_l = c[i].l; ctx->last_t = c[i].t; ctx->last_r = c[i].r; ctx->last_b = c[i].b;
    ctx->last_pen = c[i].pen_colorref;
    ctx->last_brush = c[i].brush_colorref;
    ctx->last_aux0 = c[i].aux0;
    ctx->last_aux1 = c[i].aux1;
    ctx->last_aux_bytes = c[i].aux_bytes;
    ctx->last_rop = c[i].rop;
    if (c[i].op == KWFEX_KDF2_OP_GRADIENT_FILL && c[i].aux_va != 0u) {
      /* Ensure stack-packed aux is live and readable during synchronous submit. */
      const TRIVERTEX *vt = (const TRIVERTEX *)(uintptr_t)c[i].aux_va;
      const GRADIENT_RECT *gr = (const GRADIENT_RECT *)(uintptr_t)(c[i].aux_va + c[i].aux0 * 16u);
      if (vt[0].Red == 0xff00u && vt[1].Blue == 0x8800u && gr[0].UpperLeft == 0u && gr[0].LowerRight == 1u) {
        ctx->grad_color_ok = 1u;
      }
    }
  }
  return 0;
}

int main(void) {
  static uint8_t fake_bits[64 * 64 * 4];
  static DC dc;
  static DC_ATTR attr;
  static dibdrv_physdev pdev;
  memset(&dc, 0, sizeof(dc));
  memset(&attr, 0, sizeof(attr));
  memset(&pdev, 0, sizeof(pdev));

  dc.attr = &attr;
  dc.hBitmap = (HBITMAP)(uintptr_t)0x3001u; /* Mock DDB (batched). */
  attr.map_mode = MM_TEXT;
  attr.graphics_mode = GM_COMPATIBLE;
  attr.rop_mode = R2_COPYPEN;
  attr.poly_fill_mode = WINDING;
  attr.cur_pos.x = 3;
  attr.cur_pos.y = 5;

  dc.nulldrv.funcs = &null_driver;
  pdev.dev.next = &dc.nulldrv;
  pdev.dib.bits.ptr = fake_bits;
  pdev.dib.width = 64;
  pdev.dib.height = 48;
  pdev.dib.stride = 256;
  pdev.dib.bit_count = 32;
  pdev.pen_style = PS_SOLID;
  pdev.pen_width = 1;
  pdev.pen_uses_region = FALSE;
  pdev.pen_brush.style = BS_SOLID;
  pdev.pen_brush.colorref = 0x00123456u;
  pdev.brush.style = BS_SOLID;
  pdev.brush.colorref = 0x00abcdefu;

  capture_ctx ctx;
  memset(&ctx, 0, sizeof(ctx));
  kwfex_kdf2_w32_init(capture_submit, &ctx);
  kwfex_kdf2_w32_set_enabled(1);
  kwfex_kdf2_w32_reset_stats();

  /* 1. Safe fallback checks (must return 1 without dispatching). */
  pdev.dib.bit_count = 16;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 1, 2, 10, 12) == 1);
  pdev.dib.bit_count = 32;
  pdev.pen_style = PS_DASH;
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 10, 12) == 1);
  pdev.pen_style = PS_SOLID;
  pdev.clip = (HRGN)(uintptr_t)1;
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 1, 2, 10, 12) == 1);
  pdev.clip = 0;
  attr.graphics_mode = GM_ADVANCED;
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 1, 2, 10, 12, 4, 4) == 1);
  attr.graphics_mode = GM_COMPATIBLE;
  assert(ctx.calls == 0u && ctx.total_cmds == 0u);

  /* 2. Batched 4 primitives extracted from real Wine structs + surface_delete flush. */
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 20, 22) == 0);
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 4, 30, 32) == 0);
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 4, 6, 34, 36) == 0);
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 6, 8, 36, 38, 10, 12) == 0);
  assert(ctx.calls == 0u);
  assert(kwfex_kdf2_w32_hook_surface_delete(&pdev.dev) == 0);
  assert(ctx.calls == 1u && ctx.total_cmds == 4u);
  assert(ctx.last_dst_va == (uint64_t)(uintptr_t)fake_bits);
  assert(ctx.last_dst_w == 64 && ctx.last_dst_h == 48 && ctx.last_dst_stride == 256);
  assert(ctx.last_pen == 0x00123456u && ctx.last_brush == 0x00abcdefu);
  assert(ctx.last_aux0 == 10u && ctx.last_aux1 == 12u);
  assert(ctx.ops[0] == KWFEX_KDF2_OP_LINETO && ctx.ops[1] == KWFEX_KDF2_OP_RECTANGLE &&
         ctx.ops[2] == KWFEX_KDF2_OP_ELLIPSE && ctx.ops[3] == KWFEX_KDF2_OP_ROUNDRECT);

  /* 3. Polygon + GradientFill (synchronous lifetime-safe dispatch). */
  POINT pts[3] = { { 1, 1 }, { 20, 2 }, { 10, 22 } };
  INT cnt = 3;
  assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, pts, &cnt, 1u) == 0);
  assert(ctx.calls == 2u && ctx.ops[4] == KWFEX_KDF2_OP_POLYGON &&
         ctx.last_aux0 == 3u && ctx.last_aux1 == WINDING);

  TRIVERTEX vt[2];
  memset(vt, 0, sizeof(vt));
  vt[0].x = 0; vt[0].y = 0; vt[0].Red = 0xff00u;
  vt[1].x = 32; vt[1].y = 24; vt[1].Blue = 0x8800u;
  GRADIENT_RECT gr = { 0u, 1u };
  assert(kwfex_kdf2_w32_hook_gradientfill(&pdev.dev, vt, 2u, &gr, 1u, GRADIENT_FILL_RECT_H) == 0);
  assert(ctx.calls == 3u && ctx.ops[5] == KWFEX_KDF2_OP_GRADIENT_FILL &&
         ctx.last_aux0 == 2u && ctx.last_aux1 == 1u && ctx.last_aux_bytes == 40u &&
         ctx.last_rop == GRADIENT_FILL_RECT_H && ctx.grad_color_ok == 1u);

  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  /* 4. Stage AD: BS_NULL + 1-rect scissor clip batches and flushes via hook_exttextout(). */
  pdev.clip = (HRGN)(uintptr_t)0x2002u;
  pdev.brush.style = BS_NULL;
  uint32_t pre_calls = ctx.calls;
  uint32_t pre_cmds = ctx.total_cmds;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 24, 24) == 0);
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 4, 4, 28, 28, 6, 6) == 0);
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 30, 30) == 0);
  assert(ctx.calls == pre_calls);
  assert(kwfex_kdf2_w32_hook_exttextout() == 0);
  assert(ctx.calls == pre_calls + 1u && ctx.total_cmds == pre_cmds + 4u);
  assert(ctx.ops[pre_cmds] == KWFEX_KDF2_OP_SET_CLIP_RGN);
  pdev.clip = 0;
  pdev.brush.style = BS_SOLID;
  /* 5. Stage AE: DIBSection auto-sync-flushes; unknown/NULL hBitmap fails safe to sync-flush. */
  kwfex_kdf2_consumer_stats_v1 st;
  kwfex_kdf2_w32_reset_stats();
  uint32_t pre_dib_calls = ctx.calls;
  dc.hBitmap = (HBITMAP)(uintptr_t)0x3002u; /* Mock DIBSection */
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 1, 1, 12, 12) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && ctx.calls == pre_dib_calls + 1u);
  dc.hBitmap = 0; /* Unidentifiable -> fail-safe sync-flush */
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 10, 10) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && ctx.calls == pre_dib_calls + 2u);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.dib_sync_flushes == 2u);
  printf("KDF2_W32_REAL_BRIDGE_ROUNDTRIP_OK hooks=6 fallbacks=4 flush=1 del=1 grad_live=1 clip_bsnull=1 exttextout_flush=1 dib_sync=2\n");
  return 0;
}
