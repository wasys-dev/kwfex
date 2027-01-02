/* SPDX-License-Identifier: MIT */
/*
 * Pure-MIT end-to-end C11 host-side roundtrip test of the KDF2 Wine 11.0 /
 * GE-Proton11-20 `win32u/dibdrv` consumer bridge compiled with
 * `-DKWFEX_COARSE_USE_C2_ENVELOPE` against real upstream headers + a mock
 * C2 envelope dispatcher.
 *
 * Proves:
 *   1. Default-OFF zero-cost bypass (`calls == 0`, `fallbacks == 0`)
 *   2. ALL 6 `dib_driver` hooks dispatch via the full bridge->glue->consumer->C2
 *      envelope chain (`env=32 B`, `args40=40 B`, `cenv=32 B`, `magic=KWXC`,
 *      `op=15`) with `0` x86 fallback leaks
 *   3. `CODE_FLAG -6`, `COW_RO -5`, and `rdx != 1ULL -> -8` propagate cleanly
 *      without clearing/corrupting destination pixels (`bytes_mutated == 0`)
 *      and without falling back to x86 (`rc < 0`, never `1`)
 *   4. `fork()` PID-change discards stale parent batch; `surface_delete` flushes
 *      narrowly; `GradientFill` & `PolyPolygon` keep aux/points live synchronously
 *
 * ZERO Wine LGPL source copied into git.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ntgdi_private.h"
#include "dibdrv.h"
#include "dibdrv_kdf2_contract.h"
#include "kdf2_c2_envelope.h"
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

DWORD WINAPI NtGdiGetRegionData(HRGN hrgn, DWORD count, RGNDATA *data) {
  uintptr_t h = (uintptr_t)hrgn;
  if ((h == 0x2002u || h == 0x2003u || h == 0x2004u) && data && count >= 48u) {
    memset(data, 0, 48u);
    data->rdh.dwSize = 32u;
    data->rdh.iType = RDH_RECTANGLES;
    data->rdh.nCount = 1u;
    data->rdh.nRgnSize = 16u;
    RECT *rc = (RECT *)data->Buffer;
    int off = (int)(h - 0x2002u) * 4;
    rc->left = 8 + off; rc->top = 8 + off; rc->right = 56; rc->bottom = 40;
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
extern int kwfex_kdf2_w32_hook_patblt(PHYSDEV dev, const struct bitblt_coords *dst, DWORD rop);
extern int kwfex_kdf2_w32_hook_barrier_dst(PHYSDEV dev);
extern int kwfex_kdf2_w32_hook_barrier_exttextout(PHYSDEV dev, UINT flags, const RECT *rect, UINT count);
extern int kwfex_kdf2_w32_hook_barrier_coords(PHYSDEV dev, const struct bitblt_coords *dst);
extern int kwfex_kdf2_w32_hook_barrier_blt(PHYSDEV dst_dev, PHYSDEV src_dev, const struct bitblt_coords *dst);
extern int kwfex_kdf2_w32_hook_gdi_flush(void);
extern int kwfex_kdf2_w32_hook_surface_delete(PHYSDEV dev);

typedef struct mock_c2_ctx {
  uint32_t env_calls;
  uint32_t total_cmds;
  uint32_t ops[16];
  uint64_t next_rdx;
  int32_t  next_status;
  uint64_t last_dst_va;
  uint32_t last_cmd_count;
  uint32_t grad_ok;
} mock_c2_ctx;

static uint32_t g_pf_order[8];
static uint32_t g_pf_order_n = 0u;
static uint32_t g_kbt1_q[8];
static uint32_t g_kbt1_n = 0u;
static uint32_t g_kbt1_flushes = 0u;
static uint32_t g_bidir_order[16];
static uint32_t g_bidir_n = 0u;
static PHYSDEV  g_bidir_dev = NULL;
static int      g_bidir_mode = 0;
static int      g_in_kbt1_flush = 0;

static void mock_pre_flush(void) {
  if (g_bidir_mode) {
    if (g_in_kbt1_flush || g_kbt1_n == 0u) return;
    g_in_kbt1_flush = 1;
    g_kbt1_flushes++;
    /* Simulate real Wine barrier call mid-KBT1 flush (must be safe no-op!). */
    if (g_bidir_dev) (void)kwfex_kdf2_w32_hook_barrier_dst(g_bidir_dev);
    for (uint32_t i = 0u; i < g_kbt1_n; ++i) {
      if (g_bidir_n < 16u) g_bidir_order[g_bidir_n++] = g_kbt1_q[i];
    }
    g_kbt1_n = 0u;
    g_in_kbt1_flush = 0;
    return;
  }
  if (g_pf_order_n < 8u) g_pf_order[g_pf_order_n++] = 1u;
  /* Re-entrant flush inside pre_flush_fn must be a safe no-op! */
  (void)kwfex_kdf2_w32_flush();
}

static int32_t mock_c2_env_submit(
    uint32_t kwxc_op, const void *batch_hdr, const void *cmds, uint32_t cmd_count, void *user_ctx) {
  if (g_bidir_mode) {
    const kwfex_kdf2_cmd_v1 *cs = (const kwfex_kdf2_cmd_v1 *)cmds;
    for (uint32_t i = 0u; i < cmd_count; ++i) {
      if (cs[i].op != KWFEX_KDF2_OP_SET_CLIP_RGN && g_bidir_n < 16u) {
        g_bidir_order[g_bidir_n++] = cs[i].pen_colorref ? cs[i].pen_colorref : cs[i].brush_colorref;
      }
    }
  }
  if (g_pf_order_n < 8u) g_pf_order[g_pf_order_n++] = 2u;
  mock_c2_ctx *ctx = (mock_c2_ctx *)user_ctx;
  kwfex_kdf2_c2_coarse_env_v1 cenv;
  kwfex_kdf2_c2_coarse_args40 args;
  kwfex_kdf2_c2_call_envelope_v env;
  uint64_t status_out = 0ULL;

  kwfex_kdf2_c2_build_envelope(
      kwxc_op,
      (uint64_t)(uintptr_t)batch_hdr,
      (uint64_t)(uintptr_t)cmds,
      cmd_count * (uint32_t)sizeof(kwfex_kdf2_cmd_v1),
      &cenv, &args, &env, &status_out);

  assert(env.magic == KWFEX_KDF2_C2_FT_CALL_MAGIC);
  assert(env.version == KWFEX_KDF2_C2_FT_CALL_VERSION);
  assert(env.op == 1u && env.args_bytes == 40u);
  assert(args.magic == KWFEX_KDF2_CPUID_COARSE_LEAF && args.op == KWFEX_KWXC_OP_KDF2_DISPATCH);
  assert(cenv.op == KWFEX_KWXC_OP_KDF2_DISPATCH);
  assert(cenv.aux_len == cmd_count * (uint32_t)sizeof(kwfex_kdf2_cmd_v1));

  const kwfex_kdf2_batch_hdr_v1 *h = (const kwfex_kdf2_batch_hdr_v1 *)(uintptr_t)cenv.req_va;
  const kwfex_kdf2_cmd_v1 *c = (const kwfex_kdf2_cmd_v1 *)(uintptr_t)cenv.aux_va;
  assert(h->magic == KWFEX_KDF2_MAGIC && h->version == KWFEX_KDF2_VERSION && h->cmd_count == cmd_count);

  ctx->env_calls++;
  ctx->last_dst_va = h->dst_va;
  ctx->last_cmd_count = cmd_count;

  /* Simulate atomic kernel preflight fault (0 bytes mutated!). */
  cenv.status_out = ctx->next_status;
  int32_t rc = kwfex_kdf2_c2_decode_result(0ULL, ctx->next_rdx, cenv.status_out);
  if (rc != 0) return rc;

  for (uint32_t i = 0; i < cmd_count; ++i) {
    if (ctx->total_cmds < 16u) ctx->ops[ctx->total_cmds] = c[i].op;
    ctx->total_cmds++;
    if (c[i].op == KWFEX_KDF2_OP_GRADIENT_FILL && c[i].aux_va != 0u) {
      const TRIVERTEX *vt = (const TRIVERTEX *)(uintptr_t)c[i].aux_va;
      const GRADIENT_RECT *gr = (const GRADIENT_RECT *)(uintptr_t)(c[i].aux_va + c[i].aux0 * 16u);
      if (vt[0].Red == 0xee00u && vt[1].Green == 0x7700u && gr[0].UpperLeft == 0u && gr[0].LowerRight == 1u) {
        ctx->grad_ok = 1u;
      }
    }
  }
  return 0;
}

int main(void) {
  static uint8_t fb[64 * 48 * 4];
  static uint8_t fb_snap[64 * 48 * 4];
  for (size_t i = 0; i < sizeof(fb); ++i) fb[i] = (uint8_t)((i * 37u + 11u) & 0xffu);
  memcpy(fb_snap, fb, sizeof(fb));

  static DC dc;
  static DC_ATTR attr;
  static dibdrv_physdev pdev;
  memset(&dc, 0, sizeof(dc));
  memset(&attr, 0, sizeof(attr));
  memset(&pdev, 0, sizeof(pdev));
  dc.attr = &attr;
  dc.hBitmap = (HBITMAP)(uintptr_t)0x3001u; /* Mock DDB (batched). */
  dc.nulldrv.funcs = &null_driver;
  pdev.dev.next = &dc.nulldrv;
  attr.map_mode = MM_TEXT;
  attr.graphics_mode = GM_COMPATIBLE;
  attr.rop_mode = R2_COPYPEN;
  attr.poly_fill_mode = ALTERNATE;
  attr.cur_pos.x = 2; attr.cur_pos.y = 3;
  pdev.dib.bits.ptr = fb;
  pdev.dib.width = 64; pdev.dib.height = 48; pdev.dib.stride = 256; pdev.dib.bit_count = 32;
  pdev.pen_style = PS_SOLID; pdev.pen_width = 1; pdev.pen_uses_region = FALSE;
  pdev.pen_brush.style = BS_SOLID; pdev.pen_brush.colorref = 0x0011aa22u;
  pdev.brush.style = BS_SOLID; pdev.brush.colorref = 0x0033bb44u;

  mock_c2_ctx ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.next_rdx = 1ULL;
  kwfex_kdf2_consumer_stats_v1 st;

  /* 1. Default-OFF bypass */
  kwfex_kdf2_w32_init(mock_c2_env_submit, &ctx);
  kwfex_kdf2_w32_set_enabled(0);
  kwfex_kdf2_w32_reset_stats();
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 0, 0, 10, 10) == 1);
  kwfex_kdf2_w32_get_stats(&st);
  assert(ctx.env_calls == 0u && st.calls == 0u && st.fallbacks == 0u);

  /* 2. All 6 dib_driver hooks through C2 envelope (0 x86 fallback leaks!) */
  kwfex_kdf2_w32_set_enabled(1);
  kwfex_kdf2_w32_reset_stats();
  kwfex_kdf2_w32_set_pid_override(2001u);
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 12, 14) == 0);
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 1, 2, 30, 20) == 0);
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 3, 4, 28, 22) == 0);
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 4, 5, 32, 24, 6, 6) == 0);
  POINT pts[3] = { { 1, 1 }, { 15, 3 }, { 8, 18 } };
  INT cnt = 3;
  assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, pts, &cnt, 1u) == 0);
  TRIVERTEX vt[2]; memset(vt, 0, sizeof(vt));
  vt[0].Red = 0xee00u; vt[1].x = 20; vt[1].y = 12; vt[1].Green = 0x7700u;
  GRADIENT_RECT gr = { 0u, 1u };
  assert(kwfex_kdf2_w32_hook_gradientfill(&pdev.dev, vt, 2u, &gr, 1u, GRADIENT_FILL_RECT_V) == 0);
  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.fallbacks == 0u && st.faults == 0u && ctx.total_cmds == 6u && ctx.grad_ok == 1u);
  assert(ctx.last_dst_va == (uint64_t)(uintptr_t)fb);
  assert(ctx.ops[0] == KWFEX_KDF2_OP_LINETO && ctx.ops[1] == KWFEX_KDF2_OP_RECTANGLE &&
         ctx.ops[2] == KWFEX_KDF2_OP_ELLIPSE && ctx.ops[3] == KWFEX_KDF2_OP_ROUNDRECT &&
         ctx.ops[4] == KWFEX_KDF2_OP_POLYGON && ctx.ops[5] == KWFEX_KDF2_OP_GRADIENT_FILL);

  /* 3. Atomic CODE_FLAG (-6), COW_RO (-5), and envelope miss (rdx=0 -> -8) with 0 fallback leaks & 0 bytes mutated! */
  ctx.next_rdx = 1ULL; ctx.next_status = -6;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 0, 0, 16, 16) == 0);
  assert(kwfex_kdf2_w32_hook_gdi_flush() == -6);
  assert(kwfex_kdf2_w32_pending_count() == 0u && memcmp(fb, fb_snap, sizeof(fb)) == 0);

  ctx.next_rdx = 1ULL; ctx.next_status = -5;
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 2, 2, 18, 18) == 0);
  assert(kwfex_kdf2_w32_hook_surface_delete(&pdev.dev) == -5);
  assert(kwfex_kdf2_w32_pending_count() == 0u && memcmp(fb, fb_snap, sizeof(fb)) == 0);

  ctx.next_rdx = 0ULL; ctx.next_status = 0;
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 9, 9) == 0);
  assert(kwfex_kdf2_w32_hook_gdi_flush() == -8);
  assert(kwfex_kdf2_w32_pending_count() == 0u && memcmp(fb, fb_snap, sizeof(fb)) == 0);

  kwfex_kdf2_w32_get_stats(&st);
  assert(st.fallbacks == 0u && st.faults == 3u);

  /* 4. fork() PID change drops stale parent commands with 0 child submit! */
  ctx.next_rdx = 1ULL; ctx.next_status = 0;
  uint32_t calls_before_fork = ctx.env_calls;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 1, 1, 8, 8) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 1u);
  kwfex_kdf2_w32_set_pid_override(2002u);
  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && ctx.env_calls == calls_before_fork);
  kwfex_kdf2_w32_set_pid_override(0u);

  printf("KDF2_%s_C2_E2E_ROUNDTRIP_OK hooks=6 fallbacks=0 code_flag=-6 cow_ro=-5 env_miss=-8 fork_discard=1 bytes_mutated=0\n",
         KDF2_E2E_FLAVOR);

  /* 5. Live opt-in safety: mixed autobatch+KDF2 GetImage flush + graceful bypass
   *    across ALL 6 hooks (including PolyPolygon & GradientFill!) on unsupported
   *    ROP / brush / non-32bpp / clip / GM_ADVANCED / dashed pen. */
  ctx.next_rdx = 1ULL; ctx.next_status = 0;
  kwfex_kdf2_w32_reset_stats();
  uint32_t cmds_pre_getimg = ctx.total_cmds;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 18, 18) == 0);
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 20, 20) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 2u);
  /* Simulate dibdrv_GetImage pre-readback barrier calling hook_gdi_flush(). */
  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && ctx.total_cmds == cmds_pre_getimg + 2u);

  uint32_t env_calls_before = ctx.env_calls;
  for (int mode = 0; mode < 13; ++mode) {
    DC_ATTR saved_attr = attr;
    dibdrv_physdev saved_pdev = pdev;
    if (mode == 0) attr.rop_mode = R2_XORPEN;
    else if (mode == 1) pdev.brush.style = BS_HATCHED;
    else if (mode == 2) pdev.dib.bit_count = 16;
    else if (mode == 3) pdev.clip = (HRGN)(uintptr_t)0x1u;
    else if (mode == 4) attr.graphics_mode = GM_ADVANCED;
    else if (mode == 5) pdev.pen_style = PS_DASH;
    else if (mode == 6) pdev.dib.stride = -256; /* bottom-up negative stride */
    else if (mode == 7) pdev.pen_style = PS_NULL;
    else if (mode == 8) pdev.brush.style = BS_PATTERN;
    else if (mode == 9) pdev.pen_width = 2;
    else if (mode == 10) {
      pdev.dib.compression = BI_BITFIELDS;
      pdev.dib.red_mask = 0x000000ffu;
      pdev.dib.green_mask = 0x0000ff00u;
      pdev.dib.blue_mask = 0x00ff0000u;
    }
    else if (mode == 11) {
      pdev.dib.rect.left = 4;
      pdev.dib.rect.right = pdev.dib.width;
      pdev.dib.rect.bottom = pdev.dib.height;
    }
    else if (mode == 12) pdev.dib.stride = pdev.dib.width * 4 - 4;

    assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 10, 10) == 1);
    assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 1, 1, 12, 12) == 1);
    assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 1, 1, 12, 12) == 1);
    assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 1, 1, 12, 12, 4, 4) == 1);
    assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, pts, &cnt, 1u) == 1);
    assert(kwfex_kdf2_w32_hook_gradientfill(&pdev.dev, vt, 2u, &gr, 1u, GRADIENT_FILL_RECT_V) == 1);
    assert(kwfex_kdf2_w32_pending_count() == 0u);

    attr = saved_attr;
    pdev = saved_pdev;
  }
  kwfex_kdf2_w32_get_stats(&st);
  assert(ctx.env_calls == env_calls_before && st.bypassed == 78u && st.fallbacks == 0u && st.faults == 0u);
  assert(memcmp(fb, fb_snap, sizeof(fb)) == 0);
  printf("KDF2_%s_OPTIN_SAFETY_OK getimage_flush=1 bypass_cases=13 hooks=6 bypassed=78 env_calls_delta=0 bytes_mutated=0\n",
         KDF2_E2E_FLAVOR);

  /* 6. Stage AD: Nuklear-pattern intra-frame batching with BS_NULL + scissor HRGN clip
   *    (4 shapes under identical clip -> 1 SET_CLIP_RGN + 4 draws in 1 envelope call;
   *    followed by unclipped draw -> SET_CLIP_RGN clear + draw; flushed via hook_exttextout). */
  kwfex_kdf2_w32_reset_stats();
  ctx.total_cmds = 0u;
  uint32_t env_pre_ad = ctx.env_calls;
  pdev.clip = (HRGN)(uintptr_t)0x2002u;
  pdev.brush.style = BS_NULL;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 10, 10, 50, 36) == 0);
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 12, 12, 48, 34, 6, 6) == 0);
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 14, 14, 30, 30) == 0);
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 44, 28) == 0);
  /* Clipped PolyPolygon & GradientFill must flush pending batch first to keep
   * exact draw order, then fail closed cleanly (bypass). */
  assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, pts, &cnt, 1u) == 1);
  assert(ctx.env_calls == env_pre_ad + 1u && kwfex_kdf2_w32_pending_count() == 0u);
  assert(kwfex_kdf2_w32_hook_gradientfill(&pdev.dev, vt, 2u, &gr, 1u, GRADIENT_FILL_RECT_V) == 1);
  assert(ctx.env_calls == env_pre_ad + 1u && kwfex_kdf2_w32_pending_count() == 0u);
  pdev.clip = 0;
  pdev.brush.style = BS_SOLID;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 0, 0, 16, 16) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 2u);
  assert(kwfex_kdf2_w32_hook_exttextout() == 0);
  assert(ctx.env_calls == env_pre_ad + 2u && ctx.total_cmds == 7u);
  assert(ctx.ops[0] == KWFEX_KDF2_OP_SET_CLIP_RGN &&
         ctx.ops[1] == KWFEX_KDF2_OP_RECTANGLE &&
         ctx.ops[2] == KWFEX_KDF2_OP_ROUNDRECT &&
         ctx.ops[3] == KWFEX_KDF2_OP_ELLIPSE &&
         ctx.ops[4] == KWFEX_KDF2_OP_LINETO &&
         ctx.ops[5] == KWFEX_KDF2_OP_SET_CLIP_RGN &&
         ctx.ops[6] == KWFEX_KDF2_OP_RECTANGLE);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.clip_cmds == 2u && st.bs_null_calls == 3u && st.bypassed == 2u &&
         st.barrier_flushes == 1u && st.fallbacks == 0u && st.faults == 0u);
  printf("KDF2_%s_NUKLEAR_BATCH_OK env_calls=2 cmds=7 clip_cmds=2 bs_null=3 clipped_pg_bypass=2 bar_fl=1 exttextout_flush=1\n",
         KDF2_E2E_FLAVOR);

  /* 7. Stage AE: DDB stays batched vs DIBSection (and NULL hBitmap) auto-sync-flush. */
  kwfex_kdf2_w32_reset_stats();
  uint32_t env_pre_ae = ctx.env_calls;
  dc.hBitmap = (HBITMAP)(uintptr_t)0x3001u; /* DDB */
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 18, 18) == 0);
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 20, 20) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 2u && ctx.env_calls == env_pre_ae);
  assert(kwfex_kdf2_w32_hook_exttextout() == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && ctx.env_calls == env_pre_ae + 1u);

  dc.hBitmap = (HBITMAP)(uintptr_t)0x3002u; /* DIBSection */
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 18, 18) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && ctx.env_calls == env_pre_ae + 2u);
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 20, 20) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && ctx.env_calls == env_pre_ae + 3u);

  dc.hBitmap = 0; /* Unidentifiable -> conservative auto-sync-flush */
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 4, 4, 20, 20) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && ctx.env_calls == env_pre_ae + 4u);

  dc.hBitmap = (HBITMAP)(uintptr_t)0x3001u;
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.dib_sync_flushes == 3u && st.fallbacks == 0u && st.faults == 0u);
  printf("KDF2_%s_DDB_VS_DIBSECTION_OK ddb_batched=1 dib_sync=3 env_calls=4 fallbacks=0\n",
         KDF2_E2E_FLAVOR);

  /* 8. Stage AF: full 50-draw Nuklear frame across 3 scissor panels fits in 1 batch
   *    (3 deduped SET_CLIP_RGN + 50 draws = 53 <= KWFEX_KDF2_W32_BATCH_CAP=64). */
  kwfex_kdf2_w32_reset_stats();
  uint32_t env_pre_af = ctx.env_calls;
  uint32_t cmds_pre_af = ctx.total_cmds;
  const HRGN scissors[3] = {
    (HRGN)(uintptr_t)0x2002u, (HRGN)(uintptr_t)0x2003u, (HRGN)(uintptr_t)0x2004u
  };
  for (int i = 0; i < 50; ++i) {
    pdev.clip = scissors[i < 16 ? 0 : (i < 34 ? 1 : 2)];
    pdev.brush.style = (i & 1) ? BS_NULL : BS_SOLID;
    if ((i % 3) == 0) assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 10 + (i % 40), 12 + (i % 24)) == 0);
    else if ((i % 3) == 1) assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 10, 10, 32 + (i % 20), 28) == 0);
    else assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 10, 10, 34 + (i % 16), 30, 4, 4) == 0);
  }
  assert(ctx.env_calls == env_pre_af && kwfex_kdf2_w32_pending_count() == 53u);
  assert(kwfex_kdf2_w32_hook_exttextout() == 0);
  assert(ctx.env_calls == env_pre_af + 1u && ctx.total_cmds == cmds_pre_af + 53u);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.clip_cmds == 3u && st.fallbacks == 0u && st.faults == 0u);
  pdev.clip = 0;
  pdev.brush.style = BS_SOLID;
  printf("KDF2_%s_NUKLEAR_FULL_FRAME_OK cap=%u draws=50 clip_cmds=3 total_cmds=53 env_calls=1 fallbacks=0\n",
         KDF2_E2E_FLAVOR, (unsigned)KWFEX_KDF2_W32_BATCH_CAP);

  /* 9. Stage AJ: tp2-shaped Nuklear dirty-bbox & dst_va barrier filtering:
   *    non-overlapping PatBlt / different-surface ExtTextOut / disjoint StretchBlt
   *    stay inside 1 batch (flushes << draws, clip_cmds << draws); overlapping PatBlt
   *    and src==dst StretchBlt flush strictly to preserve exact draw order! */
  kwfex_kdf2_w32_reset_stats();
  uint32_t env_pre_aj = ctx.env_calls;
  uint32_t cmds_pre_aj = ctx.total_cmds;
  static uint8_t fb2[64 * 48 * 4];
  static dibdrv_physdev pdev_other;
  memset(&pdev_other, 0, sizeof(pdev_other));
  pdev_other.dev.funcs = pdev.dev.funcs;
  pdev_other.dib.bits.ptr = fb2;
  pdev_other.dib.width = 64; pdev_other.dib.height = 48; pdev_other.dib.stride = 256; pdev_other.dib.bit_count = 32;

  pdev.clip = (HRGN)(uintptr_t)0x2002u;
  pdev.brush.style = BS_SOLID;
  /* Widget 1 in [8..24, 8..22] */
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 24, 22, 4, 4) == 0);
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 10, 10, 20, 20) == 0);
  /* Disjoint PatBlt at [40..60, 28..44] MUST NOT flush! */
  struct bitblt_coords b_disjoint; memset(&b_disjoint, 0, sizeof(b_disjoint));
  b_disjoint.visrect.left = 40; b_disjoint.visrect.top = 28; b_disjoint.visrect.right = 60; b_disjoint.visrect.bottom = 44;
  assert(kwfex_kdf2_w32_hook_barrier_coords(&pdev.dev, &b_disjoint) == 0);
  /* ExtTextOut on DIFFERENT surface fb2 MUST NOT flush! */
  assert(kwfex_kdf2_w32_hook_barrier_dst(&pdev_other.dev) == 0);
  /* Disjoint StretchBlt reading from unrelated surface fb2 MUST NOT flush! */
  assert(kwfex_kdf2_w32_hook_barrier_blt(&pdev.dev, &pdev_other.dev, &b_disjoint) == 0);
  /* More shapes under SAME clip -> deduped (still 1 SET_CLIP_RGN total)! */
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 22, 20) == 0);
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 12, 12, 26, 24, 4, 4) == 0);
  assert(ctx.env_calls == env_pre_aj && kwfex_kdf2_w32_pending_count() == 5u);

  /* Overlapping PatBlt at [14..30, 14..30] MUST flush exact batch! */
  struct bitblt_coords b_overlap; memset(&b_overlap, 0, sizeof(b_overlap));
  b_overlap.visrect.left = 14; b_overlap.visrect.top = 14; b_overlap.visrect.right = 30; b_overlap.visrect.bottom = 30;
  assert(kwfex_kdf2_w32_hook_barrier_coords(&pdev.dev, &b_overlap) == 0);
  assert(ctx.env_calls == env_pre_aj + 1u && kwfex_kdf2_w32_pending_count() == 0u);

  /* Queue another shape, then StretchBlt reading from SAME surface fb -> MUST flush conservatively! */
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 2u);
  assert(kwfex_kdf2_w32_hook_barrier_blt(&pdev_other.dev, &pdev.dev, &b_disjoint) == 0);
  assert(ctx.env_calls == env_pre_aj + 2u && kwfex_kdf2_w32_pending_count() == 0u);

  /* Non-dibdrv src_dev (funcs mismatch) -> MUST flush conservatively! */
  static const struct gdi_dc_funcs foreign_funcs;
  static struct gdi_physdev foreign_src;
  memset(&foreign_src, 0, sizeof(foreign_src));
  foreign_src.funcs = &foreign_funcs;
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 0);
  assert(kwfex_kdf2_w32_hook_barrier_blt(&pdev_other.dev, &foreign_src, &b_disjoint) == 0);
  assert(ctx.env_calls == env_pre_aj + 3u && kwfex_kdf2_w32_pending_count() == 0u);
  assert(ctx.total_cmds == cmds_pre_aj + 9u);

  kwfex_kdf2_w32_get_stats(&st);
  assert(st.barrier_skipped_dst == 1u && st.barrier_skipped_box == 2u && st.barrier_flushes == 3u &&
         st.clip_dedup_hits == 3u && st.max_batch_cmds == 5u && st.fallbacks == 0u && st.faults == 0u);
  pdev.clip = 0;
  printf("KDF2_%s_DIRTY_BARRIER_BATCH_OK bar_fl=3 bar_sk_dst=1 bar_sk_box=2 clip_dedup=3 max_batch=5 total_cmds=9 env_calls=3\n",
         KDF2_E2E_FLAVOR);

  /* 10. Stage AK: solid PatBlt(PATCOPY) on DDB coalesces directly into open KDF2 batch
   *     (reusing existing KDF2_OP_PATBLT, ZERO new opcodes!), even with PS_NULL / pen_width=2
   *     and OOB visrect clamping; ineligible PatBlt (PATINVERT / BS_HATCHED / DIBSection)
   *     flushes overlapping draws first and falls back cleanly (rc=1). */
  kwfex_kdf2_w32_reset_stats();
  uint32_t env_pre_ak = ctx.env_calls;
  uint32_t cmds_pre_ak = ctx.total_cmds;
  pdev.clip = (HRGN)(uintptr_t)0x2002u;
  pdev.brush.style = BS_SOLID;
  pdev.pen_style = PS_SOLID;
  pdev.pen_width = 1;
  dc.hBitmap = (HBITMAP)(uintptr_t)0x3001u; /* DDB */
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 28, 26, 4, 4) == 0);
  /* Overlapping solid PatBlt with PS_NULL pen & pen_width=2 MUST still coalesce! */
  pdev.pen_style = PS_NULL;
  pdev.pen_width = 2;
  struct bitblt_coords b_pat_in; memset(&b_pat_in, 0, sizeof(b_pat_in));
  b_pat_in.visrect.left = 10; b_pat_in.visrect.top = 10; b_pat_in.visrect.right = 24; b_pat_in.visrect.bottom = 22;
  assert(kwfex_kdf2_w32_hook_patblt(&pdev.dev, &b_pat_in, PATCOPY) == 0);
  /* OOB visrect MUST clamp cleanly to [0,0,64,48] and stay batched! */
  struct bitblt_coords b_pat_oob; memset(&b_pat_oob, 0, sizeof(b_pat_oob));
  b_pat_oob.visrect.left = -10; b_pat_oob.visrect.top = -5; b_pat_oob.visrect.right = 70; b_pat_oob.visrect.bottom = 55;
  assert(kwfex_kdf2_w32_hook_patblt(&pdev.dev, &b_pat_oob, PATCOPY) == 0);
  pdev.pen_style = PS_SOLID;
  pdev.pen_width = 1;
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 26, 24) == 0);
  /* ALL 4 draws + 1 deduped SET_CLIP_RGN = 5 cmds in ONE single batch! */
  assert(ctx.env_calls == env_pre_ak && kwfex_kdf2_w32_pending_count() == 5u);
  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  assert(ctx.env_calls == env_pre_ak + 1u && ctx.total_cmds == cmds_pre_ak + 5u);
  /* Ineligible PATINVERT overlapping queued RoundRect MUST flush first and return 1! */
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 24, 22, 4, 4) == 0);
  assert(kwfex_kdf2_w32_hook_patblt(&pdev.dev, &b_pat_in, PATINVERT) == 1);
  assert(ctx.env_calls == env_pre_ak + 2u && kwfex_kdf2_w32_pending_count() == 0u);
  /* BS_HATCHED -> fallback 1 */
  pdev.brush.style = BS_HATCHED;
  assert(kwfex_kdf2_w32_hook_patblt(&pdev.dev, &b_pat_in, PATCOPY) == 1);
  pdev.brush.style = BS_SOLID;
  /* DIBSection -> fallback 1 (never coalesced!) */
  dc.hBitmap = (HBITMAP)(uintptr_t)0x3002u;
  assert(kwfex_kdf2_w32_hook_patblt(&pdev.dev, &b_pat_in, PATCOPY) == 1);
  dc.hBitmap = (HBITMAP)(uintptr_t)0x3001u;
  pdev.clip = 0;
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.patblt_calls == 2u && st.clip_cmds == 2u && st.clip_dedup_hits == 3u &&
         st.barrier_flushes == 1u && st.fallbacks == 0u && st.faults == 0u);
  printf("KDF2_%s_PATBLT_COALESCE_OK patblt=2 oob_clamped=1 env_calls=2 patinvert_fb=1 hatch_fb=1 dib_fb=1 bar_fl=1 clip_dedup=3\n",
         KDF2_E2E_FLAVOR);

  /* 11. Stage AL (#8930): KWFEX_KDF2_OP_MASK per-op bisection cleanly isolates
   *     LineTo / Ellipse / RoundRect / BS_NULL / PatBlt with draw-order barriers. */
  kwfex_kdf2_w32_reset_stats();
  uint32_t env_pre_al = ctx.env_calls;
  dc.hBitmap = (HBITMAP)(uintptr_t)0x3001u;
  pdev.clip = 0;
  pdev.brush.style = BS_SOLID;
  kwfex_kdf2_w32_set_op_mask(KWFEX_KDF2_OPMASK_ALL & ~KWFEX_KDF2_OPMASK_LINETO);
  assert(kwfex_kdf2_w32_get_op_mask() == (KWFEX_KDF2_OPMASK_ALL & ~KWFEX_KDF2_OPMASK_LINETO));
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 0);
  /* Masked-off LineTo flushes queued RoundRect first and returns 1 (no dangling clip!). */
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 20, 20) == 1);
  assert(ctx.env_calls == env_pre_al + 1u && kwfex_kdf2_w32_pending_count() == 0u);
  /* Mask off BS_NULL -> BS_SOLID RoundRect queues, BS_NULL RoundRect bypasses! */
  kwfex_kdf2_w32_set_op_mask(KWFEX_KDF2_OPMASK_ALL & ~KWFEX_KDF2_OPMASK_BS_NULL);
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 0);
  pdev.brush.style = BS_NULL;
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 1);
  assert(ctx.env_calls == env_pre_al + 2u && kwfex_kdf2_w32_pending_count() == 0u);
  pdev.brush.style = BS_SOLID;
  /* Mask off PatBlt -> bypasses 1 cleanly! */
  kwfex_kdf2_w32_set_op_mask(KWFEX_KDF2_OPMASK_ALL & ~KWFEX_KDF2_OPMASK_PATBLT);
  assert(kwfex_kdf2_w32_hook_patblt(&pdev.dev, &b_pat_in, PATCOPY) == 1);
  /* Mask off Ellipse -> bypasses 1 cleanly! */
  kwfex_kdf2_w32_set_op_mask(KWFEX_KDF2_OPMASK_ALL & ~KWFEX_KDF2_OPMASK_ELLIPSE);
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 8, 8, 22, 20) == 1);
  kwfex_kdf2_w32_set_op_mask(KWFEX_KDF2_OPMASK_ALL);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.bypassed == 3u && st.barrier_flushes == 2u && st.fallbacks == 0u && st.faults == 0u);
  printf("KDF2_%s_OP_MASK_BISECT_OK lineto_mask=1 bs_null_mask=1 patblt_mask=1 ellipse_mask=1 bar_fl=2 bypassed=3\n",
         KDF2_E2E_FLAVOR);

  /* 12. Stage AP (#8974): reverse KBT1->KDF2 pre_flush barrier fires strictly BEFORE
   *     every KDF2 submit_fn (both batched flush AND direct submit_single), with safe
   *     re-entrancy and zero overhead when NULL. */
  g_pf_order_n = 0u;
  kwfex_kdf2_w32_set_pre_flush_fn(mock_pre_flush);
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 0);
  assert(g_pf_order_n == 0u); /* Queued, not flushed yet. */
  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  /* PolyPolygon calls flush() (0 pending) then try_polygon_ex() -> submit_single()! */
  assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, pts, &cnt, 1u) == 0);
  assert(g_pf_order_n == 4u &&
         g_pf_order[0] == 1u && g_pf_order[1] == 2u &&
         g_pf_order[2] == 1u && g_pf_order[3] == 2u);
  kwfex_kdf2_w32_set_pre_flush_fn(NULL);
  printf("KDF2_%s_PRE_FLUSH_BARRIER_OK batched=1 single=1 reentrant_safe=1 order=1,2,1,2\n",
         KDF2_E2E_FLAVOR);

  /* 13. Stage AQ (#8983): bidirectional KBT1 <-> KDF2 re-entrant interleaving
   *     preserves exact draw order 1,2,3,4,5,6 with zero recursion/double-flush,
   *     plus ExtTextOut ETO_OPAQUE / ETO_CLIPPED device-coord barrier filtering. */
  g_kbt1_n = 0u; g_kbt1_flushes = 0u; g_bidir_n = 0u; g_in_kbt1_flush = 0;
  g_bidir_dev = &pdev.dev;
  g_bidir_mode = 1;
  kwfex_kdf2_w32_set_pre_flush_fn(mock_pre_flush);
  kwfex_kdf2_w32_reset_stats();
  dc.hBitmap = (HBITMAP)(uintptr_t)0x3001u;
  pdev.clip = 0;
  pdev.brush.style = BS_SOLID;
  /* KBT1(1) -> KDF2(2,3) -> KDF2 flush -> KBT1(4) -> KDF2(5) -> KDF2 flush -> KBT1(6) -> KBT1 flush */
  g_kbt1_q[g_kbt1_n++] = 1u;
  pdev.pen_brush.colorref = 2u; pdev.brush.colorref = 2u;
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 4, 4, 20, 18, 4, 4) == 0);
  pdev.pen_brush.colorref = 3u; pdev.brush.colorref = 3u;
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 18, 16) == 0);
  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  g_kbt1_q[g_kbt1_n++] = 4u;
  pdev.pen_brush.colorref = 5u; pdev.brush.colorref = 5u;
  assert(kwfex_kdf2_w32_hook_patblt(&pdev.dev, &b_pat_in, PATCOPY) == 0);
  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  g_kbt1_q[g_kbt1_n++] = 6u;
  mock_pre_flush();
  assert(g_kbt1_flushes == 3u && g_bidir_n == 6u &&
         g_bidir_order[0] == 1u && g_bidir_order[1] == 2u && g_bidir_order[2] == 3u &&
         g_bidir_order[3] == 4u && g_bidir_order[4] == 5u && g_bidir_order[5] == 6u);
  g_bidir_mode = 0;
  kwfex_kdf2_w32_set_pre_flush_fn(NULL);
  /* ExtTextOut barrier filtering checks (rect is already device coords from
   * NtGdiExtTextOutW: count=0 noop, disjoint ETO_OPAQUE/CLIPPED skip even in
   * GM_ADVANCED, overlap + unclipped text with count>0 flush). */
  kwfex_kdf2_w32_reset_stats();
  pdev.pen_brush.colorref = 0x0011aa22u; pdev.brush.colorref = 0x0033bb44u;
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 0);
  RECT rc_disj = { 40, 28, 60, 44 };
  RECT rc_ovlp = { 12, 12, 28, 24 };
  assert(kwfex_kdf2_w32_hook_barrier_exttextout(&pdev.dev, 0u, NULL, 0u) == 0);
  assert(kwfex_kdf2_w32_hook_barrier_exttextout(&pdev.dev, ETO_OPAQUE, &rc_disj, 0u) == 0);
  attr.graphics_mode = GM_ADVANCED;
  assert(kwfex_kdf2_w32_hook_barrier_exttextout(&pdev.dev, ETO_CLIPPED, &rc_disj, 4u) == 0);
  attr.graphics_mode = GM_COMPATIBLE;
  assert(kwfex_kdf2_w32_pending_count() == 1u);
  assert(kwfex_kdf2_w32_hook_barrier_exttextout(&pdev.dev, ETO_OPAQUE, &rc_ovlp, 0u) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 0);
  assert(kwfex_kdf2_w32_hook_barrier_exttextout(&pdev.dev, 0u, &rc_disj, 4u) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.barrier_skipped_box == 2u && st.barrier_flushes == 2u && st.fallbacks == 0u && st.faults == 0u);
  printf("KDF2_%s_BIDIR_KBT1_INTERLEAVE_OK ops=6 order=1,2,3,4,5,6 kbt1_flushes=3 eto_skip_box=2 eto_fl=2 devcoords=1\n",
         KDF2_E2E_FLAVOR);

  /* 14. Stage AR (#9002): non-zero dib.rect (17,23) child-window offset +
   *     non-zero vport_org/wnd_org/LAYOUT_RTL bypass & draw-order barrier parity. */
  kwfex_kdf2_w32_reset_stats();
  pdev.clip = 0;
  pdev.brush.style = BS_SOLID;
  pdev.pen_style = PS_SOLID;
  pdev.pen_width = 1;
  pdev.pen_brush.style = BS_SOLID;
  POINT tri_pts[3] = { { 4, 4 }, { 20, 4 }, { 12, 18 } };
  INT tri_cnt[1] = { 3 };
  TRIVERTEX g_v[2] = { { 0, 0, 0x1000, 0x2000, 0x3000, 0 }, { 16, 16, 0x8000, 0x4000, 0x2000, 0 } };
  GRADIENT_RECT g_r = { 0, 1 };
  /* 14a. Non-zero dib.rect (17,23): all 7 hooks bypass cleanly. */
  pdev.dib.rect.left = 17; pdev.dib.rect.top = 23;
  pdev.dib.rect.right = pdev.dib.width; pdev.dib.rect.bottom = pdev.dib.height;
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 20, 20) == 1);
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 4, 4, 20, 20) == 1);
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 4, 4, 20, 20) == 1);
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 4, 4, 20, 20, 4, 4) == 1);
  assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, tri_pts, tri_cnt, 1u) == 1);
  assert(kwfex_kdf2_w32_hook_gradientfill(&pdev.dev, g_v, 2u, &g_r, 1u, GRADIENT_FILL_RECT_H) == 1);
  assert(kwfex_kdf2_w32_hook_patblt(&pdev.dev, &b_pat_in, PATCOPY) == 1);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  /* 14b. Barrier offset by dib.rect (17,23) matches Wine primitives.c bits.ptr-space. */
  pdev.dib.rect.left = 0; pdev.dib.rect.top = 0;
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 0); /* dirty ~[6,6,24,22] */
  pdev.dib.rect.left = 17; pdev.dib.rect.top = 23;
  RECT rc_child_disj = { 2, 2, 10, 10 };   /* +17,+23 => [19,25,27,33], padded [18,24,28,34] */
  RECT rc_child_ovlp = { -10, -10, 2, 2 }; /* +17,+23 => [7,13,19,25], overlaps [6,6,24,22] */
  struct bitblt_coords b_child_disj; memset(&b_child_disj, 0, sizeof(b_child_disj));
  b_child_disj.visrect = rc_child_disj;
  struct bitblt_coords b_child_ovlp; memset(&b_child_ovlp, 0, sizeof(b_child_ovlp));
  b_child_ovlp.visrect = rc_child_ovlp;
  assert(kwfex_kdf2_w32_hook_barrier_exttextout(&pdev.dev, ETO_OPAQUE, &rc_child_disj, 0u) == 0);
  assert(kwfex_kdf2_w32_hook_barrier_coords(&pdev.dev, &b_child_disj) == 0);
  assert(kwfex_kdf2_w32_hook_barrier_blt(&pdev.dev, NULL, &b_child_disj) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 1u);
  assert(kwfex_kdf2_w32_hook_barrier_exttextout(&pdev.dev, ETO_OPAQUE, &rc_child_ovlp, 0u) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  pdev.dib.rect.left = 0; pdev.dib.rect.top = 0;
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 0);
  pdev.dib.rect.left = 17; pdev.dib.rect.top = 23;
  assert(kwfex_kdf2_w32_hook_barrier_blt(&pdev.dev, NULL, &b_child_ovlp) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  pdev.dib.rect.left = 0; pdev.dib.rect.top = 0;
  /* 14c. Non-zero vport_org/wnd_org/LAYOUT_RTL bypass all 6 logical hooks & flush first,
   *      while device-coord PatBlt(PATCOPY) still coalesces. */
  attr.vport_org.x = 17; attr.vport_org.y = 23;
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 8, 8, 22, 20, 4, 4) == 1);
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 20, 20) == 1);
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 4, 4, 20, 20) == 1);
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 4, 4, 20, 20) == 1);
  assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, tri_pts, tri_cnt, 1u) == 1);
  assert(kwfex_kdf2_w32_hook_gradientfill(&pdev.dev, g_v, 2u, &g_r, 1u, GRADIENT_FILL_RECT_H) == 1);
  assert(kwfex_kdf2_w32_hook_patblt(&pdev.dev, &b_pat_in, PATCOPY) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 1u);
  attr.vport_org.x = 0; attr.vport_org.y = 0;
  attr.wnd_org.x = 5; attr.wnd_org.y = 7;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 4, 4, 20, 20) == 1);
  assert(kwfex_kdf2_w32_pending_count() == 0u); /* flushed before bypassing! */
  attr.wnd_org.x = 0; attr.wnd_org.y = 0;
  attr.layout = LAYOUT_RTL;
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 4, 4, 20, 20) == 1);
  attr.layout = 0;
  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.barrier_skipped_box == 3u && st.barrier_flushes == 3u && st.fallbacks == 0u && st.faults == 0u);
  printf("KDF2_%s_NONZERO_DCRECT_PARITY_OK hooks_bypass=7 vport_bypass=6 patblt_devcoord=1 bar_skip=3 bar_fl=3\n",
         KDF2_E2E_FLAVOR);

  /* 15. Stage AS (#9029): exhaustive Win32 DC state fail-closed guards with
   *     barrier_dst flush before bypassing to stock Wine. */
  kwfex_kdf2_w32_reset_stats();
  pdev.clip = 0;
  pdev.dib.rect.left = 0; pdev.dib.rect.top = 0;
  pdev.dib.rect.right = pdev.dib.width; pdev.dib.rect.bottom = pdev.dib.height;
  pdev.brush.style = BS_SOLID;
  pdev.pen_style = PS_SOLID; pdev.pen_width = 1; pdev.pen_uses_region = 0;
  pdev.pen_endcap = PS_ENDCAP_ROUND; pdev.pen_join = PS_JOIN_ROUND;
  pdev.pen_brush.style = BS_SOLID;
  /* 15a. rop_mode != R2_COPYPEN */
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 12, 12) == 0);
  attr.rop_mode = R2_NOT;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 12, 12) == 1);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  attr.rop_mode = R2_COPYPEN;
  /* 15b. Dashed / geometric / wide / non-round endcap / non-round join pens */
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 12, 12) == 0);
  pdev.pen_style = PS_DASH;
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 20, 20) == 1);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  pdev.pen_style = PS_SOLID;
  pdev.pen_uses_region = 1;
  assert(kwfex_kdf2_w32_hook_ellipse(&pdev.dev, 2, 2, 14, 14) == 1);
  pdev.pen_uses_region = 0;
  pdev.pen_width = 3;
  assert(kwfex_kdf2_w32_hook_roundrect(&pdev.dev, 2, 2, 14, 14, 4, 4) == 1);
  pdev.pen_width = 1;
  pdev.pen_endcap = PS_ENDCAP_FLAT;
  assert(kwfex_kdf2_w32_hook_lineto(&pdev.dev, 20, 20) == 1);
  pdev.pen_endcap = PS_ENDCAP_ROUND;
  pdev.pen_join = PS_JOIN_MITER;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 12, 12) == 1);
  pdev.pen_join = PS_JOIN_ROUND;
  /* 15c. Non-identity xformWorld2Vport (scale/shear/translate) */
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 12, 12) == 0);
  dc.xformWorld2Vport.eM11 = 2.0f; dc.xformWorld2Vport.eM22 = 1.0f;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 12, 12) == 1);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  /* Identity xformWorld2Vport stays fast! */
  dc.xformWorld2Vport.eM11 = 1.0f; dc.xformWorld2Vport.eM22 = 1.0f;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 12, 12) == 0);
  assert(kwfex_kdf2_w32_hook_gdi_flush() == 0);
  /* 15d. Invalid poly_fill_mode fails closed; ALTERNATE & WINDING accepted. */
  attr.poly_fill_mode = 99;
  assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, tri_pts, tri_cnt, 1u) == 1);
  attr.poly_fill_mode = ALTERNATE;
  assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, tri_pts, tri_cnt, 1u) == 0);
  attr.poly_fill_mode = WINDING;
  assert(kwfex_kdf2_w32_hook_polypolygon(&pdev.dev, tri_pts, tri_cnt, 1u) == 0);
  /* 15e. Non-solid brush (BS_HATCHED) fails closed & flushes pending batch. */
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 12, 12) == 0);
  pdev.brush.style = BS_HATCHED;
  assert(kwfex_kdf2_w32_hook_rectangle(&pdev.dev, 2, 2, 12, 12) == 1);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  pdev.brush.style = BS_SOLID;
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.barrier_flushes == 4u && st.fallbacks == 0u && st.faults == 0u);
  printf("KDF2_%s_GDI_STATE_FAILCLOSED_OK rop=1 pen_guards=5 xform_id=1 poly_mode=2 brush=1 bar_fl=4\n",
         KDF2_E2E_FLAVOR);
  return 0;
}
