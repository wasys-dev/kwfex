/* SPDX-License-Identifier: MIT */
/*
 * Pure-MIT live Wine 11.0 `win32u/dibdrv` -> ABI 10 `KWXC op=15` (`KDF2`)
 * consumer shim implementation (zero Wine LGPL code).
 */
#include "kdf2_win32u_consumer.h"
#include "dibdrv_kdf2_contract.h"

#include <stdlib.h>
#include <string.h>

static int g_kdf2_w32_init_done = 0;
static int g_kdf2_w32_enabled = 0;
static kwfex_kdf2_submit_fn g_submit_fn = NULL;
static void *g_submit_ctx = NULL;
static kwfex_kdf2_consumer_stats_v1 g_stats;

static void ensure_env_init(void) {
  if (__builtin_expect(g_kdf2_w32_init_done, 1)) return;
  g_kdf2_w32_init_done = 1;
  const char *env = getenv("KWFEX_KDF2_WIN32U");
  g_kdf2_w32_enabled = (env && env[0] == '1' && env[1] == '\0') ? 1 : 0;
}

void kwfex_kdf2_w32_init(kwfex_kdf2_submit_fn submit_fn, void *user_ctx) {
  g_submit_fn = submit_fn;
  g_submit_ctx = user_ctx;
  g_kdf2_w32_init_done = 0;
  ensure_env_init();
}

void kwfex_kdf2_w32_set_enabled(int enabled) {
  g_kdf2_w32_init_done = 1;
  g_kdf2_w32_enabled = enabled ? 1 : 0;
}

int kwfex_kdf2_w32_is_enabled(void) {
  ensure_env_init();
  return g_kdf2_w32_enabled;
}

void kwfex_kdf2_w32_reset_stats(void) {
  memset(&g_stats, 0, sizeof(g_stats));
}

void kwfex_kdf2_w32_get_stats(kwfex_kdf2_consumer_stats_v1 *out) {
  if (out) *out = g_stats;
}

static int32_t submit_single(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    const kwfex_kdf2_cmd_v1 *cmd) {
  ensure_env_init();
  if (__builtin_expect(!g_kdf2_w32_enabled || !g_submit_fn, 1)) {
    g_stats.bypassed++;
    return 1;
  }
  if (dst_va == 0u || dst_w <= 0 || dst_h <= 0 || dst_stride <= 0 || (dst_stride & 3) != 0) {
    g_stats.fallbacks++;
    return 1;
  }
  kwfex_kdf2_batch_hdr_v1 hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.magic = KWFEX_KDF2_MAGIC;
  hdr.version = KWFEX_KDF2_VERSION;
  hdr.cmd_count = 1u;
  hdr.dst_va = dst_va;
  hdr.dst_w = dst_w;
  hdr.dst_h = dst_h;
  hdr.dst_stride = dst_stride;
  g_stats.calls++;
  int32_t rc = g_submit_fn(KWFEX_KWXC_OP_KDF2_DISPATCH, &hdr, cmd, 1u, g_submit_ctx);
  if (rc == 0) {
    g_stats.submitted++;
  } else if (rc > 0) {
    g_stats.fallbacks++;
  } else {
    g_stats.faults++;
  }
  return rc;
}

int32_t kwfex_kdf2_w32_try_lineto(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint32_t pen_colorref) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  kwfex_kdf2_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = KWFEX_KDF2_OP_LINETO;
  c.l = x0; c.t = y0; c.r = x1; c.b = y1;
  c.pen_colorref = pen_colorref;
  return submit_single(dst_va, dst_w, dst_h, dst_stride, &c);
}

int32_t kwfex_kdf2_w32_try_rectangle(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t pen_colorref, uint32_t brush_colorref) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  kwfex_kdf2_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = KWFEX_KDF2_OP_RECTANGLE;
  c.l = l; c.t = t; c.r = r; c.b = b;
  c.pen_colorref = pen_colorref;
  c.brush_colorref = brush_colorref;
  return submit_single(dst_va, dst_w, dst_h, dst_stride, &c);
}

int32_t kwfex_kdf2_w32_try_ellipse(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t pen_colorref, uint32_t brush_colorref) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  kwfex_kdf2_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = KWFEX_KDF2_OP_ELLIPSE;
  c.l = l; c.t = t; c.r = r; c.b = b;
  c.pen_colorref = pen_colorref;
  c.brush_colorref = brush_colorref;
  return submit_single(dst_va, dst_w, dst_h, dst_stride, &c);
}

int32_t kwfex_kdf2_w32_try_roundrect(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh,
    uint32_t pen_colorref, uint32_t brush_colorref) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  kwfex_kdf2_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = KWFEX_KDF2_OP_ROUNDRECT;
  c.l = l; c.t = t; c.r = r; c.b = b;
  c.aux0 = (uint32_t)ew; c.aux1 = (uint32_t)eh;
  c.pen_colorref = pen_colorref;
  c.brush_colorref = brush_colorref;
  return submit_single(dst_va, dst_w, dst_h, dst_stride, &c);
}

int32_t kwfex_kdf2_w32_try_polygon(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint64_t pts_va, uint32_t count, uint32_t fill_mode,
    uint32_t pen_colorref, uint32_t brush_colorref) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (pts_va == 0u || count < 3u || count > KWFEX_KDF2_MAX_POLY_PTS) {
    g_stats.fallbacks++;
    return 1;
  }
  kwfex_kdf2_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = KWFEX_KDF2_OP_POLYGON;
  c.aux0 = count;
  c.aux1 = fill_mode;
  c.aux_va = pts_va;
  c.aux_bytes = count * 8u;
  c.pen_colorref = pen_colorref;
  c.brush_colorref = brush_colorref;
  return submit_single(dst_va, dst_w, dst_h, dst_stride, &c);
}

int32_t kwfex_kdf2_w32_try_gradient_rect(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint64_t aux_va, uint32_t aux_bytes, uint32_t nvert, uint32_t ngrad, uint32_t mode) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  if (aux_va == 0u || nvert < 2u || nvert > 16u || ngrad == 0u || ngrad > 8u ||
      aux_bytes < nvert * 16u + ngrad * 8u) {
    g_stats.fallbacks++;
    return 1;
  }
  kwfex_kdf2_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = KWFEX_KDF2_OP_GRADIENT_FILL;
  c.rop = mode;
  c.aux0 = nvert;
  c.aux1 = ngrad;
  c.aux_va = aux_va;
  c.aux_bytes = aux_bytes;
  return submit_single(dst_va, dst_w, dst_h, dst_stride, &c);
}
