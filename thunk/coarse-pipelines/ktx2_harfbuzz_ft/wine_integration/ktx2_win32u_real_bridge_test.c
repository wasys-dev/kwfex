/* SPDX-License-Identifier: MIT
 *
 * Stage P: Real C11 Host-Side Roundtrip Harness for the 4 Extracted
 * Wine 11.0 (db11d0fe) / GE-Proton11-20 (1d4d61c6) freetype.c Hook Bodies.
 *
 * Compiled in GitHub Actions CI ONLY with:
 *   -DKWFEX_KTX2_WIN32U_HOOK
 *   -DKWFEX_COARSE_USE_C2_ENVELOPE
 *   -DKWFEX_KTX2_W32_C2_MOCK_DISPATCH
 *   -DKWFEX_REAL_HOOKS_INC=\"<ci-extracted-file>\"
 *
 * Zero LGPL / upstream Wine source is committed into this repository.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ktx2_win32u_consumer.h"

#ifndef KWFEX_REAL_HOOKS_INC
#error "KWFEX_REAL_HOOKS_INC must point to CI-extracted real Wine/Proton hook TU"
#endif

#ifndef KWFEX_HOOK_TAG
#define KWFEX_HOOK_TAG "KTX2_REAL_HOOK_ROUNDTRIP_OK"
#endif

/* Include CI-extracted real struct font_mapping, font_private_data, gdi_font
 * and all 4 patched hook bodies (kwfex_ktx2_font_handle, unmap_font_file,
 * freetype_get_glyph_outline, freetype_set_outline_text_metrics). */
#include KWFEX_REAL_HOOKS_INC

/* Mirror of C2 #118 envelope layout solely for mock wire validation. */
struct mock_c2_env {
  uint32_t magic, version, op, args_bytes;
  uint64_t args_va, result_va;
};
struct mock_c2_args40 {
  uint64_t magic, env_va, aux_va;
  uint32_t aux_len, op;
  uint64_t flags;
};
struct mock_kwxc_env {
  uint32_t op, flags;
  uint64_t req_va, aux_va;
  uint32_t aux_len;
  int32_t  status_out;
};

static uint32_t g_env_calls = 0u;
static uint32_t g_op9_loads = 0u;
static uint32_t g_op11_dones = 0u;
static uint64_t g_last_done_h = 0u;
static uint64_t g_next_h = 1u;
static uint32_t g_last_ggo_fmt = 0xffffffffu;
static uint32_t g_op18_calls = 0u;
static int      g_force_rdx_fail = 0;

uint64_t kwfex_ktx2_w32_mock_c2_dispatch(
    uint64_t rax, uint64_t rbx, uint64_t rcx, uint64_t rdx,
    uint64_t rsi, uint64_t rdi, uint64_t *out_rdx) {
  (void)rsi;
  g_env_calls++;
  if (g_force_rdx_fail) { *out_rdx = 0ULL; return 0ULL; }
  if (rax != 0x40004b57ULL || rbx != 1ULL || rcx != 0x4b564b32ULL || rdi != 2ULL) {
    *out_rdx = 0ULL;
    return 0ULL;
  }
  const struct mock_c2_env *c2 = (const struct mock_c2_env *)(uintptr_t)rdx;
  if (!c2 || c2->magic != 0x4b574654U || c2->version != 1U ||
      c2->op != 1U || c2->args_bytes != 40U) {
    *out_rdx = 0ULL;
    return 0ULL;
  }
  const struct mock_c2_args40 *a = (const struct mock_c2_args40 *)(uintptr_t)c2->args_va;
  if (!a || a->magic != (uint64_t)KWFEX_ABI10_CPUID_COARSE_LEAF) {
    *out_rdx = 0ULL;
    return 0ULL;
  }
  struct mock_kwxc_env *kw = (struct mock_kwxc_env *)(uintptr_t)a->env_va;
  if (!kw || kw->op != a->op || kw->aux_va != a->aux_va || kw->aux_len != a->aux_len) {
    *out_rdx = 0ULL;
    return 0ULL;
  }
  *out_rdx = 1ULL;
  if (kw->op == KTX2_W32_OP_LOAD_FONT) {
    g_op9_loads++;
    *(uint64_t *)(uintptr_t)kw->aux_va = 0x200000000ULL + (g_next_h++);
    kw->status_out = 0;
    return 0ULL;
  }
  if (kw->op == KTX2_W32_OP_DONE_FACE) {
    g_op11_dones++;
    g_last_done_h = kw->aux_va;
    kw->status_out = 0;
    return 0ULL;
  }
  if (kw->op == KTX2_W32_OP_GET_GLYPH_OUTLINE) {
    ktx2_glyph_outline_req_t *r = (ktx2_glyph_outline_req_t *)(uintptr_t)kw->req_va;
    if (!r || r->magic != KTX2_GLYPH_OUTLINE_MAGIC) { kw->status_out = -22; return 0ULL; }
    g_last_ggo_fmt = r->format;
    r->out_glyph_index = 36u;
    r->out_black_box_x = 13u;
    r->out_black_box_y = 16u;
    r->out_origin_x = 1;
    r->out_origin_y = 15;
    r->out_cell_inc_x = 15;
    r->out_cell_inc_y = 0;
    r->out_bitmap_pitch = 12u;
    r->out_bitmap_bytes = (r->format & KTX2_GGO_FMT_MASK) == KTX2_GGO_METRICS ? 0u : 208u;
    kw->status_out = 0;
    return 0ULL;
  }
  if (kw->op == KTX2_W32_OP_GET_TEXT_METRICS) {
    ktx2_text_metrics_req_t *r = (ktx2_text_metrics_req_t *)(uintptr_t)kw->req_va;
    if (!r || r->magic != KTX2_TEXT_METRICS_MAGIC) { kw->status_out = -22; return 0ULL; }
    g_op18_calls++;
    r->out_ascent_px = 18;
    r->out_descent_px = -5;
    r->out_height_px = 23;
    kw->status_out = 0;
    return 0ULL;
  }
  kw->status_out = -2;
  return 0ULL;
}

int main(void) {
  setenv("KWFEX_KTX2_WIN32U", "1", 1);
  if (kwfex_ktx2_w32_enabled() != 1) return 1;

  uint8_t map_buf[640], fb_buf[640];
  memset(map_buf, 0x33, sizeof(map_buf));
  memset(fb_buf, 0x44, sizeof(fb_buf));

  struct font_mapping fm;
  memset(&fm, 0, sizeof(fm));
  fm.data = map_buf;
  fm.size = sizeof(map_buf);

  struct font_private_data priv;
  memset(&priv, 0, sizeof(priv));
  priv.mapping = &fm;

  struct gdi_font font;
  memset(&font, 0, sizeof(font));
  font.private = &priv;
  font.face_index = 0;
  font.ppem = 20;
  font.scalable = 1;
  font.data_ptr = fb_buf;
  font.data_size = sizeof(fb_buf);

  /* 1. face_index != 0 MUST bypass cleanly (0 calls). */
  font.face_index = 1;
  if (kwfex_ktx2_font_handle(&font) != 0u || g_env_calls != 0u) return 2;
  font.face_index = 0;

  /* 2. Prefer priv->mapping->{data,size} over font->{data_ptr,data_size}. */
  uint64_t h_map = kwfex_ktx2_font_handle(&font);
  if (h_map == 0u || g_op9_loads != 1u) return 3;
  if (kwfex_ktx2_w32_get_cached_face(map_buf, sizeof(map_buf)) != h_map) return 4;

  /* 3. Real extracted freetype_get_glyph_outline hook: METRICS, BITMAP, GRAY2, GRAY4, GRAY8, WINE_AA16, GLYPH_INDEX. */
  GLYPHMETRICS gm;
  ABC abc;
  uint8_t bmp[512];
  const UINT fmts[7] = {
    GGO_METRICS,
    GGO_BITMAP,
    GGO_GRAY2_BITMAP,
    GGO_GRAY4_BITMAP,
    GGO_GRAY8_BITMAP,
    WINE_GGO_GRAY16_BITMAP,
    WINE_GGO_GRAY16_BITMAP | GGO_GLYPH_INDEX
  };
  /* Wine font.c always translates char->glyph index and strips GGO_GLYPH_INDEX
   * before calling freetype_get_glyph_outline, so the hook must always pass
   * KTX2_GGO_GLYPH_INDEX | KTX2_GGO_WINE_EXACT to match Wine bbox/metrics/rounding. */
  const uint32_t exp_kfmts[7] = {
    KTX2_GGO_METRICS | KTX2_GGO_GLYPH_INDEX | KTX2_GGO_WINE_EXACT,
    KTX2_GGO_BITMAP | KTX2_GGO_GLYPH_INDEX | KTX2_GGO_WINE_EXACT,
    KTX2_GGO_GRAY2_BITMAP | KTX2_GGO_GLYPH_INDEX | KTX2_GGO_WINE_EXACT,
    KTX2_GGO_GRAY4_BITMAP | KTX2_GGO_GLYPH_INDEX | KTX2_GGO_WINE_EXACT,
    KTX2_GGO_GRAY8_BITMAP | KTX2_GGO_GLYPH_INDEX | KTX2_GGO_WINE_EXACT,
    KTX2_GGO_WINE_AA16 | KTX2_GGO_GLYPH_INDEX | KTX2_GGO_WINE_EXACT,
    KTX2_GGO_WINE_AA16 | KTX2_GGO_GLYPH_INDEX | KTX2_GGO_WINE_EXACT
  };
  const UINT exp_bytes[7] = { 1u, 208u, 208u, 208u, 208u, 208u, 208u };
  for (int i = 0; i < 7; ++i) {
    memset(&gm, 0, sizeof(gm));
    memset(&abc, 0, sizeof(abc));
    UINT rc = kwfex_tc_ggo(&font, 'A', fmts[i], &gm, &abc, bmp, sizeof(bmp), NULL, 0, 0);
    if (rc != exp_bytes[i] || g_last_ggo_fmt != exp_kfmts[i]) return 10 + i;
    if (gm.gmBlackBoxX != 13u || gm.gmBlackBoxY != 16u ||
        gm.gmptGlyphOrigin.x != 1 || gm.gmptGlyphOrigin.y != 15 ||
        gm.gmCellIncX != 15 || gm.gmCellIncY != 0) return 20 + i;
    const UINT exp_abc_b = (i == 0) ? 12u : 13u;
    if (abc.abcA != 1 || abc.abcB != exp_abc_b || (abc.abcA + (int)abc.abcB + abc.abcC) != gm.gmCellIncX) return 30 + i;
  }

  /* fake_bold == 1 MUST fall through with 0 extra calls. */
  uint32_t calls_fb = g_env_calls;
  font.fake_bold = 1;
  if (kwfex_tc_ggo(&font, 'A', WINE_GGO_GRAY16_BITMAP, &gm, &abc, bmp, sizeof(bmp), NULL, 0, 0) != 0u) return 38;
  if (g_env_calls != calls_fb) return 39;
  font.fake_bold = 0;

  /* Transformed matrix (lpmat != NULL) MUST fall through with 0 extra calls. */
  uint32_t calls_before = g_env_calls;
  MAT2 dummy_mat = { 0 };
  if (kwfex_tc_ggo(&font, 'A', WINE_GGO_GRAY16_BITMAP, &gm, &abc, bmp, sizeof(bmp), &dummy_mat, 0, 0) != 0u) return 40;
  if (g_env_calls != calls_before) return 41;

  /* 4. Real extracted freetype_set_outline_text_metrics hook dispatches op=18. */
  kwfex_tc_otm(&font);
  if (g_op18_calls != 1u) return 42;

  /* 5. Real extracted unmap_font_file hook eagerly evicts via DONE_FACE (op=11). */
  kwfex_tc_unmap(&fm);
  if (g_op11_dones != 1u || g_last_done_h != h_map) return 43;
  if (kwfex_ktx2_w32_get_cached_face(map_buf, sizeof(map_buf)) != 0u) return 44;

  /* 6. Fallback to font->{data_ptr,data_size} when priv->mapping == NULL + VA-reuse fingerprint guard. */
  priv.mapping = NULL;
  uint64_t h_fb1 = kwfex_ktx2_font_handle(&font);
  if (h_fb1 == 0u || h_fb1 == h_map) return 45;
  fb_buf[sizeof(fb_buf) - 1u] = 0x55;
  uint64_t h_fb2 = kwfex_ktx2_font_handle(&font);
  if (h_fb2 == 0u || h_fb2 == h_fb1 || g_op11_dones != 2u || g_last_done_h != h_fb1) return 46;

  /* 7. fork() PID invalidation: child drops parent handle with 0 DONE_FACE calls! */
  g_op11_dones = 0u;
  pid_t pid = fork();
  if (pid < 0) return 47;
  if (pid == 0) {
    if (kwfex_ktx2_w32_get_cached_face(fb_buf, sizeof(fb_buf)) != 0u) _exit(50);
    kwfex_ktx2_w32_counters_t cc;
    kwfex_ktx2_w32_get_counters(&cc);
    if (cc.fork_invalidations != 1u || g_op11_dones != 0u) _exit(51);
    _exit(0);
  }
  int ws = 0;
  waitpid(pid, &ws, 0);
  if (!WIFEXITED(ws) || WEXITSTATUS(ws) != 0) return 48;

  /* 8. C2 envelope fail-graceful check (rdx != 1 -> -8): clean fallback to native FreeType,
   *    0 crashes, 0 cached handles leaked, 0 spurious DONE_FACE calls! */
  kwfex_ktx2_w32_release_all_faces();
  g_op11_dones = 0u;
  g_force_rdx_fail = 1;
  uint8_t fail_buf[640];
  memset(fail_buf, 0x77, sizeof(fail_buf));
  fm.data = fail_buf;
  fm.size = sizeof(fail_buf);
  priv.mapping = &fm;
  font.data_ptr = fail_buf;
  font.data_size = sizeof(fail_buf);
  kwfex_ktx2_w32_counters_t fb_before, fb_after;
  kwfex_ktx2_w32_get_counters(&fb_before);
  if (kwfex_ktx2_font_handle(&font) != 0u) return 49;
  if (kwfex_ktx2_w32_get_cached_face(fail_buf, sizeof(fail_buf)) != 0u) return 52;
  if (kwfex_tc_ggo(&font, 'A', WINE_GGO_GRAY16_BITMAP, &gm, &abc, bmp, sizeof(bmp), NULL, 0, 0) != 0u) return 53;
  kwfex_tc_otm(&font);
  kwfex_tc_unmap(&fm);
  kwfex_ktx2_w32_get_counters(&fb_after);
  if (fb_after.fallbacks < fb_before.fallbacks + 3u) return 54;
  if (g_op11_dones != 0u) return 55;
  uint64_t h_fail = 0u;
  if (kwfex_ktx2_w32_acquire_face(fail_buf, sizeof(fail_buf), &h_fail) != -8 || h_fail != 0u) return 56;
  g_force_rdx_fail = 0;

  /* Recover cleanly once C2 envelope becomes ready again. */
  uint64_t h_rec = kwfex_ktx2_font_handle(&font);
  if (h_rec == 0u) return 57;
  kwfex_ktx2_w32_release_all_faces();
  printf("%s env_calls=%u op9=%u op11=%u op18=%u ggo=7/7 fork_inv=1 rdx_fail=-8 fail_graceful=ok(fb=%llu,leak=0)\n",
         KWFEX_HOOK_TAG, g_env_calls, g_op9_loads, g_op11_dones, g_op18_calls,
         (unsigned long long)(fb_after.fallbacks - fb_before.fallbacks));
  return 0;
}
