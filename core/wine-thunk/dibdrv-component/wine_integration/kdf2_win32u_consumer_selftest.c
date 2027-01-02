/* SPDX-License-Identifier: MIT */
/*
 * Pure-MIT selftest for `kdf2_win32u_consumer.{h,c}` (compiled -Wall -Wextra -Werror).
 */
#define _POSIX_C_SOURCE 200809L
#include "kdf2_win32u_consumer.h"
#include "kdf2_win32u_wine_glue.h"
#include "kdf2_c2_envelope.h"
#include "dibdrv_kdf2_contract.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct mock_ctx {
  uint32_t last_op;
  uint32_t last_cmd_op;
  uint32_t last_batch_count;
  uint64_t last_dst_va;
  int32_t  last_dst_w;
  int32_t  last_dst_h;
  int32_t  last_dst_stride;
  uint32_t count;
  uint32_t op_seq[16];
  uint32_t pen_seq[16];
  int32_t  next_rc;
} mock_ctx;

static int32_t mock_submit(
    uint32_t kwxc_op, const void *batch_hdr, const void *cmds, uint32_t cmd_count, void *user_ctx) {
  mock_ctx *m = (mock_ctx *)user_ctx;
  const kwfex_kdf2_batch_hdr_v1 *h = (const kwfex_kdf2_batch_hdr_v1 *)batch_hdr;
  const kwfex_kdf2_cmd_v1 *c = (const kwfex_kdf2_cmd_v1 *)cmds;
  assert(kwxc_op == KWFEX_KWXC_OP_KDF2_DISPATCH);
  assert(h->magic == KWFEX_KDF2_MAGIC);
  assert(h->version == KWFEX_KDF2_VERSION);
  assert(cmd_count >= 1u && h->cmd_count == cmd_count);
  m->last_op = kwxc_op;
  m->last_batch_count = cmd_count;
  m->last_dst_va = h->dst_va;
  m->last_dst_w = h->dst_w;
  m->last_dst_h = h->dst_h;
  m->last_dst_stride = h->dst_stride;
  m->last_cmd_op = c[cmd_count - 1u].op;
  for (uint32_t i = 0; i < cmd_count && i < 16u; ++i) {
    m->op_seq[i] = c[i].op;
    m->pen_seq[i] = c[i].pen_colorref;
  }
  m->count++;
  return m->next_rc;
}

int main(void) {
  mock_ctx m;
  memset(&m, 0, sizeof(m));
  kwfex_kdf2_consumer_stats_v1 st;

  /* 0. Live win32u.so auto-init: KWFEX_KDF2_WIN32U=1 binds default C2 envelope
   *    even when kwfex_kdf2_w32_init() was never called! */
  assert(setenv("KWFEX_KDF2_WIN32U", "1", 1) == 0);
  assert(kwfex_kdf2_w32_is_ready() == 1);
  assert(kwfex_kdf2_w32_is_default_submit() == 1);
  assert(unsetenv("KWFEX_KDF2_WIN32U") == 0);
  printf("KDF2_W32_AUTO_INIT_OK ready=1 default_submit=1\n");

  /* 1. Default-OFF zero-cost bypass (never calls submit_fn, never queues). */
  kwfex_kdf2_w32_init(mock_submit, &m);
  kwfex_kdf2_w32_set_enabled(0);
  kwfex_kdf2_w32_reset_stats();
  assert(kwfex_kdf2_w32_try_lineto(0x10000u, 64, 64, 256, 0, 0, 10, 10, 0xffu) == 1);
  assert(kwfex_kdf2_w32_try_rectangle(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_ellipse(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_roundrect(0x10000u, 64, 64, 256, 1, 1, 10, 10, 4, 4, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_polygon(0x10000u, 64, 64, 256, 0x20000u, 5, 2, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_gradient_rect(0x10000u, 64, 64, 256, 0x20000u, 40, 2, 1, 0) == 1);
  assert(kwfex_kdf2_w32_queue_rectangle(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_pending_count() == 0u);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.calls == 0u && st.submitted == 0u && st.fallbacks == 0u && st.queued_cmds == 0u && m.count == 0u);
  printf("KDF2_W32_CONSUMER_BYPASS_OK calls=0 fallbacks=0\n");

  /* 2. Enabled immediate dispatch routes all 6 ops to KWXC op=15. */
  kwfex_kdf2_w32_set_enabled(1);
  kwfex_kdf2_w32_reset_stats();
  assert(kwfex_kdf2_w32_try_lineto(0x10000u, 64, 64, 256, 0, 0, 10, 10, 0xffu) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_LINETO);
  assert(kwfex_kdf2_w32_try_rectangle(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_RECTANGLE);
  assert(kwfex_kdf2_w32_try_ellipse(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_ELLIPSE);
  assert(kwfex_kdf2_w32_try_roundrect(0x10000u, 64, 64, 256, 1, 1, 10, 10, 4, 4, 0xffu, 0x22u) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_ROUNDRECT);
  assert(kwfex_kdf2_w32_try_polygon(0x10000u, 64, 64, 256, 0x20000u, 5, 2, 0xffu, 0x22u) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_POLYGON);
  assert(kwfex_kdf2_w32_try_gradient_rect(0x10000u, 64, 64, 256, 0x20000u, 40, 2, 1, 0) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_GRADIENT_FILL);
  m.next_rc = -6;
  assert(kwfex_kdf2_w32_try_rectangle(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == -6);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.submitted == 6u && st.faults == 1u && m.count == 7u);
  printf("KDF2_W32_CONSUMER_DISPATCH_OK submitted=%llu faults=%llu\n",
         (unsigned long long)st.submitted, (unsigned long long)st.faults);

  /* 3. TLS batching coalesces 8 mixed commands into 1 KWXC op=15 call, auto-flushes on dst switch & overflow. */
  memset(&m, 0, sizeof(m));
  kwfex_kdf2_w32_reset_stats();
  assert(kwfex_kdf2_w32_queue_lineto(0x10000u, 64, 64, 256, 0, 0, 10, 10, 0xffu) == 0);
  assert(kwfex_kdf2_w32_queue_rectangle(0x10000u, 64, 64, 256, 1, 1, 20, 20, 0xffu, 0x22u) == 0);
  assert(kwfex_kdf2_w32_queue_ellipse(0x10000u, 64, 64, 256, 2, 2, 18, 18, 0xeeu, 0x33u) == 0);
  assert(kwfex_kdf2_w32_queue_roundrect(0x10000u, 64, 64, 256, 4, 4, 24, 24, 6, 6, 0xddu, 0x44u) == 0);
  assert(kwfex_kdf2_w32_queue_polygon(0x10000u, 64, 64, 256, 0x20000u, 5, 2, 0xccu, 0x55u) == 0);
  assert(kwfex_kdf2_w32_queue_gradient_rect(0x10000u, 64, 64, 256, 0x20000u, 40, 2, 1, 0) == 0);
  assert(kwfex_kdf2_w32_queue_lineto(0x10000u, 64, 64, 256, 10, 10, 30, 30, 0xbbu) == 0);
  assert(kwfex_kdf2_w32_queue_rectangle(0x10000u, 64, 64, 256, 8, 8, 32, 32, 0xaau, 0x66u) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 8u && m.count == 0u);
  assert(kwfex_kdf2_w32_flush() == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && m.count == 1u && m.last_batch_count == 8u);
  assert(m.op_seq[0] == KWFEX_KDF2_OP_LINETO && m.op_seq[5] == KWFEX_KDF2_OP_GRADIENT_FILL);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.queued_cmds == 8u && st.batches_flushed == 1u && st.submitted == 8u && st.calls == 1u);
  /* dst switch auto-flushes previous batch */
  assert(kwfex_kdf2_w32_queue_rectangle(0x10000u, 64, 64, 256, 0, 0, 8, 8, 0xffu, 0x11u) == 0);
  assert(kwfex_kdf2_w32_queue_rectangle(0x30000u, 64, 64, 256, 0, 0, 8, 8, 0xffu, 0x11u) == 0);
  assert(m.count == 2u && kwfex_kdf2_w32_pending_count() == 1u);
  assert(kwfex_kdf2_w32_flush() == 0 && m.count == 3u);
  /* overflow auto-flushes at KWFEX_KDF2_W32_BATCH_CAP */
  for (uint32_t i = 0; i < KWFEX_KDF2_W32_BATCH_CAP + 1u; ++i) {
    assert(kwfex_kdf2_w32_queue_lineto(0x10000u, 64, 64, 256, 0, 0, 4, 4, 0xffu) == 0);
  }
  assert(m.count == 4u && m.last_batch_count == KWFEX_KDF2_W32_BATCH_CAP && kwfex_kdf2_w32_pending_count() == 1u);
  /* fault propagation on flush */
  m.next_rc = -6;
  assert(kwfex_kdf2_w32_flush() == -6 && kwfex_kdf2_w32_pending_count() == 0u);
  printf("KDF2_W32_CONSUMER_BATCH_OK coalesced=8 flushes=1 dst_switch_ok=1 overflow_cap=%u fault=-6\n",
         KWFEX_KDF2_W32_BATCH_CAP);

  /* 4. fork() PID-change TLS discard + narrowed on_surface_delete + on_gdi_flush. */
  memset(&m, 0, sizeof(m));
  kwfex_kdf2_w32_reset_stats();
  kwfex_kdf2_w32_set_pid_override(1001u);
  assert(kwfex_kdf2_w32_queue_rectangle(0x40000u, 64, 64, 256, 0, 0, 12, 12, 0xffu, 0x11u) == 0);
  assert(kwfex_kdf2_w32_queue_lineto(0x40000u, 64, 64, 256, 0, 0, 12, 12, 0xeeu) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 2u);
  /* Unrelated surface delete must NOT flush 0x40000u batch. */
  assert(kwfex_kdf2_w32_on_surface_delete(0x99000u) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 2u && m.count == 0u);
  /* Matching surface delete MUST flush 0x40000u batch. */
  assert(kwfex_kdf2_w32_on_surface_delete(0x40000u) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && m.count == 1u && m.last_batch_count == 2u);
  /* Queue 3 cmds in PID 1001, then simulate fork() into PID 1002 -> stale cmds discarded! */
  assert(kwfex_kdf2_w32_queue_rectangle(0x50000u, 64, 64, 256, 1, 1, 9, 9, 0xffu, 0x22u) == 0);
  assert(kwfex_kdf2_w32_queue_ellipse(0x50000u, 64, 64, 256, 1, 1, 9, 9, 0xffu, 0x22u) == 0);
  assert(kwfex_kdf2_w32_queue_lineto(0x50000u, 64, 64, 256, 1, 1, 9, 9, 0xffu) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 3u);
  kwfex_kdf2_w32_set_pid_override(1002u);
  assert(kwfex_kdf2_w32_on_gdi_flush() == 0);
  assert(kwfex_kdf2_w32_pending_count() == 0u && m.count == 1u);
  /* Real command in child PID 1002 flushes normally via on_gdi_flush. */
  assert(kwfex_kdf2_w32_queue_rectangle(0x60000u, 64, 64, 256, 0, 0, 4, 4, 0xffu, 0x33u) == 0);
  assert(kwfex_kdf2_w32_on_gdi_flush() == 0 && m.count == 2u && m.last_batch_count == 1u);
  kwfex_kdf2_w32_set_pid_override(0u);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.pid_discards == 3u && st.surface_delete_flushes == 1u);
  printf("KDF2_W32_CONSUMER_FORK_DELETE_OK pid_discards=%llu del_flushes=%llu gdi_flush_ok=1\n",
         (unsigned long long)st.pid_discards, (unsigned long long)st.surface_delete_flushes);

  /* 5. Zero-stub glue verification: all 6 entries pass real surface/geometry/color fields. */
  memset(&m, 0, sizeof(m));
  kwfex_kdf2_w32_reset_stats();
  kwfex_kdf2_dib_view_v1 v;
  memset(&v, 0, sizeof(v));
  v.dst_va = 0x770000u; v.dst_w = 128; v.dst_h = 96; v.dst_stride = 512;
  v.bit_count = 32u; v.pen_colorref = 0x00112233u; v.brush_colorref = 0x00445566u;
  v.brush_style = 0u; v.rop2 = 13u; v.cur_x = 3; v.cur_y = 4;
  assert(kwfex_kdf2_glue_lineto(&v, 20, 30) == 0);
  assert(kwfex_kdf2_glue_rectangle(&v, 1, 2, 40, 50) == 0);
  assert(kwfex_kdf2_glue_ellipse(&v, 5, 6, 45, 55) == 0);
  assert(kwfex_kdf2_glue_roundrect(&v, 2, 3, 42, 52, 8, 8) == 0);
  assert(kwfex_kdf2_glue_polygon(&v, 0x880000u, 5, 2) == 0);
  assert(kwfex_kdf2_glue_gradient_rect(&v, 0x990000u, 40, 2, 1, 0) == 0);
  /* Non-32bpp surface must safely fall back (never dispatch bogus bits). */
  kwfex_kdf2_dib_view_v1 v16 = v;
  v16.bit_count = 16u;
  assert(kwfex_kdf2_glue_rectangle(&v16, 1, 2, 40, 50) == 1);
  assert(kwfex_kdf2_glue_on_surface_delete(0x770000u) == 0);
  assert(m.count == 1u && m.last_batch_count == 6u);
  assert(m.last_dst_va == 0x770000u && m.last_dst_w == 128 && m.last_dst_h == 96 && m.last_dst_stride == 512);
  assert(m.op_seq[0] == KWFEX_KDF2_OP_LINETO && m.op_seq[1] == KWFEX_KDF2_OP_RECTANGLE &&
         m.op_seq[2] == KWFEX_KDF2_OP_ELLIPSE && m.op_seq[3] == KWFEX_KDF2_OP_ROUNDRECT &&
         m.op_seq[4] == KWFEX_KDF2_OP_POLYGON && m.op_seq[5] == KWFEX_KDF2_OP_GRADIENT_FILL);
  assert(m.pen_seq[0] == 0x00112233u && m.pen_seq[1] == 0x00112233u);
  assert(kwfex_kdf2_glue_on_gdi_flush() == 0);
  printf("KDF2_W32_NO_STUB_COMPILE_OK hooks=6 real_fields_verified=1 bpp16_fallback=1\n");

  /* 6. C2 #118 envelope wire alignment (exact 32/40/32 B + rdx==1ULL return check). */
  kwfex_kdf2_c2_coarse_env_v1 cenv;
  kwfex_kdf2_c2_coarse_args40 args;
  kwfex_kdf2_c2_call_envelope_v env;
  uint64_t status_out = 99ULL;
  kwfex_kdf2_c2_build_envelope(KWFEX_KWXC_OP_KDF2_DISPATCH, 0x111000ULL, 0x222000ULL, 256u, &cenv, &args, &env, &status_out);
  assert(sizeof(cenv) == 32u && sizeof(args) == 40u && sizeof(env) == 32u);
  assert(env.magic == KWFEX_KDF2_C2_FT_CALL_MAGIC && env.version == KWFEX_KDF2_C2_FT_CALL_VERSION);
  assert(env.op == 1u && env.args_bytes == 40u && env.args_va == (uint64_t)(uintptr_t)&args);
  assert(args.magic == KWFEX_KDF2_CPUID_COARSE_LEAF && args.op == 15u && args.env_va == (uint64_t)(uintptr_t)&cenv);
  assert(args.aux_va == 0x222000ULL && args.aux_len == 256u && status_out == 0ULL);
  assert(cenv.op == 15u && cenv.req_va == 0x111000ULL && cenv.aux_va == 0x222000ULL && cenv.aux_len == 256u);
  assert(kwfex_kdf2_c2_decode_result(0ULL, 1ULL, 0) == 0);
  assert(kwfex_kdf2_c2_decode_result(0ULL, 1ULL, -6) == -6);
  assert(kwfex_kdf2_c2_decode_result(0ULL, 0ULL, 0) == -8);
  printf("KDF2_W32_C2_ENVELOPE_WIRE_OK env=32 args=40 cenv=32 magic=0x4b575843 op=15 rdx_ok=1 rdx_fail=-8\n");

  /* 6b. Stage AD: BS_NULL + SET_CLIP_RGN TLS snapshot + dedup + clear + sync_flush default=0. */
  memset(&m, 0, sizeof(m));
  kwfex_kdf2_w32_init(mock_submit, &m);
  kwfex_kdf2_w32_set_enabled(1);
  kwfex_kdf2_w32_reset_stats();
  assert(kwfex_kdf2_w32_sync_flush_enabled() == 0);
  uint8_t rgn[32u + 16u];
  memset(rgn, 0, sizeof(rgn));
  uint32_t *hdr32 = (uint32_t *)rgn;
  int32_t *rc32 = (int32_t *)(rgn + 32u);
  hdr32[0] = 32u; hdr32[1] = 1u; hdr32[2] = 1u; hdr32[3] = 16u;
  rc32[0] = 10; rc32[1] = 12; rc32[2] = 50; rc32[3] = 40;
  assert(kwfex_kdf2_w32_queue_set_clip_rgn(0x10000u, 64, 64, 256, (uint64_t)(uintptr_t)rgn, sizeof(rgn), 1u) == 0);
  /* Duplicate clip MUST dedup (0 extra SET_CLIP_RGN cmd). */
  assert(kwfex_kdf2_w32_queue_set_clip_rgn(0x10000u, 64, 64, 256, (uint64_t)(uintptr_t)rgn, sizeof(rgn), 1u) == 0);
  /* Clobber caller stack buffer to prove TLS snapshot safety. */
  memset(rgn, 0xaa, sizeof(rgn));
  assert(kwfex_kdf2_w32_queue_rectangle_ex(0x10000u, 64, 64, 256, 1, 1, 20, 20, 0xffu, 0u, KWFEX_KDF2_BS_NULL) == 0);
  assert(kwfex_kdf2_w32_queue_roundrect_ex(0x10000u, 64, 64, 256, 2, 2, 22, 22, 4, 4, 0xffu, 0u, KWFEX_KDF2_BS_NULL) == 0);
  assert(kwfex_kdf2_w32_queue_set_clip_rgn(0x10000u, 64, 64, 256, 0u, 0u, 0u) == 0);
  assert(kwfex_kdf2_w32_queue_lineto(0x10000u, 64, 64, 256, 0, 0, 10, 10, 0xffu) == 0);
  assert(kwfex_kdf2_w32_pending_count() == 5u && m.count == 0u);
  assert(kwfex_kdf2_w32_flush() == 0 && m.count == 1u && m.last_batch_count == 5u);
  assert(m.op_seq[0] == KWFEX_KDF2_OP_SET_CLIP_RGN &&
         m.op_seq[1] == KWFEX_KDF2_OP_RECTANGLE &&
         m.op_seq[2] == KWFEX_KDF2_OP_ROUNDRECT &&
         m.op_seq[3] == KWFEX_KDF2_OP_SET_CLIP_RGN &&
         m.op_seq[4] == KWFEX_KDF2_OP_LINETO);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.clip_cmds == 2u && st.bs_null_calls == 2u && st.submitted == 5u && st.calls == 1u);
  printf("KDF2_W32_CLIP_BSNULL_BATCH_OK clip_cmds=2 dedup=1 bs_null=2 flushes=1 sync_flush_default=0\n");

  /* 7. Real env-var toggle (KWFEX_KDF2_WIN32U=0 vs 1 vs unset) via kwfex_kdf2_w32_init() reset. */
  memset(&m, 0, sizeof(m));
  assert(setenv("KWFEX_KDF2_WIN32U", "0", 1) == 0);
  kwfex_kdf2_w32_init(mock_submit, &m);
  kwfex_kdf2_w32_reset_stats();
  assert(kwfex_kdf2_w32_is_enabled() == 0);
  assert(kwfex_kdf2_w32_try_lineto(0x10000u, 64, 64, 256, 0, 0, 10, 10, 0xffu) == 1);
  assert(kwfex_kdf2_w32_try_rectangle(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_ellipse(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_roundrect(0x10000u, 64, 64, 256, 1, 1, 10, 10, 4, 4, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_polygon(0x10000u, 64, 64, 256, 0x20000u, 5, 2, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_gradient_rect(0x10000u, 64, 64, 256, 0x20000u, 40, 2, 1, 0) == 1);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.bypassed == 0u && st.calls == 0u && st.submitted == 0u && st.fallbacks == 0u && m.count == 0u);

  assert(setenv("KWFEX_KDF2_WIN32U", "1", 1) == 0);
  assert(setenv("KWFEX_KDF2_LOG_STATS", "1", 1) == 0);
  kwfex_kdf2_w32_init(mock_submit, &m);
  kwfex_kdf2_w32_reset_stats();
  assert(kwfex_kdf2_w32_is_enabled() == 1);
  assert(kwfex_kdf2_w32_try_lineto(0x10000u, 64, 64, 256, 0, 0, 10, 10, 0xffu) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_LINETO);
  assert(kwfex_kdf2_w32_try_rectangle(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_RECTANGLE);
  assert(kwfex_kdf2_w32_try_ellipse(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_ELLIPSE);
  assert(kwfex_kdf2_w32_try_roundrect(0x10000u, 64, 64, 256, 1, 1, 10, 10, 4, 4, 0xffu, 0x22u) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_ROUNDRECT);
  assert(kwfex_kdf2_w32_try_polygon(0x10000u, 64, 64, 256, 0x20000u, 5, 2, 0xffu, 0x22u) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_POLYGON);
  assert(kwfex_kdf2_w32_try_gradient_rect(0x10000u, 64, 64, 256, 0x20000u, 40, 2, 1, 0) == 0);
  assert(m.last_cmd_op == KWFEX_KDF2_OP_GRADIENT_FILL);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.bypassed == 0u && st.calls == 6u && st.submitted == 6u && st.fallbacks == 0u && m.count == 6u);
  assert(st.lineto_calls == 1u && st.rectangle_calls == 1u && st.ellipse_calls == 1u &&
         st.roundrect_calls == 1u && st.polygon_calls == 1u && st.gradient_calls == 1u);

  assert(unsetenv("KWFEX_KDF2_WIN32U") == 0);
  kwfex_kdf2_w32_init(mock_submit, &m);
  assert(kwfex_kdf2_w32_is_enabled() == 0);
  printf("KDF2_W32_ENV_TOGGLE_OK env=KWFEX_KDF2_WIN32U unset_enabled=0 off_calls=0 off_stats_bypassed=0 on_calls=6 on_submitted=6\n");
  /* Leave KWFEX_KDF2_LOG_STATS=1 set so process exit triggers atexit() KDF2_W32_STATS dump. */
  return 0;
}
