/* SPDX-License-Identifier: MIT */
#if 0
#pragma makedep unix
#endif
/*
 * Pure-MIT live Wine 11.0 / GE-Proton11-20 `win32u/dibdrv` -> ABI 10 `KWXC op=15` (`KDF2`)
 * consumer shim implementation (direct + TLS batching, zero Wine LGPL code).
 */
#include "kdf2_win32u_consumer.h"
#include "kdf2_c2_envelope.h"
#include "dibdrv_kdf2_contract.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __unix__
#include <unistd.h>
#endif

static int g_kdf2_w32_init_done = 0;
static int g_kdf2_w32_enabled = 0;
static int g_kdf2_w32_sync_flush = 0;
static uint32_t g_kdf2_w32_op_mask = KWFEX_KDF2_OPMASK_ALL;
static int g_kdf2_w32_log_stats_reg = 0;
static int g_kdf2_w32_stats_dumped = 0;
static int g_kdf2_w32_first_hit_logged = 0;
static kwfex_kdf2_submit_fn g_submit_fn = NULL;
static kwfex_kdf2_pre_flush_fn g_pre_flush_fn = NULL;
static void *g_submit_ctx = NULL;
static kwfex_kdf2_consumer_stats_v1 g_stats;
static uint32_t g_pid_override = 0u;

static _Thread_local kwfex_kdf2_batch_hdr_v1 g_tls_hdr;
static _Thread_local kwfex_kdf2_cmd_v1 g_tls_cmds[KWFEX_KDF2_W32_BATCH_CAP];
static _Thread_local uint32_t g_tls_count = 0u;
static _Thread_local uint32_t g_tls_pid = 0u;
static _Thread_local uint8_t g_tls_clip_rgndata[KWFEX_KDF2_W32_BATCH_CAP][KWFEX_KDF2_W32_CLIP_BYTES];
static _Thread_local uint8_t g_tls_active_clip_rgndata[KWFEX_KDF2_W32_CLIP_BYTES];
static _Thread_local uint32_t g_tls_active_clip_n = 0u;
static _Thread_local uint32_t g_tls_active_clip_bytes = 0u;
static _Thread_local uint64_t g_tls_active_clip_dst_va = 0u;
static _Thread_local int g_tls_active_clip_valid = 0;
static _Thread_local int g_tls_host_clip_dirty = 0;
static _Thread_local int32_t g_tls_dirty_l = 0;
static _Thread_local int32_t g_tls_dirty_t = 0;
static _Thread_local int32_t g_tls_dirty_r = 0;
static _Thread_local int32_t g_tls_dirty_b = 0;
static _Thread_local int g_tls_dirty_has_box = 0;
static _Thread_local int g_tls_dirty_full = 0;
#if defined(KWFEX_COARSE_USE_C2_ENVELOPE) && defined(__x86_64__)
static _Alignas(16) _Thread_local struct {
  kwfex_kdf2_batch_hdr_v1 hdr;
  kwfex_kdf2_cmd_v1       cmds[KWFEX_KDF2_W32_BATCH_CAP];
} g_tls_c2_pkg;
static _Alignas(16) _Thread_local uint8_t g_tls_rect_scratch[4096];
#endif

static void dirty_reset(void) {
  g_tls_dirty_l = 0;
  g_tls_dirty_t = 0;
  g_tls_dirty_r = 0;
  g_tls_dirty_b = 0;
  g_tls_dirty_has_box = 0;
  g_tls_dirty_full = 0;
}

static void dirty_add_box(int32_t x0, int32_t y0, int32_t x1, int32_t y1) {
  if (g_tls_dirty_full) return;
  int64_t l = (x0 < x1 ? (int64_t)x0 : (int64_t)x1) - 2;
  int64_t r = (x0 > x1 ? (int64_t)x0 : (int64_t)x1) + 2;
  int64_t t = (y0 < y1 ? (int64_t)y0 : (int64_t)y1) - 2;
  int64_t b = (y0 > y1 ? (int64_t)y0 : (int64_t)y1) + 2;
  int32_t cl = l < INT32_MIN ? INT32_MIN : (int32_t)l;
  int32_t cr = r > INT32_MAX ? INT32_MAX : (int32_t)r;
  int32_t ct = t < INT32_MIN ? INT32_MIN : (int32_t)t;
  int32_t cb = b > INT32_MAX ? INT32_MAX : (int32_t)b;
  if (!g_tls_dirty_has_box) {
    g_tls_dirty_l = cl; g_tls_dirty_t = ct; g_tls_dirty_r = cr; g_tls_dirty_b = cb;
    g_tls_dirty_has_box = 1;
  } else {
    if (cl < g_tls_dirty_l) g_tls_dirty_l = cl;
    if (ct < g_tls_dirty_t) g_tls_dirty_t = ct;
    if (cr > g_tls_dirty_r) g_tls_dirty_r = cr;
    if (cb > g_tls_dirty_b) g_tls_dirty_b = cb;
  }
}

static void dirty_note_cmd(const kwfex_kdf2_cmd_v1 *cmd) {
  switch (cmd->op) {
    case KWFEX_KDF2_OP_SET_CLIP_RGN:
    case KWFEX_KDF2_OP_SELECT_BRUSH:
      return;
    case KWFEX_KDF2_OP_PATBLT:
    case KWFEX_KDF2_OP_LINETO:
    case KWFEX_KDF2_OP_RECTANGLE:
    case KWFEX_KDF2_OP_ELLIPSE:
    case KWFEX_KDF2_OP_ROUNDRECT:
      dirty_add_box(cmd->l, cmd->t, cmd->r, cmd->b);
      return;
    default:
      g_tls_dirty_full = 1;
      return;
  }
}

static uint32_t current_pid(void) {
  if (__builtin_expect(g_pid_override != 0u, 0)) return g_pid_override;
#ifdef __unix__
  return (uint32_t)getpid();
#else
  return 1u;
#endif
}

static void check_fork_pid(void) {
  uint32_t pid = current_pid();
  if (__builtin_expect(g_tls_pid != 0u && g_tls_pid != pid, 0)) {
    if (g_tls_count > 0u) {
      g_stats.pid_discards += g_tls_count;
      g_tls_count = 0u;
    }
    dirty_reset();
    g_tls_active_clip_valid = 0;
    g_tls_host_clip_dirty = 0;
  }
  g_tls_pid = pid;
}

void kwfex_kdf2_w32_set_pid_override(uint32_t pid) {
  g_pid_override = pid;
}

void kwfex_kdf2_w32_dump_stats(void) {
  fprintf(stderr,
          "KDF2_W32_STATS pid=%lu calls=%llu submitted=%llu flushed=%llu bypassed=%llu "
          "fallbacks=%llu faults=%llu last_rc=%d pid_discards=%llu del_flushes=%llu "
          "clips=%llu bs_null=%llu dib_sync=%llu "
          "bar_fl=%llu bar_sk_dst=%llu bar_sk_box=%llu clip_dedup=%llu max_batch=%llu patblt=%llu "
          "lineto=%llu rect=%llu ellipse=%llu roundrect=%llu poly=%llu grad=%llu\n",
          (unsigned long)current_pid(),
          (unsigned long long)g_stats.calls,
          (unsigned long long)g_stats.submitted,
          (unsigned long long)g_stats.batches_flushed,
          (unsigned long long)g_stats.bypassed,
          (unsigned long long)g_stats.fallbacks,
          (unsigned long long)g_stats.faults,
          (int)g_stats.last_rc,
          (unsigned long long)g_stats.pid_discards,
          (unsigned long long)g_stats.surface_delete_flushes,
          (unsigned long long)g_stats.clip_cmds,
          (unsigned long long)g_stats.bs_null_calls,
          (unsigned long long)g_stats.dib_sync_flushes,
          (unsigned long long)g_stats.barrier_flushes,
          (unsigned long long)g_stats.barrier_skipped_dst,
          (unsigned long long)g_stats.barrier_skipped_box,
          (unsigned long long)g_stats.clip_dedup_hits,
          (unsigned long long)g_stats.max_batch_cmds,
          (unsigned long long)g_stats.patblt_calls,
          (unsigned long long)g_stats.lineto_calls,
          (unsigned long long)g_stats.rectangle_calls,
          (unsigned long long)g_stats.ellipse_calls,
          (unsigned long long)g_stats.roundrect_calls,
          (unsigned long long)g_stats.polygon_calls,
          (unsigned long long)g_stats.gradient_calls);
  fflush(stderr);
}

static void kdf2_w32_log_stats_atexit(void) {
  if (g_kdf2_w32_stats_dumped) return;
  if (g_kdf2_w32_enabled && g_tls_count > 0u) {
    (void)kwfex_kdf2_w32_flush();
  }
  const char *log_env = getenv("KWFEX_KDF2_LOG_STATS");
  if (log_env && log_env[0] == '1' && log_env[1] == '\0') {
    g_kdf2_w32_stats_dumped = 1;
    kwfex_kdf2_w32_dump_stats();
  }
}

__attribute__((destructor))
static void kdf2_w32_log_stats_dtor(void) {
  kdf2_w32_log_stats_atexit();
}

static void kdf2_w32_note_first_hit(const char *op_name) {
  if (__builtin_expect(g_kdf2_w32_first_hit_logged, 1)) return;
  g_kdf2_w32_first_hit_logged = 1;
  fprintf(stderr, "KDF2_W32_FIRST_HIT pid=%lu op=%s ready=%d\n",
          (unsigned long)current_pid(), op_name, g_submit_fn ? 1 : 0);
  fflush(stderr);
}

static int32_t default_c2_envelope_submit(
    uint32_t kwxc_op, const void *batch_hdr, const void *cmds, uint32_t cmd_count, void *user_ctx);

static void ensure_env_init(void) {
  if (__builtin_expect(g_kdf2_w32_init_done, 1)) return;
  g_kdf2_w32_init_done = 1;
  const char *env = getenv("KWFEX_KDF2_WIN32U");
  g_kdf2_w32_enabled = (env && env[0] == '1' && env[1] == '\0') ? 1 : 0;
  const char *sync_env = getenv("KWFEX_KDF2_SYNC_FLUSH");
  g_kdf2_w32_sync_flush = (sync_env && sync_env[0] == '1' && sync_env[1] == '\0') ? 1 : 0;
  const char *mask_env = getenv("KWFEX_KDF2_OP_MASK");
  if (mask_env && mask_env[0] != '\0') {
    char *endp = NULL;
    unsigned long m = strtoul(mask_env, &endp, 0);
    if (endp && endp != mask_env && *endp == '\0') {
      g_kdf2_w32_op_mask = (uint32_t)(m & 0xfful);
    }
  } else {
    g_kdf2_w32_op_mask = KWFEX_KDF2_OPMASK_ALL;
  }
  /* Auto-bind C2 #118 envelope dispatcher when live Wine win32u.so loads
   * with KWFEX_KDF2_WIN32U=1 and no explicit kwfex_kdf2_w32_init() call. */
  if (g_kdf2_w32_enabled && !g_submit_fn) {
    g_submit_fn = default_c2_envelope_submit;
  }
  const char *log_env = getenv("KWFEX_KDF2_LOG_STATS");
  if (log_env && log_env[0] == '1' && log_env[1] == '\0') {
    g_kdf2_w32_first_hit_logged = 0;
    if (!g_kdf2_w32_log_stats_reg) {
      g_kdf2_w32_log_stats_reg = 1;
      atexit(kdf2_w32_log_stats_atexit);
    }
  } else {
    g_kdf2_w32_first_hit_logged = 1;
  }
}

static int32_t default_c2_envelope_submit(
    uint32_t kwxc_op, const void *batch_hdr, const void *cmds, uint32_t cmd_count, void *user_ctx) {
  (void)user_ctx;
#if defined(KWFEX_COARSE_USE_C2_ENVELOPE) && defined(__x86_64__)
  if (cmd_count == 0u || cmd_count > KWFEX_KDF2_W32_BATCH_CAP) return 1;
  /* Exact live KWXC op=15 wire contract matching coarse_abi10_host.mjs:
   *   req_va  = contiguous [hdr(64 B), cmds[cmd_count](128 B each)]
   *   hdr.rect_scratch_va = valid disjoint 4096 B guest scratch (required by
   *                         comp_submit_kpf1_in_module; 0 returns EINVAL=2!)
   *   aux_va  = 32-byte kwfex_kdf2_result_v1 OUT buffer (NOT cmds!)
   *   aux_len = cmd_count (1..32, NOT byte length!) */
  kwfex_kdf2_result_v1 res;
  memset(&res, 0, sizeof(res));
  memcpy(&g_tls_c2_pkg.hdr, batch_hdr, sizeof(g_tls_c2_pkg.hdr));
  if (g_tls_c2_pkg.hdr.rect_scratch_va == 0u) {
    g_tls_rect_scratch[0] = 0u;
    g_tls_c2_pkg.hdr.rect_scratch_va = (uint64_t)(uintptr_t)g_tls_rect_scratch;
  }
  memcpy(g_tls_c2_pkg.cmds, cmds, (size_t)cmd_count * sizeof(g_tls_c2_pkg.cmds[0]));
  return kwfex_kdf2_c2_cpuid_submit(
      kwxc_op,
      (uint64_t)(uintptr_t)&g_tls_c2_pkg,
      (uint64_t)(uintptr_t)&res,
      cmd_count);
#else
  (void)kwxc_op; (void)batch_hdr; (void)cmds; (void)cmd_count;
  return 1;
#endif
}

void kwfex_kdf2_w32_init(kwfex_kdf2_submit_fn submit_fn, void *user_ctx) {
  g_submit_fn = submit_fn ? submit_fn : default_c2_envelope_submit;
  g_submit_ctx = user_ctx;
  g_tls_count = 0u;
  dirty_reset();
  g_tls_active_clip_valid = 0;
  g_tls_host_clip_dirty = 0;
  g_tls_pid = current_pid();
  g_kdf2_w32_init_done = 0;
  ensure_env_init();
}

void kwfex_kdf2_w32_set_pre_flush_fn(kwfex_kdf2_pre_flush_fn fn) {
  g_pre_flush_fn = fn;
}

void kwfex_kdf2_w32_set_enabled(int enabled) {
  g_kdf2_w32_init_done = 1;
  g_kdf2_w32_enabled = enabled ? 1 : 0;
  if (!g_kdf2_w32_enabled) {
    g_tls_count = 0u;
    dirty_reset();
    g_tls_active_clip_valid = 0;
    g_tls_host_clip_dirty = 0;
  }
}

int kwfex_kdf2_w32_is_enabled(void) {
  ensure_env_init();
  return g_kdf2_w32_enabled;
}

int kwfex_kdf2_w32_is_ready(void) {
  ensure_env_init();
  return (g_kdf2_w32_enabled && g_submit_fn != NULL) ? 1 : 0;
}

int kwfex_kdf2_w32_is_default_submit(void) {
  ensure_env_init();
  return (g_submit_fn == default_c2_envelope_submit) ? 1 : 0;
}

int kwfex_kdf2_w32_sync_flush_enabled(void) {
  ensure_env_init();
  return g_kdf2_w32_sync_flush;
}

void kwfex_kdf2_w32_set_op_mask(uint32_t mask) {
  ensure_env_init();
  g_kdf2_w32_op_mask = mask & KWFEX_KDF2_OPMASK_ALL;
}

uint32_t kwfex_kdf2_w32_get_op_mask(void) {
  ensure_env_init();
  return g_kdf2_w32_op_mask;
}

int kwfex_kdf2_w32_op_allowed(uint32_t op_bit, uint32_t brush_style) {
  ensure_env_init();
  if ((g_kdf2_w32_op_mask & op_bit) == 0u) return 0;
  if (brush_style == KWFEX_KDF2_BS_NULL &&
      (g_kdf2_w32_op_mask & KWFEX_KDF2_OPMASK_BS_NULL) == 0u) {
    return 0;
  }
  return 1;
}

void kwfex_kdf2_w32_note_bypass(void) {
  g_stats.bypassed++;
}

void kwfex_kdf2_w32_note_dib_sync_flush(void) {
  g_stats.dib_sync_flushes++;
}

void kwfex_kdf2_w32_reset_stats(void) {
  memset(&g_stats, 0, sizeof(g_stats));
}

void kwfex_kdf2_w32_get_stats(kwfex_kdf2_consumer_stats_v1 *out) {
  if (out) *out = g_stats;
}

uint32_t kwfex_kdf2_w32_pending_count(void) {
  return g_tls_count;
}

static int valid_dst(uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride) {
  return (dst_va != 0u && dst_w > 0 && dst_h > 0 && dst_stride > 0 && (dst_stride & 3) == 0);
}

static int32_t submit_single(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    const kwfex_kdf2_cmd_v1 *cmd) {
  ensure_env_init();
  if (__builtin_expect(!g_kdf2_w32_enabled || !g_submit_fn, 1)) {
    g_stats.bypassed++;
    return 1;
  }
  if (!valid_dst(dst_va, dst_w, dst_h, dst_stride)) {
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
  kdf2_w32_note_first_hit("single");
  if (__builtin_expect(g_pre_flush_fn != NULL, 0)) g_pre_flush_fn();
  int32_t rc = g_submit_fn(KWFEX_KWXC_OP_KDF2_DISPATCH, &hdr, cmd, 1u, g_submit_ctx);
  g_stats.last_rc = rc;
  if (rc == 0) {
    g_stats.submitted++;
  } else if (rc > 0) {
    g_stats.fallbacks++;
  } else {
    g_stats.faults++;
  }
  return rc;
}

int32_t kwfex_kdf2_w32_flush(void) {
  check_fork_pid();
  if (__builtin_expect(g_tls_count == 0u, 1)) return 0;
  ensure_env_init();
  uint32_t n = g_tls_count;
  g_tls_count = 0u;
  dirty_reset();
  g_tls_active_clip_valid = 0;
  if (__builtin_expect(!g_kdf2_w32_enabled || !g_submit_fn, 0)) {
    g_stats.bypassed += n;
    return 1;
  }
  g_tls_hdr.cmd_count = n;
  g_stats.calls++;
  g_stats.batches_flushed++;
  if ((uint64_t)n > g_stats.max_batch_cmds) g_stats.max_batch_cmds = (uint64_t)n;
  kdf2_w32_note_first_hit("batch");
  if (__builtin_expect(g_pre_flush_fn != NULL, 0)) g_pre_flush_fn();
  int32_t rc = g_submit_fn(KWFEX_KWXC_OP_KDF2_DISPATCH, &g_tls_hdr, g_tls_cmds, n, g_submit_ctx);
  g_stats.last_rc = rc;
  if (rc == 0) {
    g_stats.submitted += n;
  } else if (rc > 0) {
    g_stats.fallbacks += n;
  } else {
    g_stats.faults++;
  }
  return rc;
}

int32_t kwfex_kdf2_w32_flush_if_dst(uint64_t dst_va) {
  check_fork_pid();
  if (__builtin_expect(g_tls_count == 0u, 1)) return 0;
  if (dst_va != 0u && dst_va != g_tls_hdr.dst_va) {
    g_stats.barrier_skipped_dst++;
    return 0;
  }
  g_stats.barrier_flushes++;
  return kwfex_kdf2_w32_flush();
}

int32_t kwfex_kdf2_w32_flush_if_dst_overlap(
    uint64_t dst_va, int32_t l, int32_t t, int32_t r, int32_t b) {
  check_fork_pid();
  if (__builtin_expect(g_tls_count == 0u, 1)) return 0;
  if (dst_va != 0u && dst_va != g_tls_hdr.dst_va) {
    g_stats.barrier_skipped_dst++;
    return 0;
  }
  if (l < r && t < b && g_tls_dirty_has_box && !g_tls_dirty_full &&
      (r <= g_tls_dirty_l || l >= g_tls_dirty_r || b <= g_tls_dirty_t || t >= g_tls_dirty_b)) {
    g_stats.barrier_skipped_box++;
    return 0;
  }
  g_stats.barrier_flushes++;
  return kwfex_kdf2_w32_flush();
}

int32_t kwfex_kdf2_w32_flush_if_blt_overlap(
    uint64_t dst_va, uint64_t src_va, int32_t l, int32_t t, int32_t r, int32_t b) {
  check_fork_pid();
  if (__builtin_expect(g_tls_count == 0u, 1)) return 0;
  if (src_va != 0u && src_va == g_tls_hdr.dst_va) {
    g_stats.barrier_flushes++;
    return kwfex_kdf2_w32_flush();
  }
  return kwfex_kdf2_w32_flush_if_dst_overlap(dst_va, l, t, r, b);
}

int32_t kwfex_kdf2_w32_on_gdi_flush(void) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 0;
  return kwfex_kdf2_w32_flush();
}

int32_t kwfex_kdf2_w32_on_surface_delete(uint64_t dst_va) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 0;
  check_fork_pid();
  if (g_tls_count == 0u || g_tls_hdr.dst_va != dst_va) return 0;
  g_stats.surface_delete_flushes++;
  return kwfex_kdf2_w32_flush();
}

static int32_t queue_cmd(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    const kwfex_kdf2_cmd_v1 *cmd) {
  if (__builtin_expect(!g_kdf2_w32_enabled || !g_submit_fn, 1)) {
    g_stats.bypassed++;
    return 1;
  }
  check_fork_pid();
  if (!valid_dst(dst_va, dst_w, dst_h, dst_stride)) {
    g_stats.fallbacks++;
    return 1;
  }
  if (g_tls_count > 0u) {
    int same_dst = (g_tls_hdr.dst_va == dst_va &&
                    g_tls_hdr.dst_w == dst_w &&
                    g_tls_hdr.dst_h == dst_h &&
                    g_tls_hdr.dst_stride == dst_stride);
    if (!same_dst || g_tls_count >= KWFEX_KDF2_W32_BATCH_CAP) {
      int32_t frc = kwfex_kdf2_w32_flush();
      if (frc < 0) return frc;
    }
  }
  if (g_tls_count == 0u) {
    memset(&g_tls_hdr, 0, sizeof(g_tls_hdr));
    g_tls_hdr.magic = KWFEX_KDF2_MAGIC;
    g_tls_hdr.version = KWFEX_KDF2_VERSION;
    g_tls_hdr.dst_va = dst_va;
    g_tls_hdr.dst_w = dst_w;
    g_tls_hdr.dst_h = dst_h;
    g_tls_hdr.dst_stride = dst_stride;
    dirty_reset();
  }
  g_tls_cmds[g_tls_count++] = *cmd;
  dirty_note_cmd(cmd);
  g_stats.queued_cmds++;
  return 0;
}

static void fill_lineto(kwfex_kdf2_cmd_v1 *c, int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint32_t pen) {
  memset(c, 0, sizeof(*c));
  c->op = KWFEX_KDF2_OP_LINETO;
  c->l = x0; c->t = y0; c->r = x1; c->b = y1;
  c->pen_colorref = pen;
}

static void fill_rect(kwfex_kdf2_cmd_v1 *c, uint32_t op, int32_t l, int32_t t, int32_t r, int32_t b, uint32_t pen, uint32_t brush, uint32_t brush_style) {
  memset(c, 0, sizeof(*c));
  c->op = op;
  c->l = l; c->t = t; c->r = r; c->b = b;
  c->pen_colorref = pen;
  c->brush_colorref = brush;
  c->brush_style = brush_style;
  if (brush_style == KWFEX_KDF2_BS_NULL) g_stats.bs_null_calls++;
}

static void fill_roundrect(kwfex_kdf2_cmd_v1 *c, int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh, uint32_t pen, uint32_t brush, uint32_t brush_style) {
  fill_rect(c, KWFEX_KDF2_OP_ROUNDRECT, l, t, r, b, pen, brush, brush_style);
  c->aux0 = (uint32_t)ew; c->aux1 = (uint32_t)eh;
}

static int fill_polygon(kwfex_kdf2_cmd_v1 *c, uint64_t pts_va, uint32_t count, uint32_t fill_mode, uint32_t pen, uint32_t brush, uint32_t brush_style) {
  if (pts_va == 0u || count < 3u || count > KWFEX_KDF2_MAX_POLY_PTS) return 0;
  memset(c, 0, sizeof(*c));
  c->op = KWFEX_KDF2_OP_POLYGON;
  c->aux0 = count; c->aux1 = fill_mode;
  c->aux_va = pts_va; c->aux_bytes = count * 8u;
  c->pen_colorref = pen; c->brush_colorref = brush;
  c->brush_style = brush_style;
  if (brush_style == KWFEX_KDF2_BS_NULL) g_stats.bs_null_calls++;
  return 1;
}

static int fill_gradient(kwfex_kdf2_cmd_v1 *c, uint64_t aux_va, uint32_t aux_bytes, uint32_t nvert, uint32_t ngrad, uint32_t mode) {
  if (aux_va == 0u || nvert < 2u || nvert > 16u || ngrad == 0u || ngrad > 8u ||
      aux_bytes < nvert * 16u + ngrad * 8u) return 0;
  memset(c, 0, sizeof(*c));
  c->op = KWFEX_KDF2_OP_GRADIENT_FILL;
  c->rop = mode; c->aux0 = nvert; c->aux1 = ngrad;
  c->aux_va = aux_va; c->aux_bytes = aux_bytes;
  return 1;
}

int32_t kwfex_kdf2_w32_try_lineto(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint32_t pen) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.lineto_calls++;
  kwfex_kdf2_cmd_v1 c; fill_lineto(&c, x0, y0, x1, y1, pen);
  return submit_single(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_try_rectangle(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t l, int32_t t, int32_t r, int32_t b, uint32_t pen, uint32_t brush) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.rectangle_calls++;
  kwfex_kdf2_cmd_v1 c; fill_rect(&c, KWFEX_KDF2_OP_RECTANGLE, l, t, r, b, pen, brush, KWFEX_KDF2_BS_SOLID);
  return submit_single(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_try_ellipse(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t l, int32_t t, int32_t r, int32_t b, uint32_t pen, uint32_t brush) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.ellipse_calls++;
  kwfex_kdf2_cmd_v1 c; fill_rect(&c, KWFEX_KDF2_OP_ELLIPSE, l, t, r, b, pen, brush, KWFEX_KDF2_BS_SOLID);
  return submit_single(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_try_roundrect(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh, uint32_t pen, uint32_t brush) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.roundrect_calls++;
  kwfex_kdf2_cmd_v1 c; fill_roundrect(&c, l, t, r, b, ew, eh, pen, brush, KWFEX_KDF2_BS_SOLID);
  return submit_single(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_try_polygon_ex(uint64_t d, int32_t w, int32_t h, int32_t s, uint64_t pts_va, uint32_t count, uint32_t fill_mode, uint32_t pen, uint32_t brush, uint32_t brush_style) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.polygon_calls++;
  kwfex_kdf2_cmd_v1 c;
  if (!fill_polygon(&c, pts_va, count, fill_mode, pen, brush, brush_style)) { g_stats.fallbacks++; return 1; }
  return submit_single(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_try_polygon(uint64_t d, int32_t w, int32_t h, int32_t s, uint64_t pts_va, uint32_t count, uint32_t fill_mode, uint32_t pen, uint32_t brush) {
  return kwfex_kdf2_w32_try_polygon_ex(d, w, h, s, pts_va, count, fill_mode, pen, brush, KWFEX_KDF2_BS_SOLID);
}

int32_t kwfex_kdf2_w32_try_gradient_rect(uint64_t d, int32_t w, int32_t h, int32_t s, uint64_t aux_va, uint32_t aux_bytes, uint32_t nvert, uint32_t ngrad, uint32_t mode) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.gradient_calls++;
  kwfex_kdf2_cmd_v1 c;
  if (!fill_gradient(&c, aux_va, aux_bytes, nvert, ngrad, mode)) { g_stats.fallbacks++; return 1; }
  return submit_single(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_queue_set_clip_rgn(
    uint64_t d, int32_t w, int32_t h, int32_t s,
    uint64_t rgndata_va, uint32_t rgndata_bytes, uint32_t rect_count) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  check_fork_pid();
  if (!valid_dst(d, w, h, s)) { g_stats.fallbacks++; return 1; }
  if (rect_count == 0u) {
    if (!g_tls_host_clip_dirty && (!g_tls_active_clip_valid || g_tls_active_clip_n == 0u)) {
      g_stats.clip_dedup_hits++;
      return 0;
    }
    if (g_tls_count + 1u >= KWFEX_KDF2_W32_BATCH_CAP) {
      int32_t frc = kwfex_kdf2_w32_flush();
      if (frc < 0) return frc;
    }
    kwfex_kdf2_cmd_v1 c;
    memset(&c, 0, sizeof(c));
    c.op = KWFEX_KDF2_OP_SET_CLIP_RGN;
    int32_t rc = queue_cmd(d, w, h, s, &c);
    if (rc == 0) {
      g_stats.clip_cmds++;
      g_tls_active_clip_valid = 1;
      g_tls_active_clip_dst_va = d;
      g_tls_active_clip_n = 0u;
      g_tls_active_clip_bytes = 0u;
      g_tls_host_clip_dirty = 0;
    }
    return rc;
  }
  if (rect_count > KWFEX_KDF2_W32_CLIP_MAX_RECTS || rgndata_va == 0u) {
    return 1;
  }
  uint32_t nbytes = 32u + rect_count * 16u;
  if (rgndata_bytes < nbytes || rgndata_bytes > KWFEX_KDF2_W32_CLIP_BYTES) {
    return 1;
  }
  if (g_tls_active_clip_valid &&
      g_tls_active_clip_dst_va == d &&
      g_tls_active_clip_n == rect_count &&
      g_tls_active_clip_bytes == nbytes &&
      memcmp(g_tls_active_clip_rgndata, (const void *)(uintptr_t)rgndata_va, nbytes) == 0) {
    g_stats.clip_dedup_hits++;
    return 0;
  }
  if (g_tls_count > 0u) {
    int same_dst = (g_tls_hdr.dst_va == d && g_tls_hdr.dst_w == w &&
                    g_tls_hdr.dst_h == h && g_tls_hdr.dst_stride == s);
    /* Keep SET_CLIP_RGN and the following draw command inside the same batch. */
    if (!same_dst || g_tls_count + 1u >= KWFEX_KDF2_W32_BATCH_CAP) {
      int32_t frc = kwfex_kdf2_w32_flush();
      if (frc < 0) return frc;
    }
  }
  uint32_t slot = g_tls_count;
  memcpy(g_tls_clip_rgndata[slot], (const void *)(uintptr_t)rgndata_va, nbytes);
  kwfex_kdf2_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = KWFEX_KDF2_OP_SET_CLIP_RGN;
  c.aux0 = rect_count;
  c.aux_va = (uint64_t)(uintptr_t)g_tls_clip_rgndata[slot];
  c.aux_bytes = nbytes;
  int32_t rc = queue_cmd(d, w, h, s, &c);
  if (rc == 0) {
    g_stats.clip_cmds++;
    memcpy(g_tls_active_clip_rgndata, g_tls_clip_rgndata[slot], nbytes);
    g_tls_active_clip_valid = 1;
    g_tls_active_clip_dst_va = d;
    g_tls_active_clip_n = rect_count;
    g_tls_active_clip_bytes = nbytes;
    g_tls_host_clip_dirty = 1;
  }
  return rc;
}

int32_t kwfex_kdf2_w32_queue_patblt(
    uint64_t d, int32_t w, int32_t h, int32_t s,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t rop, uint32_t brush_colorref) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.patblt_calls++;
  kwfex_kdf2_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = KWFEX_KDF2_OP_PATBLT;
  c.l = l; c.t = t; c.r = r; c.b = b;
  c.rop = rop;
  c.brush_colorref = brush_colorref;
  c.brush_style = KWFEX_KDF2_BS_SOLID;
  return queue_cmd(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_queue_lineto(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint32_t pen) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.lineto_calls++;
  kwfex_kdf2_cmd_v1 c; fill_lineto(&c, x0, y0, x1, y1, pen);
  return queue_cmd(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_queue_rectangle_ex(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t l, int32_t t, int32_t r, int32_t b, uint32_t pen, uint32_t brush, uint32_t brush_style) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.rectangle_calls++;
  kwfex_kdf2_cmd_v1 c; fill_rect(&c, KWFEX_KDF2_OP_RECTANGLE, l, t, r, b, pen, brush, brush_style);
  return queue_cmd(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_queue_rectangle(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t l, int32_t t, int32_t r, int32_t b, uint32_t pen, uint32_t brush) {
  return kwfex_kdf2_w32_queue_rectangle_ex(d, w, h, s, l, t, r, b, pen, brush, KWFEX_KDF2_BS_SOLID);
}

int32_t kwfex_kdf2_w32_queue_ellipse_ex(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t l, int32_t t, int32_t r, int32_t b, uint32_t pen, uint32_t brush, uint32_t brush_style) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.ellipse_calls++;
  kwfex_kdf2_cmd_v1 c; fill_rect(&c, KWFEX_KDF2_OP_ELLIPSE, l, t, r, b, pen, brush, brush_style);
  return queue_cmd(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_queue_ellipse(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t l, int32_t t, int32_t r, int32_t b, uint32_t pen, uint32_t brush) {
  return kwfex_kdf2_w32_queue_ellipse_ex(d, w, h, s, l, t, r, b, pen, brush, KWFEX_KDF2_BS_SOLID);
}

int32_t kwfex_kdf2_w32_queue_roundrect_ex(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh, uint32_t pen, uint32_t brush, uint32_t brush_style) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.roundrect_calls++;
  kwfex_kdf2_cmd_v1 c; fill_roundrect(&c, l, t, r, b, ew, eh, pen, brush, brush_style);
  return queue_cmd(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_queue_roundrect(uint64_t d, int32_t w, int32_t h, int32_t s, int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh, uint32_t pen, uint32_t brush) {
  return kwfex_kdf2_w32_queue_roundrect_ex(d, w, h, s, l, t, r, b, ew, eh, pen, brush, KWFEX_KDF2_BS_SOLID);
}

int32_t kwfex_kdf2_w32_queue_polygon_ex(uint64_t d, int32_t w, int32_t h, int32_t s, uint64_t pts_va, uint32_t count, uint32_t fill_mode, uint32_t pen, uint32_t brush, uint32_t brush_style) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.polygon_calls++;
  kwfex_kdf2_cmd_v1 c;
  if (!fill_polygon(&c, pts_va, count, fill_mode, pen, brush, brush_style)) { g_stats.fallbacks++; return 1; }
  return queue_cmd(d, w, h, s, &c);
}

int32_t kwfex_kdf2_w32_queue_polygon(uint64_t d, int32_t w, int32_t h, int32_t s, uint64_t pts_va, uint32_t count, uint32_t fill_mode, uint32_t pen, uint32_t brush) {
  return kwfex_kdf2_w32_queue_polygon_ex(d, w, h, s, pts_va, count, fill_mode, pen, brush, KWFEX_KDF2_BS_SOLID);
}

int32_t kwfex_kdf2_w32_queue_gradient_rect(uint64_t d, int32_t w, int32_t h, int32_t s, uint64_t aux_va, uint32_t aux_bytes, uint32_t nvert, uint32_t ngrad, uint32_t mode) {
  if (__builtin_expect(!kwfex_kdf2_w32_is_enabled(), 1)) return 1;
  g_stats.gradient_calls++;
  kwfex_kdf2_cmd_v1 c;
  if (!fill_gradient(&c, aux_va, aux_bytes, nvert, ngrad, mode)) { g_stats.fallbacks++; return 1; }
  return queue_cmd(d, w, h, s, &c);
}
