/* SPDX-License-Identifier: MIT */
/*
 * Pure-MIT live Wine 11.0 / GE-Proton11-20 `win32u/dibdrv` -> ABI 10 `KWXC op=15` (`KDF2`)
 * consumer shim header (direct + TLS command-batching layer, zero new op numbers).
 *
 * Default OFF (`KWFEX_KDF2_WIN32U != "1"`) with a single predicted-not-taken
 * branch zero-cost bypass so non-opted-in processes pay ~0 overhead.
 */
#ifndef KWFEX_KDF2_WIN32U_CONSUMER_H
#define KWFEX_KDF2_WIN32U_CONSUMER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ABI 10 `KWXC` op reserved for KDF2 full-component dibdrv dispatch (matches #124). */
#define KWFEX_KWXC_OP_KDF2_DISPATCH UINT32_C(15)
/* Per-thread TLS command ring capacity (<= KWFEX_KDF2_MAX_BATCH_CMDS; 64 fits a full 50-draw Nuklear frame). */
#define KWFEX_KDF2_W32_BATCH_CAP       UINT32_C(64)
/* Inline TLS RGNDATA clip snapshot limit (covers 1-rect scissor + simple 4-rect clips). */
#define KWFEX_KDF2_W32_CLIP_MAX_RECTS  UINT32_C(4)
#define KWFEX_KDF2_W32_CLIP_BYTES      (UINT32_C(32) + KWFEX_KDF2_W32_CLIP_MAX_RECTS * UINT32_C(16))

/* Stage AL (#8930): KWFEX_KDF2_OP_MASK bits for live per-op bisection (default 0xff). */
#define KWFEX_KDF2_OPMASK_LINETO     UINT32_C(0x01)
#define KWFEX_KDF2_OPMASK_RECTANGLE  UINT32_C(0x02)
#define KWFEX_KDF2_OPMASK_ELLIPSE    UINT32_C(0x04)
#define KWFEX_KDF2_OPMASK_ROUNDRECT  UINT32_C(0x08)
#define KWFEX_KDF2_OPMASK_POLYGON    UINT32_C(0x10)
#define KWFEX_KDF2_OPMASK_GRADIENT   UINT32_C(0x20)
#define KWFEX_KDF2_OPMASK_BS_NULL    UINT32_C(0x40)
#define KWFEX_KDF2_OPMASK_PATBLT     UINT32_C(0x80)
#define KWFEX_KDF2_OPMASK_ALL        UINT32_C(0xff)

/* Optional host transport hook: returns 0 on success, <0 on fault, >0 on fallback. */
typedef int32_t (*kwfex_kdf2_submit_fn)(
    uint32_t kwxc_op, const void *batch_hdr, const void *cmds, uint32_t cmd_count, void *user_ctx);
/* Optional reverse draw-order barrier invoked strictly before every KDF2 op=15 submit
 * (e.g., to flush a pending KBT1/autobatch deferred queue before KDF2 writes guest RAM). */
typedef void (*kwfex_kdf2_pre_flush_fn)(void);

typedef struct kwfex_kdf2_consumer_stats_v1 {
  uint64_t calls;
  uint64_t bypassed;
  uint64_t submitted;
  uint64_t fallbacks;
  uint64_t faults;
  uint64_t queued_cmds;
  uint64_t batches_flushed;
  uint64_t pid_discards;
  uint64_t surface_delete_flushes;
  uint64_t lineto_calls;
  uint64_t rectangle_calls;
  uint64_t ellipse_calls;
  uint64_t roundrect_calls;
  uint64_t polygon_calls;
  uint64_t gradient_calls;
  int32_t  last_rc;
  uint64_t clip_cmds;
  uint64_t bs_null_calls;
  uint64_t dib_sync_flushes;
  uint64_t barrier_flushes;
  uint64_t barrier_skipped_dst;
  uint64_t barrier_skipped_box;
  uint64_t clip_dedup_hits;
  uint64_t max_batch_cmds;
  uint64_t patblt_calls;
} kwfex_kdf2_consumer_stats_v1;

/* Initialize/configure consumer (env `KWFEX_KDF2_WIN32U=1` enables dispatch;
 * `KWFEX_KDF2_SYNC_FLUSH=1` forces per-draw flush; default 0 = intra-frame batching;
 * `KWFEX_KDF2_LOG_STATS=1` dumps `KDF2_W32_STATS` to stderr via atexit()). */
void kwfex_kdf2_w32_init(kwfex_kdf2_submit_fn submit_fn, void *user_ctx);
void kwfex_kdf2_w32_set_pre_flush_fn(kwfex_kdf2_pre_flush_fn fn);
void kwfex_kdf2_w32_set_enabled(int enabled);
int  kwfex_kdf2_w32_is_enabled(void);
int  kwfex_kdf2_w32_is_ready(void);
int  kwfex_kdf2_w32_is_default_submit(void);
int  kwfex_kdf2_w32_sync_flush_enabled(void);
void kwfex_kdf2_w32_set_op_mask(uint32_t mask);
uint32_t kwfex_kdf2_w32_get_op_mask(void);
int  kwfex_kdf2_w32_op_allowed(uint32_t op_bit, uint32_t brush_style);
void kwfex_kdf2_w32_note_bypass(void);
void kwfex_kdf2_w32_note_dib_sync_flush(void);
void kwfex_kdf2_w32_reset_stats(void);
void kwfex_kdf2_w32_get_stats(kwfex_kdf2_consumer_stats_v1 *out);
void kwfex_kdf2_w32_dump_stats(void);
/* Optional deterministic PID override for fork()-discard selftests (0 = real getpid()). */
void kwfex_kdf2_w32_set_pid_override(uint32_t pid);

/* Wine/GE-Proton lifecycle hooks (default-OFF zero-cost bypass). */
int32_t kwfex_kdf2_w32_on_gdi_flush(void);
int32_t kwfex_kdf2_w32_on_surface_delete(uint64_t dst_va);

/* Immediate single-command dispatch (0 = handled, 1 = fallback, <0 = fault). */
int32_t kwfex_kdf2_w32_try_lineto(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint32_t pen_colorref);

int32_t kwfex_kdf2_w32_try_rectangle(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t pen_colorref, uint32_t brush_colorref);

int32_t kwfex_kdf2_w32_try_ellipse(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t pen_colorref, uint32_t brush_colorref);

int32_t kwfex_kdf2_w32_try_roundrect(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh,
    uint32_t pen_colorref, uint32_t brush_colorref);

int32_t kwfex_kdf2_w32_try_polygon(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint64_t pts_va, uint32_t count, uint32_t fill_mode,
    uint32_t pen_colorref, uint32_t brush_colorref);

int32_t kwfex_kdf2_w32_try_gradient_rect(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint64_t aux_va, uint32_t aux_bytes, uint32_t nvert, uint32_t ngrad, uint32_t mode);

/* TLS command-batching layer (auto-flushes on dst switch, overflow, or GdiFlush). */
int32_t kwfex_kdf2_w32_flush(void);
int32_t kwfex_kdf2_w32_flush_if_dst(uint64_t dst_va);
int32_t kwfex_kdf2_w32_flush_if_dst_overlap(
    uint64_t dst_va, int32_t l, int32_t t, int32_t r, int32_t b);
int32_t kwfex_kdf2_w32_flush_if_blt_overlap(
    uint64_t dst_va, uint64_t src_va, int32_t l, int32_t t, int32_t r, int32_t b);
uint32_t kwfex_kdf2_w32_pending_count(void);

int32_t kwfex_kdf2_w32_queue_patblt(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t rop, uint32_t brush_colorref);

int32_t kwfex_kdf2_w32_queue_lineto(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint32_t pen_colorref);

int32_t kwfex_kdf2_w32_queue_rectangle(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t pen_colorref, uint32_t brush_colorref);

int32_t kwfex_kdf2_w32_queue_ellipse(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t pen_colorref, uint32_t brush_colorref);

int32_t kwfex_kdf2_w32_queue_roundrect(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh,
    uint32_t pen_colorref, uint32_t brush_colorref);

int32_t kwfex_kdf2_w32_queue_polygon(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint64_t pts_va, uint32_t count, uint32_t fill_mode,
    uint32_t pen_colorref, uint32_t brush_colorref);

int32_t kwfex_kdf2_w32_queue_gradient_rect(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint64_t aux_va, uint32_t aux_bytes, uint32_t nvert, uint32_t ngrad, uint32_t mode);

/* Stage AD: clip-region sync (1..4 rects copied into TLS slab, 0 clears) + brush_style (_ex). */
int32_t kwfex_kdf2_w32_queue_set_clip_rgn(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint64_t rgndata_va, uint32_t rgndata_bytes, uint32_t rect_count);

int32_t kwfex_kdf2_w32_queue_rectangle_ex(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t pen_colorref, uint32_t brush_colorref, uint32_t brush_style);

int32_t kwfex_kdf2_w32_queue_ellipse_ex(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t pen_colorref, uint32_t brush_colorref, uint32_t brush_style);

int32_t kwfex_kdf2_w32_queue_roundrect_ex(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    int32_t l, int32_t t, int32_t r, int32_t b, int32_t ew, int32_t eh,
    uint32_t pen_colorref, uint32_t brush_colorref, uint32_t brush_style);

int32_t kwfex_kdf2_w32_try_polygon_ex(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint64_t pts_va, uint32_t count, uint32_t fill_mode,
    uint32_t pen_colorref, uint32_t brush_colorref, uint32_t brush_style);

int32_t kwfex_kdf2_w32_queue_polygon_ex(
    uint64_t dst_va, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint64_t pts_va, uint32_t count, uint32_t fill_mode,
    uint32_t pen_colorref, uint32_t brush_colorref, uint32_t brush_style);

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_KDF2_WIN32U_CONSUMER_H */
