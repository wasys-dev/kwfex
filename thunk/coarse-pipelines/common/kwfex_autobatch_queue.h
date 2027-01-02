/* SPDX-License-Identifier: MIT
 *
 * Portable freestanding C99/C11/C++20 KBT1 auto-batch command queue for
 * transparent `win32u.so` / `dibdrv` batching of unmodified Windows PEs.
 *
 * Zero external dependencies, zero heap allocations. Designed for direct
 * `#include` inside Wine 11.0 `win32u.so` (`wine_c2_vtable_provider.c`).
 *
 * Surface coherency model:
 *   - KWFEX_SURF_CLASS_DDB (1): CreateCompatibleBitmap — safe to defer by
 *     default because Windows apps must go through GDI (GetDIBits/BitBlt/
 *     GetPixel/DeleteObject/GdiFlush) to observe pixels.
 *   - KWFEX_SURF_CLASS_DIBSECTION (2): CreateDIBSection — CPU-mappable
 *     ppvBits; NEVER deferred when `allow_dibsection == 0` (returns
 *     KWFEX_ABQ_SYNC_REQUIRED after flushing any overlapping pending cmds).
 *     Deferred only when explicitly opted in (`allow_dibsection == 1`) for
 *     spec-compliant apps that call GdiFlush().
 *   - KWFEX_SURF_CLASS_UNKNOWN (0): treated conservatively as DIBSECTION.
 *
 * Ordering & hazard contract:
 *   - FIFO KBT1 commands targeting the same `dst` surface (including
 *     KBT1_CMD_SCROLL_SELF) execute in exact FIFO order on live `mem0`
 *     without self-flushing.
 *   - Non-SCROLL_SELF commands whose `src` range overlaps `dst` cannot be
 *     submitted inside a KBT1 batch (`validate_cmd` rejects self-overlap),
 *     so overlapping pending commands are flushed and KWFEX_ABQ_SYNC_REQUIRED
 *     is returned.
 *   - Switching `dst` surface (VA, dims, stride, fmt, clip, or class) flushes
 *     the prior batch first — automatically preventing WAR hazards on any
 *     queued command that read from the new `dst`.
 *   - `kwfex_abq_flush_if_surface(q, va, byte_len)` flushes ONLY if a pending
 *     queued `dst` OR `src` overlaps `[va, va + byte_len)`. Uses an O(1)
 *     bounding-envelope fast path plus exact per-command fallback for gaps.
 *   - On flush error (e.g. -5 COW_RO, -6 CODE_FLAG), the queue is cleared
 *     deterministically BEFORE invoking `flush_cb` so previously queued ops
 *     are never double-executed, and the exact fault code is propagated.
 */
#ifndef KWFEX_AUTOBATCH_QUEUE_H
#define KWFEX_AUTOBATCH_QUEUE_H

#include <stddef.h>
#include <stdint.h>

#include "../kbt1_sprite_batch/kbt1_contract_v1.h"

#ifndef KWFEX_ABQ_CAP
#define KWFEX_ABQ_CAP KBT1_MAX_CMDS /* 1024u */
#endif

/* Coherency classes */
enum kwfex_surf_class {
  KWFEX_SURF_CLASS_UNKNOWN    = 0u,
  KWFEX_SURF_CLASS_DDB        = 1u,
  KWFEX_SURF_CLASS_DIBSECTION = 2u
};

/* Return codes (negative host fault codes such as -5/-6 pass through verbatim) */
#define KWFEX_ABQ_OK             0
#define KWFEX_ABQ_SYNC_REQUIRED  1
#define KWFEX_ABQ_ERR_ARG      (-1)

#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t (*kwfex_abq_flush_fn)(
    void *user_ctx,
    const struct kbt1_batch_req_v1 *req,
    const struct kbt1_cmd_v1 *cmds);

struct kwfex_abq_stats {
  uint64_t queued_total;
  uint64_t flushed_batches;
  uint64_t flushed_cmds;
  uint64_t surface_switch_barriers;
  uint64_t explicit_barriers;
  uint64_t surface_barrier_skips;
  uint64_t full_flushes;
  uint64_t sync_required_dibsection;
  uint64_t sync_required_overlap;
  uint64_t sync_required_unsupported;
  uint64_t flush_errors;
  int32_t  last_error;
};

struct kwfex_abq {
  struct kbt1_cmd_v1 cmds[KWFEX_ABQ_CAP];
  uint32_t count;
  int      allow_dibsection;
  uint32_t pending_surf_class;
  uint64_t pending_dst_va;
  uint64_t pending_dst_bytes;
  uint32_t dst_width;
  uint32_t dst_height;
  uint32_t dst_stride;
  uint32_t dst_fmt;
  int32_t  clip_x0;
  int32_t  clip_y0;
  int32_t  clip_x1;
  int32_t  clip_y1;
  /* O(1) bounding envelope over queued external src spans (with exact fallback). */
  uint64_t src_lo;
  uint64_t src_hi;
  uint32_t src_count;
  uint8_t  src_overflow;
  kwfex_abq_flush_fn flush_cb;
  void *flush_ctx;
  struct kwfex_abq_stats stats;
};

static inline int kwfex_abq_ranges_overlap(
    uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
  if (alen == 0u || blen == 0u) return 0;
  const uint64_t a_end = a + alen;
  const uint64_t b_end = b + blen;
  if (a_end < a || b_end < b) return 1;
  return (a < b_end) && (b < a_end);
}

static inline void kwfex_abq_reset_pending_meta(struct kwfex_abq *q) {
  q->count = 0u;
  q->pending_surf_class = KWFEX_SURF_CLASS_UNKNOWN;
  q->pending_dst_va = 0u;
  q->pending_dst_bytes = 0u;
  q->dst_width = 0u;
  q->dst_height = 0u;
  q->dst_stride = 0u;
  q->dst_fmt = 0u;
  q->clip_x0 = 0;
  q->clip_y0 = 0;
  q->clip_x1 = 0;
  q->clip_y1 = 0;
  q->src_lo = 0u;
  q->src_hi = 0u;
  q->src_count = 0u;
  q->src_overflow = 0u;
}

static inline void kwfex_abq_init(
    struct kwfex_abq *q,
    int allow_dibsection,
    kwfex_abq_flush_fn flush_cb,
    void *flush_ctx) {
  if (!q) return;
  kwfex_abq_reset_pending_meta(q);
  q->allow_dibsection = allow_dibsection ? 1 : 0;
  q->flush_cb = flush_cb;
  q->flush_ctx = flush_ctx;
  q->stats.queued_total = 0u;
  q->stats.flushed_batches = 0u;
  q->stats.flushed_cmds = 0u;
  q->stats.surface_switch_barriers = 0u;
  q->stats.explicit_barriers = 0u;
  q->stats.surface_barrier_skips = 0u;
  q->stats.full_flushes = 0u;
  q->stats.sync_required_dibsection = 0u;
  q->stats.sync_required_overlap = 0u;
  q->stats.sync_required_unsupported = 0u;
  q->stats.flush_errors = 0u;
  q->stats.last_error = 0;
}

/* Returns 1 if cmd reads an external src surface (populates out_va/out_bytes).
 * Sets *out_supported = 0 for unknown ops or unknown KBT1_ROP_* sub-ops. */
static inline int kwfex_abq_cmd_src_info(
    const struct kbt1_cmd_v1 *cmd,
    uint64_t *out_va,
    uint64_t *out_bytes,
    int *out_supported) {
  *out_va = 0u;
  *out_bytes = 0u;
  *out_supported = 1;
  switch (cmd->op) {
    case KBT1_CMD_SOLID_RECT:
    case KBT1_CMD_SCROLL_SELF:
      return 0;
    case KBT1_CMD_ROP_BLT: {
      const uint32_t rop = cmd->flags & 0xffu;
      if (rop == KBT1_ROP_DSTINVERT || rop == KBT1_ROP_PATINVERT) return 0;
      if (rop != KBT1_ROP_SRCINVERT &&
          rop != KBT1_ROP_SRCAND &&
          rop != KBT1_ROP_SRCPAINT) {
        *out_supported = 0;
        return 0;
      }
      break;
    }
    case KBT1_CMD_BLIT_OPAQUE:
    case KBT1_CMD_BLIT_ALPHA_OVER:
    case KBT1_CMD_BLIT_CONST_ALPHA:
    case KBT1_CMD_BLIT_PREMUL_ALPHA:
    case KBT1_CMD_STRETCH_RECT:
    case KBT1_CMD_TRANSPARENT_BLT:
    case KBT1_CMD_BLEND_SRC_ALPHA:
      break;
    default:
      *out_supported = 0;
      return 0;
  }
  *out_va = cmd->src_va;
  *out_bytes = (uint64_t)cmd->src_stride * (uint64_t)cmd->src_atlas_h;
  return 1;
}

static inline void kwfex_abq_track_src(
    struct kwfex_abq *q, uint64_t src_va, uint64_t src_bytes) {
  if (src_bytes == 0u) return;
  const uint64_t s_end = src_va + src_bytes;
  if (s_end < src_va) {
    q->src_overflow = 1u;
  } else if (q->src_count == 0u) {
    q->src_lo = src_va;
    q->src_hi = s_end;
  } else {
    if (src_va < q->src_lo) q->src_lo = src_va;
    if (s_end > q->src_hi) q->src_hi = s_end;
  }
  q->src_count++;
}

static inline int32_t kwfex_abq_flush_internal(struct kwfex_abq *q, int is_explicit) {
  if (!q) return KWFEX_ABQ_ERR_ARG;
  if (is_explicit) q->stats.explicit_barriers++;
  if (q->count == 0u) return KWFEX_ABQ_OK;

  struct kbt1_batch_req_v1 req;
  req.magic = KBT1_MAGIC;
  req.version = KBT1_VERSION;
  req.cmd_count = q->count;
  req.dst_fmt = q->dst_fmt;
  req.cmds_va = 0u; /* Filled by caller if marshaled to guest memory */
  req.dst_dib_va = q->pending_dst_va;
  req.dst_width = q->dst_width;
  req.dst_height = q->dst_height;
  req.dst_stride = q->dst_stride;
  req.flags = 0u;
  req.clip_x0 = q->clip_x0;
  req.clip_y0 = q->clip_y0;
  req.clip_x1 = q->clip_x1;
  req.clip_y1 = q->clip_y1;
  req.out_cmds_done = 0u;
  req.out_pixels_drawn = 0u;
  req.out_reserved = 0u;

  const uint32_t n = q->count;
  /* Clear queue deterministically BEFORE callback so faulted/committed ops
   * are never double-executed on subsequent calls. */
  kwfex_abq_reset_pending_meta(q);

  if (!q->flush_cb) {
    q->stats.flush_errors++;
    q->stats.last_error = KWFEX_ABQ_ERR_ARG;
    return KWFEX_ABQ_ERR_ARG;
  }

  const int32_t rc = q->flush_cb(q->flush_ctx, &req, q->cmds);
  if (rc == 0) {
    q->stats.flushed_batches++;
    q->stats.flushed_cmds += n;
  } else {
    q->stats.flush_errors++;
    q->stats.last_error = rc;
  }
  return rc;
}

/* Explicit GdiFlush / NtGdiFlush / shutdown barrier. */
static inline int32_t kwfex_abq_flush_all(struct kwfex_abq *q) {
  return kwfex_abq_flush_internal(q, 1);
}

/* Precise surface barrier (e.g. GetDIBits / GetPixel / DeleteObject on a bitmap):
 * flushes ONLY if any pending queued `dst` OR `src` overlaps [va, va + byte_len). */
static inline int32_t kwfex_abq_flush_if_surface(
    struct kwfex_abq *q, uint64_t va, uint64_t byte_len) {
  if (!q) return KWFEX_ABQ_ERR_ARG;
  if (q->count == 0u || byte_len == 0u) {
    q->stats.surface_barrier_skips++;
    return KWFEX_ABQ_OK;
  }

  if (kwfex_abq_ranges_overlap(va, byte_len, q->pending_dst_va, q->pending_dst_bytes)) {
    return kwfex_abq_flush_internal(q, 1);
  }
  if (q->src_count == 0u) {
    q->stats.surface_barrier_skips++;
    return KWFEX_ABQ_OK;
  }
  if (!q->src_overflow &&
      !kwfex_abq_ranges_overlap(va, byte_len, q->src_lo, q->src_hi - q->src_lo)) {
    q->stats.surface_barrier_skips++;
    return KWFEX_ABQ_OK;
  }
  for (uint32_t i = 0u; i < q->count; ++i) {
    uint64_t sv = 0u;
    uint64_t sb = 0u;
    int sup = 1;
    if (kwfex_abq_cmd_src_info(&q->cmds[i], &sv, &sb, &sup) &&
        kwfex_abq_ranges_overlap(va, byte_len, sv, sb)) {
      return kwfex_abq_flush_internal(q, 1);
    }
  }
  q->stats.surface_barrier_skips++;
  return KWFEX_ABQ_OK;
}

static inline int32_t kwfex_abq_flush_sync_hazards(
    struct kwfex_abq *q,
    uint64_t dst_va,
    uint64_t dst_bytes,
    int uses_src,
    uint64_t src_va,
    uint64_t src_bytes) {
  int32_t rc = kwfex_abq_flush_if_surface(q, dst_va, dst_bytes);
  if (rc != 0) return rc;
  if (uses_src && src_bytes > 0u) {
    rc = kwfex_abq_flush_if_surface(q, src_va, src_bytes);
    if (rc != 0) return rc;
  }
  return KWFEX_ABQ_OK;
}

/* Enqueues `cmd` targeting `dst_dib_va` (classified as `surf_class`).
 * Returns:
 *   KWFEX_ABQ_OK (0)             queued in FIFO order
 *   KWFEX_ABQ_SYNC_REQUIRED (1)  caller must execute synchronously (overlapping
 *                                pending cmds already flushed safely)
 *   <0                           error / fault code (e.g. -5 COW_RO, -6 CODE_FLAG) */
static inline int32_t kwfex_abq_enqueue(
    struct kwfex_abq *q,
    uint32_t surf_class,
    uint64_t dst_dib_va,
    uint32_t dst_width,
    uint32_t dst_height,
    uint32_t dst_stride,
    uint32_t dst_fmt,
    int32_t clip_x0,
    int32_t clip_y0,
    int32_t clip_x1,
    int32_t clip_y1,
    const struct kbt1_cmd_v1 *cmd) {
  if (!q || !cmd) return KWFEX_ABQ_ERR_ARG;

  const uint64_t dst_bytes = (uint64_t)dst_stride * (uint64_t)dst_height;
  uint64_t src_va = 0u;
  uint64_t src_bytes = 0u;
  int supported = 1;
  const int uses_src = kwfex_abq_cmd_src_info(cmd, &src_va, &src_bytes, &supported);

  /* 1. Safe coherency gate: DIBSECTION/UNKNOWN never deferred unless opted in. */
  if (surf_class != KWFEX_SURF_CLASS_DDB && !q->allow_dibsection) {
    const int32_t rc = kwfex_abq_flush_sync_hazards(
        q, dst_dib_va, dst_bytes, uses_src, src_va, src_bytes);
    if (rc != 0) return rc;
    q->stats.sync_required_dibsection++;
    return KWFEX_ABQ_SYNC_REQUIRED;
  }

  /* 2. Unsupported op / ROP gate. */
  if (!supported) {
    const int32_t rc = kwfex_abq_flush_sync_hazards(
        q, dst_dib_va, dst_bytes, uses_src, src_va, src_bytes);
    if (rc != 0) return rc;
    q->stats.sync_required_unsupported++;
    return KWFEX_ABQ_SYNC_REQUIRED;
  }

  /* 3. Self-overlap gate: KBT1 non-SCROLL_SELF ops reject src overlapping dst. */
  if (uses_src && kwfex_abq_ranges_overlap(src_va, src_bytes, dst_dib_va, dst_bytes)) {
    const int32_t rc = kwfex_abq_flush_sync_hazards(
        q, dst_dib_va, dst_bytes, uses_src, src_va, src_bytes);
    if (rc != 0) return rc;
    q->stats.sync_required_overlap++;
    return KWFEX_ABQ_SYNC_REQUIRED;
  }

  /* 4. Batch compatibility & capacity gate (same dst executes in exact FIFO order). */
  if (q->count > 0u) {
    const int surface_changed =
        (surf_class != q->pending_surf_class) ||
        (dst_dib_va != q->pending_dst_va) ||
        (dst_width != q->dst_width) ||
        (dst_height != q->dst_height) ||
        (dst_stride != q->dst_stride) ||
        (dst_fmt != q->dst_fmt) ||
        (clip_x0 != q->clip_x0) ||
        (clip_y0 != q->clip_y0) ||
        (clip_x1 != q->clip_x1) ||
        (clip_y1 != q->clip_y1);
    if (surface_changed) {
      q->stats.surface_switch_barriers++;
      const int32_t rc = kwfex_abq_flush_internal(q, 0);
      if (rc != 0) return rc;
    } else if (q->count >= KWFEX_ABQ_CAP) {
      q->stats.full_flushes++;
      const int32_t rc = kwfex_abq_flush_internal(q, 0);
      if (rc != 0) return rc;
    }
  }

  if (q->count == 0u) {
    q->pending_surf_class = surf_class;
    q->pending_dst_va = dst_dib_va;
    q->pending_dst_bytes = dst_bytes;
    q->dst_width = dst_width;
    q->dst_height = dst_height;
    q->dst_stride = dst_stride;
    q->dst_fmt = dst_fmt;
    q->clip_x0 = clip_x0;
    q->clip_y0 = clip_y0;
    q->clip_x1 = clip_x1;
    q->clip_y1 = clip_y1;
    q->src_lo = 0u;
    q->src_hi = 0u;
    q->src_count = 0u;
    q->src_overflow = 0u;
  }

  q->cmds[q->count++] = *cmd;
  if (uses_src) kwfex_abq_track_src(q, src_va, src_bytes);
  q->stats.queued_total++;
  return KWFEX_ABQ_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_AUTOBATCH_QUEUE_H */
