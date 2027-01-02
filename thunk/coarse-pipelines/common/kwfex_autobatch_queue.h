/* SPDX-License-Identifier: MIT
 *
 * Portable freestanding C11/C++20 64-entry KBT1 auto-batch command queue for
 * transparent `win32u.so` / `dibdrv` batching of unmodified Windows PEs.
 *
 * Zero external dependencies, zero heap allocations. Tracks:
 *   - Destination surface coherence (flushes on dst_dib_va / dims / fmt / clip switch)
 *   - Read-after-write (RAW) surface hazards (flushes if src overlaps pending dst)
 *   - Capacity overflow (auto-flushes at KWFEX_ABQ_CAP = 64 commands)
 *   - Explicit barrier flushes & error propagation (clears queue safely on error)
 */
#ifndef KWFEX_AUTOBATCH_QUEUE_H
#define KWFEX_AUTOBATCH_QUEUE_H

#include <stddef.h>
#include <stdint.h>

#include "../kbt1_sprite_batch/kbt1_contract_v1.h"

#define KWFEX_ABQ_CAP 64u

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
  uint64_t raw_hazard_barriers;
  uint64_t surface_switch_barriers;
  uint64_t explicit_barriers;
  uint64_t full_flushes;
  uint64_t flush_errors;
};

struct kwfex_abq {
  struct kbt1_cmd_v1 cmds[KWFEX_ABQ_CAP];
  uint32_t count;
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
  kwfex_abq_flush_fn flush_fn;
  void *user_ctx;
  struct kwfex_abq_stats stats;
};

static inline int kwfex_abq_ranges_overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
  if (alen == 0u || blen == 0u) return 0;
  const uint64_t a_end = a + alen;
  const uint64_t b_end = b + blen;
  if (a_end < a || b_end < b) return 1;
  return (a < b_end) && (b < a_end);
}

static inline void kwfex_abq_init(
    struct kwfex_abq *q, kwfex_abq_flush_fn flush_fn, void *user_ctx) {
  q->count = 0u;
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
  q->flush_fn = flush_fn;
  q->user_ctx = user_ctx;
  q->stats.queued_total = 0u;
  q->stats.flushed_batches = 0u;
  q->stats.flushed_cmds = 0u;
  q->stats.raw_hazard_barriers = 0u;
  q->stats.surface_switch_barriers = 0u;
  q->stats.explicit_barriers = 0u;
  q->stats.full_flushes = 0u;
  q->stats.flush_errors = 0u;
}

static inline int32_t kwfex_abq_flush(struct kwfex_abq *q, int is_explicit) {
  if (is_explicit) q->stats.explicit_barriers++;
  if (q->count == 0u) return 0;
  if (!q->flush_fn) {
    q->count = 0u;
    q->stats.flush_errors++;
    return -1;
  }

  struct kbt1_batch_req_v1 req;
  req.magic = KBT1_MAGIC;
  req.version = KBT1_VERSION;
  req.cmd_count = q->count;
  req.dst_fmt = q->dst_fmt;
  req.cmds_va = 0u; /* Filled by host/caller if marshaled to guest memory */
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
  q->count = 0u;
  const int32_t rc = q->flush_fn(q->user_ctx, &req, q->cmds);
  if (rc == 0) {
    q->stats.flushed_batches++;
    q->stats.flushed_cmds += n;
  } else {
    q->stats.flush_errors++;
  }
  return rc;
}

static inline int32_t kwfex_abq_push(
    struct kwfex_abq *q,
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
  if (!q || !cmd) return -1;
  const uint64_t dst_bytes = (uint64_t)dst_stride * (uint64_t)dst_height;

  if (q->count > 0u) {
    const int surface_changed =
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
      const int32_t rc = kwfex_abq_flush(q, 0);
      if (rc != 0) return rc;
    } else if (cmd->op != KBT1_CMD_SOLID_RECT && cmd->op != KBT1_CMD_SCROLL_SELF) {
      const uint64_t src_bytes = (uint64_t)cmd->src_stride * (uint64_t)cmd->src_atlas_h;
      if (kwfex_abq_ranges_overlap(cmd->src_va, src_bytes, q->pending_dst_va, q->pending_dst_bytes)) {
        q->stats.raw_hazard_barriers++;
        const int32_t rc = kwfex_abq_flush(q, 0);
        if (rc != 0) return rc;
      }
    }
    if (q->count >= KWFEX_ABQ_CAP) {
      q->stats.full_flushes++;
      const int32_t rc = kwfex_abq_flush(q, 0);
      if (rc != 0) return rc;
    }
  }

  if (q->count == 0u) {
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
  }

  q->cmds[q->count++] = *cmd;
  q->stats.queued_total++;
  return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_AUTOBATCH_QUEUE_H */
