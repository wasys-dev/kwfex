/* SPDX-License-Identifier: MIT
 * Adversarial unit tests for portable kwfex_autobatch_queue.h
 * (DDB-safe default vs opt-in DIBSection, precise dst/src barriers,
 * capacity-full 256-cmd FIFO ordering, WAR hazards, DeleteObject, GdiFlush,
 * and -5/-6 fault propagation with deterministic queue clear).
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kwfex_autobatch_queue.h"

struct mock_ctx {
  uint32_t calls;
  uint32_t last_count;
  uint64_t last_dst;
  int32_t  first_dst_x;
  int32_t  last_dst_x;
  int      fifo_ok;
  int32_t  next_rc;
};

static int32_t mock_flush(
    void *user_ctx,
    const struct kbt1_batch_req_v1 *req,
    const struct kbt1_cmd_v1 *cmds) {
  struct mock_ctx *m = (struct mock_ctx *)user_ctx;
  m->calls++;
  m->last_count = req->cmd_count;
  m->last_dst = req->dst_dib_va;
  m->fifo_ok = 1;
  if (req->cmd_count > 0u) {
    m->first_dst_x = cmds[0].dst_x;
    m->last_dst_x = cmds[req->cmd_count - 1u].dst_x;
    for (uint32_t i = 1u; i < req->cmd_count; ++i) {
      if (cmds[i].dst_x < cmds[i - 1u].dst_x) m->fifo_ok = 0;
    }
  }
  return m->next_rc;
}

static struct kbt1_cmd_v1 make_solid(int32_t seq) {
  struct kbt1_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = KBT1_CMD_SOLID_RECT;
  c.dst_x = seq;
  c.width = 16u;
  c.height = 16u;
  c.color_argb = 0xff112233u;
  return c;
}

static struct kbt1_cmd_v1 make_blit(uint32_t op, uint64_t src_va, uint32_t stride, uint32_t h, int32_t seq) {
  struct kbt1_cmd_v1 c;
  memset(&c, 0, sizeof(c));
  c.op = op;
  c.dst_x = seq;
  c.width = 16u;
  c.height = 16u;
  c.src_va = src_va;
  c.src_stride = stride;
  c.src_atlas_w = stride / 4u;
  c.src_atlas_h = h;
  return c;
}

struct dump_ctx {
  const char *path;
  uint32_t dumped;
};

static int32_t dump_flush(
    void *user_ctx,
    const struct kbt1_batch_req_v1 *req,
    const struct kbt1_cmd_v1 *cmds) {
  struct dump_ctx *d = (struct dump_ctx *)user_ctx;
  FILE *fp = fopen(d->path, "wb");
  assert(fp != NULL);
  assert(fwrite(req, sizeof(*req), 1u, fp) == 1u);
  assert(fwrite(cmds, sizeof(*cmds), req->cmd_count, fp) == req->cmd_count);
  assert(fclose(fp) == 0);
  d->dumped = req->cmd_count;
  return 0;
}

int main(int argc, char **argv) {
  const uint64_t DDB_A   = 0x10000000ull; /* 256 KiB: [0x10000000, 0x10040000) */
  const uint64_t DDB_B   = 0x20000000ull;
  const uint64_t DIB_SEC = 0x30000000ull;
  const uint64_t ATLAS_1 = 0x40000000ull; /* 16 KiB:  [0x40000000, 0x40004000) */
  const uint64_t GAP_VA  = 0x40010000ull; /* Disjoint gap between ATLAS_1 and ATLAS_2 */
  const uint64_t ATLAS_2 = 0x40020000ull; /* 16 KiB:  [0x40020000, 0x40024000) */
  const uint32_t W = 256u, H = 256u, STRIDE = 1024u;

  struct mock_ctx ctx;
  struct kwfex_abq q;

  /* 1. Safe mode (allow_dibsection=0): DIBSECTION & UNKNOWN refused; disjoint DDB stays queued. */
  memset(&ctx, 0, sizeof(ctx));
  kwfex_abq_init(&q, 0, mock_flush, &ctx);
  struct kbt1_cmd_v1 c0 = make_solid(1);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_OK);
  assert(q.count == 1u && ctx.calls == 0u);

  /* Disjoint DIBSECTION -> SYNC_REQUIRED, DDB_A NOT spuriously flushed. */
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DIBSECTION, DIB_SEC, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_SYNC_REQUIRED);
  assert(q.count == 1u && ctx.calls == 0u && q.stats.sync_required_dibsection == 1u);

  /* UNKNOWN class -> treated conservatively as DIBSECTION (refused). */
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_UNKNOWN, DIB_SEC, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_SYNC_REQUIRED);
  assert(q.count == 1u && ctx.calls == 0u && q.stats.sync_required_dibsection == 2u);

  /* DIBSECTION whose dst overlaps pending DDB_A -> flushes DDB_A first! */
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DIBSECTION, DDB_A + 4096ull, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_SYNC_REQUIRED);
  assert(q.count == 0u && ctx.calls == 1u && ctx.last_dst == DDB_A && ctx.last_count == 1u);

  /* Re-queue DDB_A, then DIBSECTION reading src from DDB_A -> flushes DDB_A before sync read! */
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_OK);
  struct kbt1_cmd_v1 read_ddb_a = make_blit(KBT1_CMD_BLIT_OPAQUE, DDB_A + 8192ull, 256u, 64u, 2);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DIBSECTION, DIB_SEC, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &read_ddb_a) == KWFEX_ABQ_SYNC_REQUIRED);
  assert(q.count == 0u && ctx.calls == 2u && ctx.last_dst == DDB_A);

  /* 2. Opt-in mode (allow_dibsection=1): DIBSECTION deferred cleanly & switches from DDB_A. */
  memset(&ctx, 0, sizeof(ctx));
  kwfex_abq_init(&q, 1, mock_flush, &ctx);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_OK);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DIBSECTION, DIB_SEC, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_OK);
  assert(ctx.calls == 1u && ctx.last_dst == DDB_A && q.count == 1u && q.pending_dst_va == DIB_SEC);
  assert(kwfex_abq_flush_all(&q) == KWFEX_ABQ_OK);
  assert(ctx.calls == 2u && ctx.last_dst == DIB_SEC && q.count == 0u);

  /* 3. Precise flush_if_surface(): disjoint, envelope-gap, partial dst, partial src, DeleteObject. */
  memset(&ctx, 0, sizeof(ctx));
  kwfex_abq_init(&q, 0, mock_flush, &ctx);
  struct kbt1_cmd_v1 b1 = make_blit(KBT1_CMD_TRANSPARENT_BLT, ATLAS_1, 256u, 64u, 10);
  struct kbt1_cmd_v1 b2 = make_blit(KBT1_CMD_BLEND_SRC_ALPHA, ATLAS_2, 256u, 64u, 20);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &b1) == KWFEX_ABQ_OK);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &b2) == KWFEX_ABQ_OK);
  assert(q.count == 2u && ctx.calls == 0u);

  /* Disjoint & zero-len & inside [src_lo, src_hi) gap -> ZERO spurious flushes! */
  assert(kwfex_abq_flush_if_surface(&q, DDB_B, 256u * 1024u) == KWFEX_ABQ_OK && ctx.calls == 0u);
  assert(kwfex_abq_flush_if_surface(&q, DDB_A, 0u) == KWFEX_ABQ_OK && ctx.calls == 0u);
  assert(kwfex_abq_flush_if_surface(&q, GAP_VA, 16384u) == KWFEX_ABQ_OK && ctx.calls == 0u);

  /* Partial overlap with pending src ATLAS_2 (simulated DeleteObject) -> exact FIFO flush! */
  assert(kwfex_abq_flush_if_surface(&q, ATLAS_2 + 16384u - 16u, 64u) == KWFEX_ABQ_OK);
  assert(ctx.calls == 1u && ctx.last_dst == DDB_A && ctx.last_count == 2u && ctx.first_dst_x == 10 && ctx.last_dst_x == 20 && q.count == 0u);

  /* Partial/sub-rect overlap with pending dst DDB_A -> exact FIFO flush! */
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &b1) == KWFEX_ABQ_OK);
  assert(kwfex_abq_flush_if_surface(&q, DDB_A + 256u * 1024u - 16u, 16u) == KWFEX_ABQ_OK);
  assert(ctx.calls == 2u && ctx.last_count == 1u && q.count == 0u);

  /* 4. Same-dst FIFO ordering incl. SCROLL_SELF (no self-flush); non-SCROLL_SELF self-overlap rejected. */
  memset(&ctx, 0, sizeof(ctx));
  kwfex_abq_init(&q, 0, mock_flush, &ctx);
  struct kbt1_cmd_v1 sc = { 0 };
  sc.op = KBT1_CMD_SCROLL_SELF; sc.dst_x = 1; sc.width = 64u; sc.height = 64u;
  struct kbt1_cmd_v1 dstinv = { 0 };
  dstinv.op = KBT1_CMD_ROP_BLT; dstinv.flags = KBT1_ROP_DSTINVERT; dstinv.src_va = DDB_A; /* ignored! */
  dstinv.src_stride = 256u; dstinv.src_atlas_h = 64u; dstinv.dst_x = 2;
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &sc) == KWFEX_ABQ_OK);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &dstinv) == KWFEX_ABQ_OK);
  assert(q.count == 2u && ctx.calls == 0u);

  /* Non-SCROLL_SELF self-overlap -> flush pending & SYNC_REQUIRED. */
  struct kbt1_cmd_v1 self_blit = make_blit(KBT1_CMD_BLIT_OPAQUE, DDB_A + 4096ull, 256u, 64u, 3);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &self_blit) == KWFEX_ABQ_SYNC_REQUIRED);
  assert(ctx.calls == 1u && ctx.last_count == 2u && ctx.fifo_ok && q.stats.sync_required_overlap == 1u && q.count == 0u);

  /* 5. Unsupported op & unknown KBT1_ROP_* -> flush overlapping & SYNC_REQUIRED. */
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_OK);
  struct kbt1_cmd_v1 bad_op = { 0 }; bad_op.op = 99u;
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &bad_op) == KWFEX_ABQ_SYNC_REQUIRED);
  assert(ctx.calls == 2u && q.stats.sync_required_unsupported == 1u && q.count == 0u);

  struct kbt1_cmd_v1 bad_rop = { 0 }; bad_rop.op = KBT1_CMD_ROP_BLT; bad_rop.flags = 0x7fu;
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &bad_rop) == KWFEX_ABQ_SYNC_REQUIRED);
  assert(q.stats.sync_required_unsupported == 2u);

  /* 6. Capacity-full (KWFEX_ABQ_CAP cmds): 0 auto-flushes until cap+1; exact FIFO sequence verified. */
  memset(&ctx, 0, sizeof(ctx));
  kwfex_abq_init(&q, 0, mock_flush, &ctx);
  for (uint32_t i = 0u; i < KWFEX_ABQ_CAP; ++i) {
    struct kbt1_cmd_v1 ci = make_solid((int32_t)i);
    assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &ci) == KWFEX_ABQ_OK);
  }
  assert(q.count == KWFEX_ABQ_CAP && ctx.calls == 0u);
  struct kbt1_cmd_v1 c_extra = make_solid((int32_t)KWFEX_ABQ_CAP);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c_extra) == KWFEX_ABQ_OK);
  assert(ctx.calls == 1u && ctx.last_count == KWFEX_ABQ_CAP && ctx.fifo_ok && ctx.first_dst_x == 0 && ctx.last_dst_x == (int32_t)(KWFEX_ABQ_CAP - 1u));
  assert(q.count == 1u && q.stats.full_flushes == 1u);

  /* 7. WAR hazard on surface switch (A reads B, then write to B -> flushes A first). */
  assert(kwfex_abq_flush_all(&q) == KWFEX_ABQ_OK);
  memset(&ctx, 0, sizeof(ctx));
  kwfex_abq_init(&q, 0, mock_flush, &ctx);
  struct kbt1_cmd_v1 a_reads_b = make_blit(KBT1_CMD_BLIT_OPAQUE, DDB_B, 1024u, 256u, 5);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &a_reads_b) == KWFEX_ABQ_OK);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_B, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_OK);
  assert(ctx.calls == 1u && ctx.last_dst == DDB_A && q.stats.surface_switch_barriers == 1u && q.count == 1u);

  /* 8. Empty GdiFlush is a no-op; -5 (COW_RO) and -6 (CODE_FLAG) propagate verbatim & clear queue. */
  assert(kwfex_abq_flush_all(&q) == KWFEX_ABQ_OK);
  assert(ctx.calls == 2u);
  assert(kwfex_abq_flush_all(&q) == KWFEX_ABQ_OK);
  assert(ctx.calls == 2u); /* no-op */

  ctx.next_rc = -5;
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_OK);
  assert(kwfex_abq_flush_if_surface(&q, DDB_A, 4096u) == -5);
  assert(q.count == 0u && q.stats.flush_errors == 1u && q.stats.last_error == -5);
  /* Subsequent flush must NOT double-execute the failed op! */
  ctx.next_rc = 0;
  assert(kwfex_abq_flush_all(&q) == KWFEX_ABQ_OK && ctx.calls == 3u);

  ctx.next_rc = -6;
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_OK);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_B, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == -6);
  assert(q.count == 0u && q.stats.flush_errors == 2u && q.stats.last_error == -6);

  /* 9. Wraparound address safety: ranges_overlap catches overflow and enqueue refuses wraparound src. */
  assert(kwfex_abq_ranges_overlap(UINT64_MAX - 10ull, 64ull, 100ull, 16ull) == 1);
  memset(&ctx, 0, sizeof(ctx));
  kwfex_abq_init(&q, 0, mock_flush, &ctx);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &c0) == KWFEX_ABQ_OK);
  struct kbt1_cmd_v1 wrap_src = make_blit(KBT1_CMD_BLIT_OPAQUE, UINT64_MAX - 15ull, 16u, 1u, 7);
  assert(kwfex_abq_enqueue(&q, KWFEX_SURF_CLASS_DDB, DDB_A, W, H, STRIDE, KBT1_FMT_BGRA, 0, 0, 256, 256, &wrap_src) == KWFEX_ABQ_SYNC_REQUIRED);
  assert(ctx.calls == 1u && q.count == 0u && q.stats.sync_required_overlap == 1u);

  /* 10. Optional end-to-end wire payload dump for direct execution by KBT1_MEM1 in CI. */
  if (argc >= 2) {
    struct dump_ctx dctx = { argv[1], 0u };
    struct kwfex_abq dq;
    kwfex_abq_init(&dq, 0, dump_flush, &dctx);
    const uint64_t KB_DIB_VA  = 0x8032000000ull;
    const uint64_t KB_SURF_VA = 0x8034000000ull;
    struct kbt1_cmd_v1 fill = { 0 };
    fill.op = KBT1_CMD_SOLID_RECT;
    fill.dst_x = 16; fill.dst_y = 20; fill.width = 48u; fill.height = 32u;
    fill.color_argb = 0xff336699u;
    struct kbt1_cmd_v1 spr = { 0 };
    spr.op = KBT1_CMD_BLIT_OPAQUE;
    spr.dst_x = 24; spr.dst_y = 24; spr.width = 16u; spr.height = 16u;
    spr.src_fmt = KBT1_FMT_BGRA; spr.src_va = KB_SURF_VA;
    spr.src_stride = 64u; spr.src_atlas_w = 16u; spr.src_atlas_h = 16u;
    assert(kwfex_abq_enqueue(&dq, KWFEX_SURF_CLASS_DDB, KB_DIB_VA, 512u, 256u, 2048u, KBT1_FMT_BGRA, 0, 0, 512, 256, &fill) == KWFEX_ABQ_OK);
    assert(kwfex_abq_enqueue(&dq, KWFEX_SURF_CLASS_DDB, KB_DIB_VA, 512u, 256u, 2048u, KBT1_FMT_BGRA, 0, 0, 512, 256, &spr) == KWFEX_ABQ_OK);
    assert(kwfex_abq_flush_all(&dq) == KWFEX_ABQ_OK && dctx.dumped == 2u);
  }

  printf("PASS [AUTOBATCH_QUEUE] cap=%u dibsec_safe=ok dibsec_optin=ok dst_src_barrier=ok gap_skip=ok fifo256=ok war=ok faults=-5,-6\n",
         (unsigned)KWFEX_ABQ_CAP);
  return 0;
}
