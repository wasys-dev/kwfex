/* SPDX-License-Identifier: MIT
 * Unit test for portable kwfex_autobatch_queue.h (64-entry KBT1 queue).
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "kwfex_autobatch_queue.h"

struct mock_ctx {
  uint32_t calls;
  uint32_t last_count;
  uint64_t last_dst;
  int32_t  next_rc;
};

static int32_t mock_flush(void *user_ctx, const struct kbt1_batch_req_v1 *req, const struct kbt1_cmd_v1 *cmds) {
  struct mock_ctx *m = (struct mock_ctx *)user_ctx;
  (void)cmds;
  m->calls++;
  m->last_count = req->cmd_count;
  m->last_dst = req->dst_dib_va;
  return m->next_rc;
}

int main(void) {
  struct mock_ctx ctx = { 0u, 0u, 0u, 0 };
  struct kwfex_abq q;
  kwfex_abq_init(&q, mock_flush, &ctx);

  const uint64_t FB_A = 0x10000000ull;
  const uint64_t FB_B = 0x20000000ull;
  const uint64_t ATLAS = 0x30000000ull;

  struct kbt1_cmd_v1 solid = { 0 };
  solid.op = KBT1_CMD_SOLID_RECT;
  solid.width = 16u; solid.height = 16u; solid.color_argb = 0xff112233u;

  /* 1. 64-cmd coalescing -> 0 auto-flushes until 65th cmd! */
  for (uint32_t i = 0u; i < 64u; ++i) {
    assert(kwfex_abq_push(&q, FB_A, 256u, 256u, 1024u, KBT1_FMT_BGRA, 0, 0, 256, 256, &solid) == 0);
  }
  assert(q.count == 64u && ctx.calls == 0u);
  assert(kwfex_abq_push(&q, FB_A, 256u, 256u, 1024u, KBT1_FMT_BGRA, 0, 0, 256, 256, &solid) == 0);
  assert(q.count == 1u && ctx.calls == 1u && ctx.last_count == 64u && q.stats.full_flushes == 1u);

  /* 2. RAW hazard barrier (src overlaps pending FB_A) */
  struct kbt1_cmd_v1 raw_cmd = { 0 };
  raw_cmd.op = KBT1_CMD_TRANSPARENT_BLT;
  raw_cmd.src_va = FB_A + 4096ull;
  raw_cmd.src_stride = 256u; raw_cmd.src_atlas_w = 64u; raw_cmd.src_atlas_h = 64u;
  assert(kwfex_abq_push(&q, FB_A, 256u, 256u, 1024u, KBT1_FMT_BGRA, 0, 0, 256, 256, &raw_cmd) == 0);
  assert(ctx.calls == 2u && q.stats.raw_hazard_barriers == 1u && q.count == 1u);

  /* 3. Disjoint atlas read does NOT trigger RAW hazard */
  struct kbt1_cmd_v1 blit = { 0 };
  blit.op = KBT1_CMD_BLEND_SRC_ALPHA;
  blit.src_va = ATLAS;
  blit.src_stride = 256u; blit.src_atlas_w = 64u; blit.src_atlas_h = 64u;
  assert(kwfex_abq_push(&q, FB_A, 256u, 256u, 1024u, KBT1_FMT_BGRA, 0, 0, 256, 256, &blit) == 0);
  assert(ctx.calls == 2u && q.stats.raw_hazard_barriers == 1u && q.count == 2u);

  /* 4. Surface switch barrier (FB_A -> FB_B) */
  assert(kwfex_abq_push(&q, FB_B, 256u, 256u, 1024u, KBT1_FMT_BGRA, 0, 0, 256, 256, &solid) == 0);
  assert(ctx.calls == 3u && ctx.last_dst == FB_A && ctx.last_count == 2u && q.stats.surface_switch_barriers == 1u);

  /* 5. Explicit barrier flush */
  assert(kwfex_abq_flush(&q, 1) == 0);
  assert(ctx.calls == 4u && ctx.last_dst == FB_B && ctx.last_count == 1u && q.stats.explicit_barriers == 1u && q.count == 0u);

  /* 6. Error propagation clears queue cleanly */
  ctx.next_rc = -5;
  assert(kwfex_abq_push(&q, FB_B, 256u, 256u, 1024u, KBT1_FMT_BGRA, 0, 0, 256, 256, &solid) == 0);
  assert(kwfex_abq_flush(&q, 1) == -5);
  assert(q.count == 0u && q.stats.flush_errors == 1u);

  printf("PASS [AUTOBATCH_QUEUE] cap=64 queued=%llu batches=%llu cmds=%llu raw=%llu surf=%llu explicit=%llu full=%llu err=%llu\n",
         (unsigned long long)q.stats.queued_total,
         (unsigned long long)q.stats.flushed_batches,
         (unsigned long long)q.stats.flushed_cmds,
         (unsigned long long)q.stats.raw_hazard_barriers,
         (unsigned long long)q.stats.surface_switch_barriers,
         (unsigned long long)q.stats.explicit_barriers,
         (unsigned long long)q.stats.full_flushes,
         (unsigned long long)q.stats.flush_errors);
  return 0;
}
