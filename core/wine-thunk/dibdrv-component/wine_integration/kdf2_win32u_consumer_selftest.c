/* SPDX-License-Identifier: MIT */
/*
 * Pure-MIT selftest for `kdf2_win32u_consumer.{h,c}` (compiled -Wall -Wextra -Werror).
 */
#include "kdf2_win32u_consumer.h"
#include "dibdrv_kdf2_contract.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct mock_ctx {
  uint32_t last_op;
  uint32_t last_cmd_op;
  uint32_t count;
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
  assert(cmd_count == 1u && h->cmd_count == 1u);
  m->last_op = kwxc_op;
  m->last_cmd_op = c->op;
  m->count++;
  return m->next_rc;
}

int main(void) {
  mock_ctx m;
  memset(&m, 0, sizeof(m));
  kwfex_kdf2_consumer_stats_v1 st;

  /* 1. Default-OFF zero-cost bypass (never calls submit_fn). */
  kwfex_kdf2_w32_init(mock_submit, &m);
  kwfex_kdf2_w32_set_enabled(0);
  kwfex_kdf2_w32_reset_stats();
  assert(kwfex_kdf2_w32_try_lineto(0x10000u, 64, 64, 256, 0, 0, 10, 10, 0xffu) == 1);
  assert(kwfex_kdf2_w32_try_rectangle(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_ellipse(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_roundrect(0x10000u, 64, 64, 256, 1, 1, 10, 10, 4, 4, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_polygon(0x10000u, 64, 64, 256, 0x20000u, 5, 2, 0xffu, 0x22u) == 1);
  assert(kwfex_kdf2_w32_try_gradient_rect(0x10000u, 64, 64, 256, 0x20000u, 40, 2, 1, 0) == 1);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.calls == 0u && st.submitted == 0u && st.fallbacks == 0u && m.count == 0u);
  printf("KDF2_W32_CONSUMER_BYPASS_OK calls=%llu fallbacks=%llu\n",
         (unsigned long long)st.calls, (unsigned long long)st.fallbacks);

  /* 2. Enabled dispatch routes all 6 ops to KWXC op=15. */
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
  /* 3. Fault propagation (CODE_FLAG -6). */
  m.next_rc = -6;
  assert(kwfex_kdf2_w32_try_rectangle(0x10000u, 64, 64, 256, 1, 1, 10, 10, 0xffu, 0x22u) == -6);
  kwfex_kdf2_w32_get_stats(&st);
  assert(st.submitted == 6u && st.faults == 1u && m.count == 7u);
  printf("KDF2_W32_CONSUMER_DISPATCH_OK submitted=%llu faults=%llu\n",
         (unsigned long long)st.submitted, (unsigned long long)st.faults);
  return 0;
}
