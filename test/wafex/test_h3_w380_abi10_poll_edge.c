// SPDX-License-Identifier: MIT
// H3 W380 regression test for kwfex_abi10_poll edge cases:
//   1. Fast-path ASID mismatch when cursor.last_seq == tracker.code_gen must
//      report overflowed=1 and resync cursor.last_as_id.
//   2. max_events == 0 must still detect ASID mismatch, ahead cursor seq, and
//      ring overflow (> KWFEX_INV_RING_CAP), while preserving in-range pending
//      events for a subsequent non-zero poll.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "abi10_mm_glue.h"

void WafexFlushExternalMemoryTlb(void) {}

int main(void) {
    struct kwfex_mm_tracker t;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x1000ULL);
    assert(t.active_as_id != 0ULL);

    struct kwfex_abi10_event ev[1];
    uint32_t cnt = 99u;
    int ovf = 0;
    uint64_t as_id = 0ULL, cg = 0ULL;

    /* 1. Fast path with matching seq but mismatched ASID -> must report overflow. */
    struct kwfex_abi10_cursor cur = { t.code_gen, t.active_as_id + 99ULL };
    uint32_t rc = kwfex_abi10_poll(&t, &cur, ev, 1u, &cnt, &ovf, &as_id, &cg);
    assert(rc == 0u && cnt == 0u && ovf == 1);
    assert(cur.last_as_id == t.active_as_id && cur.last_seq == t.code_gen);

    /* 2a. max_events == 0 with mismatched ASID -> overflow + resync. */
    cur.last_as_id = t.active_as_id + 7ULL;
    cur.last_seq = t.code_gen;
    cnt = 99u; ovf = 0;
    rc = kwfex_abi10_poll(&t, &cur, ev, 0u, &cnt, &ovf, &as_id, &cg);
    assert(rc == 0u && cnt == 0u && ovf == 1);
    assert(cur.last_as_id == t.active_as_id && cur.last_seq == t.code_gen);

    /* 2b. max_events == 0 with cursor ahead of tracker.code_gen -> overflow + resync. */
    cur.last_as_id = t.active_as_id;
    cur.last_seq = t.code_gen + 5ULL;
    cnt = 99u; ovf = 0;
    rc = kwfex_abi10_poll(&t, &cur, ev, 0u, &cnt, &ovf, &as_id, &cg);
    assert(rc == 0u && cnt == 0u && ovf == 1);
    assert(cur.last_seq == t.code_gen && cur.last_as_id == t.active_as_id);

    /* 2c. max_events == 0 with 1 in-range pending event -> no overflow, event retained. */
    kwfex_mm_on_flush_tlb_all(&t);
    cnt = 99u; ovf = 1;
    rc = kwfex_abi10_poll(&t, &cur, ev, 0u, &cnt, &ovf, &as_id, &cg);
    assert(rc == 0u && cnt == 0u && ovf == 0);
    assert(cur.last_seq + 1ULL == t.code_gen);
    rc = kwfex_abi10_poll(&t, &cur, ev, 1u, &cnt, &ovf, &as_id, &cg);
    assert(rc == 1u && cnt == 1u && ovf == 0);
    assert(cur.last_seq == t.code_gen);

    /* 2d. max_events == 0 with > KWFEX_INV_RING_CAP pending events -> overflow + resync. */
    for (uint32_t i = 0u; i <= KWFEX_INV_RING_CAP + 4u; ++i) {
        kwfex_mm_on_flush_tlb_all(&t);
    }
    cnt = 99u; ovf = 0;
    rc = kwfex_abi10_poll(&t, &cur, ev, 0u, &cnt, &ovf, &as_id, &cg);
    assert(rc == 0u && cnt == 0u && ovf == 1);
    assert(cur.last_seq == t.code_gen && cur.last_as_id == t.active_as_id);

    printf("H3_W380_ABI10_POLL_EDGE_PASS\n");
    return 0;
}
