// SPDX-License-Identifier: MIT
#include <assert.h>
#include <stdio.h>
#include "mm_invalidation.h"

static struct kwfex_mm_tracker tracker;
static uint64_t unmapped(void *opaque, uint64_t va, int *valid) {
    (void)opaque;
    (void)va;
    *valid = 0;
    return 0;
}

int main(void) {
    kwfex_mm_init(&tracker);
    kwfex_mm_host_reset(&tracker);
    kwfex_mm_on_flush_tlb_all_reason(&tracker, KWFEX_INV_REASON_RANGE_UPGRADE);
    struct kwfex_syscall_record sc = {
        .nr = 14, .arg2 = 0x1000, .arg3 = 8, .return_rip = 0x4000,
        .saved_rsp = 0x8000
    };
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &sc, 0, 0x4000, 0x8000,
                                          unmapped, 0) == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_SCHEMA] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_TOTAL] == 3);
    assert(kwfex_mm_hard_diag[KWFEX_HD_FLUSH_ALL] == 2);
    assert(kwfex_mm_hard_diag[KWFEX_HD_KWRITE] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_HOST_RESET] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_TLB] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_TLB_REASONS + KWFEX_INV_REASON_RANGE_UPGRADE] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_SYSCALL_RETURN] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_SYSCALL_NRS + 14] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_RANGE_FAILURES + 4] == 1);
    puts("HARD_FLUSH_DIAG_PASS");
    return 0;
}
