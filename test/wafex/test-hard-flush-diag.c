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
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
static uint64_t mapped(void *opaque, uint64_t va, int *valid) {
    (void)opaque;
    *valid = 1;
    return (va >> 12) + 1u;
}
static void test_signal14(void) {
    struct kwfex_syscall_record sc = {
        .nr = 14, .arg2 = 0x3ffc, .arg3 = 8, .return_rip = 0x4000,
        .saved_rsp = 0x8000
    };
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event events[16];
    int overflow;
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x1000);
    kwfex_mm_cursor_sync(&tracker, &cursor);
    uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
    kwfex_mm_set_signal14_targeted(1);
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &sc, 0, 0x5000, 0x9000,
                                          mapped, 0) == 0);
    uint32_t n = kwfex_mm_drain_events_preserve_as(&tracker, &cursor, events, 16, &overflow);
    assert(!overflow && n == 7);
    for (uint32_t i = 0; i < n; ++i)
        assert(events[i].kind == KWFEX_INV_KERNEL_WRITE && events[i].phys_pfn != 0);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen == coarse);
    assert(kwfex_signal14_stats[2] == 1 && kwfex_signal14_stats[3] == 1);
    tracker.exec_pfn_overflowed = 1;
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &sc, 0, 0x5000, 0x9000,
                                          mapped, 0) == 1);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen != coarse);
    assert(kwfex_signal14_stats[4] == 1);
    kwfex_mm_set_signal14_targeted(0);
}
#endif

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
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
    test_signal14();
#endif
    puts("HARD_FLUSH_DIAG_PASS");
    return 0;
}
