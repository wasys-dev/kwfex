// SPDX-License-Identifier: MIT
#include <assert.h>
#include <stdio.h>
#include "mm_invalidation.h"

static struct kwfex_mm_tracker tracker;

static void mark(uint64_t nr) {
    kwfex_mm_mark_syscall_x86(&tracker, nr, 0, 0, 0, 0, 0, 0x400010, 0x7fff0000);
}

int main(void) {
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x1000);
    for (uint64_t nr = 9; nr <= 11; ++nr) {
        mark(nr);
        assert(!kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
        kwfex_mm_set_mapping_rebind(1);
        assert(kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
        kwfex_mm_set_mapping_rebind(0);
    }
    kwfex_mm_set_mapping_rebind(1);
    mark(12);
    assert(!kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
    mark(10);
    tracker.pgd_multithreaded = 1;
    assert(!kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
    tracker.pgd_multithreaded = 0;
    tracker.pgd_has_unsafe_pending_write = 1;
    assert(!kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
    tracker.pgd_has_unsafe_pending_write = 0;
    tracker.mt_pending_write_pfn_count = 1;
    assert(!kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
    tracker.mt_pending_write_pfn_count = 0;
    tracker.exec_pfn_overflowed = 1;
    assert(!kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
    tracker.exec_pfn_overflowed = 0;
    tracker.pending_entry_saw_exec = 1;
    assert(!kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
    tracker.pending_entry_saw_exec = 0;
    assert(kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event event;
    kwfex_mm_cursor_sync(&tracker, &cursor);
    uint64_t coarse = tracker.coarse_code_gen;
    kwfex_mm_on_unbind_all_mappings(&tracker);
    int overflow = 0;
    assert(kwfex_mm_drain_events_preserve_as(&tracker, &cursor, &event, 1, &overflow) == 1);
    assert(!overflow && event.kind == KWFEX_INV_UNBIND_ALL_MAPPINGS);
    assert(tracker.coarse_code_gen == coarse);
    kwfex_mm_set_mapping_rebind(0);
    puts("MAPPING_REBIND_GUARDS_PASS");
    return 0;
}
