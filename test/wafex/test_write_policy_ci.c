// SPDX-License-Identifier: MIT
// Directed tests of the real syscall-return invalidation tracker.
// The VA resolver deliberately aliases two distinct virtual ranges to the same
// PFNs, so checking virtual addresses alone cannot pass the overlap cases.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "mm_invalidation.h"

#define PGD   0x100000ULL
#define RIP   0x401010ULL
#define RSP   0x70000000ULL
#define BASE  0x10000000ULL
#define ALIAS 0x20000000ULL
#define PAGE  4096ULL
#define PFN0  0x501ULL
#define PFN1  0x502ULL

static struct kwfex_mm_tracker tracker;
static struct {
    uint64_t seen[8];
    unsigned count;
} mapping;

static uint64_t resolve(void *opaque, uint64_t va, int *valid) {
    (void)opaque;
    assert((va & (PAGE - 1ULL)) == 0);
    if (mapping.count < sizeof(mapping.seen) / sizeof(mapping.seen[0]))
        mapping.seen[mapping.count] = va;
    ++mapping.count;
    *valid = 1;
    if (va == BASE || va == ALIAS) return PFN0;
    if (va == BASE + PAGE || va == ALIAS + PAGE) return PFN1;
    *valid = 0;
    return 0;
}

static void reset(uint32_t policy) {
    kwfex_mm_set_write_policy(policy);
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, PGD);
    memset(&mapping, 0, sizeof(mapping));
}

static void exec_page(uint64_t va, uint64_t pfn) {
    int flush = -1;
    assert(kwfex_mm_record_exec(&tracker, va, pfn, 0, &flush) == 0);
    assert(flush == 0 && kwfex_mm_is_exec_pfn(&tracker, pfn));
}

// Assert the entire event stream, not just the return value. Kind 8 must
// preserve the coarse epoch while revoking old bindings; kind 5 must advance it.
static void invoke(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                   int64_t ret, int redirect, int entry_saw_exec, int kind) {
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event events[4];
    kwfex_mm_cursor_sync(&tracker, &cursor);
    const uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
    memset(&mapping, 0, sizeof(mapping));
    kwfex_mm_mark_syscall_x86(&tracker, nr, a0, a1, a2, 0, 0, RIP, RSP);
    if (entry_saw_exec) tracker.pending_entry_saw_exec = 1u;
    const struct kwfex_syscall_record call = tracker.pending_syscall;
    const int result = kwfex_mm_on_syscall_return_x86(
        &tracker, &call, ret, RIP + (redirect ? 1ULL : 0ULL), RSP, resolve, NULL);
    int overflow = -1;
    const uint32_t n = kwfex_mm_drain_events(&tracker, &cursor, events, 4u, &overflow);
    assert(overflow == 0);
    assert(result == (kind != KWFEX_INV_NONE));
    assert(n == (kind == KWFEX_INV_NONE ? 0u : 1u));
    if (n) {
        assert(events[0].kind == (uint32_t)kind);
        assert(events[0].va_start == 0 && events[0].va_end == UINT64_MAX);
        assert(events[0].phys_pfn == 0);
    }
    if (kind == KWFEX_INV_KERNEL_WRITE)
        assert(kwfex_mm_epoch(&tracker).coarse_code_gen > coarse);
    else
        assert(kwfex_mm_epoch(&tracker).coarse_code_gen == coarse);
}

static void bounded_call(uint64_t nr, uint64_t cmd, uint64_t ptr, int kind) {
    // Even a failed syscall may have partially written its output.
    if (nr == 99)
        invoke(nr, ptr, 0, 0, -14, 0, 0, kind);
    else if (nr == 35)
        invoke(nr, 0, ptr, 0, -14, 0, 0, kind);
    else
        invoke(nr, 0, cmd, ptr, -14, 0, 0, kind);
}

static void test_bounded_ranges(void) {
    static const struct {
        uint64_t nr, cmd, len;
    } cases[] = {
        {99, 0, 112},       // sysinfo, x86-64 LP64 including padding
        {35, 0, 16},        // nanosleep remainder timespec
        {16, 0x5401, 64},  // TCGETS
        {16, 0x5413, 8},   // TIOCGWINSZ
        {16, 0x540f, 4},   // TIOCGPGRP
        {16, 0x541b, 4},   // FIONREAD
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        reset(1u);
        // The second output page aliases executable physical memory at ALIAS.
        exec_page(ALIAS + PAGE, PFN1);
        const uint64_t end = BASE + PAGE;
        bounded_call(cases[i].nr, cases[i].cmd, end - cases[i].len, KWFEX_INV_NONE);
        assert(mapping.count == 1u && mapping.seen[0] == BASE);
        assert(kwfex_mm_is_exec_pfn(&tracker, PFN1));
        bounded_call(cases[i].nr, cases[i].cmd, end - cases[i].len + 1u,
                     KWFEX_INV_KERNEL_WRITE);
        assert(mapping.count == 2u && mapping.seen[0] == BASE &&
               mapping.seen[1] == BASE + PAGE);
        assert(!kwfex_mm_is_exec_pfn(&tracker, PFN1));
    }

    reset(1u);
    invoke(99, UINT64_MAX - 50u, 0, 0, -14, 0, 0, KWFEX_INV_KERNEL_WRITE);
    assert(mapping.count == 0);
    invoke(99, 0, 0, 0, -14, 0, 0, KWFEX_INV_KERNEL_WRITE);
    assert(mapping.count == 1u);
    invoke(35, 0, 0, 0, 0, 0, 0, KWFEX_INV_NONE);
    assert(mapping.count == 0);
    // Setters with no user output do not dereference their arguments.
    invoke(16, 0, 0x5450, 0, 0, 0, 0, KWFEX_INV_NONE);
    assert(mapping.count == 0);
    invoke(16, 0, 0x5451, 0, 0, 0, 0, KWFEX_INV_NONE);
    assert(mapping.count == 0);
    invoke(16, 0, 0x5414, 0, 0, 0, 0, KWFEX_INV_NONE);
    assert(mapping.count == 0);
}

static void test_unknown_ioctl(void) {
    reset(3u);
    exec_page(ALIAS, PFN0);
    exec_page(ALIAS + PAGE, PFN1);
    assert(kwfex_mm_record_write(&tracker, BASE, 0x600u) == 0);
    // Fill both PFN tables to their usable threshold without overflow.
    const uint64_t exec_limit = (KWFEX_EXEC_PFN_CAP * 3u) / 4u;
    const uint64_t write_limit = (KWFEX_WRITE_PFN_CAP * 3u) / 4u;
    for (uint64_t i = 2; i < exec_limit; ++i) {
        int flush = 0;
        assert(kwfex_mm_record_exec(&tracker, 0x50000000ULL + i * PAGE,
                                   0x1000ULL + i, 0, &flush) == 0);
    }
    for (uint64_t i = 1; i < write_limit; ++i)
        assert(kwfex_mm_record_write(&tracker, BASE, 0x100000ULL + i) == 0);
    assert(tracker.exec_pfn_count == exec_limit && !tracker.exec_pfn_overflowed);
    assert(tracker.active_write_pfn_count == write_limit && !tracker.active_write_overflowed);
    assert(kwfex_mm_is_active_write_pfn(&tracker, 0x600u));
    invoke(16, 0, 0xdead1234u, BASE, -14, 0, 0,
           KWFEX_INV_KERNEL_WRITE_REBINDABLE);
    assert(mapping.count == 0);
    assert(!kwfex_mm_is_exec_pfn(&tracker, PFN0));
    assert(!kwfex_mm_is_active_write_pfn(&tracker, 0x600u));
    // A new authorization must register the executable PFN again.
    exec_page(ALIAS, PFN0);
    assert(kwfex_mm_is_exec_pfn(&tracker, PFN0));

    reset(2u); // bit 2 alone enables only the unknown-ioctl path
    invoke(16, 0, 0xdead1234u, BASE, 0, 0, 0,
           KWFEX_INV_KERNEL_WRITE_REBINDABLE);
    invoke(16, 0, 0x540f, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE_REBINDABLE);
}

static void test_conservative(void) {
    // Actually fill the PFN table past its insertion threshold.
    reset(3u);
    for (uint64_t i = 0; i <= (KWFEX_EXEC_PFN_CAP * 3u) / 4u; ++i) {
        int flush = 0;
        (void)kwfex_mm_record_exec(&tracker, 0x50000000ULL + i * PAGE,
                                   0x1000ULL + i, 0, &flush);
        if (tracker.exec_pfn_overflowed) break;
    }
    assert(tracker.exec_pfn_overflowed);
    invoke(16, 0, 0xdead1234u, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);

    // Other incomplete tables and sticky unsafe state must reject kind 8.
    for (unsigned i = 0; i < 5u; ++i) {
        reset(3u);
        switch (i) {
        case 0: tracker.active_write_overflowed = 1u; break;
        case 1: tracker.mt_pending_write_overflowed = 1u; break;
        case 2: tracker.mt_pgd_overflowed = 1u; break;
        case 3: tracker.unsafe_pgd_overflowed = 1u; break;
        default: tracker.pgd_has_unsafe_pending_write = 1u; break;
        }
        invoke(16, 0, 0xdead1234u, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    }
    reset(3u);
    invoke(16, 0, 0xdead1234u, BASE, 0, 0, 1, KWFEX_INV_KERNEL_WRITE);
    reset(3u);
    invoke(99, BASE, 0, 0, 0, 1, 0, KWFEX_INV_KERNEL_WRITE);
    reset(3u);
    invoke(16, 0, 0xdead1234u, BASE, 0, 1, 0, KWFEX_INV_KERNEL_WRITE);

    // vfork shares the mm at syscall entry, even before the parent returns.
    reset(3u);
    invoke(58, 0, 0, 0, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    assert(tracker.pgd_multithreaded);
    invoke(16, 0, 0xdead1234u, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    // A bounded exec overlap protects the pending physical pages only.
    reset(3u);
    exec_page(ALIAS + PAGE, PFN1);
    kwfex_mm_mark_syscall_x86(&tracker, 56, 0x100, 0, 0, 0, 0, RIP, RSP);
    assert(tracker.pgd_multithreaded);
    kwfex_mm_mark_syscall_x86_checked(&tracker, 0, 3, BASE + PAGE - 4u, 8u,
                                     0, 0, RIP, RSP, resolve, NULL);
    assert(tracker.pending_entry_saw_exec && !tracker.pgd_has_unsafe_pending_write);
    assert(tracker.mt_pending_write_pfn_count == 2);
    // A range wrapping the address space cannot be tracked and must stay unsafe.
    kwfex_mm_mark_syscall_x86_checked(&tracker, 0, 3, UINT64_MAX - 2u, 8u,
                                     0, 0, RIP, RSP, resolve, NULL);
    assert(tracker.pgd_has_unsafe_pending_write);
    invoke(16, 0, 0xdead1234u, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
}

static void test_shared_return(void) {
    reset(8u);
    invoke(58, 0, 0, 0, 0, 0, 0, KWFEX_INV_KERNEL_WRITE_REBINDABLE);
    assert(tracker.pgd_multithreaded);
    reset(8u);
    invoke(58, 0, 0, 0, 0, 1, 0, KWFEX_INV_KERNEL_WRITE);
    reset(8u);
    invoke(58, 0, 0, 0, 0, 0, 1, KWFEX_INV_KERNEL_WRITE);
    reset(8u);
    tracker.mt_pending_write_overflowed = 1u;
    invoke(58, 0, 0, 0, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    reset(8u);
    tracker.mt_unmapped_va_count = 1u;
    invoke(58, 0, 0, 0, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
}

static void test_policy_off(void) {
    reset(0u);
    invoke(99, BASE, 0, 0, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    invoke(35, 0, BASE, 0, -4, 0, 0, KWFEX_INV_KERNEL_WRITE);
    invoke(35, 0, 0, 0, 0, 0, 0, KWFEX_INV_NONE);
    invoke(16, 0, 0x540f, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    invoke(16, 0, 0x541b, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    invoke(16, 0, 0xdead1234u, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    // The old bounded tty paths remain available with the policy disabled.
    invoke(16, 0, 0x5401, BASE, 0, 0, 0, KWFEX_INV_NONE);
    invoke(16, 0, 0x5413, BASE, 0, 0, 0, KWFEX_INV_NONE);
    reset(1u);
    invoke(16, 0, 0xdead1234u, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    reset(2u);
    invoke(99, BASE, 0, 0, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
}

static void test_terminal_pending(void) {
    reset(4u);
    invoke(58, 0, 0, 0, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    // Record an outstanding read into two physical pages via a different VA.
    kwfex_mm_mark_syscall_x86_checked(&tracker, 0, 3, ALIAS + PAGE - 4u, 8u,
                                     0, 0, RIP, RSP, resolve, NULL);
    assert(tracker.pgd_multithreaded && tracker.mt_pending_write_pfn_count == 2);
    assert(!tracker.pgd_has_unsafe_pending_write && !tracker.mt_unmapped_va_count);
    invoke(16, 0, 0x5402, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE_REBINDABLE);
    assert(tracker.mt_pending_write_pfn_count == 2);
    assert(kwfex_mm_is_mt_pending_write_pfn(&tracker, PFN0));
    assert(kwfex_mm_is_mt_pending_write_pfn(&tracker, PFN1));
    invoke(16, 0, 0x5402, ALIAS, -14, 0, 1, KWFEX_INV_KERNEL_WRITE);
}

static void test_terminal_rebind(void) {
    reset(4u);
    invoke(58, 0, 0, 0, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    exec_page(BASE, PFN0);
    invoke(16, 0, 0x5410, ALIAS, 0, 0, 0, KWFEX_INV_KERNEL_WRITE_REBINDABLE);
    assert(tracker.pgd_multithreaded && !kwfex_mm_is_exec_pfn(&tracker, PFN0));
    invoke(16, 0, 0x540f, BASE, -14, 0, 0, KWFEX_INV_KERNEL_WRITE_REBINDABLE);
    invoke(16, 0, 0x5403, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE_REBINDABLE);
    invoke(16, 0, 0x15410, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    invoke(16, 0, 0x5410, BASE, 0, 1, 0, KWFEX_INV_KERNEL_WRITE);
    invoke(16, 0, 0x5410, BASE, 0, 0, 1, KWFEX_INV_KERNEL_WRITE);
    for (unsigned i = 0; i < 8; ++i) {
        reset(4u);
        switch (i) {
        case 0: tracker.mt_pending_write_pfn_count = 1; break;
        case 1: tracker.mt_unmapped_va_count = 1; break;
        case 2: tracker.mt_pending_write_overflowed = 1; break;
        case 3: tracker.exec_pfn_overflowed = 1; break;
        case 4: tracker.pgd_has_unsafe_pending_write = 1; break;
        case 5: tracker.mt_pgd_overflowed = 1; break;
        case 6: tracker.unsafe_pgd_overflowed = 1; break;
        default: tracker.active_write_overflowed = 1; break;
        }
        invoke(16, 0, 0x5410, BASE, 0, 0, 0, KWFEX_INV_KERNEL_WRITE);
    }
}

int main(void) {
    test_terminal_pending();
    test_terminal_rebind();
    test_policy_off();
    test_shared_return();
    test_bounded_ranges();
    test_unknown_ioctl();
    test_conservative();
    puts("PASS kwfex write policy");
    return 0;
}
