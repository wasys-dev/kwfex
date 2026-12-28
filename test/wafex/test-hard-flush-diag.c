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
static uint64_t mapped(void *opaque, uint64_t va, int *valid) {
    (void)opaque;
    *valid = 1;
    return (va >> 12) + 1u;
}
static uint64_t mapped_termios_one_page(void *opaque, uint64_t va, int *valid) {
    (void)opaque;
    if ((va & KWFEX_MM_PAGE_MASK) != 0x90f000ULL) {
        *valid = 0;
        return 0;
    }
    *valid = 1;
    return 0x999ULL;
}

#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
static const struct kwfex_kwrite_provenance_entry *last_kwrite_provenance(void) {
    assert(kwfex_kwrite_provenance.count > 0 &&
           kwfex_kwrite_provenance.count <= KWFEX_KWRITE_PROVENANCE_CAP);
    return &kwfex_kwrite_provenance.entries[kwfex_kwrite_provenance.count - 1u];
}
#endif
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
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

static void test_unknown_ioctl_fallback(void) {
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event events[4];
    int overflow;
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x2000);
    kwfex_mm_cursor_sync(&tracker, &cursor);
    struct kwfex_syscall_record sc = {
        .nr = 16, .arg0 = 3, .arg1 = 0xdeadbeefULL, .arg2 = 0x800000,
        .return_rip = 0x4000, .saved_rsp = 0x8000
    };
    uint64_t old_coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &sc, 0, 0x4000, 0x8000,
                                          unmapped, 0) == 1);
    uint32_t n = kwfex_mm_drain_events_preserve_as(&tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1);
    assert(events[0].kind == KWFEX_INV_KERNEL_WRITE && events[0].phys_pfn == 0);
    assert(kwfex_mm_hard_diag[KWFEX_HD_SYSCALL_NRS + 16] == 1);
    int found = 0;
    for (uint32_t i = 0; i < KWFEX_HD_IOCTL_REQUEST_CAP; ++i) {
        uint32_t slot = KWFEX_HD_IOCTL_REQUESTS + 2u * i;
        if (kwfex_mm_hard_diag[slot] == 0xdeadbeefULL &&
            kwfex_mm_hard_diag[slot + 1u] == 1u)
            found = 1;
    }
    assert(found);
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    const struct kwfex_kwrite_provenance_entry *provenance =
        last_kwrite_provenance();
    assert(provenance->syscall_nr == 16ULL && provenance->args[0] == 3ULL &&
           provenance->args[1] == 0xdeadbeefULL &&
           provenance->args[2] == 0x800000ULL);
    assert(provenance->reason_code == KWFEX_KWRITE_PROV_UNKNOWN_IOCTL &&
           provenance->inv_kind == KWFEX_INV_KERNEL_WRITE &&
           provenance->evicted_entries_delta == 0ULL);
    uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
    kwfex_kwrite_provenance.reserved = kwfex_kwrite_provenance.count - 1u;
    kwfex_mm_note_coarse_evictions(&tracker, old_coarse, coarse, 17ULL);
    assert(provenance->evicted_entries_delta == 17ULL &&
           provenance->superseded_by_seq == 0ULL);
#endif
}

static void test_unhandled_and_unmapped_provenance(void) {
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    struct kwfex_syscall_record sc = {
        .nr = 999ULL, .arg0 = 0x11ULL, .arg1 = 0x22ULL, .arg2 = 0x33ULL,
        .return_rip = 0x4000, .saved_rsp = 0x8000
    };
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x28000ULL);
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &sc, 0, 0x4000, 0x8000,
                                          mapped, 0) == 1);
    const struct kwfex_kwrite_provenance_entry *provenance =
        last_kwrite_provenance();
    assert(provenance->syscall_nr == 999ULL && provenance->args[0] == 0x11ULL &&
           provenance->args[1] == 0x22ULL && provenance->args[2] == 0x33ULL);
    assert(provenance->reason_code == KWFEX_KWRITE_PROV_UNHANDLED_SYSCALL &&
           provenance->inv_kind == KWFEX_INV_KERNEL_WRITE);

    sc = (struct kwfex_syscall_record){
        .nr = 318ULL, .arg0 = 0xdead000ULL, .arg1 = 64ULL,
        .return_rip = 0x4000, .saved_rsp = 0x8000
    };
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x29000ULL);
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &sc, 64, 0x4000, 0x8000,
                                          unmapped, 0) == 1);
    provenance = last_kwrite_provenance();
    assert(provenance->syscall_nr == 318ULL &&
           provenance->args[0] == 0xdead000ULL && provenance->args[1] == 64ULL);
    assert(provenance->reason_code == KWFEX_KWRITE_PROV_UNMAPPED_DESTINATION &&
           provenance->inv_kind == KWFEX_INV_KERNEL_WRITE);
#endif
}

static void test_exec_syscall_provenance_survives_pgd_switch(void) {
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x2a000ULL);
    kwfex_mm_mark_syscall_x86(&tracker, 59ULL, 0x111ULL, 0x222ULL, 0x333ULL,
                              0x444ULL, 0x555ULL, 0x4000ULL, 0x8000ULL);
    kwfex_mm_on_set_pgd(&tracker, 0x2b000ULL);
    assert(tracker.diag_sc_valid && tracker.diag_sc_nr == 59ULL &&
           tracker.diag_sc_args[0] == 0x111ULL &&
           tracker.diag_sc_args[1] == 0x222ULL &&
           tracker.diag_sc_args[2] == 0x333ULL);
    assert(tracker.diag_kwrite_reason == KWFEX_KWRITE_PROV_EXECVE_REPLACED_MM);
    kwfex_mm_on_syscall_return(&tracker, 1);
    const struct kwfex_kwrite_provenance_entry *provenance =
        last_kwrite_provenance();
    assert(provenance->syscall_nr == 59ULL && provenance->args[0] == 0x111ULL &&
           provenance->args[1] == 0x222ULL && provenance->args[2] == 0x333ULL);
    assert(provenance->reason_code == KWFEX_KWRITE_PROV_EXECVE_REPLACED_MM);
#endif
}

static void test_coalesced_eviction_delta_ownership(void) {
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x2c000ULL);
    uint64_t old_coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
    struct kwfex_syscall_record first_sc = {
        .nr = 999ULL, .return_rip = 0x4000ULL, .saved_rsp = 0x8000ULL
    };
    struct kwfex_syscall_record last_sc = {
        .nr = 16ULL, .arg0 = 3ULL, .arg1 = 0xdeadbeefULL,
        .arg2 = 0x12345000ULL, .return_rip = 0x4000ULL, .saved_rsp = 0x8000ULL
    };
    uint64_t first_index = kwfex_kwrite_provenance.count;
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &first_sc, 0,
                                          0x4000ULL, 0x8000ULL, mapped, 0) == 1);
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &last_sc, 0,
                                          0x4000ULL, 0x8000ULL, unmapped, 0) == 1);
    uint64_t new_coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
    kwfex_kwrite_provenance.reserved = first_index;
    kwfex_mm_note_coarse_evictions(&tracker, old_coarse, new_coarse, 23ULL);
    const struct kwfex_kwrite_provenance_entry *first =
        &kwfex_kwrite_provenance.entries[first_index];
    const struct kwfex_kwrite_provenance_entry *last = last_kwrite_provenance();
    assert(first->evicted_entries_delta == 0ULL &&
           first->superseded_by_seq == new_coarse);
    assert(last->evicted_entries_delta == 23ULL &&
           last->superseded_by_seq == 0ULL);
#endif
}

static uint64_t hard_ioctl_request_count(uint64_t request) {
    for (uint32_t i = 0; i < KWFEX_HD_IOCTL_REQUEST_CAP; ++i) {
        uint32_t slot = KWFEX_HD_IOCTL_REQUESTS + 2u * i;
        if (kwfex_mm_hard_diag[slot] == request)
            return kwfex_mm_hard_diag[slot + 1u];
    }
    return 0;
}

static void test_rebind_reject_reason_accounting(void) {
    uint64_t counts[KWFEX_CACHE_REBIND_REJECT_COUNT] = {0};
    ++counts[kwfex_mm_classify_rebind_reject(1, 1, 0)];
    ++counts[kwfex_mm_classify_rebind_reject(0, 0, 0)];
    ++counts[kwfex_mm_classify_rebind_reject(0, 1, 1)];
    ++counts[kwfex_mm_classify_rebind_reject(0, 1, 0)];
    // Generation mismatch has first precedence; PFN absence and permission/
    // writability then partition failed adapter observations.
    assert(counts[KWFEX_CACHE_REBIND_REJECT_COARSE_GENERATION] == 1);
    assert(counts[KWFEX_CACHE_REBIND_REJECT_PFN_UNAVAILABLE] == 1);
    assert(counts[KWFEX_CACHE_REBIND_REJECT_WRITE_OR_PERM] == 1);
    assert(counts[KWFEX_CACHE_REBIND_REJECT_OTHER] == 1);
    assert(kwfex_mm_classify_rebind_reject(1, 0, 1) ==
           KWFEX_CACHE_REBIND_REJECT_COARSE_GENERATION);
}

static void test_tty_ioctl_numbers_without_fd_proof_stay_hard(void) {
    // The pinned Linux TTY handlers define TCSETS/TCSETSW/TCSETSF as input-only
    // and TIOCGPGRP as a pid_t output. vfs_ioctl dispatches by the open file's
    // unlocked_ioctl, though, and this tracker has no proof that arg0 is a TTY
    // fd. Keep these numeric requests fail-closed even if arg2 resolves.
    const uint64_t requests[] = {0x5402ULL, 0x5403ULL, 0x5404ULL, 0x540fULL};
    for (unsigned i = 0; i < sizeof(requests) / sizeof(requests[0]); ++i) {
        struct kwfex_inv_cursor cursor;
        struct kwfex_inv_event events[2];
        int overflow = 0;
        kwfex_mm_init(&tracker);
        kwfex_mm_on_set_pgd(&tracker, 0xb000ULL + (uint64_t)i * 0x1000ULL);
        kwfex_mm_cursor_sync(&tracker, &cursor);
        uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
        struct kwfex_syscall_record sc = {
            .nr = 16, .arg0 = 3, .arg1 = requests[i], .arg2 = 0x800000ULL,
            .return_rip = 0x4000, .saved_rsp = 0x8000
        };
        assert(kwfex_mm_on_syscall_return_x86(&tracker, &sc, 0,
                                              0x4000, 0x8000, mapped, 0) == 1);
        uint32_t n = kwfex_mm_drain_events_preserve_as(
            &tracker, &cursor, events, 2, &overflow);
        assert(!overflow && n == 1);
        assert(events[0].kind == KWFEX_INV_KERNEL_WRITE &&
               events[0].phys_pfn == 0);
        assert(kwfex_mm_epoch(&tracker).coarse_code_gen > coarse);
        assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 1);
        assert(hard_ioctl_request_count(requests[i]) == 1);
    }
}

#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
static void test_tty_ioctl_verified_zero_write_proof(void) {
    const uint64_t requests[] = {0x5402ULL, 0x5403ULL, 0x5404ULL};
    kwfex_mm_set_signal14_targeted(1u);
    for (unsigned i = 0; i < sizeof(requests) / sizeof(requests[0]); ++i) {
        struct kwfex_inv_cursor cursor;
        struct kwfex_inv_event events[4];
        int overflow = 0;
        kwfex_mm_init(&tracker);
        kwfex_mm_on_set_pgd(&tracker, 0xc000ULL + (uint64_t)i * 0x1000ULL);
        kwfex_mm_cursor_sync(&tracker, &cursor);
        uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
        kwfex_mm_mark_syscall_x86(&tracker, 16ULL, 0ULL, requests[i],
                                  0x800000ULL, 0, 0, 0x4000ULL, 0x8000ULL);
        assert(kwfex_mm_note_tty_ioctl_no_user_write(&tracker, requests[i]) == 1);
        assert(kwfex_mm_on_syscall_return_x86(
                   &tracker, &tracker.pending_syscall, 0, 0x4000ULL, 0x8000ULL,
                   mapped, 0) == 0);
        uint32_t n = kwfex_mm_drain_events_preserve_as(
            &tracker, &cursor, events, 4, &overflow);
        assert(!overflow && n == 0u);
        assert(kwfex_mm_epoch(&tracker).coarse_code_gen == coarse);
        assert(tracker.count_kernel_write == 0u &&
               tracker.count_syscall_filtered == 1u);
        assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 0u);
        assert(!tracker.verified_tty_no_user_write &&
               tracker.verified_tty_ioctl_cmd == 0ULL);
    }

    // A write notification after the positive proof revokes it immediately.
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0xd000ULL);
    kwfex_mm_mark_syscall_x86(&tracker, 16ULL, 0ULL, 0x5402ULL,
                              0x800000ULL, 0, 0, 0x4000ULL, 0x8000ULL);
    assert(kwfex_mm_note_tty_ioctl_no_user_write(&tracker, 0x5402ULL) == 1);
    kwfex_mm_on_kernel_write_range(&tracker, 0x777ULL, 0x778ULL);
    assert(!tracker.verified_tty_no_user_write && tracker.syscall_user_write_seen);
    assert(kwfex_mm_on_syscall_return_x86(
               &tracker, &tracker.pending_syscall, 0, 0x4000ULL, 0x8000ULL,
               mapped, 0) == 1);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 1u);

    // A signal redirect after the proof still runs the existing hard guard.
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0xd000ULL);
    kwfex_mm_mark_syscall_x86(&tracker, 16ULL, 0ULL, 0x5402ULL,
                              0x800000ULL, 0, 0, 0x4000ULL, 0x8000ULL);
    assert(kwfex_mm_note_tty_ioctl_no_user_write(&tracker, 0x5402ULL) == 1);
    assert(kwfex_mm_on_syscall_return_x86(
               &tracker, &tracker.pending_syscall, 0, 0x5000ULL, 0x9000ULL,
               mapped, 0) == 1);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 1u);
}

static void test_tty_ioctl_proof_cleared_on_every_syscall_entry(void) {
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event events[4];
    int overflow = 0;
    kwfex_mm_set_signal14_targeted(1u);
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0xe000ULL);
    kwfex_mm_cursor_sync(&tracker, &cursor);
    kwfex_mm_mark_syscall_x86(&tracker, 16ULL, 0ULL, 0x5402ULL,
                              0x800000ULL, 0, 0, 0x4000ULL, 0x8000ULL);
    assert(kwfex_mm_note_tty_ioctl_no_user_write(&tracker, 0x5402ULL) == 1);

    // A later custom/non-TTY ioctl gets no TTY callback. Its entry must erase
    // the previous proof, preserving the strict wildcard hard fallback.
    kwfex_mm_mark_syscall_x86(&tracker, 16ULL, 9ULL, 0x5402ULL,
                              0x900000ULL, 0, 0, 0x4010ULL, 0x8010ULL);
    assert(!tracker.verified_tty_no_user_write &&
           tracker.verified_tty_ioctl_cmd == 0ULL);
    assert(kwfex_mm_on_syscall_return_x86(
               &tracker, &tracker.pending_syscall, 0, 0x4010ULL, 0x8010ULL,
               mapped, 0) == 1);
    uint32_t n = kwfex_mm_drain_events_preserve_as(
        &tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1u);
    assert(events[0].kind == KWFEX_INV_KERNEL_WRITE &&
           events[0].phys_pfn == 0ULL);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 1u);

    // The same request remains hard when the runtime targeted toggle is off.
    kwfex_mm_set_signal14_targeted(0u);
    kwfex_mm_init(&tracker);
    kwfex_mm_mark_syscall_x86(&tracker, 16ULL, 0ULL, 0x5402ULL,
                              0x800000ULL, 0, 0, 0x4000ULL, 0x8000ULL);
    assert(kwfex_mm_note_tty_ioctl_no_user_write(&tracker, 0x5402ULL) == 0);
    assert(kwfex_mm_on_syscall_return_x86(
               &tracker, &tracker.pending_syscall, 0, 0x4000ULL, 0x8000ULL,
               mapped, 0) == 1);
    kwfex_mm_set_signal14_targeted(0u);

    // The generic pending-entry path also starts a fresh proof lifetime.
    kwfex_mm_init(&tracker);
    kwfex_mm_mark_syscall_x86(&tracker, 16ULL, 0ULL, 0x5402ULL,
                              0x800000ULL, 0, 0, 0x4000ULL, 0x8000ULL);
    kwfex_mm_set_signal14_targeted(1u);
    assert(kwfex_mm_note_tty_ioctl_no_user_write(&tracker, 0x5402ULL) == 1);
    kwfex_mm_mark_syscall_pending(&tracker);
    assert(!tracker.verified_tty_no_user_write &&
           tracker.verified_tty_ioctl_cmd == 0ULL &&
           !tracker.syscall_user_write_seen);
    kwfex_mm_set_signal14_targeted(0u);
}
#endif

static void test_audited_ioctl_exact_pfns(void) {
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event events[4];
    int overflow;
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x3000);
    kwfex_mm_cursor_sync(&tracker, &cursor);
    uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
    struct kwfex_syscall_record winsize = {
        .nr = 16, .arg0 = 3, .arg1 = 0x5413ULL, .arg2 = 0x800ffeULL,
        .return_rip = 0x4000, .saved_rsp = 0x8000
    };
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &winsize, 0, 0x4000, 0x8000,
                                          mapped, 0) == 0);
    uint32_t n = kwfex_mm_drain_events_preserve_as(&tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 2);
    assert(events[0].kind == KWFEX_INV_KERNEL_WRITE &&
           events[0].phys_pfn == 0x801ULL && events[0].va_start == 0x801000ULL &&
           events[0].va_end == 0x802000ULL);
    assert(events[1].kind == KWFEX_INV_KERNEL_WRITE &&
           events[1].phys_pfn == 0x802ULL && events[1].va_start == 0x802000ULL &&
           events[1].va_end == 0x803000ULL);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen == coarse);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_RANGE] == 2);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 0);

    // TCGETS is 36 bytes: this destination ends before the next page. A 64-byte
    // approximation would inspect an unmapped page and unnecessarily hard-flush.
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x4000);
    kwfex_mm_cursor_sync(&tracker, &cursor);
    struct kwfex_syscall_record termios = {
        .nr = 16, .arg0 = 3, .arg1 = 0x5401ULL, .arg2 = 0x90ffd8ULL,
        .return_rip = 0x4000, .saved_rsp = 0x8000
    };
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &termios, 0, 0x4000, 0x8000,
                                          mapped_termios_one_page, 0) == 0);
    n = kwfex_mm_drain_events_preserve_as(&tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1);
    assert(events[0].kind == KWFEX_INV_KERNEL_WRITE &&
           events[0].phys_pfn == 0x999ULL && events[0].va_start == 0x999000ULL &&
           events[0].va_end == 0x99a000ULL);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_RANGE] == 1);

    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x5000);
    kwfex_mm_cursor_sync(&tracker, &cursor);
    winsize.arg2 = 0xdead000ULL;
    assert(kwfex_mm_on_syscall_return_x86(&tracker, &winsize, 0, 0x4000, 0x8000,
                                          unmapped, 0) == 1);
    n = kwfex_mm_drain_events_preserve_as(&tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1);
    assert(events[0].kind == KWFEX_INV_KERNEL_WRITE && events[0].phys_pfn == 0);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_RANGE] == 0);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 1);
}

static void test_direct_kernel_code_write_targets_exact_pfn(void) {
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event events[4];
    int overflow;
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x5800ULL);
    assert(kwfex_mm_record_exec(&tracker, 0x401000ULL, 0xa21ULL, 0,
                                NULL) == 0);
    assert(kwfex_mm_record_exec(&tracker, 0x402000ULL, 0xa22ULL, 0,
                                NULL) == 0);
    kwfex_mm_cursor_sync(&tracker, &cursor);
    uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;

    // copy_to_user_page announces its page; futex RMW announces its 4-byte
    // write. Each callback must retire only the destination PFN.
    kwfex_mm_on_kernel_write_range(&tracker, 0xa21ULL, 0xa22ULL);
    uint32_t n = kwfex_mm_drain_events_preserve_as(
        &tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1u);
    assert(events[0].kind == KWFEX_INV_KERNEL_WRITE &&
           events[0].phys_pfn == 0xa21ULL &&
           events[0].va_start == 0xa21000ULL &&
           events[0].va_end == 0xa22000ULL);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen == coarse);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_RANGE] == 1u);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 0u);

    // The 4-byte futex notification rounds within its own page, without
    // turning the neighboring executable PFN into a wildcard invalidation.
    uint64_t futex_host = 0xa22ULL * 0x1000ULL + 0x7fcULL;
    uint64_t futex_pfn_start = futex_host >> 12;
    uint64_t futex_pfn_end = ((futex_host + sizeof(uint32_t) - 1u) >> 12) + 1u;
    kwfex_mm_on_kernel_write_range(&tracker, futex_pfn_start, futex_pfn_end);
    n = kwfex_mm_drain_events_preserve_as(
        &tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1u);
    assert(events[0].kind == KWFEX_INV_KERNEL_WRITE &&
           events[0].phys_pfn == 0xa22ULL &&
           events[0].va_start == 0xa22000ULL &&
           events[0].va_end == 0xa23000ULL);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen == coarse);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_RANGE] == 2u);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 0u);
}

static void test_iter_bvec_write_targets_exact_pfn(void) {
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event events[4];
    int overflow;
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x5900ULL);
    assert(kwfex_mm_record_exec(&tracker, 0x403000ULL, 0xb31ULL, 0,
                                NULL) == 0);
    assert(kwfex_mm_record_exec(&tracker, 0x404000ULL, 0xb32ULL, 0,
                                NULL) == 0);
    kwfex_mm_cursor_sync(&tracker, &cursor);
    uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;

    // ITER_BVEC reaches direct memcpy/memset callbacks. Their post-store
    // notification must name only the destination PFN, preserving aliases
    // of every neighboring executable PFN.
    kwfex_mm_on_kernel_write_range(&tracker, 0xb31ULL, 0xb32ULL);
    uint32_t n = kwfex_mm_drain_events_preserve_as(
        &tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1u);
    assert(events[0].kind == KWFEX_INV_KERNEL_WRITE &&
           events[0].phys_pfn == 0xb31ULL &&
           events[0].va_start == 0xb31000ULL &&
           events[0].va_end == 0xb32000ULL);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen == coarse);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_RANGE] == 1u);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_WILDCARD] == 0u);
}

static void test_exec_stays_hard_and_is_attributed(void) {
    const uint64_t exec_syscalls[] = {59ULL, 322ULL};
    for (unsigned i = 0; i < sizeof(exec_syscalls) / sizeof(exec_syscalls[0]); ++i) {
        struct kwfex_inv_cursor cursor;
        struct kwfex_inv_event events[2];
        int overflow = 0;
        kwfex_mm_init(&tracker);
        kwfex_mm_on_set_pgd(&tracker, 0x6000ULL + (uint64_t)i * 0x1000ULL);
        kwfex_mm_cursor_sync(&tracker, &cursor);
        uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
        kwfex_mm_mark_syscall_x86_checked(&tracker, exec_syscalls[i],
                                          0, 0, 0, 0, 0,
                                          0x4000, 0x8000, unmapped, 0);
        assert(!kwfex_mm_is_proven_pure_unbind_syscall(&tracker));
        assert(kwfex_mm_classify_full_flush_reason(&tracker, 0) ==
               KWFEX_INV_REASON_EXEC_HARD_FALLBACK);
        uint64_t hd_reason_before = kwfex_mm_hard_diag[
            KWFEX_HD_TLB_REASONS + KWFEX_INV_REASON_EXEC_HARD_FALLBACK];
        kwfex_mm_on_flush_tlb_all_reason(
            &tracker, KWFEX_INV_REASON_EXEC_HARD_FALLBACK);
        uint32_t n = kwfex_mm_drain_events_preserve_as(
            &tracker, &cursor, events, 2, &overflow);
        assert(!overflow && n == 1);
        assert(events[0].kind == KWFEX_INV_FLUSH_ALL);
        assert(kwfex_mm_epoch(&tracker).coarse_code_gen > coarse);
        assert(tracker.count_inv_reason[KWFEX_INV_REASON_EXEC_HARD_FALLBACK] == 1);
        assert(kwfex_mm_hard_diag[
                   KWFEX_HD_TLB_REASONS + KWFEX_INV_REASON_EXEC_HARD_FALLBACK] ==
               hd_reason_before + 1u);

        kwfex_mm_init(&tracker);
        kwfex_mm_on_set_pgd(&tracker, 0x8000ULL + (uint64_t)i * 0x1000ULL);
        kwfex_mm_cursor_sync(&tracker, &cursor);
        coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
        struct kwfex_syscall_record sc = {
            .nr = exec_syscalls[i], .return_rip = 0x4000, .saved_rsp = 0x8000
        };
        uint64_t hd_sysret_before = kwfex_mm_hard_diag[KWFEX_HD_SYSCALL_RETURN];
        assert(kwfex_mm_on_syscall_return_x86(&tracker, &sc, 0,
                                              0x5000, 0x9000, unmapped, 0) == 1);
        n = kwfex_mm_drain_events_preserve_as(
            &tracker, &cursor, events, 2, &overflow);
        assert(!overflow && n == 1);
        assert(events[0].kind == KWFEX_INV_KERNEL_WRITE && events[0].phys_pfn == 0);
        assert(kwfex_mm_epoch(&tracker).coarse_code_gen > coarse);
        assert(tracker.count_inv_reason[KWFEX_INV_REASON_EXEC_HARD_FALLBACK] == 1);
        assert(kwfex_mm_hard_diag[KWFEX_HD_SYSCALL_RETURN] == hd_sysret_before + 1u);
    }
}

#if defined(KWFEX_EXEC_TRACE_DIAG) && KWFEX_EXEC_TRACE_DIAG
static void test_fork_child_exec_trace_order_and_pfn_coverage(void) {
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x11000ULL);
    (void)kwfex_mm_fork_exec_trace_control(1);
    const uint64_t parent_asid = kwfex_mm_epoch(&tracker).as_id;
    const uint64_t text_pfn = 0xabcULL;
    int need_data_flush = 0;
    assert(kwfex_mm_record_exec(&tracker, 0x401000ULL, text_pfn, 0,
                                &need_data_flush) == 0);
    assert(!need_data_flush);
    const uint64_t fork_coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;

    struct kwfex_syscall_record fork_sc = {
        .nr = 57, .return_rip = 0x402000ULL, .saved_rsp = 0x7fff0000ULL
    };
    kwfex_mm_mark_syscall_x86(&tracker, fork_sc.nr, 0, 0, 0, 0, 0,
                              fork_sc.return_rip, fork_sc.saved_rsp);
    assert(kwfex_mm_on_syscall_return_x86(
               &tracker, &fork_sc, 0, fork_sc.return_rip,
               fork_sc.saved_rsp, mapped, 0) == 0);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen == fork_coarse);

    kwfex_mm_on_set_pgd(&tracker, 0x22000ULL);
    const uint64_t child_asid = kwfex_mm_epoch(&tracker).as_id;
    assert(child_asid != parent_asid);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen == fork_coarse);
    assert(kwfex_mm_record_exec(&tracker, 0x401000ULL, text_pfn, 0,
                                &need_data_flush) == 0);
    assert(!need_data_flush);

    struct kwfex_syscall_record exec_sc = {
        .nr = 59, .return_rip = 0x403000ULL, .saved_rsp = 0x7ffef000ULL
    };
    kwfex_mm_mark_syscall_x86(&tracker, exec_sc.nr, 0, 0, 0, 0, 0,
                              exec_sc.return_rip, exec_sc.saved_rsp);
    kwfex_mm_on_kernel_write_range(&tracker, 0x701ULL, 0x704ULL);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen == fork_coarse);
    kwfex_mm_on_flush_tlb_all_reason(
        &tracker, KWFEX_INV_REASON_EXEC_HARD_FALLBACK);
    const uint64_t exec_coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
    assert(exec_coarse > fork_coarse);
    assert(kwfex_mm_on_syscall_return_x86(
               &tracker, &exec_sc, 0, 0x500000ULL, 0x7ffde000ULL,
               mapped, 0) == 1);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen > exec_coarse);
    (void)kwfex_mm_fork_exec_trace_control(0);

    const struct kwfex_fork_exec_trace_buffer *trace =
        &kwfex_fork_exec_trace;
    assert(trace->overflow == 0);
    assert(trace->count == 11);
    const struct kwfex_fork_exec_trace_entry *e = trace->entries;
    assert(e[0].kind == KWFEX_FET_EXEC_PFN && e[0].detail == 0 &&
           e[0].as_id == parent_asid && e[0].phys_pfn == text_pfn);
    assert(e[1].kind == KWFEX_FET_SYSCALL_ENTRY && e[1].detail == 57);
    assert(e[2].kind == KWFEX_FET_SYSCALL_RETURN && e[2].detail == 57);
    assert(e[3].kind == KWFEX_FET_INVALIDATION &&
           e[3].detail == KWFEX_INV_UNBIND_ALL_MAPPINGS &&
           e[3].coarse_code_gen == fork_coarse);
    assert(e[4].kind == KWFEX_FET_INVALIDATION &&
           e[4].detail == KWFEX_INV_AS_SWITCH && e[4].as_id == child_asid &&
           e[4].coarse_code_gen == fork_coarse);
    assert(e[5].kind == KWFEX_FET_EXEC_PFN && e[5].detail == 0 &&
           e[5].as_id == child_asid && e[5].phys_pfn == text_pfn);
    assert(e[6].kind == KWFEX_FET_SYSCALL_ENTRY && e[6].detail == 59);
    assert(e[7].kind == KWFEX_FET_INVALIDATION &&
           e[7].detail == KWFEX_INV_KERNEL_WRITE &&
           e[7].phys_pfn == 0x701ULL && e[7].va_start == 0x701000ULL &&
           e[7].va_end == 0x704000ULL);
    assert(e[7].phys_pfn > text_pfn || e[7].va_end / KWFEX_MM_PAGE_SIZE <= text_pfn);
    assert(e[8].kind == KWFEX_FET_INVALIDATION &&
           e[8].detail == KWFEX_INV_FLUSH_ALL &&
           e[8].coarse_code_gen == exec_coarse);
    assert(e[9].kind == KWFEX_FET_SYSCALL_RETURN && e[9].detail == 59);
    assert(e[10].kind == KWFEX_FET_INVALIDATION &&
           e[10].detail == KWFEX_INV_KERNEL_WRITE && e[10].phys_pfn == 0 &&
           e[10].coarse_code_gen > exec_coarse);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_PURE_UNBIND_PGD] == 1);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_KWRITE_RANGE] == 1);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_EXEC_HARD_FALLBACK] == 2);
}
#endif

static void test_scoped_tlb_mm_unbind_policy(void) {
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event events[4];
    int overflow = 0;
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0xabc000ULL);
    kwfex_mm_cursor_sync(&tracker, &cursor);
    uint64_t coarse = kwfex_mm_epoch(&tracker).coarse_code_gen;
    uint64_t as_id = kwfex_mm_epoch(&tracker).as_id;
    assert(!kwfex_mm_can_scoped_tlb_mm_unbind(&tracker, 0, 0));
    assert(!kwfex_mm_can_scoped_tlb_mm_unbind(&tracker, 1, 1));
    assert(kwfex_mm_can_scoped_tlb_mm_unbind(&tracker, 1, 0));
    kwfex_mm_on_scoped_tlb_mm_unbind(&tracker);
    uint32_t n = kwfex_mm_drain_events_preserve_as(
        &tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1);
    assert(events[0].kind == KWFEX_INV_UNBIND_ALL_MAPPINGS);
    assert(events[0].as_id == as_id);
    assert(kwfex_mm_epoch(&tracker).coarse_code_gen == coarse);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_SCOPED_TLB_MM] == 1u);
    assert(tracker.count_inv_reason[KWFEX_INV_REASON_PURE_UNBIND_PGD] == 0u);

    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0xabd000ULL);
    tracker.pgd_has_unsafe_pending_write = 1u;
    assert(!kwfex_mm_can_scoped_tlb_mm_unbind(&tracker, 1, 0));
    tracker.pgd_has_unsafe_pending_write = 0u;
    tracker.exec_pfn_overflowed = 1u;
    assert(!kwfex_mm_can_scoped_tlb_mm_unbind(&tracker, 1, 0));
    tracker.exec_pfn_overflowed = 0u;
    tracker.active_write_overflowed = 1u;
    assert(!kwfex_mm_can_scoped_tlb_mm_unbind(&tracker, 1, 0));
    tracker.active_write_overflowed = 0u;
    tracker.mt_pending_write_overflowed = 1u;
    assert(!kwfex_mm_can_scoped_tlb_mm_unbind(&tracker, 1, 0));
    tracker.mt_pending_write_overflowed = 0u;
    tracker.mt_unmapped_va_count = 1u;
    assert(!kwfex_mm_can_scoped_tlb_mm_unbind(&tracker, 1, 0));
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
    assert(kwfex_mm_hard_diag[KWFEX_HD_SCHEMA] == 3);
    assert(kwfex_mm_hard_diag[KWFEX_HD_TOTAL] == 3);
    assert(kwfex_mm_hard_diag[KWFEX_HD_FLUSH_ALL] == 2);
    assert(kwfex_mm_hard_diag[KWFEX_HD_KWRITE] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_HOST_RESET] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_TLB] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_TLB_REASONS + KWFEX_INV_REASON_RANGE_UPGRADE] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_SYSCALL_RETURN] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_SYSCALL_NRS + 14] == 1);
    assert(kwfex_mm_hard_diag[KWFEX_HD_RANGE_FAILURES + 4] == 1);
    test_unknown_ioctl_fallback();
    test_unhandled_and_unmapped_provenance();
    test_exec_syscall_provenance_survives_pgd_switch();
    test_coalesced_eviction_delta_ownership();
    test_rebind_reject_reason_accounting();
    test_tty_ioctl_numbers_without_fd_proof_stay_hard();
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
    test_tty_ioctl_verified_zero_write_proof();
    test_tty_ioctl_proof_cleared_on_every_syscall_entry();
#endif
    test_audited_ioctl_exact_pfns();
    test_direct_kernel_code_write_targets_exact_pfn();
    test_iter_bvec_write_targets_exact_pfn();
    test_exec_stays_hard_and_is_attributed();
    test_scoped_tlb_mm_unbind_policy();
#if defined(KWFEX_EXEC_TRACE_DIAG) && KWFEX_EXEC_TRACE_DIAG
    test_fork_child_exec_trace_order_and_pfn_coverage();
#endif
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
    test_signal14();
#endif
    puts("HARD_FLUSH_DIAG_PASS");
    return 0;
}
