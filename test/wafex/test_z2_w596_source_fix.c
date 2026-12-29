/* SPDX-License-Identifier: MIT
 * Z2 W596: Exact SyncInvalidation bulk-retirement attribution + strictly sound
 * opt-in source-fix positive and negative safety regressions.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "mm_invalidation.h"
#include "z2_eviction_diag.h"

struct fake_map {
    uint64_t va;
    uint64_t pfn;
};

static uint64_t fake_va_to_pfn(void *opaque, uint64_t va, int *out_valid) {
    struct fake_map *m = (struct fake_map *)opaque;
    for (int i = 0; i < 4; ++i) {
        if (m[i].pfn != 0ULL && (va & ~0xfffULL) == m[i].va) {
            *out_valid = 1;
            return m[i].pfn;
        }
    }
    *out_valid = 0;
    return 0ULL;
}

static struct kwfex_inv_event last_event(const struct kwfex_mm_tracker *t) {
    return t->ring[t->code_gen & KWFEX_INV_RING_MASK];
}

static void assert_sync_invariants(const uint64_t *ss) {
    uint64_t sum = ss[Z2_SS_RETIRED_POLL_OVERFLOW] +
                   ss[Z2_SS_RETIRED_DRAIN_CAP] +
                   ss[Z2_SS_RETIRED_CG_KWRITE_WILDCARD] +
                   ss[Z2_SS_RETIRED_CG_FLUSH_ALL] +
                   ss[Z2_SS_RETIRED_CG_RING_OVERFLOW] +
                   ss[Z2_SS_RETIRED_CG_OTHER] +
                   ss[Z2_SS_RETIRED_APPLY_EVENT_FLUSH];
    assert(sum == ss[Z2_SS_TOTAL_RETIRED_FLUSH_ALL]);
    assert(ss[Z2_SS_RETIRED_LIFECYCLE_EXEC_EXIT] +
               ss[Z2_SS_RETIRED_LIFECYCLE_INTRA_CMD] ==
           ss[Z2_SS_TOTAL_RETIRED_FLUSH_ALL]);
}

static void test_sync_attribution(void) {
    assert(z2_evict_diag_set_enabled(1u) == 1u);

    /* 1. poll_overflow bulk retirement of 35,300 blocks (intra-command). */
    z2_evict_diag_note_syscall_nr(16ULL);
    z2_evict_diag_sync_begin(10ULL, 1ULL);
    z2_evict_diag_on_poll_batch_end(193u, 1);
    z2_evict_diag_sync_end_ex(35300ULL, 0ULL, 0ULL, 10ULL, 1ULL, 0u);

    /* 2. code_gen mismatch via wildcard kWrite(pfn=0) on ioctl(16), non-exec. */
    z2_evict_diag_note_syscall_nr(16ULL);
    z2_evict_diag_sync_begin(10ULL, 1ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_KERNEL_WRITE, 0ULL);
    z2_evict_diag_on_poll_batch_end(1u, 0);
    z2_evict_diag_sync_end_ex(12000ULL, 0ULL, 0ULL, 11ULL, 1ULL, 0u);

    /* 3. code_gen mismatch via wildcard kWrite on vfork(58), exec overflowed. */
    z2_evict_diag_note_syscall_nr(58ULL);
    z2_evict_diag_sync_begin(11ULL, 1ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_KERNEL_WRITE, 0ULL);
    z2_evict_diag_on_poll_batch_end(1u, 0);
    z2_evict_diag_sync_end_ex(8000ULL, 0ULL, 0ULL, 12ULL, 1ULL, 1u);

    /* 4. code_gen mismatch via explicit FLUSH_ALL during exit_group(231). */
    z2_evict_diag_note_syscall_nr(231ULL);
    z2_evict_diag_sync_begin(12ULL, 1ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_FLUSH_ALL, 0ULL);
    z2_evict_diag_on_poll_batch_end(1u, 0);
    z2_evict_diag_sync_end_ex(5000ULL, 0ULL, 0ULL, 13ULL, 1ULL, 0u);

    /* 5. code_gen mismatch via RING_OVERFLOW event. */
    z2_evict_diag_note_syscall_nr(0ULL);
    z2_evict_diag_sync_begin(13ULL, 1ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_OVERFLOW, 0ULL);
    z2_evict_diag_on_poll_batch_end(1u, 0);
    z2_evict_diag_sync_end_ex(400ULL, 0ULL, 0ULL, 14ULL, 1ULL, 0u);

    /* 6. drain_cap (16 batches, no code_gen mismatch, no overflow flag). */
    z2_evict_diag_note_syscall_nr(0ULL);
    z2_evict_diag_sync_begin(14ULL, 1ULL);
    for (int i = 0; i < 16; ++i) z2_evict_diag_on_poll_batch_end(256u, 0);
    z2_evict_diag_sync_end_ex(300ULL, 10ULL, 20ULL, 14ULL, 1ULL, 0u);

    /* 7. apply_event flush_all (cg unchanged, < 16 batches). */
    z2_evict_diag_note_syscall_nr(59ULL);
    z2_evict_diag_sync_begin(14ULL, 1ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_UNBIND_ALL_MAPPINGS, 0ULL);
    z2_evict_diag_on_poll_batch_end(1u, 0);
    z2_evict_diag_sync_end_ex(200ULL, 0ULL, 0ULL, 14ULL, 2ULL, 0u);

    const uint64_t *ss = z2_evict_diag_sync_stats();
    const uint64_t *cn = z2_evict_diag_cg_nrs();
    assert_sync_invariants(ss);
    assert(ss[Z2_SS_TOTAL_RETIRED_FLUSH_ALL] == 61200ULL);
    assert(ss[Z2_SS_RETIRED_POLL_OVERFLOW] == 35300ULL);
    assert(ss[Z2_SS_RETIRED_CG_KWRITE_WILDCARD] == 20000ULL);
    assert(ss[Z2_SS_RETIRED_CG_FLUSH_ALL] == 5000ULL);
    assert(ss[Z2_SS_RETIRED_CG_RING_OVERFLOW] == 400ULL);
    assert(ss[Z2_SS_RETIRED_DRAIN_CAP] == 300ULL);
    assert(ss[Z2_SS_RETIRED_APPLY_EVENT_FLUSH] == 200ULL);
    assert(ss[Z2_SS_RETIRED_RANGE_INVAL] == 10ULL);
    assert(ss[Z2_SS_RETIRED_PHYS_INVAL] == 20ULL);
    assert(ss[Z2_SS_RETIRED_LIFECYCLE_EXEC_EXIT] == 5200ULL);
    assert(ss[Z2_SS_RETIRED_LIFECYCLE_INTRA_CMD] == 56000ULL);
    assert(ss[Z2_SS_MAX_SINGLE_D_FA] == 35300ULL);
    assert(ss[Z2_SS_POLL_OVERFLOW_EVENTS] == 1ULL);
    assert(cn[Z2_CN_POLL_OVERFLOW_MAX_BATCH] == 193ULL);
    assert(cn[Z2_CN_DFA_IOCTL_16] == 47300ULL);
    assert(cn[Z2_CN_DFA_VFORK_58] == 8000ULL);
    assert(cn[Z2_CN_DFA_EXIT_60_231] == 5000ULL);
    assert(cn[Z2_CN_DFA_EXECVE_59] == 200ULL);
    assert(cn[Z2_CN_DFA_KWRITE_COVERAGE_UNKNOWN] == 8000ULL);
    assert(cn[Z2_CN_DFA_KWRITE_TABLE_INTACT_OR_UNK] == 12000ULL);
    assert(cn[Z2_CN_POLL_CALLS_IN_SYNC_MAX] == 16ULL);
    assert(z2_evict_diag_set_enabled(0u) == 0u);
}

static void test_optin_source_fix(void) {
    static struct kwfex_mm_tracker t;
    struct fake_map maps[4] = {
        { 0x400000ULL, 0x100ULL }, /* tracked executable page */
        { 0x700000ULL, 0x200ULL }, /* clean data page */
        { 0ULL, 0ULL },
        { 0ULL, 0ULL },
    };

    /* 1. Default OFF parity: ioctl(TIOCGPGRP) and exit_group(231) emit hard 5u. */
    assert(kwfex_mm_z2_optin_get() == 0u);
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x1000ULL);
    int need_dcf = 0;
    (void)kwfex_mm_record_exec(&t, 0x400000ULL, 0x100ULL, 0, &need_dcf);
    uint64_t cg0 = t.coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 16ULL, 0ULL, 0x540fULL, 0x700100ULL, 0ULL, 0ULL, 0x400010ULL, 0x700f00ULL);
    kwfex_mm_begin_run_x86(&t, 0x1000ULL, 0, 0, 0x400010ULL, 0x700f00ULL, fake_va_to_pfn, maps);
    assert(t.coarse_code_gen > cg0);
    assert(last_event(&t).kind == KWFEX_INV_KERNEL_WRITE);
    assert(last_event(&t).phys_pfn == 0ULL);

    cg0 = t.coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 231ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0x400010ULL, 0x700f00ULL);
    kwfex_mm_begin_run_x86(&t, 0x1000ULL, 0, 0, 0x400010ULL, 0x700f00ULL, fake_va_to_pfn, maps);
    assert(t.coarse_code_gen > cg0);
    assert(last_event(&t).kind == KWFEX_INV_KERNEL_WRITE);

    /* 2. Opt-in bit 0 (bounded ioctl): positive non-exec + strict negative exec/unknown. */
    assert(kwfex_mm_z2_optin_set(KWFEX_Z2_OPTIN_IOCTL_BOUNDED) == KWFEX_Z2_OPTIN_IOCTL_BOUNDED);
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x1000ULL);
    (void)kwfex_mm_record_exec(&t, 0x400000ULL, 0x100ULL, 0, &need_dcf);
    cg0 = t.coarse_code_gen;

    /* TCSETS (read-only) -> 0 coarse bump */
    kwfex_mm_mark_syscall_x86(&t, 16ULL, 0ULL, 0x5402ULL, 0x700100ULL, 0ULL, 0ULL, 0x400010ULL, 0x700f00ULL);
    kwfex_mm_begin_run_x86(&t, 0x1000ULL, 0, 0, 0x400010ULL, 0x700f00ULL, fake_va_to_pfn, maps);
    assert(t.coarse_code_gen == cg0);

    /* TIOCGPGRP to non-exec data page -> filtered (0 coarse bump, 0 ring event) */
    uint64_t fc0 = t.count_syscall_filtered;
    kwfex_mm_mark_syscall_x86(&t, 16ULL, 0ULL, 0x540fULL, 0x700100ULL, 0ULL, 0ULL, 0x400010ULL, 0x700f00ULL);
    kwfex_mm_begin_run_x86(&t, 0x1000ULL, 0, 0, 0x400010ULL, 0x700f00ULL, fake_va_to_pfn, maps);
    assert(t.coarse_code_gen == cg0);
    assert(t.count_syscall_filtered == fc0 + 1u);

    /* NEGATIVE: TIOCGPGRP overlapping tracked exec PFN 0x100 -> FAIL CLOSED to hard 5u */
    kwfex_mm_mark_syscall_x86(&t, 16ULL, 0ULL, 0x540fULL, 0x400100ULL, 0ULL, 0ULL, 0x400010ULL, 0x700f00ULL);
    kwfex_mm_begin_run_x86(&t, 0x1000ULL, 0, 0, 0x400010ULL, 0x700f00ULL, fake_va_to_pfn, maps);
    assert(t.coarse_code_gen > cg0);
    assert(last_event(&t).kind == KWFEX_INV_KERNEL_WRITE && last_event(&t).phys_pfn == 0ULL);

    /* NEGATIVE: unknown ioctl(0xdeadbeef) -> FAIL CLOSED to hard 5u */
    cg0 = t.coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 16ULL, 0ULL, 0xdeadbeefULL, 0x700100ULL, 0ULL, 0ULL, 0x400010ULL, 0x700f00ULL);
    kwfex_mm_begin_run_x86(&t, 0x1000ULL, 0, 0, 0x400010ULL, 0x700f00ULL, fake_va_to_pfn, maps);
    assert(t.coarse_code_gen > cg0);
    assert(last_event(&t).kind == KWFEX_INV_KERNEL_WRITE && last_event(&t).phys_pfn == 0ULL);

    /* 3. Opt-in bits 1+2 (rebindable exit & wildcard) + overflow negative safety. */
    assert(kwfex_mm_z2_optin_set(KWFEX_Z2_OPTIN_NON_MT_EXIT_REBIND | KWFEX_Z2_OPTIN_REBIND_WILDCARD) ==
           (KWFEX_Z2_OPTIN_NON_MT_EXIT_REBIND | KWFEX_Z2_OPTIN_REBIND_WILDCARD));
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x1000ULL);
    (void)kwfex_mm_record_exec(&t, 0x400000ULL, 0x100ULL, 0, &need_dcf);
    cg0 = t.coarse_code_gen;

    kwfex_mm_mark_syscall_x86(&t, 231ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0x400010ULL, 0x700f00ULL);
    kwfex_mm_begin_run_x86(&t, 0x1000ULL, 0, 0, 0x400010ULL, 0x700f00ULL, fake_va_to_pfn, maps);
#ifdef WAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE
    assert(t.coarse_code_gen == cg0);
    assert(last_event(&t).kind == KWFEX_INV_KERNEL_WRITE_REBINDABLE);
#else
    assert(t.coarse_code_gen > cg0);
    assert(last_event(&t).kind == KWFEX_INV_KERNEL_WRITE);
#endif

    /* NEGATIVE: exec_pfn_overflowed forces hard 5u even with opt-in enabled! */
    t.exec_pfn_overflowed = 1;
    cg0 = t.coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 231ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0x400010ULL, 0x700f00ULL);
    kwfex_mm_begin_run_x86(&t, 0x1000ULL, 0, 0, 0x400010ULL, 0x700f00ULL, fake_va_to_pfn, maps);
    assert(t.coarse_code_gen > cg0);
    assert(last_event(&t).kind == KWFEX_INV_KERNEL_WRITE && last_event(&t).phys_pfn == 0ULL);

    /* NEGATIVE: real kernel write to tracked exec PFN clears exec_pfns & emits kWrite(pfn). */
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x1000ULL);
    (void)kwfex_mm_record_exec(&t, 0x400000ULL, 0x100ULL, 0, &need_dcf);
    assert(kwfex_mm_is_exec_pfn(&t, 0x100ULL) == 1);
    kwfex_mm_on_kernel_write_range(&t, 0x100ULL, 0x101ULL);
    assert(kwfex_mm_is_exec_pfn(&t, 0x100ULL) == 0);
    assert(last_event(&t).kind == KWFEX_INV_KERNEL_WRITE && last_event(&t).phys_pfn == 0x100ULL);

    assert(kwfex_mm_z2_optin_set(0u) == 0u);
}

int main(void) {
    test_sync_attribution();
    test_optin_source_fix();
    printf("Z2_W596_SOURCE_FIX_PASS sync_retired=61200 poll_ovf=35300 kw_wild=20000 drain_cap=300 ioctl_neg=1 ovf_neg=1\n");
    return 0;
}
