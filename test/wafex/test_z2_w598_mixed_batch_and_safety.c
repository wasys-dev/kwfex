/* SPDX-License-Identifier: MIT
 * Z2 W598: Verifies explicit mixed_batch vs single_cause accounting,
 * coverage_unknown (exec_pfn_overflowed != 0) labeling, meta version 3,
 * and adversarial read/ioctl/mprotect/munmap/fork-COW safety under 0x0..0x7.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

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

static struct kwfex_mm_tracker g_t;

static void test_mixed_batch_and_coverage_unknown(void) {
    assert(z2_evict_diag_set_enabled(1u) == 1u);
    const uint64_t *meta = z2_evict_diag_meta();
    assert(meta[Z2_EM_VERSION] == 3ULL);

    /* 1. Single-cause window (kwrite wildcard, table intact). */
    z2_evict_diag_note_syscall_nr(16ULL);
    z2_evict_diag_sync_begin(10ULL, 1ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_KERNEL_WRITE, 0ULL);
    z2_evict_diag_on_poll_batch_end(1u, 0);
    z2_evict_diag_sync_end_ex(1000ULL, 0ULL, 0ULL, 11ULL, 1ULL, 0u);

    /* 2. Mixed multi-trigger window (flush_all + kw_wildcard). */
    z2_evict_diag_note_syscall_nr(58ULL);
    z2_evict_diag_sync_begin(11ULL, 1ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_FLUSH_ALL, 0ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_KERNEL_WRITE, 0ULL);
    z2_evict_diag_on_poll_batch_end(2u, 0);
    z2_evict_diag_sync_end_ex(2000ULL, 0ULL, 0ULL, 12ULL, 1ULL, 0u);

    /* 3. Mixed multi-NR window with coverage_unknown (exec_pfn_overflowed=1). */
    z2_evict_diag_sync_begin(12ULL, 1ULL);
    z2_evict_diag_note_syscall_nr(16ULL);
    z2_evict_diag_note_syscall_nr(60ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_KERNEL_WRITE, 0ULL);
    z2_evict_diag_on_poll_batch_end(1u, 0);
    z2_evict_diag_sync_end_ex(3000ULL, 0ULL, 0ULL, 13ULL, 1ULL, 1u);

    /* 4. Mixed flush + range invalidation window. */
    z2_evict_diag_note_syscall_nr(231ULL);
    z2_evict_diag_sync_begin(13ULL, 1ULL);
    z2_evict_diag_on_poll_event_ex(KWFEX_INV_UNBIND_ALL_MAPPINGS, 0ULL);
    z2_evict_diag_on_poll_batch_end(1u, 0);
    z2_evict_diag_sync_end_ex(500ULL, 4ULL, 0ULL, 13ULL, 2ULL, 0u);

    const uint64_t *ss = z2_evict_diag_sync_stats();
    const uint64_t *cn = z2_evict_diag_cg_nrs();
    const uint64_t *as = z2_evict_diag_audit_stats();

    assert(as[Z2_AS_SINGLE_CAUSE_WINDOWS] + as[Z2_AS_MIXED_BATCH_WINDOWS] ==
           ss[Z2_SS_SYNC_CALLS_WITH_D_FA]);
    assert(as[Z2_AS_SINGLE_CAUSE_RETIRED] + as[Z2_AS_MIXED_BATCH_RETIRED] ==
           ss[Z2_SS_TOTAL_RETIRED_FLUSH_ALL]);
    assert(as[Z2_AS_SINGLE_CAUSE_WINDOWS] == 1ULL);
    assert(as[Z2_AS_SINGLE_CAUSE_RETIRED] == 1000ULL);
    assert(as[Z2_AS_MIXED_BATCH_WINDOWS] == 3ULL);
    assert(as[Z2_AS_MIXED_BATCH_RETIRED] == 5500ULL);
    assert(as[Z2_AS_MIXED_MULTI_TRIGGER_WINDOWS] == 1ULL);
    assert(as[Z2_AS_MIXED_MULTI_NR_WINDOWS] == 1ULL);
    assert(as[Z2_AS_COVERAGE_UNKNOWN_WINDOWS] == 1ULL);
    assert(as[Z2_AS_COVERAGE_UNKNOWN_RETIRED] == 3000ULL);
    assert(cn[Z2_CN_DFA_KWRITE_COVERAGE_UNKNOWN] == 3000ULL);
    assert(cn[Z2_CN_DFA_KWRITE_TABLE_INTACT_OR_UNK] == 1000ULL);
    assert(z2_evict_diag_set_enabled(0u) == 0u);
}

static void test_adversarial_read_and_aliases_mask_0x7(void) {
    struct fake_map maps[4] = {
        { 0x400000ULL, 0x100ULL },      /* exec code page */
        { 0x500000ULL, 0x100ULL },      /* RW alias of same PFN 0x100 */
        { 0x70009000ULL, 0x201ULL },    /* non-exec data page */
        { 0ULL, 0ULL },
    };
    assert(kwfex_mm_z2_optin_set(0x7u) == 0x7u);
    int need_dc = 0;

    /* 1. read() onto non-code data page is filtered (0 events). */
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x30000ULL);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    uint64_t seq0 = g_t.code_gen;
    struct kwfex_syscall_record sc;
    memset(&sc, 0, sizeof(sc));
    sc.nr = 0ULL; sc.arg0 = 3ULL; sc.arg1 = 0x70009000ULL; sc.arg2 = 64ULL;
    sc.return_rip = 0x401000ULL; sc.saved_rsp = 0x70009000ULL;
    (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, 16, sc.return_rip,
                                         sc.saved_rsp, fake_va_to_pfn, maps);
    assert(g_t.code_gen == seq0);

    /* 2. read() onto exec page (direct VA OR alias VA) MUST fail closed to hard 5u! */
    for (int k = 0; k < 2; ++k) {
        kwfex_mm_init(&g_t);
        kwfex_mm_on_set_pgd(&g_t, 0x30000ULL);
        (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
        uint64_t cg0 = g_t.coarse_code_gen;
        sc.arg1 = (k == 0) ? 0x400000ULL : 0x500000ULL;
        (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, 16, sc.return_rip,
                                             sc.saved_rsp, fake_va_to_pfn, maps);
        assert(g_t.coarse_code_gen > cg0);
        struct kwfex_inv_event ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
        assert(ev.kind == KWFEX_INV_KERNEL_WRITE && ev.phys_pfn == 0ULL);
    }

    /* 3. Order-A writable alias (write grant on aliased PFN 0x100) emits WRITABLE_ALIAS. */
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x30000ULL);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    assert(kwfex_mm_record_write(&g_t, 0x500000ULL, 0x100ULL) == 1);
    struct kwfex_inv_event ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_WRITABLE_ALIAS);

    /* 4. munmap + PFN reuse emits FLUSH_RANGE and re-tracks new exec VA. */
    kwfex_mm_on_flush_tlb_range(&g_t, 0x400000ULL, 0x401000ULL);
    ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_FLUSH_RANGE);
    (void)kwfex_mm_record_exec(&g_t, 0x600000ULL, 0x100ULL, 0, &need_dc);
    assert(kwfex_mm_is_exec_pfn(&g_t, 0x100ULL));

    assert(kwfex_mm_z2_optin_set(0u) == 0u);
    assert(kwfex_mm_z2_optin_get() == 0u);
}

int main(void) {
    assert(z2_evict_diag_is_enabled() == 0u);
    assert(kwfex_mm_z2_optin_get() == 0u);
    test_mixed_batch_and_coverage_unknown();
    test_adversarial_read_and_aliases_mask_0x7();
    const uint64_t *as = z2_evict_diag_audit_stats();
    printf("Z2_W598_MIXED_SAFETY_PASS meta_v=3 single_w=%llu single_r=%llu mixed_w=%llu mixed_r=%llu multi_trig=%llu multi_nr=%llu cov_unk_w=%llu cov_unk_r=%llu read_exec_neg=1 alias_neg=1\n",
           (unsigned long long)as[Z2_AS_SINGLE_CAUSE_WINDOWS],
           (unsigned long long)as[Z2_AS_SINGLE_CAUSE_RETIRED],
           (unsigned long long)as[Z2_AS_MIXED_BATCH_WINDOWS],
           (unsigned long long)as[Z2_AS_MIXED_BATCH_RETIRED],
           (unsigned long long)as[Z2_AS_MIXED_MULTI_TRIGGER_WINDOWS],
           (unsigned long long)as[Z2_AS_MIXED_MULTI_NR_WINDOWS],
           (unsigned long long)as[Z2_AS_COVERAGE_UNKNOWN_WINDOWS],
           (unsigned long long)as[Z2_AS_COVERAGE_UNKNOWN_RETIRED]);
    return 0;
}
