// SPDX-License-Identifier: MIT
// C2 W154 host unit test: abi10_mm_glue cold/error paths, range-coalescer
// overflow/wrap, untagged-flush nesting saturation, vfork/clone/exit/mremap/
// munmap/clear_child_tid invalidation edges, and pending-flush poll parity.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "abi10_mm_glue.h"

static uint32_t g_tlb_flushes;
static uint32_t g_helper_flushes;
static uint32_t g_release_all_calls;
static uint32_t g_phys_inv_calls;
static uint64_t g_last_phys_start;
static uint64_t g_last_phys_end;
static uint64_t g_seq_log[16];
static uint32_t g_seq_kind[16];
static uint32_t g_seq_len;

void WafexFlushExternalMemoryTlb(void) {
    ++g_tlb_flushes;
}

static void on_helper_flush(void *ud, void *frame) {
    (void)ud;
    (void)frame;
    ++g_helper_flushes;
}

static uint32_t on_phys_inv(void *ud, uint64_t pfn_start, uint64_t pfn_end) {
    (void)ud;
    ++g_phys_inv_calls;
    g_last_phys_start = pfn_start;
    g_last_phys_end = pfn_end;
    return 1u;
}

static int on_release_all(void) {
    ++g_release_all_calls;
    return 0;
}

static uint32_t drain_all(struct kwfex_mm_tracker *t,
                          struct kwfex_abi10_cursor *cur,
                          struct kwfex_abi10_event *out,
                          uint32_t cap,
                          int *overflowed) {
    uint32_t count = 0;
    uint64_t as_id = 0, code_gen = 0;
    (void)kwfex_abi10_poll(t, cur, out, cap, &count, overflowed, &as_id, &code_gen);
    return count;
}

int main(void) {
    int dummy_cpu1 = 1, dummy_cpu2 = 2, dummy_frame1 = 11, dummy_frame2 = 22;
    const uint64_t PHYS_BASE = 0x100000000ULL;

    assert(kwfex_abi10_init() == KWFEX_ABI10_MAX_CPUS);
    assert(kwfex_abi10_register_cpu(&dummy_cpu1, PHYS_BASE) == 0);
    assert(kwfex_abi10_register_cpu(&dummy_cpu2, PHYS_BASE) == 1);
    kwfex_abi10_set_frame(&dummy_cpu1, &dummy_frame1);
    kwfex_abi10_set_frame(&dummy_cpu2, &dummy_frame2);
    kwfex_abi10_set_memory_flush_hook(on_helper_flush, NULL);
    kwfex_abi10_set_phys_invalidate_hook(on_phys_inv, NULL);
    struct kwfex_abi10_slot_ops sops = { .release_all = on_release_all };
    kwfex_abi10_set_slot_ops(&sops);

    struct kwfex_mm_tracker *t1 = kwfex_abi10_tracker(&dummy_cpu1);
    struct kwfex_mm_tracker *t2 = kwfex_abi10_tracker(&dummy_cpu2);
    assert(t1 && t2 && t1 != t2);

    kwfex_abi10_set_pgd(&dummy_cpu1, 0x1000ULL);
    kwfex_abi10_set_pgd(&dummy_cpu2, 0x2000ULL);

    struct kwfex_abi10_cursor c1 = { t1->code_gen, t1->active_as_id };
    struct kwfex_abi10_cursor c2 = { t2->code_gen, t2->active_as_id };
    struct kwfex_abi10_event ev[64];
    int ovf = 0;

    // 1. Register an exec page at VA 0x400000 (PFN 0x400) on cpu1.
    int need_flush = 0;
    (void)kwfex_mm_record_exec(t1, 0x400000ULL, 0x400ULL, 0, &need_flush);

    // 2. Range coalescer: 64 contiguous non-exec pages merge into 1 pending range;
    //    the 65th flushes the 64-page range and queues the 65th.
    const uint64_t BASE_VA = 0x800000ULL;
    for (uint64_t i = 0; i < 64ULL; ++i) {
        kwfex_abi10_flush_tlb_range(&dummy_cpu1,
                                    BASE_VA + i * 4096ULL,
                                    BASE_VA + (i + 1ULL) * 4096ULL);
    }
    assert(kwfex_abi10_coalesced_range_merges(&dummy_cpu1) == 63ULL);
    // Nothing emitted into tracker ring yet!
    assert(c1.last_seq == t1->code_gen);
    // Explicit kwfex_abi10_flush_pending_range() (used by mode0_poll_invalidation)
    // MUST flush the queued range so poll never sees stale last_seq == code_gen.
    assert(kwfex_abi10_flush_pending_range(NULL) == 0);
    assert(kwfex_abi10_flush_pending_range(&dummy_cpu1) == 1);
    assert(kwfex_abi10_flush_pending_range(&dummy_cpu1) == 0);
    uint32_t n = 0;
#ifdef KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP
    assert(t1->count_flush_range_data_skipped == 1ULL);
    assert(c1.last_seq == t1->code_gen);
#else
    assert(c1.last_seq != t1->code_gen);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && !ovf);
    assert(ev[0].kind == KWFEX_INV_FLUSH_RANGE);
    assert(ev[0].va_start == BASE_VA && ev[0].va_end == BASE_VA + 64ULL * 4096ULL);
#endif

    // Reverse-adjacent merge + 65th-page split.
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, BASE_VA + 4096ULL, BASE_VA + 2ULL * 4096ULL);
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, BASE_VA, BASE_VA + 4096ULL);
    assert(kwfex_abi10_coalesced_range_merges(&dummy_cpu1) == 64ULL);
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, BASE_VA + 2ULL * 4096ULL, BASE_VA + 65ULL * 4096ULL);
    n = drain_all(t1, &c1, ev, 64, &ovf);
#ifdef KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP
    assert(n == 0 && !ovf && t1->count_flush_range_data_skipped == 3ULL);
#else
    assert(n == 2 && !ovf);
    assert(ev[0].va_start == BASE_VA && ev[0].va_end == BASE_VA + 2ULL * 4096ULL);
    assert(ev[1].va_start == BASE_VA + 2ULL * 4096ULL &&
           ev[1].va_end == BASE_VA + 65ULL * 4096ULL);
#endif

    // 3. C2 W164: wrap-around & empty range ALWAYS upgrade to FLUSH_ALL,
    //    so any queued non-exec FLUSH_RANGE is subsumed (1 event, 1 helper flush).
    uint32_t hf_w164 = g_helper_flushes;
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x900000ULL, 0x901000ULL);
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x1000ULL, UINT64_MAX - 10ULL);
    assert(g_helper_flushes == hf_w164 + 1u);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && !ovf && ev[0].kind == KWFEX_INV_FLUSH_ALL);

    hf_w164 = g_helper_flushes;
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x900000ULL, 0x901000ULL);
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x5000ULL, 0x5000ULL);
    assert(g_helper_flushes == hf_w164 + 1u);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && !ovf && ev[0].kind == KWFEX_INV_FLUSH_ALL);

    // 4. C2 W160: duplicate, sub-range containment, partial overlap (fwd/bwd),
    //    unaligned rounding, disjoint multi-range split, and exec-page interrupt.
    uint64_t m0 = kwfex_abi10_coalesced_range_merges(&dummy_cpu1);
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x900000ULL, 0x902000ULL);
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x900000ULL, 0x902000ULL); // duplicate
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x900100ULL, 0x901200ULL); // unaligned contained
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x901000ULL, 0x903000ULL); // partial overlap fwd
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x8ff800ULL, 0x901000ULL); // unaligned overlap bwd
    assert(kwfex_abi10_coalesced_range_merges(&dummy_cpu1) == m0 + 4ULL);
    // Disjoint range flushes [0x8ff000, 0x903000) and queues [0x980000, 0x982000).
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x980000ULL, 0x982000ULL);
    // Re-register exec page 0x400000 (cleared by earlier wrap/empty FLUSH_ALL).
    (void)kwfex_mm_record_exec(t1, 0x400000ULL, 0x400ULL, 0, &need_flush);
    // 2-page exec-overlapping flush MUST flush [0x980000, 0x982000) FIRST, then emit exec range.
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x400000ULL, 0x402000ULL);
    n = drain_all(t1, &c1, ev, 64, &ovf);
#ifdef KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP
    assert(n == 1 && !ovf && ev[0].kind == KWFEX_INV_FLUSH_RANGE && ev[0].va_start == 0x400000ULL && ev[0].va_end == 0x402000ULL);
#else
    assert(n == 3 && !ovf);
    assert(ev[0].va_start == 0x8ff000ULL && ev[0].va_end == 0x903000ULL);
    assert(ev[1].va_start == 0x980000ULL && ev[1].va_end == 0x982000ULL);
    assert(ev[2].va_start == 0x400000ULL && ev[2].va_end == 0x402000ULL);
#endif
    // 64-page exact overlap union split: [0x990000, 0x9c0000) (48p) + [0x9b0000, 0x9d1000) (33p -> union 65p) splits!
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x990000ULL, 0x9c0000ULL);
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x9b0000ULL, 0x9d1000ULL);
    n = drain_all(t1, &c1, ev, 64, &ovf);
#ifdef KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP
    assert(n == 0 && !ovf);
#else
    assert(n == 2 && !ovf);
    assert(ev[0].va_start == 0x990000ULL && ev[0].va_end == 0x9c0000ULL);
    assert(ev[1].va_start == 0x9b0000ULL && ev[1].va_end == 0x9d1000ULL);
#endif

    // 5. Untagged-flush nesting >= 256 times MUST NOT wrap uint8_t -> 0!
    //    Mark a fork(57) syscall (otherwise eligible for UNBIND_ALL_MAPPINGS).
    kwfex_mm_mark_syscall_x86_checked(t1, 57ULL, 0, 0, 0, 0, 0, 0x400100ULL, 0x7fff0000ULL, NULL, NULL);
    for (int i = 0; i < 256; ++i)
        kwfex_abi10_set_untagged_flush(1);
    kwfex_abi10_flush_tlb_all(&dummy_cpu1);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && !ovf);
    assert(ev[0].kind == KWFEX_INV_FLUSH_ALL);
    for (int i = 0; i < 256; ++i)
        kwfex_abi10_set_untagged_flush(0);
    // Now unwound to 0: fork(57) IS eligible for UNBIND_ALL_MAPPINGS.
    kwfex_abi10_flush_tlb_all(&dummy_cpu1);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && !ovf);
    assert(ev[0].kind == KWFEX_INV_UNBIND_ALL_MAPPINGS);

    // 6. vfork(58) & clone(56, CLONE_VM) MUST stay fail-closed to FLUSH_ALL;
    //    clone(56, !CLONE_VM) uses UNBIND_ALL_MAPPINGS unless unsafe write pending.
    kwfex_mm_mark_syscall_x86_checked(t1, 58ULL, 0, 0, 0, 0, 0, 0x400100ULL, 0x7fff0000ULL, NULL, NULL);
    kwfex_abi10_flush_tlb_all(&dummy_cpu1);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && ev[0].kind == KWFEX_INV_FLUSH_ALL);

    kwfex_mm_mark_syscall_x86_checked(t1, 56ULL, 0x00000100ULL, 0, 0, 0, 0, 0x400100ULL, 0x7fff0000ULL, NULL, NULL);
    kwfex_abi10_flush_tlb_all(&dummy_cpu1);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && ev[0].kind == KWFEX_INV_FLUSH_ALL);

    kwfex_mm_mark_syscall_x86_checked(t1, 56ULL, 0x00000011ULL, 0, 0, 0, 0, 0x400100ULL, 0x7fff0000ULL, NULL, NULL);
    kwfex_abi10_flush_tlb_all(&dummy_cpu1);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && ev[0].kind == KWFEX_INV_UNBIND_ALL_MAPPINGS);

    // exit(60) & exit_group(231) fail closed when pgd_has_unsafe_pending_write or mt_pending_write_overflowed.
    kwfex_mm_mark_syscall_x86_checked(t1, 60ULL, 0, 0, 0, 0, 0, 0x400100ULL, 0x7fff0000ULL, NULL, NULL);
    t1->pgd_has_unsafe_pending_write = 1u;
    kwfex_abi10_flush_tlb_all(&dummy_cpu1);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && ev[0].kind == KWFEX_INV_FLUSH_ALL);
    t1->pgd_has_unsafe_pending_write = 0u;

    kwfex_mm_mark_syscall_x86_checked(t1, 231ULL, 0, 0, 0, 0, 0, 0x400100ULL, 0x7fff0000ULL, NULL, NULL);
    t1->mt_pending_write_overflowed = 1u;
    kwfex_abi10_flush_tlb_all(&dummy_cpu1);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && ev[0].kind == KWFEX_INV_FLUSH_ALL);
    t1->mt_pending_write_overflowed = 0u;

    // 7. code_written (e.g. clear_child_tid) + overflow BOTH flush pending range FIRST.
    g_seq_len = 0;
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x910000ULL, 0x911000ULL);
    kwfex_abi10_code_written(&dummy_cpu1, PHYS_BASE + 0x500000ULL, 4ULL);
    assert(g_last_phys_start == 0x500ULL && g_last_phys_end == 0x501ULL);
    n = drain_all(t1, &c1, ev, 64, &ovf);
#ifdef KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP
    assert(n == 1 && !ovf && ev[0].kind == KWFEX_INV_KERNEL_WRITE && ev[0].phys_pfn == 0x500ULL);
#else
    assert(n == 2 && !ovf);
    assert(ev[0].kind == KWFEX_INV_FLUSH_RANGE && ev[0].va_start == 0x910000ULL);
    assert(ev[1].kind == KWFEX_INV_KERNEL_WRITE && ev[1].phys_pfn == 0x500ULL);
#endif

    uint32_t hf_cw = g_helper_flushes;
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x920000ULL, 0x921000ULL);
    kwfex_abi10_code_written(&dummy_cpu1, PHYS_BASE - 8ULL, 16ULL);
    assert(g_last_phys_start == 0ULL && g_last_phys_end == UINT64_MAX);
    assert(g_helper_flushes == hf_cw + 1u); // C2 W165: wildcard kWrite(0) subsumes pending range
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && !ovf && ev[0].kind == KWFEX_INV_KERNEL_WRITE && ev[0].phys_pfn == 0ULL);

    // 7b. C2 W156: subsuming full flushes (FLUSH_ALL, UNBIND_ALL_MAPPINGS,
    //     set_pgd(new_pgd)) drop queued non-exec FLUSH_RANGE (1 event, 1 helper flush),
    //     while set_pgd(same_pgd) MUST still flush it (kwfex_mm_on_set_pgd no-op).
    uint32_t hf_before = g_helper_flushes;
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x930000ULL, 0x931000ULL);
    kwfex_abi10_flush_tlb_all(&dummy_cpu1);
    assert(g_helper_flushes == hf_before + 1u);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && !ovf && ev[0].kind == KWFEX_INV_FLUSH_ALL);

    hf_before = g_helper_flushes;
    kwfex_mm_mark_syscall_x86_checked(t1, 57ULL, 0, 0, 0, 0, 0, 0x400100ULL, 0x7fff0000ULL, NULL, NULL);
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x940000ULL, 0x941000ULL);
    kwfex_abi10_flush_tlb_all(&dummy_cpu1);
    assert(g_helper_flushes == hf_before + 1u);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && !ovf && ev[0].kind == KWFEX_INV_UNBIND_ALL_MAPPINGS);

    hf_before = g_helper_flushes;
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x950000ULL, 0x951000ULL);
    kwfex_abi10_set_pgd(&dummy_cpu1, 0x1000ULL); // SAME PGD! Must flush pending range!
#ifdef KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP
    assert(g_helper_flushes == hf_before + 2u);
    (void)drain_all(t1, &c1, ev, 64, &ovf);
#else
    assert(g_helper_flushes == hf_before + 2u);
    n = drain_all(t1, &c1, ev, 64, &ovf);
    assert(n == 1 && !ovf && ev[0].kind == KWFEX_INV_FLUSH_RANGE && ev[0].va_start == 0x950000ULL);
#endif

    hf_before = g_helper_flushes;
    uint64_t fr_before = t1->count_flush_range;
    uint64_t as_before = t1->count_as_switch;
    kwfex_abi10_flush_tlb_range(&dummy_cpu1, 0x960000ULL, 0x961000ULL);
    kwfex_abi10_set_pgd(&dummy_cpu1, 0x3000ULL); // NEW PGD! Subsumed by AS_SWITCH!
    assert(g_helper_flushes == hf_before + 1u);
    assert(t1->count_flush_range == fr_before);
    assert(t1->count_as_switch == as_before + 1u);
    (void)drain_all(t1, &c1, ev, 64, &ovf);

    // 8. Multi-vCPU independence + host_reset clears pending range and calls release_all.
    kwfex_abi10_flush_tlb_range(&dummy_cpu2, 0xA00000ULL, 0xA01000ULL);
    kwfex_abi10_flush_tlb_range(&dummy_cpu2, 0xA01000ULL, 0xA02000ULL);
    assert(kwfex_abi10_coalesced_range_merges(&dummy_cpu2) == 1ULL);
    assert(kwfex_abi10_coalesced_range_merges(&dummy_cpu1) == 68ULL);
    uint32_t rel_before = g_release_all_calls;
    kwfex_abi10_host_reset(&dummy_cpu2);
    assert(g_release_all_calls == rel_before + 1u);
    assert(kwfex_abi10_flush_pending_range(&dummy_cpu2) == 0);
    uint64_t t2_gen_after_reset = t2->code_gen;
    (void)drain_all(t2, &c2, ev, 64, &ovf);
    assert(ovf == 1 || t2->code_gen == t2_gen_after_reset);
    assert(t2->count_flush_all >= 1u);

    (void)g_seq_log; (void)g_seq_kind; (void)g_seq_len;
    printf("C2_W154_MM_COLD_PATHS_PASS merges_c1=%llu merges_c2=%llu phys_inv=%u tlb=%u helper=%u rel=%u\n",
           (unsigned long long)kwfex_abi10_coalesced_range_merges(&dummy_cpu1),
           (unsigned long long)kwfex_abi10_coalesced_range_merges(&dummy_cpu2),
           g_phys_inv_calls, g_tlb_flushes, g_helper_flushes, g_release_all_calls);
    return 0;
}
