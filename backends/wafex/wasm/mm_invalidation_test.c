// SPDX-License-Identifier: MIT
// Self-contained unit test for single-vCPU Linux MM invalidation tracking.
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "mm_invalidation.h"

static void expect_single_event(struct kwfex_mm_tracker *t,
                                struct kwfex_inv_cursor *cur,
                                enum kwfex_inv_kind kind,
                                uint64_t va_start,
                                uint64_t va_end,
                                uint64_t phys_pfn) {
    struct kwfex_inv_event ev[4];
    int overflow = 0;
    uint32_t n = kwfex_mm_drain_events(t, cur, ev, 4, &overflow);
    assert(overflow == 0);
    assert(n == 1);
    assert(ev[0].kind == (uint32_t)kind);
    assert(ev[0].va_start == va_start);
    assert(ev[0].va_end == va_end);
    assert(ev[0].phys_pfn == phys_pfn);
}

static void test_fork_cow(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    // Parent executes code at 0x401000 backed by PFN 0x200 (RX).
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x200ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x200ULL) == 1);

    // fork() write-protects parent PTEs and flushes range/mm.
    kwfex_mm_on_flush_tlb_range(&t, 0x401000ULL, 0x401001ULL);
    expect_single_event(&t, &cur, KWFEX_INV_FLUSH_RANGE, 0x401000ULL, 0x402000ULL, 0);

    // Child switches to a new PGD; cursor must report overflow/AS change.
    uint64_t parent_as = kwfex_mm_epoch(&t).as_id;
    kwfex_mm_on_set_pgd(&t, 0x110000ULL);
    uint64_t child_as = kwfex_mm_epoch(&t).as_id;
    assert(child_as > parent_as);
    int overflow = 0;
    struct kwfex_inv_event ev[4];
    assert(kwfex_mm_drain_events(&t, &cur, ev, 4, &overflow) == 0);
    assert(overflow == 1);
    assert(kwfex_mm_is_exec_pfn(&t, 0x200ULL) == 0);

    // Child writes COW copy (new PFN 0x201) -> no alias with parent's 0x200.
    assert(kwfex_mm_record_write(&t, 0x401000ULL, 0x201ULL) == 0);
    // Child executes its COW page 0x201 after range flush and data-cache flush.
    kwfex_mm_on_flush_tlb_range(&t, 0x401000ULL, 0x402000ULL);
    expect_single_event(&t, &cur, KWFEX_INV_FLUSH_RANGE, 0x401000ULL, 0x402000ULL, 0);
    kwfex_mm_on_data_cache_flush(&t);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x201ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x201ULL) == 1);
}

static void test_mprotect_rw_rx_rw(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    // RWX exec grant immediately flags writable alias and bumps code_gen.
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;
    assert(kwfex_mm_record_exec(&t, 0x500000ULL, 0x300ULL, 1, &need_flush) == 1);
    assert(need_flush == 0);
    assert(kwfex_mm_epoch(&t).code_gen == g0 + 1);
    expect_single_event(&t, &cur, KWFEX_INV_WRITABLE_ALIAS, 0x500000ULL, 0x501000ULL, 0x300ULL);

    // mprotect RW -> RX triggers range flush; new RX exec grant succeeds cleanly.
    kwfex_mm_on_flush_tlb_range(&t, 0x500000ULL, 0x501000ULL);
    expect_single_event(&t, &cur, KWFEX_INV_FLUSH_RANGE, 0x500000ULL, 0x501000ULL, 0);
    assert(kwfex_mm_record_exec(&t, 0x500000ULL, 0x300ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);

    // mprotect RX -> RW triggers range flush and subsequent write flags alias.
    kwfex_mm_on_flush_tlb_range(&t, 0x500000ULL, 0x501000ULL);
    expect_single_event(&t, &cur, KWFEX_INV_FLUSH_RANGE, 0x500000ULL, 0x501000ULL, 0);
    assert(kwfex_mm_record_write(&t, 0x500000ULL, 0x300ULL) == 1);
    expect_single_event(&t, &cur, KWFEX_INV_WRITABLE_ALIAS, 0x500000ULL, 0x501000ULL, 0x300ULL);
}

static void test_munmap_remap_same_va(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    assert(kwfex_mm_record_exec(&t, 0x600000ULL, 0x400ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);
    // munmap(0x600000, 4096) flushes range.
    kwfex_mm_on_flush_tlb_range(&t, 0x600000ULL, 0x601000ULL);
    expect_single_event(&t, &cur, KWFEX_INV_FLUSH_RANGE, 0x600000ULL, 0x601000ULL, 0);

    // Remap same VA to new PA (PFN 0x401); exec on 0x401 tracks both safely.
    assert(kwfex_mm_record_exec(&t, 0x600000ULL, 0x401ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x400ULL) == 1);
    assert(kwfex_mm_is_exec_pfn(&t, 0x401ULL) == 1);
}

static void test_writable_alias_different_va(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    // Order A: VA1 (0x700000) mapped RX -> PFN 0x555.
    assert(kwfex_mm_record_exec(&t, 0x700000ULL, 0x555ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);
    // Unrelated write to PFN 0x666 -> no alias.
    assert(kwfex_mm_record_write(&t, 0x800000ULL, 0x666ULL) == 0);

    // VA2 (0x900000) mapped RW -> SAME PFN 0x555!
    assert(kwfex_mm_record_write(&t, 0x900000ULL, 0x555ULL) == 1);
    expect_single_event(&t, &cur, KWFEX_INV_WRITABLE_ALIAS, 0x900000ULL, 0x901000ULL, 0x555ULL);
}

static void test_pgd_switch_and_reuse(void) {
    struct kwfex_mm_tracker t;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    struct kwfex_memory_epoch e1 = kwfex_mm_epoch(&t);

    // Setting identical PGD is a no-op.
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    struct kwfex_memory_epoch e1_dup = kwfex_mm_epoch(&t);
    assert(e1_dup.as_id == e1.as_id);
    assert(e1_dup.as_gen == e1.as_gen);
    assert(e1_dup.code_gen == e1.code_gen);

    // Process exits: kw_mm_release switches to swapper_pg_dir.
    kwfex_mm_on_set_pgd(&t, 0x001000ULL);
    struct kwfex_memory_epoch e_swap = kwfex_mm_epoch(&t);
    assert(e_swap.as_id > e1.as_id);

    // New process reuses exact same physical PGD page 0x100000!
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    struct kwfex_memory_epoch e2 = kwfex_mm_epoch(&t);
    assert(e2.pgd == e1.pgd);
    assert(e2.as_id > e_swap.as_id && e2.as_id != e1.as_id);
    assert(e2.as_gen > e1.as_gen);
    assert(e2.code_gen > e1.code_gen);
}

static void test_kernel_write_and_flush_all_barrier(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    uint32_t flush_all = 0;
    int need_flush = -1;

    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x777ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);
    // Simulate exiting guest for read()/pread64()/execve() syscall.
    kwfex_mm_mark_syscall_pending(&t);
    kwfex_mm_begin_run(&t, 0x100000ULL, &flush_all);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x777ULL) == 0);

    // Pending cpu->flush_all is consumed atomically on begin_run.
    flush_all = 1;
    kwfex_mm_begin_run(&t, 0x100000ULL, &flush_all);
    assert(flush_all == 0);
    expect_single_event(&t, &cur, KWFEX_INV_FLUSH_ALL, 0, ~0ULL, 0);
}

static void test_ring_and_pfn_overflow_and_reset(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    int overflow = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    // A small consumer buffer drains a larger, still-valid ring in bounded
    // chunks without reporting overflow or dropping the unconsumed suffix.
    for (uint32_t i = 0; i < 39u; ++i)
        kwfex_mm_on_flush_tlb_range(&t, 0x200000ULL + i * 4096ULL,
                                    0x201000ULL + i * 4096ULL);
    uint32_t drained = 0;
    while (drained < 39u) {
        struct kwfex_inv_event chunk[16];
        uint32_t n = kwfex_mm_drain_events(&t, &cur, chunk, 16, &overflow);
        assert(overflow == 0);
        assert(n > 0 && n <= 16);
        drained += n;
    }
    assert(drained == 39u);

    // Overflow the bounded event ring.
    for (uint32_t i = 0; i < KWFEX_INV_RING_CAP + 5u; ++i) {
        kwfex_mm_on_flush_tlb_range(&t, 0x100000ULL + i * 4096ULL,
                                    0x101000ULL + i * 4096ULL);
    }
    struct kwfex_inv_event ev[4];
    assert(kwfex_mm_drain_events(&t, &cur, ev, 4, &overflow) == 0);
    assert(overflow == 1);

    // Overflow the exec-PFN table -> any subsequent write conservatively aliases.
    for (uint64_t pfn = 1; pfn <= KWFEX_EXEC_PFN_CAP; ++pfn) {
        assert(kwfex_mm_record_exec(&t, pfn * 4096ULL, pfn, 0, &need_flush) == 0);
        assert(need_flush == 0);
    }
    assert(t.exec_pfn_overflowed == 1);
    assert(kwfex_mm_record_write(&t, 0xdead000ULL, 0x999999ULL) == 1);
    expect_single_event(&t, &cur, KWFEX_INV_WRITABLE_ALIAS, 0xdead000ULL, 0xdeae000ULL, 0x999999ULL);

    // host_reset preserves monotonic as_id and code_gen and emits FLUSH_ALL.
    struct kwfex_memory_epoch before = kwfex_mm_epoch(&t);
    kwfex_mm_host_reset(&t);
    struct kwfex_memory_epoch after = kwfex_mm_epoch(&t);
    assert(after.as_id > before.as_id);
    assert(after.code_gen > before.code_gen);
    assert(t.exec_pfn_overflowed == 0);
    assert(t.active_write_overflowed == 0);
}

static void test_order_b_precached_write_alias(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    // 1. Write to VA2 (0x900000) -> PFN 0x888 cached in ExternalGuestMemory.
    assert(kwfex_mm_record_write(&t, 0x900000ULL, 0x888ULL) == 0);
    assert(kwfex_mm_is_active_write_pfn(&t, 0x888ULL) == 1);

    // 2. Partial range flush on an unrelated VA does NOT clear active_write_pfns.
    kwfex_mm_on_flush_tlb_range(&t, 0x400000ULL, 0x401000ULL);
    expect_single_event(&t, &cur, KWFEX_INV_FLUSH_RANGE, 0x400000ULL, 0x401000ULL, 0);
    assert(kwfex_mm_is_active_write_pfn(&t, 0x888ULL) == 1);

    // 3. Exec VA1 (0x700000) -> SAME PFN 0x888 mapped RX (pte_writable = 0).
    //    Must detect Order-B cached write alias!
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;
    int eff_w = kwfex_mm_record_exec(&t, 0x700000ULL, 0x888ULL, 0, &need_flush);
    assert(eff_w == 1);
    assert(need_flush == 1);
    assert(kwfex_mm_epoch(&t).code_gen == g0 + 1);
    expect_single_event(&t, &cur, KWFEX_INV_WRITABLE_ALIAS, 0x700000ULL, 0x701000ULL, 0x888ULL);

    // 4. After flushing ExternalGuestMemory's write cache, clean RX exec is cacheable.
    kwfex_mm_on_data_cache_flush(&t);
    assert(kwfex_mm_is_active_write_pfn(&t, 0x888ULL) == 0);
    eff_w = kwfex_mm_record_exec(&t, 0x700000ULL, 0x888ULL, 0, &need_flush);
    assert(eff_w == 0);
    assert(need_flush == 0);
}

static void test_active_write_pfn_overflow(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    // Fill active_write_pfns past load threshold to trigger sticky overflow.
    for (uint64_t pfn = 0x1000; pfn < 0x1000 + KWFEX_WRITE_PFN_CAP; ++pfn) {
        assert(kwfex_mm_record_write(&t, pfn * 4096ULL, pfn) == 0);
    }
    assert(t.active_write_overflowed == 1);

    // Exec on ANY PFN must conservatively trigger flush + single-step + alias event.
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;
    int eff_w = kwfex_mm_record_exec(&t, 0x401000ULL, 0xabcdefULL, 0, &need_flush);
    assert(eff_w == 1);
    assert(need_flush == 1);
    assert(kwfex_mm_epoch(&t).code_gen == g0 + 1);
    expect_single_event(&t, &cur, KWFEX_INV_WRITABLE_ALIAS, 0x401000ULL, 0x402000ULL, 0xabcdefULL);

    // Flushing data cache clears sticky overflow.
    kwfex_mm_on_data_cache_flush(&t);
    assert(t.active_write_overflowed == 0);
    eff_w = kwfex_mm_record_exec(&t, 0x401000ULL, 0xabcdefULL, 0, &need_flush);
    assert(eff_w == 0);
    assert(need_flush == 0);
}

static void test_cross_as_shared_pfn_global_epoch(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur_as1;
    int need_flush = -1;
    kwfex_mm_init(&t);

    // AS1 executes shared PFN 0x700.
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur_as1);
    struct kwfex_memory_epoch e_as1 = kwfex_mm_epoch(&t);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);

    // Switch to AS2 and write to the SAME shared physical PFN 0x700.
    kwfex_mm_on_set_pgd(&t, 0x200000ULL);
    struct kwfex_memory_epoch e_as2 = kwfex_mm_epoch(&t);
    assert(e_as2.as_id > e_as1.as_id);
    assert(e_as2.code_gen > e_as1.code_gen);
    assert(kwfex_mm_record_write(&t, 0x800000ULL, 0x700ULL) == 0);

    // Switch back to AS1: global code_gen and as_id both strictly advanced,
    // and AS1's cursor reports overflowed=1 forcing conservative full invalidation.
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    struct kwfex_memory_epoch e_as1_back = kwfex_mm_epoch(&t);
    assert(e_as1_back.as_id > e_as2.as_id && e_as1_back.as_id != e_as1.as_id);
    assert(e_as1_back.code_gen > e_as2.code_gen);

    struct kwfex_inv_event ev[4];
    int overflow = 0;
    assert(kwfex_mm_drain_events(&t, &cur_as1, ev, 4, &overflow) == 0);
    assert(overflow == 1);
}

static uint64_t mock_va_to_pfn(void *opaque, uint64_t va, int *out_valid) {
    (void)opaque;
    uint64_t page = va & KWFEX_MM_PAGE_MASK;
    if (page == 0x401000ULL) { *out_valid = 1; return 0x700ULL; } // exec code page
    if (page == 0x900000ULL) { *out_valid = 1; return 0x700ULL; } // alias to SAME exec PFN!
    if (page == 0x800000ULL) { *out_valid = 1; return 0x800ULL; } // pure data page
    *out_valid = 0;
    return 0;
}

static void test_syscall_filter_cat1_and_cat2(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;

    // Category 1: write(1), getpid(39), arch_prctl(ARCH_SET_FS=0x1002) preserve code_gen.
    kwfex_mm_mark_syscall_x86(&t, 1, 1, 0x800000ULL, 16, 0, 0, 0x401008ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 16, 0x401008ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 39, 0, 0, 0, 0, 0, 0x401010ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 1, 0x401010ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 158, 0x1002ULL, 0x800000ULL, 0, 0, 0, 0x401018ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401018ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);
    assert(t.count_syscall_filtered == 3);
    assert(t.count_kernel_write == 0);

    // Category 2: read(0) into pure data page (PFN 0x800) preserves code_gen.
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0x800000ULL, 64, 0, 0, 0x401020ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 32, 0x401020ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);
    assert(t.count_syscall_filtered == 4);
    assert(t.count_kernel_write == 0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 1);

    // Category 2: read(0) into VA alias 0x900000 -> SAME exec PFN 0x700 -> MUST flush!
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0x900000ULL, 6, 0, 0, 0x401028ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 6, 0x401028ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0 + 1);
    assert(t.count_kernel_write == 1);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
}

static void test_syscall_filter_fail_closed(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    // Unknown ioctl request fails closed even though selected bounded tty
    // output requests are classified separately.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 16, 3, 0xdead, 0x800000ULL, 0, 0, 0x401008ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401008ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // arch_prctl(ARCH_GET_FS=0x1003) writes user memory -> fails closed.
    kwfex_mm_mark_syscall_x86(&t, 158, 0x1003ULL, 0x800000ULL, 0, 0, 0, 0x401010ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401010ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // read() into unmapped page fails closed.
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0xdead000ULL, 16, 0, 0, 0x401018ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 16, 0x401018ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // read() returning -EFAULT still checks full count range -> hits exec PFN 0x700.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0x401000ULL, 16, 0, 0, 0x401020ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, -14, 0x401020ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static void test_glibc_blender_syscalls_and_noncanonical(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;

    // madvise(28), mremap(25), getrandom(318)->data, statx(332)->data, pipe2(293)->data
    kwfex_mm_mark_syscall_x86(&t, 28, 0x800000ULL, 4096, 4, 0, 0, 0x401008ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401008ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 25, 0x800000ULL, 4096, 8192, 1, 0, 0x401010ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0x800000LL, 0x401010ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 318, 0x800000ULL, 32, 0, 0, 0, 0x401018ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 32, 0x401018ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 332, (uint64_t)-100, 0x800000ULL, 0, 0xfff, 0x800000ULL, 0x401020ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401020ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 293, 0x800000ULL, 0, 0, 0, 0, 0x401028ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401028ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);
    assert(t.count_syscall_filtered == 5);
    assert(t.count_kernel_write == 0);

    // getrandom(318) into exec PFN 0x700 -> MUST flush!
    kwfex_mm_mark_syscall_x86(&t, 318, 0x401000ULL, 16, 0, 0, 0, 0x401030ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 16, 0x401030ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // futex(202), rt_sigprocmask(14), rseq(334) to bounded data pages stay
    // precise and do not flush unrelated executable PFNs.
    uint64_t safe_gen = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86(&t, 202, 0x800000ULL, 0, 1, 0, 0, 0x401038ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401038ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 14, 0, 0x800000ULL, 0x800100ULL, 8, 0, 0x401040ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401040ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 334, 0x800000ULL, 32, 0, 0x53053053, 0, 0x401048ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401048ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == safe_gen);
    assert(t.count_syscall_filtered == 8);

    // Each bounded syscall still fails closed when its destination aliases
    // the executing PFN.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    // FUTEX_LOCK_PI (6) may write *uaddr -> MUST fail closed per 13:40 Patrol!
    kwfex_mm_mark_syscall_x86(&t, 202, 0x401000ULL, 6, 1, 0, 0, 0x401050ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401050ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 14, 0, 0, 0x401000ULL, 8, 0, 0x401058ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401058ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 334, 0x401000ULL, 32, 0, 0, 0, 0x401060ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401060ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // Non-canonical VA (0xffff800000000000) in getrandom -> unmapped -> fail closed!
    kwfex_mm_mark_syscall_x86(&t, 318, 0xffff800000000000ULL, 16, 0, 0, 0, 0x401050ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 16, 0x401050ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static void test_exit_and_signal_redirect_fail_closed(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    // exit(60) MUST fail closed (thread exit may write clear_child_tid).
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 60, 0, 0, 0, 0, 0, 0x401008ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401008ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect == 0);

    // exit_group(231) MUST fail closed exactly like exit(60): do_exit ->
    // mm_release() stores 0 into the shared-mm clear_child_tid user address
    // (CLONE_VM), which may target a tracked executable page. Model that
    // store with the clear_child_tid address aliased onto exec PFN 0x700.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 1);
    kwfex_mm_mark_syscall_x86(&t, 231, 0, 0, 0, 0, 0, 0x401010ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401010ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect == 0);
    assert(t.count_syscall_filtered == 0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);

    // Category-1 getpid(39) redirected to signal handler (RIP changed) -> fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 39, 0, 0, 0, 0, 0, 0x401010ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 1, 0x402000ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect == 1);

    // Category-1 getpid(39) with pushed sigframe (RSP changed) -> fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 39, 0, 0, 0, 0, 0, 0x401018ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 1, 0x401018ULL, 0x7fef00ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect == 2);

    // Category-2 read(0) into data page with signal redirect -> fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0x800000ULL, 16, 0, 0, 0x401020ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 16, 0x402000ULL, 0x7fee00ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect == 3);
}


// Exec/write PFN tables must track real guests' code-page counts (Python 3
// ~1.5-3k pages; Blender ~10k+) without premature fail-closed overflow, and
// must fail closed loudly once the 3/4 insert threshold is passed.
static void test_exec_pfn_capacity_scaling(void) {
    struct kwfex_mm_tracker t;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);

    // 2000 distinct executable PFNs: far above the old 512-entry design, far
    // below the 3/4 threshold of the 16384-entry table. None may overflow.
    for (uint64_t pfn = 1; pfn <= 2000; ++pfn) {
        assert(kwfex_mm_record_exec(&t, 0x400000ULL + pfn * 4096ULL, pfn, 0, &need_flush) == 0);
        assert(need_flush == 0);
        assert(kwfex_mm_is_exec_pfn(&t, pfn) == 1);
    }
    assert(t.exec_pfn_overflowed == 0);
    assert(t.exec_pfn_count == 2000);

    // Distinct writable PFNs likewise stay tracked without overflow.
    for (uint64_t pfn = 50000; pfn <= 53000; ++pfn) {
        assert(kwfex_mm_record_write(&t, 0x900000ULL + pfn * 4096ULL, pfn) == 0);
        assert(kwfex_mm_is_active_write_pfn(&t, pfn) == 1);
    }
    assert(t.active_write_overflowed == 0);

    // Passing the 3/4 insert threshold flips fail-closed overflow: every
    // query reports exec so consumers single-step conservatively.
    for (uint64_t pfn = 2001; pfn <= 12300; ++pfn) {
        (void)kwfex_mm_record_exec(&t, 0x400000ULL + pfn * 4096ULL, pfn, 0, &need_flush);
        if (t.exec_pfn_overflowed) break;
    }
    assert(t.exec_pfn_overflowed == 1);
    assert(kwfex_mm_is_exec_pfn(&t, 0xdeadbeefULL) == 1);
}

static void test_m3_m4_hotpath_filter(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;

    // mkdir(83), rmdir(84), mbind(237), rt_sigprocmask(14, oldset==NULL) preserve code_gen.
    kwfex_mm_mark_syscall_x86(&t, 83, 0x800000ULL, 0755, 0, 0, 0, 0x401008ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401008ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 84, 0x800000ULL, 0, 0, 0, 0, 0x401010ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401010ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 237, 0x800000ULL, 4096, 1, 0, 0, 0x401018ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401018ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 14, 0, 0x800000ULL, 0, 8, 0, 0x401020ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401020ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);
    assert(t.count_syscall_filtered == 4);

    // rt_sigprocmask(14, oldset!=NULL) is safe when its output is bounded
    // and its destination is a valid non-executable page.
    uint64_t sigmask_gen = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86(&t, 14, 0, 0x800000ULL, 0x800100ULL, 8, 0, 0x401028ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401028ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == sigmask_gen);
    assert(t.count_syscall_filtered == 5);

    // rt_sigprocmask(14, oldset==NULL) WITH signal redirect MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 14, 1, 0x800000ULL, 0, 8, 0, 0x401030ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x402000ULL, 0x7fef00ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect == 1);
}

static void test_preserve_as_drain_and_coarse_gen(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    struct kwfex_inv_event ev[8];
    int overflow = -1;

    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    uint64_t as0 = kwfex_mm_epoch(&t).as_id;

    // Benign range flush + AS switch must NOT bump coarse_code_gen and must
    // drain cleanly in FIFO order without overflow via preserve_as.
    kwfex_mm_on_flush_tlb_range(&t, 0x401000ULL, 0x402000ULL);
    kwfex_mm_on_set_pgd(&t, 0x200000ULL);
    assert(kwfex_mm_epoch(&t).as_id > as0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);

    uint32_t n = kwfex_mm_drain_events_preserve_as(&t, &cur, ev, 8, &overflow);
    assert(overflow == 0);
    assert(n == 2);
    assert(ev[0].kind == KWFEX_INV_FLUSH_RANGE && ev[0].as_id == as0);
    assert(ev[1].kind == KWFEX_INV_AS_SWITCH && ev[1].as_id == t.active_as_id);
    assert(cur.last_as_id == t.active_as_id);

    // Real FLUSH_ALL and unbounded KERNEL_WRITE MUST still bump coarse_code_gen.
    kwfex_mm_on_flush_tlb_all(&t);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    uint64_t coarse1 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_on_syscall_return(&t, 1);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse1);

    // Ring overflow (> KWFEX_INV_RING_CAP) MUST still fail closed.
    kwfex_mm_cursor_sync(&t, &cur);
    for (uint32_t i = 0; i < KWFEX_INV_RING_CAP + 1u; ++i)
        kwfex_mm_on_flush_tlb_range(&t, 0x500000ULL, 0x501000ULL);
    n = kwfex_mm_drain_events_preserve_as(&t, &cur, ev, 8, &overflow);
    assert(n == 0);
    assert(overflow == 1);
    assert(cur.last_seq == t.code_gen && cur.last_as_id == t.active_as_id);
}

static void test_fcntl_wait4_sendfile_vfs_filter(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;

    // Benign fcntl(F_GETFL=3, F_SETFL=4, F_GETFD=1, F_SETFD=2, F_DUPFD_CLOEXEC=1030)
    uint64_t cmds[] = {0ULL, 1ULL, 2ULL, 3ULL, 4ULL, 1030ULL};
    for (unsigned i = 0; i < 6u; ++i) {
        kwfex_mm_mark_syscall_x86(&t, 72, 3, cmds[i], 0, 0, 0, 0x401008ULL, 0x7ff000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401008ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    }
    // chdir(80), chroot(161), mount(165), sendfile(40, offset=NULL), wait4(61, non-exec stack)
    kwfex_mm_mark_syscall_x86(&t, 80, 0x800000ULL, 0, 0, 0, 0, 0x401010ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401010ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 161, 0x800000ULL, 0, 0, 0, 0, 0x401018ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401018ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 165, 0x800000ULL, 0x800100ULL, 0x800200ULL, 0, 0, 0x401020ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401020ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 40, 1, 2, 0, 4096, 0, 0x401028ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 4096, 0x401028ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 61, 123, 0x800000ULL, 0, 0x800100ULL, 0, 0x401030ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 123, 0x401030ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // Unknown fcntl cmd (e.g. F_GETLK=5) MUST fail closed!
    kwfex_mm_mark_syscall_x86(&t, 72, 3, 5ULL, 0x800000ULL, 0, 0, 0x401038ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401038ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // wait4 writing into an exec PFN MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 61, 123, 0x401000ULL, 0, 0, 0, 0x401040ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 123, 0x401040ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static void test_socket_connect_filter_and_fail_closed(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);

    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;

    // socket(41) and connect(42) write zero user memory -> preserve code_gen & exec PFN.
    kwfex_mm_mark_syscall_x86(&t, 41, 1, 0x80801, 0, 0, 0, 0x401008ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 7, 0x401008ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    kwfex_mm_mark_syscall_x86(&t, 42, 7, 0x800000ULL, 0x6e, 0, 0, 0x401010ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401010ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);
    assert(t.count_syscall_filtered == 2);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 1);

    // Signal redirect on socket(41) MUST still fail closed!
    kwfex_mm_mark_syscall_x86(&t, 41, 1, 1, 0, 0, 0, 0x401018ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 3, 0x402000ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect == 1);

    // recvfrom(45), clone3(435), execve(59) MUST still fail closed!
    const uint64_t must_fail[] = {45ULL, 435ULL, 59ULL};
    for (unsigned i = 0; i < 3; ++i) {
        assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
        kwfex_mm_mark_syscall_x86(&t, must_fail[i], 0, 0, 0, 0, 0, 0x401020ULL + i * 8, 0x7ff000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401020ULL + i * 8, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
        expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    }

    // read(0) / pread64(17) into exec PFN MUST still fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0x401000ULL, 16, 0, 0, 0x401050ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 16, 0x401050ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 17, 3, 0x401000ULL, 16, 0, 0, 0x401058ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 16, 0x401058ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // mmap/mprotect/munmap/mremap/brk with TLB range invalidation still invalidate exec VA.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_on_flush_tlb_range(&t, 0x401000ULL, 0x402000ULL);
    expect_single_event(&t, &cur, KWFEX_INV_FLUSH_RANGE, 0x401000ULL, 0x402000ULL, 0);
}

static void test_poll_ppoll_separated_and_tiocswinsz(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;

    // 1. poll(7) on non-exec data page -> filtered, no flush.
    kwfex_mm_mark_syscall_x86(&t, 7, 0x800000ULL, 2, 0, 0, 0, 0x401010ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 1, 0x401010ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 1);

    // 2. poll(7) with nfds=0 -> filtered, no flush.
    kwfex_mm_mark_syscall_x86(&t, 7, 0, 0, 0, 0, 0, 0x401014ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401014ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 3. TIOCSWINSZ (0x5414) -> filtered, no flush.
    kwfex_mm_mark_syscall_x86(&t, 16, 1, 0x5414ULL, 0x800000ULL, 0, 0, 0x401018ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401018ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 4. poll(7) nfds overflow -> MUST fail closed!
    kwfex_mm_mark_syscall_x86(&t, 7, 0x800000ULL, 0x2000000000000000ULL, 0, 0, 0, 0x401020ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401020ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 5. poll(7) cross-page straddling data(0x400ffc) -> exec(0x401000) -> MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 7, 0x400ffcULL, 1, 0, 0, 0, 0x401024ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 1, 0x401024ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 6. ppoll(271) with nfds=0 AND tmo_p=NULL -> filtered, no flush.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    g0 = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86(&t, 271, 0, 0, 0, 0, 8, 0x401028ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401028ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 7. ppoll(271) with nfds=0 AND non-null tmo_p on data page -> filtered, no flush.
    kwfex_mm_mark_syscall_x86(&t, 271, 0, 0, 0x800000ULL, 0, 8, 0x40102cULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x40102cULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 8. ppoll(271) with nfds=0 AND non-null tmo_p hitting exec page -> MUST fail closed!
    kwfex_mm_mark_syscall_x86(&t, 271, 0, 0, 0x401000ULL, 0, 8, 0x401030ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401030ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 9. ppoll(271) with nfds=0 AND tmo_p straddling data(0x400ff8) -> exec(0x401000) -> MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 271, 0, 0, 0x400ff8ULL, 0, 8, 0x401034ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401034ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 10. ppoll(271) with tmo_p overflow (UINT64_MAX - 8) -> MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 271, 0, 0, ~0ULL - 8ULL, 0, 8, 0x401038ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401038ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 11. ppoll(271) signal redirect -> MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 271, 0, 0, 0x800000ULL, 0, 8, 0x40103cULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x402000ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect >= 1);

    // 12. poll(7) non-null NULL fds with nfds=1 -> MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 7, 0, 1, 0, 0, 0, 0x401040ULL, 0x7ff000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, (uint32_t *)0, 0, 0x401040ULL, 0x7ff000ULL, mock_va_to_pfn, (void *)0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static uint64_t mock_va_to_pfn_wide(void *opaque, uint64_t va, int *out_valid) {
    (void)opaque;
    uint64_t page = va & KWFEX_MM_PAGE_MASK;
    if (page == 0x401000ULL) { *out_valid = 1; return 0x700ULL; }
    if (page >= 0x1000000ULL && page < 0x1100000ULL) {
        *out_valid = 1;
        return 0x1000ULL + ((page - 0x1000000ULL) >> 12);
    }
    *out_valid = 0;
    return 0;
}

static void test_patrol1340_pure_futex_switch_safe_stack(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t c0 = kwfex_mm_epoch(&t).coarse_code_gen;

    const uint64_t safe_ops[] = {0ULL, 1ULL, 9ULL, 10ULL, 0x80ULL, 0x81ULL};
    for (unsigned i = 0; i < 6u; ++i) {
        kwfex_mm_mark_syscall_x86(&t, 202, 0x800000ULL, safe_ops[i], 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
        // Policy (C): emits targeted per-PFN KWFEX_INV_KERNEL_WRITE without bumping coarse_code_gen.
        assert(kwfex_mm_epoch(&t).coarse_code_gen == c0);
        struct kwfex_inv_event ev[16];
        int ovf = 0;
        uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 16, &ovf);
        assert(!ovf && n == 5u);
        for (uint32_t j = 0; j < n; ++j) {
            assert(ev[j].kind == KWFEX_INV_KERNEL_WRITE);
            assert(ev[j].phys_pfn != 0ULL);
            assert(ev[j].va_start == (ev[j].phys_pfn << 12));
            assert(ev[j].va_end == ev[j].va_start + KWFEX_MM_PAGE_SIZE);
        }
    }
    assert(t.count_signal_redirect == 0);
}

static void test_patrol1340_sigframe_on_rwx_or_alias_stack_fails_closed(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);

    // Pure FUTEX_WAIT switch, but incoming rsp+16K overlaps exec PFN 0x401000 -> MUST fail closed!
    kwfex_mm_mark_syscall_x86(&t, 202, 0x800000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x402000ULL, 0x3ff000ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect == 1);

    // Overflowing rsp (~0ULL - 8192) -> MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 202, 0x800000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x402000ULL, ~0ULL - 8192ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(t.count_signal_redirect == 2);
}

static void test_patrol1340_multithreaded_blocking_read_fails_closed(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);

    // clone(56, CLONE_VM) with no tidptrs marks pgd_multithreaded = 1 and emits UNBIND_ALL_MAPPINGS (C1 W78/W97).
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 56, 0x00000100ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_UNBIND_ALL_MAPPINGS, 0, ~0ULL, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);
    assert(t.pgd_multithreaded == 1);

    // Even at identical return_rip on data buffer, blocking read(0) in multithreaded pgd MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0x1000000ULL, 16, 0, 0, 0x401020ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 16, 0x401020ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // Non-wait-wake futex (LOCK_PI=6, REQUEUE=3, etc.) MUST fail closed even on same return_rip!
    const uint64_t bad_futex[] = {3ULL, 4ULL, 5ULL, 6ULL, 7ULL, 11ULL, 12ULL};
    for (unsigned i = 0; i < 7u; ++i) {
        assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
        kwfex_mm_mark_syscall_x86(&t, 202, 0x1000000ULL, bad_futex[i], 0, 0, 0, 0x401030ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401030ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
        expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    }

    kwfex_mm_on_set_pgd(&t, 0x200000ULL);
    assert(t.pgd_multithreaded == 0);
}

static void test_patrol1340_98_page_and_conservative_syscalls(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;

    // 98-page pure-data read (single-threaded pgd) -> filtered (MAX_CHECK_PAGES=256)!
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0x1000000ULL, 0x6123eULL, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0x6123eLL, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 98-page read touching exec page 0x401000 -> MUST fail closed!
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0x400000ULL, 0x6123eULL, 0, 0, 0x401014ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0x6123eLL, 0x401014ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // exit(60), exit_group(231), rt_sigreturn(15), clone3(435) ALWAYS fail closed!
    const uint64_t always_fail[] = {60ULL, 231ULL, 15ULL, 435ULL};
    for (unsigned i = 0; i < 4u; ++i) {
        assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
        kwfex_mm_mark_syscall_x86(&t, always_fail[i], 0, 0, 0, 0, 0, 0x401020ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401020ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
        expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    }

    // Blocking write syscall (poll=7, ppoll=271, read=0, wait4=61) interrupted by switch -> ALWAYS fail closed!
    const uint64_t blocked_writes[] = {7ULL, 271ULL, 0ULL, 61ULL};
    for (unsigned i = 0; i < 4u; ++i) {
        assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
        kwfex_mm_mark_syscall_x86(&t, blocked_writes[i], 0x1000000ULL, 1, 0, 0, 0, 0x401020ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
        expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    }
}

static uint64_t mock_va_to_pfn_stack_top(void *opaque, uint64_t va, int *valid) {
    (void)opaque;
    // Stack is mapped at [0x3000000, 0x3001000) (non-exec data PFN 0x900).
    // Anything >= 0x3001000 is unmapped top-of-stack.
    if (va >= 0x3000000ULL && va < 0x3001000ULL) { *valid = 1; return 0x900ULL; }
    // Alias page at 0x4000000 mapped to exec PFN 0x700.
    if (va >= 0x4000000ULL && va < 0x4001000ULL) { *valid = 1; return 0x901ULL; }
    if (va >= 0x4001000ULL && va < 0x4002000ULL) { *valid = 1; return 0x700ULL; }
    *valid = 0;
    return 0ULL;
}

static void test_patrol1340_stack_top_unmapped_boundary(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t c0 = kwfex_mm_epoch(&t).coarse_code_gen;

    // 1. Thread near mapped stack top (0x3000f80; pages above 0x3001000 unmapped) -> SAFE targeted invalidation!
    kwfex_mm_mark_syscall_x86(&t, 202, 0x1000000ULL, 0x80ULL, 0, 0, 0, 0x401010ULL, 0x3000f80ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x3000f80ULL, mock_va_to_pfn_stack_top, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == c0);
    struct kwfex_inv_event ev[4];
    int ovf = 0;
    uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 4, &ovf);
    assert(!ovf && n == 1u && ev[0].kind == KWFEX_INV_KERNEL_WRITE && ev[0].phys_pfn != 0ULL);
    assert(t.syscall_pending == 0);

    // 2. First stack page itself (va == start) unmapped -> MUST fail closed!
    kwfex_mm_mark_syscall_x86(&t, 202, 0x1000000ULL, 0x80ULL, 0, 0, 0, 0x401010ULL, 0x3002000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x3002000ULL, mock_va_to_pfn_stack_top, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 3. Mapped page at start+4096 aliased to exec PFN 0x700 -> MUST fail closed!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 202, 0x1000000ULL, 0x80ULL, 0, 0, 0, 0x401010ULL, 0x4000f80ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x4000f80ULL, mock_va_to_pfn_stack_top, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static void test_w32_mt_checked_blocking_writes(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);

    // Mark pgd_multithreaded = 1 via clone(56, CLONE_VM) (safe -> UNBIND_ALL_MAPPINGS).
    kwfex_mm_mark_syscall_x86_checked(&t, 56, 0x00000100ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL,
                                      mock_va_to_pfn_wide, 0);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL,
                           mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_UNBIND_ALL_MAPPINGS, 0, ~0ULL, 0);
    assert(t.pgd_multithreaded == 1);
    assert(t.pgd_has_unsafe_pending_write == 0);

    // 1. Safe non-exec read(0) and getdents64(217) at same return_rip -> FILTERED (0 flushes)!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86_checked(&t, 0, 3, 0x1000000ULL, 4096, 0, 0, 0x401020ULL, 0x1000000ULL,
                                      mock_va_to_pfn_wide, 0);
    assert(t.syscall_entry_checked == 1);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 128, 0x401020ULL, 0x1000000ULL,
                           mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    kwfex_mm_mark_syscall_x86_checked(&t, 217, 4, 0x1002000ULL, 8192, 0, 0, 0x401028ULL, 0x1000000ULL,
                                      mock_va_to_pfn_wide, 0);
    assert(t.syscall_entry_checked == 1);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 64, 0x401028ULL, 0x1000000ULL,
                           mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 2. If a recorded MT blocking-write buffer PFN later becomes executable
    //    (e.g. mprotect(PROT_EXEC) while another thread sleeps), it MUST be
    //    marked effective_writable=1 even after consume_data_cache_flush!
    kwfex_mm_on_data_cache_flush(&t);
    uint64_t data_pfn = mock_va_to_pfn_wide(0, 0x1000000ULL, &need_flush);
    assert(kwfex_mm_is_mt_pending_write_pfn(&t, data_pfn) == 1);
    assert(kwfex_mm_record_exec(&t, 0x1000000ULL, data_pfn, 0, &need_flush) == 1);
    kwfex_mm_cursor_sync(&t, &cur);

    // 3. Re-read: Subtest E — blocking read(0) into exec PFN records the PFN in
    //    mt_pending_write_pfns (staying effective_writable=1 across all threads
    //    and PGD A->B->A), flushes IMMEDIATELY at entry AND on exit, and does
    //    NOT permanently poison unrelated non-exec read/getdents (fixes G1!).
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    kwfex_mm_mark_syscall_x86_checked(&t, 0, 3, 0x401000ULL, 9, 0, 0, 0x401020ULL, 0x1000000ULL,
                                      mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_is_mt_pending_write_pfn(&t, 0x700ULL) == 1);
    assert(t.syscall_entry_checked == 0);
    assert(t.syscall_pending == 1);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 9, 0x401020ULL, 0x1000000ULL,
                           mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // Re-executing 0x700 stays effective_writable=1 forever (in mt_pending_write_pfns),
    // while unrelated non-exec read(0) at 0x1004000 stays filtered (G1 == 0)!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 1);
    assert(t.pgd_has_unsafe_pending_write == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    g0 = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86_checked(&t, 0, 5, 0x1004000ULL, 1, 0, 0, 0x401020ULL, 0x1000000ULL,
                                      mock_va_to_pfn_wide, 0);
    assert(t.syscall_entry_checked == 1);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 1, 0x401020ULL, 0x1000000ULL,
                           mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 4. Unmapped page at entry flushes THAT call only (does NOT poison pgd)
    //    and records the page VA in mt_unmapped_vas; subsequent valid non-exec
    //    reads stay filtered; if that VA later maps to an exec PFN it turns sticky-unsafe!
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x300000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    kwfex_mm_mark_syscall_x86_checked(&t, 56, 0x00000100ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL,
                                      mock_va_to_pfn_stack_top, 0);
    kwfex_mm_begin_run_x86(&t, 0x300000ULL, 0, 0, 0x401010ULL, 0x1000000ULL,
                           mock_va_to_pfn_stack_top, 0);
    expect_single_event(&t, &cur, KWFEX_INV_UNBIND_ALL_MAPPINGS, 0, ~0ULL, 0);
    assert(t.pgd_multithreaded == 1 && t.pgd_has_unsafe_pending_write == 0);

    // read across mapped 0x3000f00 -> unmapped 0x3001000
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    kwfex_mm_mark_syscall_x86_checked(&t, 0, 3, 0x3000f00ULL, 512, 0, 0, 0x401020ULL, 0x3000f00ULL,
                                      mock_va_to_pfn_stack_top, 0);
    assert(t.pgd_has_unsafe_pending_write == 0);
    assert(t.mt_unmapped_va_count == 1 && t.mt_unmapped_vas[0] == 0x3001000ULL);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    kwfex_mm_begin_run_x86(&t, 0x300000ULL, 0, 64, 0x401020ULL, 0x3000f00ULL,
                           mock_va_to_pfn_stack_top, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // Subsequent valid non-exec read stays filtered (NO permanent storm!)
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    uint64_t g1 = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86_checked(&t, 0, 3, 0x3000000ULL, 64, 0, 0, 0x401020ULL, 0x3000f00ULL,
                                      mock_va_to_pfn_stack_top, 0);
    assert(t.syscall_entry_checked == 1);
    kwfex_mm_begin_run_x86(&t, 0x300000ULL, 0, 64, 0x401020ULL, 0x3000f00ULL,
                           mock_va_to_pfn_stack_top, 0);
    assert(kwfex_mm_epoch(&t).code_gen == g1);

    // 5. on_set_pgd retains mt_pending_write_pfns across PGD A -> B -> A when
    //    departing a multi-threaded pgd with tracked pending writes (C1 W78).
    uint64_t saved_pfn = mock_va_to_pfn_stack_top(0, 0x3000000ULL, &need_flush);
    assert(kwfex_mm_is_mt_pending_write_pfn(&t, saved_pfn) == 1);
    kwfex_mm_on_set_pgd(&t, 0x200000ULL);
    assert(t.pgd_multithreaded == 0);
    assert(t.pgd_has_unsafe_pending_write == 0);
    assert(kwfex_mm_is_mt_pending_write_pfn(&t, saved_pfn) == 1);
    // Switching away from a single-threaded pgd with no new writes resets cleanly on host_reset.
    kwfex_mm_host_reset(&t);
    assert(t.mt_pending_write_pfn_count == 0);
    assert(t.mt_unmapped_va_count == 0);
}

static void test_w34b_unbind_getrusage_ring_and_cross_pgd(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;

    // 1. fork(57) emits KWFEX_INV_UNBIND_ALL_MAPPINGS without bumping coarse_code_gen (vfork(58) shares mm and fails closed).
    kwfex_mm_mark_syscall_x86_checked(&t, 57, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 123, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_UNBIND_ALL_MAPPINGS, 0, ~0ULL, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);

    // 2. clone(56) with CLONE_CHILD_CLEARTID targeting an exec PFN MUST fail closed (Subtest B!).
    kwfex_mm_mark_syscall_x86_checked(&t, 56, 0x00200000ULL, 0x1000000ULL, 0, 0x401004ULL, 0,
                                      0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 124, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 3. clone3(435) stays conservatively fail-closed; 0x700 from step 2 stays tainted in mt_pending_write_pfns.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 1);
    kwfex_mm_cursor_sync(&t, &cur);
    kwfex_mm_mark_syscall_x86_checked(&t, 435, 0x1000000ULL, 88, 0, 0, 0, 0x401010ULL, 0x1000000ULL,
                                      mock_va_to_pfn_wide, 0);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 125, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 4. getrusage(98): safe data filtered, exec PFN fails closed!
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86_checked(&t, 98, 0, 0x1000000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL,
                                      mock_va_to_pfn_wide, 0);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    kwfex_mm_mark_syscall_x86_checked(&t, 98, 0, 0x401000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL,
                                      mock_va_to_pfn_wide, 0);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 5. KWFEX_INV_RING_CAP == 4096 holds a 1,000-event FlushRange burst with overflowed == 0.
    assert(KWFEX_INV_RING_CAP == 4096u);
    kwfex_mm_cursor_sync(&t, &cur);
    for (uint32_t i = 0; i < 1000u; ++i)
        kwfex_mm_on_flush_tlb_range(&t, 0x500000ULL + i * 4096ULL, 0x501000ULL + i * 4096ULL);
    struct kwfex_inv_event batch[256];
    uint32_t drained = 0;
    int ovf = 0;
    while (drained < 1000u) {
        uint32_t n = kwfex_mm_drain_events_preserve_as(&t, &cur, batch, 256u, &ovf);
        assert(!ovf && n > 0u);
        drained += n;
    }
    assert(drained == 1000u);
}

static void test_w35_policy_c_unbind_and_sigframe_targeted(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    assert(kwfex_mm_record_write(&t, 0x800000ULL, 0x800ULL) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    uint64_t as_sw0 = t.count_as_switch;
    uint64_t unbind0 = t.count_unbind_all;

    // 1. kwfex_mm_on_unbind_all_mappings clears exec/write PFNs, emits kind=7, keeps coarse_code_gen & count_as_switch.
    kwfex_mm_on_unbind_all_mappings(&t);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
    assert(kwfex_mm_is_active_write_pfn(&t, 0x800ULL) == 0);
    assert(t.count_unbind_all == unbind0 + 1u);
    assert(t.count_as_switch == as_sw0);
    expect_single_event(&t, &cur, KWFEX_INV_UNBIND_ALL_MAPPINGS, 0, ~0ULL, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);

    // 2. Pure zero-write redirect with pgd_has_unsafe_pending_write == 1 still validates
    //    the stack span and emits targeted per-PFN KWFEX_INV_KERNEL_WRITE (does NOT
    //    poison Subtest F/G1 with 200 full-cache flushes; blocking writes stay fail-closed!).
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    t.pgd_has_unsafe_pending_write = 1;
    kwfex_mm_mark_syscall_x86(&t, 202, 0x800000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);
    assert(t.count_signal_redirect == 0u);
    {
        struct kwfex_inv_event ev[16];
        int ovf = 0;
        uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 16, &ovf);
        assert(!ovf && n == 5u);
        for (uint32_t j = 0; j < n; ++j)
            assert(ev[j].kind == KWFEX_INV_KERNEL_WRITE && ev[j].phys_pfn != 0ULL);
    }

    // 3. Blocking write on unsafe MT pgd MUST STILL fail closed to wildcard KWFEX_INV_KERNEL_WRITE(0).
    t.pgd_multithreaded = 1;
    kwfex_mm_mark_syscall_x86_checked(&t, 0, 3, 0x1000000ULL, 64, 0, 0,
                                      0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 64, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    {
        struct kwfex_inv_event ev[8];
        int ovf = 0;
        uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 8, &ovf);
        assert(!ovf && n >= 1u);
        for (uint32_t j = 0; j < n; ++j)
            assert(ev[j].kind == KWFEX_INV_KERNEL_WRITE && ev[j].phys_pfn == 0ULL);
    }

    // 4. exec_pfn_overflowed == 1 MUST STILL fail closed on sigframe redirect (phys_pfn=0).
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    t.pgd_has_unsafe_pending_write = 0;
    t.exec_pfn_overflowed = 1;
    kwfex_mm_mark_syscall_x86(&t, 202, 0x800000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 1u);
}

static void test_w38_exit_mm_pure_unbind_u1_to_u5(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);

    // U1: fork(57), non-CLONE_VM clone(56), exit(60), exit_group(231) -> pure unbind allowed.
    //     (vfork=58 uses CLONE_VFORK|CLONE_VM -> EXCLUDED per 18:52 Patrol #3097!)
    const uint64_t ok_nrs[] = {57ULL, 60ULL, 231ULL};
    for (unsigned i = 0; i < 3u; ++i) {
        kwfex_mm_mark_syscall_x86(&t, ok_nrs[i], 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 1);
    }
    kwfex_mm_mark_syscall_x86(&t, 56ULL, 0x00000011ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 1);

    // U2/U5: All unsafe / conditional / shared-mm syscalls (incl. vfork=58!) MUST return 0 (conservative kind=2).
    const uint64_t deny_nrs[] = {58ULL, 59ULL, 322ULL, 10ULL, 11ULL, 25ULL, 435ULL, 0ULL, 61ULL};
    for (unsigned i = 0; i < 9u; ++i) {
        kwfex_mm_mark_syscall_x86(&t, deny_nrs[i], 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 0);
    }
    // clone with CLONE_VM (0x100) MUST return 0.
    kwfex_mm_mark_syscall_x86(&t, 56ULL, 0x00000100ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 0);
    // Plain mark_syscall_pending (no record) MUST return 0.
    kwfex_mm_mark_syscall_pending(&t);
    assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 0);

    // U3: Adversarial clear_child_tid pointing at exec PFN 0x700: kw_wrote_user()
    // emits kwfex_mm_on_kernel_write_range(0x700, 0x701), retiring 0x700 synchronously!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 231ULL, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 1);
    kwfex_mm_on_kernel_write_range(&t, 0x700ULL, 0x701ULL);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0x700000ULL, 0x701000ULL, 0x700ULL);
    // AND exit(60)/exit_group(231) MUST STILL fail closed on syscall return (NOT in Cat 1!).
    kwfex_mm_mark_syscall_x86(&t, 231ULL, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    assert(kwfex_mm_on_syscall_return_x86(&t, &t.pending_syscall, 0, 0x401010ULL, 0x1000000ULL,
                                          mock_va_to_pfn_wide, 0) == 1);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // U4: exit_group(231) while pgd_has_unsafe_pending_write or mt_pending_write_overflowed
    // MUST fail closed to 0 (conservative kind=2).
    kwfex_mm_mark_syscall_x86(&t, 231ULL, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    t.pgd_has_unsafe_pending_write = 1;
    assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 0);
    t.pgd_has_unsafe_pending_write = 0;
    t.mt_pending_write_overflowed = 1;
    assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 0);
}

static void test_w39_wait4_sigchld_and_s1_to_s6(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;

    // S1: Single-threaded fork(57) and !CLONE_VM clone(56) MUST NOT set pgd_multithreaded.
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 57, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 10, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(t.pgd_multithreaded == 0);
    kwfex_mm_mark_syscall_x86(&t, 56, 0x00000011ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 12, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(t.pgd_multithreaded == 0);

    // S2: Single-threaded wait4(61) redirected by SIGCHLD with clean non-exec wstatus,
    //     rusage, and stack emits targeted per-PFN kWrite(pfn) only (coarse_code_gen unchanged!).
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 61, 10, 0x1000000ULL, 0, 0x1002000ULL, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);
    assert(t.count_signal_redirect == 0);
    {
        struct kwfex_inv_event ev[16];
        int ovf = 0;
        uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 16, &ovf);
        assert(!ovf && n == 7u); // 5 sigframe pages + 1 wstatus + 1 rusage
        for (uint32_t j = 0; j < n; ++j)
            assert(ev[j].kind == KWFEX_INV_KERNEL_WRITE && ev[j].phys_pfn != 0ULL);
    }

    // S3: wait4(61) redirected onto exec-aliased sigaltstack -> FLUSH_ALL + histogram[0]=1.
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 61, 10, 0x1000000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x402000ULL, 0x3ff000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 1u && t.count_signal_redirect_by_nr[0] == 1u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // S4: wait4(61) with wstatus pointing at exec PFN -> FLUSH_ALL + histogram[0]=2.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 61, 10, 0x401000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 2u && t.count_signal_redirect_by_nr[0] == 2u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // S5: wait4(61) with rusage pointing at exec PFN -> FLUSH_ALL + histogram[0]=3.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 61, 10, 0, 0, 0x401000ULL, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 3u && t.count_signal_redirect_by_nr[0] == 3u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // S6: After clone(CLONE_VM), pgd_multithreaded == 1 so redirected wait4(61) MUST fail closed
    //     to wildcard FLUSH_ALL; other redirected syscalls hit histogram[1..4].
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 56, 0x00000100ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 20, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(t.pgd_multithreaded == 1);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 61, 10, 0x1000000ULL, 0, 0x1002000ULL, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 4u && t.count_signal_redirect_by_nr[0] == 4u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    kwfex_mm_mark_syscall_x86(&t, 130, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    kwfex_mm_mark_syscall_x86(&t, 34, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(t.count_signal_redirect_by_nr[1] == 1u && t.count_signal_redirect_by_nr[2] == 1u);

    // S7 (18:52 Patrol #3097): vfork(58) shares mm (CLONE_VFORK|CLONE_VM) -> MUST flush all
    //     and record active_pgd persistently so A -> B -> A retains pgd_multithreaded == 1!
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 58, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 0);
    kwfex_mm_begin_run_x86(&t, 0xA00000ULL, 0, 33, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(t.pgd_multithreaded == 1);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // Switch A -> B -> A: B stays 0, returning to A MUST restore pgd_multithreaded == 1!
    kwfex_mm_on_set_pgd(&t, 0xB00000ULL);
    assert(t.pgd_multithreaded == 0);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(t.pgd_multithreaded == 1);
    // Redirected wait4(61) after A -> B -> A MUST fail closed to wildcard FLUSH_ALL!
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 61, 33, 0x1000000ULL, 0, 0x1002000ULL, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0xA00000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // S8: mt_pgd_overflowed == 1 forces fail-closed even on fresh PGD C!
    t.mt_pgd_overflowed = 1;
    kwfex_mm_on_set_pgd(&t, 0xC00000ULL);
    assert(t.pgd_multithreaded == 1);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 61, 33, 0x1000000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0xC00000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static void test_w39b_entry_taint_s9(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;

    // S9 (W39b #3108): vfork(58) (and clone(CLONE_VM) / clone3(435)) MUST taint
    // mt_pgds[] and pgd_multithreaded at SYSCALL ENTRY — BEFORE the parent returns!
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    assert(t.pgd_multithreaded == 0);

    // Parent enters vfork(58) — DO NOT call begin_run_x86/return yet!
    kwfex_mm_mark_syscall_x86(&t, 58, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    assert(t.pgd_multithreaded == 1);

    // Simulate child running on PGD A, switching A -> B -> A before parent returns!
    kwfex_mm_on_set_pgd(&t, 0xB00000ULL);
    assert(t.pgd_multithreaded == 0);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(t.pgd_multithreaded == 1);

    // Child/parent redirected wait4(61) on PGD A MUST fail closed to wildcard FLUSH_ALL!
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 61, 99, 0x1000000ULL, 0, 0x1002000ULL, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0xA00000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // Also verify clone(56, CLONE_VM) and clone3(435) taint at entry.
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0xD00000ULL);
    kwfex_mm_mark_syscall_x86(&t, 56, 0x00000100ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    assert(t.pgd_multithreaded == 1);
    kwfex_mm_on_set_pgd(&t, 0xE00000ULL);
    assert(t.pgd_multithreaded == 0);
    kwfex_mm_on_set_pgd(&t, 0xD00000ULL);
    assert(t.pgd_multithreaded == 1);

    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0xF00000ULL);
    kwfex_mm_mark_syscall_x86(&t, 435, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    assert(t.pgd_multithreaded == 1);
    kwfex_mm_on_set_pgd(&t, 0xB00000ULL);
    assert(t.pgd_multithreaded == 0);
    kwfex_mm_on_set_pgd(&t, 0xF00000ULL);
    assert(t.pgd_multithreaded == 1);
}

static void test_w39b_unsafe_pgd_aba_s10(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;

    // S10 (W39b #3108): pgd_has_unsafe_pending_write MUST survive PGD A -> B -> A!
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    // Enter MT via clone(CLONE_VM) and trigger >256-page blocking read -> unsafe on PGD A.
    kwfex_mm_mark_syscall_x86_checked(&t, 56, 0x00000100ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL,
                                      mock_va_to_pfn_wide, 0);
    kwfex_mm_begin_run_x86(&t, 0xA00000ULL, 0, 0, 0x401010ULL, 0x1000000ULL,
                           mock_va_to_pfn_wide, 0);
    kwfex_mm_mark_syscall_x86_checked(&t, 0, 3, 0x1000000ULL, 300ULL * 4096ULL, 0, 0,
                                      0x401020ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(t.pgd_multithreaded == 1);
    assert(t.pgd_has_unsafe_pending_write == 1);

    // Switch A -> B -> A: B stays clean (0), returning to A MUST restore unsafe=1!
    kwfex_mm_on_set_pgd(&t, 0xB00000ULL);
    assert(t.pgd_multithreaded == 0);
    assert(t.pgd_has_unsafe_pending_write == 0);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(t.pgd_multithreaded == 1);
    assert(t.pgd_has_unsafe_pending_write == 1);

    // Unrelated blocking read on A after A -> B -> A MUST still fail closed to FLUSH_ALL!
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86_checked(&t, 0, 4, 0x1004000ULL, 16, 0, 0,
                                      0x401020ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(t.syscall_entry_checked == 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    kwfex_mm_begin_run_x86(&t, 0xA00000ULL, 0, 16, 0x401020ULL, 0x1000000ULL,
                           mock_va_to_pfn_wide, 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // pure unbind on A after A -> B -> A MUST also fail closed (0).
    kwfex_mm_mark_syscall_x86(&t, 231ULL, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    assert(kwfex_mm_is_proven_pure_unbind_syscall(&t) == 0);

    // Direct struct write before on_set_pgd is also captured & restored across A -> B -> A.
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    t.pgd_has_unsafe_pending_write = 1;
    kwfex_mm_on_set_pgd(&t, 0xB00000ULL);
    assert(t.pgd_has_unsafe_pending_write == 0);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(t.pgd_has_unsafe_pending_write == 1);

    // unsafe_pgd_overflowed == 1 fails closed on fresh PGD C too!
    t.unsafe_pgd_overflowed = 1;
    kwfex_mm_on_set_pgd(&t, 0xC00000ULL);
    assert(t.pgd_has_unsafe_pending_write == 1);
}

static void test_w45_nanosleep_rem_null_and_adversarial(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;

    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);

    // 1. nanosleep(35, req, rem=NULL) redirected onto clean non-exec stack ->
    //    targeted per-PFN stack span invalidation only (coarse_code_gen unchanged!).
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 35, 0x1000000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);
    assert(t.count_signal_redirect == 0u);
    {
        struct kwfex_inv_event ev[16];
        int ovf = 0;
        uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 16, &ovf);
        assert(!ovf && n == 5u);
        for (uint32_t j = 0; j < n; ++j)
            assert(ev[j].kind == KWFEX_INV_KERNEL_WRITE && ev[j].phys_pfn != 0ULL);
    }

    // 2. Normal return nanosleep(35, req, rem=NULL) -> filtered (0 flushes).
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86(&t, 35, 0x1000000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 3. nanosleep(35, req, rem=NULL) redirected onto exec-aliased stack -> FLUSH_ALL!
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 35, 0x1000000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x402000ULL, 0x3ff000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 1u && t.count_signal_redirect_by_nr[4] == 1u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 4. nanosleep(35, req, rem!=NULL) redirected -> FLUSH_ALL + histogram[4] (other)!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 35, 0x1000000ULL, 0x1002000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 2u && t.count_signal_redirect_by_nr[4] == 2u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 5. Adversarial nanosleep(35, req, rem -> exec page 0x401000) normal return -> FLUSH_ALL!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 35, 0x1000000ULL, 0x401000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 6. Adversarial nanosleep(35, req, rem -> exec page 0x401000) redirected -> FLUSH_ALL + histogram[4]!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 35, 0x1000000ULL, 0x401000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 3u && t.count_signal_redirect_by_nr[4] == 3u);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static void test_w46_top_nr_diag(void) {
    struct kwfex_mm_tracker t;
    int need_flush = 0;

    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);

    // 1. Clean nanosleep(35, rem=NULL) & single-threaded wait4(61) redirects MUST NOT pollute tables.
    kwfex_mm_mark_syscall_x86(&t, 35, 0x1000000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    kwfex_mm_mark_syscall_x86(&t, 61, 10, 0x1000000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(t.sig_other_top_nrs[0].count == 0u && t.sig_other_overflow_count == 0u);
    assert(t.kwrite_wildcard_top_nrs[0].count == 0u && t.kwrite_wildcard_overflow_count == 0u);

    // 2. 'other' signal redirects: 169 (x2, un-whitelisted), 60 (x1), 35 with rem!=NULL (x1).
    kwfex_mm_mark_syscall_x86(&t, 169, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    kwfex_mm_mark_syscall_x86(&t, 169, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    kwfex_mm_mark_syscall_x86(&t, 60, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    kwfex_mm_mark_syscall_x86(&t, 35, 0x1000000ULL, 0x1002000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(t.sig_other_top_nrs[0].nr == 169ULL && t.sig_other_top_nrs[0].count == 2u);
    assert(t.sig_other_top_nrs[1].nr == 60ULL && t.sig_other_top_nrs[1].count == 1u);
    assert(t.sig_other_top_nrs[2].nr == 35ULL && t.sig_other_top_nrs[2].count == 1u);
    assert(t.sig_other_overflow_count == 0u);
    // All 4 also emitted wildcard kWrite(0) and MUST be recorded in kwrite_wildcard_top_nrs!
    assert(t.kwrite_wildcard_top_nrs[0].nr == 169ULL && t.kwrite_wildcard_top_nrs[0].count == 2u);
    assert(t.kwrite_wildcard_top_nrs[1].nr == 60ULL && t.kwrite_wildcard_top_nrs[1].count == 1u);
    assert(t.kwrite_wildcard_top_nrs[2].nr == 35ULL && t.kwrite_wildcard_top_nrs[2].count == 1u);

    // 3. Normal-return wildcard kWrite(0) from Category 3 (execve=59) & Cat 2 exec-overlap (read=0).
    kwfex_mm_mark_syscall_x86(&t, 59, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_mark_syscall_x86(&t, 0, 3, 0x401000ULL, 8, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 8, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    // rt_sigsuspend(130) redirect hits bucket[1] (NOT sig_other), but DOES emit wildcard kWrite(0).
    kwfex_mm_mark_syscall_x86(&t, 130, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(t.sig_other_top_nrs[3].count == 0u);
    assert(t.kwrite_wildcard_top_nrs[3].nr == 59ULL && t.kwrite_wildcard_top_nrs[3].count == 1u);
    assert(t.kwrite_wildcard_top_nrs[4].nr == 0ULL && t.kwrite_wildcard_top_nrs[4].count == 1u);
    assert(t.kwrite_wildcard_top_nrs[5].nr == 130ULL && t.kwrite_wildcard_top_nrs[5].count == 1u);

    // 4. Overflow past 8 distinct NRs increments overflow_count without corrupting slots.
    for (uint64_t nr = 500ULL; nr < 507ULL; ++nr) {
        kwfex_mm_mark_syscall_x86(&t, nr, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    }
    assert(t.sig_other_overflow_count == 2u); // 3 existing + 5 new = 8 slots; 2 overflow
    assert(t.kwrite_wildcard_overflow_count == 5u); // 6 existing + 2 new = 8 slots; 5 overflow

    // 5. host_reset zeroes both tables cleanly.
    kwfex_mm_host_reset(&t);
    assert(t.sig_other_top_nrs[0].count == 0u && t.sig_other_overflow_count == 0u);
    assert(t.kwrite_wildcard_top_nrs[0].count == 0u && t.kwrite_wildcard_overflow_count == 0u);
}

static void test_w54_sigaltstack_narrowing(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;

    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);

    // 1. sigaltstack(131, ss, old_ss=NULL) normal return -> filtered (0 flushes).
    uint64_t g0 = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86(&t, 131, 0x1000000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 2. sigaltstack(131, ss, old_ss=NULL) redirected onto clean non-exec stack ->
    //    targeted per-PFN stack span invalidation only (coarse_code_gen unchanged!).
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 131, 0x1000000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);
    assert(t.count_signal_redirect == 0u);
    {
        struct kwfex_inv_event ev[16];
        int ovf = 0;
        uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 16, &ovf);
        assert(!ovf && n == 5u);
        for (uint32_t j = 0; j < n; ++j)
            assert(ev[j].kind == KWFEX_INV_KERNEL_WRITE && ev[j].phys_pfn != 0ULL);
    }

    // 3. sigaltstack(131, ss, old_ss=NULL) redirected onto exec-aliased stack -> FLUSH_ALL!
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 131, 0x1000000ULL, 0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x402000ULL, 0x3ff000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 1u && t.count_signal_redirect_by_nr[4] == 1u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 4. sigaltstack(131, ss, old_ss -> clean data page) normal return -> filtered (0 flushes).
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    g0 = kwfex_mm_epoch(&t).code_gen;
    kwfex_mm_mark_syscall_x86(&t, 131, 0x1000000ULL, 0x1002000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).code_gen == g0);

    // 5. Adversarial sigaltstack(131, ss, old_ss -> exec page 0x401000) normal return -> FLUSH_ALL!
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 131, 0x1000000ULL, 0x401000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 6. Adversarial page-crossing old_ss (0x400ff0..0x401007, 24 B straddling into exec 0x401000) -> FLUSH_ALL!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 131, 0x1000000ULL, 0x400ff0ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);

    // 7. sigaltstack(131, ss, old_ss!=NULL) redirected -> FLUSH_ALL + histogram[4] (other)!
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 131, 0x1000000ULL, 0x1002000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 2u && t.count_signal_redirect_by_nr[4] == 2u);
    assert(t.sig_other_top_nrs[0].nr == 131ULL && t.sig_other_top_nrs[0].count == 2u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static void test_w59_readonly_path_syscalls(void) {
    const uint64_t nrs[4] = {87ULL, 90ULL, 92ULL, 280ULL}; // unlink, chmod, chown, utimensat
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;

    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);

    for (unsigned i = 0; i < 4u; ++i) {
        uint64_t nr = nrs[i];

        // 1. Normal return -> filtered (0 flushes).
        uint64_t g0 = kwfex_mm_epoch(&t).code_gen;
        kwfex_mm_mark_syscall_x86(&t, nr, 0x1000000ULL, 0x1002000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
        assert(kwfex_mm_epoch(&t).code_gen == g0);

        // 2. Redirect onto clean non-exec stack -> targeted per-PFN stack invalidation only.
        uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
        kwfex_mm_cursor_sync(&t, &cur);
        kwfex_mm_mark_syscall_x86(&t, nr, 0x1000000ULL, 0x1002000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
        assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);
        assert(t.count_signal_redirect == i);
        {
            struct kwfex_inv_event ev[16];
            int ovf = 0;
            uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 16, &ovf);
            assert(!ovf && n == 5u);
            for (uint32_t j = 0; j < n; ++j)
                assert(ev[j].kind == KWFEX_INV_KERNEL_WRITE && ev[j].phys_pfn != 0ULL);
        }

        // 3. Redirect onto exec-aliased stack -> FLUSH_ALL + sig_other[nr]!
        assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
        kwfex_mm_cursor_sync(&t, &cur);
        coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
        kwfex_mm_mark_syscall_x86(&t, nr, 0x1000000ULL, 0x1002000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x402000ULL, 0x3ff000ULL, mock_va_to_pfn_wide, 0);
        assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
        assert(t.count_signal_redirect == i + 1u && t.count_signal_redirect_by_nr[4] == i + 1u);
        assert(t.sig_other_top_nrs[i].nr == nr && t.sig_other_top_nrs[i].count == 1u);
        assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
        expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
        assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    }
    assert(t.sig_other_overflow_count == 0u);
}


// C2 W63 (nr=15 rt_sigreturn narrowing — pending R sign-off): 5 proof scenarios.
static void test_w63_rt_sigreturn_normal_non_exec_stack(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    // Normal rt_sigreturn restores caller rip/rsp on clean non-exec stack.
    kwfex_mm_mark_syscall_x86(&t, 15, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);
    assert(t.count_signal_redirect == 0u);
    assert(t.kwrite_wildcard_top_nrs[0].count == 0u);
    struct kwfex_inv_event ev[16];
    int ovf = 0;
    uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 16, &ovf);
    assert(!ovf && n == 5u);
    for (uint32_t i = 0; i < n; ++i)
        assert(ev[i].kind == KWFEX_INV_KERNEL_WRITE && ev[i].phys_pfn != 0ULL);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 1);
}

static void test_w63_rt_sigreturn_altstack_restore_exec_stack(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    // Restored uc_stack / chained SA_ONSTACK hitting exec-aliased page 0x3ff000 -> FLUSH_ALL.
    kwfex_mm_mark_syscall_x86(&t, 15, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x402000ULL, 0x3ff000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.count_signal_redirect == 1u && t.count_signal_redirect_by_nr[4] == 1u);
    assert(t.sig_other_top_nrs[0].nr == 15ULL && t.sig_other_top_nrs[0].count == 1u);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static uint64_t mock_va_to_pfn_unmapped(void *opaque, uint64_t va, int *valid) {
    (void)opaque; (void)va;
    *valid = 0;
    return 0ULL;
}

static void test_w63_rt_sigreturn_badframe_fault_unmapped_or_overflow(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    // badframe -> force_sig(SIGSEGV) with unmapped current_rsp -> FLUSH_ALL.
    kwfex_mm_mark_syscall_x86(&t, 15, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x402000ULL, 0xdead000ULL, mock_va_to_pfn_unmapped, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(t.sig_other_top_nrs[0].nr == 15ULL && t.sig_other_top_nrs[0].count == 1u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    // Overflowed exec_pfn set -> FLUSH_ALL even on clean non-exec stack.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    t.exec_pfn_overflowed = 1u;
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 15, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x402000ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static void test_w63_rt_sigreturn_trampoline_smc_and_exec_alias(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    // Unexpected non-redirected return (rip==return_rip && rsp==saved_rsp) MUST still fail closed!
    kwfex_mm_mark_syscall_x86(&t, 15, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    // Chained signal trampoline stack inside exec PFN 0x700 window (0x400000..0x404000) -> FLUSH_ALL.
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 15, 0, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x402000ULL, 0x400000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

static uint64_t mock_va_to_pfn_compat32(void *opaque, uint64_t va, int *valid) {
    (void)opaque;
    if (va >= 0xfffe0000ULL && va < 0xfffe5000ULL) {
        *valid = 1;
        return 0x2000ULL + ((va - 0xfffe0000ULL) >> 12);
    }
    *valid = 0;
    return 0ULL;
}

static void test_w63_rt_sigreturn_compat32_low_addr_stack(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    // 32-bit compat rt_sigreturn onto clean low-4G stack (0xfffe0000) -> targeted per-PFN only.
    kwfex_mm_mark_syscall_x86(&t, 15, 0, 0, 0, 0, 0, 0x08049010ULL, 0xfffd8000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x08049200ULL, 0xfffe0000ULL, mock_va_to_pfn_compat32, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);
    assert(t.count_signal_redirect == 0u);
    struct kwfex_inv_event ev[16];
    int ovf = 0;
    uint32_t n = kwfex_mm_drain_events(&t, &cur, ev, 16, &ovf);
    assert(!ovf && n == 5u);
    for (uint32_t i = 0; i < n; ++i)
        assert(ev[i].kind == KWFEX_INV_KERNEL_WRITE && ev[i].phys_pfn != 0ULL);
    // 32-bit wraparound rsp (0xfffff000 + 16K wraps 64-bit? Test near uint64_t top too) -> FLUSH_ALL.
    kwfex_mm_cursor_sync(&t, &cur);
    coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 15, 0, 0, 0, 0, 0, 0x08049010ULL, 0xfffd8000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x08049200ULL, 0xfffffffffffff000ULL, mock_va_to_pfn_wide, 0);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

// C2 W107: wildcard prctl(157) arg0 option histogram (Step 0 telemetry).
static void test_w107_prctl_wildcard_top_opts(void) {
    struct kwfex_mm_tracker t;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    for (uint32_t i = 0; i < KWFEX_TOP_NR_DIAG_CAP; ++i)
        assert(t.prctl_wildcard_top_opts[i].count == 0u);
    assert(t.prctl_wildcard_overflow_count == 0u);

    // 1. PR_SET_NAME (15) is filtered (return 0) -> must NOT record in either histogram.
    kwfex_mm_mark_syscall_x86(&t, 157, 15, 0x1000000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(t.prctl_wildcard_top_opts[0].count == 0u && t.prctl_wildcard_overflow_count == 0u);
    assert(t.kwrite_wildcard_top_nrs[0].count == 0u);

    // 2. Non-prctl wildcard syscall (arch_prctl=158, ARCH_GET_FS=0x1003) -> only kwrite_wildcard_top_nrs.
    kwfex_mm_mark_syscall_x86(&t, 158, 0x1003ULL, 0x1000000ULL, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    assert(t.kwrite_wildcard_top_nrs[0].nr == 158ULL && t.kwrite_wildcard_top_nrs[0].count == 1u);
    assert(t.prctl_wildcard_top_opts[0].count == 0u);

    // 3. Normal-return wildcard prctl(157) options: 16 x3, 2 x2, 0x53564d41 x1, 40 x1.
    const uint64_t opts[] = { 16ULL, 2ULL, 16ULL, 0x53564d41ULL, 40ULL, 2ULL, 16ULL };
    for (unsigned i = 0; i < (unsigned)(sizeof(opts) / sizeof(opts[0])); ++i) {
        kwfex_mm_mark_syscall_x86(&t, 157, opts[i], 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    }
    assert(t.prctl_wildcard_top_opts[0].nr == 16ULL && t.prctl_wildcard_top_opts[0].count == 3u);
    assert(t.prctl_wildcard_top_opts[1].nr == 2ULL && t.prctl_wildcard_top_opts[1].count == 2u);
    assert(t.prctl_wildcard_top_opts[2].nr == 0x53564d41ULL && t.prctl_wildcard_top_opts[2].count == 1u);
    assert(t.prctl_wildcard_top_opts[3].nr == 40ULL && t.prctl_wildcard_top_opts[3].count == 1u);
    assert(t.prctl_wildcard_overflow_count == 0u);

    // 4. Signal-redirect path on prctl(157, PR_SET_MM=35) must also record arg0.
    kwfex_mm_mark_syscall_x86(&t, 157, 35ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
    assert(t.prctl_wildcard_top_opts[4].nr == 35ULL && t.prctl_wildcard_top_opts[4].count == 1u);
    assert(t.kwrite_wildcard_top_nrs[1].nr == 157ULL && t.kwrite_wildcard_top_nrs[1].count == 8u);

    // 5. Fill remaining 3 slots (total 8) + 3 overflow options using Class-D hard-flush opts -> overflow_count == 3.
    const uint64_t extra[] = { 22ULL, 59ULL, 65ULL, 67ULL, 62ULL, 47ULL };
    for (unsigned i = 0; i < (unsigned)(sizeof(extra) / sizeof(extra[0])); ++i) {
        kwfex_mm_mark_syscall_x86(&t, 157, extra[i], 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
    }
    assert(t.prctl_wildcard_top_opts[5].nr == 22ULL && t.prctl_wildcard_top_opts[5].count == 1u);
    assert(t.prctl_wildcard_top_opts[6].nr == 59ULL && t.prctl_wildcard_top_opts[6].count == 1u);
    assert(t.prctl_wildcard_top_opts[7].nr == 65ULL && t.prctl_wildcard_top_opts[7].count == 1u);
    assert(t.prctl_wildcard_overflow_count == 3u);
    assert(t.kwrite_wildcard_top_nrs[1].nr == 157ULL && t.kwrite_wildcard_top_nrs[1].count == 14u);

    // 6. host_reset zeroes all 8 slots and overflow cleanly.
    kwfex_mm_host_reset(&t);
    for (uint32_t i = 0; i < KWFEX_TOP_NR_DIAG_CAP; ++i)
        assert(t.prctl_wildcard_top_opts[i].count == 0u);
    assert(t.prctl_wildcard_overflow_count == 0u);
}

// C2 W108: opt-in Class-B zero-write prctl(157) whitelist (default OFF).
static void test_w108_prctl_class_b_allowlist(void) {
    static const uint64_t class_b[] = {
        1ULL, 3ULL, 4ULL, 7ULL, 8ULL, 13ULL, 14ULL, 21ULL, 23ULL, 24ULL,
        27ULL, 28ULL, 29ULL, 30ULL, 31ULL, 32ULL, 33ULL, 34ULL, 36ULL, 38ULL,
        39ULL, 41ULL, 42ULL, 46ULL, 52ULL, 53ULL, 56ULL, 57ULL, 58ULL, 66ULL,
        68ULL, 0x59616d61ULL
    };
    static const uint64_t must_flush[] = {
        // Class-D mandatory hard flush (per #4287) + unknown + high-32 alias:
        35ULL, 22ULL, 0x53564d41ULL, 59ULL, 65ULL, 67ULL, 62ULL, 47ULL,
        43ULL, 44ULL, 55ULL, 45ULL, 50ULL, 51ULL, 63ULL, 64ULL, 54ULL, 60ULL,
        61ULL, 69ULL, 70ULL, 0ULL, 17ULL, 71ULL, 0x100000001ULL, 0x10000000fULL,
        // Class-C pointer writes (kept fail-closed by Class-B whitelist):
        2ULL, 16ULL, 37ULL, 40ULL, 0x41555856ULL, 5ULL, 9ULL, 11ULL, 19ULL, 25ULL, 26ULL
    };
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);

    for (unsigned i = 0; i < (unsigned)(sizeof(class_b) / sizeof(class_b[0])); ++i) {
        uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
        uint64_t filt0 = t.count_syscall_filtered;
        uint64_t kw0 = t.count_kernel_write;
        kwfex_mm_mark_syscall_x86(&t, 157, class_b[i], 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
#ifdef KWFEX_PRCTL_CLASS_B_ALLOWLIST
        assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse0);
        assert(t.count_syscall_filtered == filt0 + 1u);
        assert(t.count_kernel_write == kw0);
#else
        (void)filt0;
        assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
        assert(t.count_kernel_write == kw0 + 1u);
        assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
#endif
    }

    // All Class-D, Class-C, unknown, and high-32 aliased options MUST hard-flush (5u)
    // regardless of whether KWFEX_PRCTL_CLASS_B_ALLOWLIST is enabled.
    for (unsigned i = 0; i < (unsigned)(sizeof(must_flush) / sizeof(must_flush[0])); ++i) {
        uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
        uint64_t kw0 = t.count_kernel_write;
        kwfex_mm_cursor_sync(&t, &cur);
        kwfex_mm_mark_syscall_x86(&t, 157, must_flush[i], 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, 0, 0x401010ULL, 0x1000000ULL, mock_va_to_pfn_wide, 0);
        assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
        assert(t.count_kernel_write == kw0 + 1u);
        expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    }

    // Signal-redirect on a Class-B option (PR_GET_DUMPABLE=3) MUST still fail closed (5u).
    {
        uint64_t coarse0 = kwfex_mm_epoch(&t).coarse_code_gen;
        kwfex_mm_cursor_sync(&t, &cur);
        kwfex_mm_mark_syscall_x86(&t, 157, 3ULL, 0, 0, 0, 0, 0x401010ULL, 0x1000000ULL);
        kwfex_mm_begin_run_x86(&t, 0x100000ULL, 0, -4, 0x401200ULL, 0x1010000ULL, mock_va_to_pfn_wide, 0);
        assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse0);
        expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    }
}


static void test_w132_data_page_fastpath(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    int need_flush = 0;

    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_exec_va_may_overlap(&t, 0x800000ULL, 0x802000ULL) == 0);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    assert(kwfex_mm_record_write(&t, 0x800000ULL, 0x900ULL) == 0);
    assert(kwfex_mm_exec_va_may_overlap(&t, 0x401000ULL, 0x402000ULL) == 1);
    assert(kwfex_mm_exec_va_may_overlap(&t, 0x800000ULL, 0x801000ULL) == 0);
    assert(kwfex_mm_exec_va_may_overlap(&t, 0x800000ULL, 0x800000ULL + 65ULL * 4096ULL) == 1);

    // Pure-data kernel_write_range on PFN 0x901 MUST emit KWFEX_INV_KERNEL_WRITE
    // AND preserve exec_pfns + active_write_pfns!
    kwfex_mm_cursor_sync(&t, &cur);
    kwfex_mm_on_kernel_write_range(&t, 0x901ULL, 0x902ULL);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0x901000ULL, 0x902000ULL, 0x901ULL);
    assert(t.count_kwrite_range_data_kept == 1ULL);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 1);
    assert(kwfex_mm_is_active_write_pfn(&t, 0x900ULL) == 1);

    // Straddling range [0x6fe, 0x702) hitting exec PFN 0x700 MUST clear both tables!
    kwfex_mm_cursor_sync(&t, &cur);
    kwfex_mm_on_kernel_write_range(&t, 0x6feULL, 0x702ULL);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0x6fe000ULL, 0x702000ULL, 0x6feULL);
    assert(t.count_kwrite_range_data_kept == 1ULL);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
    assert(kwfex_mm_is_active_write_pfn(&t, 0x900ULL) == 0);
    assert(kwfex_mm_exec_va_may_overlap(&t, 0x401000ULL, 0x402000ULL) == 1);

    // >64-page range MUST fail closed and clear exec_pfns even if disjoint.
    assert(kwfex_mm_record_exec(&t, 0x402000ULL, 0x701ULL, 0, &need_flush) == 0);
    kwfex_mm_cursor_sync(&t, &cur);
    kwfex_mm_on_kernel_write_range(&t, 0x1000ULL, 0x1041ULL);
    assert(kwfex_mm_is_exec_pfn(&t, 0x701ULL) == 0);
    assert(t.count_kwrite_range_data_kept == 1ULL);

    // exec_pfn_overflowed MUST fail closed and clear tables.
    assert(kwfex_mm_record_exec(&t, 0x403000ULL, 0x702ULL, 0, &need_flush) == 0);
    t.exec_pfn_overflowed = 1u;
    kwfex_mm_on_kernel_write_range(&t, 0x905ULL, 0x906ULL);
    assert(t.exec_pfn_overflowed == 0u);
    assert(t.exec_pfn_count == 0u);
    assert(t.count_kwrite_range_data_kept == 1ULL);

    // Bloom overflow MUST fail closed to 1.
    t.exec_va_bloom_overflowed = 1u;
    assert(kwfex_mm_exec_va_may_overlap(&t, 0x800000ULL, 0x801000ULL) == 1);

    // set_pgd, unbind_all_mappings, and flush_tlb_all all clear Bloom cleanly.
    kwfex_mm_on_set_pgd(&t, 0x200000ULL);
    assert(t.exec_va_bloom_count == 0u && t.exec_va_bloom_overflowed == 0u);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_on_unbind_all_mappings(&t);
    assert(t.exec_va_bloom_count == 0u && t.exec_va_bloom_overflowed == 0u);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    kwfex_mm_on_flush_tlb_all(&t);
    assert(t.exec_va_bloom_count == 0u && t.exec_va_bloom_overflowed == 0u);
}


static uint64_t w133_xorshift64(uint64_t *st) {
    uint64_t x = *st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *st = x;
    return x;
}

static void test_w133_exec_va_bloom_randomized_stress(void) {
    // 1000+ randomized ops comparing kwfex_mm_exec_va_may_overlap() against an
    // exact ground-truth VA page set (proving 0 false negatives across resets,
    // overflows, straddling ranges, and kernel_write_range calls).
    enum { GT_CAP = 1024 };
    uint64_t gt_pages[GT_CAP];
    uint32_t gt_len = 0;
    struct kwfex_mm_tracker t;
    int need_flush = 0;
    uint64_t rng = 0xc2133000deadbeefULL;
    uint32_t true_pos = 0, false_pos = 0, true_neg = 0, false_neg = 0;
    uint32_t kw_kept = 0, kw_cleared = 0;

    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);

    for (uint32_t step = 0; step < 1500u; ++step) {
        uint64_t r = w133_xorshift64(&rng);
        uint32_t op = (uint32_t)(r % 100u);
        if (op < 35u) {
            // record_exec on VA page in [0, 2048) (biased to mix small + saturated AS)
            uint64_t vpage = 0x400ULL + (w133_xorshift64(&rng) % 1024ULL);
            uint64_t pfn = 0x1000ULL + (w133_xorshift64(&rng) % 512ULL);
            (void)kwfex_mm_record_exec(&t, vpage << 12, pfn, 0, &need_flush);
            int seen = 0;
            for (uint32_t i = 0; i < gt_len; ++i) {
                if (gt_pages[i] == vpage) { seen = 1; break; }
            }
            if (!seen && gt_len < GT_CAP)
                gt_pages[gt_len++] = vpage;
        } else if (op < 75u) {
            // Query random VA range [s, s + pages) and verify 0 false negatives
            uint64_t v0 = 0x400ULL + (w133_xorshift64(&rng) % 1200ULL);
            uint64_t np = 1ULL + (w133_xorshift64(&rng) % 8ULL);
            if ((w133_xorshift64(&rng) % 50u) == 0u) np = 65ULL;
            int gt_hit = 0;
            for (uint32_t i = 0; i < gt_len && !gt_hit; ++i) {
                if (gt_pages[i] >= v0 && gt_pages[i] < v0 + np)
                    gt_hit = 1;
            }
            int got = kwfex_mm_exec_va_may_overlap(&t, v0 << 12, (v0 + np) << 12);
            if (gt_hit && !got) ++false_neg;
            else if (gt_hit && got) ++true_pos;
            else if (!gt_hit && got) ++false_pos;
            else ++true_neg;
            assert(false_neg == 0u);
        } else if (op < 92u) {
            // kernel_write_range MUST keep Bloom conservative (never clear gt_pages)
            uint64_t p0 = 0x1000ULL + (w133_xorshift64(&rng) % 700ULL);
            uint64_t np = 1ULL + (w133_xorshift64(&rng) % 4ULL);
            uint64_t before = t.count_kwrite_range_data_kept;
            kwfex_mm_on_kernel_write_range(&t, p0, p0 + np);
            if (t.count_kwrite_range_data_kept > before) ++kw_kept;
            else ++kw_cleared;
        } else if (op < 95u) {
            kwfex_mm_on_set_pgd(&t, 0x100000ULL + ((uint64_t)(step + 1u) << 12));
            gt_len = 0;
        } else if (op < 98u) {
            kwfex_mm_on_unbind_all_mappings(&t);
            gt_len = 0;
        } else {
            kwfex_mm_on_flush_tlb_all(&t);
            gt_len = 0;
        }
    }
    assert(false_neg == 0u);
    assert(true_pos > 0u && true_neg > 0u && kw_kept > 0u && kw_cleared > 0u);
    printf("W133_BLOOM_STRESS_OK ops=1500 tp=%u tn=%u fp=%u fn=%u kw_kept=%u kw_clr=%u\n",
           true_pos, true_neg, false_pos, false_neg, kw_kept, kw_cleared);
}


static uint64_t h3_w370_mock_va_to_pfn(void *opaque, uint64_t va, int *out_valid) {
    uint64_t mapped_exec = opaque ? *(const uint64_t *)opaque : 0ULL;
    if ((va & KWFEX_MM_PAGE_MASK) == 0x3000000ULL) {
        *out_valid = 1;
        return 0x900ULL;
    }
    if (mapped_exec && (va & KWFEX_MM_PAGE_MASK) == 0x4000000ULL) {
        *out_valid = 1;
        return 0x700ULL;
    }
    *out_valid = 0;
    return 0ULL;
}

static void test_h3_w370_mt_aba_preserves_pending_writes(void) {
    struct kwfex_mm_tracker t;
    int need_flush = 0;
    uint64_t mapped_exec = 0ULL;
    kwfex_mm_init(&t);

    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    kwfex_mm_mark_syscall_x86(&t, 56, 0x00000100ULL, 0, 0, 0, 0,
                              0x401010ULL, 0x1000000ULL);
    assert(t.pgd_multithreaded == 1u);

    kwfex_mm_mark_syscall_x86_checked(&t, 0, 3, 0x3000000ULL, 4096ULL, 0, 0,
                                      0x401020ULL, 0x1000000ULL,
                                      h3_w370_mock_va_to_pfn, &mapped_exec);
    assert(kwfex_mm_is_mt_pending_write_pfn(&t, 0x900ULL) == 1);

    kwfex_mm_on_set_pgd(&t, 0xB00000ULL);
    assert(t.pgd_multithreaded == 0u);
    assert(kwfex_mm_is_mt_pending_write_pfn(&t, 0x900ULL) == 1);

    /* Return leg B -> A must retain A's in-flight blocking-write PFNs. */
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(t.pgd_multithreaded == 1u);
    assert(kwfex_mm_is_mt_pending_write_pfn(&t, 0x900ULL) == 1);
    assert(kwfex_mm_record_exec(&t, 0x3000000ULL, 0x900ULL, 0, &need_flush) == 1);

    kwfex_mm_host_reset(&t);
    assert(t.mt_pending_write_pfn_count == 0u);
    assert(t.mt_unmapped_va_count == 0u);
    assert(t.mt_pending_write_overflowed == 0u);
}

static void test_h3_w370_mt_abca_preserves_unmapped_va(void) {
    struct kwfex_mm_tracker t;
    uint64_t mapped_exec = 0ULL;
    kwfex_mm_init(&t);

    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    kwfex_mm_mark_syscall_x86(&t, 58, 0, 0, 0, 0, 0,
                              0x401010ULL, 0x1000000ULL);
    assert(t.pgd_multithreaded == 1u);

    kwfex_mm_mark_syscall_x86_checked(&t, 0, 3, 0x4000000ULL, 4096ULL, 0, 0,
                                      0x401020ULL, 0x1000000ULL,
                                      h3_w370_mock_va_to_pfn, &mapped_exec);
    assert(t.mt_unmapped_va_count == 1u);

    kwfex_mm_on_set_pgd(&t, 0xB00000ULL);
    kwfex_mm_on_set_pgd(&t, 0xC00000ULL);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(t.mt_unmapped_va_count == 1u);
}

static void test_h3_w370_drain_preserve_as_max_events_zero(void) {
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    struct kwfex_inv_event ev;
    int overflowed = 1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t saved_seq = cur.last_seq;
    uint64_t saved_as = cur.last_as_id;

    kwfex_mm_on_set_pgd(&t, 0x200000ULL);
    assert(t.code_gen > saved_seq);

    assert(kwfex_mm_drain_events_preserve_as(&t, &cur, NULL, 0u, &overflowed) == 0u);
    assert(overflowed == 0);
    assert(cur.last_seq == saved_seq);
    assert(cur.last_as_id == saved_as);

    assert(kwfex_mm_drain_events_preserve_as(&t, &cur, &ev, 1u, &overflowed) == 1u);
    assert(overflowed == 0);
    assert(cur.last_seq == saved_seq + 1ULL);
}

static uint64_t h3_w406_mock_va_to_pfn(void *opaque, uint64_t va, int *out_valid) {
    (void)opaque;
    uint64_t page = va & KWFEX_MM_PAGE_MASK;
    if (page == 0x400000ULL) { *out_valid = 1; return 0x400ULL; }
    if (page == 0x500000ULL) { *out_valid = 1; return 0x500ULL; }
    *out_valid = 0;
    return 0ULL;
}

static void test_h3_w406_clone_pidfd_and_fork_redirect(void) {
    const uint64_t CLONE_PIDFD = 0x00001000ULL;
    int need_flush = 0;
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    struct kwfex_inv_event ev;
    int ov = 0;

    /* clone(CLONE_PIDFD) targeting an exec page must fail closed (kWrite). */
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(kwfex_mm_record_exec(&t, 0x400000ULL, 0x400ULL, 0, &need_flush) == 0);
    uint64_t coarse_before = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_cursor_sync(&t, &cur);
    struct kwfex_syscall_record sc = {
        .nr = 56ULL, .arg0 = CLONE_PIDFD | 17ULL, .arg2 = 0x400000ULL,
        .return_rip = 0x400100ULL, .saved_rsp = 0x500000ULL,
    };
    assert(kwfex_mm_on_syscall_return_x86(&t, &sc, 42, 0x400100ULL, 0x500000ULL,
                                          h3_w406_mock_va_to_pfn, NULL) == 1);
    assert(kwfex_mm_drain_events(&t, &cur, &ev, 1u, &ov) == 1u);
    assert(ov == 0 && ev.kind == KWFEX_INV_KERNEL_WRITE);
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse_before);
    assert(kwfex_mm_is_mt_pending_write_pfn(&t, 0x400ULL) == 1);

    /* clone(CLONE_PIDFD) targeting a valid non-exec page records its PFN and unbinds cleanly. */
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(kwfex_mm_record_exec(&t, 0x400000ULL, 0x400ULL, 0, &need_flush) == 0);
    coarse_before = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_cursor_sync(&t, &cur);
    sc.arg2 = 0x500000ULL;
    assert(kwfex_mm_on_syscall_return_x86(&t, &sc, 42, 0x400100ULL, 0x500000ULL,
                                          h3_w406_mock_va_to_pfn, NULL) == 0);
    assert(kwfex_mm_drain_events(&t, &cur, &ev, 1u, &ov) == 1u);
    assert(ov == 0 && ev.kind == KWFEX_INV_UNBIND_ALL_MAPPINGS);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse_before);
    assert(kwfex_mm_is_mt_pending_write_pfn(&t, 0x500ULL) == 1);

    /* Signal redirect / child-runs-first on fork(57), clone(56), clone3(435) must fail closed. */
    const uint64_t nrs[3] = {57ULL, 56ULL, 435ULL};
    for (unsigned i = 0; i < 3u; ++i) {
        kwfex_mm_init(&t);
        kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
        assert(kwfex_mm_record_exec(&t, 0x400000ULL, 0x400ULL, 0, &need_flush) == 0);
        coarse_before = kwfex_mm_epoch(&t).coarse_code_gen;
        kwfex_mm_cursor_sync(&t, &cur);
        if (nrs[i] == 435ULL)
            t.pending_clone3_entry_ok = 1u;
        struct kwfex_syscall_record rsc = {
            .nr = nrs[i], .arg0 = (nrs[i] == 56ULL) ? 17ULL : 0ULL,
            .return_rip = 0x400100ULL, .saved_rsp = 0x500000ULL,
        };
        assert(kwfex_mm_on_syscall_return_x86(&t, &rsc, 42, 0x400900ULL, 0x400000ULL,
                                              h3_w406_mock_va_to_pfn, NULL) == 1);
        assert(kwfex_mm_drain_events(&t, &cur, &ev, 1u, &ov) == 1u);
        assert(ov == 0 && ev.kind == KWFEX_INV_KERNEL_WRITE);
        assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse_before);
    }

    /* Non-redirected fork(57) still unbinds cleanly. */
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0xA00000ULL);
    assert(kwfex_mm_record_exec(&t, 0x400000ULL, 0x400ULL, 0, &need_flush) == 0);
    coarse_before = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_cursor_sync(&t, &cur);
    struct kwfex_syscall_record fsc = {
        .nr = 57ULL, .return_rip = 0x400100ULL, .saved_rsp = 0x500000ULL,
    };
    assert(kwfex_mm_on_syscall_return_x86(&t, &fsc, 42, 0x400100ULL, 0x500000ULL,
                                          h3_w406_mock_va_to_pfn, NULL) == 0);
    assert(kwfex_mm_drain_events(&t, &cur, &ev, 1u, &ov) == 1u);
    assert(ov == 0 && ev.kind == KWFEX_INV_UNBIND_ALL_MAPPINGS);
    assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse_before);
}

struct sysinfo_test_map {
    uint64_t second_pfn;
    int second_valid;
    unsigned first_lookups;
    unsigned second_lookups;
};

static uint64_t sysinfo_test_va_to_pfn(void *opaque, uint64_t va, int *valid) {
    struct sysinfo_test_map *map = (struct sysinfo_test_map *)opaque;
    uint64_t page = va & KWFEX_MM_PAGE_MASK;
    *valid = 0;
    if (page == 0x800000ULL) {
        ++map->first_lookups;
        *valid = 1;
        return 0x800ULL;
    }
    if (page == 0x801000ULL) {
        ++map->second_lookups;
        *valid = map->second_valid;
        return map->second_pfn;
    }
    return 0;
}

// sysinfo(99) writes the complete x86-64 112-byte struct, including when a
// copy_to_user fault has already written a prefix. The executable PFN is
// mapped at a different VA from the output, so checking only VA is insufficient.
static void check_sysinfo_output(uint64_t output, int64_t ret,
                                 uint64_t second_pfn, int second_valid,
                                 int redirect_rip, int redirect_rsp,
                                 int have_mapper, int overflow,
                                 int expect_safe, int expect_second) {
    const uint64_t rip = 0x401010ULL, rsp = 0x7ff000ULL;
    struct kwfex_mm_tracker t;
    struct kwfex_inv_cursor cur;
    struct sysinfo_test_map map = {second_pfn, second_valid, 0u, 0u};
    int need_flush = -1;
    kwfex_mm_init(&t);
    kwfex_mm_on_set_pgd(&t, 0x100000ULL);
    assert(kwfex_mm_record_exec(&t, 0x401000ULL, 0x700ULL, 0, &need_flush) == 0);
    assert(need_flush == 0);
    if (overflow) t.exec_pfn_overflowed = 1u;
    kwfex_mm_cursor_sync(&t, &cur);
    uint64_t coarse = kwfex_mm_epoch(&t).coarse_code_gen;
    kwfex_mm_mark_syscall_x86(&t, 99ULL, output, 0, 0, 0, 0, rip, rsp);
    kwfex_mm_begin_run_x86(&t, 0x100000ULL, NULL, ret,
                          rip + (redirect_rip ? 1ULL : 0ULL),
                          rsp - (redirect_rsp ? 8ULL : 0ULL),
                          have_mapper ? sysinfo_test_va_to_pfn : NULL, &map);
#ifdef KWFEX_BOUNDED_SYSINFO
    if (expect_second) {
        assert(map.first_lookups > 0u);
        assert(map.second_lookups > 0u);
    }
#else
    (void)expect_safe;
    (void)expect_second;
#endif
#ifdef KWFEX_BOUNDED_SYSINFO
    if (expect_safe) {
        assert(kwfex_mm_epoch(&t).coarse_code_gen == coarse);
        assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 1);
        assert(t.count_syscall_filtered == 1u);
        return;
    }
#endif
    assert(kwfex_mm_epoch(&t).coarse_code_gen > coarse);
    assert(t.count_syscall_filtered == 0u);
    expect_single_event(&t, &cur, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    assert(kwfex_mm_is_exec_pfn(&t, 0x700ULL) == 0);
}

static void test_bounded_sysinfo(void) {
    const uint64_t page = 0x800000ULL;
    const uint64_t cross_last_byte = page + 4096ULL - 111ULL;
    // Exactly 112 bytes fit on the first page; moving forward by one byte
    // puts only the final byte on the second page.
    check_sysinfo_output(page + 4096ULL - 112ULL, 0, 0x700ULL, 1,
                         0, 0, 1, 0, 1, 0);
    check_sysinfo_output(cross_last_byte, 0, 0x801ULL, 1,
                         0, 0, 1, 0, 1, 1);
    // A second-page alias of code, or an unmapped second page, must hard flush.
    check_sysinfo_output(cross_last_byte, 0, 0x700ULL, 1,
                         0, 0, 1, 0, 0, 1);
    check_sysinfo_output(cross_last_byte, 0, 0, 0,
                         0, 0, 1, 0, 0, 1);
    // A negative return can follow a partial write; never use it as a
    // zero-length write. An unexpected positive return cannot hide the tail.
    check_sysinfo_output(cross_last_byte, -14, 0x700ULL, 1,
                         0, 0, 1, 0, 0, 0);
    check_sysinfo_output(cross_last_byte, -14, 0, 0,
                         0, 0, 1, 0, 0, 0);
    check_sysinfo_output(cross_last_byte, 1, 0x700ULL, 1,
                         0, 0, 1, 0, 0, 0);
    // Null/unmapped, noncanonical, wrapping, missing translation and PFN
    // overflow all fail closed. A changed RIP/RSP indicates a redirect.
    check_sysinfo_output(0, -14, 0, 0, 0, 0, 1, 0, 0, 0);
    check_sysinfo_output(0xffff800000000000ULL, -14, 0, 0,
                         0, 0, 1, 0, 0, 0);
    check_sysinfo_output(~0ULL - 50ULL, -14, 0, 0, 0, 0, 1, 0, 0, 0);
    check_sysinfo_output(page, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    check_sysinfo_output(page, 0, 0, 0, 0, 0, 1, 1, 0, 0);
    check_sysinfo_output(page, 0, 0, 0, 1, 0, 1, 0, 0, 0);
    check_sysinfo_output(page, 0, 0, 0, 0, 1, 1, 0, 0, 0);
}

int main(void) {
    test_fork_cow();
    test_mprotect_rw_rx_rw();
    test_munmap_remap_same_va();
    test_writable_alias_different_va();
    test_pgd_switch_and_reuse();
    test_kernel_write_and_flush_all_barrier();
    test_ring_and_pfn_overflow_and_reset();
    test_order_b_precached_write_alias();
    test_active_write_pfn_overflow();
    test_cross_as_shared_pfn_global_epoch();
    test_syscall_filter_cat1_and_cat2();
    test_syscall_filter_fail_closed();
    test_glibc_blender_syscalls_and_noncanonical();
    test_exit_and_signal_redirect_fail_closed();
    test_m3_m4_hotpath_filter();
    test_exec_pfn_capacity_scaling();
    test_preserve_as_drain_and_coarse_gen();
    test_fcntl_wait4_sendfile_vfs_filter();
    test_socket_connect_filter_and_fail_closed();
    test_poll_ppoll_separated_and_tiocswinsz();
    test_patrol1340_pure_futex_switch_safe_stack();
    test_patrol1340_sigframe_on_rwx_or_alias_stack_fails_closed();
    test_patrol1340_multithreaded_blocking_read_fails_closed();
    test_patrol1340_98_page_and_conservative_syscalls();
    test_patrol1340_stack_top_unmapped_boundary();
    test_w32_mt_checked_blocking_writes();
    test_w34b_unbind_getrusage_ring_and_cross_pgd();
    test_w35_policy_c_unbind_and_sigframe_targeted();
    test_w38_exit_mm_pure_unbind_u1_to_u5();
    test_w39_wait4_sigchld_and_s1_to_s6();
    test_w39b_entry_taint_s9();
    test_w39b_unsafe_pgd_aba_s10();
    test_w45_nanosleep_rem_null_and_adversarial();
    test_w46_top_nr_diag();
    test_w54_sigaltstack_narrowing();
    test_w59_readonly_path_syscalls();
    test_w63_rt_sigreturn_normal_non_exec_stack();
    test_w63_rt_sigreturn_altstack_restore_exec_stack();
    test_w63_rt_sigreturn_badframe_fault_unmapped_or_overflow();
    test_w63_rt_sigreturn_trampoline_smc_and_exec_alias();
    test_w63_rt_sigreturn_compat32_low_addr_stack();
    test_w107_prctl_wildcard_top_opts();
    test_w108_prctl_class_b_allowlist();
    test_w132_data_page_fastpath();
    test_w133_exec_va_bloom_randomized_stress();
    test_h3_w370_mt_aba_preserves_pending_writes();
    test_h3_w370_mt_abca_preserves_unmapped_va();
    test_h3_w370_drain_preserve_as_max_events_zero();
    test_h3_w406_clone_pidfd_and_fork_redirect();
    test_bounded_sysinfo();
    puts("PASS: mm_invalidation (50/50 scenarios)");
    return 0;
}
