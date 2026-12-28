// SPDX-License-Identifier: MIT
#include <assert.h>
#include <stdio.h>
#include "abi10_mm_glue.h"

static unsigned isa_full_flushes;

void WafexFlushExternalMemoryTlb(void) {}

static void isa_flush_all(void *cpu) {
    assert(cpu != 0);
    ++isa_full_flushes;
}

static void setup_cpu(void *cpu) {
    struct kwfex_abi10_isa_ops ops = {0};
    ops.flush_tlb_all = isa_flush_all;
    assert(kwfex_abi10_init() == KWFEX_ABI10_MAX_CPUS);
    assert(kwfex_abi10_register_cpu(cpu, 0) == 0);
    kwfex_abi10_set_isa_ops(&ops);
    kwfex_abi10_set_pgd(cpu, 0x1000ULL);
}

static void test_targeted_toggle_and_fail_closed(void) {
    static int cpu;
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event events[4];
    int overflow = 0;
    struct kwfex_mm_tracker *tracker;

    setup_cpu(&cpu);
    tracker = kwfex_abi10_tracker(&cpu);
    assert(tracker != 0);
    kwfex_mm_cursor_sync(tracker, &cursor);
    uint64_t coarse = kwfex_mm_epoch(tracker).coarse_code_gen;
    kwfex_mm_set_signal14_targeted(0u);
    kwfex_abi10_flush_tlb_mm(&cpu);
    uint32_t n = kwfex_mm_drain_events_preserve_as(
        tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1u && events[0].kind == KWFEX_INV_FLUSH_ALL);
    assert(kwfex_mm_epoch(tracker).coarse_code_gen > coarse);

    setup_cpu(&cpu);
    tracker = kwfex_abi10_tracker(&cpu);
    kwfex_mm_cursor_sync(tracker, &cursor);
    coarse = kwfex_mm_epoch(tracker).coarse_code_gen;
    kwfex_mm_set_signal14_targeted(1u);
    kwfex_abi10_flush_tlb_mm(&cpu);
    n = kwfex_mm_drain_events_preserve_as(
        tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1u &&
           events[0].kind == KWFEX_INV_UNBIND_ALL_MAPPINGS);
    assert(kwfex_mm_epoch(tracker).coarse_code_gen == coarse);
    assert(tracker->count_inv_reason[KWFEX_INV_REASON_SCOPED_TLB_MM] == 1u);

    setup_cpu(&cpu);
    tracker = kwfex_abi10_tracker(&cpu);
    kwfex_mm_cursor_sync(tracker, &cursor);
    tracker->pgd_has_unsafe_pending_write = 1u;
    coarse = kwfex_mm_epoch(tracker).coarse_code_gen;
    kwfex_abi10_flush_tlb_mm(&cpu);
    n = kwfex_mm_drain_events_preserve_as(
        tracker, &cursor, events, 4, &overflow);
    assert(!overflow && n == 1u && events[0].kind == KWFEX_INV_FLUSH_ALL);
    assert(kwfex_mm_epoch(tracker).coarse_code_gen > coarse);
    assert(isa_full_flushes == 3u);
    kwfex_mm_set_signal14_targeted(0u);
}

int main(void) {
    test_targeted_toggle_and_fail_closed();
    puts("ABI10_MM_SCOPE_PASS");
    return 0;
}
