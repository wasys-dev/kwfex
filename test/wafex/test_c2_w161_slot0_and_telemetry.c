// SPDX-License-Identifier: MIT
// C2 W161 host test: abi10_lookup slot-0 fast path + multi-CPU slots 1..7,
// unknown/NULL cpu rejection, and W158 coalescedRangeMerges=13 telemetry pattern.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include "abi10_mm_glue.h"

static uint32_t g_helper_flushes;
void WafexFlushExternalMemoryTlb(void) {}
static void on_flush(void *ud, void *frame) { (void)ud; (void)frame; ++g_helper_flushes; }

int main(void) {
    int cpus[KWFEX_ABI10_MAX_CPUS];
    int dummy_frame = 1;
    int extra_cpu = 999;
    assert(kwfex_abi10_init() == KWFEX_ABI10_MAX_CPUS);
    for (uint32_t i = 0; i < KWFEX_ABI10_MAX_CPUS; ++i) {
        cpus[i] = (int)(i + 1);
        assert(kwfex_abi10_register_cpu(&cpus[i], 0x100000000ULL) == (int)i);
    }
    assert(kwfex_abi10_register_cpu(&extra_cpu, 0x100000000ULL) == -1);
    assert(kwfex_abi10_tracker(NULL) == NULL);
    assert(kwfex_abi10_tracker(&extra_cpu) == NULL);
    for (uint32_t i = 0; i < KWFEX_ABI10_MAX_CPUS; ++i) {
        assert(kwfex_abi10_tracker(&cpus[i]) != NULL);
        for (uint32_t j = i + 1; j < KWFEX_ABI10_MAX_CPUS; ++j)
            assert(kwfex_abi10_tracker(&cpus[i]) != kwfex_abi10_tracker(&cpus[j]));
    }
    kwfex_abi10_set_frame(&cpus[0], &dummy_frame);
    kwfex_abi10_set_memory_flush_hook(on_flush, NULL);
    kwfex_abi10_set_pgd(&cpus[0], 0x1000ULL);
    struct kwfex_mm_tracker *t0 = kwfex_abi10_tracker(&cpus[0]);
    int nf = 0;
    (void)kwfex_mm_record_exec(t0, 0x400000ULL, 0x400ULL, 0, &nf);

    // W158 telemetry parity pattern: 14 contiguous non-exec pages -> exactly 13 merges.
    for (uint64_t i = 0; i < 14ULL; ++i) {
        kwfex_abi10_flush_tlb_range(&cpus[0], 0x800000ULL + i * 4096ULL,
                                    0x800000ULL + (i + 1ULL) * 4096ULL);
    }
    assert(kwfex_abi10_coalesced_range_merges(&cpus[0]) == 13ULL);
    assert(kwfex_abi10_coalesced_range_merges(&cpus[7]) == 0ULL);
    kwfex_abi10_flush_tlb_range(&cpus[7], 0xA00000ULL, 0xA01000ULL);
    kwfex_abi10_flush_tlb_range(&cpus[7], 0xA01000ULL, 0xA02000ULL);
    assert(kwfex_abi10_coalesced_range_merges(&cpus[7]) == 1ULL);
    assert(kwfex_abi10_coalesced_range_merges(&cpus[0]) == 13ULL);

    assert(kwfex_abi10_flush_pending_range(&cpus[0]) == 1);
#ifdef KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP
    assert(kwfex_mm_bloom_skip_hits(t0) == 1ULL);
#else
    assert(kwfex_mm_bloom_skip_hits(t0) == 0ULL);
#endif
    assert(kwfex_abi10_flush_pending_range(&cpus[7]) == 1);
    assert(kwfex_abi10_flush_pending_range(&cpus[0]) == 0);

    struct timespec ts0, ts1;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    uint64_t acc = 0;
    for (int i = 0; i < 1000000; ++i)
        acc += kwfex_abi10_coalesced_range_merges(&cpus[0]);
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    assert(acc == 13000000ULL);
    double ms = (ts1.tv_sec - ts0.tv_sec) * 1000.0 + (ts1.tv_nsec - ts0.tv_nsec) / 1e6;
    printf("C2_W161_SLOT0_TELEMETRY_PASS merges_c0=13 merges_c7=1 bloom=%llu ms_1m=%.2f\n",
           (unsigned long long)kwfex_mm_bloom_skip_hits(t0), ms);
    return 0;
}
