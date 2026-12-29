// SPDX-License-Identifier: MIT
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "abi10_mm_glue.h"

static unsigned physical_invalidations;
static unsigned memory_flushes;
static unsigned tlb_flushes;
static uint64_t last_pfn_start;
static uint64_t last_pfn_end;
static int mapping_valid = 1;

void WafexFlushExternalMemoryTlb(void) { ++tlb_flushes; }

static uint32_t invalidate_phys(void *opaque, uint64_t first, uint64_t end) {
    (void)opaque;
    ++physical_invalidations;
    last_pfn_start = first;
    last_pfn_end = end;
    return 1u;
}

static void flush_memory(void *opaque, void *frame) {
    (void)opaque;
    assert(frame != 0);
    ++memory_flushes;
}

static int validate_mapping(void *cpu, uint64_t asid, uint64_t va,
                            uint64_t pfn) {
    assert(cpu != 0 && asid != 0 && va != 0 && pfn == 0xabcULL);
    return mapping_valid;
}

static void test_abi_default_off_and_pre_store(void) {
    static int cpu;
    static int frame;
    assert(kwfex_abi10_init() == KWFEX_ABI10_MAX_CPUS);
    assert(kwfex_abi10_register_cpu(&cpu, 0x100000ULL) == 0);
    kwfex_abi10_set_phys_invalidate_hook(invalidate_phys, 0);
    kwfex_abi10_set_memory_flush_hook(flush_memory, 0);
    kwfex_abi10_set_frame(&cpu, &frame);
    kwfex_abi10_set_mtrack_mapping_validate_hook(validate_mapping);

    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(&cpu);
    assert(tracker != 0);
    const uint64_t asid = tracker->active_as_id;
    const uint64_t va = 0x401000ULL;
    const uint64_t pfn = 0xabcULL;
    struct kwfex_mtrack_page_desc_v1 desc;
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, va, pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &desc));
    // Build default is OFF, and a stale/incomplete descriptor cannot arm.
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 0u);

    kwfex_abi10_mtrack_enable(&cpu, 1u);
    kwfex_abi10_mtrack_set_writer_hooks(&cpu, KWFEX_MTRACK_WRITER_ALL);
    kwfex_abi10_mtrack_set_wafex_barrier_ready(&cpu, 1u);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(last_pfn_start == pfn && last_pfn_end == pfn + 1u);

    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    const uint64_t old_content_gen = desc.content_gen;
    uint64_t token = 0ULL;
    assert(kwfex_abi10_code_write_begin(
        &cpu, asid, va + 3u, pfn, desc.mapping_gen, desc.content_gen,
        1u, 1u, &token) == KWFEX_GUARD_RETRY_ONCE);
    assert(token != 0ULL && last_pfn_start == pfn && last_pfn_end == pfn + 1u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_WRITE_PENDING &&
           desc.content_gen > old_content_gen);
    assert(kwfex_abi10_code_write_commit(
        &cpu, token, asid, va + 3u, pfn, desc.mapping_gen,
        1u, 1u) == KWFEX_GUARD_RETRY_ONCE);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_CODE_GUARD &&
           desc.content_gen > old_content_gen);

    // Linux writer bridge invalidates the exact PFN before the caller mutates.
    const uint64_t host = 0x100000ULL + (pfn << 12) + 8ULL;
    assert(kwfex_abi10_kernel_write_begin(&cpu, host, 1ULL));
    assert(last_pfn_start == pfn && last_pfn_end == pfn + 1ULL);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);

    // A broad kernel write span cannot take the exact-PFN shortcut; KWFEX
    // uses the full fail-closed physical invalidation before returning.
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, va, pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &desc));
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_abi10_kernel_write_begin(
        &cpu, host, 65ULL * 4096ULL));
    assert(last_pfn_start == 0ULL && last_pfn_end == UINT64_MAX);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);

    // A full mapping proof can re-arm after the kernel write completed.
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, va, pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &desc));
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);

    // KWSHM becomes active before attach returns: all tracked code is
    // invalidated and the PFN cannot be guarded for the export lifetime.
    const uint64_t before_export_gen = desc.content_gen;
    kwfex_abi10_mtrack_kwshm_export_change(&cpu, 1);
    assert(tracker->mtrack_kwshm_exports == 1u);
    assert(last_pfn_start == 0ULL && last_pfn_end == UINT64_MAX);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           desc.content_gen > before_export_gen);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 0u);
    const uint64_t before_export_end = desc.content_gen;
    kwfex_abi10_mtrack_kwshm_export_change(&cpu, -1);
    assert(tracker->mtrack_kwshm_exports == 0u);
    assert(last_pfn_start == 0ULL && last_pfn_end == UINT64_MAX);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.content_gen > before_export_end &&
           desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, va, pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &desc));
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);

    const uint64_t before_mapping_gen = desc.mapping_gen;
    kwfex_abi10_mtrack_mapping_changed(
        &cpu, 0x100000ULL + (pfn << 12), 4096ULL);
    assert(last_pfn_start == pfn && last_pfn_end == pfn + 1u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.mapping_gen > before_mapping_gen &&
           desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, va, pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &desc));
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);

    // Failed mapping revalidation drops the guard before returning to Wafex.
    mapping_valid = 0;
    assert(kwfex_abi10_code_write_begin(
        &cpu, asid, va + 4u, pfn, desc.mapping_gen, desc.content_gen,
        1u, 1u, &token) == KWFEX_GUARD_REJECT);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);
    assert(physical_invalidations >= 3u && memory_flushes > 0u);
    kwfex_abi10_mtrack_enable(&cpu, 0u);
    mapping_valid = 1;
}

int main(void) {
    test_abi_default_off_and_pre_store();
    puts("ABI10_MTRACK_PASS");
    return 0;
}
