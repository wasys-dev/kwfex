// SPDX-License-Identifier: MIT
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "abi10_mm_glue.h"
#include <wafex/WafexExternalMMMTrack.h>

static unsigned physical_invalidations;
static unsigned memory_flushes;
static unsigned tlb_flushes;
static uint64_t last_pfn_start;
static uint64_t last_pfn_end;
static int mapping_valid = 1;
static uint64_t last_validated_va;
static uint64_t invalidation_pfns[32];
static uint32_t invalidation_log_count;
static uint8_t *watched_bytes;
static uint8_t watched_expected[4];
static uint32_t watched_len;

void WafexFlushExternalMemoryTlb(void) { ++tlb_flushes; }

static uint32_t invalidate_phys(void *opaque, uint64_t first, uint64_t end) {
    (void)opaque;
    if (watched_bytes)
        for (uint32_t i = 0; i < watched_len; ++i)
            assert(watched_bytes[i] == watched_expected[i]);
    ++physical_invalidations;
    last_pfn_start = first;
    last_pfn_end = end;
    if (end == first + 1ULL && invalidation_log_count < 32u)
        invalidation_pfns[invalidation_log_count++] = first;
    return 1u;
}

static void flush_memory(void *opaque, void *frame) {
    (void)opaque;
    assert(frame != 0);
    ++memory_flushes;
}

static int validate_mapping(void *cpu, uint64_t asid, uint64_t va,
                            uint64_t pfn) {
    assert(cpu != 0 && asid != 0 && va != 0 && pfn != 0 &&
           pfn != UINT64_MAX);
    last_validated_va = va;
    return mapping_valid;
}

static void prepare_ready_cpu(void *cpu, void *frame, uint64_t phys_base) {
    assert(kwfex_abi10_init() == KWFEX_ABI10_MAX_CPUS);
    assert(kwfex_abi10_register_cpu(cpu, phys_base) == 0);
    kwfex_abi10_set_phys_invalidate_hook(invalidate_phys, 0);
    kwfex_abi10_set_memory_flush_hook(flush_memory, 0);
    kwfex_abi10_set_frame(cpu, frame);
    kwfex_abi10_set_mtrack_mapping_validate_hook(validate_mapping);
    kwfex_abi10_mtrack_enable(cpu, 1u);
    kwfex_abi10_mtrack_set_writer_hooks(cpu, KWFEX_MTRACK_WRITER_ALL);
    kwfex_abi10_mtrack_set_wafex_capabilities(cpu, KWFEX_MTRACK_READY_ALL);
    kwfex_abi10_mtrack_set_wafex_barrier_ready(cpu, 1u);
    assert(kwfex_abi10_mtrack_barrier_ready(cpu) == 1u);
}

static void record_rwx_page(void *cpu, uint64_t asid, uint64_t va,
                            uint64_t pfn,
                            struct kwfex_mtrack_page_desc_v1 *desc) {
    assert(kwfex_abi10_mtrack_record_mapping(
        cpu, asid, va, pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, desc));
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

    kwfex_abi10_mtrack_set_writer_hooks(&cpu, KWFEX_MTRACK_WRITER_ALL);
    kwfex_abi10_mtrack_set_wafex_capabilities(&cpu, KWFEX_MTRACK_READY_ALL);
    kwfex_abi10_mtrack_set_wafex_barrier_ready(&cpu, 1u);
    kwfex_abi10_mtrack_enable(&cpu, 1u);
    assert(kwfex_abi10_mtrack_barrier_ready(&cpu) == 1u);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(last_pfn_start == pfn && last_pfn_end == pfn + 1u);

    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    const uint64_t old_content_gen = desc.content_gen;
    uint64_t token = 0ULL;
    assert(kwfex_abi10_code_write_begin(
        &cpu, asid, va + 3u, pfn, desc.mapping_gen, desc.content_gen,
        1u, KWFEX_MTRACK_ACCESS_SCALAR, &token) ==
        KWFEX_ABI10_GUARD_RETRY_ONCE);
    assert(tracker->mtrack_last_write_begin_path_reason ==
           KWFEX_MTRACK_BEGIN_PATH_RETRY_ARMED);
    assert(tracker->mtrack_last_tracker_begin_reject_reason ==
           KWFEX_MTRACK_TRACKER_REJECT_NONE);
    assert(token != 0ULL && last_pfn_start == pfn && last_pfn_end == pfn + 1u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_WRITE_PENDING &&
           desc.content_gen > old_content_gen);
    assert(kwfex_abi10_code_write_commit(
        &cpu, token, asid, va + 3u, pfn, desc.mapping_gen,
        1u, KWFEX_MTRACK_ACCESS_SCALAR) == KWFEX_ABI10_GUARD_RETRY_ONCE);
    assert(tracker->mtrack_write_begin_calls == 1u &&
           tracker->mtrack_write_commit_calls == 1u &&
           tracker->mtrack_write_retries == 2u &&
           tracker->mtrack_grants_revoked > 0u);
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
        1u, KWFEX_MTRACK_ACCESS_SCALAR, &token) == KWFEX_ABI10_GUARD_REJECT);
    assert(tracker->mtrack_last_write_begin_path_reason ==
           KWFEX_MTRACK_BEGIN_PATH_MAPPING_REVALIDATE);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);
    assert(physical_invalidations >= 3u && memory_flushes > 0u);
    kwfex_abi10_mtrack_enable(&cpu, 0u);
    mapping_valid = 1;
}

static void test_empty_tracker_write_begin_is_transient(void) {
    static int cpu;
    static int frame;
    prepare_ready_cpu(&cpu, &frame, 0x180000ULL);
    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(&cpu);
    assert(tracker != 0 && tracker->mtrack_page_count == 0u);
    struct kwfex_mtrack_page_desc_v1 absent = {0};
    assert(!kwfex_abi10_mtrack_describe(
        &cpu, tracker->active_as_id, 0x401000ULL, &absent));
    const uint64_t invalidations_before = physical_invalidations;
    uint64_t token = UINT64_MAX;
    assert(kwfex_abi10_code_write_begin(
        &cpu, tracker->active_as_id, 0x401123ULL, 0xabcULL, 0u, 0u, 1u,
        KWFEX_MTRACK_ACCESS_SCALAR, &token) ==
        KWFEX_ABI10_GUARD_TRANSIENT);
    assert(token == 0ULL && tracker->mtrack_page_count == 0u &&
           tracker->mtrack_write_begin_calls == 1u &&
           tracker->mtrack_write_begin_no_guard == 1u &&
           physical_invalidations == invalidations_before);
}

static void test_barrier_ready_requires_all_four_inputs(void) {
    static int cpu;
    static int frame;
    assert(kwfex_abi10_init() == KWFEX_ABI10_MAX_CPUS);
    assert(kwfex_abi10_register_cpu(&cpu, 0x200000ULL) == 0);
    kwfex_abi10_set_frame(&cpu, &frame);
    kwfex_abi10_set_phys_invalidate_hook(invalidate_phys, 0);
    kwfex_abi10_set_mtrack_mapping_validate_hook(validate_mapping);
    kwfex_abi10_mtrack_enable(&cpu, 1u);
    kwfex_abi10_mtrack_set_writer_hooks(&cpu, KWFEX_MTRACK_WRITER_ALL);

    // Old/mixed compiler or executor artifacts and link-only presence cannot
    // set ready. Each missing attestation independently keeps the gate shut.
    for (uint32_t bit = 0; bit < 4u; ++bit) {
        const uint32_t caps = KWFEX_MTRACK_READY_ALL & ~(1u << bit);
        kwfex_abi10_mtrack_set_wafex_capabilities(&cpu, caps);
        kwfex_abi10_mtrack_set_wafex_barrier_ready(&cpu, 1u);
        assert(kwfex_abi10_mtrack_barrier_ready(&cpu) == 0u);
    }
    kwfex_abi10_mtrack_set_wafex_capabilities(&cpu, 0u);
    kwfex_abi10_mtrack_set_wafex_barrier_ready(&cpu, 1u);
    assert(kwfex_abi10_mtrack_barrier_ready(&cpu) == 0u);

    // Even an all-bits claim is rejected without the live mapping callbacks.
    kwfex_abi10_mtrack_set_wafex_capabilities(&cpu, KWFEX_MTRACK_READY_ALL);
    kwfex_abi10_set_mtrack_mapping_validate_hook(0);
    kwfex_abi10_mtrack_set_wafex_barrier_ready(&cpu, 1u);
    assert(kwfex_abi10_mtrack_barrier_ready(&cpu) == 0u);
    kwfex_abi10_set_mtrack_mapping_validate_hook(validate_mapping);

    // The complete four-part handshake succeeds, then any lost Linux writer
    // hook synchronously drops ready again.
    kwfex_abi10_mtrack_set_writer_hooks(&cpu, KWFEX_MTRACK_WRITER_ALL);
    kwfex_abi10_mtrack_set_wafex_barrier_ready(&cpu, 1u);
    assert(kwfex_abi10_mtrack_barrier_ready(&cpu) == 1u);
    kwfex_abi10_mtrack_set_writer_hooks(
        &cpu, KWFEX_MTRACK_WRITER_ALL & ~(1u << 5));
    assert(kwfex_abi10_mtrack_barrier_ready(&cpu) == 0u);
}

static void test_opt_in_activation_is_fail_closed(void) {
    static int cpu;
    static int frame;
    assert(kwfex_abi10_init() == KWFEX_ABI10_MAX_CPUS);
    assert(kwfex_abi10_register_cpu(&cpu, 0x280000ULL) == 0);
    kwfex_abi10_set_frame(&cpu, &frame);
    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(&cpu);
    assert(tracker && tracker->mtrack_enabled == 0u &&
           tracker->mtrack_wafex_barrier_ready == 0u);
    assert(!kwfex_abi10_mtrack_global_opt_in_ready());

    // Old/mixed compiler mode or an unverified executor readback is rejected.
    assert(!kwfex_abi10_mtrack_activate_opt_in(&cpu, 0u, 1u));
    assert(!kwfex_abi10_mtrack_activate_opt_in(&cpu, 1u, 0u));

    kwfex_abi10_set_phys_invalidate_hook(invalidate_phys, 0);
    kwfex_abi10_set_mtrack_mapping_validate_hook(validate_mapping);
    assert(kwfex_abi10_mtrack_global_opt_in_ready());
    kwfex_abi10_mtrack_set_writer_hooks(
        &cpu, KWFEX_MTRACK_WRITER_ALL & ~(1u << 4));
    assert(!kwfex_abi10_mtrack_activate_opt_in(&cpu, 1u, 1u));
    assert(tracker->mtrack_enabled == 0u &&
           tracker->mtrack_wafex_barrier_ready == 0u);

    kwfex_abi10_mtrack_set_writer_hooks(&cpu, KWFEX_MTRACK_WRITER_ALL);
    assert(kwfex_abi10_mtrack_opt_in_ready(&cpu));
    assert(kwfex_abi10_mtrack_activate_opt_in(&cpu, 1u, 1u));
    assert(tracker->mtrack_enabled == 1u &&
           kwfex_abi10_mtrack_barrier_ready(&cpu) == 1u);
}

static void test_cross_page_pre_store_span(void) {
    static int cpu;
    static int frame;
    prepare_ready_cpu(&cpu, &frame, 0x300000ULL);
    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(&cpu);
    assert(tracker != 0);
    const uint64_t asid = tracker->active_as_id;
    const uint64_t page0 = 0x400000ULL;
    const uint64_t page1 = 0x401000ULL;
    const uint64_t cross_va = page0 + 0xfffULL;
    const uint64_t pfn0 = 0x301ULL;
    const uint64_t pfn1 = 0x302ULL;
    struct kwfex_mtrack_page_desc_v1 d0, d1, alias;
    uint64_t token = 99ULL;
    uint8_t bytes[2] = {0x31u, 0x42u};

    // TRANSIENT -> RO_CODE_GUARD: the second page is revoked before a
    // cross-page store can be allowed to proceed transiently.
    record_rwx_page(&cpu, asid, page0, pfn0, &d0);
    record_rwx_page(&cpu, asid, page1, pfn1, &d1);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn1, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page1, &d1));
    const uint64_t page1_gen = d1.content_gen;
    invalidation_log_count = 0u;
    watched_bytes = bytes;
    watched_len = 2u;
    watched_expected[0] = bytes[0];
    watched_expected[1] = bytes[1];
    assert(kwfex_abi10_code_write_begin(
        &cpu, asid, cross_va, pfn0, d0.mapping_gen, d0.content_gen, 2u,
        KWFEX_MTRACK_ACCESS_SCALAR, &token) ==
        KWFEX_ABI10_GUARD_TRANSIENT);
    assert(token == 0ULL && invalidation_log_count == 1u &&
           invalidation_pfns[0] == pfn1);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page1, &d1));
    assert(d1.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           d1.content_gen > page1_gen);
    watched_bytes = 0;

    // RO_CODE_GUARD -> TRANSIENT: the first page is revoked, and the
    // transient second page is still validated before the span returns.
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, page0, pfn0,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &d0));
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, page1, pfn1,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &d1));
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn0, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page0, &d0));
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page1, &d1));
    invalidation_log_count = 0u;
    assert(kwfex_abi10_code_write_begin(
        &cpu, asid, cross_va, pfn0, d0.mapping_gen, d0.content_gen, 2u,
        KWFEX_MTRACK_ACCESS_VECTOR, &token) ==
        KWFEX_ABI10_GUARD_TRANSIENT);
    assert(token == 0ULL && invalidation_log_count == 1u &&
           invalidation_pfns[0] == pfn0);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page0, &d0));
    assert(d0.flags == KWFEX_MTRACK_PAGE_TRANSIENT);

    // A guarded PFN on page 2 can have an alias elsewhere. It is invalidated
    // exactly once and every recorded alias becomes transient.
    const uint64_t alias_va = 0x700000ULL;
    const uint64_t alias_pfn = 0x303ULL;
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, page0, pfn0,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &d0));
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, page1, alias_pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &d1));
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, alias_va, alias_pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &alias));
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, alias_pfn, 2u, KWFEX_MTRACK_PROOF_REQUIRED) == 2u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page0, &d0));
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page1, &d1));
    invalidation_log_count = 0u;
    assert(kwfex_abi10_code_write_begin(
        &cpu, asid, cross_va, pfn0, d0.mapping_gen, d0.content_gen, 2u,
        KWFEX_MTRACK_ACCESS_MEMOP, &token) ==
        KWFEX_ABI10_GUARD_TRANSIENT);
    assert(invalidation_log_count == 1u &&
           invalidation_pfns[0] == alias_pfn);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page1, &d1));
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, alias_va, &alias));
    assert(d1.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           alias.flags == KWFEX_MTRACK_PAGE_TRANSIENT);

    // An unresolved second page rejects before the caller can mutate either
    // original byte. The known first-page guard is retired fail-closed.
    const uint64_t fault_page0 = 0x500000ULL;
    const uint64_t fault_pfn = 0x304ULL;
    record_rwx_page(&cpu, asid, fault_page0, fault_pfn, &d0);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, fault_pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, fault_page0, &d0));
    bytes[0] = 0x53u;
    bytes[1] = 0x64u;
    watched_expected[0] = bytes[0];
    watched_expected[1] = bytes[1];
    watched_bytes = bytes;
    watched_len = 2u;
    token = 77ULL;
    const enum kwfex_abi10_guard_result rejected =
        kwfex_abi10_code_write_begin(
            &cpu, asid, fault_page0 + 0xfffULL, fault_pfn,
            d0.mapping_gen, d0.content_gen, 2u,
            KWFEX_MTRACK_ACCESS_SCALAR, &token);
    if (rejected != KWFEX_ABI10_GUARD_REJECT) {
        bytes[0] = 0xffu;
        bytes[1] = 0xeeu;
    }
    assert(rejected == KWFEX_ABI10_GUARD_REJECT && token == 0ULL &&
           bytes[0] == 0x53u && bytes[1] == 0x64u);
    watched_bytes = 0;
}

static void test_v1_bridge_translation_and_unaligned_describe(void) {
    static int cpu;
    static int frame;
    prepare_ready_cpu(&cpu, &frame, 0x400000ULL);
    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(&cpu);
    assert(tracker != 0);
    const uint64_t asid = tracker->active_as_id;
    const uint64_t va_page = 0x600000ULL;
    const uint64_t pfn = 0x401ULL;
    struct kwfex_mtrack_page_desc_v1 desc;
    struct WafexExternalMMPageDescV1 wire_desc = {0};
    record_rwx_page(&cpu, asid, va_page, pfn, &desc);
    assert(kwfex_code_describe_page_v1(
               &frame, va_page + 0x37ULL, &wire_desc) == 1);
    assert(wire_desc.va_page == va_page && wire_desc.asid == asid &&
           wire_desc.phys_pfn == pfn && wire_desc.reserved == 0u);
    assert(kwfex_abi10_mtrack_access_kind_valid(KWFEX_MTRACK_ACCESS_SCALAR));
    assert(kwfex_abi10_mtrack_access_kind_valid(KWFEX_MTRACK_ACCESS_VECTOR));
    assert(kwfex_abi10_mtrack_access_kind_valid(KWFEX_MTRACK_ACCESS_ATOMIC));
    assert(kwfex_abi10_mtrack_access_kind_valid(KWFEX_MTRACK_ACCESS_MEMOP));
    assert(kwfex_abi10_mtrack_access_kind_valid(KWFEX_MTRACK_ACCESS_KERNEL));
    assert(!kwfex_abi10_mtrack_access_kind_valid(0u));
    assert(!kwfex_abi10_mtrack_access_kind_valid(6u));

    uint64_t token = 0ULL;
    assert(kwfex_code_write_begin_v1(
        &frame, asid, va_page + 9ULL, pfn, desc.mapping_gen,
        desc.content_gen, 1u, WAFEX_MTRACK_ACCESS_SCALAR, &token) ==
        WAFEX_MTRACK_GUARD_TRANSIENT);
    assert(token == 0ULL);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_code_describe_page_v1(&frame, va_page, &wire_desc) == 1);
    assert(wire_desc.flags == WAFEX_MTRACK_PAGE_CODE_GUARD);
    assert(kwfex_code_write_begin_v1(
        &frame, asid, va_page + 9ULL, pfn, wire_desc.mapping_gen,
        wire_desc.content_gen, 1u, WAFEX_MTRACK_ACCESS_ATOMIC, &token) ==
        WAFEX_MTRACK_GUARD_RETRY_ONCE);
    assert(token != 0ULL);
    assert(last_validated_va == va_page + 9ULL);
    assert(kwfex_code_describe_page_v1(&frame, va_page, &wire_desc) == 1);
    assert(wire_desc.flags == WAFEX_MTRACK_PAGE_WRITE_PENDING);
    assert(kwfex_code_write_commit_v1(
        &frame, token, asid, va_page + 9ULL, pfn, desc.mapping_gen, 1u,
        WAFEX_MTRACK_ACCESS_ATOMIC) == WAFEX_MTRACK_GUARD_RETRY_ONCE);
    assert(kwfex_code_describe_page_v1(&frame, va_page, &wire_desc) == 1);
    assert(wire_desc.flags == WAFEX_MTRACK_PAGE_CODE_GUARD);

    assert(kwfex_code_write_begin_v1(
        &frame, asid, va_page + 9ULL, pfn, wire_desc.mapping_gen,
        wire_desc.content_gen, 1u, WAFEX_MTRACK_ACCESS_VECTOR, &token) ==
        WAFEX_MTRACK_GUARD_RETRY_ONCE);
    assert(token != 0ULL);
    assert(kwfex_code_write_commit_v1(
        &frame, token, asid, va_page + 9ULL, pfn, desc.mapping_gen, 1u,
        WAFEX_MTRACK_ACCESS_VECTOR) == WAFEX_MTRACK_GUARD_RETRY_ONCE);

    // The C1 wire spelling MEMOP=4 maps explicitly to KWFEX's MEMOP=4.
    assert(kwfex_code_describe_page_v1(&frame, va_page, &wire_desc) == 1);
    assert(kwfex_code_write_begin_v1(
        &frame, asid, va_page + 9ULL, pfn, desc.mapping_gen,
        wire_desc.content_gen, 1u, WAFEX_MTRACK_ACCESS_MEMOP, &token) ==
        WAFEX_MTRACK_GUARD_RETRY_ONCE);
    assert(token != 0ULL);
    assert(kwfex_code_write_commit_v1(
        &frame, token, asid, va_page + 9ULL, pfn, desc.mapping_gen, 1u,
        WAFEX_MTRACK_ACCESS_MEMOP) == WAFEX_MTRACK_GUARD_RETRY_ONCE);

    // The fdfe5489 wire header names KERNEL=5; malformed values reject and
    // the internal path retires any known guarded PFN fail-closed.
    assert(kwfex_code_describe_page_v1(&frame, va_page, &wire_desc) == 1);
    assert(kwfex_code_write_begin_v1(
        &frame, asid, va_page + 9ULL, pfn, desc.mapping_gen,
        wire_desc.content_gen, 1u, WAFEX_MTRACK_ACCESS_KERNEL, &token) ==
        WAFEX_MTRACK_GUARD_RETRY_ONCE);
    assert(token != 0ULL);
    assert(kwfex_code_write_commit_v1(
        &frame, token, asid, va_page + 9ULL, pfn, desc.mapping_gen, 1u,
        WAFEX_MTRACK_ACCESS_KERNEL) == WAFEX_MTRACK_GUARD_RETRY_ONCE);
    assert(kwfex_code_write_commit_v1(
        &frame, token, asid, va_page + 9ULL, pfn, desc.mapping_gen, 1u,
        WAFEX_MTRACK_ACCESS_KERNEL) == WAFEX_MTRACK_GUARD_TRANSIENT);
    token = UINT64_MAX;
    assert(kwfex_code_write_begin_v1(
        &frame, asid, va_page + 9ULL, pfn, desc.mapping_gen,
        wire_desc.content_gen, 1u, WAFEX_MTRACK_ACCESS_INVALID, &token) ==
        WAFEX_MTRACK_GUARD_REJECT);
    assert(token == 0ULL);
    token = UINT64_MAX;
    assert(kwfex_code_write_begin_v1(
        &frame, asid, va_page + 9ULL, pfn, desc.mapping_gen,
        wire_desc.content_gen, 1u, 6u, &token) == WAFEX_MTRACK_GUARD_REJECT);
    assert(token == 0ULL);

    // A frame that is not uniquely registered never resolves to a CPU.
    assert(kwfex_code_describe_page_v1((void *)(uintptr_t)0x1234u,
                                       va_page + 1ULL, &wire_desc) == -1);
}

static void test_v1_late_stale_generation_retirement(void) {
    static int cpu;
    static int frame;
    prepare_ready_cpu(&cpu, &frame, 0x500000ULL);
    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(&cpu);
    assert(tracker != 0);
    const uint64_t asid = tracker->active_as_id;
    const uint64_t va_page = 0xa00000ULL;
    const uint64_t pfn = 0x501ULL;
    struct kwfex_mtrack_page_desc_v1 internal;
    struct WafexExternalMMPageDescV1 before = {0};
    struct WafexExternalMMPageDescV1 after = {0};
    record_rwx_page(&cpu, asid, va_page, pfn, &internal);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_code_describe_page_v1(
        &frame, va_page + 0x5aULL, &before) == 1);
    assert(before.va_page == va_page &&
           before.flags == WAFEX_MTRACK_PAGE_CODE_GUARD);

    uint8_t bytes[1] = {0x71u};
    watched_bytes = bytes;
    watched_len = 1u;
    watched_expected[0] = bytes[0];
    uint64_t token = 0ULL;
    assert(kwfex_code_write_begin_v1(
        &frame, asid, va_page + 0x5aULL, pfn, before.mapping_gen,
        before.content_gen, 1u, WAFEX_MTRACK_ACCESS_SCALAR, &token) ==
        WAFEX_MTRACK_GUARD_RETRY_ONCE);
    assert(token != 0ULL && last_validated_va == va_page + 0x5aULL);
    bytes[0] = 0x72u;
    watched_bytes = 0;
    assert(kwfex_code_write_commit_v1(
        &frame, token, asid, va_page + 0x5aULL, pfn,
        before.mapping_gen, 1u, WAFEX_MTRACK_ACCESS_SCALAR) ==
        WAFEX_MTRACK_GUARD_RETRY_ONCE);
    assert(kwfex_code_describe_page_v1(&frame, va_page, &after) == 1);
    assert(after.content_gen > before.content_gen &&
           after.flags == WAFEX_MTRACK_PAGE_CODE_GUARD);

    // A compile-time descriptor used after the committed write is stale.
    // The wire bridge must reject it and retire the old guarded PFN.
    token = UINT64_MAX;
    assert(kwfex_code_write_begin_v1(
        &frame, asid, va_page + 0x5aULL, pfn, before.mapping_gen,
        before.content_gen, 1u, WAFEX_MTRACK_ACCESS_SCALAR, &token) ==
        WAFEX_MTRACK_GUARD_REJECT);
    assert(token == 0ULL);
    assert(kwfex_code_describe_page_v1(&frame, va_page, &after) == 1);
    assert(after.flags == WAFEX_MTRACK_PAGE_TRANSIENT &&
           after.content_gen > before.content_gen);
}

static void test_v1_cross_page_wire_calls(void) {
    static int cpu;
    static int frame;
    prepare_ready_cpu(&cpu, &frame, 0x600000ULL);
    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(&cpu);
    assert(tracker != 0);
    const uint64_t asid = tracker->active_as_id;
    const uint64_t page0 = 0xc00000ULL;
    const uint64_t page1 = 0xc01000ULL;
    const uint64_t cross_va = page0 + 0xfffULL;
    const uint64_t pfn0 = 0x601ULL;
    const uint64_t pfn1 = 0x602ULL;
    struct kwfex_mtrack_page_desc_v1 d0, d1, alias;
    struct WafexExternalMMPageDescV1 wire0 = {0};
    uint8_t bytes[2] = {0x21u, 0x32u};
    uint64_t token = UINT64_MAX;

    // The first page is transient and the second page guarded. The wire API
    // validates the full byte span and revokes the second PFN before return.
    record_rwx_page(&cpu, asid, page0, pfn0, &d0);
    record_rwx_page(&cpu, asid, page1, pfn1, &d1);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn1, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_code_describe_page_v1(&frame, cross_va + 1ULL, &wire0) == 1);
    assert(wire0.va_page == page1 && wire0.phys_pfn == pfn1);
    assert(kwfex_code_describe_page_v1(&frame, page0 + 7ULL, &wire0) == 1);
    assert(wire0.va_page == page0 && wire0.phys_pfn == pfn0);
    invalidation_log_count = 0u;
    watched_bytes = bytes;
    watched_len = 2u;
    watched_expected[0] = bytes[0];
    watched_expected[1] = bytes[1];
    assert(kwfex_code_write_begin_v1(
        &frame, asid, cross_va, pfn0, d0.mapping_gen, d0.content_gen,
        2u, WAFEX_MTRACK_ACCESS_SCALAR, &token) ==
        WAFEX_MTRACK_GUARD_TRANSIENT);
    assert(token == 0ULL && invalidation_log_count == 1u &&
           invalidation_pfns[0] == pfn1);
    watched_bytes = 0;

    // Reverse page order: a guarded first page and transient second page
    // also invalidate before returning the transient slow-path result.
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, page0, pfn0,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &d0));
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, page1, pfn1,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &d1));
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn0, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page0, &d0));
    invalidation_log_count = 0u;
    assert(kwfex_code_write_begin_v1(
        &frame, asid, cross_va, pfn0, d0.mapping_gen, d0.content_gen,
        2u, WAFEX_MTRACK_ACCESS_VECTOR, &token) ==
        WAFEX_MTRACK_GUARD_TRANSIENT);
    assert(token == 0ULL && invalidation_log_count == 1u &&
           invalidation_pfns[0] == pfn0);

    // The second span page may alias a third VA. Its PFN is invalidated once
    // and every known alias is retired through the wire entry point.
    const uint64_t alias_va = 0xd00000ULL;
    const uint64_t alias_pfn = 0x603ULL;
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, page0, pfn0,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &d0));
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, page1, alias_pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &d1));
    assert(kwfex_abi10_mtrack_record_mapping(
        &cpu, asid, alias_va, alias_pfn,
        KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_WRITABLE |
            KWFEX_MTRACK_MAP_EXEC,
        KWFEX_MTRACK_PROOF_REQUIRED, &alias));
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, alias_pfn, 2u, KWFEX_MTRACK_PROOF_REQUIRED) == 2u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, page0, &d0));
    invalidation_log_count = 0u;
    assert(kwfex_code_write_begin_v1(
        &frame, asid, cross_va, pfn0, d0.mapping_gen, d0.content_gen,
        2u, WAFEX_MTRACK_ACCESS_MEMOP, &token) ==
        WAFEX_MTRACK_GUARD_TRANSIENT);
    assert(token == 0ULL && invalidation_log_count == 1u &&
           invalidation_pfns[0] == alias_pfn);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, alias_va, &alias));
    assert(alias.flags == KWFEX_MTRACK_PAGE_TRANSIENT);

    // An unmapped second page rejects before either original byte changes.
    const uint64_t fault_page = 0xe00000ULL;
    const uint64_t fault_pfn = 0x604ULL;
    record_rwx_page(&cpu, asid, fault_page, fault_pfn, &d0);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, fault_pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, fault_page, &d0));
    bytes[0] = 0x53u;
    bytes[1] = 0x64u;
    watched_expected[0] = bytes[0];
    watched_expected[1] = bytes[1];
    watched_bytes = bytes;
    watched_len = 2u;
    token = UINT64_MAX;
    assert(kwfex_code_write_begin_v1(
        &frame, asid, fault_page + 0xfffULL, fault_pfn,
        d0.mapping_gen, d0.content_gen, 2u,
        WAFEX_MTRACK_ACCESS_SCALAR, &token) == WAFEX_MTRACK_GUARD_REJECT);
    assert(token == 0ULL && bytes[0] == 0x53u && bytes[1] == 0x64u);
    watched_bytes = 0;
}

static void test_begin_reports_target_proof_rejection_closed(void) {
    static int cpu;
    static int frame;
    prepare_ready_cpu(&cpu, &frame, 0x900000ULL);
    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(&cpu);
    assert(tracker != 0);
    const uint64_t asid = tracker->active_as_id;
    const uint64_t va = 0xf00000ULL;
    const uint64_t pfn = 0x705ULL;
    struct kwfex_mtrack_page_desc_v1 desc;
    record_rwx_page(&cpu, asid, va, pfn, &desc);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));

    // A syscall writer in flight invalidates the proof required to grant a
    // writable token. The target is retired and the operation is rejected.
    tracker->syscall_pending = 1u;
    uint64_t token = UINT64_MAX;
    assert(kwfex_abi10_code_write_begin(
        &cpu, asid, va + 0x123u, pfn, desc.mapping_gen, desc.content_gen,
        1u, KWFEX_MTRACK_ACCESS_SCALAR, &token) == KWFEX_ABI10_GUARD_REJECT);
    assert(token == 0ULL);
    assert(tracker->mtrack_last_tracker_begin_reject_reason ==
           KWFEX_MTRACK_TRACKER_REJECT_PROOF_SYSCALL_PENDING);
    assert(kwfex_abi10_mtrack_describe(&cpu, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);
    tracker->syscall_pending = 0u;
}

static void test_begin_scopes_active_write_proof_to_target_pfn(void) {
    static int disjoint_cpu;
    static int disjoint_frame;
    prepare_ready_cpu(&disjoint_cpu, &disjoint_frame, 0xa00000ULL);
    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(&disjoint_cpu);
    assert(tracker != 0);
    const uint64_t asid = tracker->active_as_id;
    const uint64_t va = 0x1100000ULL;
    const uint64_t pfn = 0x706ULL;
    struct kwfex_mtrack_page_desc_v1 desc;
    record_rwx_page(&disjoint_cpu, asid, va, pfn, &desc);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &disjoint_cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);

    // An unrelated active write PFN cannot alias the guarded physical page.
    assert(kwfex_mm_record_write(tracker, 0x1200000ULL, 0x707ULL) == 0);
    assert(tracker->active_write_pfn_count == 1u);
    assert(kwfex_abi10_mtrack_describe(&disjoint_cpu, asid, va, &desc));
    uint64_t token = 0ULL;
    assert(kwfex_abi10_code_write_begin(
        &disjoint_cpu, asid, va + 0x123u, pfn, desc.mapping_gen,
        desc.content_gen, 1u, KWFEX_MTRACK_ACCESS_SCALAR, &token) ==
        KWFEX_ABI10_GUARD_RETRY_ONCE);
    assert(token != 0ULL);
    assert(kwfex_abi10_mtrack_describe(&disjoint_cpu, asid, va, &desc));
    assert(kwfex_abi10_code_write_commit(
        &disjoint_cpu, token, asid, va + 0x123u, pfn, desc.mapping_gen,
        1u, KWFEX_MTRACK_ACCESS_SCALAR) == KWFEX_ABI10_GUARD_RETRY_ONCE);

    static int overlap_cpu;
    static int overlap_frame;
    prepare_ready_cpu(&overlap_cpu, &overlap_frame, 0xb00000ULL);
    tracker = kwfex_abi10_tracker(&overlap_cpu);
    assert(tracker != 0);
    const uint64_t overlap_asid = tracker->active_as_id;
    const uint64_t overlap_va = 0x1300000ULL;
    const uint64_t overlap_pfn = 0x708ULL;
    record_rwx_page(&overlap_cpu, overlap_asid, overlap_va, overlap_pfn,
                    &desc);
    assert(kwfex_abi10_mtrack_arm_pfn(
        &overlap_cpu, overlap_pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED) == 1u);
    assert(kwfex_mm_record_write(tracker, overlap_va, overlap_pfn) == 0);
    assert(kwfex_abi10_mtrack_describe(&overlap_cpu, overlap_asid,
                                       overlap_va, &desc));
    uint8_t bytes[1] = {0x41u};
    watched_bytes = bytes;
    watched_expected[0] = bytes[0];
    watched_len = 1u;
    invalidation_log_count = 0u;
    const uint64_t grants_before = tracker->mtrack_grants_revoked;
    token = UINT64_MAX;
    assert(kwfex_abi10_code_write_begin(
        &overlap_cpu, overlap_asid, overlap_va + 0x123u, overlap_pfn,
        desc.mapping_gen, desc.content_gen, 1u,
        KWFEX_MTRACK_ACCESS_SCALAR, &token) == KWFEX_ABI10_GUARD_TRANSIENT);
    assert(token == 0ULL);
    assert(tracker->mtrack_last_tracker_begin_reject_reason ==
           KWFEX_MTRACK_TRACKER_REJECT_PROOF_ACTIVE_WRITER);
    assert(tracker->mtrack_last_write_begin_path_reason ==
           KWFEX_MTRACK_BEGIN_PATH_ACTIVE_WRITER_TRANSIENT);
    assert(invalidation_log_count == 1u &&
           invalidation_pfns[0] == overlap_pfn);
    assert(tracker->mtrack_grants_revoked == grants_before + 1u);
    assert(bytes[0] == 0x41u);
    assert(kwfex_abi10_mtrack_describe(&overlap_cpu, overlap_asid,
                                       overlap_va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);
    watched_bytes = 0;
    bytes[0] = 0x42u;
    assert(bytes[0] == 0x42u);
}

int main(void) {
    test_abi_default_off_and_pre_store();
    test_empty_tracker_write_begin_is_transient();
    test_barrier_ready_requires_all_four_inputs();
    test_opt_in_activation_is_fail_closed();
    test_cross_page_pre_store_span();
    test_v1_bridge_translation_and_unaligned_describe();
    test_v1_late_stale_generation_retirement();
    test_v1_cross_page_wire_calls();
    test_begin_reports_target_proof_rejection_closed();
    test_begin_scopes_active_write_proof_to_target_pfn();
    puts("ABI10_MTRACK_V1_REAL_CALLS_PASS");
    puts("ABI10_MTRACK_PASS");
    return 0;
}
