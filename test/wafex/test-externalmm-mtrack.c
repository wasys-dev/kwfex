// SPDX-License-Identifier: MIT
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "mm_invalidation.h"

static struct kwfex_mm_tracker tracker;
static const uint32_t complete_proof = KWFEX_MTRACK_PROOF_REQUIRED;
static const uint32_t rwx_flags = KWFEX_MTRACK_MAP_READ |
                                  KWFEX_MTRACK_MAP_WRITABLE |
                                  KWFEX_MTRACK_MAP_EXEC;

struct barrier_probe {
    uint8_t *byte;
    uint8_t expected_before;
    uint64_t pfn;
    uint32_t calls;
    uint32_t succeed;
};

static int invalidate_before_store(void *opaque, uint64_t pfn) {
    struct barrier_probe *probe = opaque;
    assert(probe && probe->byte && pfn == probe->pfn);
    // This callback runs synchronously before the test mutates the byte.
    assert(*probe->byte == probe->expected_before);
    ++probe->calls;
    return probe->succeed != 0u;
}

static uint64_t setup_ready(void) {
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x1000ULL);
    kwfex_mm_mtrack_set_enabled(&tracker, 1u);
    kwfex_mm_mtrack_set_wafex_barrier_ready(&tracker, 1u);
    kwfex_mm_mtrack_set_writer_hooks(&tracker, KWFEX_MTRACK_WRITER_ALL);
    return tracker.active_as_id;
}

static struct kwfex_mtrack_page_desc_v1 record_page(
    uint64_t asid, uint64_t va, uint64_t pfn, uint32_t map_flags,
    uint32_t proof_flags) {
    struct kwfex_mtrack_page_desc_v1 desc;
    assert(kwfex_mm_mtrack_record_mapping(&tracker, asid, va, pfn,
                                          map_flags, proof_flags, &desc));
    return desc;
}

static void test_pre_store_alias_and_generations(void) {
    const uint64_t asid = setup_ready();
    const uint64_t pfn = 0xabcULL;
    const uint64_t va0 = 0x401000ULL;
    const uint64_t va1 = 0x901000ULL;
    struct kwfex_mtrack_page_desc_v1 d0 =
        record_page(asid, va0, pfn, rwx_flags, complete_proof);
    const struct kwfex_mtrack_page_desc_v1 again =
        record_page(asid, va0, pfn, rwx_flags, complete_proof);
    struct kwfex_mtrack_page_desc_v1 d1 =
        record_page(asid, va1, pfn, rwx_flags, complete_proof);
    assert(d0.mapping_gen == again.mapping_gen &&
           d0.content_gen == again.content_gen);
    assert(d0.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           d1.flags == KWFEX_MTRACK_PAGE_TRANSIENT);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, pfn, 2u, complete_proof) == 2u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va0, &d0));
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va1, &d1));
    assert(d0.flags == KWFEX_MTRACK_PAGE_CODE_GUARD &&
           d1.flags == KWFEX_MTRACK_PAGE_CODE_GUARD &&
           d0.content_gen == d1.content_gen);

    uint8_t guest_byte = 0x31u;
    struct barrier_probe probe = {
        .byte = &guest_byte,
        .expected_before = guest_byte,
        .pfn = pfn,
        .succeed = 1u,
    };
    uint64_t token = 0ULL;
    const uint64_t old_content_gen = d0.content_gen;
    assert(kwfex_mm_mtrack_write_begin(
        &tracker, asid, va0 + 2u, pfn, d0.mapping_gen, d0.content_gen,
        1u, invalidate_before_store, &probe, &token));
    assert(token != 0ULL && probe.calls == 1u && guest_byte == 0x31u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va0, &d0));
    assert(d0.flags == KWFEX_MTRACK_PAGE_WRITE_PENDING &&
           d0.content_gen > old_content_gen);

    // The one authorized store occurs only after the invalidation callback.
    guest_byte = 0x72u;
    assert(kwfex_mm_mtrack_write_commit(
        &tracker, token, asid, va0 + 2u, pfn, d0.mapping_gen, 1u));
    assert(guest_byte == 0x72u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va0, &d0));
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va1, &d1));
    assert(d0.flags == KWFEX_MTRACK_PAGE_CODE_GUARD &&
           d1.flags == KWFEX_MTRACK_PAGE_CODE_GUARD &&
           d0.content_gen == d1.content_gen &&
           d0.content_gen > old_content_gen);
    assert(tracker.mtrack_begin_count == 1u &&
           tracker.mtrack_commit_count == 1u);
}

static void test_unproven_and_kernel_writer_fallbacks(void) {
    const uint64_t asid = setup_ready();
    const uint64_t va = 0x410000ULL;
    const uint64_t pfn = 0xdefULL;
    struct kwfex_mtrack_page_desc_v1 desc =
        record_page(asid, va, pfn, rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, pfn, 2u, complete_proof) == 0u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);

    // Each missing Linux writer hook independently blocks guard arming.
    for (uint32_t bit = 0; bit < 7u; ++bit) {
        const uint32_t mask = KWFEX_MTRACK_WRITER_ALL & ~(1u << bit);
        kwfex_mm_mtrack_set_writer_hooks(&tracker, mask);
        assert(kwfex_mm_mtrack_arm_pfn(&tracker, pfn, 1u,
                                       complete_proof) == 0u);
        kwfex_mm_mtrack_set_writer_hooks(&tracker, KWFEX_MTRACK_WRITER_ALL);
        desc = record_page(asid, va, pfn, rwx_flags, complete_proof);
    }

    kwfex_mm_mtrack_set_wafex_barrier_ready(&tracker, 0u);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, pfn, 1u,
                                   complete_proof) == 0u);
    kwfex_mm_mtrack_set_wafex_barrier_ready(&tracker, 1u);
    desc = record_page(asid, va, pfn, rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, pfn, 1u,
                                   complete_proof) == 1u);

    // Kernel writer hooks invalidate before any bytes change, then leave the
    // PFN transient. The post-write notification remains a second guard.
    uint8_t kernel_byte = 0x18u;
    struct barrier_probe kernel_probe = {
        .byte = &kernel_byte, .expected_before = kernel_byte,
        .pfn = pfn, .succeed = 1u,
    };
    const uint64_t kernel_content_before = desc.content_gen;
    assert(kwfex_mm_mtrack_kernel_write_begin(
        &tracker, pfn, pfn + 1u, invalidate_before_store, &kernel_probe));
    assert(kernel_probe.calls == 1u && kernel_byte == 0x18u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           desc.content_gen > kernel_content_before);
    desc = record_page(asid, va, pfn, rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, pfn, 1u,
                                   complete_proof) == 1u);
    kernel_probe.calls = 0u;
    const uint64_t wide_write_content_before = desc.content_gen;
    assert(!kwfex_mm_mtrack_kernel_write_begin(
        &tracker, pfn, pfn + 65u, invalidate_before_store, &kernel_probe));
    assert(kernel_probe.calls == 0u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           desc.content_gen > wide_write_content_before);
    kernel_byte = 0x29u;
    kwfex_mm_on_kernel_write_range(&tracker, pfn, pfn + 1u);
    assert(kernel_byte == 0x29u);

    // kwshm export is never eligible, even with all other proof bits set.
    const uint64_t exported_va = 0x420000ULL;
    const uint64_t exported_pfn = 0xe01ULL;
    (void)record_page(asid, exported_va, exported_pfn,
                      rwx_flags | KWFEX_MTRACK_MAP_KWSHM, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, exported_pfn, 1u,
                                   complete_proof) == 0u);

    // A known kernel write retires every PFN alias and advances content gen.
    const uint64_t before = desc.content_gen;
    kwfex_mm_on_kernel_write_range(&tracker, pfn, pfn + 1u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           desc.content_gen > before);

    // A live KWSHM export disarms every tracked page before host attach and
    // blocks re-arming until the last export has detached.
    assert(kwfex_mm_mtrack_kwshm_export_change(&tracker, 1));
    assert(tracker.mtrack_kwshm_exports == 1u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           desc.content_gen > before);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, pfn, 1u,
                                   complete_proof) == 0u);
    assert(kwfex_mm_mtrack_kwshm_export_change(&tracker, 1));
    assert(tracker.mtrack_kwshm_exports == 2u);
    assert(kwfex_mm_mtrack_kwshm_export_change(&tracker, -1));
    assert(tracker.mtrack_kwshm_exports == 1u);
    const uint64_t before_last_export_drop = desc.content_gen;
    assert(kwfex_mm_mtrack_kwshm_export_change(&tracker, -1));
    assert(tracker.mtrack_kwshm_exports == 0u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, va, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           desc.content_gen > before_last_export_drop);
    desc = record_page(asid, va, pfn, rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, pfn, 1u,
                                   complete_proof) == 1u);
}

static void test_mapping_changes_and_pfn_reuse(void) {
    const uint64_t asid = setup_ready();
    const uint64_t va = 0x430000ULL;
    struct kwfex_mtrack_page_desc_v1 old =
        record_page(asid, va, 0xf10ULL, rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf10ULL, 1u,
                                   complete_proof) == 1u);
    struct kwfex_mtrack_page_desc_v1 remapped =
        record_page(asid, va, 0xf11ULL, rwx_flags, complete_proof);
    assert(remapped.mapping_gen > old.mapping_gen &&
           remapped.flags == KWFEX_MTRACK_PAGE_TRANSIENT);
    uint8_t byte = 1u;
    struct barrier_probe probe = {
        .byte = &byte, .expected_before = byte,
        .pfn = remapped.phys_pfn, .succeed = 1u,
    };
    uint64_t token = 0ULL;
    assert(!kwfex_mm_mtrack_write_begin(
        &tracker, asid, va, remapped.phys_pfn, old.mapping_gen,
        old.content_gen, 1u, invalidate_before_store, &probe, &token));

    // Reuse of an old physical PFN receives a fresh mapping/content identity.
    struct kwfex_mtrack_page_desc_v1 reused =
        record_page(asid, va, 0xf10ULL, rwx_flags, complete_proof);
    assert(reused.mapping_gen > old.mapping_gen &&
           reused.content_gen > old.content_gen &&
           reused.flags == KWFEX_MTRACK_PAGE_TRANSIENT);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf10ULL, 1u,
                                   complete_proof) == 1u);

    // mprotect to RX produces a new map generation and cannot arm.
    struct kwfex_mtrack_page_desc_v1 rx =
        record_page(asid, va, 0xf10ULL,
                    KWFEX_MTRACK_MAP_READ | KWFEX_MTRACK_MAP_EXEC,
                    complete_proof);
    assert(rx.mapping_gen > reused.mapping_gen);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf10ULL, 1u,
                                   complete_proof) == 0u);

    struct kwfex_mtrack_page_desc_v1 before_alias_change =
        record_page(asid, 0x431000ULL, 0xf12ULL, rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf12ULL, 1u,
                                   complete_proof) == 1u);
    assert(kwfex_mm_mtrack_mapping_changed_pfns(
               &tracker, 0xf12ULL, 0xf13ULL) == 1u);
    struct kwfex_mtrack_page_desc_v1 after_alias_change;
    assert(kwfex_mm_mtrack_describe(&tracker, asid, 0x431000ULL,
                                    &after_alias_change));
    assert(after_alias_change.mapping_gen > before_alias_change.mapping_gen &&
           after_alias_change.flags == KWFEX_MTRACK_PAGE_TRANSIENT);

    // Unmap removes one alias and invalidates every remaining PFN guard.
    const uint64_t alias_va = 0x930000ULL;
    (void)record_page(asid, alias_va, 0xf20ULL, rwx_flags, complete_proof);
    (void)record_page(asid, alias_va + 0x1000ULL, 0xf20ULL,
                      rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf20ULL, 2u,
                                   complete_proof) == 2u);
    kwfex_mm_mtrack_unmap(&tracker, asid, alias_va);
    assert(!kwfex_mm_mtrack_describe(&tracker, asid, alias_va, &rx));
    assert(kwfex_mm_mtrack_describe(&tracker, asid, alias_va + 0x1000ULL,
                                    &rx));
    assert(rx.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           kwfex_mm_mtrack_arm_pfn(&tracker, 0xf20ULL, 1u,
                                   0u) == 0u);

    const uint64_t before_full_change = rx.mapping_gen;
    kwfex_mm_mtrack_mapping_changed_all(&tracker);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, alias_va + 0x1000ULL,
                                    &rx));
    assert(rx.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           rx.mapping_gen > before_full_change);
    const uint64_t before_wide_range = rx.mapping_gen;
    assert(kwfex_mm_mtrack_mark_range_transient(
               &tracker, asid, alias_va, alias_va + 65ULL * 4096ULL) == 1u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, alias_va + 0x1000ULL,
                                    &rx));
    assert(rx.flags == KWFEX_MTRACK_PAGE_TRANSIENT &&
           rx.mapping_gen > before_wide_range);
}

static void test_fail_closed_overflow_and_callback(void) {
    const uint64_t asid = setup_ready();
    struct kwfex_mtrack_page_desc_v1 desc =
        record_page(asid, 0x440000ULL, 0xf30ULL, rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf30ULL, 1u,
                                   complete_proof) == 1u);
    uint8_t byte = 0x5au;
    struct barrier_probe probe = {
        .byte = &byte, .expected_before = byte,
        .pfn = 0xf30ULL, .succeed = 0u,
    };
    uint64_t token = 0ULL;
    assert(!kwfex_mm_mtrack_write_begin(
        &tracker, asid, 0x440000ULL, 0xf30ULL, desc.mapping_gen,
        desc.content_gen, 1u, invalidate_before_store, &probe, &token));
    assert(byte == 0x5au && probe.calls == 1u);
    assert(kwfex_mm_mtrack_describe(&tracker, asid, 0x440000ULL, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);

    // A cross-page guest store cannot obtain a one-store token.
    desc = record_page(asid, 0x450000ULL, 0xf31ULL, rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf31ULL, 1u,
                                   complete_proof) == 1u);
    assert(!kwfex_mm_mtrack_write_begin(
        &tracker, asid, 0x450fffULL, 0xf31ULL, desc.mapping_gen,
        desc.content_gen, 2u, invalidate_before_store, &probe, &token));

    // Generation exhaustion is permanent and never wraps to a reusable value.
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x2000ULL);
    kwfex_mm_mtrack_set_enabled(&tracker, 1u);
    tracker.mtrack_next_mapping_gen = UINT64_MAX;
    assert(!kwfex_mm_mtrack_record_mapping(
        &tracker, tracker.active_as_id, 0x460000ULL, 0xf40ULL,
        rwx_flags, complete_proof, &desc));
    assert(tracker.mtrack_fail_closed && tracker.mtrack_next_mapping_gen == UINT64_MAX);
    kwfex_mm_mtrack_set_enabled(&tracker, 1u);
    assert(!tracker.mtrack_enabled);

    // Consumer ring loss permanently drops every guard until a new instance.
    const uint64_t ring_asid = setup_ready();
    desc = record_page(ring_asid, 0x470000ULL, 0xf50ULL,
                       rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf50ULL, 1u,
                                   complete_proof) == 1u);
    struct kwfex_inv_cursor cursor;
    struct kwfex_inv_event out[1];
    int overflow = 0;
    kwfex_mm_cursor_sync(&tracker, &cursor);
    tracker.code_gen += KWFEX_INV_RING_CAP + 1u;
    (void)kwfex_mm_drain_events(&tracker, &cursor, out, 1u, &overflow);
    assert(overflow && tracker.mtrack_ring_lost && tracker.mtrack_fail_closed);
    assert(kwfex_mm_mtrack_describe(&tracker, ring_asid, 0x470000ULL, &desc));
    assert(desc.flags == KWFEX_MTRACK_PAGE_TRANSIENT);

    // Content-generation exhaustion is also non-wrapping and flushes all.
    const uint64_t content_asid = setup_ready();
    desc = record_page(content_asid, 0x480000ULL, 0xf60ULL,
                       rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf60ULL, 1u,
                                   complete_proof) == 1u);
    tracker.mtrack_next_content_gen = UINT64_MAX;
    probe = (struct barrier_probe){
        .byte = &byte, .expected_before = byte,
        .pfn = 0xf60ULL, .succeed = 1u,
    };
    assert(!kwfex_mm_mtrack_write_begin(
        &tracker, content_asid, 0x480000ULL, 0xf60ULL,
        desc.mapping_gen, desc.content_gen, 1u,
        invalidate_before_store, &probe, &token));
    assert(tracker.mtrack_fail_closed && probe.calls == 0u);

    const uint64_t token_asid = setup_ready();
    desc = record_page(token_asid, 0x490000ULL, 0xf70ULL,
                       rwx_flags, complete_proof);
    assert(kwfex_mm_mtrack_arm_pfn(&tracker, 0xf70ULL, 1u,
                                   complete_proof) == 1u);
    tracker.mtrack_next_token = UINT64_MAX;
    assert(!kwfex_mm_mtrack_write_begin(
        &tracker, token_asid, 0x490000ULL, 0xf70ULL,
        desc.mapping_gen, desc.content_gen, 1u,
        invalidate_before_store, &probe, &token));
    assert(tracker.mtrack_fail_closed);

    // The fixed table capacity fails closed instead of evicting a descriptor.
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, 0x3000ULL);
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        assert(kwfex_mm_mtrack_record_mapping(
            &tracker, tracker.active_as_id,
            (uint64_t)(i + 1u) * KWFEX_MM_PAGE_SIZE,
            (uint64_t)i + 1u, rwx_flags, 0u, &desc));
    }
    assert(!kwfex_mm_mtrack_record_mapping(
        &tracker, tracker.active_as_id, 0xffff000ULL, 0xffffULL,
        rwx_flags, 0u, &desc));
    assert(tracker.mtrack_fail_closed);
}

int main(void) {
    test_pre_store_alias_and_generations();
    test_unproven_and_kernel_writer_fallbacks();
    test_mapping_changes_and_pfn_reuse();
    test_fail_closed_overflow_and_callback();
    puts("EXTERNALMM_MTRACK_PASS");
    return 0;
}
