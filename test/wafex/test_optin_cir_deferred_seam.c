// SPDX-License-Identifier: MIT
// Isolated opt-in cross-repo host C11 test for kwfex#3 (WAFEX_EXPERIMENTAL_CIR_SIDECAR=1).
// Includes the REAL backends/wafex/wasm/abi10_cpu_backend.c directly to exercise
// static seam helpers (abi10_cir_sync_and_get_epoch, abi10_cir_authorize_exec_block,
// mode0_flush_data_cache) alongside the real kwfex_abi10_cir_* exports and wafex#6
// WafexCirSidecar.h / ColdIR2BExecute.c / SnapshotDispatch.c.
//
// Requires WAFEX_DIR pointing to a checkout of wasys-dev/wafex (wafex#6).
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) || !WAFEX_EXPERIMENTAL_CIR_SIDECAR
#error "test_optin_cir_deferred_seam.c requires -DWAFEX_EXPERIMENTAL_CIR_SIDECAR=1"
#endif

// Include the real production translation unit directly.
#include "../../backends/wafex/wasm/abi10_cpu_backend.c"

// Exact host stubs matching abi10_cpu_backend.c:60-103 and slot_manager.c:43-44.
int kwfex_compile_snapshot(uint64_t pc, const void *bytes,
                           unsigned length, unsigned *instruction_count,
                           void *output, unsigned output_capacity,
                           unsigned instruction_limit) {
    (void)pc; (void)bytes; (void)length; (void)instruction_count;
    (void)output; (void)output_capacity; (void)instruction_limit;
    return 0;
}
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
uint32_t kwfex_take_consumed_bytes(void) { return 0u; }
#endif
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
uint64_t kwfex_get_requested_branch_page(void) { return 0ULL; }
int kwfex_compile_snapshot_2page(
    uint64_t pc, const void *page1_bytes, unsigned page1_length,
    uint64_t page2_base, const void *page2_bytes, unsigned page2_length,
    unsigned *instruction_count, void *output, unsigned output_capacity,
    unsigned instruction_limit, uint32_t flags) {
    (void)pc; (void)page1_bytes; (void)page1_length;
    (void)page2_base; (void)page2_bytes; (void)page2_length;
    (void)instruction_count; (void)output; (void)output_capacity;
    (void)instruction_limit; (void)flags;
    return 0;
}
#endif
uint32_t kwfex_mode0_enabled(void) { return 1u; }
uint32_t kwfex_multiblock_enabled(void) { return 0u; }
void WafexFlushExternalMemoryCache(void *frame_address) { (void)frame_address; }
void WafexFlushExternalMemoryTlb(void) {}
int kw_host_jit_compile(void *bytes, uint64_t len, unsigned slot, unsigned flags) {
    (void)bytes; (void)len; (void)slot; (void)flags;
    return 0;
}
void kw_host_jit_free(unsigned slot) { (void)slot; }

// Real 64 KiB physical memory image holding a 4-level Sv48 page table:
//   L3 (0x1000) -> L2 (0x2000) -> L1 (0x3000) -> L0 (0x4000) -> Code page (0x5000)
static _Alignas(4096) uint8_t g_phys[16u * 4096u];

static void wr_pte(uint64_t pa, uint64_t va, int level, uint64_t pte) {
    const uint64_t off = ((va >> (12 + level * 9)) & 511ULL) * 8ULL;
    memcpy(g_phys + pa + off, &pte, sizeof(pte));
}

static void setup_sv48_rx_page(struct kw_cpu *cpu, uint64_t va, uint64_t code_pa,
                               uint64_t extra_flags) {
    memset(g_phys, 0, sizeof(g_phys));
    cpu->phys_base = (uint64_t)(uintptr_t)g_phys;
    cpu->pgd = 0x1000ULL;
    wr_pte(0x1000ULL, va, 3, ((0x2000ULL >> 12) << 10) | PTE_VALID);
    wr_pte(0x2000ULL, va, 2, ((0x3000ULL >> 12) << 10) | PTE_VALID);
    wr_pte(0x3000ULL, va, 1, ((0x4000ULL >> 12) << 10) | PTE_VALID);
    const uint64_t leaf = ((code_pa >> 12) << 10) | PTE_VALID | PTE_USER |
                          PTE_ACCESSED | PTE_READ | PTE_EXEC | extra_flags;
    wr_pte(0x4000ULL, va, 0, leaf);
}

int main(void) {
    const uint64_t kPc = 0x20000000ULL;
    const uint64_t kCodePa = 0x5000ULL;
    const uint64_t kCodePfn = kCodePa >> 12;

    assert(kwfex_abi10_cir_set_enabled(1u, 1u) == 1u);

    // 1. Sync fails closed when active_call == NULL.
    uint64_t asid = 0, cg = 0, link_ep = 0;
    active_call = NULL;
    assert(abi10_cir_sync_and_get_epoch(NULL, &asid, &cg, &link_ep) == 0);

    // Bind active_call with real kwfex_mm_tracker & Sv48 RX !W code page.
    struct kw_cpu cpu;
    memset(&cpu, 0, sizeof(cpu));
    setup_sv48_rx_page(&cpu, kPc, kCodePa, 0ULL);
    g_phys[kCodePa] = 0xc3u; // ret

    struct kwfex_mm_tracker tracker;
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, cpu.pgd);

    struct abi10_call call;
    memset(&call, 0, sizeof(call));
    call.cpu = &cpu;
    call.tracker = &tracker;
    active_call = &call;

    // 2. Real epoch sync + invalidation bump.
    assert(abi10_cir_sync_and_get_epoch(NULL, &asid, &cg, &link_ep) == 1);
    assert(asid != 0ULL && link_ep >= 1ULL);
    const uint64_t cg0 = cg;
    kwfex_mm_on_flush_tlb_all(&tracker);
    assert(abi10_cir_sync_and_get_epoch(NULL, &asid, &cg, &link_ep) == 1);
    assert(cg > cg0);

    // 3. Real leaf_pte RX/!W authorization checks.
    const uint8_t good_byte = 0xc3u;
    const uint8_t bad_byte = 0x90u;
    uint64_t pfn0 = 0ULL, pfn1 = 0ULL;
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 1);
    assert(pfn0 == kCodePfn && pfn1 == 0xffffffffffffffffULL);
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &bad_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 0);
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, kCodePfn + 1ULL, 0ULL, &pfn0, &pfn1) == 0);
    assert(abi10_cir_authorize_exec_block(NULL, kPc + 0x2000ULL, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 0);
    setup_sv48_rx_page(&cpu, kPc, kCodePa, PTE_WRITE);
    g_phys[kCodePa] = 0xc3u;
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 0);
    setup_sv48_rx_page(&cpu, kPc, kCodePa, 0ULL);
    g_phys[kCodePa] = 0xc3u;
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, kCodePfn, 0xffffffffffffffffULL, &pfn0, &pfn1) == 1);

    // 4. Deferred draft staging + flush discard / link-epoch bump.
    uint8_t cir3[40];
    memset(cir3, 0, sizeof(cir3));
    cir3[0] = 'C'; cir3[1] = 'I'; cir3[2] = 'R'; cir3[3] = '3';
    wafex_cir_wr32(cir3 + 4u, 40u);
    wafex_cir_wr64(cir3 + 8u, kPc);
    cir3[32] = 4u; // Ret
    cir3[34] = 1u; // 1 guest insn
    assert(kwfex_abi10_cir_stage_draft(kPc, 1u, cir3, 40u) == 1u);
    assert(cir_sidecar.cir_draft_valid == 1u);
    const uint64_t ep_before_flush = cir_direct_link_epoch;
    mode0_flush_data_cache(NULL);
    assert(cir_sidecar.cir_draft_valid == 0u);
    assert(cir_direct_link_epoch > ep_before_flush);
    assert(WafexCirSidecarConsumeDeferredDraft(&cir_sidecar, kPc, &good_byte, 1u, 0, 0) == 0);

    // 4b. code_written before deferred publish discards staged draft & bumps link epoch.
    assert(kwfex_abi10_cir_stage_draft(kPc, 1u, cir3, 40u) == 1u);
    assert(cir_sidecar.cir_draft_valid == 1u);
    const uint64_t disc_before = cir_sidecar.stats.draft_discarded_flush;
    const uint64_t ep_before_cw = cir_direct_link_epoch;
    kw_x64_code_written(&cpu, cpu.phys_base + kCodePa, 1u);
    assert(cir_sidecar.cir_draft_valid == 0u);
    assert(cir_sidecar.stats.draft_discarded_flush == disc_before + 1u);
    assert(cir_direct_link_epoch > ep_before_cw);

    // 4c. Active write-alias PFN rejects authorization until tracker clears it.
    assert(kwfex_mm_record_write(&tracker, kPc, kCodePfn) >= 0);
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 0);
    kwfex_mm_on_set_pgd(&tracker, 0x2000ULL);
    uint64_t asid2 = 0ULL, cg2 = 0ULL, link_ep2 = 0ULL;
    assert(abi10_cir_sync_and_get_epoch(NULL, &asid2, &cg2, &link_ep2) == 1);
    assert(asid2 != asid);
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 1);

    // 4d. Disabling CIR discards any staged draft.
    assert(kwfex_abi10_cir_stage_draft(kPc, 1u, cir3, 40u) == 1u);
    assert(cir_sidecar.cir_draft_valid == 1u);
    assert(kwfex_abi10_cir_set_enabled(0u, 0u) == 1u);
    assert(cir_sidecar.cir_draft_valid == 0u);
    assert(kwfex_abi10_cir_set_enabled(1u, 1u) == 1u);

    // 5. Chronological >64-entry trace ring wrap-around (H3-w363 regression).
    cir_sidecar.trace_count = 0u;
    cir_sidecar.trace_head = 0u;
    for (uint32_t i = 0u; i < WAFEX_CIR_TRACE_CAP + 6u; ++i) {
        wafex_cir_record_trace(&cir_sidecar, WAFEX_CIR_TRACE_CIR_EXEC,
                               1u, 0x1000ULL + i,
                               0x1000ULL + i, 0x1001ULL + i,
                               10u, 9u, i, i + 1u);
    }
    uint64_t trace_n = 0ULL;
    const struct WafexCirTraceEvent *evs =
        (const struct WafexCirTraceEvent *)(uintptr_t)kwfex_abi10_cir_read_handoff_trace(&trace_n);
    assert(evs != NULL);
    assert(trace_n == WAFEX_CIR_TRACE_CAP);
    for (uint32_t i = 0u; i < WAFEX_CIR_TRACE_CAP; ++i) {
        assert(evs[i].before_pc == 0x1000ULL + (6u + i));
    }

    active_call = NULL;
    puts("PASS [H3_W374_KWFEX_OPTIN_CIR_SEAM] auth=rx_nw_no_write_alias flush=exact code_written=discard asid_switch=ok disable=discard wrap=64");
    return 0;
}
