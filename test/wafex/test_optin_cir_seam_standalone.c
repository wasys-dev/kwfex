// SPDX-License-Identifier: MIT
// Standalone CI contract test for kwfex#3 opt-in CIR deferred-publish seam.
// Runs inside scripts/test-adapter.sh on BOTH GCC & Clang with ZERO WAFEX_DIR
// dependency (using test/wafex/cir_stub/* ONLY for this test binary; default
// adapter builds remain WAFEX_EXPERIMENTAL_CIR_SIDECAR=0).
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if !defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) || !WAFEX_EXPERIMENTAL_CIR_SIDECAR
#error "Compile standalone CIR seam test with -DWAFEX_EXPERIMENTAL_CIR_SIDECAR=1"
#endif

#include "../../backends/wafex/wasm/abi10_cpu_backend.c"

// Host imports required by abi10_cpu_backend.c (matching test_optin_cir_deferred_seam.c).
int kwfex_compile_snapshot(uint64_t pc, const void *bytes, unsigned length,
                           unsigned *instruction_count, void *output,
                           unsigned output_capacity, unsigned instruction_limit) {
    (void)pc; (void)bytes; (void)length; (void)instruction_count;
    (void)output; (void)output_capacity; (void)instruction_limit;
    return 0;
}
uint32_t kwfex_mode0_enabled(void) { return 1u; }
uint32_t kwfex_multiblock_enabled(void) { return 0u; }
void WafexFlushExternalMemoryCache(void *frame_address) { (void)frame_address; }
void WafexFlushExternalMemoryTlb(void) {}
int kw_host_jit_compile(void *bytes, uint64_t len, unsigned slot, unsigned flags) {
    (void)bytes; (void)len; (void)slot; (void)flags;
    return 0;
}
void kw_host_jit_free(unsigned slot) { (void)slot; }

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

static void make_cir3_ret(uint8_t cir3[40], uint64_t pc) {
    memset(cir3, 0, 40);
    cir3[0] = 'C'; cir3[1] = 'I'; cir3[2] = 'R'; cir3[3] = '3';
    wafex_cir_wr32(cir3 + 4u, 40u);
    wafex_cir_wr64(cir3 + 8u, pc);
    cir3[32] = 4u; // Ret
    cir3[34] = 1u; // 1 guest insn
}

int main(void) {
    const uint64_t kPc = 0x20000000ULL;
    const uint64_t kCodePa = 0x5000ULL;
    const uint64_t kCodePfn = kCodePa >> 12;
    const uint8_t good_byte = 0xc3u;
    const uint8_t bad_byte = 0x90u;
    uint8_t cir3[40];
    make_cir3_ret(cir3, kPc);

    assert(kwfex_abi10_cir_set_enabled(1u, 1u) == 1u);

    // 1. Fail-closed sync when active_call == NULL.
    uint64_t asid = 0, cg = 0, link_ep = 0;
    active_call = NULL;
    assert(abi10_cir_sync_and_get_epoch(NULL, &asid, &cg, &link_ep) == 0);

    // Bind active_call with real kwfex_mm_tracker & Sv48 RX !W code page.
    struct kw_cpu cpu;
    memset(&cpu, 0, sizeof(cpu));
    setup_sv48_rx_page(&cpu, kPc, kCodePa, 0ULL);
    g_phys[kCodePa] = good_byte;

    struct kwfex_mm_tracker tracker;
    kwfex_mm_init(&tracker);
    kwfex_mm_on_set_pgd(&tracker, cpu.pgd);

    struct abi10_call call;
    memset(&call, 0, sizeof(call));
    call.cpu = &cpu;
    call.tracker = &tracker;
    active_call = &call;

    // 2. Real epoch sync + TLB flush bump.
    assert(abi10_cir_sync_and_get_epoch(NULL, &asid, &cg, &link_ep) == 1);
    assert(asid != 0ULL && link_ep >= 1ULL);
    const uint64_t cg0 = cg;
    kwfex_mm_on_flush_tlb_all(&tracker);
    assert(abi10_cir_sync_and_get_epoch(NULL, &asid, &cg, &link_ep) == 1);
    assert(cg > cg0);

    // 3. RX/!W + byte/PFN/unmapped/active-write/MT-pending-write auth checks.
    uint64_t pfn0 = 0ULL, pfn1 = 0ULL;
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 1);
    assert(pfn0 == kCodePfn && pfn1 == 0xffffffffffffffffULL);
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &bad_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 0);
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, kCodePfn + 1ULL, 0ULL, &pfn0, &pfn1) == 0);
    assert(abi10_cir_authorize_exec_block(NULL, kPc + 0x2000ULL, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 0);
    setup_sv48_rx_page(&cpu, kPc, kCodePa, PTE_WRITE);
    g_phys[kCodePa] = good_byte;
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 0);
    setup_sv48_rx_page(&cpu, kPc, kCodePa, 0ULL);
    g_phys[kCodePa] = good_byte;

    // Active write-alias rejects auth until PGD switch clears it.
    assert(kwfex_mm_record_write(&tracker, kPc, kCodePfn) >= 0);
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 0);
    kwfex_mm_on_set_pgd(&tracker, 0x2000ULL);
    uint64_t asid2 = 0ULL, cg2 = 0ULL, ep2 = 0ULL;
    assert(abi10_cir_sync_and_get_epoch(NULL, &asid2, &cg2, &ep2) == 1);
    assert(asid2 != asid);
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 1);

    // MT pending write-alias overflow rejects fail-closed.
    tracker.mt_pending_write_overflowed = 1;
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 0);
    tracker.mt_pending_write_overflowed = 0;
    assert(abi10_cir_authorize_exec_block(NULL, kPc, 1u, &good_byte, 0ULL, 0ULL, &pfn0, &pfn1) == 1);

    // 4. Draft discard on mode0_flush_data_cache, mode0_release_all, kw_x64_code_written, disable, and kw_x64_run PGD mismatch.
    assert(kwfex_abi10_cir_stage_draft(kPc, 1u, cir3, 40u) == 1u);
    assert(cir_sidecar.cir_draft_valid == 1u);
    uint64_t ep_prev = cir_direct_link_epoch;
    mode0_flush_data_cache(NULL);
    assert(cir_sidecar.cir_draft_valid == 0u && cir_direct_link_epoch > ep_prev);
    assert(WafexCirSidecarConsumeDeferredDraft(&cir_sidecar, kPc, &good_byte, 1u, 0, 0) == 0);

    assert(kwfex_abi10_cir_stage_draft(kPc, 1u, cir3, 40u) == 1u);
    ep_prev = cir_direct_link_epoch;
    uint64_t flushes_prev = cir_sidecar.stats.table_flushes;
    (void)mode0_release_all(NULL);
    assert(cir_sidecar.cir_draft_valid == 0u && cir_direct_link_epoch > ep_prev);
    assert(cir_sidecar.stats.table_flushes == flushes_prev + 1u);

    assert(kwfex_abi10_cir_stage_draft(kPc, 1u, cir3, 40u) == 1u);
    uint64_t disc_prev = cir_sidecar.stats.draft_discarded_flush;
    ep_prev = cir_direct_link_epoch;
    kw_x64_code_written(&cpu, cpu.phys_base + kCodePa, 1u);
    assert(cir_sidecar.cir_draft_valid == 0u);
    assert(cir_sidecar.stats.draft_discarded_flush == disc_prev + 1u);
    assert(cir_direct_link_epoch > ep_prev);

    assert(kwfex_abi10_cir_stage_draft(kPc, 1u, cir3, 40u) == 1u);
    disc_prev = cir_sidecar.stats.draft_discarded_flush;
    assert(kwfex_abi10_cir_set_enabled(0u, 0u) == 1u);
    assert(cir_sidecar.cir_draft_valid == 0u);
    assert(cir_sidecar.stats.draft_discarded_flush == disc_prev + 1u);
    assert(kwfex_abi10_cir_set_enabled(1u, 1u) == 1u);

    // kw_x64_run PGD mismatch discards staged draft & bumps link epoch.
    struct abi10_cpu_state *st = state_for(&cpu, 1);
    assert(st != NULL && st->tracker != NULL);
    st->phys_base_valid = 1u;
    st->last_phys_base = cpu.phys_base;
    st->tracker->initialized = 1;
    st->tracker->active_pgd = 0x9000ULL;
    st->tracker->syscall_pending = 0;
    struct kw_x64_regs regs;
    memset(&regs, 0, sizeof(regs));
    regs.rip = kPc;
    cpu.budget = 4u;
    assert(kwfex_abi10_cir_stage_draft(kPc, 1u, cir3, 40u) == 1u);
    disc_prev = cir_sidecar.stats.draft_discarded_flush;
    ep_prev = cir_direct_link_epoch;
    (void)kw_x64_run(&cpu, &regs);
    assert(cir_sidecar.cir_draft_valid == 0u);
    assert(cir_sidecar.stats.draft_discarded_flush == disc_prev + 1u);
    assert(cir_direct_link_epoch > ep_prev);

    // 5. Chronological 64-entry trace ring wrap-around.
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
    assert(evs != NULL && trace_n == WAFEX_CIR_TRACE_CAP);
    for (uint32_t i = 0u; i < WAFEX_CIR_TRACE_CAP; ++i) {
        assert(evs[i].before_pc == 0x1000ULL + (6u + i));
    }

    active_call = NULL;
    puts("PASS [H3_W386_KWFEX_CIR_SEAM_STANDALONE] auth=rx_nw_write_alias inval=flush_release_cw_pgd_disable wrap=64");
    return 0;
}

// Minimal no-op link stubs for unused host/wafex-dispatcher symbols when
// testing abi10_cpu_backend.c CIR deferred-publish seam standalone.
void kw_flush_tlb_all(struct kw_cpu *cpu) { (void)cpu; }
int kwfex_compile_snapshot_2page(uint64_t pc, const void *b0, unsigned l0,
                                 uint64_t b1_pc, const void *b1, unsigned l1,
                                 unsigned *ic, void *out, unsigned cap,
                                 unsigned lim, uint32_t flags) {
    (void)pc; (void)b0; (void)l0; (void)b1_pc; (void)b1; (void)l1;
    (void)ic; (void)out; (void)cap; (void)lim; (void)flags;
    return 0;
}
uint64_t kwfex_get_requested_branch_page(void) { return 0ULL; }
void WafexBindExternalMemory(struct WafexRun *run, void *frame_address) { (void)run; (void)frame_address; }
enum WafexStop WafexDispatchSnapshots(struct WafexRun *run) { (void)run; return (enum WafexStop)0; }
enum WafexStop WafexDispatchPersistentInstance(
    struct WafexSnapshotDispatchInstance *inst, struct WafexRun *run,
    const struct WafexPersistentDispatchHooks *hooks,
    const struct WafexSnapshotDispatchHooks *snap) {
    (void)inst; (void)run; (void)hooks; (void)snap; return (enum WafexStop)0;
}
int WafexPersistentDispatchReleaseAll(const struct WafexPersistentDispatchHooks *hooks) {
    (void)hooks; return 0;
}
uint32_t WafexExtCacheInvalidatePhysRange(struct WafexExtCache *cache,
                                          uint64_t s, uint64_t e) {
    (void)cache; (void)s; (void)e; return 0u;
}
uint32_t WafexExtCacheChainClearAll(struct WafexExtCache *cache) { (void)cache; return 0u; }
int WafexExternalCodeCacheAdapterInit(
    struct WafexExternalCodeCacheAdapter *a, struct WafexExtCache *c,
    WafexExternalCodeCacheCompileSnapshotFn comp, void *comp_opaque,
    WafexExternalCodeCacheDescribeBlockFn d, void *o,
    const struct WafexExternalCodeCacheZ1Bindings *b) {
    (void)a; (void)c; (void)comp; (void)comp_opaque; (void)d; (void)o; (void)b; return 1;
}
int WafexExternalCodeCacheAdapterPopulateHooks(
    struct WafexExternalCodeCacheAdapter *a, struct WafexPersistentDispatchHooks *h) {
    (void)a; (void)h; return 1;
}
int WafexExternalCodeCacheAdapterSetPersistentReuse(
    struct WafexExternalCodeCacheAdapter *a, uint32_t e) { (void)a; (void)e; return 1; }
int WafexExternalCodeCacheAdapterSetDirectChaining(
    struct WafexExternalCodeCacheAdapter *a, uint32_t e) { (void)a; (void)e; return 1; }
int WafexExternalCodeCacheAdapterSetInlineEpochFlags(
    struct WafexExternalCodeCacheAdapter *a, uint64_t *f) { (void)a; (void)f; return 1; }
const uint64_t *WafexExternalCodeCacheAdapterTailEpochPtr(
    const struct WafexExternalCodeCacheAdapter *a) { (void)a; return NULL; }
int WafexExternalCodeCacheAdapterPrepareBlock(
    struct WafexExternalCodeCacheAdapter *a, uint64_t pc, unsigned l,
    uint32_t flags, uint32_t extra) {
    (void)a; (void)pc; (void)l; (void)flags; (void)extra; return 0;
}
int WafexExternalCodeCacheAdapterInstallBlock(
    void *o, uint64_t pc, const unsigned char *b, unsigned l,
    unsigned ic, unsigned slot_hint, uint64_t *h, uint64_t *g,
    WafexSnapshotBlock *blk, unsigned *out_ic, unsigned *out_slot) {
    (void)o; (void)pc; (void)b; (void)l; (void)ic; (void)slot_hint;
    (void)h; (void)g; (void)blk; (void)out_ic; (void)out_slot; return 0;
}
int WafexExternalCodeCacheAdapterSyncInvalidation(
    void *o, uint64_t *gen, uint32_t *flags) {
    (void)o; (void)gen; (void)flags; return 0;
}
int WafexExternalCodeCacheAdapterLookupBlockWithSnapshotHook(
    void *o, uint64_t pc, const unsigned char *b, unsigned l, unsigned lim,
    uint64_t *h, uint64_t *g, WafexSnapshotBlock *blk,
    unsigned *out_ic, unsigned *out_slot) {
    (void)o; (void)pc; (void)b; (void)l; (void)lim;
    (void)h; (void)g; (void)blk; (void)out_ic; (void)out_slot; return 0;
}
