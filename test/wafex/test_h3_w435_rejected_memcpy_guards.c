// SPDX-License-Identifier: MIT
// Unit test for H3 W435: guard all 3 call->rejected __builtin_memcpy sites
// in abi10_cpu_backend.c against NULL or zero-length guest byte pointers.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "abi10_cpu_backend.h"
#include "abi10_mm_glue.h"
#include "mm_invalidation.h"
#include "slot_manager.h"
#include <ExternalCodeCacheFreestanding.h>
#include <SnapshotDispatch.h>
#include <ExternalCodeCacheAdapter.h>

static struct kwfex_mm_tracker g_test_tracker;
static struct kwfex_slot_stats g_slot_stats;

uint32_t kwfex_mode0_enabled(void) { return 1u; }
uint32_t kwfex_multiblock_enabled(void) { return 0u; }
int kwfex_compile_snapshot(uint64_t pc, const void *bytes, unsigned length,
                           unsigned *instruction_count, void *output,
                           unsigned output_capacity, unsigned instruction_limit) {
    (void)pc; (void)bytes; (void)length; (void)output; (void)output_capacity; (void)instruction_limit;
    if (instruction_count) *instruction_count = 0;
    return 0;
}
void WafexFlushExternalMemoryCache(void *frame_address) { (void)frame_address; }
void WafexFlushExternalMemoryTlb(void) {}
void WafexBindExternalMemory(struct WafexRun *run, void *frame) { (void)run; (void)frame; }
uint64_t WafexResolveExternalTailTarget(uint64_t frame) { (void)frame; return 0; }
void kw_flush_tlb_all(struct kw_cpu *cpu) { (void)cpu; }

uint32_t kwfex_abi10_init(void) { return 0; }
void kwfex_abi10_set_slot_ops(const struct kwfex_abi10_slot_ops *ops) { (void)ops; }
void kwfex_abi10_set_memory_flush_hook(kwfex_abi10_memory_flush_fn fn, void *ud) { (void)fn; (void)ud; }
void kwfex_abi10_set_phys_invalidate_hook(kwfex_abi10_cache_invalidate_phys_fn fn, void *ud) { (void)fn; (void)ud; }
int kwfex_abi10_register_cpu(void *cpu, uint64_t phys_base) { (void)cpu; (void)phys_base; return 0; }
struct kwfex_mm_tracker *kwfex_abi10_tracker(void *cpu) { (void)cpu; return &g_test_tracker; }
int kwfex_abi10_set_phys_base(void *cpu, uint64_t phys_base) { (void)cpu; (void)phys_base; return 0; }
void kwfex_abi10_set_frame(void *cpu, void *frame) { (void)cpu; (void)frame; }
void kwfex_abi10_set_untagged_flush(int untagged) { (void)untagged; }
void kwfex_abi10_code_written(void *cpu, uint64_t host, uint64_t len) { (void)cpu; (void)host; (void)len; }
void kwfex_abi10_sync(void *cpu) { (void)cpu; }
int kwfex_abi10_flush_pending_range(void *cpu) { (void)cpu; return 0; }
uint64_t kwfex_abi10_coalesced_range_merges(void *cpu) { (void)cpu; return 0; }

enum kwfex_slot_status kwfex_slot_release_all(void) { return SLOT_OK; }
enum kwfex_slot_status kwfex_slot_release(uint64_t h) { (void)h; return SLOT_OK; }
enum kwfex_slot_status kwfex_slot_release_batch(const uint64_t *hs, uint32_t c, uint32_t *out) {
    (void)hs; (void)c; if (out) *out = 0; return SLOT_OK;
}
enum kwfex_slot_status kwfex_slot_install(const void *b, uint64_t l, uint64_t *h, uintptr_t *fn) {
    (void)b; (void)l; if (h) *h = 0; if (fn) *fn = 0; return SLOT_HOST_FAIL;
}
enum kwfex_slot_status kwfex_slot_resolve(uint64_t h, WafexSnapshotBlock *out) {
    (void)h; if (out) *out = 0; return SLOT_INVALID;
}
const struct kwfex_slot_stats *kwfex_slot_stats(void) { return &g_slot_stats; }

int kwfex_mm_record_exec(struct kwfex_mm_tracker *t, uint64_t va, uint64_t pfn, int w, int *out_flush) {
    (void)t; (void)va; (void)pfn; (void)w; if (out_flush) *out_flush = 0; return 0;
}
int kwfex_mm_record_write(struct kwfex_mm_tracker *t, uint64_t va, uint64_t pfn) { (void)t; (void)va; (void)pfn; return 0; }
int kwfex_mm_consume_data_cache_flush(struct kwfex_mm_tracker *t) { (void)t; return 0; }
void kwfex_mm_on_data_cache_flush(struct kwfex_mm_tracker *t) { (void)t; }
struct kwfex_memory_epoch kwfex_mm_epoch(const struct kwfex_mm_tracker *t) {
    struct kwfex_memory_epoch e = { .as_id = t->active_as_id, .code_gen = t->code_gen, .coarse_code_gen = t->coarse_code_gen };
    return e;
}
void kwfex_mm_cursor_sync(const struct kwfex_mm_tracker *t, struct kwfex_inv_cursor *c) {
    c->last_seq = t->code_gen; c->last_as_id = t->active_as_id;
}
uint32_t kwfex_mm_drain_events_preserve_as(const struct kwfex_mm_tracker *t, struct kwfex_inv_cursor *c,
                                           struct kwfex_inv_event *out, uint32_t max_e, int *ovf) {
    (void)t; (void)c; (void)out; (void)max_e; if (ovf) *ovf = 0; return 0;
}
int kwfex_mm_is_active_write_pfn(const struct kwfex_mm_tracker *t, uint64_t pfn) { (void)t; (void)pfn; return 0; }
int kwfex_mm_is_mt_pending_write_pfn(const struct kwfex_mm_tracker *t, uint64_t pfn) { (void)t; (void)pfn; return 0; }
uint64_t kwfex_mm_bloom_skip_hits(const struct kwfex_mm_tracker *t) { (void)t; return 0; }
void kwfex_mm_on_set_pgd(struct kwfex_mm_tracker *t, uint64_t pgd) { (void)t; (void)pgd; }
void kwfex_mm_begin_run_x86(struct kwfex_mm_tracker *t, uint64_t pgd, uint32_t *a, int64_t b, uint64_t c, uint64_t d,
                            uint64_t (*v)(void *, uint64_t, int *), void *o) {
    (void)t; (void)pgd; (void)a; (void)b; (void)c; (void)d; (void)v; (void)o;
}
void kwfex_mm_mark_syscall_x86_checked_ex(struct kwfex_mm_tracker *t, uint64_t a, uint64_t b, uint64_t c,
                                          uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h,
                                          uint64_t (*v)(void *, uint64_t, int *),
                                          int (*r)(void *, uint64_t, void *, uint64_t), void *o) {
    (void)t; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)v; (void)r; (void)o;
}

uint32_t WafexExtCacheInvalidatePhysRange(struct WafexExtCache *c, uint64_t a, uint64_t b) { (void)c; (void)a; (void)b; return 0; }
uint32_t WafexExtCacheChainClearAll(struct WafexExtCache *c) { (void)c; return 0; }
int WafexExternalCodeCacheAdapterInit(struct WafexExternalCodeCacheAdapter *a, struct WafexExtCache *c,
                                      int (*cs)(void *, uint64_t, const unsigned char *, unsigned, unsigned *, unsigned char *, unsigned, unsigned),
                                      void *u1,
                                      int (*db)(void *, uint64_t, unsigned, struct WafexExternalCodeCacheBlockMetadata *),
                                      void *u2, const struct WafexExternalCodeCacheZ1Bindings *b) {
    (void)a; (void)c; (void)cs; (void)u1; (void)db; (void)u2; (void)b; return 1;
}
int WafexExternalCodeCacheAdapterPopulateHooks(struct WafexExternalCodeCacheAdapter *a, struct WafexPersistentDispatchHooks *h) {
    (void)a; memset(h, 0, sizeof(*h)); return 1;
}
int WafexExternalCodeCacheAdapterSetDirectChaining(struct WafexExternalCodeCacheAdapter *a, unsigned en) { (void)a; (void)en; return 1; }
int WafexExternalCodeCacheAdapterSetPersistentReuse(struct WafexExternalCodeCacheAdapter *a, unsigned en) { (void)a; (void)en; return 1; }
int WafexExternalCodeCacheAdapterSetInlineEpochFlags(struct WafexExternalCodeCacheAdapter *a, uint64_t *f) { (void)a; (void)f; return 1; }
int WafexExternalCodeCacheAdapterInstallBlock(void *o, uint64_t pc, const unsigned char *b, unsigned l, unsigned lim, unsigned w,
                                              uint64_t *h, uint64_t *ts, WafexSnapshotBlock *fn, unsigned *cnt, unsigned *p) {
    (void)o; (void)pc; (void)b; (void)l; (void)lim; (void)w; (void)h; (void)ts; (void)fn; (void)cnt; (void)p; return 0;
}
int WafexExternalCodeCacheAdapterSyncInvalidation(void *o, uint64_t *e, uint32_t *f) { (void)o; (void)e; (void)f; return 1; }
int WafexExternalCodeCacheAdapterLookupBlockWithSnapshotHook(
    void *a, uint64_t pc, const unsigned char *b, unsigned l, unsigned lim,
    uint64_t *h, uint64_t *ts, WafexSnapshotBlock *fn, unsigned *cnt, unsigned *p) {
    (void)a; (void)pc; (void)b; (void)l; (void)lim; (void)h; (void)ts; (void)fn; (void)cnt; (void)p; return 0;
}
int WafexPersistentDispatchReleaseAll(const struct WafexPersistentDispatchHooks *h) { (void)h; return 1; }
enum WafexStop WafexDispatchPersistentInstance(struct WafexSnapshotDispatchInstance *di, struct WafexRun *run,
                                               const struct WafexPersistentDispatchHooks *h,
                                               const struct WafexSnapshotDispatchHooks *sh) {
    (void)di; (void)run; (void)h; (void)sh; return WafexSlice;
}
enum WafexStop WafexDispatchSnapshots(struct WafexRun *run) { (void)run; return WafexSlice; }
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
uint64_t kwfex_get_requested_branch_page(void) { return 0; }
int kwfex_compile_snapshot_2page(uint64_t pc, const void *p1, unsigned l1, uint64_t p2b,
                                 const void *p2, unsigned l2, unsigned *ic, void *out,
                                 unsigned cap, unsigned lim, uint32_t fl) {
    (void)pc; (void)p1; (void)l1; (void)p2b; (void)p2; (void)l2; (void)out; (void)cap; (void)lim; (void)fl;
    if (ic) *ic = 0;
    return 0;
}
int WafexExternalCodeCacheAdapterPrepareBlock(struct WafexExternalCodeCacheAdapter *o, uint64_t pc, unsigned l, uint32_t dc, uint32_t wh) {
    (void)o; (void)pc; (void)l; (void)dc; (void)wh; return 0;
}
#endif
#if defined(WAFEX_SNAPSHOT_DISPATCH_REBIND_COUNTER_SIZE) && \
    defined(WAFEX_SNAPSHOT_DISPATCH_INLINE_TAIL_EPOCH_SIZE) && \
    defined(WAFEX_EXT_CACHE_ADAPTER_HAS_TAIL_EPOCH_PTR)
static uint64_t g_tail_epoch = 0;
const uint64_t *WafexExternalCodeCacheAdapterTailEpochPtr(const struct WafexExternalCodeCacheAdapter *a) {
    (void)a; return &g_tail_epoch;
}
#endif

#include "abi10_cpu_backend.c"

int main(void) {
    struct kw_cpu cpu = {0};
    struct abi10_cpu_state st = { .cpu = &cpu, .tracker = &g_test_tracker };
    struct abi10_call call = { .cpu = &cpu, .state = &st, .tracker = &g_test_tracker };
    active_call = &call;

    unsigned decoded = 0;
    unsigned char outbuf[16];
    const unsigned char sample[20] = {
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
        0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
        0x11,0x12,0x13,0x14
    };
    struct WafexInstallation inst = {0};

    // 1. mode0_compile_snapshot: NULL/0, NULL/8, non-NULL/0, and >16B truncation
    call.rejected_length = 4u; call.rejected[0] = 0xaa;
    assert(mode0_compile_snapshot(NULL, 0x1000, NULL, 0, &decoded, outbuf, sizeof(outbuf), 1) == 0);
    assert(call.rejected_length == 0u && rejected_word(&call) == 0u);

    call.rejected_length = 4u; call.rejected[0] = 0xbb;
    assert(mode0_compile_snapshot(NULL, 0x1000, NULL, 8, &decoded, outbuf, sizeof(outbuf), 1) == 0);
    assert(call.rejected_length == 0u);

    call.rejected_length = 4u; call.rejected[0] = 0xcc;
    assert(mode0_compile_snapshot(NULL, 0x1000, sample, 0, &decoded, outbuf, sizeof(outbuf), 1) == 0);
    assert(call.rejected_length == 0u);

    assert(mode0_compile_snapshot(NULL, 0x1000, sample, sizeof(sample), &decoded, outbuf, sizeof(outbuf), 1) == 0);
    assert(call.rejected_length == sizeof(call.rejected));
    assert(memcmp(call.rejected, sample, sizeof(call.rejected)) == 0);

    // 2. install_snapshot: NULL/0, NULL/8, non-NULL/0, and >16B truncation
    call.rejected_length = 4u; call.rejected[0] = 0xaa;
    assert(install_snapshot(0x1000, NULL, 0, 1, &inst) == WafexRejected);
    assert(call.rejected_length == 0u && rejected_word(&call) == 0u);

    call.rejected_length = 4u;
    assert(install_snapshot(0x1000, NULL, 8, 1, &inst) == WafexRejected);
    assert(call.rejected_length == 0u);

    call.rejected_length = 4u;
    assert(install_snapshot(0x1000, sample, 0, 1, &inst) == WafexRejected);
    assert(call.rejected_length == 0u);

    assert(install_snapshot(0x1000, sample, sizeof(sample), 1, &inst) == WafexRejected);
    assert(call.rejected_length == sizeof(call.rejected));
    assert(memcmp(call.rejected, sample, sizeof(call.rejected)) == 0);

    // 3. mode0_compile_snapshot_2page (when compiled with branch-page ABI)
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
    call.rejected_length = 4u; call.rejected[0] = 0xaa;
    assert(mode0_compile_snapshot_2page(NULL, 0x1000, NULL, 0, 0x2000, NULL, 0, &decoded, outbuf, sizeof(outbuf), 1, 0) == 0);
    assert(call.rejected_length == 0u);

    call.rejected_length = 4u;
    assert(mode0_compile_snapshot_2page(NULL, 0x1000, NULL, 8, 0x2000, NULL, 0, &decoded, outbuf, sizeof(outbuf), 1, 0) == 0);
    assert(call.rejected_length == 0u);

    call.rejected_length = 4u;
    assert(mode0_compile_snapshot_2page(NULL, 0x1000, sample, 0, 0x2000, NULL, 0, &decoded, outbuf, sizeof(outbuf), 1, 0) == 0);
    assert(call.rejected_length == 0u);

    assert(mode0_compile_snapshot_2page(NULL, 0x1000, sample, sizeof(sample), 0x2000, NULL, 0, &decoded, outbuf, sizeof(outbuf), 1, 0) == 0);
    assert(call.rejected_length == sizeof(call.rejected));
    assert(memcmp(call.rejected, sample, sizeof(call.rejected)) == 0);
#endif

    active_call = NULL;
    puts("PASS H3_W435_REJECTED_MEMCPY_GUARDS");
    return 0;
}
