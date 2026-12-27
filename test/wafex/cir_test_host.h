// SPDX-License-Identifier: MIT
// Host imports shared by both adapter probes. Link the real dispatcher,
// interpreter and cache. The CPU entry test binds a real frame but
// deliberately supplies no translated guest code or memory accesses.
#pragma once
void kw_flush_tlb_all(struct kw_cpu *cpu) {
    (void)cpu;
    __builtin_trap();
}
static unsigned frame_bind_count;
void WafexBindExternalMemory(struct WafexRun *run, void *frame_address) {
    assert(run && run->resolve && run->opaque == active_call && frame_address);
    ++frame_bind_count;
}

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
