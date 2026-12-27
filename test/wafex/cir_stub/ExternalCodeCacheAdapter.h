// SPDX-License-Identifier: MIT
// Minimal standalone C11 contract stub for test/wafex/test_optin_cir_seam_standalone.c.
#pragma once
#include "ExternalCodeCacheFreestanding.h"
#include "SnapshotDispatch.h"

struct WafexExternalCodeCacheBlockMetadata {
    uint64_t as_id;
    uint32_t mode;
    uint32_t effective_writable;
    uint64_t global_code_gen;
    uint32_t page_count;
    uint32_t need_data_cache_flush;
    struct WafexExtCachePage pages[WAFEX_EXT_CACHE_MAX_PAGES];
};

typedef int (*WafexExtCacheCompileFn)(void *user_data, uint64_t pc,
                                      const unsigned char *bytes, unsigned length,
                                      unsigned *out_decoded,
                                      unsigned char *wasm_bytes,
                                      unsigned wasm_capacity, unsigned limit);
typedef int (*WafexExtCacheDescribeFn)(
    void *user_data, uint64_t pc, unsigned source_length,
    struct WafexExternalCodeCacheBlockMetadata *metadata);

struct WafexExternalCodeCacheZ1Bindings {
    void *user_data;
    int (*poll_invalidation)(void *user_data, struct WafexExtCacheInvEvent *out_events,
                             uint32_t max_events, uint32_t *out_count,
                             int *out_overflowed, uint64_t *out_as_id,
                             uint64_t *out_code_gen,
                             uint32_t *out_need_data_cache_flush);
    int (*install_module)(void *user_data, const void *bytes, uint64_t length,
                          uint64_t *out_handle, WafexSnapshotBlock *out_function,
                          uint64_t *out_table_slot);
    int (*resolve_handle)(void *user_data, uint64_t handle,
                          WafexSnapshotBlock *out_function);
    int (*release_batch)(void *user_data, const uint64_t *handles,
                         uint32_t count, uint32_t *out_released);
    int (*release_all)(void *user_data);
    void (*flush_data_cache)(void *user_data);
    void (*bump_tail_cache_epoch)(void *user_data);
    void *poll_user_data;
};

struct WafexExternalCodeCacheAdapter {
    struct WafexExtCache *cache;
    uint32_t direct_chaining;
    uint32_t persistent_reuse;
};

static inline int WafexExternalCodeCacheAdapterInit(
    struct WafexExternalCodeCacheAdapter *adapter, struct WafexExtCache *cache,
    WafexExtCacheCompileFn compile_fn, void *compile_ud,
    WafexExtCacheDescribeFn describe_fn, void *describe_ud,
    const struct WafexExternalCodeCacheZ1Bindings *bindings) {
    (void)compile_fn; (void)compile_ud; (void)describe_fn; (void)describe_ud; (void)bindings;
    if (!adapter || !cache) return 0;
    adapter->cache = cache;
    return 1;
}
static inline int WafexExternalCodeCacheAdapterPopulateHooks(
    struct WafexExternalCodeCacheAdapter *adapter,
    struct WafexPersistentDispatchHooks *hooks) {
    (void)adapter; (void)hooks;
    return 1;
}
static inline int WafexExternalCodeCacheAdapterSetDirectChaining(
    struct WafexExternalCodeCacheAdapter *adapter, uint32_t enabled) {
    if (adapter) adapter->direct_chaining = enabled;
    return 1;
}
static inline int WafexExternalCodeCacheAdapterSetPersistentReuse(
    struct WafexExternalCodeCacheAdapter *adapter, uint32_t enabled) {
    if (adapter) adapter->persistent_reuse = enabled;
    return 1;
}
static inline int WafexExternalCodeCacheAdapterLookupBlockWithSnapshotHook(
    void *opaque, uint64_t pc, uint64_t *out_handle, uint64_t *out_table_slot,
    WafexSnapshotBlock *out_function, unsigned *out_count) {
    (void)opaque; (void)pc; (void)out_handle; (void)out_table_slot;
    (void)out_function; (void)out_count;
    return 0;
}
static inline int WafexExternalCodeCacheAdapterSyncInvalidation(
    void *opaque, uint64_t *out_epoch, uint32_t *out_flags) {
    (void)opaque;
    if (out_epoch) *out_epoch = 0ULL;
    if (out_flags) *out_flags = 0u;
    return 1;
}
static inline int WafexExternalCodeCacheAdapterInstallBlock(
    void *opaque, uint64_t guest_pc, const unsigned char *bytes, unsigned length,
    unsigned limit, unsigned writable, uint64_t *out_handle,
    uint64_t *out_table_slot, WafexSnapshotBlock *out_function,
    unsigned *out_count, unsigned *out_persistent) {
    (void)opaque; (void)guest_pc; (void)bytes; (void)length; (void)limit;
    (void)writable; (void)out_handle; (void)out_table_slot;
    (void)out_function; (void)out_count; (void)out_persistent;
    return 0;
}
static inline int WafexExternalCodeCacheAdapterPrepareBlock(
    void *opaque, uint64_t guest_pc, unsigned source_length,
    uint32_t decoded_count, uint32_t writable_hint) {
    (void)opaque; (void)guest_pc; (void)source_length;
    (void)decoded_count; (void)writable_hint;
    return 0;
}
