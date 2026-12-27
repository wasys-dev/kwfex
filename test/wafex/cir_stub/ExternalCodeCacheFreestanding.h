// SPDX-License-Identifier: MIT
// Minimal standalone C11 contract stub for test/wafex/test_optin_cir_seam_standalone.c.
// Production builds and cross-repo test-optin-cir-deferred-seam.sh always use real wafex headers.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define WAFEX_EXT_CACHE_MAX_PAGES 2u

struct WafexExtCachePage {
    uint64_t guest_page_base;
    uint64_t phys_pfn;
    uint64_t page_generation;
    uint32_t writable;
    uint32_t pad0;
};

struct WafexExtCacheInvEvent {
    uint64_t seq;
    uint64_t as_id;
    uint64_t pgd;
    uint64_t va_start;
    uint64_t va_end;
    uint64_t phys_pfn;
    uint32_t kind;
    uint32_t _pad;
};

struct WafexExtCachePrepared {
    uint32_t valid;
    uint32_t block_count;
    uint32_t effective_writable;
    uint32_t pad0;
};

struct WafexExtCacheStats {
    uint64_t installs;
    uint64_t invalidations;
    uint64_t compile_errors;
    uint64_t install_retries;
    uint64_t install_rollbacks;
    uint64_t flush_all_evictions;
    uint64_t range_inval_evictions;
    uint64_t phys_inval_evictions;
    uint64_t order_b_flushes;
    uint64_t stale_replaces;
    uint64_t pfn_rebind_hits;
    uint64_t phys_inval_fast_skips;
    uint64_t va_inval_fast_skips;
    uint64_t alias_inval_fast_skips;
    uint64_t rebind_hash_mismatches;
    uint64_t rebind_perm_or_mode_rejects;
};

struct WafexExtCache {
    uint32_t active;
    uint32_t need_data_cache_flush;
    uint64_t epoch;
    struct WafexExtCachePrepared prepared;
    struct WafexExtCacheStats stats;
};

static inline uint32_t WafexExtCacheInvalidatePhysRange(
    struct WafexExtCache *cache, uint64_t first, uint64_t end) {
    (void)cache; (void)first; (void)end;
    return 0u;
}

static inline int WafexExtCacheChainClearAll(struct WafexExtCache *cache) {
    (void)cache;
    return 1;
}
