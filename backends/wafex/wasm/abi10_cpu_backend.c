// SPDX-License-Identifier: MIT
#include "abi10_cpu_backend.h"

#include "abi10_mm_glue.h"
#include "mm_invalidation.h"
#include "slot_manager.h"

#include <ExternalCodeCacheFreestanding.h>
#include <SnapshotDispatch.h>
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
#include <WafexCirSidecar.h>
#endif
#include <stddef.h>
#include <stdint.h>

#include <ExternalCodeCacheAdapter.h>

#if defined(WAFEX_EXT_CACHE_CHAIN_CAP) && WAFEX_EXT_CACHE_CHAIN_CAP == 64u
#if WAFEX_EXT_CACHE_CAP == 16384u
_Static_assert(sizeof(struct WafexExtCache) == 2262960u,
               "v1.9.4 codecache.o requires the 64-entry cache layout");
#elif WAFEX_EXT_CACHE_CAP == 4096u
#if defined(WAFEX_EXT_CACHE_EXPECTED_SIZE)
_Static_assert(sizeof(struct WafexExtCache) == WAFEX_EXT_CACHE_EXPECTED_SIZE,
               "pinned Wafex cache layout size changed");
#else
_Static_assert(sizeof(struct WafexExtCache) == 698376u,
               "v1.9.6 codecache.o requires the 4096-entry cache layout");
#endif
#elif WAFEX_EXT_CACHE_CAP == 32768u
_Static_assert(WAFEX_EXT_CACHE_L1_CAP == 8192u,
               "v1.9.19+ codecache.o requires the 8192-entry L1 layout");
_Static_assert(WAFEX_EXT_CACHE_CHAIN_CAP == 64u,
               "v1.9.19+ codecache.o requires the 64-entry tail layout");
#elif WAFEX_EXT_CACHE_CAP == 65536u || WAFEX_EXT_CACHE_CAP == 131072u
_Static_assert(WAFEX_EXT_CACHE_CHAIN_CAP == 64u,
               "v1.9.25+ 64K/128K codecache.o requires the 64-entry tail layout");
#else
#error "unsupported Wafex cache layout for the 64-entry chain ABI"
#endif
#endif

#define ABI10_PAGE_SIZE 4096ULL
#define ABI10_PAGE_MASK (ABI10_PAGE_SIZE - 1ULL)
#define ABI10_CPU_LIMIT 8u
#define ABI10_MODULE_CAPACITY 262144u

_Static_assert(offsetof(struct kw_cpu, phys_base) == 0, "kw_cpu phys_base ABI changed");
_Static_assert(offsetof(struct kw_cpu, pgd) == 8, "kw_cpu pgd ABI changed");
_Static_assert(offsetof(struct kw_cpu, irq_pending) == 16, "kw_cpu irq ABI changed");
_Static_assert(offsetof(struct kw_cpu, budget) == 24, "kw_cpu budget ABI changed");
_Static_assert(offsetof(struct kw_cpu, icount) == 32, "kw_cpu icount ABI changed");
_Static_assert(offsetof(struct kw_cpu, ev) == 40, "kw_cpu event ABI changed");
_Static_assert(offsetof(struct kw_cpu, jit_busy) == 64, "kw_cpu jit_busy ABI changed");
_Static_assert(offsetof(struct kw_cpu, flush_all) == 68, "kw_cpu flush_all ABI changed");

// Wafex consumes only its existing SnapshotDispatch API.  This adapter owns
// register translation, page grants, Linux event conversion, and slot glue;
// it has no cache lookup, hash, or eviction policy.
__attribute__((import_module("wafex"), import_name("compile_snapshot")))
extern int kwfex_compile_snapshot(uint64_t pc, const void *bytes,
                                  unsigned length, unsigned *instruction_count,
                                  void *output, unsigned output_capacity,
                                  unsigned instruction_limit);

#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
// Optional v1.9.31+ host import backed by compiler.wasm's WafexGetLastDecodedBytes().
// Strictly gated so v1.9.30 bundles and harnesses keep the exact existing import ABI.
__attribute__((import_module("wafex"), import_name("take_consumed_bytes")))
extern uint32_t kwfex_take_consumed_bytes(void);
#endif

#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
// Optional v1.9.40+ host imports for non-contiguous 2-page branch tracing
// (C3-w131 / H1-w303 / H1-w305). Strictly gated so v1.9.38/v1.9.39 bundles
// keep the exact existing import ABI and emit byte-identical object code.
#ifndef WAFEX_SNAPSHOT_FLAG_BRANCH_PAGE
#define WAFEX_SNAPSHOT_FLAG_BRANCH_PAGE 0x01000000u
#endif
__attribute__((import_module("wafex"), import_name("get_requested_branch_page")))
extern uint64_t kwfex_get_requested_branch_page(void);

__attribute__((import_module("wafex"), import_name("compile_snapshot_2page")))
extern int kwfex_compile_snapshot_2page(
    uint64_t pc, const void *page1_bytes, unsigned page1_length,
    uint64_t page2_base, const void *page2_bytes, unsigned page2_length,
    unsigned *instruction_count, void *output, unsigned output_capacity,
    unsigned instruction_limit, uint32_t flags);
#endif

// The Node/Wasm host supplies the cache setting per kernel instance and
// returns zero when no setting was requested.
__attribute__((import_module("wafex"), import_name("mode0_enabled")))
extern uint32_t kwfex_mode0_enabled(void);

__attribute__((import_module("wafex"), import_name("multiblock_enabled")))
extern uint32_t kwfex_multiblock_enabled(void);

// memory.o v1.9.1 exposes both the frame-addressed grant-cache flush and the
// wrap-safe external-memory TLB flush.
extern void WafexFlushExternalMemoryCache(void *frame_address);
extern void WafexFlushExternalMemoryTlb(void);

struct abi10_cpu_state {
    struct kw_cpu *cpu;
    void *frame;
    struct kwfex_mm_tracker *tracker;
    uint64_t last_phys_base;
    uint32_t phys_base_valid;
    uint64_t enabled_isa;
    uint32_t tsc_aux;
    uint64_t calls;
    uint64_t blocks;
    uint64_t retired;
    uint64_t faults;
    uint64_t syscalls;
    uint64_t unsupported;
    struct kwfex_abi10_cursor cache_cursor;
};

struct abi10_call {
    struct kw_cpu *cpu;
    struct abi10_cpu_state *state;
    struct kwfex_mm_tracker *tracker;
    uint64_t handle;
    uint64_t *remaining_budget;
    unsigned force_one_instruction;
    unsigned retry_after_flush;
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
    uint32_t last_consumed_bytes;
#endif
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
    uint64_t pending_branch_page2;
#endif
    unsigned char rejected[16];
    unsigned rejected_length;
};

#ifndef ABI10_DISPATCH_INSTANCES
#define ABI10_DISPATCH_INSTANCES 1u
#endif
static struct abi10_cpu_state cpu_states[ABI10_CPU_LIMIT];
_Alignas(64) static struct WafexSnapshotDispatchInstance dispatch_instances[ABI10_DISPATCH_INSTANCES];
static struct abi10_call *active_call;
static unsigned char module_bytes[ABI10_MODULE_CAPACITY];
static uint64_t backend_stats[32];
static uint64_t pfn_rebind_hits;
static uint64_t dispatch_config_stats[2];
static uint64_t adapter_diagnostics[10];
static uint64_t phase_stats[9];
static uint64_t exit_reason_stats[10];
static uint64_t flush_diag_stats[32];
static uint64_t signal_redirect_diag[5];
static uint64_t flush_nr_diag[51];
static uint64_t mode0_poll_calls;
static uint64_t mode0_poll_overflows;
static uint64_t mode0_poll_max_batch;
static uint64_t mode0_poll_events_total;
static uint64_t mode0_poll_by_kind[9];
static uint32_t initialized;
static uint32_t backend_init_failure_stage;
static uint32_t mode0_enabled;
static uint32_t multiblock_enabled;
static uint32_t dispatcher_mode;
static struct WafexExtCache wafex_cache;
static uint64_t physical_invalidator_calls;
static uint64_t physical_invalidated_blocks;
static uint32_t phase_first_eviction_owner;
static struct WafexExternalCodeCacheAdapter wafex_adapter;
static struct WafexPersistentDispatchHooks persistent_hooks;
static struct WafexPersistentDispatchStats persistent_stats;
#ifdef WAFEX_SNAPSHOT_DISPATCH_TAIL_CACHE_SIZE
static struct WafexResolvedTailCache tail_cache;
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_INLINE_EPOCH_SIZE
static uint64_t inline_epoch_flags;
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_INLINE_WASM_TAIL_CACHE_SIZE
static struct WafexInlineWasmTailCache inline_wasm_tail_cache;
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_TAIL_MISS_REASONS_SIZE
static uint64_t tail_miss_reasons[WafexTailMissReasonCount];
_Static_assert(WafexTailMissReasonCount == 4u,
               "tail_miss_reasons ABI expects 4 buckets");
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_REBIND_COUNTER_SIZE
#if defined(WAFEX_SNAPSHOT_DISPATCH_INLINE_TAIL_EPOCH_SIZE) || \
    defined(WAFEX_SNAPSHOT_DISPATCH_AVX_HIGH_SIZE) || \
    defined(WAFEX_SNAPSHOT_DISPATCH_XCR0_SIZE) || \
    (defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR)
static struct WafexSnapshotDispatchHooks snapshot_hooks = {
#else
static const struct WafexSnapshotDispatchHooks snapshot_hooks = {
#endif
    .hooks_size = sizeof(snapshot_hooks),
    .lookup_block_with_snapshot =
        WafexExternalCodeCacheAdapterLookupBlockWithSnapshotHook,
    .pfn_rebind_hits = &pfn_rebind_hits,
#ifdef WAFEX_SNAPSHOT_DISPATCH_TAIL_CACHE_SIZE
    .tail_cache = &tail_cache,
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_INLINE_EPOCH_SIZE
    .inline_epoch_flags = &inline_epoch_flags,
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_INLINE_WASM_TAIL_CACHE_SIZE
    .inline_wasm_tail_cache = &inline_wasm_tail_cache,
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_TAIL_MISS_REASONS_SIZE
    .tail_miss_reasons = tail_miss_reasons,
#endif
};
#endif
static uint32_t persistent_ready;
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
static struct WafexCirSidecar cir_sidecar;
static uint64_t cir_direct_link_epoch = 1ULL;
// A failed authorization or a side exit may immediately redispatch at the
// same PC. Let a JIT block handle that retry even if no CIR entry survived.
static uint64_t cir_previous_pc;
static unsigned cir_previous_staged;
static uint64_t cir_sidecar_diag[32];
#if defined(KWFEX_CIR_REASON_DIAGNOSTICS) && KWFEX_CIR_REASON_DIAGNOSTICS
/* Experimental, single-vCPU diagnostic state. Never consulted by dispatch. */
static uint64_t cir_reason_diag[72];
static uint64_t cir_exec_status[64];
static uint64_t cir_exec_retry, cir_exec_fatal, cir_exec_anomaly;
#if defined(KWFEX_CIR_PRIVATE_WRITES) && KWFEX_CIR_PRIVATE_WRITES
/* Explicit CI control; the default remains the original read-only executor. */
static unsigned cir_private_enabled;
static int cir_private_execute(uint8_t *frame, size_t frame_size,
                               const uint8_t *buf, size_t buf_len, uint32_t budget,
                               const struct WafexCirMemOpsMirror *ops,
                               struct WafexCirExecResultMirror *out);
#endif
static int cir_reason_execute(uint8_t *frame, size_t frame_size,
                              const uint8_t *buf, size_t buf_len, uint32_t budget,
                              const struct WafexCirMemOpsMirror *ops,
                              struct WafexCirExecResultMirror *out) {
#if defined(KWFEX_CIR_PRIVATE_WRITES) && KWFEX_CIR_PRIVATE_WRITES
    const int ok = cir_private_enabled
        ? cir_private_execute(frame, frame_size, buf, buf_len, budget, ops, out)
        : WafexColdIR2BExecute(frame, frame_size, buf, buf_len, budget, ops, out);
#else
    const int ok = WafexColdIR2BExecute(frame, frame_size, buf, buf_len, budget, ops, out);
#endif
    if (out->status < 64u) ++cir_exec_status[out->status];
    else ++cir_exec_anomaly;
    /* The pinned sidecar accepts OK with a positive count <= run budget.
     * A count beyond the passed step budget makes residual attribution invalid. */
    if (ok && out->status == WAFEX_CIR_SIDECAR_STATUS_OK &&
        out->completed_insns > budget) {
        ++cir_exec_anomaly;
    } else if (!(ok && out->status == WAFEX_CIR_SIDECAR_STATUS_OK &&
                 out->completed_insns > 0u)) {
        if (out->status == WAFEX_CIR_SIDECAR_STATUS_ROLLBACK_FAILED || out->committed_store)
            ++cir_exec_fatal;
        else
            ++cir_exec_retry;
    }
    return ok;
}
#endif
static uint64_t cir_range_diag[6];
static uint64_t cir_range_start;
static uint64_t cir_range_end;
static uint64_t cir_rebind_diag[2];
static uint32_t cir_rebind_requested;
static struct kw_cpu *cir_rebind_cpu;
static uint64_t cir_ghost_diag[7];
static uint32_t cir_ghost_requested;
static uint64_t cir_trace_count_out;
static struct WafexCirTraceEvent cir_trace_linear[WAFEX_CIR_TRACE_CAP];
#endif
static uint32_t adapter_install_block_calls;
static uint32_t adapter_install_module_calls;
static int32_t adapter_install_block_result;

static uint32_t invalidate_wafex_phys(void *cache, uint64_t first,
                                      uint64_t end);
static int initialize_mode0_cache(void);

static struct abi10_cpu_state *state_for(struct kw_cpu *cpu, int create) {
    if (!cpu) return 0;
    // C2 W161/W162: single-vCPU Track B hot path hits slot 0 directly (NULL-safe).
    if (__builtin_expect(cpu_states[0].cpu == cpu, 1)) return &cpu_states[0];
    for (unsigned i = 1; i < ABI10_CPU_LIMIT; ++i) {
        if (cpu_states[i].cpu == cpu)
            return &cpu_states[i];
    }
    if (!create) return 0;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (cpu_states[i].cpu) continue;
        cpu_states[i].cpu = cpu;
        if (kwfex_abi10_register_cpu(cpu, cpu->phys_base) < 0) {
            cpu_states[i].cpu = 0;
            return 0;
        }
        struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(cpu);
        if (!tracker) __builtin_trap();
        cpu_states[i].tracker = tracker;
        cpu_states[i].last_phys_base = cpu->phys_base;
        cpu_states[i].phys_base_valid = 1u;
        cpu_states[i].cache_cursor.last_seq = tracker->code_gen;
        cpu_states[i].cache_cursor.last_as_id = tracker->active_as_id;
        return &cpu_states[i];
    }
    return 0;
}

static struct abi10_cpu_state *state_for_frame(void *frame) {
    if (!frame) return 0;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (cpu_states[i].cpu && cpu_states[i].frame == frame)
            return &cpu_states[i];
    }
    return 0;
}

// The generic Wafex ProcessorInfo.o reports the host OS CPU. In unkernel,
// Linux supplies IA32_TSC_AUX through kw_x64_set_tsc_aux; bind RDTSCP/RDPID
// to that guest-visible value using the dispatcher frame as the CPU key.
uint64_t WafexProcessorID(void *frame) {
    struct abi10_cpu_state *state = state_for_frame(frame);
    if (!state) __builtin_trap();
    return state->tsc_aux;
}

static void flush_frame(void *user_data, void *frame) {
    (void)user_data;
    if (frame) WafexFlushExternalMemoryCache(frame);
}

static int release_all_slots(void) {
    if (mode0_enabled && persistent_ready)
        return WafexPersistentDispatchReleaseAll(&persistent_hooks) ? 0 : -1;
    return kwfex_slot_release_all() == SLOT_OK ? 0 : -1;
}

static void initialize_backend(void) {
    if (initialized) return;
    mode0_enabled = kwfex_mode0_enabled() == 1u;
    uint32_t requested_mode = kwfex_multiblock_enabled();
    // Older host harnesses passed a boolean multiblock flag. Preserve that
    // input as Mode 2 while keeping the live dispatcher mask strictly 0/2/3.
    if (requested_mode == 1u) requested_mode = 2u;
    if (requested_mode != 0u && requested_mode != 2u && requested_mode != 3u)
        __builtin_trap();
    dispatcher_mode = mode0_enabled ? requested_mode : 0u;
    multiblock_enabled = (dispatcher_mode & 2u) != 0u;
    (void)kwfex_abi10_init();
    const struct kwfex_abi10_slot_ops slot_ops = {
        .release_all = release_all_slots,
        .user_data = 0,
    };
    kwfex_abi10_set_slot_ops(&slot_ops);
    kwfex_abi10_set_memory_flush_hook(flush_frame, 0);
    kwfex_abi10_backend_set_cache_invalidator(invalidate_wafex_phys,
                                               &wafex_cache);
    if (!initialize_mode0_cache()) {
        if (backend_init_failure_stage == 0u)
            backend_init_failure_stage = 10u;
        __builtin_trap();
    }
    backend_init_failure_stage = 2u;
    if (!WafexExternalCodeCacheAdapterSetPersistentReuse(
            &wafex_adapter, mode0_enabled)) {
        backend_init_failure_stage = 3u;
        __builtin_trap();
    }
    initialized = 1;
    backend_init_failure_stage = 0u;
}

void kwfex_abi10_backend_set_cache_invalidator(
    kwfex_abi10_cache_invalidate_phys_fn fn, void *user_data) {
    kwfex_abi10_set_phys_invalidate_hook(fn, user_data);
}

static uint32_t invalidate_wafex_phys(void *cache, uint64_t first,
                                      uint64_t end) {
    ++physical_invalidator_calls;
    uint32_t invalidated = WafexExtCacheInvalidatePhysRange(cache, first, end);
    physical_invalidated_blocks += invalidated;
#ifdef WAFEX_SNAPSHOT_DISPATCH_INLINE_EPOCH_SIZE
    __atomic_store_n(&inline_epoch_flags,
                     (wafex_cache.epoch << 1) |
                         (wafex_cache.need_data_cache_flush ? 1ULL : 0ULL),
                     __ATOMIC_RELEASE);
#endif
    if (invalidated && !phase_first_eviction_owner)
        phase_first_eviction_owner = 1u;
    return invalidated;
}

void kwfex_abi10_backend_bind_wafex_cache(void *wafex_cache) {
    if (wafex_cache)
        kwfex_abi10_backend_set_cache_invalidator(invalidate_wafex_phys,
                                                  wafex_cache);
    else
        kwfex_abi10_backend_set_cache_invalidator(0, 0);
}

void kwfex_abi10_backend_host_reset(struct kw_cpu *cpu) {
    struct abi10_cpu_state *state = state_for(cpu, 0);
    if (state) {
        state->frame = 0;
        state->phys_base_valid = 0u;
        state->tracker = kwfex_abi10_tracker(cpu);
    }
}

__attribute__((export_name("kwfex_abi10_backend_stats")))
uintptr_t kwfex_abi10_backend_stats(void) {
    const struct kwfex_slot_stats *slots = kwfex_slot_stats();
    backend_stats[6] = slots->active;
    backend_stats[7] = slots->installed;
    backend_stats[8] = slots->released;
    backend_stats[9] = 0;
    backend_stats[10] = 0;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (!cpu_states[i].cpu) continue;
        backend_stats[9] += cpu_states[i].cpu->jit_busy != 0;
        backend_stats[10] += cpu_states[i].cpu->flush_all != 0;
    }
    backend_stats[11] = mode0_enabled;
    if (mode0_enabled) {
        backend_stats[12] = persistent_stats.cache_hits;
        backend_stats[13] = persistent_stats.cache_misses;
        backend_stats[14] = persistent_stats.compiles;
        backend_stats[15] = wafex_cache.active;
        backend_stats[16] = persistent_stats.evictions;
        backend_stats[17] = wafex_cache.stats.installs;
        backend_stats[18] = wafex_cache.stats.invalidations;
        backend_stats[19] = persistent_stats.retired_instructions;
    } else {
        for (unsigned i = 12; i < 20; ++i) backend_stats[i] = 0;
    }
    backend_stats[20] = physical_invalidator_calls;
    backend_stats[21] = physical_invalidated_blocks;
    backend_stats[22] = multiblock_enabled;
    backend_stats[23] = persistent_hooks.enable_direct_chaining & 3u;
    backend_stats[24] = wafex_adapter.enable_direct_chaining;
    backend_stats[25] = persistent_stats.dispatcher_entries;
    backend_stats[26] = persistent_stats.direct_tail_hits;
    backend_stats[27] = persistent_stats.tail_resolve_calls;
    backend_stats[28] = persistent_stats.tail_resolve_hits;
    backend_stats[29] = persistent_stats.tail_resolve_misses;
    // This Wafex ABI has no separate reject counter; rejected tail resolves
    // are included in tail_resolve_misses.
    backend_stats[30] = persistent_stats.tail_resolve_misses;
    backend_stats[31] = pfn_rebind_hits;
    return (uintptr_t)backend_stats;
}

// Read back the configuration actually consumed by the dispatch call site:
// [0] is SnapshotDispatch's bitmask (0 or 2), [1] is the adapter's boolean.
__attribute__((export_name("kwfex_abi10_dispatch_config")))
uintptr_t kwfex_abi10_dispatch_config(void) {
    dispatch_config_stats[0] = persistent_hooks.enable_direct_chaining & 3u;
    dispatch_config_stats[1] = wafex_adapter.enable_direct_chaining;
    return (uintptr_t)dispatch_config_stats;
}

// Diagnostic view of the Wafex-owned install callback boundary. Values:
// callback calls, module-install calls, last callback result, prepared valid,
// prepared block count, prepared writable, adapter metadata failures,
// Wafex cache compile errors, Wafex cache install retries, Wafex cache rollbacks.
__attribute__((export_name("kwfex_abi10_adapter_diagnostics")))
uintptr_t kwfex_abi10_adapter_diagnostics(void) {
    adapter_diagnostics[0] = adapter_install_block_calls;
    adapter_diagnostics[1] = adapter_install_module_calls;
    adapter_diagnostics[2] = (uint64_t)(int64_t)adapter_install_block_result;
    adapter_diagnostics[3] = wafex_cache.prepared.valid;
    adapter_diagnostics[4] = wafex_cache.prepared.block_count;
    adapter_diagnostics[5] = wafex_cache.prepared.effective_writable;
    adapter_diagnostics[6] = wafex_adapter.metadata_failures;
    adapter_diagnostics[7] = wafex_cache.stats.compile_errors;
    adapter_diagnostics[8] = wafex_cache.stats.install_retries;
    adapter_diagnostics[9] = wafex_cache.stats.install_rollbacks;
    return (uintptr_t)adapter_diagnostics;
}

__attribute__((export_name("kwfex_abi10_backend_init_failure_stage")))
uint32_t kwfex_abi10_backend_init_failure_stage(void) {
    return backend_init_failure_stage;
}

// Compact live counters for serial phase boundaries. Array order:
// hits, misses, phys calls, direct evictions, other invalidation evictions,
// total invalidation evictions, slot active, installed, released.
__attribute__((export_name("kwfex_abi10_phase_stats")))
uintptr_t kwfex_abi10_phase_stats(void) {
    const struct kwfex_slot_stats *slots = kwfex_slot_stats();
    uint64_t total_invalidations = wafex_cache.stats.invalidations;
    phase_stats[0] = mode0_enabled ? persistent_stats.cache_hits : 0;
    phase_stats[1] = mode0_enabled ? persistent_stats.cache_misses : 0;
    phase_stats[2] = physical_invalidator_calls;
    phase_stats[3] = physical_invalidated_blocks;
    phase_stats[4] = total_invalidations >= physical_invalidated_blocks
        ? total_invalidations - physical_invalidated_blocks : 0;
    phase_stats[5] = total_invalidations;
    phase_stats[6] = slots->active;
    phase_stats[7] = slots->installed;
    phase_stats[8] = slots->released;
    return (uintptr_t)phase_stats;
}

// ABI 10 event counters in KW_EV_* numeric order. These are sampled by the
// real-kernel harness so each configuration records observed exit causes.
__attribute__((export_name("kwfex_abi10_exit_reasons")))
uintptr_t kwfex_abi10_exit_reasons(void) {
    return (uintptr_t)exit_reason_stats;
}

// Fine-grained cache eviction and mm_invalidation diagnostic counters.
__attribute__((export_name("kwfex_abi10_flush_diag")))
uintptr_t kwfex_abi10_flush_diag(void) {
    flush_diag_stats[0] = wafex_cache.stats.flush_all_evictions;
    flush_diag_stats[1] = wafex_cache.stats.range_inval_evictions;
    flush_diag_stats[2] = wafex_cache.stats.phys_inval_evictions;
    flush_diag_stats[3] = wafex_cache.stats.order_b_flushes;
    flush_diag_stats[4] = wafex_cache.stats.invalidations;
    flush_diag_stats[5] = wafex_cache.stats.stale_replaces;
    flush_diag_stats[6] = wafex_cache.stats.pfn_rebind_hits;
    flush_diag_stats[7] = wafex_cache.stats.phys_inval_fast_skips;
    flush_diag_stats[8] = wafex_cache.stats.va_inval_fast_skips;
    flush_diag_stats[9] = wafex_cache.stats.alias_inval_fast_skips;
    struct kwfex_mm_tracker *t = 0;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (cpu_states[i].cpu) {
            t = kwfex_abi10_tracker(cpu_states[i].cpu);
            break;
        }
    }
    flush_diag_stats[10] = t ? t->count_as_switch : 0;
    flush_diag_stats[11] = t ? t->count_flush_all : 0;
    flush_diag_stats[12] = t ? t->count_flush_range : 0;
    flush_diag_stats[13] = t ? t->count_writable_alias : 0;
    flush_diag_stats[14] = t ? t->count_kernel_write : 0;
    flush_diag_stats[15] = t ? t->count_syscall_filtered : 0;
    flush_diag_stats[16] = t ? t->count_signal_redirect : 0;
    flush_diag_stats[17] = t ? t->count_data_cache_flush : 0;
    flush_diag_stats[18] = t ? t->exec_pfn_overflowed : 0;
    flush_diag_stats[19] = t ? t->active_write_overflowed : 0;
    flush_diag_stats[20] = t ? t->exec_pfn_count : 0;
    flush_diag_stats[21] = t ? t->active_write_pfn_count : 0;
    flush_diag_stats[22] = mode0_poll_calls;
    flush_diag_stats[23] = mode0_poll_overflows;
    flush_diag_stats[24] = mode0_poll_max_batch;
    flush_diag_stats[25] = mode0_poll_events_total;
    flush_diag_stats[26] = mode0_poll_by_kind[1]; // AS_SWITCH
    flush_diag_stats[27] = mode0_poll_by_kind[5]; // KERNEL_WRITE
    flush_diag_stats[28] = t ? t->count_unbind_all : 0;
    flush_diag_stats[29] = mode0_poll_by_kind[7]; // UNBIND_ALL_MAPPINGS
#ifdef KWFEX_EXT_CACHE_HAS_C1W88_TELEMETRY
    flush_diag_stats[30] = wafex_cache.stats.rebind_hash_mismatches;
    flush_diag_stats[31] = wafex_cache.stats.rebind_perm_or_mode_rejects;
#else
    flush_diag_stats[30] = 0;
    flush_diag_stats[31] = 0;
#endif
    return (uintptr_t)flush_diag_stats;
}

// Per-syscall redirect histogram (C1 W97): [wait4, rt_sigsuspend, pause, futex, other].
__attribute__((export_name("kwfex_abi10_signal_redirect_diag")))
uintptr_t kwfex_abi10_signal_redirect_diag(void) {
    struct kwfex_mm_tracker *t = 0;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (cpu_states[i].cpu) {
            t = kwfex_abi10_tracker(cpu_states[i].cpu);
            break;
        }
    }
    for (unsigned i = 0; i < 5u; ++i)
        signal_redirect_diag[i] = t ? t->count_signal_redirect_by_nr[i] : 0;
    return (uintptr_t)signal_redirect_diag;
}

// Top-NR diagnostics (C2 W46 + C2 W107):
//   [0..15]  = 8x (nr, count) for 'other' signal redirects
//   [16]     = sig_other_overflow_count
//   [17..32] = 8x (nr, count) for wildcard kWrite(0) syscalls
//   [33]     = kwrite_wildcard_overflow_count
//   [34..49] = 8x (arg0, count) for wildcard prctl(157) options
//   [50]     = prctl_wildcard_overflow_count
// C2 W138: Separate read-only Bloom-skip diagnostic getter (leaves
// kwfex_abi10_flush_nr_diag strictly untouched at 51 slots; 0 B .data/.bss).
__attribute__((export_name("kwfex_abi10_bloom_skip_hits")))
uint64_t kwfex_abi10_bloom_skip_hits(void) {
    uint64_t total = 0u;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (cpu_states[i].cpu) {
            total += kwfex_mm_bloom_skip_hits(kwfex_abi10_tracker(cpu_states[i].cpu));
        }
    }
    return total;
}

// C2 W146: zero-arg read-only sum of coalesced non-exec flush_tlb_range merges across CPUs.
__attribute__((export_name("kwfex_abi10_coalesced_range_merges_total")))
uint64_t kwfex_abi10_coalesced_range_merges_total(void) {
    uint64_t total = 0u;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (cpu_states[i].cpu) {
            total += kwfex_abi10_coalesced_range_merges(cpu_states[i].cpu);
        }
    }
    return total;
}

__attribute__((export_name("kwfex_abi10_flush_nr_diag")))
uintptr_t kwfex_abi10_flush_nr_diag(void) {
    struct kwfex_mm_tracker *t = 0;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (cpu_states[i].cpu) {
            t = kwfex_abi10_tracker(cpu_states[i].cpu);
            break;
        }
    }
    for (unsigned i = 0; i < KWFEX_TOP_NR_DIAG_CAP; ++i) {
        flush_nr_diag[i * 2u] = t ? t->sig_other_top_nrs[i].nr : 0;
        flush_nr_diag[i * 2u + 1u] = t ? t->sig_other_top_nrs[i].count : 0;
        flush_nr_diag[17u + i * 2u] = t ? t->kwrite_wildcard_top_nrs[i].nr : 0;
        flush_nr_diag[17u + i * 2u + 1u] = t ? t->kwrite_wildcard_top_nrs[i].count : 0;
        flush_nr_diag[34u + i * 2u] = t ? t->prctl_wildcard_top_opts[i].nr : 0;
        flush_nr_diag[34u + i * 2u + 1u] = t ? t->prctl_wildcard_top_opts[i].count : 0;
    }
    flush_nr_diag[16] = t ? t->sig_other_overflow_count : 0;
    flush_nr_diag[33] = t ? t->kwrite_wildcard_overflow_count : 0;
    flush_nr_diag[50] = t ? t->prctl_wildcard_overflow_count : 0;
    return (uintptr_t)flush_nr_diag;
}

#ifdef WAFEX_SNAPSHOT_DISPATCH_TAIL_MISS_REASONS_SIZE
// 4-bucket tail-resolve miss reason histogram (C3 W77):
//   [0] budget_zero_or_gate
//   [1] lookup_limit_exceeded
//   [2] l2_conflict_fast_hit
//   [3] slow_lookup
__attribute__((export_name("kwfex_abi10_tail_miss_diag")))
uintptr_t kwfex_abi10_tail_miss_diag(void) {
    return (uintptr_t)tail_miss_reasons;
}
#endif

__attribute__((export_name("kwfex_abi10_phase_eviction_owner")))
uint32_t kwfex_abi10_phase_eviction_owner(void) {
    return phase_first_eviction_owner;
}

__attribute__((export_name("kwfex_abi10_phase_checkpoint")))
void kwfex_abi10_phase_checkpoint(void) {
    phase_first_eviction_owner = 0u;
}

// The real kernel reaches this through kw_host_reset. The Node harness also
// calls it after a clean Power down so persistent cache-owned modules are
// retired before host/table accounting is checked.
__attribute__((export_name("kwfex_abi10_backend_shutdown")))
int kwfex_abi10_backend_shutdown(void) {
    initialize_backend();
    return release_all_slots() == 0 ? 0 : -1;
}

enum {
    PTE_VALID = 1u,
    PTE_READ = 2u,
    PTE_WRITE = 4u,
    PTE_EXEC = 8u,
    PTE_USER = 16u,
    PTE_ACCESSED = 64u,
    PTE_DIRTY = 128u,
};

static uint64_t pte_pa(uint64_t pte) {
    return ((pte >> 10) & ((1ULL << 44) - 1ULL)) << 12;
}

static uint64_t leaf_pte(const struct kw_cpu *cpu, uint64_t va) {
    if (va >> 48) return 0;
    // C2 W149: hoist phys_base into a register so the volatile PTE load in
    // each level does not force 4 redundant reloads of cpu->phys_base.
    const uint64_t phys_base = cpu->phys_base;
    uint64_t table = cpu->pgd;
    for (int level = 3; level >= 0; --level) {
        uint64_t offset = ((va >> (12 + level * 9)) & 511ULL) * 8ULL;
        if (table > UINT64_MAX - offset || phys_base > UINT64_MAX - table - offset)
            return 0;
        uint64_t pte = *(const volatile uint64_t *)(uintptr_t)(phys_base + table + offset);
        if (!(pte & PTE_VALID)) return 0;
        if (pte & (PTE_READ | PTE_WRITE | PTE_EXEC)) {
            if (level != 0) return 0;
            return pte;
        }
        table = pte_pa(pte);
    }
    return 0;
}

static uint64_t va_to_pfn(void *opaque, uint64_t va, int *out_valid) {
    struct abi10_call *call = opaque;
    uint64_t pte = leaf_pte(call->cpu, va);
    int valid = (pte & (PTE_VALID | PTE_USER | PTE_ACCESSED)) ==
                (PTE_VALID | PTE_USER | PTE_ACCESSED);
    if (out_valid) *out_valid = valid;
    return pte_pa(pte) >> 12;
}

static int read_user_ro(void *opaque, uint64_t va, void *dst, uint64_t len) {
    struct abi10_call *call = opaque;
    struct kw_cpu *cpu = call->cpu;
    uint8_t *out = dst;
    uint64_t rem = len;
    uint64_t cur = va;
    if (!out || cur > UINT64_MAX - (len ? len - 1ULL : 0ULL))
        return -1;
    while (rem > 0ULL) {
        uint64_t pte = leaf_pte(cpu, cur);
        unsigned req = PTE_VALID | PTE_USER | PTE_READ | PTE_ACCESSED;
        if ((pte & req) != req)
            return -1;
        uint64_t off = cur & ABI10_PAGE_MASK;
        uint64_t chunk = (ABI10_PAGE_SIZE - off < rem) ? (ABI10_PAGE_SIZE - off) : rem;
        uint64_t pa = pte_pa(pte) + off;
        if (cpu->phys_base > UINT64_MAX - pa)
            return -1;
        const volatile uint8_t *src = (const volatile uint8_t *)(uintptr_t)(cpu->phys_base + pa);
        for (uint64_t i = 0; i < chunk; ++i)
            out[i] = src[i];
        out += chunk;
        cur += chunk;
        rem -= chunk;
    }
    return 0;
}

#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
// A cold RET may read the Linux user stack, but only with the same checked
// read grant used for guest bytes. Faults and all writes retry in the JIT.
static int cir_read_user(void *opaque, uint64_t va, uint8_t width, uint64_t *out) {
    (void)opaque;
    if (!active_call || !out || cir_sidecar.jit_busy || cir_sidecar.compile_window_open ||
        (width != 1 && width != 2 && width != 4 && width != 8))
        return -1;
    uint8_t bytes[8];
    if (read_user_ro(active_call, va, bytes, width) != 0) return -1;
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= (uint64_t)bytes[i] << (i * 8u);
    *out = value;
    return 0;
}
#endif

static struct WafexPage resolve_page(void *opaque, uint64_t va,
                                     enum WafexAccess access, uint64_t rip,
                                     unsigned completed) {
    (void)rip;
    (void)completed;
    struct abi10_call *call = opaque;
    struct kw_cpu *cpu = call->cpu;
    uint64_t pte = leaf_pte(cpu, va);
    unsigned required = PTE_VALID | PTE_USER | PTE_ACCESSED;
    struct WafexPage page = {
        .present = !!(pte & PTE_VALID),
        .writable = !!(pte & PTE_WRITE),
    };
    int write = 0;
    switch (access) {
    case WafexExecute: required |= PTE_EXEC; break;
    case WafexRead: required |= PTE_READ; break;
    case WafexWrite: required |= PTE_READ | PTE_WRITE | PTE_DIRTY; write = 1; break;
    case WafexReadWrite: required |= PTE_READ | PTE_WRITE | PTE_DIRTY; write = 1; break;
    default: __builtin_trap();
    }
    if ((pte & required) != required) return page;
    const uint64_t phys_base = cpu->phys_base;
    const uint64_t pa = pte_pa(pte);
    if (phys_base > UINT64_MAX - pa) return page;
    page.base = (void *)(uintptr_t)(phys_base + pa);

    int flush = 0;
    const uint64_t pfn = pa >> 12;
    const uint64_t va_page = va & ~ABI10_PAGE_MASK;
    if (access == WafexExecute) {
        page.writable = (unsigned)kwfex_mm_record_exec(
            call->tracker, va_page, pfn, !!(pte & PTE_WRITE), &flush);
    } else if (write) {
        if (kwfex_mm_record_write(call->tracker, va_page, pfn)) {
            flush = 1;
            // The PFN is executable through an alias. Do not cache its write
            // grant; later writes must re-enter Linux MM invalidation.
            page.present = 2u;
        }
    }
    if (flush) {
        if (!kwfex_mm_consume_data_cache_flush(call->tracker))
            kwfex_mm_on_data_cache_flush(call->tracker);
        // The dispatcher frame has already been bound before data grants.
        if (call->state->frame)
            WafexFlushExternalMemoryCache(call->state->frame);
        else
            WafexFlushExternalMemoryTlb();
    }
    return page;
}

#if defined(KWFEX_CIR_PRIVATE_WRITES) && KWFEX_CIR_PRIVATE_WRITES
/* The kernel helper checks the current VMA and the actual struct page. PTE
 * bits alone cannot establish private anonymous ownership. It is linked only
 * in the opt-in, non-SMP, non-atomic experiment. */
extern int kwfex_cir_private_page(unsigned long pgd, unsigned long va,
                                  unsigned long pfn);
extern int kwfex_cir_private_begin(unsigned long pgd);
extern void kwfex_cir_private_end(void);
struct cir_pending_write {
    uint64_t va, value;
    uint8_t width;
};
struct cir_write_tx {
    uint8_t *frame;
    size_t frame_size;
    uint64_t va_page, pfn;
    int scope;
    unsigned probes, writes, backed, locked;
    struct cir_pending_write pending[WAFEX_CIR3_MAX_STORES];
};
/* Single CPU, synchronous execution. The backup is populated only for a
 * block that actually probes a store; the interpreter never writes the
 * guest before the transaction has succeeded. */
static _Alignas(16) uint8_t cir_write_frame_backup[SnapshotExtendedSize];
static unsigned cir_write_busy;
/* Schema, probes, state rejects, shape rejects, PTE rejects, Linux MM
 * rejects, tracker rejects, final recheck rejects, committed blocks/stores. */
static uint64_t cir_write_stats[10] = {1};
/* Optional diagnostic attribution for three exact guest entry PCs. The
 * counters do not participate in authorization or dispatch. Layout: schema,
 * then [attempts, probes, state, shape, PTE, Linux MM, tracker, recheck,
 * committed blocks, committed stores] for each PC. */
static uint64_t cir_write_scope_pc[3];
static uint64_t cir_write_scope_stats[31] = {1};
/* Per-scope rejection reasons: begin, then Linux helper return codes -1..-12.
 * Zero is never an authorization. These counters are diagnostic only. */
static uint64_t cir_write_mm_reasons[3][13];
/* Schema, direct CALL candidates, committed CALLs, rejected CALLs. */
static uint64_t cir_call_stats[4] = {1};

static int cir_write_scope_slot(const uint8_t *buf, size_t len) {
    if (!buf || len < 16u || buf[0] != 'C' || buf[1] != 'I' ||
        buf[2] != 'R' || (buf[3] != '3' && buf[3] != '4')) return -1;
    uint64_t pc = 0;
    for (unsigned i = 0; i < 8u; ++i) pc |= (uint64_t)buf[8u + i] << (8u * i);
    for (unsigned i = 0; i < 3u; ++i)
        if (cir_write_scope_pc[i] && cir_write_scope_pc[i] == pc) return (int)i;
    return -1;
}

/* Start with a deliberately narrow write experiment: one ordinary scalar
 * store, temporary-only address/value preparation, and a fallthrough or
 * direct jump. No stack, call/return, read/modify/write, flag, or vector
 * operations. The interpreter still validates the entire blob before use.
 * Every other shape keeps the original read-only interpreter callbacks and
 * therefore retries through the existing JIT path on a write. */
static int cir_write_simple_store(const uint8_t *buf, size_t len) {
    if (!buf || len < 4u || buf[0] != 'C' || buf[1] != 'I' || buf[2] != 'R') return 0;
    uint32_t count;
    size_t start;
    if (buf[3] == '3') {
        if (len < WAFEX_CIR3_HEADER_BYTES || buf[32] > WAFEX_CIR3_TERM_DIRECT_JMP ||
            !buf[34] || buf[34] > 2u || buf[35]) return 0;
        count = (uint32_t)buf[36] | ((uint32_t)buf[37] << 8) |
            ((uint32_t)buf[38] << 16) | ((uint32_t)buf[39] << 24);
        start = WAFEX_CIR3_HEADER_BYTES;
    } else if (buf[3] == '4') {
        start = WAFEX_CIR4_HEADER_BYTES + WAFEX_CIR4_BLOCK_BYTES;
        if (len < start || buf[16] != 1u || buf[18] != WAFEX_CIR4_HDR_FLAG_SAFE_PRED ||
            buf[19] || buf[24] || buf[25] || buf[28] > WAFEX_CIR3_TERM_DIRECT_JMP ||
            buf[30] || !buf[31] || buf[31] > 2u) return 0;
        count = (uint32_t)buf[20] | ((uint32_t)buf[21] << 8) |
            ((uint32_t)buf[22] << 16) | ((uint32_t)buf[23] << 24);
        if (count != ((uint32_t)buf[26] | ((uint32_t)buf[27] << 8))) return 0;
    } else return 0;
    if (!count || count > WAFEX_CIR3_MAX_RECORDS ||
        len != start + (size_t)count * WAFEX_CIR3_RECORD_BYTES) return 0;
    unsigned stores = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *rec = buf + start + (size_t)i * WAFEX_CIR3_RECORD_BYTES;
        if (rec[0] == WAFEX_CIR3_OP_STORE) {
            if (++stores > 1u) return 0;
        } else if ((rec[0] != WAFEX_CIR3_OP_COPY && rec[0] != WAFEX_CIR3_OP_CONST) ||
                   rec[2] < WAFEX_CIR3_GPR_COUNT) return 0;
    }
    return stores == 1u;
}

/* A CALL_REL terminator performs exactly one implicit stack store. Permit
 * only a single CIR3 block with scalar, non-memory records; the interpreter
 * validates operands and computes all register/flag changes in its shadow.
 * The same private-page transaction still authorizes and records the store. */
static int cir_write_simple_call(const uint8_t *buf, size_t len) {
    if (!buf || len < WAFEX_CIR3_HEADER_BYTES || buf[0] != 'C' || buf[1] != 'I' ||
        buf[2] != 'R' || buf[3] != '3' || buf[32] != WAFEX_CIR3_TERM_CALL_REL ||
        buf[33] || !buf[34] || buf[34] > 8u || buf[35]) return 0;
    const uint32_t count = (uint32_t)buf[36] | ((uint32_t)buf[37] << 8) |
        ((uint32_t)buf[38] << 16) | ((uint32_t)buf[39] << 24);
    if (count > WAFEX_CIR3_MAX_RECORDS ||
        len != WAFEX_CIR3_HEADER_BYTES + (size_t)count * WAFEX_CIR3_RECORD_BYTES) return 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t op = buf[WAFEX_CIR3_HEADER_BYTES + (size_t)i * WAFEX_CIR3_RECORD_BYTES];
        switch (op) {
        case WAFEX_CIR3_OP_CONST: case WAFEX_CIR3_OP_COPY:
        case WAFEX_CIR3_OP_ADD: case WAFEX_CIR3_OP_SUB:
        case WAFEX_CIR3_OP_AND: case WAFEX_CIR3_OP_OR: case WAFEX_CIR3_OP_XOR:
        case WAFEX_CIR3_OP_SHL: case WAFEX_CIR3_OP_SHR: case WAFEX_CIR3_OP_SAR:
        case WAFEX_CIR3_OP_NOT: case WAFEX_CIR3_OP_SELECT:
        case WAFEX_CIR3_OP_LOAD_NZCV: case WAFEX_CIR3_OP_STORE_NZCV:
        case WAFEX_CIR3_OP_STORE_PF: case WAFEX_CIR3_OP_STORE_AF:
        case WAFEX_CIR3_OP_STORE_DF: case WAFEX_CIR3_OP_CARRY_INVERT:
            break;
        default: return 0;
        }
    }
    return 1;
}

static int cir_write_authorize(uint64_t va, uint8_t width, uint64_t *out_pfn, int scope) {
    if (!active_call || !active_call->cpu || !active_call->tracker ||
        active_call->force_one_instruction || cir_sidecar.jit_busy ||
        cir_sidecar.compile_window_open ||
        active_call->cpu->pgd != active_call->tracker->active_pgd ||
        active_call->tracker->pgd_multithreaded ||
        active_call->tracker->mt_pgd_overflowed ||
        active_call->tracker->pgd_has_unsafe_pending_write ||
        active_call->tracker->data_cache_flush_pending) {
        ++cir_write_stats[2];
        return 0;
    }
    unsigned cpus = 0;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i)
        if (cpu_states[i].cpu) ++cpus;
    if (cpus != 1u) { ++cir_write_stats[2]; return 0; }
    if ((width != 1u && width != 2u && width != 4u && width != 8u) ||
        (va & ABI10_PAGE_MASK) > ABI10_PAGE_SIZE - width) {
        ++cir_write_stats[3];
        return 0;
    }
    const uint64_t pte = leaf_pte(active_call->cpu, va);
    const uint64_t req = PTE_VALID | PTE_USER | PTE_READ | PTE_WRITE |
                         PTE_ACCESSED | PTE_DIRTY;
    const uint64_t pfn = pte_pa(pte) >> 12;
    if ((pte & req) != req || (pte & PTE_EXEC) || !pfn) {
        ++cir_write_stats[4];
        return 0;
    }
    if (kwfex_mm_is_exec_pfn(active_call->tracker, pfn) ||
        kwfex_mm_is_mt_pending_write_pfn(active_call->tracker, pfn)) {
        ++cir_write_stats[6];
        return 0;
    }
    const int grant = kwfex_cir_private_page((unsigned long)active_call->cpu->pgd,
                                             (unsigned long)va, (unsigned long)pfn);
    if (grant != 1) {
        ++cir_write_stats[5];
        if (scope >= 0 && grant < 0 && grant >= -12)
            ++cir_write_mm_reasons[scope][-grant];
        return 0;
    }
    *out_pfn = pfn;
    return 1;
}

static int cir_probe_write(void *opaque, uint64_t va, uint8_t width) {
    struct cir_write_tx *tx = opaque;
    uint64_t pfn = 0;
    ++cir_write_stats[1];
    if (!tx || tx->probes >= WAFEX_CIR3_MAX_STORES ||
        tx->frame_size > sizeof(cir_write_frame_backup) ||
        !active_call || !active_call->cpu) return -1;
    if (!tx->locked) {
        if (!kwfex_cir_private_begin((unsigned long)active_call->cpu->pgd)) {
            ++cir_write_stats[5];
            if (tx->scope >= 0) ++cir_write_mm_reasons[tx->scope][0];
            return -1;
        }
        tx->locked = 1u;
    }
    if (!cir_write_authorize(va, width, &pfn, tx->scope)) return -1;
    const uint64_t page = va & ~ABI10_PAGE_MASK;
    if (tx->probes && (tx->va_page != page || tx->pfn != pfn)) {
        ++cir_write_stats[3];
        return -1;
    }
    if (!tx->backed) {
        for (size_t i = 0; i < tx->frame_size; ++i)
            cir_write_frame_backup[i] = tx->frame[i];
        tx->backed = 1u;
    }
    tx->va_page = page;
    tx->pfn = pfn;
    tx->pending[tx->probes++] = (struct cir_pending_write){.va = va, .width = width};
    return 0;
}

static int cir_stage_write(void *opaque, uint64_t va, uint8_t width, uint64_t value) {
    struct cir_write_tx *tx = opaque;
    if (!tx || tx->writes >= tx->probes || tx->pending[tx->writes].va != va ||
        tx->pending[tx->writes].width != width) return -1;
    tx->pending[tx->writes++].value = value;
    return 0;
}

static int cir_private_execute(uint8_t *frame, size_t frame_size,
                               const uint8_t *buf, size_t buf_len, uint32_t budget,
                               const struct WafexCirMemOpsMirror *ops,
                               struct WafexCirExecResultMirror *out) {
    const int scope = cir_write_scope_slot(buf, buf_len);
    const int direct_call = cir_private_enabled == 2u && cir_write_simple_call(buf, buf_len);
    const int eligible = direct_call || (cir_private_enabled == 1u && cir_write_simple_store(buf, buf_len));
    if (!eligible) {
        if (scope >= 0) {
            uint64_t *counts = &cir_write_scope_stats[1u + (unsigned)scope * 10u];
            ++counts[0];
            ++counts[3]; /* shape reject before any write probe */
        }
        return WafexColdIR2BExecute(frame, frame_size, buf, buf_len, budget, ops, out);
    }
    if (cir_write_busy || !ops || !frame || !out)
        return WafexColdIR2BExecute(frame, frame_size, buf, buf_len, budget, ops, out);
    if (direct_call) ++cir_call_stats[1];
    cir_write_busy = 1u;
    uint64_t before[9];
    if (scope >= 0)
        for (unsigned i = 0; i < 9u; ++i) before[i] = cir_write_stats[i + 1u];
    struct cir_write_tx tx = {.frame = frame, .frame_size = frame_size, .scope = scope};
    struct WafexCirMemOpsMirror local = *ops;
    local.ctx = &tx;
    local.probe_write = cir_probe_write;
    local.write = cir_stage_write;
    const int ok = WafexColdIR2BExecute(frame, frame_size, buf, buf_len, budget, &local, out);
    int commit = ok && out->status == WAFEX_CIR_SIDECAR_STATUS_OK;
    if (commit && tx.writes) {
        uint64_t pfn = 0;
        commit = tx.writes == tx.probes &&
                 cir_write_authorize(tx.pending[0].va, tx.pending[0].width, &pfn, scope) &&
                 pfn == tx.pfn;
        if (commit) {
            /* Recording before the store preserves the normal Order A/B
             * alias protocol. A code alias means no guest bytes are written. */
            commit = !kwfex_mm_record_write(active_call->tracker, tx.va_page, pfn);
        }
        if (!commit) ++cir_write_stats[7];
        else {
            const uint64_t pa = pfn << 12;
            const uint64_t base = active_call->cpu->phys_base;
            if (base > UINT64_MAX - pa - ABI10_PAGE_MASK) {
                commit = 0;
                ++cir_write_stats[7];
            } else {
                volatile uint8_t *page = (volatile uint8_t *)(uintptr_t)(base + pa);
                for (unsigned i = 0; i < tx.writes; ++i) {
                    const unsigned off = (unsigned)(tx.pending[i].va & ABI10_PAGE_MASK);
                    for (unsigned b = 0; b < tx.pending[i].width; ++b)
                        page[off + b] = (uint8_t)(tx.pending[i].value >> (8u * b));
                }
                ++cir_write_stats[8];
                cir_write_stats[9] += tx.writes;
                if (direct_call) ++cir_call_stats[2];
            }
        }
    } else if (commit && tx.probes) {
        commit = 0;
        ++cir_write_stats[7];
    }
    if (!commit && tx.backed) {
        for (size_t i = 0; i < frame_size; ++i) frame[i] = cir_write_frame_backup[i];
        /* All staged writes were private scratch, so a retry is safe. */
        if (ok || out->committed_store) {
            *out = (struct WafexCirExecResultMirror){.status = WAFEX_CIR3_ERR_MEM_WRITE_FAULT};
        }
    }
    if (direct_call && !commit) ++cir_call_stats[3];
    if (scope >= 0) {
        uint64_t *counts = &cir_write_scope_stats[1u + (unsigned)scope * 10u];
        ++counts[0];
        for (unsigned i = 0; i < 9u; ++i)
            counts[i + 1u] += cir_write_stats[i + 1u] - before[i];
    }
    cir_write_busy = 0u;
    if (tx.locked) kwfex_cir_private_end();
    return commit ? 1 : 0;
}
#endif

static void release_module(void);

static void compile_window_open(struct kw_cpu *cpu) {
#if defined(__wasm_atomics__)
    __atomic_store_n(&cpu->jit_busy, 1u, __ATOMIC_SEQ_CST);
#else
    cpu->jit_busy = 1u;
    __asm__ volatile("" ::: "memory");
#endif
}

static uint32_t take_flush_all(struct kw_cpu *cpu) {
#if defined(__wasm_atomics__)
    return __atomic_exchange_n(&cpu->flush_all, 0u, __ATOMIC_SEQ_CST);
#else
    uint32_t flush = cpu->flush_all;
    cpu->flush_all = 0u;
    __asm__ volatile("" ::: "memory");
    return flush;
#endif
}

static int compile_window_close(struct kw_cpu *cpu) {
#if defined(__wasm_atomics__)
    __atomic_store_n(&cpu->jit_busy, 0u, __ATOMIC_SEQ_CST);
#else
    cpu->jit_busy = 0u;
    __asm__ volatile("" ::: "memory");
#endif
    if (!take_flush_all(cpu)) return 0;
    // The wrapper reaches both the ARM64 TLB state and ExternalMM's
    // invalidation hook. Untagged cpu->flush_all MUST stay conservative.
    kwfex_abi10_set_untagged_flush(1);
    kw_flush_tlb_all(cpu);
    kwfex_abi10_set_untagged_flush(0);
    return 1;
}

_Static_assert(sizeof(struct kwfex_abi10_event) ==
                   sizeof(struct WafexExtCacheInvEvent),
               "ABI10/Wafex invalidation record size changed");

static int mode0_compile_snapshot(void *user_data, uint64_t pc,
                                  const unsigned char *bytes, unsigned length,
                                  unsigned *out_decoded,
                                  unsigned char *wasm_bytes,
                                  unsigned wasm_capacity, unsigned limit) {
    (void)user_data;
    if (!active_call || !out_decoded) return 0;
    struct abi10_call *call = active_call;
    call->rejected_length = length < sizeof(call->rejected)
        ? length : sizeof(call->rejected);
    __builtin_memcpy(call->rejected, bytes, call->rejected_length);
    // The dispatcher has already selected the per-call cap (up to 32 or 64).
    // Preserve its narrower one-instruction limit for writable-code and
    // invalidation bypasses instead of widening it back to the global cap.
    unsigned bounded_limit = call->force_one_instruction ? 1u : limit;
    if (call->remaining_budget && *call->remaining_budget < bounded_limit)
        bounded_limit = (unsigned)*call->remaining_budget;
    if (!bounded_limit) return 0;

    // Retry with halved instruction limit if the compiled Wasm module does
    // not fit in wasm_capacity (e.g. H3 W170b libembree4.so.4 w32 65966 > 65536).
    int result = 0;
    while (bounded_limit >= 1u) {
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
        call->last_consumed_bytes = 0u;
#endif
        compile_window_open(call->cpu);
        result = kwfex_compile_snapshot(pc, bytes, length, out_decoded,
                                        wasm_bytes, wasm_capacity,
                                        bounded_limit);
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
        cir_previous_pc = pc;
        cir_previous_staged = (result == WafexSnapshotCompileCirDraft);
#endif
        if (compile_window_close(call->cpu)) {
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
            if (result == WafexSnapshotCompileCirDraft) {
                WafexCirSidecarDiscardDraft(&cir_sidecar);
                ++cir_sidecar.stats.draft_discarded_flush;
            }
            ++cir_direct_link_epoch;
#endif
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
            call->last_consumed_bytes = 0u;
#endif
            call->retry_after_flush = 1;
            return 0;
        }
        if (result != 0 || bounded_limit == 1u)
            break;
        bounded_limit >>= 1;
    }
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
    if (result > 0) {
        uint32_t cb = kwfex_take_consumed_bytes();
        call->last_consumed_bytes =
            (cb > 0u && cb <= length && cb <= 0xffffu) ? cb : 0u;
    }
#endif
    return result;
}

static int mode0_describe_block(
    void *user_data, uint64_t pc, unsigned source_length,
    struct WafexExternalCodeCacheBlockMetadata *metadata) {
    (void)user_data;
    if (!active_call || !metadata || !source_length ||
        source_length - 1u > UINT64_MAX - pc) return 0;
    struct abi10_call *call = active_call;
    struct kwfex_memory_epoch epoch = kwfex_mm_epoch(call->tracker);
    uint64_t last = pc + source_length - 1u;
    uint64_t first_page = pc & ~ABI10_PAGE_MASK;
    uint64_t last_page = last & ~ABI10_PAGE_MASK;
    uint32_t linear_page_count = first_page == last_page ? 1u : 2u;
    uint32_t page_count = linear_page_count;
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
    uint64_t branch_page2 = call->pending_branch_page2;
    if (branch_page2 != 0u) {
        if ((branch_page2 & ABI10_PAGE_MASK) != 0u) return 0;
        if (linear_page_count == 1u && branch_page2 != first_page) {
            page_count = 2u;
        } else if (linear_page_count >= 2u && branch_page2 != last_page) {
            return 0;
        }
    }
#endif
    if (page_count > WAFEX_EXT_CACHE_MAX_PAGES) return 0;

    *metadata = (struct WafexExternalCodeCacheBlockMetadata){0};
    metadata->as_id = epoch.as_id;
    metadata->mode = call->state->enabled_isa;
    metadata->global_code_gen = epoch.coarse_code_gen;
    metadata->page_count = page_count;
    for (uint32_t i = 0; i < page_count; ++i) {
        uint64_t page_va = first_page + (uint64_t)i * ABI10_PAGE_SIZE;
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
        if (i >= linear_page_count) page_va = branch_page2;
#endif
        uint64_t pte = leaf_pte(call->cpu, page_va);
        const uint64_t required = PTE_VALID | PTE_USER | PTE_ACCESSED | PTE_EXEC;
        if ((pte & required) != required) return 0;
        uint64_t pfn = pte_pa(pte) >> 12;
        struct WafexExtCachePage *page = &metadata->pages[i];
        page->guest_page_base = page_va;
        page->phys_pfn = pfn;
        page->page_generation = epoch.coarse_code_gen;
        page->writable = (uint32_t)(!!(pte & PTE_WRITE) ||
                                    kwfex_mm_is_active_write_pfn(call->tracker, pfn) ||
                                    kwfex_mm_is_mt_pending_write_pfn(call->tracker, pfn));
        if (page->writable) metadata->effective_writable = 1u;
    }
    metadata->need_data_cache_flush =
        call->tracker->data_cache_flush_pending != 0;
    return 1;
}

__attribute__((noinline))
static int mode0_poll_invalidation_slow(
    struct abi10_cpu_state *state, struct kwfex_mm_tracker *tracker,
    struct WafexExtCacheInvEvent *out_events, uint32_t max_events,
    uint32_t *out_count, int *out_overflowed,
    uint64_t *out_as_id, uint64_t *out_code_gen,
    uint32_t *out_need_data_cache_flush) {
    uint32_t limit = max_events < KWFEX_INV_RING_CAP
        ? max_events : KWFEX_INV_RING_CAP;
    uint32_t total = 0;
    int overflowed = 0;
    struct kwfex_inv_cursor native = {
        state->cache_cursor.last_seq,
        state->cache_cursor.last_as_id,
    };
    while (total < limit) {
        struct kwfex_inv_event batch_events[16];
        uint32_t batch = limit - total;
        if (batch > 16u) batch = 16u;
        int batch_overflowed = 0;
        uint32_t count = kwfex_mm_drain_events_preserve_as(
            tracker, &native, batch_events, batch, &batch_overflowed);
        for (uint32_t i = 0; i < count; ++i) {
            const struct kwfex_inv_event *source = &batch_events[i];
            struct WafexExtCacheInvEvent *dest = &out_events[total + i];
            dest->seq = source->seq;
            dest->as_id = source->as_id;
            dest->pgd = source->pgd;
            dest->va_start = source->va_start;
            dest->va_end = source->va_end;
            dest->phys_pfn = source->phys_pfn;
            dest->kind = source->kind;
            dest->_pad = 0;
            if (source->kind < 9u) ++mode0_poll_by_kind[source->kind];
        }
        total += count;
        if (batch_overflowed) overflowed = 1;
        if (batch_overflowed || count == 0 || count < batch) break;
    }
    // Fail closed if pending events exceeded max_events so no invalidation
    // event is ever left undrained across guest block execution. On v1.9.29+
    // (C3-w60), WafexExtCacheSyncInvalidation loops up to 16 full batches
    // (4,096 events) when total == limit && overflowed == 0, failing closed
    // to flush_all_entries if still full after the batch cap.
#ifdef KWFEX_EXT_CACHE_MULTI_BATCH_DRAIN
    if (!overflowed && native.last_seq < tracker->code_gen && total < limit) {
        overflowed = 1;
        kwfex_mm_cursor_sync(tracker, &native);
        total = 0;
    }
#else
    if (!overflowed && native.last_seq < tracker->code_gen) {
        overflowed = 1;
        kwfex_mm_cursor_sync(tracker, &native);
        total = 0;
    }
#endif
    state->cache_cursor.last_seq = native.last_seq;
    state->cache_cursor.last_as_id = native.last_as_id;
    struct kwfex_memory_epoch epoch = kwfex_mm_epoch(tracker);
    *out_as_id = epoch.as_id;
    *out_code_gen = epoch.coarse_code_gen;
    ++mode0_poll_calls;
    if (overflowed) ++mode0_poll_overflows;
    mode0_poll_events_total += total;
    if (total > mode0_poll_max_batch) mode0_poll_max_batch = total;
    *out_count = total;
    *out_overflowed = overflowed;
    if (out_need_data_cache_flush)
        *out_need_data_cache_flush =
            (overflowed || tracker->data_cache_flush_pending != 0) ? 1u : 0u;
    return 0;
}

static int mode0_poll_invalidation(
    void *user_data, struct WafexExtCacheInvEvent *out_events,
    uint32_t max_events, uint32_t *out_count, int *out_overflowed,
    uint64_t *out_as_id, uint64_t *out_code_gen,
    uint32_t *out_need_data_cache_flush) {
    (void)user_data;
    if (!active_call || !out_count || !out_overflowed || !out_as_id ||
        !out_code_gen || (!out_events && max_events)) return -1;
    struct abi10_cpu_state *state = active_call->state;
    struct kwfex_mm_tracker *tracker = active_call->tracker;
    // C2 W154: drain any queued non-exec coalesced range before trusting
    // cache_cursor.last_seq == tracker->code_gen (parity with kwfex_abi10_poll).
    (void)kwfex_abi10_flush_pending_range(active_call->cpu);
    // Empty-queue steady-state fast path: avoid allocating the 896 B
    // batch_events[16] frame (and avoid returning struct kwfex_memory_epoch
    // by value, shrinking the frame from 48 B -> 0 B on wasm64!).
    if (__builtin_expect(state->cache_cursor.last_seq == tracker->code_gen, 1)) {
        state->cache_cursor.last_as_id = tracker->active_as_id;
        *out_as_id = tracker->active_as_id;
        *out_code_gen = tracker->coarse_code_gen;
        ++mode0_poll_calls;
        *out_count = 0;
        *out_overflowed = 0;
        if (out_need_data_cache_flush)
            *out_need_data_cache_flush =
                (tracker->data_cache_flush_pending != 0) ? 1u : 0u;
        return 0;
    }
    return mode0_poll_invalidation_slow(
        state, tracker, out_events, max_events, out_count, out_overflowed,
        out_as_id, out_code_gen, out_need_data_cache_flush);
}

static int mode0_install_module(void *user_data, const void *bytes,
                                uint64_t length, uint64_t *out_handle,
                                WafexSnapshotBlock *out_function,
                                uint64_t *out_table_slot) {
    (void)user_data;
    ++adapter_install_module_calls;
    if (out_handle) *out_handle = 0;
    if (out_function) *out_function = 0;
    if (out_table_slot) *out_table_slot = 0;
    if (!active_call || length > UINT32_MAX || !out_handle ||
        !out_function || !out_table_slot) return SLOT_INVALID;
    uintptr_t fn = 0;
    compile_window_open(active_call->cpu);
    enum kwfex_slot_status status = kwfex_slot_install(
        bytes, length, out_handle, &fn);
    if (status == SLOT_OK) {
        *out_function = (WafexSnapshotBlock)fn;
        *out_table_slot = (uint64_t)fn;
    }
    if (compile_window_close(active_call->cpu)) {
        if (status == SLOT_OK) (void)kwfex_slot_release(*out_handle);
        *out_handle = 0;
        *out_function = 0;
        *out_table_slot = 0;
        active_call->retry_after_flush = 1;
        return SLOT_HOST_FAIL;
    }
    return (int)status;
}

// Retain the Wafex adapter as the sole cache-policy owner. This wrapper only
// exposes its install callback boundary in Linux integration diagnostics.
static int mode0_install_block(void *opaque, uint64_t guest_pc,
                               const unsigned char *bytes, unsigned length,
                               unsigned limit, unsigned writable,
                               uint64_t *out_handle, uint64_t *out_table_slot,
                               WafexSnapshotBlock *out_function,
                               unsigned *out_count, unsigned *out_persistent) {
    ++adapter_install_block_calls;
    adapter_install_block_result = WafexExternalCodeCacheAdapterInstallBlock(
        opaque, guest_pc, bytes, length, limit, writable, out_handle,
        out_table_slot, out_function, out_count, out_persistent);
    return adapter_install_block_result;
}

static int mode0_resolve_handle(void *user_data, uint64_t handle,
                                WafexSnapshotBlock *out_function) {
    (void)user_data;
    return kwfex_slot_resolve(handle, out_function) == SLOT_OK ? SLOT_OK : SLOT_INVALID;
}

static int mode0_release_batch(void *user_data, const uint64_t *handles,
                               uint32_t count, uint32_t *out_released) {
    (void)user_data;
    return (int)kwfex_slot_release_batch(handles, count, out_released);
}

static int mode0_release_all(void *user_data) {
    (void)user_data;
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
    ++cir_direct_link_epoch;
    WafexCirSidecarFlush(&cir_sidecar);
#endif
    return (int)kwfex_slot_release_all();
}

static void mode0_flush_data_cache(void *user_data) {
    (void)user_data;
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
    ++cir_direct_link_epoch;
    WafexCirSidecarFlush(&cir_sidecar);
#endif
    WafexFlushExternalMemoryTlb();
    if (active_call) {
        (void)kwfex_mm_consume_data_cache_flush(active_call->tracker);
        if (active_call->state->frame)
            WafexFlushExternalMemoryCache(active_call->state->frame);
    }
}

static void mode0_bump_tail_epoch(void *user_data) {
    (void)user_data;
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
    ++cir_direct_link_epoch;
#endif
    (void)WafexExtCacheChainClearAll(&wafex_cache);
}

static int mode0_sync_invalidation(void *opaque, uint64_t *out_epoch,
                                   uint32_t *out_flags) {
    uint64_t before = wafex_cache.stats.invalidations;
    int status = WafexExternalCodeCacheAdapterSyncInvalidation(
        opaque, out_epoch, out_flags);
    if (wafex_cache.stats.invalidations > before &&
        !phase_first_eviction_owner)
        phase_first_eviction_owner = 2u;
    return status;
}

// C3's direct-tail dispatcher asks the platform glue to verify that the
// persistent source slot is still owned before it enters or rebinds it.
// Slot identity and lifetime remain owned by kwfex's slot manager; this
// callback does not add a second cache or eviction policy.
static int mode0_bind_tail_source(void *opaque, uint64_t handle,
                                  uint64_t table_slot, uint32_t exit_slot) {
    (void)opaque;
    if (exit_slot != WAFEX_PERSISTENT_DIRECT_CHAIN_EXIT_SLOT ||
        table_slot > UINT32_MAX) return 0;
    WafexSnapshotBlock block = 0;
    return kwfex_slot_resolve(handle, &block) == SLOT_OK && block &&
           (uint64_t)(uintptr_t)block == table_slot;
}

static void mode0_clear_tail_source(void *opaque) {
    (void)opaque;
}

#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
// C3 W73 / C1 W92 / C1 W95: drain proven consumed x86 byte length once and
// hash [0, consumed_bytes) post-prepare (0 fails closed to full window).
static uint32_t mode0_take_consumed_bytes(void *opaque) {
    (void)opaque;
    if (!active_call) return 0u;
    uint32_t cb = active_call->last_consumed_bytes;
    active_call->last_consumed_bytes = 0u;
    return cb;
}

static int mode0_record_consumed_source(void *opaque, uint64_t guest_pc,
                                        const unsigned char *guest_bytes,
                                        unsigned guest_length,
                                        unsigned consumed_bytes) {
    struct WafexExternalCodeCacheAdapter *adapter = opaque;
    return WafexExternalCodeCacheAdapterRecordConsumedSource(
        adapter, guest_pc, guest_bytes, guest_length, consumed_bytes);
}

#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_2PAGE_SIZE) && \
    defined(WAFEX_EXT_CACHE_SOURCE_HASH_2PAGE)
static int mode0_record_consumed_source_2page(
    void *opaque, uint64_t guest_pc,
    const unsigned char *page1_bytes, unsigned page1_length,
    unsigned consumed_bytes,
    const unsigned char *page2_bytes, unsigned page2_length) {
    struct WafexExternalCodeCacheAdapter *adapter = opaque;
    return WafexExternalCodeCacheAdapterRecordConsumedSource2Page(
        adapter, guest_pc, page1_bytes, page1_length, consumed_bytes,
        page2_bytes, page2_length);
}
#endif
#endif

#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
// C3-w131 / H1-w303 / H1-w305: optional size-gated non-contiguous 2-page
// branch-trace callbacks. Keeps cache policy 100% inside Wafex adapter.
__attribute__((noinline))
static uint64_t mode0_get_requested_branch_page(void *opaque) {
    (void)opaque;
    if (!active_call) return 0u;
    return kwfex_get_requested_branch_page();
}

__attribute__((noinline))
static int mode0_compile_snapshot_2page(
    void *opaque, uint64_t pc,
    const unsigned char *page1_bytes, unsigned page1_length,
    uint64_t page2_base, const unsigned char *page2_bytes,
    unsigned page2_length, unsigned *out_decoded,
    unsigned char *wasm_bytes, unsigned wasm_capacity,
    unsigned limit, uint32_t flags) {
    (void)opaque;
    if (!active_call || !out_decoded) return 0;
    struct abi10_call *call = active_call;
    call->rejected_length = page1_length < sizeof(call->rejected)
        ? page1_length : sizeof(call->rejected);
    __builtin_memcpy(call->rejected, page1_bytes, call->rejected_length);
    unsigned bounded_limit = call->force_one_instruction ? 1u : limit;
    if (call->remaining_budget && *call->remaining_budget < bounded_limit)
        bounded_limit = (unsigned)*call->remaining_budget;
    if (!bounded_limit) return 0;

    int result = 0;
    while (bounded_limit >= 1u) {
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
        call->last_consumed_bytes = 0u;
#endif
        compile_window_open(call->cpu);
        result = kwfex_compile_snapshot_2page(
            pc, page1_bytes, page1_length,
            page2_base, page2_bytes, page2_length,
            out_decoded, wasm_bytes, wasm_capacity,
            bounded_limit, flags);
        if (compile_window_close(call->cpu)) {
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
            if (result == WafexSnapshotCompileCirDraft) {
                WafexCirSidecarDiscardDraft(&cir_sidecar);
                ++cir_sidecar.stats.draft_discarded_flush;
            }
            ++cir_direct_link_epoch;
#endif
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
            call->last_consumed_bytes = 0u;
#endif
            call->retry_after_flush = 1;
            return 0;
        }
        if (result == WafexSnapshotCompileNeedBranchPage ||
            result != 0 || bounded_limit == 1u)
            break;
        bounded_limit >>= 1;
    }
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
    if (result > 0 && result != WafexSnapshotCompileNeedBranchPage) {
        uint32_t cb = kwfex_take_consumed_bytes();
        call->last_consumed_bytes =
            (cb > 0u && cb <= page1_length && cb <= 0xffffu) ? cb : 0u;
    }
#endif
    return result;
}

__attribute__((noinline))
static int mode0_prepare_block_2page(
    void *opaque, uint64_t guest_pc, unsigned source_length,
    uint64_t page2_base, uint32_t decoded_count, uint32_t writable_hint) {
    if (!active_call) return 0;
    uint64_t prev = active_call->pending_branch_page2;
    active_call->pending_branch_page2 = page2_base;
    int ok = WafexExternalCodeCacheAdapterPrepareBlock(
        opaque, guest_pc, source_length, decoded_count, writable_hint);
    active_call->pending_branch_page2 = prev;
    return ok;
}
#endif

#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
static int abi10_cir_sync_and_get_epoch(void *ctx, uint64_t *out_asid,
                                        uint64_t *out_code_gen,
                                        uint64_t *out_link_epoch) {
    (void)ctx;
    if (!active_call || !active_call->tracker || !out_asid || !out_code_gen || !out_link_epoch)
        return 0;
    struct kwfex_memory_epoch epoch = kwfex_mm_epoch(active_call->tracker);
    if (epoch.as_id == 0ULL) return 0;
    *out_asid = epoch.as_id;
    *out_code_gen = epoch.code_gen;
    *out_link_epoch = cir_direct_link_epoch;
    return 1;
}

static int abi10_cir_get_coarse_code_gen(void *ctx,
                                         uint64_t *out_coarse_code_gen) {
    (void)ctx;
    if (!active_call || !active_call->tracker || !out_coarse_code_gen) return 0;
    struct kwfex_memory_epoch epoch = kwfex_mm_epoch(active_call->tracker);
    if (epoch.as_id == 0ULL) return 0;
    *out_coarse_code_gen = epoch.coarse_code_gen;
    return 1;
}

/* The final Track-B build is single-vCPU. Also enforce that the live ABI10
 * registry contains exactly one CPU and that this call belongs to it. */
static int abi10_cir_strict_rebind_allowed(void *ctx) {
    (void)ctx;
    if (!cir_rebind_requested || !active_call || !active_call->cpu ||
        active_call->force_one_instruction) return 0;
    unsigned count = 0u;
    struct kw_cpu *sole_cpu = 0;
    for (unsigned i = 0u; i < ABI10_CPU_LIMIT; ++i) {
        if (cpu_states[i].cpu) {
            ++count;
            sole_cpu = cpu_states[i].cpu;
        }
    }
    if (count != 1u) return 0;
    if (!cir_rebind_cpu) cir_rebind_cpu = sole_cpu;
    return sole_cpu == cir_rebind_cpu && active_call->cpu == sole_cpu;
}

static int abi10_cir_authorize_exec_block(void *ctx, uint64_t pc,
                                          uint32_t guest_len,
                                          const uint8_t *expected_bytes,
                                          uint64_t expected_pfn0,
                                          uint64_t expected_pfn1,
                                          uint64_t *out_pfn0,
                                          uint64_t *out_pfn1) {
    (void)ctx;
    if (!active_call || !active_call->cpu || !active_call->tracker ||
        !out_pfn0 || !out_pfn1 || guest_len == 0u ||
        guest_len > WAFEX_CIR_SIDECAR_GUEST_MAX)
        return 0;
    if ((uint64_t)(guest_len - 1u) > UINT64_MAX - pc) return 0;
    struct kw_cpu *cpu = active_call->cpu;
    const uint64_t req = PTE_VALID | PTE_USER | PTE_ACCESSED | PTE_READ | PTE_EXEC;
    const uint64_t page0 = pc & ~ABI10_PAGE_MASK;
    const uint64_t page1 = (pc + (uint64_t)(guest_len - 1u)) & ~ABI10_PAGE_MASK;
    const uint64_t pte0 = leaf_pte(cpu, page0);
    if ((pte0 & req) != req || (pte0 & PTE_WRITE) != 0ULL) return 0;
    const uint64_t pa0 = pte_pa(pte0);
    const uint64_t pfn0 = pa0 >> 12;
    if (pfn0 == 0ULL) return 0;
    if (kwfex_mm_is_active_write_pfn(active_call->tracker, pfn0) ||
        kwfex_mm_is_mt_pending_write_pfn(active_call->tracker, pfn0))
        return 0;
    if (expected_pfn0 != 0ULL && pfn0 != expected_pfn0) return 0;
    uint64_t pfn1 = 0xffffffffffffffffULL;
    uint64_t pa1 = 0ULL;
    if (page1 != page0) {
        const uint64_t pte1 = leaf_pte(cpu, page1);
        if ((pte1 & req) != req || (pte1 & PTE_WRITE) != 0ULL) return 0;
        pa1 = pte_pa(pte1);
        pfn1 = pa1 >> 12;
        if (pfn1 == 0ULL) return 0;
        if (kwfex_mm_is_active_write_pfn(active_call->tracker, pfn1) ||
            kwfex_mm_is_mt_pending_write_pfn(active_call->tracker, pfn1))
            return 0;
        if (expected_pfn1 != 0ULL && expected_pfn1 != 0xffffffffffffffffULL && pfn1 != expected_pfn1)
            return 0;
    }
    if (expected_bytes) {
        for (uint32_t i = 0u; i < guest_len; ++i) {
            const uint64_t va = pc + (uint64_t)i;
            const uint64_t pa = ((va & ~ABI10_PAGE_MASK) == page0) ? pa0 : pa1;
            const uint8_t live = *(const uint8_t *)(uintptr_t)(cpu->phys_base + pa + (va & ABI10_PAGE_MASK));
            if (live != expected_bytes[i]) return 0;
        }
    }
    *out_pfn0 = pfn0;
    *out_pfn1 = pfn1;
    return 1;
}
#endif

static int initialize_mode0_cache(void) {
    const struct WafexExternalCodeCacheZ1Bindings bindings = {
        .user_data = 0,
        .poll_invalidation = mode0_poll_invalidation,
        .install_module = mode0_install_module,
        .resolve_handle = mode0_resolve_handle,
        .release_batch = mode0_release_batch,
        .release_all = mode0_release_all,
        .flush_data_cache = mode0_flush_data_cache,
        .bump_tail_cache_epoch = mode0_bump_tail_epoch,
        .poll_user_data = 0,
    };
    if (!WafexExternalCodeCacheAdapterInit(
            &wafex_adapter, &wafex_cache, mode0_compile_snapshot, 0,
            mode0_describe_block, 0, &bindings)) {
        backend_init_failure_stage = 11u;
        return 0;
    }
#if defined(WAFEX_SNAPSHOT_DISPATCH_REBIND_COUNTER_SIZE) && \
    defined(WAFEX_SNAPSHOT_DISPATCH_INLINE_TAIL_EPOCH_SIZE) && \
    defined(WAFEX_EXT_CACHE_ADAPTER_HAS_TAIL_EPOCH_PTR)
    // Populated at runtime (not file-scope static const) once C1-w53 lands.
    snapshot_hooks.inline_tail_epoch_ptr =
        WafexExternalCodeCacheAdapterTailEpochPtr(&wafex_adapter);
#endif
    if (!WafexExternalCodeCacheAdapterPopulateHooks(
            &wafex_adapter, &persistent_hooks)) {
        backend_init_failure_stage = 12u;
        return 0;
    }
    persistent_hooks.install_block = mode0_install_block;
    // SetDirectChaining takes only the adapter's boolean. SnapshotDispatch
    // separately receives mode 0, 2, or 3 in enable_direct_chaining.
    if (!WafexExternalCodeCacheAdapterSetDirectChaining(
            &wafex_adapter, (dispatcher_mode & 1u) ? 1u : 0u)) {
        backend_init_failure_stage = 13u;
        return 0;
    }
    persistent_hooks.enable_direct_chaining = dispatcher_mode;
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
    {
        struct WafexCirPageAuthOps cir_auth = {0};
        cir_auth.ctx = 0;
        cir_auth.sync_and_get_epoch = abi10_cir_sync_and_get_epoch;
        cir_auth.authorize_exec_block = abi10_cir_authorize_exec_block;
        cir_auth.mem_ops.read = cir_read_user;
#if defined(KWFEX_CIR_REASON_DIAGNOSTICS) && KWFEX_CIR_REASON_DIAGNOSTICS
        cir_auth.exec_fn = cir_reason_execute;
#endif
        cir_auth.get_coarse_code_gen = abi10_cir_get_coarse_code_gen;
        cir_auth.strict_rebind_allowed = abi10_cir_strict_rebind_allowed;
        WafexCirSidecarInit(&cir_sidecar, &cir_auth, 0u, 32u);
        if (cir_range_start < cir_range_end &&
            !WafexCirSidecarSetExecRangeStats(&cir_sidecar, 1u, cir_range_start, cir_range_end))
            return 0;
        if (cir_rebind_requested &&
            !WafexCirSidecarSetStrictRebindEnabled(&cir_sidecar, 1u)) return 0;
        if (!WafexCirSidecarSetGhostEnabled(&cir_sidecar, cir_ghost_requested)) return 0;
        _Static_assert(sizeof(snapshot_hooks) >= WAFEX_SNAPSHOT_DISPATCH_CIR_SIDECAR_SIZE,
                       "Experimental cold IR requires matching dispatch hooks");
        snapshot_hooks.cir_sidecar = &cir_sidecar;
    }
#endif
    persistent_hooks.sync_invalidation = mode0_sync_invalidation;
    persistent_hooks.bind_tail_source = mode0_bind_tail_source;
    persistent_hooks.clear_tail_source = mode0_clear_tail_source;
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
    persistent_hooks.take_consumed_bytes = mode0_take_consumed_bytes;
    persistent_hooks.record_consumed_source = mode0_record_consumed_source;
    if (!WafexExternalCodeCacheAdapterSetDeferCompileSourceHash(
            &wafex_adapter, 1u)) {
        backend_init_failure_stage = 14u;
        return 0;
    }
#endif
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
    _Static_assert(sizeof(persistent_hooks) >=
                       WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE,
                   "WafexPersistentDispatchHooks missing 2-page branch callbacks");
    persistent_hooks.get_requested_branch_page = mode0_get_requested_branch_page;
    persistent_hooks.compile_snapshot_2page = mode0_compile_snapshot_2page;
    persistent_hooks.prepare_block_2page = mode0_prepare_block_2page;
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH) && \
    defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_2PAGE_SIZE) && \
    defined(WAFEX_EXT_CACHE_SOURCE_HASH_2PAGE)
    persistent_hooks.record_consumed_source_2page = mode0_record_consumed_source_2page;
#endif
#endif
    if (!WafexExternalCodeCacheAdapterSetPersistentReuse(
            &wafex_adapter, mode0_enabled)) return 0;
#ifdef WAFEX_SNAPSHOT_DISPATCH_INLINE_EPOCH_SIZE
    if (!WafexExternalCodeCacheAdapterSetInlineEpochFlags(
            &wafex_adapter, &inline_epoch_flags)) return 0;
#endif
    persistent_hooks.stats = &persistent_stats;
    persistent_hooks.stats_size = sizeof(persistent_stats);
    persistent_ready = 1;
    return 1;
}

uint64_t WafexResolveTailTarget(void *frame) {
    if ((persistent_hooks.enable_direct_chaining & 1u) == 0u) return 0;
    return WafexResolveExternalTailTarget((uint64_t)(uintptr_t)frame);
}

static enum WafexInstallStatus install_snapshot(
    uint64_t pc, const unsigned char *bytes, unsigned length, unsigned limit,
    struct WafexInstallation *out) {
    if (!active_call || !out || active_call->handle) __builtin_trap();
    struct abi10_call *call = active_call;
    call->rejected_length = length < sizeof(call->rejected) ? length : sizeof(call->rejected);
    __builtin_memcpy(call->rejected, bytes, call->rejected_length);
    unsigned instruction_count = 0;
    unsigned compile_limit = call->force_one_instruction ? 1u
        : multiblock_enabled ? 64u : limit;
    if (call->remaining_budget && *call->remaining_budget < compile_limit)
        compile_limit = (unsigned)*call->remaining_budget;
    if (!compile_limit) return WafexRejected;
    enum WafexInstallStatus result = WafexRejected;
    compile_window_open(call->cpu);
    int output_length = 0;
    while (compile_limit >= 1u) {
        output_length = kwfex_compile_snapshot(pc, bytes, length,
                                               &instruction_count, module_bytes,
                                               sizeof(module_bytes), compile_limit);
        if (output_length != 0 || compile_limit == 1u)
            break;
        compile_limit >>= 1;
    }
    if (output_length == -1) {
        result = WafexNeedPage;
        goto close_window;
    }
    if (output_length <= 0 || (unsigned)output_length > sizeof(module_bytes))
        goto close_window;
    uintptr_t fn = 0;
    enum kwfex_slot_status slot_status = kwfex_slot_install(
        module_bytes, (uint64_t)output_length, &call->handle, &fn);
    if (slot_status != SLOT_OK || !call->handle || !fn) goto close_window;
    WafexSnapshotBlock checked = 0;
    if (kwfex_slot_resolve(call->handle, &checked) != SLOT_OK ||
        (uintptr_t)checked != fn) {
        release_module();
        goto close_window;
    }
    out->block = checked;
    out->count = instruction_count;
    result = WafexInstalled;

close_window:
    if (compile_window_close(call->cpu)) {
        // Rejected stops SnapshotDispatch before it enters this module.
        // Restarting dispatch re-fetches through current Linux page tables.
        if (call->handle) release_module();
        call->retry_after_flush = 1;
        return WafexRejected;
    }
    return result;
}

static void release_module(void) {
    if (!active_call || !active_call->handle) return;
    if (kwfex_slot_release(active_call->handle) != SLOT_OK) __builtin_trap();
    active_call->handle = 0;
}

static void bind_memory(struct WafexRun *run, void *frame) {
    struct abi10_call *call = run->opaque;
    WafexBindExternalMemory(run, frame);
    // C2 W151: skip abi10_cpus[] lookup when the bound dispatcher frame is unchanged.
    if (call && call->state->frame != frame) {
        call->state->frame = frame;
        kwfex_abi10_set_frame(call->cpu, frame);
    }
}

static void set_fault_event(struct kw_cpu *cpu, const struct WafexRun *run) {
    unsigned execute = run->fault_access == WafexExecute;
    unsigned write = run->fault_access == WafexWrite || run->fault_access == WafexReadWrite;
    cpu->ev = (struct kw_event){
        .kind = KW_EV_FAULT,
        .access = execute ? KW_ACCESS_EXEC : write ? KW_ACCESS_WRITE : KW_ACCESS_READ,
        .addr = run->fault_address,
        .insn = 0,
    };
}

static uint64_t rejected_word(const struct abi10_call *call) {
    uint64_t word = 0;
    unsigned n = call->rejected_length < sizeof(word) ? call->rejected_length : sizeof(word);
    for (unsigned i = 0; i < n; ++i) word |= (uint64_t)call->rejected[i] << (8u * i);
    return word;
}

static uint32_t set_exception_event(struct kw_cpu *cpu, const struct WafexRun *run,
                                    const struct abi10_call *call) {
    const struct WafexExceptionInfo e = run->exception;
    uint64_t payload = e.error | ((uint64_t)e.vector << 32);
    if (e.vector == 0 && e.signal == 8 &&
        (e.code == KW_FPE_INTDIV || e.code == KW_FPE_INTOVF)) {
        cpu->ev = (struct kw_event){ .kind = KW_EV_FPE, .addr = run->pc,
                                     .insn = e.code };
        return KW_EV_FPE;
    }
    if ((e.vector == 16 || e.vector == 19) && e.signal == 8) {
        cpu->ev = (struct kw_event){ .kind = KW_EV_FPE, .addr = run->pc,
                                     .insn = (uint64_t)e.code | ((uint64_t)e.vector << 32) };
        return KW_EV_FPE;
    }
    if (e.vector >= 10 && e.vector <= 14) {
        cpu->ev = (struct kw_event){ .kind = KW_EV_GPF, .addr = run->pc,
                                     .insn = payload };
        return KW_EV_GPF;
    }
    if (e.vector == 17) {
        cpu->ev = (struct kw_event){ .kind = KW_EV_MISALIGNED,
                                     .addr = run->fault_address ? run->fault_address : run->pc,
                                     .insn = 0 };
        return KW_EV_MISALIGNED;
    }
    if (e.vector == 3) {
        cpu->ev = (struct kw_event){ .kind = KW_EV_BREAKPOINT, .addr = run->pc,
                                     .insn = rejected_word(call) };
        return KW_EV_BREAKPOINT;
    }
    if (e.vector == 6 || run->exception.signal == 4) {
        cpu->ev = (struct kw_event){ .kind = KW_EV_ILLEGAL, .addr = run->pc,
                                     .insn = rejected_word(call) };
        return KW_EV_ILLEGAL;
    }
    cpu->ev = (struct kw_event){ .kind = KW_EV_ILLEGAL, .addr = run->pc,
                                 .insn = rejected_word(call) };
    return KW_EV_ILLEGAL;
}

static uint32_t dispatch_result(struct kw_cpu *cpu, struct WafexRun *run,
                                enum WafexStop stop,
                                const struct abi10_call *call) {
    switch (stop) {
    case WafexSlice:
        cpu->ev = (struct kw_event){ .kind = KW_EV_BUDGET };
        return KW_EV_BUDGET;
    case WafexSyscall:
        cpu->ev = (struct kw_event){ .kind = KW_EV_SYSCALL, .insn = KW_SYSCALL_64 };
        kwfex_mm_mark_syscall_x86_checked_ex(call->tracker, run->gpr[0], run->gpr[7],
                                             run->gpr[6], run->gpr[2], run->gpr[10],
                                             run->gpr[8], run->pc, run->gpr[4],
                                             va_to_pfn, read_user_ro, (void *)call);
        return KW_EV_SYSCALL;
    case WafexFetchFault:
    case WafexDataFault:
        set_fault_event(cpu, run);
        return KW_EV_FAULT;
    case WafexInterrupted:
        cpu->ev = (struct kw_event){ .kind = KW_EV_INTERRUPT };
        return KW_EV_INTERRUPT;
    case WafexException:
        return set_exception_event(cpu, run, call);
    case WafexUnsupported:
    default:
        cpu->ev = (struct kw_event){ .kind = KW_EV_ILLEGAL, .addr = run->pc,
                                     .insn = rejected_word(call) };
        ++call->state->unsupported;
        return KW_EV_ILLEGAL;
    }
}

uint32_t kw_x64_run(struct kw_cpu *cpu, struct kw_x64_regs *regs) {
    // C2 W155: skip unconditional initialize_backend() call on steady-state exits.
    if (__builtin_expect(!initialized, 0))
        initialize_backend();
    if (!cpu || !regs) return KW_EV_ILLEGAL;
    struct abi10_cpu_state *state = state_for(cpu, 1);
    if (!state) return KW_EV_ILLEGAL;
    if (regs->is_compat || (regs->cs & 0xfff8u) == 0x20u) {
        cpu->ev = (struct kw_event){ .kind = KW_EV_ILLEGAL, .addr = regs->rip,
                                     .insn = 0 };
        ++state->unsupported;
        return KW_EV_ILLEGAL;
    }
    if (!state->phys_base_valid || state->last_phys_base != cpu->phys_base) {
        if (kwfex_abi10_set_phys_base(cpu, cpu->phys_base) != 0) __builtin_trap();
        state->last_phys_base = cpu->phys_base;
        state->phys_base_valid = 1u;
    }
    struct kwfex_mm_tracker *tracker = state->tracker;
    if (!tracker) __builtin_trap();
    struct abi10_call call = { .cpu = cpu, .state = state, .tracker = tracker,
                               .force_one_instruction = regs->interrupt_shadow != 0 };

    // Consume a deferred shootdown before reading any user page table. The
    // wrapped ABI call reaches ARM64's TLB and ExternalMM's invalidation path.
    // Untagged cpu->flush_all MUST stay conservative (KWFEX_INV_FLUSH_ALL).
    if (take_flush_all(cpu)) {
        kwfex_abi10_set_untagged_flush(1);
        kw_flush_tlb_all(cpu);
        kwfex_abi10_set_untagged_flush(0);
    }
    if (tracker->syscall_pending) {
        uint64_t gen_before = tracker->code_gen;
        uint64_t pgd_before = tracker->active_pgd;
        kwfex_mm_begin_run_x86(tracker, cpu->pgd, 0, (int64_t)regs->gpr[0],
                               regs->rip, regs->gpr[4], va_to_pfn, &call);
        if (tracker->code_gen != gen_before ||
            tracker->active_pgd != pgd_before ||
            tracker->data_cache_flush_pending) {
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
            if (tracker->data_cache_flush_pending) {
                WafexCirSidecarFlush(&cir_sidecar);
            } else if (cir_sidecar.cir_draft_valid) {
                WafexCirSidecarDiscardDraft(&cir_sidecar);
                ++cir_sidecar.stats.draft_discarded_flush;
            }
            ++cir_direct_link_epoch;
#endif
            if (state->frame) {
                WafexFlushExternalMemoryCache(state->frame);
                (void)kwfex_mm_consume_data_cache_flush(tracker);
            }
        }
    } else if (!tracker->initialized || tracker->active_pgd != cpu->pgd) {
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
        if (cir_sidecar.cir_draft_valid) {
            WafexCirSidecarDiscardDraft(&cir_sidecar);
            ++cir_sidecar.stats.draft_discarded_flush;
        }
        ++cir_direct_link_epoch;
#endif
        kwfex_mm_on_set_pgd(tracker, cpu->pgd);
        (void)kwfex_mm_consume_data_cache_flush(tracker);
        if (state->frame) WafexFlushExternalMemoryCache(state->frame);
        WafexFlushExternalMemoryTlb();
    }

    struct WafexRun run = {0};
#ifdef __wasm_simd128__
    typedef uint64_t abi10_u64x2 __attribute__((vector_size(16)));
    _Alignas(16) uint64_t xmm[16][2];
    for (unsigned i = 0; i < 16; ++i)
        *(abi10_u64x2 *)xmm[i] = *(const abi10_u64x2 *)&regs->ymm[i][0];
#else
    uint64_t xmm[16][2];
    for (unsigned i = 0; i < 16; ++i) {
        xmm[i][0] = regs->ymm[i][0];
        xmm[i][1] = regs->ymm[i][1];
    }
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_AVX_HIGH_SIZE
    _Alignas(16) uint64_t avx_high[16][2];
    const int avx_on = (kw_x64_isa_supported() & KW_X64_ISA_AVX) != 0u &&
                       (state->enabled_isa & KW_X64_ISA_AVX) != 0u;
    if (avx_on) {
#ifdef __wasm_simd128__
        for (unsigned i = 0; i < 16; ++i)
            *(abi10_u64x2 *)avx_high[i] = *(const abi10_u64x2 *)&regs->ymm[i][2];
#else
        for (unsigned i = 0; i < 16; ++i) {
            avx_high[i][0] = regs->ymm[i][2];
            avx_high[i][1] = regs->ymm[i][3];
        }
#endif
        snapshot_hooks.avx_high = avx_high;
    } else {
        snapshot_hooks.avx_high = 0;
    }
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_XCR0_SIZE
    snapshot_hooks.xcr0_ptr = &regs->xcr0;
#endif
    run.gpr = regs->gpr;
    run.xmm = xmm;
    run.pc = regs->rip;
    run.flags = regs->rflags;
    run.budget = cpu->budget;
    if (call.force_one_instruction && run.budget > 1) run.budget = 1;
    run.fs_base = regs->fs_base;
    run.gs_base = regs->gs_base;
    run.mxcsr = regs->mxcsr;
    run.x87.st = (uint64_t (*)[2])(void *)regs->st;
    run.x87.instruction_pointer = regs->fpu_rip;
    run.x87.control = regs->fpu_cw;
    run.x87.status = regs->fpu_sw;
    run.x87.tag = regs->fpu_tw;
    // Wafex's x87 bridge owns ST/CW/SW/TW/FIP. FOP/FDP and orig_rax stay in
    // the Linux frame untouched; XCR0 and YMM[255:128] are bridged via
    // SnapshotDispatchHooks when H2-w235 macros are present (CPUID stays closed).
    run.irq = call.force_one_instruction ? 0 : cpu->irq_pending;
    run.opaque = &call;
    run.resolve = resolve_page;
    run.install = install_snapshot;
    run.release = release_module;
    run.bind_memory = bind_memory;
    call.remaining_budget = &run.budget;

    if (!persistent_ready) __builtin_trap();
    // C2 W151: hoist loop-invariant dispatch mode, active_call, and instance pointer.
#ifdef WAFEX_PERSISTENT_CHAIN_YIELD_BUDGET_TAIL
    uint32_t live_mode = dispatcher_mode;
    if (multiblock_enabled && !call.force_one_instruction &&
        cpu->budget >= 64u)
        live_mode |= WAFEX_PERSISTENT_CHAIN_YIELD_BUDGET_TAIL;
    persistent_hooks.enable_direct_chaining = live_mode;
#else
    persistent_hooks.enable_direct_chaining = dispatcher_mode;
#endif
    struct WafexSnapshotDispatchInstance *di = mode0_enabled
        ? &dispatch_instances[ABI10_DISPATCH_INSTANCES > 1u
            ? (unsigned)(state - cpu_states) : 0u]
        : 0;
    struct abi10_call *previous = active_call;
    active_call = &call;
    state->calls++;
    enum WafexStop stop;
    do {
        call.retry_after_flush = 0;
        if (mode0_enabled) {
#ifdef WAFEX_SNAPSHOT_DISPATCH_REBIND_COUNTER_SIZE
            stop = WafexDispatchPersistentInstance(
                di, &run, &persistent_hooks, &snapshot_hooks);
#else
            stop = WafexDispatchPersistentInstance(
                di, &run, &persistent_hooks, 0);
#endif
        } else {
#ifdef WAFEX_DISPATCH_NO_LEGACY_GLOBAL
            __builtin_trap();
#else
            stop = WafexDispatchSnapshots(&run);
#endif
        }
    } while (call.retry_after_flush);
    active_call = previous;

    regs->rip = run.pc;
    regs->rflags = run.flags;
    regs->fs_base = run.fs_base;
    regs->gs_base = run.gs_base;
    regs->mxcsr = run.mxcsr;
    regs->fpu_cw = run.x87.control;
    regs->fpu_sw = run.x87.status;
    regs->fpu_tw = run.x87.tag;
    regs->fpu_rip = run.x87.instruction_pointer;
#ifdef __wasm_simd128__
    for (unsigned i = 0; i < 16; ++i)
        *(abi10_u64x2 *)&regs->ymm[i][0] = *(const abi10_u64x2 *)xmm[i];
#else
    for (unsigned i = 0; i < 16; ++i) {
        regs->ymm[i][0] = xmm[i][0];
        regs->ymm[i][1] = xmm[i][1];
    }
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_AVX_HIGH_SIZE
    if (avx_on) {
#ifdef __wasm_simd128__
        for (unsigned i = 0; i < 16; ++i)
            *(abi10_u64x2 *)&regs->ymm[i][2] = *(const abi10_u64x2 *)avx_high[i];
#else
        for (unsigned i = 0; i < 16; ++i) {
            regs->ymm[i][2] = avx_high[i][0];
            regs->ymm[i][3] = avx_high[i][1];
        }
#endif
        snapshot_hooks.avx_high = 0;
    }
#endif
#ifdef WAFEX_SNAPSHOT_DISPATCH_XCR0_SIZE
    snapshot_hooks.xcr0_ptr = 0;
#endif
    cpu->budget -= run.retired;
    cpu->icount += run.retired;
    state->blocks += run.blocks;
    state->retired += run.retired;
    backend_stats[0] += 1;
    backend_stats[1] += run.blocks;
    backend_stats[2] += run.retired;
    if (call.force_one_instruction && run.retired) regs->interrupt_shadow = 0;
    if (stop == WafexFetchFault || stop == WafexDataFault || stop == WafexException)
        ++state->faults;
    if (stop == WafexSyscall) ++state->syscalls;
    if (__builtin_expect(tracker->data_cache_flush_pending, 0) &&
        kwfex_mm_consume_data_cache_flush(tracker)) {
        if (state->frame)
            WafexFlushExternalMemoryCache(state->frame);
        else
            WafexFlushExternalMemoryTlb();
    }
    uint32_t event = dispatch_result(cpu, &run, stop, &call);
    // SnapshotDispatch calls hooks->release_all() on WafexUnsupported, which
    // disables chain_enabled inside ExternalCodeCache; re-arm it so a single
    // rejected block in one user process cannot poison subsequent processes
    // (closing H3 W170b init[1] rip=0x401750 sig=4 insn=0 cascade!).
    if (stop == WafexUnsupported && mode0_enabled && persistent_ready) {
        (void)WafexExternalCodeCacheAdapterSetDirectChaining(
            &wafex_adapter, (dispatcher_mode & 1u) ? 1u : 0u);
    }
    backend_stats[3] = state->faults;
    backend_stats[4] = state->syscalls;
    backend_stats[5] = state->unsupported;
    if (event < 10u) ++exit_reason_stats[event];
    return event;
}

void kw_x64_complete_entropy(struct kw_cpu *cpu, struct kw_x64_regs *regs,
                             uint64_t value, uint32_t success) {
    if (!cpu || !regs || cpu->ev.kind != KW_EV_ENTROPY) return;
    unsigned dst = (unsigned)(cpu->ev.insn & 15u);
    unsigned size = (unsigned)((cpu->ev.insn >> 8) & 0xffu);
    uint64_t result = success ? value : 0;
    if (dst >= 16) return;
    switch (size) {
    case 16:
        regs->gpr[dst] = (regs->gpr[dst] & ~0xffffULL) | (result & 0xffffULL);
        break;
    case 32:
        regs->gpr[dst] = (uint32_t)result;
        break;
    case 64:
        regs->gpr[dst] = result;
        break;
    default:
        return;
    }
    const uint64_t entropy_flags = (1ULL << 11) | (1ULL << 7) | (1ULL << 6) |
                                   (1ULL << 4) | (1ULL << 2) | 1ULL;
    regs->rflags = (regs->rflags & ~entropy_flags) | (success ? 1ULL : 0ULL);
    cpu->ev.kind = KW_EV_BUDGET;
}

static int descriptor_for(const struct kw_x64_regs *regs, uint16_t selector,
                          uint64_t *base, uint32_t *limit, uint32_t *attr) {
    if ((selector & 4u) || (selector & (uint16_t)~3u) == 0) return 0;
    uint32_t index = selector >> 3;
    *base = 0;
    switch (index) {
    case 4: *attr = 0x00cffb00u; *limit = 0xffffffffu; return 1;
    case 5: *attr = 0x00cff300u; *limit = 0xffffffffu; return 1;
    case 6: *attr = 0x00affb00u; *limit = 0xffffffffu; return 1;
    case 12:
    case 13:
    case 14: {
        unsigned slot = index - 12u;
        uint32_t flags = regs->tls_flags[slot];
        if (!(flags & 0x80000000u)) return 0;
        uint32_t contents = (flags >> 1) & 3u;
        uint32_t kind = (contents << 2) | ((~flags >> 2) & 2u) | 1u;
        *attr = (kind << 8) | 0x7000u | ((~flags & 0x20u) << 10) |
                ((flags & 0x40u) << 14) | ((flags & 1u) << 22) |
                ((flags & 0x10u) << 19);
        uint32_t raw_limit = regs->tls_limit[slot] & 0xfffffu;
        *limit = (flags & 0x10u) ? (raw_limit << 12) | 0xfffu : raw_limit;
        *base = regs->tls_base[slot];
        return 1;
    }
    default: return 0;
    }
}

uint64_t kw_x64_load_segment(struct kw_x64_regs *regs, uint32_t segment,
                             uint32_t selector32) {
    if (!regs || segment >= 6) return (uint64_t)13u << 32;
    uint16_t selector = (uint16_t)selector32;
    int null_selector = (selector & (uint16_t)~3u) == 0;
    uint64_t base = 0;
    uint32_t limit = 0;
    uint32_t attr = 0;
    if (null_selector) {
        if (segment == 1 || segment == 2) return (uint64_t)13u << 32;
    } else if (!descriptor_for(regs, selector, &base, &limit, &attr)) {
        return ((uint64_t)13u << 32) | (selector & 0xfffcu);
    } else {
        int code = !!(attr & 0x800u);
        int rw = !!(attr & 0x200u);
        if ((segment == 1 && (!code || (selector & 3u) != 3u)) ||
            (segment == 2 && ((selector & 3u) != 3u || code || !rw)) ||
            (segment != 1 && code && !rw))
            return ((uint64_t)13u << 32) | (selector & 0xfffcu);
        if (!(attr & 0x8000u))
            return ((uint64_t)(segment == 2 ? 12u : 11u) << 32) |
                   (selector & 0xfffcu);
    }

    uint16_t *selector_field[] = { &regs->es, &regs->cs, &regs->ss,
                                   &regs->ds, &regs->fs, &regs->gs };
    *selector_field[segment] = selector;
    if (segment < 4) regs->seg_base[segment] = (uint32_t)base;
    else if (segment == 4) regs->fs_base = base;
    else regs->gs_base = base;
    regs->seg_limit[segment] = null_selector ? 0 : limit;
    regs->seg_attr[segment] = null_selector ? 0 : attr;
    if (segment == 1) regs->is_compat = !!(null_selector || !(attr & 0x200000u));
    return 0;
}

uint64_t kw_x64_isa_supported(void) {
#ifdef KWFEX_TRIAL_AVX2_CPUID
    /* Opt-in AVX2 trial only (XSAVEC strictly closed). Official default is 0x941b7. */
    return KW_X64_ISA_SSE3 | KW_X64_ISA_PCLMULQDQ | KW_X64_ISA_SSSE3 |
           KW_X64_ISA_FMA | KW_X64_ISA_CX16 | KW_X64_ISA_SSE4_1 |
           KW_X64_ISA_SSE4_2 | KW_X64_ISA_MOVBE | KW_X64_ISA_POPCNT |
           KW_X64_ISA_XSAVE | KW_X64_ISA_AVX | KW_X64_ISA_F16C |
           KW_X64_ISA_BMI1 | KW_X64_ISA_AVX2 | KW_X64_ISA_BMI2 |
           KW_X64_ISA_LZCNT | KW_X64_ISA_XSAVEOPT;
#else
    return KW_X64_ISA_SSE3 | KW_X64_ISA_PCLMULQDQ | KW_X64_ISA_SSSE3 |
           KW_X64_ISA_CX16 | KW_X64_ISA_SSE4_1 | KW_X64_ISA_MOVBE |
           KW_X64_ISA_POPCNT | KW_X64_ISA_BMI1 | KW_X64_ISA_BMI2 |
           KW_X64_ISA_LZCNT;
#endif
}

uint64_t kw_x64_set_isa(struct kw_cpu *cpu, uint64_t isa) {
    initialize_backend();
    struct abi10_cpu_state *state = state_for(cpu, 1);
    if (!state) return 0;
    state->enabled_isa = isa & kw_x64_isa_supported();
    return state->enabled_isa;
}

void kw_x64_set_tsc_aux(struct kw_cpu *cpu, uint32_t tsc_aux) {
    initialize_backend();
    struct abi10_cpu_state *state = state_for(cpu, 1);
    if (state) state->tsc_aux = tsc_aux;
}

void kw_x64_code_written(struct kw_cpu *cpu, uint64_t host, uint64_t len) {
    initialize_backend();
    if (state_for(cpu, 1)) {
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
        if (cir_sidecar.cir_draft_valid) {
            WafexCirSidecarDiscardDraft(&cir_sidecar);
            ++cir_sidecar.stats.draft_discarded_flush;
        }
        ++cir_direct_link_epoch;
#endif
        kwfex_abi10_code_written(cpu, host, len);
    }
}

void kw_x64_sync(struct kw_cpu *cpu) {
    initialize_backend();
    if (state_for(cpu, 0)) kwfex_abi10_sync(cpu);
#if defined(__wasm_atomics__)
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#else
    __asm__ volatile("" ::: "memory");
#endif
}

#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
__attribute__((export_name("kwfex_abi10_cir_can_attempt")))
uint32_t kwfex_abi10_cir_can_attempt(uint64_t pc) {
    // During compilation only inspect CPU-private state. Physical mappings
    // and instruction bytes are checked by the dispatcher after closing.
    return active_call && !active_call->force_one_instruction && persistent_ready &&
           cir_sidecar.enabled && cir_sidecar.compile_window_open && cir_sidecar.jit_busy &&
           !(cir_previous_staged && cir_previous_pc == pc) &&
           !WafexCirSidecarShouldBypassCold(&cir_sidecar, pc);
}

__attribute__((export_name("kwfex_abi10_cir_set_enabled")))
uint32_t kwfex_abi10_cir_set_enabled(uint32_t enabled, uint32_t promote_threshold) {
    initialize_backend();
    if (promote_threshold > 0u) cir_sidecar.promote_threshold = promote_threshold;
    cir_sidecar.enabled = (enabled && cir_sidecar.auth.sync_and_get_epoch &&
                           cir_sidecar.auth.authorize_exec_block) ? 1u : 0u;
    if (!cir_sidecar.enabled && cir_sidecar.cir_draft_valid) {
        WafexCirSidecarDiscardDraft(&cir_sidecar);
        ++cir_sidecar.stats.draft_discarded_flush;
    }
    return 1u;
}

/* Like strict rebind, select this before initialization. Re-entering init
 * from the host mode callback would call the same import recursively. */
__attribute__((export_name("kwfex_abi10_cir_exec_range_stats_set")))
uint32_t kwfex_abi10_cir_exec_range_stats_set(uint32_t enabled,
                                               uint64_t start_pc,
                                               uint64_t end_pc) {
    if (initialized || persistent_ready || enabled > 1u || (enabled && start_pc >= end_pc))
        return 0u;
    cir_range_start = enabled ? start_pc : 0u;
    cir_range_end = enabled ? end_pc : 0u;
    return 1u;
}

__attribute__((export_name("kwfex_abi10_cir_exec_range_stats")))
uintptr_t kwfex_abi10_cir_exec_range_stats(void) {
    const struct WafexCirExecRangeStats *m = &cir_sidecar.exec_range_stats;
    cir_range_diag[0] = m->enabled;
    cir_range_diag[1] = m->start_pc;
    cir_range_diag[2] = m->end_pc;
    cir_range_diag[3] = m->cir3_blocks;
    cir_range_diag[4] = m->guest_insns;
    cir_range_diag[5] = m->vector_alu_blocks;
    return (uintptr_t)cir_range_diag;
}

__attribute__((export_name("kwfex_abi10_cir_rebind_set_enabled")))
uint32_t kwfex_abi10_cir_rebind_set_enabled(uint32_t enabled) {
    // The host selects this once during mode0_enabled(), before backend init.
    // Do not re-enter initialization. The first compile callback would already
    // be inside the forbidden JIT window. Recheck the CPU on each rebind.
    if (initialized || persistent_ready || enabled > 1u) return 0u;
    cir_rebind_requested = enabled;
    return 1u;
}

__attribute__((export_name("kwfex_abi10_cir_rebind_stats")))
uintptr_t kwfex_abi10_cir_rebind_stats(void) {
    cir_rebind_diag[0] = cir_sidecar.strict_rebind_enabled;
    cir_rebind_diag[1] = cir_sidecar.stats.strict_rebind_successes;
    return (uintptr_t)cir_rebind_diag;
}

__attribute__((export_name("kwfex_abi10_cir_ghost_set_enabled")))
uint32_t kwfex_abi10_cir_ghost_set_enabled(uint32_t enabled) {
    if (enabled > 1u || active_call) return 0u;
    if (initialized && !WafexCirSidecarSetGhostEnabled(&cir_sidecar, enabled))
        return 0u;
    cir_ghost_requested = enabled;
    return 1u;
}

__attribute__((export_name("kwfex_abi10_cir_ghost_stats")))
uintptr_t kwfex_abi10_cir_ghost_stats(void) {
    cir_ghost_diag[0] = initialized ? cir_sidecar.ghost_enabled : cir_ghost_requested;
    cir_ghost_diag[1] = cir_sidecar.ghost_count;
    cir_ghost_diag[2] = cir_sidecar.stats.ghost_evictions_saved;
    cir_ghost_diag[3] = cir_sidecar.stats.ghost_inherit_events;
    cir_ghost_diag[4] = cir_sidecar.stats.ghost_hits_inherited;
    cir_ghost_diag[5] = cir_sidecar.stats.ghost_slot_replacements;
    cir_ghost_diag[6] = cir_sidecar.stats.ghost_clears;
    return (uintptr_t)cir_ghost_diag;
}

__attribute__((export_name("kwfex_abi10_cir_stage_draft")))
uint32_t kwfex_abi10_cir_stage_draft(uint64_t pc, uint32_t guest_len,
                                     const uint8_t *cir3_bytes, uint32_t cir3_len) {
    if (!persistent_ready || !cir_sidecar.enabled) return 0u;
    return (uint32_t)WafexCirSidecarStageDraft(&cir_sidecar, pc, guest_len, cir3_bytes, cir3_len);
}

__attribute__((export_name("kwfex_abi10_cir_should_bypass_cold")))
uint32_t kwfex_abi10_cir_should_bypass_cold(uint64_t pc) {
    if (!persistent_ready || !cir_sidecar.enabled) return 0u;
    return (uint32_t)WafexCirSidecarShouldBypassCold(&cir_sidecar, pc);
}

__attribute__((export_name("kwfex_abi10_cir_read_handoff_trace")))
uintptr_t kwfex_abi10_cir_read_handoff_trace(uint64_t *out_count) {
    const uint32_t raw_cnt = cir_sidecar.trace_count;
    const uint32_t cnt = (raw_cnt <= WAFEX_CIR_TRACE_CAP) ? raw_cnt : WAFEX_CIR_TRACE_CAP;
    const uint32_t start = (cnt == WAFEX_CIR_TRACE_CAP)
        ? (cir_sidecar.trace_head & (WAFEX_CIR_TRACE_CAP - 1u))
        : 0u;
    for (uint32_t i = 0u; i < cnt; ++i) {
        cir_trace_linear[i] = cir_sidecar.trace[(start + i) & (WAFEX_CIR_TRACE_CAP - 1u)];
    }
    cir_trace_count_out = (uint64_t)cnt;
    if (out_count) *out_count = cir_trace_count_out;
    return (uintptr_t)cir_trace_linear;
}

__attribute__((export_name("kwfex_abi10_cir_exec_stats")))
uintptr_t kwfex_abi10_cir_exec_stats(void) {
    cir_sidecar_diag[0] = cir_sidecar.stats.records_registered;
    cir_sidecar_diag[1] = cir_sidecar.stats.real_fex_cir_exports;
    cir_sidecar_diag[2] = cir_sidecar.stats.fixture_cir_exports;
    cir_sidecar_diag[3] = cir_sidecar.stats.blocks_executed;
    cir_sidecar_diag[4] = cir_sidecar.stats.insns_executed;
    cir_sidecar_diag[5] = cir_sidecar.stats.promote_requests;
    cir_sidecar_diag[6] = cir_sidecar.stats.promoted_entries;
    cir_sidecar_diag[7] = cir_sidecar.stats.fallback_jit;
    cir_sidecar_diag[8] = cir_sidecar.stats.invalidated_before_exec;
    cir_sidecar_diag[9] = cir_sidecar.stats.rollback_failed;
    cir_sidecar_diag[10] = cir_sidecar.stats.evictions;
    cir_sidecar_diag[11] = cir_sidecar.stats.auth_rejects;
    cir_sidecar_diag[12] = cir_sidecar.stats.draft_staged;
    cir_sidecar_diag[13] = cir_sidecar.stats.draft_published;
    cir_sidecar_diag[14] = cir_sidecar.stats.draft_discarded_flush;
    cir_sidecar_diag[15] = cir_sidecar.stats.draft_rejected_auth;
    cir_sidecar_diag[16] = cir_sidecar.stats.draft_rejected_promote;
    cir_sidecar_diag[17] = cir_sidecar.stats.register_while_busy_violations;
    cir_sidecar_diag[18] = (uint64_t)cir_sidecar.trace_count;
    cir_sidecar_diag[19] = (uint64_t)cir_sidecar.hash_used;
    return (uintptr_t)cir_sidecar_diag;
}

#if defined(KWFEX_CIR_REASON_DIAGNOSTICS) && KWFEX_CIR_REASON_DIAGNOSTICS
#if defined(KWFEX_CIR_PRIVATE_WRITES) && KWFEX_CIR_PRIVATE_WRITES
__attribute__((export_name("kwfex_abi10_cir_private_control")))
int kwfex_abi10_cir_private_control(unsigned enabled) {
    if (enabled > 2u || active_call || cir_write_busy) return 0;
    cir_private_enabled = enabled;
    return 1;
}
__attribute__((export_name("kwfex_abi10_cir_private_write_stats")))
uintptr_t kwfex_abi10_cir_private_write_stats(void) {
    return (uintptr_t)cir_write_stats;
}
__attribute__((export_name("kwfex_abi10_cir_private_call_stats")))
uintptr_t kwfex_abi10_cir_private_call_stats(void) {
    return (uintptr_t)cir_call_stats;
}
/* CI only: select three entry PCs for attribution. Changing the selection
 * resets only these diagnostic counters, never the global write counters. */
__attribute__((export_name("kwfex_abi10_cir_private_scope_set")))
int kwfex_abi10_cir_private_scope_set(uint64_t p, uint64_t s, uint64_t x) {
    if (cir_write_busy || !p || !s || !x || p == s || p == x || s == x) return 0;
    cir_write_scope_pc[0] = p;
    cir_write_scope_pc[1] = s;
    cir_write_scope_pc[2] = x;
    for (unsigned i = 1; i < 31u; ++i) cir_write_scope_stats[i] = 0;
    for (unsigned i = 0; i < 3u; ++i)
        for (unsigned j = 0; j < 13u; ++j) cir_write_mm_reasons[i][j] = 0;
    return 1;
}
__attribute__((export_name("kwfex_abi10_cir_private_scope_stats")))
uintptr_t kwfex_abi10_cir_private_scope_stats(void) {
    return (uintptr_t)cir_write_scope_stats;
}
__attribute__((export_name("kwfex_abi10_cir_private_mm_reasons")))
uintptr_t kwfex_abi10_cir_private_mm_reasons(void) {
    return (uintptr_t)cir_write_mm_reasons;
}
#endif
/* Schema: [version, valid, budget precheck, promotions, executor retries,
 * executor fatal, anomalies, reserved, status[64]]. The pinned dispatch
 * increments fallback_jit only for promotion, budget precheck and executor
 * retry. Reject the derived budget count if that invariant cannot hold. */
__attribute__((export_name("kwfex_abi10_cir_reason_stats")))
uintptr_t kwfex_abi10_cir_reason_stats(void) {
    const uint64_t total = cir_sidecar.stats.fallback_jit;
    const uint64_t promotions = cir_sidecar.stats.promote_requests;
    const int valid = !cir_exec_anomaly && total >= promotions &&
                      total - promotions >= cir_exec_retry;
    cir_reason_diag[0] = 1u;
    cir_reason_diag[1] = valid ? 1u : 0u;
    cir_reason_diag[2] = valid ? total - promotions - cir_exec_retry : 0u;
    cir_reason_diag[3] = promotions;
    cir_reason_diag[4] = cir_exec_retry;
    cir_reason_diag[5] = cir_exec_fatal;
    cir_reason_diag[6] = cir_exec_anomaly;
    for (unsigned i = 0; i < 64u; ++i) cir_reason_diag[8u + i] = cir_exec_status[i];
    return (uintptr_t)cir_reason_diag;
}
#endif

/* Expose the appended fixed-size reason-count array independently; existing
 * exec-stats offsets and length remain unchanged. Index 0 is reserved NONE. */
__attribute__((export_name("kwfex_abi10_cir_preexec_auth_reject_stats")))
uintptr_t kwfex_abi10_cir_preexec_auth_reject_stats(void) {
    return (uintptr_t)cir_sidecar.stats.preexec_auth_reject;
}
#endif
