// SPDX-License-Identifier: MIT
#include "abi10_cpu_backend.h"

#include "abi10_mm_glue.h"
#include "mm_invalidation.h"
#include "slot_manager.h"

#include <ExternalCodeCacheFreestanding.h>
#include <SnapshotDispatch.h>
#include <wafex/WafexExternalMMMTrack.h>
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
#define KWFEX_MULTIBLOCK_MTRACK_OPT_IN_V1 0x80000000u
#define KWFEX_MULTIBLOCK_MTRACK_STAGE2_OPT_IN_V1 0x40000000u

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
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    uint64_t diag_last_coarse;
    uint32_t diag_rebind_lookup_active;
    uint32_t diag_rebind_describe_reason;
#endif
};

struct abi10_call {
    struct kw_cpu *cpu;
    struct abi10_cpu_state *state;
    struct kwfex_mm_tracker *tracker;
    uint64_t handle;
    uint64_t *remaining_budget;
    unsigned force_one_instruction;
    unsigned retry_after_flush;
    uint32_t mtrack_dispatch_compile_batch_proven;
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
    uint32_t last_consumed_bytes;
#endif
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
    uint64_t pending_branch_page2;
#endif
    unsigned char rejected[16];
    unsigned rejected_length;
#ifdef WAFEX_SNAPSHOT_DISPATCH_MTRACK_V1_SIZE
    uint64_t mtrack_dispatch_pc;
    uint64_t mtrack_dispatch_asid;
    uint64_t mtrack_dispatch_code_gen;
    uint32_t mtrack_dispatch_page_count;
    uint32_t mtrack_dispatch_active;
    uint32_t mtrack_dispatch_readonly_candidate;
    struct kwfex_mtrack_page_desc_v1 mtrack_dispatch_pages[2];
#endif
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
static uint64_t dispatch_config_stats[3];
static uint64_t adapter_diagnostics[12];
// Opt-in MTrack proof counters. The watched-PC fields distinguish actual
// SnapshotDispatch per-PC entries from compile-callback entries, C1 compiler
// imports, and cache-install callbacks/deliveries; all remain zero until selected.
static uint64_t mtrack_watch_pc;
static uint64_t mtrack_pc_compile_dispatch_entries;
static uint64_t mtrack_pc_compile_requests;
static uint64_t mtrack_pc_compile_outputs;
static uint64_t mtrack_pc_install_callbacks;
static uint64_t mtrack_pc_install_deliveries;
static uint64_t mtrack_pc_snapshot_dispatch_entries;
static uint64_t mtrack_last_fault_event;
static uint64_t mtrack_last_fault_stop;
static uint64_t mtrack_last_fault_pc;
static uint64_t mtrack_last_fault_address;
static uint64_t mtrack_last_fault_access;
static uint64_t mtrack_last_fault_present;
static uint64_t mtrack_last_exception_vector;
static uint64_t mtrack_last_exception_signal;
static uint64_t mtrack_last_exception_code;
static uint64_t mtrack_dispatch_begin_calls;
static uint64_t mtrack_last_dispatch_pc;
static uint64_t mtrack_last_dispatch_result;
static uint64_t mtrack_last_dispatch_readonly_candidate;
static uint64_t mtrack_readonly_dispatch_proofs;
static uint64_t mtrack_transient_dispatch_returns;
static uint64_t mtrack_last_compile_pc;
static uint64_t mtrack_last_compile_source_length;
static uint64_t mtrack_last_compile_requested_limit;
static uint64_t mtrack_last_compile_bounded_limit;
static uint64_t mtrack_last_compile_result;
static uint64_t mtrack_last_compile_decoded;
static uint64_t mtrack_last_compile_span_proven;
static uint64_t mtrack_compile_calls;
static uint64_t mtrack_diag_stats[46];
static uint64_t phase_stats[9];
static uint64_t exit_reason_stats[10];
static uint64_t flush_diag_stats[32];
static uint64_t rebind_reject_diag[KWFEX_CACHE_REBIND_REJECT_COUNT];
static uint64_t signal_redirect_diag[5];
static uint64_t flush_nr_diag[51];
static uint64_t mode0_poll_calls;
static uint64_t mode0_poll_overflows;
static uint64_t mode0_poll_max_batch;
static uint64_t mode0_poll_events_total;
static uint64_t mode0_poll_by_kind[9];
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
// [0] schema, [1] slow polls, [2] coarse changes, [3] overflow reports,
// [4] hard events returned, [5] on a changed coarse epoch, [6] otherwise.
static uint64_t hard_poll_diag[7] = {1u};
__attribute__((export_name("kwfex_abi10_hard_flush_diag")))
uintptr_t kwfex_abi10_hard_flush_diag(void) {
    return (uintptr_t)kwfex_mm_hard_diag;
}
__attribute__((export_name("kwfex_abi10_kwrite_provenance")))
uintptr_t kwfex_abi10_kwrite_provenance(void) {
    return (uintptr_t)&kwfex_kwrite_provenance;
}
__attribute__((export_name("kwfex_abi10_hard_poll_diag")))
uintptr_t kwfex_abi10_hard_poll_diag(void) {
    return (uintptr_t)hard_poll_diag;
}
#endif
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
__attribute__((export_name("kwfex_abi10_signal14_set")))
uint32_t kwfex_abi10_signal14_set(uint32_t enabled) {
    if (active_call || enabled > 1u) return 0u;
    if (enabled) {
        for (unsigned i = 1u; i < ABI10_CPU_LIMIT; ++i)
            if (cpu_states[i].cpu) return 0u;
    }
    kwfex_mm_set_signal14_targeted(enabled);
    return 1u;
}
__attribute__((export_name("kwfex_abi10_signal14_stats")))
uintptr_t kwfex_abi10_signal14_stats(void) {
    return (uintptr_t)kwfex_signal14_stats;
}
#endif
static uint32_t initialized;
static uint32_t mtrack_executor_enabled_verified;
static uint32_t mtrack_opt_in_requested;
static uint32_t mtrack_stage2_requested;
static uint32_t mtrack_cache_v1_enabled;
static uint32_t backend_init_failure_stage;
static uint32_t mode0_enabled;
static uint32_t multiblock_enabled;
static uint32_t dispatcher_mode;
static struct WafexExtCache wafex_cache;
static uint64_t physical_invalidator_calls;
static uint64_t physical_invalidated_blocks;
static uint32_t phase_first_eviction_owner;
static uint32_t persistent_ready;
static struct WafexExternalCodeCacheAdapter wafex_adapter;

static int mode0_describe_block_v1(
    void *user_data, uint64_t guest_pc, unsigned source_length,
    WafexExternalMMBlockMetadataV1 *out_metadata);
static int mode0_mark_code_pages_and_check_gen_v1(
    void *user_data, uint64_t asid,
    const WafexExternalMMPageDescV1 *pages, uint32_t page_count);

static int mode0_set_mtrack_cache_v1(uint32_t enabled) {
    if (!persistent_ready || active_call || enabled > 1u) return 0;
    if (enabled) {
        if (!WafexExternalCodeCacheAdapterSetMTrackV1(
                &wafex_adapter, 1u, mode0_describe_block_v1, 0,
                mode0_mark_code_pages_and_check_gen_v1, 0))
            return 0;
        if (!WafexExternalCodeCacheAdapterSetMTrackStage2(
                &wafex_adapter, mtrack_stage2_requested ? 1u : 0u)) {
            (void)WafexExternalCodeCacheAdapterSetMTrackV1(
                &wafex_adapter, 0u, 0, 0, 0, 0);
            return 0;
        }
        mtrack_cache_v1_enabled = 1u;
        return 1;
    }
    if (!WafexExternalCodeCacheAdapterSetMTrackStage2(&wafex_adapter, 0u))
        return 0;
    if (!WafexExternalCodeCacheAdapterSetMTrackV1(
            &wafex_adapter, 0u, 0, 0, 0, 0))
        return 0;
    mtrack_cache_v1_enabled = 0u;
    return 1;
}

static int mode0_lookup_block_with_snapshot(
    void *opaque, uint64_t guest_pc, const unsigned char *snapshot,
    unsigned snapshot_length, unsigned limit, uint64_t *out_handle,
    uint64_t *out_table_slot, WafexSnapshotBlock *out_fn,
    unsigned *out_count, unsigned *out_writable);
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
#ifdef WAFEX_SNAPSHOT_DISPATCH_MTRACK_V1_SIZE
static int mode0_mtrack_dispatch_begin(void *opaque, uint64_t pc,
                                       unsigned maximum_instruction_bytes);
static int mode0_mtrack_dispatch_validate(void *opaque, uint64_t pc,
                                          uint32_t phase);
static int mode0_mtrack_runtime_ready(const struct abi10_call *call);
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
    .lookup_block_with_snapshot = mode0_lookup_block_with_snapshot,
    .pfn_rebind_hits = &pfn_rebind_hits,
#ifdef WAFEX_SNAPSHOT_DISPATCH_MTRACK_V1_SIZE
    .mtrack_begin = mode0_mtrack_dispatch_begin,
    .mtrack_validate = mode0_mtrack_dispatch_validate,
#endif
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
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
static struct WafexCirSidecar cir_sidecar;
static uint64_t cir_direct_link_epoch = 1ULL;
static uint64_t cir_sidecar_diag[32];
static uint64_t cir_trace_count_out;
static struct WafexCirTraceEvent cir_trace_linear[WAFEX_CIR_TRACE_CAP];
#endif
static uint32_t adapter_install_block_calls;
static uint32_t adapter_install_module_calls;
static int32_t adapter_install_block_result;

static int abi10_mtrack_validate_mapping(void *cpu, uint64_t asid,
                                         uint64_t va, uint64_t phys_pfn);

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
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
        if (i != 0u) kwfex_mm_set_signal14_targeted(0u);
#endif
        cpu_states[i].cpu = cpu;
        if (kwfex_abi10_register_cpu(cpu, cpu->phys_base) < 0) {
            cpu_states[i].cpu = 0;
            return 0;
        }
        struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(cpu);
        if (!tracker) __builtin_trap();
#if defined(KWFEX_MTRACK_KERNEL_HOOKS_VERIFIED) && \
    KWFEX_MTRACK_KERNEL_HOOKS_VERIFIED
        // build-track-b-kernel.sh sets this only after checking every pinned
        // Linux pre-write and kwshm lifetime callsite in the patched tree.
        kwfex_abi10_mtrack_set_writer_hooks(cpu, KWFEX_MTRACK_WRITER_ALL);
#endif
        cpu_states[i].tracker = tracker;
        cpu_states[i].last_phys_base = cpu->phys_base;
        cpu_states[i].phys_base_valid = 1u;
        cpu_states[i].cache_cursor.last_seq = tracker->code_gen;
        cpu_states[i].cache_cursor.last_as_id = tracker->active_as_id;
        if (mtrack_opt_in_requested) {
            if (kwfex_abi10_mtrack_activate_opt_in(cpu, 1u, 1u)) {
                mtrack_opt_in_requested = 0u;
            } else {
                mtrack_opt_in_requested = 0u;
                mtrack_executor_enabled_verified = 0u;
            }
        }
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

// Keep typed strong bindings to C1's versioned callbacks in the real adapter.
// C1's weak call sites resolve to these bridge functions at final link; the
// runtime check below confirms all three function pointers are non-NULL.
struct abi10_mtrack_wire_hooks_v1 {
    int32_t (*describe_page)(
        void *, uint64_t, struct WafexExternalMMPageDescV1 *);
    WafexExternalMMGuardResultV1 (*write_begin)(
        void *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
        uint32_t, uint32_t, uint64_t *);
    WafexExternalMMGuardResultV1 (*write_commit)(
        void *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
        uint32_t, uint32_t);
};

static const struct abi10_mtrack_wire_hooks_v1 mtrack_wire_hooks_v1 = {
    .describe_page = kwfex_code_describe_page_v1,
    .write_begin = kwfex_code_write_begin_v1,
    .write_commit = kwfex_code_write_commit_v1,
};

static void initialize_backend(void);

static int mtrack_wire_hooks_v1_ready(void) {
    // Volatile loads make the initialized function-pointer bindings an
    // explicit runtime check. No null-frame callback is used as link proof.
    const volatile struct abi10_mtrack_wire_hooks_v1 *hooks =
        &mtrack_wire_hooks_v1;
    return hooks->describe_page != 0 && hooks->write_begin != 0 &&
           hooks->write_commit != 0;
}

// The compiler mode lives in a different Wasm instance. The host passes 1
// only after creating the pinned C1 compiler with
// externalMMMTrackCodegen=true (request bit 0x02000000). This export then
// verifies the linked executor setter/getter and every KWFEX readiness gate.
__attribute__((export_name("kwfex_abi10_mtrack_enable_opt_in_v1")))
uint32_t kwfex_abi10_mtrack_enable_opt_in_v1(
    uint32_t compiler_mtrack_codegen_enabled) {
    if (!initialized) initialize_backend();
    if (active_call || compiler_mtrack_codegen_enabled != 1u ||
        !mtrack_wire_hooks_v1_ready())
        return 0u;

    struct kw_cpu *only_cpu = 0;
    uint32_t cpu_count = 0u;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (!cpu_states[i].cpu) continue;
        only_cpu = cpu_states[i].cpu;
        ++cpu_count;
        if (!kwfex_abi10_mtrack_opt_in_ready(only_cpu)) return 0u;
    }
    if (cpu_count == 0u) {
#if defined(KWFEX_MTRACK_KERNEL_HOOKS_VERIFIED) && \
    KWFEX_MTRACK_KERNEL_HOOKS_VERIFIED
        // Startup calls this after backend hooks are registered but before
        // state_for() and the first x86 dispatch. Complete per-CPU gates there.
        if (!kwfex_abi10_mtrack_global_opt_in_ready()) return 0u;
        if (!mode0_set_mtrack_cache_v1(1u)) return 0u;
        if (WafexSetExternalMMMTrackEnabledV1(1u) != 1 ||
            WafexExternalMMMTrackEnabledV1() != 1u) {
            (void)mode0_set_mtrack_cache_v1(0u);
            return 0u;
        }
        mtrack_executor_enabled_verified = 1u;
        mtrack_opt_in_requested = 1u;
        return 1u;
#else
        return 0u;
#endif
    }
    // The paired Wafex ExternalMM runtime is single-CPU. Refuse to partially
    // arm a CPU set whose executor/global barrier ownership is not specified.
    if (cpu_count != 1u || !only_cpu) return 0u;

    if (!mode0_set_mtrack_cache_v1(1u)) return 0u;
    if (WafexSetExternalMMMTrackEnabledV1(1u) != 1 ||
        WafexExternalMMMTrackEnabledV1() != 1u) {
        (void)mode0_set_mtrack_cache_v1(0u);
        return 0u;
    }
    if (!kwfex_abi10_mtrack_activate_opt_in(only_cpu, 1u, 1u)) {
        (void)WafexSetExternalMMMTrackEnabledV1(0u);
        (void)mode0_set_mtrack_cache_v1(0u);
        mtrack_executor_enabled_verified = 0u;
        return 0u;
    }
    mtrack_executor_enabled_verified = 1u;
    return 1u;
}

__attribute__((export_name("kwfex_abi10_mtrack_cache_enabled_v1")))
uint32_t kwfex_abi10_mtrack_cache_enabled_v1(void) {
    return mtrack_cache_v1_enabled;
}

__attribute__((export_name("kwfex_abi10_mtrack_watch_pc_v1")))
uint32_t kwfex_abi10_mtrack_watch_pc_v1(uint64_t pc) {
    if (active_call || pc == 0ULL) return 0u;
    mtrack_watch_pc = pc;
    mtrack_pc_compile_dispatch_entries = 0ULL;
    mtrack_pc_compile_requests = 0ULL;
    mtrack_pc_compile_outputs = 0ULL;
    mtrack_pc_install_callbacks = 0ULL;
    mtrack_pc_install_deliveries = 0ULL;
    mtrack_pc_snapshot_dispatch_entries = 0ULL;
    mtrack_last_fault_event = 0ULL;
    mtrack_last_fault_stop = 0ULL;
    mtrack_last_fault_pc = 0ULL;
    mtrack_last_fault_address = 0ULL;
    mtrack_last_fault_access = 0ULL;
    mtrack_last_fault_present = 0ULL;
    mtrack_last_exception_vector = 0ULL;
    mtrack_last_exception_signal = 0ULL;
    mtrack_last_exception_code = 0ULL;
    mtrack_dispatch_begin_calls = 0ULL;
    mtrack_last_dispatch_pc = 0ULL;
    mtrack_last_dispatch_result = 0ULL;
    mtrack_last_dispatch_readonly_candidate = 0ULL;
    mtrack_last_compile_pc = 0ULL;
    mtrack_last_compile_source_length = 0ULL;
    mtrack_last_compile_requested_limit = 0ULL;
    mtrack_last_compile_bounded_limit = 0ULL;
    mtrack_last_compile_result = 0ULL;
    mtrack_last_compile_decoded = 0ULL;
    mtrack_last_compile_span_proven = 0ULL;
    mtrack_compile_calls = 0ULL;
    return 1u;
}

// kwfex_abi10_mtrack_diag_v1 returns 44 uint64_t values (schema 6):
// schema, mtrack_guard_enabled, cpu_count, mtrack_pages_promoted,
// mtrack_write_begin_calls, mtrack_write_commit_calls, mtrack_write_rejects,
// mtrack_write_retries, mtrack_grants_revoked, watched_pc,
// per-PC compile_dispatch_entries, compile_requests, compile_outputs,
// install_callbacks, install_deliveries, readiness_capability_mask,
// snapshot_dispatch_entries, currently_guarded_pages, transient_transitions,
// write_begin_without_guard, write_begin_asid_mismatch, last_begin_path_reason,
// last_tracker_begin_reject_reason, last fault event/stop/pc/address/access/
// present, and last exception vector/signal/code. The final fields record the
// latest dispatch and compile decisions. These persist until watch_pc_v1
// resets them so an early guest exit retains the first-class site.
__attribute__((export_name("kwfex_abi10_mtrack_diag_v1")))
uintptr_t kwfex_abi10_mtrack_diag_v1(void) {
    uint64_t cpu_count = 0ULL;
    uint64_t enabled_count = 0ULL;
    uint64_t promoted = 0ULL;
    uint64_t begin_calls = 0ULL;
    uint64_t commit_calls = 0ULL;
    uint64_t rejects = 0ULL;
    uint64_t retries = 0ULL;
    uint64_t revoked = 0ULL;
    uint64_t guarded_pages = 0ULL;
    uint64_t transient_transitions = 0ULL;
    uint64_t begin_no_guard = 0ULL;
    uint64_t begin_asid_mismatch = 0ULL;
    uint64_t last_begin_path_reason = 0ULL;
    uint64_t last_tracker_begin_reject_reason = 0ULL;
    uint64_t gate_mask = KWFEX_MTRACK_READY_ALL;
    for (unsigned i = 0; i < ABI10_CPU_LIMIT; ++i) {
        if (!cpu_states[i].cpu || !cpu_states[i].tracker) continue;
        struct kwfex_mm_tracker *tracker = cpu_states[i].tracker;
        ++cpu_count;
        if (tracker->mtrack_enabled && tracker->mtrack_wafex_barrier_ready)
            ++enabled_count;
        promoted += tracker->mtrack_arm_count;
        begin_calls += tracker->mtrack_write_begin_calls;
        commit_calls += tracker->mtrack_write_commit_calls;
        rejects += tracker->mtrack_write_rejects;
        retries += tracker->mtrack_write_retries;
        revoked += tracker->mtrack_grants_revoked;
        transient_transitions += tracker->mtrack_transient_count;
        begin_no_guard += tracker->mtrack_write_begin_no_guard;
        begin_asid_mismatch += tracker->mtrack_write_begin_asid_mismatch;
        if (tracker->mtrack_write_begin_calls != 0ULL) {
            last_begin_path_reason = tracker->mtrack_last_write_begin_path_reason;
            last_tracker_begin_reject_reason =
                tracker->mtrack_last_tracker_begin_reject_reason;
        }
        for (uint32_t j = 0; j < KWFEX_MTRACK_PAGE_CAP; ++j) {
            const struct kwfex_mtrack_page_entry *entry =
                &tracker->mtrack_pages[j];
            if (entry->occupied &&
                (entry->desc.flags & KWFEX_MTRACK_PAGE_CODE_GUARD) != 0u)
                ++guarded_pages;
        }
        gate_mask &= kwfex_abi10_mtrack_wafex_capabilities(cpu_states[i].cpu);
    }
    mtrack_diag_stats[0] = 6u; // schema
    mtrack_diag_stats[1] = mtrack_executor_enabled_verified && cpu_count != 0ULL &&
                           enabled_count == cpu_count ? 1u : 0u;
    mtrack_diag_stats[2] = cpu_count;
    mtrack_diag_stats[3] = promoted;
    mtrack_diag_stats[4] = begin_calls;
    mtrack_diag_stats[5] = commit_calls;
    mtrack_diag_stats[6] = rejects;
    mtrack_diag_stats[7] = retries;
    mtrack_diag_stats[8] = revoked;
    mtrack_diag_stats[9] = mtrack_watch_pc;
    mtrack_diag_stats[10] = mtrack_pc_compile_dispatch_entries;
    mtrack_diag_stats[11] = mtrack_pc_compile_requests;
    mtrack_diag_stats[12] = mtrack_pc_compile_outputs;
    mtrack_diag_stats[13] = mtrack_pc_install_callbacks;
    mtrack_diag_stats[14] = mtrack_pc_install_deliveries;
    mtrack_diag_stats[15] = gate_mask;
    mtrack_diag_stats[16] = mtrack_pc_snapshot_dispatch_entries;
    mtrack_diag_stats[17] = guarded_pages;
    mtrack_diag_stats[18] = transient_transitions;
    mtrack_diag_stats[19] = begin_no_guard;
    mtrack_diag_stats[20] = begin_asid_mismatch;
    mtrack_diag_stats[21] = last_begin_path_reason;
    mtrack_diag_stats[22] = last_tracker_begin_reject_reason;
    mtrack_diag_stats[23] = mtrack_last_fault_event;
    mtrack_diag_stats[24] = mtrack_last_fault_stop;
    mtrack_diag_stats[25] = mtrack_last_fault_pc;
    mtrack_diag_stats[26] = mtrack_last_fault_address;
    mtrack_diag_stats[27] = mtrack_last_fault_access;
    mtrack_diag_stats[28] = mtrack_last_fault_present;
    mtrack_diag_stats[29] = mtrack_last_exception_vector;
    mtrack_diag_stats[30] = mtrack_last_exception_signal;
    mtrack_diag_stats[31] = mtrack_last_exception_code;
    mtrack_diag_stats[32] = mtrack_dispatch_begin_calls;
    mtrack_diag_stats[33] = mtrack_last_dispatch_pc;
    mtrack_diag_stats[34] = mtrack_last_dispatch_result;
    mtrack_diag_stats[35] = mtrack_last_dispatch_readonly_candidate;
    mtrack_diag_stats[36] = mtrack_last_compile_pc;
    mtrack_diag_stats[37] = mtrack_last_compile_source_length;
    mtrack_diag_stats[38] = mtrack_last_compile_requested_limit;
    mtrack_diag_stats[39] = mtrack_last_compile_bounded_limit;
    mtrack_diag_stats[40] = mtrack_last_compile_result;
    mtrack_diag_stats[41] = mtrack_last_compile_decoded;
    mtrack_diag_stats[42] = mtrack_last_compile_span_proven;
    mtrack_diag_stats[43] = mtrack_compile_calls;
    mtrack_diag_stats[44] = mtrack_readonly_dispatch_proofs;
    mtrack_diag_stats[45] = mtrack_transient_dispatch_returns;
    return (uintptr_t)mtrack_diag_stats;
}

static void initialize_backend(void) {
    if (initialized) return;
    if (!mtrack_wire_hooks_v1_ready()) __builtin_trap();
    uint32_t requested_mode = kwfex_multiblock_enabled();
    const uint32_t compiler_codegen_enabled =
        (requested_mode & KWFEX_MULTIBLOCK_MTRACK_OPT_IN_V1) != 0u;
    const uint32_t compiler_stage2_enabled =
        (requested_mode & KWFEX_MULTIBLOCK_MTRACK_STAGE2_OPT_IN_V1) != 0u;
    mtrack_stage2_requested = compiler_stage2_enabled;
    requested_mode &= ~(KWFEX_MULTIBLOCK_MTRACK_OPT_IN_V1 |
                        KWFEX_MULTIBLOCK_MTRACK_STAGE2_OPT_IN_V1);
    if (compiler_stage2_enabled && !compiler_codegen_enabled)
        __builtin_trap();
#if defined(KWFEX_MTRACK_KERNEL_HOOKS_VERIFIED) && \
    KWFEX_MTRACK_KERNEL_HOOKS_VERIFIED
    // The opt-in high bit travels through the existing Wafex mode import.
    // Set/read back the executor switch before cache setup can read its
    // sticky mode getter.
    if (compiler_codegen_enabled &&
        WafexSetExternalMMMTrackEnabledV1(1u) == 1 &&
        WafexExternalMMMTrackEnabledV1() == 1u)
        mtrack_executor_enabled_verified = 1u;
#endif
    mode0_enabled = kwfex_mode0_enabled() == 1u;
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
    kwfex_abi10_set_mtrack_mapping_validate_hook(
        abi10_mtrack_validate_mapping);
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
    if (mtrack_executor_enabled_verified) {
        if (!kwfex_abi10_mtrack_enable_opt_in_v1(1u)) {
            mtrack_executor_enabled_verified = 0u;
        } else if (compiler_stage2_enabled && mode0_enabled &&
                   (dispatcher_mode & 2u) != 0u) {
            // Stage 2 is runtime opt-in too. Add C1's bit only after KWFEX's
            // existing alias, mapping, and seven-writer readiness gates pass.
            dispatcher_mode |= WAFEX_PERSISTENT_MTRACK_STAGE2;
        }
    }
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
// [0] is SnapshotDispatch's mode (0/2/3), [1] is the adapter's boolean, and
// [2] reports C1's separately gated Stage-2 MTrack dispatch bit.
__attribute__((export_name("kwfex_abi10_dispatch_config")))
uintptr_t kwfex_abi10_dispatch_config(void) {
    dispatch_config_stats[0] = persistent_hooks.enable_direct_chaining & 3u;
    dispatch_config_stats[1] = wafex_adapter.enable_direct_chaining;
    dispatch_config_stats[2] =
        (persistent_hooks.enable_direct_chaining &
         WAFEX_PERSISTENT_MTRACK_STAGE2) != 0u;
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
    adapter_diagnostics[10] = wafex_adapter.mtrack_enabled;
    adapter_diagnostics[11] = wafex_adapter.mtrack_stage2_enabled;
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

// [0] entries evicted on a coarse-generation mismatch; [1] failed snapshot
// lookups with no current executable PFN; [2] writable/permission rejects;
// [3] other failed snapshot lookups. Wafex owns cache policy and exposes no
// direct generation-rebind-miss counter, so generation is counted at the
// exact global-flush boundary and kept in entry units.
__attribute__((export_name("kwfex_abi10_rebind_reject_diag")))
uintptr_t kwfex_abi10_rebind_reject_diag(void) {
    return (uintptr_t)rebind_reject_diag;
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

// The stock ABI 10 header has no Linux reverse-map proof. A PTE alone
// cannot establish that this is the sole mapping of private anonymous RAM.
static int abi10_private_anon_rwx(struct kw_cpu *cpu, uint64_t va, uint64_t pfn) {
#if defined(KWFEX_MTRACK_KERNEL_HOOKS_VERIFIED) && KWFEX_MTRACK_KERNEL_HOOKS_VERIFIED
    return kw_x64_mtrack_single_private_anon_rwx(cpu, va, pfn);
#else
    (void)cpu;
    (void)va;
    (void)pfn;
    return 0;
#endif
}

static int abi10_mtrack_validate_mapping(void *opaque_cpu, uint64_t asid,
                                         uint64_t va, uint64_t phys_pfn) {
    struct kw_cpu *cpu = opaque_cpu;
    struct kwfex_mm_tracker *tracker = kwfex_abi10_tracker(cpu);
    if (!cpu || !tracker || tracker->active_as_id != asid || phys_pfn == 0ULL)
        return 0;
    const uint64_t required = PTE_VALID | PTE_USER | PTE_ACCESSED |
                              PTE_READ | PTE_WRITE | PTE_EXEC | PTE_DIRTY;
    const uint64_t pte = leaf_pte(cpu, va);
    return (pte & required) == required && (pte_pa(pte) >> 12) == phys_pfn &&
           abi10_private_anon_rwx(cpu, va, phys_pfn);
}

#ifdef WAFEX_SNAPSHOT_DISPATCH_MTRACK_V1_SIZE
static int abi10_mtrack_desc_equal(
    const struct kwfex_mtrack_page_desc_v1 *a,
    const struct kwfex_mtrack_page_desc_v1 *b) {
    return a->asid == b->asid && a->va_page == b->va_page &&
           a->phys_pfn == b->phys_pfn &&
           a->mapping_gen == b->mapping_gen &&
           a->content_gen == b->content_gen && a->flags == b->flags &&
           a->reserved == b->reserved;
}

static int abi10_mtrack_dispatch_pte_readonly_exec(struct abi10_call *call,
                                                   uint64_t va) {
    const uint64_t required = PTE_VALID | PTE_USER | PTE_ACCESSED |
                              PTE_READ | PTE_EXEC;
    const uint64_t pte = leaf_pte(call->cpu, va);
    if ((pte & required) != required || (pte & PTE_WRITE) != 0ULL)
        return 0;
    const uint64_t pfn = pte_pa(pte) >> 12;
    return pfn != 0ULL && pfn != UINT64_MAX &&
           !kwfex_mm_is_active_write_pfn(call->tracker, pfn) &&
           !kwfex_mm_is_mt_pending_write_pfn(call->tracker, pfn);
}

static int abi10_mtrack_compile_span_readonly_exec(
    struct abi10_call *call, uint64_t pc, unsigned source_length) {
    if (!call || !call->tracker || !call->mtrack_dispatch_readonly_candidate ||
        !mode0_mtrack_runtime_ready(call) || source_length == 0u ||
        (uint64_t)(source_length - 1u) > UINT64_MAX - pc ||
        call->tracker->active_as_id != call->mtrack_dispatch_asid ||
        call->mtrack_dispatch_pc != pc)
        return 0;

    const uint64_t last = pc + (uint64_t)source_length - 1u;
    const uint64_t first_page = pc & ~ABI10_PAGE_MASK;
    const uint64_t last_page = last & ~ABI10_PAGE_MASK;
    const uint32_t page_count =
        (uint32_t)((last_page - first_page) / ABI10_PAGE_SIZE) + 1u;
    if (page_count == 0u || page_count > 2u) return 0;

    const uint64_t asid = call->mtrack_dispatch_asid;
    for (uint32_t i = 0u; i < page_count; ++i) {
        const uint64_t va_page = first_page +
                                 (uint64_t)i * ABI10_PAGE_SIZE;
        if (!abi10_mtrack_dispatch_pte_readonly_exec(call, va_page))
            return 0;
        const uint64_t pte = leaf_pte(call->cpu, va_page);
        const uint64_t pfn = pte_pa(pte) >> 12;
        struct kwfex_mtrack_page_desc_v1 current = {0};
        const int described = kwfex_abi10_mtrack_describe(
            call->cpu, asid, va_page, &current);
        if (described < 0) return 0;
        if (described == 1 &&
            (current.asid != asid || current.va_page != va_page ||
             current.phys_pfn != pfn || current.reserved != 0u ||
             current.flags != 0u))
            return 0;
        if (described != 0 && described != 1) return 0;
    }
    return 1;
}

static int mode0_mtrack_dispatch_finish(uint64_t pc, int result) {
    mtrack_last_dispatch_pc = pc;
    mtrack_last_dispatch_result = (uint32_t)result;
    mtrack_last_dispatch_readonly_candidate =
        active_call ? active_call->mtrack_dispatch_readonly_candidate : 0u;
    if (result == WAFEX_MTRACK_DISPATCH_TRANSIENT)
        ++mtrack_transient_dispatch_returns;
    return result;
}

static int mode0_mtrack_dispatch_begin(void *opaque, uint64_t pc,
                                       unsigned maximum_instruction_bytes) {
    (void)opaque;
    ++mtrack_dispatch_begin_calls;
    mtrack_last_dispatch_pc = pc;
    if (mtrack_watch_pc != 0ULL && pc == mtrack_watch_pc)
        ++mtrack_pc_snapshot_dispatch_entries;
    struct abi10_call *call = active_call;
    if (call) call->mtrack_dispatch_compile_batch_proven = 0u;
    if (call) call->mtrack_dispatch_readonly_candidate = 0u;
    if (!call || !call->tracker || !mtrack_executor_enabled_verified ||
        !call->tracker->mtrack_enabled ||
        !call->tracker->mtrack_wafex_barrier_ready ||
        !mode0_mtrack_runtime_ready(call))
        return mode0_mtrack_dispatch_finish(
            pc, WAFEX_MTRACK_DISPATCH_DISABLED);
    call->mtrack_dispatch_active = 0u;
    call->mtrack_dispatch_page_count = 0u;
    call->mtrack_dispatch_pc = 0ULL;
    call->mtrack_dispatch_asid = 0ULL;
    call->mtrack_dispatch_code_gen = 0ULL;
    if (maximum_instruction_bytes == 0u ||
        pc > UINT64_MAX - ((uint64_t)maximum_instruction_bytes - 1ULL))
        return mode0_mtrack_dispatch_finish(pc, WAFEX_MTRACK_DISPATCH_ERROR);

    const uint64_t asid = call->tracker->active_as_id;
    if (asid == 0ULL)
        return mode0_mtrack_dispatch_finish(pc, WAFEX_MTRACK_DISPATCH_RETRY);
    const struct kwfex_memory_epoch epoch = kwfex_mm_epoch(call->tracker);
    if (epoch.as_id != asid || epoch.code_gen == UINT64_MAX)
        return mode0_mtrack_dispatch_finish(pc, WAFEX_MTRACK_DISPATCH_RETRY);
    call->mtrack_dispatch_pc = pc;
    call->mtrack_dispatch_asid = asid;
    call->mtrack_dispatch_code_gen = epoch.code_gen;
    const uint64_t last = pc + (uint64_t)maximum_instruction_bytes - 1ULL;
    const uint64_t first_page = pc & ~ABI10_PAGE_MASK;
    const uint64_t last_page = last & ~ABI10_PAGE_MASK;
    const uint32_t page_count =
        (uint32_t)((last_page - first_page) / ABI10_PAGE_SIZE) + 1u;
    if (page_count == 0u || page_count > 2u)
        return mode0_mtrack_dispatch_finish(pc, WAFEX_MTRACK_DISPATCH_ERROR);

    struct kwfex_mtrack_page_desc_v1 pages[2] = {{0}};
    uint32_t any_guarded = 0u;
    uint32_t all_guarded = 1u;
    uint32_t all_readonly_exec = 1u;
    for (uint32_t i = 0; i < page_count; ++i) {
        const uint64_t va_page = first_page +
                                 (uint64_t)i * ABI10_PAGE_SIZE;
        const int described = kwfex_abi10_mtrack_describe(
            call->cpu, asid, va_page, &pages[i]);
        if (described < 0)
            return mode0_mtrack_dispatch_finish(
                pc, WAFEX_MTRACK_DISPATCH_RETRY);
        if (described == 0) {
            all_guarded = 0u;
            if (!abi10_mtrack_dispatch_pte_readonly_exec(call, va_page)) {
                all_readonly_exec = 0u;
            } else {
                const uint64_t pte = leaf_pte(call->cpu, va_page);
                const uint64_t pfn = pte_pa(pte) >> 12;
                pages[i] = (struct kwfex_mtrack_page_desc_v1){
                    .asid = asid,
                    .va_page = va_page,
                    .phys_pfn = pfn,
                    .mapping_gen = epoch.code_gen + 1ULL,
                    .content_gen = epoch.code_gen + 1ULL,
                    .flags = 0u,
                    .reserved = 0u,
                };
            }
            continue;
        }
        if (pages[i].asid != asid || pages[i].va_page != va_page ||
            pages[i].phys_pfn == 0ULL || pages[i].phys_pfn == UINT64_MAX ||
            pages[i].reserved != 0u ||
            (pages[i].flags & ~(KWFEX_MTRACK_PAGE_CODE_GUARD |
                                KWFEX_MTRACK_PAGE_WRITE_PENDING)) != 0u)
            return mode0_mtrack_dispatch_finish(
                pc, WAFEX_MTRACK_DISPATCH_ERROR);
        if (pages[i].flags != KWFEX_MTRACK_PAGE_CODE_GUARD) {
            all_guarded = 0u;
            if ((pages[i].flags & KWFEX_MTRACK_PAGE_WRITE_PENDING) != 0u ||
                !abi10_mtrack_dispatch_pte_readonly_exec(call, va_page) ||
                pages[i].phys_pfn !=
                    (pte_pa(leaf_pte(call->cpu, va_page)) >> 12))
                all_readonly_exec = 0u;
            continue;
        }
        all_readonly_exec = 0u;
        if (!abi10_mtrack_validate_mapping(call->cpu, asid, va_page,
                                           pages[i].phys_pfn))
            return mode0_mtrack_dispatch_finish(
                pc, WAFEX_MTRACK_DISPATCH_RETRY);
        any_guarded = 1u;
    }

    if (!all_guarded || !any_guarded) {
        if (all_readonly_exec && mode0_mtrack_runtime_ready(call)) {
            call->mtrack_dispatch_readonly_candidate = 1u;
            call->mtrack_dispatch_active = 2u;
            call->mtrack_dispatch_page_count = page_count;
            for (uint32_t i = 0; i < page_count; ++i)
                call->mtrack_dispatch_pages[i] = pages[i];
            call->mtrack_dispatch_compile_batch_proven = 1u;
            return mode0_mtrack_dispatch_finish(
                pc, WAFEX_MTRACK_DISPATCH_GUARDED);
        }
        // Read-only executable spans above have a separate global-generation
        // proof. Every other mixed, writable, pending, or unproven span stays
        // on C1's one-instruction transient path.
        return mode0_mtrack_dispatch_finish(
            pc, WAFEX_MTRACK_DISPATCH_TRANSIENT);
    }

    call->mtrack_dispatch_pc = pc;
    call->mtrack_dispatch_asid = asid;
    call->mtrack_dispatch_page_count = page_count;
    call->mtrack_dispatch_code_gen = epoch.code_gen;
    for (uint32_t i = 0; i < page_count; ++i)
        call->mtrack_dispatch_pages[i] = pages[i];
    call->mtrack_dispatch_active = 1u;
    if (mode0_mtrack_runtime_ready(call))
        call->mtrack_dispatch_compile_batch_proven = 1u;
    return mode0_mtrack_dispatch_finish(pc, WAFEX_MTRACK_DISPATCH_GUARDED);
}

static int mode0_mtrack_dispatch_validate(void *opaque, uint64_t pc,
                                          uint32_t phase) {
    (void)opaque;
    struct abi10_call *call = active_call;
    if (!call || !call->tracker || call->mtrack_dispatch_active == 0u ||
        pc != call->mtrack_dispatch_pc ||
        (phase != WAFEX_MTRACK_VALIDATE_AFTER_FETCH &&
         phase != WAFEX_MTRACK_VALIDATE_AFTER_COMPILE &&
         phase != WAFEX_MTRACK_VALIDATE_BEFORE_ENTRY))
        return WAFEX_MTRACK_DISPATCH_ERROR;
    if (!mtrack_executor_enabled_verified ||
        !mode0_mtrack_runtime_ready(call) ||
        call->tracker->active_as_id != call->mtrack_dispatch_asid)
        return WAFEX_MTRACK_DISPATCH_RETRY;

    if (call->mtrack_dispatch_active == 2u) {
        const struct kwfex_memory_epoch epoch = kwfex_mm_epoch(call->tracker);
        if (epoch.as_id != call->mtrack_dispatch_asid ||
            epoch.code_gen != call->mtrack_dispatch_code_gen ||
            epoch.code_gen == UINT64_MAX)
            return WAFEX_MTRACK_DISPATCH_RETRY;
        const uint64_t required = PTE_VALID | PTE_USER | PTE_ACCESSED |
                                  PTE_READ | PTE_EXEC;
        for (uint32_t i = 0; i < call->mtrack_dispatch_page_count; ++i) {
            const struct kwfex_mtrack_page_desc_v1 *expected =
                &call->mtrack_dispatch_pages[i];
            if (expected->flags != 0u || expected->reserved != 0u ||
                expected->asid != epoch.as_id ||
                (expected->va_page & ABI10_PAGE_MASK) != 0ULL ||
                expected->phys_pfn == 0ULL ||
                expected->phys_pfn == UINT64_MAX)
                return WAFEX_MTRACK_DISPATCH_RETRY;
            const uint64_t pte = leaf_pte(call->cpu, expected->va_page);
            const uint64_t pfn = pte_pa(pte) >> 12;
            if ((pte & required) != required || (pte & PTE_WRITE) != 0ULL ||
                pfn != expected->phys_pfn || pfn == 0ULL ||
                kwfex_mm_is_active_write_pfn(call->tracker, pfn) ||
                kwfex_mm_is_mt_pending_write_pfn(call->tracker, pfn))
                return WAFEX_MTRACK_DISPATCH_RETRY;
            struct kwfex_mtrack_page_desc_v1 current = {0};
            const int described = kwfex_abi10_mtrack_describe(
                call->cpu, epoch.as_id, expected->va_page, &current);
            if (described < 0) return WAFEX_MTRACK_DISPATCH_RETRY;
            if (described == 0) {
                if (expected->mapping_gen != epoch.code_gen + 1ULL ||
                    expected->content_gen != epoch.code_gen + 1ULL)
                    return WAFEX_MTRACK_DISPATCH_RETRY;
            } else if (described != 1 || current.flags != 0u ||
                       !abi10_mtrack_desc_equal(expected, &current)) {
                return WAFEX_MTRACK_DISPATCH_RETRY;
            }
        }
        if (phase == WAFEX_MTRACK_VALIDATE_BEFORE_ENTRY)
            ++mtrack_readonly_dispatch_proofs;
        return WAFEX_MTRACK_DISPATCH_GUARDED;
    }
    if (call->mtrack_dispatch_active != 1u)
        return WAFEX_MTRACK_DISPATCH_ERROR;

    for (uint32_t i = 0; i < call->mtrack_dispatch_page_count; ++i) {
        const struct kwfex_mtrack_page_desc_v1 *expected =
            &call->mtrack_dispatch_pages[i];
        struct kwfex_mtrack_page_desc_v1 current = {0};
        const int described = kwfex_abi10_mtrack_describe(
            call->cpu, call->mtrack_dispatch_asid, expected->va_page,
            &current);
        if (described < 0) return WAFEX_MTRACK_DISPATCH_RETRY;
        if (described != 1 ||
            !abi10_mtrack_desc_equal(expected, &current) ||
            current.flags != KWFEX_MTRACK_PAGE_CODE_GUARD ||
            !abi10_mtrack_validate_mapping(call->cpu,
                call->mtrack_dispatch_asid, current.va_page,
                current.phys_pfn))
            return WAFEX_MTRACK_DISPATCH_RETRY;
    }
    return WAFEX_MTRACK_DISPATCH_GUARDED;
}
#endif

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
        if (call->tracker->mtrack_enabled &&
            call->tracker->mtrack_wafex_barrier_ready &&
            call->tracker->mtrack_writer_hooks == KWFEX_MTRACK_WRITER_ALL &&
            call->tracker->mtrack_kwshm_exports == 0u &&
            (pte & (PTE_READ | PTE_WRITE | PTE_EXEC)) ==
                (PTE_READ | PTE_WRITE | PTE_EXEC)) {
            struct kwfex_mtrack_page_desc_v1 desc = {0};
            const int already_guarded =
                kwfex_abi10_mtrack_describe(cpu,
                    call->tracker->active_as_id, va_page, &desc) == 1 &&
                desc.phys_pfn == pfn &&
                desc.flags == KWFEX_MTRACK_PAGE_CODE_GUARD &&
                abi10_mtrack_validate_mapping(cpu,
                    call->tracker->active_as_id, va_page, pfn);
            if (already_guarded) {
                // Linux's PTE remains RWX. This permission is KWFEX's
                // internal Wafex grant state after all MTrack write gates
                // have been armed, allowing stable guarded code publication.
                page.writable = 0u;
            } else if (abi10_private_anon_rwx(cpu, va, pfn)) {
                const uint32_t map_flags = KWFEX_MTRACK_MAP_READ |
                    KWFEX_MTRACK_MAP_WRITABLE | KWFEX_MTRACK_MAP_EXEC;
                if (kwfex_abi10_mtrack_record_mapping(
                        cpu, call->tracker->active_as_id, va_page, pfn,
                        map_flags, KWFEX_MTRACK_PROOF_REQUIRED, &desc)) {
                    const uint32_t armed = kwfex_abi10_mtrack_arm_pfn(
                        cpu, pfn, 1u, KWFEX_MTRACK_PROOF_REQUIRED);
                    if (armed != 0u) page.writable = 0u;
                }
            }
        }
        if (call->tracker->mtrack_enabled &&
            (!call->tracker->mtrack_wafex_barrier_ready ||
             call->tracker->mtrack_writer_hooks != KWFEX_MTRACK_WRITER_ALL ||
             call->tracker->mtrack_fail_closed ||
             call->tracker->mtrack_ring_lost ||
             call->tracker->mtrack_kwshm_exports != 0u ||
             call->tracker->pgd_multithreaded ||
             call->tracker->pgd_has_unsafe_pending_write ||
             call->tracker->active_write_overflowed ||
             call->tracker->mt_pending_write_overflowed ||
             call->tracker->exec_pfn_overflowed ||
             call->tracker->data_cache_flush_pending ||
             kwfex_mm_is_active_write_pfn(call->tracker, pfn) ||
             kwfex_mm_is_mt_pending_write_pfn(call->tracker, pfn)))
            page.writable = 1u;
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
    if (mtrack_watch_pc != 0ULL && pc == mtrack_watch_pc)
        ++mtrack_pc_compile_dispatch_entries;
    if (!active_call || !out_decoded) return 0;
    struct abi10_call *call = active_call;
    if (bytes && length) {
        call->rejected_length = length < sizeof(call->rejected)
            ? length : sizeof(call->rejected);
        __builtin_memcpy(call->rejected, bytes, call->rejected_length);
    } else {
        call->rejected_length = 0u;
    }
    // C1's MTrack dispatch hook has already selected the safe per-call limit
    // for a fully guarded or read-only executable span. Keep the conservative
    // one-instruction cap when that proof was absent, the span was transient,
    // or this compiler path was entered without the matching C1 hook.
    uint32_t mtrack_compile_span_proven =
        call->mtrack_dispatch_compile_batch_proven;
#ifdef WAFEX_SNAPSHOT_DISPATCH_MTRACK_V1_SIZE
    if (mtrack_executor_enabled_verified && !mtrack_compile_span_proven)
        mtrack_compile_span_proven =
            (uint32_t)abi10_mtrack_compile_span_readonly_exec(call, pc, length);
#endif
    unsigned bounded_limit = (call->force_one_instruction ||
        (mtrack_executor_enabled_verified && !mtrack_compile_span_proven))
            ? 1u : limit;
    ++mtrack_compile_calls;
    mtrack_last_compile_pc = pc;
    mtrack_last_compile_source_length = length;
    mtrack_last_compile_requested_limit = limit;
    mtrack_last_compile_span_proven = mtrack_compile_span_proven;
    if (call->remaining_budget && *call->remaining_budget < bounded_limit)
        bounded_limit = (unsigned)*call->remaining_budget;
    mtrack_last_compile_bounded_limit = bounded_limit;
    if (!bounded_limit) return 0;

    // Retry with halved instruction limit if the compiled Wasm module does
    // not fit in wasm_capacity (e.g. H3 W170b libembree4.so.4 w32 65966 > 65536).
    int result = 0;
    while (bounded_limit >= 1u) {
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
        call->last_consumed_bytes = 0u;
#endif
        if (mtrack_watch_pc != 0ULL && pc == mtrack_watch_pc)
            ++mtrack_pc_compile_requests;
        compile_window_open(call->cpu);
        result = kwfex_compile_snapshot(pc, bytes, length, out_decoded,
                                        wasm_bytes, wasm_capacity,
                                        bounded_limit);
        mtrack_last_compile_result = (uint32_t)result;
        mtrack_last_compile_decoded = *out_decoded;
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
    if (mtrack_watch_pc != 0ULL && pc == mtrack_watch_pc && result > 0)
        ++mtrack_pc_compile_outputs;
    return result;
}

static int mode0_describe_block(
    void *user_data, uint64_t pc, unsigned source_length,
    struct WafexExternalCodeCacheBlockMetadata *metadata) {
    (void)user_data;
    if (!active_call || !metadata || !source_length ||
        source_length - 1u > UINT64_MAX - pc) {
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
        if (active_call && active_call->state->diag_rebind_lookup_active)
            active_call->state->diag_rebind_describe_reason =
                KWFEX_CACHE_REBIND_REJECT_OTHER;
#endif
        return 0;
    }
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
        if ((pte & PTE_VALID) == 0u || (pte_pa(pte) >> 12) == 0u) {
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
            if (call->state->diag_rebind_lookup_active)
                call->state->diag_rebind_describe_reason =
                    KWFEX_CACHE_REBIND_REJECT_PFN_UNAVAILABLE;
#endif
            return 0;
        }
        if ((pte & required) != required) {
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
            if (call->state->diag_rebind_lookup_active)
                call->state->diag_rebind_describe_reason =
                    KWFEX_CACHE_REBIND_REJECT_WRITE_OR_PERM;
#endif
            return 0;
        }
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
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    if (call->state->diag_rebind_lookup_active && metadata->effective_writable)
        call->state->diag_rebind_describe_reason =
            KWFEX_CACHE_REBIND_REJECT_WRITE_OR_PERM;
#endif
    return 1;
}

static int mode0_mtrack_runtime_ready(const struct abi10_call *call) {
    if (!call || !call->tracker || !mtrack_executor_enabled_verified ||
        !call->tracker->mtrack_enabled ||
        !call->tracker->mtrack_wafex_barrier_ready ||
        call->tracker->mtrack_writer_hooks != KWFEX_MTRACK_WRITER_ALL ||
        call->tracker->mtrack_fail_closed || call->tracker->mtrack_ring_lost ||
        call->tracker->mtrack_kwshm_exports != 0u ||
        call->tracker->pgd_multithreaded ||
        call->tracker->pgd_has_unsafe_pending_write ||
        call->tracker->active_write_overflowed ||
        call->tracker->mt_pending_write_overflowed ||
        call->tracker->exec_pfn_overflowed ||
        call->tracker->data_cache_flush_pending)
        return 0;
    return 1;
}

static int mode0_mtrack_desc_equal(
    const struct kwfex_mtrack_page_desc_v1 *internal,
    const WafexExternalMMPageDescV1 *wire) {
    const uint32_t known = KWFEX_MTRACK_PAGE_CODE_GUARD |
                           KWFEX_MTRACK_PAGE_WRITE_PENDING;
    if (!internal || !wire || internal->reserved != 0u || wire->reserved != 0u ||
        (internal->flags & ~known) != 0u || (wire->flags & ~known) != 0u)
        return 0;
    uint32_t flags = WAFEX_MTRACK_PAGE_TRANSIENT;
    if (internal->flags & KWFEX_MTRACK_PAGE_CODE_GUARD)
        flags |= WAFEX_MTRACK_PAGE_CODE_GUARD;
    if (internal->flags & KWFEX_MTRACK_PAGE_WRITE_PENDING)
        flags |= WAFEX_MTRACK_PAGE_WRITE_PENDING;
    return internal->asid == wire->asid &&
           internal->va_page == wire->va_page &&
           internal->phys_pfn == wire->phys_pfn &&
           internal->mapping_gen == wire->mapping_gen &&
           internal->content_gen == wire->content_gen &&
           flags == wire->flags && internal->reserved == wire->reserved;
}

static int mode0_describe_block_v1(
    void *user_data, uint64_t guest_pc, unsigned source_length,
    WafexExternalMMBlockMetadataV1 *out_metadata) {
    (void)user_data;
    struct abi10_call *call = active_call;
    if (!mode0_mtrack_runtime_ready(call) || !out_metadata ||
        source_length == 0u ||
        (uint64_t)(source_length - 1u) > UINT64_MAX - guest_pc)
        return 0;
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_BRANCH_PAGE_SIZE)
    if (call->pending_branch_page2 != 0ULL) return 0;
#endif

    const struct kwfex_memory_epoch epoch = kwfex_mm_epoch(call->tracker);
    if (epoch.as_id == 0ULL ||
        epoch.code_gen == UINT64_MAX ||
        call->tracker->active_as_id != epoch.as_id)
        return 0;

    const uint64_t first_page = guest_pc & ~ABI10_PAGE_MASK;
    const uint64_t last_page =
        (guest_pc + (uint64_t)source_length - 1ULL) & ~ABI10_PAGE_MASK;
    const uint32_t page_count = first_page == last_page ? 1u : 2u;
    *out_metadata = (WafexExternalMMBlockMetadataV1){0};
    out_metadata->struct_size = sizeof(*out_metadata);
    out_metadata->abi_version = WAFEX_EXTERNALMM_MTRACK_ABI_V1;
    out_metadata->page_count = page_count;
    out_metadata->asid = epoch.as_id;
    out_metadata->mode = call->state->enabled_isa;
    out_metadata->global_code_gen = epoch.coarse_code_gen;

    const uint64_t required = PTE_VALID | PTE_USER | PTE_ACCESSED |
                              PTE_READ | PTE_EXEC;
    const uint64_t synthetic_generation = epoch.code_gen + 1ULL;
    for (uint32_t i = 0u; i < page_count; ++i) {
        const uint64_t va_page = first_page +
                                 (uint64_t)i * ABI10_PAGE_SIZE;
        const uint64_t pte = leaf_pte(call->cpu, va_page);
        if ((pte & required) != required) return 0;
        const uint64_t pfn = pte_pa(pte) >> 12;
        if (pfn == 0ULL || pfn == UINT64_MAX) return 0;

        struct kwfex_mtrack_page_desc_v1 tracked = {0};
        const int described = kwfex_abi10_mtrack_describe(
            call->cpu, epoch.as_id, va_page, &tracked);
        WafexExternalMMPageDescV1 *wire = &out_metadata->pages[i];
        if (described < 0) return 0;
        if (described == 1) {
            if (tracked.asid != epoch.as_id || tracked.va_page != va_page ||
                tracked.phys_pfn != pfn || tracked.reserved != 0u ||
                (tracked.flags & ~(KWFEX_MTRACK_PAGE_CODE_GUARD |
                                   KWFEX_MTRACK_PAGE_WRITE_PENDING)) != 0u ||
                (tracked.flags & KWFEX_MTRACK_PAGE_WRITE_PENDING) != 0u)
                return 0;
            if ((tracked.flags & KWFEX_MTRACK_PAGE_CODE_GUARD) != 0u &&
                !abi10_mtrack_validate_mapping(call->cpu, epoch.as_id,
                                               va_page, pfn))
                return 0;
            wire->asid = tracked.asid;
            wire->va_page = tracked.va_page;
            wire->phys_pfn = tracked.phys_pfn;
            wire->mapping_gen = tracked.mapping_gen;
            wire->content_gen = tracked.content_gen;
            wire->flags = WAFEX_MTRACK_PAGE_TRANSIENT;
            if (tracked.flags & KWFEX_MTRACK_PAGE_CODE_GUARD)
                wire->flags |= WAFEX_MTRACK_PAGE_CODE_GUARD;
            wire->reserved = 0u;
        } else {
            // Read-only executable pages can be checked with the global
            // precise event sequence without consuming the small guarded-PFN
            // table. Any mapping or code-write event changes this generation.
            wire->asid = epoch.as_id;
            wire->va_page = va_page;
            wire->phys_pfn = pfn;
            wire->mapping_gen = synthetic_generation;
            wire->content_gen = synthetic_generation;
            wire->flags = WAFEX_MTRACK_PAGE_TRANSIENT;
            wire->reserved = 0u;
        }
        if ((pte & PTE_WRITE) != 0ULL ||
            kwfex_mm_is_active_write_pfn(call->tracker, pfn) ||
            kwfex_mm_is_mt_pending_write_pfn(call->tracker, pfn))
            out_metadata->effective_writable = 1u;
    }
    return 1;
}

static int mode0_mark_code_pages_and_check_gen_v1(
    void *user_data, uint64_t asid,
    const WafexExternalMMPageDescV1 *pages, uint32_t page_count) {
    (void)user_data;
    struct abi10_call *call = active_call;
    if (!mode0_mtrack_runtime_ready(call) || !pages || page_count == 0u ||
        page_count > WAFEX_MTRACK_MAX_PAGES ||
        asid != call->tracker->active_as_id)
        return 0;

    const struct kwfex_memory_epoch epoch = kwfex_mm_epoch(call->tracker);
    if (epoch.as_id != asid || epoch.code_gen == UINT64_MAX) return 0;
    const uint64_t required = PTE_VALID | PTE_USER | PTE_ACCESSED |
                              PTE_READ | PTE_EXEC;
    for (uint32_t i = 0u; i < page_count; ++i) {
        const WafexExternalMMPageDescV1 *expected = &pages[i];
        if (expected->asid != asid || expected->phys_pfn == 0ULL ||
            expected->phys_pfn == UINT64_MAX || expected->reserved != 0u ||
            (expected->va_page & ABI10_PAGE_MASK) != 0ULL ||
            (expected->flags & ~(WAFEX_MTRACK_PAGE_CODE_GUARD |
                                 WAFEX_MTRACK_PAGE_WRITE_PENDING)) != 0u ||
            (expected->flags & WAFEX_MTRACK_PAGE_WRITE_PENDING) != 0u)
            return 0;
        if (i != 0u && expected->va_page !=
                pages[0].va_page + (uint64_t)i * ABI10_PAGE_SIZE)
            return 0;

        const uint64_t pte = leaf_pte(call->cpu, expected->va_page);
        if ((pte & required) != required ||
            (pte_pa(pte) >> 12) != expected->phys_pfn ||
            kwfex_mm_is_active_write_pfn(call->tracker, expected->phys_pfn) ||
            kwfex_mm_is_mt_pending_write_pfn(call->tracker, expected->phys_pfn))
            return 0;

        struct kwfex_mtrack_page_desc_v1 current = {0};
        const int described = kwfex_abi10_mtrack_describe(
            call->cpu, asid, expected->va_page, &current);
        if (described < 0) return 0;
        if ((expected->flags & WAFEX_MTRACK_PAGE_CODE_GUARD) != 0u) {
            if ((pte & PTE_WRITE) == 0ULL || described != 1 ||
                !mode0_mtrack_desc_equal(&current, expected) ||
                !abi10_mtrack_validate_mapping(call->cpu, asid,
                                               expected->va_page,
                                               expected->phys_pfn))
                return 0;
        } else if (described == 1) {
            if ((pte & PTE_WRITE) != 0ULL ||
                !mode0_mtrack_desc_equal(&current, expected))
                return 0;
        } else if (described != 0 || (pte & PTE_WRITE) != 0ULL ||
                   expected->mapping_gen != epoch.code_gen + 1ULL ||
                   expected->content_gen != epoch.code_gen + 1ULL) {
            return 0;
        }
    }
    return 1;
}

static int mode0_lookup_block_with_snapshot(
    void *opaque, uint64_t guest_pc, const unsigned char *snapshot,
    unsigned snapshot_length, unsigned limit, uint64_t *out_handle,
    uint64_t *out_table_slot, WafexSnapshotBlock *out_fn,
    unsigned *out_count, unsigned *out_writable) {
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    struct abi10_cpu_state *state = active_call ? active_call->state : 0;
    uint64_t perm_rejects_before = 0;
    if (state) {
        state->diag_rebind_lookup_active = 1u;
        state->diag_rebind_describe_reason = KWFEX_CACHE_REBIND_REJECT_OTHER;
    }
#ifdef KWFEX_EXT_CACHE_HAS_C1W88_TELEMETRY
    perm_rejects_before = wafex_cache.stats.rebind_perm_or_mode_rejects;
#endif
#endif
    int result = WafexExternalCodeCacheAdapterLookupBlockWithSnapshotHook(
        opaque, guest_pc, snapshot, snapshot_length, limit, out_handle,
        out_table_slot, out_fn, out_count, out_writable);
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    if (state) {
        state->diag_rebind_lookup_active = 0u;
        if (result == 0) {
            uint32_t pfn_present =
                state->diag_rebind_describe_reason !=
                KWFEX_CACHE_REBIND_REJECT_PFN_UNAVAILABLE;
            uint32_t write_or_perm =
                state->diag_rebind_describe_reason ==
                KWFEX_CACHE_REBIND_REJECT_WRITE_OR_PERM;
#ifdef KWFEX_EXT_CACHE_HAS_C1W88_TELEMETRY
            if (wafex_cache.stats.rebind_perm_or_mode_rejects >
                perm_rejects_before)
                write_or_perm = 1u;
#endif
            uint32_t reason = kwfex_mm_classify_rebind_reject(
                0u, pfn_present, write_or_perm);
            ++rebind_reject_diag[reason];
        }
    }
#endif
    return result;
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
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    // Wafex flushes on a changed coarse generation before applying events
    // from this poll. Count the delivered subset separately for reconciliation.
    int changed = state->diag_last_coarse != epoch.coarse_code_gen;
    state->diag_last_coarse = epoch.coarse_code_gen;
    ++hard_poll_diag[1];
    if (changed) ++hard_poll_diag[2];
    if (overflowed) ++hard_poll_diag[3];
    for (uint32_t i = 0; i < total; ++i) {
        if (out_events[i].kind == KWFEX_INV_FLUSH_ALL ||
            out_events[i].kind == KWFEX_INV_OVERFLOW ||
            (out_events[i].kind == KWFEX_INV_KERNEL_WRITE &&
             out_events[i].phys_pfn == 0u)) {
            ++hard_poll_diag[4];
            ++hard_poll_diag[changed ? 5 : 6];
        }
    }
#endif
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
    if (mtrack_watch_pc != 0ULL && guest_pc == mtrack_watch_pc)
        ++mtrack_pc_install_callbacks;
    adapter_install_block_result = WafexExternalCodeCacheAdapterInstallBlock(
        opaque, guest_pc, bytes, length, limit, writable, out_handle,
        out_table_slot, out_function, out_count, out_persistent);
    if (mtrack_watch_pc != 0ULL && guest_pc == mtrack_watch_pc &&
        adapter_install_block_result > 0)
        ++mtrack_pc_install_deliveries;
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
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    uint32_t had_epoch = wafex_cache.have_epoch;
    uint64_t old_code_gen = wafex_cache.last_code_gen;
    uint64_t old_flush_all_evictions = wafex_cache.stats.flush_all_evictions;
#endif
    int status = WafexExternalCodeCacheAdapterSyncInvalidation(
        opaque, out_epoch, out_flags);
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    // Wafex's sync path flushes every retained cache entry before applying
    // events when the coarse generation changed. Count those evicted entries
    // separately from snapshot lookup misses; the adapter cannot see a
    // per-entry rebind attempt after this conservative global invalidation.
    if (had_epoch && wafex_cache.have_epoch &&
        wafex_cache.last_code_gen != old_code_gen &&
        wafex_cache.stats.flush_all_evictions >= old_flush_all_evictions) {
        uint64_t evicted_entries =
            wafex_cache.stats.flush_all_evictions - old_flush_all_evictions;
        uint32_t reason = kwfex_mm_classify_rebind_reject(1u, 1u, 0u);
        rebind_reject_diag[reason] += evicted_entries;
        if (active_call)
            kwfex_mm_note_coarse_evictions(active_call->tracker, old_code_gen,
                                           wafex_cache.last_code_gen,
                                           evicted_entries);
    }
    // Provenance emitted before this poll is now either attributed to this
    // coarse-generation flush or known to have produced no global eviction.
    kwfex_kwrite_provenance.reserved = kwfex_kwrite_provenance.count;
#endif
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
    if (page1_bytes && page1_length) {
        call->rejected_length = page1_length < sizeof(call->rejected)
            ? page1_length : sizeof(call->rejected);
        __builtin_memcpy(call->rejected, page1_bytes, call->rejected_length);
    } else {
        call->rejected_length = 0u;
    }
    unsigned bounded_limit = (call->force_one_instruction ||
                              mtrack_executor_enabled_verified) ? 1u : limit;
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
    // C1's v1 block metadata is intentionally contiguous. Keep an explicit
    // non-contiguous branch-page compile transient until that wire contract
    // grows an exact second-page descriptor form.
    if (mtrack_cache_v1_enabled && page2_base != 0ULL)
        writable_hint = 1u;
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
        WafexCirSidecarInit(&cir_sidecar, &cir_auth, 0u, 32u);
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
    if (bytes && length) {
        call->rejected_length = length < sizeof(call->rejected) ? length : sizeof(call->rejected);
        __builtin_memcpy(call->rejected, bytes, call->rejected_length);
    } else {
        call->rejected_length = 0u;
    }
    unsigned instruction_count = 0;
    unsigned compile_limit = (call->force_one_instruction ||
                              mtrack_executor_enabled_verified) ? 1u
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
    if (stop == WafexFetchFault || stop == WafexDataFault ||
        stop == WafexException) {
        mtrack_last_fault_event = event;
        mtrack_last_fault_stop = (uint64_t)stop;
        mtrack_last_fault_pc = run.pc;
        mtrack_last_fault_address = run.fault_address;
        mtrack_last_fault_access = (uint64_t)run.fault_access;
        mtrack_last_fault_present = run.fault_present;
        mtrack_last_exception_vector = run.exception.vector;
        mtrack_last_exception_signal = run.exception.signal;
        mtrack_last_exception_code = run.exception.code;
    }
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

void kw_x64_code_pre_write(struct kw_cpu *cpu, uint64_t host, uint64_t len) {
    struct abi10_cpu_state *state = state_for(cpu, 0);
    if (state && state->tracker && state->tracker->mtrack_enabled)
        (void)kwfex_abi10_kernel_write_begin(cpu, host, len);
}

void kw_x64_code_mapping_changed(struct kw_cpu *cpu, uint64_t host,
                                 uint64_t len) {
    struct abi10_cpu_state *state = state_for(cpu, 0);
    if (state && state->tracker && state->tracker->mtrack_enabled)
        kwfex_abi10_mtrack_mapping_changed(cpu, host, len);
}

void kw_x64_kwshm_export_change(struct kw_cpu *cpu, int delta) {
    initialize_backend();
    if (state_for(cpu, 1))
        kwfex_abi10_mtrack_kwshm_export_change(cpu, delta);
}

void kw_x64_tty_ioctl_no_user_write(struct kw_cpu *cpu, uint64_t request) {
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
    initialize_backend();
    if (state_for(cpu, 0))
        kwfex_abi10_tty_ioctl_no_user_write(cpu, request);
#else
    (void)cpu;
    (void)request;
#endif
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
#endif
