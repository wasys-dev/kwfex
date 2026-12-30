// SPDX-License-Identifier: MIT
#include "abi10_cpu_backend.h"

#include "abi10_mm_glue.h"
#include "mm_invalidation.h"
#include "slot_manager.h"

#include <ExternalCodeCacheFreestanding.h>
#include <SnapshotDispatch.h>
#if defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR
#include <WafexCirSidecar.h>
#ifndef KWFEX_CIR_HAS_PREVAL
#define KWFEX_CIR_HAS_PREVAL 0
#endif
#endif
#include <stddef.h>
#include <stdint.h>

#include <ExternalCodeCacheAdapter.h>

#ifndef KWFEX_H3_FIXED_ENTRIES
#define KWFEX_H3_FIXED_ENTRIES 0
#endif
#ifndef KWFEX_H3_LIMIT_PROBE
#define KWFEX_H3_LIMIT_PROBE 0
#endif
#if KWFEX_H3_LIMIT_PROBE && !KWFEX_H3_FIXED_ENTRIES
#error KWFEX_H3_LIMIT_PROBE requires fixed entries
#endif
#if KWFEX_H3_FIXED_ENTRIES && \
    (!defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) || \
     !defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH))
#error KWFEX_H3_FIXED_ENTRIES requires consumed-source hooks
#endif

#ifndef WAFEX_EXT_CACHE_FRAME_PFN
#define WAFEX_EXT_CACHE_FRAME_PFN 0u
#endif

#if WAFEX_EXT_CACHE_FRAME_PFN && \
    defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
#define KWFEX_FRAME_CERT_ENABLED 1
#else
#define KWFEX_FRAME_CERT_ENABLED 0
#endif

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

#if KWFEX_H3_FIXED_ENTRIES
#include <FixedRegionEntryIndex.h>
static struct WafexResidentRegions resident_regions;
#if KWFEX_H3_LIMIT_PROBE
// CI evidence only. A handle contains a 1-based slot and its generation.
static uint64_t limit_probe_counts[11];
static uint64_t limit_probe_latest[65536];
static void limit_probe_install(uint64_t handle) {
    const uint32_t slot = (uint32_t)handle;
    if (slot && slot <= 65536u) limit_probe_latest[slot - 1u] = handle;
}
static int limit_probe_stale(uint64_t pc, uint64_t as_id, uint64_t mode, unsigned limit) {
    struct WafexFixedRegionEntryHint hint;
    if (!WafexFixedRegionEntryIndexLookup(&resident_regions.index, pc, as_id, mode, limit, &hint))
        return 0;
    const uint32_t slot = (uint32_t)hint.handle;
    if (!slot || slot > 65536u) return 0;
    const uint64_t latest = limit_probe_latest[slot - 1u];
    if (!latest || latest == hint.handle ||
        kwfex_slot_resolve(latest, 0) != SLOT_OK ||
        kwfex_slot_resolve(hint.handle, 0) != SLOT_INVALID) return 0;
    ++limit_probe_counts[8]; // a different generation is live in this slot
    return 1;
}
#endif
struct kwfex_fixed_grant {
    const unsigned char *page;
    uint64_t pc, pfn;
    struct kwfex_memory_epoch epoch;
    unsigned valid;
};
// Supplied by the fixed-region cache policy. Copy offsets before returning.
static void kwfex_record_fixed_region(uint64_t root_pc, unsigned decoded,
    unsigned consumed, const uint32_t *offsets, unsigned count,
    uint64_t handle, uint64_t slot, unsigned compile_limit);
#endif

struct abi10_call {
    struct kw_cpu *cpu;
    struct abi10_cpu_state *state;
    struct kwfex_mm_tracker *tracker;
    uint64_t handle;
    uint64_t *remaining_budget;
    unsigned force_one_instruction;
    unsigned retry_after_flush;
#if KWFEX_H3_FIXED_ENTRIES
    struct kwfex_fixed_grant fixed_grant;
#endif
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
// Single-vCPU attribution trial only. The ring is observational: never infer
// permission, page identity, or safe reuse from a prior syscall or event.
static struct {
    uint64_t produced;
    uint64_t samples[64][9];
} retire_trace;
static uint64_t retire_events;
static uint64_t retire_coarse;
static uint64_t retire_evicted;
static uint64_t retire_as;
__attribute__((export_name("kwfex_abi10_retire_trace")))
uintptr_t kwfex_abi10_retire_trace(void) {
    return (uintptr_t)&retire_trace;
}
// Cumulative producer counters, independent of the retire trace ring.
__attribute__((export_name("kwfex_abi10_kwrite_origin")))
uint64_t kwfex_abi10_kwrite_origin(uint32_t index) {
    return kwfex_mm_kwrite_origin_count(index);
}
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
#if KWFEX_FRAME_CERT_ENABLED || (defined(WAFEX_EXT_CACHE_RECHECK_BATCH_V1) && defined(WAFEX_EXPERIMENTAL_CIR_SIDECAR) && WAFEX_EXPERIMENTAL_CIR_SIDECAR)
static uint32_t frame_requested;
#endif

// The private scratch is leased to one synchronous dispatch call at a time.
// A nested call cannot replace an outer call's compiler input or output.
#if KWFEX_FRAME_CERT_ENABLED
#define KWFEX_FRAME_SOURCE_BIT 0x40000000u
#define KWFEX_FRAME_LENGTH_MASK 0xffffu
struct kwfex_frame_pending {
    struct abi10_call *owner;
    const unsigned char *input;
    const unsigned char *output;
    uint64_t pc, mode, pfn, page_gen;
    struct kwfex_memory_epoch epoch;
    unsigned length, consumed, output_length, decoded;
    unsigned requested, recorded, armed;
    uint64_t installed_handle, installed_slot;
    unsigned char source[WAFEX_EXT_CACHE_FRAME_SOURCE_MAX];
    unsigned char wasm[WAFEX_SNAPSHOT_DISPATCH_WASM_BUFFER_SIZE];
};
static struct kwfex_frame_pending frame_pending;
#endif
// wafex.ap is a distinct ABI: its generated base uses the original root's
// page offset. The compiler emits one canonical final custom section.
static int wasm_aligned_root(const void *module, unsigned length, uint64_t *root) {
    static const unsigned char tag[] = {0, 17, 8, 'w','a','f','e','x','.','a','p'};
    const unsigned char *bytes = module;
    if (!bytes || length < sizeof(tag) + 8u) return 0;
    const unsigned char *tail = bytes + length - sizeof(tag) - 8u;
    for (unsigned i = 0; i < sizeof(tag); ++i)
        if (tail[i] != tag[i]) return 0;
    if (root) {
        uint64_t pc = 0;
        for (unsigned i = 0; i < 8u; ++i) pc |= (uint64_t)tail[sizeof(tag) + i] << (8u * i);
        *root = pc;
    }
    return 1;
}
static int aligned_root_matches(uint64_t origin, uint64_t current) {
    return origin && origin < (1ull << 47) && current && current < (1ull << 47) &&
           (origin & ABI10_PAGE_MASK) == (current & ABI10_PAGE_MASK);
}
#if KWFEX_H3_FIXED_ENTRIES
#define KWFEX_FIXED_MAX_OFFSETS 256u
// Private single-vCPU staging. No guest data, page table or tracker accesses
// in the compile callback; copy output bytes only after jit_busy is cleared.
static struct {
    struct abi10_call *owner;
    struct kwfex_memory_epoch epoch;
    uint64_t pc, pfn, handle, slot;
    const unsigned char *output;
    struct WafexExtCachePrepared prepared;
    unsigned char input[WAFEX_SNAPSHOT_DISPATCH_MAX_GUEST_BYTES];
    unsigned source_length, capacity, limit, decoded, consumed;
    unsigned count, open, invalid, ready, armed, output_length;
    uint32_t offsets[KWFEX_FIXED_MAX_OFFSETS];
    unsigned char wasm[WAFEX_SNAPSHOT_DISPATCH_WASM_BUFFER_SIZE];
    uint64_t offered;
    unsigned warm_trace_active, warm_trace_mixed, warm_trace_level, warm_trace_mask;
} fixed_pending;
// A receipt is replaced exactly once per successful RememberResident.
// Shadow its four candidate offsets, not its ownership or lifetime. A lookup
// can observe this word only after full proof, live byte and grant checks.
static uint64_t warm_offsets[WAFEX_FIXED_RECEIPTS];
static uint64_t warm_queries, warm_offered, warm_intersections, warm_hits, warm_regions;
// Per compile attempt, count the byte-authenticated offers that survive each
// subsequent gate. A changed repeated query is reported separately as ambiguous.
static uint64_t warm_funnel[8];

static unsigned warm_trace_size(unsigned mask) {
    unsigned n = 0u;
    for (; mask; mask >>= 1) n += mask & 1u;
    return n;
}
static void warm_trace_offer(uint64_t offered, unsigned n) {
    if (!fixed_pending.warm_trace_active) {
        fixed_pending.warm_trace_active = 1u;
        fixed_pending.warm_trace_mask = (1u << n) - 1u; // at most four
        warm_funnel[0] += n; // full source bytes already compared by WarmTargets
    } else if (!fixed_pending.warm_trace_mixed && offered != fixed_pending.offered) {
        fixed_pending.warm_trace_mixed = 1u;
        warm_funnel[6] += warm_trace_size(fixed_pending.warm_trace_mask);
        ++warm_funnel[7];
    }
}
static void warm_trace_step(unsigned level) {
    if (!fixed_pending.warm_trace_active || fixed_pending.warm_trace_mixed ||
        level != fixed_pending.warm_trace_level + 1u) return;
    fixed_pending.warm_trace_level = level;
    warm_funnel[level] += warm_trace_size(fixed_pending.warm_trace_mask);
}
// Count only offered PCs which also occur in the validated compiler entry list.
static void warm_trace_compiled(void) {
    if (!fixed_pending.warm_trace_active || fixed_pending.warm_trace_mixed) return;
    unsigned mask = 0u;
    uint64_t offers = fixed_pending.offered;
    for (unsigned bit = 0u; offers && bit < 4u; ++bit, offers >>= 16) {
        const unsigned off = (uint16_t)offers;
        for (unsigned i = 1u; i < fixed_pending.count && fixed_pending.offsets[i] <= off; ++i) {
            if (fixed_pending.offsets[i] == off) {
                mask |= 1u << bit;
                break;
            }
        }
    }
    fixed_pending.warm_trace_mask = mask;
    warm_trace_step(1u);
}

static int fixed_epoch_equal(struct kwfex_memory_epoch a, struct kwfex_memory_epoch b) {
    return a.as_id == b.as_id && a.as_gen == b.as_gen && a.pgd == b.pgd &&
           a.code_gen == b.code_gen && a.coarse_code_gen == b.coarse_code_gen;
}
static int fixed_busy(const struct kw_cpu *cpu) {
#if defined(__wasm_atomics__)
    return __atomic_load_n(&cpu->jit_busy, __ATOMIC_SEQ_CST) ||
           __atomic_load_n(&cpu->flush_all, __ATOMIC_SEQ_CST);
#else
    return cpu->jit_busy || cpu->flush_all;
#endif
}
static void fixed_discard(struct abi10_call *call) {
    if (fixed_pending.owner != call) return;
    fixed_pending.owner = 0;
    fixed_pending.output = 0;
    fixed_pending.open = fixed_pending.ready = fixed_pending.armed = 0u;
    fixed_pending.count = 0u;
    fixed_pending.handle = fixed_pending.slot = 0u;
}
static int fixed_bytes_equal(const void *a, const void *b, unsigned length) {
    const unsigned char *x = a, *y = b;
    if (!x || !y) return 0;
    for (unsigned i = 0; i < length; ++i)
        if (x[i] != y[i]) return 0;
    return 1;
}
static int fixed_begin(struct abi10_call *call, uint64_t pc, unsigned length,
                       unsigned char *output, unsigned capacity, unsigned limit) {
    const int valid = call->fixed_grant.valid;
    call->fixed_grant.valid = 0u;
    // Multiple fixed entries require at least two source bytes/instructions
    // and a Wasm header. A flush retry cannot publish this receipt.
    if (!valid || fixed_pending.owner || call->force_one_instruction ||
        call->retry_after_flush || limit <= 1u || capacity < 8u ||
        !pc || pc >= (1ull << 47) || pc != call->fixed_grant.pc ||
        length < 2u || length > WAFEX_SNAPSHOT_DISPATCH_MAX_GUEST_BYTES ||
        length > ABI10_PAGE_SIZE - (pc & ABI10_PAGE_MASK) ||
        !output || fixed_busy(call->cpu) ||
        !fixed_epoch_equal(call->fixed_grant.epoch, kwfex_mm_epoch(call->tracker)))
        return 0;
    fixed_pending.owner = call;
    fixed_pending.epoch = call->fixed_grant.epoch;
    fixed_pending.pc = pc;
    fixed_pending.pfn = call->fixed_grant.pfn;
    fixed_pending.output = output;
    fixed_pending.source_length = length;
    fixed_pending.capacity = capacity;
    fixed_pending.limit = limit;
    fixed_pending.decoded = fixed_pending.consumed = 0u;
    fixed_pending.offered = 0u;
    fixed_pending.warm_trace_active = fixed_pending.warm_trace_mixed = 0u;
    fixed_pending.warm_trace_level = fixed_pending.warm_trace_mask = 0u;
    fixed_pending.count = 1u;
    fixed_pending.offsets[0] = 0u;
    fixed_pending.open = fixed_pending.invalid = fixed_pending.ready = fixed_pending.armed = 0u;
    fixed_pending.output_length = 0u;
    fixed_pending.handle = fixed_pending.slot = 0u;
    return 1;
}
// The host may submit only numbers during the synchronous compile import.
__attribute__((export_name("kwfex_abi10_stage_fixed_entry")))
uint32_t kwfex_abi10_stage_fixed_entry(uint64_t root_pc, unsigned decoded,
                                       unsigned consumed, unsigned offset) {
    if (!fixed_pending.open || !active_call || fixed_pending.owner != active_call)
        return 0u;
    if (fixed_pending.invalid || root_pc != fixed_pending.pc || decoded <= 1u ||
        decoded > fixed_pending.limit || !consumed || consumed > fixed_pending.source_length ||
        !offset || offset >= consumed || fixed_pending.count >= KWFEX_FIXED_MAX_OFFSETS ||
        fixed_pending.count >= decoded ||
        offset <= fixed_pending.offsets[fixed_pending.count - 1u] ||
        (fixed_pending.count > 1u && (decoded != fixed_pending.decoded ||
                                    consumed != fixed_pending.consumed))) {
        fixed_pending.invalid = 1u;
        return 0u;
    }
    fixed_pending.decoded = decoded;
    fixed_pending.consumed = consumed;
    fixed_pending.offsets[fixed_pending.count++] = offset;
    return 1u;
}
// Private synchronous staging for a complete member list. Use a separate
// scratch buffer so a rejected request cannot rewrite validated offsets.
static uint32_t fixed_offsets_scratch[KWFEX_FIXED_MAX_OFFSETS - 1u];
__attribute__((export_name("kwfex_abi10_fixed_offsets_ptr")))
uintptr_t kwfex_abi10_fixed_offsets_ptr(void) {
    if (!fixed_pending.open || !active_call || fixed_pending.owner != active_call ||
        fixed_pending.invalid || fixed_pending.count != 1u) return 0;
    return (uintptr_t)fixed_offsets_scratch;
}
__attribute__((export_name("kwfex_abi10_stage_fixed_entries")))
uint32_t kwfex_abi10_stage_fixed_entries(uint64_t pc, unsigned decoded,
                                         unsigned consumed, unsigned count) {
    if (!kwfex_abi10_fixed_offsets_ptr()) return 0u;
    if (!count || count >= KWFEX_FIXED_MAX_OFFSETS || count >= decoded) {
        fixed_pending.invalid = 1u;
        return 0u;
    }
    for (unsigned i = 0; i < count; ++i) {
        if (!kwfex_abi10_stage_fixed_entry(pc, decoded, consumed,
                                           fixed_offsets_scratch[i]))
            return 0u; // invalid list is discarded in fixed_finish
    }
    return count;
}
// Called only after compile_window_close and the consumed-byte drain.
static void fixed_finish(struct abi10_call *call, int result, unsigned decoded,
                         uint32_t consumed) {
    if (fixed_pending.owner != call) return;
    const unsigned char *wasm = fixed_pending.output;
    if (fixed_pending.invalid || fixed_pending.count <= 1u ||
        decoded != fixed_pending.decoded || decoded > fixed_pending.limit ||
        consumed != fixed_pending.consumed || result < 8 ||
        (unsigned)result > fixed_pending.capacity ||
        (unsigned)result > sizeof(fixed_pending.wasm) || !wasm ||
        wasm[0] != 0u || wasm[1] != 0x61u || wasm[2] != 0x73u || wasm[3] != 0x6du ||
        !fixed_epoch_equal(fixed_pending.epoch, kwfex_mm_epoch(call->tracker))) {
        fixed_discard(call);
        return;
    }
    uint64_t origin = 0;
    if (wasm_aligned_root(wasm, (unsigned)result, &origin) &&
        !aligned_root_matches(origin, fixed_pending.pc)) {
        fixed_discard(call);
        return;
    }
    fixed_pending.output_length = (unsigned)result;
    __builtin_memcpy(fixed_pending.wasm, wasm, (unsigned)result);
    fixed_pending.ready = 1u;
    warm_trace_compiled();
}
#endif
// ABI: indices 0..2 retain marked, rebound, rejected. Later indices are
// cumulative diagnostics for the opt-in frame proof. Read as uint64_t[].
enum kwfex_frame_count_index {
    FRAME_MARKED = 0, FRAME_REBOUND, FRAME_REJECTED,
    FRAME_FLAG, FRAME_CLAIMED, FRAME_COMPILE_OK,
    FRAME_RECORD_ENTER, FRAME_RECORD_OK, FRAME_INSTALL_ENTER, FRAME_ARMED,
    FRAME_SLOT_ENTER, FRAME_SLOT_VERIFIED, FRAME_SLOT_PUBLISHED,
    FRAME_ADAPTER_RETURN, FRAME_PERSISTENT, FRAME_RECEIPT_MATCH,
    FRAME_CERT_ATTEMPT, FRAME_CERT_OK,
    FRAME_NO_CLAIM, FRAME_BAD_COMPILE_COUNT, FRAME_BAD_COMPILE_OUTPUT,
    FRAME_BAD_COMPILE_EPOCH, FRAME_BAD_RECORD_RESULT, FRAME_BAD_ADAPTER,
    FRAME_BAD_SOURCE_ID, FRAME_BAD_SOURCE_LENGTH, FRAME_BAD_SOURCE_BYTES,
    FRAME_BAD_PENDING, FRAME_BAD_EPOCH, FRAME_BAD_DESCRIPTOR, FRAME_BAD_MODE,
    FRAME_BAD_PAGE, FRAME_BAD_PAGE_GENERATION, FRAME_BAD_COUNT, FRAME_BAD_HASH,
    FRAME_NOT_RECORDED, FRAME_WRITABLE, FRAME_BAD_INSTALL_OUTPUT, FRAME_BAD_SLOT_BYTES,
    FRAME_SLOT_FAILED, FRAME_ADAPTER_FAILED, FRAME_TRANSIENT,
    FRAME_NO_SLOT_RECEIPT, FRAME_RECEIPT_MISMATCH, FRAME_RETRY_FLUSH,
    FRAME_CERT_FAILED, FRAME_DISCARDED, FRAME_COUNT
};
static uint64_t frame_counts[FRAME_COUNT];

__attribute__((export_name("kwfex_abi10_frame_counts")))
uintptr_t kwfex_abi10_frame_counts(void) {
#if KWFEX_FRAME_CERT_ENABLED
    frame_counts[1] = wafex_cache.frame_rebind_hits;
#endif
    return (uintptr_t)frame_counts;
}
#ifdef WAFEX_EXT_CACHE_RECHECK_BATCH_V1
static uint32_t recheck_requested;
#endif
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
#if KWFEX_H3_FIXED_ENTRIES
#include <WarmRegionTargets.h>
// The only inputs in this window are private CIR records and the copy made
// before entering it. All permissions and live bytes are rechecked on install.
__attribute__((export_name("kwfex_abi10_warm_targets")))
uint64_t kwfex_abi10_warm_targets(uint64_t pc) {
    if (!fixed_pending.open || !active_call || fixed_pending.owner != active_call ||
        fixed_pending.invalid || fixed_pending.pc != pc || fixed_pending.limit <= 1u ||
        !cir_sidecar.compile_window_open || !cir_sidecar.jit_busy) return 0;
    uint32_t offsets[4];
    const unsigned n = WafexCirWarmTargets(&cir_sidecar, fixed_pending.epoch.as_id,
        fixed_pending.pfn, pc, fixed_pending.input, fixed_pending.source_length, offsets, 4);
    uint64_t result = 0;
    for (unsigned i = 0; i < n; ++i) result |= (uint64_t)offsets[i] << (16u * i);
    warm_trace_offer(result, n);
    fixed_pending.offered = result;
    ++warm_queries;
    warm_offered += n;
    return result;
}
#endif
static uint64_t cir_direct_link_epoch = 1ULL;
// A failed authorization or a side exit may immediately redispatch at the
// same PC. Let a JIT block handle that retry even if no CIR entry survived.
static uint64_t cir_previous_pc;
static unsigned cir_previous_staged;
static uint64_t cir_sidecar_diag[32];
static uint64_t cir_range_diag[6];
static uint64_t cir_range_start;
static uint64_t cir_range_end;
static uint64_t cir_rebind_diag[2];
static uint32_t cir_rebind_requested;
static struct kw_cpu *cir_rebind_cpu;
static uint64_t cir_ghost_diag[7];
static uint32_t cir_ghost_requested;
static uint64_t cir_churn_diag[3];
static uint32_t cir_anti_churn_requested;
static uint64_t cir_chain_diag[4];
static uint32_t cir_chain_requested;
#if KWFEX_CIR_HAS_PREVAL
static uint64_t cir_preval_diag[2];
static uint32_t cir_preval_requested;
#endif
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

// H3 W528/W533: safe authorized cold writes reusing the exact Linux PTE + ExternalMM
// exec-PFN / Order-B tracker rules. RO, COW, unmapped, dirty-clear, and any
// executable/SMC/aliased PFN fail closed with zero side effects so SnapshotDispatch
// retries in JIT Wasm with exact RIP/flags and full MM invalidation.
static int cir_check_writable_range(struct abi10_call *call, uint64_t va, uint8_t width) {
    if (!call || cir_sidecar.jit_busy || cir_sidecar.compile_window_open ||
        (width != 1 && width != 2 && width != 4 && width != 8))
        return -1;
    if (va > UINT64_MAX - (uint64_t)(width - 1u))
        return -1;
    struct kw_cpu *cpu = call->cpu;
    uint64_t cur = va;
    uint64_t rem = width;
    const unsigned req = PTE_VALID | PTE_USER | PTE_READ | PTE_WRITE | PTE_ACCESSED | PTE_DIRTY;
    while (rem > 0ULL) {
        uint64_t pte = leaf_pte(cpu, cur);
        if ((pte & req) != req)
            return -1;
        uint64_t pa = pte_pa(pte);
        if (cpu->phys_base > UINT64_MAX - pa)
            return -1;
        if (kwfex_mm_is_exec_pfn(call->tracker, pa >> 12))
            return -1;
        uint64_t off = cur & ABI10_PAGE_MASK;
        uint64_t chunk = (ABI10_PAGE_SIZE - off < rem) ? (ABI10_PAGE_SIZE - off) : rem;
        cur += chunk;
        rem -= chunk;
    }
    return 0;
}

static int cir_probe_write_user(void *opaque, uint64_t va, uint8_t width) {
    (void)opaque;
    return cir_check_writable_range(active_call, va, width);
}

static int cir_write_user(void *opaque, uint64_t va, uint8_t width, uint64_t val) {
    (void)opaque;
    struct abi10_call *call = active_call;
    if (cir_check_writable_range(call, va, width) != 0)
        return -1;
    struct kw_cpu *cpu = call->cpu;
    uint64_t cur = va;
    uint64_t rem = width;
    unsigned shift = 0u;
    while (rem > 0ULL) {
        uint64_t pte = leaf_pte(cpu, cur);
        uint64_t off = cur & ABI10_PAGE_MASK;
        uint64_t chunk = (ABI10_PAGE_SIZE - off < rem) ? (ABI10_PAGE_SIZE - off) : rem;
        uint64_t pa = pte_pa(pte);
        uint64_t pfn = pa >> 12;
        uint64_t va_page = cur & ~ABI10_PAGE_MASK;
        volatile uint8_t *dst = (volatile uint8_t *)(uintptr_t)(cpu->phys_base + pa + off);
        for (uint64_t i = 0; i < chunk; ++i)
            dst[i] = (uint8_t)(val >> (shift + (unsigned)(i * 8u)));
        if (kwfex_mm_record_write(call->tracker, va_page, pfn)) {
            if (!kwfex_mm_consume_data_cache_flush(call->tracker))
                kwfex_mm_on_data_cache_flush(call->tracker);
            if (call->state->frame)
                WafexFlushExternalMemoryCache(call->state->frame);
            else
                WafexFlushExternalMemoryTlb();
        }
        cur += chunk;
        rem -= chunk;
        shift += (unsigned)(chunk * 8u);
    }
    return 0;
}
#endif

static struct WafexPage resolve_page(void *opaque, uint64_t va,
                                     enum WafexAccess access, uint64_t rip,
                                     unsigned completed) {
    (void)rip;
    (void)completed;
    struct abi10_call *call = opaque;
#if KWFEX_H3_FIXED_ENTRIES
    call->fixed_grant.valid = 0u;
#endif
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
#if KWFEX_H3_FIXED_ENTRIES
    // Only an actual first-page Execute grant can seed a candidate.
    if (access == WafexExecute && va == rip && rip && rip < (1ull << 47) &&
        page.base && !page.writable && !flush && pfn && call->tracker && !fixed_busy(cpu)) {
        call->fixed_grant.page = page.base;
        call->fixed_grant.pc = rip;
        call->fixed_grant.pfn = pfn;
        call->fixed_grant.epoch = kwfex_mm_epoch(call->tracker);
        call->fixed_grant.valid = call->fixed_grant.epoch.as_id != 0u;
    }
#endif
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

#if KWFEX_FRAME_CERT_ENABLED
static int frame_epoch_equal(struct kwfex_memory_epoch a,
                             struct kwfex_memory_epoch b) {
    return a.as_id == b.as_id && a.as_gen == b.as_gen && a.pgd == b.pgd &&
           a.code_gen == b.code_gen && a.coarse_code_gen == b.coarse_code_gen;
}

static int frame_equal(const unsigned char *a, const unsigned char *b,
                       unsigned length) {
    if (!a || !b) return 0;
    for (unsigned i = 0; i < length; ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}

// Invalidate the lease at every retry, abandoned compile and dispatch exit.
static void frame_discard(struct abi10_call *call) {
    if (frame_pending.owner != call) return;
    if (frame_pending.requested) {
        ++frame_counts[FRAME_REJECTED];
        ++frame_counts[FRAME_DISCARDED];
    }
    frame_pending.owner = 0;
    frame_pending.requested = 0;
    frame_pending.recorded = 0;
    frame_pending.armed = 0;
    frame_pending.installed_handle = 0;
    frame_pending.installed_slot = 0;
}

static void frame_fail(struct abi10_call *call, enum kwfex_frame_count_index reason) {
    ++frame_counts[reason];
    frame_discard(call);
}

static int frame_claim(struct abi10_call *call, uint64_t pc,
                       const unsigned char *bytes, unsigned length,
                       unsigned wasm_capacity) {
    if (frame_pending.owner || !call || !call->tracker || !bytes || !length ||
        call->force_one_instruction || !pc || pc >= (1ull << 47) ||
        length > WAFEX_EXT_CACHE_FRAME_SOURCE_MAX ||
        (pc & ABI10_PAGE_MASK) + length > ABI10_PAGE_SIZE ||
        wasm_capacity > sizeof(frame_pending.wasm)) return 0;
    frame_pending.owner = call;
    frame_pending.input = bytes;
    frame_pending.output = 0;
    frame_pending.pc = pc;
    frame_pending.length = length;
    frame_pending.consumed = 0;
    frame_pending.output_length = 0;
    frame_pending.decoded = 0;
    frame_pending.requested = 0;
    frame_pending.recorded = 0;
    frame_pending.armed = 0;
    frame_pending.installed_handle = 0;
    frame_pending.installed_slot = 0;
    frame_pending.epoch = kwfex_mm_epoch(call->tracker);
    if (!frame_pending.epoch.as_id) {
        frame_discard(call);
        return 0;
    }
    __builtin_memcpy(frame_pending.source, bytes, length);
    return 1;
}

// The descriptor covers the full authorized snapshot, not just the decoded
// prefix. mode0_describe_block sets both generation fields from coarse_code_gen.
// Return the first failed check; zero means the original checks all passed.
static enum kwfex_frame_count_index frame_prepared_reason(
    struct abi10_call *call, uint64_t pc) {
    const struct WafexExtCachePrepared *p = &wafex_cache.prepared;
    if (!call || !call->tracker || !call->state || frame_pending.owner != call ||
        !frame_pending.requested || frame_pending.pc != pc)
        return FRAME_BAD_PENDING;
    if (!frame_epoch_equal(frame_pending.epoch, kwfex_mm_epoch(call->tracker)))
        return FRAME_BAD_EPOCH;
    if (!p->valid || p->as_id != frame_pending.epoch.as_id ||
        p->guest_pc != pc || p->code_gen != frame_pending.epoch.coarse_code_gen)
        return FRAME_BAD_DESCRIPTOR;
    if (p->mode != call->state->enabled_isa)
        return FRAME_BAD_MODE;
    if (p->page_count != 1u || p->effective_writable ||
        p->pages[0].writable || p->need_data_cache_flush ||
        p->pages[0].guest_page_base != (pc & ~ABI10_PAGE_MASK) ||
        !p->pages[0].phys_pfn || p->pages[0].phys_pfn == ~0ull)
        return FRAME_BAD_PAGE;
    if (p->pages[0].page_generation != frame_pending.epoch.coarse_code_gen)
        return FRAME_BAD_PAGE_GENERATION;
    if (p->block_count != frame_pending.decoded)
        return FRAME_BAD_COUNT;
    if (p->source_hash_valid != 1u)
        return FRAME_BAD_HASH;
    if (p->source_len != frame_pending.length)
        return FRAME_BAD_SOURCE_LENGTH;
    return 0;
}
#endif

static int mode0_compile_snapshot(void *user_data, uint64_t pc,
                                  const unsigned char *bytes, unsigned length,
                                  unsigned *out_decoded,
                                  unsigned char *wasm_bytes,
                                  unsigned wasm_capacity, unsigned limit) {
    (void)user_data;
    if (!active_call || !out_decoded) return 0;
    struct abi10_call *call = active_call;
#if KWFEX_H3_FIXED_ENTRIES
    fixed_discard(call);
#endif
#if KWFEX_FRAME_CERT_ENABLED
    frame_discard(call);
    const int frame_claimed = frame_requested && frame_claim(call, pc, bytes, length, wasm_capacity);
    const unsigned char *compile_bytes = frame_claimed ? frame_pending.source : bytes;
#else
    const unsigned char *compile_bytes = bytes;
#endif
    if (bytes && length) {
        call->rejected_length = length < sizeof(call->rejected)
            ? length : sizeof(call->rejected);
        __builtin_memcpy(call->rejected, bytes, call->rejected_length);
    } else {
        call->rejected_length = 0u;
    }
    // The dispatcher has already selected the per-call cap (up to 32 or 64).
    // Preserve its narrower one-instruction limit for writable-code and
    // invalidation bypasses instead of widening it back to the global cap.
    unsigned bounded_limit = call->force_one_instruction ? 1u : limit;
    if (call->remaining_budget && *call->remaining_budget < bounded_limit)
        bounded_limit = (unsigned)*call->remaining_budget;
    if (!bounded_limit) {
#if KWFEX_FRAME_CERT_ENABLED
        frame_discard(call);
#endif
        return 0;
    }

    // Retry with halved instruction limit if the compiled Wasm module does
    // not fit in wasm_capacity (e.g. H3 W170b libembree4.so.4 w32 65966 > 65536).
    int result = 0;
    while (bounded_limit >= 1u) {
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
        call->last_consumed_bytes = 0u;
#endif
#if KWFEX_H3_FIXED_ENTRIES
        const int fixed_attempt = compile_bytes &&
            fixed_begin(call, pc, length, wasm_bytes, wasm_capacity, bounded_limit);
        if (fixed_attempt) __builtin_memcpy(fixed_pending.input, compile_bytes, length);
#endif
        compile_window_open(call->cpu);
#if KWFEX_H3_FIXED_ENTRIES
        if (fixed_attempt) fixed_pending.open = 1u;
#endif
        result = kwfex_compile_snapshot(pc, compile_bytes, length, out_decoded,
                                        wasm_bytes, wasm_capacity,
                                        bounded_limit);
#if KWFEX_H3_FIXED_ENTRIES
        if (fixed_attempt) fixed_pending.open = 0u;
#endif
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
#if KWFEX_H3_FIXED_ENTRIES
            fixed_discard(call);
#endif
#if KWFEX_FRAME_CERT_ENABLED
            frame_discard(call);
#endif
            return 0;
        }
        if (result != 0 || bounded_limit == 1u)
            break;
#if KWFEX_H3_FIXED_ENTRIES
        fixed_discard(call); // no receipt for a reduced-limit retry
#endif
        bounded_limit >>= 1;
    }
#if defined(WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE) && \
    defined(KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH)
    if (result > 0) {
        uint32_t cb = kwfex_take_consumed_bytes();
#if KWFEX_H3_FIXED_ENTRIES
        fixed_finish(call, result, out_decoded ? *out_decoded : 0u, cb);
#endif
#if KWFEX_FRAME_CERT_ENABLED
        const uint32_t consumed = cb & KWFEX_FRAME_LENGTH_MASK;
        const int valid_count = (cb & ~((frame_requested ? KWFEX_FRAME_SOURCE_BIT : 0u) |
                                        KWFEX_FRAME_LENGTH_MASK)) == 0u &&
                                consumed > 0u && consumed <= length;
        call->last_consumed_bytes = valid_count ? consumed : 0u;
        if (cb & KWFEX_FRAME_SOURCE_BIT) {
            ++frame_counts[FRAME_FLAG];
            if (!frame_claimed) {
                ++frame_counts[FRAME_REJECTED];
                ++frame_counts[FRAME_NO_CLAIM];
            } else {
                ++frame_counts[FRAME_CLAIMED];
                frame_pending.requested = 1u;
                if (!valid_count || !out_decoded || !*out_decoded ||
                    *out_decoded > bounded_limit) {
                    frame_fail(call, FRAME_BAD_COMPILE_COUNT);
                } else if ((unsigned)result > wasm_capacity || result < 8 ||
                           !wasm_bytes || wasm_bytes[0] != 0u ||
                           wasm_bytes[1] != 0x61u || wasm_bytes[2] != 0x73u ||
                           wasm_bytes[3] != 0x6du) {
                    frame_fail(call, FRAME_BAD_COMPILE_OUTPUT);
                } else if (wasm_aligned_root(wasm_bytes, (unsigned)result, 0)) {
                    // The generic PFN certificate has no aligned-root ABI.
                    // Keep the normal installation, but never mark ap as fp.
                    frame_fail(call, FRAME_BAD_COMPILE_OUTPUT);
                } else if (!frame_epoch_equal(frame_pending.epoch, kwfex_mm_epoch(call->tracker))) {
                    frame_fail(call, FRAME_BAD_COMPILE_EPOCH);
                } else {
                    frame_pending.consumed = consumed;
                    frame_pending.output = wasm_bytes;
                    frame_pending.output_length = (unsigned)result;
                    frame_pending.decoded = *out_decoded;
                    __builtin_memcpy(frame_pending.wasm, wasm_bytes, (unsigned)result);
                    ++frame_counts[FRAME_COMPILE_OK];
                }
            }
        } else {
            frame_discard(call);
        }
#else
        call->last_consumed_bytes =
            (cb > 0u && cb <= length && cb <= 0xffffu) ? cb : 0u;
#endif
    }
#endif
#if KWFEX_FRAME_CERT_ENABLED
    if (result <= 0) frame_discard(call);
#endif
#if KWFEX_H3_FIXED_ENTRIES
    if (result <= 0) fixed_discard(call);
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
            if (source->kind < 9u) {
                ++mode0_poll_by_kind[source->kind];
                retire_events |= 1ULL << source->kind;
            }
            // Distinguish precise physical reports from wildcard writes in
            // the same dispatch. Bits 0..8 contain the kind union.
            if (source->kind == KWFEX_INV_KERNEL_WRITE && source->phys_pfn)
                retire_events |= 1ULL << 9;
            if (tracker->data_cache_flush_pending) retire_events |= 1ULL << 10;
            if (wafex_cache.force_single_step) retire_events |= 1ULL << 11;
            if (source->kind == KWFEX_INV_KERNEL_WRITE && source->phys_pfn == 0u) {
                // Preserve the union of *producer* labels that reached this drain.
                // Multiple bits do not identify a unique causing syscall.
                const uint32_t idx = source->seq & KWFEX_INV_RING_MASK;
                retire_events |= 1ULL << 16;
                if (tracker->ring[idx].seq == source->seq)
                    retire_events |= (uint64_t)tracker->write_origins[idx] << 17;
            }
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

#if KWFEX_H3_FIXED_ENTRIES
// Check the prepared descriptor before the adapter consumes it.
static int fixed_prepared(struct abi10_call *call, void *opaque, uint64_t pc,
                          const unsigned char *bytes, unsigned length,
                          unsigned limit, unsigned writable) {
    const struct WafexExtCachePrepared *p = &wafex_cache.prepared;
    if (!call || fixed_pending.owner != call || !fixed_pending.ready ||
        opaque != &wafex_adapter || call->retry_after_flush || writable ||
        pc != fixed_pending.pc || bytes != fixed_pending.output ||
        length != fixed_pending.output_length ||
        // SnapshotDispatch narrows the non-bypass install argument to the
        // decoded instruction count. Keep the original compile cap for
        // subsequent entry lookups, but certify the exact count here.
        limit != fixed_pending.decoded || limit > fixed_pending.limit ||
        !fixed_bytes_equal(bytes, fixed_pending.wasm, length) ||
        !fixed_epoch_equal(fixed_pending.epoch, kwfex_mm_epoch(call->tracker)))
        return 0;
    const int matched = p->valid && p->as_id == fixed_pending.epoch.as_id &&
           p->mode == call->state->enabled_isa && p->guest_pc == pc &&
           p->code_gen == fixed_pending.epoch.coarse_code_gen &&
           p->page_count == 1u && !p->effective_writable && !p->pages[0].writable &&
           !p->need_data_cache_flush &&
           p->pages[0].guest_page_base == (pc & ~ABI10_PAGE_MASK) &&
           p->pages[0].phys_pfn == fixed_pending.pfn &&
           p->pages[0].page_generation == fixed_pending.epoch.coarse_code_gen &&
           p->block_count == fixed_pending.decoded && p->source_hash_valid == 1u &&
           p->source_len == fixed_pending.source_length;
    if (matched) warm_trace_step(2u);
    return matched;
}
#endif

#if KWFEX_H3_LIMIT_PROBE
// Call the real predicate only after the real request passed. Wrong limits
// cannot arm a receipt or install a slot. This does not modify its inputs.
static void limit_probe_prepared(struct abi10_call *call, void *opaque, uint64_t pc,
                                 const unsigned char *bytes, unsigned length,
                                 unsigned limit, unsigned writable) {
    if (fixed_pending.decoded <= 1u || fixed_pending.decoded >= fixed_pending.limit) return;
    ++limit_probe_counts[0]; // valid decoded < original compile cap
    ++limit_probe_counts[3];
    if (!fixed_prepared(call, opaque, pc, bytes, length, limit - 1u, writable))
        ++limit_probe_counts[4];
    else
        ++limit_probe_counts[7];
    if (fixed_pending.limit != ~0u) {
        ++limit_probe_counts[5];
        if (!fixed_prepared(call, opaque, pc, bytes, length, fixed_pending.limit + 1u, writable))
            ++limit_probe_counts[6];
        else
            ++limit_probe_counts[7];
    }
}
#endif

static int mode0_install_module(void *user_data, const void *bytes,
                                uint64_t length, uint64_t *out_handle,
                                WafexSnapshotBlock *out_function,
                                uint64_t *out_table_slot) {
    (void)user_data;
    ++adapter_install_module_calls;
    if (out_handle) *out_handle = 0;
    if (out_function) *out_function = 0;
    if (out_table_slot) *out_table_slot = 0;
#if KWFEX_FRAME_CERT_ENABLED
    // A receipt belongs to the most recent install attempt only. In particular,
    // a failed retry must not leave an earlier successful handle behind.
    const int frame_armed = active_call && frame_pending.owner == active_call &&
                            frame_pending.armed;
    if (frame_armed) {
        frame_pending.installed_handle = 0;
        frame_pending.installed_slot = 0;
        ++frame_counts[FRAME_SLOT_ENTER];
    }
#endif
    if (!active_call || length > UINT32_MAX || !out_handle ||
        !out_function || !out_table_slot) {
#if KWFEX_FRAME_CERT_ENABLED
        if (frame_armed) ++frame_counts[FRAME_SLOT_FAILED];
#endif
        return SLOT_INVALID;
    }
    const void *install_bytes = bytes;
#if KWFEX_H3_FIXED_ENTRIES
    const int fixed_install = fixed_pending.owner == active_call && fixed_pending.armed &&
        bytes == fixed_pending.output && length == fixed_pending.output_length &&
        fixed_bytes_equal(bytes, fixed_pending.wasm, (unsigned)length);
    if (fixed_pending.owner == active_call) {
        fixed_pending.handle = fixed_pending.slot = 0u;
        if (fixed_install) install_bytes = fixed_pending.wasm;
    }
#endif
#if KWFEX_FRAME_CERT_ENABLED
    if (frame_armed) {
        if (bytes == frame_pending.output && length == frame_pending.output_length &&
            frame_equal((const unsigned char *)bytes, frame_pending.wasm, (unsigned)length)) {
            // Publish exactly the privately captured compiler output.
            install_bytes = frame_pending.wasm;
            ++frame_counts[FRAME_SLOT_VERIFIED];
        } else {
            frame_fail(active_call, FRAME_BAD_SLOT_BYTES);
        }
    }
#endif
    uintptr_t fn = 0;
    compile_window_open(active_call->cpu);
    enum kwfex_slot_status status = kwfex_slot_install(
        install_bytes, length, out_handle, &fn);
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
#if KWFEX_H3_FIXED_ENTRIES
        fixed_discard(active_call);
#endif
#if KWFEX_FRAME_CERT_ENABLED
        if (frame_pending.owner == active_call && frame_pending.requested)
            frame_fail(active_call, FRAME_RETRY_FLUSH);
        else
            frame_discard(active_call);
#endif
        return 0;
    }
#if KWFEX_H3_LIMIT_PROBE
    if (status == SLOT_OK) limit_probe_install(*out_handle);
#endif
#if KWFEX_FRAME_CERT_ENABLED
    if (frame_pending.owner == active_call && frame_pending.armed &&
        install_bytes == frame_pending.wasm && status == SLOT_OK &&
        *out_handle && *out_table_slot && *out_function) {
        frame_pending.installed_handle = *out_handle;
        frame_pending.installed_slot = *out_table_slot;
        ++frame_counts[FRAME_SLOT_PUBLISHED];
    } else if (frame_pending.owner == active_call && frame_pending.armed) {
        ++frame_counts[FRAME_SLOT_FAILED];
    }
#endif
#if KWFEX_H3_FIXED_ENTRIES
    // Only a successful real install of the captured bytes earns a receipt.
    // An adapter cache hit never reaches this callback.
    if (fixed_install && fixed_pending.owner == active_call && fixed_pending.armed &&
        install_bytes == fixed_pending.wasm && status == SLOT_OK &&
        *out_handle && *out_table_slot && *out_function &&
        (uint64_t)(uintptr_t)*out_function == *out_table_slot) {
        fixed_pending.handle = *out_handle;
        fixed_pending.slot = *out_table_slot;
        warm_trace_step(4u);
    }
#endif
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
    // Check the trailer on both fresh and memoized output before the adapter
    // can publish a slot. A moved ap module is valid only at the same page
    // offset; a fixed-region receipt alone cannot establish that property.
    uint64_t origin = 0;
    if (wasm_aligned_root(bytes, length, &origin) &&
        !aligned_root_matches(origin, guest_pc)) {
#if KWFEX_H3_FIXED_ENTRIES
        if (active_call) fixed_discard(active_call);
#endif
#if KWFEX_FRAME_CERT_ENABLED
        if (active_call) frame_discard(active_call);
#endif
        if (out_handle) *out_handle = 0;
        if (out_table_slot) *out_table_slot = 0;
        if (out_function) *out_function = 0;
        if (out_count) *out_count = 0;
        if (out_persistent) *out_persistent = 0;
        adapter_install_block_result = WafexPersistentBlockError;
        return adapter_install_block_result;
    }
#if KWFEX_H3_FIXED_ENTRIES
    struct abi10_call *fixed_call = active_call;
    if (fixed_call && fixed_pending.owner == fixed_call) {
        if (fixed_prepared(fixed_call, opaque, guest_pc, bytes, length, limit, writable)) {
#if KWFEX_H3_LIMIT_PROBE
            limit_probe_prepared(fixed_call, opaque, guest_pc, bytes, length, limit, writable);
#endif
            fixed_pending.prepared = wafex_cache.prepared;
            fixed_pending.armed = 1u;
            fixed_pending.handle = fixed_pending.slot = 0u;
            warm_trace_step(3u);
        } else {
            fixed_discard(fixed_call);
        }
    }
#endif
#if KWFEX_FRAME_CERT_ENABLED
    struct abi10_call *call = active_call;
    if (frame_pending.owner == call && call && frame_pending.requested) {
        const struct WafexExtCachePrepared *p = &wafex_cache.prepared;
        enum kwfex_frame_count_index reason = 0;
        ++frame_counts[FRAME_INSTALL_ENTER];
        if (opaque != &wafex_adapter) reason = FRAME_BAD_ADAPTER;
        else if (!frame_pending.recorded) reason = FRAME_NOT_RECORDED;
        else if ((reason = frame_prepared_reason(call, guest_pc)) != 0) { }
        else if (writable) reason = FRAME_WRITABLE;
        else if (p->mode != frame_pending.mode ||
                 p->pages[0].phys_pfn != frame_pending.pfn ||
                 p->pages[0].page_generation != frame_pending.page_gen)
            reason = FRAME_BAD_DESCRIPTOR;
        else if (bytes != frame_pending.output || length != frame_pending.output_length ||
                 !frame_equal(bytes, frame_pending.wasm, length))
            reason = FRAME_BAD_INSTALL_OUTPUT;
        if (reason) {
            frame_fail(call, reason);
        } else {
            frame_pending.armed = 1u;
            ++frame_counts[FRAME_ARMED];
        }
    }
#endif
    adapter_install_block_result = WafexExternalCodeCacheAdapterInstallBlock(
        opaque, guest_pc, bytes, length, limit, writable, out_handle,
        out_table_slot, out_function, out_count, out_persistent);
#if KWFEX_FRAME_CERT_ENABLED
    if (call && frame_pending.owner == call && frame_pending.requested) {
        // A successful adapter return may have reused an existing slot without
        // calling install_module. That is not a receipt for this compilation.
        ++frame_counts[FRAME_ADAPTER_RETURN];
        enum kwfex_frame_count_index reason = 0;
        if (!frame_pending.armed) reason = FRAME_BAD_PENDING;
        else if (call->retry_after_flush) reason = FRAME_RETRY_FLUSH;
        else if (adapter_install_block_result != WafexPersistentBlockReady)
            reason = FRAME_ADAPTER_FAILED;
        else if (!out_persistent || !*out_persistent) reason = FRAME_TRANSIENT;
        else {
            ++frame_counts[FRAME_PERSISTENT];
            if (!out_handle || !out_table_slot || !out_function || !*out_function ||
                !out_count || *out_count != frame_pending.decoded)
                reason = FRAME_BAD_COUNT;
            else if (!frame_pending.installed_handle || !frame_pending.installed_slot)
                reason = FRAME_NO_SLOT_RECEIPT;
            else if (*out_handle != frame_pending.installed_handle ||
                     *out_table_slot != frame_pending.installed_slot ||
                     (uint64_t)(uintptr_t)*out_function != *out_table_slot)
                reason = FRAME_RECEIPT_MISMATCH;
            else if (!frame_epoch_equal(frame_pending.epoch, kwfex_mm_epoch(call->tracker)))
                reason = FRAME_BAD_EPOCH;
        }
        if (!reason) {
            ++frame_counts[FRAME_RECEIPT_MATCH];
            ++frame_counts[FRAME_CERT_ATTEMPT];
            if (WafexExtCacheCertifyFrameRelative(
                    &wafex_cache, frame_pending.epoch.as_id, frame_pending.mode, guest_pc,
                    *out_handle, *out_table_slot, frame_pending.source, frame_pending.length)) {
                ++frame_counts[FRAME_MARKED];
                ++frame_counts[FRAME_CERT_OK];
                frame_pending.requested = 0u;
            } else {
                reason = FRAME_CERT_FAILED;
            }
        }
        if (reason) frame_fail(call, reason);
        else frame_discard(call);
    }
#endif
#if KWFEX_H3_FIXED_ENTRIES
    if (fixed_call && fixed_pending.owner == fixed_call) {
        if (fixed_pending.armed && !fixed_call->retry_after_flush &&
            adapter_install_block_result == WafexPersistentBlockReady &&
            out_persistent && *out_persistent && out_count && *out_count == fixed_pending.decoded &&
            out_handle && out_table_slot && out_function && *out_function &&
            fixed_pending.handle && fixed_pending.slot &&
            *out_handle == fixed_pending.handle && *out_table_slot == fixed_pending.slot &&
            (uint64_t)(uintptr_t)*out_function == fixed_pending.slot &&
            fixed_epoch_equal(fixed_pending.epoch, kwfex_mm_epoch(fixed_call->tracker))) {
            kwfex_record_fixed_region(fixed_pending.pc, fixed_pending.decoded,
                fixed_pending.consumed, fixed_pending.offsets, fixed_pending.count,
                fixed_pending.handle, fixed_pending.slot, fixed_pending.limit);
        }
        fixed_discard(fixed_call);
    }
#endif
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
    int result = WafexExternalCodeCacheAdapterRecordConsumedSource(
        adapter, guest_pc, guest_bytes, guest_length, consumed_bytes);
#if KWFEX_FRAME_CERT_ENABLED
    struct abi10_call *call = active_call;
    if (call && frame_pending.owner == call && frame_pending.requested) {
        ++frame_counts[FRAME_RECORD_ENTER];
        enum kwfex_frame_count_index reason = 0;
        if (!result) reason = FRAME_BAD_RECORD_RESULT;
        else if (adapter != &wafex_adapter) reason = FRAME_BAD_ADAPTER;
        else if (frame_pending.input != guest_bytes) reason = FRAME_BAD_SOURCE_ID;
        else if (frame_pending.length != guest_length ||
                 frame_pending.consumed != consumed_bytes) reason = FRAME_BAD_SOURCE_LENGTH;
        else if (!frame_equal(guest_bytes, frame_pending.source, guest_length))
            reason = FRAME_BAD_SOURCE_BYTES;
        else reason = frame_prepared_reason(call, guest_pc);
        if (reason) {
            frame_fail(call, reason);
        } else {
            const struct WafexExtCachePrepared *p = &wafex_cache.prepared;
            frame_pending.mode = p->mode;
            frame_pending.pfn = p->pages[0].phys_pfn;
            frame_pending.page_gen = p->pages[0].page_generation;
            frame_pending.recorded = 1u;
            ++frame_counts[FRAME_RECORD_OK];
        }
    }
#endif
    return result;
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

#if KWFEX_H3_FIXED_ENTRIES
static void kwfex_record_fixed_region(uint64_t root_pc, unsigned decoded,
    unsigned consumed, const uint32_t *offsets, unsigned count,
    uint64_t handle, uint64_t slot, unsigned compile_limit) {
    const uint64_t before = resident_regions.installed;
    WafexRememberResident(&resident_regions, &fixed_pending.prepared, root_pc,
        decoded, consumed, offsets, count, handle, slot, compile_limit,
        fixed_pending.input, fixed_pending.source_length);
    if (resident_regions.installed == before) return;
#if KWFEX_H3_LIMIT_PROBE
    if (fixed_pending.decoded < fixed_pending.limit) ++limit_probe_counts[1];
#endif
    warm_trace_step(5u);
    uint64_t accepted = 0;
    for (uint64_t candidates = fixed_pending.offered; candidates; candidates >>= 16) {
        const unsigned off = (uint16_t)candidates;
        for (unsigned i = 1; i < count && offsets[i] <= off; ++i) {
            if (offsets[i] != off) continue;
            accepted = (accepted << 16) | off;
            ++warm_intersections;
            break;
        }
    }
    warm_offsets[slot % WAFEX_FIXED_RECEIPTS] = accepted;
    if (accepted) ++warm_regions;
}

__attribute__((export_name("kwfex_abi10_fixed_entry_stats")))
uint64_t kwfex_abi10_fixed_entry_stats(unsigned index) {
#if KWFEX_H3_LIMIT_PROBE
    if (index >= 32u && index < 43u) return limit_probe_counts[index - 32u];
#endif
    switch (index) {
    case 0: return resident_regions.installed;
    case 1: return resident_regions.hints;
    case 2: return resident_regions.reused;
    case 3: return warm_offered;
    case 4: return warm_intersections;
    case 5: return warm_hits;
    case 6: return warm_regions;
    case 7: return warm_queries;
    // Candidate funnel: authenticated, compiler member, prepared, armed,
    // actual slot installation, published receipt; then ambiguous candidates
    // and attempts whose repeated warm query returned a different offer.
    case 8: return warm_funnel[0];
    case 9: return warm_funnel[1];
    case 10: return warm_funnel[2];
    case 11: return warm_funnel[3];
    case 12: return warm_funnel[4];
    case 13: return warm_funnel[5];
    case 14: return warm_funnel[6];
    case 15: return warm_funnel[7];
    default: return 0;
    }
}

static int mode0_fixed_lookup(void *opaque, uint64_t pc, unsigned limit,
    uint64_t *handle, uint64_t *slot, WafexSnapshotBlock *fn,
    unsigned *count, unsigned *writable) {
    int result = WafexExternalCodeCacheAdapterLookupBlock(opaque, pc, limit,
        handle, slot, fn, count, writable);
    if (result != WafexPersistentBlockMiss || !resident_regions.installed ||
        !active_call || !active_call->tracker || limit <= 1u ||
        opaque != &wafex_adapter || wafex_adapter.force_transient_once ||
        wafex_adapter.transient_drain_pending || active_call->retry_after_flush ||
        active_call->force_one_instruction || fixed_busy(active_call->cpu)) return result;
    const struct kwfex_fixed_grant *g = &active_call->fixed_grant;
    if (g->valid && g->pc == pc && g->epoch.as_id == wafex_cache.prepared.as_id &&
        g->pfn == wafex_cache.prepared.pages[0].phys_pfn &&
        fixed_epoch_equal(g->epoch, kwfex_mm_epoch(active_call->tracker))) {
#if KWFEX_H3_LIMIT_PROBE
        const int stale = limit_probe_stale(pc, wafex_cache.prepared.as_id,
                                            wafex_cache.prepared.mode, limit);
#endif
        const int found = WafexLookupResident(&resident_regions, &wafex_cache, pc, limit, g->page,
                                              handle, slot, fn, count);
#if KWFEX_H3_LIMIT_PROBE
        if (stale) {
            if (found) ++limit_probe_counts[10]; // stale hint unexpectedly accepted
            else ++limit_probe_counts[9];
        }
        if (found && *count < limit) ++limit_probe_counts[2];
#endif
        if (found) {
            const uint64_t root = WafexFixedProof(&resident_regions, *slot)->root_pc;
            for (uint64_t matches = warm_offsets[*slot % WAFEX_FIXED_RECEIPTS]; matches; matches >>= 16) {
                if (pc - root == (uint16_t)matches) {
                    ++warm_hits;
                    break;
                }
            }
            *writable = 0u;
            return WafexPersistentBlockReady;
        }
    }
    return result;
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
#ifdef WAFEX_EXT_CACHE_RECHECK_BATCH_V1
    wafex_cache.recheck_batch = recheck_requested;
#endif
    if (!WafexExternalCodeCacheAdapterPopulateHooks(
            &wafex_adapter, &persistent_hooks)) {
        backend_init_failure_stage = 12u;
        return 0;
    }
    persistent_hooks.install_block = mode0_install_block;
#if KWFEX_H3_FIXED_ENTRIES
    WafexFixedRegionEntryIndexClear(&resident_regions.index);
#if KWFEX_H3_LIMIT_PROBE
    __builtin_memset(limit_probe_counts, 0, sizeof(limit_probe_counts));
    __builtin_memset(limit_probe_latest, 0, sizeof(limit_probe_latest));
#endif
    persistent_hooks.lookup_block = mode0_fixed_lookup;
#endif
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
        cir_auth.mem_ops.probe_write = cir_probe_write_user;
        cir_auth.mem_ops.write = cir_write_user;
        cir_auth.get_coarse_code_gen = abi10_cir_get_coarse_code_gen;
        cir_auth.strict_rebind_allowed = abi10_cir_strict_rebind_allowed;
        WafexCirSidecarInit(&cir_sidecar, &cir_auth, 0u, 32u);
        if (cir_range_start < cir_range_end &&
            !WafexCirSidecarSetExecRangeStats(&cir_sidecar, 1u, cir_range_start, cir_range_end))
            return 0;
        if (cir_rebind_requested &&
            !WafexCirSidecarSetStrictRebindEnabled(&cir_sidecar, 1u)) return 0;
        if (!WafexCirSidecarSetGhostEnabled(&cir_sidecar, cir_ghost_requested)) return 0;
        if (!WafexCirSidecarSetAntiChurnEnabled(&cir_sidecar, cir_anti_churn_requested)) return 0;
        if (!WafexCirSidecarSetChainMode(&cir_sidecar, cir_chain_requested)) return 0;
#if KWFEX_CIR_HAS_PREVAL
        if (!WafexCirSidecarSetPrevalEnabled(&cir_sidecar, cir_preval_requested)) return 0;
#endif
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
#if KWFEX_H3_LIMIT_PROBE
    limit_probe_install(call->handle);
#endif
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

    const uint64_t prev_nr = tracker->syscall_pending && tracker->diag_sc_valid
        ? tracker->diag_sc_nr : 0xffffffffULL;
    retire_events = 0;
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
#if KWFEX_H3_FIXED_ENTRIES
    fixed_discard(&call);
#endif
#if KWFEX_FRAME_CERT_ENABLED
    frame_discard(&call);
#endif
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
    if (mode0_enabled) {
        const uint64_t total = wafex_cache.stats.flush_all_evictions;
        if (total != retire_evicted) {
            uint64_t *r = retire_trace.samples[retire_trace.produced++ & 63u];
            r[0] = backend_stats[0];
            r[1] = prev_nr;
            r[2] = retire_events;
            r[3] = tracker->coarse_code_gen != retire_coarse;
            r[4] = tracker->active_as_id != retire_as;
            r[5] = total - retire_evicted;
            r[6] = wafex_cache.stats.installs;
            r[7] = mode0_poll_overflows;
            r[8] = (uint64_t)stop;
        }
        retire_evicted = total;
        retire_coarse = tracker->coarse_code_gen;
        retire_as = tracker->active_as_id;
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
    if (!(active_call && !active_call->force_one_instruction && persistent_ready &&
          cir_sidecar.enabled && cir_sidecar.compile_window_open && cir_sidecar.jit_busy &&
          !(cir_previous_staged && cir_previous_pc == pc)))
        return 0u;
    if (WafexCirSidecarShouldBypassCold(&cir_sidecar, pc)) {
        if (cir_sidecar.anti_churn_enabled && cir_sidecar.last_live_asid != 0ULL &&
            wafex_cir_churn_is_evicted(&cir_sidecar, cir_sidecar.last_live_asid, pc)) {
            ++cir_sidecar.stats.anti_churn_bypasses;
        }
        return 0u;
    }
    return 1u;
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

__attribute__((export_name("kwfex_abi10_cir_anti_churn_set_enabled")))
uint32_t kwfex_abi10_cir_anti_churn_set_enabled(uint32_t enabled) {
    if (enabled > 1u || active_call) return 0u;
    if (initialized && !WafexCirSidecarSetAntiChurnEnabled(&cir_sidecar, enabled))
        return 0u;
    cir_anti_churn_requested = enabled;
    return 1u;
}

__attribute__((export_name("kwfex_abi10_cir_churn_stats")))
uintptr_t kwfex_abi10_cir_churn_stats(void) {
    cir_churn_diag[0] = initialized ? cir_sidecar.anti_churn_enabled : cir_anti_churn_requested;
    cir_churn_diag[1] = cir_sidecar.stats.miss_restages;
    cir_churn_diag[2] = cir_sidecar.stats.anti_churn_bypasses;
    return (uintptr_t)cir_churn_diag;
}

#ifdef WAFEX_EXT_CACHE_RECHECK_BATCH_V1
// Select before the adapter is initialized. Never modify generation or
// delivery of MM events here, including those observed by the interpreter.
__attribute__((export_name("kwfex_abi10_frame_enable")))
uint32_t kwfex_abi10_frame_enable(uint32_t enabled) {
    if (initialized || persistent_ready || active_call || enabled > 1u ||
        !KWFEX_FRAME_CERT_ENABLED) return 0u;
    frame_requested = enabled;
    return 1u;
}

__attribute__((export_name("kwfex_abi10_batch_recheck")))
uint32_t kwfex_abi10_batch_recheck(uint32_t enabled) {
    if (initialized || persistent_ready || active_call || enabled > 1u) return 0u;
    recheck_requested = enabled;
    return 1u;
}

__attribute__((export_name("kwfex_abi10_batch_counts")))
uintptr_t kwfex_abi10_batch_counts(void) {
    static uint64_t words[3];
    words[0] = wafex_cache.recheck_batch;
    words[1] = wafex_cache.detached_batches;
    words[2] = wafex_cache.rechecked_slots;
    return (uintptr_t)words;
}
#endif

__attribute__((export_name("kwfex_abi10_write_policy")))
uint32_t kwfex_abi10_write_policy(uint32_t policy) {
    if (active_call || policy > 15u) return 0u;
#ifndef WAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE
    if (policy & 14u) return 0u;
#endif
    kwfex_mm_set_write_policy(policy);
    return 1u;
}

__attribute__((export_name("kwfex_abi10_cir_chain_set_enabled")))
uint32_t kwfex_abi10_cir_chain_set_enabled(uint32_t mode) {
    if (mode > (KWFEX_CIR_HAS_PREVAL ? 3u : 2u) || active_call) return 0u;
    if (initialized && !WafexCirSidecarSetChainMode(&cir_sidecar, mode))
        return 0u;
    cir_chain_requested = mode;
    return 1u;
}

__attribute__((export_name("kwfex_abi10_cir_chain_stats")))
uintptr_t kwfex_abi10_cir_chain_stats(void) {
    cir_chain_diag[0] = initialized ? cir_sidecar.chain_enabled : cir_chain_requested;
    cir_chain_diag[1] = cir_sidecar.stats.chain_hits;
    cir_chain_diag[2] = cir_sidecar.stats.chain_hint_hits;
    cir_chain_diag[3] = cir_sidecar.stats.chain_cross_page_hits;
    return (uintptr_t)cir_chain_diag;
}

#if KWFEX_CIR_HAS_PREVAL
__attribute__((export_name("kwfex_abi10_cir_preval_set_enabled")))
uint32_t kwfex_abi10_cir_preval_set_enabled(uint32_t enabled) {
    if (enabled > 1u || active_call) return 0u;
    if (initialized && !WafexCirSidecarSetPrevalEnabled(&cir_sidecar, enabled))
        return 0u;
    cir_preval_requested = enabled;
    return 1u;
}

__attribute__((export_name("kwfex_abi10_cir_preval_stats")))
uintptr_t kwfex_abi10_cir_preval_stats(void) {
    cir_preval_diag[0] = initialized ? cir_sidecar.preval_enabled : cir_preval_requested;
    cir_preval_diag[1] = cir_sidecar.stats.preval_hits;
    return (uintptr_t)cir_preval_diag;
}

#endif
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

/* Expose the appended fixed-size reason-count array independently; existing
 * exec-stats offsets and length remain unchanged. Index 0 is reserved NONE. */
__attribute__((export_name("kwfex_abi10_cir_preexec_auth_reject_stats")))
uintptr_t kwfex_abi10_cir_preexec_auth_reject_stats(void) {
    return (uintptr_t)cir_sidecar.stats.preexec_auth_reject;
}
#endif
