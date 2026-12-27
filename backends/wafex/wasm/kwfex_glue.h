// SPDX-License-Identifier: MIT
#pragma once

// kwfex thin-glue contract: the ONLY surface wafex's CodeCache/Dispatcher
// (C1 ExternalCodeCache, C3 SnapshotDispatch hooks) needs from kwfex.
//
// Architectural boundary (iron law): wafex owns ALL CodeCache lookup,
// reuse, eviction and invalidation POLICY. kwfex owns exactly four thin
// glue capabilities, each backed by one production module:
//
//   1. resolve_page        -> external_mm.h   (Sv48 grant resolution)
//   2. poll_invalidation   -> mm_invalidation.c (H3 event tracker drain)
//   3. install_module      -> slot_manager.c + slot_host.mjs
//                             (stock-ABI Wasm table slot pool)
//   4. release_module / release_module_batch / release_all / resolve_handle
//                          -> slot_manager.c (gen-checked lifecycle)
//
// Every callback is a straight wrapper over the modules above; there is no
// caching, eviction or policy logic in kwfex. wafex keys its cache by
// (as_id, guest_pc, code_gen) itself using the epoch and events returned
// from kwfex_glue_poll_invalidation.

#include <stddef.h>
#include <stdint.h>

#include "mm_invalidation.h"
#include "slot_manager.h"

#ifdef __cplusplus
extern "C" {
#endif

// Copy of kwfex_inv_event for C1's WafexExternalInvalidationEvent ABI.
// Layout and enum values are static_asserted against the C1 header when
// this glue is compiled in C++ mode alongside wafex.
struct kwfex_glue_event {
    uint64_t seq;
    uint64_t as_id;
    uint64_t pgd;
    uint64_t va_start;
    uint64_t va_end;
    uint64_t phys_pfn;
    uint32_t kind;
    uint32_t _pad;
};

struct kwfex_glue_cursor {
    uint64_t last_seq;
    uint64_t last_as_id;
};

// The caller owns the external-memory frame and supplies its flush adapter.
// WafexFlushExternalMemoryCache takes the live frame pointer on wasm64; the
// glue never guesses that address or embeds Wafex cache behavior.
typedef void (*kwfex_glue_flush_data_cache_fn)(void);
void kwfex_glue_set_flush_data_cache_hook(kwfex_glue_flush_data_cache_fn fn);

// 1. resolve_page: pure Sv48 grant resolution for one access. `cpu` is the
// struct kw_x86_cpu the caller owns. Returns 0 and fills *out (base null on
// denial) or -1 on a malformed access. No state is recorded here; exec and
// write grants must be reported through kwfex_glue_note_exec / note_write
// so H3's Order-A/B alias tracking stays sound.
struct kwfex_glue_page {
    void *base;       // 4 KiB aligned host base, null on denial.
    unsigned present; // Same-lookup present bit, set on protection faults.
    unsigned writable;
    uint64_t phys_pfn; // 0 when not valid.
};
int kwfex_glue_resolve_page(void *cpu, uint64_t va, unsigned access,
                            uint64_t rip, unsigned completed,
                            struct kwfex_glue_page *out);
int kwfex_glue_note_exec(struct kwfex_mm_tracker *tracker, void *cpu,
                         uint64_t va, int *out_need_data_cache_flush);
int kwfex_glue_note_write(struct kwfex_mm_tracker *tracker, void *cpu, uint64_t va);

// 2. poll_invalidation: drain H3 events newer than *cursor into wafex's
// expected ABI shape. Returns 0 (drained n <= max_events), 0 with
// *out_overflowed = 1 (consumer must drop its whole cache and re-sync), or
// -1 on null arguments. *out_as_id / *out_code_gen carry the current coarse epoch
// (ep.coarse_code_gen, matching abi10_cpu_backend.c:906 and abi10_mm_glue.c:318).
// Any drained event of kind FLUSH_ALL / AS_SWITCH / FLUSH_RANGE /
// KERNEL_WRITE / WRITABLE_ALIAS sets *out_need_data_flush to 1 and
// calls the registered frame-aware flush adapter when present. The official
// CPU backend binds this to WafexFlushExternalMemoryCache(last_frame).
// wafex must treat *out_need_data_flush != 0 exactly like its own
// NeedDataCacheFlush signal.
int kwfex_glue_poll_invalidation(struct kwfex_mm_tracker *tracker,
                                 struct kwfex_glue_cursor *cursor,
                                 struct kwfex_glue_event *out_events,
                                 uint32_t max_events, uint32_t *out_count,
                                 int *out_overflowed, uint64_t *out_as_id,
                                 uint64_t *out_code_gen,
                                 uint32_t *out_need_data_flush);
void kwfex_glue_cursor_sync(struct kwfex_mm_tracker *tracker,
                            struct kwfex_glue_cursor *cursor);

// 3. install_module: compile-product bytes -> a live, callable table slot.
// SLOT_OK means *out_handle, *out_fn and *out_table_slot are valid; the
// table slot equals the callable function value (u32 indirect-call index).
// Any other status means the slot was rolled back to its trapping stub and
// both out params were cleared.
enum kwfex_slot_status kwfex_glue_install_module(const void *wasm_bytes,
                                                 uint64_t len,
                                                 uint64_t *out_handle,
                                                 WafexSnapshotBlock *out_fn,
                                                 uint64_t *out_table_slot);

// 4. release surface: validate (resolve), single, batch, or full teardown.
// resolve clears *out_fn first and writes the callable value only for a
// live, generation-matched handle. Batch reports how many members were
// still valid. release_all returns SLOT_OK only when active == 0 and
// installed == released.
enum kwfex_slot_status kwfex_glue_resolve_handle(uint64_t handle,
                                                 WafexSnapshotBlock *out_fn);
enum kwfex_slot_status kwfex_glue_release_module(uint64_t handle);
enum kwfex_slot_status kwfex_glue_release_module_batch(const uint64_t *handles,
                                                       uint32_t count,
                                                       uint32_t *out_released);
enum kwfex_slot_status kwfex_glue_release_all(void);

uint32_t kwfex_glue_slot_capacity(void);
uint32_t kwfex_glue_slot_active(void);

#ifdef __cplusplus
} // extern "C"
#endif

// Compatibility locks (compiled only when the wafex/C1/C3 bridge headers
// are reachable): the glue event ABI must stay identical to C1's copy of
// the H3 event, the invalidation kinds must keep their numeric contract,
// and the glue's callable-value type must be the WafexSnapshotBlock the C3
// dispatch hooks pass around.
#if defined(__has_include)
#if __has_include("ExternalCodeCacheBridge.h")
#include <cstddef>
#include <type_traits>
#include "ExternalCodeCacheBridge.h"
static_assert(sizeof(struct kwfex_glue_event) == sizeof(WafexExternalInvalidationEvent),
              "glue event must match the C1 invalidation ABI layout");
static_assert(offsetof(struct kwfex_glue_event, seq) == offsetof(WafexExternalInvalidationEvent, seq) &&
              offsetof(struct kwfex_glue_event, as_id) == offsetof(WafexExternalInvalidationEvent, as_id) &&
              offsetof(struct kwfex_glue_event, pgd) == offsetof(WafexExternalInvalidationEvent, pgd) &&
              offsetof(struct kwfex_glue_event, va_start) == offsetof(WafexExternalInvalidationEvent, va_start) &&
              offsetof(struct kwfex_glue_event, va_end) == offsetof(WafexExternalInvalidationEvent, va_end) &&
              offsetof(struct kwfex_glue_event, phys_pfn) == offsetof(WafexExternalInvalidationEvent, phys_pfn) &&
              offsetof(struct kwfex_glue_event, kind) == offsetof(WafexExternalInvalidationEvent, kind),
              "glue event field offsets must match the C1 invalidation ABI");
static_assert((int)KWFEX_INV_AS_SWITCH == (int)WafexExternalInvAsSwitch &&
              (int)KWFEX_INV_FLUSH_ALL == (int)WafexExternalInvFlushAll &&
              (int)KWFEX_INV_FLUSH_RANGE == (int)WafexExternalInvFlushRange &&
              (int)KWFEX_INV_WRITABLE_ALIAS == (int)WafexExternalInvWritableAlias &&
              (int)KWFEX_INV_KERNEL_WRITE == (int)WafexExternalInvKernelWrite &&
              (int)KWFEX_INV_OVERFLOW == (int)WafexExternalInvOverflow,
              "invalidation kind numbering is part of the C1 ABI");
static_assert(sizeof(struct kwfex_glue_cursor) == sizeof(struct kwfex_inv_cursor),
              "glue cursor must remain the H3 cursor");
#endif
#if defined(__cplusplus) && __has_include("ExternalDispatchBridge.h")
#include <type_traits>
#include "ExternalDispatchBridge.h"
static_assert(std::is_same_v<WafexSnapshotBlock, WafexSnapshotBlock> &&
              std::is_convertible_v<WafexSnapshotBlock, WafexSnapshotBlock>,
              "callable-value type comes from the shared dispatch ABI");
#endif
#if defined(__cplusplus)
namespace kwfex {

// Type-safe C++ wrappers over the glue C ABI (closes the external-abi
// mismatch risk: SLOT_OK == 0 means success, out params are cleared on any
// failure, and no function-pointer casts are involved anywhere). These are
// the entry points wafex's ExternalCodeCache adapter should call; the C
// wrappers above remain the ABI surface C2's cpu_backend.c consumes.

inline bool install_module(const void *wasm_bytes, uint64_t len,
                           uint64_t *out_handle, WafexSnapshotBlock *out_fn,
                           uint64_t *out_table_slot) {
    // kwfex_glue_install_module clears *out_handle/*out_fn on entry and rolls
    // the slot back to its trapping stub on any failure, so a failed install
    // leaks nothing and leaves no stale callable behind.
    return kwfex_glue_install_module(wasm_bytes, len, out_handle,
                                     out_fn, out_table_slot) == SLOT_OK;
}
inline bool resolve_handle(uint64_t handle, WafexSnapshotBlock *out_fn) {
    return kwfex_glue_resolve_handle(handle, out_fn) == SLOT_OK;
}
inline bool release_module(uint64_t handle) {
    return kwfex_glue_release_module(handle) == SLOT_OK;
}
inline uint32_t release_module_batch(const uint64_t *handles, uint32_t count) {
    uint32_t released = 0;
    return kwfex_glue_release_module_batch(handles, count, &released) == SLOT_OK
               ? released
               : 0u;
}
inline bool release_all(void) {
    return kwfex_glue_release_all() == SLOT_OK;
}
struct PollResult {
    uint32_t count;
    bool overflowed;         // Consumer must drop its whole cache and re-sync.
    bool need_data_flush;    // A frame-aware flush was requested.
    uint64_t as_id;
    uint64_t code_gen;
};
inline PollResult poll_invalidation(struct kwfex_mm_tracker *tracker,
                                    struct kwfex_glue_cursor *cursor,
                                    struct kwfex_glue_event *out_events,
                                    uint32_t max_events) {
    PollResult r{};
    int overflowed = 0;
    uint32_t need_flush = 0;
    kwfex_glue_poll_invalidation(tracker, cursor, out_events, max_events,
                                 &r.count, &overflowed, &r.as_id,
                                 &r.code_gen, &need_flush);
    r.overflowed = overflowed != 0;
    r.need_data_flush = need_flush != 0;
    return r;
}

static_assert(SLOT_OK == 0,
              "type-safe wrappers compare against SLOT_OK == 0 as success");

} // namespace kwfex
#endif // __cplusplus

#endif // kwfex_glue.h
