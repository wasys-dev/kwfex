// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>

// Multi-slot WebAssembly JIT module installer (CONTRACTS_V1.md section 2).
// One vCPU, single-threaded, freestanding wasm64. Replaces the single static
// installed slot of test/wafex/dispatch.c with a bounded pool of indirect
// function-table slots that the host binder fills and restores per slot.
//
// A slot is one entry of the module's indirect function table, identified by
// the table index of its own trapping stub. wasm64-clang represents a C
// function pointer as that table index, so the returned function value can be
// cast to the block signature (uint64_t (*)(uint64_t), the WafexSnapshotBlock
// shape) and called: the host swap of the table entry decides what executes.
//
// Host imports (module overridable with -DKWFEX_SLOT_HOST_MODULE="name",
// default "unkernel"), identical to the stock unkernel ABI of
// unkernel include/kw_emu.h and test/wafex/dispatch.c — do not alter:
//   int kw_host_jit_compile(void *bytes, uint64_t len, unsigned slot, unsigned flags);
//     Compile and instantiate bytes, then publish the callable entry at
//     table index slot. Return 0 only after the entry is callable. Return
//     negative only after restoring the trapping stub at that index.
//   void kw_host_jit_free(unsigned slot);
//     Restore the trapping stub at table index slot and drop the instance.
//     Stock unkernel ABI: no result. The manager calls it only after
//     validating a live handle, so binder-side invariant violations are
//     host-observable diagnostics (slot_host.mjs throws and counts them),
//     never return codes.
//
// Eviction handshake with C1: install reports SLOT_FULL when the pool is
// exhausted; C1 releases handles it owns (oldest first is its own policy)
// and retries. kwfex_slot_stats().active is the cheap liveness probe.

enum kwfex_slot_status {
    SLOT_OK = 0,        // Operation completed; pool invariants hold.
    SLOT_FULL = 1,      // Pool exhausted. Caller may evict and retry.
    SLOT_INVALID = 2,   // Stale handle, double release, or bad argument.
    SLOT_HOST_FAIL = 3, // Host compile failed. State was rolled back.
    SLOT_LEAK = 4,      // release_all() invariant check failed.
};

// Counters for the standalone checks in CONTRACTS_V1.md v1.1 section 2.
// installed counts successful installs only; a failed install leaves it
// unchanged.
struct kwfex_slot_stats {
    uint64_t active;
    uint64_t installed;
    uint64_t released;
    uint64_t install_failures;
    uint64_t stale_rejects;
    uint64_t full_rejects;
    uint64_t bad_args;
};

// Compile wasm_bytes/len into a free table slot. Both out params are cleared
// at entry, so no stale value survives any failure. On SLOT_OK write a
// nonzero handle ((uint64_t)gen << 32 | slot_idx + 1, gen is per-slot
// monotonic) and the callable function value. On failure restore the
// trapping stub, bump the slot generation, return the slot to the free list
// and leave installed unchanged.
enum kwfex_slot_status kwfex_slot_install(const void *wasm_bytes, uint64_t len,
                                          uint64_t *out_handle, uintptr_t *out_fn);

// Release one slot. Stale (generation mismatch), double-release, zero and
// out-of-bounds handles are rejected: stale_rejects increments and a live
// slot is never freed.
enum kwfex_slot_status kwfex_slot_release(uint64_t handle);

// Deterministic teardown for process/CPU shutdown. Releases every live slot
// and reports SLOT_OK only when active == 0 and installed == released.
// Idempotent on an empty pool.
enum kwfex_slot_status kwfex_slot_release_all(void);

uint32_t kwfex_slot_active(void);
// Watermark/eviction helper for the CodeCache owner; same as active().
uint32_t kwfex_slot_active_count(void);
uint32_t kwfex_slot_capacity(void);
const struct kwfex_slot_stats *kwfex_slot_stats(void);

// Table index backing pool slot slot_idx (out of bounds traps). The host
// binder validates every install/free against this set.
uintptr_t kwfex_slot_table_fn(uint32_t slot_idx);

// O(1) cached-handle validation for the CodeCache owner and gated direct
// chaining: bounds, exact generation and live status without allocating,
// freeing or moving any counter. *out_fn (when non-null) is cleared first
// and only written on SLOT_OK, so a stale function pointer is never left
// behind on a rejected handle; null out_fn makes it a pure query. Stale,
// double-release, zero and out-of-bounds handles return SLOT_INVALID.
// The block type matches WafexSnapshotBlock (SnapshotExecutor.h); the
// fallback declaration below keeps this header freestanding.
#if defined(__has_include) && __has_include("SnapshotDispatch.h")
#include "SnapshotDispatch.h"
#else
typedef uint64_t (*WafexSnapshotBlock)(uint64_t);
#endif
enum kwfex_slot_status kwfex_slot_resolve(uint64_t handle, WafexSnapshotBlock *out_fn);

// Batch release for epoch/range/address-space invalidation sweeps: releases
// every member and reports how many were still valid in *out_released.
// Stale or double-release members are expected across epochs; they are
// skipped (counted in stale_rejects) without aborting the batch.
enum kwfex_slot_status kwfex_slot_release_batch(const uint64_t *handles, uint32_t count,
                                                uint32_t *out_released);

static inline uint32_t kwfex_slot_of(uint64_t handle) { return (uint32_t)handle - 1; }
static inline uint32_t kwfex_slot_gen(uint64_t handle) { return (uint32_t)(handle >> 32); }
