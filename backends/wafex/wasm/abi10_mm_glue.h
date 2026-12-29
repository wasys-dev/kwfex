// SPDX-License-Identifier: MIT
#pragma once

// Track B hybrid ABI 10 glue (x86-exp@81da182, KW_ABI_VERSION 10).
//
// Upstream runs the ARM64 kwemu and the x86_64 kwfex/wafex tasks on ONE
// shared `struct kw_cpu` per CPU: the kernel calls kw_set_pgd /
// kw_flush_tlb_all / kw_flush_tlb_range / kw_host_reset once and BOTH
// execution engines must observe the event (ARM64 kwemu drops its decoded
// blocks and TLB entries; the kwfex adapter drops H3-tracked state, the
// ExternalGuestMemory helper cache and any Mode 0 cached blocks).
//
// This glue is the conflict-free forwarding point:
//   - The kernel keeps calling the plain ABI 10 symbols. On a Track B link
//     the hybrid integration either renames the ARM64 kwemu's own definitions
//     (kwemu_a64_*) inside the libkwemu_hybrid.a archive assembly or links
//     kwemu first and lets these forwarders be defined here — no kernel
//     source patches either way.
//   - The ARM64 kwemu side is reached through caller-registered ops (see
//     kwfex_abi10_isa_ops), never by including GPL headers: everything the
//     glue needs from `struct kw_cpu` (only `phys_base` today) is passed in
//     as plain values, so no GPL definition is copied into MIT code.
//   - Per-CPU adapter state (H3 tracker + cursor) is keyed by the
//     `struct kw_cpu *` identity, never a global scalar, so ARM64 private
//     storage inside kw_cpu is untouched.
//
// kw_x64_code_written / kw_x64_sync deliberately do NOT replace mapping-
// change notifications: code_written only tells consumers that the BYTES in
// a physical range changed (kernel store, page-cache write, checkpoint
// restore) — the VA→PFN mapping itself can still be upended by COW,
// swap-out, mremap or munmap, and those continue to arrive as
// kw_set_pgd / kw_flush_tlb_* events. kw_x64_sync only publishes this
// CPU's stores to other CPUs on atomic builds.

#include <stddef.h>
#include <stdint.h>

#include "mm_invalidation.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_ABI10_VERSION        10u
#ifndef KWFEX_ABI10_MAX_CPUS
#define KWFEX_ABI10_MAX_CPUS       8u
#endif
#define KWFEX_ABI10_PAGE_SIZE      4096u
#define KWFEX_ABI10_PAGE_MASK      4095u

// ABI 10 wire-format event and consumer cursor (layout-identical to C1's
// WafexExternalInvalidationEvent and H3's kwfex_inv_cursor; static parity
// is asserted in kwfex_glue.h when both headers are visible).
struct kwfex_abi10_event {
    uint64_t seq;
    uint64_t as_id;
    uint64_t pgd;
    uint64_t va_start;
    uint64_t va_end;
    uint64_t phys_pfn;
    uint32_t kind;
    uint32_t _pad;
};

struct kwfex_abi10_cursor {
    uint64_t last_seq;
    uint64_t last_as_id;
};

// Drain H3 events newer than *cursor into the ABI 10 wire format. The
// returned code generation is the coarse whole-cache epoch; event seq values
// retain the precise sequence used by the cursor and targeted invalidations.
// Returns the event count; *out_overflowed = 1 means the consumer must
// drop its whole cache and re-sync.
uint32_t kwfex_abi10_poll(struct kwfex_mm_tracker *tracker,
                          struct kwfex_abi10_cursor *cursor,
                          struct kwfex_abi10_event *out_events,
                          uint32_t max_events, uint32_t *out_count,
                          int *out_overflowed, uint64_t *out_as_id,
                          uint64_t *out_code_gen);

// Physical-PFN invalidation hook (wafex/C1 side; mirrors H1's
// WafexExtCacheInvalidatePhysRange). When registered, kernel-side stores
// announced by kw_x64_code_written invalidate cached blocks by PHYSICAL
// page — covering every virtual alias of the written frames — instead of
// by virtual range.
typedef uint32_t (*kwfex_abi10_phys_invalidate_fn)(void *user_data,
                                                   uint64_t phys_pfn_start,
                                                   uint64_t phys_pfn_end);
void kwfex_abi10_set_phys_invalidate_hook(kwfex_abi10_phys_invalidate_fn fn,
                                          void *user_data);

// v1.7 ExternalGuestMemory flushes are frame-addressed. The adapter records
// the last bound dispatcher frame per struct kw_cpu and calls this hook after
// a mapping/code event. The callback is platform glue; cache policy remains
// owned by wafex.
typedef void (*kwfex_abi10_memory_flush_fn)(void *user_data, void *frame);
void kwfex_abi10_set_memory_flush_hook(kwfex_abi10_memory_flush_fn fn,
                                       void *user_data);
void kwfex_abi10_set_frame(void *cpu, void *frame);

// ExternalMM MTrack ABI v1. These additive hooks are default-off and must be
// backed by complete Linux alias/writer proofs and C1's pre-store fast-path
// guard before a mapping can be armed.
enum kwfex_abi10_guard_result {
    KWFEX_ABI10_GUARD_REJECT = 0,
    KWFEX_ABI10_GUARD_RETRY_ONCE = 1,
    KWFEX_ABI10_GUARD_TRANSIENT = 2,
};

// KWFEX's normalized internal access kinds. The C1 wire bridge maps its
// pinned BULK=4 spelling to MEMOP=4; KERNEL=5 is the canonical ABI v1 value
// used by KWFEX-originated writes and accepted by the uint32 wire field.
enum kwfex_mtrack_access_kind {
    KWFEX_MTRACK_ACCESS_SCALAR = 1,
    KWFEX_MTRACK_ACCESS_VECTOR = 2,
    KWFEX_MTRACK_ACCESS_ATOMIC = 3,
    KWFEX_MTRACK_ACCESS_MEMOP = 4,
    KWFEX_MTRACK_ACCESS_KERNEL = 5,
};

enum kwfex_abi10_mtrack_ready_capability {
    KWFEX_MTRACK_READY_COMPILER_MODE_VERIFIED = 1u << 0,
    KWFEX_MTRACK_READY_EXECUTOR_BARRIER_ACTIVE = 1u << 1,
    KWFEX_MTRACK_READY_MAPPING_CALLBACKS_REGISTERED = 1u << 2,
    KWFEX_MTRACK_READY_LINUX_WRITER_HOOKS_VERIFIED = 1u << 3,
};
#define KWFEX_MTRACK_READY_ALL ((1u << 4) - 1u)

int kwfex_abi10_mtrack_access_kind_valid(uint32_t access_kind);

// C2-only frame adapters. The Wafex wire declarations live only in its
// WafexExternalMMMTrack.h; this header deliberately declares no kwfex_code_*
// symbols or Wafex struct/enum tags.
int kwfex_abi10_mtrack_describe_frame(
    void *frame, uint64_t va_page,
    struct kwfex_mtrack_page_desc_v1 *out_desc);
enum kwfex_abi10_guard_result kwfex_abi10_mtrack_write_begin_frame(
    void *frame, uint64_t asid, uint64_t va, uint64_t phys_pfn,
    uint64_t mapping_gen, uint64_t content_gen, uint32_t store_len,
    uint32_t access_kind, uint64_t *out_token);
enum kwfex_abi10_guard_result kwfex_abi10_mtrack_write_commit_frame(
    void *frame, uint64_t token, uint64_t asid, uint64_t va,
    uint64_t phys_pfn, uint64_t mapping_gen, uint32_t written_len,
    uint32_t access_kind);

void kwfex_abi10_mtrack_set_wafex_capabilities(
    void *cpu, uint32_t capability_mask);
uint32_t kwfex_abi10_mtrack_wafex_capabilities(void *cpu);
uint32_t kwfex_abi10_mtrack_barrier_ready(void *cpu);
// Opt-in activation is called only by the C1 wire-aware backend after it has
// set/read back the executor switch. These helpers re-check the KWFEX-owned
// mapping callbacks and every compiled Linux writer hook before opening the
// barrier. The flags are attestations from that caller, never defaults.
int kwfex_abi10_mtrack_opt_in_ready(void *cpu);
int kwfex_abi10_mtrack_global_opt_in_ready(void);
int kwfex_abi10_mtrack_activate_opt_in(void *cpu,
                                       uint32_t compiler_codegen_enabled,
                                       uint32_t executor_enabled);
typedef int (*kwfex_abi10_mtrack_mapping_validate_fn)(
    void *cpu, uint64_t asid, uint64_t va, uint64_t phys_pfn);
void kwfex_abi10_set_mtrack_mapping_validate_hook(
    kwfex_abi10_mtrack_mapping_validate_fn fn);
void kwfex_abi10_mtrack_enable(void *cpu, uint32_t enabled);
void kwfex_abi10_mtrack_set_wafex_barrier_ready(void *cpu, uint32_t ready);
void kwfex_abi10_mtrack_set_writer_hooks(void *cpu, uint32_t hook_mask);
int kwfex_abi10_mtrack_record_mapping(
    void *cpu, uint64_t asid, uint64_t va_page, uint64_t phys_pfn,
    uint32_t mapping_flags, uint32_t proof_flags,
    struct kwfex_mtrack_page_desc_v1 *out_desc);
uint32_t kwfex_abi10_mtrack_arm_pfn(void *cpu, uint64_t phys_pfn,
                                    uint32_t expected_alias_count,
                                    uint32_t proof_flags);
int kwfex_abi10_mtrack_describe(
    void *cpu, uint64_t asid, uint64_t va_page,
    struct kwfex_mtrack_page_desc_v1 *out_desc);
enum kwfex_abi10_guard_result kwfex_abi10_code_write_begin(
    void *cpu, uint64_t asid, uint64_t va, uint64_t phys_pfn,
    uint64_t mapping_gen, uint64_t content_gen, uint32_t store_len,
    uint32_t access_kind, uint64_t *out_token);
enum kwfex_abi10_guard_result kwfex_abi10_code_write_commit(
    void *cpu, uint64_t token, uint64_t asid, uint64_t va,
    uint64_t phys_pfn, uint64_t mapping_gen, uint32_t written_len,
    uint32_t access_kind);
void kwfex_abi10_mtrack_unmap(void *cpu, uint64_t asid, uint64_t va_page);
// Linux writer hook: host is the linear guest-RAM address of the imminent
// kernel write. Returns only after every overlapping guarded PFN was made
// transient and invalidated; unsafe ranges take the full-flush fallback.
int kwfex_abi10_kernel_write_begin(void *cpu, uint64_t host, uint64_t len);
void kwfex_abi10_mtrack_mapping_changed(void *cpu, uint64_t host,
                                         uint64_t len);
void kwfex_abi10_mtrack_kwshm_export_change(void *cpu, int delta);

// Optional export: pointer to KWFEX_INV_REASON_COUNT cumulative uint64_t counters.
uintptr_t kwfex_abi10_inv_reason_counts(void);

// The other execution engine's ABI 10 entry points (upstream: the ARM64
// kwemu built with -Dkwemu-x86=false). Registered once per link by the
// hybrid integration; unregistered members are skipped so partial Track A
// links (no ARM64 engine) stay sound.
struct kwfex_abi10_isa_ops {
    void (*set_pgd)(void *cpu, uint64_t pgd);
    void (*flush_tlb_all)(void *cpu);
    void (*flush_tlb_range)(void *cpu, uint64_t start, uint64_t end);
    void (*host_reset)(void *cpu);
    void *user_data;
};

// The wafex JIT slot surface (installed via slot_manager's stock-ABI pool).
// Registered to make host_reset and shutdown teardown reach BOTH engines'
// table slots; slot ownership itself is static (distinct stub symbols per
// engine, see ABI10_CONTRACT.md) so no cross-release can occur.
struct kwfex_abi10_slot_ops {
    int (*release_all)(void); // SLOT_OK (0) on success.
    void *user_data;
};

// --- registration -----------------------------------------------------------

// Reset the registry (boot path). Returns the number of CPU slots.
uint32_t kwfex_abi10_init(void);

// Register one shared `struct kw_cpu *` and its linear-memory base
// (`cpu->phys_base`). Returns the CPU slot index, or -1 when full.
int kwfex_abi10_register_cpu(void *cpu, uint64_t phys_base);

// Update the linear-memory base (set again on every kw_host_reset).
int kwfex_abi10_set_phys_base(void *cpu, uint64_t phys_base);

// Attach the other engine's ops (idempotent; last writer wins).
void kwfex_abi10_set_isa_ops(const struct kwfex_abi10_isa_ops *ops);
void kwfex_abi10_set_slot_ops(const struct kwfex_abi10_slot_ops *ops);

// --- ABI 10 forwarders (kernel calls these names on Track B) ----------------

// kw_set_pgd forwarder: ARM64 kwemu TLB drop + kwfex as_id/pgd switch +
// ExternalGuestMemory cache flush.
void kwfex_abi10_set_pgd(void *cpu, uint64_t pgd);

// kw_flush_tlb_all / kw_flush_tlb_range forwarders: ARM64 kwemu flush +
// H3 tracker event drain input + ExternalGuestMemory cache flush.
void kwfex_abi10_flush_tlb_all(void *cpu);
// Called only by the pinned kernel's flush_tlb_mm(mm == kw_loaded_mm) path.
// Keeps the ARM64 full TLB flush and, when targeted mode is enabled and write
// state is clean, unbinds only this KWFEX ASID.
void kwfex_abi10_flush_tlb_mm(void *cpu);
void kwfex_abi10_unbind_all_mappings(void *cpu);
void kwfex_abi10_set_untagged_flush(int active);
void kwfex_abi10_flush_tlb_range(void *cpu, uint64_t start, uint64_t end);

// kw_host_reset forwarder: drops ARM64 kwemu state, re-inits the per-CPU H3
// tracker (preserving the monotonic code_gen), flushes the helper cache and
// releases every wafex table slot (SLOT_OK required, else traps).
void kwfex_abi10_host_reset(void *cpu);

// --- x86 user-mode helpers (ABI 10, x64 section) ---------------------------

// Kernel wrote [host, host + len) of linear memory (copy_to_user, page
// cache, checkpoint restore). Converts the host range to guest PHYSICAL
// pages via the registered phys_base and emits ONE precise
// KWFEX_INV_KERNEL_WRITE event carrying the exact PFN range (clearing
// every tracked exec PFN inside it), calls the registered physical-PFN
// invalidator hook (covering every virtual alias of the written frames)
// and clears the ExternalGuestMemory helper cache once. Physical
// addresses are NEVER passed as virtual FLUSH_RANGE endpoints.
// NOT a mapping-change notification (see file comment).
void kwfex_abi10_code_written(void *cpu, uint64_t host, uint64_t len);

// Positive no-user-write proof from the pinned Linux TTY ioctl path. The
// tracker accepts it only for its matching in-flight ioctl and while the
// existing targeted-invalidation toggle is enabled.
void kwfex_abi10_tty_ioctl_no_user_write(void *cpu, uint64_t request);

// Publish this CPU's stores to other CPUs (atomic builds only); a no-op for
// the single-vCPU adapter besides clearing the helper cache. NOT a
// mapping-change notification (see file comment).
void kwfex_abi10_sync(void *cpu);

// --- slot-ownership partition helpers --------------------------------------

// A closed-open table-index range [lo, hi).
struct kwfex_abi10_slot_range {
    uint32_t lo;
    uint32_t hi;
};

// True when the two ranges do not overlap (ARM64 kwemu stub pool vs wafex
// stub pool). Both engines' stubs are distinct address-taken functions, so
// wasm-ld can never assign the same table index to both; this helper lets
// the adapter assert that invariant at boot.
int kwfex_abi10_slot_ranges_disjoint(const struct kwfex_abi10_slot_range *a,
                                     const struct kwfex_abi10_slot_range *b);

// Per-CPU access for diagnostics/tests (null when unregistered).
struct kwfex_mm_tracker *kwfex_abi10_tracker(void *cpu);

// Monotonic per-kernel hook counts: set_pgd, flush_tlb_all,
// flush_tlb_range, and x64 code_written. Intended for diagnostics.
uintptr_t kwfex_abi10_mm_event_counts(void);
// C2 W139: count of adjacent non-exec flush_tlb_range merges for cpu.
uint64_t kwfex_abi10_coalesced_range_merges(void *cpu);
// C2 W154: flush any pending coalesced non-exec flush_tlb_range for cpu so
// steady-state poll fast paths never observe stale code_gen == last_seq.
// Returns 1 if a pending range was flushed, 0 otherwise.
int kwfex_abi10_flush_pending_range(void *cpu);

#ifdef __cplusplus
}
#endif
