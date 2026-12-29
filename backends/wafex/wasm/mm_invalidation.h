// SPDX-License-Identifier: MIT
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
// Experimental single-CPU signal return policy. Stats: schema, enabled,
// attempts, validated returns, conservative fallbacks.
extern uint64_t kwfex_signal14_stats[5];
void kwfex_mm_set_signal14_targeted(uint32_t enabled);
#endif
int kwfex_mm_targeted_invalidation_enabled(void);

// Single-vCPU conservative Linux mapping-change and code-page invalidation
// tracker for the ExternalMM backend.
//
// Contract summary (for CodeCache / Dispatcher consumers):
//   - Every distinct address-space lifetime receives a monotonic non-zero
//     as_id = (monotonically increasing counter) paired with (pgd_pa, as_gen).
//     Switching away from a PGD and later back (including after mm teardown
//     and physical PGD page reuse) always assigns a new as_id and as_gen.
//   - code_gen is the precise event sequence. coarse_code_gen advances only
//     when consumers must flush their whole cache; targeted range/PFN events
//     retain their sequence and are delivered for precise invalidation.
//   - A bounded ring buffer records recent events. Consumers poll with a
//     kwfex_inv_cursor; on AS change or ring overflow, the consumer receives
//     overflowed=1 and must conservatively invalidate all cached code.
//   - Scope: single-vCPU only. SMP TLB shootdowns are out of scope.

#define KWFEX_MM_PAGE_SIZE     4096ULL
#define KWFEX_MM_PAGE_MASK     (~(KWFEX_MM_PAGE_SIZE - 1ULL))
#define KWFEX_INV_RING_CAP     4096u // Power of 2 (sized for Blender FlushRange bursts; Z3 W98a).
#define KWFEX_INV_RING_MASK    (KWFEX_INV_RING_CAP - 1u)
// Exec/write PFN tables are open-addressed hashes sized for real guests
// (Python 3 ~1.5-3k code pages; Blender ~10k+ hot pages). Beyond 3/4 fill the
// tracker fails closed (exec_pfn_overflowed / active_write_overflowed), so a
// table too small degrades to conservative single-stepping, never unsoundness.
// Overridable per build with -DKWFEX_EXEC_PFN_CAP=... (power of two).
#ifndef KWFEX_EXEC_PFN_CAP
#define KWFEX_EXEC_PFN_CAP     16384u  // Power of 2.
#endif
#define KWFEX_EXEC_PFN_MASK    (KWFEX_EXEC_PFN_CAP - 1u)
#ifndef KWFEX_WRITE_PFN_CAP
#define KWFEX_WRITE_PFN_CAP    16384u  // Power of 2.
#endif
#define KWFEX_WRITE_PFN_MASK   (KWFEX_WRITE_PFN_CAP - 1u)
#define KWFEX_SYSCALL_MAX_CHECK_PAGES 256u
#define KWFEX_MT_UNMAPPED_VA_CAP      256u
#define KWFEX_MT_PGD_CAP              64u
#define KWFEX_TOP_NR_DIAG_CAP         8u
#define KWFEX_SIGFRAME_CHECK_BYTES    16384ULL

// ExternalMM MTrack ABI v1 is runtime opt-in. Every missing proof, table
// overflow, or generation exhaustion leaves the mapping transient.
#ifndef KWFEX_MTRACK_PAGE_CAP
#define KWFEX_MTRACK_PAGE_CAP         256u
#endif
#define KWFEX_MTRACK_PAGE_TRANSIENT   0u
#define KWFEX_MTRACK_PAGE_CODE_GUARD  (1u << 0)
#define KWFEX_MTRACK_PAGE_WRITE_PENDING (1u << 1)

// Diagnostic-only MTrack begin reasons; these are not wire ABI values.
enum kwfex_mtrack_begin_path_reason {
    KWFEX_MTRACK_BEGIN_PATH_NONE = 0,
    KWFEX_MTRACK_BEGIN_PATH_INVALID_INPUT = 1,
    KWFEX_MTRACK_BEGIN_PATH_TOO_MANY_PAGES = 2,
    KWFEX_MTRACK_BEGIN_PATH_MALFORMED_DESC = 3,
    KWFEX_MTRACK_BEGIN_PATH_NO_GUARD = 4,
    KWFEX_MTRACK_BEGIN_PATH_PENDING = 5,
    KWFEX_MTRACK_BEGIN_PATH_ASID_OR_HOOK = 6,
    KWFEX_MTRACK_BEGIN_PATH_PFN_MISMATCH = 7,
    KWFEX_MTRACK_BEGIN_PATH_MAPPING_GEN_MISMATCH = 8,
    KWFEX_MTRACK_BEGIN_PATH_CONTENT_GEN_MISMATCH = 9,
    KWFEX_MTRACK_BEGIN_PATH_MAPPING_REVALIDATE = 10,
    KWFEX_MTRACK_BEGIN_PATH_TRACKER_REJECTED = 11,
    KWFEX_MTRACK_BEGIN_PATH_RETRY_ARMED = 12,
    KWFEX_MTRACK_BEGIN_PATH_CROSS_PAGE_VALIDATE = 13,
    KWFEX_MTRACK_BEGIN_PATH_CROSS_PAGE_MAPPING = 14,
    KWFEX_MTRACK_BEGIN_PATH_CROSS_PAGE_REJECTED = 15,
    KWFEX_MTRACK_BEGIN_PATH_CROSS_PAGE_TRANSIENT = 16,
    KWFEX_MTRACK_BEGIN_PATH_ACTIVE_WRITER_TRANSIENT = 17
};

enum kwfex_mtrack_tracker_begin_reject_reason {
    KWFEX_MTRACK_TRACKER_REJECT_NONE = 0,
    KWFEX_MTRACK_TRACKER_REJECT_INPUT = 1,
    KWFEX_MTRACK_TRACKER_REJECT_TARGET = 2,
    KWFEX_MTRACK_TRACKER_REJECT_TOKEN = 3,
    KWFEX_MTRACK_TRACKER_REJECT_ALIAS_COUNT = 4,
    KWFEX_MTRACK_TRACKER_REJECT_ALIAS_STATE = 5,
    KWFEX_MTRACK_TRACKER_REJECT_GENERATION = 6,
    KWFEX_MTRACK_TRACKER_REJECT_INVALIDATE = 7,
    // Subreasons for REJECT_TARGET, kept separate in the diagnostics word so
    // an opt-in Linux probe can identify a failed predicate without relaxing
    // any target validation.
    KWFEX_MTRACK_TRACKER_REJECT_TARGET_MISSING = 8,
    KWFEX_MTRACK_TRACKER_REJECT_TARGET_PFN = 9,
    KWFEX_MTRACK_TRACKER_REJECT_TARGET_MAPPING_GEN = 10,
    KWFEX_MTRACK_TRACKER_REJECT_TARGET_CONTENT_GEN = 11,
    KWFEX_MTRACK_TRACKER_REJECT_TARGET_NOT_GUARDED = 12,
    KWFEX_MTRACK_TRACKER_REJECT_TARGET_SPAN = 13,
    KWFEX_MTRACK_TRACKER_REJECT_TARGET_PROOF = 14,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_TRACKER = 15,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_DISABLED = 16,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_FAIL_CLOSED = 17,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_RING_LOST = 18,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_BARRIER = 19,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_WRITER_HOOKS = 20,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_PGD_MULTI = 21,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_UNSAFE_PENDING = 22,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_PENDING_OVERFLOW = 23,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_EXEC_OVERFLOW = 24,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_ACTIVE_OVERFLOW = 25,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_SYSCALL_PENDING = 26,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_KWSHM = 27,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_ACTIVE_WRITER = 28,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_PENDING_WRITER = 29,
    KWFEX_MTRACK_TRACKER_REJECT_PROOF_FLAGS = 30
};

struct kwfex_mtrack_page_desc_v1 {
    uint64_t asid;
    uint64_t va_page;
    uint64_t phys_pfn;
    uint64_t mapping_gen;
    uint64_t content_gen;
    uint32_t flags;
    uint32_t reserved;
};

enum kwfex_mtrack_mapping_flag {
    KWFEX_MTRACK_MAP_READ     = 1u << 0,
    KWFEX_MTRACK_MAP_WRITABLE = 1u << 1,
    KWFEX_MTRACK_MAP_EXEC     = 1u << 2,
    KWFEX_MTRACK_MAP_KWSHM    = 1u << 3,
    KWFEX_MTRACK_MAP_SHARED   = 1u << 4,
};

enum kwfex_mtrack_proof_flag {
    KWFEX_MTRACK_PROOF_ALIAS_SET_COMPLETE = 1u << 0,
    KWFEX_MTRACK_PROOF_NO_PENDING_WRITER = 1u << 1,
    KWFEX_MTRACK_PROOF_NO_RING_OVERFLOW  = 1u << 2,
};
#define KWFEX_MTRACK_PROOF_REQUIRED \
    (KWFEX_MTRACK_PROOF_ALIAS_SET_COMPLETE | \
     KWFEX_MTRACK_PROOF_NO_PENDING_WRITER | \
     KWFEX_MTRACK_PROOF_NO_RING_OVERFLOW)

enum kwfex_mtrack_writer_hook {
    KWFEX_MTRACK_WRITER_UACCESS      = 1u << 0,
    KWFEX_MTRACK_WRITER_CLEAR_USER   = 1u << 1,
    KWFEX_MTRACK_WRITER_COPY_PAGE    = 1u << 2,
    KWFEX_MTRACK_WRITER_FUTEX        = 1u << 3,
    KWFEX_MTRACK_WRITER_ITER_BVEC    = 1u << 4,
    KWFEX_MTRACK_WRITER_PROCESS_VM   = 1u << 5,
    KWFEX_MTRACK_WRITER_KWSHM        = 1u << 6,
};
#define KWFEX_MTRACK_WRITER_ALL ((1u << 7) - 1u)

typedef int (*kwfex_mtrack_invalidate_fn)(void *opaque, uint64_t phys_pfn);

struct kwfex_mtrack_page_entry {
    struct kwfex_mtrack_page_desc_v1 desc;
    uint64_t token;
    uint64_t write_va;
    uint32_t mapping_flags;
    uint32_t proof_flags;
    uint32_t alias_count;
    uint32_t write_len;
    uint8_t occupied;
    uint8_t _pad[7];
};

// Diagnostic-only MT blocking-write / clone3 fail-closed reason bits (C2 W98).
enum kwfex_mt_diag_reason {
    KWFEX_MT_DIAG_STICKY_UNSAFE      = 0,
    KWFEX_MT_DIAG_SAW_UNMAPPED       = 1,
    KWFEX_MT_DIAG_SAW_EXEC           = 2,
    KWFEX_MT_DIAG_OVER_MAX_PAGES     = 3,
    KWFEX_MT_DIAG_UNMAPPED_CAP       = 4,
    KWFEX_MT_DIAG_MT_PFN_OVERFLOW    = 5,
    KWFEX_MT_DIAG_EXIT_TIME          = 6,
    KWFEX_MT_DIAG_CLONE3_BAD_ARGS    = 7,
    KWFEX_MT_DIAG_CLONE3_UNMAPPED    = 8,
    KWFEX_MT_DIAG_CLONE3_EXEC        = 9,
    KWFEX_MT_DIAG_CLONE3_BAD_FLAGS   = 10,
    KWFEX_MT_DIAG_CLONE3_OVERFLOW    = 11,
    KWFEX_MT_DIAG_CLONE3_NARROWED    = 12,
    KWFEX_MT_DIAG_UNMAPPED_COMPACTED = 13,
    KWFEX_MT_DIAG_REASON_COUNT       = 14,
};

struct kwfex_nr_count {
    uint64_t nr;
    uint64_t count;
};

enum kwfex_inv_kind {
    KWFEX_INV_NONE           = 0,
    KWFEX_INV_AS_SWITCH      = 1,
    KWFEX_INV_FLUSH_ALL      = 2,
    KWFEX_INV_FLUSH_RANGE    = 3,
    KWFEX_INV_WRITABLE_ALIAS = 4,
    KWFEX_INV_KERNEL_WRITE   = 5,
    KWFEX_INV_OVERFLOW            = 6,
    KWFEX_INV_UNBIND_ALL_MAPPINGS = 7, // Matches WafexExtCacheInvUnbindAllMappings (C1 W78).
    KWFEX_INV_KERNEL_WRITE_REBINDABLE = 8, // Matches WafexExtCacheInvKernelWriteRebindable (C3 W148 / C2 W103).
};

// C2 W168: diagnostic-only mutually exclusive invalidation/unbind reason buckets
// (never alters any soundness guard or invalidation decision).
enum kwfex_inv_reason {
    KWFEX_INV_REASON_PURE_UNBIND_PGD   = 0, // Explicit unbind or proven fork(57)/clone(!CLONE_VM)/exit(60)/exit_group(231)
    KWFEX_INV_REASON_VFORK_SHARED_MM   = 1, // vfork(58), clone(CLONE_VM), clone3(435), or active pgd_multithreaded
    KWFEX_INV_REASON_WAIT4             = 2, // wait4(61) flush / wildcard
    KWFEX_INV_REASON_KWRITE_RANGE      = 3, // Targeted physical-PFN kernel write range
    KWFEX_INV_REASON_KWRITE_WILDCARD   = 4, // Wildcard kernel write (pfn=0; overflow/unknown/rebindable)
    KWFEX_INV_REASON_RANGE_UPGRADE     = 5, // flush_tlb_range() wrap/empty upgraded to FLUSH_ALL
    KWFEX_INV_REASON_UNSAFE_PENDING_WR = 6, // Blocked from pure unbind by sticky unsafe write / MT overflow / untagged flush
    KWFEX_INV_REASON_UNKNOWN_FULL      = 7, // Unknown/unclassified conservative FLUSH_ALL or host_reset
    KWFEX_INV_REASON_EXEC_HARD_FALLBACK = 8, // execve(59)/execveat(322) full flush or syscall-return wildcard
    KWFEX_INV_REASON_SCOPED_TLB_MM     = 9, // Proven flush_tlb_mm for the active mm/ASID
    KWFEX_INV_REASON_COUNT             = 10,
};

// Adapter-side diagnostic classes for failed cross-ASID cache reuse. The
// coarse-generation bucket counts Wafex entries evicted when the global code
// generation changes; the remaining buckets count failed snapshot lookup
// callbacks observed by kwfex. They do not alter cache policy.
enum kwfex_cache_rebind_reject_reason {
    KWFEX_CACHE_REBIND_REJECT_COARSE_GENERATION = 0,
    KWFEX_CACHE_REBIND_REJECT_PFN_UNAVAILABLE   = 1,
    KWFEX_CACHE_REBIND_REJECT_WRITE_OR_PERM     = 2,
    KWFEX_CACHE_REBIND_REJECT_OTHER             = 3,
    KWFEX_CACHE_REBIND_REJECT_COUNT             = 4,
};
uint32_t kwfex_mm_classify_rebind_reject(uint32_t coarse_generation_mismatch,
                                         uint32_t pfn_present,
                                         uint32_t writable_or_permission);

#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
// Experimental counters, cumulative for the kernel instance. Source buckets
// partition hard events; range failures and syscall numbers are subcounts.
enum {
    KWFEX_HD_SCHEMA = 0, KWFEX_HD_TOTAL, KWFEX_HD_FLUSH_ALL, KWFEX_HD_KWRITE,
    KWFEX_HD_HOST_RESET, KWFEX_HD_TLB, KWFEX_HD_SYSCALL_RETURN,
    KWFEX_HD_SYSCALL_ENTRY, KWFEX_HD_REBIND_FALLBACK,
    KWFEX_HD_TLB_REASONS,                         // KWFEX_INV_REASON_COUNT slots
    KWFEX_HD_SYSCALL_NRS = KWFEX_HD_TLB_REASONS + KWFEX_INV_REASON_COUNT,
    KWFEX_HD_SYSCALL_OTHER = KWFEX_HD_SYSCALL_NRS + 512,
    KWFEX_HD_RANGE_FAILURES,                      // overflow, no callback, wrap,
                                                  // too large, unmapped, exec
    KWFEX_HD_IOCTL_REQUESTS = KWFEX_HD_RANGE_FAILURES + 6, // 8 request/count pairs
    KWFEX_HD_IOCTL_REQUEST_CAP = 8,
    KWFEX_HD_IOCTL_REQUEST_OVERFLOW = KWFEX_HD_IOCTL_REQUESTS +
                                      2 * KWFEX_HD_IOCTL_REQUEST_CAP,
    KWFEX_HD_COUNT = KWFEX_HD_IOCTL_REQUEST_OVERFLOW + 1
};
extern uint64_t kwfex_mm_hard_diag[KWFEX_HD_COUNT];
#endif

#if defined(KWFEX_EXEC_TRACE_DIAG) && KWFEX_EXEC_TRACE_DIAG
// Opt-in, bounded trace for fork/exec ordering. This records observations only;
// it is compiled into the public diagnostic kernel and disabled until armed.
#define KWFEX_FORK_EXEC_TRACE_CAP 8192u
enum kwfex_fork_exec_trace_kind {
    KWFEX_FET_INVALIDATION = 1,
    KWFEX_FET_SYSCALL_ENTRY = 2,
    KWFEX_FET_SYSCALL_RETURN = 3,
    KWFEX_FET_EXEC_PFN = 4,
};
struct kwfex_fork_exec_trace_entry {
    uint64_t seq;
    uint64_t as_id;
    uint64_t pgd;
    uint64_t coarse_code_gen;
    uint64_t kind;
    uint64_t detail;
    uint64_t va_start;
    uint64_t va_end;
    uint64_t phys_pfn;
    uint64_t aux;
};
struct kwfex_fork_exec_trace_buffer {
    uint64_t enabled;
    uint64_t count;
    uint64_t overflow;
    uint64_t reserved;
    struct kwfex_fork_exec_trace_entry entries[KWFEX_FORK_EXEC_TRACE_CAP];
};
extern struct kwfex_fork_exec_trace_buffer kwfex_fork_exec_trace;
uintptr_t kwfex_mm_fork_exec_trace_control(uint32_t enabled);
#endif

struct kwfex_inv_event {
    uint64_t seq;       // Tracker code_gen when this event was emitted.
    uint64_t as_id;     // Address-space identity active when emitted.
    uint64_t pgd;       // Active Sv48 PGD physical address.
    uint64_t va_start;  // Page-aligned inclusive start (0 for global events).
    uint64_t va_end;    // Page-aligned exclusive end (~0ULL for global events).
    uint64_t phys_pfn;  // 4 KiB physical frame number when known, else 0.
    uint32_t kind;      // enum kwfex_inv_kind.
    uint32_t _pad;
};

struct kwfex_inv_cursor {
    uint64_t last_seq;
    uint64_t last_as_id;
};

struct kwfex_memory_epoch {
    uint64_t as_id;
    uint64_t as_gen;
    uint64_t pgd;
    uint64_t code_gen;       // Precise event sequence, including targeted events.
    uint64_t coarse_code_gen; // Whole-cache generation; skips targeted events.
};

struct kwfex_exec_pfn_entry {
    uint64_t phys_pfn;
    uint64_t page_gen;
    uint8_t occupied;
    uint8_t writable;
    uint8_t _pad[6];
};

struct kwfex_write_pfn_entry {
    uint64_t phys_pfn;
    uint8_t occupied;
    uint8_t _pad[7];
};

struct kwfex_syscall_record {
    uint64_t nr;
    uint64_t arg0;
    uint64_t arg1;
    uint64_t arg2;
    uint64_t arg3;
    uint64_t arg4;
    uint64_t return_rip;
    uint64_t saved_rsp;
};
struct kwfex_mm_tracker;

// Diagnostic provenance for wildcard kernel-write invalidations. These reason
// codes describe why a write could not be proven to a bounded destination; they
// never select or relax an invalidation policy.
enum kwfex_kwrite_provenance_reason {
    KWFEX_KWRITE_PROV_UNCLASSIFIED = 0,
    KWFEX_KWRITE_PROV_UNRECORDED_SYSCALL = 1,
    KWFEX_KWRITE_PROV_UNHANDLED_SYSCALL = 2,
    KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION = 3,
    KWFEX_KWRITE_PROV_CALLBACK_MISSING = 4,
    KWFEX_KWRITE_PROV_ADDRESS_OVERFLOW = 5,
    KWFEX_KWRITE_PROV_LENGTH_TOO_LARGE = 6,
    KWFEX_KWRITE_PROV_UNMAPPED_DESTINATION = 7,
    KWFEX_KWRITE_PROV_EXEC_OVERLAP = 8,
    KWFEX_KWRITE_PROV_REDIRECTED_RETURN = 9,
    KWFEX_KWRITE_PROV_MT_UNSAFE = 10,
    KWFEX_KWRITE_PROV_TABLE_OVERFLOW = 11,
    KWFEX_KWRITE_PROV_UNKNOWN_IOCTL = 12,
    KWFEX_KWRITE_PROV_UNKNOWN_COMMAND = 13,
    KWFEX_KWRITE_PROV_REBIND_GUARD = 14,
    KWFEX_KWRITE_PROV_REBINDABLE_WILDCARD = 15,
    KWFEX_KWRITE_PROV_EXIT_CLEARTID_GUARD = 16,
    KWFEX_KWRITE_PROV_EXECVE_REPLACED_MM = 17,
};

#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
#define KWFEX_KWRITE_PROVENANCE_CAP 512u
struct kwfex_kwrite_provenance_entry {
    uint64_t seq;
    uint64_t as_id;
    uint64_t coarse_code_gen;
    uint64_t syscall_nr;
    uint64_t args[5]; // Syscall arg0..arg4 captured by this adapter boundary.
    uint64_t reason_code;
    uint64_t inv_kind;
    uint64_t evicted_entries_delta;
    uint64_t superseded_by_seq;
};
struct kwfex_kwrite_provenance_buffer {
    uint64_t schema;
    uint64_t count;
    uint64_t overflow;
    uint64_t reserved;
    struct kwfex_kwrite_provenance_entry entries[KWFEX_KWRITE_PROVENANCE_CAP];
};
extern struct kwfex_kwrite_provenance_buffer kwfex_kwrite_provenance;
void kwfex_mm_note_coarse_evictions(struct kwfex_mm_tracker *t,
                                    uint64_t from_code_gen,
                                    uint64_t to_code_gen,
                                    uint64_t evicted_entries);
#endif

typedef uint64_t (*kwfex_va_to_pfn_fn)(void *opaque, uint64_t va, int *out_valid);
typedef int (*kwfex_read_user_ro_fn)(void *opaque, uint64_t va, void *dst, uint64_t len);

struct kwfex_mm_tracker {
    uint64_t active_pgd;
    uint64_t active_as_gen;
    uint64_t active_as_id;
    uint64_t next_as_id;
    uint64_t code_gen;  // Monotonic invalidation event sequence.
    uint64_t coarse_code_gen; // Whole-cache epoch; targeted events don't bump it.

    uint32_t initialized;
    uint32_t syscall_pending;
    uint32_t syscall_has_record;
    uint32_t syscall_entry_checked; // 1 iff pending MT blocking write passed entry range check & PFN recording.
    uint32_t syscall_user_write_seen; // Kernel reported a user write during this syscall.
    uint32_t verified_tty_no_user_write; // Positive proof from the in-kernel TTY ioctl path.
    uint64_t verified_tty_ioctl_cmd;
    uint32_t pending_clone3_entry_ok; // 1 iff pending clone3(435) passed RO entry parse & PFN validation.
    uint32_t pending_entry_saw_exec;  // 1 iff pending entry check saw exec PFN overlap (must hard-flush 5u).
    uint32_t pending_clone3_saw_exec; // 1 iff pending clone3(435) dest hit exec PFN (must hard-flush 5u).
    uint32_t data_cache_flush_pending; // Order-B: ExternalGuestMemory grant
                                       // cache must be flushed (consumed via
                                       // kwfex_mm_consume_data_cache_flush).
    uint32_t exec_pfn_count;
    uint32_t exec_pfn_overflowed;
    uint32_t active_write_pfn_count;
    uint32_t active_write_overflowed;
    uint32_t pgd_multithreaded; // Set once clone(CLONE_VM)/vfork/clone3 seen on active_pgd (persisted in mt_pgds[]).
    uint32_t pgd_has_unsafe_pending_write; // Sticky per PGD (persisted in unsafe_pgds[] across A->B->A): MT blocking write hit >256 pages or table overflowed.
    uint32_t mt_pending_write_pfn_count;
    uint32_t mt_pending_write_overflowed;
    uint32_t mt_unmapped_va_count;
    uint64_t mt_unmapped_vas[KWFEX_MT_UNMAPPED_VA_CAP]; // Page-aligned VAs unmapped at MT blocking-write entry; rechecked on syscall returns until on_set_pgd.
    uint32_t mt_pgd_count;
    uint32_t mt_pgd_overflowed;
    uint64_t mt_pgds[KWFEX_MT_PGD_CAP]; // Persistent shared-mm PGDs (vfork/CLONE_VM/clone3) surviving A->B->A!
    uint32_t unsafe_pgd_count;
    uint32_t unsafe_pgd_overflowed;
    uint64_t unsafe_pgds[KWFEX_MT_PGD_CAP]; // Persistent PGDs with unsafe pending MT writes surviving A->B->A!

    struct kwfex_syscall_record pending_syscall;

    // Monotonic diagnostic counters (not required for soundness).
    uint64_t count_as_switch;
    uint64_t count_unbind_all;
    uint64_t count_flush_all;
    uint64_t count_flush_range;
    uint64_t count_writable_alias;
    uint64_t count_kernel_write;
    uint64_t count_kwrite_rebindable;
    uint64_t count_syscall_filtered;
    uint64_t count_signal_redirect;
    uint64_t count_signal_redirect_by_nr[5]; // [0]=wait4(61),[1]=rt_sigsuspend(130),[2]=pause(34),[3]=futex(202),[4]=other
    // Diagnostic top-NR histograms (C2 W46; 0 B stack, zero semantic impact):
    struct kwfex_nr_count sig_other_top_nrs[KWFEX_TOP_NR_DIAG_CAP];
    uint64_t sig_other_overflow_count;
    struct kwfex_nr_count kwrite_wildcard_top_nrs[KWFEX_TOP_NR_DIAG_CAP];
    uint64_t kwrite_wildcard_overflow_count;
    // Diagnostic top-arg0 histogram for wildcard prctl(157) options (C2 W107; 0 B stack, zero semantic impact):
    struct kwfex_nr_count prctl_wildcard_top_opts[KWFEX_TOP_NR_DIAG_CAP];
    uint64_t prctl_wildcard_overflow_count;
    uint64_t diag_sc_nr;
    uint64_t diag_sc_arg0;
    uint64_t diag_sc_args[5];
    uint32_t diag_sc_valid;
    uint32_t diag_kwrite_reason;
    uint32_t diag_mt_reason_bits;
    uint64_t diag_mt_reason_counts[KWFEX_MT_DIAG_REASON_COUNT];
    uint64_t count_data_cache_flush;
    uint64_t count_ring_overflow;

    struct kwfex_inv_event ring[KWFEX_INV_RING_CAP];
    // C2 W132: per-AS conservative 1024-bit exec-VA Bloom filter (0 B .bss/.data)
    // and data-page preservation/skip telemetry.
    uint64_t exec_va_bloom[16];
    uint32_t exec_va_bloom_count;
    uint32_t exec_va_bloom_overflowed;
    uint64_t count_kwrite_range_data_kept;
    uint64_t count_flush_range_data_skipped;
    // C2 W168: per-reason invalidation/unbind telemetry buckets (0 B .bss/.data).
    uint64_t count_inv_reason[KWFEX_INV_REASON_COUNT];

    // ExternalMM MTrack ABI v1. All capabilities start disabled; absent
    // complete alias, writer, and Wafex-barrier proofs, descriptors stay
    // transient. This is deliberately separate from targeted invalidation.
    uint32_t mtrack_enabled;
    uint32_t mtrack_wafex_barrier_ready;
    uint32_t mtrack_writer_hooks;
    uint32_t mtrack_page_count;
    uint32_t mtrack_fail_closed;
    uint32_t mtrack_ring_lost;
    uint32_t mtrack_kwshm_exports;
    uint32_t mtrack_reserved;
    uint64_t mtrack_next_mapping_gen;
    uint64_t mtrack_next_content_gen;
    uint64_t mtrack_next_token;
    uint64_t mtrack_arm_count;
    uint64_t mtrack_begin_count;
    uint64_t mtrack_commit_count;
    uint64_t mtrack_reject_count;
    uint64_t mtrack_write_begin_calls;
    uint64_t mtrack_write_commit_calls;
    uint64_t mtrack_write_rejects;
    uint64_t mtrack_write_retries;
    uint64_t mtrack_grants_revoked;
    uint64_t mtrack_transient_count;
    uint64_t mtrack_write_begin_no_guard;
    uint64_t mtrack_write_begin_asid_mismatch;
    uint32_t mtrack_last_write_begin_path_reason;
    uint32_t mtrack_last_tracker_begin_reject_reason;
    struct kwfex_mtrack_page_entry mtrack_pages[KWFEX_MTRACK_PAGE_CAP];

    struct kwfex_exec_pfn_entry exec_pfns[KWFEX_EXEC_PFN_CAP];
    struct kwfex_write_pfn_entry active_write_pfns[KWFEX_WRITE_PFN_CAP];
    struct kwfex_write_pfn_entry mt_pending_write_pfns[KWFEX_WRITE_PFN_CAP];
};

// Initialize or fully reset tracker state (also safe on kw_x86_host_reset).
// Emits KWFEX_INV_FLUSH_ALL with code_gen bumped (preserved across reset if
// previously initialized so live cursors observe the reset).
void kwfex_mm_init(struct kwfex_mm_tracker *t);
void kwfex_mm_host_reset(struct kwfex_mm_tracker *t);

// Snapshot address-space identity, event sequence, and whole-cache generation.
struct kwfex_memory_epoch kwfex_mm_epoch(const struct kwfex_mm_tracker *t);

// Initialize a consumer cursor to the current tracker epoch.
void kwfex_mm_cursor_sync(const struct kwfex_mm_tracker *t,
                          struct kwfex_inv_cursor *cursor);

// Kernel boundary hooks (drive directly from kw_x86_set_pgd / flush_tlb_*).
void kwfex_mm_on_set_pgd(struct kwfex_mm_tracker *t, uint64_t pgd);
void kwfex_mm_on_unbind_all_mappings(struct kwfex_mm_tracker *t);
// True only for the runtime-targeted mode and a known active mm with no
// sticky/unbounded kernel-write state. The kernel callsite must independently
// prove flush_tlb_mm scope before using this predicate.
int kwfex_mm_can_scoped_tlb_mm_unbind(const struct kwfex_mm_tracker *t,
                                      int targeted_enabled,
                                      int untagged_flush_active);
void kwfex_mm_on_scoped_tlb_mm_unbind(struct kwfex_mm_tracker *t);
// Returns 1 iff a flush_tlb_mm() arriving while the pending syscall is active
// is strictly proven to be pure mapping teardown / COW wrprotect (C1 W96):
//   - fork(57) / vfork(58) / non-CLONE_VM clone(56)
//   - exit(60) / exit_group(231) (clear_child_tid emits kw_wrote_user PFN inval;
//     60/231 remain EXCLUDED from Category 1 syscall-return whitelist!)
// Returns 0 on execve/execveat, mprotect/munmap/mremap, unsafe MT state, or unknown.
int kwfex_mm_is_proven_pure_unbind_syscall(const struct kwfex_mm_tracker *t);
enum kwfex_inv_reason kwfex_mm_classify_full_flush_reason(
    const struct kwfex_mm_tracker *t, int untagged_flush_active);
void kwfex_mm_on_flush_tlb_all_reason(struct kwfex_mm_tracker *t,
                                      enum kwfex_inv_reason reason);
void kwfex_mm_on_flush_tlb_all(struct kwfex_mm_tracker *t);
void kwfex_mm_on_flush_tlb_range(struct kwfex_mm_tracker *t,
                                 uint64_t start, uint64_t end);

// Call when exiting guest execution for a Linux syscall (KW_X86_EV_SYSCALL).
// The plain variant forces a fail-closed KWFEX_INV_KERNEL_WRITE on return;
// the _x86 variant records arguments for kwfex_mm_on_syscall_return_x86.
void kwfex_mm_mark_syscall_pending(struct kwfex_mm_tracker *t);
void kwfex_mm_mark_syscall_x86(struct kwfex_mm_tracker *t, uint64_t nr,
                               uint64_t arg0, uint64_t arg1,
                               uint64_t arg2, uint64_t arg3,
                               uint64_t arg4, uint64_t return_rip,
                               uint64_t saved_rsp);
// Same as kwfex_mm_mark_syscall_x86, plus eager entry-time validation for
// blocking user-write syscalls when pgd_multithreaded is set (thread-ID-free).
void kwfex_mm_mark_syscall_x86_checked(struct kwfex_mm_tracker *t, uint64_t nr,
                                       uint64_t arg0, uint64_t arg1,
                                       uint64_t arg2, uint64_t arg3,
                                       uint64_t arg4, uint64_t return_rip,
                                       uint64_t saved_rsp,
                                       kwfex_va_to_pfn_fn va_to_pfn,
                                       void *opaque);
// Extended variant accepting a read-only user-memory reader so clone3(435)
// struct clone_args can be validated and narrowed safely at syscall entry.
void kwfex_mm_mark_syscall_x86_checked_ex(struct kwfex_mm_tracker *t, uint64_t nr,
                                          uint64_t arg0, uint64_t arg1,
                                          uint64_t arg2, uint64_t arg3,
                                          uint64_t arg4, uint64_t return_rip,
                                          uint64_t saved_rsp,
                                          kwfex_va_to_pfn_fn va_to_pfn,
                                          kwfex_read_user_ro_fn read_user_ro,
                                          void *opaque);

// Positive proof emitted only from the pinned kernel's TTY mode ioctl handler
// after a successful TCSETS/TCSETSW/TCSETSF. Rejects stale, shared-mm, or
// already-written syscall contexts. The proof is consumed only by the matching
// syscall return and is cleared on every new syscall entry.
int kwfex_mm_note_tty_ioctl_no_user_write(struct kwfex_mm_tracker *t,
                                          uint64_t request);

// Call on return from a Linux syscall before resuming guest execution.
// When may_write_user is non-zero, emits KWFEX_INV_KERNEL_WRITE and clears
// tracked exec PFNs conservatively (closing raw_copy_to_user / __clear_user).
void kwfex_mm_on_syscall_return(struct kwfex_mm_tracker *t, int may_write_user);

// Fail-closed x86-64 syscall-return invalidation filter.
//   Signal guard: if current_rip != sc->return_rip || current_rsp != sc->saved_rsp,
//     a Linux signal frame was pushed onto the user stack -> fails closed to
//     KWFEX_INV_KERNEL_WRITE (and increments count_signal_redirect).
//   Category 1 (explicit zero-user-write whitelist): skips flush.
//   Category 2 (bounded buffer writes): walks guest pages via va_to_pfn;
//     skips flush only if every page resolves cleanly and misses exec_pfns.
//   Category 3 (all other / unknown / overflow / unmapped): emits
//     KWFEX_INV_KERNEL_WRITE and clears tracked PFNs.
// Returns 1 if KWFEX_INV_KERNEL_WRITE was emitted, 0 if safely skipped.
int kwfex_mm_on_syscall_return_x86(struct kwfex_mm_tracker *t,
                                   const struct kwfex_syscall_record *sc,
                                   int64_t ret_val,
                                   uint64_t current_rip,
                                   uint64_t current_rsp,
                                   kwfex_va_to_pfn_fn va_to_pfn,
                                   void *opaque);

// Fail-closed kernel-write invalidation for an exact PHYSICAL page range:
// emits KWFEX_INV_KERNEL_WRITE carrying [phys_pfn_start, phys_pfn_end)
// (va_start/va_end carry the same span as byte addresses for range
// consumers) and conservatively clears both open-addressed PFN sets. Use for
// host-side stores announced by physical address (kw_x64_code_written).
void kwfex_mm_on_kernel_write_range(struct kwfex_mm_tracker *t,
                                    uint64_t phys_pfn_start,
                                    uint64_t phys_pfn_end);

// ExternalMM MTrack ABI v1 state-machine surface. arm_pfn succeeds only when
// the exact reverse-alias set is supplied and every required writer/Wafex
// capability is enabled. All uncertainty remains transient.
void kwfex_mm_mtrack_set_enabled(struct kwfex_mm_tracker *t, uint32_t enabled);
void kwfex_mm_mtrack_set_wafex_barrier_ready(struct kwfex_mm_tracker *t,
                                              uint32_t ready);
void kwfex_mm_mtrack_set_writer_hooks(struct kwfex_mm_tracker *t,
                                      uint32_t hook_mask);
int kwfex_mm_mtrack_kwshm_export_change(struct kwfex_mm_tracker *t,
                                        int delta);
int kwfex_mm_mtrack_record_mapping(struct kwfex_mm_tracker *t,
                                   uint64_t asid, uint64_t va_page,
                                   uint64_t phys_pfn, uint32_t mapping_flags,
                                   uint32_t proof_flags,
                                   struct kwfex_mtrack_page_desc_v1 *out_desc);
uint32_t kwfex_mm_mtrack_arm_pfn(struct kwfex_mm_tracker *t,
                                 uint64_t phys_pfn,
                                 uint32_t expected_alias_count,
                                 uint32_t proof_flags);
int kwfex_mm_mtrack_describe(const struct kwfex_mm_tracker *t,
                             uint64_t asid, uint64_t va_page,
                             struct kwfex_mtrack_page_desc_v1 *out_desc);
int kwfex_mm_mtrack_write_begin(struct kwfex_mm_tracker *t,
                                uint64_t asid, uint64_t va,
                                uint64_t phys_pfn, uint64_t mapping_gen,
                                uint64_t content_gen, uint32_t store_len,
                                kwfex_mtrack_invalidate_fn invalidate,
                                void *opaque, uint64_t *out_token);
int kwfex_mm_mtrack_write_commit(struct kwfex_mm_tracker *t,
                                 uint64_t token, uint64_t asid,
                                 uint64_t va, uint64_t phys_pfn,
                                 uint64_t mapping_gen, uint32_t written_len);
int kwfex_mm_mtrack_kernel_write_begin(
    struct kwfex_mm_tracker *t, uint64_t phys_pfn_start,
    uint64_t phys_pfn_end, kwfex_mtrack_invalidate_fn invalidate,
    void *opaque);
void kwfex_mm_mtrack_abort_pfn(struct kwfex_mm_tracker *t,
                               uint64_t phys_pfn);
void kwfex_mm_mtrack_unmap(struct kwfex_mm_tracker *t,
                           uint64_t asid, uint64_t va_page);
uint32_t kwfex_mm_mtrack_mark_range_transient(struct kwfex_mm_tracker *t,
                                              uint64_t asid,
                                              uint64_t va_start,
                                              uint64_t va_end);
void kwfex_mm_mtrack_mark_all_transient(struct kwfex_mm_tracker *t,
                                        uint32_t lost_notification);
uint32_t kwfex_mm_mtrack_mapping_changed_pfns(struct kwfex_mm_tracker *t,
                                              uint64_t phys_pfn_start,
                                              uint64_t phys_pfn_end);
void kwfex_mm_mtrack_mapping_changed_all(struct kwfex_mm_tracker *t);

// Call at entry to kw_x86_run. Synchronizes pgd, atomically consumes *flush_all
// (if non-null), and applies the conservative syscall-return barrier if set.
// The _x86 variant uses kwfex_mm_on_syscall_return_x86 when a syscall record
// was saved by kwfex_mm_mark_syscall_x86.
void kwfex_mm_begin_run(struct kwfex_mm_tracker *t, uint64_t pgd,
                        uint32_t *flush_all);
void kwfex_mm_begin_run_x86(struct kwfex_mm_tracker *t, uint64_t pgd,
                            uint32_t *flush_all, int64_t syscall_ret,
                            uint64_t current_rip, uint64_t current_rsp,
                            kwfex_va_to_pfn_fn va_to_pfn, void *opaque);

// Call whenever ExternalGuestMemory's cached data write translations are
// cleared (e.g. on return to Linux / slice entry or after acting on
// out_need_data_cache_flush). Resets active_write_pfns.
void kwfex_mm_on_data_cache_flush(struct kwfex_mm_tracker *t);

// Returns non-zero if a data-cache flush is pending (Order-B writable alias
// recorded since the last consume), clears the pending flag and the tracked
// active write PFNs. The CALLER performs the actual ExternalGuestMemory
// cache flush (e.g. WafexFlushExternalMemoryCache on v1.6+ packages).
int kwfex_mm_consume_data_cache_flush(struct kwfex_mm_tracker *t);

// Record an executable page grant (WafexExecute). Returns effective_writable:
// 1 if the PTE is writable (RWX) OR if phys_pfn is already in
// active_write_pfns (or active_write_overflowed != 0, closing Order-B cached
// write-translation aliases). In either case, emits KWFEX_INV_WRITABLE_ALIAS
// and bumps global code_gen; when triggered by active_write_pfns / overflow,
// also sets *out_need_data_cache_flush = 1 (if non-null) so the caller flushes
// ExternalGuestMemory's write cache before entering JIT.
int kwfex_mm_record_exec(struct kwfex_mm_tracker *t, uint64_t va,
                         uint64_t phys_pfn, int pte_writable,
                         int *out_need_data_cache_flush);

// Record a writable data grant (WafexWrite / WafexReadWrite). Always inserts
// phys_pfn into active_write_pfns (for Order-B detection on later exec), and
// returns 1 if phys_pfn matches a tracked executable PFN (including via a
// different VA alias!) or if the exec-PFN table overflowed (Order-A); emits
// KWFEX_INV_WRITABLE_ALIAS in that case.
int kwfex_mm_record_write(struct kwfex_mm_tracker *t, uint64_t va,
                          uint64_t phys_pfn);

// Query whether phys_pfn is currently tracked as executable or active-writable.
int kwfex_mm_is_exec_pfn(const struct kwfex_mm_tracker *t, uint64_t phys_pfn);
// Returns 1 if [start, end) may overlap any virtual page passed to
// kwfex_mm_record_exec() in the current active_pgd, or if the conservative
// Bloom filter overflowed / range spans > 64 pages. Returns 0 only when
// provably disjoint from all exec VAs in the current AS.
int kwfex_mm_exec_va_may_overlap(const struct kwfex_mm_tracker *t,
                                 uint64_t start, uint64_t end);
uint64_t kwfex_mm_bloom_skip_hits(const struct kwfex_mm_tracker *t);
int kwfex_mm_is_active_write_pfn(const struct kwfex_mm_tracker *t,
                                 uint64_t phys_pfn);
int kwfex_mm_is_mt_pending_write_pfn(const struct kwfex_mm_tracker *t,
                                     uint64_t phys_pfn);

// Drain invalidation events newer than cursor->last_seq in FIFO order.
// Returns the number of events written to out (<= max_events).
// Sets *out_overflowed = 1 (and returns 0) if the address space changed,
// the ring wrapped past cursor->last_seq, or more events remain than
// max_events can hold; in that case the consumer must conservatively drop
// all cached code and re-sync.
uint32_t kwfex_mm_drain_events(struct kwfex_mm_tracker *t,
                               struct kwfex_inv_cursor *cursor,
                               struct kwfex_inv_event *out,
                               uint32_t max_events,
                               int *out_overflowed);

// Same FIFO drain as kwfex_mm_drain_events(), but does NOT treat a benign
// address-space switch (cursor->last_as_id != t->active_as_id) as a ring
// overflow as long as all intervening events (including KWFEX_INV_AS_SWITCH)
// remain intact in the ring buffer. Consumers that handle AS switches via
// switch_address_space() (e.g. Wafex ExternalCodeCache) retain immutable RO
// PFN entries for validated cross-AS rebinding instead of flushing globally.
// Fails closed to *out_overflowed = 1 if last_seq > code_gen or pending >
// KWFEX_INV_RING_CAP.
uint32_t kwfex_mm_drain_events_preserve_as(struct kwfex_mm_tracker *t,
                                           struct kwfex_inv_cursor *cursor,
                                           struct kwfex_inv_event *out,
                                           uint32_t max_events,
                                           int *out_overflowed);

#ifdef __cplusplus
}
#endif
