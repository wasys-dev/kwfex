/* SPDX-License-Identifier: MIT
 * Z2 W595: Strictly diagnostic-only, default-OFF per-(asid, pc) eviction-reason
 * accounting for kwfex Track B. Never modifies any cache, eviction, or
 * invalidation decision and introduces zero required host imports.
 */
#ifndef KWFEX_Z2_EVICTION_DIAG_H
#define KWFEX_Z2_EVICTION_DIAG_H

#include <stdint.h>

#ifndef Z2_EVICT_HANDLE_CAP
#define Z2_EVICT_HANDLE_CAP 65536u
#endif

#ifndef Z2_EVICT_HIST_SETS
#define Z2_EVICT_HIST_SETS 16384u
#endif

#define Z2_EVICT_HIST_WAYS 4u
#define Z2_EVICT_HIST_CAP (Z2_EVICT_HIST_SETS * Z2_EVICT_HIST_WAYS)
#define Z2_EVICT_PENDING_CAP 4096u

#define Z2_EVICT_STATS_LEN 32u
#define Z2_EVICT_META_LEN 8u
#define Z2_EVICT_SYNC_STATS_LEN 24u
#define Z2_EVICT_CG_NRS_LEN 16u
#define Z2_EVICT_AUDIT_STATS_LEN 8u

/* Primary mutually exclusive absence reasons reported at each install_block. */
enum z2_evict_absence {
    Z2_ABS_FIRST_COMPILE = 0u,
    Z2_ABS_AFTER_FULL_FLUSH = 1u,
    Z2_ABS_AFTER_SET_CONFLICT = 2u,
    Z2_ABS_AFTER_INVALIDATION = 3u,
    Z2_ABS_OTHER_OR_TRANSIENT = 4u,
};

/* Last-known eviction/retirement cause stored per (asid, pc) history entry. */
enum z2_evict_last_reason {
    Z2_LR_NONE = 0u,
    Z2_LR_LIVE = 1u,

    Z2_LR_FLUSH_RELEASE_ALL = 10u,
    Z2_LR_FLUSH_ALL_EVENT = 11u,
    Z2_LR_FLUSH_UNBIND_ALL = 12u,
    Z2_LR_FLUSH_OVERFLOW = 13u,
    Z2_LR_FLUSH_DATA_CACHE = 14u,
    Z2_LR_FLUSH_UNTAGGED = 15u,

    Z2_LR_INVAL_PHYS_RANGE = 20u,
    Z2_LR_INVAL_VA_RANGE = 21u,
    Z2_LR_INVAL_KWRITE = 22u,
    Z2_LR_INVAL_WRITABLE_ALIAS = 23u,
    Z2_LR_INVAL_STALE_REPLACE = 24u,

    Z2_LR_CONFLICT_INSTALL_EVICT = 30u,

    Z2_LR_OTHER_TRANSIENT = 40u,
    Z2_LR_OTHER_ROLLBACK = 41u,
    Z2_LR_OTHER_UNKNOWN = 42u,
};

/* Active release scope around Wafex cache callbacks. */
enum z2_evict_scope {
    Z2_SCOPE_NONE = 0u,
    Z2_SCOPE_PHYS_INVAL = 1u,
    Z2_SCOPE_SYNC_INVAL = 2u,
    Z2_SCOPE_INSTALL = 3u,
    Z2_SCOPE_RELEASE_ALL = 4u,
};

/* Fixed uint64_t[32] layout returned by kwfex_abi10_evict_diag_stats(). */
enum z2_evict_stat_idx {
    Z2_ES_ENABLED = 0u,
    Z2_ES_TOTAL_INSTALL_CALLS = 1u,
    Z2_ES_TOTAL_INSTALL_OK = 2u,
    Z2_ES_TOTAL_INSTALL_FAIL = 3u,
    Z2_ES_TOTAL_REPEAT_PC_COMPILES = 4u,
    Z2_ES_FIRST_COMPILE = 5u,
    Z2_ES_AFTER_FULL_FLUSH = 6u,
    Z2_ES_AFTER_SET_CONFLICT = 7u,
    Z2_ES_AFTER_INVALIDATION = 8u,
    Z2_ES_OTHER_OR_TRANSIENT = 9u,
    Z2_ES_FIRST_OTHER_ASID_SEEN = 10u,
    Z2_ES_FLUSH_SUB_RELEASE_ALL = 11u,
    Z2_ES_FLUSH_SUB_FLUSH_ALL_EVENT = 12u,
    Z2_ES_FLUSH_SUB_UNBIND_ALL = 13u,
    Z2_ES_FLUSH_SUB_OVERFLOW = 14u,
    Z2_ES_FLUSH_SUB_DATA_CACHE = 15u,
    Z2_ES_FLUSH_SUB_UNTAGGED_FLUSH = 16u,
    Z2_ES_INVAL_SUB_PHYS_RANGE = 17u,
    Z2_ES_INVAL_SUB_VA_RANGE = 18u,
    Z2_ES_INVAL_SUB_KWRITE = 19u,
    Z2_ES_INVAL_SUB_WRITABLE_ALIAS = 20u,
    Z2_ES_INVAL_SUB_STALE_REPLACE = 21u,
    Z2_ES_CONFLICT_SUB_INSTALL_EVICT = 22u,
    Z2_ES_CONFLICT_SUB_SLOT_FULL = 23u,
    Z2_ES_OTHER_SUB_TRANSIENT_REPEAT = 24u,
    Z2_ES_OTHER_SUB_ROLLBACK = 25u,
    Z2_ES_OTHER_SUB_LIVE_OVERWRITE = 26u,
    Z2_ES_OTHER_SUB_UNKNOWN_RELEASE = 27u,
    Z2_ES_TOTAL_RELEASES = 28u,
    Z2_ES_TOTAL_PERSISTENT_INSTALLS = 29u,
    Z2_ES_TOTAL_TRANSIENT_INSTALLS = 30u,
    Z2_ES_DIAG_HISTORY_OVERFLOWS = 31u,
};

/* Fixed uint64_t[8] layout returned by kwfex_abi10_evict_diag_meta(). */
enum z2_evict_meta_idx {
    Z2_EM_VERSION = 0u,
    Z2_EM_HANDLE_CAP = 1u,
    Z2_EM_HIST_CAP = 2u,
    Z2_EM_HANDLE_OOB = 3u,
    Z2_EM_HANDLE_STALE_MISMATCH = 4u,
    Z2_EM_MIXED_FLUSH_AND_INVAL = 5u,
    Z2_EM_PENDING_OVERFLOWS = 6u,
    Z2_EM_LIVE_TRACKED = 7u,
};

/* Fixed uint64_t[24] layout returned by kwfex_abi10_evict_diag_sync_stats().
 * Tracks EXACT retired block counts inside SyncInvalidation (NOT 64-handle
 * release chunks), explicitly splitting overflow, drain cap, code_gen
 * mismatch, apply_event, and exec/exit vs intra-command lifecycle.
 */
enum z2_evict_sync_stat_idx {
    Z2_SS_TOTAL_RETIRED_FLUSH_ALL = 0u,
    Z2_SS_RETIRED_POLL_OVERFLOW = 1u,
    Z2_SS_RETIRED_DRAIN_CAP = 2u,
    Z2_SS_RETIRED_CG_KWRITE_WILDCARD = 3u,
    Z2_SS_RETIRED_CG_FLUSH_ALL = 4u,
    Z2_SS_RETIRED_CG_RING_OVERFLOW = 5u,
    Z2_SS_RETIRED_CG_OTHER = 6u,
    Z2_SS_RETIRED_APPLY_EVENT_FLUSH = 7u,
    Z2_SS_RETIRED_RANGE_INVAL = 8u,
    Z2_SS_RETIRED_PHYS_INVAL = 9u,
    Z2_SS_RETIRED_LIFECYCLE_EXEC_EXIT = 10u,
    Z2_SS_RETIRED_LIFECYCLE_INTRA_CMD = 11u,
    Z2_SS_SYNC_CALLS_WITH_D_FA = 12u,
    Z2_SS_MAX_SINGLE_D_FA = 13u,
    Z2_SS_EV_KWRITE_WILDCARD_PFN0 = 14u,
    Z2_SS_EV_KWRITE_TARGETED_PFN = 15u,
    Z2_SS_EV_KWRITE_REBINDABLE = 16u,
    Z2_SS_EV_FLUSH_ALL = 17u,
    Z2_SS_EV_UNBIND_ALL = 18u,
    Z2_SS_EV_AS_SWITCH = 19u,
    Z2_SS_EV_OVERFLOW = 20u,
    Z2_SS_EV_FLUSH_RANGE = 21u,
    Z2_SS_EV_WRITABLE_ALIAS = 22u,
    Z2_SS_POLL_OVERFLOW_EVENTS = 23u,
};

/* Fixed uint64_t[16] layout returned by kwfex_abi10_evict_diag_cg_nrs().
 * Attributes SyncInvalidation flush_all_evictions counts to the last syscall NR
 * (exact on single-cause windows, heuristic on mixed batches) and records
 * exec_pfn_overflowed (coverage_unknown, NOT proven code overlap).
 */
enum z2_evict_cg_nr_idx {
    Z2_CN_DFA_IOCTL_16 = 0u,
    Z2_CN_DFA_VFORK_58 = 1u,
    Z2_CN_DFA_CLONE_56_435 = 2u,
    Z2_CN_DFA_EXECVE_59 = 3u,
    Z2_CN_DFA_EXIT_60_231 = 4u,
    Z2_CN_DFA_SYSINFO_99 = 5u,
    Z2_CN_DFA_NANOSLEEP_35 = 6u,
    Z2_CN_DFA_OTHER = 7u,
    Z2_CN_DFA_KWRITE_COVERAGE_UNKNOWN = 8u,
    Z2_CN_DFA_KWRITE_TABLE_INTACT_OR_UNK = 9u,
    Z2_CN_POLL_OVERFLOW_MAX_BATCH = 10u,
    Z2_CN_POLL_CALLS_IN_SYNC_MAX = 11u,
    Z2_CN_CG_BUMP_KWRITE_WILDCARD = 12u,
    Z2_CN_CG_BUMP_FLUSH_ALL = 13u,
    Z2_CN_CG_BUMP_OVERFLOW = 14u,
    Z2_CN_SYNC_CALLS_TOTAL = 15u,
};

/* Fixed uint64_t[8] layout returned by kwfex_abi10_evict_diag_audit_stats().
 * Explicitly separates single-cause exact SyncInvalidation windows from mixed
 * batches and tracks coverage_unknown (exec_pfn_overflowed != 0) explicitly.
 * Invariants:
 *   SINGLE_CAUSE_WINDOWS + MIXED_BATCH_WINDOWS == Z2_SS_SYNC_CALLS_WITH_D_FA
 *   SINGLE_CAUSE_RETIRED + MIXED_BATCH_RETIRED == Z2_SS_TOTAL_RETIRED_FLUSH_ALL
 */
enum z2_evict_audit_stat_idx {
    Z2_AS_SINGLE_CAUSE_WINDOWS = 0u,
    Z2_AS_SINGLE_CAUSE_RETIRED = 1u,
    Z2_AS_MIXED_BATCH_WINDOWS = 2u,
    Z2_AS_MIXED_BATCH_RETIRED = 3u,
    Z2_AS_MIXED_MULTI_TRIGGER_WINDOWS = 4u,
    Z2_AS_MIXED_MULTI_NR_WINDOWS = 5u,
    Z2_AS_COVERAGE_UNKNOWN_WINDOWS = 6u,
    Z2_AS_COVERAGE_UNKNOWN_RETIRED = 7u,
};

uint32_t z2_evict_diag_is_enabled(void);
uint32_t z2_evict_diag_set_enabled(uint32_t enabled);
void z2_evict_diag_reset(void);
const uint64_t *z2_evict_diag_stats(void);
const uint64_t *z2_evict_diag_meta(void);
const uint64_t *z2_evict_diag_sync_stats(void);
const uint64_t *z2_evict_diag_cg_nrs(void);
const uint64_t *z2_evict_diag_audit_stats(void);

void z2_evict_diag_on_poll_event(uint32_t inv_kind);
void z2_evict_diag_on_poll_event_ex(uint32_t inv_kind, uint64_t phys_pfn);
void z2_evict_diag_on_poll_batch_end(uint32_t batch_count, int overflowed);
void z2_evict_diag_on_poll_overflow(void);
void z2_evict_diag_note_untagged_flush(void);
void z2_evict_diag_note_data_cache_flush(void);
void z2_evict_diag_note_slot_full(void);
void z2_evict_diag_note_syscall_nr(uint64_t nr);

void z2_evict_diag_scope_begin(uint32_t scope);
void z2_evict_diag_scope_end(void);
void z2_evict_diag_on_release_batch(const uint64_t *handles, uint32_t count);
void z2_evict_diag_on_release_all(void);
void z2_evict_diag_sync_begin(uint64_t last_code_gen, uint64_t last_as_id);
void z2_evict_diag_sync_end(uint64_t d_flush_all, uint64_t d_range_inval,
                            uint64_t d_phys_inval);
void z2_evict_diag_sync_end_ex(uint64_t d_flush_all, uint64_t d_range_inval,
                               uint64_t d_phys_inval, uint64_t new_code_gen,
                               uint64_t new_as_id, uint32_t exec_pfn_overflowed);

void z2_evict_diag_on_install_enter(uint64_t as_id, uint64_t pc);
void z2_evict_diag_on_install_exit(uint64_t as_id, uint64_t pc,
                                   int install_rc, uint64_t handle,
                                   uint32_t persistent, uint32_t limit,
                                   uint64_t d_stale_replaces,
                                   uint64_t d_rollbacks);

#endif
