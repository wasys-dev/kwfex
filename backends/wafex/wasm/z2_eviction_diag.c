/* SPDX-License-Identifier: MIT
 * Z2 W595: Strictly diagnostic-only, default-OFF per-(asid, pc) eviction-reason
 * accounting for kwfex Track B. Pure freestanding C11; zero heap allocation,
 * zero large stack frames (< 128 B per function), zero behavior changes.
 */
#include "z2_eviction_diag.h"

struct z2_evict_handle_entry {
    uint64_t as_id;
    uint64_t pc;
    uint32_t gen;
    uint32_t hist_idx_plus1;
};

struct z2_evict_hist_entry {
    uint64_t as_id;
    uint64_t pc;
    uint32_t last_reason;
    uint32_t flags; /* bit 0: valid */
};

static uint32_t g_enabled;
static uint32_t g_scope;
static uint32_t g_scope_depth;
static uint32_t g_pending_count;
static uint32_t g_last_flush_sub;
static uint32_t g_last_inval_sub;
static uint32_t g_pending_flush_hint;
static uint32_t g_pending_inval_hint;
static uint32_t g_hist_rr_cursor;
static uint32_t g_pc_seen_other_asid;
static uint32_t g_active_install_has_hist;
static uint32_t g_active_install_hist_idx;
static uint64_t g_live_tracked;
static uint64_t g_sync_last_cg0;
static uint64_t g_sync_last_as0;
static uint32_t g_sync_poll_overflow;
static uint32_t g_sync_poll_calls;
static uint32_t g_sync_saw_kw_wildcard;
static uint32_t g_sync_saw_flush_all;
static uint32_t g_sync_saw_overflow_ev;
static uint32_t g_sync_saw_unbind;
static uint32_t g_sync_saw_as_switch;
static uint64_t g_last_syscall_nr;
static uint32_t g_sync_nr_count;
static uint64_t g_sync_first_nr;

static struct z2_evict_handle_entry g_handles[Z2_EVICT_HANDLE_CAP];
static struct z2_evict_hist_entry g_hist[Z2_EVICT_HIST_CAP];
static uint32_t g_pending_hist[Z2_EVICT_PENDING_CAP];
static uint64_t g_stats[Z2_EVICT_STATS_LEN];
static uint64_t g_meta[Z2_EVICT_META_LEN];
static uint64_t g_sync_stats[Z2_EVICT_SYNC_STATS_LEN];
static uint64_t g_cg_nrs[Z2_EVICT_CG_NRS_LEN];
static uint64_t g_audit_stats[Z2_EVICT_AUDIT_STATS_LEN];

/* Must match kwfex_inv_kind values in mm_invalidation.h. */
enum {
    Z2_INV_FLUSH_ALL = 2u,
    Z2_INV_FLUSH_RANGE = 3u,
    Z2_INV_WRITABLE_ALIAS = 4u,
    Z2_INV_KERNEL_WRITE = 5u,
    Z2_INV_OVERFLOW = 6u,
    Z2_INV_UNBIND_ALL = 7u,
    Z2_INV_KERNEL_WRITE_REBINDABLE = 8u,
};

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static inline uint32_t hist_set_of(uint64_t as_id, uint64_t pc) {
    uint64_t h = mix64(pc ^ mix64(as_id + 0x9e3779b97f4a7c15ULL));
    return (uint32_t)(h & (uint64_t)(Z2_EVICT_HIST_SETS - 1u));
}

static inline uint32_t handle_slot_of(uint64_t handle) {
    return (uint32_t)handle - 1u;
}

static inline uint32_t handle_gen_of(uint64_t handle) {
    return (uint32_t)(handle >> 32);
}

static int find_hist_exact(uint64_t as_id, uint64_t pc, uint32_t *out_idx) {
    uint32_t base = hist_set_of(as_id, pc) * Z2_EVICT_HIST_WAYS;
    for (uint32_t w = 0u; w < Z2_EVICT_HIST_WAYS; ++w) {
        struct z2_evict_hist_entry *e = &g_hist[base + w];
        if ((e->flags & 1u) && e->as_id == as_id && e->pc == pc) {
            *out_idx = base + w;
            return 1;
        }
    }
    return 0;
}

static uint32_t alloc_hist_entry(uint64_t as_id, uint64_t pc, int *out_new) {
    uint32_t idx = 0u;
    if (find_hist_exact(as_id, pc, &idx)) {
        *out_new = 0;
        return idx;
    }
    uint32_t base = hist_set_of(as_id, pc) * Z2_EVICT_HIST_WAYS;
    for (uint32_t w = 0u; w < Z2_EVICT_HIST_WAYS; ++w) {
        struct z2_evict_hist_entry *e = &g_hist[base + w];
        if ((e->flags & 1u) == 0u) {
            e->as_id = as_id;
            e->pc = pc;
            e->last_reason = Z2_LR_NONE;
            e->flags = 1u;
            *out_new = 1;
            return base + w;
        }
    }
    /* Bounded 4-way set full: overwrite round-robin and record honesty counter. */
    uint32_t victim_w = g_hist_rr_cursor++ & (Z2_EVICT_HIST_WAYS - 1u);
    idx = base + victim_w;
    g_hist[idx].as_id = as_id;
    g_hist[idx].pc = pc;
    g_hist[idx].last_reason = Z2_LR_NONE;
    g_hist[idx].flags = 1u;
    ++g_stats[Z2_ES_DIAG_HISTORY_OVERFLOWS];
    *out_new = 1;
    return idx;
}

/* Lightweight probe: checks whether `pc` was recently tracked in another ASID. */
static int seen_in_other_asid(uint64_t as_id, uint64_t pc) {
    uint32_t base = hist_set_of(as_id ^ 1ULL, pc) * Z2_EVICT_HIST_WAYS;
    for (uint32_t w = 0u; w < Z2_EVICT_HIST_WAYS; ++w) {
        struct z2_evict_hist_entry *e = &g_hist[base + w];
        if ((e->flags & 1u) && e->pc == pc && e->as_id != as_id) return 1;
    }
    if (g_pc_seen_other_asid != 0u) return 0;
    /* Check common alternate ASID slots without full-table scan. */
    for (uint64_t a = 1ULL; a <= 4ULL; ++a) {
        if (a == as_id) continue;
        uint32_t ab = hist_set_of(a, pc) * Z2_EVICT_HIST_WAYS;
        for (uint32_t w = 0u; w < Z2_EVICT_HIST_WAYS; ++w) {
            struct z2_evict_hist_entry *e = &g_hist[ab + w];
            if ((e->flags & 1u) && e->pc == pc && e->as_id != as_id) return 1;
        }
    }
    return 0;
}

static void record_absence_reason(uint32_t last_reason) {
    if (last_reason == Z2_LR_FLUSH_RELEASE_ALL) {
        ++g_stats[Z2_ES_AFTER_FULL_FLUSH];
        ++g_stats[Z2_ES_FLUSH_SUB_RELEASE_ALL];
    } else if (last_reason == Z2_LR_FLUSH_ALL_EVENT) {
        ++g_stats[Z2_ES_AFTER_FULL_FLUSH];
        ++g_stats[Z2_ES_FLUSH_SUB_FLUSH_ALL_EVENT];
    } else if (last_reason == Z2_LR_FLUSH_UNBIND_ALL) {
        ++g_stats[Z2_ES_AFTER_FULL_FLUSH];
        ++g_stats[Z2_ES_FLUSH_SUB_UNBIND_ALL];
    } else if (last_reason == Z2_LR_FLUSH_OVERFLOW) {
        ++g_stats[Z2_ES_AFTER_FULL_FLUSH];
        ++g_stats[Z2_ES_FLUSH_SUB_OVERFLOW];
    } else if (last_reason == Z2_LR_FLUSH_DATA_CACHE) {
        ++g_stats[Z2_ES_AFTER_FULL_FLUSH];
        ++g_stats[Z2_ES_FLUSH_SUB_DATA_CACHE];
    } else if (last_reason == Z2_LR_FLUSH_UNTAGGED) {
        ++g_stats[Z2_ES_AFTER_FULL_FLUSH];
        ++g_stats[Z2_ES_FLUSH_SUB_UNTAGGED_FLUSH];
    } else if (last_reason == Z2_LR_INVAL_PHYS_RANGE) {
        ++g_stats[Z2_ES_AFTER_INVALIDATION];
        ++g_stats[Z2_ES_INVAL_SUB_PHYS_RANGE];
    } else if (last_reason == Z2_LR_INVAL_VA_RANGE) {
        ++g_stats[Z2_ES_AFTER_INVALIDATION];
        ++g_stats[Z2_ES_INVAL_SUB_VA_RANGE];
    } else if (last_reason == Z2_LR_INVAL_KWRITE) {
        ++g_stats[Z2_ES_AFTER_INVALIDATION];
        ++g_stats[Z2_ES_INVAL_SUB_KWRITE];
    } else if (last_reason == Z2_LR_INVAL_WRITABLE_ALIAS) {
        ++g_stats[Z2_ES_AFTER_INVALIDATION];
        ++g_stats[Z2_ES_INVAL_SUB_WRITABLE_ALIAS];
    } else if (last_reason == Z2_LR_INVAL_STALE_REPLACE) {
        ++g_stats[Z2_ES_AFTER_INVALIDATION];
        ++g_stats[Z2_ES_INVAL_SUB_STALE_REPLACE];
    } else if (last_reason == Z2_LR_CONFLICT_INSTALL_EVICT) {
        ++g_stats[Z2_ES_AFTER_SET_CONFLICT];
        ++g_stats[Z2_ES_CONFLICT_SUB_INSTALL_EVICT];
    } else if (last_reason == Z2_LR_OTHER_TRANSIENT) {
        ++g_stats[Z2_ES_OTHER_OR_TRANSIENT];
        ++g_stats[Z2_ES_OTHER_SUB_TRANSIENT_REPEAT];
    } else if (last_reason == Z2_LR_OTHER_ROLLBACK) {
        ++g_stats[Z2_ES_OTHER_OR_TRANSIENT];
        ++g_stats[Z2_ES_OTHER_SUB_ROLLBACK];
    } else if (last_reason == Z2_LR_LIVE) {
        ++g_stats[Z2_ES_OTHER_OR_TRANSIENT];
        ++g_stats[Z2_ES_OTHER_SUB_LIVE_OVERWRITE];
    } else {
        ++g_stats[Z2_ES_OTHER_OR_TRANSIENT];
        ++g_stats[Z2_ES_OTHER_SUB_UNKNOWN_RELEASE];
    }
}

static void stamp_pending(uint32_t reason) {
    uint32_t n = g_pending_count;
    if (n > Z2_EVICT_PENDING_CAP) n = Z2_EVICT_PENDING_CAP;
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t idx = g_pending_hist[i];
        if (idx < Z2_EVICT_HIST_CAP && (g_hist[idx].flags & 1u)) {
            g_hist[idx].last_reason = reason;
        }
    }
    g_pending_count = 0u;
}

static void push_pending(uint32_t hist_idx) {
    if (g_pending_count < Z2_EVICT_PENDING_CAP) {
        g_pending_hist[g_pending_count++] = hist_idx;
    } else {
        ++g_meta[Z2_EM_PENDING_OVERFLOWS];
    }
}

uint32_t z2_evict_diag_is_enabled(void) {
    return g_enabled;
}

void z2_evict_diag_reset(void) {
    for (uint32_t i = 0u; i < Z2_EVICT_HANDLE_CAP; ++i) {
        g_handles[i].as_id = 0ULL;
        g_handles[i].pc = 0ULL;
        g_handles[i].gen = 0u;
        g_handles[i].hist_idx_plus1 = 0u;
    }
    for (uint32_t i = 0u; i < Z2_EVICT_HIST_CAP; ++i) {
        g_hist[i].as_id = 0ULL;
        g_hist[i].pc = 0ULL;
        g_hist[i].last_reason = Z2_LR_NONE;
        g_hist[i].flags = 0u;
    }
    for (uint32_t i = 0u; i < Z2_EVICT_STATS_LEN; ++i) g_stats[i] = 0ULL;
    for (uint32_t i = 0u; i < Z2_EVICT_META_LEN; ++i) g_meta[i] = 0ULL;
    for (uint32_t i = 0u; i < Z2_EVICT_SYNC_STATS_LEN; ++i) g_sync_stats[i] = 0ULL;
    for (uint32_t i = 0u; i < Z2_EVICT_CG_NRS_LEN; ++i) g_cg_nrs[i] = 0ULL;
    for (uint32_t i = 0u; i < Z2_EVICT_AUDIT_STATS_LEN; ++i) g_audit_stats[i] = 0ULL;
    g_scope = Z2_SCOPE_NONE;
    g_scope_depth = 0u;
    g_pending_count = 0u;
    g_last_flush_sub = Z2_LR_FLUSH_ALL_EVENT;
    g_last_inval_sub = Z2_LR_INVAL_VA_RANGE;
    g_pending_flush_hint = 0u;
    g_pending_inval_hint = 0u;
    g_hist_rr_cursor = 0u;
    g_pc_seen_other_asid = 0u;
    g_active_install_has_hist = 0u;
    g_active_install_hist_idx = 0u;
    g_live_tracked = 0ULL;
    g_sync_last_cg0 = 0ULL;
    g_sync_last_as0 = 0ULL;
    g_sync_poll_overflow = 0u;
    g_sync_poll_calls = 0u;
    g_sync_saw_kw_wildcard = 0u;
    g_sync_saw_flush_all = 0u;
    g_sync_saw_overflow_ev = 0u;
    g_sync_saw_unbind = 0u;
    g_sync_saw_as_switch = 0u;
    g_last_syscall_nr = 0ULL;
    g_sync_nr_count = 0u;
    g_sync_first_nr = 0ULL;
    g_stats[Z2_ES_ENABLED] = g_enabled;
    g_meta[Z2_EM_VERSION] = 3ULL;
    g_meta[Z2_EM_HANDLE_CAP] = Z2_EVICT_HANDLE_CAP;
    g_meta[Z2_EM_HIST_CAP] = Z2_EVICT_HIST_CAP;
}

uint32_t z2_evict_diag_set_enabled(uint32_t enabled) {
    uint32_t next = enabled ? 1u : 0u;
    if (next && !g_enabled) {
        g_enabled = 1u;
        z2_evict_diag_reset();
    } else {
        g_enabled = next;
        g_stats[Z2_ES_ENABLED] = next;
    }
    return g_enabled;
}

const uint64_t *z2_evict_diag_stats(void) {
    g_stats[Z2_ES_ENABLED] = g_enabled;
    return g_stats;
}

const uint64_t *z2_evict_diag_meta(void) {
    g_meta[Z2_EM_VERSION] = 3ULL;
    g_meta[Z2_EM_HANDLE_CAP] = Z2_EVICT_HANDLE_CAP;
    g_meta[Z2_EM_HIST_CAP] = Z2_EVICT_HIST_CAP;
    g_meta[Z2_EM_LIVE_TRACKED] = g_live_tracked;
    return g_meta;
}

const uint64_t *z2_evict_diag_sync_stats(void) {
    return g_sync_stats;
}

const uint64_t *z2_evict_diag_cg_nrs(void) {
    return g_cg_nrs;
}

const uint64_t *z2_evict_diag_audit_stats(void) {
    return g_audit_stats;
}

void z2_evict_diag_note_syscall_nr(uint64_t nr) {
    if (!g_enabled) return;
    g_last_syscall_nr = nr;
    if (g_sync_nr_count == 0u) {
        g_sync_first_nr = nr;
        g_sync_nr_count = 1u;
    } else if (nr != g_sync_first_nr) {
        g_sync_nr_count = 2u;
    }
}

void z2_evict_diag_on_poll_event_ex(uint32_t inv_kind, uint64_t phys_pfn) {
    if (!g_enabled) return;
    if (inv_kind == 1u /* KWFEX_INV_AS_SWITCH */) {
        ++g_sync_stats[Z2_SS_EV_AS_SWITCH];
        g_sync_saw_as_switch = 1u;
    } else if (inv_kind == Z2_INV_FLUSH_ALL) {
        ++g_sync_stats[Z2_SS_EV_FLUSH_ALL];
        g_sync_saw_flush_all = 1u;
        g_last_flush_sub = Z2_LR_FLUSH_ALL_EVENT;
        g_pending_flush_hint = Z2_LR_FLUSH_ALL_EVENT;
    } else if (inv_kind == Z2_INV_UNBIND_ALL) {
        ++g_sync_stats[Z2_SS_EV_UNBIND_ALL];
        g_sync_saw_unbind = 1u;
        g_last_flush_sub = Z2_LR_FLUSH_UNBIND_ALL;
        g_pending_flush_hint = Z2_LR_FLUSH_UNBIND_ALL;
    } else if (inv_kind == Z2_INV_OVERFLOW) {
        ++g_sync_stats[Z2_SS_EV_OVERFLOW];
        g_sync_saw_overflow_ev = 1u;
        g_last_flush_sub = Z2_LR_FLUSH_OVERFLOW;
        g_pending_flush_hint = Z2_LR_FLUSH_OVERFLOW;
    } else if (inv_kind == Z2_INV_FLUSH_RANGE) {
        ++g_sync_stats[Z2_SS_EV_FLUSH_RANGE];
        g_last_inval_sub = Z2_LR_INVAL_VA_RANGE;
        g_pending_inval_hint = Z2_LR_INVAL_VA_RANGE;
    } else if (inv_kind == Z2_INV_WRITABLE_ALIAS) {
        ++g_sync_stats[Z2_SS_EV_WRITABLE_ALIAS];
        g_last_inval_sub = Z2_LR_INVAL_WRITABLE_ALIAS;
        g_pending_inval_hint = Z2_LR_INVAL_WRITABLE_ALIAS;
    } else if (inv_kind == Z2_INV_KERNEL_WRITE) {
        if (phys_pfn == 0ULL) {
            ++g_sync_stats[Z2_SS_EV_KWRITE_WILDCARD_PFN0];
            g_sync_saw_kw_wildcard = 1u;
        } else {
            ++g_sync_stats[Z2_SS_EV_KWRITE_TARGETED_PFN];
        }
        g_last_inval_sub = Z2_LR_INVAL_KWRITE;
        g_pending_inval_hint = Z2_LR_INVAL_KWRITE;
    } else if (inv_kind == Z2_INV_KERNEL_WRITE_REBINDABLE) {
        ++g_sync_stats[Z2_SS_EV_KWRITE_REBINDABLE];
        g_last_inval_sub = Z2_LR_INVAL_KWRITE;
        g_pending_inval_hint = Z2_LR_INVAL_KWRITE;
    }
}

void z2_evict_diag_on_poll_event(uint32_t inv_kind) {
    z2_evict_diag_on_poll_event_ex(inv_kind, 0ULL);
}

void z2_evict_diag_on_poll_batch_end(uint32_t batch_count, int overflowed) {
    if (!g_enabled) return;
    ++g_sync_poll_calls;
    if (g_sync_poll_calls > g_cg_nrs[Z2_CN_POLL_CALLS_IN_SYNC_MAX]) {
        g_cg_nrs[Z2_CN_POLL_CALLS_IN_SYNC_MAX] = g_sync_poll_calls;
    }
    if (overflowed) {
        g_sync_poll_overflow = 1u;
        ++g_sync_stats[Z2_SS_POLL_OVERFLOW_EVENTS];
        if (batch_count > g_cg_nrs[Z2_CN_POLL_OVERFLOW_MAX_BATCH]) {
            g_cg_nrs[Z2_CN_POLL_OVERFLOW_MAX_BATCH] = batch_count;
        }
    }
}

void z2_evict_diag_on_poll_overflow(void) {
    if (!g_enabled) return;
    g_sync_poll_overflow = 1u;
    g_last_flush_sub = Z2_LR_FLUSH_OVERFLOW;
    g_pending_flush_hint = Z2_LR_FLUSH_OVERFLOW;
}

void z2_evict_diag_note_untagged_flush(void) {
    if (!g_enabled) return;
    g_last_flush_sub = Z2_LR_FLUSH_UNTAGGED;
    g_pending_flush_hint = Z2_LR_FLUSH_UNTAGGED;
}

void z2_evict_diag_note_data_cache_flush(void) {
    if (!g_enabled) return;
    g_last_flush_sub = Z2_LR_FLUSH_DATA_CACHE;
    g_pending_flush_hint = Z2_LR_FLUSH_DATA_CACHE;
}

void z2_evict_diag_note_slot_full(void) {
    if (!g_enabled) return;
    ++g_stats[Z2_ES_CONFLICT_SUB_SLOT_FULL];
}

void z2_evict_diag_scope_begin(uint32_t scope) {
    if (!g_enabled) return;
    g_scope = scope;
    ++g_scope_depth;
    if (scope == Z2_SCOPE_SYNC_INVAL || scope == Z2_SCOPE_INSTALL) {
        g_pending_count = 0u;
    }
}

static void scope_end(void) {
    if (g_scope_depth > 0u) --g_scope_depth;
    if (g_scope_depth == 0u) g_scope = Z2_SCOPE_NONE;
}

void z2_evict_diag_scope_end(void) {
    if (!g_enabled) return;
    scope_end();
}

void z2_evict_diag_on_release_batch(const uint64_t *handles, uint32_t count) {
    if (!g_enabled || !handles || count == 0u) return;
    for (uint32_t i = 0u; i < count; ++i) {
        uint64_t h = handles[i];
        if (h == 0ULL) continue;
        uint32_t slot = handle_slot_of(h);
        if (slot >= Z2_EVICT_HANDLE_CAP) {
            ++g_meta[Z2_EM_HANDLE_OOB];
            continue;
        }
        struct z2_evict_handle_entry *he = &g_handles[slot];
        if (he->hist_idx_plus1 == 0u) continue;
        if (he->gen != handle_gen_of(h)) {
            ++g_meta[Z2_EM_HANDLE_STALE_MISMATCH];
            continue;
        }
        uint32_t hist_idx = he->hist_idx_plus1 - 1u;
        he->hist_idx_plus1 = 0u;
        he->gen = 0u;
        if (g_live_tracked > 0ULL) --g_live_tracked;
        ++g_stats[Z2_ES_TOTAL_RELEASES];
        if (g_scope == Z2_SCOPE_PHYS_INVAL) {
            if (hist_idx < Z2_EVICT_HIST_CAP && (g_hist[hist_idx].flags & 1u)) {
                g_hist[hist_idx].last_reason = Z2_LR_INVAL_PHYS_RANGE;
            }
        } else if (g_scope == Z2_SCOPE_RELEASE_ALL) {
            if (hist_idx < Z2_EVICT_HIST_CAP && (g_hist[hist_idx].flags & 1u)) {
                g_hist[hist_idx].last_reason = Z2_LR_FLUSH_RELEASE_ALL;
            }
        } else if (g_scope == Z2_SCOPE_SYNC_INVAL || g_scope == Z2_SCOPE_INSTALL) {
            push_pending(hist_idx);
        } else {
            if (hist_idx < Z2_EVICT_HIST_CAP && (g_hist[hist_idx].flags & 1u)) {
                g_hist[hist_idx].last_reason = Z2_LR_OTHER_UNKNOWN;
            }
        }
    }
}

void z2_evict_diag_on_release_all(void) {
    if (!g_enabled) return;
    for (uint32_t i = 0u; i < Z2_EVICT_HANDLE_CAP; ++i) {
        if (g_handles[i].hist_idx_plus1 != 0u) {
            uint32_t hist_idx = g_handles[i].hist_idx_plus1 - 1u;
            g_handles[i].hist_idx_plus1 = 0u;
            g_handles[i].gen = 0u;
            if (g_live_tracked > 0ULL) --g_live_tracked;
            ++g_stats[Z2_ES_TOTAL_RELEASES];
            if (hist_idx < Z2_EVICT_HIST_CAP && (g_hist[hist_idx].flags & 1u)) {
                g_hist[hist_idx].last_reason = Z2_LR_FLUSH_RELEASE_ALL;
            }
        }
    }
    g_pending_count = 0u;
}

void z2_evict_diag_sync_begin(uint64_t last_code_gen, uint64_t last_as_id) {
    if (!g_enabled) return;
    g_sync_last_cg0 = last_code_gen;
    g_sync_last_as0 = last_as_id;
    g_sync_poll_overflow = 0u;
    g_sync_poll_calls = 0u;
    g_sync_saw_kw_wildcard = 0u;
    g_sync_saw_flush_all = 0u;
    g_sync_saw_overflow_ev = 0u;
    g_sync_saw_unbind = 0u;
    g_sync_saw_as_switch = 0u;
    g_sync_nr_count = 0u;
    g_sync_first_nr = 0ULL;
    ++g_cg_nrs[Z2_CN_SYNC_CALLS_TOTAL];
    z2_evict_diag_scope_begin(Z2_SCOPE_SYNC_INVAL);
}

static void record_dfa_nr(uint64_t d_fa) {
    uint64_t nr = g_last_syscall_nr;
    if (nr == 16ULL) g_cg_nrs[Z2_CN_DFA_IOCTL_16] += d_fa;
    else if (nr == 58ULL) g_cg_nrs[Z2_CN_DFA_VFORK_58] += d_fa;
    else if (nr == 56ULL || nr == 435ULL) g_cg_nrs[Z2_CN_DFA_CLONE_56_435] += d_fa;
    else if (nr == 59ULL) g_cg_nrs[Z2_CN_DFA_EXECVE_59] += d_fa;
    else if (nr == 60ULL || nr == 231ULL) g_cg_nrs[Z2_CN_DFA_EXIT_60_231] += d_fa;
    else if (nr == 99ULL) g_cg_nrs[Z2_CN_DFA_SYSINFO_99] += d_fa;
    else if (nr == 35ULL) g_cg_nrs[Z2_CN_DFA_NANOSLEEP_35] += d_fa;
    else g_cg_nrs[Z2_CN_DFA_OTHER] += d_fa;
}

void z2_evict_diag_sync_end_ex(uint64_t d_flush_all, uint64_t d_range_inval,
                               uint64_t d_phys_inval, uint64_t new_code_gen,
                               uint64_t new_as_id, uint32_t exec_pfn_overflowed) {
    if (!g_enabled) return;
    /* Exact block-count attribution directly at SyncInvalidation (independent
     * of 64-handle release_batch chunking). */
    g_sync_stats[Z2_SS_RETIRED_RANGE_INVAL] += d_range_inval;
    g_sync_stats[Z2_SS_RETIRED_PHYS_INVAL] += d_phys_inval;
    if (d_flush_all > 0ULL) {
        g_sync_stats[Z2_SS_TOTAL_RETIRED_FLUSH_ALL] += d_flush_all;
        ++g_sync_stats[Z2_SS_SYNC_CALLS_WITH_D_FA];
        if (d_flush_all > g_sync_stats[Z2_SS_MAX_SINGLE_D_FA]) {
            g_sync_stats[Z2_SS_MAX_SINGLE_D_FA] = d_flush_all;
        }
        uint32_t cg_changed = (new_code_gen != g_sync_last_cg0);
        uint32_t triggers =
            (g_sync_poll_overflow != 0u) +
            (g_sync_saw_flush_all != 0u) +
            (g_sync_saw_overflow_ev != 0u) +
            (g_sync_saw_kw_wildcard != 0u) +
            (g_sync_saw_unbind != 0u) +
            (g_sync_saw_as_switch != 0u) +
            ((!g_sync_poll_overflow && !cg_changed && g_sync_poll_calls >= 16u) ? 1u : 0u);
        uint32_t multi_trigger = (triggers >= 2u);
        uint32_t multi_nr = (g_sync_nr_count >= 2u);
        uint32_t mixed_inval = ((d_range_inval > 0ULL) || (d_phys_inval > 0ULL));
        if (multi_trigger) ++g_audit_stats[Z2_AS_MIXED_MULTI_TRIGGER_WINDOWS];
        if (multi_nr) ++g_audit_stats[Z2_AS_MIXED_MULTI_NR_WINDOWS];
        if (multi_trigger || multi_nr || mixed_inval) {
            ++g_audit_stats[Z2_AS_MIXED_BATCH_WINDOWS];
            g_audit_stats[Z2_AS_MIXED_BATCH_RETIRED] += d_flush_all;
        } else {
            ++g_audit_stats[Z2_AS_SINGLE_CAUSE_WINDOWS];
            g_audit_stats[Z2_AS_SINGLE_CAUSE_RETIRED] += d_flush_all;
        }
        if (exec_pfn_overflowed) {
            ++g_audit_stats[Z2_AS_COVERAGE_UNKNOWN_WINDOWS];
            g_audit_stats[Z2_AS_COVERAGE_UNKNOWN_RETIRED] += d_flush_all;
        }
        if (g_sync_poll_overflow) {
            g_sync_stats[Z2_SS_RETIRED_POLL_OVERFLOW] += d_flush_all;
        } else if (cg_changed) {
            if (g_sync_saw_flush_all) {
                g_sync_stats[Z2_SS_RETIRED_CG_FLUSH_ALL] += d_flush_all;
                ++g_cg_nrs[Z2_CN_CG_BUMP_FLUSH_ALL];
            } else if (g_sync_saw_overflow_ev) {
                g_sync_stats[Z2_SS_RETIRED_CG_RING_OVERFLOW] += d_flush_all;
                ++g_cg_nrs[Z2_CN_CG_BUMP_OVERFLOW];
            } else if (g_sync_saw_kw_wildcard) {
                g_sync_stats[Z2_SS_RETIRED_CG_KWRITE_WILDCARD] += d_flush_all;
                ++g_cg_nrs[Z2_CN_CG_BUMP_KWRITE_WILDCARD];
                if (exec_pfn_overflowed) {
                    g_cg_nrs[Z2_CN_DFA_KWRITE_COVERAGE_UNKNOWN] += d_flush_all;
                } else {
                    g_cg_nrs[Z2_CN_DFA_KWRITE_TABLE_INTACT_OR_UNK] += d_flush_all;
                }
            } else {
                g_sync_stats[Z2_SS_RETIRED_CG_OTHER] += d_flush_all;
            }
        } else if (g_sync_poll_calls >= 16u) {
            g_sync_stats[Z2_SS_RETIRED_DRAIN_CAP] += d_flush_all;
        } else {
            g_sync_stats[Z2_SS_RETIRED_APPLY_EVENT_FLUSH] += d_flush_all;
        }
        record_dfa_nr(d_flush_all);
        uint32_t is_exec_exit =
            (g_sync_saw_unbind || g_sync_saw_as_switch ||
             new_as_id != g_sync_last_as0 ||
             g_last_syscall_nr == 59ULL ||
             g_last_syscall_nr == 60ULL ||
             g_last_syscall_nr == 231ULL);
        if (is_exec_exit) {
            g_sync_stats[Z2_SS_RETIRED_LIFECYCLE_EXEC_EXIT] += d_flush_all;
        } else {
            g_sync_stats[Z2_SS_RETIRED_LIFECYCLE_INTRA_CMD] += d_flush_all;
        }
    }
    z2_evict_diag_sync_end(d_flush_all, d_range_inval, d_phys_inval);
}

void z2_evict_diag_sync_end(uint64_t d_flush_all, uint64_t d_range_inval,
                            uint64_t d_phys_inval) {
    if (!g_enabled) return;
    uint32_t has_fa = d_flush_all > 0ULL;
    uint32_t has_inval = (d_range_inval > 0ULL) || (d_phys_inval > 0ULL);
    if (has_fa && has_inval) {
        ++g_meta[Z2_EM_MIXED_FLUSH_AND_INVAL];
        uint32_t reason = g_pending_flush_hint ? g_pending_flush_hint : g_last_flush_sub;
        stamp_pending(reason);
    } else if (has_fa) {
        uint32_t reason = g_pending_flush_hint ? g_pending_flush_hint : g_last_flush_sub;
        stamp_pending(reason);
    } else if (has_inval) {
        uint32_t reason = (d_phys_inval > 0ULL && d_range_inval == 0ULL)
            ? Z2_LR_INVAL_PHYS_RANGE
            : (g_pending_inval_hint ? g_pending_inval_hint : g_last_inval_sub);
        stamp_pending(reason);
    } else if (g_pending_count > 0u) {
        stamp_pending(Z2_LR_OTHER_UNKNOWN);
    }
    g_pending_flush_hint = 0u;
    g_pending_inval_hint = 0u;
    scope_end();
}

void z2_evict_diag_on_install_enter(uint64_t as_id, uint64_t pc) {
    if (!g_enabled) return;
    ++g_stats[Z2_ES_TOTAL_INSTALL_CALLS];
    int is_new = 0;
    uint32_t hist_idx = alloc_hist_entry(as_id, pc, &is_new);
    g_active_install_has_hist = 1u;
    g_active_install_hist_idx = hist_idx;
    if (is_new) {
        ++g_stats[Z2_ES_FIRST_COMPILE];
        if (seen_in_other_asid(as_id, pc)) {
            ++g_stats[Z2_ES_FIRST_OTHER_ASID_SEEN];
        }
    } else {
        ++g_stats[Z2_ES_TOTAL_REPEAT_PC_COMPILES];
        record_absence_reason(g_hist[hist_idx].last_reason);
    }
    z2_evict_diag_scope_begin(Z2_SCOPE_INSTALL);
}

void z2_evict_diag_on_install_exit(uint64_t as_id, uint64_t pc,
                                   int install_rc, uint64_t handle,
                                   uint32_t persistent, uint32_t limit,
                                   uint64_t d_stale_replaces,
                                   uint64_t d_rollbacks) {
    if (!g_enabled) return;
    if (g_pending_count > 0u) {
        if (d_rollbacks > 0ULL) {
            stamp_pending(Z2_LR_OTHER_ROLLBACK);
        } else if (d_stale_replaces > 0ULL && d_stale_replaces >= (uint64_t)g_pending_count) {
            stamp_pending(Z2_LR_INVAL_STALE_REPLACE);
        } else {
            stamp_pending(Z2_LR_CONFLICT_INSTALL_EVICT);
        }
    }
    scope_end();

    uint32_t hist_idx = g_active_install_hist_idx;
    uint32_t has_hist = g_active_install_has_hist;
    g_active_install_has_hist = 0u;

    if (install_rc == 0 && handle != 0ULL) {
        ++g_stats[Z2_ES_TOTAL_INSTALL_OK];
        if (persistent != 0u && limit != 1u) {
            ++g_stats[Z2_ES_TOTAL_PERSISTENT_INSTALLS];
            uint32_t slot = handle_slot_of(handle);
            if (slot >= Z2_EVICT_HANDLE_CAP) {
                ++g_meta[Z2_EM_HANDLE_OOB];
            } else if (has_hist && hist_idx < Z2_EVICT_HIST_CAP) {
                if (g_handles[slot].hist_idx_plus1 == 0u) {
                    ++g_live_tracked;
                }
                g_handles[slot].as_id = as_id;
                g_handles[slot].pc = pc;
                g_handles[slot].gen = handle_gen_of(handle);
                g_handles[slot].hist_idx_plus1 = hist_idx + 1u;
                g_hist[hist_idx].last_reason = Z2_LR_LIVE;
            }
        } else {
            ++g_stats[Z2_ES_TOTAL_TRANSIENT_INSTALLS];
            if (has_hist && hist_idx < Z2_EVICT_HIST_CAP) {
                g_hist[hist_idx].last_reason = Z2_LR_OTHER_TRANSIENT;
            }
        }
    } else {
        ++g_stats[Z2_ES_TOTAL_INSTALL_FAIL];
        if (has_hist && hist_idx < Z2_EVICT_HIST_CAP) {
            g_hist[hist_idx].last_reason = (d_rollbacks > 0ULL)
                ? Z2_LR_OTHER_ROLLBACK
                : Z2_LR_OTHER_UNKNOWN;
        }
    }
}
