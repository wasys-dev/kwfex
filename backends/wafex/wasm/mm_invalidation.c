// SPDX-License-Identifier: MIT
#include "mm_invalidation.h"

#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
uint64_t kwfex_mm_hard_diag[KWFEX_HD_COUNT] = {[KWFEX_HD_SCHEMA] = 3u};
#define HD_INC(i) (++kwfex_mm_hard_diag[(i)])
static void kwfex_hd_syscall(uint32_t valid, uint64_t nr) {
    HD_INC(KWFEX_HD_SYSCALL_RETURN);
    if (valid && nr < 512u) HD_INC(KWFEX_HD_SYSCALL_NRS + (uint32_t)nr);
    else HD_INC(KWFEX_HD_SYSCALL_OTHER);
}
static void kwfex_hd_ioctl_request(uint64_t request) {
    for (uint32_t i = 0; i < KWFEX_HD_IOCTL_REQUEST_CAP; ++i) {
        uint32_t slot = KWFEX_HD_IOCTL_REQUESTS + 2u * i;
        uint64_t count = kwfex_mm_hard_diag[slot + 1u];
        if (count && kwfex_mm_hard_diag[slot] == request) {
            ++kwfex_mm_hard_diag[slot + 1u];
            return;
        }
        if (!count) {
            kwfex_mm_hard_diag[slot] = request;
            kwfex_mm_hard_diag[slot + 1u] = 1u;
            return;
        }
    }
    HD_INC(KWFEX_HD_IOCTL_REQUEST_OVERFLOW);
}
#else
#define HD_INC(i) ((void)0)
#endif
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
struct kwfex_kwrite_provenance_buffer kwfex_kwrite_provenance = {
    .schema = 1u,
};

static void kwfex_kwrite_provenance_record(
    const struct kwfex_mm_tracker *t, uint64_t seq, uint32_t kind) {
    if (kwfex_kwrite_provenance.count >= KWFEX_KWRITE_PROVENANCE_CAP) {
        ++kwfex_kwrite_provenance.overflow;
        return;
    }
    struct kwfex_kwrite_provenance_entry *entry =
        &kwfex_kwrite_provenance.entries[kwfex_kwrite_provenance.count++];
    entry->seq = seq;
    entry->as_id = t->active_as_id;
    entry->coarse_code_gen = t->coarse_code_gen;
    entry->syscall_nr = t->diag_sc_valid ? t->diag_sc_nr : ~0ULL;
    for (uint32_t i = 0; i < 5u; ++i)
        entry->args[i] = t->diag_sc_valid ? t->diag_sc_args[i] : 0ULL;
    entry->reason_code = t->diag_sc_valid
        ? t->diag_kwrite_reason : KWFEX_KWRITE_PROV_UNRECORDED_SYSCALL;
    entry->inv_kind = kind;
    entry->evicted_entries_delta = 0ULL;
    entry->superseded_by_seq = 0ULL;
}

void kwfex_mm_note_coarse_evictions(struct kwfex_mm_tracker *t,
                                    uint64_t from_code_gen,
                                    uint64_t to_code_gen,
                                    uint64_t evicted_entries) {
    (void)t;
    if (to_code_gen <= from_code_gen)
        return;
    struct kwfex_kwrite_provenance_entry *owner = 0;
    uint64_t start = kwfex_kwrite_provenance.reserved;
    uint64_t end = kwfex_kwrite_provenance.count;
    if (start > end)
        start = end;
    for (uint64_t i = start; i < end; ++i) {
        struct kwfex_kwrite_provenance_entry *entry =
            &kwfex_kwrite_provenance.entries[i];
        if (entry->inv_kind == KWFEX_INV_KERNEL_WRITE &&
            entry->seq > from_code_gen && entry->seq <= to_code_gen) {
            entry->superseded_by_seq = to_code_gen;
            if (entry->seq == to_code_gen)
                owner = entry;
        }
    }
    kwfex_kwrite_provenance.reserved = end;
    if (owner) {
        owner->evicted_entries_delta = evicted_entries;
        owner->superseded_by_seq = 0ULL;
    }
}
#endif

static void kwfex_kwrite_set_reason(struct kwfex_mm_tracker *t,
                                    enum kwfex_kwrite_provenance_reason reason) {
    if (t)
        t->diag_kwrite_reason = (uint32_t)reason;
}

#if defined(KWFEX_EXEC_TRACE_DIAG) && KWFEX_EXEC_TRACE_DIAG
struct kwfex_fork_exec_trace_buffer kwfex_fork_exec_trace;

static void kwfex_fork_exec_trace_record(const struct kwfex_mm_tracker *t,
                                         uint64_t kind, uint64_t detail,
                                         uint64_t va_start, uint64_t va_end,
                                         uint64_t phys_pfn, uint64_t aux) {
    if (!kwfex_fork_exec_trace.enabled)
        return;
    if (kwfex_fork_exec_trace.count >= KWFEX_FORK_EXEC_TRACE_CAP) {
        ++kwfex_fork_exec_trace.overflow;
        return;
    }
    struct kwfex_fork_exec_trace_entry *entry =
        &kwfex_fork_exec_trace.entries[kwfex_fork_exec_trace.count++];
    *entry = (struct kwfex_fork_exec_trace_entry){
        .seq = t->code_gen,
        .as_id = t->active_as_id,
        .pgd = t->active_pgd,
        .coarse_code_gen = t->coarse_code_gen,
        .kind = kind,
        .detail = detail,
        .va_start = va_start,
        .va_end = va_end,
        .phys_pfn = phys_pfn,
        .aux = aux,
    };
}

uintptr_t kwfex_mm_fork_exec_trace_control(uint32_t enabled) {
    if (enabled) {
        kwfex_fork_exec_trace.count = 0;
        kwfex_fork_exec_trace.overflow = 0;
        kwfex_fork_exec_trace.reserved = 0;
    }
    kwfex_fork_exec_trace.enabled = enabled != 0u;
    return (uintptr_t)&kwfex_fork_exec_trace;
}

#if defined(__wasm__)
__attribute__((export_name("kwfex_abi10_fork_exec_trace_control")))
#endif
uintptr_t kwfex_abi10_fork_exec_trace_control(uint32_t enabled) {
    return kwfex_mm_fork_exec_trace_control(enabled);
}
#define FET_RECORD(t, kind, detail, va_start, va_end, pfn, aux) \
    kwfex_fork_exec_trace_record((t), (kind), (detail), (va_start), \
                                 (va_end), (pfn), (aux))
#else
#define FET_RECORD(t, kind, detail, va_start, va_end, pfn, aux) ((void)0)
#endif
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
uint64_t kwfex_signal14_stats[5] = {1u};
void kwfex_mm_set_signal14_targeted(uint32_t enabled) {
    kwfex_signal14_stats[1] = enabled != 0u;
}
int kwfex_mm_targeted_invalidation_enabled(void) {
    return kwfex_signal14_stats[1] != 0u;
}
#else
int kwfex_mm_targeted_invalidation_enabled(void) {
    return 0;
}
#endif

uint32_t kwfex_mm_classify_rebind_reject(uint32_t coarse_generation_mismatch,
                                         uint32_t pfn_present,
                                         uint32_t writable_or_permission) {
    if (coarse_generation_mismatch)
        return KWFEX_CACHE_REBIND_REJECT_COARSE_GENERATION;
    if (!pfn_present)
        return KWFEX_CACHE_REBIND_REJECT_PFN_UNAVAILABLE;
    if (writable_or_permission)
        return KWFEX_CACHE_REBIND_REJECT_WRITE_OR_PERM;
    return KWFEX_CACHE_REBIND_REJECT_OTHER;
}

static void kwfex_mm_zero_bytes(void *ptr, uint32_t len) {
    uint8_t *p = (uint8_t *)ptr;
    for (uint32_t i = 0; i < len; ++i) p[i] = 0;
}

static void kwfex_mtrack_poison(struct kwfex_mm_tracker *t) {
    if (!t) return;
    const int newly_poisoned = !t->mtrack_fail_closed;
    t->mtrack_fail_closed = 1u;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied) continue;
        e->desc.flags = KWFEX_MTRACK_PAGE_TRANSIENT;
        e->proof_flags = 0u;
        e->alias_count = 0u;
        e->token = 0;
        e->write_va = 0ULL;
        e->write_len = 0;
    }
    if (newly_poisoned)
        kwfex_mm_on_flush_tlb_all_reason(t, KWFEX_INV_REASON_UNKNOWN_FULL);
}

static int kwfex_mtrack_next_generation(struct kwfex_mm_tracker *t,
                                        uint64_t *counter,
                                        uint64_t *out_generation) {
    if (!t || !counter || !out_generation || *counter == 0ULL ||
        *counter == UINT64_MAX) {
        kwfex_mtrack_poison(t);
        return 0;
    }
    *out_generation = (*counter)++;
    return 1;
}

static struct kwfex_mtrack_page_entry *kwfex_mtrack_find_va(
    struct kwfex_mm_tracker *t, uint64_t asid, uint64_t va_page) {
    if (!t || t->mtrack_page_count == 0u) return 0;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (e->occupied && e->desc.asid == asid &&
            e->desc.va_page == va_page)
            return e;
    }
    return 0;
}

static const struct kwfex_mtrack_page_entry *kwfex_mtrack_find_va_const(
    const struct kwfex_mm_tracker *t, uint64_t asid, uint64_t va_page) {
    if (!t || t->mtrack_page_count == 0u) return 0;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        const struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (e->occupied && e->desc.asid == asid &&
            e->desc.va_page == va_page)
            return e;
    }
    return 0;
}

static uint32_t kwfex_mtrack_pfn_count(const struct kwfex_mm_tracker *t,
                                       uint64_t phys_pfn) {
    uint32_t count = 0;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        const struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (e->occupied && e->desc.phys_pfn == phys_pfn) ++count;
    }
    return count;
}

static void kwfex_mtrack_mark_pfn_transient(struct kwfex_mm_tracker *t,
                                             uint64_t phys_pfn,
                                             int advance_content) {
    if (!t || phys_pfn == 0ULL) return;
    uint64_t content_gen = 0;
    if (advance_content && !kwfex_mtrack_next_generation(
            t, &t->mtrack_next_content_gen, &content_gen))
        return;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied || e->desc.phys_pfn != phys_pfn) continue;
        if ((e->desc.flags & KWFEX_MTRACK_PAGE_WRITE_PENDING) != 0u &&
            e->token != 0ULL)
            continue;
        if (advance_content) e->desc.content_gen = content_gen;
        e->desc.flags = KWFEX_MTRACK_PAGE_TRANSIENT;
        e->proof_flags = 0u;
        e->alias_count = 0u;
        e->token = 0;
        e->write_va = 0ULL;
        e->write_len = 0;
        ++t->mtrack_transient_count;
    }
}

void kwfex_mm_mtrack_set_enabled(struct kwfex_mm_tracker *t,
                                 uint32_t enabled) {
    if (!t) return;
    if (!enabled) {
        const int was_enabled = t->mtrack_enabled != 0u;
        t->mtrack_enabled = 0u;
        kwfex_mm_mtrack_mark_all_transient(t, 0u);
        if (was_enabled)
            kwfex_mm_on_flush_tlb_all_reason(t, KWFEX_INV_REASON_UNKNOWN_FULL);
        return;
    }
    t->mtrack_enabled = !t->mtrack_fail_closed && !t->mtrack_ring_lost;
}

void kwfex_mm_mtrack_set_wafex_barrier_ready(struct kwfex_mm_tracker *t,
                                              uint32_t ready) {
    if (!t) return;
    const int was_ready = t->mtrack_wafex_barrier_ready != 0u;
    t->mtrack_wafex_barrier_ready = ready != 0u;
    if (!ready) {
        kwfex_mm_mtrack_mark_all_transient(t, 0u);
        if (was_ready)
            kwfex_mm_on_flush_tlb_all_reason(t, KWFEX_INV_REASON_UNKNOWN_FULL);
    }
}

void kwfex_mm_mtrack_set_writer_hooks(struct kwfex_mm_tracker *t,
                                      uint32_t hook_mask) {
    if (!t) return;
    const int was_complete = t->mtrack_writer_hooks == KWFEX_MTRACK_WRITER_ALL;
    t->mtrack_writer_hooks = hook_mask & KWFEX_MTRACK_WRITER_ALL;
    if (t->mtrack_writer_hooks != KWFEX_MTRACK_WRITER_ALL) {
        kwfex_mm_mtrack_mark_all_transient(t, 0u);
        if (was_complete)
            kwfex_mm_on_flush_tlb_all_reason(t, KWFEX_INV_REASON_UNKNOWN_FULL);
    }
}

int kwfex_mm_mtrack_kwshm_export_change(struct kwfex_mm_tracker *t,
                                        int delta) {
    if (!t || delta == 0) return 0;
    const uint32_t old_count = t->mtrack_kwshm_exports;
    if (delta > 0) {
        if ((uint32_t)delta > UINT32_MAX - old_count) {
            kwfex_mtrack_poison(t);
            return 0;
        }
        t->mtrack_kwshm_exports = old_count + (uint32_t)delta;
    } else {
        const uint32_t drop = (uint32_t)(-(int64_t)delta);
        if (drop > old_count) {
            kwfex_mtrack_poison(t);
            return 0;
        }
        t->mtrack_kwshm_exports = old_count - drop;
    }

    if ((old_count == 0u) != (t->mtrack_kwshm_exports == 0u)) {
        kwfex_mm_mtrack_mark_all_transient(t, 0u);
        uint64_t content_gen = 0ULL;
        if (!kwfex_mtrack_next_generation(
                t, &t->mtrack_next_content_gen, &content_gen))
            return 0;
        for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
            struct kwfex_mtrack_page_entry *entry = &t->mtrack_pages[i];
            if (entry->occupied) entry->desc.content_gen = content_gen;
        }
    }
    return 1;
}

static uint32_t kwfex_mtrack_proof_reject_reason(
    const struct kwfex_mm_tracker *t, uint32_t proof_flags,
    uint64_t proof_pfn) {
    if (!t) return KWFEX_MTRACK_TRACKER_REJECT_PROOF_TRACKER;
    if (!t->mtrack_enabled)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_DISABLED;
    if (t->mtrack_fail_closed)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_FAIL_CLOSED;
    if (t->mtrack_ring_lost)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_RING_LOST;
    if (!t->mtrack_wafex_barrier_ready)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_BARRIER;
    if (t->mtrack_writer_hooks != KWFEX_MTRACK_WRITER_ALL)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_WRITER_HOOKS;
    if (t->pgd_multithreaded)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_PGD_MULTI;
    if (t->pgd_has_unsafe_pending_write)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_UNSAFE_PENDING;
    if (t->mt_pending_write_overflowed)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_PENDING_OVERFLOW;
    if (t->exec_pfn_overflowed)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_EXEC_OVERFLOW;
    if (t->active_write_overflowed)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_ACTIVE_OVERFLOW;
    if (t->syscall_pending)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_SYSCALL_PENDING;
    if (t->mtrack_kwshm_exports != 0u)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_KWSHM;
    // A non-empty write-PFN set is relevant to this guard only when it
    // contains the guarded physical frame. Other PFNs cannot alias it. The
    // overflow bit above remains globally fail-closed; proof_pfn==0 keeps
    // promotion's stricter whole-tracker requirement.
    if (t->active_write_pfn_count != 0u &&
        (proof_pfn == 0ULL || kwfex_mm_is_active_write_pfn(t, proof_pfn)))
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_ACTIVE_WRITER;
    if (t->mt_pending_write_pfn_count != 0u &&
        (proof_pfn == 0ULL || kwfex_mm_is_mt_pending_write_pfn(t, proof_pfn)))
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_PENDING_WRITER;
    if ((proof_flags & ~KWFEX_MTRACK_PROOF_REQUIRED) != 0u ||
        (proof_flags & KWFEX_MTRACK_PROOF_REQUIRED) !=
            KWFEX_MTRACK_PROOF_REQUIRED)
        return KWFEX_MTRACK_TRACKER_REJECT_PROOF_FLAGS;
    return KWFEX_MTRACK_TRACKER_REJECT_NONE;
}

static int kwfex_mtrack_proof_ready(const struct kwfex_mm_tracker *t,
                                    uint32_t proof_flags) {
    return kwfex_mtrack_proof_reject_reason(t, proof_flags, 0ULL) ==
           KWFEX_MTRACK_TRACKER_REJECT_NONE;
}

int kwfex_mm_mtrack_record_mapping(struct kwfex_mm_tracker *t,
                                   uint64_t asid, uint64_t va_page,
                                   uint64_t phys_pfn, uint32_t mapping_flags,
                                   uint32_t proof_flags,
                                   struct kwfex_mtrack_page_desc_v1 *out_desc) {
    if (!t || !out_desc || asid == 0ULL || phys_pfn == 0ULL ||
        (va_page & (KWFEX_MM_PAGE_SIZE - 1ULL)) != 0ULL ||
        (proof_flags & ~KWFEX_MTRACK_PROOF_REQUIRED) != 0u ||
        (mapping_flags & ~(KWFEX_MTRACK_MAP_READ |
                           KWFEX_MTRACK_MAP_WRITABLE |
                           KWFEX_MTRACK_MAP_EXEC |
                           KWFEX_MTRACK_MAP_KWSHM |
                           KWFEX_MTRACK_MAP_SHARED)) != 0u)
        return 0;

    struct kwfex_mtrack_page_entry *e = kwfex_mtrack_find_va(t, asid, va_page);
    if (e && e->desc.phys_pfn == phys_pfn &&
        e->mapping_flags == mapping_flags && e->proof_flags == proof_flags) {
        *out_desc = e->desc;
        return 1;
    }
    if (e && (e->token != 0ULL ||
              (e->desc.flags & KWFEX_MTRACK_PAGE_WRITE_PENDING) != 0u)) {
        kwfex_mm_mtrack_mark_all_transient(t, 0u);
        ++t->mtrack_reject_count;
        return 0;
    }

    uint64_t mapping_gen = 0;
    if (!kwfex_mtrack_next_generation(t, &t->mtrack_next_mapping_gen,
                                      &mapping_gen))
        return 0;
    uint64_t content_gen = 0;
    if (e) {
        kwfex_mtrack_mark_pfn_transient(t, e->desc.phys_pfn, 1);
        e->desc.flags = KWFEX_MTRACK_PAGE_TRANSIENT;
    }
    uint32_t same_pfn = 0;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        const struct kwfex_mtrack_page_entry *other = &t->mtrack_pages[i];
        if (other->occupied && other->desc.phys_pfn == phys_pfn) {
            if (same_pfn == 0u) content_gen = other->desc.content_gen;
            else if (content_gen != other->desc.content_gen) {
                kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 1);
                content_gen = t->mtrack_pages[i].desc.content_gen;
            }
            ++same_pfn;
        }
    }
    if (same_pfn != 0u)
        kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 0);
    if (same_pfn == 0u &&
        !kwfex_mtrack_next_generation(t, &t->mtrack_next_content_gen,
                                      &content_gen))
        return 0;

    if (!e) {
        for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
            if (!t->mtrack_pages[i].occupied) {
                e = &t->mtrack_pages[i];
                e->occupied = 1u;
                ++t->mtrack_page_count;
                break;
            }
        }
    }
    if (!e) {
        kwfex_mtrack_poison(t);
        ++t->mtrack_reject_count;
        return 0;
    }
    *e = (struct kwfex_mtrack_page_entry){
        .desc = {
            .asid = asid,
            .va_page = va_page,
            .phys_pfn = phys_pfn,
            .mapping_gen = mapping_gen,
            .content_gen = content_gen,
            .flags = KWFEX_MTRACK_PAGE_TRANSIENT,
            .reserved = 0u,
        },
        .mapping_flags = mapping_flags,
        .proof_flags = proof_flags,
        .occupied = 1u,
    };
    *out_desc = e->desc;
    return 1;
}

uint32_t kwfex_mm_mtrack_arm_pfn(struct kwfex_mm_tracker *t,
                                 uint64_t phys_pfn,
                                 uint32_t expected_alias_count,
                                 uint32_t proof_flags) {
    if (!t || phys_pfn == 0ULL || expected_alias_count == 0u ||
        !kwfex_mtrack_proof_ready(t, proof_flags)) {
        if (t) ++t->mtrack_reject_count;
        if (t && phys_pfn) kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 0);
        return 0u;
    }
    const uint32_t actual_alias_count = kwfex_mtrack_pfn_count(t, phys_pfn);
    if (actual_alias_count != expected_alias_count) {
        ++t->mtrack_reject_count;
        kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 0);
        return 0u;
    }
    uint64_t content_gen = 0;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied || e->desc.phys_pfn != phys_pfn) continue;
        const uint32_t required_map = KWFEX_MTRACK_MAP_READ |
                                      KWFEX_MTRACK_MAP_WRITABLE |
                                      KWFEX_MTRACK_MAP_EXEC;
        if ((e->mapping_flags & required_map) != required_map ||
            (e->mapping_flags & KWFEX_MTRACK_MAP_KWSHM) != 0u ||
            (e->desc.flags & KWFEX_MTRACK_PAGE_WRITE_PENDING) != 0u) {
            ++t->mtrack_reject_count;
            kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 0);
            return 0u;
        }
        if (content_gen == 0ULL) content_gen = e->desc.content_gen;
        else if (content_gen != e->desc.content_gen) {
            ++t->mtrack_reject_count;
            kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 0);
            return 0u;
        }
    }
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied || e->desc.phys_pfn != phys_pfn) continue;
        e->proof_flags = proof_flags;
        e->alias_count = actual_alias_count;
        e->desc.flags = KWFEX_MTRACK_PAGE_CODE_GUARD;
    }
    ++t->mtrack_arm_count;
    return actual_alias_count;
}

int kwfex_mm_mtrack_describe(const struct kwfex_mm_tracker *t,
                             uint64_t asid, uint64_t va_page,
                             struct kwfex_mtrack_page_desc_v1 *out_desc) {
    if (!t || !out_desc || (va_page & (KWFEX_MM_PAGE_SIZE - 1ULL)) != 0ULL)
        return 0;
    const struct kwfex_mtrack_page_entry *e =
        kwfex_mtrack_find_va_const(t, asid, va_page);
    if (!e) return 0;
    *out_desc = e->desc;
    return 1;
}

int kwfex_mm_mtrack_write_begin(struct kwfex_mm_tracker *t,
                                uint64_t asid, uint64_t va,
                                uint64_t phys_pfn, uint64_t mapping_gen,
                                uint64_t content_gen, uint32_t store_len,
                                kwfex_mtrack_invalidate_fn invalidate,
                                void *opaque, uint64_t *out_token) {
    if (t) t->mtrack_last_tracker_begin_reject_reason =
        KWFEX_MTRACK_TRACKER_REJECT_NONE;
    if (!t || !out_token || !invalidate || store_len == 0u ||
        store_len > KWFEX_MM_PAGE_SIZE ||
        asid == 0ULL || phys_pfn == 0ULL) {
        if (t) t->mtrack_last_tracker_begin_reject_reason =
            KWFEX_MTRACK_TRACKER_REJECT_INPUT;
        if (t) ++t->mtrack_reject_count;
        return 0;
    }
    const uint64_t va_page = va & KWFEX_MM_PAGE_MASK;
    struct kwfex_mtrack_page_entry *target =
        kwfex_mtrack_find_va(t, asid, va_page);
    const uint64_t offset = va & (KWFEX_MM_PAGE_SIZE - 1ULL);
    uint32_t target_reject_reason = KWFEX_MTRACK_TRACKER_REJECT_NONE;
    if (!target)
        target_reject_reason = KWFEX_MTRACK_TRACKER_REJECT_TARGET_MISSING;
    else if (target->desc.phys_pfn != phys_pfn)
        target_reject_reason = KWFEX_MTRACK_TRACKER_REJECT_TARGET_PFN;
    else if (target->desc.mapping_gen != mapping_gen)
        target_reject_reason =
            KWFEX_MTRACK_TRACKER_REJECT_TARGET_MAPPING_GEN;
    else if (target->desc.content_gen != content_gen)
        target_reject_reason =
            KWFEX_MTRACK_TRACKER_REJECT_TARGET_CONTENT_GEN;
    else if ((target->desc.flags & KWFEX_MTRACK_PAGE_CODE_GUARD) == 0u)
        target_reject_reason =
            KWFEX_MTRACK_TRACKER_REJECT_TARGET_NOT_GUARDED;
    else if (store_len > KWFEX_MM_PAGE_SIZE ||
             offset > KWFEX_MM_PAGE_SIZE - store_len)
        target_reject_reason = KWFEX_MTRACK_TRACKER_REJECT_TARGET_SPAN;
    else {
        const uint32_t proof_reject_reason =
            kwfex_mtrack_proof_reject_reason(t, target->proof_flags,
                                              target->desc.phys_pfn);
        if (proof_reject_reason != KWFEX_MTRACK_TRACKER_REJECT_NONE)
            target_reject_reason = proof_reject_reason;
    }
    if (target_reject_reason != KWFEX_MTRACK_TRACKER_REJECT_NONE) {
        t->mtrack_last_tracker_begin_reject_reason = target_reject_reason;
        ++t->mtrack_reject_count;
        kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 0);
        return 0;
    }
    if (t->mtrack_next_token == 0ULL || t->mtrack_next_token == UINT64_MAX) {
        t->mtrack_last_tracker_begin_reject_reason =
            KWFEX_MTRACK_TRACKER_REJECT_TOKEN;
        kwfex_mtrack_poison(t);
        ++t->mtrack_reject_count;
        return 0;
    }
    const uint32_t actual_alias_count = kwfex_mtrack_pfn_count(t, phys_pfn);
    if (actual_alias_count == 0u || actual_alias_count != target->alias_count) {
        t->mtrack_last_tracker_begin_reject_reason =
            KWFEX_MTRACK_TRACKER_REJECT_ALIAS_COUNT;
        ++t->mtrack_reject_count;
        kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 0);
        return 0;
    }
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied || e->desc.phys_pfn != phys_pfn) continue;
        if (e->alias_count != actual_alias_count ||
            e->desc.content_gen != content_gen ||
            e->desc.flags != KWFEX_MTRACK_PAGE_CODE_GUARD || e->token != 0ULL ||
            (e->proof_flags & KWFEX_MTRACK_PROOF_REQUIRED) !=
                KWFEX_MTRACK_PROOF_REQUIRED) {
            t->mtrack_last_tracker_begin_reject_reason =
                KWFEX_MTRACK_TRACKER_REJECT_ALIAS_STATE;
            ++t->mtrack_reject_count;
            kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 0);
            return 0;
        }
    }
    uint64_t token = t->mtrack_next_token++;
    uint64_t pending_content_gen = 0;
    if (!kwfex_mtrack_next_generation(t, &t->mtrack_next_content_gen,
                                      &pending_content_gen)) {
        t->mtrack_last_tracker_begin_reject_reason =
            KWFEX_MTRACK_TRACKER_REJECT_GENERATION;
        return 0;
    }
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied || e->desc.phys_pfn != phys_pfn) continue;
        e->desc.content_gen = pending_content_gen;
        e->desc.flags = KWFEX_MTRACK_PAGE_WRITE_PENDING;
        e->token = token;
        e->write_va = va;
        e->write_len = store_len;
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!invalidate(opaque, phys_pfn)) {
        t->mtrack_last_tracker_begin_reject_reason =
            KWFEX_MTRACK_TRACKER_REJECT_INVALIDATE;
        kwfex_mm_mtrack_abort_pfn(t, phys_pfn);
        ++t->mtrack_reject_count;
        return 0;
    }
    *out_token = token;
    ++t->mtrack_begin_count;
    return 1;
}

int kwfex_mm_mtrack_write_commit(struct kwfex_mm_tracker *t,
                                 uint64_t token, uint64_t asid,
                                 uint64_t va, uint64_t phys_pfn,
                                 uint64_t mapping_gen, uint32_t written_len) {
    if (!t || token == 0ULL || phys_pfn == 0ULL || written_len == 0u) {
        if (t) ++t->mtrack_reject_count;
        return 0;
    }
    const uint64_t va_page = va & KWFEX_MM_PAGE_MASK;
    struct kwfex_mtrack_page_entry *target =
        kwfex_mtrack_find_va(t, asid, va_page);
    const uint32_t expected_alias_count = target ? target->alias_count : 0u;
    const uint32_t actual_alias_count = kwfex_mtrack_pfn_count(t, phys_pfn);
    if (!target || target->desc.phys_pfn != phys_pfn ||
        target->desc.mapping_gen != mapping_gen || target->token != token ||
        target->write_va != va || target->write_len != written_len ||
        actual_alias_count == 0u ||
        actual_alias_count != expected_alias_count) {
        kwfex_mm_mtrack_abort_pfn(t, phys_pfn);
        ++t->mtrack_reject_count;
        return 0;
    }
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        const struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (e->occupied && e->desc.phys_pfn == phys_pfn &&
            (e->token != token ||
             e->desc.flags != KWFEX_MTRACK_PAGE_WRITE_PENDING ||
             e->write_va != va || e->write_len != written_len)) {
            kwfex_mm_mtrack_abort_pfn(t, phys_pfn);
            ++t->mtrack_reject_count;
            return 0;
        }
    }
    uint64_t committed_content_gen = 0;
    if (!kwfex_mtrack_next_generation(t, &t->mtrack_next_content_gen,
                                      &committed_content_gen)) {
        kwfex_mm_mtrack_abort_pfn(t, phys_pfn);
        return 0;
    }
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied || e->desc.phys_pfn != phys_pfn) continue;
        e->desc.content_gen = committed_content_gen;
        e->desc.flags = KWFEX_MTRACK_PAGE_CODE_GUARD;
        e->token = 0ULL;
        e->write_va = 0ULL;
        e->write_len = 0u;
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    ++t->mtrack_commit_count;
    return 1;
}

int kwfex_mm_mtrack_kernel_write_begin(
    struct kwfex_mm_tracker *t, uint64_t phys_pfn_start,
    uint64_t phys_pfn_end, kwfex_mtrack_invalidate_fn invalidate,
    void *opaque) {
    if (!t || phys_pfn_end <= phys_pfn_start) return 0;
    int saw_guarded_pfn = 0;
    int ok = 1;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        const struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (e->occupied && e->desc.phys_pfn >= phys_pfn_start &&
            e->desc.phys_pfn < phys_pfn_end &&
            (e->desc.flags & (KWFEX_MTRACK_PAGE_CODE_GUARD |
                              KWFEX_MTRACK_PAGE_WRITE_PENDING)) != 0u) {
            saw_guarded_pfn = 1;
            break;
        }
    }
    if (!saw_guarded_pfn) return 1;
    if (phys_pfn_end - phys_pfn_start > 64ULL) {
        kwfex_mm_mtrack_mark_all_transient(t, 0u);
        uint64_t content_gen = 0ULL;
        if (!kwfex_mtrack_next_generation(
                t, &t->mtrack_next_content_gen, &content_gen))
            return 0;
        for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
            struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
            if (e->occupied) e->desc.content_gen = content_gen;
        }
        ++t->mtrack_reject_count;
        return 0;
    }
    saw_guarded_pfn = 0;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        const struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied || e->desc.phys_pfn < phys_pfn_start ||
            e->desc.phys_pfn >= phys_pfn_end ||
            (e->desc.flags & (KWFEX_MTRACK_PAGE_CODE_GUARD |
                              KWFEX_MTRACK_PAGE_WRITE_PENDING)) == 0u)
            continue;
        const uint64_t pfn = e->desc.phys_pfn;
        int seen = 0;
        for (uint32_t j = 0; j < i; ++j) {
            const struct kwfex_mtrack_page_entry *prior = &t->mtrack_pages[j];
            if (prior->occupied && prior->desc.phys_pfn == pfn &&
                prior->desc.phys_pfn >= phys_pfn_start &&
                prior->desc.phys_pfn < phys_pfn_end &&
                (prior->desc.flags & (KWFEX_MTRACK_PAGE_CODE_GUARD |
                                      KWFEX_MTRACK_PAGE_WRITE_PENDING)) != 0u) {
                seen = 1;
                break;
            }
        }
        if (seen) continue;
        saw_guarded_pfn = 1;
        // Invalidate eligibility and advance content_gen before the kernel
        // store. This path deliberately stays transient after the write.
        if ((e->desc.flags & KWFEX_MTRACK_PAGE_WRITE_PENDING) != 0u)
            kwfex_mm_mtrack_abort_pfn(t, pfn);
        else
            kwfex_mtrack_mark_pfn_transient(t, pfn, 1);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (!invalidate || !invalidate(opaque, pfn)) ok = 0;
    }
    if (!saw_guarded_pfn) return 1;
    if (!ok) {
        kwfex_mm_mtrack_mark_all_transient(t, 0u);
        ++t->mtrack_reject_count;
    }
    return ok;
}

void kwfex_mm_mtrack_abort_pfn(struct kwfex_mm_tracker *t,
                               uint64_t phys_pfn) {
    if (!t) return;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (e->occupied && e->desc.phys_pfn == phys_pfn)
            e->token = 0ULL;
    }
    kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 1);
}

void kwfex_mm_mtrack_unmap(struct kwfex_mm_tracker *t,
                           uint64_t asid, uint64_t va_page) {
    if (!t) return;
    struct kwfex_mtrack_page_entry *e =
        kwfex_mtrack_find_va(t, asid, va_page);
    if (!e) return;
    const uint64_t pfn = e->desc.phys_pfn;
    kwfex_mtrack_mark_pfn_transient(t, pfn, 1);
    kwfex_mm_zero_bytes(e, (uint32_t)sizeof(*e));
    if (t->mtrack_page_count) --t->mtrack_page_count;
    uint64_t mapping_gen = 0;
    if (!kwfex_mtrack_next_generation(t, &t->mtrack_next_mapping_gen,
                                      &mapping_gen))
        return;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *other = &t->mtrack_pages[i];
        if (other->occupied && other->desc.phys_pfn == pfn) {
            other->desc.mapping_gen = mapping_gen;
            other->desc.flags = KWFEX_MTRACK_PAGE_TRANSIENT;
            other->proof_flags = 0u;
            other->token = 0ULL;
        }
    }
}

uint32_t kwfex_mm_mtrack_mark_range_transient(struct kwfex_mm_tracker *t,
                                              uint64_t asid,
                                              uint64_t va_start,
                                              uint64_t va_end) {
    if (!t) return 0u;
    if (va_end <= va_start || va_end > UINT64_MAX - (KWFEX_MM_PAGE_SIZE - 1ULL)) {
        kwfex_mm_mtrack_mark_all_transient(t, 1u);
        kwfex_mm_mtrack_mapping_changed_all(t);
        return 1u;
    }
    if (va_end - va_start > 64ULL * KWFEX_MM_PAGE_SIZE) {
        kwfex_mm_mtrack_mapping_changed_all(t);
        return 1u;
    }
    const uint64_t start = va_start & KWFEX_MM_PAGE_MASK;
    const uint64_t end = (va_end + KWFEX_MM_PAGE_SIZE - 1ULL) & KWFEX_MM_PAGE_MASK;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        const struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied || e->desc.asid != asid ||
            e->desc.va_page < start || e->desc.va_page >= end)
            continue;
        uint64_t pfn = e->desc.phys_pfn;
        int seen = 0;
        for (uint32_t j = 0; j < i; ++j) {
            const struct kwfex_mtrack_page_entry *prior = &t->mtrack_pages[j];
            if (prior->occupied && prior->desc.asid == asid &&
                prior->desc.va_page >= start && prior->desc.va_page < end &&
                prior->desc.phys_pfn == pfn) {
                seen = 1;
                break;
            }
        }
        if (seen) continue;
        kwfex_mtrack_mark_pfn_transient(t, pfn, 0);
        uint64_t mapping_gen = 0;
        if (!kwfex_mtrack_next_generation(t, &t->mtrack_next_mapping_gen,
                                          &mapping_gen))
            return 0u;
        for (uint32_t j = 0; j < KWFEX_MTRACK_PAGE_CAP; ++j) {
            struct kwfex_mtrack_page_entry *alias = &t->mtrack_pages[j];
            if (alias->occupied && alias->desc.phys_pfn == pfn) {
                alias->desc.mapping_gen = mapping_gen;
                alias->proof_flags = 0u;
                alias->alias_count = 0u;
            }
        }
    }
    return 0u;
}

static int kwfex_mtrack_mapping_changed_one(struct kwfex_mm_tracker *t,
                                             uint64_t phys_pfn) {
    int found = 0;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        if (t->mtrack_pages[i].occupied &&
            t->mtrack_pages[i].desc.phys_pfn == phys_pfn) {
            found = 1;
            break;
        }
    }
    if (!found) return 0;

    uint64_t mapping_gen = 0ULL;
    if (!kwfex_mtrack_next_generation(
            t, &t->mtrack_next_mapping_gen, &mapping_gen))
        return -1;
    kwfex_mtrack_mark_pfn_transient(t, phys_pfn, 0);
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *entry = &t->mtrack_pages[i];
        if (!entry->occupied || entry->desc.phys_pfn != phys_pfn) continue;
        entry->desc.mapping_gen = mapping_gen;
        entry->proof_flags = 0u;
        entry->alias_count = 0u;
        entry->token = 0ULL;
        entry->write_va = 0ULL;
        entry->write_len = 0u;
    }
    return 1;
}

uint32_t kwfex_mm_mtrack_mapping_changed_pfns(struct kwfex_mm_tracker *t,
                                              uint64_t phys_pfn_start,
                                              uint64_t phys_pfn_end) {
    if (!t || phys_pfn_end <= phys_pfn_start) return 0u;
    if (phys_pfn_end - phys_pfn_start > 64ULL) {
        kwfex_mm_mtrack_mapping_changed_all(t);
        return 1u;
    }
    uint32_t changed = 0u;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        const struct kwfex_mtrack_page_entry *entry = &t->mtrack_pages[i];
        const uint64_t pfn = entry->desc.phys_pfn;
        if (!entry->occupied || pfn < phys_pfn_start || pfn >= phys_pfn_end)
            continue;
        uint32_t seen = 0u;
        for (uint32_t j = 0; j < i; ++j) {
            if (t->mtrack_pages[j].occupied &&
                t->mtrack_pages[j].desc.phys_pfn == pfn) {
                seen = 1u;
                break;
            }
        }
        if (seen) continue;
        int one = kwfex_mtrack_mapping_changed_one(t, pfn);
        if (one < 0) return changed;
        if (one > 0) ++changed;
    }
    return changed;
}

void kwfex_mm_mtrack_mapping_changed_all(struct kwfex_mm_tracker *t) {
    if (!t) return;
    uint64_t mapping_gen = 0ULL;
    if (!kwfex_mtrack_next_generation(
            t, &t->mtrack_next_mapping_gen, &mapping_gen))
        return;
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *entry = &t->mtrack_pages[i];
        if (!entry->occupied) continue;
        entry->desc.mapping_gen = mapping_gen;
        entry->desc.flags = KWFEX_MTRACK_PAGE_TRANSIENT;
        entry->proof_flags = 0u;
        entry->alias_count = 0u;
        entry->token = 0ULL;
        entry->write_va = 0ULL;
        entry->write_len = 0u;
    }
}

// A caller already emitting OVERFLOW or FLUSH_ALL must revoke guards
// without recursively publishing a second event or consuming its sequence.
static void kwfex_mtrack_revoke_all(struct kwfex_mm_tracker *t,
                                     uint32_t lost_notification) {
    if (lost_notification) {
        t->mtrack_ring_lost = 1u;
        t->mtrack_fail_closed = 1u;
    }
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied) continue;
        e->desc.flags = KWFEX_MTRACK_PAGE_TRANSIENT;
        e->proof_flags = 0u;
        e->alias_count = 0u;
        e->token = 0ULL;
        e->write_va = 0ULL;
        e->write_len = 0u;
        ++t->mtrack_transient_count;
    }
}

void kwfex_mm_mtrack_mark_all_transient(struct kwfex_mm_tracker *t,
                                        uint32_t lost_notification) {
    if (!t) return;
    const int newly_lost = lost_notification && !t->mtrack_ring_lost;
    kwfex_mtrack_revoke_all(t, lost_notification);
    if (newly_lost)
        kwfex_mm_on_flush_tlb_all_reason(t, KWFEX_INV_REASON_UNKNOWN_FULL);
}

static void kwfex_exec_va_bloom_clear(struct kwfex_mm_tracker *t) {
    kwfex_mm_zero_bytes(t->exec_va_bloom, (uint32_t)sizeof(t->exec_va_bloom));
    t->exec_va_bloom_count = 0u;
    t->exec_va_bloom_overflowed = 0u;
}

static uint64_t kwfex_va_bloom_mix(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static void kwfex_exec_va_bloom_add(struct kwfex_mm_tracker *t, uint64_t va) {
    if (t->exec_va_bloom_overflowed)
        return;
    if (t->exec_va_bloom_count >= 512u) {
        t->exec_va_bloom_overflowed = 1u;
        return;
    }
    uint64_t page = va >> 12;
    uint64_t h1 = kwfex_va_bloom_mix(page);
    uint64_t h2 = kwfex_va_bloom_mix(page ^ 0xd6e8feb86659fd93ULL);
    uint32_t b1 = (uint32_t)(h1 & 1023u);
    uint32_t b2 = (uint32_t)(h2 & 1023u);
    int was_set = ((t->exec_va_bloom[b1 >> 6] >> (b1 & 63u)) & 1ULL) &&
                  ((t->exec_va_bloom[b2 >> 6] >> (b2 & 63u)) & 1ULL);
    t->exec_va_bloom[b1 >> 6] |= (1ULL << (b1 & 63u));
    t->exec_va_bloom[b2 >> 6] |= (1ULL << (b2 & 63u));
    if (!was_set)
        ++t->exec_va_bloom_count;
}

static int kwfex_exec_va_bloom_test_page(const struct kwfex_mm_tracker *t,
                                         uint64_t page) {
    uint64_t h1 = kwfex_va_bloom_mix(page);
    uint64_t h2 = kwfex_va_bloom_mix(page ^ 0xd6e8feb86659fd93ULL);
    uint32_t b1 = (uint32_t)(h1 & 1023u);
    uint32_t b2 = (uint32_t)(h2 & 1023u);
    return (((t->exec_va_bloom[b1 >> 6] >> (b1 & 63u)) & 1ULL) != 0ULL) &&
           (((t->exec_va_bloom[b2 >> 6] >> (b2 & 63u)) & 1ULL) != 0ULL);
}

int kwfex_mm_exec_va_may_overlap(const struct kwfex_mm_tracker *t,
                                 uint64_t start, uint64_t end) {
    if (!t || end <= start)
        return 1;
    uint64_t aligned_start = start & KWFEX_MM_PAGE_MASK;
    uint64_t aligned_end = (end + (KWFEX_MM_PAGE_SIZE - 1ULL)) & KWFEX_MM_PAGE_MASK;
    if (aligned_end <= aligned_start)
        return 1;
    if (t->exec_va_bloom_overflowed)
        return 1;
    uint64_t pages = (aligned_end - aligned_start) >> 12;
    // C2 W138: Enforce >64-page fail-closed guard BEFORE empty-Bloom fast-path
    // so kwfex_mm_exec_va_may_overlap() strictly matches its documented contract.
    if (pages > 64u)
        return 1;
    if (t->exec_va_bloom_count == 0u)
        return 0;
    uint64_t p0 = aligned_start >> 12;
    for (uint64_t i = 0; i < pages; ++i) {
        if (kwfex_exec_va_bloom_test_page(t, p0 + i))
            return 1;
    }
    return 0;
}

static void kwfex_exec_pfns_clear(struct kwfex_mm_tracker *t) {
    kwfex_mm_zero_bytes(t->exec_pfns, (uint32_t)sizeof(t->exec_pfns));
    t->exec_pfn_count = 0;
    t->exec_pfn_overflowed = 0;
    t->data_cache_flush_pending = 0;
}

static void kwfex_write_pfns_clear(struct kwfex_mm_tracker *t) {
    kwfex_mm_zero_bytes(t->active_write_pfns, (uint32_t)sizeof(t->active_write_pfns));
    t->active_write_pfn_count = 0;
    t->active_write_overflowed = 0;
}

static void kwfex_mt_write_pfns_clear(struct kwfex_mm_tracker *t) {
    kwfex_mm_zero_bytes(t->mt_pending_write_pfns, (uint32_t)sizeof(t->mt_pending_write_pfns));
    t->mt_pending_write_pfn_count = 0;
    t->mt_pending_write_overflowed = 0;
    t->mt_unmapped_va_count = 0;
}

static int kwfex_syscall_is_blocking_user_write(uint64_t nr);
static int kwfex_mt_write_pfn_insert(struct kwfex_mm_tracker *t, uint64_t phys_pfn);

static int kwfex_mt_unmapped_va_add(struct kwfex_mm_tracker *t, uint64_t va) {
    va &= KWFEX_MM_PAGE_MASK;
    for (uint32_t i = 0; i < t->mt_unmapped_va_count; ++i) {
        if (t->mt_unmapped_vas[i] == va)
            return 1;
    }
    if (t->mt_unmapped_va_count >= KWFEX_MT_UNMAPPED_VA_CAP)
        return 0;
    t->mt_unmapped_vas[t->mt_unmapped_va_count++] = va;
    return 1;
}

static void kwfex_mark_pgd_unsafe(struct kwfex_mm_tracker *t);

static void kwfex_mt_diag_bump(struct kwfex_mm_tracker *t,
                               enum kwfex_mt_diag_reason reason) {
    unsigned idx = (unsigned)reason;
    if (idx < KWFEX_MT_DIAG_REASON_COUNT) {
        t->diag_mt_reason_bits |= (1u << idx);
        ++t->diag_mt_reason_counts[idx];
    }
}

static int kwfex_mt_recheck_unmapped_vas(struct kwfex_mm_tracker *t,
                                         kwfex_va_to_pfn_fn va_to_pfn,
                                         void *opaque) {
    if (t->mt_unmapped_va_count == 0u)
        return 0;
    if (!va_to_pfn || t->exec_pfn_overflowed || t->mt_pending_write_overflowed) {
        if (t->mt_pending_write_overflowed)
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_MT_PFN_OVERFLOW);
        kwfex_mark_pgd_unsafe(t);
        return 1;
    }
    uint32_t write_idx = 0;
    uint32_t compacted = 0;
    for (uint32_t i = 0; i < t->mt_unmapped_va_count; ++i) {
        uint64_t va = t->mt_unmapped_vas[i];
        int valid = 0;
        uint64_t pfn = va_to_pfn(opaque, va, &valid);
        if (!valid) {
            t->mt_unmapped_vas[write_idx++] = va;
            continue;
        }
        if (kwfex_mm_is_exec_pfn(t, pfn)) {
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_SAW_EXEC);
            kwfex_mark_pgd_unsafe(t);
            return 1;
        }
        if (!kwfex_mt_write_pfn_insert(t, pfn)) {
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_MT_PFN_OVERFLOW);
            kwfex_mark_pgd_unsafe(t);
            return 1;
        }
        // B2 fix: resolved non-exec VA is now permanently recorded in
        // mt_pending_write_pfns[]; compact it out of mt_unmapped_vas[] so
        // demand-paged buffers cannot monotonically exhaust the 256-slot cap.
        ++compacted;
    }
    t->mt_unmapped_va_count = write_idx;
    if (compacted) {
        t->diag_mt_reason_bits |= (1u << (unsigned)KWFEX_MT_DIAG_UNMAPPED_COMPACTED);
        t->diag_mt_reason_counts[KWFEX_MT_DIAG_UNMAPPED_COMPACTED] += compacted;
    }
    return 0;
}

// Returns: 1 = all pages valid non-exec & recorded;
//          0 = unmapped page(s) recorded in mt_unmapped_vas (flush this call only);
//         -1 = exec overlap / >256 pages / overflow (set pgd_has_unsafe_pending_write=1).
static int kwfex_entry_validate_and_record_range(struct kwfex_mm_tracker *t,
                                                 uint64_t buf, uint64_t len,
                                                 kwfex_va_to_pfn_fn va_to_pfn,
                                                 void *opaque);

static uint32_t kwfex_pfn_hash_masked(uint64_t pfn, uint32_t mask) {
    // SplitMix64-style finalizer mixed down to caller's power-of-2 mask.
    pfn ^= pfn >> 30;
    pfn *= 0xbf58476d1ce4e5b9ULL;
    pfn ^= pfn >> 27;
    return (uint32_t)pfn & mask;
}

static uint32_t kwfex_pfn_hash(uint64_t pfn) {
    return kwfex_pfn_hash_masked(pfn, KWFEX_EXEC_PFN_MASK);
}

static void kwfex_emit(struct kwfex_mm_tracker *t, enum kwfex_inv_kind kind,
                       uint64_t va_start, uint64_t va_end, uint64_t phys_pfn) {
    uint64_t seq = ++t->code_gen;
    // C2 W162: never emit seq==0 on 64-bit wrap (would alias fresh cursor last_seq==0).
    if (__builtin_expect(seq == 0ULL, 0)) {
        kwfex_mtrack_revoke_all(t, 1u);
        seq = ++t->code_gen;
        kind = KWFEX_INV_OVERFLOW;
        t->coarse_code_gen = seq;
    }
    // The ring sequence advances for every precise event. Wafex's cache-wide
    // epoch advances only when a targeted event cannot prove that unrelated
    // entries remain valid.
    if (kind == KWFEX_INV_OVERFLOW ||
        kind == KWFEX_INV_FLUSH_ALL ||
        (kind == KWFEX_INV_KERNEL_WRITE && phys_pfn == 0ULL))
        t->coarse_code_gen = seq;
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    if (kind == KWFEX_INV_FLUSH_ALL || kind == KWFEX_INV_OVERFLOW) {
        HD_INC(KWFEX_HD_TOTAL);
        HD_INC(KWFEX_HD_FLUSH_ALL);
    } else if (kind == KWFEX_INV_KERNEL_WRITE && phys_pfn == 0ULL) {
        HD_INC(KWFEX_HD_TOTAL);
        HD_INC(KWFEX_HD_KWRITE);
    }
#endif
    struct kwfex_inv_event *ev = &t->ring[seq & KWFEX_INV_RING_MASK];
    ev->seq = seq;
    ev->as_id = t->active_as_id;
    ev->pgd = t->active_pgd;
    ev->va_start = va_start;
    ev->va_end = va_end;
    ev->phys_pfn = phys_pfn;
    ev->kind = (uint32_t)kind;
    ev->_pad = 0;
    FET_RECORD(t, KWFEX_FET_INVALIDATION, (uint64_t)kind, va_start,
               va_end, phys_pfn, 0u);
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    if ((kind == KWFEX_INV_KERNEL_WRITE ||
         kind == KWFEX_INV_KERNEL_WRITE_REBINDABLE) && phys_pfn == 0ULL)
        kwfex_kwrite_provenance_record(t, seq, (uint32_t)kind);
#endif
}

// Emit a rebindable wildcard kernel write (kind 8u, preserving coarse_code_gen
// so clean RO entries rebind via live 128-bit SipHash + C3-w147 2-page retire)
// ONLY when C3-w148 support is compiled in AND all PFN alias tables are intact.
// Otherwise falls back strictly to hard KWFEX_INV_KERNEL_WRITE (5u, pfn=0).
static void kwfex_inv_reason_bump(struct kwfex_mm_tracker *t,
                                  enum kwfex_inv_reason r) {
    if (t && (unsigned)r < (unsigned)KWFEX_INV_REASON_COUNT)
        ++t->count_inv_reason[r];
}

enum kwfex_inv_reason kwfex_mm_classify_full_flush_reason(
    const struct kwfex_mm_tracker *t, int untagged_flush_active) {
    if (!t)
        return KWFEX_INV_REASON_UNKNOWN_FULL;
    if (untagged_flush_active || t->pgd_has_unsafe_pending_write ||
        t->mt_pending_write_overflowed)
        return KWFEX_INV_REASON_UNSAFE_PENDING_WR;
    if (t->syscall_pending && t->syscall_has_record) {
        uint64_t nr = t->pending_syscall.nr;
        // Diagnostic attribution only: exec's old-mm teardown remains a hard
        // FLUSH_ALL until a separate proof can narrow that path.
        if (nr == 59ULL || nr == 322ULL)
            return KWFEX_INV_REASON_EXEC_HARD_FALLBACK;
        if (nr == 61ULL)
            return KWFEX_INV_REASON_WAIT4;
        if (nr == 58ULL ||
            (nr == 56ULL && (t->pending_syscall.arg0 & 0x00000100ULL) != 0ULL) ||
            nr == 435ULL)
            return KWFEX_INV_REASON_VFORK_SHARED_MM;
    }
    if (t->pgd_multithreaded)
        return KWFEX_INV_REASON_VFORK_SHARED_MM;
    return KWFEX_INV_REASON_UNKNOWN_FULL;
}

static void kwfex_emit_kwrite_rebindable(struct kwfex_mm_tracker *t) {
    kwfex_exec_pfns_clear(t);
    kwfex_write_pfns_clear(t);
    ++t->count_kernel_write;
    kwfex_inv_reason_bump(t, KWFEX_INV_REASON_KWRITE_WILDCARD);
    if (t->diag_kwrite_reason == KWFEX_KWRITE_PROV_UNCLASSIFIED)
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_REBINDABLE_WILDCARD);
#ifdef WAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE
    if (!t->exec_pfn_overflowed && !t->active_write_overflowed &&
        !t->mt_pending_write_overflowed) {
        ++t->count_kwrite_rebindable;
        kwfex_emit(t, KWFEX_INV_KERNEL_WRITE_REBINDABLE, 0, ~0ULL, 0);
        return;
    }
#endif
    if (t->diag_kwrite_reason == KWFEX_KWRITE_PROV_UNCLASSIFIED ||
        t->diag_kwrite_reason == KWFEX_KWRITE_PROV_REBINDABLE_WILDCARD)
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_REBIND_GUARD);
    HD_INC(KWFEX_HD_REBIND_FALLBACK);
    kwfex_emit(t, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
}

void kwfex_mm_init(struct kwfex_mm_tracker *t) {
    kwfex_mm_zero_bytes(t, (uint32_t)sizeof(*t));
    t->initialized = 1;
    t->next_as_id = 1;
    t->active_as_id = 1;
    t->active_as_gen = 1;
    t->code_gen = 0;
    t->mtrack_next_mapping_gen = 1ULL;
    t->mtrack_next_content_gen = 1ULL;
    t->mtrack_next_token = 1ULL;
}

void kwfex_mm_host_reset(struct kwfex_mm_tracker *t) {
    uint64_t next_id = t->initialized ? (t->next_as_id + 1) : 1;
    uint64_t prev_code_gen = t->initialized ? t->code_gen : 0;
    uint64_t prev_as_gen = t->initialized ? t->active_as_gen : 0;
    uint64_t next_mapping_gen = t->initialized ? t->mtrack_next_mapping_gen : 1ULL;
    uint64_t next_content_gen = t->initialized ? t->mtrack_next_content_gen : 1ULL;
    uint64_t next_token = t->initialized ? t->mtrack_next_token : 1ULL;
    uint32_t mtrack_fail_closed = t->initialized ? t->mtrack_fail_closed : 0u;
    uint32_t mtrack_ring_lost = t->initialized ? t->mtrack_ring_lost : 0u;
    kwfex_mm_zero_bytes(t, (uint32_t)sizeof(*t));
    t->initialized = 1;
    t->next_as_id = next_id;
    t->active_as_id = next_id;
    t->active_as_gen = prev_as_gen + 1;
    t->code_gen = prev_code_gen;
    t->mtrack_next_mapping_gen = next_mapping_gen ? next_mapping_gen : 1ULL;
    t->mtrack_next_content_gen = next_content_gen ? next_content_gen : 1ULL;
    t->mtrack_next_token = next_token ? next_token : 1ULL;
    t->mtrack_fail_closed = mtrack_fail_closed;
    t->mtrack_ring_lost = mtrack_ring_lost;
    ++t->count_flush_all;
    kwfex_inv_reason_bump(t, KWFEX_INV_REASON_UNKNOWN_FULL);
    // Host reset is not a TLB flush.
    HD_INC(KWFEX_HD_HOST_RESET);
    kwfex_emit(t, KWFEX_INV_FLUSH_ALL, 0, ~0ULL, 0);
}

struct kwfex_memory_epoch kwfex_mm_epoch(const struct kwfex_mm_tracker *t) {
    struct kwfex_memory_epoch e = {
        .as_id = t->active_as_id,
        .as_gen = t->active_as_gen,
        .pgd = t->active_pgd,
        .code_gen = t->code_gen,
        .coarse_code_gen = t->coarse_code_gen,
    };
    return e;
}

void kwfex_mm_cursor_sync(const struct kwfex_mm_tracker *t,
                          struct kwfex_inv_cursor *cursor) {
    cursor->last_seq = t->code_gen;
    cursor->last_as_id = t->active_as_id;
}

static int kwfex_mt_pgd_contains(const struct kwfex_mm_tracker *t, uint64_t pgd) {
    if (t->mt_pgd_overflowed)
        return 1;
    for (uint32_t i = 0; i < t->mt_pgd_count; ++i)
        if (t->mt_pgds[i] == pgd)
            return 1;
    return 0;
}

static void kwfex_mt_pgd_record(struct kwfex_mm_tracker *t, uint64_t pgd) {
    if (t->mt_pgd_overflowed)
        return;
    for (uint32_t i = 0; i < t->mt_pgd_count; ++i)
        if (t->mt_pgds[i] == pgd)
            return;
    if (t->mt_pgd_count < KWFEX_MT_PGD_CAP)
        t->mt_pgds[t->mt_pgd_count++] = pgd;
    else
        t->mt_pgd_overflowed = 1;
}

static int kwfex_unsafe_pgd_contains(const struct kwfex_mm_tracker *t, uint64_t pgd) {
    if (t->unsafe_pgd_overflowed)
        return 1;
    for (uint32_t i = 0; i < t->unsafe_pgd_count; ++i)
        if (t->unsafe_pgds[i] == pgd)
            return 1;
    return 0;
}

static void kwfex_unsafe_pgd_record(struct kwfex_mm_tracker *t, uint64_t pgd) {
    if (t->unsafe_pgd_overflowed)
        return;
    for (uint32_t i = 0; i < t->unsafe_pgd_count; ++i)
        if (t->unsafe_pgds[i] == pgd)
            return;
    if (t->unsafe_pgd_count < KWFEX_MT_PGD_CAP)
        t->unsafe_pgds[t->unsafe_pgd_count++] = pgd;
    else
        t->unsafe_pgd_overflowed = 1;
}

static void kwfex_mark_pgd_unsafe(struct kwfex_mm_tracker *t) {
    t->pgd_has_unsafe_pending_write = 1u;
    kwfex_unsafe_pgd_record(t, t->active_pgd);
}

void kwfex_mm_on_set_pgd(struct kwfex_mm_tracker *t, uint64_t pgd) {
    if (t->initialized && t->active_pgd == pgd && t->active_as_id != 0)
        return;
    uint32_t preserve_exec_diag = t->syscall_pending && t->syscall_has_record &&
        (t->pending_syscall.nr == 59ULL || t->pending_syscall.nr == 322ULL);
    // Persist unsafe pending-write state before switching away (W39b #3108).
    if (t->initialized && t->pgd_has_unsafe_pending_write)
        kwfex_unsafe_pgd_record(t, t->active_pgd);
    // Retain physical mt_pending_write_pfns, overflow state, and unmapped VAs
    // whenever ANY multi-threaded PGD has been recorded, not only on the first
    // switch departing it; otherwise A (MT) -> B (non-MT) -> A wipes A's
    // in-flight write targets on the B -> A leg.
    int prev_mt_with_writes = ((t->pgd_multithreaded ||
                                t->mt_pgd_count > 0u ||
                                t->mt_pgd_overflowed) &&
                               (t->mt_pending_write_pfn_count > 0u ||
                                t->mt_unmapped_va_count > 0u ||
                                t->mt_pending_write_overflowed)) ? 1 : 0;
    t->initialized = 1;
    t->active_pgd = pgd;
    t->active_as_gen += 1;
    t->next_as_id += 1;
    t->active_as_id = t->next_as_id;
    t->syscall_pending = 0;
    t->syscall_has_record = 0;
    t->syscall_entry_checked = 0;
    t->syscall_user_write_seen = 0u;
    t->verified_tty_no_user_write = 0u;
    t->verified_tty_ioctl_cmd = 0ULL;
    if (preserve_exec_diag) {
        t->diag_sc_valid = 1u;
        t->diag_kwrite_reason = KWFEX_KWRITE_PROV_EXECVE_REPLACED_MM;
    } else {
        t->diag_sc_valid = 0u;
        t->diag_kwrite_reason = KWFEX_KWRITE_PROV_UNRECORDED_SYSCALL;
    }
    // Restore shared-mm and unsafe pending-write state persistently across PGD A->B->A
    // (18:52 Patrol #3097 + W39b #3108).
    t->pgd_multithreaded = (t->mt_pgd_overflowed || kwfex_mt_pgd_contains(t, pgd)) ? 1u : 0u;
    t->pgd_has_unsafe_pending_write = (t->unsafe_pgd_overflowed || kwfex_unsafe_pgd_contains(t, pgd)) ? 1u : 0u;
    kwfex_exec_pfns_clear(t);
    kwfex_exec_va_bloom_clear(t);
    kwfex_write_pfns_clear(t);
    // Cross-PGD Subtest G2 guard (C1 W78): retain physical mt_pending_write_pfns
    // when departing a multi-threaded pgd with tracked pending writes so
    // PGD A -> B -> A cannot drop an in-flight read(P) target before mprotect(RWX).
    if (!prev_mt_with_writes)
        kwfex_mt_write_pfns_clear(t);
    ++t->count_as_switch;
    kwfex_emit(t, KWFEX_INV_AS_SWITCH, 0, ~0ULL, 0);
}

static void kwfex_mm_on_unbind_all_mappings_reason(
    struct kwfex_mm_tracker *t, enum kwfex_inv_reason reason) {
    kwfex_exec_pfns_clear(t);
    kwfex_exec_va_bloom_clear(t);
    kwfex_write_pfns_clear(t);
    ++t->count_unbind_all;
    kwfex_inv_reason_bump(t, reason);
    kwfex_emit(t, KWFEX_INV_UNBIND_ALL_MAPPINGS, 0, ~0ULL, 0);
}

void kwfex_mm_on_unbind_all_mappings(struct kwfex_mm_tracker *t) {
    kwfex_mm_on_unbind_all_mappings_reason(
        t, KWFEX_INV_REASON_PURE_UNBIND_PGD);
}

int kwfex_mm_can_scoped_tlb_mm_unbind(const struct kwfex_mm_tracker *t,
                                      int targeted_enabled,
                                      int untagged_flush_active) {
    return t && targeted_enabled && !untagged_flush_active &&
           t->initialized && t->active_as_id != 0u &&
           !t->pgd_has_unsafe_pending_write &&
           !t->exec_pfn_overflowed && !t->active_write_overflowed &&
           !t->mt_pending_write_overflowed && !t->mt_unmapped_va_count;
}

void kwfex_mm_on_scoped_tlb_mm_unbind(struct kwfex_mm_tracker *t) {
    kwfex_mm_on_unbind_all_mappings_reason(
        t, KWFEX_INV_REASON_SCOPED_TLB_MM);
}

int kwfex_mm_is_proven_pure_unbind_syscall(const struct kwfex_mm_tracker *t) {
    if (!t || !t->syscall_pending || !t->syscall_has_record)
        return 0;
    if (t->pgd_has_unsafe_pending_write || t->mt_pending_write_overflowed)
        return 0;
    uint64_t nr = t->pending_syscall.nr;
    if (nr == 57ULL) // fork: dup_mmap COW wrprotect only. (vfork=58 uses CLONE_VM -> EXCLUDED per #3097!)
        return 1;
    // clone without CLONE_VM (0x100): separate child mm, COW wrprotect only.
    if (nr == 56ULL && (t->pending_syscall.arg0 & 0x00000100ULL) == 0ULL)
        return 1;
    // clone3 (435) proven single-mm COW wrprotect at entry (C2 W169):
    // require BOTH pending_clone3_entry_ok==1 (valid flags, all tid/pidfd
    // destinations verified non-exec mapped & recorded) AND !pgd_multithreaded
    // (guarantees !(flags & (CLONE_VM|CLONE_VFORK)) and no shared-mm sibling).
    if (nr == 435ULL && t->pending_clone3_entry_ok && !t->pgd_multithreaded)
        return 1;
    // exit / exit_group (C1 W96): exit_mmap() pure VA teardown; clear_child_tid
    // writes emit synchronous kw_wrote_user() -> kwfex_abi10_code_written(pfn).
    // NOTE: 60/231 stay strictly EXCLUDED from Category 1 syscall-return filter.
    if (nr == 60ULL || nr == 231ULL)
        return 1;
    return 0;
}

void kwfex_mm_on_flush_tlb_all_reason(struct kwfex_mm_tracker *t,
                                      enum kwfex_inv_reason reason) {
    kwfex_mm_mtrack_mark_all_transient(t, 0u);
    kwfex_exec_pfns_clear(t);
    kwfex_exec_va_bloom_clear(t);
    kwfex_write_pfns_clear(t);
    ++t->count_flush_all;
    kwfex_inv_reason_bump(t, reason);
    HD_INC(KWFEX_HD_TLB);
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    if ((unsigned)reason < KWFEX_INV_REASON_COUNT)
        HD_INC(KWFEX_HD_TLB_REASONS + (unsigned)reason);
#endif
    kwfex_emit(t, KWFEX_INV_FLUSH_ALL, 0, ~0ULL, 0);
}

void kwfex_mm_on_flush_tlb_all(struct kwfex_mm_tracker *t) {
    kwfex_mm_on_flush_tlb_all_reason(
        t, kwfex_mm_classify_full_flush_reason(t, 0));
}

void kwfex_mm_on_flush_tlb_range(struct kwfex_mm_tracker *t,
                                 uint64_t start, uint64_t end) {
    uint64_t aligned_start = start & KWFEX_MM_PAGE_MASK;
    uint64_t aligned_end = (end + (KWFEX_MM_PAGE_SIZE - 1ULL)) & KWFEX_MM_PAGE_MASK;
    if (end <= start || aligned_end <= aligned_start) {
        kwfex_mtrack_revoke_all(t, 1u);
        kwfex_mm_mtrack_mapping_changed_all(t);
        kwfex_mm_on_flush_tlb_all_reason(t, KWFEX_INV_REASON_RANGE_UPGRADE);
        return;
    }
    // A TLB range may represent unmap, remap, COW, or mprotect. Drop guard
    // eligibility for the complete physical alias group before consumers run.
    kwfex_mm_mtrack_mark_range_transient(t, t->active_as_id,
                                         aligned_start, aligned_end);
    // Note: intentionally keep exec_pfns populated across partial range
    // flushes so a surviving VA alias to the same PFN remains detectable on
    // subsequent writable lookups.
    ++t->count_flush_range;
#ifdef KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP
    if (!kwfex_mm_exec_va_may_overlap(t, aligned_start, aligned_end)) {
        ++t->count_flush_range_data_skipped;
        return;
    }
#endif
    kwfex_emit(t, KWFEX_INV_FLUSH_RANGE, aligned_start, aligned_end, 0);
}

void kwfex_mm_mark_syscall_pending(struct kwfex_mm_tracker *t) {
    t->syscall_pending = 1;
    t->syscall_has_record = 0;
    t->syscall_entry_checked = 0;
    t->syscall_user_write_seen = 0u;
    t->verified_tty_no_user_write = 0u;
    t->verified_tty_ioctl_cmd = 0ULL;
    t->diag_sc_valid = 0u;
}

static void kwfex_mm_mark_syscall_x86_core(struct kwfex_mm_tracker *t, uint64_t nr,
                                           uint64_t arg0, uint64_t arg1,
                                           uint64_t arg2, uint64_t arg3,
                                           uint64_t arg4, uint64_t return_rip,
                                           uint64_t saved_rsp,
                                           int taint_clone3_blind) {
    t->syscall_pending = 1;
    t->syscall_has_record = 1;
    t->syscall_entry_checked = 0;
    // A proof is syscall-local. Clear it before recording every new entry.
    t->syscall_user_write_seen = 0u;
    t->verified_tty_no_user_write = 0u;
    t->verified_tty_ioctl_cmd = 0ULL;
    t->pending_clone3_entry_ok = 0;
    t->pending_entry_saw_exec = 0;
    t->pending_clone3_saw_exec = 0;
    t->pending_syscall.nr = nr;
    t->pending_syscall.arg0 = arg0;
    t->pending_syscall.arg1 = arg1;
    t->pending_syscall.arg2 = arg2;
    t->pending_syscall.arg3 = arg3;
    t->pending_syscall.arg4 = arg4;
    t->pending_syscall.return_rip = return_rip;
    t->pending_syscall.saved_rsp = saved_rsp;
    t->diag_sc_nr = nr;
    t->diag_sc_arg0 = arg0;
    t->diag_sc_args[0] = arg0;
    t->diag_sc_args[1] = arg1;
    t->diag_sc_args[2] = arg2;
    t->diag_sc_args[3] = arg3;
    t->diag_sc_args[4] = arg4;
    t->diag_sc_valid = 1u;
    t->diag_kwrite_reason = KWFEX_KWRITE_PROV_UNCLASSIFIED;
    if (nr == 56ULL || nr == 57ULL || nr == 435ULL ||
        nr == 59ULL || nr == 322ULL)
        FET_RECORD(t, KWFEX_FET_SYSCALL_ENTRY, nr, arg1, arg2, arg3, arg0);
    // W39b #3108: taint shared-mm PGDs at SYSCALL ENTRY (not only return!), because
    // vfork(58) / clone(CLONE_VM) / unparsed clone3(435) can schedule the child on
    // the same PGD A before the parent returns from the syscall.
    if (nr == 58ULL || (taint_clone3_blind && nr == 435ULL) ||
        (nr == 56ULL && (arg0 & 0x00000100ULL) != 0ULL)) {
        t->pgd_multithreaded = 1u;
        kwfex_mt_pgd_record(t, t->active_pgd);
    }
}

int kwfex_mm_note_tty_ioctl_no_user_write(struct kwfex_mm_tracker *t,
                                          uint64_t request) {
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
    if (!t || !kwfex_signal14_stats[1] || !t->syscall_pending ||
        !t->syscall_has_record || t->pending_syscall.nr != 16ULL ||
        t->pending_syscall.arg1 != request || t->syscall_user_write_seen ||
        t->pgd_multithreaded || t->pgd_has_unsafe_pending_write ||
        t->mt_pending_write_overflowed)
        return 0;
    if (request != 0x5402ULL && request != 0x5403ULL && request != 0x5404ULL)
        return 0;
    t->verified_tty_no_user_write = 1u;
    t->verified_tty_ioctl_cmd = request;
    return 1;
#else
    (void)t;
    (void)request;
    return 0;
#endif
}

void kwfex_mm_mark_syscall_x86(struct kwfex_mm_tracker *t, uint64_t nr,
                               uint64_t arg0, uint64_t arg1,
                               uint64_t arg2, uint64_t arg3,
                               uint64_t arg4, uint64_t return_rip,
                               uint64_t saved_rsp) {
    kwfex_mm_mark_syscall_x86_core(t, nr, arg0, arg1, arg2, arg3, arg4,
                                   return_rip, saved_rsp, 1);
}

static uint64_t kwfex_read_u64_le(const uint8_t *p) {
    return (uint64_t)p[0] |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

// Validate a 4-byte clone3 kernel-to-user destination strictly at entry:
// must be mapped, non-exec, and recorded in mt_pending_write_pfns[].
// Returns 1 on success, 0 on unmapped/exec/overflow (caller fails closed).
static int kwfex_clone3_validate_u32_dest(struct kwfex_mm_tracker *t,
                                          uint64_t ptr,
                                          kwfex_va_to_pfn_fn va_to_pfn,
                                          void *opaque) {
    if (!ptr)
        return 1;
    if (t->exec_pfn_overflowed || t->mt_pending_write_overflowed ||
        !va_to_pfn || ptr > ~0ULL - 3ULL) {
        kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_CLONE3_OVERFLOW);
        kwfex_mark_pgd_unsafe(t);
        return 0;
    }
    uint64_t start = ptr & KWFEX_MM_PAGE_MASK;
    uint64_t last_page = (ptr + 3ULL) & KWFEX_MM_PAGE_MASK;
    uint64_t pages = ((last_page - start) >> 12) + 1ULL;
    for (uint64_t i = 0; i < pages; ++i) {
        int valid = 0;
        uint64_t pfn = va_to_pfn(opaque, start + (i << 12), &valid);
        if (!valid) {
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_CLONE3_UNMAPPED);
            return 0;
        }
        if (kwfex_mm_is_exec_pfn(t, pfn)) {
            t->pending_clone3_saw_exec = 1u;
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_CLONE3_EXEC);
            kwfex_mark_pgd_unsafe(t);
            return 0;
        }
    }
    for (uint64_t i = 0; i < pages; ++i) {
        int valid = 0;
        uint64_t pfn = va_to_pfn(opaque, start + (i << 12), &valid);
        if (!valid) {
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_CLONE3_UNMAPPED);
            return 0;
        }
        if (!kwfex_mt_write_pfn_insert(t, pfn)) {
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_CLONE3_OVERFLOW);
            kwfex_mark_pgd_unsafe(t);
            return 0;
        }
    }
    return 1;
}

static void kwfex_validate_clone3_entry(struct kwfex_mm_tracker *t,
                                        uint64_t uargs, uint64_t size,
                                        kwfex_va_to_pfn_fn va_to_pfn,
                                        kwfex_read_user_ro_fn read_user_ro,
                                        void *opaque) {
    // Standard Linux clone3 UAPI (linux/sched.h): VER0=64, VER1=80, VER2=88.
    const uint64_t CLONE_ARGS_VER0 = 64ULL;
    const uint64_t CLONE_ARGS_VER2 = 88ULL;
    const uint64_t CLONE_NEWTIME_BIT       = 0x00000080ULL;
    const uint64_t CLONE_VM_BIT            = 0x00000100ULL;
    const uint64_t CLONE_PIDFD_BIT         = 0x00001000ULL;
    const uint64_t CLONE_VFORK_BIT         = 0x00004000ULL;
    const uint64_t CLONE_PARENT_SETTID_BIT = 0x00100000ULL;
    const uint64_t CLONE_CHILD_CLEARTID_BIT= 0x00200000ULL;
    const uint64_t CLONE_CHILD_SETTID_BIT  = 0x01000000ULL;
    const uint64_t KWFEX_CLONE3_KNOWN_FLAGS =
        CLONE_NEWTIME_BIT | 0x00000100ULL | 0x00000200ULL | 0x00000400ULL |
        0x00000800ULL | 0x00001000ULL | 0x00002000ULL | 0x00004000ULL |
        0x00008000ULL | 0x00010000ULL | 0x00020000ULL | 0x00040000ULL |
        0x00080000ULL | 0x00100000ULL | 0x00200000ULL | 0x00800000ULL |
        0x01000000ULL | 0x02000000ULL | 0x04000000ULL | 0x08000000ULL |
        0x10000000ULL | 0x20000000ULL | 0x40000000ULL | 0x80000000ULL |
        0x100000000ULL | 0x200000000ULL;

    if (!read_user_ro || !va_to_pfn || !uargs ||
        size < CLONE_ARGS_VER0 || size > CLONE_ARGS_VER2 ||
        uargs > ~0ULL - (size - 1ULL)) {
        kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_CLONE3_BAD_ARGS);
        t->pgd_multithreaded = 1u;
        kwfex_mt_pgd_record(t, t->active_pgd);
        return;
    }
    uint8_t args_buf[88];
    if (read_user_ro(opaque, uargs, args_buf, size) != 0) {
        kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_CLONE3_UNMAPPED);
        t->pgd_multithreaded = 1u;
        kwfex_mt_pgd_record(t, t->active_pgd);
        return;
    }
    uint64_t flags      = kwfex_read_u64_le(args_buf + 0);
    uint64_t pidfd      = kwfex_read_u64_le(args_buf + 8);
    uint64_t child_tid  = kwfex_read_u64_le(args_buf + 16);
    uint64_t parent_tid = kwfex_read_u64_le(args_buf + 24);
    if ((flags & ~KWFEX_CLONE3_KNOWN_FLAGS) != 0ULL) {
        kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_CLONE3_BAD_FLAGS);
        t->pgd_multithreaded = 1u;
        kwfex_mt_pgd_record(t, t->active_pgd);
        return;
    }
    // Taint pgd_multithreaded strictly when clone3 shares the mm (CLONE_VM|CLONE_VFORK).
    if ((flags & (CLONE_VM_BIT | CLONE_VFORK_BIT)) != 0ULL) {
        t->pgd_multithreaded = 1u;
        kwfex_mt_pgd_record(t, t->active_pgd);
    }
    // Validate & record all kernel-to-user destination PFNs at entry (covers child-runs-first!).
    int ok = 1;
    if ((flags & CLONE_PIDFD_BIT) && pidfd)
        ok = ok && kwfex_clone3_validate_u32_dest(t, pidfd, va_to_pfn, opaque);
    if ((flags & CLONE_PARENT_SETTID_BIT) && parent_tid)
        ok = ok && kwfex_clone3_validate_u32_dest(t, parent_tid, va_to_pfn, opaque);
    if ((flags & (CLONE_CHILD_SETTID_BIT | CLONE_CHILD_CLEARTID_BIT)) && child_tid)
        ok = ok && kwfex_clone3_validate_u32_dest(t, child_tid, va_to_pfn, opaque);
    if (!ok) {
        // Fail closed: taint pgd_multithreaded and leave pending_clone3_entry_ok=0.
        t->pgd_multithreaded = 1u;
        kwfex_mt_pgd_record(t, t->active_pgd);
        return;
    }
    t->pending_clone3_entry_ok = 1u;
    kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_CLONE3_NARROWED);
}

static int kwfex_entry_validate_and_record_range(struct kwfex_mm_tracker *t,
                                                 uint64_t buf, uint64_t len,
                                                 kwfex_va_to_pfn_fn va_to_pfn,
                                                 void *opaque) {
    if (len == 0ULL)
        return 1;
    if (t->exec_pfn_overflowed || t->mt_pending_write_overflowed ||
        !va_to_pfn || buf > ~0ULL - (len - 1ULL)) {
        if (t->mt_pending_write_overflowed)
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_MT_PFN_OVERFLOW);
        return -1;
    }
    uint64_t start = buf & KWFEX_MM_PAGE_MASK;
    uint64_t last_byte = buf + (len - 1ULL);
    uint64_t last_page = last_byte & KWFEX_MM_PAGE_MASK;
    uint64_t pages = ((last_page - start) >> 12) + 1ULL;
    if (pages > KWFEX_SYSCALL_MAX_CHECK_PAGES) {
        kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_OVER_MAX_PAGES);
        return -1;
    }
    int saw_unmapped = 0;
    int saw_exec = 0;
    for (uint64_t i = 0; i < pages; ++i) {
        int valid = 0;
        uint64_t va = start + (i << 12);
        uint64_t pfn = va_to_pfn(opaque, va, &valid);
        if (!valid) {
            if (!kwfex_mt_unmapped_va_add(t, va)) {
                kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_UNMAPPED_CAP);
                return -1;
            }
            saw_unmapped = 1;
            continue;
        }
        if (kwfex_mm_is_exec_pfn(t, pfn))
            saw_exec = 1;
    }
    for (uint64_t i = 0; i < pages; ++i) {
        int valid = 0;
        uint64_t pfn = va_to_pfn(opaque, start + (i << 12), &valid);
        if (!valid)
            continue;
        if (!kwfex_mt_write_pfn_insert(t, pfn)) {
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_MT_PFN_OVERFLOW);
            return -1;
        }
    }
    if (saw_unmapped)
        kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_SAW_UNMAPPED);
    if (saw_exec) {
        t->pending_entry_saw_exec = 1u;
        kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_SAW_EXEC);
    }
    // If any page hit exec_pfns, ALL valid destination PFNs are now recorded
    // in mt_pending_write_pfns (so they stay effective_writable=1 across all
    // threads and PGD A->B->A!). Return 0 to flush this call at BOTH entry
    // and exit without permanently poisoning unrelated non-exec read/getdents.
    return (saw_unmapped || saw_exec) ? 0 : 1;
}

void kwfex_mm_mark_syscall_x86_checked(struct kwfex_mm_tracker *t, uint64_t nr,
                                       uint64_t arg0, uint64_t arg1,
                                       uint64_t arg2, uint64_t arg3,
                                       uint64_t arg4, uint64_t return_rip,
                                       uint64_t saved_rsp,
                                       kwfex_va_to_pfn_fn va_to_pfn,
                                       void *opaque) {
    kwfex_mm_mark_syscall_x86_checked_ex(t, nr, arg0, arg1, arg2, arg3, arg4,
                                          return_rip, saved_rsp, va_to_pfn,
                                          (kwfex_read_user_ro_fn)0, opaque);
}

void kwfex_mm_mark_syscall_x86_checked_ex(struct kwfex_mm_tracker *t, uint64_t nr,
                                          uint64_t arg0, uint64_t arg1,
                                          uint64_t arg2, uint64_t arg3,
                                          uint64_t arg4, uint64_t return_rip,
                                          uint64_t saved_rsp,
                                          kwfex_va_to_pfn_fn va_to_pfn,
                                          kwfex_read_user_ro_fn read_user_ro,
                                          void *opaque) {
    int blind_clone3 = (nr == 435ULL && !read_user_ro) ? 1 : 0;
    kwfex_mm_mark_syscall_x86_core(t, nr, arg0, arg1, arg2, arg3, arg4,
                                   return_rip, saved_rsp, blind_clone3);
    if (nr == 435ULL) {
        if (read_user_ro)
            kwfex_validate_clone3_entry(t, arg0, arg1, va_to_pfn, read_user_ro, opaque);
        return;
    }
    if (!t->pgd_multithreaded || !kwfex_syscall_is_blocking_user_write(nr))
        return;
    if (t->pgd_has_unsafe_pending_write || kwfex_mt_recheck_unmapped_vas(t, va_to_pfn, opaque)) {
        if (t->pgd_has_unsafe_pending_write)
            kwfex_mt_diag_bump(t, KWFEX_MT_DIAG_STICKY_UNSAFE);
        // Already sticky unsafe: keep fail-closed immediately and at exit.
        kwfex_exec_pfns_clear(t);
        kwfex_write_pfns_clear(t);
        ++t->count_kernel_write;
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_MT_UNSAFE);
        kwfex_inv_reason_bump(t, nr == 61ULL
                                     ? KWFEX_INV_REASON_WAIT4
                                     : KWFEX_INV_REASON_VFORK_SHARED_MM);
        HD_INC(KWFEX_HD_SYSCALL_ENTRY);
        kwfex_emit(t, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
        return;
    }
    int rc = -1;
    if (nr == 0ULL || nr == 17ULL || nr == 217ULL) {
        rc = kwfex_entry_validate_and_record_range(t, arg1, arg2, va_to_pfn, opaque);
    } else if (nr == 7ULL) {
        rc = (arg1 == 0ULL) ? 1 :
             ((arg0 != 0ULL && arg1 <= (~0ULL / 8ULL))
              ? kwfex_entry_validate_and_record_range(t, arg0, arg1 * 8ULL, va_to_pfn, opaque)
              : -1);
    } else if (nr == 271ULL) {
        int rc_t = (arg2 == 0ULL) ? 1
                   : kwfex_entry_validate_and_record_range(t, arg2, 16ULL, va_to_pfn, opaque);
        int rc_f = (arg1 == 0ULL) ? 1
                   : ((arg0 != 0ULL && arg1 <= (~0ULL / 8ULL))
                      ? kwfex_entry_validate_and_record_range(t, arg0, arg1 * 8ULL, va_to_pfn, opaque)
                      : -1);
        rc = (rc_t < 0 || rc_f < 0) ? -1 : ((rc_t == 0 || rc_f == 0) ? 0 : 1);
    } else if (nr == 61ULL) {
        int rc_s = (!arg1) ? 1
                   : kwfex_entry_validate_and_record_range(t, arg1, 4ULL, va_to_pfn, opaque);
        int rc_r = (!arg3) ? 1
                   : kwfex_entry_validate_and_record_range(t, arg3, 144ULL, va_to_pfn, opaque);
        rc = (rc_s < 0 || rc_r < 0) ? -1 : ((rc_s == 0 || rc_r == 0) ? 0 : 1);
    }
    if (rc == 1) {
        t->syscall_entry_checked = 1;
    } else if (rc == 0) {
        // One or more destination pages are currently unmapped (e.g. lazy
        // demand-paged heap/stack buffer). Flush THIS call at entry & exit and
        // track the page VA(s) in mt_unmapped_vas without poisoning the whole pgd.
        // When no exec PFN was overlapped and PFN tables are intact, emit
        // rebindable kind 8u (if enabled); on saw_exec keep hard 5u!
        t->syscall_entry_checked = 0;
        if (!t->pgd_has_unsafe_pending_write && !t->pending_entry_saw_exec) {
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNMAPPED_DESTINATION);
            kwfex_emit_kwrite_rebindable(t);
        } else {
            kwfex_exec_pfns_clear(t);
            kwfex_write_pfns_clear(t);
            ++t->count_kernel_write;
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_MT_UNSAFE);
            kwfex_inv_reason_bump(t, KWFEX_INV_REASON_UNSAFE_PENDING_WR);
            HD_INC(KWFEX_HD_SYSCALL_ENTRY);
            kwfex_emit(t, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
        }
    } else {
        // Overlap with exec / >256 pages / overflow: mark pgd sticky-unsafe
        // (persisted in unsafe_pgds[] across A->B->A) and flush now while keeping
        // syscall_pending=1 so exit also flushes (covers both before-wake and
        // after-wake observers).
        kwfex_mark_pgd_unsafe(t);
        t->syscall_entry_checked = 0;
        kwfex_exec_pfns_clear(t);
        kwfex_write_pfns_clear(t);
        ++t->count_kernel_write;
        kwfex_kwrite_set_reason(t, t->pending_entry_saw_exec
            ? KWFEX_KWRITE_PROV_EXEC_OVERLAP
            : KWFEX_KWRITE_PROV_MT_UNSAFE);
        kwfex_inv_reason_bump(t, KWFEX_INV_REASON_UNSAFE_PENDING_WR);
        HD_INC(KWFEX_HD_SYSCALL_ENTRY);
        kwfex_emit(t, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    }
}

static void kwfex_top_nr_record(struct kwfex_nr_count slots[KWFEX_TOP_NR_DIAG_CAP],
                                uint64_t *overflow, uint64_t nr) {
    for (uint32_t i = 0; i < KWFEX_TOP_NR_DIAG_CAP; ++i) {
        if (slots[i].count != 0u && slots[i].nr == nr) {
            ++slots[i].count;
            return;
        }
    }
    for (uint32_t i = 0; i < KWFEX_TOP_NR_DIAG_CAP; ++i) {
        if (slots[i].count == 0u) {
            slots[i].nr = nr;
            slots[i].count = 1u;
            return;
        }
    }
    ++(*overflow);
}

void kwfex_mm_on_syscall_return(struct kwfex_mm_tracker *t, int may_write_user) {
    uint32_t had_diag = t->diag_sc_valid;
    uint64_t diag_nr = t->diag_sc_nr;
    uint64_t diag_arg0 = t->diag_sc_arg0;
    t->syscall_pending = 0;
    t->syscall_has_record = 0;
    t->syscall_entry_checked = 0;
    t->syscall_user_write_seen = 0u;
    t->verified_tty_no_user_write = 0u;
    t->verified_tty_ioctl_cmd = 0ULL;
    if (!may_write_user) {
        t->diag_sc_valid = 0u;
        return;
    }
    if (had_diag) {
        kwfex_top_nr_record(t->kwrite_wildcard_top_nrs,
                            &t->kwrite_wildcard_overflow_count, diag_nr);
        if (diag_nr == 157ULL)
            kwfex_top_nr_record(t->prctl_wildcard_top_opts,
                                &t->prctl_wildcard_overflow_count, diag_arg0);
    }
    kwfex_exec_pfns_clear(t);
    kwfex_write_pfns_clear(t);
    ++t->count_kernel_write;
    if (had_diag && diag_nr == 61ULL)
        kwfex_inv_reason_bump(t, KWFEX_INV_REASON_WAIT4);
    else if (had_diag && (diag_nr == 59ULL || diag_nr == 322ULL))
        kwfex_inv_reason_bump(t, KWFEX_INV_REASON_EXEC_HARD_FALLBACK);
    else if (had_diag && (diag_nr == 58ULL ||
                          (diag_nr == 56ULL && (diag_arg0 & 0x00000100ULL) != 0ULL) ||
                          diag_nr == 435ULL))
        kwfex_inv_reason_bump(t, KWFEX_INV_REASON_VFORK_SHARED_MM);
    else
        kwfex_inv_reason_bump(t, KWFEX_INV_REASON_KWRITE_WILDCARD);
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    kwfex_hd_syscall(had_diag, diag_nr);
#endif
    kwfex_emit(t, KWFEX_INV_KERNEL_WRITE, 0, ~0ULL, 0);
    t->diag_sc_valid = 0u;
}

static int kwfex_check_user_write_range(struct kwfex_mm_tracker *t,
                                        uint64_t buf, uint64_t len,
                                        kwfex_va_to_pfn_fn va_to_pfn,
                                        void *opaque) {
    if (len == 0) {
        ++t->count_syscall_filtered;
        return 0;
    }
    if (t->exec_pfn_overflowed || !va_to_pfn || buf > ~0ULL - (len - 1ULL)) {
        if (t->exec_pfn_overflowed) {
            HD_INC(KWFEX_HD_RANGE_FAILURES);
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_TABLE_OVERFLOW);
        } else if (!va_to_pfn) {
            HD_INC(KWFEX_HD_RANGE_FAILURES + 1);
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_CALLBACK_MISSING);
        } else {
            HD_INC(KWFEX_HD_RANGE_FAILURES + 2);
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_ADDRESS_OVERFLOW);
        }
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }
    uint64_t start = buf & KWFEX_MM_PAGE_MASK;
    uint64_t last_byte = buf + (len - 1ULL);
    uint64_t last_page = last_byte & KWFEX_MM_PAGE_MASK;
    uint64_t pages = ((last_page - start) >> 12) + 1ULL;
    if (pages > KWFEX_SYSCALL_MAX_CHECK_PAGES) {
        HD_INC(KWFEX_HD_RANGE_FAILURES + 3);
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_LENGTH_TOO_LARGE);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }
    for (uint64_t i = 0; i < pages; ++i) {
        int valid = 0;
        uint64_t va = start + (i << 12);
        uint64_t pfn = va_to_pfn(opaque, va, &valid);
        if (!valid || kwfex_mm_is_exec_pfn(t, pfn)) {
            if (!valid) {
                HD_INC(KWFEX_HD_RANGE_FAILURES + 4);
                kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNMAPPED_DESTINATION);
            } else {
                HD_INC(KWFEX_HD_RANGE_FAILURES + 5);
                kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_EXEC_OVERLAP);
            }
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
    }
    ++t->count_syscall_filtered;
    return 0;
}

// Fixed-size ioctl output only: validate every destination page first, then
// emit exact PFN invalidations. The ABI whitelist at the syscall switch keeps
// variable-size and pointer-bearing requests on the wildcard hard fallback.
static int kwfex_target_user_write_range(struct kwfex_mm_tracker *t,
                                         uint64_t buf, uint64_t len,
                                         kwfex_va_to_pfn_fn va_to_pfn,
                                         void *opaque) {
    if (len == 0ULL) {
        kwfex_mm_on_syscall_return(t, 0);
        ++t->count_syscall_filtered;
        return 0;
    }
    if (!va_to_pfn || buf > ~0ULL - (len - 1ULL)) {
        HD_INC(KWFEX_HD_RANGE_FAILURES + (!va_to_pfn ? 1 : 2));
        kwfex_kwrite_set_reason(t, !va_to_pfn
            ? KWFEX_KWRITE_PROV_CALLBACK_MISSING
            : KWFEX_KWRITE_PROV_ADDRESS_OVERFLOW);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }
    uint64_t start = buf & KWFEX_MM_PAGE_MASK;
    uint64_t last = (buf + len - 1ULL) & KWFEX_MM_PAGE_MASK;
    uint64_t pages = ((last - start) >> 12) + 1ULL;
    if (pages > 2ULL) {
        HD_INC(KWFEX_HD_RANGE_FAILURES + 3);
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_LENGTH_TOO_LARGE);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }
    uint64_t pfns[2] = {0ULL, 0ULL};
    for (uint64_t i = 0; i < pages; ++i) {
        int valid = 0;
        uint64_t pfn = va_to_pfn(opaque, start + (i << 12), &valid);
        if (!valid || pfn == 0ULL || pfn >= (~0ULL >> 12)) {
            HD_INC(KWFEX_HD_RANGE_FAILURES + 4);
            kwfex_kwrite_set_reason(t, !valid
                ? KWFEX_KWRITE_PROV_UNMAPPED_DESTINATION
                : KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        pfns[i] = pfn;
    }
    for (uint64_t i = 0; i < pages; ++i) {
        if (i && pfns[i] == pfns[i - 1ULL])
            continue;
        kwfex_mm_on_kernel_write_range(t, pfns[i], pfns[i] + 1ULL);
    }
    kwfex_mm_on_syscall_return(t, 0);
    ++t->count_syscall_filtered;
    return 0;
}

static uint64_t kwfex_bounded_len(uint64_t max_len, int64_t ret_val) {
    if (ret_val == 0)
        return 0;
    if (ret_val > 0 && (uint64_t)ret_val <= max_len)
        return (uint64_t)ret_val;
    // Negative error (e.g. -EFAULT/-EAGAIN) may have partially written buf.
    return max_len;
}

// Pure no-userspace-write syscalls verified to write zero userspace bytes both
// before sleep and after wake (so a context switch to another thread in the
// same shared pgd carries zero pending syscall writes). Note: real signal
// delivery on rip != return_rip is still guarded by validating the full
// incoming stack/sigframe PFN span against tracked executable PFNs!
static int kwfex_syscall_is_pure_no_user_write(const struct kwfex_syscall_record *sc) {
    switch (sc->nr) {
    case 202: { // futex: ONLY wait/wake/wait_bitset/wake_bitset (zero user writes!)
        uint64_t cmd = sc->arg1 & 0x7fULL;
        return (cmd == 0ULL || cmd == 1ULL || cmd == 9ULL || cmd == 10ULL) ? 1 : 0;
    }
    case 35:  // nanosleep(req, rem=arg1): writes zero user bytes ONLY when rem == NULL.
              // If rem != NULL, kernel may write struct timespec -> fail closed!
        return (sc->arg1 == 0ULL) ? 1 : 0;
    case 15:  // rt_sigreturn: read-only user accesses only (C2 W60b audit).
              // Intentionally KEPT OUT of Category 1 normal-return switch so
              // any unexpected non-redirected return still fails closed!
        return 1;
    case 131: // sigaltstack(ss, old_ss=arg1): writes zero user bytes ONLY when old_ss == NULL.
              // If old_ss != NULL, kernel writes stack_t (24 B on x86-64) -> fail closed on redirect!
        return (sc->arg1 == 0ULL) ? 1 : 0;
    case 1:   // write
    case 2:   // open
    case 3:   // close
    case 8:   // lseek
    case 18:  // pwrite64
    case 20:  // writev
    case 21:  // access
    case 24:  // sched_yield
    case 32:  // dup
    case 33:  // dup2
    case 39:  // getpid
    case 41:  // socket
    case 42:  // connect
    case 74:  // fsync
    case 75:  // fdatasync
    case 77:  // ftruncate
    case 80:  // chdir
    case 82:  // rename
    case 83:  // mkdir
    case 84:  // rmdir
    case 87:  // unlink (read-only pathname, zero user writes)
    case 90:  // chmod (read-only pathname, zero user writes)
    case 92:  // chown (read-only pathname, zero user writes)
    case 95:  // umask
    case 102: // getuid
    case 104: // getgid
    case 107: // geteuid
    case 108: // getegid
    case 110: // getppid
    case 161: // chroot
    case 162: // sync
    case 165: // mount
    case 186: // gettid
    case 213: // epoll_create
    case 233: // epoll_ctl
    case 237: // mbind
    case 257: // openat
    case 269: // faccessat
    case 280: // utimensat (read-only pathname & timespec[2], zero user writes)
    case 291: // epoll_create1
    case 292: // dup3
    case 319: // memfd_create
    case 439: // faccessat2
        return 1;
    default:
        return 0;
    }
}

// Potentially-blocking syscalls that write user memory (on multi-threaded pgd,
// an earlier sleeping thread could complete its write asynchronously even when
// another thread returns at the same return_rip).
static int kwfex_syscall_is_blocking_user_write(uint64_t nr) {
    return (nr == 0ULL || nr == 17ULL || nr == 217ULL ||
            nr == 7ULL || nr == 271ULL || nr == 61ULL) ? 1 : 0;
}

static void kwfex_record_signal_redirect_nr(struct kwfex_mm_tracker *t,
                                            uint64_t nr) {
    if (t->diag_kwrite_reason == KWFEX_KWRITE_PROV_UNCLASSIFIED)
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_REDIRECTED_RETURN);
    ++t->count_signal_redirect;
    if (nr == 61ULL)       ++t->count_signal_redirect_by_nr[0];
    else if (nr == 130ULL) ++t->count_signal_redirect_by_nr[1];
    else if (nr == 34ULL)  ++t->count_signal_redirect_by_nr[2];
    else if (nr == 202ULL) ++t->count_signal_redirect_by_nr[3];
    else {
        ++t->count_signal_redirect_by_nr[4];
        kwfex_top_nr_record(t->sig_other_top_nrs,
                            &t->sig_other_overflow_count, nr);
    }
}

// Validate the full incoming signal-frame stack span [rsp & ~4095, (rsp+16K) & ~4095]
// against tracked executable PFNs in active_pgd. Catches RWX stacks AND RW stacks
// aliased to an RX code page (including sigaltstack).
static int kwfex_validate_sigframe_stack_span(struct kwfex_mm_tracker *t,
                                              uint64_t current_rsp,
                                              uint64_t sc_nr,
                                              kwfex_va_to_pfn_fn va_to_pfn,
                                              void *opaque) {
    if (t->exec_pfn_overflowed || !va_to_pfn ||
        current_rsp > ~0ULL - KWFEX_SIGFRAME_CHECK_BYTES) {
        kwfex_record_signal_redirect_nr(t, sc_nr);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }
    uint64_t start = current_rsp & KWFEX_MM_PAGE_MASK;
    uint64_t last_page = (current_rsp + KWFEX_SIGFRAME_CHECK_BYTES) & KWFEX_MM_PAGE_MASK;
    uint64_t checked_end = last_page;
    for (uint64_t va = start; ; va += KWFEX_MM_PAGE_SIZE) {
        int valid = 0;
        uint64_t pfn = va_to_pfn(opaque, va, &valid);
        if (!valid) {
            if (va == start) {
                kwfex_record_signal_redirect_nr(t, sc_nr);
                kwfex_mm_on_syscall_return(t, 1);
                return 1;
            }
            // Reached unmapped top of stack: kernel cannot write a contiguous
            // signal frame into unmapped memory above start.
            checked_end = va - KWFEX_MM_PAGE_SIZE;
            break;
        }
        if (kwfex_mm_is_exec_pfn(t, pfn)) {
            kwfex_record_signal_redirect_nr(t, sc_nr);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        if (va == last_page)
            break;
    }
    // Policy (C) targeted per-PFN invalidation for the validated non-exec
    // signal-frame stack span (phys_pfn != 0 keeps coarse_code_gen intact).
    for (uint64_t va = start; ; va += KWFEX_MM_PAGE_SIZE) {
        int valid = 0;
        uint64_t pfn = va_to_pfn(opaque, va, &valid);
        if (valid) {
            uint64_t pa = pfn << 12;
            ++t->count_kernel_write;
            kwfex_inv_reason_bump(t, KWFEX_INV_REASON_KWRITE_RANGE);
            kwfex_emit(t, KWFEX_INV_KERNEL_WRITE,
                       pa, pa + KWFEX_MM_PAGE_SIZE, pfn);
        }
        if (va == checked_end)
            break;
    }
    return 0;
}

int kwfex_mm_on_syscall_return_x86(struct kwfex_mm_tracker *t,
                                   const struct kwfex_syscall_record *sc,
                                   int64_t ret_val,
                                   uint64_t current_rip,
                                   uint64_t current_rsp,
                                   kwfex_va_to_pfn_fn va_to_pfn,
                                   void *opaque) {
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
    uint32_t verified_tty_no_write =
        t->verified_tty_no_user_write && !t->syscall_user_write_seen &&
        t->syscall_pending && t->syscall_has_record &&
        t->pending_syscall.nr == 16ULL &&
        t->pending_syscall.arg1 == t->verified_tty_ioctl_cmd &&
        !t->pgd_multithreaded && !t->pgd_has_unsafe_pending_write &&
        !t->mt_pending_write_overflowed;
    uint64_t verified_tty_ioctl_cmd = t->verified_tty_ioctl_cmd;
#endif
    uint32_t entry_checked = t->syscall_entry_checked;
    uint32_t entry_clone3_ok = t->pending_clone3_entry_ok;
    uint32_t entry_saw_exec = t->pending_entry_saw_exec;
    uint32_t entry_clone3_saw_exec = t->pending_clone3_saw_exec;
    t->syscall_pending = 0;
    t->syscall_has_record = 0;
    t->syscall_entry_checked = 0;
    t->syscall_user_write_seen = 0u;
    t->verified_tty_no_user_write = 0u;
    t->verified_tty_ioctl_cmd = 0ULL;
    t->pending_clone3_entry_ok = 0;
    t->pending_entry_saw_exec = 0;
    t->pending_clone3_saw_exec = 0;
    t->diag_sc_valid = 0u;
    if (!sc) {
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNRECORDED_SYSCALL);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }
    t->diag_sc_nr = sc->nr;
    t->diag_sc_arg0 = sc->arg0;
    t->diag_sc_args[0] = sc->arg0;
    t->diag_sc_args[1] = sc->arg1;
    t->diag_sc_args[2] = sc->arg2;
    t->diag_sc_args[3] = sc->arg3;
    t->diag_sc_args[4] = sc->arg4;
    t->diag_sc_valid = 1u;
    kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNCLASSIFIED);
    if (sc->nr == 56ULL || sc->nr == 57ULL || sc->nr == 435ULL ||
        sc->nr == 59ULL || sc->nr == 322ULL)
        FET_RECORD(t, KWFEX_FET_SYSCALL_RETURN, sc->nr, 0u, 0u, 0u,
                   (uint64_t)ret_val);
#if defined(KWFEX_HARD_FLUSH_DIAG) && KWFEX_HARD_FLUSH_DIAG
    if (sc->nr == 16ULL)
        kwfex_hd_ioctl_request(sc->arg1);
#endif

    // Track multi-threaded pgd conservatively (thread-ID-free!).
    // Per C1 W78 + C2 W98: emit KWFEX_INV_UNBIND_ALL_MAPPINGS (keeps coarse_code_gen
    // so clean RO PFN entries can rebind via 128-bit SipHash) when fork/clone tidptrs
    // or entry-validated clone3(435) are proven valid non-exec and recorded in
    // mt_pending_write_pfns; fail closed to wildcard KWFEX_INV_KERNEL_WRITE on any
    // unparsed/invalid clone3 or overlap.
    // Narrow pgd_multithreaded strictly to shared-mm creation (C1 W97 + 18:52 Patrol #3097):
    // vfork(58) uses CLONE_VFORK|CLONE_VM, clone(56) with CLONE_VM (0x100), or
    // clone3(435) when unparsed or flags include CLONE_VM|CLONE_VFORK.
    // Persist active_pgd in mt_pgds[] so A->B->A cannot falsely clear shared-mm state.
    if (sc->nr == 56ULL || sc->nr == 57ULL || sc->nr == 58ULL || sc->nr == 435ULL) {
        const uint64_t CLONE_VM = 0x00000100ULL;
        if (sc->nr == 58ULL ||
            (sc->nr == 56ULL && (sc->arg0 & CLONE_VM) != 0ULL) ||
            (sc->nr == 435ULL && !entry_clone3_ok)) {
            t->pgd_multithreaded = 1;
            kwfex_mt_pgd_record(t, t->active_pgd);
        }
        if (current_rip != sc->return_rip || current_rsp != sc->saved_rsp) {
            // Signal delivery or shared-mm child-runs-first on fork/clone/clone3
            // must not bypass the redirect/sigframe guard by returning early with
            // UNBIND_ALL_MAPPINGS (keeps coarse_code_gen intact).
            kwfex_record_signal_redirect_nr(t, sc->nr);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        if (sc->nr == 435ULL && entry_clone3_ok) {
            ++t->count_unbind_all;
            kwfex_inv_reason_bump(t, KWFEX_INV_REASON_PURE_UNBIND_PGD);
            kwfex_emit(t, KWFEX_INV_UNBIND_ALL_MAPPINGS, 0, ~0ULL, 0);
            return 0;
        }
        if (sc->nr == 435ULL && !entry_clone3_ok) {
            if (!entry_clone3_saw_exec && !t->pgd_has_unsafe_pending_write) {
                kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION);
                kwfex_emit_kwrite_rebindable(t);
                return 1;
            }
            kwfex_kwrite_set_reason(t, entry_clone3_saw_exec
                ? KWFEX_KWRITE_PROV_EXEC_OVERLAP : KWFEX_KWRITE_PROV_MT_UNSAFE);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        if (sc->nr == 58ULL) {
            // vfork(58) shares parent mm (CLONE_VFORK|CLONE_VM).
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_MT_UNSAFE);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        if (sc->nr == 57ULL) {
            ++t->count_unbind_all;
            kwfex_inv_reason_bump(t, KWFEX_INV_REASON_PURE_UNBIND_PGD);
            kwfex_emit(t, KWFEX_INV_UNBIND_ALL_MAPPINGS, 0, ~0ULL, 0);
            return 0;
        }
        if (sc->nr == 56ULL) {
            const uint64_t CLONE_PIDFD           = 0x00001000ULL;
            const uint64_t CLONE_PARENT_SETTID   = 0x00100000ULL;
            const uint64_t CLONE_CHILD_CLEARTID  = 0x00200000ULL;
            const uint64_t CLONE_CHILD_SETTID    = 0x01000000ULL;
            int rc_p = ((sc->arg0 & (CLONE_PARENT_SETTID | CLONE_PIDFD)) && sc->arg2)
                       ? kwfex_entry_validate_and_record_range(t, sc->arg2, 4ULL, va_to_pfn, opaque)
                       : 1;
            int rc_c = ((sc->arg0 & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)) && sc->arg3)
                       ? kwfex_entry_validate_and_record_range(t, sc->arg3, 4ULL, va_to_pfn, opaque)
                       : 1;
            if (rc_p == 1 && rc_c == 1) {
                ++t->count_unbind_all;
                kwfex_inv_reason_bump(t, KWFEX_INV_REASON_PURE_UNBIND_PGD);
                kwfex_emit(t, KWFEX_INV_UNBIND_ALL_MAPPINGS, 0, ~0ULL, 0);
                return 0;
            }
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION);
        }
        if (sc->nr == 435ULL)
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }

    // Recheck any previously-unmapped MT blocking-write page VAs once mapped.
    if (t->pgd_multithreaded && kwfex_mt_recheck_unmapped_vas(t, va_to_pfn, opaque)) {
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNMAPPED_DESTINATION);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }

    // Strict 13:40 Patrol redirect/context-switch guard (ZERO thread-ID guessing!):
    if (current_rip != sc->return_rip || current_rsp != sc->saved_rsp) {
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
        // rt_sigprocmask can write only its old mask in addition to the
        // incoming signal frame. Validate and invalidate both, as for wait4.
        // Any uncertain mapping, shared mm, overflow, or invalid size retains
        // the original hard flush below.
        if (kwfex_signal14_stats[1] && sc->nr == 14ULL) {
            ++kwfex_signal14_stats[2];
            int eligible = !t->pgd_multithreaded && !t->mt_pgd_overflowed &&
                !kwfex_mt_pgd_contains(t, t->active_pgd) &&
                !t->pgd_has_unsafe_pending_write && !t->unsafe_pgd_count &&
                !t->unsafe_pgd_overflowed && !t->mt_pending_write_pfn_count &&
                !t->mt_pending_write_overflowed && !t->mt_unmapped_va_count &&
                !t->exec_pfn_overflowed && !t->active_write_overflowed &&
                !t->data_cache_flush_pending && !entry_saw_exec &&
                (!sc->arg2 || (sc->arg3 != 0ULL && sc->arg3 <= 128ULL));
            if (eligible) {
                if (sc->arg2 && kwfex_check_user_write_range(
                        t, sc->arg2, sc->arg3, va_to_pfn, opaque)) {
                    ++kwfex_signal14_stats[4];
                    kwfex_record_signal_redirect_nr(t, sc->nr);
                    return 1;
                }
                if (kwfex_validate_sigframe_stack_span(
                        t, current_rsp, sc->nr, va_to_pfn, opaque)) {
                    ++kwfex_signal14_stats[4];
                    return 1;
                }
                if (sc->arg2) {
                    uint64_t p0 = sc->arg2 & KWFEX_MM_PAGE_MASK;
                    uint64_t p1 = (sc->arg2 + sc->arg3 - 1ULL) & KWFEX_MM_PAGE_MASK;
                    for (uint64_t va = p0; ; va += KWFEX_MM_PAGE_SIZE) {
                        int valid = 0;
                        uint64_t pfn = va_to_pfn(opaque, va, &valid);
                        if (!valid || !pfn) {
                            ++kwfex_signal14_stats[4];
                            kwfex_record_signal_redirect_nr(t, sc->nr);
                            kwfex_mm_on_syscall_return(t, 1);
                            return 1;
                        }
                        uint64_t pa = pfn << 12;
                        ++t->count_kernel_write;
                        kwfex_inv_reason_bump(t, KWFEX_INV_REASON_KWRITE_RANGE);
                        kwfex_emit(t, KWFEX_INV_KERNEL_WRITE,
                                   pa, pa + KWFEX_MM_PAGE_SIZE, pfn);
                        if (va == p1) break;
                    }
                }
                kwfex_mm_on_syscall_return(t, 0);
                ++t->count_syscall_filtered;
                ++kwfex_signal14_stats[3];
                return 0;
            }
            ++kwfex_signal14_stats[4];
        }
#endif
        // C1 W97: single-threaded wait4(61) redirected by SIGCHLD writes only
        // bounded wstatus (4 B), rusage (144 B), and the incoming sigframe stack.
        // Validate ALL three and emit targeted per-PFN kWrite(pfn) preserving
        // coarse_code_gen; fail closed to wildcard kWrite(0) on MT, any other
        // syscall, or any exec-overlap / unmapped / overflow.
        if (sc->nr == 61ULL && !t->pgd_multithreaded &&
            !t->mt_pgd_overflowed && !kwfex_mt_pgd_contains(t, t->active_pgd)) {
            if (sc->arg1 && kwfex_check_user_write_range(t, sc->arg1, 4ULL,
                                                         va_to_pfn, opaque)) {
                kwfex_record_signal_redirect_nr(t, 61ULL);
                return 1;
            }
            if (sc->arg3 && kwfex_check_user_write_range(t, sc->arg3, 144ULL,
                                                         va_to_pfn, opaque)) {
                kwfex_record_signal_redirect_nr(t, 61ULL);
                return 1;
            }
            if (kwfex_validate_sigframe_stack_span(t, current_rsp, 61ULL, va_to_pfn, opaque))
                return 1;
            // Emit targeted per-PFN invalidation for non-null wstatus/rusage pages too.
            const uint64_t ptrs[2] = { sc->arg1, sc->arg3 };
            const uint64_t lens[2] = { 4ULL, 144ULL };
            for (unsigned k = 0; k < 2u; ++k) {
                if (!ptrs[k]) continue;
                uint64_t p0 = ptrs[k] & KWFEX_MM_PAGE_MASK;
                uint64_t p1 = (ptrs[k] + lens[k] - 1ULL) & KWFEX_MM_PAGE_MASK;
                for (uint64_t va = p0; ; va += KWFEX_MM_PAGE_SIZE) {
                    int valid = 0;
                    uint64_t pfn = va_to_pfn(opaque, va, &valid);
                    if (valid) {
                        uint64_t pa = pfn << 12;
                        ++t->count_kernel_write;
                        kwfex_inv_reason_bump(t, KWFEX_INV_REASON_KWRITE_RANGE);
            kwfex_emit(t, KWFEX_INV_KERNEL_WRITE,
                                   pa, pa + KWFEX_MM_PAGE_SIZE, pfn);
                    }
                    if (va == p1) break;
                }
            }
            kwfex_mm_on_syscall_return(t, 0);
            ++t->count_syscall_filtered;
            return 0;
        }
        // C2 W116 (v1.9.47): on a multi-threaded pgd, do_exit / exit_group
        // switches to a surviving thread (current_rip != return_rip), hitting
        // this redirect guard before case 60:/231:. Route to rebindable 8u
        // ONLY when C3-w148 is enabled, tables are intact, no unsafe write is
        // pending, and no exec PFN was hit at entry; else fall through to 5u.
        if ((sc->nr == 60ULL || sc->nr == 231ULL) &&
            t->pgd_multithreaded && !t->pgd_has_unsafe_pending_write &&
            !entry_saw_exec) {
#ifdef WAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE
            if (!t->exec_pfn_overflowed && !t->active_write_overflowed &&
                !t->mt_pending_write_overflowed) {
                if (t->diag_kwrite_reason == KWFEX_KWRITE_PROV_UNCLASSIFIED)
                    kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_EXIT_CLEARTID_GUARD);
                kwfex_record_signal_redirect_nr(t, sc->nr);
                kwfex_emit_kwrite_rebindable(t);
                t->diag_sc_valid = 0u;
                return 1;
            }
#endif
        }
        if (!kwfex_syscall_is_pure_no_user_write(sc)) {
            kwfex_record_signal_redirect_nr(t, sc->nr);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        // Pure zero-write syscall (e.g. FUTEX_WAIT/WAKE): validate full incoming
        // signal-frame stack span against tracked exec PFNs before re-entry!
        if (kwfex_validate_sigframe_stack_span(t, current_rsp, sc->nr, va_to_pfn, opaque))
            return 1;
        kwfex_mm_on_syscall_return(t, 0);
        ++t->count_syscall_filtered;
        return 0;
    }

    // On a multi-threaded pgd, a potentially-blocking write syscall fails
    // closed unless its full requested write range passed eager entry-time
    // validation (recording all destination PFNs into mt_pending_write_pfns)
    // and no earlier blocking write on this pgd failed entry check / overflowed.
    if (t->pgd_multithreaded && kwfex_syscall_is_blocking_user_write(sc->nr) &&
        (t->pgd_has_unsafe_pending_write || !entry_checked)) {
        kwfex_mt_diag_bump(t, t->pgd_has_unsafe_pending_write
                                  ? KWFEX_MT_DIAG_STICKY_UNSAFE
                                  : KWFEX_MT_DIAG_EXIT_TIME);
        if (!t->pgd_has_unsafe_pending_write && !entry_saw_exec) {
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNMAPPED_DESTINATION);
            kwfex_emit_kwrite_rebindable(t);
            return 1;
        }
        kwfex_kwrite_set_reason(t, entry_saw_exec
            ? KWFEX_KWRITE_PROV_EXEC_OVERLAP : KWFEX_KWRITE_PROV_MT_UNSAFE);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }

    switch (sc->nr) {
    // Category 1: Provably zero user-memory writes (explicit whitelist).
    // NOTE: exit(60) and exit_group(231) are intentionally EXCLUDED: do_exit
    // -> mm_release() writes 0 to the clear_child_tid user address whenever
    // the mm is shared (CLONE_VM threads), which can hit any user page,
    // including a tracked executable one. Fail closed.
    case 1:   // write
    case 2:   // open
    case 3:   // close
    case 8:   // lseek
    case 9:   // mmap (mapping changes drive flush_tlb_*)
    case 10:  // mprotect (permission changes drive flush_tlb_range)
    case 11:  // munmap (unmaps drive flush_tlb_range)
    case 12:  // brk (shrinking drives flush_tlb_range)
    case 18:  // pwrite64
    case 20:  // writev
    case 21:  // access
    case 24:  // sched_yield
    case 25:  // mremap (move_page_tables drives flush_tlb_range)
    case 28:  // madvise (zap drives flush_tlb_range; hints write no user mem)
    case 32:  // dup
    case 33:  // dup2
    case 39:  // getpid
    case 41:  // socket (zero user memory writes; signal-redirect guard runs above)
    case 42:  // connect (reads sockaddr only; zero user memory writes)
    case 74:  // fsync
    case 75:  // fdatasync
    case 77:  // ftruncate
    case 80:  // chdir (zero user memory writes)
    case 82:  // rename (zero user memory writes)
    case 83:  // mkdir (zero user memory writes)
    case 84:  // rmdir (zero user memory writes)
    case 87:  // unlink (read-only pathname, zero user memory writes)
    case 90:  // chmod (read-only pathname, zero user memory writes)
    case 92:  // chown (read-only pathname, zero user memory writes)
    case 95:  // umask
    case 161: // chroot (zero user memory writes)
    case 162: // sync (zero user memory writes)
    case 165: // mount (zero user memory writes)
    case 102: // getuid
    case 104: // getgid
    case 107: // geteuid
    case 108: // getegid
    case 110: // getppid
    case 186: // gettid
    case 213: // epoll_create
    case 218: // set_tid_address (writes kernel pointer only)
    case 233: // epoll_ctl (reads user struct epoll_event only)
    case 237: // mbind (NUMA policy only, zero user memory writes)
    case 257: // openat
    case 269: // faccessat
    case 273: // set_robust_list (writes kernel pointer only)
    case 280: // utimensat (read-only pathname & timespec[2], zero user memory writes)
    case 291: // epoll_create1
    case 292: // dup3
    case 319: // memfd_create
#ifdef KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE
    case 436: // close_range(first, last, flags): fd-table only, zero user writes (C2 W143, opt-in)
#endif
    case 439: // faccessat2
        ++t->count_syscall_filtered;
        return 0;

    case 14:  // rt_sigprocmask: safe when oldset (arg2) is NULL or bounded.
        if (sc->arg2 == 0ULL) {
            ++t->count_syscall_filtered;
            return 0;
        }
        if (sc->arg3 == 0ULL || sc->arg3 > 128ULL) {
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        return kwfex_check_user_write_range(t, sc->arg2, sc->arg3,
                                            va_to_pfn, opaque);

    case 35:  // nanosleep(req, rem=arg1): pure zero-write ONLY when rem == NULL.
        if (sc->arg1 == 0ULL) {
            ++t->count_syscall_filtered;
            return 0;
        }
#ifdef KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE
        // C2 W143 (opt-in, OFF by default): bounded 16-byte struct timespec write.
        return kwfex_check_user_write_range(t, sc->arg1, 16ULL,
                                            va_to_pfn, opaque);
#else
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
#endif

    case 131: // sigaltstack(ss, old_ss=arg1): zero-write when old_ss == NULL;
              // bounded 24-byte stack_t write on x86-64 LP64 when old_ss != NULL.
        if (sc->arg1 == 0ULL) {
            ++t->count_syscall_filtered;
            return 0;
        }
        return kwfex_check_user_write_range(t, sc->arg1, 24ULL,
                                            va_to_pfn, opaque);

    case 157: // prctl: PR_SET_NAME (15) always filtered; optional Class-B zero-write whitelist (C2 W108)
        if (sc->arg0 == 15ULL) {
            ++t->count_syscall_filtered;
            return 0;
        }
#ifdef KWFEX_PRCTL_CLASS_B_ALLOWLIST
        switch (sc->arg0) {
        case 1ULL:        // PR_SET_PDEATHSIG
        case 3ULL:        // PR_GET_DUMPABLE
        case 4ULL:        // PR_SET_DUMPABLE
        case 7ULL:        // PR_GET_KEEPCAPS
        case 8ULL:        // PR_SET_KEEPCAPS
        case 13ULL:       // PR_GET_TIMING
        case 14ULL:       // PR_SET_TIMING
        case 21ULL:       // PR_GET_SECCOMP (read-only)
        case 23ULL:       // PR_CAPBSET_READ
        case 24ULL:       // PR_CAPBSET_DROP
        case 27ULL:       // PR_GET_SECUREBITS
        case 28ULL:       // PR_SET_SECUREBITS
        case 29ULL:       // PR_SET_TIMERSLACK
        case 30ULL:       // PR_GET_TIMERSLACK
        case 31ULL:       // PR_TASK_PERF_EVENTS_DISABLE
        case 32ULL:       // PR_TASK_PERF_EVENTS_ENABLE
        case 33ULL:       // PR_MCE_KILL
        case 34ULL:       // PR_MCE_KILL_GET
        case 36ULL:       // PR_SET_CHILD_SUBREAPER
        case 38ULL:       // PR_SET_NO_NEW_PRIVS
        case 39ULL:       // PR_GET_NO_NEW_PRIVS
        case 41ULL:       // PR_SET_THP_DISABLE
        case 42ULL:       // PR_GET_THP_DISABLE
        case 46ULL:       // PR_GET_FP_MODE
        case 52ULL:       // PR_GET_SPECULATION_CTRL
        case 53ULL:       // PR_SET_SPECULATION_CTRL
        case 56ULL:       // PR_GET_TAGGED_ADDR_CTRL
        case 57ULL:       // PR_SET_IO_FLUSHER
        case 58ULL:       // PR_GET_IO_FLUSHER
        case 66ULL:       // PR_GET_MDWE (read-only)
        case 68ULL:       // PR_GET_MEMORY_MERGE (read-only)
        case 0x59616d61ULL: // PR_SET_PTRACER
            ++t->count_syscall_filtered;
            return 0;
        default:
            break;
        }
#endif
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNKNOWN_COMMAND);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;

    case 158: // arch_prctl: only ARCH_SET_GS (0x1001) / ARCH_SET_FS (0x1002)
        if (sc->arg0 == 0x1001ULL || sc->arg0 == 0x1002ULL) {
            ++t->count_syscall_filtered;
            return 0;
        }
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNKNOWN_COMMAND);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;

    case 60:  // exit (MT clear_child_tid write -> rebindable 8u when tables intact)
    case 231: // exit_group
        if (t->pgd_multithreaded && !t->pgd_has_unsafe_pending_write) {
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_EXIT_CLEARTID_GUARD);
            kwfex_emit_kwrite_rebindable(t);
            return 1;
        }
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_EXIT_CLEARTID_GUARD);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;

    // Category 2: Bounded user-buffer writes (check every destination PFN).
    case 0:   // read(fd, buf=arg1, count=arg2)
    case 17:  // pread64(fd, buf=arg1, count=arg2, pos)
    case 217: // getdents64(fd, dirp=arg1, count=arg2)
        return kwfex_check_user_write_range(t, sc->arg1,
                                            kwfex_bounded_len(sc->arg2, ret_val),
                                            va_to_pfn, opaque);

    case 79:  // getcwd(buf=arg0, size=arg1)
        return kwfex_check_user_write_range(t, sc->arg0,
                                            kwfex_bounded_len(sc->arg1, ret_val),
                                            va_to_pfn, opaque);

    case 318: // getrandom(buf=arg0, buflen=arg1, flags=arg2)
        return kwfex_check_user_write_range(t, sc->arg0,
                                            kwfex_bounded_len(sc->arg1, ret_val),
                                            va_to_pfn, opaque);

    case 22:  // pipe(fds=arg0) -> int[2] == 8 bytes
    case 293: // pipe2(fds=arg0, flags=arg1) -> int[2] == 8 bytes
        return kwfex_check_user_write_range(t, sc->arg0, 8ULL, va_to_pfn, opaque);

    case 89:  // readlink(path, buf=arg1, bufsiz=arg2)
        return kwfex_check_user_write_range(t, sc->arg1,
                                            kwfex_bounded_len(sc->arg2, ret_val),
                                            va_to_pfn, opaque);

    case 267: // readlinkat(dfd, path, buf=arg2, bufsiz=arg3)
        return kwfex_check_user_write_range(t, sc->arg2,
                                            kwfex_bounded_len(sc->arg3, ret_val),
                                            va_to_pfn, opaque);

    case 63:  // uname(buf=arg0) -> sizeof(struct new_utsname) == 390
        return kwfex_check_user_write_range(t, sc->arg0, 390ULL, va_to_pfn, opaque);

    case 4:   // stat(path, statbuf=arg1)
    case 5:   // fstat(fd, statbuf=arg1)
    case 6:   // lstat(path, statbuf=arg1)
        return kwfex_check_user_write_range(t, sc->arg1, 144ULL, va_to_pfn, opaque);

    case 262: // newfstatat(dfd, path, statbuf=arg2, flags)
        return kwfex_check_user_write_range(t, sc->arg2, 144ULL, va_to_pfn, opaque);

    case 332: // statx(dfd, path, flags, mask, statxbuf=arg4) -> 256 bytes
        return kwfex_check_user_write_range(t, sc->arg4, 256ULL, va_to_pfn, opaque);

    case 228: // clock_gettime(clk_id, tp=arg1)
        return kwfex_check_user_write_range(t, sc->arg1, 16ULL, va_to_pfn, opaque);

    case 96: // gettimeofday(tv=arg0, tz=arg1)
        if (sc->arg0 && kwfex_check_user_write_range(t, sc->arg0, 16ULL,
                                                     va_to_pfn, opaque))
            return 1;
        return sc->arg1 ? kwfex_check_user_write_range(t, sc->arg1, 8ULL,
                                                       va_to_pfn, opaque) : 0;

    case 98: // getrusage(who=arg0, usage=arg1) -> sizeof(struct rusage) == 144 (Z3 W98a)
        return kwfex_check_user_write_range(t, sc->arg1, 144ULL,
                                            va_to_pfn, opaque);

    case 204: // sched_getaffinity(pid=arg0, cpusetsize=arg1, mask=arg2)
        if (!sc->arg2) return 0;
        if (sc->arg1 == 0 || sc->arg1 > 4096ULL) {
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        return kwfex_check_user_write_range(t, sc->arg2, sc->arg1,
                                            va_to_pfn, opaque);

    case 202: { // futex: ONLY wait/wake/wait_bitset/wake_bitset write zero user bytes.
        // All other futex ops (LOCK_PI, REQUEUE, WAKE_OP, etc.) fail closed per 13:40 Patrol!
        uint64_t command = sc->arg1 & 0x7fULL;
        if (command == 0ULL || command == 1ULL ||
            command == 9ULL || command == 10ULL) {
            ++t->count_syscall_filtered;
            return 0;
        }
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNKNOWN_COMMAND);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }

    case 13:  // rt_sigaction(signum, act, oldact, sigsetsize)
        return kwfex_check_user_write_range(t, sc->arg2,
                                            sc->arg2 ? 32ULL : 0ULL,
                                            va_to_pfn, opaque);
    case 201: // time(tloc)
        return kwfex_check_user_write_range(t, sc->arg0,
                                            sc->arg0 ? 8ULL : 0ULL,
                                            va_to_pfn, opaque);
    case 302: // prlimit64(pid, resource, new_limit, old_limit)
        return kwfex_check_user_write_range(t, sc->arg3,
                                            sc->arg3 ? 16ULL : 0ULL,
                                            va_to_pfn, opaque);
    case 334: // rseq(rseq, rseq_len, flags, sig)
        return kwfex_check_user_write_range(t, sc->arg0, sc->arg1,
                                            va_to_pfn, opaque);
    case 16:  // ioctl: fixed Linux tty UAPI allowlist; all other requests hard-flush.
#if defined(KWFEX_SIGNAL14_TARGETED) && KWFEX_SIGNAL14_TARGETED
        if (verified_tty_no_write && kwfex_signal14_stats[1] &&
            sc->arg1 == verified_tty_ioctl_cmd &&
            (sc->arg1 == 0x5402ULL || sc->arg1 == 0x5403ULL ||
             sc->arg1 == 0x5404ULL)) {
            ++t->count_syscall_filtered;
            return 0;
        }
#endif
        if (sc->arg1 == 0x5451ULL || sc->arg1 == 0x5450ULL) {
            // FIOCLEX/FIONCLEX change fd flags and never write an output buffer.
            ++t->count_syscall_filtered;
            return 0;
        }
        if (sc->arg1 == 0x5401ULL)
            // TCGETS copies the fixed 36-byte asm-generic UAPI struct termios.
            return kwfex_target_user_write_range(t, sc->arg2, 36ULL,
                                                 va_to_pfn, opaque);
        if (sc->arg1 == 0x5413ULL)
            // TIOCGWINSZ copies struct winsize: four unsigned shorts (8 bytes).
            return kwfex_target_user_write_range(t, sc->arg2, 8ULL,
                                                 va_to_pfn, opaque);
        if (sc->arg1 == 0x5414ULL) { // TIOCSWINSZ: reads winsize, writes zero user memory.
            ++t->count_syscall_filtered;
            return 0;
        }
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNKNOWN_IOCTL);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;

    case 7: // poll(fds=arg0, nfds=arg1, timeout=arg2): bounded write pollfd[nfds] only.
        if (sc->arg1 == 0ULL) {
            ++t->count_syscall_filtered;
            return 0;
        }
        if (sc->arg0 == 0ULL || sc->arg1 > (~0ULL / 8ULL)) {
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        return kwfex_check_user_write_range(t, sc->arg0, sc->arg1 * 8ULL,
                                            va_to_pfn, opaque);

    case 271: // ppoll(fds=arg0, nfds=arg1, tmo_p=arg2, sigmask=arg3, sigsetsize=arg4):
        // Separated from poll(7) per 12:32 Patrol: ppoll can also write remaining
        // time back to arg2 (struct timespec, 16 B) when arg2 != NULL.
        // Explicitly range-check BOTH [arg2, arg2 + 16) and pollfd[nfds].
        if (sc->arg2 != 0ULL &&
            kwfex_check_user_write_range(t, sc->arg2, 16ULL, va_to_pfn, opaque))
            return 1;
        if (sc->arg1 == 0ULL) {
            if (sc->arg2 == 0ULL)
                ++t->count_syscall_filtered;
            return 0;
        }
        if (sc->arg0 == 0ULL || sc->arg1 > (~0ULL / 8ULL)) {
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_ARGUMENT_VALIDATION);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }
        return kwfex_check_user_write_range(t, sc->arg0, sc->arg1 * 8ULL,
                                            va_to_pfn, opaque);

    case 40:  // sendfile(out_fd, in_fd, offset=arg2, count): writes 8B if offset != NULL
        if (sc->arg2 == 0ULL) {
            ++t->count_syscall_filtered;
            return 0;
        }
        return kwfex_check_user_write_range(t, sc->arg2, 8ULL,
                                            va_to_pfn, opaque);

    case 61:  // wait4(pid, wstatus=arg1, options, rusage=arg3): bounded 4B + 144B writes
        if (sc->arg1 && kwfex_check_user_write_range(t, sc->arg1, 4ULL,
                                                     va_to_pfn, opaque))
            return 1;
        if (sc->arg3 && kwfex_check_user_write_range(t, sc->arg3, 144ULL,
                                                     va_to_pfn, opaque))
            return 1;
        if (!sc->arg1 && !sc->arg3)
            ++t->count_syscall_filtered;
        return 0;

    case 72:  // fcntl: only fd-flag/dup commands that write zero user memory.
        switch (sc->arg1) {
        case 0ULL:    // F_DUPFD
        case 1ULL:    // F_GETFD
        case 2ULL:    // F_SETFD
        case 3ULL:    // F_GETFL
        case 4ULL:    // F_SETFL
        case 8ULL:    // F_SETOWN
        case 9ULL:    // F_GETOWN
        case 1030ULL: // F_DUPFD_CLOEXEC
            ++t->count_syscall_filtered;
            return 0;
        default:      // e.g. F_GETLK / F_OFD_GETLK / unknown -> fail closed
            kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNKNOWN_COMMAND);
            kwfex_mm_on_syscall_return(t, 1);
            return 1;
        }

    // Category 3: All other / unknown / complex syscalls -> fail closed.
    default:
        kwfex_kwrite_set_reason(t, KWFEX_KWRITE_PROV_UNHANDLED_SYSCALL);
        kwfex_mm_on_syscall_return(t, 1);
        return 1;
    }
}

void kwfex_mm_on_data_cache_flush(struct kwfex_mm_tracker *t) {
    kwfex_write_pfns_clear(t);
    ++t->count_data_cache_flush;
}

int kwfex_mm_consume_data_cache_flush(struct kwfex_mm_tracker *t) {
    if (!t)
        return 0;
    if (!t->data_cache_flush_pending)
        return 0;
    t->data_cache_flush_pending = 0;
    kwfex_mm_on_data_cache_flush(t);
    return 1;
}

void kwfex_mm_on_kernel_write_range(struct kwfex_mm_tracker *t,
                                    uint64_t phys_pfn_start,
                                    uint64_t phys_pfn_end) {
    if (!t || phys_pfn_end <= phys_pfn_start)
        return;
    if (t->syscall_pending) {
        t->syscall_user_write_seen = 1u;
        t->verified_tty_no_user_write = 0u;
        t->verified_tty_ioctl_cmd = 0ULL;
    }
    ++t->count_kernel_write;
    kwfex_inv_reason_bump(t, KWFEX_INV_REASON_KWRITE_RANGE);
    for (uint32_t i = 0; i < KWFEX_MTRACK_PAGE_CAP; ++i) {
        const struct kwfex_mtrack_page_entry *e = &t->mtrack_pages[i];
        if (!e->occupied || e->desc.phys_pfn < phys_pfn_start ||
            e->desc.phys_pfn >= phys_pfn_end)
            continue;
        int seen = 0;
        for (uint32_t j = 0; j < i; ++j) {
            const struct kwfex_mtrack_page_entry *prior = &t->mtrack_pages[j];
            if (prior->occupied && prior->desc.phys_pfn == e->desc.phys_pfn) {
                seen = 1;
                break;
            }
        }
        if (!seen) kwfex_mtrack_mark_pfn_transient(t, e->desc.phys_pfn, 1);
    }
    // C2 W132: Always emit KWFEX_INV_KERNEL_WRITE with the exact physical range
    // so WafexExtCache retires any cross-AS retained RO entry unconditionally.
    // Only reset tracked PFN tables when the range may hit exec_pfns (overflow,
    // span > 64 pages, or actual exec PFN match); pure-data writes preserve
    // exec_pfns/write_pfns intact (keeping write_pfns is strictly conservative).
    int may_hit_exec = 1;
    uint64_t span = phys_pfn_end - phys_pfn_start;
    if (!t->exec_pfn_overflowed && span <= 64u) {
        may_hit_exec = 0;
        // C2 W167: skip up to 64 SplitMix64 probes when exec_pfns is empty.
        if (t->exec_pfn_count != 0u) {
            for (uint64_t p = phys_pfn_start; p < phys_pfn_end; ++p) {
                if (kwfex_mm_is_exec_pfn(t, p)) {
                    may_hit_exec = 1;
                    break;
                }
            }
        }
    }
    if (may_hit_exec) {
        kwfex_exec_pfns_clear(t);
        kwfex_write_pfns_clear(t);
    } else {
        ++t->count_kwrite_range_data_kept;
    }
    kwfex_emit(t, KWFEX_INV_KERNEL_WRITE,
               phys_pfn_start * KWFEX_MM_PAGE_SIZE,
               phys_pfn_end * KWFEX_MM_PAGE_SIZE, phys_pfn_start);
}

void kwfex_mm_begin_run(struct kwfex_mm_tracker *t, uint64_t pgd,
                        uint32_t *flush_all) {
    if (!t->initialized || pgd != t->active_pgd)
        kwfex_mm_on_set_pgd(t, pgd);

    if (flush_all && __atomic_exchange_n(flush_all, 0u, __ATOMIC_SEQ_CST) != 0u)
        kwfex_mm_on_flush_tlb_all(t);

    if (t->syscall_pending)
        kwfex_mm_on_syscall_return(t, 1);
}

void kwfex_mm_begin_run_x86(struct kwfex_mm_tracker *t, uint64_t pgd,
                            uint32_t *flush_all, int64_t syscall_ret,
                            uint64_t current_rip, uint64_t current_rsp,
                            kwfex_va_to_pfn_fn va_to_pfn, void *opaque) {
    if (!t->initialized || pgd != t->active_pgd)
        kwfex_mm_on_set_pgd(t, pgd);

    if (flush_all && __atomic_exchange_n(flush_all, 0u, __ATOMIC_SEQ_CST) != 0u)
        kwfex_mm_on_flush_tlb_all(t);

    if (t->syscall_pending) {
        if (t->syscall_has_record) {
            struct kwfex_syscall_record sc = t->pending_syscall;
            (void)kwfex_mm_on_syscall_return_x86(t, &sc, syscall_ret,
                                                 current_rip, current_rsp,
                                                 va_to_pfn, opaque);
        } else {
            kwfex_mm_on_syscall_return(t, 1);
        }
    }
}

static int kwfex_exec_pfn_find(const struct kwfex_mm_tracker *t,
                               uint64_t phys_pfn, uint32_t *out_idx) {
    uint32_t idx = kwfex_pfn_hash(phys_pfn);
    for (uint32_t step = 0; step < KWFEX_EXEC_PFN_CAP; ++step) {
        const struct kwfex_exec_pfn_entry *e = &t->exec_pfns[idx];
        if (!e->occupied) {
            if (out_idx) *out_idx = idx;
            return 0;
        }
        if (e->phys_pfn == phys_pfn) {
            if (out_idx) *out_idx = idx;
            return 1;
        }
        idx = (idx + 1u) & KWFEX_EXEC_PFN_MASK;
    }
    if (out_idx) *out_idx = KWFEX_EXEC_PFN_CAP;
    return -1;
}

static int kwfex_write_pfn_find(const struct kwfex_mm_tracker *t,
                                uint64_t phys_pfn, uint32_t *out_idx) {
    uint32_t idx = kwfex_pfn_hash_masked(phys_pfn, KWFEX_WRITE_PFN_MASK);
    for (uint32_t step = 0; step < KWFEX_WRITE_PFN_CAP; ++step) {
        const struct kwfex_write_pfn_entry *e = &t->active_write_pfns[idx];
        if (!e->occupied) {
            if (out_idx) *out_idx = idx;
            return 0;
        }
        if (e->phys_pfn == phys_pfn) {
            if (out_idx) *out_idx = idx;
            return 1;
        }
        idx = (idx + 1u) & KWFEX_WRITE_PFN_MASK;
    }
    if (out_idx) *out_idx = KWFEX_WRITE_PFN_CAP;
    return -1;
}

static void kwfex_write_pfn_insert(struct kwfex_mm_tracker *t,
                                   uint64_t phys_pfn) {
    uint32_t idx = 0;
    int found = kwfex_write_pfn_find(t, phys_pfn, &idx);
    if (found == 1)
        return;
    if (found == 0 && t->active_write_pfn_count < (KWFEX_WRITE_PFN_CAP * 3u) / 4u) {
        struct kwfex_write_pfn_entry *e = &t->active_write_pfns[idx];
        e->phys_pfn = phys_pfn;
        e->occupied = 1;
        ++t->active_write_pfn_count;
    } else {
        t->active_write_overflowed = 1;
    }
}

static int kwfex_mt_write_pfn_find(const struct kwfex_mm_tracker *t,
                                   uint64_t phys_pfn, uint32_t *out_idx) {
    uint32_t idx = kwfex_pfn_hash_masked(phys_pfn, KWFEX_WRITE_PFN_MASK);
    for (uint32_t step = 0; step < KWFEX_WRITE_PFN_CAP; ++step) {
        const struct kwfex_write_pfn_entry *e = &t->mt_pending_write_pfns[idx];
        if (!e->occupied) {
            if (out_idx) *out_idx = idx;
            return 0;
        }
        if (e->phys_pfn == phys_pfn) {
            if (out_idx) *out_idx = idx;
            return 1;
        }
        idx = (idx + 1u) & KWFEX_WRITE_PFN_MASK;
    }
    if (out_idx) *out_idx = KWFEX_WRITE_PFN_CAP;
    return -1;
}

static int kwfex_mt_write_pfn_insert(struct kwfex_mm_tracker *t,
                                     uint64_t phys_pfn) {
    uint32_t idx = 0;
    int found = kwfex_mt_write_pfn_find(t, phys_pfn, &idx);
    if (found == 1)
        return 1;
    if (found == 0 && t->mt_pending_write_pfn_count < (KWFEX_WRITE_PFN_CAP * 3u) / 4u) {
        struct kwfex_write_pfn_entry *e = &t->mt_pending_write_pfns[idx];
        e->phys_pfn = phys_pfn;
        e->occupied = 1;
        ++t->mt_pending_write_pfn_count;
        return 1;
    }
    t->mt_pending_write_overflowed = 1;
    return 0;
}

uint64_t kwfex_mm_bloom_skip_hits(const struct kwfex_mm_tracker *t) {
    return t ? t->count_flush_range_data_skipped : 0u;
}

int kwfex_mm_is_exec_pfn(const struct kwfex_mm_tracker *t, uint64_t phys_pfn) {
    if (t->exec_pfn_overflowed)
        return 1;
    return kwfex_exec_pfn_find(t, phys_pfn, (uint32_t *)0) == 1;
}

int kwfex_mm_is_active_write_pfn(const struct kwfex_mm_tracker *t,
                                 uint64_t phys_pfn) {
    if (t->active_write_overflowed)
        return 1;
    return kwfex_write_pfn_find(t, phys_pfn, (uint32_t *)0) == 1;
}

int kwfex_mm_is_mt_pending_write_pfn(const struct kwfex_mm_tracker *t,
                                     uint64_t phys_pfn) {
    if (t->mt_pending_write_overflowed)
        return 1;
    if (t->mt_pending_write_pfn_count == 0u)
        return 0;
    return kwfex_mt_write_pfn_find(t, phys_pfn, (uint32_t *)0) == 1;
}

int kwfex_mm_record_exec(struct kwfex_mm_tracker *t, uint64_t va,
                         uint64_t phys_pfn, int pte_writable,
                         int *out_need_data_cache_flush) {
    int write_alias_cached = kwfex_mm_is_active_write_pfn(t, phys_pfn);
    int mt_write_alias = kwfex_mm_is_mt_pending_write_pfn(t, phys_pfn);
    int effective_writable = (pte_writable || write_alias_cached || mt_write_alias) ? 1 : 0;

    if (write_alias_cached)
        t->data_cache_flush_pending = 1;
    if (out_need_data_cache_flush)
        *out_need_data_cache_flush = write_alias_cached ? 1 : 0;

    // C2 W132: track executed virtual page conservatively for current AS.
    kwfex_exec_va_bloom_add(t, va);

    uint32_t idx = 0;
    int found = kwfex_exec_pfn_find(t, phys_pfn, &idx);
    int already_writable = 0;
    if (found == 1) {
        already_writable = t->exec_pfns[idx].writable ? 1 : 0;
        t->exec_pfns[idx].page_gen = t->code_gen;
        if (effective_writable) t->exec_pfns[idx].writable = 1;
        if (effective_writable && !already_writable)
            FET_RECORD(t, KWFEX_FET_EXEC_PFN, 1u,
                       va & KWFEX_MM_PAGE_MASK, 0u, phys_pfn, 0u);
    } else if (found == 0 && t->exec_pfn_count < (KWFEX_EXEC_PFN_CAP * 3u) / 4u) {
        struct kwfex_exec_pfn_entry *e = &t->exec_pfns[idx];
        e->phys_pfn = phys_pfn;
        e->page_gen = t->code_gen;
        e->occupied = 1;
        e->writable = effective_writable ? 1 : 0;
        ++t->exec_pfn_count;
        FET_RECORD(t, KWFEX_FET_EXEC_PFN, effective_writable ? 1u : 0u,
                   va & KWFEX_MM_PAGE_MASK, 0u, phys_pfn, 0u);
    } else {
        // Table full: switch to conservative overflow mode until next clear.
        t->exec_pfn_overflowed = 1;
    }

    if (effective_writable) {
        // Emit an invalidation event on first transition to writable/alias or
        // whenever an Order-B write alias is active. Avoid bumping code_gen on
        // repeated single-steps of an already-marked writable PFN, which would
        // cause external dispatchers checking epoch after fetch/install to retry
        // indefinitely.
        if (write_alias_cached || !already_writable) {
            uint64_t page_va = va & KWFEX_MM_PAGE_MASK;
            ++t->count_writable_alias;
            kwfex_emit(t, KWFEX_INV_WRITABLE_ALIAS,
                       page_va, page_va + KWFEX_MM_PAGE_SIZE, phys_pfn);
        }
        return 1;
    }
    return 0;
}

int kwfex_mm_record_write(struct kwfex_mm_tracker *t, uint64_t va,
                          uint64_t phys_pfn) {
    // Always track for Order-B detection on a subsequent exec grant.
    kwfex_write_pfn_insert(t, phys_pfn);

    // Order-A check: executable PFN already granted in this epoch.
    if (!kwfex_mm_is_exec_pfn(t, phys_pfn))
        return 0;

    uint64_t page_va = va & KWFEX_MM_PAGE_MASK;
    uint32_t idx = 0;
    if (!t->exec_pfn_overflowed && kwfex_exec_pfn_find(t, phys_pfn, &idx) == 1) {
        t->exec_pfns[idx].writable = 1;
    }
    ++t->count_writable_alias;
    t->data_cache_flush_pending = 1;
    kwfex_emit(t, KWFEX_INV_WRITABLE_ALIAS,
               page_va, page_va + KWFEX_MM_PAGE_SIZE, phys_pfn);
    return 1;
}

uint32_t kwfex_mm_drain_events(struct kwfex_mm_tracker *t,
                               struct kwfex_inv_cursor *cursor,
                               struct kwfex_inv_event *out,
                               uint32_t max_events,
                               int *out_overflowed) {
    if (out_overflowed) *out_overflowed = 0;

    if (cursor->last_as_id != t->active_as_id || cursor->last_seq > t->code_gen) {
        if (out_overflowed) *out_overflowed = 1;
        if (cursor->last_seq > t->code_gen)
            kwfex_mm_mtrack_mark_all_transient(t, 1u);
        kwfex_mm_cursor_sync(t, cursor);
        return 0;
    }

    uint64_t pending = t->code_gen - cursor->last_seq;
    if (pending == 0)
        return 0;

    // The ring may be consumed in bounded batches by glue adapters.  A
    // caller's smaller output buffer is not itself an invalidation loss:
    // retain the unconsumed suffix by advancing only by `count` below.
    if (pending > KWFEX_INV_RING_CAP) {
        if (out_overflowed) *out_overflowed = 1;
        kwfex_mm_mtrack_mark_all_transient(t, 1u);
        kwfex_mm_cursor_sync(t, cursor);
        return 0;
    }

    uint32_t count = pending < (uint64_t)max_events
        ? (uint32_t)pending : max_events;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t seq = cursor->last_seq + 1ULL + i;
        out[i] = t->ring[seq & KWFEX_INV_RING_MASK];
    }
    cursor->last_seq += count;
    return count;
}

uint32_t kwfex_mm_drain_events_preserve_as(struct kwfex_mm_tracker *t,
                                           struct kwfex_inv_cursor *cursor,
                                           struct kwfex_inv_event *out,
                                           uint32_t max_events,
                                           int *out_overflowed) {
    if (out_overflowed) *out_overflowed = 0;

    if (cursor->last_seq > t->code_gen) {
        if (out_overflowed) *out_overflowed = 1;
        kwfex_mm_mtrack_mark_all_transient(t, 1u);
        kwfex_mm_cursor_sync(t, cursor);
        return 0;
    }

    uint64_t pending = t->code_gen - cursor->last_seq;
    if (pending == 0) {
        cursor->last_as_id = t->active_as_id;
        return 0;
    }

    if (pending > KWFEX_INV_RING_CAP) {
        if (out_overflowed) *out_overflowed = 1;
        kwfex_mm_mtrack_mark_all_transient(t, 1u);
        kwfex_mm_cursor_sync(t, cursor);
        return 0;
    }

    uint32_t count = pending < (uint64_t)max_events
        ? (uint32_t)pending : max_events;
    if (count == 0u)
        return 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t seq = cursor->last_seq + 1ULL + i;
        out[i] = t->ring[seq & KWFEX_INV_RING_MASK];
    }
    cursor->last_seq += count;
    cursor->last_as_id = (count == pending)
        ? t->active_as_id
        : out[count - 1u].as_id;
    return count;
}
