// SPDX-License-Identifier: MIT
// Track B hybrid ABI 10 glue implementation. See abi10_mm_glue.h.
#include "abi10_mm_glue.h"

// v1.9 provides a zero-argument, wrap-safe translation-cache flush for MM
// transitions that do not have a Wafex dispatcher frame yet.
extern void WafexFlushExternalMemoryTlb(void);

static kwfex_abi10_memory_flush_fn abi10_memory_flush;
static void *abi10_memory_flush_ud;
static kwfex_abi10_phys_invalidate_fn g_phys_invalidate;
static void *g_phys_invalidate_ud;
static kwfex_abi10_mtrack_mapping_validate_fn g_mtrack_mapping_validate;

_Static_assert(sizeof(struct kwfex_mtrack_page_desc_v1) == 48u,
               "ExternalMM MTrack ABI v1 descriptor size changed");
_Static_assert(offsetof(struct kwfex_mtrack_page_desc_v1, asid) == 0u &&
               offsetof(struct kwfex_mtrack_page_desc_v1, va_page) == 8u &&
               offsetof(struct kwfex_mtrack_page_desc_v1, phys_pfn) == 16u &&
               offsetof(struct kwfex_mtrack_page_desc_v1, mapping_gen) == 24u &&
               offsetof(struct kwfex_mtrack_page_desc_v1, content_gen) == 32u,
               "ExternalMM MTrack ABI v1 identity offsets changed");
_Static_assert(offsetof(struct kwfex_mtrack_page_desc_v1, flags) == 40u,
               "ExternalMM MTrack ABI v1 flags offset changed");
_Static_assert(offsetof(struct kwfex_mtrack_page_desc_v1, reserved) == 44u,
               "ExternalMM MTrack ABI v1 reserved offset changed");
_Static_assert(KWFEX_ABI10_GUARD_REJECT == 0 &&
               KWFEX_ABI10_GUARD_RETRY_ONCE == 1 &&
               KWFEX_ABI10_GUARD_TRANSIENT == 2,
               "KWFEX internal guard result values changed");
_Static_assert(KWFEX_MTRACK_ACCESS_SCALAR == 1 &&
               KWFEX_MTRACK_ACCESS_VECTOR == 2 &&
               KWFEX_MTRACK_ACCESS_ATOMIC == 3 &&
               KWFEX_MTRACK_ACCESS_MEMOP == 4 &&
               KWFEX_MTRACK_ACCESS_KERNEL == 5,
               "ExternalMM MTrack ABI v1 access_kind values changed");

static void *cc_abi10_memset(void *p, int c, unsigned long n) {
    unsigned char *q = (unsigned char *)p;
    for (unsigned long i = 0; i < n; ++i) q[i] = (unsigned char)c;
    return p;
}
#define cc_memset cc_abi10_memset

struct kwfex_abi10_cpu_state {
    void *cpu;
    void *frame;
    uint64_t phys_base;
    uint32_t mtrack_wafex_capabilities;
    int used;
    struct kwfex_mm_tracker tracker;
    struct kwfex_inv_cursor cursor;
    // C2 W139: per-CPU contiguous non-exec flush_tlb_range coalescer (0 B new .data/.bss).
    int pending_flush_valid;
    uint64_t pending_flush_start;
    uint64_t pending_flush_end;
    uint64_t flush_range_coalesced_merges;
};

static struct kwfex_abi10_cpu_state abi10_cpus[KWFEX_ABI10_MAX_CPUS];
static struct kwfex_abi10_isa_ops abi10_isa;
static struct kwfex_abi10_slot_ops abi10_slots;
static uint32_t abi10_cpu_count;
static uint32_t abi10_pending_flush_count;
static uint64_t abi10_mm_event_counts[4];
static uint64_t abi10_inv_reason_counts[KWFEX_INV_REASON_COUNT];

static struct kwfex_abi10_cpu_state *abi10_lookup(void *cpu) {
    // C2 W161: single-vCPU Track B hot path hits slot 0 directly.
    if (__builtin_expect(abi10_cpus[0].used && abi10_cpus[0].cpu == cpu, 1))
        return &abi10_cpus[0];
    for (uint32_t i = 1; i < KWFEX_ABI10_MAX_CPUS; ++i)
        if (abi10_cpus[i].used && abi10_cpus[i].cpu == cpu)
            return &abi10_cpus[i];
    return (struct kwfex_abi10_cpu_state *)0;
}

static struct kwfex_abi10_cpu_state *abi10_lookup_frame(void *frame) {
    if (!frame) return (struct kwfex_abi10_cpu_state *)0;
    struct kwfex_abi10_cpu_state *found = (struct kwfex_abi10_cpu_state *)0;
    for (uint32_t i = 0; i < KWFEX_ABI10_MAX_CPUS; ++i) {
        if (!abi10_cpus[i].used || abi10_cpus[i].frame != frame) continue;
        if (found) return (struct kwfex_abi10_cpu_state *)0;
        found = &abi10_cpus[i];
    }
    return found;
}

static int abi10_flush_helper_cache_state(struct kwfex_abi10_cpu_state *s);

static int abi10_mtrack_ready_inputs(const struct kwfex_abi10_cpu_state *s) {
    return s &&
           s->mtrack_wafex_capabilities == KWFEX_MTRACK_READY_ALL &&
           s->tracker.mtrack_writer_hooks == KWFEX_MTRACK_WRITER_ALL &&
           g_phys_invalidate != 0 && g_mtrack_mapping_validate != 0;
}

static void abi10_mtrack_set_barrier_ready_checked(
    struct kwfex_abi10_cpu_state *s, uint32_t requested) {
    if (!s) return;
    const uint32_t ready = requested && abi10_mtrack_ready_inputs(s);
    kwfex_mm_mtrack_set_wafex_barrier_ready(&s->tracker, ready);
    if (!ready && g_phys_invalidate)
        (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
    if (!abi10_flush_helper_cache_state(s)) WafexFlushExternalMemoryTlb();
}

uint32_t kwfex_abi10_init(void) {
    cc_memset(abi10_cpus, 0, sizeof(abi10_cpus));
    abi10_cpu_count = 0;
    abi10_pending_flush_count = 0;
    abi10_isa = (struct kwfex_abi10_isa_ops){0};
    abi10_slots = (struct kwfex_abi10_slot_ops){0};
    abi10_memory_flush = 0;
    abi10_memory_flush_ud = 0;
    g_phys_invalidate = 0;
    g_phys_invalidate_ud = 0;
    g_mtrack_mapping_validate = 0;
    cc_memset(abi10_mm_event_counts, 0, sizeof(abi10_mm_event_counts));
    cc_memset(abi10_inv_reason_counts, 0, sizeof(abi10_inv_reason_counts));
    return KWFEX_ABI10_MAX_CPUS;
}

int kwfex_abi10_register_cpu(void *cpu, uint64_t phys_base) {
    if (!cpu)
        return -1;
    struct kwfex_abi10_cpu_state *existing = abi10_lookup(cpu);
    if (existing) {
        existing->phys_base = phys_base;
        return (int)(existing - abi10_cpus);
    }
    for (uint32_t i = 0; i < KWFEX_ABI10_MAX_CPUS; ++i) {
        if (abi10_cpus[i].used)
            continue;
        struct kwfex_abi10_cpu_state *s = &abi10_cpus[i];
        cc_memset(s, 0, sizeof(*s));
        s->cpu = cpu;
        s->phys_base = phys_base;
        s->used = 1;
        kwfex_mm_init(&s->tracker);
        kwfex_mm_cursor_sync(&s->tracker, &s->cursor);
        ++abi10_cpu_count;
        return (int)i;
    }
    return -1;
}

int kwfex_abi10_set_phys_base(void *cpu, uint64_t phys_base) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s)
        return -1;
    s->phys_base = phys_base;
    return 0;
}

void kwfex_abi10_set_isa_ops(const struct kwfex_abi10_isa_ops *ops) {
    if (ops)
        abi10_isa = *ops;
}

void kwfex_abi10_set_slot_ops(const struct kwfex_abi10_slot_ops *ops) {
    if (ops)
        abi10_slots = *ops;
}

void kwfex_abi10_set_memory_flush_hook(kwfex_abi10_memory_flush_fn fn,
                                       void *user_data) {
    abi10_memory_flush = fn;
    abi10_memory_flush_ud = user_data;
}

void kwfex_abi10_set_frame(void *cpu, void *frame) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (s)
        s->frame = frame;
}

void kwfex_abi10_set_mtrack_mapping_validate_hook(
    kwfex_abi10_mtrack_mapping_validate_fn fn) {
    const int changed = fn != g_mtrack_mapping_validate;
    g_mtrack_mapping_validate = fn;
    if (changed) {
        for (uint32_t i = 0; i < KWFEX_ABI10_MAX_CPUS; ++i)
            if (abi10_cpus[i].used &&
                abi10_cpus[i].tracker.mtrack_wafex_barrier_ready)
                abi10_mtrack_set_barrier_ready_checked(&abi10_cpus[i], 0u);
    }
}

static int abi10_flush_helper_cache_state(struct kwfex_abi10_cpu_state *s) {
    if (s && s->frame && abi10_memory_flush) {
        abi10_memory_flush(abi10_memory_flush_ud, s->frame);
        return 1;
    }
    return 0;
}

static void abi10_flush_pending_range(struct kwfex_abi10_cpu_state *s) {
    if (!s || !s->pending_flush_valid)
        return;
    uint64_t st = s->pending_flush_start;
    uint64_t en = s->pending_flush_end;
    s->pending_flush_valid = 0;
    s->pending_flush_start = 0;
    s->pending_flush_end = 0;
    if (abi10_pending_flush_count) --abi10_pending_flush_count;
    kwfex_mm_on_flush_tlb_range(&s->tracker, st, en);
    if (!abi10_flush_helper_cache_state(s))
        WafexFlushExternalMemoryTlb();
}

// C2 W156: clear a queued non-exec FLUSH_RANGE strictly when the caller is
// guaranteed to emit a subsuming full invalidation (AS_SWITCH, FLUSH_ALL, or
// UNBIND_ALL_MAPPINGS) and flush the helper cache immediately afterward.
static void abi10_discard_pending_range_for_full_flush(
    struct kwfex_abi10_cpu_state *s) {
    if (!s || !s->pending_flush_valid)
        return;
    s->pending_flush_valid = 0;
    s->pending_flush_start = 0;
    s->pending_flush_end = 0;
    if (abi10_pending_flush_count) --abi10_pending_flush_count;
}

void kwfex_abi10_set_pgd(void *cpu, uint64_t pgd) {
    ++abi10_mm_event_counts[0];
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (abi10_isa.set_pgd)
        abi10_isa.set_pgd(abi10_isa.user_data ? abi10_isa.user_data : cpu, pgd);
    if (s) {
        const int will_switch = (!s->tracker.initialized ||
                                 s->tracker.active_pgd != pgd ||
                                 s->tracker.active_as_id == 0);
        if (will_switch)
            abi10_discard_pending_range_for_full_flush(s);
        else
            abi10_flush_pending_range(s);
        kwfex_mm_on_set_pgd(&s->tracker, pgd);
        kwfex_mm_consume_data_cache_flush(&s->tracker);
    }
    // WafexFlushExternalMemoryCache bumps the O(1) Epoch (clearing on 2^32 wrap)
    // and refreshes Frame; fall back to the 512 KiB TLB fill only when no frame
    // or hook is bound (C1 W110/W111).
    if (!abi10_flush_helper_cache_state(s))
        WafexFlushExternalMemoryTlb();
}

static uint32_t abi10_untagged_flush_depth;

void kwfex_abi10_set_untagged_flush(int active) {
    if (active) {
        if (abi10_untagged_flush_depth < UINT32_MAX)
            ++abi10_untagged_flush_depth;
    } else if (abi10_untagged_flush_depth) {
        --abi10_untagged_flush_depth;
    }
}

static int abi10_is_proven_pure_unbind(const struct kwfex_mm_tracker *t) {
    if (abi10_untagged_flush_depth != 0u)
        return 0;
    return kwfex_mm_is_proven_pure_unbind_syscall(t);
}

static void abi10_unbind_all_mappings_state(void *cpu,
                                            struct kwfex_abi10_cpu_state *s) {
    ++abi10_mm_event_counts[1];
    if (abi10_isa.flush_tlb_all)
        abi10_isa.flush_tlb_all(abi10_isa.user_data ? abi10_isa.user_data : cpu);
    if (s) {
        abi10_discard_pending_range_for_full_flush(s);
        kwfex_mm_mtrack_mapping_changed_all(&s->tracker);
        if (!s->tracker.pgd_has_unsafe_pending_write &&
            !s->tracker.mt_pending_write_overflowed) {
            ++abi10_inv_reason_counts[KWFEX_INV_REASON_PURE_UNBIND_PGD];
            kwfex_mm_on_unbind_all_mappings(&s->tracker);
        } else {
            ++abi10_inv_reason_counts[KWFEX_INV_REASON_UNSAFE_PENDING_WR];
            kwfex_mm_on_flush_tlb_all_reason(
                &s->tracker, KWFEX_INV_REASON_UNSAFE_PENDING_WR);
        }
    }
    if (!abi10_flush_helper_cache_state(s))
        WafexFlushExternalMemoryTlb();
}

void kwfex_abi10_unbind_all_mappings(void *cpu) {
    abi10_unbind_all_mappings_state(cpu, abi10_lookup(cpu));
}

void kwfex_abi10_flush_tlb_all(void *cpu) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (s && abi10_is_proven_pure_unbind(&s->tracker)) {
        abi10_unbind_all_mappings_state(cpu, s);
        return;
    }
    ++abi10_mm_event_counts[1];
    if (abi10_isa.flush_tlb_all)
        abi10_isa.flush_tlb_all(abi10_isa.user_data ? abi10_isa.user_data : cpu);
    if (s) {
        enum kwfex_inv_reason r = kwfex_mm_classify_full_flush_reason(
            &s->tracker, abi10_untagged_flush_depth != 0u);
        ++abi10_inv_reason_counts[r];
        abi10_discard_pending_range_for_full_flush(s);
        kwfex_mm_mtrack_mapping_changed_all(&s->tracker);
        kwfex_mm_on_flush_tlb_all_reason(&s->tracker, r);
    } else {
        ++abi10_inv_reason_counts[KWFEX_INV_REASON_UNKNOWN_FULL];
    }
    if (!abi10_flush_helper_cache_state(s))
        WafexFlushExternalMemoryTlb();
}

void kwfex_abi10_flush_tlb_mm(void *cpu) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s || !kwfex_mm_can_scoped_tlb_mm_unbind(
                  &s->tracker,
                  kwfex_mm_targeted_invalidation_enabled(),
                  abi10_untagged_flush_depth != 0u)) {
        // Strict compatibility fallback: unknown state or OFF policy keeps
        // the previous all-ASID generation bump and flush behavior.
        kwfex_abi10_flush_tlb_all(cpu);
        return;
    }
    ++abi10_mm_event_counts[1];
    if (abi10_isa.flush_tlb_all)
        abi10_isa.flush_tlb_all(abi10_isa.user_data ? abi10_isa.user_data : cpu);
    abi10_discard_pending_range_for_full_flush(s);
    kwfex_mm_mtrack_mapping_changed_all(&s->tracker);
    kwfex_mm_on_scoped_tlb_mm_unbind(&s->tracker);
    if (!abi10_flush_helper_cache_state(s))
        WafexFlushExternalMemoryTlb();
}

void kwfex_abi10_flush_tlb_range(void *cpu, uint64_t start, uint64_t end) {
    ++abi10_mm_event_counts[2];
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (abi10_isa.flush_tlb_range)
        abi10_isa.flush_tlb_range(abi10_isa.user_data ? abi10_isa.user_data : cpu,
                                  start, end);
    if (!s) {
        WafexFlushExternalMemoryTlb();
        return;
    }
    const uint32_t mtrack_full = end <= start ||
        end > UINT64_MAX - (KWFEX_MM_PAGE_SIZE - 1ULL) ||
        end - start > 64ULL * KWFEX_MM_PAGE_SIZE;
    if (s->tracker.mtrack_enabled && mtrack_full && g_phys_invalidate)
        (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
    uint64_t aligned_start = start & KWFEX_MM_PAGE_MASK;
    uint64_t aligned_end = (end + (KWFEX_MM_PAGE_SIZE - 1ULL)) & KWFEX_MM_PAGE_MASK;
    // C2 W164: wrap/empty ranges ALWAYS upgrade to KWFEX_INV_FLUSH_ALL inside
    // kwfex_mm_on_flush_tlb_range(); discard any subsumed pending non-exec range
    // to eliminate a redundant FLUSH_RANGE event & duplicate helper flush.
    if (end <= start || aligned_end <= aligned_start) {
        ++abi10_inv_reason_counts[KWFEX_INV_REASON_RANGE_UPGRADE];
        abi10_discard_pending_range_for_full_flush(s);
        kwfex_mm_on_flush_tlb_range(&s->tracker, start, end);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
        return;
    }
    if (kwfex_mm_exec_va_may_overlap(&s->tracker, aligned_start, aligned_end) != 0) {
        abi10_flush_pending_range(s);
        kwfex_mm_on_flush_tlb_range(&s->tracker, start, end);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
        return;
    }
    const uint64_t max_bytes = 64ULL * KWFEX_MM_PAGE_SIZE;
    if (s->pending_flush_valid) {
        // C2 W160: coalesce any overlapping, contained, duplicate, or adjacent
        // non-exec range strictly within the 64-page cap (overflow-safe union).
        if (aligned_start <= s->pending_flush_end &&
            aligned_end >= s->pending_flush_start) {
            uint64_t new_start = aligned_start < s->pending_flush_start
                ? aligned_start : s->pending_flush_start;
            uint64_t new_end = aligned_end > s->pending_flush_end
                ? aligned_end : s->pending_flush_end;
            if (new_end > new_start && (new_end - new_start) <= max_bytes) {
                s->pending_flush_start = new_start;
                s->pending_flush_end = new_end;
                ++s->flush_range_coalesced_merges;
                return;
            }
        }
        // C2 W166: swap pending range in place without toggling valid/count.
        uint64_t prev_st = s->pending_flush_start;
        uint64_t prev_en = s->pending_flush_end;
        s->pending_flush_start = aligned_start;
        s->pending_flush_end = aligned_end;
        kwfex_mm_on_flush_tlb_range(&s->tracker, prev_st, prev_en);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
        return;
    }
    s->pending_flush_valid = 1;
    s->pending_flush_start = aligned_start;
    s->pending_flush_end = aligned_end;
    ++abi10_pending_flush_count;
}

uint64_t kwfex_abi10_coalesced_range_merges(void *cpu) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    return s ? s->flush_range_coalesced_merges : 0u;
}

int kwfex_abi10_flush_pending_range(void *cpu) {
    if (__builtin_expect(abi10_pending_flush_count == 0u, 1))
        return 0;
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s || !s->pending_flush_valid)
        return 0;
    abi10_flush_pending_range(s);
    return 1;
}

void kwfex_abi10_host_reset(void *cpu) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (abi10_isa.host_reset)
        abi10_isa.host_reset(abi10_isa.user_data ? abi10_isa.user_data : cpu);
    ++abi10_inv_reason_counts[KWFEX_INV_REASON_UNKNOWN_FULL];
    if (s) {
        abi10_discard_pending_range_for_full_flush(s);
        kwfex_mm_mtrack_mapping_changed_all(&s->tracker);
        kwfex_mm_host_reset(&s->tracker);
        kwfex_mm_cursor_sync(&s->tracker, &s->cursor);
    }
    (void)abi10_flush_helper_cache_state(s);
    if (s)
        s->frame = 0;
    WafexFlushExternalMemoryTlb();
    if (abi10_slots.release_all) {
        if (abi10_slots.release_all() != 0)
            __builtin_trap(); // Slot teardown must balance; else unsound.
    }
}

// Physical-PFN invalidation hook (wafex/C1 side). Never a virtual address:
// kw_x64_code_written announces kernel stores by PHYSICAL page so that every
// virtual alias of the written frames invalidates.
void kwfex_abi10_set_phys_invalidate_hook(kwfex_abi10_phys_invalidate_fn fn,
                                          void *user_data) {
    const int changed = fn != g_phys_invalidate ||
                        user_data != g_phys_invalidate_ud;
    if (changed && g_phys_invalidate) {
        for (uint32_t i = 0; i < KWFEX_ABI10_MAX_CPUS; ++i) {
            if (abi10_cpus[i].used &&
                abi10_cpus[i].tracker.mtrack_wafex_barrier_ready)
                (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL,
                                        UINT64_MAX);
        }
    }
    g_phys_invalidate = fn;
    g_phys_invalidate_ud = user_data;
    if (changed) {
        for (uint32_t i = 0; i < KWFEX_ABI10_MAX_CPUS; ++i)
            if (abi10_cpus[i].used &&
                abi10_cpus[i].tracker.mtrack_wafex_barrier_ready)
                abi10_mtrack_set_barrier_ready_checked(&abi10_cpus[i], 0u);
    }
}

void kwfex_abi10_mtrack_enable(void *cpu, uint32_t enabled) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s) return;
    kwfex_mm_mtrack_set_enabled(&s->tracker, enabled);
    if (!enabled && g_phys_invalidate)
        (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
    if (!abi10_flush_helper_cache_state(s)) WafexFlushExternalMemoryTlb();
}

void kwfex_abi10_mtrack_set_wafex_barrier_ready(void *cpu, uint32_t ready) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s) return;
    abi10_mtrack_set_barrier_ready_checked(s, ready);
}

void kwfex_abi10_mtrack_set_wafex_capabilities(
    void *cpu, uint32_t capability_mask) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s) return;
    if ((capability_mask & ~KWFEX_MTRACK_READY_ALL) != 0u)
        capability_mask = 0u;
    s->mtrack_wafex_capabilities = capability_mask;
    if (!abi10_mtrack_ready_inputs(s))
        abi10_mtrack_set_barrier_ready_checked(s, 0u);
}

uint32_t kwfex_abi10_mtrack_wafex_capabilities(void *cpu) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    return s ? s->mtrack_wafex_capabilities : 0u;
}

uint32_t kwfex_abi10_mtrack_barrier_ready(void *cpu) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    return s && s->tracker.mtrack_wafex_barrier_ready &&
           abi10_mtrack_ready_inputs(s) ? 1u : 0u;
}

int kwfex_abi10_mtrack_opt_in_ready(void *cpu) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    return s && s->tracker.mtrack_writer_hooks == KWFEX_MTRACK_WRITER_ALL &&
           !s->tracker.mtrack_fail_closed && !s->tracker.mtrack_ring_lost &&
           g_phys_invalidate != 0 && g_mtrack_mapping_validate != 0;
}

int kwfex_abi10_mtrack_global_opt_in_ready(void) {
    return g_phys_invalidate != 0 && g_mtrack_mapping_validate != 0;
}

int kwfex_abi10_mtrack_activate_opt_in(void *cpu,
                                       uint32_t compiler_codegen_enabled,
                                       uint32_t executor_enabled) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s || compiler_codegen_enabled != 1u || executor_enabled != 1u ||
        !kwfex_abi10_mtrack_opt_in_ready(cpu))
        return 0;

    // Retire every block prepared under an earlier codegen mode before any
    // page can become guarded. A successful MTrack handshake is therefore
    // unable to reuse a block lacking pre-store helpers.
    (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!abi10_flush_helper_cache_state(s)) WafexFlushExternalMemoryTlb();
    WafexFlushExternalMemoryTlb();

    s->mtrack_wafex_capabilities = KWFEX_MTRACK_READY_ALL;
    abi10_mtrack_set_barrier_ready_checked(s, 1u);
    if (!kwfex_abi10_mtrack_barrier_ready(cpu)) {
        abi10_mtrack_set_barrier_ready_checked(s, 0u);
        s->mtrack_wafex_capabilities = 0u;
        return 0;
    }
    kwfex_mm_mtrack_set_enabled(&s->tracker, 1u);
    if (!s->tracker.mtrack_enabled) {
        abi10_mtrack_set_barrier_ready_checked(s, 0u);
        s->mtrack_wafex_capabilities = 0u;
        return 0;
    }
    return 1;
}

void kwfex_abi10_mtrack_set_writer_hooks(void *cpu, uint32_t hook_mask) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s) return;
    kwfex_mm_mtrack_set_writer_hooks(&s->tracker, hook_mask);
    if (s->tracker.mtrack_writer_hooks != KWFEX_MTRACK_WRITER_ALL ||
        !abi10_mtrack_ready_inputs(s))
        abi10_mtrack_set_barrier_ready_checked(s, 0u);
    if ((hook_mask & KWFEX_MTRACK_WRITER_ALL) != KWFEX_MTRACK_WRITER_ALL &&
        g_phys_invalidate)
        (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
    if (!abi10_flush_helper_cache_state(s)) WafexFlushExternalMemoryTlb();
}

int kwfex_abi10_mtrack_record_mapping(
    void *cpu, uint64_t asid, uint64_t va_page, uint64_t phys_pfn,
    uint32_t mapping_flags, uint32_t proof_flags,
    struct kwfex_mtrack_page_desc_v1 *out_desc) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    return s && kwfex_mm_mtrack_record_mapping(
        &s->tracker, asid, va_page, phys_pfn, mapping_flags, proof_flags,
        out_desc);
}

uint32_t kwfex_abi10_mtrack_arm_pfn(void *cpu, uint64_t phys_pfn,
                                    uint32_t expected_alias_count,
                                    uint32_t proof_flags) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s || !g_phys_invalidate || phys_pfn == 0ULL || phys_pfn == UINT64_MAX)
        return 0u;
    uint32_t armed = kwfex_mm_mtrack_arm_pfn(
        &s->tracker, phys_pfn, expected_alias_count, proof_flags);
    if (armed == 0u) return 0u;
    (void)g_phys_invalidate(g_phys_invalidate_ud, phys_pfn, phys_pfn + 1ULL);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!abi10_flush_helper_cache_state(s)) WafexFlushExternalMemoryTlb();
    return armed;
}

int kwfex_abi10_mtrack_describe(
    void *cpu, uint64_t asid, uint64_t va_page,
    struct kwfex_mtrack_page_desc_v1 *out_desc) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    return s && kwfex_mm_mtrack_describe(&s->tracker, asid, va_page, out_desc);
}

static int abi10_mtrack_invalidate_pfn(void *opaque, uint64_t phys_pfn) {
    struct kwfex_abi10_cpu_state *s = opaque;
    if (!s || !g_phys_invalidate || phys_pfn == 0ULL || phys_pfn == UINT64_MAX)
        return 0;
    kwfex_mm_on_kernel_write_range(&s->tracker, phys_pfn, phys_pfn + 1ULL);
    (void)g_phys_invalidate(g_phys_invalidate_ud, phys_pfn, phys_pfn + 1ULL);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!abi10_flush_helper_cache_state(s))
        WafexFlushExternalMemoryTlb();
    ++s->tracker.mtrack_grants_revoked;
    return 1;
}

static void abi10_mtrack_fail_closed_pfn(struct kwfex_abi10_cpu_state *s,
                                         uint64_t phys_pfn) {
    if (!s) return;
    kwfex_mm_mtrack_abort_pfn(&s->tracker, phys_pfn);
    if (phys_pfn != 0ULL && phys_pfn != UINT64_MAX && g_phys_invalidate) {
        kwfex_mm_on_kernel_write_range(&s->tracker, phys_pfn, phys_pfn + 1ULL);
        (void)g_phys_invalidate(g_phys_invalidate_ud, phys_pfn, phys_pfn + 1ULL);
        ++s->tracker.mtrack_grants_revoked;
    } else {
        kwfex_mm_on_flush_tlb_all_reason(&s->tracker,
                                         KWFEX_INV_REASON_UNKNOWN_FULL);
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!abi10_flush_helper_cache_state(s))
        WafexFlushExternalMemoryTlb();
}

int kwfex_abi10_kernel_write_begin(void *cpu, uint64_t host, uint64_t len) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s) return 0;
    if (len == 0ULL) return 1;
    if (host < s->phys_base || len > UINT64_MAX - (host - s->phys_base)) {
        kwfex_mm_on_flush_tlb_all_reason(&s->tracker,
                                         KWFEX_INV_REASON_UNKNOWN_FULL);
        if (g_phys_invalidate)
            (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
        return 1;
    }
    const uint64_t start_pa = host - s->phys_base;
    const uint64_t end_pa = start_pa + len;
    const uint64_t first_pfn = start_pa >> 12;
    const uint64_t end_pfn = ((end_pa - 1ULL) >> 12) + 1ULL;
    if (!kwfex_mm_mtrack_kernel_write_begin(
            &s->tracker, first_pfn, end_pfn,
            abi10_mtrack_invalidate_pfn, s)) {
        // Kernel stores must proceed only after a global fail-closed barrier
        // when the exact-PFN hook is absent or reports failure.
        kwfex_mm_on_flush_tlb_all_reason(&s->tracker,
                                         KWFEX_INV_REASON_UNKNOWN_FULL);
        if (g_phys_invalidate)
            (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    return 1;
}

void kwfex_abi10_mtrack_mapping_changed(void *cpu, uint64_t host,
                                         uint64_t len) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s || len == 0ULL) return;
    if (host < s->phys_base || len > UINT64_MAX - (host - s->phys_base)) {
        kwfex_mm_mtrack_mark_all_transient(&s->tracker, 1u);
        kwfex_mm_mtrack_mapping_changed_all(&s->tracker);
        if (g_phys_invalidate)
            (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
        return;
    }
    const uint64_t start_pa = host - s->phys_base;
    const uint64_t end_pa = start_pa + len;
    const uint64_t first_pfn = start_pa >> 12;
    const uint64_t end_pfn = ((end_pa - 1ULL) >> 12) + 1ULL;
    const uint32_t changed = kwfex_mm_mtrack_mapping_changed_pfns(
        &s->tracker, first_pfn, end_pfn);
    if (s->tracker.mtrack_fail_closed) {
        if (g_phys_invalidate)
            (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
    } else if (changed && g_phys_invalidate) {
        if (end_pfn - first_pfn > 64ULL)
            (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
        else
            (void)g_phys_invalidate(g_phys_invalidate_ud, first_pfn, end_pfn);
    }
    if (changed || s->tracker.mtrack_fail_closed) {
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
    }
}

void kwfex_abi10_mtrack_kwshm_export_change(void *cpu, int delta) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s) return;
    const uint32_t was_active = s->tracker.mtrack_kwshm_exports != 0u;
    if (!kwfex_mm_mtrack_kwshm_export_change(&s->tracker, delta)) {
        kwfex_mm_mtrack_mark_all_transient(&s->tracker, 1u);
        kwfex_mm_mtrack_mapping_changed_all(&s->tracker);
        if (g_phys_invalidate)
            (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
        return;
    }
    if (was_active != (s->tracker.mtrack_kwshm_exports != 0u)) {
        if (g_phys_invalidate)
            (void)g_phys_invalidate(g_phys_invalidate_ud, 0ULL, UINT64_MAX);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
    }
}

static int abi10_mtrack_desc_valid(
    const struct kwfex_mtrack_page_desc_v1 *desc, uint64_t asid,
    uint64_t va_page) {
    return desc && desc->asid == asid && desc->va_page == va_page &&
           desc->phys_pfn != 0ULL && desc->phys_pfn != UINT64_MAX &&
           desc->reserved == 0u &&
           (desc->flags & ~(KWFEX_MTRACK_PAGE_CODE_GUARD |
                            KWFEX_MTRACK_PAGE_WRITE_PENDING)) == 0u;
}

static void abi10_mtrack_fail_closed_guarded_span(
    struct kwfex_abi10_cpu_state *s,
    const struct kwfex_mtrack_page_desc_v1 *descs, const uint8_t *present,
    uint32_t count) {
    if (!s || !descs || !present) return;
    for (uint32_t i = 0; i < count; ++i) {
        if (!present[i] ||
            (descs[i].flags & (KWFEX_MTRACK_PAGE_CODE_GUARD |
                               KWFEX_MTRACK_PAGE_WRITE_PENDING)) == 0u)
            continue;
        uint32_t seen = 0u;
        for (uint32_t j = 0; j < i; ++j)
            if (present[j] && descs[j].phys_pfn == descs[i].phys_pfn &&
                (descs[j].flags & (KWFEX_MTRACK_PAGE_CODE_GUARD |
                                   KWFEX_MTRACK_PAGE_WRITE_PENDING)) != 0u)
                seen = 1u;
        if (!seen) abi10_mtrack_fail_closed_pfn(s, descs[i].phys_pfn);
    }
}

enum kwfex_abi10_guard_result kwfex_abi10_code_write_begin(
    void *cpu, uint64_t asid, uint64_t va, uint64_t phys_pfn,
    uint64_t mapping_gen, uint64_t content_gen, uint32_t store_len,
    uint32_t access_kind, uint64_t *out_token) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s || !out_token) return KWFEX_ABI10_GUARD_REJECT;
    ++s->tracker.mtrack_write_begin_calls;
    s->tracker.mtrack_last_write_begin_path_reason =
        KWFEX_MTRACK_BEGIN_PATH_NONE;
    s->tracker.mtrack_last_tracker_begin_reject_reason =
        KWFEX_MTRACK_TRACKER_REJECT_NONE;
    *out_token = 0ULL;
    if (!kwfex_abi10_mtrack_access_kind_valid(access_kind) || store_len == 0u ||
        va > UINT64_MAX - ((uint64_t)store_len - 1ULL)) {
        s->tracker.mtrack_last_write_begin_path_reason =
            KWFEX_MTRACK_BEGIN_PATH_INVALID_INPUT;
        if (phys_pfn != 0ULL && phys_pfn != UINT64_MAX)
            abi10_mtrack_fail_closed_pfn(s, phys_pfn);
        else
            kwfex_mm_on_flush_tlb_all_reason(&s->tracker,
                                             KWFEX_INV_REASON_UNKNOWN_FULL);
        ++s->tracker.mtrack_write_rejects;
        return KWFEX_ABI10_GUARD_REJECT;
    }

    const uint64_t last_va = va + (uint64_t)store_len - 1ULL;
    const uint64_t first_page = va & KWFEX_MM_PAGE_MASK;
    const uint64_t last_page = last_va & KWFEX_MM_PAGE_MASK;
    const uint32_t page_count = (uint32_t)((last_page - first_page) /
                                            KWFEX_MM_PAGE_SIZE) + 1u;
    if (page_count > 2u) {
        s->tracker.mtrack_last_write_begin_path_reason =
            KWFEX_MTRACK_BEGIN_PATH_TOO_MANY_PAGES;
        if (phys_pfn != 0ULL && phys_pfn != UINT64_MAX)
            abi10_mtrack_fail_closed_pfn(s, phys_pfn);
        ++s->tracker.mtrack_write_rejects;
        return KWFEX_ABI10_GUARD_REJECT;
    }

    // A zero-entry tracker cannot contain a guarded PFN. Preserve the normal
    // transient store path without scanning every MTrack slot for each
    // compiler-instrumented guest store during Linux startup. Ordinary page
    // translation and permission checks still run in the store resolver;
    // once any mapping is recorded, the full span lookup below is required.
    if (s->tracker.mtrack_page_count == 0u) {
        s->tracker.mtrack_last_write_begin_path_reason =
            KWFEX_MTRACK_BEGIN_PATH_NO_GUARD;
        ++s->tracker.mtrack_write_begin_no_guard;
        if (asid != s->tracker.active_as_id)
            ++s->tracker.mtrack_write_begin_asid_mismatch;
        return KWFEX_ABI10_GUARD_TRANSIENT;
    }

    struct kwfex_mtrack_page_desc_v1 descs[2] = {{0}};
    uint8_t present[2] = {0u, 0u};
    uint32_t has_guard = 0u;
    uint32_t has_pending = 0u;
    uint32_t malformed_desc = 0u;
    for (uint32_t i = 0; i < page_count; ++i) {
        const uint64_t page = first_page +
                              (uint64_t)i * KWFEX_MM_PAGE_SIZE;
        if (!kwfex_mm_mtrack_describe(&s->tracker, asid, page, &descs[i]))
            continue;
        present[i] = 1u;
        if (!abi10_mtrack_desc_valid(&descs[i], asid, page)) {
            malformed_desc = 1u;
            continue;
        }
        if (descs[i].flags & KWFEX_MTRACK_PAGE_CODE_GUARD)
            has_guard = 1u;
        if (descs[i].flags & KWFEX_MTRACK_PAGE_WRITE_PENDING) {
            has_guard = 1u;
            has_pending = 1u;
        }
    }
    if (malformed_desc) {
        s->tracker.mtrack_last_write_begin_path_reason =
            KWFEX_MTRACK_BEGIN_PATH_MALFORMED_DESC;
        abi10_mtrack_fail_closed_guarded_span(s, descs, present, page_count);
        ++s->tracker.mtrack_write_rejects;
        return KWFEX_ABI10_GUARD_REJECT;
    }

    // No tracked guard is involved; preserve the ordinary transient path.
    // Keep provenance so the real Linux probe can distinguish an unguarded
    // page from an ASID mismatch after an earlier promotion.
    if (!has_guard) {
        s->tracker.mtrack_last_write_begin_path_reason =
            KWFEX_MTRACK_BEGIN_PATH_NO_GUARD;
        ++s->tracker.mtrack_write_begin_no_guard;
        if (asid != s->tracker.active_as_id)
            ++s->tracker.mtrack_write_begin_asid_mismatch;
        return KWFEX_ABI10_GUARD_TRANSIENT;
    }

    // Pending tokens cannot authorize a second store. Multi-page requests
    // also cannot use the single-PFN token path; revoke all resolved guards
    // and let the caller use its uncached transient slow path.
    if (has_pending) {
        s->tracker.mtrack_last_write_begin_path_reason =
            KWFEX_MTRACK_BEGIN_PATH_PENDING;
        abi10_mtrack_fail_closed_guarded_span(s, descs, present, page_count);
        ++s->tracker.mtrack_write_rejects;
        return KWFEX_ABI10_GUARD_REJECT;
    }
    if (asid == 0ULL || asid != s->tracker.active_as_id ||
        !g_mtrack_mapping_validate) {
        s->tracker.mtrack_last_write_begin_path_reason =
            KWFEX_MTRACK_BEGIN_PATH_ASID_OR_HOOK;
        abi10_mtrack_fail_closed_guarded_span(s, descs, present, page_count);
        if (phys_pfn != 0ULL && phys_pfn != UINT64_MAX)
            abi10_mtrack_fail_closed_pfn(s, phys_pfn);
        ++s->tracker.mtrack_write_rejects;
        return KWFEX_ABI10_GUARD_REJECT;
    }

    if (page_count == 1u) {
        const struct kwfex_mtrack_page_desc_v1 *desc = &descs[0];
        if (!present[0] || desc->phys_pfn != phys_pfn) {
            s->tracker.mtrack_last_write_begin_path_reason =
                KWFEX_MTRACK_BEGIN_PATH_PFN_MISMATCH;
            abi10_mtrack_fail_closed_guarded_span(s, descs, present, page_count);
            if (phys_pfn != 0ULL && phys_pfn != UINT64_MAX)
                abi10_mtrack_fail_closed_pfn(s, phys_pfn);
            ++s->tracker.mtrack_write_rejects;
            return KWFEX_ABI10_GUARD_REJECT;
        }
        if (desc->mapping_gen != mapping_gen) {
            s->tracker.mtrack_last_write_begin_path_reason =
                KWFEX_MTRACK_BEGIN_PATH_MAPPING_GEN_MISMATCH;
            abi10_mtrack_fail_closed_guarded_span(s, descs, present, page_count);
            if (phys_pfn != 0ULL && phys_pfn != UINT64_MAX)
                abi10_mtrack_fail_closed_pfn(s, phys_pfn);
            ++s->tracker.mtrack_write_rejects;
            return KWFEX_ABI10_GUARD_REJECT;
        }
        if (desc->content_gen != content_gen) {
            s->tracker.mtrack_last_write_begin_path_reason =
                KWFEX_MTRACK_BEGIN_PATH_CONTENT_GEN_MISMATCH;
            abi10_mtrack_fail_closed_guarded_span(s, descs, present, page_count);
            if (phys_pfn != 0ULL && phys_pfn != UINT64_MAX)
                abi10_mtrack_fail_closed_pfn(s, phys_pfn);
            ++s->tracker.mtrack_write_rejects;
            return KWFEX_ABI10_GUARD_REJECT;
        }
        if (!g_mtrack_mapping_validate(cpu, asid, va, phys_pfn)) {
            s->tracker.mtrack_last_write_begin_path_reason =
                KWFEX_MTRACK_BEGIN_PATH_MAPPING_REVALIDATE;
            abi10_mtrack_fail_closed_guarded_span(s, descs, present, page_count);
            if (phys_pfn != 0ULL && phys_pfn != UINT64_MAX)
                abi10_mtrack_fail_closed_pfn(s, phys_pfn);
            ++s->tracker.mtrack_write_rejects;
            return KWFEX_ABI10_GUARD_REJECT;
        }
        if (!kwfex_mm_mtrack_write_begin(
                &s->tracker, asid, va, phys_pfn, mapping_gen, content_gen,
                store_len, abi10_mtrack_invalidate_pfn, s, out_token)) {
            if (s->tracker.mtrack_last_tracker_begin_reject_reason ==
                    KWFEX_MTRACK_TRACKER_REJECT_PROOF_ACTIVE_WRITER &&
                !kwfex_mm_is_mt_pending_write_pfn(&s->tracker, phys_pfn)) {
                // active_write_pfns records writable-grant history. Retire
                // the exact PFN and all aliases synchronously, then let
                // Linux's valid RWX store use the uncached transient path.
                // A matching pending kernel writer and every other proof
                // failure still reject before any guest byte moves.
                abi10_mtrack_fail_closed_pfn(s, phys_pfn);
                s->tracker.mtrack_last_write_begin_path_reason =
                    KWFEX_MTRACK_BEGIN_PATH_ACTIVE_WRITER_TRANSIENT;
                *out_token = 0ULL;
                return KWFEX_ABI10_GUARD_TRANSIENT;
            }
            s->tracker.mtrack_last_write_begin_path_reason =
                KWFEX_MTRACK_BEGIN_PATH_TRACKER_REJECTED;
            abi10_mtrack_fail_closed_pfn(s, phys_pfn);
            *out_token = 0ULL;
            ++s->tracker.mtrack_write_rejects;
            return KWFEX_ABI10_GUARD_REJECT;
        }
        s->tracker.mtrack_last_write_begin_path_reason =
            KWFEX_MTRACK_BEGIN_PATH_RETRY_ARMED;
        ++s->tracker.mtrack_write_retries;
        return KWFEX_ABI10_GUARD_RETRY_ONCE;
    }

    // Cross-page: resolve and validate every page before changing tracker
    // state. A missing or stale descriptor rejects the store before byte 0.
    if (!present[0] || !present[1] || descs[0].phys_pfn != phys_pfn ||
        descs[0].mapping_gen != mapping_gen ||
        descs[0].content_gen != content_gen) {
        s->tracker.mtrack_last_write_begin_path_reason =
            KWFEX_MTRACK_BEGIN_PATH_CROSS_PAGE_VALIDATE;
        abi10_mtrack_fail_closed_guarded_span(s, descs, present, page_count);
        ++s->tracker.mtrack_write_rejects;
        return KWFEX_ABI10_GUARD_REJECT;
    }
    for (uint32_t i = 0; i < page_count; ++i) {
        if (!g_mtrack_mapping_validate(
                cpu, asid, first_page + (uint64_t)i * KWFEX_MM_PAGE_SIZE,
                descs[i].phys_pfn)) {
            s->tracker.mtrack_last_write_begin_path_reason =
                KWFEX_MTRACK_BEGIN_PATH_CROSS_PAGE_MAPPING;
            abi10_mtrack_fail_closed_guarded_span(s, descs, present,
                                                  page_count);
            ++s->tracker.mtrack_write_rejects;
            return KWFEX_ABI10_GUARD_REJECT;
        }
    }
    for (uint32_t i = 0; i < page_count; ++i) {
        if ((descs[i].flags & KWFEX_MTRACK_PAGE_CODE_GUARD) == 0u) continue;
        uint32_t seen = 0u;
        for (uint32_t j = 0; j < i; ++j)
            if ((descs[j].flags & KWFEX_MTRACK_PAGE_CODE_GUARD) != 0u &&
                descs[j].phys_pfn == descs[i].phys_pfn)
                seen = 1u;
        if (seen) continue;
        if (!kwfex_mm_mtrack_kernel_write_begin(
                &s->tracker, descs[i].phys_pfn, descs[i].phys_pfn + 1ULL,
                abi10_mtrack_invalidate_pfn, s)) {
            s->tracker.mtrack_last_write_begin_path_reason =
                KWFEX_MTRACK_BEGIN_PATH_CROSS_PAGE_REJECTED;
            abi10_mtrack_fail_closed_guarded_span(s, descs, present,
                                                  page_count);
            ++s->tracker.mtrack_write_rejects;
            return KWFEX_ABI10_GUARD_REJECT;
        }
    }
    s->tracker.mtrack_last_write_begin_path_reason =
        KWFEX_MTRACK_BEGIN_PATH_CROSS_PAGE_TRANSIENT;
    return KWFEX_ABI10_GUARD_TRANSIENT;
}

enum kwfex_abi10_guard_result kwfex_abi10_code_write_commit(
    void *cpu, uint64_t token, uint64_t asid, uint64_t va,
    uint64_t phys_pfn, uint64_t mapping_gen, uint32_t written_len,
    uint32_t access_kind) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s) return KWFEX_ABI10_GUARD_REJECT;
    ++s->tracker.mtrack_write_commit_calls;
    if (!kwfex_abi10_mtrack_access_kind_valid(access_kind)) {
        if (phys_pfn != 0ULL && phys_pfn != UINT64_MAX)
            abi10_mtrack_fail_closed_pfn(s, phys_pfn);
        ++s->tracker.mtrack_write_rejects;
        return KWFEX_ABI10_GUARD_REJECT;
    }
    if (!kwfex_mm_mtrack_write_commit(
            &s->tracker, token, asid, va, phys_pfn, mapping_gen, written_len)) {
        abi10_mtrack_fail_closed_pfn(s, phys_pfn);
        ++s->tracker.mtrack_write_rejects;
        return KWFEX_ABI10_GUARD_TRANSIENT;
    }
    ++s->tracker.mtrack_write_retries;
    return KWFEX_ABI10_GUARD_RETRY_ONCE;
}

int kwfex_abi10_mtrack_access_kind_valid(uint32_t access_kind) {
    switch (access_kind) {
        case KWFEX_MTRACK_ACCESS_SCALAR:
        case KWFEX_MTRACK_ACCESS_VECTOR:
        case KWFEX_MTRACK_ACCESS_ATOMIC:
        case KWFEX_MTRACK_ACCESS_MEMOP:
        case KWFEX_MTRACK_ACCESS_KERNEL:
            return 1;
        default:
            return 0;
    }
}

int kwfex_abi10_mtrack_describe_frame(
    void *frame, uint64_t va_page,
    struct kwfex_mtrack_page_desc_v1 *out_desc) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup_frame(frame);
    if (!s || !out_desc || s->tracker.active_as_id == 0ULL) return -1;
    if ((va_page & (KWFEX_MM_PAGE_SIZE - 1ULL)) != 0ULL) return -1;
    if (!kwfex_mm_mtrack_describe(&s->tracker, s->tracker.active_as_id,
                                  va_page, out_desc))
        return 0;
    if (!abi10_mtrack_desc_valid(out_desc, s->tracker.active_as_id, va_page))
        return -1;
    return 1;
}

enum kwfex_abi10_guard_result kwfex_abi10_mtrack_write_begin_frame(
    void *frame, uint64_t asid, uint64_t va, uint64_t phys_pfn,
    uint64_t mapping_gen, uint64_t content_gen, uint32_t store_len,
    uint32_t access_kind, uint64_t *out_token) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup_frame(frame);
    if (!s || !out_token) return KWFEX_ABI10_GUARD_REJECT;
    return kwfex_abi10_code_write_begin(
        s->cpu, asid, va, phys_pfn, mapping_gen, content_gen, store_len,
        access_kind, out_token);
}

enum kwfex_abi10_guard_result kwfex_abi10_mtrack_write_commit_frame(
    void *frame, uint64_t token, uint64_t asid, uint64_t va,
    uint64_t phys_pfn, uint64_t mapping_gen, uint32_t written_len,
    uint32_t access_kind) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup_frame(frame);
    if (!s) return KWFEX_ABI10_GUARD_REJECT;
    return kwfex_abi10_code_write_commit(
        s->cpu, token, asid, va, phys_pfn, mapping_gen, written_len,
        access_kind);
}

void kwfex_abi10_mtrack_unmap(void *cpu, uint64_t asid, uint64_t va_page) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (s) kwfex_mm_mtrack_unmap(&s->tracker, asid, va_page);
}

void kwfex_abi10_code_written(void *cpu, uint64_t host, uint64_t len) {
    ++abi10_mm_event_counts[3];
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s || len == 0)
        return;
    // Host linear address -> exact guest physical page range [first, last).
    // phys_base is registered from cpu->phys_base; no GPL struct is
    // read here. NEVER pass these as a virtual FLUSH_RANGE: two different
    // virtual addresses can map the same physical page, and a virtual-range
    // invalidation would miss the other alias.
    if (host < s->phys_base || len > UINT64_MAX - (host - s->phys_base)) {
        // C2 W165: wildcard kWrite(pfn=0) subsumes any queued non-exec FLUSH_RANGE
        // (normal targeted PFN branch below keeps flush-before-kWrite ordering).
        ++abi10_inv_reason_counts[KWFEX_INV_REASON_KWRITE_WILDCARD];
        abi10_discard_pending_range_for_full_flush(s);
        // This callback is an external physical-write notification, not a
        // syscall return. Avoid attributing its wildcard to stale syscall args.
        s->tracker.diag_sc_valid = 0u;
        s->tracker.diag_kwrite_reason = KWFEX_KWRITE_PROV_UNRECORDED_SYSCALL;
        kwfex_mm_on_syscall_return(&s->tracker, 1);
        if (g_phys_invalidate)
            g_phys_invalidate(g_phys_invalidate_ud, 0, UINT64_MAX);
        if (!abi10_flush_helper_cache_state(s))
            WafexFlushExternalMemoryTlb();
        return;
    }
    uint64_t start_pa = host - s->phys_base;
    uint64_t end_pa = start_pa + len;
    uint64_t phys_pfn_start = start_pa >> 12;
    uint64_t phys_pfn_end = ((end_pa - 1u) >> 12) + 1u;

    abi10_flush_pending_range(s);
    // Fail-closed H3 invalidation: KWFEX_INV_KERNEL_WRITE covering the exact
    // physical PFN span, clearing tracked exec/write PFNs inside it.
    kwfex_mm_on_kernel_write_range(&s->tracker, phys_pfn_start, phys_pfn_end);

    // Physical-PFN invalidator (wafex ExternalCodeCache / C1 hook): retires
    // cached blocks whose recorded physical pages fall in the span, so both
    // VA1 and VA2 aliases of the same frame are invalidated cleanly.
    if (g_phys_invalidate)
        g_phys_invalidate(g_phys_invalidate_ud, phys_pfn_start, phys_pfn_end);

    if (!abi10_flush_helper_cache_state(s))
        WafexFlushExternalMemoryTlb();
}

void kwfex_abi10_tty_ioctl_no_user_write(void *cpu, uint64_t request) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    if (!s)
        return;
    (void)kwfex_mm_note_tty_ioctl_no_user_write(&s->tracker, request);
}

void kwfex_abi10_sync(void *cpu) {
    (void)cpu;
    // Single-vCPU adapter: nothing to publish to other CPUs. Clearing the
    // helper cache keeps x86 grants fresh; this is deliberately NOT a
    // mapping-change notification.
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    abi10_flush_pending_range(s);
    (void)abi10_flush_helper_cache_state(s);
}

int kwfex_abi10_slot_ranges_disjoint(const struct kwfex_abi10_slot_range *a,
                                     const struct kwfex_abi10_slot_range *b) {
    if (!a || !b)
        return 0;
    return (a->hi <= b->lo) || (b->hi <= a->lo);
}

struct kwfex_mm_tracker *kwfex_abi10_tracker(void *cpu) {
    struct kwfex_abi10_cpu_state *s = abi10_lookup(cpu);
    return s ? &s->tracker : (struct kwfex_mm_tracker *)0;
}

__attribute__((export_name("kwfex_abi10_mm_event_counts")))
uintptr_t kwfex_abi10_mm_event_counts(void) {
    return (uintptr_t)abi10_mm_event_counts;
}

__attribute__((export_name("kwfex_abi10_inv_reason_counts")))
uintptr_t kwfex_abi10_inv_reason_counts(void) {
    // Snapshot the tracker-owned reason buckets for every registered CPU.
    // The previous side counter observed only direct physical-write callbacks,
    // which omitted syscall-range, wildcard, and PGD-unbind invalidations.
    for (uint32_t reason = 0; reason < KWFEX_INV_REASON_COUNT; ++reason)
        abi10_inv_reason_counts[reason] = 0;
    for (uint32_t cpu = 0; cpu < KWFEX_ABI10_MAX_CPUS; ++cpu) {
        if (!abi10_cpus[cpu].used)
            continue;
        for (uint32_t reason = 0; reason < KWFEX_INV_REASON_COUNT; ++reason)
            abi10_inv_reason_counts[reason] +=
                abi10_cpus[cpu].tracker.count_inv_reason[reason];
    }
    return (uintptr_t)abi10_inv_reason_counts;
}

// C2 W148: isolate the 896 B native_events[16] drain frame out of the
// steady-state empty-queue poll path (mirrors abi10_cpu_backend.c:953).
__attribute__((noinline))
static uint32_t kwfex_abi10_poll_slow(struct kwfex_mm_tracker *tracker,
                                      struct kwfex_abi10_cursor *cursor,
                                      struct kwfex_abi10_event *out_events,
                                      uint32_t max_events, uint32_t *out_count,
                                      int *out_overflowed, uint64_t *out_as_id,
                                      uint64_t *out_code_gen) {
    struct kwfex_inv_cursor native = {cursor->last_seq, cursor->last_as_id};
    struct kwfex_inv_event native_events[16];
    uint32_t limit = max_events < KWFEX_INV_RING_CAP
        ? max_events : KWFEX_INV_RING_CAP;
    uint32_t total = 0;
    int overflowed = 0;
    if (limit == 0u) {
        (void)kwfex_mm_drain_events(tracker, &native,
                                    (struct kwfex_inv_event *)0, 0u,
                                    &overflowed);
    }
    while (total < limit) {
        uint32_t batch = limit - total;
        if (batch > 16u) batch = 16u;
        int batch_overflowed = 0;
        uint32_t n = kwfex_mm_drain_events(tracker, &native, native_events,
                                           batch, &batch_overflowed);
        if (batch_overflowed) overflowed = 1;
        for (uint32_t i = 0; i < n; ++i) {
            const struct kwfex_inv_event *e = &native_events[i];
            out_events[total + i] = (struct kwfex_abi10_event){
                .seq = e->seq, .as_id = e->as_id, .pgd = e->pgd,
                .va_start = e->va_start, .va_end = e->va_end,
                .phys_pfn = e->phys_pfn, .kind = e->kind, ._pad = 0};
        }
        total += n;
        if (batch_overflowed || n == 0 || n < batch) break;
    }
    *out_overflowed = overflowed;
    *out_count = total;
    cursor->last_seq = native.last_seq;
    cursor->last_as_id = native.last_as_id;
    struct kwfex_memory_epoch ep = kwfex_mm_epoch(tracker);
    if (out_as_id) *out_as_id = ep.as_id;
    if (out_code_gen) *out_code_gen = ep.coarse_code_gen;
    return total;
}

uint32_t kwfex_abi10_poll(struct kwfex_mm_tracker *tracker,
                          struct kwfex_abi10_cursor *cursor,
                          struct kwfex_abi10_event *out_events,
                          uint32_t max_events, uint32_t *out_count,
                          int *out_overflowed, uint64_t *out_as_id,
                          uint64_t *out_code_gen) {
    if (!tracker || !cursor || !out_events || !out_count || !out_overflowed)
        return 0;
    if (__builtin_expect(abi10_pending_flush_count != 0u, 0)) {
        // C2 W167: predicted-taken slot-0 fast path (mirrors abi10_lookup).
        if (__builtin_expect(abi10_cpus[0].used &&
                                 &abi10_cpus[0].tracker == tracker, 1)) {
            if (abi10_cpus[0].pending_flush_valid)
                abi10_flush_pending_range(&abi10_cpus[0]);
        } else {
            for (uint32_t i = 1; i < KWFEX_ABI10_MAX_CPUS; ++i) {
                if (abi10_cpus[i].used && &abi10_cpus[i].tracker == tracker) {
                    if (abi10_cpus[i].pending_flush_valid)
                        abi10_flush_pending_range(&abi10_cpus[i]);
                    break;
                }
            }
        }
    }
    if (__builtin_expect(cursor->last_seq == tracker->code_gen &&
                             cursor->last_as_id == tracker->active_as_id, 1)) {
        *out_count = 0;
        *out_overflowed = 0;
        if (out_as_id) *out_as_id = tracker->active_as_id;
        if (out_code_gen) *out_code_gen = tracker->coarse_code_gen;
        return 0;
    }
    return kwfex_abi10_poll_slow(tracker, cursor, out_events, max_events,
                                 out_count, out_overflowed, out_as_id,
                                 out_code_gen);
}
