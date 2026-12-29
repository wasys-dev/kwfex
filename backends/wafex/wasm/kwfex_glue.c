// SPDX-License-Identifier: MIT
// Thin glue implementations: every function is a straight wrapper over
// external_mm.h, mm_invalidation.c or slot_manager.c. No policy.
#include "kwfex_glue.h"
#include "external_mm.h"

int kwfex_glue_resolve_page(void *cpu, uint64_t va, unsigned access,
                            uint64_t rip, unsigned completed,
                            struct kwfex_glue_page *out) {
    (void)rip;
    (void)completed;
    if (!out)
        return -1;
    switch (access) {
    case WafexExecute:
    case WafexRead:
    case WafexWrite:
    case WafexReadWrite:
        break;
    default:
        return -1;
    }
    const struct kw_x86_cpu *x86 = (const struct kw_x86_cpu *)cpu;
    const uint64_t pte = kwfex_leaf(x86, va);
    const struct WafexPage page = kwfex_grant(x86, pte, (enum WafexAccess)access);
    out->base = page.base;
    out->present = page.present;
    out->writable = page.writable;
    out->phys_pfn = (pte & KwValid) ? (kwfex_pa(pte) >> 12) : 0;
    return 0;
}

int kwfex_glue_note_exec(struct kwfex_mm_tracker *tracker, void *cpu,
                         uint64_t va, int *out_need_data_cache_flush) {
    uint64_t pte = kwfex_leaf((struct kw_x86_cpu *)cpu, va);
    if ((pte & KwValid) == 0)
        return 0;
    return kwfex_mm_record_exec(tracker, va, kwfex_pa(pte) >> 12,
                                (pte & KwWrite) ? 1 : 0,
                                out_need_data_cache_flush);
}

int kwfex_glue_note_write(struct kwfex_mm_tracker *tracker, void *cpu, uint64_t va) {
    uint64_t pte = kwfex_leaf((struct kw_x86_cpu *)cpu, va);
    if ((pte & KwValid) == 0)
        return 0;
    return kwfex_mm_record_write(tracker, va, kwfex_pa(pte) >> 12);
}

static kwfex_glue_flush_data_cache_fn g_flush_data_cache_hook;

void kwfex_glue_set_flush_data_cache_hook(kwfex_glue_flush_data_cache_fn fn) {
    g_flush_data_cache_hook = fn;
}

// Any drained mapping-change event, or a pending Order-B flush, requires the
// ExternalGuestMemory helper cache to be cleared before cached grants are
// trusted again.
static int kwfex_glue_event_needs_flush(uint32_t kind) {
    return kind == KWFEX_INV_AS_SWITCH || kind == KWFEX_INV_FLUSH_ALL ||
           kind == KWFEX_INV_FLUSH_RANGE || kind == KWFEX_INV_KERNEL_WRITE ||
           kind == KWFEX_INV_WRITABLE_ALIAS || kind == KWFEX_INV_OVERFLOW ||
           kind == KWFEX_INV_KERNEL_WRITE_REBINDABLE;
}

int kwfex_glue_poll_invalidation(struct kwfex_mm_tracker *tracker,
                                 struct kwfex_glue_cursor *cursor,
                                 struct kwfex_glue_event *out_events,
                                 uint32_t max_events, uint32_t *out_count,
                                 int *out_overflowed, uint64_t *out_as_id,
                                 uint64_t *out_code_gen,
                                 uint32_t *out_need_data_flush) {
    if (!tracker || !cursor || !out_events || !out_count || !out_overflowed)
        return -1;
    struct kwfex_inv_cursor native = {cursor->last_seq, cursor->last_as_id};
    struct kwfex_inv_event native_events[16];
    uint32_t limit = max_events < KWFEX_INV_RING_CAP
        ? max_events : KWFEX_INV_RING_CAP;
    uint32_t total = 0;
    int overflowed = 0;
    int need_flush = 0;
    if (limit == 0u) {
        (void)kwfex_mm_drain_events(tracker, &native,
                                    (struct kwfex_inv_event *)0, 0u,
                                    &overflowed);
        if (overflowed)
            need_flush = 1;
    }
    while (total < limit) {
        uint32_t batch = limit - total;
        if (batch > 16u) batch = 16u;
        int batch_overflowed = 0;
        uint32_t n = kwfex_mm_drain_events(tracker, &native, native_events,
                                           batch, &batch_overflowed);
        if (batch_overflowed) {
            overflowed = 1;
            need_flush = 1;
        }
        for (uint32_t i = 0; i < n; ++i) {
            struct kwfex_glue_event *o = &out_events[total + i];
            const struct kwfex_inv_event *e = &native_events[i];
            *o = (struct kwfex_glue_event){.seq = e->seq, .as_id = e->as_id,
                                           .pgd = e->pgd, .va_start = e->va_start,
                                           .va_end = e->va_end,
                                           .phys_pfn = e->phys_pfn,
                                           .kind = e->kind, ._pad = 0};
            if (kwfex_glue_event_needs_flush(e->kind))
                need_flush = 1;
        }
        total += n;
        if (batch_overflowed || n == 0 || n < batch) break;
    }
    if (need_flush && g_flush_data_cache_hook) {
        g_flush_data_cache_hook();
        kwfex_mm_on_data_cache_flush(tracker);
    }
    *out_count = total;
    *out_overflowed = overflowed;
    if (out_need_data_flush) *out_need_data_flush = need_flush ? 1u : 0u;
    cursor->last_seq = native.last_seq;
    cursor->last_as_id = native.last_as_id;
    struct kwfex_memory_epoch ep = kwfex_mm_epoch(tracker);
    if (out_as_id) *out_as_id = ep.as_id;
    // Return coarse_code_gen (cache-wide epoch), matching abi10_cpu_backend.c:906
    // and abi10_mm_glue.c:318; cursor->last_seq continues to track precise ep.code_gen.
    if (out_code_gen) *out_code_gen = ep.coarse_code_gen;
    return 0;
}

void kwfex_glue_cursor_sync(struct kwfex_mm_tracker *tracker,
                            struct kwfex_glue_cursor *cursor) {
    if (!tracker || !cursor)
        return;
    struct kwfex_inv_cursor native;
    kwfex_mm_cursor_sync(tracker, &native);
    cursor->last_seq = native.last_seq;
    cursor->last_as_id = native.last_as_id;
}

enum kwfex_slot_status kwfex_glue_install_module(const void *wasm_bytes,
                                                 uint64_t len,
                                                 uint64_t *out_handle,
                                                 WafexSnapshotBlock *out_fn,
                                                 uint64_t *out_table_slot) {
    uint64_t h = 0;
    uintptr_t fn = 0;
    if (out_handle) *out_handle = 0;
    if (out_fn) *out_fn = (WafexSnapshotBlock)0;
    if (out_table_slot) *out_table_slot = 0;
    if (out_table_slot) *out_table_slot = 0;
    enum kwfex_slot_status s = kwfex_slot_install(wasm_bytes, len, &h, &fn);
    if (s == SLOT_OK && out_fn) *out_fn = (WafexSnapshotBlock)fn;
    if (s == SLOT_OK && out_table_slot) *out_table_slot = (uint64_t)fn;
    if (out_handle) *out_handle = h;
    return s;
}

enum kwfex_slot_status kwfex_glue_resolve_handle(uint64_t handle,
                                                 WafexSnapshotBlock *out_fn) {
    return kwfex_slot_resolve(handle, out_fn);
}

enum kwfex_slot_status kwfex_glue_release_module(uint64_t handle) {
    return kwfex_slot_release(handle);
}

enum kwfex_slot_status kwfex_glue_release_module_batch(const uint64_t *handles,
                                                       uint32_t count,
                                                       uint32_t *out_released) {
    return kwfex_slot_release_batch(handles, count, out_released);
}

enum kwfex_slot_status kwfex_glue_release_all(void) {
    return kwfex_slot_release_all();
}

uint32_t kwfex_glue_slot_capacity(void) { return kwfex_slot_capacity(); }
uint32_t kwfex_glue_slot_active(void) { return kwfex_slot_active(); }
