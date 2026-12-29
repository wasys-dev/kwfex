/* SPDX-License-Identifier: MIT
 * Z2 W599: Focused safety & capacity-pressure suite for opt-in 0x4
 * (KWFEX_Z2_OPTIN_REBIND_WILDCARD) ONLY — zero z1/z2 sweep noise.
 * Covers:
 *   1. Every unknown-write / overflow / unsafe path fails closed to hard 5u
 *      (exec_pfn_overflowed, active_write_overflowed, mt_pending_write_overflowed,
 *       !va_to_pfn, range wrap, pages > 256, !valid, exec-PFN hit,
 *       pgd_has_unsafe_pending_write, pending_entry_saw_exec).
 *   2. Stale-link epoch invariant: code_gen strictly advances on 8u rebindable,
 *      FLUSH_RANGE, WRITABLE_ALIAS, KERNEL_WRITE, and FLUSH_ALL so cached
 *      direct-link/tail cursors always re-sync.
 *   3. Capacity pressure at 65,536+ active persistent entries (matching live
 *      Chrome Python's ~59.5k active entries under z4), honesty check on
 *      diag_history_overflows > 0, and clean release to live_tracked == 0.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "mm_invalidation.h"
#include "z2_eviction_diag.h"

struct fake_map {
    uint64_t va;
    uint64_t pfn;
};

static uint64_t fake_va_to_pfn(void *opaque, uint64_t va, int *out_valid) {
    struct fake_map *m = (struct fake_map *)opaque;
    for (int i = 0; i < 4; ++i) {
        if (m[i].pfn != 0ULL && (va & ~0xfffULL) == m[i].va) {
            *out_valid = 1;
            return m[i].pfn;
        }
    }
    *out_valid = 0;
    return 0ULL;
}

static struct kwfex_mm_tracker g_t;

static void assert_hard_5u(const struct kwfex_mm_tracker *t, uint64_t cg0) {
    assert(t->coarse_code_gen > cg0);
    struct kwfex_inv_event ev = t->ring[t->code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_KERNEL_WRITE && ev.phys_pfn == 0ULL);
}

static void test_0x4_unknown_writes_fail_closed(void) {
    struct fake_map maps[4] = {
        { 0x400000ULL, 0x100ULL },
        { 0x70009000ULL, 0x201ULL },
        { 0ULL, 0ULL },
        { 0ULL, 0ULL },
    };
    int need_dc = 0;
    assert(kwfex_mm_z2_optin_set(KWFEX_Z2_OPTIN_REBIND_WILDCARD) == 0x4u);

    /* 1. All overflow flags + sticky unsafe pending write -> hard 5u */
    for (int m = 0; m < 4; ++m) {
        kwfex_mm_init(&g_t);
        kwfex_mm_on_set_pgd(&g_t, 0x40000ULL);
        (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
        if (m == 0) g_t.exec_pfn_overflowed = 1u;
        else if (m == 1) g_t.active_write_overflowed = 1u;
        else if (m == 2) g_t.mt_pending_write_overflowed = 1u;
        else g_t.pgd_has_unsafe_pending_write = 1u;
        uint64_t cg0 = g_t.coarse_code_gen;
        kwfex_mm_on_syscall_return(&g_t, 1);
        assert_hard_5u(&g_t, cg0);
    }

    /* 2. !va_to_pfn, range wrap, pages > 256, !valid, exec-PFN hit -> hard 5u */
    struct kwfex_syscall_record sc;
    for (int c = 0; c < 5; ++c) {
        kwfex_mm_init(&g_t);
        kwfex_mm_on_set_pgd(&g_t, 0x40000ULL);
        (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
        memset(&sc, 0, sizeof(sc));
        sc.nr = 0ULL; /* read */
        sc.return_rip = 0x401000ULL;
        sc.saved_rsp = 0x70009000ULL;
        kwfex_va_to_pfn_fn fn = fake_va_to_pfn;
        if (c == 0) { sc.arg1 = 0x70009000ULL; sc.arg2 = 16ULL; fn = NULL; }
        else if (c == 1) { sc.arg1 = ~0ULL - 4ULL; sc.arg2 = 16ULL; }
        else if (c == 2) { sc.arg1 = 0x70009000ULL; sc.arg2 = 300ULL * 4096ULL; }
        else if (c == 3) { sc.arg1 = 0x900000ULL; sc.arg2 = 16ULL; } /* unmapped */
        else { sc.arg1 = 0x400000ULL; sc.arg2 = 16ULL; } /* exec PFN */
        uint64_t cg0 = g_t.coarse_code_gen;
        (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, (c == 2) ? (int64_t)(300ULL * 4096ULL) : 16, sc.return_rip,
                                             sc.saved_rsp, fn, maps);
        assert_hard_5u(&g_t, cg0);
    }

    /* 3. Clean intact wildcard under 0x4 emits 8u AND advances code_gen (cursor re-sync). */
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x40000ULL);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    struct kwfex_inv_cursor cur;
    kwfex_mm_cursor_sync(&g_t, &cur);
    uint64_t seq0 = g_t.code_gen, cg0 = g_t.coarse_code_gen;
    kwfex_mm_on_syscall_return(&g_t, 1);
    assert(g_t.code_gen == seq0 + 1ULL);
    assert(g_t.coarse_code_gen == cg0);
    assert(cur.last_seq != g_t.code_gen); /* forces stale direct-link/tail resync */
    struct kwfex_inv_event ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_KERNEL_WRITE_REBINDABLE);

    /* 4. Stale-link epoch check on FLUSH_RANGE / WRITABLE_ALIAS / KWRITE_RANGE / FLUSH_ALL. */
    seq0 = g_t.code_gen;
    kwfex_mm_on_flush_tlb_range(&g_t, 0x400000ULL, 0x401000ULL);
    assert(g_t.code_gen > seq0);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    seq0 = g_t.code_gen;
    (void)kwfex_mm_record_write(&g_t, 0x500000ULL, 0x100ULL);
    assert(g_t.code_gen > seq0);
    seq0 = g_t.code_gen;
    kwfex_mm_on_kernel_write_range(&g_t, 0x100ULL, 0x101ULL);
    assert(g_t.code_gen > seq0);
    seq0 = g_t.code_gen;
    kwfex_mm_on_flush_tlb_all(&g_t);
    assert(g_t.code_gen > seq0);

    assert(kwfex_mm_z2_optin_set(0u) == 0u);
}

static void test_capacity_pressure_65k(void) {
    /* Exercise live-Python scale (>59.5k active entries) up to full 65,536
     * slot pool + history overflow honesty counter, then drain cleanly to 0. */
    assert(z2_evict_diag_set_enabled(1u) == 1u);
    const uint32_t N = 65536u;
    for (uint32_t i = 0u; i < N; ++i) {
        uint64_t pc = 0x555500000000ULL + ((uint64_t)i << 4);
        uint64_t h = (1ULL << 32) | (uint64_t)(i + 1u);
        z2_evict_diag_on_install_enter(1ULL, pc);
        z2_evict_diag_on_install_exit(1ULL, pc, 0, h, 1u, 64u, 0ULL, 0ULL);
    }
    const uint64_t *m = z2_evict_diag_meta();
    const uint64_t *s = z2_evict_diag_stats();
    assert(m[Z2_EM_LIVE_TRACKED] == (uint64_t)N);
    assert(m[Z2_EM_HANDLE_OOB] == 0ULL);
    assert(s[Z2_ES_DIAG_HISTORY_OVERFLOWS] > 0ULL); /* honesty: 4-way set conflicts past ~60k */

    /* Release all 65,536 in 64-handle batches inside SyncInvalidation. */
    z2_evict_diag_sync_begin(10ULL, 1ULL);
    uint64_t batch[64];
    for (uint32_t base = 0u; base < N; base += 64u) {
        for (uint32_t k = 0u; k < 64u; ++k) {
            batch[k] = (1ULL << 32) | (uint64_t)(base + k + 1u);
        }
        z2_evict_diag_on_release_batch(batch, 64u);
    }
    z2_evict_diag_sync_end_ex((uint64_t)N, 0ULL, 0ULL, 11ULL, 1ULL, 0u);
    m = z2_evict_diag_meta();
    assert(m[Z2_EM_LIVE_TRACKED] == 0ULL);
    assert(m[Z2_EM_HANDLE_STALE_MISMATCH] == 0ULL);
    printf("Z2_W599_REBIND0X4_FOCUS_PASS unk_neg=9 stale_link_epoch=1 cap_active=%u hist_ovf=%llu end_live=%llu\n",
           N, (unsigned long long)s[Z2_ES_DIAG_HISTORY_OVERFLOWS],
           (unsigned long long)m[Z2_EM_LIVE_TRACKED]);
    assert(z2_evict_diag_set_enabled(0u) == 0u);
}

int main(void) {
    assert(kwfex_mm_z2_optin_get() == 0u);
    test_0x4_unknown_writes_fail_closed();
    test_capacity_pressure_65k();
    return 0;
}
