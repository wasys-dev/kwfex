/* SPDX-License-Identifier: MIT
 * Unit & negative-control suite for opt-in kwfex_mm_set_rebind_wildcard_enabled.
 * Verifies:
 *   - Default OFF (0) emits hard KWFEX_INV_KERNEL_WRITE (5u) on wildcard writes.
 *   - All 9 unknown-write / overflow / unsafe paths fail closed to hard 5u even
 *     when rebind_wildcard is enabled (and tables_intact is snapshotted BEFORE
 *     clear in kwfex_emit_kwrite_rebindable and kwfex_mm_on_syscall_return).
 *   - Stale direct-link / tail-slot epoch invariant: code_gen strictly advances
 *     on 8u, FLUSH_RANGE, WRITABLE_ALIAS, KWRITE_RANGE, and FLUSH_ALL.
 *   - Read onto data page is filtered (0 events); read onto exec/alias page
 *     fails closed to hard 5u.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "mm_invalidation.h"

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

int main(void) {
    struct fake_map maps[4] = {
        { 0x400000ULL, 0x100ULL },      /* exec code page */
        { 0x500000ULL, 0x100ULL },      /* RW alias of same PFN */
        { 0x70009000ULL, 0x201ULL },    /* non-exec data page */
        { 0ULL, 0ULL },
    };
    int need_dc = 0;

    /* 1. Default OFF emits hard 5u and bumps coarse_code_gen. */
    assert(kwfex_mm_get_rebind_wildcard_enabled() == 0u);
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x10000ULL);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    uint64_t cg0 = g_t.coarse_code_gen;
    kwfex_mm_on_syscall_return(&g_t, 1);
    assert_hard_5u(&g_t, cg0);

    /* 2. Enable opt-in rebind_wildcard: intact non-unsafe path emits 8u + advances code_gen. */
    assert(kwfex_mm_set_rebind_wildcard_enabled(1u) == 1u);
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x10000ULL);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    struct kwfex_inv_cursor cur;
    kwfex_mm_cursor_sync(&g_t, &cur);
    uint64_t seq0 = g_t.code_gen;
    cg0 = g_t.coarse_code_gen;
    kwfex_mm_on_syscall_return(&g_t, 1);
    assert(g_t.code_gen == seq0 + 1ULL);
    assert(g_t.coarse_code_gen == cg0);
    assert(cur.last_seq != g_t.code_gen); /* forces cursor resync for direct/tail links */
    struct kwfex_inv_event ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_KERNEL_WRITE_REBINDABLE);

    /* 3. Overflow flags & sticky unsafe PGD fail closed to hard 5u (both paths). */
    for (int m = 0; m < 4; ++m) {
        kwfex_mm_init(&g_t);
        kwfex_mm_on_set_pgd(&g_t, 0x10000ULL);
        (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
        if (m == 0) g_t.exec_pfn_overflowed = 1u;
        else if (m == 1) g_t.active_write_overflowed = 1u;
        else if (m == 2) g_t.mt_pending_write_overflowed = 1u;
        else g_t.pgd_has_unsafe_pending_write = 1u;
        cg0 = g_t.coarse_code_gen;
        kwfex_mm_on_syscall_return(&g_t, 1);
        assert_hard_5u(&g_t, cg0);
    }

    /* 4. kwfex_emit_kwrite_rebindable overflow snapshot check via MT exit_group(231). */
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x10000ULL);
    g_t.pgd_multithreaded = 1u;
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    g_t.exec_pfn_overflowed = 1u;
    cg0 = g_t.coarse_code_gen;
    struct kwfex_syscall_record sc;
    memset(&sc, 0, sizeof(sc));
    sc.nr = 231ULL;
    sc.return_rip = 0x401000ULL;
    sc.saved_rsp = 0x70009000ULL;
    (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, 0, sc.return_rip,
                                         sc.saved_rsp, fake_va_to_pfn, maps);
    assert_hard_5u(&g_t, cg0);

    /* 5. !va_to_pfn, range wrap, pages > 256, !valid, direct exec-PFN hit, alias hit -> hard 5u. */
    for (int c = 0; c < 6; ++c) {
        kwfex_mm_init(&g_t);
        kwfex_mm_on_set_pgd(&g_t, 0x10000ULL);
        (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
        memset(&sc, 0, sizeof(sc));
        sc.nr = 0ULL; /* read */
        sc.return_rip = 0x401000ULL;
        sc.saved_rsp = 0x70009000ULL;
        kwfex_va_to_pfn_fn fn = fake_va_to_pfn;
        int64_t ret = 16;
        if (c == 0) { sc.arg1 = 0x70009000ULL; sc.arg2 = 16ULL; fn = NULL; }
        else if (c == 1) { sc.arg1 = ~0ULL - 4ULL; sc.arg2 = 16ULL; }
        else if (c == 2) { sc.arg1 = 0x70009000ULL; sc.arg2 = 300ULL * 4096ULL; ret = (int64_t)(300ULL * 4096ULL); }
        else if (c == 3) { sc.arg1 = 0x900000ULL; sc.arg2 = 16ULL; } /* unmapped */
        else if (c == 4) { sc.arg1 = 0x400000ULL; sc.arg2 = 16ULL; } /* exec VA */
        else { sc.arg1 = 0x500000ULL; sc.arg2 = 16ULL; } /* aliased exec PFN */
        cg0 = g_t.coarse_code_gen;
        (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, ret, sc.return_rip,
                                             sc.saved_rsp, fn, maps);
        assert_hard_5u(&g_t, cg0);
    }

    /* 6. Data-only read filtered (0 events); stale-link epochs advance on all invalidations. */
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x10000ULL);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    seq0 = g_t.code_gen;
    memset(&sc, 0, sizeof(sc));
    sc.nr = 0ULL; sc.arg1 = 0x70009000ULL; sc.arg2 = 16ULL;
    sc.return_rip = 0x401000ULL; sc.saved_rsp = 0x70009000ULL;
    (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, 16, sc.return_rip,
                                         sc.saved_rsp, fake_va_to_pfn, maps);
    assert(g_t.code_gen == seq0);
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

    assert(kwfex_mm_set_rebind_wildcard_enabled(0u) == 0u);
    printf("Z2_REBIND_WILDCARD_PASS default_off=1 ovf_neg=5 range_neg=6 stale_link_epoch=1\n");
    return 0;
}
