/* SPDX-License-Identifier: MIT
 * Z2 W597: Multi-batch drain verification (poll_overflows == 0), exact
 * opt-in mask (0x0 / 0x1 / 0x2 / 0x4 / 0x7) delta matrix on a deterministic
 * 3-process Python-like syscall trace, remaining wildcard-5u NR breakdown,
 * and strict negative safety tests under optin_mask = 0x7.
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

struct trace_stats {
    uint32_t mask;
    uint64_t total_ev;
    uint64_t kw_wild5;
    uint64_t kw_rebind8;
    uint64_t kw_targeted;
    uint64_t flush_all;
    uint64_t flush_range;
    uint64_t unbind_all;
    uint64_t cg_bumps;
    uint64_t filtered;
    uint64_t poll_overflows;
    uint64_t nr5_ioctl;
    uint64_t nr5_vfork;
    uint64_t nr5_exit;
    uint64_t nr5_nanosleep;
    uint64_t nr5_sysinfo;
    uint64_t nr5_prctl;
    uint64_t nr5_other;
};

static void record_wild5_nr(struct trace_stats *s, uint64_t nr) {
    if (nr == 16ULL) ++s->nr5_ioctl;
    else if (nr == 58ULL) ++s->nr5_vfork;
    else if (nr == 60ULL || nr == 231ULL) ++s->nr5_exit;
    else if (nr == 35ULL) ++s->nr5_nanosleep;
    else if (nr == 99ULL) ++s->nr5_sysinfo;
    else if (nr == 157ULL) ++s->nr5_prctl;
    else ++s->nr5_other;
}

static void drain_step(struct kwfex_mm_tracker *t,
                       struct kwfex_inv_cursor *cur,
                       struct trace_stats *s,
                       uint64_t last_nr) {
    struct kwfex_inv_event batch[256];
    for (int iter = 0; iter < 16; ++iter) {
        int ovf = 0;
        uint32_t n = kwfex_mm_drain_events_preserve_as(t, cur, batch, 256u, &ovf);
        if (ovf) {
            ++s->poll_overflows;
            kwfex_mm_cursor_sync(t, cur);
            break;
        }
        for (uint32_t i = 0; i < n; ++i) {
            ++s->total_ev;
            if (batch[i].kind == KWFEX_INV_KERNEL_WRITE) {
                if (batch[i].phys_pfn == 0ULL) {
                    ++s->kw_wild5;
                    record_wild5_nr(s, last_nr);
                } else {
                    ++s->kw_targeted;
                }
            } else if (batch[i].kind == KWFEX_INV_KERNEL_WRITE_REBINDABLE) {
                ++s->kw_rebind8;
            } else if (batch[i].kind == KWFEX_INV_FLUSH_ALL) {
                ++s->flush_all;
            } else if (batch[i].kind == KWFEX_INV_FLUSH_RANGE) {
                ++s->flush_range;
            } else if (batch[i].kind == KWFEX_INV_UNBIND_ALL_MAPPINGS) {
                ++s->unbind_all;
            }
        }
        if (n < 256u) break;
    }
}

static void run_sc(struct kwfex_mm_tracker *t,
                   struct kwfex_inv_cursor *cur,
                   struct trace_stats *s,
                   struct fake_map *maps,
                   uint64_t nr, uint64_t a0, uint64_t a1,
                   uint64_t a2, uint64_t a3, uint64_t a4,
                   int64_t ret) {
    uint64_t cg0 = t->coarse_code_gen;
    struct kwfex_syscall_record sc;
    memset(&sc, 0, sizeof(sc));
    sc.nr = nr;
    sc.arg0 = a0;
    sc.arg1 = a1;
    sc.arg2 = a2;
    sc.arg3 = a3;
    sc.arg4 = a4;
    sc.return_rip = 0x401000ULL;
    sc.saved_rsp = 0x70008000ULL;
    kwfex_mm_mark_syscall_x86(t, nr, a0, a1, a2, a3, a4,
                              sc.return_rip, sc.saved_rsp);
    (void)kwfex_mm_on_syscall_return_x86(t, &sc, ret,
                                         sc.return_rip, sc.saved_rsp,
                                         fake_va_to_pfn, maps);
    if (t->coarse_code_gen > cg0) ++s->cg_bumps;
    drain_step(t, cur, s, nr);
}

static struct trace_stats run_python_like_trace(uint32_t mask) {
    struct fake_map maps[4] = {
        { 0x400000ULL, 0x100ULL },      /* exec code page */
        { 0x70008000ULL, 0x200ULL },    /* non-exec stack */
        { 0x70009000ULL, 0x201ULL },    /* non-exec data */
        { 0ULL, 0ULL },
    };
    struct trace_stats s;
    memset(&s, 0, sizeof(s));
    s.mask = mask;
    assert(kwfex_mm_z2_optin_set(mask) == mask);
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x10000ULL);
    int need_dc = 0;
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);

    struct kwfex_inv_cursor cur;
    kwfex_mm_cursor_sync(&g_t, &cur);

    /* Three sequential Python-like process invocations in same VM. */
    for (int proc = 0; proc < 3; ++proc) {
        /* Bounded/filtered startup syscalls. */
        for (int i = 0; i < 40; ++i) {
            run_sc(&g_t, &cur, &s, maps, 5ULL, 3ULL, 0x70009000ULL, 0ULL, 0ULL, 0ULL, 0);
            run_sc(&g_t, &cur, &s, maps, 0ULL, 3ULL, 0x70009000ULL, 64ULL, 0ULL, 0ULL, 32);
        }
        /* Non-exec tty/fd ioctls targeted by bit 0 (KWFEX_Z2_OPTIN_IOCTL_BOUNDED). */
        for (int i = 0; i < 12; ++i) {
            run_sc(&g_t, &cur, &s, maps, 16ULL, 0ULL, 0x540fULL, 0x70008000ULL, 0ULL, 0ULL, 0); /* TIOCGPGRP */
            run_sc(&g_t, &cur, &s, maps, 16ULL, 0ULL, 0x541bULL, 0x70008000ULL, 0ULL, 0ULL, 0); /* FIONREAD */
            run_sc(&g_t, &cur, &s, maps, 16ULL, 0ULL, 0x802c542aULL, 0x70009000ULL, 0ULL, 0ULL, 0); /* TCGETS2 */
            run_sc(&g_t, &cur, &s, maps, 16ULL, 0ULL, 0x5402ULL, 0x70009000ULL, 0ULL, 0ULL, 0); /* TCSETS */
            run_sc(&g_t, &cur, &s, maps, 16ULL, 0ULL, 0x5421ULL, 0x70009000ULL, 0ULL, 0ULL, 0); /* FIONBIO */
        }
        /* Remaining unwhitelisted ioctl (fails closed even at mask=0x7). */
        run_sc(&g_t, &cur, &s, maps, 16ULL, 0ULL, 0x540bULL, 0ULL, 0ULL, 0ULL, 0); /* TCFLSH */
        /* nanosleep(rem!=NULL) - stays fail-closed without KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE. */
        run_sc(&g_t, &cur, &s, maps, 35ULL, 0x70009000ULL, 0x70008000ULL, 0ULL, 0ULL, 0ULL, 0);
        /* sysinfo(99) - intentionally untouched & fails closed (Desktop #27). */
        run_sc(&g_t, &cur, &s, maps, 99ULL, 0x70009000ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0);
        /* Unknown syscall (example 999) - hits default: kwfex_mm_on_syscall_return(t, 1). */
        run_sc(&g_t, &cur, &s, maps, 999ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0);
        /* Non-MT exit_group(231) and exit(60) - targeted by bit 1. */
        run_sc(&g_t, &cur, &s, maps, 60ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0);
        run_sc(&g_t, &cur, &s, maps, 231ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0);
        /* Re-register exec PFN after wildcard kWrite clears PFN tables. */
        (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    }
    s.filtered = g_t.count_syscall_filtered;
    assert(s.poll_overflows == 0ULL);
    return s;
}

static void test_negative_safety_mask_0x7(void) {
    struct fake_map maps[4] = {
        { 0x400000ULL, 0x100ULL },      /* exec code page */
        { 0x70008000ULL, 0x200ULL },    /* non-exec stack */
        { 0x70009000ULL, 0x201ULL },    /* non-exec data */
        { 0ULL, 0ULL },
    };
    assert(kwfex_mm_z2_optin_set(0x7u) == 0x7u);
    int need_dc = 0;

    /* 1. Real code-page write (kwrite range overlapping exec PFN) still emits targeted kWrite. */
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x20000ULL);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    uint64_t seq0 = g_t.code_gen;
    kwfex_mm_on_kernel_write_range(&g_t, 0x100ULL, 0x101ULL);
    assert(g_t.code_gen == seq0 + 1ULL);
    struct kwfex_inv_event ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_KERNEL_WRITE && ev.phys_pfn == 0x100ULL);
    assert(!kwfex_mm_is_exec_pfn(&g_t, 0x100ULL));

    /* 2. Bounded ioctls overlapping exec PFN (0x400000) fail closed to hard 5u + cg bump. */
    const uint64_t out_ioctls[3] = { 0x540fULL, 0x541bULL, 0x802c542aULL };
    for (int i = 0; i < 3; ++i) {
        kwfex_mm_init(&g_t);
        kwfex_mm_on_set_pgd(&g_t, 0x20000ULL);
        (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
        uint64_t cg0 = g_t.coarse_code_gen;
        struct kwfex_syscall_record sc;
        memset(&sc, 0, sizeof(sc));
        sc.nr = 16ULL;
        sc.arg1 = out_ioctls[i];
        sc.arg2 = 0x400000ULL; /* exec page! */
        sc.return_rip = 0x401000ULL;
        sc.saved_rsp = 0x70008000ULL;
        (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, 0, sc.return_rip,
                                             sc.saved_rsp, fake_va_to_pfn, maps);
        assert(g_t.coarse_code_gen > cg0);
        ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
        assert(ev.kind == KWFEX_INV_KERNEL_WRITE && ev.phys_pfn == 0ULL);
    }

    /* 3. Unknown ioctl(0xdeadbeef) fails closed to hard 5u under mask=0x3 (bit 2 OFF),
     *    and emits rebindable 8u (never filtered!) under mask=0x7. */
    assert(kwfex_mm_z2_optin_set(0x3u) == 0x3u);
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x20000ULL);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    uint64_t cg0 = g_t.coarse_code_gen;
    struct kwfex_syscall_record sc;
    memset(&sc, 0, sizeof(sc));
    sc.nr = 16ULL; sc.arg1 = 0xdeadbeefULL; sc.arg2 = 0x70009000ULL;
    sc.return_rip = 0x401000ULL; sc.saved_rsp = 0x70008000ULL;
    (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, 0, sc.return_rip,
                                         sc.saved_rsp, fake_va_to_pfn, maps);
    assert(g_t.coarse_code_gen > cg0);
    ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_KERNEL_WRITE && ev.phys_pfn == 0ULL);
    assert(kwfex_mm_z2_optin_set(0x7u) == 0x7u);
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x20000ULL);
    (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
    uint64_t seq_unk = g_t.code_gen;
    (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, 0, sc.return_rip,
                                         sc.saved_rsp, fake_va_to_pfn, maps);
    assert(g_t.code_gen == seq_unk + 1ULL);
    ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_KERNEL_WRITE_REBINDABLE);

    /* 4. mprotect/munmap (flush_tlb_range) still emits KWFEX_INV_FLUSH_RANGE. */
    kwfex_mm_on_flush_tlb_range(&g_t, 0x400000ULL, 0x401000ULL);
    ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_FLUSH_RANGE);

    /* 5. COW / execve (flush_tlb_all) still emits KWFEX_INV_FLUSH_ALL and bumps cg. */
    cg0 = g_t.coarse_code_gen;
    kwfex_mm_on_flush_tlb_all(&g_t);
    assert(g_t.coarse_code_gen > cg0);
    ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
    assert(ev.kind == KWFEX_INV_FLUSH_ALL);

    /* 6. Overflow flags & sticky unsafe pending write ALL fail closed to hard 5u. */
    for (int mode = 0; mode < 4; ++mode) {
        kwfex_mm_init(&g_t);
        kwfex_mm_on_set_pgd(&g_t, 0x20000ULL);
        (void)kwfex_mm_record_exec(&g_t, 0x400000ULL, 0x100ULL, 0, &need_dc);
        if (mode == 0) g_t.exec_pfn_overflowed = 1u;
        else if (mode == 1) g_t.active_write_overflowed = 1u;
        else if (mode == 2) g_t.mt_pending_write_overflowed = 1u;
        else g_t.pgd_has_unsafe_pending_write = 1u;
        cg0 = g_t.coarse_code_gen;
        memset(&sc, 0, sizeof(sc));
        sc.nr = 231ULL;
        sc.return_rip = 0x401000ULL;
        sc.saved_rsp = 0x70008000ULL;
        (void)kwfex_mm_on_syscall_return_x86(&g_t, &sc, 0, sc.return_rip,
                                             sc.saved_rsp, fake_va_to_pfn, maps);
        assert(g_t.coarse_code_gen > cg0);
        ev = g_t.ring[g_t.code_gen & KWFEX_INV_RING_MASK];
        assert(ev.kind == KWFEX_INV_KERNEL_WRITE && ev.phys_pfn == 0ULL);
    }

    /* 7. Multi-batch drain proof: 1,024 consecutive events drain in 4x256 with 0 overflows. */
    kwfex_mm_init(&g_t);
    kwfex_mm_on_set_pgd(&g_t, 0x20000ULL);
    struct kwfex_inv_cursor cur;
    kwfex_mm_cursor_sync(&g_t, &cur);
    for (uint64_t i = 0; i < 1024ULL; ++i) {
        kwfex_mm_on_flush_tlb_range(&g_t, 0x500000ULL + (i << 12),
                                    0x501000ULL + (i << 12));
    }
    struct trace_stats ms;
    memset(&ms, 0, sizeof(ms));
    drain_step(&g_t, &cur, &ms, 0ULL);
    assert(ms.poll_overflows == 0ULL);
    assert(ms.flush_range == 1024ULL);
    assert(cur.last_seq == g_t.code_gen);

    /* Restore default OFF. */
    assert(kwfex_mm_z2_optin_set(0u) == 0u);
}

int main(void) {
    assert(kwfex_mm_z2_optin_get() == 0u);
    const uint32_t masks[5] = { 0x0u, 0x1u, 0x2u, 0x4u, 0x7u };
    struct trace_stats res[5];
    for (int i = 0; i < 5; ++i) {
        res[i] = run_python_like_trace(masks[i]);
        printf("Z2_W597_MASK mask=0x%x total_ev=%llu kw_wild5=%llu kw_rebind8=%llu cg_bumps=%llu filtered=%llu poll_ovf=%llu\n",
               res[i].mask,
               (unsigned long long)res[i].total_ev,
               (unsigned long long)res[i].kw_wild5,
               (unsigned long long)res[i].kw_rebind8,
               (unsigned long long)res[i].cg_bumps,
               (unsigned long long)res[i].filtered,
               (unsigned long long)res[i].poll_overflows);
    }
    /* Monotonic improvement assertions across opt-in masks. */
    assert(res[1].kw_wild5 < res[0].kw_wild5);                 /* bit 0 removes bounded ioctls */
    assert(res[2].kw_rebind8 > res[0].kw_rebind8);             /* bit 1 converts non-MT exit to 8u */
    assert(res[3].kw_rebind8 > res[2].kw_rebind8);             /* bit 2 converts wildcard fallback to 8u */
    assert(res[4].kw_wild5 == 0ULL);                           /* mask=0x7 converts every intact non-unsafe path */
    assert(res[4].cg_bumps == 0ULL);

    printf("Z2_W597_REMAINING_NRS_MASK0 ioctl=%llu vfork=%llu exit=%llu nanosleep=%llu sysinfo=%llu prctl=%llu other=%llu\n",
           (unsigned long long)res[0].nr5_ioctl,
           (unsigned long long)res[0].nr5_vfork,
           (unsigned long long)res[0].nr5_exit,
           (unsigned long long)res[0].nr5_nanosleep,
           (unsigned long long)res[0].nr5_sysinfo,
           (unsigned long long)res[0].nr5_prctl,
           (unsigned long long)res[0].nr5_other);
    printf("Z2_W597_REMAINING_NRS_MASK7 ioctl=%llu vfork=%llu exit=%llu nanosleep=%llu sysinfo=%llu prctl=%llu other=%llu\n",
           (unsigned long long)res[4].nr5_ioctl,
           (unsigned long long)res[4].nr5_vfork,
           (unsigned long long)res[4].nr5_exit,
           (unsigned long long)res[4].nr5_nanosleep,
           (unsigned long long)res[4].nr5_sysinfo,
           (unsigned long long)res[4].nr5_prctl,
           (unsigned long long)res[4].nr5_other);

    test_negative_safety_mask_0x7();
    printf("Z2_W597_MULTI_BATCH_OPTIN_PASS base_wild5=%llu m1_wild5=%llu m2_wild5=%llu m4_wild5=%llu m7_wild5=%llu m7_rebind8=%llu neg_safety=1 drain_1024_ovf=0\n",
           (unsigned long long)res[0].kw_wild5,
           (unsigned long long)res[1].kw_wild5,
           (unsigned long long)res[2].kw_wild5,
           (unsigned long long)res[3].kw_wild5,
           (unsigned long long)res[4].kw_wild5,
           (unsigned long long)res[4].kw_rebind8);
    return 0;
}
