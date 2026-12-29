// SPDX-License-Identifier: MIT
#include "mm_prod_hooks.h"

static struct kwfex_mm_tracker g_mm_tracker;
static uint32_t g_mm_ready;
static uint32_t g_deferred_signal_flush;
static kwfex_data_cache_flush_fn g_data_cache_flush_hook;
static uint64_t g_order_b_flushes;

static uint64_t current_code_gen(void) {
    return kwfex_mm_epoch(&g_mm_tracker).code_gen;
}

static void flush_if_code_gen_changed(uint64_t before) {
    if (g_data_cache_flush_hook && current_code_gen() != before)
        g_data_cache_flush_hook();
}

static void flush_external_grants(void) {
    if (g_data_cache_flush_hook)
        g_data_cache_flush_hook();
}

static int syscall_may_revoke_or_remap_pages(uint64_t nr) {
    switch (nr) {
    case 9:   // mmap
    case 10:  // mprotect
    case 11:  // munmap
    case 12:  // brk
    case 25:  // mremap
    case 26:  // msync
    case 28:  // madvise
    case 30:  // shmat
    case 56:  // clone
    case 57:  // fork
    case 58:  // vfork
    case 59:  // execve
    case 60:  // exit
    case 67:  // shmdt
    case 216: // remap_file_pages
    case 231: // exit_group
    case 322: // execveat
    case 329: // pkey_mprotect
    case 435: // clone3
        return 1;
    default:
        return 0;
    }
}

static void ensure_ready(void) {
    if (!g_mm_ready) {
        kwfex_mm_init(&g_mm_tracker);
        g_mm_ready = 1;
    }
}

static uint64_t prod_va_to_pfn(void *opaque, uint64_t va, int *out_valid) {
    const struct kw_x86_cpu *cpu = (const struct kw_x86_cpu *)opaque;
    uint64_t pte = kwfex_leaf(cpu, va);
    if ((pte & KwValid) == 0) {
        *out_valid = 0;
        return 0;
    }
    *out_valid = 1;
    return (pte >> 10) & ((1ULL << 44) - 1);
}

void kwfex_mm_prod_init(void) {
    kwfex_mm_init(&g_mm_tracker);
    g_mm_ready = 1;
    g_deferred_signal_flush = 0;
    g_order_b_flushes = 0;
}

void kwfex_mm_prod_host_reset(void) {
    ensure_ready();
    uint64_t before = current_code_gen();
    kwfex_mm_host_reset(&g_mm_tracker);
    flush_if_code_gen_changed(before);
    g_deferred_signal_flush = 0;
}

void kwfex_mm_prod_set_pgd(uint64_t pgd) {
    ensure_ready();
    uint64_t before = current_code_gen();
    kwfex_mm_on_set_pgd(&g_mm_tracker, pgd);
    flush_if_code_gen_changed(before);
}

void kwfex_mm_prod_flush_tlb_all(void) {
    ensure_ready();
    uint64_t before = current_code_gen();
    kwfex_mm_on_flush_tlb_all(&g_mm_tracker);
    flush_if_code_gen_changed(before);
}

void kwfex_mm_prod_flush_tlb_range(uint64_t start, uint64_t end) {
    ensure_ready();
    uint64_t before = current_code_gen();
    kwfex_mm_on_flush_tlb_range(&g_mm_tracker, start, end);
    flush_if_code_gen_changed(before);
}

void kwfex_mm_prod_set_data_cache_flush_hook(kwfex_data_cache_flush_fn fn) {
    g_data_cache_flush_hook = fn;
}

void kwfex_mm_prod_begin_run(struct kw_x86_cpu *cpu,
                             const struct kw_x86_regs *regs) {
    ensure_ready();
    uint64_t before = current_code_gen();
    kwfex_mm_begin_run_x86(&g_mm_tracker, cpu->pgd, &cpu->flush_all,
                           (int64_t)regs->gpr[0],
                           regs->rip, regs->gpr[4],
                           prod_va_to_pfn, cpu);
    flush_if_code_gen_changed(before);
    if (g_deferred_signal_flush) {
        flush_external_grants();
        g_deferred_signal_flush = 0;
    }
}

void kwfex_mm_prod_on_syscall_exit(const struct kw_x86_regs *regs,
                                   uint64_t return_rip) {
    ensure_ready();
    // System V x86-64 ABI: rax=0, rdi=7, rsi=6, rdx=2, r10=10, r8=8, rsp=4.
    // This hook runs immediately before Linux handles the syscall. Flush
    // frame grants before syscalls that can reclaim, remap, COW, or replace
    // the address space; waiting for a returning syscall misses exit_group
    // and successful execve entirely.
    if (syscall_may_revoke_or_remap_pages(regs->gpr[0]))
        flush_external_grants();
    kwfex_mm_mark_syscall_x86(&g_mm_tracker,
                              regs->gpr[0], regs->gpr[7], regs->gpr[6],
                              regs->gpr[2], regs->gpr[10], regs->gpr[8],
                              return_rip, regs->gpr[4]);
}

void kwfex_mm_prod_note_signal(void) {
    ensure_ready();
    uint64_t before = current_code_gen();
    // Linux writes the user signal frame after the synchronous event exits
    // this backend. Treat that destination as a conservative kernel write.
    kwfex_mm_on_syscall_return(&g_mm_tracker, 1);
    flush_if_code_gen_changed(before);
    // Linux constructs the signal frame after this call. Flush again at the
    // next entry, after the frame write and before any guest access resumes.
    g_deferred_signal_flush = 1;
}

struct WafexPage kwfex_mm_prod_resolve(void *opaque, uint64_t va,
                                       enum WafexAccess access,
                                       uint64_t rip, unsigned completed) {
    (void)rip;
    (void)completed;
    ensure_ready();
    const struct kw_x86_cpu *cpu = (const struct kw_x86_cpu *)opaque;
    // Keep external_mm.h as the coordinator-owned shared contract. Derive
    // the same PFN metadata here from its existing Sv48 leaf/grant helpers.
    uint64_t pte = kwfex_leaf(cpu, va);
    struct WafexPage page = kwfex_grant(cpu, pte, access);
    uint64_t phys_pfn = (pte & KwValid) ? ((pte >> 10) & ((1ULL << 44) - 1)) : 0;
    if (!page.base)
        return page;

    if (access == WafexExecute) {
        int need_flush = 0;
        int eff_w = kwfex_mm_record_exec(&g_mm_tracker, va, phys_pfn,
                                         (int)page.writable, &need_flush);
        if (need_flush) {
            ++g_order_b_flushes;
            if (g_data_cache_flush_hook)
                g_data_cache_flush_hook();
            kwfex_mm_on_data_cache_flush(&g_mm_tracker);
        }
        if (eff_w)
            page.writable = 1;
    } else if (access == WafexWrite || access == WafexReadWrite) {
        if (kwfex_mm_record_write(&g_mm_tracker, va, phys_pfn) &&
            g_data_cache_flush_hook) {
            g_data_cache_flush_hook();
            (void)kwfex_mm_consume_data_cache_flush(&g_mm_tracker);
        }
    }
    return page;
}

struct kwfex_mm_tracker *kwfex_mm_prod_tracker(void) {
    ensure_ready();
    return &g_mm_tracker;
}

void kwfex_mm_prod_cursor_sync(struct kwfex_inv_cursor *cursor) {
    if (!cursor)
        return;
    ensure_ready();
    kwfex_mm_cursor_sync(&g_mm_tracker, cursor);
}

uint32_t kwfex_mm_prod_poll_invalidation(
    struct kwfex_inv_cursor *cursor, struct kwfex_inv_event *out,
    uint32_t max_events, int *out_overflowed) {
    if (!cursor || (max_events && !out)) {
        if (out_overflowed)
            *out_overflowed = 1;
        return 0;
    }
    ensure_ready();
    return kwfex_mm_drain_events(&g_mm_tracker, cursor, out, max_events,
                                 out_overflowed);
}

uint64_t kwfex_mm_prod_order_b_flushes(void) {
    return g_order_b_flushes;
}
