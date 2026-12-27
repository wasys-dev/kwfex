// SPDX-License-Identifier: MIT
#pragma once

// Minimal zero-dependency C/C++17 integration bridge between kwfex H3
// (mm_invalidation.{h,c}), C1 (ExternalCodeCache), and C2 (cpu_backend.c).
//
// Handshake (single-vCPU, conservative soundness first):
//   1. Kernel MM hooks (C2):
//        - kw_x86_set_pgd(cpu, pgd)             -> kwfex_mm_on_set_pgd(&t, pgd)
//        - kw_x86_flush_tlb_all(cpu)            -> kwfex_mm_on_flush_tlb_all(&t)
//        - kw_x86_flush_tlb_range(cpu, s, e)    -> kwfex_mm_on_flush_tlb_range(&t, s, e)
//        - kw_x86_host_reset(cpu)               -> kwfex_mm_host_reset(&t)
//   2. Slice entry / exit (C2):
//        - Entry to kw_x86_run:
//            kwfex_mm_begin_run_x86(&t, cpu->pgd, &cpu->flush_all,
//                                   (int64_t)regs->gpr[0],
//                                   regs->rip, regs->gpr[4],
//                                   va_to_pfn, cpu);
//        - Exit on WafexSyscall (System V x86-64 ABI):
//            kwfex_mm_mark_syscall_x86(&t, rax, rdi, rsi, rdx, r10, r8,
//                                      run.pc, regs->gpr[4]);
//        - On return to Linux / ExternalGuestMemory cache reset:
//            kwfex_mm_on_data_cache_flush(&t);
//   3. Translation grant hooks (C2 / ExternalMM resolver):
//        - WafexExecute:
//            eff_w = kwfex_mm_record_exec(&t, va, pfn, pte_writable, &need_flush);
//            if (need_flush) flush_external_data_cache() && kwfex_mm_on_data_cache_flush(&t);
//            if (eff_w) force page.writable = 1 (single-step, do not persist in C1).
//        - WafexWrite / WafexReadWrite:
//            kwfex_mm_record_write(&t, va, pfn);
//   4. Cache validation & drain (C1 ExternalCodeCache):
//        - Record (epoch.as_id, epoch.code_gen, phys_pfn) per cached block.
//        - Before reusing any cached block, call kwfex_mm_drain_events(&t, &cur, ...).
//        - If overflowed != 0 OR cur.last_as_id != epoch.as_id: drop ALL cached entries.
//        - Otherwise invalidate entries matching each drained event's (kind, va, pfn).

#include "mm_invalidation.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_MM_C1_CONTRACT_VERSION 1u

struct kwfex_mm_c1_block_dep {
    uint64_t as_id;
    uint64_t code_gen;
    uint64_t va_start;
    uint64_t va_end;
    uint64_t phys_pfn;
};

static inline int kwfex_mm_c1_dep_matches_event(const struct kwfex_mm_c1_block_dep *dep,
                                                const struct kwfex_inv_event *ev) {
    if (dep->as_id != ev->as_id)
        return 1;
    switch (ev->kind) {
    case KWFEX_INV_AS_SWITCH:
    case KWFEX_INV_FLUSH_ALL:
    case KWFEX_INV_KERNEL_WRITE:
    case KWFEX_INV_OVERFLOW:
        return 1;
    case KWFEX_INV_FLUSH_RANGE:
        return dep->va_start < ev->va_end && dep->va_end > ev->va_start;
    case KWFEX_INV_WRITABLE_ALIAS:
        if (ev->phys_pfn != 0 && dep->phys_pfn == ev->phys_pfn)
            return 1;
        return dep->va_start < ev->va_end && dep->va_end > ev->va_start;
    default:
        return 1;
    }
}

#ifdef __cplusplus
}
#endif
