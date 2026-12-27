// SPDX-License-Identifier: MIT
#pragma once

// Minimal production glue wrapping mm_invalidation.{h,c} for direct wiring
// into backends/wafex/wasm/cpu_backend.c (official kw_x86_* entry) without
// duplicating any invalidation logic.
//
// Drop-in glue (~8 lines in cpu_backend.c):
//   kw_x86_cpu_init:       kwfex_mm_prod_init();
//   kw_x86_set_pgd:        kwfex_mm_prod_set_pgd(pgd);
//   kw_x86_flush_tlb_all:  kwfex_mm_prod_flush_tlb_all();
//   kw_x86_flush_tlb_range:kwfex_mm_prod_flush_tlb_range(start, end);
//   kw_x86_host_reset:     kwfex_mm_prod_host_reset();
//   kw_x86_run (entry):    kwfex_mm_prod_begin_run(cpu, regs);
//   run.resolve =          kwfex_mm_prod_resolve;
//   WafexSyscall (exit):   kwfex_mm_prod_on_syscall_exit(regs, run.pc);

#include "external_mm.h"
#include "mm_invalidation.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*kwfex_data_cache_flush_fn)(void);

void kwfex_mm_prod_init(void);
void kwfex_mm_prod_host_reset(void);
void kwfex_mm_prod_set_pgd(uint64_t pgd);
void kwfex_mm_prod_flush_tlb_all(void);
void kwfex_mm_prod_flush_tlb_range(uint64_t start, uint64_t end);
void kwfex_mm_prod_set_data_cache_flush_hook(kwfex_data_cache_flush_fn fn);

void kwfex_mm_prod_begin_run(struct kw_x86_cpu *cpu,
                             const struct kw_x86_regs *regs);
void kwfex_mm_prod_on_syscall_exit(const struct kw_x86_regs *regs,
                                   uint64_t return_rip);
// Called before Linux builds a synchronous-fault signal frame. The
// conservative kernel-write epoch closes writes made while delivering it.
void kwfex_mm_prod_note_signal(void);

// Drop-in replacement for run.resolve in cpu_backend.c.
// Tracks Order-A & Order-B PFN aliases, invokes data_cache_flush_hook when
// need_data_cache_flush == 1, and forces page.writable = 1 on any alias/RWX
// grant so the block is single-stepped and never persisted in C1/Z1.
struct WafexPage kwfex_mm_prod_resolve(void *opaque, uint64_t va,
                                       enum WafexAccess access,
                                       uint64_t rip, unsigned completed);

// Read/drain access for C1 ExternalCodeCache.
struct kwfex_mm_tracker *kwfex_mm_prod_tracker(void);

// Minimal event-stream interface for a Wafex-owned invalidation consumer.
// The caller owns its cursor and all cache decisions; these wrappers only
// initialize the cursor and forward the bounded H3 ring drain.
void kwfex_mm_prod_cursor_sync(struct kwfex_inv_cursor *cursor);
uint32_t kwfex_mm_prod_poll_invalidation(
    struct kwfex_inv_cursor *cursor, struct kwfex_inv_event *out,
    uint32_t max_events, int *out_overflowed);

// Diagnostics: returns last need_data_cache_flush count triggered by Order-B.
uint64_t kwfex_mm_prod_order_b_flushes(void);

#ifdef __cplusplus
}
#endif
