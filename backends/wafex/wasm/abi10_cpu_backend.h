// SPDX-License-Identifier: MIT
#pragma once

// Track B uses the pinned upstream Linux/unkernel ABI directly.  Keep the
// custom kw_x86_emu.h Track L interface out of this header and translation
// unit.
#include <kw_emu.h>
#include <stddef.h>

#if KW_ABI_VERSION != 10
#error "abi10_cpu_backend requires kw_emu.h ABI 10"
#endif

#if defined(__cplusplus)
static_assert(KW_ABI_VERSION == 10, "ABI 10 x86 entry points required");
static_assert(sizeof(struct kw_x64_regs) == 992, "ABI 10 x86 frame size changed");
static_assert(offsetof(struct kw_x64_regs, fs_base) == 152, "ABI 10 fs_base offset changed");
static_assert(offsetof(struct kw_x64_regs, gs_base) == 160, "ABI 10 gs_base offset changed");
static_assert(offsetof(struct kw_x64_regs, mxcsr) == 284, "ABI 10 mxcsr offset changed");
static_assert(offsetof(struct kw_x64_regs, st) == 320, "ABI 10 x87 offset changed");
static_assert(offsetof(struct kw_x64_regs, ymm) == 448, "ABI 10 YMM offset changed");
#else
_Static_assert(KW_ABI_VERSION == 10, "ABI 10 x86 entry points required");
_Static_assert(sizeof(struct kw_x64_regs) == 992, "ABI 10 x86 frame size changed");
_Static_assert(offsetof(struct kw_x64_regs, fs_base) == 152, "ABI 10 fs_base offset changed");
_Static_assert(offsetof(struct kw_x64_regs, gs_base) == 160, "ABI 10 gs_base offset changed");
_Static_assert(offsetof(struct kw_x64_regs, mxcsr) == 284, "ABI 10 mxcsr offset changed");
_Static_assert(offsetof(struct kw_x64_regs, st) == 320, "ABI 10 x87 offset changed");
_Static_assert(offsetof(struct kw_x64_regs, ymm) == 448, "ABI 10 YMM offset changed");
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Wafex owns the external translation cache.  C1 registers its physical-PFN
// invalidator here once it has an ExternalCodeCache instance.  Returning zero
// is permitted only when the requested PFN range is not cached.
typedef uint32_t (*kwfex_abi10_cache_invalidate_phys_fn)(
    void *user_data, uint64_t phys_pfn_start, uint64_t phys_pfn_end);
void kwfex_abi10_backend_set_cache_invalidator(
    kwfex_abi10_cache_invalidate_phys_fn fn, void *user_data);
void kwfex_abi10_backend_bind_wafex_cache(void *wafex_cache);
void kwfex_abi10_backend_host_reset(struct kw_cpu *cpu);

// Read-only diagnostics used by the real-kernel verification runner:
// calls, blocks, retired instructions, faults, syscalls, unsupported exits,
// active slots, installed modules, released modules.
uintptr_t kwfex_abi10_backend_stats(void);

// Compact serial-phase snapshot: hits, misses, physical invalidation calls,
// physical direct evictions, other invalidation evictions, total invalidations,
// active slots, installed slots, released slots.
uintptr_t kwfex_abi10_phase_stats(void);

#ifdef __cplusplus
}
#endif
