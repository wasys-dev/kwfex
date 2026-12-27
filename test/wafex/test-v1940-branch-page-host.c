// SPDX-License-Identifier: MIT
// Host Wasm32 integration harness for C2 W92: links the REAL production
// abi10_cpu_backend.c (kwfex-w1/c2-v1940) + mm_invalidation.c + C3-w129/130/131
// SnapshotDispatch/CodeCache/Adapter against real 4-level Sv48 guest page tables.
#include "abi10_cpu_backend.h"
#include "abi10_mm_glue.h"
#include "mm_invalidation.h"
#include "slot_manager.h"

#include <ExternalCodeCacheAdapter.h>
#include <ExternalCodeCacheFreestanding.h>
#include <SnapshotDispatch.h>
#include <SnapshotFrame.h>
#include <stddef.h>
#include <stdint.h>

// Include the real production abi10_cpu_backend.c directly so the host test
// can also assert ResolveTailTarget() and source_hash_valid on 2-page entries
// without adding any test-only symbols to production abi10_cpu_backend.c.
#include "abi10_cpu_backend.c"

#define PTE_V (1ULL << 0)
#define PTE_R (1ULL << 1)
#define PTE_W (1ULL << 2)
#define PTE_X (1ULL << 3)
#define PTE_U (1ULL << 4)
#define PTE_A (1ULL << 6)
#define PTE_D (1ULL << 7)

// Guest RAM backed inside wasm32 linear memory (16 x 4 KiB pages):
//   0x0000..0x0fff : L4 (PGD)
//   0x1000..0x1fff : L3
//   0x2000..0x2fff : L2
//   0x3000..0x3fff : L1
//   0x4000..0x4fff : code page 1 (VA 0x63f000, PA 0x4000, PFN 4)
//   0x5000..0x5fff : code page 2 (VA 0x641000, PA 0x5000, PFN 5)
//   0x6000..0x6fff : unrelated page (VA 0x650000, PA 0x6000, PFN 6)
static _Alignas(4096) uint8_t guest_ram[16 * 4096];
static struct kw_cpu g_cpu;
static struct kw_x64_regs g_regs;
static struct kwfex_mm_tracker g_tracker;
static kwfex_abi10_cache_invalidate_phys_fn g_phys_inv_hook;
static void *g_phys_inv_ctx;
static kwfex_abi10_memory_flush_fn g_mem_flush_hook;
static void *g_mem_flush_ctx;

static uint64_t g_slot_next = 1;
static uint64_t g_slot_handles[64];
static uint32_t g_slot_used[64];
static struct kwfex_slot_stats g_slot_stats;
static uint32_t g_last_flushed_tlb;
static uint32_t g_last_flushed_mem;
static uint32_t g_phys_inv_calls;
static uint64_t g_phys_inv_first;
static uint64_t g_phys_inv_end;
static uint32_t g_exec_count;
static uint64_t g_last_block_pc;

// Exact WafexSnapshotBlock signature: uint64_t (*)(uint64_t frame_addr).
__attribute__((export_name("kwfex_mock_block_entry")))
uint64_t kwfex_mock_block_entry(uint64_t frame_addr) {
    uint8_t *f = (uint8_t *)(uintptr_t)frame_addr;
    uint64_t rip = *(uint64_t *)(f + SnapshotRip);
    g_last_block_pc = rip;
    ++g_exec_count;
    // Consume full SnapshotBudget cleanly with no fault so WafexDispatch stops at KW_EV_BUDGET (0).
    *(uint64_t *)(f + SnapshotRip) = rip + 1ULL;
    *(uint64_t *)(f + SnapshotBudget) = 0ULL;
    *(uint32_t *)(f + SnapshotCompleted) = 0u;
    f[SnapshotFaultFlag] = 0u;
    return 0ULL;
}

static uint64_t make_pte(uint64_t pa, uint64_t flags) {
    return ((pa >> 12) << 10) | flags;
}

static void map_4k(uint64_t va, uint64_t pa, uint64_t flags) {
    uint64_t *l4 = (uint64_t *)(guest_ram + 0x0000);
    uint64_t *l3 = (uint64_t *)(guest_ram + 0x1000);
    uint64_t *l2 = (uint64_t *)(guest_ram + 0x2000);
    uint64_t *l1 = (uint64_t *)(guest_ram + 0x3000);
    l4[(va >> 39) & 0x1ff] = make_pte(0x1000, PTE_V);
    l3[(va >> 30) & 0x1ff] = make_pte(0x2000, PTE_V);
    l2[(va >> 21) & 0x1ff] = make_pte(0x3000, PTE_V);
    l1[(va >> 12) & 0x1ff] = make_pte(pa, flags);
}

static void unmap_4k(uint64_t va) {
    uint64_t *l1 = (uint64_t *)(guest_ram + 0x3000);
    l1[(va >> 12) & 0x1ff] = 0;
}

// --- Glue stubs matching exact abi10_mm_glue.h / slot_manager.h prototypes ---
uint32_t kwfex_abi10_init(void) { kwfex_mm_init(&g_tracker); return 1u; }
int kwfex_abi10_register_cpu(void *cpu, uint64_t phys_base) {
    (void)cpu; (void)phys_base; return 0;
}
struct kwfex_mm_tracker *kwfex_abi10_tracker(void *cpu) {
    (void)cpu; return &g_tracker;
}
void kwfex_abi10_set_frame(void *cpu, void *frame) { (void)cpu; (void)frame; }
int kwfex_abi10_set_phys_base(void *cpu, uint64_t phys_base) {
    (void)cpu; (void)phys_base; return 0;
}
void kwfex_abi10_set_memory_flush_hook(kwfex_abi10_memory_flush_fn fn, void *user_data) {
    g_mem_flush_hook = fn; g_mem_flush_ctx = user_data;
}
void kwfex_abi10_set_phys_invalidate_hook(
    kwfex_abi10_cache_invalidate_phys_fn fn, void *user_data) {
    g_phys_inv_hook = fn; g_phys_inv_ctx = user_data;
}
void kwfex_abi10_set_slot_ops(const struct kwfex_abi10_slot_ops *ops) { (void)ops; }
void kwfex_abi10_set_untagged_flush(int active) { (void)active; }
void kwfex_abi10_sync(void *cpu) { (void)cpu; }
void kwfex_abi10_code_written(void *cpu, uint64_t host, uint64_t len) {
    (void)cpu;
    uint64_t pa = host - (uint64_t)(uintptr_t)guest_ram;
    uint64_t pfn0 = pa >> 12;
    uint64_t pfn1 = (pa + len + 4095ULL) >> 12;
    kwfex_mm_on_kernel_write_range(&g_tracker, pfn0, pfn1);
    if (g_phys_inv_hook) {
        ++g_phys_inv_calls;
        g_phys_inv_first = pfn0;
        g_phys_inv_end = pfn1;
        (void)g_phys_inv_hook(g_phys_inv_ctx, pfn0, pfn1);
    }
}
void kw_flush_tlb_all(struct kw_cpu *cpu) { (void)cpu; ++g_last_flushed_tlb; }
void WafexBindExternalMemory(struct WafexRun *run, void *frame) { (void)run; (void)frame; }
void WafexFlushExternalMemoryCache(void *frame) { (void)frame; ++g_last_flushed_mem; }
void WafexFlushExternalMemoryTlb(void) { ++g_last_flushed_tlb; }

enum kwfex_slot_status kwfex_slot_install(const void *bytes, uint64_t length,
                                          uint64_t *out_handle, uintptr_t *out_fn) {
    (void)bytes; (void)length;
    for (uint32_t i = 1; i < 64; ++i) {
        if (!g_slot_used[i]) {
            g_slot_used[i] = 1;
            g_slot_handles[i] = g_slot_next++;
            *out_handle = g_slot_handles[i];
            *out_fn = (uintptr_t)&kwfex_mock_block_entry;
            ++g_slot_stats.active;
            ++g_slot_stats.installed;
            return SLOT_OK;
        }
    }
    return SLOT_FULL;
}
enum kwfex_slot_status kwfex_slot_resolve(uint64_t handle, WafexSnapshotBlock *out_fn) {
    for (uint32_t i = 1; i < 64; ++i) {
        if (g_slot_used[i] && g_slot_handles[i] == handle) {
            if (out_fn) *out_fn = &kwfex_mock_block_entry;
            return SLOT_OK;
        }
    }
    if (out_fn) *out_fn = 0;
    return SLOT_INVALID;
}
enum kwfex_slot_status kwfex_slot_release(uint64_t handle) {
    for (uint32_t i = 1; i < 64; ++i) {
        if (g_slot_used[i] && g_slot_handles[i] == handle) {
            g_slot_used[i] = 0; g_slot_handles[i] = 0;
            --g_slot_stats.active;
            ++g_slot_stats.released;
            return SLOT_OK;
        }
    }
    return SLOT_INVALID;
}
enum kwfex_slot_status kwfex_slot_release_batch(const uint64_t *handles,
                                                uint32_t count,
                                                uint32_t *out_released) {
    uint32_t rel = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (kwfex_slot_release(handles[i]) == SLOT_OK) ++rel;
    }
    if (out_released) *out_released = rel;
    return SLOT_OK;
}
enum kwfex_slot_status kwfex_slot_release_all(void) {
    for (uint32_t i = 1; i < 64; ++i) {
        if (g_slot_used[i]) {
            g_slot_used[i] = 0; g_slot_handles[i] = 0;
            --g_slot_stats.active;
            ++g_slot_stats.released;
        }
    }
    return SLOT_OK;
}
const struct kwfex_slot_stats *kwfex_slot_stats(void) { return &g_slot_stats; }

// --- Exported test entrypoints ---
__attribute__((export_name("test_init")))
int test_init(void) {
    for (uint32_t i = 0; i < sizeof(guest_ram); ++i) guest_ram[i] = 0;
    guest_ram[0x4d10] = 0xeb;
    guest_ram[0x4d11] = 0x05;
    guest_ram[0x54b0] = 0x48;
    guest_ram[0x54b1] = 0x31;
    guest_ram[0x54b2] = 0xc0;
    guest_ram[0x54b3] = 0xc3;
    guest_ram[0x6000] = 0x90;
    guest_ram[0x6001] = 0xc3;

    g_cpu = (struct kw_cpu){0};
    g_cpu.phys_base = (uint64_t)(uintptr_t)guest_ram;
    g_cpu.pgd = 0ULL;
    g_cpu.budget = 1;
    map_4k(0x63f000ULL, 0x4000ULL, PTE_V | PTE_R | PTE_X | PTE_U | PTE_A);
    map_4k(0x650000ULL, 0x6000ULL, PTE_V | PTE_R | PTE_X | PTE_U | PTE_A);
    unmap_4k(0x641000ULL);
    kwfex_abi10_init();
    return 1;
}

__attribute__((export_name("test_set_page2")))
void test_set_page2(uint32_t mode) {
    if (mode == 0) unmap_4k(0x641000ULL);
    else if (mode == 1) map_4k(0x641000ULL, 0x5000ULL, PTE_V | PTE_R | PTE_U | PTE_A);
    else if (mode == 2) map_4k(0x641000ULL, 0x5000ULL, PTE_V | PTE_R | PTE_W | PTE_X | PTE_U | PTE_A | PTE_D);
    else if (mode == 3) map_4k(0x641000ULL, 0x5000ULL, PTE_V | PTE_R | PTE_X | PTE_U | PTE_A);
    kwfex_mm_on_flush_tlb_range(&g_tracker, 0x641000ULL, 0x642000ULL);
}

__attribute__((export_name("test_map_alias_page2_rw")))
void test_map_alias_page2_rw(void) {
    map_4k(0x660000ULL, 0x5000ULL, PTE_V | PTE_R | PTE_W | PTE_U | PTE_A | PTE_D);
}

__attribute__((export_name("test_run_at")))
int test_run_at(uint64_t rip) {
    g_cpu.budget = 64;
    g_cpu.ev = (struct kw_event){0};
    g_regs = (struct kw_x64_regs){0};
    g_regs.rip = rip;
    g_regs.gpr[4] = 0x700000ULL;
    g_regs.rflags = 0x202ULL;
    kw_x64_run(&g_cpu, &g_regs);
    return (int)g_cpu.ev.kind;
}

__attribute__((export_name("test_inval_page1_flush_range")))
void test_inval_page1_flush_range(void) {
    kwfex_mm_on_flush_tlb_range(&g_tracker, 0x63f000ULL, 0x640000ULL);
}

__attribute__((export_name("test_inval_page2_flush_range")))
void test_inval_page2_flush_range(void) {
    kwfex_mm_on_flush_tlb_range(&g_tracker, 0x641000ULL, 0x642000ULL);
}

__attribute__((export_name("test_inval_page2_kernel_write")))
void test_inval_page2_kernel_write(void) {
    kwfex_abi10_code_written(&g_cpu, (uint64_t)(uintptr_t)&guest_ram[0x5000], 16ULL);
}

__attribute__((export_name("test_record_alias_write_page2")))
int test_record_alias_write_page2(void) {
    return kwfex_mm_record_write(&g_tracker, 0x660000ULL, 5ULL);
}

__attribute__((export_name("test_get_fault_kind")))
uint32_t test_get_fault_kind(void) { return g_cpu.ev.kind; }

__attribute__((export_name("test_get_phys_inv_calls")))
uint32_t test_get_phys_inv_calls(void) { return g_phys_inv_calls; }

__attribute__((export_name("test_get_phys_inv_first")))
uint64_t test_get_phys_inv_first(void) { return g_phys_inv_first; }

__attribute__((export_name("test_get_exec_count")))
uint32_t test_get_exec_count(void) { return g_exec_count; }

__attribute__((export_name("test_entry_source_hash_valid")))
uint32_t test_entry_source_hash_valid(uint64_t pc) {
    for (uint32_t i = 0; i < WAFEX_EXT_CACHE_CAP; ++i) {
        const struct WafexExtCacheEntry *en = &wafex_cache.entries[i];
        if (en->valid == 1u && en->guest_pc == pc) {
            return (uint32_t)(en->source_hash_valid != 0u);
        }
    }
    return 0u;
}

static uint32_t g_tail_slots[4];

__attribute__((export_name("test_resolve_tail_2page")))
uint32_t test_resolve_tail_2page(uint64_t from_pc, uint64_t to_pc, uint32_t slot_idx) {
    // Prepare active_call so resolve_tail's describe_block reads Sv48 PTEs.
    struct abi10_cpu_state *st = state_for(&g_cpu, 1);
    struct abi10_call call = { .cpu = &g_cpu, .state = st, .tracker = st->tracker };
    struct abi10_call *prev = active_call;
    active_call = &call;
    uint64_t from_handle = 0, from_slot = 0;
    for (uint32_t i = 0; i < WAFEX_EXT_CACHE_CAP; ++i) {
        const struct WafexExtCacheEntry *en = &wafex_cache.entries[i];
        if (en->valid == 1u && en->guest_pc == from_pc) {
            from_handle = en->handle;
            from_slot = en->table_slot;
            break;
        }
    }
    uint32_t *tail_slot = &g_tail_slots[slot_idx & 3u];
    uint32_t resolved = 0u;
    if (from_handle && from_slot) {
        resolved = WafexExternalCodeCacheAdapterResolveTailTarget(
            &wafex_adapter, from_handle, from_slot, slot_idx & 3u, to_pc, tail_slot);
    }
    active_call = prev;
    return resolved ? resolved : (from_handle ? (from_slot ? 0x80000000u : 0x40000000u) : 0x20000000u);
}

__attribute__((export_name("test_get_tail_slot")))
uint32_t test_get_tail_slot(uint32_t slot_idx) { return g_tail_slots[slot_idx & 3u]; }

__attribute__((export_name("test_get_entry_page_count")))
uint32_t test_get_entry_page_count(uint64_t pc) {
    for (uint32_t i = 0; i < WAFEX_EXT_CACHE_CAP; ++i) {
        const struct WafexExtCacheEntry *en = &wafex_cache.entries[i];
        if (en->valid == 1u && en->guest_pc == pc) {
            return en->page_count;
        }
    }
    return 0u;
}
