// SPDX-License-Identifier: MIT
// H3 W431 regression test for kwfex backend soundness fixes:
//   1) mm_prod_hooks.c Order-A writable alias: kwfex_mm_prod_resolve(WafexWrite)
//      on an alias VA of an already-executed PFN flushes external grants
//      immediately when a hook is registered, and preserves
//      data_cache_flush_pending when no hook is registered.
//   2) kwfex_glue.c kwfex_glue_install_module: clears ALL non-null out params
//      (*out_handle, *out_fn, *out_table_slot) on SLOT_INVALID, SLOT_HOST_FAIL,
//      and SLOT_FULL so callers never observe a stale callable pointer.
//   3) slot_manager.c: lifecycle, stale/double-release, batch release, failed
//      install rollback, and non-zero generation invariant.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "external_mm.h"
#include "kwfex_glue.h"
#include "mm_prod_hooks.h"

// Mock host imports for slot_manager.c (host unit-test build).
static int g_compile_rc = 0;
static uint32_t g_free_calls = 0;
static uint32_t g_flush_calls = 0;

int kw_host_jit_compile(void *bytes, uint64_t len, unsigned slot, unsigned flags) {
  (void)bytes; (void)len; (void)slot; (void)flags;
  return g_compile_rc;
}
void kw_host_jit_free(unsigned slot) {
  (void)slot;
  ++g_free_calls;
}
static void test_flush_hook(void) {
  ++g_flush_calls;
}

// Build a minimal 4-level Sv48 table in RAM mapping:
//   va_exec  (0x400000) -> pfn_shared (exec, read, user, accessed)
//   va_write (0x800000) -> pfn_shared (read, write, dirty, user, accessed)
static uint8_t g_ram[16 * 4096];

static uint64_t make_pte(uint64_t pa, uint64_t flags) {
  return ((pa >> 12) << 10) | flags;
}
static void map_4k(struct kw_x86_cpu *cpu, uint64_t va, uint64_t pa, uint64_t flags) {
  uint64_t table = cpu->pgd;
  static uint64_t next_page = 4096;
  for (int level = 3; level >= 0; --level) {
    uint64_t idx = (va >> (12 + level * 9)) & 511u;
    uint64_t *slot = (uint64_t *)(cpu->phys_base + table + idx * 8u);
    if (level == 0) {
      *slot = make_pte(pa, flags | KwValid | KwUser | KwAccessed);
    } else if ((*slot & KwValid) == 0) {
      uint64_t sub = next_page;
      next_page += 4096u;
      assert(next_page <= sizeof(g_ram));
      *slot = make_pte(sub, KwValid);
      table = sub;
    } else {
      table = kwfex_pa(*slot);
    }
  }
}

int main(void) {
  // 1) Order-A writable alias flush in mm_prod_hooks.c
  {
    struct kw_x86_cpu cpu;
    memset(&cpu, 0, sizeof(cpu));
    memset(g_ram, 0, sizeof(g_ram));
    cpu.phys_base = (uint64_t)(uintptr_t)g_ram;
    cpu.pgd = 0;
    const uint64_t pfn_pa = 12 * 4096ULL;
    const uint64_t va_exec = 0x400000ULL;
    const uint64_t va_write = 0x800000ULL;
    map_4k(&cpu, va_exec, pfn_pa, KwRead | KwExec);
    map_4k(&cpu, va_write, pfn_pa, KwRead | KwWrite | KwDirty);

    // First: hook registered -> Order-A write flushes immediately!
    g_flush_calls = 0;
    kwfex_mm_prod_init();
    kwfex_mm_prod_set_pgd(cpu.pgd);
    kwfex_mm_prod_set_data_cache_flush_hook(test_flush_hook);
    struct WafexPage px = kwfex_mm_prod_resolve(&cpu, va_exec, WafexExecute, va_exec, 0);
    assert(px.base != NULL);
    assert(g_flush_calls == 0);
    struct WafexPage pw = kwfex_mm_prod_resolve(&cpu, va_write, WafexWrite, va_write, 0);
    assert(pw.base != NULL);
    assert(g_flush_calls == 1);
    assert(kwfex_mm_prod_tracker()->data_cache_flush_pending == 0);

    // Second: no hook registered -> data_cache_flush_pending MUST remain set (not silently cleared)!
    kwfex_mm_prod_init();
    kwfex_mm_prod_set_pgd(cpu.pgd);
    kwfex_mm_prod_set_data_cache_flush_hook(NULL);
    px = kwfex_mm_prod_resolve(&cpu, va_exec, WafexExecute, va_exec, 0);
    assert(px.base != NULL);
    pw = kwfex_mm_prod_resolve(&cpu, va_write, WafexWrite, va_write, 0);
    assert(pw.base != NULL);
    assert(kwfex_mm_prod_tracker()->data_cache_flush_pending == 1);
  }

  // 2) kwfex_glue_install_module clears ALL out params on every failure mode.
  {
    const uint8_t wasm[8] = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    WafexSnapshotBlock sent_fn = (WafexSnapshotBlock)(uintptr_t)0xdeadbeefULL;
    uint64_t h = 0x1111ULL, ts = 0x2222ULL;
    WafexSnapshotBlock fn = sent_fn;

    // SLOT_INVALID (null bytes)
    assert(kwfex_glue_install_module(NULL, 8, &h, &fn, &ts) == SLOT_INVALID);
    assert(h == 0 && fn == NULL && ts == 0);

    // SLOT_HOST_FAIL (compile returns -1)
    g_compile_rc = -1;
    h = 0x3333ULL; fn = sent_fn; ts = 0x4444ULL;
    assert(kwfex_glue_install_module(wasm, sizeof(wasm), &h, &fn, &ts) == SLOT_HOST_FAIL);
    assert(h == 0 && fn == NULL && ts == 0);

    // Fill pool up to runtime slot capacity and verify SLOT_FULL clears all 3 outputs.
    g_compile_rc = 0;
    const uint32_t cap = kwfex_glue_slot_capacity();
    assert(cap > 0u);
    uint64_t *handles = (uint64_t *)calloc(cap, sizeof(uint64_t));
    assert(handles != NULL);
    for (uint32_t i = 0; i < cap; ++i) {
      WafexSnapshotBlock f = NULL;
      uint64_t slot = 0;
      assert(kwfex_glue_install_module(wasm, sizeof(wasm), &handles[i], &f, &slot) == SLOT_OK);
      assert(handles[i] != 0 && f != NULL && slot != 0 && kwfex_slot_gen(handles[i]) >= 1u);
    }
    h = 0x5555ULL; fn = sent_fn; ts = 0x6666ULL;
    assert(kwfex_glue_install_module(wasm, sizeof(wasm), &h, &fn, &ts) == SLOT_FULL);
    assert(h == 0 && fn == NULL && ts == 0);

    // Batch release + duplicate/stale reject + clean teardown.
    uint32_t released = 0;
    uint64_t dup_batch[3] = {handles[0], handles[0], 0ULL};
    assert(kwfex_glue_release_module_batch(dup_batch, 3u, &released) == SLOT_OK);
    assert(released == 1u);
    assert(kwfex_glue_release_all() == SLOT_OK);
    assert(kwfex_glue_slot_active() == 0u);
    assert(g_free_calls == cap);
    free(handles);
  }

  printf("H3_W431_BACKEND_SOUNDNESS_PASS\n");
  return 0;
}
