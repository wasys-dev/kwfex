// SPDX-License-Identifier: MIT
// Cross-repository host regression: link the pinned kwfex mm_invalidation.c
// with Wafex ExternalCodeCacheFreestanding.c. Only the page table, compiler
// and slot pool are host fixtures; the event producer and cache are production.
#include "mm_invalidation.h"
#include "ExternalCodeCacheFreestanding.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if WAFEX_EXT_CACHE_CHAIN_CAP < 1u
#error "Build both translation units with WAFEX_EXT_CACHE_CHAIN_CAP=8"
#endif

enum { SLOT_CAP = 32 };
static const uint64_t pc_a = 0x401100, pc_b = 0x401120;
static const uint64_t pfn = 0x777, pgd = 0x100000;
static const unsigned char original[8] = {0xb8, 1, 0, 0, 0, 0xc3, 0x90, 0x90};

struct fixture {
  struct kwfex_mm_tracker *mm;
  struct kwfex_inv_cursor cursor;
  struct WafexExtCache *cache;
  unsigned next_slot, compiles, installs, executions, fail_compile;
  unsigned last_kind, events, flushes;
  unsigned char live[SLOT_CAP];
};

static uint64_t block(uint64_t opaque) {
  struct fixture *f = (struct fixture *)(uintptr_t)opaque;
  ++f->executions;
  return UINT64_C(0x12345678);
}

static int poll_events(void *opaque, struct WafexExtCacheInvEvent *out,
                       uint32_t cap, uint32_t *count, uint32_t *overflow,
                       uint64_t *as_id, uint64_t *coarse) {
  struct fixture *f = opaque;
  struct kwfex_inv_event batch[16];
  uint32_t n = 0;
  int ov = 0;
  while (n < cap) {
    uint32_t take = cap - n;
    if (take > 16u) take = 16u;
    uint32_t got = kwfex_mm_drain_events_preserve_as(
        f->mm, &f->cursor, batch, take, &ov);
    for (uint32_t i = 0; i < got; ++i) {
      out[n + i] = (struct WafexExtCacheInvEvent){
        .seq = batch[i].seq, .as_id = batch[i].as_id, .pgd = batch[i].pgd,
        .va_start = batch[i].va_start, .va_end = batch[i].va_end,
        .phys_pfn = batch[i].phys_pfn, .kind = batch[i].kind,
      };
      f->last_kind = batch[i].kind;
      ++f->events;
    }
    n += got;
    if (ov || got < take) break;
  }
  if (!ov && f->cursor.last_seq < kwfex_mm_epoch(f->mm).code_gen) {
    ov = 1;
    kwfex_mm_cursor_sync(f->mm, &f->cursor);
    n = 0;
  }
  struct kwfex_memory_epoch epoch = kwfex_mm_epoch(f->mm);
  *count = n;
  *overflow = ov != 0;
  *as_id = epoch.as_id;
  *coarse = epoch.coarse_code_gen;
  return 0;
}

// The compiler is deliberately a stub: this tests cache admission and
// invalidation, not the x86 compiler or a Linux syscall implementation.
static int compile_stub(void *opaque, uint64_t pc, const uint8_t *src,
                        uint32_t len, uint32_t limit, uint32_t *decoded,
                        uint8_t *wasm, uint32_t cap) {
  struct fixture *f = opaque;
  (void)pc;
  assert(src && len == sizeof(original) && limit == 1 && cap >= 8);
  ++f->compiles;
  if (f->fail_compile) return 0;
  memcpy(wasm, "\0asm\1\0\0\0", 8);
  *decoded = 1;
  return 8;
}

static int install_stub(void *opaque, const uint8_t *wasm, uint32_t len,
                        uint64_t *handle, uint64_t *slot,
                        WafexSnapshotBlock *fn) {
  struct fixture *f = opaque;
  assert(len == 8 && memcmp(wasm, "\0asm", 4) == 0);
  assert(f->next_slot + 1 < SLOT_CAP);
  unsigned id = ++f->next_slot;
  assert(!f->live[id]);
  f->live[id] = 1;
  ++f->installs;
  *handle = *slot = id;
  *fn = block;
  return 1;
}

static int resolve_stub(void *opaque, uint64_t handle, uint64_t slot,
                        uint64_t *out_slot, WafexSnapshotBlock *fn) {
  struct fixture *f = opaque;
  if (handle != slot || handle == 0 || handle >= SLOT_CAP || !f->live[handle])
    return 0;
  *out_slot = slot;
  *fn = block;
  return 1;
}

static int release_stub(void *opaque, const uint64_t *handles, uint32_t count,
                        uint32_t *released) {
  struct fixture *f = opaque;
  for (uint32_t i = 0; i < count; ++i) {
    assert(handles[i] && handles[i] < SLOT_CAP && f->live[handles[i]]);
    f->live[handles[i]] = 0;
  }
  *released = count;
  return 1;
}

static int release_all(void *opaque) {
  struct fixture *f = opaque;
  memset(f->live, 0, sizeof(f->live));
  return 1;
}

static void flush_data(void *opaque) {
  struct fixture *f = opaque;
  ++f->flushes;
  kwfex_mm_on_data_cache_flush(f->mm);
}

static void bump_epoch(void *opaque) { (void)opaque; }

static uint64_t translate(void *opaque, uint64_t va, int *valid) {
  (void)opaque;
  *valid = 1;
  return (va >> 12) + 0x100;
}

static void sync_cache(struct fixture *f) {
  uint64_t epoch = 0;
  uint32_t flags = 0;
  assert(WafexExtCacheSyncInvalidation(f->cache, &epoch, &flags));
  assert(!(flags & ~WafexPersistentNeedDataCacheFlush));
  if (flags) WafexExtCacheOnDataCacheFlush(f->cache);
}

static void init(struct fixture *f, uint32_t policy) {
  memset(f, 0, sizeof(*f));
  f->mm = calloc(1, sizeof(*f->mm));
  f->cache = calloc(1, sizeof(*f->cache));
  assert(f->mm && f->cache);
  kwfex_mm_set_write_policy(policy);
  kwfex_mm_init(f->mm);
  kwfex_mm_on_set_pgd(f->mm, pgd);
  kwfex_mm_cursor_sync(f->mm, &f->cursor);
  struct WafexExtCacheGlue glue = {
    .user_data = f, .poll_invalidation = poll_events,
    .compile_snapshot = compile_stub, .install_module = install_stub,
    .resolve_slot = resolve_stub, .release_batch = release_stub,
    .release_all = release_all, .flush_data_cache = flush_data,
    .bump_tail_epoch = bump_epoch,
  };
  WafexExtCacheInit(f->cache, &glue);
  WafexExtCacheSetEnabled(f->cache, 1);
  assert(WafexExtCacheChainSetEnabled(f->cache, 1));
  sync_cache(f);
}

static void finish(struct fixture *f) {
  assert(WafexExtCacheReleaseAll(f->cache));
  free(f->cache);
  free(f->mm);
  kwfex_mm_set_write_policy(0);
}

// Model the resolver's execute permission check before preparing cache
// metadata. A non-executable mapping must never reach a cache lookup.
static int prepare(struct fixture *f, uint64_t pc, uint64_t phys,
                   uint64_t mode, int executable, int writable) {
  if (!executable) return 0;
  int flush = 0;
  int effective = kwfex_mm_record_exec(f->mm, pc, phys, writable, &flush);
  assert(!flush);
  sync_cache(f);
  struct kwfex_memory_epoch epoch = kwfex_mm_epoch(f->mm);
  struct WafexExtCachePage page = {
    .guest_page_base = pc & ~UINT64_C(4095), .phys_pfn = phys,
    .page_generation = epoch.coarse_code_gen, .writable = effective,
  };
  return WafexExtCachePrepareBlock(f->cache, epoch.as_id, mode, pc,
                                    epoch.coarse_code_gen, &page, 1, 1,
                                    effective, 0);
}

struct result {
  uint64_t handle, slot;
  WafexSnapshotBlock fn;
  unsigned count, writable;
};

static struct result install(struct fixture *f, uint64_t pc,
                             const unsigned char *bytes, int writable) {
  struct result r = {0};
  unsigned persistent = 0;
  assert(WafexExtCacheInstallBlock(f->cache, pc, bytes, sizeof(original), 1,
      writable, &r.handle, &r.slot, &r.fn, &r.count, &persistent) ==
      WafexPersistentBlockReady);
  assert(r.handle && r.slot && r.fn && r.count == 1);
  assert(persistent == (unsigned)!writable);
  return r;
}

static int lookup(struct fixture *f, uint64_t pc, const unsigned char *bytes,
                  struct result *r, int snapshot) {
  memset(r, 0, sizeof(*r));
  if (snapshot)
    return WafexExtCacheLookupBlockWithSnapshot(f->cache, pc, 1, bytes,
        sizeof(original), &r->handle, &r->slot, &r->fn, &r->count, &r->writable);
  return WafexExtCacheLookupBlock(f->cache, pc, 1, &r->handle, &r->slot,
                                  &r->fn, &r->count, &r->writable);
}

static void miss(struct fixture *f, uint64_t pc, const unsigned char *bytes,
                 int snapshot) {
  struct result r;
  assert(lookup(f, pc, bytes, &r, snapshot) == WafexPersistentBlockMiss);
  assert(!r.handle && !r.slot && !r.fn && !r.count);
}

static void execute(struct fixture *f, struct result r, uint64_t expected) {
  assert(r.handle == expected && r.fn && r.slot && r.count == 1 && !r.writable);
  unsigned before = f->executions;
  assert(r.fn((uint64_t)(uintptr_t)f) == UINT64_C(0x12345678));
  assert(f->executions == before + 1);
}

static void tty_return(struct fixture *f, uint64_t cmd, int64_t ret,
                       int redirected) {
  const uint64_t rip = 0x402002, rsp = 0x800000;
  kwfex_mm_mark_syscall_x86(f->mm, 16, 3, cmd, 0x900000, 0, 0, rip, rsp);
  kwfex_mm_begin_run_x86(f->mm, pgd, NULL, ret, rip + !!redirected, rsp,
                         translate, f);
}

static void test_rebind(void) {
  struct fixture f;
  init(&f, 4);
  unsigned char changed[sizeof(original)];
  memcpy(changed, original, sizeof(changed));
  changed[1] = 2; // One consumed byte changes.
  assert(prepare(&f, pc_a, pfn, 0, 1, 0));
  struct result a = install(&f, pc_a, original, 0);
  assert(prepare(&f, pc_b, pfn, 0, 1, 0));
  struct result b = install(&f, pc_b, original, 0);
  assert(f.compiles == 2 && f.installs == 2);
  uint32_t link = 0;
  assert(WafexExtCacheChainRegister(f.cache, a.handle, a.slot, 0,
                                     b.handle, b.slot, &link));
  uint64_t target = 0, chain_epoch = 0;
  uint32_t slot = 0;
  assert(link == b.slot);
  assert(WafexExtCacheChainResolve(f.cache, a.handle, a.slot, 0, &target,
                                    &slot, &chain_epoch));
  assert(target == b.handle && slot == b.slot);

  uint64_t coarse = kwfex_mm_epoch(f.mm).coarse_code_gen;
  tty_return(&f, 0x5402, -25, 0); // TCSETS, including an error return.
  assert(kwfex_mm_epoch(f.mm).coarse_code_gen == coarse);
  sync_cache(&f);
  assert(f.last_kind == KWFEX_INV_KERNEL_WRITE_REBINDABLE && f.events);
  assert(link == 0);
  assert(!WafexExtCacheChainResolve(f.cache, a.handle, a.slot, 0, &target,
                                     &slot, &chain_epoch));
  assert(!target && !slot);
  assert(prepare(&f, pc_a, pfn, 0, 1, 0));
  miss(&f, pc_a, original, 0); // No old virtual binding before live verification.

  // Same bytes alone do not authorize a different PFN or execution mode.
  assert(prepare(&f, pc_a, pfn + 1, 0, 1, 0));
  miss(&f, pc_a, original, 1);
  assert(prepare(&f, pc_a, pfn, 1, 1, 0));
  miss(&f, pc_a, original, 1);
  assert(!prepare(&f, pc_a, pfn, 0, 0, 0)); // NX: no cache query.
  assert(prepare(&f, pc_a, pfn, 0, 1, 0));
  struct result r;
  assert(lookup(&f, pc_a, original, &r, 1) == WafexPersistentBlockReady);
  execute(&f, r, a.handle);
  assert(f.compiles == 2 && f.cache->stats.pfn_rebind_hits != 0);

  assert(prepare(&f, pc_b, pfn, 0, 1, 0));
  miss(&f, pc_b, changed, 1);
  assert(f.cache->stats.rebind_hash_mismatches != 0);
  f.fail_compile = 1;
  unsigned h = f.installs;
  uint64_t handle = 0, table = 0;
  WafexSnapshotBlock fn = 0;
  unsigned count = 0, persistent = 0;
  assert(WafexExtCacheInstallBlock(f.cache, pc_b, changed, sizeof(changed), 1,
      0, &handle, &table, &fn, &count, &persistent) == WafexPersistentBlockError);
  assert(!handle && !table && !fn && !count && !persistent && f.installs == h);
  f.fail_compile = 0;
  assert(prepare(&f, pc_b, pfn, 0, 1, 0));
  struct result replacement = install(&f, pc_b, changed, 0);
  assert(replacement.handle != b.handle && f.compiles == 4);

  // A new address-space lifetime cannot use the previous virtual key. A
  // fresh executable mapping to the same PFN and source may rebind.
  uint64_t old_as = kwfex_mm_epoch(f.mm).as_id;
  kwfex_mm_on_set_pgd(f.mm, pgd + 0x1000);
  assert(kwfex_mm_epoch(f.mm).as_id != old_as);
  sync_cache(&f);
  assert(prepare(&f, pc_a, pfn, 0, 1, 0));
  miss(&f, pc_a, original, 0);
  assert(lookup(&f, pc_a, original, &r, 1) == WafexPersistentBlockReady);
  execute(&f, r, a.handle);

  // Writable executable permission must take the transient path, even with
  // identical bytes and PFN. record_exec emits the real alias event.
  assert(prepare(&f, pc_a, pfn, 0, 1, 1));
  miss(&f, pc_a, original, 1);
  struct result transient = install(&f, pc_a, original, 1);
  assert(transient.handle != a.handle && f.compiles == 5);
  WafexExtCacheReleaseBlock(f.cache, transient.handle, transient.slot);
  finish(&f);
}

static void test_hard(uint32_t policy, uint64_t cmd, int redirected,
                      int overflow) {
  struct fixture f;
  init(&f, policy);
  assert(prepare(&f, pc_a, pfn, 0, 1, 0));
  struct result a = install(&f, pc_a, original, 0);
  uint64_t coarse = kwfex_mm_epoch(f.mm).coarse_code_gen;
  if (overflow) f.mm->exec_pfn_overflowed = 1;
  tty_return(&f, cmd, 0, redirected);
  assert(kwfex_mm_epoch(f.mm).coarse_code_gen > coarse);
  sync_cache(&f);
  assert(f.last_kind == KWFEX_INV_KERNEL_WRITE && f.cache->active == 0);
  // Overflow is deliberately cleared by the tracker on the hard path.
  assert(prepare(&f, pc_a, pfn, 0, 1, 0));
  miss(&f, pc_a, original, 1);
  struct result fresh = install(&f, pc_a, original, 0);
  assert(fresh.handle != a.handle && f.compiles == 2);
  finish(&f);
}

int main(void) {
  test_rebind();
  test_hard(0, 0x5402, 0, 0); // Policy disabled.
  test_hard(4, 0x9999, 0, 0); // Unknown ioctl.
  test_hard(4, 0x5402, 1, 0); // Signal / context redirect.
  test_hard(4, 0x5402, 0, 1); // Tracking overflow.
  puts("KWFEX_TTY_REBIND_PASS");
  return 0;
}
