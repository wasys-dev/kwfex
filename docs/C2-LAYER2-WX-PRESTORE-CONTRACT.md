# KWFEX/Wafex Layer 2 pre-store write-guard contract

**Status:** integration specification only. It proposes no runtime policy
change and leaves writable executable pages on the current transient path.

## Current safety boundary

KWFEX sees guest PTE writability in `backends/wafex/wasm/abi10_cpu_backend.c`
(`mode0_resolve`, lines 744–783; `mode0_describe_block`, lines 904–983), but
has no internal execute-guard bit or mapping/content generation in the Wafex
metadata. `ExternalGuestMemory.cpp:26–49` checks permissions on the ordinary
TLB probe and `IRCompiler.cpp:2622–2629` checks `EntryPerms` on the inline
probe. Those checks do not cover every cached grant:

- `GuestMemoryOps.cpp:196–235` can return an L0 MRU host delta without
  reloading `EntryPerms`.
- `GuestMemoryOps.cpp:794–817` can issue a coalesced scalar store through a
  retained delta without a store-site permission lookup.
- `ExternalGuestMemory.cpp:90–120` treats `Grant.present == 2` as a
  post-store redispatch sentinel: the resolver returns the host address and
  the guest store occurs before redispatch. It cannot serve as pre-store
  denial.

Thus a KWFEX-only `code_ro_guard` is insufficient. KWFEX needs a small
Wafex-visible permission/generation contract and Wafex must retire all
previously issued grants before acknowledging it.

## Minimal ABI v1 proposal

Keep guest PTE permissions unchanged. Add a fixed-width descriptor to the
existing page-resolution result:

```c
struct kwfex_code_page_v1 {
    uint64_t asid;
    uint64_t va_page;
    uint64_t phys_pfn;
    uint64_t mapping_gen;
    uint64_t content_gen;
    uint32_t flags;       /* CODE_GUARD, WRITE_PENDING, TRANSIENT */
    uint32_t reserved;    /* must be zero */
};
```

The descriptor identifies one 4 KiB mapping. Generations are monotonic and
must never wrap: if an increment would wrap, KWFEX disables guarding for the
PFN and takes the existing flush/fail-closed path. `mapping_gen` changes on
PTE/PFN or permission changes; `content_gen` changes on every committed
write. `CODE_GUARD` means the guest PTE still permits writes, while Wafex's
internal write permission is revoked.

Add two synchronous callbacks:

```c
WafexExternalMMGuardResultV1 kwfex_code_write_begin_v1(
    void *cpu, uint64_t asid, uint64_t byte_va, uint64_t pfn,
    uint64_t mapping_gen, uint64_t content_gen, uint32_t store_len,
    uint32_t access_kind, uint64_t *token);

WafexExternalMMGuardResultV1 kwfex_code_write_commit_v1(
    void *cpu, uint64_t token, uint64_t asid, uint64_t byte_va,
    uint64_t pfn, uint64_t mapping_gen, uint32_t written_len,
    uint32_t access_kind);
```

The canonical wire results are `WAFEX_MTRACK_GUARD_RETRY_ONCE=0`,
`WAFEX_MTRACK_GUARD_TRANSIENT=1`, and `WAFEX_MTRACK_GUARD_REJECT=2`.
KWFEX translates its differently numbered internal enum with an explicit
switch. The wire access kinds are `SCALAR=1`, `VECTOR=2`, `ATOMIC=3`,
`MEMOP=4`, and `KERNEL=5`; zero and unknown values fail closed.

The begin callback is entered before any store byte is committed. KWFEX
revalidates the mapping and all known writable aliases, drains pending writes,
invalidates every cache entry and direct link for the PFN, bumps the content
generation, and marks all aliases `WRITE_PENDING`. It returns a one-store
token only after that barrier completes. Wafex executes exactly that guest
store, then exits before the next guest instruction and calls commit. Commit
records the completed write, advances `content_gen`, retires the one-store
grant, and either re-arms the guard for every proven alias or returns
`TRANSIENT`. Any ring overflow, alias uncertainty, stale token, cross-page
store not fully described, or failed invalidation returns `TRANSIENT` or
`REJECT`; it never grants a persistent writable handle.

## Required Wafex store ordering

1. On every store, validate the current permission and guard generation before
   the first byte is written. A guard miss must leave guest memory unchanged.
2. Guarded pages bypass both L0 MRU grants. Both MRU slots carry and validate
   `mapping_gen` and the guard state; guard transitions retire both slots.
3. The inline-TLB probe includes the guard state/generation in its permission
   check. A stale `EntryPerms` or generation deopts before the store.
4. Disable coalesced direct stores for guarded pages. They may resume only
   through a one-store token and must force an exit immediately after that
   store. A token cannot authorize the following store.
5. The ordinary resolver's `present == 2` path remains post-store behavior;
   the new guard miss is a separate pre-store result that cannot return a
   writable host pointer.
6. Snapshot fetch, block publication, and dispatch revalidate ASID, PFN,
   mapping generation, content generation, and guard state. A `WRITE_PENDING`
   page is never a persistent block source.

## Page state machine

The state names describe Wafex's internal grants; Linux PTEs remain guest
visible and unchanged.

```text
RWX_TRANSIENT
    -- stable executable mapping + all writers/aliases proven -->
RO_CODE_GUARD
    -- pre-store miss, no byte written; invalidate PFN + aliases,
       bump content_gen, retire all cached grants -->
WRITE_PENDING (one-store token; no cache publication)
    -- execute one store, forced post-store exit; commit exact span -->
RO_CODE_GUARD
```

If commit or any proof fails, transition to `RWX_TRANSIENT`: restore internal
write permission, keep `effectiveWritable=1`/`eff_limit=1`, and do not publish
reusable code until a later complete guard-arm transaction succeeds. This is
the concrete meaning of `RWX -> RO_CODE_GUARD -> write-fault -> invalidate-PFN
+ restore-RW + resume`: the write permission is restored only as a
single-instruction grant, then revoked again before execution continues.

## Kernel and external writers

The same begin/commit ordering is required for kernel writes before Layer 2
can guard their destination PFNs. Existing `kw_wrote_user()` callbacks are
post-store invalidation notifications, which are sufficient to retire stale
code for current SMC handling but cannot provide the pre-store barrier.

`ITER_BVEC` is a real direct-write path in the pinned Linux source:
`include/linux/iov_iter.h:105–141` maps each `bio_vec` page and calls the
iterator callback; `lib/iov_iter.c:73–79,191–199` sends non-user-backed
destinations through `memcpy_to_iter()`, which directly `memcpy()`s. The
generic `iov_iter_bvec()` constructor (`lib/iov_iter.c:704–718`) does not
prove that its pages are never guest executable pages. The KWFEX follow-up
hook therefore emits exact post-write PFN notifications for direct iterator
copy/zero callbacks. This closes the stale-code invalidation gap; it does not
make these paths eligible for a pre-store guard until they join begin/commit.

`kwshm` is a separate external writer. The pinned unkernel patch documents
that writable host views can change pinned pages while guest CPUs run
(`wasm-kwshm-host-access-to-the-pages-of-shmem-files.patch:108–145`);
`js/core/shm.ts:615–639` writes directly into shared guest memory and returns
mutable views. There is no KWFEX pre-write callback in that path. Pages in a
live kwshm export must remain transient for the entire export lifetime unless
the host API gains a synchronous write-begin/commit protocol and prevents
unobserved mutation through returned views. Pinning prevents PFN reuse; it
does not make concurrent contents immutable.

## Acceptance gates

- Exercise scalar, vector, atomic, and cross-page guest stores, including
  pre-existing MRU/inline/coalesced grants.
- Exercise two writable VAs aliasing one PFN, ASID switches, permission
  changes, unmap/remap/COW/PFN reuse, concurrent writers, and generation
  exhaustion.
- Instrument every kernel direct-write callback and keep unhooked writers,
  `kwshm` exports, unknown aliases, and ring overflow transient.
- Verify that the pre-store callback observes unchanged bytes, the committed
  write changes only validated PFNs, and no old handle can reach execution
  after the generation transition.
- Keep the current default-off policy until public Actions proves those gates
  and clean slot shutdown.
