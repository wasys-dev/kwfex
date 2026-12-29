# C2 ExternalMM MTrack Stage 1

## Status

This commit adds the KWFEX side of ABI v1: a bounded `(ASID, VA page, PFN)`
descriptor table, non-wrapping mapping/content generations, guard/write-pending
states, and synchronous PFN invalidation entry points. It is runtime default
OFF. `WafexPage.present == 2` is not used as a pre-store signal.

The Linux-side pre-write callsites and a conservative alias proof are now
provided by `scripts/hybrid/apply-kernel-code-write-hooks.py`. The MTrack
runtime switch and Wafex barrier-ready bit remain default OFF. The kernel build
sets writer readiness only after the source verifier sees every required
hook, and `resolve_page` can arm only a live, private anonymous, ordinary
4-KiB RWX page whose PTE and mapcount proof succeeds. C1 has not yet wired its
real pre-store fast path, so no end-to-end guest guard or Node hot-page
coverage is claimed by this change.

## ABI v1 and state rules

`kwfex_mtrack_page_desc_v1` is the C2 representation of the shared
`WafexMTrackPageDescV1`: the fields and 48-byte layout match. `TRANSIENT` is
flags zero; `CODE_GUARD` and `WRITE_PENDING` are bits 0 and 1. KWFEX keeps guest
PTE permissions unchanged.

Guard arming requires all of these conditions at once:

- MTrack runtime toggle enabled (default zero).
- C1 reports the Wafex pre-store barrier ready.
- All seven Linux writer-hook capability bits are present.
- Caller proves a complete alias set and no pending writer/ring loss.
- Every registered alias for the PFN is writable and executable, and none is
  marked `kwshm` exported.
- The table is not full, generations have not exhausted, the mm is not in an
  unsafe shared-writer state, and no active/pending write is recorded.
- Linux's `kw_x64_mtrack_single_private_anon_rwx()` returned true for the
  active CPU page-table root while holding the current `mm` write lock and
  leaf PTE lock: private anonymous VMA,
  non-shared RWX flags, matching present/user/read/write/execute PTE, normal
  non-KSM non-compound anon page, and
  `folio_mapcount(page_folio(page)) == 1`. The pinned Linux 7.3.8 headers
  expose the folio mapcount API; the former `page_mapcount()` call does not
  compile against this pin. The proof rejects any `pmd_leaf()` before PTE
  lookup; Wasm currently defines PMD leaf mappings as unsupported.

`code_write_begin` rechecks the active ASID and live PTE through the backend
mapping-validation hook, checks the descriptor generations, moves every
registered PFN alias to `WRITE_PENDING`, advances `content_gen`, and performs
physical-PFN invalidation plus the ExternalGuestMemory flush before returning a
one-store token. Commit requires the same token, VA, PFN, mapping generation,
and exact store length; it advances `content_gen` again and re-arms only while
all proofs remain valid. Any failure drops the PFN group to `TRANSIENT`.

The Linux writer entry point takes a linear-RAM host span, finds overlapping
guarded PFNs, marks each transient and advances content generation before the
write, then invalidates the physical PFN and memory grants. It deliberately
does not re-arm after a kernel write. Invalid ranges or callback failure take a
full-flush path. Unmap/range invalidation drops alias proof and advances mapping
generation. PFN reuse receives a new mapping/content identity. Generation
exhaustion, table overflow, or lost invalidation-ring entries poison MTrack for
the tracker lifetime and force full invalidation.

## Linux pre-write and alias wiring

The patch applicator wires pre-write barriers before the pinned kernel
mutations in `arch/wasm/mm/fault.c` (`raw_copy_to_user` and `__clear_user`),
`arch/wasm/include/asm/uaccess.h` (aligned `__put_user`),
`arch/wasm/include/asm/futex.h` (both Wasm atomic RMW paths),
`include/asm-generic/cacheflush.h` (`copy_to_user_page`), the direct iterator
copy/zero paths in `lib/iov_iter.c`, and the remote page copy in
`mm/process_vm_access.c`. Existing post-write notifications remain in place.
`kwshm.c` increments a KWFEX export latch before host attach and decrements it
only after host detach. Both the first export and final unexport advance
content generations, disarm current guards, and invalidate physical code
entries. A nonzero latch blocks all new arms.

The alias proof checks `cpu->pgd == __pa(current->mm->pgd)`, then holds
`mmap_write_lock(mm)` and the leaf PTE lock while checking the VMA, PTE, PFN
and mapcount. Anonymous rmap additions notify KWFEX before returning to guest
execution; range and full TLB invalidations also advance mapping generations.
The build is constrained to one kernel CPU. A mapcount above one,
KSM/compound/device mappings, shared/file-backed VMAs, missing mapcount support,
or an unverified mutation path returns no proof. Kernel diagnostics and host
tests cover the state transitions; the Linux guest probe that demonstrates a
real guard arm/write/re-execute cycle still depends on C1's Wafex pre-store
barrier hookup.

The production hybrid build reserves 131,072 descriptors (one 512 MiB range
at 4 KiB granularity) and one ABI CPU slot. Host unit builds keep the smaller
default table. The large table is bounded and fail-closed on exhaustion.

## Reuse and adaptation from FEX `41204696`

- `ContextRuntime.cpp:358–363, 447, 570–605`: reused the invariant of taking a
  pre-compile generation, collecting all decoded backing pages, and rejecting
  stale work before publication. KWFEX exposes the equivalent per-page
  mapping/content descriptor and pre-store commit. C2 does not copy FEX code.
- `GuestAddressSpace.cpp:507–539, 2444–2478, 2738–2779`: reused tracked-code
  page eligibility, write-grant revocation on fast mapping paths, and alias
  awareness as design constraints. C1 owns implementing those checks in
  Wafex's TLB/L0-MRU/coalesced paths.
- Existing KWFEX `abi10_cpu_backend.c:744–794, 937–982`,
  `abi10_mm_glue.c:358–414`, and `mm_invalidation.c` remain the integration
  points for PTE validation, exact PFN invalidation, and fail-closed event
  delivery. Linux remains the only mapping owner; this adds no SoftwareMM and
  copies no GPL implementation into MIT Wafex.

## C1 integration surface

- KWFEX declarations are in `backends/wafex/wasm/abi10_mm_glue.h`; the shared
  descriptor is `kwfex_mtrack_page_desc_v1` (48 bytes).
- C1's cache contract belongs in the Wafex
  `ExternalCodeCacheFreestanding.h` interface consumed by
  `$WAFEX_CPU/ExternalCodeCacheFreestanding.h`. Keep
  `WafexExtCacheInvalidatePhysRange` as the physical-PFN invalidator.
- The callable KWFEX hooks are `kwfex_abi10_mtrack_describe`,
  `kwfex_abi10_code_write_begin`, `kwfex_abi10_code_write_commit`,
  `kwfex_abi10_mtrack_set_wafex_barrier_ready`,
  `kwfex_abi10_mtrack_record_mapping`, and
  `kwfex_abi10_mtrack_arm_pfn`. Linux bridge symbols are
  `kw_x64_code_pre_write`, `kw_x64_code_mapping_changed`,
  `kw_x64_kwshm_export_change`, and
  `kw_x64_mtrack_single_private_anon_rwx`.
- `code_write_begin` and `code_write_commit` carry the ABI-v1
  `uint32_t access_kind` argument. KWFEX currently transports it without
  interpreting values; C1/coordinator still needs to publish the shared
  numeric access-kind set before using those values for policy.
- `kwfex_abi10_mtrack_set_wafex_barrier_ready(cpu, 1)` must remain unset until
  C1 has removed guarded writes from every software-TLB/L0-MRU/coalesced path
  and synchronously invalidates all grants before acknowledging the guard.

## Verification

`test-externalmm-mtrack.c` checks stable `rwxp` guard arming, stable re-entry
generations, two VAs aliasing one PFN, unchanged bytes at the pre-store
callback, post-commit generation change, stale descriptor rejection, remap/COW,
unmap, mprotect, PFN reuse, `kwshm`, each missing kernel-writer capability,
callback failure, page-crossing store rejection, mapping/content/token wrap,
table exhaustion, and ring overflow.

`test-abi10-mtrack.c` checks the ABI default-off gate, live PTE revalidation,
exact PFN invalidation, ExternalGuestMemory flush, guest-store token/commit, and
the kernel host-span pre-write path. Public Actions also retains the existing
hard-flush, TLB-scope, and core invalidation suites.

## Remaining end-to-end gates

Before enabling MTrack for a guest, Linux must supply and test a complete
reverse-map walk/update contract and set writer capability bits only after
pre-write hooks cover `copy_to_user`, `clear_user`, `copy_to_user_page`, futex,
`ITER_BVEC`, process-vm access, and `kwshm` export transitions. C1 must consume
the descriptor in ExternalCodeCache publication and entry checks, remove Write
from all software TLB/L0-MRU/coalesced grants, and synchronously flush those
grants before acknowledging a guard. Then the paired public Actions run must
measure actual Node hot `rwxp` coverage and pass the ABI-v1 correctness matrix.
