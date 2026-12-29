# C2 ExternalMM MTrack Stage 1

## Status

This work adds the KWFEX side of ABI v1: a bounded `(ASID, VA page, PFN)`
descriptor table, non-wrapping mapping/content generations, guard/write-pending
states, and synchronous PFN invalidation entry points. It is runtime default
OFF. `WafexPage.present == 2` is not used as a pre-store signal.

The Linux-side pre-write callsites and a conservative alias proof are
provided by `scripts/hybrid/apply-kernel-code-write-hooks.py`. The MTrack
runtime switch and Wafex barrier-ready bit remain default OFF. The kernel build
sets writer readiness only after the source verifier sees every required
hook, and `resolve_page` can arm only a live, private anonymous, ordinary
4-KiB RWX page whose PTE and mapcount proof succeeds. Runtime readiness stays
default OFF until compiler, executor, mapping callbacks, and Linux hook
attestations agree. This joint build does not claim guard-on guest or Node
hot-page acceptance.

## ABI v1 and state rules

`kwfex_mtrack_page_desc_v1` and C1's `WafexExternalMMPageDescV1` are distinct C
types with the same checked 48-byte wire layout. The dedicated bridge copies
each field and translates flags explicitly; no pointer cast crosses the
boundary. `TRANSIENT` is flags zero; `CODE_GUARD` and `WRITE_PENDING` are bits
0 and 1. KWFEX keeps guest PTE permissions unchanged.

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

- KWFEX internal declarations are in `backends/wafex/wasm/abi10_mm_glue.h`;
  the internal descriptor is `kwfex_mtrack_page_desc_v1` (48 bytes). That
  header intentionally declares no `kwfex_code_*` wire prototypes.
- C1's green pinned snapshot is `fdfe5489cf7e37a988ef454932d72e7cb7f0c92e`
  (run `52449304177`, artifact `18115326691`, SHA-256
  `8adbf5d979990637d051e30cb8957ada3fce8516f9f601ccedb5b39503bf5191`). Its
  `wafex/WafexExternalMMMTrack.h` is the sole public wire declaration visible
  to `abi10_mtrack_wire_bridge.c`; actual joint CI does not put the historical
  `81f43d0c` fixture on any include path.
- The bridge exports `kwfex_code_describe_page_v1`,
  `kwfex_code_write_begin_v1`, and `kwfex_code_write_commit_v1` with the exact
  fdfe5489 prototypes. Descriptor fields are copied with validation; internal
  guard results use an exhaustive switch with default wire `REJECT`; access
  kinds map explicitly, including named `MEMOP=4` and `KERNEL=5`.
- `abi10_cpu_backend.c` binds these symbols in a typed function-pointer table
  and checks the bindings are non-NULL during initialization. Actions checks
  strong `T` definitions in the bridge object, hybrid archive, and final
  `kernel.wasm`, strong adapter references, no unresolved weak MTrack
  symbols, and link-map attribution of each `_v1` symbol to
  `abi10_mtrack_wire_bridge.o`.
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
- The public frame-facing ABI-v1 functions are exactly
  `kwfex_code_describe_page_v1`, `kwfex_code_write_begin_v1`, and
  `kwfex_code_write_commit_v1`, matching C1's fdfe5489 prototypes and fixed-
  width result type.
  `describe` resolves the frame to one registered CPU, uses that CPU's active
  ASID, and rounds its byte address down to 4 KiB. `begin` and `commit` preserve
  the exact unaligned byte address and span length. C2's separate frame helpers
  use only C2 tags and internal enums.
- Internal ABI10 guard values are `REJECT=0`, `RETRY_ONCE=1`, `TRANSIENT=2`.
  C1 wire values are `RETRY_ONCE=0`, `TRANSIENT=1`, `REJECT=2`. The adapter
  translates every internal result with an explicit switch; an unrecognized
  internal result maps to wire `REJECT`. Descriptor layout and all field
  offsets have compile-time assertions against the pinned Wafex type.
- Canonical ABI v1 `access_kind` values are `SCALAR=1`, `VECTOR=2`,
  `ATOMIC=3`, `MEMOP=4`, and `KERNEL=5`; fdfe5489 names all five. Zero and
  unknown values reject. The bridge maps each wire value explicitly to the
  matching KWFEX internal value.
- `kwfex_abi10_mtrack_set_wafex_barrier_ready(cpu, 1)` succeeds only when all
  four explicit capability bits are present: compiler MTrack codegen mode
  verified, executor pre-store barrier active, mapping callbacks registered,
  and all seven Linux writer hooks verified. The live mapping-validation and
  physical-invalidation callbacks and complete writer mask are also checked.
  Link-only or mixed/old artifacts do not satisfy this gate. No production
  caller currently supplies the four-part handshake, so the feature remains
  default-off.

## Turn 17 pin and span corrections

The generated second anonymous-rmap hook now passes
`page_address(&folio->page)`, the mapped data address consumed by the PFN
adapter. The KWSHM normal-detach marker includes the following
`idr_remove(&kwshm_ids, e->id)` so it cannot match the attach-error rollback
decrement. The verifier checks both properties against the generated pinned
Linux tree. The pinned `process_vm_access.c` post-copy `flush_dcache_page`
and `x86_cpu.c`/`kw_wrote_user` bridge from series entries 41 and 43 remain
preserved.

The ABI10 begin adapter now preflights the full byte span. A single-page
guarded store retains its one-store token flow. A two-page span validates both
descriptors and current mappings before invalidating each distinct guarded
PFN (including every alias), then returns transient with token zero. A pending
token, stale/missing second-page descriptor, invalid mapping, overflow, or
span wider than two pages rejects before the caller can modify memory. The
host tests cover transient-to-guard and guard-to-transient page orderings,
second-page PFN alias revocation, and an unresolved second page with original
bytes preserved.

The ABI10 internal enum uses `KWFEX_ABI10_GUARD_*`. The public bridge includes
the pinned C1 header and translates to `WafexExternalMMGuardResultV1` with an
explicit switch. `abi10_mm_glue.h` has no duplicate wire prototypes. Typed
non-NULL function-pointer bindings replace the old null-frame link anchor.
The fdfe5489 joint link exposed a table-index-width mismatch. The pinned LLD
driver selects its 64-bit target with `-m wasm64`; the final hybrid wrapper
passes `-mwasm64`. The Binaryen 133 invocation enables memory64, reference
types, bulk memory, threads, and SIMD as in its pinned lowering test.
`--export-if-defined` keeps all three bridge callbacks alive through link-time
section GC. In CI `52468023214` (job `162312664068`), the final linked kernel
reported `MTRACK_V1_LINKED_SYMBOLS_PASS count=3` and
`MTRACK_V1_LINK_MAP_PASS count=3`; `wasm-dis` reported
`(table $0 i64 74717 74717 funcref)`. Binaryen then rejected i32 indirect-call
operands against that i64 table in Wafex cache functions. This is a remaining
C1 snapshot versus KWFEX table-index ABI mismatch; the lowered image and Linux
guest were not produced. Keep runtime MTrack default OFF until the pinned
object/toolchain table ABI is aligned. The CPU adapter contract remains exactly
twelve `kw_x64_*` entries, and Linux hook capability bits remain behind the
build's verified-hook macro.

## Verification

Turn 19's pinned joint runs `52461745864`, `52464149208`, and `52468023214`
pass the fdfe5489 header compile, all four CI-hosted suites, and Linux patch
application. The last run also passes strong linked-symbol and link-map checks
for all three `_v1` callbacks, then fails Binaryen validation on the mixed
table-index ABI described above. Its Linux guest job is skipped; guard-on
integration is not accepted.

`test-externalmm-mtrack.c` checks stable `rwxp` guard arming, stable re-entry
generations, two VAs aliasing one PFN, unchanged bytes at the pre-store
callback, post-commit generation change, stale descriptor rejection, remap/COW,
unmap, mprotect, PFN reuse, `kwshm`, each missing kernel-writer capability,
callback failure, page-crossing store rejection, mapping/content/token wrap,
table exhaustion, and ring overflow.

`test-abi10-mtrack.c` checks default-off and all four readiness negatives,
live mapping revalidation, exact PFN invalidation, single-page token/commit,
all wire results and access kinds, unaligned describe versus exact begin VA,
late stale-generation retirement, and real `_v1` calls for both cross-page
guard orderings, a second-page alias, and an unmapped second page that
preserves bytes before rejection. Actions compiles this test with the actual
fdfe5489 package include directory and links the bridge, `abi10_mm_glue.c`,
and `mm_invalidation.c`.
`test-mtrack-joint-headers.c` is compiled before the long kernel build with
the exact fdfe5489 include directory, `abi10_mm_glue.h`,
`ExternalCodeCacheFreestanding.h`, and production include order. All four
host suites run in Actions independently of the Linux 5v5 diagnostic toggle.

## Remaining end-to-end gates

Before enabling MTrack for a guest, Linux must supply and test a complete
reverse-map walk/update contract and set writer capability bits only after
pre-write hooks cover `copy_to_user`, `clear_user`, `copy_to_user_page`, futex,
`ITER_BVEC`, process-vm access, and `kwshm` export transitions. C1 must consume
the descriptor in ExternalCodeCache publication and entry checks, remove Write
from all software TLB/L0-MRU/coalesced grants, and synchronously flush those
grants before acknowledging a guard. Then the paired public Actions run must
measure actual Node hot `rwxp` coverage and pass the ABI-v1 correctness matrix.
The runtime remains default OFF and the four-way ready gate must stay closed
until compiler mode, executor barrier, mapping callbacks, and all seven Linux
hooks are independently attested. The fdfe5489 header names the complete
canonical access-kind set; the remaining gate is real guest guard-on E2E with
C1's executor pre-store barrier active.
