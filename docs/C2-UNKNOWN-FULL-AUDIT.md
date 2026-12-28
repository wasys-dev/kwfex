# C2 `UNKNOWN_FULL` TLB audit

## Evidence and attribution limits

The kernel input is Linux base `5c986616994475d0e5f56f22dfddd2fadcd2c07b`,
with the pinned 57 patch series (tree `19a12168f5c88b36da245afee0ef1bc86281b587`).
The KWFEX Actions build is explicitly single-vCPU: `build-track-b-kernel.sh`
rejects `CONFIG_SMP=y` and `CONFIG_NR_CPUS != 1` at lines 166–169.

Run `52403057585`, Linux job `162100773977`, measured one ON `UNKNOWN_FULL`
event (round 1, 6,665 coarse-generation evictions), with zero ON wildcard
KWRITEs. The preceding run `52397731787` reported three `UNKNOWN_FULL` TLB
events. The existing event schema records the ABI-10 `flush_tlb_all` callback
and a reason bucket, but not the kernel caller, so those historical events
cannot be assigned individually to a source callsite from their artifacts.
The kernel source has both global and per-mm callers of that same callback.

## Pinned kernel call paths

The `arch/wasm/mm/tlb.c` hunk in
`wasm-add-the-Wasm-WebAssembly-architecture.patch` has these resulting source
line numbers before the KWFEX hook insertion:

- Single-vCPU `flush_tlb_all()` (lines 323–326) calls `kw_flush_tlb_all()`
  without an mm identity. This remains a global hard flush.
- Single-vCPU `flush_tlb_mm(mm)` (lines 328–332) calls the same hook only when
  `mm == kw_loaded_mm`. This is a full mapping flush for the active mm, not a
  cross-mm global flush.
- `flush_tlb_page()` and `flush_tlb_range()` (lines 334–346) carry a VA range
  and already use the range hook.
- `flush_icache_user_page()` (lines 368–375) uses a true global flush for
  `VM_SHARED`; private executable mappings use a scoped range flush.

The SMP implementation stays conservative and unchanged. Its lazy-TLB and
host-yield paths can defer a flush and later call `kw_flush_tlb_all()` after
the original mm scope is no longer carried; those are not eligible for the
single-vCPU optimization.

On the KWFEX side, `kwfex_abi10_flush_tlb_all()` in
`backends/wafex/wasm/abi10_mm_glue.c` funnels the callback into the global
invalidation tracker. `kwfex_mm_classify_full_flush_reason()` in
`backends/wafex/wasm/mm_invalidation.c` returns `UNKNOWN_FULL` when the call
has no separately recognized syscall proof. The resulting `FLUSH_ALL` bumps
`coarse_code_gen` across unrelated ASIDs.

## Narrow route and guards

For the pinned single-vCPU `flush_tlb_mm()` branch, `mm == kw_loaded_mm` proves
the kernel is flushing the currently selected page table. KWFEX has already
received that page-table switch through `kw_set_pgd`; its current ASID therefore
identifies the same active mm. A full unbind of mappings for only that ASID
invalidates every VA binding in the changed mm while retaining immutable code
and bindings in other ASIDs. Physical bytes are handled by the separate
exact-PFN code-write hooks.

The KWFEX bridge keeps the ARM64 engine's real full-TLB flush. With the
existing runtime targeted switch enabled and no sticky unsafe-write state,
executable-PFN overflow, writable-PFN overflow, MT pending-write overflow, or
unmapped pending-write VA, it emits `UNBIND_ALL_MAPPINGS` for the current ASID. With the
switch off, missing adapter state, untagged flush context, or uncertain write
state, it uses the pre-existing global `FLUSH_ALL` path. Global
`flush_tlb_all()`, shared executable icache flushes, ranges, and all SMP paths
remain unchanged. No guest PTE permissions or PFN contents are inferred from
this event.

The new `SCOPED_TLB_MM` reason counter distinguishes proven per-mm unbinds
from the remaining `UNKNOWN_FULL` events. The next public Actions run can
therefore count which of the old aggregate events came from the scoped
callsite and measure the eviction reduction without weakening the fallback.

## Remaining write fallback

The ON fork/exec probe in `52403057585` had one wildcard `KWRITE`: syscall 19
(`readv`), reason `unhandled_syscall`, evicting 4,837 entries. The probe also
recorded 650 exact `KWRITE_RANGE` entries and zero `TCSETS` wildcards. The
readv fallback remains required: pinned `fs/read_write.c` dispatches through
`file->f_op->read_iter` or `file->f_op->read` (lines 993–1029 and 815–868 in
the base source), and arbitrary callbacks/iterator types are not a syscall-
number-only proof of complete user-write coverage.
