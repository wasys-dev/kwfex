# `kwemu` current-CPU GuestVA binding (C2)

This directory contains the opt-in live C/D integration for the pinned ABI 10
`kwemu` CPU. Mode C is the checked GuestVA module. Mode D is Z3's separately
pinned inline D artifact with C as its miss/fault path. The default kernel and
ordinary execution path are unchanged; the workflow selects C or D only for
its guest probe.

The guest's compile-time arm value labels checked C versus inline D and its
test expectations. Both arms send CPUID transport arm `2`, which is the pinned
service's imported `kwfex_fex.dispatch` route. Transport arm `1` instead runs
the legacy kernel-local mixed handler and is not evidence of C or D Wasm
dispatch.

## Binding lifetime and layout

The CPUID adapter receives an `x64.St` pointer. Its `m` field points to the
active `kwemu.Cpu`; the binding never treats `St*` as a CPU base. The Zig
adapter derives `Cpu.priv.tlb_r` and `Cpu.priv.tlb_w` addresses and asserts the
pinned ABI 10 type, 16-byte entry layout, 16,384-entry arrays, and field
offsets at compile time. It exports those computed values for the live CI
record. The JavaScript bridge validates the exact current backing `Memory`,
UP/compatibility context, pointer width, build-attested sharedness, and both
TLB array bounds for each synchronous Wasm dispatch.

The C2 TLB base and CPU state address live only in one synchronous dispatch.
The D instance is created for that call, its wrapper clears imported TLB bases
before returning, and the bridge drops its active binding in `finally`. A
nested dispatch is rejected. Mapping changes and TLB invalidation remain
owned by Linux and the existing `kwemu` methods; C2 does not maintain a second
TLB or page table.

The workflow consumes Z3's pinned emitter, raw module, and UP64/UP32 layout
templates, then derives each D module's backing width, sharedness, and limits
from the exact linked kernel Wasm binary and the checked C bootstrap. It
attests the standard local-private layout (`private=1`, `backing=0`) and the
optional imported-private layout (`private=0`, `backing=1`) from the actual
memory/import/data sections and `kwfex_inline_layout_info`. A mismatch stops
the D arm before binding; the approved V1.1 layouts are not inferred from
artifact names.

## Fault handling

The checked resolver distinguishes a genuine `error.PageFault` from invalid
VA, range, mode, and staging errors. It saves the first required fault VA and
direction, restores `Cpu` fault fields while unwinding the host callback, and
the temporary ABI 10 adapter returns `error.PageFault` before changing CPUID
reply registers. Linux's existing MM path resolves demand paging or COW and
re-enters the same instruction. The host dispatch resets only its call-local
adapter status at each re-entry. No result bytes commit before the entire
output has validated and been resolved.

## Live CI evidence

`thunk-fastmem-kwemu-inline.yml` pins the frozen #86 kernel artifact, frozen
#96 GuestVA transport/workload source, unkernel ABI 10 source, and the exact
green Z3 source artifact used to emit build-profiled C/D modules. It boots
UP64 first and UP32 independently. It checks
noncontiguous physical frames, 512 GiB aliases, cross-page pointer chains,
fork COW restart, remap/unmap/mprotect, read and write D hits, checked slow
fills, a live code-marked page write that must take the checked path, exact
C/D wire output, reduced checked imports, and a clean Linux halt.
Only GitHub Actions performs builds and live tests; this directory does not
add a local test target.
