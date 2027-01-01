# C/LLVM GuestVA frontend v1

`guestva_frontend_case.c` is ordinary C with explicit Clang address-space-1
GuestVA pointer roots. The C body has no access helper calls. LLVM preserves
private pointers in address space 0 and GuestVA pointers in address space 1;
the pass checks the GuestVA pointer width is 64 bits, follows the typed pointer
through GEP, same-space casts, select/phi and calls, and rejects cross-space
casts, unsupported vector widths and mixed-memory bulk operations before Wasm
emission. Supported i32/i64 GuestVA atomics use the pinned Z3 atomic ABI.

The pass lowers only the LLVM memory operations whose pointer operand is AS1 to
temporary width-specific `__kwfex_gva_raw_*` marker imports. It supports scalar
integer and IEEE-754 loads/stores plus fixed 128-bit vectors (`v128`). Guest to
guest `llvm.memcpy`/`llvm.memmove` and guest `llvm.memset` lower to memory1
`memory.copy`/`memory.fill`; private-to-private intrinsics stay on memory0, and
cross-memory, volatile, unsupported vector widths, unsupported atomic widths,
unsupported atomic RMW operators, volatile atomics and fences fail closed. The
supported GuestVA atomic set is i32/i64 load, store, add, sub, and, or, xor,
exchange and compare-exchange; nonzero helper status traps before the old-value
out slot is read. The workflow fetches
frozen #92 at `0edab6353ebd22477ebb108de4b6d5d0e436b138` and runs its pinned
`build_raw_guestva_module.mjs`, producing the same marked Wasm convention:
private local memory 0, imported memory64 `kwfex_guestva_raw.mem` at memory 1,
and explicit memory-index-1 scalar integer loads/stores. The local extended
marker binder adds the matching memory1 `v128.load`/`v128.store` and
`memory.copy`/`memory.fill` bodies without changing #92. `f32` and `f64`
accesses use width-matched integer markers with LLVM bitcasts, preserving the
IEEE-754 payload and the unchanged #92 marker contract. Integer widths 8/16/32/64,
signed and unsigned use, pointer chasing, unaligned access, nested descriptor
fields, GEPs, loop phis and selects are covered by ordinary-C fixtures. Guest
atomic widths other than i32/i64, unsupported RMW operators, volatile accesses,
unsupported vector widths, mixed private/GuestVA bulk operations,
private/GuestVA merges without a discriminator, and unrooted `inttoptr` remain
hard errors.

The workflow also fetches Wine 11.0 `dlls/win32u/dibdrv/primitives.c` at
`db11d0fe6a169c457e23d007e20404643d067aa8` and extracts the original
`blend_rects_8888`, `blend_rects_555`, and `blend_rects_16` code into the CI
artifact with its LGPL notice and `COPYING.LIB`. The only overlay is the typed
AS1 pointer boundary and the address calculation needed to expose Wine's pixel
accesses as GuestVA, plus AS1 qualifiers on the existing source/destination
pixel cursor declarations. The loop expressions and pixel arithmetic stay
unchanged; the artifact records source and adapted hashes. The fixture executes
both signed stride orientations and nested `bits_va` / `color_table_va` fields.

CI downloads the immutable Z3 #115 artifact `18356069211` (digest
`sha256:d818533cab969c15b1ca9856c0bd8c7178bb2e68ae42d6e68f131f07f89c33a1`)
from run `53032268612` / commit `cab9dcb72203d8d272fdd285e645e56ad4e88662`, emits Mode C
and Mode D variants for UP64 and UP32 for the ordinary-C, Wine, SIMD/bulk, and
C11 atomic fixtures, checks emitted Wasm, and compares executions against a
deterministic mock TLB. The evidence is labelled
`generated_code_and_mock_tlb_parity_only`; it is not live Linux integration or
a guest performance claim.

The Wine Group E scalar and SIMD CI modules also link the C1 preflight boundary
in `wine_atomic_preflight_guestva.c`. It uses the same page-slice span import
symbols as the LLVM-hoisted Wine loops, checks every destination-write and
source-read span before calling the unchanged Wine kernel, and exposes fused
preflight-plus-kernel entries for the four tested 32-bit pixel operations.
Negative preflight statuses are returned without entering the kernel; the CI
mock-TLB suite checks late-page COW, code-guard, and unmapped faults leave the
entire mapped destination unchanged. These remain generated-code tests, not a
live Linux integration result.

All compilation, LLVM inspection, validation and Wasm disassembly run in
GitHub Actions. This frontend artifact is structural input for Z3's inline
emitter; it is not itself a D FastMem hit or a live Linux integration result.
