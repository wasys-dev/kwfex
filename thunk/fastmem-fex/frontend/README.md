# C/LLVM GuestVA frontend v1

`guestva_frontend_case.c` is ordinary C with explicit Clang address-space-1
GuestVA pointer roots. The C body has no access helper calls. LLVM preserves
private pointers in address space 0 and GuestVA pointers in address space 1;
the pass checks the GuestVA pointer width is 64 bits, follows the typed pointer
through GEP, same-space casts, select/phi and calls, and rejects cross-space
casts, non-scalar operations, atomics and bulk accesses before Wasm emission.

The pass lowers only the LLVM memory operations whose pointer operand is AS1 to
temporary width-specific `__kwfex_gva_raw_*` marker imports. The workflow fetches
frozen #92 at `0edab6353ebd22477ebb108de4b6d5d0e436b138` and runs its pinned
`build_raw_guestva_module.mjs`, producing the same marked Wasm convention:
private local memory 0, imported memory64 `kwfex_guestva_raw.mem` at memory 1,
and explicit memory-index-1 scalar integer loads/stores. `f32` and `f64`
accesses use width-matched integer markers with LLVM bitcasts, preserving the
IEEE-754 payload and the unchanged #92 marker contract. Integer widths 8/16/32/64,
signed and unsigned use, pointer chasing, unaligned access, nested descriptor
fields, GEPs, loop phis and selects are covered by ordinary-C fixtures. Guest
atomics, volatile accesses, vectors, bulk memory operations, private/GuestVA
merges without a discriminator, and unrooted `inttoptr` remain hard errors.

The workflow also fetches Wine 11.0 `dlls/win32u/dibdrv/primitives.c` at
`db11d0fe6a169c457e23d007e20404643d067aa8` and extracts the original
`blend_rects_8888`, `blend_rects_555`, and `blend_rects_16` code into the CI
artifact with its LGPL notice and `COPYING.LIB`. The only overlay is the typed
AS1 pointer boundary and the address calculation needed to expose Wine's pixel
accesses as GuestVA, plus AS1 qualifiers on the existing source/destination
pixel cursor declarations. The loop expressions and pixel arithmetic stay
unchanged; the artifact records source and adapted hashes. The fixture executes
both signed stride orientations and nested `bits_va` / `color_table_va` fields.

CI then downloads the immutable Z3 #115 artifact `18297574775` from run
`52889990951` / commit `055b8e72161f93a0828a23f649073c341f47e46e`, emits Mode C
and Mode D variants for UP64 and UP32, checks emitted Wasm, and compares two
executions against a deterministic mock TLB. The evidence is labelled
`generated_code_and_mock_tlb_parity_only`; it is not live Linux integration or
a guest performance claim.

All compilation, LLVM inspection, validation and Wasm disassembly run in
GitHub Actions. This frontend artifact is structural input for Z3's inline
emitter; it is not itself a D FastMem hit or a live Linux integration result.
