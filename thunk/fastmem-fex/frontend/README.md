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
and explicit memory-index-1 scalar integer loads/stores. The temporary marker
imports are absent from the final module.

All compilation, LLVM inspection, validation and Wasm disassembly run in
GitHub Actions. This frontend artifact is structural input for Z3's inline
emitter; it is not itself a D FastMem hit or a live Linux integration result.
