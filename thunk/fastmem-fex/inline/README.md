# Inline Paged FastMem (D) + Checked Slow Path (C) Emitter (`thunk/fastmem-fex/inline/`)

Pure MIT, zero-dependency Wasm-to-Wasm rewriter derived from frozen `#92 @ 0edab6353ebd22477ebb108de4b6d5d0e436b138` (`guestva_rewriter.mjs`), implementing **Mode D** (real inline paged FastMem on `kwemu`'s existing TLB layout with **Mode C** checked slow edges) from the **same marked raw input** (`#92` raw input or `C1` marked ordinary-C Wasm).

- **Algorithms referenced (zero GPL copied into MIT)**:
  - `wasys-dev/wafex @ 5caeb7a9` (MIT): `BranchOps.cpp:~1247` (`EmitInlinePageTranslate`), `IRCompiler.cpp:~2529/~7064` (prologue hoisting, tag check).
  - `pithings/unkernel @ 242405bb` (`src/emu/kwemu.zig`, `src/emu/jitcore.zig`): TLB entry `{ tag: u64, add: u64 }` (16 B), `dtlb_n=16384`, `page_shift=12`, `code_flag=1<<63` (never masked off to admit writes!).
- **Memory-index safety**:
  - When private memory is defined locally (Section 5), WebAssembly places imported `kwfex_guestva_backing.mem` at `memidx=0` and the emitter **explicitly rewrites every private memory operand, `memory.size`/`grow`/`init`/`copy`/`fill`, active data segment (`flags=0 -> flags=2`), and memory export to `memidx=1`**.
  - When private memory is already imported at `memidx=0`, `kwfex_guestva_backing.mem` is appended at `memidx=1`.
  - A strict post-emit verifier rejects any module with active data segments on backing, exports on backing, raw unguarded backing accesses, or remaining `kwfex_guestva_raw.mem` imports before instantiation.
- **Evidence label**: Standalone CI tests in this directory are **`generated-code & mock-TLB parity`** ONLY (NOT live Linux D integration — `C2` owns the live Linux gate).
