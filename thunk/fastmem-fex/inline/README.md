# Inline Paged FastMem (D) + Checked Slow Path (C) Emitter (`thunk/fastmem-fex/inline/`)

Pure MIT, zero-dependency Wasm-to-Wasm rewriter derived from frozen `#92 @ 0edab6353ebd22477ebb108de4b6d5d0e436b138` (`guestva_rewriter.mjs`), implementing **Mode D** (real inline paged FastMem on `kwemu`'s existing TLB layout with **Mode C** checked slow edges) from the **same marked raw input** (`#92` raw input or `C1` marked ordinary-C Wasm). Aligned with `C2-KWEMU-TLB-BINDING-V1.md`.

- **Algorithms referenced (zero GPL copied into MIT)**:
  - `wasys-dev/wafex @ 5caeb7a9` (MIT): `BranchOps.cpp:~1247` (`EmitInlinePageTranslate`), `IRCompiler.cpp:~2529/~7064` (prologue hoisting, tag check, optional intra-loop MRU fast-path).
  - `pithings/unkernel @ 242405bb` (`src/emu/kwemu.zig`, `src/emu/jitcore.zig`): TLB entry `{ tag: u64, add: u64 }` (16 B), `dtlb_n=16384`, `page_shift=12`, `code_flag=1<<63` (never masked off to admit writes!).
- **Configurable backing-memory & private-memory binding (`C2-KWEMU-TLB-BINDING-V1.md`)**:
  - Layout JSON / CLI flags support `backing_import_module`, `backing_import_name`, `backing_shared`, `backing_min_pages`, `backing_max_pages` (required when `backing_shared: true`), plus optional `--private-memory-import mod.name`.
  - When private memory is defined locally (Section 5), WebAssembly places imported backing memory at `memidx=0` and the emitter **explicitly rewrites every private memory operand, `memory.size`/`grow`/`init`/`copy`/`fill`, active data segment (`flags=0 -> flags=2`), and memory export to `memidx=1`**.
  - When private memory is imported (`--private-memory-import mod.name`), private stays at `memidx=0` and backing memory is appended at `memidx=1`.
  - A strict post-emit verifier asserts backing import module/name, `memory64`/`wasm32` width, `shared` flag, and rejects active data segments on backing, exports on backing, raw unguarded backing accesses, or remaining `kwfex_guestva_raw.mem` imports before instantiation.
- **Supported GuestVA ops (49 total — 100% of Wasm SIMD 1.0 memory ops)**:
  - 12 integer loads + 7 integer stores (exact `#92` contract).
  - 4 scalar FP ops: `f32.load`, `f64.load`, `f32.store`, `f64.store` using bit-preserving IEEE-754 reinterpret (`f32.reinterpret_i32` / `f64.reinterpret_i64` / `i32.reinterpret_f32` / `i64.reinterpret_f64`) on C slow edges (zero new resolver imports).
  - All 22 Wasm SIMD 1.0 memory ops (emitted on demand — non-SIMD modules stay non-SIMD):
    - `v128.load` (`0xfd 0x00`) & `v128.store` (`0xfd 0x0b`) with inline paged FastMem D + N-slot MRU hit (`(va + 15) >> 12 == va >> 12`, unmasked `code_flag=1<<63`) + checked C slow edge via two `i64` calls (zero new imports).
    - All 20 `clang -O2 -msimd128` sub-16B loads & lane ops (`load{8x8,16x4,32x2}_{s,u}`, `load{8,16,32,64}_splat`, `load{32,64}_zero`, `load{8,16,32,64}_lane`, `store{8,16,32,64}_lane`) lowered via exact-span `ld_u{8,16,32,64}` / `st_u{8,16,32,64}` + pure register-only SIMD ops (inheriting full MRU, unmasked `code_flag`, `ST_COW_RO`, cross-page, and verifier protection!).
  - 4 bulk ops (emitted on demand): GuestVA `memory.fill` (`0xfc 0x0b`) and `memory.copy` (`0xfc 0x0a`: guest->guest overlap-safe, private->guest, guest->private) with page-chunked inline fast loops across scattered noncontiguous pages (falling back cleanly to checked `ld_u8`/`st_u8` loops on fault/`code_flag`/miss; up-front 64-bit wrap `ST_OVERFLOW`).
  - Atomics (`0xfe`): explicitly audited — GuestVA atomics reject fail-closed (`REJECT_UNSUPPORTED_ATOMIC_GUESTVA`) and any raw atomic targeting backing memory is rejected by the post-emit verifier (`VERIFY_BACKING_ATOMIC`).
- **Optional `--hoist-mru` intra-loop N-slot read (`--mru-read-slots 1|2|4`, default `2`) + 1-slot write same-page fast-path**:
  - 2-slot read MRU eliminates 2-stream `src`/`dst` page ping-pong on pixel/copy loops (99.88%+ on real Wine 11.0 5-format DIBs); `--mru-read-slots 4` eliminates ping-pong on 3/4-stream loops (e.g., indexed-palette `blend_rects_8`).
  - Preserved across provably pure GuestVA leaf stubs (containing only `memidx=1` loads/stores + numeric/local ops, e.g., `C1 #116` `$f0..$f5` and `H3 #111` `__kwfex_gva_raw_*`); invalidated immediately before every other `call`, `call_indirect`, bulk op, slow-path exit, wrapper entry, and wrapper exit.
- **End-to-end `C1 #116` integration (`test_c1_frontend_parity.mjs`)**: CI downloads pinned `C1 #116` (`18298883939`, `guestva-marked.wasm` `sha256:7073db184a7e...`) read-only, emits Mode C + Mode D (`UP64`, `UP32`, `--backing-shared`, `--hoist-mru`), validates all binaries, and verifies cold/warm/code-flag mock-TLB parity (zero C1 source copied into Z3).
- **Evidence label**: Standalone CI tests in this directory are **`generated-code & mock-TLB parity`** ONLY (NOT live Linux D integration — `C2` owns the live Linux gate).
