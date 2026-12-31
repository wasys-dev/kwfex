# Z2 `#112` D-Mode + Matched `GE-Proton11-20` Consumer Integration Plan

Status: **Staged locally in scratch (NOT pushed while `668ebd72` finishes CI)**. Zero local execution.

## 1. Verified Pinned Upstream Artifacts Ready to Consume
| Component | Source / PR | Artifact ID | Key Verified Contract |
|---|---|---|---|
| Vanilla Wine 11.0 `wow64` bundle | `#91` (`52817083327`) | `18270370386` | `wine-opt.ext4` `sha256:97096ada...`, `debian.erofs` `b70e8f6c...`, `unkernel.wasm` `e3d76c07...` |
| Stock ABI 10 UP64 `kernel64.wasm` | `#86` (`52771126678`) | `18250663215` | `sha256:53248a26...` |
| `H3 #111` Stage 1+2 (`THUNK-FAULT-RESTART-1231`) | `#111 @ c61fd64b` (`52885294758`) | `18296248730` | `dispatchDetailed()`, exact clipped-span preflight/staging |
| `H3 #111` Wine 11.0 Mode C/D (`primitives.c`) | `#111 @ f1e060f3` (`52891633927`) | `18299970527` | `checks=122`, `8/8` cases (incl. scattered 5-page DIBs), `liveLinuxIntegration=false` |
| `H3 #111` `GE-Proton11-20` multi-TU Wasm | `#111 @ f1e060f3` (`52891633927`) | `18299542156` | `C1 #114` `matches=7 diffs=0` |
| `C1 #114` `GE-Proton11-20` `win32u.so` pair | `#114 @ 96267c7d` (`52880690426`) | `18296263967` | Stock `8ac3e8b5...`, Z2-modified `a7912af7...` |
| `Z3 #113` `GE-Proton11-20` writable overlay | `#113 @ 22b3de4b` (`52880264292`) | `18294957493` / `18295665170` | `proton-x64-data.img.zst` (`amd64`+`i386` deps + `/home/user/.kw-wine/proton-x86_64`) |
| `Z3 #115` generic inline D emitter | `#115 @ 055b8e72` (`52889990951`) | `18297574775` | `C2-KWEMU-TLB-BINDING-V1.md` aligned (`--backing-shared`, `--hoist-mru`) |
| `C2` live `kwemu` TLB binding | `codex/c2-fastmem-kwemu-inline` | (pending `C2` CI) | `x64.St.m -> Cpu`, build-derived `tlb_r_off`/`tlb_w_off`, `code_flag = 1<<63` unmasked |

## 2. Clean 4-Mode Counter Separation (`stock` / `B` / `C` / `D`)
- **Mode A (`stock`)**: unmodified `win32u.so` (`x86_stock_calls`).
- **Mode B (`mixed_staged`)**: chunked Mixed MM staging into zero-import Stage 1 (`mixedStagingCalls`, `wasmCopiedBytes`, `wasmBlendCommits`).
- **Mode C (`checked_gva`)**: per-access checked GuestVA Wasm (`cCheckedLoads`, `cCheckedStores`, `wasmBlendCommits`).
- **Mode D (`inline_paged_fastmem`)**: direct `kwemu` TLB hits on noncontiguous 4 KiB pages (`inlineReadHits`, `inlineWriteHits`, `codePageSlowWrites`, `crossPageSlowOps`, `slowPathFills`, `mruHits`, `wasmBlendCommits`).
- **Shared invariants across B, C, D (`THUNK-FAULT-RESTART-1231`)**:
  - `x86FallbackCalls == 0` for every accepted call; `wasmBlendCommits == 1` per logical call.
  - Genuine required `error.PageFault` (source read OR destination read/write) unwinds BEFORE reply registers or RIP advance, preserves all CPUID request GPRs, correlates by `(s.m.pgd, rip, reqVa)`, and restarts cleanly after Linux `handle_mm_fault`.
  - Code-marked writes (`code_flag = 1 << 63`) NEVER become direct D hits.
  - Vanilla Wine 11.0 `wow64` and `GE-Proton11-20` remain strictly separated (SHA-gated by `run_proton_ge11_20.mjs`).

## 3. Next Steps Once `668ebd72` Locks GREEN
1. Push `run_proton_ge11_20.mjs` + `proton-ge11-20-live` CI job (isolated from vanilla Wine 11.0 `wow64`).
2. Integrate `C2`'s live `kwemu` TLB binding + `H3`'s Mode C/D Wine DIB `.wasm` (`18299970527` or successor using `C1 #116` LLVM lowering) without forking `C2`'s resolver.
