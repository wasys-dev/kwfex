# Z2 `#112` D-Mode + 9-Arm Live ABI 10 Linux Consumer Plan

Status: **Consumer adapter & contract self-check wired onto `#112` (`abi10_inline_d_bridge.mjs`, `run_abi10_matrix_9arm.mjs`, `test_inline_d_bridge_contract.mjs`) — awaiting passing pinned `C2 #118` kernel artifact for live Wine Mode D acceptance (`liveWineModeDAccepted: false`)**. All existing Mode B live jobs (`18301139242`, `18302406876`) stay intact and unchanged.

## 1. Verified Pinned Upstream Artifacts
| Component | Source / PR | Artifact ID | Key Verified Contract |
|---|---|---|---|
| Vanilla Wine 11.0 `wow64` bundle | `#91` (`52817083327`) | `18270370386` | `wine-opt.ext4` `sha256:97096ada...`, `debian.erofs` `b70e8f6c...`, `unkernel.wasm` `e3d76c07...` |
| Stock ABI 10 UP64 `kernel64.wasm` | `#86` (`52771126678`) | `18250663215` | `sha256:53248a26...` |
| `#112` Verified GREEN Mode B (Wine 11.0 + `GE-Proton11-20`) | `#112 @ 0bb32f53` (`52895116776`) | `18301139242` / `18302406876` | `4/4` jobs green + `Adapter checks 52895116792`; `kernel64.wasm`: `18302750794` (`liveD=false`) |
| `H3 #111` Stage 1+2 (`THUNK-FAULT-RESTART-1231`) | `#111 @ c61fd64b` (`52885294758`) | `18296248730` | `dispatchDetailed()`, exact clipped-span preflight/staging |
| `H3 #111` `GE-Proton11-20` multi-TU Wasm | `#111 @ 130522b5` | `18299958704` | `imports=[]`, `copied_bytes=150020`, verified live Mode B (`18302406876`) |
| `H3 #111` Wine 11.0 Mode C / `D0` / `D2` / `D4` / `Z3E` | `#111 @ e75803f3` (`52908545686`) | `18305983613` | `sha256:fc93536f...`, `kwfex_guestva_backing.mem`, `kwfex_z3e_{blend_8888,solid_32,copy_rect_32}` (`v32` pending `H3`) |
| `C1 #114` `GE-Proton11-20` `win32u.so` pair | `#114 @ 96267c7d` (`52880690426`) | `18296263967` | Stock `8ac3e8b5...`, Z2-modified `a7912af7...` |
| `Z3 #113` `GE-Proton11-20` writable overlay | `#113 @ 22b3de4b` (`52880264292`) | `18294957493` / `18295665170` | `proton-x64-data.img.zst` (strictly separate from vanilla Wine 11.0 `wow64`) |
| `Z3 #115` generic inline D / `E` emitter | `#115 @ 5cf6e771` (`52907795003`) | `18306502647` | `sha256:a164bbe6...`, `copy_b2p`/`copy_p2b`, 49 GuestVA ops, atomic `store_u128`, `--emit-page-slice` |
| `C2 #118` live `kwemu` TLB binding | `#118 @ 5f839812` (`52918799441`) / `b6efdebe` (`52921351640`) | `18311096661` *(timing-fix pending)* | 4/4 live ABI 10 Linux VMs (`146/146`, `readHits=2648`, `writeHits=559`, `codeFlagDirectWriteViolations=0`); `kwfex_guestva_backing.mem`, `kwfex_inline_layout_value_v1(0..16)`, `u64()` wire bits |

## 2. Exact `C2 #118` & Amendment V1.1 Alignment (`abi10_inline_d_bridge.mjs`)
- **Backing memory import**: **`kwfex_guestva_backing.mem`** (exact match to `C2 #118 @ b6efdebe`'s `host_dispatch.mjs` / `emit_profile.mjs`).
- **Fresh instance per call**: prevents any CPU base or backing-memory view from surviving dispatch unwind, page fault, or re-entry.
- **Unsigned `u64()` wire bits**: wraps `kwfex_inline_layout_value_v1(0..16)`, TLB bases, and `load_u64`/`kwfex_inline_stats` via `BigInt.asUintN(64, v)`.
- **Fail-closed Amendment V1.1 binary attestation**: parses actual Wasm `import`/`memory`/`export`/`data` sections — accepts ONLY `(backingMemIdx=0, privateMemIdx=1)` local-private OR `(privateMemIdx=0, backingMemIdx=1)` imported-private, 0 active data segments on backing memory, exact `memory64`/shared/min/max match.
- **`TIMING-ROUTE-1231-1511` parity guard (`assertComparableArmStats`)**: fails closed on any `dispatchAttempts`, `wasmBlendCommits`, `variant8888`, or `variant32` mismatch (catching `23 vs 151` bugs!), any `codeFlagDirectWriteViolations > 0`, or any `x86FallbackCalls > 0`.
- **Safe `v32` handling for `Z3E`**: `H3 #111 @ e75803f3` exports `kwfex_z3e_blend_8888` only; `abi10_inline_d_bridge.mjs` cleanly returns `KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED` (`reason: "z3e_missing_blend_32"`) until `H3` adds `kwfex_z3e_blend_32`.

## 3. 9-Arm Live ABI 10 Linux Matrix (`run_abi10_matrix_9arm.mjs`)
| Arm | Group | Description | `liveD` | `ceilingOnly` |
|---|---|---|---|---|
| `A_stock_kwemu` | `A` | Unmodified `win32u.so` + stock `kernel64.wasm` | `false` | `false` |
| `B_mixed_staging` | `B` | Chunked Mixed MM staging into zero-import Stage 1 Wasm | `false` | `false` |
| `C_checked_gva` | `C` | Per-access checked GuestVA Wasm (Mode C baseline) | `false` | `false` |
| `D0_inline_no_mru` | `D0` | Inline paged FastMem D directly on `kwemu` TLB (no MRU) | `true` | `false` |
| `D2_inline_mru2` | `D2` | Inline paged FastMem D (`--mru-read-slots 2`) | `true` | `false` |
| `D4_inline_mru4` | `D4` | Inline paged FastMem D (`--mru-read-slots 4`) | `true` | `false` |
| `E_page_chunked_hoisted` | `E` | Group E Z3-emitted hoisted page-slice loop | `true` | `false` |
| `F_private_wasm_scalar` | `F_scalar` | Pure private-memory Wasm ceiling (`-O2` scalar) | `false` | `true` |
| `F_private_wasm_simd` | `F_simd` | Pure private-memory Wasm ceiling (`-O2 -msimd128`) | `false` | `true` |

## 4. Explicit Non-Claims
- `test_inline_d_bridge_contract.mjs` is `contract_and_mock_tlb_only` (`liveLinuxIntegration: false`, `liveWineModeDAccepted: false`).
- Actual live Wine 11.0 / `GE-Proton11-20` Mode D acceptance requires a passing pinned `C2 #118` kernel artifact booted on ABI 10 Linux with clean `halt 0`.
