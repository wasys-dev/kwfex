# kwfex PR Convergence & Legacy Retirement Runbook (`docs/CONVERGENCE_GATE.md`)

> **Guardrail**: Do **NOT** modify, close, or force-push any Codex Draft PR (`#111`, `#112`, `#115`, `#116`, `#117`, `#118`) until the user explicitly approves merging `#119` + `#120` + `#121` and archiving superseded branches.

## 1. Gate Criteria Before Any Legacy PR Retirement

All three converged Draft PRs must report green CI:
1. **PR `#119` (`agy/fastmem-core-converge`)**:
   - `AGY_CORE_CONVERGE_E2E=PASS` (UP64 + UP32)
   - `AGY_WINE_KPF1_CORE=PASS` (verbatim upstream Wine 11.0 `primitives.c`, `pixel_math_changes=0`)
   - `AGY_FT_CORE=PASS` (64/64 ASCII glyphs, FreeType 2.13.3 FTL, zero guest backfill)
   - `AGY_CORE_SDK=PASS` (tamper rejection + shared host telemetry)
   - `AGY_CONVERGENCE_GATE=PASS` (`env_imports=0`, `wasi_imports=0`, `cross_pr_refs=0`, `>92%` line reduction vs `225,959`)
2. **PR `#120` (`agy/real-app-wine-profile`)**: Live ABI 10 Linux Wine 11.0 real-app Amdahl report (`desktop_doc_app`, `game2d_loop_app`, `asset_pack_app`) verified with exact SHA-256 parity.
3. **PR `#121` (`agy/coarse-pipeline-thunk`)**: `KTX1` (gray + ClearType LCD), `KAD1` (`zlib 1.3.1` + `libpng 1.6.44` single + `KAB1` batch), and `KBT1` (SIMD128 `i16x8` sprite batch) green with `coarse-manifest.json`.

## 2. Ordered Retirement Sequence (Post-User Approval)

| Step | Legacy PR | Branch | Action After `#119`/`#120`/`#121` Merge | Preserved In |
|---:|---|---|---|---|
| 1 | `#116` | `codex/c1-fastmem-frontend` | Tag `archive/pr116-c1-frontend`, close Draft PR | `core/guestva-llvm/` + `core/wine-thunk/` |
| 2 | `#115` | `codex/z3-fastmem-inline` | Tag `archive/pr115-z3-inline`, close Draft PR | `core/fastmem-runtime/` + `core/freetype-thunk/` + `#121` coarse pipelines |
| 3 | `#111` | `codex/h3-wine-win32u-wasm` | Tag `archive/pr111-h3-win32u`, close Draft PR | `core/contracts/kwfex_dibdrv_{prim,driver}_contract_v1.h` |
| 4 | `#118` | `codex/c3-guestva-compare` | Keep trace schemas as optional external validator; tag & close Draft PR if migrated | External CI gate (referenced, not duplicated in `core/`) |
| 5 | `#117` | `codex/c2-fastmem-kwemu-inline` | Switch live `kwemu` ABI 10 job to consume `kwfex-agy-core-bundle` directly; tag & close Draft PR | `core/contracts/kwfex_fastmem_tlb_contract_v1.h` + `core/sdk/index.mjs` |
| 6 | `#112` | `codex/z2-wine-win32u-thunk` | Switch live Wine 11.0 / GE-Proton11-20 jobs to consume `kwfex-agy-core-bundle` + `#120` real-app profiler; tag & close Draft PR | `#120` + `core/wine-thunk/` |

## 3. Zero-Regression Checklist

- Keep **Wine 11.0** (`db11d0fe`) and **GE-Proton11-20** (`1d4d61c6`) reported strictly separately.
- Keep standalone V8 harness outputs labeled `v8_mock_tlb_only` (`liveLinuxIntegration: false`).
- Keep zero GPL and zero upstream LGPL/FTL source tarballs committed inside `core/`.
- Reject any PR that re-introduces pinned cross-PR `actions/artifacts/<id>` downloads (enforced by `core/sdk/verify_convergence_gate.mjs`).
