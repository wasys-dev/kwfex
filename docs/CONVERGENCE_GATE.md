# kwfex PR Convergence & Legacy Retirement Runbook (`docs/CONVERGENCE_GATE.md`)

> **Guardrail**: Do **NOT** modify, close, or force-push any Codex Draft PR (`#111`, `#112`, `#115`, `#116`, `#117`, `#118`) until the user explicitly approves merging `#119` + `#120` + `#121` and archiving superseded branches.

## 1. Gate Criteria & Verified Green Evidence

All three converged Draft PRs are **green on GitHub Actions CI**:

| PR | Branch | Verified CI Run | Artifact ID | Key Verified Evidence |
|---|---|---|---|---|
| **`#119`** | `agy/fastmem-core-converge` | `53220791940` (`33e20323`) | `18434121573` | **6/6 single-tree layers GREEN**: `AGY_CORE_CONVERGE_E2E=PASS` (UP64+UP32), `AGY_WINE_KPF1_CORE=PASS` (`pixel_math_changes=0`), **`AGY_WINE_DIBDRV_E2E=PASS` (`6/6` Wine 11.0 TUs, `kpf1_calls=13`, `trap_hits=0`, `env_imports=0`)**, `AGY_FT_CORE=PASS` (`64/64` ASCII glyphs), `SIMD_GATES=PASS` (`inner_vec_calls=0`, `i16x8=158>=150`), `AGY_CORE_SDK=PASS`, `AGY_CONVERGENCE_GATE=PASS` (**`35 files / 17,814 lines` = `92.1%` line reduction**, `cross_pr_refs=0`) |
| **`#120`** | `agy/real-app-wine-profile` | `53218180723` (`d5bbc1b0`) | `18432773655` | **3-arm live ABI 10 Linux Wine 11.0 GREEN** (`3/3` clean VM halts): `desktop_doc_app` `coarse_kaz1` **`27.56 -> 7.55 ms` (`3.65×` faster, exact parity)**; `game2d_loop_app` `coarse_kbt1` **`61` calls (vs `1,882`)**, `boundary_ms=0.2276ms` (`0.397 μs/call`), `p95` `11.43 -> 8.57ms` (`1.33×`), `-216ms` (`35%`) guest execution eliminated |
| **`#121`** | `agy/coarse-pipeline-thunk` | `53220931972` (`ec77b920`) | `18432998564` | **`KTX1` (gray + ClearType LCD + `KTB1` 20-line batch) + `KAD1+KAB1+KAZ1` (`zlib 1.3.1` + `libpng 1.6.44`) + `KBT1` (`SCROLL_SELF`, `PREMUL_ALPHA` + `CONST_ONLY` + `TRUNC255`, `SKIP_INIT_READ`, `bgra64_simd_vs_scalar=1.38×`)** all `env_imports=0` with `coarse-manifest.json` |

### Zero-Collision Merge Order (Post-User Approval)
1. **Merge `#119`** (`agy/fastmem-core-converge`) first — establishes `core/` contracts, LLVM pass, FastMem runtime, Wine `KPF1` + `6/6` `dibdrv` `KDF1`, FreeType 2.13.3, SDK (`createKwfexCoreSdk` + `loadCoarseManifest`), and convergence gate.
2. **Merge `#121`** (`agy/coarse-pipeline-thunk`) second — adds `KTX1`/`KTB1`/`KAD1`/`KAB1`/`KAZ1`/`KBT1` coarse pipelines with zero file overlap against `core/`.
3. **Merge `#120`** (`agy/real-app-wine-profile`) third — live ABI 10 Linux Wine 11.0 3-arm real-app profiler consuming `#119` + `#121`.
4. Only after user approves and all three merge cleanly, execute Section 2 to archive `#111/#112/#115/#116/#117/#118`.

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
