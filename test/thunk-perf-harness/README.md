# Shared CPU-Side Thunk Performance & Evidence Harness (Z2)

> **Policy**: `GAME-THUNKS-20261230.md` (`2026-12-31 06:57 + 06:59 CST` user override).
> - **NO GPU / Vulkan-wrapper benchmark suite** (browser-backed WebGPU is excluded from x86-replacement perf claims).
> - **NO Group D** (bounded translation reuse remains gated/disabled until live CPU-side parity + observed resolver cost justify proposing it).
> - **NO cross-architecture comparison** (`proton-arm64`/FEX vs `wow64`/`proton-x86_64`/kwemu fail closed).

## Files

- `schema-and-guards.mjs` — comparison arms (`A`, `A0`, `B`, `C`, gated `D`), mandatory provenance fields, fail-closed guards (`ERR_CROSS_ARCH_MIX`, `ERR_MISMATCHED_CONTROL`, `ERR_NOSOUND_AUDIO_CLAIM`, `ERR_SWIFTSHADER_PERF_CLAIM`, `ERR_GPU_WRAPPER_SCOPE`, `ERR_MARSHALLING_ONLY_CLAIM`, `ERR_GROUP_D_UNGATED`).
- `stats-and-gate.mjs` — interleaved trial ordering check, exact raw-trial preservation, `p50`/`p95` deltas, honest regression flagging, transaction/displacement accounting, and structured `decisionGate` report.
- `parse-artifacts.mjs` — read-only parsers for frozen `#96` (MM/GuestVA transport), `#98` (FTEQW D3D11 WebGPU/SwiftShader cost decomposition), and `#94` (optional D3D9 device workaround control).
- `analyze-real-artifacts.mjs` — CLI generating `baseline-report.json` + `baseline-report.md` inside Actions CI.
- `test-thunk-perf-harness.mjs` — `node --test` unit suite covering all negative guards, stats, regression reporting, and parsers.

## Integration for `C2` (`zlib::uncompress` live) and `C3`/`Z3` (official page)

1. Emit per-trial JSON records with required provenance fields (`arm`, `workloadKind`, `workloadId`, `wineFlavour`, `unixElfArch`, `icdPath`, `icdArch`, `cpuWidth`, `rendererClass`, `perfClaimAllowed`, `deviceWorkaroundFlags`, `displaced_x86_work_class`).
2. Keep `#94` workaround flags identical across comparison arms.
3. Run `analyzeMatchedComparison({ control, candidate, trials, parityPassed, resolverOverheadMs, replacedX86Ms })` strictly in GitHub Actions CI.
