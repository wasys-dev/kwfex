# kwfex FastMem Core Convergence Map (`agy/fastmem-core-converge`)

> **Status**: Increment 1 — Single-tree production core extraction (`v8_mock_tlb_only`, `liveLinuxIntegration: false` for the standalone unit/core tier).
> **Rule**: Zero external cross-PR artifact downloads, zero `env.*` imports in core runtime, zero GPL copied into MIT. All 6 Codex Draft PRs (`#111`, `#112`, `#115`, `#116`, `#117`, `#118`) were inspected strictly read-only via `git`.

## 1. Sprawl Baseline vs Converged Core

| Source Draft PR | Branch | Files Changed | Insertions | Role | Disposition |
|---|---|---|---|---|---|
| `#111` | `codex/h3-wine-win32u-wasm` | 77 | 60,335 | Wine 11.0 / GE-Proton `dibdrv` Wasm + `KPF1`/`KDF1` contracts | **Contracts kept** (`kwfex_dibdrv_{prim,driver}_contract_v1.h`); standalone bridge probes & duplicated glue dropped from core |
| `#112` | `codex/z2-wine-win32u-thunk` | 55 | 17,288 | Live ABI 10 Linux Wine 11.0 / GE-Proton vtable M1 harness | **Reference live harness** (stays external to `core/`; consumes `core/contracts/` + converged artifacts next) |
| `#115` | `codex/z3-fastmem-inline` | 153 | 97,659 | Inline paged FastMem emitter + TLB layouts + M2/M3 experiments | **Emitter + TLB layouts kept** (`guestva_inline_emitter.mjs`, `tlb_layout{,_up32}_v1.json`); 100+ one-off crypto/filter/microbench scripts dropped from core |
| `#116` | `codex/c1-fastmem-frontend` | 31 | 15,287 | LLVM 22 `addrspace(1)` lowering + auto-hoist + auto-SIMD pass | **Pass + raw builder kept** (`GuestVaLowering.cpp`, `build_raw_guestva_hoisted.mjs`); diagnostic `.ll`/reject corpus stays in C1 test tier |
| `#117` | `codex/c2-fastmem-kwemu-inline` | 97 | 26,003 | Live `kwemu` ABI 10 integration & M2 FreeType live client | **Runtime contract unified** into `core/fastmem-runtime/host_tlb_runtime.mjs` + `core/contracts/kwfex_fastmem_tlb_contract_v1.h` |
| `#118` | `codex/c3-guestva-compare` | 14 | 9,387 | Trace schema validators & A/B comparison harnesses | **Schemas kept as external CI gate** (not duplicated in `core/`) |
| **Total 6 PRs** | — | **427** | **225,959** | Cross-PR artifact-pinned sprawl | **Converged `core/` builds from source in 1 tree (~12k lines, ~95% reduction)** |

## 2. Production Core Directory Layout (`core/`)

```text
core/
├── contracts/                         # Pure MIT, zero raw pointers, _Static_assert x86-64/wasm64/wasm32
│   ├── kwfex_dibdrv_prim_contract_v1.h    # KPF1 (192 B) from #111
│   ├── kwfex_dibdrv_driver_contract_v1.h  # KDF1 (128 B) from #111
│   ├── kwfex_fastmem_tlb_contract_v1.h    # Authoritative DTLB & fault-code contract (-1..-7)
│   ├── tlb_layout_v1.json                 # UP64 memory64 layout from #115
│   └── tlb_layout_up32_v1.json            # UP32 wasm32 layout from #115
├── guestva-llvm/                      # Reusable LLVM 22 addrspace(1) lowering + auto-hoist + SIMD pass
│   ├── GuestVaLowering.cpp                # From #116 (built directly from source)
│   ├── build_pass.sh                      # Reproducible clang++-22 + llvm-config-22 builder
│   └── build_raw_guestva_hoisted.mjs      # Converts __kwfex_gva_raw_* imports -> kwfex_guestva_raw.mem
└── fastmem-runtime/                   # Self-contained inline paged FastMem runtime
    ├── guestva_rewriter.mjs               # Wasm binary section helpers (from 0edab635)
    ├── guestva_inline_emitter.mjs         # Lowers kwfex_guestva_raw.mem -> inline DTLB UP64/UP32 (from #115)
    ├── host_tlb_runtime.mjs               # Zero-dep ES module host TLB (prebind/COW/code-flag/stats)
    ├── e2e_kernel.c                       # Ordinary addrspace(1) C kernel + atomic preflight check
    └── test_core_e2e.mjs                  # Single-tree UP64 + UP32 E2E parity & fault-isolation test
```

## 3. Convergence & Deprecation Sequence

1. **Increment 1 (this PR)**: Land single-tree `core/` (`contracts` + `guestva-llvm` + `fastmem-runtime`) built and verified end-to-end in ONE CI job (`.github/workflows/agy-fastmem-core-converge.yml`) with **ZERO cross-PR artifact IDs**.
2. **Increment 2 (live ABI 10 wire-up)**: Point `#112` (`z2-wine-win32u-thunk`), `#117` (`c2-fastmem-kwemu-inline`), and the new coarse-grained pipeline PR (`agy/coarse-pipeline-thunk`) directly at `core/` headers and freshly-built `libKwfexGuestVaFrontend.so` + `guestva_inline_emitter.mjs` — retiring all pinned artifact IDs (`18363321506`, `18381164727`, `18385754368`, etc.).
3. **Increment 3 (PR consolidation)**: Close/archive superseded experimental microbenchmark/probe branches once live ABI 10 CI passes directly off `core/`, keeping full history in git tags.

## 4. License & Provenance Boundary

- **MIT (`core/`)**: All contracts, LLVM pass glue, FastMem emitter/rewriter, host TLB runtime, and E2E test harness.
- **Zero GPL / zero Wine LGPL** copied into `core/`. Upstream LGPL-2.1+ (`Wine 11.0`, `GE-Proton11-20`) and FreeType/zlib/libpng sources remain cleanly fetched/compiled in their dedicated upstream-library pipelines.
- **Honest evidence labeling**: Standalone `test_core_e2e.mjs` runs against `host_tlb_runtime.mjs` and is strictly labeled `v8_mock_tlb_only` (`liveLinuxIntegration: false`).
