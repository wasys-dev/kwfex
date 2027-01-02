# kwfex FastMem Core Convergence Map (`agy/fastmem-core-converge`)

> **Status**: Review-ready Increment 11 — Unified **6-layer** single-tree production core (`core/build_all_core.sh` -> `core-manifest.json` + `kwfex-agy-core-bundle-${{ github.sha }}`; standalone tests honestly labeled `v8_mock_tlb_only`, `liveLinuxIntegration: false`).
> **Footprint**: **`35 files, ~17.9k lines`** (**`>92.0%` line reduction** vs `427 files / 225,959 lines` across 6 legacy Draft PRs).
> **Rule**: Zero external cross-PR artifact downloads, zero `env.*`/`wasi_*` imports in core runtime, zero GPL/LGPL copied into MIT. All 6 Codex Draft PRs (`#111`, `#112`, `#115`, `#116`, `#117`, `#118`) were inspected strictly read-only via `git`.

## 1. Sprawl Baseline vs Converged Core

| Source Draft PR | Branch | Files Changed | Insertions | Role | Disposition |
|---|---|---|---|---|---|
| `#111` | `codex/h3-wine-win32u-wasm` | 77 | 60,335 | Wine 11.0 / GE-Proton `dibdrv` Wasm + `KPF1`/`KDF1` contracts | **Contracts kept** (`kwfex_dibdrv_{prim,driver}_contract_v1.h`); standalone bridge probes & duplicated glue dropped from core |
| `#112` | `codex/z2-wine-win32u-thunk` | 55 | 17,288 | Live ABI 10 Linux Wine 11.0 / GE-Proton vtable M1 harness | **External live harness** (consumes `kwfex-agy-core-bundle`) |
| `#115` | `codex/z3-fastmem-inline` | 153 | 97,659 | Inline paged FastMem emitter + TLB layouts + M2/M3 experiments | **Emitter + TLB layouts + minimal FTL config kept**; 100+ one-off crypto/filter/microbench scripts dropped from core |
| `#116` | `codex/c1-fastmem-frontend` | 31 | 15,287 | LLVM 22 `addrspace(1)` lowering + auto-hoist + auto-SIMD pass | **Pass + raw builder + Wine extractor/preflight kept**; diagnostic `.ll`/reject corpus stays in C1 test tier |
| `#117` | `codex/c2-fastmem-kwemu-inline` | 97 | 26,003 | Live `kwemu` ABI 10 integration & M2 FreeType live client | **Runtime contract unified** into `core/fastmem-runtime/host_tlb_runtime.mjs` + `core/wine-thunk/resident_thunk_dispatcher.mjs` |
| `#118` | `codex/c3-guestva-compare` | 14 | 9,387 | Trace schema validators & A/B comparison harnesses | **Schemas kept as external CI gate** (not duplicated in `core/`) |
| **Total 6 PRs** | — | **427** | **225,959** | Cross-PR artifact-pinned sprawl | **Converged `core/` builds all 6 layers in 1 tree (`35 files, ~17.9k lines, >92% reduction`)** |

## 2. Production Core Directory Layout (`core/`)

```text
core/
├── build_all_core.sh                  # Unified 4-layer orchestrator -> core-manifest.json
├── contracts/                         # Pure MIT, zero raw pointers, _Static_assert x86-64/wasm64/wasm32
│   ├── kwfex_dibdrv_prim_contract_v1.h    # KPF1 (192 B)
│   ├── kwfex_dibdrv_driver_contract_v1.h  # KDF1 (128 B)
│   ├── kwfex_fastmem_tlb_contract_v1.h    # Authoritative DTLB & fault-code contract (-1..-7)
│   ├── tlb_layout_v1.json                 # UP64 memory64 layout
│   └── tlb_layout_up32_v1.json            # UP32 wasm32 layout
├── guestva-llvm/                      # Reusable LLVM 22 addrspace(1) lowering + auto-hoist + SIMD pass
│   ├── GuestVaLowering.cpp
│   ├── build_pass.sh
│   └── build_raw_guestva_hoisted.mjs
├── fastmem-runtime/                   # Self-contained inline paged FastMem runtime
│   ├── guestva_rewriter.mjs
│   ├── guestva_inline_emitter.mjs
│   ├── host_tlb_runtime.mjs               # Zero-dep pure ESM host TLB (prebind/COW/code-flag/stats)
│   ├── e2e_kernel.c
│   └── test_core_e2e.mjs
├── wine-thunk/                        # Single-tree Wine 11.0 KPF1 + 6/6 dibdrv KDF1 + resident dispatcher
│   ├── resident_thunk_dispatcher.mjs      # Zero-dep pure ESM (KPF1/KDF1/GENERIC + telemetry)
│   ├── extract_wine_primitives_guestva.py # Build-time verbatim Wine extractor (zero LGPL in repo)
│   ├── wine_atomic_preflight_guestva.c    # Atomic KPF1 preflight wrapper
│   ├── build_upstream_wine_kpf1_core.sh
│   ├── test_wine_kpf1_core.mjs
│   ├── dibdrv_driver_wasm64_adapter.c     # 6/6 dibdrv KDF1->KPF1 adapter (kwfex_win32u_trap, 0 env.*)
│   ├── build_upstream_wine_dibdrv_core.sh
│   └── test_wine_dibdrv_e2e.mjs
├── freetype-thunk/                    # Single-tree real FreeType 2.13.3 (FTL, zero env.* imports)
│   ├── ft_real_config/                    # Minimal freestanding FTL config + allocator
│   ├── ft_core_bridge.cpp                 # 64 KiB batched reads + direct LP64 slot->bitmap publish
│   ├── ft_core_native_oracle.c            # Native x86-64 oracle (ASCII 33..96)
│   ├── build_freetype_core.sh
│   └── test_freetype_core.mjs
└── sdk/                               # Pure-ESM consumer SDK + convergence gate
    ├── index.mjs                          # createKwfexCoreSdk() + loadCoarseManifest()
    ├── test_sdk_manifest.mjs
    └── verify_convergence_gate.mjs        # Enforces 0 env/wasi/cross-PR refs + SHA-256 + footprint
```

## 3. Convergence & Deprecation Sequence

1. **Increments 1–3 (this PR `#119`)**: Unified 4-layer single-tree `core/` built end-to-end via `core/build_all_core.sh` -> `kwfex-agy-core-bundle-${{ github.sha }}` with **ZERO cross-PR artifact IDs**.
2. **Increment 4 (live ABI 10 wire-up)**: Point `#120` (`agy/real-app-wine-profile`) and `#121` (`agy/coarse-pipeline-thunk`) directly at `kwfex-agy-core-bundle` / `core/` headers and `resident_thunk_dispatcher.mjs` — retiring all pinned cross-PR artifact IDs.
3. **Increment 5 (PR consolidation)**: Close/archive superseded experimental probe branches once live ABI 10 CI passes directly off `core/`, keeping full history in git tags.

## 4. License & Provenance Boundary

- **MIT (`core/`)**: All contracts, LLVM pass glue, FastMem emitter/rewriter, host TLB runtime, resident dispatcher, FreeType/Wine bridges, and tests.
- **Zero GPL / zero Wine LGPL / zero FreeType tarball** committed into `core/`. Pinned upstream Wine 11.0 (`db11d0fe`) and FreeType 2.13.3 (`5c3a8e78`) are fetched and SHA-256-verified at CI build time.
- **Honest evidence labeling**: Standalone `test_core_e2e.mjs`, `test_wine_kpf1_core.mjs`, and `test_freetype_core.mjs` run against `host_tlb_runtime.mjs` and are strictly labeled `v8_mock_tlb_only` (`liveLinuxIntegration: false`).
