# Unified Whole-Component Wine 11.0 `dib_driver` (`6/6` TUs) on Zero-Copy `mem1`

This directory implements the unified `wine-dibdrv-component-mem1.wasm` component
for Seat #7 (`agy/dibdrv-driver-mem1-live`, Draft PR targeting `agy/fastmem-core-converge`):

- **Single Wasm64 multi-memory module** (`memidx=0` = guest RAM `kwfex_guest_mem.memory`, `memidx=1` = private stack/data/heap)
- Links **all 6/6 verbatim pinned Wine 11.0 `dibdrv` TUs** (`db11d0fe6a169c457e23d007e20404643d067aa8`) directly with:
  - `wine-primitives-simd-il2.o` (LLVM auto-`mem1`-SIMD `interleave=2`)
  - `wine-preflight.o` (`kwfex_wine_dib_prim_dispatch_v1` atomic preflight)
  - `wine_mem1_runtime_helpers.o` (2-way 4 KiB VPN cache + bounded coalescing)
  - `dibdrv_component_adapter.o` (pure-MIT deterministic region table + `KDF2` batch dispatcher)
- **Zero cross-module `KPF1` bridge** (`kwfex_lmm=0`, `env=0`, `wasi=0`, `copy_b2p=0`, `copy_p2b=0`)
- **Pure-MIT deterministic region table** removes 6 of 12 `kwfex_win32u_trap` imports (`RectRgn`, `EllipticRgn`, `RoundRectRgn`, `OffsetRgn`, `GetRgnBox`, `PtInRegion`, `DeleteObjectApp`, `add_rect_to_region`), keeping only irreducible external callbacks trapped (`trapHits=0`).
- **KDF2 ABI 10 resident batch contract** (`dibdrv_kdf2_contract.h`, `dibdrv_kdf2_host.mjs`):
  - `kwfex_kdf2_batch_hdr_v1` (64 B)
  - `kwfex_kdf2_cmd_v1` (128 B, ops 1..12)
  - `kwfex_kdf2_result_v1` (32 B, telemetry + exact fault index)

## Boundary & License Notes

- **Zero GPL/LGPL source committed to this repo**: upstream Wine 11.0 (`db11d0fe`) is fetched only inside GitHub Actions CI.
- **Honest verification label**: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
