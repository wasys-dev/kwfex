# Stage H: Verbatim LLVM Auto-mem1 Batched vs KBT1 Batched Comparison Plan (`#129`)

> **Status**: Local prep only (zero new PEs past `tp6` per `#8532`). Strictly waiting on live Stage G CI `53281135676` (`7f3416ae`).

## 1. Live Counter Audit (`53278842769`, `613978ef`, before glyph batching)

| Workload | `vt(acc/fb/x86)` | `llvm_mem1_inline_dtlb` calls (`calls - acc`) | `autobatch_ddb` `q/b/barrier` | Root cause of barrier / extra calls |
| --- | --- | ---: | --- | --- |
| `tp2_nuklear_gdi` (Nuklear 4.12.8) | `13201/0/0` | `13,806` (`+605` cold-page restarts) | `17097/7140/7081` (`99.2%`) | Interleaved `FillRect`/`Rectangle` + `ExtTextOutW` (`draw_glyph_8888`) |
| `tp5_microui_gdi` (microui 2.02) | `9214/0/0` | `9,518` (`+304` cold-page restarts) | `9210/1620/1620` (`100.0%`) | Interleaved `FillRect` + `TextOutA` (`draw_glyph_8888`) |
| `tp6_stb_truetype_gdi` (stb_truetype) | `364/0/5240` | `668` (`+304` cold-page restarts) | `5600/161/161` (`100.0%`) | Interleaved `FillRect`/`AlphaBlend` + `ExtTextOutW` |

## 2. Stage H Additions

1. **32-page contiguous DTLB batch refill** (`tp_llvm_inline_dtlb_preload.mjs`): bumped `MAX_BATCH_REFILL_PAGES` `16 -> 32` (matching `#126` `075561d4` Stage R) and exported `refillBatchSize`.
2. **Report schema columns** (`compare_third_party_pe.mjs`): added `refill_sz` and `gl(q/fb)` columns (emitting `"n/a"` when absent, never coercing `null -> 0`).
3. **Optional `#123` batched dispatcher bridge** (`tp_llvm_batch_bridge.mjs`): implements `#123` `016678c3`'s exact `kwfex_mem1_dispatch_batch_v1(batch_va, count)` contract (`KPF1 192B[count]`, `1..256`, exact `5` imports, `kwfex_mem1_bind_dtlb` in `try/finally`, 32-page batch refill, `preRefill`/`postRefill` split) so a follow-up arm can compare:
   - **`autobatch_ddb` (KBT1)**: pure-MIT `KBT1` command stream (`kbt1_sprite_batch_mem1_w64.wasm`, `KBT1_GLYPH_WINE_AA16`).
   - **`llvm_batch_ddb` (`#123`)**: verbatim Wine 11.0 LLVM-compiled `primitives.c` (`kwfex_mem1_dispatch_batch_v1`, `ops 1..7`, `pixel_math_changes=0`).

## 3. Provider Wiring Required for `llvm_batch_ddb`

Inside an isolated provider mode (e.g., `KWFEX_WINE_AUTOBATCH_ENGINE=llvm_kpf1`):
- Queue 192-byte `kwfex_dibdrv_prim_req_v1` descriptors (including `op=4` `glyph_aa16` and `op=5` `glyph_lcd` from `#123` `016678c3`) in a TLS ring (`cap=64..128`).
- Flush via `KWXC` op using `createTpLlvmBatchBridge({ wasmPath }).execBatch(...)` instead of `KBT1_EXEC_BATCH` (`op=5`).
- Compare live `tp2_nuklear_gdi` & `tp5_microui_gdi` median QPC `[min..max]`, `wasm_ms`, `gl(q/fb)`, `barrier`, and `pre/post` refill splits apples-to-apples with exact RGB SHA-256 parity.
