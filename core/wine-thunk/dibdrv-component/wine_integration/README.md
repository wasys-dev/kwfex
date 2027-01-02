# Live Wine 11.0 `win32u/dibdrv` `KDF2` Consumer Integration (Pure MIT)

Pure-MIT consumer shim connecting Wine 11.0 (`db11d0fe6a169c457e23d007e20404643d067aa8`)
`dibdrv` vector & gradient primitives (`LineTo`, `Rectangle`, `Ellipse`, `RoundRect`,
`Polygon`, `GradientFill`) to ABI 10 `KWXC op=15` (`KDF2`, matching `#124`).

- **Zero Wine LGPL source** committed to this repo (Wine 11.0 `db11d0fe` is fetched only in CI).
- **Default OFF** (`KWFEX_KDF2_WIN32U=1` opts in; single predicted-not-taken branch bypass).
- **Patch**: `win32u-dibdrv-kdf2-hook.patch` — optional compile-time `#ifdef KWFEX_KDF2_WIN32U_HOOK`
  hooks checked with zero-fuzz `git -C <dir> apply --check` in CI against **both** Wine 11.0
  `db11d0fe6a169c457e23d007e20404643d067aa8` and GE-Proton11-20 `ValveSoftware/wine@1d4d61c60193012ae453001e4fe90708e13cbd49`.
- **Dual C2-envelope E2E roundtrip**: `kdf2_win32u_c2_e2e_test.c` runs the full
  `bridge -> glue -> consumer -> kdf2_c2_envelope.h` chain under `-DKWFEX_COARSE_USE_C2_ENVELOPE`
  against BOTH Wine 11.0 `db11d0fe` and GE-Proton11-20 `1d4d61c6` real headers + mock C2 dispatcher
  (`KDF2_WINE11_C2_E2E_ROUNDTRIP_OK`, `KDF2_PROTON11_C2_E2E_ROUNDTRIP_OK`, proving `0` x86 fallback leaks,
  `CODE_FLAG -6`/`COW_RO -5`/`env_miss -8` rollback, `fork()` discard, and `bytes_mutated=0`).
- **C2 #118 envelope alignment**: `kdf2_c2_envelope.h` wraps `KWXC op=15` inside the live 6-register
  envelope (`RAX=0x40004b57`, `RCX=0x4b564b32`, `arm=2`, `op=1`, `args40=40 B`, `rdx==1ULL` check)
  under `-DKWFEX_COARSE_USE_C2_ENVELOPE` in both `kdf2_win32u_consumer.c` and `dibdrv_kdf2_live_probe.c`
  (`KDF2_W32_C2_ENVELOPE_WIRE_OK`).
- **Dual real-header bridge & roundtrip test**: `kdf2_win32u_real_bridge.c` implements all 6
  `kwfex_kdf2_w32_hook_*` symbols + `hook_gdi_flush` / `hook_surface_delete` extracting real
  `dibdrv_physdev` / `DC_ATTR` fields (zero stubs, zero LGPL in repo; CI-compiled with
  `-Wall -Wextra -Wno-unused-parameter -Werror` against **both** Wine 11.0 `db11d0fe` AND
  GE-Proton11-20 `1d4d61c6` headers: `KDF2_WINE11_REAL_HEADER_TYPECHECK_OK`,
  `KDF2_PROTON11_REAL_HEADER_TYPECHECK_OK`, `KDF2_W32_REAL_BRIDGE_ROUNDTRIP_OK`).
- **Zero-stub call-site glue**: `kdf2_win32u_wine_glue.{h,c}` validates real `kwfex_kdf2_dib_view_v1` fields
  (`dst_va`, dims, stride, 32bpp, solid brush, `R2_COPYPEN`, clip/transform flags) and queues all 6 primitives
  + `on_gdi_flush()` / `on_surface_delete(dst_va)` with ZERO stub returns (`KDF2_W32_NO_STUB_COMPILE_OK`).
- **TLS command batching + lifecycle hardening**: `kwfex_kdf2_w32_queue_*` + `kwfex_kdf2_w32_flush()`
  (`KWFEX_KDF2_W32_BATCH_CAP=64`, auto-flushes on `dst` switch / overflow / `on_gdi_flush()` / narrowed
  `on_surface_delete(dst_va)`, `fork()` PID-change TLS discard, zero new ops, verified by
  `KDF2_W32_CONSUMER_BATCH_OK` & `KDF2_W32_CONSUMER_FORK_DELETE_OK`).
- Verified in CI with `gcc -std=c11 -O2 -Wall -Wextra -Werror` (`KDF2_W32_CONSUMER_BYPASS_OK`).
- **`extfloodfill_surface`**: Wine 11.0 `is_interior()` (`graphics.c:1000-1009`) calls `dib->funcs->get_pixel()`
  (never raw `dib->bits.ptr`), so `KDF2_OP_EXTFLOODFILL` runs verbatim `dibdrv_ExtFloodFill` (**`33/33 verbatim_wine_dibdrv`**).

## Live Opt-In Build Contract (`#124` / `#130` `win32u.so`)

1. Apply `win32u-dibdrv-kdf2-hook.patch` (zero-fuzz on Wine 11.0 `db11d0fe` & GE-Proton11-20 `1d4d61c6`).
2. Compile Wine's `dlls/win32u/dibdrv/{graphics.c,bitblt.c}` with `-DKWFEX_KDF2_WIN32U_HOOK`
   (CI-verified: `KDF2_WINE11_PATCHED_TU_COMPILE_OK tus=2 hooks=6` and
   `KDF2_PROTON11_PATCHED_TU_COMPILE_OK tus=2 hooks=6`, exact `nm` symbol parity).
3. Link the 3 pure-MIT objects compiled with `-DKWFEX_COARSE_USE_C2_ENVELOPE -Icore/wine-thunk/dibdrv-component -Icore/wine-thunk/dibdrv-component/wine_integration`:
   - `kdf2_win32u_consumer.c`
   - `kdf2_win32u_wine_glue.c`
   - `kdf2_win32u_real_bridge.c` (with Wine `win32u` + `dibdrv` include paths)
4. Runtime remains **default OFF** until `KWFEX_KDF2_WIN32U=1` is set in the guest env
   (CI-verified via `setenv`/`unsetenv`: `KDF2_W32_ENV_TOGGLE_OK`).
   Optional live observability: set `KWFEX_KDF2_LOG_STATS=1` to dump `KDF2_W32_STATS`
   (all 6 per-hook counters + `submitted`/`flushed`/`bypassed`/`fallbacks`/`faults`)
   to `stderr` via `atexit()` (silent when unset; CI-verified: `KDF2_W32_LOG_STATS_ATEXIT_OK`).
5. Call `kwfex_kdf2_w32_hook_gdi_flush()` on `GdiFlush` and `kwfex_kdf2_w32_hook_surface_delete(dev)` on DIB teardown.
6. Multi-module DTLB v2 bus coexistence (`bind_dtlb_v2`, `bind_gen_v2`, `invalidate_range`, `unbindAll`) verified by `KDF2_DUAL_BUS_COEXIST_PASS`.

## DTLB v2 Bus `bind_gen_v2` Arg2 Contract

- **`#128` (`KDF2`)** exports:
  ```c
  int32_t kwfex_mem1_bind_dtlb_v2(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes, uint64_t asid_id);
  int32_t kwfex_mem1_bind_gen_v2(uint64_t gen_off, uint32_t mode, uint64_t asid_id);
  ```
- Register `#128` on `#126`'s `kwfex_mem1_multi_module_dtlb_bus.mjs` with the **default `{ genArg2: "mode" }`** (`mode` in `{0, 1, 2}`):
  - Matches `#126` (`KWXC`/`KPF1`) and `#127` (`KTX2`), which also take `(uint64_t gen_off, uint32_t mode, uint64_t asid_id)`.
  - Distinct from `#122` (`KTX1`/`KAD1`/`KBT1`), which takes `(uint64_t gen_off, uint64_t guest_mem_bytes, uint64_t asid_id)` (`{ genArg2: "memBytes" }`).
  - Passing an invalid `mode` (e.g. `99`) fails closed with `-1` (`gen_arg2_mode_check=1`).
- Also exports `kwfex_mem1_dtlb_invalidate_range(va, len)`, `kwfex_mem1_cache_reset()`, `kwfex_mem1_dtlb_get_asid_switches()`, and `kwfex_mem1_dtlb_get_gen_invalidations()` (does **not** export `kwfex_mem1_dtlb_get_asid_info`).

## Cross-PR Wine Patch Coexistence Matrix (Zero Hunk Overlap)

| File | `#128` `win32u-dibdrv-kdf2-hook.patch` | `#124` / `#129` / `#130` `win32u-dib-vtable-m1-hook.patch` | `#127` `freetype` hook patch |
|---|---|---|---|
| `dlls/win32u/dibdrv/graphics.c` | `@@ -995,4` (`Ellipse`), `@@ -1135,11` (`LineTo`), `@@ -1247,12` (`PolyPolygon`), `@@ -1371,11` (`Rectangle`), `@@ -1447,12` (`RoundRect`) | *(untouched)* | *(untouched)* |
| `dlls/win32u/dibdrv/bitblt.c` | `@@ -1432,13` (`GradientFill`) | `@@ -888,10` (`GetImage`, **534 lines earlier**) | *(untouched)* |
| `dlls/win32u/dibdrv/primitives.c` | *(untouched)* | `@@ -23,6`, `@@ -8036,24` | *(untouched)* |
| `dlls/win32u/dibdrv/dc.c` | *(untouched)* | `@@ -169,9` | *(untouched)* |
| `dlls/win32u/gdiobj.c` | *(untouched)* | `@@ -857,8`, `@@ -876,6`, `@@ -887,7`, `@@ -1005,8` | *(untouched)* |
| `dlls/win32u/bitblt.c` | *(untouched)* | `@@ -593,6`, `@@ -862,6` | *(untouched)* |
| `dlls/win32u/freetype.c` | *(untouched)* | *(untouched)* | FreeType KTX2 hooks |

- **Live integration note**: when both `#124`/`#129`/`#130` autobatch and `KWFEX_KDF2_WIN32U=1` are enabled on the same surface, call `kwfex_kdf2_w32_hook_gdi_flush()` before `dibdrv_GetImage` readbacks (in addition to `GdiFlush` and surface teardown).
