# KTX2-MEM1 Live Wine `win32u/freetype.c` Integration

Pure-MIT guest-side consumer helpers wiring Wine 11.0 `dlls/win32u/freetype.c`
directly to PR `#127`'s collision-free `KWXC` (`0x4b575843`) ABI 10 ops (`9..14, 16..21`).

## Files
- `ktx2_win32u_consumer.h`: public MIT C API + TLS counter struct (`kwfex_ktx2_w32_counters_t`).
- `ktx2_win32u_consumer.c`: standalone C11 implementation (zero deps beyond libc + `ktx2_contract_v1.h`), with an 8-slot TLS resident face cache and zero-cost bypass when `KWFEX_KTX2_WIN32U != "1"`.
- `win32u-freetype-ktx2-hook.patch`: 5-hunk zero-fuzz patch against Wine 11.0 `db11d0fe6a169c457e23d007e20404643d067aa8` `dlls/win32u/freetype.c` (guarded by `#ifdef KWFEX_KTX2_WIN32U_HOOK`; real full TU compile + `nm` parity verified in CI).
- `ge-proton-freetype-ktx2-hook.patch`: matching 5-hunk zero-fuzz patch against GE-Proton11-20 `ValveSoftware/wine@1d4d61c60193012ae453001e4fe90708e13cbd49` `dlls/win32u/freetype.c` (real full TU compile + `nm` parity verified in CI).
- Note: Wine implements `GetCharABCWidthsW` in `font.c` on top of `freetype_get_glyph_outline(..., GGO_METRICS, ..., abc, ...)`, so `op=19` already covers it exactly; the earlier approximate `freetype_get_char_width_info` hunk was intentionally removed (only exact hooks ship).

## Wine 11.0 & GE-Proton11-20 `dlls/win32u/freetype.c` Hook Points
| Wine function | KTX2 helper | `KWXC` op | Notes |
| --- | --- | --- | --- |
| `kwfex_ktx2_font_handle` | `kwfex_ktx2_w32_acquire_face` | `9` | `face_index == 0`; prefers `priv->mapping->{data,size}`, falls back to `font->{data_ptr,data_size}`; FNV-1a fingerprint guard |
| `unmap_font_file` | `kwfex_ktx2_w32_evict_font_mem` | `11` | Eagerly evicts cached handle right before `munmap`/`free` |
| `freetype_get_glyph_outline` | `kwfex_ktx2_w32_glyph_outline` | `19` | Exact `GGO_METRICS` / `GGO_GRAY8_BITMAP` / `WINE_GGO_GRAY16_BITMAP` (+ `GGO_GLYPH_INDEX`); bypasses on `lpmat`/`tategaki`/`matrices` |
| `freetype_set_outline_text_metrics` | `kwfex_ktx2_w32_text_metrics` | `18` | Non-intrusive `op=18` metrics query when enabled |

## Live Opt-In Build Contract (`#124` / `#129` / `#130` `win32u.so`)
1. Copy `ktx2_win32u_consumer.{h,c}` + `../ktx2_contract_v1.h` **flat** into `dlls/win32u/` (all three files in the same directory so Wine's `tools/makedep` resolves `#include "ktx2_contract_v1.h"` without `../`, and `ktx2_win32u_consumer.c` carries `#if 0 / #pragma makedep unix / #endif` so it links into Unix `win32u.so` rather than PE `win32u.dll`) and add `ktx2_win32u_consumer.c` to `dlls/win32u/Makefile.in`.
2. Apply `win32u-freetype-ktx2-hook.patch` (Wine 11.0 `db11d0fe`) or `ge-proton-freetype-ktx2-hook.patch` (GE-Proton11-20 `1d4d61c6`).
3. Compile `win32u.so` with `-DKWFEX_KTX2_WIN32U_HOOK -DKWFEX_COARSE_USE_C2_ENVELOPE` (exact 6-register C2 `#118` envelope matching `c2_coarse_call.h`).
4. Load `ktx2_harfbuzz_ft_mem1_w64.wasm` via `../abi10_ktx2_adapter.mjs` (exact `5` imports, ops `9..14, 16..21`; unified `uint64_t asid_id` `kwfex_mem1_bind_dtlb_v2`, `kwfex_mem1_bind_gen_v2(gen_off, mode, asid_id)`, `kwfex_mem1_dtlb_invalidate_range`, `kwfex_mem1_cache_reset`).
5. Enable at guest runtime with `KWFEX_KTX2_WIN32U=1`. When unset, `"0"`, or on any non-zero/unready (`-8`) C2 status, callers fall back cleanly to stock Wine FreeType with zero crash and zero handle leak. Optional observability: set `KWFEX_KTX2_LOG_STATS=1` (default OFF) to emit an unbuffered `KTX2_W32_FIRST_HIT pid=... op=...` line immediately on the first call per PID (survives Wine `NtTerminateProcess`/`_exit()`) plus one deduplicated `KTX2_W32_STATS pid=... calls=... face_loads=... face_evictions=... fallbacks=...` line with process-wide atomic totals to `stderr` via `atexit()` / `__attribute__((destructor))` (`write(2)`).

## Cross-PR Patch Coexistence Matrix
| PR | Files touched in `dlls/win32u/` | Overlap with `#127` |
| --- | --- | --- |
| `#124` / `#129` / `#130` | `primitives.c`, `gdiobj.c`, `dc.c`, `bitblt.c`, `dibdrv/bitblt.c:888` | **0 overlap** |
| `#128` (`KDF2`) | `dibdrv/graphics.c`, `dibdrv/bitblt.c:1432` | **0 overlap** |
| `#127` (`KTX2`) | `freetype.c` only (5 hunks) | — |

## Telemetry & Bus Contract Note (`#126`)
- `kwfex_mem1_bind_dtlb_v2(tlb_r_base, tlb_w_base, guest_mem_bytes, asid_id)`: `(i64, i64, i64, i64) -> void`.
- `kwfex_mem1_bind_gen_v2(gen_off, mode, asid_id)`: `(i64, i32, i64) -> void` (`genArg2: "mode"`).
- `kwfex_mem1_dtlb_get_asid_info()`: `() -> u64` (`(dirty_epoch << 32) | asid_switches`, `packed_u64` mode in `#126`'s bus).
