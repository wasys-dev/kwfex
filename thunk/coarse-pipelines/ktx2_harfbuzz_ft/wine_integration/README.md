# KTX2-MEM1 Live Wine `win32u/freetype.c` Integration

Pure-MIT guest-side consumer helpers wiring Wine 11.0 `dlls/win32u/freetype.c`
directly to PR `#127`'s collision-free `KWXC` (`0x4b575843`) ABI 10 ops (`9..14, 16..21`).

## Files
- `ktx2_win32u_consumer.h`: public MIT C API + TLS counter struct (`kwfex_ktx2_w32_counters_t`).
- `ktx2_win32u_consumer.c`: standalone C11 implementation (zero deps beyond libc + `ktx2_contract_v1.h`), with an 8-slot TLS resident face cache and zero-cost bypass when `KWFEX_KTX2_WIN32U != "1"`.
- `win32u-freetype-ktx2-hook.patch`: minimal zero-fuzz patch against Wine 11.0 `db11d0fe6a169c457e23d007e20404643d067aa8` `dlls/win32u/freetype.c` (guarded by `#ifdef KWFEX_KTX2_WIN32U_HOOK`, verified in CI with `git apply --check`).
- `ge-proton-freetype-ktx2-hook.patch`: matching zero-fuzz patch against GE-Proton11-20 `ValveSoftware/wine@1d4d61c60193012ae453001e4fe90708e13cbd49` `dlls/win32u/freetype.c` (verified in CI with `git apply --check`).
- Note: Wine implements `GetCharABCWidthsW` in `font.c` on top of `freetype_get_glyph_outline(..., GGO_METRICS, ..., abc, ...)`, so `op=19` already covers it; `op=21` additionally hooks `freetype_get_char_width_info` (min LSB/RSB across `0x20..0x7e`).

## Wine 11.0 `dlls/win32u/freetype.c` Hook Points
| Wine function | KTX2 helper | `KWXC` op | Notes |
| --- | --- | --- | --- |
| `get_text_metrics` | `kwfex_ktx2_w32_text_metrics` | `18` | `text_units=0` for metrics-only; exact FreeType 2.13.3 ascent/descent/height/underline |
| `get_glyph_indices` | `kwfex_ktx2_w32_text_metrics` | `18` | UTF-16LE incl. surrogate pairs -> `uint16_t[]` directly in GuestVA |
| `get_text_extent_ex` | `kwfex_ktx2_w32_measure_utf16` | `16` | Reuses collision-verified shaping cache; zero rasterization |
| `get_glyph_outline` | `kwfex_ktx2_w32_glyph_outline` | `19` | `GGO_METRICS` / `GGO_NATIVE` CBox / `GGO_GRAY8_BITMAP` / `GGO_WINE_AA16` |
| glyph-cache miss fill | `kwfex_ktx2_w32_glyph_outline_batch` | `20` | `1..64` glyphs in ONE `KWXC` crossing, packed DWORD-aligned AA16 bitmaps |
| `get_char_abc_widths` / `get_char_width` | `kwfex_ktx2_w32_abc_widths` | `21` | Exact Win32 `a + b + c == round(adv)` + HarfBuzz GPOS kerning pairs |

## Host Wiring (`#124` / `#129` / `#130`)
1. Copy `ktx2_win32u_consumer.{h,c}` + `../ktx2_contract_v1.h` into the Wine `dlls/win32u` build overlay.
2. Load `ktx2_harfbuzz_ft_mem1_w64.wasm` via `../abi10_ktx2_adapter.mjs` (exact `5` imports, ops `9..14, 16..21`).
3. Enable at guest runtime with `KWFEX_KTX2_WIN32U=1`. When unset or on any non-zero status, callers fall back cleanly to stock Wine FreeType.
