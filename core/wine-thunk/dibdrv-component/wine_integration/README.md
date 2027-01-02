# Live Wine 11.0 `win32u/dibdrv` `KDF2` Consumer Integration (Pure MIT)

Pure-MIT consumer shim connecting Wine 11.0 (`db11d0fe6a169c457e23d007e20404643d067aa8`)
`dibdrv` vector & gradient primitives (`LineTo`, `Rectangle`, `Ellipse`, `RoundRect`,
`Polygon`, `GradientFill`) to ABI 10 `KWXC op=15` (`KDF2`, matching `#124`).

- **Zero Wine LGPL source** committed to this repo (Wine 11.0 `db11d0fe` is fetched only in CI).
- **Default OFF** (`KWFEX_KDF2_WIN32U=1` opts in; single predicted-not-taken branch bypass).
- **Patch**: `win32u-dibdrv-kdf2-hook.patch` — optional compile-time `#ifdef KWFEX_KDF2_WIN32U_HOOK`
  hooks checked with zero-fuzz `git -C "$WINE_DIR" apply --check` in CI against Wine 11.0 `db11d0fe`.
- Verified in CI with `gcc -std=c11 -O2 -Wall -Wextra -Werror` (`KDF2_W32_CONSUMER_BYPASS_OK`).
- **`extfloodfill_surface`**: Wine 11.0 `is_interior()` (`graphics.c:1000-1009`) calls `dib->funcs->get_pixel()`
  (never raw `dib->bits.ptr`), so `KDF2_OP_EXTFLOODFILL` runs verbatim `dibdrv_ExtFloodFill` (**`33/33 verbatim_wine_dibdrv`**).
