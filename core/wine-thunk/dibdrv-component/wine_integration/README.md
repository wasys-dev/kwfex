# Live Wine 11.0 `win32u/dibdrv` `KDF2` Consumer Integration (Pure MIT)

Pure-MIT consumer shim connecting Wine 11.0 (`db11d0fe6a169c457e23d007e20404643d067aa8`)
`dibdrv` vector & gradient primitives (`LineTo`, `Rectangle`, `Ellipse`, `RoundRect`,
`Polygon`, `GradientFill`) to ABI 10 `KWXC op=15` (`KDF2`, matching `#124`).

- **Zero Wine LGPL source** committed to this repo.
- **Default OFF** (`KWFEX_KDF2_WIN32U=1` opts in; single predicted-not-taken branch bypass).
- Verified in CI with `gcc -std=c11 -O2 -Wall -Wextra -Werror` (`KDF2_W32_CONSUMER_BYPASS_OK`).
- Honest scope: `extfloodfill_surface` remains `hybrid_wine_plus_mit_bfs` (`1/33`); see CI `=== EXTFLOODFILL IS_INTERIOR CHECK ===`.
