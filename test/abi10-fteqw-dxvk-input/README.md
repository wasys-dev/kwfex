# Z3 ABI 10 Real Browser Input Verification: FTEQW + LibreQuake on DXVK 1.10.3 (D3D11)

Isolated harness verifying **real browser keyboard input** (`Playwright page.keyboard.down/up` -> DOM `KeyboardEvent` -> `unkernel` `domCodeToLinux` -> `vm.evdev.key` -> `kwinput` `/dev/input/event0` -> pure-libc `evdev_to_xtest` X11 `XTEST` -> `Xvfb :9` -> Wine -> focused `fteqw64.exe` D3D11 window) against a **matched IDLE control** on `lq_e0m1`, with:

- Offline FTEQW update-source dialog suppression (`installed.lst` + `-updatesrc ""` per `engine/client/m_download.c`), zero network downloads, unobstructed 3D viewport.
- Zero scripted movement (`ci_move` removed).
- Exact pose (`origin`, `angles`) and ammo (`ammo_shells`) read from plain-text Quake `.sav` files (`sv_savefmt 0`, `maxplayers 1`) at `ci_a` (spawn), `ci_b` (after real input release), and `ci_c` (post-release idle check verifying zero stuck keys).
- Reuses frozen `#91` bundle `18263729044`, `#94 @ e76bcdbe` remap overlay, `Z2` oracle contract `wasys @ 5a7c2121`, and `pithings/unkernel @ 242405bb` untouched (`unkernel_untouched=true`).
- `rendererClass: "swiftshader_functional_only"`, `perfClaimAllowed: false`.
