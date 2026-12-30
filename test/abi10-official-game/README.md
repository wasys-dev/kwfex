# Z3 ABI 10 Official Page Game Scenario Contract (`test/abi10-official-game/`)

App-specific scenario driver, config generator, and fail-closed verifier for running **one real open-source 3D game** (`FTEQW 2025-09-27 c781d13` + `LibreQuake v0.09-beta lite`, map `lq_e0m1`, DXVK `1.10.3` D3D11) on **`C3`'s shared official web page path** (`codex/c3-abi10-official-page`, upstream `wland`/`Xwayland` + normal `kw-wine-env` + official browser input path).

## Design Rules (per `GAME-THUNKS-20261230.md` 06:56–06:59 CST)
- **No recreated page / no image rebuild / no Xvfb bridge**: consumes `C3`'s shared official page handoff manifest when published. (`wasys-dev/kwfex#99` stays frozen as Xvfb diagnostics only; `wasys-dev/kwfex#98 @ a6d46b16` stays frozen as the 2/2 DXVK rendering baseline.)
- **Architecture guard**: enforces explicit logging and matching of `wineFlavour`, `unixElfArch`, `icdPath`, `icdArch`, `wsi`, and `dxvkVersion`. Rejects mixing `proton-arm64` (FEX) with `wow64`/`proton-x86_64` (`kwemu`).
- **Audio honesty guard**: rejects counting `-nosound` (e.g. upstream `windoom` timedemo) as audio evidence.
- **Unobstructed offline viewport**: suppresses FTEQW's `"Enable update source"` dialog via `installed.lst` + `-updatesrc ""` (`engine/client/m_download.c:1007`), zero network downloads.
- **Zero scripted movement + observed key-release gating**: uses stock `LibreQuake v0.09-beta` `default.cfg` bindings (`KeyW` = `+forward`, `KeyD` = `+moveright`, `Space` = `+jump`), writes `z3_go_b.cfg` strictly after observed key-up acknowledgement (`z3_input_done`), validates finite A/B/C player `.sav` snapshots with no bypasses, separates `dxy`/`dz`/`dyaw`/`dAmmo`, and requires two clean shutdowns (`halt 0`).
