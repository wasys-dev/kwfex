# GE-Proton11-20 Multi-Subsystem Live ABI 10 Profile (`test/proton-profile/`)

Strictly isolated **GE-Proton11-20 (`proton-x86_64`, `ValveSoftware/wine@1d4d61c6`)** profiling suite on live ABI 10 Linux. Never conflate numbers with Wine 11.0 (`wow64`).

## Key Components
- `run_proton_multisub_profile.mjs`: boots pre-built `proton-x64-data.img` (`52880264292` / `18294957493`) + immutable `#91` `wine-opt.ext4` read-only, verifies `e_machine == 62` via `od`, bind-mounts overlay `win32u.so` strictly onto `/opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/win32u.so`, executes synthetic PEs (`desktop_doc_app`, `game2d_loop_app`, `game2d_sustained`, `asset_pack_app`) and optional third-party upstream PEs (`tp1..tp6`), runs live COW/RO/DDB probes, and enforces clean VM halt (`code=0 kind=halt reason=halt`).
- `proton_llvm_mem1_preload.mjs`: self-contained 5-import preload with `kwfex_mem1_bind_dtlb` + `finally` unbind `(0n, 0n, 0n)`, 16-page batch refill, `dtlbPreRefillHits`/`dtlbPostRefillHits` split, `0x7fffffff` sentinel guard, and `codeFlagBlocked`.
- `proton_ktx2_kdf2_host.mjs`: collision-free `KWXC` (`0x4b575843`) wrapper bridging:
  - `KTX1` / `KAD1` / `KBT1`: delegated to `../real-app-profile/coarse_abi10_host.mjs`
  - `KTX2` (`#127`): ops `9..14, 16..18` (strict 5 imports, inline DTLB)
  - `KDF2` (`#128`): op `15` (zero `env`/`wasi`/`kwfex_lmm`, fail-closed `kwfex_win32u_trap`, `kdf2TrapHits === 0`)
- `proton_profile_breakdown.mjs` & `render_proton_markdown.mjs`: emit `schema: "kwfex.proton11_multisub_profile.report.v1"`, `wineRuntime: "GE-Proton11-20"`, `liveLinuxIntegration: true`, dynamic `workloadClasses` (`self_authored_synthetic_pe` vs `third_party_upstream_pe`), full 64-hex SHA-256 hashes, and `gl_queued`/`gl_fallback` counters.
- `compare_wine_vs_proton.mjs`: side-by-side Wine 11.0 vs GE-Proton11-20 comparator rejecting identical/swapped runtime tags and flagging overlapping intervals or `count < 3` as `INCONCLUSIVE`.

## Locked `KBT1_GLYPH_WINE_AA16` Wire Contract (for Stage G glyph batching once `#122` turns green)
- `KBT1_CMD_GLYPH_ALPHA8 = 11u` with `KBT1_GLYPH_WINE_AA16 = 0x2u`:
  - `KBT1_WINE_AA16_HDR_BYTES = 128u` (`17 * 6 = 102 B` `intensity_range` table + `26 B` zero pad).
  - `0..16` 4-bit intensity mask immediately at `src_va + 128u`.
- `KBT1_CMD_GLYPH_SUBPIXEL_LCD = 12u` with `KBT1_GLYPH_ZERO_DST_ALPHA = 0x4u`:
  - Strictly gated on `gamma_ramp == NULL || gamma_ramp->gamma == 1000`, `color_argb = 0xffRRGGBB`.
- Source note: zero GPL/LGPL source is committed to this MIT repository. All builds, patches, and tests run strictly in GitHub Actions (`Item #13`).
