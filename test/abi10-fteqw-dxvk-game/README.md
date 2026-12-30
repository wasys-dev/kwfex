# ABI 10 Real Open Game on DXVK (`FTEQW` + `LibreQuake`, Z3)

Isolated Draft PR verifying the real open-source 3D FPS game **`FTEQW 2025-09-27` (`c781d13`, GPL-2.0) + `LibreQuake v0.09-beta lite` (BSD-3-Clause)** on map **`lq_e0m1`** under Wine + **DXVK `1.10.3` (`dxvk-1`, D3D11 preferred)** -> `kwvk` -> WebGPU -> SwiftShader inside ABI 10 Chromium browser CI (2 consecutive runs, same-page guest VM `halt 0`).

- **Reuses (read-only)**:
  - Diagnostic ABI 10 bundle artifact `18263729044` (run `52806943942`, `pithings/unkernel @ 242405bba3ba617b63044c03e6d7d8ce53bf82f1`).
  - `Z2`'s `kwfex#94 @ e76bcdbefa0d921ab34c9320242e0febcdeed6f7` diagnostic overlay (`patch-vk-host.mjs` + `remap-vertex-locations.mjs`).
  - `wasys#46 @ 440af66e` SHA-256-pinned open game assets (`fteqw64.exe` + `LibreQuake lite`, zero proprietary assets, zero logins).
- **Zero silent fallback**: Fails closed if OpenGL/software fallback occurs, if DXVK banner / D3D11 init is absent, if shader refusals or unsupported pipelines occur, if `frameA`/`frameB` are blank or unchanged, if `fteqw64.exe` exits non-zero, or if same-page VM shutdown fails to reach `exit={code:0,kind:"halt",reason:"halt"}`.
- **Classification**: `rendererClass: "swiftshader_functional_only"`, `perfClaimAllowed: false`.
