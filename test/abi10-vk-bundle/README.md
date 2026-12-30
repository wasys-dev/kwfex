# ABI 10 Vulkan and Wine bundle

This CI-only bundle is pinned to `pithings/unkernel@242405bba3ba617b63044c03e6d7d8ce53bf82f1` (ABI 10) and Desktop's immutable UP CPU artifact from `kwfex#86`, run `52771126678`, artifact `18250663215`. It never consumes ABI 9 kernel, ICD, or host-runtime files.

`abi10-bundle-manifest.json` follows the read-only Z2 contract from `wasys@5a7c21213a81c88c4e3b17be309466998909e0a5`. Its `components` array records byte size and SHA-256 for every uploaded file. The `assets` entries remain compatible with Z2's validator. The x86-64 and arm64 guest ICDs are both built from the same ABI 10 source pin because the upstream Wine setup installs the arm64 system ICD and the x86-64 Wine ICD at separate guest paths.

The browser job uses upstream `test/wine/browser-check.mjs` with its own `kwd3d.exe` from that same pin. It runs Vulkan enumeration, then D3D9 and D3D11 through DXVK 1.10.3, captures the full browser and guest output, passes `KWVK_STATS=1`, and requires unique begin/end markers plus the upstream pixel-readback and 60-present results for each D3D stage. The renderer is explicitly marked `swiftshader_functional_only`; no performance claim is allowed.

Machine close is a separate check against the exact bundle kernel and same Debian/Wine disks. It requires the guest powerdown marker and the upstream runtime's exact `{ code: 0, kind: "halt", reason: "halt" }` result twice. A host-side stop is recorded as failure.

The workflow is the only place that builds images or runs guest applications. Do not run these helpers locally.
