# ABI 10 official Wine page entry

This entry reuses the immutable ABI 10 assets from kwfex PR #91 and the official page at `pithings/unkernel@242405bba3ba617b63044c03e6d7d8ce53bf82f1`. It does not build a new Debian image or graphics stack. The workflow downloads and verifies the #91 bundle, stages those same files into the pinned upstream checkout, runs upstream `test/wine/page-check.mjs`, and reuses #91's machine-close oracle.

## Pinned inputs

- Upstream: `242405bba3ba617b63044c03e6d7d8ce53bf82f1` (ABI 10).
- CPU artifact: run `52771126678`, artifact `18250663215`, `UP` kernels from the same upstream pin.
- Frozen bundle: PR #91, commit `5818e352938ab3672dcca3afe51a74030d5cd82c`, run `52817083327`, artifact `18270370386`, digest `sha256:4795754897ea95d708aec414053dd7eef36bf1d7eddb6b141eb9b4a253cec95b`.
- The earlier #91 bundle `18263729044` (run `52806943942`) is superseded and not consumed. Its artifact digest is recorded in `contract.json`.
- Z2's read-only ABI 10 validator is pinned to `wasys@5a7c21213a81c88c4e3b17be309466998909e0a5`, artifact `18248628645`.

`contract.json` records the exact hashes and paths for the CPU kernels, Debian image, kernel wasm, Wine disks, host source archive, Naga wasm, both ICDs, and the x86 probe PE. CI checks the bundle manifest with the frozen #91 verifier and the pinned Z2 ABI 10 contract before staging anything.

## Official stock-page reference

The upstream page at this pin selects `proton-arm64` and FEX. Its Wine Unix ELF is AArch64 and the guest ICD is the arm64 build with library path `/usr/lib/kw/libvulkan_kw.so`. The page uses wland and its Xwayland relay (`DISPLAY=:1`, `winex11.drv` by default); the unmodified page checker exercises browser typing, a mouse-opened menu, and Save As. `kw-wine-env` retains the normal ALSA setup and configures `dmix` when the guest sound device is present. The run does not set `KW_WINE_SOUND=null` or claim that the browser test measured audio output.

The workflow points the upstream page source selector at the already-staged #91 ABI 10 files. This matters because the pinned upstream source checkout's latest public release advertises ABI 7; allowing its default release selection would reject the ABI 10 checkout before the page starts. No kernel or distro is rebuilt. The page's optional Wine-app archive is generated from the pinned upstream source before Vite starts, then supplied explicitly; this prevents its first-run generation from causing a dev-server reload during the UI test. From the `vendor/unkernel` repository root, the reusable sequence is:

```sh
bash guest/wine/programs.sh vendor/build/wine/wine-programs.bin
KW_KERNEL="$PWD/vendor/build/bundle/unkernel.wasm" \
KW_DISTROS="$PWD/vendor/build/distro" \
KW_WINE_PROGRAMS="$PWD/vendor/build/wine/wine-programs.bin" \
node --experimental-strip-types test/wine/page-check.mjs \
  --gpu --cpus 1 --mem 2048 --tiles wine --again \
  --shots "$RUNNER_TEMP/official-page-shots" --timeout 1800 --verbose
```

The verified Actions run passed typing, mouse menu, Save As, and warm relaunch. `--gpu` selects the page check's host-GPU mode; Chrome logged unavailable Vulkan surface extensions on the hosted runner. The result is functional UI evidence only, with no renderer or performance claim.

The page-check result is kept distinct from the machine-close proof. The latter invokes the exact frozen #91 `test/abi10-vk-bundle/machine-close.mjs` with the same kernel, Debian root, and Wine disks. It requires `C3_GUEST_POWERDOWN`, awaits `vm.exited`, checks `{ code: 0, kind: "halt", reason: "halt" }` twice, and fails if it calls `vm.stop()` to force completion. This avoids describing browser-process termination as guest poweroff.

On Actions' software renderer, report `rendererClass: "swiftshader_functional_only"` and `perfClaimAllowed: false`. No renderer timing is an acceptance result.

## Opt-in in-session consumer

`in-session-runner.mjs` is an isolated runner overlay for the pinned upstream page. Ordinary PR checks still run the unmodified `test/wine/page-check.mjs`. A `workflow_dispatch` with `consumer=z3` or `consumer=c1` checks out the selected consumer commit read-only, skips the unrelated Notepad page-check and separate close-only VM, opens the same pinned ABI 10 page, and calls `runOfficialPageScenario(ctx)` before closing that page.

The runner supplies the frozen V1 `OfficialPageConsumerContext`: a live Playwright page, the parsed `contract.json`, same-page `KW.vm` relay helpers, renderer/audio/runtime metadata snapshots, per-run evidence directory, run indexes, and an idempotent `shutdownSamePageVm()`. It opens the upstream Windows folder and activates its Wine tile on the official page, then waits for the selected Wine library directory and the tile's Notepad window in that same guest before calling the consumer. Relay commands use the same guest `bash -lc` form as upstream `test/wine/page-check.mjs`, preserving the flavour argument when sourcing `kw-wine-env`. Shutdown runs `sync`, captures `C3_GUEST_POWERDOWN`, issues `sudo poweroff` on that exact `KW.vm`, then awaits that VM's `{ code: 0, kind: "halt", reason: "halt" }` result with a bounded timeout. It never invokes `vm.stop()` and never substitutes another boot. Failure screenshots, consumer outputs, browser/server logs, and close records are uploaded even when the job fails.

For Z3, the runner fetches the two exact open-game inputs inside each scenario guest and verifies the pinned ZIP and executable SHA-256s before invoking the consumer. The files remain scenario data; no Debian, kernel, Wine, or graphics image is rebuilt. Each Z3 arm gets its own page VM and its own same-VM halt result.

For C1, the workflow checks out the consumer read-only at the requested full commit SHA and downloads the pinned `pe_scene_probe.exe` from wasys run `52761721730`, artifact `18243874768`. It verifies the artifact identity and PE SHA-256 `1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929` before passing its host path to the consumer. The C1-only browser init overlay instruments the pinned upstream `kw-pcm` AudioWorklet after the first audio snapshot, records its real stereo Float32 output, and returns the samples with the upstream SoundHost and AudioWorklet counters. It does not enable capture in the baseline or Z3 runs. C1 still decides whether the actual dmix route and audible tail pass; missing capture or counters remain blocked/failing evidence.

Example after Z3's consumer module is published:

```sh
gh workflow run abi10-official-page.yml \
  --repo wasys-dev/kwfex \
  --ref codex/c3-abi10-official-page \
  -f consumer=z3 \
  -f consumer_sha=0bef6613e99681d2e81c61dfee9472b48c1c6791
```

The `c1` choice accepts the reviewed `C1 #107` head `a9ffa5bd54fd52a269cb840a5624662c846866f2` and the live run uses the exact pinned PE artifact above.

```sh
gh workflow run abi10-official-page.yml \
  --repo wasys-dev/kwfex \
  --ref codex/c3-abi10-official-page \
  -f consumer=c1 \
  -f consumer_sha=a9ffa5bd54fd52a269cb840a5624662c846866f2
```

## Matched x86-64 desktop-relay contract

For a future x86 Thunk comparison, keep the existing official-page `KW.vm` and its wland/Xwayland and browser input path. The intended `wow64` Unix ELF is x86-64; `kw-wine-env wow64` selects `VK_DRIVER_FILES=/usr/lib/kw/x86_64/kw_icd.json`, which names `/usr/lib/kw/x86_64/libvulkan_kw.so`. The pinned `dxvk-1` payload is DXVK 1.10.3 (`8d1a3c912761b450c879f98478ae64f6f6639e40ce6848170a0f6b8596fd53c6`). However, the live guest inventory in C1 run `52889808641` (artifact `18298967765`) found `/opt/wine/wow64/lib/wine` and `/opt/wine/proton-x86_64/files/lib/wine` absent; only the `proton-arm64` library was present. The x86 command below describes the intended relay invocation, but it cannot launch against frozen #91 as currently packaged. A separately pinned matching x86 Wine asset is required before live x86 use.

After the app page has created the VM, generate the safe guest command for the consumer's program and call it through that same page instance:

```sh
node test/abi10-official-page/relay-command.mjs \
  --flavour wow64 --program /game/your-probe.exe -- --your-argument
```

The JSON result contains a `vmExec.configureDxvk` command and a separate `vmExec.launchProgram` command. If a matching x86 Wine asset is supplied, run setup once on that prefix, then use the launch command in each comparison arm through the same `KW.vm.exec("sh", ["-lc", launchProgram], { timeout: 300000 })` page instance. `vmExec.guestCommand` is the convenience setup-plus-launch sequence for one-off use. Keep the page VM alive while the consumer observes its window and sends input. The helper's `proton-x86_64` option describes the upstream selector and dual x86_64/i386 ICD list. Do not compare the stock `proton-arm64` page timings with an x86 route.

`#94 @ e76bcdbe` remains an optional device-only workaround. If a measured device needs it at `maxVertexAttributes=16`, apply the same workaround to both x86 arms and record its exact input. It is not enabled by this entry.

The frozen #91 browser evidence also has a known D3D9 failure: `vkCreateGraphicsPipelines` rejected shader location 16 at a device limit of 16, and the expected green pixel was the clear color `[51, 102, 204]`. D3D11 passed on that run. This came from #91's separate browser smoke, not from an official-page x86 attachment; the shared entry does not claim otherwise.

## Consumers

- Z3 uses the official stock page and its actual page-to-wland browser input path for the game scenario.
- C1 uses the same stock page's normal mixer configuration for the single audio-tail reproduction.
- Z2 consumes `contract.json`, route verification output, per-stage page logs, the x86 launch JSON, and machine-close report. It must preserve the architecture and renderer labels above.

The route checker verifies only pinned source/configuration. It explicitly does not claim that this workflow has executed an x86 application through the official page VM; that remains a consumer launch using the published helper contract.
