# ABI 10 stock-page audio check

This consumer is pinned to C3's published official-page interface at
`wasys-dev/kwfex@b9a1e9ee6f19dd80e1f1a3faaf6fb4f19b87e72b`:

- `test/abi10-official-page/contract.json`
- `test/abi10-official-page/relay-command.mjs`
- C3 entry run `52864294208`

The contract describes the supported stock page (`proton-arm64` + FEX,
`aarch64`, normal `kw-wine-env` ALSA/dmix route). Its relay helper describes a
matched x86-64 `wow64` launch through the same active `KW.vm`, preserving
`DISPLAY=:1`, wland input, DXVK 1.10.3, and the same ALSA/dmix configuration.
The CI check validates those published values and the generated setup/launch
commands. It does not build or boot another page.

The live tail check is deliberately gated on C3's working shared page entry.
When that entry is ready, the single audio scenario must run through the same
active page VM and record SoundSink/AudioWorklet completion and gap telemetry,
the selected Wine flavour, Unix ELF and ICD architectures, and the audio
scenario VM's own `{code: 0, kind: "halt", reason: "halt"}` exit. Mixer output
is judged by audible completion and gap/underrun evidence; unmixed sample hashes
are not an oracle through dmix. A `-nosound` run is not audio evidence.

The C3 relay helper emits commands for `KW.vm.exec`; it is not itself a live
session handle. The current C3 workflow has no reusable-workflow entry or
cross-run VM attachment. Therefore this PR's CI validates the wire-up only
while C3's entry is in progress. It never launches a duplicate page bootstrap.
