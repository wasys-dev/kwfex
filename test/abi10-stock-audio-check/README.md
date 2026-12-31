# ABI 10 stock-page audio consumer

`run-stock-audio-consumer.mjs` is an executable consumer for C3's in-session
official-page callback. It uses the live `KW.vm` relay provided by C3 and does
not create a page, boot a VM, build an image, or run a separate close boot.

The consumer requires `scenarioOptions.peHostPath` (or `peBytes`) to refer to
the immutable `pe_scene_probe.exe` with SHA-256
`1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929`. It
verifies the bytes on the runner, stages them through `ctx.relay.writeFile`,
checks the guest-side SHA-256, and launches that exact PE through
`ctx.relay.buildWineEnvCommand` and `ctx.relay.exec`.

## Audio evidence expected from C3

The consumer takes pre-playback and post-playback telemetry snapshots. For a
tail verdict, the post-playback snapshot must include post-mixer browser PCM
capture, in addition to the source and AudioWorklet counters. A supported
capture shape is:

```js
{
  soundSink: { frames, chunks },
  audioWorklet: { mode, state, sampleRate, framesRendered, underruns, dropped },
  capture: {
    stage: "audio-worklet-output",
    format: "s16le",
    channels: 2,
    sampleRate: 48000,
    incremental: true,
    data: Uint8Array
  }
}
```

`capture.data` may instead be exposed as `pcmS16LEBase64`. The capture must
represent the interval since the preceding snapshot (or be cumulative with a
stable byte prefix). The consumer classifies the non-silent output window and
following silence separately. It does not compare an unmixed sample hash.
Counter-only or pre-mixer-only evidence is reported `BLOCKED`; no stock-mixer
tail conclusion is inferred from it.

The route probe is wrapped with `buildWineEnvCommand` and checks the same
session's `/etc/asound.conf`, playback device, and `KW_WINE_SOUND` value. It
requires `pcm.!default` to route through `kwmix` configured as `dmix`. `-nosound`,
`KW_WINE_SOUND=null`, disabled sound, and missing device/config are not valid
audio evidence.

Every outcome calls `ctx.shutdownSamePageVm()` and requires that same VM's
awaited `{ code: 0, kind: "halt", reason: "halt" }`, with no separate-boot
fallback, timeout, or forced stop. The mock CI suite checks the consumer logic
against the pinned PE but does not boot the official page. C3 remains the only
owner of live page setup and invokes this module when its in-session consumer
hook is available.
