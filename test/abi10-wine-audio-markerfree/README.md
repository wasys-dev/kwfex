# ABI 10 marker-free Wine ALSA observation

This CI-only experiment boots the pinned ABI 10 UP32 and UP64 kernels. It runs
the unchanged `pe_scene_probe.exe` artifact and a separate MIT reset-then-reuse
PE. The latter writes a long tagged buffer, calls `waveOutReset` while it is
active, then either closes immediately (terminal-sequence comparison) or writes
a second tagged buffer on the same WinMM handle and waits for natural
completion. Neither PE writes marker files or emits lifecycle messages.

Three arms run for the unchanged PE and both reset workloads: an uninstrumented
control, a pass-through trace, and a CI-only prototype. The trace forwards each
ALSA call with its original return value and `errno`; it does not call drain.
The prototype is enabled only by `kw.winealsa_mode=prototype` in this workflow.
It gates a bounded drain on Wine 10's observed `alsa_release_stream` caller
site (`winealsa.so+0x421f`) and a per-PCM reset/write state. Wine's explicit
`alsa_reset` drop is at `winealsa.so+0x4691` and is never drained. A reset
followed by close without another successful write also suppresses the release
drain; a successful post-reset write permits the later natural release path.
The original `snd_pcm_drop` is forwarded once, with its return value and
`errno` preserved. The prototype uses no frame count, timing heuristic, marker
file, or application side channel.

All three arms include the unchanged PE plus a separate MIT reset-then-reuse
PE. It resets a long active clip and either closes or plays a second clip on
the same `HWAVEOUT`. No marker files are written. The comparison records
callsite, PCM state/delay/availability, bounded-drain attempts, reset-drop
latency, exact tagged PCM hashes, and clean ABI 10 halts.

All compilation and execution happen in GitHub Actions. The workflow consumes
the pinned ABI 10 artifact from run `52771126678` / artifact `18250663215` and
the unchanged PE artifact from `wasys-dev/wasys` run `52761721730` / artifact
`18243874768`.
