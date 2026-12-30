# ABI 10 marker-free Wine ALSA observation

This CI-only experiment boots the pinned ABI 10 UP32 and UP64 kernels. It runs
the unchanged `pe_scene_probe.exe` artifact and a separate MIT reset-then-reuse
PE. The latter writes a long tagged buffer, calls `waveOutReset` while it is
active, then either closes immediately (terminal-sequence comparison) or writes
a second tagged buffer on the same WinMM handle and waits for natural
completion. Neither PE writes marker files or emits lifecycle messages.

The interposer is pass-through only. It resolves and forwards ALSA calls,
preserves each return value and `errno`, and records call order, handle, timing,
caller object/offset for `snd_pcm_drop` and `snd_pcm_close`, and observed PCM
state queries. It never calls `snd_pcm_drain` or changes reset behavior.

The result distinguishes a marker-free pre-drop Wine call-site signal from a
sequence that is identifiable only after the drop. If both workloads reach the
same `snd_pcm_drop` caller with no different pre-drop state discriminator, the
experiment reports Case B and stops at ALSA. It does not infer natural
completion from clip length, elapsed time, a marker file, or a post-drop event.

All compilation and execution happen in GitHub Actions. The workflow consumes
the pinned ABI 10 artifact from run `52771126678` / artifact `18250663215` and
the unchanged PE artifact from `wasys-dev/wasys` run `52761721730` / artifact
`18243874768`.
