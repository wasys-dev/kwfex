# ABI 10 Wine audio lifecycle fixture

This CI-only fixture boots the stock ABI 10 UP32 and UP64 kernels from the
immutable `kwfex#86` artifact. It builds one deterministic WinMM PE and runs
that same PE in both arms.

The PE reports a natural-completion signal only after each header is `WHDR_DONE`
and `waveOutUnprepareHeader` succeeds, immediately before `waveOutClose`. It
reports an explicit-reset signal immediately before `waveOutReset` while the
24,000-frame header is still active. The signal file is a test-only cross-layer
observation aid. The ALSA interposer never infers lifecycle from an accepted
frame count. In the opt-in arm it attempts a bounded nonblocking drain only
when the natural-completion signal is present; the reset signal is forwarded
to the original `snd_pcm_drop` without a drain.

The control arm does not set `LD_PRELOAD`. Both arms use the same PE, root disk,
kernel artifact, audio format, clip ordering, and SoundSink capture. The
interposer logs ALSA write/drop/drain/close ordering and queue snapshots. The
fixture does not change kernel behavior or select a production policy.
