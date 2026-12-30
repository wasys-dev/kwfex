# ABI 10 Winealsa lifecycle overlay

This Actions-only diagnostic compares the stock Wine 10 ALSA component with a
separately built Wine-side lifecycle overlay. The overlay patch targets the
pinned Wine 10.0 source commit `b073859675060c9211fcbccfd90e4e87520dc2c2` and
is marked LGPL-2.1-or-later. Wine source and the patch remain in the Wine
component build; no Wine implementation is copied into MIT `kwfex` modules.

Before the overlay build, CI verifies the pinned ABI 10 kernels from `#86`
(`pithings/unkernel` `242405bba3ba617b63044c03e6d7d8ce53bf82f1`) and the
unchanged `pe_scene_probe.exe` SHA-256. It builds only
`dlls/winealsa.drv` against the matching Debian Trixie Wine 10.0 runtime and
checks the Unixlib SONAME, exported symbols, and `DT_NEEDED` set. There is no
kernel rebuild and no full Wine build.

The overlay nominates a release drain only after a started render stream has
nonzero written audio, no Wine-held frames, no outstanding render-buffer
operation, and no write/XRUN error. It records the ALSA-accounted count before
Wine's existing safe rewind, then drains only the remaining PCM queue at
release. The ALSA handle was opened nonblocking by Wine. Eligible release
drains make at most ten attempts with at most 10 ms waits. `alsa_reset` clears
eligibility before its existing immediate `snd_pcm_drop` / reset / prepare
sequence; a successful later start clears the reset marker and requires a
fresh completed render cycle. Capture, unstarted streams, outstanding
playback, and errored streams never enter the drain path. The original
terminal `snd_pcm_drop` and `snd_pcm_close` remain in place.

CI runs the same frozen PE and the reset-close / reset-then-reuse probe on
UP32 and UP64 against baseline and overlay root filesystems. It checks the
4,800- and 9,600-frame tag hashes, reports silent pad separately, bounds
release/reset timing, verifies zero reset drains, and requires every VM to
halt with `{kind:"halt", reason:"halt", code:0}`. This is diagnostic-only;
it does not enable the overlay outside this test.

If the pinned Wine component patch cannot apply or the isolated target cannot
build, CI records the concrete blocker and stops before any whole-Wine build.
It then runs the pinned ABI 10 baseline with the unchanged PE and reset/reuse
probe on both widths. That fallback result is labeled baseline-only and never
reported as overlay or drain-path evidence.
