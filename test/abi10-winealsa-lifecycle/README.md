# ABI 10 Winealsa lifecycle overlay probe

This folder owns a CI-only diagnostic overlay for Wine 10. The initial probe
fetches Debian's exact `wine=10.0~repack-6` source package, configures a 64-bit
Wine build, and asks the build system for only `dlls/winealsa.drv`. It does not
build Wine as a whole and does not rebuild either ABI 10 kernel.

Wine source remains inside the ephemeral Debian Trixie GitHub Actions job. Any
future source patch must be a small, separately attributed LGPL-2.1-or-later
patch in this directory; do not copy Wine implementation code into MIT files.
The ABI 10 kernel and unchanged PE hashes are verified before the component
probe. No default behavior is changed.
