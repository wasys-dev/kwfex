# ABI 10 Winealsa lifecycle overlay probe

This folder owns a CI-only diagnostic overlay for Wine 10. The probe installs
the exact Debian runtime package `wine=10.0~repack-6`, fetches Wine upstream
commit `b073859675060c9211fcbccfd90e4e87520dc2c2` (the Wine 10.0 release), and
asks its build system for only `dlls/winealsa.drv`. The Debian runtime and
upstream source component are compared by `winealsa.so` SONAME, dynamic symbol
set, and `DT_NEEDED` set before the component is considered ABI-compatible. It
does not build Wine as a whole or rebuild either ABI 10 kernel.

Wine source remains inside the ephemeral Debian Trixie GitHub Actions job.
Any source patch stays in this directory with an LGPL-2.1-or-later notice; no
Wine implementation code is copied into MIT modules. The ABI 10 kernel and
unchanged PE hashes are verified before the component probe. No default
behavior is changed.
