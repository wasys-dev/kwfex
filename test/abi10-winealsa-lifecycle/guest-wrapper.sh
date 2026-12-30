#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

if grep -qw 'kw.winealsa_case=reset-close' /proc/cmdline; then
    cp /reset_reuse_probe.exe /probe.exe
    exec /bin/sh /guest-native-reset.sh audio
fi
if grep -qw 'kw.winealsa_case=reset-reuse' /proc/cmdline; then
    cp /reset_reuse_probe.exe /probe.exe
fi
exec /bin/sh /guest-native.sh audio
