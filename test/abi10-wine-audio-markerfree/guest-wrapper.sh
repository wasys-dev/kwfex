#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if grep -qw 'kw.winealsa_trace=1' /proc/cmdline || \
   grep -qw 'kw.winealsa_mode=prototype' /proc/cmdline; then
    export LD_PRELOAD=/usr/lib/libwinealsa_markerfree.so
fi
if grep -qw 'kw.winealsa_mode=prototype' /proc/cmdline; then
    export KWFEX_WINE_MARKERFREE_DRAIN=1
fi
if grep -qw 'kw.winealsa_case=reset-reuse' /proc/cmdline; then
    cp /reset_reuse_probe.exe /probe.exe
fi
if grep -qw 'kw.winealsa_case=reset-close' /proc/cmdline; then
    cp /reset_reuse_probe.exe /probe.exe
    exec /bin/sh /guest-native-reset.sh audio
fi
exec /bin/sh /guest-native.sh audio
