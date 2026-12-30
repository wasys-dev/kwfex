#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if grep -qw 'kw.winealsa_trace=1' /proc/cmdline; then
    export LD_PRELOAD=/usr/lib/libwinealsa_trace.so
fi
exec /bin/sh /guest-native.sh "$@"
