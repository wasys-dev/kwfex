#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if grep -qw 'kw.winealsa_lifecycle=1' /proc/cmdline; then
    export LD_PRELOAD=/usr/lib/libwinealsa_lifecycle.so
    export KWFEX_WINE_LIFECYCLE_DRAIN=1
fi
exec /bin/sh /guest-native.sh "$@"
