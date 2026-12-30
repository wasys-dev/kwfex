#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
arm=control
probe=0
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        kw.winealsa_arm=*) arm=${arg#*=} ;;
        kw.winealsa_probe=1) probe=1 ;;
    esac
done
if [ "$arm" != control ]; then
    export LD_PRELOAD=/usr/lib/libwinealsa_completion.so
    export KWFEX_WINEALSA_ARM="$arm"
fi
if [ "$probe" = 1 ]; then
    test "$arm" = reset-drop
    exec /usr/local/bin/alsa_explicit_drop_probe
fi
exec /bin/sh /guest-native.sh "$@"
