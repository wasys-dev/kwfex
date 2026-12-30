#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
export HOME=/root PATH=/usr/lib/wine:/usr/bin:/bin WINEARCH=win64 WINEPREFIX=/wine
export WINEDLLOVERRIDES=mscoree,mshtml= WINEDEBUG=err+all
export XDG_RUNTIME_DIR=/run/user/0 DISPLAY=:0 GALLIUM_DRIVER=softpipe LIBGL_ALWAYS_SOFTWARE=1
mkdir -p "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
cd /
set -- /probe.exe --gui --auto-click-ms 0 --auto-exit-ms 15000
if grep -qw 'wine_game=1' /proc/cmdline; then
    set -- /arcade.exe --interactive --max-frames 600 --renderer opengl --audio-timeout-ms 12000
fi
echo "KW_WINE_PE_SHA=$(sha256sum "$1" | cut -d' ' -f1)"
ls -l /dev/fb0 /dev/input/
bridge=
cleanup() {
    if [ -n "$bridge" ]; then
        kill "$bridge" 2>/dev/null || :
        wait "$bridge" || :
        tail -10 /tmp/bridge.log
    fi
    kill "$server" 2>/dev/null || :
    wait "$server" || :
    grep -Ei 'evdev|fbdev|\(EE\)|error|failed|fatal' /tmp/xlog /tmp/xerr | tail -55 || :
}
/usr/lib/xorg/Xorg :0 -noreset -nolisten tcp -logfile /tmp/xlog >/tmp/xerr 2>&1 &
server=$!
trap cleanup EXIT
i=0
until [ -S /tmp/.X11-unix/X0 ]; do
    kill -0 "$server"
    i=$((i+1)); [ "$i" -lt 300 ]
    sleep 0.1
done
timeout 30 xdpyinfo | grep dimensions
echo KW_X_READY
# Use the same X server in both cases. Change the client driver only.
export LIBGL_KOPPER_DISABLE=1
if grep -qw 'wine_renderer=virgl' /proc/cmdline; then
    /usr/bin/vtest-bridge bridge --link vsock:2:1019 >/tmp/bridge.log 2>&1 &
    bridge=$!
    i=0
    until [ -S /tmp/.virgl_test ]; do
        kill -0 "$bridge"
        i=$((i+1)); [ "$i" -lt 200 ]
        sleep 0.1
    done
    export GALLIUM_DRIVER=virpipe
fi
echo "KW_WINE_DRIVER=$GALLIUM_DRIVER"
rc=0
timeout -k 10 300 /usr/lib/wine/wine64 "$@" </dev/null >/tmp/probe.stdout || rc=$?
cat /tmp/probe.stdout
[ "$rc" = 0 ] || exit "$rc"
timeout -k 5 60 /usr/lib/wine/wineserver -w
echo KW_WINE_SERVER_DONE
