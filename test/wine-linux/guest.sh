#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
export HOME=/root PATH=/usr/lib/wine:/usr/bin:/bin WINEARCH=win64 WINEPREFIX=/wine
export WINEDLLOVERRIDES=mscoree,mshtml= WINEDEBUG=err+all
export XDG_RUNTIME_DIR=/run/user/0
mkdir -p "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
cd /
test -s /wine/system.reg
echo "KW_WINE_PE_SHA=$(sha256sum /probe.exe | cut -d' ' -f1)"
echo KW_WINE_LOADER_BEGIN
/usr/lib/wine/wine64 --version
echo KW_WINE_PE_BEGIN
case "$1" in
    headless) set -- /usr/lib/wine/wine64 /probe.exe --headless-diag ;;
    window)
        export LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=softpipe
        set -- xvfb-run -a -s "-screen 0 640x480x24 -nolisten tcp" \
            /usr/lib/wine/wine64 /probe.exe --gui --auto-click-ms 400 --auto-exit-ms 2500 ;;
    game)
        set -- xvfb-run -a -s "-screen 0 640x480x24" \
          /usr/lib/wine/wine64 /probe.exe --scripted-play --frames 36 --audio-timeout-ms 12000 ;;
    audio)
        ls -la /dev/snd/
        test -c /dev/snd/pcmC0D0p
        if [ -r /proc/asound/cards ]; then cat /proc/asound/cards; fi
        set -- /usr/lib/wine/wine64 /probe.exe --audio-stream --audio-timeout-ms 12000 ;;
    *) exit 4 ;;
esac
# A Wine console writes cursor controls even for spaces. Keep the PE's stdout
# as a byte stream, independent of the display and the Wine diagnostic log.
rc=0
timeout -k 10 300 "$@" </dev/null >/tmp/probe.stdout || rc=$?
cat /tmp/probe.stdout
if [ "$rc" != 0 ]; then echo "KW_WINE_PE_ERROR=$rc"; exit "$rc"; fi
echo KW_WINE_PE_DONE
timeout -k 5 60 /usr/lib/wine/wineserver -w
echo KW_WINE_SERVER_DONE
