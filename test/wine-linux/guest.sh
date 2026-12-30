#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
export HOME=/root PATH=/usr/lib/wine:/usr/bin:/bin WINEARCH=win64 WINEPREFIX=/wine
export WINEDLLOVERRIDES=mscoree,mshtml= WINEDEBUG=err+all
cd /
test -s /wine/system.reg
echo "KW_WINE_PE_SHA=$(sha256sum /probe.exe | cut -d' ' -f1)"
echo KW_WINE_LOADER_BEGIN
/usr/lib/wine/wine64 --version
echo KW_WINE_PE_BEGIN
timeout -k 10 300 /usr/lib/wine/wine64 /probe.exe --headless-diag
echo KW_WINE_PE_DONE
timeout -k 5 60 /usr/lib/wine/wineserver -w
echo KW_WINE_SERVER_DONE
