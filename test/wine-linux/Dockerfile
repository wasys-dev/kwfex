# SPDX-License-Identifier: MIT
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      busybox-static wine64 wine xvfb xauth libgl1 libgl1-mesa-dri fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && cp "$(command -v busybox)" /initbox \
    && dpkg-query -W > /versions
ENV WINEPREFIX=/wine WINEARCH=win64 WINEDLLOVERRIDES=mscoree,mshtml= WINEDEBUG=-all HOME=/root
# Prepare a prefix only. The PE itself is never executed in this build.
RUN /usr/lib/wine/wine64 --version && \
    timeout 120 xvfb-run -a sh -ec '/usr/lib/wine/wine64 wineboot --init; /usr/lib/wine/wineserver -w' && \
    test -s /wine/system.reg && rm -rf /tmp/.wine-* /tmp/.X11-unix
COPY pe_scene_probe.exe /probe.exe
COPY guest.sh /guest.sh
