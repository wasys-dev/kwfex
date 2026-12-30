
# SPDX-License-Identifier: MIT
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      xserver-xorg-core xserver-xorg-video-fbdev xserver-xorg-input-evdev x11-utils xkb-data \
    && rm -rf /var/lib/apt/lists/*
COPY xorg.conf.d/ /etc/X11/xorg.conf.d/
COPY window.sh /guest.sh
COPY vtest-bridge /usr/bin/
RUN dpkg-query -W >/versions
COPY arcade.exe /arcade.exe
RUN printf '%s\n' 'pcm.!default { type plug slave.pcm "hw:0,0" }' 'ctl.!default { type hw card 0 }' > /etc/asound.conf
RUN timeout 120 xvfb-run -a sh -ec '/usr/lib/wine/wine64 reg add "HKCU\\Software\\Wine\\Drivers" /v Audio /d alsa /f; /usr/lib/wine/wineserver -w'
