
# SPDX-License-Identifier: MIT
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      xserver-xorg-core xserver-xorg-video-fbdev xserver-xorg-input-evdev x11-utils xkb-data \
    && rm -rf /var/lib/apt/lists/*
COPY xorg.conf.d/ /etc/X11/xorg.conf.d/
COPY window.sh /guest.sh
COPY vtest-bridge /usr/bin/
RUN dpkg-query -W >/versions
