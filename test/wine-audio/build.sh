#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
src=vendor/wasys/integration/upstream-wine-pe
out=$RUNNER_TEMP/wine-linux/context
if [[ ${ARCADE:-0} == 1 ]]; then
  x86_64-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror -s -Wl,--no-insert-timestamp \
    -o "$out/pe_scene_probe.exe" vendor/wasys/integration/upstream-open-pe64-game/open_pe64_arcade.c \
    -lgdi32 -luser32 -lkernel32 -lopengl32
else
for stage in vert frag; do
  glslangValidator -V --vn "g_pe_vk_${stage}_spv" -o "$out/$stage.h" "$src/pe_vk_probe.$stage"
done
cat "$out/vert.h" "$out/frag.h" >"$out/pe_vk_shaders.h"
x86_64-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror -I"$out" -s -Wl,--no-insert-timestamp \
  -o "$out/pe_scene_probe.exe" "$src/pe_scene_probe.c" "$src/pe_vk_draw.c" \
  -lgdi32 -luser32 -lkernel32 -lopengl32
fi
cat >>"$out/Dockerfile" <<'DOCKER'

RUN printf '%s\n' 'pcm.!default { type plug slave.pcm "hw:0,0" }' 'ctl.!default { type hw card 0 }' > /etc/asound.conf
RUN timeout 120 xvfb-run -a sh -ec '/usr/lib/wine/wine64 reg add "HKCU\\Software\\Wine\\Drivers" /v Audio /d alsa /f; /usr/lib/wine/wineserver -w'
DOCKER
