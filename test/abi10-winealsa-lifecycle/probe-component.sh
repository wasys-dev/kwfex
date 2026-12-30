#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

out=/out
srcroot=/tmp/wine-source
mkdir -p "$srcroot"
printf 'runtime_source_candidate=%s\n' "$WINE_VERSION" > "$out/summary.txt"

# Add source-package indices while preserving the image's Debian suite and
# component configuration. The source version is pinned below.
sources=/etc/apt/sources.list.d/debian.sources
if [ ! -f "$sources" ]; then
    printf 'BLOCKER: missing Debian deb822 source file %s\n' "$sources" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
sed -i 's/^Types: deb$/Types: deb deb-src/' "$sources"
apt-get update -qq

runtime_versions=$(apt-cache policy wine64 wine | sed -n '/Candidate:/p')
printf '%s\n' "$runtime_versions" >> "$out/summary.txt"
if ! apt-cache show "wine64=$WINE_VERSION" >/dev/null 2>&1; then
    printf 'BLOCKER: exact runtime package wine64=%s is absent from the Trixie indexes\n' "$WINE_VERSION" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi

if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential autoconf automake bison flex dpkg-dev pkg-config libasound2-dev binutils python3 ca-certificates \
    "wine=$WINE_VERSION" "wine64=$WINE_VERSION" \
    > "$out/dependencies.log" 2>&1; then
    printf 'BLOCKER: exact Wine runtime package install failed for wine=%s and wine64=%s\n' \
        "$WINE_VERSION" "$WINE_VERSION" >> "$out/summary.txt"
    tail -n 80 "$out/dependencies.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
wine --version >> "$out/summary.txt" 2>&1 || true
dpkg-query -W -f='${binary:Package}=${Version}\n' wine wine64 libwine:amd64 \
    >> "$out/summary.txt" 2>&1 || true
runtime_component=$(find /usr/lib -type f -name winealsa.so -print -quit)
if [ -z "$runtime_component" ]; then
    printf 'BLOCKER: installed matching Wine runtime has no winealsa.so component\n' >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
printf 'runtime_component=%s\n' "$runtime_component" >> "$out/summary.txt"
readelf -h "$runtime_component" > "$out/runtime-component-elf.txt"
readelf -d "$runtime_component" >> "$out/runtime-component-elf.txt"
readelf --version-info "$runtime_component" >> "$out/runtime-component-elf.txt"
nm -D --defined-only "$runtime_component" > "$out/runtime-component-symbols.txt"
sha256sum "$runtime_component" > "$out/runtime-component-sha256.txt"
if ! (cd "$srcroot" && apt-get source "wine=$WINE_VERSION") > "$out/source-fetch.log" 2>&1; then
    printf 'BLOCKER: pinned Wine source package fetch failed: wine=%s\n' "$WINE_VERSION" >> "$out/summary.txt"
    tail -n 80 "$out/source-fetch.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi

source_dir=$(find "$srcroot" -mindepth 1 -maxdepth 1 -type d -name 'wine-*' -print -quit)
if [ -z "$source_dir" ]; then
    printf 'BLOCKER: dpkg-source did not create a Wine source directory\n' >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi

printf 'source_dir=%s\n' "$(basename "$source_dir")" >> "$out/summary.txt"
for relpath in configure configure.ac dlls/winealsa.drv/Makefile.in dlls/winealsa.drv/alsa.c; do
    if [ -f "$source_dir/$relpath" ]; then
        printf 'source_file=%s present\n' "$relpath" >> "$out/summary.txt"
    else
        printf 'source_file=%s absent\n' "$relpath" >> "$out/summary.txt"
    fi
done
if [ ! -f "$source_dir/dlls/winealsa.drv/Makefile.in" ]; then
    printf 'BLOCKER: pinned Wine source lacks dlls/winealsa.drv/Makefile.in after Debian patches\n' >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
if [ ! -f "$source_dir/configure" ] && [ -f "$source_dir/configure.ac" ]; then
    if ! (cd "$source_dir" && autoreconf -fi) > "$out/autoconf.log" 2>&1; then
        printf 'BLOCKER: matching Wine configure and auxiliary files could not be regenerated from configure.ac\n' >> "$out/summary.txt"
        tail -n 100 "$out/autoconf.log" >> "$out/summary.txt"
        printf blocked > "$out/status"
        exit 0
    fi
fi
if [ ! -f "$source_dir/configure" ]; then
    printf 'BLOCKER: pinned Wine source has neither a usable configure nor a regeneratable configure.ac\n' >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
printf 'source_version=' >> "$out/summary.txt"
dpkg-parsechangelog -l "$source_dir/debian/changelog" -S Version >> "$out/summary.txt"

# Debian omits generated protocol headers from the source archive. Generate
# the standard Wine protocol headers required by config.status; this does not
# build any Wine component.
if ! (cd "$source_dir" && tools/make_requests) > "$out/source-prerequisites.log" 2>&1; then
    printf 'BLOCKER: Wine source protocol headers could not be generated\n' >> "$out/summary.txt"
    tail -n 100 "$out/source-prerequisites.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
if ! python3 - "$source_dir/dlls/winevulkan/make_vulkan" <<'PY' > "$out/vulkan-generation.log" 2>&1
import sys
import urllib.request

url = "https://raw.githubusercontent.com/wine-mirror/wine/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/winevulkan/make_vulkan"
urllib.request.urlretrieve(url, sys.argv[1])
print("WINE_VULKAN_GENERATOR_COMMIT=b073859675060c9211fcbccfd90e4e87520dc2c2")
PY
then
    printf 'BLOCKER: pinned Wine Vulkan headers could not be generated for component configuration\n' >> "$out/summary.txt"
    tail -n 100 "$out/vulkan-generation.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
if ! (cd "$source_dir" && python3 dlls/winevulkan/make_vulkan) >> "$out/vulkan-generation.log" 2>&1; then
    printf 'BLOCKER: pinned Wine Vulkan headers could not be generated for component configuration\n' >> "$out/summary.txt"
    tail -n 100 "$out/vulkan-generation.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
if ! python3 - "$source_dir" <<'PY' >> "$out/vulkan-generation.log" 2>&1
import os
import sys
import urllib.request

root = sys.argv[1]
commit = "b073859675060c9211fcbccfd90e4e87520dc2c2"
for name in ("wgl.h", "wgl_driver.h"):
    relpath = "include/wine/" + name
    url = "https://raw.githubusercontent.com/wine-mirror/wine/" + commit + "/" + relpath
    urllib.request.urlretrieve(url, os.path.join(root, relpath))
    print("WINE_GENERATED_HEADER=" + relpath + " commit=" + commit)
PY
then
    printf 'BLOCKER: pinned Wine WGL headers could not be restored for component configuration\n' >> "$out/summary.txt"
    tail -n 100 "$out/vulkan-generation.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi

if ! (cd "$source_dir" && ./configure --enable-win64 --without-x --without-freetype) > "$out/configure.log" 2>&1; then
    printf 'BLOCKER: Wine %s configuration failed before the isolated component target\n' "$WINE_VERSION" >> "$out/summary.txt"
    tail -n 100 "$out/configure.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi

if [ ! -f "$source_dir/dlls/winealsa.drv/Makefile" ]; then
    printf 'BLOCKER: configure did not generate dlls/winealsa.drv/Makefile; ALSA component was not enabled\n' >> "$out/summary.txt"
    grep -iE 'alsa|winealsa' "$out/configure.log" | tail -n 40 >> "$out/summary.txt" || true
    printf blocked > "$out/status"
    exit 0
fi

set +e
(cd "$source_dir" && timeout 30m make -C dlls/winealsa.drv -j2) > "$out/component-build.log" 2>&1
build_rc=$?
set -e
printf 'component_target=make -C dlls/winealsa.drv -j2\ncomponent_build_rc=%s\n' "$build_rc" >> "$out/summary.txt"
if [ "$build_rc" -ne 0 ]; then
    printf 'BLOCKER: the matching source could not build the isolated winealsa target (no whole-Wine build attempted)\n' >> "$out/summary.txt"
    tail -n 120 "$out/component-build.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi

find "$source_dir/dlls/winealsa.drv" -type f \( -name 'winealsa.so' -o -name 'winealsa.drv.so' \) -print > "$out/component-files.txt"
if [ ! -s "$out/component-files.txt" ]; then
    printf 'BLOCKER: isolated target returned success but no winealsa shared component was produced\n' >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
while IFS= read -r file; do
    readelf -h "$file" >> "$out/component-elf.txt"
    readelf -d "$file" >> "$out/component-elf.txt"
    sha256sum "$file" >> "$out/component-sha256.txt"
    nm -D --defined-only "$file" > "$out/$(basename "$file").symbols.txt"
    cp "$file" "$out/$(basename "$file")"
done < "$out/component-files.txt"
printf 'WINEALSA_COMPONENT_TARGET=PASS\n' >> "$out/summary.txt"
printf pass > "$out/status"
