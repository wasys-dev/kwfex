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
    build-essential bison flex git pkg-config libasound2-dev binutils ca-certificates patch \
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
source_commit=b073859675060c9211fcbccfd90e4e87520dc2c2
source_dir="$srcroot/wine-v10"
mkdir -p "$source_dir"
if ! (cd "$source_dir" && git init -q && \
    git remote add origin https://github.com/wine-mirror/wine.git && \
    git fetch --depth 1 origin "$source_commit" && \
    git checkout --quiet --detach FETCH_HEAD) > "$out/source-fetch.log" 2>&1; then
    printf 'BLOCKER: pinned Wine 10.0 upstream source fetch failed\n' >> "$out/summary.txt"
    tail -n 80 "$out/source-fetch.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
actual_commit=$(git -C "$source_dir" rev-parse HEAD)
source_version=$(cat "$source_dir/VERSION")
printf 'source_dir=%s\nsource_commit=%s\nsource_version=%s\n' \
    "$(basename "$source_dir")" "$actual_commit" "$source_version" >> "$out/summary.txt"
if [ "$actual_commit" != "$source_commit" ] || [ "$source_version" != 'Wine version 10.0' ]; then
    printf 'BLOCKER: fetched Wine source does not match the pinned Wine 10.0 release commit\n' >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
sha256sum /src/winealsa-lifecycle.patch > "$out/winealsa-lifecycle-patch.sha256"
if ! (cd "$source_dir" && patch --batch --forward --fuzz=0 --dry-run -p1 \
    < /src/winealsa-lifecycle.patch) > "$out/patch-check.log" 2>&1; then
    printf 'BLOCKER: lifecycle patch does not apply cleanly to the pinned Wine 10.0 source\n' >> "$out/summary.txt"
    cat "$out/patch-check.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
if ! (cd "$source_dir" && patch --batch --forward --fuzz=0 -p1 \
    < /src/winealsa-lifecycle.patch) > "$out/patch-apply.log" 2>&1; then
    printf 'BLOCKER: lifecycle patch application failed on pinned Wine 10.0 source\n' >> "$out/summary.txt"
    cat "$out/patch-apply.log" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
printf 'winealsa_lifecycle_patch=applied source=Wine-10.0 license=LGPL-2.1-or-later\n' >> "$out/summary.txt"
for relpath in configure configure.ac dlls/winealsa.drv/Makefile.in dlls/winealsa.drv/alsa.c; do
    if [ ! -f "$source_dir/$relpath" ]; then
        printf 'BLOCKER: pinned Wine source lacks %s\n' "$relpath" >> "$out/summary.txt"
        printf blocked > "$out/status"
        exit 0
    fi
done
if ! (cd "$source_dir" && tools/make_requests) > "$out/source-prerequisites.log" 2>&1; then
    printf 'BLOCKER: pinned Wine protocol headers could not be generated\n' >> "$out/summary.txt"
    tail -n 100 "$out/source-prerequisites.log" >> "$out/summary.txt"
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
first_component=$(find "$source_dir/dlls/winealsa.drv" -type f -name winealsa.so -print -quit)
if [ -z "$first_component" ]; then
    printf 'BLOCKER: isolated target did not produce the Wine Unixlib winealsa.so\n' >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
readelf -d "$first_component" | sed -n 's/.*(SONAME).*\[\([^]]*\)\].*/\1/p' > "$out/runtime-soname-built.txt"
readelf -d "$runtime_component" | sed -n 's/.*(SONAME).*\[\([^]]*\)\].*/\1/p' > "$out/runtime-soname-installed.txt"
if ! diff -u "$out/runtime-soname-installed.txt" "$out/runtime-soname-built.txt"; then
    printf 'BLOCKER: built winealsa SONAME differs from pinned runtime component\n' >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
nm -D --defined-only "$first_component" | awk '{print $3}' | sort > "$out/built-symbols.sorted.txt"
nm -D --defined-only "$runtime_component" | awk '{print $3}' | sort > "$out/runtime-symbols.sorted.txt"
if ! diff -u "$out/runtime-symbols.sorted.txt" "$out/built-symbols.sorted.txt" > "$out/symbol-diff.txt"; then
    printf 'BLOCKER: built winealsa exported symbol set differs from pinned runtime component\n' >> "$out/summary.txt"
    cat "$out/symbol-diff.txt" >> "$out/summary.txt"
    printf blocked > "$out/status"
    exit 0
fi
runtime_needed=$(readelf -d "$runtime_component" | sed -n 's/.*Shared library: \[\([^]]*\)\].*/\1/p' | sort)
built_needed=$(readelf -d "$first_component" | sed -n 's/.*Shared library: \[\([^]]*\)\].*/\1/p' | sort)
if [ "$runtime_needed" != "$built_needed" ]; then
    printf 'BLOCKER: built winealsa DT_NEEDED set differs from pinned runtime component\n' >> "$out/summary.txt"
    printf 'runtime_needed=%s\nbuilt_needed=%s\n' "$runtime_needed" "$built_needed" >> "$out/summary.txt"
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
printf 'WINEALSA_COMPONENT_ABI_MATCH=PASS\n' >> "$out/summary.txt"
printf pass > "$out/status"
