#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Run from the repository root with inputs/z2 and inputs/driver staged by CI.
set -euo pipefail
: "${WINE_PIN:?WINE_PIN must be the Wine commit}" "${RUNNER_TEMP:?RUNNER_TEMP is required}"
[[ "$WINE_PIN" =~ ^[0-9a-f]{40}$ ]] || { echo 'invalid WINE_PIN' >&2; exit 1; }
jobs=${JOBS:-3}
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || { echo 'invalid JOBS' >&2; exit 1; }
root=$PWD
hooks=$root/inputs/z2/thunk/wine/win32u-thunk
driver=$root/inputs/driver
for file in "$hooks"/win32u-dib-vtable-m1-hook.patch "$hooks"/win32u-kdf1-driver.patch \
  "$hooks"/kwfex_kdf1_driver.h "$hooks"/kwfex_kdf1_provider.h \
  "$hooks"/wine_c2_vtable_provider.c "$hooks"/kwfex_dibdrv_prim_contract_v1.h \
  "$driver"/kwfex_dibdrv_driver_contract_v1.h; do
  [[ -s "$file" ]] || { echo "missing input: $file" >&2; exit 1; }
done
pkg-config --exists freetype2 fontconfig || { echo 'FreeType and fontconfig development packages required' >&2; exit 1; }
tmp=$(mktemp -d "${RUNNER_TEMP%/}/kwfex-wine-composite.XXXXXX")
src=$tmp/wine-src
build=$tmp/wine-build
mkdir -p "$src" "$build"
trap 'rc=$?; if (( rc == 0 )); then rm -rf "$tmp"; else echo "Wine composite build failed; logs: $tmp" >&2; fi' EXIT
logged() {
  local log=$1
  shift
  if ! "$@" >"$log" 2>&1; then
    echo "command failed: $* (log: $log)" >&2
    tail -n 100 "$log" >&2
    return 1
  fi
}
git -C "$src" init -q
logged "$tmp/fetch.log" git -C "$src" fetch -q --depth=1 https://github.com/wine-mirror/wine.git "$WINE_PIN"
git -C "$src" checkout -q FETCH_HEAD
[[ $(git -C "$src" rev-parse HEAD) == "$WINE_PIN" ]] || { echo 'Wine commit mismatch' >&2; exit 1; }
for patch in win32u-dib-vtable-m1-hook.patch win32u-kdf1-driver.patch; do
  git -C "$src" apply --recount --check "$hooks/$patch"
  git -C "$src" apply --recount "$hooks/$patch"
done
cp "$hooks"/kwfex_kdf1_{driver,provider}.h "$driver"/kwfex_dibdrv_driver_contract_v1.h "$src/dlls/win32u/dibdrv/"
(
  cd "$build"
  logged "$tmp/configure.log" "$src/configure" \
    --enable-win64 --without-mingw --without-x --without-vulkan --without-opengl \
    --without-alsa --without-pulse --without-dbus --without-gnutls --without-cups \
    --without-sane --without-gphoto --without-usb --without-opencl --without-v4l2 \
    --without-netapi --without-pcap --without-krb5 --without-ldap --without-ffmpeg \
    --without-gstreamer --without-oss --without-udev --without-sdl --without-wayland \
    --without-pcsclite --with-fontconfig --with-freetype
)
for soname in 'SONAME_LIBFREETYPE "libfreetype.so.6"' 'SONAME_LIBFONTCONFIG "libfontconfig.so.1"'; do
  grep -Fxq "#define $soname" "$build/include/config.h" || {
    echo "Wine configure did not enable $soname" >&2; exit 1;
  }
done
if ! logged "$tmp/make-unix.log" make -C "$build" -j"$jobs" dlls/win32u/x86_64-unix/win32u.so; then
  logged "$tmp/make-win32u.log" make -C "$build" -j"$jobs" dlls/win32u/win32u.so
fi
mapfile -t built < <(find "$build/dlls/win32u" -type f -name win32u.so -print)
(( ${#built[@]} == 1 )) || { echo 'expected exactly one built win32u.so' >&2; exit 1; }
direct=${built[0]}
readelf -h "$direct" >"$tmp/direct-elf.txt"
grep -Fq 'ELF64' "$tmp/direct-elf.txt" && grep -Fq 'X86-64' "$tmp/direct-elf.txt" || {
  echo 'win32u.so is not x86-64 ELF' >&2; exit 1;
}
for marker in Z2_DRIVER_DIRECT_COUNTERS libfreetype.so.6 libfontconfig.so.1; do
  grep -aFq "$marker" "$direct" || { echo "win32u.so missing $marker" >&2; exit 1; }
done
logged "$tmp/provider.log" gcc -std=c11 -shared -fPIC -O2 -Wall -Wextra -Werror \
  -DKWFEX_WINE_KDF1_PROVIDER=1 -DKWFEX_WINE_DIRECT_DRIVER=1 -I "$driver" \
  -o "$tmp/provider.so" "$hooks/wine_c2_vtable_provider.c"
nm -D "$tmp/provider.so" >"$tmp/provider-symbols.txt"
grep -Eq ' [Tt] kwfex_wine_direct_kdf1_v1$' "$tmp/provider-symbols.txt" || {
  echo 'provider lacks direct KDF1 entry point' >&2; exit 1;
}
mkdir -p "$root/inputs/composite"
install -m 755 "$direct" "$root/inputs/composite/direct.so"
install -m 755 "$tmp/provider.so" "$root/inputs/composite/provider.so"
sha256sum "$root/inputs/composite/direct.so" "$root/inputs/composite/provider.so"
