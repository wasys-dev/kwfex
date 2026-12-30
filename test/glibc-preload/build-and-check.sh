#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

OUT=${1:?pass the mounted artifact output directory}
BASE_IMAGE=debian:bookworm-slim
BASE_IMAGE_DIGEST=${BASE_IMAGE_DIGEST:?pass the pulled amd64 image digest}
LIBC_PIN=2.36-9+deb12u15
GUEST_REF=229d6e0cb181ca4b9e4e3d8e5620dad4ea3288bd
ABI_REF=dbc6c9f67f94a13717d0fd072f813eb58d86072d
SUBMIT_REF=44ccd78ece232cbb20631effffd7af4beb10def2
WORKSPACE=/workspace

mkdir -p "$OUT"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' 0 HUP INT TERM

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates git gcc binutils python3 zlib1g \
  "libc6=$LIBC_PIN" "libc6-dev=$LIBC_PIN" > /dev/null

test "$(dpkg --print-architecture)" = amd64
test "$(gcc -dumpmachine)" = x86_64-linux-gnu
LIBC_VERSION=$(dpkg-query -W -f='${Version}' libc6)
LIBC_DEV_VERSION=$(dpkg-query -W -f='${Version}' libc6-dev)
PYTHON_VERSION=$(python3 --version 2>&1)
GCC_VERSION=$(gcc -dumpfullversion -dumpversion)
BINUTILS_VERSION=$(ld --version | sed -n '1p')
ZLIB_VERSION=$(dpkg-query -W -f='${Version}' zlib1g)
test "$LIBC_VERSION" = "$LIBC_PIN"
test "$LIBC_DEV_VERSION" = "$LIBC_PIN"
case "$PYTHON_VERSION" in
  'Python 3.11.2'*) ;;
  *) echo "unexpected Python version: $PYTHON_VERSION" >&2; exit 1 ;;
esac

# Fetch only the three pinned public source subtrees. No peer source is copied
# into this repository or edited by this workflow.
git init -q "$TMP/kwfex"
git -C "$TMP/kwfex" remote add origin https://github.com/wasys-dev/kwfex.git
git -C "$TMP/kwfex" fetch -q --depth=1 origin "$GUEST_REF"
git -C "$TMP/kwfex" fetch -q --depth=1 origin "$ABI_REF"
git -C "$TMP/kwfex" fetch -q --depth=1 origin "$SUBMIT_REF"

mkdir -p "$TMP/guest" "$TMP/abi" "$TMP/transport"
git -C "$TMP/kwfex" archive "$GUEST_REF" thunk/guest \
  | tar -x -C "$TMP/guest" --strip-components=2
git -C "$TMP/kwfex" archive "$ABI_REF" thunk/abi \
  | tar -x -C "$TMP/abi" --strip-components=2
git -C "$TMP/kwfex" archive "$SUBMIT_REF" upstream/transport/submit.c \
  | tar -x -C "$TMP/transport" --strip-components=2

test -s "$TMP/guest/kwfex_zlib_thunk.h"
test -s "$TMP/guest/kwfex_zlib_thunk.c"
test -s "$TMP/guest/kwfex_zlib_preload.c"
test -s "$TMP/guest/kwfex_zlib_preload_probe.c"
test -s "$TMP/abi/kwfex_thunk_abi_v1.h"
test -s "$TMP/transport/submit.c"

# Both shared objects use H3 #46, C1 #49's single canonical header in
# static-inline mode, and Desktop #50's pinned submit implementation.
gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
  -I"$TMP/guest" -I"$TMP/abi" \
  -DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS=1 \
  -DKWFEX_THUNK_USE_CANONICAL_ABI_V1=1 \
  -DKWFEX_THUNK_ABI_V1_STATIC_INLINE=1 \
  "$TMP/guest/kwfex_zlib_thunk.c" \
  "$TMP/guest/kwfex_zlib_preload.c" \
  "$TMP/transport/submit.c" \
  -pthread -Wl,--as-needed -Wl,--no-undefined -static-libgcc \
  -Wl,--version-script="$WORKSPACE/test/glibc-preload/exports.map" \
  -o "$OUT/libkwfex_zlib_thunk_glibc.so"

gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
  -I"$TMP/guest" -I"$TMP/abi" \
  -DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS=1 \
  -DKWFEX_THUNK_USE_CANONICAL_ABI_V1=1 \
  -DKWFEX_THUNK_ABI_V1_STATIC_INLINE=1 \
  "$TMP/guest/kwfex_zlib_thunk.c" \
  "$TMP/guest/kwfex_zlib_preload.c" \
  "$TMP/transport/submit.c" \
  "$TMP/guest/kwfex_zlib_preload_probe.c" \
  -pthread -Wl,--as-needed -Wl,--no-undefined -static-libgcc \
  -Wl,--version-script="$WORKSPACE/test/glibc-preload/exports.map" \
  -o "$OUT/libkwfex_zlib_thunk_glibc_probe.so"

audit_elf() {
  so=$1
  label=$2
  audit="$OUT/$label.readelf.txt"
  readelf -h -d -V "$so" > "$audit"
  grep -q 'Class:.*ELF64' "$audit"
  grep -q 'Machine:.*X86-64' "$audit"

  needed=$(readelf -d "$so" \
    | sed -n 's/.*Shared library: \[\([^]]*\)\].*/\1/p')
  test "$needed" = libc.so.6

  max_glibc=$(readelf --version-info --wide "$so" \
    | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' \
    | cut -d_ -f2 | LC_ALL=C sort -V | tail -n 1)
  test -n "$max_glibc"
  newest=$(printf '%s\n' "$max_glibc" 2.36 | LC_ALL=C sort -V | tail -n 1)
  if test "$newest" != 2.36; then
    echo "$label needs GLIBC_$max_glibc, above GLIBC_2.36" >&2
    exit 1
  fi

  expected=$(printf '%s\n' adler32 adler32_z crc32 crc32_z kwfex_submit_v1)
  actual=$(nm -D --defined-only "$so" \
    | awk 'NF >= 3 && ($2 == "T" || $2 == "W") { sub(/@.*/, "", $3); print $3 }' \
    | LC_ALL=C sort)
  if test "$actual" != "$expected"; then
    echo "$label exports differ from the five-symbol allowlist" >&2
    printf 'actual exports:\n%s\n' "$actual" >&2
    exit 1
  fi

  nm -u "$so" > "$OUT/$label.nm-undefined.txt"
  if nm -D "$so" | grep -Eq \
    'kwfex_thunk_abi_v1_|kwfex_thunk_probe_dump_stats|test_transport|(^|[^[:alnum:]_])(wafex|fex)([^[:alnum:]_]|$)'; then
    echo "$label contains a forbidden runtime/probe/codec symbol" >&2
    exit 1
  fi
  if grep -Eq \
    'kwfex_thunk_abi_v1_|kwfex_thunk_probe_dump_stats|test_transport|libz\.so|(^|[^[:alnum:]_])(wafex|fex)([^[:alnum:]_]|$)' \
    "$OUT/$label.nm-undefined.txt"; then
    echo "$label has a forbidden undefined symbol" >&2
    exit 1
  fi
  printf 'GLIBC_PRELOAD_ELF_AUDIT_PASS file=%s needed=libc.so.6 max_glibc=%s exports=5\n' \
    "$label" "$max_glibc"
}

audit_elf "$OUT/libkwfex_zlib_thunk_glibc.so" production
audit_elf "$OUT/libkwfex_zlib_thunk_glibc_probe.so" probe

run_python_case() {
  mode=$1
  stats="$OUT/$mode.stats.txt"
  log="$OUT/$mode.python.log"
  KWFEX_THUNK_ZLIB="$mode" \
  KWFEX_THUNK_STATS_DUMP=1 \
  KWFEX_THUNK_STATS_FILE="$stats" \
  LD_PRELOAD="$OUT/libkwfex_zlib_thunk_glibc_probe.so" \
    python3 "$WORKSPACE/test/glibc-preload/python_sanity.py" > "$log" 2>&1
  cat "$log"
  cat "$stats"
  grep -qF GLIBC_PRELOAD_PYTHON_CHECKSUMS_PASS "$log"
  grep -Eq 'thunk_ok=0 .*bytes_thunked=0 .*fallback_builtin_sw=0' "$stats"
  if test "$mode" = 0; then
    grep -Eq 'fallback_disabled=[1-9][0-9]*' "$stats"
    printf '%s\n' 'GLIBC_PRELOAD_DISABLED_FALLBACK_PASS fallback_disabled_gt_0 thunk_ok=0 bytes_thunked=0 fallback_builtin_sw=0'
  else
    grep -Eq 'fallback_unavailable=[1-9][0-9]*' "$stats"
    printf '%s\n' 'GLIBC_PRELOAD_UNAVAILABLE_FALLBACK_PASS fallback_unavailable_gt_0 thunk_ok=0 bytes_thunked=0 fallback_builtin_sw=0'
  fi
}

run_python_case 0
run_python_case 1

PROD_SHA=$(sha256sum "$OUT/libkwfex_zlib_thunk_glibc.so" | awk '{print $1}')
PROBE_SHA=$(sha256sum "$OUT/libkwfex_zlib_thunk_glibc_probe.so" | awk '{print $1}')
cat > "$OUT/metadata.json" <<EOF
{
  "schema_version": 1,
  "architecture": "x86_64-linux-gnu",
  "base_image": "$BASE_IMAGE",
  "base_image_digest": "$BASE_IMAGE_DIGEST",
  "libc6_version": "$LIBC_VERSION",
  "libc6_dev_version": "$LIBC_DEV_VERSION",
  "python_version": "$PYTHON_VERSION",
  "gcc_version": "$GCC_VERSION",
  "binutils_version": "$BINUTILS_VERSION",
  "zlib1g_version": "$ZLIB_VERSION",
  "guest_ref": "$GUEST_REF",
  "abi_ref": "$ABI_REF",
  "submit_ref": "$SUBMIT_REF",
  "abi_mode": "KWFEX_THUNK_ABI_V1_STATIC_INLINE=1",
  "files": {
    "libkwfex_zlib_thunk_glibc.so": "$PROD_SHA",
    "libkwfex_zlib_thunk_glibc_probe.so": "$PROBE_SHA"
  }
}
EOF
python3 -m json.tool "$OUT/metadata.json" > /dev/null
(cd "$OUT" && sha256sum \
  libkwfex_zlib_thunk_glibc.so \
  libkwfex_zlib_thunk_glibc_probe.so \
  metadata.json > SHA256SUMS)
cat "$OUT/metadata.json"
cat "$OUT/SHA256SUMS"
echo GLIBC_PRELOAD_ARTIFACT_READY=PASS
