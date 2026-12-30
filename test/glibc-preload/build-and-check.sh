#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

OUT=${1:?pass the mounted artifact output directory}
BASE_IMAGE=debian:bookworm-slim
BASE_IMAGE_DIGEST=${BASE_IMAGE_DIGEST:?pass the pulled amd64 image digest}
LIBC_PIN=2.36-9+deb12u15
BASELINE_GUEST_REF=229d6e0cb181ca4b9e4e3d8e5620dad4ea3288bd
FAST_GUEST_REF=c4463d01bd3b2e516a9cbecf6e5add2688e7059d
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
git -C "$TMP/kwfex" fetch -q --depth=1 origin "$BASELINE_GUEST_REF"
git -C "$TMP/kwfex" fetch -q --depth=1 origin "$FAST_GUEST_REF"
git -C "$TMP/kwfex" fetch -q --depth=1 origin "$ABI_REF"
git -C "$TMP/kwfex" fetch -q --depth=1 origin "$SUBMIT_REF"

mkdir -p "$TMP/guest-baseline" "$TMP/guest-fast" "$TMP/abi" "$TMP/transport"
git -C "$TMP/kwfex" archive "$BASELINE_GUEST_REF" thunk/guest \
  | tar -x -C "$TMP/guest-baseline" --strip-components=2
git -C "$TMP/kwfex" archive "$FAST_GUEST_REF" thunk/guest \
  | tar -x -C "$TMP/guest-fast" --strip-components=2
git -C "$TMP/kwfex" archive "$ABI_REF" thunk/abi \
  | tar -x -C "$TMP/abi" --strip-components=2
git -C "$TMP/kwfex" archive "$SUBMIT_REF" upstream/transport/submit.c \
  | tar -x -C "$TMP/transport" --strip-components=2

for guest in "$TMP/guest-baseline" "$TMP/guest-fast"; do
  test -s "$guest/kwfex_zlib_thunk.h"
  test -s "$guest/kwfex_zlib_thunk.c"
  test -s "$guest/kwfex_zlib_preload.c"
  test -s "$guest/kwfex_zlib_preload_probe.c"
done
test -s "$TMP/abi/kwfex_thunk_abi_v1.h"
test -s "$TMP/transport/submit.c"

# Build the pinned #46 baseline and #60 fast wrapper as distinct controls.
# Both use C1 #49's canonical header in static-inline mode and Desktop #50's
# pinned submit implementation. Only probe variants include the stats TU.
build_pair() {
  guest=$1
  production=$2
  probe=$3
  production_extra=$4
  probe_map=$5
  common="-std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared"
  gcc $common $production_extra -I"$guest" -I"$TMP/abi" \
    -DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS=1 \
    -DKWFEX_THUNK_USE_CANONICAL_ABI_V1=1 \
    -DKWFEX_THUNK_ABI_V1_STATIC_INLINE=1 \
    "$guest/kwfex_zlib_thunk.c" \
    "$guest/kwfex_zlib_preload.c" \
    "$TMP/transport/submit.c" \
    -pthread -Wl,--as-needed -Wl,--no-undefined -static-libgcc \
    -Wl,--version-script="$WORKSPACE/test/glibc-preload/exports.map" \
    -o "$OUT/$production"
  gcc $common -I"$guest" -I"$TMP/abi" \
    -DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS=1 \
    -DKWFEX_THUNK_USE_CANONICAL_ABI_V1=1 \
    -DKWFEX_THUNK_ABI_V1_STATIC_INLINE=1 \
    "$guest/kwfex_zlib_thunk.c" \
    "$guest/kwfex_zlib_preload.c" \
    "$TMP/transport/submit.c" \
    "$guest/kwfex_zlib_preload_probe.c" \
    -pthread -Wl,--as-needed -Wl,--no-undefined -static-libgcc \
    -Wl,--version-script="$WORKSPACE/test/glibc-preload/$probe_map" \
    -o "$OUT/$probe"
}

build_pair "$TMP/guest-baseline" \
  libkwfex_zlib_thunk_glibc.so libkwfex_zlib_thunk_glibc_probe.so "" exports.map
build_pair "$TMP/guest-fast" \
  libkwfex_zlib_thunk_glibc_fast.so libkwfex_zlib_thunk_glibc_fast_probe.so \
  -Wl,--defsym=kwfex_thunk_probe_dump_stats=0 exports-fast-probe.map

# Measurement-only fast DSO: export the immutable counter snapshot for ctypes,
# but omit the probe TU and resolve the optional dump hook to address zero.
gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
  -Wl,--defsym=kwfex_thunk_probe_dump_stats=0 \
  -I"$TMP/guest-fast" -I"$TMP/abi" \
  -DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS=1 \
  -DKWFEX_THUNK_USE_CANONICAL_ABI_V1=1 \
  -DKWFEX_THUNK_ABI_V1_STATIC_INLINE=1 \
  "$TMP/guest-fast/kwfex_zlib_thunk.c" \
  "$TMP/guest-fast/kwfex_zlib_preload.c" \
  "$TMP/transport/submit.c" \
  -pthread -Wl,--as-needed -Wl,--no-undefined -static-libgcc \
  -Wl,--version-script="$WORKSPACE/test/glibc-preload/exports-measurement.map" \
  -o "$OUT/libkwfex_zlib_thunk_glibc_fast_meas.so"

audit_elf() {
  so=$1
  label=$2
  symbol_list=$3
  symbol_count=$4
  audit="$OUT/$label.readelf.txt"
  readelf -h -d -V "$so" > "$audit"
  grep -q 'Class:.*ELF64' "$audit"
  grep -q 'Type:.*DYN' "$audit"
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

  expected=$(printf '%s\n' "$symbol_list" | LC_ALL=C sort)
  expected_count=$(printf '%s\n' "$symbol_list" | wc -l | tr -d ' ')
  test "$expected_count" = "$symbol_count"
  actual=$(nm -D --defined-only "$so" \
    | awk 'NF >= 3 && ($2 == "T" || $2 == "W") { sub(/@.*/, "", $3); print $3 }' \
    | LC_ALL=C sort)
  if test "$actual" != "$expected"; then
    echo "$label exports differ from its exact allowlist" >&2
    printf 'actual exports:\n%s\n' "$actual" >&2
    exit 1
  fi

  nm -u "$so" > "$OUT/$label.nm-undefined.txt"
  if nm -D "$so" | grep -Eq \
    'kwfex_thunk_abi_v1_|test_transport|(^|[^[:alnum:]_])(wafex|fex)([^[:alnum:]_]|$)'; then
    echo "$label contains a forbidden runtime/probe/codec symbol" >&2
    exit 1
  fi
  if grep -Eq \
    'kwfex_thunk_abi_v1_|test_transport|libz\.so|(^|[^[:alnum:]_])(wafex|fex)([^[:alnum:]_]|$)' \
    "$OUT/$label.nm-undefined.txt"; then
    echo "$label has a forbidden undefined symbol" >&2
    exit 1
  fi
  printf 'GLIBC_PRELOAD_ELF_AUDIT_PASS file=%s needed=libc.so.6 max_glibc=%s exports=%s\n' \
    "$label" "$max_glibc" "$symbol_count"
}

FIVE_SYMBOLS='adler32
adler32_z
crc32
crc32_z
kwfex_submit_v1'
SIX_SYMBOLS='adler32
adler32_z
crc32
crc32_z
kwfex_submit_v1
kwfex_thunk_guest_get_stats'
SEVEN_SYMBOLS='adler32
adler32_z
crc32
crc32_z
kwfex_submit_v1
kwfex_thunk_guest_get_stats
kwfex_thunk_probe_dump_stats'
audit_elf "$OUT/libkwfex_zlib_thunk_glibc.so" baseline-production "$FIVE_SYMBOLS" 5
audit_elf "$OUT/libkwfex_zlib_thunk_glibc_probe.so" baseline-probe "$FIVE_SYMBOLS" 5
audit_elf "$OUT/libkwfex_zlib_thunk_glibc_fast.so" fast-production "$FIVE_SYMBOLS" 5
audit_elf "$OUT/libkwfex_zlib_thunk_glibc_fast_probe.so" fast-probe "$SEVEN_SYMBOLS" 7
audit_elf "$OUT/libkwfex_zlib_thunk_glibc_fast_meas.so" fast-measurement "$SIX_SYMBOLS" 6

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

run_fast_production_case() {
  min_bytes=$1
  log="$OUT/fast-production-min-$min_bytes.python.log"
  KWFEX_THUNK_ZLIB=1 \
  KWFEX_THUNK_ZLIB_MIN_BYTES="$min_bytes" \
  LD_PRELOAD="$OUT/libkwfex_zlib_thunk_glibc_fast.so" \
    python3 -S "$WORKSPACE/test/glibc-preload/python_fast_sanity.py" > "$log" 2>&1
  cat "$log"
  grep -qF "GLIBC_PRELOAD_FAST_PRODUCTION_BULK_PASS threshold=$min_bytes calls=804" "$log"
}

run_fast_probe_case() {
  label=$1
  mode=$2
  min_bytes=$3
  expected=$4
  stats="$OUT/fast-$label.stats.txt"
  log="$OUT/fast-$label.python.log"
  KWFEX_THUNK_ZLIB="$mode" \
  KWFEX_THUNK_ZLIB_MIN_BYTES="$min_bytes" \
  KWFEX_THUNK_STATS_DUMP=1 \
  KWFEX_THUNK_STATS_FILE="$stats" \
  LD_PRELOAD="$OUT/libkwfex_zlib_thunk_glibc_fast_probe.so" \
    python3 -S "$WORKSPACE/test/glibc-preload/python_fast_probe.py" > "$log" 2>&1
  cat "$log"
  cat "$stats"
  grep -qF 'GLIBC_PRELOAD_FAST_PROBE_CHECKSUMS_PASS calls=4 bytes=36' "$log"
  grep -Eq "$expected" "$stats"
  grep -Eq 'thunk_ok=0 .*bytes_thunked=0 .*fallback_builtin_sw=0' "$stats"
}

run_fast_production_case 10
run_fast_production_case 4096
run_fast_probe_case disabled 0 10 \
  'calls_total=4 thunk_ok=0 .*fallback_disabled=4 fallback_unavailable=0 .*fallback_builtin_sw=0 fallback_below_threshold=0 bytes_fallback=36'
run_fast_probe_case min10 1 10 \
  'calls_total=4 thunk_ok=0 .*fallback_disabled=0 fallback_unavailable=0 .*fallback_builtin_sw=0 fallback_below_threshold=4 bytes_fallback=36'
run_fast_probe_case min9 1 9 \
  'calls_total=4 thunk_ok=0 .*fallback_disabled=0 fallback_unavailable=4 .*fallback_builtin_sw=0 fallback_below_threshold=0 bytes_fallback=36'

meas_log="$OUT/fast-measurement.python.log"
env -u KWFEX_THUNK_STATS_DUMP \
  KWFEX_THUNK_ZLIB=1 \
  KWFEX_THUNK_ZLIB_MIN_BYTES=4096 \
  KWFEX_MEAS_DSO="$OUT/libkwfex_zlib_thunk_glibc_fast_meas.so" \
  LD_PRELOAD="$OUT/libkwfex_zlib_thunk_glibc_fast_meas.so" \
    python3 -S "$WORKSPACE/test/glibc-preload/python_fast_meas.py" > "$meas_log" 2>&1
cat "$meas_log"
grep -qE '^GLIBC_PRELOAD_FAST_MEAS_DELTA_PASS size=64 n=2 delta_calls=0 delta_thunk_ok=0 delta_unavailable=0 delta_builtin_sw=0 crc32=0x[0-9a-f]{8} adler32=0x[0-9a-f]{8} libz_equal=1$' "$meas_log"
grep -qE '^GLIBC_PRELOAD_FAST_MEAS_DELTA_PASS size=4096 n=2 delta_calls=2 delta_thunk_ok=0 delta_unavailable=2 delta_builtin_sw=0 crc32=0x[0-9a-f]{8} adler32=0x[0-9a-f]{8} libz_equal=1$' "$meas_log"
grep -qE '^GLIBC_PRELOAD_FAST_MEAS_DELTA_PASS size=65536 n=2 delta_calls=2 delta_thunk_ok=0 delta_unavailable=2 delta_builtin_sw=0 crc32=0x[0-9a-f]{8} adler32=0x[0-9a-f]{8} libz_equal=1$' "$meas_log"

printf '%s\n' 'GLIBC_PRELOAD_FAST_DISABLED_PASS fallback_disabled=4 thunk_ok=0 bytes_thunked=0 fallback_builtin_sw=0'
printf '%s\n' 'GLIBC_PRELOAD_FAST_MIN10_PASS fallback_below_threshold=4 fallback_unavailable=0 thunk_ok=0 bytes_thunked=0 fallback_builtin_sw=0'
printf '%s\n' 'GLIBC_PRELOAD_FAST_MIN9_PASS fallback_below_threshold=0 fallback_unavailable=4 thunk_ok=0 bytes_thunked=0 fallback_builtin_sw=0'

BASELINE_PROD_SHA=$(sha256sum "$OUT/libkwfex_zlib_thunk_glibc.so" | awk '{print $1}')
BASELINE_PROBE_SHA=$(sha256sum "$OUT/libkwfex_zlib_thunk_glibc_probe.so" | awk '{print $1}')
FAST_PROD_SHA=$(sha256sum "$OUT/libkwfex_zlib_thunk_glibc_fast.so" | awk '{print $1}')
FAST_PROBE_SHA=$(sha256sum "$OUT/libkwfex_zlib_thunk_glibc_fast_probe.so" | awk '{print $1}')
FAST_MEAS_SHA=$(sha256sum "$OUT/libkwfex_zlib_thunk_glibc_fast_meas.so" | awk '{print $1}')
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
  "guest_ref": "$FAST_GUEST_REF",
  "baseline_guest_ref": "$BASELINE_GUEST_REF",
  "fast_guest_ref": "$FAST_GUEST_REF",
  "abi_ref": "$ABI_REF",
  "submit_ref": "$SUBMIT_REF",
  "abi_mode": "KWFEX_THUNK_ABI_V1_STATIC_INLINE=1",
  "files": {
    "libkwfex_zlib_thunk_glibc.so": "$BASELINE_PROD_SHA",
    "libkwfex_zlib_thunk_glibc_probe.so": "$BASELINE_PROBE_SHA",
    "libkwfex_zlib_thunk_glibc_fast.so": "$FAST_PROD_SHA",
    "libkwfex_zlib_thunk_glibc_fast_probe.so": "$FAST_PROBE_SHA",
    "libkwfex_zlib_thunk_glibc_fast_meas.so": "$FAST_MEAS_SHA"
  }
}
EOF
python3 -m json.tool "$OUT/metadata.json" > /dev/null
(cd "$OUT" && sha256sum \
  libkwfex_zlib_thunk_glibc.so \
  libkwfex_zlib_thunk_glibc_probe.so \
  libkwfex_zlib_thunk_glibc_fast.so \
  libkwfex_zlib_thunk_glibc_fast_probe.so \
  libkwfex_zlib_thunk_glibc_fast_meas.so \
  metadata.json > SHA256SUMS)
cat "$OUT/metadata.json"
cat "$OUT/SHA256SUMS"
echo GLIBC_PRELOAD_ARTIFACT_READY=PASS
