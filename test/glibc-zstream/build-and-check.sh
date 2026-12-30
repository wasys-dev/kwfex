#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
OUT=${1:?pass the mounted artifact output directory}
WORKSPACE=/workspace
BASE_IMAGE=debian:bookworm-slim
BASE_IMAGE_DIGEST=${BASE_IMAGE_DIGEST:?pass the pulled amd64 image digest}
LIBC_PIN=2.36-9+deb12u15
DESKTOP_69_REF=03222484d7066043fadf68acb9ced2cb087b06c3
DESKTOP_73_REF=f59c3deca8a8ee888423646e647b07b1b6612484
mkdir -p "$OUT"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' 0 HUP INT TERM

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates gcc binutils libc6-dev python3 zlib1g zlib1g-dev > /dev/null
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
case "$PYTHON_VERSION" in 'Python 3.11.2'*) ;; *) echo "unexpected Python version: $PYTHON_VERSION" >&2; exit 1 ;; esac

gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
  "$WORKSPACE/test/glibc-zstream/stream_preload.c" \
  -pthread -ldl -Wl,--as-needed -Wl,--no-undefined -static-libgcc \
  -Wl,--version-script="$WORKSPACE/test/glibc-zstream/exports-production.map" \
  -o "$OUT/libkwfex_zstream_glibc.so"
gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
  "$WORKSPACE/test/glibc-zstream/stream_preload.c" \
  -pthread -ldl -Wl,--as-needed -Wl,--no-undefined -static-libgcc \
  -Wl,--version-script="$WORKSPACE/test/glibc-zstream/exports-measurement.map" \
  -o "$OUT/libkwfex_zstream_glibc_meas.so"
gcc -std=c11 -O2 -Wall -Wextra -Werror \
  "$WORKSPACE/test/glibc-zstream/stream_contract.c" -lz -o "$TMP/stream-contract"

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
  needed=$(readelf -d "$so" | sed -n 's/.*Shared library: \[\([^]]*\)\].*/\1/p')
  test "$needed" = libc.so.6
  max_glibc=$(readelf --version-info --wide "$so" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | cut -d_ -f2 | LC_ALL=C sort -V | tail -n 1)
  test -n "$max_glibc"
  newest=$(printf '%s\n' "$max_glibc" 2.36 | LC_ALL=C sort -V | tail -n 1)
  if test "$newest" != 2.36; then echo "$label needs GLIBC_$max_glibc" >&2; exit 1; fi
  expected=$(printf '%s\n' $symbol_list | LC_ALL=C sort)
  actual=$(nm -D --defined-only "$so" | awk 'NF >= 3 && ($2 == "T" || $2 == "W") { sub(/@.*/, "", $3); print $3 }' | LC_ALL=C sort)
  if test "$actual" != "$expected"; then
    echo "$label dynamic exports differ from the exact allowlist" >&2
    printf 'actual exports:\n%s\n' "$actual" >&2
    exit 1
  fi
  expected_count=$(printf '%s\n' $symbol_list | wc -l | tr -d ' ')
  test "$expected_count" = "$symbol_count"
  if strings "$so" | grep -Eiq 'musl|(^|[^[:alnum:]_])(wafex|fex)([^[:alnum:]_]|$)'; then exit 1; fi
  nm -u "$so" > "$OUT/$label.nm-undefined.txt"
  if grep -Eq 'libz\.so|wafex|fex' "$OUT/$label.nm-undefined.txt"; then exit 1; fi
  printf 'GLIBC_ZSTREAM_ELF_AUDIT_PASS file=%s needed=libc.so.6 max_glibc=%s exports=%s\n' "$label" "$max_glibc" "$symbol_count"
}

PRODUCTION_SYMBOLS='deflate deflateCopy deflateEnd deflateInit2_ deflateReset deflateSetDictionary inflate inflateCopy inflateEnd inflateInit2_ inflateReset inflateReset2 inflateSetDictionary'
MEASUREMENT_SYMBOLS="$PRODUCTION_SYMBOLS kwfex_zstream_get_stats"
audit_elf "$OUT/libkwfex_zstream_glibc.so" production "$PRODUCTION_SYMBOLS" 13
audit_elf "$OUT/libkwfex_zstream_glibc_meas.so" measurement "$MEASUREMENT_SYMBOLS" 14

env -u LD_PRELOAD -u KW_ZSTREAM_PILOT -u KWFEX_ZSTREAM_MEAS_DSO \
  python3 -S "$WORKSPACE/test/glibc-zstream/python_stream_sanity.py" > "$OUT/native.json" 2> "$OUT/native.log"
run_measurement_case() {
  label=$1
  mode=$2
  json="$OUT/$label.json"
  log="$OUT/$label.log"
  if test "$mode" = unset; then
    env -u LD_PRELOAD -u KW_ZSTREAM_PILOT KWFEX_ZSTREAM_MEAS_DSO="$OUT/libkwfex_zstream_glibc_meas.so" LD_PRELOAD="$OUT/libkwfex_zstream_glibc_meas.so" \
      python3 -S "$WORKSPACE/test/glibc-zstream/python_stream_sanity.py" > "$json" 2> "$log"
  else
    env -u LD_PRELOAD KW_ZSTREAM_PILOT="$mode" KWFEX_ZSTREAM_MEAS_DSO="$OUT/libkwfex_zstream_glibc_meas.so" LD_PRELOAD="$OUT/libkwfex_zstream_glibc_meas.so" \
      python3 -S "$WORKSPACE/test/glibc-zstream/python_stream_sanity.py" > "$json" 2> "$log"
  fi
  cat "$log"
  cmp "$OUT/native.json" "$json"
  case "$label" in
    disabled-unset) expected_mode=unset ;;
    disabled-zero) expected_mode=0 ;;
    enabled-stock-cpuid) expected_mode=cpython-v1 ;;
  esac
  grep -Eq "GLIBC_ZSTREAM_NATIVE_FALLBACK_PASS mode=$expected_mode extension_detected=0 stream_hits=0 native_fallback=[1-9][0-9]* " "$log"
  printf 'GLIBC_ZSTREAM_PARITY_PASS mode=%s output=native-identical\n' "$label"
}
run_measurement_case disabled-unset unset
run_measurement_case disabled-zero 0
run_measurement_case enabled-stock-cpuid cpython-v1

env -u LD_PRELOAD KW_ZSTREAM_PILOT=cpython-v1 LD_PRELOAD="$OUT/libkwfex_zstream_glibc.so" \
  python3 -S "$WORKSPACE/test/glibc-zstream/python_stream_sanity.py" > "$OUT/production-enabled.json" 2> "$OUT/production-enabled.log"
cmp "$OUT/native.json" "$OUT/production-enabled.json"
echo GLIBC_ZSTREAM_PRODUCTION_PARITY_PASS mode=cpython-v1 output=native-identical
for mode in 0 cpython-v1; do
  log="$OUT/lifecycle-$mode.log"
  env -u LD_PRELOAD KW_ZSTREAM_PILOT="$mode" LD_PRELOAD="$OUT/libkwfex_zstream_glibc_meas.so" "$TMP/stream-contract" > "$log" 2>&1
  cat "$log"
  grep -qF 'GLIBC_ZSTREAM_C_LIFECYCLE_PASS auto47_reset=ok fork_child_native=ok invalid_bits=native_error dictionary=ok copy=ok' "$log"
done

PRODUCTION_SHA=$(sha256sum "$OUT/libkwfex_zstream_glibc.so" | awk '{print $1}')
MEASUREMENT_SHA=$(sha256sum "$OUT/libkwfex_zstream_glibc_meas.so" | awk '{print $1}')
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
  "desktop_69_protocol_ref": "$DESKTOP_69_REF",
  "desktop_73_protocol_ref": "$DESKTOP_73_REF",
  "cpuid_leaf": "0x40004b57",
  "cpuid_response_magic": "0x5a533031",
  "window_bits": [-15, 15, 31, 47],
  "reset_i_opcode": 8,
  "single_process_only": true,
  "files": {
    "libkwfex_zstream_glibc.so": "$PRODUCTION_SHA",
    "libkwfex_zstream_glibc_meas.so": "$MEASUREMENT_SHA"
  }
}
EOF
python3 -m json.tool "$OUT/metadata.json" > /dev/null
(cd "$OUT" && sha256sum libkwfex_zstream_glibc.so libkwfex_zstream_glibc_meas.so metadata.json > SHA256SUMS)
cat "$OUT/metadata.json"
cat "$OUT/SHA256SUMS"
echo GLIBC_ZSTREAM_ARTIFACT_READY=PASS
