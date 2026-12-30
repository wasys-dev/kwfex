#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Builds zero-import standalone kwfex_libpng_service_wasm{32,64}.wasm using
# pinned SHA-256-verified upstream zlib 1.3.1 + libpng 1.6.43 + clang-22/wasm-ld-22.
set -euo pipefail

OUT_DIR="${1:?usage: build_wasm_libpng.sh <out_dir>}"
WORK_DIR="${2:-/tmp/kwfex_wasm_libpng}"
mkdir -p "$OUT_DIR" "$WORK_DIR"

ZLIB_VER="1.3.1"
ZLIB_SHA256="9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23"
ZLIB_URL="https://github.com/madler/zlib/releases/download/v${ZLIB_VER}/zlib-${ZLIB_VER}.tar.gz"

PNG_VER="1.6.43"
PNG_SHA256="e804e465d4b109b5ad285a8fb71f0dd3f74f0068f91ce3cdfde618180c174925"
PNG_URL="https://downloads.sourceforge.net/project/libpng/libpng16/${PNG_VER}/libpng-${PNG_VER}.tar.gz"

fetch_verified() {
  local url="$1" dst="$2" sha="$3"
  for i in 1 2 3 4 5; do
    if curl -fsSL --retry 3 -o "$dst" "$url"; then break; fi
    sleep 3
  done
  echo "${sha}  ${dst}" | sha256sum -c -
}

if [ ! -d "$WORK_DIR/zlib-${ZLIB_VER}" ]; then
  fetch_verified "$ZLIB_URL" "$WORK_DIR/zlib-${ZLIB_VER}.tar.gz" "$ZLIB_SHA256"
  tar -xzf "$WORK_DIR/zlib-${ZLIB_VER}.tar.gz" -C "$WORK_DIR"
fi
if [ ! -d "$WORK_DIR/libpng-${PNG_VER}" ]; then
  fetch_verified "$PNG_URL" "$WORK_DIR/libpng-${PNG_VER}.tar.gz" "$PNG_SHA256"
  tar -xzf "$WORK_DIR/libpng-${PNG_VER}.tar.gz" -C "$WORK_DIR"
fi

ZDIR="$WORK_DIR/zlib-${ZLIB_VER}"
PDIR="$WORK_DIR/libpng-${PNG_VER}"

# Generate minimal integer-only no-stdio pnglibconf.h from upstream prebuilt header
# (keeps PNG_SETJMP_SUPPORTED, PNG_READ_SUPPORTED, PNG_SIMPLIFIED_READ_SUPPORTED,
# and PNG_WRITE_SUPPORTED so struct png_struct_def keeps usr_channels in pngtrans.c;
# write .c files are not compiled or linked).
grep -vE '^#define PNG_(STDIO|CONSOLE_IO|SIMPLIFIED_WRITE_STDIO|SIMPLIFIED_READ_STDIO|TIME_RFC1123|CONVERT_tIME|FLOATING_POINT|FLOATING_ARITHMETIC|WARNINGS|ERROR_TEXT|MNG_FEATURES|BUILD_GRAYSCALE_PALETTE)_SUPPORTED$' \
  "$PDIR/scripts/pnglibconf.h.prebuilt" > "$PDIR/pnglibconf.h"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ZLIB_SRCS=(adler32.c crc32.c inffast.c inflate.c inftrees.c zutil.c)
PNG_SRCS=(png.c pngerror.c pngget.c pngmem.c pngread.c pngrio.c pngrtran.c pngrutil.c pngset.c pngtrans.c)

for arch in wasm32 wasm64; do
  TARGET="${arch}-unknown-unknown"
  OBJ_DIR="$WORK_DIR/obj_${arch}"
  rm -rf "$OBJ_DIR"
  mkdir -p "$OBJ_DIR"

  COMMON=(
    "--target=${TARGET}"
    -std=c11
    -ffreestanding
    -O2
    -mexception-handling
    -fwasm-exceptions
    -mllvm -wasm-enable-eh
    -mllvm -wasm-enable-sjlj
    "-I${SCRIPT_DIR}/wasm_shim_inc"
    "-I${ZDIR}"
    "-I${PDIR}"
  )

  OBJS=()
  # Freestanding shim + memcpy/memset/etc. (-fno-builtin prevents self-recursion).
  clang-22 "${COMMON[@]}" -fno-builtin -c "${SCRIPT_DIR}/wasm_freestanding_shim.c" -o "$OBJ_DIR/shim.o"
  OBJS+=("$OBJ_DIR/shim.o")

  # Module-local Wasm EH __c_longjmp tag & __wasm_longjmp.
  clang-22 "--target=${TARGET}" -mexception-handling -c "${SCRIPT_DIR}/wasm_sjlj.S" -o "$OBJ_DIR/sjlj.o"
  OBJS+=("$OBJ_DIR/sjlj.o")

  # zlib 1.3.1 (inflate-only, Z_SOLO skips gzguts.h/stdio/fcntl completely).
  for s in "${ZLIB_SRCS[@]}"; do
    o="$OBJ_DIR/z_${s%.c}.o"
    clang-22 "${COMMON[@]}" -DZ_SOLO -DZ_U4=unsigned -fno-strict-aliasing -DNO_GZIP -DNO_GZCOMPRESS -c "${ZDIR}/${s}" -o "$o"
    OBJS+=("$o")
  done

  # libpng 1.6.43 (read-only, simplified + full API, fixed-point).
  for s in "${PNG_SRCS[@]}"; do
    o="$OBJ_DIR/p_${s%.c}.o"
    clang-22 "${COMMON[@]}" -c "${PDIR}/${s}" -o "$o"
    OBJS+=("$o")
  done

  # Standalone KWPN conversion core + Wasm decode wrapper.
  clang-22 "${COMMON[@]}" -c "${SCRIPT_DIR}/kwfex_libpng_service.c" -o "$OBJ_DIR/svc_conv.o"
  clang-22 "${COMMON[@]}" -c "${SCRIPT_DIR}/kwfex_libpng_service_wasm.c" -o "$OBJ_DIR/svc_wasm.o"
  OBJS+=("$OBJ_DIR/svc_conv.o" "$OBJ_DIR/svc_wasm.o")

  LD_EXTRA=()
  if [ "$arch" = "wasm64" ]; then
    LD_EXTRA+=(--memory64)
  fi

  OUT_WASM="${OUT_DIR}/kwfex_libpng_service_${arch}.wasm"
  wasm-ld-22 --no-entry "${LD_EXTRA[@]}" -z stack-size=1048576 \
    --export=memory \
    --export=kwfex_libpng_wasm_scratch_base \
    --export=kwfex_libpng_wasm_scratch_cap \
    --export=kwfex_libpng_wasm_reset \
    --export=kwfex_libpng_wasm_alloc_live \
    --export=kwfex_libpng_wasm_alloc_blocks \
    --export=kwfex_libpng_wasm_alloc_peak \
    --export=kwfex_libpng_wasm_handle_v1 \
    "${OBJS[@]}" -o "$OUT_WASM"

  echo "WASM_LIBPNG_BUILT arch=${arch} bytes=$(wc -c < "$OUT_WASM")"
done
