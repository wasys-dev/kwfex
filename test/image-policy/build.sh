#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
mkdir -p preload
# Same objects and flags. Only the ELF dynamic export list changes.
docker run --rm -v "$PWD:/src:ro" -v "$PWD/preload:/out" alpine:3.21.3 sh -eu -c '
  apk add --no-cache gcc musl-dev binutils >/dev/null
  cd /tmp
  guest=/src/vendor/guest/thunk/guest
  gcc -std=c11 -Wall -Wextra -Werror -O2 -pthread -fPIC -c \
    -DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS -DKWFEX_THUNK_USE_CANONICAL_ABI_V1 \
    -DKWFEX_THUNK_ABI_V1_STATIC_INLINE=1 -I"$guest" -I/src/vendor/abi/thunk/abi \
    "$guest/kwfex_zlib_thunk.c" "$guest/kwfex_zlib_preload.c" \
    "$guest/kwfex_zlib_preload_probe.c" /src/upstream/transport/submit.c
  for policy in full adler; do
    names="adler32 adler32_z"
    if [ "$policy" = full ]; then names="$names crc32 crc32_z"; fi
    {
      echo "{ global:"
      for name in $names; do echo "$name;"; done
      echo "local: *; };"
    } >exports.map
    gcc -pthread -shared -Wl,--version-script=exports.map -Wl,-z,defs ./*.o -o "/out/$policy.so"
    nm -D --defined-only "/out/$policy.so"
  done
'
(cd preload && sha256sum full.so adler.so >SHA256SUMS)
