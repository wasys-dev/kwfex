#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Single-tree build of real unmodified FreeType 2.13.3 (FTL) -> freestanding
# wasm64 LP64 module with ZERO `env.*` imports, lowered via core/fastmem-runtime.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${1:?usage: build_freetype_core.sh <out_dir>}"
FONT_TTF="${2:-/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf}"
PIXEL_SIZE="${3:-32}"

FT_VER="2.13.3"
FT_SHA="5c3a8e78f7b24c20b25b54ee575d6daa40007a5f4eea2845861c3409b3021747"
mkdir -p "$OUT_DIR/ft-src" "$OUT_DIR/ft_native_cfg/freetype/config" "$OUT_DIR/ft_w64"

FT_TAR="$OUT_DIR/ft-src/freetype-${FT_VER}.tar.gz"
curl -fsSL --retry 3 "https://download.savannah.gnu.org/releases/freetype/freetype-${FT_VER}.tar.gz" -o "$FT_TAR" \
  || curl -fsSL --retry 3 "https://downloads.sourceforge.net/freetype/freetype-${FT_VER}.tar.gz" -o "$FT_TAR"
echo "${FT_SHA}  $FT_TAR" | sha256sum -c -
tar -xzf "$FT_TAR" -C "$OUT_DIR/ft-src"
FT_ROOT="$OUT_DIR/ft-src/freetype-${FT_VER}"

cp "${SCRIPT_DIR}/ft_real_config/freetype/config/ftmodule.h" "$OUT_DIR/ft_native_cfg/freetype/config/"
cp "${SCRIPT_DIR}/ft_real_config/freetype/config/ftoption.h" "$OUT_DIR/ft_native_cfg/freetype/config/"

# 1. Native x86-64 LP64 FreeType 2.13.3 oracle (ASCII 33..96)
clang-22 -std=c99 -O2 -DFT2_BUILD_LIBRARY \
  -I "$OUT_DIR/ft_native_cfg" -I "$FT_ROOT/include" \
  "${SCRIPT_DIR}/ft_core_native_oracle.c" \
  "$FT_ROOT/src/base/ftsystem.c" \
  "$FT_ROOT/src/base/ftinit.c" \
  "$FT_ROOT/src/base/ftbase.c" \
  "$FT_ROOT/src/base/ftwinfnt.c" \
  "$FT_ROOT/src/sfnt/sfnt.c" \
  "$FT_ROOT/src/truetype/truetype.c" \
  "$FT_ROOT/src/smooth/smooth.c" \
  "$FT_ROOT/src/raster/raster.c" \
  -o "$OUT_DIR/ft_core_native_oracle"
"$OUT_DIR/ft_core_native_oracle" "$FONT_TTF" "$PIXEL_SIZE" > "$OUT_DIR/ft_core_oracle.json"

# 2. Freestanding wasm64 LP64 FreeType 2.13.3 (zero env.* imports)
FT_W64_FLAGS=(--target=wasm64-unknown-unknown -std=c99 -ffreestanding -fno-builtin -O2 -mno-atomics -DFT2_BUILD_LIBRARY -I "${SCRIPT_DIR}/ft_real_config" -I "$FT_ROOT/include")
clang-22 "${FT_W64_FLAGS[@]}" -Wall -Wextra -Werror \
  -c "${SCRIPT_DIR}/ft_real_config/ft_freestanding_libc.c" -o "$OUT_DIR/ft_w64/ft_libc.o"
for src in src/base/ftinit.c src/base/ftbase.c src/base/ftwinfnt.c src/sfnt/sfnt.c src/truetype/truetype.c src/smooth/smooth.c src/raster/raster.c; do
  clang-22 "${FT_W64_FLAGS[@]}" -Wno-unused-function -Wno-unused-parameter \
    -c "$FT_ROOT/$src" -o "$OUT_DIR/ft_w64/$(basename "$src" .c).o"
done
clang++-22 --target=wasm64-unknown-unknown -std=c++20 -ffreestanding -fno-builtin \
  -fno-exceptions -fno-rtti -fno-threadsafe-statics -O2 -mno-atomics -Wall -Wextra -Werror \
  -I "${SCRIPT_DIR}/ft_real_config" -isystem "$FT_ROOT/include" \
  -c "${SCRIPT_DIR}/ft_core_bridge.cpp" -o "$OUT_DIR/ft_w64/ft_core_bridge.o"

wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=131072 \
  --export=ftc_init_library \
  --export=ftc_load_face_batched \
  --export=ftc_render_glyph_publish \
  --export=ftc_done_face \
  --export=ftc_done_library \
  --export=ftc_cold_read_slices \
  --export=ftc_mem0_escapes \
  --export=ftc_pixel_staging_bytes \
  --export=ftc_sizeof_face_rec \
  --export=ftc_sizeof_slot_rec \
  "$OUT_DIR/ft_w64/"*.o -o "$OUT_DIR/ft_core_raw.wasm"

# 3. Lower through freshly-built core/fastmem-runtime emitter (UP64 memory64)
node "${REPO_ROOT}/core/fastmem-runtime/guestva_inline_emitter.mjs" \
  "$OUT_DIR/ft_core_raw.wasm" \
  --tlb-layout "${REPO_ROOT}/core/contracts/tlb_layout_v1.json" \
  --max-span-pages=16 --emit-page-slice --emit-write-probe-import --counters \
  --backing-min-pages 46 --backing-max-pages 32768 \
  --out-d "$OUT_DIR/ft_core_up64.wasm" \
  --report "$OUT_DIR/emit-report-ft-core-up64.json"

node -e 'const fs=require("node:fs"); const b=fs.readFileSync(process.argv[1]); if (!WebAssembly.validate(b)) throw new Error("validate failed: "+process.argv[1]); console.log("FT_CORE_VALIDATE_OK bytes="+b.length);' \
  "$OUT_DIR/ft_core_up64.wasm"

python3 - "$OUT_DIR" "$FT_VER" "$FT_SHA" <<'PY'
import hashlib, json, pathlib, sys
d = pathlib.Path(sys.argv[1])
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
prov = {
    "schema": "kwfex.ft-core-provenance.v1",
    "upstream": f"freetype-{sys.argv[2]}",
    "license": "FTL (zero GPL)",
    "tarball_sha256": sys.argv[3],
    "external_cross_pr_artifacts": 0,
    "single_tree_source_to_source": True,
    "digests": {
        "ft_core_bridge_o": sha(d / "ft_w64/ft_core_bridge.o"),
        "ft_core_raw_wasm": sha(d / "ft_core_raw.wasm"),
        "ft_core_up64_wasm": sha(d / "ft_core_up64.wasm"),
    },
}
(d / "ft-core-provenance.json").write_text(json.dumps(prov, indent=2) + "\n")
print("FT_CORE_PROVENANCE_OK wasm_sha=" + prov["digests"]["ft_core_up64_wasm"][:16])
PY
