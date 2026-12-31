#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Stage (a): Read-only SHA-256 verification and ext4 inventory of immutable #91
# artifact 18270370386 (wine-opt.ext4, wine-data.img, debian.erofs, ICDs, kernel).
# Zero mutation, zero repack, zero extraction of the 5.89 GiB opt disk.
set -euo pipefail

BUNDLE_DIR="${1:?usage: verify-opt-inventory.sh BUNDLE_DIR OUT_JSON}"
OUT_JSON="${2:?usage: verify-opt-inventory.sh BUNDLE_DIR OUT_JSON}"
mkdir -p "$(dirname "$OUT_JSON")"

echo "[z3-inv] verifying immutable #91 component SHA-256 digests..."
(
  cd "$BUNDLE_DIR"
  sha256sum -c <<'EOF'
e3d76c07ff9efeb4ba1ff2016edd0edd07358f012686aab87d937cf79f22195c  components/unkernel.wasm
b70e8f6c68b8a301aa472817cbbf72278aafe800a91fea345b19f0c3eb0b37cd  components/debian.erofs
f865e8e8815359c5d4429aeba4c1dd7e433a9457bc1019d74dbebfd3d51b8996  components/wine-data.img
97096adaae7f30470743d83dc878f3c0d578bf3903b2635a768ee4d37e95031d  components/wine-opt.ext4
2f33eca72da14c1d38ceb0a5bcafda5a8ab46f8f1f5fb5bfe53e9a2b0c10ea5b  components/libvulkan_kw.so
743ac893d43f70bb22bec4c21667302f2b329f685b9651447b2acecb5f0d1896  components/kw_icd.json
2809e7b3e118b7745bdbdc8b0833103a26b3aad40f681d398a834c0f62462419  components/libvulkan_kw-arm64.so
e16448da5305f08751435c3ea069e104b3d668fe66f7d80da950b0de7c0ab4b7  components/kw_icd-arm64.json
EOF
)

OPT_IMG="$BUNDLE_DIR/components/wine-opt.ext4"
MNT_DIR="$(mktemp -d /tmp/z3-opt-ro.XXXXXX)"
MOUNTED=0
cleanup() {
  if [ "$MOUNTED" = 1 ]; then
    sudo umount "$MNT_DIR" || true
  fi
  rmdir "$MNT_DIR" || true
}
trap cleanup EXIT

sudo mount -o ro,loop "$OPT_IMG" "$MNT_DIR"
MOUNTED=1

echo "[z3-inv] top-level /opt/wine entries & sizes (MiB):"
TOP_JSON="$(
  for d in "$MNT_DIR"/*; do
    [ -e "$d" ] || continue
    name="$(basename "$d")"
    [ "$name" = "lost+found" ] && continue
    mb="$(sudo du -sm "$d" | cut -f1)"
    printf '%s\t%s\n' "$name" "$mb"
  done | jq -R -s 'split("\n") | map(select(length > 0) | split("\t") | {name: .[0], sizeMiB: (.[1] | tonumber)})'
)"
echo "$TOP_JSON"

PROTON_DIR="$MNT_DIR/proton-x86_64"
test -d "$PROTON_DIR/files/bin"
test -d "$PROTON_DIR/files/lib/wine/x86_64-unix"

PROTON_VERSION="unknown"
if [ -f "$PROTON_DIR/version" ]; then
  PROTON_VERSION="$(cat "$PROTON_DIR/version" | tr '\n' ' ' | sed 's/ *$//')"
fi

inspect_bin() {
  local rel="$1"
  local full="$MNT_DIR/$rel"
  if [ ! -e "$full" ]; then
    jq -n --arg path "$rel" '{path: $path, exists: false}'
    return 0
  fi
  local real_file f_out rh_machine rh_class
  real_file="$(readlink -f "$full")"
  f_out="$(file -L "$full" | cut -d: -f2- | sed 's/^ *//')"
  rh_class="$(readelf -h "$real_file" 2>/dev/null | awk -F: '/Class:/{print $2}' | xargs || true)"
  rh_machine="$(readelf -h "$real_file" 2>/dev/null | awk -F: '/Machine:/{print $2}' | xargs || true)"
  jq -n \
    --arg path "$rel" \
    --arg file "$f_out" \
    --arg elfClass "$rh_class" \
    --arg elfMachine "$rh_machine" \
    '{path: $path, exists: true, file: $file, elfClass: $elfClass, elfMachine: $elfMachine}'
}

BINS_JSON="$(
  jq -n \
    --argjson wine "$(inspect_bin proton-x86_64/files/bin/wine)" \
    --argjson wine64 "$(inspect_bin proton-x86_64/files/bin/wine64)" \
    --argjson ntdll64 "$(inspect_bin proton-x86_64/files/lib/wine/x86_64-unix/ntdll.so)" \
    --argjson win32u64 "$(inspect_bin proton-x86_64/files/lib/wine/x86_64-unix/win32u.so)" \
    --argjson ntdll32 "$(inspect_bin proton-x86_64/files/lib/wine/i386-unix/ntdll.so)" \
    --argjson wow64Wine "$(inspect_bin wow64/bin/wine)" \
    --argjson arm64Wine "$(inspect_bin proton-arm64/files/bin/wine)" \
    '{
      protonX64Wine: $wine,
      protonX64Wine64: $wine64,
      protonX64NtdllUnix: $ntdll64,
      protonX64Win32uUnix: $win32u64,
      protonX64I386NtdllUnix: $ntdll32,
      wow64Wine: $wow64Wine,
      protonArm64Wine: $arm64Wine
    }'
)"

HAS_DEFAULT_PFX=false
[ -d "$PROTON_DIR/files/share/default_pfx" ] && HAS_DEFAULT_PFX=true
HAS_PREFIX_DIR=false
[ -d "$PROTON_DIR/prefix" ] && HAS_PREFIX_DIR=true
HAS_WINE_INF=false
[ -f "$PROTON_DIR/files/share/wine/wine.inf" ] && HAS_WINE_INF=true
HAS_X64_LIB=false
[ -d "$PROTON_DIR/files/lib/x86_64-linux-gnu" ] && HAS_X64_LIB=true
HAS_I386_LIB=false
[ -d "$PROTON_DIR/files/lib/i386-linux-gnu" ] && HAS_I386_LIB=true

HAS_DXVK1=false; [ -d "$MNT_DIR/dxvk-1" ] && HAS_DXVK1=true
HAS_DXVK2=false; [ -d "$MNT_DIR/dxvk-2" ] && HAS_DXVK2=true
HAS_DXVK3=false; [ -d "$MNT_DIR/dxvk-3" ] && HAS_DXVK3=true
HAS_VKD3D=false; [ -d "$MNT_DIR/vkd3d-proton" ] && HAS_VKD3D=true

# Hard assertions: proton-x86_64 MUST be present and MUST be real x86-64 ELF (NOT AArch64).
echo "$BINS_JSON" | jq -e '.protonX64NtdllUnix.exists == true and .protonX64NtdllUnix.elfMachine == "Advanced Micro Devices X86-64"' >/dev/null
echo "$BINS_JSON" | jq -e '.protonX64Win32uUnix.exists == true and .protonX64Win32uUnix.elfMachine == "Advanced Micro Devices X86-64"' >/dev/null

LICENSES_JSON="$(find "$PROTON_DIR" -maxdepth 2 -iname 'LICENSE*' -printf '%P\n' | sort | jq -R -s 'split("\n") | map(select(length > 0))')"
BUILTIN_DXVK_COUNT="$(find "$PROTON_DIR/files/lib/wine" -maxdepth 3 -iname 'd3d11.dll' -o -iname 'dxgi.dll' | wc -l)"
OPT_BYTES="$(stat -c '%s' "$OPT_IMG")"
OPT_BLOCKS_BYTES="$(($(stat -c '%b' "$OPT_IMG") * 512))"
DATA_BYTES="$(stat -c '%s' "$BUNDLE_DIR/components/wine-data.img")"
DATA_BLOCKS_BYTES="$(($(stat -c '%b' "$BUNDLE_DIR/components/wine-data.img") * 512))"

jq -n \
  --arg schema "kwfex-z3-abi10-opt-inventory/v1" \
  --arg bundlePr "91" \
  --arg bundleRunId "52817083327" \
  --arg bundleArtifactId "18270370386" \
  --arg bundleArtifactDigest "sha256:4795754897ea95d708aec414053dd7eef36bf1d7eddb6b141eb9b4a253cec95b" \
  --arg optSha256 "97096adaae7f30470743d83dc878f3c0d578bf3903b2635a768ee4d37e95031d" \
  --arg baseDataSha256 "f865e8e8815359c5d4429aeba4c1dd7e433a9457bc1019d74dbebfd3d51b8996" \
  --arg debianSha256 "b70e8f6c68b8a301aa472817cbbf72278aafe800a91fea345b19f0c3eb0b37cd" \
  --arg unkernelSha256 "e3d76c07ff9efeb4ba1ff2016edd0edd07358f012686aab87d937cf79f22195c" \
  --arg icdX64Sha256 "2f33eca72da14c1d38ceb0a5bcafda5a8ab46f8f1f5fb5bfe53e9a2b0c10ea5b" \
  --arg icdX64JsonSha256 "743ac893d43f70bb22bec4c21667302f2b329f685b9651447b2acecb5f0d1896" \
  --argjson optBytes "$OPT_BYTES" \
  --argjson optAllocatedBytes "$OPT_BLOCKS_BYTES" \
  --argjson dataBytes "$DATA_BYTES" \
  --argjson dataAllocatedBytes "$DATA_BLOCKS_BYTES" \
  --arg protonVersion "$PROTON_VERSION" \
  --argjson topLevel "$TOP_JSON" \
  --argjson binaries "$BINS_JSON" \
  --argjson licenses "$LICENSES_JSON" \
  --argjson hasDefaultPfx "$HAS_DEFAULT_PFX" \
  --argjson hasPrebuiltPrefix "$HAS_PREFIX_DIR" \
  --argjson hasWineInf "$HAS_WINE_INF" \
  --argjson hasX64Libs "$HAS_X64_LIB" \
  --argjson hasI386Libs "$HAS_I386_LIB" \
  --argjson hasDxvk1 "$HAS_DXVK1" \
  --argjson hasDxvk2 "$HAS_DXVK2" \
  --argjson hasDxvk3 "$HAS_DXVK3" \
  --argjson hasVkd3dProton "$HAS_VKD3D" \
  --argjson builtinDxvkCount "$BUILTIN_DXVK_COUNT" \
  '{
    schema: $schema,
    stage: "a_packaged_files_verified",
    immutableBundle: {
      pullRequest: ($bundlePr | tonumber),
      runId: $bundleRunId,
      artifactId: $bundleArtifactId,
      artifactDigest: $bundleArtifactDigest,
      wineOptSha256: $optSha256,
      wineOptBytes: $optBytes,
      wineOptAllocatedBytes: $optAllocatedBytes,
      wineDataBaseSha256: $baseDataSha256,
      wineDataBaseBytes: $dataBytes,
      wineDataBaseAllocatedBytes: $dataAllocatedBytes,
      debianErofsSha256: $debianSha256,
      unkernelWasmSha256: $unkernelSha256,
      icdX64Sha256: $icdX64Sha256,
      icdX64JsonSha256: $icdX64JsonSha256,
      icdI386PresentInBundle: false
    },
    topLevelEntries: $topLevel,
    protonX86_64: {
      present: true,
      versionFile: $protonVersion,
      hasDefaultPfx: $hasDefaultPfx,
      hasPrebuiltPrefixDir: $hasPrebuiltPrefix,
      hasWineInf: $hasWineInf,
      hasX86_64LinuxGnuLibs: $hasX64Libs,
      hasI386LinuxGnuLibs: $hasI386Libs,
      licenses: $licenses,
      builtinD3d11DxgiCount: $builtinDxvkCount
    },
    direct3dLayers: {
      dxvk1: $hasDxvk1,
      dxvk2: $hasDxvk2,
      dxvk3: $hasDxvk3,
      vkd3dProton: $hasVkd3dProton
    },
    binaries: $binaries
  }' > "$OUT_JSON"

cat "$OUT_JSON"
echo "PASS [Z3_PROTON_X64_OPT_INVENTORY] version=$PROTON_VERSION"
