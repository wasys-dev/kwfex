#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Audit all .patch files in GE-Proton (proton-ge-custom) and wine-staging to find
every patch touching dlls/win32u/dibdrv/*, dlls/win32u/dib.c, or headers
included by those TUs. Outputs deterministic JSON provenance.
"""
import hashlib
import json
import pathlib
import re
import sys

TARGET_PREFIXES = (
    "dlls/win32u/dibdrv/",
    "dlls/win32u/dib.c",
    "dlls/win32u/ntgdi_private.h",
    "dlls/win32u/win32u_private.h",
    "include/wine/gdi_driver.h",
    "include/wingdi.h",
    "include/ntgdi.h",
)

DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$", re.MULTILINE)


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scan_dir(root: pathlib.Path, label: str):
    hits = []
    if not root.exists():
        return hits
    for p in sorted(root.rglob("*.patch")):
        txt = p.read_text(errors="replace")
        touched = []
        for m in DIFF_FILE_RE.finditer(txt):
            rel = m.group(1).strip()
            if any(rel == pref or rel.startswith(pref) for pref in TARGET_PREFIXES):
                if rel not in touched:
                    touched.append(rel)
        if touched:
            hits.append({
                "source": label,
                "patch": str(p.relative_to(root)),
                "sha256": sha256_file(p),
                "touched_files": touched,
            })
    return hits


def main():
    ge_patches = pathlib.Path(sys.argv[1])
    staging_patches = pathlib.Path(sys.argv[2])
    out_json = pathlib.Path(sys.argv[3])
    ge_hits = scan_dir(ge_patches, "proton-ge-custom")
    staging_hits = scan_dir(staging_patches, "wine-staging")
    all_hits = ge_hits + staging_hits
    report = {
        "schema": "kwfex.ge-proton11-20.patch-audit.v1",
        "ge_proton_release": "GE-Proton11-20",
        "ge_proton_commit": "328521370a8b98e5771add055d36ce598b2e3f41",
        "wine_commit": "1d4d61c60193012ae453001e4fe90708e13cbd49",
        "wine_staging_commit": "6cc805ea57132eeaf44764e9213823c9b8d0d300",
        "target_paths": list(TARGET_PREFIXES),
        "ge_proton_matching_patches": ge_hits,
        "wine_staging_matching_patches": staging_hits,
        "matching_patch_count": len(all_hits),
        "dibdrv_patches_applied": 0,
    }
    out_json.write_text(json.dumps(report, indent=2) + "\n")
    print(f"GE_PROTON_PATCH_AUDIT matching={len(all_hits)} ge={len(ge_hits)} staging={len(staging_hits)}")
    for h in all_hits:
        print(f"  MATCH [{h['source']}] {h['patch']} -> {','.join(h['touched_files'])} sha256={h['sha256'][:16]}...")


if __name__ == "__main__":
    main()
