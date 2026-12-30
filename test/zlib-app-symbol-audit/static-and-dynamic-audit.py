#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Static ELF/PE libz symbol scanner + ZIP/PK3 compression metadata inspector.
# Runs strictly in GitHub Actions CI on read-only mounted pinned images!

import argparse
import collections
import json
import os
import re
import subprocess
import sys
import zipfile

ZLIB_SYMS = {
    "uncompress", "uncompress2", "compress", "compress2", "compressBound",
    "inflate", "inflateInit_", "inflateInit2_", "inflateEnd", "inflateReset",
    "inflateReset2", "inflateSetDictionary", "inflateGetHeader",
    "inflateBack", "inflateBackInit_", "inflateBackEnd", "inflateCopy",
    "deflate", "deflateInit_", "deflateInit2_", "deflateEnd", "deflateReset",
    "crc32", "crc32_z", "crc32_combine",
    "adler32", "adler32_z", "adler32_combine",
    "gzopen", "gzopen64", "gzread", "gzwrite", "gzclose", "gzseek", "gztell",
    "gzeof", "gzgets", "zError", "zlibVersion",
}

ELF_MAGIC = b"\x7fELF"
PE_MAGIC = b"MZ"

def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == ELF_MAGIC
    except OSError:
        return False

def is_pe(path):
    try:
        with open(path, "rb") as f:
            return f.read(2) == PE_MAGIC
    except OSError:
        return False

def scan_elf(path):
    env = dict(os.environ, LC_ALL="C")
    try:
        dyn = subprocess.check_output(
            ["readelf", "-d", path], env=env, stderr=subprocess.DEVNULL, timeout=10
        ).decode("utf-8", "replace")
    except (subprocess.SubprocessError, OSError):
        return None
    if "libz.so" not in dyn:
        return None
    try:
        hdr = subprocess.check_output(
            ["readelf", "-h", path], env=env, stderr=subprocess.DEVNULL, timeout=10
        ).decode("utf-8", "replace")
        syms_out = subprocess.check_output(
            ["readelf", "--dyn-syms", "-W", path], env=env, stderr=subprocess.DEVNULL, timeout=10
        ).decode("utf-8", "replace")
    except (subprocess.SubprocessError, OSError):
        return None
    arch = "unknown"
    m = re.search(r"Machine:\s+(.+)", hdr)
    if m:
        arch = m.group(1).strip()
    imported = set()
    for line in syms_out.splitlines():
        if " UND " not in line:
            continue
        parts = line.split()
        if len(parts) < 8:
            continue
        sym = parts[7].split("@")[0]
        if sym in ZLIB_SYMS:
            imported.add(sym)
    if not imported:
        return None
    return {
        "arch": arch,
        "imports": sorted(imported),
        "has_uncompress": ("uncompress" in imported or "uncompress2" in imported),
    }

def scan_tree_elfs(root, label, max_files=25000):
    elf_count = 0
    libz_users = []
    sym_hist = collections.Counter()
    gz_files = []
    png_files = []
    pe_candidates = []
    seen_files = 0
    for dirpath, _, filenames in os.walk(root, followlinks=False):
        for fn in filenames:
            seen_files += 1
            if seen_files > max_files:
                break
            p = os.path.join(dirpath, fn)
            if os.path.islink(p):
                continue
            rel = os.path.relpath(p, root)
            low = fn.lower()
            if low.endswith(".gz") and len(gz_files) < 50:
                try:
                    gz_files.append({"path": p, "rel": rel, "bytes": os.path.getsize(p)})
                except OSError:
                    pass
            elif low.endswith(".png") and len(png_files) < 50:
                try:
                    png_files.append({"path": p, "rel": rel, "bytes": os.path.getsize(p)})
                except OSError:
                    pass
            if low.endswith((".exe", ".dll")) and any(k in low for k in ("zlib", "fteqw", "dxvk", "d3d", "steam", "png", "wine")):
                pe_candidates.append((p, rel))
                continue
            if not is_elf(p):
                continue
            elf_count += 1
            info = scan_elf(p)
            if info:
                libz_users.append({"image": label, "rel": rel, **info})
                for s in info["imports"]:
                    sym_hist[s] += 1
    return {
        "image": label,
        "seen_files": seen_files,
        "elf_scanned": elf_count,
        "libz_importers_count": len(libz_users),
        "uncompress_importers": [u for u in libz_users if u["has_uncompress"]],
        "libz_importers": libz_users,
        "symbol_histogram": dict(sym_hist.most_common()),
        "sample_gz_files": gz_files[:20],
        "sample_png_files": png_files[:20],
        "pe_candidates_count": len(pe_candidates),
    }

def scan_pe_strings_and_imports(path, label):
    res = {"label": label, "path": path, "exists": os.path.exists(path)}
    if not res["exists"]:
        return res
    with open(path, "rb") as f:
        data = f.read()
    res["bytes"] = len(data)
    res["is_pe"] = data[:2] == PE_MAGIC
    # Search DLL import names & embedded zlib markers inside raw PE bytes.
    res["mentions_zlib1_dll"] = b"zlib1.dll" in data.lower()
    res["mentions_zlibwapi"] = b"zlibwapi" in data.lower()
    res["mentions_uncompress_ascii"] = bool(re.search(rb"\buncompress2?\x00", data))
    res["mentions_inflate_header_err"] = b"incorrect header check" in data
    res["mentions_need_dictionary"] = b"need dictionary" in data
    res["mentions_invalid_distance"] = b"invalid distance code" in data
    res["mentions_inflate_version_str"] = sorted(
        {m.decode("ascii", "replace") for m in re.findall(rb"inflate \d+\.\d+(?:\.\d+)?", data)}
    )
    # Try llvm-objdump / x86_64-w64-mingw32-objdump / objdump -p if available.
    for tool in ("x86_64-w64-mingw32-objdump", "objdump"):
        try:
            out = subprocess.check_output(
                [tool, "-p", path], stderr=subprocess.DEVNULL, timeout=15
            ).decode("utf-8", "replace")
            dlls = re.findall(r"DLL Name:\s+(\S+)", out)
            zlib_imports = [
                ln.strip() for ln in out.splitlines()
                if any(k in ln.lower() for k in ("zlib", "uncompress", "inflate", "crc32", "adler32"))
            ]
            res["objdump_tool"] = tool
            res["imported_dlls"] = sorted(set(dlls))
            res["zlib_import_lines"] = zlib_imports[:40]
            break
        except (subprocess.SubprocessError, OSError):
            continue
    return res

def inspect_zip_metadata(zip_path, label):
    if not os.path.exists(zip_path):
        return {"label": label, "exists": False}
    methods = collections.Counter()
    comp_sizes = []
    uncomp_sizes = []
    nested_archives = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        for zi in infos:
            if zi.is_dir():
                continue
            methods[str(zi.compress_type)] += 1
            comp_sizes.append(zi.compress_size)
            uncomp_sizes.append(zi.file_size)
            if zi.filename.lower().endswith((".pk3", ".pak", ".wad", ".zip")):
                nested_archives.append({"name": zi.filename, "method": zi.compress_type, "comp": zi.compress_size, "uncomp": zi.file_size})
    def dist(xs):
        if not xs:
            return {"count": 0, "total": 0, "min": 0, "p50": 0, "p95": 0, "max": 0}
        xs = sorted(xs)
        n = len(xs)
        return {
            "count": n,
            "total": sum(xs),
            "min": xs[0],
            "p50": xs[(n - 1) // 2],
            "p95": xs[((n - 1) * 95) // 100],
            "max": xs[-1],
        }
    return {
        "label": label,
        "exists": True,
        "entries": len(comp_sizes),
        "compression_methods": dict(methods),
        "compressed_bytes": dist(comp_sizes),
        "uncompressed_bytes": dist(uncomp_sizes),
        "nested_archives": nested_archives[:25],
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--debian-root", required=True)
    ap.add_argument("--wine-opt-root", required=True)
    ap.add_argument("--fteqw-exe", required=True)
    ap.add_argument("--librequake-zip", required=True)
    ap.add_argument("--fteqw-zip", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    debian = scan_tree_elfs(args.debian_root, "debian.erofs")
    wine_opt = scan_tree_elfs(args.wine_opt_root, "wine-opt.ext4")
    fteqw_pe = scan_pe_strings_and_imports(args.fteqw_exe, "fteqw64.exe (wasys#46)")
    lq_zip = inspect_zip_metadata(args.librequake_zip, "librequake-0.09-beta-lite.zip")
    fte_zip = inspect_zip_metadata(args.fteqw_zip, "fteqw-win64-c781d13.zip")

    combined_hist = collections.Counter(debian["symbol_histogram"])
    combined_hist.update(wine_opt["symbol_histogram"])

    report = {
        "images": {
            "debian_erofs": debian,
            "wine_opt_ext4": wine_opt,
        },
        "combined_elf_symbol_histogram": dict(combined_hist.most_common()),
        "total_uncompress_elf_importers": len(debian["uncompress_importers"]) + len(wine_opt["uncompress_importers"]),
        "pe_audit": {
            "fteqw64_exe": fteqw_pe,
        },
        "archive_metadata": {
            "librequake_lite_zip": lq_zip,
            "fteqw_win64_zip": fte_zip,
        },
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(
        f"Z2_ZLIB_STATIC_AUDIT_OK "
        f"debian_libz_users={debian['libz_importers_count']} "
        f"debian_uncompress={len(debian['uncompress_importers'])} "
        f"wine_opt_libz_users={wine_opt['libz_importers_count']} "
        f"wine_opt_uncompress={len(wine_opt['uncompress_importers'])} "
        f"fteqw_zlib1_dll={fteqw_pe.get('mentions_zlib1_dll')} "
        f"fteqw_embedded_inflate={fteqw_pe.get('mentions_inflate_header_err')} "
        f"fteqw_uncompress_ascii={fteqw_pe.get('mentions_uncompress_ascii')}"
    )

if __name__ == "__main__":
    main()
