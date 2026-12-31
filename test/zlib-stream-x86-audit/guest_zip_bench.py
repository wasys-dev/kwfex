#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Real unmodified CPython zipfile reading a real multi-entry subset of librequake-0.09-beta-lite.zip.
import hashlib
import json
import sys
import time
import zipfile

mode = sys.argv[1] if len(sys.argv) > 1 else "direct"
zip_path = "/opt/kwprobe/lq-subset.zip"

t0 = time.perf_counter_ns()
h = hashlib.sha256()
entries = 0
deflate_entries = 0
store_entries = 0
total_bytes = 0
with zipfile.ZipFile(zip_path, "r") as zf:
    for zi in zf.infolist():
        if zi.is_dir():
            continue
        data = zf.read(zi.filename)
        entries += 1
        if zi.compress_type == 8:
            deflate_entries += 1
        elif zi.compress_type == 0:
            store_entries += 1
        total_bytes += len(data)
        h.update(zi.filename.encode("utf-8"))
        h.update(b"\0")
        h.update(data)
elapsed_ms = (time.perf_counter_ns() - t0) / 1e6

print("Z2_ZIP_BENCH=" + json.dumps({
    "mode": mode,
    "entries": entries,
    "deflate_entries": deflate_entries,
    "store_entries": store_entries,
    "total_bytes": total_bytes,
    "sha256": h.hexdigest(),
    "elapsed_ms": round(elapsed_ms, 3),
}))
