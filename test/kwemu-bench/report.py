# SPDX-License-Identifier: MIT
"""Validate every per-boot sample before printing guest elapsed-time medians."""
from collections import defaultdict
from pathlib import Path
from statistics import median
import sys

root = Path(sys.argv[1])
rows = defaultdict(list)
digests = {}
order = (0, 1, 2, 2, 1, 0) * 2
sizes = {64: 2048, 4096: 256, 65536: 16}
for width in (32, 64):
    for cpu in ("stock", "extension"):
        for boot in (1, 2):
            path = root / f"{width}-{cpu}-{boot}.stdout"
            lines = [s for s in path.read_text().splitlines() if s.startswith("kwbench")]
            if len(lines) != 73 or lines[-1] != "kwbench-end 0":
                raise ValueError(f"incomplete execution {path}")
            seen = set()
            for line in lines[:-1]:
                _, fn, length, count, index, mode, hits, ns, checksum = line.split()
                length, count, index, mode, hits, ns = map(int, (length, count, index, mode, hits, ns))
                key = fn, length, index
                if (fn not in ("crc32", "adler32") or count != sizes[length] or
                        not 0 <= index < len(order) or order[index] != mode or key in seen or
                        hits != (count if cpu == "extension" and mode == 2 else 0) or ns <= 0 or
                        digests.setdefault((fn, length), checksum) != checksum):
                    raise ValueError(f"unexpected sample {path} {line}")
                seen.add(key)
                rows[width, cpu, fn, length, mode].append(ns / count)

print("Median ns per call. Four timed batches per mode per boot, two boots. Lower is better.")
print("|memory|checksum|bytes|stock direct|stock disabled|stock fallback|extension direct|extension disabled|extension service|stock direct / service|")
print("|---|---|---|---|---|---|---|---|---|---|")
for width in (32, 64):
    for fn in ("crc32", "adler32"):
        for length in sizes:
            values = [median(rows[width, cpu, fn, length, mode])
                      for cpu in ("stock", "extension") for mode in range(3)]
            cells = "|".join(f"{x:.1f}" for x in values)
            print(f"|{width}|{fn}|{length}|{cells}|{values[0]/values[-1]:.2f}x|")
