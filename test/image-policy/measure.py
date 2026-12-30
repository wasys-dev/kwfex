# SPDX-License-Identifier: MIT
import json
import time
import zlib

results = {}
for fn in (zlib.crc32, zlib.adler32):
    for size, count in ((64, 2048), (65, 2048), (256, 1024), (1024, 512), (4096, 256), (8192, 128), (65536, 16)):
        buf = bytes(range(256)) * ((size + 255) // 256)
        buf = buf[:size]
        durations = []
        for trial in range(5):
            value = int(fn == zlib.adler32)
            start = time.monotonic_ns()
            for _ in range(count):
                value = fn(buf, value)
            duration = time.monotonic_ns() - start
            if trial == 0:
                expected = value
            else:
                if value != expected:
                    raise RuntimeError("checksum mismatch")
                durations.append(duration)
        results[f"{fn.__name__}-{size}"] = [count, expected, durations]
print("POLICY_RESULTS=" + json.dumps(results, separators=(",", ":")))
