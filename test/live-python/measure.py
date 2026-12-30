# SPDX-License-Identifier: MIT
import json
import time
import zlib
import probe

# Keep interpreter startup and the edge-case oracle out of the timed batches.
if probe.main():
    raise SystemExit(1)
samples = {}
for fn in (zlib.crc32, zlib.adler32):
    for size, repetitions in ((64, 2048), (4096, 256), (65536, 16)):
        data = probe.make_payload(size)
        seed = int(fn == zlib.adler32)
        elapsed = []
        expected = None
        for batch in range(4):
            value = seed
            start = time.monotonic_ns()
            for _ in range(repetitions):
                value = fn(data, value)
            duration = time.monotonic_ns() - start
            if expected is not None:
                if value != expected or duration <= 0:
                    raise RuntimeError("inconsistent checksum or invalid time")
                elapsed.append(duration)
            expected = value
        samples[f"{fn.__name__}-{size}"] = [repetitions, expected, elapsed]
print("PY_TIMES=" + json.dumps(samples, separators=(",", ":")))
