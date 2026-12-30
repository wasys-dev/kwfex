# SPDX-License-Identifier: MIT
import ctypes
import json
import sys
import time
import zlib
import probe


class Stats(ctypes.Structure):
    # Guest ABI in #54 / #60 / #63. Read only outside timed loops.
    _fields_ = [
        (name, ctypes.c_uint64)
        for name in (
            "calls_total",
            "thunk_ok",
            "thunk_chunks",
            "bytes_thunked",
            "fallback_disabled",
            "fallback_unavailable",
            "fallback_guest_fault",
            "fallback_invalid",
            "fallback_overflow",
            "fallback_bad_response",
            "fallback_transport_error",
            "bytes_fallback",
        )
    ] + [
        ("last_status", ctypes.c_int),
        ("last_wire_status", ctypes.c_uint16),
        ("fallback_builtin_sw", ctypes.c_uint64),
        ("fallback_below_threshold", ctypes.c_uint64),
    ]


mode = sys.argv[1] if len(sys.argv) > 1 else "direct"
read_stats = getattr(ctypes.CDLL(None), "kwfex_thunk_guest_get_stats", None)
if mode.endswith("-meas") and read_stats is None:
    raise RuntimeError(f"kwfex_thunk_guest_get_stats missing on fast_meas SO for mode={mode}")
if read_stats:
    read_stats.argtypes = [ctypes.POINTER(Stats)]
    read_stats.restype = None
print(f"Z3_STATS_SYM={1 if read_stats else 0}")


def snapshot():
    stats = Stats()
    if read_stats:
        read_stats(ctypes.byref(stats))
    return {k: getattr(stats, k) for k, _ in Stats._fields_ if not k.startswith("last_")}


# Edge-case oracle outside timed loops.
if probe.main():
    raise SystemExit(1)

samples = {}
deltas = {}
for fn in (zlib.crc32, zlib.adler32):
    for size, repetitions in ((64, 2048), (4096, 256), (65536, 16)):
        data = probe.make_payload(size)
        seed = int(fn == zlib.adler32)
        # Warm once before reading before/after ctypes counters.
        expected = seed
        for _ in range(repetitions):
            expected = fn(data, expected)
        before = snapshot()
        elapsed = []
        for _batch in range(4):
            value = seed
            start = time.monotonic_ns()
            for _ in range(repetitions):
                value = fn(data, value)
            duration = time.monotonic_ns() - start
            if value != expected or duration <= 0:
                raise RuntimeError("inconsistent checksum or invalid time")
            elapsed.append(duration)
        after = snapshot()
        key = f"{fn.__name__}-{size}"
        samples[key] = [repetitions, expected, elapsed]
        deltas[key] = {k: after[k] - v for k, v in before.items() if after[k] != v}

print("PY_TIMES=" + json.dumps(samples, separators=(",", ":")))
if read_stats:
    print("CASE_DELTAS=" + json.dumps(deltas, separators=(",", ":")))
