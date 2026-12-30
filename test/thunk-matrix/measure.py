# SPDX-License-Identifier: MIT
import ctypes
import json
import os
import sys
import time
import zlib


class Stats(ctypes.Structure):
    # Guest ABI in #54 and #60. Read only outside the timed loops.
    _fields_ = [
        (name, ctypes.c_uint64) for name in (
            "calls_total", "thunk_ok", "thunk_chunks", "bytes_thunked",
            "fallback_disabled", "fallback_unavailable", "fallback_guest_fault",
            "fallback_invalid", "fallback_overflow", "fallback_bad_response",
            "fallback_transport_error", "bytes_fallback")
    ] + [
        ("last_status", ctypes.c_int), ("last_wire_status", ctypes.c_uint16),
        ("fallback_builtin_sw", ctypes.c_uint64),
        ("fallback_below_threshold", ctypes.c_uint64),
    ]


read_stats = getattr(ctypes.CDLL(None), "kwfex_thunk_guest_get_stats", None)
if (read_stats is None) != (sys.argv[1] == "direct"):
    raise RuntimeError("unexpected preload state")
if read_stats:
    read_stats.argtypes = [ctypes.POINTER(Stats)]
    read_stats.restype = None


def snapshot():
    stats = Stats()
    if read_stats:
        read_stats(ctypes.byref(stats))
    return {k: getattr(stats, k) for k, _ in Stats._fields_ if not k.startswith("last_")}


def batch(fn, buf, seed, count):
    value = seed
    start = time.monotonic_ns()
    for _ in range(count):
        value = fn(buf, value)
    return value, time.monotonic_ns() - start


results = {}
cases = [(64, 4096), (1023, 1024), (1024, 1024), (2048, 1024),
         (4095, 512), (4096, 512), (8192, 256), (16383, 128),
         (16384, 128), (65536, 64), (524288, 8)]
if os.environ["CASE_ORDER"] == "2":
    cases.reverse()
for size, n in cases:
    buf = (bytes(range(256)) * ((size + 255) // 256))[:size]
    for fn, seed in ((zlib.crc32, 0), (zlib.adler32, 1)):
        # Resolve libz, warm Python and touch the entire allocation first.
        expected, _ = batch(fn, buf, seed, n)
        before = snapshot()
        durations = []
        for _ in range(5):
            value, duration = batch(fn, buf, seed, n)
            if value != expected:
                raise RuntimeError("unstable checksum")
            durations.append(duration)
        after = snapshot()
        delta = {k: after[k] - v for k, v in before.items() if after[k] != v}
        results[fn.__name__ + "-" + str(size)] = [n, expected, durations, delta]
# Avoid long serial lines.
for key, row in results.items():
    print("OBS=" + json.dumps([key, row], separators=(",", ":")))


def verify_zip():
    # Include opening, directory lookup, reading and checking a ZIP_STORED
    # member. Exclude generation, disk I/O and deliberate corruption.
    import io
    import zipfile
    payload = bytes(range(256)) * 32768
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(zipfile.ZipInfo("fixture"), payload)
    del payload
    with zipfile.ZipFile(stream) as archive:
        info = archive.getinfo("fixture")
        if info.file_size != 8388608 or archive.testzip() is not None:
            raise RuntimeError("invalid archive")
    before = snapshot()
    durations = []
    for _ in range(5):
        start = time.monotonic_ns()
        with zipfile.ZipFile(stream) as archive:
            bad = archive.testzip()
        durations.append(time.monotonic_ns() - start)
        if bad is not None:
            raise RuntimeError("valid member rejected")
    after = snapshot()
    delta = {k: after[k] - v for k, v in before.items() if after[k] != v}
    # Byte 4096 is in the stored data, beyond the fixed-size local header.
    stream.seek(4096)
    original = stream.read(1)[0]
    stream.seek(4096)
    stream.write(bytes([original ^ 1]))
    with zipfile.ZipFile(stream) as archive:
        bad = archive.testzip()
    print("ZIP=" + json.dumps([info.CRC, bad, durations, delta], separators=(",", ":")))


verify_zip()
