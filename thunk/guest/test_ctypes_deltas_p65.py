#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CI-only verification of per-case ctypes kwfex_thunk_guest_get_stats() deltas
WITHOUT KWFEX_THUNK_STATS_DUMP under Desktop #65 gates (CRC=1024, Adler=16384).
"""

import ctypes
import os
import sys
import zlib


class Stats(ctypes.Structure):
    _fields_ = [
        ("calls_total", ctypes.c_uint64),
        ("thunk_ok", ctypes.c_uint64),
        ("thunk_chunks", ctypes.c_uint64),
        ("bytes_thunked", ctypes.c_uint64),
        ("fallback_disabled", ctypes.c_uint64),
        ("fallback_unavailable", ctypes.c_uint64),
        ("fallback_guest_fault", ctypes.c_uint64),
        ("fallback_invalid", ctypes.c_uint64),
        ("fallback_overflow", ctypes.c_uint64),
        ("fallback_bad_response", ctypes.c_uint64),
        ("fallback_transport_error", ctypes.c_uint64),
        ("bytes_fallback", ctypes.c_uint64),
        ("last_status", ctypes.c_int),
        ("last_wire_status", ctypes.c_uint16),
        ("fallback_builtin_sw", ctypes.c_uint64),
        ("fallback_below_threshold", ctypes.c_uint64),
    ]


def ref_crc32(data: bytes, seed: int = 0) -> int:
    c = (seed & 0xFFFFFFFF) ^ 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            if c & 1:
                c = (c >> 1) ^ 0xEDB88320
            else:
                c >>= 1
    return (c ^ 0xFFFFFFFF) & 0xFFFFFFFF


def ref_adler32(data: bytes, seed: int = 1) -> int:
    s1 = (seed & 0xFFFF) % 65521
    s2 = ((seed >> 16) & 0xFFFF) % 65521
    for b in data:
        s1 = (s1 + b) % 65521
        s2 = (s2 + s1) % 65521
    return ((s2 << 16) | s1) & 0xFFFFFFFF


def snap(fn) -> dict:
    st = Stats()
    fn(ctypes.byref(st))
    return {name: getattr(st, name) for name, _ in Stats._fields_}


def delta(before: dict, after: dict) -> dict:
    return {k: after[k] - before[k] for k in before}


def main() -> int:
    label = sys.argv[1] if len(sys.argv) > 1 else "unknown"
    assert os.environ.get("KWFEX_THUNK_STATS_DUMP") is None, "KWFEX_THUNK_STATS_DUMP must be unset"
    assert os.environ.get("KWFEX_THUNK_ZLIB") == "1"
    assert os.environ.get("KWFEX_THUNK_ZLIB_MIN_CRC_BYTES") == "1024"
    assert os.environ.get("KWFEX_THUNK_ZLIB_MIN_ADLER_BYTES") == "16384"

    get_stats = ctypes.CDLL(None).kwfex_thunk_guest_get_stats
    get_stats.argtypes = [ctypes.POINTER(Stats)]
    get_stats.restype = None

    # One-time warmup (mimics app startup before isolated per-case delta measurement).
    _ = zlib.crc32(b"warmup")
    _ = zlib.adler32(b"warmup")

    n_iters = 8
    fast_cases = [
        ("crc32_64", zlib.crc32, ref_crc32, 64, 0),
        ("adler32_64", zlib.adler32, ref_adler32, 64, 1),
        ("adler32_4096", zlib.adler32, ref_adler32, 4096, 1),
        ("crc32_1023", zlib.crc32, ref_crc32, 1023, 0),
        ("adler32_16383", zlib.adler32, ref_adler32, 16383, 1),
        ("adler32_empty_noncanon", zlib.adler32, ref_adler32, 0, 0xFFFFFFFF),
    ]
    thunk_cases = [
        ("crc32_1024", zlib.crc32, ref_crc32, 1024, 0),
        ("crc32_4096", zlib.crc32, ref_crc32, 4096, 0),
        ("crc32_65536", zlib.crc32, ref_crc32, 65536, 0),
        ("adler32_16384", zlib.adler32, ref_adler32, 16384, 1),
        ("adler32_65536", zlib.adler32, ref_adler32, 65536, 1),
    ]

    for name, fn, ref_fn, length, seed in fast_cases:
        data = bytes((i * 73 + 19) & 0xFF for i in range(length))
        expected = ref_fn(data, seed)
        before = snap(get_stats)
        for _ in range(n_iters):
            got = fn(data, seed) & 0xFFFFFFFF
            assert got == expected, f"{name}: got {got:#x} != {expected:#x}"
        after = snap(get_stats)
        d = delta(before, after)
        assert d["calls_total"] == 0, f"{name}: expected zero-stats fast path, got {d}"
        assert d["thunk_ok"] == 0, f"{name}: {d}"
        assert d["fallback_unavailable"] == 0, f"{name}: {d}"
        assert d["fallback_builtin_sw"] == 0, f"{name}: {d}"

    for name, fn, ref_fn, length, seed in thunk_cases:
        data = bytes((i * 41 + 7) & 0xFF for i in range(length))
        expected = ref_fn(data, seed)
        before = snap(get_stats)
        for _ in range(n_iters):
            got = fn(data, seed) & 0xFFFFFFFF
            assert got == expected, f"{name}: got {got:#x} != {expected:#x}"
        after = snap(get_stats)
        d = delta(before, after)
        assert d["calls_total"] == n_iters, f"{name}: {d}"
        assert d["fallback_unavailable"] == n_iters, f"{name}: {d}"
        assert d["thunk_ok"] == 0, f"{name}: {d}"
        assert d["fallback_builtin_sw"] == 0, f"{name}: {d}"
        assert d["fallback_below_threshold"] == 0, f"{name}: {d}"

    print(
        f"PASS [H3_P65_CTYPES_DELTAS] so={label} stats_dump=unset "
        f"crc_min=1024 adler_min=16384 fast_cases={len(fast_cases)} "
        f"thunk_cases={len(thunk_cases)} builtin_sw=0 thunk_ok=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
