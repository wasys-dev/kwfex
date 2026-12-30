#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CI-only verification of per-case ctypes kwfex_thunk_guest_get_stats() deltas
WITHOUT KWFEX_THUNK_STATS_DUMP across Desktop break-even profiles A, B, and C.
"""

import ctypes
import os
import sys
import zlib


OP_DISABLED_THRESHOLD = 1048577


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


def is_fast(length: int, op_min: int) -> bool:
    return op_min >= OP_DISABLED_THRESHOLD or length < op_min


def main() -> int:
    label = sys.argv[1] if len(sys.argv) > 1 else "unknown"
    assert os.environ.get("KWFEX_THUNK_STATS_DUMP") is None, "KWFEX_THUNK_STATS_DUMP must be unset"
    assert os.environ.get("KWFEX_THUNK_ZLIB") == "1"
    crc_min = int(os.environ["KWFEX_THUNK_ZLIB_MIN_CRC_BYTES"])
    adler_min = int(os.environ["KWFEX_THUNK_ZLIB_MIN_ADLER_BYTES"])

    get_stats = ctypes.CDLL(None).kwfex_thunk_guest_get_stats
    get_stats.argtypes = [ctypes.POINTER(Stats)]
    get_stats.restype = None

    # One-time warmup (mimics app startup before isolated per-case delta measurement).
    _ = zlib.crc32(b"warmup")
    _ = zlib.adler32(b"warmup")

    n_iters = 8
    sizes = [64, 511, 512, 1023, 1024, 4096, 8192, 16383, 16384, 32767, 32768, 65536]
    fast_cnt = 0
    thunk_cnt = 0

    # Non-canonical Adler32 len==0 shortcut check.
    before = snap(get_stats)
    for _ in range(n_iters):
        assert (zlib.adler32(b"", 0xFFFFFFFF) & 0xFFFFFFFF) == 0x000E000E
    d = delta(before, snap(get_stats))
    assert d["calls_total"] == 0 and d["thunk_ok"] == 0 and d["fallback_builtin_sw"] == 0
    fast_cnt += 1

    for length in sizes:
        data = bytes((i * 73 + 19) & 0xFF for i in range(length))
        for op_name, fn, ref_fn, seed, op_min in (
            ("crc32", zlib.crc32, ref_crc32, 0, crc_min),
            ("adler32", zlib.adler32, ref_adler32, 1, adler_min),
        ):
            expected = ref_fn(data, seed)
            before = snap(get_stats)
            for _ in range(n_iters):
                got = fn(data, seed) & 0xFFFFFFFF
                assert got == expected, f"{op_name}_{length}: got {got:#x} != {expected:#x}"
            d = delta(before, snap(get_stats))
            assert d["thunk_ok"] == 0 and d["fallback_builtin_sw"] == 0, f"{op_name}_{length}: {d}"
            if is_fast(length, op_min):
                assert d["calls_total"] == 0 and d["fallback_unavailable"] == 0, f"{op_name}_{length}: {d}"
                fast_cnt += 1
            else:
                assert d["calls_total"] == n_iters and d["fallback_unavailable"] == n_iters, f"{op_name}_{length}: {d}"
                assert d["fallback_below_threshold"] == 0, f"{op_name}_{length}: {d}"
                thunk_cnt += 1

    print(
        f"PASS [H3_P65_CTYPES_DELTAS] so={label} stats_dump=unset "
        f"crc_min={crc_min} adler_min={adler_min} fast_cases={fast_cnt} "
        f"thunk_cases={thunk_cnt} builtin_sw=0 thunk_ok=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
