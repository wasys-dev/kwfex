# SPDX-License-Identifier: MIT
"""Measurement-only export proof without enabling preload statistics mode."""

import ctypes
import os


assert "KWFEX_THUNK_STATS_DUMP" not in os.environ
wrapped = ctypes.CDLL(None, use_errno=True)
measured = ctypes.CDLL(os.environ["KWFEX_MEAS_DSO"])
libz = ctypes.CDLL("libz.so.1")
byte_ptr = ctypes.POINTER(ctypes.c_ubyte)


class GuestStats(ctypes.Structure):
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


assert ctypes.sizeof(GuestStats) == 120
wrapped.crc32.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_uint]
wrapped.crc32.restype = ctypes.c_ulong
wrapped.adler32.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_uint]
wrapped.adler32.restype = ctypes.c_ulong
libz.crc32.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_uint]
libz.crc32.restype = ctypes.c_ulong
libz.adler32.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_uint]
libz.adler32.restype = ctypes.c_ulong
measured.kwfex_thunk_guest_get_stats.argtypes = [ctypes.POINTER(GuestStats)]
measured.kwfex_thunk_guest_get_stats.restype = None


def snapshot():
    value = GuestStats()
    measured.kwfex_thunk_guest_get_stats(ctypes.byref(value))
    return value


def delta(after, before, field):
    return getattr(after, field) - getattr(before, field)


# Resolve the real Debian libz first, then initialize H3's immutable fast-path
# state. This one priming call is outside all measured before/after deltas.
prime = ctypes.create_string_buffer(b"p")
wrapped.crc32(0, ctypes.cast(prime, byte_ptr), 1)

for size in (64, 4096, 65536):
    payload = bytes((index * 37 + 11) & 0xFF for index in range(size))
    storage = ctypes.create_string_buffer(payload)
    ptr = ctypes.cast(storage, byte_ptr)
    expected_crc = libz.crc32(0, ptr, size)
    expected_adler = libz.adler32(1, ptr, size)

    before = snapshot()
    actual_crc = wrapped.crc32(0, ptr, size)
    actual_adler = wrapped.adler32(1, ptr, size)
    after = snapshot()
    assert actual_crc == expected_crc, (size, actual_crc, expected_crc)
    assert actual_adler == expected_adler, (size, actual_adler, expected_adler)

    calls = delta(after, before, "calls_total")
    thunk_ok = delta(after, before, "thunk_ok")
    unavailable = delta(after, before, "fallback_unavailable")
    builtin_sw = delta(after, before, "fallback_builtin_sw")
    expected_calls = 0 if size == 64 else 2
    expected_unavailable = 0 if size == 64 else 2
    assert calls == expected_calls, (size, calls, expected_calls)
    assert thunk_ok == 0, (size, thunk_ok)
    assert unavailable == expected_unavailable, (size, unavailable, expected_unavailable)
    assert builtin_sw == 0, (size, builtin_sw)
    print(
        "GLIBC_PRELOAD_FAST_MEAS_DELTA_PASS "
        f"size={size} n=2 delta_calls={calls} delta_thunk_ok={thunk_ok} "
        f"delta_unavailable={unavailable} delta_builtin_sw={builtin_sw} "
        f"crc32=0x{actual_crc:08x} adler32=0x{actual_adler:08x} libz_equal=1"
    )
