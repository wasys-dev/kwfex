# SPDX-License-Identifier: MIT
"""Live production fast-path parity checks against Debian's real libz."""

import ctypes
import os


threshold = int(os.environ["KWFEX_THUNK_ZLIB_MIN_BYTES"])
assert threshold in (10, 4096)

wrapped = ctypes.CDLL(None, use_errno=True)
real = ctypes.CDLL("libz.so.1")
byte_ptr = ctypes.POINTER(ctypes.c_ubyte)

for library in (wrapped, real):
    library.crc32.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_uint]
    library.crc32.restype = ctypes.c_ulong
    library.crc32_z.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_size_t]
    library.crc32_z.restype = ctypes.c_ulong
    library.adler32.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_uint]
    library.adler32.restype = ctypes.c_ulong
    library.adler32_z.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_size_t]
    library.adler32_z.restype = ctypes.c_ulong


def invoke_preserving_errno(fn, *args):
    ctypes.set_errno(33)  # EDOM
    value = fn(*args)
    assert ctypes.get_errno() == 33, "preload changed errno"
    return value


call_count = 0
for index in range(201):
    length = 1 + (index % 9)
    payload = bytes((index * 13 + offset * 29) & 0xFF for offset in range(length))
    storage = ctypes.create_string_buffer(payload, len(payload))
    ptr = ctypes.cast(storage, byte_ptr)
    crc_seed = (0x12345678 + index * 0x1021) & 0xFFFFFFFF
    adler_seed = (0xA5A50001 + index * 0x203) & 0xFFFFFFFF

    expected = real.crc32(crc_seed, ptr, length)
    assert invoke_preserving_errno(wrapped.crc32, crc_seed, ptr, length) == expected
    expected = real.crc32_z(crc_seed, ptr, length)
    assert invoke_preserving_errno(wrapped.crc32_z, crc_seed, ptr, length) == expected
    expected = real.adler32(adler_seed, ptr, length)
    assert invoke_preserving_errno(wrapped.adler32, adler_seed, ptr, length) == expected
    expected = real.adler32_z(adler_seed, ptr, length)
    assert invoke_preserving_errno(wrapped.adler32_z, adler_seed, ptr, length) == expected
    call_count += 4

non_null_empty = ctypes.c_ubyte(0)
empty_ptr = ctypes.byref(non_null_empty)
crc_seeds = (0xFFFFFFFF, 0x0000FFF1)
for seed in crc_seeds:
    expected_u = real.crc32(seed, empty_ptr, 0)
    expected_z = real.crc32_z(seed, empty_ptr, 0)
    assert invoke_preserving_errno(wrapped.crc32, seed, empty_ptr, 0) == expected_u
    assert invoke_preserving_errno(wrapped.crc32_z, seed, empty_ptr, 0) == expected_z
assert invoke_preserving_errno(wrapped.crc32, 0xFFFFFFFF, None, 0) == real.crc32(0xFFFFFFFF, None, 0) == 0
assert invoke_preserving_errno(wrapped.crc32_z, 0xFFFFFFFF, None, 0) == real.crc32_z(0xFFFFFFFF, None, 0) == 0

adler_vectors = {
    0x0000FFF1: 0x00000000,
    0x0000FFFF: 0x0000000E,
    0xFFF10000: 0x00000000,
    0xFFFF0000: 0x000E0000,
    0xFFFFFFFF: 0x000E000E,
    0x1234FFFF: 0x1234000E,
    0xFFFF1234: 0x000E1234,
}
for seed, expected in adler_vectors.items():
    assert invoke_preserving_errno(wrapped.adler32, seed, empty_ptr, 0) == expected
    assert invoke_preserving_errno(wrapped.adler32_z, seed, empty_ptr, 0) == expected
assert invoke_preserving_errno(wrapped.adler32, 0xFFFFFFFF, None, 0) == 1
assert invoke_preserving_errno(wrapped.adler32_z, 0xFFFFFFFF, None, 0) == 1

print(
    "GLIBC_PRELOAD_FAST_PRODUCTION_BULK_PASS "
    f"threshold={threshold} calls={call_count} "
    "crc32_adler32=libz_equal empty_vectors=7 errno=preserved"
)
