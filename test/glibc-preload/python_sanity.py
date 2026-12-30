# SPDX-License-Identifier: MIT
"""Live zlib calls used by the Debian bookworm LD_PRELOAD CI check."""

import ctypes
import zlib


payload = b"hello"
assert zlib.crc32(payload) == 0x3610A686
assert zlib.adler32(payload) == 0x062C0215

libc_scope = ctypes.CDLL(None)
crc32 = libc_scope.crc32
crc32.argtypes = [ctypes.c_ulong, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint]
crc32.restype = ctypes.c_ulong
adler32 = libc_scope.adler32
adler32.argtypes = [ctypes.c_ulong, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint]
adler32.restype = ctypes.c_ulong
non_null_empty = ctypes.c_ubyte(0)

assert crc32(0xFFFFFFFF, ctypes.byref(non_null_empty), 0) == 0xFFFFFFFF
assert crc32(0xFFFFFFFF, None, 0) == 0

adler_empty_vectors = {
    0x0000FFF1: 0x00000000,
    0x0000FFFF: 0x0000000E,
    0xFFF10000: 0x00000000,
    0xFFFF0000: 0x000E0000,
    0xFFFFFFFF: 0x000E000E,
    0x1234FFFF: 0x1234000E,
    0xFFFF1234: 0x000E1234,
}
for seed, expected in adler_empty_vectors.items():
    assert adler32(seed, ctypes.byref(non_null_empty), 0) == expected, (seed, expected)
    assert adler32(seed, None, 0) == 1, (seed, "NULL")

print(
    "GLIBC_PRELOAD_PYTHON_CHECKSUMS_PASS "
    "crc32=3610a686 adler32=062c0215 "
    "empty_crc32_nonnull_ffffffff=ffffffff empty_crc32_null=00000000 "
    "empty_adler32_vectors=7 empty_adler32_null=00000001"
)
