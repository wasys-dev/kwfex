# SPDX-License-Identifier: MIT
"""Four-call Python probe for disabled, threshold, and unavailable outcomes."""

import ctypes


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

payload = b"123456789"
storage = ctypes.create_string_buffer(payload, len(payload))
ptr = ctypes.cast(storage, byte_ptr)
checks = (
    (wrapped.crc32, real.crc32, 0xFFFFFFFF, ctypes.c_uint(len(payload))),
    (wrapped.crc32_z, real.crc32_z, 0xFFFFFFFF, ctypes.c_size_t(len(payload))),
    (wrapped.adler32, real.adler32, 1, ctypes.c_uint(len(payload))),
    (wrapped.adler32_z, real.adler32_z, 1, ctypes.c_size_t(len(payload))),
)

for wrapper_fn, real_fn, seed, length in checks:
    expected = real_fn(seed, ptr, length.value)
    ctypes.set_errno(33)  # EDOM
    actual = wrapper_fn(seed, ptr, length.value)
    assert actual == expected
    assert ctypes.get_errno() == 33, "preload changed errno"

print("GLIBC_PRELOAD_FAST_PROBE_CHECKSUMS_PASS calls=4 bytes=36 errno=preserved")
