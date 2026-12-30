# SPDX-License-Identifier: MIT
"""Four-call Python probe for disabled, threshold, and unavailable outcomes."""

import ctypes


wrapped = ctypes.CDLL(None, use_errno=True)
# Load Debian's actual libz before the first wrapper call so RTLD_NOLOAD can
# resolve the production fallback, but use fixed zlib 1.3 KATs below. Calling
# through a second dlsym handle here could itself be interposed and pollute the
# exact four-call stats assertion.
libz_keepalive = ctypes.CDLL("libz.so.1")
byte_ptr = ctypes.POINTER(ctypes.c_ubyte)

wrapped.crc32.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_uint]
wrapped.crc32.restype = ctypes.c_ulong
wrapped.crc32_z.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_size_t]
wrapped.crc32_z.restype = ctypes.c_ulong
wrapped.adler32.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_uint]
wrapped.adler32.restype = ctypes.c_ulong
wrapped.adler32_z.argtypes = [ctypes.c_ulong, byte_ptr, ctypes.c_size_t]
wrapped.adler32_z.restype = ctypes.c_ulong

payload = b"123456789"
storage = ctypes.create_string_buffer(payload, len(payload))
ptr = ctypes.cast(storage, byte_ptr)
checks = (
    (wrapped.crc32, 0, 0xCBF43926, ctypes.c_uint(len(payload))),
    (wrapped.crc32_z, 0, 0xCBF43926, ctypes.c_size_t(len(payload))),
    (wrapped.adler32, 1, 0x091E01DE, ctypes.c_uint(len(payload))),
    (wrapped.adler32_z, 1, 0x091E01DE, ctypes.c_size_t(len(payload))),
)

for wrapper_fn, seed, expected, length in checks:
    ctypes.set_errno(33)  # EDOM
    actual = wrapper_fn(seed, ptr, length.value)
    assert actual == expected
    assert ctypes.get_errno() == 33, "preload changed errno"

print("GLIBC_PRELOAD_FAST_PROBE_CHECKSUMS_PASS calls=4 bytes=36 errno=preserved")
