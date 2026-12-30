# SPDX-License-Identifier: MIT
"""Native-parity stream cases for Debian CPython under the glibc preload."""

import ctypes
import gzip
import hashlib
import io
import json
import os
import struct
import sys
import zipfile
import zlib


payload = (b"kwfex glibc stream parity: raw, zlib, gzip, auto-detect; " * 307) + bytes(range(256))
results = {"payload_sha256": hashlib.sha256(payload).hexdigest()}


def roundtrip(wbits):
    encoder = zlib.compressobj(6, zlib.DEFLATED, wbits)
    encoded = encoder.compress(payload) + encoder.flush()
    decoder = zlib.decompressobj(wbits)
    decoded = decoder.decompress(encoded) + decoder.flush()
    assert decoded == payload, (wbits, len(decoded), len(payload))
    results[f"roundtrip_{wbits}"] = encoded.hex()
    return encoded


raw_stream = roundtrip(-15)
zlib_stream = roundtrip(15)
gzip_stream = roundtrip(31)
for wrapped_stream in (zlib_stream, gzip_stream):
    decoder = zlib.decompressobj(47)
    assert decoder.decompress(wrapped_stream) + decoder.flush() == payload
results["auto47_zlib"] = hashlib.sha256(zlib_stream).hexdigest()
results["auto47_gzip"] = hashlib.sha256(gzip_stream).hexdigest()
assert zlib.decompress(raw_stream, -15) == payload

dictionary = b"shared preset dictionary for the glibc stream fallback"
dictionary_data = (dictionary + payload) * 2
dictionary_encoder = zlib.compressobj(6, zlib.DEFLATED, 15, zdict=dictionary)
dictionary_stream = dictionary_encoder.compress(dictionary_data) + dictionary_encoder.flush()
dictionary_decoder = zlib.decompressobj(15, zdict=dictionary)
assert dictionary_decoder.decompress(dictionary_stream) + dictionary_decoder.flush() == dictionary_data
results["dictionary_zlib"] = dictionary_stream.hex()

gzip_blob = gzip.compress(payload, compresslevel=6, mtime=0)
assert gzip.decompress(gzip_blob) == payload
results["gzip_module"] = gzip_blob.hex()

archive_buffer = io.BytesIO()
with zipfile.ZipFile(archive_buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
    member = zipfile.ZipInfo("payload.bin", date_time=(2020, 1, 1, 0, 0, 0))
    member.compress_type = zipfile.ZIP_DEFLATED
    archive.writestr(member, payload, compresslevel=6)
archive_bytes = archive_buffer.getvalue()
with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as archive:
    assert archive.read("payload.bin") == payload
    info = archive.getinfo("payload.bin")
name_size, extra_size = struct.unpack_from("<HH", archive_bytes, info.header_offset + 26)
compressed_offset = info.header_offset + 30 + name_size + extra_size
assert info.compress_size > 0
damaged = bytearray(archive_bytes)
damaged[compressed_offset] ^= 0xFF
corrupt_detected = False
try:
    with zipfile.ZipFile(io.BytesIO(damaged), "r") as archive:
        archive.read("payload.bin")
except (zipfile.BadZipFile, zlib.error):
    corrupt_detected = True
assert corrupt_detected, "corrupt ZIP member was not rejected"
results["zipfile"] = hashlib.sha256(archive_bytes).hexdigest()
results["corrupt_member"] = "rejected"

measurement_path = os.environ.get("KWFEX_ZSTREAM_MEAS_DSO")
if measurement_path:
    class Stats(ctypes.Structure):
        _fields_ = [
            ("extension_detected", ctypes.c_uint64),
            ("stream_hits", ctypes.c_uint64),
            ("native_fallback", ctypes.c_uint64),
        ]

    assert ctypes.sizeof(Stats) == 24
    dso = ctypes.CDLL(measurement_path)
    dso.kwfex_zstream_get_stats.argtypes = [ctypes.POINTER(Stats)]
    dso.kwfex_zstream_get_stats.restype = None
    stats = Stats()
    dso.kwfex_zstream_get_stats(ctypes.byref(stats))
    assert stats.extension_detected == 0, stats.extension_detected
    assert stats.stream_hits == 0, stats.stream_hits
    assert stats.native_fallback > 0, stats.native_fallback
    mode = os.environ.get("KW_ZSTREAM_PILOT", "unset")
    print(
        "GLIBC_ZSTREAM_NATIVE_FALLBACK_PASS "
        f"mode={mode} extension_detected={stats.extension_detected} "
        f"stream_hits={stats.stream_hits} native_fallback={stats.native_fallback} "
        "windows=-15,15,31,47 dictionary=ok gzip=ok zip_deflated=ok corrupt=rejected",
        file=sys.stderr,
    )

print(json.dumps(results, sort_keys=True, separators=(",", ":")))
