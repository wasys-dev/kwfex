# SPDX-License-Identifier: MIT
import binascii
import ctypes
import gc
import gzip
import io
import json
import random
import sys
import time
import zipfile
import zlib

mode = sys.argv[1]
stats = getattr(ctypes.CDLL(None), "kw_zstream_counts", None)
assert (stats is None) == (mode in ("direct", "idle"))
if stats:
    stats.argtypes = [ctypes.POINTER(ctypes.c_uint64)]
    stats.restype = None


def snap():
    values = (ctypes.c_uint64 * 11)()
    if stats:
        stats(values)
    return list(values)


def delta(before):
    return [x-y for x, y in zip(snap(), before)]


def check(data):
    return [len(data), binascii.crc32(data)]


def pack(data, bits):
    obj = zlib.compressobj(6, zlib.DEFLATED, bits)
    chunks = []
    for offset in range(0, len(data), 32749):
        chunks.append(obj.compress(data[offset:offset+32749]))
    chunks.append(obj.flush())
    return b"".join(chunks)


def unpack(blob, bits):
    obj = zlib.decompressobj(bits)
    chunks = []
    for offset in range(0, len(blob), 7919):
        chunks.append(obj.decompress(blob[offset:offset+7919]))
    chunks.append(obj.flush())
    assert obj.eof and not obj.unused_data and not obj.unconsumed_tail
    return b"".join(chunks)


def verify():
    # Streaming flush, limited output, trailing bytes and repeated open/close.
    for bits in (-15, 15, 31):
        for n in (1, 32768, 65537):
            buf = random.Random(n).randbytes(n)
            c = zlib.compressobj(3, zlib.DEFLATED, bits)
            first = c.compress(buf[:n//2]) + c.flush(zlib.Z_SYNC_FLUSH)
            blob = first + c.compress(buf[n//2:]) + c.flush()
            assert unpack(blob, bits) == buf
            dec = zlib.decompressobj(bits)
            part = dec.decompress(blob, 3071)
            while dec.unconsumed_tail and not dec.eof:
                part += dec.decompress(dec.unconsumed_tail, 3071)
            part += dec.flush()
            assert part == buf and dec.eof and not dec.unused_data, (bits,n,len(part))
            # Observe unused_data at EOF, before a flush can feed a retained
            # unconsumed_tail to the Python object a second time.
            trailer = zlib.decompressobj(bits)
            assert trailer.decompress(blob+b"tail") == buf
            assert trailer.eof and trailer.unused_data == b"tail", (bits,n,trailer.unused_data)
            assert trailer.flush() == b""
    # The last trailer byte is wrong. Reject instead of replaying on guest.
    broken = pack(b"check trailer"*4096, 15)
    try:
        unpack(broken[:-1] + bytes([broken[-1]^1]), 15)
    except zlib.error:
        pass
    else:
        raise RuntimeError("bad trailer accepted")
    # Early init fallback for unsupported options must work even when enabled.
    alt = zlib.compressobj(6, zlib.DEFLATED, 15, 7, zlib.Z_HUFFMAN_ONLY)
    assert unpack(alt.compress(b"abc") + alt.flush(), 15) == b"abc"


verify()
gc.collect()
print("STREAM_CHECKS=" + json.dumps(snap()))
seed = random.Random(193)
# 1 MiB made of 128 distinct 4 KiB chunks, each repeated once.
payload = b"".join(seed.randbytes(4096)*2 for _ in range(128))
packed = pack(payload, 15)
gz = pack(payload, 31)
assert unpack(packed, 15) == gzip.decompress(gz) == payload
assert gzip.decompress(open("/opt/kwprobe/reference.gz", "rb").read()) == bytes(range(256))*1024


def make_zip():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(zipfile.ZipInfo("fixture.bin"), payload, compress_type=zipfile.ZIP_DEFLATED)
    return stream.getvalue()


archive = make_zip()


def read_zip():
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        assert z.getinfo("fixture.bin").compress_type == zipfile.ZIP_DEFLATED
        return z.read("fixture.bin")


def measure(name, fn, expected, repeat=1):
    assert fn() == expected
    before = snap()
    times = []
    for _ in range(3):
        start = time.monotonic_ns()
        for _ in range(repeat):
            result = fn()
        times.append(time.monotonic_ns()-start)
        assert result == expected
    print("STREAM_OBS=" + json.dumps([name, repeat, check(expected), times, delta(before)],
                                      separators=(",", ":")))


measure("deflate", lambda: pack(payload, 15), packed)
measure("inflate", lambda: unpack(packed, 15), payload)
measure("gzip-read", lambda: gzip.decompress(gz), payload)
measure("zip-write", make_zip, archive)
measure("zip-read", read_zip, payload)
small = payload[:128]
measure("tiny-deflate", lambda: pack(small, 15), pack(small, 15), 16)
gc.collect()
print("STREAM_END=" + json.dumps(snap()))
