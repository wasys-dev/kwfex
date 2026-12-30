# `thunk/guest/` — Opt-in x86-64 `libz` Checksum Guest Wrapper (v1 Wire Adapter)

SPDX-License-Identifier: MIT

Opt-in guest-side wrapper for the bounded `libz` checksum pair (`crc32`,
`crc32_z`, `adler32`, `adler32_z`) preserving the ordinary `zlib` ABI and
implementing the canonical **C1 v1 fixed-width byte-packet adapter**
(`THUNK-ABI-CONTRACT-V1.md`).

## Guarantees
- **Default DISABLED**: When `enabled == 0` (or `KWFEX_THUNK_ZLIB != "1"` in the
  optional preload shim), every call goes straight back to original guest `libz`.
- **Explicit unavailable / fault / error fallback**: If no transport adapter is
  installed, the transport returns unavailable/error, the response is truncated /
  oversized / corrupted / has nonzero `result_checksum` on error, or any non-`OK`
  wire status (`1..13`) is returned, the wrapper recomputes the full call via
  original guest `libz` and increments the exact fallback counter. Fallback
  execution is **never** counted as thunk success.
- **v1 wire packet contract (`KWTK`, `abi_version = 1`)**:
  - Request: exact **32 B LE** (`magic`, `abi_version`, `op_id`, `flags=0`,
    `request_bytes=32`, `guest_buf_addr: u64`, `init_checksum: u32`,
    `length: u32 <= 1,048,576`).
  - Response: exact **20 B LE** (`magic`, `abi_version`, `status: u16`,
    `op_id`, `reserved=0`, `response_bytes=20`, `result_checksum: u32`; MUST be
    `0` when `status != OK`).
  - Pure byte-by-byte LE codec (zero struct casts, zero unaligned loads, zero
    host pointers or callback IDs).
- **Hard 1 MiB chunk cap**: Inputs `> 1,048,576 B` are chunked into bounded
  `<= 1,048,576 B` v1 packets; any mid-stream failure falls back for the entire
  original call with zero partial thunk claim.
- **`length == 0` & `addr == 0` semantics**:
  - In the ordinary `zlib` C wrapper, `buf == Z_NULL` always returns `crc32=0`,
    `adler32=1` (standard `zlib` contract); non-NULL `len == 0` preserves
    `init_checksum` (32-bit masked).
  - In the raw `kwfex_thunk_guest_v1_encode_request()` codec, `guest_buf_addr=0`
    with `length > 0` is encoded verbatim (ordinary guest address, never
    special-cased as a host NULL pointer).
- **No global opcode takeover** and **zero FEX / `wafex` dependency**.

## Pending Coordination
- **Transport selection**: remains reserved behind `kwfex_thunk_submit_packet_fn`.
- **`C1` (`thunk/abi/`)**: This directory stays strictly isolated (no edits to
  `thunk/abi/`); wire bytes match `THUNK-ABI-CONTRACT-V1.md` bit-for-bit.
- **`Z2` (`thunk/service/`)**: Consumes the exact same 32 B / 20 B v1 packets.
- **Desktop**: `upstream/`, `upstream.lock`, and upstream CI workflows are NOT
  modified.

## CI Check Plan (GitHub Actions only)
```bash
cc -std=c11 -Wall -Wextra -Werror -O2 \
  thunk/guest/kwfex_zlib_thunk.c thunk/guest/test_thunk_guest.c \
  -o "$RUNNER_TEMP/test_thunk_guest"
"$RUNNER_TEMP/test_thunk_guest"

cc -std=c11 -Wall -Wextra -Werror -O2 -fPIC -shared \
  -DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS \
  thunk/guest/kwfex_zlib_thunk.c thunk/guest/kwfex_zlib_preload.c -ldl \
  -o "$RUNNER_TEMP/libkwfex_zlib_thunk.so"
```
