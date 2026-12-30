# `thunk/guest/` — Opt-in x86-64 `libz` Checksum Guest Wrapper

SPDX-License-Identifier: MIT

Opt-in guest-side wrapper for the bounded `libz` checksum pair (`crc32`,
`crc32_z`, `adler32`, `adler32_z`) preserving the ordinary `zlib` ABI.

## Guarantees
- **Default DISABLED**: When `enabled == 0` (or `KWFEX_THUNK_ZLIB != "1"` in the
  optional preload shim), every call goes straight back to original guest `libz`.
- **Explicit unavailable / error fallback**: If no transport adapter is installed,
  or the adapter returns unavailable (`> 0`) or error (`< 0`), the call falls
  back cleanly to original guest `libz` and increments the exact fallback counter.
  Fallback execution is **never** counted as thunk success.
- **No global opcode takeover** and **zero FEX / `wafex` dependency**.
- **No host pointers or callback IDs**: `kwfex_thunk_call_desc_t` carries only
  `(version, op, seed, guest_buf_addr, len)`.

## Pending Coordination
- **`C1` (`thunk/abi/`)**: Once `C1` publishes the versioned fixed-width byte
  packet layout, a small transport adapter implementing `kwfex_thunk_submit_fn`
  will serialize `kwfex_thunk_call_desc_t` into that packet.
- **`Z2` (`thunk/service/`)**: Bounded synchronous checksum service consuming
  the same `thunk/abi/` contract.
- **Desktop**: `upstream/`, `upstream.lock`, and upstream CI workflows are NOT
  modified by this directory.

## Files
- `kwfex_zlib_thunk.h` — Public ordinary `zlib` ABI wrapper header & transport interface
- `kwfex_zlib_thunk.c` — Default-disabled wrapper, chunk bounds, and fallback accounting
- `kwfex_zlib_preload.c` — Optional `LD_PRELOAD` shim (compile with `-DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS`)
- `test_thunk_guest.c` — Standalone unit tests (GitHub Actions CI only; do not run locally)

## CI Check Plan (GitHub Actions only)
```bash
cc -std=c11 -Wall -Wextra -Werror -O2 \
  thunk/guest/kwfex_zlib_thunk.c thunk/guest/test_thunk_guest.c \
  -o "$RUNNER_TEMP/test_thunk_guest"
"$RUNNER_TEMP/test_thunk_guest"

# Compile-check optional x86-64 preload shim (no link against FEX/wafex)
cc -std=c11 -Wall -Wextra -Werror -O2 -fPIC -shared \
  -DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS \
  thunk/guest/kwfex_zlib_thunk.c thunk/guest/kwfex_zlib_preload.c -ldl \
  -o "$RUNNER_TEMP/libkwfex_zlib_thunk.so"
```
