# `thunk/guest/` — Opt-in x86-64 `libz` Checksum Guest Wrapper (v1 Wire Adapter)

SPDX-License-Identifier: MIT

Opt-in guest-side wrapper for the bounded `libz` checksum pair (`crc32`,
`crc32_z`, `adler32`, `adler32_z`) preserving the ordinary `zlib` ABI and
implementing the canonical **C1 v1 fixed-width byte-packet adapter**
(`THUNK-ABI-CONTRACT-V1.md`).

## Guarantees
- **Default DISABLED**: When `enabled == 0` (or `KWFEX_THUNK_ZLIB != "1"` in the
  optional preload shim), every call goes straight back to original guest `libz`.
- **Thread-safe init & accounting**:
  - `kwfex_zlib_preload.c` initializes lazily via `pthread_once()` so config is
    fully published before any concurrent caller proceeds.
  - `kwfex_zlib_thunk.c` snapshots configuration under `pthread_mutex_t` (never
    held across transport or fallback calls) and maintains all counters in C11
    `_Atomic` scalars.
- **`errno` preservation**: Caller `errno` is saved and restored across
  `pthread_once()`, `dlsym(RTLD_NEXT, ...)`, `getenv()`, transport dispatch, and
  fallback execution.
- **Explicit unavailable / fault / error fallback (never returns seed on error)**:
  - Missing transport, unavailable/error return, truncated / oversized / corrupt
    response, nonzero `result_checksum` on error, or any non-`OK` wire status
    (`1..13`) recomputes the full call via original guest `libz` and increments
    the exact fallback counter.
  - If `RTLD_NEXT` failed to resolve an original `libz` symbol, a self-contained
    MIT IEEE 802.3 CRC32 / Adler32 fallback runs and increments
    `fallback_builtin_sw` so nonempty inputs never return the seed as success.
  - Fallback execution is **never** counted as thunk success.
- **Test vs production transport separation**:
  - `kwfex_thunk_transport_t` contains only the opt-in synchronous Linux x86-64
    32 B / 20 B `submit_packet` hook.
  - When `KWFEX_THUNK_ZLIB=1`, `kwfex_zlib_preload.c` optionally binds the weak
    dynamic symbol `kwfex_submit_v1` (exact `kwfex_thunk_submit_packet_fn`
    signature, `ctx=NULL`) via ELF weak reference + `dlsym(RTLD_DEFAULT, ...)`
    fallback so Desktop's `upstream/transport/` can supply the transport without
    duplicating transport logic in `thunk/guest/`. When disabled (`!= "1"`),
    `kwfex_submit_v1` is never bound or invoked. When absent, calls fall back to
    original guest `libz` (`thunk_ok == 0`).
  - Mock/unit-test transport registration (`kwfex_thunk_guest_set_test_transport`)
    is strictly guarded by `#ifdef KWFEX_THUNK_GUEST_ENABLE_TEST_HOOKS` and
    excluded from production preload `.so` builds.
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
    `init_checksum` (32-bit masked) for `CRC32` and reduces both 16-bit halves
    mod `65521` for `ADLER32` (matching empirical `zlib 1.3`).
  - In the raw `kwfex_thunk_guest_v1_encode_request()` codec, `guest_buf_addr=0`
    with `length > 0` is encoded verbatim (ordinary guest address, never
    special-cased as a host NULL pointer).
- **Namespaced local op enum**: Uses `KWFEX_THUNK_GUEST_OP_*` to avoid colliding
  with `thunk/abi/` or `thunk/service/` headers.
- **No global opcode takeover** and **zero FEX / `wafex` dependency**.

## CI Check Plan (GitHub Actions only)
```bash
cc -std=c11 -Wall -Wextra -Werror -O2 -pthread \
  -DKWFEX_THUNK_GUEST_ENABLE_TEST_HOOKS \
  thunk/guest/kwfex_zlib_thunk.c thunk/guest/test_thunk_guest.c \
  -o "$RUNNER_TEMP/test_thunk_guest"
"$RUNNER_TEMP/test_thunk_guest"

cc -std=c11 -Wall -Wextra -Werror -O2 -pthread -fPIC -shared \
  -DKWFEX_THUNK_EXPORT_ZLIB_SYMBOLS \
  thunk/guest/kwfex_zlib_thunk.c thunk/guest/kwfex_zlib_preload.c -ldl \
  -o "$RUNNER_TEMP/libkwfex_zlib_thunk.so"

cc -std=c11 -Wall -Wextra -Werror -O2 -pthread \
  thunk/guest/test_preload_mt.c -ldl \
  -o "$RUNNER_TEMP/test_preload_mt"
LD_PRELOAD="$RUNNER_TEMP/libkwfex_zlib_thunk.so" "$RUNNER_TEMP/test_preload_mt"
```
