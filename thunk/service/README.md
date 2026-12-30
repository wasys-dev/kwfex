# kwfex `thunk/service` — Bounded Synchronous Checksum Service

Owner: `Z2` (`codex/z2-thunk-service`, Draft PR #45, off public `main`).

## Scope and Invariants
- Synchronous, CPU-independent checksum service for `crc32` and `adler32` over **ordinary caller-owned buffers**.
- **Zero** dependency on `wafex`, `FEX`, guest CPU state, kernel ABI, or custom Wasm host imports.
- **Disabled baseline guard first**: `kwfex_thunk_checksum_config_init()` sets `enabled = 0`. When disabled, buffer API returns `KWFEX_THUNK_SVC_ERR_DISABLED` and v1 packet API returns wire `DISABLED (1)`, both with `used_thunk = 0` and zero guest reads.
- **Never claim Thunk via fallback**: `used_thunk` is set to `1` strictly when the pinned `zlib` implementation computed the result; every error, disabled, unavailable, or fault path leaves `used_thunk = 0` and wire `result_checksum = 0`.
- **Width-independent bounds checking**: overflow-safe range checks (`offset > buf_len || len > buf_len - offset` for buffer API; `length > UINT64_MAX - guest_buf_addr` for v1 packets), hard `1,048,576`-byte v1 per-call cap, and caller `max_len` enforcement.
- **No arbitrary host pointers or callback IDs** in any wire packet.

## Contract Alignment (`C1` `THUNK-ABI-CONTRACT-V1.md`)
- `checksum_service_v1.{h,c}` implements the exact v1 byte-packet contract bit-for-bit using explicit byte-by-byte LE encoding/decoding (no struct casts, no unaligned loads):
  - **Request (32 B LE)**: magic `KWTK`, `abi_version=1`, `op_id` (`1=CRC32`, `2=ADLER32`), `flags=0`, `request_bytes=32`, `guest_buf_addr` (u64), `init_checksum` (u32), `length` (u32 <= `1,048,576`).
  - **Response (20 B LE)**: magic `KWTK`, `abi_version=1`, `status` (u16 `0..13`), `op_id` (echoed if recognized, else `0`), `reserved=0`, `response_bytes=20`, `result_checksum` (u32; MUST be `0` when `status != OK`).
  - **Exact `length == 0` semantics**: no guest read; `guest_buf_addr == 0` -> `CRC32=0`, `ADLER32=1`; `guest_buf_addr != 0` -> preserves `init_checksum`.
  - **Nonzero `length` with `guest_buf_addr == 0`**: treated as an ordinary guest address and passed to the caller's full-span `reader()` callback (never special-cased as host `NULL`).
  - **`GUEST_FAULT (7)`**: nonzero return from `reader()` immediately emits `GUEST_FAULT` with `result_checksum = 0` and `used_thunk = 0` (never checksums partial data).
- All standalone wire macros are prefixed `KWFEX_THUNK_SVC_V1_*` so linking alongside `thunk/abi/kwfex_thunk_abi_v1.h` has zero collisions.

## Files
- `checksum_service.h` / `checksum_service.c` — Ordinary-buffer synchronous `crc32`/`adler32` API (pinned `zlib` when `KWFEX_THUNK_HAVE_ZLIB` is defined, explicit `ERR_UNAVAILABLE` otherwise).
- `checksum_service_v1.h` / `checksum_service_v1.c` — v1 32B/20B LE wire packet service handler aligned to `THUNK-ABI-CONTRACT-V1.md`.
- `test_checksum_service.c` — Disabled guard, null/arg, overflow & `max_len`, `no-zlib` `UNAVAILABLE`, exact 32B/20B wire-byte tests (all status codes, `1 MiB` / `1 MiB + 1`, `UINT64_MAX` wrap, `length==0` NULL vs non-NULL, `addr=0 & len>0`, tainted `GUEST_FAULT` no-partial-result), KAT (`"123456789"` -> `0xCBF43926` / `0x091E01DE`), streaming equivalence, and cross-check vs `zlib`.
- `Makefile` — Actions CI helper (`WITH_ZLIB=0` stock / `WITH_ZLIB=1` pinned `zlib`).

## Verification (GitHub Actions CI only)
```sh
make -C thunk/service WITH_ZLIB=0 test
make -C thunk/service WITH_ZLIB=1 test
```
Do **not** claim performance gains until verified on real Linux/Chrome A/B runs with `used_thunk == 1`.
