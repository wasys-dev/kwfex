# kwfex `thunk/service` — Bounded Synchronous Checksum Service

Owner: `Z2` (`codex/z2-thunk-service`, off public `main`).

## Scope and Invariants
- Synchronous, CPU-independent checksum service for `crc32` and `adler32` over **ordinary caller-owned buffers**.
- **Zero** dependency on `wafex`, `FEX`, guest CPU state, kernel ABI, or custom Wasm host imports.
- **Disabled baseline guard first**: `kwfex_thunk_checksum_config_init()` sets `enabled = 0`. When disabled, `kwfex_thunk_checksum_exec()` returns `KWFEX_THUNK_SVC_ERR_DISABLED` with `used_thunk = 0`.
- **Never claim Thunk via fallback**: `out->used_thunk` is set to `1` strictly when the pinned `zlib` implementation computed the result; every error, disabled, or unavailable path leaves `out->used_thunk = 0`.
- **Width-independent bounds checking**: `offset` and `len` are `uint64_t` with overflow-safe range checks (`offset > buf_len || len > buf_len - offset`) and an explicit per-call `max_len` cap.
- **No arbitrary host pointers or callback IDs**: request struct carries only `(op, seed, offset, len)`.

## Coordination
- **Contract seam (`C1`, `thunk/abi/`)**: Provisional op codes in `checksum_service.h` will be wired to `C1`'s fixed-width versioned byte packet codec once `thunk/abi/` lands.
- **Guest memory (`C2`, `thunk/guest-memory/`)**: Supplies validated ordinary buffers with exact page-crossing fault handling; this service never accesses guest memory directly.
- **Guest wrapper (`H3`, `thunk/guest/`)**: Calls into the transport/service only when explicitly enabled, preserving fallback to guest `libz` on any non-`OK` status.
- **CI / `upstream.lock` (Desktop)**: Desktop owns `.github` upstream CI workflows and pinning the exact `zlib` version/hash. Pass `-DKWFEX_THUNK_EXPECTED_ZLIB_VERSION="\"<pin>\""` and `-DKWFEX_THUNK_HAVE_ZLIB=1 -lz` in Actions CI.

## Files
- `checksum_service.h` — Public C99/C11 interface, status codes, bounds check, config/request/result structs.
- `checksum_service.c` — Implementation using pinned `zlib` when `KWFEX_THUNK_HAVE_ZLIB` is defined, explicit `ERR_UNAVAILABLE` otherwise.
- `test_checksum_service.c` — Known-answer vectors, empty/NULL `zlib` quirk tests, overflow/bounds tests, disabled-guard test, multi-chunk equivalence, cross-check against `zlib`.
- `Makefile` — Actions CI helper (`WITH_ZLIB=0` stock / `WITH_ZLIB=1` pinned `zlib`).

## Verification (GitHub Actions CI only)
```sh
make -C thunk/service WITH_ZLIB=0 test
make -C thunk/service WITH_ZLIB=1 test
```
Do **not** claim performance gains until verified on real Linux/Chrome A/B runs with `used_thunk == 1`.
