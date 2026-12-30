# kwfex `thunk/service` — Bounded Synchronous Checksum Service

Owner: `Z2` (`codex/z2-thunk-service`, Draft PR #45, off public `main`).

## Scope and Invariants
- Synchronous, CPU-independent checksum service for `crc32` and `adler32` over **ordinary caller-owned buffers** or **4 KiB page-local spans**.
- **Freestanding C11 compatible**: zero libc, OS, heap, CPU, `wafex`, `FEX`, or custom Wasm host-import dependencies in stock builds. (`KWFEX_THUNK_HAVE_ZLIB=1` depends solely on `zlib`'s `crc32()`, `adler32()`, and `zlibVersion()`.)
- **Canonical 1 MiB hard cap**: `KWFEX_THUNK_SVC_MAX_LEN = 1,048,576` matches `C1`'s `THUNK-ABI-CONTRACT-V1.md`. Any larger caller `cfg->max_len` is clamped down to 1 MiB.
- **Collision-free namespacing**: all service enums/macros use `KWFEX_THUNK_SVC_*` (`KWFEX_THUNK_SVC_V1_*` for standalone wire constants), so linking alongside `H3`'s `thunk/guest/` (`KWFEX_THUNK_OP_*`) and `C1`'s `thunk/abi/kwfex_thunk_abi_v1.h` has zero collisions.
- **Disabled baseline guard first**: `kwfex_thunk_checksum_config_init()` sets `enabled = 0`. Disabled calls return `DISABLED`, `used_thunk = 0`, wire `result_checksum = 0`, with zero guest reads.
- **Never claim Thunk via fallback**: `used_thunk` is `1` strictly when `status == OK` and pinned `zlib` computed the value.

## Page-Local Incremental Interface (for `C2` `thunk/guest-memory/`)
- `kwfex_thunk_svc_step(cfg, op, acc, span, span_len, &next_acc, &used_thunk)` — state-free bounded incremental step for independent 4 KiB page-local spans (zero 1 MiB stack or shared scratch buffer). Clears `*next_acc = 0` and `*used_thunk = 0` on every non-`OK` return.
- `kwfex_thunk_svc_empty(op, guest_buf_addr, init_checksum, &result)` — pure zero-length helper matching `THUNK-ABI-CONTRACT-V1.md`.
- `kwfex_thunk_checksum_handle_v1_paged(...)` — v1 32 B / 20 B LE wire handler streaming through 4 KiB page boundaries via `chunk_buf[<= 4096]`, discarding running state and emitting `GUEST_FAULT (7)` with `result_checksum = 0` on the very first fault.
- `kwfex_thunk_checksum_handle_v1(...)` — full-span single-read variant over caller-supplied `scratch`.

## Verification (GitHub Actions CI only)
```sh
make -C thunk/service WITH_ZLIB=0 test
make -C thunk/service WITH_ZLIB=1 test
make -C thunk/service WITH_ZLIB=0 freestanding
# Wasm32 / Wasm64 freestanding object check (with clang):
# make -C thunk/service WITH_ZLIB=0 FREESTANDING_CFLAGS="-std=c11 -O2 --target=wasm32-unknown-unknown -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror -Wpedantic" freestanding
# make -C thunk/service WITH_ZLIB=0 FREESTANDING_CFLAGS="-std=c11 -O2 --target=wasm64-unknown-unknown -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror -Wpedantic" freestanding
```
Do **not** claim performance gains until verified on real Linux/Chrome A/B runs with `used_thunk == 1`.
