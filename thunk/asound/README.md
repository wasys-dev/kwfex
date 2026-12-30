<!-- SPDX-License-Identifier: MIT -->
# `kwfex_asound_pcm_v1`

This directory defines a portable PCM request/response contract and a host-control conformance harness. The shared object produced by CI is the packet codec (`libkwfex_asound_pcm_v1.so`), not an ALSA preload or a second audio device implementation. No host pointer, file descriptor, `size_t`, callback ID, or C struct layout crosses the wire.

## Wire encoding

All integers are unsigned little-endian byte sequences except the signed `result_i64`, which is encoded as its 64-bit two's-complement bit pattern. Packets are byte arrays; the C structs in the header are decoded host-side values and must never be copied onto the wire.

Request header, exactly 32 bytes:

| Offset | Width | Field |
| ---: | ---: | --- |
| 0 | 4 | ASCII `KAP1` |
| 4 | 2 | ABI version, `1` |
| 6 | 2 | Header bytes, `32` |
| 8 | 2 | Operation (`1..18`, zero invalid) |
| 10 | 2 | Operation flags; only defined bits accepted |
| 12 | 4 | Request ID |
| 16 | 8 | Opaque guest handle token; zero only for `OPEN` |
| 24 | 4 | Exact payload byte count |
| 28 | 4 | Reserved, must be zero |

Response header, exactly 40 bytes:

| Offset | Width | Field |
| ---: | ---: | --- |
| 0 | 4 | ASCII `KAP1` |
| 4 | 2 | ABI version, `1` |
| 6 | 2 | Header bytes, `40` |
| 8 | 2 | Operation echoed from request |
| 10 | 2 | Reserved, must be zero |
| 12 | 4 | Contract status, values `0..13` |
| 16 | 4 | Request ID echoed from request |
| 20 | 8 | Opaque handle token (zero if open failed) |
| 28 | 8 | Signed ALSA result / frame count as a 64-bit bit pattern |
| 36 | 4 | Exact response payload byte count |

Statuses are `OK=0`, `DISABLED=1`, `UNAVAILABLE=2`, `INVALID_PACKET=3`, `INVALID_VERSION=4`, `INVALID_OP=5`, `INVALID_FLAGS=6`, `BOUNDS_EXCEEDED=7`, `GUEST_FAULT=8`, `INVALID_HANDLE=9`, `STALE_HANDLE=10`, `NO_MEMORY=11`, `UNSUPPORTED=12`, and `BACKEND_FAILURE=13`. A valid ALSA call whose return value is negative keeps that exact negative errno in `result_i64` and normally has transport status `OK`; e.g. `writei` can return `-EAGAIN`, `-EPIPE`, or `-ESTRPIPE` without collapsing it into a generic status.

Operations are `OPEN=1`, `CLOSE=2`, `SET_PARAMS=3`, `HW_PARAMS=4`, `SW_PARAMS=5`, `WRITEI=6`, `WRITEN=7`, `PREPARE=8`, `RECOVER=9`, `DRAIN=10`, `DROP=11`, `AVAIL_UPDATE=12`, `DELAY=13`, `STATE=14`, `POLL_COUNT=15`, `POLL_DESCRIPTORS=16`, `POLL_REVENTS=17`, and `START=18`.

`WRITEI` has a 24-byte fixed payload prefix: guest virtual buffer address at `+0` (`u64`), requested frames at `+8` (`u32`), channels at `+12` (`u16`), format at `+14` (`u16`), staged sample byte count at `+16` (`u32`), and zero reserved at `+20` (`u32`); exactly that many staged PCM bytes follow. Supported initial formats are `S16_LE=1` and `FLOAT_LE=2`. The validator checks `frames * channels * sample_bytes` in 64-bit arithmetic, the 1 MiB per-call cap, exact packet length, non-null guest address for nonempty writes, and `guest_buf_addr + byte_count` overflow before any service-side write. A memory owner must resolve the full guest span in the current Linux mm, validate permissions/COW, split or stage at page boundaries, and commit only bytes accepted by the backend. It must not dereference the guest address as a host pointer.

Payloads for the control calls are fixed-width too. `OPEN` is 24 bytes plus the exact device-name bytes: stream `u32` at `+0`, access mode `u32` at `+4` (`1=RW_INTERLEAVED`, `2=RW_NONINTERLEAVED`, `3=MMAP`), requested format `u32` at `+8`, channels `u32` at `+12`, rate `u32` at `+16`, device-name byte count `u16` at `+20`, and reserved zero `u16` at `+22`. A service-backed open requires a nonzero requested format/access hint; no later format negotiation can silently replace the selected backend. `SET_PARAMS`, `HW_PARAMS`, and `SW_PARAMS` use a 24-byte tuple: access mode, format, channels, rate, period frames, and buffer frames, each `u32` in that order. `RECOVER` is an `i32` ALSA error followed by a `u32` silent flag. No opaque ALSA parameter object is serialized by copying its native struct.

`WRITEN` begins with frames `u32`, channels `u16`, format `u16`, plane count `u16`, zero reserved `u16`, and total staged bytes `u32` (16 bytes). It then contains `plane_count` descriptors, each guest address `u64`, plane byte count `u32`, reserved zero `u32`, followed by the plane bytes in descriptor order. The plane count must equal channels, and each plane length must equal `frames * bytes_per_sample`; the total staged amount is capped at 1 MiB. The complete descriptor table and every guest span are validated before any backend write begins.

`WRITEN` uses per-channel guest address/length descriptors and staged bytes; all planes must validate before any plane is committed. The same 1 MiB total staging cap applies. Each poll record is 16 bytes: opaque guest-side token (`u64`), requested events (`u16`), returned events (`u16`), and zero reserved (`u32`). The token is not a host fd. A transport integration must provide ALSA-equivalent readiness/revents using the existing sound event route; this packet contract does not export host descriptors into guest space.

Opaque handle tokens combine a 32-bit generation in the high half and `slot + 1` in the low half. Both halves are nonzero; generation never wraps. The service validates slot and generation on every request, rejects double-close/stale tokens, and invalidates the token on close. No token is a pointer or reusable callback ID.

## Lifetime, fallback, and error behavior

Backend selection is pinned during `snd_pcm_open`. Service selection requires the open request to carry a validated configuration hint, including access mode and requested format. Disabled (`KWFEX_ASOUND_THUNK_ENABLE` unset or `0`), unavailable service, missing configuration hint, capture, mmap access, async callback requests, or an unsupported mode/configuration selects native `libasound.so.2` for the complete handle lifetime. An unsupported format discovered after a service-backed open returns `-ENOTSUP`; it never silently transfers a live stateful PCM handle to native ALSA. To use native after that result, the caller closes and opens a new native-pinned handle.

For service-backed playback, partial `writei`/`writen` returns the actual accepted frame count. Nonblocking backpressure returns `-EAGAIN` with no unaccepted bytes committed. Xrun returns `-EPIPE` and state `XRUN`; suspend returns `-ESTRPIPE`. `recover(-EPIPE)` prepares the same handle and preserves its token; the caller resumes normal start/write flow. `prepare`, `drain`, and `drop` have their ALSA meanings. `avail_update`, `delay`, and `state` preserve their ALSA result/state values. Poll readiness includes write-ready and xrun/error wakeups, with revents decoded through the poll record and mapped by the guest adapter.

Native selection must resolve `libasound.so.2` through `RTLD_NEXT` or `dlopen("libasound.so.2", RTLD_LAZY | RTLD_NOLOAD)` without adding `libasound.so.2` as a new dependency of a future preload. The native fallback handle is stored in its own lifetime record and never re-routed after open.

## Existing audio route and references

FEX commit `77f89219b6ee5ad2b8416ed096a0b2165eea3f5a` registers `libasound.so.2` in `ThunkLibs/GuestLibs/CMakeLists.txt`; its libasound interface treats `snd_pcm_t` as opaque and lists open/close, parameter, write, recovery, state, delay, and poll entrypoints. This work reuses that opaque ownership and symbol-surface shape only. No FEX implementation code is copied.

The pinned unkernel commit `3aa13b15fb25da369d3ce861cd1b6f6ae491624d` already registers ALSA playback `hw:0,0` through `kwsnd`. The kernel calls `wasm_driver_sound_init/event/write`; the JS `SoundHost` copies PCM synchronously into the current `SoundSink` or `SoundRing`, and browser `createAudioOut()` feeds Web Audio. That is the existing route. Future integration should bridge validated/staged playback into it and preserve its event/queue behavior; it must not add another ALSA device stack. Capture, mmap, async callbacks, and descriptor translation remain native until an explicit existing-route integration proves them.

The conformance executable uses a deterministic host-control state model for partial writes, injected xrun, recovery, handle validation, and poll record round-trip. Its `.pcm` files are byte-compared and SHA-256 checked by CI. The separate ALSA `null` PCM benchmark measures host API control-call and reported-delay behavior only; it is not physical playback, browser audio, or a guest speedup result.
