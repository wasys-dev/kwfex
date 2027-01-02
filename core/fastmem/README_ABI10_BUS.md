# ABI 10 Multi-Module Inline-DTLB Bus Integration Guide

Drop-in integration contract for `#124` (Wine 11.0 live), `#129` (third-party PE live), and `#130` (GE-Proton11-20 live) `kwfex_mem1_runner.mjs` hosts.

> **Honest verification label**: All standalone CI checks in this repository run under `v8_mock_tlb_only, liveLinuxIntegration: false`. Live ABI 10 Linux validation is performed by the downstream live workflows.

## Imports

```js
import {
  KWFEX_ABI10_PF_RESTART,
  createAbi10BusAdapter,
  translateAbi10Status,
} from "./core/guestva-llvm/kwfex_mem1_abi10_bus_adapter.mjs";
```

Zero external dependencies, pure ESM, MIT-licensed.

## Required ABI 10 `unkernel` Exports

Pass the live `kernel` instance and shared guest `memory` (`WebAssembly.Memory`, `i64`):

| Export | Fallback alias | Purpose |
|---|---|---|
| `kwfex_c2_dtlb_r_base_v1(cpu)` | `kwfex_inline_tlb_read_base_v1(cpu)` | Active ASID read DTLB table offset in `mem0` |
| `kwfex_c2_dtlb_w_base_v1(cpu)` | `kwfex_inline_tlb_write_base_v1(cpu)` | Active ASID write DTLB table offset in `mem0` |
| `kwfex_gva_load_u8_v1(cpu, va)` | — | Cold read fault / refill probe |
| `kwfex_gva_check_write_v1(cpu, va, len)` | — | Cold write permission probe (`0`, `2`, `5`, `1`) |
| `kwfex_gva_last_status_v1()` | — | Status of last `kwfex_gva_*` operation |
| `kwfex_gva_required_page_fault_v1()` | — | `1` when caller must return `3n` to restart |

## Minimal Drop-In (`createAbi10CoarseAdapter`, <10 Lines)

```js
import { KWFEX_ABI10_PF_RESTART, createAbi10CoarseAdapter } from "./core/guestva-llvm/kwfex_mem1_abi10_bus_adapter.mjs";

const coarse = createAbi10CoarseAdapter({
  memory: guestMemory, kernel, cpu, asidId: currentAsid,
  modules: { kbt1: kbt1Mod, kpf1: kpf1Mod, ktx2: ktx2Mod, kdf2: kdf2Mod },
});
const res = coarse.dispatch(() => runBatch(coarse.instances));
if (!res.ok && res.pfRestart === KWFEX_ABI10_PF_RESTART) return KWFEX_ABI10_PF_RESTART;
```

Presets (`KWFEX_MODULE_ABI_PRESETS`) automatically apply `{ genArg2: "memBytes", asidInfoBytes: 24 }` to `ktx1`/`kad1`/`kbt1` and default `mode` / auto-detected telemetry (`split_getters`, `packed_u64`, `out_ptr_struct`) to `kwxc`/`kpf1`/`ktx2`/`kdf2`.

## Full Manual `kwfex_mem1_runner.mjs` Wiring

```js
const adapter = createAbi10BusAdapter({
  memory: guestMemory,
  kernel,
  cpu,
  asidId: currentAsid, // monotonically distinct per mm / fork child
  refillBatchPages: 32,
});

// Register all resident Wasm modules (KBT1 / KPF1 / KTX2 / KDF2 / IL1 / IL2 / legacy v1)
const iKbt1 = new WebAssembly.Instance(kbt1Mod, adapter.makeImportsFor("kbt1", () => pmKbt1));
const iKtx2 = new WebAssembly.Instance(ktx2Mod, adapter.makeImportsFor("ktx2", () => pmKtx2));
pmKbt1 = iKbt1.exports.memory;
pmKtx2 = iKtx2.exports.memory;
adapter.registerModule("kbt1", iKbt1); // tier: "v2" | "v1" | "none"
adapter.registerModule("ktx2", iKtx2);

// Dispatch inside guaranteed try/finally unbindAll()
const res = adapter.withAbi10Dispatch(() => runDispatch());
if (!res.ok && res.pfRestart === KWFEX_ABI10_PF_RESTART) {
  return KWFEX_ABI10_PF_RESTART; // 3n — unkernel restarts after resolving fault
}

// Lifecycle hooks (call AFTER unkernel updates its C2 DTLB tables):
// - On fork() / mm switch:
adapter.switchAsid(childAsid);
// - On munmap() / mprotect(PROT_EXEC) / COW write split:
adapter.invalidateRange(va, len); // read-only on kernel C2 DTLB; evicts [va, va+len) on v2, cache_reset on v1
```

## Fault Status Translation

| ABI 10 `kwfex_gva_*` status | Adapter return code | Meaning |
|---:|---:|---|
| `0` | `0` | OK |
| `2` | `-6` | `CODE_FLAG` (immediate reject, `0` JS write fallback, `0` mutated bytes) |
| `5` | `-5` | `COW_RO` (caller restarts via `pfRestart = 3n` when `required_page_fault_v1() === 1`) |
| other non-zero | `-1` | `UNMAPPED` / generic guest fault |

## Telemetry & Honest v1 Compatibility

- `adapter.getStats()` reports exact `readSlices`, `writeSlices`, `preflightReads`, `preflightWrites`, `dtlbPreRefillHits`, `dtlbPostRefillHits`, `refillCalls`, `refillPages`, `codeFlagRejects`, `cowRoRejects`, `unmappedRejects`, and `pfRestarts`.
- `adapter.getModuleReport()` returns `null` for unsupported counters (never coerced to `0`); `adapter.getFormattedModuleReport()` formats every `null` field as `"n/a"`.
- `kwfex_mem1_bind_dtlb_v2` / `kwfex_mem1_bind_gen_v2` pass full 64-bit `BigInt` `asid_id` (`u64`); `getModuleReport()` transparently supports all 4 module telemetry ABIs:

| `asidInfoAbi` | Exports | Modules | Fields reported (`null` / `"n/a"` when absent) |
|---|---|---|---|
| `out_ptr_struct` | `kwfex_mem1_dtlb_get_asid_info(out_ptr) -> void` (32 B) | `#126` (`KWXC`) | `asidSwitches`, `genInvalidations`, `dirtyEpoch` |
| `out_ptr_24b` | `kwfex_mem1_dtlb_get_asid_info(out_ptr) -> void` (24 B, `{ asidInfoBytes: 24 }`) | `#122` (`KTX1`/`KAD1`/`KBT1`) | `asidSwitches`, `genInvalidations`, `dirtyEpoch: null` |
| `packed_u64` | `kwfex_mem1_dtlb_get_asid_info() -> u64` (`(epoch << 32) \| switches`) | `#127` (`KTX2`) | `asidSwitches`, `dirtyEpoch`, `genInvalidations: null` |
| `split_getters` | `kwfex_mem1_dtlb_get_asid_switches()` + `kwfex_mem1_dtlb_get_gen_invalidations()` | `#123` (`KPF1`), `#128` (`KDF2`) | `asidSwitches`, `genInvalidations`, `dirtyEpoch: null` |

- For modules whose `kwfex_mem1_bind_gen_v2` takes `(gen_off, guest_mem_bytes, asid_id)` (e.g. `#122` `KTX1`/`KAD1`/`KBT1`), register with `{ genArg2: "memBytes", asidInfoBytes: 24 }` so arg 2 receives `BigInt(memory.buffer.byteLength)` instead of `mode`.

## Hard Invariants

- Exact `5` Wasm imports (`kwfex_guest_mem.memory` + 4 `kwfex_guestva_raw.*`), `env=0`, `wasi=0`, `call_indirect=0`.
- `codeFlagViolations === 0` (no write bypass when `vpn | (1n << 63n)` is set).
- `adapter.invalidateRange()` never mutates kernel-owned C2 DTLB table slots (`skipTlbUpdate: true`).
- `adapter.withAbi10Dispatch()` and `adapter.withAllBound()` always call `unbindAll()` in `try/finally`, even on exceptions.
