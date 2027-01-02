# In-Wasm Direct C2 ABI 10 DTLB Binding Contract (`#124` & `#122` Stage B)

> **Status**: Design & drop-in integration spec paired with `kwfex_mem1_inline_dtlb.h` (Draft PR `#126`, `agy/wasm-inline-dtlb-mem1@0c95857d`).
> **Safety disclaimer**: Standalone V8 harness evidence is strictly `v8_mock_tlb_only` (`liveLinuxIntegration: false`). Never flip production defaults without live ABI 10 Linux verification.

## 1. Exact ABI 10 Exported Wasm Interface (`mem1` Modules)

Zero new Wasm imports are required. Any `mem1` Wasm64 module (guest RAM + live 16,384-entry `kwemu` DTLB at `memidx=0`, private state/stack at `memidx=1`) exports:

```c
// REQUIRED: Call once before dispatch when binding is permitted; ALWAYS unbind in `finally`.
void kwfex_mem1_bind_dtlb(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes);

// OPTIONAL telemetry (5 x uint64_t at mem1[out_ptr]):
//   [0] hits             (direct mem0 DTLB page-0 hits)
//   [1] coalesced_pages  (extra contiguous PFNs merged in-Wasm)
//   [2] misses           (tag != vpn / bounds / overflow -> host fallback)
//   [3] code_flag_aborts (write hit vpn | CODE_FLAG -> immediate -6)
//   [4] unbound_calls    (lookups while tlb_base == 0 -> host fallback)
void kwfex_mem1_dtlb_reset_stats(void);
void kwfex_mem1_dtlb_get_stats(uint32_t out_ptr);
```

### Mandatory Binding Rules
1. **Runtime bases only**: Obtain `tlbRBase`, `tlbWBase`, and `bufLen` strictly from C2's live `x64.St.m -> Cpu` binding (never hardcoded offsets).
2. **8-byte alignment & bounds**: `kwfex_mem1_dtlb_bind` rejects any non-zero base that is unaligned (`& 7 != 0`) or does not fit `KWFEX_TLB_TABLE_BYTES` (`262,144 B`) inside `guest_mem_bytes` by setting that table base to `0` (safe host fallback).
3. **Epoch reset on bind/unbind**: `kwfex_mem1_bind_dtlb` always bumps the internal 4 KiB VPN cache epoch so zero stale entries survive across dispatches or rebinds.
4. **Fail-closed `CODE_FLAG` invariant**: On writes where `tag == (vpn | (1ULL << 63))`, `kwfex_mem1_dtlb_lookup_span` returns `-6` (`KWFEX_FM_ST_CODE_FLAG`) immediately with **zero writes and zero JS bypass**. Multi-page coalescing stops strictly before any page whose tag is not strictly equal to `next_vpn` (excluding `INVALID_TAG`, wrong VPN, and `CODE_FLAG`).
5. **Cold / RO / COW / Unmapped / OOB fallback**: Any `tag != vpn` (other than write `CODE_FLAG`) or `host_page + 4096 > guest_mem_bytes` returns `0`, causing the caller to fall back cleanly to the host `page_slice_{read,write}_span` import.

## 2. Host Binding Pattern for `#124` (`coarse_abi10_host.mjs` & `abi10_llvm_mem1_preload.mjs`)

Feature-detected so it stays 100% backward-compatible with older artifacts that do not export `kwfex_mem1_bind_dtlb`:

```js
const canBindDtlb =
  typeof inst.exports.kwfex_mem1_bind_dtlb === "function" &&
  layoutOk &&
  fastCtx &&
  (kernel.kwfex_inline_binding_allowed_v1(cpu) >>> 0) === 1;

if (canBindDtlb) {
  inst.exports.kwfex_mem1_bind_dtlb(
    BigInt(fastCtx.tlbRBase),
    BigInt(fastCtx.tlbWBase),
    BigInt(fastCtx.bufLen),
  );
}
try {
  // Run kwfex_mem1_dispatch_v1 / kbt1_exec_batch_mem1 / ktx1_render_runs_batch_v1 / kad1_decode_batch_v1
  dispatchResult = runDispatch();
} finally {
  if (canBindDtlb) {
    inst.exports.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
  }
}
```

### Recommended Telemetry Fields for `#124`
- `inlineDtlbBoundCalls`: count of dispatches where `canBindDtlb === true`.
- `inlineDtlbFallbackCalls`: count of dispatches where `canBindDtlb === false`.
- `hostPageSliceReadCalls` / `hostPageSliceWriteCalls`: should drop toward **`0`** on warm contiguous and warm scattered-4K dispatches when bound.
- Optional: read `kwfex_mem1_dtlb_get_stats` into `inlineDtlbHits`, `inlineDtlbCoalescedPages`, `inlineDtlbMisses`, `inlineDtlbCodeFlagAborts`, `inlineDtlbUnboundCalls`.

## 3. Drop-In Integration Pattern for `#122` (`KBT1_MEM1`, `KTX1_MEM1`, `KAD1_MEM1`)

Include `core/fastmem-runtime/inline-dtlb-mem1/kwfex_mem1_inline_dtlb.h` (or mirror the single-header constants/helpers into `thunk/coarse-pipelines/common/kwfex_mem1_inline_dtlb.h` with identical function signatures):

```c
static kwfex_mem1_dtlb_state_v1 g_dtlb = { 0u, 0u, 0u, { 0u, 0u, 0u, 0u, 0u } };
static uint64_t mem0_rd64(uint64_t off) { return m1_load_u64(off); }

__attribute__((visibility("default")))
void kwfex_mem1_bind_dtlb(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes) {
  kwfex_mem1_dtlb_bind(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes);
  epoch_bump(); // O(1) invalidate 4 KiB VPN cache on every bind/unbind
}

// On a 4 KiB VPN cache miss inside dst_row_slice / src_row_slice / preflight_*_dedup:
uint64_t raw_off = 0u;
int32_t dgot = kwfex_mem1_dtlb_lookup_span(&g_dtlb, mem0_rd64, va, req, is_write, &raw_off);
if (dgot == KWFEX_FM_ST_CODE_FLAG) return KWFEX_FM_ST_CODE_FLAG; // -6 immediately, 0 write, 0 JS!
if (dgot > 0) {
  win_insert_span(table, va, raw_off, (uint32_t)dgot, ep);
  *out_off = raw_off;
  return dgot < max_bytes ? dgot : max_bytes;
}
// Otherwise (dgot == 0): fall through cleanly to host kwfex_cf_page_slice_*_span()!
```

### Expected Impact on `KBT1_MEM1` Scattered 4 KiB PFN Stress Test
- Warm `scatHost` (`128` dst + `32` src + `1` req + `1` cmds = `162` distinct 4 KiB PFNs):
  - JS `page_slice` host calls drop from `~162–163` -> **`0`** when bound via `kwfex_mem1_bind_dtlb`!
  - `preflight_read_span` / `preflight_write_span` host calls drop from `~19–24` -> **`0`** when wired through the same `kwfex_mem1_dtlb_lookup_span`!
  - `CODE_FLAG` writes continue to fail closed with `-6` and `0` mutated bytes (`codeFlagDirectWriteViolations === 0`).
  - `COW_RO` (`INVALID_TAG` in W table) falls back cleanly to host and returns `-5`.
