// SPDX-License-Identifier: MIT
/*
 * Live ABI 10 Linux adapter binding `wine-dibdrv-component-mem1.wasm` (KDF2)
 * to a real host guest memory + C2 16-byte direct-mapped inline DTLB table.
 *
 * Ready for direct consumption by `#124` (`abi10_llvm_mem1_preload.mjs` /
 * kwfex-runtime guest). Strictly enforces:
 *   - ZERO `env.*`, `wasi_*`, or `kwfex_lmm` imports
 *   - Fail-closed `kwfex_win32u_trap.*` imports
 *   - Safe DTLB bind/unbind (`tlbRBase`, `tlbWBase`, `guestMemBytes`)
 *   - Zero pixel staging (`copy_b2p=0`, `copy_p2b=0`)
 */
import { createDibdrvComponentHost, KDF2_OP, KDF2_FLAG, KDF2_BRUSH_STYLE } from "./dibdrv_kdf2_host.mjs";

export { KDF2_OP, KDF2_FLAG, KDF2_BRUSH_STYLE };

export function createAbi10Kdf2Adapter({
  wasmModule,
  guestMemory,
  makeRawImports,
  tlbRBase = 0n,
  tlbWBase = 0n,
  onUnexpectedTrap = null,
}) {
  const host = createDibdrvComponentHost({
    wasmModule,
    guestMemory,
    makeRawImports,
    onUnexpectedTrap,
  });
  const ex = host.exports;
  let dtlbBound = false;

  const bindDtlb = (rBase, wBase, memBytes = BigInt(guestMemory.buffer.byteLength)) => {
    if (typeof ex.kwfex_mem1_bind_dtlb !== "function") {
      throw new Error("KDF2_COMPONENT_MISSING_BIND_DTLB_EXPORT");
    }
    const rc = ex.kwfex_mem1_bind_dtlb(BigInt(rBase), BigInt(wBase), BigInt(memBytes)) | 0;
    if (rc !== 0) {
      dtlbBound = false;
      throw new Error(`KDF2_DTLB_BIND_FAILED rc=${rc}`);
    }
    dtlbBound = BigInt(rBase) !== 0n || BigInt(wBase) !== 0n;
    return rc;
  };

  const unbindDtlb = () => {
    if (typeof ex.kwfex_mem1_bind_dtlb === "function") {
      ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    }
    dtlbBound = false;
  };

  if (tlbRBase !== 0n || tlbWBase !== 0n) {
    bindDtlb(tlbRBase, tlbWBase, BigInt(guestMemory.buffer.byteLength));
  }

  return {
    ...host,
    isDtlbBound: () => dtlbBound,
    bindDtlb,
    unbindDtlb,
    resetDtlbStats() {
      if (typeof ex.kwfex_mem1_dtlb_stats_reset === "function") ex.kwfex_mem1_dtlb_stats_reset();
    },
    getDtlbStats() {
      return {
        hits: typeof ex.kwfex_mem1_dtlb_hits === "function" ? ex.kwfex_mem1_dtlb_hits() >>> 0 : 0,
        misses: typeof ex.kwfex_mem1_dtlb_misses === "function" ? ex.kwfex_mem1_dtlb_misses() >>> 0 : 0,
        codeFlagBlocked:
          typeof ex.kwfex_mem1_dtlb_code_flag_blocked === "function"
            ? ex.kwfex_mem1_dtlb_code_flag_blocked() >>> 0
            : 0,
      };
    },
  };
}
