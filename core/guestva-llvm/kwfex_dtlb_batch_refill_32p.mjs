// SPDX-License-Identifier: MIT
/*
 * Standalone ESM Host Helper: C2 ABI 10 32-Page Batch DTLB Refiller.
 *
 * Ready for direct import by `#122`/`#123`/`#124`/`#128`/`#129`/`#130` host
 * adapters (replacing 16-page refills with 32-page contiguous refills).
 *
 * Guarantees:
 *   - Up to `refillBatchPages` (default 32 = 128 KiB) consecutive valid 4 KiB
 *     pages installed per cold miss (>= 32x fewer crossings vs 1-page refill).
 *   - Strict fail-closed protection: stops immediately before any unmapped,
 *     COW_RO, or CODE_FLAG page when filling write entries.
 *   - Exact ABI 10 16 B/entry layout: `tag@0`, `add@8 = (hostOff - pageVa) mod 2^64`.
 */

export const KWFEX_DTLB_PAGE_SIZE = 4096n;
export const KWFEX_DTLB_PAGE_MASK = 4095n;
export const KWFEX_DTLB_ENTRIES = 16384;
export const KWFEX_DTLB_INDEX_MASK = 16383n;
export const KWFEX_DTLB_TABLE_BYTES = BigInt(KWFEX_DTLB_ENTRIES * 16);
export const KWFEX_DTLB_INVALID_TAG = 0xffffffffffffffffn;
export const KWFEX_DTLB_CODE_FLAG = 0x8000000000000000n;
export const KWFEX_DTLB_U64_MASK = 0xffffffffffffffffn;
export const KWFEX_DTLB_BATCH_REFILL_PAGES = 32;
export const KWFEX_DTLB_MAX_COALESCE_PAGES = 64;

/**
 * Create a reusable 32-page batch DTLB refiller bound to a C2 ABI 10 `mem0`.
 *
 * `resolvePage(pageVaBigInt)` must return either:
 *   - `null` / `undefined` (unmapped), OR
 *   - `{ off: BigInt, cowRo?: boolean, codeMarked?: boolean }`
 */
export function createDtlbBatchRefiller({
  memory,
  tlbRBase,
  tlbWBase,
  resolvePage,
  refillBatchPages = KWFEX_DTLB_BATCH_REFILL_PAGES,
}) {
  if (!memory || !memory.buffer) {
    throw new Error("createDtlbBatchRefiller: memory required");
  }
  if (typeof resolvePage !== "function") {
    throw new Error("createDtlbBatchRefiller: resolvePage function required");
  }
  let rBase = BigInt(tlbRBase);
  let wBase = BigInt(tlbWBase);
  const maxBatch = Math.max(1, Math.min(KWFEX_DTLB_MAX_COALESCE_PAGES, Number(refillBatchPages) | 0));
  const stats = { refillCalls: 0, pagesInstalled: 0, readRefills: 0, writeRefills: 0 };

  const setBases = (nextRBase, nextWBase) => {
    rBase = BigInt(nextRBase);
    wBase = BigInt(nextWBase);
  };

  const writeSlot = (dv, base, pageVa, info, isWrite) => {
    const slot = Number((pageVa >> 12n) & KWFEX_DTLB_INDEX_MASK);
    const off = Number(base) + slot * 16;
    if (off < 0 || off + 16 > dv.byteLength) return false;
    if (!info || (isWrite && info.cowRo)) {
      dv.setBigUint64(off, KWFEX_DTLB_INVALID_TAG, true);
      dv.setBigUint64(off + 8, 0n, true);
      return true;
    }
    const vpn = pageVa >> 12n;
    const tag = (isWrite && info.codeMarked) ? (vpn | KWFEX_DTLB_CODE_FLAG) : vpn;
    const add = (BigInt(info.off) - pageVa) & KWFEX_DTLB_U64_MASK;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, add, true);
    return true;
  };

  const setEntry = (pageVa, info, isWrite) => {
    const p = BigInt(pageVa) & ~KWFEX_DTLB_PAGE_MASK;
    const dv = new DataView(memory.buffer);
    return writeSlot(dv, isWrite ? wBase : rBase, p, info, !!isWrite);
  };

  const readEntry = (pageVa, isWrite) => {
    const p = BigInt(pageVa) & ~KWFEX_DTLB_PAGE_MASK;
    const slot = Number((p >> 12n) & KWFEX_DTLB_INDEX_MASK);
    const off = Number(isWrite ? wBase : rBase) + slot * 16;
    const dv = new DataView(memory.buffer);
    return {
      tag: dv.getBigUint64(off, true),
      add: dv.getBigUint64(off + 8, true),
    };
  };

  const clearTable = (isWrite = null) => {
    const u8 = new Uint8Array(memory.buffer);
    const dv = new DataView(memory.buffer);
    const targets = isWrite === null ? [rBase, wBase] : [isWrite ? wBase : rBase];
    for (const base of targets) {
      const b = Number(base);
      u8.fill(0, b, b + Number(KWFEX_DTLB_TABLE_BYTES));
      for (let s = 0; s < KWFEX_DTLB_ENTRIES; s++) {
        dv.setBigUint64(b + s * 16, KWFEX_DTLB_INVALID_TAG, true);
      }
    }
  };

  /**
   * Refill up to `maxBatch` consecutive mapped pages starting at `va`.
   * Always stops strictly before unmapped, `cowRo`, or `codeMarked` pages.
   * Returns number of consecutive pages installed (0 if start page invalid/faulted).
   */
  const refillAt = (va, isWrite, limitPages = maxBatch) => {
    const startPage = BigInt(va) & ~KWFEX_DTLB_PAGE_MASK;
    const dv = new DataView(memory.buffer);
    const cap = Math.max(1, Math.min(maxBatch, Number(limitPages) | 0));
    stats.refillCalls++;
    if (isWrite) stats.writeRefills++; else stats.readRefills++;

    let installed = 0;
    for (let i = 0; i < cap; i++) {
      const p = startPage + BigInt(i) * KWFEX_DTLB_PAGE_SIZE;
      const info = resolvePage(p);
      if (!info) {
        if (i === 0) {
          writeSlot(dv, rBase, p, null, false);
          writeSlot(dv, wBase, p, null, true);
        }
        break;
      }
      if (isWrite && info.cowRo) {
        writeSlot(dv, wBase, p, info, true);
        break;
      }
      if (isWrite && info.codeMarked) {
        writeSlot(dv, wBase, p, info, true);
        break;
      }
      writeSlot(dv, rBase, p, info, false);
      writeSlot(dv, wBase, p, info, true);
      installed++;
    }
    stats.pagesInstalled += installed;
    return installed;
  };

  return {
    refillAt,
    setBases,
    setEntry,
    readEntry,
    clearTable,
    getStats: () => ({ ...stats }),
    resetStats: () => {
      stats.refillCalls = 0;
      stats.pagesInstalled = 0;
      stats.readRefills = 0;
      stats.writeRefills = 0;
    },
  };
}
