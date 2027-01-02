// SPDX-License-Identifier: MIT
/*
 * Unified Zero-Dependency Inline C2 ABI 10 DTLB Host v2
 * (`core/guestva-llvm/kwfex_mem1_dtlb_host_v2.mjs`).
 *
 * Designed as the single shared host helper for `#124`, `#129`, and `#130`
 * (replacing diverging preload/refill copies):
 *   - `bindDtlbV2` + optional `bindGenV2` with `try/finally` safe unbind
 *   - 32-page contiguous batch refill (halts before unmapped/COW_RO/CODE_FLAG)
 *   - Exact forensic hit split: `dtlbPreRefillHits` vs `dtlbPostRefillHits`
 *   - Targeted `invalidateRange(inst, va, len)` leaving unrelated hot pages warm
 *   - Exact 5-import `{ kwfex_guest_mem, kwfex_guestva_raw }` contract
 */
import {
  KWFEX_DTLB_BATCH_REFILL_PAGES,
  KWFEX_DTLB_PAGE_MASK,
  KWFEX_DTLB_PAGE_SIZE,
  createDtlbBatchRefiller,
} from "./kwfex_dtlb_batch_refill_32p.mjs";

export { KWFEX_DTLB_BATCH_REFILL_PAGES, createDtlbBatchRefiller };

export function detectDtlbCapabilities(inst) {
  const ex = (inst && inst.exports) ? inst.exports : {};
  const hasBindDtlbV1 = typeof ex.kwfex_mem1_bind_dtlb === "function";
  const hasBindDtlbV2 = typeof ex.kwfex_mem1_bind_dtlb_v2 === "function";
  const hasBindGenV1 = typeof ex.kwfex_mem1_bind_gen === "function";
  const hasBindGenV2 = typeof ex.kwfex_mem1_bind_gen_v2 === "function";
  const hasInvalidateRange = typeof ex.kwfex_mem1_dtlb_invalidate_range === "function";
  const hasCacheReset = typeof ex.kwfex_mem1_cache_reset === "function";
  const hasAsidInfo = typeof ex.kwfex_mem1_dtlb_get_asid_info === "function";
  const hasAsidSwitches = typeof ex.kwfex_mem1_dtlb_get_asid_switches === "function";
  const hasGenInvalidations = typeof ex.kwfex_mem1_dtlb_get_gen_invalidations === "function";
  const hasVictimHits = typeof ex.kwfex_mem1_dtlb_get_victim_hits === "function";
  const hasDtlbStats = typeof ex.kwfex_mem1_dtlb_get_stats === "function";
  const hasQuerySpan = typeof ex.kwfex_mem1_dtlb_query_span === "function";
  const tier = (hasBindDtlbV2 && hasInvalidateRange) ? "v2" : (hasBindDtlbV1 || hasBindDtlbV2) ? "v1" : "none";
  return {
    tier,
    hasBindDtlbV1,
    hasBindDtlbV2,
    hasBindGenV1,
    hasBindGenV2,
    hasInvalidateRange,
    hasCacheReset,
    hasAsidInfo,
    hasAsidSwitches,
    hasGenInvalidations,
    hasVictimHits,
    hasDtlbStats,
    hasQuerySpan,
  };
}

export function createUnifiedDtlbHostV2({
  memory,
  tlbRBase,
  tlbWBase,
  resolvePage,
  genOff = 0n,
  genMode = 0,
  asidId = 1n,
  refillBatchPages = KWFEX_DTLB_BATCH_REFILL_PAGES,
}) {
  if (!memory || !memory.buffer) {
    throw new Error("createUnifiedDtlbHostV2: memory required");
  }
  const refiller = createDtlbBatchRefiller({
    memory,
    tlbRBase,
    tlbWBase,
    resolvePage,
    refillBatchPages,
  });
  let curAsid = BigInt(asidId);
  const stats = {
    readSlices: 0,
    writeSlices: 0,
    preflightReads: 0,
    preflightWrites: 0,
    dtlbPreRefillHits: 0,
    dtlbPostRefillHits: 0,
    rangeInvalidations: 0,
    codeFlagRejects: 0,
    cowRoRejects: 0,
    unmappedRejects: 0,
  };

  const isValidTlbEntry = (pageVa, isWrite) => {
    const ent = refiller.readEntry(pageVa, isWrite);
    const vpn = pageVa >> 12n;
    if (ent.tag !== vpn) return false;
    const hostPage = BigInt.asUintN(64, pageVa + ent.add);
    return hostPage >= 0n && hostPage + KWFEX_DTLB_PAGE_SIZE <= BigInt(memory.buffer.byteLength);
  };

  const pageSlice = (privMem, va, maxBytes, outPtr, isWrite) => {
    if (isWrite) stats.writeSlices++; else stats.readSlices++;
    const pbase = BigInt(va) & ~KWFEX_DTLB_PAGE_MASK;
    const info = resolvePage(pbase);
    if (!info) {
      stats.unmappedRejects++;
      return -1;
    }
    if (isWrite && info.cowRo) {
      stats.cowRoRejects++;
      return -5;
    }
    if (isWrite && info.codeMarked) {
      stats.codeFlagRejects++;
      return -6;
    }
    const preHit = isValidTlbEntry(pbase, isWrite);
    if (preHit) {
      stats.dtlbPreRefillHits++;
    } else {
      refiller.refillAt(pbase, isWrite, refillBatchPages);
      if (isValidTlbEntry(pbase, isWrite)) {
        stats.dtlbPostRefillHits++;
      }
    }
    const poff = BigInt(va) & KWFEX_DTLB_PAGE_MASK;
    const off = BigInt(info.off) + poff;
    new DataView(privMem.buffer).setBigUint64(Number(outPtr), off, true);
    return Math.min(Number(maxBytes), Number(KWFEX_DTLB_PAGE_SIZE - poff));
  };

  const preflight = (va, len, isWrite) => {
    if (isWrite) stats.preflightWrites++; else stats.preflightReads++;
    if (Number(len) <= 0) return 0;
    const base = BigInt(va);
    const s = base & ~KWFEX_DTLB_PAGE_MASK;
    const e = (base + BigInt(len) - 1n) & ~KWFEX_DTLB_PAGE_MASK;
    for (let p = s; p <= e; p += KWFEX_DTLB_PAGE_SIZE) {
      const info = resolvePage(p);
      if (!info) {
        stats.unmappedRejects++;
        return -1;
      }
      if (isWrite && info.cowRo) {
        stats.cowRoRejects++;
        return -5;
      }
      if (isWrite && info.codeMarked) {
        stats.codeFlagRejects++;
        return -6;
      }
      if (!isValidTlbEntry(p, isWrite)) {
        refiller.refillAt(p, isWrite, refillBatchPages);
      }
    }
    return 0;
  };

  const makeImports = (getPrivMem) => ({
    kwfex_guest_mem: { memory },
    kwfex_guestva_raw: {
      page_slice_read_span:  (va, n, outPtr) => pageSlice(getPrivMem(), va, n, outPtr, false),
      page_slice_write_span: (va, n, outPtr) => pageSlice(getPrivMem(), va, n, outPtr, true),
      preflight_read_span:   (va, n) => preflight(va, n, false),
      preflight_write_span:  (va, n) => preflight(va, n, true),
    },
  });

  const bind = (inst, opts = {}) => {
    const nextAsid = opts.asidId !== undefined ? BigInt(opts.asidId) : curAsid;
    curAsid = nextAsid;
    const rb = opts.tlbRBase !== undefined ? BigInt(opts.tlbRBase) : BigInt(tlbRBase);
    const wb = opts.tlbWBase !== undefined ? BigInt(opts.tlbWBase) : BigInt(tlbWBase);
    if (typeof inst.exports.kwfex_mem1_bind_dtlb_v2 === "function") {
      inst.exports.kwfex_mem1_bind_dtlb_v2(rb, wb, BigInt(memory.buffer.byteLength), nextAsid);
    } else if (typeof inst.exports.kwfex_mem1_bind_dtlb === "function") {
      inst.exports.kwfex_mem1_bind_dtlb(rb, wb, BigInt(memory.buffer.byteLength));
    }
    const gOff = opts.genOff !== undefined ? BigInt(opts.genOff) : BigInt(genOff);
    const gMode = opts.genMode !== undefined ? Number(opts.genMode) : Number(genMode);
    if (gMode > 0 && gOff !== 0n) {
      if (typeof inst.exports.kwfex_mem1_bind_gen_v2 === "function") {
        inst.exports.kwfex_mem1_bind_gen_v2(gOff, gMode, nextAsid);
      } else if (typeof inst.exports.kwfex_mem1_bind_gen === "function") {
        inst.exports.kwfex_mem1_bind_gen(gOff, gMode);
      }
    }
  };

  const unbind = (inst) => {
    if (typeof inst.exports.kwfex_mem1_bind_dtlb_v2 === "function") {
      inst.exports.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, curAsid);
    } else if (typeof inst.exports.kwfex_mem1_bind_dtlb === "function") {
      inst.exports.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    }
  };

  const withBound = (inst, fn, opts = {}) => {
    bind(inst, opts);
    try {
      return fn();
    } finally {
      unbind(inst);
    }
  };

  const invalidateRange = (inst, va, len) => {
    stats.rangeInvalidations++;
    const nLen = BigInt(len);
    if (nLen <= 0n) return 0;
    const base = BigInt(va);
    const s = base & ~KWFEX_DTLB_PAGE_MASK;
    const e = (base + nLen - 1n) & ~KWFEX_DTLB_PAGE_MASK;
    for (let p = s; p <= e; p += KWFEX_DTLB_PAGE_SIZE) {
      const info = resolvePage(p);
      refiller.setEntry(p, info, false);
      refiller.setEntry(p, info, true);
    }
    if (inst && typeof inst.exports.kwfex_mem1_dtlb_invalidate_range === "function") {
      return inst.exports.kwfex_mem1_dtlb_invalidate_range(base, nLen);
    }
    if (inst && typeof inst.exports.kwfex_mem1_cache_reset === "function") {
      inst.exports.kwfex_mem1_cache_reset();
    }
    return 0;
  };

  const readCounters = (inst, scratchPtr = 4200) => {
    const caps = detectDtlbCapabilities(inst);
    const ex = (inst && inst.exports) ? inst.exports : {};
    const victimHits = caps.hasVictimHits ? Number(ex.kwfex_mem1_dtlb_get_victim_hits()) : null;
    let asidInfo = null;
    if (caps.hasAsidInfo && ex.memory && ex.memory.buffer) {
      ex.kwfex_mem1_dtlb_get_asid_info(scratchPtr);
      const dv = new DataView(ex.memory.buffer);
      asidInfo = {
        asidId: Number(dv.getBigUint64(scratchPtr, true)),
        asidSwitches: Number(dv.getBigUint64(scratchPtr + 8, true)),
        genInvalidations: Number(dv.getBigUint64(scratchPtr + 16, true)),
        dirtyEpoch: Number(dv.getBigUint64(scratchPtr + 24, true)),
      };
    }
    let dtlbStats = null;
    if (caps.hasDtlbStats && ex.memory && ex.memory.buffer) {
      ex.kwfex_mem1_dtlb_get_stats(scratchPtr);
      const dv = new DataView(ex.memory.buffer);
      dtlbStats = {
        hits: Number(dv.getBigUint64(scratchPtr, true)),
        coalescedPages: Number(dv.getBigUint64(scratchPtr + 8, true)),
        misses: Number(dv.getBigUint64(scratchPtr + 16, true)),
        codeFlagAborts: Number(dv.getBigUint64(scratchPtr + 24, true)),
        unboundCalls: Number(dv.getBigUint64(scratchPtr + 32, true)),
      };
    }
    return { tier: caps.tier, victimHits, asidInfo, dtlbStats };
  };

  const formatCounters = (inst, scratchPtr = 4200) => {
    const c = readCounters(inst, scratchPtr);
    return {
      tier: c.tier,
      victimHits: c.victimHits === null ? "n/a" : String(c.victimHits),
      asidSwitches: c.asidInfo === null ? "n/a" : String(c.asidInfo.asidSwitches),
      dirtyEpoch: c.asidInfo === null ? "n/a" : String(c.asidInfo.dirtyEpoch),
      dtlbHits: c.dtlbStats === null ? "n/a" : String(c.dtlbStats.hits),
    };
  };

  const resetStats = () => {
    stats.readSlices = 0;
    stats.writeSlices = 0;
    stats.preflightReads = 0;
    stats.preflightWrites = 0;
    stats.dtlbPreRefillHits = 0;
    stats.dtlbPostRefillHits = 0;
    stats.rangeInvalidations = 0;
    stats.codeFlagRejects = 0;
    stats.cowRoRejects = 0;
    stats.unmappedRejects = 0;
    refiller.resetStats();
  };

  return {
    refiller,
    detectCapabilities: detectDtlbCapabilities,
    readCounters,
    formatCounters,
    makeImports,
    bind,
    unbind,
    withBound,
    invalidateRange,
    getStats: () => ({ ...stats, refill: refiller.getStats() }),
    resetStats,
  };
}
