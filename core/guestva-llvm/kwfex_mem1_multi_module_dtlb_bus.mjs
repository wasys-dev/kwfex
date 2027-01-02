// SPDX-License-Identifier: MIT
/*
 * Multi-Module Shared Inline C2 ABI 10 DTLB Invalidation Bus
 * (`core/guestva-llvm/kwfex_mem1_multi_module_dtlb_bus.mjs`).
 *
 * On live ABI 10 Linux (`#124`/`#129`/`#130`), a single Wine process hosts
 * multiple resident Wasm modules (`KBT1`, `KPF1`, `KTX2`, `KDF2`) sharing ONE
 * guest `mem0` + C2 DTLB. This bus coordinates:
 *   - Shared `tlbRBase`/`tlbWBase` + `asid_id` + `gen_v2` generation word
 *   - Single shared 32-page batch refiller with `pre/post` hit split
 *   - Broadcast `invalidateRange(va, len)` updating C2 DTLB once and evicting
 *     ONLY `[va, va+len)` across all v2 modules (graceful `cache_reset` on v1!)
 *   - Atomic `withAllBound()` guaranteeing `unbindAll()` in `try/finally`
 */
import {
  KWFEX_DTLB_BATCH_REFILL_PAGES,
  KWFEX_DTLB_PAGE_MASK,
  KWFEX_DTLB_PAGE_SIZE,
  KWFEX_DTLB_TABLE_BYTES,
  createDtlbBatchRefiller,
} from "./kwfex_dtlb_batch_refill_32p.mjs";
import { detectDtlbCapabilities } from "./kwfex_mem1_dtlb_host_v2.mjs";

export function createMultiModuleDtlbBus({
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
    throw new Error("createMultiModuleDtlbBus: memory required");
  }
  const modules = new Map();
  let curRBase = BigInt(tlbRBase);
  let curWBase = BigInt(tlbWBase);
  let curAsid = BigInt(asidId);
  let curGenOff = BigInt(genOff);
  let curGenMode = Number(genMode);
  let stickyState = null;
  const refiller = createDtlbBatchRefiller({
    memory,
    tlbRBase: curRBase,
    tlbWBase: curWBase,
    resolvePage,
    refillBatchPages,
  });

  const busStats = {
    readSlices: 0,
    writeSlices: 0,
    preflightReads: 0,
    preflightWrites: 0,
    dtlbPreRefillHits: 0,
    dtlbPostRefillHits: 0,
    broadcastRangeInvalidations: 0,
    genBumps: 0,
    asidSwitches: 0,
    steadyBindCalls: 0,
    steadyBindSkipped: 0,
    faultOrExitUnbinds: 0,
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

  const bindOne = (entry, opts = {}) => {
    const ex = entry.inst.exports;
    const rb = opts.tlbRBase !== undefined ? BigInt(opts.tlbRBase) : curRBase;
    const wb = opts.tlbWBase !== undefined ? BigInt(opts.tlbWBase) : curWBase;
    const aid = opts.asidId !== undefined ? BigInt(opts.asidId) : curAsid;
    const gOff = opts.genOff !== undefined ? BigInt(opts.genOff) : curGenOff;
    const gMode = opts.genMode !== undefined ? Number(opts.genMode) : curGenMode;
    if (entry.caps.hasBindDtlbV2) {
      ex.kwfex_mem1_bind_dtlb_v2(rb, wb, BigInt(memory.buffer.byteLength), aid);
    } else if (entry.caps.hasBindDtlbV1) {
      ex.kwfex_mem1_bind_dtlb(rb, wb, BigInt(memory.buffer.byteLength));
    }
    if (gMode > 0 && gOff !== 0n) {
      if (entry.caps.hasBindGenV2) {
        const arg2 = entry.genArg2 === "memBytes" ? BigInt(memory.buffer.byteLength) : gMode;
        ex.kwfex_mem1_bind_gen_v2(gOff, arg2, aid);
      } else if (entry.caps.hasBindGenV1) {
        ex.kwfex_mem1_bind_gen(gOff, gMode);
      }
    }
  };

  const unbindOne = (entry) => {
    const ex = entry.inst.exports;
    if (entry.caps.hasBindDtlbV2) {
      ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, curAsid);
    } else if (entry.caps.hasBindDtlbV1) {
      ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    }
  };

  const registerModule = (name, inst, opts = {}) => {
    const caps = detectDtlbCapabilities(inst);
    const genArg2 = opts.genArg2 === "memBytes" ? "memBytes" : "mode";
    const asidInfoBytes = opts.asidInfoBytes === 24 ? 24 : 32;
    const entry = { name, inst, caps, genArg2, asidInfoBytes };
    modules.set(name, entry);
    stickyState = null;
    return caps;
  };

  const unregisterModule = (name) => {
    const entry = modules.get(name);
    if (!entry) return false;
    unbindOne(entry);
    modules.delete(name);
    stickyState = null;
    return true;
  };

  const bindAll = (opts = {}) => {
    if (opts.tlbRBase !== undefined) curRBase = BigInt(opts.tlbRBase);
    if (opts.tlbWBase !== undefined) curWBase = BigInt(opts.tlbWBase);
    if (opts.asidId !== undefined) curAsid = BigInt(opts.asidId);
    if (opts.genOff !== undefined) curGenOff = BigInt(opts.genOff);
    if (opts.genMode !== undefined) curGenMode = Number(opts.genMode);
    stickyState = null;
    refiller.setBases(curRBase, curWBase);
    for (const entry of modules.values()) bindOne(entry, opts);
  };

  const unbindAll = () => {
    stickyState = null;
    for (const entry of modules.values()) unbindOne(entry);
  };

  const onFaultOrExitUnbind = () => {
    busStats.faultOrExitUnbinds++;
    unbindAll();
  };

  const ensureBound = (asidOrOpts, rBase, wBase, guestBytes, gOff, gMode, tlbGenArg) => {
    let nextAsid, nextRBase, nextWBase, nextBytes, nextGenOff, nextGenMode, nextTlbGen;
    if (asidOrOpts !== null && typeof asidOrOpts === "object") {
      nextAsid = asidOrOpts.asidId !== undefined ? BigInt(asidOrOpts.asidId) : curAsid;
      nextRBase = asidOrOpts.tlbRBase !== undefined ? BigInt(asidOrOpts.tlbRBase) : curRBase;
      nextWBase = asidOrOpts.tlbWBase !== undefined ? BigInt(asidOrOpts.tlbWBase) : curWBase;
      nextBytes = asidOrOpts.guestBytes !== undefined ? BigInt(asidOrOpts.guestBytes) : BigInt(memory.buffer.byteLength);
      nextGenOff = asidOrOpts.genOff !== undefined ? BigInt(asidOrOpts.genOff) : curGenOff;
      nextGenMode = asidOrOpts.genMode !== undefined ? Number(asidOrOpts.genMode) : curGenMode;
      nextTlbGen = asidOrOpts.tlbGen !== undefined && asidOrOpts.tlbGen !== null ? BigInt(asidOrOpts.tlbGen) : null;
    } else {
      // Zero-allocation positional fast path for steady-state dispatches.
      // Note (#9025): on multi-process fork() hosts where tlbRBase/tlbWBase are per-vCPU,
      // callers MUST supply a real per-process asidId (mm/cr3), live gen_word (genMode=1),
      // or monotonic host tlbGen — never a constant placeholder across fork siblings.
      nextAsid = asidOrOpts !== undefined ? BigInt(asidOrOpts) : curAsid;
      nextRBase = rBase !== undefined ? BigInt(rBase) : curRBase;
      nextWBase = wBase !== undefined ? BigInt(wBase) : curWBase;
      nextBytes = guestBytes !== undefined ? BigInt(guestBytes) : BigInt(memory.buffer.byteLength);
      nextGenOff = gOff !== undefined ? BigInt(gOff) : curGenOff;
      nextGenMode = gMode !== undefined ? Number(gMode) : curGenMode;
      nextTlbGen = tlbGenArg !== undefined && tlbGenArg !== null ? BigInt(tlbGenArg) : null;
    }
    const maxTableBase = nextBytes >= KWFEX_DTLB_TABLE_BYTES ? nextBytes - KWFEX_DTLB_TABLE_BYTES : -1n;
    const badTable =
      nextRBase === 0n || nextWBase === 0n || nextBytes < KWFEX_DTLB_TABLE_BYTES ||
      (nextRBase & 7n) !== 0n || (nextWBase & 7n) !== 0n ||
      nextRBase > maxTableBase || nextWBase > maxTableBase;
    const badGen =
      (nextGenMode !== 0 && nextGenMode !== 1 && nextGenMode !== 2) ||
      (nextGenMode === 1 && (nextGenOff === 0n || (nextGenOff & 7n) !== 0n || nextBytes < 8n || nextGenOff > nextBytes - 8n));
    if (badTable || badGen) {
      onFaultOrExitUnbind();
      return false;
    }
    if (
      stickyState &&
      stickyState.asidId === nextAsid &&
      stickyState.rBase === nextRBase &&
      stickyState.wBase === nextWBase &&
      stickyState.guestBytes === nextBytes &&
      stickyState.genOff === nextGenOff &&
      stickyState.genMode === nextGenMode &&
      stickyState.tlbGen === nextTlbGen
    ) {
      busStats.steadyBindSkipped++;
      return false;
    }
    const tlbGenChanged = Boolean(stickyState && stickyState.tlbGen !== nextTlbGen);
    if (stickyState && stickyState.asidId !== nextAsid) {
      busStats.asidSwitches++;
    }
    busStats.steadyBindCalls++;
    if (tlbGenChanged) {
      // Same (asid, rBase, wBase, guestBytes) does NOT bump dirty_epoch in bind_dtlb_v2;
      // explicitly flush every module's software victim/shadow cache on host tlbGen change,
      // falling back to unbind(0,0) -> rebind when a module lacks kwfex_mem1_cache_reset!
      busStats.genBumps++;
      for (const entry of modules.values()) {
        if (entry.caps.hasCacheReset) entry.inst.exports.kwfex_mem1_cache_reset();
        else unbindOne(entry);
      }
    }
    bindAll({
      asidId: nextAsid,
      tlbRBase: nextRBase,
      tlbWBase: nextWBase,
      genOff: nextGenOff,
      genMode: nextGenMode,
    });
    stickyState = {
      asidId: nextAsid,
      rBase: nextRBase,
      wBase: nextWBase,
      guestBytes: nextBytes,
      genOff: nextGenOff,
      genMode: nextGenMode,
      tlbGen: nextTlbGen,
    };
    return true;
  };

  const withAllBound = (fn, opts = {}) => {
    bindAll(opts);
    try {
      return fn();
    } finally {
      unbindAll();
    }
  };

  const switchAsid = (nextAsidId, nextRBase = curRBase, nextWBase = curWBase) => {
    curAsid = BigInt(nextAsidId);
    curRBase = BigInt(nextRBase);
    curWBase = BigInt(nextWBase);
    busStats.asidSwitches++;
    bindAll({ asidId: curAsid, tlbRBase: curRBase, tlbWBase: curWBase });
  };

  const bumpGen = () => {
    if (curGenMode !== 1 || curGenOff === 0n) {
      for (const entry of modules.values()) {
        if (entry.caps.hasCacheReset) entry.inst.exports.kwfex_mem1_cache_reset();
      }
      busStats.genBumps++;
      return 0n;
    }
    const dv = new DataView(memory.buffer);
    const next = dv.getBigUint64(Number(curGenOff), true) + 1n;
    dv.setBigUint64(Number(curGenOff), next, true);
    busStats.genBumps++;
    return next;
  };

  const invalidateRange = (va, len, opts = {}) => {
    busStats.broadcastRangeInvalidations++;
    const nLen = BigInt(len);
    if (nLen <= 0n) return { totalEvicted: 0, byModule: {} };
    const base = BigInt(va);
    if (!opts.skipTlbUpdate) {
      const s = base & ~KWFEX_DTLB_PAGE_MASK;
      const e = (base + nLen - 1n) & ~KWFEX_DTLB_PAGE_MASK;
      // Update shared C2 DTLB exactly ONCE
      for (let p = s; p <= e; p += KWFEX_DTLB_PAGE_SIZE) {
        const info = resolvePage(p);
        refiller.setEntry(p, info, false);
        refiller.setEntry(p, info, true);
      }
    }
    // Broadcast targeted range invalidation to every resident module
    let totalEvicted = 0;
    const byModule = {};
    for (const [name, entry] of modules.entries()) {
      let ev = 0;
      if (entry.caps.hasInvalidateRange) {
        ev = Number(entry.inst.exports.kwfex_mem1_dtlb_invalidate_range(base, nLen));
      } else if (entry.caps.hasCacheReset) {
        entry.inst.exports.kwfex_mem1_cache_reset();
        ev = 0;
      }
      byModule[name] = ev;
      if (ev !== 0xffffffff) totalEvicted += ev;
    }
    return { totalEvicted, byModule };
  };

  const makeImportsFor = (_name, getPrivMem) => {
    const pageSlice = (privMem, va, maxBytes, outPtr, isWrite) => {
      if (isWrite) busStats.writeSlices++; else busStats.readSlices++;
      const pbase = BigInt(va) & ~KWFEX_DTLB_PAGE_MASK;
      const info = resolvePage(pbase);
      if (!info) {
        busStats.unmappedRejects++;
        if (stickyState) onFaultOrExitUnbind();
        return -1;
      }
      if (isWrite && info.cowRo) {
        busStats.cowRoRejects++;
        if (stickyState) onFaultOrExitUnbind();
        return -5;
      }
      if (isWrite && info.codeMarked) {
        busStats.codeFlagRejects++;
        if (stickyState) onFaultOrExitUnbind();
        return -6;
      }
      if (isValidTlbEntry(pbase, isWrite)) {
        busStats.dtlbPreRefillHits++;
      } else {
        refiller.refillAt(pbase, isWrite, refillBatchPages);
        if (isValidTlbEntry(pbase, isWrite)) busStats.dtlbPostRefillHits++;
      }
      const poff = BigInt(va) & KWFEX_DTLB_PAGE_MASK;
      new DataView(privMem.buffer).setBigUint64(Number(outPtr), BigInt(info.off) + poff, true);
      return Math.min(Number(maxBytes), Number(KWFEX_DTLB_PAGE_SIZE - poff));
    };
    const preflight = (va, len, isWrite) => {
      if (isWrite) busStats.preflightWrites++; else busStats.preflightReads++;
      if (Number(len) <= 0) return 0;
      const base = BigInt(va);
      const s = base & ~KWFEX_DTLB_PAGE_MASK;
      const e = (base + BigInt(len) - 1n) & ~KWFEX_DTLB_PAGE_MASK;
      for (let p = s; p <= e; p += KWFEX_DTLB_PAGE_SIZE) {
        const info = resolvePage(p);
        if (!info) {
          busStats.unmappedRejects++;
          if (stickyState) onFaultOrExitUnbind();
          return -1;
        }
        if (isWrite && info.cowRo) {
          busStats.cowRoRejects++;
          if (stickyState) onFaultOrExitUnbind();
          return -5;
        }
        if (isWrite && info.codeMarked) {
          busStats.codeFlagRejects++;
          if (stickyState) onFaultOrExitUnbind();
          return -6;
        }
        if (!isValidTlbEntry(p, isWrite)) refiller.refillAt(p, isWrite, refillBatchPages);
      }
      return 0;
    };
    return {
      kwfex_guest_mem: { memory },
      kwfex_guestva_raw: {
        page_slice_read_span:  (va, n, outPtr) => pageSlice(getPrivMem(), va, n, outPtr, false),
        page_slice_write_span: (va, n, outPtr) => pageSlice(getPrivMem(), va, n, outPtr, true),
        preflight_read_span:   (va, n) => preflight(va, n, false),
        preflight_write_span:  (va, n) => preflight(va, n, true),
      },
    };
  };

  const getModuleReport = (scratchPtr = 4200) => {
    const out = {};
    for (const [name, entry] of modules.entries()) {
      const ex = entry.inst.exports;
      let asidInfoAbi = null;
      let asidSwitches = null;
      let dirtyEpoch = null;
      let genInvalidations = null;
      if (entry.caps.hasAsidInfo) {
        const fn = ex.kwfex_mem1_dtlb_get_asid_info;
        if (fn.length === 0) {
          // Packed `() -> u64` ABI (`(epoch << 32) | switches`, e.g. KTX2).
          const packed = BigInt.asUintN(64, BigInt(fn()));
          asidInfoAbi = "packed_u64";
          asidSwitches = Number(packed & 0xffffffffn);
          dirtyEpoch = Number(packed >> 32n);
        } else if (ex.memory && ex.memory.buffer) {
          // Struct `(u32/u64 out_ptr) -> void` ABI (32 B default, or 24 B for KTX1/KAD1/KBT1).
          fn(scratchPtr);
          const dv = new DataView(ex.memory.buffer);
          asidInfoAbi = entry.asidInfoBytes === 24 ? "out_ptr_24b" : "out_ptr_struct";
          asidSwitches = Number(dv.getBigUint64(scratchPtr + 8, true));
          genInvalidations = Number(dv.getBigUint64(scratchPtr + 16, true));
          dirtyEpoch = entry.asidInfoBytes === 24 ? null : Number(dv.getBigUint64(scratchPtr + 24, true));
        }
      } else if (entry.caps.hasAsidSwitches || entry.caps.hasGenInvalidations) {
        // Split scalar getter ABI (e.g. KDF2); absent counters remain honestly null.
        asidInfoAbi = "split_getters";
        asidSwitches = entry.caps.hasAsidSwitches ? Number(ex.kwfex_mem1_dtlb_get_asid_switches()) : null;
        genInvalidations = entry.caps.hasGenInvalidations ? Number(ex.kwfex_mem1_dtlb_get_gen_invalidations()) : null;
      }
      out[name] = {
        tier: entry.caps.tier,
        victimHits: entry.caps.hasVictimHits ? Number(ex.kwfex_mem1_dtlb_get_victim_hits()) : null,
        asidInfoAbi,
        asidSwitches,
        dirtyEpoch,
        genInvalidations,
      };
    }
    return out;
  };

  const resetStats = () => {
    busStats.readSlices = 0;
    busStats.writeSlices = 0;
    busStats.preflightReads = 0;
    busStats.preflightWrites = 0;
    busStats.dtlbPreRefillHits = 0;
    busStats.dtlbPostRefillHits = 0;
    busStats.broadcastRangeInvalidations = 0;
    busStats.genBumps = 0;
    busStats.asidSwitches = 0;
    busStats.steadyBindCalls = 0;
    busStats.steadyBindSkipped = 0;
    busStats.faultOrExitUnbinds = 0;
    busStats.codeFlagRejects = 0;
    busStats.cowRoRejects = 0;
    busStats.unmappedRejects = 0;
    refiller.resetStats();
  };

  return {
    refiller,
    registerModule,
    unregisterModule,
    bindAll,
    unbindAll,
    ensureBound,
    onFaultOrExitUnbind,
    getStickyInfo: () => ({
      steadyBindCalls: busStats.steadyBindCalls,
      steadyBindSkipped: busStats.steadyBindSkipped,
      faultOrExitUnbinds: busStats.faultOrExitUnbinds,
      activeAsid: stickyState ? stickyState.asidId.toString() : null,
      tlbGen: stickyState && stickyState.tlbGen !== null ? stickyState.tlbGen.toString() : null,
      isStickyBound: stickyState !== null,
    }),
    withAllBound,
    switchAsid,
    bumpGen,
    invalidateRange,
    makeImportsFor,
    getModuleReport,
    getBusStats: () => ({ ...busStats, moduleCount: modules.size, refill: refiller.getStats() }),
    resetStats,
  };
}
