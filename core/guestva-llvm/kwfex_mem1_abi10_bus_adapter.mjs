// SPDX-License-Identifier: MIT
/*
 * ABI 10 `unkernel` Drop-In Multi-Module Inline-DTLB Bus Adapter
 * (`core/guestva-llvm/kwfex_mem1_abi10_bus_adapter.mjs`).
 *
 * Bridges `kwfex_mem1_multi_module_dtlb_bus.mjs` directly to `unkernel` ABI 10's
 * live `kernel` exports:
 *   - `kwfex_gva_load_u8_v1(cpu, va)`
 *   - `kwfex_gva_check_write_v1(cpu, va, len)`
 *   - `kwfex_gva_last_status_v1()`
 *   - `kwfex_gva_required_page_fault_v1()`
 *   - `kwfex_c2_dtlb_r_base_v1(cpu)` / `kwfex_c2_dtlb_w_base_v1(cpu)`
 *     (also accepts `kwfex_inline_tlb_read_base_v1` / `kwfex_inline_tlb_write_base_v1`)
 *
 * Guarantees:
 *   - Bounded 32-page contiguous batch refill on cold DTLB misses: NEVER probes
 *     past `[va, va + n)` and halts immediately before the first non-zero ABI 10
 *     fault status (clearing sticky faults on interior stops).
 *   - Exact forensic split: `dtlbPreRefillHits` vs `dtlbPostRefillHits`.
 *   - Strict ABI 10 fault status translation:
 *       `status=0 -> 0`
 *       `status=2 -> -6` (`CODE_FLAG`, zero JS write fallback)
 *       `status=5 -> -5` (`COW_RO`)
 *       other    -> -1   (`UNMAPPED` / generic fault)
 *       `required_page_fault_v1()==1 -> pfRestart = 3n`
 *   - Honest `null` / `"n/a"` reporting for unsupported v1 module counters.
 *   - `try/finally` guaranteed `unbindAll()` across all resident modules.
 */
import {
  KWFEX_DTLB_BATCH_REFILL_PAGES,
  KWFEX_DTLB_CODE_FLAG,
  KWFEX_DTLB_INVALID_TAG,
  KWFEX_DTLB_PAGE_MASK,
  KWFEX_DTLB_PAGE_SIZE,
} from "./kwfex_dtlb_batch_refill_32p.mjs";
import { createMultiModuleDtlbBus } from "./kwfex_mem1_multi_module_dtlb_bus.mjs";

export const KWFEX_ABI10_STATUS_OK = 0;
export const KWFEX_ABI10_STATUS_UNMAPPED = 1;
export const KWFEX_ABI10_STATUS_CODE_FLAG = 2;
export const KWFEX_ABI10_STATUS_COW_RO = 5;
export const KWFEX_ABI10_PF_RESTART = 3n;

export function translateAbi10Status(status) {
  const s = status >>> 0;
  if (s === KWFEX_ABI10_STATUS_OK) return 0;
  if (s === KWFEX_ABI10_STATUS_CODE_FLAG) return -6;
  if (s === KWFEX_ABI10_STATUS_COW_RO) return -5;
  return -1;
}

export const KWFEX_BUS_TELEMETRY_SCHEMA_ID = "kwfex.abi10-dtlb-bus.telemetry.v1";

const REQUIRED_NUMERIC_TELEMETRY_KEYS = [
  "moduleCount",
  "hostPageSliceCalls",
  "hostPreflightCalls",
  "hostPreflightHits",
  "batchRefillCalls",
  "batchRefillPages",
  "dtlbPreRefillHits",
  "dtlbPostRefillHits",
  "codeFlagBlocked",
  "cowRoBlocked",
  "unmappedBlocked",
  "pfRestarts",
];

const REQUIRED_MODULE_REPORT_KEYS = [
  "tier",
  "asidInfoAbi",
  "asidSwitches",
  "dirtyEpoch",
  "victimHits",
  "genInvalidations",
];

export function validateBusTelemetrySchema(obj) {
  const errors = [];
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { ok: false, errors: ["telemetry_not_object"] };
  }
  if (obj.schema !== KWFEX_BUS_TELEMETRY_SCHEMA_ID) {
    errors.push(`bad_schema:${String(obj.schema)}`);
  }
  if (typeof obj.label !== "string" || obj.label.length === 0) {
    errors.push("bad_label");
  }
  if (typeof obj.liveLinuxIntegration !== "boolean") {
    errors.push("bad_liveLinuxIntegration");
  }
  for (const k of REQUIRED_NUMERIC_TELEMETRY_KEYS) {
    if (typeof obj[k] !== "number" || !Number.isFinite(obj[k]) || obj[k] < 0) {
      errors.push(`bad_num:${k}`);
    }
  }
  if (typeof obj.lastPfRestart !== "string" || !/^\d+$/.test(obj.lastPfRestart)) {
    errors.push("bad_lastPfRestart");
  }
  if (!obj.invariants || typeof obj.invariants !== "object" || !Array.isArray(obj.invariants.violations)) {
    errors.push("bad_invariants");
  } else if (obj.invariants.ok !== true) {
    errors.push(`invariants_failed:${obj.invariants.violations.join(",") || "unknown"}`);
  }
  if (!obj.modules || typeof obj.modules !== "object" || Array.isArray(obj.modules)) {
    errors.push("bad_modules");
  } else {
    for (const [name, info] of Object.entries(obj.modules)) {
      if (!info || typeof info !== "object") {
        errors.push(`bad_module:${name}`);
        continue;
      }
      for (const mk of REQUIRED_MODULE_REPORT_KEYS) {
        if (typeof info[mk] !== "string") errors.push(`bad_module_key:${name}.${mk}`);
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

function readKernelBase(kernel, cpu, primaryName, fallbackName) {
  if (typeof kernel[primaryName] === "function") return BigInt.asUintN(64, BigInt(kernel[primaryName](cpu)));
  if (typeof kernel[fallbackName] === "function") return BigInt.asUintN(64, BigInt(kernel[fallbackName](cpu)));
  throw new Error(`createAbi10BusAdapter: missing kernel export ${primaryName} (or ${fallbackName})`);
}

export function createAbi10BusAdapter({
  memory,
  kernel,
  cpu = 0,
  genOff = 0n,
  genMode = 0,
  asidId = 1n,
  refillBatchPages = KWFEX_DTLB_BATCH_REFILL_PAGES,
}) {
  if (!memory || !memory.buffer) {
    throw new Error("createAbi10BusAdapter: memory required");
  }
  if (!kernel) {
    throw new Error("createAbi10BusAdapter: kernel required");
  }
  for (const fn of [
    "kwfex_gva_load_u8_v1",
    "kwfex_gva_check_write_v1",
    "kwfex_gva_last_status_v1",
    "kwfex_gva_required_page_fault_v1",
  ]) {
    if (typeof kernel[fn] !== "function") {
      throw new Error(`createAbi10BusAdapter: missing kernel export ${fn}`);
    }
  }
  const maxBatch = Math.max(1, Math.min(64, Number(refillBatchPages) | 0));
  const getBases = () => ({
    tlbRBase: readKernelBase(kernel, cpu, "kwfex_c2_dtlb_r_base_v1", "kwfex_inline_tlb_read_base_v1"),
    tlbWBase: readKernelBase(kernel, cpu, "kwfex_c2_dtlb_w_base_v1", "kwfex_inline_tlb_write_base_v1"),
  });
  let { tlbRBase: curRBase, tlbWBase: curWBase } = getBases();
  let curAsid = BigInt(asidId);

  const stats = {
    readSlices: 0,
    writeSlices: 0,
    preflightReads: 0,
    preflightWrites: 0,
    hostPreflightHits: 0,
    dtlbPreRefillHits: 0,
    dtlbPostRefillHits: 0,
    refillCalls: 0,
    refillPages: 0,
    codeFlagRejects: 0,
    cowRoRejects: 0,
    unmappedRejects: 0,
    pfRestarts: 0,
    lastPfRestart: 0n,
    lastFaultStatus: 0,
    lastFaultRc: 0,
  };

  const lookupTlbEntry = (pageVa, isWrite) => {
    const p = BigInt(pageVa) & ~KWFEX_DTLB_PAGE_MASK;
    const vpn = p >> 12n;
    const base = isWrite ? curWBase : curRBase;
    const slot = Number(vpn & 16383n);
    const off = Number(base) + slot * 16;
    if (off < 0 || off + 16 > memory.buffer.byteLength) {
      return { valid: false, codeFlag: false, hostPage: 0n };
    }
    const dv = new DataView(memory.buffer);
    const tag = dv.getBigUint64(off, true);
    const add = dv.getBigUint64(off + 8, true);
    if (tag === KWFEX_DTLB_INVALID_TAG) {
      return { valid: false, codeFlag: false, hostPage: 0n };
    }
    if (isWrite && tag === (vpn | KWFEX_DTLB_CODE_FLAG)) {
      return { valid: false, codeFlag: true, hostPage: 0n };
    }
    if (tag !== vpn) {
      return { valid: false, codeFlag: false, hostPage: 0n };
    }
    const hostPage = BigInt.asUintN(64, p + add);
    if (hostPage + KWFEX_DTLB_PAGE_SIZE > BigInt(memory.buffer.byteLength)) {
      return { valid: false, codeFlag: false, hostPage: 0n };
    }
    return { valid: true, codeFlag: false, hostPage };
  };

  // Non-mutating resolver for `bus.invalidateRange`: preserves kernel-owned C2 DTLB tags verbatim.
  const resolveFromKernelTlb = (pageVa) => {
    const r = lookupTlbEntry(pageVa, false);
    const w = lookupTlbEntry(pageVa, true);
    if (!r.valid && !w.valid && !w.codeFlag) return null;
    if (w.codeFlag) return { off: r.valid ? r.hostPage : 0n, cowRo: false, codeMarked: true };
    if (r.valid && !w.valid) return { off: r.hostPage, cowRo: true, codeMarked: false };
    return { off: w.hostPage, cowRo: false, codeMarked: false };
  };

  const bus = createMultiModuleDtlbBus({
    memory,
    tlbRBase: curRBase,
    tlbWBase: curWBase,
    resolvePage: resolveFromKernelTlb,
    genOff,
    genMode,
    asidId: curAsid,
    refillBatchPages: maxBatch,
  });

  const recordFault = (status) => {
    const s = status >>> 0;
    const rc = translateAbi10Status(s);
    stats.lastFaultStatus = s;
    stats.lastFaultRc = rc;
    if (rc === -6) stats.codeFlagRejects++;
    else if (rc === -5) stats.cowRoRejects++;
    else stats.unmappedRejects++;
    if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
      stats.pfRestarts++;
      stats.lastPfRestart = KWFEX_ABI10_PF_RESTART;
    }
    return rc;
  };

  const refillViaKernel = (startPage, isWrite, limitPages = maxBatch) => {
    stats.refillCalls++;
    const rawLimit = Number(limitPages);
    const cap = Number.isFinite(rawLimit) ? Math.max(1, Math.min(maxBatch, Math.floor(rawLimit))) : maxBatch;
    const probe = (va) => {
      const st = isWrite
        ? (kernel.kwfex_gva_check_write_v1(cpu, va, 1) >>> 0)
        : (kernel.kwfex_gva_load_u8_v1(cpu, va), kernel.kwfex_gva_last_status_v1() >>> 0);
      if (st !== KWFEX_ABI10_STATUS_OK) return st;
      return (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1
        ? KWFEX_ABI10_STATUS_UNMAPPED
        : KWFEX_ABI10_STATUS_OK;
    };
    const st0 = probe(startPage);
    if (st0 !== KWFEX_ABI10_STATUS_OK) {
      return { ok: false, rc: recordFault(st0), installed: 0 };
    }
    let installed = 1;
    let tailStopped = false;
    for (let i = 1; i < cap; i++) {
      const nextVa = startPage + BigInt(i) * KWFEX_DTLB_PAGE_SIZE;
      const st = probe(nextVa);
      if (st !== KWFEX_ABI10_STATUS_OK) {
        tailStopped = true;
        break;
      }
      installed++;
    }
    // Defense-in-depth: clear sticky `last_status`/`required_page_fault` left by an interior fault stop.
    if (tailStopped) probe(startPage);
    stats.refillPages += installed;
    return { ok: true, rc: 0, installed };
  };

  const pageSlice = (privMem, va, maxBytes, outPtr, isWrite) => {
    if (isWrite) stats.writeSlices++; else stats.readSlices++;
    const addr = BigInt(va);
    const pbase = addr & ~KWFEX_DTLB_PAGE_MASK;
    const poff = addr & KWFEX_DTLB_PAGE_MASK;
    let ent = lookupTlbEntry(pbase, isWrite);
    if (isWrite && ent.codeFlag) {
      stats.codeFlagRejects++;
      stats.lastFaultStatus = KWFEX_ABI10_STATUS_CODE_FLAG;
      stats.lastFaultRc = -6;
      return -6;
    }
    if (ent.valid) {
      stats.dtlbPreRefillHits++;
    } else {
      const lenBig = typeof maxBytes === "bigint"
        ? (maxBytes > 0n ? maxBytes : 1n)
        : BigInt(Math.max(1, Math.floor(Number(maxBytes) || 1)));
      const reqEndPage = (addr + lenBig - 1n) & ~KWFEX_DTLB_PAGE_MASK;
      const reqPagesBig = ((reqEndPage - pbase) >> 12n) + 1n;
      const reqPages = reqPagesBig > BigInt(maxBatch) ? maxBatch : Number(reqPagesBig);
      const rf = refillViaKernel(pbase, isWrite, reqPages);
      if (!rf.ok) return rf.rc;
      ent = lookupTlbEntry(pbase, isWrite);
      if (isWrite && ent.codeFlag) {
        stats.codeFlagRejects++;
        stats.lastFaultStatus = KWFEX_ABI10_STATUS_CODE_FLAG;
        stats.lastFaultRc = -6;
        return -6;
      }
      if (!ent.valid) {
        stats.unmappedRejects++;
        return -1;
      }
      stats.dtlbPostRefillHits++;
    }
    new DataView(privMem.buffer).setBigUint64(Number(outPtr), ent.hostPage + poff, true);
    return Math.min(Number(maxBytes), Number(KWFEX_DTLB_PAGE_SIZE - poff));
  };

  const preflight = (va, len, isWrite, fromHost = false) => {
    if (isWrite) stats.preflightWrites++; else stats.preflightReads++;
    const lenBig = typeof len === "bigint" ? len : BigInt(Math.floor(Number(len)));
    if (lenBig <= 0n) return 0;
    const base = BigInt(va);
    const s = base & ~KWFEX_DTLB_PAGE_MASK;
    const e = (base + lenBig - 1n) & ~KWFEX_DTLB_PAGE_MASK;
    let didRefill = false;
    for (let p = s; p <= e; p += KWFEX_DTLB_PAGE_SIZE) {
      const ent = lookupTlbEntry(p, isWrite);
      if (isWrite && ent.codeFlag) {
        stats.codeFlagRejects++;
        stats.lastFaultStatus = KWFEX_ABI10_STATUS_CODE_FLAG;
        stats.lastFaultRc = -6;
        return -6;
      }
      if (ent.valid) {
        if (didRefill) stats.dtlbPostRefillHits++;
        else if (fromHost) stats.hostPreflightHits++;
        else stats.dtlbPreRefillHits++;
        continue;
      }
      const remPagesBig = ((e - p) >> 12n) + 1n;
      const remPages = remPagesBig > BigInt(maxBatch) ? maxBatch : Number(remPagesBig);
      const rf = refillViaKernel(p, isWrite, remPages);
      didRefill = true;
      if (!rf.ok) return rf.rc;
      const after = lookupTlbEntry(p, isWrite);
      if (isWrite && after.codeFlag) {
        stats.codeFlagRejects++;
        return -6;
      }
      if (!after.valid) {
        stats.unmappedRejects++;
        return -1;
      }
      stats.dtlbPostRefillHits++;
    }
    return 0;
  };

  const makeImportsFor = (_name, getPrivMem) => ({
    kwfex_guest_mem: { memory },
    kwfex_guestva_raw: {
      page_slice_read_span:  (va, n, outPtr) => pageSlice(getPrivMem(), va, n, outPtr, false),
      page_slice_write_span: (va, n, outPtr) => pageSlice(getPrivMem(), va, n, outPtr, true),
      preflight_read_span:   (va, n) => preflight(va, n, false),
      preflight_write_span:  (va, n) => preflight(va, n, true),
    },
  });

  const syncBasesFromKernel = () => {
    const next = getBases();
    curRBase = next.tlbRBase;
    curWBase = next.tlbWBase;
    return next;
  };

  const bindAll = (opts = {}) => {
    syncBasesFromKernel();
    if (opts.asidId !== undefined) curAsid = BigInt(opts.asidId);
    bus.bindAll({ tlbRBase: curRBase, tlbWBase: curWBase, asidId: curAsid, ...opts });
  };

  const switchAsid = (nextAsidId) => {
    syncBasesFromKernel();
    curAsid = BigInt(nextAsidId);
    bus.switchAsid(curAsid, curRBase, curWBase);
  };

  const withAllBound = (fn, opts = {}) => {
    syncBasesFromKernel();
    if (opts.asidId !== undefined) curAsid = BigInt(opts.asidId);
    return bus.withAllBound(fn, { tlbRBase: curRBase, tlbWBase: curWBase, asidId: curAsid, ...opts });
  };

  const withAbi10Dispatch = (fn, opts = {}) => {
    stats.lastPfRestart = 0n;
    stats.lastFaultStatus = 0;
    stats.lastFaultRc = 0;
    syncBasesFromKernel();
    if (opts.asidId !== undefined) curAsid = BigInt(opts.asidId);
    return bus.withAllBound(() => {
      const value = fn();
      if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
        const st = kernel.kwfex_gva_last_status_v1() >>> 0;
        stats.pfRestarts++;
        stats.lastPfRestart = KWFEX_ABI10_PF_RESTART;
        stats.lastFaultStatus = st;
        stats.lastFaultRc = translateAbi10Status(st);
        return { ok: false, value, pfRestart: KWFEX_ABI10_PF_RESTART, status: st, rc: stats.lastFaultRc };
      }
      return { ok: true, value, pfRestart: 0n, status: 0, rc: 0 };
    }, { tlbRBase: curRBase, tlbWBase: curWBase, asidId: curAsid, ...opts });
  };

  let stickyDepth = 0;
  const withAbi10StickyDispatch = (fn, opts = {}) => {
    if (stickyDepth === 0) {
      stats.lastPfRestart = 0n;
      stats.lastFaultStatus = 0;
      stats.lastFaultRc = 0;
    }
    syncBasesFromKernel();
    if (opts.asidId !== undefined) curAsid = BigInt(opts.asidId);
    const nextGenOff = opts.genOff !== undefined ? BigInt(opts.genOff) : BigInt(genOff);
    const nextGenMode = opts.genMode !== undefined ? Number(opts.genMode) : Number(genMode);
    const nextTlbGen = opts.tlbGen !== undefined && opts.tlbGen !== null ? BigInt(opts.tlbGen) : null;
    bus.ensureBound(curAsid, curRBase, curWBase, BigInt(memory.buffer.byteLength), nextGenOff, nextGenMode, nextTlbGen);
    stickyDepth++;
    let value;
    try {
      value = fn();
    } catch (err) {
      bus.onFaultOrExitUnbind();
      throw err;
    } finally {
      stickyDepth--;
    }
    if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
      const st = kernel.kwfex_gva_last_status_v1() >>> 0;
      stats.pfRestarts++;
      stats.lastPfRestart = KWFEX_ABI10_PF_RESTART;
      stats.lastFaultStatus = st;
      stats.lastFaultRc = translateAbi10Status(st);
      bus.onFaultOrExitUnbind();
      return { ok: false, value, pfRestart: KWFEX_ABI10_PF_RESTART, status: st, rc: stats.lastFaultRc };
    }
    if (stats.lastFaultRc !== 0 || value === -5 || value === -6 || value === -1) {
      bus.onFaultOrExitUnbind();
      return { ok: false, value, pfRestart: stats.lastPfRestart, status: stats.lastFaultStatus, rc: stats.lastFaultRc || value };
    }
    return { ok: true, value, pfRestart: 0n, status: 0, rc: 0 };
  };

  const invalidateRange = (va, len) => {
    syncBasesFromKernel();
    bus.refiller.setBases(curRBase, curWBase);
    // Kernel owns C2 DTLB slots verbatim; broadcast invalidation across modules only.
    return bus.invalidateRange(va, len, { skipTlbUpdate: true });
  };

  const getFormattedModuleReport = (scratchPtr = 4200) => {
    const raw = bus.getModuleReport(scratchPtr);
    const out = {};
    for (const [name, info] of Object.entries(raw)) {
      out[name] = {
        tier: info.tier,
        asidInfoAbi: info.asidInfoAbi === null ? "n/a" : info.asidInfoAbi,
        asidSwitches: info.asidSwitches === null ? "n/a" : String(info.asidSwitches),
        dirtyEpoch: info.dirtyEpoch === null ? "n/a" : String(info.dirtyEpoch),
        victimHits: info.victimHits === null ? "n/a" : String(info.victimHits),
        genInvalidations: info.genInvalidations === null ? "n/a" : String(info.genInvalidations),
      };
    }
    return out;
  };

  const preflightSpan = (va, len, isWrite = false) => {
    syncBasesFromKernel();
    return preflight(va, len, Boolean(isWrite), true);
  };

  const validateRefillInvariants = () => {
    const violations = [];
    if (stats.dtlbPreRefillHits > 0) {
      violations.push(`unexpected_pre_refill_hits:${stats.dtlbPreRefillHits}`);
    }
    if (stats.refillPages > stats.refillCalls * maxBatch) {
      violations.push(`refill_pages_exceed_batch:${stats.refillPages}>${stats.refillCalls * maxBatch}`);
    }
    if (stats.lastFaultRc === -6 && stats.codeFlagRejects === 0) {
      violations.push("code_flag_rc_without_reject_counter");
    }
    const stickyRpf = (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
    if (stickyRpf && stats.lastPfRestart !== KWFEX_ABI10_PF_RESTART) {
      violations.push("unhandled_sticky_rpf");
    }
    return {
      ok: violations.length === 0,
      violations,
      maxBatchPages: maxBatch,
      refillCalls: stats.refillCalls,
      refillPages: stats.refillPages,
      hostPreflightHits: stats.hostPreflightHits,
      dtlbPreRefillHits: stats.dtlbPreRefillHits,
      dtlbPostRefillHits: stats.dtlbPostRefillHits,
      codeFlagRejects: stats.codeFlagRejects,
      cowRoRejects: stats.cowRoRejects,
      unmappedRejects: stats.unmappedRejects,
      pfRestarts: stats.pfRestarts,
      stickyRpf,
    };
  };

  const getBusTelemetrySchema = ({
    label = "v8_mock_tlb_only",
    liveLinuxIntegration = false,
    scratchPtr = 4200,
  } = {}) => ({
    schema: "kwfex.abi10-dtlb-bus.telemetry.v1",
    label,
    liveLinuxIntegration: Boolean(liveLinuxIntegration),
    moduleCount: bus.getBusStats().moduleCount,
    hostPageSliceCalls: stats.readSlices + stats.writeSlices,
    hostPreflightCalls: stats.preflightReads + stats.preflightWrites,
    hostPreflightHits: stats.hostPreflightHits,
    batchRefillCalls: stats.refillCalls,
    batchRefillPages: stats.refillPages,
    dtlbPreRefillHits: stats.dtlbPreRefillHits,
    dtlbPostRefillHits: stats.dtlbPostRefillHits,
    codeFlagBlocked: stats.codeFlagRejects,
    cowRoBlocked: stats.cowRoRejects,
    unmappedBlocked: stats.unmappedRejects,
    pfRestarts: stats.pfRestarts,
    lastPfRestart: stats.lastPfRestart.toString(),
    invariants: validateRefillInvariants(),
    modules: getFormattedModuleReport(scratchPtr),
  });

  const resetStats = () => {
    stats.readSlices = 0;
    stats.writeSlices = 0;
    stats.preflightReads = 0;
    stats.preflightWrites = 0;
    stats.hostPreflightHits = 0;
    stats.dtlbPreRefillHits = 0;
    stats.dtlbPostRefillHits = 0;
    stats.refillCalls = 0;
    stats.refillPages = 0;
    stats.codeFlagRejects = 0;
    stats.cowRoRejects = 0;
    stats.unmappedRejects = 0;
    stats.pfRestarts = 0;
    stats.lastPfRestart = 0n;
    stats.lastFaultStatus = 0;
    stats.lastFaultRc = 0;
    bus.resetStats();
  };

  return {
    bus,
    registerModule: bus.registerModule,
    unregisterModule: bus.unregisterModule,
    bindAll,
    unbindAll: bus.unbindAll,
    ensureBound: bus.ensureBound,
    onFaultOrExitUnbind: bus.onFaultOrExitUnbind,
    withAllBound,
    withAbi10Dispatch,
    withAbi10StickyDispatch,
    preflightSpan,
    validateRefillInvariants,
    getBusTelemetrySchema,
    switchAsid,
    bumpGen: bus.bumpGen,
    invalidateRange,
    makeImportsFor,
    getModuleReport: bus.getModuleReport,
    getFormattedModuleReport,
    getStickyStats: () => ({ ...bus.getStickyInfo(), stickyDepth }),
    getStats: () => ({ ...stats, moduleCount: bus.getBusStats().moduleCount }),
    resetStats,
  };
}

export const KWFEX_MODULE_ABI_PRESETS = Object.freeze({
  kwxc: Object.freeze({}),
  kpf1: Object.freeze({}),
  ktx2: Object.freeze({}),
  kdf2: Object.freeze({}),
  ktx1: Object.freeze({ genArg2: "memBytes", asidInfoBytes: 24 }),
  kad1: Object.freeze({ genArg2: "memBytes", asidInfoBytes: 24 }),
  kbt1: Object.freeze({ genArg2: "memBytes", asidInfoBytes: 24 }),
});

/**
 * Zero-boilerplate drop-in wrapper for `#124`/`#129`/`#130` `kwfex_mem1_runner.mjs`:
 * instantiates & registers all supplied WebAssembly modules on one shared ABI 10
 * DTLB v2 bus with automatic per-module ABI presets (`KWFEX_MODULE_ABI_PRESETS`).
 */
export function createAbi10CoarseAdapter({
  memory,
  kernel,
  cpu = 0,
  modules = {},
  genOff = 0n,
  genMode = 0,
  asidId = 1n,
  refillBatchPages = KWFEX_DTLB_BATCH_REFILL_PAGES,
}) {
  const adapter = createAbi10BusAdapter({ memory, kernel, cpu, genOff, genMode, asidId, refillBatchPages });
  const instances = {};
  for (const [name, spec] of Object.entries(modules)) {
    const isWrapped = spec && typeof spec === "object" && !(spec instanceof WebAssembly.Module) && spec.mod;
    const mod = isWrapped ? spec.mod : spec;
    const preset = KWFEX_MODULE_ABI_PRESETS[name.toLowerCase()] || {};
    const opts = isWrapped ? { ...preset, ...spec } : preset;
    let privMem = null;
    const inst = new WebAssembly.Instance(mod, adapter.makeImportsFor(name, () => privMem));
    privMem = inst.exports.memory;
    instances[name] = inst;
    adapter.registerModule(name, inst, opts);
  }
  return {
    adapter,
    instances,
    dispatch: (fn, opts) => adapter.withAbi10Dispatch(fn, opts),
    stickyDispatch: (fn, opts) => adapter.withAbi10StickyDispatch(fn, opts),
    preflightSpan: adapter.preflightSpan,
    validateRefillInvariants: adapter.validateRefillInvariants,
    getBusTelemetrySchema: adapter.getBusTelemetrySchema,
    switchAsid: adapter.switchAsid,
    invalidateRange: adapter.invalidateRange,
    ensureBound: adapter.ensureBound,
    onFaultOrExitUnbind: adapter.onFaultOrExitUnbind,
    unbindAll: adapter.unbindAll,
    getStickyStats: adapter.getStickyStats,
    getStats: adapter.getStats,
    getModuleReport: adapter.getModuleReport,
    getFormattedModuleReport: adapter.getFormattedModuleReport,
  };
}
