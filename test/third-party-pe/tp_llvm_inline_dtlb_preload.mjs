// SPDX-License-Identifier: MIT
/*
 * Self-contained Node --import preload bridging Wine 11.0 M1 `primitive_funcs`
 * vtable requests ("WVTBL888" / "KPF1" 192 B) onto PR #126's inline-DTLB
 * `wine-kpf1-mem1-inline-dtlb*.wasm` (5 imports, zero env/wasi), with
 * feature-detected `kwfex_mem1_bind_dtlb` and strict try/finally unbinding.
 *
 * Strictly isolated under `test/third-party-pe/` for PR #129.
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { performance } from "node:perf_hooks";

const KWFEX_WINE_C2_VTABLE_MAGIC_A0 = 0x575654424c383838n; // "WVTBL888"
const KWFEX_WINE_BLEND_ERR_GUEST_FAULT = 3;
const KWFEX_WINE_BLEND_ERR_INVALID_ARG = -2;
const PAGE_BYTES = 4096;
const PAGE_BYTES_BIG = 4096n;
const PAGE_MASK_BIG = 4095n;
const DTLB_MASK_BIG = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const MAX_DIRECT_SLICE_BYTES = 131072;
const MAX_BATCH_REFILL_PAGES = 32;
const REQ_OFF = 4096;
const STATUS_OFF = 4304;
const DTLB_STATS_OFF = 4352;

const wasmPath = process.env.KWFEX_LLVM_MEM1_WASM ? resolve(process.env.KWFEX_LLVM_MEM1_WASM) : null;
assert.ok(wasmPath, "KWFEX_LLVM_MEM1_WASM is required");
const wasmBytes = readFileSync(wasmPath);
const llvmMod = new WebAssembly.Module(wasmBytes);
const imps = WebAssembly.Module.imports(llvmMod);
assert.equal(imps.length, 5, `expected 5 imports on ${wasmPath}, got ${imps.length}`);
for (const imp of imps) {
  if (imp.module !== "kwfex_guest_mem" && imp.module !== "kwfex_guestva_raw") {
    throw new Error(`forbidden import on ${wasmPath}: ${imp.module}.${imp.name}`);
  }
}

const u64 = (v) => BigInt.asUintN(64, typeof v === "bigint" ? v : BigInt(v));

let layoutVerifiedKernel = null;
let layoutOk = false;
function validateC2DtlbLayout(kernel) {
  if (
    typeof kernel.kwfex_inline_layout_value_v1 !== "function" ||
    typeof kernel.kwfex_inline_binding_allowed_v1 !== "function" ||
    typeof kernel.kwfex_inline_tlb_read_base_v1 !== "function" ||
    typeof kernel.kwfex_inline_tlb_write_base_v1 !== "function"
  ) {
    return false;
  }
  return (
    u64(kernel.kwfex_inline_layout_value_v1(7)) === 16n &&
    u64(kernel.kwfex_inline_layout_value_v1(8)) === 0n &&
    u64(kernel.kwfex_inline_layout_value_v1(9)) === 8n &&
    u64(kernel.kwfex_inline_layout_value_v1(10)) === 16384n &&
    u64(kernel.kwfex_inline_layout_value_v1(11)) === INVALID_TAG &&
    u64(kernel.kwfex_inline_layout_value_v1(12)) === CODE_FLAG &&
    u64(kernel.kwfex_inline_layout_value_v1(13)) === 12n &&
    u64(kernel.kwfex_inline_layout_value_v1(14)) === 10n
  );
}

let cachedGuestBuf = null;
let cachedGuestDv = null;
let cachedGuestU8 = null;
function ensureGuestViews(buf) {
  if (buf !== cachedGuestBuf) {
    cachedGuestBuf = buf;
    cachedGuestDv = new DataView(buf);
    cachedGuestU8 = new Uint8Array(buf);
  }
}

let boundInst = null;
let boundMemory = null;
let cachedPrivBuf = null;
let cachedPrivDv = null;
let cachedPrivU8 = null;
let active = null;

const stats = {
  calls: 0,
  commits: 0,
  preAcceptFallbacks: 0,
  pageFaultUnwinds: 0,
  totalDispatchMs: 0,
  wasmMs: 0,
  inlineDtlbExported: false,
  inlineDtlbV2Exported: false,
  inlineDtlbStatsExported: false,
  inlineDtlbBoundCalls: 0,
  inlineDtlbV2BoundCalls: 0,
  inlineDtlbFallbackCalls: 0,
  asidSwitches: 0,
  inlineDtlbHits: 0,
  inlineDtlbCoalescedPages: 0,
  inlineDtlbMisses: 0,
  inlineDtlbCodeFlagAborts: 0,
  inlineDtlbUnboundCalls: 0,
  hostPageSliceCalls: 0,
  preflightReadCalls: 0,
  preflightWriteCalls: 0,
  dtlbFastSliceHits: 0,
  dtlbPreRefillHits: 0,
  dtlbPostRefillHits: 0,
  dtlbSlowFallbacks: 0,
  batchRefillCalls: 0,
  batchRefillPages: 0,
  codeFlagDirectWriteViolations: 0,
  copyB: 0,
  pixelStagingBytes: 0,
  metadataCopyBytes: 0,
};

function lookupDtlbPage(dv, bufLen, tlbBase, pageBase, isWrite) {
  const vpn = pageBase >> 12n;
  const slot = Number(vpn & DTLB_MASK_BIG);
  const entryOff = tlbBase + slot * 16;
  if (entryOff < 0 || entryOff + 16 > bufLen) return { hit: false, faultCode: 0 };
  const tag = dv.getBigUint64(entryOff, true);
  if (isWrite && tag === (vpn | CODE_FLAG)) return { hit: false, faultCode: -6 };
  if (tag !== vpn) return { hit: false, faultCode: 0 };
  const add = dv.getBigUint64(entryOff + 8, true);
  const hostPageOff = Number(BigInt.asUintN(64, pageBase + add));
  if (!Number.isSafeInteger(hostPageOff) || hostPageOff < 0 || hostPageOff + PAGE_BYTES > bufLen) {
    return { hit: false, faultCode: 0 };
  }
  return { hit: true, hostPageOff };
}

function resolveDirectSlice(ctx, va, maxBytes, isWrite) {
  const tlbBase = isWrite ? ctx.tlbWBase : ctx.tlbRBase;
  if (tlbBase < 0) return { hit: false, faultCode: 0 };
  const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
  if (nMax === 0) return { hit: true, hostOff: 0, len: 0 };
  const addr = u64(va);
  const pageBase0 = addr & ~PAGE_MASK_BIG;
  const pageOff0 = Number(addr & PAGE_MASK_BIG);
  const first = lookupDtlbPage(ctx.dv, ctx.bufLen, tlbBase, pageBase0, isWrite);
  if (!first.hit) return first;
  const hostOff0 = first.hostPageOff + pageOff0;
  let total = Math.min(PAGE_BYTES - pageOff0, nMax);
  let nextPageBase = pageBase0 + PAGE_BYTES_BIG;
  let expectedHostPageOff = first.hostPageOff + PAGE_BYTES;
  while (total < nMax) {
    const next = lookupDtlbPage(ctx.dv, ctx.bufLen, tlbBase, nextPageBase, isWrite);
    if (!next.hit || next.hostPageOff !== expectedHostPageOff) break;
    total = Math.min(total + PAGE_BYTES, nMax);
    nextPageBase += PAGE_BYTES_BIG;
    expectedHostPageOff += PAGE_BYTES;
  }
  return { hit: true, hostOff: hostOff0, len: total };
}

function ensurePrivViews(privMem) {
  const buf = privMem.buffer;
  if (buf !== cachedPrivBuf) {
    cachedPrivBuf = buf;
    cachedPrivDv = new DataView(buf);
    cachedPrivU8 = new Uint8Array(buf);
  }
}

function ensureInst(memory) {
  if (boundInst && boundMemory === memory) return boundInst;
  let instRef = null;
  const imports = {
    kwfex_guest_mem: { memory },
    kwfex_guestva_raw: {
      page_slice_read_span: (va, maxBytes, outOffPtr) => {
        stats.hostPageSliceCalls++;
        const { kernel, cpu, ctx } = active;
        const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
        if (nMax === 0) return 0;
        if (ctx) {
          const baseVa = u64(va);
          let res = resolveDirectSlice(ctx, baseVa, nMax, false);
          let refilled = false;
          if (!res.hit) {
            refilled = true;
            const firstPage = baseVa & ~PAGE_MASK_BIG;
            const endPage = (baseVa + BigInt(nMax - 1)) & ~PAGE_MASK_BIG;
            const maxPages = Math.min(MAX_BATCH_REFILL_PAGES, Number((endPage - firstPage) >> 12n) + 1);
            stats.batchRefillCalls++;
            let tailStopped = false;
            for (let p = 0; p < maxPages; p++) {
              const pAddr = firstPage + BigInt(p) * PAGE_BYTES_BIG;
              if (lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbRBase, pAddr, false).hit) break;
              kernel.kwfex_gva_load_u8_v1(cpu, p === 0 ? baseVa : pAddr);
              stats.batchRefillPages++;
              const st = kernel.kwfex_gva_last_status_v1() >>> 0;
              const rpf = typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                          (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
              if (st !== 0 || rpf) {
                if (p > 0) tailStopped = true;
                break;
              }
            }
            if (tailStopped) kernel.kwfex_gva_load_u8_v1(cpu, baseVa);
            res = resolveDirectSlice(ctx, baseVa, nMax, false);
          }
          if (res.hit) {
            ensurePrivViews(instRef.exports.memory);
            cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
            stats.dtlbFastSliceHits++;
            if (refilled) stats.dtlbPostRefillHits++;
            else stats.dtlbPreRefillHits++;
            return res.len;
          }
        }
        stats.dtlbSlowFallbacks++;
        return -1;
      },
      page_slice_write_span: (va, maxBytes, outOffPtr) => {
        stats.hostPageSliceCalls++;
        const { kernel, cpu, ctx } = active;
        const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
        if (nMax === 0) return 0;
        const dstVa = u64(va);
        if (ctx) {
          let res = resolveDirectSlice(ctx, dstVa, nMax, true);
          if (res.faultCode === -6) { stats.dtlbSlowFallbacks++; return -6; }
          let refilled = false;
          if (!res.hit) {
            refilled = true;
            const firstPage = dstVa & ~PAGE_MASK_BIG;
            const endPage = (dstVa + BigInt(nMax - 1)) & ~PAGE_MASK_BIG;
            const maxPages = Math.min(MAX_BATCH_REFILL_PAGES, Number((endPage - firstPage) >> 12n) + 1);
            stats.batchRefillCalls++;
            let tailStopped = false;
            for (let p = 0; p < maxPages; p++) {
              const pAddr = firstPage + BigInt(p) * PAGE_BYTES_BIG;
              const probe = lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbWBase, pAddr, true);
              if (probe.faultCode === -6) {
                if (p === 0) { stats.dtlbSlowFallbacks++; return -6; }
                break;
              }
              if (probe.hit) break;
              const qVa = p === 0 ? dstVa : pAddr;
              const qOff = Number(qVa & PAGE_MASK_BIG);
              const qLen = Math.min(nMax - (p === 0 ? 0 : Number(pAddr - dstVa)), PAGE_BYTES - qOff);
              const cst = kernel.kwfex_gva_check_write_v1(cpu, qVa, Math.max(1, qLen)) >>> 0;
              stats.batchRefillPages++;
              if (cst !== 0) {
                if (p === 0) {
                  stats.dtlbSlowFallbacks++;
                  return cst === 2 ? -6 : cst === 5 ? -5 : -1;
                }
                tailStopped = true;
                break;
              }
              if (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                  (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
                if (p > 0) tailStopped = true;
                break;
              }
            }
            if (tailStopped) kernel.kwfex_gva_check_write_v1(cpu, dstVa, 1);
            res = resolveDirectSlice(ctx, dstVa, nMax, true);
          }
          if (res.faultCode === -6) { stats.dtlbSlowFallbacks++; return -6; }
          if (res.hit) {
            ensurePrivViews(instRef.exports.memory);
            cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
            stats.dtlbFastSliceHits++;
            if (refilled) stats.dtlbPostRefillHits++;
            else stats.dtlbPreRefillHits++;
            return res.len;
          }
        }
        stats.dtlbSlowFallbacks++;
        return -1;
      },
      preflight_read_span: (va, len) => {
        stats.preflightReadCalls++;
        const { kernel, cpu, ctx } = active;
        const n = Number(len);
        if (n <= 0) return 0;
        const base = u64(va);
        for (let off = 0; off < n; off += PAGE_BYTES) {
          const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
          if (ctx && lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbRBase, pAddr, false).hit) continue;
          kernel.kwfex_gva_load_u8_v1(cpu, base + BigInt(off));
          if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
        }
        if ((n - 1) % PAGE_BYTES !== 0) {
          const lastAddr = base + BigInt(n - 1);
          if (!(ctx && lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbRBase, lastAddr & ~PAGE_MASK_BIG, false).hit)) {
            kernel.kwfex_gva_load_u8_v1(cpu, lastAddr);
            if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
          }
        }
        return 0;
      },
      preflight_write_span: (va, len) => {
        stats.preflightWriteCalls++;
        const { kernel, cpu, ctx } = active;
        const n = Number(len);
        if (n <= 0) return 0;
        const base = u64(va);
        for (let off = 0; off < n; off += PAGE_BYTES) {
          const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
          if (ctx) {
            const res = lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbWBase, pAddr, true);
            if (res.faultCode === -6) return -6;
            if (res.hit) continue;
          }
          const st = kernel.kwfex_gva_check_write_v1(cpu, base + BigInt(off), Math.min(PAGE_BYTES, n - off)) >>> 0;
          if (st !== 0) return st === 2 ? -6 : st === 5 ? -5 : -1;
        }
        if ((n - 1) % PAGE_BYTES !== 0) {
          const lastAddr = base + BigInt(n - 1);
          let lastOk = false;
          if (ctx) {
            const res = lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbWBase, lastAddr & ~PAGE_MASK_BIG, true);
            if (res.faultCode === -6) return -6;
            lastOk = res.hit;
          }
          if (!lastOk) {
            const st = kernel.kwfex_gva_check_write_v1(cpu, lastAddr, 1) >>> 0;
            if (st !== 0) return st === 2 ? -6 : st === 5 ? -5 : -1;
          }
        }
        return 0;
      },
    },
  };
  instRef = new WebAssembly.Instance(llvmMod, imports);
  boundInst = instRef;
  boundMemory = memory;
  cachedPrivBuf = null;
  stats.inlineDtlbExported = typeof instRef.exports.kwfex_mem1_bind_dtlb === "function";
  stats.inlineDtlbV2Exported = typeof instRef.exports.kwfex_mem1_bind_dtlb_v2 === "function";
  stats.inlineDtlbStatsExported = typeof instRef.exports.kwfex_mem1_dtlb_get_stats === "function";
  return instRef;
}

const asidByBases = new Map();
let nextAsid = 1n;
let lastAsid = 0n;
function resolveAsid(rBase, wBase) {
  const key = `${rBase}:${wBase}`;
  let id = asidByBases.get(key);
  if (id === undefined) {
    id = nextAsid++;
    asidByBases.set(key, id);
  }
  if (lastAsid !== 0n && lastAsid !== id) {
    stats.asidSwitches++;
  }
  lastAsid = id;
  return id;
}

function getFastCtx(kernel, memory, cpu) {
  if (kernel !== layoutVerifiedKernel) {
    layoutVerifiedKernel = kernel;
    layoutOk = validateC2DtlbLayout(kernel);
  }
  if (!layoutOk) return null;
  if ((kernel.kwfex_inline_binding_allowed_v1(cpu) >>> 0) !== 1) return null;
  ensureGuestViews(memory.buffer);
  const rBase = Number(u64(kernel.kwfex_inline_tlb_read_base_v1(cpu)));
  const wBase = Number(u64(kernel.kwfex_inline_tlb_write_base_v1(cpu)));
  if (!Number.isSafeInteger(rBase) || rBase < 0 || !Number.isSafeInteger(wBase) || wBase < 0) return null;
  return { dv: cachedGuestDv, bufLen: cachedGuestBuf.byteLength, tlbRBase: rBase, tlbWBase: wBase };
}

function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
  void op; void a2; void a3; void a4; void a5; void resultVa;
  if (u64(a0) !== KWFEX_WINE_C2_VTABLE_MAGIC_A0) {
    stats.preAcceptFallbacks++;
    return BigInt(KWFEX_WINE_BLEND_ERR_INVALID_ARG);
  }
  const t0 = performance.now();
  stats.calls++;
  const stage = BigInt(kernel.kwfex_gva_external_stage_v1());
  const st = kernel.kwfex_gva_copy_from_v1(cpu, u64(a1), 192, stage) >>> 0;
  if (st !== 0) {
    if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
      stats.pageFaultUnwinds++;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
    stats.preAcceptFallbacks++;
    return BigInt(1);
  }
  stats.metadataCopyBytes += 192;

  const ctx = getFastCtx(kernel, memory, cpu);
  const inst = ensureInst(memory);
  const ex = inst.exports;
  ensurePrivViews(ex.memory);
  ensureGuestViews(memory.buffer);
  const stageOff = Number(stage);
  cachedPrivU8.set(cachedGuestU8.subarray(stageOff, stageOff + 192), REQ_OFF);
  cachedPrivDv.setInt32(STATUS_OFF, 0x7fffffff, true);

  const bindFnV2 = typeof ex.kwfex_mem1_bind_dtlb_v2 === "function" ? ex.kwfex_mem1_bind_dtlb_v2 : null;
  const bindFn = typeof ex.kwfex_mem1_bind_dtlb === "function" ? ex.kwfex_mem1_bind_dtlb : null;
  const canBindV2 = Boolean(bindFnV2 && ctx);
  const canBind = Boolean((bindFnV2 || bindFn) && ctx);
  const asidId = canBindV2 ? resolveAsid(ctx.tlbRBase, ctx.tlbWBase) : 0n;
  active = { kernel, cpu, ctx };
  const tw0 = performance.now();
  let ret;
  try {
    if (canBindV2) {
      bindFnV2(BigInt(ctx.tlbRBase), BigInt(ctx.tlbWBase), BigInt(ctx.bufLen), asidId);
      stats.inlineDtlbBoundCalls++;
      stats.inlineDtlbV2BoundCalls++;
    } else if (canBind) {
      bindFn(BigInt(ctx.tlbRBase), BigInt(ctx.tlbWBase), BigInt(ctx.bufLen));
      stats.inlineDtlbBoundCalls++;
    } else {
      stats.inlineDtlbFallbackCalls++;
    }
    ret = ex.kwfex_mem1_dispatch_v1(BigInt(REQ_OFF), BigInt(STATUS_OFF)) | 0;
  } finally {
    if (canBindV2) {
      bindFnV2(0n, 0n, 0n, asidId);
    } else if (canBind) {
      bindFn(0n, 0n, 0n);
    }
    active = null;
  }
  const tw1 = performance.now();
  stats.wasmMs += tw1 - tw0;
  ensurePrivViews(ex.memory);
  if (typeof ex.kwfex_mem1_dtlb_get_stats === "function") {
    ex.kwfex_mem1_dtlb_get_stats(DTLB_STATS_OFF);
    stats.inlineDtlbHits = Number(cachedPrivDv.getBigUint64(DTLB_STATS_OFF + 0, true));
    stats.inlineDtlbCoalescedPages = Number(cachedPrivDv.getBigUint64(DTLB_STATS_OFF + 8, true));
    stats.inlineDtlbMisses = Number(cachedPrivDv.getBigUint64(DTLB_STATS_OFF + 16, true));
    stats.inlineDtlbCodeFlagAborts = Number(cachedPrivDv.getBigUint64(DTLB_STATS_OFF + 24, true));
    stats.inlineDtlbUnboundCalls = Number(cachedPrivDv.getBigUint64(DTLB_STATS_OFF + 32, true));
  }
  const finalStatus = ret === 0 ? 0 : (cachedPrivDv.getInt32(STATUS_OFF, true) | 0);
  stats.totalDispatchMs += tw1 - t0;

  if (finalStatus < 0 && (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
    stats.pageFaultUnwinds++;
    return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
  }
  if (finalStatus === 0) stats.commits++;
  else if (finalStatus === 1 || finalStatus === 2) stats.preAcceptFallbacks++;
  return BigInt(finalStatus >>> 0);
}

function buildReport(label) {
  const totalSlices = stats.dtlbFastSliceHits + stats.dtlbSlowFallbacks;
  return {
    schema: "kwfex.third_party_pe.llvm_inline_dtlb.stats.v1",
    label,
    wasmPath,
    contract: "KPF1 192B -> kwfex_mem1_dispatch_v1 + kwfex_mem1_bind_dtlb (PR #126)",
    calls: stats.calls,
    commits: stats.commits,
    preAcceptFallbacks: stats.preAcceptFallbacks,
    pageFaultUnwinds: stats.pageFaultUnwinds,
    totalDispatchMs: Number(stats.totalDispatchMs.toFixed(4)),
    wasmMs: Number(stats.wasmMs.toFixed(4)),
    inlineDtlbExported: stats.inlineDtlbExported,
    inlineDtlbV2Exported: stats.inlineDtlbV2Exported,
    dtlbTier: stats.inlineDtlbV2Exported ? "v2" : stats.inlineDtlbExported ? "v1" : "none",
    inlineDtlbStatsExported: stats.inlineDtlbStatsExported,
    inlineDtlbBoundCalls: stats.inlineDtlbBoundCalls,
    inlineDtlbV2BoundCalls: stats.inlineDtlbV2Exported ? stats.inlineDtlbV2BoundCalls : null,
    inlineDtlbFallbackCalls: stats.inlineDtlbFallbackCalls,
    asidSwitches: stats.inlineDtlbV2Exported ? stats.asidSwitches : null,
    inlineDtlbHits: stats.inlineDtlbStatsExported ? stats.inlineDtlbHits : null,
    inlineDtlbCoalescedPages: stats.inlineDtlbStatsExported ? stats.inlineDtlbCoalescedPages : null,
    inlineDtlbMisses: stats.inlineDtlbStatsExported ? stats.inlineDtlbMisses : null,
    inlineDtlbCodeFlagAborts: stats.inlineDtlbStatsExported ? stats.inlineDtlbCodeFlagAborts : null,
    inlineDtlbUnboundCalls: stats.inlineDtlbStatsExported ? stats.inlineDtlbUnboundCalls : null,
    hostPageSliceCalls: stats.hostPageSliceCalls,
    preflightReadCalls: stats.preflightReadCalls,
    preflightWriteCalls: stats.preflightWriteCalls,
    dtlbFastSliceHits: stats.dtlbFastSliceHits,
    dtlbPreRefillHits: stats.dtlbPreRefillHits,
    dtlbPostRefillHits: stats.dtlbPostRefillHits,
    dtlbSlowFallbacks: stats.dtlbSlowFallbacks,
    batchRefillCalls: stats.batchRefillCalls,
    batchRefillPages: stats.batchRefillPages,
    refillBatchSize: MAX_BATCH_REFILL_PAGES,
    dtlbHitRatePct: totalSlices > 0 ? Number(((stats.dtlbFastSliceHits * 100.0) / totalSlices).toFixed(2)) : 0,
    codeFlagDirectWriteViolations: stats.codeFlagDirectWriteViolations,
    copyB: 0,
    copyAccounting: {
      pixelStagingBytes: 0,
      metadataCopyBytes: stats.metadataCopyBytes,
      totalHostCopiedBytes: stats.metadataCopyBytes,
    },
  };
}

globalThis.__kwfexFastmemHost = {
  dispatch,
  setAutoSplitOnFirstBlend: () => {},
  snapshotAndReset: (label, path) => {
    if (path) {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, `${JSON.stringify(buildReport(label), null, 2)}\n`);
    }
    if (boundInst && typeof boundInst.exports.kwfex_mem1_dtlb_reset_stats === "function") {
      boundInst.exports.kwfex_mem1_dtlb_reset_stats();
    }
    stats.calls = 0;
    stats.commits = 0;
    stats.preAcceptFallbacks = 0;
    stats.pageFaultUnwinds = 0;
    stats.totalDispatchMs = 0;
    stats.wasmMs = 0;
    stats.inlineDtlbBoundCalls = 0;
    stats.inlineDtlbV2BoundCalls = 0;
    stats.inlineDtlbFallbackCalls = 0;
    stats.asidSwitches = 0;
    stats.inlineDtlbHits = 0;
    stats.inlineDtlbCoalescedPages = 0;
    stats.inlineDtlbMisses = 0;
    stats.inlineDtlbCodeFlagAborts = 0;
    stats.inlineDtlbUnboundCalls = 0;
    stats.hostPageSliceCalls = 0;
    stats.preflightReadCalls = 0;
    stats.preflightWriteCalls = 0;
    stats.dtlbFastSliceHits = 0;
    stats.dtlbPreRefillHits = 0;
    stats.dtlbPostRefillHits = 0;
    stats.dtlbSlowFallbacks = 0;
    stats.batchRefillCalls = 0;
    stats.batchRefillPages = 0;
    stats.codeFlagDirectWriteViolations = 0;
    stats.metadataCopyBytes = 0;
  },
};
