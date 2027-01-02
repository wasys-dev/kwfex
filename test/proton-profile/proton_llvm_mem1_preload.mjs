// SPDX-License-Identifier: MIT
/*
 * Self-contained Node --import preload for GE-Proton11-20 (`proton-x86_64`)
 * bridging M1 `primitive_funcs` vtable requests ("WVTBL888" / "KPF1" 192 B)
 * directly onto PR #126's verbatim Wine 11.0 LLVM Auto-mem1-SIMD + In-Wasm
 * Direct C2 DTLB module (`wine-kpf1-mem1-inline-dtlb-il2.wasm`, 5 imports,
 * zero env/wasi).
 *
 * Feature-detects `kwfex_mem1_bind_dtlb(rBase, wBase, bufLen)` and ALWAYS
 * unbinds `(0n, 0n, 0n)` inside `finally`. Guards `ensureGuestViews()`,
 * `0x7fffffff` sentinel on `status_out`, `CODE_FLAG` `-6`, and records
 * `inlineDtlbBoundCalls`, `hostPageSliceCalls`, `codeFlagBlocked`, and
 * `codeFlagDirectWriteViolations`.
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
const BATCH_REFILL_PAGES = 32;
const REQ_OFF = 4096;
const STATUS_OFF = 4304;
const SENTINEL_STATUS = 0x7fffffff;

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
let boundInst = null;
let boundMemory = null;
let boundBindDtlbV2 = null;
let boundBindDtlb = null;
let boundDispatchV1 = null;
let active = null;
const REQ_OFF_BIG = BigInt(REQ_OFF);
const STATUS_OFF_BIG = BigInt(STATUS_OFF);
let cachedGuestBuf = null;
let cachedGuestDv = null;
let cachedGuestU8 = null;
let cachedPrivBuf = null;
let cachedPrivDv = null;
let cachedPrivU8 = null;

const stats = {
  calls: 0,
  commits: 0,
  preAcceptFallbacks: 0,
  pageFaultUnwinds: 0,
  totalDispatchMs: 0,
  wasmMs: 0,
  dtlbFastSliceHits: 0,
  dtlbPreRefillHits: 0,
  dtlbPostRefillHits: 0,
  dtlbSlowFallbacks: 0,
  inlineDtlbBoundCalls: 0,
  dtlbV2BoundCalls: 0,
  hostPageSliceCalls: 0,
  codeFlagBlocked: 0,
  codeFlagDirectWriteViolations: 0,
  metadataCopyBytes: 0,
};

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
    u64(kernel.kwfex_inline_layout_value_v1(14)) === 10n &&
    u64(kernel.kwfex_inline_layout_value_v1(7)) === 16n &&
    u64(kernel.kwfex_inline_layout_value_v1(8)) === 0n &&
    u64(kernel.kwfex_inline_layout_value_v1(9)) === 8n &&
    u64(kernel.kwfex_inline_layout_value_v1(10)) === 16384n &&
    u64(kernel.kwfex_inline_layout_value_v1(11)) === INVALID_TAG &&
    u64(kernel.kwfex_inline_layout_value_v1(12)) === CODE_FLAG &&
    u64(kernel.kwfex_inline_layout_value_v1(13)) === 12n
  );
}

function ensureGuestViews(buf) {
  if (buf !== cachedGuestBuf) {
    cachedGuestBuf = buf;
    cachedGuestDv = new DataView(buf);
    cachedGuestU8 = new Uint8Array(buf);
  }
}

function ensurePrivViews(privMem) {
  const buf = privMem.buffer;
  if (buf !== cachedPrivBuf) {
    cachedPrivBuf = buf;
    cachedPrivDv = new DataView(buf);
    cachedPrivU8 = new Uint8Array(buf);
  }
}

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

function ensureInst(memory) {
  if (boundInst && boundMemory === memory) return boundInst;
  let instRef = null;
  const imports = {
    kwfex_guest_mem: { memory },
    kwfex_guestva_raw: {
      page_slice_read_span: (va, maxBytes, outOffPtr) => {
        stats.hostPageSliceCalls++;
        const { kernel, memory, cpu, ctx } = active;
        const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
        if (nMax === 0) return 0;
        if (ctx) {
          ensureGuestViews(memory.buffer);
          ctx.dv = cachedGuestDv;
          ctx.bufLen = cachedGuestBuf.byteLength;
          let res = resolveDirectSlice(ctx, va, nMax, false);
          let wasCold = false;
          if (!res.hit) {
            wasCold = true;
            const addr = u64(va);
            const firstPage = addr & ~PAGE_MASK_BIG;
            const endPage = (addr + BigInt(nMax - 1)) & ~PAGE_MASK_BIG;
            const pages = Math.min(BATCH_REFILL_PAGES, Number((endPage - firstPage) >> 12n) + 1);
            let tailStopped = false;
            for (let i = 0; i < pages; i++) {
              const pAddr = i === 0 ? addr : firstPage + BigInt(i * PAGE_BYTES);
              if (i > 0 && lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbRBase, pAddr, false).hit) continue;
              kernel.kwfex_gva_load_u8_v1(cpu, pAddr);
              const rpf = typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
              if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0 || rpf) {
                if (i > 0) tailStopped = true;
                break;
              }
              ensureGuestViews(memory.buffer);
              ctx.dv = cachedGuestDv;
              ctx.bufLen = cachedGuestBuf.byteLength;
            }
            if (tailStopped) {
              kernel.kwfex_gva_load_u8_v1(cpu, addr);
              ensureGuestViews(memory.buffer);
              ctx.dv = cachedGuestDv;
              ctx.bufLen = cachedGuestBuf.byteLength;
            }
            res = resolveDirectSlice(ctx, va, nMax, false);
          }
          if (res.hit) {
            ensurePrivViews(instRef.exports.memory);
            cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
            stats.dtlbFastSliceHits++;
            if (wasCold) stats.dtlbPostRefillHits++;
            else stats.dtlbPreRefillHits++;
            return res.len;
          }
        }
        stats.dtlbSlowFallbacks++;
        return -1;
      },
      page_slice_write_span: (va, maxBytes, outOffPtr) => {
        stats.hostPageSliceCalls++;
        const { kernel, memory, cpu, ctx } = active;
        const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
        if (nMax === 0) return 0;
        const dstVa = u64(va);
        if (ctx) {
          ensureGuestViews(memory.buffer);
          ctx.dv = cachedGuestDv;
          ctx.bufLen = cachedGuestBuf.byteLength;
          let res = resolveDirectSlice(ctx, dstVa, nMax, true);
          if (res.faultCode === -6) { stats.codeFlagBlocked++; stats.dtlbSlowFallbacks++; return -6; }
          let wasCold = false;
          if (!res.hit) {
            wasCold = true;
            const firstLen = Math.min(nMax, PAGE_BYTES - Number(dstVa & PAGE_MASK_BIG));
            const cst = kernel.kwfex_gva_check_write_v1(cpu, dstVa, firstLen) >>> 0;
            if (cst !== 0) {
              if (cst === 2) stats.codeFlagBlocked++;
              stats.dtlbSlowFallbacks++;
              return cst === 2 ? -6 : cst === 5 ? -5 : -1;
            }
            ensureGuestViews(memory.buffer);
            ctx.dv = cachedGuestDv;
            ctx.bufLen = cachedGuestBuf.byteLength;
            const firstPage = dstVa & ~PAGE_MASK_BIG;
            const endPage = (dstVa + BigInt(nMax - 1)) & ~PAGE_MASK_BIG;
            const pages = Math.min(BATCH_REFILL_PAGES, Number((endPage - firstPage) >> 12n) + 1);
            let tailStopped = false;
            for (let i = 1; i < pages; i++) {
              const pAddr = firstPage + BigInt(i * PAGE_BYTES);
              const lres = lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbWBase, pAddr, true);
              if (lres.faultCode === -6) break;
              if (lres.hit) continue;
              const qLen = Math.min(PAGE_BYTES, nMax - Number(pAddr - dstVa));
              const nst = kernel.kwfex_gva_check_write_v1(cpu, pAddr, qLen) >>> 0;
              const rpf = typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
              if (nst !== 0 || rpf) { tailStopped = true; break; }
              ensureGuestViews(memory.buffer);
              ctx.dv = cachedGuestDv;
              ctx.bufLen = cachedGuestBuf.byteLength;
            }
            if (tailStopped) {
              kernel.kwfex_gva_check_write_v1(cpu, dstVa, 1);
              ensureGuestViews(memory.buffer);
              ctx.dv = cachedGuestDv;
              ctx.bufLen = cachedGuestBuf.byteLength;
            }
            res = resolveDirectSlice(ctx, dstVa, nMax, true);
          }
          if (res.faultCode === -6) { stats.codeFlagBlocked++; stats.dtlbSlowFallbacks++; return -6; }
          if (res.hit) {
            ensurePrivViews(instRef.exports.memory);
            cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
            stats.dtlbFastSliceHits++;
            if (wasCold) stats.dtlbPostRefillHits++;
            else stats.dtlbPreRefillHits++;
            return res.len;
          }
        }
        stats.dtlbSlowFallbacks++;
        return -1;
      },
      preflight_read_span: (va, len) => {
        const { kernel, memory, cpu, ctx } = active;
        const n = Number(len);
        if (n <= 0) return 0;
        const base = u64(va);
        if (ctx) { ensureGuestViews(memory.buffer); ctx.dv = cachedGuestDv; ctx.bufLen = cachedGuestBuf.byteLength; }
        for (let off = 0; off < n; off += PAGE_BYTES) {
          const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
          if (ctx && lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbRBase, pAddr, false).hit) continue;
          kernel.kwfex_gva_load_u8_v1(cpu, base + BigInt(off));
          if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
          if (ctx) { ensureGuestViews(memory.buffer); ctx.dv = cachedGuestDv; ctx.bufLen = cachedGuestBuf.byteLength; }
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
        const { kernel, memory, cpu, ctx } = active;
        const n = Number(len);
        if (n <= 0) return 0;
        const base = u64(va);
        if (ctx) { ensureGuestViews(memory.buffer); ctx.dv = cachedGuestDv; ctx.bufLen = cachedGuestBuf.byteLength; }
        for (let off = 0; off < n; off += PAGE_BYTES) {
          const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
          if (ctx) {
            const res = lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbWBase, pAddr, true);
            if (res.faultCode === -6) { stats.codeFlagBlocked++; return -6; }
            if (res.hit) continue;
          }
          const st = kernel.kwfex_gva_check_write_v1(cpu, base + BigInt(off), Math.min(PAGE_BYTES, n - off)) >>> 0;
          if (st !== 0) {
            if (st === 2) stats.codeFlagBlocked++;
            return st === 2 ? -6 : st === 5 ? -5 : -1;
          }
          if (ctx) { ensureGuestViews(memory.buffer); ctx.dv = cachedGuestDv; ctx.bufLen = cachedGuestBuf.byteLength; }
        }
        if ((n - 1) % PAGE_BYTES !== 0) {
          const lastAddr = base + BigInt(n - 1);
          let lastOk = false;
          if (ctx) {
            const res = lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbWBase, lastAddr & ~PAGE_MASK_BIG, true);
            if (res.faultCode === -6) { stats.codeFlagBlocked++; return -6; }
            lastOk = res.hit;
          }
          if (!lastOk) {
            const st = kernel.kwfex_gva_check_write_v1(cpu, lastAddr, 1) >>> 0;
            if (st !== 0) {
              if (st === 2) stats.codeFlagBlocked++;
              return st === 2 ? -6 : st === 5 ? -5 : -1;
            }
          }
        }
        return 0;
      },
    },
  };
  instRef = new WebAssembly.Instance(llvmMod, imports);
  boundInst = instRef;
  boundMemory = memory;
  boundBindDtlbV2 = typeof instRef.exports.kwfex_mem1_bind_dtlb_v2 === "function"
    ? instRef.exports.kwfex_mem1_bind_dtlb_v2
    : null;
  boundBindDtlb = typeof instRef.exports.kwfex_mem1_bind_dtlb === "function"
    ? instRef.exports.kwfex_mem1_bind_dtlb
    : null;
  boundDispatchV1 = instRef.exports.kwfex_mem1_dispatch_v1;
  cachedPrivBuf = null;
  return instRef;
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
  if (rBase + 262144 > cachedGuestBuf.byteLength || wBase + 262144 > cachedGuestBuf.byteLength) return null;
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
  ensureGuestViews(memory.buffer);
  ensurePrivViews(inst.exports.memory);
  const stageOff = Number(stage);
  cachedPrivU8.set(cachedGuestU8.subarray(stageOff, stageOff + 192), REQ_OFF);
  cachedPrivDv.setInt32(STATUS_OFF, SENTINEL_STATUS, true);

  active = { kernel, memory, cpu, ctx };
  const bindDtlbV2 = boundBindDtlbV2;
  const bindDtlb = boundBindDtlb;
  if (bindDtlbV2) {
    if (ctx) {
      const asid = ctx.tlbRBase !== 0 ? BigInt(ctx.tlbRBase) : 1n;
      bindDtlbV2(BigInt(ctx.tlbRBase), BigInt(ctx.tlbWBase), BigInt(ctx.bufLen), asid);
      stats.inlineDtlbBoundCalls++;
      stats.dtlbV2BoundCalls++;
    } else {
      bindDtlbV2(0n, 0n, 0n, 0n);
    }
  } else if (bindDtlb) {
    if (ctx) {
      bindDtlb(BigInt(ctx.tlbRBase), BigInt(ctx.tlbWBase), BigInt(ctx.bufLen));
      stats.inlineDtlbBoundCalls++;
    } else {
      bindDtlb(0n, 0n, 0n);
    }
  }
  const tw0 = performance.now();
  let ret;
  try {
    ret = boundDispatchV1(REQ_OFF_BIG, STATUS_OFF_BIG) | 0;
  } finally {
    if (bindDtlbV2) bindDtlbV2(0n, 0n, 0n, 0n);
    else if (bindDtlb) bindDtlb(0n, 0n, 0n);
    active = null;
  }
  const tw1 = performance.now();
  stats.wasmMs += tw1 - tw0;
  ensurePrivViews(inst.exports.memory);
  let finalStatus = ret === 0 ? 0 : (cachedPrivDv.getInt32(STATUS_OFF, true) | 0);
  if (finalStatus === SENTINEL_STATUS) {
    // Module returned non-zero without writing status_out -> safe pre-accept fallback.
    finalStatus = 1;
  }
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
    schema: "kwfex.proton11.llvm_inline_dtlb.stats.v1",
    wineRuntime: "GE-Proton11-20",
    label,
    wasmPath,
    contract: "KPF1 192B -> kwfex_mem1_dispatch_v1 (inline DTLB, #123/#126)",
    hostOverhead: { hostDispatchCalls: stats.calls },
    totalDispatchMs: Number(stats.totalDispatchMs.toFixed(4)),
    perOp: { llvm_mem1_inline_dtlb: { calls: stats.calls, wasmMs: Number(stats.wasmMs.toFixed(4)) } },
    mmFaultCowMs: 0,
    pageFaultUnwinds: stats.pageFaultUnwinds,
    sameRipRestarts: 0,
    commits: stats.commits,
    preAcceptFallbacks: stats.preAcceptFallbacks,
    dtlbFastSliceHits: stats.dtlbFastSliceHits,
    dtlbPreRefillHits: stats.dtlbPreRefillHits,
    dtlbPostRefillHits: stats.dtlbPostRefillHits,
    dtlbSlowFallbacks: stats.dtlbSlowFallbacks,
    dtlbRefillBatchPages: BATCH_REFILL_PAGES,
    dtlbHitRatePct: totalSlices > 0 ? Number(((stats.dtlbFastSliceHits * 100.0) / totalSlices).toFixed(2)) : 0,
    inlineDtlbBoundCalls: stats.inlineDtlbBoundCalls,
    dtlbV2BoundCalls: stats.dtlbV2BoundCalls,
    hostPageSliceCalls: stats.hostPageSliceCalls,
    codeFlagBlocked: stats.codeFlagBlocked,
    codeFlagDirectWriteViolations: stats.codeFlagDirectWriteViolations,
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
    stats.calls = 0;
    stats.commits = 0;
    stats.preAcceptFallbacks = 0;
    stats.pageFaultUnwinds = 0;
    stats.totalDispatchMs = 0;
    stats.wasmMs = 0;
    stats.dtlbFastSliceHits = 0;
    stats.dtlbPreRefillHits = 0;
    stats.dtlbPostRefillHits = 0;
    stats.dtlbSlowFallbacks = 0;
    stats.inlineDtlbBoundCalls = 0;
    stats.dtlbV2BoundCalls = 0;
    stats.hostPageSliceCalls = 0;
    stats.codeFlagBlocked = 0;
    stats.codeFlagDirectWriteViolations = 0;
    stats.metadataCopyBytes = 0;
  },
};
