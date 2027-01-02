// SPDX-License-Identifier: MIT
/*
 * Stage H (local prep): Optional ABI 10 host bridge for apples-to-apples
 * live comparison of PR #123's verbatim LLVM auto-mem1 batched entry
 * (`kwfex_mem1_dispatch_batch_v1(batch_va, count)`, ops 1..7, KPF1 192B[count])
 * against PR #122's KBT1 coarse batch engine on tp2_nuklear_gdi & tp5_microui_gdi.
 *
 * Strictly isolated under `test/third-party-pe/`; zero third-party source.
 * Uses exact 5-import validation, `kwfex_mem1_bind_dtlb` try/finally unbinding,
 * 32-page contiguous DTLB batch refill, and pre/post-refill hit separation.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { performance } from "node:perf_hooks";

const PAGE_BYTES = 4096;
const PAGE_BYTES_BIG = 4096n;
const PAGE_MASK_BIG = 4095n;
const DTLB_MASK_BIG = 16383n;
const CODE_FLAG = 1n << 63n;
const MAX_DIRECT_SLICE_BYTES = 131072;
const MAX_BATCH_REFILL_PAGES = 32;
const MAX_BATCH_COUNT = 256;

const u64 = (v) => BigInt.asUintN(64, typeof v === "bigint" ? v : BigInt(v));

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

export function createTpLlvmBatchBridge({ wasmPath }) {
  const absPath = resolve(wasmPath);
  const mod = new WebAssembly.Module(readFileSync(absPath));
  const imps = WebAssembly.Module.imports(mod);
  assert.equal(imps.length, 5, `expected 5 imports on ${absPath}, got ${imps.length}`);
  for (const imp of imps) {
    if (imp.module !== "kwfex_guest_mem" && imp.module !== "kwfex_guestva_raw") {
      throw new Error(`forbidden import on ${absPath}: ${imp.module}.${imp.name}`);
    }
  }

  let boundInst = null;
  let boundMem = null;
  let cachedPrivBuf = null;
  let cachedPrivDv = null;
  let active = null;

  const stats = {
    batches: 0,
    items: 0,
    wasmMs: 0,
    inlineDtlbBoundCalls: 0,
    hostPageSliceCalls: 0,
    dtlbPreRefillHits: 0,
    dtlbPostRefillHits: 0,
    batchRefillCalls: 0,
    batchRefillPages: 0,
    refillBatchSize: MAX_BATCH_REFILL_PAGES,
  };

  function ensurePrivDv(mem) {
    if (mem.buffer !== cachedPrivBuf) {
      cachedPrivBuf = mem.buffer;
      cachedPrivDv = new DataView(cachedPrivBuf);
    }
  }

  function ensureInst(memory) {
    if (boundInst && boundMem === memory) return boundInst;
    let instRef = null;
    const refillSpan = (va, maxBytes, isWrite) => {
      const { kernel, cpu, ctx } = active;
      const baseVa = u64(va);
      const firstPage = baseVa & ~PAGE_MASK_BIG;
      const endPage = (baseVa + BigInt(maxBytes - 1)) & ~PAGE_MASK_BIG;
      const maxPages = Math.min(MAX_BATCH_REFILL_PAGES, Number((endPage - firstPage) >> 12n) + 1);
      stats.batchRefillCalls++;
      let tailStopped = false;
      for (let p = 0; p < maxPages; p++) {
        const pAddr = firstPage + BigInt(p) * PAGE_BYTES_BIG;
        const probe = lookupDtlbPage(ctx.dv, ctx.bufLen, isWrite ? ctx.tlbWBase : ctx.tlbRBase, pAddr, isWrite);
        if (probe.faultCode === -6) return p === 0 ? -6 : 0;
        if (probe.hit) break;
        const qVa = p === 0 ? baseVa : pAddr;
        stats.batchRefillPages++;
        if (isWrite) {
          const qOff = Number(qVa & PAGE_MASK_BIG);
          const qLen = Math.min(maxBytes - (p === 0 ? 0 : Number(pAddr - baseVa)), PAGE_BYTES - qOff);
          const cst = kernel.kwfex_gva_check_write_v1(cpu, qVa, Math.max(1, qLen)) >>> 0;
          if (cst !== 0) {
            if (p === 0) return cst === 2 ? -6 : cst === 5 ? -5 : -1;
            tailStopped = true;
            break;
          }
        } else {
          kernel.kwfex_gva_load_u8_v1(cpu, qVa);
          if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) {
            if (p > 0) tailStopped = true;
            break;
          }
        }
        if (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
            (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
          if (p > 0) tailStopped = true;
          break;
        }
      }
      if (tailStopped) {
        if (isWrite) kernel.kwfex_gva_check_write_v1(cpu, baseVa, 1);
        else kernel.kwfex_gva_load_u8_v1(cpu, baseVa);
      }
      return 0;
    };
    const imports = {
      kwfex_guest_mem: { memory },
      kwfex_guestva_raw: {
        page_slice_read_span: (va, maxBytes, outOffPtr) => {
          stats.hostPageSliceCalls++;
          const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
          if (nMax === 0) return 0;
          const { ctx } = active;
          if (!ctx) return -1;
          let res = resolveDirectSlice(ctx, va, nMax, false);
          const refilled = !res.hit;
          if (refilled) {
            refillSpan(va, nMax, false);
            res = resolveDirectSlice(ctx, va, nMax, false);
          }
          if (!res.hit) return -1;
          ensurePrivDv(instRef.exports.memory);
          cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
          if (refilled) stats.dtlbPostRefillHits++;
          else stats.dtlbPreRefillHits++;
          return res.len;
        },
        page_slice_write_span: (va, maxBytes, outOffPtr) => {
          stats.hostPageSliceCalls++;
          const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
          if (nMax === 0) return 0;
          const { ctx } = active;
          if (!ctx) return -1;
          let res = resolveDirectSlice(ctx, va, nMax, true);
          if (res.faultCode === -6) return -6;
          const refilled = !res.hit;
          if (refilled) {
            const rc = refillSpan(va, nMax, true);
            if (rc !== 0) return rc;
            res = resolveDirectSlice(ctx, va, nMax, true);
          }
          if (res.faultCode === -6) return -6;
          if (!res.hit) return -1;
          ensurePrivDv(instRef.exports.memory);
          cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
          if (refilled) stats.dtlbPostRefillHits++;
          else stats.dtlbPreRefillHits++;
          return res.len;
        },
        preflight_read_span: () => 0,
        preflight_write_span: () => 0,
      },
    };
    instRef = new WebAssembly.Instance(mod, imports);
    assert.equal(typeof instRef.exports.kwfex_mem1_dispatch_batch_v1, "function",
      `${absPath} missing kwfex_mem1_dispatch_batch_v1`);
    boundInst = instRef;
    boundMem = memory;
    cachedPrivBuf = null;
    return instRef;
  }

  return {
    execBatch(kernel, memory, cpu, ctx, batchVa, count) {
      const n = Number(count) >>> 0;
      if (n === 0) return 0;
      if (n > MAX_BATCH_COUNT || !batchVa) return -1;
      const inst = ensureInst(memory);
      const ex = inst.exports;
      const bindFn = typeof ex.kwfex_mem1_bind_dtlb === "function" ? ex.kwfex_mem1_bind_dtlb : null;
      const canBind = Boolean(bindFn && ctx);
      active = { kernel, cpu, ctx };
      stats.batches++;
      stats.items += n;
      const tw0 = performance.now();
      let rc;
      try {
        if (canBind) {
          bindFn(BigInt(ctx.tlbRBase), BigInt(ctx.tlbWBase), BigInt(ctx.bufLen));
          stats.inlineDtlbBoundCalls++;
        }
        rc = ex.kwfex_mem1_dispatch_batch_v1(u64(batchVa), n) | 0;
      } finally {
        if (canBind) bindFn(0n, 0n, 0n);
        active = null;
      }
      stats.wasmMs += performance.now() - tw0;
      return rc;
    },
    getStats: () => ({ ...stats, wasmMs: Number(stats.wasmMs.toFixed(4)) }),
  };
}
