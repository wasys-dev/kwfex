// SPDX-License-Identifier: MIT
/*
 * Self-contained ABI 10 KWXC (0x4b575843) host wrapper for GE-Proton11-20
 * adding collision-free KTX2 (ops 9..14, 16..18, PR #127) and KDF2 (op=15,
 * PR #128) alongside KTX1/KAD1/KBT1 (`../real-app-profile/coarse_abi10_host.mjs`).
 *
 * Enforces:
 *   - Strict 5-import check on KTX2 (`kwfex_guest_mem.memory` + 4 `kwfex_guestva_raw.*`).
 *   - Zero `env.*`/`wasi_*`/`kwfex_lmm` imports on KDF2; fail-closed `kwfex_win32u_trap.*`.
 *   - Feature-detected `kwfex_mem1_bind_dtlb` with `finally` unbind `(0n, 0n, 0n)`.
 *   - Exact `codeFlagDirectWriteViolations === 0` & `kdf2TrapHits === 0` telemetry.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { createCoarseAbi10Host, KWFEX_ABI10_CPUID_COARSE_LEAF } from "../real-app-profile/coarse_abi10_host.mjs";

const PAGE_BYTES = 4096;
const PAGE_BYTES_BIG = 4096n;
const PAGE_MASK_BIG = 4095n;
const DTLB_MASK_BIG = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const MAX_STAGE_BYTES = 4096;
const MAX_DIRECT_SLICE_BYTES = 131072;
const BATCH_REFILL_PAGES = 32;

const KTX2_OPS = new Set([9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20, 21]);
const KBT1_OP = 5;
const KDF2_OP = 15;

const u64 = (v) => BigInt.asUintN(64, typeof v === "bigint" ? v : BigInt(v));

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

function writeGuestBytesFromStage(kernel, memory, cpu, dstVa, stageOff, len) {
  void memory;
  return kernel.kwfex_gva_copy_to_v1(cpu, u64(dstVa), len, BigInt(stageOff)) >>> 0;
}

export function createProtonCoarseHost({
  ktx1Path = null,
  kad1Path = null,
  kbt1Path = null,
  ktx2Path = null,
  kdf2Path = null,
  fallbackHost = null,
}) {
  let kbt1Mod = null;
  let baseKbt1Path = kbt1Path;
  if (kbt1Path) {
    const mod = new WebAssembly.Module(readFileSync(kbt1Path));
    const imps = WebAssembly.Module.imports(mod);
    const usesGuestMem = imps.some((imp) => imp.module === "kwfex_guest_mem" && imp.name === "memory");
    if (usesGuestMem) {
      for (const imp of imps) {
        if (imp.module !== "kwfex_guest_mem" && imp.module !== "kwfex_guestva_raw") {
          throw new Error(`KBT1-MEM1: forbidden import ${imp.module}.${imp.name}`);
        }
      }
      kbt1Mod = mod;
      baseKbt1Path = null;
    }
  }

  const baseHost = (ktx1Path || kad1Path || baseKbt1Path)
    ? createCoarseAbi10Host({ ktx1Path, kad1Path, kbt1Path: baseKbt1Path, fallbackHost })
    : fallbackHost;

  let ktx2Mod = null;
  if (ktx2Path) {
    const mod = new WebAssembly.Module(readFileSync(ktx2Path));
    const imps = WebAssembly.Module.imports(mod);
    if (imps.length !== 5) throw new Error(`KTX2-MEM1: expected 5 imports, got ${imps.length}`);
    for (const imp of imps) {
      if (imp.module !== "kwfex_guest_mem" && imp.module !== "kwfex_guestva_raw") {
        throw new Error(`KTX2-MEM1: forbidden import ${imp.module}.${imp.name}`);
      }
    }
    ktx2Mod = mod;
  }

  let kdf2Mod = null;
  if (kdf2Path) {
    const mod = new WebAssembly.Module(readFileSync(kdf2Path));
    for (const imp of WebAssembly.Module.imports(mod)) {
      if (imp.module === "env" || imp.module.startsWith("wasi") || imp.module === "kwfex_lmm") {
        throw new Error(`KDF2-MEM1: forbidden import ${imp.module}.${imp.name}`);
      }
      if (
        imp.module !== "kwfex_guest_mem" &&
        imp.module !== "kwfex_guestva_raw" &&
        imp.module !== "kwfex_win32u_trap"
      ) {
        throw new Error(`KDF2-MEM1: unexpected import ${imp.module}.${imp.name}`);
      }
    }
    kdf2Mod = mod;
  }

  let layoutVerifiedKernel = null;
  let layoutOk = false;
  let kbt1Inst = null;
  let kbt1Mem = null;
  let kbt1OpStatsScratchPtr = 0n;
  let kbt1PrevAa16Hits = 0;
  let kbt1PrevAa16Misses = 0;
  let ktx2Inst = null;
  let ktx2Mem = null;
  let kdf2Inst = null;
  let kdf2Mem = null;
  let active = null;
  let cachedGuestBuf = null;
  let cachedGuestDv = null;
  const instBindCache = new WeakMap();

  function getGuestDv(buf) {
    if (buf !== cachedGuestBuf) {
      cachedGuestBuf = buf;
      cachedGuestDv = new DataView(buf);
    }
    return cachedGuestDv;
  }

  const extraStats = {
    calls: 0,
    kbt1Calls: 0,
    kbt1WasmMs: 0,
    kbt1HostBoundaryMs: 0,
    hostPageSliceCalls: 0,
    dtlbFastSliceHits: 0,
    dtlbPreRefillHits: 0,
    dtlbPostRefillHits: 0,
    dtlbSlowFallbacks: 0,
    inlineDtlbBoundCalls: 0,
    dtlbV2BoundCalls: 0,
    steadyBindSkipped: 0,
    faultOrExitUnbinds: 0,
    codeFlagBlocked: 0,
    codeFlagDirectWriteViolations: 0,
    kdf2TrapHits: 0,
    byOp: {},
  };

  function getFastCtx(kernel, memory, cpu) {
    if (kernel !== layoutVerifiedKernel) {
      layoutVerifiedKernel = kernel;
      layoutOk = validateC2DtlbLayout(kernel);
    }
    if (!layoutOk) return null;
    if ((kernel.kwfex_inline_binding_allowed_v1(cpu) >>> 0) !== 1) return null;
    const buf = memory.buffer;
    const rBase = Number(u64(kernel.kwfex_inline_tlb_read_base_v1(cpu)));
    const wBase = Number(u64(kernel.kwfex_inline_tlb_write_base_v1(cpu)));
    if (!Number.isSafeInteger(rBase) || rBase < 0 || !Number.isSafeInteger(wBase) || wBase < 0) return null;
    if (rBase + 262144 > buf.byteLength || wBase + 262144 > buf.byteLength) return null;
    return { dv: getGuestDv(buf), bufLen: buf.byteLength, tlbRBase: rBase, tlbWBase: wBase };
  }

  function makeRawImports(memory, getPrivMem) {
    let cachedPrivBuf = null;
    let cachedPrivDv = null;
    const getPrivDv = () => {
      const buf = getPrivMem().buffer;
      if (buf !== cachedPrivBuf) {
        cachedPrivBuf = buf;
        cachedPrivDv = new DataView(buf);
      }
      return cachedPrivDv;
    };
    return {
      kwfex_guest_mem: { memory },
      kwfex_guestva_raw: {
        page_slice_read_span: (va, maxBytes, outOffPtr) => {
          extraStats.hostPageSliceCalls++;
          const { kernel, cpu, ctx } = active;
          const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
          if (nMax === 0) return 0;
          if (ctx) {
            ctx.dv = getGuestDv(memory.buffer);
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
                ctx.dv = getGuestDv(memory.buffer);
                ctx.bufLen = cachedGuestBuf.byteLength;
              }
              if (tailStopped) {
                kernel.kwfex_gva_load_u8_v1(cpu, addr);
                ctx.dv = getGuestDv(memory.buffer);
                ctx.bufLen = cachedGuestBuf.byteLength;
              }
              res = resolveDirectSlice(ctx, va, nMax, false);
            }
            if (res.hit) {
              getPrivDv().setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
              extraStats.dtlbFastSliceHits++;
              if (wasCold) extraStats.dtlbPostRefillHits++;
              else extraStats.dtlbPreRefillHits++;
              return res.len;
            }
          }
          extraStats.dtlbSlowFallbacks++;
          return -1;
        },
        page_slice_write_span: (va, maxBytes, outOffPtr) => {
          extraStats.hostPageSliceCalls++;
          const { kernel, cpu, ctx } = active;
          const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
          if (nMax === 0) return 0;
          const dstVa = u64(va);
          if (ctx) {
            ctx.dv = getGuestDv(memory.buffer);
            ctx.bufLen = cachedGuestBuf.byteLength;
            let res = resolveDirectSlice(ctx, dstVa, nMax, true);
            if (res.faultCode === -6) { extraStats.codeFlagBlocked++; extraStats.dtlbSlowFallbacks++; return -6; }
            let wasCold = false;
            if (!res.hit) {
              wasCold = true;
              const firstLen = Math.min(nMax, PAGE_BYTES - Number(dstVa & PAGE_MASK_BIG));
              const cst = kernel.kwfex_gva_check_write_v1(cpu, dstVa, firstLen) >>> 0;
              if (cst !== 0) {
                if (cst === 2) extraStats.codeFlagBlocked++;
                extraStats.dtlbSlowFallbacks++;
                return cst === 2 ? -6 : cst === 5 ? -5 : -1;
              }
              ctx.dv = getGuestDv(memory.buffer);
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
                ctx.dv = getGuestDv(memory.buffer);
                ctx.bufLen = cachedGuestBuf.byteLength;
              }
              if (tailStopped) {
                kernel.kwfex_gva_check_write_v1(cpu, dstVa, 1);
                ctx.dv = getGuestDv(memory.buffer);
                ctx.bufLen = cachedGuestBuf.byteLength;
              }
              res = resolveDirectSlice(ctx, dstVa, nMax, true);
            }
            if (res.faultCode === -6) { extraStats.codeFlagBlocked++; extraStats.dtlbSlowFallbacks++; return -6; }
            if (res.hit) {
              getPrivDv().setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
              extraStats.dtlbFastSliceHits++;
              if (wasCold) extraStats.dtlbPostRefillHits++;
              else extraStats.dtlbPreRefillHits++;
              return res.len;
            }
          }
          extraStats.dtlbSlowFallbacks++;
          return -1;
        },
        preflight_read_span: (va, len) => {
          const { kernel, cpu, ctx } = active;
          const n = Number(len);
          if (n <= 0) return 0;
          const base = u64(va);
          if (ctx) { ctx.dv = getGuestDv(memory.buffer); ctx.bufLen = cachedGuestBuf.byteLength; }
          for (let off = 0; off < n; off += PAGE_BYTES) {
            const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
            if (ctx && lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbRBase, pAddr, false).hit) continue;
            kernel.kwfex_gva_load_u8_v1(cpu, base + BigInt(off));
            if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
            if (ctx) { ctx.dv = getGuestDv(memory.buffer); ctx.bufLen = cachedGuestBuf.byteLength; }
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
          const { kernel, cpu, ctx } = active;
          const n = Number(len);
          if (n <= 0) return 0;
          const base = u64(va);
          if (ctx) { ctx.dv = getGuestDv(memory.buffer); ctx.bufLen = cachedGuestBuf.byteLength; }
          for (let off = 0; off < n; off += PAGE_BYTES) {
            const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
            if (ctx) {
              const res = lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbWBase, pAddr, true);
              if (res.faultCode === -6) { extraStats.codeFlagBlocked++; return -6; }
              if (res.hit) continue;
            }
            const st = kernel.kwfex_gva_check_write_v1(cpu, base + BigInt(off), Math.min(PAGE_BYTES, n - off)) >>> 0;
            if (st !== 0) {
              if (st === 2) extraStats.codeFlagBlocked++;
              return st === 2 ? -6 : st === 5 ? -5 : -1;
            }
            if (ctx) { ctx.dv = getGuestDv(memory.buffer); ctx.bufLen = cachedGuestBuf.byteLength; }
          }
          if ((n - 1) % PAGE_BYTES !== 0) {
            const lastAddr = base + BigInt(n - 1);
            let lastOk = false;
            if (ctx) {
              const res = lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbWBase, lastAddr & ~PAGE_MASK_BIG, true);
              if (res.faultCode === -6) { extraStats.codeFlagBlocked++; return -6; }
              lastOk = res.hit;
            }
            if (!lastOk) {
              const st = kernel.kwfex_gva_check_write_v1(cpu, lastAddr, 1) >>> 0;
              if (st !== 0) {
                if (st === 2) extraStats.codeFlagBlocked++;
                return st === 2 ? -6 : st === 5 ? -5 : -1;
              }
            }
          }
          return 0;
        },
      },
    };
  }

  function ensureKbt1(memory) {
    if (kbt1Inst && kbt1Mem === memory) return kbt1Inst;
    let instRef = null;
    instRef = new WebAssembly.Instance(kbt1Mod, makeRawImports(memory, () => instRef.exports.memory));
    const ex = instRef.exports;
    kbt1OpStatsScratchPtr = 0n;
    if (typeof ex.kbt1_mem1_get_op_stats === "function" && ex.memory) {
      const isMem64 = typeof ex.kbt1_mem1_ptr_size === "function" ? (ex.kbt1_mem1_ptr_size() === 8) : true;
      const oldBytes = ex.memory.buffer.byteLength;
      ex.memory.grow(isMem64 ? 1n : 1);
      kbt1OpStatsScratchPtr = BigInt(oldBytes);
    }
    kbt1PrevAa16Hits = typeof ex.kbt1_mem1_aa16_cache_hits === "function" ? (ex.kbt1_mem1_aa16_cache_hits() >>> 0) : 0;
    kbt1PrevAa16Misses = typeof ex.kbt1_mem1_aa16_cache_misses === "function" ? (ex.kbt1_mem1_aa16_cache_misses() >>> 0) : 0;
    kbt1Inst = instRef;
    kbt1Mem = memory;
    return instRef;
  }

  function readAndResetKbt1OpStats() {
    if (!kbt1Inst) return null;
    const ex = kbt1Inst.exports;
    if (typeof ex.kbt1_mem1_get_op_stats !== "function" || kbt1OpStatsScratchPtr === 0n) return null;
    ex.kbt1_mem1_get_op_stats(kbt1OpStatsScratchPtr);
    const dv = new DataView(ex.memory.buffer, Number(kbt1OpStatsScratchPtr), 48);
    const curHits = typeof ex.kbt1_mem1_aa16_cache_hits === "function" ? (ex.kbt1_mem1_aa16_cache_hits() >>> 0) : 0;
    const curMisses = typeof ex.kbt1_mem1_aa16_cache_misses === "function" ? (ex.kbt1_mem1_aa16_cache_misses() >>> 0) : 0;
    const stats = {
      solid: Number(dv.getBigUint64(0, true)),
      copy: Number(dv.getBigUint64(8, true)),
      glyph_aa16: Number(dv.getBigUint64(16, true)),
      reuse_hits: Number(dv.getBigUint64(24, true)),
      other: Number(dv.getBigUint64(32, true)),
      batches: Number(dv.getBigUint64(40, true)),
      aa16_cache_hits: (curHits - kbt1PrevAa16Hits) >>> 0,
      aa16_cache_misses: (curMisses - kbt1PrevAa16Misses) >>> 0,
    };
    kbt1PrevAa16Hits = curHits;
    kbt1PrevAa16Misses = curMisses;
    if (typeof ex.kbt1_mem1_reset_op_stats === "function") ex.kbt1_mem1_reset_op_stats();
    return stats;
  }

  function ensureKtx2(memory) {
    if (ktx2Inst && ktx2Mem === memory) return ktx2Inst;
    let instRef = null;
    instRef = new WebAssembly.Instance(ktx2Mod, makeRawImports(memory, () => instRef.exports.memory));
    const irc = instRef.exports.ktx2_init();
    if (irc !== 0) throw new Error(`KTX2-MEM1: ktx2_init failed with rc=${irc}`);
    ktx2Inst = instRef;
    ktx2Mem = memory;
    return instRef;
  }

  function ensureKdf2(memory) {
    if (kdf2Inst && kdf2Mem === memory) return kdf2Inst;
    let instRef = null;
    const imps = makeRawImports(memory, () => instRef.exports.memory);
    for (const imp of WebAssembly.Module.imports(kdf2Mod)) {
      if (imp.module === "kwfex_win32u_trap") {
        if (!imps.kwfex_win32u_trap) imps.kwfex_win32u_trap = {};
        imps.kwfex_win32u_trap[imp.name] = () => {
          extraStats.kdf2TrapHits++;
          return -38; // fail-closed ENOSYS
        };
      }
    }
    instRef = new WebAssembly.Instance(kdf2Mod, imps);
    kdf2Inst = instRef;
    kdf2Mem = memory;
    return instRef;
  }

  function getInstBinds(inst) {
    let binds = instBindCache.get(inst);
    if (!binds) {
      binds = {
        v2: typeof inst.exports.kwfex_mem1_bind_dtlb_v2 === "function" ? inst.exports.kwfex_mem1_bind_dtlb_v2 : null,
        v1: typeof inst.exports.kwfex_mem1_bind_dtlb === "function" ? inst.exports.kwfex_mem1_bind_dtlb : null,
        sticky: null,
      };
      instBindCache.set(inst, binds);
    }
    return binds;
  }

  function unbindInst(inst) {
    if (!inst) return;
    const binds = getInstBinds(inst);
    if (binds.sticky) {
      extraStats.faultOrExitUnbinds++;
      binds.sticky = null;
    }
    if (binds.v2) binds.v2(0n, 0n, 0n, 0n);
    else if (binds.v1) binds.v1(0n, 0n, 0n);
  }

  function unbindAllSticky() {
    unbindInst(kbt1Inst);
    unbindInst(ktx2Inst);
    unbindInst(kdf2Inst);
  }

  function runBound(inst, ctx, fn) {
    const binds = getInstBinds(inst);
    const bindDtlbV2 = binds.v2;
    const bindDtlb = binds.v1;
    // Stage U.4 (#126 AU1/AV1 sticky ensureBound + fail-closed onFaultOrExitUnbind):
    // Calling bind_dtlb_v2(0,0,0,0) in finally toggles asid -> 0 -> asid and triggers
    // epoch_bump() on every single op=15 dispatch. Keep unchanged v2 bindings sticky,
    // and immediately unbind on missing ctx, ASID/table change, fault (rc < 0), throw,
    // or workload exit (snapshotAndReset).
    if (bindDtlbV2) {
      if (ctx) {
        const asid = ctx.tlbRBase !== 0 ? BigInt(ctx.tlbRBase) : 1n;
        const rBase = BigInt(ctx.tlbRBase);
        const wBase = BigInt(ctx.tlbWBase);
        const bufLen = BigInt(ctx.bufLen);
        const s = binds.sticky;
        if (s && s.rBase === rBase && s.wBase === wBase && s.bufLen === bufLen && s.asid === asid) {
          extraStats.steadyBindSkipped++;
        } else {
          bindDtlbV2(rBase, wBase, bufLen, asid);
          binds.sticky = { rBase, wBase, bufLen, asid };
          extraStats.inlineDtlbBoundCalls++;
          extraStats.dtlbV2BoundCalls++;
        }
        try {
          const res = fn();
          if (typeof res === "number" && res < 0) unbindInst(inst);
          return res;
        } catch (err) {
          unbindInst(inst);
          throw err;
        }
      }
      unbindInst(inst);
      return fn();
    }
    if (bindDtlb) {
      if (ctx) {
        bindDtlb(BigInt(ctx.tlbRBase), BigInt(ctx.tlbWBase), BigInt(ctx.bufLen));
        extraStats.inlineDtlbBoundCalls++;
      } else {
        bindDtlb(0n, 0n, 0n);
      }
      try {
        return fn();
      } finally {
        bindDtlb(0n, 0n, 0n);
      }
    }
    return fn();
  }

  function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
    if (u64(a0) === KWFEX_ABI10_CPUID_COARSE_LEAF && (kbt1Mod || ktx2Mod || kdf2Mod)) {
      const envVa = u64(a1);
      const stage = BigInt(kernel.kwfex_gva_external_stage_v1());
      const st = kernel.kwfex_gva_copy_from_v1(cpu, envVa, 32, stage) >>> 0;
      if (st === 0) {
        const dv = getGuestDv(memory.buffer);
        const stageBase = Number(stage);
        const coarseOp = dv.getUint32(stageBase, true);
        const reqVa = dv.getBigUint64(stageBase + 8, true);
        const auxVa = dv.getBigUint64(stageBase + 16, true);
        const auxLen = dv.getUint32(stageBase + 24, true);

        if (coarseOp === KBT1_OP && kbt1Mod) {
          const t0 = performance.now();
          const ctx = getFastCtx(kernel, memory, cpu);
          const inst = ensureKbt1(memory);
          const ex = inst.exports;
          const execBatch = ex.kbt1_exec_batch_mem1 ?? ex.kbt1_exec_batch;
          if (typeof execBatch !== "function") {
            throw new Error(`KBT1-MEM1 missing exec_batch export; got [${Object.keys(ex).join(",")}]`);
          }
          active = { kernel, cpu, ctx };
          let rc = -38;
          const tw0 = performance.now();
          try {
            rc = runBound(inst, ctx, () => execBatch(reqVa)) | 0;
          } finally {
            active = null;
          }
          const tw1 = performance.now();
          extraStats.calls++;
          extraStats.kbt1Calls++;
          extraStats.kbt1WasmMs += tw1 - tw0;
          extraStats.kbt1HostBoundaryMs += Math.max(0, (tw1 - t0) - (tw1 - tw0));
          extraStats.byOp.kbt1_op5 = (extraStats.byOp.kbt1_op5 ?? 0) + 1;
          if (rc < 0 && typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
              (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
            return BigInt(3);
          }
          new DataView(memory.buffer, Number(stage), 32).setInt32(28, rc | 0, true);
          const wst = writeGuestBytesFromStage(kernel, memory, cpu, envVa + 28n, Number(stage) + 28, 4);
          if (wst !== 0) {
            if (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
              return BigInt(3);
            }
            return BigInt(-1);
          }
          return BigInt(rc | 0);
        }

        if (KTX2_OPS.has(coarseOp) && ktx2Mod) {
          const ctx = getFastCtx(kernel, memory, cpu);
          const inst = ensureKtx2(memory);
          const ex = inst.exports;
          active = { kernel, cpu, ctx };
          let rc = -38;
          const t0 = performance.now();
          try {
            rc = runBound(inst, ctx, () => {
              if (coarseOp === 9) return ex.ktx2_load_font_mem(reqVa, auxLen >>> 0, auxVa);
              if (coarseOp === 10) return ex.ktx2_shape_and_blit_paragraph(reqVa);
              if (coarseOp === 11) return ex.ktx2_done_face(auxVa);
              if (coarseOp === 12) return ex.ktx2_export_layout_report(auxVa);
              if (coarseOp === 13) return ex.ktx2_shape_and_blit_utf16_v1(reqVa);
              if (coarseOp === 14) return ex.ktx2_shape_and_blit_utf16_batch_v1(reqVa);
              if (coarseOp === 16) return ex.ktx2_measure_utf16_v1(reqVa);
              if (coarseOp === 17) return ex.ktx2_measure_utf16_batch_v1(reqVa);
              if (coarseOp === 18) return ex.ktx2_get_text_metrics_v1(reqVa);
              if (coarseOp === 19) return ex.ktx2_get_glyph_outline_metrics_v1(reqVa);
              if (coarseOp === 20) return ex.ktx2_get_glyph_outline_batch_v1(reqVa);
              if (coarseOp === 21) return ex.ktx2_get_char_abc_widths_v1(reqVa);
              return -38;
            }) | 0;
          } finally {
            active = null;
          }
          const dt = performance.now() - t0;
          extraStats.calls++;
          const key = `ktx2_op${coarseOp}`;
          extraStats.byOp[key] = (extraStats.byOp[key] ?? 0) + 1;
          void dt;
          if (rc < 0 && typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
              (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
            return BigInt(3);
          }
          new DataView(memory.buffer, Number(stage), 32).setInt32(28, rc | 0, true);
          const wst = writeGuestBytesFromStage(kernel, memory, cpu, envVa + 28n, Number(stage) + 28, 4);
          if (wst !== 0) {
            if (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
              return BigInt(3);
            }
            return BigInt(-1);
          }
          return BigInt(rc | 0);
        }

        if (coarseOp === KDF2_OP && kdf2Mod) {
          const ctx = getFastCtx(kernel, memory, cpu);
          const inst = ensureKdf2(memory);
          const ex = inst.exports;
          const cmdCount = auxLen >>> 0;
          let rc = 22;
          if (cmdCount >= 1 && cmdCount <= 256) {
            const totalIn = 64 + cmdCount * 128;
            const hdrPtr = Number(ex.kwfex_comp_kdf2_hdr_ptr());
            const cmdsPtr = Number(ex.kwfex_comp_kdf2_cmds_ptr());
            const resPtr = Number(ex.kwfex_comp_kdf2_result_ptr());
            let readErr = 0;
            for (let off = 0; off < totalIn; off += MAX_STAGE_BYTES) {
              const chunk = Math.min(MAX_STAGE_BYTES, totalIn - off);
              const cst = kernel.kwfex_gva_copy_from_v1(cpu, reqVa + BigInt(off), chunk, stage) >>> 0;
              if (cst !== 0) { readErr = cst; break; }
              const m1 = new Uint8Array(ex.memory.buffer);
              const srcChunk = new Uint8Array(memory.buffer, Number(stage), chunk);
              if (off === 0) {
                const hdrLen = Math.min(64, chunk);
                m1.set(srcChunk.subarray(0, hdrLen), hdrPtr);
                if (chunk > 64) m1.set(srcChunk.subarray(64), cmdsPtr);
              } else {
                m1.set(srcChunk, cmdsPtr + (off - 64));
              }
            }
            if (readErr !== 0) {
              rc = (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) ? -5 : -1;
            } else {
              active = { kernel, cpu, ctx };
              try {
                rc = runBound(inst, ctx, () => {
                  ex.kwfex_comp_reset_state();
                  return ex.kwfex_comp_kdf2_dispatch() | 0;
                });
              } finally {
                active = null;
              }
              if (auxVa !== 0n) {
                const resBytes = new Uint8Array(ex.memory.buffer, resPtr, 32);
                new Uint8Array(memory.buffer, Number(stage), 32).set(resBytes);
                writeGuestBytesFromStage(kernel, memory, cpu, auxVa, Number(stage), 32);
              }
            }
          }
          extraStats.calls++;
          extraStats.byOp.kdf2_op15 = (extraStats.byOp.kdf2_op15 ?? 0) + 1;
          if (rc < 0 && typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
              (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
            return BigInt(3);
          }
          new DataView(memory.buffer, Number(stage), 32).setInt32(28, rc | 0, true);
          const wst = writeGuestBytesFromStage(kernel, memory, cpu, envVa + 28n, Number(stage) + 28, 4);
          if (wst !== 0) {
            if (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
              return BigInt(3);
            }
            return BigInt(-1);
          }
          return BigInt(rc | 0);
        }
      }
    }
    if (baseHost) return baseHost.dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa);
    return BigInt(-8);
  }

  return {
    dispatch,
    snapshotAndReset: (label, path) => {
      unbindAllSticky();
      if (baseHost?.snapshotAndReset) baseHost.snapshotAndReset(label, path);
      if (path && (kbt1Mod || ktx2Mod || kdf2Mod)) {
        const kbt1OpStats = readAndResetKbt1OpStats();
        const extraPath = path.replace(/\.json$/, ".ktx2_kdf2.json");
        mkdirSync(dirname(extraPath), { recursive: true });
        writeFileSync(extraPath, `${JSON.stringify({ label, wineRuntime: "GE-Proton11-20", dtlbRefillBatchPages: BATCH_REFILL_PAGES, ...(kbt1OpStats ? { kbt1OpStats } : {}), ...extraStats }, null, 2)}\n`);
      } else {
        readAndResetKbt1OpStats();
      }
      extraStats.calls = 0;
      extraStats.kbt1Calls = 0;
      extraStats.kbt1WasmMs = 0;
      extraStats.kbt1HostBoundaryMs = 0;
      extraStats.hostPageSliceCalls = 0;
      extraStats.dtlbFastSliceHits = 0;
      extraStats.dtlbPreRefillHits = 0;
      extraStats.dtlbPostRefillHits = 0;
      extraStats.dtlbSlowFallbacks = 0;
      extraStats.inlineDtlbBoundCalls = 0;
      extraStats.dtlbV2BoundCalls = 0;
      extraStats.steadyBindSkipped = 0;
      extraStats.faultOrExitUnbinds = 0;
      extraStats.codeFlagBlocked = 0;
      extraStats.codeFlagDirectWriteViolations = 0;
      extraStats.kdf2TrapHits = 0;
      extraStats.byOp = {};
    },
  };
}
