// SPDX-License-Identifier: MIT
/*
 * ABI 10 host hook bridging CPUID leaf 0x4b575843 ("KWXC") to Z3's resident
 * Abi10CoarseDispatcher (KTX1 / KAD1 / KBT1) alongside or independently of
 * WVTBL888. Matches the exact 6-import ABI of coarse_fastmem_v1.h
 * (kwfex_guestva_raw.{preflight_read_span,preflight_write_span,
 * page_slice_read_span,page_slice_write_span} +
 * kwfex_backing_raw.{copy_b2p,copy_p2b}).
 *
 * Fast path (TRUE ZERO-COPY DTLB FASTMEM on C2 #118):
 *   Reads C2 #118's live 16-byte kwemu DTLB (16384 entries, tag@0, add@8,
 *   unmasked CODE_FLAG=1<<63) directly against `memory.buffer`, coalescing
 *   contiguous PFNs up to 64 KiB so `copy_b2p` / `copy_p2b` execute ONE direct
 *   TypedArray.set() directly against guest RAM with ZERO `external_stage_v1`
 *   bounce copies and ZERO per-byte store loops.
 *
 * Cold/RO/COW/CODE_PAGE fallback:
 *   Fails closed with -6 on CODE_FLAG writes (strictly enforcing
 *   codeFlagDirectWriteViolations === 0), and falls back cleanly to
 *   kwfex_gva_{load_u8,check_write,copy_from,copy_to}_v1 on DTLB misses.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { Abi10CoarseDispatcher } from "./coarse/abi10/abi10_coarse_dispatcher.mjs";

export const KWFEX_ABI10_CPUID_COARSE_LEAF = 0x4b575843n; // "KWXC"
const PAGE_BYTES = 4096;
const PAGE_BYTES_BIG = 4096n;
const PAGE_MASK_BIG = 4095n;
const DTLB_MASK_BIG = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const MAX_STAGE_BYTES = 4096;
const MAX_DIRECT_SLICE_BYTES = 131072;
const MAX_BATCH_REFILL_BYTES = 32 * PAGE_BYTES;

function u64(v) {
  return BigInt.asUintN(64, typeof v === "bigint" ? v : BigInt(v));
}

function validateC2DtlbLayout(kernel) {
  if (
    typeof kernel.kwfex_inline_layout_value_v1 !== "function" ||
    typeof kernel.kwfex_inline_binding_allowed_v1 !== "function" ||
    typeof kernel.kwfex_inline_tlb_read_base_v1 !== "function" ||
    typeof kernel.kwfex_inline_tlb_write_base_v1 !== "function"
  ) {
    return false;
  }
  const tlbEntryBytes = u64(kernel.kwfex_inline_layout_value_v1(7));
  const tagOffset = u64(kernel.kwfex_inline_layout_value_v1(8));
  const addOffset = u64(kernel.kwfex_inline_layout_value_v1(9));
  const dtlbEntries = u64(kernel.kwfex_inline_layout_value_v1(10));
  const invalidTag = u64(kernel.kwfex_inline_layout_value_v1(11));
  const codeFlag = u64(kernel.kwfex_inline_layout_value_v1(12));
  const pageShift = u64(kernel.kwfex_inline_layout_value_v1(13));
  const abi = u64(kernel.kwfex_inline_layout_value_v1(14));
  return (
    abi === 10n &&
    tlbEntryBytes === 16n &&
    tagOffset === 0n &&
    addOffset === 8n &&
    dtlbEntries === 16384n &&
    invalidTag === INVALID_TAG &&
    codeFlag === CODE_FLAG &&
    pageShift === 12n
  );
}

/**
 * Resolves one 4 KiB guest page via C2 #118's live 16B DTLB.
 * Returns:
 *   { hit: true, hostPageOff: number }
 *   { hit: false, faultCode: -6 }  (CODE_FLAG set on write — NEVER bypassed!)
 *   { hit: false, faultCode: 0 }   (miss / invalid / out-of-bounds -> slow path)
 */
function lookupDtlbPage(dv, bufLen, tlbBase, pageBase, isWrite) {
  const vpn = pageBase >> 12n;
  const slot = Number(vpn & DTLB_MASK_BIG);
  const entryOff = tlbBase + slot * 16;
  if (entryOff < 0 || entryOff + 16 > bufLen) return { hit: false, faultCode: 0 };
  const tag = dv.getBigUint64(entryOff, true);
  if (isWrite && tag === (vpn | CODE_FLAG)) {
    return { hit: false, faultCode: -6 };
  }
  if (tag !== vpn) {
    return { hit: false, faultCode: 0 };
  }
  const add = dv.getBigUint64(entryOff + 8, true);
  const hostPageOff = Number(BigInt.asUintN(64, pageBase + add));
  if (!Number.isSafeInteger(hostPageOff) || hostPageOff < 0 || hostPageOff + PAGE_BYTES > bufLen) {
    return { hit: false, faultCode: 0 };
  }
  return { hit: true, hostPageOff };
}

/**
 * Coalesces contiguous DTLB-backed physical pages up to MAX_DIRECT_SLICE_BYTES.
 */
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
  const n = len >>> 0;
  if (n === 0) return 0;
  const va0 = u64(dstVa);
  const stageU64 = BigInt(stageOff);
  if (typeof kernel.kwfex_gva_copy_to_v1 === "function") {
    return kernel.kwfex_gva_copy_to_v1(cpu, va0, n, stageU64) >>> 0;
  }
  const src = new Uint8Array(memory.buffer, Number(stageOff), n);
  const dv = new DataView(memory.buffer, Number(stageOff), n);
  let i = 0;
  while (i + 8 <= n) {
    kernel.kwfex_gva_store_u64_v1(cpu, va0 + BigInt(i), dv.getBigUint64(i, true));
    const st = kernel.kwfex_gva_last_status_v1() >>> 0;
    if (st !== 0) return st;
    i += 8;
  }
  while (i < n) {
    kernel.kwfex_gva_store_u8_v1(cpu, va0 + BigInt(i), src[i]);
    const st = kernel.kwfex_gva_last_status_v1() >>> 0;
    if (st !== 0) return st;
    i += 1;
  }
  return 0;
}

export function createCoarseAbi10Host({ ktx1Path = null, ktx2Path = null, kdf2Path = null, kad1Path = null, kbt1Path = null, fallbackHost = null }) {
  let active = null;
  let pendingWrite = null;
  let layoutVerifiedKernel = null;
  let layoutOk = false;
  let cachedGuestBuf = null;
  let cachedGuestDv = null;
  let cachedGuestU8 = null;
  const ensureGuestViews = (buf) => {
    if (buf !== cachedGuestBuf) {
      cachedGuestBuf = buf;
      cachedGuestDv = new DataView(buf);
      cachedGuestU8 = new Uint8Array(buf);
    }
  };
  const sliceStats = {
    hits: 0,
    misses: 0,
    codeViolations: 0,
    dtlbFastSliceHits: 0,
    dtlbPreRefillHits: 0,
    dtlbPostRefillHits: 0,
    dtlbSlowFallbacks: 0,
    directCopyBytes: 0,
    inlineDtlbBoundCalls: 0,
    hostPageSliceCalls: 0,
    hostPageSliceReadCalls: 0,
    hostPageSliceWriteCalls: 0,
    hostPreflightCalls: 0,
    dtlbRefillBatchPages: 32,
    dtlbV2BoundCalls: 0,
    stickyBindSkipped: 0,
    faultOrExitUnbinds: 0,
    kdf2TrapHits: 0,
  };

  function getFastCtx() {
    const { kernel, memory, cpu } = active;
    if (kernel !== layoutVerifiedKernel) {
      layoutVerifiedKernel = kernel;
      layoutOk = validateC2DtlbLayout(kernel);
    }
    if (!layoutOk) return null;
    if ((kernel.kwfex_inline_binding_allowed_v1(cpu) >>> 0) !== 1) return null;
    const buf = memory.buffer;
    ensureGuestViews(buf);
    const bufLen = buf.byteLength;
    const rBase = Number(u64(kernel.kwfex_inline_tlb_read_base_v1(cpu)));
    const wBase = Number(u64(kernel.kwfex_inline_tlb_write_base_v1(cpu)));
    if (!Number.isSafeInteger(rBase) || rBase < 0 || !Number.isSafeInteger(wBase) || wBase < 0) return null;
    return {
      dv: cachedGuestDv,
      bufLen,
      tlbRBase: rBase,
      tlbWBase: wBase,
    };
  }

  const hostHooks = {
    createImports(getPrivMem) {
      let cachedPrivBuf = null;
      let cachedPrivDv = null;
      let cachedPrivU8 = null;
      const ensurePrivViews = () => {
        const buf = getPrivMem().buffer;
        if (buf !== cachedPrivBuf) {
          cachedPrivBuf = buf;
          cachedPrivDv = new DataView(buf);
          cachedPrivU8 = new Uint8Array(buf);
        }
      };
      const readU8 = (va) => {
        const { kernel, cpu } = active;
        return kernel.kwfex_gva_load_u8_v1(cpu, u64(va)) >>> 0;
      };
      return {
        kwfex_guestva_raw: {
          page_slice_read_span: (va, maxBytes, outOffPtr) => {
            sliceStats.hostPageSliceCalls++;
            sliceStats.hostPageSliceReadCalls++;
            const { kernel, cpu } = active;
            const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
            if (nMax === 0) return 0;
            const ctx = active.fastCtx;
            if (ctx) {
              let refilled = false;
              let res = resolveDirectSlice(ctx, va, nMax, false);
              if (!res.hit) {
                refilled = true;
                // Cold miss: populate up to 32 contiguous pages, then retry direct lookup once.
                const srcVa = u64(va);
                readU8(srcVa);
                if ((kernel.kwfex_gva_last_status_v1() >>> 0) === 0) {
                  if (active.isMem1) {
                    const refillEnd = srcVa + BigInt(Math.min(nMax, MAX_BATCH_REFILL_BYTES));
                    let tailStopped = false;
                    for (let nextVa = (srcVa & ~PAGE_MASK_BIG) + PAGE_BYTES_BIG; nextVa < refillEnd; nextVa += PAGE_BYTES_BIG) {
                      readU8(nextVa);
                      if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) {
                        tailStopped = true;
                        break;
                      }
                    }
                    // Clear sticky kernel fault flags left by speculative tail probe (#8704).
                    if (tailStopped) readU8(srcVa);
                  }
                  res = resolveDirectSlice(ctx, va, nMax, false);
                }
              }
              if (res.hit) {
                ensurePrivViews();
                cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
                sliceStats.hits++;
                sliceStats.dtlbFastSliceHits++;
                if (refilled) sliceStats.dtlbPostRefillHits++;
                else sliceStats.dtlbPreRefillHits++;
                return res.len;
              }
            }
            if (active.isMem1) {
              // mem1 reads directly from kwfex_guest_mem.memory — never return external_stage_v1.
              sliceStats.misses++;
              return -1;
            }
            // Safe slow bounce fallback (4 KiB max inside external_stage_v1).
            const n = Math.min(nMax, MAX_STAGE_BYTES);
            const stage = BigInt(kernel.kwfex_gva_external_stage_v1());
            const st = kernel.kwfex_gva_copy_from_v1(cpu, u64(va), n, stage) >>> 0;
            if (st !== 0) {
              sliceStats.misses++;
              return -1;
            }
            ensurePrivViews();
            cachedPrivDv.setBigUint64(Number(outOffPtr), stage, true);
            sliceStats.hits++;
            sliceStats.dtlbSlowFallbacks++;
            return n;
          },
          page_slice_write_span: (va, maxBytes, outOffPtr) => {
            sliceStats.hostPageSliceCalls++;
            sliceStats.hostPageSliceWriteCalls++;
            const { kernel, cpu } = active;
            const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
            if (nMax === 0) return 0;
            const dstVa = u64(va);
            const ctx = active.fastCtx;
            if (ctx) {
              let refilled = false;
              let res = resolveDirectSlice(ctx, dstVa, nMax, true);
              if (res.faultCode === -6) {
                sliceStats.misses++;
                return -6;
              }
              if (!res.hit && active.isMem1) {
                refilled = true;
                const firstChunk = Math.min(nMax, PAGE_BYTES - Number(dstVa & PAGE_MASK_BIG));
                const cst = kernel.kwfex_gva_check_write_v1(cpu, dstVa, firstChunk) >>> 0;
                if (cst !== 0) {
                  sliceStats.misses++;
                  return cst === 2 ? -6 : cst === 5 ? -5 : -1;
                }
                const refillEnd = dstVa + BigInt(Math.min(nMax, MAX_BATCH_REFILL_BYTES));
                let tailStopped = false;
                for (let nextVa = (dstVa & ~PAGE_MASK_BIG) + PAGE_BYTES_BIG; nextVa < refillEnd; nextVa += PAGE_BYTES_BIG) {
                  const rem = Number(refillEnd - nextVa);
                  const nst = kernel.kwfex_gva_check_write_v1(cpu, nextVa, Math.min(rem, PAGE_BYTES)) >>> 0;
                  if (nst !== 0) {
                    tailStopped = true;
                    break;
                  }
                }
                // Clear sticky kernel fault flags left by speculative tail probe (#8704, #8795).
                if (tailStopped) kernel.kwfex_gva_check_write_v1(cpu, dstVa, 1);
                res = resolveDirectSlice(ctx, dstVa, nMax, true);
              }
              if (res.faultCode === -6) {
                sliceStats.misses++;
                return -6;
              }
              if (res.hit) {
                pendingWrite = {
                  va: dstVa,
                  len: res.len,
                  backOff: BigInt(res.hostOff),
                  isDirect: true,
                };
                ensurePrivViews();
                cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(res.hostOff), true);
                sliceStats.hits++;
                sliceStats.dtlbFastSliceHits++;
                if (refilled) sliceStats.dtlbPostRefillHits++;
                else sliceStats.dtlbPreRefillHits++;
                return res.len;
              }
            }
            if (active.isMem1) {
              // mem1 never calls copy_p2b — fail closed rather than writing external_stage_v1.
              sliceStats.misses++;
              return -1;
            }
            // Safe slow fallback (4 KiB max inside external_stage_v1).
            const n = Math.min(nMax, MAX_STAGE_BYTES);
            const st = kernel.kwfex_gva_check_write_v1(cpu, dstVa, n) >>> 0;
            if (st !== 0) {
              sliceStats.misses++;
              return st === 2 ? -6 : st === 5 ? -5 : -1;
            }
            const stage = BigInt(kernel.kwfex_gva_external_stage_v1());
            pendingWrite = { va: dstVa, len: n, backOff: stage, isDirect: false };
            ensurePrivViews();
            cachedPrivDv.setBigUint64(Number(outOffPtr), stage, true);
            sliceStats.hits++;
            sliceStats.dtlbSlowFallbacks++;
            return n;
          },
          preflight_read_span: (va, len) => {
            sliceStats.hostPreflightCalls++;
            const { kernel } = active;
            const n = Number(len);
            if (n <= 0) return 0;
            const base = u64(va);
            const ctx = active.fastCtx;
            for (let off = 0; off < n; off += PAGE_BYTES) {
              const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
              if (ctx && lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbRBase, pAddr, false).hit) {
                continue;
              }
              readU8(base + BigInt(off));
              if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
            }
            if ((n - 1) % PAGE_BYTES !== 0) {
              const lastAddr = base + BigInt(n - 1);
              if (!(ctx && lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbRBase, lastAddr & ~PAGE_MASK_BIG, false).hit)) {
                readU8(lastAddr);
                if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
              }
            }
            return 0;
          },
          preflight_write_span: (va, len) => {
            sliceStats.hostPreflightCalls++;
            const { kernel, cpu } = active;
            const n = Number(len);
            if (n <= 0) return 0;
            const base = u64(va);
            const ctx = active.fastCtx;
            for (let off = 0; off < n; off += PAGE_BYTES) {
              const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
              if (ctx) {
                const res = lookupDtlbPage(ctx.dv, ctx.bufLen, ctx.tlbWBase, pAddr, true);
                if (res.faultCode === -6) return -6;
                if (res.hit) continue;
              }
              const chunk = Math.min(PAGE_BYTES, n - off);
              const st = kernel.kwfex_gva_check_write_v1(cpu, base + BigInt(off), chunk) >>> 0;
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
        kwfex_backing_raw: {
          copy_b2p: (dstPriv, srcBackOff, len) => {
            const n = len | 0;
            if (n <= 0) return;
            const { memory } = active;
            new Uint8Array(getPrivMem().buffer, Number(dstPriv), n)
              .set(new Uint8Array(memory.buffer, Number(srcBackOff), n));
            sliceStats.directCopyBytes += n;
          },
          copy_p2b: (dstBackOff, srcPriv, len) => {
            const n = len | 0;
            if (n <= 0) return;
            if (!pendingWrite || BigInt(dstBackOff) !== pendingWrite.backOff || n > pendingWrite.len) {
              sliceStats.codeViolations++;
              throw new Error("FATAL: copy_p2b without matching authorized page_slice_write_span");
            }
            const { kernel, memory, cpu } = active;
            const pw = pendingWrite;
            pendingWrite = null;
            new Uint8Array(memory.buffer, Number(dstBackOff), n)
              .set(new Uint8Array(getPrivMem().buffer, Number(srcPriv), n));
            sliceStats.directCopyBytes += n;
            if (pw.isDirect) return; // Zero-copy: already written directly into guest RAM!
            const st = writeGuestBytesFromStage(kernel, memory, cpu, pw.va, Number(dstBackOff), n);
            if (st !== 0) {
              sliceStats.misses++;
              throw new Error(`FATAL: copy_p2b flush to guest VA 0x${pw.va.toString(16)} failed status=${st}`);
            }
          },
        },
      };
    },
    getSliceStats: () => ({ ...sliceStats }),
  };

  const probeMem1Module = (bytes, label) => {
    if (!bytes) return { mem1Mod: null, legacyBytes: undefined };
    const probeMod = new WebAssembly.Module(bytes);
    const usesGuestMem = WebAssembly.Module.imports(probeMod).some(
      (imp) => imp.module === "kwfex_guest_mem" && imp.name === "memory",
    );
    if (!usesGuestMem) return { mem1Mod: null, legacyBytes: bytes };
    for (const imp of WebAssembly.Module.imports(probeMod)) {
      if (imp.module !== "kwfex_guestva_raw" && imp.module !== "kwfex_backing_raw" && imp.module !== "kwfex_guest_mem") {
        throw new Error(`${label} mem1: forbidden import ${imp.module}.${imp.name}`);
      }
    }
    return { mem1Mod: probeMod, legacyBytes: undefined };
  };

  const probeKdf2Module = (bytes) => {
    if (!bytes) return null;
    const probeMod = new WebAssembly.Module(bytes);
    const imps = WebAssembly.Module.imports(probeMod);
    const usesGuestMem = imps.some((imp) => imp.module === "kwfex_guest_mem" && imp.name === "memory");
    if (!usesGuestMem) {
      throw new Error("KDF2 mem1: missing kwfex_guest_mem.memory import");
    }
    for (const imp of imps) {
      if (imp.module === "env" || imp.module.startsWith("wasi_") || imp.module === "kwfex_lmm") {
        throw new Error(`KDF2 mem1: forbidden import ${imp.module}.${imp.name}`);
      }
      if (imp.module !== "kwfex_guest_mem" && imp.module !== "kwfex_guestva_raw" && imp.module !== "kwfex_win32u_trap") {
        throw new Error(`KDF2 mem1: unexpected import ${imp.module}.${imp.name}`);
      }
    }
    return probeMod;
  };

  const ktx1Probed = probeMem1Module(ktx1Path ? readFileSync(ktx1Path) : undefined, "KTX1");
  const ktx2Probed = probeMem1Module(ktx2Path ? readFileSync(ktx2Path) : undefined, "KTX2");
  const kdf2Mem1Mod = probeKdf2Module(kdf2Path ? readFileSync(kdf2Path) : undefined);
  const kad1Probed = probeMem1Module(kad1Path ? readFileSync(kad1Path) : undefined, "KAD1");
  const kbt1Probed = probeMem1Module(kbt1Path ? readFileSync(kbt1Path) : undefined, "KBT1");
  const ktx1Mem1Mod = ktx1Probed.mem1Mod;
  const ktx2Mem1Mod = ktx2Probed.mem1Mod;
  const kad1Mem1Mod = kad1Probed.mem1Mod;
  const kbt1Mem1Mod = kbt1Probed.mem1Mod;
  let ktx1Mem1Inst = null;
  let ktx1Mem1BoundMemory = null;
  let ktx2Mem1Inst = null;
  let ktx2Mem1BoundMemory = null;
  let kdf2Mem1Inst = null;
  let kdf2Mem1BoundMemory = null;
  let kad1Mem1Inst = null;
  let kad1Mem1BoundMemory = null;
  let kbt1Mem1Inst = null;
  let kbt1Mem1BoundMemory = null;
  const dtlbV2ModeCache = new WeakMap(); // inst -> "i64" | "i32" | "none"
  const dtlbStickyState = new WeakMap(); // inst -> { key, v2Mode, hasV1 }
  const dtlbStickyInsts = new Set();

  function unbindInstSticky(inst) {
    const st = dtlbStickyState.get(inst);
    if (!st) return;
    dtlbStickyState.delete(inst);
    dtlbStickyInsts.delete(inst);
    sliceStats.faultOrExitUnbinds++;
    if (st.v2Mode === "i64") inst.exports.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n);
    else if (st.v2Mode === "i32") inst.exports.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0);
    else if (st.hasV1) inst.exports.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
  }

  function unbindAllSticky() {
    for (const inst of Array.from(dtlbStickyInsts)) {
      unbindInstSticky(inst);
    }
  }

  const dispatcher = new Abi10CoarseDispatcher({
    ktx1Wasm: ktx1Probed.legacyBytes,
    kad1Wasm: kad1Probed.legacyBytes,
    kbt1Wasm: kbt1Probed.legacyBytes,
    hostHooks,
  });

  function ensureKtx1Mem1(memory) {
    if (ktx1Mem1Inst && ktx1Mem1BoundMemory === memory) return ktx1Mem1Inst;
    let instRef = null;
    const imps = hostHooks.createImports(() => instRef.exports.memory);
    imps.kwfex_guest_mem = { memory };
    instRef = new WebAssembly.Instance(ktx1Mem1Mod, imps);
    instRef.exports.ktx1_init();
    ktx1Mem1Inst = instRef;
    ktx1Mem1BoundMemory = memory;
    return instRef;
  }

  function ensureKtx2Mem1(memory) {
    if (ktx2Mem1Inst && ktx2Mem1BoundMemory === memory) return ktx2Mem1Inst;
    let instRef = null;
    const imps = hostHooks.createImports(() => instRef.exports.memory);
    imps.kwfex_guest_mem = { memory };
    instRef = new WebAssembly.Instance(ktx2Mem1Mod, imps);
    const irc = instRef.exports.ktx2_init();
    if (irc !== 0) throw new Error(`KTX2-MEM1: ktx2_init failed with rc=${irc}`);
    ktx2Mem1Inst = instRef;
    ktx2Mem1BoundMemory = memory;
    return instRef;
  }

  function ensureKdf2Mem1(memory) {
    if (kdf2Mem1Inst && kdf2Mem1BoundMemory === memory) return kdf2Mem1Inst;
    let instRef = null;
    const imps = hostHooks.createImports(() => instRef.exports.memory);
    imps.kwfex_guest_mem = { memory };
    const trapImports = {};
    for (const imp of WebAssembly.Module.imports(kdf2Mem1Mod)) {
      if (imp.module === "kwfex_win32u_trap") {
        trapImports[imp.name] = () => {
          sliceStats.kdf2TrapHits++;
          throw new Error(`UNEXPECTED_WIN32U_TRAP:${imp.name}`);
        };
      }
    }
    imps.kwfex_win32u_trap = trapImports;
    instRef = new WebAssembly.Instance(kdf2Mem1Mod, imps);
    kdf2Mem1Inst = instRef;
    kdf2Mem1BoundMemory = memory;
    return instRef;
  }

  function ensureKad1Mem1(memory) {
    if (kad1Mem1Inst && kad1Mem1BoundMemory === memory) return kad1Mem1Inst;
    let instRef = null;
    const imps = hostHooks.createImports(() => instRef.exports.memory);
    imps.kwfex_guest_mem = { memory };
    instRef = new WebAssembly.Instance(kad1Mem1Mod, imps);
    if (typeof instRef.exports.kad1_init === "function") {
      instRef.exports.kad1_init();
    }
    kad1Mem1Inst = instRef;
    kad1Mem1BoundMemory = memory;
    return instRef;
  }

  function ensureKbt1Mem1(memory) {
    if (kbt1Mem1Inst && kbt1Mem1BoundMemory === memory) return kbt1Mem1Inst;
    let instRef = null;
    const imps = hostHooks.createImports(() => instRef.exports.memory);
    imps.kwfex_guest_mem = { memory };
    instRef = new WebAssembly.Instance(kbt1Mem1Mod, imps);
    kbt1Mem1Inst = instRef;
    kbt1Mem1BoundMemory = memory;
    return instRef;
  }

  function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
    if (u64(a0) === KWFEX_ABI10_CPUID_COARSE_LEAF) {
      active = { kernel, memory, cpu, fastCtx: null, isMem1: false };
      pendingWrite = null;
      try {
        active.fastCtx = getFastCtx();
        const envVa = u64(a1);
        const stage = BigInt(kernel.kwfex_gva_external_stage_v1());
        const st = kernel.kwfex_gva_copy_from_v1(cpu, envVa, 32, stage) >>> 0;
        if (st !== 0) {
          if (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
              (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
            unbindAllSticky();
            return BigInt(3);
          }
          return BigInt(-1);
        }
        const dv = new DataView(memory.buffer, Number(stage), 32);
        const coarseOp = dv.getUint32(0, true);
        const reqVa = dv.getBigUint64(8, true);
        const auxVa = dv.getBigUint64(16, true);
        const auxLen = dv.getUint32(24, true);
        let rc;
        const runWithOptionalInlineDtlb = (inst, fn) => {
          const bindDtlbV2 = typeof inst.exports.kwfex_mem1_bind_dtlb_v2 === "function"
            ? inst.exports.kwfex_mem1_bind_dtlb_v2
            : null;
          const bindDtlb = typeof inst.exports.kwfex_mem1_bind_dtlb === "function"
            ? inst.exports.kwfex_mem1_bind_dtlb
            : null;
          let v2Mode = "none";
          if (bindDtlbV2) {
            v2Mode = dtlbV2ModeCache.get(inst);
            if (!v2Mode) {
              try {
                bindDtlbV2(0n, 0n, 0n, 0n);
                v2Mode = "i64";
              } catch {
                try {
                  bindDtlbV2(0n, 0n, 0n, 0);
                  v2Mode = "i32";
                } catch {
                  v2Mode = "none";
                }
              }
              dtlbV2ModeCache.set(inst, v2Mode);
            }
          }
          if (v2Mode === "i64" || v2Mode === "i32") {
            if (active.fastCtx) {
              const rawAsid = active.fastCtx.tlbRBase !== 0 ? active.fastCtx.tlbRBase : 1;
              const asidArg = v2Mode === "i64" ? BigInt(rawAsid) : ((rawAsid >>> 0) || 1);
              const stickyKey = `${v2Mode}:${active.fastCtx.tlbRBase}:${active.fastCtx.tlbWBase}:${active.fastCtx.bufLen}:${asidArg}`;
              const prev = dtlbStickyState.get(inst);
              if (prev && prev.key === stickyKey) {
                sliceStats.inlineDtlbBoundCalls++;
                sliceStats.stickyBindSkipped++;
              } else {
                bindDtlbV2(BigInt(active.fastCtx.tlbRBase), BigInt(active.fastCtx.tlbWBase), BigInt(active.fastCtx.bufLen), asidArg);
                dtlbStickyState.set(inst, { key: stickyKey, v2Mode, hasV1: Boolean(bindDtlb) });
                dtlbStickyInsts.add(inst);
                sliceStats.inlineDtlbBoundCalls++;
                sliceStats.dtlbV2BoundCalls++;
              }
            } else {
              unbindInstSticky(inst);
              bindDtlbV2(0n, 0n, 0n, v2Mode === "i64" ? 0n : 0);
            }
          } else if (bindDtlb) {
            if (active.fastCtx) {
              const stickyKey = `v1:${active.fastCtx.tlbRBase}:${active.fastCtx.tlbWBase}:${active.fastCtx.bufLen}`;
              const prev = dtlbStickyState.get(inst);
              if (prev && prev.key === stickyKey) {
                sliceStats.inlineDtlbBoundCalls++;
                sliceStats.stickyBindSkipped++;
              } else {
                bindDtlb(BigInt(active.fastCtx.tlbRBase), BigInt(active.fastCtx.tlbWBase), BigInt(active.fastCtx.bufLen));
                dtlbStickyState.set(inst, { key: stickyKey, v2Mode: "none", hasV1: true });
                dtlbStickyInsts.add(inst);
                sliceStats.inlineDtlbBoundCalls++;
              }
            } else {
              unbindInstSticky(inst);
              bindDtlb(0n, 0n, 0n);
            }
          }
          try {
            const res = fn();
            const reqPf = typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
              (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
            if ((res | 0) < 0 || reqPf) unbindInstSticky(inst);
            return res;
          } catch (err) {
            unbindInstSticky(inst);
            throw err;
          }
        };
        if (coarseOp === 5 && kbt1Mem1Mod) {
          active.isMem1 = true;
          const snap0 = hostHooks.getSliceStats();
          const t0 = performance.now();
          const inst = ensureKbt1Mem1(memory);
          const tw0 = performance.now();
          const execBatch = inst.exports.kbt1_exec_batch_mem1 ?? inst.exports.kbt1_exec_batch;
          if (typeof execBatch !== "function") {
            throw new Error(`KBT1 mem1 missing exec_batch export; got [${Object.keys(inst.exports).join(",")}]`);
          }
          rc = runWithOptionalInlineDtlb(inst, () => execBatch(BigInt(reqVa)));
          const tw1 = performance.now();
          const snap1 = hostHooks.getSliceStats();
          dispatcher._recordOp("KBT1_EXEC_BATCH_MEM1", rc, tw1 - t0, tw1 - tw0, {
            hits: snap1.hits - snap0.hits,
            misses: snap1.misses - snap0.misses,
            codeViolations: (snap1.codeViolations || 0) - (snap0.codeViolations || 0),
          });
        } else if ((coarseOp === 1 || coarseOp === 2 || coarseOp === 3 || coarseOp === 8) && ktx1Mem1Mod) {
          active.isMem1 = true;
          const snap0 = hostHooks.getSliceStats();
          const t0 = performance.now();
          const inst = ensureKtx1Mem1(memory);
          const ex = inst.exports;
          let opName = "KTX1_MEM1";
          const h0 = ex.ktx1_cache_hits();
          const m0 = ex.ktx1_cache_misses();
          const tw0 = performance.now();
          rc = runWithOptionalInlineDtlb(inst, () => {
            if (coarseOp === 1) {
              opName = "KTX1_LOAD_FONT_MEM1";
              return ex.ktx1_load_font_mem(BigInt(reqVa), auxLen >>> 0, BigInt(auxVa));
            } else if (coarseOp === 2) {
              opName = "KTX1_RENDER_RUN_MEM1";
              return ex.ktx1_render_text_run(BigInt(reqVa));
            } else if (coarseOp === 3) {
              opName = "KTX1_DONE_FACE_MEM1";
              return ex.ktx1_done_face(BigInt(auxVa));
            } else {
              opName = "KTX1_RENDER_BATCH_MEM1";
              return ex.ktx1_render_runs_batch_v1(BigInt(reqVa));
            }
          });
          const tw1 = performance.now();
          if (coarseOp === 2 || coarseOp === 8) {
            dispatcher.stats.lruHits += (ex.ktx1_cache_hits() - h0) >>> 0;
            dispatcher.stats.lruMisses += (ex.ktx1_cache_misses() - m0) >>> 0;
          }
          const snap1 = hostHooks.getSliceStats();
          dispatcher._recordOp(opName, rc, tw1 - t0, tw1 - tw0, {
            hits: snap1.hits - snap0.hits,
            misses: snap1.misses - snap0.misses,
            codeViolations: (snap1.codeViolations || 0) - (snap0.codeViolations || 0),
          });
        } else if (((coarseOp >= 9 && coarseOp <= 14) || (coarseOp >= 16 && coarseOp <= 21)) && ktx2Mem1Mod) {
          active.isMem1 = true;
          const snap0 = hostHooks.getSliceStats();
          const t0 = performance.now();
          const inst = ensureKtx2Mem1(memory);
          const ex = inst.exports;
          let opName = "KTX2_MEM1";
          const h0 = ex.ktx2_cache_hits();
          const m0 = ex.ktx2_cache_misses();
          const tw0 = performance.now();
          rc = runWithOptionalInlineDtlb(inst, () => {
            if (coarseOp === 9) {
              opName = "KTX2_LOAD_FONT_MEM1";
              return ex.ktx2_load_font_mem(BigInt(reqVa), auxLen >>> 0, BigInt(auxVa));
            } else if (coarseOp === 10) {
              opName = "KTX2_SHAPE_PARAGRAPH_MEM1";
              return ex.ktx2_shape_and_blit_paragraph(BigInt(reqVa));
            } else if (coarseOp === 11) {
              opName = "KTX2_DONE_FACE_MEM1";
              return ex.ktx2_done_face(BigInt(auxVa));
            } else if (coarseOp === 12) {
              opName = "KTX2_EXPORT_LAYOUT_MEM1";
              return ex.ktx2_export_layout_report(BigInt(auxVa));
            } else if (coarseOp === 13) {
              opName = "KTX2_SHAPE_UTF16_MEM1";
              return ex.ktx2_shape_and_blit_utf16_v1(BigInt(reqVa));
            } else if (coarseOp === 14) {
              opName = "KTX2_SHAPE_UTF16_BATCH_MEM1";
              return ex.ktx2_shape_and_blit_utf16_batch_v1(BigInt(reqVa));
            } else if (coarseOp === 16) {
              opName = "KTX2_MEASURE_UTF16_MEM1";
              return ex.ktx2_measure_utf16_v1(BigInt(reqVa));
            } else if (coarseOp === 17) {
              opName = "KTX2_MEASURE_UTF16_BATCH_MEM1";
              return ex.ktx2_measure_utf16_batch_v1(BigInt(reqVa));
            } else if (coarseOp === 18) {
              opName = "KTX2_GET_TEXT_METRICS_MEM1";
              return ex.ktx2_get_text_metrics_v1(BigInt(reqVa));
            } else if (coarseOp === 19) {
              opName = "KTX2_GET_GLYPH_OUTLINE_MEM1";
              return ex.ktx2_get_glyph_outline_metrics_v1(BigInt(reqVa));
            } else if (coarseOp === 20) {
              opName = "KTX2_GET_GLYPH_OUTLINE_BATCH_MEM1";
              return ex.ktx2_get_glyph_outline_batch_v1(BigInt(reqVa));
            } else {
              opName = "KTX2_GET_CHAR_ABC_WIDTHS_MEM1";
              return ex.ktx2_get_char_abc_widths_v1(BigInt(reqVa));
            }
          });
          const tw1 = performance.now();
          if (coarseOp === 10 || coarseOp === 13 || coarseOp === 14 || coarseOp === 16 || coarseOp === 17) {
            dispatcher.stats.lruHits += (ex.ktx2_cache_hits() - h0) >>> 0;
            dispatcher.stats.lruMisses += (ex.ktx2_cache_misses() - m0) >>> 0;
          }
          const snap1 = hostHooks.getSliceStats();
          dispatcher._recordOp(opName, rc, tw1 - t0, tw1 - tw0, {
            hits: snap1.hits - snap0.hits,
            misses: snap1.misses - snap0.misses,
            codeViolations: (snap1.codeViolations || 0) - (snap0.codeViolations || 0),
          });
        } else if (coarseOp === 15 && kdf2Mem1Mod) {
          active.isMem1 = true;
          const snap0 = hostHooks.getSliceStats();
          const t0 = performance.now();
          const inst = ensureKdf2Mem1(memory);
          const ex = inst.exports;
          const cmdCount = auxLen >>> 0;
          if (cmdCount < 1 || cmdCount > 256) {
            rc = 22;
          } else {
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
              const tw0 = performance.now();
              rc = runWithOptionalInlineDtlb(inst, () => {
                ex.kwfex_comp_reset_state();
                return ex.kwfex_comp_kdf2_dispatch() | 0;
              });
              const tw1 = performance.now();
              if (auxVa !== 0n) {
                const resBytes = new Uint8Array(ex.memory.buffer, resPtr, 32);
                new Uint8Array(memory.buffer, Number(stage), 32).set(resBytes);
                writeGuestBytesFromStage(kernel, memory, cpu, auxVa, Number(stage), 32);
              }
              const snap1 = hostHooks.getSliceStats();
              dispatcher._recordOp("KDF2_EXEC_BATCH_MEM1", rc, tw1 - t0, tw1 - tw0, {
                hits: snap1.hits - snap0.hits,
                misses: snap1.misses - snap0.misses,
                codeViolations: (snap1.codeViolations || 0) - (snap0.codeViolations || 0),
              });
            }
          }
        } else if ((coarseOp === 4 || coarseOp === 6 || coarseOp === 7) && kad1Mem1Mod) {
          active.isMem1 = true;
          const snap0 = hostHooks.getSliceStats();
          const t0 = performance.now();
          const inst = ensureKad1Mem1(memory);
          const ex = inst.exports;
          let opName = "KAD1_MEM1";
          const tw0 = performance.now();
          rc = runWithOptionalInlineDtlb(inst, () => {
            if (coarseOp === 4) {
              opName = "KAD1_DECODE_DIB_MEM1";
              return ex.kad1_decode_asset_to_dib(BigInt(reqVa));
            } else if (coarseOp === 6) {
              opName = "KAD1_DECODE_BATCH_MEM1";
              return ex.kad1_decode_batch_v1(BigInt(reqVa), BigInt(auxVa));
            } else {
              opName = "KAD1_ZLIB_UNCOMPRESS_MEM1";
              return ex.kad1_zlib_uncompress_v1(BigInt(reqVa));
            }
          });
          const tw1 = performance.now();
          const snap1 = hostHooks.getSliceStats();
          dispatcher._recordOp(opName, rc, tw1 - t0, tw1 - tw0, {
            hits: snap1.hits - snap0.hits,
            misses: snap1.misses - snap0.misses,
            codeViolations: (snap1.codeViolations || 0) - (snap0.codeViolations || 0),
          });
        } else {
          active.isMem1 = false;
          rc = dispatcher.dispatch({ op: coarseOp, reqVa, auxVa, auxLen });
        }
        if (rc < 0 && typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
            (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
          unbindAllSticky();
          // Real Linux COW / demand-page fault: unwind cleanly so C2 #118 triggers
          // wp_page_copy and restarts the exact same CPUID RIP transparently.
          return BigInt(3);
        }
        dv.setInt32(28, rc | 0, true);
        const wst = writeGuestBytesFromStage(kernel, memory, cpu, envVa + 28n, Number(stage) + 28, 4);
        if (wst !== 0) {
          if (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
              (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
            unbindAllSticky();
            return BigInt(3);
          }
          return BigInt(-1);
        }
        if (dispatcher.getTelemetry().codeFlagDirectWriteViolations !== 0) {
          throw new Error("FATAL: codeFlagDirectWriteViolations !== 0 in coarse ABI 10 host");
        }
        return BigInt(rc | 0);
      } finally {
        pendingWrite = null;
        active = null;
      }
    }
    if (fallbackHost?.dispatch) {
      return fallbackHost.dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa);
    }
    return BigInt(-8);
  }

  function getCoarseTelemetry() {
    const t = dispatcher.getTelemetry();
    const totalSlices = sliceStats.dtlbFastSliceHits + sliceStats.dtlbSlowFallbacks;
    return {
      ...t,
      dtlbFastSliceHits: sliceStats.dtlbFastSliceHits,
      dtlbPreRefillHits: sliceStats.dtlbPreRefillHits,
      dtlbPostRefillHits: sliceStats.dtlbPostRefillHits,
      dtlbSlowFallbacks: sliceStats.dtlbSlowFallbacks,
      dtlbHitRatePct: totalSlices > 0 ? Number(((sliceStats.dtlbFastSliceHits * 100.0) / totalSlices).toFixed(2)) : 0,
      directCopyBytes: sliceStats.directCopyBytes,
      inlineDtlbBoundCalls: sliceStats.inlineDtlbBoundCalls,
      hostPageSliceCalls: sliceStats.hostPageSliceCalls,
      hostPageSliceReadCalls: sliceStats.hostPageSliceReadCalls,
      hostPageSliceWriteCalls: sliceStats.hostPageSliceWriteCalls,
      hostPreflightCalls: sliceStats.hostPreflightCalls,
      dtlbRefillBatchPages: sliceStats.dtlbRefillBatchPages,
      dtlbV2BoundCalls: sliceStats.dtlbV2BoundCalls,
      stickyBindSkipped: sliceStats.stickyBindSkipped,
      faultOrExitUnbinds: sliceStats.faultOrExitUnbinds,
      kdf2TrapHits: sliceStats.kdf2TrapHits,
      us_per_call: t.calls > 0 ? Number(((t.hostBoundaryMs * 1000.0) / t.calls).toFixed(4)) : 0,
    };
  }

  return {
    dispatch,
    getCoarseTelemetry,
    setAutoSplitOnFirstBlend: (v) => fallbackHost?.setAutoSplitOnFirstBlend?.(v),
    snapshotAndReset: (label, path) => {
      unbindAllSticky();
      if (fallbackHost?.snapshotAndReset) fallbackHost.snapshotAndReset(label, path);
      if (path) {
        const coarsePath = path.replace(/\.json$/, ".coarse.json");
        mkdirSync(dirname(coarsePath), { recursive: true });
        writeFileSync(coarsePath, `${JSON.stringify({ label, coarse: getCoarseTelemetry() }, null, 2)}\n`);
      }
      dispatcher.stats = {
        calls: 0, commits: 0, faultUnwinds: 0, preAcceptFallbacks: 0,
        wasmOnlyMs: 0, hostBoundaryMs: 0, pageSliceHits: 0, pageSliceMisses: 0,
        lruHits: 0, lruMisses: 0, codeFlagDirectWriteViolations: 0, byOp: {},
      };
      sliceStats.hits = 0;
      sliceStats.misses = 0;
      sliceStats.codeViolations = 0;
      sliceStats.dtlbFastSliceHits = 0;
      sliceStats.dtlbPreRefillHits = 0;
      sliceStats.dtlbPostRefillHits = 0;
      sliceStats.dtlbSlowFallbacks = 0;
      sliceStats.directCopyBytes = 0;
      sliceStats.inlineDtlbBoundCalls = 0;
      sliceStats.hostPageSliceCalls = 0;
      sliceStats.hostPageSliceReadCalls = 0;
      sliceStats.hostPageSliceWriteCalls = 0;
      sliceStats.hostPreflightCalls = 0;
      sliceStats.dtlbV2BoundCalls = 0;
      sliceStats.stickyBindSkipped = 0;
      sliceStats.faultOrExitUnbinds = 0;
      sliceStats.kdf2TrapHits = 0;
    },
  };
}
