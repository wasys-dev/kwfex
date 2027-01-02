// SPDX-License-Identifier: MIT
/*
 * Self-contained ABI 10 KBT1_MEM1 host for third-party PE profiling (`#129`),
 * with feature-detected zero-JS inline DTLB binding (`kwfex_mem1_bind_dtlb`)
 * and strict try/finally unbinding `(0n, 0n, 0n)`.
 *
 * Strictly isolated from #124's `test/real-app-profile/coarse_abi10_host.mjs`.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";

const KWFEX_COARSE_MAGIC_KWXC = 0x4b575843n; // "KWXC"
const KWFEX_COARSE_OP_KBT1 = 5;
const PAGE_BYTES = 4096;
const PAGE_BYTES_BIG = 4096n;
const PAGE_MASK_BIG = 4095n;
const DTLB_MASK_BIG = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const MAX_STAGE_BYTES = 4096;
const MAX_DIRECT_SLICE_BYTES = 262144;
const MAX_BATCH_REFILL_PAGES = 32;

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

export function createTpCoarseHost({ kbt1Path, fallbackHost = null }) {
  const kbt1Bytes = readFileSync(kbt1Path);
  const kbt1Mod = new WebAssembly.Module(kbt1Bytes);
  for (const imp of WebAssembly.Module.imports(kbt1Mod)) {
    if (imp.module !== "kwfex_guestva_raw" && imp.module !== "kwfex_backing_raw" && imp.module !== "kwfex_guest_mem") {
      throw new Error(`kbt1 mem1 forbidden import: ${imp.module}.${imp.name}`);
    }
  }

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

  let privMem = null;
  let cachedPrivBuf = null;
  let cachedPrivDv = null;
  let cachedPrivU8 = null;
  const ensurePrivViews = () => {
    if (!privMem) return;
    if (privMem.buffer !== cachedPrivBuf) {
      cachedPrivBuf = privMem.buffer;
      cachedPrivDv = new DataView(cachedPrivBuf);
      cachedPrivU8 = new Uint8Array(cachedPrivBuf);
    }
  };

  let boundInst = null;
  let boundGuestMem = null;
  let active = null;
  let pendingWrite = null;
  let layoutVerifiedKernel = null;
  let layoutOk = false;

  const stats = {
    calls: 0,
    commits: 0,
    faultUnwinds: 0,
    wasmMs: 0,
    hostBoundaryMs: 0,
    inlineDtlbExported: false,
    inlineDtlbV2Exported: false,
    inlineDtlbBoundCalls: 0,
    inlineDtlbV2BoundCalls: 0,
    asidSwitches: 0,
    hostPageSliceCalls: 0,
    dtlbFastSliceHits: 0,
    dtlbPreRefillHits: 0,
    dtlbPostRefillHits: 0,
    dtlbSlowFallbacks: 0,
    batchRefillCalls: 0,
    batchRefillPages: 0,
    preflightReadCalls: 0,
    preflightWriteCalls: 0,
    copyB: 0,
    codeFlagDirectWriteViolations: 0,
  };

  const asidByBases = new Map();
  let nextAsid = 1n;
  let lastAsid = 0n;
  const resolveAsid = (rBase, wBase) => {
    const key = `${rBase}:${wBase}`;
    let id = asidByBases.get(key);
    if (id === undefined) {
      id = nextAsid++;
      asidByBases.set(key, id);
    }
    if (lastAsid !== 0n && lastAsid !== id) stats.asidSwitches++;
    lastAsid = id;
    return id;
  };

  const readU8 = (va) => active.kernel.kwfex_gva_load_u8_v1(active.cpu, u64(va)) & 0xff;

  function readGuestBytesToStage(kernel, memory, cpu, va, stageOff, len) {
    ensureGuestViews(memory.buffer);
    if (typeof kernel.kwfex_gva_copy_from_v1 === "function") {
      return kernel.kwfex_gva_copy_from_v1(cpu, u64(va), len >>> 0, BigInt(stageOff)) >>> 0;
    }
    for (let i = 0; i < len; i++) {
      cachedGuestU8[stageOff + i] = kernel.kwfex_gva_load_u8_v1(cpu, u64(va) + BigInt(i)) & 0xff;
      if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return 1;
    }
    return 0;
  }

  function writeGuestBytesFromStage(kernel, memory, cpu, va, stageOff, len) {
    ensureGuestViews(memory.buffer);
    if (typeof kernel.kwfex_gva_copy_to_v1 === "function") {
      return kernel.kwfex_gva_copy_to_v1(cpu, u64(va), len >>> 0, BigInt(stageOff)) >>> 0;
    }
    return 1;
  }

  function makeImports() {
    return {
      kwfex_guestva_raw: {
        page_slice_read_span: (va, maxBytes, outOffPtr) => {
          stats.hostPageSliceCalls++;
          const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
          if (nMax === 0) return 0;
          const { kernel, cpu, fastCtx } = active;
          if (fastCtx) {
            const baseVa = u64(va);
            let direct = resolveDirectSlice(fastCtx, baseVa, nMax, false);
            let refilled = false;
            if (!direct.hit) {
              // Cold miss: 32-page contiguous batch refill, then retry direct lookup once.
              refilled = true;
              const firstPage = baseVa & ~PAGE_MASK_BIG;
              const endPage = (baseVa + BigInt(nMax - 1)) & ~PAGE_MASK_BIG;
              const maxPages = Math.min(MAX_BATCH_REFILL_PAGES, Number((endPage - firstPage) >> 12n) + 1);
              stats.batchRefillCalls++;
              let tailStopped = false;
              for (let p = 0; p < maxPages; p++) {
                const pAddr = firstPage + BigInt(p) * PAGE_BYTES_BIG;
                if (lookupDtlbPage(fastCtx.dv, fastCtx.bufLen, fastCtx.tlbRBase, pAddr, false).hit) break;
                readU8(p === 0 ? baseVa : pAddr);
                stats.batchRefillPages++;
                const st = kernel.kwfex_gva_last_status_v1() >>> 0;
                const rpf = typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                            (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
                if (st !== 0 || rpf) {
                  if (p > 0) tailStopped = true;
                  break;
                }
              }
              if (tailStopped) readU8(baseVa);
              direct = resolveDirectSlice(fastCtx, baseVa, nMax, false);
            }
            if (direct.hit) {
              ensurePrivViews();
              cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(direct.hostOff), true);
              stats.dtlbFastSliceHits++;
              if (refilled) stats.dtlbPostRefillHits++;
              else stats.dtlbPreRefillHits++;
              return direct.len;
            }
          }
          // mem1 reads directly from kwfex_guest_mem.memory — never bounce through external_stage_v1.
          stats.dtlbSlowFallbacks++;
          return -1;
        },
        page_slice_write_span: (va, maxBytes, outOffPtr) => {
          stats.hostPageSliceCalls++;
          const nMax = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_DIRECT_SLICE_BYTES));
          if (nMax === 0) return 0;
          const { kernel, cpu, fastCtx } = active;
          const addr = u64(va);
          if (fastCtx) {
            let direct = resolveDirectSlice(fastCtx, addr, nMax, true);
            if (direct.faultCode === -6) {
              stats.dtlbSlowFallbacks++;
              return -6;
            }
            let refilled = false;
            if (!direct.hit) {
              refilled = true;
              const firstPage = addr & ~PAGE_MASK_BIG;
              const endPage = (addr + BigInt(nMax - 1)) & ~PAGE_MASK_BIG;
              const maxPages = Math.min(MAX_BATCH_REFILL_PAGES, Number((endPage - firstPage) >> 12n) + 1);
              stats.batchRefillCalls++;
              let tailStopped = false;
              for (let p = 0; p < maxPages; p++) {
                const pAddr = firstPage + BigInt(p) * PAGE_BYTES_BIG;
                const probe = lookupDtlbPage(fastCtx.dv, fastCtx.bufLen, fastCtx.tlbWBase, pAddr, true);
                if (probe.faultCode === -6) {
                  if (p === 0) { stats.dtlbSlowFallbacks++; return -6; }
                  break;
                }
                if (probe.hit) break;
                const qVa = p === 0 ? addr : pAddr;
                const qOff = Number(qVa & PAGE_MASK_BIG);
                const qLen = Math.min(nMax - (p === 0 ? 0 : Number(pAddr - addr)), PAGE_BYTES - qOff);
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
              if (tailStopped) kernel.kwfex_gva_check_write_v1(cpu, addr, 1);
              direct = resolveDirectSlice(fastCtx, addr, nMax, true);
            }
            if (direct.faultCode === -6) {
              stats.dtlbSlowFallbacks++;
              return -6;
            }
            if (direct.hit) {
              pendingWrite = { va: addr, backOff: BigInt(direct.hostOff), len: direct.len, isDirect: true };
              ensurePrivViews();
              cachedPrivDv.setBigUint64(Number(outOffPtr), BigInt(direct.hostOff), true);
              stats.dtlbFastSliceHits++;
              if (refilled) stats.dtlbPostRefillHits++;
              else stats.dtlbPreRefillHits++;
              return direct.len;
            }
          }
          // mem1 never writes through external_stage_v1 — fail closed on unresolved write span.
          stats.dtlbSlowFallbacks++;
          return -1;
        },
        preflight_read_span: (va, len) => {
          stats.preflightReadCalls++;
          const n = Number(len);
          if (n <= 0) return 0;
          const base = u64(va);
          const { kernel, fastCtx } = active;
          let warmedAny = false;
          for (let off = 0; off < n; off += PAGE_BYTES) {
            const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
            if (fastCtx && lookupDtlbPage(fastCtx.dv, fastCtx.bufLen, fastCtx.tlbRBase, pAddr, false).hit) continue;
            readU8(base + BigInt(off));
            if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
            if (fastCtx && !warmedAny) {
              // Speculatively warm up to 31 trailing OS-mapped pages in DTLB;
              // clear sticky fault flags on early stop so valid spans never restart.
              warmedAny = true;
              stats.batchRefillCalls++;
              let tailStopped = false;
              for (let p = 1; p < MAX_BATCH_REFILL_PAGES; p++) {
                const tPage = pAddr + BigInt(p) * PAGE_BYTES_BIG;
                if (lookupDtlbPage(fastCtx.dv, fastCtx.bufLen, fastCtx.tlbRBase, tPage, false).hit) break;
                readU8(tPage);
                stats.batchRefillPages++;
                const st = kernel.kwfex_gva_last_status_v1() >>> 0;
                const rpf = typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                            (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
                if (st !== 0 || rpf) { tailStopped = true; break; }
              }
              if (tailStopped) readU8(base + BigInt(off));
            }
          }
          if ((n - 1) % PAGE_BYTES !== 0) {
            const lastAddr = base + BigInt(n - 1);
            if (!(fastCtx && lookupDtlbPage(fastCtx.dv, fastCtx.bufLen, fastCtx.tlbRBase, lastAddr & ~PAGE_MASK_BIG, false).hit)) {
              readU8(lastAddr);
              if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
            }
          }
          return 0;
        },
        preflight_write_span: (va, len) => {
          stats.preflightWriteCalls++;
          const n = Number(len);
          if (n <= 0) return 0;
          const base = u64(va);
          const { kernel, cpu, fastCtx } = active;
          let warmedAny = false;
          for (let off = 0; off < n; off += PAGE_BYTES) {
            const pAddr = (base + BigInt(off)) & ~PAGE_MASK_BIG;
            if (fastCtx) {
              const res = lookupDtlbPage(fastCtx.dv, fastCtx.bufLen, fastCtx.tlbWBase, pAddr, true);
              if (res.faultCode === -6) return -6;
              if (res.hit) continue;
            }
            const chunk = Math.min(PAGE_BYTES, n - off);
            const st = kernel.kwfex_gva_check_write_v1(cpu, base + BigInt(off), chunk) >>> 0;
            if (st !== 0) return st === 2 ? -6 : st === 5 ? -5 : -1;
            if (fastCtx && !warmedAny) {
              // Speculatively warm up to 31 trailing OS-mapped writable pages in DTLB;
              // clear sticky fault flags on early stop so valid spans never restart.
              warmedAny = true;
              stats.batchRefillCalls++;
              let tailStopped = false;
              for (let p = 1; p < MAX_BATCH_REFILL_PAGES; p++) {
                const tPage = pAddr + BigInt(p) * PAGE_BYTES_BIG;
                const probe = lookupDtlbPage(fastCtx.dv, fastCtx.bufLen, fastCtx.tlbWBase, tPage, true);
                if (probe.faultCode === -6 || probe.hit) break;
                const tst = kernel.kwfex_gva_check_write_v1(cpu, tPage, 1) >>> 0;
                stats.batchRefillPages++;
                const rpf = typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
                            (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
                if (tst !== 0 || rpf) { tailStopped = true; break; }
              }
              if (tailStopped) kernel.kwfex_gva_check_write_v1(cpu, base + BigInt(off), 1);
            }
          }
          if ((n - 1) % PAGE_BYTES !== 0) {
            const lastAddr = base + BigInt(n - 1);
            let lastOk = false;
            if (fastCtx) {
              const res = lookupDtlbPage(fastCtx.dv, fastCtx.bufLen, fastCtx.tlbWBase, lastAddr & ~PAGE_MASK_BIG, true);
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
          ensurePrivViews();
          ensureGuestViews(active.memory.buffer);
          cachedPrivU8.set(cachedGuestU8.subarray(Number(srcBackOff), Number(srcBackOff) + n), Number(dstPriv));
        },
        copy_p2b: (dstBackOff, srcPriv, len) => {
          const n = len | 0;
          if (n <= 0) return;
          if (!pendingWrite || BigInt(dstBackOff) !== pendingWrite.backOff || n > pendingWrite.len) {
            stats.codeFlagDirectWriteViolations++;
            throw new Error("FATAL: copy_p2b without matching authorized page_slice_write_span");
          }
          const { kernel, memory, cpu } = active;
          const pw = pendingWrite;
          pendingWrite = null;
          ensurePrivViews();
          ensureGuestViews(memory.buffer);
          cachedGuestU8.set(cachedPrivU8.subarray(Number(srcPriv), Number(srcPriv) + n), Number(dstBackOff));
          if (pw.isDirect) return;
          const st = writeGuestBytesFromStage(kernel, memory, cpu, pw.va, Number(dstBackOff), n);
          if (st !== 0) throw new Error(`FATAL: copy_p2b flush failed status=${st}`);
        },
      },
    };
  }

  function ensureInst(guestMem) {
    if (!boundInst || boundGuestMem !== guestMem) {
      const imps = makeImports();
      imps.kwfex_guest_mem = { memory: guestMem };
      boundInst = new WebAssembly.Instance(kbt1Mod, imps);
      boundGuestMem = guestMem;
      privMem = boundInst.exports.memory ?? null;
      cachedPrivBuf = null;
      stats.inlineDtlbExported = typeof boundInst.exports.kwfex_mem1_bind_dtlb === "function";
      stats.inlineDtlbV2Exported = typeof boundInst.exports.kwfex_mem1_bind_dtlb_v2 === "function";
    }
    return boundInst;
  }

  function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
    if (u64(a0) === KWFEX_COARSE_MAGIC_KWXC) {
      const t0 = performance.now();
      const envVa = u64(a1);
      if (kernel !== layoutVerifiedKernel) {
        layoutVerifiedKernel = kernel;
        layoutOk = validateC2DtlbLayout(kernel);
      }
      const fastCtx = (layoutOk && (kernel.kwfex_inline_binding_allowed_v1(cpu) >>> 0) === 1)
        ? (() => {
            ensureGuestViews(memory.buffer);
            return {
              dv: cachedGuestDv,
              bufLen: cachedGuestBuf.byteLength,
              tlbRBase: Number(u64(kernel.kwfex_inline_tlb_read_base_v1(cpu))),
              tlbWBase: Number(u64(kernel.kwfex_inline_tlb_write_base_v1(cpu))),
            };
          })()
        : null;

      active = { kernel, memory, cpu, fastCtx };
      pendingWrite = null;
      try {
        const stage = BigInt(kernel.kwfex_gva_external_stage_v1());
        if (readGuestBytesToStage(kernel, memory, cpu, envVa, Number(stage), 32) !== 0) {
          if (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
              (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
            stats.faultUnwinds++;
            return BigInt(3);
          }
          return BigInt(-1);
        }
        ensureGuestViews(memory.buffer);
        const coarseOp = cachedGuestDv.getUint32(Number(stage) + 0, true);
        const reqVa = cachedGuestDv.getBigUint64(Number(stage) + 8, true);
        if (coarseOp !== KWFEX_COARSE_OP_KBT1) return BigInt(-8);

        const inst = ensureInst(memory);
        const ex = inst.exports;
        const bindFnV2 = typeof ex.kwfex_mem1_bind_dtlb_v2 === "function" ? ex.kwfex_mem1_bind_dtlb_v2 : null;
        const bindFn = typeof ex.kwfex_mem1_bind_dtlb === "function" ? ex.kwfex_mem1_bind_dtlb : null;
        const canBindV2 = Boolean(bindFnV2 && fastCtx);
        const asidId = canBindV2 ? resolveAsid(fastCtx.tlbRBase, fastCtx.tlbWBase) : 0n;
        let bound = false;
        let boundV2 = false;
        let rc = -1;
        stats.calls++;
        const tw0 = performance.now();
        try {
          if (canBindV2) {
            bindFnV2(BigInt(fastCtx.tlbRBase), BigInt(fastCtx.tlbWBase), BigInt(fastCtx.bufLen), asidId);
            boundV2 = true;
            stats.inlineDtlbBoundCalls++;
            stats.inlineDtlbV2BoundCalls++;
          } else if (bindFn && fastCtx) {
            bindFn(BigInt(fastCtx.tlbRBase), BigInt(fastCtx.tlbWBase), BigInt(fastCtx.bufLen));
            bound = true;
            stats.inlineDtlbBoundCalls++;
          }
          rc = ex.kbt1_exec_batch_mem1(BigInt(reqVa)) | 0;
        } finally {
          if (boundV2) bindFnV2(0n, 0n, 0n, asidId);
          else if (bound) bindFn(0n, 0n, 0n);
        }
        const tw1 = performance.now();
        stats.wasmMs += tw1 - tw0;
        stats.hostBoundaryMs += tw1 - t0;

        if (rc === 0) stats.commits++;
        if (rc < 0 && typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
            (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
          stats.faultUnwinds++;
          return BigInt(3);
        }
        cachedGuestDv.setInt32(Number(stage) + 28, rc, true);
        const wst = writeGuestBytesFromStage(kernel, memory, cpu, envVa + 28n, Number(stage) + 28, 4);
        if (wst !== 0) {
          if (typeof kernel.kwfex_gva_required_page_fault_v1 === "function" &&
              (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
            stats.faultUnwinds++;
            return BigInt(3);
          }
          return BigInt(-1);
        }
        if (stats.codeFlagDirectWriteViolations !== 0) {
          throw new Error("FATAL: codeFlagDirectWriteViolations !== 0 in tp_coarse_host");
        }
        return BigInt(rc);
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

  let lastOpStats = [0n, 0n, 0n, 0n, 0n, 0n];
  const readOpStatsDelta = (advance = false) => {
    if (!boundInst || typeof boundInst.exports.kbt1_mem1_get_op_stats !== "function" || !privMem) {
      return null;
    }
    const scratchOff = 128;
    if (privMem.buffer.byteLength < scratchOff + 48) return null;
    const saved = new Uint8Array(privMem.buffer.slice(scratchOff, scratchOff + 48));
    boundInst.exports.kbt1_mem1_get_op_stats(BigInt(scratchOff));
    ensurePrivViews();
    const cur = [0, 8, 16, 24, 32, 40].map((off) => cachedPrivDv.getBigUint64(scratchOff + off, true));
    cachedPrivU8.set(saved, scratchOff);
    const delta = cur.map((v, i) => Number(v >= lastOpStats[i] ? v - lastOpStats[i] : v));
    if (advance) lastOpStats = cur;
    return {
      solid: delta[0],
      copy: delta[1],
      glyph_aa16: delta[2],
      reuse_hits: delta[3],
      other: delta[4],
      batches: delta[5],
    };
  };

  return {
    dispatch,
    getTelemetry: () => {
      const totalSlices = stats.dtlbFastSliceHits + stats.dtlbSlowFallbacks;
      const opStats = readOpStatsDelta(false);
      return {
        ...stats,
        dtlbTier: stats.inlineDtlbV2Exported ? "v2" : stats.inlineDtlbExported ? "v1" : "none",
        inlineDtlbV2BoundCalls: stats.inlineDtlbV2Exported ? stats.inlineDtlbV2BoundCalls : null,
        asidSwitches: stats.inlineDtlbV2Exported ? stats.asidSwitches : null,
        refillBatchSize: MAX_BATCH_REFILL_PAGES,
        opStats,
        wasmMs: Number(stats.wasmMs.toFixed(3)),
        hostBoundaryMs: Number(stats.hostBoundaryMs.toFixed(3)),
        dtlbHitRatePct: totalSlices > 0 ? Number(((stats.dtlbFastSliceHits * 100.0) / totalSlices).toFixed(2)) : 0,
      };
    },
    snapshotAndReset: (label, path) => {
      if (fallbackHost?.snapshotAndReset) fallbackHost.snapshotAndReset(label, path);
      const opStats = readOpStatsDelta(true);
      if (path) {
        const coarsePath = path.replace(/\.json$/, ".coarse.json");
        mkdirSync(dirname(coarsePath), { recursive: true });
        writeFileSync(coarsePath, `${JSON.stringify({ label, coarse: { ...stats, dtlbTier: stats.inlineDtlbV2Exported ? "v2" : stats.inlineDtlbExported ? "v1" : "none", inlineDtlbV2BoundCalls: stats.inlineDtlbV2Exported ? stats.inlineDtlbV2BoundCalls : null, asidSwitches: stats.inlineDtlbV2Exported ? stats.asidSwitches : null, refillBatchSize: MAX_BATCH_REFILL_PAGES, opStats, wasmMs: Number(stats.wasmMs.toFixed(3)), hostBoundaryMs: Number(stats.hostBoundaryMs.toFixed(3)) } }, null, 2)}\n`);
      }
      stats.calls = 0; stats.commits = 0; stats.faultUnwinds = 0;
      stats.wasmMs = 0; stats.hostBoundaryMs = 0;
      stats.inlineDtlbBoundCalls = 0; stats.inlineDtlbV2BoundCalls = 0; stats.asidSwitches = 0;
      stats.hostPageSliceCalls = 0;
      stats.dtlbFastSliceHits = 0; stats.dtlbPreRefillHits = 0; stats.dtlbPostRefillHits = 0;
      stats.dtlbSlowFallbacks = 0; stats.batchRefillCalls = 0; stats.batchRefillPages = 0;
      stats.preflightReadCalls = 0; stats.preflightWriteCalls = 0;
      stats.copyB = 0; stats.codeFlagDirectWriteViolations = 0;
    },
  };
}
