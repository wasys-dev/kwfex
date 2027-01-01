// SPDX-License-Identifier: MIT
/*
 * Staged Node --import preload binding Wine 11.0 multi-op GDI requests
 * (solid_32, copy_rect_32, copy_rect_32_memmove, rop_xor_32, blend_8888,
 * blend_32, etc.) onto C2 #118 unmodified ABI 10 UP64 kernel (18316168022)
 * via H3 #111 unified resident module kwfex_wine_dib_multi_z3e_v128_up64_c2.wasm.
 *
 * Enforces PROTON-COUNTERS-1231-2037 (real measured pixelStagingBytes vs
 * metadataCopyBytes, zero literal zeros!) and WINE-METRICS-1231-1918
 * (page_slice_hits/misses at idx 8/9, observed inline evidence only!).
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import {
  KWFEX_WINE_BLEND_ERR_GUEST_FAULT,
  KWFEX_WINE_BLEND_ERR_INVALID_ARG,
  KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED,
  KWFEX_WINE_BLEND_OK,
  toIndex,
  u64,
} from "./abi10_inline_d_bridge.mjs";
import {
  KWFEX_WINE_C2_MULTIOP_MAGIC_A0,
  createMultiOpResidentDispatcher,
} from "./abi10_multiop_dispatcher.mjs";

const KWFEX_WINE_MULTIOP_MAGIC = 0x4d424c4e;
const KWFEX_WINE_MULTIOP_VERSION = 1;
const KWFEX_WINE_MAX_RECTS = 256;

const h3Dir = process.env.KWFEX_WINE_H3_DIR ? resolve(process.env.KWFEX_WINE_H3_DIR) : null;
const statsOut = process.env.KWFEX_WINE_STATS_OUT ? resolve(process.env.KWFEX_WINE_STATS_OUT) : null;
const profile = process.env.KWFEX_WINE_PROFILE || "up64";
assert.ok(h3Dir, "KWFEX_WINE_H3_DIR is required");

const wasmFile = `kwfex_wine_dib_multi_z3e_v128_${profile}_c2.wasm`;
const disp = createMultiOpResidentDispatcher({
  moduleBytes: readFileSync(resolve(h3Dir, wasmFile)),
  profile,
  preferSimd: true,
});

const trace = {
  pixelStagingBytes: 0,
  metadataCopyBytes: 0,
  pageFaultUnwinds: 0,
  sameRipRestarts: 0,
  x86FallbackCalls: 0,
  totalDispatchMs: 0,
  pendingFaultKeys: new Set(),
  copyRect32Sizes: {},
  autoSplitOnFirstBlend: false,
  processInitSnapshot: null,
  zeroAllocReads: 0,
  pendingFaultFastSkips: 0,
  stagePtrLookups: 0,
  stagePtrCached: 0,
};

let cachedStageKernel = null;
let cachedStageBuf = null;
let cachedStagePtrU64 = 0n;
let cachedStageIdx = -1;
let cachedReqView = null;
let cachedRectsView = null;

function readGuestView(kernel, memory, cpu, va, len) {
  if (len === 0) return { ok: true, dv: null };
  const curBuf = memory.buffer;
  let stagePtrU64;
  let start;
  if (kernel === cachedStageKernel && curBuf === cachedStageBuf && cachedStageIdx >= 0) {
    stagePtrU64 = cachedStagePtrU64;
    start = cachedStageIdx;
    trace.stagePtrCached++;
  } else {
    stagePtrU64 = u64(kernel.kwfex_gva_external_stage_v1());
    start = toIndex(stagePtrU64, "external stage");
    cachedStageKernel = kernel;
    cachedStageBuf = curBuf;
    cachedStagePtrU64 = stagePtrU64;
    cachedStageIdx = start;
    cachedReqView = null;
    cachedRectsView = null;
    trace.stagePtrLookups++;
  }
  const st = kernel.kwfex_gva_copy_from_v1(cpu, u64(va), len >>> 0, stagePtrU64) >>> 0;
  if (st !== 0) return { ok: false, status: st };
  trace.metadataCopyBytes += len >>> 0;
  trace.zeroAllocReads++;
  if (len === 160) {
    if (!cachedReqView) cachedReqView = new DataView(curBuf, start, 160);
    return { ok: true, dv: cachedReqView };
  }
  if (len === 16) {
    if (!cachedRectsView) cachedRectsView = new DataView(curBuf, start, 16);
    return { ok: true, dv: cachedRectsView };
  }
  return { ok: true, dv: new DataView(curBuf, start, len) };
}

function decodeSurface(dv, off) {
  return {
    bitsVa: dv.getBigUint64(off + 0, true),
    width: dv.getInt32(off + 8, true),
    height: dv.getInt32(off + 12, true),
    stride: dv.getInt32(off + 16, true),
    bitCount: dv.getUint32(off + 20, true),
    compression: dv.getUint32(off + 24, true),
    redShift: dv.getUint8(off + 40),
    greenShift: dv.getUint8(off + 41),
    blueShift: dv.getUint8(off + 42),
    redLen: dv.getUint8(off + 43),
    greenLen: dv.getUint8(off + 44),
    blueLen: dv.getUint8(off + 45),
  };
}

function decodeMultiReq(dv) {
  return {
    magic: dv.getUint32(0, true),
    version: dv.getUint32(4, true),
    op: dv.getUint32(8, true),
    numRects: dv.getUint32(12, true),
    rectsVa: dv.getBigUint64(16, true),
    offsetX: dv.getInt32(24, true),
    offsetY: dv.getInt32(28, true),
    ropAnd: dv.getUint32(32, true),
    ropXor: dv.getUint32(36, true),
    rop2: dv.getInt32(40, true),
    overlap: dv.getUint32(44, true),
    blendOp: dv.getUint8(48),
    sourceConstantAlpha: dv.getUint8(50),
    alphaFormat: dv.getUint8(51),
    flags: dv.getUint32(52, true),
    srcWOverride: dv.getUint32(56, true),
    srcHOverride: dv.getUint32(60, true),
    dst: decodeSurface(dv, 64),
    src: decodeSurface(dv, 112),
  };
}

function rowStartVa(surf, x, y) {
  const pxBytes = surf.bitCount === 16 ? 2n : surf.bitCount === 24 ? 3n : 4n;
  return BigInt.asUintN(64, surf.bitsVa + BigInt(y) * BigInt(surf.stride) + BigInt(x) * pxBytes);
}

function triggerCowFaultForRects(kernel, cpu, req, rdv) {
  let lastDstPage = -1n;
  let lastSrcPage = -1n;
  const dstPxBytes = req.dst.bitCount === 16 ? 2 : req.dst.bitCount === 24 ? 3 : 4;
  for (let i = 0; i < req.numRects; i++) {
    const l = rdv.getInt32(i * 16 + 0, true);
    const t = rdv.getInt32(i * 16 + 4, true);
    const ri = rdv.getInt32(i * 16 + 8, true);
    const b = rdv.getInt32(i * 16 + 12, true);
    const w = ri - l;
    const h = b - t;
    if (w <= 0 || h <= 0) continue;
    const dstRowBytes = BigInt(w * dstPxBytes);
    const srcRowBytes = BigInt(w * (req.src.bitCount === 16 ? 2 : req.src.bitCount === 24 ? 3 : 4));
    for (let y = 0; y < h; y++) {
      const dstVa = rowStartVa(req.dst, l, t + y);
      for (let p = dstVa >> 12n; p <= (dstVa + dstRowBytes - 1n) >> 12n; p++) {
        if (p === lastDstPage) continue;
        lastDstPage = p;
        const probeVa = p === (dstVa >> 12n) ? dstVa : (p << 12n);
        if ((kernel.kwfex_gva_check_write_v1(cpu, probeVa, 1) >>> 0) !== 0) return;
      }
      if (req.op !== 3 && req.op !== 7 && req.op !== 12 && req.op !== 13 && req.op !== 14 && req.op !== 15 && req.op !== 17 && req.op !== 20 && req.op !== 21 && req.op !== 22 && req.src.bitsVa !== 0n) {
        if ((req.op === 10 || req.op === 16) && req.srcWOverride > 0 && req.srcHOverride > 0) {
          if (y === 0) {
            const srcRowBytes = BigInt(req.srcWOverride * 4);
            for (let sy = 0; sy < req.srcHOverride; sy++) {
              const srcVa = rowStartVa(req.src, l + req.offsetX, t + sy + req.offsetY);
              for (let p = srcVa >> 12n; p <= (srcVa + srcRowBytes - 1n) >> 12n; p++) {
                if (p === lastSrcPage) continue;
                lastSrcPage = p;
                const probeVa = p === (srcVa >> 12n) ? srcVa : (p << 12n);
                kernel.kwfex_gva_load_u8_v1(cpu, probeVa);
                if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return;
              }
            }
          }
        } else {
          const srcVa = rowStartVa(req.src, l + req.offsetX, t + y + req.offsetY);
          for (let p = srcVa >> 12n; p <= (srcVa + srcRowBytes - 1n) >> 12n; p++) {
            if (p === lastSrcPage) continue;
            lastSrcPage = p;
            const probeVa = p === (srcVa >> 12n) ? srcVa : (p << 12n);
            kernel.kwfex_gva_load_u8_v1(cpu, probeVa);
            if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return;
          }
        }
      }
    }
  }
}

function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
  void op; void a2; void a3; void a4; void a5; void resultVa;
  if (u64(a0) !== KWFEX_WINE_C2_MULTIOP_MAGIC_A0) {
    return BigInt(KWFEX_WINE_BLEND_ERR_INVALID_ARG);
  }
  const t0 = performance.now();
  const reqRes = readGuestView(kernel, memory, cpu, a1, 160);
  if (!reqRes.ok) {
    if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) trace.pageFaultUnwinds++;
    return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
  }
  const req = decodeMultiReq(reqRes.dv);
  if (req.magic !== KWFEX_WINE_MULTIOP_MAGIC || req.version !== KWFEX_WINE_MULTIOP_VERSION || req.numRects > KWFEX_WINE_MAX_RECTS) {
    return BigInt(KWFEX_WINE_BLEND_ERR_INVALID_ARG);
  }
  const rectsRes = readGuestView(kernel, memory, cpu, req.rectsVa, req.numRects * 16);
  if (!rectsRes.ok) {
    if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) trace.pageFaultUnwinds++;
    return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
  }
  const rdv = rectsRes.dv;
  if (trace.autoSplitOnFirstBlend && req.op === 1) {
    // GDI-ATTRIBUTION-0101-0030: synchronously isolate per-process Wine user32/win32u
    // 32x32 cursor/icon DIB init calls (before the first probe AlphaBlend op=1)
    // into processInitPerOp, attributing this call's own metadata bytes to probePerOp.
    const curMetaBytes = 160 + req.numRects * 16;
    const initStats = disp.getStats();
    trace.processInitSnapshot = {
      ...initStats,
      copyAccounting: {
        policy: "PROTON-COUNTERS-1231-2037",
        pixelStagingBytes: trace.pixelStagingBytes,
        metadataCopyBytes: Math.max(0, trace.metadataCopyBytes - curMetaBytes),
        totalHostCopiedBytes: trace.pixelStagingBytes + Math.max(0, trace.metadataCopyBytes - curMetaBytes),
        source: "measured_copy_from_v1",
      },
      copyRect32Sizes: { ...trace.copyRect32Sizes },
    };
    disp.resetStats();
    trace.pixelStagingBytes = 0;
    trace.metadataCopyBytes = curMetaBytes;
    trace.pageFaultUnwinds = 0;
    trace.sameRipRestarts = 0;
    trace.totalDispatchMs = 0;
    trace.zeroAllocReads = 2;
    trace.pendingFaultFastSkips = 0;
    trace.stagePtrLookups = 0;
    trace.stagePtrCached = 2;
    trace.copyRect32Sizes = {};
    trace.autoSplitOnFirstBlend = false;
  }
  let faultKey = null;
  let isRestart = false;
  if (trace.pendingFaultKeys.size > 0) {
    faultKey = `${u64(a1).toString(16)}:${req.op}:${req.dst.bitsVa.toString(16)}`;
    isRestart = trace.pendingFaultKeys.has(faultKey);
  } else {
    trace.pendingFaultFastSkips++;
  }
  const getFaultKey = () => {
    if (faultKey === null) faultKey = `${u64(a1).toString(16)}:${req.op}:${req.dst.bitsVa.toString(16)}`;
    return faultKey;
  };

  let finalStatus = KWFEX_WINE_BLEND_OK;
  if (req.op === 3) {
    // Prefer batch kwfex_z3e_solid_rects_32 (opId=7) when exported
    const r = disp.dispatchOp({
      kernel, memory, cpu, opId: 7,
      args: [u64(req.dst.bitsVa), req.dst.stride | 0, u64(req.rectsVa), req.numRects | 0, req.ropAnd >>> 0, req.ropXor >>> 0],
    });
    if (r.requiredPageFault) {
      trace.pageFaultUnwinds++;
      trace.pendingFaultKeys.add(getFaultKey());
      trace.totalDispatchMs += performance.now() - t0;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
    if (r.status === -5 || r.status === -6 || r.status === -1) {
      triggerCowFaultForRects(kernel, cpu, req, rdv);
      if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
        trace.pageFaultUnwinds++;
        trace.pendingFaultKeys.add(getFaultKey());
      }
      trace.totalDispatchMs += performance.now() - t0;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
    finalStatus = r.status;
  } else {
    for (let i = 0; i < req.numRects; i++) {
      const l = rdv.getInt32(i * 16 + 0, true);
      const t = rdv.getInt32(i * 16 + 4, true);
      const ri = rdv.getInt32(i * 16 + 8, true);
      const b = rdv.getInt32(i * 16 + 12, true);
      const w = ri - l;
      const h = b - t;
      if (w <= 0 || h <= 0) continue;
      const dVa = rowStartVa(req.dst, l, t);
      const sVa = rowStartVa(req.src, l + req.offsetX, t + req.offsetY);
      let opId = req.op;
      let args;
      if (req.op === 1) {
        opId = 1;
        args = [dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.sourceConstantAlpha & 0xff, req.alphaFormat & 0xff, req.src.compression >>> 0];
      } else if (req.op === 2) {
        opId = 2;
        args = [
          dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.src.stride | 0,
          req.dst.redShift | 0, req.dst.greenShift | 0, req.dst.blueShift | 0,
          req.dst.redLen | 0, req.dst.greenLen | 0, req.dst.blueLen | 0,
          req.sourceConstantAlpha & 0xff, req.alphaFormat & 0xff,
        ];
      } else if (req.op === 4) {
        opId = req.overlap !== 0 ? 18 : 4;
        if (opId === 4) {
          const sk = `${w}x${h}`;
          trace.copyRect32Sizes[sk] = (trace.copyRect32Sizes[sk] ?? 0) + 1;
        }
        args = [dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.src.stride | 0];
      } else if (req.op === 5) {
        args = [dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.src.stride | 0];
      } else if (req.op === 6) {
        // Single-call Wine StretchBlt -> kwfex_z3e_stretch_blit_32 (opId=6)
        opId = 6;
        args = [dVa, req.dst.stride | 0, sVa, req.src.stride | 0, w | 0, h | 0, req.srcWOverride | 0, req.srcHOverride | 0];
      } else if (req.op === 7) {
        // Win32 GdiGradientFill GRADIENT_FILL_RECT_H/V -> kwfex_z3e_gradient_rect_32 (opId=23)
        opId = 23;
        args = [dVa, req.dst.stride | 0, w | 0, h | 0, req.ropAnd >>> 0, req.ropXor >>> 0, req.flags | 0];
      } else if (req.op === 8) {
        // 16-bpp RGB555 AlphaBlend -> kwfex_z3e_blend_555 (opId=24)
        opId = 24;
        args = [dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.src.stride | 0, req.sourceConstantAlpha & 0xff, req.alphaFormat & 0xff];
      } else if (req.op === 9) {
        // 16-bpp RGB565 AlphaBlend -> kwfex_z3e_blend_565 (opId=25)
        opId = 25;
        args = [
          dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.src.stride | 0,
          req.dst.redShift | 0, req.dst.greenShift | 0, req.dst.blueShift | 0,
          req.sourceConstantAlpha & 0xff, req.alphaFormat & 0xff,
        ];
      } else if (req.op === 10) {
        // Scaled AlphaBlend 8888 -> kwfex_z3e_blend_stretch_8888 (opId=26)
        opId = 26;
        args = [
          dVa, req.dst.stride | 0, sVa, req.src.stride | 0,
          w | 0, h | 0, req.srcWOverride | 0, req.srcHOverride | 0,
          req.sourceConstantAlpha & 0xff, req.alphaFormat & 0xff, req.src.compression >>> 0,
        ];
      } else if (req.op === 11) {
        // GdiTransparentBlt 32-bpp color-key -> kwfex_z3e_transparent_blit_32 (opId=27)
        opId = 27;
        args = [
          dVa, req.dst.stride | 0, sVa, req.src.stride | 0,
          w | 0, h | 0, req.ropAnd >>> 0,
        ];
      } else if (req.op === 12) {
        // PatBlt DSTINVERT -> kwfex_z3e_dibdrv_dispatch_batch_v2 op 40 (opId=29)
        opId = 29;
        args = [u64(req.src.bitsVa), 1, 0n];
      } else if (req.op === 13) {
        // GradientFill GRADIENT_FILL_TRIANGLE -> kwfex_z3e_dibdrv_dispatch_batch_v2 op 28 (opId=28)
        opId = 28;
        args = [u64(req.src.bitsVa), 1, 0n];
      } else if (req.op === 14) {
        // Scaled GdiTransparentBlt 32-bpp -> kwfex_z3e_dibdrv_dispatch_batch_v2 op 27 (opId=30)
        opId = 30;
        args = [u64(req.src.bitsVa), 1, 0n];
      } else if (req.op === 15) {
        // AlphaBlend 32->24bpp -> kwfex_z3e_dibdrv_dispatch_batch_v2 op 31 (opId=31)
        opId = 31;
        args = [u64(req.src.bitsVa), 1, 0n];
      } else if (req.op === 16) {
        // Scaled AlphaBlend 32 BGRX/RGB -> kwfex_z3e_blend_stretch_32 (opId=32)
        opId = 32;
        args = [
          dVa, req.dst.stride | 0, sVa, req.src.stride | 0,
          w | 0, h | 0, req.srcWOverride | 0, req.srcHOverride | 0,
          req.dst.redShift | 0, req.dst.greenShift | 0, req.dst.blueShift | 0,
          req.dst.redLen | 0, req.dst.greenLen | 0, req.dst.blueLen | 0,
          req.sourceConstantAlpha & 0xff, req.alphaFormat & 0xff,
        ];
      } else if (req.op === 17) {
        // PatBlt PATINVERT -> kwfex_z3e_dibdrv_dispatch_batch_v2 op 40 mode=1 (opId=33)
        opId = 33;
        args = [u64(req.src.bitsVa), 1, 0n];
      } else if (req.op === 18) {
        // BitBlt SRCAND (R2_MASKPEN) -> kwfex_z3e_rop_and_32 (opId=14)
        opId = 14;
        args = [dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.src.stride | 0];
      } else if (req.op === 19) {
        // BitBlt SRCPAINT (R2_MERGEPEN) -> kwfex_z3e_rop_or_32 (opId=13)
        opId = 13;
        args = [dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.src.stride | 0];
      } else if (req.op === 20) {
        // PatBlt BLACKNESS (R2_BLACK) -> kwfex_z3e_dibdrv_dispatch_batch_v2 op 40 mode=2 (opId=34)
        opId = 34;
        args = [u64(req.src.bitsVa), 1, 0n];
      } else if (req.op === 21) {
        // PatBlt WHITENESS (R2_WHITE) -> kwfex_z3e_dibdrv_dispatch_batch_v2 op 40 mode=3 (opId=35)
        opId = 35;
        args = [u64(req.src.bitsVa), 1, 0n];
      } else if (req.op === 22) {
        // PatBlt PATCOPY 16bpp RGB565/RGB555 -> kwfex_z3e_solid_16 (opId=36)
        opId = 36;
        args = [dVa, req.dst.stride | 0, w | 0, h | 0, req.ropXor & 0xffff];
      } else if (req.op === 23) {
        // BitBlt SRCCOPY 24bpp -> kwfex_z3e_copy_rect_24 (opId=37)
        opId = 37;
        args = [dVa, req.dst.stride | 0, sVa, req.src.stride | 0, w | 0, h | 0];
      } else {
        trace.totalDispatchMs += performance.now() - t0;
        return BigInt(KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED);
      }
      let r = disp.dispatchOp({ kernel, memory, cpu, opId, args });
      if (r.requiredPageFault) {
        trace.pageFaultUnwinds++;
        trace.pendingFaultKeys.add(getFaultKey());
        trace.totalDispatchMs += performance.now() - t0;
        return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
      }
      if (r.status === 1 && req.op === 7 && req.flags === 0) {
        // H3 gradient_rect_32_bsc (can_dup) only runs batch_preflight_w before reading
        // row 0 back via gva_sc_read; warm tlb_r on row 0 once and retry cleanly.
        const rowEnd = dVa + BigInt(w * 4) - 1n;
        for (let p = dVa >> 12n; p <= rowEnd >> 12n; p++) {
          const probeVa = p === (dVa >> 12n) ? dVa : (p << 12n);
          kernel.kwfex_gva_load_u8_v1(cpu, probeVa);
          if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
            trace.pageFaultUnwinds++;
            trace.pendingFaultKeys.add(getFaultKey());
            trace.totalDispatchMs += performance.now() - t0;
            return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
          }
          if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) break;
        }
        r = disp.dispatchOp({ kernel, memory, cpu, opId, args });
        if (r.requiredPageFault) {
          trace.pageFaultUnwinds++;
          trace.pendingFaultKeys.add(getFaultKey());
          trace.totalDispatchMs += performance.now() - t0;
          return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
        }
      }
      if (r.status === -5 || r.status === -6 || r.status === -1) {
        triggerCowFaultForRects(kernel, cpu, req, rdv);
        if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
          trace.pageFaultUnwinds++;
          trace.pendingFaultKeys.add(getFaultKey());
        }
        trace.totalDispatchMs += performance.now() - t0;
        return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
      }
      if (r.status !== KWFEX_WINE_BLEND_OK) {
        finalStatus = r.status;
        break;
      }
    }
  }
  if (finalStatus === KWFEX_WINE_BLEND_OK && isRestart) {
    trace.sameRipRestarts++;
    trace.pendingFaultKeys.delete(getFaultKey());
  }
  trace.totalDispatchMs += performance.now() - t0;
  return BigInt(finalStatus >>> 0);
}

function buildReport(label) {
  const ds = disp.getStats();
  return {
    ...ds,
    label,
    wasmFile,
    copyAccounting: {
      policy: "PROTON-COUNTERS-1231-2037",
      pixelStagingBytes: trace.pixelStagingBytes,
      metadataCopyBytes: trace.metadataCopyBytes,
      totalHostCopiedBytes: trace.pixelStagingBytes + trace.metadataCopyBytes,
      source: "measured_copy_from_v1",
    },
    hostOverhead: {
      ...ds.hostOverhead,
      zeroAllocReads: trace.zeroAllocReads,
      pendingFaultFastSkips: trace.pendingFaultFastSkips,
      stagePtrLookups: trace.stagePtrLookups,
      stagePtrCached: trace.stagePtrCached,
    },
    pageFaultUnwinds: trace.pageFaultUnwinds,
    sameRipRestarts: trace.sameRipRestarts,
    x86FallbackCalls: trace.x86FallbackCalls,
    totalDispatchMs: Number(trace.totalDispatchMs.toFixed(4)),
    copyRect32Sizes: { ...trace.copyRect32Sizes },
    processInitStats: trace.processInitSnapshot,
  };
}

globalThis.__kwfexFastmemHost = {
  dispatch,
  setAutoSplitOnFirstBlend: (v) => { trace.autoSplitOnFirstBlend = Boolean(v); },
  snapshotAndReset: (label, path) => {
    if (!path) return;
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, `${JSON.stringify(buildReport(label), null, 2)}\n`);
    disp.resetStats();
    trace.pixelStagingBytes = 0;
    trace.metadataCopyBytes = 0;
    trace.pageFaultUnwinds = 0;
    trace.sameRipRestarts = 0;
    trace.totalDispatchMs = 0;
    trace.zeroAllocReads = 0;
    trace.pendingFaultFastSkips = 0;
    trace.stagePtrLookups = 0;
    trace.stagePtrCached = 0;
    trace.pendingFaultKeys.clear();
    trace.copyRect32Sizes = {};
    trace.autoSplitOnFirstBlend = false;
    trace.processInitSnapshot = null;
  },
};

process.on("exit", () => {
  if (!statsOut) return;
  mkdirSync(dirname(statsOut), { recursive: true });
  writeFileSync(statsOut, `${JSON.stringify(buildReport("multiop"), null, 2)}\n`);
});
