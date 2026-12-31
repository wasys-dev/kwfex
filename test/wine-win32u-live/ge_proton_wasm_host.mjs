// SPDX-License-Identifier: MIT
/*
 * Pure ES module host wrapper for H3 #111's matched GE-Proton11-20 multi-TU
 * zero-import Wasm library (kwfex_ge_proton11_20_win32u_dibdrv.wasm, artifact
 * 18299958704, ValveSoftware/wine @ 1d4d61c6).
 *
 * Exposes the same dispatchDetailed(req, mm) contract as wine_win32u_wasm_host.mjs:
 *   - Strictly enforces zero imports and 1 resident WebAssembly.Instance.
 *   - Exact clipped-row preflightReadSpan / preflightWriteSpan + staging
 *     (untouched pages outside clipped rects are NEVER read or written!).
 *   - Zero vanilla Wine 11.0 .wasm mixing.
 */
const KWFEX_WINE_BLEND_OK = 0;
const KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED = 1;
const KWFEX_WINE_BLEND_ERR_INVALID_ARG = 2;
const KWFEX_WINE_BLEND_ERR_GUEST_FAULT = 3;
const KWFEX_WINE_BLEND_MAGIC = 0x44424c4e;
const KWFEX_WINE_BLEND_VERSION = 1;
const KWFEX_WINE_BLEND_MAX_RECTS = 256;
const MASK64 = 0xffffffffffffffffn;

function toU64(v) {
  if (typeof v === "bigint") return v >= 0n && v <= MASK64 ? v : null;
  if (typeof v === "number" && Number.isInteger(v) && v >= 0 && Number.isSafeInteger(v)) return BigInt(v);
  return null;
}

function surfaceBounds(s) {
  const va = toU64(s.bitsVa);
  if (va === null || s.width <= 0 || s.height <= 0 || s.bitCount !== 32 || s.reserved !== 0) {
    return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  }
  if (s.compression !== 0 && s.compression !== 3) return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  if (s.stride === 0 || s.stride === -2147483648 || (s.stride & 3) !== 0) {
    return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  }
  const absStride = BigInt(Math.abs(s.stride));
  const rowBytes = BigInt(s.width) * 4n;
  if (absStride < rowBytes) return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  const spanDown = BigInt(s.height - 1) * absStride;
  let minVa, maxVa;
  if (s.stride > 0) {
    if (spanDown > MASK64 - va || rowBytes > MASK64 - (va + spanDown)) return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
    minVa = va;
    maxVa = va + spanDown + rowBytes;
  } else {
    if (va < spanDown || rowBytes > MASK64 - va) return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
    minVa = va - spanDown;
    maxVa = va + rowBytes;
  }
  return { err: 0, minVa, maxVa, len: maxVa - minVa, row0Off: Number(va - minVa) };
}

function writeSurface(dv, off, s) {
  dv.setBigUint64(off + 0, toU64(s.bitsVa), true);
  dv.setInt32(off + 8, s.width | 0, true);
  dv.setInt32(off + 12, s.height | 0, true);
  dv.setInt32(off + 16, s.stride | 0, true);
  dv.setUint32(off + 20, s.bitCount >>> 0, true);
  dv.setUint32(off + 24, s.compression >>> 0, true);
  dv.setUint32(off + 28, s.redMask >>> 0, true);
  dv.setUint32(off + 32, s.greenMask >>> 0, true);
  dv.setUint32(off + 36, s.blueMask >>> 0, true);
  dv.setUint8(off + 40, s.redShift & 0xff);
  dv.setUint8(off + 41, s.greenShift & 0xff);
  dv.setUint8(off + 42, s.blueShift & 0xff);
  dv.setUint8(off + 43, s.redLen & 0xff);
  dv.setUint8(off + 44, s.greenLen & 0xff);
  dv.setUint8(off + 45, s.blueLen & 0xff);
  dv.setUint16(off + 46, s.reserved & 0xffff, true);
}

export async function createGeProtonDibdrvWasmHost(wasmBytes) {
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`expected zero-import GE-Proton dibdrv wasm, got ${imports.length} imports`);
  }
  const inst = await WebAssembly.instantiate(mod, {});
  const ex = inst.exports;
  const srcPtr = ex.kwfex_dib_src_ptr() >>> 0;
  const dstPtr = ex.kwfex_dib_dst_ptr() >>> 0;
  const rectsPtr = ex.kwfex_dib_rects_ptr() >>> 0;
  const reqPtr = ex.kwfex_dib_req_ptr() >>> 0;
  const stats = {
    instanceCount: 1,
    calls: 0,
    hits: 0,
    fallbacks: 0,
    faults: 0,
    rejects: 0,
    bytesRead: 0,
    bytesWritten: 0,
    destroyed: false,
    abiVersion: 1,
  };

  function memU8() {
    return new Uint8Array(ex.memory.buffer);
  }

  function dispatchDetailed(req, mm) {
    stats.calls++;
    if (req.magic !== KWFEX_WINE_BLEND_MAGIC || req.version !== KWFEX_WINE_BLEND_VERSION) {
      stats.rejects++;
      return { status: KWFEX_WINE_BLEND_ERR_INVALID_ARG, faultKind: "invalid_arg", committed: false };
    }
    if ((req.variant !== 1 && req.variant !== 2) || req.blendOp !== 0 || req.blendFlags !== 0 ||
        (req.alphaFormat & ~1) !== 0 || req.numRects < 0 || req.numRects > KWFEX_WINE_BLEND_MAX_RECTS) {
      stats.fallbacks++;
      return { status: KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED, faultKind: "unsupported", committed: false };
    }
    const db = surfaceBounds(req.dst);
    const sb = surfaceBounds(req.src);
    if (db.err || sb.err) {
      stats.rejects++;
      return { status: KWFEX_WINE_BLEND_ERR_INVALID_ARG, faultKind: "invalid_arg", committed: false };
    }
    if (req.numRects === 0) {
      stats.hits++;
      return { status: KWFEX_WINE_BLEND_OK, faultKind: "none", committed: false };
    }
    if (db.minVa < sb.maxVa && sb.minVa < db.maxVa) {
      stats.fallbacks++;
      return { status: KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED, faultKind: "unsupported", committed: false };
    }
    const rectsVa = toU64(req.rectsVa);
    if (!rectsVa) {
      stats.rejects++;
      return { status: KWFEX_WINE_BLEND_ERR_INVALID_ARG, faultKind: "invalid_arg", committed: false };
    }
    const rectBytes = req.numRects * 16;
    const rr = mm.readSpan(rectsVa, rectBytes);
    if (!rr || rr.status !== 0 || rr.bytes.length !== rectBytes) {
      stats.faults++;
      return { status: KWFEX_WINE_BLEND_ERR_GUEST_FAULT, faultKind: "page_fault", faultPhase: "stage_read", committed: false };
    }
    stats.bytesRead += rectBytes;
    const rdv = new DataView(rr.bytes.buffer, rr.bytes.byteOffset, rectBytes);
    const srcSpans = [];
    const dstSpans = [];
    for (let i = 0; i < req.numRects; i++) {
      const l = rdv.getInt32(i * 16 + 0, true), t = rdv.getInt32(i * 16 + 4, true);
      const r = rdv.getInt32(i * 16 + 8, true), b = rdv.getInt32(i * 16 + 12, true);
      if (l < 0 || t < 0 || l >= r || t >= b || r > req.dst.width || b > req.dst.height) {
        stats.rejects++;
        return { status: KWFEX_WINE_BLEND_ERR_INVALID_ARG, faultKind: "invalid_arg", committed: false };
      }
      const spanLen = (r - l) * 4;
      for (let y = t; y < b; y++) {
        const dva = toU64(req.dst.bitsVa) + BigInt(y) * BigInt(req.dst.stride) + BigInt(l * 4);
        const sva = toU64(req.src.bitsVa) + BigInt(y + req.offsetY) * BigInt(req.src.stride) + BigInt((l + req.offsetX) * 4);
        dstSpans.push({ va: dva, off: Number(dva - db.minVa), len: spanLen });
        srcSpans.push({ va: sva, off: Number(sva - sb.minVa), len: spanLen });
      }
    }
    // Preflight ALL touched src reads, dst reads, and dst writes before staging/commit.
    for (const [phase, spans, fn] of [
      ["preflight_src_read", srcSpans, mm.preflightReadSpan],
      ["preflight_dst_read", dstSpans, mm.preflightReadSpan],
      ["preflight_dst_write", dstSpans, mm.preflightWriteSpan],
    ]) {
      if (typeof fn === "function") {
        for (const sp of spans) {
          const pf = fn(sp.va, sp.len);
          if (pf && pf.ok === false) {
            stats.faults++;
            return { status: KWFEX_WINE_BLEND_ERR_GUEST_FAULT, faultKind: pf.faultKind, faultPhase: phase, committed: false };
          }
        }
      }
    }
    const u8 = memU8();
    for (const sp of srcSpans) {
      const rd = mm.readSpan(sp.va, sp.len);
      if (!rd || rd.status !== 0) {
        stats.faults++;
        return { status: KWFEX_WINE_BLEND_ERR_GUEST_FAULT, faultKind: "page_fault", faultPhase: "stage_read", committed: false };
      }
      u8.set(rd.bytes, srcPtr + sp.off);
      stats.bytesRead += sp.len;
    }
    for (const sp of dstSpans) {
      const rd = mm.readSpan(sp.va, sp.len);
      if (!rd || rd.status !== 0) {
        stats.faults++;
        return { status: KWFEX_WINE_BLEND_ERR_GUEST_FAULT, faultKind: "page_fault", faultPhase: "stage_read", committed: false };
      }
      u8.set(rd.bytes, dstPtr + sp.off);
      stats.bytesRead += sp.len;
    }
    u8.set(rr.bytes, rectsPtr);
    const reqDv = new DataView(u8.buffer, u8.byteOffset + reqPtr, 136);
    reqDv.setUint32(0, req.magic >>> 0, true);
    reqDv.setUint32(4, req.version >>> 0, true);
    reqDv.setUint32(8, req.variant >>> 0, true);
    reqDv.setUint32(12, req.numRects >>> 0, true);
    reqDv.setBigUint64(16, rectsVa, true);
    reqDv.setInt32(24, req.offsetX | 0, true);
    reqDv.setInt32(28, req.offsetY | 0, true);
    reqDv.setUint8(32, req.blendOp & 0xff);
    reqDv.setUint8(33, req.blendFlags & 0xff);
    reqDv.setUint8(34, req.sourceConstantAlpha & 0xff);
    reqDv.setUint8(35, req.alphaFormat & 0xff);
    reqDv.setUint32(36, (req.flags || 0) >>> 0, true);
    writeSurface(reqDv, 40, req.dst);
    writeSurface(reqDv, 88, req.src);

    const st = ex.kwfex_dib_dispatch_blend(db.row0Off >>> 0, sb.row0Off >>> 0) >>> 0;
    if (st !== KWFEX_WINE_BLEND_OK) {
      if (st === KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED) stats.fallbacks++;
      else stats.rejects++;
      return { status: st, faultKind: st === 1 ? "unsupported" : "invalid_arg", committed: false };
    }
    const afterU8 = memU8();
    for (const sp of dstSpans) {
      const wr = mm.writeSpan(sp.va, afterU8.subarray(dstPtr + sp.off, dstPtr + sp.off + sp.len));
      if (wr !== 0) {
        stats.faults++;
        return { status: KWFEX_WINE_BLEND_ERR_GUEST_FAULT, faultKind: "page_fault", faultPhase: "commit_write", committed: false };
      }
      stats.bytesWritten += sp.len;
    }
    stats.hits++;
    return { status: KWFEX_WINE_BLEND_OK, faultKind: "none", committed: true };
  }

  return {
    dispatch: (req, mm) => dispatchDetailed(req, mm).status,
    dispatchDetailed,
    reset() {},
    destroy() { stats.destroyed = true; },
    getStats: () => ({ ...stats, wasmCallCount: ex.kwfex_dib_call_count() >>> 0 }),
  };
}
