// SPDX-License-Identifier: MIT
/*
 * Pure browser-compatible ES module loader for the resident Wine 11.0
 * win32u DIB AlphaBlend Wasm component (zero Node/WASI/child_process imports,
 * ONE reusable WebAssembly.Instance, zero per-call instance creation).
 *
 * Integration contract for Z2 (codex/z2-wine-win32u-thunk):
 *   const host = await createWineBlendWasmHost(wasmBytes);
 *   const st   = host.dispatch(req, mm); // req matches kwfex_wine_blend_req_v1 (136 B)
 *   host.reset();
 *   host.destroy();
 *
 * Where mm provides synchronous checked Mixed MM operations:
 *   readSpan(va: bigint, len: number) -> { status: number, bytes: Uint8Array }
 *   writeSpan(va: bigint, bytes: Uint8Array) -> number (0 == OK)
 */

export const KWFEX_FT_OP_WINE_DIB_BLEND_RECTS = 4;
export const KWFEX_WINE_DIB_BLEND_8888 = 1;
export const KWFEX_WINE_DIB_BLEND_32 = 2;

export const KWFEX_WINE_BLEND_OK = 0;
export const KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED = 1;
export const KWFEX_WINE_BLEND_ERR_INVALID_ARG = 2;
export const KWFEX_WINE_BLEND_ERR_GUEST_FAULT = 3;

export const KWFEX_WINE_BLEND_MAGIC = 0x44424c4e;
export const KWFEX_WINE_BLEND_VERSION = 1;
export const KWFEX_WINE_BLEND_MAX_RECTS = 256;

const MASK64 = 0xffffffffffffffffn;

function toU64(v) {
  if (typeof v === "bigint") return v >= 0n && v <= MASK64 ? v : null;
  if (typeof v === "number" && Number.isInteger(v) && v >= 0 && Number.isSafeInteger(v)) return BigInt(v);
  return null;
}

function surfaceBounds(s) {
  const va = toU64(s.bitsVa);
  if (va === null) return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  if (s.width <= 0 || s.height <= 0 || s.bitCount !== 32 || s.reserved !== 0) {
    return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  }
  if (s.compression !== 0 && s.compression !== 3) {
    return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  }
  if (s.stride === 0 || s.stride === -2147483648 || (s.stride & 3) !== 0) {
    return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  }
  const absStride = BigInt(Math.abs(s.stride));
  const rowBytes = BigInt(s.width) * 4n;
  if (absStride < rowBytes) return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };

  const spanDown = BigInt(s.height - 1) * absStride;
  let minVa, maxVa;
  if (s.stride > 0) {
    if (spanDown > MASK64 - va) return { err: KWFEX_WINE_BLEND_ERR_GUEST_FAULT };
    if (rowBytes > MASK64 - (va + spanDown)) return { err: KWFEX_WINE_BLEND_ERR_GUEST_FAULT };
    minVa = va;
    maxVa = va + spanDown + rowBytes;
  } else {
    if (va < spanDown) return { err: KWFEX_WINE_BLEND_ERR_GUEST_FAULT };
    if (rowBytes > MASK64 - va) return { err: KWFEX_WINE_BLEND_ERR_GUEST_FAULT };
    minVa = va - spanDown;
    maxVa = va + rowBytes;
  }
  return { err: 0, minVa, maxVa, len: maxVa - minVa, row0Off: Number(va - minVa) };
}

function writeSurfaceToReq(dv, off, s) {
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

export async function createWineBlendWasmHost(wasmBytes) {
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`expected zero-import browser-safe wasm, got ${imports.length} imports`);
  }
  let inst = await WebAssembly.instantiate(mod, {});
  let ex = inst.exports;
  let destroyed = false;

  const srcPtr = ex.kwfex_wb_src_ptr() >>> 0;
  const srcCap = BigInt(ex.kwfex_wb_src_cap() >>> 0);
  const dstPtr = ex.kwfex_wb_dst_ptr() >>> 0;
  const dstCap = BigInt(ex.kwfex_wb_dst_cap() >>> 0);
  const rectsPtr = ex.kwfex_wb_rects_ptr() >>> 0;
  const reqPtr = ex.kwfex_wb_req_ptr() >>> 0;
  const maxRects = ex.kwfex_wb_max_rects() >>> 0;

  const stats = {
    instanceCount: 1,
    calls: 0,
    hits: 0,
    fallbacks: 0,
    faults: 0,
    rejects: 0,
    bytesRead: 0,
    bytesWritten: 0,
  };

  function memU8() {
    return new Uint8Array(ex.memory.buffer);
  }

  function dispatch(req, mm) {
    if (destroyed) throw new Error("wine win32u wasm host destroyed");
    stats.calls++;

    if (req.magic !== KWFEX_WINE_BLEND_MAGIC || req.version !== KWFEX_WINE_BLEND_VERSION) {
      stats.rejects++;
      return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    }
    if (req.variant !== KWFEX_WINE_DIB_BLEND_8888 && req.variant !== KWFEX_WINE_DIB_BLEND_32) {
      stats.fallbacks++;
      return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    }
    if (req.blendOp !== 0 || req.blendFlags !== 0 || (req.alphaFormat & ~1) !== 0) {
      stats.fallbacks++;
      return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    }
    if (req.numRects < 0 || req.numRects > maxRects) {
      stats.fallbacks++;
      return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    }

    const db = surfaceBounds(req.dst);
    if (db.err) {
      if (db.err === KWFEX_WINE_BLEND_ERR_GUEST_FAULT) stats.faults++;
      else stats.rejects++;
      return db.err;
    }
    const sb = surfaceBounds(req.src);
    if (sb.err) {
      if (sb.err === KWFEX_WINE_BLEND_ERR_GUEST_FAULT) stats.faults++;
      else stats.rejects++;
      return sb.err;
    }
    if (req.numRects === 0) {
      stats.hits++;
      return KWFEX_WINE_BLEND_OK;
    }

    /* Alias / overlap check -> pre-mutation fallback to stock Wine x86! */
    if (db.minVa < sb.maxVa && sb.minVa < db.maxVa) {
      stats.fallbacks++;
      return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    }
    if (db.len > dstCap || sb.len > srcCap) {
      stats.fallbacks++;
      return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    }

    /* Read & validate clipped rects strictly before any pixel read/write. */
    const rectsVa = toU64(req.rectsVa);
    if (rectsVa === null || rectsVa === 0n) {
      stats.rejects++;
      return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    }
    const rectBytes = req.numRects * 16;
    if (BigInt(rectBytes) > MASK64 - rectsVa) {
      stats.faults++;
      return KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    }
    const rr = mm.readSpan(rectsVa, rectBytes);
    if (!rr || rr.status !== 0 || rr.bytes.length !== rectBytes) {
      stats.faults++;
      return KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    }
    stats.bytesRead += rectBytes;

    const rdv = new DataView(rr.bytes.buffer, rr.bytes.byteOffset, rectBytes);
    const rects = [];
    for (let i = 0; i < req.numRects; i++) {
      const l = rdv.getInt32(i * 16 + 0, true);
      const t = rdv.getInt32(i * 16 + 4, true);
      const r = rdv.getInt32(i * 16 + 8, true);
      const b = rdv.getInt32(i * 16 + 12, true);
      if (l < 0 || t < 0 || l >= r || t >= b || r > req.dst.width || b > req.dst.height) {
        stats.rejects++;
        return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      }
      const sl = l + req.offsetX;
      const st = t + req.offsetY;
      const sr = r + req.offsetX;
      const sbY = b + req.offsetY;
      if (sl < 0 || st < 0 || sr > req.src.width || sbY > req.src.height) {
        stats.rejects++;
        return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      }
      rects.push({ l, t, r, b });
    }

    /* Preflight destination writeability across ALL touched clipped spans BEFORE staging or mutating! */
    const dstRow0Va = toU64(req.dst.bitsVa);
    const dstStride = BigInt(req.dst.stride);
    if (typeof mm.preflightWriteSpan === "function") {
      for (const rc of rects) {
        const spanLen = (rc.r - rc.l) * 4;
        for (let y = rc.t; y < rc.b; y++) {
          const rowVa = dstRow0Va + BigInt(y) * dstStride + BigInt(rc.l * 4);
          if (mm.preflightWriteSpan(rowVa, spanLen) !== 0) {
            stats.faults++;
            return KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
          }
        }
      }
    }

    /* Stage source and destination bounding buffers into resident Wasm scratch. */
    const srcLen = Number(sb.len);
    const dstLen = Number(db.len);
    const srcRead = mm.readSpan(sb.minVa, srcLen);
    if (!srcRead || srcRead.status !== 0 || srcRead.bytes.length !== srcLen) {
      stats.faults++;
      return KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    }
    const dstRead = mm.readSpan(db.minVa, dstLen);
    if (!dstRead || dstRead.status !== 0 || dstRead.bytes.length !== dstLen) {
      stats.faults++;
      return KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    }
    stats.bytesRead += srcLen + dstLen;

    const u8 = memU8();
    u8.set(srcRead.bytes, srcPtr);
    u8.set(dstRead.bytes, dstPtr);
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
    writeSurfaceToReq(reqDv, 40, req.dst);
    writeSurfaceToReq(reqDv, 88, req.src);

    /* Execute ORIGINAL Wine 11.0 blend_rects_8888 / blend_rects_32 in resident Wasm! */
    const status = ex.kwfex_wb_dispatch_req(db.row0Off >>> 0, sb.row0Off >>> 0) >>> 0;
    if (status !== KWFEX_WINE_BLEND_OK) {
      if (status === KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED) stats.fallbacks++;
      else stats.rejects++;
      return status;
    }

    /* Atomic writeback: ONLY touched clipped rectangle rows (guards/padding 100% preserved!). */
    const afterU8 = memU8();
    const writeOps = [];
    for (const rc of rects) {
      const spanLen = (rc.r - rc.l) * 4;
      for (let y = rc.t; y < rc.b; y++) {
        const rowVa = dstRow0Va + BigInt(y) * dstStride + BigInt(rc.l * 4);
        const rowOff = Number(rowVa - db.minVa);
        writeOps.push({ va: rowVa, bytes: afterU8.subarray(dstPtr + rowOff, dstPtr + rowOff + spanLen) });
      }
    }
    for (const op of writeOps) {
      if (mm.writeSpan(op.va, op.bytes) !== 0) {
        stats.faults++;
        return KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
      }
      stats.bytesWritten += op.bytes.length;
    }

    stats.hits++;
    return KWFEX_WINE_BLEND_OK;
  }

  function reset() {
    if (destroyed) return;
    ex.kwfex_wb_reset();
  }

  function destroy() {
    if (destroyed) return;
    ex.kwfex_wb_reset();
    destroyed = true;
    inst = null;
    ex = null;
  }

  function getStats() {
    return {
      ...stats,
      destroyed,
      wasmCallCount: destroyed ? 0 : (ex.kwfex_wb_call_count() >>> 0),
      abiVersion: destroyed ? 0 : (ex.kwfex_wb_abi_version() >>> 0),
    };
  }

  return { dispatch, reset, destroy, getStats };
}
