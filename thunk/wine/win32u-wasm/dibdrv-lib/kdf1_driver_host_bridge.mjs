// SPDX-License-Identifier: MIT
/*
 * Reusable zero-copy Phase 2 `KDF1` (128 B) host bridge for unmodified Wine 11.0
 * `kwfex_wine_dibdrv_driver_wasm64.wasm` (pure ES module, zero `node:*` imports).
 *
 * Instantiates the `wasm64` LP64 `dib_driver` module ONCE (resident reuse),
 * binds all 12 irreducible `env.*` Win32u reverse callbacks to strict throwing
 * traps (`trapHits=0` expected on all 6 KDF1 ops), and routes `kwfex_lmm.kpf1_commit`
 * onto a zero-copy C2 `mem1` page-slice backend (or caller-supplied live ABI 10
 * Linux commit hook) with `stagingBytes=0` and zero `mem0` pointer escapes.
 */

export const KDF1_MAGIC = 0x4b444631; // "KDF1" LE
export const KDF1_VERSION = 1;
export const KDF1_BYTES = 128;
export const KPF1_BYTES = 192;

export const KDF1_OPS = Object.freeze({
  PATBLT: 1,
  ALPHABLEND: 2,
  STRETCHBLT: 3,
  BITBLT: 4,
  RECTANGLE: 5,
  LINETO: 6,
});

function resolveOp(op) {
  if (typeof op === "number") {
    if (op >= 1 && op <= 6) return op >>> 0;
    throw new RangeError(`KDF1_INVALID_OP:${op}`);
  }
  const key = String(op || "").toUpperCase();
  const id = KDF1_OPS[key];
  if (!id) throw new RangeError(`KDF1_UNKNOWN_OP:${op}`);
  return id;
}

/**
 * Create a resident KDF1 Phase 2 `dib_driver` bridge.
 *
 * Caller provides either:
 *   - `kpf1Commit(reqBytes192, rectsBytes, numRects) -> statusInt32`, OR
 *   - `{ zcDispatchReq, writeMem1, reqScratchVa, rectsScratchVa }`
 *     wrapping a C2 `dibdrv_full_prims_zc_up64.wasm` instance.
 */
export function createKdf1DriverBridge({
  driverWasmBytes,
  kpf1Commit = null,
  zcDispatchReq = null,
  writeMem1 = null,
  reqScratchVa = 0n,
  rectsScratchVa = 0n,
  onUnexpectedWin32uCallback = null,
}) {
  if (!driverWasmBytes) throw new TypeError("driverWasmBytes is required");
  if (!kpf1Commit && !(zcDispatchReq && writeMem1 && reqScratchVa)) {
    throw new TypeError("provide kpf1Commit or { zcDispatchReq, writeMem1, reqScratchVa }");
  }

  const mod = new WebAssembly.Module(driverWasmBytes);
  const fnImps = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  const envImps = fnImps.filter((i) => i.module === "env");
  const importedWin32uCallbacks = envImps.map((i) => `${i.module}.${i.name}`).sort();

  const stats = {
    dispatches: 0,
    kpf1Commits: 0,
    stagingBytes: 0,
    trapHits: 0,
    cowRestarts: 0,
    codeFlagAborts: 0,
    unmappedAborts: 0,
    fallbackCount: 0,
    lastStatus: 0,
    mem0PointerEscapes: 0,
  };
  const trapNames = [];
  let destroyed = false;
  let ex = null;

  const commitHandler = kpf1Commit
    ? (reqBytes, rectsBytes, numRects) => kpf1Commit(reqBytes, rectsBytes, numRects)
    : (reqBytes, rectsBytes, numRects) => {
        const rq = new Uint8Array(reqBytes);
        const rdv = new DataView(rq.buffer, rq.byteOffset, rq.byteLength);
        if (numRects > 0) {
          if (!rectsScratchVa) return 1;
          writeMem1(rectsScratchVa, rectsBytes);
          rdv.setBigUint64(32, BigInt(rectsScratchVa), true);
        } else {
          rdv.setBigUint64(32, 0n, true);
        }
        writeMem1(reqScratchVa, rq);
        return zcDispatchReq(BigInt(reqScratchVa)) | 0;
      };

  const recordStatus = (rc) => {
    stats.lastStatus = rc | 0;
    if (rc === -5) stats.cowRestarts++;
    else if (rc === -6) stats.codeFlagAborts++;
    else if (rc === -1) stats.unmappedAborts++;
    else if (rc === 1) stats.fallbackCount++;
    return rc | 0;
  };

  const importObj = {
    kwfex_lmm: {
      kpf1_commit: (reqPtr0, rectsPtr0, numRects) => {
        const mem = new Uint8Array(ex.memory.buffer);
        const mem0Bytes = BigInt(mem.byteLength);
        const rOff = Number(reqPtr0);
        const rq = mem.slice(rOff, rOff + KPF1_BYTES);
        const rdv = new DataView(rq.buffer, rq.byteOffset, rq.byteLength);
        const op = rdv.getUint32(8, true);
        const dstVa = rdv.getBigUint64(64, true);
        const srcVa = rdv.getBigUint64(128, true);
        if (dstVa < mem0Bytes || (op !== 1 && srcVa < mem0Bytes)) {
          stats.mem0PointerEscapes++;
          return 2;
        }
        const n = numRects >>> 0;
        const rcs = n > 0 ? mem.slice(Number(rectsPtr0), Number(rectsPtr0) + n * 16) : new Uint8Array(0);
        stats.kpf1Commits++;
        return commitHandler(rq, rcs, n) | 0;
      },
    },
  };

  for (const imp of envImps) {
    importObj[imp.module] = importObj[imp.module] || {};
    importObj[imp.module][imp.name] = () => {
      const key = `${imp.module}.${imp.name}`;
      stats.trapHits++;
      trapNames.push(key);
      if (onUnexpectedWin32uCallback) onUnexpectedWin32uCallback(key);
      throw new Error(`UNEXPECTED_WIN32U_CALLBACK:${key}`);
    };
  }

  ex = new WebAssembly.Instance(mod, importObj).exports;
  const kdfPtr = Number(ex.kwfex_drv_kdf1_req_ptr());
  const dstPtr = Number(ex.kwfex_drv_dst_ptr());
  const driverSize = ex.kwfex_drv_driver_size() >>> 0;
  const physdevSize = ex.kwfex_drv_physdev_size() >>> 0;

  return {
    dispatch(req) {
      if (destroyed) throw new Error("KDF1_BRIDGE_DESTROYED");
      const opId = resolveOp(req.op);
      const buf = new Uint8Array(ex.memory.buffer, kdfPtr, KDF1_BYTES);
      buf.fill(0);
      const dv = new DataView(ex.memory.buffer, kdfPtr, KDF1_BYTES);
      dv.setUint32(0, KDF1_MAGIC, true);
      dv.setUint32(4, KDF1_VERSION, true);
      dv.setUint32(8, opId, true);
      dv.setUint32(12, (req.flags || 0) >>> 0, true);
      dv.setBigUint64(16, BigInt(req.dstVa || 0n), true);
      dv.setBigUint64(24, BigInt(req.srcVa || 0n), true);
      dv.setInt32(32, req.w | 0, true);
      dv.setInt32(36, req.h | 0, true);
      dv.setInt32(40, req.stride | 0, true);
      dv.setInt32(44, req.l | 0, true);
      dv.setInt32(48, req.t | 0, true);
      dv.setInt32(52, req.r | 0, true);
      dv.setInt32(56, req.b | 0, true);
      dv.setUint32(60, (req.rop || 0) >>> 0, true);
      dv.setUint32(64, (req.penColorref || 0) >>> 0, true);
      dv.setUint32(68, (req.brushColorref || 0) >>> 0, true);
      dv.setUint8(72, (req.constAlpha || 0) & 0xff);
      dv.setUint8(73, (req.alphaFmt || 0) & 0xff);
      stats.dispatches++;
      const rc = ex.kwfex_drv_dispatch_kdf1_lmm(BigInt(kdfPtr)) | 0;
      return recordStatus(rc);
    },
    getStats() {
      return { ...stats, trapNames: [...trapNames] };
    },
    getMeta() {
      return {
        gdiDcFuncsBytes: driverSize,
        dibdrvPhysdevBytes: physdevSize,
        driverLogicProvenance: "compiled_upstream_wine_11_0_dibdrv_6_tus",
        mem1ArithmeticProvenance: "h3_mem1_bridge_arithmetic",
        importedWin32uCount: importedWin32uCallbacks.length,
        importedWin32uCallbacks: [...importedWin32uCallbacks],
        mem0DstPtr: dstPtr,
        mem0Bytes: ex.memory.buffer.byteLength,
      };
    },
    getExports() {
      return ex;
    },
    destroy() {
      destroyed = true;
    },
  };
}
