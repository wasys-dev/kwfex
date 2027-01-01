// SPDX-License-Identifier: MIT
/*
 * Reusable zero-copy Phase 2 `KDF1` (128 B) host bridge for unmodified Wine 11.0
 * `kwfex_wine_dibdrv_driver_wasm64.wasm` (pure ES module, zero `node:*` imports).
 *
 * Instantiates the `wasm64` LP64 `dib_driver` module ONCE (resident reuse),
 * binds all 12 irreducible `env.*` Win32u reverse callbacks to strict throwing
 * traps (`trapHits=0` expected on all 6 KDF1 ops), and routes `kwfex_lmm.kpf1_commit`
 * onto a zero-copy C2 `mem1` page-slice backend (or caller-supplied live ABI 10
 * Linux commit hook) with `stagingBytes=0`. GuestVAs are bound to each
 * dispatch; their numeric values may also be offsets in private mem0.
 */

export const KDF1_MAGIC = 0x4b444631; // "KDF1" LE
export const KDF1_VERSION = 1;
export const KDF1_BYTES = 128;
export const KPF1_BYTES = 192;

export const DRIVER_PROVENANCE = "compiled_upstream_wine11_dibdrv_6_tus";
export const PIXEL_PROVIDER_MODES = Object.freeze({
  C1_LLVM_AUTO_FASTMEM: "c1_llvm_auto_fastmem",
  H3_MEM1_BRIDGE_ARITHMETIC: "h3_mem1_bridge_arithmetic",
});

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
    if (Number.isInteger(op) && op >= 1 && op <= 6) return op;
    throw new RangeError(`KDF1_INVALID_OP:${op}`);
  }
  const key = String(op || "").toUpperCase();
  const id = KDF1_OPS[key];
  if (!id) throw new RangeError(`KDF1_UNKNOWN_OP:${op}`);
  return id;
}

function guestVa(value) {
  const va = BigInt(value ?? 0n);
  if (va < 0n || va > 0xffffffffffffffffn) throw new RangeError("KDF1_INVALID_GUEST_VA");
  return va;
}

// A source-independent ROP3 can be lowered to solid_rects even for a blit.
function ropUsesSource(rop) {
  const truth = (rop >>> 16) & 0xff;
  return (truth & 0x33) !== ((truth >>> 2) & 0x33);
}

/**
 * Create a resident KDF1 Phase 2 `dib_driver` bridge.
 *
 * Pluggable pixel provider (in priority order):
 *   1. `kpf1Dispatcher`: `{ dispatch(reqBytes192, rectsBytes, numRects) | dispatchReq(va), mode?, provenance? }`
 *   2. `kpf1WasmBytes` (+ `kpf1Imports`, optional `kpf1ExportName`, `writeMem1`, `reqScratchVa`, `rectsScratchVa`)
 *   3. `kpf1Commit(reqBytes192, rectsBytes, numRects) -> statusInt32`
 *   4. `zcDispatchReq(va)` + `writeMem1` + `reqScratchVa` (+ `rectsScratchVa`)
 *
 * `pixelProviderMode` must be `"c1_llvm_auto_fastmem"` or `"h3_mem1_bridge_arithmetic"`.
 * When `pixelProviderMode === "c1_llvm_auto_fastmem"`, an explicit `pixelProviderProvenance`
 * (or `kpf1Dispatcher.provenance`) string is required and passed through verbatim.
 */
export function createKdf1DriverBridge({
  driverWasmBytes,
  kpf1WasmBytes = null,
  kpf1Imports = null,
  kpf1ExportName = "kwfex_dib_zc_dispatch_req",
  kpf1Dispatcher = null,
  kpf1Commit = null,
  zcDispatchReq = null,
  writeMem1 = null,
  reqScratchVa = 0n,
  rectsScratchVa = 0n,
  pixelProviderMode = null,
  pixelProviderProvenance = null,
  onUnexpectedWin32uCallback = null,
}) {
  if (!driverWasmBytes) throw new TypeError("driverWasmBytes is required");

  const resolvedMode = pixelProviderMode || kpf1Dispatcher?.mode || PIXEL_PROVIDER_MODES.H3_MEM1_BRIDGE_ARITHMETIC;
  if (
    resolvedMode !== PIXEL_PROVIDER_MODES.C1_LLVM_AUTO_FASTMEM &&
    resolvedMode !== PIXEL_PROVIDER_MODES.H3_MEM1_BRIDGE_ARITHMETIC
  ) {
    throw new TypeError(`INVALID_PIXEL_PROVIDER_MODE:${resolvedMode}`);
  }
  const explicitProv = pixelProviderProvenance ?? kpf1Dispatcher?.provenance ?? null;
  if (resolvedMode === PIXEL_PROVIDER_MODES.C1_LLVM_AUTO_FASTMEM && (!explicitProv || typeof explicitProv !== "string")) {
    throw new TypeError("c1_llvm_auto_fastmem requires explicit pixelProviderProvenance");
  }
  const resolvedPixelProvenance = explicitProv ? String(explicitProv) : resolvedMode;

  let residentKpf1DispatchReq = zcDispatchReq;
  if (kpf1WasmBytes) {
    const kpf1Mod = new WebAssembly.Module(kpf1WasmBytes);
    const kpf1Ex = new WebAssembly.Instance(kpf1Mod, kpf1Imports || {}).exports;
    const fn = kpf1Ex[kpf1ExportName];
    if (typeof fn !== "function") {
      throw new TypeError(`KPF1_EXPORT_MISSING:${kpf1ExportName}`);
    }
    residentKpf1DispatchReq = (va) => fn(va) | 0;
  }

  const dispatchViaVa = (vaFn, reqBytes, rectsBytes, numRects) => {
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
    return vaFn(BigInt(reqScratchVa)) | 0;
  };

  let commitHandler = null;
  if (kpf1Dispatcher && typeof kpf1Dispatcher.dispatch === "function") {
    commitHandler = (rq, rcs, n) => kpf1Dispatcher.dispatch(rq, rcs, n) | 0;
  } else if (kpf1Dispatcher && typeof kpf1Dispatcher.dispatchReq === "function") {
    if (!(writeMem1 && reqScratchVa)) throw new TypeError("kpf1Dispatcher.dispatchReq requires writeMem1 and reqScratchVa");
    commitHandler = (rq, rcs, n) => dispatchViaVa((va) => kpf1Dispatcher.dispatchReq(va), rq, rcs, n);
  } else if (kpf1Commit) {
    commitHandler = (rq, rcs, n) => kpf1Commit(rq, rcs, n) | 0;
  } else if (residentKpf1DispatchReq && writeMem1 && reqScratchVa) {
    commitHandler = (rq, rcs, n) => dispatchViaVa(residentKpf1DispatchReq, rq, rcs, n);
  } else {
    throw new TypeError("provide kpf1Dispatcher, kpf1WasmBytes, kpf1Commit, or { zcDispatchReq, writeMem1, reqScratchVa }");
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
    rejectedKpf1Requests: 0,
  };
  const trapNames = [];
  let destroyed = false;
  let dispatching = false;
  let inCommit = false;
  let binding = null;
  let ex = null;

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
        const reject = (pointer = false) => {
          stats.rejectedKpf1Requests++;
          if (pointer) stats.mem0PointerEscapes++;
          return 2; // KWFEX_DIB_ST_EINVAL
        };
        // The driver is resident and its private structs are reused. Only a
        // synchronous callback belonging to the current dispatch may commit.
        const current = binding;
        if (!current || inCommit) return reject();
        const mem = new Uint8Array(ex.memory.buffer);
        const rOff = Number(reqPtr0);
        const rcOff = Number(rectsPtr0);
        const n = numRects >>> 0;
        const inMem0 = (off, size) => Number.isSafeInteger(off) && off >= 0 && off <= mem.byteLength - size;
        if (n === 0 || n > 256 || !inMem0(rOff, KPF1_BYTES) || !inMem0(rcOff, n * 16)) return reject();
        const rq = mem.slice(rOff, rOff + KPF1_BYTES);
        const rdv = new DataView(rq.buffer, rq.byteOffset, rq.byteLength);
        const op = rdv.getUint32(8, true);
        if (rdv.getUint32(0, true) !== 0x4b504631 || rdv.getUint32(4, true) !== 1 ||
            rdv.getUint16(12, true) !== 0 || rdv.getUint16(14, true) !== 0 ||
            rdv.getUint32(16, true) !== n) return reject();
        const solid = op === 1, copy = op === 2, blend = op === 3;
        const blit = current.op === KDF1_OPS.STRETCHBLT || current.op === KDF1_OPS.BITBLT;
        const vector = current.op === KDF1_OPS.PATBLT || current.op === KDF1_OPS.RECTANGLE ||
          current.op === KDF1_OPS.LINETO;
        if (!(solid && (vector || (blit && !ropUsesSource(current.rop)))) &&
            !(copy && blit && current.srcVa !== 0n) &&
            !(blend && current.op === KDF1_OPS.ALPHABLEND && current.srcVa !== 0n)) {
          return reject();
        }
        const dstVa = rdv.getBigUint64(64, true);
        const srcVa = rdv.getBigUint64(128, true);
        // GuestVA and mem0 offsets occupy different address spaces. Compare
        // against the caller's exact GuestVAs, even when their numbers alias
        // private offsets or each other. No palette or rect pointer is supplied
        // by the driver; rects are passed separately and installed below.
        if (dstVa !== current.dstVa || rdv.getBigUint64(72, true) !== 0n ||
            rdv.getBigUint64(32, true) !== 0n || rdv.getBigUint64(136, true) !== 0n ||
            (solid ? srcVa !== 0n : srcVa !== current.srcVa)) return reject(true);
        const matchesSurface = (off) =>
          rdv.getInt32(off + 16, true) === current.w &&
          rdv.getInt32(off + 20, true) === current.h &&
          rdv.getInt32(off + 24, true) === current.stride &&
          rdv.getUint32(off + 28, true) === 32 &&
          rdv.getUint16(off + 58, true) === 0;
        if (!matchesSurface(64) || (!solid && !matchesSurface(128)) ||
            (solid && rq.subarray(128, 192).some((v) => v !== 0))) return reject();
        const rcs = mem.slice(rcOff, rcOff + n * 16);
        stats.kpf1Commits++;
        inCommit = true;
        try {
          return commitHandler(rq, rcs, n) | 0;
        } finally {
          inCommit = false;
        }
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
      if (dispatching) throw new Error("KDF1_BRIDGE_BUSY");
      dispatching = true;
      try {
        const opId = resolveOp(req.op);
        const buf = new Uint8Array(ex.memory.buffer, kdfPtr, KDF1_BYTES);
        buf.fill(0);
        const dv = new DataView(ex.memory.buffer, kdfPtr, KDF1_BYTES);
        dv.setUint32(0, KDF1_MAGIC, true);
        dv.setUint32(4, KDF1_VERSION, true);
        dv.setUint32(8, opId, true);
        dv.setUint32(12, (req.flags || 0) >>> 0, true);
        dv.setBigUint64(16, guestVa(req.dstVa), true);
        dv.setBigUint64(24, guestVa(req.srcVa), true);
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
        // Snapshot the exact wire values before entering Wasm. No caller
        // properties are read while this binding is active.
        binding = {
          op: opId, dstVa: dv.getBigUint64(16, true), srcVa: dv.getBigUint64(24, true),
          w: dv.getInt32(32, true), h: dv.getInt32(36, true), stride: dv.getInt32(40, true),
          rop: dv.getUint32(60, true),
        };
        stats.dispatches++;
        return recordStatus(ex.kwfex_drv_dispatch_kdf1_lmm(BigInt(kdfPtr)) | 0);
      } finally {
        binding = null;
        dispatching = false;
      }
    },
    getStats() {
      return {
        ...stats,
        driverProvenance: DRIVER_PROVENANCE,
        pixelProviderMode: resolvedMode,
        pixelProviderProvenance: resolvedPixelProvenance,
        trapNames: [...trapNames],
      };
    },
    getMeta() {
      return {
        gdiDcFuncsBytes: driverSize,
        dibdrvPhysdevBytes: physdevSize,
        driverProvenance: DRIVER_PROVENANCE,
        driverLogicProvenance: DRIVER_PROVENANCE,
        pixelProviderMode: resolvedMode,
        pixelProviderProvenance: resolvedPixelProvenance,
        mem1ArithmeticProvenance: resolvedPixelProvenance,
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
      if (dispatching) throw new Error("KDF1_BRIDGE_BUSY");
      destroyed = true;
    },
  };
}
