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

import { createKdf1WasmLink } from "./kdf1_wasm_link.mjs";
export const KDF1_MAGIC = 0x4b444631; // "KDF1" LE
export const KDF1_VERSION = 1;
export const KDF1_BYTES = 128;
export const KPF1_BYTES = 192;
export const KDF1_GUEST_READ_FAULT = 3;
export const KDF1_FLAG_SELF_COPY = 1;
export const KDF1_FLAG_SOURCE_OFFSET = 2;
export const KDF1_FLAG_SOURCE_GEOMETRY = 4;
const CAPTURE_STRIDE = KPF1_BYTES + 256 * 16;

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

// Use the typed-array intrinsics so offset views, Buffers and cross-realm
// Uint8Arrays work without trusting overridable instance properties.
const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const typedArrayTag = Object.getOwnPropertyDescriptor(typedArrayProto, Symbol.toStringTag).get;
const typedArrayByteLength = Object.getOwnPropertyDescriptor(typedArrayProto, "byteLength").get;
const typedArraySet = Uint8Array.prototype.set;

function packedKdf1(bytes) {
  if (!ArrayBuffer.isView(bytes) || typedArrayTag.call(bytes) !== "Uint8Array") {
    throw new TypeError("KDF1_PACKED_UINT8ARRAY_REQUIRED");
  }
  if (typedArrayByteLength.call(bytes) !== KDF1_BYTES) throw new RangeError("KDF1_PACKED_LENGTH");
  return bytes;
}

function validKdf1(dv, flags = dv.getUint32(12, true)) {
  const op = dv.getUint32(8, true);
  if (dv.getUint32(0, true) !== KDF1_MAGIC || dv.getUint32(4, true) !== KDF1_VERSION ||
      op < 1 || op > 6) return false;
  if (flags === 0) {
    for (let i = 74; i < KDF1_BYTES; ++i) if (dv.getUint8(i) !== 0) return false;
    return true;
  }
  const geometry = flags === KDF1_FLAG_SOURCE_GEOMETRY;
  const blend = flags !== KDF1_FLAG_SELF_COPY && op === KDF1_OPS.ALPHABLEND;
  if ((flags !== KDF1_FLAG_SELF_COPY && flags !== KDF1_FLAG_SOURCE_OFFSET && !geometry) ||
      (!blend && op !== KDF1_OPS.BITBLT) ||
      dv.getUint32(60, true) !== (blend ? 0 : 0x00cc0020) || dv.getUint32(64, true) !== 0 ||
      dv.getUint32(68, true) !== 0 || (blend ? dv.getUint8(73) > 1 : dv.getUint16(72, true) !== 0) ||
      dv.getUint16(74, true) !== 0) return false;
  for (let i = geometry ? 96 : 84; i < KDF1_BYTES; ++i) if (dv.getUint8(i) !== 0) return false;
  const dst = dv.getBigUint64(16, true), src = dv.getBigUint64(24, true);
  const w = dv.getInt32(32, true), h = dv.getInt32(36, true), stride = dv.getInt32(40, true);
  const l = dv.getInt32(44, true), t = dv.getInt32(48, true);
  const r = dv.getInt32(52, true), b = dv.getInt32(56, true);
  const dx = dv.getInt32(76, true), dy = dv.getInt32(80, true);
  const sw = geometry ? dv.getInt32(84, true) : w, sh = geometry ? dv.getInt32(88, true) : h;
  const ss = geometry ? dv.getInt32(92, true) : stride;
  if (!dst || !src || w <= 0 || h <= 0 || stride <= 0 || (stride & 3) !== 0 ||
      w * 4 > stride || sw <= 0 || sh <= 0 || ss <= 0 || (ss & 3) !== 0 || sw * 4 > ss ||
      (geometry && sw === w && sh === h && ss === stride) ||
      l < 0 || t < 0 || r <= l || b <= t || r > w || b > h ||
      l + dx < 0 || t + dy < 0 || r + dx > sw || b + dy > sh) return false;
  const dstSpan = BigInt(h) * BigInt(stride), srcSpan = BigInt(sh) * BigInt(ss), limit = 1n << 64n;
  if (dst + dstSpan >= limit || src + srcSpan >= limit) return false;
  if (flags === KDF1_FLAG_SELF_COPY) return dst === src;
  return dstSpan <= 0x7fffffffn && srcSpan <= 0x7fffffffn && (geometry || dx !== 0 || dy !== 0) &&
    (dst + dstSpan <= src || src + srcSpan <= dst);
}

function decodeKdf1Fields(dv, op, flags) {
  const request = {
    driverOp: op, dstVa: dv.getBigUint64(16, true), srcVa: dv.getBigUint64(24, true),
    w: dv.getInt32(32, true), h: dv.getInt32(36, true), stride: dv.getInt32(40, true),
    l: dv.getInt32(44, true), t: dv.getInt32(48, true), r: dv.getInt32(52, true), b: dv.getInt32(56, true),
    constAlpha: dv.getUint8(72), alphaFormat: dv.getUint8(73),
  };
  if (flags === KDF1_FLAG_SELF_COPY || flags === KDF1_FLAG_SOURCE_OFFSET || flags === KDF1_FLAG_SOURCE_GEOMETRY) {
    if (flags === KDF1_FLAG_SELF_COPY) request.selfCopy = true;
    else request.sourceOffset = true;
    request.offsetX = dv.getInt32(76, true);
    request.offsetY = dv.getInt32(80, true);
    if (flags === KDF1_FLAG_SOURCE_GEOMETRY) {
      request.sourceGeometry = true;
      request.srcWidth = dv.getInt32(84, true);
      request.srcHeight = dv.getInt32(88, true);
      request.srcStride = dv.getInt32(92, true);
    }
  }
  return request;
}

// This API decodes its input immediately. Callers that also dispatch should
// use preparePacked to decode the exact private copy being executed.
export function decodeKdf1Request(bytes) {
  // Copy even SharedArrayBuffer views before validating or decoding. A
  // concurrent writer may change the input during the copy, but the fields
  // validated and returned always come from the same private snapshot.
  const packed = new Uint8Array(KDF1_BYTES);
  typedArraySet.call(packed, packedKdf1(bytes));
  const dv = new DataView(packed.buffer);
  if (!validKdf1(dv)) return null;
  return decodeKdf1Fields(dv, dv.getUint32(8, true), dv.getUint32(12, true));
}

function encodeKdf1(req) {
  const op = resolveOp(req.op);
  // Build compact metadata before taking a view of Wasm memory: caller
  // getters or conversions can grow that memory.
  const bytes = new Uint8Array(KDF1_BYTES);
  const dv = new DataView(bytes.buffer);
  dv.setUint32(0, KDF1_MAGIC, true);
  dv.setUint32(4, KDF1_VERSION, true);
  dv.setUint32(8, op, true);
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
  const flags = dv.getUint32(12, true);
  if (flags === KDF1_FLAG_SELF_COPY || flags === KDF1_FLAG_SOURCE_OFFSET || flags === KDF1_FLAG_SOURCE_GEOMETRY) {
    const x = req.offsetX ?? 0, y = req.offsetY ?? 0;
    if (!Number.isInteger(x) || x < -0x80000000 || x > 0x7fffffff ||
        !Number.isInteger(y) || y < -0x80000000 || y > 0x7fffffff) {
      throw new RangeError(flags === KDF1_FLAG_SELF_COPY ? "KDF1_SELF_COPY_OFFSET_RANGE" : "KDF1_SOURCE_OFFSET_RANGE");
    }
    dv.setInt32(76, x, true);
    dv.setInt32(80, y, true);
    if (flags === KDF1_FLAG_SOURCE_GEOMETRY) {
      for (const [offset, value] of [[84, req.srcWidth], [88, req.srcHeight], [92, req.srcStride]]) {
        if (!Number.isInteger(value) || value <= 0 || value > 0x7fffffff)
          throw new RangeError("KDF1_SOURCE_GEOMETRY_RANGE");
        dv.setInt32(offset, value, true);
      }
    }
  }
  return bytes;
}

// A source-independent ROP3 can be lowered to solid_rects even for a blit.
function ropUsesSource(rop) {
  const truth = (rop >>> 16) & 0xff;
  return (truth & 0x33) !== ((truth >>> 2) & 0x33);
}

function matchesSurface(dv, off, current, source = false) {
  return dv.getInt32(off + 16, true) === (source ? current.srcWidth ?? current.w : current.w) &&
    dv.getInt32(off + 20, true) === (source ? current.srcHeight ?? current.h : current.h) &&
    dv.getInt32(off + 24, true) === (source ? current.srcStride ?? current.stride : current.stride) &&
    dv.getUint32(off + 28, true) === 32 &&
    dv.getUint16(off + 58, true) === 0 &&
    (current.srcWidth === undefined || (allZero(dv, off + 32, off + 58) && allZero(dv, off + 60, off + 64)));
}

function allZero(dv, start, end) {
  for (let i = start; i < end; ++i) if (dv.getUint8(i) !== 0) return false;
  return true;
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
 *
 * `dispatch(req)` accepts an object; `dispatchPacked(bytes)` accepts exactly
 * 128 bytes of KDF1 wire data as a Uint8Array. Both are synchronous and return
 * the driver status. Invalid wire fields return KDF1 EINVAL (2); invalid
 * packed types and lengths throw TypeError and RangeError respectively.
 * `preparePacked(bytes)` validates an owned copy and returns its frozen fields
 * and a dispatch closure, or null for invalid wire data. This lets a caller
 * check the whole group before invoking even the first driver entry.
 * With captureOnly=true, capturePacked accepts 1..2 handles from preparePacked
 * and sends their validated plans to the supplied metadata collector. The
 * caller must discard collected plans if the returned status is nonzero.
 *
 * `dispatchGuestVa(va, mm)` reads the KDF1 metadata through synchronous
 * `mm.readSpan(va, 128)` (or a reader function with the same signature).
 * The reader must gather the entire logical span across noncontiguous pages,
 * checking read access. It returns { status, bytes, faultVa? }; on a fault,
 * faultVa must identify the first inaccessible byte. An optional
 * mm.preflightReadSpan can supply faultVa if readSpan does not. The result is
 * { status, requestFault }, where requestFault is null after dispatch or
 * { va, access, phase, kind, mmStatus } on a request read fault. No driver
 * call or pixel commit occurs on a request read fault. The caller can resolve
 * the fault and retry from the original GuestVA.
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
  captureOnly = false,
  onUnexpectedWin32uCallback = null,
}) {
  if (!driverWasmBytes) throw new TypeError("driverWasmBytes is required");
  if (typeof captureOnly !== "boolean" ||
      (captureOnly && (!kpf1Dispatcher || typeof kpf1Dispatcher.dispatch !== "function"))) {
    throw new TypeError("KDF1_CAPTURE_COLLECTOR_REQUIRED");
  }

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
    requestReadFaults: 0,
  };
  const trapNames = [];
  let destroyed = false;
  let dispatching = false;
  let inCommit = false;
  let capturing = false;
  let captureBroken = false;
  let capturePointers = null;
  let linkedInputPtr = null, linkedInputBytes = null, linkedInputView = null;
  let binding = null;
  const preparedRecords = new WeakMap();
  let linkedPixels = null, linkedEntry = null;
  function bindLinkedPixel(pixelExports) {
    if (linkedPixels !== pixelExports) {
      linkedEntry = createKdf1WasmLink(ex, pixelExports);
      linkedPixels = pixelExports;
    }
    return linkedEntry;
  }
  let ex = null;
  let mem0Views = null;

  // Views only: memory.grow() can replace/detach the buffer. Check identity at
  // every use, including callbacks after a provider may have grown memory.
  const currentMem0Views = () => {
    const buffer = ex.memory.buffer;
    if (!mem0Views || mem0Views.buffer !== buffer) {
      mem0Views = {
        buffer,
        bytes: new Uint8Array(buffer),
        request: new Uint8Array(buffer, kdfPtr, KDF1_BYTES),
        requestView: new DataView(buffer, kdfPtr, KDF1_BYTES),
      };
    }
    return mem0Views;
  };

  // The single linked route owns this private input slot for the duration of
  // dispatching. Cache its views, but refresh them after any memory.grow(),
  // including growth inside an authorization or pixel callback.
  const refreshLinkedInput = () => {
    const buffer = ex.memory.buffer;
    if (linkedInputPtr === null) {
      if (typeof ex.kwfex_drv_capture_input_ptr !== "function" ||
          typeof ex.kwfex_drv_capture_output_ptr !== "function" ||
          typeof ex.kwfex_drv_plan_single !== "function") throw new Error("KDF1_LINK_UNAVAILABLE");
      const input = Number(ex.kwfex_drv_capture_input_ptr());
      const output = Number(ex.kwfex_drv_capture_output_ptr());
      if (!Number.isSafeInteger(input) || input < 0 || input > buffer.byteLength - KDF1_BYTES ||
          !Number.isSafeInteger(output) || output < 0 || output > buffer.byteLength - CAPTURE_STRIDE ||
          (input < output + CAPTURE_STRIDE && output < input + KDF1_BYTES)) {
        throw new Error("KDF1_LINK_PRIVATE_SLOT_RANGE");
      }
      linkedInputPtr = input;
    }
    if (!linkedInputView || linkedInputView.buffer !== buffer) {
      linkedInputBytes = new Uint8Array(buffer, linkedInputPtr, KDF1_BYTES);
      linkedInputView = new DataView(buffer, linkedInputPtr, KDF1_BYTES);
    }
  };

  const recordStatus = (rc) => {
    stats.lastStatus = rc | 0;
    if (rc === -5) stats.cowRestarts++;
    else if (rc === -6) stats.codeFlagAborts++;
    else if (rc === -1) stats.unmappedAborts++;
    else if (rc === 1) stats.fallbackCount++;
    return rc | 0;
  };

  const bindRequest = (dv, decoded = null) => {
    const current = {
      op: dv.getUint32(8, true), dstVa: decoded ? decoded.dstVa : dv.getBigUint64(16, true),
      srcVa: decoded ? decoded.srcVa : dv.getBigUint64(24, true),
      w: decoded ? decoded.w : dv.getInt32(32, true),
      h: decoded ? decoded.h : dv.getInt32(36, true),
      stride: decoded ? decoded.stride : dv.getInt32(40, true),
      rop: dv.getUint32(60, true),
    };
    const flags = dv.getUint32(12, true);
    if (flags === KDF1_FLAG_SOURCE_GEOMETRY) {
      current.srcWidth = dv.getInt32(84, true);
      current.srcHeight = dv.getInt32(88, true);
      current.srcStride = dv.getInt32(92, true);
    }
    if (flags === KDF1_FLAG_SELF_COPY || flags === KDF1_FLAG_SOURCE_OFFSET || flags === KDF1_FLAG_SOURCE_GEOMETRY) {
      current.planCheck = {
        l: dv.getInt32(44, true), t: dv.getInt32(48, true),
        r: dv.getInt32(52, true), b: dv.getInt32(56, true),
        offsetX: dv.getInt32(76, true), offsetY: dv.getInt32(80, true),
        sourceOffset: flags !== KDF1_FLAG_SELF_COPY,
        blend: current.op === KDF1_OPS.ALPHABLEND,
        constAlpha: dv.getUint8(72), alphaFormat: dv.getUint8(73),
        plan: null, invalid: false,
      };
    }
    return current;
  };

  const finishCheckedPlan = () => {
    const check = binding.planCheck;
    if (check.invalid || !check.plan) return recordStatus(2);
    stats.kpf1Commits++;
    inCommit = true;
    try {
      return recordStatus(commitHandler(check.plan.rq, check.plan.rcs, check.plan.n) | 0);
    } finally {
      inCommit = false;
    }
  };

  const acceptKpf1 = (reqPtr0, rectsPtr0, numRects) => {
    const reject = (pointer = false) => {
      stats.rejectedKpf1Requests++;
      if (pointer) stats.mem0PointerEscapes++;
      if (binding?.planCheck) binding.planCheck.invalid = true;
      return 2; // KWFEX_DIB_ST_EINVAL
    };
    // The driver is resident and its private structs are reused. Only a
    // synchronous callback belonging to the current dispatch may commit.
    const current = binding;
    if (!current || inCommit) return reject();
    const mem = currentMem0Views().bytes;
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
    if (!matchesSurface(rdv, 64, current) || (!solid && !matchesSurface(rdv, 128, current, true)) ||
        (solid && !allZero(rdv, 128, 192))) return reject();
    const rcs = mem.slice(rcOff, rcOff + n * 16);
    if (current.planCheck) {
      const check = current.planCheck;
      const rect = new DataView(rcs.buffer, rcs.byteOffset, rcs.byteLength);
      if (check.plan || (check.blend ? !blend : !copy) || n !== 1 || (dstVa === srcVa) !== !check.sourceOffset ||
          (check.sourceOffset && rdv.getUint32(52, true) !== 0) ||
          rdv.getInt32(20, true) !== check.offsetX || rdv.getInt32(24, true) !== check.offsetY ||
          (check.blend ? (rdv.getInt32(28, true) !== 0 || rdv.getUint8(48) !== 0 ||
            rdv.getUint8(49) !== 0 || rdv.getUint8(50) !== check.constAlpha ||
            rdv.getUint8(51) !== check.alphaFormat) : rdv.getInt32(28, true) !== 13) ||
          rect.getInt32(0, true) !== check.l ||
          rect.getInt32(4, true) !== check.t || rect.getInt32(8, true) !== check.r ||
          rect.getInt32(12, true) !== check.b) return reject();
      // The driver must finish with exactly one verified plan before
      // any pixel provider can run. A second callback invalidates it.
      check.plan = { rq, rcs, n };
      return 0;
    }
    stats.kpf1Commits++;
    inCommit = true;
    try {
      return commitHandler(rq, rcs, n) | 0;
    } finally {
      inCommit = false;
    }
  };
  const importObj = {
    kwfex_lmm: {
      kpf1_commit: (reqPtr, rectsPtr, numRects) => {
        if (capturing) throw new Error("KDF1_CAPTURE_UNEXPECTED_COMMIT_IMPORT");
        return acceptKpf1(reqPtr, rectsPtr, numRects);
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

  const runDispatch = (prepare, requestInfo = null, decoded = null) => {
    if (destroyed) throw new Error("KDF1_BRIDGE_DESTROYED");
    if (captureBroken) throw new Error("KDF1_CAPTURE_BROKEN");
    if (dispatching) throw new Error("KDF1_BRIDGE_BUSY");
    dispatching = true;
    try {
      // Prepare first: object getters may grow memory. Copy only the KDF1
      // metadata; typedArraySet also handles a packet overlapping the target.
      const bytes = prepare();
      if (bytes === null) return recordStatus(KDF1_GUEST_READ_FAULT);
      const { request: target, requestView: dv } = currentMem0Views();
      typedArraySet.call(target, bytes);
      const op = dv.getUint32(8, true);
      const flags = dv.getUint32(12, true);
      if (!decoded && !validKdf1(dv, flags)) return recordStatus(2);
      // Optional evidence uses the validated private snapshot, never a second
      // read of guest memory. No metadata object is created for ordinary calls.
      if (requestInfo) {
        requestInfo.driverOp = op;
        requestInfo.constAlpha = dv.getUint8(72);
        requestInfo.alphaFormat = dv.getUint8(73);
        if (flags === KDF1_FLAG_SELF_COPY || flags === KDF1_FLAG_SOURCE_OFFSET || flags === KDF1_FLAG_SOURCE_GEOMETRY) {
          if (flags === KDF1_FLAG_SELF_COPY) requestInfo.selfCopy = true;
          else requestInfo.sourceOffset = true;
          requestInfo.offsetX = dv.getInt32(76, true);
          requestInfo.offsetY = dv.getInt32(80, true);
          if (flags === KDF1_FLAG_SOURCE_GEOMETRY) {
            requestInfo.sourceGeometry = true;
            requestInfo.srcWidth = dv.getInt32(84, true);
            requestInfo.srcHeight = dv.getInt32(88, true);
            requestInfo.srcStride = dv.getInt32(92, true);
          }
        }
      }
      // Bind only the exact validated wire values. No view of Wasm memory is
      // used after the call, since a provider may grow it during a callback.
      binding = bindRequest(dv, decoded);
      stats.dispatches++;
      if (binding.planCheck) {
        // Validate the complete Wine plan before calling the pixel provider.
        const rc = ex.kwfex_drv_dispatch_kdf1_lmm(BigInt(kdfPtr)) | 0;
        if (rc !== 0) return recordStatus(rc);
        return finishCheckedPlan();
      }
      return recordStatus(ex.kwfex_drv_dispatch_kdf1_lmm(BigInt(kdfPtr)) | 0);
    } finally {
      binding = null;
      dispatching = false;
    }
  };

  // The capture export writes one fixed-size KPF1 + RECT slot per input.
  // Validate each slot through the same path as the ordinary commit import.
  const capturePacked = (records) => {
    if (destroyed) throw new Error("KDF1_BRIDGE_DESTROYED");
    if (captureBroken) throw new Error("KDF1_CAPTURE_BROKEN");
    if (dispatching) throw new Error("KDF1_BRIDGE_BUSY");
    dispatching = true;
    let clearInput = 0, clearOutput = 0, inputPtr = 0, outputPtr = 0;
    try {
      if (!captureOnly || !Array.isArray(records)) return recordStatus(2);
      const count = records.length;
      if (count !== 1 && count !== 2) return recordStatus(2);
      const entries = [];
      for (let i = 0; i < count; ++i) {
        const entry = preparedRecords.get(records[i]);
        if (!entry) return recordStatus(2);
        entries.push(entry);
      }
      if (typeof ex.kwfex_drv_capture_input_ptr !== "function" ||
          typeof ex.kwfex_drv_capture_output_ptr !== "function" ||
          typeof ex.kwfex_drv_capture_kdf1 !== "function") return recordStatus(2);
      // These exports return addresses of resident Wasm arrays. Growth can
      // replace the buffer, but does not change their linear offsets.
      if (!capturePointers) {
        capturePointers = [Number(ex.kwfex_drv_capture_input_ptr()), Number(ex.kwfex_drv_capture_output_ptr())];
      }
      [inputPtr, outputPtr] = capturePointers;
      const inputBytes = count * KDF1_BYTES, outputBytes = count * CAPTURE_STRIDE;
      const mem = currentMem0Views().bytes;
      const fits = (ptr, size) => Number.isSafeInteger(ptr) && ptr >= 0 && ptr <= mem.byteLength - size;
      if (!fits(inputPtr, inputBytes) || !fits(outputPtr, outputBytes) ||
          (inputPtr < outputPtr + outputBytes && outputPtr < inputPtr + inputBytes)) return recordStatus(2);
      clearInput = inputBytes;
      clearOutput = outputBytes;
      for (let i = 0; i < count; ++i) typedArraySet.call(mem, entries[i].snapshot, inputPtr + i * KDF1_BYTES);
      capturing = true;
      stats.dispatches += count;
      const rc = ex.kwfex_drv_capture_kdf1(count) | 0;
      if (rc !== 0) return recordStatus(rc);
      for (let i = 0; i < count; ++i) {
        // A callback can grow memory; never retain a view across callbacks.
        const view = currentMem0Views().bytes;
        const slot = outputPtr + i * CAPTURE_STRIDE;
        const n = new DataView(view.buffer, view.byteOffset + slot + 16, 4).getUint32(0, true);
        const entry = entries[i];
        binding = bindRequest(new DataView(entry.snapshot.buffer), entry.info);
        const status = acceptKpf1(slot, slot + KPF1_BYTES, n);
        if (status !== 0) return recordStatus(status);
        if (binding.planCheck) {
          const planStatus = finishCheckedPlan();
          if (planStatus !== 0) return planStatus;
        }
      }
      return recordStatus(0);
    } catch (err) {
      // A trap can leave the driver's capture mode active. Never reuse it.
      captureBroken = true;
      throw err;
    } finally {
      try {
        if (clearInput || clearOutput) {
          const mem = currentMem0Views().bytes;
          if (clearInput) mem.fill(0, inputPtr, inputPtr + clearInput);
          if (clearOutput) mem.fill(0, outputPtr, outputPtr + clearOutput);
        }
      } finally {
        binding = null;
        capturing = false;
        dispatching = false;
      }
    }
  };

  return {
    dispatch(req) {
      return runDispatch(() => encodeKdf1(req));
    },
    dispatchPacked(bytes) {
      return runDispatch(() => packedKdf1(bytes));
    },
    preparePacked(bytes) {
      const snapshot = new Uint8Array(KDF1_BYTES);
      typedArraySet.call(snapshot, packedKdf1(bytes));
      const dv = new DataView(snapshot.buffer);
      if (!validKdf1(dv)) return null;
      const info = Object.freeze(decodeKdf1Fields(dv, dv.getUint32(8, true), dv.getUint32(12, true)));
      const prepared = { info, dispatch: () => runDispatch(() => snapshot, null, info) };
      if (captureOnly) preparedRecords.set(prepared, { snapshot, info });
      return prepared;
    },
    capturePacked,
    // Only the pinned Wasm planner may supply the private KPF1 header.
    // The pixel dispatcher still owns TLB binding, fault reset and cleanup.
    dispatchLinked(record, dispatchPixels) {
      if (destroyed || dispatching || captureBroken) throw new Error("KDF1_LINK_UNAVAILABLE");
      const entry = preparedRecords.get(record);
      if (!captureOnly || !entry) throw new Error("KDF1_LINK_REQUIRES_SNAPSHOT");
      dispatching = capturing = true;
      let input;
      try {
        input = Number(ex.kwfex_drv_capture_input_ptr());
        typedArraySet.call(currentMem0Views().bytes, entry.snapshot, input);
        stats.dispatches++;
        const result = dispatchPixels(bindLinkedPixel);
        if (result.status === 0) stats.kpf1Commits++;
        return result;
      } catch (error) {
        captureBroken = true;
        throw error;
      } finally {
        if (input !== undefined) currentMem0Views().bytes.fill(0, input, input + KDF1_BYTES);
        dispatching = capturing = false;
      }
    },
    // Fast path for one wire record. The copy in the private driver slot is
    // both the validation snapshot and the input consumed by the Wasm plan.
    // Invalid wire data returns undefined; authorization denial returns null.
    // Neither has invoked the driver or pixel provider. Once authorized, a
    // failure is returned or thrown to the caller and must not be replayed.
    tryDispatchLinked(bytes, authorize, dispatchPixels) {
      if (destroyed || dispatching || captureBroken) throw new Error("KDF1_LINK_UNAVAILABLE");
      if (!captureOnly || typeof authorize !== "function" || typeof dispatchPixels !== "function") {
        throw new TypeError("KDF1_LINK_CALLBACKS_REQUIRED");
      }
      dispatching = capturing = true;
      let clearInput = false;
      try {
        const packet = packedKdf1(bytes);
        refreshLinkedInput();
        clearInput = true;
        typedArraySet.call(linkedInputBytes, packet);
        const dv = linkedInputView;
        const flags = dv.getUint32(12, true);
        if (!validKdf1(dv, flags)) return undefined;
        const info = decodeKdf1Fields(dv, dv.getUint32(8, true), flags);
        const accepted = authorize(info, dv.getUint32(60, true));
        if (accepted === false) return null;
        if (accepted !== true) throw new TypeError("KDF1_LINK_AUTHORIZATION_RESULT");
        // Do not retain the DataView across callbacks. The slot's linear
        // address survives growth; the Wasm linker uses the current memory.
        stats.dispatches++;
        let result;
        try {
          result = dispatchPixels(bindLinkedPixel);
        } catch (error) {
          // A failure during execution can leave the resident driver active.
          captureBroken = true;
          throw error;
        }
        if (result.status === 0) stats.kpf1Commits++;
        return result;
      } finally {
        try {
          if (clearInput) {
            refreshLinkedInput();
            linkedInputBytes.fill(0);
          }
        } finally {
          dispatching = capturing = false;
        }
      }
    },
    dispatchGuestVa(va, mm, includeRequestInfo = false) {
      let requestFault = null;
      const requestInfo = includeRequestInfo === true ? {} : null;
      const status = runDispatch(() => {
        if (typeof va !== "bigint" || va < 0n || va > 0xffffffffffffffffn - BigInt(KDF1_BYTES - 1)) {
          throw new RangeError("KDF1_GUEST_REQUEST_RANGE");
        }
        const read = typeof mm === "function" ? mm : mm?.readSpan;
        if (typeof read !== "function") throw new TypeError("KDF1_GUEST_READER_REQUIRED");
        const result = read.call(mm, va, KDF1_BYTES);
        const mmStatus = result?.status;
        if (!Number.isInteger(mmStatus)) throw new TypeError("KDF1_GUEST_READ_RESULT");
        if (mmStatus !== 0) {
          let faultVa = result.faultVa, kind = result.faultKind;
          if (faultVa === undefined && typeof mm?.preflightReadSpan === "function") {
            const check = mm.preflightReadSpan(va, KDF1_BYTES);
            if (check && Number.isInteger(check.status) && check.status !== 0) {
              faultVa = check.faultVa;
              kind = check.faultKind;
            }
          }
          if (typeof faultVa !== "bigint" || faultVa < va || faultVa >= va + BigInt(KDF1_BYTES)) {
            throw new TypeError("KDF1_GUEST_READ_FAULT_VA_REQUIRED");
          }
          requestFault = {
            va: faultVa, access: "read", phase: "request_read",
            kind: kind || "page_fault", mmStatus,
          };
          stats.requestReadFaults++;
          return null;
        }
        // Use the same packed validation and binding path. No guest-memory
        // view survives the synchronous copy into the driver's request slot.
        return packedKdf1(result.bytes);
      }, requestInfo);
      return requestInfo ? { status, requestFault, requestInfo: status === 0 ? requestInfo : null }
        : { status, requestFault };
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
