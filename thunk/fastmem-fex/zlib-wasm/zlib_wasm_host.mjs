// SPDX-License-Identifier: MIT
/*
 * Browser-compatible, pure-ES-module synchronous loader for the resident
 * freestanding wasm32 zlib::uncompress host (ZERO Node-only imports,
 * ZERO WASI, ZERO child_process, ONE WebAssembly.Instance reused across calls).
 *
 * Minimal integration contract for C2 (codex/c2-fex-thunk-zlib-live):
 *   const host = await createZlibWasmHost(wasmBytes);
 *   const res  = host.dispatch({ destVa, destLenVa, sourceVa, sourceLen, thunkId }, mm);
 *   host.reset();
 *   host.destroy();
 *
 * Where mm provides synchronous checked Mixed MM operations:
 *   loadU64(va: bigint) -> { status: number, value: bigint }
 *   storeU64(va: bigint, value: bigint) -> number (0 == OK)
 *   readSpan(va: bigint, len: number) -> { status: number, bytes: Uint8Array }
 *   writeSpan(va: bigint, bytes: Uint8Array) -> number (0 == OK)
 */

export const KWFEX_FT_OP_ZLIB_UNCOMPRESS = 3;
export const KWFEX_FT_OK = 0;
export const KWFEX_FT_ERR_GUEST_FAULT = 1;
export const KWFEX_FT_ERR_INVALID_ARG = 2;
export const KWFEX_FT_ERR_FALLBACK_UNSUPPORTED = 3;
export const KWFEX_FT_OUT_MAGIC = 0x5446574b;

const MASK64 = 0xffffffffffffffffn;
const MAX_U32 = 0xffffffffn;

function toU64BigInt(v) {
  if (typeof v === "bigint") {
    if (v < 0n || v > MASK64) return null;
    return v;
  }
  if (typeof v === "number" && Number.isInteger(v) && v >= 0 && Number.isSafeInteger(v)) {
    return BigInt(v);
  }
  return null;
}

function vaOverflows(va, len) {
  return len > 0n && len > MASK64 - va;
}

function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

function readResultHeader(memU8, off) {
  const dv = new DataView(memU8.buffer, memU8.byteOffset + off, 64);
  return {
    committed: dv.getUint32(0, true),
    payloadBytes: dv.getUint32(4, true),
    magic: dv.getUint32(8, true),
    opId: dv.getUint32(12, true),
    countA: dv.getUint32(16, true),
    countB: dv.getUint32(20, true),
    totalBytes: dv.getBigUint64(24, true),
    digestHex: bytesToHex(memU8.subarray(off + 32, off + 64)),
  };
}

export async function createZlibWasmHost(wasmBytes) {
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`expected zero-import browser-safe wasm, got ${imports.length} imports`);
  }
  let inst = await WebAssembly.instantiate(mod, {});
  let ex = inst.exports;
  let destroyed = false;

  const srcPtr = ex.kwfex_zw_src_ptr() >>> 0;
  const srcCap = BigInt(ex.kwfex_zw_src_cap() >>> 0);
  const dstPtr = ex.kwfex_zw_dst_ptr() >>> 0;
  const dstCap = BigInt(ex.kwfex_zw_dst_cap() >>> 0);
  const resPtr = ex.kwfex_zw_result_ptr() >>> 0;
  const idPtr = ex.kwfex_zw_thunk_id_ptr() >>> 0;
  const idInPtr = ex.kwfex_zw_thunk_id_in_ptr() >>> 0;

  const stats = {
    instanceCount: 1,
    calls: 0,
    hits: 0,
    fallbacks: 0,
    faults: 0,
    rejects: 0,
  };

  function memView() {
    return new Uint8Array(ex.memory.buffer);
  }

  function getThunkId() {
    if (destroyed) throw new Error("zlib wasm host destroyed");
    return new Uint8Array(memView().subarray(idPtr, idPtr + 32));
  }

  function dispatch(args, mm) {
    if (destroyed) throw new Error("zlib wasm host destroyed");
    stats.calls++;

    const destVa = toU64BigInt(args.destVa);
    const destLenVa = toU64BigInt(args.destLenVa);
    const sourceVa = toU64BigInt(args.sourceVa);
    const sourceLen = toU64BigInt(args.sourceLen);
    if (destVa === null || destLenVa === null || sourceVa === null || sourceLen === null) {
      stats.rejects++;
      return { transportRc: KWFEX_FT_ERR_INVALID_ARG, zlibRc: -97, result: null };
    }

    /* Validate 32-byte FEX thunkgen ID strictly before reading guest memory. */
    const tid = args.thunkId;
    if (!(tid instanceof Uint8Array) || tid.length !== 32) {
      stats.rejects++;
      return { transportRc: KWFEX_FT_ERR_INVALID_ARG, zlibRc: -97, result: null };
    }
    const u8 = memView();
    u8.set(tid, idInPtr);
    let idDiff = 0;
    for (let i = 0; i < 32; i++) idDiff |= u8[idPtr + i] ^ tid[i];
    if (idDiff !== 0) {
      stats.rejects++;
      return { transportRc: KWFEX_FT_ERR_INVALID_ARG, zlibRc: -97, result: null };
    }

    /* Full 64-bit bounds check BEFORE narrowing to wasm32 scratch offsets/sizes! */
    if (sourceLen > MAX_U32 || sourceLen > srcCap) {
      stats.fallbacks++;
      return { transportRc: KWFEX_FT_ERR_FALLBACK_UNSUPPORTED, zlibRc: -98, result: null };
    }
    if (destLenVa === 0n || vaOverflows(destLenVa, 8n) ||
        (sourceLen > 0n && (sourceVa === 0n || vaOverflows(sourceVa, sourceLen)))) {
      stats.faults++;
      return { transportRc: KWFEX_FT_ERR_GUEST_FAULT, zlibRc: -97, result: null };
    }

    /* Read *destLen strictly through checked Mixed MM. */
    const lenRes = mm.loadU64(destLenVa);
    if (!lenRes || lenRes.status !== 0) {
      stats.faults++;
      return { transportRc: KWFEX_FT_ERR_GUEST_FAULT, zlibRc: -97, result: null };
    }
    const destCap = toU64BigInt(lenRes.value);
    if (destCap === null) {
      stats.rejects++;
      return { transportRc: KWFEX_FT_ERR_INVALID_ARG, zlibRc: -97, result: null };
    }
    if (destCap > MAX_U32 || destCap > dstCap) {
      stats.fallbacks++;
      return { transportRc: KWFEX_FT_ERR_FALLBACK_UNSUPPORTED, zlibRc: -98, result: null };
    }
    if (destCap > 0n && (destVa === 0n || vaOverflows(destVa, destCap))) {
      stats.faults++;
      return { transportRc: KWFEX_FT_ERR_GUEST_FAULT, zlibRc: -97, result: null };
    }

    /* Read source bytes strictly into resident Wasm scratch slice. */
    const srcLenNum = Number(sourceLen);
    if (srcLenNum > 0) {
      const rr = mm.readSpan(sourceVa, srcLenNum);
      if (!rr || rr.status !== 0 || !(rr.bytes instanceof Uint8Array) || rr.bytes.length !== srcLenNum) {
        stats.faults++;
        return { transportRc: KWFEX_FT_ERR_GUEST_FAULT, zlibRc: -97, result: null };
      }
      memView().set(rr.bytes, srcPtr);
    }

    /* Synchronous single-call dispatch on resident WebAssembly.Instance! */
    const trc = ex.kwfex_zw_dispatch(destVa, destLenVa, sourceVa, sourceLen, destCap) >>> 0;
    const zrc = ex.kwfex_zw_last_zlib_rc() | 0;
    if (trc === KWFEX_FT_ERR_FALLBACK_UNSUPPORTED) {
      stats.fallbacks++;
      return { transportRc: trc, zlibRc: zrc, result: null };
    }
    if (trc !== KWFEX_FT_OK) {
      stats.faults++;
      return { transportRc: trc, zlibRc: zrc, result: null };
    }

    const res = readResultHeader(memView(), resPtr);
    if (res.committed !== 1 || res.magic !== KWFEX_FT_OUT_MAGIC || res.opId !== KWFEX_FT_OP_ZLIB_UNCOMPRESS) {
      stats.rejects++;
      return { transportRc: KWFEX_FT_ERR_INVALID_ARG, zlibRc: -97, result: null };
    }

    /* Atomicity: write back dest bytes & *destLen ONLY on Z_OK (0). */
    if (zrc === 0) {
      const outLenNum = Number(res.totalBytes);
      if (outLenNum > 0) {
        const outBytes = memView().subarray(dstPtr, dstPtr + outLenNum);
        const wst = mm.writeSpan(destVa, outBytes);
        if (wst !== 0) {
          stats.faults++;
          return { transportRc: KWFEX_FT_ERR_GUEST_FAULT, zlibRc: -97, result: null };
        }
      }
      const lst = mm.storeU64(destLenVa, res.totalBytes);
      if (lst !== 0) {
        stats.faults++;
        return { transportRc: KWFEX_FT_ERR_GUEST_FAULT, zlibRc: -97, result: null };
      }
    }

    stats.hits++;
    return { transportRc: KWFEX_FT_OK, zlibRc: zrc, result: res };
  }

  function reset() {
    if (destroyed) return;
    ex.kwfex_zw_reset();
  }

  function destroy() {
    if (destroyed) return;
    ex.kwfex_zw_reset();
    destroyed = true;
    inst = null;
    ex = null;
  }

  function getStats() {
    return {
      ...stats,
      destroyed,
      srcCap: Number(srcCap),
      dstCap: Number(dstCap),
      heapPeakBytes: destroyed ? 0 : (ex.kwfex_zw_heap_peak_bytes() >>> 0),
    };
  }

  return { dispatch, getThunkId, reset, destroy, getStats };
}
