// SPDX-License-Identifier: MIT
/*
 * Zero-dependency pure-ESM resident dispatcher for ABI 10 coarse-grained
 * wasm64 pipelines: KTX1 (FreeType 2.13.3 + LRU), KAD1 (libpng 1.6.44 +
 * zlib 1.3.1), and KBT1 (whole-frame 2D sprite/tilemap SIMD128 batch).
 *
 * Plugs directly into live ABI 10 kwfex_gva_* / page_slice_* hooks (or
 * MockHost64 for standalone CI parity), exporting non-overlapping telemetry
 * compatible with PR #120's profile_breakdown.mjs:
 *   calls, commits, faultUnwinds, preAcceptFallbacks, wasmOnlyMs,
 *   hostBoundaryMs, pageSliceHits, pageSliceMisses, lruHits, lruMisses,
 *   codeFlagDirectWriteViolations.
 */
import { performance } from "node:perf_hooks";

export const KWFEX_COARSE_OP = Object.freeze({
  KTX1_LOAD_FONT:  1,
  KTX1_RENDER_RUN: 2,
  KTX1_DONE_FACE:  3,
  KAD1_DECODE_DIB:   4,
  KBT1_EXEC_BATCH:   5,
  KAD1_DECODE_BATCH:    6,
  KAD1_ZLIB_UNCOMPRESS: 7,
  KTX1_RENDER_BATCH:    8,
});

function assertStrictImports(mod, label) {
  for (const imp of WebAssembly.Module.imports(mod)) {
    if (imp.module !== "kwfex_guestva_raw" && imp.module !== "kwfex_backing_raw") {
      throw new Error(`${label}: forbidden import ${imp.module}.${imp.name}`);
    }
  }
}

export class Abi10CoarseDispatcher {
  /**
   * @param {object} opts
   * @param {Uint8Array} [opts.ktx1Wasm]
   * @param {Uint8Array} [opts.kad1Wasm]
   * @param {Uint8Array} [opts.kbt1Wasm]
   * @param {object} opts.hostHooks - Provides createImports(getMemory) -> { kwfex_guestva_raw, kwfex_backing_raw }
   *                                  and optional getSliceStats() -> { hits, misses, codeViolations }
   */
  constructor({ ktx1Wasm, kad1Wasm, kbt1Wasm, hostHooks }) {
    this.hostHooks = hostHooks;
    this.instances = { ktx1: null, kad1: null, kbt1: null };
    this.stats = {
      calls: 0,
      commits: 0,
      faultUnwinds: 0,
      preAcceptFallbacks: 0,
      wasmOnlyMs: 0,
      hostBoundaryMs: 0,
      pageSliceHits: 0,
      pageSliceMisses: 0,
      lruHits: 0,
      lruMisses: 0,
      codeFlagDirectWriteViolations: 0,
      byOp: {},
    };
    if (ktx1Wasm) this.instances.ktx1 = this._instantiate(ktx1Wasm, "KTX1");
    if (kad1Wasm) this.instances.kad1 = this._instantiate(kad1Wasm, "KAD1");
    if (kbt1Wasm) this.instances.kbt1 = this._instantiate(kbt1Wasm, "KBT1");
    if (this.instances.ktx1) this.instances.ktx1.exports.ktx1_init();
  }

  _instantiate(wasmBytes, label) {
    const mod = new WebAssembly.Module(wasmBytes);
    assertStrictImports(mod, label);
    let instRef = null;
    const imps = this.hostHooks.createImports(() => instRef.exports.memory);
    instRef = new WebAssembly.Instance(mod, imps);
    return instRef;
  }

  _recordOp(opName, rc, totalMs, wasmMs, sliceDelta) {
    this.stats.calls++;
    if (rc === 0) this.stats.commits++;
    else if (rc === -8) this.stats.preAcceptFallbacks++;
    else this.stats.faultUnwinds++;
    this.stats.wasmOnlyMs += wasmMs;
    this.stats.hostBoundaryMs += Math.max(0, totalMs - wasmMs);
    if (sliceDelta) {
      this.stats.pageSliceHits += sliceDelta.hits || 0;
      this.stats.pageSliceMisses += sliceDelta.misses || 0;
      this.stats.codeFlagDirectWriteViolations += sliceDelta.codeViolations || 0;
    }
    const prev = this.stats.byOp[opName] || { calls: 0, commits: 0, faults: 0, wasmMs: 0, boundaryMs: 0 };
    prev.calls++;
    if (rc === 0) prev.commits++;
    else prev.faults++;
    prev.wasmMs += wasmMs;
    prev.boundaryMs += Math.max(0, totalMs - wasmMs);
    this.stats.byOp[opName] = prev;
  }

  dispatch({ op, reqVa = 0n, auxVa = 0n, auxLen = 0 }) {
    const tTotal0 = performance.now();
    const snap0 = this.hostHooks.getSliceStats ? this.hostHooks.getSliceStats() : null;
    let rc = -8;
    let opName = `op_${op}`;
    let tWasm0 = tTotal0;
    let tWasm1 = tTotal0;

    switch (op) {
      case KWFEX_COARSE_OP.KTX1_LOAD_FONT:
        opName = "KTX1_LOAD_FONT";
        if (this.instances.ktx1) {
          tWasm0 = performance.now();
          rc = this.instances.ktx1.exports.ktx1_load_font_mem(BigInt(reqVa), auxLen >>> 0, BigInt(auxVa));
          tWasm1 = performance.now();
        }
        break;
      case KWFEX_COARSE_OP.KTX1_RENDER_RUN:
        opName = "KTX1_RENDER_RUN";
        if (this.instances.ktx1) {
          const ex = this.instances.ktx1.exports;
          const h0 = ex.ktx1_cache_hits();
          const m0 = ex.ktx1_cache_misses();
          tWasm0 = performance.now();
          rc = ex.ktx1_render_text_run(BigInt(reqVa));
          tWasm1 = performance.now();
          this.stats.lruHits += (ex.ktx1_cache_hits() - h0) >>> 0;
          this.stats.lruMisses += (ex.ktx1_cache_misses() - m0) >>> 0;
        }
        break;
      case KWFEX_COARSE_OP.KTX1_DONE_FACE:
        opName = "KTX1_DONE_FACE";
        if (this.instances.ktx1) {
          tWasm0 = performance.now();
          rc = this.instances.ktx1.exports.ktx1_done_face(BigInt(auxVa));
          tWasm1 = performance.now();
        }
        break;
      case KWFEX_COARSE_OP.KAD1_DECODE_DIB:
        opName = "KAD1_DECODE_DIB";
        if (this.instances.kad1) {
          tWasm0 = performance.now();
          rc = this.instances.kad1.exports.kad1_decode_asset_to_dib(BigInt(reqVa));
          tWasm1 = performance.now();
        }
        break;
      case KWFEX_COARSE_OP.KBT1_EXEC_BATCH:
        opName = "KBT1_EXEC_BATCH";
        if (this.instances.kbt1) {
          tWasm0 = performance.now();
          rc = this.instances.kbt1.exports.kbt1_exec_batch(BigInt(reqVa));
          tWasm1 = performance.now();
        }
        break;
      case KWFEX_COARSE_OP.KAD1_DECODE_BATCH:
        opName = "KAD1_DECODE_BATCH";
        if (this.instances.kad1) {
          tWasm0 = performance.now();
          rc = this.instances.kad1.exports.kad1_decode_batch_v1(BigInt(reqVa), BigInt(auxVa));
          tWasm1 = performance.now();
        }
        break;
      case KWFEX_COARSE_OP.KAD1_ZLIB_UNCOMPRESS:
        opName = "KAD1_ZLIB_UNCOMPRESS";
        if (this.instances.kad1) {
          tWasm0 = performance.now();
          rc = this.instances.kad1.exports.kad1_zlib_uncompress_v1(BigInt(reqVa));
          tWasm1 = performance.now();
        }
        break;
      case KWFEX_COARSE_OP.KTX1_RENDER_BATCH:
        opName = "KTX1_RENDER_BATCH";
        if (this.instances.ktx1) {
          const ex = this.instances.ktx1.exports;
          const h0 = ex.ktx1_cache_hits();
          const m0 = ex.ktx1_cache_misses();
          tWasm0 = performance.now();
          rc = ex.ktx1_render_runs_batch_v1(BigInt(reqVa));
          tWasm1 = performance.now();
          this.stats.lruHits += (ex.ktx1_cache_hits() - h0) >>> 0;
          this.stats.lruMisses += (ex.ktx1_cache_misses() - m0) >>> 0;
        }
        break;
      default:
        rc = -8;
        break;
    }

    const tTotal1 = performance.now();
    const snap1 = this.hostHooks.getSliceStats ? this.hostHooks.getSliceStats() : null;
    const sliceDelta = (snap0 && snap1) ? {
      hits: snap1.hits - snap0.hits,
      misses: snap1.misses - snap0.misses,
      codeViolations: (snap1.codeViolations || 0) - (snap0.codeViolations || 0),
    } : null;
    this._recordOp(opName, rc, tTotal1 - tTotal0, tWasm1 - tWasm0, sliceDelta);
    return rc;
  }

  getTelemetry() {
    return {
      ...this.stats,
      wasmOnlyMs: Number(this.stats.wasmOnlyMs.toFixed(4)),
      hostBoundaryMs: Number(this.stats.hostBoundaryMs.toFixed(4)),
    };
  }
}
