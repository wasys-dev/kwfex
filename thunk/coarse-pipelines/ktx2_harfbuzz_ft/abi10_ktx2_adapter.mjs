// SPDX-License-Identifier: MIT
/*
 * ABI 10 KWXC (0x4b575843) Host Adapter for KTX2-MEM1 (FreeType 2.13.3 + HarfBuzz 10.1.0).
 *
 * Plugs directly into PR #124's `coarse_abi10_host.mjs` contract (exact 5 imports:
 * `kwfex_guest_mem.memory` + 4 `kwfex_guestva_raw.*`, zero `env.*`/`wasi_*`),
 * handling non-colliding KTX2 op selectors 9..14, 16..21 alongside KTX1/KAD1/KBT1/KDF2 (15).
 */
import { performance } from "node:perf_hooks";

export const KWFEX_COARSE_OP_KTX2 = Object.freeze({
  LOAD_FONT:           9,
  SHAPE_PARAGRAPH:     10,
  DONE_FACE:           11,
  EXPORT_LAYOUT:       12,
  SHAPE_UTF16:         13,
  SHAPE_UTF16_BATCH:   14,
  /* 15 is reserved for KDF2 (#128) */
  MEASURE_UTF16:       16,
  MEASURE_UTF16_BATCH: 17,
  GET_TEXT_METRICS:        18,
  GET_GLYPH_OUTLINE:       19,
  GET_GLYPH_OUTLINE_BATCH: 20,
  GET_CHAR_ABC_WIDTHS:     21,
});

function assertStrictKtx2Imports(mod) {
  const imps = WebAssembly.Module.imports(mod);
  if (imps.length !== 5) {
    throw new Error(`KTX2-MEM1: expected exactly 5 imports, got ${imps.length}`);
  }
  for (const imp of imps) {
    if (imp.module !== "kwfex_guest_mem" && imp.module !== "kwfex_guestva_raw") {
      throw new Error(`KTX2-MEM1: forbidden import ${imp.module}.${imp.name}`);
    }
  }
}

export function createKtx2Abi10Adapter({ ktx2Mem1Wasm, hostHooks }) {
  const mod = new WebAssembly.Module(ktx2Mem1Wasm);
  assertStrictKtx2Imports(mod);

  let inst = null;
  let boundMemory = null;

  function ensureInstance(memory) {
    if (inst && boundMemory === memory) return inst;
    let instRef = null;
    const imps = hostHooks.createImports(() => instRef.exports.memory);
    imps.kwfex_guest_mem = { memory };
    instRef = new WebAssembly.Instance(mod, imps);
    const irc = instRef.exports.ktx2_init();
    if (irc !== 0) throw new Error(`KTX2-MEM1: ktx2_init failed with rc=${irc}`);
    inst = instRef;
    boundMemory = memory;
    return inst;
  }

  function handlesOp(op) {
    return (op >= 9 && op <= 14) || (op >= 16 && op <= 21);
  }

  function dispatch({ memory, op, reqVa = 0n, auxVa = 0n, auxLen = 0, tlbRBase = 0n, tlbWBase = 0n }) {
    const t0 = performance.now();
    const target = ensureInstance(memory);
    const ex = target.exports;
    let rc = -8;
    let opName = `KTX2_OP_${op}`;
    const h0 = ex.ktx2_cache_hits();
    const m0 = ex.ktx2_cache_misses();

    const hasInlineDtlb = typeof ex.kwfex_mem1_bind_dtlb === "function";
    const bound = hasInlineDtlb && tlbRBase !== 0n && tlbWBase !== 0n;
    if (bound) {
      ex.kwfex_mem1_bind_dtlb(BigInt(tlbRBase), BigInt(tlbWBase), BigInt(memory.buffer.byteLength));
    }

    const tw0 = performance.now();
    try {
      if (op === KWFEX_COARSE_OP_KTX2.LOAD_FONT) {
        opName = "KTX2_LOAD_FONT_MEM1";
        rc = ex.ktx2_load_font_mem(BigInt(reqVa), auxLen >>> 0, BigInt(auxVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.SHAPE_PARAGRAPH) {
        opName = "KTX2_SHAPE_PARAGRAPH_MEM1";
        rc = ex.ktx2_shape_and_blit_paragraph(BigInt(reqVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.DONE_FACE) {
        opName = "KTX2_DONE_FACE_MEM1";
        rc = ex.ktx2_done_face(BigInt(auxVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.EXPORT_LAYOUT) {
        opName = "KTX2_EXPORT_LAYOUT_MEM1";
        rc = ex.ktx2_export_layout_report(BigInt(auxVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.SHAPE_UTF16) {
        opName = "KTX2_SHAPE_UTF16_MEM1";
        rc = ex.ktx2_shape_and_blit_utf16_v1(BigInt(reqVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.SHAPE_UTF16_BATCH) {
        opName = "KTX2_SHAPE_UTF16_BATCH_MEM1";
        rc = ex.ktx2_shape_and_blit_utf16_batch_v1(BigInt(reqVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.MEASURE_UTF16) {
        opName = "KTX2_MEASURE_UTF16_MEM1";
        rc = ex.ktx2_measure_utf16_v1(BigInt(reqVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.MEASURE_UTF16_BATCH) {
        opName = "KTX2_MEASURE_UTF16_BATCH_MEM1";
        rc = ex.ktx2_measure_utf16_batch_v1(BigInt(reqVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.GET_TEXT_METRICS) {
        opName = "KTX2_GET_TEXT_METRICS_MEM1";
        rc = ex.ktx2_get_text_metrics_v1(BigInt(reqVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.GET_GLYPH_OUTLINE) {
        opName = "KTX2_GET_GLYPH_OUTLINE_MEM1";
        rc = ex.ktx2_get_glyph_outline_metrics_v1(BigInt(reqVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.GET_GLYPH_OUTLINE_BATCH) {
        opName = "KTX2_GET_GLYPH_OUTLINE_BATCH_MEM1";
        rc = ex.ktx2_get_glyph_outline_batch_v1(BigInt(reqVa));
      } else if (op === KWFEX_COARSE_OP_KTX2.GET_CHAR_ABC_WIDTHS) {
        opName = "KTX2_GET_CHAR_ABC_WIDTHS_MEM1";
        rc = ex.ktx2_get_char_abc_widths_v1(BigInt(reqVa));
      }
    } finally {
      if (bound) ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    }
    const tw1 = performance.now();

    return {
      opName,
      rc,
      inlineDtlbBound: bound,
      wasmMs: tw1 - tw0,
      totalMs: tw1 - t0,
      lruHitsDelta: (ex.ktx2_cache_hits() - h0) >>> 0,
      lruMissesDelta: (ex.ktx2_cache_misses() - m0) >>> 0,
    };
  }

  return { handlesOp, dispatch, ensureInstance };
}
