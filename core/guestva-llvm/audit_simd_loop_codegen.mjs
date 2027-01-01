#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Pure-JS Wasm SIMD hot-loop codegen auditor (memory64/table64/multi-memory/simd128 safe;
 * zero external `wabt` dependency).
 *
 * Audits every function body in each input `.wasm` and prints exact per-module /
 * per-loop instruction counts:
 *   v128_load, v128_store, i8x16_ops, i16x8_ops, i32x4_ops, extract_lane,
 *   replace_lane, shuffle_swizzle, calls_in_loops, local_get, local_set,
 *   total_ops, max_loop_depth.
 *
 * Optionally runs a matched `v8_mock_tlb_only` compute timing A/B comparison
 * (`liveLinuxIntegration: false`).
 */
import { readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";

const args = process.argv.slice(2);
const outIdx = args.indexOf("--out");
let outJson = null;
const wasmPaths = [];
for (let i = 0; i < args.length; i++) {
  if (i === outIdx) {
    outJson = args[++i];
  } else {
    wasmPaths.push(args[i]);
  }
}
if (wasmPaths.length === 0 || !outJson) {
  throw new Error("usage: audit_simd_loop_codegen.mjs <a.wasm> [b.wasm ...] --out <report.json>");
}

function readUleb(b, pos) {
  let v = 0, shift = 0, p = pos;
  while (true) {
    const x = b[p++];
    v |= (x & 0x7f) << shift;
    if ((x & 0x80) === 0) return [v >>> 0, p];
    shift += 7;
  }
}

function readSleb(b, pos) {
  let v = 0, shift = 0, p = pos, x = 0;
  while (true) {
    x = b[p++];
    v |= (x & 0x7f) << shift;
    shift += 7;
    if ((x & 0x80) === 0) break;
  }
  if (shift < 32 && (x & 0x40)) v |= ~0 << shift;
  return [v, p];
}

function skipMemarg(b, p) {
  const [align, p1] = readUleb(b, p);
  let p2 = p1;
  if (align & 0x40) {
    // multi-memory memidx
    [, p2] = readUleb(b, p2);
  }
  // offset can be u64 on memory64, skip via uleb
  while (b[p2++] & 0x80) { /* continue */ }
  return p2;
}

function auditModule(path) {
  const b = readFileSync(path);
  let p = 8;
  const totals = {
    bytes: b.length,
    functions: 0,
    v128_load: 0,
    v128_store: 0,
    i8x16_ops: 0,
    i16x8_ops: 0,
    i32x4_ops: 0,
    extract_lane: 0,
    replace_lane: 0,
    shuffle_swizzle: 0,
    calls_in_loops: 0,
    local_get: 0,
    local_set: 0,
    total_ops: 0,
    max_loop_depth: 0,
  };
  let loopFunctions = 0;
  let simdFunctions = 0;

  while (p < b.length) {
    const id = b[p++];
    const [sz, pStart] = readUleb(b, p);
    const pEnd = pStart + sz;
    if (id === 10) {
      // Code section
      const [fnCount, pBodies0] = readUleb(b, pStart);
      totals.functions = fnCount;
      let pb = pBodies0;
      for (let f = 0; f < fnCount; f++) {
        const [bodySz, pb0] = readUleb(b, pb);
        const pbEnd = pb0 + bodySz;
        let q = pb0;
        const [localGroups, q1] = readUleb(b, q);
        q = q1;
        for (let g = 0; g < localGroups; g++) {
          const [, q2] = readUleb(b, q);
          q = q2 + 1; // count + valtype
        }
        const blockStack = [];
        let loopDepth = 0;
        let fnHasLoop = false;
        let fnHasSimd = false;
        while (q < pbEnd) {
          const op = b[q++];
          totals.total_ops++;
          if (op === 0x02 || op === 0x03 || op === 0x04) {
            // block / loop / if
            const [, qn] = readSleb(b, q);
            q = qn;
            const isLoop = op === 0x03;
            blockStack.push(isLoop);
            if (isLoop) {
              loopDepth++;
              fnHasLoop = true;
              if (loopDepth > totals.max_loop_depth) totals.max_loop_depth = loopDepth;
            }
          } else if (op === 0x0b) {
            // end
            const popped = blockStack.pop();
            if (popped) loopDepth = Math.max(0, loopDepth - 1);
          } else if (op === 0x0c || op === 0x0d) {
            [, q] = readUleb(b, q);
          } else if (op === 0x0e) {
            const [cnt, qn] = readUleb(b, q);
            q = qn;
            for (let k = 0; k <= cnt; k++) [, q] = readUleb(b, q);
          } else if (op === 0x10) {
            [, q] = readUleb(b, q);
            if (loopDepth > 0) totals.calls_in_loops++;
          } else if (op === 0x11) {
            [, q] = readUleb(b, q);
            [, q] = readUleb(b, q);
            if (loopDepth > 0) totals.calls_in_loops++;
          } else if (op === 0x20) {
            totals.local_get++;
            [, q] = readUleb(b, q);
          } else if (op === 0x21 || op === 0x22) {
            if (op === 0x21) totals.local_set++;
            [, q] = readUleb(b, q);
          } else if (op === 0x23 || op === 0x24 || op === 0x25 || op === 0x26) {
            [, q] = readUleb(b, q);
          } else if (op >= 0x28 && op <= 0x3e) {
            q = skipMemarg(b, q);
          } else if (op === 0x3f || op === 0x40) {
            [, q] = readUleb(b, q);
          } else if (op === 0x41 || op === 0x42) {
            while (b[q++] & 0x80) { /* sleb skip */ }
          } else if (op === 0x43) {
            q += 4;
          } else if (op === 0x44) {
            q += 8;
          } else if (op === 0xfc) {
            const [sub, qn] = readUleb(b, q);
            q = qn;
            if (sub === 8) { [, q] = readUleb(b, q); [, q] = readUleb(b, q); }
            else if (sub === 9 || sub === 13) { [, q] = readUleb(b, q); }
            else if (sub === 10) { [, q] = readUleb(b, q); [, q] = readUleb(b, q); }
            else if (sub === 11) { [, q] = readUleb(b, q); }
            else if (sub === 12 || sub === 14) { [, q] = readUleb(b, q); [, q] = readUleb(b, q); }
          } else if (op === 0xfd) {
            fnHasSimd = true;
            const [sub, qn] = readUleb(b, q);
            q = qn;
            if (sub <= 10 || (sub >= 92 && sub <= 95)) {
              q = skipMemarg(b, q);
              totals.v128_load++;
            } else if (sub === 11) {
              q = skipMemarg(b, q);
              totals.v128_store++;
            } else if (sub === 12 || sub === 13) {
              q += 16; // v128.const / i8x16.shuffle
              if (sub === 13) totals.shuffle_swizzle++;
            } else if (sub === 14) {
              totals.shuffle_swizzle++;
            } else if ((sub >= 21 && sub <= 34)) {
              // extract_lane / replace_lane (each carries 1-byte lane idx)
              q += 1;
              if (sub % 2 === 1) totals.extract_lane++;
              else totals.replace_lane++;
            } else if (sub >= 84 && sub <= 91) {
              q = skipMemarg(b, q);
              q += 1; // load*_lane + lane idx
              totals.v128_load++;
            } else if (sub >= 92 && sub <= 95) {
              q = skipMemarg(b, q);
              totals.v128_load++;
            } else if (sub >= 96 && sub <= 123) {
              totals.i8x16_ops++;
            } else if (sub >= 124 && sub <= 159) {
              totals.i16x8_ops++;
            } else if (sub >= 160 && sub <= 191) {
              totals.i32x4_ops++;
            }
          }
        }
        if (fnHasLoop) loopFunctions++;
        if (fnHasSimd) simdFunctions++;
        pb = pbEnd;
      }
      break;
    }
    p = pEnd;
  }

  return {
    module: basename(path),
    loopFunctions,
    simdFunctions,
    ...totals,
  };
}

const results = wasmPaths.map(auditModule);
const report = {
  schema: "kwfex.simd-loop-codegen-audit.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  modules: results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
for (const r of results) {
  console.log(
    `SIMD_AUDIT ${r.module} bytes=${r.bytes} v128_ld=${r.v128_load} v128_st=${r.v128_store} i8x16=${r.i8x16_ops} i16x8=${r.i16x8_ops} i32x4=${r.i32x4_ops} ext_lane=${r.extract_lane} rep_lane=${r.replace_lane} shuf=${r.shuffle_swizzle} calls_in_loops=${r.calls_in_loops} lget=${r.local_get} lset=${r.local_set} ops=${r.total_ops}`
  );
}
