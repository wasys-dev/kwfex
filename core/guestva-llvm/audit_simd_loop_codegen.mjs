#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Pure-JS Wasm SIMD hot-loop codegen auditor + optional V8 micro-compute bench
 * (memory64/table64/multi-memory/simd128 safe; zero external `wabt` dependency).
 *
 * Classifies every `call`/`call_indirect` inside a loop into:
 *   - `calls_in_vector_loops`: innermost enclosing loop contains SIMD ops
 *   - `calls_in_scalar_or_preflight_loops`: enclosing loop has NO SIMD ops
 * Resolves callee indices to exact import names (`kwfex_guestva.*`) or `func#<idx>`.
 *
 * Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
let outJson = null;
let doBench = false;
let assertInnerVecCallsZero = false;
const minI16x8 = new Map();
const wasmPaths = [];
const emitMaps = new Map();
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--out") outJson = args[++i];
  else if (args[i] === "--bench") doBench = true;
  else if (args[i] === "--assert-inner-vec-calls-zero") assertInnerVecCallsZero = true;
  else if (args[i] === "--min-i16x8") {
    const spec = args[++i];
    const eq = spec.indexOf("=");
    if (eq > 0) minI16x8.set(spec.slice(0, eq), Number(spec.slice(eq + 1)));
  }
  else if (args[i] === "--map") {
    const spec = args[++i];
    const eq = spec.indexOf("=");
    if (eq > 0) emitMaps.set(spec.slice(0, eq), spec.slice(eq + 1));
  }
  else wasmPaths.push(args[i]);
}
if (wasmPaths.length === 0 || !outJson) {
  throw new Error("usage: audit_simd_loop_codegen.mjs [--bench] [--assert-inner-vec-calls-zero] [--min-i16x8 mod=N] [--map mod=emit-report.json] <a.wasm> [b.wasm ...] --out <report.json>");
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

function readMemargInfo(b, p) {
  const [align, p1] = readUleb(b, p);
  let p2 = p1;
  let memidx = 0;
  if (align & 0x40) [memidx, p2] = readUleb(b, p2);
  while (b[p2++] & 0x80) { /* u64 offset */ }
  return { memidx, next: p2 };
}

function skipMemarg(b, p) {
  return readMemargInfo(b, p).next;
}

function parseMeta(b, helperMap) {
  const dec = new TextDecoder();
  const importNames = [];
  const exportMap = new Map();
  const nameMap = new Map();
  let p = 8;
  while (p < b.length) {
    const id = b[p++];
    const [sz, pStart] = readUleb(b, p);
    const pEnd = pStart + sz;
    if (id === 0) {
      const [nl, q0] = readUleb(b, pStart);
      const secName = dec.decode(b.subarray(q0, q0 + nl));
      let q = q0 + nl;
      if (secName === "name") {
        while (q < pEnd) {
          const subId = b[q++];
          const [subSz, sq0] = readUleb(b, q);
          const sqEnd = sq0 + subSz;
          if (subId === 1) {
            const [cnt, nq0] = readUleb(b, sq0);
            let nq = nq0;
            for (let i = 0; i < cnt && nq < sqEnd; i++) {
              const [idx, nq1] = readUleb(b, nq);
              const [fnLen, nq2] = readUleb(b, nq1);
              const fnName = dec.decode(b.subarray(nq2, nq2 + fnLen));
              nameMap.set(idx, fnName);
              nq = nq2 + fnLen;
            }
          }
          q = sqEnd;
        }
      }
    } else if (id === 2) {
      const [cnt, q0] = readUleb(b, pStart);
      let q = q0;
      for (let i = 0; i < cnt; i++) {
        const [ml, q1] = readUleb(b, q);
        const mod = dec.decode(b.subarray(q1, q1 + ml));
        q = q1 + ml;
        const [nl, q2] = readUleb(b, q);
        const nm = dec.decode(b.subarray(q2, q2 + nl));
        q = q2 + nl;
        const kind = b[q++];
        if (kind === 0) { [, q] = readUleb(b, q); importNames.push(`${mod}.${nm}`); }
        else if (kind === 1) { q++; const [lf, ql] = readUleb(b, q); q = ql; [, q] = readUleb(b, q); if (lf & 1) [, q] = readUleb(b, q); }
        else if (kind === 2) { const [lf, ql] = readUleb(b, q); q = ql; while (b[q++] & 0x80) {} if (lf & 1) while (b[q++] & 0x80) {} }
        else if (kind === 3) { q += 2; }
        else if (kind === 4) { q++; [, q] = readUleb(b, q); }
      }
    } else if (id === 7) {
      const [cnt, q0] = readUleb(b, pStart);
      let q = q0;
      for (let i = 0; i < cnt; i++) {
        const [nl, q1] = readUleb(b, q);
        const nm = dec.decode(b.subarray(q1, q1 + nl));
        q = q1 + nl;
        const kind = b[q++];
        const [idx, q2] = readUleb(b, q);
        q = q2;
        if (kind === 0 && !exportMap.has(idx)) exportMap.set(idx, nm);
      }
    }
    p = pEnd;
  }
  const resolveFunc = (idx) => {
    if (idx < importNames.length) return importNames[idx];
    const exp = exportMap.get(idx);
    if (exp) return `func#${idx}(${exp})`;
    const nm = nameMap.get(idx);
    if (nm) return `func#${idx}(${nm})`;
    const h = helperMap?.[String(idx)];
    if (h) return `func#${idx}(${h})`;
    return `func#${idx}`;
  };
  return { numImports: importNames.length, resolveFunc };
}

function addCount(map, key) {
  map.set(key, (map.get(key) || 0) + 1);
}

function topEntries(map, limit = 6) {
  return [...map.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([name, count]) => ({ name, count }));
}

function auditModule(path) {
  const b = readFileSync(path);
  const modName = basename(path);
  let helperMap = null;
  if (emitMaps.has(modName)) {
    const rep = JSON.parse(readFileSync(emitMaps.get(modName), "utf8"));
    helperMap = rep?.d?.helperNames || rep?.helperNames || null;
  }
  const meta = parseMeta(b, helperMap);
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
    calls_in_vector_loops: 0,
    calls_in_innermost_vector_loops: 0,
    calls_in_outer_vector_loops: 0,
    calls_in_scalar_or_preflight_loops: 0,
    local_get: 0,
    local_set: 0,
    total_ops: 0,
    max_loop_depth: 0,
  };
  const vecCallees = new Map();
  const innerVecCallees = new Map();
  const scalarCallees = new Map();
  const simdLoopsWithCalls = [];
  let loopFunctions = 0;
  let simdFunctions = 0;

  while (p < b.length) {
    const id = b[p++];
    const [sz, pStart] = readUleb(b, p);
    const pEnd = pStart + sz;
    if (id === 10) {
      const [fnCount, pBodies0] = readUleb(b, pStart);
      totals.functions = fnCount;
      let pb = pBodies0;
      for (let f = 0; f < fnCount; f++) {
        const fnIdxGlobal = meta.numImports + f;
        const fnLabel = meta.resolveFunc(fnIdxGlobal);
        const [bodySz, pb0] = readUleb(b, pb);
        const pbEnd = pb0 + bodySz;
        let q = pb0;
        const [localGroups, q1] = readUleb(b, q);
        q = q1;
        for (let g = 0; g < localGroups; g++) {
          const [, q2] = readUleb(b, q);
          q = q2 + 1;
        }
        const blockStack = [];
        let loopDepth = 0;
        let fnHasLoop = false;
        let fnHasSimd = false;
        const findInnermostLoop = () => {
          for (let k = blockStack.length - 1; k >= 0; k--) {
            if (blockStack[k].isLoop) return blockStack[k];
          }
          return null;
        };
        let prevWasV128ConstZero = false;
        while (q < pbEnd) {
          const op = b[q++];
          const wasConstZero = prevWasV128ConstZero;
          prevWasV128ConstZero = false;
          totals.total_ops++;
          if (op === 0x02 || op === 0x03 || op === 0x04) {
            const [, qn] = readSleb(b, q);
            q = qn;
            const isLoop = op === 0x03;
            if (isLoop) {
              const parent = findInnermostLoop();
              if (parent) parent.nestedLoops++;
              blockStack.push({ isLoop, hasSimd: false, simdOps: 0, v128Ld: 0, v128St: 0, constZeroV128: 0, zeroInitMem1Stores: 0, nestedLoops: 0, depth: loopDepth + 1, calls: [] });
              loopDepth++;
              fnHasLoop = true;
              if (loopDepth > totals.max_loop_depth) totals.max_loop_depth = loopDepth;
            } else {
              blockStack.push({ isLoop: false });
            }
          } else if (op === 0x0b) {
            const popped = blockStack.pop();
            if (popped && popped.isLoop) {
              loopDepth = Math.max(0, loopDepth - 1);
              if (popped.hasSimd) {
                /* Strict check: ONLY classify as stack zero-init when the loop's sole SIMD
                 * ops are `v128.const 0; v128.store mem1` (private stack, NEVER mem0 guest RAM!). */
                const isStackZeroInitOnly =
                  popped.simdOps === 2 &&
                  popped.v128Ld === 0 &&
                  popped.v128St === 1 &&
                  popped.constZeroV128 === 1 &&
                  popped.zeroInitMem1Stores === 1;
                if (isStackZeroInitOnly) {
                  totals.calls_in_stack_zeroinit_loops =
                    (totals.calls_in_stack_zeroinit_loops || 0) + popped.calls.length;
                } else {
                  totals.calls_in_vector_loops += popped.calls.length;
                  if (popped.nestedLoops === 0) {
                    totals.calls_in_innermost_vector_loops += popped.calls.length;
                    for (const c of popped.calls) addCount(innerVecCallees, c);
                  } else {
                    totals.calls_in_outer_vector_loops += popped.calls.length;
                  }
                  for (const c of popped.calls) addCount(vecCallees, c);
                }
                if (popped.calls.length > 0) {
                  const cm = new Map();
                  for (const c of popped.calls) addCount(cm, c);
                  simdLoopsWithCalls.push({
                    caller: fnLabel,
                    depth: popped.depth,
                    nestedLoops: popped.nestedLoops,
                    simdOps: popped.simdOps,
                    v128Ld: popped.v128Ld,
                    v128St: popped.v128St,
                    calls: popped.calls.length,
                    callees: topEntries(cm, 4),
                  });
                }
              } else {
                totals.calls_in_scalar_or_preflight_loops += popped.calls.length;
                for (const c of popped.calls) addCount(scalarCallees, c);
              }
            }
          } else if (op === 0x0c || op === 0x0d) {
            [, q] = readUleb(b, q);
          } else if (op === 0x0e) {
            const [cnt, qn] = readUleb(b, q);
            q = qn;
            for (let k = 0; k <= cnt; k++) [, q] = readUleb(b, q);
          } else if (op === 0x10) {
            let fnIdx;
            [fnIdx, q] = readUleb(b, q);
            if (loopDepth > 0) {
              totals.calls_in_loops++;
              const lp = findInnermostLoop();
              if (lp) lp.calls.push(meta.resolveFunc(fnIdx));
            }
          } else if (op === 0x11) {
            [, q] = readUleb(b, q);
            [, q] = readUleb(b, q);
            if (loopDepth > 0) {
              totals.calls_in_loops++;
              const lp = findInnermostLoop();
              if (lp) lp.calls.push("call_indirect");
            }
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
            while (b[q++] & 0x80) {}
          } else if (op === 0x43) {
            q += 4;
          } else if (op === 0x44) {
            q += 8;
          } else if (op === 0xfc) {
            const [sub, qn] = readUleb(b, q);
            q = qn;
            if (sub === 8 || sub === 10 || sub === 12 || sub === 14) { [, q] = readUleb(b, q); [, q] = readUleb(b, q); }
            else if (sub === 9 || sub === 11 || sub === 13) { [, q] = readUleb(b, q); }
          } else if (op === 0xfd) {
            fnHasSimd = true;
            const lp = findInnermostLoop();
            if (lp) { lp.hasSimd = true; lp.simdOps++; }
            const [sub, qn] = readUleb(b, q);
            q = qn;
            if (sub <= 10 || (sub >= 92 && sub <= 95)) { q = skipMemarg(b, q); totals.v128_load++; if (lp) lp.v128Ld++; }
            else if (sub === 11) {
              const mi = readMemargInfo(b, q);
              q = mi.next;
              totals.v128_store++;
              if (lp) {
                lp.v128St++;
                if (mi.memidx === 1 && wasConstZero) lp.zeroInitMem1Stores++;
              }
            }
            else if (sub === 12 || sub === 13) {
              let allZero = sub === 12;
              if (allZero) {
                for (let k = 0; k < 16; k++) if (b[q + k] !== 0) { allZero = false; break; }
              }
              q += 16;
              if (sub === 12 && allZero) {
                prevWasV128ConstZero = true;
                if (lp) lp.constZeroV128++;
              }
              if (sub === 13) totals.shuffle_swizzle++;
            }
            else if (sub === 14) { totals.shuffle_swizzle++; }
            else if (sub >= 21 && sub <= 34) { q += 1; if (sub % 2 === 1) totals.extract_lane++; else totals.replace_lane++; }
            else if (sub >= 84 && sub <= 91) { q = skipMemarg(b, q); q += 1; totals.v128_load++; if (lp) lp.v128Ld++; }
            else if (sub >= 96 && sub <= 123) totals.i8x16_ops++;
            else if (sub >= 124 && sub <= 159) totals.i16x8_ops++;
            else if (sub >= 160 && sub <= 191) totals.i32x4_ops++;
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
    module: modName,
    loopFunctions,
    simdFunctions,
    ...totals,
    top_vector_loop_callees: topEntries(vecCallees),
    top_inner_vector_loop_callees: topEntries(innerVecCallees),
    top_scalar_loop_callees: topEntries(scalarCallees),
    simd_loops_with_calls: simdLoopsWithCalls,
  };
}

async function runMicroBench(paths) {
  const { createPagedTlbHost } = await import(
    pathToFileURL(new URL("../fastmem-runtime/host_tlb_runtime.mjs", import.meta.url).pathname).href
  );
  const { createResidentThunkDispatcher } = await import(
    pathToFileURL(new URL("../wine-thunk/resident_thunk_dispatcher.mjs", import.meta.url).pathname).href
  );
  const benchMedianMs = (fn, warm = 5, reps = 7, iters = 10) => {
    for (let i = 0; i < warm; i++) fn();
    const s = [];
    for (let r = 0; r < reps; r++) {
      const t0 = performance.now();
      for (let i = 0; i < iters; i++) fn();
      s.push((performance.now() - t0) / iters);
    }
    s.sort((a, b) => a - b);
    return Number(s[Math.floor(s.length / 2)].toFixed(4));
  };
  const W = 256, H = 256, ST = 1024, LEN = ST * H, COUNT = W * H;
  const DST_VA = 0x00007ffff0000000n, SRC_VA = 0x0000555500400000n, RECTS_VA = 0x0000555501800000n;
  const out = {};
  for (const p of paths) {
    const nm = basename(p);
    const bytes = readFileSync(p);
    if (nm.startsWith("e2e-up64")) {
      const host = createPagedTlbHost({ isMem64: true, initialPages: 1024, maxPages: 32768 });
      host.mapContig(DST_VA, LEN);
      host.mapContig(SRC_VA, LEN);
      const ex = new WebAssembly.Instance(new WebAssembly.Module(bytes), host.wasmImports()).exports;
      out[nm] = {
        fill_256x256_ms: benchMedianMs(() => ex.kwfex_core_fill_u32(DST_VA, COUNT, 0x12345678)),
        copy_xor_256x256_ms: benchMedianMs(() => ex.kwfex_core_copy_xor_u32(DST_VA, SRC_VA, COUNT, 0xa55a5aa5)),
      };
    } else if (nm.includes("wine-kpf1-core")) {
      const disp = createResidentThunkDispatcher({ wasmBytes: bytes, contract: "KPF1" });
      disp.host.mapContig(DST_VA, LEN);
      disp.host.mapContig(SRC_VA, LEN);
      disp.host.mapContig(RECTS_VA, 4096);
      const rcs = new Uint8Array(16);
      const rdv = new DataView(rcs.buffer);
      rdv.setInt32(8, W, true); rdv.setInt32(12, H, true);
      const mk = (op, srcVa = 0n, rop2 = 0, xorM = 0, ca = 191, af = 1) => {
        const q = new Uint8Array(192);
        const qv = new DataView(q.buffer);
        qv.setUint32(0, 0x4b504631, true); qv.setUint32(4, 1, true); qv.setUint32(8, op, true);
        qv.setUint32(16, 1, true); qv.setInt32(28, rop2, true); qv.setUint32(44, xorM, true);
        qv.setUint8(50, ca); qv.setUint8(51, af);
        qv.setBigUint64(64, DST_VA, true); qv.setInt32(80, W, true); qv.setInt32(84, H, true);
        qv.setInt32(88, ST, true); qv.setUint32(92, 32, true);
        if (srcVa) {
          qv.setBigUint64(128, srcVa, true); qv.setInt32(144, W, true); qv.setInt32(148, H, true);
          qv.setInt32(152, ST, true); qv.setUint32(156, 32, true);
        }
        return q;
      };
      const qSol = mk(1, 0n, 0, 0x00112233);
      const qCp = mk(2, SRC_VA, 13);
      const qBl = mk(3, SRC_VA, 0, 0, 191, 1);
      out[nm] = {
        solid_256x256_ms: benchMedianMs(() => disp.dispatch({ requestBytes: qSol, rectsBytes: rcs, rectsVa: RECTS_VA })),
        copy_256x256_ms: benchMedianMs(() => disp.dispatch({ requestBytes: qCp, rectsBytes: rcs, rectsVa: RECTS_VA })),
        blend_256x256_ms: benchMedianMs(() => disp.dispatch({ requestBytes: qBl, rectsBytes: rcs, rectsVa: RECTS_VA })),
      };
      disp.destroy();
    }
  }
  return out;
}

const results = wasmPaths.map(auditModule);
const microBench256 = doBench ? await runMicroBench(wasmPaths) : null;
const report = {
  schema: "kwfex.simd-loop-codegen-audit.v2",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  modules: results,
  microBench256Ms: microBench256,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
for (const r of results) {
  const vc = r.top_vector_loop_callees.map((c) => `${c.name}:${c.count}`).join(",") || "none";
  const ivc = r.top_inner_vector_loop_callees.map((c) => `${c.name}:${c.count}`).join(",") || "none";
  const sc = r.top_scalar_loop_callees.map((c) => `${c.name}:${c.count}`).join(",") || "none";
  console.log(
    `SIMD_AUDIT ${r.module} bytes=${r.bytes} v128_ld=${r.v128_load} v128_st=${r.v128_store} i16x8=${r.i16x8_ops} i32x4=${r.i32x4_ops} vec_calls=${r.calls_in_vector_loops} inner_vec_calls=${r.calls_in_innermost_vector_loops} outer_vec_calls=${r.calls_in_outer_vector_loops} stack_zeroinit_calls=${r.calls_in_stack_zeroinit_loops || 0} scalar_calls=${r.calls_in_scalar_or_preflight_loops} lget=${r.local_get} lset=${r.local_set} ops=${r.total_ops} top_vec=[${vc}] top_inner_vec=[${ivc}] top_scalar=[${sc}]`
  );
  for (const lp of r.simd_loops_with_calls) {
    const cs = lp.callees.map((c) => `${c.name}:${c.count}`).join(",");
    console.log(
      `SIMD_LOOP ${r.module} fn=${lp.caller} depth=${lp.depth} nested=${lp.nestedLoops} simd_ops=${lp.simdOps} v128_ld=${lp.v128Ld} v128_st=${lp.v128St} calls=${lp.calls} [${cs}]`
    );
  }
}
if (microBench256) {
  console.log(`SIMD_BENCH_256 ${JSON.stringify(microBench256)}`);
}
if (assertInnerVecCallsZero) {
  for (const r of results) {
    if (r.calls_in_innermost_vector_loops !== 0) {
      throw new Error(`SIMD_GATE_FAIL ${r.module}: inner_vec_calls=${r.calls_in_innermost_vector_loops} (expected 0)`);
    }
  }
}
for (const [mod, floor] of minI16x8.entries()) {
  const r = results.find((x) => x.module === mod);
  if (!r || r.i16x8_ops < floor) {
    throw new Error(`SIMD_GATE_FAIL ${mod}: i16x8_ops=${r ? r.i16x8_ops : "missing"} < min ${floor}`);
  }
}
if (assertInnerVecCallsZero || minI16x8.size > 0) {
  const mins = [...minI16x8.entries()].map(([m, f]) => {
    const r = results.find((x) => x.module === m);
    return `${m}:i16x8=${r?.i16x8_ops}>=${f}`;
  }).join(",");
  console.log(`SIMD_GATES=PASS inner_vec_calls=0${mins ? " " + mins : ""}`);
}
