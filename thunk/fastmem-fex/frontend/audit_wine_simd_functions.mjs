// SPDX-License-Identifier: MIT
// Report SIMD lowering per exported Wine primitive from wasm2wat output.
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";

const [watPath, reportPath, ...requestedExports] = process.argv.slice(2);
assert(watPath && reportPath, "usage: audit_wine_simd_functions.mjs module.wat report.json [export ...]");
const wat = readFileSync(watPath, "utf8");
const starts = [...wat.matchAll(/^  \(func \$([^\s()]+)/gm)];
const bodies = new Map();
for (let i = 0; i < starts.length; i++) {
  const start = starts[i].index;
  const end = i + 1 < starts.length ? starts[i + 1].index : wat.length;
  bodies.set(starts[i][1], wat.slice(start, end));
}

const wineExports = [
  "kwfex_wine_blend_8888",
  "kwfex_wine_blend_8888_runtime_alpha",
  "kwfex_wine_blend_32",
  "kwfex_wine_blend_555",
  "kwfex_wine_blend_565",
  "kwfex_wine_blend_555_src_alpha_255",
  "kwfex_wine_blend_555_src_alpha_200",
  "kwfex_wine_blend_565_src_alpha_255",
  "kwfex_wine_blend_565_src_alpha_200",
  "kwfex_wine_blend_8888_src_alpha_255",
  "kwfex_wine_blend_8888_src_alpha_200",
  "kwfex_wine_blend_32_src_alpha_255",
  "kwfex_wine_blend_32_src_alpha_200",
  "kwfex_wine_solid_32",
  "kwfex_wine_copy_rect_32",
];
const exports = requestedExports.length ? requestedExports : wineExports;
const isWineAudit = requestedExports.length === 0;
const rows = [];

function reachableInternalFunctions(root) {
  const maxFunctions = 256;
  const maxDepth = 64;
  const queue = [{ name: root, depth: 0 }];
  const scheduled = new Set([root]);
  const reachable = [];
  for (let cursor = 0; cursor < queue.length; cursor++) {
    const { name, depth } = queue[cursor];
    assert(depth <= maxDepth,
      `${root} internal call graph exceeds audit depth ${maxDepth}`);
    const body = bodies.get(name);
    if (!body) continue; // Imported functions are intentionally excluded.
    reachable.push({ name, body, depth });
    assert(reachable.length <= maxFunctions,
      `${root} internal call graph exceeds audit bound ${maxFunctions}`);
    for (const match of body.matchAll(/\bcall \$([^\s()]+)/g)) {
      const callee = match[1];
      if (!bodies.has(callee) || scheduled.has(callee)) continue;
      scheduled.add(callee);
      queue.push({ name: callee, depth: depth + 1 });
    }
  }
  return reachable;
}

function stripWatComments(body) {
  const chars = body.split("");
  let lineComment = false;
  let blockDepth = 0;
  let quoted = false;
  let escaped = false;
  const blank = (index) => {
    if (chars[index] !== "\n" && chars[index] !== "\r") chars[index] = " ";
  };
  for (let index = 0; index < chars.length; index++) {
    const current = chars[index];
    const next = chars[index + 1];
    if (lineComment) {
      if (current === "\n") lineComment = false;
      else blank(index);
      continue;
    }
    if (blockDepth > 0) {
      if (current === "(" && next === ";") {
        blank(index);
        blank(index + 1);
        blockDepth++;
        index++;
      } else if (current === ";" && next === ")") {
        blank(index);
        blank(index + 1);
        blockDepth--;
        index++;
      } else {
        blank(index);
      }
      continue;
    }
    if (quoted) {
      blank(index);
      if (escaped) escaped = false;
      else if (current === "\\") escaped = true;
      else if (current === '"') quoted = false;
      continue;
    }
    if (current === '"') {
      blank(index);
      quoted = true;
    } else if (current === ";" && next === ";") {
      blank(index);
      blank(index + 1);
      lineComment = true;
      index++;
    } else if (current === "(" && next === ";") {
      blank(index);
      blank(index + 1);
      blockDepth = 1;
      index++;
    }
  }
  return chars.join("");
}

function loopFrames(body) {
  const code = stripWatComments(body);
  const ranges = [];
  for (const match of code.matchAll(/\(loop\b/g)) {
    const start = match.index;
    let depth = 0;
    for (let index = start; index < code.length; index++) {
      const character = code[index];
      if (character === "(") depth++;
      else if (character === ")" && --depth === 0) {
        ranges.push({ start, end: index });
        break;
      }
    }
    assert(depth === 0, "unterminated WAT loop while auditing vector lanes");
  }
  const controlStack = [];
  for (const match of code.matchAll(/^[\t ]*([a-z_][a-z0-9_.]*)\b/gm)) {
    const opcode = match[1];
    if (["block", "loop", "if", "try", "try_table"].includes(opcode)) {
      controlStack.push({ kind: opcode, start: match.index + match[0].lastIndexOf(opcode) });
    } else if (opcode === "end") {
      const frame = controlStack.pop();
      assert(frame, "unmatched end while auditing flat WAT control flow");
      if (frame.kind === "loop") {
        const lineEnd = code.indexOf("\n", match.index);
        ranges.push({ start: frame.start, end: lineEnd < 0 ? code.length : lineEnd });
      }
    }
  }
  assert(controlStack.length === 0, "unterminated flat WAT control flow while auditing vector lanes");
  ranges.sort((left, right) => left.start - right.start);
  return ranges;
}

function matches(text, pattern) {
  return [...text.matchAll(new RegExp(pattern.source, pattern.flags))].length;
}

function loopFrameStats(body, vectorMemoryLoadFunctions, vectorMemoryStoreFunctions) {
  const code = stripWatComments(body);
  const frames = loopFrames(code);
  return frames.map((frame) => {
    const nested = frames.filter((candidate) => candidate.start > frame.start &&
      candidate.end < frame.end);
    const children = nested.filter((candidate) => !nested.some((middle) =>
      middle.start > frame.start && middle.start < candidate.start &&
      middle.end > candidate.end && middle.end < frame.end));
    let cursor = frame.start;
    let directBody = "";
    for (const child of children.sort((a, b) => a.start - b.start)) {
      directBody += code.slice(cursor, child.start);
      cursor = child.end + 1;
    }
    directBody += code.slice(cursor, frame.end + 1);
    const calledFunctions = [...directBody.matchAll(/\bcall \$([^\s()]+)/g)]
      .map((match) => match[1]);
    const vectorLoadCallTargets = calledFunctions.filter((name) =>
      vectorMemoryLoadFunctions.has(name));
    const vectorStoreCallTargets = calledFunctions.filter((name) =>
      vectorMemoryStoreFunctions.has(name));
    const vectorOps = matches(directBody,
      /\b(?:v128|i8x16|i16x8|i32x4|i64x2|f32x4|f64x2)\.(?!(?:extract_lane(?:_[su])?|replace_lane)\b)[a-z0-9_.]+\b/g);
    const directVectorLoads = matches(directBody, /\bv128\.load[a-z0-9_.]*\b/g);
    const directVectorStores = matches(directBody, /\bv128\.store[a-z0-9_.]*\b/g);
    const vectorLoadSites = directVectorLoads + vectorLoadCallTargets.length;
    const vectorStoreSites = directVectorStores + vectorStoreCallTargets.length;
    const directLines = directBody.split(/\r?\n/)
      .map((line) => line.trim()).filter(Boolean);
    return {
      start: frame.start,
      end: frame.end,
      childCount: children.length,
      extractLane: matches(directBody, /\b[a-z0-9]+\.extract_lane(?:_[su])?\b/g),
      replaceLane: matches(directBody, /\b[a-z0-9]+\.replace_lane\b/g),
      directLocalUpdates: matches(directBody, /\blocal\.(?:set|tee)\b/g),
      directTail: directLines.slice(-6),
      vectorOps,
      directVectorLoads,
      directVectorStores,
      vectorLoadSites,
      vectorStoreSites,
      vectorLoadCallTargets,
      vectorStoreCallTargets,
      isHotVectorLoop: vectorOps > 0 || vectorLoadSites > 0 || vectorStoreSites > 0,
    };
  });
}

function aggregateCallTargets(loops, field) {
  const counts = new Map();
  for (const loop of loops) {
    for (const target of loop[field])
      counts.set(target, (counts.get(target) ?? 0) + 1);
  }
  return [...counts.entries()].sort(([left], [right]) => left.localeCompare(right))
    .map(([target, count]) => `$${target}:${count}`).join(",") || "none";
}

for (const name of exports) {
  const wrapper = bodies.get(name);
  assert(wrapper, `WAT missing exported wrapper ${name}`);
  const calls = [...wrapper.matchAll(/\bcall \$([^\s()]+)/g)].map((m) => m[1]);
  const implementation = calls.find((callee) => /^f\d+$/.test(callee) && bodies.has(callee));
  assert(implementation, `WAT wrapper ${name} has no generated implementation call`);
  const reachable = reachableInternalFunctions(name);
  assert(reachable.some((fn) => fn.name === implementation),
    `${name} implementation call is missing from its internal call graph`);
  const count = (pattern) => reachable.reduce((total, fn) =>
    total + [...fn.body.matchAll(new RegExp(pattern.source, pattern.flags))].length, 0);
  const laneSources = reachable.map((fn) => {
    const inFunction = (pattern) => matches(fn.body, pattern);
    return {
      function: `$${fn.name}`,
      extract_lane: inFunction(/\b[a-z0-9]+\.extract_lane(?:_[su])?\b/g),
      replace_lane: inFunction(/\b[a-z0-9]+\.replace_lane\b/g),
    };
  }).filter((entry) => entry.extract_lane || entry.replace_lane);
  const vectorMemoryLoadFunctions = new Set(reachable.filter((fn) =>
    matches(fn.body, /\bv128\.load[a-z0-9_.]*\b/g) > 0).map((fn) => fn.name));
  const vectorMemoryStoreFunctions = new Set(reachable.filter((fn) =>
    matches(fn.body, /\bv128\.store[a-z0-9_.]*\b/g) > 0).map((fn) => fn.name));
  const loopStats = reachable.flatMap((fn) =>
    loopFrameStats(fn.body, vectorMemoryLoadFunctions, vectorMemoryStoreFunctions).map((loop) => ({
      ...loop,
      function: fn.name,
    })));
  const loopExtractLane = loopStats.reduce((total, loop) =>
    total + loop.extractLane, 0);
  const loopReplaceLane = loopStats.reduce((total, loop) =>
    total + loop.replaceLane, 0);
  const innermostLoops = loopStats.filter((loop) => loop.childCount === 0);
  // Reduction PHIs are seeded and folded in an enclosing page-chunk loop.
  // Keep the scalar lane operations there separate from the innermost loop
  // that carries the vectorized memory/arithmetic work.
  const hotVectorLoops = innermostLoops.filter((loop) => loop.isHotVectorLoop);
  const hotVectorLoopLoadSites = hotVectorLoops.reduce((total, loop) =>
    total + loop.vectorLoadSites, 0);
  const hotVectorLoopStoreSites = hotVectorLoops.reduce((total, loop) =>
    total + loop.vectorStoreSites, 0);
  const hotVectorLoopLoadCallTargets = aggregateCallTargets(hotVectorLoops,
    "vectorLoadCallTargets");
  const hotVectorLoopStoreCallTargets = aggregateCallTargets(hotVectorLoops,
    "vectorStoreCallTargets");
  const hotVectorLoopLoadCallDetails = hotVectorLoops.flatMap((loop) =>
    loop.vectorLoadCallTargets.map((target) => `${loop.function}:$${target}`))
    .join(",") || "none";
  const outerLoops = loopStats.filter((loop) => loop.childCount > 0);
  const outerReductionLoops = outerLoops.filter((loop) =>
    (loop.extractLane > 0 || loop.replaceLane > 0) &&
    loopStats.some((candidate) => candidate.function === loop.function &&
      candidate.childCount === 0 && candidate.isHotVectorLoop &&
      candidate.start > loop.start && candidate.end < loop.end));
  const innermostLoopExtractLane = innermostLoops.reduce((total, loop) =>
    total + loop.extractLane, 0);
  const innermostLoopReplaceLane = innermostLoops.reduce((total, loop) =>
    total + loop.replaceLane, 0);
  const hotVectorLoopExtractLane = hotVectorLoops.reduce((total, loop) =>
    total + loop.extractLane, 0);
  const hotVectorLoopReplaceLane = hotVectorLoops.reduce((total, loop) =>
    total + loop.replaceLane, 0);
  const row = {
    export: name,
    implementation: `$${implementation}`,
    reachable_functions: reachable.map((fn) => `$${fn.name}`),
    lane_sources: laneSources,
    v128_loads: count(/\bv128\.load[a-z0-9_.]*/g),
    v128_stores: count(/\bv128\.store[a-z0-9_.]*/g),
    i8x16_ops: count(/\bi8x16\.[a-z0-9_.]+/g),
    i16x8_ops: count(/\bi16x8\.[a-z0-9_.]+/g),
    i32x4_ops: count(/\bi32x4\.[a-z0-9_.]+/g),
    f32x4_ops: count(/\bf32x4\.[a-z0-9_.]+/g),
    f64x2_ops: count(/\bf64x2\.[a-z0-9_.]+/g),
    simd_ops: count(/\b(?:v128|i8x16|i16x8|i32x4|i64x2|f32x4|f64x2)\.[a-z0-9_.]+/g),
    extract_lane: count(/\b[a-z0-9]+\.extract_lane(?:_[su])?\b/g),
    replace_lane: count(/\b[a-z0-9]+\.replace_lane\b/g),
    loop_extract_lane: loopExtractLane,
    loop_replace_lane: loopReplaceLane,
    innermost_loop_count: innermostLoops.length,
    innermost_loop_extract_lane: innermostLoopExtractLane,
    innermost_loop_replace_lane: innermostLoopReplaceLane,
    hot_vector_loop_extract_lane: hotVectorLoopExtractLane,
    hot_vector_loop_replace_lane: hotVectorLoopReplaceLane,
    hot_vector_loop_count: hotVectorLoops.length,
    hot_vector_loop_load_sites: hotVectorLoopLoadSites,
    hot_vector_loop_store_sites: hotVectorLoopStoreSites,
    hot_vector_loop_load_helper_calls: hotVectorLoops.reduce((total, loop) =>
      total + loop.vectorLoadCallTargets.length, 0),
    hot_vector_loop_store_helper_calls: hotVectorLoops.reduce((total, loop) =>
      total + loop.vectorStoreCallTargets.length, 0),
    hot_vector_loop_load_call_targets: hotVectorLoopLoadCallTargets,
    hot_vector_loop_load_call_details: hotVectorLoopLoadCallDetails,
    hot_vector_loop_store_call_targets: hotVectorLoopStoreCallTargets,
    outer_reduction_loop_count: outerReductionLoops.length,
    outer_reduction_loop_extract_lane: outerReductionLoops.reduce((total, loop) =>
      total + loop.extractLane, 0),
    outer_reduction_loop_replace_lane: outerReductionLoops.reduce((total, loop) =>
      total + loop.replaceLane, 0),
    row_reset_wat: {
      nested_outer_loop_count: outerLoops.length,
      outer_local_updates: outerLoops.reduce((total, loop) =>
        total + loop.directLocalUpdates, 0),
      outer_loops_with_local_updates: outerLoops.filter((loop) =>
        loop.directLocalUpdates > 0).length,
      candidates: outerLoops.slice(0, 8).map((loop) => ({
        local_updates: loop.directLocalUpdates,
        direct_tail: loop.directTail,
      })),
    },
    loop_count: loopStats.length,
    memory_copies: count(/\bmemory\.copy\b/g),
    memory_fills: count(/\bmemory\.fill\b/g),
  };
  const marker = isWineAudit ? "WINE_AUTO_E_SIMD_FUNCTION_WAT" : "GUESTVA_SIMD_FUNCTION_WAT";
  const laneSourceText = laneSources.length
    ? laneSources.map((entry) => `${entry.function}:${entry.extract_lane}/${entry.replace_lane}`).join(",")
    : "none";
  console.log(`${marker} fn=${name} impl=$${implementation} reachable=${reachable.length} v128_loads=${row.v128_loads} v128_stores=${row.v128_stores} i8x16_ops=${row.i8x16_ops} i16x8_ops=${row.i16x8_ops} i32x4_ops=${row.i32x4_ops} f32x4_ops=${row.f32x4_ops} f64x2_ops=${row.f64x2_ops} simd_ops=${row.simd_ops} memory_copies=${row.memory_copies} memory_fills=${row.memory_fills} extract_lane=${row.extract_lane} replace_lane=${row.replace_lane} innermost_loop_extract_lane=${row.innermost_loop_extract_lane} innermost_loop_replace_lane=${row.innermost_loop_replace_lane} hot_vector_loop_count=${row.hot_vector_loop_count} hot_vector_loop_load_sites=${row.hot_vector_loop_load_sites} hot_vector_loop_store_sites=${row.hot_vector_loop_store_sites} hot_vector_loop_load_helper_calls=${row.hot_vector_loop_load_helper_calls} hot_vector_loop_store_helper_calls=${row.hot_vector_loop_store_helper_calls} hot_vector_loop_load_call_targets=${row.hot_vector_loop_load_call_targets} hot_vector_loop_load_call_details=${row.hot_vector_loop_load_call_details} hot_vector_loop_store_call_targets=${row.hot_vector_loop_store_call_targets} hot_vector_loop_extract_lane=${row.hot_vector_loop_extract_lane} hot_vector_loop_replace_lane=${row.hot_vector_loop_replace_lane} outer_reduction_loop_count=${row.outer_reduction_loop_count} outer_reduction_loop_extract_lane=${row.outer_reduction_loop_extract_lane} outer_reduction_loop_replace_lane=${row.outer_reduction_loop_replace_lane} lane_sources=${laneSourceText}`);
  if (isWineAudit && (name === "kwfex_wine_blend_8888" ||
                      name === "kwfex_wine_blend_8888_runtime_alpha" ||
                      name === "kwfex_wine_blend_32")) {
    console.log(`WINE_AUTO_E_OPERATOR_WIDTH_SHAPE fn=${name} i16x8_ops=${row.i16x8_ops} i32x4_ops=${row.i32x4_ops} v128_loads=${row.v128_loads} v128_stores=${row.v128_stores} extract_lane=${row.extract_lane} replace_lane=${row.replace_lane}`);
  }
  if (isWineAudit && (name === "kwfex_wine_blend_8888" ||
                      name === "kwfex_wine_blend_32")) {
    assert(row.row_reset_wat.nested_outer_loop_count > 0 &&
           row.row_reset_wat.outer_loops_with_local_updates > 0,
      `${name} WAT lost nested row-loop/update structure`);
    console.log(`WINE_ROW_RESET_WAT_INSPECTION fn=${name} nested_outer_loops=${row.row_reset_wat.nested_outer_loop_count} outer_loops_with_local_updates=${row.row_reset_wat.outer_loops_with_local_updates} outer_local_updates=${row.row_reset_wat.outer_local_updates} candidates=${JSON.stringify(row.row_reset_wat.candidates)}`);
  }
  const isReduction = name === "kwfex_mit_sum_u32" ||
    name === "kwfex_mit_dot_f32";
  if (isReduction) {
    // Group E's outer page-chunk loop may seed and collapse vector accumulators
    // between inner loops. Only innermost loop bodies are the SIMD hot loops.
    assert(row.innermost_loop_count > 0 && row.hot_vector_loop_count > 0 &&
           row.innermost_loop_extract_lane === 0 &&
           row.innermost_loop_replace_lane === 0 &&
           row.hot_vector_loop_extract_lane === 0 &&
           row.hot_vector_loop_replace_lane === 0 &&
           row.outer_reduction_loop_count > 0 &&
           row.outer_reduction_loop_extract_lane <= 4 &&
           row.outer_reduction_loop_replace_lane <= 4 &&
           row.outer_reduction_loop_extract_lane === row.extract_lane &&
           row.outer_reduction_loop_replace_lane === row.replace_lane &&
           row.extract_lane <= 4 && row.replace_lane <= 4,
      `${name} must keep lane operations out of hot vector loops and bound scalar reduction lanes`);
  } else {
    assert(row.extract_lane === 0 && row.replace_lane === 0,
      `${name} contains scalarized SIMD lane operations`);
    if (name === "kwfex_mit_axpy_f64") {
      assert(row.innermost_loop_count > 0 && row.hot_vector_loop_count > 0 &&
             row.innermost_loop_extract_lane === 0 &&
             row.innermost_loop_replace_lane === 0 &&
             row.hot_vector_loop_extract_lane === 0 &&
             row.hot_vector_loop_replace_lane === 0,
        `${name} must retain a lane-clean innermost f64x2 SIMD loop`);
    }
  }
  if (name === "kwfex_guestva_portable_copy_u32") {
    assert(row.memory_copies > 0,
      `${name} should lower its validated identity loop to memory.copy`);
  } else if (name === "kwfex_guestva_portable_over_u32") {
    assert(row.v128_loads >= 2 && row.v128_stores >= 1 && row.simd_ops >= 30,
      `${name} lacks the expected two-input vector loads, vector store, or SIMD body`);
  } else if (name === "kwfex_guestva_premul_alpha_u32") {
    // This in-place transform reads one source vector and writes one result
    // vector; requiring a second load would contradict the ordinary-C body.
    assert(row.v128_loads >= 1 && row.v128_stores >= 1 && row.simd_ops >= 30,
      `${name} lacks its vector load/store or SIMD body`);
  } else if (name === "kwfex_mit_png_up_u8") {
    assert(row.v128_loads > 0 && row.v128_stores > 0 && row.i8x16_ops > 0,
      `${name} did not retain i8x16 width-16 SIMD`);
  } else if (name === "kwfex_mit_dsp_mix_f32") {
    assert(row.v128_loads > 0 && row.v128_stores > 0 && row.f32x4_ops > 0,
      `${name} did not retain f32x4 width-4 SIMD`);
  } else if (name === "kwfex_mit_pcm_mix_u16") {
    assert(row.v128_loads > 0 && row.v128_stores > 0 && row.i16x8_ops > 0,
      `${name} did not retain i16x8 width-8 SIMD`);
  } else if (name === "kwfex_mit_sum_u32") {
    assert(row.v128_loads > 0 && row.hot_vector_loop_load_sites >= 1 &&
           row.i32x4_ops > 0,
      `${name} did not retain i32x4 reduction SIMD`);
  } else if (name === "kwfex_mit_dot_f32") {
    assert(row.v128_loads > 0 && row.hot_vector_loop_load_sites >= 2 &&
           row.f32x4_ops > 0,
      `${name} expected two hot-loop vector load sites; got sites=${row.hot_vector_loop_load_sites} helper_calls=${row.hot_vector_loop_load_helper_calls} targets=${row.hot_vector_loop_load_call_targets}`);
  } else if (name === "kwfex_mit_axpy_f64") {
    assert(row.v128_loads > 0 && row.v128_stores > 0 &&
           row.hot_vector_loop_load_sites >= 2 &&
           row.hot_vector_loop_store_sites >= 1 && row.f64x2_ops > 0,
      `${name} expected two vector load sites and one store site; got loads=${row.hot_vector_loop_load_sites} stores=${row.hot_vector_loop_store_sites}`);
  } else {
    assert(row.simd_ops > 0, `${name} implementation ${implementation} was not SIMD-vectorized`);
  }
  if (name.startsWith("kwfex_wine_blend_8888") ||
      name === "kwfex_wine_blend_8888_runtime_alpha" ||
      name.startsWith("kwfex_wine_blend_32") ||
      name.startsWith("kwfex_wine_blend_555") ||
      name.startsWith("kwfex_wine_blend_565")) {
    assert(row.v128_loads > 0 && row.v128_stores > 0,
      `${name} must contain vector backing loads and stores`);
  }
  rows.push(row);
}
if (exports.includes("kwfex_guestva_portable_over_u32") &&
    exports.includes("kwfex_guestva_premul_alpha_u32")) {
  const over = rows.find((row) => row.export === "kwfex_guestva_portable_over_u32");
  const premul = rows.find((row) => row.export === "kwfex_guestva_premul_alpha_u32");
  assert(over.v128_loads + premul.v128_loads >= 3 &&
         over.v128_stores + premul.v128_stores >= 2,
    "portable over plus premul must retain at least three vector loads and two stores");
}
writeFileSync(reportPath, `${JSON.stringify({ schema: "kwfex.c1-wine-function-simd.v1", rows }, null, 2)}\n`);
console.log(`${isWineAudit ? "WINE_AUTO_E_SIMD_FUNCTION_WAT_AUDIT" : "GUESTVA_SIMD_FUNCTION_WAT_AUDIT"}=PASS functions=${rows.length}`);
