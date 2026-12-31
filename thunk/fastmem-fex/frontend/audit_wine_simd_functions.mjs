// SPDX-License-Identifier: MIT
// Report SIMD lowering per exported Wine primitive from wasm2wat output.
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";

const [watPath, reportPath] = process.argv.slice(2);
assert(watPath && reportPath, "usage: audit_wine_simd_functions.mjs module.wat report.json");
const wat = readFileSync(watPath, "utf8");
const starts = [...wat.matchAll(/^  \(func \$([^\s()]+)/gm)];
const bodies = new Map();
for (let i = 0; i < starts.length; i++) {
  const start = starts[i].index;
  const end = i + 1 < starts.length ? starts[i + 1].index : wat.length;
  bodies.set(starts[i][1], wat.slice(start, end));
}

const exports = [
  "kwfex_wine_blend_8888",
  "kwfex_wine_blend_32",
  "kwfex_wine_solid_32",
  "kwfex_wine_copy_rect_32",
];
const rows = [];
for (const name of exports) {
  const wrapper = bodies.get(name);
  assert(wrapper, `WAT missing exported wrapper ${name}`);
  const calls = [...wrapper.matchAll(/\bcall \$([^\s()]+)/g)].map((m) => m[1]);
  const implementation = calls.find((callee) => /^f\d+$/.test(callee) && bodies.has(callee));
  assert(implementation, `WAT wrapper ${name} has no generated implementation call`);
  const body = bodies.get(implementation);
  const count = (pattern) => [...body.matchAll(pattern)].length;
  const row = {
    export: name,
    implementation: `$${implementation}`,
    v128_loads: count(/\bv128\.load[a-z0-9_.]*/g),
    v128_stores: count(/\bv128\.store[a-z0-9_.]*/g),
    simd_ops: count(/\b(?:v128|i8x16|i16x8|i32x4|i64x2|f32x4|f64x2)\.[a-z0-9_.]+/g),
    extract_lane: count(/\b[a-z0-9]+\.extract_lane(?:_[su])?\b/g),
    replace_lane: count(/\b[a-z0-9]+\.replace_lane\b/g),
  };
  assert(row.simd_ops > 0, `${name} implementation ${implementation} was not SIMD-vectorized`);
  assert(row.extract_lane === 0 && row.replace_lane === 0,
    `${name} contains scalarized SIMD lane operations`);
  if (name === "kwfex_wine_blend_8888" || name === "kwfex_wine_blend_32") {
    assert(row.v128_loads > 0 && row.v128_stores > 0,
      `${name} must contain vector backing loads and stores`);
  }
  rows.push(row);
  console.log(`WINE_AUTO_E_SIMD_FUNCTION_WAT fn=${name} impl=$${implementation} v128_loads=${row.v128_loads} v128_stores=${row.v128_stores} simd_ops=${row.simd_ops} extract_lane=${row.extract_lane} replace_lane=${row.replace_lane}`);
}
writeFileSync(reportPath, `${JSON.stringify({ schema: "kwfex.c1-wine-function-simd.v1", rows }, null, 2)}\n`);
console.log("WINE_AUTO_E_SIMD_FUNCTION_WAT_AUDIT=PASS functions=4");
