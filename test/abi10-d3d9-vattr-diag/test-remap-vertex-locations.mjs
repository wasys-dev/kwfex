// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import test from "node:test";
import {
  buildDenseLocationMap,
  extractUsedVertexInputLocations,
  extractVertexInputLocations,
  extractVertexOutputLocations,
  remapVertexInputWgsl,
} from "./remap-vertex-locations.mjs";

test("DXVK D3D9 pipeline 94 shape (18 declared attrs, only loc 0 & 12 used) remaps coherently to [0, 1]", () => {
  const wgsl = `
struct VSIn {
  @location(0) pos: vec4<f32>,
  @location(1) a1: vec4<f32>,
  @location(2) a2: vec4<f32>,
  @location(12) @interpolate(flat) col: vec4<f32>,
  @location(16) a16: vec4<f32>,
  @location(17) a17: vec4<f32>,
}
struct VSOut {
  @builtin(position) pos: vec4<f32>,
  @location(12) v_col: vec4<f32>,
  @location(16) v_keep: vec4<f32>,
}
@vertex
fn main(in: VSIn) -> VSOut {
  var o: VSOut;
  o.pos = in.pos;
  o.v_col = in.col;
  o.v_keep = vec4<f32>(1.0);
  return o;
}`;
  const pipeLocs = Array.from({ length: 18 }, (_, i) => i);
  const decl = extractVertexInputLocations(wgsl);
  const used = extractUsedVertexInputLocations(wgsl);
  assert.deepEqual(decl, [0, 1, 2, 12, 16, 17]);
  assert.deepEqual(used, [0, 12]);

  const res = buildDenseLocationMap(pipeLocs, decl, 16, used);
  assert.equal(res.needed, true);
  assert.equal(res.abort, false);
  assert.equal(res.liveCount, 2);
  assert.deepEqual(res.map, { 0: 0, 12: 1 });
  assert.equal(res.deadPipeLocs.length, 16);

  const patched = remapVertexInputWgsl(wgsl, res.map, res.deadWgslLocs);
  assert.deepEqual(extractVertexInputLocations(patched), [0, 1]);
  // VS outputs stay 100% untouched!
  assert.deepEqual(extractVertexOutputLocations(patched), [12, 16]);
  assert.match(patched, /@location\(1\)\s*@interpolate\(flat\)\s*col:\s*vec4<f32>/);
  assert.match(patched, /@location\(16\)\s*v_keep:\s*vec4<f32>/);
});

test("whole-struct use conservatively keeps every member live (and aborts if > 16)", () => {
  const members = Array.from({ length: 17 }, (_, i) => `  @location(${i}) a${i}: vec4<f32>,`).join("\n");
  const wgsl = `
struct VSIn {\n${members}\n}
@vertex fn main(in: VSIn) -> @builtin(position) vec4<f32> {
  return helper(in);
}`;
  const decl = extractVertexInputLocations(wgsl);
  const used = extractUsedVertexInputLocations(wgsl);
  assert.equal(used.length, 17);
  const res = buildDenseLocationMap(decl, decl, 16, used);
  assert.equal(res.abort, true);
  assert.equal(res.map, null);
  assert.match(res.reason, /17>16/);
});

test("shared struct used for both VS input and return type is cloned so outputs stay exact", () => {
  const wgsl = `
struct IO {
  @location(0) a: vec4<f32>,
  @location(16) b: vec4<f32>,
}
@vertex fn main(x: IO) -> IO {
  return x;
}`;
  const decl = extractVertexInputLocations(wgsl);
  const used = extractUsedVertexInputLocations(wgsl);
  const res = buildDenseLocationMap([0, 16], decl, 16, used);
  const patched = remapVertexInputWgsl(wgsl, res.map, res.deadWgslLocs);
  assert.match(patched, /struct __kw_vin_IO/);
  assert.match(patched, /fn main\(x: __kw_vin_IO\) -> IO/);
  assert.deepEqual(extractVertexInputLocations(patched), [0, 1]);
  assert.deepEqual(extractVertexOutputLocations(patched), [0, 16]);
});

test("dense layout within maxVertexAttributes needs no remap", () => {
  const res = buildDenseLocationMap([0, 1, 2], [0, 1, 2], 16, [0, 1, 2]);
  assert.equal(res.needed, false);
  assert.equal(res.abort, false);
  assert.equal(res.map, null);
});
