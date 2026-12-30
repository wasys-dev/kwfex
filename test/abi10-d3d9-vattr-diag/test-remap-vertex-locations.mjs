// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import test from "node:test";
import {
  buildDenseLocationMap,
  extractVertexInputLocations,
  extractVertexOutputLocations,
  remapVertexInputWgsl,
} from "./remap-vertex-locations.mjs";

test("sparse location 16 with live count 2 remaps coherently to [0, 1] and preserves VS outputs", () => {
  const wgsl = `
struct VSIn {
  @location(0) pos: vec4<f32>,
  @location(16) @interpolate(flat) col: vec4<f32>,
}
struct VSOut {
  @builtin(position) pos: vec4<f32>,
  @location(0) v_uv: vec2<f32>,
  @location(16) v_keep: vec4<f32>,
}
@vertex
fn main(in: VSIn, @location(3) uv: vec2<f32>) -> VSOut {
  var o: VSOut;
  o.pos = in.pos;
  o.v_uv = uv;
  o.v_keep = in.col;
  return o;
}`;
  const inLocs = extractVertexInputLocations(wgsl);
  const outLocs = extractVertexOutputLocations(wgsl);
  assert.deepEqual(inLocs, [0, 3, 16]);
  assert.deepEqual(outLocs, [0, 16]);

  const res = buildDenseLocationMap([0, 3, 16], inLocs, 16);
  assert.equal(res.needed, true);
  assert.equal(res.abort, false);
  assert.deepEqual(res.map, { 0: 0, 3: 1, 16: 2 });

  const patched = remapVertexInputWgsl(wgsl, res.map);
  assert.deepEqual(extractVertexInputLocations(patched), [0, 1, 2]);
  // VS outputs MUST remain completely untouched!
  assert.deepEqual(extractVertexOutputLocations(patched), [0, 16]);
  assert.match(patched, /@location\(2\)\s*@interpolate\(flat\)\s*col:\s*vec4<f32>/);
  assert.match(patched, /@location\(16\)\s*v_keep:\s*vec4<f32>/);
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
  const res = buildDenseLocationMap([0, 16], extractVertexInputLocations(wgsl), 16);
  const patched = remapVertexInputWgsl(wgsl, res.map);
  assert.match(patched, /struct __kw_vin_IO/);
  assert.match(patched, /fn main\(x: __kw_vin_IO\) -> IO/);
  assert.deepEqual(extractVertexInputLocations(patched), [0, 1]);
  assert.deepEqual(extractVertexOutputLocations(patched), [0, 16]);
});

test("live attribute count > 16 triggers HARD ABORT without clamping or dropping", () => {
  const locs = Array.from({ length: 17 }, (_, i) => i);
  const res = buildDenseLocationMap(locs, locs, 16);
  assert.equal(res.needed, true);
  assert.equal(res.abort, true);
  assert.equal(res.map, null);
  assert.match(res.reason, /17>16/);
});

test("dense layout within maxVertexAttributes needs no remap", () => {
  const res = buildDenseLocationMap([0, 1, 2], [0, 1, 2], 16);
  assert.equal(res.needed, false);
  assert.equal(res.abort, false);
  assert.equal(res.map, null);
});
