// SPDX-License-Identifier: MIT
// CI contract check for the UP copy-run helper. Guest pages and backing
// storage are deliberately separate; adjacent guest pages need not be adjacent
// in backing storage. No guest writes occur until copy_b2b is called.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const [wasmPath] = process.argv.slice(2);
if (!wasmPath || process.argv.length !== 3) {
  throw new Error("usage: node check_up_copy_runs.mjs <wasm64 module>");
}

const PAGE = 4096;
const PAGE64 = BigInt(PAGE);
const SURFACE = 0x100000n;
const SRC = 0x200000n;
const DST = 0x300000n;
const LONG_SRC = 0x400000n;
const LONG_DST = 0x500000n;
const BIG_SURFACE = 0x600000n;
const backing = new Uint8Array(144 * PAGE);
const initial = Uint8Array.from(backing, (_, i) =>
  ((i * 73) ^ (i >>> 8) ^ ((i >>> 12) * 37) ^ (i >>> 15)) & 255);
let pages = new Map();
let calls = [];
let instance;

function mapPages(guest, physicalPages) {
  physicalPages.forEach((physical, i) => {
    pages.set(guest + BigInt(i) * PAGE64, { physical: physical * PAGE });
  });
}

function reset() {
  backing.set(initial);
  pages = new Map();
  calls = [];
  mapPages(SURFACE, [9, 3, 13, 6]);
  mapPages(SRC, [18, 20, 17, 22]);
  mapPages(DST, [25, 27, 24, 29]);
  mapPages(LONG_SRC, Array.from({ length: 16 }, (_, i) => 32 + i));
  mapPages(LONG_DST, Array.from({ length: 16 }, (_, i) => 48 + i));
  mapPages(BIG_SURFACE, Array.from({ length: 64 }, (_, i) => 72 + i));
}

function pageAt(va) {
  const page = va - va % PAGE64;
  return [page, pages.get(page), Number(va % PAGE64)];
}

function backingIndex(va) {
  const [, page, offset] = pageAt(va);
  assert.ok(page, `unmapped fixture address ${va.toString(16)}`);
  return page.physical + offset;
}

function slice(access, va, maxBytes, outPointer) {
  assert.equal(typeof va, "bigint");
  assert.ok(va >= 0n && Number.isInteger(maxBytes) && maxBytes > 0 && maxBytes <= 65536,
    "each slice request must be at most 64 KiB");
  calls.push({ kind: access, va, maxBytes });
  const [pageVa, page, offset] = pageAt(va);
  if (!page) return 0;
  if (page[access] !== undefined) return page[access];
  const start = page.physical + offset;
  let length = Math.min(maxBytes, PAGE - offset);
  let pageCount = 1;
  // A span may include following pages only when their backing is contiguous
  // and the same access is authorized, up to the 16-page emitter limit.
  while (length < maxBytes && pageCount < 16 && (offset + length) % PAGE === 0) {
    const next = pages.get(pageVa + BigInt(offset + length) / PAGE64 * PAGE64);
    if (!next || next[access] !== undefined ||
        next.physical !== start + length) break;
    length += Math.min(maxBytes - length, PAGE);
    ++pageCount;
  }
  const out = outPointer >>> 0;
  const memory = instance.exports.memory;
  assert.ok(memory instanceof WebAssembly.Memory && out + 8 <= memory.buffer.byteLength,
    "slice output must point into private memory");
  new DataView(memory.buffer).setBigUint64(out, BigInt(start), true);
  return length;
}

function copy(dst, src, length) {
  assert.equal(typeof dst, "bigint");
  assert.equal(typeof src, "bigint");
  const d = Number(dst), s = Number(src);
  assert.ok(Number.isSafeInteger(d) && Number.isSafeInteger(s) &&
    Number.isInteger(length) && length > 0 && d >= 0 && s >= 0 &&
    d + length <= backing.length && s + length <= backing.length,
    "copy_b2b exceeds backing");
  calls.push({ kind: "copy", dst: d, src: s, length });
  backing.copyWithin(d, s, s + length); // Wasm memory.copy has memmove semantics.
}

const module = await WebAssembly.compile(readFileSync(wasmPath));
const expectedImports = new Set([
  "kwfex_guestva_raw.page_slice_read_span",
  "kwfex_guestva_raw.page_slice_write_span",
  "kwfex_backing_raw.copy_b2b",
]);
const imports = {
  kwfex_guestva_raw: {
    page_slice_read_span: (...args) => slice("read", ...args),
    page_slice_write_span: (...args) => slice("write", ...args),
  },
  kwfex_backing_raw: { copy_b2b: copy },
};
for (const item of WebAssembly.Module.imports(module)) {
  assert.equal(item.kind, "function", `unexpected import ${item.module}.${item.name}`);
  assert.ok(expectedImports.delete(`${item.module}.${item.name}`),
    `unexpected or duplicate import ${item.module}.${item.name}`);
}
assert.equal(expectedImports.size, 0, "missing copy-run imports");
instance = await WebAssembly.instantiate(module, imports);
const run = instance.exports.kwfex_up_try_copy_runs;
assert.equal(typeof run, "function");
assert.ok(instance.exports.memory instanceof WebAssembly.Memory);

function checkBytes(expected, label) {
  for (let i = 0; i < backing.length; ++i) {
    if (backing[i] !== expected[i]) {
      throw new Error(`${label}: backing byte ${i}: got ${backing[i]}, expected ${expected[i]}`);
    }
  }
}

function expectedCopy(dst, src, stride, rowBytes, height) {
  const expected = backing.slice();
  // Always read from the original snapshot, even for overlapping rectangles.
  for (let y = 0; y < height; ++y) {
    for (let x = 0; x < rowBytes; ++x) {
      const off = BigInt(y * stride + x);
      expected[backingIndex(dst + off)] = backing[backingIndex(src + off)];
    }
  }
  return expected;
}

function success(label, dst, src, stride, rowBytes, height, reverse, onePair = false) {
  reset();
  const expected = expectedCopy(dst, src, stride, rowBytes, height);
  assert.equal(run(dst, src, stride, rowBytes, height, reverse), 1, label);
  checkBytes(expected, label); // Includes all untouched edges and unmapped backing.
  const reads = calls.filter(c => c.kind === "read").length;
  const writes = calls.filter(c => c.kind === "write").length;
  const copies = calls.filter(c => c.kind === "copy").length;
  assert.ok(reads && writes && copies, `${label}: missing probes or copies`);
  if (onePair) {
    assert.equal(reads, 1, `${label}: read probes`);
    assert.equal(writes, 1, `${label}: write probes`);
  }
}

// A 64x64 32-bpp surface with noncontiguous backing pages. Horizontal
// overlap is handled by memory.copy; bottom overlap must traverse backwards.
success("down", SURFACE + 256n, SURFACE, 256, 256, 63, 1);
success("up", SURFACE, SURFACE + 256n, 256, 256, 63, 0);
success("right", SURFACE + 4n, SURFACE, 256, 252, 64, 0);
success("left", SURFACE, SURFACE + 4n, 256, 252, 64, 0);
success("down-right", SURFACE + 260n, SURFACE, 256, 252, 63, 1);
success("up-left", SURFACE, SURFACE + 260n, 256, 252, 63, 0);
success("contiguous", LONG_DST, LONG_SRC, 1024, 1024, 64, 0, true);

// Scroll a 256x256 DIB by four pixels in both axes. The 252x252
// rectangle needs more than one 64 KiB slice, while its extent remains
// within the 256 KiB plan limit. All grants precede the first store.
const bigOffset = 4n * 1024n + 16n;
for (const reverse of [0, 1]) {
  reset();
  const dst = BIG_SURFACE + (reverse ? bigOffset : 0n);
  const src = BIG_SURFACE + (reverse ? 0n : bigOffset);
  const expected = expectedCopy(dst, src, 1024, 252 * 4, 252);
  assert.equal(run(dst, src, 1024, 252 * 4, 252, reverse), 1, `large scroll reverse=${reverse}`);
  checkBytes(expected, `large scroll reverse=${reverse}`);
  for (const kind of ["read", "write"]) {
    const probes = calls.filter(c => c.kind === kind);
    assert.ok(probes.length >= 4 && probes.every(c => c.maxBytes <= 65536),
      `large scroll reverse=${reverse}: ${kind} must use bounded slices`);
  }
  const firstCopy = calls.findIndex(c => c.kind === "copy");
  assert.ok(firstCopy >= 0 && calls.slice(firstCopy).every(c => c.kind === "copy"),
    `large scroll reverse=${reverse}: all probes must precede stores`);
  assert.ok(calls.filter(c => c.kind === "copy").every(c => c.length <= 65536),
    `large scroll reverse=${reverse}: bounded copies`);
}

// A guest-contiguous DIB can have no adjacent backing pages at all. Use a
// permutation of all 64 pages, so a 252x252 scroll needs more than 32 slice
// pairs even though its guest extent is within the 256 KiB limit.
const scatteredPages = Array.from({ length: 64 }, (_, i) => 72 + (i * 17) % 64);
assert.equal(new Set(scatteredPages).size, 64);
assert.ok(scatteredPages.every((p, i) => !i || Math.abs(p - scatteredPages[i - 1]) !== 1));
function scatterBigSurface() { mapPages(BIG_SURFACE, scatteredPages); }

function checkPreflightPages(kind, first, stride, rowBytes, height, label) {
  // No returned slice can cross a guest page in this fixture. Require a
  // permission probe for every page containing any part of a logical row.
  const probed = new Set(calls.filter(c => c.kind === kind).map(c => c.va / PAGE64));
  for (let y = 0; y < height; ++y) {
    const start = first + BigInt(y * stride), end = start + BigInt(rowBytes - 1);
    for (let page = start / PAGE64; page <= end / PAGE64; ++page)
      assert.ok(probed.has(page), `${label}: ${kind} page ${page.toString(16)} not probed`);
  }
}

for (const reverse of [0, 1]) {
  const dst = BIG_SURFACE + (reverse ? bigOffset : 0n);
  const src = BIG_SURFACE + (reverse ? 0n : bigOffset);
  const label = `scattered scroll reverse=${reverse}`;
  reset();
  scatterBigSurface();
  const expected = expectedCopy(dst, src, 1024, 1008, 252);
  assert.equal(run(dst, src, 1024, 1008, 252, reverse), 1, label);
  checkBytes(expected, label); // Includes row padding, edges and unrelated backing.
  const firstCopy = calls.findIndex(c => c.kind === "copy");
  assert.ok(firstCopy > 0 && calls.slice(firstCopy).every(c => c.kind === "copy"),
    `${label}: all permission probes must precede stores`);
  for (const kind of ["read", "write"]) {
    const probes = calls.filter(c => c.kind === kind);
    assert.ok(probes.length > 32 && probes.every(c => c.maxBytes <= 65536),
      `${label}: expected more than 32 bounded ${kind} slices`);
  }
  checkPreflightPages("read", src, 1024, 1008, 252, label);
  checkPreflightPages("write", dst, 1024, 1008, 252, label);
  assert.ok(calls.filter(c => c.kind === "copy").every(c => c.length <= 65536),
    `${label}: bounded copies`);

  // The planner probes in ascending guest address order in both copy
  // directions. A fault on the final destination page must leave every byte
  // untouched, including rows covered by earlier successful grants.
  const lastDstPage = (dst + 251n * 1024n + 1007n) & ~(PAGE64 - 1n);
  noWrite(`${label} final protected page`, () => {
    scatterBigSurface();
    pages.get(lastDstPage).write = -6;
  }, [dst, src, 1024, 1008, 252, reverse], -6);
  assert.ok(calls.some(c => c.kind === "write" && (c.va & ~(PAGE64 - 1n)) === lastDstPage) &&
    calls.some(c => c.kind === "write" && c.va < lastDstPage),
  `${label}: fault must follow earlier destination probes`);
}

function noWrite(label, setup, args, expectedStatus) {
  reset();
  setup();
  const status = run(...args);
  assert.equal(status, expectedStatus, label);
  assert.equal(calls.filter(c => c.kind === "copy").length, 0, `${label}: partial copy`);
  checkBytes(initial, label);
}

const full = [DST, SRC, 256, 256, 64, 0];
noWrite("late missing source", () => pages.delete(SRC + 3n * PAGE64), full, 0);
noWrite("late missing destination", () => pages.delete(DST + 3n * PAGE64), full, 0);
noWrite("late read fault", () => { pages.get(SRC + 3n * PAGE64).read = -5; }, full, -5);
noWrite("late write fault", () => { pages.get(DST + 3n * PAGE64).write = -6; }, full, -6);
// The first row fits; the second straddles a noncontiguous slice. A declined
// request must leave even the first row untouched for the caller's fallback.
noWrite("row crosses slice", () => {}, [DST + 128n, SRC + 4056n, 32, 16, 2, 0], 0);

for (const reverse of [0, 1]) for (const fault of [-5, -6]) {
  const dst = BIG_SURFACE + (reverse ? bigOffset : 0n);
  const src = BIG_SURFACE + (reverse ? 0n : bigOffset);
  const extent = 251n * 1024n + 1008n;
  const lastPage = (dst + extent - 1n) & ~(PAGE64 - 1n);
  noWrite(`large late fault reverse=${reverse} status=${fault}`, () => {
    pages.get(lastPage).write = fault;
  }, [dst, src, 1024, 1008, 252, reverse], fault);
  assert.ok(calls.some(c => c.kind === "write" && (c.va & ~(PAGE64 - 1n)) === lastPage),
    "the last destination page must be probed");
  assert.ok(calls.some(c => c.kind === "write" && c.va < lastPage),
    "the fault must follow successful earlier slices");
}
noWrite("extent exceeds 256 KiB", () => {}, [BIG_SURFACE + 1024n, BIG_SURFACE, 1024, 1024, 257, 1], 0);
assert.equal(calls.length, 0, "oversized requests must be declined before probing");

console.log("UP_COPY_RUNS=PASS overlap=6 large_scroll=2 scattered_scroll=2 scattered_late_faults=2 contiguous_probe_pairs=1 late_faults=8 crossing_row=declined oversized=declined");
