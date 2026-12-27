#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Z1 W295 — 100,000-op O(1) free-list + table32/table64 bounds/double-free stress test.
import assert from 'node:assert/strict';
import { createSlotHost } from '../../backends/wafex/wasm/slot_host.mjs';

// Minimal valid Wasm module exporting () -> i32 run() { return 42; }
const MIN_BLOCK = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00,
  0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b,
]);

function makeTable(is64, size) {
  const arr = new Array(size).fill(() => -1);
  return {
    get length() { return is64 ? BigInt(arr.length) : arr.length; },
    get(k) {
      if (is64 && typeof k !== 'bigint') throw new TypeError('expected bigint');
      if (!is64 && typeof k !== 'number') throw new TypeError('expected number');
      const idx = Number(k);
      if (idx < 0 || idx >= arr.length) throw new RangeError('oob');
      return arr[idx];
    },
    set(k, v) {
      if (is64 && typeof k !== 'bigint') throw new TypeError('expected bigint');
      if (!is64 && typeof k !== 'number') throw new TypeError('expected number');
      const idx = Number(k);
      if (idx < 0 || idx >= arr.length) throw new RangeError('oob');
      arr[idx] = v;
    },
    _raw: arr,
  };
}

function runStress(is64, ops = 100000, poolCount = 256) {
  const mem = new WebAssembly.Memory({ initial: 1 });
  new Uint8Array(mem.buffer).set(MIN_BLOCK, 0);
  const tbl = makeTable(is64, poolCount + 4);
  const slotFns = Array.from({ length: poolCount }, (_, i) => (is64 ? BigInt(i + 2) : i + 2));
  const instMod = (compiled) => new WebAssembly.Instance(compiled);
  const host = createSlotHost({
    table: tbl,
    memory: mem,
    slotFns,
    instantiateMemoryBlock: instMod,
    moduleCache: true,
    moduleCacheMax: 4,
  });

  // 1. Out-of-pool & out-of-bounds negative tests
  assert.equal(host.imports.kw_host_jit_compile(0, MIN_BLOCK.length, is64 ? 0n : 0, 0), -1);
  assert.throws(() => host.imports.kw_host_jit_free(is64 ? 9999n : 9999));

  // 2. 100,000-op deterministic install/free/double-free/re-acquire stress
  const occupied = [];
  let seed = 0x12345678;
  const nextRand = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };
  let doubleFrees = 0, releaseOps = 0;
  const t0 = performance.now();
  for (let i = 0; i < ops; i++) {
    const wantAlloc = occupied.length === 0 || (occupied.length < poolCount && (nextRand() & 1) === 0);
    if (wantAlloc) {
      const slot = host.acquireFreeSlot();
      assert.ok(slot >= 2 && slot < poolCount + 2, `bad free slot ${slot}`);
      const k = is64 ? BigInt(slot) : slot;
      const rc = host.imports.kw_host_jit_compile(0, MIN_BLOCK.length, k, 0);
      assert.equal(rc, 0);
      occupied.push(slot);
    } else {
      const idx = nextRand() % occupied.length;
      const slot = occupied.splice(idx, 1)[0];
      const k = is64 ? BigInt(slot) : slot;
      host.imports.kw_host_jit_free(k);
      releaseOps++;
      // Periodic double-free idempotence check
      if ((releaseOps & 63) === 0) {
        host.imports.kw_host_jit_free(k);
        doubleFrees++;
      }
    }
    if ((i & 4095) === 0) {
      assert.equal(host.live.size + host.freeListDepth(), poolCount, 'freeList invariant');
    }
  }
  while (occupied.length > 0) {
    const slot = occupied.pop();
    host.imports.kw_host_jit_free(is64 ? BigInt(slot) : slot);
  }
  const elapsedMs = Math.round(performance.now() - t0);
  host.assertShutdown();
  const st = host.stats();
  assert.equal(host.live.size, 0, 'slotActiveEnd must be 0');
  assert.equal(host.freeListDepth(), poolCount, 'all slots returned to free list');
  assert.equal(st.doubleFreeCount, doubleFrees, 'doubleFreeCount exact');
  assert.equal(st.freeRejects, 1, 'out-of-pool free reject exact');
  const disp = host.dispose();
  assert.equal(disp.releasedAtDispose, 0);
  assert.equal(host.freeListDepth(), 0);
  assert.equal(host.acquireFreeSlot(), -1);
  return { mode: is64 ? 'table64' : 'table32', ops, elapsedMs, installs: st.installs, releases: st.releases, doubleFrees, slotActiveEnd: host.live.size };
}

function checkModuleCacheCapEdges(is64) {
  for (const cap of [0.5, 0.99, 0, -1, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 2.7]) {
    const mem = new WebAssembly.Memory({ initial: 1 });
    new Uint8Array(mem.buffer).set(MIN_BLOCK, 0);
    const tbl = makeTable(is64, 8);
    const slotFns = [2, 3, 4].map((v) => (is64 ? BigInt(v) : v));
    const host = createSlotHost({
      table: tbl,
      memory: mem,
      slotFns,
      instantiateMemoryBlock: (compiled) => new WebAssembly.Instance(compiled),
      moduleCache: true,
      moduleCacheMax: cap,
    });
    const k = is64 ? 2n : 2;
    assert.equal(host.imports.kw_host_jit_compile(0, MIN_BLOCK.length, k, 0), 0, `compile failed for cap=${cap}`);
    host.imports.kw_host_jit_free(k);
    host.assertShutdown();
    host.dispose();
  }
}

checkModuleCacheCapEdges(false);
checkModuleCacheCapEdges(true);

const r32 = runStress(false, 100000, 256);
const r64 = runStress(true, 100000, 256);
console.log('SLOT_HOST_FREELIST_100K_PASS', JSON.stringify({ table32: r32, table64: r64 }));
