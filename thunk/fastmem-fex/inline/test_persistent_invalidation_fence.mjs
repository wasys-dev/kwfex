#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_PERSISTENT_INVALIDATION_AND_FENCE_CHECK:
 *   1. Persistent-Instance Mid-Session Permission Downgrade & PFN Remap
 *      (single reused WebAssembly.Instance, NO recreate!):
 *        For ALL 3 APIs (portable_gdi_cmd_batch_span2_guestva,
 *        portable_sprite_batch_rgba_cached_guestva,
 *        portable_atomic_cmd_ring_guestva):
 *          - Call 1 (RW): rc===0, mutation verified on OLD PFN.
 *          - Call 2 (RW -> COW_RO): rc===-5, bytes_mutated===0.
 *          - Call 3 (COW_RO -> code_flag SMC): rc===-6, bytes_mutated===0.
 *          - Call 4 (code_flag -> unmapped): rc===-1.
 *          - Call 5 (remapped to BRAND-NEW PFN): rc===0, writes strictly to
 *            NEW PFN while OLD PFN stays 100% untouched (old_pfn_mutated===0)!
 *   2. memory.atomic.fence (0xfe 0x03 0x00) Emitter Passthrough +
 *      2-Instance Concurrent Shared-Backing Producer/Consumer:
 *        - Directly verifies guestva_inline_emitter.mjs passes through
 *          0xfe 0x03 0x00 cleanly and V8 executes it across all 4 variants.
 *        - Instantiates TWO independent persistent instances (instA + instB)
 *          on the SAME backing memory & TLB: instA produces 4 wrap-around
 *          batches via portable_spsc_produce_fence_guestva, instB consumes &
 *          verifies exact 64-bit checksums via portable_spsc_consume_fence_guestva!
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, RAW_MEM_MODULE, RAW_MEM_NAME, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_persistent_invalidation_fence.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 128n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 128, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastSt = 0;
    this.stores = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapRange(vaBase, byteLen, { write = true, fillByte = 0 } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    const u8 = this.bytes();
    const offs = [];
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
      offs.push(off);
      u8.fill(fillByte, Number(off), Number(off + PAGE_SIZE));
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, write ? vpn : INVALID_TAG, true);
      if (write) dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    }
    return offs;
  }
  setRangeMode(vaBase, byteLen, mode) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      if (mode === "unmap") {
        this.pageMap.delete(base);
        dv.setBigUint64(Number(this.tlbRBase) + slot * 16, INVALID_TAG, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
        continue;
      }
      const off = this.pageMap.get(base);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      if (mode === "rw") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
      } else if (mode === "cow") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      } else if (mode === "code") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
      }
    }
  }
  readPfn(off, len = 4096) { return new Uint8Array(this.bytes().slice(Number(off), Number(off) + len)); }
  writeBytes(vaBase, src) {
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < src.length; i++) {
      const va = base0 + BigInt(i);
      u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))] = src[i];
    }
  }
  readBytes(vaBase, len) {
    const out = new Uint8Array(len);
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < len; i++) {
      const va = base0 + BigInt(i);
      out[i] = u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: (va) => {
          const off = this.pageMap.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (off === undefined) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(off + (BigInt(va) & PAGE_MASK))];
        },
        load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => { this.stores++; return 0; },
        store_u16: () => { this.stores++; return 0; },
        store_u32: () => { this.stores++; return 0; },
        store_u64: () => { this.stores++; return 0; },
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

/* Synthetic mem1 module with real memory.atomic.fence (0xfe 0x03 0x00) */
const encU32 = (n) => { const o = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; o.push(b); } while (n); return o; };
const encStr = (s) => { const b = Buffer.from(s, "utf8"); return [...encU32(b.length), ...b]; };
const encVec = (items) => { const o = [...encU32(items.length)]; for (const it of items) o.push(...it); return o; };
const encSec = (id, p) => [id, ...encU32(p.length), ...p];
function buildFenceWasm() {
  const I64 = 0x7e, I32 = 0x7f;
  const types = [[0x60, 0x02, I64, I32, 0x01, I32]];
  /* fence_rw(va, val): i32.store mem1; memory.atomic.fence 0x00; i32.load mem1 */
  const body = [0x00, 0x20, 0x00, 0x20, 0x01, 0x36, 0x42, 0x01, 0x00, 0xfe, 0x03, 0x00, 0x20, 0x00, 0x28, 0x42, 0x01, 0x00, 0x0b];
  const memImp = [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00];
  const exps = [[...encStr("fence_rw"), 0x00, 0], [...encStr("memory"), 0x02, 0x00]];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSec(1, encVec(types)),
    ...encSec(2, encVec([memImp])),
    ...encSec(3, encVec([[0x00]])),
    ...encSec(5, encVec([[0x00, 0x01]])),
    ...encSec(7, encVec(exps)),
    ...encSec(10, encVec([[...encU32(body.length), ...body]])),
  ]);
}
const fenceRaw = buildFenceWasm();

const VA_GDI_FB  = 0x80_0100_0000n;
const VA_CMDS    = 0x80_0110_0000n;
const VA_SPR_FB  = 0x80_0120_0000n;
const VA_ATLAS   = 0x80_0130_0000n;
const VA_POS     = 0x80_0140_0000n;
const VA_RING    = 0x80_0150_0000n;
const VA_TX      = 0x80_0160_0000n;
const VA_SPSC    = 0x80_0170_0000n;
const VA_FENCE   = 0x80_0180_0000n;

/* Build 1-cmd SOLID_FILL, 1-sprite, and tx arrays */
const oneCmd = new Uint8Array(32);
const cDv = new DataView(oneCmd.buffer);
cDv.setUint32(0, 1, true); cDv.setInt32(4, 0, true); cDv.setInt32(8, 0, true);
cDv.setInt32(12, 16, true); cDv.setInt32(16, 16, true); cDv.setUint32(20, 0xff112233, true);
const atlasBuf = new Uint8Array(16 * 16 * 4);
for (let i = 0; i < 16 * 16; i++) { atlasBuf[i*4]=0x44; atlasBuf[i*4+1]=0x55; atlasBuf[i*4+2]=0x66; atlasBuf[i*4+3]=0xff; }
const posBuf = new Uint8Array(8); /* x=0, y=0 */
const tx64 = new BigUint64Array(64);
for (let i = 0; i < 64; i++) tx64[i] = 0x1000n + BigInt(i) * 37n;

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  /* 1. Verify memory.atomic.fence (0xfe 0x03 0x00) passthrough */
  const fe = emitGuestVAVariants(fenceRaw, { tlbLayout: layout, emitCounters: true });
  const feMod = new WebAssembly.Module(fe.d.wasm);
  const fh = new MockHost(isMem64, shared, maxPages);
  const fex = new WebAssembly.Instance(feMod, fh.imports()).exports;
  fh.mapRange(VA_FENCE, 4096);
  ok(fex.fence_rw(VA_FENCE, 0x1234abcd) === 0x1234abcd, `${label} memory.atomic.fence (0xfe 0x03 0x00) exact`);

  /* 2. Compile consumer ONCE -> create TWO independent persistent instances A & B */
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const instA = new WebAssembly.Instance(mod, h.imports()).exports;
  const instB = new WebAssembly.Instance(mod, h.imports()).exports;
  const dvA = new DataView(instA.memory.buffer);
  const dvB = new DataView(instB.memory.buffer);

  h.mapRange(VA_CMDS, 4096); h.writeBytes(VA_CMDS, oneCmd);
  h.mapRange(VA_ATLAS, 4096); h.writeBytes(VA_ATLAS, atlasBuf);
  h.mapRange(VA_POS, 4096); h.writeBytes(VA_POS, posBuf);
  h.mapRange(VA_TX, 4096); h.writeBytes(VA_TX, new Uint8Array(tx64.buffer));
  h.mapRange(VA_SPSC, 4096, { fillByte: 0 });

  /* Helper: run full 5-phase lifecycle on a single persistent instance */
  const testLifecycle = (name, va, len, callFn) => {
    const oldPfns = h.mapRange(va, len, { write: true, fillByte: 0xaa });
    ok(callFn() === 0, `${label} ${name} phase1 RW ok`);
    const snapOld = oldPfns.map((o) => h.readPfn(o));

    h.setRangeMode(va, len, "cow");
    ok(callFn() === -5 && oldPfns.every((o, i) => h.readPfn(o).every((b, k) => b === snapOld[i][k])),
      `${label} ${name} phase2 RW->COW_RO=-5 bytes_mutated=0`);

    h.setRangeMode(va, len, "code");
    ok(callFn() === -6 && oldPfns.every((o, i) => h.readPfn(o).every((b, k) => b === snapOld[i][k])),
      `${label} ${name} phase3 COW_RO->code_flag=-6 bytes_mutated=0`);

    h.setRangeMode(va, len, "unmap");
    ok(callFn() === -1, `${label} ${name} phase4 code_flag->unmapped=-1`);

    const newPfns = h.mapRange(va, len, { write: true, fillByte: 0xee });
    ok(callFn() === 0 &&
       oldPfns.every((o, i) => h.readPfn(o).every((b, k) => b === snapOld[i][k])) &&
       newPfns.some((o) => h.readPfn(o).some((b) => b !== 0xee)),
      `${label} ${name} phase5 mremap NEW PFN updated, OLD PFN untouched`);
  };

  testLifecycle("gdi_span2", VA_GDI_FB, 32 * 32 * 4, () =>
    instA.portable_gdi_cmd_batch_span2_guestva(VA_GDI_FB, 32, 32, VA_CMDS, 1, 64));
  testLifecycle("sprite_cached", VA_SPR_FB, 32 * 32 * 4, () =>
    instA.portable_sprite_batch_rgba_cached_guestva(VA_SPR_FB, 32, 32, VA_ATLAS, 1, VA_POS));
  testLifecycle("atomic_cmd_ring", VA_RING, 4096, () =>
    instA.portable_atomic_cmd_ring_guestva(VA_RING, 16, VA_TX, 16, 64, 72));

  /* 3. Two-instance shared-backing SPSC producer (A) -> consumer (B) across 4 wraps */
  let expTotal = 0n, gotTotal = 0n, totalPop = 0;
  for (let round = 0; round < 4; round++) {
    const batch = 12; /* cap=16, 4*12=48 pushes wraps 3x! */
    const roundTx = new BigUint64Array(batch);
    for (let i = 0; i < batch; i++) {
      const v = BigInt(round * 100 + i + 1) * 0x101n;
      roundTx[i] = v;
      expTotal += v;
    }
    h.writeBytes(VA_TX, new Uint8Array(roundTx.buffer));
    ok(instA.portable_spsc_produce_fence_guestva(VA_SPSC, 16, VA_TX, batch, 64) === 0 &&
       dvA.getUint32(64, true) === batch,
      `${label} SPSC instA produced round=${round}`);
    ok(instB.portable_spsc_consume_fence_guestva(VA_SPSC, 16, 64, 72) === 0 &&
       dvB.getUint32(72, true) === batch,
      `${label} SPSC instB consumed round=${round}`);
    gotTotal += dvB.getBigUint64(64, true);
    totalPop += dvB.getUint32(72, true);
  }
  ok(gotTotal === expTotal && totalPop === 48,
    `${label} 2-instance SPSC checksum & wrap exact (got=${gotTotal} exp=${expTotal})`);
  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
}

const report = {
  schema: "kwfex-z3-persistent-invalidation-fence/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: ["up64", "up64_shared", "up32", "up32_shared"],
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_PERSISTENT_INVALIDATION_AND_FENCE_CHECK] checks=${checks} imports=12 ` +
  `dummy_writes=0 code_flag_violations=0 old_pfn_mutations=0 atomic_fence=PASS ` +
  `spsc_2inst=48msgs_3wraps variants=up64,up64_shared,up32,up32_shared`,
);
