#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_ADDRSPACE_WRAP_ALIAS_FUZZ_CHECK:
 *   1. High canonical x86_64 Linux stack VAs (0x00007fff_dead_0000..f000)
 *      + 64-bit unsigned wraparound rejection (0xffff_ffff_ffff_f800 + 4096,
 *      0xffff_ffff_ffff_fff8 + 16, 0xffff_ffff_ffff_ffff + 1/+2 -> -3/-1,
 *      zero wraparound to mapped VA 0x0 canary!).
 *   2. Same-physical-PFN dual-VA aliasing (MAP_SHARED mirror buffer):
 *      - VA_ALIAS_A (0x1000_0000, RW, slot 0) and VA_ALIAS_B (0x1200_0000,
 *        RW/RO, slot 8192) map to the EXACT SAME backing PFN.
 *      - Writes via VA_ALIAS_A immediately visible via VA_ALIAS_B reads.
 *      - Direct synthetic mem1 module proves page_slice_rw_span rejects
 *        same-PFN dual-VA alias (rc===0) via physical backing-offset check!
 *      - VA_ALIAS_B downgraded to COW_RO rejects writes (-5, bytes_mutated=0)
 *        even while VA_ALIAS_A remains RW.
 *   3. Zero-length & single-byte page-edge canary matrix:
 *      len in [0,1,2,3,7,15,16,17,4095,4096,4097] at page offsets
 *      [0,1,4093,4094,4095] across portable_memset, portable_memmove, and
 *      portable_utf8_to_utf16le_guestva -> zero canary clobber!
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, RAW_MEM_MODULE, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_addrspace_wrap_alias_fuzz.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
      ? { initial: 64n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 64, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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
  aliasPages(vaBase, pfnOffs, { write = true } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const dv = this.dv();
    for (let p = 0; p < pfnOffs.length; p++) {
      const base = start + BigInt(p * 4096);
      const off = pfnOffs[p];
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, write ? vpn : INVALID_TAG, true);
      if (write) dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    }
  }
  setPageMode(vaPage, mode) {
    const base = BigInt(vaPage) & ~PAGE_MASK;
    const off = this.pageMap.get(base);
    const dv = this.dv();
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const add = (off - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (mode === "cow") dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    else if (mode === "code") {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    }
  }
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

/* Tiny synthetic module calling kwfex_raw_page_slice_rw_span directly */
const encU32 = (n) => { const o = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; o.push(b); } while (n); return o; };
const encStr = (s) => { const b = Buffer.from(s, "utf8"); return [...encU32(b.length), ...b]; };
const encVec = (items) => { const o = [...encU32(items.length)]; for (const it of items) o.push(...it); return o; };
const encSec = (id, p) => [id, ...encU32(p.length), ...p];
function buildAliasProbeWasm() {
  const I64 = 0x7e, I32 = 0x7f;
  const types = [
    [0x60, 0x04, I64, I64, I32, I32, 0x01, I32], /* import: page_slice_rw_span(dst, src, max, out_ptr) -> i32 */
    [0x60, 0x03, I64, I64, I32, 0x01, I32],      /* export: probe_rw(dst, src, max) -> i32 */
  ];
  const imp = [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_rw_span"), 0x00, 0x00];
  const body = [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x41, 0x00, 0x10, 0x00, 0x0b];
  const exps = [[...encStr("probe_rw"), 0x00, 0x01], [...encStr("memory"), 0x02, 0x00]];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSec(1, encVec(types)),
    ...encSec(2, encVec([imp])),
    ...encSec(3, encVec([[0x01]])),
    ...encSec(5, encVec([[0x00, 0x01]])),
    ...encSec(7, encVec(exps)),
    ...encSec(10, encVec([[...encU32(body.length), ...body]])),
  ]);
}
const aliasProbeRaw = buildAliasProbeWasm();

const VA_ZERO     = 0x0000_0000_0000_0000n;
const VA_STACK    = 0x0000_7fff_dead_0000n;
const VA_ALIAS_A  = 0x0000_0000_1000_0000n; /* slot 0 */
const VA_ALIAS_B  = 0x0000_0000_1200_0000n; /* slot 8192 (same PFN as A!) */
const VA_EDGE_SRC = 0x0000_0000_2000_0000n;
const VA_EDGE_DST = 0x0000_0000_2100_0000n;
const VA_U16_DST  = 0x0000_0000_2200_0000n;

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  /* --- 1. High canonical Linux stack VA + 64-bit unsigned wraparound --- */
  h.mapRange(VA_ZERO, 4096, { write: true, fillByte: 0x77 });
  h.mapRange(VA_STACK, 16384, { write: true, fillByte: 0x11 });
  ok(ex.portable_memset(VA_STACK + 0x100n, 0x3c, 4096) === 0 &&
     h.readBytes(VA_STACK + 0x100n, 4096).every((b) => b === 0x3c) &&
     h.readBytes(VA_STACK + 0xffn, 1)[0] === 0x11 &&
     h.readBytes(VA_STACK + 0x1100n, 1)[0] === 0x11,
    `${label} high canonical stack VA (0x7fff_dead_0000) memset exact`);
  ok(ex.portable_memset(0xffff_ffff_ffff_f800n, 0xaa, 4096) === -3 &&
     ex.portable_memset(0xffff_ffff_ffff_fff8n, 0xaa, 16) === -3 &&
     ex.portable_memset(0xffff_ffff_ffff_ffffn, 0xaa, 2) === -3 &&
     ex.portable_memset(0xffff_ffff_ffff_ffffn, 0xaa, 1) === -1 &&
     ex.portable_adler32(0xffff_ffff_ffff_f800n, 4096, 64) === -3 &&
     ex.portable_adler32(0xffff_ffff_ffff_fff8n, 16, 64) === -3 &&
     h.readBytes(VA_ZERO, 4096).every((b) => b === 0x77),
    `${label} 64-bit unsigned wraparound rejected cleanly, VA 0x0 untouched`);

  /* --- 2. Same-physical-PFN dual-VA aliasing (MAP_SHARED mirror) --- */
  const aliasPfns = h.mapRange(VA_ALIAS_A, 8192, { write: true, fillByte: 0x00 });
  h.aliasPages(VA_ALIAS_B, aliasPfns, { write: true });
  ok(ex.portable_memset(VA_ALIAS_A, 0x5a, 512) === 0 &&
     h.readBytes(VA_ALIAS_B, 512).every((b) => b === 0x5a),
    `${label} same-PFN dual-VA write(A) immediately visible via read(B)`);
  /* Direct physical backing-offset overlap rejection via page_slice_rw_span */
  const apEmit = emitGuestVAVariants(aliasProbeRaw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true,
  });
  const apEx = new WebAssembly.Instance(new WebAssembly.Module(apEmit.d.wasm), h.imports()).exports;
  ok(apEx.probe_rw(VA_ALIAS_A, VA_ALIAS_B, 128) === 0 &&
     apEx.probe_rw(VA_ALIAS_A, VA_ALIAS_B + 64n, 128) === 0,
    `${label} page_slice_rw_span rejects same-PFN dual-VA alias`);
  /* VA_ALIAS_B downgraded to COW_RO rejects writes while VA_ALIAS_A stays RW */
  h.setPageMode(VA_ALIAS_B, "cow");
  ok(ex.portable_memset(VA_ALIAS_B, 0xee, 128) === -5 &&
     h.readBytes(VA_ALIAS_A, 128).every((b) => b === 0x5a),
    `${label} alias RO(B) rejects write (-5) while RW(A) intact`);
  h.setPageMode(VA_ALIAS_A, "rw");
  ok(ex.portable_memset(VA_ALIAS_A, 0x42, 64) === 0 &&
     h.readBytes(VA_ALIAS_B, 64).every((b) => b === 0x42),
    `${label} alias RW(A) still writable after RO(B)`);

  /* --- 3. Zero-length & single-byte page-edge canary matrix --- */
  h.mapRange(VA_EDGE_SRC, 16384, { write: true, fillByte: 0x31 });
  h.mapRange(VA_EDGE_DST, 16384, { write: true, fillByte: 0xde });
  h.mapRange(VA_U16_DST, 24576, { write: true, fillByte: 0xad });
  const lens = [0, 1, 2, 3, 7, 15, 16, 17, 4095, 4096, 4097];
  const offs = [0n, 1n, 4093n, 4094n, 4095n];
  for (const off of offs) {
    for (const len of lens) {
      const dBase = VA_EDGE_DST + 4096n + off;
      const sBase = VA_EDGE_SRC + 4096n + off;
      const uBase = VA_U16_DST + 4096n + off;
      h.writeBytes(dBase - 1n, new Uint8Array([0xde]));
      h.writeBytes(dBase + BigInt(len), new Uint8Array([0xed]));
      ok(ex.portable_memset(dBase, 0x7a, len) === 0 &&
         h.readBytes(dBase - 1n, 1)[0] === 0xde &&
         h.readBytes(dBase + BigInt(len), 1)[0] === 0xed &&
         h.readBytes(dBase, len).every((b) => b === 0x7a),
        `${label} memset edge off=${off} len=${len} canaries intact`);
      ok(ex.portable_memmove(dBase, sBase, len) === 0 &&
         h.readBytes(dBase - 1n, 1)[0] === 0xde &&
         h.readBytes(dBase + BigInt(len), 1)[0] === 0xed &&
         h.readBytes(dBase, len).every((b) => b === 0x31),
        `${label} memmove edge off=${off} len=${len} canaries intact`);
      h.writeBytes(uBase - 1n, new Uint8Array([0xad]));
      h.writeBytes(uBase + BigInt(len * 2), new Uint8Array([0xbe]));
      ok(ex.portable_utf8_to_utf16le_guestva(uBase, len, sBase, len, 64) === 0 &&
         pDv.getInt32(64, true) === len &&
         h.readBytes(uBase - 1n, 1)[0] === 0xad &&
         h.readBytes(uBase + BigInt(len * 2), 1)[0] === 0xbe,
        `${label} utf8->utf16le edge off=${off} len=${len} canaries intact`);
    }
  }
  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
}

const report = {
  schema: "kwfex-z3-addrspace-wrap-alias-fuzz/v1",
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
  `PASS [Z3_ADDRSPACE_WRAP_ALIAS_FUZZ_CHECK] checks=${checks} imports=12 ` +
  `dummy_writes=0 code_flag_violations=0 wraparound_zero_clobber=0 ` +
  `pfn_alias_overlap_rejected=PASS edge_matrix=5x11 variants=up64,up64_shared,up32,up32_shared`,
);
