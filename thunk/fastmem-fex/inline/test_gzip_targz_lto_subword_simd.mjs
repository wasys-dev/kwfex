#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_GZIP_TARGZ_LTO_AND_SUBWORD_SIMD_CHECK:
 *   1. Sub-128-bit Wasm SIMD Memory Ops in guestva_inline_emitter.mjs:
 *        Builds a synthetic multi-memory mem1 module exercising:
 *          v128.load64_zero (0xfd 0x5d), v128.load32_zero (0xfd 0x5c),
 *          v128.load16x4_u  (0xfd 0x04), v128.load8x8_u  (0xfd 0x02),
 *          v128.store64_lane (0xfd 0x5b), v128.store32_lane (0xfd 0x5a).
 *        Verifies exact 16-byte outputs (aligned, unaligned, cross-page) AND
 *        slow-path fallback + bytes_mutated=0 on COW_RO/code_flag/unmapped!
 *   2. Full RFC 1952 gzip Decompress + Streaming IEEE CRC-32 + ISIZE LTO
 *      (portable_gzip_rfc1952_gunzip_lto_guestva):
 *        Consumes real node:zlib.gzipSync(buf64k) output (plus FEXTRA+FNAME+
 *        FCOMMENT RFC 1952 header!), <= 4 slice hits, corrupt header/CRC-32
 *        reject (rc=-8, bytes_mutated=0), COW_RO=-5/code_flag=-6/unmapped=-1.
 *   3. Zero-Copy .tar.gz Package Manifest LTO
 *      (portable_targz_sha256_manifest_lto_guestva):
 *        Real node:zlib.gzipSync(ustarArchive) (8 files, ~40 KiB unpacked) ->
 *        gunzip in private scratch -> POSIX ustar 512B header/checksum parser ->
 *        per-file z3_sha256 -> writes 40B manifest entries directly to GuestVA
 *        (0 B intermediate unpacked .tar GuestVA staging!).
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { gzipSync } from "node:zlib";
import { DEFAULT_TLB_LAYOUT, RAW_MEM_MODULE, RAW_MEM_NAME, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_gzip_targz_lto_subword_simd.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 160n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 160, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastSt = 0;
    this.stores = 0;
    this.loads = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapRange(vaBase, byteLen, { write = true, lastPageFault = null, fillByte = 0 } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    const u8 = this.bytes();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
      const f = p === nPages - 1 ? lastPageFault : null;
      u8.fill(f === "cow" ? 0x33 : f === "code" ? 0x44 : fillByte, Number(off), Number(off + PAGE_SIZE));
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      if (write && f !== "cow") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, f === "code" ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
      } else {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      }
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
          this.loads++;
          const off = this.pageMap.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (off === undefined) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(off + (BigInt(va) & PAGE_MASK))];
        },
        load_u16: (va) => {
          this.loads++;
          const a = BigInt.asUintN(64, BigInt(va));
          const b0 = this.pageMap.get(a & ~PAGE_MASK), b1 = this.pageMap.get((a + 1n) & ~PAGE_MASK);
          if (b0 === undefined || b1 === undefined) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          const u = this.bytes();
          return u[Number(b0 + (a & PAGE_MASK))] | (u[Number(b1 + ((a + 1n) & PAGE_MASK))] << 8);
        },
        load_u32: (va) => {
          this.loads++;
          const a = BigInt.asUintN(64, BigInt(va));
          let v = 0; const u = this.bytes();
          for (let i = 0; i < 4; i++) {
            const p = this.pageMap.get((a + BigInt(i)) & ~PAGE_MASK);
            if (p === undefined) { this.lastSt = 1; return 0; }
            v |= u[Number(p + ((a + BigInt(i)) & PAGE_MASK))] << (i * 8);
          }
          this.lastSt = 0; return v >>> 0;
        },
        load_u64: (va) => {
          this.loads++;
          const a = BigInt.asUintN(64, BigInt(va));
          let v = 0n; const u = this.bytes();
          for (let i = 0; i < 8; i++) {
            const p = this.pageMap.get((a + BigInt(i)) & ~PAGE_MASK);
            if (p === undefined) { this.lastSt = 1; return 0n; }
            v |= BigInt(u[Number(p + ((a + BigInt(i)) & PAGE_MASK))]) << BigInt(i * 8);
          }
          this.lastSt = 0; return v;
        },
        store_u8: () => { this.stores++; this.lastSt = 1; return 1; },
        store_u16: () => { this.stores++; this.lastSt = 1; return 1; },
        store_u32: () => { this.stores++; this.lastSt = 1; return 1; },
        store_u64: () => { this.stores++; this.lastSt = 1; return 1; },
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

function measureMedianUs(fn, warmup = 3, iters = 9) {
  for (let i = 0; i < warmup; i++) fn();
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  s.sort((a, b) => a - b);
  return Number(s[Math.floor(s.length / 2)].toFixed(2));
}

/* --- 1. Minimal mem1 Wasm module exercising 6 subword SIMD memory ops --- */
const encU32 = (n) => { const o = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; o.push(b); } while (n); return o; };
const encStr = (s) => { const b = Buffer.from(s, "utf8"); return [...encU32(b.length), ...b]; };
const encVec = (items) => { const o = [...encU32(items.length)]; for (const it of items) o.push(...it); return o; };
const encSec = (id, p) => [id, ...encU32(p.length), ...p];
function buildSubwordSimdMem1Wasm() {
  const I32 = 0x7f, I64 = 0x7e;
  const types = [
    [0x60, 0x01, I64, 0x00],                   /* 0: (i64) -> () */
    [0x60, 0x03, I64, I64, I64, 0x00],         /* 1: (i64, i64, i64) -> () */
    [0x60, 0x03, I64, I32, I32, 0x00],         /* 2: (i64, i32, i32) -> () */
  ];
  const stMem0 = [0xfd, 0x0b, 0x00, 0x00]; /* v128.store mem0 offset=0 */
  const bodies = [
    /* sw_ld64_zero */ [0x00, 0x41, 0x00, 0x20, 0x00, 0xfd, 93, 0x43, 0x01, 0x00, ...stMem0, 0x0b],
    /* sw_ld32_zero */ [0x00, 0x41, 0x00, 0x20, 0x00, 0xfd, 92, 0x42, 0x01, 0x00, ...stMem0, 0x0b],
    /* sw_ld16x4_u  */ [0x00, 0x41, 0x00, 0x20, 0x00, 0xfd,  4, 0x43, 0x01, 0x00, ...stMem0, 0x0b],
    /* sw_ld8x8_u   */ [0x00, 0x41, 0x00, 0x20, 0x00, 0xfd,  2, 0x43, 0x01, 0x00, ...stMem0, 0x0b],
    /* sw_st64_lane */ [0x00, 0x20, 0x00, 0x20, 0x01, 0xfd, 0x12, 0x20, 0x02, 0xfd, 0x1e, 0x01, 0xfd, 91, 0x43, 0x01, 0x00, 0x01, 0x0b],
    /* sw_st32_lane */ [0x00, 0x20, 0x00, 0x20, 0x01, 0xfd, 0x11, 0x20, 0x02, 0xfd, 0x1c, 0x02, 0xfd, 90, 0x42, 0x01, 0x00, 0x02, 0x0b],
  ];
  const funcs = [0, 0, 0, 0, 1, 2];
  const names = ["sw_ld64_zero", "sw_ld32_zero", "sw_ld16x4_u", "sw_ld8x8_u", "sw_st64_lane", "sw_st32_lane"];
  const memImp = [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00];
  const exps = [...names.map((n, i) => [...encStr(n), 0x00, i]), [...encStr("memory"), 0x02, 0x00]];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSec(1, encVec(types)),
    ...encSec(2, encVec([memImp])),
    ...encSec(3, encVec(funcs.map((t) => [t]))),
    ...encSec(5, encVec([[0x00, 0x01]])),
    ...encSec(7, encVec(exps)),
    ...encSec(10, encVec(bodies.map((b) => [...encU32(b.length), ...b]))),
  ]);
}
const subwordRaw = buildSubwordSimdMem1Wasm();

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_SW_DATA  = 0x80_0100_0000n;
const VA_GZ_SRC   = 0x80_0110_0000n;
const VA_GZ_DST   = 0x80_0120_0000n;
const VA_TGZ_SRC  = 0x80_0130_0000n;
const VA_TGZ_MAN  = 0x80_0140_0000n;
const VA_COW_BUF  = 0x80_0150_0000n;
const VA_CODE_BUF = 0x80_0160_0000n;

/* --- 2. Build real RFC 1952 gzip (64 KiB) + FEXTRA/FNAME/FCOMMENT variant --- */
const gChunks = [];
for (let i = 0; gChunks.reduce((a, b) => a + b.length, 0) < 65536; i++) {
  gChunks.push(Buffer.from(`{"pkg":"kwfex-z3","idx":${i},"ok":true,"h":"${(i * 2654435761 >>> 0).toString(16)}"}\n`));
}
const gPlain64k = Buffer.concat(gChunks).subarray(0, 65536);
for (let i = 58000; i < 65536; i++) gPlain64k[i] = (i * 197 + ((i >> 3) ^ (i >> 6)) * 23) & 0xff;
const gComp = gzipSync(gPlain64k, { level: 6 });
const expGSha = sha256Hex(gPlain64k);
/* Inject RFC 1952 FEXTRA (4B) + FNAME ("data.bin\0") + FCOMMENT ("z3\0") */
const extra = Buffer.from([0x04, 0x00, 0x5a, 0x33, 0x01, 0x00]);
const fname = Buffer.from("data.bin\0", "ascii");
const fcomm = Buffer.from("z3\0", "ascii");
const gCompMeta = Buffer.concat([
  Buffer.from([0x1f, 0x8b, 0x08, 0x04 | 0x08 | 0x10, 0, 0, 0, 0, 0, 0xff]),
  extra, fname, fcomm, gComp.subarray(10),
]);
const gBadHdr = Buffer.from(gComp); gBadHdr[0] ^= 0xff;
const gBadCrc = Buffer.from(gComp); gBadCrc[gBadCrc.length - 8] ^= 0x5a;

/* --- 3. Build real POSIX ustar multi-file archive (8 files, ~40 KiB) + gzipSync --- */
const tarFiles = [];
const tarBlocks = [];
for (let fi = 0; fi < 8; fi++) {
  const fLen = 3000 + fi * 437; /* ~36 KiB total payload + headers (< 64 KiB) */
  const data = Buffer.alloc(fLen);
  for (let j = 0; j < fLen; j++) data[j] = (fi * 37 + j * 13 + (j >> 5) * 7) & 0xff;
  const hdr = Buffer.alloc(512, 0);
  hdr.write(`pkg/file_${fi}.bin`, 0, "ascii");
  hdr.write("0000644\0", 100, "ascii");
  hdr.write("0000000\0", 108, "ascii");
  hdr.write("0000000\0", 116, "ascii");
  hdr.write(`${fLen.toString(8).padStart(11, "0")}\0`, 124, "ascii");
  hdr.write("00000000000\0", 136, "ascii");
  hdr.fill(0x20, 148, 156);
  hdr[156] = 0x30; /* '0' regular file */
  hdr.write("ustar\0", 257, "ascii");
  hdr.write("00", 263, "ascii");
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  hdr.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "ascii");
  const pad = Buffer.alloc((512 - (fLen % 512)) % 512, 0);
  tarBlocks.push(hdr, data, pad);
  tarFiles.push({ size: fLen, sha: sha256Hex(data) });
}
tarBlocks.push(Buffer.alloc(1024, 0)); /* 2 zero EOF blocks */
const tarRaw = Buffer.concat(tarBlocks);
assert.ok(tarRaw.length <= 65536, `tar archive must fit 64 KiB scratch (${tarRaw.length})`);
const targzComp = gzipSync(tarRaw, { level: 6 });

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 160, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 160, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  /* --- 1. Subword SIMD mem1 Emitter Verification --- */
  const swEmit = emitGuestVAVariants(subwordRaw, { tlbLayout: layout, emitCounters: true });
  const swMod = new WebAssembly.Module(swEmit.d.wasm);
  ok(WebAssembly.Module.imports(swMod).filter((i) => i.kind === "function").length === 12,
    `${label} subword SIMD: exact 12 default imports`);
  const sh = new MockHost(isMem64, shared, maxPages);
  const sex = new WebAssembly.Instance(swMod, sh.imports()).exports;
  const sDv = new DataView(sex.memory.buffer);
  sh.mapRange(VA_SW_DATA, 8192);
  sh.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  sh.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const pat8 = new Uint8Array([0x01, 0x82, 0x03, 0xf4, 0x05, 0xa6, 0x07, 0xff]);
  sh.writeBytes(VA_SW_DATA, pat8);
  sh.writeBytes(VA_SW_DATA + 4093n, pat8); /* straddles page 0 -> page 1! */
  for (const off of [0n, 3n, 4093n]) {
    if (off === 3n) sh.writeBytes(VA_SW_DATA + 3n, pat8);
    const va = VA_SW_DATA + off;
    const pDv = new DataView(pat8.buffer);
    sex.sw_ld64_zero(va);
    ok(sDv.getBigUint64(0, true) === pDv.getBigUint64(0, true) && sDv.getBigUint64(8, true) === 0n,
      `${label} v128.load64_zero off=${off} exact`);
    sex.sw_ld32_zero(va);
    ok(sDv.getUint32(0, true) === pDv.getUint32(0, true) && sDv.getUint32(4, true) === 0 && sDv.getBigUint64(8, true) === 0n,
      `${label} v128.load32_zero off=${off} exact`);
    sex.sw_ld16x4_u(va);
    const got16 = [0, 1, 2, 3].map((k) => sDv.getUint32(k * 4, true));
    const exp16 = [0, 1, 2, 3].map((k) => pDv.getUint16(k * 2, true));
    ok(got16.every((v, k) => v === exp16[k]),
      `${label} v128.load16x4_u off=${off} got=${JSON.stringify(got16)} exp=${JSON.stringify(exp16)}`);
    sex.sw_ld8x8_u(va);
    const got8 = [0, 1, 2, 3, 4, 5, 6, 7].map((k) => sDv.getUint16(k * 2, true));
    const exp8 = Array.from(pat8);
    ok(got8.every((v, k) => v === exp8[k]),
      `${label} v128.load8x8_u off=${off} got=${JSON.stringify(got8)} exp=${JSON.stringify(exp8)}`);
  }
  sex.sw_st64_lane(VA_SW_DATA + 64n, 0x1111222233334444n, 0xdeadbeefcafebaben);
  ok(new DataView(sh.readBytes(VA_SW_DATA + 64n, 8).buffer).getBigUint64(0, true) === 0xdeadbeefcafebaben,
    `${label} v128.store64_lane exact`);
  sex.sw_st32_lane(VA_SW_DATA + 80n, 0x12345678, 0x89abcdef);
  ok(new DataView(sh.readBytes(VA_SW_DATA + 80n, 4).buffer).getUint32(0, true) === 0x89abcdef,
    `${label} v128.store32_lane exact`);
  /* Fault safety: COW_RO / code_flag / unmapped trigger slow-path import with bytes_mutated=0 */
  for (const [tag, fva] of [["cow", VA_COW_BUF + 12288n], ["code", VA_CODE_BUF + 12288n], ["unmapped", VA_COW_BUF + 16384n]]) {
    const beforeStores = sh.stores;
    sex.sw_st64_lane(fva, 0n, 0x5566778899aabbccn);
    sex.sw_st32_lane(fva, 0, 0xaabbccdd);
    ok(sh.stores === beforeStores + 2, `${label} subword store ${tag} fell back safely (no inline mutation)`);
  }
  ok(sh.readBytes(VA_COW_BUF + 12288n, 4096).every((b) => b === 0x33) &&
     sh.readBytes(VA_CODE_BUF + 12288n, 4096).every((b) => b === 0x44),
    `${label} subword store COW_RO/code_flag bytes_mutated=0`);

  /* --- 2 & 3. Consumer Module: RFC 1952 gzip + .tar.gz Manifest LTO --- */
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_GZ_SRC, 65536);
  h.mapRange(VA_GZ_DST, 65536);
  h.mapRange(VA_TGZ_SRC, 65536); h.writeBytes(VA_TGZ_SRC, targzComp);
  h.mapRange(VA_TGZ_MAN, 16384);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* RFC 1952 gzip (standard + FEXTRA/FNAME/FCOMMENT) */
  h.writeBytes(VA_GZ_SRC, gComp);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_gzip_rfc1952_gunzip_lto_guestva(VA_GZ_DST, 65536, VA_GZ_SRC, gComp.length, 64) === 0 &&
     pDv.getInt32(64, true) === 65536 &&
     sha256Hex(h.readBytes(VA_GZ_DST, 65536)) === expGSha,
    `${label} RFC 1952 gzip 64KiB SHA-256 exact`);
  const gzHits = Number(ex.kwfex_inline_stats(8));
  ok(gzHits <= 4, `${label} gzip 64KiB slice hits (${gzHits}) <= 4`);

  h.writeBytes(VA_GZ_SRC, gCompMeta);
  ok(ex.portable_gzip_rfc1952_gunzip_lto_guestva(VA_GZ_DST, 65536, VA_GZ_SRC, gCompMeta.length, 64) === 0 &&
     pDv.getInt32(64, true) === 65536 &&
     sha256Hex(h.readBytes(VA_GZ_DST, 65536)) === expGSha,
    `${label} RFC 1952 gzip w/ FEXTRA+FNAME+FCOMMENT exact`);

  h.writeBytes(VA_GZ_DST, new Uint8Array(65536).fill(0x99));
  h.writeBytes(VA_GZ_SRC, gBadHdr);
  ok(ex.portable_gzip_rfc1952_gunzip_lto_guestva(VA_GZ_DST, 65536, VA_GZ_SRC, gBadHdr.length, 64) === -8 &&
     h.readBytes(VA_GZ_DST, 4096).every((b) => b === 0x99),
    `${label} gzip bad header rejected rc=-8 bytes_mutated=0`);
  h.writeBytes(VA_GZ_SRC, gBadCrc);
  ok(ex.portable_gzip_rfc1952_gunzip_lto_guestva(VA_GZ_DST, 65536, VA_GZ_SRC, gBadCrc.length, 64) === -8 &&
     h.readBytes(VA_GZ_DST, 4096).every((b) => b === 0x99),
    `${label} gzip bad CRC-32 rejected rc=-8 bytes_mutated=0`);
  h.writeBytes(VA_GZ_SRC, gComp);
  ok(ex.portable_gzip_rfc1952_gunzip_lto_guestva(VA_COW_BUF, 16384, VA_GZ_SRC, gComp.length, 64) === -5 &&
     ex.portable_gzip_rfc1952_gunzip_lto_guestva(VA_CODE_BUF, 16384, VA_GZ_SRC, gComp.length, 64) === -6 &&
     ex.portable_gzip_rfc1952_gunzip_lto_guestva(VA_COW_BUF + 16384n, 4096, VA_GZ_SRC, gComp.length, 64) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} gzip COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation`);
  const gzUs = measureMedianUs(() => ex.portable_gzip_rfc1952_gunzip_lto_guestva(VA_GZ_DST, 65536, VA_GZ_SRC, gComp.length, 64));

  /* Zero-copy .tar.gz manifest LTO */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_targz_sha256_manifest_lto_guestva(VA_TGZ_MAN, 64, VA_TGZ_SRC, targzComp.length, 64) === 0 &&
     pDv.getInt32(64, true) === tarFiles.length,
    `${label} tar.gz manifest extracted ${tarFiles.length} entries`);
  const tgzHits = Number(ex.kwfex_inline_stats(8));
  const manBytes = h.readBytes(VA_TGZ_MAN, tarFiles.length * 40);
  const manDv = new DataView(manBytes.buffer, manBytes.byteOffset, manBytes.byteLength);
  for (let i = 0; i < tarFiles.length; i++) {
    const fsz = manDv.getUint32(i * 40, true);
    const fsha = Buffer.from(manBytes.subarray(i * 40 + 8, i * 40 + 40)).toString("hex");
    ok(fsz === tarFiles[i].size && fsha === tarFiles[i].sha,
      `${label} tar.gz entry #${i} size & SHA-256 exact`);
  }
  ok(ex.portable_targz_sha256_manifest_lto_guestva(VA_COW_BUF + 12288n, 64, VA_TGZ_SRC, targzComp.length, 64) === -5 &&
     ex.portable_targz_sha256_manifest_lto_guestva(VA_CODE_BUF + 12288n, 64, VA_TGZ_SRC, targzComp.length, 64) === -6 &&
     ex.portable_targz_sha256_manifest_lto_guestva(VA_COW_BUF + 16384n, 64, VA_TGZ_SRC, targzComp.length, 64) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} tar.gz COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation`);
  const tgzUs = measureMedianUs(() => ex.portable_targz_sha256_manifest_lto_guestva(VA_TGZ_MAN, 64, VA_TGZ_SRC, targzComp.length, 64));

  ok(h.stores === 0, `${label}: zero consumer host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    subwordSimdOps: 6,
    gzip64k: { compBytes: gComp.length, us: gzUs, sliceHits: gzHits },
    targzManifest: { files: tarFiles.length, tarBytes: tarRaw.length, compBytes: targzComp.length, us: tgzUs, sliceHits: tgzHits },
  };
}

const report = {
  schema: "kwfex-z3-gzip-targz-lto-subword-simd/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_GZIP_TARGZ_LTO_AND_SUBWORD_SIMD_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `subword_simd=6/6(aligned+unaligned+xpage+fault) ` +
  `gzip64k=${gComp.length}B->65536B(${summary.up64.gzip64k.us}us/${summary.up32.gzip64k.us}us,hits=${summary.up64.gzip64k.sliceHits}) ` +
  `targz=${targzComp.length}B->${tarFiles.length}files(${summary.up64.targzManifest.us}us/${summary.up32.targzManifest.us}us,` +
  `hits=${summary.up64.targzManifest.sliceHits},tar_saved=${tarRaw.length}B) variants=up64,up64_shared,up32,up32_shared`,
);
