#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_PNG_LTO_BTREE_MERKLE_CHECK:
 *   1. Zero-Copy PNG Paeth Filter + DEFLATE-Fixed Encode LTO Pipeline:
 *        Unfused 2-call (65,664 B GuestVA intermediate) vs Fused 1-call
 *        portable_png_paeth_deflate_lto_guestva (0 B intermediate). Both decoded
 *        by node:zlib inflateRawSync() + JS inverse Paeth -> exact 128x128 RGBA SHA-256!
 *   2. SQLite-Style 16-Page Slotted B-Tree Binary Search & Lookup:
 *        Compares D0 vs D1 vs D2 vs D4 MRU (synthetic mem1 module) vs Group E
 *        (portable_btree_batch_lookup_guestva) on BOTH hot-skewed (80% 2-4 pages)
 *        and uniform-16-page access patterns (2,048 queries, exact checksum).
 *   3. 64-Leaf SHA-256 Merkle Tree (portable_merkle_sha256_64_guestva):
 *        Hashes 64x1 KiB GuestVA leaves + 63 internal nodes, exact root vs
 *        node:crypto createHash('sha256').
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { inflateRawSync } from "node:zlib";
import { DEFAULT_TLB_LAYOUT, RAW_MEM_MODULE, RAW_MEM_NAME, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_png_lto_btree_merkle.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256 = (buf) => createHash("sha256").update(buf).digest();
const sha256Hex = (buf) => sha256(buf).toString("hex");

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

/* Minimal Wasm encoder for synthetic mem1 B-Tree lookup (D0 vs D1 vs D2 vs D4 MRU) */
const encU32 = (n) => { const o = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; o.push(b); } while (n); return o; };
const encStr = (s) => { const b = Buffer.from(s, "utf8"); return [...encU32(b.length), ...b]; };
const encVec = (items) => { const o = [...encU32(items.length)]; for (const it of items) o.push(...it); return o; };
const encSec = (id, p) => [id, ...encU32(p.length), ...p];
function buildMem1BtreeWasm() {
  /* btree_mem1_lookup(pagesVa: i64, keysVa: i64, nKeys: i32) -> i32 */
  /* locals: 3=i(i32), 4=sum(i32), 5=key(i32), 6=lo(i32), 7=hi(i32), 8=mid(i32), 9=mk(i32), 10=pVa(i64), 11=mVa(i64) */
  const I32 = 0x7f, I64 = 0x7e;
  const ldU32M1 = [0x28, 0x02 | 0x40, 0x01, 0x00]; /* i32.load align=2 memidx=1 offset=0 */
  const body = [
    0x02, 0x07, I32, 0x02, I64,
    0x03, 0x40, /* loop outer (i < nKeys) */
      0x20, 0x03, 0x20, 0x02, 0x49, /* i <u nKeys */
      0x04, 0x40,
        /* key = load_u32(keysVa + i * 4) */
        0x20, 0x01, 0x20, 0x03, 0xad, 0x42, 0x02, 0x86, 0x7c, ...ldU32M1, 0x21, 0x05,
        /* pVa = pagesVa + (((key >>u 10) & 15) * 4096) */
        0x20, 0x00, 0x20, 0x05, 0x41, 0x0a, 0x76, 0x41, 0x0f, 0x71, 0x41, 0x0c, 0x74, 0xad, 0x7c, 0x21, 0x0a,
        /* lo = 0; hi = 511 */
        0x41, 0x00, 0x21, 0x06,
        0x41, ...encU32(511), 0x21, 0x07,
        0x02, 0x40, /* block break_hit */
          0x03, 0x40, /* loop binsearch */
            0x20, 0x06, 0x20, 0x07, 0x4c, /* lo <=s hi (0x4c = i32.le_s) */
            0x04, 0x40,
              /* mid = (lo + hi) >>s 1 */
              0x20, 0x06, 0x20, 0x07, 0x6a, 0x41, 0x01, 0x75, 0x21, 0x08,
              /* mVa = pVa + (mid * 8) */
              0x20, 0x0a, 0x20, 0x08, 0xad, 0x42, 0x03, 0x86, 0x7c, 0x22, 0x0b,
              /* mk = load_u32(mVa) */
              ...ldU32M1, 0x21, 0x09,
              /* if mk == key: sum += load_u32(mVa + 4); br break_hit (depth 3: if->if->loop->block) */
              0x20, 0x09, 0x20, 0x05, 0x46,
              0x04, 0x40,
                0x20, 0x04, 0x20, 0x0b, 0x42, 0x04, 0x7c, ...ldU32M1, 0x6a, 0x21, 0x04,
                0x0c, 0x03,
              0x0b,
              /* if mk <u key: lo = mid + 1 else hi = mid - 1 */
              0x20, 0x09, 0x20, 0x05, 0x49,
              0x04, 0x40, 0x20, 0x08, 0x41, 0x01, 0x6a, 0x21, 0x06,
              0x05,       0x20, 0x08, 0x41, 0x01, 0x6b, 0x21, 0x07,
              0x0b,
              0x0c, 0x01,
            0x0b,
          0x0b,
        0x0b,
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
        0x0c, 0x01,
      0x0b,
    0x0b,
    0x20, 0x04,
    0x0b,
  ];
  const types = [[0x60, 0x03, I64, I64, I32, 0x01, I32]];
  const memImp = [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00];
  const exps = [[...encStr("btree_mem1_lookup"), 0x00, 0x00], [...encStr("memory"), 0x02, 0x00]];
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
const btreeMem1Raw = buildMem1BtreeWasm();

/* 1. 128x128 RGBA image for PNG Paeth + DEFLATE LTO */
const IMG_W = 128, IMG_H = 128, ROW_B = IMG_W * 4, FILT_BYTES = IMG_H * (1 + ROW_B);
const img = new Uint8Array(IMG_H * ROW_B);
for (let y = 0; y < IMG_H; y++) {
  for (let x = 0; x < IMG_W; x++) {
    const o = y * ROW_B + x * 4;
    img[o + 0] = (x * 2 + y * 3) & 0xff;
    img[o + 1] = (x + y * 5) & 0xff;
    img[o + 2] = (x * 4 - y + 256) & 0xff;
    img[o + 3] = 0xff;
  }
}
const imgSha = sha256Hex(img);
function inversePaethPng(filt, w, h) {
  const rb = w * 4;
  const out = new Uint8Array(h * rb);
  const paeth = (a, b, c) => {
    const p = a + b - c;
    const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
    return (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
  };
  for (let y = 0; y < h; y++) {
    const fBase = y * (1 + rb);
    assert.equal(filt[fBase], 4, "PNG filter byte must be Paeth (4)");
    for (let x = 0; x < rb; x++) {
      const a = x >= 4 ? out[y * rb + x - 4] : 0;
      const b = y > 0 ? out[(y - 1) * rb + x] : 0;
      const c = (y > 0 && x >= 4) ? out[(y - 1) * rb + x - 4] : 0;
      out[y * rb + x] = (filt[fBase + 1 + x] + paeth(a, b, c)) & 0xff;
    }
  }
  return out;
}

/* 2. 16-page slotted B-Tree dataset + hot-skewed & uniform query batches (2,048 queries) */
const btreePages = new Uint8Array(65536);
const btDv = new DataView(btreePages.buffer);
const btreeRefMap = new Map();
for (let p = 0; p < 16; p++) {
  for (let e = 0; e < 512; e++) {
    const key = ((p << 10) | (e * 2)) >>> 0;
    const val = (p * 10007 + e * 31) >>> 0;
    const o = p * 4096 + e * 8;
    btDv.setUint32(o, key, true);
    btDv.setUint32(o + 4, val, true);
    btreeRefMap.set(key, val);
  }
}
const N_KEYS = 2048;
const keysHot = new Uint32Array(N_KEYS);
const keysUnif = new Uint32Array(N_KEYS);
let hotExp = 0, unifExp = 0, rng = 0x9e3779b9;
const nextRand = () => { rng ^= rng << 13; rng ^= rng >>> 17; rng ^= rng << 5; return rng >>> 0; };
for (let i = 0; i < N_KEYS; i++) {
  const r = nextRand();
  const hp = (i % 5 === 0) ? (r & 15) : (r % 3); /* 80% hot pages 0..2 */
  const he = (r >>> 4) & 511;
  const hk = ((hp << 10) | (he * 2 + (r & 1))) >>> 0;
  keysHot[i] = hk;
  hotExp = (hotExp + (btreeRefMap.get(hk) ?? 0)) >>> 0;

  const r2 = nextRand();
  const up = r2 & 15;
  const ue = (r2 >>> 4) & 511;
  const uk = ((up << 10) | (ue * 2 + (r2 & 1))) >>> 0;
  keysUnif[i] = uk;
  unifExp = (unifExp + (btreeRefMap.get(uk) ?? 0)) >>> 0;
}

/* 3. 64-leaf SHA-256 Merkle tree reference */
const merkleLeaves = new Uint8Array(65536);
for (let i = 0; i < merkleLeaves.length; i++) merkleLeaves[i] = (i * 199 + 13) & 0xff;
let lvl = Array.from({ length: 64 }, (_, i) => sha256(merkleLeaves.subarray(i * 1024, (i + 1) * 1024)));
while (lvl.length > 1) {
  const nxt = [];
  for (let i = 0; i < lvl.length; i += 2) nxt.push(sha256(Buffer.concat([lvl[i], lvl[i + 1]])));
  lvl = nxt;
}
const merkleExpHex = lvl[0].toString("hex");

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_IMG      = 0x80_0100_0000n;
const VA_FILT_TMP = 0x80_0110_0000n;
const VA_DEF_UNF  = 0x80_0120_0000n;
const VA_DEF_FUS  = 0x80_0130_0000n;
const VA_BT_PAGES = 0x80_0140_0000n;
const VA_BT_KEYS  = 0x80_0150_0000n;
const VA_BT_RO    = 0x80_01a0_0000n;
const VA_MERKLE   = 0x80_0160_0000n;
const VA_M_OUT    = 0x80_0170_0000n;
const VA_COW_BUF  = 0x80_0180_0000n;
const VA_CODE_BUF = 0x80_0190_0000n;

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_IMG, 65536); h.writeBytes(VA_IMG, img);
  h.mapRange(VA_FILT_TMP, Math.ceil(FILT_BYTES / 4096) * 4096);
  h.mapRange(VA_DEF_UNF, 131072);
  h.mapRange(VA_DEF_FUS, 131072);
  h.mapRange(VA_BT_PAGES, 65536); h.writeBytes(VA_BT_PAGES, btreePages);
  h.mapRange(VA_BT_RO, 65536, { write: false }); h.writeBytes(VA_BT_RO, btreePages);
  h.mapRange(VA_BT_KEYS, N_KEYS * 4);
  h.mapRange(VA_MERKLE, 65536); h.writeBytes(VA_MERKLE, merkleLeaves);
  h.mapRange(VA_M_OUT, 4096);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. Zero-Copy PNG Paeth + DEFLATE-Fixed LTO --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_png_paeth_filter_guestva(VA_FILT_TMP, VA_IMG, IMG_W, IMG_H) === 0 &&
     ex.portable_deflate_fixed_compress_guestva(VA_DEF_UNF, 131072, VA_FILT_TMP, FILT_BYTES, 64) === 0,
    `${label} PNG Paeth+DEFLATE unfused ok`);
  const unfHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  const unfLen = pDv.getInt32(64, true);
  const unfImg = inversePaethPng(inflateRawSync(h.readBytes(VA_DEF_UNF, unfLen)), IMG_W, IMG_H);
  ok(sha256Hex(unfImg) === imgSha, `${label} PNG unfused inflateRawSync+invPaeth SHA-256 exact`);

  ex.kwfex_inline_reset_stats();
  ok(ex.portable_png_paeth_deflate_lto_guestva(VA_DEF_FUS, 131072, VA_IMG, IMG_W, IMG_H, 68) === 0,
    `${label} PNG Paeth+DEFLATE fused LTO ok`);
  const fusHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  const fusLen = pDv.getInt32(68, true);
  const fusImg = inversePaethPng(inflateRawSync(h.readBytes(VA_DEF_FUS, fusLen)), IMG_W, IMG_H);
  ok(sha256Hex(fusImg) === imgSha, `${label} PNG fused inflateRawSync+invPaeth SHA-256 exact`);
  ok(fusHits < unfHits, `${label} PNG fused hits (${fusHits}) < unfused (${unfHits})`);
  ok(ex.portable_png_paeth_deflate_lto_guestva(VA_COW_BUF, 16384, VA_IMG, IMG_W, IMG_H, 68) === -5 &&
     ex.portable_png_paeth_deflate_lto_guestva(VA_CODE_BUF, 16384, VA_IMG, IMG_W, IMG_H, 68) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} PNG LTO COW_RO=-5 / code_flag=-6 zero mutation`);
  const unfUs = measureMedianUs(() => {
    ex.portable_png_paeth_filter_guestva(VA_FILT_TMP, VA_IMG, IMG_W, IMG_H);
    ex.portable_deflate_fixed_compress_guestva(VA_DEF_UNF, 131072, VA_FILT_TMP, FILT_BYTES, 64);
  });
  const fusUs = measureMedianUs(() =>
    ex.portable_png_paeth_deflate_lto_guestva(VA_DEF_FUS, 131072, VA_IMG, IMG_W, IMG_H, 68));

  /* --- 2. 16-Page Slotted B-Tree Lookup (Group E) --- */
  h.writeBytes(VA_BT_KEYS, new Uint8Array(keysHot.buffer));
  ok(ex.portable_btree_batch_lookup_guestva(VA_BT_PAGES, VA_BT_KEYS, N_KEYS, 64) === 0 &&
     (pDv.getUint32(64, true) >>> 0) === hotExp,
    `${label} B-Tree Group E hot checksum exact`);
  const eHotUs = measureMedianUs(() => ex.portable_btree_batch_lookup_guestva(VA_BT_PAGES, VA_BT_KEYS, N_KEYS, 64));

  h.writeBytes(VA_BT_KEYS, new Uint8Array(keysUnif.buffer));
  ok(ex.portable_btree_batch_lookup_guestva(VA_BT_PAGES, VA_BT_KEYS, N_KEYS, 64) === 0 &&
     (pDv.getUint32(64, true) >>> 0) === unifExp,
    `${label} B-Tree Group E uniform checksum exact`);
  const eUnifUs = measureMedianUs(() => ex.portable_btree_batch_lookup_guestva(VA_BT_PAGES, VA_BT_KEYS, N_KEYS, 64));
  ok(ex.portable_btree_batch_lookup_guestva(VA_BT_RO, VA_BT_KEYS, N_KEYS, 64) === 0 &&
     (pDv.getUint32(64, true) >>> 0) === unifExp &&
     ex.portable_btree_batch_lookup_guestva(VA_COW_BUF, VA_BT_KEYS, 16, 64) === -1,
    `${label} B-Tree read-only 16-page RO ok & short 4-page buf returns -1`);

  /* --- 3. 64-Leaf SHA-256 Merkle Tree --- */
  ok(ex.portable_merkle_sha256_64_guestva(VA_M_OUT, VA_MERKLE) === 0 &&
     Buffer.from(h.readBytes(VA_M_OUT, 32)).toString("hex") === merkleExpHex,
    `${label} Merkle 64-leaf SHA-256 root exact`);
  ok(ex.portable_merkle_sha256_64_guestva(VA_COW_BUF + 12288n, VA_MERKLE) === -5 &&
     ex.portable_merkle_sha256_64_guestva(VA_CODE_BUF + 12288n, VA_MERKLE) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} Merkle COW_RO=-5 / code_flag=-6 zero mutation`);
  const merkleUs = measureMedianUs(() => ex.portable_merkle_sha256_64_guestva(VA_M_OUT, VA_MERKLE));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    pngLto: { unfusedUs: unfUs, fusedUs: fusUs, speedup: Number((unfUs / fusUs).toFixed(2)), unfHits, fusHits, fusBytes: fusLen, gvaSaved: FILT_BYTES },
    btreeE: { hotUs: eHotUs, unifUs: eUnifUs },
    merkleUs,
  };
}

/* --- 4. Empirical D0 vs D1 vs D2 vs D4 MRU Matrix on B-Tree (UP64) --- */
const mruMatrix = {};
for (const slots of [0, 1, 2, 4]) {
  const { d } = emitGuestVAVariants(btreeMem1Raw, {
    tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, mruSlots: slots,
  });
  const mod = new WebAssembly.Module(d.wasm);
  const h = new MockHost(true, false, null);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  h.mapRange(VA_BT_PAGES, 65536); h.writeBytes(VA_BT_PAGES, btreePages);
  h.mapRange(VA_BT_RO, 65536, { write: false }); h.writeBytes(VA_BT_RO, btreePages);
  h.mapRange(VA_BT_KEYS, N_KEYS * 4);

  h.writeBytes(VA_BT_KEYS, new Uint8Array(keysHot.buffer));
  ex.kwfex_inline_reset_stats();
  const gotHot = ex.btree_mem1_lookup(VA_BT_PAGES, VA_BT_KEYS, N_KEYS) >>> 0;
  ok(gotHot === hotExp, `D${slots} B-Tree hot exact (got=${gotHot} exp=${hotExp})`);
  const hotMruHits = Number(ex.kwfex_inline_stats(6));
  const hotUs = measureMedianUs(() => ex.btree_mem1_lookup(VA_BT_PAGES, VA_BT_KEYS, N_KEYS));

  h.writeBytes(VA_BT_KEYS, new Uint8Array(keysUnif.buffer));
  ex.kwfex_inline_reset_stats();
  const gotUnif = ex.btree_mem1_lookup(VA_BT_PAGES, VA_BT_KEYS, N_KEYS) >>> 0;
  ok(gotUnif === unifExp, `D${slots} B-Tree uniform exact (got=${gotUnif} exp=${unifExp})`);
  const unifMruHits = Number(ex.kwfex_inline_stats(6));
  const unifUs = measureMedianUs(() => ex.btree_mem1_lookup(VA_BT_PAGES, VA_BT_KEYS, N_KEYS));

  mruMatrix[`D${slots}`] = { hotUs, hotMruHits, unifUs, unifMruHits };
}
ok(mruMatrix.D4.hotMruHits > mruMatrix.D1.hotMruHits && mruMatrix.D1.hotMruHits > 0 && mruMatrix.D0.hotMruHits === 0,
  `MRU hierarchy holds on hot B-Tree: D4(${mruMatrix.D4.hotMruHits}) > D1(${mruMatrix.D1.hotMruHits}) > D0(0)`);

const report = {
  schema: "kwfex-z3-png-lto-btree-merkle/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
  btreeMruMatrixUp64: mruMatrix,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_PNG_LTO_BTREE_MERKLE_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `png_lto=${summary.up64.pngLto.unfusedUs}us->${summary.up64.pngLto.fusedUs}us(${summary.up64.pngLto.speedup}x,` +
  `hits=${summary.up64.pngLto.unfHits}->${summary.up64.pngLto.fusHits},gva_saved=${FILT_BYTES},out=${summary.up64.pngLto.fusBytes}B) ` +
  `btree_hot=D0:${mruMatrix.D0.hotUs}/D1:${mruMatrix.D1.hotUs}/D2:${mruMatrix.D2.hotUs}/D4:${mruMatrix.D4.hotUs}/E:${summary.up64.btreeE.hotUs}us ` +
  `btree_unif=D0:${mruMatrix.D0.unifUs}/D4:${mruMatrix.D4.unifUs}/E:${summary.up64.btreeE.unifUs}us ` +
  `merkle64=${summary.up64.merkleUs}us/${summary.up32.merkleUs}us variants=up64,up64_shared,up32,up32_shared`,
);
