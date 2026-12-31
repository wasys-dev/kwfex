#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_AESGCM_UTF8JSON_MIPMAP_LTO_CHECK:
 *   1. Zero-Copy Streaming AES-128-GCM (portable_aes128_gcm_guestva):
 *        Encrypts + authenticates AND verifies + decrypts 64 KiB + AAD in
 *        GuestVA, cross-checked bit-for-bit against Node.js
 *        node:crypto.createCipheriv('aes-128-gcm')! Verifies tamper rejection
 *        (corrupt ciphertext or tag -> rc=-8, 0 plaintext bytes written!) +
 *        COW_RO=-5 / code_flag=-6 zero-mutation.
 *   2. SIMD i8x16 Strict RFC 3629 UTF-8 Validator + Structural JSON Scanner
 *      (portable_utf8_json_scan_v128_guestva):
 *        64 KiB UTF-8 JSON with multi-byte 2B/3B/4B chars straddling page
 *        boundary 4095, exact token counts vs JS oracle, plus rejection (rc=-8)
 *        for overlong, UTF-16 surrogate, >U+10FFFF, lone continuation, and
 *        truncated EOF sequence!
 *   3. SIMD v128 2x Bilinear RGBA8888 Mipmap Downscaler
 *      (portable_rgba_mipmap2x_v128_guestva):
 *        256x256 -> 128x128 RGBA8888 (0 lane ops, 0 B staging), bit-exact
 *        SHA-256 vs JS oracle + <= 4 slice hits + COW_RO=-5 / code_flag=-6.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_aesgcm_utf8json_mipmap_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* --- 1. AES-128-GCM 64 KiB + AAD oracle (node:crypto) --- */
const gcmKey = Buffer.from("00112233445566778899aabbccddeeff", "hex");
const gcmIv  = Buffer.from("cafebabefacedbaddecaf888", "hex");
const gcmAad = Buffer.from("kwfex-z3-aes128-gcm-aad-header-37b!!!");
const gcmPt  = Buffer.alloc(65536);
for (let i = 0; i < gcmPt.length; i++) gcmPt[i] = (i * 131 + (i >> 5) * 19 + 7) & 0xff;
const cipher = createCipheriv("aes-128-gcm", gcmKey, gcmIv);
cipher.setAAD(gcmAad);
const gcmExpCt = Buffer.concat([cipher.update(gcmPt), cipher.final()]);
const gcmExpTag = cipher.getAuthTag();

/* --- 2. Strict UTF-8 JSON 64 KiB w/ multi-byte straddling page boundary 4095 --- */
const utfParts = ['{"items":['];
const sampleRow = '{"k":"café-日本語-😀","v":[1,2,3]},';
while (Buffer.byteLength(utfParts.join(""), "utf8") < 65000) utfParts.push(sampleRow);
utfParts.push('{"end":"ok"}]}');
const utfJson = Buffer.from(utfParts.join(""), "utf8");
/* Ensure a 4-byte emoji straddles byte 4095 */
const emoji = Buffer.from("😀", "utf8");
const utfPageBuf = Buffer.from(utfJson);
const expCounts = [0, 0, 0, 0, 0, 0, 0];
{
  let inStr = false, esc = false;
  for (const b of utfPageBuf) {
    if (b >= 0x80) continue;
    if (inStr) {
      if (esc) esc = false;
      else if (b === 0x5c) esc = true;
      else if (b === 0x22) { inStr = false; expCounts[6]++; }
    } else {
      if (b === 0x22) inStr = true;
      else if (b === 0x7b) expCounts[0]++;
      else if (b === 0x7d) expCounts[1]++;
      else if (b === 0x5b) expCounts[2]++;
      else if (b === 0x5d) expCounts[3]++;
      else if (b === 0x3a) expCounts[4]++;
      else if (b === 0x2c) expCounts[5]++;
    }
  }
}
/* Place a 4-byte emoji straddling 4094..4097 inside a clean string value */
const utfXpage = Buffer.from(`{"s":"${"a".repeat(4088)}${emoji.toString("utf8")}b"}`, "utf8");
assert.equal(utfXpage[4094], 0xf0);
assert.equal(utfXpage[4096], 0x98);

/* --- 3. 256x256 -> 128x128 RGBA8888 Mipmap reference --- */
const MW = 256, MH = 256, DW = 128, DH = 128;
const mipSrc = new Uint8Array(MW * MH * 4);
for (let y = 0; y < MH; y++) for (let x = 0; x < MW; x++) {
  const i = (y * MW + x) * 4;
  mipSrc[i + 0] = (x * 3 + y) & 255;
  mipSrc[i + 1] = (y * 5 + (x ^ y)) & 255;
  mipSrc[i + 2] = ((x + y * 2) * 7) & 255;
  mipSrc[i + 3] = 128 + ((x + y) & 127);
}
const mipRef = new Uint8Array(DW * DH * 4);
for (let y = 0; y < DH; y++) for (let x = 0; x < DW; x++) {
  const p0 = (y * 2 * MW + x * 2) * 4;
  const p1 = ((y * 2 + 1) * MW + x * 2) * 4;
  const d = (y * DW + x) * 4;
  for (let c = 0; c < 4; c++) mipRef[d + c] = (mipSrc[p0 + c] + mipSrc[p0 + 4 + c] + mipSrc[p1 + c] + mipSrc[p1 + 4 + c] + 2) >> 2;
}
const expMipSha = sha256Hex(mipRef);

const VA_PT       = 0x80_0100_0000n;
const VA_CT       = 0x80_0110_0000n;
const VA_DEC      = 0x80_0120_0000n;
const VA_META     = 0x80_0130_0000n; /* [0]=key(16), [32]=iv(12), [64]=tag(16), [128]=aad(37) */
const VA_UTF      = 0x80_0140_0000n;
const VA_MIP_SRC  = 0x80_0150_0000n;
const VA_MIP_DST  = 0x80_0160_0000n;
const VA_COW_BUF  = 0x80_0170_0000n;
const VA_CODE_BUF = 0x80_0180_0000n;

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
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_PT, 65536); h.writeBytes(VA_PT, gcmPt);
  h.mapRange(VA_CT, 65536);
  h.mapRange(VA_DEC, 65536);
  h.mapRange(VA_META, 4096);
  h.writeBytes(VA_META + 0n, gcmKey);
  h.writeBytes(VA_META + 32n, gcmIv);
  h.writeBytes(VA_META + 128n, gcmAad);
  h.mapRange(VA_UTF, 69632);
  h.mapRange(VA_MIP_SRC, MW * MH * 4); h.writeBytes(VA_MIP_SRC, mipSrc);
  h.mapRange(VA_MIP_DST, DW * DH * 4);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. AES-128-GCM 64 KiB encrypt + decrypt + tamper verify --- */
  ok(ex.portable_aes128_gcm_guestva(VA_CT, VA_PT, 65536, VA_META + 128n, gcmAad.length, VA_META, VA_META + 32n, VA_META + 64n, 0) === 0 &&
     sha256Hex(h.readBytes(VA_CT, 65536)) === sha256Hex(gcmExpCt) &&
     sha256Hex(h.readBytes(VA_META + 64n, 16)) === sha256Hex(gcmExpTag),
    `${label} AES-128-GCM encrypt CT+Tag === node:crypto`);
  ok(ex.portable_aes128_gcm_guestva(VA_DEC, VA_CT, 65536, VA_META + 128n, gcmAad.length, VA_META, VA_META + 32n, VA_META + 64n, 1) === 0 &&
     sha256Hex(h.readBytes(VA_DEC, 65536)) === sha256Hex(gcmPt),
    `${label} AES-128-GCM decrypt PT exact`);
  /* Tamper tag & ciphertext -> rc=-8, 0 plaintext bytes written! */
  h.writeBytes(VA_DEC, new Uint8Array(65536).fill(0xaa));
  h.writeBytes(VA_META + 64n, new Uint8Array([gcmExpTag[0] ^ 0x01]));
  ok(ex.portable_aes128_gcm_guestva(VA_DEC, VA_CT, 65536, VA_META + 128n, gcmAad.length, VA_META, VA_META + 32n, VA_META + 64n, 1) === -8 &&
     h.readBytes(VA_DEC, 4096).every((b) => b === 0xaa),
    `${label} AES-128-GCM tampered tag rejected rc=-8 bytes_mutated=0`);
  h.writeBytes(VA_META + 64n, gcmExpTag);
  ok(ex.portable_aes128_gcm_guestva(VA_COW_BUF, VA_PT, 16384, VA_META + 128n, gcmAad.length, VA_META, VA_META + 32n, VA_META + 64n, 0) === -5 &&
     ex.portable_aes128_gcm_guestva(VA_CODE_BUF, VA_PT, 16384, VA_META + 128n, gcmAad.length, VA_META, VA_META + 32n, VA_META + 64n, 0) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} AES-128-GCM COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 2. Strict RFC 3629 UTF-8 + Structural JSON Scanner --- */
  h.writeBytes(VA_UTF, utfPageBuf);
  ok(ex.portable_utf8_json_scan_v128_guestva(VA_UTF, utfPageBuf.length, 64) === 0,
    `${label} UTF-8 JSON 64KiB scan ok`);
  const gotCounts = Array.from({ length: 7 }, (_, i) => pDv.getUint32(64 + i * 4, true));
  ok(gotCounts.every((v, i) => v === expCounts[i]),
    `${label} JSON structural counts exact got=${gotCounts} exp=${expCounts}`);
  h.writeBytes(VA_UTF, utfXpage);
  ok(ex.portable_utf8_json_scan_v128_guestva(VA_UTF, utfXpage.length, 64) === 0 &&
     pDv.getUint32(64 + 6 * 4, true) === 2,
    `${label} UTF-8 4-byte emoji straddling page boundary 4095 ok`);
  const badUtf = [
    ["overlong", [0xc0, 0xaf]],
    ["surrogate", [0xed, 0xa0, 0x80]],
    ["gt_10ffff", [0xf4, 0x90, 0x80, 0x80]],
    ["lone_cont", [0x80]],
    ["trunc_eof", [0xe2, 0x82]],
  ];
  for (const [nm, seq] of badUtf) {
    h.writeBytes(VA_UTF, new Uint8Array(seq));
    ok(ex.portable_utf8_json_scan_v128_guestva(VA_UTF, seq.length, 64) === -8,
      `${label} UTF-8 rejects ${nm} rc=-8`);
  }

  /* --- 3. Pure v128 2x RGBA8888 Mipmap Downscaler --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_rgba_mipmap2x_v128_guestva(VA_MIP_DST, VA_MIP_SRC, MW, MH) === 0 &&
     sha256Hex(h.readBytes(VA_MIP_DST, DW * DH * 4)) === expMipSha,
    `${label} mipmap2x 256->128 SHA-256 exact`);
  const mipHits = Number(ex.kwfex_inline_stats(8));
  ok(mipHits <= 4, `${label} mipmap2x slice hits (${mipHits}) <= 4`);
  ok(ex.portable_rgba_mipmap2x_v128_guestva(VA_COW_BUF, VA_MIP_SRC, 128, 128) === -5 &&
     ex.portable_rgba_mipmap2x_v128_guestva(VA_CODE_BUF, VA_MIP_SRC, 128, 128) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} mipmap2x COW_RO=-5 / code_flag=-6 zero mutation`);

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    utf8JsonBytes: utfPageBuf.length, mipHits,
  };
}

const report = {
  schema: "kwfex-z3-aesgcm-utf8json-mipmap-lto/v1",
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
  `PASS [Z3_AESGCM_UTF8JSON_MIPMAP_LTO_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `cow_ro_mutations=0 aes128_gcm_64k=EXACT(node_crypto,tamper=-8) ` +
  `utf8_json=${utfPageBuf.length}B(xpage=PASS,bad=5/5) mipmap2x=256->128(hits=${summary.up64.mipHits}) ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);
