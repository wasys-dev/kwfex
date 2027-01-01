#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_CHACHA20_BASE64_MEMMEM_LTO_CHECK:
 *   1. RFC 8439 ChaCha20-Poly1305 AEAD (portable_chacha20_poly1305_guestva):
 *        64 KiB + AAD encrypt & decrypt cross-checked bit-for-bit against
 *        node:crypto.createCipheriv('chacha20-poly1305'), verify-before-write
 *        tamper rejection (rc=-8, 0 plaintext bytes written), COW_RO=-5 /
 *        code_flag=-6 zero-mutation.
 *   2. RFC 4648 Base64 Encode & Strict Decode (portable_base64_v128_guestva):
 *        49,152 B <-> 65,536 B exact vs Buffer.toString/from('base64') +
 *        rejects invalid alphabet, bad padding, non-zero pad bits (rc=-8,
 *        0 bytes mutated!).
 *   3. SIMD i8x16 Multi-Page Substring Search (portable_memmem_v128_guestva):
 *        64 KiB haystack, needles straddling page boundary 4095, short (1..4 B)
 *        & long (16..32 B), and not-found (-1), exact parity vs Buffer.indexOf.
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
  console.error("usage: test_chacha20_base64_memmem_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* --- 1. ChaCha20-Poly1305 64 KiB + AAD oracle --- */
const ccKey = Buffer.from("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", "hex");
const ccNonce = Buffer.from("070000004041424344454647", "hex");
const ccAad = Buffer.from("kwfex-z3-chacha20-poly1305-aad-29b!");
const ccPt = Buffer.alloc(65536);
for (let i = 0; i < ccPt.length; i++) ccPt[i] = (i * 73 + (i >> 4) * 29 + 11) & 0xff;
const ccCipher = createCipheriv("chacha20-poly1305", ccKey, ccNonce, { authTagLength: 16 });
ccCipher.setAAD(ccAad);
const ccExpCt = Buffer.concat([ccCipher.update(ccPt), ccCipher.final()]);
const ccExpTag = ccCipher.getAuthTag();

/* --- 2. Base64 49,152 B <-> 65,536 B --- */
const b64Raw = Buffer.alloc(49152);
for (let i = 0; i < b64Raw.length; i++) b64Raw[i] = (i * 151 + 17) & 0xff;
const b64EncExp = Buffer.from(b64Raw.toString("base64"), "ascii");
assert.equal(b64EncExp.length, 65536);

/* --- 3. 64 KiB haystack + page-boundary-crossing needles --- */
const hay = Buffer.alloc(65536, 0x61);
for (let i = 0; i < hay.length; i++) hay[i] = 0x41 + (i % 24); /* A..X (no 'Y' or 'Z') */
const needles = [
  ["short1", Buffer.from("Y", "ascii"), 12345],
  ["short4", Buffer.from("Z9$!", "ascii"), 50000],
  ["xpage12", Buffer.from("Z_XPAGE_END!", "ascii"), 4090], /* straddles 4095! */
  ["long24", Buffer.from("ZZ_LONG_NEEDLE_24_BYTES!", "ascii"), 32756],
];
for (const [, ndl, off] of needles) hay.set(ndl, off);
const absentNeedle = Buffer.from("Z_NOT_PRESENT_IN_HAY", "ascii");

const VA_PT       = 0x80_0100_0000n;
const VA_CT       = 0x80_0110_0000n;
const VA_DEC      = 0x80_0120_0000n;
const VA_META     = 0x80_0130_0000n;
const VA_B64_RAW  = 0x80_0140_0000n;
const VA_B64_ENC  = 0x80_0150_0000n;
const VA_B64_DEC  = 0x80_0160_0000n;
const VA_HAY      = 0x80_0170_0000n;
const VA_NDL      = 0x80_0180_0000n;
const VA_COW_BUF  = 0x80_0190_0000n;
const VA_CODE_BUF = 0x80_01a0_0000n;

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 160, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 160, backing_max_pages: 256 }, false, true, 256],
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

  h.mapRange(VA_PT, 65536); h.writeBytes(VA_PT, ccPt);
  h.mapRange(VA_CT, 65536);
  h.mapRange(VA_DEC, 65536);
  h.mapRange(VA_META, 4096);
  h.writeBytes(VA_META + 0n, ccKey);
  h.writeBytes(VA_META + 32n, ccNonce);
  h.writeBytes(VA_META + 128n, ccAad);
  h.mapRange(VA_B64_RAW, 49152); h.writeBytes(VA_B64_RAW, b64Raw);
  h.mapRange(VA_B64_ENC, 65536);
  h.mapRange(VA_B64_DEC, 49152);
  h.mapRange(VA_HAY, 65536); h.writeBytes(VA_HAY, hay);
  h.mapRange(VA_NDL, 4096);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. ChaCha20-Poly1305 AEAD --- */
  ok(ex.portable_chacha20_poly1305_guestva(VA_CT, VA_PT, 65536, VA_META + 128n, ccAad.length, VA_META, VA_META + 32n, VA_META + 64n, 0) === 0 &&
     sha256Hex(h.readBytes(VA_CT, 65536)) === sha256Hex(ccExpCt) &&
     sha256Hex(h.readBytes(VA_META + 64n, 16)) === sha256Hex(ccExpTag),
    `${label} ChaCha20-Poly1305 encrypt CT+Tag === node:crypto`);
  ok(ex.portable_chacha20_poly1305_guestva(VA_DEC, VA_CT, 65536, VA_META + 128n, ccAad.length, VA_META, VA_META + 32n, VA_META + 64n, 1) === 0 &&
     sha256Hex(h.readBytes(VA_DEC, 65536)) === sha256Hex(ccPt),
    `${label} ChaCha20-Poly1305 decrypt PT exact`);
  h.writeBytes(VA_DEC, new Uint8Array(65536).fill(0x55));
  h.writeBytes(VA_META + 64n, new Uint8Array([ccExpTag[0] ^ 0x80]));
  ok(ex.portable_chacha20_poly1305_guestva(VA_DEC, VA_CT, 65536, VA_META + 128n, ccAad.length, VA_META, VA_META + 32n, VA_META + 64n, 1) === -8 &&
     h.readBytes(VA_DEC, 4096).every((b) => b === 0x55),
    `${label} ChaCha20-Poly1305 tamper rejected rc=-8 bytes_mutated=0`);
  h.writeBytes(VA_META + 64n, ccExpTag);
  ok(ex.portable_chacha20_poly1305_guestva(VA_COW_BUF, VA_PT, 16384, VA_META + 128n, ccAad.length, VA_META, VA_META + 32n, VA_META + 64n, 0) === -5 &&
     ex.portable_chacha20_poly1305_guestva(VA_CODE_BUF, VA_PT, 16384, VA_META + 128n, ccAad.length, VA_META, VA_META + 32n, VA_META + 64n, 0) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} ChaCha20-Poly1305 COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 2. Base64 encode & strict decode --- */
  ok(ex.portable_base64_v128_guestva(VA_B64_ENC, 65536, VA_B64_RAW, 49152, 0, 64) === 0 &&
     pDv.getInt32(64, true) === 65536 &&
     sha256Hex(h.readBytes(VA_B64_ENC, 65536)) === sha256Hex(b64EncExp),
    `${label} Base64 encode 49152->65536 exact`);
  ok(ex.portable_base64_v128_guestva(VA_B64_DEC, 49152, VA_B64_ENC, 65536, 1, 64) === 0 &&
     pDv.getInt32(64, true) === 49152 &&
     sha256Hex(h.readBytes(VA_B64_DEC, 49152)) === sha256Hex(b64Raw),
    `${label} Base64 strict decode 65536->49152 exact`);
  h.writeBytes(VA_B64_DEC, new Uint8Array(4096).fill(0x77));
  for (const [nm, bad] of [["bad_char", "AB!D"], ["bad_pad", "A=CD"], ["nonzero_pad", "AB=="], ["bad_len", "ABC"]]) {
    h.writeBytes(VA_NDL, Buffer.from(bad, "ascii"));
    ok(ex.portable_base64_v128_guestva(VA_B64_DEC, 64, VA_NDL, bad.length, 1, 64) === -8 &&
       h.readBytes(VA_B64_DEC, 64).every((b) => b === 0x77),
      `${label} Base64 rejects ${nm} rc=-8 bytes_mutated=0`);
  }

  /* --- 3. SIMD memmem (incl. page-boundary-crossing needle) --- */
  for (const [nm, ndl, expOff] of needles) {
    h.writeBytes(VA_NDL, ndl);
    ok(ex.portable_memmem_v128_guestva(VA_HAY, hay.length, VA_NDL, ndl.length, 64) === 0 &&
       pDv.getInt32(64, true) === expOff &&
       hay.indexOf(ndl) === expOff,
      `${label} memmem ${nm} offset=${expOff} exact`);
  }
  h.writeBytes(VA_NDL, absentNeedle);
  ok(ex.portable_memmem_v128_guestva(VA_HAY, hay.length, VA_NDL, absentNeedle.length, 64) === 0 &&
     pDv.getInt32(64, true) === -1,
    `${label} memmem absent -> -1`);

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
}

const report = {
  schema: "kwfex-z3-chacha20-base64-memmem-lto/v1",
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
  `PASS [Z3_CHACHA20_BASE64_MEMMEM_LTO_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `cow_ro_mutations=0 chacha20_poly1305_64k=EXACT(node_crypto,tamper=-8) ` +
  `base64_64k=EXACT(strict_bad=4/4) memmem_64k=EXACT(xpage=4090,absent=-1) ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);
