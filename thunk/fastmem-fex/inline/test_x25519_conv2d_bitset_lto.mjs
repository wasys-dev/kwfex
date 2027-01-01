#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_X25519_CONV2D_BITSET_LTO_CHECK:
 *   1. RFC 7748 X25519 Montgomery ladder ECDH (portable_x25519_guestva):
 *        Cross-checked bit-for-bit against official RFC 7748 Section 6.1 test
 *        vectors (basepoint u=9 + Alice/Bob shared secret) AND OpenSSL via
 *        node:crypto.diffieHellman('x25519'), plus COW_RO=-5 / code_flag=-6!
 *   2. SIMD v128 2D Separable 5-Tap Gaussian Blur (portable_gaussian5_rgba_v128_guestva):
 *        [1, 4, 6, 4, 1]/16 on 128x128 RGBA8888 (64 KiB, 16 pages) + odd 37x19
 *        surface via kwfex_gva_surf2d_cache_t, 0 extract_lane/replace_lane,
 *        exact byte parity vs JS oracle, hits <= 4, COW_RO=-5 / code_flag=-6!
 *   3. SIMD v128 64 KiB Bitmap Index Ops (portable_bitset_ops_v128_guestva):
 *        AND, OR, XOR, and fused AND+POPCOUNT directly on two 64 KiB
 *        (524,288-bit, 16-page) GuestVA bitsets with hits <= 4, exact parity
 *        vs JS reference, COW_RO=-5 / code_flag=-6!
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_x25519_conv2d_bitset_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const hexToU8 = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const u8ToHex = (u) => Buffer.from(u).toString("hex");

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 128n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 128, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.mem = new WebAssembly.Memory(opts);
    this.tlbR = 64n;
    this.tlbW = this.tlbR + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbW + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    const dv = new DataView(this.mem.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbR) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbW) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  mapRange(va, len, { lastPageFault = null, fillByte = 0 } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const dv = this.dv();
    const b = this.bytes();
    const startOff = this.nextFrame;
    this.nextFrame += BigInt(nPages * 4096);
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const off = startOff + BigInt(i * 4096);
      const isLast = i === nPages - 1;
      const cowRo = isLast && lastPageFault === "cow";
      const codeMarked = isLast && lastPageFault === "code";
      const fill = isLast && lastPageFault === "cow" ? 0x33 : (isLast && lastPageFault === "code" ? 0x44 : fillByte);
      b.fill(fill, Number(off), Number(off) + 4096);
      this.pages.set(pva, { off, write: !cowRo, cowRo, codeMarked });
      const vpn = pva >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - pva) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbR) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
      if (!cowRo) {
        dv.setBigUint64(Number(this.tlbW) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
      }
    }
  }
  writeBytes(va, data) {
    const b = this.bytes();
    for (let i = 0; i < data.length; i++) {
      const pva = (va + BigInt(i)) & ~PAGE_MASK;
      const p = this.pages.get(pva);
      assert.ok(p, `writeBytes unmapped ${pva.toString(16)}`);
      b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)] = data[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const pva = (va + BigInt(i)) & ~PAGE_MASK;
      const p = this.pages.get(pva);
      assert.ok(p, `readBytes unmapped ${pva.toString(16)}`);
      out[i] = b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)];
    }
    return out;
  }
  imports() {
    const fail = (name) => () => { throw new Error(`unexpected slow import ${name}`); };
    const getByte = (va) => {
      const p = this.pages.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
      if (!p) return null;
      return this.bytes()[Number(p.off) + Number(BigInt.asUintN(64, BigInt(va)) & PAGE_MASK)];
    };
    return {
      kwfex_guestva_backing: { mem: this.mem },
      kwfex_guestva: {
        load_u8: (va) => { const v = getByte(va); return v === null ? 0 : v; },
        load_u16: fail("load_u16"), load_u32: fail("load_u32"), load_u64: fail("load_u64"),
        store_u8: fail("store_u8"), store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => 0,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => 1,
        check_write: (va) => {
          const p = this.pages.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (!p) return 1;
          if (!p.write) return 2;
          if (p.cowRo) return 5;
          if (p.codeMarked) return 6;
          return 0;
        },
      },
    };
  }
}

/* --- 1. RFC 7748 Section 6.1 official X25519 vectors + node:crypto pair --- */
const ALICE_PRIV_HEX = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const ALICE_PUB_HEX  = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const BOB_PRIV_HEX   = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const BOB_PUB_HEX    = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const RFC_SHARED_HEX = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
const BASEPOINT_U9 = new Uint8Array(32);
BASEPOINT_U9[0] = 9;

const PKCS8_X25519_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_X25519_PREFIX  = Buffer.from("302a300506032b656e032100", "hex");
const kpA = generateKeyPairSync("x25519");
const kpB = generateKeyPairSync("x25519");
const rawPrivA = kpA.privateKey.export({ format: "der", type: "pkcs8" }).subarray(16);
const rawPubB  = kpB.publicKey.export({ format: "der", type: "spki" }).subarray(12);
const expNodeShared = diffieHellman({ privateKey: kpA.privateKey, publicKey: kpB.publicKey });
/* Verify RFC 7748 shared secret via Node OpenSSL too */
const rfcCheck = diffieHellman({
  privateKey: createPrivateKey({ key: Buffer.concat([PKCS8_X25519_PREFIX, Buffer.from(ALICE_PRIV_HEX, "hex")]), format: "der", type: "pkcs8" }),
  publicKey: createPublicKey({ key: Buffer.concat([SPKI_X25519_PREFIX, Buffer.from(BOB_PUB_HEX, "hex")]), format: "der", type: "spki" }),
});
assert.equal(rfcCheck.toString("hex"), RFC_SHARED_HEX, "sanity: node:crypto matches RFC 7748");

/* --- 2. JS Reference for 2D Separable 5-Tap Gaussian Blur [1,4,6,4,1]/16 --- */
function refGaussian5(src, w, h) {
  const rb = w * 4;
  const tmp = new Uint8Array(rb * h);
  const out = new Uint8Array(rb * h);
  const cl = (v, hi) => (v < 0 ? 0 : (v > hi ? hi : v));
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const x0 = cl(x - 2, w - 1), x1 = cl(x - 1, w - 1), x3 = cl(x + 1, w - 1), x4 = cl(x + 2, w - 1);
      for (let c = 0; c < 4; c++) {
        const s = src[(y * w + x0) * 4 + c] + 4 * src[(y * w + x1) * 4 + c]
                + 6 * src[(y * w + x) * 4 + c] + 4 * src[(y * w + x3) * 4 + c]
                + src[(y * w + x4) * 4 + c] + 8;
        tmp[(y * w + x) * 4 + c] = s >>> 4;
      }
    }
  }
  for (let y = 0; y < h; y++) {
    const r0 = cl(y - 2, h - 1) * rb, r1 = cl(y - 1, h - 1) * rb, r2 = y * rb;
    const r3 = cl(y + 1, h - 1) * rb, r4 = cl(y + 2, h - 1) * rb;
    for (let i = 0; i < rb; i++) {
      out[r2 + i] = (tmp[r0 + i] + 4 * tmp[r1 + i] + 6 * tmp[r2 + i] + 4 * tmp[r3 + i] + tmp[r4 + i] + 8) >>> 4;
    }
  }
  return out;
}

const g128Src = new Uint8Array(128 * 128 * 4);
{
  let s = 0x13579bdf >>> 0;
  for (let i = 0; i < g128Src.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    g128Src[i] = (s >>> 24) & 0xff;
  }
}
const expG128Sha = sha256Hex(refGaussian5(g128Src, 128, 128));
const g37Src = g128Src.subarray(0, 37 * 19 * 4);
const expG37Sha = sha256Hex(refGaussian5(g37Src, 37, 19));

/* --- 3. JS Reference for 64 KiB Bitmap Index Ops --- */
const BS_LEN = 65536;
const bsA = new Uint8Array(BS_LEN);
const bsB = new Uint8Array(BS_LEN);
const bsExpAnd = new Uint8Array(BS_LEN);
const bsExpOr  = new Uint8Array(BS_LEN);
const bsExpXor = new Uint8Array(BS_LEN);
let expAndPop = 0;
{
  let s1 = 0x2468ace0 >>> 0, s2 = 0xfdb97531 >>> 0;
  for (let i = 0; i < BS_LEN; i++) {
    s1 = (Math.imul(s1, 1103515245) + 12345) >>> 0;
    s2 = (Math.imul(s2, 1664525) + 1013904223) >>> 0;
    const a = (s1 >>> 16) & 0xff;
    const b = (s2 >>> 16) & 0xff;
    bsA[i] = a; bsB[i] = b;
    bsExpAnd[i] = a & b; bsExpOr[i] = a | b; bsExpXor[i] = a ^ b;
    let x = a & b;
    while (x) { x &= x - 1; expAndPop++; }
  }
}
const expAndSha = sha256Hex(bsExpAnd);
const expOrSha  = sha256Hex(bsExpOr);
const expXorSha = sha256Hex(bsExpXor);

const VA_X25519_OUT  = 0x80_0100_0000n;
const VA_X25519_SCAL = 0x80_0110_0000n;
const VA_X25519_PUB  = 0x80_0120_0000n;
const VA_GAUSS_SRC   = 0x80_0130_0000n;
const VA_GAUSS_DST   = 0x80_0140_0000n;
const VA_BS_A        = 0x80_0150_0000n;
const VA_BS_B        = 0x80_0160_0000n;
const VA_BS_DST      = 0x80_0170_0000n;
const VA_COW_BUF     = 0x80_0180_0000n;
const VA_CODE_BUF    = 0x80_0190_0000n;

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
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  h.mapRange(VA_X25519_OUT, 4096);
  h.mapRange(VA_X25519_SCAL, 4096);
  h.mapRange(VA_X25519_PUB, 4096);
  h.mapRange(VA_GAUSS_SRC, 65536); h.writeBytes(VA_GAUSS_SRC, g128Src);
  h.mapRange(VA_GAUSS_DST, 65536);
  h.mapRange(VA_BS_A, BS_LEN); h.writeBytes(VA_BS_A, bsA);
  h.mapRange(VA_BS_B, BS_LEN); h.writeBytes(VA_BS_B, bsB);
  h.mapRange(VA_BS_DST, BS_LEN);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. RFC 7748 X25519 ECDH --- */
  h.writeBytes(VA_X25519_SCAL, hexToU8(ALICE_PRIV_HEX));
  h.writeBytes(VA_X25519_PUB, BASEPOINT_U9);
  ok(ex.portable_x25519_guestva(VA_X25519_OUT, VA_X25519_SCAL, VA_X25519_PUB) === 0 &&
     u8ToHex(h.readBytes(VA_X25519_OUT, 32)) === ALICE_PUB_HEX,
    `${label} X25519 Alice pubkey === RFC 7748`);
  h.writeBytes(VA_X25519_PUB, hexToU8(BOB_PUB_HEX));
  ok(ex.portable_x25519_guestva(VA_X25519_OUT, VA_X25519_SCAL, VA_X25519_PUB) === 0 &&
     u8ToHex(h.readBytes(VA_X25519_OUT, 32)) === RFC_SHARED_HEX,
    `${label} X25519 Alice*Bob === RFC 7748 shared secret`);
  h.writeBytes(VA_X25519_SCAL, hexToU8(BOB_PRIV_HEX));
  h.writeBytes(VA_X25519_PUB, hexToU8(ALICE_PUB_HEX));
  ok(ex.portable_x25519_guestva(VA_X25519_OUT, VA_X25519_SCAL, VA_X25519_PUB) === 0 &&
     u8ToHex(h.readBytes(VA_X25519_OUT, 32)) === RFC_SHARED_HEX,
    `${label} X25519 Bob*Alice === RFC 7748 shared secret`);
  h.writeBytes(VA_X25519_SCAL, rawPrivA);
  h.writeBytes(VA_X25519_PUB, rawPubB);
  ok(ex.portable_x25519_guestva(VA_X25519_OUT, VA_X25519_SCAL, VA_X25519_PUB) === 0 &&
     u8ToHex(h.readBytes(VA_X25519_OUT, 32)) === expNodeShared.toString("hex"),
    `${label} X25519 random keypair === node:crypto.diffieHellman`);
  ok(ex.portable_x25519_guestva(VA_COW_BUF + 12288n, VA_X25519_SCAL, VA_X25519_PUB) === -5 &&
     ex.portable_x25519_guestva(VA_CODE_BUF + 12288n, VA_X25519_SCAL, VA_X25519_PUB) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} X25519 COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 2. 2D Separable 5-Tap Gaussian Blur --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_gaussian5_rgba_v128_guestva(VA_GAUSS_DST, VA_GAUSS_SRC, 128, 128) === 0 &&
     sha256Hex(h.readBytes(VA_GAUSS_DST, 65536)) === expG128Sha,
    `${label} gaussian5 128x128 RGBA8888 exact`);
  const gHits = Number(ex.kwfex_inline_stats(8));
  ok(gHits <= 4, `${label} gaussian5 128x128 slice hits (${gHits}) <= 4`);
  ok(ex.portable_gaussian5_rgba_v128_guestva(VA_GAUSS_DST, VA_GAUSS_SRC, 37, 19) === 0 &&
     sha256Hex(h.readBytes(VA_GAUSS_DST, 37 * 19 * 4)) === expG37Sha,
    `${label} gaussian5 odd 37x19 exact`);
  ok(ex.portable_gaussian5_rgba_v128_guestva(VA_COW_BUF, VA_GAUSS_SRC, 64, 64) === -5 &&
     ex.portable_gaussian5_rgba_v128_guestva(VA_CODE_BUF, VA_GAUSS_SRC, 64, 64) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} gaussian5 COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 3. 64 KiB Bitmap Index Ops (AND, OR, XOR, fused AND+POPCOUNT) --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bitset_ops_v128_guestva(VA_BS_DST, VA_BS_A, VA_BS_B, BS_LEN, 0) === 0 &&
     sha256Hex(h.readBytes(VA_BS_DST, BS_LEN)) === expAndSha,
    `${label} bitset 64K AND exact`);
  const bsAndHits = Number(ex.kwfex_inline_stats(8));
  ok(bsAndHits <= 4, `${label} bitset 64K AND slice hits (${bsAndHits}) <= 4`);
  ok(ex.portable_bitset_ops_v128_guestva(VA_BS_DST, VA_BS_A, VA_BS_B, BS_LEN, 1) === 0 &&
     sha256Hex(h.readBytes(VA_BS_DST, BS_LEN)) === expOrSha,
    `${label} bitset 64K OR exact`);
  ok(ex.portable_bitset_ops_v128_guestva(VA_BS_DST, VA_BS_A, VA_BS_B, BS_LEN, 2) === 0 &&
     sha256Hex(h.readBytes(VA_BS_DST, BS_LEN)) === expXorSha,
    `${label} bitset 64K XOR exact`);
  ex.kwfex_inline_reset_stats();
  const gotPop = ex.portable_bitset_ops_v128_guestva(0n, VA_BS_A, VA_BS_B, BS_LEN, 3);
  const bsPopHits = Number(ex.kwfex_inline_stats(8));
  ok(gotPop === expAndPop, `${label} bitset 64K fused AND+POPCNT (${gotPop} === ${expAndPop})`);
  ok(bsPopHits <= 4, `${label} bitset 64K AND+POPCNT slice hits (${bsPopHits}) <= 4`);
  ok(ex.portable_bitset_ops_v128_guestva(VA_COW_BUF, VA_BS_A, VA_BS_B, 16384, 0) === -5 &&
     ex.portable_bitset_ops_v128_guestva(VA_CODE_BUF, VA_BS_A, VA_BS_B, 16384, 0) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} bitset COW_RO=-5 / code_flag=-6 zero mutation`);

  summary[label] = {
    ok: true,
    x25519: "RFC7748+node_crypto_EXACT",
    gaussian5Hits: gHits,
    bitsetAndHits: bsAndHits,
    bitsetPopHits: bsPopHits,
    bitsetAndPop: gotPop,
  };
}

const report = {
  schema: "kwfex-z3-x25519-conv2d-bitset-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_X25519_CONV2D_BITSET_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared x25519=RFC7748+EXACT gauss5_128x128(hits=${summary.up64.gaussian5Hits}) bitset64k(and_hits=${summary.up64.bitsetAndHits},pop_hits=${summary.up64.bitsetPopHits},pop=${expAndPop}) imports=12`);
