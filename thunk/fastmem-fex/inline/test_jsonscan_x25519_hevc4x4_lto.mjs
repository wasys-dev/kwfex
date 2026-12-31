#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_JSONSCAN_X25519_HEVC4X4_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_x25519_batch_guestva:
 *        RFC 7748 X25519 batched scalar multiplication across multi-page
 *        GuestVA (160 x 32 B = 5120 B), verified bit-exact against official
 *        RFC 7748 §6.1 Alice/Bob/Shared vectors AND node:crypto.diffieHellman,
 *        contig (hits <= 3) & 100% fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   2. portable_simdjson_index_v128_guestva:
 *        simdjson-style Stage-1 UTF-8 validator + structural token byte-offset
 *        indexer ({ } [ ] : , outside strings with \" and \\ escape handling)
 *        over 64 KiB GuestVA JSON payload using wasm_i8x16_bitmask, exact match
 *        vs JS ref, rejects invalid UTF-8 / control bytes (-2), hits <= 3
 *        contig & 100% fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   3. portable_hevc_idst4_idct8_v128_guestva:
 *        Official ITU-T H.265 §8.6.4 4x4 DST-VII (mode=0) + 8x8 DCT-II (mode=1)
 *        integer inverse transforms (128x128 i16 = 32 KiB, v128 i32x4 SIMD),
 *        bit-exact vs JS matrix ref, hits <= 2 contig & 100% fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, diffieHellman } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_jsonscan_x25519_hevc4x4_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const rawConsumer = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 192n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 192, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.mem = new WebAssembly.Memory(opts);
    this.tlbR = 64n;
    this.tlbW = this.tlbR + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbW + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastSt = 0;
    this.loadU8Calls = 0;
    this.stores = 0;
    const dv = new DataView(this.mem.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbR) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbW) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  mapRange(va, len, { lastPageFault = null, fillByte = 0, fragmented = false } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const dv = this.dv();
    const b = this.bytes();
    const startOff = this.nextFrame;
    const stride = fragmented ? 2 : 1;
    this.nextFrame += BigInt(nPages * stride * 4096);
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const physIdx = fragmented ? ((nPages - 1 - i) * stride) : i;
      const off = startOff + BigInt(physIdx * 4096);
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
    return {
      kwfex_guestva_backing: { mem: this.mem },
      kwfex_guestva: {
        load_u8: (va) => {
          this.loadU8Calls++;
          const p = this.pages.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (!p) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(p.off) + Number(BigInt.asUintN(64, BigInt(va)) & PAGE_MASK)];
        },
        load_u16: fail("load_u16"), load_u32: fail("load_u32"), load_u64: fail("load_u64"),
        store_u8: () => { this.stores++; throw new Error("unexpected slow store_u8"); },
        store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => 1,
      },
    };
  }
}

/* 1. RFC 7748 X25519 batch (160 x 32 B = 5120 B, crosses 4096 B page boundary) */
const X_COUNT = 160;
const X_BYTES = X_COUNT * 32;
const PKCS8_X25519_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_X25519_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const nodeX25519 = (priv32, pub32) => diffieHellman({
  privateKey: createPrivateKey({ key: Buffer.concat([PKCS8_X25519_PREFIX, priv32]), format: "der", type: "pkcs8" }),
  publicKey: createPublicKey({ key: Buffer.concat([SPKI_X25519_PREFIX, pub32]), format: "der", type: "spki" }),
});
const ALICE_PRIV = Buffer.from("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "hex");
const ALICE_PUB  = Buffer.from("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", "hex");
const BOB_PRIV   = Buffer.from("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "hex");
const BOB_PUB    = Buffer.from("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", "hex");
const SHARED_EXP = Buffer.from("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", "hex");
const BASE_9 = Buffer.alloc(32); BASE_9[0] = 9;

const xScalars = Buffer.alloc(X_BYTES);
const xPoints = Buffer.alloc(X_BYTES);
const xExp = Buffer.alloc(X_BYTES);
{
  let s = 0x25519202 >>> 0;
  const rnd32 = () => {
    const o = Buffer.alloc(32);
    for (let i = 0; i < 32; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; o[i] = (s >>> 24) & 0xff; }
    return o;
  };
  for (let i = 0; i < X_COUNT; i++) {
    let sc, pt, ex;
    if (i === 0) { sc = ALICE_PRIV; pt = BASE_9; ex = ALICE_PUB; }
    else if (i === 1) { sc = BOB_PRIV; pt = BASE_9; ex = BOB_PUB; }
    else if (i === 2) { sc = ALICE_PRIV; pt = BOB_PUB; ex = SHARED_EXP; }
    else if (i === 3) { sc = BOB_PRIV; pt = ALICE_PUB; ex = SHARED_EXP; }
    else {
      sc = rnd32();
      pt = i % 2 === 0 ? BASE_9 : nodeX25519(rnd32(), BASE_9);
      ex = nodeX25519(sc, pt);
    }
    sc.copy(xScalars, i * 32);
    pt.copy(xPoints, i * 32);
    ex.copy(xExp, i * 32);
  }
}
const xExpSha = sha256Hex(xExp);

/* 2. 64 KiB UTF-8 JSON structural token indexer reference */
const jsonBuf = (() => {
  const parts = ['{"items":['];
  let len = parts[0].length;
  let idx = 0;
  while (len < 65000) {
    const comma = idx > 0 ? "," : "";
    /* Mix nested structures, escaped quotes \" and \\, and valid 2/3/4-byte UTF-8 */
    const item = `${comma}{"id":${idx},"msg":"hi \\"q${idx}\\" \\\\ café 日本語 😀","arr":[${idx & 7},${(idx * 3) & 15},true,null]}`;
    const bl = Buffer.byteLength(item, "utf8");
    if (len + bl + 2 > 65536) break;
    parts.push(item);
    len += bl;
    idx++;
  }
  parts.push("]}");
  const raw = Buffer.from(parts.join(""), "utf8");
  const pad = Buffer.alloc(65536, 0x20);
  raw.copy(pad, 0);
  return pad;
})();
const jsonOffExp = (() => {
  const offs = [];
  let inStr = false, esc = false;
  for (let i = 0; i < jsonBuf.length; i++) {
    const b = jsonBuf[i];
    if (inStr) {
      if (esc) esc = false;
      else if (b === 0x5c) esc = true;
      else if (b === 0x22) inStr = false;
    } else if (b === 0x22) {
      inStr = true;
    } else if (b === 0x7b || b === 0x7d || b === 0x5b || b === 0x5d || b === 0x3a || b === 0x2c) {
      offs.push(i);
    }
  }
  const out = new Uint32Array(offs);
  return { count: offs.length, bytes: new Uint8Array(out.buffer), sha: sha256Hex(new Uint8Array(out.buffer)) };
})();
const badUtf8Buf = Buffer.from('{"bad":"\xc0\xaf"}', "latin1");
const badCtrlBuf = Buffer.from('{"bad":"a\x07b"}', "utf8");

/* 3. ITU-T H.265 §8.6.4 4x4 DST-VII + 8x8 DCT-II reference (128x128 i16 = 32 KiB) */
const HEVC_N = 128;
const T4 = [
  [29,  55,  74,  84],
  [74,  74,   0, -74],
  [84, -29, -74,  55],
  [55, -84,  74, -29],
];
const T8 = [
  [64,  64,  64,  64,  64,  64,  64,  64],
  [89,  75,  50,  18, -18, -50, -75, -89],
  [83,  36, -36, -83, -83, -36,  36,  83],
  [75, -18, -89, -50,  50,  89,  18, -75],
  [64, -64, -64,  64,  64, -64, -64,  64],
  [50, -89,  18,  75, -75, -18,  89, -50],
  [36, -83,  83, -36, -36,  83, -83,  36],
  [18, -50,  75, -89,  89, -75,  50, -18],
];
const clipI16 = (v) => (v < -32768 ? -32768 : v > 32767 ? 32767 : v);
const hevcSrc = new Int16Array(HEVC_N * HEVC_N);
{
  let s = 0x26502027 >>> 0;
  for (let i = 0; i < hevcSrc.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    hevcSrc[i] = ((s >>> 21) & 0x7ff) - 1024;
  }
}
function refHevc(src, w, h, T) {
  const N = T.length;
  const out = new Int16Array(w * h);
  const tmp = new Int16Array(N * N);
  for (let by = 0; by < h; by += N) {
    for (let bx = 0; bx < w; bx += N) {
      for (let r = 0; r < N; r++) {
        for (let c = 0; c < N; c++) {
          let sum = 64;
          for (let k = 0; k < N; k++) sum += T[k][r] * src[(by + k) * w + bx + c];
          tmp[r * N + c] = clipI16(sum >> 7);
        }
      }
      for (let r = 0; r < N; r++) {
        for (let c = 0; c < N; c++) {
          let sum = 2048;
          for (let k = 0; k < N; k++) sum += tmp[r * N + k] * T[k][c];
          out[(by + r) * w + bx + c] = clipI16(sum >> 12);
        }
      }
    }
  }
  return sha256Hex(new Uint8Array(out.buffer));
}
const hevc4Sha = refHevc(hevcSrc, HEVC_N, HEVC_N, T4);
const hevc8Sha = refHevc(hevcSrc, HEVC_N, HEVC_N, T8);

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 192, backing_max_pages: 384 }, true, true, 384],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 192, backing_max_pages: 384 }, false, true, 384],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  const VA_XS    = 0x80_0400_0000n;
  const VA_XP    = 0x80_0410_0000n;
  const VA_XPF   = 0x80_0420_0000n;
  const VA_XO    = 0x80_0430_0000n;
  const VA_JS    = 0x80_0440_0000n;
  const VA_JSF   = 0x80_0460_0000n;
  const VA_JB    = 0x80_0480_0000n;
  const VA_JOFF  = 0x80_0490_0000n;
  const VA_JCNT  = 0x80_04c0_0000n;
  const VA_HS    = 0x80_04d0_0000n;
  const VA_HF    = 0x80_04f0_0000n;
  const VA_HD    = 0x80_0510_0000n;
  const VA_COW   = 0x80_0530_0000n;
  const VA_CODE  = 0x80_0540_0000n;

  h.mapRange(VA_XS, 8192); h.writeBytes(VA_XS, xScalars);
  h.mapRange(VA_XP, 8192); h.writeBytes(VA_XP, xPoints);
  h.mapRange(VA_XPF, 8192, { fragmented: true }); h.writeBytes(VA_XPF, xPoints);
  h.mapRange(VA_XO, 8192);
  h.mapRange(VA_JS, 65536); h.writeBytes(VA_JS, jsonBuf);
  h.mapRange(VA_JSF, 65536, { fragmented: true }); h.writeBytes(VA_JSF, jsonBuf);
  h.mapRange(VA_JB, 4096);
  const offBufBytes = Math.ceil((jsonOffExp.count + 16) * 4 / 4096) * 4096;
  h.mapRange(VA_JOFF, offBufBytes);
  h.mapRange(VA_JCNT, 4096);
  h.mapRange(VA_HS, HEVC_N * HEVC_N * 2); h.writeBytes(VA_HS, new Uint8Array(hevcSrc.buffer));
  h.mapRange(VA_HF, HEVC_N * HEVC_N * 2, { fragmented: true }); h.writeBytes(VA_HF, new Uint8Array(hevcSrc.buffer));
  h.mapRange(VA_HD, HEVC_N * HEVC_N * 2);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. X25519 batch (160 keys, RFC 7748 §6.1 + node:crypto.diffieHellman) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_x25519_batch_guestva(VA_XO, VA_XS, VA_XP, X_COUNT) === 0 &&
     sha256Hex(h.readBytes(VA_XO, X_BYTES)) === xExpSha,
    `${label} x25519 batch 160x32B exact (RFC 7748 + node:crypto)`);
  const xHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(xHits <= 3 && h.loadU8Calls === 0 && h.stores === 0, `${label} x25519 batch hits=${xHits} <= 3`);
  ok(ex.portable_x25519_batch_guestva(VA_XO, VA_XS, VA_XPF, X_COUNT) === 0 &&
     sha256Hex(h.readBytes(VA_XO, X_BYTES)) === xExpSha,
    `${label} x25519 batch fragmented exact`);
  ok(ex.portable_x25519_batch_guestva(VA_COW + 12288n, VA_XS, VA_XP, 4) === -5 &&
     ex.portable_x25519_batch_guestva(VA_CODE + 12288n, VA_XS, VA_XP, 4) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} x25519 batch COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. simdjson Stage-1 UTF-8 + structural byte-offset indexer */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_simdjson_index_v128_guestva(VA_JOFF, jsonOffExp.count + 16, VA_JS, 65536, VA_JCNT) === 0,
    `${label} simdjson index ok`);
  const jHits = Number(ex.kwfex_inline_stats(PS_H));
  const jCnt = new DataView(h.readBytes(VA_JCNT, 4).buffer).getUint32(0, true);
  ok(jCnt === jsonOffExp.count &&
     sha256Hex(h.readBytes(VA_JOFF, jCnt * 4)) === jsonOffExp.sha,
    `${label} simdjson index tokens=${jCnt} exact`);
  ok(jHits <= 3 && h.loadU8Calls === 0 && h.stores === 0, `${label} simdjson hits=${jHits} <= 3`);
  ok(ex.portable_simdjson_index_v128_guestva(VA_JOFF, jsonOffExp.count + 16, VA_JSF, 65536, VA_JCNT) === 0 &&
     sha256Hex(h.readBytes(VA_JOFF, jCnt * 4)) === jsonOffExp.sha,
    `${label} simdjson fragmented exact`);
  h.writeBytes(VA_JB, badUtf8Buf);
  ok(ex.portable_simdjson_index_v128_guestva(VA_JOFF, 64, VA_JB, badUtf8Buf.length, VA_JCNT) === -2,
    `${label} simdjson rejects invalid UTF-8`);
  h.writeBytes(VA_JB, badCtrlBuf);
  ok(ex.portable_simdjson_index_v128_guestva(VA_JOFF, 64, VA_JB, badCtrlBuf.length, VA_JCNT) === -2,
    `${label} simdjson rejects unescaped control char in string`);
  ok(ex.portable_simdjson_index_v128_guestva(VA_COW, 4096, VA_JS, 128, VA_JCNT) === -5 &&
     ex.portable_simdjson_index_v128_guestva(VA_CODE, 4096, VA_JS, 128, VA_JCNT) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} simdjson COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. HEVC 4x4 DST-VII + 8x8 DCT-II inverse transforms (128x128 i16 = 32 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_hevc_idst4_idct8_v128_guestva(VA_HD, VA_HS, HEVC_N, HEVC_N, 0) === 0 &&
     sha256Hex(h.readBytes(VA_HD, HEVC_N * HEVC_N * 2)) === hevc4Sha,
    `${label} hevc 4x4 DST-VII exact`);
  const h4Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(h4Hits <= 2 && h.loadU8Calls === 0, `${label} hevc 4x4 hits=${h4Hits} <= 2`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_hevc_idst4_idct8_v128_guestva(VA_HD, VA_HS, HEVC_N, HEVC_N, 1) === 0 &&
     sha256Hex(h.readBytes(VA_HD, HEVC_N * HEVC_N * 2)) === hevc8Sha,
    `${label} hevc 8x8 DCT-II exact`);
  const h8Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(h8Hits <= 2 && h.loadU8Calls === 0, `${label} hevc 8x8 hits=${h8Hits} <= 2`);
  ok(ex.portable_hevc_idst4_idct8_v128_guestva(VA_HD, VA_HF, HEVC_N, HEVC_N, 1) === 0 &&
     sha256Hex(h.readBytes(VA_HD, HEVC_N * HEVC_N * 2)) === hevc8Sha,
    `${label} hevc 8x8 fragmented exact`);
  ok(ex.portable_hevc_idst4_idct8_v128_guestva(VA_COW, VA_HS, 64, 128, 0) === -5 &&
     ex.portable_hevc_idst4_idct8_v128_guestva(VA_CODE, VA_HS, 64, 128, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} hevc COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, xHits, jHits, jCnt, h4Hits, h8Hits };
}

const report = {
  schema: "kwfex-z3-jsonscan-x25519-hevc4x4-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_JSONSCAN_X25519_HEVC4X4_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared x25519_batch_160(hits=${summary.up64.xHits}) simdjson_64k(tokens=${summary.up64.jCnt},hits=${summary.up64.jHits}) hevc_128(4x4=${summary.up64.h4Hits},8x8=${summary.up64.h8Hits}) imports=12`);
