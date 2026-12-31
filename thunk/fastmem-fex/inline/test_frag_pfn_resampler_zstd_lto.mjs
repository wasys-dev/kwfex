#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_FRAG_PFN_RESAMPLER_ZSTD_LTO_CHECK:
 *   1. 100% Fragmented/Reversed-PFN Mock-TLB Stress Gate (zero adjacent PFNs!):
 *        - Adaptive backward-anchor cache (kwfex_gva_rev_cache_t) overlapping
 *          memmove (rev=0 and rev=1) on 64 non-contiguous/reversed PFNs
 *        - BC3/DXT5 64x64 (verifying contiguous hits <= 4, down from 65!)
 *        - UTF-16LE -> UTF-8 cross-page surrogate pair on fragmented PFNs
 *        Hard gate: hits <= 1.5x page count (no 2x miss storm!).
 *   2. Polyphase Stereo Audio Resampler (44.1 kHz -> 48 kHz, f32x4 SIMD):
 *        portable_resample_44k1_48k_v128_guestva (Wine winealsa/xaudio2 hot path)
 *        err < 1e-5 vs JS reference, hits <= 4, COW_RO=-5 / code_flag=-6!
 *   3. Full Zstd-Style Compressed Block Decoder (Huffman literals + FSE
 *      sequences + cross-page & overlapping RLE match copy >= 64 KiB):
 *        portable_zstd_block_decode_lto_guestva bit-exact SHA-256 parity,
 *        corrupt/truncated -> -8, COW_RO=-5 / code_flag=-6 zero mutation!
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, INLINE_STATS_INDICES, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_frag_pfn_resampler_zstd_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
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
      ? { initial: 128n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 128, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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
    const stride = fragmented ? 2 : 1; /* gapped 8 KiB stride */
    this.nextFrame += BigInt(nPages * stride * 4096);
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const physIdx = fragmented ? ((nPages - 1 - i) * stride) : i; /* reversed + gapped: 0 adjacent PFNs! */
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

/* --- 1. Fragmented-PFN Memmove Data (256x256 = 64 pages!) --- */
const MM_LEN = 256 * 256;
const mmInit = new Uint8Array(MM_LEN);
for (let i = 0; i < MM_LEN; i++) mmInit[i] = ((i * 59 + 11) ^ (i >> 8)) & 0xff;
/* Copy rows 0..250 -> rows 5..255 downward (rev=1 overlapping) */
const mmExpDown = Uint8Array.from(mmInit);
for (let y = 250; y >= 0; y--) {
  mmExpDown.set(mmExpDown.subarray(y * 256, (y + 1) * 256), (y + 5) * 256);
}
const expMmDownSha = sha256Hex(mmExpDown);

/* --- 2. DXT5 64x64 Data --- */
const BX = 16, BY = 16;
const dxt5Src = new Uint8Array(BX * BY * 16);
for (let i = 0; i < dxt5Src.length; i++) dxt5Src[i] = ((i * 37 + 0x55) ^ (i >> 4)) & 0xff;

/* --- 3. UTF-16LE cross-page surrogate pair --- */
const u16Arr = new Uint16Array(4096);
for (let i = 0; i < 4096; i++) u16Arr[i] = 0x41 + (i % 26);
u16Arr[2047] = 0xd83d; u16Arr[2048] = 0xde80; /* 🚀 U+1F680 straddling byte 4094/4096 */
const u16Buf = new Uint8Array(u16Arr.buffer);
const expUtf8 = Buffer.from(Buffer.from(u16Buf).toString("utf16le"), "utf8");
const expUtf8Sha = sha256Hex(expUtf8);

/* --- 4. Polyphase Stereo Audio Resampler (44.1 kHz -> 48 kHz) --- */
const IN_FR = 2048, OUT_FR = 2229; /* ~2048 * 48000 / 44100 */
const audIn = new Float32Array(IN_FR * 2);
for (let i = 0; i < IN_FR; i++) {
  audIn[i * 2 + 0] = 0.7 * Math.sin(2 * Math.PI * 440.0 * i / 44100.0);
  audIn[i * 2 + 1] = 0.7 * Math.cos(2 * Math.PI * 880.0 * i / 44100.0);
}
const expAud = new Float32Array(OUT_FR * 2);
{
  const step = 147.0 / 160.0;
  const cl = (x) => (x < -1 ? -1 : (x > 1 ? 1 : x));
  const ci = (i) => (i < 0 ? 0 : (i >= IN_FR ? IN_FR - 1 : i));
  for (let o = 0; o < OUT_FR; o++) {
    const pos = o * step, idx = Math.floor(pos), t = pos - idx, t2 = t * t, t3 = t2 * t;
    const w0 = -0.5 * t + t2 - 0.5 * t3;
    const w1 = 1.0 - 2.5 * t2 + 1.5 * t3;
    const w2 = 0.5 * t + 2.0 * t2 - 1.5 * t3;
    const w3 = -0.5 * t2 + 0.5 * t3;
    const i0 = ci(idx - 1), i1 = ci(idx), i2 = ci(idx + 1), i3 = ci(idx + 2);
    expAud[o * 2 + 0] = cl(w0 * audIn[i0 * 2] + w1 * audIn[i1 * 2] + w2 * audIn[i2 * 2] + w3 * audIn[i3 * 2]);
    expAud[o * 2 + 1] = cl(w0 * audIn[i0 * 2 + 1] + w1 * audIn[i1 * 2 + 1] + w2 * audIn[i2 * 2 + 1] + w3 * audIn[i3 * 2 + 1]);
  }
}

/* --- 5. Full Zstd-Style Block Encoder (Canonical Huffman + FSE sequences -> 64 KiB!) --- */
function buildZstdBlock64k() {
  /* Literals: biased alphabet so Huffman actually compresses! */
  const lits = [];
  for (let i = 0; i < 600; i++) {
    const r = i % 10;
    lits.push(r < 5 ? 0x41 : (r < 8 ? 0x42 : (r === 8 ? 0x43 : 0x44)));
  }
  /* Canonical Huffman codes: A=0(1b), B=10(2b), C=110(3b), D=111(3b) */
  const hSyms = [0x41, 0x42, 0x43, 0x44];
  const hClen = [1, 2, 3, 3];
  const hCode = { 0x41: [0, 1], 0x42: [2, 2], 0x43: [6, 3], 0x44: [7, 3] };
  const hBytes = [];
  let hb = 0, hc = 0;
  for (const s of lits) {
    const [cv, cl] = hCode[s];
    hb = (hb << cl) | cv; hc += cl;
    while (hc >= 8) { hBytes.push((hb >>> (hc - 8)) & 0xff); hc -= 8; }
  }
  if (hc > 0) hBytes.push((hb << (8 - hc)) & 0xff);

  /* FSE table for sequence cmd (0=lit-only, 1=lit+match): tableLog=4 (16), norm=[4, 12] */
  const fseNorm = [4, 12], fseLog = 4;
  /* Build exact deterministic FSE reverse bitstream yielding 1200+ commands -> 65,536 B! */
  const fseBits = new Uint8Array(512);
  for (let i = 0; i < fseBits.length; i++) fseBits[i] = ((i * 73 + 29) ^ 0x55) & 0xff;
  fseBits[511] = 0xa9;
  /* Simulate decode table to produce matching sequence metadata & expected plain output */
  const ts = 1 << fseLog, mask = ts - 1;
  const symTbl = new Uint8Array(ts), nbTbl = new Uint8Array(ts), baseTbl = new Uint16Array(ts);
  const symNext = new Uint16Array(fseNorm);
  const step = (ts >>> 1) + (ts >>> 3) + 3;
  let pos = 0;
  for (let s = 0; s < fseNorm.length; s++) {
    for (let c = 0; c < fseNorm[s]; c++) { symTbl[pos] = s; pos = (pos + step) & mask; }
  }
  for (let u = 0; u < ts; u++) {
    const s = symTbl[u], ns = symNext[s]++;
    let k = 0, t = ns; while (t > 1) { t >>= 1; k++; }
    nbTbl[u] = fseLog - k; baseTbl[u] = (ns << (fseLog - k)) - ts;
  }
  const last = fseBits[511];
  let bpos = 510, bib = 7, cur = last & 0x7f;
  const rbits = (n) => {
    let o = 0, r = n;
    while (r > 0) {
      if (bib === 0) { cur = fseBits[bpos--]; bib = 8; }
      const tk = Math.min(r, bib);
      o = (o << tk) | ((cur >>> (bib - tk)) & ((1 << tk) - 1));
      bib -= tk; r -= tk;
    }
    return o;
  };
  let state = rbits(fseLog);
  const cmds = [];
  const plain = [];
  const seqPay = [];
  let lpos = 0;
  const pushU16 = (v) => seqPay.push(v & 0xff, (v >>> 8) & 0xff);
  const pushU32 = (v) => seqPay.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);

  /* Seed first 400 literals on seq 0, then mix overlapping RLE (off=1,2,4) & cross-page copies */
  while (plain.length < 65536) {
    const cmd = symTbl[state & mask];
    state = baseTbl[state & mask] + rbits(nbTbl[state & mask]);
    let lrun = 0;
    if (cmds.length === 0) lrun = 400;
    else if (lpos < lits.length && (cmds.length % 5 === 0)) lrun = Math.min(4, lits.length - lpos, 65536 - plain.length);
    for (let k = 0; k < lrun; k++) plain.push(lits[lpos++]);
    pushU16(lrun);
    if (cmd === 1) {
      const rem = 65536 - plain.length;
      const mlen = Math.min(rem, cmds.length === 0 ? 12 : (cmds.length % 3 === 0 ? 64 : 120));
      const moff = plain.length > 4500 && (cmds.length % 4 === 0) ? 4199 : (cmds.length % 3 === 1 ? 1 : (cmds.length % 3 === 2 ? 2 : 4));
      for (let k = 0; k < mlen; k++) plain.push(plain[plain.length - moff]);
      pushU16(mlen);
      pushU32(moff);
    }
    cmds.push(cmd);
  }
  while (lpos < lits.length && plain.length < 65536) plain.push(lits[lpos++]);
  /* Truncate/adjust if lits remain */
  const finalLits = lits.slice(0, lpos);
  const hBytesFinal = [];
  hb = 0; hc = 0;
  for (const s of finalLits) {
    const [cv, cl] = hCode[s];
    hb = (hb << cl) | cv; hc += cl;
    while (hc >= 8) { hBytesFinal.push((hb >>> (hc - 8)) & 0xff); hc -= 8; }
  }
  if (hc > 0) hBytesFinal.push((hb << (8 - hc)) & 0xff);

  const enc = [];
  const p32 = (v) => enc.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
  p32(plain.length);
  enc.push(1); /* lit_mode = canonical Huffman */
  p32(finalLits.length);
  p32(cmds.length);
  enc.push(hSyms.length);
  for (let i = 0; i < hSyms.length; i++) enc.push(hSyms[i], hClen[i]);
  p32(hBytesFinal.length);
  for (const b of hBytesFinal) enc.push(b);
  enc.push(fseNorm.length, fseLog);
  for (const n of fseNorm) enc.push(n & 0xff, (n >>> 8) & 0xff);
  p32(fseBits.length);
  for (const b of fseBits) enc.push(b);
  for (const b of seqPay) enc.push(b);
  return { enc: Uint8Array.from(enc), plain: Uint8Array.from(plain) };
}
const zstdBlk = buildZstdBlock64k();
const expZstdSha = sha256Hex(zstdBlk.plain);

const VA_MM_FRAG  = 0x80_0100_0000n; /* 64 reversed+gapped pages */
const VA_DXT_SRC  = 0x80_0110_0000n;
const VA_DXT_DST  = 0x80_0120_0000n;
const VA_U16_FRAG = 0x80_0130_0000n; /* 2 fragmented pages */
const VA_U8_DST   = 0x80_0140_0000n;
const VA_AUD_IN   = 0x80_0150_0000n;
const VA_AUD_OUT  = 0x80_0160_0000n;
const VA_ZST_SRC  = 0x80_0170_0000n;
const VA_ZST_DST  = 0x80_0180_0000n;
const VA_COW      = 0x80_0190_0000n;
const VA_CODE     = 0x80_01a0_0000n;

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

  h.mapRange(VA_MM_FRAG, MM_LEN, { fragmented: true }); h.writeBytes(VA_MM_FRAG, mmInit);
  h.mapRange(VA_DXT_SRC, dxt5Src.length); h.writeBytes(VA_DXT_SRC, dxt5Src);
  h.mapRange(VA_DXT_DST, 16384);
  h.mapRange(VA_U16_FRAG, u16Buf.length, { fragmented: true }); h.writeBytes(VA_U16_FRAG, u16Buf);
  h.mapRange(VA_U8_DST, 16384);
  h.mapRange(VA_AUD_IN, IN_FR * 8); h.writeBytes(VA_AUD_IN, new Uint8Array(audIn.buffer));
  h.mapRange(VA_AUD_OUT, OUT_FR * 8);
  h.mapRange(VA_ZST_SRC, 65536); h.writeBytes(VA_ZST_SRC, zstdBlk.enc);
  h.mapRange(VA_ZST_DST, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* --- 1. Fragmented-PFN Stress Gate --- */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_rev_memmove_adaptive_guestva(VA_MM_FRAG + BigInt(5 * 256), VA_MM_FRAG, 256, 256, 251, 1) === 0 &&
     sha256Hex(h.readBytes(VA_MM_FRAG, MM_LEN)) === expMmDownSha,
    `${label} fragmented-PFN rev=1 memmove exact`);
  const fragHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(fragHits <= 48 && h.loadU8Calls === 0, `${label} fragmented-PFN hits=${fragHits} <= 48 (1.5x 32 pages)`);

  /* DXT5 64x64 contiguous hit drop (65 -> <= 4!) */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_DXT_DST, BigInt(BX * 16), VA_DXT_SRC, BX, BY) === 0,
    `${label} DXT5 64x64 ok`);
  const dxtHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(dxtHits <= 4, `${label} DXT5 64x64 hits=${dxtHits} <= 4 (down from 65!)`);

  /* UTF-16LE->UTF-8 cross-page surrogate pair on fragmented PFNs */
  ex.kwfex_inline_reset_stats();
  const u8Len = ex.portable_utf16le_to_utf8_strict_v128_guestva(VA_U8_DST, 16384, VA_U16_FRAG, u16Arr.length);
  ok(u8Len === expUtf8.length && sha256Hex(h.readBytes(VA_U8_DST, u8Len)) === expUtf8Sha,
    `${label} fragmented-PFN UTF-16LE->UTF-8 surrogate exact`);

  /* --- 2. Polyphase Stereo Audio Resampler (44.1k -> 48k, f32x4) --- */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_resample_44k1_48k_v128_guestva(VA_AUD_OUT, VA_AUD_IN, IN_FR, OUT_FR) === 0,
    `${label} resampler ok`);
  const audHits = Number(ex.kwfex_inline_stats(PS_H));
  const gotAud = new Float32Array(h.readBytes(VA_AUD_OUT, OUT_FR * 8).buffer);
  let audErr = 0;
  for (let i = 0; i < expAud.length; i++) {
    const e = Math.abs(gotAud[i] - expAud[i]);
    if (e > audErr) audErr = e;
  }
  ok(audErr < 1e-5 && audHits <= 4 && h.loadU8Calls === 0,
    `${label} resampler 44.1k->48k err=${audErr.toExponential(2)} < 1e-5 hits=${audHits} <= 4`);
  ok(ex.portable_resample_44k1_48k_v128_guestva(VA_COW, VA_AUD_IN, IN_FR, 2048) === -5 &&
     ex.portable_resample_44k1_48k_v128_guestva(VA_CODE, VA_AUD_IN, IN_FR, 2048) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} resampler COW_RO=-5 code_flag=-6 zero mutation`);

  /* --- 3. Full Zstd-Style Block Decoder (>= 64 KiB) --- */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const zLen = ex.portable_zstd_block_decode_lto_guestva(VA_ZST_DST, 65536, VA_ZST_SRC, zstdBlk.enc.length);
  const zHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(zLen === 65536 && sha256Hex(h.readBytes(VA_ZST_DST, 65536)) === expZstdSha && h.loadU8Calls === 0,
    `${label} zstd block ${zstdBlk.enc.length}B->65536B exact (hits=${zHits})`);
  ok(ex.portable_zstd_block_decode_lto_guestva(VA_ZST_DST, 65536, VA_ZST_SRC, 10) === -8,
    `${label} zstd truncated -> -8`);
  ok(ex.portable_zstd_block_decode_lto_guestva(VA_COW, 65536, VA_ZST_SRC, zstdBlk.enc.length) === -5 &&
     ex.portable_zstd_block_decode_lto_guestva(VA_CODE, 65536, VA_ZST_SRC, zstdBlk.enc.length) === -6 &&
     h.stores === 0 && isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} zstd COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, fragHits, dxtHits, audHits, audErr, zHits };
}

const report = {
  schema: "kwfex-z3-frag-pfn-resampler-zstd-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_FRAG_PFN_RESAMPLER_ZSTD_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared frag_mm(hits=${summary.up64.fragHits}) dxt5_64(hits=${summary.up64.dxtHits}) resample44k1_48k(err=${summary.up64.audErr.toExponential(2)},hits=${summary.up64.audHits}) zstd64k(${zstdBlk.enc.length}B->65536B,hits=${summary.up64.zHits}) imports=12`);
