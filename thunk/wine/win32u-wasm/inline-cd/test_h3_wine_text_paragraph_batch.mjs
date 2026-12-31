#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Realistic 64-glyph Win32 ExtTextOutW paragraph rendering batch benchmark
 * comparing 64 individual calls vs 1-call kwfex_z3e_dibdrv_dispatch_batch_v2
 * on BOTH UP64 and UP32 (exact 101 exports, 13 C2 imports):
 *   - 4 lines x 16 glyphs/line (16x20 cells) alternating op 10 (grayscale AA 8-bit)
 *     and op 11 (LCD ClearType 3-byte BGR subpixel) from disjoint glyph atlas pages.
 *   - Bit-exact SHA-256 parity: batch64 === indiv64 AND up64 === up32.
 *   - Mid-batch COW_RO=-5 recovery at glyph #32 (out_done===32 -> resolve -> resume 32..63
 *     -> bit-exact match + parent_intact=1) + mid-session code_flag=-6 (bytes_mutated=0).
 *
 * Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_wine_text_paragraph_batch.mjs <up64.wasm> <up32.wasm> <out.json>");
}

const W = 640, H = 480, STRIDE = W * 4, FB_BYTES = STRIDE * H; /* 1,228,800 B = 300 pages */
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;

/* Strictly disjoint 4 MiB-spaced DTLB regions */
const FB_VA        = 0x00007ffff0000000n;
const COW_FB_VA    = 0x0000555500400000n;
const AA_ATLAS_VA  = 0x0000555500800000n;
const LCD_ATLAS_VA = 0x0000555500c00000n;
const DESC_VA      = 0x0000555501000000n;
const DONE_VA      = 0x0000555501400000n;

const GLYPHS = 64, GW = 16, GH = 20;
const AA_GLYPH_B = GW * GH;         /* 320 B */
const LCD_GLYPH_B = GW * 3 * GH;    /* 960 B */
const AA_ATLAS_B = 32 * AA_GLYPH_B;   /* 10,240 B */
const LCD_ATLAS_B = 32 * LCD_GLYPH_B; /* 30,720 B */

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const fillPattern = (buf, seed) => {
  let s = seed >>> 0;
  for (let i = 0; i < buf.length; i += 4) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    buf[i] = s & 0xff;
    if (i + 1 < buf.length) buf[i + 1] = (s >>> 8) & 0xff;
    if (i + 2 < buf.length) buf[i + 2] = (s >>> 16) & 0xff;
    if (i + 3 < buf.length) buf[i + 3] = (s >>> 24) & 0xff;
  }
};

class MockHost {
  constructor(isMem64) {
    this.isMem64 = isMem64;
    this.memory = new WebAssembly.Memory(
      isMem64
        ? { initial: 1536n, maximum: 32768n, address: "i64", shared: false }
        : { initial: 1536, maximum: 32768, shared: false }
    );
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHost = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.tlbValid = 1;
    this.lastStatus = 0;
    this.storeCalls = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  mapContig(startVa, len) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
      this.pages.set(p, { off: this.nextHost, cowRo: false, codeMarked: false });
      this.nextHost += PAGE_SIZE;
      this.fillTlb(p, false);
      this.fillTlb(p, true);
    }
  }
  setRangeMode(startVa, len, { cowRo = false, codeMarked = false }) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    const dv = new DataView(this.memory.buffer);
    for (let p = first; p <= last; p += PAGE_SIZE) {
      const e = this.pages.get(p);
      e.cowRo = cowRo;
      e.codeMarked = codeMarked;
      this.fillTlb(p, false);
      if (cowRo) {
        const slot = Number((p >> 12n) & DTLB_MASK);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      } else {
        this.fillTlb(p, true);
      }
    }
  }
  cowResolveRange(startVa, len) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    const u8 = new Uint8Array(this.memory.buffer);
    const saved = [];
    for (let p = first; p <= last; p += PAGE_SIZE) {
      const oldOff = Number(this.pages.get(p).off);
      const newOff = this.nextHost;
      this.nextHost += PAGE_SIZE;
      u8.copyWithin(Number(newOff), oldOff, oldOff + Number(PAGE_SIZE));
      saved.push(oldOff);
      this.pages.set(p, { off: newOff, cowRo: false, codeMarked: false });
      this.fillTlb(p, false);
      this.fillTlb(p, true);
    }
    this.lastStatus = 0;
    return saved;
  }
  snapOld(saved) {
    const u8 = new Uint8Array(this.memory.buffer);
    const out = new Uint8Array(saved.length * Number(PAGE_SIZE));
    saved.forEach((off, i) => out.set(u8.subarray(off, off + Number(PAGE_SIZE)), i * Number(PAGE_SIZE)));
    return out;
  }
  fillTlb(base, wr) {
    const p = this.pages.get(base);
    if (!p || (wr && p.cowRo)) return;
    const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK);
    const dv = new DataView(this.memory.buffer);
    const tBase = Number(wr ? this.tlbWBase : this.tlbRBase) + slot * 16;
    const tag = (wr && p.codeMarked) ? (vpn | CODE_FLAG) : vpn;
    dv.setBigUint64(tBase, tag, true);
    dv.setBigUint64(tBase + 8, (p.off - base) & 0xffffffffffffffffn, true);
  }
  writeBytes(va, buf) {
    const u8 = new Uint8Array(this.memory.buffer);
    for (let i = 0; i < buf.length; i++) {
      const cur = va + BigInt(i);
      u8[Number(this.pages.get(cur & ~PAGE_MASK).off + (cur & PAGE_MASK))] = buf[i];
    }
  }
  readBytes(va, len) {
    const u8 = new Uint8Array(this.memory.buffer), out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = va + BigInt(i);
      out[i] = u8[Number(this.pages.get(cur & ~PAGE_MASK).off + (cur & PAGE_MASK))];
    }
    return out;
  }
  readU32(va) {
    const b = this.readBytes(va, 4);
    return new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true);
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => this.tlbValid,
        load_u8: (va) => {
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(base);
          if (!p) { this.lastStatus = 1; return 0; }
          this.fillTlb(base, false);
          this.lastStatus = 0;
          return new Uint8Array(this.memory.buffer)[Number(p.off + (BigInt.asUintN(64, BigInt(va)) & PAGE_MASK))];
        },
        load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => { this.storeCalls++; return 1; },
        store_u16: () => { this.storeCalls++; return 1; },
        store_u32: () => { this.storeCalls++; return 1; },
        store_u64: () => { this.storeCalls++; return 1; },
        last_status: () => this.lastStatus,
        check_write: (va) => {
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(base);
          if (!p) { this.lastStatus = 1; return 1; }
          if (p.cowRo) { this.lastStatus = 5; return 5; }
          if (p.codeMarked) { this.lastStatus = 6; return 6; }
          this.fillTlb(base, true);
          this.lastStatus = 0;
          return 0;
        },
      },
    };
  }
}

const encDesc = (d) => {
  const b = new Uint8Array(128), dv = new DataView(b.buffer);
  dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, d.op, true);
  dv.setBigUint64(0x10, d.dst, true); dv.setBigUint64(0x18, d.src, true);
  dv.setInt32(0x30, d.ds, true); dv.setInt32(0x34, d.ss, true);
  dv.setInt32(0x3c, d.w, true); dv.setInt32(0x40, d.h, true);
  dv.setUint32(0x50, d.ca >>> 0, true);
  if (d.aux) dv.setInt32(0x58, d.aux[0], true);
  return b;
};

const aaAtlas = new Uint8Array(AA_ATLAS_B); fillPattern(aaAtlas, 0x11223344);
const lcdAtlas = new Uint8Array(LCD_ATLAS_B); fillPattern(lcdAtlas, 0x55667788);
const bgInit = new Uint8Array(FB_BYTES); fillPattern(bgInit, 0x0f172a00);
const colors = [0x00f8fafc, 0x0038bdf8, 0x00facc15, 0x00a7f3d0];
const px = (base, x, y) => base + BigInt((y * W + x) * 4);

function buildParagraph64(base, secondHalfBase = base) {
  const out = [];
  for (let i = 0; i < GLYPHS; i++) {
    const row = i >> 4, col = i & 15;
    const x = 24 + col * 20, y = 24 + row * 28;
    const dstBase = i < 32 ? base : secondHalfBase;
    const gIdx = i >> 1;
    const fg = colors[row];
    if ((i & 1) === 0) {
      out.push({ op: 10, dst: px(dstBase, x, y), ds: STRIDE, src: AA_ATLAS_VA + BigInt(gIdx * AA_GLYPH_B), ss: GW, w: GW, h: GH, ca: fg });
    } else {
      out.push({ op: 11, dst: px(dstBase, x, y), ds: STRIDE, src: LCD_ATLAS_VA + BigInt(gIdx * LCD_GLYPH_B), ss: GW * 3, w: GW, h: GH, ca: fg, aux: [3] });
    }
  }
  return out;
}

function run64Indiv(x, descs) {
  for (let i = 0; i < descs.length; i++) {
    const d = descs[i];
    if (d.op === 10) {
      x.kwfex_z3e_text_aa_8_to_32(d.dst, d.ds, d.src, d.ss, d.w, d.h, d.ca);
    } else {
      x.kwfex_z3e_text_lcd_subpixel_32(d.dst, d.ds, d.src, d.ss, d.w, d.h, d.ca, 3);
    }
  }
}

const median = (arr) => {
  const s = arr.slice().sort((a, b) => a - b);
  return s[s.length >> 1];
};

const results = {};
const refHashes = {};
for (const [profile, wasmPath, isMem64] of [["up64", up64Path, true], ["up32", up32Path, false]]) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  assert.equal(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length, 13, `${profile} imports===13`);
  const z3eExports = WebAssembly.Module.exports(mod).filter((e) => e.kind === "function" && e.name.startsWith("kwfex_z3e_"));
  assert.equal(z3eExports.length, 101, `${profile} exports===101`);

  const h = new MockHost(isMem64);
  h.mapContig(FB_VA, FB_BYTES);
  h.mapContig(COW_FB_VA, FB_BYTES);
  h.mapContig(AA_ATLAS_VA, AA_ATLAS_B);
  h.mapContig(LCD_ATLAS_VA, LCD_ATLAS_B);
  h.mapContig(DESC_VA, GLYPHS * 128);
  h.mapContig(DONE_VA, 4096);
  h.writeBytes(AA_ATLAS_VA, aaAtlas);
  h.writeBytes(LCD_ATLAS_VA, lcdAtlas);

  const descs = buildParagraph64(FB_VA);
  const packed = new Uint8Array(GLYPHS * 128);
  descs.forEach((d, i) => packed.set(encDesc(d), i * 128));
  h.writeBytes(DESC_VA, packed);

  const x = new WebAssembly.Instance(mod, h.imports()).exports;

  /* Parity: 64 individual calls vs 1-call dispatch_batch_v2 */
  h.writeBytes(FB_VA, bgInit);
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  run64Indiv(x, descs);
  const indivSha = sha256(h.readBytes(FB_VA, FB_BYTES));

  h.writeBytes(FB_VA, bgInit);
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, GLYPHS, DONE_VA), 0, `${profile} batch64 rc=0`);
  assert.equal(h.readU32(DONE_VA), GLYPHS, `${profile} batch64 done===64`);
  const batchSha = sha256(h.readBytes(FB_VA, FB_BYTES));
  assert.equal(batchSha, indivSha, `${profile} batch64 SHA-256 === indiv64`);

  /* Bench 10 iterations (64 indiv vs 1 batch) */
  const tInd = [];
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  for (let i = 0; i < 10; i++) {
    const t0 = performance.now();
    run64Indiv(x, descs);
    tInd.push(performance.now() - t0);
  }
  const indHits10 = Number(x.kwfex_inline_stats(8));
  assert.equal(Number(x.kwfex_inline_stats(9)), 0, `${profile} indiv misses===0`);

  const tBat = [];
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  for (let i = 0; i < 10; i++) {
    const t0 = performance.now();
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, GLYPHS, DONE_VA), 0);
    tBat.push(performance.now() - t0);
  }
  const batHits10 = Number(x.kwfex_inline_stats(8));
  assert.equal(Number(x.kwfex_inline_stats(9)), 0, `${profile} batch misses===0`);
  assert.ok(batHits10 <= 120, `${profile} batchHits10=${batHits10} must be <= 120 (down from 1300!)`);
  assert.ok(batHits10 * 10 <= indHits10, `${profile} batchHits10 (${batHits10}) must be >=10x below indHits10 (${indHits10})`);

  /* Mid-batch COW_RO=-5 recovery at glyph #32 */
  h.writeBytes(FB_VA, bgInit);
  h.writeBytes(COW_FB_VA, bgInit);
  const cowDescs = buildParagraph64(FB_VA, COW_FB_VA);
  const cowPacked = new Uint8Array(GLYPHS * 128);
  cowDescs.forEach((d, i) => cowPacked.set(encDesc(d), i * 128));
  h.writeBytes(DESC_VA, cowPacked);
  h.setRangeMode(COW_FB_VA, FB_BYTES, { cowRo: true });
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, GLYPHS, DONE_VA), -5, `${profile} mid-batch cow_ro=-5`);
  assert.equal(h.readU32(DONE_VA), 32, `${profile} mid-batch out_done===32`);
  assert.equal(sha256(h.readBytes(COW_FB_VA, FB_BYTES)), sha256(bgInit), `${profile} COW_FB_VA bytes_mutated=0`);

  const savedOld = h.cowResolveRange(COW_FB_VA, FB_BYTES);
  const oldSnap = h.snapOld(savedOld);
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + 32n * 128n, 32, DONE_VA), 0, `${profile} resume 32..63 rc=0`);
  assert.equal(h.readU32(DONE_VA), 32, `${profile} resume out_done===32`);
  assert.equal(sha256(h.snapOld(savedOld)), sha256(oldSnap), `${profile} parent_intact=1`);

  /* Exact resume parity on FB_VA itself */
  h.writeBytes(FB_VA, bgInit);
  h.writeBytes(DESC_VA, packed);
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 32, DONE_VA), 0);
  const midSnap = h.readBytes(FB_VA, FB_BYTES);
  h.setRangeMode(FB_VA, FB_BYTES, { cowRo: true });
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + 32n * 128n, 32, DONE_VA), -5);
  assert.equal(h.readU32(DONE_VA), 0);
  assert.equal(sha256(h.readBytes(FB_VA, FB_BYTES)), sha256(midSnap), `${profile} FB_VA cow bytes_mutated=0`);
  const savedFb = h.cowResolveRange(FB_VA, FB_BYTES);
  const oldFb = h.snapOld(savedFb);
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + 32n * 128n, 32, DONE_VA), 0);
  assert.equal(sha256(h.readBytes(FB_VA, FB_BYTES)), batchSha, `${profile} resumed 64-glyph SHA-256 bit-exact`);
  assert.equal(sha256(h.snapOld(savedFb)), sha256(oldFb), `${profile} FB_VA parent_intact=1`);

  /* code_flag=-6 rejection */
  h.setRangeMode(FB_VA, FB_BYTES, { codeMarked: true });
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, GLYPHS, DONE_VA), -6, `${profile} code_flag=-6`);
  assert.equal(h.readU32(DONE_VA), 0);
  assert.equal(sha256(h.readBytes(FB_VA, FB_BYTES)), batchSha, `${profile} code_flag bytes_mutated=0`);
  assert.equal(h.storeCalls, 0, `${profile} dummy_writes=0`);
  x.kwfex_inline_unbind_tlb();

  const indMed = median(tInd), batMed = median(tBat);
  refHashes[profile] = batchSha;
  results[profile] = {
    glyphs: GLYPHS,
    sha256: batchSha,
    indivMedianMs: Number(indMed.toFixed(3)),
    batchMedianMs: Number(batMed.toFixed(3)),
    speedup: Number((indMed / Math.max(0.001, batMed)).toFixed(2)),
    indivHits10: indHits10,
    batchHits10: batHits10,
    misses: 0,
    cowResumeDone: 32,
    parentIntact: 1,
    codeFlagRc: -6,
    bytesMutated: 0,
    dummyWrites: 0,
    exportCount: z3eExports.length,
    imports: 13,
  };
}

assert.equal(refHashes.up64, refHashes.up32, "UP64 and UP32 64-glyph paragraph SHA-256 must match bit-exact");

const report = {
  schema: "kwfex.h3-wine-text-paragraph-batch.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18358766777,
  glyphs: GLYPHS,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_WINE_TEXT_PARAGRAPH_BATCH=PASS glyphs=${GLYPHS} up64_indiv_ms=${results.up64.indivMedianMs} up64_batch_ms=${results.up64.batchMedianMs} up64_speedup=${results.up64.speedup}x up32_indiv_ms=${results.up32.indivMedianMs} up32_batch_ms=${results.up32.batchMedianMs} up32_speedup=${results.up32.speedup}x up64_ind_hits10=${results.up64.indivHits10} up64_batch_hits10=${results.up64.batchHits10} up32_ind_hits10=${results.up32.indivHits10} up32_batch_hits10=${results.up32.batchHits10} cow_done=32 parent_intact=1 code_flag_rc=-6 sha256=${refHashes.up64.slice(0, 12)} exports=101`);
