#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * 60-frame persistent-instance animated Win32 Desktop / Game HUD stress test
 * + mid-batch Linux fork() COW fault -> resolve -> exact resume proof
 * + mid-session RW -> code_flag (-6) downgrade proof.
 *
 * Uses ONE persistent WebAssembly.Instance per profile (UP64 + UP32) via the
 * 101st export `kwfex_z3e_dibdrv_dispatch_batch_v2` (14 descriptors/frame x 60 = 840 ops).
 *
 * Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_wine_stress_60fps_cow_resume.mjs <up64.wasm> <up32.wasm> <out.json>");
}

const W = 320, H = 240, STRIDE = W * 4, FB_BYTES = STRIDE * H; /* 307,200 B = 75 pages exact */
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;
const FRAMES = 60, COW_FRAME = 37;

/* Strictly disjoint DTLB slots spaced 4 MiB apart (1024 slots each inside 64 MiB ring). */
const FB_VA       = 0x00007ffff0000000n; /*  0 MiB */
const SPRITE_VA   = 0x0000555500400000n; /*  4 MiB */
const OVERLAY_VA  = 0x0000555500800000n; /*  8 MiB */
const GLOW_VA     = 0x0000555500c00000n; /* 12 MiB */
const SHADOW_VA   = 0x0000555501000000n; /* 16 MiB */
const BLUR_TMP_VA = 0x0000555501400000n; /* 20 MiB */
const AA_MASK_VA  = 0x0000555501800000n; /* 24 MiB */
const LCD_MSK_VA  = 0x0000555501c00000n; /* 28 MiB */
const CARET_VA    = 0x0000555502000000n; /* 32 MiB */
const DESC_VA     = 0x0000555502400000n; /* 36 MiB */
const DONE_VA     = 0x0000555502800000n; /* 40 MiB */
const COW_FB_VA   = 0x0000555502c00000n; /* 44 MiB */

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
        ? { initial: 1024n, maximum: 32768n, address: "i64", shared: false }
        : { initial: 1024, maximum: 32768, shared: false }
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
      const entry = this.pages.get(p);
      entry.cowRo = cowRo;
      entry.codeMarked = codeMarked;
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
    const savedParent = [];
    for (let p = first; p <= last; p += PAGE_SIZE) {
      const old = this.pages.get(p);
      const oldOff = Number(old.off);
      const newOff = this.nextHost;
      this.nextHost += PAGE_SIZE;
      u8.copyWithin(Number(newOff), oldOff, oldOff + Number(PAGE_SIZE));
      savedParent.push({ p, oldOff });
      this.pages.set(p, { off: newOff, cowRo: false, codeMarked: false });
      this.fillTlb(p, false);
      this.fillTlb(p, true);
    }
    this.lastStatus = 0;
    return savedParent;
  }
  snapshotParent(savedParent) {
    const u8 = new Uint8Array(this.memory.buffer);
    const out = new Uint8Array(savedParent.length * Number(PAGE_SIZE));
    savedParent.forEach(({ oldOff }, idx) => {
      out.set(u8.subarray(oldOff, oldOff + Number(PAGE_SIZE)), idx * Number(PAGE_SIZE));
    });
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
  dv.setBigUint64(0x10, d.dst ?? 0n, true); dv.setBigUint64(0x18, d.src ?? 0n, true);
  dv.setInt32(0x30, d.ds ?? 0, true); dv.setInt32(0x34, d.ss ?? 0, true);
  dv.setInt32(0x3c, d.w ?? 0, true); dv.setInt32(0x40, d.h ?? 0, true);
  dv.setInt32(0x44, d.sw ?? 0, true); dv.setInt32(0x48, d.sh ?? 0, true);
  dv.setUint32(0x50, (d.ca ?? 0) >>> 0, true);
  const aux = d.aux ?? [];
  for (let i = 0; i < 8; i++) dv.setInt32(0x58 + i * 4, aux[i] ?? 0, true);
  return b;
};

const SPR_W = 32, SPR_H = 32;
const OV_W = 96, OV_H = 72;
const GLOW_W = 64, GLOW_H = 48;
const SHD_W = 80, SHD_H = 56;
const BLR_W = 96, BLR_H = 64;
const AA_W = 64, AA_H = 16;
const LCD_W = 96, LCD_H = 16;
const CRT_W = 16, CRT_H = 24;

function buildFrameDescs(f, dstBase, stage7Base = dstBase) {
  const px = (base, x, y) => base + BigInt((y * W + x) * 4);
  const ovX = 110 + (f % 32), ovY = 48 + (f % 24);
  const glX = 160 + (f % 24), glY = 96 + (f % 20);
  const shX = 64 + (f % 20),  shY = 128 + (f % 16);
  const aaX = 16 + (f % 16),  aaY = 196;
  const lcdX = 120 + (f % 20), lcdY = 212;
  const crtX = 240 + (f % 16), crtY = 180;
  const uShift = ((f % 12) - 6) << 16;
  const gradC1 = 0xff000000 | (((0x3b + f) & 0xff) << 16) | (((0x82 + f * 2) & 0xff) << 8) | 0xf6;
  return [
    { op: 8,  dst: dstBase, ds: STRIDE, w: W, h: H, ca: 0xff1e293b, aux: [gradC1, 0] },
    { op: 19, dst: dstBase, ds: STRIDE, w: W, h: H, ca: 0xff284266, aux: [0x10204080, 0x01020408, 0, 0, f & 7, (f >> 1) & 7] },
    { op: 18, dst: px(dstBase, 20, 20), ds: STRIDE, src: SPRITE_VA, ss: SPR_W * 4, w: 64, h: 64, sw: SPR_W, sh: SPR_H, aux: [uShift, 12 << 16, 46341, 46341, -46341, 46341, 0] },
    { op: 20, dst: dstBase, ds: STRIDE, w: W, h: H, ca: 0xfff59e0b, aux: [120 + (f % 20), 20, 148 + (f % 20), 44, 120 + (f % 20), 68] },
    { op: 12, dst: px(dstBase, 24, 96), ds: STRIDE, w: BLR_W, h: BLR_H, ca: 0xff111827, aux: [10, 10] },
    { op: 4,  dst: BLUR_TMP_VA, ds: BLR_W * 4, src: px(dstBase, 24, 96), ss: STRIDE, w: BLR_W, h: BLR_H },
    { op: 21, dst: px(dstBase, 24, 96), ds: STRIDE, src: BLUR_TMP_VA, ss: BLR_W * 4, w: BLR_W, h: BLR_H },
    /* Stage 7..13 (resumed after COW fault in Proof A & B!) */
    { op: 1,  dst: px(stage7Base, ovX, ovY), ds: STRIDE, src: OVERLAY_VA, ss: STRIDE, w: OV_W, h: OV_H, ca: 100 + (f % 100), aux: [0, 0] },
    { op: 22, dst: px(stage7Base, glX, glY), ds: STRIDE, src: GLOW_VA, ss: GLOW_W * 4, w: GLOW_W, h: GLOW_H, ca: 80 + (f % 120) },
    { op: 23, dst: px(stage7Base, shX, shY), ds: STRIDE, src: SHADOW_VA, ss: SHD_W * 4, w: SHD_W, h: SHD_H },
    { op: 24, dst: stage7Base, ds: STRIDE, w: W, h: H, aux: [3, 0xffffffff | 0, 0xff334155 | 0] },
    { op: 10, dst: px(stage7Base, aaX, aaY), ds: STRIDE, src: AA_MASK_VA, ss: AA_W, w: AA_W, h: AA_H, ca: 0x00e2e8f0 },
    { op: 11, dst: px(stage7Base, lcdX, lcdY), ds: STRIDE, src: LCD_MSK_VA, ss: LCD_W * 3, w: LCD_W, h: LCD_H, ca: 0x0038bdf8, aux: [3] },
    { op: 6,  dst: px(stage7Base, crtX, crtY), ds: STRIDE, src: CARET_VA, ss: CRT_W * 4, w: CRT_W, h: CRT_H },
  ];
}

function packDescs(descs) {
  const out = new Uint8Array(descs.length * 128);
  descs.forEach((d, i) => out.set(encDesc(d), i * 128));
  return out;
}

const spriteBuf = new Uint8Array(SPR_W * SPR_H * 4); fillPattern(spriteBuf, 0x11223344);
const ovFull    = new Uint8Array(STRIDE * OV_H);     fillPattern(ovFull,    0x55aa77cc);
const glowBuf   = new Uint8Array(GLOW_W * GLOW_H * 4); fillPattern(glowBuf, 0x336699ee);
const shadowBuf = new Uint8Array(SHD_W * SHD_H * 4); fillPattern(shadowBuf, 0x884422aa);
const aaMask    = new Uint8Array(AA_W * AA_H);       fillPattern(aaMask,    0xa55a1234);
const lcdMask   = new Uint8Array(LCD_W * 3 * LCD_H); fillPattern(lcdMask,   0xdeadbeef);
const caretBuf  = new Uint8Array(CRT_W * CRT_H * 4); fillPattern(caretBuf,  0xfeedface);

const results = {};
const rollingHashes = {};
const frame37Hashes = {};

for (const [profile, wasmPath, isMem64] of [["up64", up64Path, true], ["up32", up32Path, false]]) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  assert.equal(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length, 13, `${profile} imports===13`);
  const z3eExports = WebAssembly.Module.exports(mod).filter((e) => e.kind === "function" && e.name.startsWith("kwfex_z3e_"));
  assert.equal(z3eExports.length, 101, `${profile} exports===101`);

  const h = new MockHost(isMem64);
  h.mapContig(FB_VA, FB_BYTES);
  h.mapContig(SPRITE_VA, spriteBuf.length);
  h.mapContig(OVERLAY_VA, ovFull.length);
  h.mapContig(GLOW_VA, glowBuf.length);
  h.mapContig(SHADOW_VA, shadowBuf.length);
  h.mapContig(BLUR_TMP_VA, BLR_W * BLR_H * 4);
  h.mapContig(AA_MASK_VA, aaMask.length);
  h.mapContig(LCD_MSK_VA, lcdMask.length);
  h.mapContig(CARET_VA, caretBuf.length);
  h.mapContig(DESC_VA, 14 * 128);
  h.mapContig(DONE_VA, 4096);
  h.mapContig(COW_FB_VA, FB_BYTES);

  h.writeBytes(SPRITE_VA, spriteBuf);
  h.writeBytes(OVERLAY_VA, ovFull);
  h.writeBytes(GLOW_VA, glowBuf);
  h.writeBytes(SHADOW_VA, shadowBuf);
  h.writeBytes(AA_MASK_VA, aaMask);
  h.writeBytes(LCD_MSK_VA, lcdMask);
  h.writeBytes(CARET_VA, caretBuf);

  /* ONE persistent WebAssembly.Instance for ALL 60 frames + COW resume + code_flag downgrade! */
  const x = new WebAssembly.Instance(mod, h.imports()).exports;

  /* 1. 60 consecutive animated frames (14 ops/frame = 840 ops) */
  const rolling = createHash("sha256");
  const frameMs = [];
  let frame36Snap = null;
  let refFrame37Buf = null;
  let refFrame37Sha = null;

  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const tAll0 = performance.now();
  for (let f = 0; f < FRAMES; f++) {
    h.writeBytes(DESC_VA, packDescs(buildFrameDescs(f, FB_VA)));
    h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    const ft0 = performance.now();
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 14, DONE_VA), 0, `${profile} f=${f}`);
    frameMs.push(performance.now() - ft0);
    assert.equal(h.readU32(DONE_VA), 14, `${profile} f=${f} done===14`);
    const fb = h.readBytes(FB_VA, FB_BYTES);
    rolling.update(fb);
    if (f === COW_FRAME - 1) frame36Snap = fb.slice();
    if (f === COW_FRAME) {
      refFrame37Buf = fb.slice();
      refFrame37Sha = sha256(fb);
    }
  }
  const total60Ms = performance.now() - tAll0;
  const sliceHits60 = Number(x.kwfex_inline_stats(8));
  const sliceMisses60 = Number(x.kwfex_inline_stats(9));
  assert.equal(sliceMisses60, 0, `${profile} 60-frame misses===0`);
  const sortedMs = frameMs.slice().sort((a, b) => a - b);
  const p50Ms = sortedMs[Math.floor(sortedMs.length * 0.50)];
  const p99Ms = sortedMs[Math.min(sortedMs.length - 1, Math.floor(sortedMs.length * 0.99))];

  /* 2. Proof A (mid-batch single 14-desc call): stages 0..6 commit on FB_VA, stage 7 hits COW_RO on COW_FB_VA -> done===7, rc===-5, resolve & resume! */
  h.writeBytes(FB_VA, frame36Snap);
  h.writeBytes(COW_FB_VA, frame36Snap);
  const preCowSha = sha256(frame36Snap);
  h.setRangeMode(COW_FB_VA, FB_BYTES, { cowRo: true });
  h.writeBytes(DESC_VA, packDescs(buildFrameDescs(COW_FRAME, FB_VA, COW_FB_VA)));
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 14, DONE_VA), -5, `${profile} proofA mid-batch cow_ro=-5`);
  assert.equal(h.readU32(DONE_VA), 7, `${profile} proofA done===7`);
  assert.equal(sha256(h.readBytes(COW_FB_VA, FB_BYTES)), preCowSha, `${profile} proofA faulting COW_FB_VA bytes_mutated=0`);

  const savedParentA = h.cowResolveRange(COW_FB_VA, FB_BYTES);
  const parentSnapA = h.snapshotParent(savedParentA);
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + 7n * 128n, 7, DONE_VA), 0, `${profile} proofA resume rc=0`);
  assert.equal(h.readU32(DONE_VA), 7, `${profile} proofA resume done===7`);
  assert.equal(sha256(h.snapshotParent(savedParentA)), sha256(parentSnapA), `${profile} proofA parent_intact=1`);

  /* 3. Proof B (exact frame #37 bit-exact COW resume on FB_VA itself, SAME persistent instance!) */
  h.writeBytes(FB_VA, frame36Snap);
  h.writeBytes(DESC_VA, packDescs(buildFrameDescs(COW_FRAME, FB_VA, FB_VA)));
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 7, DONE_VA), 0, `${profile} proofB stages 0..6`);
  assert.equal(h.readU32(DONE_VA), 7, `${profile} proofB stages 0..6 done===7`);
  const postStage6Snap = h.readBytes(FB_VA, FB_BYTES);
  const postStage6Sha = sha256(postStage6Snap);

  /* Simulate Linux fork() marking FB_VA COW_RO BEFORE stages 7..13! */
  h.setRangeMode(FB_VA, FB_BYTES, { cowRo: true });
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + 7n * 128n, 7, DONE_VA), -5, `${profile} proofB stage7 cow_ro=-5`);
  assert.equal(h.readU32(DONE_VA), 0, `${profile} proofB stage7 done===0`);
  assert.equal(sha256(h.readBytes(FB_VA, FB_BYTES)), postStage6Sha, `${profile} proofB bytes_mutated=0`);

  /* Resolve COW (fresh writable backing pages copying parent) & resume SAME instance! */
  const savedParentB = h.cowResolveRange(FB_VA, FB_BYTES);
  const parentSnapB = h.snapshotParent(savedParentB);
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + 7n * 128n, 7, DONE_VA), 0, `${profile} proofB resume rc=0`);
  assert.equal(h.readU32(DONE_VA), 7, `${profile} proofB resume done===7`);
  const resumed37Sha = sha256(h.readBytes(FB_VA, FB_BYTES));
  assert.equal(resumed37Sha, refFrame37Sha, `${profile} proofB resumed frame37 SHA-256 bit-exact`);
  assert.equal(sha256(h.snapshotParent(savedParentB)), sha256(parentSnapB), `${profile} proofB parent_intact=1`);
  void refFrame37Buf;

  /* 4. Mid-session RW -> code_flag (-6) downgrade on the SAME persistent instance! */
  h.setRangeMode(FB_VA, FB_BYTES, { codeMarked: true });
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 14, DONE_VA), -6, `${profile} code_flag downgrade rc=-6`);
  assert.equal(h.readU32(DONE_VA), 0, `${profile} code_flag downgrade done===0`);
  assert.equal(sha256(h.readBytes(FB_VA, FB_BYTES)), resumed37Sha, `${profile} code_flag downgrade bytes_mutated=0`);
  assert.equal(h.storeCalls, 0, `${profile} dummy_writes===0`);

  x.kwfex_inline_unbind_tlb();

  const rollHex = rolling.digest("hex");
  rollingHashes[profile] = rollHex;
  frame37Hashes[profile] = resumed37Sha;
  results[profile] = {
    frames: FRAMES,
    totalOps: FRAMES * 14,
    total60Ms: Number(total60Ms.toFixed(3)),
    p50Ms: Number(p50Ms.toFixed(3)),
    p99Ms: Number(p99Ms.toFixed(3)),
    pageSliceHits60: sliceHits60,
    pageSliceMisses60: sliceMisses60,
    rollingSha256: rollHex,
    frame37ResumedSha256: resumed37Sha,
    parentIntact: 1,
    bytesMutatedOnFault: 0,
    dummyWrites: 0,
    exportCount: z3eExports.length,
    imports: 13,
  };
}

assert.equal(rollingHashes.up64, rollingHashes.up32, "UP64 and UP32 60-frame rolling SHA-256 must match bit-exact");
assert.equal(frame37Hashes.up64, frame37Hashes.up32, "UP64 and UP32 resumed frame #37 SHA-256 must match bit-exact");

const report = {
  schema: "kwfex.h3-wine-stress-60fps-cow-resume.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18358784493,
  frames: FRAMES,
  opsPerFrame: 14,
  totalOps: FRAMES * 14,
  cowFrame: COW_FRAME,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_WINE_STRESS_60FPS_COW_RESUME=PASS frames=60 ops=840 up64_p50_ms=${results.up64.p50Ms} up64_p99_ms=${results.up64.p99Ms} up32_p50_ms=${results.up32.p50Ms} up32_p99_ms=${results.up32.p99Ms} up64_eq_up32=1 cow_resume_exact=1 parent_intact=1 code_flag_rc=-6 misses=0 bytes_mutated=0 exports=101`);
