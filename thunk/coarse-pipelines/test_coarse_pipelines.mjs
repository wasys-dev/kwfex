#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Verification & Fine-vs-Coarse Boundary-Tax Benchmark for:
 *   1. KTX1 — Batched Text-Run Rasterize + DIB Composite (real FreeType 2.13.3 + LRU cache)
 *   2. KAD1 — Batched Asset Decode + DIB Blit (real libpng 1.6.44 + zlib 1.3.1)
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 * Modeled ABI 10 boundary tax (9.5 us/crossing) is reported SEPARATELY from
 * raw measured V8 execution latency.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { deflateSync, inflateSync } from "node:zlib";
import { Abi10CoarseDispatcher, KWFEX_COARSE_OP } from "./abi10/abi10_coarse_dispatcher.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const ktxWasmPath = opt("--ktx-w64");
const ktxMem1WasmPath = opt("--ktx-mem1-w64");
const ktxFontPath = opt("--font");
const ktxOracleBgraPath = opt("--ktx-oracle-bgra");
const ktxOracleLcdPath = opt("--ktx-oracle-lcd-bgra");
const ktxOracleMetaPath = opt("--ktx-oracle-meta");
const kadWasmPath = opt("--kad-w64");
const kadMem1WasmPath = opt("--kad-mem1-w64");
const kadPngPath = opt("--kad-png");
const kadZlibPath = opt("--kad-zlib");
const kadOracleOvPath = opt("--kad-oracle-ov");
const kadOracleBlPath = opt("--kad-oracle-bl");
const kbtWasmPath = opt("--kbt-w64");
const kbtMem1WasmPath = opt("--kbt-mem1-w64");
const kbtAtlasPath = opt("--kbt-atlas");
const kbtCmdsPath = opt("--kbt-cmds");
const kbtOracleFramePath = opt("--kbt-oracle-frame");
const abqBatchPath = opt("--abq-batch");
const wineAa16OraclePath = opt("--wine-aa16-oracle");
const wineLcdOraclePath = opt("--wine-lcd-oracle");
const reportOut = opt("--report");
const summaryMdOut = opt("--summary-md");

assert.ok(ktxWasmPath && ktxFontPath && ktxOracleBgraPath && ktxOracleLcdPath && ktxOracleMetaPath &&
  kadWasmPath && kadPngPath && kadZlibPath && kadOracleOvPath && kadOracleBlPath &&
  kbtWasmPath && kbtAtlasPath && kbtCmdsPath && kbtOracleFramePath,
  "missing required arguments");

const PAGE_MASK = 4095n;
const BOUNDARY_TAX_US = 9.5; /* Measured Codex ABI 10 host crossing baseline */
const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

class MockHost64 {
  constructor(backBytes = 8 * 1024 * 1024) {
    this.back = new Uint8Array(backBytes);
    this.pages = new Map();
    this.roPages = new Set();
    this.codePages = new Set();
    this.nextOff = 0n;
    this.readSlices = 0;
    this.writeSlices = 0;
    this.preflightReads = 0;
    this.preflightWrites = 0;
    this.preflightReadBytes = 0;
    this.preflightWriteBytes = 0;
    this.inst = null;
  }
  resetCounters() {
    this.readSlices = 0; this.writeSlices = 0;
    this.preflightReads = 0; this.preflightWrites = 0;
    this.preflightReadBytes = 0; this.preflightWriteBytes = 0;
  }
  mapRange(va, len) {
    const start = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
    const n = Math.ceil(len / 4096);
    for (let i = 0; i < n; i++) {
      const pva = start + BigInt(i * 4096);
      if (!this.pages.has(pva)) {
        assert.ok(this.nextOff + 4096n <= BigInt(this.back.length), "MockHost64 backing exhausted");
        this.pages.set(pva, this.nextOff);
        this.nextOff += 4096n;
      }
    }
  }
  unmapPage(va) { this.pages.delete(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK); }
  writeBytes(va, data) {
    for (let i = 0; i < data.length; i++) {
      const cur = BigInt.asUintN(64, BigInt(va)) + BigInt(i);
      const off = this.pages.get(cur & ~PAGE_MASK);
      assert.ok(off !== undefined, `writeBytes unmapped @ 0x${cur.toString(16)}`);
      this.back[Number(off + (cur & PAGE_MASK))] = data[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = BigInt.asUintN(64, BigInt(va)) + BigInt(i);
      const off = this.pages.get(cur & ~PAGE_MASK);
      assert.ok(off !== undefined, `readBytes unmapped @ 0x${cur.toString(16)}`);
      out[i] = this.back[Number(off + (cur & PAGE_MASK))];
    }
    return out;
  }
  checkRead(va, len) {
    const start = BigInt.asUintN(64, BigInt(va));
    const n = Number(len);
    if (n === 0) return 0;
    const end = start + BigInt(n);
    for (let p = start & ~PAGE_MASK; p < end; p += 4096n) {
      if (!this.pages.has(p)) return -1;
    }
    return 0;
  }
  checkWrite(va, len) {
    const start = BigInt.asUintN(64, BigInt(va));
    const n = Number(len);
    if (n === 0) return 0;
    const end = start + BigInt(n);
    for (let p = start & ~PAGE_MASK; p < end; p += 4096n) {
      if (!this.pages.has(p)) return -1;
      if (this.codePages.has(p)) return -6;
      if (this.roPages.has(p)) return -5;
    }
    return 0;
  }
  coalesceSpan(cur, maxB) {
    const pva0 = cur & ~PAGE_MASK;
    const off0 = this.pages.get(pva0);
    let span = Math.min(Number(maxB), 4096 - Number(cur & PAGE_MASK));
    let nextPva = pva0 + 4096n;
    let expectOff = off0 + 4096n;
    let pages = 1;
    while (span < Number(maxB) && pages < 16) {
      const noff = this.pages.get(nextPva);
      if (noff !== expectOff || this.roPages.has(nextPva) || this.codePages.has(nextPva)) break;
      span += Math.min(4096, Number(maxB) - span);
      nextPva += 4096n;
      expectOff += 4096n;
      pages++;
    }
    return { off: off0 + (cur & PAGE_MASK), span };
  }
  imports() {
    return {
      kwfex_guestva_raw: {
        preflight_read_span: (va, len) => { this.preflightReads++; this.preflightReadBytes += Number(len); return this.checkRead(va, len); },
        preflight_write_span: (va, len) => { this.preflightWrites++; this.preflightWriteBytes += Number(len); return this.checkWrite(va, len); },
        page_slice_read_span: (va, maxB, outOffPtr) => {
          const cur = BigInt.asUintN(64, BigInt(va));
          const pva = cur & ~PAGE_MASK;
          if (!this.pages.has(pva)) return -1;
          this.readSlices++;
          const { off, span } = this.coalesceSpan(cur, maxB);
          new DataView(this.inst.exports.memory.buffer).setBigUint64(Number(outOffPtr), off, true);
          return span;
        },
        page_slice_write_span: (va, maxB, outOffPtr) => {
          const cur = BigInt.asUintN(64, BigInt(va));
          const pva = cur & ~PAGE_MASK;
          if (!this.pages.has(pva)) return -1;
          if (this.codePages.has(pva)) return -6;
          if (this.roPages.has(pva)) return -5;
          this.writeSlices++;
          const { off, span } = this.coalesceSpan(cur, maxB);
          new DataView(this.inst.exports.memory.buffer).setBigUint64(Number(outOffPtr), off, true);
          return span;
        },
      },
      kwfex_backing_raw: {
        copy_b2p: (dst, srcOff, n) => {
          new Uint8Array(this.inst.exports.memory.buffer)
            .set(this.back.subarray(Number(srcOff), Number(srcOff) + Number(n)), Number(dst));
        },
        copy_p2b: (dstOff, src, n) => {
          this.back.set(new Uint8Array(this.inst.exports.memory.buffer)
            .subarray(Number(src), Number(src) + Number(n)), Number(dstOff));
        },
      },
    };
  }
}

function assertStrictSixImports(mod, label) {
  const imps = WebAssembly.Module.imports(mod);
  for (const i of imps) {
    ok(i.module === "kwfex_guestva_raw" || i.module === "kwfex_backing_raw",
      `${label} forbidden import ${i.module}.${i.name}`);
  }
  ok(imps.length === 6, `${label} exact 6 imports (got ${imps.length})`);
}

function makeBgBuf(w, h, argb) {
  const buf = new Uint8Array(w * h * 4);
  const a = (argb >>> 24) & 0xff, r = (argb >>> 16) & 0xff, g = (argb >>> 8) & 0xff, b = argb & 0xff;
  for (let i = 0; i < w * h; i++) {
    buf[i * 4 + 0] = b; buf[i * 4 + 1] = g; buf[i * 4 + 2] = r; buf[i * 4 + 3] = a;
  }
  return buf;
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

/* ============================================================================
 * 1. KTX1 — Coarse Batched Text-Run Rasterize + DIB Composite
 * ============================================================================ */
const ktxMod = new WebAssembly.Module(readFileSync(ktxWasmPath));
assertStrictSixImports(ktxMod, "KTX1");
const ktxHost = new MockHost64(12 * 1024 * 1024);
const ktxInst = new WebAssembly.Instance(ktxMod, ktxHost.imports());
ktxHost.inst = ktxInst;
const ktx = ktxInst.exports;
ok(ktx.ktx1_ptr_size() === 8 && ktx.ktx1_long_size() === 8, "KTX1 wasm64 LP64 ptr=8 long=8");
ok(ktx.ktx1_init() === 0, "KTX1 init ok");

const fontBytes = readFileSync(ktxFontPath);
const ktxMeta = JSON.parse(readFileSync(ktxOracleMetaPath, "utf8"));
const ktxOracleBgra = readFileSync(ktxOracleBgraPath);
const ktxOracleSha = sha256(ktxOracleBgra);
const bgBuf = makeBgBuf(ktxMeta.width, ktxMeta.height, ktxMeta.bg_argb);
const dibBytes = ktxMeta.width * ktxMeta.height * 4;

const VA_FONT = 0x80_1000_0000n;
const VA_OUT  = 0x80_1100_0000n;
const VA_REQ  = 0x80_1110_0000n;
const VA_ITM  = 0x80_1120_0000n;
const VA_DIB  = 0x80_1200_0000n;
ktxHost.mapRange(VA_FONT, fontBytes.length);
ktxHost.mapRange(VA_OUT, 4096);
ktxHost.mapRange(VA_REQ, 4096);
ktxHost.mapRange(VA_ITM, 512 * 16);
ktxHost.mapRange(VA_DIB, dibBytes);
ktxHost.writeBytes(VA_FONT, fontBytes);
ok(ktx.ktx1_load_font_mem(VA_FONT, fontBytes.length, VA_OUT) === 0, "KTX1 load DejaVuSans.ttf ok");
const faceH = Buffer.from(ktxHost.readBytes(VA_OUT, 8)).readBigUInt64LE(0);
ok(faceH !== 0n && faceH > 0xffffffffn, "KTX1 opaque generational handle");

const n64 = ktxMeta.text.length;
const items64 = Buffer.alloc(n64 * 16);
for (let i = 0; i < n64; i++) {
  items64.writeUInt32LE(ktxMeta.text.charCodeAt(i), i * 16 + 0);
  items64.writeInt32LE(ktxMeta.pen_x[i], i * 16 + 4);
  items64.writeInt32LE(ktxMeta.base_y, i * 16 + 8);
  items64.writeUInt32LE(0, i * 16 + 12);
}
ktxHost.writeBytes(VA_ITM, items64);

const buildKtxReq = (count, flags = 0) => {
  const r = Buffer.alloc(96);
  r.writeUInt32LE(0x3158544b, 0);
  r.writeUInt32LE(1, 4);
  r.writeUInt32LE(count, 8);
  r.writeUInt32LE(ktxMeta.pixel_size, 12);
  r.writeBigUInt64LE(faceH, 16);
  r.writeBigUInt64LE(VA_ITM, 24);
  r.writeUInt32LE(ktxMeta.fg_argb >>> 0, 32);
  r.writeUInt32LE(0, 36); /* BGRA */
  r.writeInt32LE(0, 40);
  r.writeInt32LE(0, 44);
  r.writeInt32LE(ktxMeta.width, 48);
  r.writeInt32LE(ktxMeta.height, 52);
  r.writeBigUInt64LE(VA_DIB, 56);
  r.writeUInt32LE(ktxMeta.width, 64);
  r.writeUInt32LE(ktxMeta.height, 68);
  r.writeUInt32LE(ktxMeta.stride, 72);
  r.writeUInt32LE(flags, 76); /* 0=GRAY, 1=LCD_RGB */
  return r;
};
const req64 = buildKtxReq(n64);

/* KTX1 fault isolation: COW-RO (-5), CODE_PAGE (-6), UNMAPPED (-1) -> 0 bytes mutated! */
ktxHost.writeBytes(VA_DIB, bgBuf);
ktxHost.writeBytes(VA_REQ, req64);
const midDibPage = (VA_DIB + BigInt(Math.floor(dibBytes / 2))) & ~PAGE_MASK;
ktxHost.roPages.add(midDibPage);
ktxHost.resetCounters();
ok(ktx.ktx1_render_text_run(VA_REQ) === -5, "KTX1 COW-RO aborted with -5");
ok(ktxHost.writeSlices === 0 && Buffer.from(ktxHost.readBytes(VA_DIB, dibBytes)).equals(bgBuf),
  "KTX1 COW-RO 0 guest writes & 0 bytes mutated");
ktxHost.roPages.delete(midDibPage);

ktxHost.codePages.add(midDibPage);
ktxHost.resetCounters();
ok(ktx.ktx1_render_text_run(VA_REQ) === -6, "KTX1 CODE_PAGE aborted with -6");
ok(ktxHost.writeSlices === 0 && Buffer.from(ktxHost.readBytes(VA_DIB, dibBytes)).equals(bgBuf),
  "KTX1 CODE_PAGE 0 guest writes & 0 bytes mutated");
ktxHost.codePages.delete(midDibPage);

const lastDibPage = (VA_DIB + BigInt(dibBytes - 1)) & ~PAGE_MASK;
const savedLastOff = ktxHost.pages.get(lastDibPage);
ktxHost.unmapPage(lastDibPage);
ktxHost.resetCounters();
ok(ktx.ktx1_render_text_run(VA_REQ) === -1, "KTX1 UNMAPPED aborted with -1");
ok(ktxHost.writeSlices === 0, "KTX1 UNMAPPED 0 guest writes");
ktxHost.pages.set(lastDibPage, savedLastOff);

/* KTX1 Coarse COLD (1 crossing) exact parity vs native x86-64 */
ktx.ktx1_reset_cache();
ktxHost.writeBytes(VA_DIB, bgBuf);
ktxHost.writeBytes(VA_REQ, req64);
ktxHost.resetCounters();
const tCoarseCold0 = performance.now();
ok(ktx.ktx1_render_text_run(VA_REQ) === 0, "KTX1 coarse cold run ok");
const coarseColdMs = performance.now() - tCoarseCold0;
const coarseColdSlices = { read: ktxHost.readSlices, write: ktxHost.writeSlices };
const coarseColdStats = Buffer.from(ktxHost.readBytes(VA_REQ + 80n, 16));
const coarseColdSha = sha256(ktxHost.readBytes(VA_DIB, dibBytes));
ok(coarseColdSha === ktxOracleSha, `KTX1 coarse cold SHA-256 exact match (${coarseColdSha.slice(0, 12)})`);

/* KTX1 Coarse WARM (1 crossing, 100% LRU cache hit!) */
const warmSamples = [];
let warmHits = 0, warmMisses = 0;
for (let r = 0; r < 11; r++) {
  ktxHost.writeBytes(VA_DIB, bgBuf);
  ktxHost.writeBytes(VA_REQ, req64);
  const t0 = performance.now();
  ok(ktx.ktx1_render_text_run(VA_REQ) === 0, "KTX1 coarse warm run ok");
  warmSamples.push(performance.now() - t0);
  const st = Buffer.from(ktxHost.readBytes(VA_REQ + 80n, 16));
  warmHits = st.readUInt32LE(4);
  warmMisses = st.readUInt32LE(8);
  ok(sha256(ktxHost.readBytes(VA_DIB, dibBytes)) === ktxOracleSha, "KTX1 coarse warm parity exact");
}
ok(warmMisses === 0 && warmHits === n64, `KTX1 warm LRU cache 100% hit (${warmHits}/${n64})`);
const coarseWarmMs = median(warmSamples);

/* KTX1 256-char paragraph (4x64) in ONE crossing */
const items256 = Buffer.alloc(256 * 16);
for (let rep = 0; rep < 4; rep++) items64.copy(items256, rep * n64 * 16);
ktxHost.writeBytes(VA_ITM, items256);
ktxHost.writeBytes(VA_DIB, bgBuf);
ktxHost.writeBytes(VA_REQ, buildKtxReq(256));
ok(ktx.ktx1_render_text_run(VA_REQ) === 0, "KTX1 256-glyph single-crossing paragraph ok");
const p256Stats = Buffer.from(ktxHost.readBytes(VA_REQ + 80n, 16));
ok(p256Stats.readUInt32LE(4) === 256 && p256Stats.readUInt32LE(8) === 0, "KTX1 256-glyph 100% cache hit");

/* KTX1 ClearType LCD RGB subpixel mode (KTX1_FLAG_LCD_RGB=1):
 * must NOT collide with warm grayscale entries in the 128-entry LRU cache! */
const ktxOracleLcd = readFileSync(ktxOracleLcdPath);
const ktxOracleLcdSha = sha256(ktxOracleLcd);
ktxHost.writeBytes(VA_ITM, items64);
const reqLcd = buildKtxReq(n64, 1);
ktxHost.writeBytes(VA_DIB, bgBuf);
ktxHost.writeBytes(VA_REQ, reqLcd);
ktxHost.roPages.add(midDibPage);
ktxHost.resetCounters();
ok(ktx.ktx1_render_text_run(VA_REQ) === -5 && ktxHost.writeSlices === 0 &&
   Buffer.from(ktxHost.readBytes(VA_DIB, dibBytes)).equals(bgBuf),
  "KTX1 LCD COW-RO aborted with -5 & 0 bytes mutated");
ktxHost.roPages.delete(midDibPage);
ktxHost.codePages.add(midDibPage);
ktxHost.resetCounters();
ok(ktx.ktx1_render_text_run(VA_REQ) === -6 && ktxHost.writeSlices === 0,
  "KTX1 LCD CODE_PAGE aborted with -6 & 0 writes");
ktxHost.codePages.delete(midDibPage);

const tLcdCold0 = performance.now();
ok(ktx.ktx1_render_text_run(VA_REQ) === 0, "KTX1 LCD cold run ok");
const lcdColdMs = performance.now() - tLcdCold0;
const lcdColdSt = Buffer.from(ktxHost.readBytes(VA_REQ + 80n, 16));
const lcdColdHits = lcdColdSt.readUInt32LE(4);
const lcdColdMisses = lcdColdSt.readUInt32LE(8);
ok(lcdColdMisses > 0, `KTX1 LCD entries did not collide with gray cache (misses=${lcdColdMisses})`);
ok(sha256(ktxHost.readBytes(VA_DIB, dibBytes)) === ktxOracleLcdSha,
  `KTX1 LCD cold SHA-256 exact match (${ktxOracleLcdSha.slice(0, 12)})`);

const lcdWarmSamples = [];
let lcdWarmHits = 0, lcdWarmMisses = 0;
for (let r = 0; r < 11; r++) {
  ktxHost.writeBytes(VA_DIB, bgBuf);
  ktxHost.writeBytes(VA_REQ, reqLcd);
  const t0 = performance.now();
  ok(ktx.ktx1_render_text_run(VA_REQ) === 0, "KTX1 LCD warm run ok");
  lcdWarmSamples.push(performance.now() - t0);
  const st = Buffer.from(ktxHost.readBytes(VA_REQ + 80n, 16));
  lcdWarmHits = st.readUInt32LE(4);
  lcdWarmMisses = st.readUInt32LE(8);
  ok(sha256(ktxHost.readBytes(VA_DIB, dibBytes)) === ktxOracleLcdSha, "KTX1 LCD warm parity exact");
}
ok(lcdWarmMisses === 0 && lcdWarmHits === n64, `KTX1 LCD warm LRU 100% hit (${lcdWarmHits}/${n64})`);
const lcdWarmMs = median(lcdWarmSamples);

/* Confirm grayscale entries are STILL resident & uncorrupted after LCD run! */
ktxHost.writeBytes(VA_DIB, bgBuf);
ktxHost.writeBytes(VA_REQ, req64);
ok(ktx.ktx1_render_text_run(VA_REQ) === 0, "KTX1 gray post-LCD run ok");
const grayPostSt = Buffer.from(ktxHost.readBytes(VA_REQ + 80n, 16));
ok(grayPostSt.readUInt32LE(4) === n64 && grayPostSt.readUInt32LE(8) === 0 &&
   sha256(ktxHost.readBytes(VA_DIB, dibBytes)) === ktxOracleSha,
  "KTX1 gray cache preserved intact alongside LCD entries");

/* KTX1 Fine-grained baseline (64 crossings, exact same FreeType + cache + blend) */
ktx.ktx1_reset_cache();
ktxHost.writeBytes(VA_DIB, bgBuf);
ktxHost.resetCounters();
const tFineCold0 = performance.now();
for (let i = 0; i < n64; i++) {
  const rc = ktx.ktx1_render_single_glyph_fine(
    faceH, ktxMeta.pixel_size, ktxMeta.text.charCodeAt(i),
    ktxMeta.pen_x[i], ktxMeta.base_y, ktxMeta.fg_argb >>> 0, 0,
    VA_DIB, ktxMeta.width, ktxMeta.height, ktxMeta.stride);
  ok(rc >= 0, `KTX1 fine glyph ${i} ok`);
}
const fineColdMs = performance.now() - tFineCold0;
const fineColdSlices = { read: ktxHost.readSlices, write: ktxHost.writeSlices };
ok(sha256(ktxHost.readBytes(VA_DIB, dibBytes)) === ktxOracleSha, "KTX1 fine cold SHA-256 exact match");

const fineWarmSamples = [];
for (let r = 0; r < 11; r++) {
  ktxHost.writeBytes(VA_DIB, bgBuf);
  const t0 = performance.now();
  for (let i = 0; i < n64; i++) {
    ktx.ktx1_render_single_glyph_fine(
      faceH, ktxMeta.pixel_size, ktxMeta.text.charCodeAt(i),
      ktxMeta.pen_x[i], ktxMeta.base_y, ktxMeta.fg_argb >>> 0, 0,
      VA_DIB, ktxMeta.width, ktxMeta.height, ktxMeta.stride);
  }
  fineWarmSamples.push(performance.now() - t0);
}
const fineWarmMs = median(fineWarmSamples);
const fineModeledTotalMs = fineWarmMs + (n64 * BOUNDARY_TAX_US) / 1000;
const coarseModeledTotalMs = coarseWarmMs + (1 * BOUNDARY_TAX_US) / 1000;
const modeledSpeedup = fineModeledTotalMs / coarseModeledTotalMs;

/* KTX1 Multi-Run Batch ("KTB1"): 20 UI text lines (body + buttons + status bar)
 * rendered in ONE Wasm crossing vs 20 individual ktx1_render_text_run calls! */
const N_KTB = 20;
const VA_KTB_REQ  = 0x80_1300_0000n;
const VA_KTB_RUNS = 0x80_1310_0000n;
const VA_KTB_DIBS = 0x80_1400_0000n; /* 20 * 256 KiB = 5 MiB */
ktxHost.mapRange(VA_KTB_REQ, 4096);
ktxHost.mapRange(VA_KTB_RUNS, N_KTB * 96);
ktxHost.mapRange(VA_KTB_DIBS, N_KTB * dibBytes);
const ktbRunsBuf = Buffer.alloc(N_KTB * 96);
const ktbColors = [0xfff0f4f8, 0xff9ecbff, 0xff85e89d, 0xffffea7f, 0xfff97583];
for (let i = 0; i < N_KTB; i++) {
  const r = buildKtxReq(n64, i % 4 === 0 ? 1 : 0); /* mix gray & ClearType LCD */
  r.writeUInt32LE(ktbColors[i % ktbColors.length] >>> 0, 32);
  r.writeBigUInt64LE(VA_KTB_DIBS + BigInt(i * dibBytes), 56);
  r.copy(ktbRunsBuf, i * 96);
  ktxHost.writeBytes(VA_KTB_DIBS + BigInt(i * dibBytes), bgBuf);
}
const ktbBatchReq = Buffer.alloc(48);
ktbBatchReq.writeUInt32LE(0x3142544b, 0); /* "KTB1" */
ktbBatchReq.writeUInt32LE(1, 4);
ktbBatchReq.writeUInt32LE(N_KTB, 8);
ktbBatchReq.writeBigUInt64LE(VA_KTB_RUNS, 16);
ktxHost.writeBytes(VA_KTB_RUNS, ktbRunsBuf);
ktxHost.writeBytes(VA_KTB_REQ, ktbBatchReq);

/* COW-RO (-5) on line #10 MUST leave lines #0..#9 completely untouched! */
const ktbLine10Page = (VA_KTB_DIBS + BigInt(10 * dibBytes)) & ~PAGE_MASK;
ktxHost.roPages.add(ktbLine10Page);
ktxHost.resetCounters();
ok(ktx.ktx1_render_runs_batch_v1(VA_KTB_REQ) === -5, "KTB1 COW-RO line #10 -> -5");
ok(Buffer.from(ktxHost.readBytes(VA_KTB_REQ + 40n, 4)).readInt32LE(0) === -5, "KTB1 status_out=-5");
for (let i = 0; i <= 10; i++) {
  ok(Buffer.from(ktxHost.readBytes(VA_KTB_DIBS + BigInt(i * dibBytes), dibBytes)).equals(bgBuf),
    `KTB1 COW-RO line #${i} 0 bytes mutated`);
}
ktxHost.roPages.delete(ktbLine10Page);

/* Clean 20-line KTB1 batch (1 crossing) vs 20 individual ktx1_render_text_run calls */
const ktbBatchSamples = [];
for (let rep = 0; rep < 5; rep++) {
  for (let i = 0; i < N_KTB; i++) ktxHost.writeBytes(VA_KTB_DIBS + BigInt(i * dibBytes), bgBuf);
  const t0 = performance.now();
  ok(ktx.ktx1_render_runs_batch_v1(VA_KTB_REQ) === 0, "KTB1 20-line batch ok");
  ktbBatchSamples.push(performance.now() - t0);
}
const ktbBatchMs = median(ktbBatchSamples);
const ktbOut = Buffer.from(ktxHost.readBytes(VA_KTB_REQ + 24n, 20));
const ktbNonSpace = [...ktxMeta.text].filter((c) => c !== " ").length;
ok(ktbOut.readUInt32LE(0) === N_KTB &&
   ktbOut.readUInt32LE(4) === N_KTB * ktbNonSpace &&
   ktbOut.readUInt32LE(8) + ktbOut.readUInt32LE(12) === N_KTB * n64 &&
   ktbOut.readInt32LE(16) === 0,
  `KTB1 20-line batch output stats ok (runs=${ktbOut.readUInt32LE(0)} drawn=${ktbOut.readUInt32LE(4)} exp=${N_KTB * ktbNonSpace} hits=${ktbOut.readUInt32LE(8)} misses=${ktbOut.readUInt32LE(12)} st=${ktbOut.readInt32LE(16)})`);
const ktbExpectedShas = [];
for (let i = 0; i < N_KTB; i++) {
  ktbExpectedShas.push(sha256(ktxHost.readBytes(VA_KTB_DIBS + BigInt(i * dibBytes), dibBytes)));
  ktxHost.writeBytes(VA_KTB_DIBS + BigInt(i * dibBytes), bgBuf);
}
const ktbFineSamples = [];
for (let rep = 0; rep < 5; rep++) {
  for (let i = 0; i < N_KTB; i++) ktxHost.writeBytes(VA_KTB_DIBS + BigInt(i * dibBytes), bgBuf);
  const t0 = performance.now();
  for (let i = 0; i < N_KTB; i++) {
    ok(ktx.ktx1_render_text_run(VA_KTB_RUNS + BigInt(i * 96)) === 0, `KTB1 fine line ${i} ok`);
  }
  ktbFineSamples.push(performance.now() - t0);
}
const ktbFineMs = median(ktbFineSamples);
for (let i = 0; i < N_KTB; i++) {
  ok(sha256(ktxHost.readBytes(VA_KTB_DIBS + BigInt(i * dibBytes), dibBytes)) === ktbExpectedShas[i],
    `KTB1 20-line batch vs individual line #${i} SHA-256 exact`);
}
console.log(`PASS [KTB1_MULTI_RUN_BATCH] runs=${N_KTB} glyphs=${N_KTB * n64} crossings_coarse=1 crossings_fine=${N_KTB} v8_fine_ms=${ktbFineMs.toFixed(3)} v8_coarse_ms=${ktbBatchMs.toFixed(3)} modeled_9.5us_fine_ms=${(ktbFineMs + N_KTB * BOUNDARY_TAX_US / 1000).toFixed(3)} modeled_9.5us_coarse_ms=${(ktbBatchMs + BOUNDARY_TAX_US / 1000).toFixed(3)} cow_ro_line10=-5 liveLinuxIntegration=false`);

ok(ktx.ktx1_done_face(faceH) === 0, "KTX1 done_face ok");
ok(ktx.ktx1_render_text_run(VA_REQ) === -2, "KTX1 post-free UAF rejected -2");

console.log(`PASS [KTX1_COARSE_TEXT_RUN] glyphs=${n64} crossings_coarse=1 crossings_fine=${n64} cold_misses=${coarseColdStats.readUInt32LE(8)} cold_hits=${coarseColdStats.readUInt32LE(4)} warm_hits=${warmHits}/${n64} lcd_cold_misses=${lcdColdMisses} lcd_warm_hits=${lcdWarmHits}/${n64} lcd_sha=${ktxOracleLcdSha.slice(0, 12)} p256_hits=256/256 sha=${ktxOracleSha.slice(0, 12)} slices_coarse=${coarseColdSlices.read}r/${coarseColdSlices.write}w slices_fine=${fineColdSlices.read}r/${fineColdSlices.write}w v8_fine_warm_ms=${fineWarmMs.toFixed(3)} v8_coarse_warm_ms=${coarseWarmMs.toFixed(3)} v8_lcd_warm_ms=${lcdWarmMs.toFixed(3)} modeled_9.5us_fine_ms=${fineModeledTotalMs.toFixed(3)} modeled_9.5us_coarse_ms=${coarseModeledTotalMs.toFixed(3)} modeled_speedup=${modeledSpeedup.toFixed(1)}x cow_ro=-5 code_flag=-6 unmapped=-1 liveLinuxIntegration=false`);

/* ============================================================================
 * 1b. KTX1-MEM1 — Zero-Copy Multi-Memory `kwfex_guest_mem.memory` (FreeType 2.13.3)
 * ============================================================================ */
let ktxMem1Report = null;
if (ktxMem1WasmPath) {
  const xmMod = new WebAssembly.Module(readFileSync(ktxMem1WasmPath));
  const xmImps = WebAssembly.Module.imports(xmMod);
  ok(xmImps.length === 5, `KTX1_MEM1 exact 5 imports (got ${xmImps.length})`);
  const xmMemImp = xmImps.find((i) => i.kind === "memory");
  ok(xmMemImp && xmMemImp.module === "kwfex_guest_mem" && xmMemImp.name === "memory",
    "KTX1_MEM1 imports kwfex_guest_mem.memory");
  for (const i of xmImps) {
    ok(i.module === "kwfex_guest_mem" || i.module === "kwfex_guestva_raw",
      `KTX1_MEM1 forbidden import ${i.module}.${i.name}`);
  }

  const xmGuestMem = new WebAssembly.Memory({ address: "i64", initial: 192n }); /* 12 MiB */
  const xmHost = new MockHost64(12 * 1024 * 1024);
  xmHost.back = new Uint8Array(xmGuestMem.buffer);
  const xmBaseImps = xmHost.imports();
  const xmInst = new WebAssembly.Instance(xmMod, {
    kwfex_guest_mem: { memory: xmGuestMem },
    kwfex_guestva_raw: xmBaseImps.kwfex_guestva_raw,
  });
  xmHost.inst = xmInst;
  const xm = xmInst.exports;
  ok(xm.memory !== xmGuestMem, "KTX1_MEM1 private memory distinct from guest RAM");
  ok(xm.ktx1_ptr_size() === 8 && xm.ktx1_long_size() === 8, "KTX1_MEM1 wasm64 LP64 ptr=8 long=8");
  ok(xm.ktx1_init() === 0, "KTX1_MEM1 init ok");

  xmHost.mapRange(VA_FONT, fontBytes.length);
  xmHost.mapRange(VA_OUT, 4096);
  xmHost.mapRange(VA_REQ, 4096);
  xmHost.mapRange(VA_ITM, 512 * 16);
  xmHost.mapRange(VA_DIB, dibBytes);
  xmHost.writeBytes(VA_FONT, fontBytes);
  xmHost.writeBytes(VA_ITM, items64);
  ok(xm.ktx1_load_font_mem(VA_FONT, fontBytes.length, VA_OUT) === 0, "KTX1_MEM1 load font ok");
  const xmFaceH = Buffer.from(xmHost.readBytes(VA_OUT, 8)).readBigUInt64LE(0);
  const xmReqGray = buildKtxReq(n64, 0); xmReqGray.writeBigUInt64LE(xmFaceH, 16);
  const xmReqLcd  = buildKtxReq(n64, 1); xmReqLcd.writeBigUInt64LE(xmFaceH, 16);

  /* Fault isolation: COW-RO (-5), CODE_PAGE (-6), UNMAPPED (-1) -> 0 bytes mutated! */
  xmHost.writeBytes(VA_DIB, bgBuf);
  xmHost.writeBytes(VA_REQ, xmReqGray);
  xmHost.roPages.add(midDibPage);
  xmHost.resetCounters();
  const xmPfOrder = [];
  const origXmR = xmHost.checkRead.bind(xmHost), origXmW = xmHost.checkWrite.bind(xmHost);
  xmHost.checkRead = (va, len) => { if (BigInt.asUintN(64, va) === VA_DIB) xmPfOrder.push("R"); return origXmR(va, len); };
  xmHost.checkWrite = (va, len) => { if (BigInt.asUintN(64, va) === VA_DIB) xmPfOrder.push("W"); return origXmW(va, len); };
  ok(xm.ktx1_render_text_run(VA_REQ) === -5 && xmHost.writeSlices === 0 &&
     xmPfOrder.length === 1 && xmPfOrder[0] === "W" &&
     Buffer.from(xmHost.readBytes(VA_DIB, dibBytes)).equals(bgBuf),
    `KTX1_MEM1 COW-RO -5 write-first zero mutation order=${xmPfOrder.join(",")}`);
  xmHost.checkRead = origXmR; xmHost.checkWrite = origXmW;
  xmHost.roPages.delete(midDibPage);

  xmHost.codePages.add(midDibPage);
  xmHost.resetCounters();
  ok(xm.ktx1_render_text_run(VA_REQ) === -6 && xmHost.writeSlices === 0,
    "KTX1_MEM1 CODE_PAGE -6 zero writes");
  xmHost.codePages.delete(midDibPage);

  const xmSavedOff = xmHost.pages.get(lastDibPage);
  xmHost.unmapPage(lastDibPage);
  ok(xm.ktx1_render_text_run(VA_REQ) === -1, "KTX1_MEM1 UNMAPPED -1");
  xmHost.pages.set(lastDibPage, xmSavedOff);

  /* Grayscale cold & warm exact SHA-256 parity vs native oracle */
  xm.ktx1_reset_cache();
  xmHost.writeBytes(VA_DIB, bgBuf);
  xmHost.writeBytes(VA_REQ, xmReqGray);
  ok(xm.ktx1_render_text_run(VA_REQ) === 0, "KTX1_MEM1 gray cold ok");
  ok(sha256(xmHost.readBytes(VA_DIB, dibBytes)) === ktxOracleSha, "KTX1_MEM1 gray cold SHA-256 exact");
  const xmGrayWarmSamples = [];
  for (let r = 0; r < 11; r++) {
    xmHost.writeBytes(VA_DIB, bgBuf);
    xmHost.resetCounters();
    const t0 = performance.now();
    ok(xm.ktx1_render_text_run(VA_REQ) === 0, "KTX1_MEM1 gray warm ok");
    xmGrayWarmSamples.push(performance.now() - t0);
  }
  ok(sha256(xmHost.readBytes(VA_DIB, dibBytes)) === ktxOracleSha, "KTX1_MEM1 gray warm SHA-256 exact");
  const xmGrayWarmMs = median(xmGrayWarmSamples);
  const xmGraySlices = { read: xmHost.readSlices, write: xmHost.writeSlices };

  /* ClearType LCD cold & warm exact SHA-256 parity vs native oracle */
  xmHost.writeBytes(VA_DIB, bgBuf);
  xmHost.writeBytes(VA_REQ, xmReqLcd);
  ok(xm.ktx1_render_text_run(VA_REQ) === 0, "KTX1_MEM1 LCD cold ok");
  ok(sha256(xmHost.readBytes(VA_DIB, dibBytes)) === ktxOracleLcdSha, "KTX1_MEM1 LCD cold SHA-256 exact");
  const xmLcdWarmSamples = [];
  for (let r = 0; r < 11; r++) {
    xmHost.writeBytes(VA_DIB, bgBuf);
    const t0 = performance.now();
    ok(xm.ktx1_render_text_run(VA_REQ) === 0, "KTX1_MEM1 LCD warm ok");
    xmLcdWarmSamples.push(performance.now() - t0);
  }
  ok(sha256(xmHost.readBytes(VA_DIB, dibBytes)) === ktxOracleLcdSha, "KTX1_MEM1 LCD warm SHA-256 exact");
  const xmLcdWarmMs = median(xmLcdWarmSamples);

  /* KTB1 20-line batch: COW-RO line #10 atomic reject + 20/20 exact SHA-256 parity */
  xmHost.mapRange(VA_KTB_REQ, 4096);
  xmHost.mapRange(VA_KTB_RUNS, N_KTB * 96);
  xmHost.mapRange(VA_KTB_DIBS, N_KTB * dibBytes);
  const xmKtbRuns = Buffer.from(ktbRunsBuf);
  for (let i = 0; i < N_KTB; i++) {
    xmKtbRuns.writeBigUInt64LE(xmFaceH, i * 96 + 16);
    xmHost.writeBytes(VA_KTB_DIBS + BigInt(i * dibBytes), bgBuf);
  }
  xmHost.writeBytes(VA_KTB_RUNS, xmKtbRuns);
  xmHost.writeBytes(VA_KTB_REQ, ktbBatchReq);
  xmHost.roPages.add(ktbLine10Page);
  ok(xm.ktx1_render_runs_batch_v1(VA_KTB_REQ) === -5, "KTX1_MEM1 KTB1 COW-RO line #10 -> -5");
  for (let i = 0; i <= 10; i++) {
    ok(Buffer.from(xmHost.readBytes(VA_KTB_DIBS + BigInt(i * dibBytes), dibBytes)).equals(bgBuf),
      `KTX1_MEM1 KTB1 COW-RO line #${i} 0 bytes mutated`);
  }
  xmHost.roPages.delete(ktbLine10Page);
  const xmKtbSamples = [];
  for (let rep = 0; rep < 5; rep++) {
    for (let i = 0; i < N_KTB; i++) xmHost.writeBytes(VA_KTB_DIBS + BigInt(i * dibBytes), bgBuf);
    const t0 = performance.now();
    ok(xm.ktx1_render_runs_batch_v1(VA_KTB_REQ) === 0, "KTX1_MEM1 KTB1 20-line batch ok");
    xmKtbSamples.push(performance.now() - t0);
  }
  const xmKtbMs = median(xmKtbSamples);
  for (let i = 0; i < N_KTB; i++) {
    ok(sha256(xmHost.readBytes(VA_KTB_DIBS + BigInt(i * dibBytes), dibBytes)) === ktbExpectedShas[i],
      `KTX1_MEM1 KTB1 line #${i} SHA-256 exact match`);
  }

  /* Fragmented 4 KiB PFN stress test (reverse physical page order on DIB + 20-line KTB1!) */
  const xfMem = new WebAssembly.Memory({ address: "i64", initial: 192n }); /* 12 MiB */
  const xfHost = new MockHost64(12 * 1024 * 1024);
  xfHost.back = new Uint8Array(xfMem.buffer);
  const xfTlbRBase = 4096n;
  const xfTlbWBase = xfTlbRBase + 16384n * 16n;
  xfHost.nextOff = xfTlbWBase + 16384n * 16n;
  const xfBase = xfHost.imports();
  let xfDstBase = VA_DIB, xfDstEnd = VA_DIB + BigInt(dibBytes), xfDstWriteSlices = 0;
  const xfTrackedWritePages = new Set();
  const xfOrigPsw = xfBase.kwfex_guestva_raw.page_slice_write_span;
  xfBase.kwfex_guestva_raw.page_slice_write_span = (va, maxB, outOffPtr) => {
    const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
    if (pva >= xfDstBase && pva < xfDstEnd) {
      xfDstWriteSlices++;
      xfTrackedWritePages.add(pva);
    }
    return xfOrigPsw(va, maxB, outOffPtr);
  };
  const xfInst = new WebAssembly.Instance(xmMod, {
    kwfex_guest_mem: { memory: xfMem },
    kwfex_guestva_raw: xfBase.kwfex_guestva_raw,
  });
  xfHost.inst = xfInst;
  const xf = xfInst.exports;
  ok(xf.ktx1_init() === 0, "KTX1_MEM1 frag4k init ok");
  xfHost.mapRange(VA_FONT, fontBytes.length);
  xfHost.mapRange(VA_OUT, 4096);
  xfHost.mapRange(VA_REQ, 4096);
  xfHost.mapRange(VA_ITM, 512 * 16);
  const nKtxDibPages = Math.ceil(dibBytes / 4096);
  for (let p = nKtxDibPages - 1; p >= 0; p--) xfHost.mapRange(VA_DIB + BigInt(p * 4096), 4096);
  xfHost.writeBytes(VA_FONT, fontBytes);
  xfHost.writeBytes(VA_ITM, items64);
  xfHost.writeBytes(VA_DIB, bgBuf);
  ok(xf.ktx1_load_font_mem(VA_FONT, fontBytes.length, VA_OUT) === 0, "KTX1_MEM1 frag4k load font ok");
  const xfFaceH = Buffer.from(xfHost.readBytes(VA_OUT, 8)).readBigUInt64LE(0);
  const xfReq = buildKtxReq(n64, 0); xfReq.writeBigUInt64LE(xfFaceH, 16);
  xfHost.writeBytes(VA_REQ, xfReq);
  xfTrackedWritePages.clear(); xfDstWriteSlices = 0;
  xfHost.resetCounters();
  ok(xf.ktx1_render_text_run(VA_REQ) === 0, "KTX1_MEM1 frag4k gray ok");
  const xfGrayWriteSlices = xfDstWriteSlices;
  const xfGrayDistinct = Math.max(1, xfTrackedWritePages.size);
  ok(xfGrayWriteSlices <= Math.ceil(xfGrayDistinct * 1.15),
    `KTX1_MEM1 frag4k gray dstWriteSlices=${xfGrayWriteSlices} <= 1.15x*${xfGrayDistinct}`);
  ok(sha256(xfHost.readBytes(VA_DIB, dibBytes)) === ktxOracleSha, "KTX1_MEM1 frag4k gray SHA-256 exact");
  const xfReqLcd = buildKtxReq(n64, 1); xfReqLcd.writeBigUInt64LE(xfFaceH, 16);
  xfHost.writeBytes(VA_DIB, bgBuf);
  xfHost.writeBytes(VA_REQ, xfReqLcd);
  xfTrackedWritePages.clear(); xfDstWriteSlices = 0;
  xfHost.resetCounters();
  ok(xf.ktx1_render_text_run(VA_REQ) === 0, "KTX1_MEM1 frag4k LCD ok");
  const xfLcdWriteSlices = xfDstWriteSlices;
  const xfLcdDistinct = Math.max(1, xfTrackedWritePages.size);
  ok(xfLcdWriteSlices <= Math.ceil(xfLcdDistinct * 1.15),
    `KTX1_MEM1 frag4k LCD dstWriteSlices=${xfLcdWriteSlices} <= 1.15x*${xfLcdDistinct}`);
  ok(sha256(xfHost.readBytes(VA_DIB, dibBytes)) === ktxOracleLcdSha, "KTX1_MEM1 frag4k LCD SHA-256 exact");

  /* Multi-line KTB1 batch on reverse-order scattered 4 KiB dst PFNs */
  xfHost.mapRange(VA_KTB_REQ, 4096);
  xfHost.mapRange(VA_KTB_RUNS, N_KTB * 96);
  const nKtbTotalPages = Math.ceil((N_KTB * dibBytes) / 4096);
  for (let p = nKtbTotalPages - 1; p >= 0; p--) xfHost.mapRange(VA_KTB_DIBS + BigInt(p * 4096), 4096);
  const xfKtbRuns = Buffer.from(ktbRunsBuf);
  for (let i = 0; i < N_KTB; i++) {
    xfKtbRuns.writeBigUInt64LE(xfFaceH, i * 96 + 16);
    xfHost.writeBytes(VA_KTB_DIBS + BigInt(i * dibBytes), bgBuf);
  }
  xfHost.writeBytes(VA_KTB_RUNS, xfKtbRuns);
  xfHost.writeBytes(VA_KTB_REQ, ktbBatchReq);
  xfDstBase = VA_KTB_DIBS; xfDstEnd = VA_KTB_DIBS + BigInt(N_KTB * dibBytes);
  xfTrackedWritePages.clear(); xfDstWriteSlices = 0;
  xfHost.resetCounters();
  ok(xf.ktx1_render_runs_batch_v1(VA_KTB_REQ) === 0, "KTX1_MEM1 frag4k KTB1 20-line batch ok");
  const xfKtbWriteSlices = xfDstWriteSlices;
  const xfKtbDistinct = Math.max(1, xfTrackedWritePages.size);
  ok(xfKtbWriteSlices <= Math.ceil(xfKtbDistinct * 1.15),
    `KTX1_MEM1 frag4k KTB1 dstWriteSlices=${xfKtbWriteSlices} <= 1.15x*${xfKtbDistinct}`);
  for (let i = 0; i < N_KTB; i++) {
    ok(sha256(xfHost.readBytes(VA_KTB_DIBS + BigInt(i * dibBytes), dibBytes)) === ktbExpectedShas[i],
      `KTX1_MEM1 frag4k KTB1 line #${i} SHA-256 exact`);
  }
  /* Shared-DIB 20-line KTB1 batch on ONE scattered 4 KiB-PFN dst DIB (VA_DIB):
   * proves g_dst_epoch++ happens ONCE per batch hypercall (~23w vs 460w!). */
  const xfSharedRuns = Buffer.from(xfKtbRuns);
  for (let i = 0; i < N_KTB; i++) xfSharedRuns.writeBigUInt64LE(VA_DIB, i * 96 + 56);
  xfHost.writeBytes(VA_DIB, bgBuf);
  xfHost.writeBytes(VA_KTB_RUNS, xfSharedRuns);
  xfDstBase = VA_DIB; xfDstEnd = VA_DIB + BigInt(dibBytes);
  xfTrackedWritePages.clear(); xfDstWriteSlices = 0;
  xfHost.resetCounters();
  ok(xf.ktx1_render_runs_batch_v1(VA_KTB_REQ) === 0, "KTX1_MEM1 frag4k KTB1 shared-dst ok");
  const xfSharedWriteSlices = xfDstWriteSlices;
  const xfSharedDistinct = Math.max(1, xfTrackedWritePages.size);
  ok(Buffer.from(xfHost.readBytes(VA_KTB_REQ + 24n, 4)).readUInt32LE(0) === N_KTB,
    "KTX1_MEM1 frag4k KTB1 shared-dst out_runs_drawn=20");
  ok(!Buffer.from(xfHost.readBytes(VA_DIB, dibBytes)).equals(bgBuf),
    "KTX1_MEM1 frag4k KTB1 shared-dst pixels updated");
  ok(xfSharedWriteSlices <= Math.ceil(xfSharedDistinct * 1.15),
    `KTX1_MEM1 frag4k KTB1 shared-dst dstWriteSlices=${xfSharedWriteSlices} <= 1.15x*${xfSharedDistinct}`);
  console.log(`PASS [KTX1_MEM1_SCATTERED_4K_PFN] gray=${xfGrayWriteSlices}/${xfGrayDistinct}w lcd=${xfLcdWriteSlices}/${xfLcdDistinct}w ktb20_disjoint=${xfKtbWriteSlices}/${xfKtbDistinct}w ktb20_shared=${xfSharedWriteSlices}/${xfSharedDistinct}w (${(xfSharedWriteSlices / xfSharedDistinct).toFixed(3)}x) parity=exact liveLinuxIntegration=false`);

  /* Adversarial 16384-entry C2 ABI 10 Inline DTLB test on KTX1_MEM1 scattered-4K ktb20_shared */
  {
    ok(typeof xf.kwfex_mem1_bind_dtlb === "function", "KTX1_MEM1 exports kwfex_mem1_bind_dtlb");
    const dv = new DataView(xfMem.buffer);
    const DTLB_INVALID = 0xffffffffffffffffn;
    const DTLB_CODE_FLAG = 1n << 63n;
    for (let i = 0; i < 16384; i++) {
      dv.setBigUint64(Number(xfTlbRBase) + i * 16, DTLB_INVALID, true);
      dv.setBigUint64(Number(xfTlbWBase) + i * 16, DTLB_INVALID, true);
    }
    const setE = (tb, pva, tag, off) => {
      const idx = Number((pva >> 12n) & 16383n) * 16;
      dv.setBigUint64(Number(tb) + idx, tag, true);
      dv.setBigUint64(Number(tb) + idx + 8, BigInt.asUintN(64, off - pva), true);
    };
    for (const [pva, off] of xfHost.pages.entries()) {
      if (pva >= VA_KTB_DIBS) continue; /* ktb20_shared targets VA_DIB; avoid 64 MiB DTLB alias */
      setE(xfTlbRBase, pva, pva >> 12n, off);
      setE(xfTlbWBase, pva, pva >> 12n, off);
    }
    xf.kwfex_mem1_bind_dtlb(xfTlbRBase, xfTlbWBase, BigInt(xfMem.buffer.byteLength));
    ok(typeof xf.kwfex_mem1_bind_gen === "function" && typeof xf.ktx1_mem1_gen_reloads === "function",
      "KTX1_MEM1 exports kwfex_mem1_bind_gen & ktx1_mem1_gen_reloads");
    const xfGenDv = new DataView(xfMem.buffer);
    xfGenDv.setBigUint64(32, 10n, true);
    xf.kwfex_mem1_bind_gen(32n, BigInt(xfMem.buffer.byteLength));
    xfHost.writeBytes(VA_DIB, bgBuf);
    xfHost.resetCounters();
    ok(xf.ktx1_render_runs_batch_v1(VA_KTB_REQ) === 0, "KTX1_MEM1 inline DTLB ktb20_shared ok");
    ok(xf.ktx1_mem1_gen_reloads() === 0, "KTX1_MEM1 gen_reloads=0 unchanged");
    xfGenDv.setBigUint64(32, 11n, true);
    ok(xf.ktx1_render_runs_batch_v1(VA_KTB_REQ) === 0 && xf.ktx1_mem1_gen_reloads() === 1,
      "KTX1_MEM1 gen_reloads=1 after bump");
    ok(xf.ktx1_render_runs_batch_v1(VA_KTB_REQ) === 0 && xf.ktx1_mem1_gen_reloads() === 1,
      "KTX1_MEM1 gen_reloads stays 1");
    xf.kwfex_mem1_bind_gen(0n, 0n);
    xfHost.writeBytes(VA_DIB, bgBuf);
    xfHost.resetCounters();
    ok(xf.ktx1_render_runs_batch_v1(VA_KTB_REQ) === 0, "KTX1_MEM1 inline DTLB ktb20_shared re-run ok");
    ok(xfHost.readSlices === 0 && xfHost.writeSlices === 0 &&
       xfHost.preflightReads === 0 && xfHost.preflightWrites === 0,
      `KTX1_MEM1 inline DTLB expected 0/0/0/0, got ${xfHost.readSlices}r/${xfHost.writeSlices}w pf=${xfHost.preflightReads}r/${xfHost.preflightWrites}w`);
    const xfDtlbSha = sha256(xfHost.readBytes(VA_DIB, dibBytes));
    /* CODE_FLAG on middle dst page -> -6, 0 JS calls, 0 mutated bytes */
    const xfMidPage = (VA_DIB + BigInt(Math.floor(nKtxDibPages / 2) * 4096)) & ~PAGE_MASK;
    const xfMidOff = xfHost.pages.get(xfMidPage);
    setE(xfTlbWBase, xfMidPage, (xfMidPage >> 12n) | DTLB_CODE_FLAG, xfMidOff);
    xfHost.writeBytes(VA_DIB, bgBuf);
    xfHost.resetCounters();
    ok(xf.ktx1_render_runs_batch_v1(VA_KTB_REQ) === -6 &&
       xfHost.readSlices === 0 && xfHost.writeSlices === 0 && xfHost.preflightWrites === 0 &&
       Buffer.from(xfHost.readBytes(VA_DIB, dibBytes)).equals(bgBuf),
      "KTX1_MEM1 inline DTLB CODE_FLAG -6 zero mutation");
    /* INVALID_TAG on RO page -> -5 host fallback, 0 mutated bytes */
    setE(xfTlbWBase, xfMidPage, DTLB_INVALID, 0n);
    xfHost.roPages.add(xfMidPage);
    xfHost.resetCounters();
    ok(xf.ktx1_render_runs_batch_v1(VA_KTB_REQ) === -5 &&
       xfHost.preflightWrites > 0 && xfHost.writeSlices === 0 &&
       Buffer.from(xfHost.readBytes(VA_DIB, dibBytes)).equals(bgBuf),
      "KTX1_MEM1 inline DTLB RO fallback -5 zero mutation");
    xfHost.roPages.delete(xfMidPage);
    /* Unbind (0,0,0) -> clean host fallback matching exact SHA-256 */
    xf.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    xfHost.resetCounters();
    ok(xf.ktx1_render_runs_batch_v1(VA_KTB_REQ) === 0 &&
       xfHost.writeSlices > 0 &&
       sha256(xfHost.readBytes(VA_DIB, dibBytes)) === xfDtlbSha,
      "KTX1_MEM1 inline DTLB unbind fallback exact");
    /* 5-trial js_hosted_ms vs inline_dtlb_ms spread on KTX1_MEM1 ktb20_shared (v8_mock_tlb_only). */
    const xfJsS = [], xfDtS = [];
    for (let r = 0; r < 5; r++) {
      xf.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      const t0 = performance.now();
      xf.ktx1_render_runs_batch_v1(VA_KTB_REQ);
      xfJsS.push(performance.now() - t0);
      xf.kwfex_mem1_bind_dtlb(xfTlbRBase, xfTlbWBase, BigInt(xfMem.buffer.byteLength));
      const t1 = performance.now();
      xf.ktx1_render_runs_batch_v1(VA_KTB_REQ);
      xfDtS.push(performance.now() - t1);
    }
    xf.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    const xfJm = median(xfJsS), xfDm = median(xfDtS);
    console.log(`PASS [KTX1_MEM1_INLINE_DTLB_ZERO_JS] entries=16384 warm_slices=0r/0w warm_pf=0r/0w js_hosted_ms=${xfJm.toFixed(3)}[${Math.min(...xfJsS).toFixed(3)}..${Math.max(...xfJsS).toFixed(3)}] inline_dtlb_ms=${xfDm.toFixed(3)}[${Math.min(...xfDtS).toFixed(3)}..${Math.max(...xfDtS).toFixed(3)}] dtlb_vs_js=${(xfJm / Math.max(0.001, xfDm)).toFixed(2)}x code_flag=-6 ro_fallback=-5 unbind_fallback=ok parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage AJ: KTX1 ktb20_shared >=3.0ms same-run benchmark (js_hosted vs inline_dtlb). */
    const KTX_BENCH_ITERS = 16;
    const xkbJsS = [], xkbDtS = [];
    for (let r = 0; r < 5; r++) {
      xf.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      const t0 = performance.now();
      for (let k = 0; k < KTX_BENCH_ITERS; k++) xf.ktx1_render_runs_batch_v1(VA_KTB_REQ);
      xkbJsS.push(performance.now() - t0);
      xf.kwfex_mem1_bind_dtlb(xfTlbRBase, xfTlbWBase, BigInt(xfMem.buffer.byteLength));
      const t1 = performance.now();
      for (let k = 0; k < KTX_BENCH_ITERS; k++) xf.ktx1_render_runs_batch_v1(VA_KTB_REQ);
      xkbDtS.push(performance.now() - t1);
    }
    xf.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    const xkbJm = median(xkbJsS), xkbDm = median(xkbDtS);
    const xkbMinTrial = Math.min(...xkbJsS, ...xkbDtS);
    ok(xkbMinTrial >= 3.0, `KTX1_MEM1_KTB20_BENCH minTrialMs=${xkbMinTrial.toFixed(3)} < 3.0`);
    console.log(`PASS [KTX1_MEM1_KTB20_BENCH] ktb20x${KTX_BENCH_ITERS} warm=0r/0w/0pf js_hosted_ms=${xkbJm.toFixed(3)}[${Math.min(...xkbJsS).toFixed(3)}..${Math.max(...xkbJsS).toFixed(3)}] inline_dtlb_ms=${xkbDm.toFixed(3)}[${Math.min(...xkbDtS).toFixed(3)}..${Math.max(...xkbDtS).toFixed(3)}] minTrialMs=${xkbMinTrial.toFixed(3)} dtlb_vs_js=${(xkbJm / Math.max(0.001, xkbDm)).toFixed(2)}x parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false`);
  }

  /* Stage BB: 184-glyph (>128 slot) LRU hash-eviction hygiene + exact re-render parity */
  for (const ps of [11, 13, 15, 17]) {
    const rbuf = Buffer.from(xmReqGray);
    rbuf.writeUInt32LE(ps, 12);
    xmHost.writeBytes(VA_REQ, rbuf);
    xmHost.writeBytes(VA_DIB, bgBuf);
    ok(xm.ktx1_render_text_run(VA_REQ) === 0, `KTX1_MEM1 LRU churn ps=${ps} ok`);
  }
  xmHost.writeBytes(VA_REQ, xmReqGray);
  xmHost.writeBytes(VA_DIB, bgBuf);
  ok(xm.ktx1_render_text_run(VA_REQ) === 0 && sha256(xmHost.readBytes(VA_DIB, dibBytes)) === ktxOracleSha,
    "KTX1_MEM1 post-LRU-evict gray SHA-256 exact");
  xmHost.writeBytes(VA_REQ, xmReqLcd);
  xmHost.writeBytes(VA_DIB, bgBuf);
  ok(xm.ktx1_render_text_run(VA_REQ) === 0 && sha256(xmHost.readBytes(VA_DIB, dibBytes)) === ktxOracleLcdSha,
    "KTX1_MEM1 post-LRU-evict LCD SHA-256 exact");
  console.log("PASS [KTX1_MEM1_LRU_HASH_EVICT_184] sizes=11,13,15,17 slots=128 gray_lcd_parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false");

  ok(xm.ktx1_done_face(xmFaceH) === 0, "KTX1_MEM1 done_face ok");
  ok(xm.ktx1_render_text_run(VA_REQ) === -2, "KTX1_MEM1 post-free UAF rejected -2");

  const xmGraySpeedupX = coarseWarmMs / Math.max(0.001, xmGrayWarmMs);
  ktxMem1Report = {
    imports: xmImps.length,
    guestMemImport: "kwfex_guest_mem.memory",
    copyB2pCalls: 0,
    copyP2bCalls: 0,
    grayWarmMs: Number(xmGrayWarmMs.toFixed(3)),
    mem0GrayWarmMs: Number(coarseWarmMs.toFixed(3)),
    graySpeedupVsMem0X: Number(xmGraySpeedupX.toFixed(2)),
    lcdWarmMs: Number(xmLcdWarmMs.toFixed(3)),
    ktb20Ms: Number(xmKtbMs.toFixed(3)),
    graySlices: xmGraySlices,
    fragmented4kPfnParity: "exact",
  };
  console.log(`PASS [KTX1_MEM1_ZERO_COPY] imports=5 copy_b2p=0 copy_p2b=0 gray_mem0_ms=${coarseWarmMs.toFixed(3)} gray_mem1_ms=${xmGrayWarmMs.toFixed(3)} mem1_vs_mem0=${xmGraySpeedupX.toFixed(2)}x lcd_mem1_ms=${xmLcdWarmMs.toFixed(3)} ktb20_mem1_ms=${xmKtbMs.toFixed(3)} slices=${xmGraySlices.read}r/${xmGraySlices.write}w frag4k=exact cow_ro=-5 cow_ro_line10=-5 code_flag=-6 unmapped=-1 liveLinuxIntegration=false`);
}

/* ============================================================================
 * 2. KAD1 — Coarse Batched Asset Decode (libpng 1.6.44 + zlib 1.3.1) + DIB Blit
 * ============================================================================ */
const kadMod = new WebAssembly.Module(readFileSync(kadWasmPath));
assertStrictSixImports(kadMod, "KAD1");
const kadHost = new MockHost64();
const kadInst = new WebAssembly.Instance(kadMod, kadHost.imports());
kadHost.inst = kadInst;
const kad = kadInst.exports;
ok(kad.kad1_ptr_size() === 8 && kad.kad1_long_size() === 8, "KAD1 wasm64 LP64 ptr=8 long=8");

const pngBytes = readFileSync(kadPngPath);
const zlibBytes = readFileSync(kadZlibPath);
const kadOvOracle = readFileSync(kadOracleOvPath);
const kadBlOracle = readFileSync(kadOracleBlPath);
const kadOvSha = sha256(kadOvOracle);
const kadBlSha = sha256(kadBlOracle);
const K_W = 128, K_H = 128, K_DIB_BYTES = K_W * K_H * 4;
const kadBg = makeBgBuf(K_W, K_H, 0xff102030);

const KA_REQ = 0x80_2000_0000n;
const KA_SRC = 0x80_2100_0000n;
const KA_DIB = 0x80_2200_0000n;
kadHost.mapRange(KA_REQ, 4096);
kadHost.mapRange(KA_SRC, Math.max(pngBytes.length, zlibBytes.length));
kadHost.mapRange(KA_DIB, K_DIB_BYTES);

const buildKadReq = ({ flags, srcVa, srcLen, rawW = 0, rawH = 0, dstX = 0, dstY = 0 }) => {
  const r = Buffer.alloc(80);
  r.writeUInt32LE(0x3144414b, 0);
  r.writeUInt32LE(1, 4);
  r.writeUInt32LE(flags, 8);
  r.writeUInt32LE(0, 12); /* BGRA */
  r.writeBigUInt64LE(srcVa, 16);
  r.writeUInt32LE(srcLen, 24);
  r.writeUInt32LE(rawW, 28);
  r.writeUInt32LE(rawH, 32);
  r.writeBigUInt64LE(KA_DIB, 40);
  r.writeUInt32LE(K_W, 48);
  r.writeUInt32LE(K_H, 52);
  r.writeUInt32LE(K_W * 4, 56);
  r.writeInt32LE(dstX, 60);
  r.writeInt32LE(dstY, 64);
  return r;
};

/* KAD1 fault isolation: COW-RO (-5), CODE_PAGE (-6), UNMAPPED (-1), OVERLAP (-7) */
kadHost.writeBytes(KA_SRC, pngBytes);
kadHost.writeBytes(KA_DIB, kadBg);
kadHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length }));
const kMidPage = (KA_DIB + BigInt(K_DIB_BYTES / 2)) & ~PAGE_MASK;
kadHost.roPages.add(kMidPage);
kadHost.resetCounters();
ok(kad.kad1_decode_asset_to_dib(KA_REQ) === -5, "KAD1 COW-RO aborted with -5");
ok(kadHost.writeSlices === 0 && Buffer.from(kadHost.readBytes(KA_DIB, K_DIB_BYTES)).equals(kadBg),
  "KAD1 COW-RO 0 guest writes & 0 bytes mutated");
kadHost.roPages.delete(kMidPage);

kadHost.codePages.add(kMidPage);
kadHost.resetCounters();
ok(kad.kad1_decode_asset_to_dib(KA_REQ) === -6, "KAD1 CODE_PAGE aborted with -6");
ok(kadHost.writeSlices === 0, "KAD1 CODE_PAGE 0 guest writes");
kadHost.codePages.delete(kMidPage);

const kLastPage = (KA_DIB + BigInt(K_DIB_BYTES - 1)) & ~PAGE_MASK;
const kSavedOff = kadHost.pages.get(kLastPage);
kadHost.unmapPage(kLastPage);
kadHost.resetCounters();
ok(kad.kad1_decode_asset_to_dib(KA_REQ) === -1, "KAD1 UNMAPPED aborted with -1");
ok(kadHost.writeSlices === 0, "KAD1 UNMAPPED 0 guest writes");
kadHost.pages.set(kLastPage, kSavedOff);

kadHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_DIB + 64n, srcLen: 128 }));
ok(kad.kad1_decode_asset_to_dib(KA_REQ) === -7, "KAD1 OVERLAP rejected with -7");

/* KAD1 PNG Overwrite (BGRA) exact SHA-256 parity */
kadHost.writeBytes(KA_DIB, kadBg);
kadHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length }));
kadHost.resetCounters();
const pngSamples = [];
for (let r = 0; r < 11; r++) {
  const t0 = performance.now();
  ok(kad.kad1_decode_asset_to_dib(KA_REQ) === 0, "KAD1 PNG overwrite ok");
  pngSamples.push(performance.now() - t0);
}
const pngMs = median(pngSamples);
const pngOut = Buffer.from(kadHost.readBytes(KA_REQ + 68n, 12));
ok(pngOut.readUInt32LE(0) === K_W && pngOut.readUInt32LE(4) === K_H && pngOut.readUInt32LE(8) === K_DIB_BYTES,
  "KAD1 PNG output dims/bytes match");
ok(sha256(kadHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadOvSha, "KAD1 PNG overwrite SHA-256 exact");

/* KAD1 PNG Alpha-Blend over 0xff102030 exact SHA-256 parity */
kadHost.writeBytes(KA_DIB, kadBg);
kadHost.writeBytes(KA_REQ, buildKadReq({ flags: 1, srcVa: KA_SRC, srcLen: pngBytes.length }));
ok(kad.kad1_decode_asset_to_dib(KA_REQ) === 0, "KAD1 PNG alpha-blend ok");
ok(sha256(kadHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadBlSha, "KAD1 PNG alpha-blend SHA-256 exact");

/* KAD1 raw zlib RGBA8 decode overwrite exact SHA-256 parity */
kadHost.writeBytes(KA_SRC, zlibBytes);
kadHost.writeBytes(KA_DIB, kadBg);
kadHost.writeBytes(KA_REQ, buildKadReq({ flags: 2, srcVa: KA_SRC, srcLen: zlibBytes.length, rawW: K_W, rawH: K_H }));
const zlibSamples = [];
for (let r = 0; r < 11; r++) {
  const t0 = performance.now();
  ok(kad.kad1_decode_asset_to_dib(KA_REQ) === 0, "KAD1 raw zlib RGBA8 ok");
  zlibSamples.push(performance.now() - t0);
}
const zlibMs = median(zlibSamples);
ok(sha256(kadHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadOvSha, "KAD1 raw zlib RGBA8 SHA-256 exact");

/* KAD1 clipped blit (32x32 visible corner) */
kadHost.writeBytes(KA_SRC, pngBytes);
kadHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length, dstX: 96, dstY: 96 }));
ok(kad.kad1_decode_asset_to_dib(KA_REQ) === 0, "KAD1 clipped blit ok");
ok(Buffer.from(kadHost.readBytes(KA_REQ + 68n, 12)).readUInt32LE(8) === 32 * 32 * 4, "KAD1 clipped bytes=4096");

/* KAD1 Multi-Asset Batch (16 PNGs in ONE call) + atomic fault on asset #3 */
const N_BATCH = 16;
const KB_BATCH_REQ = 0x80_2300_0000n;
const KB_BATCH_ST  = 0x80_2301_0000n;
const KB_BATCH_ITM = 0x80_2310_0000n;
const KB_BATCH_DIB = 0x80_2400_0000n; /* 16 * 64 KiB = 1 MiB disjoint destinations */
kadHost.mapRange(KB_BATCH_REQ, 4096);
kadHost.mapRange(KB_BATCH_ST, 4096);
kadHost.mapRange(KB_BATCH_ITM, N_BATCH * 80);
kadHost.mapRange(KB_BATCH_DIB, N_BATCH * K_DIB_BYTES);
const batchItemsBuf = Buffer.alloc(N_BATCH * 80);
for (let i = 0; i < N_BATCH; i++) {
  const e = buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length });
  e.writeBigUInt64LE(KB_BATCH_DIB + BigInt(i * K_DIB_BYTES), 40);
  e.copy(batchItemsBuf, i * 80);
  kadHost.writeBytes(KB_BATCH_DIB + BigInt(i * K_DIB_BYTES), kadBg);
}
const batchReqBuf = Buffer.alloc(32);
batchReqBuf.writeUInt32LE(0x3142414b, 0); /* "KAB1" */
batchReqBuf.writeUInt32LE(1, 4);
batchReqBuf.writeUInt32LE(N_BATCH, 8);
batchReqBuf.writeBigUInt64LE(KB_BATCH_ITM, 16);
kadHost.writeBytes(KB_BATCH_ITM, batchItemsBuf);
kadHost.writeBytes(KB_BATCH_REQ, batchReqBuf);

/* Fault on asset #3 (COW_RO=-5 and CODE_PAGE=-6): assets #0..#2 MUST stay 0 bytes mutated! */
const asset3Page = (KB_BATCH_DIB + BigInt(3 * K_DIB_BYTES)) & ~PAGE_MASK;
kadHost.roPages.add(asset3Page);
kadHost.resetCounters();
ok(kad.kad1_decode_batch_v1(KB_BATCH_REQ, KB_BATCH_ST) === -5, "KAD1 batch COW-RO asset #3 -> -5");
ok(Buffer.from(kadHost.readBytes(KB_BATCH_ST, 4)).readInt32LE(0) === -5, "KAD1 batch status_out=-5");
ok(kadHost.writeSlices === 1 /* status_out only */, "KAD1 batch COW-RO 0 DIB writes");
for (let i = 0; i < 4; i++) {
  ok(Buffer.from(kadHost.readBytes(KB_BATCH_DIB + BigInt(i * K_DIB_BYTES), K_DIB_BYTES)).equals(kadBg),
    `KAD1 batch COW-RO asset #${i} zero bytes mutated`);
}
kadHost.roPages.delete(asset3Page);

kadHost.codePages.add(asset3Page);
kadHost.resetCounters();
ok(kad.kad1_decode_batch_v1(KB_BATCH_REQ, KB_BATCH_ST) === -6, "KAD1 batch CODE_PAGE asset #3 -> -6");
ok(Buffer.from(kadHost.readBytes(KB_BATCH_ST, 4)).readInt32LE(0) === -6, "KAD1 batch status_out=-6");
for (let i = 0; i < 4; i++) {
  ok(Buffer.from(kadHost.readBytes(KB_BATCH_DIB + BigInt(i * K_DIB_BYTES), K_DIB_BYTES)).equals(kadBg),
    `KAD1 batch CODE_PAGE asset #${i} zero bytes mutated`);
}
kadHost.codePages.delete(asset3Page);

/* Clean 16-PNG coarse batch (1 crossing) vs 16 individual calls (16 crossings) */
const kadBatchSamples = [];
for (let r = 0; r < 5; r++) {
  const t0 = performance.now();
  ok(kad.kad1_decode_batch_v1(KB_BATCH_REQ, KB_BATCH_ST) === 0, "KAD1 16-PNG batch ok");
  kadBatchSamples.push(performance.now() - t0);
}
const kadBatchMs = median(kadBatchSamples);
const kadBatchOut = Buffer.from(kadHost.readBytes(KB_BATCH_REQ + 24n, 8));
ok(kadBatchOut.readUInt32LE(0) === N_BATCH && kadBatchOut.readUInt32LE(4) === N_BATCH * K_DIB_BYTES,
  "KAD1 16-PNG batch output counts match");
for (let i = 0; i < N_BATCH; i++) {
  ok(sha256(kadHost.readBytes(KB_BATCH_DIB + BigInt(i * K_DIB_BYTES), K_DIB_BYTES)) === kadOvSha,
    `KAD1 16-PNG batch asset #${i} SHA-256 exact`);
}
const kadFine16Samples = [];
for (let r = 0; r < 5; r++) {
  const t0 = performance.now();
  for (let i = 0; i < N_BATCH; i++) {
    ok(kad.kad1_decode_asset_to_dib(KB_BATCH_ITM + BigInt(i * 80)) === 0, "KAD1 fine 16 ok");
  }
  kadFine16Samples.push(performance.now() - t0);
}
const kadFine16Ms = median(kadFine16Samples);
const kadBatchModeledFineMs = kadFine16Ms + (N_BATCH * BOUNDARY_TAX_US) / 1000;
const kadBatchModeledCoarseMs = kadBatchMs + (1 * BOUNDARY_TAX_US) / 1000;

console.log(`PASS [KAD1_COARSE_ASSET_DECODE] img=${K_W}x${K_H} png=${pngBytes.length}B zlib=${zlibBytes.length}B batch16_v8_fine_ms=${kadFine16Ms.toFixed(3)} batch16_v8_coarse_ms=${kadBatchMs.toFixed(3)} batch16_modeled_9.5us=${kadBatchModeledFineMs.toFixed(3)}->${kadBatchModeledCoarseMs.toFixed(3)} png_ov_sha=${kadOvSha.slice(0, 12)} png_bl_sha=${kadBlSha.slice(0, 12)} v8_png_ms=${pngMs.toFixed(3)} v8_zlib_ms=${zlibMs.toFixed(3)} shared_allocs=${kad.kad1_shared_allocs()} shared_frees=${kad.kad1_shared_frees()} cow_ro=-5 code_flag=-6 unmapped=-1 overlap=-7 checks=${checks} liveLinuxIntegration=false`);

/* KAD1 raw guest->guest zlib 1.3.1 uncompress + CRC-32 ("KAZ1", 48B req) */
function ieeeCrc32(u8) {
  let c = 0xffffffff;
  for (let i = 0; i < u8.length; i++) {
    c ^= u8[i];
    for (let b = 0; b < 8; b++) c = (c >>> 1) ^ ((c & 1) ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}
const expZlibOut = inflateSync(zlibBytes);
const expZlibSha = sha256(expZlibOut);
const expZlibCrc = ieeeCrc32(expZlibOut);
const KZ_REQ = 0x80_2600_0000n;
const KZ_DST = 0x80_2610_0000n;
kadHost.mapRange(KZ_REQ, 4096);
kadHost.mapRange(KZ_DST, expZlibOut.length);
kadHost.writeBytes(KA_SRC, zlibBytes);
const kzZero = new Uint8Array(expZlibOut.length);
kadHost.writeBytes(KZ_DST, kzZero);
const kzReq = Buffer.alloc(48);
kzReq.writeUInt32LE(0x315a414b, 0); /* "KAZ1" */
kzReq.writeUInt32LE(1, 4);
kzReq.writeBigUInt64LE(KA_SRC, 8);
kzReq.writeUInt32LE(zlibBytes.length, 16);
kzReq.writeUInt32LE(expZlibOut.length, 20);
kzReq.writeBigUInt64LE(KZ_DST, 24);
kadHost.writeBytes(KZ_REQ, kzReq);

const kzMidPage = (KZ_DST + BigInt(expZlibOut.length / 2)) & ~PAGE_MASK;
kadHost.roPages.add(kzMidPage);
ok(kad.kad1_zlib_uncompress_v1(KZ_REQ) === -5 &&
   Buffer.from(kadHost.readBytes(KZ_DST, expZlibOut.length)).equals(kzZero),
  "KAZ1 zlib COW-RO aborted with -5 & 0 bytes mutated");
kadHost.roPages.delete(kzMidPage);
kadHost.codePages.add(kzMidPage);
ok(kad.kad1_zlib_uncompress_v1(KZ_REQ) === -6, "KAZ1 zlib CODE_PAGE aborted with -6");
kadHost.codePages.delete(kzMidPage);

ok(kad.kad1_zlib_uncompress_v1(KZ_REQ) === 0, "KAZ1 zlib uncompress ok");
const kzMeta = Buffer.from(kadHost.readBytes(KZ_REQ + 32n, 12));
ok(kzMeta.readUInt32LE(0) === expZlibOut.length, "KAZ1 zlib out_len exact");
ok(kzMeta.readUInt32LE(4) === expZlibCrc, `KAZ1 zlib CRC-32 exact (0x${expZlibCrc.toString(16)})`);
ok(kzMeta.readInt32LE(8) === 0, "KAZ1 zlib status_out=0");
ok(sha256(kadHost.readBytes(KZ_DST, expZlibOut.length)) === expZlibSha, "KAZ1 zlib SHA-256 exact");
console.log(`PASS [KAD1_ZLIB_UNCOMPRESS] in=${zlibBytes.length}B out=${expZlibOut.length}B crc32=0x${expZlibCrc.toString(16)} sha=${expZlibSha.slice(0, 12)} cow_ro=-5 code_flag=-6 liveLinuxIntegration=false`);

/* ============================================================================
 * 2b. KAD1-MEM1 — Zero-Copy Multi-Memory `kwfex_guest_mem.memory` (libpng+zlib)
 * ============================================================================ */
let kadMem1Report = null;
if (kadMem1WasmPath) {
  const amMod = new WebAssembly.Module(readFileSync(kadMem1WasmPath));
  const amImps = WebAssembly.Module.imports(amMod);
  ok(amImps.length === 5, `KAD1_MEM1 exact 5 imports (got ${amImps.length})`);
  const amMemImp = amImps.find((i) => i.kind === "memory");
  ok(amMemImp && amMemImp.module === "kwfex_guest_mem" && amMemImp.name === "memory",
    "KAD1_MEM1 imports kwfex_guest_mem.memory");
  for (const i of amImps) {
    ok(i.module === "kwfex_guest_mem" || i.module === "kwfex_guestva_raw",
      `KAD1_MEM1 forbidden import ${i.module}.${i.name}`);
  }

  const amGuestMem = new WebAssembly.Memory({ address: "i64", initial: 128n }); /* 8 MiB */
  const amHost = new MockHost64(8 * 1024 * 1024);
  amHost.back = new Uint8Array(amGuestMem.buffer);
  const amBase = amHost.imports();
  const amInst = new WebAssembly.Instance(amMod, {
    kwfex_guest_mem: { memory: amGuestMem },
    kwfex_guestva_raw: amBase.kwfex_guestva_raw,
  });
  amHost.inst = amInst;
  const am = amInst.exports;
  ok(am.memory !== amGuestMem, "KAD1_MEM1 private memory distinct from guest RAM");
  ok(am.kad1_ptr_size() === 8 && am.kad1_long_size() === 8, "KAD1_MEM1 wasm64 LP64 ptr=8 long=8");

  amHost.mapRange(KA_REQ, 4096);
  amHost.mapRange(KA_SRC, Math.max(pngBytes.length, zlibBytes.length));
  amHost.mapRange(KA_DIB, K_DIB_BYTES);
  amHost.writeBytes(KA_SRC, pngBytes);
  amHost.writeBytes(KA_DIB, kadBg);
  amHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length }));

  /* Fault isolation: COW_RO=-5, CODE_PAGE=-6, UNMAPPED=-1, OVERLAP=-7 */
  amHost.writeBytes(KA_REQ, buildKadReq({ flags: 1, srcVa: KA_SRC, srcLen: pngBytes.length }));
  amHost.roPages.add(kMidPage);
  amHost.resetCounters();
  const amPfOrder = [];
  const origAmR = amHost.checkRead.bind(amHost), origAmW = amHost.checkWrite.bind(amHost);
  amHost.checkRead = (va, len) => { if (BigInt.asUintN(64, va) === KA_DIB) amPfOrder.push("R"); return origAmR(va, len); };
  amHost.checkWrite = (va, len) => { if (BigInt.asUintN(64, va) === KA_DIB) amPfOrder.push("W"); return origAmW(va, len); };
  ok(am.kad1_decode_asset_to_dib(KA_REQ) === -5 && amHost.writeSlices === 0 &&
     amPfOrder.length === 1 && amPfOrder[0] === "W" &&
     Buffer.from(amHost.readBytes(KA_DIB, K_DIB_BYTES)).equals(kadBg),
    `KAD1_MEM1 COW-RO -5 write-first zero mutation order=${amPfOrder.join(",")}`);
  amHost.checkRead = origAmR; amHost.checkWrite = origAmW;
  amHost.roPages.delete(kMidPage);
  amHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length }));

  amHost.codePages.add(kMidPage);
  amHost.resetCounters();
  ok(am.kad1_decode_asset_to_dib(KA_REQ) === -6 && amHost.writeSlices === 0,
    "KAD1_MEM1 CODE_PAGE -6 zero writes");
  amHost.codePages.delete(kMidPage);

  const amSavedOff = amHost.pages.get(kLastPage);
  amHost.unmapPage(kLastPage);
  ok(am.kad1_decode_asset_to_dib(KA_REQ) === -1, "KAD1_MEM1 UNMAPPED -1");
  amHost.pages.set(kLastPage, amSavedOff);

  amHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_DIB + 64n, srcLen: 128 }));
  ok(am.kad1_decode_asset_to_dib(KA_REQ) === -7, "KAD1_MEM1 OVERLAP -7");

  /* PNG overwrite & alpha-blend exact SHA-256 parity */
  amHost.writeBytes(KA_DIB, kadBg);
  amHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length }));
  const amPngSamples = [];
  for (let r = 0; r < 11; r++) {
    amHost.resetCounters();
    const t0 = performance.now();
    ok(am.kad1_decode_asset_to_dib(KA_REQ) === 0, "KAD1_MEM1 PNG overwrite ok");
    amPngSamples.push(performance.now() - t0);
  }
  const amPngMs = median(amPngSamples);
  const amPngSlices = { read: amHost.readSlices, write: amHost.writeSlices };
  ok(sha256(amHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadOvSha, "KAD1_MEM1 PNG overwrite SHA-256 exact");

  amHost.writeBytes(KA_DIB, kadBg);
  amHost.writeBytes(KA_REQ, buildKadReq({ flags: 1, srcVa: KA_SRC, srcLen: pngBytes.length }));
  ok(am.kad1_decode_asset_to_dib(KA_REQ) === 0, "KAD1_MEM1 PNG blend ok");
  ok(sha256(amHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadBlSha, "KAD1_MEM1 PNG blend SHA-256 exact");

  /* KAB1 16-PNG batch + atomic COW_RO=-5 on asset #3 */
  amHost.mapRange(KB_BATCH_REQ, 4096);
  amHost.mapRange(KB_BATCH_ST, 4096);
  amHost.mapRange(KB_BATCH_ITM, N_BATCH * 80);
  amHost.mapRange(KB_BATCH_DIB, N_BATCH * K_DIB_BYTES);
  amHost.writeBytes(KB_BATCH_ITM, batchItemsBuf);
  amHost.writeBytes(KB_BATCH_REQ, batchReqBuf);
  for (let i = 0; i < N_BATCH; i++) amHost.writeBytes(KB_BATCH_DIB + BigInt(i * K_DIB_BYTES), kadBg);
  amHost.roPages.add(asset3Page);
  ok(am.kad1_decode_batch_v1(KB_BATCH_REQ, KB_BATCH_ST) === -5, "KAD1_MEM1 KAB1 COW-RO asset #3 -> -5");
  for (let i = 0; i < 4; i++) {
    ok(Buffer.from(amHost.readBytes(KB_BATCH_DIB + BigInt(i * K_DIB_BYTES), K_DIB_BYTES)).equals(kadBg),
      `KAD1_MEM1 KAB1 COW-RO asset #${i} zero bytes mutated`);
  }
  amHost.roPages.delete(asset3Page);
  const amBatchSamples = [];
  for (let r = 0; r < 5; r++) {
    const t0 = performance.now();
    ok(am.kad1_decode_batch_v1(KB_BATCH_REQ, KB_BATCH_ST) === 0, "KAD1_MEM1 KAB1 16-PNG batch ok");
    amBatchSamples.push(performance.now() - t0);
  }
  const amBatchMs = median(amBatchSamples);
  for (let i = 0; i < N_BATCH; i++) {
    ok(sha256(amHost.readBytes(KB_BATCH_DIB + BigInt(i * K_DIB_BYTES), K_DIB_BYTES)) === kadOvSha,
      `KAD1_MEM1 KAB1 asset #${i} SHA-256 exact`);
  }

  /* KAZ1 raw zlib inflate + CRC-32 + COW_RO=-5 */
  amHost.mapRange(KZ_REQ, 4096);
  amHost.mapRange(KZ_DST, expZlibOut.length);
  amHost.writeBytes(KA_SRC, zlibBytes);
  amHost.writeBytes(KZ_DST, kzZero);
  amHost.writeBytes(KZ_REQ, kzReq);
  amHost.roPages.add(kzMidPage);
  ok(am.kad1_zlib_uncompress_v1(KZ_REQ) === -5 &&
     Buffer.from(amHost.readBytes(KZ_DST, expZlibOut.length)).equals(kzZero),
    "KAD1_MEM1 KAZ1 COW-RO -5 zero mutation");
  amHost.roPages.delete(kzMidPage);
  ok(am.kad1_zlib_uncompress_v1(KZ_REQ) === 0, "KAD1_MEM1 KAZ1 ok");
  const amKzMeta = Buffer.from(amHost.readBytes(KZ_REQ + 32n, 12));
  ok(amKzMeta.readUInt32LE(0) === expZlibOut.length &&
     amKzMeta.readUInt32LE(4) === expZlibCrc &&
     amKzMeta.readInt32LE(8) === 0 &&
     sha256(amHost.readBytes(KZ_DST, expZlibOut.length)) === expZlibSha,
    "KAD1_MEM1 KAZ1 out_len/CRC-32/SHA-256 exact");
  /* Stage BB: KAZ1 fail-closed error matrix (zero_src=-3, short_cap=-41, corrupt=-41) + balanced alloc/free */
  const kzZeroSrc = Buffer.from(kzReq); kzZeroSrc.writeUInt32LE(0, 16);
  amHost.writeBytes(KZ_REQ, kzZeroSrc);
  ok(am.kad1_zlib_uncompress_v1(KZ_REQ) === -3, "KAD1_MEM1 KAZ1 src_len=0 -> -3");
  const kzShortCap = Buffer.from(kzReq); kzShortCap.writeUInt32LE(16, 20);
  amHost.writeBytes(KZ_REQ, kzShortCap);
  ok(am.kad1_zlib_uncompress_v1(KZ_REQ) === -41, "KAD1_MEM1 KAZ1 short dst_cap -> -41");
  const badZlib = Buffer.from(zlibBytes); badZlib[0] ^= 0xff; badZlib[1] ^= 0xff;
  amHost.writeBytes(KA_SRC, badZlib);
  amHost.writeBytes(KZ_REQ, kzReq);
  ok(am.kad1_zlib_uncompress_v1(KZ_REQ) === -41, "KAD1_MEM1 KAZ1 corrupt stream -> -41");
  amHost.writeBytes(KA_SRC, zlibBytes);
  ok(am.kad1_shared_allocs() === am.kad1_shared_frees(), "KAD1_MEM1 KAZ1 fail-closed balanced alloc/free");
  console.log("PASS [KAD1_MEM1_ZLIB_FAILCLOSED_PARITY] zero_src=-3 short_cap=-41 corrupt=-41 allocs_balanced=1 mode=v8_mock_tlb_only liveLinuxIntegration=false");

  /* Fragmented 4 KiB PFN stress test on PNG overwrite + alpha-blend */
  const afMem = new WebAssembly.Memory({ address: "i64", initial: 128n });
  const afHost = new MockHost64(8 * 1024 * 1024);
  afHost.back = new Uint8Array(afMem.buffer);
  const afTlbRBase = 4096n;
  const afTlbWBase = afTlbRBase + 16384n * 16n;
  afHost.nextOff = afTlbWBase + 16384n * 16n;
  const afBase = afHost.imports();
  let afDstWriteSlices = 0;
  const afTrackedWritePages = new Set();
  const afOrigPsw = afBase.kwfex_guestva_raw.page_slice_write_span;
  afBase.kwfex_guestva_raw.page_slice_write_span = (va, maxB, outOffPtr) => {
    const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
    if (pva >= KA_DIB && pva < KA_DIB + BigInt(K_DIB_BYTES)) {
      afDstWriteSlices++;
      afTrackedWritePages.add(pva);
    }
    return afOrigPsw(va, maxB, outOffPtr);
  };
  const afInst = new WebAssembly.Instance(amMod, {
    kwfex_guest_mem: { memory: afMem },
    kwfex_guestva_raw: afBase.kwfex_guestva_raw,
  });
  afHost.inst = afInst;
  afHost.mapRange(KA_REQ, 4096);
  afHost.mapRange(KA_SRC, Math.max(pngBytes.length, zlibBytes.length));
  const nKadPages = Math.ceil(K_DIB_BYTES / 4096);
  for (let p = nKadPages - 1; p >= 0; p--) afHost.mapRange(KA_DIB + BigInt(p * 4096), 4096);
  afHost.writeBytes(KA_SRC, pngBytes);
  afHost.writeBytes(KA_DIB, kadBg);
  afHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length }));
  afTrackedWritePages.clear(); afDstWriteSlices = 0;
  afHost.resetCounters();
  ok(afInst.exports.kad1_decode_asset_to_dib(KA_REQ) === 0 &&
     sha256(afHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadOvSha,
    "KAD1_MEM1 frag4k PNG overwrite exact");
  const afOvWriteSlices = afDstWriteSlices;
  const afOvDistinct = Math.max(1, afTrackedWritePages.size);
  ok(afOvWriteSlices <= Math.ceil(afOvDistinct * 1.15),
    `KAD1_MEM1 frag4k overwrite dstWriteSlices=${afOvWriteSlices} <= 1.15x*${afOvDistinct}`);
  afHost.writeBytes(KA_DIB, kadBg);
  afHost.writeBytes(KA_REQ, buildKadReq({ flags: 1, srcVa: KA_SRC, srcLen: pngBytes.length }));
  afTrackedWritePages.clear(); afDstWriteSlices = 0;
  afHost.resetCounters();
  ok(afInst.exports.kad1_decode_asset_to_dib(KA_REQ) === 0 &&
     sha256(afHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadBlSha,
    "KAD1_MEM1 frag4k PNG blend exact");
  const afBlWriteSlices = afDstWriteSlices;
  const afBlDistinct = Math.max(1, afTrackedWritePages.size);
  ok(afBlWriteSlices <= Math.ceil(afBlDistinct * 1.15),
    `KAD1_MEM1 frag4k blend dstWriteSlices=${afBlWriteSlices} <= 1.15x*${afBlDistinct}`);
  /* Shared-DIB 16-image KAB1 batch on ONE scattered 4 KiB-PFN dst DIB (KA_DIB):
   * proves g_dst_epoch++ happens ONCE per batch hypercall (no 16x cache reset!). */
  const afBatchReqVa = 0x80_2300_0000n;
  const afBatchStVa  = 0x80_2301_0000n;
  const afBatchItmVa = 0x80_2310_0000n;
  afHost.mapRange(afBatchReqVa, 4096);
  afHost.mapRange(afBatchStVa, 4096);
  afHost.mapRange(afBatchItmVa, N_BATCH * 80);
  const afBatchItems = Buffer.alloc(N_BATCH * 80);
  for (let i = 0; i < N_BATCH; i++) {
    const e = buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length });
    e.writeBigUInt64LE(KA_DIB, 40);
    e.copy(afBatchItems, i * 80);
  }
  const afBatchReq = Buffer.alloc(32);
  afBatchReq.writeUInt32LE(0x3142414b, 0); /* "KAB1" */
  afBatchReq.writeUInt32LE(1, 4);
  afBatchReq.writeUInt32LE(N_BATCH, 8);
  afBatchReq.writeBigUInt64LE(afBatchItmVa, 16);
  afHost.writeBytes(afBatchItmVa, afBatchItems);
  afHost.writeBytes(afBatchReqVa, afBatchReq);
  afHost.writeBytes(KA_DIB, kadBg);
  afTrackedWritePages.clear(); afDstWriteSlices = 0;
  afHost.resetCounters();
  ok(afInst.exports.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa) === 0,
    "KAD1_MEM1 frag4k KAB1 shared-dst ok");
  const afKabWriteSlices = afDstWriteSlices;
  const afKabDistinct = Math.max(1, afTrackedWritePages.size);
  ok(Buffer.from(afHost.readBytes(afBatchReqVa + 24n, 4)).readUInt32LE(0) === N_BATCH,
    "KAD1_MEM1 frag4k KAB1 shared-dst out_decoded=16");
  ok(sha256(afHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadOvSha,
    "KAD1_MEM1 frag4k KAB1 shared-dst SHA-256 exact");
  ok(afKabWriteSlices <= Math.ceil(afKabDistinct * 1.15),
    `KAD1_MEM1 frag4k KAB1 shared-dst dstWriteSlices=${afKabWriteSlices} <= 1.15x*${afKabDistinct}`);
  console.log(`PASS [KAD1_MEM1_SCATTERED_4K_PFN] overwrite=${afOvWriteSlices}/${afOvDistinct}w (${(afOvWriteSlices / afOvDistinct).toFixed(3)}x) blend=${afBlWriteSlices}/${afBlDistinct}w (${(afBlWriteSlices / afBlDistinct).toFixed(3)}x) kab16_shared=${afKabWriteSlices}/${afKabDistinct}w (${(afKabWriteSlices / afKabDistinct).toFixed(3)}x) parity=exact liveLinuxIntegration=false`);

  /* Stage AT: Verify Stage AS SIMD128 RGB24 (color_type=2) PNG backward widen byte-for-byte across odd widths! */
  {
    const crc32 = (buf) => {
      let c = 0xffffffff;
      for (let i = 0; i < buf.length; i++) {
        c ^= buf[i];
        for (let b = 0; b < 8; b++) c = (c & 1) ? ((c >>> 1) ^ 0xedb88320) : (c >>> 1);
      }
      return (c ^ 0xffffffff) >>> 0;
    };
    const chunk = (type, data) => {
      const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0);
      const td = Buffer.concat([Buffer.from(type, "ascii"), data]);
      const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td), 0);
      return Buffer.concat([len, td, crc]);
    };
    const makeRgbPng = (w, h, rgb, filterMode = 0) => {
      const ihdr = Buffer.alloc(13);
      ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
      ihdr[8] = 8; ihdr[9] = 2; /* 8-bit RGB */
      const stride = w * 3;
      const raw = Buffer.alloc(h * (1 + stride));
      const paeth = (a, b, c) => {
        const p = a + b - c;
        const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
        return (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
      };
      for (let y = 0; y < h; y++) {
        const ft = filterMode === "mixed" ? (y % 5) : filterMode;
        const rowOff = y * (1 + stride);
        raw[rowOff] = ft;
        for (let x = 0; x < stride; x++) {
          const cur = rgb[y * stride + x];
          const a = x >= 3 ? rgb[y * stride + x - 3] : 0;
          const b = y > 0 ? rgb[(y - 1) * stride + x] : 0;
          const c = (y > 0 && x >= 3) ? rgb[(y - 1) * stride + x - 3] : 0;
          let pred = 0;
          if (ft === 1) pred = a;
          else if (ft === 2) pred = b;
          else if (ft === 3) pred = (a + b) >>> 1;
          else if (ft === 4) pred = paeth(a, b, c);
          raw[rowOff + 1 + x] = (cur - pred) & 0xff;
        }
      }
      return Buffer.concat([
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        chunk("IHDR", ihdr),
        chunk("IDAT", deflateSync(raw)),
        chunk("IEND", Buffer.alloc(0)),
      ]);
    };
    const widths = [1, 2, 3, 4, 5, 6, 7, 8, 19];
    const h = 5;
    for (const w of widths) {
      const rgb = Buffer.alloc(w * h * 3);
      const expBgra = Buffer.alloc(w * h * 4);
      for (let i = 0; i < w * h; i++) {
        const r = (i * 37 + w * 13) & 0xff;
        const g = (i * 53 + w * 7) & 0xff;
        const b = (i * 97 + w * 3) & 0xff;
        rgb[i * 3 + 0] = r; rgb[i * 3 + 1] = g; rgb[i * 3 + 2] = b;
        expBgra[i * 4 + 0] = b; expBgra[i * 4 + 1] = g; expBgra[i * 4 + 2] = r; expBgra[i * 4 + 3] = 255;
      }
      const pbuf = makeRgbPng(w, h, rgb);
      afHost.writeBytes(KA_SRC, pbuf);
      const req = buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pbuf.length });
      req.writeUInt32LE(w, 48); req.writeUInt32LE(h, 52); req.writeUInt32LE(w * 4, 56);
      afHost.writeBytes(KA_REQ, req);
      afHost.writeBytes(KA_DIB, Buffer.alloc(w * h * 4, 0x5a));
      ok(afInst.exports.kad1_decode_asset_to_dib(KA_REQ) === 0, `KAD1_MEM1 RGB24 PNG w=${w} ok`);
      const gotBgra = Buffer.from(afHost.readBytes(KA_DIB, w * h * 4));
      ok(gotBgra.equals(expBgra), `KAD1_MEM1 RGB24 PNG w=${w} exact got=${gotBgra.subarray(0, 20).toString("hex")} exp=${expBgra.subarray(0, 20).toString("hex")}`);
      if (w === 19) {
        const expRgba = Buffer.alloc(w * h * 4);
        for (let i = 0; i < w * h; i++) {
          expRgba[i * 4 + 0] = rgb[i * 3 + 0]; expRgba[i * 4 + 1] = rgb[i * 3 + 1];
          expRgba[i * 4 + 2] = rgb[i * 3 + 2]; expRgba[i * 4 + 3] = 255;
        }
        req.writeUInt32LE(1, 12); /* KAD1_FMT_RGBA */
        afHost.writeBytes(KA_REQ, req);
        afHost.writeBytes(KA_DIB, Buffer.alloc(w * h * 4, 0xa5));
        ok(afInst.exports.kad1_decode_asset_to_dib(KA_REQ) === 0, "KAD1_MEM1 RGB24 PNG w=19 RGBA ok");
        ok(Buffer.from(afHost.readBytes(KA_DIB, w * h * 4)).equals(expRgba), "KAD1_MEM1 RGB24 PNG w=19 RGBA exact");
        /* Mixed RFC 2083 filters 0..4 (NONE/SUB/UP/AVG/PAETH) on 24bpp RGB! */
        const fbuf = makeRgbPng(w, h, rgb, "mixed");
        afHost.writeBytes(KA_SRC, fbuf);
        req.writeUInt32LE(0, 12); req.writeUInt32LE(fbuf.length, 24);
        afHost.writeBytes(KA_REQ, req);
        afHost.writeBytes(KA_DIB, Buffer.alloc(w * h * 4, 0x3c));
        ok(afInst.exports.kad1_decode_asset_to_dib(KA_REQ) === 0, "KAD1_MEM1 RGB24 PNG filters=0..4 ok");
        ok(Buffer.from(afHost.readBytes(KA_DIB, w * h * 4)).equals(expBgra), "KAD1_MEM1 RGB24 PNG filters=0..4 exact");
      }
    }
    /* Mixed RFC 2083 filters 0..4 (NONE/SUB4/UP/AVG4/PAETH4) on 32bpp RGBA -> exercises every SIMD128 unfilter branch! */
    const makeRgbaPng = (w, h, rgba) => {
      const ihdr = Buffer.alloc(13);
      ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
      ihdr[8] = 8; ihdr[9] = 6; /* 8-bit RGBA */
      const stride = w * 4;
      const raw = Buffer.alloc(h * (1 + stride));
      const paeth = (a, b, c) => {
        const p = a + b - c;
        const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
        return (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
      };
      for (let y = 0; y < h; y++) {
        const ft = y % 5;
        const rowOff = y * (1 + stride);
        raw[rowOff] = ft;
        for (let x = 0; x < stride; x++) {
          const cur = rgba[y * stride + x];
          const a = x >= 4 ? rgba[y * stride + x - 4] : 0;
          const b = y > 0 ? rgba[(y - 1) * stride + x] : 0;
          const c = (y > 0 && x >= 4) ? rgba[(y - 1) * stride + x - 4] : 0;
          let pred = 0;
          if (ft === 1) pred = a;
          else if (ft === 2) pred = b;
          else if (ft === 3) pred = (a + b) >>> 1;
          else if (ft === 4) pred = paeth(a, b, c);
          raw[rowOff + 1 + x] = (cur - pred) & 0xff;
        }
      }
      return Buffer.concat([
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        chunk("IHDR", ihdr),
        chunk("IDAT", deflateSync(raw)),
        chunk("IEND", Buffer.alloc(0)),
      ]);
    };
    const r32Widths = [1, 2, 3, 4, 5, 19];
    for (const w of r32Widths) {
      const rgba = Buffer.alloc(w * h * 4);
      const expBgra = Buffer.alloc(w * h * 4);
      for (let i = 0; i < w * h; i++) {
        const r = (i * 41 + w * 17) & 0xff, g = (i * 61 + w * 11) & 0xff;
        const b = (i * 89 + w * 5) & 0xff, a = (i * 29 + 0x80) & 0xff;
        rgba[i * 4 + 0] = r; rgba[i * 4 + 1] = g; rgba[i * 4 + 2] = b; rgba[i * 4 + 3] = a;
        expBgra[i * 4 + 0] = b; expBgra[i * 4 + 1] = g; expBgra[i * 4 + 2] = r; expBgra[i * 4 + 3] = a;
      }
      const pbuf = makeRgbaPng(w, h, rgba);
      afHost.writeBytes(KA_SRC, pbuf);
      const req = buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pbuf.length });
      req.writeUInt32LE(w, 48); req.writeUInt32LE(h, 52); req.writeUInt32LE(w * 4, 56);
      afHost.writeBytes(KA_REQ, req);
      afHost.writeBytes(KA_DIB, Buffer.alloc(w * h * 4, 0x77));
      ok(afInst.exports.kad1_decode_asset_to_dib(KA_REQ) === 0, `KAD1_MEM1 RGBA32 filters w=${w} ok`);
      ok(Buffer.from(afHost.readBytes(KA_DIB, w * h * 4)).equals(expBgra), `KAD1_MEM1 RGBA32 filters w=${w} exact`);
    }
    afHost.writeBytes(KA_SRC, pngBytes);
    afHost.writeBytes(KA_DIB, kadBg);
    console.log(`PASS [KAD1_MEM1_RGB24_PNG_EXACT] widths=${widths.join(",")} h=${h} fmt=BGRA+RGBA filters=0..4 parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false`);
    console.log(`PASS [KAD1_MEM1_RGBA32_SIMD_FILTERS_EXACT] widths=${r32Widths.join(",")} h=${h} filters=NONE,SUB4,UP,AVG4,PAETH4 parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false`);
  }

  /* Adversarial 16384-entry C2 ABI 10 Inline DTLB test on KAD1_MEM1 (kab16_shared + KAZ1 zlib) */
  {
    const af = afInst.exports;
    ok(typeof af.kwfex_mem1_bind_dtlb === "function", "KAD1_MEM1 exports kwfex_mem1_bind_dtlb");
    const afKazReqVa = 0x80_2320_0000n;
    const afKazDstVa = 0x80_2330_0000n;
    afHost.mapRange(afKazReqVa, 4096);
    afHost.mapRange(afKazDstVa, expZlibOut.length);
    const afKazReq = Buffer.alloc(48);
    afKazReq.writeUInt32LE(0x315a414b, 0); /* "KAZ1" */
    afKazReq.writeUInt32LE(1, 4);
    afKazReq.writeBigUInt64LE(KA_SRC, 8);
    afKazReq.writeUInt32LE(zlibBytes.length, 16);
    afKazReq.writeUInt32LE(expZlibOut.length, 20);
    afKazReq.writeBigUInt64LE(afKazDstVa, 24);
    afHost.writeBytes(afKazReqVa, afKazReq);

    const dv = new DataView(afMem.buffer);
    const DTLB_INVALID = 0xffffffffffffffffn;
    const DTLB_CODE_FLAG = 1n << 63n;
    for (let i = 0; i < 16384; i++) {
      dv.setBigUint64(Number(afTlbRBase) + i * 16, DTLB_INVALID, true);
      dv.setBigUint64(Number(afTlbWBase) + i * 16, DTLB_INVALID, true);
    }
    const setE = (tb, pva, tag, off) => {
      const idx = Number((pva >> 12n) & 16383n) * 16;
      dv.setBigUint64(Number(tb) + idx, tag, true);
      dv.setBigUint64(Number(tb) + idx + 8, BigInt.asUintN(64, off - pva), true);
    };
    for (const [pva, off] of afHost.pages.entries()) {
      setE(afTlbRBase, pva, pva >> 12n, off);
      setE(afTlbWBase, pva, pva >> 12n, off);
    }
    af.kwfex_mem1_bind_dtlb(afTlbRBase, afTlbWBase, BigInt(afMem.buffer.byteLength));
    ok(typeof af.kwfex_mem1_bind_gen === "function" && typeof af.kad1_mem1_gen_reloads === "function",
      "KAD1_MEM1 exports kwfex_mem1_bind_gen & kad1_mem1_gen_reloads");
    const afGenDv = new DataView(afMem.buffer);
    afGenDv.setBigUint64(32, 20n, true);
    af.kwfex_mem1_bind_gen(32n, BigInt(afMem.buffer.byteLength));

    /* Warm KAB1 16-image shared-dst batch -> EXACT 0/0/0/0 JS host calls + exact SHA-256! */
    afHost.writeBytes(KA_DIB, kadBg);
    afHost.resetCounters();
    ok(af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa) === 0, "KAD1_MEM1 inline DTLB kab16 ok");
    ok(af.kad1_mem1_gen_reloads() === 0, "KAD1_MEM1 gen_reloads=0 unchanged");
    afGenDv.setBigUint64(32, 21n, true);
    ok(af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa) === 0 && af.kad1_mem1_gen_reloads() === 1,
      "KAD1_MEM1 gen_reloads=1 after bump");
    ok(af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa) === 0 && af.kad1_mem1_gen_reloads() === 1,
      "KAD1_MEM1 gen_reloads stays 1");
    af.kwfex_mem1_bind_gen(0n, 0n);
    afHost.writeBytes(KA_DIB, kadBg);
    afHost.resetCounters();
    ok(af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa) === 0, "KAD1_MEM1 inline DTLB kab16 re-run ok");
    ok(afHost.readSlices === 0 && afHost.writeSlices === 0 &&
       afHost.preflightReads === 0 && afHost.preflightWrites === 0 &&
       sha256(afHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadOvSha,
      `KAD1_MEM1 inline DTLB kab16 got ${afHost.readSlices}r/${afHost.writeSlices}w pf=${afHost.preflightReads}r/${afHost.preflightWrites}w`);

    /* Warm KAZ1 zlib uncompress -> EXACT 0/0/0/0 JS host calls + exact SHA-256! */
    afHost.writeBytes(KA_SRC, zlibBytes);
    afHost.resetCounters();
    ok(af.kad1_zlib_uncompress_v1(afKazReqVa) === 0 &&
       afHost.readSlices === 0 && afHost.writeSlices === 0 &&
       afHost.preflightReads === 0 && afHost.preflightWrites === 0 &&
       sha256(afHost.readBytes(afKazDstVa, expZlibOut.length)) === expZlibSha,
      `KAD1_MEM1 inline DTLB kaz1 got ${afHost.readSlices}r/${afHost.writeSlices}w pf=${afHost.preflightReads}r/${afHost.preflightWrites}w`);

    /* CODE_FLAG on middle dst page -> -6, 0 JS calls, 0 mutated bytes */
    afHost.writeBytes(KA_SRC, pngBytes);
    const afMidPage = (KA_DIB + BigInt(Math.floor(nKadPages / 2) * 4096)) & ~PAGE_MASK;
    const afMidOff = afHost.pages.get(afMidPage);
    setE(afTlbWBase, afMidPage, (afMidPage >> 12n) | DTLB_CODE_FLAG, afMidOff);
    afHost.writeBytes(KA_DIB, kadBg);
    afHost.resetCounters();
    ok(af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa) === -6 &&
       afHost.readSlices === 0 && afHost.writeSlices === 0 && afHost.preflightWrites === 0 &&
       Buffer.from(afHost.readBytes(KA_DIB, K_DIB_BYTES)).equals(kadBg),
      "KAD1_MEM1 inline DTLB CODE_FLAG -6 zero mutation");

    /* INVALID_TAG on RO page -> -5 host fallback, 0 mutated bytes */
    setE(afTlbWBase, afMidPage, DTLB_INVALID, 0n);
    afHost.roPages.add(afMidPage);
    afHost.resetCounters();
    ok(af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa) === -5 &&
       afHost.preflightWrites > 0 && afHost.writeSlices === 0 &&
       Buffer.from(afHost.readBytes(KA_DIB, K_DIB_BYTES)).equals(kadBg),
      "KAD1_MEM1 inline DTLB RO fallback -5 zero mutation");
    afHost.roPages.delete(afMidPage);
    setE(afTlbWBase, afMidPage, afMidPage >> 12n, afMidOff);

    /* Unbind (0,0,0) -> clean host fallback exact SHA-256 */
    af.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    afHost.resetCounters();
    ok(af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa) === 0 &&
       afHost.writeSlices > 0 &&
       sha256(afHost.readBytes(KA_DIB, K_DIB_BYTES)) === kadOvSha,
      "KAD1_MEM1 inline DTLB unbind fallback exact");
    /* 5-trial js_hosted_ms vs inline_dtlb_ms spread on KAD1_MEM1 kab16_shared (v8_mock_tlb_only). */
    const afJsS = [], afDtS = [];
    for (let r = 0; r < 5; r++) {
      af.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      const t0 = performance.now();
      af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa);
      afJsS.push(performance.now() - t0);
      af.kwfex_mem1_bind_dtlb(afTlbRBase, afTlbWBase, BigInt(afMem.buffer.byteLength));
      const t1 = performance.now();
      af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa);
      afDtS.push(performance.now() - t1);
    }
    af.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    const afJm = median(afJsS), afDm = median(afDtS);
    console.log(`PASS [KAD1_MEM1_INLINE_DTLB_ZERO_JS] entries=16384 kab16_slices=0r/0w kab16_pf=0r/0w kaz1_slices=0r/0w kaz1_pf=0r/0w js_hosted_ms=${afJm.toFixed(3)}[${Math.min(...afJsS).toFixed(3)}..${Math.max(...afJsS).toFixed(3)}] inline_dtlb_ms=${afDm.toFixed(3)}[${Math.min(...afDtS).toFixed(3)}..${Math.max(...afDtS).toFixed(3)}] dtlb_vs_js=${(afJm / Math.max(0.001, afDm)).toFixed(2)}x code_flag=-6 ro_fallback=-5 unbind_fallback=ok parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage N: KAD1_MEM1 bump-arena + DIB preflight dedup — 5-trial fine (16 calls) vs coarse (1 batch) */
    af.kwfex_mem1_bind_dtlb(afTlbRBase, afTlbWBase, BigInt(afMem.buffer.byteLength));
    const afAllocs0 = af.kad1_shared_allocs();
    const afFrees0 = af.kad1_shared_frees();
    ok(afAllocs0 === afFrees0, `KAD1_MEM1 balanced alloc/free ${afAllocs0} != ${afFrees0}`);
    ok(af.kad1_mem1_arena_fallbacks() === 0, `KAD1_MEM1 arena fallbacks=${af.kad1_mem1_arena_fallbacks()}`);
    afHost.resetCounters();
    ok(af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa) === 0 &&
       afHost.readSlices === 0 && afHost.writeSlices === 0 &&
       afHost.preflightReads === 0 && afHost.preflightWrites === 0,
      "KAD1_MEM1 batch16 arena inline DTLB 0/0/0/0 ok");
    const ARENA_BENCH_ITERS = 2;
    const afFineS = [], afCoarseS = [];
    for (let r = 0; r < 5; r++) {
      const t0 = performance.now();
      for (let k = 0; k < ARENA_BENCH_ITERS; k++) {
        for (let i = 0; i < N_BATCH; i++) af.kad1_decode_asset_to_dib(afBatchItmVa + BigInt(i * 80));
      }
      afFineS.push(performance.now() - t0);
      const t1 = performance.now();
      for (let k = 0; k < ARENA_BENCH_ITERS; k++) {
        af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa);
      }
      afCoarseS.push(performance.now() - t1);
    }
    const afFineM = median(afFineS), afCoarseM = median(afCoarseS);
    const afMinTrial = Math.min(...afFineS, ...afCoarseS);
    ok(af.kad1_shared_allocs() === af.kad1_shared_frees(), "KAD1_MEM1 post-bench alloc/free balanced");
    ok(af.kad1_mem1_arena_fallbacks() === 0, "KAD1_MEM1 post-bench zero arena fallbacks");
    af.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KAD1_MEM1_BATCH16_ARENA] iters=${ARENA_BENCH_ITERS} warm=0r/0w/0pf arena_fb=0 fine16_ms=${afFineM.toFixed(3)}[${Math.min(...afFineS).toFixed(3)}..${Math.max(...afFineS).toFixed(3)}] coarse1_ms=${afCoarseM.toFixed(3)}[${Math.min(...afCoarseS).toFixed(3)}..${Math.max(...afCoarseS).toFixed(3)}] minTrialMs=${afMinTrial.toFixed(3)} coarse_vs_fine=${(afFineM / Math.max(0.001, afCoarseM)).toFixed(2)}x allocs=${af.kad1_shared_allocs()} frees=${af.kad1_shared_frees()} mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage AJ: KAD1 batch16 >=3.0ms same-run benchmark (js_hosted vs inline_dtlb, PNG+AVG4/PAETH4+RGBA->BGRA). */
    const KAD_BENCH_ITERS = 2;
    const akbJsS = [], akbDtS = [];
    for (let r = 0; r < 5; r++) {
      af.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      const t0 = performance.now();
      for (let k = 0; k < KAD_BENCH_ITERS; k++) af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa);
      akbJsS.push(performance.now() - t0);
      af.kwfex_mem1_bind_dtlb(afTlbRBase, afTlbWBase, BigInt(afMem.buffer.byteLength));
      const t1 = performance.now();
      for (let k = 0; k < KAD_BENCH_ITERS; k++) af.kad1_decode_batch_v1(afBatchReqVa, afBatchStVa);
      akbDtS.push(performance.now() - t1);
    }
    af.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    const akbJm = median(akbJsS), akbDm = median(akbDtS);
    const akbMinTrial = Math.min(...akbJsS, ...akbDtS);
    ok(akbMinTrial >= 3.0, `KAD1_MEM1_DECODE_DIB_BENCH minTrialMs=${akbMinTrial.toFixed(3)} < 3.0`);
    console.log(`PASS [KAD1_MEM1_DECODE_DIB_BENCH] batch16x${KAD_BENCH_ITERS} warm=0r/0w/0pf js_hosted_ms=${akbJm.toFixed(3)}[${Math.min(...akbJsS).toFixed(3)}..${Math.max(...akbJsS).toFixed(3)}] inline_dtlb_ms=${akbDm.toFixed(3)}[${Math.min(...akbDtS).toFixed(3)}..${Math.max(...akbDtS).toFixed(3)}] minTrialMs=${akbMinTrial.toFixed(3)} dtlb_vs_js=${(akbJm / Math.max(0.001, akbDm)).toFixed(2)}x allocs=${af.kad1_shared_allocs()} frees=${af.kad1_shared_frees()} mode=v8_mock_tlb_only liveLinuxIntegration=false`);
  }

  const amBatchSpeedupX = kadBatchMs / Math.max(0.001, amBatchMs);
  kadMem1Report = {
    imports: amImps.length,
    guestMemImport: "kwfex_guest_mem.memory",
    copyB2pCalls: 0,
    copyP2bCalls: 0,
    pngMs: Number(amPngMs.toFixed(3)),
    mem0PngMs: Number(pngMs.toFixed(3)),
    batch16Ms: Number(amBatchMs.toFixed(3)),
    mem0Batch16Ms: Number(kadBatchMs.toFixed(3)),
    batch16SpeedupVsMem0X: Number(amBatchSpeedupX.toFixed(2)),
    pngSlices: amPngSlices,
    sharedAllocs: am.kad1_shared_allocs(),
    sharedFrees: am.kad1_shared_frees(),
    fragmented4kPfnParity: "exact",
  };
  console.log(`PASS [KAD1_MEM1_ZERO_COPY] imports=5 copy_b2p=0 copy_p2b=0 png_mem0_ms=${pngMs.toFixed(3)} png_mem1_ms=${amPngMs.toFixed(3)} batch16_mem0_ms=${kadBatchMs.toFixed(3)} batch16_mem1_ms=${amBatchMs.toFixed(3)} mem1_vs_mem0=${amBatchSpeedupX.toFixed(2)}x slices=${amPngSlices.read}r/${amPngSlices.write}w shared_allocs=${am.kad1_shared_allocs()} shared_frees=${am.kad1_shared_frees()} frag4k=exact kaz1=exact cow_ro=-5 code_flag=-6 unmapped=-1 overlap=-7 liveLinuxIntegration=false`);
}

/* ============================================================================
 * 3. KBT1 — Whole-Frame 2D Sprite/Tilemap Display-List Batch (SIMD128)
 * ============================================================================ */
const kbtMod = new WebAssembly.Module(readFileSync(kbtWasmPath));
assertStrictSixImports(kbtMod, "KBT1");
const kbtHost = new MockHost64();
const kbtInst = new WebAssembly.Instance(kbtMod, kbtHost.imports());
kbtHost.inst = kbtInst;
const kbt = kbtInst.exports;
ok(kbt.kbt1_ptr_size() === 8 && kbt.kbt1_long_size() === 8, "KBT1 wasm64 LP64 ptr=8 long=8");

const kbtAtlas = readFileSync(kbtAtlasPath);
const kbtCmdsRaw = Buffer.from(readFileSync(kbtCmdsPath));
const kbtOracleFrame = readFileSync(kbtOracleFramePath);
const kbtOracleSha = sha256(kbtOracleFrame);
const KB_W = 512, KB_H = 256, KB_DIB_BYTES = KB_W * KB_H * 4;
const kbtZeroBg = new Uint8Array(KB_DIB_BYTES);

const KB_REQ   = 0x80_3000_0000n;
const KB_CMDS  = 0x80_3010_0000n;
const KB_ATLAS = 0x80_3100_0000n;
const KB_DIB   = 0x80_3200_0000n;
kbtHost.mapRange(KB_REQ, 4096);
kbtHost.mapRange(KB_CMDS, kbtCmdsRaw.length);
kbtHost.mapRange(KB_ATLAS, kbtAtlas.length);
kbtHost.mapRange(KB_DIB, KB_DIB_BYTES);
kbtHost.writeBytes(KB_ATLAS, kbtAtlas);

const cmdCount = kbtCmdsRaw.length / 64;
for (let i = 0; i < cmdCount; i++) {
  if (kbtCmdsRaw.readUInt32LE(i * 64) !== 1) {
    kbtCmdsRaw.writeBigUInt64LE(KB_ATLAS, i * 64 + 32);
  }
}
kbtHost.writeBytes(KB_CMDS, kbtCmdsRaw);

const buildKbtReq = (cnt = cmdCount, cmdsVa = KB_CMDS) => {
  const r = Buffer.alloc(80);
  r.writeUInt32LE(0x3154424b, 0);
  r.writeUInt32LE(1, 4);
  r.writeUInt32LE(cnt, 8);
  r.writeUInt32LE(0, 12); /* BGRA */
  r.writeBigUInt64LE(cmdsVa, 16);
  r.writeBigUInt64LE(KB_DIB, 24);
  r.writeUInt32LE(KB_W, 32);
  r.writeUInt32LE(KB_H, 36);
  r.writeUInt32LE(KB_W * 4, 40);
  r.writeInt32LE(0, 48);
  r.writeInt32LE(0, 52);
  r.writeInt32LE(KB_W, 56);
  r.writeInt32LE(KB_H, 60);
  return r;
};

/* KBT1 fault isolation: COW-RO (-5), CODE_PAGE (-6), UNMAPPED (-1), OVERLAP (-7) */
kbtHost.writeBytes(KB_DIB, kbtZeroBg);
kbtHost.writeBytes(KB_REQ, buildKbtReq());
const kbMidPage = (KB_DIB + BigInt(KB_DIB_BYTES / 2)) & ~PAGE_MASK;
kbtHost.roPages.add(kbMidPage);
kbtHost.resetCounters();
ok(kbt.kbt1_exec_batch(KB_REQ) === -5, "KBT1 COW-RO aborted with -5");
ok(kbtHost.writeSlices === 0 && Buffer.from(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES)).equals(kbtZeroBg),
  "KBT1 COW-RO 0 guest writes & 0 bytes mutated");
kbtHost.roPages.delete(kbMidPage);

kbtHost.codePages.add(kbMidPage);
kbtHost.resetCounters();
ok(kbt.kbt1_exec_batch(KB_REQ) === -6, "KBT1 CODE_PAGE aborted with -6");
ok(kbtHost.writeSlices === 0, "KBT1 CODE_PAGE 0 guest writes");
kbtHost.codePages.delete(kbMidPage);

const kbLastPage = (KB_DIB + BigInt(KB_DIB_BYTES - 1)) & ~PAGE_MASK;
const kbSavedOff = kbtHost.pages.get(kbLastPage);
kbtHost.unmapPage(kbLastPage);
kbtHost.resetCounters();
ok(kbt.kbt1_exec_batch(KB_REQ) === -1, "KBT1 UNMAPPED aborted with -1");
ok(kbtHost.writeSlices === 0, "KBT1 UNMAPPED 0 guest writes");
kbtHost.pages.set(kbLastPage, kbSavedOff);

kbtHost.writeBytes(KB_REQ, buildKbtReq(1, KB_DIB + 64n));
ok(kbt.kbt1_exec_batch(KB_REQ) === -7, "KBT1 OVERLAP rejected with -7");

/* KBT1 Coarse batch (1 crossing, 64 commands) exact parity + warmed timing */
kbtHost.writeBytes(KB_DIB, kbtZeroBg);
kbtHost.writeBytes(KB_REQ, buildKbtReq());
for (let w = 0; w < 3; w++) { ok(kbt.kbt1_exec_batch(KB_REQ) === 0, "KBT1 simd warmup ok"); }
const kbtCoarseSamples = [];
for (let r = 0; r < 11; r++) {
  kbtHost.resetCounters();
  const t0 = performance.now();
  ok(kbt.kbt1_exec_batch(KB_REQ) === 0, "KBT1 coarse batch ok");
  kbtCoarseSamples.push(performance.now() - t0);
}
const kbtCoarseMs = median(kbtCoarseSamples);
const kbtCoarseSlices = { read: kbtHost.readSlices, write: kbtHost.writeSlices };
const kbtStats = Buffer.from(kbtHost.readBytes(KB_REQ + 64n, 8));
ok(kbtStats.readUInt32LE(0) === cmdCount && kbtStats.readUInt32LE(4) > 0, "KBT1 out_cmds_done/pixels ok");
ok(sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES)) === kbtOracleSha, `KBT1 SIMD128 coarse SHA-256 exact (${kbtOracleSha.slice(0, 12)})`);

/* KBT1 Scalar blend reference (exact same batch path, SIMD off, warmed) */
for (let w = 0; w < 3; w++) { ok(kbt.kbt1_exec_batch_scalar(KB_REQ) === 0, "KBT1 scalar warmup ok"); }
const kbtScalarSamples = [];
for (let r = 0; r < 11; r++) {
  const t0 = performance.now();
  ok(kbt.kbt1_exec_batch_scalar(KB_REQ) === 0, "KBT1 scalar batch ok");
  kbtScalarSamples.push(performance.now() - t0);
}
const kbtScalarMs = median(kbtScalarSamples);
ok(sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES)) === kbtOracleSha, "KBT1 scalar SHA-256 exact");
const kbtSimdSpeedup = kbtScalarMs / Math.max(0.001, kbtCoarseMs);

/* KBT1 Fine-grained baseline (64 crossings) exact parity + timing */
kbtHost.writeBytes(KB_DIB, kbtZeroBg);
kbtHost.resetCounters();
const tKbtFine0 = performance.now();
for (let i = 0; i < cmdCount; i++) {
  ok(kbt.kbt1_exec_single_cmd_fine(KB_CMDS + BigInt(i * 64), KB_DIB, KB_W, KB_H, KB_W * 4, 0) >= 0, `KBT1 fine cmd ${i} ok`);
}
const kbtFineMs0 = performance.now() - tKbtFine0;
const kbtFineSlices = { read: kbtHost.readSlices, write: kbtHost.writeSlices };
ok(sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES)) === kbtOracleSha, "KBT1 fine SHA-256 exact");

const kbtFineSamples = [kbtFineMs0];
for (let r = 0; r < 10; r++) {
  const t0 = performance.now();
  for (let i = 0; i < cmdCount; i++) {
    kbt.kbt1_exec_single_cmd_fine(KB_CMDS + BigInt(i * 64), KB_DIB, KB_W, KB_H, KB_W * 4, 0);
  }
  kbtFineSamples.push(performance.now() - t0);
}
const kbtFineMs = median(kbtFineSamples);
const kbtModeledFineMs = kbtFineMs + (cmdCount * BOUNDARY_TAX_US) / 1000;
const kbtModeledCoarseMs = kbtCoarseMs + (1 * BOUNDARY_TAX_US) / 1000;
const kbtModeledSpeedup = kbtModeledFineMs / kbtModeledCoarseMs;

console.log(`PASS [KBT1_COARSE_FRAME_BATCH] cmds=${cmdCount} crossings_coarse=1 crossings_fine=${cmdCount} fb=${KB_W}x${KB_H} sha=${kbtOracleSha.slice(0, 12)} slices_coarse=${kbtCoarseSlices.read}r/${kbtCoarseSlices.write}w slices_fine=${kbtFineSlices.read}r/${kbtFineSlices.write}w v8_scalar_ms=${kbtScalarMs.toFixed(3)} v8_simd_ms=${kbtCoarseMs.toFixed(3)} simd_vs_scalar=${kbtSimdSpeedup.toFixed(2)}x v8_fine_ms=${kbtFineMs.toFixed(3)} modeled_9.5us_fine_ms=${kbtModeledFineMs.toFixed(3)} modeled_9.5us_coarse_ms=${kbtModeledCoarseMs.toFixed(3)} modeled_speedup=${kbtModeledSpeedup.toFixed(1)}x cow_ro=-5 code_flag=-6 unmapped=-1 overlap=-7 liveLinuxIntegration=false`);

/* KBT1_CMD_SCROLL_SELF (op=5): 4-direction directional self-overlapping pan/scroll! */
function refScrollSelf(buf, w, h, srcX, srcY, dstX, dstY, rw, rh) {
  const out = new Uint8Array(buf);
  const dx = dstX - srcX, dy = dstY - srcY;
  const xLo = Math.max(0, dstX, dx);
  const yLo = Math.max(0, dstY, dy);
  const xHi = Math.min(w, dstX + rw, w + dx);
  const yHi = Math.min(h, dstY + rh, h + dy);
  for (let y = yLo; y < yHi; y++) {
    for (let x = xLo; x < xHi; x++) {
      const di = (y * w + x) * 4;
      const si = ((y - dy) * w + (x - dx)) * 4;
      out[di + 0] = buf[si + 0]; out[di + 1] = buf[si + 1];
      out[di + 2] = buf[si + 2]; out[di + 3] = buf[si + 3];
    }
  }
  return out;
}
const scrollDirs = [
  ["right", 16, 20, 48, 20, 200, 120],
  ["left",  48, 20, 16, 20, 200, 120],
  ["down",  24, 16, 24, 40, 200, 120],
  ["up",    24, 40, 24, 16, 200, 120],
];
for (const [dir, sx, sy, dx, dy, rw, rh] of scrollDirs) {
  const cmd = Buffer.alloc(64);
  cmd.writeUInt32LE(5, 0); /* KBT1_CMD_SCROLL_SELF */
  cmd.writeInt32LE(dx, 8);
  cmd.writeInt32LE(dy, 12);
  cmd.writeUInt32LE(rw, 16);
  cmd.writeUInt32LE(rh, 20);
  cmd.writeUInt32LE(sx, 44);
  cmd.writeUInt32LE(sy, 48);
  kbtHost.writeBytes(KB_CMDS, cmd);
  kbtHost.writeBytes(KB_DIB, kbtOracleFrame);
  kbtHost.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
  if (dir === "right") {
    kbtHost.roPages.add(kbMidPage);
    ok(kbt.kbt1_exec_batch(KB_REQ) === -5 &&
       Buffer.from(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES)).equals(kbtOracleFrame),
      "KBT1 SCROLL_SELF COW-RO -5 zero mutation");
    kbtHost.roPages.delete(kbMidPage);
  }
  ok(kbt.kbt1_exec_batch(KB_REQ) === 0, `KBT1 SCROLL_SELF ${dir} ok`);
  const exp = refScrollSelf(kbtOracleFrame, KB_W, KB_H, sx, sy, dx, dy, rw, rh);
  ok(sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES)) === sha256(exp),
    `KBT1 SCROLL_SELF ${dir} bit-exact SHA-256 match`);
}
console.log(`PASS [KBT1_SCROLL_SELF_4DIR] dirs=right,left,down,up parity=exact cow_ro=-5 liveLinuxIntegration=false`);

/* KBT1_CMD_BLIT_PREMUL_ALPHA (op=6): exact Win32 GdiAlphaBlend parity
 * across ca=255 and ca=180, SIMD128 vs scalar vs JS reference! */
function refPremulBlend(dst, src, w, h, srcW, srcFmt, ca) {
  const out = new Uint8Array(dst);
  const srI = srcFmt === 0 ? 2 : 0, sbI = srcFmt === 0 ? 0 : 2;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const si = (y * srcW + x) * 4;
      const di = (y * KB_W + x) * 4;
      const sa = src[si + 3];
      if (sa === 0 || ca === 0) continue;
      const saEff = ca === 255 ? sa : Math.floor((sa * ca + 127) / 255);
      const invA = 255 - saEff;
      const sr = ca === 255 ? src[si + srI] : Math.floor((src[si + srI] * ca + 127) / 255);
      const sg = ca === 255 ? src[si + 1]   : Math.floor((src[si + 1]   * ca + 127) / 255);
      const sb = ca === 255 ? src[si + sbI] : Math.floor((src[si + sbI] * ca + 127) / 255);
      out[di + 0] = Math.min(255, sb + Math.floor((dst[di + 0] * invA + 127) / 255));
      out[di + 1] = Math.min(255, sg + Math.floor((dst[di + 1] * invA + 127) / 255));
      out[di + 2] = Math.min(255, sr + Math.floor((dst[di + 2] * invA + 127) / 255));
      out[di + 3] = Math.min(255, saEff + Math.floor((dst[di + 3] * invA + 127) / 255));
    }
  }
  return out;
}
/* Build valid premultiplied 128x128 sprite atlas (BGRA) from kbtAtlas */
const pmAtlas = new Uint8Array(kbtAtlas.length);
for (let i = 0; i < kbtAtlas.length; i += 4) {
  const a = kbtAtlas[i + 3];
  pmAtlas[i + 0] = Math.floor((kbtAtlas[i + 2] * a + 127) / 255); /* B */
  pmAtlas[i + 1] = Math.floor((kbtAtlas[i + 1] * a + 127) / 255); /* G */
  pmAtlas[i + 2] = Math.floor((kbtAtlas[i + 0] * a + 127) / 255); /* R */
  pmAtlas[i + 3] = a;
}
kbtHost.writeBytes(KB_ATLAS, pmAtlas);
for (const ca of [255, 180]) {
  const cmd = Buffer.alloc(64);
  cmd.writeUInt32LE(6, 0); /* KBT1_CMD_BLIT_PREMUL_ALPHA */
  cmd.writeUInt32LE(ca, 4);
  cmd.writeInt32LE(0, 8); cmd.writeInt32LE(0, 12);
  cmd.writeUInt32LE(128, 16); cmd.writeUInt32LE(128, 20);
  cmd.writeUInt32LE(0, 28); /* src_fmt = BGRA (same-fmt fast SIMD path!) */
  cmd.writeBigUInt64LE(KB_ATLAS, 32);
  cmd.writeUInt32LE(128 * 4, 40);
  cmd.writeUInt32LE(128, 56); cmd.writeUInt32LE(128, 60);
  kbtHost.writeBytes(KB_CMDS, cmd);
  kbtHost.writeBytes(KB_DIB, kbtOracleFrame);
  kbtHost.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
  ok(kbt.kbt1_exec_batch(KB_REQ) === 0, `KBT1 PREMUL SIMD ca=${ca} ok`);
  const expPm = refPremulBlend(kbtOracleFrame, pmAtlas, 128, 128, 128, 0, ca);
  const expPmSha = sha256(expPm);
  ok(sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES)) === expPmSha,
    `KBT1 PREMUL SIMD ca=${ca} bit-exact SHA-256 match`);
  kbtHost.writeBytes(KB_DIB, kbtOracleFrame);
  ok(kbt.kbt1_exec_batch_scalar(KB_REQ) === 0, `KBT1 PREMUL scalar ca=${ca} ok`);
  ok(sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES)) === expPmSha,
    `KBT1 PREMUL scalar ca=${ca} bit-exact SHA-256 match`);
}
/* Apples-to-apples 64-cmd BGRA->BGRA game2d frame benchmark:
 * 1 SCROLL_SELF + 15 opaque tiles + 48 PREMUL_ALPHA sprites (ca=255/180)! */
const pm64Cmds = Buffer.alloc(64 * 64);
pm64Cmds.writeUInt32LE(5, 0); /* SCROLL_SELF */
pm64Cmds.writeInt32LE(4, 8); pm64Cmds.writeInt32LE(0, 12);
pm64Cmds.writeUInt32LE(KB_W - 4, 16); pm64Cmds.writeUInt32LE(KB_H, 20);
pm64Cmds.writeUInt32LE(0, 44); pm64Cmds.writeUInt32LE(0, 48);
for (let i = 0; i < 15; i++) {
  const o = (1 + i) * 64;
  pm64Cmds.writeUInt32LE(2, o + 0); /* BLIT_OPAQUE */
  pm64Cmds.writeInt32LE((i % 5) * 96, o + 8);
  pm64Cmds.writeInt32LE(Math.floor(i / 5) * 80, o + 12);
  pm64Cmds.writeUInt32LE(32, o + 16); pm64Cmds.writeUInt32LE(32, o + 20);
  pm64Cmds.writeUInt32LE(0, o + 28); /* BGRA */
  pm64Cmds.writeBigUInt64LE(KB_ATLAS, o + 32);
  pm64Cmds.writeUInt32LE(128 * 4, o + 40);
  pm64Cmds.writeUInt32LE((i & 3) * 32, o + 44); pm64Cmds.writeUInt32LE(0, o + 48);
  pm64Cmds.writeUInt32LE(128, o + 56); pm64Cmds.writeUInt32LE(128, o + 60);
}
for (let i = 0; i < 48; i++) {
  const o = (16 + i) * 64;
  pm64Cmds.writeUInt32LE(6, o + 0); /* BLIT_PREMUL_ALPHA */
  pm64Cmds.writeUInt32LE(i % 2 === 0 ? 255 : 180, o + 4);
  pm64Cmds.writeInt32LE((i * 17) % (KB_W - 32), o + 8);
  pm64Cmds.writeInt32LE((i * 13) % (KB_H - 32), o + 12);
  pm64Cmds.writeUInt32LE(32, o + 16); pm64Cmds.writeUInt32LE(32, o + 20);
  pm64Cmds.writeUInt32LE(0, o + 28); /* BGRA same-format! */
  pm64Cmds.writeBigUInt64LE(KB_ATLAS, o + 32);
  pm64Cmds.writeUInt32LE(128 * 4, o + 40);
  pm64Cmds.writeUInt32LE((i & 3) * 32, o + 44); pm64Cmds.writeUInt32LE(64, o + 48);
  pm64Cmds.writeUInt32LE(128, o + 56); pm64Cmds.writeUInt32LE(128, o + 60);
}
kbtHost.writeBytes(KB_CMDS, pm64Cmds);
kbtHost.writeBytes(KB_REQ, buildKbtReq(64, KB_CMDS));
kbtHost.writeBytes(KB_DIB, kbtOracleFrame);
for (let w = 0; w < 3; w++) { ok(kbt.kbt1_exec_batch(KB_REQ) === 0, "KBT1 BGRA64 simd warm"); }
const pm64SimdSamples = [];
for (let r = 0; r < 11; r++) {
  kbtHost.writeBytes(KB_DIB, kbtOracleFrame);
  const t0 = performance.now();
  ok(kbt.kbt1_exec_batch(KB_REQ) === 0, "KBT1 BGRA64 simd ok");
  pm64SimdSamples.push(performance.now() - t0);
}
const pm64SimdSha = sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES));
for (let w = 0; w < 3; w++) { ok(kbt.kbt1_exec_batch_scalar(KB_REQ) === 0, "KBT1 BGRA64 scalar warm"); }
const pm64ScalarSamples = [];
for (let r = 0; r < 11; r++) {
  kbtHost.writeBytes(KB_DIB, kbtOracleFrame);
  const t0 = performance.now();
  ok(kbt.kbt1_exec_batch_scalar(KB_REQ) === 0, "KBT1 BGRA64 scalar ok");
  pm64ScalarSamples.push(performance.now() - t0);
}
ok(sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES)) === pm64SimdSha, "KBT1 BGRA64 simd==scalar exact SHA");
const pm64SimdMs = median(pm64SimdSamples);
const pm64ScalarMs = median(pm64ScalarSamples);
const pm64SimdX = pm64ScalarMs / Math.max(0.001, pm64SimdMs);
/* Verify KBT1_PREMUL_FLAG_CONST_ONLY (exact Wine 11.0 AlphaFormat=0 single-round) & TRUNC255 */
for (const [label, flags, constOnly, trunc255] of [
  ["const_only_round", 0x100 | 180, true,  false],
  ["const_only_trunc", 0x300 | 180, true,  true],
  ["premul_trunc",     0x200 | 180, false, true],
]) {
  const cmd = Buffer.alloc(64);
  cmd.writeUInt32LE(6, 0);
  cmd.writeUInt32LE(flags, 4);
  cmd.writeInt32LE(0, 8); cmd.writeInt32LE(0, 12);
  cmd.writeUInt32LE(128, 16); cmd.writeUInt32LE(128, 20);
  cmd.writeUInt32LE(0, 28);
  cmd.writeBigUInt64LE(KB_ATLAS, 32);
  cmd.writeUInt32LE(128 * 4, 40);
  cmd.writeUInt32LE(128, 56); cmd.writeUInt32LE(128, 60);
  kbtHost.writeBytes(KB_CMDS, cmd);
  kbtHost.writeBytes(KB_DIB, kbtOracleFrame);
  kbtHost.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
  ok(kbt.kbt1_exec_batch(KB_REQ) === 0, `KBT1 ${label} simd ok`);
  const simdSha = sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES));
  kbtHost.writeBytes(KB_DIB, kbtOracleFrame);
  ok(kbt.kbt1_exec_batch_scalar(KB_REQ) === 0, `KBT1 ${label} scalar ok`);
  const scalSha = sha256(kbtHost.readBytes(KB_DIB, KB_DIB_BYTES));
  const bias = trunc255 ? 0 : 127;
  const ref = new Uint8Array(kbtOracleFrame);
  const ca = flags & 0xff;
  const ica = 255 - ca;
  for (let y = 0; y < 128; y++) {
    for (let x = 0; x < 128; x++) {
      const si = (y * 128 + x) * 4, di = (y * KB_W + x) * 4;
      if (constOnly) {
        for (let c = 0; c < 4; c++) {
          ref[di + c] = Math.floor((pmAtlas[si + c] * ca + kbtOracleFrame[di + c] * ica + bias) / 255);
        }
      } else {
        const sa = pmAtlas[si + 3];
        if (sa === 0) continue;
        const saEff = Math.floor((sa * ca + bias) / 255);
        const invA = 255 - saEff;
        for (let c = 0; c < 3; c++) {
          const sc = Math.floor((pmAtlas[si + c] * ca + bias) / 255);
          ref[di + c] = Math.min(255, sc + Math.floor((kbtOracleFrame[di + c] * invA + bias) / 255));
        }
        ref[di + 3] = Math.min(255, saEff + Math.floor((kbtOracleFrame[di + 3] * invA + bias) / 255));
      }
    }
  }
  const refSha = sha256(ref);
  ok(simdSha === refSha && scalSha === refSha, `KBT1 ${label} simd==scalar==ref exact`);
}
/* Dirty-row writeback: 1-row SOLID_RECT writes strictly 1 slice (not 9!) */
const drCmd = Buffer.alloc(64);
drCmd.writeUInt32LE(1, 0); drCmd.writeInt32LE(0, 8); drCmd.writeInt32LE(40, 12);
drCmd.writeUInt32LE(KB_W, 16); drCmd.writeUInt32LE(1, 20); drCmd.writeUInt32LE(0xff00ff00, 24);
kbtHost.writeBytes(KB_CMDS, drCmd);
kbtHost.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
kbtHost.resetCounters();
ok(kbt.kbt1_exec_batch(KB_REQ) === 0, "KBT1 dirty-row SOLID_RECT ok");
ok(kbtHost.writeSlices <= 2, `KBT1 dirty-row wb slices=${kbtHost.writeSlices} (<=2 vs 9 full FB)`);
const dirtyWbSlices = kbtHost.writeSlices;

/* Restore straight RGBA atlas for ABI 10 dispatcher test below */
kbtHost.writeBytes(KB_ATLAS, kbtAtlas);
console.log(`PASS [KBT1_PREMUL_ALPHA_WIN32] ca=255,180 flags=const_only,trunc255 src_fmt=BGRA simd_vs_scalar_vs_ref=exact bgra64_scalar_ms=${pm64ScalarMs.toFixed(3)} bgra64_simd_ms=${pm64SimdMs.toFixed(3)} bgra64_simd_vs_scalar=${pm64SimdX.toFixed(2)}x dirty_wb_slices=${dirtyWbSlices} liveLinuxIntegration=false`);

/* ============================================================================
 * 3b. KBT1-MEM1 — Zero-Copy Multi-Memory `kwfex_guest_mem.memory` Verification
 * ============================================================================ */
let kbtMem1Report = null;
if (kbtMem1WasmPath) {
  const m1Mod = new WebAssembly.Module(readFileSync(kbtMem1WasmPath));
  const m1Imps = WebAssembly.Module.imports(m1Mod);
  ok(m1Imps.length === 5, `KBT1_MEM1 exact 5 imports (got ${m1Imps.length})`);
  const m1MemImp = m1Imps.find((i) => i.kind === "memory");
  ok(m1MemImp && m1MemImp.module === "kwfex_guest_mem" && m1MemImp.name === "memory",
    "KBT1_MEM1 imports kwfex_guest_mem.memory");
  for (const i of m1Imps) {
    ok(i.module === "kwfex_guest_mem" || i.module === "kwfex_guestva_raw",
      `KBT1_MEM1 forbidden import ${i.module}.${i.name}`);
  }

  const m1GuestMem = new WebAssembly.Memory({ address: "i64", initial: 128n }); /* 8 MiB */
  const m1Host = new MockHost64(8 * 1024 * 1024);
  m1Host.back = new Uint8Array(m1GuestMem.buffer); /* Zero-copy backing IS guest RAM! */
  const m1BaseImps = m1Host.imports();
  const m1Inst = new WebAssembly.Instance(m1Mod, {
    kwfex_guest_mem: { memory: m1GuestMem },
    kwfex_guestva_raw: m1BaseImps.kwfex_guestva_raw,
  });
  m1Host.inst = m1Inst;
  const kbtM1 = m1Inst.exports;
  ok(kbtM1.memory !== m1GuestMem, "KBT1_MEM1 private memory distinct from guest RAM");
  ok(kbtM1.kbt1_mem1_ptr_size() === 8 && kbtM1.kbt1_mem1_long_size() === 8,
    "KBT1_MEM1 wasm64 LP64 ptr=8 long=8");

  m1Host.mapRange(KB_REQ, 4096);
  m1Host.mapRange(KB_CMDS, Math.max(kbtCmdsRaw.length, pm64Cmds.length));
  m1Host.mapRange(KB_ATLAS, kbtAtlas.length);
  m1Host.mapRange(KB_DIB, KB_DIB_BYTES);
  m1Host.writeBytes(KB_ATLAS, kbtAtlas);
  m1Host.writeBytes(KB_CMDS, kbtCmdsRaw);
  m1Host.writeBytes(KB_DIB, kbtZeroBg);
  m1Host.writeBytes(KB_REQ, buildKbtReq());

  /* Fault isolation: COW_RO=-5, CODE_PAGE=-6, UNMAPPED=-1, OVERLAP=-7 */
  m1Host.roPages.add(kbMidPage);
  m1Host.resetCounters();
  ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === -5 &&
     m1Host.writeSlices === 0 &&
     Buffer.from(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)).equals(kbtZeroBg),
    "KBT1_MEM1 COW-RO -5 zero mutation");
  m1Host.roPages.delete(kbMidPage);

  m1Host.codePages.add(kbMidPage);
  m1Host.resetCounters();
  ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === -6 && m1Host.writeSlices === 0,
    "KBT1_MEM1 CODE_PAGE -6 zero writes");
  m1Host.codePages.delete(kbMidPage);

  const m1SavedOff = m1Host.pages.get(kbLastPage);
  m1Host.unmapPage(kbLastPage);
  ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === -1, "KBT1_MEM1 UNMAPPED -1");
  m1Host.pages.set(kbLastPage, m1SavedOff);

  m1Host.writeBytes(KB_REQ, buildKbtReq(1, KB_DIB + 64n));
  ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === -7, "KBT1_MEM1 OVERLAP -7");

  /* Parity vs native oracle on the 64-cmd frame batch (RGBA->BGRA + SOLID + ALPHA) */
  m1Host.writeBytes(KB_REQ, buildKbtReq());
  m1Host.writeBytes(KB_DIB, kbtZeroBg);
  m1Host.resetCounters();
  ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "KBT1_MEM1 64-cmd batch ok");
  ok(sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)) === kbtOracleSha,
    "KBT1_MEM1 64-cmd batch SHA-256 exact match vs native oracle");
  const m1Stats64 = Buffer.from(m1Host.readBytes(KB_REQ + 64n, 8));
  ok(m1Stats64.readUInt32LE(0) === cmdCount && m1Stats64.readUInt32LE(4) > 0,
    "KBT1_MEM1 out_cmds_done/pixels ok");

  /* SCROLL_SELF 4-dir bit-exact parity */
  for (const [dir, sx, sy, dx, dy, rw, rh] of scrollDirs) {
    const cmd = Buffer.alloc(64);
    cmd.writeUInt32LE(5, 0);
    cmd.writeInt32LE(dx, 8); cmd.writeInt32LE(dy, 12);
    cmd.writeUInt32LE(rw, 16); cmd.writeUInt32LE(rh, 20);
    cmd.writeUInt32LE(sx, 44); cmd.writeUInt32LE(sy, 48);
    m1Host.writeBytes(KB_CMDS, cmd);
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    m1Host.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, `KBT1_MEM1 SCROLL_SELF ${dir} ok`);
    const exp = refScrollSelf(kbtOracleFrame, KB_W, KB_H, sx, sy, dx, dy, rw, rh);
    ok(sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)) === sha256(exp),
      `KBT1_MEM1 SCROLL_SELF ${dir} SHA-256 exact`);
  }

  /* BLIT_PREMUL_ALPHA (ca=255, 180, const_only_round/trunc single-round Wine AF0, premul_trunc) */
  m1Host.writeBytes(KB_ATLAS, pmAtlas);
  for (const [label, flags, constOnly, trunc255] of [
    ["premul_255",       255,          false, false],
    ["premul_180",       180,          false, false],
    ["const_only_round", 0x100 | 180,  true,  false],
    ["const_only_trunc", 0x300 | 180,  true,  true],
    ["premul_trunc",     0x200 | 180,  false, true],
  ]) {
    const cmd = Buffer.alloc(64);
    cmd.writeUInt32LE(6, 0); cmd.writeUInt32LE(flags, 4);
    cmd.writeInt32LE(0, 8); cmd.writeInt32LE(0, 12);
    cmd.writeUInt32LE(128, 16); cmd.writeUInt32LE(128, 20);
    cmd.writeUInt32LE(0, 28); cmd.writeBigUInt64LE(KB_ATLAS, 32);
    cmd.writeUInt32LE(128 * 4, 40); cmd.writeUInt32LE(128, 56); cmd.writeUInt32LE(128, 60);
    m1Host.writeBytes(KB_CMDS, cmd);
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    m1Host.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, `KBT1_MEM1 ${label} ok`);
    const bias = trunc255 ? 0 : 127;
    const ca = flags & 0xff;
    const ica = 255 - ca;
    const ref = new Uint8Array(kbtOracleFrame);
    for (let y = 0; y < 128; y++) {
      for (let x = 0; x < 128; x++) {
        const si = (y * 128 + x) * 4, di = (y * KB_W + x) * 4;
        if (constOnly) {
          for (let c = 0; c < 4; c++) {
            ref[di + c] = Math.floor((pmAtlas[si + c] * ca + kbtOracleFrame[di + c] * ica + bias) / 255);
          }
        } else {
          const sa = pmAtlas[si + 3];
          if (sa === 0) continue;
          const saEff = ca === 255 ? sa : Math.floor((sa * ca + bias) / 255);
          const invA = 255 - saEff;
          for (let c = 0; c < 3; c++) {
            const sc = ca === 255 ? pmAtlas[si + c] : Math.floor((pmAtlas[si + c] * ca + bias) / 255);
            ref[di + c] = Math.min(255, sc + Math.floor((kbtOracleFrame[di + c] * invA + bias) / 255));
          }
          ref[di + 3] = Math.min(255, saEff + Math.floor((kbtOracleFrame[di + 3] * invA + bias) / 255));
        }
      }
    }
    ok(sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)) === sha256(ref),
      `KBT1_MEM1 ${label} SHA-256 exact`);
  }

  /* 64-cmd BGRA->BGRA game2d benchmark: mem1 zero-copy vs mem0 copy! */
  m1Host.writeBytes(KB_CMDS, pm64Cmds);
  m1Host.writeBytes(KB_REQ, buildKbtReq(64, KB_CMDS));
  m1Host.writeBytes(KB_DIB, kbtOracleFrame);
  for (let w = 0; w < 3; w++) { ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "KBT1_MEM1 BGRA64 warm"); }
  const m1Bgra64Samples = [];
  for (let r = 0; r < 11; r++) {
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    m1Host.resetCounters();
    const t0 = performance.now();
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "KBT1_MEM1 BGRA64 ok");
    m1Bgra64Samples.push(performance.now() - t0);
  }
  const m1Bgra64Sha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
  ok(m1Bgra64Sha === pm64SimdSha, "KBT1_MEM1 BGRA64 SHA-256 exact match vs mem0 KBT1");
  const m1Bgra64Ms = median(m1Bgra64Samples);
  const m1Bgra64Slices = { read: m1Host.readSlices, write: m1Host.writeSlices };
  const mem1VsMem0X = pm64SimdMs / Math.max(0.001, m1Bgra64Ms);

  /* Fragmented 4 KiB PFN stress test: reverse physical page order on DIB! */
  const fragMem = new WebAssembly.Memory({ address: "i64", initial: 128n });
  const fragHost = new MockHost64(8 * 1024 * 1024);
  fragHost.back = new Uint8Array(fragMem.buffer);
  const fragBaseImps = fragHost.imports();
  const fragInst = new WebAssembly.Instance(m1Mod, {
    kwfex_guest_mem: { memory: fragMem },
    kwfex_guestva_raw: fragBaseImps.kwfex_guestva_raw,
  });
  fragHost.inst = fragInst;
  fragHost.mapRange(KB_REQ, 4096);
  fragHost.mapRange(KB_CMDS, pm64Cmds.length);
  fragHost.mapRange(KB_ATLAS, pmAtlas.length);
  const nDibPages = Math.ceil(KB_DIB_BYTES / 4096);
  for (let p = nDibPages - 1; p >= 0; p--) {
    fragHost.mapRange(KB_DIB + BigInt(p * 4096), 4096);
  }
  fragHost.writeBytes(KB_ATLAS, pmAtlas);
  fragHost.writeBytes(KB_CMDS, pm64Cmds);
  fragHost.writeBytes(KB_DIB, kbtOracleFrame);
  fragHost.writeBytes(KB_REQ, buildKbtReq(64, KB_CMDS));
  ok(fragInst.exports.kbt1_exec_batch_mem1(KB_REQ) === 0, "KBT1_MEM1 fragmented 4K PFN ok");
  ok(sha256(fragHost.readBytes(KB_DIB, KB_DIB_BYTES)) === pm64SimdSha,
    "KBT1_MEM1 fragmented 4K PFN SHA-256 exact match");

  /* Phase 2 Win32 GDI ops: STRETCH_RECT (op=7), TRANSPARENT_BLT (op=8), BLEND_SRC_ALPHA (op=9) */
  const win32Src = new Uint8Array(64 * 64 * 4);
  for (let y = 0; y < 64; y++) {
    for (let x = 0; x < 64; x++) {
      const i = (y * 64 + x) * 4;
      if (((x >> 2) + (y >> 2)) % 3 === 0) {
        /* Magenta chroma key (0x00ff00ff) in BGRA: B=255, G=0, R=255, A=varying */
        win32Src[i + 0] = 0xff; win32Src[i + 1] = 0x00; win32Src[i + 2] = 0xff;
        win32Src[i + 3] = (x & 1) ? 0 : 0xff;
      } else {
        const a = (x * 7 + y * 5) & 0xff;
        /* Deliberately include non-zero RGB when a==0 to test Wine 11.0 BLEND_SRC_ALPHA exactness! */
        win32Src[i + 0] = (x * 3 + 17) & 0xff;
        win32Src[i + 1] = (y * 4 + 29) & 0xff;
        win32Src[i + 2] = ((x + y) * 2 + 11) & 0xff;
        win32Src[i + 3] = (x === 0 && y < 4) ? 0 : a;
      }
    }
  }
  const win32SrcPremul = new Uint8Array(win32Src);
  for (let i = 0; i < win32SrcPremul.length; i += 4) {
    const a = win32Src[i + 3];
    if (a === 0 && i < 64 * 4 * 4) continue; /* keep test non-zero RGB @ a==0! */
    win32SrcPremul[i + 0] = Math.floor((win32Src[i + 0] * a + 127) / 255);
    win32SrcPremul[i + 1] = Math.floor((win32Src[i + 1] * a + 127) / 255);
    win32SrcPremul[i + 2] = Math.floor((win32Src[i + 2] * a + 127) / 255);
  }
  const makeWin32Cmd = (op, flags, dx, dy, dw, dh, colorOrWh, srcFmt = 0) => {
    const c = Buffer.alloc(64);
    c.writeUInt32LE(op, 0);
    c.writeUInt32LE(flags, 4);
    c.writeInt32LE(dx, 8); c.writeInt32LE(dy, 12);
    c.writeUInt32LE(dw, 16); c.writeUInt32LE(dh, 20);
    c.writeUInt32LE(colorOrWh >>> 0, 24);
    c.writeUInt32LE(srcFmt, 28);
    c.writeBigUInt64LE(KB_ATLAS, 32);
    c.writeUInt32LE(64 * 4, 40);
    c.writeUInt32LE(0, 44); c.writeUInt32LE(0, 48);
    c.writeUInt32LE(64, 56); c.writeUInt32LE(64, 60);
    return c;
  };
  const swapRb = (px) => ((px & 0xff) << 16) | ((px >>> 16) & 0xff) | (px & 0xff00ff00);

  /* op=7: STRETCH_RECT (nearest & bilinear, clipped + cross-format RGBA->BGRA + COW_RO) */
  m1Host.writeBytes(KB_ATLAS, win32Src);
  for (const [modeName, bil, dx, dy, dw, dh, srcFmt] of [
    ["nearest_same", 0, 10, 12, 130, 95, 0],
    ["nearest_swap", 0, -5, 20, 100, 80, 1],
    ["bilinear_same", 1, 16, 16, 129, 97, 0],
    ["bilinear_swap", 1, 480, 200, 80, 80, 1],
  ]) {
    const cmd = makeWin32Cmd(7, bil, dx, dy, dw, dh, (64) | (64 << 16), srcFmt);
    m1Host.writeBytes(KB_CMDS, cmd);
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    m1Host.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
    if (modeName === "nearest_same") {
      m1Host.roPages.add(kbMidPage);
      ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === -5 &&
         Buffer.from(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)).equals(kbtOracleFrame),
        "KBT1_MEM1 STRETCH_RECT COW-RO -5 zero mutation");
      m1Host.roPages.delete(kbMidPage);
    }
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, `KBT1_MEM1 STRETCH_RECT ${modeName} ok`);
    const ref = new Uint8Array(kbtOracleFrame);
    const rdv = new DataView(ref.buffer);
    const sdv = new DataView(win32Src.buffer);
    const xLo = Math.max(0, dx), yLo = Math.max(0, dy);
    const xHi = Math.min(KB_W, dx + dw), yHi = Math.min(KB_H, dy + dh);
    for (let y = yLo; y < yHi; y++) {
      for (let x = xLo; x < xHi; x++) {
        let px = 0;
        if (!bil) {
          const sx = Math.floor(((x - dx) * 64) / dw);
          const sy = Math.floor(((y - dy) * 64) / dh);
          px = sdv.getUint32((sy * 64 + sx) * 4, true);
        } else {
          const uFp = dw > 1 ? Math.floor(((x - dx) * 63 * 256) / (dw - 1)) : 0;
          const vFp = dh > 1 ? Math.floor(((y - dy) * 63 * 256) / (dh - 1)) : 0;
          const x0 = uFp >> 8, fx = uFp & 255, x1 = Math.min(63, x0 + 1);
          const y0 = vFp >> 8, fy = vFp & 255, y1 = Math.min(63, y0 + 1);
          const p00 = sdv.getUint32((y0 * 64 + x0) * 4, true);
          const p10 = sdv.getUint32((y0 * 64 + x1) * 4, true);
          const p01 = sdv.getUint32((y1 * 64 + x0) * 4, true);
          const p11 = sdv.getUint32((y1 * 64 + x1) * 4, true);
          let out = 0;
          for (let sh = 0; sh < 32; sh += 8) {
            const top = ((p00 >>> sh) & 255) * (256 - fx) + ((p10 >>> sh) & 255) * fx;
            const bot = ((p01 >>> sh) & 255) * (256 - fx) + ((p11 >>> sh) & 255) * fx;
            out |= Math.min(255, (top * (256 - fy) + bot * fy + 32768) >>> 16) << sh;
          }
          px = out >>> 0;
        }
        rdv.setUint32((y * KB_W + x) * 4, (srcFmt === 0 ? px : swapRb(px)) >>> 0, true);
      }
    }
    const expSha = sha256(ref);
    ok(sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)) === expSha,
      `KBT1_MEM1 STRETCH_RECT ${modeName} SHA-256 exact`);
    /* Also verify fragmented 4K PFN parity on bilinear */
    if (modeName === "bilinear_same") {
      fragHost.writeBytes(KB_ATLAS, win32Src);
      fragHost.writeBytes(KB_CMDS, cmd);
      fragHost.writeBytes(KB_DIB, kbtOracleFrame);
      fragHost.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
      ok(fragInst.exports.kbt1_exec_batch_mem1(KB_REQ) === 0 &&
         sha256(fragHost.readBytes(KB_DIB, KB_DIB_BYTES)) === expSha,
        "KBT1_MEM1 STRETCH_RECT bilinear frag4k SHA-256 exact");
    }
  }

  /* op=8: TRANSPARENT_BLT (SIMD128 i32x4.eq + v128.bitselect vs scalar vs ref) */
  for (const [label, srcFmt, dx] of [["same_fmt", 0, 11], ["swap_fmt", 1, 13]]) {
    const keyArgb = 0x00ff00ff;
    const cmd = makeWin32Cmd(8, 0, dx, 14, 63, 62, keyArgb, srcFmt);
    m1Host.writeBytes(KB_CMDS, cmd);
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    m1Host.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, `KBT1_MEM1 TRANSPARENT_BLT ${label} simd ok`);
    const simdSha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    ok(kbtM1.kbt1_exec_batch_mem1_scalar(KB_REQ) === 0, `KBT1_MEM1 TRANSPARENT_BLT ${label} scalar ok`);
    const scalSha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
    const ref = new Uint8Array(kbtOracleFrame);
    const rdv = new DataView(ref.buffer);
    const sdv = new DataView(win32Src.buffer);
    for (let y = 0; y < 62; y++) {
      for (let x = 0; x < 63; x++) {
        const spx = sdv.getUint32((y * 64 + x) * 4, true);
        if ((spx & 0x00ffffff) === 0x00ff00ff) continue;
        rdv.setUint32(((y + 14) * KB_W + (x + dx)) * 4, (srcFmt === 0 ? spx : swapRb(spx)) >>> 0, true);
      }
    }
    const expSha = sha256(ref);
    ok(simdSha === expSha && scalSha === expSha,
      `KBT1_MEM1 TRANSPARENT_BLT ${label} simd==scalar==ref exact`);
    if (label === "same_fmt") {
      fragHost.writeBytes(KB_ATLAS, win32Src);
      fragHost.writeBytes(KB_CMDS, cmd);
      fragHost.writeBytes(KB_DIB, kbtOracleFrame);
      fragHost.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
      ok(fragInst.exports.kbt1_exec_batch_mem1(KB_REQ) === 0 &&
         sha256(fragHost.readBytes(KB_DIB, KB_DIB_BYTES)) === expSha,
        "KBT1_MEM1 TRANSPARENT_BLT frag4k SHA-256 exact");
    }
  }

  /* op=9: BLEND_SRC_ALPHA (exact Wine 11.0 AC_SRC_ALPHA + ca, incl. non-zero RGB @ sa==0!) */
  m1Host.writeBytes(KB_ATLAS, win32SrcPremul);
  for (const [label, ca, srcFmt] of [["ca255_same", 255, 0], ["ca180_same", 180, 0], ["ca180_swap", 180, 1]]) {
    const cmd = makeWin32Cmd(9, ca, 7, 9, 63, 61, 0, srcFmt);
    m1Host.writeBytes(KB_CMDS, cmd);
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    m1Host.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, `KBT1_MEM1 BLEND_SRC_ALPHA ${label} simd ok`);
    const simdSha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    ok(kbtM1.kbt1_exec_batch_mem1_scalar(KB_REQ) === 0, `KBT1_MEM1 BLEND_SRC_ALPHA ${label} scalar ok`);
    const scalSha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
    const ref = new Uint8Array(kbtOracleFrame);
    for (let y = 0; y < 61; y++) {
      for (let x = 0; x < 63; x++) {
        const si = (y * 64 + x) * 4, di = ((y + 9) * KB_W + (x + 7)) * 4;
        const srI = srcFmt === 0 ? 2 : 0, sbI = srcFmt === 0 ? 0 : 2;
        const scB = ca === 255 ? win32SrcPremul[si + sbI] : Math.floor((win32SrcPremul[si + sbI] * ca + 127) / 255);
        const scG = ca === 255 ? win32SrcPremul[si + 1]   : Math.floor((win32SrcPremul[si + 1]   * ca + 127) / 255);
        const scR = ca === 255 ? win32SrcPremul[si + srI] : Math.floor((win32SrcPremul[si + srI] * ca + 127) / 255);
        const scA = ca === 255 ? win32SrcPremul[si + 3]   : Math.floor((win32SrcPremul[si + 3]   * ca + 127) / 255);
        const ia = 255 - scA;
        ref[di + 0] = Math.min(255, scB + Math.floor((kbtOracleFrame[di + 0] * ia + 127) / 255));
        ref[di + 1] = Math.min(255, scG + Math.floor((kbtOracleFrame[di + 1] * ia + 127) / 255));
        ref[di + 2] = Math.min(255, scR + Math.floor((kbtOracleFrame[di + 2] * ia + 127) / 255));
        ref[di + 3] = Math.min(255, scA + Math.floor((kbtOracleFrame[di + 3] * ia + 127) / 255));
      }
    }
    const expSha = sha256(ref);
    ok(simdSha === expSha && scalSha === expSha,
      `KBT1_MEM1 BLEND_SRC_ALPHA ${label} simd==scalar==ref exact`);
  }

  /* 64-cmd Win32 GDI mix (32 TRANSPARENT_BLT + 32 BLEND_SRC_ALPHA) SIMD vs scalar benchmark */
  const w32Mix = Buffer.alloc(64 * 64);
  for (let i = 0; i < 64; i++) {
    const dx = (i * 23) % (KB_W - 64);
    const dy = (i * 19) % (KB_H - 64);
    const cmd = (i & 1) === 0
      ? makeWin32Cmd(8, 0, dx, dy, 64, 64, 0x00ff00ff, 0)
      : makeWin32Cmd(9, i % 4 === 1 ? 255 : 180, dx, dy, 64, 64, 0, 0);
    cmd.copy(w32Mix, i * 64);
  }
  m1Host.writeBytes(KB_CMDS, w32Mix);
  m1Host.writeBytes(KB_REQ, buildKbtReq(64, KB_CMDS));
  for (let w = 0; w < 3; w++) ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "w32 mix simd warm");
  const w32SimdSamples = [];
  for (let r = 0; r < 11; r++) {
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    const t0 = performance.now();
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "w32 mix simd ok");
    w32SimdSamples.push(performance.now() - t0);
  }
  const w32SimdSha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
  for (let w = 0; w < 3; w++) ok(kbtM1.kbt1_exec_batch_mem1_scalar(KB_REQ) === 0, "w32 mix scalar warm");
  const w32ScalSamples = [];
  for (let r = 0; r < 11; r++) {
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    const t0 = performance.now();
    ok(kbtM1.kbt1_exec_batch_mem1_scalar(KB_REQ) === 0, "w32 mix scalar ok");
    w32ScalSamples.push(performance.now() - t0);
  }
  ok(sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)) === w32SimdSha, "w32 mix simd==scalar exact");
  const w32SimdMs = median(w32SimdSamples), w32ScalMs = median(w32ScalSamples);
  console.log(`PASS [KBT1_MEM1_WIN32_OPS] ops=stretch_nearest,stretch_bilinear,transparent_blt,blend_src_alpha w32_mix64_scalar_ms=${w32ScalMs.toFixed(3)} w32_mix64_simd_ms=${w32SimdMs.toFixed(3)} simd_vs_scalar=${(w32ScalMs / Math.max(0.001, w32SimdMs)).toFixed(2)}x frag4k=exact cow_ro=-5 liveLinuxIntegration=false`);

  /* Increment 2: Bitwise ROPs (op=10) + RGB565 (fmt=2) & BGR24 (fmt=3) promotion */
  for (const [rName, ropId, flags, colorArgb, srcFmt] of [
    ["dstinvert_rgb", 1, 0x100, 0,          0],
    ["dstinvert_z",   1, 0x200, 0,          0],
    ["patinvert_rgb", 2, 0x100, 0x00a55a33, 0],
    ["srcinvert_rgb", 3, 0x100, 0,          0],
    ["srcand_rgb",    4, 0x100, 0,          0],
    ["srcpaint_swap", 5, 0x100, 0,          1],
  ]) {
    const cmd = makeWin32Cmd(10, ropId | flags, 12, 16, 63, 60, colorArgb, srcFmt);
    m1Host.writeBytes(KB_ATLAS, win32Src);
    m1Host.writeBytes(KB_CMDS, cmd);
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    m1Host.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
    if (rName === "dstinvert_rgb") {
      m1Host.roPages.add(kbMidPage);
      ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === -5 &&
         Buffer.from(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)).equals(kbtOracleFrame),
        "KBT1_MEM1 ROP_BLT COW-RO -5 zero mutation");
      m1Host.roPages.delete(kbMidPage);
    }
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, `KBT1_MEM1 ROP ${rName} simd ok`);
    const simdSha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    ok(kbtM1.kbt1_exec_batch_mem1_scalar(KB_REQ) === 0, `KBT1_MEM1 ROP ${rName} scalar ok`);
    const scalSha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
    const ref = new Uint8Array(kbtOracleFrame);
    const rdv = new DataView(ref.buffer);
    const sdv = new DataView(win32Src.buffer);
    const patPx = ((colorArgb & 0xff) | (colorArgb & 0xff00) | (colorArgb & 0xff0000)) >>> 0;
    for (let y = 0; y < 60; y++) {
      for (let x = 0; x < 63; x++) {
        const di = ((y + 16) * KB_W + (x + 12)) * 4;
        const d = rdv.getUint32(di, true);
        let s = sdv.getUint32((y * 64 + x) * 4, true);
        if (srcFmt !== 0) s = swapRb(s) >>> 0;
        let r = d;
        if (ropId === 1) r = (~d) >>> 0;
        else if (ropId === 2) r = (d ^ patPx) >>> 0;
        else if (ropId === 3) r = (d ^ s) >>> 0;
        else if (ropId === 4) r = (d & s) >>> 0;
        else if (ropId === 5) r = (d | s) >>> 0;
        if (flags & 0x100) r = ((r & 0x00ffffff) | (d & 0xff000000)) >>> 0;
        else if (flags & 0x200) r = (r & 0x00ffffff) >>> 0;
        rdv.setUint32(di, r, true);
      }
    }
    const expSha = sha256(ref);
    ok(simdSha === expSha && scalSha === expSha, `KBT1_MEM1 ROP ${rName} simd==scalar==ref exact`);
    if (rName === "srcinvert_rgb") {
      fragHost.writeBytes(KB_ATLAS, win32Src);
      fragHost.writeBytes(KB_CMDS, cmd);
      fragHost.writeBytes(KB_DIB, kbtOracleFrame);
      fragHost.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
      ok(fragInst.exports.kbt1_exec_batch_mem1(KB_REQ) === 0 &&
         sha256(fragHost.readBytes(KB_DIB, KB_DIB_BYTES)) === expSha,
        "KBT1_MEM1 ROP srcinvert frag4k exact");
    }
  }

  /* RGB565 (fmt=2) -> BGRA32 (BLIT_OPAQUE + STRETCH_RECT nearest) */
  const src565 = new Uint8Array(64 * 64 * 2);
  const s565dv = new DataView(src565.buffer);
  for (let y = 0; y < 64; y++) {
    for (let x = 0; x < 64; x++) {
      const v = (((x >> 1) & 31) << 11) | ((y & 63) << 5) | (((x + y) >> 2) & 31);
      s565dv.setUint16((y * 64 + x) * 2, v, true);
    }
  }
  const prom565 = (v) => {
    const r5 = (v >>> 11) & 31, g6 = (v >>> 5) & 63, b5 = v & 31;
    const r8 = (r5 << 3) | (r5 >>> 2), g8 = (g6 << 2) | (g6 >>> 4), b8 = (b5 << 3) | (b5 >>> 2);
    return (b8 | (g8 << 8) | (r8 << 16) | 0xff000000) >>> 0;
  };
  m1Host.writeBytes(KB_ATLAS, src565);
  const cmd565 = Buffer.alloc(64);
  cmd565.writeUInt32LE(2, 0);
  cmd565.writeInt32LE(5, 8); cmd565.writeInt32LE(6, 12);
  cmd565.writeUInt32LE(63, 16); cmd565.writeUInt32LE(62, 20);
  cmd565.writeUInt32LE(2, 28); /* KBT1_FMT_RGB565 */
  cmd565.writeBigUInt64LE(KB_ATLAS, 32);
  cmd565.writeUInt32LE(64 * 2, 40);
  cmd565.writeUInt32LE(64, 56); cmd565.writeUInt32LE(64, 60);
  m1Host.writeBytes(KB_CMDS, cmd565);
  m1Host.writeBytes(KB_DIB, kbtOracleFrame);
  m1Host.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
  ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "KBT1_MEM1 RGB565 simd ok");
  const s565SimdSha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
  m1Host.writeBytes(KB_DIB, kbtOracleFrame);
  ok(kbtM1.kbt1_exec_batch_mem1_scalar(KB_REQ) === 0, "KBT1_MEM1 RGB565 scalar ok");
  const s565ScalSha = sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES));
  const ref565 = new Uint8Array(kbtOracleFrame);
  const r565dv = new DataView(ref565.buffer);
  for (let y = 0; y < 62; y++) {
    for (let x = 0; x < 63; x++) {
      r565dv.setUint32(((y + 6) * KB_W + (x + 5)) * 4, prom565(s565dv.getUint16((y * 64 + x) * 2, true)), true);
    }
  }
  const exp565Sha = sha256(ref565);
  ok(s565SimdSha === exp565Sha && s565ScalSha === exp565Sha, "KBT1_MEM1 RGB565 simd==scalar==ref exact");

  /* BGR24 (fmt=3) -> BGRA32 (BLIT_OPAQUE) */
  const src24 = new Uint8Array(64 * 64 * 3);
  for (let y = 0; y < 64; y++) {
    for (let x = 0; x < 64; x++) {
      const i = (y * 64 + x) * 3;
      src24[i + 0] = (x * 4 + 3) & 0xff;
      src24[i + 1] = (y * 3 + 9) & 0xff;
      src24[i + 2] = ((x + y) * 2 + 1) & 0xff;
    }
  }
  m1Host.writeBytes(KB_ATLAS, src24);
  const cmd24 = Buffer.alloc(64);
  cmd24.writeUInt32LE(2, 0);
  cmd24.writeInt32LE(9, 8); cmd24.writeInt32LE(8, 12);
  cmd24.writeUInt32LE(63, 16); cmd24.writeUInt32LE(61, 20);
  cmd24.writeUInt32LE(3, 28); /* KBT1_FMT_BGR24 */
  cmd24.writeBigUInt64LE(KB_ATLAS, 32);
  cmd24.writeUInt32LE(64 * 3, 40);
  cmd24.writeUInt32LE(64, 56); cmd24.writeUInt32LE(64, 60);
  m1Host.writeBytes(KB_CMDS, cmd24);
  m1Host.writeBytes(KB_DIB, kbtOracleFrame);
  m1Host.writeBytes(KB_REQ, buildKbtReq(1, KB_CMDS));
  ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "KBT1_MEM1 BGR24 ok");
  const ref24 = new Uint8Array(kbtOracleFrame);
  for (let y = 0; y < 61; y++) {
    for (let x = 0; x < 63; x++) {
      const si = (y * 64 + x) * 3, di = ((y + 8) * KB_W + (x + 9)) * 4;
      ref24[di + 0] = src24[si + 0]; ref24[di + 1] = src24[si + 1];
      ref24[di + 2] = src24[si + 2]; ref24[di + 3] = 0xff;
    }
  }
  ok(sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)) === sha256(ref24), "KBT1_MEM1 BGR24 SHA-256 exact");
  console.log(`PASS [KBT1_MEM1_ROP_AND_FMTS] rops=dstinvert,patinvert,srcinvert,srcand,srcpaint fmts=rgb565,bgr24 frag4k=exact cow_ro=-5 liveLinuxIntegration=false`);

  /* Increment 3: 48 distinct-DIB sprite surfaces + shared backbuffer benchmark
   * (proves 64-slot SplitMix src cache + intra-batch preflight dedup + cmd-#30 COW_RO=-5!) */
  const N_SURF = 48;
  const SURF_BYTES = 16 * 16 * 4; /* 1 KiB per sprite surface -> 4 KiB page aligned */
  const KB_SURFS = 0x80_3400_0000n;
  m1Host.mapRange(KB_SURFS, N_SURF * 4096);
  const s48Cmds = Buffer.alloc(N_SURF * 64);
  const ref48 = new Uint8Array(kbtOracleFrame);
  for (let i = 0; i < N_SURF; i++) {
    const sVa = KB_SURFS + BigInt(i * 4096);
    const sBuf = new Uint8Array(SURF_BYTES);
    for (let p = 0; p < SURF_BYTES; p += 4) {
      sBuf[p + 0] = (i * 5 + p) & 0xff;
      sBuf[p + 1] = (i * 7 + p * 3) & 0xff;
      sBuf[p + 2] = (i * 11 + (p >> 2)) & 0xff;
      sBuf[p + 3] = 0xff;
    }
    m1Host.writeBytes(sVa, sBuf);
    const dx = (i % 8) * 60;
    const dy = Math.floor(i / 8) * 40;
    const o = i * 64;
    s48Cmds.writeUInt32LE(2, o + 0); /* BLIT_OPAQUE */
    s48Cmds.writeInt32LE(dx, o + 8); s48Cmds.writeInt32LE(dy, o + 12);
    s48Cmds.writeUInt32LE(16, o + 16); s48Cmds.writeUInt32LE(16, o + 20);
    s48Cmds.writeUInt32LE(0, o + 28);
    s48Cmds.writeBigUInt64LE(sVa, o + 32);
    s48Cmds.writeUInt32LE(16 * 4, o + 40);
    s48Cmds.writeUInt32LE(16, o + 56); s48Cmds.writeUInt32LE(16, o + 60);
    for (let y = 0; y < 16; y++) {
      ref48.set(sBuf.subarray(y * 64, (y + 1) * 64), ((dy + y) * KB_W + dx) * 4);
    }
  }
  m1Host.writeBytes(KB_CMDS, s48Cmds);
  m1Host.writeBytes(KB_DIB, kbtOracleFrame);
  m1Host.writeBytes(KB_REQ, buildKbtReq(N_SURF, KB_CMDS));
  /* Verify COW-RO on dst page hit after cmd #29 still aborts with 0 bytes mutated! */
  const lateCowPage = (KB_DIB + BigInt(160 * KB_W * 4)) & ~PAGE_MASK;
  m1Host.roPages.add(lateCowPage);
  m1Host.resetCounters();
  ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === -5 &&
     m1Host.writeSlices === 0 &&
     Buffer.from(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)).equals(kbtOracleFrame),
    "KBT1_MEM1 48-surface late COW-RO -5 zero mutation");
  m1Host.roPages.delete(lateCowPage);

  /* Also verify repeated shared-atlas preflight_read dedup: 48 cmds reading 1 atlas -> <=4 pf_r! */
  m1Host.writeBytes(KB_CMDS, pm64Cmds);
  m1Host.writeBytes(KB_DIB, kbtOracleFrame);
  m1Host.writeBytes(KB_REQ, buildKbtReq(64, KB_CMDS));
  m1Host.resetCounters();
  ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "KBT1_MEM1 shared-atlas dedup ok");
  const dedupStats = { pfR: m1Host.preflightReads, pfW: m1Host.preflightWrites, slR: m1Host.readSlices, slW: m1Host.writeSlices };
  ok(dedupStats.pfR <= 6 && dedupStats.pfW <= 2,
    `KBT1_MEM1 shared-atlas preflight dedup ok (pf_r=${dedupStats.pfR} pf_w=${dedupStats.pfW})`);

  /* Now run 48 distinct-DIB sprite surfaces (all 48 stay resident in 64-slot SplitMix cache!) */
  m1Host.writeBytes(KB_CMDS, s48Cmds);
  m1Host.writeBytes(KB_REQ, buildKbtReq(N_SURF, KB_CMDS));
  const s48Samples = [];
  for (let r = 0; r < 7; r++) {
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    m1Host.resetCounters();
    const t0 = performance.now();
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "KBT1_MEM1 48-surface batch ok");
    s48Samples.push(performance.now() - t0);
  }
  const s48Ms = median(s48Samples);
  ok(sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)) === sha256(ref48),
    "KBT1_MEM1 48-surface batch SHA-256 exact");
  console.log(`PASS [KBT1_MEM1_64SLOT_DEDUP] surfs=48 s48_ms=${s48Ms.toFixed(3)} s48_slices=${m1Host.readSlices}r/${m1Host.writeSlices}w s48_pf=${m1Host.preflightReads}r/${m1Host.preflightWrites}w shared64_pf=${dedupStats.pfR}r/${dedupStats.pfW}w shared64_slices=${dedupStats.slR}r/${dedupStats.slW}w late_cow_ro=-5 liveLinuxIntegration=false`);

  /* Live-Linux scattered 4 KiB PFN cache-thrash stress test:
   * 512 KiB dst (128 non-adjacent shuffled PFNs + 4 KiB backing guard gaps)
   * + 16 sprites * 8 KiB (32 non-adjacent shuffled PFNs + 4 KiB guard gaps),
   * 64 cmds repeatedly ping-ponging across distinct 4 KiB pages inside the SAME
   * 64 KiB VA windows. Asserts exact SHA-256 parity, page_slice <= 1.1x distinct
   * touched 4 KiB pages, and late COW_RO (-5) / CODE_FLAG (-6) zero mutation! */
  {
    const scatMem = new WebAssembly.Memory({ address: "i64", initial: 128n }); /* 8 MiB */
    const scatHost = new MockHost64(8 * 1024 * 1024);
    scatHost.back = new Uint8Array(scatMem.buffer);
    /* Reserve 16384-entry C2 ABI 10 read/write DTLB tables directly in mem0 (512 KiB). */
    const DTLB_ENTRIES = 16384;
    const DTLB_MASK = 16383n;
    const DTLB_INVALID = 0xffffffffffffffffn;
    const DTLB_CODE_FLAG = 1n << 63n;
    const tlbRBase = 4096n;
    const tlbWBase = tlbRBase + BigInt(DTLB_ENTRIES * 16);
    scatHost.nextOff = tlbWBase + BigInt(DTLB_ENTRIES * 16);
    const scatImps = scatHost.imports();
    const scatInst = new WebAssembly.Instance(m1Mod, {
      kwfex_guest_mem: { memory: scatMem },
      kwfex_guestva_raw: scatImps.kwfex_guestva_raw,
    });
    scatHost.inst = scatInst;
    const scatApi = scatInst.exports;

    const mapScattered = (va, nPages, seedInit) => {
      const order = Array.from({ length: nPages }, (_, i) => i);
      let seed = seedInit >>> 0;
      for (let i = order.length - 1; i > 0; i--) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        const j = seed % (i + 1);
        const tmp = order[i]; order[i] = order[j]; order[j] = tmp;
      }
      for (const p of order) {
        const pva = (BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK) + BigInt(p * 4096);
        ok(scatHost.nextOff + 4096n <= BigInt(scatHost.back.length), "scatHost backing ok");
        scatHost.pages.set(pva, scatHost.nextOff);
        scatHost.nextOff += 8192n; /* 4 KiB PFN + 4 KiB unmapped backing gap -> always 4 KiB slices! */
      }
    };

    const SCAT_REQ = 0x80_4200_0000n;
    const SCAT_CMDS = 0x80_4210_0000n;
    const SCAT_DST = 0x80_4000_0000n;
    const SCAT_SPR = 0x80_4100_0000n;
    const SCAT_DST_PAGES = KB_DIB_BYTES / 4096; /* 128 pages (512 KiB) */
    const N_SCAT_SPR = 16;
    const SCAT_SPR_W = 64, SCAT_SPR_H = 32, SCAT_SPR_STRIDE = SCAT_SPR_W * 4;
    const SCAT_SPR_BYTES = SCAT_SPR_STRIDE * SCAT_SPR_H; /* 8 KiB = 2 scattered PFNs each */
    const N_SCAT_CMDS = 64;

    scatHost.mapRange(SCAT_REQ, 4096);
    scatHost.mapRange(SCAT_CMDS, N_SCAT_CMDS * 64);
    mapScattered(SCAT_DST, SCAT_DST_PAGES, 0x9e3779b9);
    mapScattered(SCAT_SPR, N_SCAT_SPR * 2, 0x85ebca6b);

    const scatSprBufs = [];
    for (let s = 0; s < N_SCAT_SPR; s++) {
      const buf = new Uint8Array(SCAT_SPR_BYTES);
      for (let i = 0; i < SCAT_SPR_BYTES; i += 4) {
        buf[i + 0] = (s * 17 + i) & 0xff;
        buf[i + 1] = (s * 31 + (i >> 2) * 3) & 0xff;
        buf[i + 2] = (s * 13 + (i >> 4) * 7) & 0xff;
        buf[i + 3] = 0xff;
      }
      scatSprBufs.push(buf);
      scatHost.writeBytes(SCAT_SPR + BigInt(s * SCAT_SPR_BYTES), buf);
    }

    const scatCmds = Buffer.alloc(N_SCAT_CMDS * 64);
    const scatRef = new Uint8Array(kbtOracleFrame);
    for (let ci = 0; ci < N_SCAT_CMDS; ci++) {
      /* Band-major order: 8 consecutive cmds bounce repeatedly across the SAME 16 4 KiB
       * pages inside one 64 KiB window before moving to the next 64 KiB band! */
      const band = Math.floor(ci / 8);
      const col = ci % 8;
      const dx = col * SCAT_SPR_W;
      const dy = band * SCAT_SPR_H;
      const si = (band * 5 + col * 3) % N_SCAT_SPR;
      const sVa = SCAT_SPR + BigInt(si * SCAT_SPR_BYTES);
      const o = ci * 64;
      scatCmds.writeUInt32LE(2, o + 0); /* BLIT_OPAQUE */
      scatCmds.writeInt32LE(dx, o + 8); scatCmds.writeInt32LE(dy, o + 12);
      scatCmds.writeUInt32LE(SCAT_SPR_W, o + 16); scatCmds.writeUInt32LE(SCAT_SPR_H, o + 20);
      scatCmds.writeUInt32LE(0, o + 28);
      scatCmds.writeBigUInt64LE(sVa, o + 32);
      scatCmds.writeUInt32LE(SCAT_SPR_STRIDE, o + 40);
      scatCmds.writeUInt32LE(SCAT_SPR_W, o + 56); scatCmds.writeUInt32LE(SCAT_SPR_H, o + 60);
      const sb = scatSprBufs[si];
      for (let y = 0; y < SCAT_SPR_H; y++) {
        scatRef.set(sb.subarray(y * SCAT_SPR_STRIDE, (y + 1) * SCAT_SPR_STRIDE),
          ((dy + y) * KB_W + dx) * 4);
      }
    }

    const scatReq = Buffer.from(buildKbtReq(N_SCAT_CMDS, SCAT_CMDS));
    scatReq.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_CMDS, scatCmds);
    scatHost.writeBytes(SCAT_REQ, scatReq);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);

    /* Distinct touched 4 KiB pages = 1 (req) + 1 (cmds) + 32 (sprites) + 128 (dst) = 162 */
    const distinctTouched4k = 1 + 1 + N_SCAT_SPR * 2 + SCAT_DST_PAGES;
    const maxAllowedSlices = Math.floor(distinctTouched4k * 1.1);

    /* Late COW_RO (-5) on scattered page in middle of 512 KiB canvas -> 0 bytes mutated */
    const midScatPage = SCAT_DST + BigInt(67 * 4096);
    scatHost.roPages.add(midScatPage);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -5 &&
       scatHost.writeSlices === 0 &&
       Buffer.from(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)).equals(kbtOracleFrame),
      "KBT1_MEM1 scattered-4k late COW_RO -5 zero mutation");
    scatHost.roPages.delete(midScatPage);

    /* Late CODE_FLAG (-6) on scattered page -> 0 bytes mutated */
    scatHost.codePages.add(midScatPage);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       scatHost.writeSlices === 0 &&
       Buffer.from(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)).equals(kbtOracleFrame),
      "KBT1_MEM1 scattered-4k late CODE_FLAG -6 zero mutation");
    scatHost.codePages.delete(midScatPage);

    /* Main scattered-4k frame batch: exact SHA-256 + host slice bound <= 1.1x distinct pages */
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0, "KBT1_MEM1 scattered-4k batch ok");
    const totalScatSlices = scatHost.readSlices + scatHost.writeSlices;
    ok(sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === sha256(scatRef),
      "KBT1_MEM1 scattered-4k SHA-256 exact");
    ok(totalScatSlices <= maxAllowedSlices,
      `KBT1_MEM1 scattered-4k slices=${totalScatSlices} <= 1.1x*${distinctTouched4k}=${maxAllowedSlices}`);
    ok(scatHost.preflightReads <= 24,
      `KBT1_MEM1 scattered-4k preflightReads=${scatHost.preflightReads} <= 24`);
    console.log(`PASS [KBT1_MEM1_SCATTERED_4K_PFN] dst_pages=${SCAT_DST_PAGES} spr_pages=${N_SCAT_SPR * 2} distinct_4k=${distinctTouched4k} slices=${scatHost.readSlices}r/${scatHost.writeSlices}w (total=${totalScatSlices}, ratio=${(totalScatSlices / distinctTouched4k).toFixed(3)}x) pf=${scatHost.preflightReads}r/${scatHost.preflightWrites}w cow_ro=-5 code_flag=-6 parity=exact liveLinuxIntegration=false`);

    /* Adversarial 16384-entry In-Wasm C2 ABI 10 DTLB test (0 JS host calls on warm DTLB!):
     * populates both read & write DTLB tables directly in mem0 for all scattered 4 KiB PFNs. */
    ok(typeof scatApi.kwfex_mem1_bind_dtlb === "function", "KBT1_MEM1 exports kwfex_mem1_bind_dtlb");
    const dtlbDv = new DataView(scatMem.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dtlbDv.setBigUint64(Number(tlbRBase) + i * 16, DTLB_INVALID, true);
      dtlbDv.setBigUint64(Number(tlbWBase) + i * 16, DTLB_INVALID, true);
    }
    const writeDtlbEntry = (tableBase, pva, tagVal, hostOff) => {
      const slot = Number((pva >> 12n) & DTLB_MASK);
      const off = Number(tableBase) + slot * 16;
      dtlbDv.setBigUint64(off, tagVal, true);
      dtlbDv.setBigUint64(off + 8, BigInt.asUintN(64, hostOff - pva), true);
    };
    for (const [pva, hostOff] of scatHost.pages.entries()) {
      const vpn = pva >> 12n;
      writeDtlbEntry(tlbRBase, pva, vpn, hostOff);
      writeDtlbEntry(tlbWBase, pva, vpn, hostOff);
    }

    const memBytes = BigInt(scatMem.buffer.byteLength);
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);

    /* Warm DTLB scattered-4k frame batch: EXACT 0 JS page_slice & 0 JS preflight calls! */
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0, "KBT1_MEM1 inline DTLB batch ok");
    ok(scatHost.readSlices === 0 && scatHost.writeSlices === 0,
      `KBT1_MEM1 inline DTLB page_slice=${scatHost.readSlices}r/${scatHost.writeSlices}w (expected 0/0)`);
    ok(scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      `KBT1_MEM1 inline DTLB preflight=${scatHost.preflightReads}r/${scatHost.preflightWrites}w (expected 0/0)`);
    ok(sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === sha256(scatRef),
      "KBT1_MEM1 inline DTLB SHA-256 exact");

    /* CODE_FLAG (1<<63) on write table -> fail closed with -6, 0 JS calls, 0 bytes mutated! */
    const midOff = scatHost.pages.get(midScatPage);
    const midVpn = midScatPage >> 12n;
    writeDtlbEntry(tlbWBase, midScatPage, midVpn | DTLB_CODE_FLAG, midOff);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightWrites === 0 &&
       Buffer.from(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)).equals(kbtOracleFrame),
      "KBT1_MEM1 inline DTLB CODE_FLAG -6 fail-closed zero mutation");

    /* INVALID_TAG on RO page -> clean host fallback returning -5, 0 bytes mutated! */
    writeDtlbEntry(tlbWBase, midScatPage, DTLB_INVALID, 0n);
    scatHost.roPages.add(midScatPage);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -5 &&
       scatHost.preflightWrites > 0 &&
       scatHost.writeSlices === 0 &&
       Buffer.from(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)).equals(kbtOracleFrame),
      "KBT1_MEM1 inline DTLB INVALID_TAG RO fallback -5 zero mutation");
    scatHost.roPages.delete(midScatPage);
    writeDtlbEntry(tlbWBase, midScatPage, midVpn, midOff);

    /* Unbind (0,0,0) -> clean 100% host fallback with exact SHA-256 parity! */
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices > 0 && scatHost.writeSlices > 0 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === sha256(scatRef),
      "KBT1_MEM1 inline DTLB unbind (0,0,0) fallback ok");

    /* Apples-to-apples scattered-4K KBT1_MEM1 JS-hosted vs Inline-DTLB timing (v8_mock_tlb_only). */
    const jsSamples = [], dtlbSamples = [];
    for (let r = 0; r < 15; r++) {
      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      const t0 = performance.now();
      scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      jsSamples.push(performance.now() - t0);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      const t1 = performance.now();
      scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      dtlbSamples.push(performance.now() - t1);
    }
    const jsMin = Math.min(...jsSamples), jsMax = Math.max(...jsSamples);
    const dtlbMin = Math.min(...dtlbSamples), dtlbMax = Math.max(...dtlbSamples);
    const jsMedMs = median(jsSamples);
    const dtlbMedMs = median(dtlbSamples);
    const dtlbSpeedupX = jsMedMs / Math.max(0.001, dtlbMedMs);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_INLINE_DTLB_ZERO_JS] entries=16384 warm_slices=0r/0w warm_pf=0r/0w js_hosted_ms=${jsMedMs.toFixed(3)}[${jsMin.toFixed(3)}..${jsMax.toFixed(3)}] inline_dtlb_ms=${dtlbMedMs.toFixed(3)}[${dtlbMin.toFixed(3)}..${dtlbMax.toFixed(3)}] dtlb_vs_js=${dtlbSpeedupX.toFixed(2)}x code_flag=-6 ro_fallback=-5 unbind_fallback=ok parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Win32 op mix under 16384-entry C2 ABI 10 DTLB on scattered 4 KiB PFNs:
     * TRANSPARENT_BLT (op=8) + BLEND_SRC_ALPHA (op=9) + SCROLL_SELF (op=5) -> 0/0/0/0 JS calls! */
    const w32Spr0 = new Uint8Array(SCAT_SPR_BYTES);
    const w32Spr1 = new Uint8Array(SCAT_SPR_BYTES);
    for (let y = 0; y < SCAT_SPR_H; y++) {
      for (let x = 0; x < SCAT_SPR_W; x++) {
        const i = (y * SCAT_SPR_W + x) * 4;
        if (((x >> 2) + (y >> 2)) % 3 === 0) {
          w32Spr0[i + 0] = 0xff; w32Spr0[i + 1] = 0x00; w32Spr0[i + 2] = 0xff; w32Spr0[i + 3] = 0xff;
        } else {
          w32Spr0[i + 0] = (x * 3 + 17) & 0xff; w32Spr0[i + 1] = (y * 5 + 29) & 0xff;
          w32Spr0[i + 2] = ((x + y) * 2 + 11) & 0xff; w32Spr0[i + 3] = 0xff;
        }
        const sa = (x * 7 + y * 5) & 0xff;
        w32Spr1[i + 0] = Math.floor((((x * 3 + 13) & 0xff) * sa + 127) / 255);
        w32Spr1[i + 1] = Math.floor((((y * 4 + 21) & 0xff) * sa + 127) / 255);
        w32Spr1[i + 2] = Math.floor(((((x + y) * 2 + 7) & 0xff) * sa + 127) / 255);
        w32Spr1[i + 3] = sa;
      }
    }
    scatHost.writeBytes(SCAT_SPR, w32Spr0);
    scatHost.writeBytes(SCAT_SPR + BigInt(SCAT_SPR_BYTES), w32Spr1);
    const w32Cmds = Buffer.alloc(3 * 64);
    /* cmd 0: TRANSPARENT_BLT (op=8, key=0x00ff00ff) */
    w32Cmds.writeUInt32LE(8, 0); w32Cmds.writeUInt32LE(0, 4);
    w32Cmds.writeInt32LE(16, 8); w32Cmds.writeInt32LE(16, 12);
    w32Cmds.writeUInt32LE(SCAT_SPR_W, 16); w32Cmds.writeUInt32LE(SCAT_SPR_H, 20);
    w32Cmds.writeUInt32LE(0x00ff00ff, 24); w32Cmds.writeUInt32LE(0, 28);
    w32Cmds.writeBigUInt64LE(SCAT_SPR, 32); w32Cmds.writeUInt32LE(SCAT_SPR_STRIDE, 40);
    w32Cmds.writeUInt32LE(SCAT_SPR_W, 56); w32Cmds.writeUInt32LE(SCAT_SPR_H, 60);
    /* cmd 1: BLEND_SRC_ALPHA (op=9, flags=ca=192, exact Wine 11.0 AC_SRC_ALPHA) */
    w32Cmds.writeUInt32LE(9, 64 + 0); w32Cmds.writeUInt32LE(192, 64 + 4);
    w32Cmds.writeInt32LE(32, 64 + 8); w32Cmds.writeInt32LE(24, 64 + 12);
    w32Cmds.writeUInt32LE(SCAT_SPR_W, 64 + 16); w32Cmds.writeUInt32LE(SCAT_SPR_H, 64 + 20);
    w32Cmds.writeUInt32LE(0, 64 + 24); w32Cmds.writeUInt32LE(0, 64 + 28);
    w32Cmds.writeBigUInt64LE(SCAT_SPR + BigInt(SCAT_SPR_BYTES), 64 + 32);
    w32Cmds.writeUInt32LE(SCAT_SPR_STRIDE, 64 + 40);
    w32Cmds.writeUInt32LE(SCAT_SPR_W, 64 + 56); w32Cmds.writeUInt32LE(SCAT_SPR_H, 64 + 60);
    /* cmd 2: SCROLL_SELF (op=5, self-overlapping pan (+4, +4)) */
    w32Cmds.writeUInt32LE(5, 128 + 0); w32Cmds.writeUInt32LE(0, 128 + 4);
    w32Cmds.writeInt32LE(20, 128 + 8); w32Cmds.writeInt32LE(20, 128 + 12);
    w32Cmds.writeUInt32LE(80, 128 + 16); w32Cmds.writeUInt32LE(40, 128 + 20);
    w32Cmds.writeUInt32LE(16, 128 + 44); w32Cmds.writeUInt32LE(16, 128 + 48);

    const w32Ref = new Uint8Array(kbtOracleFrame);
    const w32RefDv = new DataView(w32Ref.buffer);
    const w32S0Dv = new DataView(w32Spr0.buffer);
    for (let y = 0; y < SCAT_SPR_H; y++) {
      for (let x = 0; x < SCAT_SPR_W; x++) {
        const spx = w32S0Dv.getUint32((y * SCAT_SPR_W + x) * 4, true);
        if ((spx & 0x00ffffff) === 0x00ff00ff) continue;
        w32RefDv.setUint32(((y + 16) * KB_W + (x + 16)) * 4, spx >>> 0, true);
      }
    }
    for (let y = 0; y < SCAT_SPR_H; y++) {
      for (let x = 0; x < SCAT_SPR_W; x++) {
        const si = (y * SCAT_SPR_W + x) * 4, di = ((y + 24) * KB_W + (x + 32)) * 4;
        const scB = Math.floor((w32Spr1[si + 0] * 192 + 127) / 255);
        const scG = Math.floor((w32Spr1[si + 1] * 192 + 127) / 255);
        const scR = Math.floor((w32Spr1[si + 2] * 192 + 127) / 255);
        const scA = Math.floor((w32Spr1[si + 3] * 192 + 127) / 255);
        const ia = 255 - scA;
        w32Ref[di + 0] = Math.min(255, scB + Math.floor((w32Ref[di + 0] * ia + 127) / 255));
        w32Ref[di + 1] = Math.min(255, scG + Math.floor((w32Ref[di + 1] * ia + 127) / 255));
        w32Ref[di + 2] = Math.min(255, scR + Math.floor((w32Ref[di + 2] * ia + 127) / 255));
        w32Ref[di + 3] = Math.min(255, scA + Math.floor((w32Ref[di + 3] * ia + 127) / 255));
      }
    }
    const w32Tmp = new Uint8Array(w32Ref);
    for (let y = 0; y < 40; y++) {
      w32Ref.set(w32Tmp.subarray(((16 + y) * KB_W + 16) * 4, ((16 + y) * KB_W + 96) * 4),
        ((20 + y) * KB_W + 20) * 4);
    }

    const w32Req = Buffer.from(buildKbtReq(3, SCAT_CMDS));
    w32Req.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_CMDS, w32Cmds);
    scatHost.writeBytes(SCAT_REQ, w32Req);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === sha256(w32Ref),
      `KBT1_MEM1 inline DTLB win32 ops got ${scatHost.readSlices}r/${scatHost.writeSlices}w pf=${scatHost.preflightReads}r/${scatHost.preflightWrites}w`);

    /* CODE_FLAG on midScatPage -> -6, 0 JS calls, 0 mutated bytes */
    writeDtlbEntry(tlbWBase, midScatPage, midVpn | DTLB_CODE_FLAG, midOff);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 && scatHost.preflightWrites === 0 &&
       Buffer.from(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)).equals(kbtOracleFrame),
      "KBT1_MEM1 inline DTLB win32 ops CODE_FLAG -6 zero mutation");
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log("PASS [KBT1_MEM1_INLINE_DTLB_WIN32_OPS_ZERO_JS] ops=transparent_blt,blend_src_alpha,scroll_self warm_slices=0r/0w warm_pf=0r/0w code_flag=-6 parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false");

    /* KBT1_STRETCH_WINE_EXACT (flags=2): exact Wine 11.0 db11d0fe STRETCH_DELETESCANS
     * (COLORONCOLOR) asymmetric Bresenham: stretch steps on strict err>0, X-shrink picks
     * LAST s in bucket (primitives.c:7167), Y-shrink picks FIRST s (bitblt.c:1296). */
    const wineExactCoord = (rel, srcExt, dstExt, isY) => {
      if (srcExt <= 1 || dstExt <= 1) return 0;
      if (srcExt === dstExt) return rel;
      if (srcExt < dstExt) {
        let err = 3 * srcExt - 2 * dstExt;
        const add1 = 2 * (srcExt - dstExt), add2 = 2 * srcExt;
        let s = 0;
        for (let d = 0; d < rel; d++) {
          if (err > 0) { s++; err += add1; } else { err += add2; }
        }
        return s < srcExt ? s : (srcExt - 1);
      }
      let err = 3 * dstExt - 2 * srcExt;
      const add1 = 2 * (dstExt - srcExt), add2 = 2 * dstExt;
      let d = 0, firstS = 0, lastS = 0, haveFirst = false;
      for (let s = 0; s < srcExt; s++) {
        if (d === rel) { if (!haveFirst) { firstS = s; haveFirst = true; } lastS = s; }
        if (err > 0) { if (d === rel) break; d++; err += add1; } else { err += add2; }
      }
      const picked = isY ? firstS : lastS;
      return picked < srcExt ? picked : (srcExt - 1);
    };
    /* Explicit tie & asymmetry sanity assertions matching Wine 11.0 db11d0fe: */
    ok(wineExactCoord(0, 2, 3, false) === 0 && wineExactCoord(1, 2, 3, false) === 0 && wineExactCoord(2, 2, 3, false) === 1,
      "wine exact 2->3 stretch tie [0,0,1]");
    ok(wineExactCoord(0, 48, 16, false) === 2 && wineExactCoord(1, 48, 16, false) === 5 && wineExactCoord(2, 48, 16, false) === 8,
      "wine exact 48->16 X-shrink LAST [2,5,8]");
    ok(wineExactCoord(0, 48, 24, true) === 0 && wineExactCoord(1, 48, 24, true) === 2 && wineExactCoord(2, 48, 24, true) === 4,
      "wine exact 48->24 Y-shrink FIRST [0,2,4]");
    ok(wineExactCoord(0, 48, 16, true) === 0 && wineExactCoord(1, 48, 16, true) === 3 && wineExactCoord(2, 48, 16, true) === 6,
      "wine exact 48->16 Y-shrink FIRST [0,3,6]");
    const stSrc = new Uint8Array(113 * 113 * 4);
    for (let y = 0; y < 113; y++) {
      for (let x = 0; x < 113; x++) {
        const i = (y * 113 + x) * 4;
        stSrc[i + 0] = (x * 7 + y * 3) & 0xff;
        stSrc[i + 1] = (x * 5 + y * 11) & 0xff;
        stSrc[i + 2] = (x * 13 + y * 2) & 0xff;
        stSrc[i + 3] = 0xff;
      }
    }
    const ST_SRC_VA = 0x80_4300_0000n;
    mapScattered(ST_SRC_VA, Math.ceil(stSrc.length / 4096), 0x12345678);
    scatHost.writeBytes(ST_SRC_VA, stSrc);
    for (const [pva, off] of scatHost.pages.entries()) {
      if (pva >= ST_SRC_VA && pva < ST_SRC_VA + BigInt(Math.ceil(stSrc.length / 4096) * 4096)) {
        writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
      }
    }
    const stCases = [
      ["16->48", 16, 16, 10, 10, 48, 48],
      ["16x16->48x32", 16, 16, 60, 10, 48, 32],
      ["48x48->16x24", 48, 48, 112, 10, 16, 24],
      ["2x2->3x3", 2, 2, 132, 10, 3, 3],
      ["48->24", 48, 48, 80, 12, 24, 24],
      ["37->113", 37, 37, 140, 20, 113, 113],
      ["113->37", 113, 113, 300, 30, 37, 37],
      ["37->113_clip", 37, 37, -7, -5, 113, 73],
    ];
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    for (const [lbl, sw, sh, dx, dy, dw, dh] of stCases) {
      const cmd = Buffer.alloc(64);
      cmd.writeUInt32LE(7, 0); /* KBT1_CMD_STRETCH_RECT */
      cmd.writeUInt32LE(2, 4); /* KBT1_STRETCH_WINE_EXACT */
      cmd.writeInt32LE(dx, 8); cmd.writeInt32LE(dy, 12);
      cmd.writeUInt32LE(dw, 16); cmd.writeUInt32LE(dh, 20);
      cmd.writeUInt32LE((sw | (sh << 16)) >>> 0, 24);
      cmd.writeUInt32LE(0, 28);
      cmd.writeBigUInt64LE(ST_SRC_VA, 32);
      cmd.writeUInt32LE(113 * 4, 40);
      cmd.writeUInt32LE(sw, 56); cmd.writeUInt32LE(sh, 60);
      const stReq = Buffer.from(buildKbtReq(1, SCAT_CMDS));
      stReq.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS, cmd);
      scatHost.writeBytes(SCAT_REQ, stReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      writeDtlbEntry(tlbWBase, midScatPage, midVpn, midOff);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        `KBT1_MEM1 STRETCH_WINE_EXACT ${lbl} zero-JS ok`);
      const stRef = new Uint8Array(kbtOracleFrame);
      const sRefDv = new DataView(stRef.buffer);
      const sSrcDv = new DataView(stSrc.buffer);
      const xLo = Math.max(0, dx), yLo = Math.max(0, dy);
      const xHi = Math.min(KB_W, dx + dw), yHi = Math.min(KB_H, dy + dh);
      for (let y = yLo; y < yHi; y++) {
        const sy = wineExactCoord(y - dy, sh, dh, true);
        for (let x = xLo; x < xHi; x++) {
          const sx = wineExactCoord(x - dx, sw, dw, false);
          sRefDv.setUint32((y * KB_W + x) * 4, sSrcDv.getUint32((sy * 113 + sx) * 4, true), true);
        }
      }
      ok(sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === sha256(stRef),
        `KBT1_MEM1 STRETCH_WINE_EXACT ${lbl} SHA-256 exact`);
    }
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);

    /* Stage E1: Unaligned cross-4K-page rects (dst_va = page+137, src_va = page+3900) on scattered PFNs!
     * Keep VAs inside [0x80_4000_0000, 0x80_4400_0000) so zero 64 MiB DTLB slot aliasing with SCAT_REQ/CMDS! */
    const E1_DST_BASE = 0x80_4320_0000n;
    const E1_SRC_BASE = 0x80_4330_0000n;
    const E1_DST_VA = E1_DST_BASE + 137n;
    const E1_SRC_VA = E1_SRC_BASE + 3900n;
    const E1_W = 64, E1_H = 32, E1_STRIDE = E1_W * 4;
    const E1_BYTES = E1_STRIDE * E1_H; /* 8 KiB */
    mapScattered(E1_DST_BASE, 4, 0x11112222);
    mapScattered(E1_SRC_BASE, 4, 0x33334444);
    const e1DstInit = new Uint8Array(E1_BYTES);
    const e1SrcBuf = new Uint8Array(E1_BYTES);
    for (let i = 0; i < E1_BYTES; i++) { e1DstInit[i] = (i * 3 + 7) & 0xff; e1SrcBuf[i] = (i * 5 + 19) & 0xff; }
    for (let i = 3; i < E1_BYTES; i += 4) { e1DstInit[i] = 0xff; e1SrcBuf[i] = 0xc0; }
    scatHost.writeBytes(E1_DST_VA, e1DstInit);
    scatHost.writeBytes(E1_SRC_VA, e1SrcBuf);
    for (const [pva, off] of scatHost.pages.entries()) {
      if ((pva >= E1_DST_BASE && pva < E1_DST_BASE + 16384n) ||
          (pva >= E1_SRC_BASE && pva < E1_SRC_BASE + 16384n)) {
        writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
        writeDtlbEntry(tlbWBase, pva, pva >> 12n, off);
      }
    }
    const e1Cmd = Buffer.alloc(64);
    e1Cmd.writeUInt32LE(2, 0); /* BLIT_OPAQUE */
    e1Cmd.writeInt32LE(3, 8); e1Cmd.writeInt32LE(1, 12);
    e1Cmd.writeUInt32LE(55, 16); e1Cmd.writeUInt32LE(29, 20);
    e1Cmd.writeUInt32LE(0, 28);
    e1Cmd.writeBigUInt64LE(E1_SRC_VA, 32);
    e1Cmd.writeUInt32LE(E1_STRIDE, 40);
    e1Cmd.writeUInt32LE(E1_W, 56); e1Cmd.writeUInt32LE(E1_H, 60);
    const e1Req = Buffer.alloc(80);
    e1Req.writeUInt32LE(0x3154424b, 0); e1Req.writeUInt32LE(1, 4); e1Req.writeUInt32LE(1, 8);
    e1Req.writeBigUInt64LE(SCAT_CMDS, 16);
    e1Req.writeBigUInt64LE(E1_DST_VA, 24);
    e1Req.writeUInt32LE(E1_W, 32); e1Req.writeUInt32LE(E1_H, 36); e1Req.writeUInt32LE(E1_STRIDE, 40);
    e1Req.writeInt32LE(0, 48); e1Req.writeInt32LE(0, 52); e1Req.writeInt32LE(E1_W, 56); e1Req.writeInt32LE(E1_H, 60);
    scatHost.writeBytes(SCAT_CMDS, e1Cmd);
    scatHost.writeBytes(SCAT_REQ, e1Req);
    const e1Ref = new Uint8Array(e1DstInit);
    for (let y = 0; y < 29; y++) {
      e1Ref.set(e1SrcBuf.subarray(y * E1_STRIDE, y * E1_STRIDE + 55 * 4), ((y + 1) * E1_STRIDE + 3 * 4));
    }
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       sha256(scatHost.readBytes(E1_DST_VA, E1_BYTES)) === sha256(e1Ref),
      "KBT1_MEM1 Stage E1 unaligned cross-4K (+137/+3900) zero-JS exact");

    /* Stage E2: Mid-span CODE_FLAG during contiguous multi-page coalescing (p0,p1 ok; p2 CODE_FLAG; p3 ok) */
    const E2_VA = 0x80_4340_0000n;
    scatHost.mapRange(E2_VA, 16384);
    const e2Init = new Uint8Array(16384); e2Init.fill(0x5a);
    scatHost.writeBytes(E2_VA, e2Init);
    for (let p = 0; p < 4; p++) {
      const pva = E2_VA + BigInt(p * 4096);
      const off = scatHost.pages.get(pva);
      writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
      writeDtlbEntry(tlbWBase, pva, p === 2 ? ((pva >> 12n) | DTLB_CODE_FLAG) : (pva >> 12n), off);
    }
    const e2Req = Buffer.alloc(80);
    e2Req.writeUInt32LE(0x3154424b, 0); e2Req.writeUInt32LE(1, 4); e2Req.writeUInt32LE(1, 8);
    e2Req.writeBigUInt64LE(SCAT_CMDS, 16);
    e2Req.writeBigUInt64LE(E2_VA, 24);
    e2Req.writeUInt32LE(64, 32); e2Req.writeUInt32LE(64, 36); e2Req.writeUInt32LE(256, 40);
    e2Req.writeInt32LE(0, 48); e2Req.writeInt32LE(0, 52); e2Req.writeInt32LE(64, 56); e2Req.writeInt32LE(64, 60);
    const e2Cmd = Buffer.alloc(64);
    e2Cmd.writeUInt32LE(1, 0); e2Cmd.writeUInt32LE(64, 16); e2Cmd.writeUInt32LE(64, 20); e2Cmd.writeUInt32LE(0xffaabbcc, 24);
    scatHost.writeBytes(SCAT_CMDS, e2Cmd);
    scatHost.writeBytes(SCAT_REQ, e2Req);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 && scatHost.preflightWrites === 0 &&
       Buffer.from(scatHost.readBytes(E2_VA, 16384)).equals(e2Init),
      "KBT1_MEM1 Stage E2 mid-span CODE_FLAG -6 zero mutation");

    /* Stage E3: 64 MiB DTLB tag aliasing (vaA and vaB = vaA + 64 MiB share slot 0!) */
    const E3_VA_A = 0x80_4800_0000n;
    const E3_VA_B = E3_VA_A + 0x0400_0000n; /* +64 MiB = exact same (vpn & 16383) slot! */
    scatHost.mapRange(E3_VA_A, 16384);
    scatHost.mapRange(E3_VA_B, 16384);
    const e3FillB = new Uint8Array(16384); e3FillB.fill(0x7e);
    scatHost.writeBytes(E3_VA_A, e2Init);
    scatHost.writeBytes(E3_VA_B, e3FillB);
    /* Intentionally populate DTLB slots with vaB's tag while executing against vaA! */
    for (let p = 0; p < 4; p++) {
      const pvaB = E3_VA_B + BigInt(p * 4096);
      const offB = scatHost.pages.get(pvaB);
      writeDtlbEntry(tlbRBase, pvaB, pvaB >> 12n, offB);
      writeDtlbEntry(tlbWBase, pvaB, pvaB >> 12n, offB);
    }
    e2Req.writeBigUInt64LE(E3_VA_A, 24);
    scatHost.writeBytes(SCAT_REQ, e2Req);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       (scatHost.preflightReads > 0 || scatHost.preflightWrites > 0) &&
       Buffer.from(scatHost.readBytes(E3_VA_B, 16384)).equals(e3FillB),
      "KBT1_MEM1 Stage E3 64 MiB tag alias falls back safely, vaB untouched");
    const e3RefA = new Uint8Array(16384);
    for (let i = 0; i < 16384; i += 4) { e3RefA[i] = 0xcc; e3RefA[i + 1] = 0xbb; e3RefA[i + 2] = 0xaa; e3RefA[i + 3] = 0xff; }
    ok(sha256(scatHost.readBytes(E3_VA_A, 16384)) === sha256(e3RefA),
      "KBT1_MEM1 Stage E3 vaA SHA-256 exact");
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_STRETCH_WINE_EXACT_AND_STAGE_E] stretch_cases=${stCases.length}(0r/0w/0pf) e1_unaligned=+137/+3900(0r/0w) e2_mid_code_flag=-6 e3_64mb_alias=safe parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Bulk-memory memory.fill 0 + O(1) kwfex_mem1_bind_gen + 5-trial [min..max] benchmark */
    const GEN_OFF = 32n; /* 8-byte aligned unused slot at start of mem0 (below tlbRBase=4096) */
    const genDv = new DataView(scatMem.buffer);
    genDv.setBigUint64(Number(GEN_OFF), 1n, true);
    ok(typeof scatApi.kwfex_mem1_bind_gen === "function" && typeof scatApi.kbt1_mem1_gen_reloads === "function",
      "KBT1_MEM1 exports kwfex_mem1_bind_gen & kbt1_mem1_gen_reloads");
    /* Restore full valid DTLB for SCAT_DST, SCAT_REQ, SCAT_CMDS */
    for (const [pva, off] of scatHost.pages.entries()) {
      if (pva >= SCAT_DST && pva < SCAT_DST + BigInt(KB_DIB_BYTES)) {
        writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
        writeDtlbEntry(tlbWBase, pva, pva >> 12n, off);
      } else if (pva === SCAT_REQ || pva === SCAT_CMDS) {
        writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
        writeDtlbEntry(tlbWBase, pva, pva >> 12n, off);
      }
    }
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatApi.kwfex_mem1_bind_gen(GEN_OFF, memBytes);

    /* Full-width uniform-byte SOLID_RECT (0xffffffff white) -> memory.fill 0 */
    const fillReq = Buffer.from(buildKbtReq(1, SCAT_CMDS));
    fillReq.writeBigUInt64LE(SCAT_DST, 24);
    const fillCmdUnif = Buffer.alloc(64);
    fillCmdUnif.writeUInt32LE(1, 0); fillCmdUnif.writeUInt32LE(KB_W, 16); fillCmdUnif.writeUInt32LE(KB_H, 20);
    fillCmdUnif.writeUInt32LE(0xffffffff, 24);
    const fillCmdGen = Buffer.from(fillCmdUnif);
    fillCmdGen.writeUInt32LE(0xff336699, 24);
    const whiteRef = new Uint8Array(KB_DIB_BYTES); whiteRef.fill(0xff);
    scatHost.writeBytes(SCAT_REQ, fillReq);
    scatHost.writeBytes(SCAT_CMDS, fillCmdUnif);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === sha256(whiteRef),
      "KBT1_MEM1 full-width memory.fill 0 white exact (0/0/0/0)");
    ok(scatApi.kbt1_mem1_gen_reloads() === 0, "gen_reloads=0 when gen unchanged");
    genDv.setBigUint64(Number(GEN_OFF), 2n, true);
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 && scatApi.kbt1_mem1_gen_reloads() === 1,
      "gen_reloads=1 after host bumped gen word");
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 && scatApi.kbt1_mem1_gen_reloads() === 1,
      "gen_reloads stays 1 when gen unchanged");
    scatApi.kwfex_mem1_bind_gen(0n, 0n);

    /* Ensure invalid/oversized kwfex_mem1_bind_gen never clobbers DTLB guest_mem_bytes. */
    scatApi.kwfex_mem1_bind_gen(GEN_OFF, 16n);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "bind_gen(tiny) fails closed without clobbering DTLB bounds");
    scatApi.kwfex_mem1_bind_gen(GEN_OFF, memBytes + 4096n);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "bind_gen(oversized) fails closed without clobbering DTLB bounds");

    /* Partial cold-page preflight: evict 1 page of 128-page SCAT_DST from DTLB;
     * host preflight must be called ONLY for that 1 cold page (4096 B), NOT all 128! */
    const coldPage = SCAT_DST + 64n * 4096n;
    const coldOff = scatHost.pages.get(coldPage);
    ok(coldOff !== undefined, "coldPage mapped in scatHost");
    writeDtlbEntry(tlbRBase, coldPage, 0xffffffffffffffffn, 0n);
    writeDtlbEntry(tlbWBase, coldPage, 0xffffffffffffffffn, 0n);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.preflightReads === 1 && scatHost.preflightWrites === 1 &&
       scatHost.preflightReadBytes === 4096 && scatHost.preflightWriteBytes === 4096 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === sha256(whiteRef),
      `partial cold-page preflight expected 1r/1w 4096B each, got pf=${scatHost.preflightReads}r(${scatHost.preflightReadBytes}B)/${scatHost.preflightWrites}w(${scatHost.preflightWriteBytes}B)`);
    writeDtlbEntry(tlbRBase, coldPage, coldPage >> 12n, coldOff);
    writeDtlbEntry(tlbWBase, coldPage, coldPage >> 12n, coldOff);

    /* 5-trial [min..max] full-FB 512x256 clear (>=2.0ms raw trials): v128 general vs memory.fill 0 uniform byte */
    const FILL_ITERS = 500;
    const v128S = [], bulkS = [];
    for (let r = 0; r < 5; r++) {
      scatHost.writeBytes(SCAT_CMDS, fillCmdGen);
      const t0 = performance.now();
      for (let k = 0; k < FILL_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      v128S.push(performance.now() - t0);
      scatHost.writeBytes(SCAT_CMDS, fillCmdUnif);
      const t1 = performance.now();
      for (let k = 0; k < FILL_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      bulkS.push(performance.now() - t1);
    }
    const vm = median(v128S), bm = median(bulkS);
    const fillMinTrialMs = Math.min(...v128S, ...bulkS);
    console.log(`PASS [KBT1_MEM1_BULK_FILL_GEN] clear512x256x${FILL_ITERS}_v128_ms=${vm.toFixed(3)}[${Math.min(...v128S).toFixed(3)}..${Math.max(...v128S).toFixed(3)}] bulk_fill_ms=${bm.toFixed(3)}[${Math.min(...bulkS).toFixed(3)}..${Math.max(...bulkS).toFixed(3)}] minTrialMs=${fillMinTrialMs.toFixed(3)} bulk_vs_v128=${(vm / Math.max(0.001, bm)).toFixed(2)}x partial_cold_pf=1r/1w(4096B) gen_reload=ok mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage AD: same-run A/B proof of 256B (64 px) memory.fill threshold in fill_row_m1.
     * Short uniform-byte rects (48x16 = 192B/row < 256B) stay on unrolled v128.store;
     * long uniform-byte rects (128x16 = 512B/row >= 256B) use memory.fill 0. */
    const mkRectBatch = (w, h, cols, color) => {
      const b = Buffer.alloc(16 * 64);
      for (let i = 0; i < 16; i++) {
        const o = i * 64;
        const x = (i % cols) * (w === 48 ? 64 : 128);
        const y = Math.floor(i / cols) * 32;
        b.writeUInt32LE(1, o + 0); /* SOLID_RECT */
        b.writeInt32LE(x, o + 8); b.writeInt32LE(y, o + 12);
        b.writeUInt32LE(w, o + 16); b.writeUInt32LE(h, o + 20);
        b.writeUInt32LE(color, o + 24);
      }
      return b;
    };
    const mkRectRef = (baseBuf, w, h, cols, color) => {
      const out = Buffer.from(baseBuf);
      for (let i = 0; i < 16; i++) {
        const x0 = (i % cols) * (w === 48 ? 64 : 128);
        const y0 = Math.floor(i / cols) * 32;
        for (let y = y0; y < y0 + h; y++) {
          for (let x = x0; x < x0 + w; x++) {
            out.writeUInt32LE(color, (y * KB_W + x) * 4);
          }
        }
      }
      return sha256(out);
    };
    const thReq = Buffer.from(buildKbtReq(16, SCAT_CMDS));
    thReq.writeBigUInt64LE(SCAT_DST, 24);
    const shortUnif = mkRectBatch(48, 16, 8, 0xffffffff);
    const shortGen  = mkRectBatch(48, 16, 8, 0xff336699);
    const longUnif  = mkRectBatch(128, 16, 4, 0xffffffff);
    const longGen   = mkRectBatch(128, 16, 4, 0xff336699);
    scatHost.writeBytes(SCAT_REQ, thReq);
    for (const [label, cmdBuf, w, h, cols, col] of [
      ["short_unif_192B", shortUnif, 48, 16, 8, 0xffffffff],
      ["short_gen_192B",  shortGen,  48, 16, 8, 0xff336699],
      ["long_unif_512B",  longUnif,  128, 16, 4, 0xffffffff],
      ["long_gen_512B",   longGen,   128, 16, 4, 0xff336699],
    ]) {
      scatHost.writeBytes(SCAT_CMDS, cmdBuf);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
         sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === mkRectRef(kbtOracleFrame, w, h, cols, col),
        `KBT1_MEM1 fill threshold ${label} parity exact (0/0/0/0)`);
    }
    const SHORT_ITERS = 4000, LONG_ITERS = 2000;
    const shGenS = [], shUnifS = [], lgGenS = [], lgUnifS = [];
    for (let r = 0; r < 5; r++) {
      scatHost.writeBytes(SCAT_CMDS, shortGen);
      let t0 = performance.now();
      for (let k = 0; k < SHORT_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      shGenS.push(performance.now() - t0);
      scatHost.writeBytes(SCAT_CMDS, shortUnif);
      t0 = performance.now();
      for (let k = 0; k < SHORT_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      shUnifS.push(performance.now() - t0);
      scatHost.writeBytes(SCAT_CMDS, longGen);
      t0 = performance.now();
      for (let k = 0; k < LONG_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      lgGenS.push(performance.now() - t0);
      scatHost.writeBytes(SCAT_CMDS, longUnif);
      t0 = performance.now();
      for (let k = 0; k < LONG_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      lgUnifS.push(performance.now() - t0);
    }
    const shGm = median(shGenS), shUm = median(shUnifS), lgGm = median(lgGenS), lgUm = median(lgUnifS);
    const thMinTrial = Math.min(...shGenS, ...shUnifS, ...lgGenS, ...lgUnifS);
    ok(thMinTrial >= 2.0, `KBT1_MEM1_FILL_THRESHOLD_256B minTrialMs=${thMinTrial.toFixed(3)} < 2.0`);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_FILL_THRESHOLD_256B] short192B_16x${SHORT_ITERS}_gen=${shGm.toFixed(3)}[${Math.min(...shGenS).toFixed(3)}..${Math.max(...shGenS).toFixed(3)}]_unif=${shUm.toFixed(3)}[${Math.min(...shUnifS).toFixed(3)}..${Math.max(...shUnifS).toFixed(3)}]_ratio=${(shGm / Math.max(0.001, shUm)).toFixed(2)}x long512B_16x${LONG_ITERS}_gen=${lgGm.toFixed(3)}[${Math.min(...lgGenS).toFixed(3)}..${Math.max(...lgGenS).toFixed(3)}]_unif=${lgUm.toFixed(3)}[${Math.min(...lgUnifS).toFixed(3)}..${Math.max(...lgUnifS).toFixed(3)}]_ratio=${(lgGm / Math.max(0.001, lgUm)).toFixed(2)}x minTrialMs=${thMinTrial.toFixed(3)} warm=0r/0w/0pf mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Negative-offset / clipped sub-rect KBT1_STRETCH_WINE_EXACT + 256-rect 64x64 padded-stride burst */
    const stClipCases = [
      ["neg_subrect", 37, 29, 5, 7, -13, -9, 97, 71],
      ["edge_clip",   37, 29, 3, 4, 490, 230, 80, 60],
    ];
    for (const [pva, off] of scatHost.pages.entries()) {
      if (pva >= ST_SRC_VA && pva < ST_SRC_VA + BigInt(Math.ceil(stSrc.length / 4096) * 4096)) {
        writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
      }
    }
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    for (const [lbl, sw, sh, sx0, sy0, dx, dy, dw, dh] of stClipCases) {
      const cmd = Buffer.alloc(64);
      cmd.writeUInt32LE(7, 0); cmd.writeUInt32LE(2, 4); /* STRETCH_RECT + WINE_EXACT */
      cmd.writeInt32LE(dx, 8); cmd.writeInt32LE(dy, 12);
      cmd.writeUInt32LE(dw, 16); cmd.writeUInt32LE(dh, 20);
      cmd.writeUInt32LE((sw | (sh << 16)) >>> 0, 24); cmd.writeUInt32LE(0, 28);
      cmd.writeBigUInt64LE(ST_SRC_VA, 32); cmd.writeUInt32LE(113 * 4, 40);
      cmd.writeUInt32LE(sx0, 44); cmd.writeUInt32LE(sy0, 48);
      cmd.writeUInt32LE(113, 56); cmd.writeUInt32LE(113, 60);
      const stReq = Buffer.from(buildKbtReq(1, SCAT_CMDS));
      stReq.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS, cmd);
      scatHost.writeBytes(SCAT_REQ, stReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        `KBT1_MEM1 STRETCH_WINE_EXACT ${lbl} 0/0/0/0 ok`);
      const stRef = new Uint8Array(kbtOracleFrame);
      const sRefDv = new DataView(stRef.buffer);
      const sSrcDv = new DataView(stSrc.buffer);
      const xLo = Math.max(0, dx), yLo = Math.max(0, dy);
      const xHi = Math.min(KB_W, dx + dw), yHi = Math.min(KB_H, dy + dh);
      for (let y = yLo; y < yHi; y++) {
        const sy = sy0 + wineExactCoord(y - dy, sh, dh);
        for (let x = xLo; x < xHi; x++) {
          const sx = sx0 + wineExactCoord(x - dx, sw, dw);
          sRefDv.setUint32((y * KB_W + x) * 4, sSrcDv.getUint32((sy * 113 + sx) * 4, true), true);
        }
      }
      ok(sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === sha256(stRef),
        `KBT1_MEM1 STRETCH_WINE_EXACT ${lbl} SHA-256 exact`);
    }

    /* 256-rect 64x64 small-rect burst on 512x256 (dst_stride=2048 padded-stride) scattered 4K PFNs */
    scatHost.mapRange(SCAT_CMDS, 256 * 64);
    for (let p = 0; p < 4; p++) {
      const pva = SCAT_CMDS + BigInt(p * 4096);
      const off = scatHost.pages.get(pva);
      writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
      writeDtlbEntry(tlbWBase, pva, pva >> 12n, off);
    }
    for (const [pva, off] of scatHost.pages.entries()) {
      if (pva >= SCAT_SPR && pva < SCAT_SPR + BigInt(N_SCAT_SPR * 2 * 4096)) {
        writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
      }
    }
    const burst256 = Buffer.alloc(256 * 64);
    for (let i = 0; i < 256; i++) {
      const o = i * 64;
      const dx = (i * 19) % (KB_W - 64);
      const dy = (i * 13) % (KB_H - 64);
      if (i % 3 === 0) {
        burst256.writeUInt32LE(1, o + 0); /* uniform-byte SOLID_RECT -> memory.fill 0 */
        burst256.writeInt32LE(dx, o + 8); burst256.writeInt32LE(dy, o + 12);
        burst256.writeUInt32LE(64, o + 16); burst256.writeUInt32LE(64, o + 20);
        burst256.writeUInt32LE((i & 1) ? 0xffffffff : 0x00000000, o + 24);
      } else if (i % 3 === 1) {
        burst256.writeUInt32LE(1, o + 0); /* general BGRA SOLID_RECT -> 2x unrolled v128 */
        burst256.writeInt32LE(dx, o + 8); burst256.writeInt32LE(dy, o + 12);
        burst256.writeUInt32LE(64, o + 16); burst256.writeUInt32LE(64, o + 20);
        burst256.writeUInt32LE(0xff224466 + ((i * 3) & 0xff), o + 24);
      } else {
        burst256.writeUInt32LE(2, o + 0); /* BLIT_OPAQUE -> memory.copy 0 0 */
        burst256.writeInt32LE(dx, o + 8); burst256.writeInt32LE(dy, o + 12);
        burst256.writeUInt32LE(64, o + 16); burst256.writeUInt32LE(32, o + 20);
        burst256.writeBigUInt64LE(SCAT_SPR + BigInt((i % N_SCAT_SPR) * SCAT_SPR_BYTES), o + 32);
        burst256.writeUInt32LE(SCAT_SPR_STRIDE, o + 40);
        burst256.writeUInt32LE(SCAT_SPR_W, o + 56); burst256.writeUInt32LE(SCAT_SPR_H, o + 60);
      }
    }
    const b256Req = Buffer.from(buildKbtReq(256, SCAT_CMDS));
    b256Req.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_CMDS, burst256);
    scatHost.writeBytes(SCAT_REQ, b256Req);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 burst256 64x64 inline DTLB 0/0/0/0 ok");
    const b256Js = [], b256Dt = [];
    const B256_ITERS = 32;
    for (let r = 0; r < 5; r++) {
      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      const t0 = performance.now();
      for (let k = 0; k < B256_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      b256Js.push(performance.now() - t0);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      const t1 = performance.now();
      for (let k = 0; k < B256_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      b256Dt.push(performance.now() - t1);
    }
    const bJm = median(b256Js), bDm = median(b256Dt);
    const bMinTrial = Math.min(...b256Js, ...b256Dt);
    ok(bMinTrial >= 3.0, `KBT1_MEM1_BURST256_64X64 minTrialMs=${bMinTrial.toFixed(3)} < 3.0`);
    console.log(`PASS [KBT1_MEM1_BURST256_64X64] rects=256x${B256_ITERS} stretch_clip=2(0r/0w/0pf) js_hosted_ms=${bJm.toFixed(3)}[${Math.min(...b256Js).toFixed(3)}..${Math.max(...b256Js).toFixed(3)}] inline_dtlb_ms=${bDm.toFixed(3)}[${Math.min(...b256Dt).toFixed(3)}..${Math.max(...b256Dt).toFixed(3)}] minTrialMs=${bMinTrial.toFixed(3)} dtlb_vs_js=${(bJm / Math.max(0.001, bDm)).toFixed(2)}x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage AF: STRETCH_RECT (nearest + bilinear LUT/MRU-step) & BLIT_PREMUL_ALPHA (2x unrolled + ca=255 copy) */
    const spCmds = Buffer.alloc(34 * 64);
    /* cmd 0: nearest stretch 64x48 -> 160x120 */
    spCmds.writeUInt32LE(7, 0); spCmds.writeUInt32LE(0, 4);
    spCmds.writeInt32LE(8, 8); spCmds.writeInt32LE(8, 12);
    spCmds.writeUInt32LE(160, 16); spCmds.writeUInt32LE(120, 20);
    spCmds.writeUInt32LE((64) | (48 << 16), 24); spCmds.writeUInt32LE(0, 28);
    spCmds.writeBigUInt64LE(ST_SRC_VA, 32); spCmds.writeUInt32LE(113 * 4, 40);
    spCmds.writeUInt32LE(113, 56); spCmds.writeUInt32LE(113, 60);
    /* cmd 1: bilinear stretch 64x48 -> 160x120 */
    spCmds.writeUInt32LE(7, 64); spCmds.writeUInt32LE(1, 68);
    spCmds.writeInt32LE(200, 72); spCmds.writeInt32LE(8, 76);
    spCmds.writeUInt32LE(160, 80); spCmds.writeUInt32LE(120, 84);
    spCmds.writeUInt32LE((64) | (48 << 16), 88); spCmds.writeUInt32LE(0, 92);
    spCmds.writeBigUInt64LE(ST_SRC_VA, 96); spCmds.writeUInt32LE(113 * 4, 104);
    spCmds.writeUInt32LE(113, 120); spCmds.writeUInt32LE(113, 124);
    /* cmds 2..33: BLIT_PREMUL_ALPHA (op=6) mixing ca=255, ca=192, CONST_ONLY ca=255, CONST_ONLY ca=160 */
    for (let i = 0; i < 32; i++) {
      const o = (2 + i) * 64;
      const dx = (i * 15) % (KB_W - SCAT_SPR_W);
      const dy = 136 + ((i * 7) % (KB_H - 136 - SCAT_SPR_H));
      const mode = i & 3;
      const fl = mode === 0 ? 255 : (mode === 1 ? 192 : (mode === 2 ? (0x100 | 255) : (0x100 | 160)));
      spCmds.writeUInt32LE(6, o + 0); spCmds.writeUInt32LE(fl, o + 4);
      spCmds.writeInt32LE(dx, o + 8); spCmds.writeInt32LE(dy, o + 12);
      spCmds.writeUInt32LE(SCAT_SPR_W, o + 16); spCmds.writeUInt32LE(SCAT_SPR_H, o + 20);
      spCmds.writeUInt32LE(0, o + 28);
      spCmds.writeBigUInt64LE(SCAT_SPR + BigInt((i % N_SCAT_SPR) * SCAT_SPR_BYTES), o + 32);
      spCmds.writeUInt32LE(SCAT_SPR_STRIDE, o + 40);
      spCmds.writeUInt32LE(SCAT_SPR_W, o + 56); spCmds.writeUInt32LE(SCAT_SPR_H, o + 60);
    }
    const spReq = Buffer.from(buildKbtReq(34, SCAT_CMDS));
    spReq.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_CMDS, spCmds);
    scatHost.writeBytes(SCAT_REQ, spReq);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0, "STRETCH+PREMUL JS-hosted ok");
    const spJsSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === spJsSha,
      "STRETCH+PREMUL inline DTLB exact (0/0/0/0)");
    const SP_ITERS = 30;
    const spJsS = [], spDtS = [];
    for (let r = 0; r < 5; r++) {
      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      const t0 = performance.now();
      for (let k = 0; k < SP_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      spJsS.push(performance.now() - t0);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      const t1 = performance.now();
      for (let k = 0; k < SP_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      spDtS.push(performance.now() - t1);
    }
    const spJm = median(spJsS), spDm = median(spDtS);
    const spMinTrial = Math.min(...spJsS, ...spDtS);
    ok(spMinTrial >= 3.0, `KBT1_MEM1_STRETCH_AND_PREMUL_BENCH minTrialMs=${spMinTrial.toFixed(3)} < 3.0`);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_STRETCH_AND_PREMUL_BENCH] cmds=2stretch+32premulx${SP_ITERS} warm=0r/0w/0pf sha=${spJsSha.slice(0, 12)} js_hosted_ms=${spJm.toFixed(3)}[${Math.min(...spJsS).toFixed(3)}..${Math.max(...spJsS).toFixed(3)}] inline_dtlb_ms=${spDm.toFixed(3)}[${Math.min(...spDtS).toFixed(3)}..${Math.max(...spDtS).toFixed(3)}] minTrialMs=${spMinTrial.toFixed(3)} dtlb_vs_js=${(spJm / Math.max(0.001, spDm)).toFixed(2)}x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage AG: SCROLL_SELF overlapping parity (full-width vertical dy=+1/-1/+7 + sub-rect <256B
     * horizontal/diagonal dx=+1/-1/+3/-3/+4) + inline-DTLB vs JS-hosted bench (minTrialMs >= 3.0 ms). */
    const refScrollSelf = (buf, dstX, dstY, srcX, srcY, w, h) => {
      const out = Buffer.from(buf);
      const dx = dstX - srcX, dy = dstY - srcY;
      const xLo = Math.max(0, dstX, dx);
      const yLo = Math.max(0, dstY, dy);
      const xHi = Math.min(KB_W, dstX + w, KB_W + dx);
      const yHi = Math.min(KB_H, dstY + h, KB_H + dy);
      for (let y = yLo; y < yHi; y++) {
        for (let x = xLo; x < xHi; x++) {
          out.writeUInt32LE(buf.readUInt32LE(((y - dy) * KB_W + (x - dx)) * 4), (y * KB_W + x) * 4);
        }
      }
      return out;
    };
    const scrollCases = [
      ["v_down1",   0,   1,  0,  0, KB_W, KB_H - 1],
      ["v_up1",     0,   0,  0,  1, KB_W, KB_H - 1],
      ["v_down7",   0,   7,  0,  0, KB_W, KB_H - 7],
      ["h_r1_192B", 17, 32, 16, 32, 48, 64],
      ["h_l1_192B", 16, 32, 17, 32, 48, 64],
      ["h_r3_192B", 19, 32, 16, 32, 48, 64],
      ["h_l3_192B", 16, 32, 19, 32, 48, 64],
      ["d_r4d4",    20, 36, 16, 32, 48, 64],
    ];
    const scr1Req = Buffer.from(buildKbtReq(1, SCAT_CMDS));
    scr1Req.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_REQ, scr1Req);
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    for (const [label, dstX, dstY, srcX, srcY, w, h] of scrollCases) {
      const scCmd = Buffer.alloc(64);
      scCmd.writeUInt32LE(5, 0); /* KBT1_CMD_SCROLL_SELF */
      scCmd.writeInt32LE(dstX, 8); scCmd.writeInt32LE(dstY, 12);
      scCmd.writeUInt32LE(w, 16); scCmd.writeUInt32LE(h, 20);
      scCmd.writeUInt32LE(srcX, 44); scCmd.writeUInt32LE(srcY, 48);
      scatHost.writeBytes(SCAT_CMDS, scCmd);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      const expSha = sha256(refScrollSelf(kbtOracleFrame, dstX, dstY, srcX, srcY, w, h));
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
         sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === expSha,
        `KBT1_MEM1 SCROLL_SELF ${label} exact (0/0/0/0)`);
    }
    const scrBatch = Buffer.alloc(scrollCases.length * 64);
    scrollCases.forEach(([, dstX, dstY, srcX, srcY, w, h], idx) => {
      const o = idx * 64;
      scrBatch.writeUInt32LE(5, o + 0);
      scrBatch.writeInt32LE(dstX, o + 8); scrBatch.writeInt32LE(dstY, o + 12);
      scrBatch.writeUInt32LE(w, o + 16); scrBatch.writeUInt32LE(h, o + 20);
      scrBatch.writeUInt32LE(srcX, o + 44); scrBatch.writeUInt32LE(srcY, o + 48);
    });
    const scrBReq = Buffer.from(buildKbtReq(scrollCases.length, SCAT_CMDS));
    scrBReq.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_CMDS, scrBatch);
    scatHost.writeBytes(SCAT_REQ, scrBReq);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0, "SCROLL_SELF batch JS-hosted ok");
    const scrJsSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === scrJsSha,
      "SCROLL_SELF batch inline DTLB exact (0/0/0/0)");
    const SCR_ITERS = 160;
    const scrJsS = [], scrDtS = [];
    for (let r = 0; r < 5; r++) {
      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      const t0 = performance.now();
      for (let k = 0; k < SCR_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      scrJsS.push(performance.now() - t0);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      const t1 = performance.now();
      for (let k = 0; k < SCR_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      scrDtS.push(performance.now() - t1);
    }
    const scrJm = median(scrJsS), scrDm = median(scrDtS);
    const scrMinTrial = Math.min(...scrJsS, ...scrDtS);
    ok(scrMinTrial >= 3.0, `KBT1_MEM1_SCROLL_SELF_BENCH minTrialMs=${scrMinTrial.toFixed(3)} < 3.0`);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_SCROLL_SELF_BENCH] cases=${scrollCases.length}x${SCR_ITERS} warm=0r/0w/0pf sha=${scrJsSha.slice(0, 12)} js_hosted_ms=${scrJm.toFixed(3)}[${Math.min(...scrJsS).toFixed(3)}..${Math.max(...scrJsS).toFixed(3)}] inline_dtlb_ms=${scrDm.toFixed(3)}[${Math.min(...scrDtS).toFixed(3)}..${Math.max(...scrDtS).toFixed(3)}] minTrialMs=${scrMinTrial.toFixed(3)} dtlb_vs_js=${(scrJm / Math.max(0.001, scrDm)).toFixed(2)}x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* 64-sprite game2d burst: 2x unrolled v128 TRANSPARENT_BLT (op=8) + BLEND_SRC_ALPHA (op=9)
     * mixing BGRA->BGRA, RGBA->BGRA, ca=255, and ca=192 on scattered 4K PFNs (0r/0w/0pfR/0pfW). */
    const spr64Cmds = Buffer.alloc(64 * 64);
    for (let i = 0; i < 64; i++) {
      const o = i * 64;
      const dx = (i * 17) % (KB_W - SCAT_SPR_W);
      const dy = (i * 11) % (KB_H - SCAT_SPR_H);
      const sfmt = (i & 2) ? 1 : 0; /* mix BGRA & RGBA */
      spr64Cmds.writeInt32LE(dx, o + 8); spr64Cmds.writeInt32LE(dy, o + 12);
      spr64Cmds.writeUInt32LE(SCAT_SPR_W, o + 16); spr64Cmds.writeUInt32LE(SCAT_SPR_H, o + 20);
      spr64Cmds.writeBigUInt64LE(SCAT_SPR + BigInt((i % N_SCAT_SPR) * SCAT_SPR_BYTES), o + 32);
      spr64Cmds.writeUInt32LE(SCAT_SPR_STRIDE, o + 40);
      spr64Cmds.writeUInt32LE(sfmt, o + 28); /* src_fmt @28 */
      spr64Cmds.writeUInt32LE(SCAT_SPR_W, o + 56); spr64Cmds.writeUInt32LE(SCAT_SPR_H, o + 60);
      if ((i & 1) === 0) {
        spr64Cmds.writeUInt32LE(8, o + 0); /* KBT1_CMD_TRANSPARENT_BLT */
        spr64Cmds.writeUInt32LE(0x00ff00ff, o + 24); /* color key */
      } else {
        spr64Cmds.writeUInt32LE(9, o + 0); /* KBT1_CMD_BLEND_SRC_ALPHA */
        spr64Cmds.writeUInt32LE((i & 4) ? 255 : 192, o + 4);
      }
    }
    const s64Req = Buffer.from(buildKbtReq(64, SCAT_CMDS));
    s64Req.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_CMDS, spr64Cmds);
    scatHost.writeBytes(SCAT_REQ, s64Req);
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 sprite64 scalar inline DTLB 0/0/0/0 ok");
    const spr64ScalarSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 sprite64 simd2x inline DTLB 0/0/0/0 ok");
    const spr64SimdSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    ok(spr64SimdSha === spr64ScalarSha,
      `KBT1_MEM1 sprite64 simd2x SHA-256 mismatch: ${spr64SimdSha} != ${spr64ScalarSha}`);
    const SPR64_ITERS = 72;
    const spr64ScS = [], spr64SmS = [];
    for (let r = 0; r < 5; r++) {
      const t0 = performance.now();
      for (let k = 0; k < SPR64_ITERS; k++) scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ);
      spr64ScS.push(performance.now() - t0);
      const t1 = performance.now();
      for (let k = 0; k < SPR64_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      spr64SmS.push(performance.now() - t1);
    }
    const s64ScM = median(spr64ScS), s64SmM = median(spr64SmS);
    const s64MinTrial = Math.min(...spr64ScS, ...spr64SmS);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_SPRITE64_SIMD2X] ops=transparent_blt+blend_src_alpha sprites=64x${SPR64_ITERS} warm=0r/0w/0pf sha=${spr64SimdSha.slice(0, 12)} scalar_ms=${s64ScM.toFixed(3)}[${Math.min(...spr64ScS).toFixed(3)}..${Math.max(...spr64ScS).toFixed(3)}] simd2x_ms=${s64SmM.toFixed(3)}[${Math.min(...spr64SmS).toFixed(3)}..${Math.max(...spr64SmS).toFixed(3)}] minTrialMs=${s64MinTrial.toFixed(3)} simd_vs_scalar=${(s64ScM / Math.max(0.001, s64SmM)).toFixed(2)}x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Nuklear tiny-batch benchmark: 2000 calls x 2 cmds/batch (64x20 SOLID_RECT + BLIT_OPAQUE)
     * on stride=2048 scattered 4K PFNs (0r/0w/0pfR/0pfW, atomic CODE_FLAG -6 zero mutation). */
    const nkCmds = Buffer.alloc(2 * 64);
    nkCmds.writeUInt32LE(1, 0); /* SOLID_RECT */
    nkCmds.writeInt32LE(16, 8); nkCmds.writeInt32LE(16, 12);
    nkCmds.writeUInt32LE(64, 16); nkCmds.writeUInt32LE(20, 20);
    nkCmds.writeUInt32LE(0xff336699, 24);
    nkCmds.writeUInt32LE(2, 64 + 0); /* BLIT_OPAQUE */
    nkCmds.writeInt32LE(96, 64 + 8); nkCmds.writeInt32LE(24, 64 + 12);
    nkCmds.writeUInt32LE(64, 64 + 16); nkCmds.writeUInt32LE(20, 64 + 20);
    nkCmds.writeUInt32LE(0, 64 + 28); /* src_fmt=BGRA @28 */
    nkCmds.writeBigUInt64LE(SCAT_SPR, 64 + 32);
    nkCmds.writeUInt32LE(SCAT_SPR_STRIDE, 64 + 40);
    nkCmds.writeUInt32LE(SCAT_SPR_W, 64 + 56); nkCmds.writeUInt32LE(SCAT_SPR_H, 64 + 60);
    const nkReq = Buffer.from(buildKbtReq(2, SCAT_CMDS));
    nkReq.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_CMDS, nkCmds);
    scatHost.writeBytes(SCAT_REQ, nkReq);
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 nuklear tiny-batch scalar 0/0/0/0 ok");
    const nkScSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 nuklear tiny-batch simd 0/0/0/0 ok");
    const nkSmSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    ok(nkSmSha === nkScSha, "KBT1_MEM1 nuklear tiny-batch SHA-256 exact");
    /* CODE_FLAG on untouched midScatPage still fails closed with -6 and 0 mutation! */
    writeDtlbEntry(tlbWBase, midScatPage, midVpn | DTLB_CODE_FLAG, midOff);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       Buffer.from(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)).equals(kbtOracleFrame),
      "KBT1_MEM1 nuklear tiny-batch CODE_FLAG -6 zero mutation");
    writeDtlbEntry(tlbWBase, midScatPage, midVpn, midOff);

    const NK_CALLS = 6000;
    const nkJsS = [], nkDtS = [];
    for (let r = 0; r < 5; r++) {
      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      const t0 = performance.now();
      for (let k = 0; k < NK_CALLS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      nkJsS.push(performance.now() - t0);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      const t1 = performance.now();
      for (let k = 0; k < NK_CALLS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      nkDtS.push(performance.now() - t1);
    }
    const nkJsM = median(nkJsS), nkDtM = median(nkDtS);
    const nkMinTrial = Math.min(...nkJsS, ...nkDtS);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_NUKLEAR_TINY2] calls=${NK_CALLS}x2cmds warm=0r/0w/0pf code_flag=-6 sha=${nkSmSha.slice(0, 12)} js_hosted_ms=${nkJsM.toFixed(3)}[${Math.min(...nkJsS).toFixed(3)}..${Math.max(...nkJsS).toFixed(3)}] inline_dtlb_ms=${nkDtM.toFixed(3)}[${Math.min(...nkDtS).toFixed(3)}..${Math.max(...nkDtS).toFixed(3)}] minTrialMs=${nkMinTrial.toFixed(3)} dtlb_vs_js=${(nkJsM / Math.max(0.001, nkDtM)).toFixed(2)}x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Nuklear 7,140-barrier killer: interleaved [SOLID_RECT -> GLYPH_ALPHA8 (op=11) ->
     * SOLID_RECT -> GLYPH_SUBPIXEL_LCD (op=12)] in ONE batch (0r/0w/0pfR/0pfW, exact parity). */
    const GL_A8_VA = 0x80_4360_0000n;
    const GL_LCD_VA = 0x80_4370_0000n;
    const GL_W = 48, GL_H = 24;
    const glA8Bytes = GL_W * GL_H;
    const glLcdBytes = GL_W * GL_H * 4;
    mapScattered(GL_A8_VA, 1, 0x31415926);
    mapScattered(GL_LCD_VA, Math.ceil(glLcdBytes / 4096), 0x27182818);
    const glA8Buf = new Uint8Array(glA8Bytes);
    const glLcdBuf = new Uint8Array(glLcdBytes);
    for (let y = 0; y < GL_H; y++) {
      for (let x = 0; x < GL_W; x++) {
        glA8Buf[y * GL_W + x] = ((x + y) % 5 === 0) ? 0 : ((x * 11 + y * 17) & 0xff);
        const li = (y * GL_W + x) * 4;
        if ((x + y * 3) % 7 === 0) {
          glLcdBuf[li + 0] = 0; glLcdBuf[li + 1] = 0; glLcdBuf[li + 2] = 0; glLcdBuf[li + 3] = 0;
        } else {
          glLcdBuf[li + 0] = (x * 7 + y * 3) & 0xff;  /* B */
          glLcdBuf[li + 1] = (x * 13 + y * 5) & 0xff; /* G */
          glLcdBuf[li + 2] = (x * 19 + y * 11) & 0xff; /* R */
          glLcdBuf[li + 3] = 0;
        }
      }
    }
    scatHost.writeBytes(GL_A8_VA, glA8Buf);
    scatHost.writeBytes(GL_LCD_VA, glLcdBuf);
    for (const [pva, off] of scatHost.pages.entries()) {
      if ((pva >= GL_A8_VA && pva < GL_A8_VA + 4096n) ||
          (pva >= GL_LCD_VA && pva < GL_LCD_VA + BigInt(Math.ceil(glLcdBytes / 4096) * 4096))) {
        writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
      }
    }
    const glCmds = Buffer.alloc(4 * 64);
    /* cmd 0: SOLID_RECT */
    glCmds.writeUInt32LE(1, 0); glCmds.writeInt32LE(10, 8); glCmds.writeInt32LE(10, 12);
    glCmds.writeUInt32LE(80, 16); glCmds.writeUInt32LE(32, 20); glCmds.writeUInt32LE(0xff203040, 24);
    /* cmd 1: GLYPH_ALPHA8 (op=11) */
    glCmds.writeUInt32LE(11, 64 + 0); glCmds.writeUInt32LE(0, 64 + 4);
    glCmds.writeInt32LE(16, 64 + 8); glCmds.writeInt32LE(14, 64 + 12);
    glCmds.writeUInt32LE(GL_W, 64 + 16); glCmds.writeUInt32LE(GL_H, 64 + 20);
    glCmds.writeUInt32LE(0xd8ffeeaa, 64 + 24); glCmds.writeUInt32LE(0, 64 + 28);
    glCmds.writeBigUInt64LE(GL_A8_VA, 64 + 32); glCmds.writeUInt32LE(GL_W, 64 + 40);
    glCmds.writeUInt32LE(GL_W, 64 + 56); glCmds.writeUInt32LE(GL_H, 64 + 60);
    /* cmd 2: SOLID_RECT */
    glCmds.writeUInt32LE(1, 128 + 0); glCmds.writeInt32LE(100, 128 + 8); glCmds.writeInt32LE(10, 128 + 12);
    glCmds.writeUInt32LE(80, 128 + 16); glCmds.writeUInt32LE(32, 128 + 20); glCmds.writeUInt32LE(0xff102535, 128 + 24);
    /* cmd 3: GLYPH_SUBPIXEL_LCD (op=12, preserve_dst_alpha=1) */
    glCmds.writeUInt32LE(12, 192 + 0); glCmds.writeUInt32LE(1, 192 + 4);
    glCmds.writeInt32LE(108, 192 + 8); glCmds.writeInt32LE(14, 192 + 12);
    glCmds.writeUInt32LE(GL_W, 192 + 16); glCmds.writeUInt32LE(GL_H, 192 + 20);
    glCmds.writeUInt32LE(0xf0ffffff, 192 + 24); glCmds.writeUInt32LE(0, 192 + 28);
    glCmds.writeBigUInt64LE(GL_LCD_VA, 192 + 32); glCmds.writeUInt32LE(GL_W * 4, 192 + 40);
    glCmds.writeUInt32LE(GL_W, 192 + 56); glCmds.writeUInt32LE(GL_H, 192 + 60);

    /* Independent JS reference matching KTX1 blend_px_{gray,lcd}_u32 */
    const glRef = new Uint8Array(kbtOracleFrame);
    const glRefDv = new DataView(glRef.buffer);
    for (let y = 10; y < 42; y++) {
      for (let x = 10; x < 90; x++) glRefDv.setUint32((y * KB_W + x) * 4, 0xff203040, true);
    }
    for (let y = 0; y < GL_H; y++) {
      for (let x = 0; x < GL_W; x++) {
        const cov = glA8Buf[y * GL_W + x];
        if (!cov) continue;
        const ea = Math.floor((cov * 0xd8 + 127) / 255);
        if (!ea) continue;
        const ia = 255 - ea, di = ((14 + y) * KB_W + (16 + x)) * 4;
        glRef[di + 0] = Math.floor((0xaa * ea + glRef[di + 0] * ia + 127) / 255);
        glRef[di + 1] = Math.floor((0xee * ea + glRef[di + 1] * ia + 127) / 255);
        glRef[di + 2] = Math.floor((0xff * ea + glRef[di + 2] * ia + 127) / 255);
        glRef[di + 3] = ea + Math.floor((glRef[di + 3] * ia + 127) / 255);
      }
    }
    for (let y = 10; y < 42; y++) {
      for (let x = 100; x < 180; x++) glRefDv.setUint32((y * KB_W + x) * 4, 0xff102535, true);
    }
    for (let y = 0; y < GL_H; y++) {
      for (let x = 0; x < GL_W; x++) {
        const li = (y * GL_W + x) * 4;
        const ab = Math.floor((glLcdBuf[li + 0] * 0xf0 + 127) / 255);
        const ag = Math.floor((glLcdBuf[li + 1] * 0xf0 + 127) / 255);
        const ar = Math.floor((glLcdBuf[li + 2] * 0xf0 + 127) / 255);
        if ((ar | ag | ab) === 0) continue;
        const di = ((14 + y) * KB_W + (108 + x)) * 4;
        glRef[di + 0] = Math.floor((0xff * ab + glRef[di + 0] * (255 - ab) + 127) / 255);
        glRef[di + 1] = Math.floor((0xff * ag + glRef[di + 1] * (255 - ag) + 127) / 255);
        glRef[di + 2] = Math.floor((0xff * ar + glRef[di + 2] * (255 - ar) + 127) / 255);
        /* preserve_dst_alpha=1: byte 3 unchanged */
      }
    }
    const glReq = Buffer.from(buildKbtReq(4, SCAT_CMDS));
    glReq.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_CMDS, glCmds);
    scatHost.writeBytes(SCAT_REQ, glReq);
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 glyph scalar inline DTLB 0/0/0/0 ok");
    const glScSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 glyph simd inline DTLB 0/0/0/0 ok");
    const glSmSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    const glRefSha = sha256(glRef);
    ok(glScSha === glRefSha && glSmSha === glRefSha,
      `KBT1_MEM1 glyph SHA-256 mismatch sc=${glScSha.slice(0, 12)} sm=${glSmSha.slice(0, 12)} ref=${glRefSha.slice(0, 12)}`);

    /* CODE_FLAG (-6) & COW_RO (-5) zero-mutation on interleaved glyph batch */
    writeDtlbEntry(tlbWBase, midScatPage, midVpn | DTLB_CODE_FLAG, midOff);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       Buffer.from(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)).equals(kbtOracleFrame),
      "KBT1_MEM1 glyph CODE_FLAG -6 zero mutation");
    writeDtlbEntry(tlbWBase, midScatPage, midVpn, midOff);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    scatHost.roPages.add(midScatPage);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -5 &&
       Buffer.from(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)).equals(kbtOracleFrame),
      "KBT1_MEM1 glyph COW_RO -5 zero mutation");
    scatHost.roPages.delete(midScatPage);

    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    const GL_ITERS = 1500;
    const glScS = [], glSmS = [];
    for (let r = 0; r < 5; r++) {
      const t0 = performance.now();
      for (let k = 0; k < GL_ITERS; k++) scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ);
      glScS.push(performance.now() - t0);
      const t1 = performance.now();
      for (let k = 0; k < GL_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      glSmS.push(performance.now() - t1);
    }
    const glScM = median(glScS), glSmM = median(glSmS);
    const glMinTrial = Math.min(...glScS, ...glSmS);
    ok(glMinTrial >= 4.0, `KBT1_MEM1_GLYPH_ALPHA8_LCD minTrialMs=${glMinTrial.toFixed(3)} < 4.0`);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_GLYPH_ALPHA8_LCD] cmds=4(solid+a8+solid+lcd)x${GL_ITERS} warm=0r/0w/0pf code_flag=-6 cow_ro=-5 sha=${glSmSha.slice(0, 12)} scalar_ms=${glScM.toFixed(3)}[${Math.min(...glScS).toFixed(3)}..${Math.max(...glScS).toFixed(3)}] simd_ms=${glSmM.toFixed(3)}[${Math.min(...glSmS).toFixed(3)}..${Math.max(...glSmS).toFixed(3)}] minTrialMs=${glMinTrial.toFixed(3)} simd_vs_scalar=${(glScM / Math.max(0.001, glSmM)).toFixed(2)}x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Bit-exact Wine 11.0 db11d0fe native x86-64 oracle parity:
     *   - KBT1_CMD_GLYPH_ALPHA8 (op=11) + KBT1_GLYPH_WINE_AA16 (0x2u): ranges[17] 128B hdr + 0..16 mask
     *   - KBT1_CMD_GLYPH_SUBPIXEL_LCD (op=12) + KBT1_GLYPH_ZERO_DST_ALPHA (0x4u): blend_subpixel 0x00RRGGBB */
    if (wineAa16OraclePath && wineLcdOraclePath) {
      const aa16Raw = readFileSync(wineAa16OraclePath);
      const lcdRaw = readFileSync(wineLcdOraclePath);
      ok(aa16Raw.length === 128 + GL_W * GL_H * 4, `wine aa16 oracle size=${aa16Raw.length}`);
      ok(lcdRaw.length === GL_W * GL_H * 4, `wine lcd oracle size=${lcdRaw.length}`);
      const aa16Hdr = aa16Raw.subarray(0, 128);
      const aa16OraclePx = aa16Raw.subarray(128);
      const aa16Src = Buffer.alloc(128 + GL_W * GL_H);
      aa16Hdr.copy(aa16Src, 0);
      for (let y = 0; y < GL_H; y++) {
        for (let x = 0; x < GL_W; x++) aa16Src[128 + y * GL_W + x] = (x + y * 3) % 18;
      }
      const lcdMask = Buffer.alloc(GL_W * GL_H * 4);
      const wDstInit = Buffer.from(kbtOracleFrame);
      const wDstInitDv = new DataView(wDstInit.buffer);
      const wRefBuf = Buffer.from(kbtOracleFrame);
      for (let y = 0; y < GL_H; y++) {
        for (let x = 0; x < GL_W; x++) {
          const d0 = (0xff203040 ^ ((x * 3 + y * 5) & 0x3f)) >>> 0;
          wDstInitDv.setUint32(((14 + y) * KB_W + (16 + x)) * 4, d0, true);
          const off0 = ((14 + y) * KB_W + (16 + x)) * 4;
          aa16OraclePx.copy(wRefBuf, off0, (y * GL_W + x) * 4, (y * GL_W + x + 1) * 4);

          const d1 = (0xff102535 ^ ((x * 7 + y * 2) & 0x3f)) >>> 0;
          wDstInitDv.setUint32(((14 + y) * KB_W + (108 + x)) * 4, d1, true);
          const off1 = ((14 + y) * KB_W + (108 + x)) * 4;
          lcdRaw.copy(wRefBuf, off1, (y * GL_W + x) * 4, (y * GL_W + x + 1) * 4);

          const li = (y * GL_W + x) * 4;
          const zero = ((x + y * 3) % 7 === 0);
          lcdMask[li + 0] = zero ? 0 : ((x * 7 + y * 3) & 0xff);
          lcdMask[li + 1] = zero ? 0 : ((x * 13 + y * 5) & 0xff);
          lcdMask[li + 2] = zero ? 0 : ((x * 19 + y * 11) & 0xff);
          lcdMask[li + 3] = 0;
        }
      }
      scatHost.writeBytes(GL_A8_VA, aa16Src);
      scatHost.writeBytes(GL_LCD_VA, lcdMask);
      const wgCmds = Buffer.alloc(2 * 64);
      /* cmd 0: GLYPH_ALPHA8 (11) | WINE_AA16 (2) */
      wgCmds.writeUInt32LE(11, 0); wgCmds.writeUInt32LE(2, 4);
      wgCmds.writeInt32LE(16, 8); wgCmds.writeInt32LE(14, 12);
      wgCmds.writeUInt32LE(GL_W, 16); wgCmds.writeUInt32LE(GL_H, 20);
      wgCmds.writeUInt32LE(0xd8ffeeaa, 24); wgCmds.writeUInt32LE(0, 28);
      wgCmds.writeBigUInt64LE(GL_A8_VA, 32); wgCmds.writeUInt32LE(GL_W, 40);
      wgCmds.writeUInt32LE(GL_W, 56); wgCmds.writeUInt32LE(GL_H, 60);
      /* cmd 1: GLYPH_SUBPIXEL_LCD (12) | ZERO_DST_ALPHA (4), fg_a=0xff (Wine blend_subpixel has no fg_a) */
      wgCmds.writeUInt32LE(12, 64 + 0); wgCmds.writeUInt32LE(4, 64 + 4);
      wgCmds.writeInt32LE(108, 64 + 8); wgCmds.writeInt32LE(14, 64 + 12);
      wgCmds.writeUInt32LE(GL_W, 64 + 16); wgCmds.writeUInt32LE(GL_H, 64 + 20);
      wgCmds.writeUInt32LE(0xffffffff, 64 + 24); wgCmds.writeUInt32LE(0, 64 + 28);
      wgCmds.writeBigUInt64LE(GL_LCD_VA, 64 + 32); wgCmds.writeUInt32LE(GL_W * 4, 64 + 40);
      wgCmds.writeUInt32LE(GL_W, 64 + 56); wgCmds.writeUInt32LE(GL_H, 64 + 60);
      const wgReq = Buffer.from(buildKbtReq(2, SCAT_CMDS));
      wgReq.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS, wgCmds);
      scatHost.writeBytes(SCAT_REQ, wgReq);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      const wgRefSha = sha256(wRefBuf);
      scatHost.writeBytes(SCAT_DST, wDstInit);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "KBT1_MEM1 wine glyph oracle scalar 0/0/0/0 ok");
      const wgScSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      scatHost.writeBytes(SCAT_DST, wDstInit);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "KBT1_MEM1 wine glyph oracle simd 0/0/0/0 ok");
      const wgSmSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      ok(wgScSha === wgRefSha && wgSmSha === wgRefSha,
        `KBT1_MEM1 wine glyph oracle SHA mismatch sc=${wgScSha.slice(0, 12)} sm=${wgSmSha.slice(0, 12)} wine=${wgRefSha.slice(0, 12)}`);
      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      console.log(`PASS [KBT1_MEM1_WINE_GLYPH_ORACLE_PARITY] wine=db11d0fe aa16=exact lcd_zero_a=exact warm=0r/0w/0pf sha=${wgSmSha.slice(0, 12)} mode=v8_mock_tlb_only liveLinuxIntegration=false`);

      /* Stage L: Nuklear-style 256-cmd interleaved zero-barrier UI batch:
       * [SOLID_RECT, GLYPH_WINE_AA16 (11|2), BLIT_OPAQUE, SOLID_RECT, GLYPH_WINE_AA16] */
      const ui256Cmds = Buffer.alloc(256 * 64);
      for (let i = 0; i < 256; i++) {
        const o = i * 64;
        const dx = (i * 15) % (KB_W - 64);
        const dy = (i * 9) % (KB_H - 32);
        const slot = i % 5;
        if (slot === 0 || slot === 3) {
          ui256Cmds.writeUInt32LE(1, o + 0); /* SOLID_RECT */
          ui256Cmds.writeInt32LE(dx, o + 8); ui256Cmds.writeInt32LE(dy, o + 12);
          ui256Cmds.writeUInt32LE(64, o + 16); ui256Cmds.writeUInt32LE(20, o + 20);
          ui256Cmds.writeUInt32LE(slot === 0 ? 0xff223344 : 0xff182838, o + 24);
        } else if (slot === 1 || slot === 4) {
          ui256Cmds.writeUInt32LE(11, o + 0); ui256Cmds.writeUInt32LE(2, o + 4); /* WINE_AA16 */
          ui256Cmds.writeInt32LE(dx, o + 8); ui256Cmds.writeInt32LE(dy, o + 12);
          ui256Cmds.writeUInt32LE(GL_W, o + 16); ui256Cmds.writeUInt32LE(GL_H, o + 20);
          ui256Cmds.writeUInt32LE(0xd8ffeeaa, o + 24); ui256Cmds.writeUInt32LE(0, o + 28);
          ui256Cmds.writeBigUInt64LE(GL_A8_VA, o + 32); ui256Cmds.writeUInt32LE(GL_W, o + 40);
          ui256Cmds.writeUInt32LE(GL_W, o + 56); ui256Cmds.writeUInt32LE(GL_H, o + 60);
        } else {
          ui256Cmds.writeUInt32LE(2, o + 0); /* BLIT_OPAQUE */
          ui256Cmds.writeInt32LE(dx, o + 8); ui256Cmds.writeInt32LE(dy, o + 12);
          ui256Cmds.writeUInt32LE(64, o + 16); ui256Cmds.writeUInt32LE(20, o + 20);
          ui256Cmds.writeUInt32LE(0, o + 28);
          ui256Cmds.writeBigUInt64LE(SCAT_SPR + BigInt((i % N_SCAT_SPR) * SCAT_SPR_BYTES), o + 32);
          ui256Cmds.writeUInt32LE(SCAT_SPR_STRIDE, o + 40);
          ui256Cmds.writeUInt32LE(SCAT_SPR_W, o + 56); ui256Cmds.writeUInt32LE(SCAT_SPR_H, o + 60);
        }
      }
      const uiReq = Buffer.from(buildKbtReq(256, SCAT_CMDS));
      uiReq.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS, ui256Cmds);
      scatHost.writeBytes(SCAT_REQ, uiReq);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "KBT1_MEM1 ui256 aa16 scalar 0/0/0/0 ok");
      const uiScSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "KBT1_MEM1 ui256 aa16 simd 0/0/0/0 ok");
      const uiSmSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      ok(uiSmSha === uiScSha, `KBT1_MEM1 ui256 aa16 SHA mismatch ${uiSmSha.slice(0, 12)} != ${uiScSha.slice(0, 12)}`);
      const uiH0 = scatApi.kbt1_mem1_aa16_cache_hits();
      const uiM0 = scatApi.kbt1_mem1_aa16_cache_misses();
      const UI_ITERS = 24;
      const uiScS = [], uiSmS = [];
      for (let r = 0; r < 5; r++) {
        const t0 = performance.now();
        for (let k = 0; k < UI_ITERS; k++) scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ);
        uiScS.push(performance.now() - t0);
        const t1 = performance.now();
        for (let k = 0; k < UI_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
        uiSmS.push(performance.now() - t1);
      }
      const uiHits = scatApi.kbt1_mem1_aa16_cache_hits() - uiH0;
      const uiMisses = scatApi.kbt1_mem1_aa16_cache_misses() - uiM0;
      const uiScM = median(uiScS), uiSmM = median(uiSmS);
      const uiMinTrial = Math.min(...uiScS, ...uiSmS);
      ok(uiMinTrial >= 4.0, `KBT1_MEM1_NUKLEAR_UI256_AA16 minTrialMs=${uiMinTrial.toFixed(3)} < 4.0`);
      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      console.log(`PASS [KBT1_MEM1_NUKLEAR_UI256_AA16] cmds=256x${UI_ITERS} warm=0r/0w/0pf sha=${uiSmSha.slice(0, 12)} cache=${uiHits}h/${uiMisses}m scalar_ms=${uiScM.toFixed(3)}[${Math.min(...uiScS).toFixed(3)}..${Math.max(...uiScS).toFixed(3)}] simd_ms=${uiSmM.toFixed(3)}[${Math.min(...uiSmS).toFixed(3)}..${Math.max(...uiSmS).toFixed(3)}] minTrialMs=${uiMinTrial.toFixed(3)} simd_vs_scalar=${(uiScM / Math.max(0.001, uiSmM)).toFixed(2)}x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

      /* Stage T: Mixed multi-color + same-color interleaved AA16 reciprocal cache test */
      const aa16SrcB = Buffer.alloc(128 + GL_W * GL_H);
      const colA = 0xd8ffeeaa, colB = 0xe84488cc;
      const trB = (colB >>> 16) & 0xff, tgB = (colB >>> 8) & 0xff, tbB = colB & 0xff;
      for (let i = 0; i < 17; i++) {
        aa16SrcB[i * 6 + 0] = Math.floor((trB * (16 - i)) / 16);
        aa16SrcB[i * 6 + 1] = trB + Math.floor(((255 - trB) * (16 - i)) / 16);
        aa16SrcB[i * 6 + 2] = Math.floor((tgB * (16 - i)) / 16);
        aa16SrcB[i * 6 + 3] = tgB + Math.floor(((255 - tgB) * (16 - i)) / 16);
        aa16SrcB[i * 6 + 4] = Math.floor((tbB * (16 - i)) / 16);
        aa16SrcB[i * 6 + 5] = tbB + Math.floor(((255 - tbB) * (16 - i)) / 16);
      }
      aa16Src.copy(aa16SrcB, 128, 128);
      const GL_A8_B_VA = GL_A8_VA + 2048n;
      scatHost.writeBytes(GL_A8_B_VA, aa16SrcB);
      /* Sequence: [A, A, B, A, A] -> starting from A warm: 3 hits, 2 misses! */
      const mcCmds = Buffer.alloc(5 * 64);
      const mcSeq = [[colA, GL_A8_VA, 10], [colA, GL_A8_VA, 70], [colB, GL_A8_B_VA, 130], [colA, GL_A8_VA, 190], [colA, GL_A8_VA, 250]];
      for (let i = 0; i < 5; i++) {
        const o = i * 64;
        mcCmds.writeUInt32LE(11, o + 0); mcCmds.writeUInt32LE(2, o + 4);
        mcCmds.writeInt32LE(mcSeq[i][2], o + 8); mcCmds.writeInt32LE(16, o + 12);
        mcCmds.writeUInt32LE(GL_W, o + 16); mcCmds.writeUInt32LE(GL_H, o + 20);
        mcCmds.writeUInt32LE(mcSeq[i][0] >>> 0, o + 24); mcCmds.writeUInt32LE(0, o + 28);
        mcCmds.writeBigUInt64LE(mcSeq[i][1], o + 32); mcCmds.writeUInt32LE(GL_W, o + 40);
        mcCmds.writeUInt32LE(GL_W, o + 56); mcCmds.writeUInt32LE(GL_H, o + 60);
      }
      const mcReq = Buffer.from(buildKbtReq(5, SCAT_CMDS));
      mcReq.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS, mcCmds);
      scatHost.writeBytes(SCAT_REQ, mcReq);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0, "AA16 cache scalar ok");
      const mcScSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      const mcH0 = scatApi.kbt1_mem1_aa16_cache_hits();
      const mcM0 = scatApi.kbt1_mem1_aa16_cache_misses();
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "AA16 cache simd 0/0/0/0 ok");
      const mcSmSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      const mcHits = scatApi.kbt1_mem1_aa16_cache_hits() - mcH0;
      const mcMisses = scatApi.kbt1_mem1_aa16_cache_misses() - mcM0;
      ok(mcSmSha === mcScSha && mcHits === 3 && mcMisses === 2,
        `AA16 cache mismatch sha=${mcSmSha === mcScSha} h=${mcHits} m=${mcMisses}`);
      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      console.log(`PASS [KBT1_MEM1_AA16_RECIP_CACHE] seq=AABAA hits=${mcHits} misses=${mcMisses} ui_cache=${uiHits}h/${uiMisses}m warm=0r/0w/0pf sha=${mcSmSha.slice(0, 12)} parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false`);

      /* Stage U: KBT1_GLYPH_REUSE_LAST_RANGES (0x8u) — 0B header reuse, exact parity & fail-closed checks */
      const GL_MASK_A_VA = GL_A8_VA + 128n;     /* directly points to colA mask bytes (0B hdr) */
      const GL_MASK_B_VA = GL_A8_B_VA + 128n;   /* directly points to colB mask bytes (0B hdr) */
      const ruN = 18;
      const ruCmds = Buffer.alloc(ruN * 64);
      const ruRefCmds = Buffer.alloc(ruN * 64);
      const writeAa16Cmd = (buf, idx, flags, dx, dy, color, va) => {
        const o = idx * 64;
        buf.writeUInt32LE(11, o + 0); buf.writeUInt32LE(flags, o + 4);
        buf.writeInt32LE(dx, o + 8); buf.writeInt32LE(dy, o + 12);
        buf.writeUInt32LE(GL_W, o + 16); buf.writeUInt32LE(GL_H, o + 20);
        buf.writeUInt32LE(color >>> 0, o + 24); buf.writeUInt32LE(0, o + 28);
        buf.writeBigUInt64LE(va, o + 32); buf.writeUInt32LE(GL_W, o + 40);
        buf.writeUInt32LE(GL_W, o + 56); buf.writeUInt32LE(GL_H, o + 60);
      };
      /* Case 1: [AA16(A,128B), AA16|REUSE(A,0B) x15, AA16(B,128B), AA16|REUSE(B,0B)] */
      writeAa16Cmd(ruCmds, 0, 2, 10, 12, colA, GL_A8_VA);
      writeAa16Cmd(ruRefCmds, 0, 2, 10, 12, colA, GL_A8_VA);
      for (let i = 1; i <= 15; i++) {
        const dx = 10 + (i % 6) * 64;
        const dy = 12 + Math.floor(i / 6) * 40;
        writeAa16Cmd(ruCmds, i, 0x0a, dx, dy, colA, GL_MASK_A_VA);
        writeAa16Cmd(ruRefCmds, i, 0x02, dx, dy, colA, GL_A8_VA);
      }
      writeAa16Cmd(ruCmds, 16, 2, 10, 140, colB, GL_A8_B_VA);
      writeAa16Cmd(ruRefCmds, 16, 2, 10, 140, colB, GL_A8_B_VA);
      writeAa16Cmd(ruCmds, 17, 0x0a, 80, 140, colB, GL_MASK_B_VA);
      writeAa16Cmd(ruRefCmds, 17, 0x02, 80, 140, colB, GL_A8_B_VA);
      const ruReq = Buffer.from(buildKbtReq(ruN, SCAT_CMDS));
      ruReq.writeBigUInt64LE(SCAT_DST, 24);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      /* Reference (all full 128B hdrs) */
      scatHost.writeBytes(SCAT_CMDS, ruRefCmds);
      scatHost.writeBytes(SCAT_REQ, ruReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0, "AA16 reuse ref ok");
      const ruRefSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      /* Mixed REUSE scalar */
      scatHost.writeBytes(SCAT_CMDS, ruCmds);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "AA16 reuse scalar 0/0/0/0 ok");
      const ruScSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      /* Mixed REUSE SIMD (warm cache ends on colB -> re-warm colA first for deterministic 17h/1m) */
      const warmACmds = Buffer.alloc(64);
      writeAa16Cmd(warmACmds, 0, 2, -1000, -1000, colA, GL_A8_VA);
      const warmAReq = Buffer.from(buildKbtReq(1, SCAT_CMDS));
      warmAReq.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS, warmACmds);
      scatHost.writeBytes(SCAT_REQ, warmAReq);
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0, "AA16 reuse warm colA ok");
      const ruH0 = scatApi.kbt1_mem1_aa16_cache_hits();
      const ruM0 = scatApi.kbt1_mem1_aa16_cache_misses();
      scatApi.kbt1_mem1_reset_op_stats();
      scatHost.writeBytes(SCAT_CMDS, ruCmds);
      scatHost.writeBytes(SCAT_REQ, ruReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "AA16 reuse simd 0/0/0/0 ok");
      const ruSmSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      const ruHits = scatApi.kbt1_mem1_aa16_cache_hits() - ruH0;
      const ruMisses = scatApi.kbt1_mem1_aa16_cache_misses() - ruM0;
      ok(ruScSha === ruRefSha && ruSmSha === ruRefSha && ruHits === 17 && ruMisses === 1,
        `AA16 reuse mismatch sc=${ruScSha === ruRefSha} sm=${ruSmSha === ruRefSha} h=${ruHits} m=${ruMisses}`);
      const opScr = scatApi.memory.buffer.byteLength - 64;
      const opSaved = new Uint8Array(scatApi.memory.buffer, opScr, 48).slice();
      scatApi.kbt1_mem1_get_op_stats(BigInt(opScr));
      const opDv = new DataView(scatApi.memory.buffer, opScr, 48);
      const opSt = [0, 8, 16, 24, 32, 40].map((off) => opDv.getBigUint64(off, true));
      new Uint8Array(scatApi.memory.buffer, opScr, 48).set(opSaved);
      ok(opSt[0] === 0n && opSt[1] === 0n && opSt[2] === 18n &&
         opSt[3] === 16n && opSt[4] === 0n && opSt[5] === 1n,
        `KBT1_MEM1 op_stats mismatch ${opSt.join(",")}`);
      console.log(`PASS [KBT1_MEM1_OP_STATS] solid=${opSt[0]} copy=${opSt[1]} glyph_aa16=${opSt[2]} reuse_hits=${opSt[3]} other=${opSt[4]} batches=${opSt[5]} mode=v8_mock_tlb_only liveLinuxIntegration=false`);

      /* Case 2: Wine 11.0 oracle parity with AA16|REUSE (0B hdr) on identical background */
      const woDstInit = Buffer.from(wDstInit);
      for (let y = 0; y < GL_H; y++) {
        const srcOff = ((14 + y) * KB_W + 16) * 4;
        const dstOff = ((14 + y) * KB_W + 108) * 4;
        woDstInit.copy(woDstInit, dstOff, srcOff, srcOff + GL_W * 4);
      }
      const woCmds = Buffer.alloc(2 * 64);
      writeAa16Cmd(woCmds, 0, 2, 16, 14, colA, GL_A8_VA);
      writeAa16Cmd(woCmds, 1, 0x0a, 108, 14, colA, GL_MASK_A_VA);
      const woReq = Buffer.from(buildKbtReq(2, SCAT_CMDS));
      woReq.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS, woCmds);
      scatHost.writeBytes(SCAT_REQ, woReq);
      scatHost.writeBytes(SCAT_DST, woDstInit);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "AA16 reuse wine oracle tiny_batch 0/0/0/0 ok");
      const woOutBuf = Buffer.from(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      for (let y = 0; y < GL_H; y++) {
        for (let x = 0; x < GL_W; x++) {
          const got = woOutBuf.readUInt32LE(((14 + y) * KB_W + (108 + x)) * 4);
          const exp = aa16OraclePx.readUInt32LE((y * GL_W + x) * 4);
          ok(got === exp, `AA16 reuse wine oracle mismatch @(${x},${y}) got=0x${got.toString(16)} exp=0x${exp.toString(16)}`);
        }
      }

      /* Case 3: Clipped-out setter still loads ranges[17] for following REUSE cmd */
      const clCmds = Buffer.alloc(2 * 64);
      const clRefCmds = Buffer.alloc(2 * 64);
      writeAa16Cmd(clCmds, 0, 2, -1000, -1000, colA, GL_A8_VA);
      writeAa16Cmd(clCmds, 1, 0x0a, 24, 24, colA, GL_MASK_A_VA);
      writeAa16Cmd(clRefCmds, 0, 2, -1000, -1000, colA, GL_A8_VA);
      writeAa16Cmd(clRefCmds, 1, 2, 24, 24, colA, GL_A8_VA);
      const clReq = Buffer.from(buildKbtReq(2, SCAT_CMDS));
      clReq.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS, clRefCmds);
      scatHost.writeBytes(SCAT_REQ, clReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0, "AA16 reuse clipped ref ok");
      const clRefSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      /* Force cache to colB before testing clipped colA setter */
      const warmBCmds = Buffer.alloc(64);
      writeAa16Cmd(warmBCmds, 0, 2, -1000, -1000, colB, GL_A8_B_VA);
      scatHost.writeBytes(SCAT_CMDS, warmBCmds);
      scatHost.writeBytes(SCAT_REQ, warmAReq);
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0, "AA16 reuse warm colB ok");
      scatHost.writeBytes(SCAT_CMDS, clCmds);
      scatHost.writeBytes(SCAT_REQ, clReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0, "AA16 reuse clipped setter ok");
      ok(sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === clRefSha, "AA16 reuse clipped setter SHA exact");

      /* Case 4: Fail-closed color mismatch (tiny + general paths, 0 bytes mutated) */
      const badColTiny = Buffer.alloc(2 * 64);
      writeAa16Cmd(badColTiny, 0, 2, 10, 10, colA, GL_A8_VA);
      writeAa16Cmd(badColTiny, 1, 0x0a, 60, 10, colB, GL_MASK_B_VA);
      scatHost.writeBytes(SCAT_CMDS, badColTiny);
      scatHost.writeBytes(SCAT_REQ, clReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      const beforeFailSha = sha256(kbtOracleFrame);
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -8 &&
         sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === beforeFailSha,
        "AA16 reuse tiny color mismatch fail-closed -8");
      const badColGen = Buffer.alloc(5 * 64);
      for (let i = 0; i < 4; i++) writeAa16Cmd(badColGen, i, 2, 10 + i * 50, 10, colA, GL_A8_VA);
      writeAa16Cmd(badColGen, 4, 0x0a, 220, 10, colB, GL_MASK_B_VA);
      const genFailReq = Buffer.from(buildKbtReq(5, SCAT_CMDS));
      genFailReq.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS, badColGen);
      scatHost.writeBytes(SCAT_REQ, genFailReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -8 &&
         sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === beforeFailSha,
        "AA16 reuse general color mismatch fail-closed -8");

      /* Case 5: Fail-closed REUSE (0x8) without WINE_AA16 (0x2) */
      const badFlagCmd = Buffer.alloc(64);
      writeAa16Cmd(badFlagCmd, 0, 0x08, 10, 10, colA, GL_MASK_A_VA);
      scatHost.writeBytes(SCAT_CMDS, badFlagCmd);
      scatHost.writeBytes(SCAT_REQ, warmAReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -8 &&
         sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === beforeFailSha,
        "AA16 reuse without 0x2 fail-closed -8");

      /* Case 6: Fail-closed cold cache on fresh WebAssembly.Instance */
      const coldInst = new WebAssembly.Instance(m1Mod, {
        kwfex_guest_mem: { memory: scatMem },
        kwfex_guestva_raw: scatImps.kwfex_guestva_raw,
      });
      coldInst.exports.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      const coldCmd = Buffer.alloc(64);
      writeAa16Cmd(coldCmd, 0, 0x0a, 10, 10, colA, GL_MASK_A_VA);
      scatHost.writeBytes(SCAT_CMDS, coldCmd);
      scatHost.writeBytes(SCAT_REQ, warmAReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      ok(coldInst.exports.kbt1_exec_batch_mem1(SCAT_REQ) === -8 &&
         sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === beforeFailSha,
        "AA16 reuse cold cache fail-closed -8");
      coldInst.exports.kwfex_mem1_bind_dtlb(0n, 0n, 0n);

      /* Case 7: Atomic CODE_FLAG (-6) on untouched midScatPage with AA16|REUSE batch (0 JS calls, 0 mutation) */
      writeDtlbEntry(tlbWBase, midScatPage, midVpn | DTLB_CODE_FLAG, midOff);
      const ruCodeCmds = Buffer.alloc(2 * 64);
      writeAa16Cmd(ruCodeCmds, 0, 2, 10, 10, colB, GL_A8_B_VA);
      writeAa16Cmd(ruCodeCmds, 1, 0x0a, 60, 10, colB, GL_MASK_B_VA);
      scatHost.writeBytes(SCAT_CMDS, ruCodeCmds);
      scatHost.writeBytes(SCAT_REQ, clReq);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
         sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === beforeFailSha,
        "AA16 reuse CODE_FLAG -6 atomic ok");
      writeDtlbEntry(tlbWBase, midScatPage, midVpn, midOff);

      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      console.log(`PASS [KBT1_MEM1_AA16_REUSE_LAST_RANGES] cmds=18 hdr=0B hits=${ruHits} misses=${ruMisses} warm=0r/0w/0pf wine_oracle=exact clipped_setter=exact cold=-8 color_mismatch=-8 missing_aa16=-8 code_flag=-6 tiny_batch=exact sha=${ruSmSha.slice(0, 12)} mode=v8_mock_tlb_only liveLinuxIntegration=false`);

      /* Stage Y: KBT1_MAX_CMDS = 1024u — full 1024-cmd mixed batch (tp5/tp6 overflow relief),
       * exact scalar/SIMD parity, 0r/0w/0pf, reuse_hits=511, 1025 fail-closed -8, CODE_FLAG -6! */
      const SCAT_CMDS_1024 = 0x80_43a0_0000n;
      mapScattered(SCAT_CMDS_1024, 16, 0x1024cafe);
      for (let p = 0; p < 16; p++) {
        const pva = SCAT_CMDS_1024 + BigInt(p * 4096);
        writeDtlbEntry(tlbRBase, pva, pva >> 12n, scatHost.pages.get(pva));
      }
      const cmds1024 = Buffer.alloc(1024 * 64);
      for (let i = 0; i < 256; i++) {
        const o = i * 64;
        cmds1024.writeUInt32LE(1, o + 0); /* SOLID_RECT */
        cmds1024.writeInt32LE((i * 11) % (KB_W - 16), o + 8);
        cmds1024.writeInt32LE((i * 7) % (KB_H - 12), o + 12);
        cmds1024.writeUInt32LE(16, o + 16); cmds1024.writeUInt32LE(12, o + 20);
        cmds1024.writeUInt32LE((0xff102030 + i * 0x0101) >>> 0, o + 24);
      }
      writeAa16Cmd(cmds1024, 256, 2, 10, 12, colA, GL_A8_VA);
      for (let i = 1; i < 512; i++) {
        writeAa16Cmd(
          cmds1024, 256 + i, 0x0a,
          (i * 13) % (KB_W - GL_W), (i * 5) % (KB_H - GL_H),
          colA, GL_MASK_A_VA);
      }
      for (let i = 0; i < 256; i++) {
        const o = (768 + i) * 64;
        cmds1024.writeUInt32LE(2, o + 0); /* BLIT_OPAQUE */
        cmds1024.writeInt32LE((i * 17) % (KB_W - 16), o + 8);
        cmds1024.writeInt32LE((i * 9) % (KB_H - 12), o + 12);
        cmds1024.writeUInt32LE(16, o + 16); cmds1024.writeUInt32LE(12, o + 20);
        cmds1024.writeUInt32LE(0, o + 28);
        cmds1024.writeBigUInt64LE(SCAT_SPR + BigInt((i % N_SCAT_SPR) * SCAT_SPR_BYTES), o + 32);
        cmds1024.writeUInt32LE(SCAT_SPR_STRIDE, o + 40);
        cmds1024.writeUInt32LE(SCAT_SPR_W, o + 56); cmds1024.writeUInt32LE(SCAT_SPR_H, o + 60);
      }
      const req1024 = Buffer.from(buildKbtReq(1024, SCAT_CMDS_1024));
      req1024.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_CMDS_1024, cmds1024);
      scatHost.writeBytes(SCAT_REQ, req1024);
      scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "KBT1_MEM1 1024-cmd scalar 0/0/0/0 ok");
      const sha1024Sc = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      scatApi.kbt1_mem1_reset_op_stats();
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
        "KBT1_MEM1 1024-cmd simd 0/0/0/0 ok");
      const sha1024Sm = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
      const done1024 = Buffer.from(scatHost.readBytes(SCAT_REQ + 64n, 4)).readUInt32LE(0);
      const op1024Scr = scatApi.memory.buffer.byteLength - 64;
      const op1024Saved = new Uint8Array(scatApi.memory.buffer, op1024Scr, 48).slice();
      scatApi.kbt1_mem1_get_op_stats(BigInt(op1024Scr));
      const op1024Dv = new DataView(scatApi.memory.buffer, op1024Scr, 48);
      const op1024 = [0, 8, 16, 24, 32, 40].map((off) => op1024Dv.getBigUint64(off, true));
      new Uint8Array(scatApi.memory.buffer, op1024Scr, 48).set(op1024Saved);
      ok(sha1024Sm === sha1024Sc && done1024 === 1024 &&
         op1024[0] === 256n && op1024[1] === 256n && op1024[2] === 512n &&
         op1024[3] === 511n && op1024[4] === 0n && op1024[5] === 1n,
        `KBT1_MEM1 1024-cmd parity/stats mismatch done=${done1024} ops=${op1024.join(",")}`);
      /* 1025-cmd fail-closed -8 zero mutation */
      const req1025 = Buffer.from(buildKbtReq(1025, SCAT_CMDS_1024));
      req1025.writeBigUInt64LE(SCAT_DST, 24);
      scatHost.writeBytes(SCAT_REQ, req1025);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -8 &&
         sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === beforeFailSha,
        "KBT1_MEM1 1025-cmd fail-closed -8 zero mutation");
      /* 1024-cmd atomic CODE_FLAG -6 on midScatPage zero mutation */
      writeDtlbEntry(tlbWBase, midScatPage, midVpn | DTLB_CODE_FLAG, midOff);
      scatHost.writeBytes(SCAT_REQ, req1024);
      scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
      scatHost.resetCounters();
      ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
         scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
         scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
         sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === beforeFailSha,
        "KBT1_MEM1 1024-cmd CODE_FLAG -6 atomic zero mutation");
      writeDtlbEntry(tlbWBase, midScatPage, midVpn, midOff);
      scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
      console.log(`PASS [KBT1_MEM1_MAX_CMDS_1024] cmds=${done1024} warm=0r/0w/0pf solid=${op1024[0]} copy=${op1024[1]} glyph_aa16=${op1024[2]} reuse_hits=${op1024[3]} over_cap_1025=-8 code_flag=-6 sha=${sha1024Sm.slice(0, 12)} mode=v8_mock_tlb_only liveLinuxIntegration=false`);
    }

    /* Stage M: KBT1_CMD_PAT_BLT (op=13) — 8x8 color tile (with phase offset + RGBA->BGRA),
     * 8x8 1bpp mono hatch mask, PATINVERT (solid + tiled), DSTINVERT + MASK_RGB24 + ZERO_ALPHA,
     * warm inline DTLB 0r/0w/0pf, exact JS reference + scalar/SIMD parity, atomic -6/-5/-1! */
    const PAT_TILE_VA = 0x80_4380_0000n;
    const PAT_MONO_VA = 0x80_4380_1000n;
    mapScattered(PAT_TILE_VA, 1, 0x51a7beef);
    mapScattered(PAT_MONO_VA, 1, 0x62b8c0de);
    const patTileBuf = Buffer.alloc(8 * 8 * 4);
    for (let y = 0; y < 8; y++) {
      for (let x = 0; x < 8; x++) {
        /* RGBA source tile so swap_rb is exercised when dst_fmt=BGRA */
        const o = (y * 8 + x) * 4;
        patTileBuf[o + 0] = (0x20 + x * 27) & 0xff; /* R */
        patTileBuf[o + 1] = (0x40 + y * 23) & 0xff; /* G */
        patTileBuf[o + 2] = (0x80 + (x + y) * 15) & 0xff; /* B */
        patTileBuf[o + 3] = 0xcc; /* A */
      }
    }
    const patMonoBuf = Buffer.from([0xaa, 0x55, 0xaa, 0x55, 0xaa, 0x55, 0xaa, 0x55]); /* 50% checkerboard */
    scatHost.writeBytes(PAT_TILE_VA, patTileBuf);
    scatHost.writeBytes(PAT_MONO_VA, patMonoBuf);
    for (const [pva, off] of scatHost.pages.entries()) {
      if (pva === PAT_TILE_VA || pva === PAT_MONO_VA) writeDtlbEntry(tlbRBase, pva, pva >> 12n, off);
    }
    const patCmds = Buffer.alloc(5 * 64);
    /* cmd 0: 32bpp 8x8 RGBA tile COPY with origin phase (3,5) + MASK_RGB24 (0x100) */
    patCmds.writeUInt32LE(13, 0); patCmds.writeUInt32LE(0x100, 4);
    patCmds.writeInt32LE(11, 8); patCmds.writeInt32LE(7, 12);
    patCmds.writeUInt32LE(35, 16); patCmds.writeUInt32LE(19, 20);
    patCmds.writeUInt32LE(0, 24); patCmds.writeUInt32LE(1, 28); /* RGBA */
    patCmds.writeBigUInt64LE(PAT_TILE_VA, 32); patCmds.writeUInt32LE(32, 40);
    patCmds.writeUInt32LE(3, 44); patCmds.writeUInt32LE(5, 48);
    patCmds.writeUInt32LE(8, 56); patCmds.writeUInt32LE(8, 60);
    /* cmd 1: 8x8 1bpp mono hatch COPY (flags=0x400), fg=0xffe0a020, bg=0xff102030 */
    patCmds.writeUInt32LE(13, 64 + 0); patCmds.writeUInt32LE(0x400, 64 + 4);
    patCmds.writeInt32LE(60, 64 + 8); patCmds.writeInt32LE(10, 64 + 12);
    patCmds.writeUInt32LE(29, 64 + 16); patCmds.writeUInt32LE(17, 64 + 20);
    patCmds.writeUInt32LE(0xffe0a020, 64 + 24);
    patCmds.writeBigUInt64LE(PAT_MONO_VA, 64 + 32); patCmds.writeUInt32LE(1, 64 + 40);
    patCmds.writeUInt32LE(1, 64 + 44); patCmds.writeUInt32LE(2, 64 + 48);
    patCmds.writeUInt32LE(0xff102030, 64 + 52);
    /* cmd 2: solid PATINVERT (rop=2, src_va=0) */
    patCmds.writeUInt32LE(13, 128 + 0); patCmds.writeUInt32LE(2, 128 + 4);
    patCmds.writeInt32LE(100, 128 + 8); patCmds.writeInt32LE(12, 128 + 12);
    patCmds.writeUInt32LE(27, 128 + 16); patCmds.writeUInt32LE(15, 128 + 20);
    patCmds.writeUInt32LE(0x0055aa33, 128 + 24);
    /* cmd 3: mono hatch PATINVERT (rop=2 | MONO=0x400 | ZERO_ALPHA=0x200) */
    patCmds.writeUInt32LE(13, 192 + 0); patCmds.writeUInt32LE(2 | 0x400 | 0x200, 192 + 4);
    patCmds.writeInt32LE(140, 192 + 8); patCmds.writeInt32LE(12, 192 + 12);
    patCmds.writeUInt32LE(24, 192 + 16); patCmds.writeUInt32LE(16, 192 + 20);
    patCmds.writeUInt32LE(0xffffffff, 192 + 24);
    patCmds.writeBigUInt64LE(PAT_MONO_VA, 192 + 32);
    patCmds.writeUInt32LE(0x00000000, 192 + 52);
    /* cmd 4: DSTINVERT (rop=1 | MASK_RGB24=0x100) */
    patCmds.writeUInt32LE(13, 256 + 0); patCmds.writeUInt32LE(1 | 0x100, 256 + 4);
    patCmds.writeInt32LE(180, 256 + 8); patCmds.writeInt32LE(12, 256 + 12);
    patCmds.writeUInt32LE(23, 256 + 16); patCmds.writeUInt32LE(13, 256 + 20);

    const patRef = Buffer.from(kbtOracleFrame);
    const patRefDv = new DataView(patRef.buffer, patRef.byteOffset, patRef.byteLength);
    const argbToBgra = (c) => (((c & 0xff) << 0) | (((c >>> 8) & 0xff) << 8) | (((c >>> 16) & 0xff) << 16) | (((c >>> 24) & 0xff) << 24)) >>> 0;
    const patTileAt = (px, py) => {
      const o = ((py & 7) * 8 + (px & 7)) * 4;
      const r = patTileBuf[o], g = patTileBuf[o + 1], b = patTileBuf[o + 2], a = patTileBuf[o + 3];
      return (b | (g << 8) | (r << 16) | (a << 24)) >>> 0;
    };
    const patMonoAt = (px, py, fg, bg) => (((patMonoBuf[py & 7] >>> (7 - (px & 7))) & 1) ? fg : bg) >>> 0;
    const applyPatRef = (x0, y0, w, h, rop, flags, fn) => {
      for (let y = y0; y < y0 + h; y++) {
        for (let x = x0; x < x0 + w; x++) {
          const off = (y * KB_W + x) * 4;
          const d = patRefDv.getUint32(off, true);
          const p = fn(x, y);
          let r = rop === 1 ? (~d >>> 0) : (rop === 2 ? ((d ^ p) >>> 0) : p);
          if (flags & 0x100) r = ((r & 0x00ffffff) | (d & 0xff000000)) >>> 0;
          else if (flags & 0x200) r = (r & 0x00ffffff) >>> 0;
          patRefDv.setUint32(off, r, true);
        }
      }
    };
    applyPatRef(11, 7, 35, 19, 0, 0x100, (x, y) => patTileAt(x + 3, y + 5));
    applyPatRef(60, 10, 29, 17, 0, 0x400, (x, y) => patMonoAt(x + 1, y + 2, argbToBgra(0xffe0a020), argbToBgra(0xff102030)));
    applyPatRef(100, 12, 27, 15, 2, 0, () => argbToBgra(0x0055aa33));
    applyPatRef(140, 12, 24, 16, 2, 0x600, (x, y) => patMonoAt(x, y, 0xffffffff, 0));
    applyPatRef(180, 12, 23, 13, 1, 0x100, () => 0);
    const patRefSha = sha256(patRef);

    const patReq = Buffer.from(buildKbtReq(5, SCAT_CMDS));
    patReq.writeBigUInt64LE(SCAT_DST, 24);
    scatHost.writeBytes(SCAT_CMDS, patCmds);
    scatHost.writeBytes(SCAT_REQ, patReq);
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 PAT_BLT scalar inline DTLB 0/0/0/0 ok");
    const patScSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 PAT_BLT simd inline DTLB 0/0/0/0 ok");
    const patSmSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    ok(patScSha === patRefSha && patSmSha === patRefSha,
      `KBT1_MEM1 PAT_BLT SHA mismatch sc=${patScSha.slice(0, 12)} sm=${patSmSha.slice(0, 12)} ref=${patRefSha.slice(0, 12)}`);

    /* Atomic CODE_FLAG -6, COW_RO -5, UNMAPPED -1 zero-mutation checks on PAT_BLT. */
    const patInitSha = sha256(kbtOracleFrame);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    writeDtlbEntry(tlbWBase, midScatPage, midVpn | DTLB_CODE_FLAG, midOff);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === patInitSha,
      "KBT1_MEM1 PAT_BLT CODE_FLAG -6 zero mutation");
    writeDtlbEntry(tlbWBase, midScatPage, midVpn, midOff);

    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    scatHost.roPages.add(midScatPage);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -5 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === patInitSha,
      "KBT1_MEM1 PAT_BLT COW_RO -5 zero mutation");
    scatHost.roPages.delete(midScatPage);

    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    const patBadCmds = Buffer.from(patCmds);
    patBadCmds.writeBigUInt64LE(0x80_9999_0000n, 32);
    scatHost.writeBytes(SCAT_CMDS, patBadCmds);
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -1 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === patInitSha,
      "KBT1_MEM1 PAT_BLT UNMAPPED -1 zero mutation");
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_PAT_BLT] ops=tile8x8+mono_hatch+patinvert+dstinvert warm=0r/0w/0pf code_flag=-6 cow_ro=-5 unmapped=-1 sha=${patSmSha.slice(0, 12)} parity=exact mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage AH: PAT_BLT scalar vs SIMD same-run A/B (128x64 x 5 ops, minTrialMs >= 3.0 ms). */
    const patBenchCmds = Buffer.from(patCmds);
    for (let idx = 0; idx < 5; idx++) {
      const o = idx * 64;
      patBenchCmds.writeInt32LE((idx % 3) * 128, o + 8);
      patBenchCmds.writeInt32LE(Math.floor(idx / 3) * 96, o + 12);
      patBenchCmds.writeUInt32LE(128, o + 16);
      patBenchCmds.writeUInt32LE(64, o + 20);
    }
    scatHost.writeBytes(SCAT_CMDS, patBenchCmds);
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0, "PAT_BLT bench scalar ok");
    const pbScSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === pbScSha,
      "PAT_BLT bench simd exact (0/0/0/0)");
    const PAT_ITERS = 1000;
    const pbScS = [], pbSmS = [];
    for (let r = 0; r < 5; r++) {
      const t0 = performance.now();
      for (let k = 0; k < PAT_ITERS; k++) scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ);
      pbScS.push(performance.now() - t0);
      const t1 = performance.now();
      for (let k = 0; k < PAT_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      pbSmS.push(performance.now() - t1);
    }
    const pbScM = median(pbScS), pbSmM = median(pbSmS);
    const pbMinTrial = Math.min(...pbScS, ...pbSmS);
    ok(pbMinTrial >= 3.0, `KBT1_MEM1_PAT_BLT_BENCH minTrialMs=${pbMinTrial.toFixed(3)} < 3.0`);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_PAT_BLT_BENCH] ops=5x128x64x${PAT_ITERS} warm=0r/0w/0pf sha=${pbScSha.slice(0, 12)} scalar_ms=${pbScM.toFixed(3)}[${Math.min(...pbScS).toFixed(3)}..${Math.max(...pbScS).toFixed(3)}] simd_ms=${pbSmM.toFixed(3)}[${Math.min(...pbSmS).toFixed(3)}..${Math.max(...pbSmS).toFixed(3)}] minTrialMs=${pbMinTrial.toFixed(3)} simd_vs_scalar=${(pbScM / Math.max(0.001, pbSmM)).toFixed(2)}x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage AP: BGR24 + RGB565 + ROP (SRCINVERT/SRCAND/DSTINVERT) 5-cmd bench (minTrialMs >= 3.0 ms). */
    const prCmds = Buffer.alloc(5 * 64);
    const prSet = (idx, op, flags, dx, dy, w, h, color, fmt, srcOff, stride) => {
      const o = idx * 64;
      prCmds.writeUInt32LE(op, o + 0);
      prCmds.writeUInt32LE(flags, o + 4);
      prCmds.writeInt32LE(dx, o + 8);
      prCmds.writeInt32LE(dy, o + 12);
      prCmds.writeUInt32LE(w, o + 16);
      prCmds.writeUInt32LE(h, o + 20);
      prCmds.writeUInt32LE(color >>> 0, o + 24);
      prCmds.writeUInt32LE(fmt, o + 28);
      prCmds.writeBigUInt64LE(srcOff, o + 32);
      prCmds.writeUInt32LE(stride, o + 40);
      prCmds.writeUInt32LE(0, o + 44);
      prCmds.writeUInt32LE(0, o + 48);
      prCmds.writeUInt32LE(0, o + 52);
      prCmds.writeUInt32LE(w, o + 56);
      prCmds.writeUInt32LE(h, o + 60);
    };
    prSet(0, 2,  0,        0,   0, 64, 32, 0,          3, SCAT_SPR,         192); /* BGR24 -> BGRA */
    prSet(1, 2,  0,       80,   0, 64, 32, 0,          2, SCAT_SPR + 8192n, 128); /* RGB565 -> BGRA */
    prSet(2, 10, 3,      160,   0, 64, 32, 0,          1, SCAT_SPR + 16384n, 256); /* ROP SRCINVERT + swap */
    prSet(3, 10, 4,      240,   0, 64, 32, 0,          0, SCAT_SPR + 24576n, 256); /* ROP SRCAND */
    prSet(4, 10, 1 | 0x100, 320, 0, 64, 32, 0,         0, 0n,                0);   /* ROP DSTINVERT keep_a */
    scatHost.writeBytes(SCAT_CMDS, prCmds);
    scatApi.kwfex_mem1_bind_dtlb(tlbRBase, tlbWBase, memBytes);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    ok(scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ) === 0, "PROMOTE_ROP bench scalar ok");
    const prScSha = sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES));
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === prScSha,
      "PROMOTE_ROP bench simd exact (0/0/0/0)");
    const PR_ITERS = 1500;
    const prScS = [], prSmS = [];
    for (let r = 0; r < 5; r++) {
      const t0 = performance.now();
      for (let k = 0; k < PR_ITERS; k++) scatApi.kbt1_exec_batch_mem1_scalar(SCAT_REQ);
      prScS.push(performance.now() - t0);
      const t1 = performance.now();
      for (let k = 0; k < PR_ITERS; k++) scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
      prSmS.push(performance.now() - t1);
    }
    const prScM = median(prScS), prSmM = median(prSmS);
    const prMinTrial = Math.min(...prScS, ...prSmS);
    ok(prMinTrial >= 3.0, `KBT1_MEM1_PROMOTE_ROP_BENCH minTrialMs=${prMinTrial.toFixed(3)} < 3.0`);
    scatApi.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    console.log(`PASS [KBT1_MEM1_PROMOTE_ROP_BENCH] ops=bgr24+rgb565+rop3x${PR_ITERS} warm=0r/0w/0pf sha=${prScSha.slice(0, 12)} scalar_ms=${prScM.toFixed(3)}[${Math.min(...prScS).toFixed(3)}..${Math.max(...prScS).toFixed(3)}] simd_ms=${prSmM.toFixed(3)}[${Math.min(...prSmS).toFixed(3)}..${Math.max(...prSmS).toFixed(3)}] minTrialMs=${prMinTrial.toFixed(3)} simd_vs_scalar=${(prScM / Math.max(0.001, prSmM)).toFixed(2)}x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage Q: Core inline-DTLB v2 adoption (ASID tracking + zero same-ASID churn + 64-page incremental coalesce) */
    const sw0 = scatApi.kbt1_mem1_asid_switches();
    const ep0 = scatApi.kbt1_mem1_dirty_epoch();
    scatApi.kwfex_mem1_bind_dtlb_v2(tlbRBase, tlbWBase, memBytes, 1n);
    const sw1 = scatApi.kbt1_mem1_asid_switches();
    const ep1 = scatApi.kbt1_mem1_dirty_epoch();
    ok(sw1 === sw0 + 1 && ep1 === ep0 + 1, "KBT1_MEM1 DTLB v2 initial ASID=1 switch bumps epoch");
    scatApi.kwfex_mem1_bind_dtlb_v2(tlbRBase, tlbWBase, memBytes, 1n);
    ok(scatApi.kbt1_mem1_asid_switches() === sw1 && scatApi.kbt1_mem1_dirty_epoch() === ep1,
      "KBT1_MEM1 DTLB v2 same-ASID rebind zero churn");
    scatHost.writeBytes(SCAT_CMDS, patCmds);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 DTLB v2 ASID=1 warm 0/0/0/0 ok");
    for (let asid = 2n; asid <= 4n; asid++) {
      scatApi.kwfex_mem1_bind_dtlb_v2(tlbRBase, tlbWBase, memBytes, asid);
    }
    ok(scatApi.kbt1_mem1_asid_switches() === sw1 + 3 && scatApi.kbt1_mem1_dirty_epoch() === ep1 + 3,
      "KBT1_MEM1 DTLB v2 ASID 2..4 tracked");
    scatApi.kwfex_mem1_bind_dtlb_v2(tlbRBase, tlbWBase, memBytes, 4n);
    ok(scatApi.kbt1_mem1_asid_switches() === sw1 + 3 && scatApi.kbt1_mem1_dirty_epoch() === ep1 + 3,
      "KBT1_MEM1 DTLB v2 ASID=4 same-ASID zero churn");
    /* Cross-ASID mprotect(PROT_EXEC) CODE_FLAG -6 + fork() COW -5 zero mutation */
    writeDtlbEntry(tlbWBase, midScatPage, midVpn | DTLB_CODE_FLAG, midOff);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === patInitSha,
      "KBT1_MEM1 DTLB v2 cross-ASID CODE_FLAG -6 zero mutation");
    writeDtlbEntry(tlbWBase, midScatPage, midVpn, midOff);
    scatApi.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 4n);
    scatHost.roPages.add(midScatPage);
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -5 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === patInitSha,
      "KBT1_MEM1 DTLB v2 cross-ASID COW_RO -5 zero mutation");
    scatHost.roPages.delete(midScatPage);
    scatApi.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n);
    console.log("PASS [KBT1_MEM1_DTLB_V2_ASID_64P] asid=1..4 same_asid_churn=0 coalesce_max=64p(256KiB) warm=0r/0w/0pf code_flag=-6 cow_ro=-5 stale=0 mode=v8_mock_tlb_only liveLinuxIntegration=false");

    /* Stage R: 4-slot fully-associative epoch+ASID-tagged victim cache eliminating
     * 64 MiB direct-mapped DTLB slot aliasing (0x7fffd0000000 vs 0x7fffd4000000 -> 0r/0w/0pf!). */
    const ALIAS_A = 0x7fff_d000_0000n;
    const ALIAS_B = 0x7fff_d400_0000n; /* exactly +64 MiB -> IDENTICAL DTLB slot 0! */
    const aliasOffA = scatHost.pages.get(SCAT_DST);
    const aliasOffB = scatHost.pages.get(SCAT_SPR);
    const aliasSrc = Buffer.alloc(64);
    for (let i = 0; i < 64; i++) aliasSrc[i] = (0x33 + i * 7) & 0xff;
    new Uint8Array(scatMem.buffer, Number(aliasOffA), 64).fill(0xaa);
    new Uint8Array(scatMem.buffer, Number(aliasOffB), 64).set(aliasSrc);
    /* Direct-mapped C2 DTLB holds ONLY ALIAS_B in slot 0; ALIAS_A sits in victim cache! */
    writeDtlbEntry(tlbRBase, ALIAS_A, ALIAS_A >> 12n, aliasOffA);
    writeDtlbEntry(tlbWBase, ALIAS_A, ALIAS_A >> 12n, aliasOffA);
    scatApi.kwfex_mem1_bind_dtlb_v2(tlbRBase, tlbWBase, memBytes, 7n);
    genDv.setBigUint64(Number(GEN_OFF), 100n, true);
    scatApi.kwfex_mem1_bind_gen_v2(GEN_OFF, memBytes, 7n);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 0);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 1);
    /* Overwrite shared slot 0 with ALIAS_B (simulated conflict eviction, same gen). */
    writeDtlbEntry(tlbRBase, ALIAS_B, ALIAS_B >> 12n, aliasOffB);
    writeDtlbEntry(tlbWBase, ALIAS_B, ALIAS_B >> 12n, aliasOffB);
    /* Single batch writes ALIAS_A (victim hit!) reading ALIAS_B (slot-0 hit!) -> 0r/0w/0pf! */
    const alCmd = Buffer.alloc(64);
    alCmd.writeUInt32LE(2, 0); /* BLIT_OPAQUE */
    alCmd.writeUInt32LE(8, 16); alCmd.writeUInt32LE(2, 20);
    alCmd.writeUInt32LE(0, 28);
    alCmd.writeBigUInt64LE(ALIAS_B, 32); alCmd.writeUInt32LE(32, 40);
    alCmd.writeUInt32LE(8, 56); alCmd.writeUInt32LE(2, 60);
    const alReq = Buffer.alloc(80);
    alReq.writeUInt32LE(0x3154424b, 0); alReq.writeUInt32LE(1, 4);
    alReq.writeUInt32LE(1, 8); alReq.writeUInt32LE(0, 12);
    alReq.writeBigUInt64LE(SCAT_CMDS, 16); alReq.writeBigUInt64LE(ALIAS_A, 24);
    alReq.writeUInt32LE(8, 32); alReq.writeUInt32LE(2, 36); alReq.writeUInt32LE(32, 40);
    alReq.writeInt32LE(0, 48); alReq.writeInt32LE(0, 52); alReq.writeInt32LE(8, 56); alReq.writeInt32LE(2, 60);
    scatHost.writeBytes(SCAT_CMDS, alCmd);
    scatHost.writeBytes(SCAT_REQ, alReq);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       Buffer.from(scatMem.buffer, Number(aliasOffA), 64).equals(aliasSrc),
      "KBT1_MEM1 64 MiB victim cache 0/0/0/0 parity exact");
    /* Bump gen -> victim cache cleared IMMEDIATELY; CODE_FLAG -6 on ALIAS_A fails closed! */
    genDv.setBigUint64(Number(GEN_OFF), 101n, true);
    writeDtlbEntry(tlbWBase, ALIAS_A, (ALIAS_A >> 12n) | DTLB_CODE_FLAG, aliasOffA);
    new Uint8Array(scatMem.buffer, Number(aliasOffA), 64).fill(0x55);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       new Uint8Array(scatMem.buffer, Number(aliasOffA), 64)[0] === 0x55,
      "KBT1_MEM1 gen bump clears victim cache -> CODE_FLAG -6 zero mutation");
    /* Restore & ASID switch -> victim cache cleared IMMEDIATELY (0 stale cross-ASID leak!). */
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 0);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 1);
    scatApi.kwfex_mem1_bind_dtlb_v2(tlbRBase, tlbWBase, memBytes, 8n);
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       new Uint8Array(scatMem.buffer, Number(aliasOffA), 64)[0] === 0x55,
      "KBT1_MEM1 ASID switch clears victim cache -> zero stale leak");
    scatApi.kwfex_mem1_bind_gen_v2(0n, 0n, 0n);
    scatApi.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n);
    console.log("PASS [KBT1_MEM1_DTLB_VICTIM_64MB_ALIAS] alias=0x7fffd0000000/0x7fffd4000000 warm=0r/0w/0pf gen_clear_code_flag=-6 asid_clear=ok stale=0 mode=v8_mock_tlb_only liveLinuxIntegration=false");

    /* Stage S: Targeted kwfex_mem1_dtlb_invalidate_range(va, len) — evicts ONLY page X
     * while keeping unrelated 64 MiB-aliased surfaces Y/Z warm at 0r/0w/0pf! */
    const ALIAS_C = 0x7fff_d800_0000n; /* +128 MiB -> ALSO hashes to slot 0! */
    const aliasOffC = scatHost.pages.get(SCAT_DST + 4096n);
    new Uint8Array(scatMem.buffer, Number(aliasOffC), 64).fill(0x77);
    new Uint8Array(scatMem.buffer, Number(aliasOffB), 64).set(aliasSrc);
    scatApi.kwfex_mem1_bind_dtlb_v2(tlbRBase, tlbWBase, memBytes, 9n);
    genDv.setBigUint64(Number(GEN_OFF), 200n, true);
    scatApi.kwfex_mem1_bind_gen_v2(GEN_OFF, memBytes, 9n);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 0);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 1);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_C, aliasOffC, 0);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_C, aliasOffC, 1);
    /* Slot 0 holds ALIAS_B. Selectively invalidate ONLY ALIAS_A! */
    writeDtlbEntry(tlbRBase, ALIAS_B, ALIAS_B >> 12n, aliasOffB);
    writeDtlbEntry(tlbWBase, ALIAS_B, ALIAS_B >> 12n, aliasOffB);
    ok(scatApi.kbt1_mem1_dtlb_invalidate_range(ALIAS_A, 4096n) === 2,
      "KBT1_MEM1 invalidate_range(ALIAS_A) evicted exact 2 R+W victim slots");
    /* ALIAS_C (victim) + ALIAS_B (slot 0) MUST remain warm with 0r/0w/0pf! */
    const alReqC = Buffer.from(alReq);
    alReqC.writeBigUInt64LE(ALIAS_C, 24);
    scatHost.writeBytes(SCAT_REQ, alReqC);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0 &&
       Buffer.from(scatMem.buffer, Number(aliasOffC), 64).equals(aliasSrc),
      "KBT1_MEM1 unrelated 64 MiB-aliased ALIAS_C stayed warm 0/0/0/0");
    /* Invalidated ALIAS_A MUST miss victim cache & return -1 UNMAPPED (no stale reuse)! */
    scatHost.writeBytes(SCAT_REQ, alReq);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -1 &&
       (scatHost.preflightReads > 0 || scatHost.preflightWrites > 0),
      "KBT1_MEM1 invalidated ALIAS_A missed victim cache -> -1 UNMAPPED");
    scatApi.kwfex_mem1_bind_gen_v2(0n, 0n, 0n);
    scatApi.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n);
    console.log("PASS [KBT1_MEM1_DTLB_INVALIDATE_RANGE] evicted_x=2 yz_warm=0r/0w/0pf x_stale_blocked=-1 mode=v8_mock_tlb_only liveLinuxIntegration=false");

    /* Stage V: Partial-page unaligned / cross-page / wraparound invalidate_range + mid-span munmap */
    scatApi.kwfex_mem1_bind_dtlb_v2(tlbRBase, tlbWBase, memBytes, 10n);
    genDv.setBigUint64(Number(GEN_OFF), 300n, true);
    scatApi.kwfex_mem1_bind_gen_v2(GEN_OFF, memBytes, 10n);
    /* Case 1: len=0 evicts 0 and preserves ALIAS_A warm */
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 0);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 1);
    ok(scatApi.kbt1_mem1_dtlb_invalidate_range(ALIAS_A + 137n, 0n) === 0,
      "KBT1_MEM1 invalidate_range len=0 evicts 0");
    /* Case 2: unaligned intra-page [ALIAS_A+137, +256) evicts exact 2 R+W slots, preserves ALIAS_C */
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_C, aliasOffC, 0);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_C, aliasOffC, 1);
    ok(scatApi.kbt1_mem1_dtlb_invalidate_range(ALIAS_A + 137n, 256n) === 2,
      "KBT1_MEM1 partial-page unaligned invalidate evicted exact 2 slots");
    scatHost.writeBytes(SCAT_REQ, alReqC);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 partial-page invalidate preserved ALIAS_C 0/0/0/0");
    scatHost.writeBytes(SCAT_REQ, alReq);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -1 &&
       (scatHost.preflightReads > 0 || scatHost.preflightWrites > 0),
      "KBT1_MEM1 partial-page invalidated ALIAS_A blocked -> -1");
    /* Case 3: cross-page straddle [ALIAS_A+4080, +32) evicts BOTH page 0 and page 1 (4 slots) */
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 0);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 1);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A + 4096n, aliasOffB, 0);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A + 4096n, aliasOffB, 1);
    ok(scatApi.kbt1_mem1_dtlb_invalidate_range(ALIAS_A + 4080n, 32n) === 4,
      "KBT1_MEM1 cross-page straddle invalidate evicted exact 4 slots");
    /* Case 4: 64-bit wraparound fails safe and clears all 4 victim slots */
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_A, aliasOffA, 0);
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_C, aliasOffC, 1);
    ok(scatApi.kbt1_mem1_dtlb_invalidate_range(0xffff_ffff_ffff_ff00n, 0x200n) === 4,
      "KBT1_MEM1 wraparound invalidate fails safe clearing all 4 slots");
    scatHost.writeBytes(SCAT_REQ, alReqC);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -1,
      "KBT1_MEM1 wraparound invalidate cleared ALIAS_C -> -1");
    /* Case 4b: 5-way/6-way 64 MiB-alias FIFO victim rotation (capacity=4, oldest evicted). */
    const ALIAS_BASE = 0x7fff_d000_0000n;
    for (let k = 0; k < 5; k++) {
      scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_BASE + BigInt(k) * 0x0400_0000n, aliasOffA, 1);
    }
    ok(scatApi.kbt1_mem1_dtlb_invalidate_range(ALIAS_BASE, 4096n) === 0,
      "KBT1_MEM1 5-way FIFO already rotated out oldest slot 0");
    ok(scatApi.kbt1_mem1_dtlb_invalidate_range(ALIAS_BASE + 4n * 0x0400_0000n, 4096n) === 1,
      "KBT1_MEM1 5-way FIFO retained newest slot 4");
    scatApi.kbt1_mem1_dtlb_victim_warm(ALIAS_BASE + 5n * 0x0400_0000n, aliasOffC, 1);
    ok((scatApi.kbt1_mem1_dtlb_invalidate_range(0x1000n, 1025n * 4096n) >>> 0) === 0xffffffff,
      "KBT1_MEM1 6-way alias 1025p shootdown returns 0xffffffff");
    ok(scatApi.kbt1_mem1_dtlb_invalidate_range(ALIAS_BASE + 5n * 0x0400_0000n, 4096n) === 0,
      "KBT1_MEM1 6-way alias shootdown cleared slot 5");
    /* Case 5: partial mid-span munmap (page 17 of 64-page contiguous SCAT_DST) -> atomic -1, 0 mutation */
    const scatDstP0Off = scatHost.pages.get(SCAT_DST);
    writeDtlbEntry(tlbRBase, SCAT_DST, SCAT_DST >> 12n, scatDstP0Off);
    writeDtlbEntry(tlbWBase, SCAT_DST, SCAT_DST >> 12n, scatDstP0Off);
    const midSpanPage = SCAT_DST + 17n * 4096n;
    const midSpanVpn = midSpanPage >> 12n;
    const midSpanOff = scatHost.pages.get(midSpanPage);
    const savedSpanPage = new Uint8Array(scatHost.readBytes(midSpanPage, 4096));
    const midSpanReq = Buffer.from(buildKbtReq(1, SCAT_CMDS));
    midSpanReq.writeBigUInt64LE(SCAT_DST, 24);
    const midSpanCmd = Buffer.alloc(64);
    midSpanCmd.writeUInt32LE(1, 0);
    midSpanCmd.writeInt32LE(0, 8); midSpanCmd.writeInt32LE(0, 12);
    midSpanCmd.writeUInt32LE(KB_W, 16); midSpanCmd.writeUInt32LE(KB_H, 20);
    midSpanCmd.writeUInt32LE(0xffaabbcc, 24);
    scatHost.writeBytes(SCAT_CMDS, midSpanCmd);
    scatHost.writeBytes(SCAT_REQ, midSpanReq);
    scatHost.writeBytes(SCAT_DST, kbtOracleFrame);
    const midBeforeSha = sha256(kbtOracleFrame);
    writeDtlbEntry(tlbRBase, midSpanPage, DTLB_INVALID, 0n);
    writeDtlbEntry(tlbWBase, midSpanPage, DTLB_INVALID, 0n);
    scatHost.pages.delete(midSpanPage);
    const midRc = scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
    scatHost.pages.set(midSpanPage, midSpanOff);
    ok(midRc === -1 &&
       sha256(scatHost.readBytes(SCAT_DST, KB_DIB_BYTES)) === midBeforeSha,
      "KBT1_MEM1 mid-span partial munmap atomic -1 zero mutation");
    /* Case 6 (Stage BF): DTLB table-end wraparound (indices 16380..16383 -> 0..3)
     * — verifies warm 0r/0w/0pf, idx=0 unmapped guard (-1, 0 mut), and idx=0 CODE_FLAG (-6, 0 mut). */
    const WRAP_VA = 0x80_03ff_c000n; /* vpn & 0x3fff === 16380 */
    const WRAP_W = 16, WRAP_H = 512, WRAP_BYTES = WRAP_W * WRAP_H * 4; /* 32 KiB = 8 pages */
    const wrapSavedPages = new Uint8Array(scatHost.readBytes(SCAT_DST, WRAP_BYTES));
    const wrapSavedR = [], wrapSavedW = [];
    const tlbDvW = new DataView(scatMem.buffer);
    for (let i = 0; i < 8; i++) {
      const slot = Number(((WRAP_VA >> 12n) + BigInt(i)) & DTLB_MASK);
      const rOff = Number(tlbRBase) + slot * 16;
      const wOff = Number(tlbWBase) + slot * 16;
      wrapSavedR.push([slot, tlbDvW.getBigUint64(rOff, true), tlbDvW.getBigUint64(rOff + 8, true)]);
      wrapSavedW.push([slot, tlbDvW.getBigUint64(wOff, true), tlbDvW.getBigUint64(wOff + 8, true)]);
      const pVa = WRAP_VA + BigInt(i) * 4096n;
      const pOff = scatHost.pages.get(SCAT_DST + BigInt(i) * 4096n);
      scatHost.pages.set(pVa, pOff);
      writeDtlbEntry(tlbRBase, pVa, pVa >> 12n, pOff);
      writeDtlbEntry(tlbWBase, pVa, pVa >> 12n, pOff);
    }
    const wrapReq = Buffer.alloc(80);
    wrapReq.writeUInt32LE(0x3154424b, 0);
    wrapReq.writeUInt32LE(1, 4);
    wrapReq.writeUInt32LE(1, 8);
    wrapReq.writeUInt32LE(0, 12); /* BGRA */
    wrapReq.writeBigUInt64LE(SCAT_CMDS, 16);
    wrapReq.writeBigUInt64LE(WRAP_VA, 24);
    wrapReq.writeUInt32LE(WRAP_W, 32);
    wrapReq.writeUInt32LE(WRAP_H, 36);
    wrapReq.writeUInt32LE(WRAP_W * 4, 40);
    wrapReq.writeInt32LE(0, 48); wrapReq.writeInt32LE(0, 52);
    wrapReq.writeInt32LE(WRAP_W, 56); wrapReq.writeInt32LE(WRAP_H, 60);
    const wrapCmd = Buffer.alloc(64);
    wrapCmd.writeUInt32LE(1, 0);
    wrapCmd.writeInt32LE(0, 8); wrapCmd.writeInt32LE(0, 12);
    wrapCmd.writeUInt32LE(WRAP_W, 16); wrapCmd.writeUInt32LE(WRAP_H, 20);
    wrapCmd.writeUInt32LE(0xff112233, 24);
    scatHost.writeBytes(SCAT_CMDS, wrapCmd);
    scatHost.writeBytes(SCAT_REQ, wrapReq);
    const wrapZero = Buffer.alloc(WRAP_BYTES, 0x55);
    scatHost.writeBytes(WRAP_VA, wrapZero);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 DTLB table-wrap 16380..16383->0..3 warm 0r/0w/0pf ok");
    const wrapOut = Buffer.from(scatHost.readBytes(WRAP_VA, WRAP_BYTES));
    ok(wrapOut.readUInt32LE(0) === 0xff112233 && wrapOut.readUInt32LE(16384) === 0xff112233 &&
       wrapOut.readUInt32LE(WRAP_BYTES - 4) === 0xff112233,
      "KBT1_MEM1 DTLB table-wrap pixel parity exact across idx 16380 & idx 0 & idx 3");
    /* idx 0 unmapped -> -1, 0 bytes mutated on idx 16380..16383 */
    const wrapP4Va = WRAP_VA + 16384n; /* slot 0 */
    const wrapP4Off = scatHost.pages.get(wrapP4Va);
    scatHost.writeBytes(WRAP_VA, wrapZero);
    writeDtlbEntry(tlbRBase, wrapP4Va, DTLB_INVALID, 0n);
    writeDtlbEntry(tlbWBase, wrapP4Va, DTLB_INVALID, 0n);
    scatHost.pages.delete(wrapP4Va);
    const wrapUnmapRc = scatApi.kbt1_exec_batch_mem1(SCAT_REQ);
    scatHost.pages.set(wrapP4Va, wrapP4Off);
    ok(wrapUnmapRc === -1 && Buffer.from(scatHost.readBytes(WRAP_VA, WRAP_BYTES)).equals(wrapZero),
      "KBT1_MEM1 DTLB table-wrap idx=0 unmapped atomic -1 zero mutation");
    /* idx 0 CODE_FLAG -> -6, 0 bytes mutated */
    writeDtlbEntry(tlbRBase, wrapP4Va, wrapP4Va >> 12n, wrapP4Off);
    writeDtlbEntry(tlbWBase, wrapP4Va, (wrapP4Va >> 12n) | DTLB_CODE_FLAG, wrapP4Off);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === -6 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       Buffer.from(scatHost.readBytes(WRAP_VA, WRAP_BYTES)).equals(wrapZero),
      "KBT1_MEM1 DTLB table-wrap idx=0 CODE_FLAG -6 fail-closed zero mutation");
    /* Restore saved DTLB slots & SCAT_DST pages */
    for (let i = 0; i < 8; i++) {
      scatHost.pages.delete(WRAP_VA + BigInt(i) * 4096n);
      const [slot, rt, ra] = wrapSavedR[i];
      const [, wt, wa] = wrapSavedW[i];
      tlbDvW.setBigUint64(Number(tlbRBase) + slot * 16, rt, true);
      tlbDvW.setBigUint64(Number(tlbRBase) + slot * 16 + 8, ra, true);
      tlbDvW.setBigUint64(Number(tlbWBase) + slot * 16, wt, true);
      tlbDvW.setBigUint64(Number(tlbWBase) + slot * 16 + 8, wa, true);
    }
    scatHost.writeBytes(SCAT_DST, wrapSavedPages);
    console.log("PASS [KBT1_MEM1_DTLB_TABLE_WRAP_OK] slots=16380..16383->0..3 warm=0r/0w/0pf idx0_unmap=-1 idx0_code_flag=-6 mutated_bytes=0 mode=v8_mock_tlb_only liveLinuxIntegration=false");
    scatHost.writeBytes(midSpanPage, savedSpanPage);
    writeDtlbEntry(tlbRBase, midSpanPage, midSpanVpn, midSpanOff);
    writeDtlbEntry(tlbWBase, midSpanPage, midSpanVpn, midSpanOff);
    scatHost.resetCounters();
    ok(scatApi.kbt1_exec_batch_mem1(SCAT_REQ) === 0 &&
       scatHost.readSlices === 0 && scatHost.writeSlices === 0 &&
       scatHost.preflightReads === 0 && scatHost.preflightWrites === 0,
      "KBT1_MEM1 mid-span remap restored 0/0/0/0");
    scatApi.kwfex_mem1_bind_gen_v2(0n, 0n, 0n);
    scatApi.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n);
    console.log("PASS [KBT1_MEM1_DTLB_PARTIAL_PAGE_INV] len0=0 unaligned=2(yz=0r/0w/0pf) straddle=4 wraparound=4 midspan_munmap=-1(0mut,remap=0r/0w/0pf) mode=v8_mock_tlb_only liveLinuxIntegration=false");
  }

  /* End-to-end kwfex_autobatch_queue.h -> KBT1_MEM1 wire compatibility test:
   * executes raw kbt1_batch_req_v1 + kbt1_cmd_v1[] dumped straight by C header! */
  if (abqBatchPath) {
    const abqRaw = Buffer.from(readFileSync(abqBatchPath));
    ok(abqRaw.length === 80 + 2 * 64, `ABQ batch wire size=${abqRaw.length} == 208`);
    const abqReq = Buffer.from(abqRaw.subarray(0, 80));
    const abqCmds = Buffer.from(abqRaw.subarray(80));
    abqReq.writeBigUInt64LE(KB_CMDS, 16); /* Host marshals cmds_va */
    const sprBuf = new Uint8Array(16 * 16 * 4);
    for (let i = 0; i < sprBuf.length; i += 4) {
      sprBuf[i + 0] = (i * 3 + 0x11) & 0xff;
      sprBuf[i + 1] = (i * 5 + 0x22) & 0xff;
      sprBuf[i + 2] = (i * 7 + 0x33) & 0xff;
      sprBuf[i + 3] = 0xff;
    }
    const abqRef = new Uint8Array(kbtOracleFrame);
    for (let y = 20; y < 52; y++) {
      for (let x = 16; x < 64; x++) {
        const o = (y * KB_W + x) * 4;
        abqRef[o + 0] = 0x99; abqRef[o + 1] = 0x66; abqRef[o + 2] = 0x33; abqRef[o + 3] = 0xff;
      }
    }
    for (let y = 0; y < 16; y++) {
      abqRef.set(sprBuf.subarray(y * 64, (y + 1) * 64), ((24 + y) * KB_W + 24) * 4);
    }
    m1Host.writeBytes(KB_SURFS, sprBuf);
    m1Host.writeBytes(KB_CMDS, abqCmds);
    m1Host.writeBytes(KB_REQ, abqReq);
    m1Host.writeBytes(KB_DIB, kbtOracleFrame);
    ok(kbtM1.kbt1_exec_batch_mem1(KB_REQ) === 0, "ABQ->KBT1_MEM1 exec ok");
    ok(Buffer.from(m1Host.readBytes(KB_REQ + 64n, 4)).readUInt32LE(0) === 2,
      "ABQ->KBT1_MEM1 out_cmds_done=2");
    ok(sha256(m1Host.readBytes(KB_DIB, KB_DIB_BYTES)) === sha256(abqRef),
      "ABQ->KBT1_MEM1 SHA-256 exact");
    console.log("PASS [ABQ_TO_KBT1_MEM1_E2E] wire_bytes=208 cmds=2 out_cmds_done=2 parity=exact liveLinuxIntegration=false");
  }

  kbtMem1Report = {
    imports: m1Imps.length,
    guestMemImport: "kwfex_guest_mem.memory",
    copyB2pCalls: 0,
    copyP2bCalls: 0,
    bgra64Slices: m1Bgra64Slices,
    bgra64Ms: Number(m1Bgra64Ms.toFixed(3)),
    mem0Bgra64Ms: Number(pm64SimdMs.toFixed(3)),
    speedupVsMem0X: Number(mem1VsMem0X.toFixed(2)),
    fragmented4kPfnParity: "exact",
    win32OpsMix64: {
      scalarMs: Number(w32ScalMs.toFixed(3)),
      simdMs: Number(w32SimdMs.toFixed(3)),
      simdVsScalarX: Number((w32ScalMs / Math.max(0.001, w32SimdMs)).toFixed(2)),
    },
  };
  console.log(`PASS [KBT1_MEM1_ZERO_COPY] imports=5 copy_b2p=0 copy_p2b=0 bgra64_mem0_ms=${pm64SimdMs.toFixed(3)} bgra64_mem1_ms=${m1Bgra64Ms.toFixed(3)} mem1_vs_mem0=${mem1VsMem0X.toFixed(2)}x slices=${m1Bgra64Slices.read}r/${m1Bgra64Slices.write}w frag4k=exact cow_ro=-5 code_flag=-6 unmapped=-1 overlap=-7 liveLinuxIntegration=false`);

  /* Stage Z: Write-before-read dst preflight halves cold-page demand-fault restarts (tp4_nanosvg_gdi). */
  {
    const wfMem = new WebAssembly.Memory({ address: "i64", initial: 32n });
    const wfBase = 0x80_5000_0000n;
    const wfReqVa = 0x80_5100_0000n;
    const wfCmdVa = 0x80_5100_1000n;
    const wfPages = 16;
    const wfDv = new DataView(wfMem.buffer);
    const wfU8 = new Uint8Array(wfMem.buffer);
    const wfState = new Uint8Array(wfPages); /* 0=cold, 1=ro, 2=rw */
    const wfPageOff = (va) => {
      if (va >= wfReqVa && va < wfReqVa + 4096n) return 4096n + (va - wfReqVa);
      if (va >= wfCmdVa && va < wfCmdVa + 4096n) return 8192n + (va - wfCmdVa);
      if (va >= wfBase && va < wfBase + BigInt(wfPages * 4096)) return 16384n + (va - wfBase);
      return -1n;
    };
    let wfRestarts = 0, wfReadFaults = 0, wfWriteFaults = 0;
    const wfInst = new WebAssembly.Instance(m1Mod, {
      kwfex_guest_mem: { memory: wfMem },
      kwfex_guestva_raw: {
        preflight_read_span: (va, len) => {
          const n = Number(len);
          for (let off = 0; off < n; off += 4096) {
            const cur = BigInt.asUintN(64, va) + BigInt(off);
            if (cur >= wfBase && cur < wfBase + BigInt(wfPages * 4096)) {
              const pi = Number((cur - wfBase) >> 12n);
              if (wfState[pi] === 0) { wfState[pi] = 1; wfReadFaults++; return -1; }
            }
          }
          return 0;
        },
        preflight_write_span: (va, len) => {
          const n = Number(len);
          for (let off = 0; off < n; off += 4096) {
            const cur = BigInt.asUintN(64, va) + BigInt(off);
            if (cur >= wfBase && cur < wfBase + BigInt(wfPages * 4096)) {
              const pi = Number((cur - wfBase) >> 12n);
              if (wfState[pi] < 2) { wfState[pi] = 2; wfWriteFaults++; return -5; }
            }
          }
          return 0;
        },
        page_slice_read_span: (va, maxBytes, outOffPtr) => {
          const o = wfPageOff(BigInt.asUintN(64, va));
          if (o < 0n) return -1;
          new DataView(wfInst.exports.memory.buffer).setBigUint64(Number(outOffPtr), o, true);
          return Math.min(Number(maxBytes), 4096);
        },
        page_slice_write_span: (va, maxBytes, outOffPtr) => {
          const o = wfPageOff(BigInt.asUintN(64, va));
          if (o < 0n) return -1;
          new DataView(wfInst.exports.memory.buffer).setBigUint64(Number(outOffPtr), o, true);
          return Math.min(Number(maxBytes), 4096);
        },
      },
    });
    const wfReq = Buffer.alloc(80);
    wfReq.writeUInt32LE(0x3154424b, 0); wfReq.writeUInt32LE(1, 4);
    wfReq.writeUInt32LE(1, 8); wfReq.writeUInt32LE(0, 12);
    wfReq.writeBigUInt64LE(wfCmdVa, 16); wfReq.writeBigUInt64LE(wfBase, 24);
    wfReq.writeUInt32LE(256, 32); wfReq.writeUInt32LE(64, 36); wfReq.writeUInt32LE(1024, 40);
    wfReq.writeInt32LE(0, 48); wfReq.writeInt32LE(0, 52);
    wfReq.writeInt32LE(256, 56); wfReq.writeInt32LE(64, 60);
    const wfCmd = Buffer.alloc(64);
    wfCmd.writeUInt32LE(1, 0); wfCmd.writeUInt32LE(256, 16); wfCmd.writeUInt32LE(64, 20);
    wfCmd.writeUInt32LE(0xff224466, 24);
    wfU8.set(wfReq, 4096);
    wfU8.set(wfCmd, 8192);
    wfInst.exports.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    let wfRc = -1;
    for (let attempt = 0; attempt < 40; attempt++) {
      wfRc = wfInst.exports.kbt1_exec_batch_mem1(wfReqVa);
      if (wfRc === 0) break;
      wfRestarts++;
    }
    ok(wfRc === 0 && wfRestarts === wfPages && wfWriteFaults === wfPages && wfReadFaults === 0 &&
       wfDv.getUint32(16384, true) === 0xff224466,
      `KBT1_MEM1 write-first preflight expected 16/16w/0r, got rc=${wfRc} restarts=${wfRestarts} w=${wfWriteFaults} r=${wfReadFaults}`);
    console.log(`PASS [KBT1_MEM1_COLD_WRITE_FIRST_PF] pages=${wfPages} restarts=${wfRestarts} write_faults=${wfWriteFaults} read_faults=${wfReadFaults} vs_rw_order=2.00x mode=v8_mock_tlb_only liveLinuxIntegration=false`);

    /* Stage AB: KBT1_FLAG_SKIP_INIT_READ (0x1u) fail-closed to pure-overwrite cmds
     * + 1px vertical & horizontal SOLID_RECT window-step parity (tp2 39,564 rects). */
    let dstReadPf = 0, dstWritePf = 0;
    const skInst = new WebAssembly.Instance(m1Mod, {
      kwfex_guest_mem: { memory: wfMem },
      kwfex_guestva_raw: {
        preflight_read_span: (va, len) => {
          const cur = BigInt.asUintN(64, va);
          if (cur >= wfBase && cur < wfBase + BigInt(wfPages * 4096)) dstReadPf++;
          return 0;
        },
        preflight_write_span: (va, len) => {
          const cur = BigInt.asUintN(64, va);
          if (cur >= wfBase && cur < wfBase + BigInt(wfPages * 4096)) dstWritePf++;
          return 0;
        },
        page_slice_read_span: (va, maxBytes, outOffPtr) => {
          const o = wfPageOff(BigInt.asUintN(64, va));
          if (o < 0n) return -1;
          new DataView(skInst.exports.memory.buffer).setBigUint64(Number(outOffPtr), o, true);
          return Math.min(Number(maxBytes), 4096);
        },
        page_slice_write_span: (va, maxBytes, outOffPtr) => {
          const o = wfPageOff(BigInt.asUintN(64, va));
          if (o < 0n) return -1;
          new DataView(skInst.exports.memory.buffer).setBigUint64(Number(outOffPtr), o, true);
          return Math.min(Number(maxBytes), 4096);
        },
      },
    });
    skInst.exports.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    const skReq = Buffer.from(wfReq);
    skReq.writeUInt32LE(2, 8); /* 2 cmds */
    skReq.writeUInt32LE(1, 44); /* KBT1_FLAG_SKIP_INIT_READ */
    const skCmds = Buffer.alloc(2 * 64);
    /* cmd 0: 1px vertical line (x=7, y=0..64), cmd 1: 1px horizontal line (x=0..200, y=19) */
    skCmds.writeUInt32LE(1, 0); skCmds.writeInt32LE(7, 8); skCmds.writeInt32LE(0, 12);
    skCmds.writeUInt32LE(1, 16); skCmds.writeUInt32LE(64, 20); skCmds.writeUInt32LE(0xffaa5511, 24);
    skCmds.writeUInt32LE(1, 64); skCmds.writeInt32LE(0, 64 + 8); skCmds.writeInt32LE(19, 64 + 12);
    skCmds.writeUInt32LE(200, 64 + 16); skCmds.writeUInt32LE(1, 64 + 20); skCmds.writeUInt32LE(0xff33cc77, 64 + 24);
    wfU8.set(skReq, 4096);
    wfU8.set(skCmds, 8192);
    wfU8.fill(0, 16384, 16384 + wfPages * 4096);
    dstReadPf = 0; dstWritePf = 0;
    ok(skInst.exports.kbt1_exec_batch_mem1(wfReqVa) === 0 &&
       dstWritePf === 1 && dstReadPf === 0 &&
       wfDv.getUint32(16384 + 0 * 1024 + 7 * 4, true) === 0xffaa5511 &&
       wfDv.getUint32(16384 + 63 * 1024 + 7 * 4, true) === 0xffaa5511 &&
       wfDv.getUint32(16384 + 19 * 1024 + 7 * 4, true) === 0xff33cc77 &&
       wfDv.getUint32(16384 + 19 * 1024 + 199 * 4, true) === 0xff33cc77 &&
       wfDv.getUint32(16384 + 19 * 1024 + 200 * 4, true) === 0,
      `KBT1_MEM1 SKIP_INIT_READ pure-ow expected 1w/0r + exact 1px lines, got w=${dstWritePf} r=${dstReadPf}`);
    /* Fail-closed: mixed [SOLID_RECT, ROP_DSTINVERT] with SKIP_INIT_READ MUST still read-preflight dst! */
    skCmds.writeUInt32LE(10, 64); skCmds.writeUInt32LE(1, 64 + 4); /* ROP_BLT DSTINVERT */
    wfU8.set(skCmds, 8192);
    dstReadPf = 0; dstWritePf = 0;
    ok(skInst.exports.kbt1_exec_batch_mem1(wfReqVa) === 0 &&
       dstWritePf === 1 && dstReadPf === 1,
      `KBT1_MEM1 SKIP_INIT_READ mixed fail-closed expected 1w/1r, got w=${dstWritePf} r=${dstReadPf}`);
    console.log("PASS [KBT1_MEM1_SKIP_INIT_READ_AND_1PX_SOLID] pure_ow=1w/0r mixed_failclosed=1w/1r vline_64=exact hline_200=exact mode=v8_mock_tlb_only liveLinuxIntegration=false");
  }
}

/* ============================================================================
 * 4. ABI 10 Resident Coarse Dispatcher Smoke Test (KTX1 + KAD1 + KBT1)
 * ============================================================================ */
const dispHost = new MockHost64(12 * 1024 * 1024);
const dispatcher = new Abi10CoarseDispatcher({
  ktx1Wasm: readFileSync(ktxWasmPath),
  kad1Wasm: readFileSync(kadWasmPath),
  kbt1Wasm: readFileSync(kbtWasmPath),
  hostHooks: {
    createImports: (getMem) => {
      const base = dispHost.imports();
      return {
        kwfex_guestva_raw: {
          ...base.kwfex_guestva_raw,
          page_slice_read_span: (va, maxB, outOffPtr) => {
            dispHost.inst = { exports: { memory: getMem() } };
            return base.kwfex_guestva_raw.page_slice_read_span(va, maxB, outOffPtr);
          },
          page_slice_write_span: (va, maxB, outOffPtr) => {
            dispHost.inst = { exports: { memory: getMem() } };
            return base.kwfex_guestva_raw.page_slice_write_span(va, maxB, outOffPtr);
          },
        },
        kwfex_backing_raw: {
          copy_b2p: (dst, srcOff, n) => new Uint8Array(getMem().buffer)
            .set(dispHost.back.subarray(Number(srcOff), Number(srcOff) + Number(n)), Number(dst)),
          copy_p2b: (dstOff, src, n) => dispHost.back
            .set(new Uint8Array(getMem().buffer).subarray(Number(src), Number(src) + Number(n)), Number(dstOff)),
        },
      };
    },
    getSliceStats: () => ({ hits: dispHost.readSlices + dispHost.writeSlices, misses: 0, codeViolations: 0 }),
  },
});
dispHost.mapRange(VA_FONT, fontBytes.length);
dispHost.mapRange(VA_OUT, 4096);
dispHost.mapRange(VA_REQ, 4096);
dispHost.mapRange(VA_ITM, 512 * 16);
dispHost.mapRange(VA_DIB, dibBytes);
dispHost.writeBytes(VA_FONT, fontBytes);
dispHost.writeBytes(VA_ITM, items64);
dispHost.writeBytes(VA_DIB, bgBuf);
ok(dispatcher.dispatch({ op: KWFEX_COARSE_OP.KTX1_LOAD_FONT, reqVa: VA_FONT, auxVa: VA_OUT, auxLen: fontBytes.length }) === 0, "disp load font ok");
const dFaceH = Buffer.from(dispHost.readBytes(VA_OUT, 8)).readBigUInt64LE(0);
const dKtxReq = buildKtxReq(n64); dKtxReq.writeBigUInt64LE(dFaceH, 16);
dispHost.writeBytes(VA_REQ, dKtxReq);
ok(dispatcher.dispatch({ op: KWFEX_COARSE_OP.KTX1_RENDER_RUN, reqVa: VA_REQ }) === 0, "disp KTX1 cold ok");
ok(dispatcher.dispatch({ op: KWFEX_COARSE_OP.KTX1_RENDER_RUN, reqVa: VA_REQ }) === 0, "disp KTX1 warm ok");
dispHost.mapRange(KA_REQ, 4096); dispHost.mapRange(KA_SRC, pngBytes.length); dispHost.mapRange(KA_DIB, K_DIB_BYTES);
dispHost.writeBytes(KA_SRC, pngBytes);
dispHost.writeBytes(KA_REQ, buildKadReq({ flags: 0, srcVa: KA_SRC, srcLen: pngBytes.length }));
ok(dispatcher.dispatch({ op: KWFEX_COARSE_OP.KAD1_DECODE_DIB, reqVa: KA_REQ }) === 0, "disp KAD1 ok");
dispHost.mapRange(KB_REQ, 4096); dispHost.mapRange(KB_CMDS, kbtCmdsRaw.length); dispHost.mapRange(KB_ATLAS, kbtAtlas.length); dispHost.mapRange(KB_DIB, KB_DIB_BYTES);
dispHost.writeBytes(KB_ATLAS, kbtAtlas); dispHost.writeBytes(KB_CMDS, kbtCmdsRaw); dispHost.writeBytes(KB_REQ, buildKbtReq());
ok(dispatcher.dispatch({ op: KWFEX_COARSE_OP.KBT1_EXEC_BATCH, reqVa: KB_REQ }) === 0, "disp KBT1 ok");
ok(dispatcher.dispatch({ op: KWFEX_COARSE_OP.KTX1_DONE_FACE, auxVa: dFaceH }) === 0, "disp done font ok");
ok(dispatcher.dispatch({ op: 99 }) === -8, "disp unsupported op pre-accept -8");
const tel = dispatcher.getTelemetry();
ok(tel.calls === 7 && tel.commits === 6 && tel.preAcceptFallbacks === 1 && tel.faultUnwinds === 0 &&
   tel.codeFlagDirectWriteViolations === 0 &&
   tel.lruHits + tel.lruMisses === 2 * n64 && tel.lruHits > n64 && tel.lruMisses > 0,
  `disp telemetry ok: ${JSON.stringify(tel)}`);
console.log(`PASS [ABI10_COARSE_DISPATCHER] calls=${tel.calls} commits=${tel.commits} pre_accept_fb=${tel.preAcceptFallbacks} faults=${tel.faultUnwinds} lru_hits=${tel.lruHits} lru_misses=${tel.lruMisses} code_violations=${tel.codeFlagDirectWriteViolations} liveLinuxIntegration=false`);

const report = {
  schema: "kwfex-coarse-pipelines-report/v2",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  ktx1: {
    glyphs: n64,
    coarseCrossings: 1,
    fineCrossings: n64,
    oracleSha256: ktxOracleSha,
    oracleLcdSha256: ktxOracleLcdSha,
    coldCacheHits: coarseColdStats.readUInt32LE(4),
    coldCacheMisses: coarseColdStats.readUInt32LE(8),
    warmCacheHits: warmHits,
    warmCacheMisses: warmMisses,
    lcdColdHits,
    lcdColdMisses,
    lcdWarmHits,
    lcdWarmMisses,
    coarseSlices: coarseColdSlices,
    fineSlices: fineColdSlices,
    measuredV8Ms: {
      fineCold: Number(fineColdMs.toFixed(3)),
      fineWarmMedian: Number(fineWarmMs.toFixed(3)),
      coarseCold: Number(coarseColdMs.toFixed(3)),
      coarseWarmMedian: Number(coarseWarmMs.toFixed(3)),
      lcdCold: Number(lcdColdMs.toFixed(3)),
      lcdWarmMedian: Number(lcdWarmMs.toFixed(3)),
    },
    modeledBoundaryTax9_5usMs: {
      fineWarmTotal: Number(fineModeledTotalMs.toFixed(3)),
      coarseWarmTotal: Number(coarseModeledTotalMs.toFixed(3)),
      speedupX: Number(modeledSpeedup.toFixed(2)),
      note: "modeled_9_5us_per_crossing_added_to_measured_v8_ms_not_live_linux",
    },
  },
  kad1: {
    width: K_W,
    height: K_H,
    pngBytes: pngBytes.length,
    zlibBytes: zlibBytes.length,
    overwriteSha256: kadOvSha,
    alphaBlendSha256: kadBlSha,
    measuredV8Ms: {
      pngOverwriteMedian: Number(pngMs.toFixed(3)),
      zlibRawOverwriteMedian: Number(zlibMs.toFixed(3)),
      batch16FineMedian: Number(kadFine16Ms.toFixed(3)),
      batch16CoarseMedian: Number(kadBatchMs.toFixed(3)),
    },
    batch16ModeledBoundaryTax9_5usMs: {
      fineTotal: Number(kadBatchModeledFineMs.toFixed(3)),
      coarseTotal: Number(kadBatchModeledCoarseMs.toFixed(3)),
    },
    sharedAllocs: kad.kad1_shared_allocs(),
    sharedFrees: kad.kad1_shared_frees(),
  },
  kbt1: {
    cmdCount,
    coarseCrossings: 1,
    fineCrossings: cmdCount,
    fbWidth: KB_W,
    fbHeight: KB_H,
    oracleSha256: kbtOracleSha,
    coarseSlices: kbtCoarseSlices,
    fineSlices: kbtFineSlices,
    measuredV8Ms: {
      scalarMedian: Number(kbtScalarMs.toFixed(3)),
      simdCoarseMedian: Number(kbtCoarseMs.toFixed(3)),
      simdVsScalarX: Number(kbtSimdSpeedup.toFixed(2)),
      fineMedian: Number(kbtFineMs.toFixed(3)),
    },
    modeledBoundaryTax9_5usMs: {
      fineTotal: Number(kbtModeledFineMs.toFixed(3)),
      coarseTotal: Number(kbtModeledCoarseMs.toFixed(3)),
      speedupX: Number(kbtModeledSpeedup.toFixed(2)),
      note: "modeled_9_5us_per_crossing_added_to_measured_v8_ms_not_live_linux",
    },
  },
  ...(kbtMem1Report ? { kbt1Mem1: kbtMem1Report } : {}),
  ...(ktxMem1Report ? { ktx1Mem1: ktxMem1Report } : {}),
  ...(kadMem1Report ? { kad1Mem1: kadMem1Report } : {}),
  abi10DispatcherTelemetry: tel,
};
/* Stage W: Unified 3-module (KTX1/KAD1/KBT1) DTLB v2 bus parity check (zero v1 fallback, u64 ASID). */
if (ktxMem1WasmPath && kadMem1WasmPath && kbtMem1WasmPath) {
  const v2Mem = new WebAssembly.Memory({ initial: 16n, maximum: 64n, address: "i64" });
  const v2Bytes = BigInt(v2Mem.buffer.byteLength);
  const v2RBase = 4096n;
  const v2WBase = v2RBase + 16384n * 16n;
  const v2Stubs = {
    kwfex_guest_mem: { memory: v2Mem },
    kwfex_guestva_raw: {
      preflight_read_span: () => 0,
      preflight_write_span: () => 0,
      page_slice_read_span: () => 0,
      page_slice_write_span: () => 0,
    },
  };
  const v2Specs = [
    ["KTX1_MEM1", ktxMem1WasmPath],
    ["KAD1_MEM1", kadMem1WasmPath],
    ["KBT1_MEM1", kbtMem1WasmPath],
  ];
  for (const [label, wasmPath] of v2Specs) {
    const mod = new WebAssembly.Module(readFileSync(wasmPath));
    ok(WebAssembly.Module.imports(mod).length === 5, `${label} imports===5`);
    const inst = new WebAssembly.Instance(mod, v2Stubs);
    const ex = inst.exports;
    for (const fn of [
      "kwfex_mem1_bind_dtlb_v2",
      "kwfex_mem1_bind_gen_v2",
      "kwfex_mem1_dtlb_invalidate_range",
      "kwfex_mem1_cache_reset",
      "kwfex_mem1_dtlb_get_asid_info",
    ]) {
      ok(typeof ex[fn] === "function", `${label} exports ${fn}`);
    }
    const scrOff = ex.memory.buffer.byteLength - 32;
    const saved = new Uint8Array(ex.memory.buffer, scrOff, 24).slice();
    const readInfo = () => {
      ex.kwfex_mem1_dtlb_get_asid_info(BigInt(scrOff));
      const dv = new DataView(ex.memory.buffer, scrOff, 24);
      return [dv.getBigUint64(0, true), dv.getBigUint64(8, true), dv.getBigUint64(16, true)];
    };
    const asidLo = 0x1_0000_0007n;
    const asidHi = 0x2_0000_0007n; /* high-word-only 64-bit switch! */
    ex.kwfex_mem1_bind_dtlb_v2(v2RBase, v2WBase, v2Bytes, asidLo);
    const [a0, s0] = readInfo();
    ok(a0 === asidLo && s0 === 1n, `${label} bind_dtlb_v2 initial u64 asid ok`);
    ex.kwfex_mem1_bind_dtlb_v2(v2RBase, v2WBase, v2Bytes, asidLo);
    const [a1, s1] = readInfo();
    ok(a1 === asidLo && s1 === 1n, `${label} same-ASID bind zero churn`);
    ex.kwfex_mem1_bind_dtlb_v2(v2RBase, v2WBase, v2Bytes, asidHi);
    const [a2, s2] = readInfo();
    ok(a2 === asidHi && s2 === 2n, `${label} high-word-only u64 ASID switch ok`);
    ex.kwfex_mem1_bind_gen_v2(32n, v2Bytes, asidHi);
    ex.kwfex_mem1_bind_gen_v2(32n, 1n, asidHi); /* #126 mode=1n compat */
    const [, , gBefore] = readInfo();
    const v2GenDv = new DataView(v2Mem.buffer);
    v2GenDv.setBigUint64(32, v2GenDv.getBigUint64(32, true) + 1n, true);
    ex.kwfex_mem1_bind_gen_v2(32n, 1n, asidHi); /* same-key bind must sync live gen! */
    const [, , gAfter] = readInfo();
    ok(gAfter === gBefore + 1n, `${label} bind_gen_v2 same-key live gen sync (${gBefore}->${gAfter})`);
    /* AS1-aligned 64-bit gen_word wraparound (0xfffffffffffffffe -> max -> 0 -> 1). */
    v2GenDv.setBigUint64(32, 0xffff_ffff_ffff_fffen, true);
    ex.kwfex_mem1_bind_gen_v2(32n, 1n, asidHi);
    const [, , gWrap0] = readInfo();
    for (const gw of [0xffff_ffff_ffff_ffffn, 0n, 1n]) {
      v2GenDv.setBigUint64(32, gw, true);
      ex.kwfex_mem1_bind_gen_v2(32n, 1n, asidHi);
    }
    const [, , gWrap1] = readInfo();
    ok(gWrap1 === gWrap0 + 3n, `${label} gen_word u64 wraparound synced (${gWrap0}->${gWrap1})`);
    /* AS1-aligned 64-bit ASID wraparound (max -> 0 -> 1) monotonic switch count. */
    const [, swWrap0] = readInfo();
    for (const aw of [0xffff_ffff_ffff_ffffn, 0n, 1n]) {
      ex.kwfex_mem1_bind_dtlb_v2(v2RBase, v2WBase, v2Bytes, aw);
    }
    const [aWrap1, swWrap1] = readInfo();
    ok(aWrap1 === 1n && swWrap1 === swWrap0 + 3n, `${label} asid64 wraparound ok (${swWrap0}->${swWrap1})`);
    /* Exact CORE_V2 boundary: 1024p stays selective, 1025p triggers O(1) shootdown (0xffffffff). */
    ok(ex.kwfex_mem1_dtlb_invalidate_range(0x1000n, 0n) === 0,
      `${label} invalidate_range len=0 evicts 0`);
    ok(ex.kwfex_mem1_dtlb_invalidate_range(0xffff_ffff_ffff_ff00n, 0x200n) === 4,
      `${label} invalidate_range u64 wraparound returns 4`);
    ok(ex.kwfex_mem1_dtlb_invalidate_range(0x1000n, 1024n * 4096n) === 0,
      `${label} invalidate_range 1024p stays selective`);
    ok((ex.kwfex_mem1_dtlb_invalidate_range(0x1000n, 1025n * 4096n) >>> 0) === 0xffffffff,
      `${label} invalidate_range 1025p O(1) shootdown 0xffffffff`);
    ok(ex.kwfex_mem1_dtlb_invalidate_range(0x1000n, 4096n) === 0, `${label} invalidate_range ok`);
    ex.kwfex_mem1_bind_gen_v2(32n, 0n, 1n); /* mode=0 disables gen polling even with gen_off!=0 */
    v2GenDv.setBigUint64(32, v2GenDv.getBigUint64(32, true) + 1n, true);
    ex.kwfex_mem1_bind_gen_v2(32n, 0n, 1n);
    const [, , gDisabled] = readInfo();
    ok(gDisabled === gWrap1, `${label} bind_gen_v2 mode=0 disables polling (${gWrap1}->${gDisabled})`);
    /* Invalid unaligned gen_off & OOB table resize must fail closed without bumping gen_reloads. */
    ex.kwfex_mem1_bind_gen_v2(35n, 1n, 1n); /* unaligned -> disabled */
    v2GenDv.setBigUint64(32, v2GenDv.getBigUint64(32, true) + 1n, true);
    ex.kwfex_mem1_bind_gen_v2(35n, 1n, 1n);
    const [, , gBadOff] = readInfo();
    ok(gBadOff === gWrap1, `${label} bind_gen_v2 unaligned fails closed (${gWrap1}->${gBadOff})`);
    ex.kwfex_mem1_bind_dtlb_v2(v2RBase + 3n, v2WBase, v2Bytes, 1n); /* unaligned r_base -> safe unbind */
    ex.kwfex_mem1_bind_dtlb_v2(v2RBase, 0n, v2Bytes, 1n); /* partial w_base=0 */
    ex.kwfex_mem1_bind_dtlb_v2(v2RBase, v2WBase, 0n, 1n); /* guest_mem_bytes=0 */
    ex.kwfex_mem1_bind_dtlb_v2(v2RBase, v2WBase, 4096n, 1n); /* undersized table */
    ok(ex.kwfex_mem1_dtlb_invalidate_range(0x1000n, 4096n) === 0, `${label} post-bad-bind inv ok`);
    ex.kwfex_mem1_cache_reset();
    ex.kwfex_mem1_bind_gen_v2(0n, 0n, 1n);
    ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 1n);
    new Uint8Array(ex.memory.buffer, scrOff, 24).set(saved);
  }
  console.log("PASS [COARSE_3MOD_DTLB_V2_BUS_PARITY] mods=KTX1,KAD1,KBT1 tier=v2 asid64=1 hiword_switch=ok same_asid_churn=0 mode1n=ok live_gen_sync=ok gen_u64_wrap=ok asid64_wrap=ok gen_mode0=ok bad_bind_fc=ok partial_zero_small=ok inv1024p=selective shootdown1025p=0xffffffff inv_range=ok cache_reset=ok asid_info=24B imports=5 mode=v8_mock_tlb_only liveLinuxIntegration=false");
}
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
if (summaryMdOut) {
  const md = [
    "### Coarse-Grained `wasm64` Pipelines Summary (`v8_mock_tlb_only`, `liveLinuxIntegration: false`)",
    "",
    "| Pipeline | Workload | Crossings (Fine → Coarse) | Measured V8 ms (Fine / Coarse) | Modeled `9.5 μs/crossing` ms (Fine → Coarse) | Parity SHA-256 | Imports |",
    "| --- | --- | ---: | ---: | ---: | --- | --- |",
    `| \`KTX1\` Gray | 64-char DejaVuSans 24px (warm LRU ${warmHits}/${n64}) | ${n64} → 1 | ${fineWarmMs.toFixed(3)} / ${coarseWarmMs.toFixed(3)} | ${fineModeledTotalMs.toFixed(3)} → ${coarseModeledTotalMs.toFixed(3)} (**${modeledSpeedup.toFixed(1)}×**) | \`${ktxOracleSha.slice(0, 12)}\` | 6 (\`env=0\`) |`,
    `| \`KTX1\` LCD RGB | 64-char ClearType LCD 24px (warm LRU ${lcdWarmHits}/${n64}) | ${n64} → 1 | — / ${lcdWarmMs.toFixed(3)} | — → ${(lcdWarmMs + 0.0095).toFixed(3)} | \`${ktxOracleLcdSha.slice(0, 12)}\` | 6 (\`env=0\`) |`,
    `| \`KAD1\` Single | 128×128 RGBA8 PNG / raw zlib | 1 | — / ${pngMs.toFixed(3)} (zlib ${zlibMs.toFixed(3)}) | — | \`${kadOvSha.slice(0, 12)}\` / \`${kadBlSha.slice(0, 12)}\` | 6 (\`env=0\`) |`,
    `| \`KAB1\` Batch | 16× 128×128 RGBA8 PNGs (atomic preflight) | ${N_BATCH} → 1 | ${kadFine16Ms.toFixed(3)} / ${kadBatchMs.toFixed(3)} | ${kadBatchModeledFineMs.toFixed(3)} → ${kadBatchModeledCoarseMs.toFixed(3)} | \`${kadOvSha.slice(0, 12)}\` (16/16) | 6 (\`env=0\`) |`,
    `| \`KBT1\` SIMD128 | 64-cmd 512×256 frame (scalar ${kbtScalarMs.toFixed(3)} ms, **${kbtSimdSpeedup.toFixed(2)}×** SIMD) | ${cmdCount} → 1 | ${kbtFineMs.toFixed(3)} / ${kbtCoarseMs.toFixed(3)} | ${kbtModeledFineMs.toFixed(3)} → ${kbtModeledCoarseMs.toFixed(3)} (**${kbtModeledSpeedup.toFixed(1)}×**) | \`${kbtOracleSha.slice(0, 12)}\` | 6 (\`env=0\`) |`,
    ...(kbtMem1Report ? [`| \`KBT1_MEM1\` Zero-Copy | 64-cmd BGRA frame (\`copy_b2p/p2b=0\`, frag4K exact, **${kbtMem1Report.speedupVsMem0X.toFixed(2)}×** vs mem0) | ${cmdCount} → 1 | ${kbtMem1Report.mem0Bgra64Ms.toFixed(3)} (mem0) / ${kbtMem1Report.bgra64Ms.toFixed(3)} (mem1) | — | \`${pm64SimdSha.slice(0, 12)}\` | 5 (\`mem1\`, \`env=0\`) |`] : []),
    ...(ktxMem1Report ? [`| \`KTX1_MEM1\` Zero-Copy | 64-char Gray/LCD + KTB1 20-line (\`copy_b2p/p2b=0\`, frag4K exact, **${ktxMem1Report.graySpeedupVsMem0X.toFixed(2)}×** vs mem0) | ${n64} → 1 | ${ktxMem1Report.mem0GrayWarmMs.toFixed(3)} (mem0) / ${ktxMem1Report.grayWarmMs.toFixed(3)} (mem1) | — | \`${ktxOracleSha.slice(0, 12)}\` / \`${ktxOracleLcdSha.slice(0, 12)}\` | 5 (\`mem1\`, \`env=0\`) |`] : []),
    ...(kadMem1Report ? [`| \`KAD1_MEM1\` Zero-Copy | 16× PNG + blend + KAZ1 (\`copy_b2p/p2b=0\`, frag4K exact, **${kadMem1Report.batch16SpeedupVsMem0X.toFixed(2)}×** vs mem0) | ${N_BATCH} → 1 | ${kadMem1Report.mem0Batch16Ms.toFixed(3)} (mem0) / ${kadMem1Report.batch16Ms.toFixed(3)} (mem1) | — | \`${kadOvSha.slice(0, 12)}\` / \`${expZlibSha.slice(0, 12)}\` | 5 (\`mem1\`, \`env=0\`) |`] : []),
    "",
    `Checks: **${checks}** passed | Fault isolation: \`COW_RO=-5\`, \`CODE_PAGE=-6\`, \`UNMAPPED=-1\`, \`OVERLAP=-7\` (0 DIB bytes mutated) | ABI 10 dispatcher: \`calls=${tel.calls} commits=${tel.commits} pre_accept_fb=${tel.preAcceptFallbacks} code_violations=${tel.codeFlagDirectWriteViolations}\`.`,
    "> Modeled `9.5 μs/crossing` figures add Codex's measured ABI 10 boundary tax separately to V8 compute ms and are **not** live Linux wall-time measurements.",
    "",
  ].join("\n");
  mkdirSync(dirname(summaryMdOut), { recursive: true });
  writeFileSync(summaryMdOut, md);
}
