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

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const ktxWasmPath = opt("--ktx-w64");
const ktxFontPath = opt("--font");
const ktxOracleBgraPath = opt("--ktx-oracle-bgra");
const ktxOracleMetaPath = opt("--ktx-oracle-meta");
const kadWasmPath = opt("--kad-w64");
const kadPngPath = opt("--kad-png");
const kadZlibPath = opt("--kad-zlib");
const kadOracleOvPath = opt("--kad-oracle-ov");
const kadOracleBlPath = opt("--kad-oracle-bl");
const reportOut = opt("--report");

assert.ok(ktxWasmPath && ktxFontPath && ktxOracleBgraPath && ktxOracleMetaPath &&
  kadWasmPath && kadPngPath && kadZlibPath && kadOracleOvPath && kadOracleBlPath,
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
    this.inst = null;
  }
  resetCounters() { this.readSlices = 0; this.writeSlices = 0; }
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
        preflight_read_span: (va, len) => this.checkRead(va, len),
        preflight_write_span: (va, len) => this.checkWrite(va, len),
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
const ktxHost = new MockHost64();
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

const buildKtxReq = (count) => {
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

ok(ktx.ktx1_done_face(faceH) === 0, "KTX1 done_face ok");
ok(ktx.ktx1_render_text_run(VA_REQ) === -2, "KTX1 post-free UAF rejected -2");

console.log(`PASS [KTX1_COARSE_TEXT_RUN] glyphs=${n64} crossings_coarse=1 crossings_fine=${n64} cold_misses=${coarseColdStats.readUInt32LE(8)} cold_hits=${coarseColdStats.readUInt32LE(4)} warm_hits=${warmHits}/${n64} p256_hits=256/256 sha=${ktxOracleSha.slice(0, 12)} slices_coarse=${coarseColdSlices.read}r/${coarseColdSlices.write}w slices_fine=${fineColdSlices.read}r/${fineColdSlices.write}w v8_fine_warm_ms=${fineWarmMs.toFixed(3)} v8_coarse_warm_ms=${coarseWarmMs.toFixed(3)} modeled_9.5us_fine_ms=${fineModeledTotalMs.toFixed(3)} modeled_9.5us_coarse_ms=${coarseModeledTotalMs.toFixed(3)} modeled_speedup=${modeledSpeedup.toFixed(1)}x cow_ro=-5 code_flag=-6 unmapped=-1 liveLinuxIntegration=false`);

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

console.log(`PASS [KAD1_COARSE_ASSET_DECODE] img=${K_W}x${K_H} png=${pngBytes.length}B zlib=${zlibBytes.length}B png_ov_sha=${kadOvSha.slice(0, 12)} png_bl_sha=${kadBlSha.slice(0, 12)} v8_png_ms=${pngMs.toFixed(3)} v8_zlib_ms=${zlibMs.toFixed(3)} shared_allocs=${kad.kad1_shared_allocs()} shared_frees=${kad.kad1_shared_frees()} cow_ro=-5 code_flag=-6 unmapped=-1 overlap=-7 checks=${checks} liveLinuxIntegration=false`);

const report = {
  schema: "kwfex-coarse-pipelines-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  ktx1: {
    glyphs: n64,
    coarseCrossings: 1,
    fineCrossings: n64,
    oracleSha256: ktxOracleSha,
    coldCacheHits: coarseColdStats.readUInt32LE(4),
    coldCacheMisses: coarseColdStats.readUInt32LE(8),
    warmCacheHits: warmHits,
    warmCacheMisses: warmMisses,
    coarseSlices: coarseColdSlices,
    fineSlices: fineColdSlices,
    measuredV8Ms: {
      fineCold: Number(fineColdMs.toFixed(3)),
      fineWarmMedian: Number(fineWarmMs.toFixed(3)),
      coarseCold: Number(coarseColdMs.toFixed(3)),
      coarseWarmMedian: Number(coarseWarmMs.toFixed(3)),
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
    },
    sharedAllocs: kad.kad1_shared_allocs(),
    sharedFrees: kad.kad1_shared_frees(),
  },
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
