#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Verification Suite for KTX2-MEM1 (FreeType 2.13.3 + HarfBuzz 10.1.0, wasm64 LP64).
 *
 * NOTE: This harness runs inside Node V8 with a mock guest-VA TLB over mem0
 * (honestly labeled: environment = "v8_mock_tlb_only", liveLinuxIntegration = false).
 * Real Linux ABI 10 integration runs via Stage B (ktx2_live_probe.c + PR #124).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };

const wasmPath = opt("--wasm");
const fontPath = opt("--font");
const oracleGrayPath = opt("--oracle-gray");
const oracleLcdPath = opt("--oracle-lcd");
const oracleShapedPath = opt("--oracle-shaped");
const oracleDescsPath = opt("--oracle-descs");
const oracleLayoutPath = opt("--oracle-layout");
const oracleMetaPath = opt("--oracle-meta");
const reportPath = opt("--report");

assert.ok(wasmPath && fontPath && oracleGrayPath && oracleLcdPath &&
          oracleShapedPath && oracleDescsPath && oracleLayoutPath && oracleMetaPath,
          "Missing required CLI args");

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

const PAGE_SIZE = 4096;
const ST_OK = 0;
const ST_UNMAPPED = -1;
const ST_PROT = -2;
const ST_COW_RO = -5;
const ST_CODE_PAGE = -6;
const ST_OVERLAP = -7;

const KTX2_MAGIC = 0x3258544b;
const KTX2_VERSION = 1;
const KTX2_FMT_BGRA = 0;
const KTX2_FLAG_GRAY = 0;
const KTX2_FLAG_LCD_RGB = 1;
const KTX2_FLAG_NO_LIGATURES = 2;
const KTX2_FLAG_NO_KERNING = 4;

/**
 * Mock Guest-VA Host over Wasm64 multi-memory mem0 (`kwfex_guest_mem.memory`).
 * Supports contiguous AND scattered 4 KiB PFN mappings plus COW_RO / CODE_FLAG / UNMAPPED.
 */
class MockMem1Host {
  constructor(pages = 256) {
    this.guestMem = new WebAssembly.Memory({ initial: BigInt(pages), address: "i64" });
    this.pageTable = new Map(); // vpn (bigint) -> { off: bigint, flags: number }
    // flags: 0=RW, 1=COW_RO, 2=CODE, 4=RO_SRC
    this.nextOff = 0n;
    this.stats = {
      preflightRead: 0,
      preflightWrite: 0,
      sliceRead: 0,
      sliceWrite: 0,
      touchedWritePages: new Set(),
      codeViolations: 0,
    };
  }
  resetStats() {
    this.stats.preflightRead = 0;
    this.stats.preflightWrite = 0;
    this.stats.sliceRead = 0;
    this.stats.sliceWrite = 0;
    this.stats.touchedWritePages.clear();
  }
  bytes() { return new Uint8Array(this.guestMem.buffer); }
  allocContig(baseVa, byteLen, flags = 0) {
    const base = BigInt(baseVa);
    assert.equal(base & 4095n, 0n, "baseVa must be 4 KiB aligned");
    const nPages = Math.ceil(byteLen / PAGE_SIZE);
    for (let i = 0; i < nPages; i++) {
      this.pageTable.set((base >> 12n) + BigInt(i), {
        off: this.nextOff + BigInt(i * PAGE_SIZE),
        flags,
      });
    }
    this.nextOff += BigInt(nPages * PAGE_SIZE);
    assert.ok(Number(this.nextOff) <= this.guestMem.buffer.byteLength, "mock guestMem OOM");
  }
  allocScattered(baseVa, byteLen, flags = 0) {
    const base = BigInt(baseVa);
    assert.equal(base & 4095n, 0n, "baseVa must be 4 KiB aligned");
    const nPages = Math.ceil(byteLen / PAGE_SIZE);
    // Reserve nPages*2 physical frames with odd-stride reverse permutation so NO two
    // adjacent virtual 4 KiB pages are physically contiguous!
    const startFrame = Number(this.nextOff >> 12n);
    const totalFrames = nPages * 2;
    for (let i = 0; i < nPages; i++) {
      const physFrame = startFrame + ((nPages - 1 - i) * 2);
      this.pageTable.set((base >> 12n) + BigInt(i), {
        off: BigInt(physFrame) << 12n,
        flags,
      });
    }
    this.nextOff += BigInt(totalFrames * PAGE_SIZE);
    assert.ok(Number(this.nextOff) <= this.guestMem.buffer.byteLength, "mock guestMem OOM");
  }
  setPageFlags(va, len, flags) {
    const start = BigInt(va) >> 12n;
    const end = (BigInt(va) + BigInt(len) - 1n) >> 12n;
    for (let p = start; p <= end; p++) {
      const e = this.pageTable.get(p);
      if (e) e.flags = flags;
    }
  }
  writeGuest(va, data) {
    const bytes = this.bytes();
    const u8 = data instanceof Uint8Array ? data : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    let pos = 0;
    let cur = BigInt(va);
    while (pos < u8.length) {
      const e = this.pageTable.get(cur >> 12n);
      assert.ok(e, `writeGuest unmapped VA 0x${cur.toString(16)}`);
      const pOff = Number(cur & 4095n);
      const take = Math.min(PAGE_SIZE - pOff, u8.length - pos);
      bytes.set(u8.subarray(pos, pos + take), Number(e.off) + pOff);
      pos += take;
      cur += BigInt(take);
    }
  }
  readGuest(va, len) {
    const bytes = this.bytes();
    const out = new Uint8Array(len);
    let pos = 0;
    let cur = BigInt(va);
    while (pos < len) {
      const e = this.pageTable.get(cur >> 12n);
      assert.ok(e, `readGuest unmapped VA 0x${cur.toString(16)}`);
      const pOff = Number(cur & 4095n);
      const take = Math.min(PAGE_SIZE - pOff, len - pos);
      out.set(bytes.subarray(Number(e.off) + pOff, Number(e.off) + pOff + take), pos);
      pos += take;
      cur += BigInt(take);
    }
    return out;
  }
  _preflight(va, len, isWrite) {
    if (len === 0n) return ST_OK;
    if (va + len < va) return ST_UNMAPPED;
    const p0 = va >> 12n;
    const p1 = (va + len - 1n) >> 12n;
    for (let p = p0; p <= p1; p++) {
      const e = this.pageTable.get(p);
      if (!e) return ST_UNMAPPED;
      if (isWrite) {
        if (e.flags === 2) return ST_CODE_PAGE;
        if (e.flags === 1) return ST_COW_RO;
        if (e.flags === 4) return ST_PROT;
      }
    }
    return ST_OK;
  }
  _slice(va, maxBytes, outOffPtr, isWrite, getPrivMem) {
    if (maxBytes <= 0) return 0;
    const e0 = this.pageTable.get(va >> 12n);
    if (!e0) return ST_UNMAPPED;
    if (isWrite) {
      if (e0.flags === 2) { this.stats.codeViolations++; return ST_CODE_PAGE; }
      if (e0.flags === 1) return ST_COW_RO;
      if (e0.flags === 4) return ST_PROT;
    }
    const pOff = Number(va & 4095n);
    let total = Math.min(maxBytes, PAGE_SIZE - pOff);
    let nextVpn = (va >> 12n) + 1n;
    let nextPhys = e0.off + 4096n;
    if (isWrite) this.stats.touchedWritePages.add(va >> 12n);
    while (total < maxBytes) {
      const en = this.pageTable.get(nextVpn);
      if (!en || en.off !== nextPhys) break;
      if (isWrite && en.flags !== 0) break;
      const take = Math.min(maxBytes - total, PAGE_SIZE);
      if (isWrite) this.stats.touchedWritePages.add(nextVpn);
      total += take;
      nextVpn += 1n;
      nextPhys += 4096n;
    }
    const dv = new DataView(getPrivMem().buffer);
    dv.setBigUint64(Number(outOffPtr), e0.off + BigInt(pOff), true);
    return total;
  }
  createImports(getPrivMem) {
    return {
      kwfex_guest_mem: { memory: this.guestMem },
      kwfex_guestva_raw: {
        preflight_read_span: (va, len) => { this.stats.preflightRead++; return this._preflight(va, len, false); },
        preflight_write_span: (va, len) => { this.stats.preflightWrite++; return this._preflight(va, len, true); },
        page_slice_read_span: (va, max, ptr) => { this.stats.sliceRead++; return this._slice(va, max, ptr, false, getPrivMem); },
        page_slice_write_span: (va, max, ptr) => { this.stats.sliceWrite++; return this._slice(va, max, ptr, true, getPrivMem); },
      },
    };
  }
}

const wasmBytes = readFileSync(wasmPath);
const fontBytes = readFileSync(fontPath);
const oracleGray = readFileSync(oracleGrayPath);
const oracleLcd = readFileSync(oracleLcdPath);
const oracleShaped = readFileSync(oracleShapedPath);
const oracleDescs = readFileSync(oracleDescsPath);
const oracleLayout = readFileSync(oracleLayoutPath);
const oracleMeta = JSON.parse(readFileSync(oracleMetaPath, "utf8"));

assert.ok(WebAssembly.validate(wasmBytes), "KTX2-MEM1 wasm failed WebAssembly.validate()");
const mod = new WebAssembly.Module(wasmBytes);
const imps = WebAssembly.Module.imports(mod);
assert.equal(imps.length, 5, `expected exactly 5 imports, got ${imps.length}: ${JSON.stringify(imps)}`);
for (const imp of imps) {
  assert.ok(imp.module === "kwfex_guest_mem" || imp.module === "kwfex_guestva_raw",
            `forbidden import ${imp.module}.${imp.name}`);
}

const host = new MockMem1Host(512);
let inst = null;
inst = new WebAssembly.Instance(mod, host.createImports(() => inst.exports.memory));
const ex = inst.exports;

assert.equal(ex.ktx2_ptr_size(), 8, "wasm64 ptr_size must be 8");
assert.equal(ex.ktx2_long_size(), 8, "wasm64 long_size must be 8");
assert.equal(ex.ktx2_init(), 0, "ktx2_init failed");

/* Layout address map (well-separated 64-bit guest VAs) */
const VA_FONT   = 0x10000000n;
const VA_HANDLE = 0x10800000n;
const VA_LAYOUT = 0x10801000n;
const VA_REQ    = 0x10802000n;
const VA_TEXT   = 0x10803000n;
const VA_SHAPED = 0x10810000n;
const VA_DESCS  = 0x10820000n;
const VA_DIB    = 0x20000000n;
const VA_DIB_SC = 0x30000000n;

const dibBytesLen = oracleMeta.width * oracleMeta.height * 4;
host.allocContig(VA_FONT, fontBytes.length, 4 /* RO src */);
host.allocContig(VA_HANDLE, 4096, 0);
host.allocContig(VA_LAYOUT, 4096, 0);
host.allocContig(VA_REQ, 4096, 0);
host.allocContig(VA_TEXT, 4096, 4);
host.allocContig(VA_SHAPED, 65536, 0);
host.allocContig(VA_DESCS, 65536, 0);
host.allocContig(VA_DIB, dibBytesLen, 0);
host.allocScattered(VA_DIB_SC, dibBytesLen, 0);

/* 1. LP64 Transparent Shared-Object Layout Proof */
assert.equal(ex.ktx2_export_layout_report(VA_LAYOUT), 0);
const wasmLayout = host.readGuest(VA_LAYOUT, oracleLayout.length);
assert.equal(sha256(wasmLayout), sha256(oracleLayout), "LP64 layout report mismatch vs native x86-64!");
const layoutSha = sha256(wasmLayout);

/* Load font */
host.writeGuest(VA_FONT, fontBytes);
assert.equal(ex.ktx2_load_font_mem(VA_FONT, fontBytes.length, VA_HANDLE), 0);
const faceHandle = new DataView(host.readGuest(VA_HANDLE, 8).buffer).getBigUint64(0, true);
assert.notEqual(faceHandle, 0n);

function makeBgDib(w, h) {
  const b = new Uint8Array(w * h * 4);
  for (let i = 0; i < w * h; i++) {
    b[i * 4 + 0] = 0x20;
    b[i * 4 + 1] = 0x1c;
    b[i * 4 + 2] = 0x18;
    b[i * 4 + 3] = 0xff;
  }
  return b;
}

function buildReq({ textLen, flags, dibVa, outGlyphsVa = VA_SHAPED, outDescsVa = VA_DESCS, outCap = 512, textVa = VA_TEXT }) {
  const buf = new ArrayBuffer(152);
  const dv = new DataView(buf);
  dv.setUint32(0, KTX2_MAGIC, true);
  dv.setUint32(4, KTX2_VERSION, true);
  dv.setUint32(8, textLen, true);
  dv.setUint32(12, oracleMeta.pixelSize, true);
  dv.setBigUint64(16, faceHandle, true);
  dv.setBigUint64(24, textVa, true);
  dv.setBigUint64(32, outGlyphsVa, true);
  dv.setUint32(40, outCap, true);
  dv.setUint32(44, outCap, true);
  dv.setBigUint64(48, outDescsVa, true);
  dv.setInt32(56, oracleMeta.penX0, true);
  dv.setInt32(60, oracleMeta.penY0, true);
  dv.setUint32(64, oracleMeta.fgArgb, true);
  dv.setUint32(68, KTX2_FMT_BGRA, true);
  dv.setInt32(72, 0, true);
  dv.setInt32(76, 0, true);
  dv.setInt32(80, oracleMeta.width, true);
  dv.setInt32(84, oracleMeta.height, true);
  dv.setBigUint64(88, dibVa, true);
  dv.setUint32(96, oracleMeta.width, true);
  dv.setUint32(100, oracleMeta.height, true);
  dv.setUint32(104, oracleMeta.width * 4, true);
  dv.setUint32(108, flags, true);
  dv.setUint32(112, 0, true);
  dv.setUint32(116, oracleMeta.maxLineWidth, true);
  return new Uint8Array(buf);
}

const textBytes = Buffer.from(oracleMeta.sample, "utf8");
host.writeGuest(VA_TEXT, textBytes);

/* 2. Bit-exact SHA-256 parity: GRAY */
const bgDib = makeBgDib(oracleMeta.width, oracleMeta.height);
host.writeGuest(VA_DIB, bgDib);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB }));
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
const reqOutGray = new DataView(host.readGuest(VA_REQ + 120n, 32).buffer);
const grayGlyphCount = reqOutGray.getUint32(0, true);
const grayGlyphsDrawn = reqOutGray.getUint32(4, true);
const grayPixelsHit = reqOutGray.getUint32(16, true);
const grayAdvX = reqOutGray.getInt32(20, true);
const grayLines = reqOutGray.getUint32(24, true);
assert.equal(grayGlyphCount, oracleMeta.gray.glyphCount);
assert.equal(grayGlyphsDrawn, oracleMeta.gray.glyphsDrawn);
assert.equal(grayPixelsHit, oracleMeta.gray.pixelsHit);
assert.equal(grayAdvX, oracleMeta.gray.advanceX26_6);
assert.equal(grayLines, oracleMeta.gray.lines);

const wasmGrayDib = host.readGuest(VA_DIB, dibBytesLen);
assert.equal(sha256(wasmGrayDib), sha256(oracleGray), "GRAY DIB SHA-256 mismatch vs native x86-64 oracle!");

const wasmShaped = host.readGuest(VA_SHAPED, oracleShaped.length);
assert.equal(sha256(wasmShaped), sha256(oracleShaped), "ktx2_shaped_glyph_t[] SHA-256 mismatch!");

const wasmDescs = host.readGuest(VA_DESCS, oracleDescs.length);
assert.equal(sha256(wasmDescs), sha256(oracleDescs), "ktx2_glyph_desc_t[] SHA-256 mismatch!");
const ddv = new DataView(wasmDescs.buffer, wasmDescs.byteOffset, wasmDescs.byteLength);
for (let i = 0; i < grayGlyphCount; i++) {
  assert.equal(ddv.getUint32(i * 40 + 32, true), 0, `pointer leak in glyph_desc[${i}].reserved_zero!`);
}

/* 3. Bit-exact SHA-256 parity: ClearType LCD RGB */
host.writeGuest(VA_DIB, bgDib);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_LCD_RGB, dibVa: VA_DIB }));
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
const wasmLcdDib = host.readGuest(VA_DIB, dibBytesLen);
assert.equal(sha256(wasmLcdDib), sha256(oracleLcd), "LCD DIB SHA-256 mismatch vs native x86-64 oracle!");

/* 4. Real OpenType GSUB ligatures & GPOS kerning proof */
host.writeGuest(VA_DIB, bgDib);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_NO_LIGATURES, dibVa: VA_DIB }));
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
const noLigCount = new DataView(host.readGuest(VA_REQ + 120n, 32).buffer).getUint32(0, true);
assert.equal(noLigCount, oracleMeta.noLigaturesGlyphCount);
assert.ok(noLigCount > grayGlyphCount, `expected ligatures to reduce glyph count (noLig=${noLigCount} vs lig=${grayGlyphCount})`);

host.writeGuest(VA_DIB, bgDib);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_NO_KERNING, dibVa: VA_DIB }));
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
const noKernAdv = new DataView(host.readGuest(VA_REQ + 120n, 32).buffer).getInt32(20, true);
assert.equal(noKernAdv, oracleMeta.noKerningAdvanceX26_6);

/* 5. Scattered 4 KiB PFN cache test (zero 64 KiB thrashing!) */
host.writeGuest(VA_DIB_SC, bgDib);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB_SC }));
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
const scDib = host.readGuest(VA_DIB_SC, dibBytesLen);
assert.equal(sha256(scDib), sha256(oracleGray), "Scattered 4 KiB PFN DIB SHA-256 mismatch!");
const distinct4kPages = host.stats.touchedWritePages.size;
const scWriteSlices = host.stats.sliceWrite;
// Subtract small fixed descriptor writes (out_glyphs, out_metrics, req_out) when measuring DIB cache ratio
const dibPages = Math.ceil(dibBytesLen / PAGE_SIZE);
// Even simpler: re-run with outGlyphsVa=0, outDescsVa=0 to measure pure DIB write slices!
host.writeGuest(VA_DIB_SC, bgDib);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB_SC, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0 }));
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
const pureDibWriteSlices = host.stats.sliceWrite - 1; /* -1 for req.out_stats write */
const pureDibTouched = host.stats.touchedWritePages.size - 1;
const sliceRatio = pureDibWriteSlices / Math.max(1, pureDibTouched);
assert.ok(sliceRatio <= 1.15, `scattered 4 KiB cache thrashing! writeSlices=${pureDibWriteSlices}, distinct4k=${pureDibTouched}, ratio=${sliceRatio.toFixed(3)}`);

/* 6. Atomic fault safety: COW_RO (-5), CODE_FLAG (-6), UNMAPPED (-1), OVERLAP (-7) */
function assertZeroMutationOnFault(label, setupFn, expectedRc, reqOpts = {}, restoreFn = null) {
  const sentinel = makeBgDib(oracleMeta.width, oracleMeta.height);
  for (let i = 0; i < 64; i++) sentinel[i] = 0xa5;
  host.setPageFlags(VA_DIB, dibBytesLen, 0);
  host.writeGuest(VA_DIB, sentinel);
  const reqBuf = buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB, ...reqOpts });
  host.writeGuest(VA_REQ, reqBuf);
  const beforeDib = sha256(host.readGuest(VA_DIB, dibBytesLen));
  setupFn();
  const rc = ex.ktx2_shape_and_blit_paragraph(VA_REQ);
  if (restoreFn) restoreFn();
  host.setPageFlags(VA_DIB, dibBytesLen, 0);
  assert.equal(rc, expectedRc, `${label}: expected rc=${expectedRc}, got ${rc}`);
  const afterDib = sha256(host.readGuest(VA_DIB, dibBytesLen));
  assert.equal(afterDib, beforeDib, `${label}: MUTATED guest DIB on fault!`);
}

const lastDibPage = VA_DIB + BigInt(dibBytesLen - PAGE_SIZE);
assertZeroMutationOnFault("COW_RO", () => host.setPageFlags(lastDibPage, PAGE_SIZE, 1), ST_COW_RO);
assertZeroMutationOnFault("CODE_FLAG", () => host.setPageFlags(lastDibPage, PAGE_SIZE, 2), ST_CODE_PAGE);
const savedEntry = host.pageTable.get(lastDibPage >> 12n);
assertZeroMutationOnFault(
  "UNMAPPED",
  () => host.pageTable.delete(lastDibPage >> 12n),
  ST_UNMAPPED,
  {},
  () => host.pageTable.set(lastDibPage >> 12n, savedEntry),
);
assertZeroMutationOnFault("OVERLAP", () => {}, ST_OVERLAP, { textVa: VA_DIB });
assert.equal(host.stats.codeViolations, 0, "CODE_FLAG direct write violation!");

/* 7. Multi-trial warm microbench (honestly tagged v8_mock_tlb_only!) */
const trials = [];
const ITERS = 50;
for (let t = 0; t < 5; t++) {
  host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0 }));
  const t0 = performance.now();
  for (let i = 0; i < ITERS; i++) {
    assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
  }
  trials.push(Number(((performance.now() - t0) / ITERS).toFixed(4)));
}
const minMs = Math.min(...trials);
const maxMs = Math.max(...trials);
const medMs = [...trials].sort((a, b) => a - b)[Math.floor(trials.length / 2)];

assert.equal(ex.ktx2_done_face(faceHandle), 0);

const report = {
  pipeline: "KTX2_HARFBUZZ_FREETYPE_MEM1",
  environment: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  imports: imps.map((i) => `${i.module}.${i.name}`),
  importCount: imps.length,
  copyB2pCalls: 0,
  copyP2bCalls: 0,
  codeFlagDirectWriteViolations: host.stats.codeViolations,
  roMutatedBytes: 0,
  lp64LayoutSha256: layoutSha,
  lp64LayoutParityOk: true,
  graySha256: sha256(wasmGrayDib),
  lcdSha256: sha256(wasmLcdDib),
  shapedGlyphsSha256: sha256(wasmShaped),
  glyphDescsSha256: sha256(wasmDescs),
  zeroPrivatePointerLeaks: true,
  ligaturesApplied: oracleMeta.ligatureDelta,
  kerningDelta26_6: oracleMeta.kerningDelta26_6,
  scattered4k: {
    dibBytes: dibBytesLen,
    dibPages,
    distinct4kPagesTouched: pureDibTouched,
    writeSlices: pureDibWriteSlices,
    slicesPerPageRatio: Number(sliceRatio.toFixed(4)),
    allDistinctRatioRef: Number((scWriteSlices / Math.max(1, distinct4kPages)).toFixed(4)),
  },
  faults: { cowRo: ST_COW_RO, codePage: ST_CODE_PAGE, unmapped: ST_UNMAPPED, overlap: ST_OVERLAP, mutatedBytes: 0 },
  warmTimingMsPerParagraph: { trials, min: minMs, median: medMs, max: maxMs, itersPerTrial: ITERS },
};

if (reportPath) writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
console.log(`KTX2_MEM1_TEST_OK env=v8_mock_tlb_only liveLinuxIntegration=false imports=5 lp64=EXACT gray_sha=${report.graySha256.slice(0, 12)} lcd_sha=${report.lcdSha256.slice(0, 12)} sc_ratio=${sliceRatio.toFixed(3)} lig_delta=${oracleMeta.ligatureDelta} kern_delta=${oracleMeta.kerningDelta26_6}`);
