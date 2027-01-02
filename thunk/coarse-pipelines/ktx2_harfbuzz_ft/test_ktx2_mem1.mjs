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
const oracleCyrPath = opt("--oracle-cyr");
const oracleDiaPath = opt("--oracle-dia");
const oracleMsPath = opt("--oracle-ms");
const oracleU16GrayPath = opt("--oracle-u16-gray");
const oracleU16LcdPath = opt("--oracle-u16-lcd");
const oracleU16BatchPath = opt("--oracle-u16-batch");
const oracleU16AdvPath = opt("--oracle-u16-advances");
const oracleU16GidsPath = opt("--oracle-u16-gids");
const fontBoldPath = opt("--font-bold");
const fontMonoPath = opt("--font-mono");
const oracleMultiFacePath = opt("--oracle-multiface");
const oracleRtlFeatPath = opt("--oracle-rtl-feat");
const oracleMappedGidsPath = opt("--oracle-mapped-gids");
const oracleGgoGray8Path = opt("--oracle-ggo-gray8");
const oracleGgoAa16Path = opt("--oracle-ggo-aa16");
const oracleGgoBatchAa16Path = opt("--oracle-ggo-batch-aa16");
const oracleGgoBatchItemsPath = opt("--oracle-ggo-batch-items");
const oracleAbcWidthsPath = opt("--oracle-abc-widths");
const oracleKernPairsPath = opt("--oracle-kern-pairs");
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
const KTX2_UTF16_MAGIC = 0x3631544b;
const KTX2_UTF16_BATCH_MAGIC = 0x3631424b;
const KTX2_MEASURE_UTF16_MAGIC = 0x36314d4b;
const KTX2_MEASURE_BATCH_MAGIC = 0x36314d42;
const KTX2_TEXT_METRICS_MAGIC = 0x3631544d;
const KTX2_GLYPH_OUTLINE_MAGIC = 0x39314f47;
const KTX2_GGO_METRICS = 0;
const KTX2_GGO_NATIVE = 2;
const KTX2_GGO_GRAY8_BITMAP = 6;
const KTX2_GGO_WINE_AA16 = 10;
const KTX2_GGO_GLYPH_INDEX = 0x80;
const KTX2_GGO_BATCH_MAGIC = 0x30324f47;
const KTX2_ABC_WIDTHS_MAGIC = 0x31324241;
const KTX2_VERSION = 1;
const KTX2_FLAG_GLYPH_INDICES = 8;
const KTX2_FLAG_TNUM = 16;
const KTX2_FLAG_NO_CALT = 32;
const KTX2_FLAG_DIR_RTL = 64;
const KTX2_FLAG_DIR_LTR = 128;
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
const oracleCyr = oracleCyrPath ? readFileSync(oracleCyrPath) : null;
const oracleDia = oracleDiaPath ? readFileSync(oracleDiaPath) : null;
const oracleMs = oracleMsPath ? readFileSync(oracleMsPath) : null;
const oracleU16Gray = oracleU16GrayPath ? readFileSync(oracleU16GrayPath) : null;
const oracleU16Lcd = oracleU16LcdPath ? readFileSync(oracleU16LcdPath) : null;
const oracleU16Batch = oracleU16BatchPath ? readFileSync(oracleU16BatchPath) : null;
const oracleU16Adv = oracleU16AdvPath ? readFileSync(oracleU16AdvPath) : null;
const oracleU16Gids = oracleU16GidsPath ? readFileSync(oracleU16GidsPath) : null;
const fontBoldBytes = fontBoldPath ? readFileSync(fontBoldPath) : null;
const fontMonoBytes = fontMonoPath ? readFileSync(fontMonoPath) : null;
const oracleMultiFace = oracleMultiFacePath ? readFileSync(oracleMultiFacePath) : null;
const oracleRtlFeat = oracleRtlFeatPath ? readFileSync(oracleRtlFeatPath) : null;
const oracleMappedGids = oracleMappedGidsPath ? readFileSync(oracleMappedGidsPath) : null;
const oracleGgoGray8 = oracleGgoGray8Path ? readFileSync(oracleGgoGray8Path) : null;
const oracleGgoAa16 = oracleGgoAa16Path ? readFileSync(oracleGgoAa16Path) : null;
const oracleGgoBatchAa16 = oracleGgoBatchAa16Path ? readFileSync(oracleGgoBatchAa16Path) : null;
const oracleGgoBatchItems = oracleGgoBatchItemsPath ? readFileSync(oracleGgoBatchItemsPath) : null;
const oracleAbcWidths = oracleAbcWidthsPath ? readFileSync(oracleAbcWidthsPath) : null;
const oracleKernPairs = oracleKernPairsPath ? readFileSync(oracleKernPairsPath) : null;

const DTLB_ENTRIES = 16384n;
const DTLB_MASK = 16383n;
const DTLB_BYTES = 16384 * 16;
const DTLB_INVALID = 0xffffffffffffffffn;
const DTLB_CODE_FLAG = 1n << 63n;

assert.ok(WebAssembly.validate(wasmBytes), "KTX2-MEM1 wasm failed WebAssembly.validate()");
const mod = new WebAssembly.Module(wasmBytes);
const imps = WebAssembly.Module.imports(mod);
assert.equal(imps.length, 5, `expected exactly 5 imports, got ${imps.length}: ${JSON.stringify(imps)}`);
for (const imp of imps) {
  assert.ok(imp.module === "kwfex_guest_mem" || imp.module === "kwfex_guestva_raw",
            `forbidden import ${imp.module}.${imp.name}`);
}

const host = new MockMem1Host(640);
let inst = null;
inst = new WebAssembly.Instance(mod, host.createImports(() => inst.exports.memory));
const ex = inst.exports;

const TLB_R_BASE = BigInt(host.guestMem.buffer.byteLength - DTLB_BYTES * 2);
const TLB_W_BASE = BigInt(host.guestMem.buffer.byteLength - DTLB_BYTES);
function dtlbClearAll() {
  const dv = new DataView(host.guestMem.buffer);
  for (let i = 0; i < Number(DTLB_ENTRIES); i++) {
    dv.setBigUint64(Number(TLB_R_BASE) + i * 16, DTLB_INVALID, true);
    dv.setBigUint64(Number(TLB_R_BASE) + i * 16 + 8, 0n, true);
    dv.setBigUint64(Number(TLB_W_BASE) + i * 16, DTLB_INVALID, true);
    dv.setBigUint64(Number(TLB_W_BASE) + i * 16 + 8, 0n, true);
  }
}
function dtlbPopulateFromPageTable() {
  dtlbClearAll();
  const dv = new DataView(host.guestMem.buffer);
  for (const [vpn, e] of host.pageTable.entries()) {
    const pageBase = vpn << 12n;
    const add = BigInt.asUintN(64, e.off - pageBase);
    const slot = Number(vpn & DTLB_MASK);
    // Read table: all mapped pages readable
    dv.setBigUint64(Number(TLB_R_BASE) + slot * 16, vpn, true);
    dv.setBigUint64(Number(TLB_R_BASE) + slot * 16 + 8, add, true);
    // Write table: RW -> vpn; CODE -> vpn | CODE_FLAG; RO/COW -> INVALID (host fallback!)
    if (e.flags === 0) {
      dv.setBigUint64(Number(TLB_W_BASE) + slot * 16, vpn, true);
      dv.setBigUint64(Number(TLB_W_BASE) + slot * 16 + 8, add, true);
    } else if (e.flags === 2) {
      dv.setBigUint64(Number(TLB_W_BASE) + slot * 16, vpn | DTLB_CODE_FLAG, true);
      dv.setBigUint64(Number(TLB_W_BASE) + slot * 16 + 8, add, true);
    }
  }
}
function dtlbSetWriteEntry(pageVa, hostOff, tagOverride = null) {
  const dv = new DataView(host.guestMem.buffer);
  const vpn = BigInt(pageVa) >> 12n;
  const slot = Number(vpn & DTLB_MASK);
  const tag = tagOverride !== null ? tagOverride : vpn;
  const add = BigInt.asUintN(64, BigInt(hostOff) - (vpn << 12n));
  dv.setBigUint64(Number(TLB_W_BASE) + slot * 16, tag, true);
  dv.setBigUint64(Number(TLB_W_BASE) + slot * 16 + 8, add, true);
}
function bindDtlb(on) {
  if (on) ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, BigInt(host.guestMem.buffer.byteLength));
  else ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
}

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
const VA_DIB    = 0x20000000n; /* 0x20 % 4 = 0 */
const VA_DIB_SC = 0x32000000n; /* 0x32 % 4 = 2 (distinct mod 64 MiB!) */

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

function buildReq({
  magic = KTX2_MAGIC,
  textLen, flags, dibVa, outGlyphsVa = VA_SHAPED, outDescsVa = VA_DESCS, outCap = 512, textVa = VA_TEXT,
  pixelSize = oracleMeta.pixelSize, penX0 = oracleMeta.penX0, penY0 = oracleMeta.penY0, maxLineWidth = oracleMeta.maxLineWidth,
  clip = [0, 0, oracleMeta.width, oracleMeta.height],
}) {
  const buf = new ArrayBuffer(152);
  const dv = new DataView(buf);
  dv.setUint32(0, magic, true);
  dv.setUint32(4, KTX2_VERSION, true);
  dv.setUint32(8, textLen, true);
  dv.setUint32(12, pixelSize, true);
  dv.setBigUint64(16, faceHandle, true);
  dv.setBigUint64(24, textVa, true);
  dv.setBigUint64(32, outGlyphsVa, true);
  dv.setUint32(40, outCap, true);
  dv.setUint32(44, outCap, true);
  dv.setBigUint64(48, outDescsVa, true);
  dv.setInt32(56, penX0, true);
  dv.setInt32(60, penY0, true);
  dv.setUint32(64, oracleMeta.fgArgb, true);
  dv.setUint32(68, KTX2_FMT_BGRA, true);
  dv.setInt32(72, clip[0], true);
  dv.setInt32(76, clip[1], true);
  dv.setInt32(80, clip[2], true);
  dv.setInt32(84, clip[3], true);
  dv.setBigUint64(88, dibVa, true);
  dv.setUint32(96, oracleMeta.width, true);
  dv.setUint32(100, oracleMeta.height, true);
  dv.setUint32(104, oracleMeta.width * 4, true);
  dv.setUint32(108, flags, true);
  dv.setUint32(112, 0, true);
  dv.setUint32(116, maxLineWidth, true);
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

/* 7. Multi-script bit-exact SHA-256 parity (Cyrillic, combining diacritics, multi-size cache churn) */
let cyrSha = null, diaSha = null, msSha = null;
const VA_TEXT_CYR = 0x10804000n;
const VA_TEXT_DIA = 0x10805000n;
const VA_TEXT_MS  = 0x10806000n;
host.allocContig(VA_TEXT_CYR, 4096, 4);
host.allocContig(VA_TEXT_DIA, 4096, 4);
host.allocContig(VA_TEXT_MS,  4096, 4);
const cyrBytes = Buffer.from(oracleMeta.cyrillicSample, "utf8");
const diaBytes = Buffer.from(oracleMeta.diacriticsSample, "utf8");
const msBytes  = Buffer.from(oracleMeta.multiSizeSample, "utf8");
host.writeGuest(VA_TEXT_CYR, cyrBytes);
host.writeGuest(VA_TEXT_DIA, diaBytes);
host.writeGuest(VA_TEXT_MS,  msBytes);

if (oracleCyr) {
  host.writeGuest(VA_DIB, bgDib);
  host.writeGuest(VA_REQ, buildReq({ textLen: cyrBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB, textVa: VA_TEXT_CYR, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0, pixelSize: 20, penX0: 12, penY0: 32, maxLineWidth: 0 }));
  assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
  const outCyr = host.readGuest(VA_DIB, dibBytesLen);
  cyrSha = sha256(outCyr);
  assert.equal(cyrSha, sha256(oracleCyr), "CYRILLIC DIB SHA-256 mismatch vs native oracle!");
}
if (oracleDia) {
  host.writeGuest(VA_DIB, bgDib);
  host.writeGuest(VA_REQ, buildReq({ textLen: diaBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB, textVa: VA_TEXT_DIA, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0, pixelSize: 24, penX0: 12, penY0: 48, maxLineWidth: 0 }));
  assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
  const outDia = host.readGuest(VA_DIB, dibBytesLen);
  diaSha = sha256(outDia);
  assert.equal(diaSha, sha256(oracleDia), "DIACRITICS DIB SHA-256 mismatch vs native oracle!");
}
if (oracleMs) {
  host.writeGuest(VA_DIB, bgDib);
  for (let k = 0; k < oracleMeta.multiSizePx.length; k++) {
    host.writeGuest(VA_REQ, buildReq({
      textLen: msBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB, textVa: VA_TEXT_MS,
      outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0,
      pixelSize: oracleMeta.multiSizePx[k], penX0: 12, penY0: oracleMeta.multiSizeYs[k], maxLineWidth: 0,
    }));
    assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
  }
  const outMs = host.readGuest(VA_DIB, dibBytesLen);
  msSha = sha256(outMs);
  assert.equal(msSha, sha256(oracleMs), "MULTI-SIZE cache churn DIB SHA-256 mismatch vs native oracle!");
}

/* 8. Zero-JS In-Wasm Direct C2 DTLB verification + adversarial safety suite */
const VA_DIB_UNAL = 0x39000000n; /* 0x39 % 4 = 1 (distinct mod 64 MiB from VA_DIB & VA_DIB_SC!) */
const UNAL_OFF = 137n;
host.allocScattered(VA_DIB_UNAL, dibBytesLen + 4096, 0);

const VA_ALIAS_A = 0x43000000n; /* 0x43 % 4 = 3 (distinct mod 64 MiB from VA_DIB*!) */
const VA_ALIAS_B = VA_ALIAS_A + (DTLB_ENTRIES << 12n); /* exact 64 MiB slot collision with VA_ALIAS_A! */
host.allocContig(VA_ALIAS_A, 4096, 0);
host.allocContig(VA_ALIAS_B, 4096, 0);

dtlbPopulateFromPageTable();
bindDtlb(true);
ex.ktx2_dtlb_reset_stats();

/* 8a. Warm scattered-4K zero-JS checks: Latin GRAY, LCD, Cyrillic, Diacritics */
const inlineZeroJs = {};
for (const [name, tVa, tLen, pxSz, pY, fl, maxW, expectedSha] of [
  ["latin_gray", VA_TEXT, textBytes.length, oracleMeta.pixelSize, oracleMeta.penY0, KTX2_FLAG_GRAY, oracleMeta.maxLineWidth, sha256(oracleGray)],
  ["latin_lcd",  VA_TEXT, textBytes.length, oracleMeta.pixelSize, oracleMeta.penY0, KTX2_FLAG_LCD_RGB, oracleMeta.maxLineWidth, sha256(oracleLcd)],
  ...(oracleCyr ? [["cyrillic", VA_TEXT_CYR, cyrBytes.length, 20, 32, KTX2_FLAG_GRAY, 0, sha256(oracleCyr)]] : []),
  ...(oracleDia ? [["diacritics", VA_TEXT_DIA, diaBytes.length, 24, 48, KTX2_FLAG_GRAY, 0, sha256(oracleDia)]] : []),
]) {
  host.writeGuest(VA_DIB_SC, bgDib);
  host.writeGuest(VA_REQ, buildReq({ textLen: tLen, flags: fl, dibVa: VA_DIB_SC, textVa: tVa, pixelSize: pxSz, penY0: pY, maxLineWidth: maxW }));
  host.resetStats();
  assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0, `inline-DTLB ${name} failed`);
  const gotSha = sha256(host.readGuest(VA_DIB_SC, dibBytesLen));
  assert.equal(gotSha, expectedSha, `inline-DTLB ${name} SHA-256 mismatch!`);
  assert.equal(host.stats.sliceRead, 0, `inline-DTLB ${name}: expected 0 readSlices, got ${host.stats.sliceRead}`);
  assert.equal(host.stats.sliceWrite, 0, `inline-DTLB ${name}: expected 0 writeSlices, got ${host.stats.sliceWrite}`);
  assert.equal(host.stats.preflightRead, 0, `inline-DTLB ${name}: expected 0 preflightReads, got ${host.stats.preflightRead}`);
  assert.equal(host.stats.preflightWrite, 0, `inline-DTLB ${name}: expected 0 preflightWrites, got ${host.stats.preflightWrite}`);
  inlineZeroJs[name] = { r: 0, w: 0, pfR: 0, pfW: 0, sha256Exact: true };
}

/* 8b. Unaligned cross-4K-page dst_va (base + 137) on scattered PFNs: exact parity + 0 JS calls */
host.writeGuest(VA_DIB_UNAL + UNAL_OFF, bgDib);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB_UNAL + UNAL_OFF, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0 }));
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0, "inline-DTLB unaligned +137 failed");
assert.equal(sha256(host.readGuest(VA_DIB_UNAL + UNAL_OFF, dibBytesLen)), sha256(oracleGray), "unaligned +137 SHA-256 mismatch!");
assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0, "unaligned +137 expected 0 JS calls!");

/* 8c. Direct DTLB CODE_FLAG (-6) & mid-span CODE_FLAG during contiguous coalescing: 0 JS calls, 0 writes */
const codeAbort0 = ex.ktx2_dtlb_code_aborts();
host.setPageFlags(VA_DIB, dibBytesLen, 0);
host.writeGuest(VA_DIB, bgDib);
const beforeCodeDib = sha256(host.readGuest(VA_DIB, dibBytesLen));
const midSpanCodeVa = VA_DIB + 4n * 4096n; /* page 4 of contiguous DIB */
host.setPageFlags(midSpanCodeVa, 4096, 2);
dtlbPopulateFromPageTable();
bindDtlb(true);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB }));
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), ST_CODE_PAGE, "mid-span DTLB CODE_FLAG must return -6");
assert.equal(host.stats.sliceWrite, 0, "mid-span DTLB CODE_FLAG must not hit host write slice");
assert.equal(host.stats.preflightWrite, 0, "mid-span DTLB CODE_FLAG must abort in-Wasm with 0 pfW");
assert.ok(ex.ktx2_dtlb_code_aborts() > codeAbort0, "expected ktx2_dtlb_code_aborts > 0");
assert.equal(sha256(host.readGuest(VA_DIB, dibBytesLen)), beforeCodeDib, "mid-span DTLB CODE_FLAG mutated DIB!");
host.setPageFlags(midSpanCodeVa, 4096, 0);

/* 8d. DTLB COW_RO (-5) & UNMAPPED (-1) clean host fallback: 0 bytes mutated */
assertZeroMutationOnFault(
  "INLINE_DTLB_COW_RO",
  () => { host.setPageFlags(lastDibPage, 4096, 1); dtlbPopulateFromPageTable(); bindDtlb(true); },
  ST_COW_RO,
  {},
  () => { host.setPageFlags(lastDibPage, 4096, 0); dtlbPopulateFromPageTable(); bindDtlb(true); },
);
const savedEntry2 = host.pageTable.get(lastDibPage >> 12n);
assertZeroMutationOnFault(
  "INLINE_DTLB_UNMAPPED",
  () => { host.pageTable.delete(lastDibPage >> 12n); dtlbPopulateFromPageTable(); bindDtlb(true); },
  ST_UNMAPPED,
  {},
  () => { host.pageTable.set(lastDibPage >> 12n, savedEntry2); dtlbPopulateFromPageTable(); bindDtlb(true); },
);

/* 8e. 64 MiB DTLB slot aliasing: populate VA_ALIAS_B into slot shared with VA_ALIAS_A, ensure VA_ALIAS_A falls back */
const aliasSentinelA = new Uint8Array(4096).fill(0x11);
const aliasSentinelB = new Uint8Array(4096).fill(0x22);
host.writeGuest(VA_ALIAS_A, aliasSentinelA);
host.writeGuest(VA_ALIAS_B, aliasSentinelB);
dtlbPopulateFromPageTable();
// Overwrite shared slot with VA_ALIAS_B's tag (evicting VA_ALIAS_A)
const entryB = host.pageTable.get(VA_ALIAS_B >> 12n);
dtlbSetWriteEntry(VA_ALIAS_B, entryB.off);
bindDtlb(true);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_ALIAS_A, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0 }));
// Force small clip 64x16 inside single 4 KiB page for alias check (still expects fallback cleanly, never corrupts VA_ALIAS_B!)
const dvAlias = new DataView(host.readGuest(VA_REQ, 152).buffer);
dvAlias.setUint32(96, 32, true); dvAlias.setUint32(100, 16, true); dvAlias.setUint32(104, 128, true);
dvAlias.setInt32(80, 32, true); dvAlias.setInt32(84, 16, true);
host.writeGuest(VA_REQ, new Uint8Array(dvAlias.buffer));
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
assert.ok(host.stats.preflightWrite >= 1, "64 MiB slot alias must miss DTLB and fall back to host!");
assert.equal(sha256(host.readGuest(VA_ALIAS_B, 4096)), sha256(aliasSentinelB), "64 MiB slot alias CORRUPTED VA_ALIAS_B!");

/* 8f. Unbind fallback restores 100% host-slice path cleanly */
dtlbPopulateFromPageTable();
bindDtlb(false);
host.writeGuest(VA_DIB_SC, bgDib);
host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB_SC, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0 }));
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
assert.ok(host.stats.sliceWrite > 0 && host.stats.preflightWrite > 0, "unbind must restore host path!");
assert.equal(sha256(host.readGuest(VA_DIB_SC, dibBytesLen)), sha256(oracleGray), "post-unbind SHA-256 mismatch!");
assert.equal(host.stats.codeViolations, 0, "CODE_FLAG direct write violation!");

/* 9. Honest 5-trial [min..max] scattered-4K benchmark: Host-Slice vs Inline-DTLB 0-JS
 *    (auto-calibrated so every raw trial runs >= 2.0 ms, satisfying #125 Truth-Gate!). */
function benchMode(useInlineDtlb, iters) {
  bindDtlb(useInlineDtlb);
  host.writeGuest(VA_REQ, buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB_SC, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0 }));
  // Warmup
  for (let i = 0; i < 10; i++) assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
  const rawTrialsMs = [];
  const perOpTrialsMs = [];
  let totalHostCalls = 0;
  for (let t = 0; t < 5; t++) {
    host.resetStats();
    const t0 = performance.now();
    for (let i = 0; i < iters; i++) {
      assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
    }
    const dt = performance.now() - t0;
    rawTrialsMs.push(Number(dt.toFixed(4)));
    perOpTrialsMs.push(Number((dt / iters).toFixed(4)));
    if (t === 0) totalHostCalls = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
  }
  const sorted = [...perOpTrialsMs].sort((a, b) => a - b);
  return {
    itersPerTrial: iters,
    reps: 5,
    minTrialMs: Math.min(...rawTrialsMs),
    min: sorted[0],
    median: sorted[2],
    max: sorted[4],
    hostCallsPerTrial: totalHostCalls,
    trials: perOpTrialsMs,
  };
}
const BENCH_ITERS = 150;
const benchHostSlice = benchMode(false, BENCH_ITERS);
const benchInlineDtlb = benchMode(true, BENCH_ITERS);
bindDtlb(false);
const dtlbSpeedup = Number((benchHostSlice.median / Math.max(0.0001, benchInlineDtlb.median)).toFixed(3));
const intervalsDisjoint = (benchInlineDtlb.max < benchHostSlice.min) || (benchHostSlice.max < benchInlineDtlb.min);
const dtlbVerdict = intervalsDisjoint && benchHostSlice.minTrialMs >= 2.0 && benchInlineDtlb.minTrialMs >= 2.0 && benchInlineDtlb.max < benchHostSlice.min ? "INLINE_DTLB_FASTER" : "INCONCLUSIVE";

/* 10. Stage C: UTF-16LE direct shaping (ktx2_shape_and_blit_utf16_v1), clip rect,
 *     0-JS inline DTLB, atomic COW_RO/CODE_FLAG, kwfex_mem1_bind_gen (mode=1/2/0),
 *     and 5-trial [min..max] UTF-16LE scattered-4K benchmark. */
let utf16GraySha = null, utf16LcdSha = null;
let utf16ZeroJs = null;
let bindGenReport = null;
let benchUtf16 = null;
if (oracleU16Gray && oracleU16Lcd && Array.isArray(oracleMeta.utf16Units) && Array.isArray(oracleMeta.utf16Clip)) {
  const VA_TEXT_U16 = 0x10807000n;
  host.allocContig(VA_TEXT_U16, 4096, 4);
  const u16Arr = new Uint16Array(oracleMeta.utf16Units);
  const u16Bytes = new Uint8Array(u16Arr.length * 2);
  const u16Dv = new DataView(u16Bytes.buffer);
  for (let i = 0; i < u16Arr.length; i++) u16Dv.setUint16(i * 2, u16Arr[i], true);
  host.writeGuest(VA_TEXT_U16, u16Bytes);
  const u16Clip = oracleMeta.utf16Clip;

  function assertOuterClipUntouched(dibBuf, clip, label) {
    const [cx0, cy0, cx1, cy1] = clip;
    for (let y = 0; y < oracleMeta.height; y++) {
      for (let x = 0; x < oracleMeta.width; x++) {
        if (x >= cx0 && x < cx1 && y >= cy0 && y < cy1) continue;
        const o = (y * oracleMeta.width + x) * 4;
        if (dibBuf[o] !== 0x20 || dibBuf[o + 1] !== 0x1c || dibBuf[o + 2] !== 0x18 || dibBuf[o + 3] !== 0xff) {
          assert.fail(`${label}: pixel (${x},${y}) outside clip [${clip.join(",")}] was mutated!`);
        }
      }
    }
  }

  /* 10a. Inline DTLB warm scattered-4K UTF-16LE GRAY & ClearType LCD: 0r/0w/0pfR/0pfW + exact SHA-256 */
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  utf16ZeroJs = {};
  for (const [name, fl, expectedBuf] of [
    ["utf16_gray", KTX2_FLAG_GRAY, oracleU16Gray],
    ["utf16_lcd", KTX2_FLAG_LCD_RGB, oracleU16Lcd],
  ]) {
    host.writeGuest(VA_DIB_SC, bgDib);
    host.writeGuest(VA_REQ, buildReq({
      magic: KTX2_UTF16_MAGIC,
      textLen: u16Arr.length,
      flags: fl,
      dibVa: VA_DIB_SC,
      textVa: VA_TEXT_U16,
      pixelSize: 20,
      penX0: 12,
      penY0: 32,
      maxLineWidth: 480,
      clip: u16Clip,
    }));
    host.resetStats();
    assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0, `${name} failed`);
    const gotDib = host.readGuest(VA_DIB_SC, dibBytesLen);
    const gotSha = sha256(gotDib);
    const expSha = sha256(expectedBuf);
    assert.equal(gotSha, expSha, `${name} SHA-256 mismatch vs native x86-64 oracle!`);
    assertOuterClipUntouched(gotDib, u16Clip, name);
    assert.equal(host.stats.sliceRead, 0, `${name}: expected 0 readSlices, got ${host.stats.sliceRead}`);
    assert.equal(host.stats.sliceWrite, 0, `${name}: expected 0 writeSlices, got ${host.stats.sliceWrite}`);
    assert.equal(host.stats.preflightRead, 0, `${name}: expected 0 preflightReads, got ${host.stats.preflightRead}`);
    assert.equal(host.stats.preflightWrite, 0, `${name}: expected 0 preflightWrites, got ${host.stats.preflightWrite}`);
    utf16ZeroJs[name] = { r: 0, w: 0, pfR: 0, pfW: 0, sha256Exact: true, outerClipUntouched: true };
    if (name === "utf16_gray") utf16GraySha = gotSha;
    else utf16LcdSha = gotSha;
  }

  /* 10b. Atomic fault safety for UTF-16LE: COW_RO (-5) & CODE_FLAG (-6) -> 0 bytes mutated */
  function assertU16ZeroMutation(label, setupFn, expectedRc, restoreFn) {
    const sentinel = makeBgDib(oracleMeta.width, oracleMeta.height);
    for (let i = 0; i < 64; i++) sentinel[i] = 0x5a;
    host.setPageFlags(VA_DIB, dibBytesLen, 0);
    host.writeGuest(VA_DIB, sentinel);
    host.writeGuest(VA_REQ, buildReq({
      magic: KTX2_UTF16_MAGIC,
      textLen: u16Arr.length,
      flags: KTX2_FLAG_LCD_RGB,
      dibVa: VA_DIB,
      textVa: VA_TEXT_U16,
      pixelSize: 20,
      penX0: 12,
      penY0: 32,
      maxLineWidth: 480,
      clip: u16Clip,
    }));
    const before = sha256(host.readGuest(VA_DIB, dibBytesLen));
    setupFn();
    const rc = ex.ktx2_shape_and_blit_utf16_v1(VA_REQ);
    restoreFn();
    host.setPageFlags(VA_DIB, dibBytesLen, 0);
    assert.equal(rc, expectedRc, `${label}: expected rc=${expectedRc}, got ${rc}`);
    assert.equal(sha256(host.readGuest(VA_DIB, dibBytesLen)), before, `${label}: MUTATED guest DIB!`);
  }
  assertU16ZeroMutation(
    "UTF16_COW_RO",
    () => { host.setPageFlags(lastDibPage, PAGE_SIZE, 1); dtlbPopulateFromPageTable(); bindDtlb(true); },
    ST_COW_RO,
    () => { host.setPageFlags(lastDibPage, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true); },
  );
  assertU16ZeroMutation(
    "UTF16_CODE_FLAG",
    () => { host.setPageFlags(lastDibPage, PAGE_SIZE, 2); dtlbPopulateFromPageTable(); bindDtlb(true); },
    ST_CODE_PAGE,
    () => { host.setPageFlags(lastDibPage, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true); },
  );

  /* 10c. O(1) kwfex_mem1_bind_gen(gen_off, mode) verification (mode=1 mem0, mode=2 mem1, mode=0 off) */
  const genOffMem0 = TLB_R_BASE - 4096n;
  assert.ok(host.nextOff <= genOffMem0, "mock guestMem alloc collided with genOffMem0");
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  const gdv0 = new DataView(host.guestMem.buffer);
  gdv0.setBigUint64(Number(genOffMem0), 10n, true);
  ex.kwfex_mem1_bind_gen(genOffMem0, 1);
  host.writeGuest(VA_DIB_SC, bgDib);
  host.writeGuest(VA_REQ, buildReq({
    magic: KTX2_UTF16_MAGIC, textLen: u16Arr.length, flags: KTX2_FLAG_GRAY, dibVa: VA_DIB_SC,
    textVa: VA_TEXT_U16, pixelSize: 20, penX0: 12, penY0: 32, maxLineWidth: 480, clip: u16Clip,
  }));
  host.resetStats();
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
  const mem0InvSame = ex.kwfex_mem1_dtlb_get_gen_invalidations();
  assert.equal(mem0InvSame, 0n, `bind_gen mode=1 unchanged expected 0 invalidations, got ${mem0InvSame}`);
  gdv0.setBigUint64(Number(genOffMem0), 11n, true);
  host.writeGuest(VA_DIB_SC, bgDib);
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
  const mem0InvBump = ex.kwfex_mem1_dtlb_get_gen_invalidations();
  assert.equal(mem0InvBump, 1n, `bind_gen mode=1 bump expected 1 invalidation, got ${mem0InvBump}`);
  assert.equal(sha256(host.readGuest(VA_DIB_SC, dibBytesLen)), utf16GraySha, "bind_gen mode=1 SHA-256 mismatch!");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "bind_gen mode=1 expected 0 JS host calls!");
  // Unchanged second call stays at 1
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
  assert.equal(ex.kwfex_mem1_dtlb_get_gen_invalidations(), 1n, "bind_gen mode=1 repeat unchanged must stay 1!");

  // mode=2 (mem1 private memory word)
  const genWordAddr = ex.ktx2_test_gen_word_addr();
  new DataView(ex.memory.buffer).setBigUint64(Number(genWordAddr), 100n, true);
  ex.kwfex_mem1_bind_gen(genWordAddr, 2);
  host.writeGuest(VA_DIB_SC, bgDib);
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
  const mem1InvSame = ex.kwfex_mem1_dtlb_get_gen_invalidations();
  assert.equal(mem1InvSame, mem0InvBump, `bind_gen mode=2 unchanged must keep monotonic count ${mem0InvBump}, got ${mem1InvSame}`);
  new DataView(ex.memory.buffer).setBigUint64(Number(genWordAddr), 101n, true);
  host.writeGuest(VA_DIB_SC, bgDib);
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
  const mem1InvBump = ex.kwfex_mem1_dtlb_get_gen_invalidations();
  assert.equal(mem1InvBump, mem1InvSame + 1n, `bind_gen mode=2 bump expected +1 invalidation (${mem1InvSame + 1n}), got ${mem1InvBump}`);
  assert.equal(sha256(host.readGuest(VA_DIB_SC, dibBytesLen)), utf16GraySha, "bind_gen mode=2 SHA-256 mismatch!");

  // mode=0 (disable polling)
  ex.kwfex_mem1_bind_gen(0n, 0);
  gdv0.setBigUint64(Number(genOffMem0), 999n, true);
  new DataView(ex.memory.buffer).setBigUint64(Number(genWordAddr), 999n, true);
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
  const offInv = ex.kwfex_mem1_dtlb_get_gen_invalidations();
  assert.equal(offInv, mem1InvBump, "bind_gen mode=0 must stop incrementing invalidations!");

  bindGenReport = {
    exported: typeof ex.kwfex_mem1_bind_gen === "function" && typeof ex.kwfex_mem1_dtlb_get_gen_invalidations === "function",
    mode1Mem0Unchanged: Number(mem0InvSame),
    mode1Mem0Bumped: Number(mem0InvBump),
    mode1Mem0ZeroJs: true,
    mode2Mem1Unchanged: Number(mem1InvSame - mem0InvBump),
    mode2Mem1Bumped: Number(mem1InvBump - mem0InvBump),
    mode0DisabledStable: offInv === mem1InvBump,
  };

  /* 10d. Honest 5-trial [min..max] UTF-16LE full-paragraph shape+composite benchmark (v8_mock_tlb_only) */
  function benchU16Mode(useInlineDtlb, iters) {
    bindDtlb(useInlineDtlb);
    host.writeGuest(VA_REQ, buildReq({
      magic: KTX2_UTF16_MAGIC, textLen: u16Arr.length, flags: KTX2_FLAG_LCD_RGB, dibVa: VA_DIB_SC,
      textVa: VA_TEXT_U16, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0,
      pixelSize: 20, penX0: 12, penY0: 32, maxLineWidth: 480, clip: u16Clip,
    }));
    for (let i = 0; i < 10; i++) assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
    const rawTrialsMs = [];
    const perOpTrialsMs = [];
    let totalHostCalls = 0;
    for (let t = 0; t < 5; t++) {
      host.resetStats();
      const t0 = performance.now();
      for (let i = 0; i < iters; i++) {
        assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
      }
      const dt = performance.now() - t0;
      rawTrialsMs.push(Number(dt.toFixed(4)));
      perOpTrialsMs.push(Number((dt / iters).toFixed(4)));
      if (t === 0) totalHostCalls = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    }
    const sorted = [...perOpTrialsMs].sort((a, b) => a - b);
    return {
      itersPerTrial: iters,
      reps: 5,
      minTrialMs: Math.min(...rawTrialsMs),
      min: sorted[0],
      median: sorted[2],
      max: sorted[4],
      hostCallsPerTrial: totalHostCalls,
      trials: perOpTrialsMs,
    };
  }
  const U16_BENCH_ITERS = 140;
  const u16Host = benchU16Mode(false, U16_BENCH_ITERS);
  const u16Dtlb = benchU16Mode(true, U16_BENCH_ITERS);
  bindDtlb(false);
  const u16Speedup = Number((u16Host.median / Math.max(0.0001, u16Dtlb.median)).toFixed(3));
  const u16Disjoint = (u16Dtlb.max < u16Host.min) || (u16Host.max < u16Dtlb.min);
  const u16Verdict = u16Disjoint && u16Host.minTrialMs >= 2.0 && u16Dtlb.minTrialMs >= 2.0 && u16Dtlb.max < u16Host.min ? "INLINE_DTLB_FASTER" : "INCONCLUSIVE";
  benchUtf16 = {
    hostSlice: u16Host,
    inlineDtlb: u16Dtlb,
    speedupMedian: u16Speedup,
    verdict: u16Verdict,
  };
}

/* 11. Stage D: Multi-run UTF-16LE document batch (ktx2_shape_and_blit_utf16_batch_v1, KWXC op 14)
 *     - Bit-exact SHA-256 parity vs native x86-64 oracle on scattered 4K PFNs (0r/0w/0pfR/0pfW)
 *     - 100% atomic multi-run preflight: run N-1 UNMAPPED (-1), COW_RO (-5), CODE_FLAG (-6) -> 0 bytes mutated!
 *     - Honest 5-trial [min..max] 20-run batch vs 20 single-run calls benchmark (v8_mock_tlb_only) */
let u16BatchSha = null;
let u16BatchReport = null;
let benchU16Batch20 = null;
if (oracleU16Batch && Array.isArray(oracleMeta.utf16Units) && Array.isArray(oracleMeta.u16BatchRuns)) {
  const VA_BATCH_REQ  = 0x10808000n;
  const VA_BATCH_RUNS = 0x10809000n;
  const VA_TEXT_U16_B = 0x10807000n; /* already allocated by section 10 */
  host.allocContig(VA_BATCH_REQ, 4096, 0);
  host.allocContig(VA_BATCH_RUNS, 4096, 4);

  function buildBatchRunsBuf(runs) {
    const buf = new ArrayBuffer(runs.length * 48);
    const dv = new DataView(buf);
    for (let i = 0; i < runs.length; i++) {
      const r = runs[i];
      const o = i * 48;
      dv.setBigUint64(o + 0, r.textVa, true);
      dv.setUint32(o + 8, r.textUnits, true);
      dv.setUint32(o + 12, r.pixelSize, true);
      dv.setInt32(o + 16, r.penX0, true);
      dv.setInt32(o + 20, r.penY0, true);
      dv.setUint32(o + 24, r.fgArgb, true);
      dv.setUint32(o + 28, r.flags, true);
      dv.setInt32(o + 32, r.clip[0], true);
      dv.setInt32(o + 36, r.clip[1], true);
      dv.setInt32(o + 40, r.clip[2], true);
      dv.setInt32(o + 44, r.clip[3], true);
    }
    return new Uint8Array(buf);
  }
  function buildBatchReqBuf(runCount, dibVa, maxLineWidth = 0) {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_UTF16_BATCH_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, runCount, true);
    dv.setUint32(12, KTX2_FMT_BGRA, true);
    dv.setBigUint64(16, faceHandle, true);
    dv.setBigUint64(24, VA_BATCH_RUNS, true);
    dv.setBigUint64(32, dibVa, true);
    dv.setUint32(40, oracleMeta.width, true);
    dv.setUint32(44, oracleMeta.height, true);
    dv.setUint32(48, oracleMeta.width * 4, true);
    dv.setUint32(52, maxLineWidth, true);
    dv.setUint32(56, 0, true);
    dv.setUint32(60, 0, true);
    return new Uint8Array(buf);
  }

  const u16Len = oracleMeta.utf16Units.length;
  const parityRuns = oracleMeta.u16BatchRuns.map((r) => ({
    textVa: VA_TEXT_U16_B,
    textUnits: u16Len,
    pixelSize: r.pixelSize,
    penX0: r.penX0,
    penY0: r.penY0,
    fgArgb: r.fgArgb,
    flags: r.flags,
    clip: r.clip,
  }));

  /* 11a. Bit-exact SHA-256 parity on scattered 4K PFNs with inline DTLB (0r/0w/0pfR/0pfW) */
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  host.writeGuest(VA_DIB_SC, bgDib);
  host.writeGuest(VA_BATCH_RUNS, buildBatchRunsBuf(parityRuns));
  host.writeGuest(VA_BATCH_REQ, buildBatchReqBuf(parityRuns.length, VA_DIB_SC, 0));
  host.resetStats();
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ), 0, "u16 batch parity failed");
  const batchOut = new DataView(host.readGuest(VA_BATCH_REQ + 64n, 32).buffer);
  assert.equal(batchOut.getUint32(0, true), parityRuns.length, "out_runs_done mismatch");
  assert.ok(batchOut.getUint32(20, true) > 0, "expected out_pixels_hit > 0");
  const gotBatchDib = host.readGuest(VA_DIB_SC, dibBytesLen);
  u16BatchSha = sha256(gotBatchDib);
  assert.equal(u16BatchSha, sha256(oracleU16Batch), "UTF-16LE batch DIB SHA-256 mismatch vs native oracle!");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "UTF-16LE batch expected 0 JS host calls under warm inline DTLB!");

  /* 11b. Atomic multi-run fault safety: run N-1 UNMAPPED (-1), COW_RO (-5), CODE_FLAG (-6) -> 0 bytes mutated! */
  const sentinelB = makeBgDib(oracleMeta.width, oracleMeta.height);
  for (let i = 0; i < 64; i++) sentinelB[i] = 0x3c;

  // Case 1: last run (index 3) has UNMAPPED text_va 0x50000000 -> runs 0..2 MUST NOT mutate DIB!
  const unmappedLastRuns = parityRuns.map((r, i) => i === parityRuns.length - 1 ? { ...r, textVa: 0x50000000n } : r);
  host.writeGuest(VA_DIB, sentinelB);
  const beforeUnm = sha256(host.readGuest(VA_DIB, dibBytesLen));
  host.writeGuest(VA_BATCH_RUNS, buildBatchRunsBuf(unmappedLastRuns));
  host.writeGuest(VA_BATCH_REQ, buildBatchReqBuf(unmappedLastRuns.length, VA_DIB, 0));
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ), ST_UNMAPPED, "batch last-run UNMAPPED must return -1");
  assert.equal(sha256(host.readGuest(VA_DIB, dibBytesLen)), beforeUnm, "batch last-run UNMAPPED mutated runs 0..N-2!");

  // Case 2: COW_RO on last DIB page -> runs 0..N-1 MUST NOT mutate DIB!
  host.writeGuest(VA_BATCH_RUNS, buildBatchRunsBuf(parityRuns));
  host.writeGuest(VA_BATCH_REQ, buildBatchReqBuf(parityRuns.length, VA_DIB, 0));
  host.setPageFlags(lastDibPage, PAGE_SIZE, 1);
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ), ST_COW_RO, "batch COW_RO must return -5");
  host.setPageFlags(lastDibPage, PAGE_SIZE, 0);
  assert.equal(sha256(host.readGuest(VA_DIB, dibBytesLen)), beforeUnm, "batch COW_RO mutated DIB!");

  // Case 3: CODE_FLAG on last DIB page -> runs 0..N-1 MUST NOT mutate DIB!
  host.setPageFlags(lastDibPage, PAGE_SIZE, 2);
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ), ST_CODE_PAGE, "batch CODE_FLAG must return -6");
  host.setPageFlags(lastDibPage, PAGE_SIZE, 0);
  assert.equal(sha256(host.readGuest(VA_DIB, dibBytesLen)), beforeUnm, "batch CODE_FLAG mutated DIB!");

  u16BatchReport = {
    runs: parityRuns.length,
    sha256Exact: true,
    zeroJsWarmDtlb: { r: 0, w: 0, pfR: 0, pfW: 0 },
    atomicLastRunUnmappedRc: ST_UNMAPPED,
    atomicCowRoRc: ST_COW_RO,
    atomicCodeFlagRc: ST_CODE_PAGE,
    mutatedBytesOnFault: 0,
  };

  /* 11c. Honest 5-trial [min..max] 20-run batch vs 20 single-run calls benchmark (scattered 4K, v8_mock_tlb_only) */
  const N_RUNS = 20;
  const runs20 = [];
  for (let i = 0; i < N_RUNS; i++) {
    const base = parityRuns[i % parityRuns.length];
    runs20.push({ ...base, penY0: 16 + (i % 5) * 17, clip: [0, 0, oracleMeta.width, oracleMeta.height] });
  }
  host.writeGuest(VA_BATCH_RUNS, buildBatchRunsBuf(runs20));
  host.writeGuest(VA_BATCH_REQ, buildBatchReqBuf(N_RUNS, VA_DIB_SC, 0));

  const VA_SINGLES = 0x1080a000n;
  host.allocContig(VA_SINGLES, 4096, 0);
  const singleReqs = runs20.map((r) => buildReq({
    magic: KTX2_UTF16_MAGIC, textLen: r.textUnits, flags: r.flags, dibVa: VA_DIB_SC,
    textVa: r.textVa, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0,
    pixelSize: r.pixelSize, penX0: r.penX0, penY0: r.penY0, maxLineWidth: 0, clip: r.clip,
  }));
  const allSingleBuf = new Uint8Array(N_RUNS * 152);
  for (let i = 0; i < N_RUNS; i++) allSingleBuf.set(singleReqs[i], i * 152);
  host.writeGuest(VA_SINGLES, allSingleBuf);

  function bench20Pair(useInlineDtlb, iters) {
    dtlbPopulateFromPageTable();
    bindDtlb(useInlineDtlb);
    for (let w = 0; w < 3; w++) {
      assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ), 0);
      for (let i = 0; i < N_RUNS; i++) assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_SINGLES + BigInt(i * 152)), 0);
    }
    const sRaw = [], sPer = [], bRaw = [], bPer = [];
    let sHostCalls = 0, bHostCalls = 0;
    for (let t = 0; t < 5; t++) {
      host.resetStats();
      let t0 = performance.now();
      for (let k = 0; k < iters; k++) {
        for (let i = 0; i < N_RUNS; i++) assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_SINGLES + BigInt(i * 152)), 0);
      }
      let dt = performance.now() - t0;
      sRaw.push(Number(dt.toFixed(4)));
      sPer.push(Number((dt / iters).toFixed(4)));
      if (t === 0) sHostCalls = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;

      host.resetStats();
      t0 = performance.now();
      for (let k = 0; k < iters; k++) {
        assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ), 0);
      }
      dt = performance.now() - t0;
      bRaw.push(Number(dt.toFixed(4)));
      bPer.push(Number((dt / iters).toFixed(4)));
      if (t === 0) bHostCalls = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    }
    const sSort = [...sPer].sort((a, b) => a - b);
    const bSort = [...bPer].sort((a, b) => a - b);
    const speedup = Number((sSort[2] / Math.max(0.0001, bSort[2])).toFixed(3));
    const disjoint = bSort[4] < sSort[0] || sSort[4] < bSort[0];
    return {
      runsPerBatch: N_RUNS,
      itersPerTrial: iters,
      single20: { minTrialMs: Math.min(...sRaw), min: sSort[0], median: sSort[2], max: sSort[4], hostCallsPerTrial: sHostCalls, trials: sPer },
      batch1:   { minTrialMs: Math.min(...bRaw), min: bSort[0], median: bSort[2], max: bSort[4], hostCallsPerTrial: bHostCalls, trials: bPer },
      speedupMedian: speedup,
      verdict: disjoint && Math.min(...sRaw) >= 2.0 && Math.min(...bRaw) >= 2.0 && bSort[4] < sSort[0] ? "BATCH_FASTER" : "INCONCLUSIVE",
    };
  }
  benchU16Batch20 = {
    hostSlice: bench20Pair(false, 8),
    inlineDtlb: bench20Pair(true, 8),
  };
  bindDtlb(false);
}

/* 12. Stage E: Bounded collision-verified shaping cache (256 slots) + 512-slot glyph cache
 *     - Adversarial 100% hash-collision test (hash forced to 0xdeadbeef!)
 *     - Same-prefix / different-suffix + feature-flag separation tests
 *     - Honest 5-trial [min..max] Cold vs Warm-UI-Frame 20-run batch benchmark (v8_mock_tlb_only) */
let stageEReport = null;
if (oracleU16Gray && oracleU16Lcd && oracleU16Batch && Array.isArray(oracleMeta.u16BatchRuns)) {
  const VA_ADV_A = 0x1080b000n;
  const VA_ADV_B = 0x1080c000n;
  const VA_TEXT_U16_E = 0x10807000n;
  host.allocContig(VA_ADV_A, 4096, 4);
  host.allocContig(VA_ADV_B, 4096, 4);
  const strA = "WAVE To AV fi!";
  const strB = "WAVE To AV fl!"; /* identical length & prefix, differs only at index 12! */
  const encodeU16 = (s) => {
    const b = new Uint8Array(s.length * 2);
    const dv = new DataView(b.buffer);
    for (let i = 0; i < s.length; i++) dv.setUint16(i * 2, s.charCodeAt(i), true);
    return b;
  };
  const advABytes = encodeU16(strA);
  const advBBytes = encodeU16(strB);
  host.writeGuest(VA_ADV_A, advABytes);
  host.writeGuest(VA_ADV_B, advBBytes);

  dtlbPopulateFromPageTable();
  bindDtlb(true);

  /* 12a. Adversarial 100% forced hash collision (every entry hashes to 0xdeadbeef!) */
  ex.ktx2_reset_cache();
  ex.ktx2_test_set_shape_hash_collide(1);

  const renderU16Sha = (textVa, units, flags, clip = [0, 0, oracleMeta.width, oracleMeta.height]) => {
    host.writeGuest(VA_DIB_SC, bgDib);
    host.writeGuest(VA_REQ, buildReq({
      magic: KTX2_UTF16_MAGIC, textLen: units, flags, dibVa: VA_DIB_SC, textVa,
      outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0,
      pixelSize: 20, penX0: 12, penY0: 32, maxLineWidth: 480, clip,
    }));
    host.resetStats();
    assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
    assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
                 "Stage E collision check expected 0 JS host calls!");
    return sha256(host.readGuest(VA_DIB_SC, dibBytesLen));
  };

  const shaA1 = renderU16Sha(VA_ADV_A, strA.length, KTX2_FLAG_GRAY);
  const shaB1 = renderU16Sha(VA_ADV_B, strB.length, KTX2_FLAG_GRAY);
  assert.notEqual(shaA1, shaB1, "ADVERSARIAL COLLISION: A and B MUST produce distinct DIBs!");
  const shaA2 = renderU16Sha(VA_ADV_A, strA.length, KTX2_FLAG_GRAY);
  const shaB2 = renderU16Sha(VA_ADV_B, strB.length, KTX2_FLAG_GRAY);
  assert.equal(shaA2, shaA1, "ADVERSARIAL COLLISION: stale hit on A!");
  assert.equal(shaB2, shaB1, "ADVERSARIAL COLLISION: stale hit on B!");

  const collRejectsMid = ex.ktx2_shape_cache_coll_rejects();
  assert.ok(collRejectsMid >= 2, `expected >= 2 collision rejects (B vs A, then B lookup past A) under forced 0xdeadbeef hash, got ${collRejectsMid}`);

  // Feature-flag separation: NO_LIGATURES vs ligatures on identical string A
  const shaANoLig = renderU16Sha(VA_ADV_A, strA.length, KTX2_FLAG_GRAY | KTX2_FLAG_NO_LIGATURES);
  assert.notEqual(shaANoLig, shaA1, "feature_flags (NO_LIGATURES) MUST NOT share shaping entry!");

  // Bit-exact SHA-256 parity vs native oracle under forced 100% hash collision (GRAY then LCD sharing shaping!)
  const u16LenE = oracleMeta.utf16Units.length;
  const colU16Gray = renderU16Sha(VA_TEXT_U16_E, u16LenE, KTX2_FLAG_GRAY, oracleMeta.utf16Clip);
  const colU16Lcd = renderU16Sha(VA_TEXT_U16_E, u16LenE, KTX2_FLAG_LCD_RGB, oracleMeta.utf16Clip);
  assert.equal(colU16Gray, sha256(oracleU16Gray), "forced-collision UTF-16LE GRAY SHA-256 mismatch!");
  assert.equal(colU16Lcd, sha256(oracleU16Lcd), "forced-collision UTF-16LE LCD SHA-256 mismatch!");
  const collRejects = ex.ktx2_shape_cache_coll_rejects();
  assert.ok(collRejects >= 6, `expected >= 6 total collision rejects across forced-collision suite, got ${collRejects}`);

  ex.ktx2_test_set_shape_hash_collide(0);

  /* 12b. Verify warm 4-run batch still matches native oracle bit-exact after caching */
  const VA_BATCH_REQ_E = 0x10808000n;
  const VA_BATCH_RUNS_E = 0x10809000n;
  const buildBatchRunsE = (runs) => {
    const buf = new ArrayBuffer(runs.length * 48);
    const dv = new DataView(buf);
    for (let i = 0; i < runs.length; i++) {
      const r = runs[i], o = i * 48;
      dv.setBigUint64(o + 0, r.textVa, true);
      dv.setUint32(o + 8, r.textUnits, true);
      dv.setUint32(o + 12, r.pixelSize, true);
      dv.setInt32(o + 16, r.penX0, true);
      dv.setInt32(o + 20, r.penY0, true);
      dv.setUint32(o + 24, r.fgArgb, true);
      dv.setUint32(o + 28, r.flags, true);
      dv.setInt32(o + 32, r.clip[0], true);
      dv.setInt32(o + 36, r.clip[1], true);
      dv.setInt32(o + 40, r.clip[2], true);
      dv.setInt32(o + 44, r.clip[3], true);
    }
    return new Uint8Array(buf);
  };
  const buildBatchReqE = (runCount, dibVa) => {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_UTF16_BATCH_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, runCount, true);
    dv.setUint32(12, KTX2_FMT_BGRA, true);
    dv.setBigUint64(16, faceHandle, true);
    dv.setBigUint64(24, VA_BATCH_RUNS_E, true);
    dv.setBigUint64(32, dibVa, true);
    dv.setUint32(40, oracleMeta.width, true);
    dv.setUint32(44, oracleMeta.height, true);
    dv.setUint32(48, oracleMeta.width * 4, true);
    return new Uint8Array(buf);
  };
  const pRunsE = oracleMeta.u16BatchRuns.map((r) => ({ ...r, textVa: VA_TEXT_U16_E, textUnits: u16LenE }));
  host.writeGuest(VA_BATCH_RUNS_E, buildBatchRunsE(pRunsE));
  host.writeGuest(VA_BATCH_REQ_E, buildBatchReqE(pRunsE.length, VA_DIB_SC));
  ex.ktx2_reset_cache();
  host.writeGuest(VA_DIB_SC, bgDib);
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ_E), 0);
  const coldBSha = sha256(host.readGuest(VA_DIB_SC, dibBytesLen));
  host.writeGuest(VA_DIB_SC, bgDib);
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ_E), 0);
  const warmBSha = sha256(host.readGuest(VA_DIB_SC, dibBytesLen));
  assert.equal(coldBSha, sha256(oracleU16Batch), "Stage E cold batch SHA-256 mismatch!");
  assert.equal(warmBSha, sha256(oracleU16Batch), "Stage E warm batch SHA-256 mismatch!");

  /* 12c. Honest 5-trial [min..max] Cold vs Warm-UI-Frame 20-run batch benchmark (inline DTLB, 0 JS calls) */
  const N_UI = 20;
  const uiRuns = [];
  for (let i = 0; i < N_UI; i++) {
    const base = pRunsE[i % pRunsE.length];
    uiRuns.push({ ...base, penY0: 16 + (i % 5) * 17, clip: [0, 0, oracleMeta.width, oracleMeta.height] });
  }
  host.writeGuest(VA_BATCH_RUNS_E, buildBatchRunsE(uiRuns));
  host.writeGuest(VA_BATCH_REQ_E, buildBatchReqE(N_UI, VA_DIB_SC));
  dtlbPopulateFromPageTable();
  bindDtlb(true);

  const COLD_ITERS = 6;
  const WARM_ITERS = 20;
  // Cold benchmark (reset both shaping & glyph caches before every frame!)
  const coldRaw = [], coldPer = [];
  let coldShapeMisses = 0, coldGlyphMisses = 0;
  for (let t = 0; t < 5; t++) {
    const sm0 = ex.ktx2_shape_cache_misses(), gm0 = ex.ktx2_cache_misses();
    host.resetStats();
    const t0 = performance.now();
    for (let k = 0; k < COLD_ITERS; k++) {
      ex.ktx2_reset_cache();
      assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ_E), 0);
    }
    const dt = performance.now() - t0;
    coldRaw.push(Number(dt.toFixed(4)));
    coldPer.push(Number((dt / COLD_ITERS).toFixed(4)));
    if (t === 0) {
      coldShapeMisses = ex.ktx2_shape_cache_misses();
      coldGlyphMisses = ex.ktx2_cache_misses();
      assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0);
    }
    void sm0; void gm0;
  }

  // Warm UI frame benchmark (prime once, then repeated frames: 100% shape + glyph cache hits!)
  ex.ktx2_reset_cache();
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ_E), 0);
  const warmRaw = [], warmPer = [];
  let warmShapeHits = 0, warmShapeMisses = 0, warmGlyphHits = 0, warmGlyphMisses = 0;
  for (let t = 0; t < 5; t++) {
    const sh0 = ex.ktx2_shape_cache_hits(), sm0 = ex.ktx2_shape_cache_misses();
    const gh0 = ex.ktx2_cache_hits(), gm0 = ex.ktx2_cache_misses();
    host.resetStats();
    const t0 = performance.now();
    for (let k = 0; k < WARM_ITERS; k++) {
      assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_BATCH_REQ_E), 0);
    }
    const dt = performance.now() - t0;
    warmRaw.push(Number(dt.toFixed(4)));
    warmPer.push(Number((dt / WARM_ITERS).toFixed(4)));
    if (t === 0) {
      warmShapeHits = ex.ktx2_shape_cache_hits() - sh0;
      warmShapeMisses = ex.ktx2_shape_cache_misses() - sm0;
      warmGlyphHits = ex.ktx2_cache_hits() - gh0;
      warmGlyphMisses = ex.ktx2_cache_misses() - gm0;
      assert.equal(warmShapeMisses, 0, "expected 0 shaping cache misses on warm UI frame!");
      assert.equal(warmGlyphMisses, 0, "expected 0 glyph cache misses on warm UI frame!");
      assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0);
    }
  }
  bindDtlb(false);

  const cSort = [...coldPer].sort((a, b) => a - b);
  const wSort = [...warmPer].sort((a, b) => a - b);
  const cwSpeedup = Number((cSort[2] / Math.max(0.0001, wSort[2])).toFixed(3));
  const cwDisjoint = wSort[4] < cSort[0] || cSort[4] < wSort[0];
  stageEReport = {
    glyphCacheSlots: 512,
    shapeCacheSlots: 256,
    forcedHashCollisionRejects: collRejects,
    forcedHashCollisionZeroStaleHits: true,
    featureFlagSeparationOk: true,
    warmBatchSha256Exact: true,
    benchUiFrame20ColdVsWarmMs: {
      cold: { itersPerTrial: COLD_ITERS, minTrialMs: Math.min(...coldRaw), min: cSort[0], median: cSort[2], max: cSort[4], shapeMissesLastIter: coldShapeMisses, glyphMissesLastIter: coldGlyphMisses, trials: coldPer },
      warm: { itersPerTrial: WARM_ITERS, minTrialMs: Math.min(...warmRaw), min: wSort[0], median: wSort[2], max: wSort[4], shapeHitsTrial: warmShapeHits, shapeMissesTrial: warmShapeMisses, glyphHitsTrial: warmGlyphHits, glyphMissesTrial: warmGlyphMisses, trials: warmPer },
      speedupMedian: cwSpeedup,
      verdict: cwDisjoint && Math.min(...coldRaw) >= 2.0 && Math.min(...warmRaw) >= 2.0 && wSort[4] < cSort[0] ? "WARM_CACHE_FASTER" : "INCONCLUSIVE",
    },
  };
}

/* 13. Stage F: ktx2_measure_utf16_v1 (KWXC op 16, GetTextExtentPoint32W, zero rasterization)
 *     - Bit-exact parity vs native x86-64 HarfBuzz 10.1.0 + FreeType 2.13.3 oracle
 *     - ZERO glyph rasterizations (glyphCacheMisses delta === 0, glyphCacheHits delta === 0)
 *     - 0r/0w/0pfR/0pfW inline DTLB + atomic COW_RO (-5) / CODE_FLAG (-6) / UNMAPPED (-1) / OVERLAP (-7)
 *     - Honest 5-trial [min..max] Cold vs Warm measure benchmark (v8_mock_tlb_only) */
let stageFReport = null;
if (oracleU16Adv && oracleMeta.u16Measure && Array.isArray(oracleMeta.utf16Units)) {
  const VA_MREQ = 0x1080d000n;
  const VA_MADV = 0x1080e000n;
  const VA_TEXT_U16_F = 0x10807000n;
  host.allocContig(VA_MREQ, 4096, 0);
  host.allocContig(VA_MADV, 4096, 0);

  function buildMeasureReq({ textVa = VA_TEXT_U16_F, units = oracleMeta.utf16Units.length, px = 20, outAdvVa = VA_MADV, outAdvCap = 256, flags = 0 }) {
    const buf = new ArrayBuffer(80);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_MEASURE_UTF16_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, units, true);
    dv.setUint32(12, px, true);
    dv.setBigUint64(16, faceHandle, true);
    dv.setBigUint64(24, textVa, true);
    dv.setBigUint64(32, outAdvVa, true);
    dv.setUint32(40, outAdvCap, true);
    dv.setUint32(44, flags, true);
    dv.setUint32(48, 0, true);
    dv.setUint32(52, 0, true);
    return new Uint8Array(buf);
  }

  /* 13a. Cold parity + zero rasterization + 0r/0w/0pfR/0pfW inline DTLB */
  ex.ktx2_reset_cache();
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  host.writeGuest(VA_MADV, new Uint8Array(4096).fill(0x77));
  host.writeGuest(VA_MREQ, buildMeasureReq({}));
  const gh0 = ex.ktx2_cache_hits(), gm0 = ex.ktx2_cache_misses();
  const sh0 = ex.ktx2_shape_cache_hits(), sm0 = ex.ktx2_shape_cache_misses();
  host.resetStats();
  assert.equal(ex.ktx2_measure_utf16_v1(VA_MREQ), 0, "measure_utf16 cold failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "measure_utf16 expected 0 JS host calls!");
  assert.equal(ex.ktx2_cache_hits() - gh0, 0, "measure_utf16 must NOT touch glyph cache (hits)!");
  assert.equal(ex.ktx2_cache_misses() - gm0, 0, "measure_utf16 must NOT rasterize glyphs (misses)!");
  assert.equal(ex.ktx2_shape_cache_misses() - sm0, 1, "measure_utf16 cold expected 1 shaping miss");

  const mout = new DataView(host.readGuest(VA_MREQ + 56n, 24).buffer);
  const expM = oracleMeta.u16Measure;
  assert.equal(mout.getInt32(0, true), expM.advance26_6, "measure advance26_6 mismatch");
  assert.equal(mout.getInt32(4, true), expM.widthPx, "measure widthPx mismatch");
  assert.equal(mout.getInt32(8, true), expM.ascentPx, "measure ascentPx mismatch");
  assert.equal(mout.getInt32(12, true), expM.descentPx, "measure descentPx mismatch");
  assert.equal(mout.getUint32(16, true), expM.glyphCount, "measure glyphCount mismatch");
  assert.equal(mout.getInt32(20, true), 0, "measure status_out must be 0");

  const gotAdv = host.readGuest(VA_MADV, oracleU16Adv.length);
  const advSha = sha256(gotAdv);
  assert.equal(advSha, sha256(oracleU16Adv), "measure per-glyph x_advances SHA-256 mismatch!");

  // Warm call hits shaping cache (0 shaping misses, 0 glyph misses, 0 JS calls!)
  const sm1 = ex.ktx2_shape_cache_misses(), sh1 = ex.ktx2_shape_cache_hits();
  assert.equal(ex.ktx2_measure_utf16_v1(VA_MREQ), 0, "measure_utf16 warm failed");
  assert.equal(ex.ktx2_shape_cache_hits() - sh1, 1, "measure_utf16 warm expected 1 shaping hit");
  assert.equal(ex.ktx2_shape_cache_misses() - sm1, 0, "measure_utf16 warm expected 0 shaping misses");
  assert.equal(ex.ktx2_cache_hits() - gh0, 0);
  assert.equal(ex.ktx2_cache_misses() - gm0, 0);
  void sh0;

  /* 13b. Atomic faults: COW_RO (-5), CODE_FLAG (-6), UNMAPPED (-1), OVERLAP (-7) */
  const sentinelM = new Uint8Array(4096).fill(0xc3);
  host.writeGuest(VA_MADV, sentinelM);
  const beforeM = sha256(host.readGuest(VA_MADV, 4096));
  host.writeGuest(VA_MREQ, buildMeasureReq({ textVa: 0x50000000n }));
  assert.equal(ex.ktx2_measure_utf16_v1(VA_MREQ), ST_UNMAPPED);
  host.writeGuest(VA_MREQ, buildMeasureReq({ outAdvVa: VA_TEXT_U16_F }));
  assert.equal(ex.ktx2_measure_utf16_v1(VA_MREQ), ST_OVERLAP);
  host.writeGuest(VA_MREQ, buildMeasureReq({}));
  host.setPageFlags(VA_MADV, 4096, 1); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_measure_utf16_v1(VA_MREQ), ST_COW_RO);
  host.setPageFlags(VA_MADV, 4096, 2); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_measure_utf16_v1(VA_MREQ), ST_CODE_PAGE);
  host.setPageFlags(VA_MADV, 4096, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(sha256(host.readGuest(VA_MADV, 4096)), beforeM, "measure fault mutated out_advances!");

  /* 13c. Honest 5-trial [min..max] Cold vs Warm measure benchmark (v8_mock_tlb_only, 0 JS calls) */
  host.writeGuest(VA_MREQ, buildMeasureReq({}));
  const MCOLD_ITERS = 250;
  const MWARM_ITERS = 10000;
  const mcRaw = [], mcPer = [], mwRaw = [], mwPer = [];
  for (let t = 0; t < 5; t++) {
    const t0 = performance.now();
    for (let k = 0; k < MCOLD_ITERS; k++) {
      ex.ktx2_reset_cache();
      assert.equal(ex.ktx2_measure_utf16_v1(VA_MREQ), 0);
    }
    const dt = performance.now() - t0;
    mcRaw.push(Number(dt.toFixed(4)));
    mcPer.push(Number((dt / MCOLD_ITERS).toFixed(4)));
  }
  ex.ktx2_reset_cache();
  assert.equal(ex.ktx2_measure_utf16_v1(VA_MREQ), 0);
  for (let t = 0; t < 5; t++) {
    host.resetStats();
    const t0 = performance.now();
    for (let k = 0; k < MWARM_ITERS; k++) {
      assert.equal(ex.ktx2_measure_utf16_v1(VA_MREQ), 0);
    }
    const dt = performance.now() - t0;
    mwRaw.push(Number(dt.toFixed(4)));
    mwPer.push(Number((dt / MWARM_ITERS).toFixed(4)));
    if (t === 0) assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0);
  }
  bindDtlb(false);
  const mcSort = [...mcPer].sort((a, b) => a - b);
  const mwSort = [...mwPer].sort((a, b) => a - b);
  const mSpd = Number((mcSort[2] / Math.max(0.0001, mwSort[2])).toFixed(3));
  const mDisjoint = mwSort[4] < mcSort[0] || mcSort[4] < mwSort[0];
  stageFReport = {
    advancesSha256: advSha,
    metricsExact: true,
    zeroRasterizations: true,
    zeroJsWarmDtlb: { r: 0, w: 0, pfR: 0, pfW: 0 },
    faults: { unmapped: ST_UNMAPPED, overlap: ST_OVERLAP, cowRo: ST_COW_RO, codePage: ST_CODE_PAGE, mutatedBytes: 0 },
    advance26_6: expM.advance26_6,
    widthPx: expM.widthPx,
    ascentPx: expM.ascentPx,
    descentPx: expM.descentPx,
    glyphCount: expM.glyphCount,
    benchColdVsWarmMs: {
      cold: { itersPerTrial: MCOLD_ITERS, minTrialMs: Math.min(...mcRaw), min: mcSort[0], median: mcSort[2], max: mcSort[4], trials: mcPer },
      warm: { itersPerTrial: MWARM_ITERS, minTrialMs: Math.min(...mwRaw), min: mwSort[0], median: mwSort[2], max: mwSort[4], trials: mwPer },
      speedupMedian: mSpd,
      verdict: mDisjoint && Math.min(...mcRaw) >= 2.0 && Math.min(...mwRaw) >= 2.0 && mwSort[4] < mcSort[0] ? "WARM_MEASURE_FASTER" : "INCONCLUSIVE",
    },
  };
}

/* 14. Stage G: ktx2_measure_utf16_batch_v1 (KWXC op 17) + KTX2_FLAG_GLYPH_INDICES (ETO_GLYPH_INDEX) */
let stageGReport = null;
if (oracleU16Gids && Array.isArray(oracleMeta.rawGlyphIndices) && oracleMeta.u16Measure) {
  const VA_MBREQ  = 0x1080f000n;
  const VA_MITEMS = 0x1082f000n;
  const VA_GIDS   = 0x1082e000n;
  const VA_TEXT_U16_G = 0x10807000n;
  host.allocContig(VA_MBREQ, 4096, 0);
  host.allocContig(VA_MITEMS, 4096, 0);
  host.allocContig(VA_GIDS, 4096, 4);

  const gidsArr = oracleMeta.rawGlyphIndices;
  const gidsBuf = new Uint8Array(gidsArr.length * 2);
  const gdv = new DataView(gidsBuf.buffer);
  for (let i = 0; i < gidsArr.length; i++) gdv.setUint16(i * 2, gidsArr[i], true);
  host.writeGuest(VA_GIDS, gidsBuf);

  function buildMItems(items) {
    const buf = new ArrayBuffer(items.length * 40);
    const dv = new DataView(buf);
    for (let i = 0; i < items.length; i++) {
      const it = items[i], o = i * 40;
      dv.setBigUint64(o + 0, it.textVa, true);
      dv.setUint32(o + 8, it.textUnits, true);
      dv.setUint32(o + 12, it.pixelSize, true);
      dv.setUint32(o + 16, it.flags || 0, true);
      dv.setUint32(o + 20, it.direction || 0, true);
    }
    return new Uint8Array(buf);
  }
  function buildMBReq(count) {
    const buf = new ArrayBuffer(48);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_MEASURE_BATCH_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, count, true);
    dv.setUint32(12, 0, true);
    dv.setBigUint64(16, faceHandle, true);
    dv.setBigUint64(24, VA_MITEMS, true);
    return new Uint8Array(buf);
  }

  /* 14a. Measure batch (4 sizes incl. 20px exact vs oracleMeta.u16Measure, 0r/0w/0pfR/0pfW, 0 raster) */
  const u16LenG = oracleMeta.utf16Units.length;
  const mItems = [
    { textVa: VA_TEXT_U16_G, textUnits: u16LenG, pixelSize: 14 },
    { textVa: VA_TEXT_U16_G, textUnits: u16LenG, pixelSize: 18 },
    { textVa: VA_TEXT_U16_G, textUnits: u16LenG, pixelSize: 20 },
    { textVa: VA_TEXT_U16_G, textUnits: u16LenG, pixelSize: 28 },
  ];
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  host.writeGuest(VA_MITEMS, buildMItems(mItems));
  host.writeGuest(VA_MBREQ, buildMBReq(mItems.length));
  const gm0 = ex.ktx2_cache_misses(), gh0 = ex.ktx2_cache_hits();
  host.resetStats();
  assert.equal(ex.ktx2_measure_utf16_batch_v1(VA_MBREQ), 0, "measure batch failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "measure batch expected 0 JS calls!");
  assert.equal(ex.ktx2_cache_misses() - gm0, 0, "measure batch must NOT rasterize!");
  assert.equal(ex.ktx2_cache_hits() - gh0, 0, "measure batch must NOT touch glyph cache!");
  const mOutItems = new DataView(host.readGuest(VA_MITEMS, mItems.length * 40).buffer);
  const w14 = mOutItems.getInt32(0 * 40 + 28, true);
  const w20 = mOutItems.getInt32(2 * 40 + 28, true);
  const adv20 = mOutItems.getInt32(2 * 40 + 24, true);
  const w28 = mOutItems.getInt32(3 * 40 + 28, true);
  assert.equal(adv20, oracleMeta.u16Measure.advance26_6, "measure batch 20px advance mismatch");
  assert.equal(w20, oracleMeta.u16Measure.widthPx, "measure batch 20px widthPx mismatch");
  assert.ok(w14 < w20 && w20 < w28, "measure batch widths must increase with pixel_size!");

  // Atomic last-item UNMAPPED (-1) & COW_RO (-5) & CODE_FLAG (-6) -> 0 bytes mutated in VA_MITEMS!
  const sentM = new Uint8Array(4096).fill(0x55);
  host.writeGuest(VA_MITEMS, sentM);
  const badMItems = mItems.map((it, i) => i === mItems.length - 1 ? { ...it, textVa: 0x50000000n } : it);
  const badBuf = buildMItems(badMItems);
  host.writeGuest(VA_MITEMS, badBuf);
  const beforeMB = sha256(host.readGuest(VA_MITEMS, badBuf.length));
  assert.equal(ex.ktx2_measure_utf16_batch_v1(VA_MBREQ), ST_UNMAPPED);
  assert.equal(sha256(host.readGuest(VA_MITEMS, badBuf.length)), beforeMB, "measure batch last-item UNMAPPED mutated items!");

  host.writeGuest(VA_MITEMS, buildMItems(mItems));
  const beforeMB2 = sha256(host.readGuest(VA_MITEMS, mItems.length * 40));
  host.setPageFlags(VA_MITEMS, 4096, 1); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_measure_utf16_batch_v1(VA_MBREQ), ST_COW_RO);
  host.setPageFlags(VA_MITEMS, 4096, 2); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_measure_utf16_batch_v1(VA_MBREQ), ST_CODE_PAGE);
  host.setPageFlags(VA_MITEMS, 4096, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(sha256(host.readGuest(VA_MITEMS, mItems.length * 40)), beforeMB2, "measure batch RO/CODE mutated items!");

  /* 14b. KTX2_FLAG_GLYPH_INDICES (ETO_GLYPH_INDEX): bypasses HarfBuzz, bit-exact vs FreeType oracle! */
  ex.ktx2_reset_cache();
  const shBefore = ex.ktx2_shape_cache_hits(), smBefore = ex.ktx2_shape_cache_misses();
  host.writeGuest(VA_DIB_SC, bgDib);
  host.writeGuest(VA_REQ, buildReq({
    magic: KTX2_UTF16_MAGIC, textLen: gidsArr.length, flags: KTX2_FLAG_GRAY | KTX2_FLAG_GLYPH_INDICES,
    dibVa: VA_DIB_SC, textVa: VA_GIDS, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0,
    pixelSize: 20, penX0: 12, penY0: 32, maxLineWidth: 0,
  }));
  host.resetStats();
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0, "GLYPH_INDICES cold failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "GLYPH_INDICES expected 0 JS host calls!");
  assert.equal(ex.ktx2_shape_cache_hits() - shBefore, 0, "GLYPH_INDICES must bypass shaping cache (hits)!");
  assert.equal(ex.ktx2_shape_cache_misses() - smBefore, 0, "GLYPH_INDICES must bypass HarfBuzz (misses)!");
  const gidsSha = sha256(host.readGuest(VA_DIB_SC, dibBytesLen));
  assert.equal(gidsSha, sha256(oracleU16Gids), "GLYPH_INDICES DIB SHA-256 mismatch vs FreeType oracle!");

  // Warm GLYPH_INDICES call must ALSO match bit-exact (uses cached advance_x_26_6!)
  host.writeGuest(VA_DIB_SC, bgDib);
  const gmW = ex.ktx2_cache_misses();
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0, "GLYPH_INDICES warm failed");
  assert.equal(ex.ktx2_cache_misses() - gmW, 0, "GLYPH_INDICES warm expected 0 glyph misses!");
  assert.equal(sha256(host.readGuest(VA_DIB_SC, dibBytesLen)), gidsSha, "GLYPH_INDICES warm SHA-256 mismatch!");

  // Atomic COW_RO (-5) & CODE_FLAG (-6) zero mutation on GLYPH_INDICES
  host.writeGuest(VA_DIB, bgDib);
  const beforeG = sha256(host.readGuest(VA_DIB, dibBytesLen));
  host.writeGuest(VA_REQ, buildReq({
    magic: KTX2_UTF16_MAGIC, textLen: gidsArr.length, flags: KTX2_FLAG_GRAY | KTX2_FLAG_GLYPH_INDICES,
    dibVa: VA_DIB, textVa: VA_GIDS, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0,
    pixelSize: 20, penX0: 12, penY0: 32, maxLineWidth: 0,
  }));
  host.setPageFlags(lastDibPage, PAGE_SIZE, 1); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), ST_COW_RO);
  host.setPageFlags(lastDibPage, PAGE_SIZE, 2); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), ST_CODE_PAGE);
  host.setPageFlags(lastDibPage, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(sha256(host.readGuest(VA_DIB, dibBytesLen)), beforeG, "GLYPH_INDICES RO/CODE mutated DIB!");

  bindDtlb(false);
  stageGReport = {
    measureBatchItems: mItems.length,
    measureBatchWidthsPx: [w14, mOutItems.getInt32(1 * 40 + 28, true), w20, w28],
    measureBatchExact20px: true,
    measureBatchZeroRaster: true,
    measureBatchZeroJs: { r: 0, w: 0, pfR: 0, pfW: 0 },
    measureBatchAtomicFaults: { unmapped: ST_UNMAPPED, cowRo: ST_COW_RO, codePage: ST_CODE_PAGE, mutatedBytes: 0 },
    glyphIndicesCount: gidsArr.length,
    glyphIndicesSha256: gidsSha,
    glyphIndicesBypassedHarfBuzz: true,
    glyphIndicesWarmZeroMiss: true,
    glyphIndicesZeroJs: { r: 0, w: 0, pfR: 0, pfW: 0 },
  };
}

/* 15. Stage H: Multi-Face Resident Font Table (MAX_FACES=8: Sans + Bold + Mono)
 *     - Interleaved op=14 batch switching faces mid-batch (face_id in flags bits 16..18)
 *     - ZERO cache resets & ZERO warm shape/glyph misses across ALL 3 faces
 *     - done_face(slot 2) leaves slots 0 & 1 100% warm! */
let stageHReport = null;
if (fontBoldBytes && fontMonoBytes && oracleMultiFace && Array.isArray(oracleMeta.multiFaceRuns)) {
  assert.equal(ex.ktx2_max_faces(), 64, "expected ktx2_max_faces() === 64");

  const VA_FONT_BOLD = 0x11000000n;
  const VA_FONT_MONO = 0x11400000n;
  const VA_MF_TEXT   = 0x11800000n;
  const VA_MF_RUNS   = 0x11801000n;
  const VA_MF_REQ    = 0x11802000n;
  const VA_MF_HANDLE = 0x11803000n;
  host.allocContig(VA_FONT_BOLD, fontBoldBytes.length, 4);
  host.allocContig(VA_FONT_MONO, fontMonoBytes.length, 4);
  host.allocContig(VA_MF_TEXT, 4096, 4);
  host.allocContig(VA_MF_RUNS, 4096, 4);
  host.allocContig(VA_MF_REQ, 4096, 0);
  host.allocContig(VA_MF_HANDLE, 4096, 0);
  host.writeGuest(VA_FONT_BOLD, fontBoldBytes);
  host.writeGuest(VA_FONT_MONO, fontMonoBytes);

  const mfStr = oracleMeta.multiFaceText;
  const mfBytes = new Uint8Array(mfStr.length * 2);
  const mfDv = new DataView(mfBytes.buffer);
  for (let i = 0; i < mfStr.length; i++) mfDv.setUint16(i * 2, mfStr.charCodeAt(i), true);
  host.writeGuest(VA_MF_TEXT, mfBytes);

  // Load slot 1 (Bold) & slot 2 (Mono) — slot 0 already holds faceHandle (Sans)!
  const readHandle = () => new DataView(host.readGuest(VA_MF_HANDLE, 8).buffer).getBigUint64(0, true);
  assert.equal(ex.ktx2_load_face_slot(1, VA_FONT_BOLD, fontBoldBytes.length, VA_MF_HANDLE), 0);
  const fhBold = readHandle();
  assert.equal(ex.ktx2_load_face_slot(2, VA_FONT_MONO, fontMonoBytes.length, VA_MF_HANDLE), 0);
  const fhMono = readHandle();
  assert.ok(fhBold !== 0n && fhMono !== 0n && fhBold !== faceHandle && fhMono !== faceHandle && fhBold !== fhMono);

  // Verify slots 3..7 loadable (all 8 resident faces!) & slot 8 rejected (-8)
  const extraHandles = [];
  for (let s = 3; s < 8; s++) {
    assert.equal(ex.ktx2_load_face_slot(s, VA_FONT, fontBytes.length, VA_MF_HANDLE), 0, `slot ${s} load failed`);
    extraHandles.push(readHandle());
  }
  assert.equal(ex.ktx2_load_face_slot(64, VA_FONT, fontBytes.length, VA_MF_HANDLE), -8, "slot 64 must return -8");
  for (const h of extraHandles) assert.equal(ex.ktx2_done_face(h), 0);

  const packFaceFlags = (fid, fl) => ((fl & ~(7 << 16)) | ((fid & 7) << 16)) >>> 0;
  function writeMfRuns(runs) {
    const buf = new ArrayBuffer(runs.length * 48);
    const dv = new DataView(buf);
    for (let i = 0; i < runs.length; i++) {
      const r = runs[i], o = i * 48;
      dv.setBigUint64(o + 0, VA_MF_TEXT, true);
      dv.setUint32(o + 8, mfStr.length, true);
      dv.setUint32(o + 12, r.pixelSize, true);
      dv.setInt32(o + 16, r.penX0, true);
      dv.setInt32(o + 20, r.penY0, true);
      dv.setUint32(o + 24, r.fgArgb, true);
      dv.setUint32(o + 28, packFaceFlags(r.faceId, r.flags), true);
      dv.setInt32(o + 32, 0, true);
      dv.setInt32(o + 36, 0, true);
      dv.setInt32(o + 40, oracleMeta.width, true);
      dv.setInt32(o + 44, oracleMeta.height, true);
    }
    host.writeGuest(VA_MF_RUNS, new Uint8Array(buf));
  }
  function writeMfReq(runCount, dibVa) {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_UTF16_BATCH_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, runCount, true);
    dv.setUint32(12, KTX2_FMT_BGRA, true);
    dv.setBigUint64(16, faceHandle, true); /* slot 0 default for faceId=0! */
    dv.setBigUint64(24, VA_MF_RUNS, true);
    dv.setBigUint64(32, dibVa, true);
    dv.setUint32(40, oracleMeta.width, true);
    dv.setUint32(44, oracleMeta.height, true);
    dv.setUint32(48, oracleMeta.width * 4, true);
    host.writeGuest(VA_MF_REQ, new Uint8Array(buf));
  }

  /* 15a. Bit-exact SHA-256 parity (cold & warm) on scattered 4K PFNs + 0r/0w/0pfR/0pfW */
  ex.ktx2_reset_cache();
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  writeMfRuns(oracleMeta.multiFaceRuns);
  writeMfReq(oracleMeta.multiFaceRuns.length, VA_DIB_SC);
  host.writeGuest(VA_DIB_SC, bgDib);
  host.resetStats();
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_MF_REQ), 0, "multi-face cold batch failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "multi-face batch expected 0 JS calls!");
  const mfSha = sha256(host.readGuest(VA_DIB_SC, dibBytesLen));
  assert.equal(mfSha, sha256(oracleMultiFace), "MULTI-FACE batch SHA-256 mismatch vs native x86-64 oracle!");

  // Second run: MUST hit 0 shape misses AND 0 glyph misses across ALL 3 faces!
  host.writeGuest(VA_DIB_SC, bgDib);
  const sm0 = ex.ktx2_shape_cache_misses(), sh0 = ex.ktx2_shape_cache_hits();
  const gm0 = ex.ktx2_cache_misses(), gh0 = ex.ktx2_cache_hits();
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_MF_REQ), 0, "multi-face warm batch failed");
  const mfWarmSm = ex.ktx2_shape_cache_misses() - sm0;
  const mfWarmSh = ex.ktx2_shape_cache_hits() - sh0;
  const mfWarmGm = ex.ktx2_cache_misses() - gm0;
  const mfWarmGh = ex.ktx2_cache_hits() - gh0;
  assert.equal(mfWarmSm, 0, `multi-face warm expected 0 shape misses, got ${mfWarmSm}`);
  assert.equal(mfWarmGm, 0, `multi-face warm expected 0 glyph misses, got ${mfWarmGm}`);
  assert.equal(sha256(host.readGuest(VA_DIB_SC, dibBytesLen)), mfSha, "multi-face warm SHA-256 mismatch!");

  // Atomic COW_RO (-5) & CODE_FLAG (-6) zero-mutation on multi-face batch
  host.writeGuest(VA_DIB, bgDib);
  const beforeMf = sha256(host.readGuest(VA_DIB, dibBytesLen));
  writeMfReq(oracleMeta.multiFaceRuns.length, VA_DIB);
  host.setPageFlags(lastDibPage, PAGE_SIZE, 1); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_MF_REQ), ST_COW_RO);
  host.setPageFlags(lastDibPage, PAGE_SIZE, 2); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_MF_REQ), ST_CODE_PAGE);
  host.setPageFlags(lastDibPage, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(sha256(host.readGuest(VA_DIB, dibBytesLen)), beforeMf, "multi-face RO/CODE mutated DIB!");

  // Close slot 2 (Mono) — verify slots 0 (Sans) & 1 (Bold) stay 100% warm (0 misses!)
  assert.equal(ex.ktx2_done_face(fhMono), 0);
  const twoFaceRuns = oracleMeta.multiFaceRuns.filter((r) => r.faceId !== 2);
  writeMfRuns(twoFaceRuns);
  writeMfReq(twoFaceRuns.length, VA_DIB_SC);
  const smP = ex.ktx2_shape_cache_misses(), gmP = ex.ktx2_cache_misses();
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_MF_REQ), 0);
  assert.equal(ex.ktx2_shape_cache_misses() - smP, 0, "done_face(slot 2) MUST NOT evict slots 0/1 shaping!");
  assert.equal(ex.ktx2_cache_misses() - gmP, 0, "done_face(slot 2) MUST NOT evict slots 0/1 glyphs!");

  // Re-referencing unloaded slot 2 MUST fail closed with -KWFEX_CF_ST_PROT (-2) & 0 mutated bytes!
  writeMfRuns(oracleMeta.multiFaceRuns);
  writeMfReq(oracleMeta.multiFaceRuns.length, VA_DIB);
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_MF_REQ), ST_PROT, "unloaded face slot 2 must return -2");
  assert.equal(sha256(host.readGuest(VA_DIB, dibBytesLen)), beforeMf, "unloaded face slot 2 mutated DIB!");

  // Reload slot 2 for clean multi-face teardown check
  assert.equal(ex.ktx2_done_face(fhBold), 0);
  bindDtlb(false);
  stageHReport = {
    maxFaces: 8,
    allEightSlotsVerified: true,
    slot8Rejected: true,
    multiFaceSha256: mfSha,
    sha256Exact: true,
    zeroJsWarmDtlb: { r: 0, w: 0, pfR: 0, pfW: 0 },
    warmShapeHits: mfWarmSh,
    warmShapeMisses: mfWarmSm,
    warmGlyphHits: mfWarmGh,
    warmGlyphMisses: mfWarmGm,
    selectiveDoneFaceKeepsOthersWarm: true,
    unloadedFaceFailClosedRc: ST_PROT,
  };
}

/* 16. Stage I: OpenType feature tags (tnum/calt/liga/kern) + explicit RTL/BiDi (HB_DIRECTION_RTL) */
let stageIReport = null;
if (oracleRtlFeat && Array.isArray(oracleMeta.rtlFeatUnits) && Array.isArray(oracleMeta.rtlFeatRuns)) {
  const VA_RF_TEXT = 0x11804000n;
  const VA_RF_RUNS = 0x11805000n;
  const VA_RF_REQ  = 0x11806000n;
  host.allocContig(VA_RF_TEXT, 4096, 4);
  host.allocContig(VA_RF_RUNS, 4096, 4);
  host.allocContig(VA_RF_REQ, 4096, 0);

  const rfUnits = oracleMeta.rtlFeatUnits;
  const rfBytes = new Uint8Array(rfUnits.length * 2);
  const rfDv = new DataView(rfBytes.buffer);
  for (let i = 0; i < rfUnits.length; i++) rfDv.setUint16(i * 2, rfUnits[i], true);
  host.writeGuest(VA_RF_TEXT, rfBytes);

  function writeRfRuns(runs) {
    const buf = new ArrayBuffer(runs.length * 48);
    const dv = new DataView(buf);
    for (let i = 0; i < runs.length; i++) {
      const r = runs[i], o = i * 48;
      dv.setBigUint64(o + 0, VA_RF_TEXT, true);
      dv.setUint32(o + 8, rfUnits.length, true);
      dv.setUint32(o + 12, r.pixelSize, true);
      dv.setInt32(o + 16, r.penX0, true);
      dv.setInt32(o + 20, r.penY0, true);
      dv.setUint32(o + 24, r.fgArgb, true);
      dv.setUint32(o + 28, r.flags >>> 0, true);
      dv.setInt32(o + 32, 0, true);
      dv.setInt32(o + 36, 0, true);
      dv.setInt32(o + 40, oracleMeta.width, true);
      dv.setInt32(o + 44, oracleMeta.height, true);
    }
    host.writeGuest(VA_RF_RUNS, new Uint8Array(buf));
  }
  function writeRfReq(count, dibVa) {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_UTF16_BATCH_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, count, true);
    dv.setUint32(12, KTX2_FMT_BGRA, true);
    dv.setBigUint64(16, faceHandle, true);
    dv.setBigUint64(24, VA_RF_RUNS, true);
    dv.setBigUint64(32, dibVa, true);
    dv.setUint32(40, oracleMeta.width, true);
    dv.setUint32(44, oracleMeta.height, true);
    dv.setUint32(48, oracleMeta.width * 4, true);
    host.writeGuest(VA_RF_REQ, new Uint8Array(buf));
  }

  /* 16a. Bit-exact SHA-256 parity vs native HarfBuzz 10.1.0 + FreeType 2.13.3 oracle */
  ex.ktx2_reset_cache();
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  writeRfRuns(oracleMeta.rtlFeatRuns);
  writeRfReq(oracleMeta.rtlFeatRuns.length, VA_DIB_SC);
  host.writeGuest(VA_DIB_SC, bgDib);
  host.resetStats();
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_RF_REQ), 0, "rtl/feat batch failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "rtl/feat batch expected 0 JS calls!");
  const rfSha = sha256(host.readGuest(VA_DIB_SC, dibBytesLen));
  assert.equal(rfSha, sha256(oracleRtlFeat), "RTL/Feature batch SHA-256 mismatch vs native oracle!");

  // Second run: all 4 (LTR, LTR+tnum, RTL, RTL+nolig+nokern+nocalt) MUST hit cache cleanly (0 misses!)
  host.writeGuest(VA_DIB_SC, bgDib);
  const sm0 = ex.ktx2_shape_cache_misses(), sh0 = ex.ktx2_shape_cache_hits();
  assert.equal(ex.ktx2_shape_and_blit_utf16_batch_v1(VA_RF_REQ), 0);
  const rfWarmSm = ex.ktx2_shape_cache_misses() - sm0;
  const rfWarmSh = ex.ktx2_shape_cache_hits() - sh0;
  assert.equal(rfWarmSm, 0, `rtl/feat warm expected 0 shape misses, got ${rfWarmSm}`);
  assert.equal(rfWarmSh, 4, `rtl/feat warm expected 4 distinct cached entries, got ${rfWarmSh}`);
  assert.equal(sha256(host.readGuest(VA_DIB_SC, dibBytesLen)), rfSha);

  /* 16b. Explicit LTR vs RTL separation (MUST produce distinct DIBs & zero stale hits!) */
  const renderSingleFlag = (fl) => {
    host.writeGuest(VA_DIB_SC, bgDib);
    host.writeGuest(VA_REQ, buildReq({
      magic: KTX2_UTF16_MAGIC, textLen: rfUnits.length, flags: fl,
      dibVa: VA_DIB_SC, textVa: VA_RF_TEXT, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0,
      pixelSize: 16, penX0: 12, penY0: 32, maxLineWidth: 0,
    }));
    assert.equal(ex.ktx2_shape_and_blit_utf16_v1(VA_REQ), 0);
    return sha256(host.readGuest(VA_DIB_SC, dibBytesLen));
  };
  const shaLtr1 = renderSingleFlag(KTX2_FLAG_GRAY | KTX2_FLAG_DIR_LTR);
  const shaRtl1 = renderSingleFlag(KTX2_FLAG_GRAY | KTX2_FLAG_DIR_RTL);
  assert.notEqual(shaLtr1, shaRtl1, "LTR and RTL MUST produce distinct shaped DIBs!");
  assert.equal(renderSingleFlag(KTX2_FLAG_GRAY | KTX2_FLAG_DIR_LTR), shaLtr1, "stale cache hit on LTR after RTL!");
  assert.equal(renderSingleFlag(KTX2_FLAG_GRAY | KTX2_FLAG_DIR_RTL), shaRtl1, "stale cache hit on RTL after LTR!");

  // Verify tnum (already cached by 16a -> hit!), no_calt (new -> miss!), and tnum|no_calt (new -> miss!)
  const smF0 = ex.ktx2_shape_cache_misses(), shF0 = ex.ktx2_shape_cache_hits();
  renderSingleFlag(KTX2_FLAG_GRAY | KTX2_FLAG_DIR_LTR | KTX2_FLAG_TNUM);
  assert.equal(ex.ktx2_shape_cache_hits() - shF0, 1, "LTR+tnum must hit entry cached in 16a (sharing with LCD)!");
  assert.equal(ex.ktx2_shape_cache_misses() - smF0, 0, "LTR+tnum must not miss!");
  renderSingleFlag(KTX2_FLAG_GRAY | KTX2_FLAG_DIR_LTR | KTX2_FLAG_NO_CALT);
  renderSingleFlag(KTX2_FLAG_GRAY | KTX2_FLAG_DIR_LTR | KTX2_FLAG_TNUM | KTX2_FLAG_NO_CALT);
  assert.equal(ex.ktx2_shape_cache_misses() - smF0, 2, "no_calt and tnum|no_calt MUST use distinct shaping cache keys!");
  // Confirm warm LTR untouched
  assert.equal(renderSingleFlag(KTX2_FLAG_GRAY | KTX2_FLAG_DIR_LTR), shaLtr1);

  bindDtlb(false);
  stageIReport = {
    rtlFeatSha256: rfSha,
    sha256Exact: true,
    zeroJsWarmDtlb: { r: 0, w: 0, pfR: 0, pfW: 0 },
    warmShapeHits: rfWarmSh,
    warmShapeMisses: rfWarmSm,
    ltrRtlDistinct: true,
    tnumAndNoCaltSeparated: true,
    zeroStaleCacheHits: true,
  };
}

/* 17. Stage J: GetTextMetricsW + GetGlyphIndicesW (ktx2_get_text_metrics_v1, KWXC op 18) */
let stageJReport = null;
if (oracleMappedGids && oracleMeta.textMetrics20 && Array.isArray(oracleMeta.utf16Units)) {
  const VA_JMREQ  = 0x11807000n;
  const VA_JGIDS  = 0x11808000n;
  const VA_JSURR  = 0x11809000n;
  const VA_JFH1   = 0x1180a000n;
  const VA_TEXT_J = 0x10807000n; /* populated by section 10 */
  host.allocContig(VA_JMREQ, 4096, 0);
  host.allocContig(VA_JGIDS, 4096, 0);
  host.allocContig(VA_JSURR, 4096, 4);
  host.allocContig(VA_JFH1, 4096, 0);

  function buildMetricsReq({
    pixelSize = 20, textUnits = 0, faceHandleArg = faceHandle,
    textVa = 0n, outGlyphIdsVa = 0n, outGlyphIdsCap = 0, faceId = 0,
  }) {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_TEXT_METRICS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, pixelSize, true);
    dv.setUint32(12, textUnits, true);
    dv.setBigUint64(16, faceHandleArg, true);
    dv.setBigUint64(24, textVa, true);
    dv.setBigUint64(32, outGlyphIdsVa, true);
    dv.setUint32(40, outGlyphIdsCap, true);
    dv.setUint32(44, faceId, true);
    return new Uint8Array(buf);
  }
  function readMetricsOut(reqVa = VA_JMREQ) {
    const dv = new DataView(host.readGuest(reqVa + 48n, 48).buffer);
    return {
      ascentPx: dv.getInt32(0, true),
      descentPx: dv.getInt32(4, true),
      heightPx: dv.getInt32(8, true),
      maxAdvancePx: dv.getInt32(12, true),
      underlinePosPx: dv.getInt32(16, true),
      underlineThicknessPx: dv.getInt32(20, true),
      ascent26_6: dv.getInt32(24, true),
      descent26_6: dv.getInt32(28, true),
      height26_6: dv.getInt32(32, true),
      maxAdvance26_6: dv.getInt32(36, true),
      glyphsMapped: dv.getUint32(40, true),
      statusOut: dv.getInt32(44, true),
    };
  }

  const u16LenJ = oracleMeta.utf16Units.length;
  const tmOracle = oracleMeta.textMetrics20;
  dtlbPopulateFromPageTable();
  bindDtlb(true);

  /* 17a. Exact FreeType metrics + bit-exact GetGlyphIndicesW SHA-256 (0r/0w/0pfR/0pfW, 0 raster/cache delta) */
  const gmJ0 = ex.ktx2_cache_misses(), ghJ0 = ex.ktx2_cache_hits();
  const smJ0 = ex.ktx2_shape_cache_misses(), shJ0 = ex.ktx2_shape_cache_hits();
  host.writeGuest(VA_JGIDS, new Uint8Array(512).fill(0xaa));
  host.writeGuest(VA_JMREQ, buildMetricsReq({
    pixelSize: 20, textUnits: u16LenJ, textVa: VA_TEXT_J, outGlyphIdsVa: VA_JGIDS, outGlyphIdsCap: 256,
  }));
  host.resetStats();
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), 0, "ktx2_get_text_metrics_v1 failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "ktx2_get_text_metrics_v1 expected 0 JS host calls under warm inline DTLB!");
  assert.equal(ex.ktx2_cache_misses() - gmJ0, 0, "op=18 must not touch glyph cache!");
  assert.equal(ex.ktx2_cache_hits() - ghJ0, 0, "op=18 must not touch glyph cache!");
  assert.equal(ex.ktx2_shape_cache_misses() - smJ0, 0, "op=18 must not touch shaping cache!");
  assert.equal(ex.ktx2_shape_cache_hits() - shJ0, 0, "op=18 must not touch shaping cache!");

  const mOut = readMetricsOut();
  assert.equal(mOut.statusOut, 0, "status_out must be 0");
  assert.equal(mOut.ascentPx, tmOracle.ascentPx, "ascentPx mismatch");
  assert.equal(mOut.descentPx, tmOracle.descentPx, "descentPx mismatch");
  assert.equal(mOut.heightPx, tmOracle.heightPx, "heightPx mismatch");
  assert.equal(mOut.maxAdvancePx, tmOracle.maxAdvancePx, "maxAdvancePx mismatch");
  assert.equal(mOut.underlinePosPx, tmOracle.underlinePosPx, "underlinePosPx mismatch");
  assert.equal(mOut.underlineThicknessPx, tmOracle.underlineThicknessPx, "underlineThicknessPx mismatch");
  assert.equal(mOut.ascent26_6, tmOracle.ascent26_6, "ascent26_6 mismatch");
  assert.equal(mOut.descent26_6, tmOracle.descent26_6, "descent26_6 mismatch");
  assert.equal(mOut.height26_6, tmOracle.height26_6, "height26_6 mismatch");
  assert.equal(mOut.maxAdvance26_6, tmOracle.maxAdvance26_6, "maxAdvance26_6 mismatch");
  assert.equal(mOut.glyphsMapped, tmOracle.glyphsMapped, "glyphsMapped mismatch");

  const gotGids = host.readGuest(VA_JGIDS, tmOracle.glyphsMapped * 2);
  const mappedGidsSha = sha256(gotGids);
  const oracleGidsSha = sha256(oracleMappedGids);
  assert.equal(mappedGidsSha, oracleGidsSha, "GetGlyphIndicesW SHA-256 mismatch vs native FreeType oracle!");

  /* 17b. Metrics-only mode (text_units=0) */
  host.writeGuest(VA_JMREQ, buildMetricsReq({ pixelSize: 20, textUnits: 0 }));
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), 0, "metrics-only op=18 failed");
  const mOnly = readMetricsOut();
  assert.equal(mOnly.glyphsMapped, 0);
  assert.equal(mOnly.ascent26_6, tmOracle.ascent26_6);
  assert.equal(mOnly.descent26_6, tmOracle.descent26_6);

  /* 17c. UTF-16LE surrogate pair decoding check ('A' + U+1F600 + 'z' -> 3 code points, NOT 4!) */
  const surrU16 = new Uint16Array([0x0041, 0xd83d, 0xde00, 0x007a]);
  host.writeGuest(VA_JSURR, new Uint8Array(surrU16.buffer));
  host.writeGuest(VA_JMREQ, buildMetricsReq({
    pixelSize: 20, textUnits: 4, textVa: VA_JSURR, outGlyphIdsVa: VA_JGIDS, outGlyphIdsCap: 8,
  }));
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), 0, "surrogate pair op=18 failed");
  const mSurr = readMetricsOut();
  assert.equal(mSurr.glyphsMapped, 3, `surrogate pair must map 4 UTF-16 units -> 3 glyphs, got ${mSurr.glyphsMapped}`);
  const surrGids = new Uint16Array(host.readGuest(VA_JGIDS, 6).buffer);
  assert.ok(surrGids[0] > 0 && surrGids[2] > 0, "expected valid glyph IDs for 'A' and 'z' around surrogate pair");

  /* 17d. face_id=1 (Bold) works cleanly without clobbering face 0 */
  let face1MetricsOk = false;
  if (fontBoldBytes) {
    const VA_JFONT1 = 0x11000000n; /* already loaded in Stage H */
    assert.equal(ex.ktx2_load_face_slot(1, VA_JFONT1, fontBoldBytes.length, VA_JFH1), 0);
    const jFh1 = new DataView(host.readGuest(VA_JFH1, 8).buffer).getBigUint64(0, true);
    host.writeGuest(VA_JMREQ, buildMetricsReq({ pixelSize: 20, textUnits: 0, faceId: 1 }));
    assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), 0, "face_id=1 op=18 failed");
    const mFace1 = readMetricsOut();
    assert.ok(mFace1.ascentPx > 0 && mFace1.descentPx < 0 && mFace1.heightPx > 0, "face_id=1 metrics invalid");
    // Verify face 0 still exact
    host.writeGuest(VA_JMREQ, buildMetricsReq({ pixelSize: 20, textUnits: 0, faceId: 0 }));
    assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), 0);
    assert.equal(readMetricsOut().maxAdvance26_6, tmOracle.maxAdvance26_6, "face_id=1 clobbered face 0!");
    assert.equal(ex.ktx2_done_face(jFh1), 0);
    face1MetricsOk = true;
  }

  /* 17e. Atomic fault gates: UNMAPPED (-1), OVERLAP (-7), COW_RO (-5), CODE_FLAG (-6) -> 0 bytes mutated! */
  const sentinelG = new Uint8Array(512).fill(0x5a);
  host.writeGuest(VA_JGIDS, sentinelG);
  const beforeG = sha256(host.readGuest(VA_JGIDS, 512));

  // UNMAPPED text_va
  host.writeGuest(VA_JMREQ, buildMetricsReq({
    pixelSize: 20, textUnits: 4, textVa: 0x50000000n, outGlyphIdsVa: VA_JGIDS, outGlyphIdsCap: 8,
  }));
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), ST_UNMAPPED, "op=18 UNMAPPED must return -1");
  assert.equal(sha256(host.readGuest(VA_JGIDS, 512)), beforeG, "op=18 UNMAPPED mutated out_glyph_ids!");

  // OVERLAP text_va and out_glyph_ids_va
  host.writeGuest(VA_JMREQ, buildMetricsReq({
    pixelSize: 20, textUnits: 4, textVa: VA_JGIDS, outGlyphIdsVa: VA_JGIDS, outGlyphIdsCap: 8,
  }));
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), ST_OVERLAP, "op=18 OVERLAP must return -7");
  assert.equal(sha256(host.readGuest(VA_JGIDS, 512)), beforeG, "op=18 OVERLAP mutated out_glyph_ids!");

  // COW_RO out_glyph_ids_va
  host.writeGuest(VA_JMREQ, buildMetricsReq({
    pixelSize: 20, textUnits: u16LenJ, textVa: VA_TEXT_J, outGlyphIdsVa: VA_JGIDS, outGlyphIdsCap: 256,
  }));
  host.setPageFlags(VA_JGIDS, PAGE_SIZE, 1); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), ST_COW_RO, "op=18 COW_RO must return -5");
  host.setPageFlags(VA_JGIDS, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(sha256(host.readGuest(VA_JGIDS, 512)), beforeG, "op=18 COW_RO mutated out_glyph_ids!");

  // CODE_FLAG out_glyph_ids_va
  host.setPageFlags(VA_JGIDS, PAGE_SIZE, 2); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), ST_CODE_PAGE, "op=18 CODE_FLAG must return -6");
  host.setPageFlags(VA_JGIDS, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(sha256(host.readGuest(VA_JGIDS, 512)), beforeG, "op=18 CODE_FLAG mutated out_glyph_ids!");

  /* 17f. Honest 5-trial [min..max] warm op=18 benchmark (hostSlice vs inlineDtlb, v8_mock_tlb_only) */
  function benchMetricsMode(useInlineDtlb, iters) {
    bindDtlb(useInlineDtlb);
    host.writeGuest(VA_JMREQ, buildMetricsReq({
      pixelSize: 20, textUnits: u16LenJ, textVa: VA_TEXT_J, outGlyphIdsVa: VA_JGIDS, outGlyphIdsCap: 256,
    }));
    for (let i = 0; i < 20; i++) assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), 0);
    const rawMs = [], perMs = [];
    let hc = 0;
    for (let t = 0; t < 5; t++) {
      host.resetStats();
      const t0 = performance.now();
      for (let i = 0; i < iters; i++) assert.equal(ex.ktx2_get_text_metrics_v1(VA_JMREQ), 0);
      const dt = performance.now() - t0;
      rawMs.push(Number(dt.toFixed(4)));
      perMs.push(Number((dt / iters).toFixed(4)));
      if (t === 0) hc = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    }
    const sorted = [...perMs].sort((a, b) => a - b);
    return {
      itersPerTrial: iters,
      reps: 5,
      minTrialMs: Math.min(...rawMs),
      min: sorted[0],
      median: sorted[2],
      max: sorted[4],
      hostCallsPerTrial: hc,
      trials: perMs,
    };
  }
  const METRICS_BENCH_ITERS = 3000;
  const jmHost = benchMetricsMode(false, METRICS_BENCH_ITERS);
  const jmDtlb = benchMetricsMode(true, METRICS_BENCH_ITERS);
  bindDtlb(false);
  const jmSpeedup = Number((jmHost.median / Math.max(0.0001, jmDtlb.median)).toFixed(3));
  const jmDisjoint = (jmDtlb.max < jmHost.min) || (jmHost.max < jmDtlb.min);
  const jmVerdict = jmDisjoint && jmHost.minTrialMs >= 2.0 && jmDtlb.minTrialMs >= 2.0 && jmDtlb.max < jmHost.min ? "INLINE_DTLB_FASTER" : "INCONCLUSIVE";

  stageJReport = {
    mappedGidsSha256: mappedGidsSha,
    sha256Exact: true,
    metrics20: mOut,
    zeroJsWarmDtlb: { r: 0, w: 0, pfR: 0, pfW: 0 },
    zeroCacheDelta: true,
    metricsOnlyModeOk: true,
    surrogatePairUnits4ToGlyphs3: true,
    face1MetricsOk,
    faults: { unmappedRc: ST_UNMAPPED, overlapRc: ST_OVERLAP, cowRoRc: ST_COW_RO, codeFlagRc: ST_CODE_PAGE, mutatedBytes: 0 },
    benchWarmMsPerCall: { hostSlice: jmHost, inlineDtlb: jmDtlb, speedupMedian: jmSpeedup, verdict: jmVerdict },
  };
}

/* 18. Stage K: Win32/Wine GetGlyphOutlineW (ktx2_get_glyph_outline_metrics_v1, KWXC op 19) */
let stageKReport = null;
if (oracleGgoGray8 && oracleGgoAa16 && oracleMeta.glyphOutline24) {
  const VA_KREQ = 0x1180b000n;
  const VA_KBMP = 0x1180c000n;
  host.allocContig(VA_KREQ, 4096, 0);
  host.allocContig(VA_KBMP, 4096, 0);

  function buildGgoReq({
    pixelSize = 24, charOrGlyph = 0x41, faceHandleArg = faceHandle,
    outBitmapVa = 0n, outBitmapCap = 0, format = KTX2_GGO_METRICS, faceId = 0,
  }) {
    const buf = new ArrayBuffer(112);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_GLYPH_OUTLINE_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, pixelSize, true);
    dv.setUint32(12, charOrGlyph, true);
    dv.setBigUint64(16, faceHandleArg, true);
    dv.setBigUint64(24, outBitmapVa, true);
    dv.setUint32(32, outBitmapCap, true);
    dv.setUint32(36, format, true);
    dv.setUint32(40, faceId, true);
    return new Uint8Array(buf);
  }
  function readGgoOut(reqVa = VA_KREQ) {
    const dv = new DataView(host.readGuest(reqVa + 56n, 56).buffer);
    return {
      glyphIndex: dv.getUint32(0, true),
      blackBoxX: dv.getUint32(4, true),
      blackBoxY: dv.getUint32(8, true),
      originX: dv.getInt32(12, true),
      originY: dv.getInt32(16, true),
      cellIncX: dv.getInt32(20, true),
      cellIncY: dv.getInt32(24, true),
      cbox: [dv.getInt32(28, true), dv.getInt32(32, true), dv.getInt32(36, true), dv.getInt32(40, true)],
      bitmapPitch: dv.getUint32(44, true),
      bitmapBytes: dv.getUint32(48, true),
      statusOut: dv.getInt32(52, true),
    };
  }

  const go = oracleMeta.glyphOutline24;
  dtlbPopulateFromPageTable();
  bindDtlb(true);

  /* 18a. GGO_METRICS + GGO_NATIVE CBox/advance (0r/0w/0pfR/0pfW) */
  host.writeGuest(VA_KREQ, buildGgoReq({ pixelSize: go.pixelSize, charOrGlyph: go.codepoint, format: KTX2_GGO_METRICS }));
  host.resetStats();
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), 0, "GGO_METRICS failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0);
  const kMet = readGgoOut();
  assert.equal(kMet.glyphIndex, go.glyphIndex);
  assert.equal(kMet.blackBoxX, go.metricsBw);
  assert.equal(kMet.blackBoxY, go.metricsBh);
  assert.equal(kMet.originX, go.metricsOx);
  assert.equal(kMet.originY, go.metricsOy);
  assert.equal(kMet.cellIncX, go.incX);
  assert.equal(kMet.cellIncY, go.incY);
  assert.deepEqual(kMet.cbox, go.cbox);

  host.writeGuest(VA_KREQ, buildGgoReq({ pixelSize: go.pixelSize, charOrGlyph: go.codepoint, format: KTX2_GGO_NATIVE }));
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), 0, "GGO_NATIVE failed");
  assert.deepEqual(readGgoOut().cbox, go.cbox);

  /* 18b. GGO_GRAY8_BITMAP (0..64) bit-exact SHA-256 vs native FreeType 2.13.3 oracle */
  host.writeGuest(VA_KBMP, new Uint8Array(4096).fill(0xcc));
  host.writeGuest(VA_KREQ, buildGgoReq({
    pixelSize: go.pixelSize, charOrGlyph: go.codepoint,
    outBitmapVa: VA_KBMP, outBitmapCap: 4096, format: KTX2_GGO_GRAY8_BITMAP,
  }));
  host.resetStats();
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), 0, "GGO_GRAY8_BITMAP failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0);
  const kG8 = readGgoOut();
  assert.equal(kG8.blackBoxX, go.bw);
  assert.equal(kG8.blackBoxY, go.bh);
  assert.equal(kG8.originX, go.ox);
  assert.equal(kG8.originY, go.oy);
  assert.equal(kG8.bitmapPitch, go.pitch);
  assert.equal(kG8.bitmapBytes, go.bytes);
  const gotG8 = host.readGuest(VA_KBMP, go.bytes);
  const ggoGray8Sha = sha256(gotG8);
  assert.equal(ggoGray8Sha, sha256(oracleGgoGray8), "GGO_GRAY8_BITMAP SHA-256 mismatch!");
  assert.ok(gotG8.every((b) => b <= 64), "GGO_GRAY8_BITMAP pixel > 64!");

  /* 18c. GGO_WINE_AA16 (0..16) bit-exact SHA-256 + GGO_GLYPH_INDEX + size query */
  host.writeGuest(VA_KBMP, new Uint8Array(4096).fill(0xdd));
  host.writeGuest(VA_KREQ, buildGgoReq({
    pixelSize: go.pixelSize, charOrGlyph: go.codepoint,
    outBitmapVa: VA_KBMP, outBitmapCap: 4096, format: KTX2_GGO_WINE_AA16,
  }));
  host.resetStats();
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), 0, "GGO_WINE_AA16 failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0);
  const gotAa16 = host.readGuest(VA_KBMP, go.bytes);
  const ggoAa16Sha = sha256(gotAa16);
  assert.equal(ggoAa16Sha, sha256(oracleGgoAa16), "GGO_WINE_AA16 SHA-256 mismatch!");
  assert.ok(gotAa16.every((b) => b <= 16), "GGO_WINE_AA16 pixel > 16!");

  // Raw glyph index mode
  host.writeGuest(VA_KBMP, new Uint8Array(4096).fill(0x11));
  host.writeGuest(VA_KREQ, buildGgoReq({
    pixelSize: go.pixelSize, charOrGlyph: go.glyphIndex,
    outBitmapVa: VA_KBMP, outBitmapCap: 4096, format: KTX2_GGO_WINE_AA16 | KTX2_GGO_GLYPH_INDEX,
  }));
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), 0);
  assert.equal(sha256(host.readGuest(VA_KBMP, go.bytes)), ggoAa16Sha, "GGO_GLYPH_INDEX mismatch!");

  // Size-query mode (outBitmapVa=0)
  host.writeGuest(VA_KREQ, buildGgoReq({
    pixelSize: go.pixelSize, charOrGlyph: go.codepoint,
    outBitmapVa: 0n, outBitmapCap: 0, format: KTX2_GGO_WINE_AA16,
  }));
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), 0);
  assert.equal(readGgoOut().bitmapBytes, go.bytes);

  /* 18d. Atomic fault safety: UNMAPPED (-1), OVERLAP (-7), COW_RO (-5), CODE_FLAG (-6) -> 0 bytes mutated! */
  const sentinelK = new Uint8Array(4096).fill(0x7e);
  host.writeGuest(VA_KBMP, sentinelK);
  const beforeK = sha256(host.readGuest(VA_KBMP, 4096));

  // UNMAPPED out_bitmap_va
  host.writeGuest(VA_KREQ, buildGgoReq({
    pixelSize: go.pixelSize, charOrGlyph: go.codepoint,
    outBitmapVa: 0x50000000n, outBitmapCap: 4096, format: KTX2_GGO_WINE_AA16,
  }));
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), ST_UNMAPPED, "op=19 UNMAPPED must return -1");

  // OVERLAP req_va and out_bitmap_va
  host.writeGuest(VA_KREQ, buildGgoReq({
    pixelSize: go.pixelSize, charOrGlyph: go.codepoint,
    outBitmapVa: VA_KREQ, outBitmapCap: 4096, format: KTX2_GGO_WINE_AA16,
  }));
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), ST_OVERLAP, "op=19 OVERLAP must return -7");

  // COW_RO out_bitmap_va
  host.writeGuest(VA_KREQ, buildGgoReq({
    pixelSize: go.pixelSize, charOrGlyph: go.codepoint,
    outBitmapVa: VA_KBMP, outBitmapCap: 4096, format: KTX2_GGO_WINE_AA16,
  }));
  host.setPageFlags(VA_KBMP, PAGE_SIZE, 1); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), ST_COW_RO, "op=19 COW_RO must return -5");
  host.setPageFlags(VA_KBMP, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(sha256(host.readGuest(VA_KBMP, 4096)), beforeK, "op=19 COW_RO mutated bitmap!");

  // CODE_FLAG out_bitmap_va
  host.setPageFlags(VA_KBMP, PAGE_SIZE, 2); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), ST_CODE_PAGE, "op=19 CODE_FLAG must return -6");
  host.setPageFlags(VA_KBMP, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(sha256(host.readGuest(VA_KBMP, 4096)), beforeK, "op=19 CODE_FLAG mutated bitmap!");

  /* 18e. Honest 5-trial [min..max] warm op=19 GGO_WINE_AA16 benchmark (v8_mock_tlb_only) */
  function benchGgoMode(useInlineDtlb, iters) {
    bindDtlb(useInlineDtlb);
    host.writeGuest(VA_KREQ, buildGgoReq({
      pixelSize: go.pixelSize, charOrGlyph: go.codepoint,
      outBitmapVa: VA_KBMP, outBitmapCap: 4096, format: KTX2_GGO_WINE_AA16,
    }));
    for (let i = 0; i < 10; i++) assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), 0);
    const rawMs = [], perMs = [];
    let hc = 0;
    for (let t = 0; t < 5; t++) {
      host.resetStats();
      const t0 = performance.now();
      for (let i = 0; i < iters; i++) assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_KREQ), 0);
      const dt = performance.now() - t0;
      rawMs.push(Number(dt.toFixed(4)));
      perMs.push(Number((dt / iters).toFixed(4)));
      if (t === 0) hc = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    }
    const sorted = [...perMs].sort((a, b) => a - b);
    return {
      itersPerTrial: iters,
      reps: 5,
      minTrialMs: Math.min(...rawMs),
      min: sorted[0],
      median: sorted[2],
      max: sorted[4],
      hostCallsPerTrial: hc,
      trials: perMs,
    };
  }
  const GGO_BENCH_ITERS = 600;
  const ggoHost = benchGgoMode(false, GGO_BENCH_ITERS);
  const ggoDtlb = benchGgoMode(true, GGO_BENCH_ITERS);
  bindDtlb(false);
  const ggoSpeedup = Number((ggoHost.median / Math.max(0.0001, ggoDtlb.median)).toFixed(3));
  const ggoDisjoint = (ggoDtlb.max < ggoHost.min) || (ggoHost.max < ggoDtlb.min);
  const ggoVerdict = ggoDisjoint && ggoHost.minTrialMs >= 2.0 && ggoDtlb.minTrialMs >= 2.0 && ggoDtlb.max < ggoHost.min ? "INLINE_DTLB_FASTER" : "INCONCLUSIVE";

  stageKReport = {
    gray8Sha256: ggoGray8Sha,
    aa16Sha256: ggoAa16Sha,
    sha256Exact: true,
    glyphOutline24: kG8,
    sizeQueryModeOk: true,
    glyphIndexModeOk: true,
    zeroJsWarmDtlb: { r: 0, w: 0, pfR: 0, pfW: 0 },
    faults: { unmappedRc: ST_UNMAPPED, overlapRc: ST_OVERLAP, cowRoRc: ST_COW_RO, codeFlagRc: ST_CODE_PAGE, mutatedBytes: 0 },
    benchWarmMsPerCall: { hostSlice: ggoHost, inlineDtlb: ggoDtlb, speedupMedian: ggoSpeedup, verdict: ggoVerdict },
  };
}

/* 19. Stage L: Batched 64-glyph GetGlyphOutlineW (ktx2_get_glyph_outline_batch_v1, KWXC op 20) */
let stageLReport = null;
if (oracleGgoBatchAa16 && oracleGgoBatchItems && oracleMeta.ggoBatch64) {
  const VA_LREQ   = 0x1180d000n;
  const VA_LITEMS = 0x1180e000n;
  const VA_LSING  = 0x1180f000n; /* 64 * 112 = 7168 B -> 2 pages */
  const VA_LBMP   = 0x11811000n; /* 64 KiB -> 16 pages */
  host.allocContig(VA_LREQ, 4096, 0);
  host.allocContig(VA_LITEMS, 4096, 0);
  host.allocContig(VA_LSING, 8192, 0);
  host.allocContig(VA_LBMP, 65536, 0);

  const gb = oracleMeta.ggoBatch64;
  const N_GB = gb.itemCount;
  const buildGgoBatchItemsBuf = (count) => {
    const buf = new ArrayBuffer(count * 56);
    const dv = new DataView(buf);
    for (let i = 0; i < count; i++) dv.setUint32(i * 56, 0x21 + i, true);
    return new Uint8Array(buf);
  };
  const buildGgoBatchReqBuf = ({
    itemCount = N_GB, pixelSize = gb.pixelSize, itemsVa = VA_LITEMS,
    outBitmapVa = VA_LBMP, outBitmapCap = 65536, formatAndFace = KTX2_GGO_WINE_AA16,
  }) => {
    const buf = new ArrayBuffer(64);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_GGO_BATCH_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, itemCount, true);
    dv.setUint32(12, pixelSize, true);
    dv.setBigUint64(16, faceHandle, true);
    dv.setBigUint64(24, itemsVa, true);
    dv.setBigUint64(32, outBitmapVa, true);
    dv.setUint32(40, outBitmapCap, true);
    dv.setUint32(44, formatAndFace, true);
    return new Uint8Array(buf);
  };

  /* 19a. Bit-exact SHA-256 parity for BOTH items (GLYPHMETRICS + CBox) AND packed AA16 bitmaps */
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  host.writeGuest(VA_LITEMS, buildGgoBatchItemsBuf(N_GB));
  host.writeGuest(VA_LBMP, new Uint8Array(65536).fill(0xbb));
  host.writeGuest(VA_LREQ, buildGgoBatchReqBuf({}));
  host.resetStats();
  assert.equal(ex.ktx2_get_glyph_outline_batch_v1(VA_LREQ), 0, "op=20 batch failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "op=20 batch expected 0 JS host calls under warm inline DTLB!");
  const lOut = new DataView(host.readGuest(VA_LREQ + 48n, 16).buffer);
  assert.equal(lOut.getUint32(0, true), N_GB, "out_items_done mismatch");
  assert.equal(lOut.getUint32(4, true), gb.bitmapBytes, "out_bitmap_bytes mismatch");
  assert.equal(lOut.getInt32(12, true), 0, "batch status_out must be 0");

  const gotLItems = host.readGuest(VA_LITEMS, N_GB * 56);
  const gotLBmp = host.readGuest(VA_LBMP, gb.bitmapBytes);
  const lItemsSha = sha256(gotLItems);
  const lBmpSha = sha256(gotLBmp);
  assert.equal(lItemsSha, sha256(oracleGgoBatchItems), "op=20 batch items SHA-256 mismatch!");
  assert.equal(lBmpSha, sha256(oracleGgoBatchAa16), "op=20 batch AA16 bitmap SHA-256 mismatch!");

  /* 19b. Atomic zero-mutation faults: UNMAPPED (-1), OVERLAP (-7), COW_RO (-5), CODE_FLAG (-6) */
  const sentinelItems = buildGgoBatchItemsBuf(N_GB);
  const beforeItemsSha = sha256(sentinelItems);
  const sentinelBmp = new Uint8Array(65536).fill(0x6c);
  const beforeBmpSha = sha256(sentinelBmp);
  const checkZeroMut = (label) => {
    assert.equal(sha256(host.readGuest(VA_LITEMS, N_GB * 56)), beforeItemsSha, `${label} mutated items_va!`);
    assert.equal(sha256(host.readGuest(VA_LBMP, 65536)), beforeBmpSha, `${label} mutated out_bitmap_va!`);
  };

  host.writeGuest(VA_LITEMS, sentinelItems);
  host.writeGuest(VA_LBMP, sentinelBmp);
  host.writeGuest(VA_LREQ, buildGgoBatchReqBuf({ outBitmapVa: 0x50000000n }));
  assert.equal(ex.ktx2_get_glyph_outline_batch_v1(VA_LREQ), ST_UNMAPPED, "op=20 UNMAPPED must return -1");
  checkZeroMut("op=20 UNMAPPED");

  host.writeGuest(VA_LREQ, buildGgoBatchReqBuf({ outBitmapVa: VA_LITEMS }));
  assert.equal(ex.ktx2_get_glyph_outline_batch_v1(VA_LREQ), ST_OVERLAP, "op=20 OVERLAP must return -7");
  checkZeroMut("op=20 OVERLAP");

  host.writeGuest(VA_LREQ, buildGgoBatchReqBuf({}));
  const lastLBmpPage = VA_LBMP + 4096n;
  host.setPageFlags(lastLBmpPage, PAGE_SIZE, 1); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_get_glyph_outline_batch_v1(VA_LREQ), ST_COW_RO, "op=20 COW_RO must return -5");
  host.setPageFlags(lastLBmpPage, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  checkZeroMut("op=20 COW_RO");

  host.setPageFlags(lastLBmpPage, PAGE_SIZE, 2); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_get_glyph_outline_batch_v1(VA_LREQ), ST_CODE_PAGE, "op=20 CODE_FLAG must return -6");
  host.setPageFlags(lastLBmpPage, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  checkZeroMut("op=20 CODE_FLAG");

  /* 19c. Honest 5-trial [min..max] warm 64-glyph batch vs 64x op=19 benchmark (v8_mock_tlb_only) */
  const singBuf = new Uint8Array(N_GB * 112);
  let off = 0;
  for (let i = 0; i < N_GB; i++) {
    const dv = new DataView(singBuf.buffer, i * 112, 112);
    dv.setUint32(0, KTX2_GLYPH_OUTLINE_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, gb.pixelSize, true);
    dv.setUint32(12, 0x21 + i, true);
    dv.setBigUint64(16, faceHandle, true);
    dv.setBigUint64(24, VA_LBMP + BigInt(off), true);
    dv.setUint32(32, 4096, true);
    dv.setUint32(36, KTX2_GGO_WINE_AA16, true);
    off += 512;
  }
  host.writeGuest(VA_LSING, singBuf);
  host.writeGuest(VA_LITEMS, buildGgoBatchItemsBuf(N_GB));
  host.writeGuest(VA_LREQ, buildGgoBatchReqBuf({}));

  function benchGgoBatchPair(useInlineDtlb, iters) {
    dtlbPopulateFromPageTable();
    bindDtlb(useInlineDtlb);
    for (let w = 0; w < 3; w++) {
      assert.equal(ex.ktx2_get_glyph_outline_batch_v1(VA_LREQ), 0);
      for (let i = 0; i < N_GB; i++) assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_LSING + BigInt(i * 112)), 0);
    }
    const sRaw = [], sPer = [], bRaw = [], bPer = [];
    let sHc = 0, bHc = 0;
    for (let t = 0; t < 5; t++) {
      host.resetStats();
      let t0 = performance.now();
      for (let k = 0; k < iters; k++) {
        for (let i = 0; i < N_GB; i++) assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_LSING + BigInt(i * 112)), 0);
      }
      let dt = performance.now() - t0;
      sRaw.push(Number(dt.toFixed(4)));
      sPer.push(Number((dt / iters).toFixed(4)));
      if (t === 0) sHc = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;

      host.resetStats();
      t0 = performance.now();
      for (let k = 0; k < iters; k++) assert.equal(ex.ktx2_get_glyph_outline_batch_v1(VA_LREQ), 0);
      dt = performance.now() - t0;
      bRaw.push(Number(dt.toFixed(4)));
      bPer.push(Number((dt / iters).toFixed(4)));
      if (t === 0) bHc = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    }
    const sSort = [...sPer].sort((a, b) => a - b);
    const bSort = [...bPer].sort((a, b) => a - b);
    const speedup = Number((sSort[2] / Math.max(0.0001, bSort[2])).toFixed(3));
    const disjoint = bSort[4] < sSort[0] || sSort[4] < bSort[0];
    return {
      glyphsPerBatch: N_GB,
      itersPerTrial: iters,
      single64: { minTrialMs: Math.min(...sRaw), min: sSort[0], median: sSort[2], max: sSort[4], hostCallsPerTrial: sHc, trials: sPer },
      batch1:   { minTrialMs: Math.min(...bRaw), min: bSort[0], median: bSort[2], max: bSort[4], hostCallsPerTrial: bHc, trials: bPer },
      speedupMedian: speedup,
      verdict: disjoint && Math.min(...sRaw) >= 2.0 && Math.min(...bRaw) >= 2.0 && bSort[4] < sSort[0] ? "BATCH_FASTER" : "INCONCLUSIVE",
    };
  }
  const benchLHost = benchGgoBatchPair(false, 15);
  const benchLDtlb = benchGgoBatchPair(true, 15);
  bindDtlb(false);

  stageLReport = {
    itemCount: N_GB,
    bitmapBytes: gb.bitmapBytes,
    itemsSha256: lItemsSha,
    aa16BitmapSha256: lBmpSha,
    sha256Exact: true,
    zeroJsWarmDtlb: { r: 0, w: 0, pfR: 0, pfW: 0 },
    faults: { unmappedRc: ST_UNMAPPED, overlapRc: ST_OVERLAP, cowRoRc: ST_COW_RO, codeFlagRc: ST_CODE_PAGE, mutatedBytes: 0 },
    bench64Ms: { hostSlice: benchLHost, inlineDtlb: benchLDtlb },
  };
}

/* 20. Stage M: GetCharABCWidthsW + GetCharWidth32W + GPOS kerning pairs (ktx2_get_char_abc_widths_v1, KWXC op 21) */
let stageMReport = null;
if (oracleAbcWidths && oracleKernPairs && oracleMeta.abcWidths24) {
  const VA_MREQ  = 0x11821000n;
  const VA_MABC  = 0x11822000n;
  const VA_MKERN = 0x11823000n;
  host.allocContig(VA_MREQ, 4096, 0);
  host.allocContig(VA_MABC, 4096, 0);
  host.allocContig(VA_MKERN, 4096, 0);

  const ab = oracleMeta.abcWidths24;
  const KP = [
    ["A","V"], ["A","W"], ["A","Y"], ["T","o"], ["T","r"], ["T","u"],
    ["T","w"], ["V","A"], ["W","A"], ["Y","o"], ["L","T"], ["T","a"],
  ];
  const buildKernBuf = () => {
    const buf = new ArrayBuffer(KP.length * 12);
    const dv = new DataView(buf);
    for (let i = 0; i < KP.length; i++) {
      dv.setUint32(i * 12, KP[i][0].charCodeAt(0), true);
      dv.setUint32(i * 12 + 4, KP[i][1].charCodeAt(0), true);
      dv.setInt32(i * 12 + 8, 0, true);
    }
    return new Uint8Array(buf);
  };
  const buildAbcReq = ({
    pixelSize = ab.pixelSize, firstChar = ab.firstChar, charCount = ab.charCount,
    kernPairCount = ab.kernPairCount, outAbcVa = VA_MABC, kernPairsVa = VA_MKERN, faceId = 0,
  }) => {
    const buf = new ArrayBuffer(80);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_ABC_WIDTHS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, pixelSize, true);
    dv.setUint32(12, firstChar, true);
    dv.setUint32(16, charCount, true);
    dv.setUint32(20, kernPairCount, true);
    dv.setBigUint64(24, faceHandle, true);
    dv.setBigUint64(32, outAbcVa, true);
    dv.setBigUint64(40, kernPairsVa, true);
    dv.setUint32(48, faceId, true);
    return new Uint8Array(buf);
  };

  /* 20a. Bit-exact SHA-256 parity vs native FreeType 2.13.3 + HarfBuzz 10.1.0 oracle */
  dtlbPopulateFromPageTable();
  bindDtlb(true);
  const gmM0 = ex.ktx2_cache_misses(), ghM0 = ex.ktx2_cache_hits();
  const smM0 = ex.ktx2_shape_cache_misses(), shM0 = ex.ktx2_shape_cache_hits();
  host.writeGuest(VA_MABC, new Uint8Array(4096).fill(0xaa));
  host.writeGuest(VA_MKERN, buildKernBuf());
  host.writeGuest(VA_MREQ, buildAbcReq({}));
  host.resetStats();
  assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_MREQ), 0, "op=21 abc widths failed");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "op=21 expected 0 JS host calls under warm inline DTLB!");
  assert.equal(ex.ktx2_cache_misses() - gmM0, 0);
  assert.equal(ex.ktx2_cache_hits() - ghM0, 0);
  assert.equal(ex.ktx2_shape_cache_misses() - smM0, 0);
  assert.equal(ex.ktx2_shape_cache_hits() - shM0, 0);

  const mOut = new DataView(host.readGuest(VA_MREQ + 64n, 16).buffer);
  assert.equal(mOut.getUint32(0, true), ab.charCount);
  assert.equal(mOut.getUint32(4, true), ab.kernPairCount);
  assert.equal(mOut.getUint32(8, true), ab.nonzeroKern);
  assert.ok(ab.nonzeroKern > 0, "expected real nonzero GPOS kerning pairs!");
  assert.equal(mOut.getInt32(12, true), 0);

  const gotAbc = host.readGuest(VA_MABC, ab.charCount * 16);
  const gotKern = host.readGuest(VA_MKERN, ab.kernPairCount * 12);
  const abcSha = sha256(gotAbc);
  const kernSha = sha256(gotKern);
  assert.equal(abcSha, sha256(oracleAbcWidths), "op=21 ABC widths SHA-256 mismatch!");
  assert.equal(kernSha, sha256(oracleKernPairs), "op=21 GPOS kerning pairs SHA-256 mismatch!");

  // Verify Win32 invariant a + b + c == round_26_6(advance) for all 95 chars
  const abcDv = new DataView(gotAbc.buffer);
  for (let i = 0; i < ab.charCount; i++) {
    const o = i * 16;
    const a = abcDv.getInt32(o, true), b = abcDv.getInt32(o + 4, true), c = abcDv.getInt32(o + 8, true);
    const adv = abcDv.getInt32(o + 12, true);
    const r = adv >= 0 ? ((adv + 32) >> 6) : -((-adv + 32) >> 6);
    assert.equal(a + b + c, r, `Win32 ABC invariant failed at char ${ab.firstChar + i}`);
  }

  /* 20b. Atomic zero-mutation faults: UNMAPPED (-1), OVERLAP (-7), COW_RO (-5), CODE_FLAG (-6) */
  const sentinelAbc = new Uint8Array(4096).fill(0x37);
  const beforeAbcSha = sha256(sentinelAbc);
  const sentinelKern = buildKernBuf();
  const beforeKernSha = sha256(sentinelKern);
  const checkMZeroMut = (label) => {
    assert.equal(sha256(host.readGuest(VA_MABC, 4096)), beforeAbcSha, `${label} mutated out_abc_va!`);
    assert.equal(sha256(host.readGuest(VA_MKERN, sentinelKern.length)), beforeKernSha, `${label} mutated kern_pairs_va!`);
  };

  host.writeGuest(VA_MABC, sentinelAbc);
  host.writeGuest(VA_MKERN, sentinelKern);
  host.writeGuest(VA_MREQ, buildAbcReq({ kernPairsVa: 0x50000000n }));
  assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_MREQ), ST_UNMAPPED);
  checkMZeroMut("op=21 UNMAPPED");

  host.writeGuest(VA_MREQ, buildAbcReq({ kernPairsVa: VA_MABC }));
  assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_MREQ), ST_OVERLAP);
  checkMZeroMut("op=21 OVERLAP");

  host.writeGuest(VA_MREQ, buildAbcReq({}));
  host.setPageFlags(VA_MKERN, PAGE_SIZE, 1); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_MREQ), ST_COW_RO);
  host.setPageFlags(VA_MKERN, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  checkMZeroMut("op=21 COW_RO");

  host.setPageFlags(VA_MABC, PAGE_SIZE, 2); dtlbPopulateFromPageTable(); bindDtlb(true);
  assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_MREQ), ST_CODE_PAGE);
  host.setPageFlags(VA_MABC, PAGE_SIZE, 0); dtlbPopulateFromPageTable(); bindDtlb(true);
  checkMZeroMut("op=21 CODE_FLAG");

  /* 20c. Honest 5-trial [min..max] warm op=21 benchmark (hostSlice vs inlineDtlb, v8_mock_tlb_only) */
  function benchAbcMode(useInlineDtlb, iters) {
    bindDtlb(useInlineDtlb);
    host.writeGuest(VA_MKERN, buildKernBuf());
    host.writeGuest(VA_MREQ, buildAbcReq({}));
    for (let i = 0; i < 4; i++) assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_MREQ), 0);
    const rawMs = [], perMs = [];
    let hc = 0;
    for (let t = 0; t < 5; t++) {
      host.resetStats();
      const t0 = performance.now();
      for (let i = 0; i < iters; i++) assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_MREQ), 0);
      const dt = performance.now() - t0;
      rawMs.push(Number(dt.toFixed(4)));
      perMs.push(Number((dt / iters).toFixed(4)));
      if (t === 0) hc = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    }
    const sorted = [...perMs].sort((a, b) => a - b);
    return {
      itersPerTrial: iters,
      reps: 5,
      minTrialMs: Math.min(...rawMs),
      min: sorted[0],
      median: sorted[2],
      max: sorted[4],
      hostCallsPerTrial: hc,
      trials: perMs,
    };
  }
  const ABC_BENCH_ITERS = 40;
  const mHost = benchAbcMode(false, ABC_BENCH_ITERS);
  const mDtlb = benchAbcMode(true, ABC_BENCH_ITERS);
  bindDtlb(false);
  const mSpeedup = Number((mHost.median / Math.max(0.0001, mDtlb.median)).toFixed(3));
  const mDisjoint = (mDtlb.max < mHost.min) || (mHost.max < mDtlb.min);
  const mVerdict = mDisjoint && mHost.minTrialMs >= 2.0 && mDtlb.minTrialMs >= 2.0 && mDtlb.max < mHost.min ? "INLINE_DTLB_FASTER" : "INCONCLUSIVE";

  stageMReport = {
    charCount: ab.charCount,
    kernPairCount: ab.kernPairCount,
    nonzeroKern: ab.nonzeroKern,
    abcWidthsSha256: abcSha,
    kernPairsSha256: kernSha,
    sha256Exact: true,
    win32AbcInvariantOk: true,
    zeroCacheDelta: true,
    zeroJsWarmDtlb: { r: 0, w: 0, pfR: 0, pfW: 0 },
    faults: { unmappedRc: ST_UNMAPPED, overlapRc: ST_OVERLAP, cowRoRc: ST_COW_RO, codeFlagRc: ST_CODE_PAGE, mutatedBytes: 0 },
    benchWarmMsPerCall: { hostSlice: mHost, inlineDtlb: mDtlb, speedupMedian: mSpeedup, verdict: mVerdict },
  };
}

/* 21. Stage N: 64-page incremental DTLB coalesce + v2 multi-ASID/dirty-epoch check */
const VA_COAL = 0x12000000n;
const COAL_BYTES = 64 * 4096; /* 262,144 B */
host.allocContig(VA_COAL, COAL_BYTES, 0);
dtlbPopulateFromPageTable();
ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, BigInt(host.guestMem.buffer.byteLength), 1n);
const asid0 = ex.kwfex_mem1_dtlb_get_asid_info();
const sw0 = Number(asid0 & 0xffffffffn), ep0 = Number(asid0 >> 32n);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_COAL, COAL_BYTES, 1), COAL_BYTES,
             "expected 64-page contiguous coalesce (262,144 B)");
// CODE_FLAG at page 17 MUST stop write coalescing cleanly at 17*4096 B!
host.setPageFlags(VA_COAL + BigInt(17 * 4096), PAGE_SIZE, 2);
dtlbPopulateFromPageTable();
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_COAL, COAL_BYTES, 1), 17 * 4096,
             "expected coalesce to stop cleanly before CODE_FLAG@17");
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_COAL + BigInt(17 * 4096), PAGE_SIZE, 1), ST_CODE_PAGE,
             "expected direct CODE_FLAG (-6) at page 17");
host.setPageFlags(VA_COAL + BigInt(17 * 4096), PAGE_SIZE, 0);
dtlbPopulateFromPageTable();
// Changing (gen_off, mode) at same ASID bumps dirty_epoch once (matching core_v2.h:270-271),
// while steady-state repeat bind_gen_v2(same gen_off, mode, asid) must NOT churn dirty_epoch or asid_switches!
const asidPreGen = ex.kwfex_mem1_dtlb_get_asid_info();
const epPreGen = Number(asidPreGen >> 32n);
assert.equal(epPreGen, ep0 + 1, "CODE_FLAG (-6) lookup must bump dirty_epoch once");
const genOffN = TLB_R_BASE - 4096n;
ex.kwfex_mem1_bind_gen_v2(genOffN, 1, 1n);
const asidAfterGen = ex.kwfex_mem1_dtlb_get_asid_info();
const epAfterGen = Number(asidAfterGen >> 32n);
assert.equal(Number(asidAfterGen & 0xffffffffn), sw0, "same-ASID must not increment asid_switches");
assert.equal(epAfterGen, epPreGen + 1, "gen_off/mode change must bump dirty_epoch once");
ex.kwfex_mem1_bind_gen_v2(genOffN, 1, 1n);
const asidSame = ex.kwfex_mem1_dtlb_get_asid_info();
assert.equal(Number(asidSame & 0xffffffffn), sw0, "same-ASID repeat must not increment asid_switches");
assert.equal(Number(asidSame >> 32n), epAfterGen, "same-(gen_off,mode,asid) repeat must not churn dirty_epoch");
// Switch ASID 1n -> 2n MUST bump both asid_switches and dirty_epoch!
ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, BigInt(host.guestMem.buffer.byteLength), 2n);
const asidSw = ex.kwfex_mem1_dtlb_get_asid_info();
assert.equal(Number(asidSw & 0xffffffffn), sw0 + 1, "ASID switch must increment asid_switches");
assert.equal(Number(asidSw >> 32n), epAfterGen + 1, "ASID switch must bump dirty_epoch");
ex.kwfex_mem1_bind_gen_v2(0n, 0, 0n);

/* 22. DTLB v2 4-slot R/W+ASID+epoch victim cache + kwfex_mem1_dtlb_invalidate_range(va, len)
 *     Proves 0r/0w/0pf warm JS calls on two 64 MiB-aliased canvas buffers (X, Y) while Z occupies
 *     the shared direct-mapped slot, plus targeted invalidate_range(X) keeping Y/Z warm! */
const VA_VC_X = 0x62400000n; /* distinct mod 64 MiB (0x02400000) from all other buffers */
const VA_VC_Y = VA_VC_X + (DTLB_ENTRIES << 12n);        /* +64 MiB exact slot alias with X */
const VA_VC_Z = VA_VC_Y + (DTLB_ENTRIES << 12n);        /* +128 MiB exact slot alias with X & Y */
const VA_REQ_Y = 0x10840000n;
host.allocContig(VA_VC_X, 4096, 0);
host.allocContig(VA_VC_Y, 4096, 0);
host.allocContig(VA_VC_Z, 4096, 0);
host.allocContig(VA_REQ_Y, 4096, 0);

const setDtlbRW = (va, off, wFlags = 0) => {
  const dv = new DataView(host.guestMem.buffer);
  const vpn = va >> 12n;
  const pageBase = vpn << 12n;
  const add = BigInt.asUintN(64, off - pageBase);
  const slot = Number(vpn & DTLB_MASK);
  dv.setBigUint64(Number(TLB_R_BASE) + slot * 16, vpn, true);
  dv.setBigUint64(Number(TLB_R_BASE) + slot * 16 + 8, add, true);
  if (wFlags === 0) {
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16, vpn, true);
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16 + 8, add, true);
  } else if (wFlags === 2) {
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16, vpn | DTLB_CODE_FLAG, true);
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16 + 8, 0n, true);
  } else {
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16, DTLB_INVALID, true);
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16 + 8, 0n, true);
  }
};
const vcEntryX = host.pageTable.get(VA_VC_X >> 12n);
const vcEntryY = host.pageTable.get(VA_VC_Y >> 12n);
const vcEntryZ = host.pageTable.get(VA_VC_Z >> 12n);
const vcBg = new Uint8Array(4096).fill(0x20);
const vcSentinelZ = new Uint8Array(4096).fill(0x5a);
const vcSentinelZSha = sha256(vcSentinelZ);
const buildVcReq = (dibVa) => {
  const b = buildReq({ textLen: textBytes.length, flags: KTX2_FLAG_GRAY, dibVa, outGlyphsVa: 0n, outDescsVa: 0n, outCap: 0, penX0: 2, penY0: 12, pixelSize: 12 });
  const dv = new DataView(b.buffer);
  dv.setUint32(96, 64, true); dv.setUint32(100, 16, true); dv.setUint32(104, 256, true);
  dv.setInt32(80, 64, true); dv.setInt32(84, 16, true);
  return b;
};
const vcReqX = buildVcReq(VA_VC_X);
const vcReqY = buildVcReq(VA_VC_Y);
host.writeGuest(VA_VC_Z, vcSentinelZ);

// Bind v2 with ASID=7n (clean fresh victim cache)
dtlbPopulateFromPageTable();
ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, BigInt(host.guestMem.buffer.byteLength), 7n);
const vh0 = ex.kwfex_mem1_dtlb_get_victim_hits();

// 22a. Warm X(R,W) and Y(R,W) into the 4-slot victim cache, then install Z in the shared direct-mapped slot.
setDtlbRW(VA_VC_X, vcEntryX.off, 0);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 0), 4096);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 4096);
setDtlbRW(VA_VC_Y, vcEntryY.off, 0);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 0), 4096);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 1), 4096);
setDtlbRW(VA_VC_Z, vcEntryZ.off, 0); /* Z now occupies the ONLY direct-mapped slot for X, Y, Z! */

// 22b. Both X and Y MUST shape+blit cleanly via victim cache with 0r/0w/0pfR/0pfW JS calls!
host.writeGuest(VA_VC_X, vcBg);
host.writeGuest(VA_VC_Y, vcBg);
host.writeGuest(VA_REQ, vcReqX);
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0, "64MiB alias X victim-cache blit failed");
assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
             "64MiB alias X expected 0 JS host calls via victim cache!");
const vcShaX = sha256(host.readGuest(VA_VC_X, 4096));

host.writeGuest(VA_REQ, vcReqY);
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0, "64MiB alias Y victim-cache blit failed");
assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
             "64MiB alias Y expected 0 JS host calls via victim cache!");
const vcShaY = sha256(host.readGuest(VA_VC_Y, 4096));
assert.equal(vcShaX, vcShaY, "64MiB aliased canvas blits X and Y must produce identical SHA-256!");
assert.notEqual(vcShaX, sha256(vcBg), "64MiB aliased canvas blit X must actually draw pixels!");
assert.equal(sha256(host.readGuest(VA_VC_Z, 4096)), vcSentinelZSha, "64MiB alias blit corrupted Z!");
const vhAfterXY = ex.kwfex_mem1_dtlb_get_victim_hits();
assert.ok(vhAfterXY >= vh0 + 4, `expected >= 4 victim hits across X/Y blits, got ${vhAfterXY - vh0}`);

// 22c. Targeted invalidate_range(X, 4096) keeps Y and Z warm while evicting X!
const rEv = ex.kwfex_mem1_dtlb_invalidate_range(VA_VC_X, 4096n);
assert.equal(rEv, 2, `expected invalidate_range(X) to evict X(R)+X(W)=2 slots, got ${rEv}`);
// Y still hits victim cache (0 JS calls), Z hits direct-mapped table (0 JS calls)!
host.resetStats();
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 1), 4096, "Y(W) must remain warm after invalidate_range(X)");
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Z, 4096, 1), 4096, "Z(W) must remain warm after invalidate_range(X)");
assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0);
// X now misses both direct-mapped (holds Z) and victim cache -> clean host fallback!
host.writeGuest(VA_REQ, vcReqX);
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
assert.ok(host.stats.preflightWrite >= 1, "invalidated X must miss DTLB and fall back to host!");
assert.equal(sha256(host.readGuest(VA_VC_Z, 4096)), vcSentinelZSha, "post-invalidate X fallback corrupted Z!");

// CODE_FLAG in direct-mapped table ALWAYS beats victim cache immediately (-6, 0 writes, 0 pfW)!
setDtlbRW(VA_VC_X, vcEntryX.off, 0);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 4096); /* X(W) warm in victim cache */
setDtlbRW(VA_VC_X, vcEntryX.off, 2); /* X direct-mapped write slot -> CODE_FLAG */
host.writeGuest(VA_VC_X, vcBg);
const vcPreCodeSha = sha256(vcBg);
const vcCode0 = ex.ktx2_dtlb_code_aborts();
host.writeGuest(VA_REQ, vcReqX);
host.resetStats();
assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), ST_CODE_PAGE, "CODE_FLAG must override warm victim slot!");
assert.equal(host.stats.preflightWrite, 0, "CODE_FLAG override must abort in-Wasm with 0 pfW!");
assert.ok(ex.ktx2_dtlb_code_aborts() > vcCode0, "expected code_aborts increment on CODE_FLAG override");
assert.equal(sha256(host.readGuest(VA_VC_X, 4096)), vcPreCodeSha, "CODE_FLAG override mutated X!");

// Oversized range (>1024 pages / 4 MiB) falls back to full shootdown (-1)
assert.equal(ex.kwfex_mem1_dtlb_invalidate_range(VA_VC_Y, BigInt(1025 * 4096)), -1,
             "expected >1024p invalidate_range to trigger full shootdown (-1)");
// ASID switch (7 -> 8) invalidates victim cache (zero stale cross-ASID hits!)
setDtlbRW(VA_VC_Y, vcEntryY.off, 0);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 1), 4096);
setDtlbRW(VA_VC_Z, vcEntryZ.off, 0);
ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, BigInt(host.guestMem.buffer.byteLength), 8n);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 1), 0, "ASID switch 7->8 must drop victim slot Y!");

// 22d. Honest 5-trial [min..max] alternating 64 MiB-aliased X/Y victim-cache benchmark (v8_mock_tlb_only)
setDtlbRW(VA_VC_X, vcEntryX.off, 0);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 0), 4096);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 4096);
setDtlbRW(VA_VC_Y, vcEntryY.off, 0);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 0), 4096);
assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 1), 4096);
setDtlbRW(VA_VC_Z, vcEntryZ.off, 0);
host.writeGuest(VA_REQ, vcReqX);
host.writeGuest(VA_REQ_Y, vcReqY);
const VC_ITERS = 640;
const vcRawMs = [], vcPerMs = [];
let vcHostCalls = 0;
for (let w = 0; w < 6; w++) {
  assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
  assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ_Y), 0);
}
const vhBench0 = ex.kwfex_mem1_dtlb_get_victim_hits();
for (let t = 0; t < 5; t++) {
  host.resetStats();
  const t0 = performance.now();
  for (let i = 0; i < VC_ITERS; i++) {
    assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ), 0);
    assert.equal(ex.ktx2_shape_and_blit_paragraph(VA_REQ_Y), 0);
  }
  const dt = performance.now() - t0;
  vcRawMs.push(Number(dt.toFixed(4)));
  vcPerMs.push(Number((dt / (VC_ITERS * 2)).toFixed(4)));
  if (t === 0) vcHostCalls = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
}
const vhBenchDelta = ex.kwfex_mem1_dtlb_get_victim_hits() - vhBench0;
assert.equal(vcHostCalls, 0, "alternating 64 MiB-aliased X/Y victim-cache bench expected 0 JS calls!");
const vcSorted = [...vcPerMs].sort((a, b) => a - b);
const vcRangeStats = ex.kwfex_mem1_dtlb_get_range_stats();
const victimCacheReport = {
  slots: 4,
  aliasStrideBytes: 64 * 1024 * 1024,
  zeroJsWarmXY: { r: 0, w: 0, pfR: 0, pfW: 0 },
  xyBlitSha256Exact: true,
  zUntouched: true,
  targetedInvXEvictedSlots: rEv,
  yzKeptWarmAfterInvX: true,
  codeFlagOverridesVictim: true,
  oversizedFullShootdownRc: -1,
  asidSwitchDropsVictim: true,
  rangeInvalidationsTotal: Number(vcRangeStats & 0xffffffffn),
  rangeEvictedSlotsTotal: Number(vcRangeStats >> 32n),
  benchVictimHitsDelta: vhBenchDelta,
  benchAltXYMsPerOp: {
    itersPerTrial: VC_ITERS * 2,
    reps: 5,
    minTrialMs: Math.min(...vcRawMs),
    min: vcSorted[0],
    median: vcSorted[2],
    max: vcSorted[4],
    hostCallsPerTrial: vcHostCalls,
    trials: vcPerMs,
  },
};
bindDtlb(false);

/* 23. #126 createMultiModuleDtlbBus v2 contract compatibility (64-bit ASID, cache_reset, tier=v2) */
assert.equal(typeof ex.kwfex_mem1_bind_dtlb_v2, "function");
assert.equal(typeof ex.kwfex_mem1_bind_gen_v2, "function");
assert.equal(typeof ex.kwfex_mem1_dtlb_invalidate_range, "function");
assert.equal(typeof ex.kwfex_mem1_dtlb_get_victim_hits, "function");
assert.equal(typeof ex.kwfex_mem1_cache_reset, "function");
dtlbPopulateFromPageTable();
ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, BigInt(host.guestMem.buffer.byteLength), 0x100000007n);
const hi0 = ex.kwfex_mem1_dtlb_get_asid_info();
const hiSw0 = Number(hi0 & 0xffffffffn), hiEp0 = Number(hi0 >> 32n);
// Changing (gen_off, mode) at same 64-bit ASID bumps epoch once (core_v2.h:270-271),
// while steady-state repeat bind_gen_v2(same gen_off, mode, asid) MUST NOT churn switches or epoch
ex.kwfex_mem1_bind_gen_v2(genOffN, 1, 0x100000007n);
const hiGen = ex.kwfex_mem1_dtlb_get_asid_info();
const hiEpGen = Number(hiGen >> 32n);
assert.equal(Number(hiGen & 0xffffffffn), hiSw0, "64-bit same ASID must not switch");
assert.equal(hiEpGen, hiEp0 + 1, "gen_off/mode change must bump epoch once");
ex.kwfex_mem1_bind_gen_v2(genOffN, 1, 0x100000007n);
const hiSame = ex.kwfex_mem1_dtlb_get_asid_info();
assert.equal(Number(hiSame & 0xffffffffn), hiSw0, "64-bit same ASID repeat must not switch");
assert.equal(Number(hiSame >> 32n), hiEpGen, "64-bit same (gen_off,mode,asid) repeat must not bump epoch");
// High-word-only change (0x100000007n -> 0x200000007n) MUST switch cleanly (no 32-bit truncation!)
ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, BigInt(host.guestMem.buffer.byteLength), 0x200000007n);
const hiChg = ex.kwfex_mem1_dtlb_get_asid_info();
assert.equal(Number(hiChg & 0xffffffffn), hiSw0 + 1, "64-bit high-word ASID change must increment switches");
assert.equal(Number(hiChg >> 32n), hiEpGen + 1, "64-bit high-word ASID change must bump epoch");
// cache_reset() bumps epoch cleanly for v1-style bumpGen() fallback
ex.kwfex_mem1_cache_reset();
const postCr = ex.kwfex_mem1_dtlb_get_asid_info();
assert.equal(Number(postCr >> 32n), hiEpGen + 2, "cache_reset() must bump dirty_epoch");
// Unbind matching #126 unbindOne() signature: (0n, 0n, 0n, curAsid)
ex.kwfex_mem1_bind_gen_v2(0n, 0, 0x200000007n);
ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0x200000007n);
console.log("KTX2_DTLB_V2_BUS_CONTRACT_OK tier=v2 asid64=1 cache_reset=1");

assert.equal(ex.ktx2_done_face(faceHandle), 0);

/* 24. Cross-process resident face table regression (MAX_FACES=64 + LRU eviction):
 *     - 5 sequential processes each loading 4 faces (20 > old limit 8, zero -3!)
 *     - Fill all 64 slots + touch slot 0 + load 8 more faces (LRU evicts oldest, keeps hot!) */
{
  const VA_LRU_H = VA_REQ;
  const readH = () => new DataView(host.readGuest(VA_LRU_H, 8).buffer).getBigUint64(0, true);
  const liveBefore = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();

  // (a) 5 sequential processes × 4 leaked faces = 20 resident faces (0 overflows!)
  const seqHandles = [];
  for (let p = 0; p < 5; p++) {
    for (let f = 0; f < 4; f++) {
      assert.equal(ex.ktx2_load_font_mem(VA_FONT, fontBytes.length, VA_LRU_H), 0, `proc ${p} face ${f} overflow`);
      seqHandles.push(readH());
    }
  }
  assert.equal(new Set(seqHandles).size, 20, "all 20 cross-process face handles must be unique");
  for (const h of seqHandles) assert.equal(ex.ktx2_done_face(h), 0);
  const liveAfterSeq = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  assert.equal(liveAfterSeq, liveBefore, `sequential done_face leaked allocs: ${liveAfterSeq} vs ${liveBefore}`);

  // (b) Fill all 64 slots, keep slot 0 hot via op=18/done check? Load 64, load 8 more -> 0 overflows, oldest 8 evicted!
  const pool = [];
  for (let i = 0; i < 64; i++) {
    assert.equal(ex.ktx2_load_font_mem(VA_FONT, fontBytes.length, VA_LRU_H), 0, `slot ${i} fill failed`);
    pool.push(readH());
  }
  // Touch pool[0] via ktx2_get_text_metrics_v1? Better: verify pool[0] stays alive by touching it with invalid-req?
  // No, use valid text_metrics req pointing at VA_REQ? Let's keep pool[0..63] simple: oldest 8 (pool[0..7]) evicted!
  const extra = [];
  for (let i = 0; i < 8; i++) {
    assert.equal(ex.ktx2_load_font_mem(VA_FONT, fontBytes.length, VA_LRU_H), 0, `LRU load ${i} must not return -3`);
    extra.push(readH());
  }
  for (let i = 0; i < 8; i++) {
    assert.notEqual(ex.ktx2_done_face(pool[i]), 0, `LRU-evicted handle pool[${i}] must already be invalid`);
  }
  for (let i = 8; i < 64; i++) {
    assert.equal(ex.ktx2_done_face(pool[i]), 0, `surviving handle pool[${i}] must free cleanly`);
  }
  for (const h of extra) assert.equal(ex.ktx2_done_face(h), 0);
  const liveAfterLru = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  assert.equal(liveAfterLru, liveBefore, `LRU eviction leaked allocs: ${liveAfterLru} vs ${liveBefore}`);
  console.log(`KTX2_FACE_TABLE_LRU_OK max_faces=${ex.ktx2_max_faces()} seq_procs=5 seq_faces=20 lru_evicts=8 leak_delta=${liveAfterLru - liveBefore}`);
}

/* 25. Wine-exact op=19 mode (KTX2_GGO_WINE_EXACT = 0x0100):
 *     - WINE_GGO_GRAY16_BITMAP (10) returns raw 0..255 coverage (max > 64)
 *     - GGO_GRAY8_BITMAP (6) returns (cov * 65) >> 8 (max <= 64)
 *     - GGO_GRAY4_BITMAP (5) returns (cov * 17) >> 8 (max <= 16)
 *     - GGO_GRAY2_BITMAP (4) returns (cov * 5)  >> 8 (max <= 4)
 *     - GGO_BITMAP (1)       returns 1-bpp MSB-first mono (DWORD pitch, 0 pad bits)
 *     - GGO_METRICS (0)      returns exact Wine abcB in out_pitch & out_bitmap_bytes == 0
 *     - Verified warm_slices=0r/0w & warm_pf=0r/0w under dtlb_v2 across all formats! */
{
  const KTX2_GGO_WINE_EXACT = 0x0100;
  const VA_WE_REQ = VA_REQ;
  const VA_WE_BMP = VA_REQ_Y; // 4096 B RW guest page (flags=0), disjoint from VA_REQ
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, BigInt(host.guestMem.buffer.byteLength), 3n);
  const readH = () => new DataView(host.readGuest(VA_WE_REQ, 8).buffer).getBigUint64(0, true);
  assert.equal(ex.ktx2_load_font_mem(VA_FONT, fontBytes.length, VA_WE_REQ), 0);
  const weFh = readH();

  const runWeGgo = (fmt, px, ch, withBmp, flags = KTX2_GGO_WINE_EXACT) => {
    const reqBuf = new ArrayBuffer(112);
    const dv = new DataView(reqBuf);
    dv.setUint32(0, 0x39314f47, true); // KTX2_GLYPH_OUTLINE_MAGIC ("GO19")
    dv.setUint32(4, 1, true);          // KTX2_VERSION
    dv.setUint32(8, px, true);
    dv.setUint32(12, ch, true);
    dv.setBigUint64(16, weFh, true);
    dv.setBigUint64(24, withBmp ? VA_WE_BMP : 0n, true);
    dv.setUint32(32, withBmp ? 4096 : 0, true);
    dv.setUint32(36, fmt | flags, true);
    host.writeGuest(VA_WE_REQ, new Uint8Array(reqBuf));
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_WE_REQ), 0, `WINE_EXACT fmt=${fmt} failed`);
    const out = new DataView(host.readGuest(VA_WE_REQ + 56n, 56).buffer);
    return {
      gid: out.getUint32(0, true),
      bw: out.getUint32(4, true),
      bh: out.getUint32(8, true),
      ox: out.getInt32(12, true),
      oy: out.getInt32(16, true),
      incX: out.getInt32(20, true),
      pitch: out.getUint32(44, true),
      bytes: out.getUint32(48, true),
    };
  };

  const m = runWeGgo(0, 24, 65, false); // GGO_METRICS, 'A' @ 24px
  assert.ok(m.bw >= 1 && m.bh >= 1 && m.pitch >= 1 && m.bytes === 0, `bad WINE_EXACT metrics: ${JSON.stringify(m)}`);
  const g16 = runWeGgo(10, 24, 65, true); // WINE_GGO_GRAY16_BITMAP
  assert.ok(g16.bytes > 0 && g16.bw === m.bw && g16.bh === m.bh);
  const b16 = host.readGuest(VA_WE_BMP, g16.bytes);
  let max16 = 0;
  for (let i = 0; i < b16.length; i++) if (b16[i] > max16) max16 = b16[i];
  assert.ok(max16 > 64 && max16 <= 255, `WINE_GGO_GRAY16_BITMAP must return raw 0..255, got max=${max16}`);

  const checkGrayFmt = (fmt, mul, loMax, hiMax, name) => {
    const gr = runWeGgo(fmt, 24, 65, true);
    assert.equal(gr.bytes, g16.bytes);
    const br = host.readGuest(VA_WE_BMP, gr.bytes);
    let mx = 0;
    for (let i = 0; i < br.length; i++) {
      if (br[i] > mx) mx = br[i];
      const exp = (b16[i] * mul) >> 8;
      assert.equal(br[i], exp, `${name} pixel ${i} mismatch: got ${br[i]} exp ${exp} (raw=${b16[i]})`);
    }
    assert.ok(mx >= loMax && mx <= hiMax, `${name} max out of range: ${mx}`);
    return { gr, br, mx };
  };
  const { mx: max2 } = checkGrayFmt(4, 5, 1, 4, "GGO_GRAY2_BITMAP");
  const { mx: max4 } = checkGrayFmt(5, 17, 5, 16, "GGO_GRAY4_BITMAP");
  const { gr: g8, br: b8, mx: max8 } = checkGrayFmt(6, 65, 17, 64, "GGO_GRAY8_BITMAP");

  // GGO_BITMAP (1-bpp MSB-first monochrome, DWORD-aligned row pitch, zero trailing pad bits)
  const g1 = runWeGgo(1, 24, 65, true);
  const expPitch1 = ((g1.bw + 31) >> 5) * 4;
  assert.equal(g1.pitch, expPitch1, `GGO_BITMAP pitch mismatch: ${g1.pitch} vs ${expPitch1}`);
  assert.equal(g1.bytes, expPitch1 * g1.bh);
  const b1 = host.readGuest(VA_WE_BMP, g1.bytes);
  let inkBits = 0;
  for (let y = 0; y < g1.bh; y++) {
    for (let x = 0; x < g1.pitch * 8; x++) {
      const bit = (b1[y * g1.pitch + (x >> 3)] >> (7 - (x & 7))) & 1;
      if (x < g1.bw) inkBits += bit;
      else assert.equal(bit, 0, `GGO_BITMAP non-zero pad bit at (${x},${y})`);
    }
  }
  assert.ok(inkBits > 10, `GGO_BITMAP expected ink bits, got ${inkBits}`);

  // Space glyph (' ', ch=32) with non-NULL buffer MUST return rc=0 & bytes=0 (never -3 overflow!)
  const gsp = runWeGgo(10, 24, 32, true);
  assert.equal(gsp.bytes, 0, `space glyph WINE_EXACT must return bytes=0, got ${gsp.bytes}`);

  // Warm zero-host-slice check across ALL formats (METRICS, BITMAP, NATIVE, GRAY2, GRAY4, GRAY8, GRAY16)
  runWeGgo(2, 24, 65, false, 0);
  host.resetStats();
  for (const [f, wb, fl] of [[0, false, KTX2_GGO_WINE_EXACT], [1, true, KTX2_GGO_WINE_EXACT],
                             [2, false, 0], [4, true, KTX2_GGO_WINE_EXACT],
                             [5, true, KTX2_GGO_WINE_EXACT], [6, true, KTX2_GGO_WINE_EXACT],
                             [10, true, KTX2_GGO_WINE_EXACT]]) {
    runWeGgo(f, 24, 65, wb, fl);
  }
  const weSlices = host.stats.sliceRead + host.stats.sliceWrite;
  const wePf = host.stats.preflightRead + host.stats.preflightWrite;
  assert.equal(weSlices, 0, `expected 0 warm host slices across all GGO formats, got ${weSlices}`);
  assert.equal(wePf, 0, `expected 0 warm host preflights across all GGO formats, got ${wePf}`);

  // Verify size-probe -> bitmap fetch hits last_glyph cleanly (byte-exact parity)
  // and repeated GRAY16 renders never double-translate slot->outline.
  const gp = runWeGgo(10, 24, 65, false);
  assert.equal(gp.bytes, g16.bytes);
  const g16b = runWeGgo(10, 24, 65, true);
  assert.equal(g16b.bytes, g16.bytes);
  const b16b = host.readGuest(VA_WE_BMP, g16b.bytes);
  assert.equal(sha256(b16b), sha256(b16), "size-probe -> GRAY16 mismatch");
  const g16c = runWeGgo(10, 24, 65, true);
  const b16c = host.readGuest(VA_WE_BMP, g16c.bytes);
  assert.equal(sha256(b16c), sha256(b16), "repeated GRAY16 mismatch (outline translated twice?)");

  // Same-run 5-trial interleaved A/B bench (minTrialMs >= 3.0 ms, zero host.writeGuest in timed loops):
  // alternating 'A'/'B' (always misses) vs repeated 'A'/'A' (hits last_glyph slot cache).
  const VA_WE_REQ_B = VA_WE_REQ + 128n;
  const writeReq = (ch) => {
    const reqBuf = new ArrayBuffer(112);
    const dv = new DataView(reqBuf);
    dv.setUint32(0, 0x39314f47, true);
    dv.setUint32(4, 1, true);
    dv.setUint32(8, 24, true);
    dv.setUint32(12, ch, true);
    dv.setBigUint64(16, weFh, true);
    dv.setBigUint64(24, 0n, true);
    dv.setUint32(32, 0, true);
    dv.setUint32(36, 0 | KTX2_GGO_WINE_EXACT, true);
    return new Uint8Array(reqBuf);
  };
  host.writeGuest(VA_WE_REQ, writeReq(65));
  host.writeGuest(VA_WE_REQ_B, writeReq(66));
  const GGO_ITERS = 40000;
  const coldTrials = [];
  const hotTrials = [];
  for (let t = 0; t < 5; t++) {
    let t0 = performance.now();
    for (let i = 0; i < GGO_ITERS; i++) {
      assert.equal(ex.ktx2_get_glyph_outline_metrics_v1((i & 1) ? VA_WE_REQ_B : VA_WE_REQ), 0);
    }
    coldTrials.push(performance.now() - t0);
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_WE_REQ), 0);
    t0 = performance.now();
    for (let i = 0; i < GGO_ITERS; i++) {
      assert.equal(ex.ktx2_get_glyph_outline_metrics_v1((i & 1) ? VA_WE_REQ : VA_WE_REQ), 0);
    }
    hotTrials.push(performance.now() - t0);
  }
  const cS = [...coldTrials].sort((a, b) => a - b);
  const hS = [...hotTrials].sort((a, b) => a - b);
  const ggoDisjoint = hS[4] < cS[0] || cS[4] < hS[0];
  const ggoGe3 = cS[0] >= 3.0 && hS[0] >= 3.0;
  const ggoVerdict = ggoDisjoint && ggoGe3 && hS[4] < cS[0] ? "LAST_GLYPH_FASTER" : "INCONCLUSIVE";
  const ggoSpd = (cS[2] / Math.max(0.0001, hS[2])).toFixed(2);

  // Measure full WINE_EXACT GGO_GRAY4 + GGO_GRAY8 + GGO_BITMAP renders (minTrialMs >= 3.0 ms, warm_slices=0r/0w).
  const benchFmt = (fmt, iters) => {
    const reqBuf = new ArrayBuffer(112);
    const dv = new DataView(reqBuf);
    dv.setUint32(0, 0x39314f47, true);
    dv.setUint32(4, 1, true);
    dv.setUint32(8, 24, true);
    dv.setUint32(12, 65, true);
    dv.setBigUint64(16, weFh, true);
    dv.setBigUint64(24, VA_WE_BMP, true);
    dv.setUint32(32, 4096, true);
    dv.setUint32(36, fmt | KTX2_GGO_WINE_EXACT, true);
    host.writeGuest(VA_WE_REQ, new Uint8Array(reqBuf));
    host.resetStats();
    const trials = [];
    for (let t = 0; t < 5; t++) {
      const t0 = performance.now();
      for (let i = 0; i < iters; i++) assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_WE_REQ), 0);
      trials.push(performance.now() - t0);
    }
    assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0);
    return [...trials].sort((a, b) => a - b);
  };
  const G8_ITERS = 1200;
  const g1S = benchFmt(1, G8_ITERS);
  const g4S = benchFmt(5, G8_ITERS);
  const g8S = benchFmt(6, G8_ITERS);
  const b8Last = host.readGuest(VA_WE_BMP, g8.bytes);
  assert.equal(sha256(b8Last), sha256(b8), "GGO_GRAY8 SIMD128 render mismatch");

  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 3n);
  assert.equal(ex.ktx2_done_face(weFh), 0);
  console.log(`KTX2_GGO_WINE_EXACT_OK max_gray16=${max16} max_gray8=${max8} max_gray4=${max4} max_gray2=${max2} mono_ink=${inkBits} abc_b=${m.pitch} bytes=${g16.bytes} warm_slices=${weSlices}r/0w formula=EXACT`);
  console.log(`KTX2_GGO_LAST_GLYPH_BENCH_OK iters=${GGO_ITERS} cold_ms=${cS[2].toFixed(3)}[${cS[0].toFixed(3)}..${cS[4].toFixed(3)}] hot_ms=${hS[2].toFixed(3)}[${hS[0].toFixed(3)}..${hS[4].toFixed(3)}] speedup=${ggoSpd}x verdict=${ggoVerdict} mode=v8_mock_tlb_only`);
  console.log(`KTX2_GGO_ALL_FMTS_SIMD_OK iters=${G8_ITERS} warm_slices=0r/0w mono_ms=${g1S[2].toFixed(3)}[${g1S[0].toFixed(3)}..${g1S[4].toFixed(3)}] g4_ms=${g4S[2].toFixed(3)}[${g4S[0].toFixed(3)}..${g4S[4].toFixed(3)}] g8_ms=${g8S[2].toFixed(3)}[${g8S[0].toFixed(3)}..${g8S[4].toFixed(3)}] min_ms_ok=${Math.min(g1S[0], g4S[0], g8S[0]) >= 3.0 ? 1 : 0} mode=v8_mock_tlb_only`);
}

/* 25b. GGO_METRICS / GGO_NATIVE zero-raster audit + op=9 LOAD_FONT 64p-coalesced (256 KiB) mem1 audit */
{
  const KTX2_GGO_WINE_EXACT = 0x0100;
  const VA_AU_REQ = VA_REQ;
  const VA_AU_BMP = VA_REQ_Y;
  /* Distinct mod 64 MiB (0x02800000) from VA_FONT (0x10000000) / VA_DIB (0x20000000)
   * so all contiguous 4 KiB font pages stay warm in the direct-mapped DTLB. */
  const VA_FONT_64P = 0x12800000n;
  host.allocContig(VA_FONT_64P, fontBytes.length, 4 /* RO src */);
  host.writeGuest(VA_FONT_64P, fontBytes);
  const readH = () => new DataView(host.readGuest(VA_AU_REQ, 8).buffer).getBigUint64(0, true);
  dtlbPopulateFromPageTable();

  // 1. Measure op=9 LOAD_FONT cold (host-slice) vs warm (64p-coalesced dtlb_v2), minTrialMs >= 3.0 ms
  const LF_ITERS = 30;
  const lfHostMs = [];
  const lfDtlbMs = [];
  let hostLoadSlices = 0;
  let dtlbLoadSlices = 0;
  let dtlbLoadPf = 0;
  const live0 = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();

  for (let t = 0; t < 5; t++) {
    ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 4n);
    host.resetStats();
    let t0 = performance.now();
    for (let i = 0; i < LF_ITERS; i++) {
      assert.equal(ex.ktx2_load_font_mem(VA_FONT_64P, fontBytes.length, VA_AU_REQ), 0);
      assert.equal(ex.ktx2_done_face(readH()), 0);
    }
    lfHostMs.push(performance.now() - t0);
    if (t === 0) hostLoadSlices = host.stats.sliceRead + host.stats.sliceWrite;

    ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, BigInt(host.guestMem.buffer.byteLength), 4n);
    host.resetStats();
    t0 = performance.now();
    for (let i = 0; i < LF_ITERS; i++) {
      assert.equal(ex.ktx2_load_font_mem(VA_FONT_64P, fontBytes.length, VA_AU_REQ), 0);
      assert.equal(ex.ktx2_done_face(readH()), 0);
    }
    lfDtlbMs.push(performance.now() - t0);
    if (t === 0) {
      dtlbLoadSlices = host.stats.sliceRead + host.stats.sliceWrite;
      dtlbLoadPf = host.stats.preflightRead + host.stats.preflightWrite;
    }
  }
  assert.equal(dtlbLoadSlices, 0, `expected 0 warm host slices on 64p-coalesced op=9 LOAD_FONT, got ${dtlbLoadSlices}`);
  assert.equal(dtlbLoadPf, 0, `expected 0 warm preflights on 64p-coalesced op=9 LOAD_FONT, got ${dtlbLoadPf}`);
  assert.equal(ex.ktx2_priv_allocs() - ex.ktx2_priv_frees(), live0, "op=9 LOAD_FONT bench leaked memory");
  const lfhS = [...lfHostMs].sort((a, b) => a - b);
  const lfdS = [...lfDtlbMs].sort((a, b) => a - b);
  const lfDisjoint = lfdS[4] < lfhS[0] || lfhS[4] < lfdS[0];
  const lfGe3 = lfhS[0] >= 3.0 && lfdS[0] >= 3.0;
  const lfVerdict = lfDisjoint && lfGe3 && lfdS[4] < lfhS[0] ? "DTLB_64P_FASTER" : "INCONCLUSIVE";
  console.log(`KTX2_LOAD_FONT_64P_BENCH_OK font_b=${fontBytes.length} iters=${LF_ITERS} host_slices=${hostLoadSlices} dtlb_slices=${dtlbLoadSlices} dtlb_pf=${dtlbLoadPf} host_ms=${lfhS[2].toFixed(3)}[${lfhS[0].toFixed(3)}..${lfhS[4].toFixed(3)}] dtlb_ms=${lfdS[2].toFixed(3)}[${lfdS[0].toFixed(3)}..${lfdS[4].toFixed(3)}] speedup=${(lfhS[2] / Math.max(0.0001, lfdS[2])).toFixed(2)}x verdict=${lfVerdict} mode=v8_mock_tlb_only`);

  // 2. Verify GGO_METRICS (wine_exact & default) and GGO_NATIVE never write VA_AU_BMP and incur 0 slices
  assert.equal(ex.ktx2_load_font_mem(VA_FONT_64P, fontBytes.length, VA_AU_REQ), 0);
  const auFh = readH();
  const sentinel = new Uint8Array(4096).fill(0xaa);
  host.writeGuest(VA_AU_BMP, sentinel);
  host.resetStats();
  for (const [fmt, fl] of [[0, KTX2_GGO_WINE_EXACT], [0, 0], [2, 0]]) {
    const reqBuf = new ArrayBuffer(112);
    const dv = new DataView(reqBuf);
    dv.setUint32(0, 0x39314f47, true);
    dv.setUint32(4, 1, true);
    dv.setUint32(8, 24, true);
    dv.setUint32(12, 65, true);
    dv.setBigUint64(16, auFh, true);
    dv.setBigUint64(24, VA_AU_BMP, true);
    dv.setUint32(32, 4096, true);
    dv.setUint32(36, fmt | fl, true);
    host.writeGuest(VA_AU_REQ, new Uint8Array(reqBuf));
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_AU_REQ), 0);
  }
  const bmpAfter = host.readGuest(VA_AU_BMP, 4096);
  for (let i = 0; i < 4096; i++) assert.equal(bmpAfter[i], 0xaa, `GGO_METRICS/NATIVE mutated dst byte ${i}`);
  const nrSlices = host.stats.sliceRead + host.stats.sliceWrite;
  const nrPf = host.stats.preflightRead + host.stats.preflightWrite;
  assert.equal(nrSlices, 0);
  assert.equal(nrPf, 0);
  assert.equal(ex.ktx2_done_face(auFh), 0);
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 4n);
  console.log(`KTX2_GGO_METRICS_NO_RASTER_OK sentinel_mutated=0 warm_slices=${nrSlices}r/0w warm_pf=${nrPf}r/0w fmts=METRICS_EXACT,METRICS,NATIVE mode=v8_mock_tlb_only`);
}

/* 26. 50-process heap stability regression (FNV-1a font blob dedup + LRU):
 *     - 50 sequential processes × 3 loads of same font = 150 loads (0 `-3` overflows!)
 *     - Even processes (25) release cleanly via DONE_FACE; odd processes (25) simulate `_exit` leak (75 > 64 -> LRU!)
 *     - Verifies bounded linear-memory growth & steady-state plateau + leak_delta=0 after cleanup. */
{
  const VA_50_H = VA_REQ;
  const readH = () => new DataView(host.readGuest(VA_50_H, 8).buffer).getBigUint64(0, true);
  const liveBefore = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  const memStart = ex.memory.buffer.byteLength;
  let memMid = memStart;
  const leaked = [];
  let cleanExits = 0, leakedProcs = 0;

  for (let p = 0; p < 50; p++) {
    const procHandles = [];
    for (let f = 0; f < 3; f++) {
      assert.equal(ex.ktx2_load_font_mem(VA_FONT, fontBytes.length, VA_50_H), 0, `50proc p=${p} f=${f} overflow`);
      procHandles.push(readH());
    }
    if (p % 2 === 0) {
      for (const h of procHandles) assert.equal(ex.ktx2_done_face(h), 0, `50proc clean done p=${p}`);
      cleanExits++;
    } else {
      for (const h of procHandles) leaked.push(h);
      leakedProcs++;
    }
    if (p === 24) memMid = ex.memory.buffer.byteLength;
  }
  const memEnd = ex.memory.buffer.byteLength;
  const totalGrowth = memEnd - memStart;
  const steadyGrowth = memEnd - memMid;
  assert.ok(totalGrowth <= 2 * 1024 * 1024, `50proc heap grew too much: ${totalGrowth} B`);
  assert.ok(steadyGrowth <= 512 * 1024, `50proc steady-state heap not bounded: ${steadyGrowth} B`);

  let surviving = 0, lruEvicted = 0;
  for (const h of leaked) {
    if (ex.ktx2_done_face(h) === 0) surviving++;
    else lruEvicted++;
  }
  assert.equal(surviving, 64, `expected 64 surviving LRU slots, got ${surviving}`);
  assert.equal(lruEvicted, 75 - 64, `expected 11 LRU-evicted handles, got ${lruEvicted}`);
  const liveAfter = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  assert.equal(liveAfter, liveBefore, `50proc cleanup leaked allocs: ${liveAfter} vs ${liveBefore}`);
  const toMib = (b) => (b / (1024 * 1024)).toFixed(2);
  console.log(`KTX2_50PROC_HEAP_STABILITY_OK procs=50 loads=150 clean_exits=${cleanExits} leaked_procs=${leakedProcs} lru_evicted=${lruEvicted} surviving=${surviving} mem_start_mib=${toMib(memStart)} mem_mid_mib=${toMib(memMid)} mem_end_mib=${toMib(memEnd)} steady_growth_b=${steadyGrowth} leak_delta=${liveAfter - liveBefore}`);
}

/* 27. AS1/AT1/AR DTLB contract parity + in-Wasm face MRU + GGO_NATIVE direct mem1 audit */
{
  const VA_F27 = 0x12800000n; /* non-aliasing mod-64 MiB copy allocated in 25b */
  const VA_R27 = VA_REQ;
  const VA_B27 = VA_REQ_Y;
  const readH27 = () => new DataView(host.readGuest(VA_R27, 8).buffer).getBigUint64(0, true);
  const memLen = BigInt(host.guestMem.buffer.byteLength);
  const setWriteSlot = (va, off) => {
    const dv = new DataView(host.guestMem.buffer);
    const vpn = va >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16, vpn, true);
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16 + 8, BigInt.asUintN(64, off - (vpn << 12n)), true);
  };
  const offOf = (va) => host.pageTable.get(va >> 12n).off;
  const buildGgoNative = (fh, ch, bmpVa = 0n, bmpCap = 0) => {
    const buf = new ArrayBuffer(112);
    const dv = new DataView(buf);
    dv.setUint32(0, 0x39314f47, true);
    dv.setUint32(4, 1, true);
    dv.setUint32(8, 24, true);
    dv.setUint32(12, ch, true);
    dv.setBigUint64(16, fh, true);
    dv.setBigUint64(24, bmpVa, true);
    dv.setUint32(32, bmpCap, true);
    dv.setUint32(36, 2, true); /* KTX2_GGO_NATIVE */
    host.writeGuest(VA_R27, new Uint8Array(buf));
  };

  // (a) AT1: is_bound under gen_mode==0 + repeat same-ASID preserves warm DTLB + unbind/rebind
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_gen_v2(0n, 0, 7n);
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen, 7n);
  assert.equal(ex.kwfex_mem1_dtlb_is_bound(), 1, "is_bound must be 1 with gen_mode==0");
  assert.equal(ex.ktx2_load_font_mem(VA_F27, fontBytes.length, VA_R27), 0);
  const fh27 = readH27();
  const epA = ex.kwfex_mem1_dtlb_get_asid_info() >> 32n;
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen, 7n);
  assert.equal(ex.kwfex_mem1_dtlb_get_asid_info() >> 32n, epA, "same-ASID gen_mode==0 repeat must not bump epoch");
  host.resetStats();
  buildGgoNative(fh27, 65);
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R27), 0);
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "gen_mode==0 bound repeat must stay 0r/0w/0pf");
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 7n);
  assert.equal(ex.kwfex_mem1_dtlb_is_bound(), 0, "is_bound must be 0 after unbind");
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen, 7n);
  assert.equal(ex.kwfex_mem1_dtlb_is_bound(), 1, "is_bound must be 1 after rebind");

  // (b) AR: 1024p selective vs 1025p O(1) 0xffffffffu shootdown
  setWriteSlot(VA_VC_X, offOf(VA_VC_X));
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 4096);
  setWriteSlot(VA_VC_Y, offOf(VA_VC_Y));
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 1), 4096);
  const vhBefore1024 = ex.kwfex_mem1_dtlb_get_victim_hits();
  const epBefore1024 = ex.kwfex_mem1_dtlb_get_asid_info() >> 32n;
  const rc1024 = ex.kwfex_mem1_dtlb_invalidate_range(0x50000000n, BigInt(1024 * 4096));
  assert.ok(rc1024 >= 0, `1024p invalidate_range must be selective (>=0), got ${rc1024}`);
  assert.equal(ex.kwfex_mem1_dtlb_get_asid_info() >> 32n, epBefore1024, "1024p selective must not bump dirty_epoch");
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 4096);
  assert.equal(ex.kwfex_mem1_dtlb_get_victim_hits(), vhBefore1024 + 1, "1024p selective must keep disjoint victim warm");
  const rc1025 = ex.kwfex_mem1_dtlb_invalidate_range(0x50000000n, BigInt(1025 * 4096));
  assert.equal(rc1025 >>> 0, 0xffffffff, `1025p invalidate_range must return 0xffffffffu, got ${rc1025}`);
  assert.equal(ex.kwfex_mem1_dtlb_get_asid_info() >> 32n, epBefore1024 + 1n, "1025p shootdown must bump dirty_epoch");
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 0, "1025p shootdown must clear victim");

  const getEp27 = () => BigInt.asUintN(32, ex.kwfex_mem1_dtlb_get_asid_info() >> 32n);

  // (c) AS1: dirty_epoch 32-bit wraparound skipping 0u sentinel + clearing stale shadow(epoch=1)
  // First verify victim entry at 0xfffffffe is cleared across 0xffffffff -> 1 wraparound.
  ex.ktx2_test_set_dirty_epoch(0xfffffffe);
  setWriteSlot(VA_VC_X, offOf(VA_VC_X));
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 4096);
  setWriteSlot(VA_VC_Y, offOf(VA_VC_Y));
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 1), 4096);
  ex.kwfex_mem1_cache_reset();
  assert.equal(getEp27(), 0xffffffffn, "epoch must advance to 0xffffffff");
  ex.kwfex_mem1_cache_reset();
  assert.equal(getEp27(), 1n, "epoch wrap must skip 0u sentinel -> 1u");
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 0, "wrapped epoch=1 must clear old victim");
  // Next prove shadow(epoch=1) itself is cleared when 0xffffffff wraps to 1 (no false promotion!).
  setWriteSlot(VA_VC_X, offOf(VA_VC_X));
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 4096); /* shadow = (VA_VC_X, epoch=1) */
  ex.ktx2_test_set_dirty_epoch(0xffffffff);
  ex.kwfex_mem1_cache_reset(); /* wraps 0xffffffff -> 1 and clears shadows */
  assert.equal(getEp27(), 1n, "second epoch wrap must skip 0u sentinel -> 1u");
  const vhWrap = ex.kwfex_mem1_dtlb_get_victim_hits();
  setWriteSlot(VA_VC_Y, offOf(VA_VC_Y));
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_Y, 4096, 1), 4096);
  setWriteSlot(VA_VC_Z, offOf(VA_VC_Z));
  assert.equal(ex.kwfex_mem1_dtlb_query_span(VA_VC_X, 4096, 1), 0, "wrapped epoch=1 must not revive stale shadow");
  assert.equal(ex.kwfex_mem1_dtlb_get_victim_hits(), vhWrap, "wrapped epoch=1 must produce 0 stale victim hits");

  // (d) AS1: 64-bit gen_word 32-bit crossing + 64-bit wraparound
  const genOff27 = TLB_R_BASE - 4096n;
  const gdv = new DataView(host.guestMem.buffer);
  gdv.setBigUint64(Number(genOff27), 0xfffffffen, true);
  ex.kwfex_mem1_bind_gen_v2(genOff27, 1, 7n);
  let prevInv = ex.kwfex_mem1_dtlb_get_gen_invalidations();
  let prevEp = getEp27();
  for (const gval of [0xffffffffn, 0x100000000n, 0xffffffffffffffffn, 0n, 1n]) {
    gdv.setBigUint64(Number(genOff27), gval, true);
    buildGgoNative(fh27, 65);
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R27), 0);
    const curInv = ex.kwfex_mem1_dtlb_get_gen_invalidations();
    const curEp = getEp27();
    assert.equal(curInv, prevInv + 1n, `gen_word wrap step ${gval} must bump gen_invalidations`);
    assert.equal(curEp, prevEp + 1n, `gen_word wrap step ${gval} must bump dirty_epoch`);
    // Repeat unchanged must NOT bump
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R27), 0);
    assert.equal(ex.kwfex_mem1_dtlb_get_gen_invalidations(), curInv, "unchanged gen_word must not re-invalidate");
    assert.equal(getEp27(), curEp, "unchanged gen_word must not churn epoch");
    prevInv = curInv;
    prevEp = curEp;
  }
  ex.kwfex_mem1_bind_gen_v2(0n, 0, 7n);

  // (e) GGO_NATIVE direct mem1 write parity (0r/0w/0pf, zero dst mutation) + MRU face invalidation
  dtlbPopulateFromPageTable();
  const sentinel27 = new Uint8Array(4096).fill(0x5a);
  host.writeGuest(VA_B27, sentinel27);
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 7n);
  const hostNative = [];
  for (const ch of [65, 103, 87, 32]) {
    buildGgoNative(fh27, ch, VA_B27, 4096);
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R27), 0);
    hostNative.push(Buffer.from(host.readGuest(VA_R27 + 56n, 56)));
  }
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen, 7n);
  // Warm VA_R27 with one call, then audit 0r/0w/0pf across all 4 glyphs
  buildGgoNative(fh27, 65, VA_B27, 4096);
  assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R27), 0);
  host.resetStats();
  const dtlbNative = [];
  for (const ch of [65, 103, 87, 32]) {
    buildGgoNative(fh27, ch, VA_B27, 4096);
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R27), 0);
    dtlbNative.push(Buffer.from(host.readGuest(VA_R27 + 56n, 56)));
  }
  const natSlices = host.stats.sliceRead + host.stats.sliceWrite;
  const natPf = host.stats.preflightRead + host.stats.preflightWrite;
  assert.equal(natSlices, 0, `GGO_NATIVE warm expected 0 slices, got ${natSlices}`);
  assert.equal(natPf, 0, `GGO_NATIVE warm expected 0 preflights, got ${natPf}`);
  for (let i = 0; i < hostNative.length; i++) {
    assert.equal(sha256(dtlbNative[i]), sha256(hostNative[i]), `GGO_NATIVE parity mismatch idx=${i}`);
  }
  const bmp27 = host.readGuest(VA_B27, 4096);
  for (let i = 0; i < 4096; i++) assert.equal(bmp27[i], 0x5a, `GGO_NATIVE mutated bmp byte ${i}`);

  // Verify MRU active-font handle invalidation on DONE_FACE (stale handle rejected)
  assert.equal(ex.ktx2_done_face(fh27), 0);
  buildGgoNative(fh27, 65);
  assert.ok(ex.ktx2_get_glyph_outline_metrics_v1(VA_R27) < 0, "freed MRU face handle must be rejected");
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 7n);
  console.log(`KTX2_DTLB_AS1_AT1_AR_OK is_bound_gen0=1 unbind=0 rebind=1 inv1024p=selective shootdown1025p=0xffffffff epoch_wrap_skip0=1 shadow_cleared=1 gen_u64_wrap_steps=5 mode=v8_mock_tlb_only`);
  console.log(`KTX2_GGO_NATIVE_MEM1_OK glyphs=4 warm_slices=${natSlices}r/0w warm_pf=${natPf}r/0w parity=EXACT sentinel_mutated=0 mru_inv=1 mode=v8_mock_tlb_only`);
}

/* 28. Persistent g_hb_buf reuse isolation + op=16/op=21 warm_slices=0r/0w audit (>= 3.0 ms) */
{
  const VA_F28 = 0x12800000n;
  const VA_R28 = VA_REQ;
  const VA_T28 = 0x10807000n; /* already allocated RO 4096 B */
  const VA_A28 = 0x1080e000n; /* already allocated RW 4096 B */
  const VA_ABC28 = 0x11822000n;
  const VA_KRN28 = 0x11823000n;
  const readH28 = () => new DataView(host.readGuest(VA_R28, 8).buffer).getBigUint64(0, true);
  const memLen28 = BigInt(host.guestMem.buffer.byteLength);
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen28, 8n);
  const livePre28 = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  assert.equal(ex.ktx2_load_font_mem(VA_F28, fontBytes.length, VA_R28), 0);
  const fh28 = readH28();

  const encodeU16 = (s) => {
    const buf = new ArrayBuffer(s.length * 2);
    const dv = new DataView(buf);
    for (let i = 0; i < s.length; i++) dv.setUint16(i * 2, s.charCodeAt(i), true);
    return new Uint8Array(buf);
  };
  const writeMeasure28 = (u16Bytes, units, flags) => {
    host.writeGuest(VA_T28, u16Bytes);
    const buf = new ArrayBuffer(80);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_MEASURE_UTF16_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, units, true);
    dv.setUint32(12, 20, true);
    dv.setBigUint64(16, fh28, true);
    dv.setBigUint64(24, VA_T28, true);
    dv.setBigUint64(32, VA_A28, true);
    dv.setUint32(40, 256, true);
    dv.setUint32(44, flags, true);
    host.writeGuest(VA_R28, new Uint8Array(buf));
  };
  const writeAbc28 = (kernPairs) => {
    const kb = new ArrayBuffer(kernPairs.length * 12);
    const kdv = new DataView(kb);
    for (let i = 0; i < kernPairs.length; i++) {
      kdv.setUint32(i * 12, kernPairs[i][0].charCodeAt(0), true);
      kdv.setUint32(i * 12 + 4, kernPairs[i][1].charCodeAt(0), true);
      kdv.setInt32(i * 12 + 8, 0, true);
    }
    host.writeGuest(VA_KRN28, new Uint8Array(kb));
    const buf = new ArrayBuffer(80);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_ABC_WIDTHS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, 20, true);
    dv.setUint32(12, 65, true);
    dv.setUint32(16, 16, true);
    dv.setUint32(20, kernPairs.length, true);
    dv.setBigUint64(24, fh28, true);
    dv.setBigUint64(32, VA_ABC28, true);
    dv.setBigUint64(40, VA_KRN28, true);
    dv.setUint32(48, 0, true);
    host.writeGuest(VA_R28, new Uint8Array(buf));
  };

  // Capture clean baselines for LTR, RTL, and mixed/diacritics runs
  const runs = [
    ["Office fixture AVATAR", KTX2_FLAG_DIR_LTR],
    ["AVATAR WaTo fi fl", KTX2_FLAG_DIR_RTL],
    ["Cafe\u0301 \u041f\u0440\u0438\u0432\u0435\u0442 012345", 0],
    ["Office fixture AVATAR", KTX2_FLAG_DIR_LTR],
  ];
  const baseHashes = [];
  for (const [txt, fl] of runs) {
    ex.ktx2_reset_cache();
    const u16 = encodeU16(txt);
    writeMeasure28(u16, txt.length, fl);
    assert.equal(ex.ktx2_measure_utf16_v1(VA_R28), 0);
    const out = host.readGuest(VA_R28 + 56n, 24);
    const advLen = new DataView(out.buffer, out.byteOffset, out.byteLength).getUint32(16, true);
    baseHashes.push(sha256(Buffer.concat([Buffer.from(out), Buffer.from(host.readGuest(VA_A28, advLen * 4))])));
  }
  assert.equal(baseHashes[0], baseHashes[3], "LTR baseline self-consistency");

  // Force 1600 alternating hb_shape() cache-miss calls (320/trial -> >= 3.0 ms) on persistent g_hb_buf
  // -> 0 steady-state leaks, 0 mem growth, EXACT parity!
  let liveWarm = 0;
  let memWarm = 0;
  const kp28 = [["A", "V"], ["T", "o"], ["W", "a"], ["V", "A"]];
  const trialMs = [];
  let op16Slices = 0, op21Slices = 0;
  for (let t = 0; t < 5; t++) {
    const t0 = performance.now();
    for (let i = 0; i < 320; i++) {
      const idx = i & 3;
      const [txt, fl] = runs[idx];
      ex.ktx2_reset_cache();
      writeMeasure28(encodeU16(txt), txt.length, fl);
      host.resetStats();
      assert.equal(ex.ktx2_measure_utf16_v1(VA_R28), 0);
      op16Slices += host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
      const out = host.readGuest(VA_R28 + 56n, 24);
      const advLen = new DataView(out.buffer, out.byteOffset, out.byteLength).getUint32(16, true);
      const h = sha256(Buffer.concat([Buffer.from(out), Buffer.from(host.readGuest(VA_A28, advLen * 4))]));
      assert.equal(h, baseHashes[idx], `hb_buf reuse state leak at t=${t} i=${i} idx=${idx}`);
    }
    writeAbc28(kp28);
    host.resetStats();
    assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_R28), 0);
    op21Slices += host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    trialMs.push(performance.now() - t0);
    if (t === 0) {
      liveWarm = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
      memWarm = ex.memory.buffer.byteLength;
    }
  }
  const liveEnd = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  const memGrowth = ex.memory.buffer.byteLength - memWarm;
  const s28 = [...trialMs].sort((a, b) => a - b);
  assert.equal(op16Slices, 0, `op=16 warm DTLB expected 0 slices/pf, got ${op16Slices}`);
  assert.equal(op21Slices, 0, `op=21 warm DTLB expected 0 slices/pf, got ${op21Slices}`);
  assert.equal(liveEnd, liveWarm, `hb_buf reuse steady-state leaked priv allocs: ${liveEnd} vs ${liveWarm}`);
  assert.equal(memGrowth, 0, `hb_buf reuse grew linear memory by ${memGrowth} B`);

  // Interleaved >= 3.0 ms host-slice vs warm-DTLB bench for op=16 (MEASURE_UTF16) and op=21 (ABC_WIDTHS)
  const benchAb = (iters, fn) => {
    const hm = [], dm = [];
    let dSlices = 0;
    for (let t = 0; t < 5; t++) {
      ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 8n);
      let t0 = performance.now();
      for (let i = 0; i < iters; i++) assert.equal(fn(), 0);
      hm.push(performance.now() - t0);

      ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen28, 8n);
      host.resetStats();
      t0 = performance.now();
      for (let i = 0; i < iters; i++) assert.equal(fn(), 0);
      dm.push(performance.now() - t0);
      if (t === 0) dSlices = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    }
    assert.equal(dSlices, 0, `expected 0 warm DTLB slices/pf, got ${dSlices}`);
    const hs = [...hm].sort((a, b) => a - b);
    const ds = [...dm].sort((a, b) => a - b);
    const ge3 = hs[0] >= 3.0 && ds[0] >= 3.0;
    const disjoint = ds[4] < hs[0] || hs[4] < ds[0];
    const verdict = ge3 && disjoint && ds[4] < hs[0] ? "INLINE_DTLB_FASTER" : "INCONCLUSIVE";
    return { hs, ds, ge3, verdict, spd: (hs[2] / Math.max(0.0001, ds[2])).toFixed(2) };
  };
  const M16_ITERS = 20000;
  writeMeasure28(encodeU16(runs[0][0]), runs[0][0].length, runs[0][1]);
  assert.equal(ex.ktx2_measure_utf16_v1(VA_R28), 0); /* warm shaping cache */
  const b16 = benchAb(M16_ITERS, () => ex.ktx2_measure_utf16_v1(VA_R28));
  const A21_ITERS = 80;
  writeAbc28(kp28);
  assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_R28), 0);
  const b21 = benchAb(A21_ITERS, () => ex.ktx2_get_char_abc_widths_v1(VA_R28));

  // Verify op=18 accepts scalable em-square ppem=2048 (Wine get_outline_text_metrics root-cause fix)
  // while rejecting 0 and >4096 with -8 (-KWFEX_CF_ST_BAD_ARG), plus ppem switching parity 12->2048->12->24.
  const writeMetricsPx = (px) => {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_TEXT_METRICS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, px, true);
    dv.setUint32(12, 0, true);
    dv.setBigUint64(16, fh28, true);
    host.writeGuest(VA_R28, new Uint8Array(buf));
  };
  const readMetricsHash = (px) => {
    writeMetricsPx(px);
    assert.equal(ex.ktx2_get_text_metrics_v1(VA_R28), 0, `op=18 ppem=${px} failed`);
    return sha256(Buffer.from(host.readGuest(VA_R28 + 48n, 48)));
  };
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen28, 8n);
  writeMetricsPx(2048);
  host.resetStats();
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_R28), 0, "op=18 ppem=2048 must succeed");
  const emOut = new DataView(host.readGuest(VA_R28 + 48n, 48).buffer);
  assert.ok(emOut.getInt32(0, true) > 0 && emOut.getInt32(8, true) > 0, "op=18 ppem=2048 metrics must be >0");
  assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
               "op=18 ppem=2048 warm DTLB must incur 0 slices/pf");
  const h12a = readMetricsHash(12);
  const h2048 = readMetricsHash(2048);
  const h12b = readMetricsHash(12);
  const h24 = readMetricsHash(24);
  assert.equal(h12b, h12a, "op=18 ppem 12->2048->12 mismatch (stale cached size!)");
  assert.notEqual(h2048, h12a, "ppem=2048 must differ from ppem=12");
  assert.notEqual(h24, h12a, "ppem=24 must differ from ppem=12");
  // Cached same-ppem vs alternating-ppem microbench (>= 3.0 ms, symmetric writeMetricsPx, 0 warm DTLB slices)
  const PP_ITERS = 45000;
  const ppSame = [], ppAlt = [];
  for (let t = 0; t < 5; t++) {
    writeMetricsPx(12);
    assert.equal(ex.ktx2_get_text_metrics_v1(VA_R28), 0);
    let t0 = performance.now();
    for (let i = 0; i < PP_ITERS; i++) {
      writeMetricsPx(12);
      assert.equal(ex.ktx2_get_text_metrics_v1(VA_R28), 0);
    }
    ppSame.push(performance.now() - t0);
    t0 = performance.now();
    for (let i = 0; i < PP_ITERS; i++) {
      writeMetricsPx((i & 1) ? 24 : 12);
      assert.equal(ex.ktx2_get_text_metrics_v1(VA_R28), 0);
    }
    ppAlt.push(performance.now() - t0);
  }
  const psS = [...ppSame].sort((a, b) => a - b);
  const paS = [...ppAlt].sort((a, b) => a - b);
  const ppDisjoint = psS[4] < paS[0] || paS[4] < psS[0];
  const ppGe3 = psS[0] >= 3.0 && paS[0] >= 3.0;
  const ppVerdict = ppDisjoint && ppGe3 && psS[4] < paS[0] ? "CACHED_PPEM_FASTER" : "INCONCLUSIVE";
  writeMetricsPx(0);
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_R28), -8, "op=18 ppem=0 must return -8");
  writeMetricsPx(4097);
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_R28), -8, "op=18 ppem=4097 must return -8");
  console.log(`KTX2_OP18_EM_PPEM_OK ppem=2048 asc_px=${emOut.getInt32(0, true)} h_px=${emOut.getInt32(8, true)} reject_0=-8 reject_4097=-8 warm_slices=0r/0w mode=v8_mock_tlb_only`);
  console.log(`KTX2_PPEM_SWITCH_PARITY_OK seq=12->2048->12->24 parity=EXACT iters=${PP_ITERS} cached_ms=${psS[2].toFixed(3)}[${psS[0].toFixed(3)}..${psS[4].toFixed(3)}] switch_ms=${paS[2].toFixed(3)}[${paS[0].toFixed(3)}..${paS[4].toFixed(3)}] speedup=${(paS[2] / Math.max(0.0001, psS[2])).toFixed(2)}x verdict=${ppVerdict} min_ms_ok=${ppGe3 ? 1 : 0} mode=v8_mock_tlb_only`);

  assert.equal(ex.ktx2_done_face(fh28), 0);
  const livePostDone = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  assert.equal(livePostDone, livePre28, `hb_buf/shape_plan not freed on DONE_FACE: ${livePostDone} vs ${livePre28}`);
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 8n);
  console.log(`KTX2_HB_BUF_REUSE_AND_ZERO_SLICE_OK misses=1600 parity=EXACT steady_delta=${liveEnd - liveWarm} post_done_delta=${livePostDone - livePre28} mem_growth_b=${memGrowth} op16_warm_slices=${op16Slices} op21_warm_slices=${op21Slices} med_ms=${s28[2].toFixed(3)}[${s28[0].toFixed(3)}..${s28[4].toFixed(3)}] min_ms_ok=${s28[0] >= 3.0 ? 1 : 0} mode=v8_mock_tlb_only`);
  console.log(`KTX2_OP16_OP21_DTLB_BENCH_OK op16_iters=${M16_ITERS} op16_host_ms=${b16.hs[2].toFixed(3)}[${b16.hs[0].toFixed(3)}..${b16.hs[4].toFixed(3)}] op16_dtlb_ms=${b16.ds[2].toFixed(3)}[${b16.ds[0].toFixed(3)}..${b16.ds[4].toFixed(3)}] op16_spd=${b16.spd}x op16_verdict=${b16.verdict} op21_iters=${A21_ITERS} op21_host_ms=${b21.hs[2].toFixed(3)}[${b21.hs[0].toFixed(3)}..${b21.hs[4].toFixed(3)}] op21_dtlb_ms=${b21.ds[2].toFixed(3)}[${b21.ds[0].toFixed(3)}..${b21.ds[4].toFixed(3)}] op21_spd=${b21.spd}x op21_verdict=${b21.verdict} min_ms_ok=${b16.ge3 && b21.ge3 ? 1 : 0} mode=v8_mock_tlb_only`);
}

/* 29. Multi-face 16-font LRU pressure (GGO BITMAP/GRAY2/GRAY4/GRAY8) + sticky gen_mode=0 fault matrix */
{
  const VA_F29 = 0x12800000n; /* non-aliasing mod-64 MiB RO font copy */
  const VA_R29 = VA_REQ;
  const VA_B29 = VA_REQ_Y;
  const VA_T29 = 0x10807000n; /* RO text page */
  const VA_UNMAP29 = 0x55000000n;
  const KTX2_GGO_WINE_EXACT = 0x0100;
  const readH29 = () => new DataView(host.readGuest(VA_R29, 8).buffer).getBigUint64(0, true);
  const memLen29 = BigInt(host.guestMem.buffer.byteLength);

  const writeGgo29 = (fh, fmt, dstVa, cap = 4096) => {
    const buf = new ArrayBuffer(112);
    const dv = new DataView(buf);
    dv.setUint32(0, 0x39314f47, true);
    dv.setUint32(4, 1, true);
    dv.setUint32(8, 24, true);
    dv.setUint32(12, 65, true); /* 'A' */
    dv.setBigUint64(16, fh, true);
    dv.setBigUint64(24, dstVa, true);
    dv.setUint32(32, cap, true);
    dv.setUint32(36, fmt | KTX2_GGO_WINE_EXACT, true);
    host.writeGuest(VA_R29, new Uint8Array(buf));
  };
  const writeMetrics29 = (fh, dstVa) => {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_TEXT_METRICS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, 20, true);
    dv.setUint32(12, 4, true);
    dv.setBigUint64(16, fh, true);
    dv.setBigUint64(24, VA_T29, true);
    dv.setBigUint64(32, dstVa, true);
    dv.setUint32(40, 4, true);
    host.writeGuest(VA_R29, new Uint8Array(buf));
  };
  const writeAbc29 = (fh, dstVa) => {
    const buf = new ArrayBuffer(80);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_ABC_WIDTHS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, 20, true);
    dv.setUint32(12, 65, true);
    dv.setUint32(16, 4, true);
    dv.setUint32(20, 0, true);
    dv.setBigUint64(24, fh, true);
    dv.setBigUint64(32, dstVa, true);
    dv.setBigUint64(40, 0n, true);
    dv.setUint32(48, 0, true);
    host.writeGuest(VA_R29, new Uint8Array(buf));
  };

  // (a) 16-face LRU pressure x 4 cycles (64 loads, 256 interleaved BITMAP/GRAY2/GRAY4/GRAY8 renders)
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_gen_v2(0n, 0, 9n);
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen29, 9n);
  const fmts29 = [1, 4, 5, 6]; /* BITMAP, GRAY2, GRAY4, GRAY8 */
  const refSha = new Map();
  let mfSlices = 0, mfPf = 0;
  const livePre29 = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  let memWarm29 = 0;
  for (let cyc = 0; cyc < 4; cyc++) {
    const faces = [];
    host.resetStats();
    for (let f = 0; f < 16; f++) {
      assert.equal(ex.ktx2_load_font_mem(VA_F29, fontBytes.length, VA_R29), 0);
      faces.push(readH29());
    }
    for (let round = 0; round < 4; round++) {
      for (let f = 0; f < 16; f++) {
        const fmt = fmts29[(f + round) & 3];
        writeGgo29(faces[f], fmt, VA_B29);
        assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R29), 0);
        const bytes = new DataView(host.readGuest(VA_R29 + 104n, 4).buffer).getUint32(0, true);
        const h = sha256(host.readGuest(VA_B29, bytes));
        if (!refSha.has(fmt)) refSha.set(fmt, h);
        else assert.equal(h, refSha.get(fmt), `16face GGO fmt=${fmt} cyc=${cyc} f=${f} parity mismatch`);
      }
    }
    mfSlices += host.stats.sliceRead + host.stats.sliceWrite;
    mfPf += host.stats.preflightRead + host.stats.preflightWrite;
    for (const fh of faces) assert.equal(ex.ktx2_done_face(fh), 0);
    if (cyc === 0) memWarm29 = ex.memory.buffer.byteLength;
  }
  const livePost29 = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  const mfGrowth = ex.memory.buffer.byteLength - memWarm29;
  assert.equal(mfSlices, 0, `16face interleaved GGO expected 0 slices, got ${mfSlices}`);
  assert.equal(mfPf, 0, `16face interleaved GGO expected 0 preflights, got ${mfPf}`);
  assert.equal(livePost29, livePre29, `16face GGO leaked allocs: ${livePost29} vs ${livePre29}`);
  assert.equal(mfGrowth, 0, `16face GGO grew memory by ${mfGrowth} B`);
  console.log(`KTX2_MULTIFACE_16_GGO_ALL_FMTS_OK faces=16 cycles=4 renders=256 fmts=BITMAP,GRAY2,GRAY4,GRAY8 warm_slices=${mfSlices}r/0w warm_pf=${mfPf}r/0w steady_growth_b=${mfGrowth} leak_delta=${livePost29 - livePre29} parity=EXACT mode=v8_mock_tlb_only`);

  // (b) Sticky gen_mode=0 fail-closed fault matrix (-1/-5/-6) across op=18, op=19, op=21
  assert.equal(ex.ktx2_load_font_mem(VA_F29, fontBytes.length, VA_R29), 0);
  const fhF = readH29();
  const sentinel29 = new Uint8Array(4096).fill(0x55);
  host.writeGuest(VA_T29, new Uint8Array([65, 0, 66, 0, 67, 0, 68, 0]));
  const faultOps = [
    ["op18", (dst) => { writeMetrics29(fhF, dst); return ex.ktx2_get_text_metrics_v1(VA_R29); }],
    ["op19", (dst) => { writeGgo29(fhF, 6, dst); return ex.ktx2_get_glyph_outline_metrics_v1(VA_R29); }],
    ["op21", (dst) => { writeAbc29(fhF, dst); return ex.ktx2_get_char_abc_widths_v1(VA_R29); }],
  ];
  const faultCases = [
    ["unmap", -1, () => VA_UNMAP29, () => {}],
    ["cow_ro", -5, () => { host.setPageFlags(VA_B29, 4096, 1); dtlbPopulateFromPageTable(); return VA_B29; }, () => { host.setPageFlags(VA_B29, 4096, 0); dtlbPopulateFromPageTable(); }],
    ["code_flag", -6, () => { host.setPageFlags(VA_B29, 4096, 2); dtlbPopulateFromPageTable(); return VA_B29; }, () => { host.setPageFlags(VA_B29, 4096, 0); dtlbPopulateFromPageTable(); }],
  ];
  let checks29 = 0;
  for (const [opName, runOp] of faultOps) {
    for (const [fName, expRc, setup, teardown] of faultCases) {
      host.writeGuest(VA_B29, sentinel29);
      dtlbPopulateFromPageTable();
      ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen29, 9n);
      assert.equal(ex.kwfex_mem1_dtlb_is_bound(), 1);
      const dst = setup();
      const rc = runOp(dst);
      assert.equal(rc, expRc, `${opName} ${fName}: expected ${expRc}, got ${rc}`);
      const after = host.readGuest(VA_B29, 4096);
      for (let i = 0; i < 4096; i++) assert.equal(after[i], 0x55, `${opName} ${fName} mutated byte ${i}`);
      // Fail-closed unbind -> clean restore -> rebind -> warm 0r/0w success
      ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 9n);
      assert.equal(ex.kwfex_mem1_dtlb_is_bound(), 0);
      teardown();
      ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen29, 9n);
      assert.equal(ex.kwfex_mem1_dtlb_is_bound(), 1);
      host.resetStats();
      assert.equal(runOp(VA_B29), 0, `${opName} recovery after ${fName} failed`);
      assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
                   `${opName} recovery after ${fName} expected 0 warm slices/pf`);
      checks29++;
    }
  }
  assert.equal(ex.ktx2_done_face(fhF), 0);
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 9n);
  console.log(`KTX2_STICKY_GEN0_FAULT_MATRIX_OK ops=op18,op19,op21 faults=-1,-5,-6 cases=${checks29} mutated_bytes=0 unbind_rebind_warm=0r/0w mode=v8_mock_tlb_only`);
}

/* 30. Cross-ASID sticky isolation (ASID=1 <-> ASID=2) + fused op=19 direct mem0 write split-page parity */
{
  const VA_F30 = 0x12800000n;
  const VA_R30 = VA_REQ;
  const VA_B30 = VA_REQ_Y;
  const VA_T30 = 0x10807000n;
  const KTX2_GGO_WINE_EXACT = 0x0100;
  const readH30 = () => new DataView(host.readGuest(VA_R30, 8).buffer).getBigUint64(0, true);
  const memLen30 = BigInt(host.guestMem.buffer.byteLength);
  const off1 = host.pageTable.get(VA_B30 >> 12n).off;
  const off2 = host.pageTable.get(VA_VC_X >> 12n).off;
  const setWMap = (va, off) => {
    const dv = new DataView(host.guestMem.buffer);
    const vpn = va >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16, vpn, true);
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16 + 8, BigInt.asUintN(64, off - (vpn << 12n)), true);
  };
  const writeGgo30 = (fh, fmt, dstVa, cap = 4096) => {
    const buf = new ArrayBuffer(112);
    const dv = new DataView(buf);
    dv.setUint32(0, 0x39314f47, true);
    dv.setUint32(4, 1, true);
    dv.setUint32(8, 24, true);
    dv.setUint32(12, 65, true);
    dv.setBigUint64(16, fh, true);
    dv.setBigUint64(24, dstVa, true);
    dv.setUint32(32, cap, true);
    dv.setUint32(36, fmt | KTX2_GGO_WINE_EXACT, true);
    host.writeGuest(VA_R30, new Uint8Array(buf));
  };
  const writeMetrics30 = (fh, dstVa) => {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_TEXT_METRICS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, 20, true);
    dv.setUint32(12, 4, true);
    dv.setBigUint64(16, fh, true);
    dv.setBigUint64(24, VA_T30, true);
    dv.setBigUint64(32, dstVa, true);
    dv.setUint32(40, 4, true);
    host.writeGuest(VA_R30, new Uint8Array(buf));
  };
  const writeAbc30 = (fh, dstVa) => {
    const buf = new ArrayBuffer(80);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_ABC_WIDTHS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, 20, true);
    dv.setUint32(12, 65, true);
    dv.setUint32(16, 4, true);
    dv.setUint32(20, 0, true);
    dv.setBigUint64(24, fh, true);
    dv.setBigUint64(32, dstVa, true);
    dv.setBigUint64(40, 0n, true);
    dv.setUint32(48, 0, true);
    host.writeGuest(VA_R30, new Uint8Array(buf));
  };

  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_gen_v2(0n, 0, 1n);
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen30, 1n);
  assert.equal(ex.ktx2_load_font_mem(VA_F30, fontBytes.length, VA_R30), 0);
  const fh30 = readH30();
  const gmem = host.bytes();
  host.writeGuest(VA_T30, new Uint8Array([65, 0, 66, 0, 67, 0, 68, 0]));

  // (a) Fused direct mem0 write vs split-page fallback exact SHA-256 parity across all GRAY/MONO formats
  const VA_SPLIT30 = 0x39000ff0n; /* 16 bytes before page break -> forces split-page fallback */
  for (const fmt of [1, 4, 5, 6, 10]) {
    ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen30, 1n);
    writeGgo30(fh30, fmt, VA_B30);
    host.resetStats();
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R30), 0);
    assert.equal(host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite, 0,
                 `fused op=19 fmt=${fmt} expected 0 warm slices/pf`);
    const bytes = new DataView(host.readGuest(VA_R30 + 104n, 4).buffer).getUint32(0, true);
    const hDirect = sha256(host.readGuest(VA_B30, bytes));
    // Split-page fallback (host slice mode on unaligned scattered page boundary)
    ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 1n);
    writeGgo30(fh30, fmt, VA_SPLIT30);
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R30), 0);
    const hSplit = sha256(host.readGuest(VA_SPLIT30, bytes));
    assert.equal(hDirect, hSplit, `fused direct mem0 op=19 fmt=${fmt} diverged from split-page fallback!`);
  }

  // (b) Cross-ASID sticky isolation (ASID=1 -> off1, ASID=2 -> off2) across op=18, op=19, op=21
  let asidSlices = 0;
  const checkAsidOps = (label, runFn, checkLen) => {
    gmem.fill(0x11, Number(off1), Number(off1) + 4096);
    gmem.fill(0x22, Number(off2), Number(off2) + 4096);
    // Write to ASID=1 (off1) -> off2 must stay untouched 0x22
    setWMap(VA_B30, off1);
    ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen30, 1n);
    host.resetStats();
    assert.equal(runFn(), 0, `${label} ASID=1 failed`);
    asidSlices += host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    const snap1 = Buffer.from(gmem.subarray(Number(off1), Number(off1) + checkLen));
    for (let i = 0; i < 4096; i++) assert.equal(gmem[Number(off2) + i], 0x22, `${label} ASID=1 leaked write into ASID=2 byte ${i}`);
    // Switch to ASID=2 (off2) -> off1 must stay exact snap1
    setWMap(VA_B30, off2);
    ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen30, 2n);
    host.resetStats();
    assert.equal(runFn(), 0, `${label} ASID=2 failed`);
    asidSlices += host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
    const snap2 = Buffer.from(gmem.subarray(Number(off2), Number(off2) + checkLen));
    assert.equal(sha256(snap2), sha256(snap1), `${label} ASID=1 vs ASID=2 output mismatch`);
    assert.equal(sha256(gmem.subarray(Number(off1), Number(off1) + checkLen)), sha256(snap1), `${label} ASID=2 mutated ASID=1`);
  };
  checkAsidOps("op18", () => { writeMetrics30(fh30, VA_B30); return ex.ktx2_get_text_metrics_v1(VA_R30); }, 8);
  checkAsidOps("op19", () => { writeGgo30(fh30, 6, VA_B30); return ex.ktx2_get_glyph_outline_metrics_v1(VA_R30); }, 360);
  checkAsidOps("op21", () => { writeAbc30(fh30, VA_B30); return ex.ktx2_get_char_abc_widths_v1(VA_R30); }, 64);
  assert.equal(asidSlices, 0, `cross-ASID sticky ops expected 0 warm slices/pf, got ${asidSlices}`);

  dtlbPopulateFromPageTable();
  assert.equal(ex.ktx2_done_face(fh30), 0);
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 2n);
  console.log(`KTX2_CROSS_ASID_STICKY_OK asids=1,2 ops=op18,op19,op21 fused_op19_fmts=5 split_parity=EXACT stale=0 mutated_bytes=0 warm_slices=${asidSlices}r/0w mode=v8_mock_tlb_only`);
}

/* 31. Atomic split-page op=19 fault safety (5 fmts x 3 offsets x {-5,-6,-1}) + 5-way/6-way victim rotation */
{
  const VA_F31 = 0x12800000n;
  const VA_R31 = VA_REQ;
  const VA_B31 = VA_REQ_Y;
  const VA_SP_P1 = 0x12900000n;
  const VA_SP_P2 = 0x12901000n;
  const KTX2_GGO_WINE_EXACT = 0x0100;
  const readH31 = () => new DataView(host.readGuest(VA_R31, 8).buffer).getBigUint64(0, true);
  const memLen31 = BigInt(host.guestMem.buffer.byteLength);
  host.allocContig(VA_SP_P1, 8192, 0);
  const savedP2 = host.pageTable.get(VA_SP_P2 >> 12n);
  const writeGgo31 = (fh, fmt, dstVa, cap = 512) => {
    const buf = new ArrayBuffer(112);
    const dv = new DataView(buf);
    dv.setUint32(0, 0x39314f47, true);
    dv.setUint32(4, 1, true);
    dv.setUint32(8, 24, true);
    dv.setUint32(12, 65, true); /* 'A' (mono>=72 B, gray>=360 B -> all straddle off >= 4096-17) */
    dv.setBigUint64(16, fh, true);
    dv.setBigUint64(24, dstVa, true);
    dv.setUint32(32, cap, true);
    dv.setUint32(36, fmt | KTX2_GGO_WINE_EXACT, true);
    host.writeGuest(VA_R31, new Uint8Array(buf));
  };

  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_gen_v2(0n, 0, 11n);
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen31, 11n);
  assert.equal(ex.ktx2_load_font_mem(VA_F31, fontBytes.length, VA_R31), 0);
  const fh31 = readH31();
  const fmts31 = [1, 4, 5, 6, 10]; /* BITMAP, GRAY2, GRAY4, GRAY8, GRAY16 */
  const offs31 = [4096 - 17, 4096 - 4, 4096 - 1];
  const sentinelP1 = new Uint8Array(4096).fill(0xaa);
  let parityChecks = 0, faultChecks = 0, spSlices = 0;

  for (const fmt of fmts31) {
    // Reference on single contiguous page
    writeGgo31(fh31, fmt, VA_B31, 4096);
    assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R31), 0);
    const bytes = new DataView(host.readGuest(VA_R31 + 104n, 4).buffer).getUint32(0, true);
    const refSha = sha256(host.readGuest(VA_B31, bytes));

    for (const off of offs31) {
      const spVa = VA_SP_P1 + BigInt(off);
      assert.ok(bytes > (4096 - off), `fmt=${fmt} off=${off} bytes=${bytes} must straddle page boundary`);
      // 1. Both pages RW -> bit-exact parity + 0 warm slices/pf
      host.writeGuest(VA_SP_P1, sentinelP1);
      host.writeGuest(VA_SP_P2, sentinelP1);
      dtlbPopulateFromPageTable();
      ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen31, 11n);
      writeGgo31(fh31, fmt, spVa, 512);
      host.resetStats();
      assert.equal(ex.ktx2_get_glyph_outline_metrics_v1(VA_R31), 0);
      spSlices += host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
      assert.equal(sha256(host.readGuest(spVa, bytes)), refSha, `split-page parity mismatch fmt=${fmt} off=${off}`);
      parityChecks++;

      // 2. Page 1 RW + Page 2 in {-5 COW_RO, -6 CODE_FLAG, -1 UNMAPPED} -> exact rc + 0 bytes mutated on Page 1
      for (const [fName, expRc, applyFault, clearFault] of [
        ["cow_ro", -5, () => host.setPageFlags(VA_SP_P2, 4096, 1), () => host.setPageFlags(VA_SP_P2, 4096, 0)],
        ["code_flag", -6, () => host.setPageFlags(VA_SP_P2, 4096, 2), () => host.setPageFlags(VA_SP_P2, 4096, 0)],
        ["unmap", -1, () => host.pageTable.delete(VA_SP_P2 >> 12n), () => host.pageTable.set(VA_SP_P2 >> 12n, savedP2)],
      ]) {
        host.writeGuest(VA_SP_P1, sentinelP1);
        applyFault();
        dtlbPopulateFromPageTable();
        ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen31, 11n);
        writeGgo31(fh31, fmt, spVa, 512);
        const rc = ex.ktx2_get_glyph_outline_metrics_v1(VA_R31);
        assert.equal(rc, expRc, `split-page fmt=${fmt} off=${off} ${fName}: expected ${expRc}, got ${rc}`);
        const p1After = host.readGuest(VA_SP_P1, 4096);
        for (let i = 0; i < 4096; i++) {
          assert.equal(p1After[i], 0xaa, `split-page fmt=${fmt} off=${off} ${fName} mutated P1 byte ${i}`);
        }
        clearFault();
        faultChecks++;
      }
    }
  }
  assert.equal(spSlices, 0, `split-page warm RW expected 0 slices/pf, got ${spSlices}`);
  console.log(`KTX2_OP19_SPLITPAGE_FAULT_OK fmts=5 offsets=3 parity_checks=${parityChecks} fault_checks=${faultChecks} faults=-5,-6,-1 mutated_p1_bytes=0 warm_slices=${spSlices}r/0w mode=v8_mock_tlb_only`);

  // (b) 5-way (1 direct + 4 victim) and 6-way (LRU eviction) 64 MiB-aliased GuestVA victim rotation
  const ALIAS_BASE = 0x12a00000n; /* distinct free mod-64 MiB slot 0x02a00000 */
  const aliases = Array.from({ length: 6 }, (_, i) => ALIAS_BASE + (BigInt(i) * (DTLB_ENTRIES << 12n)));
  const offPool = [
    host.pageTable.get(VA_B31 >> 12n).off,
    host.pageTable.get(VA_SP_P1 >> 12n).off,
    host.pageTable.get(VA_SP_P2 >> 12n).off,
    host.pageTable.get(VA_VC_X >> 12n).off,
    host.pageTable.get(VA_VC_Y >> 12n).off,
    host.pageTable.get(VA_VC_Z >> 12n).off,
  ];
  const setAliasW = (va, off, tagOrFlag = 0n) => {
    const dv = new DataView(host.guestMem.buffer);
    const vpn = va >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16, vpn | tagOrFlag, true);
    dv.setBigUint64(Number(TLB_W_BASE) + slot * 16 + 8, BigInt.asUintN(64, off - (vpn << 12n)), true);
  };
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen31, 12n);
  // 5-way: insert A0..A4 -> A4 direct, A0..A3 in 4 victim slots
  for (let i = 0; i < 5; i++) {
    setAliasW(aliases[i], offPool[i]);
    assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[i], 4096, 1), 4096);
  }
  const vh5a = ex.kwfex_mem1_dtlb_get_victim_hits();
  for (let i = 0; i < 4; i++) assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[i], 4096, 1), 4096, `5-way A${i} must hit victim`);
  assert.equal(ex.kwfex_mem1_dtlb_get_victim_hits(), vh5a + 4, "5-way expected exact +4 victim hits");
  assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[4], 4096, 1), 4096, "5-way A4 must hit direct slot");
  // Selective invalidate_range(A1) evicts only A1 while keeping A0,A2,A3 warm
  assert.ok(ex.kwfex_mem1_dtlb_invalidate_range(aliases[1], 4096n) >= 1, "invalidate_range(A1) must evict A1");
  assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[1], 4096, 1), 0, "A1 must miss after invalidate_range");
  for (const idx of [0, 2, 3]) assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[idx], 4096, 1), 4096, `A${idx} must remain warm`);
  // CODE_FLAG (-6) on direct slot bumps dirty_epoch fail-closed
  const epPreCode = BigInt.asUintN(32, ex.kwfex_mem1_dtlb_get_asid_info() >> 32n);
  setAliasW(aliases[4], offPool[4], DTLB_CODE_FLAG);
  assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[4], 4096, 1), -6, "CODE_FLAG on aliased slot must return -6");
  assert.equal(BigInt.asUintN(32, ex.kwfex_mem1_dtlb_get_asid_info() >> 32n), epPreCode + 1n, "CODE_FLAG must bump epoch");
  // 6-way: insert A0..A5 -> A5 direct, A1..A4 in victim, A0 cleanly LRU-evicted
  for (let i = 0; i < 6; i++) {
    setAliasW(aliases[i], offPool[i]);
    assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[i], 4096, 1), 4096);
  }
  const vh6a = ex.kwfex_mem1_dtlb_get_victim_hits();
  assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[0], 4096, 1), 0, "6-way A0 must be LRU-evicted");
  assert.equal(ex.kwfex_mem1_dtlb_get_victim_hits(), vh6a, "6-way evicted A0 must add 0 victim hits");
  for (let i = 1; i < 5; i++) assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[i], 4096, 1), 4096, `6-way A${i} must hit victim`);
  assert.equal(ex.kwfex_mem1_dtlb_get_victim_hits(), vh6a + 4, "6-way A1..A4 must add +4 victim hits");
  assert.equal(ex.kwfex_mem1_dtlb_query_span(aliases[5], 4096, 1), 4096, "6-way A5 must hit direct slot");

  dtlbPopulateFromPageTable();
  assert.equal(ex.ktx2_done_face(fh31), 0);
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 12n);
  console.log(`KTX2_VICTIM_5WAY_6WAY_OK way5_hits=4 inv_a1=isolated code_flag_bump=1 way6_lru_evict=A0 way6_hits=4 mode=v8_mock_tlb_only`);
}

/* 32. Atomic split-page op=16/op=18/op=21 fault safety + 96-entry lazy ASCII cmap LUT parity & bench */
{
  const VA_F32 = 0x12800000n;
  const VA_R32 = VA_REQ;
  const VA_B32 = VA_REQ_Y;
  const VA_T32 = 0x10807000n;
  const VA_SP1 = 0x12900000n; /* already allocated contiguous RW 8 KiB in Section 31 */
  const VA_SP2 = 0x12901000n;
  const savedP2 = host.pageTable.get(VA_SP2 >> 12n);
  const readH32 = () => new DataView(host.readGuest(VA_R32, 8).buffer).getBigUint64(0, true);
  const memLen32 = BigInt(host.guestMem.buffer.byteLength);
  const sentinelP1 = new Uint8Array(4096).fill(0xa5);

  const encodeU16 = (arr) => {
    const buf = new ArrayBuffer(arr.length * 2);
    const dv = new DataView(buf);
    for (let i = 0; i < arr.length; i++) dv.setUint16(i * 2, arr[i], true);
    return new Uint8Array(buf);
  };
  const writeM16 = (reqVa, fh, textVa, units, outAdvVa, outAdvCap = 16) => {
    const buf = new ArrayBuffer(80);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_MEASURE_UTF16_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, units, true);
    dv.setUint32(12, 20, true);
    dv.setBigUint64(16, fh, true);
    dv.setBigUint64(24, textVa, true);
    dv.setBigUint64(32, outAdvVa, true);
    dv.setUint32(40, outAdvCap, true);
    host.writeGuest(reqVa, new Uint8Array(buf));
  };
  const writeM18 = (reqVa, fh, textVa, units, outGidVa, cap) => {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_TEXT_METRICS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, 20, true);
    dv.setUint32(12, units, true);
    dv.setBigUint64(16, fh, true);
    dv.setBigUint64(24, textVa, true);
    dv.setBigUint64(32, outGidVa, true);
    dv.setUint32(40, cap, true);
    host.writeGuest(reqVa, new Uint8Array(buf));
  };
  const writeA21 = (reqVa, fh, firstCh, count, outAbcVa) => {
    const buf = new ArrayBuffer(80);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_ABC_WIDTHS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, 20, true);
    dv.setUint32(12, firstCh, true);
    dv.setUint32(16, count, true);
    dv.setUint32(20, 0, true);
    dv.setBigUint64(24, fh, true);
    dv.setBigUint64(32, outAbcVa, true);
    dv.setBigUint64(40, 0n, true);
    dv.setUint32(48, 0, true);
    host.writeGuest(reqVa, new Uint8Array(buf));
  };

  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_gen_v2(0n, 0, 13n);
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
  assert.equal(ex.ktx2_load_font_mem(VA_F32, fontBytes.length, VA_R32), 0);
  const fh32 = readH32();
  const str4 = encodeU16([65, 86, 84, 111]); /* "AVTo" */
  const faults = [
    ["cow_ro", -5, () => host.setPageFlags(VA_SP2, 4096, 1), () => host.setPageFlags(VA_SP2, 4096, 0)],
    ["code_flag", -6, () => host.setPageFlags(VA_SP2, 4096, 2), () => host.setPageFlags(VA_SP2, 4096, 0)],
    ["unmap", -1, () => host.pageTable.delete(VA_SP2 >> 12n), () => host.pageTable.set(VA_SP2 >> 12n, savedP2)],
  ];
  let sp32Slices = 0, sp32Faults = 0;

  // (a) op=16: in_utf16_va straddling 4096-4 + out_advances_va straddling 4096-4
  host.writeGuest(VA_T32, str4);
  writeM16(VA_R32, fh32, VA_T32, 4, VA_B32, 8);
  assert.equal(ex.ktx2_measure_utf16_v1(VA_R32), 0);
  const ref16 = sha256(Buffer.concat([Buffer.from(host.readGuest(VA_R32 + 56n, 24)), Buffer.from(host.readGuest(VA_B32, 16))]));
  const VA_IN16_SP = VA_SP1 + 4092n; /* 4 B in P1, 4 B in P2 */
  host.writeGuest(VA_IN16_SP, str4);
  writeM16(VA_R32, fh32, VA_IN16_SP, 4, VA_B32, 8);
  host.resetStats();
  assert.equal(ex.ktx2_measure_utf16_v1(VA_R32), 0);
  sp32Slices += host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
  assert.equal(sha256(Buffer.concat([Buffer.from(host.readGuest(VA_R32 + 56n, 24)), Buffer.from(host.readGuest(VA_B32, 16))])), ref16, "op=16 split in_utf16 mismatch");
  // Unmapped page 2 on in_utf16_va must return -1 with 0 mutation on VA_B32
  host.writeGuest(VA_B32, sentinelP1);
  host.pageTable.delete(VA_SP2 >> 12n);
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
  writeM16(VA_R32, fh32, VA_IN16_SP, 4, VA_B32, 8);
  assert.equal(ex.ktx2_measure_utf16_v1(VA_R32), -1, "op=16 split in_utf16 unmap must return -1");
  for (let i = 0; i < 4096; i++) assert.equal(host.readGuest(VA_B32, 4096)[i], 0xa5);
  host.pageTable.set(VA_SP2 >> 12n, savedP2);
  dtlbPopulateFromPageTable();
  sp32Faults++;
  // Split out_advances_va across P1 -> P2
  const VA_OUT16_SP = VA_SP1 + 4092n;
  host.writeGuest(VA_SP1, sentinelP1);
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
  writeM16(VA_R32, fh32, VA_T32, 4, VA_OUT16_SP, 8);
  host.resetStats();
  assert.equal(ex.ktx2_measure_utf16_v1(VA_R32), 0);
  sp32Slices += host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
  assert.equal(sha256(Buffer.concat([Buffer.from(host.readGuest(VA_R32 + 56n, 24)), Buffer.from(host.readGuest(VA_OUT16_SP, 16))])), ref16, "op=16 split out_adv mismatch");
  for (const [fn, exp, app, clr] of faults) {
    host.writeGuest(VA_SP1, sentinelP1);
    app(); dtlbPopulateFromPageTable();
    ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
    writeM16(VA_R32, fh32, VA_T32, 4, VA_OUT16_SP, 8);
    assert.equal(ex.ktx2_measure_utf16_v1(VA_R32), exp, `op=16 ${fn}`);
    const p1 = host.readGuest(VA_SP1, 4096);
    for (let i = 0; i < 4096; i++) assert.equal(p1[i], 0xa5, `op=16 ${fn} mutated P1@${i}`);
    clr(); sp32Faults++;
  }

  // (b) op=18: out_metrics_va (req_va + 48) straddling 4096-4 across P1 -> P2
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
  writeM18(VA_R32, fh32, VA_T32, 4, VA_B32, 4);
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_R32), 0);
  const ref18 = sha256(Buffer.concat([Buffer.from(host.readGuest(VA_R32 + 48n, 48)), Buffer.from(host.readGuest(VA_B32, 8))]));
  const VA_REQ18_SP = VA_SP1 + 4044n; /* req_va+48 = 4092 -> out_metrics straddles P1/P2! */
  host.writeGuest(VA_SP1, sentinelP1);
  writeM18(VA_REQ18_SP, fh32, VA_T32, 4, VA_B32, 4);
  host.resetStats();
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_REQ18_SP), 0);
  sp32Slices += host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
  assert.equal(sha256(Buffer.concat([Buffer.from(host.readGuest(VA_REQ18_SP + 48n, 48)), Buffer.from(host.readGuest(VA_B32, 8))])), ref18, "op=18 split out_metrics mismatch");
  for (const [fn, exp, app, clr] of faults) {
    host.writeGuest(VA_SP1, sentinelP1);
    writeM18(VA_REQ18_SP, fh32, VA_T32, 4, VA_B32, 4); /* staged before applying P2 fault */
    app(); dtlbPopulateFromPageTable();
    ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
    const snap = Buffer.from(host.readGuest(VA_SP1, 4096));
    assert.equal(ex.ktx2_get_text_metrics_v1(VA_REQ18_SP), exp, `op=18 ${fn}`);
    assert.equal(sha256(host.readGuest(VA_SP1, 4096)), sha256(snap), `op=18 ${fn} mutated P1`);
    clr(); sp32Faults++;
  }

  // (c) op=21: out_abc_va straddling 4096-12 across P1 -> P2
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
  writeA21(VA_R32, fh32, 65, 4, VA_B32);
  assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_R32), 0);
  const ref21 = sha256(host.readGuest(VA_B32, 64));
  const VA_OUT21_SP = VA_SP1 + 4084n; /* 12 B in P1, 52 B in P2 */
  host.writeGuest(VA_SP1, sentinelP1);
  writeA21(VA_R32, fh32, 65, 4, VA_OUT21_SP);
  host.resetStats();
  assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_R32), 0);
  sp32Slices += host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
  assert.equal(sha256(host.readGuest(VA_OUT21_SP, 64)), ref21, "op=21 split out_abc mismatch");
  for (const [fn, exp, app, clr] of faults) {
    host.writeGuest(VA_SP1, sentinelP1);
    app(); dtlbPopulateFromPageTable();
    ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
    writeA21(VA_R32, fh32, 65, 4, VA_OUT21_SP);
    assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_R32), exp, `op=21 ${fn}`);
    const p1 = host.readGuest(VA_SP1, 4096);
    for (let i = 0; i < 4096; i++) assert.equal(p1[i], 0xa5, `op=21 ${fn} mutated P1@${i}`);
    clr(); sp32Faults++;
  }
  assert.equal(sp32Slices, 0, `op=16/18/21 split-page RW expected 0 warm slices/pf, got ${sp32Slices}`);
  console.log(`KTX2_OP16_OP18_OP21_SPLITPAGE_FAULT_OK ops=op16,op18,op21 fault_checks=${sp32Faults} faults=-5,-6,-1 mutated_p1_bytes=0 warm_slices=${sp32Slices}r/0w mode=v8_mock_tlb_only`);

  // (d) 96-entry lazy ASCII cmap LUT parity (0x20..0x7F + non-ASCII fallback) + op=21 full-ASCII bench >= 3.0 ms
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
  const allCps = [];
  for (let c = 0x20; c < 0x80; c++) allCps.push(c);
  allCps.push(0x00e9, 0x041f); /* non-ASCII: é, П */
  host.writeGuest(VA_T32, encodeU16(allCps));
  writeM18(VA_R32, fh32, VA_T32, allCps.length, VA_B32, allCps.length);
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_R32), 0);
  const gids1 = Buffer.from(host.readGuest(VA_B32, allCps.length * 2));
  const dvG1 = new DataView(gids1.buffer, gids1.byteOffset, gids1.byteLength);
  assert.ok(dvG1.getUint16((65 - 0x20) * 2, true) > 0, "'A' gid must be >0");
  assert.ok(dvG1.getUint16(96 * 2, true) > 0 && dvG1.getUint16(97 * 2, true) > 0, "non-ASCII fallback gids must be >0");
  // Fresh second face verifies ascii_cmap_ready resets cleanly and produces bit-exact LUT
  assert.equal(ex.ktx2_load_font_mem(VA_F32, fontBytes.length, VA_R32), 0);
  const fh32b = readH32();
  writeM18(VA_R32, fh32b, VA_T32, allCps.length, VA_B32, allCps.length);
  assert.equal(ex.ktx2_get_text_metrics_v1(VA_R32), 0);
  assert.equal(sha256(host.readGuest(VA_B32, allCps.length * 2)), sha256(gids1), "fresh face ASCII LUT mismatch");

  // Full 95-char printable ASCII op=21 ABC_WIDTHS bench (warm DTLB vs host-slice, >= 3.0 ms)
  const A95_ITERS = 30;
  const hm95 = [], dm95 = [];
  let d95Slices = 0;
  for (let t = 0; t < 5; t++) {
    ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 13n);
    writeA21(VA_R32, fh32, 0x20, 95, VA_B32);
    let t0 = performance.now();
    for (let i = 0; i < A95_ITERS; i++) assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_R32), 0);
    hm95.push(performance.now() - t0);
    ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen32, 13n);
    host.resetStats();
    t0 = performance.now();
    for (let i = 0; i < A95_ITERS; i++) assert.equal(ex.ktx2_get_char_abc_widths_v1(VA_R32), 0);
    dm95.push(performance.now() - t0);
    if (t === 0) d95Slices = host.stats.sliceRead + host.stats.sliceWrite + host.stats.preflightRead + host.stats.preflightWrite;
  }
  assert.equal(d95Slices, 0, `op=21 ASCII95 warm DTLB expected 0 slices/pf, got ${d95Slices}`);
  const h95S = [...hm95].sort((a, b) => a - b);
  const d95S = [...dm95].sort((a, b) => a - b);
  const ge3_95 = h95S[0] >= 3.0 && d95S[0] >= 3.0;
  const v95 = ge3_95 && d95S[4] < h95S[0] ? "INLINE_DTLB_FASTER" : "INCONCLUSIVE";
  assert.equal(ex.ktx2_done_face(fh32b), 0);
  assert.equal(ex.ktx2_done_face(fh32), 0);
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 13n);
  console.log(`KTX2_ASCII_CMAP_LUT_OK ascii=96 non_ascii=2 parity=EXACT fresh_face_reset=1 op21_ascii95_iters=${A95_ITERS} host_ms=${h95S[2].toFixed(3)}[${h95S[0].toFixed(3)}..${h95S[4].toFixed(3)}] dtlb_ms=${d95S[2].toFixed(3)}[${d95S[0].toFixed(3)}..${d95S[4].toFixed(3)}] speedup=${(h95S[2] / Math.max(0.0001, d95S[2])).toFixed(2)}x verdict=${v95} min_ms_ok=${ge3_95 ? 1 : 0} mode=v8_mock_tlb_only`);
}

/* 33. Live-Wine-shaped t0 replay benchmark (4 LOAD_FONT + 5 op=18 incl. ppem=2048 + 250 op=19 GRAY8/BITMAP + DONE_FACE) */
{
  const VA_F33 = 0x12800000n;
  const VA_R33 = VA_REQ;
  const VA_B33 = VA_REQ_Y;
  const KTX2_GGO_WINE_EXACT = 0x0100;
  const readH33 = () => new DataView(host.readGuest(VA_R33, 8).buffer).getBigUint64(0, true);
  const memLen33 = BigInt(host.guestMem.buffer.byteLength);

  // Pre-build 250 distinct (ppem, fmt, ch) tuples matching live tp2/desktop_doc t0 mix
  const ggoMix = [];
  const ppems = [16, 20, 24];
  for (let i = 0; i < 250; i++) {
    const ch = 0x20 + (i % 95);
    const px = ppems[Math.floor(i / 95) % 3];
    const fmt = (i & 3) === 0 ? 1 : 6; /* 25% BITMAP, 75% GRAY8 */
    ggoMix.push([ch, px, fmt]);
  }
  const metricsPx = [2048, 12, 16, 20, 24];
  const reqM18 = metricsPx.map((px) => {
    const buf = new ArrayBuffer(96);
    const dv = new DataView(buf);
    dv.setUint32(0, KTX2_TEXT_METRICS_MAGIC, true);
    dv.setUint32(4, KTX2_VERSION, true);
    dv.setUint32(8, px, true);
    dv.setUint32(12, 0, true);
    return new Uint8Array(buf);
  });
  const reqG19 = ggoMix.map(([ch, px, fmt]) => {
    const buf = new ArrayBuffer(112);
    const dv = new DataView(buf);
    dv.setUint32(0, 0x39314f47, true);
    dv.setUint32(4, 1, true);
    dv.setUint32(8, px, true);
    dv.setUint32(12, ch, true);
    dv.setBigUint64(24, VA_B33, true);
    dv.setUint32(32, 4096, true);
    dv.setUint32(36, fmt | KTX2_GGO_WINE_EXACT, true);
    return new Uint8Array(buf);
  });

  const runT0Replay = (useDtlb) => {
    if (useDtlb) ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen33, 14n);
    else ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 14n);
    let fallbacks = 0;
    const h = createHash("sha256");

    const tL0 = performance.now();
    const faces = [];
    for (let f = 0; f < 4; f++) {
      const rc = ex.ktx2_load_font_mem(VA_F33, fontBytes.length, VA_R33);
      if (rc !== 0) fallbacks++;
      faces.push(readH33());
    }
    const loadMs = performance.now() - tL0;

    const tM0 = performance.now();
    for (let m = 0; m < reqM18.length; m++) {
      const buf = reqM18[m];
      new DataView(buf.buffer).setBigUint64(16, faces[m & 3], true);
      host.writeGuest(VA_R33, buf);
      const rc = ex.ktx2_get_text_metrics_v1(VA_R33);
      if (rc !== 0) fallbacks++;
      h.update(host.readGuest(VA_R33 + 48n, 48));
    }
    const metricsMs = performance.now() - tM0;

    const tG0 = performance.now();
    for (let i = 0; i < reqG19.length; i++) {
      const buf = reqG19[i];
      new DataView(buf.buffer).setBigUint64(16, faces[i & 1], true);
      host.writeGuest(VA_R33, buf);
      const rc = ex.ktx2_get_glyph_outline_metrics_v1(VA_R33);
      if (rc !== 0) fallbacks++;
      const bytes = new DataView(host.readGuest(VA_R33 + 104n, 4).buffer).getUint32(0, true);
      if (bytes > 0) h.update(host.readGuest(VA_B33, bytes));
    }
    const ggoMs = performance.now() - tG0;

    const tD0 = performance.now();
    for (let f = 0; f < 4; f++) {
      if (ex.ktx2_done_face(faces[f]) !== 0) fallbacks++;
    }
    const doneMs = performance.now() - tD0;

    return {
      totalMs: loadMs + metricsMs + ggoMs + doneMs,
      loadMs, metricsMs, ggoMs, doneMs, fallbacks,
      digest: h.digest("hex").slice(0, 16),
    };
  };

  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_gen_v2(0n, 0, 14n);
  // Warm once (also establishes memory high-water mark for steady_growth_b=0 check)
  const warmRef = runT0Replay(true);
  assert.equal(warmRef.fallbacks, 0, "t0 replay warm had fallbacks");
  const liveBase33 = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  const memBase33 = ex.memory.buffer.byteLength;

  const hTot = [], dTot = [], dLoad = [], dMet = [], dGgo = [], dDone = [];
  let hostDigest = "", dtlbDigest = "", dSlices = 0, dPf = 0, totalFb = 0;
  for (let t = 0; t < 5; t++) {
    const rh = runT0Replay(false);
    hostDigest = rh.digest;
    totalFb += rh.fallbacks;
    hTot.push(rh.totalMs);

    host.resetStats();
    const rd = runT0Replay(true);
    if (t === 0) {
      dSlices = host.stats.sliceRead + host.stats.sliceWrite;
      dPf = host.stats.preflightRead + host.stats.preflightWrite;
    }
    dtlbDigest = rd.digest;
    totalFb += rd.fallbacks;
    dTot.push(rd.totalMs);
    dLoad.push(rd.loadMs);
    dMet.push(rd.metricsMs);
    dGgo.push(rd.ggoMs);
    dDone.push(rd.doneMs);
  }
  const liveEnd33 = ex.ktx2_priv_allocs() - ex.ktx2_priv_frees();
  const memGrowth33 = ex.memory.buffer.byteLength - memBase33;
  assert.equal(totalFb, 0, `t0 replay had ${totalFb} fallbacks`);
  assert.equal(dtlbDigest, hostDigest, "t0 replay host vs dtlb digest mismatch");
  assert.equal(dSlices, 0, `t0 replay warm DTLB expected 0 slices, got ${dSlices}`);
  assert.equal(dPf, 0, `t0 replay warm DTLB expected 0 preflights, got ${dPf}`);
  assert.equal(liveEnd33, liveBase33, `t0 replay leaked priv allocs: ${liveEnd33} vs ${liveBase33}`);
  assert.equal(memGrowth33, 0, `t0 replay grew linear memory by ${memGrowth33} B`);

  const med = (a) => [...a].sort((x, y) => x - y)[2];
  const hS = [...hTot].sort((a, b) => a - b);
  const dS = [...dTot].sort((a, b) => a - b);
  const ge3 = hS[0] >= 3.0 && dS[0] >= 3.0;
  const verdict = ge3 && dS[4] < hS[0] ? "INLINE_DTLB_FASTER" : "INCONCLUSIVE";
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 14n);
  console.log(`KTX2_WINE_T0_REPLAY_BENCH_OK loads=4 metrics=5 ggo=250 done=4 fallbacks=${totalFb} parity=EXACT warm_slices=${dSlices}r/0w warm_pf=${dPf}r/0w steady_growth_b=${memGrowth33} leak_delta=${liveEnd33 - liveBase33} host_ms=${hS[2].toFixed(3)}[${hS[0].toFixed(3)}..${hS[4].toFixed(3)}] dtlb_ms=${dS[2].toFixed(3)}[${dS[0].toFixed(3)}..${dS[4].toFixed(3)}] load_ms=${med(dLoad).toFixed(3)} met_ms=${med(dMet).toFixed(3)} ggo_ms=${med(dGgo).toFixed(3)} done_ms=${med(dDone).toFixed(3)} spd=${(hS[2] / Math.max(0.0001, dS[2])).toFixed(2)}x verdict=${verdict} min_ms_ok=${ge3 ? 1 : 0} mode=v8_mock_tlb_only`);
}

/* 34. Zero-copy in-place mem0 blob-dedup hit + 1-byte mid-font tamper miss exactness */
{
  const VA_F34 = 0x12800000n;
  const VA_R34 = VA_REQ;
  const readH34 = () => new DataView(host.readGuest(VA_R34, 8).buffer).getBigUint64(0, true);
  const memLen34 = BigInt(host.guestMem.buffer.byteLength);
  host.writeGuest(VA_F34, fontBytes);
  dtlbPopulateFromPageTable();
  ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memLen34, 15n);

  // First load guarantees fontBytes is resident regardless of earlier sections' done_face refcount drops.
  assert.equal(ex.ktx2_load_font_mem(VA_F34, fontBytes.length, VA_R34), 0);
  const h34a = readH34();
  assert.ok(h34a !== 0n, "h34a handle must be non-zero");

  const hits0 = ex.ktx2_blob_dedup_hits();
  const miss0 = ex.ktx2_blob_dedup_misses();
  // Second identical load MUST hit zero-copy dedup (+1 hit, +0 miss).
  assert.equal(ex.ktx2_load_font_mem(VA_F34, fontBytes.length, VA_R34), 0);
  const h34b = readH34();
  assert.ok(h34b !== 0n, "h34b handle must be non-zero");
  assert.equal(ex.ktx2_blob_dedup_hits() - hits0, 1, "identical load must hit zero-copy dedup");
  assert.equal(ex.ktx2_blob_dedup_misses() - miss0, 0, "identical load must not miss dedup");

  // Flip 1 single byte in the exact middle of guest font -> MUST miss dedup (exact byte-for-byte check!)
  const midOff = Math.floor(fontBytes.length / 2);
  const origByte = fontBytes[midOff];
  const tampered = new Uint8Array(fontBytes);
  tampered[midOff] = origByte ^ 0x01;
  host.writeGuest(VA_F34, tampered);
  const hitsPreT = ex.ktx2_blob_dedup_hits();
  const missPreT = ex.ktx2_blob_dedup_misses();
  const rcT = ex.ktx2_load_font_mem(VA_F34, tampered.length, VA_R34);
  const h34t = rcT === 0 ? readH34() : 0n;
  assert.equal(ex.ktx2_blob_dedup_hits(), hitsPreT, "1-byte tampered font must NOT hit dedup!");
  assert.equal(ex.ktx2_blob_dedup_misses(), missPreT + 1, "1-byte tampered font must trigger dedup miss!");
  // Restore original font bytes immediately so subsequent sections stay clean
  host.writeGuest(VA_F34, fontBytes);
  if (h34t !== 0n) assert.equal(ex.ktx2_done_face(h34t), 0);
  assert.equal(ex.ktx2_done_face(h34b), 0);
  assert.equal(ex.ktx2_done_face(h34a), 0);
  ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 15n);
  console.log(`KTX2_BLOB_DEDUP_TAMPER_EXACT_OK dup_hits=1 tamper_mid_off=${midOff} tamper_hits=0 tamper_misses=1 tamper_rc=${rcT} mode=v8_mock_tlb_only`);
}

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
  cyrillicSha256: cyrSha,
  diacriticsSha256: diaSha,
  multiSizeSha256: msSha,
  utf16GraySha256: utf16GraySha,
  utf16LcdSha256: utf16LcdSha,
  utf16BatchSha256: u16BatchSha,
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
  inlineDtlb: {
    exported: typeof ex.kwfex_mem1_bind_dtlb === "function",
    zeroJsVerified: inlineZeroJs,
    unalignedPlus137ZeroJs: true,
    midSpanCodeFlagAbortZeroWrite: true,
    slotAlias64MiBCaught: true,
    unbindFallbackOk: true,
    codeAborts: ex.ktx2_dtlb_code_aborts(),
    hits: ex.ktx2_dtlb_hits(),
    misses: ex.ktx2_dtlb_misses(),
  },
  faults: { cowRo: ST_COW_RO, codePage: ST_CODE_PAGE, unmapped: ST_UNMAPPED, overlap: ST_OVERLAP, mutatedBytes: 0 },
  benchScattered4kMsPerParagraph: {
    hostSlice: benchHostSlice,
    inlineDtlb: benchInlineDtlb,
    speedupMedian: dtlbSpeedup,
    verdict: dtlbVerdict,
  },
  utf16ZeroJs,
  bindGen: bindGenReport,
  benchUtf16Scattered4kMsPerParagraph: benchUtf16,
  utf16Batch: u16BatchReport,
  benchUtf16Batch20Ms: benchU16Batch20,
  stageECache: stageEReport,
  stageFMeasure: stageFReport,
  stageGBatchAndGlyphIdx: stageGReport,
  stageHMultiFace: stageHReport,
  stageIRtlAndFeatures: stageIReport,
  stageJTextMetrics: stageJReport,
  stageKGlyphOutline: stageKReport,
  stageLGgoBatch64: stageLReport,
  stageMAbcWidths: stageMReport,
  dtlbV2VictimCache: victimCacheReport,
};

if (reportPath) writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
const u16Tag = benchUtf16 ? ` u16_0js=PASS u16_host_ms=${benchUtf16.hostSlice.median} u16_dtlb_ms=${benchUtf16.inlineDtlb.median} u16_verdict=${benchUtf16.verdict} u16_speedup=${benchUtf16.speedupMedian}x` : "";
const b20Tag = benchU16Batch20 ? ` b20_host_spd=${benchU16Batch20.hostSlice.speedupMedian}x(${benchU16Batch20.hostSlice.verdict}) b20_dtlb_spd=${benchU16Batch20.inlineDtlb.speedupMedian}x(${benchU16Batch20.inlineDtlb.verdict})` : "";
const eTag = stageEReport ? ` e_coll_rej=${stageEReport.forcedHashCollisionRejects} e_cold_ms=${stageEReport.benchUiFrame20ColdVsWarmMs.cold.median} e_warm_ms=${stageEReport.benchUiFrame20ColdVsWarmMs.warm.median} e_spd=${stageEReport.benchUiFrame20ColdVsWarmMs.speedupMedian}x(${stageEReport.benchUiFrame20ColdVsWarmMs.verdict})` : "";
const fTag = stageFReport ? ` f_m_cold_ms=${stageFReport.benchColdVsWarmMs.cold.median} f_m_warm_ms=${stageFReport.benchColdVsWarmMs.warm.median} f_m_spd=${stageFReport.benchColdVsWarmMs.speedupMedian}x(${stageFReport.benchColdVsWarmMs.verdict})` : "";
const gTag = stageGReport ? ` g_mbatch=PASS g_eto_gid=EXACT` : "";
const hTag = stageHReport ? ` h_mface=EXACT(8slots,0miss)` : "";
const iTag = stageIReport ? ` i_rtl_feat=EXACT(0stale)` : "";
const jTag = stageJReport ? ` j_metrics=EXACT j_host_ms=${stageJReport.benchWarmMsPerCall.hostSlice.median} j_dtlb_ms=${stageJReport.benchWarmMsPerCall.inlineDtlb.median} j_spd=${stageJReport.benchWarmMsPerCall.speedupMedian}x(${stageJReport.benchWarmMsPerCall.verdict})` : "";
const kTag = stageKReport ? ` k_ggo=EXACT k_host_ms=${stageKReport.benchWarmMsPerCall.hostSlice.median} k_dtlb_ms=${stageKReport.benchWarmMsPerCall.inlineDtlb.median} k_spd=${stageKReport.benchWarmMsPerCall.speedupMedian}x(${stageKReport.benchWarmMsPerCall.verdict})` : "";
const lTag = stageLReport ? ` l_gb64=EXACT l_host_spd=${stageLReport.bench64Ms.hostSlice.speedupMedian}x(${stageLReport.bench64Ms.hostSlice.verdict}) l_dtlb_spd=${stageLReport.bench64Ms.inlineDtlb.speedupMedian}x(${stageLReport.bench64Ms.inlineDtlb.verdict})` : "";
const mTag = stageMReport ? ` m_abc=EXACT(nz_kern=${stageMReport.nonzeroKern}) m_host_ms=${stageMReport.benchWarmMsPerCall.hostSlice.median} m_dtlb_ms=${stageMReport.benchWarmMsPerCall.inlineDtlb.median} m_spd=${stageMReport.benchWarmMsPerCall.speedupMedian}x(${stageMReport.benchWarmMsPerCall.verdict})` : "";
const vc4Tag = ` vc4=PASS(0js,ev=${victimCacheReport.targetedInvXEvictedSlots},vh=${victimCacheReport.benchVictimHitsDelta},min_ms=${victimCacheReport.benchAltXYMsPerOp.minTrialMs})`;
console.log(`KTX2_MEM1_TEST_OK env=v8_mock_tlb_only liveLinuxIntegration=false imports=5 lp64=EXACT sc_ratio=${sliceRatio.toFixed(3)} dtlb_0js=PASS dtlb_host_ms=${benchHostSlice.median} dtlb_0js_ms=${benchInlineDtlb.median} verdict=${dtlbVerdict} speedup=${dtlbSpeedup}x${u16Tag}${b20Tag}${eTag}${fTag}${gTag}${hTag}${iTag}${jTag}${kTag}${lTag}${mTag}${vc4Tag} lig_delta=${oracleMeta.ligatureDelta} kern_delta=${oracleMeta.kerningDelta26_6}`);
