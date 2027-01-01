#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_FEX_THUNKGEN_GUESTVA_BRIDGE_CHECK:
 *   End-to-end verification of the reusable FEX thunkgen (#102/#105) -> GuestVA
 *   FastMem (#115) bridge compiled with real freestanding Clang C++20:
 *   1. Pattern A (1D buffer library, e.g. zlib/libpng):
 *        LP64 packed-args struct in Linux MM ({dst_va, src_va, len, key, pad})
 *        carrying guest_layout<T*> pointers; transforms 64 KiB src -> dst
 *        directly in-place via FastMem (zero staging copy), private mem0 LUT,
 *        warm hits<=4 / misses=0 / gva_imports=0, fragmented PFNs, COW_RO=-5,
 *        code_flag=-6, cross-VA shared-PFN alias=-7 (zero mutation).
 *   2. Pattern B (Shared Linux-MM structs w/ nested GuestVA pointers, e.g.
 *        FreeType FT_Face->glyph->bitmap.buffer + Wine dib_info->bits):
 *        Dereferences nested LP64 GuestVA pointers directly, validates strict
 *        packed positive-stride coalescing + disjointness BEFORE any write,
 *        blits 64 KiB glyph -> dib in-place, updates render_count and
 *        written_pixels directly in Linux MM (zero dual-copy sync!), verifies
 *        exact LP64 offsets, non-packed -4, alias -7, COW_RO=-5 / code_flag=-6
 *        zero partial mutation, and post-invalidation epoch/TLB refresh.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  RAW_MEM_MODULE,
  BACKING_RAW_MODULE,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_fex_thunkgen_guestva_bridge.mjs --input <bridge_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const rawConsumer = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;
const sha256 = (b) => createHash("sha256").update(b).digest("hex");

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 160n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 160, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.mem = new WebAssembly.Memory(opts);
    this.tlbR = 64n;
    this.tlbW = this.tlbR + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbW + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastSt = 0;
    this.tlbValidFlag = 1;
    this.gvaImports = 0;
    this.dummyWrites = 0;
    this.clearTlb();
  }
  bytes() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  clearTlb() {
    const dv = this.dv();
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbR) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbW) + i * 16, INVALID_TAG, true);
    }
  }
  allocFrames(nPages, fillByte = 0) {
    const startOff = this.nextFrame;
    this.nextFrame += BigInt(nPages * 4096);
    this.bytes().fill(fillByte, Number(startOff), Number(startOff) + nPages * 4096);
    return startOff;
  }
  mapPage(pva, off, { read = true, write = true, code = false, fillTlb = true } = {}) {
    pva = pva & ~PAGE_MASK;
    this.pages.set(pva, { off, read, write, code });
    const dv = this.dv();
    const vpn = pva >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const add = (off - pva) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbR) + slot * 16, fillTlb && read ? vpn : INVALID_TAG, true);
    dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
    dv.setBigUint64(Number(this.tlbW) + slot * 16, fillTlb && write ? (code ? (vpn | CODE_FLAG) : vpn) : INVALID_TAG, true);
    dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
  }
  mapRange(va, len, { write = true, code = false, fragmented = false, lastPageFault = null, fillByte = 0 } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const stride = fragmented ? 2 : 1;
    const startOff = this.allocFrames(nPages * stride, fillByte);
    const offs = [];
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const physIdx = fragmented ? ((nPages - 1 - i) * stride) : i;
      const off = startOff + BigInt(physIdx * 4096);
      const isLast = i === nPages - 1;
      this.mapPage(pva, off, {
        read: true,
        write: write && !(isLast && lastPageFault === "cow"),
        code: code || (isLast && lastPageFault === "code"),
      });
      offs.push(off);
    }
    return offs;
  }
  writeBytes(va, data) {
    const b = this.bytes();
    for (let i = 0; i < data.length; i++) {
      const p = this.pages.get((va + BigInt(i)) & ~PAGE_MASK);
      assert.ok(p, `writeBytes unmapped ${(va + BigInt(i)).toString(16)}`);
      b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)] = data[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const p = this.pages.get((va + BigInt(i)) & ~PAGE_MASK);
      assert.ok(p, `readBytes unmapped ${(va + BigInt(i)).toString(16)}`);
      out[i] = b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)];
    }
    return out;
  }
  imports() {
    const fail = (n) => () => { throw new Error(`unexpected slow import ${n}`); };
    return {
      kwfex_guestva_backing: { mem: this.mem },
      kwfex_guestva: {
        load_u8: (va) => {
          this.gvaImports++;
          const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(pva);
          if (!p) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          const dv = this.dv();
          const vpn = pva >> 12n;
          const slot = Number(vpn & DTLB_MASK);
          const add = (p.off - pva) & 0xffffffffffffffffn;
          dv.setBigUint64(Number(this.tlbR) + slot * 16, vpn, true);
          dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
          if (p.write) {
            dv.setBigUint64(Number(this.tlbW) + slot * 16, p.code ? (vpn | CODE_FLAG) : vpn, true);
            dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
          }
          return this.bytes()[Number(p.off) + Number(BigInt.asUintN(64, BigInt(va)) & PAGE_MASK)];
        },
        load_u16: fail("load_u16"), load_u32: fail("load_u32"), load_u64: fail("load_u64"),
        store_u8: () => { this.dummyWrites++; throw new Error("dummy store_u8 forbidden!"); },
        store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => this.tlbValidFlag,
      },
    };
  }
}

/* Reference data */
const patA = Buffer.alloc(65536);
const patAKey = 0xa53c9127;
const patAExp = Buffer.alloc(65536);
for (let i = 0; i < 65536; i += 4) {
  const v = (i * 0x10203 + 0x55aa) >>> 0;
  patA.writeUInt32LE(v, i);
  const k = (patAKey ^ Math.imul((i >>> 2) & 63, 0x01010101)) >>> 0;
  patAExp.writeUInt32LE((v ^ k) >>> 0, i);
}
const patAExpHash = sha256(patAExp);

const glyphW = 256, glyphH = 256, glyphBytes = glyphW * glyphH; // 64 KiB
const glyphIn = Buffer.alloc(glyphBytes);
const glyphExp = Buffer.alloc(glyphBytes);
let glyphSum = 0, glyphHist0 = 0;
for (let i = 0; i < glyphBytes; i++) {
  glyphIn[i] = (i * 19 + (i >>> 8) * 7) & 0xff;
  const o = (glyphIn[i] + 1) & 0xff;
  glyphExp[i] = o;
  glyphSum = (glyphSum + o) >>> 0;
  if ((o & 63) === 0) glyphHist0++;
}
const glyphExpHash = sha256(glyphExp);
const glyphExpStatus = (glyphSum ^ glyphHist0) >>> 0;

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 160, backing_max_pages: 320 }, true, true, 320],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 160, backing_max_pages: 320 }, false, true, 320],
];

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  ok(fnImports.length === 12, `${label} exact 12 imports (got ${fnImports.length})`);
  ok(!WebAssembly.Module.imports(mod).some((i) => i.module === RAW_MEM_MODULE || i.module === BACKING_RAW_MODULE),
    `${label} zero leaked raw imports`);

  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  /* Space all arenas by 1 MiB (zero DTLB slot aliasing inside 64 MiB direct-mapped DTLB!) */
  const VA_ARGS   = 0x80_8000_0000n;
  const VA_A_DST  = 0x80_8010_0000n;
  const VA_A_SRC  = 0x80_8020_0000n;
  const VA_A_FD   = 0x80_8030_0000n;
  const VA_A_FS   = 0x80_8040_0000n;
  const VA_A_AL   = 0x80_8050_0000n; // cross-VA alias of VA_A_SRC[0..3]
  const VA_FACE   = 0x80_8060_0000n;
  const VA_SLOT   = 0x80_8070_0000n;
  const VA_BMP    = 0x80_8080_0000n;
  const VA_DIB    = 0x80_8090_0000n;
  const VA_STAT   = 0x80_80a0_0000n;
  const VA_G_SRC  = 0x80_80b0_0000n;
  const VA_G_DST  = 0x80_80c0_0000n;
  const VA_G_FD   = 0x80_80d0_0000n;
  const VA_G_FS   = 0x80_80e0_0000n;
  const VA_COW    = 0x80_80f0_0000n;
  const VA_CODE   = 0x80_8100_0000n;
  const VA_EP     = 0x80_8110_0000n;

  h.mapRange(VA_ARGS, 4096);
  h.mapRange(VA_A_DST, 65536);
  const aSrcOffs = h.mapRange(VA_A_SRC, 65536); h.writeBytes(VA_A_SRC, patA);
  h.mapRange(VA_A_FD, 65536, { fragmented: true });
  h.mapRange(VA_A_FS, 65536, { fragmented: true }); h.writeBytes(VA_A_FS, patA);
  for (let i = 0; i < 4; i++) h.mapPage(VA_A_AL + BigInt(i * 4096), aSrcOffs[i]);
  h.mapRange(VA_FACE, 4096);
  h.mapRange(VA_SLOT, 4096);
  h.mapRange(VA_BMP, 4096);
  h.mapRange(VA_DIB, 4096);
  h.mapRange(VA_STAT, 4096);
  h.mapRange(VA_G_SRC, 65536); h.writeBytes(VA_G_SRC, glyphIn);
  h.mapRange(VA_G_DST, 65536, { fillByte: 0x11 });
  h.mapRange(VA_G_FD, 65536, { fragmented: true });
  h.mapRange(VA_G_FS, 65536, { fragmented: true }); h.writeBytes(VA_G_FS, glyphIn);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x33 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x44 });
  const epOffs = h.mapRange(VA_EP, 16384, { fillByte: 0x22 });

  const writeArgsA = (dst, src, len, key = patAKey) => {
    const b = Buffer.alloc(32);
    b.writeBigUInt64LE(dst, 0); b.writeBigUInt64LE(src, 8);
    b.writeBigUInt64LE(BigInt(len), 16); b.writeUInt32LE(key >>> 0, 24);
    h.writeBytes(VA_ARGS, b);
  };
  const writeStructB = ({ bmpBuf, pitch, dibBits, stride, rc0 = 7, wp0 = 100n }) => {
    const face = Buffer.alloc(16); face.writeBigUInt64LE(42n, 0); face.writeBigUInt64LE(VA_SLOT, 8);
    const slot = Buffer.alloc(24); slot.writeBigUInt64LE(VA_BMP, 0); slot.writeBigInt64LE(128n, 8); slot.writeUInt32LE(rc0, 16);
    const bmp = Buffer.alloc(24); bmp.writeUInt32LE(glyphW, 0); bmp.writeUInt32LE(glyphH, 4); bmp.writeInt32LE(pitch, 8); bmp.writeBigUInt64LE(bmpBuf, 16);
    const dib = Buffer.alloc(32); dib.writeUInt32LE(glyphW, 0); dib.writeUInt32LE(glyphH, 4); dib.writeInt32LE(stride, 8); dib.writeBigUInt64LE(dibBits, 16); dib.writeBigUInt64LE(wp0, 24);
    h.writeBytes(VA_FACE, face); h.writeBytes(VA_SLOT, slot); h.writeBytes(VA_BMP, bmp); h.writeBytes(VA_DIB, dib);
  };

  /* --- Pattern A: 1D FEX thunkgen buffer library --- */
  writeArgsA(VA_A_DST, VA_A_SRC, 65536);
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  ok(ex.fex_tg_pattern_a_buf_xor_copy(VA_ARGS) === 0 && sha256(h.readBytes(VA_A_DST, 65536)) === patAExpHash,
    `${label} pattern A 64K zero-copy exact`);
  const aH = Number(ex.kwfex_inline_stats(PS_H)), aM = Number(ex.kwfex_inline_stats(PS_M));
  ok(aH <= 2 && aM === 0 && h.gvaImports === 0, `${label} pattern A hits=${aH}<=2 misses=${aM} imports=${h.gvaImports}`);
  writeArgsA(VA_A_FD, VA_A_FS, 65536);
  ok(ex.fex_tg_pattern_a_buf_xor_copy(VA_ARGS) === 0 && sha256(h.readBytes(VA_A_FD, 65536)) === patAExpHash,
    `${label} pattern A fragmented 64K exact`);
  writeArgsA(VA_A_AL, VA_A_SRC, 16384);
  ok(ex.fex_tg_pattern_a_buf_xor_copy(VA_ARGS) === -7 && ex.kwfex_guestva_fault_code() === 0,
    `${label} pattern A cross-VA alias=-7 no latch`);
  writeArgsA(VA_COW, VA_A_SRC, 16384);
  ok(ex.fex_tg_pattern_a_buf_xor_copy(VA_ARGS) === -5 && h.readBytes(VA_COW, 16384).every((v) => v === 0x33),
    `${label} pattern A COW_RO=-5 0 mutation`);
  writeArgsA(VA_CODE, VA_A_SRC, 16384);
  ok(ex.fex_tg_pattern_a_buf_xor_copy(VA_ARGS) === -6 && h.readBytes(VA_CODE, 16384).every((v) => v === 0x44),
    `${label} pattern A code_flag=-6 0 mutation`);

  /* --- Pattern B: Shared Linux-MM LP64 nested structs (FT_Face + Wine dib_info) --- */
  writeStructB({ bmpBuf: VA_G_SRC, pitch: glyphW, dibBits: VA_G_DST, stride: glyphW });
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  ok(ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT) === 0, `${label} pattern B 64K ok`);
  ok(sha256(h.readBytes(VA_G_DST, glyphBytes)) === glyphExpHash, `${label} pattern B glyph blit exact`);
  const slotAfter = Buffer.from(h.readBytes(VA_SLOT, 24));
  const dibAfter = Buffer.from(h.readBytes(VA_DIB, 32));
  const statAfter = Buffer.from(h.readBytes(VA_STAT, 4));
  ok(slotAfter.readUInt32LE(16) === 8 &&
     dibAfter.readBigUInt64LE(24) === BigInt(100 + glyphBytes) &&
     statAfter.readUInt32LE(0) === glyphExpStatus,
    `${label} pattern B in-place LP64 struct updates exact`);
  ok(Number(ex.kwfex_inline_stats(PS_M)) === 0 && h.gvaImports === 0,
    `${label} pattern B misses=0 imports=0`);
  /* Fragmented PFNs */
  writeStructB({ bmpBuf: VA_G_FS, pitch: glyphW, dibBits: VA_G_FD, stride: glyphW, rc0: 10, wp0: 0n });
  ok(ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT) === 0 &&
     sha256(h.readBytes(VA_G_FD, glyphBytes)) === glyphExpHash,
    `${label} pattern B fragmented 64K exact`);
  /* Non-packed stride (-4) & overlap (-7) -> zero metadata mutation! */
  writeStructB({ bmpBuf: VA_G_SRC, pitch: glyphW, dibBits: VA_G_DST, stride: glyphW + 4, rc0: 15, wp0: 55n });
  ok(ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT) === -4 &&
     Buffer.from(h.readBytes(VA_SLOT, 24)).readUInt32LE(16) === 15 &&
     Buffer.from(h.readBytes(VA_DIB, 32)).readBigUInt64LE(24) === 55n,
    `${label} pattern B padded stride=-4 zero mutation`);
  writeStructB({ bmpBuf: VA_G_SRC, pitch: glyphW, dibBits: VA_G_SRC, stride: glyphW, rc0: 16, wp0: 66n });
  ok(ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT) === -7 &&
     Buffer.from(h.readBytes(VA_SLOT, 24)).readUInt32LE(16) === 16 &&
     Buffer.from(h.readBytes(VA_DIB, 32)).readBigUInt64LE(24) === 66n,
    `${label} pattern B overlap=-7 zero mutation`);
  /* Faults on nested buffer: COW_RO=-5, code_flag=-6 -> zero partial mutation! */
  const writeCowCodeB = (dst, rc0, wp0) => {
    const face = Buffer.alloc(16); face.writeBigUInt64LE(42n, 0); face.writeBigUInt64LE(VA_SLOT, 8);
    const slot = Buffer.alloc(24); slot.writeBigUInt64LE(VA_BMP, 0); slot.writeUInt32LE(rc0, 16);
    const bmp = Buffer.alloc(24); bmp.writeUInt32LE(128, 0); bmp.writeUInt32LE(128, 4); bmp.writeInt32LE(128, 8); bmp.writeBigUInt64LE(VA_G_SRC, 16);
    const dib = Buffer.alloc(32); dib.writeUInt32LE(128, 0); dib.writeUInt32LE(128, 4); dib.writeInt32LE(128, 8); dib.writeBigUInt64LE(dst, 16); dib.writeBigUInt64LE(wp0, 24);
    h.writeBytes(VA_FACE, face); h.writeBytes(VA_SLOT, slot); h.writeBytes(VA_BMP, bmp); h.writeBytes(VA_DIB, dib);
  };
  writeCowCodeB(VA_COW, 20, 77n);
  ok(ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT) === -5 &&
     h.readBytes(VA_COW, 16384).every((v) => v === 0x33) &&
     Buffer.from(h.readBytes(VA_SLOT, 24)).readUInt32LE(16) === 20 &&
     Buffer.from(h.readBytes(VA_DIB, 32)).readBigUInt64LE(24) === 77n,
    `${label} pattern B COW_RO=-5 zero partial mutation`);
  writeCowCodeB(VA_CODE, 21, 88n);
  ok(ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT) === -6 &&
     h.readBytes(VA_CODE, 16384).every((v) => v === 0x44) &&
     Buffer.from(h.readBytes(VA_SLOT, 24)).readUInt32LE(16) === 21 &&
     Buffer.from(h.readBytes(VA_DIB, 32)).readBigUInt64LE(24) === 88n,
    `${label} pattern B code_flag=-6 zero partial mutation`);
  /* Post-invalidation epoch / TLB refresh */
  writeCowCodeB(VA_EP, 30, 99n);
  ok(ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT) === 0, `${label} pattern B pre-inv ok`);
  const epRcAfterPre = Buffer.from(h.readBytes(VA_SLOT, 24)).readUInt32LE(16);
  const epWpAfterPre = Buffer.from(h.readBytes(VA_DIB, 32)).readBigUInt64LE(24);
  h.mapPage(VA_EP + 12288n, epOffs[3], { read: true, write: false });
  ex.kwfex_inline_unbind_tlb();
  h.tlbValidFlag = 0;
  /* First op in Pattern B is kwfex_tg_read_struct_checked(face_va), which fails closed (-1)
   * when tlb_valid()==0 (zero mutation to any shared struct or buffer!). */
  let epRc = ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT);
  ok(epRc === -1 &&
     Buffer.from(h.readBytes(VA_SLOT, 24)).readUInt32LE(16) === epRcAfterPre &&
     Buffer.from(h.readBytes(VA_DIB, 32)).readBigUInt64LE(24) === epWpAfterPre,
    `${label} pattern B tlb_valid=0 fails closed (rc=${epRc})`);
  h.tlbValidFlag = 1;
  epRc = ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT);
  ok(epRc === -5, `${label} pattern B post-inv COW_RO=-5 (rc=${epRc})`);
  h.mapPage(VA_EP + 12288n, epOffs[3], { read: true, write: true, code: true });
  epRc = ex.fex_tg_pattern_b_shared_glyph_dib_op(VA_FACE, VA_DIB, VA_STAT);
  ok(epRc === -6, `${label} pattern B post-inv code_flag=-6 (rc=${epRc})`);

  /* --- Pattern C: Hybrid-MM + FreeType 4-pitfall & opaque-handle contract --- */
  const VA_STR  = 0x80_8120_0000n;
  const VA_GEN  = 0x80_8130_0000n;
  const VA_RET  = 0x80_8140_0000n;
  const VA_OL   = 0x80_8150_0000n;
  const VA_PTS  = 0x80_8160_0000n;
  const VA_TAGS = 0x80_8170_0000n;
  const VA_CNTS = 0x80_8180_0000n;
  const VA_OSUM = 0x80_8190_0000n;
  h.mapRange(VA_STR, 4096); h.mapRange(VA_GEN, 4096); h.mapRange(VA_RET, 4096);
  h.mapRange(VA_OL, 4096); h.mapRange(VA_PTS, 4096); h.mapRange(VA_TAGS, 4096);
  h.mapRange(VA_CNTS, 4096); h.mapRange(VA_OSUM, 4096);
  h.tlbValidFlag = 1;
  ex.kwfex_guestva_reset_fault();

  /* 0: Opaque-handle lifecycle (alloc, resolve, kind-reject, free, UAF, double-free) */
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 0) === 0,
    `${label} pattern C opaque handle lifecycle ok`);
  /* 1: (a) Publish .rodata C string into Linux MM (COW_RO/-6/overflow zero mutation) */
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 1) === 18 &&
     Buffer.from(h.readBytes(VA_STR, 18)).equals(Buffer.from("FreeType-MIT-Test\0", "ascii")),
    `${label} pattern C .rodata publish exact`);
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 8, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 1) === -3,
    `${label} pattern C .rodata small cap=-3`);
  ex.kwfex_guestva_reset_fault();
  /* Target page 3 (+12288), which is the COW_RO / code_flag fault page of VA_COW / VA_CODE. */
  const cCowRc = ex.fex_tg_pattern_c_hybrid_mm_edges(VA_COW + 12288n, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 1);
  ok(cCowRc === -5 && h.readBytes(VA_COW + 12288n, 64).every((v) => v === 0x33),
    `${label} pattern C .rodata COW_RO=-5 (rc=${cCowRc})`);
  const cCodeRc = ex.fex_tg_pattern_c_hybrid_mm_edges(VA_CODE + 12288n, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 1);
  ok(cCodeRc === -6 && h.readBytes(VA_CODE + 12288n, 64).every((v) => v === 0x44),
    `${label} pattern C .rodata code_flag=-6 (rc=${cCodeRc})`);
  /* 2: (b) FT_Generic.finalizer reverse-callback boundary (-9, no fault latch) */
  const genBuf = Buffer.alloc(16);
  genBuf.writeBigUInt64LE(0x1234n, 0); genBuf.writeBigUInt64LE(0n, 8);
  h.writeBytes(VA_GEN, genBuf);
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 2) === 0,
    `${label} pattern C null finalizer ok`);
  genBuf.writeBigUInt64LE(0x401234n, 8); h.writeBytes(VA_GEN, genBuf);
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 2) === -9 &&
     ex.kwfex_guestva_fault_code() === 0,
    `${label} pattern C non-null finalizer=-9 no latch`);
  /* 3: (c) FT_New_Memory_Face caller-retained Linux-MM buffer reference */
  const retBuf = Buffer.alloc(24);
  retBuf.writeBigUInt64LE(VA_G_SRC, 0); retBuf.writeBigUInt64LE(65536n, 8); retBuf.writeBigUInt64LE(5n, 16);
  h.writeBytes(VA_RET, retBuf);
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 3) === 0,
    `${label} pattern C retained buf live epoch ok`);
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 6n, VA_OL, VA_OSUM, 3) === -1,
    `${label} pattern C retained buf stale epoch=-1`);
  retBuf.writeBigUInt64LE(0x7fff_0000_1000n, 0); h.writeBytes(VA_RET, retBuf);
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 3) === -1,
    `${label} pattern C retained buf unmapped=-1`);
  ex.kwfex_guestva_reset_fault();
  /* 4: (d) Nested FT_Outline pointer graph (points + tags + contours) */
  const pts = Buffer.alloc(64); // 4 FT_Vector_lp64 (x, y)
  const tags = Buffer.from([1, 0, 1, 2]);
  const cnts = Buffer.alloc(4); cnts.writeUInt16LE(1, 0); cnts.writeUInt16LE(3, 2);
  let expOlSum = 0;
  for (let i = 0; i < 4; i++) {
    const x = 10 + i * 5, y = 20 + i * 7;
    pts.writeBigInt64LE(BigInt(x), i * 16); pts.writeBigInt64LE(BigInt(y), i * 16 + 8);
    expOlSum = (expOlSum + x + y + tags[i]) >>> 0;
  }
  expOlSum = (expOlSum + 1 + 3) >>> 0;
  h.writeBytes(VA_PTS, pts); h.writeBytes(VA_TAGS, tags); h.writeBytes(VA_CNTS, cnts);
  const ol = Buffer.alloc(40);
  ol.writeInt16LE(2, 0); ol.writeInt16LE(4, 2);
  ol.writeBigUInt64LE(VA_PTS, 8); ol.writeBigUInt64LE(VA_TAGS, 16); ol.writeBigUInt64LE(VA_CNTS, 24);
  h.writeBytes(VA_OL, ol);
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 4) === 0 &&
     Buffer.from(h.readBytes(VA_OSUM, 4)).readUInt32LE(0) === expOlSum,
    `${label} pattern C nested FT_Outline sum exact`);
  ol.writeBigUInt64LE(0x7fff_0000_2000n, 16); h.writeBytes(VA_OL, ol);
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 4) === -1,
    `${label} pattern C nested FT_Outline dangling tags=-1`);
  ex.kwfex_guestva_reset_fault();
  ol.writeBigUInt64LE(VA_TAGS, 16); h.writeBytes(VA_OL, ol);
  ex.kwfex_inline_unbind_tlb(); h.tlbValidFlag = 0;
  ok(ex.fex_tg_pattern_c_hybrid_mm_edges(VA_STR, 64, VA_GEN, VA_RET, 5n, VA_OL, VA_OSUM, 4) === -1,
    `${label} pattern C nested FT_Outline tlb_valid=0 fail-closed`);
  h.tlbValidFlag = 1;

  ok(h.dummyWrites === 0, `${label} zero dummy writes`);
  summary[label] = { ok: true, imports: fnImports.length, aH, dummyWrites: h.dummyWrites };
}

const report = {
  schema: "kwfex-z3-fex-thunkgen-guestva-bridge/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_FEX_THUNKGEN_GUESTVA_BRIDGE_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared imports=12 dummy_writes=0 code_flag_violations=0 patternA_hits=${summary.up64.aH} patternB_nested_lp64=true post_inv_refresh=true`);
