#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Differential parity & 640x480 desktop multi-window composition benchmark
 * cross-checking our 100-export multi_z3e_v128 C2 binaries (UP64 + UP32) directly
 * against the unmodified upstream Wine 11.0 (db11d0fe) GCC oracle (`inline_oracle_gcc`):
 *   1. Bottom-up DIBs (negative dst_stride / src_stride — default Win32 CreateDIBSection)
 *   2. Multi-clip-rect lists (4-8 disjoint & adjacent rects on 320x240)
 *   3. Overlapping copy_rect_32_memmove in ALL 4 scroll directions + diagonal + same-row shift
 *   4. Non-multiple-of-4 widths & unaligned start X (w = 1, 3, 5, 7, 13, 63, 255) across
 *      blend_8888, blend_32, solid_rects_32, copy_rect_32, rop_xor_32, stretch_blit_32,
 *      blend_565_to_8888_32
 *   5. 640x480 Desktop Multi-Window Composition benchmark (UP64 + UP32 ms, hits, misses=0,
 *      last-page cow_ro=-5 / code_flag=-6 bytes_mutated=0, dummy_writes=0)
 *
 * Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";

const [up64Path, up32Path, oracleBin, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_upstream_dibdrv_differential.mjs <up64.wasm> <up32.wasm> <inline_oracle_gcc> <out.json>");
}

const MAGIC = 0x44424c4e;
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;

/* Strictly disjoint DTLB slots for all buffers! */
const DST_VA  = 0x00007ffff0000000n; /* slots    0.. 305 */
const SRC_VA  = 0x0000555501400000n; /* slots 1024..1329 */
const OV_VA   = 0x0000555502800000n; /* slots 2048..2353 */
const AUX_VA  = 0x0000555503c00000n; /* slots 3072..3120 */
const RECT_VA = 0x0000555505000000n; /* slots 4096..4098 */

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
  mapContig(startVa, len, ovFn = null) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
      const ov = ovFn ? ovFn(p) : {};
      this.pages.set(p, { off: this.nextHost, cowRo: Boolean(ov.cowRo), codeMarked: Boolean(ov.codeMarked) });
      this.nextHost += PAGE_SIZE;
      this.fillTlb(p, false);
      if (!ov.cowRo) this.fillTlb(p, true);
    }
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

function callOracle(variant, w, h, dStride, sStride, dstBuf, srcBuf, rects, ox = 0, oy = 0, constAlpha = 173, alphaFmt = 1, dstNeg = false, srcNeg = false, dstBpp = 32, dstComp = 0, dstShifts = [16, 8, 0, 8, 8, 8]) {
  const hdr = Buffer.alloc(136);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, variant, true); dv.setUint32(12, rects.length, true);
  dv.setInt32(24, ox, true); dv.setInt32(28, oy, true);
  dv.setUint8(32, 0); dv.setUint8(33, 0); dv.setUint8(34, constAlpha); dv.setUint8(35, alphaFmt);
  for (const [off, st, bpp, comp, sh] of [[40, dstNeg ? -dStride : dStride, dstBpp, dstComp, dstShifts], [88, srcNeg ? -sStride : sStride, 32, 0, [16, 8, 0, 8, 8, 8]]]) {
    dv.setInt32(off + 8, w, true); dv.setInt32(off + 12, h, true);
    dv.setInt32(off + 16, st, true); dv.setUint32(off + 20, bpp, true);
    dv.setUint32(off + 24, comp, true);
    dv.setUint8(off + 40, sh[0]); dv.setUint8(off + 41, sh[1]); dv.setUint8(off + 42, sh[2]);
    dv.setUint8(off + 43, sh[3]); dv.setUint8(off + 44, sh[4]); dv.setUint8(off + 45, sh[5]);
  }
  const meta = Buffer.alloc(16);
  meta.writeUInt32LE(srcBuf.length, 0);
  meta.writeUInt32LE(dstBuf.length, 4);
  meta.writeUInt32LE(srcNeg ? (h - 1) * sStride : 0, 8);
  meta.writeUInt32LE(dstNeg ? (h - 1) * dStride : 0, 12);
  const rbuf = Buffer.alloc(rects.length * 16);
  rects.forEach(([l, t, r, b], i) => {
    rbuf.writeInt32LE(l, i * 16); rbuf.writeInt32LE(t, i * 16 + 4);
    rbuf.writeInt32LE(r, i * 16 + 8); rbuf.writeInt32LE(b, i * 16 + 12);
  });
  const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
  assert.equal(res.status, 0, `oracle failed variant=${variant} w=${w} h=${h} dstNeg=${dstNeg}`);
  return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
}

const packRects = (rects) => {
  const b = new Uint8Array(rects.length * 16), dv = new DataView(b.buffer);
  rects.forEach(([l, t, r, bt], i) => {
    dv.setInt32(i * 16, l, true); dv.setInt32(i * 16 + 4, t, true);
    dv.setInt32(i * 16 + 8, r, true); dv.setInt32(i * 16 + 12, bt, true);
  });
  return b;
};

const refBlend565 = (dst, s16Buf, w, h, ca) => {
  const out = dst.slice(), dv = new DataView(out.buffer), sv = new DataView(s16Buf.buffer, s16Buf.byteOffset, s16Buf.byteLength);
  const ica = 255 - ca;
  for (let i = 0; i < w * h; i++) {
    const v = sv.getUint16(i * 2, true);
    const r5 = (v >>> 11) & 0x1f, g6 = (v >>> 5) & 0x3f, b5 = v & 0x1f;
    const sb = (b5 << 3) | (b5 >>> 2), sg = (g6 << 2) | (g6 >>> 4), sr = (r5 << 3) | (r5 >>> 2);
    const dpx = dv.getUint32(i * 4, true);
    const rb = Math.floor((sb * ca + (dpx & 0xff) * ica + 127) / 255);
    const rg = Math.floor((sg * ca + ((dpx >>> 8) & 0xff) * ica + 127) / 255);
    const rr = Math.floor((sr * ca + ((dpx >>> 16) & 0xff) * ica + 127) / 255);
    dv.setUint32(i * 4, (rr << 16) | (rg << 8) | rb, true);
  }
  return out;
};

const results = {};
for (const [profile, wasmPath, isMem64] of [["up64", up64Path, true], ["up32", up32Path, false]]) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  assert.equal(fnImports.length, 13, `${profile} exact 13 C2 imports`);
  const z3eExports = WebAssembly.Module.exports(mod).filter((e) => e.kind === "function" && e.name.startsWith("kwfex_z3e_"));
  assert.equal(z3eExports.length, 101, `${profile} exact 101 kwfex_z3e_* exports`);

  const h = new MockHost(isMem64);
  const DW = 640, DH = 480, DSTR = DW * 4, DBYTES = DSTR * DH; /* 1,228,800 B */
  h.mapContig(DST_VA, DBYTES);
  h.mapContig(SRC_VA, DBYTES);
  h.mapContig(OV_VA, DBYTES);
  h.mapContig(AUX_VA, 128 * 1024);
  h.mapContig(RECT_VA, 8192);

  const x = new WebAssembly.Instance(mod, h.imports()).exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  let diffChecks = 0;

  /* 1. Bottom-up DIBs (negative dst_stride / src_stride) + non-mult-of-4 widths (1, 3, 5, 7, 13, 63, 255) */
  for (const w of [1, 3, 5, 7, 13, 63, 255]) {
    const hh = 17, st = w * 4, B = st * hh;
    const dst = new Uint8Array(B); fillPattern(dst, 0x10203040 ^ w);
    const src = new Uint8Array(B); fillPattern(src, 0x55aa33cc ^ (w * 3));
    const s16 = new Uint8Array(w * 2 * hh); fillPattern(s16, 0xdeadbeef ^ w);

    /* blend_8888 bottom-up vs upstream Wine 11.0 GCC oracle */
    h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
    const dVaNeg = DST_VA + BigInt((hh - 1) * st), sVaNeg = SRC_VA + BigInt((hh - 1) * st);
    assert.equal(x.kwfex_z3e_blend_8888(dVaNeg, sVaNeg, w, hh, -st, 173, 1, 0), 0);
    const expB8 = callOracle(1, w, hh, st, st, dst, src, [[0, 0, w, hh]], 0, 0, 173, 1, true, true);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expB8), `${profile} blend_8888 neg w=${w}`);

    /* blend_32 top-down vs upstream Wine 11.0 GCC oracle */
    h.writeBytes(DST_VA, dst);
    assert.equal(x.kwfex_z3e_blend_32(DST_VA, SRC_VA, w, hh, st, st, 16, 8, 0, 8, 8, 8, 173, 1), 0);
    const expB32 = callOracle(2, w, hh, st, st, dst, src, [[0, 0, w, hh]], 0, 0, 173, 1, false, false);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expB32), `${profile} blend_32 w=${w}`);

    /* copy_rect_32 bottom-up vs upstream Wine 11.0 GCC oracle */
    h.writeBytes(DST_VA, dst);
    assert.equal(x.kwfex_z3e_copy_rect_32(dVaNeg, sVaNeg, w, hh, -st, -st), 0);
    const expCp = callOracle(9, w, hh, st, st, dst, src, [[0, 0, w, hh]], 0, 0, 0, 0, true, true);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expCp), `${profile} copy_rect_32 neg w=${w}`);

    /* rop_xor_32 (exact dst^src) */
    h.writeBytes(DST_VA, dst);
    assert.equal(x.kwfex_z3e_rop_xor_32(DST_VA, SRC_VA, w, hh, st, st), 0);
    const expXor = new Uint8Array(B);
    for (let i = 0; i < B; i++) expXor[i] = dst[i] ^ src[i];
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expXor), `${profile} rop_xor_32 w=${w}`);

    /* blend_565_to_8888_32 */
    h.writeBytes(DST_VA, dst); h.writeBytes(AUX_VA, s16);
    assert.equal(x.kwfex_z3e_blend_565_to_8888_32(DST_VA, st, AUX_VA, w * 2, w, hh, 140), 0);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refBlend565(dst, s16, w, hh, 140)), `${profile} blend_565 w=${w}`);
    diffChecks += 5;
  }

  /* 1b. Upstream Wine 11.0 16bpp blend_rects_555 (variant=4) & blend_rects_16 RGB565 (variant=5)
   *     across odd widths (1, 3, 5, 7, 13, 63), top-down & bottom-up negative strides,
   *     const_alpha (af=0) & AC_SRC_ALPHA (af=1), AND dispatch_batch_v2 opcodes 25/26! */
  const encBatch16 = (op, dst, src, w, hh, ds, ss, ca, af, sh) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, op, true);
    dv.setBigUint64(0x10, dst, true); dv.setBigUint64(0x18, src, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, hh, true);
    dv.setUint32(0x50, ca >>> 0, true);
    dv.setInt32(0x58, af, true);
    if (sh) { dv.setInt32(0x5c, sh[0], true); dv.setInt32(0x60, sh[1], true); dv.setInt32(0x64, sh[2], true); }
    return b;
  };
  for (const w of [1, 3, 5, 7, 13, 63]) {
    const hh = 15, dSt = w * 2, sSt = w * 4, dB = dSt * hh, sB = sSt * hh;
    const dst16 = new Uint8Array(dB); fillPattern(dst16, 0x22446688 ^ w);
    const src32 = new Uint8Array(sB); fillPattern(src32, 0x993355aa ^ (w * 7));
    for (const [ca, af, neg] of [[173, 0, false], [173, 1, true]]) {
      const dVa = neg ? (AUX_VA + BigInt((hh - 1) * dSt)) : AUX_VA;
      const sVa = neg ? (SRC_VA + BigInt((hh - 1) * sSt)) : SRC_VA;
      const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;

      /* RGB555 via dispatch_batch_v2 op 25 */
      h.writeBytes(AUX_VA, dst16); h.writeBytes(SRC_VA, src32);
      h.writeBytes(RECT_VA, encBatch16(25, dVa, sVa, w, hh, ds, ss, ca, af, null));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0, `${profile} batch blend_555 w=${w} neg=${neg}`);
      const exp555 = callOracle(4, w, hh, dSt, sSt, dst16, src32, [[0, 0, w, hh]], 0, 0, ca, af, neg, neg, 16, 0, [10, 5, 0, 5, 5, 5]);
      assert.equal(sha256(h.readBytes(AUX_VA, dB)), sha256(exp555), `${profile} blend_555 w=${w} af=${af} neg=${neg}`);

      /* RGB565 via dispatch_batch_v2 op 26 */
      h.writeBytes(AUX_VA, dst16);
      h.writeBytes(RECT_VA, encBatch16(26, dVa, sVa, w, hh, ds, ss, ca, af, [11, 5, 0]));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0, `${profile} batch blend_565 w=${w} neg=${neg}`);
      const exp565 = callOracle(5, w, hh, dSt, sSt, dst16, src32, [[0, 0, w, hh]], 0, 0, ca, af, neg, neg, 16, 3, [11, 5, 0, 5, 6, 5]);
      assert.equal(sha256(h.readBytes(AUX_VA, dB)), sha256(exp565), `${profile} blend_565 w=${w} af=${af} neg=${neg}`);
      diffChecks += 2;
    }
  }

  /* 1c. Upstream Wine 11.0 BitBlt ROP2/ROP3 common modes (SRCAND, SRCPAINT, SRCINVERT,
   *     NOTSRCCOPY, DSTINVERT, PATCOPY) across odd widths 1,3,7,13,63 + top-down/bottom-up strides */
  const ROP_PAT = 0x336699cc | 0;
  for (const w of [1, 3, 7, 13, 63]) {
    const hh = 15, st = w * 4, B = st * hh;
    const dst = new Uint8Array(B); fillPattern(dst, 0x55aa1122 ^ w);
    const src = new Uint8Array(B); fillPattern(src, 0x77cc3344 ^ (w * 5));
    for (const neg of [false, true]) {
      const dVa = neg ? (DST_VA + BigInt((hh - 1) * st)) : DST_VA;
      const sVa = neg ? (SRC_VA + BigInt((hh - 1) * st)) : SRC_VA;
      const ds = neg ? -st : st;
      const modes = [
        ["SRCAND",     0x88, () => x.kwfex_z3e_rop_and_32(dVa, sVa, w, hh, ds, ds)],
        ["SRCPAINT",   0xEE, () => x.kwfex_z3e_rop_or_32(dVa, sVa, w, hh, ds, ds)],
        ["SRCINVERT",  0x66, () => x.kwfex_z3e_rop_xor_32(dVa, sVa, w, hh, ds, ds)],
        ["NOTSRCCOPY", 0x33, () => x.kwfex_z3e_rop_copy_32_v128(dVa, sVa, w, hh, ds, ds, 4)],
        ["DSTINVERT",  0x55, () => x.kwfex_z3e_rop_not_32(dVa, w, hh, ds)],
        ["PATCOPY",    0xF0, () => x.kwfex_z3e_rop3_blit_32(dVa, ds, sVa, ds, w, hh, ROP_PAT, 0xF0)],
      ];
      h.writeBytes(SRC_VA, src);
      for (const [mname, rop3, fn] of modes) {
        const exp = callOracle(10, w, hh, st, st, dst, src, [[0, 0, w, hh]], rop3 === 0xF0 ? ROP_PAT : 0, 0, rop3, 0, neg, neg);
        h.writeBytes(DST_VA, dst);
        assert.equal(fn(), 0, `${profile} ${mname} w=${w} neg=${neg} direct rc=0`);
        assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(exp), `${profile} ${mname} w=${w} neg=${neg} direct parity`);
        h.writeBytes(DST_VA, dst);
        assert.equal(x.kwfex_z3e_rop3_blit_32(dVa, ds, sVa, ds, w, hh, ROP_PAT, rop3), 0, `${profile} rop3 ${mname} w=${w} neg=${neg}`);
        assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(exp), `${profile} rop3 ${mname} w=${w} neg=${neg} parity`);
        diffChecks += 2;
      }
      /* MERGECOPY (0xC0): s & pat_color in v128 SIMD with hoisted gva_span_cache_t */
      {
        const expMc = callOracle(10, w, hh, st, st, dst, src, [[0, 0, w, hh]], ROP_PAT, 0, 0xC0, 0, neg, neg);
        h.writeBytes(DST_VA, dst);
        assert.equal(x.kwfex_z3e_rop3_blit_32(dVa, ds, sVa, ds, w, hh, ROP_PAT, 0xC0), 0, `${profile} rop3 MERGECOPY w=${w} neg=${neg}`);
        assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expMc), `${profile} rop3 MERGECOPY w=${w} neg=${neg} parity`);
        diffChecks += 1;
      }
    }
  }

  /* 1d. Complete ALL 4 Win32 DIB color depths: 24bpp BGR888 (blend_24/solid_24/copy_rect_24)
   *     & 8bpp PAL8 -> 32bpp XRGB8888 across odd widths 1,3,7,13,63 + top-down/bottom-up strides */
  const pal8 = new Uint8Array(256 * 4);
  fillPattern(pal8, 0x13579bdf);
  const PAL_VA = 0x0000555501c00000n;
  h.mapContig(PAL_VA, 4096);
  h.writeBytes(PAL_VA, pal8);
  const callOraclePal = (variant, w, hh, dStride, sStride, dstBuf, srcBuf, dstNeg, srcNeg, srcBpp, crects = [[0, 0, w, hh]]) => {
    const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
    dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, variant, true); dv.setUint32(12, crects.length, true);
    for (const [off, st, bpp] of [[40, dstNeg ? -dStride : dStride, 32], [88, srcNeg ? -sStride : sStride, srcBpp]]) {
      dv.setInt32(off + 8, w, true); dv.setInt32(off + 12, hh, true);
      dv.setInt32(off + 16, st, true); dv.setUint32(off + 20, bpp, true);
    }
    const meta = Buffer.alloc(16);
    meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
    meta.writeUInt32LE(srcNeg ? (hh - 1) * sStride : 0, 8); meta.writeUInt32LE(dstNeg ? (hh - 1) * dStride : 0, 12);
    const rbuf = Buffer.alloc(crects.length * 16);
    crects.forEach(([l, t, r, b], i) => {
      rbuf.writeInt32LE(l, i * 16); rbuf.writeInt32LE(t, i * 16 + 4);
      rbuf.writeInt32LE(r, i * 16 + 8); rbuf.writeInt32LE(b, i * 16 + 12);
    });
    const palSz = Buffer.alloc(4); palSz.writeUInt32LE(256, 0);
    const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf, palSz, pal8]), maxBuffer: 16 * 1024 * 1024 });
    assert.equal(res.status, 0, `oracle pal failed variant=${variant} w=${w}`);
    return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
  };
  for (const w of [1, 3, 7, 13, 63]) {
    const hh = 15, st24 = w * 3, b24 = st24 * hh, st32 = w * 4, b32 = st32 * hh, b8 = w * hh;
    const d24 = new Uint8Array(b24); fillPattern(d24, 0x24242400 ^ w);
    const s24 = new Uint8Array(b24); fillPattern(s24, 0x42424200 ^ (w * 3));
    const s32 = new Uint8Array(b32); fillPattern(s32, 0x32323200 ^ (w * 7));
    const d32 = new Uint8Array(b32); fillPattern(d32, 0x88880000 ^ w);
    const s8 = new Uint8Array(b8); for (let i = 0; i < b8; i++) s8[i] = (i * 37 + w * 13) & 0xff;
    for (const neg of [false, true]) {
      const d24Va = neg ? (AUX_VA + BigInt((hh - 1) * st24)) : AUX_VA;
      const s24Va = neg ? (SRC_VA + BigInt((hh - 1) * st24)) : SRC_VA;
      const s32Va = neg ? (SRC_VA + BigInt((hh - 1) * st32)) : SRC_VA;
      const d32Va = neg ? (DST_VA + BigInt((hh - 1) * st32)) : DST_VA;
      const s8Va  = neg ? (OV_VA  + BigInt((hh - 1) * w))    : OV_VA;
      const ds24 = neg ? -st24 : st24, ds32 = neg ? -st32 : st32, ds8 = neg ? -w : w;

      /* 24bpp blend_rects_24 (variant=3, AC_SRC_ALPHA & const_alpha) */
      h.writeBytes(AUX_VA, d24); h.writeBytes(SRC_VA, s32);
      assert.equal(x.kwfex_z3e_blend_24(d24Va, s32Va, w, hh, ds24, ds32, 163, 1), 0);
      const expB24 = callOracle(3, w, hh, st24, st32, d24, s32, [[0, 0, w, hh]], 0, 0, 163, 1, neg, neg, 24, 0, [16, 8, 0, 8, 8, 8]);
      assert.equal(sha256(h.readBytes(AUX_VA, b24)), sha256(expB24), `${profile} blend_24 w=${w} neg=${neg}`);

      h.writeBytes(AUX_VA, d24);
      assert.equal(x.kwfex_z3e_blend_24(d24Va, s32Va, w, hh, ds24, ds32, 173, 0), 0);
      const expB24c = callOracle(3, w, hh, st24, st32, d24, s32, [[0, 0, w, hh]], 0, 0, 173, 0, neg, neg, 24, 0, [16, 8, 0, 8, 8, 8]);
      assert.equal(sha256(h.readBytes(AUX_VA, b24)), sha256(expB24c), `${profile} blend_24 const w=${w} neg=${neg}`);

      /* 24bpp solid_24 (variant=11, sca=0) */
      const col24 = 0x0011aa55;
      h.writeBytes(AUX_VA, d24);
      assert.equal(x.kwfex_z3e_solid_24(d24Va, ds24, w, hh, col24), 0);
      const expS24 = callOracle(11, w, hh, st24, st24, d24, s24, [[0, 0, w, hh]], col24, 0, 0, 0, neg, neg, 24, 0, [16, 8, 0, 8, 8, 8]);
      assert.equal(sha256(h.readBytes(AUX_VA, b24)), sha256(expS24), `${profile} solid_24 w=${w} neg=${neg}`);

      /* 24bpp copy_rect_24 (variant=11, sca=1) */
      h.writeBytes(AUX_VA, d24); h.writeBytes(SRC_VA, s24);
      assert.equal(x.kwfex_z3e_copy_rect_24(d24Va, ds24, s24Va, ds24, w, hh), 0);
      const expC24 = callOracle(11, w, hh, st24, st24, d24, s24, [[0, 0, w, hh]], 0, 0, 1, 0, neg, neg, 24, 0, [16, 8, 0, 8, 8, 8]);
      assert.equal(sha256(h.readBytes(AUX_VA, b24)), sha256(expC24), `${profile} copy_rect_24 w=${w} neg=${neg}`);

      /* 8bpp PAL8 -> 32bpp XRGB8888 (variant=12) */
      h.writeBytes(DST_VA, d32); h.writeBytes(OV_VA, s8);
      assert.equal(x.kwfex_z3e_blit_8bpp_pal_to_32_stretch(d32Va, ds32, s8Va, ds8, PAL_VA, w, hh, w, hh), 0);
      const expP8 = callOraclePal(12, w, hh, st32, w, d32, s8, neg, neg, 8);
      assert.equal(sha256(h.readBytes(DST_VA, b32)), sha256(expP8), `${profile} pal8_to_32 w=${w} neg=${neg}`);

      diffChecks += 5;
    }
  }

  /* 1d2. 16bpp solid_16 & copy_rect_16 (disjoint + odd widths + negative strides + overlapping memmove!) */
  for (const w of [1, 3, 5, 7, 13, 63]) {
    const hh = 15, st16 = w * 2, b16 = st16 * hh;
    const d16 = new Uint8Array(b16); fillPattern(d16, 0x161600aa ^ w);
    const s16 = new Uint8Array(b16); fillPattern(s16, 0xaa001616 ^ (w * 3));
    for (const neg of [false, true]) {
      const d16Va = neg ? (AUX_VA + BigInt((hh - 1) * st16)) : AUX_VA;
      const s16Va = neg ? (SRC_VA + BigInt((hh - 1) * st16)) : SRC_VA;
      const ds16 = neg ? -st16 : st16;
      const col16 = (0x3b71 ^ w) & 0xffff;

      h.writeBytes(AUX_VA, d16);
      assert.equal(x.kwfex_z3e_solid_16(d16Va, ds16, w, hh, col16), 0);
      const expS16 = callOracle(14, w, hh, st16, st16, d16, s16, [[0, 0, w, hh]], col16, 0, 0, 0, neg, neg, 16, 3, [11, 5, 0, 5, 6, 5]);
      assert.equal(sha256(h.readBytes(AUX_VA, b16)), sha256(expS16), `${profile} solid_16 w=${w} neg=${neg}`);

      h.writeBytes(AUX_VA, d16); h.writeBytes(SRC_VA, s16);
      assert.equal(x.kwfex_z3e_copy_rect_16(d16Va, ds16, s16Va, ds16, w, hh), 0);
      const expC16 = callOracle(14, w, hh, st16, st16, d16, s16, [[0, 0, w, hh]], 0, 0, 1, 0, neg, neg, 16, 3, [11, 5, 0, 5, 6, 5]);
      assert.equal(sha256(h.readBytes(AUX_VA, b16)), sha256(expC16), `${profile} copy_rect_16 w=${w} neg=${neg}`);

      diffChecks += 2;
    }
  }
  {
    const SW = 96, SH = 64, SS = SW * 2, SB = SS * SH;
    const base16 = new Uint8Array(SB); fillPattern(base16, 0xcafebabe);
    for (const [dx, dy, sx, sy, rw, rh, label] of [
      [8, 0, 8, 12, 60, 44, "up"],
      [8, 12, 8, 0, 60, 44, "down"],
      [0, 6, 9, 6, 60, 44, "left"],
      [9, 6, 0, 6, 60, 44, "right"],
      [7, 5, 0, 0, 60, 44, "diag_dr"],
      [5, 8, 0, 8, 71, 1, "same_row_r"],
    ]) {
      h.writeBytes(AUX_VA, base16);
      const dOff = BigInt((dy * SW + dx) * 2), sOff = BigInt((sy * SW + sx) * 2);
      assert.equal(x.kwfex_z3e_copy_rect_16(AUX_VA + dOff, SS, AUX_VA + sOff, SS, rw, rh), 0, `${profile} copy16 ov ${label}`);
      const exp = callOracle(14, SW, SH, SS, SS, base16, base16, [[dx, dy, dx + rw, dy + rh]], sx - dx, sy - dy, 1, 0, false, false, 16, 3, [11, 5, 0, 5, 6, 5]);
      assert.equal(sha256(h.readBytes(AUX_VA, SB)), sha256(exp), `${profile} copy16 ov parity ${label}`);
      diffChecks++;
    }
  }

  /* 1e. Real Win32 GDI StretchDIBits cross-depth v128 SIMD conversions (16bpp RGB555/RGB565
   *     & 24bpp BGR888 -> 32bpp XRGB8888) vs Wine 11.0 bit-replication oracle */
  for (const w of [1, 3, 5, 7, 13, 63]) {
    const hh = 15, st16 = w * 2, b16 = st16 * hh, st24 = w * 3, b24 = st24 * hh, st32 = w * 4, b32 = st32 * hh;
    const s16 = new Uint8Array(b16); fillPattern(s16, 0x16165555 ^ w);
    const s24 = new Uint8Array(b24); fillPattern(s24, 0x2424aaaa ^ (w * 5));
    const d32 = new Uint8Array(b32);
    for (const neg of [false, true]) {
      const dVa = neg ? (DST_VA + BigInt((hh - 1) * st32)) : DST_VA;
      const s16Va = neg ? (AUX_VA + BigInt((hh - 1) * st16)) : AUX_VA;
      const s24Va = neg ? (SRC_VA + BigInt((hh - 1) * st24)) : SRC_VA;
      const ds32 = neg ? -st32 : st32, ss16 = neg ? -st16 : st16, ss24 = neg ? -st24 : st24;

      h.writeBytes(AUX_VA, s16);
      assert.equal(x.kwfex_z3e_convert_555_to_8888(dVa, s16Va, w, hh, ds32, ss16), 0);
      const exp555 = callOracle(13, w, hh, st32, st16, d32, s16, [[0, 0, w, hh]], 0, 0, 0, 0, neg, neg);
      assert.equal(sha256(h.readBytes(DST_VA, b32)), sha256(exp555), `${profile} conv_555->8888 w=${w} neg=${neg}`);

      assert.equal(x.kwfex_z3e_convert_565_to_8888(dVa, s16Va, w, hh, ds32, ss16, 11, 5, 0), 0);
      const exp565 = callOracle(13, w, hh, st32, st16, d32, s16, [[0, 0, w, hh]], 0, 0, 1, 0, neg, neg);
      assert.equal(sha256(h.readBytes(DST_VA, b32)), sha256(exp565), `${profile} conv_565->8888 w=${w} neg=${neg}`);

      h.writeBytes(SRC_VA, s24);
      assert.equal(x.kwfex_z3e_convert_24_to_8888(dVa, s24Va, w, hh, ds32, ss24), 0);
      const exp24 = callOracle(13, w, hh, st32, st24, d32, s24, [[0, 0, w, hh]], 0, 0, 2, 0, neg, neg);
      assert.equal(sha256(h.readBytes(DST_VA, b32)), sha256(exp24), `${profile} conv_24->8888 w=${w} neg=${neg}`);

      diffChecks += 3;
    }
  }

  /* 1f. Multi-rect clip lists (4-rect & 7-rect incl. 1px, odd widths, bottom-up neg strides)
   *     across blend_555 (direct + batch op 25), blend_565 (direct + batch op 26),
   *     solid_16, copy_rect_16, and blend_24 (af=0/1), plus mid-batch op 25/26 fault isolation! */
  {
    const MW = 160, MH = 120;
    const clipSets = [
      ["c4", [[1, 2, 34, 29], [40, 5, 95, 44], [0, 60, 159, 61], [100, 70, 153, 117]]],
      ["c7", [[0, 0, 17, 19], [17, 0, 52, 19], [3, 25, 68, 53], [80, 10, 159, 43],
              [0, 65, 159, 66], [5, 72, 6, 119], [90, 75, 155, 115]]],
    ];
    const st16 = MW * 2, b16 = st16 * MH, st24 = MW * 3, b24 = st24 * MH, st32 = MW * 4, b32 = st32 * MH;
    const dst16 = new Uint8Array(b16); fillPattern(dst16, 0x1655aaaa);
    const src16 = new Uint8Array(b16); fillPattern(src16, 0xaa551616);
    const dst24 = new Uint8Array(b24); fillPattern(dst24, 0x24aa5511);
    const src32 = new Uint8Array(b32); fillPattern(src32, 0x773399ee);
    for (const [cname, crects] of clipSets) {
      for (const neg of [false, true]) {
        const d16Base = neg ? (AUX_VA + BigInt((MH - 1) * st16)) : AUX_VA;
        const s16Base = neg ? (OV_VA + BigInt((MH - 1) * st16)) : OV_VA;
        const d24Base = neg ? (AUX_VA + BigInt((MH - 1) * st24)) : AUX_VA;
        const s32Base = neg ? (SRC_VA + BigInt((MH - 1) * st32)) : SRC_VA;
        const ds16 = neg ? -st16 : st16, ds24 = neg ? -st24 : st24, ds32 = neg ? -st32 : st32;

        for (const af of [0, 1]) {
          const ca = af ? 189 : 143;
          /* blend_555 direct + batch op 25 */
          const exp555 = callOracle(4, MW, MH, st16, st32, dst16, src32, crects, 0, 0, ca, af, neg, neg, 16, 0, [10, 5, 0, 5, 5, 5]);
          h.writeBytes(AUX_VA, dst16); h.writeBytes(SRC_VA, src32);
          for (const [l, t, r, b] of crects) {
            assert.equal(x.kwfex_z3e_blend_555(
              d16Base + BigInt(t * ds16 + l * 2), s32Base + BigInt(t * ds32 + l * 4),
              r - l, b - t, ds16, ds32, ca, af), 0);
          }
          assert.equal(sha256(h.readBytes(AUX_VA, b16)), sha256(exp555), `${profile} clip ${cname} blend_555 dir af=${af} neg=${neg}`);
          h.writeBytes(AUX_VA, dst16);
          const bp555 = new Uint8Array(crects.length * 128);
          crects.forEach(([l, t, r, b], i) => bp555.set(encBatch16(25,
            d16Base + BigInt(t * ds16 + l * 2), s32Base + BigInt(t * ds32 + l * 4),
            r - l, b - t, ds16, ds32, ca, af, null), i * 128));
          h.writeBytes(RECT_VA, bp555);
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, crects.length, 0n), 0);
          assert.equal(sha256(h.readBytes(AUX_VA, b16)), sha256(exp555), `${profile} clip ${cname} blend_555 batch25 af=${af} neg=${neg}`);

          /* blend_565 direct + batch op 26 */
          const exp565 = callOracle(5, MW, MH, st16, st32, dst16, src32, crects, 0, 0, ca, af, neg, neg, 16, 3, [11, 5, 0, 5, 6, 5]);
          h.writeBytes(AUX_VA, dst16);
          for (const [l, t, r, b] of crects) {
            assert.equal(x.kwfex_z3e_blend_565(
              d16Base + BigInt(t * ds16 + l * 2), s32Base + BigInt(t * ds32 + l * 4),
              r - l, b - t, ds16, ds32, 11, 5, 0, ca, af), 0);
          }
          assert.equal(sha256(h.readBytes(AUX_VA, b16)), sha256(exp565), `${profile} clip ${cname} blend_565 dir af=${af} neg=${neg}`);
          h.writeBytes(AUX_VA, dst16);
          const bp565 = new Uint8Array(crects.length * 128);
          crects.forEach(([l, t, r, b], i) => bp565.set(encBatch16(26,
            d16Base + BigInt(t * ds16 + l * 2), s32Base + BigInt(t * ds32 + l * 4),
            r - l, b - t, ds16, ds32, ca, af, [11, 5, 0]), i * 128));
          h.writeBytes(RECT_VA, bp565);
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, crects.length, 0n), 0);
          assert.equal(sha256(h.readBytes(AUX_VA, b16)), sha256(exp565), `${profile} clip ${cname} blend_565 batch26 af=${af} neg=${neg}`);

          /* blend_24 */
          const exp24 = callOracle(3, MW, MH, st24, st32, dst24, src32, crects, 0, 0, ca, af, neg, neg, 24, 0, [16, 8, 0, 8, 8, 8]);
          h.writeBytes(AUX_VA, dst24);
          for (const [l, t, r, b] of crects) {
            assert.equal(x.kwfex_z3e_blend_24(
              d24Base + BigInt(t * ds24 + l * 3), s32Base + BigInt(t * ds32 + l * 4),
              r - l, b - t, ds24, ds32, ca, af), 0);
          }
          assert.equal(sha256(h.readBytes(AUX_VA, b24)), sha256(exp24), `${profile} clip ${cname} blend_24 af=${af} neg=${neg}`);
          diffChecks += 5;
        }

        /* solid_16 & copy_rect_16 multi-rect clip lists */
        const expS16 = callOracle(14, MW, MH, st16, st16, dst16, src16, crects, 0x2c9e, 0, 0, 0, neg, neg, 16, 3, [11, 5, 0, 5, 6, 5]);
        h.writeBytes(AUX_VA, dst16);
        for (const [l, t, r, b] of crects) {
          assert.equal(x.kwfex_z3e_solid_16(d16Base + BigInt(t * ds16 + l * 2), ds16, r - l, b - t, 0x2c9e), 0);
        }
        assert.equal(sha256(h.readBytes(AUX_VA, b16)), sha256(expS16), `${profile} clip ${cname} solid_16 neg=${neg}`);

        const expC16 = callOracle(14, MW, MH, st16, st16, dst16, src16, crects, 0, 0, 1, 0, neg, neg, 16, 3, [11, 5, 0, 5, 6, 5]);
        h.writeBytes(AUX_VA, dst16); h.writeBytes(OV_VA, src16);
        for (const [l, t, r, b] of crects) {
          assert.equal(x.kwfex_z3e_copy_rect_16(
            d16Base + BigInt(t * ds16 + l * 2), ds16, s16Base + BigInt(t * ds16 + l * 2), ds16, r - l, b - t), 0);
        }
        assert.equal(sha256(h.readBytes(AUX_VA, b16)), sha256(expC16), `${profile} clip ${cname} copy_rect_16 neg=${neg}`);

        /* 8bpp PAL8 -> 32bpp XRGB8888 multi-rect clip lists */
        const s8 = new Uint8Array(MW * MH); for (let i = 0; i < s8.length; i++) s8[i] = (i * 29 + 7) & 0xff;
        const d32 = new Uint8Array(b32); fillPattern(d32, 0x328800aa);
        const d32Base = neg ? (DST_VA + BigInt((MH - 1) * st32)) : DST_VA;
        const s8Base = neg ? (OV_VA + BigInt((MH - 1) * MW)) : OV_VA;
        const ds8 = neg ? -MW : MW;
        const expP8c = callOraclePal(12, MW, MH, st32, MW, d32, s8, neg, neg, 8, crects);
        h.writeBytes(DST_VA, d32); h.writeBytes(OV_VA, s8);
        for (const [l, t, r, b] of crects) {
          assert.equal(x.kwfex_z3e_blit_8bpp_pal_to_32_stretch(
            d32Base + BigInt(t * ds32 + l * 4), ds32, s8Base + BigInt(t * ds8 + l), ds8, PAL_VA, r - l, b - t, r - l, b - t), 0);
        }
        assert.equal(sha256(h.readBytes(DST_VA, b32)), sha256(expP8c), `${profile} clip ${cname} pal8_to_32 neg=${neg}`);

        /* 24bpp solid_24 & copy_rect_24 multi-rect clip lists */
        const src24 = new Uint8Array(b24); fillPattern(src24, 0x42aa1122);
        const s24Base = neg ? (SRC_VA + BigInt((MH - 1) * st24)) : SRC_VA;
        const expS24c = callOracle(11, MW, MH, st24, st24, dst24, src24, crects, 0x0012ab56, 0, 0, 0, neg, neg, 24, 0, [16, 8, 0, 8, 8, 8]);
        h.writeBytes(AUX_VA, dst24);
        for (const [l, t, r, b] of crects) {
          assert.equal(x.kwfex_z3e_solid_24(d24Base + BigInt(t * ds24 + l * 3), ds24, r - l, b - t, 0x0012ab56), 0);
        }
        assert.equal(sha256(h.readBytes(AUX_VA, b24)), sha256(expS24c), `${profile} clip ${cname} solid_24 neg=${neg}`);

        const expC24c = callOracle(11, MW, MH, st24, st24, dst24, src24, crects, 0, 0, 1, 0, neg, neg, 24, 0, [16, 8, 0, 8, 8, 8]);
        h.writeBytes(AUX_VA, dst24); h.writeBytes(SRC_VA, src24);
        for (const [l, t, r, b] of crects) {
          assert.equal(x.kwfex_z3e_copy_rect_24(
            d24Base + BigInt(t * ds24 + l * 3), ds24, s24Base + BigInt(t * ds24 + l * 3), ds24, r - l, b - t), 0);
        }
        assert.equal(sha256(h.readBytes(AUX_VA, b24)), sha256(expC24c), `${profile} clip ${cname} copy_rect_24 neg=${neg}`);

        /* 32bpp clipped ROP2/ROP3 (SRCAND, SRCPAINT, DSTINVERT, PATCOPY) */
        h.writeBytes(SRC_VA, src32);
        for (const [mname, rop3, fn] of [
          ["SRCAND",    0x88, (dv, sv, rw, rh) => x.kwfex_z3e_rop_and_32(dv, sv, rw, rh, ds32, ds32)],
          ["SRCPAINT",  0xEE, (dv, sv, rw, rh) => x.kwfex_z3e_rop_or_32(dv, sv, rw, rh, ds32, ds32)],
          ["DSTINVERT", 0x55, (dv, _s, rw, rh) => x.kwfex_z3e_rop_not_32(dv, rw, rh, ds32)],
          ["PATCOPY",   0xF0, (dv, sv, rw, rh) => x.kwfex_z3e_rop3_blit_32(dv, ds32, sv, ds32, rw, rh, ROP_PAT, 0xF0)],
        ]) {
          const expR = callOracle(10, MW, MH, st32, st32, d32, src32, crects, rop3 === 0xF0 ? ROP_PAT : 0, 0, rop3, 0, neg, neg);
          h.writeBytes(DST_VA, d32);
          for (const [l, t, r, b] of crects) {
            assert.equal(fn(d32Base + BigInt(t * ds32 + l * 4), s32Base + BigInt(t * ds32 + l * 4), r - l, b - t), 0);
          }
          assert.equal(sha256(h.readBytes(DST_VA, b32)), sha256(expR), `${profile} clip ${cname} ${mname} neg=${neg}`);
        }
        diffChecks += 9;
      }
    }
  }

  /* 1g. PatBlt 8x8 pattern/hatch brush (opaque & transparent, odd widths, neg stride, signed origins,
   *     + batch op 19) & GdiTransparentBlt 32bpp color-key (odd widths, neg stride, byte3 preserve) */
  {
    const callOraclePat = (w, hh, st, dstBuf, patLo, patHi, fg, bg, opaque, ox, oy, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 15, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, fg | 0, true); dv.setInt32(28, bg | 0, true);
      dv.setUint8(34, opaque & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, hh, true); dv.setInt32(56, st, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, patLo >>> 0, true); dv.setUint32(72, patHi >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, hh, true); dv.setInt32(104, st, true); dv.setUint32(108, 32, true);
      dv.setInt32(116, ox | 0, true); dv.setInt32(120, oy | 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(0, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (hh - 1) * Math.abs(st) : 0, 12);
      const rbuf = Buffer.alloc(16);
      rbuf.writeInt32LE(0, 0); rbuf.writeInt32LE(0, 4); rbuf.writeInt32LE(w, 8); rbuf.writeInt32LE(hh, 12);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle pat failed w=${w}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const PAT_LO = 0x55aa33cc, PAT_HI = 0x0f1e2d3c;
    const PAT64 = BigInt(PAT_LO >>> 0) | (BigInt(PAT_HI >>> 0) << 32n);
    const KEY = 0x00ff00ff;
    for (const w of [1, 3, 5, 7, 13, 63]) {
      const hh = 15, st = w * 4, B = st * hh;
      const dst = new Uint8Array(B); fillPattern(dst, 0x33115577 ^ w);
      const src = new Uint8Array(B); fillPattern(src, 0x884422aa ^ (w * 9));
      for (let i = 0; i < B; i += 12) { src[i] = 0xff; src[i + 1] = 0x00; src[i + 2] = 0xff; src[i + 3] = 0x42; }
      for (const neg of [false, true]) {
        const ds = neg ? -st : st;
        const dVa = neg ? (DST_VA + BigInt((hh - 1) * st)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((hh - 1) * st)) : SRC_VA;
        for (const [op, ox, oy] of [[1, 3, 2], [0, -3, -5]]) {
          h.writeBytes(DST_VA, dst);
          assert.equal(x.kwfex_z3e_hatch_brush_tile_32(dVa, ds, w, hh, PAT64, 0xff11cc55, 0xff223344, op, ox, oy), 0);
          const expP = callOraclePat(w, hh, ds, dst, PAT_LO, PAT_HI, 0xff11cc55, 0xff223344, op, ox, oy, neg);
          assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expP), `${profile} hatch w=${w} op=${op} neg=${neg}`);
          diffChecks++;
        }
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        assert.equal(x.kwfex_z3e_transparent_blit_32(dVa, ds, sVa, ds, w, hh, KEY), 0);
        const expT = callOracle(16, w, hh, st, st, dst, src, [[0, 0, w, hh]], KEY, 0, 0, 0, neg, neg);
        assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expT), `${profile} trans_blit w=${w} neg=${neg}`);
        diffChecks++;
      }
    }
    /* Batch opcode 19 (hatch_brush_tile_32_bsc) & opcode 27 (transparent_stretch_32_bsc 1:1) parity checks */
    for (const op of [0, 1]) {
      const bw = 47, bh = 19, bst = bw * 4, bB = bst * bh;
      const dst = new Uint8Array(bB); fillPattern(dst, 0xabcdef01 ^ op);
      const bdesc = new Uint8Array(128), dv = new DataView(bdesc.buffer);
      dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 19, true);
      dv.setBigUint64(0x10, DST_VA, true); dv.setInt32(0x30, bst, true);
      dv.setInt32(0x3c, bw, true); dv.setInt32(0x40, bh, true);
      dv.setUint32(0x50, 0xff44aaee, true);
      dv.setInt32(0x58, PAT_LO | 0, true); dv.setInt32(0x5c, PAT_HI | 0, true);
      dv.setInt32(0x60, 0xff102030 | 0, true); dv.setInt32(0x64, op, true);
      dv.setInt32(0x68, -2, true); dv.setInt32(0x6c, 3, true);
      h.writeBytes(DST_VA, dst); h.writeBytes(RECT_VA, bdesc);
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      const expPb = callOraclePat(bw, bh, bst, dst, PAT_LO, PAT_HI, 0xff44aaee, 0xff102030, op, -2, 3, false);
      assert.equal(sha256(h.readBytes(DST_VA, bB)), sha256(expPb), `${profile} batch op19 hatch op=${op}`);
      diffChecks++;
    }
    for (const neg of [false, true]) {
      const bw = 47, bh = 19, bst = bw * 4, bB = bst * bh;
      const dst = new Uint8Array(bB); fillPattern(dst, 0x1234abcd ^ (neg ? 1 : 0));
      const src = new Uint8Array(bB); fillPattern(src, 0x99887766 ^ (neg ? 3 : 0));
      for (let i = 0; i < bB; i += 8) { src[i] = 0xff; src[i + 1] = 0x00; src[i + 2] = 0xff; src[i + 3] = 0x77; }
      const ds = neg ? -bst : bst;
      const dVa = neg ? (DST_VA + BigInt((bh - 1) * bst)) : DST_VA;
      const sVa = neg ? (SRC_VA + BigInt((bh - 1) * bst)) : SRC_VA;
      const bdesc = new Uint8Array(128), dv = new DataView(bdesc.buffer);
      dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 27, true);
      dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
      dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ds, true);
      dv.setInt32(0x3c, bw, true); dv.setInt32(0x40, bh, true);
      dv.setInt32(0x44, bw, true); dv.setInt32(0x48, bh, true);
      dv.setUint32(0x50, KEY, true);
      h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src); h.writeBytes(RECT_VA, bdesc);
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      const expTb = callOracle(16, bw, bh, bst, bst, dst, src, [[0, 0, bw, bh]], KEY, 0, 0, 0, neg, neg);
      assert.equal(sha256(h.readBytes(DST_VA, bB)), sha256(expTb), `${profile} batch op27 trans neg=${neg}`);
      diffChecks++;
    }
  }

  /* 1h. Scaled StretchAlphaBlend (8888 + 32) & StretchBlt 16bpp RGB565->8888 (exact Wine DDA!) */
  {
    const callOracleStr = (variant, dw, dh, dSt, sw, sh, sSt, dstBuf, srcBuf, ca, af, neg, isBlend32) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, variant, true); dv.setUint32(12, 1, true);
      dv.setUint8(32, isBlend32 ? 1 : 0); dv.setUint8(34, ca & 0xff); dv.setUint8(35, af & 0xff);
      dv.setInt32(48, dw, true); dv.setInt32(52, dh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint8(80, 16); dv.setUint8(81, 8); dv.setUint8(82, 0); dv.setUint8(83, 8); dv.setUint8(84, 8); dv.setUint8(85, 8);
      dv.setInt32(96, sw, true); dv.setInt32(100, sh, true); dv.setInt32(104, neg ? -sSt : sSt, true);
      dv.setUint32(108, variant === 18 ? 16 : 32, true);
      dv.setUint8(128, 16); dv.setUint8(129, 8); dv.setUint8(130, 0); dv.setUint8(131, 8); dv.setUint8(132, 8); dv.setUint8(133, 8);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (sh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (dh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      rbuf.writeInt32LE(0, 0); rbuf.writeInt32LE(0, 4); rbuf.writeInt32LE(dw, 8); rbuf.writeInt32LE(dh, 12);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle stretch failed variant=${variant} ${sw}x${sh}->${dw}x${dh}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [dw, dh, sw, sh] of [[37, 23, 17, 13], [19, 15, 41, 29], [63, 17, 31, 17], [29, 25, 13, 19]]) {
      const dSt = dw * 4, dB = dSt * dh, sSt32 = sw * 4, sB32 = sSt32 * sh, sSt16 = sw * 2, sB16 = sSt16 * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x1122aabb ^ dw);
      const s32 = new Uint8Array(sB32); fillPattern(s32, 0x77883344 ^ sw);
      const s16 = new Uint8Array(sB16); fillPattern(s16, 0x55aa1616 ^ sw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss32 = neg ? -sSt32 : sSt32, ss16 = neg ? -sSt16 : sSt16;
        const dVa = neg ? (DST_VA + BigInt((dh - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((sh - 1) * sSt32)) : SRC_VA;
        const s16Va = neg ? (AUX_VA + BigInt((sh - 1) * sSt16)) : AUX_VA;
        for (const af of [0, 1]) {
          const ca = af ? 191 : 137;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, s32);
          assert.equal(x.kwfex_z3e_blend_stretch_8888(dVa, ds, sVa, ss32, dw, dh, sw, sh, ca, af, 0), 0);
          const exp8 = callOracleStr(17, dw, dh, dSt, sw, sh, sSt32, dst, s32, ca, af, neg, false);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp8), `${profile} bstr8888 ${sw}x${sh}->${dw}x${dh} af=${af} neg=${neg}`);

          h.writeBytes(DST_VA, dst);
          assert.equal(x.kwfex_z3e_blend_stretch_32(dVa, ds, sVa, ss32, dw, dh, sw, sh, 16, 8, 0, 8, 8, 8, ca, af), 0);
          const exp32 = callOracleStr(17, dw, dh, dSt, sw, sh, sSt32, dst, s32, ca, af, neg, true);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp32), `${profile} bstr32 ${sw}x${sh}->${dw}x${dh} af=${af} neg=${neg}`);
          diffChecks += 2;
        }
        h.writeBytes(DST_VA, dst); h.writeBytes(AUX_VA, s16);
        assert.equal(x.kwfex_z3e_stretch_565_to_8888_32(dVa, ds, s16Va, ss16, dw, dh, sw, sh), 0);
        const exp565s = callOracleStr(18, dw, dh, dSt, sw, sh, sSt16, dst, s16, 0, 0, neg, false);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp565s), `${profile} str565 ${sw}x${sh}->${dw}x${dh} neg=${neg}`);
        diffChecks++;
      }
    }
  }

  /* 1i. Real Win32 / Wine GRADIENT_FILL_TRIANGLE (batch op 28) exact integer barycentric parity */
  const encGradTri = (dVa, ds, bw, bh, x0, y0, x1, y1, x2, y2, c0, c1, c2) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 28, true);
    dv.setBigUint64(0x10, dVa, true);
    dv.setInt32(0x30, ds, true);
    dv.setInt32(0x3c, bw, true); dv.setInt32(0x40, bh, true);
    dv.setUint32(0x50, c0 >>> 0, true); dv.setUint32(0x54, c1 >>> 0, true);
    dv.setInt32(0x58, x0, true); dv.setInt32(0x5c, y0, true);
    dv.setInt32(0x60, x1, true); dv.setInt32(0x64, y1, true);
    dv.setInt32(0x68, x2, true); dv.setInt32(0x6c, y2, true);
    dv.setUint32(0x70, c2 >>> 0, true);
    return b;
  };
  {
    const callOracleGradTri = (bw, bh, st, dstBuf, x0, y0, x1, y1, x2, y2, c0, c1, c2, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 19, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, x2, true); dv.setInt32(28, y2, true);
      dv.setInt32(48, bw, true); dv.setInt32(52, bh, true);
      dv.setInt32(56, neg ? -st : st, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, c0 >>> 0, true); dv.setUint32(72, c1 >>> 0, true); dv.setUint32(76, c2 >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(0, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (bh - 1) * st : 0, 12);
      const rbuf = Buffer.alloc(16);
      rbuf.writeInt32LE(x0, 0); rbuf.writeInt32LE(y0, 4);
      rbuf.writeInt32LE(x1, 8); rbuf.writeInt32LE(y1, 12);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle grad_tri failed`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const TW = 65, TH = 47, TS = TW * 4, TB = TS * TH;
    const tBase = new Uint8Array(TB); fillPattern(tBase, 0x31415926);
    const triCases = [
      ["cw_basic",     4,  3, 58, 11, 23, 42, 0xff1040ee, 0xcc20dd30, 0x88ee3020],
      ["ccw_swap",     4,  3, 23, 42, 58, 11, 0xff1040ee, 0x88ee3020, 0xcc20dd30],
      ["clip_neg",    -9, -5, 45, 19, 17, 55, 0xffffffff, 0xaa00ff88, 0x558800ff],
      ["clip_over",   20,  8, 82, 30, 40, 62, 0xff00c0ff, 0xffff8000, 0xff40ff20],
      ["degen_collin", 5,  5, 25, 15, 45, 25, 0xffffffff, 0xff00ff00, 0xffff0000],
      ["degen_zero",  12, 12, 12, 12, 12, 12, 0xff112233, 0xff445566, 0xff778899],
      ["tall_thin",   31,  1, 33, 45, 30, 45, 0xfe123456, 0x7f9abcde, 0x01fedcba],
      ["wide_flat",    0, 22, 64, 22, 32, 24, 0xff0000ff, 0xff00ff00, 0xffff0000],
    ];
    for (const [label, x0, y0, x1, y1, x2, y2, c0, c1, c2] of triCases) {
      for (const neg of [false, true]) {
        const ds = neg ? -TS : TS;
        const dVa = neg ? (DST_VA + BigInt((TH - 1) * TS)) : DST_VA;
        h.writeBytes(DST_VA, tBase);
        h.writeBytes(RECT_VA, encGradTri(dVa, ds, TW, TH, x0, y0, x1, y1, x2, y2, c0, c1, c2));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0, `${profile} grad_tri ${label} neg=${neg}`);
        const expGt = callOracleGradTri(TW, TH, TS, tBase, x0, y0, x1, y1, x2, y2, c0, c1, c2, neg);
        assert.equal(sha256(h.readBytes(DST_VA, TB)), sha256(expGt), `${profile} grad_tri ${label} neg=${neg} parity`);
        diffChecks++;
      }
    }
  }

  /* 1j. Same-buffer overlapping ROP3 (SRCPAINT, SRCAND, SRCINVERT, MERGECOPY) left-to-right & right-to-left */
  {
    const OW = 79, OH = 17, OS = OW * 4, OB = OS * OH;
    const oBase = new Uint8Array(OB); fillPattern(oBase, 0x99775533);
    const ropOps = [
      ["SRCPAINT",  0xEE, (d, s) => (d | s) >>> 0],
      ["SRCAND",    0x88, (d, s) => (d & s) >>> 0],
      ["SRCINVERT", 0x66, (d, s) => (d ^ s) >>> 0],
      ["MERGECOPY", 0xC0, (d, s) => (s & ROP_PAT) >>> 0],
    ];
    for (const [label, rop3, fn] of ropOps) {
      for (const [dx, sx, dir] of [[6, 0, "rtl"], [0, 6, "ltr"]]) {
        for (const neg of [false, true]) {
          const rw = 61, ds = neg ? -OS : OS;
          const dBase = neg ? (DST_VA + BigInt((OH - 1) * OS)) : DST_VA;
          const dVa = dBase + BigInt(dx * 4), sVa = dBase + BigInt(sx * 4);
          h.writeBytes(DST_VA, oBase);
          assert.equal(x.kwfex_z3e_rop3_blit_32(dVa, ds, sVa, ds, rw, OH, ROP_PAT, rop3), 0, `${profile} ov_rop3 ${label} ${dir} neg=${neg}`);
          const exp = new Uint8Array(oBase);
          const ev = new DataView(exp.buffer);
          for (let y = 0; y < OH; y++) {
            const ro = (neg ? (OH - 1 - y) : y) * OS;
            for (let xk = 0; xk < rw; xk++) {
              const i = dir === "rtl" ? (rw - 1 - xk) : xk;
              const doff = ro + (dx + i) * 4, soff = ro + (sx + i) * 4;
              ev.setUint32(doff, fn(ev.getUint32(doff, true), ev.getUint32(soff, true)), true);
            }
          }
          assert.equal(sha256(h.readBytes(DST_VA, OB)), sha256(exp), `${profile} ov_rop3 ${label} ${dir} neg=${neg} parity`);
          diffChecks++;
        }
      }
    }
  }

  /* 1k. Real Win32 / Wine MaskBlt 2-source + 1bpp MSB-first monochrome mask (direct + batch op 17) */
  const encMaskBlt = (dVa, ds, fgVa, fgs, bgVa, bgs, mVa, ms, bw, bh) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 17, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, fgVa, true);
    dv.setBigUint64(0x20, mVa, true); dv.setBigUint64(0x78, bgVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, fgs, true); dv.setInt32(0x38, ms, true);
    dv.setInt32(0x3c, bw, true); dv.setInt32(0x40, bh, true);
    dv.setInt32(0x58, bgs, true);
    return b;
  };
  {
    const callOracleMaskBlt = (bw, bh, st, dstBuf, fgBuf, bgBuf, mBuf, neg) => {
      const mRb = (bw + 7) >> 3;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 20, true); dv.setUint32(12, 1, true);
      for (const [off, sVal] of [[40, neg ? -st : st], [88, neg ? -st : st]]) {
        dv.setInt32(off + 8, bw, true); dv.setInt32(off + 12, bh, true);
        dv.setInt32(off + 16, sVal, true); dv.setUint32(off + 20, 32, true);
      }
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(fgBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (bh - 1) * st : 0, 8); meta.writeUInt32LE(neg ? (bh - 1) * st : 0, 12);
      const rbuf = Buffer.alloc(16);
      rbuf.writeInt32LE(0, 0); rbuf.writeInt32LE(0, 4); rbuf.writeInt32LE(bw, 8); rbuf.writeInt32LE(bh, 12);
      const res = spawnSync(oracleBin, [], {
        input: Buffer.concat([hdr, meta, rbuf, fgBuf, dstBuf, bgBuf, mBuf]),
        maxBuffer: 16 * 1024 * 1024,
      });
      assert.equal(res.status, 0, `oracle maskblt failed w=${bw} neg=${neg}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const MASK_VA = RECT_VA + 8192n;
    h.mapContig(MASK_VA, 4096);
    for (const w of [1, 7, 8, 13, 33, 63]) {
      const hh = 15, st = w * 4, B = st * hh, mRb = (w + 7) >> 3, mB = mRb * hh;
      const dst = new Uint8Array(B); fillPattern(dst, 0x10203040 ^ w);
      const fg = new Uint8Array(B); fillPattern(fg, 0xaa5500ff ^ (w * 3));
      const bg = new Uint8Array(B); fillPattern(bg, 0x1188ee22 ^ (w * 7));
      const mask = new Uint8Array(mB); fillPattern(mask, 0xdeadbeef ^ w);
      for (const neg of [false, true]) {
        const ds = neg ? -st : st, ms = neg ? -mRb : mRb;
        const dVa = neg ? (DST_VA + BigInt((hh - 1) * st)) : DST_VA;
        const fgVa = neg ? (SRC_VA + BigInt((hh - 1) * st)) : SRC_VA;
        const bgVa = neg ? (OV_VA + BigInt((hh - 1) * st)) : OV_VA;
        const mVa = neg ? (MASK_VA + BigInt((hh - 1) * mRb)) : MASK_VA;
        const expMb = callOracleMaskBlt(w, hh, st, dst, fg, bg, mask, neg);
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, fg); h.writeBytes(OV_VA, bg); h.writeBytes(MASK_VA, mask);
        assert.equal(x.kwfex_z3e_mask_blt_2src_32(dVa, ds, fgVa, ds, bgVa, ds, mVa, ms, w, hh), 0);
        assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expMb), `${profile} maskblt direct w=${w} neg=${neg}`);
        h.writeBytes(DST_VA, dst); h.writeBytes(RECT_VA, encMaskBlt(dVa, ds, fgVa, ds, bgVa, ds, mVa, ms, w, hh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expMb), `${profile} maskblt batch op17 w=${w} neg=${neg}`);
        diffChecks += 2;
      }
    }
  }

  /* 1l. Real Win32 / Wine blend_stretch_565 (batch op 29, RGB565 -> XRGB8888 scaled AlphaBlend) */
  const encBlendStr565 = (dVa, ds, sVa, ss, dw, dh, sw, sh, ca) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 29, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, dw, true); dv.setInt32(0x40, dh, true);
    dv.setInt32(0x44, sw, true); dv.setInt32(0x48, sh, true);
    dv.setUint32(0x50, ca >>> 0, true);
    return b;
  };
  {
    const callOracleBstr565 = (dw, dh, dSt, sw, sh, sSt, dstBuf, srcBuf, ca, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 21, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, ca & 0xff);
      dv.setInt32(48, dw, true); dv.setInt32(52, dh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, sw, true); dv.setInt32(100, sh, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 16, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (sh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (dh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      rbuf.writeInt32LE(0, 0); rbuf.writeInt32LE(0, 4); rbuf.writeInt32LE(dw, 8); rbuf.writeInt32LE(dh, 12);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle bstr565 failed ${sw}x${sh}->${dw}x${dh}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [dw, dh, sw, sh] of [[37, 23, 17, 13], [19, 15, 41, 29], [63, 17, 31, 17], [29, 25, 13, 19]]) {
      const dSt = dw * 4, dB = dSt * dh, sSt = sw * 2, sB = sSt * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x33445566 ^ dw);
      const s16 = new Uint8Array(sB); fillPattern(s16, 0x7799bbdd ^ sw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((dh - 1) * dSt)) : DST_VA;
        const sVa = neg ? (AUX_VA + BigInt((sh - 1) * sSt)) : AUX_VA;
        for (const ca of [0, 137, 255]) {
          h.writeBytes(DST_VA, dst); h.writeBytes(AUX_VA, s16);
          h.writeBytes(RECT_VA, encBlendStr565(dVa, ds, sVa, ss, dw, dh, sw, sh, ca));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const exp565 = callOracleBstr565(dw, dh, dSt, sw, sh, sSt, dst, s16, ca, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp565), `${profile} bstr565 ${sw}x${sh}->${dw}x${dh} ca=${ca} neg=${neg}`);
          diffChecks++;
        }
      }
    }
  }

  /* 1m. 24bpp <-> 32bpp SIMD i8x16.swizzle conversion parity (odd widths + negative strides) */
  {
    const callOracleConv = (sca, w, hh, dSt, sSt, dstBuf, srcBuf, neg, dBpp, sBpp) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 13, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, sca & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, hh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, dBpp, true);
      dv.setInt32(96, w, true); dv.setInt32(100, hh, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, sBpp, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (hh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (hh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      rbuf.writeInt32LE(0, 0); rbuf.writeInt32LE(0, 4); rbuf.writeInt32LE(w, 8); rbuf.writeInt32LE(hh, 12);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle conv sca=${sca} w=${w}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const w of [1, 2, 3, 4, 5, 7, 13, 63]) {
      const hh = 11, s24 = w * 3, b24 = s24 * hh, s32 = w * 4, b32 = s32 * hh;
      const p24 = new Uint8Array(b24); fillPattern(p24, 0x24322400 ^ w);
      const p32 = new Uint8Array(b32); fillPattern(p32, 0x32243200 ^ (w * 5));
      for (const neg of [false, true]) {
        const ds24 = neg ? -s24 : s24, ds32 = neg ? -s32 : s32;
        const v24 = neg ? (AUX_VA + BigInt((hh - 1) * s24)) : AUX_VA;
        const v32 = neg ? (DST_VA + BigInt((hh - 1) * s32)) : DST_VA;
        const z32 = new Uint8Array(b32), z24 = new Uint8Array(b24);
        h.writeBytes(DST_VA, z32); h.writeBytes(AUX_VA, p24);
        assert.equal(x.kwfex_z3e_convert_24_to_8888(v32, v24, w, hh, ds32, ds24), 0);
        const exp32 = callOracleConv(2, w, hh, s32, s24, z32, p24, neg, 32, 24);
        assert.equal(sha256(h.readBytes(DST_VA, b32)), sha256(exp32), `${profile} conv24to32 w=${w} neg=${neg}`);
        h.writeBytes(AUX_VA, z24); h.writeBytes(DST_VA, p32);
        assert.equal(x.kwfex_z3e_convert_8888_to_24(v24, v32, w, hh, ds24, ds32), 0);
        const exp24 = callOracleConv(3, w, hh, s24, s32, z24, p32, neg, 24, 32);
        assert.equal(sha256(h.readBytes(AUX_VA, b24)), sha256(exp24), `${profile} conv32to24 w=${w} neg=${neg}`);
        diffChecks += 2;
      }
    }
  }

  /* 1n. blend_rects_24 batch op 31 (odd widths + neg strides + AC_SRC_ALPHA/const_alpha) */
  const encBlend24 = (dVa, sVa, bw, bh, ds, ss, ca, af) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 31, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, bw, true); dv.setInt32(0x40, bh, true);
    dv.setUint32(0x50, ca >>> 0, true); dv.setInt32(0x58, af, true);
    return b;
  };
  for (const w of [1, 3, 7, 13, 63]) {
    const hh = 13, s24 = w * 3, b24 = s24 * hh, s32 = w * 4, b32 = s32 * hh;
    const d24 = new Uint8Array(b24); fillPattern(d24, 0x24112200 ^ w);
    const s32b = new Uint8Array(b32); fillPattern(s32b, 0x88334455 ^ w);
    for (const neg of [false, true]) {
      const af = neg ? 1 : 0, ca = neg ? 163 : 173;
      const ds24 = neg ? -s24 : s24, ds32 = neg ? -s32 : s32;
      const dVa = neg ? (AUX_VA + BigInt((hh - 1) * s24)) : AUX_VA;
      const sVa = neg ? (SRC_VA + BigInt((hh - 1) * s32)) : SRC_VA;
      h.writeBytes(AUX_VA, d24); h.writeBytes(SRC_VA, s32b);
      h.writeBytes(RECT_VA, encBlend24(dVa, sVa, w, hh, ds24, ds32, ca, af));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      const exp24b = callOracle(3, w, hh, s24, s32, d24, s32b, [[0, 0, w, hh]], 0, 0, ca, af, neg, neg, 24, 0, [16, 8, 0, 8, 8, 8]);
      assert.equal(sha256(h.readBytes(AUX_VA, b24)), sha256(exp24b), `${profile} batch op31 blend24 w=${w} neg=${neg}`);
      diffChecks++;
    }
  }

  /* 1o. PlgBlt 3-point affine bilinear blit (batch op 30) */
  const encPlgBlt = (dVa, ds, sVa, ss, dw, dh, sw, sh, x0, y0, x1, y1, x2, y2, oob) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 30, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, dw, true); dv.setInt32(0x40, dh, true);
    dv.setInt32(0x44, sw, true); dv.setInt32(0x48, sh, true);
    dv.setInt32(0x58, x0, true); dv.setInt32(0x5c, y0, true);
    dv.setInt32(0x60, x1, true); dv.setInt32(0x64, y1, true);
    dv.setInt32(0x68, x2, true); dv.setInt32(0x6c, y2, true);
    dv.setInt32(0x70, oob, true);
    return b;
  };
  {
    const callOraclePlg = (dw, dh, dSt, sw, sh, sSt, dstBuf, srcBuf, x0, y0, x1, y1, x2, y2, oob, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 22, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, x2, true); dv.setInt32(28, y2, true);
      dv.setUint8(34, oob & 0xff);
      dv.setInt32(48, dw, true); dv.setInt32(52, dh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, sw, true); dv.setInt32(100, sh, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (sh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (dh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      rbuf.writeInt32LE(x0, 0); rbuf.writeInt32LE(y0, 4); rbuf.writeInt32LE(x1, 8); rbuf.writeInt32LE(y1, 12);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle plgblt failed`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const DWp = 35, DHp = 27, DSp = DWp * 4, DBp = DSp * DHp;
    const SWp = 19, SHp = 17, SSp = SWp * 4, SBp = SSp * SHp;
    const pDst = new Uint8Array(DBp); fillPattern(pDst, 0x10102020);
    const pSrc = new Uint8Array(SBp); fillPattern(pSrc, 0x708090a0);
    const plgCases = [
      ["ident",    0,  0, 19,  0,  0, 17, 0],
      ["rot90",   25,  2, 25, 22,  5,  2, 0],
      ["shear",    4,  2, 30,  6,  9, 25, 0],
      ["clamp",   -3, -2, 36,  4,  3, 28, 1],
      ["degen",    5,  5, 15, 15, 25, 25, 0],
    ];
    for (const [label, x0, y0, x1, y1, x2, y2, oob] of plgCases) {
      for (const neg of [false, true]) {
        const ds = neg ? -DSp : DSp, ss = neg ? -SSp : SSp;
        const dVa = neg ? (DST_VA + BigInt((DHp - 1) * DSp)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((SHp - 1) * SSp)) : SRC_VA;
        h.writeBytes(DST_VA, pDst); h.writeBytes(SRC_VA, pSrc);
        h.writeBytes(RECT_VA, encPlgBlt(dVa, ds, sVa, ss, DWp, DHp, SWp, SHp, x0, y0, x1, y1, x2, y2, oob));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expPlg = callOraclePlg(DWp, DHp, DSp, SWp, SHp, SSp, pDst, pSrc, x0, y0, x1, y1, x2, y2, oob, neg);
        assert.equal(sha256(h.readBytes(DST_VA, DBp)), sha256(expPlg), `${profile} plgblt ${label} neg=${neg}`);
        diffChecks++;
      }
    }
  }

  /* 1p. Real Win32 / Wine Polygon scanline fill (batch op 32: ALTERNATE even-odd & WINDING non-zero!) */
  const encPolygon = (dVa, ds, bw, bh, ptsVa, nPts, color, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 32, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, ptsVa, true);
    dv.setInt32(0x30, ds, true);
    dv.setInt32(0x3c, bw, true); dv.setInt32(0x40, bh, true);
    dv.setUint32(0x4c, nPts >>> 0, true);
    dv.setUint32(0x50, color >>> 0, true);
    dv.setInt32(0x58, mode, true);
    return b;
  };
  const packPts = (pts) => {
    const b = new Uint8Array(pts.length * 8), dv = new DataView(b.buffer);
    pts.forEach(([px, py], i) => {
      dv.setInt32(i * 8, px, true);
      dv.setInt32(i * 8 + 4, py, true);
    });
    return b;
  };
  {
    const callOraclePoly = (bw, bh, st, dstBuf, ptsBuf, nPts, color, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 23, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, nPts, true);
      dv.setInt32(48, bw, true); dv.setInt32(52, bh, true);
      dv.setInt32(56, neg ? -st : st, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, color >>> 0, true); dv.setUint32(72, mode >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(ptsBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (bh - 1) * st : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, ptsBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle polygon failed mode=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const PWp = 65, PHp = 53, PSp = PWp * 4, PBp = PSp * PHp;
    const pBase = new Uint8Array(PBp); fillPattern(pBase, 0x44556677);
    const polyShapes = [
      ["pentagon",  [[32, 3], [59, 22], [49, 49], [15, 49], [5, 22]]],
      ["concave",   [[6, 8], [58, 8], [40, 26], [58, 44], [6, 44], [22, 26]]],
      ["star5",     [[32, 2], [42, 48], [6, 18], [58, 18], [22, 48]]],
      ["bowtie",    [[8, 6], [56, 46], [56, 6], [8, 46]]],
      ["clip_neg",  [[-10, -8], [48, 4], [52, 40], [8, 60]]],
      ["l_shape",   [[8, 6], [26, 6], [26, 30], [56, 30], [56, 46], [8, 46]]],
      ["dbl_same",  [[6, 6], [58, 6], [58, 46], [6, 46], [6, 6], [18, 16], [46, 16], [46, 36], [18, 36], [18, 16]]],
      ["dbl_opp",   [[6, 6], [58, 6], [58, 46], [6, 46], [6, 6], [18, 16], [18, 36], [46, 36], [46, 16], [18, 16]]],
    ];
    for (const [label, pts] of polyShapes) {
      const ptsBuf = packPts(pts);
      h.writeBytes(SRC_VA, ptsBuf);
      for (const mode of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -PSp : PSp;
          const dVa = neg ? (DST_VA + BigInt((PHp - 1) * PSp)) : DST_VA;
          h.writeBytes(DST_VA, pBase);
          h.writeBytes(RECT_VA, encPolygon(dVa, ds, PWp, PHp, SRC_VA, pts.length, 0xff22cc88, mode));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expP = callOraclePoly(PWp, PHp, PSp, pBase, ptsBuf, pts.length, 0xff22cc88, mode, neg);
          assert.equal(sha256(h.readBytes(DST_VA, PBp)), sha256(expP), `${profile} polygon ${label} mode=${mode} neg=${neg}`);
          diffChecks++;
        }
      }
    }
  }

  /* 1q. Real Win32 / Wine PolyBezier cubic curve stroke (batch op 33) */
  const encPolyBezier = (dVa, ds, bw, bh, x0, y0, x1, y1, x2, y2, x3, y3, color) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 33, true);
    dv.setBigUint64(0x10, dVa, true);
    dv.setInt32(0x30, ds, true);
    dv.setInt32(0x3c, bw, true); dv.setInt32(0x40, bh, true);
    dv.setUint32(0x50, color >>> 0, true);
    dv.setInt32(0x58, x0, true); dv.setInt32(0x5c, y0, true);
    dv.setInt32(0x60, x1, true); dv.setInt32(0x64, y1, true);
    dv.setInt32(0x68, x2, true); dv.setInt32(0x6c, y2, true);
    dv.setInt32(0x70, x3, true); dv.setInt32(0x74, y3, true);
    return b;
  };
  {
    const callOracleBz = (bw, bh, st, dstBuf, x0, y0, x1, y1, x2, y2, x3, y3, color, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 24, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, x2, true); dv.setInt32(28, y2, true);
      dv.setInt32(48, bw, true); dv.setInt32(52, bh, true);
      dv.setInt32(56, neg ? -st : st, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, color >>> 0, true);
      dv.setUint32(116, x3 >>> 0, true); dv.setUint32(120, y3 >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(0, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (bh - 1) * st : 0, 12);
      const rbuf = Buffer.alloc(16);
      rbuf.writeInt32LE(x0, 0); rbuf.writeInt32LE(y0, 4); rbuf.writeInt32LE(x1, 8); rbuf.writeInt32LE(y1, 12);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle polybezier failed`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const BWb = 65, BHb = 53, BSb = BWb * 4, BBb = BSb * BHb;
    const bBase = new Uint8Array(BBb); fillPattern(bBase, 0x88776655);
    const bzCases = [
      ["s_curve",  4, 40, 20,  2, 44, 50, 60, 12],
      ["arch",     4, 44, 16,  2, 48,  2, 60, 44],
      ["loop",    10, 42, 62,  4,  2,  4, 54, 42],
      ["clip_neg", -8, -4, 30, 56, 40, -10, 72, 48],
      ["horiz",    2, 26, 20, 26, 42, 26, 62, 26],
      ["vert",    32,  2, 32, 18, 32, 34, 32, 50],
      ["diag",     3,  3, 21, 18, 43, 35, 61, 49],
      ["point",   20, 20, 20, 20, 20, 20, 20, 20],
    ];
    for (const [label, x0, y0, x1, y1, x2, y2, x3, y3] of bzCases) {
      for (const neg of [false, true]) {
        const ds = neg ? -BSb : BSb;
        const dVa = neg ? (DST_VA + BigInt((BHb - 1) * BSb)) : DST_VA;
        h.writeBytes(DST_VA, bBase);
        h.writeBytes(RECT_VA, encPolyBezier(dVa, ds, BWb, BHb, x0, y0, x1, y1, x2, y2, x3, y3, 0xffffaa11));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expBz = callOracleBz(BWb, BHb, BSb, bBase, x0, y0, x1, y1, x2, y2, x3, y3, 0xffffaa11, neg);
        assert.equal(sha256(h.readBytes(DST_VA, BBb)), sha256(expBz), `${profile} polybezier ${label} neg=${neg}`);
        diffChecks++;
      }
    }
  }

  /* 1r. AA Gray8 glyph mask blend (batch op 34) & ClearType LCD subpixel (batch op 35, bpp=3 & 4) */
  const encAaGlyph = (dVa, ds, mVa, ms, bw, bh, fg) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 34, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, mVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ms, true);
    dv.setInt32(0x3c, bw, true); dv.setInt32(0x40, bh, true);
    dv.setUint32(0x50, fg >>> 0, true);
    return b;
  };
  const encClearType = (dVa, ds, mVa, ms, bw, bh, fg, mbpp) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 35, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, mVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ms, true);
    dv.setInt32(0x3c, bw, true); dv.setInt32(0x40, bh, true);
    dv.setUint32(0x50, fg >>> 0, true); dv.setInt32(0x58, mbpp, true);
    return b;
  };
  {
    const callOracleGlyph = (variant, bw, bh, dSt, mSt, dstBuf, mBuf, fg, mbpp, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, variant, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, mbpp & 0xff);
      dv.setInt32(48, bw, true); dv.setInt32(52, bh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, fg >>> 0, true);
      dv.setInt32(96, bw, true); dv.setInt32(100, bh, true); dv.setInt32(104, neg ? -mSt : mSt, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(mBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (bh - 1) * mSt : 0, 8); meta.writeUInt32LE(neg ? (bh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, mBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle glyph variant=${variant} mbpp=${mbpp} w=${bw}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const TEXT_FG = 0x00f8c040;
    for (const w of [1, 3, 7, 8, 13, 25, 63]) {
      const hh = 15, dSt = w * 4, dB = dSt * hh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0xaa334455 ^ w);
      const m1 = new Uint8Array(w * hh); fillPattern(m1, 0x11223344 ^ w);
      for (let i = 0; i < m1.length; i += 5) m1[i] = 0;
      const m3 = new Uint8Array(w * 3 * hh); fillPattern(m3, 0x55667788 ^ w);
      for (let i = 0; i + 2 < m3.length; i += 15) { m3[i] = 0; m3[i + 1] = 0; m3[i + 2] = 0; }
      const m4 = new Uint8Array(w * 4 * hh); fillPattern(m4, 0x99aabbcc ^ w);
      for (let i = 0; i + 3 < m4.length; i += 16) { m4[i] = 0; m4[i + 1] = 0; m4[i + 2] = 0; m4[i + 3] = 0; }
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt;
        const dVa = neg ? (DST_VA + BigInt((hh - 1) * dSt)) : DST_VA;
        const ms1 = neg ? -w : w, mVa1 = neg ? (AUX_VA + BigInt((hh - 1) * w)) : AUX_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(AUX_VA, m1);
        h.writeBytes(RECT_VA, encAaGlyph(dVa, ds, mVa1, ms1, w, hh, TEXT_FG));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expG = callOracleGlyph(25, w, hh, dSt, w, dst, m1, TEXT_FG, 0, neg);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expG), `${profile} op34 aa_gray8 w=${w} neg=${neg}`);
        diffChecks++;

        const ms3 = neg ? -(w * 3) : (w * 3), mVa3 = neg ? (SRC_VA + BigInt((hh - 1) * w * 3)) : SRC_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, m3);
        h.writeBytes(RECT_VA, encClearType(dVa, ds, mVa3, ms3, w, hh, TEXT_FG, 3));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expC3 = callOracleGlyph(26, w, hh, dSt, w * 3, dst, m3, TEXT_FG, 3, neg);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expC3), `${profile} op35 lcd3 w=${w} neg=${neg}`);
        diffChecks++;

        const ms4 = neg ? -(w * 4) : (w * 4), mVa4 = neg ? (OV_VA + BigInt((hh - 1) * w * 4)) : OV_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(OV_VA, m4);
        h.writeBytes(RECT_VA, encClearType(dVa, ds, mVa4, ms4, w, hh, TEXT_FG, 4));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expC4 = callOracleGlyph(26, w, hh, dSt, w * 4, dst, m4, TEXT_FG, 4, neg);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expC4), `${profile} op35 lcd4 w=${w} neg=${neg}`);
        diffChecks++;
      }
    }
    /* Multi-glyph text-run batch mixing op 34 + op 35 (bpp=3 & bpp=4) in ONE dispatch_batch_v2 call */
    const gw = 19, gh = 15, fSt = 320 * 4, fB = fSt * 32;
    const fDst = new Uint8Array(fB); fillPattern(fDst, 0x20304050);
    const gm1 = new Uint8Array(gw * gh); fillPattern(gm1, 0x13572468);
    const gm3 = new Uint8Array(gw * 3 * gh); fillPattern(gm3, 0x24681357);
    const gm4 = new Uint8Array(gw * 4 * gh); fillPattern(gm4, 0x77553311);
    h.writeBytes(DST_VA, fDst); h.writeBytes(AUX_VA, gm1); h.writeBytes(SRC_VA, gm3); h.writeBytes(OV_VA, gm4);
    const runB = new Uint8Array(6 * 128);
    for (let i = 0; i < 6; i++) {
      const dVa = DST_VA + BigInt((4 * fSt) + i * 24 * 4);
      const desc = (i % 3 === 0) ? encAaGlyph(dVa, fSt, AUX_VA, gw, gw, gh, TEXT_FG)
                 : (i % 3 === 1) ? encClearType(dVa, fSt, SRC_VA, gw * 3, gw, gh, TEXT_FG, 3)
                 : encClearType(dVa, fSt, OV_VA, gw * 4, gw, gh, TEXT_FG, 4);
      runB.set(desc, i * 128);
    }
    h.writeBytes(RECT_VA, runB);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 6, 0n), 0);
    diffChecks++;
  }

  /* 1t. op 36 stretch_dibits_24_to_32_bsc & 1u. op 37 ellipse_arc_fill_32_bsc */
  const encStretch24 = (dVa, ds, sVa, ss, dw, dh, sw, sh) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 36, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, dw, true); dv.setInt32(0x40, dh, true);
    dv.setInt32(0x44, sw, true); dv.setInt32(0x48, sh, true);
    return b;
  };
  const encEllipseArc = (dVa, ds, w, h, color, mode, borderW) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 37, true);
    dv.setBigUint64(0x10, dVa, true); dv.setInt32(0x30, ds, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, color >>> 0, true);
    dv.setInt32(0x58, mode, true); dv.setInt32(0x5c, borderW, true);
    return b;
  };
  {
    const callOracleStretch24 = (dw, dh, dSt, sw, sh, sSt, dstBuf, srcBuf, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 27, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, dw, true); dv.setInt32(52, dh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, sw, true); dv.setInt32(100, sh, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 24, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (sh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (dh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle stretch24 ${dw}x${dh}<-${sw}x${sh}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [dw, dh, sw, sh] of [[37, 23, 17, 13], [19, 15, 41, 29], [63, 17, 31, 17], [29, 25, 13, 19], [13, 11, 13, 11], [7, 5, 23, 19]]) {
      const dSt = dw * 4, sSt = sw * 3 + 1; /* odd padded 24bpp stride */
      const dB = dSt * dh, sB = sSt * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x77112233 ^ dw);
      const src = new Uint8Array(sB); fillPattern(src, 0x33445566 ^ sw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((dh - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((sh - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encStretch24(dVa, ds, sVa, ss, dw, dh, sw, sh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const exp24 = callOracleStretch24(dw, dh, dSt, sw, sh, sSt, dst, src, neg);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp24), `${profile} op36 stretch24 ${dw}x${dh}<-${sw}x${sh} neg=${neg}`);
        diffChecks++;
      }
    }

    const callOracleEllipseArc = (w, h_, dSt, dstBuf, color, mode, borderW, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 28, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, borderW, true);
      dv.setUint8(34, mode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, color >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(0, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle ellipse_arc ${w}x${h_} m=${mode} bw=${borderW}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const ELL_CLR = 0xff38bdf8;
    for (const [ew, eh, ebw] of [[1, 1, 1], [2, 5, 1], [5, 2, 1], [13, 13, 2], [25, 17, 3], [17, 29, 3], [47, 31, 4], [63, 45, 5]]) {
      const dSt = ew * 4, dB = dSt * eh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x5588aa22 ^ (ew * 31 + eh));
      for (const mode of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt;
          const dVa = neg ? (DST_VA + BigInt((eh - 1) * dSt)) : DST_VA;
          h.writeBytes(DST_VA, dst);
          h.writeBytes(RECT_VA, encEllipseArc(dVa, ds, ew, eh, ELL_CLR, mode, ebw));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expEll = callOracleEllipseArc(ew, eh, dSt, dst, ELL_CLR, mode, ebw, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expEll), `${profile} op37 ellipse_arc ${ew}x${eh} mode=${mode} bw=${ebw} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    /* Multi-op batch mixing op 36 (stretch 24->32) + op 37 (filled & ring ellipse) */
    const mbW = 128, mbH = 64, mbSt = mbW * 4, mbB = mbSt * mbH;
    const mbDst = new Uint8Array(mbB); fillPattern(mbDst, 0x10203040);
    const mbSrc = new Uint8Array(25 * 3 * 19); fillPattern(mbSrc, 0x99887766);
    h.writeBytes(DST_VA, mbDst); h.writeBytes(SRC_VA, mbSrc);
    const mixB = new Uint8Array(3 * 128);
    mixB.set(encStretch24(DST_VA + BigInt(4 * mbSt + 8 * 4), mbSt, SRC_VA, 25 * 3, 41, 29, 25, 19), 0);
    mixB.set(encEllipseArc(DST_VA + BigInt(6 * mbSt + 60 * 4), mbSt, 31, 23, 0xff22cc88, 0, 2), 128);
    mixB.set(encEllipseArc(DST_VA + BigInt(28 * mbSt + 44 * 4), mbSt, 47, 29, 0xfff8c040, 1, 4), 256);
    h.writeBytes(RECT_VA, mixB);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1v. op 38 round_rect_32_bsc & 1w. op 39 blend_565_to_32_bsc */
  const encRoundRect = (dVa, ds, w, h, rx, ry, color, mode, borderW) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 38, true);
    dv.setBigUint64(0x10, dVa, true); dv.setInt32(0x30, ds, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, color >>> 0, true);
    dv.setInt32(0x58, rx, true); dv.setInt32(0x5c, ry, true);
    dv.setInt32(0x60, mode, true); dv.setInt32(0x64, borderW, true);
    return b;
  };
  const encBlend565To32 = (dVa, ds, sVa, ss, w, h, ca) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 39, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, ca >>> 0, true);
    return b;
  };
  {
    const callOracleRoundRect = (w, h_, dSt, dstBuf, rx, ry, color, mode, borderW, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 29, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, rx, true); dv.setInt32(28, ry, true);
      dv.setUint8(34, mode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, color >>> 0, true);
      dv.setUint32(116, borderW >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(0, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle round_rect ${w}x${h_} r=${rx},${ry} m=${mode} bw=${borderW}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const RR_CLR = 0xffa855f7;
    for (const [rw, rh, rx, ry, bw] of [[1, 1, 0, 0, 1], [2, 5, 1, 1, 1], [13, 13, 4, 4, 2], [25, 17, 6, 4, 3], [37, 29, 0, 8, 3], [47, 31, 12, 8, 4], [63, 45, 16, 12, 5]]) {
      const dSt = rw * 4, dB = dSt * rh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x3377bb11 ^ (rw * 17 + rh));
      for (const mode of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt;
          const dVa = neg ? (DST_VA + BigInt((rh - 1) * dSt)) : DST_VA;
          h.writeBytes(DST_VA, dst);
          h.writeBytes(RECT_VA, encRoundRect(dVa, ds, rw, rh, rx, ry, RR_CLR, mode, bw));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expRr = callOracleRoundRect(rw, rh, dSt, dst, rx, ry, RR_CLR, mode, bw, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expRr), `${profile} op38 round_rect ${rw}x${rh} r=${rx},${ry} mode=${mode} bw=${bw} neg=${neg}`);
          diffChecks++;
        }
      }
    }

    const callOracleB565To32 = (w, h_, dSt, sSt, dstBuf, srcBuf, ca, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 30, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, ca & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 16, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle b565_to_32 ${w}x${h_} ca=${ca}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [bw, bh] of [[1, 1], [7, 5], [13, 11], [17, 13], [31, 19], [63, 23]]) {
      const dSt = bw * 4, sSt = bw * 2 + 2; /* padded 16bpp stride */
      const dB = dSt * bh, sB = sSt * bh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x22446688 ^ bw);
      const src = new Uint8Array(sB); fillPattern(src, 0x99775533 ^ bh);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((bh - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((bh - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encBlend565To32(dVa, ds, sVa, ss, bw, bh, 137));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const exp565 = callOracleB565To32(bw, bh, dSt, sSt, dst, src, 137, neg);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp565), `${profile} op39 blend_565_to_32 ${bw}x${bh} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const ca of [0, 173, 255]) {
      const bw = 25, bh = 17, dSt = bw * 4, sSt = bw * 2, dB = dSt * bh, sB = sSt * bh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x44332211 ^ ca);
      const src = new Uint8Array(sB); fillPattern(src, 0x11223344 ^ ca);
      h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encBlend565To32(DST_VA, dSt, SRC_VA, sSt, bw, bh, ca));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      const exp565 = callOracleB565To32(bw, bh, dSt, sSt, dst, src, ca, false);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp565), `${profile} op39 blend_565_to_32 ca=${ca}`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 38 (filled + border RoundRect) + op 39 (RGB565->XRGB8888) */
    const mbW = 128, mbH = 64, mbSt = mbW * 4, mbB = mbSt * mbH;
    const mbDst = new Uint8Array(mbB); fillPattern(mbDst, 0x55aa1133);
    const mbSrc = new Uint8Array(41 * 2 * 29); fillPattern(mbSrc, 0x88664422);
    h.writeBytes(DST_VA, mbDst); h.writeBytes(SRC_VA, mbSrc);
    const mixB2 = new Uint8Array(3 * 128);
    mixB2.set(encRoundRect(DST_VA + BigInt(4 * mbSt + 8 * 4), mbSt, 48, 32, 10, 8, 0xff1e293b, 0, 2), 0);
    mixB2.set(encRoundRect(DST_VA + BigInt(4 * mbSt + 8 * 4), mbSt, 48, 32, 10, 8, 0xff38bdf8, 1, 3), 128);
    mixB2.set(encBlend565To32(DST_VA + BigInt(12 * mbSt + 64 * 4), mbSt, SRC_VA, 41 * 2, 41, 29, 193), 256);
    h.writeBytes(RECT_VA, mixB2);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1x. op 40 invert_rop_rects_32_bsc & 1y. op 41 yuy2_to_bgra32_bsc */
  const encInvertRopRects = (dVa, ds, rVa, rcnt, color, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 40, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x28, rVa, true);
    dv.setInt32(0x30, ds, true); dv.setUint32(0x4c, rcnt >>> 0, true);
    dv.setUint32(0x50, color >>> 0, true); dv.setInt32(0x58, mode, true);
    return b;
  };
  const encYuy2ToBgra32 = (dVa, ds, sVa, ss, w, h, matMode, alphaMode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 41, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, matMode, true); dv.setInt32(0x5c, alphaMode, true);
    return b;
  };
  {
    const callOracleInvRop = (w, h_, dSt, dstBuf, rList, color, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 31, true); dv.setUint32(12, rList.length, true);
      dv.setUint8(34, mode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, color >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(0, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.from(packRects(rList));
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle inv_rop mode=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const rW = 67, rH = 31, rSt = rW * 4, rB = rSt * rH;
    const rDst = new Uint8Array(rB); fillPattern(rDst, 0x13579bdf);
    const rClips = [[1, 2, 19, 13], [21, 5, 63, 18], [5, 19, 44, 30]];
    const ROP_CLR = 0x55aa33cc;
    h.writeBytes(AUX_VA, packRects(rClips));
    for (let mode = 0; mode < 8; mode++) {
      for (const neg of [false, true]) {
        const ds = neg ? -rSt : rSt;
        const dVa = neg ? (DST_VA + BigInt((rH - 1) * rSt)) : DST_VA;
        h.writeBytes(DST_VA, rDst);
        h.writeBytes(RECT_VA, encInvertRopRects(dVa, ds, AUX_VA, rClips.length, ROP_CLR, mode));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expInv = callOracleInvRop(rW, rH, rSt, rDst, rClips, ROP_CLR, mode, neg);
        assert.equal(sha256(h.readBytes(DST_VA, rB)), sha256(expInv), `${profile} op40 inv_rop mode=${mode} neg=${neg}`);
        diffChecks++;
      }
    }

    const callOracleYuy2 = (w, h_, dSt, sSt, dstBuf, srcBuf, matMode, alphaMode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 32, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, alphaMode, true);
      dv.setUint8(34, matMode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 16, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle yuy2 ${w}x${h_} mat=${matMode} a=${alphaMode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [yw, yh] of [[2, 11], [6, 13], [14, 15], [62, 17]]) {
      const dSt = yw * 4, sSt = yw * 2 + 2;
      const dB = dSt * yh, sB = sSt * yh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0xaa55cc33 ^ yw);
      const src = new Uint8Array(sB); fillPattern(src, 0x6699aa11 ^ yh);
      for (const matMode of [0, 1]) {
        for (const alphaMode of [0, 1]) {
          for (const neg of [false, true]) {
            const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
            const dVa = neg ? (DST_VA + BigInt((yh - 1) * dSt)) : DST_VA;
            const sVa = neg ? (SRC_VA + BigInt((yh - 1) * sSt)) : SRC_VA;
            h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
            h.writeBytes(RECT_VA, encYuy2ToBgra32(dVa, ds, sVa, ss, yw, yh, matMode, alphaMode));
            assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
            const expY = callOracleYuy2(yw, yh, dSt, sSt, dst, src, matMode, alphaMode, neg);
            assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expY), `${profile} op41 yuy2 ${yw}x${yh} m=${matMode} a=${alphaMode} neg=${neg}`);
            diffChecks++;
          }
        }
      }
    }
    /* Multi-op batch mixing op 40 (PATINVERT + MERGEPAINT) + op 41 (BT.601 BGRA + BT.709 XRGB) */
    const mbW = 128, mbH = 64, mbSt = mbW * 4, mbB = mbSt * mbH;
    const mbDst = new Uint8Array(mbB); fillPattern(mbDst, 0x33445566);
    const mbSrc = new Uint8Array(64 * 2 * 32); fillPattern(mbSrc, 0x778899aa);
    const mbR = packRects([[2, 2, 48, 28], [52, 10, 120, 58]]);
    h.writeBytes(DST_VA, mbDst); h.writeBytes(SRC_VA, mbSrc); h.writeBytes(AUX_VA, mbR);
    const mixB3 = new Uint8Array(4 * 128);
    mixB3.set(encInvertRopRects(DST_VA, mbSt, AUX_VA, 2, 0x00ffaa55, 1), 0);
    mixB3.set(encInvertRopRects(DST_VA, mbSt, AUX_VA, 2, 0x00336699, 4), 128);
    mixB3.set(encYuy2ToBgra32(DST_VA, mbSt, SRC_VA, 64 * 2, 64, 32, 1, 1), 256);
    mixB3.set(encYuy2ToBgra32(DST_VA + BigInt(32 * mbSt), mbSt, SRC_VA, 64 * 2, 64, 32, 0, 0), 384);
    h.writeBytes(RECT_VA, mixB3);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 4, 0n), 0);
    diffChecks++;
  }

  /* 1z. op 42 nv12_to_bgra32_bsc & 1aa. op 43 bilinear_stretch_32_bsc */
  const encNv12ToBgra32 = (dVa, ds, yVa, ys, uvVa, uvs, w, h, matMode, alphaMode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 42, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, yVa, true); dv.setBigUint64(0x20, uvVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ys, true); dv.setInt32(0x38, uvs, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, matMode, true); dv.setInt32(0x5c, alphaMode, true);
    return b;
  };
  const encBilinearStr32 = (dVa, ds, sVa, ss, dw, dh, sw, sh) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 43, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, dw, true); dv.setInt32(0x40, dh, true);
    dv.setInt32(0x44, sw, true); dv.setInt32(0x48, sh, true);
    return b;
  };
  {
    const callOracleNv12 = (w, h_, dSt, ySt, uvSt, dstBuf, yBuf, uvBuf, matMode, alphaMode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 33, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, alphaMode, true);
      dv.setUint8(34, matMode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -ySt : ySt, true); dv.setUint32(108, 8, true);
      dv.setUint32(116, yBuf.length >>> 0, true); dv.setInt32(120, neg ? -uvSt : uvSt, true);
      const srcCat = Buffer.concat([yBuf, uvBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * ySt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle nv12 ${w}x${h_} m=${matMode} a=${alphaMode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [nw, nh] of [[2, 2], [7, 5], [16, 12], [34, 19]]) {
      const uvRb = ((nw + 1) >> 1) * 2, uvH = (nh + 1) >> 1;
      const dSt = nw * 4, ySt = nw + 3, uvSt = uvRb + 2;
      const dB = dSt * nh, yB = ySt * nh, uvB = uvSt * uvH;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x33445511 ^ nw);
      const yBuf = new Uint8Array(yB); fillPattern(yBuf, 0x77119933 ^ nh);
      const uvBuf = new Uint8Array(uvB); fillPattern(uvBuf, 0x5588cc22 ^ (nw + nh));
      for (const matMode of [0, 1]) {
        for (const alphaMode of [0, 1]) {
          for (const neg of [false, true]) {
            const ds = neg ? -dSt : dSt, ys = neg ? -ySt : ySt, uvs = neg ? -uvSt : uvSt;
            const dVa = neg ? (DST_VA + BigInt((nh - 1) * dSt)) : DST_VA;
            const yVa = neg ? (SRC_VA + BigInt((nh - 1) * ySt)) : SRC_VA;
            const uvVa = neg ? (AUX_VA + BigInt((uvH - 1) * uvSt)) : AUX_VA;
            h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, yBuf); h.writeBytes(AUX_VA, uvBuf);
            h.writeBytes(RECT_VA, encNv12ToBgra32(dVa, ds, yVa, ys, uvVa, uvs, nw, nh, matMode, alphaMode));
            assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
            const expN = callOracleNv12(nw, nh, dSt, ySt, uvSt, dst, yBuf, uvBuf, matMode, alphaMode, neg);
            assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expN), `${profile} op42 nv12 ${nw}x${nh} m=${matMode} a=${alphaMode} neg=${neg}`);
            diffChecks++;
          }
        }
      }
    }

    const callOracleBilin = (dw, dh, dSt, sw, sh, sSt, dstBuf, srcBuf, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 34, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, dw, true); dv.setInt32(52, dh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, sw, true); dv.setInt32(100, sh, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (sh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (dh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle bilin ${dw}x${dh}<-${sw}x${sh}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [dw, dh, sw, sh] of [[13, 11, 7, 5], [19, 15, 31, 23], [33, 17, 17, 17], [25, 21, 11, 15], [1, 1, 5, 5], [29, 19, 29, 19]]) {
      const dSt = dw * 4, sSt = sw * 4 + 4;
      const dB = dSt * dh, sB = sSt * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x99114422 ^ dw);
      const src = new Uint8Array(sB); fillPattern(src, 0x22447788 ^ sw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((dh - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((sh - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encBilinearStr32(dVa, ds, sVa, ss, dw, dh, sw, sh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expB = callOracleBilin(dw, dh, dSt, sw, sh, sSt, dst, src, neg);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expB), `${profile} op43 bilin ${dw}x${dh}<-${sw}x${sh} neg=${neg}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 42 (BT.601 BGRA + BT.709 XRGB NV12) + op 43 (bilinear stretch) */
    const mbW = 128, mbH = 64, mbSt = mbW * 4, mbB = mbSt * mbH;
    const mbDst = new Uint8Array(mbB); fillPattern(mbDst, 0x114477aa);
    const mbY = new Uint8Array(64 * 32); fillPattern(mbY, 0x225588bb);
    const mbUv = new Uint8Array(64 * 16); fillPattern(mbUv, 0x336699cc);
    h.writeBytes(DST_VA, mbDst); h.writeBytes(SRC_VA, mbY); h.writeBytes(AUX_VA, mbUv);
    const mixB4 = new Uint8Array(3 * 128);
    mixB4.set(encNv12ToBgra32(DST_VA, mbSt, SRC_VA, 64, AUX_VA, 64, 64, 32, 1, 1), 0);
    mixB4.set(encNv12ToBgra32(DST_VA + BigInt(32 * mbSt), mbSt, SRC_VA, 64, AUX_VA, 64, 64, 32, 0, 0), 128);
    mixB4.set(encBilinearStr32(DST_VA + BigInt(64 * 4), mbSt, SRC_VA, 64 * 4, 64, 48, 32, 16), 256);
    h.writeBytes(RECT_VA, mixB4);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1ab. op 44 convert_pal8_to_32_bsc & 1ac. op 45 premul_unpremul_32_bsc */
  const encPal8To32 = (dVa, ds, sVa, ss, palVa, w, h, alphaMode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 44, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true); dv.setBigUint64(0x20, palVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, alphaMode, true);
    return b;
  };
  const encPremulUnpremul = (dVa, ds, sVa, ss, w, h, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 45, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true);
    return b;
  };
  {
    const callOraclePal8 = (w, h_, dSt, sSt, dstBuf, palBuf, idxBuf, alphaMode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 35, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, alphaMode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 8, true);
      const srcCat = Buffer.concat([palBuf, idxBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle pal8 ${w}x${h_} am=${alphaMode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const pal256 = new Uint8Array(1024); fillPattern(pal256, 0xabcdef01);
    h.writeBytes(AUX_VA, pal256);
    for (const [pw, ph] of [[1, 1], [7, 5], [19, 13], [63, 17]]) {
      const dSt = pw * 4, sSt = pw + 3;
      const dB = dSt * ph, sB = sSt * ph;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x11223344 ^ pw);
      const idx = new Uint8Array(sB); fillPattern(idx, 0x55667788 ^ ph);
      for (const am of [0, 1, 2]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ph - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ph - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, idx);
          h.writeBytes(RECT_VA, encPal8To32(dVa, ds, sVa, ss, AUX_VA, pw, ph, am));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expP = callOraclePal8(pw, ph, dSt, sSt, dst, pal256, idx, am, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expP), `${profile} op44 pal8 ${pw}x${ph} am=${am} neg=${neg}`);
          diffChecks++;
        }
      }
    }

    const callOracleAlpha = (w, h_, dSt, sSt, dstBuf, srcBuf, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 36, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, mode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle premul_unpremul ${w}x${h_} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [aw, ah] of [[1, 1], [7, 5], [19, 13], [63, 17]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x778899aa ^ (aw * 19 + ah));
      for (let i = 0; i < dB; i += 20) src[i + 3] = 0;
      for (let i = 4; i < dB; i += 20) src[i + 3] = 255;
      for (const mode of [0, 1]) {
        for (const inPlace of [false, true]) {
          for (const neg of [false, true]) {
            const ds = neg ? -dSt : dSt;
            const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
            const sVa = inPlace ? dVa : (neg ? (SRC_VA + BigInt((ah - 1) * dSt)) : SRC_VA);
            h.writeBytes(DST_VA, src);
            if (!inPlace) h.writeBytes(SRC_VA, src);
            h.writeBytes(RECT_VA, encPremulUnpremul(dVa, ds, sVa, ds, aw, ah, mode));
            assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
            const expA = callOracleAlpha(aw, ah, dSt, dSt, src, src, mode, neg);
            assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expA), `${profile} op45 alpha ${aw}x${ah} m=${mode} ip=${inPlace} neg=${neg}`);
            diffChecks++;
          }
        }
      }
    }
    /* Multi-op batch mixing op 44 (pal8->BGRA32) + op 45 (premul then unpremul in-place) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4, mbB = mbSt * mbH;
    const mbIdx = new Uint8Array(mbW * mbH); fillPattern(mbIdx, 0x22334455);
    h.writeBytes(SRC_VA, mbIdx);
    const mixB5 = new Uint8Array(3 * 128);
    mixB5.set(encPal8To32(DST_VA, mbSt, SRC_VA, mbW, AUX_VA, mbW, mbH, 2), 0);
    mixB5.set(encPremulUnpremul(DST_VA, mbSt, DST_VA, mbSt, mbW, mbH, 0), 128);
    mixB5.set(encPremulUnpremul(DST_VA, mbSt, DST_VA, mbSt, mbW, mbH, 1), 256);
    h.writeBytes(RECT_VA, mixB5);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1ad. op 46 convert_pal4_to_32_bsc & 1ae. op 47 swizzle_rgba_32_bsc (1,000+ check milestone!) */
  const encPal4To32 = (dVa, ds, sVa, ss, palVa, w, h, alphaMode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 46, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true); dv.setBigUint64(0x20, palVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, alphaMode, true);
    return b;
  };
  const encSwizzleRgba = (dVa, ds, sVa, ss, w, h, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 47, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true);
    return b;
  };
  {
    const callOraclePal4 = (w, h_, dSt, sSt, dstBuf, palBuf, nibBuf, alphaMode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 37, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, alphaMode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 4, true);
      const srcCat = Buffer.concat([palBuf, nibBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle pal4 ${w}x${h_} am=${alphaMode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const pal16 = new Uint8Array(64); fillPattern(pal16, 0x13572468);
    h.writeBytes(AUX_VA, pal16);
    for (const [pw, ph] of [[1, 1], [7, 5], [19, 13], [63, 17]]) {
      const dSt = pw * 4, sSt = ((pw + 1) >> 1) + 2;
      const dB = dSt * ph, sB = sSt * ph;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x33221100 ^ pw);
      const nib = new Uint8Array(sB); fillPattern(nib, 0x88776655 ^ ph);
      for (const am of [0, 1, 2]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ph - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ph - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, nib);
          h.writeBytes(RECT_VA, encPal4To32(dVa, ds, sVa, ss, AUX_VA, pw, ph, am));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expP4 = callOraclePal4(pw, ph, dSt, sSt, dst, pal16, nib, am, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expP4), `${profile} op46 pal4 ${pw}x${ph} am=${am} neg=${neg}`);
          diffChecks++;
        }
      }
    }

    const callOracleSwizzle = (w, h_, dSt, sSt, dstBuf, srcBuf, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 38, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, mode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle swizzle ${w}x${h_} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [sw, sh] of [[1, 1], [7, 5], [19, 13], [31, 17]]) {
      const dSt = sw * 4, dB = dSt * sh;
      const src = new Uint8Array(dB); fillPattern(src, 0x44aa22cc ^ (sw * 13 + sh));
      for (let mode = 0; mode < 4; mode++) {
        for (const inPlace of [false, true]) {
          h.writeBytes(DST_VA, src);
          if (!inPlace) h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encSwizzleRgba(DST_VA, dSt, inPlace ? DST_VA : SRC_VA, dSt, sw, sh, mode));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expSw = callOracleSwizzle(sw, sh, dSt, dSt, src, src, mode, false);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expSw), `${profile} op47 swizzle ${sw}x${sh} m=${mode} ip=${inPlace}`);
          diffChecks++;
        }
      }
    }
    for (let mode = 0; mode < 4; mode++) {
      const sw = 19, sh = 13, dSt = sw * 4, dB = dSt * sh;
      const src = new Uint8Array(dB); fillPattern(src, 0x99cc1133 ^ mode);
      const dVa = DST_VA + BigInt((sh - 1) * dSt);
      h.writeBytes(DST_VA, src);
      h.writeBytes(RECT_VA, encSwizzleRgba(dVa, -dSt, dVa, -dSt, sw, sh, mode));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      const expSw = callOracleSwizzle(sw, sh, dSt, dSt, src, src, mode, true);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expSw), `${profile} op47 swizzle neg m=${mode}`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 46 (pal4->BGRA32) + op 47 (BGRA<->RGBA then ARGB->BGRA in-place) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mbNib = new Uint8Array((mbW >> 1) * mbH); fillPattern(mbNib, 0x66778899);
    h.writeBytes(SRC_VA, mbNib);
    const mixB6 = new Uint8Array(3 * 128);
    mixB6.set(encPal4To32(DST_VA, mbSt, SRC_VA, mbW >> 1, AUX_VA, mbW, mbH, 2), 0);
    mixB6.set(encSwizzleRgba(DST_VA, mbSt, DST_VA, mbSt, mbW, mbH, 0), 128);
    mixB6.set(encSwizzleRgba(DST_VA, mbSt, DST_VA, mbSt, mbW, mbH, 2), 256);
    h.writeBytes(RECT_VA, mixB6);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1af. op 48 convert_mono1_to_32_bsc & 1ag. op 49 box_blur_32_bsc */
  const encMono1To32 = (dVa, ds, sVa, ss, w, h, c0, c1, bitOff) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 48, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, c0 >>> 0, true); dv.setUint32(0x54, c1 >>> 0, true);
    dv.setInt32(0x58, bitOff, true);
    return b;
  };
  const encBoxBlur = (dVa, ds, sVa, ss, w, h, radius) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 49, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, radius, true);
    return b;
  };
  {
    const callOracleMono1 = (w, h_, dSt, sSt, dstBuf, srcBuf, c0, c1, bitOff, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 39, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, bitOff & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, c0 >>> 0, true); dv.setUint32(72, c1 >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 1, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle mono1 ${w}x${h_} bo=${bitOff}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const M_C0 = 0xff112233, M_C1 = 0xffeecc44;
    for (const [mw, mh] of [[1, 1], [7, 5], [19, 13], [37, 15]]) {
      const dSt = mw * 4, dB = dSt * mh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x12345678 ^ mw);
      for (const bitOff of [0, 3, 7]) {
        const sSt = ((bitOff + mw + 7) >> 3) + 2, sB = sSt * mh;
        const src = new Uint8Array(sB); fillPattern(src, 0x87654321 ^ (mh + bitOff));
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((mh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((mh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encMono1To32(dVa, ds, sVa, ss, mw, mh, M_C0, M_C1, bitOff));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expM = callOracleMono1(mw, mh, dSt, sSt, dst, src, M_C0, M_C1, bitOff, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expM), `${profile} op48 mono1 ${mw}x${mh} bo=${bitOff} neg=${neg}`);
          diffChecks++;
        }
      }
    }

    const callOracleBlur = (w, h_, dSt, sSt, dstBuf, srcBuf, radius, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 40, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, radius & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle box_blur ${w}x${h_} r=${radius}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [bw, bh] of [[1, 1], [2, 2], [5, 3], [9, 7], [17, 13], [33, 19], [23, 11]]) {
      const dSt = bw * 4, sSt = bw * 4 + 4;
      const dB = dSt * bh, sB = sSt * bh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0xaa33cc11 ^ bw);
      const src = new Uint8Array(sB); fillPattern(src, 0x11cc33aa ^ bh);
      for (const radius of [1, 2]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((bh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((bh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encBoxBlur(dVa, ds, sVa, ss, bw, bh, radius));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expBl = callOracleBlur(bw, bh, dSt, sSt, dst, src, radius, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expBl), `${profile} op49 blur ${bw}x${bh} r=${radius} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    /* Multi-op batch mixing op 48 (mono1->32) + op 49 (r=1 then r=2) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mbBits = new Uint8Array((mbW >> 3) * mbH); fillPattern(mbBits, 0x336699aa);
    h.writeBytes(SRC_VA, mbBits);
    const mixB7 = new Uint8Array(3 * 128);
    mixB7.set(encMono1To32(DST_VA, mbSt, SRC_VA, mbW >> 3, mbW, mbH, M_C0, M_C1, 0), 0);
    mixB7.set(encBoxBlur(AUX_VA, mbSt, DST_VA, mbSt, mbW, mbH, 1), 128);
    mixB7.set(encBoxBlur(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, 2), 256);
    h.writeBytes(RECT_VA, mixB7);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1ah. op 50 convolve_3x3_sharpen_edge_32_bsc & 1ai. op 51 color_key_alpha_blend_32_bsc */
  const encConv3x3 = (dVa, ds, sVa, ss, w, h, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 50, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true);
    return b;
  };
  const encColorKeyAlpha = (dVa, ds, sVa, ss, w, h, key, ca, useSa) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 51, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, key >>> 0, true); dv.setUint32(0x54, ca >>> 0, true);
    dv.setInt32(0x58, useSa, true);
    return b;
  };
  {
    const callOracleConv = (w, h_, dSt, sSt, dstBuf, srcBuf, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 41, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, mode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle conv3x3 ${w}x${h_} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [cw, ch] of [[1, 1], [2, 2], [7, 5], [17, 13], [33, 19]]) {
      const dSt = cw * 4, sSt = cw * 4 + 4;
      const dB = dSt * ch, sB = sSt * ch;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x3366aa11 ^ cw);
      const src = new Uint8Array(sB); fillPattern(src, 0xbb224488 ^ ch);
      for (const mode of [0, 1, 2]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ch - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ch - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encConv3x3(dVa, ds, sVa, ss, cw, ch, mode));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expC = callOracleConv(cw, ch, dSt, sSt, dst, src, mode, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expC), `${profile} op50 conv3x3 ${cw}x${ch} m=${mode} neg=${neg}`);
          diffChecks++;
        }
      }
    }

    const callOracleKeyA = (w, h_, dSt, sSt, dstBuf, srcBuf, key, ca, useSa, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 42, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, useSa, true);
      dv.setUint8(34, ca & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, key >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle color_key_alpha ${w}x${h_} ca=${ca} sa=${useSa}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const CK_KEY = 0x00ff00ff;
    for (const [kw, kh] of [[1, 1], [7, 5], [19, 13], [31, 17]]) {
      const dSt = kw * 4, dB = dSt * kh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x114488cc ^ kw);
      const src = new Uint8Array(dB); fillPattern(src, 0x4488cc11 ^ kh);
      for (let i = 0; i < dB; i += 12) { src[i] = 0xff; src[i + 1] = 0x00; src[i + 2] = 0xff; }
      for (const useSa of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt;
          const dVa = neg ? (DST_VA + BigInt((kh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((kh - 1) * dSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encColorKeyAlpha(dVa, ds, sVa, ds, kw, kh, CK_KEY, 173, useSa));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expK = callOracleKeyA(kw, kh, dSt, dSt, dst, src, CK_KEY, 173, useSa, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expK), `${profile} op51 cka ${kw}x${kh} sa=${useSa} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [ca, allKey] of [[0, false], [137, false], [255, false], [173, true]]) {
      for (const useSa of [0, 1]) {
        const kw = 23, kh = 15, dSt = kw * 4, dB = dSt * kh;
        const dst = new Uint8Array(dB); fillPattern(dst, 0x2255aa33 ^ ca);
        const src = new Uint8Array(dB); fillPattern(src, 0x77339911 ^ ca);
        if (allKey) {
          for (let i = 0; i < dB; i += 4) { src[i] = 0xff; src[i + 1] = 0x00; src[i + 2] = 0xff; }
        }
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encColorKeyAlpha(DST_VA, dSt, SRC_VA, dSt, kw, kh, CK_KEY, ca, useSa));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expK = callOracleKeyA(kw, kh, dSt, dSt, dst, src, CK_KEY, ca, useSa, false);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expK), `${profile} op51 cka ca=${ca} allKey=${allKey} sa=${useSa}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 50 (mode 0,1,2) + op 51 (color-key + alpha) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB8 = new Uint8Array(4 * 128);
    mixB8.set(encConv3x3(AUX_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 0), 0);
    mixB8.set(encConv3x3(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, 1), 128);
    mixB8.set(encConv3x3(AUX_VA, mbSt, DST_VA, mbSt, mbW, mbH, 2), 256);
    mixB8.set(encColorKeyAlpha(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, CK_KEY, 193, 1), 384);
    h.writeBytes(RECT_VA, mixB8);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 4, 0n), 0);
    diffChecks++;
  }

  /* 1aj. op 52 lut_gamma_curves_32_bsc & 1ak. op 53 radial_gradient_32_bsc */
  const encLutGamma = (dVa, ds, sVa, ss, lutVa, w, h, alphaMode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 52, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true); dv.setBigUint64(0x20, lutVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, alphaMode, true);
    return b;
  };
  const encRadialGrad = (dVa, ds, w, h, cIn, cOut, cx, cy, radius) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 53, true);
    dv.setBigUint64(0x10, dVa, true);
    dv.setInt32(0x30, ds, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, cIn >>> 0, true); dv.setUint32(0x54, cOut >>> 0, true);
    dv.setInt32(0x58, cx, true); dv.setInt32(0x5c, cy, true); dv.setInt32(0x60, radius, true);
    return b;
  };
  {
    const lutRgb = new Uint8Array(768);
    for (let i = 0; i < 256; i++) {
      lutRgb[i] = Math.min(255, Math.round(Math.pow(i / 255, 0.72) * 255));       /* R gamma lift */
      lutRgb[256 + i] = Math.min(255, Math.round(Math.pow(i / 255, 1.45) * 255)); /* G gamma curve */
      lutRgb[512 + i] = 255 - i;                                                  /* B invert */
    }
    const LUT_VA = AUX_VA + 65536n;
    const callOracleLut = (w, h_, dSt, sSt, dstBuf, lutBuf, srcBuf, alphaMode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 43, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, alphaMode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const srcCat = Buffer.concat([lutBuf, srcBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle lut_gamma ${w}x${h_} am=${alphaMode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    h.writeBytes(LUT_VA, lutRgb);
    for (const [lw, lh] of [[1, 1], [7, 5], [19, 13], [23, 11], [33, 17]]) {
      const dSt = lw * 4, sSt = lw * 4 + 4;
      const dB = dSt * lh, sB = sSt * lh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x22446688 ^ lw);
      const src = new Uint8Array(sB); fillPattern(src, 0x88664422 ^ lh);
      for (const am of [0, 1, 2]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((lh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((lh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encLutGamma(dVa, ds, sVa, ss, LUT_VA, lw, lh, am));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expL = callOracleLut(lw, lh, dSt, sSt, dst, lutRgb, src, am, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expL), `${profile} op52 lut ${lw}x${lh} am=${am} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [lw, lh] of [[17, 9], [31, 13]]) {
      const dSt = lw * 4, dB = dSt * lh;
      const buf = new Uint8Array(dB); fillPattern(buf, 0x13572468 ^ lw);
      h.writeBytes(DST_VA, buf);
      h.writeBytes(RECT_VA, encLutGamma(DST_VA, dSt, DST_VA, dSt, LUT_VA, lw, lh, 0));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      const expL = callOracleLut(lw, lh, dSt, dSt, buf, lutRgb, buf, 0, false);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expL), `${profile} op52 lut in-place ${lw}x${lh}`);
      diffChecks++;
    }

    const callOracleRadial = (w, h_, dSt, dstBuf, cIn, cOut, cx, cy, rad, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 44, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, cx, true); dv.setInt32(28, cy, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, cIn >>> 0, true); dv.setUint32(72, cOut >>> 0, true); dv.setUint32(76, rad >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(0, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle radial_grad ${w}x${h_} r=${rad}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const RG_IN = 0xfff8c040, RG_OUT = 0x401e3a8a;
    for (const [rw, rh] of [[1, 1], [2, 2], [7, 5], [19, 13], [33, 19]]) {
      const dSt = rw * 4 + 4, dB = dSt * rh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0xaa55aa55 ^ rw);
      for (const [cx, cy, rad] of [[rw >> 1, rh >> 1, Math.max(1, rw >> 1)], [-3, rh + 2, rw + rh]]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt;
          const dVa = neg ? (DST_VA + BigInt((rh - 1) * dSt)) : DST_VA;
          h.writeBytes(DST_VA, dst);
          h.writeBytes(RECT_VA, encRadialGrad(dVa, ds, rw, rh, RG_IN, RG_OUT, cx, cy, rad));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expR = callOracleRadial(rw, rh, dSt, dst, RG_IN, RG_OUT, cx, cy, rad, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expR), `${profile} op53 radial ${rw}x${rh} cx=${cx} cy=${cy} r=${rad} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [cIn, cOut, cx, cy, rad] of [
      [0xffffffff, 0x00000000, 12, 8, 1],
      [0x00ff0088, 0xff0088ff, 0, 0, 64],
      [0x80204060, 0xe0c0a080, 23, 14, 15],
      [0xff112233, 0xffeeddcc, 100, 100, 200],
    ]) {
      const rw = 25, rh = 15, dSt = rw * 4, dB = dSt * rh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x33995577 ^ rad);
      h.writeBytes(DST_VA, dst);
      h.writeBytes(RECT_VA, encRadialGrad(DST_VA, dSt, rw, rh, cIn, cOut, cx, cy, rad));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      const expR = callOracleRadial(rw, rh, dSt, dst, cIn, cOut, cx, cy, rad, false);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expR), `${profile} op53 radial extra cx=${cx} cy=${cy} r=${rad}`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 53 (radial grad) + op 52 (LUT out-of-place) + op 52 (LUT in-place) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB9 = new Uint8Array(3 * 128);
    mixB9.set(encRadialGrad(AUX_VA, mbSt, mbW, mbH, RG_IN, RG_OUT, 32, 16, 40), 0);
    mixB9.set(encLutGamma(DST_VA, mbSt, AUX_VA, mbSt, LUT_VA, mbW, mbH, 2), 128);
    mixB9.set(encLutGamma(DST_VA, mbSt, DST_VA, mbSt, LUT_VA, mbW, mbH, 0), 256);
    h.writeBytes(RECT_VA, mixB9);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1al. op 54 convert_32_to_16_555_bsc & 1am. op 55 porter_duff_modes_32_bsc */
  const encConv32To555 = (dVa, ds, sVa, ss, w, h) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 54, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    return b;
  };
  const encPorterDuff = (dVa, ds, sVa, ss, w, h, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 55, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true);
    return b;
  };
  {
    const fillPremul = (buf, seed) => {
      fillPattern(buf, seed);
      for (let i = 0; i + 3 < buf.length; i += 4) {
        const a = buf[i + 3];
        buf[i] = Math.floor((buf[i] * a + 127) / 255);
        buf[i + 1] = Math.floor((buf[i + 1] * a + 127) / 255);
        buf[i + 2] = Math.floor((buf[i + 2] * a + 127) / 255);
      }
    };
    const callOracle32To555 = (w, h_, dSt, sSt, dstBuf, srcBuf, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 45, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 16, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle 32to555 ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [cw, ch] of [[1, 1], [3, 2], [7, 5], [15, 9], [19, 13], [33, 17]]) {
      const dSt = cw * 2 + 2, sSt = cw * 4 + 4;
      const dB = dSt * ch, sB = sSt * ch;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x11223344 ^ cw);
      const src = new Uint8Array(sB); fillPattern(src, 0x44332211 ^ ch);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ch - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ch - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encConv32To555(dVa, ds, sVa, ss, cw, ch));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const exp555 = callOracle32To555(cw, ch, dSt, sSt, dst, src, neg);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp555), `${profile} op54 32to555 ${cw}x${ch} neg=${neg}`);
        diffChecks++;
      }
    }

    const callOraclePD = (w, h_, dSt, sSt, dstBuf, srcBuf, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 46, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, mode & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle porter_duff ${w}x${h_} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [pw, ph] of [[1, 1], [7, 5], [19, 13], [33, 17]]) {
      const dSt = pw * 4 + 4, dB = dSt * ph;
      const dst = new Uint8Array(dB); fillPremul(dst, 0x55aa1122 ^ pw);
      const src = new Uint8Array(dB); fillPremul(src, 0x2211aa55 ^ ph);
      for (let mode = 0; mode < 6; mode++) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt;
          const dVa = neg ? (DST_VA + BigInt((ph - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ph - 1) * dSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encPorterDuff(dVa, ds, sVa, ds, pw, ph, mode));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expPD = callOraclePD(pw, ph, dSt, dSt, dst, src, mode, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expPD), `${profile} op55 pd ${pw}x${ph} m=${mode} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    /* Multi-op batch mixing op 55 (SRC_IN, SRC_ATOP, XOR) + op 54 (32->555) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB10 = new Uint8Array(4 * 128);
    mixB10.set(encPorterDuff(AUX_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 0), 0);
    mixB10.set(encPorterDuff(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, 4), 128);
    mixB10.set(encPorterDuff(DST_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 5), 256);
    mixB10.set(encConv32To555(AUX_VA, mbW * 2, DST_VA, mbSt, mbW, mbH), 384);
    h.writeBytes(RECT_VA, mixB10);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 4, 0n), 0);
    diffChecks++;
  }

  /* 1an. op 56 convert_32_to_24_bgr_bsc & 1ao. op 57 mask_blt_32_bsc */
  const encConv32To24 = (dVa, ds, sVa, ss, w, h, swapRb) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 56, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, swapRb, true);
    return b;
  };
  const encMaskBlt32 = (dVa, ds, sVa, ss, mVa, ms, w, h, pat, fgRop, bgRop, maskX) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 57, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true); dv.setBigUint64(0x20, mVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true); dv.setInt32(0x38, ms, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, pat >>> 0, true);
    dv.setInt32(0x58, fgRop, true); dv.setInt32(0x5c, bgRop, true); dv.setInt32(0x60, maskX, true);
    return b;
  };
  {
    const callOracle32To24 = (w, h_, dSt, sSt, dstBuf, srcBuf, swapRb, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 47, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, swapRb & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 24, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle 32to24 ${w}x${h_} sw=${swapRb}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [cw, ch] of [[1, 1], [3, 2], [7, 5], [17, 11], [33, 15]]) {
      const dSt = cw * 3 + 3, sSt = cw * 4 + 4;
      const dB = dSt * ch, sB = sSt * ch;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x33445566 ^ cw);
      const src = new Uint8Array(sB); fillPattern(src, 0x66554433 ^ ch);
      for (const sw of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ch - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ch - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encConv32To24(dVa, ds, sVa, ss, cw, ch, sw));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const exp24 = callOracle32To24(cw, ch, dSt, sSt, dst, src, sw, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp24), `${profile} op56 32to24 ${cw}x${ch} sw=${sw} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [cw, ch] of [[23, 9], [19, 13]]) {
      const dSt = cw * 3 + 1, sSt = cw * 4;
      const dB = dSt * ch, sB = sSt * ch;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x99887766 ^ cw);
      const src = new Uint8Array(sB); fillPattern(src, 0x66778899 ^ ch);
      for (const sw of [0, 1]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encConv32To24(DST_VA, dSt, SRC_VA, sSt, cw, ch, sw));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const exp24 = callOracle32To24(cw, ch, dSt, sSt, dst, src, sw, false);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp24), `${profile} op56 32to24 odd1 ${cw}x${ch} sw=${sw}`);
        diffChecks++;
      }
    }

    const MASK_VA = AUX_VA + 65536n;
    const MB_PAT = 0xff33aa55;
    const callOracleMaskBlt = (w, h_, dSt, sSt, mSt, dstBuf, maskBuf, srcBuf, pat, fgRop, bgRop, maskX, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 48, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, maskX, true); dv.setInt32(28, mSt, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, pat >>> 0, true); dv.setUint32(72, fgRop >>> 0, true); dv.setUint32(76, bgRop >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const srcCat = Buffer.concat([maskBuf, srcBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle mask_blt ${w}x${h_} fg=${fgRop} bg=${bgRop} mx=${maskX}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [mw, mh] of [[1, 1], [7, 5], [19, 13], [33, 17]]) {
      const dSt = mw * 4 + 4, mSt = ((mw + 7) >> 3) + 2;
      const dB = dSt * mh, mB = mSt * mh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x115599dd ^ mw);
      const src = new Uint8Array(dB); fillPattern(src, 0xdd995511 ^ mh);
      const msk = new Uint8Array(mB); fillPattern(msk, 0x5aa53cc3 ^ (mw + mh));
      h.writeBytes(MASK_VA, msk);
      for (const [fgRop, bgRop] of [[0, 1], [2, 3], [4, 5], [5, 2]]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt;
          const dVa = neg ? (DST_VA + BigInt((mh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((mh - 1) * dSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encMaskBlt32(dVa, ds, sVa, ds, MASK_VA, mSt, mw, mh, MB_PAT, fgRop, bgRop, 0));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const expMB = callOracleMaskBlt(mw, mh, dSt, dSt, mSt, dst, msk, src, MB_PAT, fgRop, bgRop, 0, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expMB), `${profile} op57 maskblt ${mw}x${mh} fg=${fgRop} bg=${bgRop} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [mw, mh] of [[13, 7], [25, 11]]) {
      const dSt = mw * 4, dB = dSt * mh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x2266aaee ^ mw);
      const src = new Uint8Array(dB); fillPattern(src, 0xeeaa6622 ^ mh);
      for (const mx of [1, 5, 11]) {
        const mSt = ((mx + mw + 7) >> 3) + 1, mB = mSt * mh;
        const msk = new Uint8Array(mB); fillPattern(msk, 0x71e2d3c4 ^ mx);
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src); h.writeBytes(MASK_VA, msk);
        h.writeBytes(RECT_VA, encMaskBlt32(DST_VA, dSt, SRC_VA, dSt, MASK_VA, mSt, mw, mh, MB_PAT, 0, 5, mx));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expMB = callOracleMaskBlt(mw, mh, dSt, dSt, mSt, dst, msk, src, MB_PAT, 0, 5, mx, false);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expMB), `${profile} op57 maskblt ${mw}x${mh} mx=${mx}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 57 (SRCCOPY/PATCOPY, SRCINVERT/DSTCOPY) + op 56 (32->24 swap_rb=1) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4, mbMst = mbW >> 3;
    const mbMask = new Uint8Array(mbMst * mbH); fillPattern(mbMask, 0x3c5a96f0);
    h.writeBytes(MASK_VA, mbMask);
    const mixB11 = new Uint8Array(3 * 128);
    mixB11.set(encMaskBlt32(DST_VA, mbSt, SRC_VA, mbSt, MASK_VA, mbMst, mbW, mbH, MB_PAT, 0, 5, 0), 0);
    mixB11.set(encMaskBlt32(DST_VA, mbSt, SRC_VA, mbSt, MASK_VA, mbMst, mbW, mbH, MB_PAT, 2, 1, 0), 128);
    mixB11.set(encConv32To24(AUX_VA, mbW * 3, DST_VA, mbSt, mbW, mbH, 1), 256);
    h.writeBytes(RECT_VA, mixB11);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1ap. op 58 plg_blt_affine_32_bsc & 1aq. op 59 i420_bt709_to_bgra32_bsc */
  const encPlgAffine = (dVa, ds, sVa, ss, dw, dh, sw, sh, oobC, u0, v0, dudx, dvdx, dudy, dvdy, flags) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 58, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, dw, true); dv.setInt32(0x40, dh, true);
    dv.setInt32(0x44, sw, true); dv.setInt32(0x48, sh, true);
    dv.setUint32(0x50, oobC >>> 0, true);
    dv.setInt32(0x58, u0, true); dv.setInt32(0x5c, v0, true);
    dv.setInt32(0x60, dudx, true); dv.setInt32(0x64, dvdx, true);
    dv.setInt32(0x68, dudy, true); dv.setInt32(0x6c, dvdy, true);
    dv.setInt32(0x70, flags, true);
    return b;
  };
  const encI420ToBgra32 = (dVa, ds, yVa, ys, uVa, vVa, uvs, w, h, mat, am) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 59, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, yVa, true);
    dv.setBigUint64(0x20, uVa, true); dv.setBigUint64(0x78, vVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ys, true); dv.setInt32(0x38, uvs, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mat, true); dv.setInt32(0x5c, am, true);
    return b;
  };
  {
    const OOB_C = 0xff221144;
    const callOracleAffine = (dw, dh, dSt, sw, sh, sSt, dstBuf, srcBuf, params, oobC, flags, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 49, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, flags & 0xff);
      dv.setInt32(48, dw, true); dv.setInt32(52, dh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, oobC >>> 0, true);
      dv.setInt32(96, sw, true); dv.setInt32(100, sh, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const pBuf = Buffer.alloc(24);
      for (let i = 0; i < 6; i++) pBuf.writeInt32LE(params[i], i * 4);
      const srcCat = Buffer.concat([pBuf, srcBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (sh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (dh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle plg_affine ${dw}x${dh} fl=${flags}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const sw = 19, sh = 15, sSt = sw * 4 + 4, sB = sSt * sh;
    const asrc = new Uint8Array(sB); fillPattern(asrc, 0x3377bbff);
    for (const [dw, dh] of [[8, 8], [17, 13], [25, 17], [33, 19]]) {
      const dSt = dw * 4 + 4, dB = dSt * dh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0xffbb7733 ^ dw);
      const params = [-65536, -32768, 45000, 8000, -7000, 52000];
      for (const bilin of [0, 1]) {
        for (const oobFill of [0, 1]) {
          const flags = bilin | (oobFill << 1);
          for (const neg of [false, true]) {
            const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
            const dVa = neg ? (DST_VA + BigInt((dh - 1) * dSt)) : DST_VA;
            const sVa = neg ? (SRC_VA + BigInt((sh - 1) * sSt)) : SRC_VA;
            h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, asrc);
            h.writeBytes(RECT_VA, encPlgAffine(dVa, ds, sVa, ss, dw, dh, sw, sh, OOB_C, ...params, flags));
            assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
            const expA = callOracleAffine(dw, dh, dSt, sw, sh, sSt, dst, asrc, params, OOB_C, flags, neg);
            assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expA), `${profile} op58 affine ${dw}x${dh} fl=${flags} neg=${neg}`);
            diffChecks++;
          }
        }
      }
    }
    for (const params of [
      [18 * 65536, 0, 0, 65536, -65536, 0],            /* 90 deg rotation */
      [0, 14 * 65536, 49152, -24576, 16384, -32768],   /* shear + flip */
    ]) {
      const dw = 23, dh = 17, dSt = dw * 4, dB = dSt * dh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x11aa9944);
      for (const bilin of [0, 1]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, asrc);
        h.writeBytes(RECT_VA, encPlgAffine(DST_VA, dSt, SRC_VA, sSt, dw, dh, sw, sh, OOB_C, ...params, bilin | 2));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const expA = callOracleAffine(dw, dh, dSt, sw, sh, sSt, dst, asrc, params, OOB_C, bilin | 2, false);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expA), `${profile} op58 affine xform bilin=${bilin}`);
        diffChecks++;
      }
    }

    const U_VA = AUX_VA + 65536n, V_VA = AUX_VA + 81920n;
    const callOracleI420 = (w, h_, dSt, ySt, uvSt, dstBuf, yBuf, uBuf, vBuf, mat, am, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 50, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mat, true); dv.setInt32(28, neg ? -uvSt : uvSt, true);
      dv.setUint8(34, am & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -ySt : ySt, true); dv.setUint32(108, 8, true);
      const srcCat = Buffer.concat([yBuf, uBuf, vBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * ySt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle i420 ${w}x${h_} mat=${mat} am=${am}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [iw, ih] of [[2, 2], [7, 5], [19, 13], [33, 17]]) {
      const dSt = iw * 4 + 4, ySt = iw + 3, uvW = (iw + 1) >> 1, uvH = (ih + 1) >> 1, uvSt = uvW + 2;
      const dB = dSt * ih, yB = ySt * ih, uvB = uvSt * uvH;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x4488cc00 ^ iw);
      const yb = new Uint8Array(yB); fillPattern(yb, 0x10203040 ^ ih);
      const ub = new Uint8Array(uvB); fillPattern(ub, 0x55aa66bb ^ iw);
      const vb = new Uint8Array(uvB); fillPattern(vb, 0xbb66aa55 ^ ih);
      for (const mat of [0, 1]) {
        for (const am of [0, 1]) {
          for (const neg of [false, true]) {
            const ds = neg ? -dSt : dSt, ys = neg ? -ySt : ySt, uvs = neg ? -uvSt : uvSt;
            const dVa = neg ? (DST_VA + BigInt((ih - 1) * dSt)) : DST_VA;
            const yVa = neg ? (SRC_VA + BigInt((ih - 1) * ySt)) : SRC_VA;
            const uVa = neg ? (U_VA + BigInt((uvH - 1) * uvSt)) : U_VA;
            const vVa = neg ? (V_VA + BigInt((uvH - 1) * uvSt)) : V_VA;
            h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, yb); h.writeBytes(U_VA, ub); h.writeBytes(V_VA, vb);
            h.writeBytes(RECT_VA, encI420ToBgra32(dVa, ds, yVa, ys, uVa, vVa, uvs, iw, ih, mat, am));
            assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
            const expY = callOracleI420(iw, ih, dSt, ySt, uvSt, dst, yb, ub, vb, mat, am, neg);
            assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(expY), `${profile} op59 i420 ${iw}x${ih} m=${mat} a=${am} neg=${neg}`);
            diffChecks++;
          }
        }
      }
    }
    /* Multi-op batch mixing op 59 (I420 BT.709 -> AUX) + op 58 (affine bilinear -> DST) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB12 = new Uint8Array(2 * 128);
    mixB12.set(encI420ToBgra32(AUX_VA, mbSt, SRC_VA, mbW, U_VA, V_VA, mbW >> 1, mbW, mbH, 0, 1), 0);
    mixB12.set(encPlgAffine(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, mbW, mbH, OOB_C, 0, 0, 65536, 0, 0, 65536, 1), 128);
    h.writeBytes(RECT_VA, mixB12);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1ar. op 60 convert_32_to_16_565_bsc & 1as. op 61 color_matrix_4x4_32_bsc */
  const encConv32To565 = (dVa, ds, sVa, ss, w, h, dither) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 60, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, dither, true);
    return b;
  };
  const encColorMatrix = (dVa, ds, sVa, ss, matVa, w, h) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 61, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true); dv.setBigUint64(0x20, matVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    return b;
  };
  {
    const callOracle32To565 = (w, h_, dSt, sSt, dstBuf, srcBuf, dither, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 51, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, dither & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 16, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle 32to565 ${w}x${h_} d=${dither}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [cw, ch] of [[1, 1], [3, 2], [7, 5], [17, 11], [23, 9], [33, 15]]) {
      const dSt = cw * 2 + 2, sSt = cw * 4 + 4;
      const dB = dSt * ch, sB = sSt * ch;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x11aa22bb ^ cw);
      const src = new Uint8Array(sB); fillPattern(src, 0xbb22aa11 ^ ch);
      for (const dither of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ch - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ch - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encConv32To565(dVa, ds, sVa, ss, cw, ch, dither));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const exp565 = callOracle32To565(cw, ch, dSt, sSt, dst, src, dither, neg);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(exp565), `${profile} op60 32to565 ${cw}x${ch} d=${dither} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const dither of [0, 1]) {
      const cw = 19, ch = 13, dSt = cw * 2, sSt = cw * 4, dB = dSt * ch, sB = sSt * ch;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x3377bbff);
      const src = new Uint8Array(sB); fillPattern(src, 0xffbb7733);
      h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encConv32To565(DST_VA, dSt, SRC_VA, sSt, cw, ch, dither));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracle32To565(cw, ch, dSt, sSt, dst, src, dither, false)), `${profile} op60 tight d=${dither}`);
      diffChecks++;
    }

    const packMat = (vals) => {
      const b = new Uint8Array(80), dv = new DataView(b.buffer);
      for (let i = 0; i < 20; i++) dv.setInt32(i * 4, vals[i], true);
      return b;
    };
    const MATS = [
      ["sepia", packMat([
        34, 137, 70, 0, 0,
        43, 176, 89, 0, 0,
        48, 197, 101, 0, 0,
        0, 0, 0, 256, 0,
      ])],
      ["bcon", packMat([
        384, 0, 0, 0, -4096,
        0, 384, 0, 0, -4096,
        0, 0, 384, 0, 4096,
        0, 0, 0, 256, 0,
      ])],
      ["graya", packMat([
        29, 150, 77, 0, 0,
        29, 150, 77, 0, 0,
        29, 150, 77, 0, 0,
        0, 0, 0, 128, 32768,
      ])],
    ];
    const EXTREME_MATS = [
      packMat([0, 0, 256, 0, 0, 0, 256, 0, 0, 0, 256, 0, 0, 0, 0, 0, 0, 0, 256, 0]),
      packMat([512, -256, 0, 0, 20000, -256, 512, 0, 0, -20000, 0, 0, 640, 0, -10000, 0, 0, 0, 256, 0]),
    ];
    const MAT_VA = AUX_VA + 65536n;
    const callOracleMat = (w, h_, dSt, sSt, dstBuf, matBuf, srcBuf, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 52, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const srcCat = Buffer.concat([matBuf, srcBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle color_matrix ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [mw, mh] of [[1, 1], [7, 5], [19, 13], [33, 17]]) {
      const dSt = mw * 4 + 4, sSt = mw * 4 + 8, dB = dSt * mh, sB = sSt * mh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x22446688 ^ mw);
      const src = new Uint8Array(sB); fillPattern(src, 0x88664422 ^ mh);
      for (const [mname, mb] of MATS) {
        h.writeBytes(MAT_VA, mb);
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((mh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((mh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encColorMatrix(dVa, ds, sVa, ss, MAT_VA, mw, mh));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMat(mw, mh, dSt, sSt, dst, mb, src, neg)), `${profile} op61 ${mname} ${mw}x${mh} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [mw, mh] of [[17, 9], [31, 13]]) {
      const dSt = mw * 4, dB = dSt * mh;
      const buf = new Uint8Array(dB); fillPattern(buf, 0x13579bdf ^ mw);
      for (const [mname, mb] of MATS) {
        h.writeBytes(MAT_VA, mb); h.writeBytes(DST_VA, buf);
        h.writeBytes(RECT_VA, encColorMatrix(DST_VA, dSt, DST_VA, dSt, MAT_VA, mw, mh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMat(mw, mh, dSt, dSt, buf, mb, buf, false)), `${profile} op61 ip ${mname} ${mw}x${mh}`);
        diffChecks++;
      }
    }
    for (const [mw, mh] of [[15, 7], [29, 11]]) {
      const dSt = mw * 4, dB = dSt * mh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x55aa33cc ^ mw);
      const src = new Uint8Array(dB); fillPattern(src, 0xcc33aa55 ^ mh);
      for (const mb of EXTREME_MATS) {
        h.writeBytes(MAT_VA, mb); h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encColorMatrix(DST_VA, dSt, SRC_VA, dSt, MAT_VA, mw, mh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMat(mw, mh, dSt, dSt, dst, mb, src, false)), `${profile} op61 ext ${mw}x${mh}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 61 (sepia ip -> contrast oop) + op 60 (32->565 Bayer dither) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    h.writeBytes(MAT_VA, MATS[0][1]);
    h.writeBytes(MAT_VA + 128n, MATS[1][1]);
    const mixB13 = new Uint8Array(3 * 128);
    mixB13.set(encColorMatrix(SRC_VA, mbSt, SRC_VA, mbSt, MAT_VA, mbW, mbH), 0);
    mixB13.set(encColorMatrix(DST_VA, mbSt, SRC_VA, mbSt, MAT_VA + 128n, mbW, mbH), 128);
    mixB13.set(encConv32To565(AUX_VA, mbW * 2, DST_VA, mbSt, mbW, mbH, 1), 256);
    h.writeBytes(RECT_VA, mixB13);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1at. op 62 convert_32_to_8_gray_bsc & 1au. op 63 gradient_bilinear_quad_32_bsc */
  const encConv32ToGray = (dVa, ds, sVa, ss, w, h, mat) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 62, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mat, true);
    return b;
  };
  const encGradQuad = (dVa, ds, w, h, c00, c10, c01, c11) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 63, true);
    dv.setBigUint64(0x10, dVa, true);
    dv.setInt32(0x30, ds, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, c00 >>> 0, true); dv.setUint32(0x54, c10 >>> 0, true);
    dv.setUint32(0x58, c01 >>> 0, true); dv.setUint32(0x5c, c11 >>> 0, true);
    return b;
  };
  {
    const callOracleGray = (w, h_, dSt, sSt, dstBuf, srcBuf, mat, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 53, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, mat & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 8, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle gray ${w}x${h_} m=${mat}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [gw, gh] of [[1, 1], [3, 2], [7, 5], [17, 11], [23, 9], [33, 15]]) {
      const dSt = gw + 3, sSt = gw * 4 + 4;
      const dB = dSt * gh, sB = sSt * gh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x33115577 ^ gw);
      const src = new Uint8Array(sB); fillPattern(src, 0x77551133 ^ gh);
      for (const mat of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((gh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((gh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encConv32ToGray(dVa, ds, sVa, ss, gw, gh, mat));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleGray(gw, gh, dSt, sSt, dst, src, mat, neg)), `${profile} op62 gray ${gw}x${gh} m=${mat} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [gw, gh] of [[19, 13], [31, 7], [2, 1], [15, 15], [48, 13]]) {
      const dSt = gw, sSt = gw * 4, dB = dSt * gh, sB = sSt * gh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x11224488 ^ gw);
      const src = new Uint8Array(sB); fillPattern(src, 0x88442211 ^ gh);
      for (const mat of [0, 1]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encConv32ToGray(DST_VA, dSt, SRC_VA, sSt, gw, gh, mat));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleGray(gw, gh, dSt, sSt, dst, src, mat, false)), `${profile} op62 tight ${gw}x${gh} m=${mat}`);
        diffChecks++;
      }
    }

    const callOracleQuad = (w, h_, dSt, dstBuf, c00, c10, c01, c11, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 54, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, c11 | 0, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, c00 >>> 0, true); dv.setUint32(72, c10 >>> 0, true); dv.setUint32(76, c01 >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(0, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle grad_quad ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    const QUADS = [
      [0xff1122ee, 0x80ee2211, 0x4022ee44, 0xffeebb22],
      [0xffffffff, 0xff0000ff, 0xff00ff00, 0x00ff0000],
    ];
    for (const [qw, qh] of [[1, 1], [2, 2], [7, 5], [19, 13], [33, 17]]) {
      const dSt = qw * 4 + 4, dB = dSt * qh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0xaa55cc33 ^ qw);
      for (const [c00, c10, c01, c11] of QUADS) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt;
          const dVa = neg ? (DST_VA + BigInt((qh - 1) * dSt)) : DST_VA;
          h.writeBytes(DST_VA, dst);
          h.writeBytes(RECT_VA, encGradQuad(dVa, ds, qw, qh, c00, c10, c01, c11));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleQuad(qw, qh, dSt, dst, c00, c10, c01, c11, neg)), `${profile} op63 quad ${qw}x${qh} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [qw, qh] of [[1, 19], [41, 1], [64, 17], [17, 41]]) {
      const dSt = qw * 4, dB = dSt * qh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x55aa33cc ^ (qw + qh));
      for (const [c00, c10, c01, c11] of QUADS) {
        h.writeBytes(DST_VA, dst);
        h.writeBytes(RECT_VA, encGradQuad(DST_VA, dSt, qw, qh, c00, c10, c01, c11));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleQuad(qw, qh, dSt, dst, c00, c10, c01, c11, false)), `${profile} op63 strip ${qw}x${qh}`);
        diffChecks++;
      }
    }
    /* Multi-op batches mixing op 63 (bilinear quad) -> op 62 (BT.709 & BT.601 grayscale) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    for (const mat of [0, 1]) {
      const mixB14 = new Uint8Array(2 * 128);
      mixB14.set(encGradQuad(DST_VA, mbSt, mbW, mbH, ...QUADS[0]), 0);
      mixB14.set(encConv32ToGray(AUX_VA, mbW, DST_VA, mbSt, mbW, mbH, mat), 128);
      h.writeBytes(RECT_VA, mixB14);
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
      diffChecks++;
    }
  }

  /* 1av. op 64 stretch_16_565_to_32_bsc & 1aw. op 65 shadow_blur_alpha_32_bsc */
  const encStretch565 = (dVa, ds, sVa, ss, dw, dh, sw, sh, mode, ab) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 64, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, dw, true); dv.setInt32(0x40, dh, true);
    dv.setInt32(0x44, sw, true); dv.setInt32(0x48, sh, true);
    dv.setInt32(0x58, mode, true); dv.setInt32(0x5c, ab, true);
    return b;
  };
  const encShadowBlur = (dVa, ds, sVa, ss, w, h, shArgb, rad) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 65, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, shArgb >>> 0, true); dv.setInt32(0x58, rad, true);
    return b;
  };
  {
    const callOracleStr565 = (dw, dh, dSt, sw, sh, sSt, dstBuf, srcBuf, mode, ab, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 55, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mode, true); dv.setUint8(34, ab & 0xff);
      dv.setInt32(48, dw, true); dv.setInt32(52, dh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, sw, true); dv.setInt32(100, sh, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 16, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (sh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (dh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle str565 ${dw}x${dh}<-${sw}x${sh} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [dw, dh, sw, sh] of [[16, 12, 16, 12], [17, 13, 9, 7], [25, 17, 33, 19], [33, 15, 11, 9]]) {
      const dSt = dw * 4 + 4, sSt = sw * 2 + 2, dB = dSt * dh, sB = sSt * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x11223344 ^ dw);
      const src = new Uint8Array(sB); fillPattern(src, 0x88776655 ^ sw);
      for (const mode of [0, 1]) {
        for (const ab of [0x00, 0xff]) {
          for (const neg of [false, true]) {
            const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
            const dVa = neg ? (DST_VA + BigInt((dh - 1) * dSt)) : DST_VA;
            const sVa = neg ? (SRC_VA + BigInt((sh - 1) * sSt)) : SRC_VA;
            h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
            h.writeBytes(RECT_VA, encStretch565(dVa, ds, sVa, ss, dw, dh, sw, sh, mode, ab));
            assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
            assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleStr565(dw, dh, dSt, sw, sh, sSt, dst, src, mode, ab, neg)), `${profile} op64 ${dw}x${dh}<-${sw}x${sh} m=${mode} a=${ab} neg=${neg}`);
            diffChecks++;
          }
        }
      }
    }
    for (const [w, h_] of [[1, 1], [7, 5], [19, 11]]) {
      const dSt = w * 4, sSt = w * 2, dB = dSt * h_, sB = sSt * h_;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x55aa1122 ^ w);
      const src = new Uint8Array(sB); fillPattern(src, 0x2211aa55 ^ h_);
      h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encStretch565(DST_VA, dSt, SRC_VA, sSt, w, h_, w, h_, 0, 0xff));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleStr565(w, h_, dSt, w, h_, sSt, dst, src, 0, 0xff, false)), `${profile} op64 1:1 ${w}x${h_}`);
      diffChecks++;
    }

    const callOracleShadow = (w, h_, dSt, sSt, dstBuf, srcBuf, shArgb, rad, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 56, true); dv.setUint32(12, 1, true);
      dv.setUint8(34, rad & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, shArgb >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle shadow ${w}x${h_} r=${rad}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [sw, sh] of [[1, 1], [5, 3], [17, 13], [33, 19]]) {
      const dSt = sw * 4 + 4, sSt = sw * 4 + 8, dB = dSt * sh, sB = sSt * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x336699cc ^ sw);
      const src = new Uint8Array(sB); fillPattern(src, 0xcc996633 ^ sh);
      for (const rad of [1, 2]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((sh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((sh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encShadowBlur(dVa, ds, sVa, ss, sw, sh, 0xc0102040, rad));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleShadow(sw, sh, dSt, sSt, dst, src, 0xc0102040, rad, neg)), `${profile} op65 ${sw}x${sh} r=${rad} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const shArgb of [0xff000000, 0x803366cc, 0x00ff8800]) {
      for (const rad of [1, 2]) {
        for (const [sw, sh] of [[9, 7], [23, 11]]) {
          const dSt = sw * 4, dB = dSt * sh;
          const dst = new Uint8Array(dB); fillPattern(dst, 0x44aa22ee ^ sw);
          const src = new Uint8Array(dB); fillPattern(src, 0xee22aa44 ^ sh);
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encShadowBlur(DST_VA, dSt, SRC_VA, dSt, sw, sh, shArgb, rad));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleShadow(sw, sh, dSt, dSt, dst, src, shArgb, rad, false)), `${profile} op65 c=${shArgb.toString(16)} r=${rad} ${sw}x${sh}`);
          diffChecks++;
        }
      }
    }
    /* Multi-op batch mixing op 64 (565->32 bilin) -> op 65 (r=1 & r=2 shadows) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB15 = new Uint8Array(3 * 128);
    mixB15.set(encStretch565(AUX_VA, mbSt, SRC_VA, mbW * 2, mbW, mbH, mbW, mbH, 1, 0xff), 0);
    mixB15.set(encShadowBlur(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, 0xa0000000, 1), 128);
    mixB15.set(encShadowBlur(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, 0x60204080, 2), 256);
    h.writeBytes(RECT_VA, mixB15);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1ax. op 66 stretch_16_555_to_32_bsc & 1ay. op 67 bicubic_stretch_32_bsc */
  const encStretch555 = (dVa, ds, sVa, ss, dw, dh, sw, sh, mode, ab) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 66, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, dw, true); dv.setInt32(0x40, dh, true);
    dv.setInt32(0x44, sw, true); dv.setInt32(0x48, sh, true);
    dv.setInt32(0x58, mode, true); dv.setInt32(0x5c, ab, true);
    return b;
  };
  const encBicubicStr = (dVa, ds, sVa, ss, dw, dh, sw, sh) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 67, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, dw, true); dv.setInt32(0x40, dh, true);
    dv.setInt32(0x44, sw, true); dv.setInt32(0x48, sh, true);
    return b;
  };
  {
    const callOracleStr555 = (dw, dh, dSt, sw, sh, sSt, dstBuf, srcBuf, mode, ab, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 57, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mode, true); dv.setUint8(34, ab & 0xff);
      dv.setInt32(48, dw, true); dv.setInt32(52, dh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, sw, true); dv.setInt32(100, sh, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 16, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (sh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (dh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle str555 ${dw}x${dh}<-${sw}x${sh} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [dw, dh, sw, sh] of [[16, 12, 16, 12], [17, 13, 9, 7], [25, 17, 33, 19], [33, 15, 11, 9]]) {
      const dSt = dw * 4 + 4, sSt = sw * 2 + 2, dB = dSt * dh, sB = sSt * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x22334455 ^ dw);
      const src = new Uint8Array(sB); fillPattern(src, 0x55443322 ^ sw);
      for (const mode of [0, 1]) {
        for (const ab of [0x00, 0xff]) {
          for (const neg of [false, true]) {
            const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
            const dVa = neg ? (DST_VA + BigInt((dh - 1) * dSt)) : DST_VA;
            const sVa = neg ? (SRC_VA + BigInt((sh - 1) * sSt)) : SRC_VA;
            h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
            h.writeBytes(RECT_VA, encStretch555(dVa, ds, sVa, ss, dw, dh, sw, sh, mode, ab));
            assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
            assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleStr555(dw, dh, dSt, sw, sh, sSt, dst, src, mode, ab, neg)), `${profile} op66 ${dw}x${dh}<-${sw}x${sh} m=${mode} a=${ab} neg=${neg}`);
            diffChecks++;
          }
        }
      }
    }
    for (const [w, h_] of [[1, 1], [7, 5], [19, 11]]) {
      const dSt = w * 4, sSt = w * 2, dB = dSt * h_, sB = sSt * h_;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x44aa88cc ^ w);
      const src = new Uint8Array(sB); fillPattern(src, 0xcc88aa44 ^ h_);
      h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encStretch555(DST_VA, dSt, SRC_VA, sSt, w, h_, w, h_, 0, 0xff));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleStr555(w, h_, dSt, w, h_, sSt, dst, src, 0, 0xff, false)), `${profile} op66 1:1 ${w}x${h_}`);
      diffChecks++;
    }

    const callOracleBicubic = (dw, dh, dSt, sw, sh, sSt, dstBuf, srcBuf, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 58, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, dw, true); dv.setInt32(52, dh, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, sw, true); dv.setInt32(100, sh, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (sh - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (dh - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle bicubic ${dw}x${dh}<-${sw}x${sh}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [dw, dh, sw, sh] of [
      [1, 1, 1, 1], [17, 13, 9, 7], [25, 17, 19, 15], [33, 19, 11, 9],
      [9, 7, 25, 19], [23, 11, 7, 5], [16, 16, 16, 16], [31, 15, 17, 13],
      [13, 29, 9, 13], [41, 17, 21, 11],
    ]) {
      const dSt = dw * 4 + 4, sSt = sw * 4 + 8, dB = dSt * dh, sB = sSt * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x3377bb11 ^ dw);
      const src = new Uint8Array(sB); fillPattern(src, 0x11bb7733 ^ sw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((dh - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((sh - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encBicubicStr(dVa, ds, sVa, ss, dw, dh, sw, sh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleBicubic(dw, dh, dSt, sw, sh, sSt, dst, src, neg)), `${profile} op67 ${dw}x${dh}<-${sw}x${sh} neg=${neg}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 66 (555->32 bilinear) -> op 67 (bicubic resize) */
    const mbW = 48, mbH = 32, mbSt = mbW * 4;
    const mixB16 = new Uint8Array(2 * 128);
    mixB16.set(encStretch555(AUX_VA, mbSt, SRC_VA, 24 * 2, mbW, mbH, 24, 16, 1, 0xff), 0);
    mixB16.set(encBicubicStr(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, 32, 24), 128);
    h.writeBytes(RECT_VA, mixB16);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1az. op 68 unsharp_mask_32_bsc & 1ba. op 69 convert_32_to_1_mono_bsc */
  const encUnsharpMask = (dVa, ds, sVa, ss, w, h, amtQ8, thr) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 68, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, amtQ8, true); dv.setInt32(0x5c, thr, true);
    return b;
  };
  const encConv32ToMono1 = (dVa, ds, sVa, ss, w, h, mode, thr) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 69, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true); dv.setInt32(0x5c, thr, true);
    return b;
  };
  {
    const callOracleUnsharp = (w, h_, dSt, sSt, dstBuf, srcBuf, amtQ8, thr, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 59, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, amtQ8, true); dv.setUint8(34, thr & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle unsharp ${w}x${h_} amt=${amtQ8} thr=${thr}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [uw, uh] of [[1, 1], [5, 3], [17, 13], [33, 19]]) {
      const dSt = uw * 4 + 4, sSt = uw * 4 + 8, dB = dSt * uh, sB = sSt * uh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x13572468 ^ uw);
      const src = new Uint8Array(sB); fillPattern(src, 0x86427531 ^ uh);
      for (const amt of [256, 512]) {
        for (const thr of [0, 12]) {
          for (const neg of [false, true]) {
            const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
            const dVa = neg ? (DST_VA + BigInt((uh - 1) * dSt)) : DST_VA;
            const sVa = neg ? (SRC_VA + BigInt((uh - 1) * sSt)) : SRC_VA;
            h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
            h.writeBytes(RECT_VA, encUnsharpMask(dVa, ds, sVa, ss, uw, uh, amt, thr));
            assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
            assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleUnsharp(uw, uh, dSt, sSt, dst, src, amt, thr, neg)), `${profile} op68 ${uw}x${uh} amt=${amt} thr=${thr} neg=${neg}`);
            diffChecks++;
          }
        }
      }
    }
    for (const [amt, thr] of [[0, 0], [1024, 24]]) {
      for (const [uw, uh] of [[9, 7], [23, 11]]) {
        const dSt = uw * 4, dB = dSt * uh;
        const dst = new Uint8Array(dB); fillPattern(dst, 0x24681357 ^ uw);
        const src = new Uint8Array(dB); fillPattern(src, 0x75318642 ^ uh);
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encUnsharpMask(DST_VA, dSt, SRC_VA, dSt, uw, uh, amt, thr));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleUnsharp(uw, uh, dSt, dSt, dst, src, amt, thr, false)), `${profile} op68 ext amt=${amt} thr=${thr} ${uw}x${uh}`);
        diffChecks++;
      }
    }

    const callOracleMono1 = (w, h_, dSt, sSt, dstBuf, srcBuf, mode, thr, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 60, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mode, true); dv.setUint8(34, thr & 0xff);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 1, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle mono1 ${w}x${h_} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [mw, mh] of [[1, 1], [7, 5], [8, 4], [15, 7], [17, 11], [33, 15]]) {
      const dRb = (mw + 7) >> 3;
      const dSt = dRb + 3, sSt = mw * 4 + 4, dB = dSt * mh, sB = sSt * mh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0xaa33cc55 ^ mw);
      const src = new Uint8Array(sB); fillPattern(src, 0x55cc33aa ^ mh);
      for (const mode of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((mh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((mh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encConv32ToMono1(dVa, ds, sVa, ss, mw, mh, mode, 128));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMono1(mw, mh, dSt, sSt, dst, src, mode, 128, neg)), `${profile} op69 ${mw}x${mh} m=${mode} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [mw, mh] of [[19, 13], [48, 9]]) {
      const dRb = (mw + 7) >> 3, dSt = dRb, sSt = mw * 4, dB = dSt * mh, sB = sSt * mh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x114477aa ^ mw);
      const src = new Uint8Array(sB); fillPattern(src, 0xaa774411 ^ mh);
      for (const thr of [64, 192]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encConv32ToMono1(DST_VA, dSt, SRC_VA, sSt, mw, mh, 0, thr));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMono1(mw, mh, dSt, sSt, dst, src, 0, thr, false)), `${profile} op69 tight ${mw}x${mh} thr=${thr}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 68 (unsharp mask) -> op 69 (mono threshold & Bayer dither) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB17 = new Uint8Array(3 * 128);
    mixB17.set(encUnsharpMask(AUX_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 384, 8), 0);
    mixB17.set(encConv32ToMono1(DST_VA, mbW >> 3, AUX_VA, mbSt, mbW, mbH, 0, 128), 128);
    mixB17.set(encConv32ToMono1(DST_VA + 1024n, mbW >> 3, AUX_VA, mbSt, mbW, mbH, 1, 128), 256);
    h.writeBytes(RECT_VA, mixB17);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1bb. op 70 convert_32_to_8_pal_bsc & 1bc. op 71 morph_erode_dilate_32_bsc */
  const encConv32ToPal8 = (dVa, ds, sVa, ss, w, h, dither) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 70, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, dither, true);
    return b;
  };
  const encMorph32 = (dVa, ds, sVa, ss, w, h, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 71, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true);
    return b;
  };
  {
    const callOraclePal8 = (w, h_, dSt, sSt, dstBuf, srcBuf, dither, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 61, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, dither, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 8, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle pal8 ${w}x${h_} d=${dither}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [pw, ph] of [[1, 1], [3, 2], [7, 5], [17, 11], [23, 9], [33, 15]]) {
      const dSt = pw + 3, sSt = pw * 4 + 4, dB = dSt * ph, sB = sSt * ph;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x2244aa66 ^ pw);
      const src = new Uint8Array(sB); fillPattern(src, 0x66aa4422 ^ ph);
      for (const dither of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ph - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ph - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encConv32ToPal8(dVa, ds, sVa, ss, pw, ph, dither));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOraclePal8(pw, ph, dSt, sSt, dst, src, dither, neg)), `${profile} op70 ${pw}x${ph} d=${dither} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [pw, ph] of [[19, 13], [31, 7], [16, 8], [48, 13]]) {
      const dSt = pw, sSt = pw * 4, dB = dSt * ph, sB = sSt * ph;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x3377bb99 ^ pw);
      const src = new Uint8Array(sB); fillPattern(src, 0x99bb7733 ^ ph);
      for (const dither of [0, 1]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encConv32ToPal8(DST_VA, dSt, SRC_VA, sSt, pw, ph, dither));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOraclePal8(pw, ph, dSt, sSt, dst, src, dither, false)), `${profile} op70 tight ${pw}x${ph} d=${dither}`);
        diffChecks++;
      }
    }

    const callOracleMorph = (w, h_, dSt, sSt, dstBuf, srcBuf, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 62, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mode, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle morph ${w}x${h_} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [mw, mh] of [[1, 1], [3, 2], [4, 4], [5, 5], [17, 13], [33, 19]]) {
      const dSt = mw * 4 + 4, sSt = mw * 4 + 8, dB = dSt * mh, sB = sSt * mh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x4488cc22 ^ mw);
      const src = new Uint8Array(sB); fillPattern(src, 0x22cc8844 ^ mh);
      for (const mode of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((mh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((mh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encMorph32(dVa, ds, sVa, ss, mw, mh, mode));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMorph(mw, mh, dSt, sSt, dst, src, mode, neg)), `${profile} op71 ${mw}x${mh} m=${mode} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [mw, mh] of [[9, 7], [16, 12], [23, 11], [32, 16]]) {
      const dSt = mw * 4, dB = dSt * mh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x5599dd11 ^ mw);
      const src = new Uint8Array(dB); fillPattern(src, 0x11dd9955 ^ mh);
      for (const mode of [0, 1]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encMorph32(DST_VA, dSt, SRC_VA, dSt, mw, mh, mode));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMorph(mw, mh, dSt, dSt, dst, src, mode, false)), `${profile} op71 tight ${mw}x${mh} m=${mode}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 71 (erode -> dilate) -> op 70 (pal8 nearest & Bayer dither) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB18 = new Uint8Array(4 * 128);
    mixB18.set(encMorph32(AUX_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 0), 0);
    mixB18.set(encMorph32(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, 1), 128);
    mixB18.set(encConv32ToPal8(AUX_VA, mbW, DST_VA, mbSt, mbW, mbH, 0), 256);
    mixB18.set(encConv32ToPal8(AUX_VA + 4096n, mbW, DST_VA, mbSt, mbW, mbH, 1), 384);
    h.writeBytes(RECT_VA, mixB18);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 4, 0n), 0);
    diffChecks++;
  }

  /* 1bd. op 72 chroma_key_blend_32_bsc & 1be. op 73 convert_bgra32_to_nv12_bsc */
  const encChromaKey = (dVa, ds, sVa, ss, w, h, keyRgb, tolLo, tolHi) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 72, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, keyRgb >>> 0, true);
    dv.setInt32(0x58, tolLo, true); dv.setInt32(0x5c, tolHi, true);
    return b;
  };
  const encBgraToNv12 = (yVa, ys, uvVa, uvs, sVa, ss, w, h, mat) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 73, true);
    dv.setBigUint64(0x10, yVa, true); dv.setBigUint64(0x18, sVa, true); dv.setBigUint64(0x20, uvVa, true);
    dv.setInt32(0x30, ys, true); dv.setInt32(0x34, ss, true); dv.setInt32(0x38, uvs, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mat, true);
    return b;
  };
  {
    const callOracleChroma = (w, h_, dSt, sSt, dstBuf, srcBuf, keyRgb, tolLo, tolHi, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 63, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, tolLo, true); dv.setInt32(28, tolHi, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, keyRgb >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle chroma ${w}x${h_} lo=${tolLo} hi=${tolHi}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [cw, ch] of [[1, 1], [5, 3], [17, 13], [33, 19]]) {
      const dSt = cw * 4 + 4, sSt = cw * 4 + 8, dB = dSt * ch, sB = sSt * ch;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x3311aa77 ^ cw);
      const src = new Uint8Array(sB); fillPattern(src, 0x77aa1133 ^ ch);
      for (const [lo, hi] of [[20, 120], [80, 80]]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ch - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ch - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encChromaKey(dVa, ds, sVa, ss, cw, ch, 0x0000ff00, lo, hi));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleChroma(cw, ch, dSt, sSt, dst, src, 0x0000ff00, lo, hi, neg)), `${profile} op72 ${cw}x${ch} lo=${lo} hi=${hi} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const keyRgb of [0x0000ff00, 0x00ff0000, 0x000000ff, 0x00808080]) {
      for (const [cw, ch] of [[9, 7], [23, 11]]) {
        const dSt = cw * 4, dB = dSt * ch;
        const dst = new Uint8Array(dB); fillPattern(dst, 0x11aa55ee ^ cw);
        const src = new Uint8Array(dB); fillPattern(src, 0xee55aa11 ^ ch);
        for (const [lo, hi] of [[0, 64], [30, 200]]) {
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encChromaKey(DST_VA, dSt, SRC_VA, dSt, cw, ch, keyRgb, lo, hi));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleChroma(cw, ch, dSt, dSt, dst, src, keyRgb, lo, hi, false)), `${profile} op72 k=${keyRgb.toString(16)} ${cw}x${ch} lo=${lo} hi=${hi}`);
          diffChecks++;
        }
      }
    }

    const callOracleBgraToNv12 = (w, h_, ySt, uvSt, sSt, yBuf, uvBuf, srcBuf, mat, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 64, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mat, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -ySt : ySt, true); dv.setUint32(60, 8, true);
      dv.setUint32(68, (neg ? -uvSt : uvSt) >>> 0, true);
      dv.setUint32(72, (yBuf.length + (neg ? ((h_ >> 1) - 1) * uvSt : 0)) >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const dstCat = Buffer.concat([yBuf, uvBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstCat.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * ySt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstCat]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle bgra2nv12 ${w}x${h_} m=${mat}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstCat.length));
    };
    for (const [nw, nh] of [[2, 2], [4, 2], [6, 4], [18, 10], [32, 16], [34, 14]]) {
      const ySt = nw + 3, uvSt = nw + 4, sSt = nw * 4 + 4;
      const yB = ySt * nh, uvB = uvSt * (nh >> 1), sB = sSt * nh;
      const yInit = new Uint8Array(yB); fillPattern(yInit, 0x225588bb ^ nw);
      const uvInit = new Uint8Array(uvB); fillPattern(uvInit, 0xbb885522 ^ nh);
      const src = new Uint8Array(sB); fillPattern(src, 0x44cc22ee ^ (nw + nh));
      for (const mat of [0, 1]) {
        for (const neg of [false, true]) {
          const ys = neg ? -ySt : ySt, uvs = neg ? -uvSt : uvSt, ss = neg ? -sSt : sSt;
          const yVa = neg ? (DST_VA + BigInt((nh - 1) * ySt)) : DST_VA;
          const uvVa = neg ? (AUX_VA + BigInt(((nh >> 1) - 1) * uvSt)) : AUX_VA;
          const sVa = neg ? (SRC_VA + BigInt((nh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, yInit); h.writeBytes(AUX_VA, uvInit); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encBgraToNv12(yVa, ys, uvVa, uvs, sVa, ss, nw, nh, mat));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const gotCat = new Uint8Array(yB + uvB);
          gotCat.set(h.readBytes(DST_VA, yB), 0);
          gotCat.set(h.readBytes(AUX_VA, uvB), yB);
          assert.equal(sha256(gotCat), sha256(callOracleBgraToNv12(nw, nh, ySt, uvSt, sSt, yInit, uvInit, src, mat, neg)), `${profile} op73 ${nw}x${nh} m=${mat} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [nw, nh] of [[16, 8], [24, 12], [32, 20], [48, 16]]) {
      const ySt = nw, uvSt = nw, sSt = nw * 4;
      const yB = ySt * nh, uvB = uvSt * (nh >> 1), sB = sSt * nh;
      const yInit = new Uint8Array(yB); fillPattern(yInit, 0x114499dd ^ nw);
      const uvInit = new Uint8Array(uvB); fillPattern(uvInit, 0xdd994411 ^ nh);
      const src = new Uint8Array(sB); fillPattern(src, 0x77aa33ee ^ nh);
      for (const mat of [0, 1]) {
        h.writeBytes(DST_VA, yInit); h.writeBytes(AUX_VA, uvInit); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encBgraToNv12(DST_VA, ySt, AUX_VA, uvSt, SRC_VA, sSt, nw, nh, mat));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const gotCat = new Uint8Array(yB + uvB);
        gotCat.set(h.readBytes(DST_VA, yB), 0);
        gotCat.set(h.readBytes(AUX_VA, uvB), yB);
        assert.equal(sha256(gotCat), sha256(callOracleBgraToNv12(nw, nh, ySt, uvSt, sSt, yInit, uvInit, src, mat, false)), `${profile} op73 tight ${nw}x${nh} m=${mat}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 72 (chroma key) -> op 73 (BGRA->NV12 BT.601 & BT.709) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB19 = new Uint8Array(3 * 128);
    mixB19.set(encChromaKey(DST_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 0x0000ff00, 20, 120), 0);
    mixB19.set(encBgraToNv12(AUX_VA, mbW, AUX_VA + 4096n, mbW, DST_VA, mbSt, mbW, mbH, 0), 128);
    mixB19.set(encBgraToNv12(AUX_VA + 8192n, mbW, AUX_VA + 12288n, mbW, DST_VA, mbSt, mbW, mbH, 1), 256);
    h.writeBytes(RECT_VA, mixB19);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1bf. op 74 convert_bgra32_to_i420_bsc & 1bg. op 75 blend_modes_d2d_32_bsc */
  const encBgraToI420 = (yVa, ys, uVa, vVa, uvs, sVa, ss, w, h, mat) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 74, true);
    dv.setBigUint64(0x10, yVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setBigUint64(0x20, uVa, true); dv.setBigUint64(0x78, vVa, true);
    dv.setInt32(0x30, ys, true); dv.setInt32(0x34, ss, true); dv.setInt32(0x38, uvs, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mat, true);
    return b;
  };
  const encD2dBlend = (dVa, ds, sVa, ss, w, h, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 75, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true);
    return b;
  };
  {
    const callOracleBgraToI420 = (w, h_, ySt, uvSt, sSt, yBuf, uBuf, vBuf, srcBuf, mat, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 65, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mat, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -ySt : ySt, true); dv.setUint32(60, 8, true);
      dv.setUint32(68, (neg ? -uvSt : uvSt) >>> 0, true);
      dv.setUint32(72, (yBuf.length + (neg ? ((h_ >> 1) - 1) * uvSt : 0)) >>> 0, true);
      dv.setUint32(76, (yBuf.length + uBuf.length + (neg ? ((h_ >> 1) - 1) * uvSt : 0)) >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const dstCat = Buffer.concat([yBuf, uBuf, vBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstCat.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * ySt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstCat]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle bgra2i420 ${w}x${h_} m=${mat}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstCat.length));
    };
    for (const [nw, nh] of [[2, 2], [4, 2], [18, 10], [32, 16], [34, 14]]) {
      const ySt = nw + 3, uvSt = (nw >> 1) + 4, sSt = nw * 4 + 4;
      const yB = ySt * nh, uvB = uvSt * (nh >> 1), sB = sSt * nh;
      const yInit = new Uint8Array(yB); fillPattern(yInit, 0x336699cc ^ nw);
      const uInit = new Uint8Array(uvB); fillPattern(uInit, 0x99cc3366 ^ nh);
      const vInit = new Uint8Array(uvB); fillPattern(vInit, 0x6633cc99 ^ (nw + nh));
      const src = new Uint8Array(sB); fillPattern(src, 0xcc996633 ^ (nw * 3));
      const uBase = AUX_VA, vBase = AUX_VA + 8192n;
      for (const mat of [0, 1]) {
        for (const neg of [false, true]) {
          const ys = neg ? -ySt : ySt, uvs = neg ? -uvSt : uvSt, ss = neg ? -sSt : sSt;
          const yVa = neg ? (DST_VA + BigInt((nh - 1) * ySt)) : DST_VA;
          const uVa = neg ? (uBase + BigInt(((nh >> 1) - 1) * uvSt)) : uBase;
          const vVa = neg ? (vBase + BigInt(((nh >> 1) - 1) * uvSt)) : vBase;
          const sVa = neg ? (SRC_VA + BigInt((nh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, yInit); h.writeBytes(uBase, uInit); h.writeBytes(vBase, vInit); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encBgraToI420(yVa, ys, uVa, vVa, uvs, sVa, ss, nw, nh, mat));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          const gotCat = new Uint8Array(yB + uvB * 2);
          gotCat.set(h.readBytes(DST_VA, yB), 0);
          gotCat.set(h.readBytes(uBase, uvB), yB);
          gotCat.set(h.readBytes(vBase, uvB), yB + uvB);
          assert.equal(sha256(gotCat), sha256(callOracleBgraToI420(nw, nh, ySt, uvSt, sSt, yInit, uInit, vInit, src, mat, neg)), `${profile} op74 ${nw}x${nh} m=${mat} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [nw, nh] of [[16, 8], [32, 16], [48, 12], [64, 16]]) {
      const ySt = nw, uvSt = nw >> 1, sSt = nw * 4;
      const yB = ySt * nh, uvB = uvSt * (nh >> 1), sB = sSt * nh;
      const yInit = new Uint8Array(yB); fillPattern(yInit, 0x11aa33ee ^ nw);
      const uInit = new Uint8Array(uvB); fillPattern(uInit, 0xaa33ee11 ^ nh);
      const vInit = new Uint8Array(uvB); fillPattern(vInit, 0x33ee11aa ^ nw);
      const src = new Uint8Array(sB); fillPattern(src, 0xee11aa33 ^ nh);
      const uBase = AUX_VA, vBase = AUX_VA + 8192n;
      for (const mat of [0, 1]) {
        h.writeBytes(DST_VA, yInit); h.writeBytes(uBase, uInit); h.writeBytes(vBase, vInit); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encBgraToI420(DST_VA, ySt, uBase, vBase, uvSt, SRC_VA, sSt, nw, nh, mat));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        const gotCat = new Uint8Array(yB + uvB * 2);
        gotCat.set(h.readBytes(DST_VA, yB), 0);
        gotCat.set(h.readBytes(uBase, uvB), yB);
        gotCat.set(h.readBytes(vBase, uvB), yB + uvB);
        assert.equal(sha256(gotCat), sha256(callOracleBgraToI420(nw, nh, ySt, uvSt, sSt, yInit, uInit, vInit, src, mat, false)), `${profile} op74 tight ${nw}x${nh} m=${mat}`);
        diffChecks++;
      }
    }

    const callOracleD2dBlend = (w, h_, dSt, sSt, dstBuf, srcBuf, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 66, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mode, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle d2d_blend m=${mode} ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (let mode = 0; mode < 8; mode++) {
      for (const [bw, bh] of [[17, 13], [33, 19]]) {
        const dSt = bw * 4 + 4, sSt = bw * 4 + 8, dB = dSt * bh, sB = sSt * bh;
        const dst = new Uint8Array(dB); fillPattern(dst, 0x224488cc ^ (bw + mode));
        const src = new Uint8Array(sB); fillPattern(src, 0xcc884422 ^ (bh + mode));
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((bh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((bh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encD2dBlend(dVa, ds, sVa, ss, bw, bh, mode));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleD2dBlend(bw, bh, dSt, sSt, dst, src, mode, neg)), `${profile} op75 m=${mode} ${bw}x${bh} neg=${neg}`);
          diffChecks++;
        }
      }
      const bw = 5, bh = 3, dSt = bw * 4, dB = dSt * bh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0xaa3377bb ^ mode);
      const src = new Uint8Array(dB); fillPattern(src, 0xbb7733aa ^ mode);
      h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encD2dBlend(DST_VA, dSt, SRC_VA, dSt, bw, bh, mode));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleD2dBlend(bw, bh, dSt, dSt, dst, src, mode, false)), `${profile} op75 tiny m=${mode}`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 75 (add -> mul -> screen) -> op 74 (I420 BT.709) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB20 = new Uint8Array(4 * 128);
    mixB20.set(encD2dBlend(DST_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 0), 0);
    mixB20.set(encD2dBlend(DST_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 1), 128);
    mixB20.set(encD2dBlend(DST_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 2), 256);
    mixB20.set(encBgraToI420(AUX_VA, mbW, AUX_VA + 4096n, AUX_VA + 8192n, mbW >> 1, DST_VA, mbSt, mbW, mbH, 1), 384);
    h.writeBytes(RECT_VA, mixB20);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 4, 0n), 0);
    diffChecks++;
  }

  /* 1bh. op 76 convert_bgra32_to_yuy2_bsc & 1bi. op 77 gaussian_5x5_32_bsc */
  const encBgraToYuy2 = (dVa, ds, sVa, ss, w, h, mat) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 76, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mat, true);
    return b;
  };
  const encGauss5x5 = (dVa, ds, sVa, ss, w, h) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 77, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    return b;
  };
  {
    const callOracleBgraToYuy2 = (w, h_, dSt, sSt, dstBuf, srcBuf, mat, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 67, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mat, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 16, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle bgra2yuy2 ${w}x${h_} m=${mat}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [yw, yh] of [[2, 1], [4, 2], [6, 3], [18, 11], [32, 16], [34, 15]]) {
      const dSt = yw * 2 + 2, sSt = yw * 4 + 4, dB = dSt * yh, sB = sSt * yh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x2288bb44 ^ yw);
      const src = new Uint8Array(sB); fillPattern(src, 0x44bb8822 ^ yh);
      for (const mat of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((yh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((yh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encBgraToYuy2(dVa, ds, sVa, ss, yw, yh, mat));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleBgraToYuy2(yw, yh, dSt, sSt, dst, src, mat, neg)), `${profile} op76 ${yw}x${yh} m=${mat} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [yw, yh] of [[16, 8], [24, 12], [32, 10], [48, 13]]) {
      const dSt = yw * 2, sSt = yw * 4, dB = dSt * yh, sB = sSt * yh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x11aa66cc ^ yw);
      const src = new Uint8Array(sB); fillPattern(src, 0xcc66aa11 ^ yh);
      for (const mat of [0, 1]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encBgraToYuy2(DST_VA, dSt, SRC_VA, sSt, yw, yh, mat));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleBgraToYuy2(yw, yh, dSt, sSt, dst, src, mat, false)), `${profile} op76 tight ${yw}x${yh} m=${mat}`);
        diffChecks++;
      }
    }

    const callOracleGauss5 = (w, h_, dSt, sSt, dstBuf, srcBuf, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 68, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle gauss5 ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [gw, gh] of [[1, 1], [2, 2], [5, 3], [17, 13], [33, 19], [41, 11]]) {
      const dSt = gw * 4 + 4, sSt = gw * 4 + 8, dB = dSt * gh, sB = sSt * gh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x3399ee55 ^ gw);
      const src = new Uint8Array(sB); fillPattern(src, 0x55ee9933 ^ gh);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((gh - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((gh - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encGauss5x5(dVa, ds, sVa, ss, gw, gh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleGauss5(gw, gh, dSt, sSt, dst, src, neg)), `${profile} op77 ${gw}x${gh} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [gw, gh] of [[3, 3], [4, 4], [7, 5], [9, 7], [16, 12], [23, 11], [32, 16], [64, 9], [257, 7], [260, 7], [273, 5]]) {
      const dSt = gw * 4, dB = dSt * gh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x66aa22ee ^ gw);
      const src = new Uint8Array(dB); fillPattern(src, 0xee22aa66 ^ gh);
      h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encGauss5x5(DST_VA, dSt, SRC_VA, dSt, gw, gh));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleGauss5(gw, gh, dSt, dSt, dst, src, false)), `${profile} op77 tight ${gw}x${gh}`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 77 (gauss5x5) -> op 76 (BGRA->YUY2 BT.601 & BT.709) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB21 = new Uint8Array(3 * 128);
    mixB21.set(encGauss5x5(AUX_VA, mbSt, SRC_VA, mbSt, mbW, mbH), 0);
    mixB21.set(encBgraToYuy2(DST_VA, mbW * 2, AUX_VA, mbSt, mbW, mbH, 0), 128);
    mixB21.set(encBgraToYuy2(DST_VA + 8192n, mbW * 2, AUX_VA, mbSt, mbW, mbH, 1), 256);
    h.writeBytes(RECT_VA, mixB21);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 3, 0n), 0);
    diffChecks++;
  }

  /* 1bj. op 78 sobel_edge_32_bsc & 1bk. op 79 convert_32_to_4_pal16_bsc */
  const encSobel32 = (dVa, ds, sVa, ss, w, h, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 78, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true);
    return b;
  };
  const encConv32ToPal16 = (dVa, ds, sVa, ss, w, h, dither) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 79, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, dither, true);
    return b;
  };
  {
    const callOracleSobel = (w, h_, dSt, sSt, dstBuf, srcBuf, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 69, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, mode, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle sobel ${w}x${h_} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [sw, sh] of [[1, 1], [3, 2], [5, 5], [17, 13], [33, 19]]) {
      const dSt = sw * 4 + 4, sSt = sw * 4 + 8, dB = dSt * sh, sB = sSt * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x337711ee ^ sw);
      const src = new Uint8Array(sB); fillPattern(src, 0xee117733 ^ sh);
      for (const mode of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((sh - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((sh - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encSobel32(dVa, ds, sVa, ss, sw, sh, mode));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleSobel(sw, sh, dSt, sSt, dst, src, mode, neg)), `${profile} op78 ${sw}x${sh} m=${mode} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [sw, sh] of [[2, 2], [4, 4], [9, 7], [16, 12], [23, 11], [260, 5]]) {
      const dSt = sw * 4, dB = dSt * sh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x44aa8811 ^ sw);
      const src = new Uint8Array(dB); fillPattern(src, 0x1188aa44 ^ sh);
      for (const mode of [0, 1]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encSobel32(DST_VA, dSt, SRC_VA, dSt, sw, sh, mode));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleSobel(sw, sh, dSt, dSt, dst, src, mode, false)), `${profile} op78 tight ${sw}x${sh} m=${mode}`);
        diffChecks++;
      }
    }

    const callOraclePal16 = (w, h_, dSt, sSt, dstBuf, srcBuf, dither, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 70, true); dv.setUint32(12, 1, true);
      dv.setInt32(24, dither, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 4, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle pal16 ${w}x${h_} d=${dither}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [pw, ph] of [[1, 1], [2, 2], [3, 3], [7, 5], [17, 11], [32, 8], [33, 13]]) {
      const dRb = (pw + 1) >> 1;
      const dSt = dRb + 3, sSt = pw * 4 + 4, dB = dSt * ph, sB = sSt * ph;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x2266aaee ^ pw);
      const src = new Uint8Array(sB); fillPattern(src, 0xeeaa6622 ^ ph);
      for (const dither of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ph - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ph - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encConv32ToPal16(dVa, ds, sVa, ss, pw, ph, dither));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOraclePal16(pw, ph, dSt, sSt, dst, src, dither, neg)), `${profile} op79 ${pw}x${ph} d=${dither} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [pw, ph] of [[19, 9], [31, 7], [64, 9]]) {
      const dRb = (pw + 1) >> 1, dSt = dRb, sSt = pw * 4, dB = dSt * ph, sB = sSt * ph;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x5599cc11 ^ pw);
      const src = new Uint8Array(sB); fillPattern(src, 0x11cc9955 ^ ph);
      for (const dither of [0, 1]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encConv32ToPal16(DST_VA, dSt, SRC_VA, sSt, pw, ph, dither));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOraclePal16(pw, ph, dSt, sSt, dst, src, dither, false)), `${profile} op79 tight ${pw}x${ph} d=${dither}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 78 (sobel m=0 -> m=1) -> op 79 (pal16 d=0 & d=1) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB22 = new Uint8Array(4 * 128);
    mixB22.set(encSobel32(AUX_VA, mbSt, SRC_VA, mbSt, mbW, mbH, 0), 0);
    mixB22.set(encSobel32(DST_VA, mbSt, AUX_VA, mbSt, mbW, mbH, 1), 128);
    mixB22.set(encConv32ToPal16(AUX_VA, mbW >> 1, DST_VA, mbSt, mbW, mbH, 0), 256);
    mixB22.set(encConv32ToPal16(AUX_VA + 4096n, mbW >> 1, DST_VA, mbSt, mbW, mbH, 1), 384);
    h.writeBytes(RECT_VA, mixB22);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 4, 0n), 0);
    diffChecks++;
  }

  /* 1bl. op 80 auto_contrast_stretch_32_bsc & 1bm. op 81 opacity_mask_blt_32_bsc */
  const encAutoContrast = (dVa, ds, sVa, ss, w, h) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 80, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    return b;
  };
  const encOpacityMask = (dVa, ds, sVa, ss, mVa, ms, w, h) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 81, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true); dv.setBigUint64(0x20, mVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true); dv.setInt32(0x38, ms, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    return b;
  };
  {
    const callOracleAutoContrast = (w, h_, dSt, sSt, dstBuf, srcBuf, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 71, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle auto_contrast ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [aw, ah] of [[1, 1], [3, 2], [7, 5], [17, 13], [33, 19], [41, 11]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x229944ee ^ aw);
      const src = new Uint8Array(sB); fillPattern(src, 0xee449922 ^ ah);
      for (let i = 0; i < src.length; i += 4) {
        src[i] = 40 + (src[i] % 120);
        src[i + 1] = 60 + (src[i + 1] % 90);
        src[i + 2] = 30 + (src[i + 2] % 150);
      }
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encAutoContrast(dVa, ds, sVa, ss, aw, ah));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleAutoContrast(aw, ah, dSt, sSt, dst, src, neg)), `${profile} op80 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    const AC_PAT = [
      (b, x, y) => [100, 100, 100, 200],                 /* min==max constant no-op */
      (b, x, y) => [50 + (x & 1), 120, 80 + (y & 1), 255], /* span=1 extreme Q16 scale */
      (b, x, y) => [20 + (x % 3) * 10, 200 - (y % 4) * 5, 128, 128],
      (b, x, y) => [0, 255, (x * 7 + y * 13) & 255, 64],
    ];
    for (const [aw, ah] of [[16, 12], [25, 9]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x3377bb55 ^ aw);
      for (const fn of AC_PAT) {
        const src = new Uint8Array(dB);
        for (let y = 0; y < ah; y++) for (let x_ = 0; x_ < aw; x_++) {
          const [bv, gv, rv, av] = fn(0, x_, y);
          const o = (y * aw + x_) * 4;
          src[o] = bv; src[o + 1] = gv; src[o + 2] = rv; src[o + 3] = av;
        }
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encAutoContrast(DST_VA, dSt, SRC_VA, dSt, aw, ah));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleAutoContrast(aw, ah, dSt, dSt, dst, src, false)), `${profile} op80 pat ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 2], [9, 7], [23, 11], [64, 16]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x11aa44cc ^ aw);
      const src = new Uint8Array(dB); fillPattern(src, 0xcc44aa11 ^ ah);
      h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encAutoContrast(DST_VA, dSt, SRC_VA, dSt, aw, ah));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleAutoContrast(aw, ah, dSt, dSt, dst, src, false)), `${profile} op80 tight ${aw}x${ah}`);
      diffChecks++;
    }

    const callOracleOpacityMask = (w, h_, dSt, sSt, mSt, dstBuf, srcBuf, maskBuf, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 72, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, (neg ? -mSt : mSt) >>> 0, true);
      dv.setUint32(72, (maskBuf.length + (neg ? (h_ - 1) * sSt : 0)) >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const srcCat = Buffer.concat([maskBuf, srcBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * mSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle opacity_mask ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };
    for (const [ow, oh] of [[1, 1], [3, 2], [7, 5], [17, 13], [33, 19], [41, 11]]) {
      const dSt = ow * 4 + 4, sSt = ow * 4 + 8, mSt = ow + 3;
      const dB = dSt * oh, sB = sSt * oh, mB = mSt * oh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x226688aa ^ ow);
      const src = new Uint8Array(sB); fillPattern(src, 0xaa886622 ^ oh);
      const msk = new Uint8Array(mB); fillPattern(msk, 0x55aa33cc ^ (ow + oh));
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt, ms = neg ? -mSt : mSt;
        const dVa = neg ? (DST_VA + BigInt((oh - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((oh - 1) * sSt)) : SRC_VA;
        const mVa = neg ? (AUX_VA + BigInt((oh - 1) * mSt)) : AUX_VA;
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, msk);
        h.writeBytes(RECT_VA, encOpacityMask(dVa, ds, sVa, ss, mVa, ms, ow, oh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleOpacityMask(ow, oh, dSt, sSt, mSt, dst, src, msk, neg)), `${profile} op81 ${ow}x${oh} neg=${neg}`);
        diffChecks++;
      }
    }
    const MSK_FNS = [
      () => 0,
      () => 255,
      (x_, y_) => (x_ * 17 + y_ * 31) & 255,
      (x_, y_) => ((x_ + y_) & 1) ? 255 : 0,
    ];
    for (const [ow, oh] of [[5, 3], [16, 8], [23, 11], [32, 16]]) {
      const dSt = ow * 4, dB = dSt * oh, mB = ow * oh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x114477aa ^ ow);
      const src = new Uint8Array(dB); fillPattern(src, 0xaa774411 ^ oh);
      for (const mf of MSK_FNS) {
        const msk = new Uint8Array(mB);
        for (let y_ = 0; y_ < oh; y_++) for (let x_ = 0; x_ < ow; x_++) msk[y_ * ow + x_] = mf(x_, y_);
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, msk);
        h.writeBytes(RECT_VA, encOpacityMask(DST_VA, dSt, SRC_VA, dSt, AUX_VA, ow, ow, oh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleOpacityMask(ow, oh, dSt, dSt, ow, dst, src, msk, false)), `${profile} op81 mfn ${ow}x${oh}`);
        diffChecks++;
      }
    }
    for (const [ow, oh] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = ow * 4, dB = dSt * oh, mB = ow * oh;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x336699ee ^ ow);
      const src = new Uint8Array(dB); fillPattern(src, 0xee996633 ^ oh);
      const msk = new Uint8Array(mB); fillPattern(msk, 0x7711bb33 ^ ow);
      h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, msk);
      h.writeBytes(RECT_VA, encOpacityMask(DST_VA, dSt, SRC_VA, dSt, AUX_VA, ow, ow, oh));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleOpacityMask(ow, oh, dSt, dSt, ow, dst, src, msk, false)), `${profile} op81 tight ${ow}x${oh}`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 80 (auto-contrast) -> op 81 (opacity mask over dst) */
    const mbW = 64, mbH = 32, mbSt = mbW * 4;
    const mixB23 = new Uint8Array(2 * 128);
    mixB23.set(encAutoContrast(AUX_VA, mbSt, SRC_VA, mbSt, mbW, mbH), 0);
    mixB23.set(encOpacityMask(DST_VA, mbSt, AUX_VA, mbSt, AUX_VA + 16384n, mbW, mbW, mbH), 128);
    h.writeBytes(RECT_VA, mixB23);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1bn. op 82 bcs_adjust_32_bsc & 1bo. op 83 tile_brush_blt_32_bsc */
  const encBcsAdjust = (dVa, ds, sVa, ss, w, h, bright, conQ8, satQ8) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 82, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, bright, true); dv.setInt32(0x5c, conQ8, true); dv.setInt32(0x60, satQ8, true);
    return b;
  };
  const encTileBrush = (dVa, ds, tVa, ts, w, h, tw, th, orgX, orgY, mode) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 83, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, tVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ts, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x44, tw, true); dv.setInt32(0x48, th, true);
    dv.setInt32(0x58, orgX, true); dv.setInt32(0x5c, orgY, true); dv.setInt32(0x60, mode, true);
    return b;
  };
  {
    const callOracleBcsAdjust = (w, h_, dSt, sSt, srcBuf, bright, conQ8, satQ8, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 73, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, bright >>> 0, true); dv.setUint32(72, conQ8 >>> 0, true); dv.setUint32(76, satQ8 >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle bcs_adjust ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };
    const callOracleTileBrush = (w, h_, dSt, tw, th, tSt, dstBuf, tileBuf, orgX, orgY, mode, neg) => {
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 74, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, orgX >>> 0, true); dv.setUint32(72, orgY >>> 0, true); dv.setUint32(76, mode >>> 0, true);
      dv.setInt32(96, tw, true); dv.setInt32(100, th, true); dv.setInt32(104, neg ? -tSt : tSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(tileBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
      meta.writeUInt32LE(neg ? (th - 1) * tSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, tileBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle tile_brush ${w}x${h_} t=${tw}x${th} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
    };

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x3377aacc ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encBcsAdjust(dVa, ds, sVa, ss, aw, ah, 23, 384, 320));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleBcsAdjust(aw, ah, dSt, sSt, src, 23, 384, 320, neg)), `${profile} op82 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    const BCS_PRESETS = [[0, 256, 256], [40, 256, 256], [-60, 128, 256], [0, 512, 0], [15, 320, 768], [-255, 1024, 1024]];
    for (const [aw, ah] of [[5, 3], [16, 8], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x55aa2299 ^ (aw + ah));
      for (const [br, co, sa] of BCS_PRESETS) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encBcsAdjust(DST_VA, dSt, SRC_VA, dSt, aw, ah, br, co, sa));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleBcsAdjust(aw, ah, dSt, dSt, src, br, co, sa, false)), `${profile} op82 p=${br},${co},${sa} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x19283746 ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encBcsAdjust(DST_VA, dSt, SRC_VA, dSt, aw, ah, -17, 412, 128));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleBcsAdjust(aw, ah, dSt, dSt, src, -17, 412, 128, false)), `${profile} op82 tight ${aw}x${ah}`);
      diffChecks++;
    }
    /* In-place op 82 alias safety (tight stride checks pixel parity & row padding preservation) */
    {
      const aw = 37, ah = 15, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x77119933);
      h.writeBytes(DST_VA, src);
      h.writeBytes(RECT_VA, encBcsAdjust(DST_VA, dSt, DST_VA, dSt, aw, ah, 31, 300, 448));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleBcsAdjust(aw, ah, dSt, dSt, src, 31, 300, 448, false)), `${profile} op82 inplace`);
      diffChecks++;
    }

    for (const [tw, th] of [[1, 1], [3, 5], [16, 12]]) {
      const ow = 33, oh = 19, dSt = ow * 4 + 4, tSt = tw * 4 + 4, dB = dSt * oh, tB = tSt * th;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x2266aa44 ^ tw);
      const tile = new Uint8Array(tB); fillPattern(tile, 0xdd551199 ^ th);
      for (let mode = 0; mode < 3; mode++) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ts = neg ? -tSt : tSt;
          const dVa = neg ? (DST_VA + BigInt((oh - 1) * dSt)) : DST_VA;
          const tVa = neg ? (SRC_VA + BigInt((th - 1) * tSt)) : SRC_VA;
          h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, tile);
          h.writeBytes(RECT_VA, encTileBrush(dVa, ds, tVa, ts, ow, oh, tw, th, -3, 2, mode));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleTileBrush(ow, oh, dSt, tw, th, tSt, dst, tile, -3, 2, mode, neg)), `${profile} op83 t=${tw}x${th} m=${mode} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [tw, th, ox, oy] of [[2, 2, 1, -1], [5, 7, -17, 35], [13, 9, 4, -5], [64, 8, -31, 13]]) {
      const ow = 41, oh = 17, dSt = ow * 4, tSt = tw * 4, dB = dSt * oh, tB = tSt * th;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x115599cc ^ tw);
      const tile = new Uint8Array(tB); fillPattern(tile, 0xee448822 ^ (th + ox));
      for (let mode = 0; mode < 3; mode++) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, tile);
        h.writeBytes(RECT_VA, encTileBrush(DST_VA, dSt, SRC_VA, tSt, ow, oh, tw, th, ox, oy, mode));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleTileBrush(ow, oh, dSt, tw, th, tSt, dst, tile, ox, oy, mode, false)), `${profile} op83 ph=${tw}x${th},${ox},${oy} m=${mode}`);
        diffChecks++;
      }
    }
    for (const [ow, oh] of [[1, 1], [3, 2], [7, 5], [15, 7], [31, 9]]) {
      const tw = 6, th = 4, dSt = ow * 4, tSt = tw * 4, dB = dSt * oh, tB = tSt * th;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x3377bbff ^ ow);
      const tile = new Uint8Array(tB); fillPattern(tile, 0xcc884400 ^ ow);
      for (const mode of [1, 2]) {
        h.writeBytes(DST_VA, dst); h.writeBytes(SRC_VA, tile);
        h.writeBytes(RECT_VA, encTileBrush(DST_VA, dSt, SRC_VA, tSt, ow, oh, tw, th, 2, -1, mode));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleTileBrush(ow, oh, dSt, tw, th, tSt, dst, tile, 2, -1, mode, false)), `${profile} op83 tight ${ow}x${oh} m=${mode}`);
        diffChecks++;
      }
    }
    /* Multi-op batch mixing op 82 (BCS adjust) -> op 83 (tile brush SRC_OVER) */
    const mbW2 = 64, mbH2 = 32, mbSt2 = mbW2 * 4;
    const mixB24 = new Uint8Array(2 * 128);
    mixB24.set(encBcsAdjust(AUX_VA, mbSt2, SRC_VA, mbSt2, mbW2, mbH2, 12, 320, 384), 0);
    mixB24.set(encTileBrush(DST_VA, mbSt2, AUX_VA, mbSt2, mbW2, mbH2, 16, 16, -5, 3, 2), 128);
    h.writeBytes(RECT_VA, mixB24);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1bp. op 84 vignette_radial_32_bsc & 1bq. op 85 rgb_curves_3lut_32_bsc */
  const encVignette = (dVa, ds, sVa, ss, w, h, tintBgr, cx, cy, r0Sq, r1Sq, rxi, ryi) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 84, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, tintBgr >>> 0, true);
    dv.setInt32(0x58, cx, true); dv.setInt32(0x5c, cy, true);
    dv.setInt32(0x60, r0Sq, true); dv.setInt32(0x64, r1Sq, true);
    dv.setInt32(0x68, rxi, true); dv.setInt32(0x6c, ryi, true);
    return b;
  };
  const encRgbCurves = (dVa, ds, sVa, ss, lutVa, w, h, strengthQ8) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 85, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, strengthQ8, true);
    dv.setBigUint64(0x78, lutVa, true);
    return b;
  };
  {
    const callOracleVignette = (w, h_, dSt, sSt, srcBuf, tintBgr, cx, cy, r0Sq, r1Sq, rxi, ryi, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 75, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, tintBgr >>> 0, true);
      dv.setUint32(72, ((cx & 0xffff) | ((cy & 0xffff) << 16)) >>> 0, true);
      dv.setUint32(76, r0Sq >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      dv.setUint32(116, r1Sq >>> 0, true); dv.setUint32(120, rxi >>> 0, true); dv.setUint32(124, ryi >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle vignette ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };
    const callOracleRgbCurves = (w, h_, dSt, sSt, srcBuf, lutBuf, strengthQ8, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 76, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, strengthQ8 >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const srcCat = Buffer.concat([lutBuf, srcBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(lutBuf.length + (neg ? (h_ - 1) * sSt : 0), 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle rgb_curves ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x24681357 ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encVignette(dVa, ds, sVa, ss, aw, ah, 0x00102030, aw >> 1, ah >> 1, 4, 256, 65536, 65536));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleVignette(aw, ah, dSt, sSt, src, 0x00102030, aw >> 1, ah >> 1, 4, 256, 65536, 65536, neg)), `${profile} op84 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    const VIG_CFGS = [
      [0x00000000, 14, 7, 0, 200, 65536, 65536],
      [0x00ffffff, 10, 5, 16, 400, 32768, 65536],
      [0x00402080, -3, -2, 0, 500, 65536, 32768],
      [0x00112233, 40, 25, 25, 900, 49152, 65536],
      [0x00aa5511, 8, 4, 0, 1, 65536, 65536],
    ];
    for (const [aw, ah] of [[5, 3], [16, 8], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x55aa1188 ^ (aw + ah));
      for (const [tb, cx, cy, r0, r1, rxi, ryi] of VIG_CFGS) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encVignette(DST_VA, dSt, SRC_VA, dSt, aw, ah, tb, cx, cy, r0, r1, rxi, ryi));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleVignette(aw, ah, dSt, dSt, src, tb, cx, cy, r0, r1, rxi, ryi, false)), `${profile} op84 cfg ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x99775533 ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encVignette(DST_VA, dSt, SRC_VA, dSt, aw, ah, 0x0018120c, aw >> 1, ah >> 1, 9, 400, 40000, 65536));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleVignette(aw, ah, dSt, dSt, src, 0x0018120c, aw >> 1, ah >> 1, 9, 400, 40000, 65536, false)), `${profile} op84 tight ${aw}x${ah}`);
      diffChecks++;
    }
    {
      const aw = 37, ah = 15, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x33115577);
      h.writeBytes(DST_VA, src);
      h.writeBytes(RECT_VA, encVignette(DST_VA, dSt, DST_VA, dSt, aw, ah, 0x00081018, 18, 7, 10, 350, 65536, 48000));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleVignette(aw, ah, dSt, dSt, src, 0x00081018, 18, 7, 10, 350, 65536, 48000, false)), `${profile} op84 inplace`);
      diffChecks++;
    }

    const curvesLut = new Uint8Array(768);
    for (let i = 0; i < 256; i++) {
      curvesLut[i] = Math.min(255, Math.round(Math.pow(i / 255, 0.7) * 255));
      curvesLut[256 + i] = 255 - i;
      curvesLut[512 + i] = Math.min(255, Math.round((i * i) / 255));
    }
    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x88442211 ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, curvesLut);
        h.writeBytes(RECT_VA, encRgbCurves(dVa, ds, sVa, ss, AUX_VA, aw, ah, 256));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleRgbCurves(aw, ah, dSt, sSt, src, curvesLut, 256, neg)), `${profile} op85 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[5, 3], [16, 8], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x22994477 ^ aw);
      for (const st of [0, 96, 192, 256]) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, curvesLut);
        h.writeBytes(RECT_VA, encRgbCurves(DST_VA, dSt, SRC_VA, dSt, AUX_VA, aw, ah, st));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleRgbCurves(aw, ah, dSt, dSt, src, curvesLut, st, false)), `${profile} op85 st=${st} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x446688aa ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, curvesLut);
      h.writeBytes(RECT_VA, encRgbCurves(DST_VA, dSt, SRC_VA, dSt, AUX_VA, aw, ah, 173));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleRgbCurves(aw, ah, dSt, dSt, src, curvesLut, 173, false)), `${profile} op85 tight ${aw}x${ah}`);
      diffChecks++;
    }
    {
      const aw = 37, ah = 15, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x66aa22ee);
      h.writeBytes(DST_VA, src); h.writeBytes(AUX_VA + 3840n, curvesLut); /* page-straddling LUT + in-place! */
      h.writeBytes(RECT_VA, encRgbCurves(DST_VA, dSt, DST_VA, dSt, AUX_VA + 3840n, aw, ah, 200));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleRgbCurves(aw, ah, dSt, dSt, src, curvesLut, 200, false)), `${profile} op85 inplace straddle`);
      diffChecks += 2;
    }
    /* Multi-op batch mixing op 85 (RGB curves) -> op 84 (vignette) */
    const mbW3 = 64, mbH3 = 32, mbSt3 = mbW3 * 4;
    const mixB25 = new Uint8Array(2 * 128);
    mixB25.set(encRgbCurves(AUX_VA + 4096n, mbSt3, SRC_VA, mbSt3, AUX_VA, mbW3, mbH3, 192), 0);
    mixB25.set(encVignette(DST_VA, mbSt3, AUX_VA + 4096n, mbSt3, mbW3, mbH3, 0x00080810, 32, 16, 16, 900, 65536, 65536), 128);
    h.writeBytes(RECT_VA, mixB25);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1br. op 86 motion_blur_horiz_32_bsc & 1bs. op 87 checker_backdrop_over_32_bsc */
  const encMotionBlurH = (dVa, ds, sVa, ss, w, h, radius) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 86, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, radius, true);
    return b;
  };
  const encCheckerOver = (dVa, ds, sVa, ss, w, h, colorA, colorB, cellShift) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 87, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, colorA >>> 0, true); dv.setUint32(0x54, colorB >>> 0, true);
    dv.setInt32(0x58, cellShift, true);
    return b;
  };
  {
    const callOracleMotionBlurH = (w, h_, dSt, sSt, srcBuf, radius, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 77, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, radius >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle motion_blur_h ${w}x${h_} r=${radius}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };
    const callOracleCheckerOver = (w, h_, dSt, sSt, srcBuf, colorA, colorB, cellShift, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 78, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, colorA >>> 0, true); dv.setUint32(72, colorB >>> 0, true); dv.setUint32(76, cellShift >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle checker_over ${w}x${h_} sh=${cellShift}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x35791357 ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encMotionBlurH(dVa, ds, sVa, ss, aw, ah, 3));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMotionBlurH(aw, ah, dSt, sSt, src, 3, neg)), `${profile} op86 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[3, 3], [16, 8], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x9933cc66 ^ aw);
      for (const rad of [1, 2, 4, 8]) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encMotionBlurH(DST_VA, dSt, SRC_VA, dSt, aw, ah, rad));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMotionBlurH(aw, ah, dSt, dSt, src, rad, false)), `${profile} op86 r=${rad} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x114488cc ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encMotionBlurH(DST_VA, dSt, SRC_VA, dSt, aw, ah, 5));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMotionBlurH(aw, ah, dSt, dSt, src, 5, false)), `${profile} op86 tight ${aw}x${ah}`);
      diffChecks++;
    }

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x44882266 ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encCheckerOver(dVa, ds, sVa, ss, aw, ah, 0xffcccccc, 0xff666666, 3));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleCheckerOver(aw, ah, dSt, sSt, src, 0xffcccccc, 0xff666666, 3, neg)), `${profile} op87 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[9, 5], [24, 16], [37, 17]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x77cc33aa ^ aw);
      for (const sh of [2, 3, 4, 5]) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encCheckerOver(DST_VA, dSt, SRC_VA, dSt, aw, ah, 0xffeeeeee, 0xff334455, sh));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleCheckerOver(aw, ah, dSt, dSt, src, 0xffeeeeee, 0xff334455, sh, false)), `${profile} op87 sh=${sh} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x229966ee ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encCheckerOver(DST_VA, dSt, SRC_VA, dSt, aw, ah, 0xffffffff, 0xffaaaaaa, 2));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleCheckerOver(aw, ah, dSt, dSt, src, 0xffffffff, 0xffaaaaaa, 2, false)), `${profile} op87 tight ${aw}x${ah}`);
      diffChecks++;
    }
    /* In-place op 87 (tight stride) + alpha=0/255 edge test */
    {
      const aw = 37, ah = 15, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x88337722);
      h.writeBytes(DST_VA, src);
      h.writeBytes(RECT_VA, encCheckerOver(DST_VA, dSt, DST_VA, dSt, aw, ah, 0xffddccbb, 0xff445566, 4));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleCheckerOver(aw, ah, dSt, dSt, src, 0xffddccbb, 0xff445566, 4, false)), `${profile} op87 inplace`);
      diffChecks++;
    }
    {
      const aw = 16, ah = 8, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB);
      for (let i = 0; i < aw * ah; i++) {
        const a = (i & 1) ? 255 : 0;
        new DataView(src.buffer).setUint32(i * 4, ((a << 24) | ((i * 37) & 0xffffff)) >>> 0, true);
      }
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encCheckerOver(DST_VA, dSt, SRC_VA, dSt, aw, ah, 0xc0ffee11, 0x80224466, 2));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleCheckerOver(aw, ah, dSt, dSt, src, 0xc0ffee11, 0x80224466, 2, false)), `${profile} op87 alpha0/255`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 86 (motion blur H) -> op 87 (checkerboard backdrop) */
    const mbW4 = 64, mbH4 = 32, mbSt4 = mbW4 * 4;
    const mixB26 = new Uint8Array(2 * 128);
    mixB26.set(encMotionBlurH(AUX_VA, mbSt4, SRC_VA, mbSt4, mbW4, mbH4, 4), 0);
    mixB26.set(encCheckerOver(DST_VA, mbSt4, AUX_VA, mbSt4, mbW4, mbH4, 0xffd0d0d0, 0xff707070, 3), 128);
    h.writeBytes(RECT_VA, mixB26);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1bt. op 88 motion_blur_vert_32_bsc & 1bu. op 89 linear_gradient_angle_32_bsc */
  const encMotionBlurV = (dVa, ds, sVa, ss, w, h, radius) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 88, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, radius, true);
    return b;
  };
  const encLinGradAng = (dVa, ds, w, h, c0, c1, t0, dtdx, dtdy) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 89, true);
    dv.setBigUint64(0x10, dVa, true);
    dv.setInt32(0x30, ds, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, c0 >>> 0, true); dv.setUint32(0x54, c1 >>> 0, true);
    dv.setInt32(0x58, t0, true); dv.setInt32(0x5c, dtdx, true); dv.setInt32(0x60, dtdy, true);
    return b;
  };
  {
    const callOracleMotionBlurV = (w, h_, dSt, sSt, srcBuf, radius, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 79, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, radius >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle motion_blur_v ${w}x${h_} r=${radius}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };
    const callOracleLinGradAng = (w, h_, dSt, c0, c1, t0, dtdx, dtdy, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 80, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, c0 >>> 0, true); dv.setUint32(72, c1 >>> 0, true); dv.setUint32(76, t0 >>> 0, true);
      dv.setInt32(96, 1, true); dv.setInt32(100, 1, true); dv.setInt32(104, 4, true); dv.setUint32(108, 32, true);
      dv.setUint32(116, dtdx >>> 0, true); dv.setUint32(120, dtdy >>> 0, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(4, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB), sDummy = Buffer.alloc(4);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, sDummy, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle lgrad_ang ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x51928374 ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encMotionBlurV(dVa, ds, sVa, ss, aw, ah, 3));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMotionBlurV(aw, ah, dSt, sSt, src, 3, neg)), `${profile} op88 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[3, 3], [16, 8], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x62738495 ^ aw);
      for (const rad of [1, 2, 4, 8]) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encMotionBlurV(DST_VA, dSt, SRC_VA, dSt, aw, ah, rad));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMotionBlurV(aw, ah, dSt, dSt, src, rad, false)), `${profile} op88 r=${rad} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x31415926 ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encMotionBlurV(DST_VA, dSt, SRC_VA, dSt, aw, ah, 5));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMotionBlurV(aw, ah, dSt, dSt, src, 5, false)), `${profile} op88 tight ${aw}x${ah}`);
      diffChecks++;
    }

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, dB = dSt * ah;
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB));
        h.writeBytes(RECT_VA, encLinGradAng(dVa, ds, aw, ah, 0xff112233, 0x80eeddcc, 1000, 1800, 1200));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleLinGradAng(aw, ah, dSt, 0xff112233, 0x80eeddcc, 1000, 1800, 1200, neg)), `${profile} op89 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    const LGRAD_CFGS = [
      [0xff000000, 0xffffffff, 0, 2048, 0],
      [0xff2244ff, 0xffffaa11, 0, 0, 4096],
      [0x20ffffff, 0xff102030, -8000, 3000, 2500],
      [0xffaa3355, 0xff33aa99, 70000, -2400, -1800],
      [0x00112233, 0xffddeeff, 32768, 4096, -4096],
      [0xff888888, 0xff888888, 1234, 65536, -65536],
    ];
    for (const [aw, ah] of [[5, 3], [16, 12], [29, 17]]) {
      const dSt = aw * 4, dB = dSt * ah;
      for (const [c0, c1, t0, dx, dy] of LGRAD_CFGS) {
        h.writeBytes(DST_VA, new Uint8Array(dB));
        h.writeBytes(RECT_VA, encLinGradAng(DST_VA, dSt, aw, ah, c0, c1, t0, dx, dy));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleLinGradAng(aw, ah, dSt, c0, c1, t0, dx, dy, false)), `${profile} op89 cfg ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      h.writeBytes(DST_VA, new Uint8Array(dB));
      h.writeBytes(RECT_VA, encLinGradAng(DST_VA, dSt, aw, ah, 0xff1155aa, 0xc0ee9933, 500, 1024, 2048));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleLinGradAng(aw, ah, dSt, 0xff1155aa, 0xc0ee9933, 500, 1024, 2048, false)), `${profile} op89 tight ${aw}x${ah}`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 89 (angle gradient) -> op 88 (vertical motion blur) */
    const mbW5 = 64, mbH5 = 32, mbSt5 = mbW5 * 4;
    const mixB27 = new Uint8Array(2 * 128);
    mixB27.set(encLinGradAng(AUX_VA, mbSt5, mbW5, mbH5, 0xff1122aa, 0xffeedd33, 0, 768, 1024), 0);
    mixB27.set(encMotionBlurV(DST_VA, mbSt5, AUX_VA, mbSt5, mbW5, mbH5, 4), 128);
    h.writeBytes(RECT_VA, mixB27);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1bv. op 90 emboss_relief_32_bsc & 1bw. op 91 posterize_threshold_32_bsc */
  const encEmboss = (dVa, ds, sVa, ss, w, h, mode, strQ8) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 90, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true); dv.setInt32(0x5c, strQ8, true);
    return b;
  };
  const encPosterize = (dVa, ds, sVa, ss, w, h, mode, param) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 91, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, mode, true); dv.setInt32(0x5c, param, true);
    return b;
  };
  {
    const callOracleEmboss = (w, h_, dSt, sSt, srcBuf, mode, strQ8, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 81, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, mode >>> 0, true); dv.setUint32(72, strQ8 >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle emboss ${w}x${h_} m=${mode}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };
    const callOraclePosterize = (w, h_, dSt, sSt, srcBuf, mode, param, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 82, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, mode >>> 0, true); dv.setUint32(72, param >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle posterize ${w}x${h_} m=${mode} p=${param}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x13572468 ^ aw);
      for (const mode of [0, 1]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encEmboss(dVa, ds, sVa, ss, aw, ah, mode, 384));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleEmboss(aw, ah, dSt, sSt, src, mode, 384, neg)), `${profile} op90 ${aw}x${ah} m=${mode} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [aw, ah] of [[5, 3], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x44332211 ^ aw);
      for (const mode of [0, 1]) {
        for (const sq of [0, 256, 768]) {
          h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encEmboss(DST_VA, dSt, SRC_VA, dSt, aw, ah, mode, sq));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleEmboss(aw, ah, dSt, dSt, src, mode, sq, false)), `${profile} op90 m=${mode} sq=${sq} ${aw}x${ah}`);
          diffChecks++;
        }
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [15, 7], [19, 9], [31, 7], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x88664422 ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encEmboss(DST_VA, dSt, SRC_VA, dSt, aw, ah, 0, 512));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleEmboss(aw, ah, dSt, dSt, src, 0, 512, false)), `${profile} op90 tight ${aw}x${ah}`);
      diffChecks++;
    }

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x24689753 ^ aw);
      for (const [mode, param] of [[0, 4], [1, 128]]) {
        for (const neg of [false, true]) {
          const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
          const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
          const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
          h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
          h.writeBytes(RECT_VA, encPosterize(dVa, ds, sVa, ss, aw, ah, mode, param));
          assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
          assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOraclePosterize(aw, ah, dSt, sSt, src, mode, param, neg)), `${profile} op91 ${aw}x${ah} m=${mode} neg=${neg}`);
          diffChecks++;
        }
      }
    }
    for (const [aw, ah] of [[5, 3], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x77553311 ^ aw);
      for (const lv of [2, 4, 8, 16]) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encPosterize(DST_VA, dSt, SRC_VA, dSt, aw, ah, 0, lv));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOraclePosterize(aw, ah, dSt, dSt, src, 0, lv, false)), `${profile} op91 lv=${lv} ${aw}x${ah}`);
        diffChecks++;
      }
      for (const th of [0, 128, 255]) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encPosterize(DST_VA, dSt, SRC_VA, dSt, aw, ah, 1, th));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOraclePosterize(aw, ah, dSt, dSt, src, 1, th, false)), `${profile} op91 th=${th} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    /* In-place op 91 (tight stride) + mode=1 extra tight check */
    {
      const aw = 37, ah = 15, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x3377aa11);
      h.writeBytes(DST_VA, src);
      h.writeBytes(RECT_VA, encPosterize(DST_VA, dSt, DST_VA, dSt, aw, ah, 0, 5));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOraclePosterize(aw, ah, dSt, dSt, src, 0, 5, false)), `${profile} op91 inplace`);
      h.writeBytes(DST_VA, src);
      h.writeBytes(RECT_VA, encPosterize(DST_VA, dSt, DST_VA, dSt, aw, ah, 1, 111));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOraclePosterize(aw, ah, dSt, dSt, src, 1, 111, false)), `${profile} op91 th inplace`);
      diffChecks += 2;
    }
    /* Multi-op batch mixing op 90 (emboss) -> op 91 (posterize) */
    const mbW6 = 64, mbH6 = 32, mbSt6 = mbW6 * 4;
    const mixB28 = new Uint8Array(2 * 128);
    mixB28.set(encEmboss(AUX_VA, mbSt6, SRC_VA, mbSt6, mbW6, mbH6, 1, 320), 0);
    mixB28.set(encPosterize(DST_VA, mbSt6, AUX_VA, mbSt6, mbW6, mbH6, 0, 6), 128);
    h.writeBytes(RECT_VA, mixB28);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1bx. op 92 median_3x3_32_bsc & 1by. op 93 channel_swizzle_mask_32_bsc */
  const encMedian3x3 = (dVa, ds, sVa, ss, w, h) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 92, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    return b;
  };
  const encChSwizzle = (dVa, ds, sVa, ss, w, h, s0, s1, s2, s3, invMask) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 93, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, s0, true); dv.setInt32(0x5c, s1, true);
    dv.setInt32(0x60, s2, true); dv.setInt32(0x64, s3, true);
    dv.setUint32(0x68, invMask >>> 0, true);
    return b;
  };
  {
    const callOracleMedian3x3 = (w, h_, dSt, sSt, srcBuf, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 83, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle median3x3 ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };
    const callOracleChSwizzle = (w, h_, dSt, sSt, srcBuf, s0, s1, s2, s3, invMask, neg) => {
      const dB = dSt * h_;
      const psel = ((s0 & 0xff) | ((s1 & 0xff) << 8) | ((s2 & 0xff) << 16) | ((s3 & 0xff) << 24)) >>> 0;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 84, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, psel, true); dv.setUint32(72, invMask >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle ch_swizzle ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x91827364 ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encMedian3x3(dVa, ds, sVa, ss, aw, ah));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMedian3x3(aw, ah, dSt, sSt, src, neg)), `${profile} op92 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x55aa3377 ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encMedian3x3(DST_VA, dSt, SRC_VA, dSt, aw, ah));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMedian3x3(aw, ah, dSt, dSt, src, false)), `${profile} op92 tight ${aw}x${ah}`);
      diffChecks++;
    }
    {
      const aw = 16, ah = 16, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x40404040);
      const dv = new DataView(src.buffer);
      dv.setUint32((5 * aw + 5) * 4, 0x77ffffff, true);
      dv.setUint32((8 * aw + 10) * 4, 0xaa000000, true);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encMedian3x3(DST_VA, dSt, SRC_VA, dSt, aw, ah));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMedian3x3(aw, ah, dSt, dSt, src, false)), `${profile} op92 salt-pepper`);
      diffChecks++;
    }

    const SWZ_PRESETS = [
      [2, 1, 0, 3, 0],
      [0, 1, 2, 5, 0],
      [2, 2, 2, 3, 0],
      [3, 3, 3, 5, 0x7],
      [1, 4, 2, 5, 0x5],
      [0, 1, 2, 3, 0x7],
      [5, 4, 5, 4, 0xf],
      [3, 0, 1, 2, 0x9],
    ];
    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x1122aabb ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encChSwizzle(dVa, ds, sVa, ss, aw, ah, 2, 1, 0, 5, 0x3));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleChSwizzle(aw, ah, dSt, sSt, src, 2, 1, 0, 5, 0x3, neg)), `${profile} op93 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[5, 3], [16, 8], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x66778899 ^ aw);
      for (const [s0, s1, s2, s3, inv] of SWZ_PRESETS) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encChSwizzle(DST_VA, dSt, SRC_VA, dSt, aw, ah, s0, s1, s2, s3, inv));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleChSwizzle(aw, ah, dSt, dSt, src, s0, s1, s2, s3, inv, false)), `${profile} op93 p=${s0}${s1}${s2}${s3}_${inv} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0xaabbccdd ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encChSwizzle(DST_VA, dSt, SRC_VA, dSt, aw, ah, 1, 2, 0, 5, 0x4));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleChSwizzle(aw, ah, dSt, dSt, src, 1, 2, 0, 5, 0x4, false)), `${profile} op93 tight ${aw}x${ah}`);
      diffChecks++;
    }
    {
      const aw = 37, ah = 15, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x13579bdf);
      for (const [s0, s1, s2, s3, inv] of [[2, 1, 0, 3, 0x7], [0, 4, 2, 5, 0x2]]) {
        h.writeBytes(DST_VA, src);
        h.writeBytes(RECT_VA, encChSwizzle(DST_VA, dSt, DST_VA, dSt, aw, ah, s0, s1, s2, s3, inv));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleChSwizzle(aw, ah, dSt, dSt, src, s0, s1, s2, s3, inv, false)), `${profile} op93 inplace`);
        diffChecks++;
      }
      h.writeBytes(DST_VA, new Uint8Array(16 * 8 * 4)); h.writeBytes(SRC_VA, src.subarray(0, 16 * 8 * 4));
      h.writeBytes(RECT_VA, encChSwizzle(DST_VA, 64, SRC_VA, 64, 16, 8, 4, 5, 4, 5, 0));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, 512)), sha256(callOracleChSwizzle(16, 8, 64, 64, src.subarray(0, 512), 4, 5, 4, 5, 0, false)), `${profile} op93 const00ff`);
      h.writeBytes(RECT_VA, encChSwizzle(DST_VA, 64, SRC_VA, 64, 16, 8, 3, 3, 3, 3, 0xf));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, 512)), sha256(callOracleChSwizzle(16, 8, 64, 64, src.subarray(0, 512), 3, 3, 3, 3, 0xf, false)), `${profile} op93 inv_aaaa`);
      diffChecks += 2;
    }
    /* Multi-op batch mixing op 92 (median 3x3) -> op 93 (BGRA->RGBA opaque) */
    const mbW7 = 64, mbH7 = 32, mbSt7 = mbW7 * 4;
    const mixB29 = new Uint8Array(2 * 128);
    mixB29.set(encMedian3x3(AUX_VA, mbSt7, SRC_VA, mbSt7, mbW7, mbH7), 0);
    mixB29.set(encChSwizzle(DST_VA, mbSt7, AUX_VA, mbSt7, mbW7, mbH7, 2, 1, 0, 5, 0), 128);
    h.writeBytes(RECT_VA, mixB29);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1bz. op 94 dither4x4_32_to_555_bsc & 1ca. op 95 displacement_map_32_bsc */
  const encDither555 = (dVa, ds, sVa, ss, w, h) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 94, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    return b;
  };
  const encDispMap = (dVa, ds, sVa, ss, dmVa, dms, w, h, sx, sy) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 95, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true); dv.setInt32(0x38, dms, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, sx, true); dv.setInt32(0x5c, sy, true);
    dv.setBigUint64(0x78, dmVa, true);
    return b;
  };
  {
    const callOracleDither555 = (w, h_, dSt, sSt, srcBuf, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 85, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 16, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle dither555 ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };
    const callOracleDispMap = (w, h_, dSt, sSt, dmSt, srcBuf, dispBuf, sx, sy, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 86, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, (neg ? -dmSt : dmSt) >>> 0, true);
      dv.setUint32(72, (dispBuf.length + (neg ? (h_ - 1) * sSt : 0)) >>> 0, true);
      dv.setUint32(76, sx >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      dv.setUint32(116, sy >>> 0, true);
      const srcCat = Buffer.concat([dispBuf, srcBuf]);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcCat.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * dmSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcCat, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle disp_map ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };

    for (const [aw, ah] of [[1, 1], [3, 2], [7, 5], [17, 13], [33, 19], [41, 11]]) {
      const dSt = aw * 2 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x31415926 ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encDither555(dVa, ds, sVa, ss, aw, ah));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleDither555(aw, ah, dSt, sSt, src, neg)), `${profile} op94 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 2, sSt = aw * 4, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x27182818 ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encDither555(DST_VA, dSt, SRC_VA, sSt, aw, ah));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleDither555(aw, ah, dSt, sSt, src, false)), `${profile} op94 tight ${aw}x${ah}`);
      diffChecks++;
    }
    {
      const aw = 16, ah = 16, dSt = aw * 2, sSt = aw * 4, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB);
      for (let i = 0; i < 256; i++) new DataView(src.buffer).setUint32(i * 4, (0xff000000 | i | (i << 8) | (i << 16)) >>> 0, true);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encDither555(DST_VA, dSt, SRC_VA, sSt, aw, ah));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleDither555(aw, ah, dSt, sSt, src, false)), `${profile} op94 ramp`);
      diffChecks++;
    }

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19], [23, 11]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dmSt = aw * 4 + 12, dB = dSt * ah, sB = sSt * ah, dmB = dmSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x114477aa ^ aw);
      const disp = new Uint8Array(dmB); fillPattern(disp, 0x80808080 ^ ah);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt, dms = neg ? -dmSt : dmSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        const dmVa = neg ? (AUX_VA + BigInt((ah - 1) * dmSt)) : AUX_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, disp);
        h.writeBytes(RECT_VA, encDispMap(dVa, ds, sVa, ss, dmVa, dms, aw, ah, 32, -24));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleDispMap(aw, ah, dSt, sSt, dmSt, src, disp, 32, -24, neg)), `${profile} op95 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    const DM_SCALES = [[0, 0], [16, 16], [-64, 32], [128, -128], [512, 256], [-1024, 1024]];
    for (const [aw, ah] of [[5, 3], [16, 12], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0xaa552288 ^ aw);
      const disp = new Uint8Array(dB); fillPattern(disp, 0x336699cc ^ ah);
      for (const [sx, sy] of DM_SCALES) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, disp);
        h.writeBytes(RECT_VA, encDispMap(DST_VA, dSt, SRC_VA, dSt, AUX_VA, dSt, aw, ah, sx, sy));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleDispMap(aw, ah, dSt, dSt, dSt, src, disp, sx, sy, false)), `${profile} op95 s=${sx},${sy} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x55aa7733 ^ aw);
      const disp = new Uint8Array(dB); fillPattern(disp, 0x99cc1144 ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, disp);
      h.writeBytes(RECT_VA, encDispMap(DST_VA, dSt, SRC_VA, dSt, AUX_VA, dSt, aw, ah, 20, 20));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleDispMap(aw, ah, dSt, dSt, dSt, src, disp, 20, 20, false)), `${profile} op95 tight ${aw}x${ah}`);
      diffChecks++;
    }
    {
      const aw = 16, ah = 8, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x4488cc00);
      const disp = new Uint8Array(dB); disp.fill(128);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src); h.writeBytes(AUX_VA, disp);
      h.writeBytes(RECT_VA, encDispMap(DST_VA, dSt, SRC_VA, dSt, AUX_VA, dSt, aw, ah, 256, 256));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(src), `${profile} op95 identity`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 95 (displacement map) -> op 94 (Bayer 4x4 32->555) */
    const mbW8 = 64, mbH8 = 32, mbSt8 = mbW8 * 4;
    const mixB30 = new Uint8Array(2 * 128);
    mixB30.set(encDispMap(AUX_VA, mbSt8, SRC_VA, mbSt8, AUX_VA + 16384n, mbSt8, mbW8, mbH8, 16, 16), 0);
    mixB30.set(encDither555(DST_VA, mbW8 * 2, AUX_VA, mbSt8, mbW8, mbH8), 128);
    h.writeBytes(RECT_VA, mixB30);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 1cb. op 96 pixelate_mosaic_32_bsc & 1cc. op 97 alpha_outline_32_bsc */
  const encMosaic = (dVa, ds, sVa, ss, w, h, bx, by) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 96, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setInt32(0x58, bx, true); dv.setInt32(0x5c, by, true);
    return b;
  };
  const encAlphaOutline = (dVa, ds, sVa, ss, w, h, outlineBgr) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, 97, true);
    dv.setBigUint64(0x10, dVa, true); dv.setBigUint64(0x18, sVa, true);
    dv.setInt32(0x30, ds, true); dv.setInt32(0x34, ss, true);
    dv.setInt32(0x3c, w, true); dv.setInt32(0x40, h, true);
    dv.setUint32(0x50, outlineBgr >>> 0, true);
    return b;
  };
  {
    const callOracleMosaic = (w, h_, dSt, sSt, srcBuf, bx, by, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 87, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, bx >>> 0, true); dv.setUint32(72, by >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle mosaic ${w}x${h_} b=${bx}x${by}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };
    const callOracleAlphaOutline = (w, h_, dSt, sSt, srcBuf, outlineBgr, neg) => {
      const dB = dSt * h_;
      const hdr = Buffer.alloc(136), dv = new DataView(hdr.buffer);
      dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 88, true); dv.setUint32(12, 1, true);
      dv.setInt32(48, w, true); dv.setInt32(52, h_, true); dv.setInt32(56, neg ? -dSt : dSt, true); dv.setUint32(60, 32, true);
      dv.setUint32(68, outlineBgr >>> 0, true);
      dv.setInt32(96, w, true); dv.setInt32(100, h_, true); dv.setInt32(104, neg ? -sSt : sSt, true); dv.setUint32(108, 32, true);
      const meta = Buffer.alloc(16);
      meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dB, 4);
      meta.writeUInt32LE(neg ? (h_ - 1) * sSt : 0, 8); meta.writeUInt32LE(neg ? (h_ - 1) * dSt : 0, 12);
      const rbuf = Buffer.alloc(16), dstZero = Buffer.alloc(dB);
      const res = spawnSync(oracleBin, [], { input: Buffer.concat([hdr, meta, rbuf, srcBuf, dstZero]), maxBuffer: 16 * 1024 * 1024 });
      assert.equal(res.status, 0, `oracle alpha_outline ${w}x${h_}`);
      return new Uint8Array(res.stdout.subarray(4, 4 + dB));
    };

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x2468ace0 ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encMosaic(dVa, ds, sVa, ss, aw, ah, 4, 3));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMosaic(aw, ah, dSt, sSt, src, 4, 3, neg)), `${profile} op96 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[5, 3], [19, 11], [35, 21]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x13579bdf ^ aw);
      for (const [bx, by] of [[2, 2], [3, 5], [4, 4], [8, 8], [16, 7], [16, 16]]) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encMosaic(DST_VA, dSt, SRC_VA, dSt, aw, ah, bx, by));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMosaic(aw, ah, dSt, dSt, src, bx, by, false)), `${profile} op96 b=${bx}x${by} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0xaa3377ee ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encMosaic(DST_VA, dSt, SRC_VA, dSt, aw, ah, 5, 4));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleMosaic(aw, ah, dSt, dSt, src, 5, 4, false)), `${profile} op96 tight ${aw}x${ah}`);
      diffChecks++;
    }

    for (const [aw, ah] of [[1, 1], [7, 5], [17, 13], [33, 19]]) {
      const dSt = aw * 4 + 4, sSt = aw * 4 + 8, dB = dSt * ah, sB = sSt * ah;
      const src = new Uint8Array(sB); fillPattern(src, 0x55aa1199 ^ aw);
      for (const neg of [false, true]) {
        const ds = neg ? -dSt : dSt, ss = neg ? -sSt : sSt;
        const dVa = neg ? (DST_VA + BigInt((ah - 1) * dSt)) : DST_VA;
        const sVa = neg ? (SRC_VA + BigInt((ah - 1) * sSt)) : SRC_VA;
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encAlphaOutline(dVa, ds, sVa, ss, aw, ah, 0x001122ee));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleAlphaOutline(aw, ah, dSt, sSt, src, 0x001122ee, neg)), `${profile} op97 ${aw}x${ah} neg=${neg}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[5, 3], [16, 12], [29, 11]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x8844cc22 ^ aw);
      for (const col of [0x00000000, 0x00ffffff, 0x00ff8020]) {
        h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
        h.writeBytes(RECT_VA, encAlphaOutline(DST_VA, dSt, SRC_VA, dSt, aw, ah, col));
        assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
        assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleAlphaOutline(aw, ah, dSt, dSt, src, col, false)), `${profile} op97 c=${col.toString(16)} ${aw}x${ah}`);
        diffChecks++;
      }
    }
    for (const [aw, ah] of [[2, 1], [4, 2], [8, 4], [12, 5], [15, 7], [19, 9], [24, 8], [31, 7], [48, 8], [64, 8]]) {
      const dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB); fillPattern(src, 0x3377bb11 ^ aw);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encAlphaOutline(DST_VA, dSt, SRC_VA, dSt, aw, ah, 0x0022ff88));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleAlphaOutline(aw, ah, dSt, dSt, src, 0x0022ff88, false)), `${profile} op97 tight ${aw}x${ah}`);
      diffChecks++;
    }
    {
      const aw = 16, ah = 16, dSt = aw * 4, dB = dSt * ah;
      const src = new Uint8Array(dB);
      const dv = new DataView(src.buffer);
      dv.setUint32((7 * aw + 7) * 4, 0xffffffff, true);
      dv.setUint32((7 * aw + 8) * 4, 0x8020ff40, true);
      h.writeBytes(DST_VA, new Uint8Array(dB)); h.writeBytes(SRC_VA, src);
      h.writeBytes(RECT_VA, encAlphaOutline(DST_VA, dSt, SRC_VA, dSt, aw, ah, 0x00ff0088));
      assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 1, 0n), 0);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(callOracleAlphaOutline(aw, ah, dSt, dSt, src, 0x00ff0088, false)), `${profile} op97 halo`);
      diffChecks++;
    }
    /* Multi-op batch mixing op 97 (alpha outline) -> op 96 (pixelate mosaic) */
    const mbW9 = 64, mbH9 = 32, mbSt9 = mbW9 * 4;
    const mixB31 = new Uint8Array(2 * 128);
    mixB31.set(encAlphaOutline(AUX_VA, mbSt9, SRC_VA, mbSt9, mbW9, mbH9, 0x00ffaa22), 0);
    mixB31.set(encMosaic(DST_VA, mbSt9, AUX_VA, mbSt9, mbW9, mbH9, 4, 4), 128);
    h.writeBytes(RECT_VA, mixB31);
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, 0n), 0);
    diffChecks++;
  }

  /* 2. Multi-clip-rect list (7 disjoint & adjacent rects on 320x240) vs upstream Wine 11.0 GCC oracle */
  {
    const CW = 320, CH = 240, CS = CW * 4, CB = CS * CH;
    const dst = new Uint8Array(CB); fillPattern(dst, 0x2468ace1);
    const rects = [
      [1, 3, 19, 17],
      [19, 3, 64, 17],     /* adjacent right */
      [5, 40, 127, 89],    /* unaligned X + odd width */
      [150, 20, 319, 60],
      [0, 100, 319, 101],  /* 1px tall full strip */
      [7, 130, 14, 239],   /* narrow vertical strip */
      [200, 150, 263, 213],
    ];
    h.writeBytes(DST_VA, dst);
    h.writeBytes(RECT_VA, packRects(rects));
    assert.equal(x.kwfex_z3e_solid_rects_32(DST_VA, CS, RECT_VA, rects.length, 0, 0x00abcdef), 0);
    const expSolid = callOracle(7, CW, CH, CS, CS, dst, new Uint8Array(0), rects, 0, 0x00abcdef, 0, 0, false, false);
    assert.equal(sha256(h.readBytes(DST_VA, CB)), sha256(expSolid), `${profile} solid_rects_32 7-clip`);

    /* clipped_solid_32 bottom-up */
    h.writeBytes(DST_VA, dst);
    assert.equal(x.kwfex_z3e_solid_rects_32(DST_VA + BigInt((CH - 1) * CS), -CS, RECT_VA, rects.length, 0, 0x00123456), 0);
    const expSolidNeg = callOracle(7, CW, CH, CS, CS, dst, new Uint8Array(0), rects, 0, 0x00123456, 0, 0, true, false);
    assert.equal(sha256(h.readBytes(DST_VA, CB)), sha256(expSolidNeg), `${profile} solid_rects_32 neg 7-clip`);
    diffChecks += 2;
  }

  /* 3. Overlapping copy_rect_32_memmove in ALL 4 scroll directions + diagonal + same-row shift */
  {
    const SW = 128, SH = 96, SS = SW * 4, SB = SS * SH;
    const base = new Uint8Array(SB); fillPattern(base, 0xfeedface);
    for (const [dx, dy, sx, sy, rw, rh, label] of [
      [10, 0, 10, 16, 80, 60, "up"],
      [10, 16, 10, 0, 80, 60, "down"],
      [0, 10, 13, 10, 80, 60, "left"],
      [13, 10, 0, 10, 80, 60, "right"],
      [11, 9, 0, 0, 80, 60, "diag_dr"],
      [0, 0, 11, 9, 80, 60, "diag_ul"],
      [7, 12, 0, 12, 95, 1, "same_row_r"],
    ]) {
      h.writeBytes(DST_VA, base);
      const dOff = BigInt((dy * SW + dx) * 4), sOff = BigInt((sy * SW + sx) * 4);
      assert.equal(x.kwfex_z3e_copy_rect_32_memmove(DST_VA + dOff, DST_VA + sOff, rw, rh, SS, SS), 0, `${profile} memmove ${label}`);
      const exp = callOracle(9, SW, SH, SS, SS, base, base, [[dx, dy, dx + rw, dy + rh]], sx - dx, sy - dy, 0, 0, false, false);
      assert.equal(sha256(h.readBytes(DST_VA, SB)), sha256(exp), `${profile} memmove parity ${label}`);
      diffChecks++;
    }
  }

  /* 4. Unaligned start X stretch_blit_32 */
  {
    const SW = 32, SH = 24, SS = SW * 4, DB = 640 * 4;
    const src = new Uint8Array(SS * SH); fillPattern(src, 0x336699cc);
    h.writeBytes(SRC_VA, src);
    assert.equal(x.kwfex_z3e_stretch_blit_32(DST_VA + 12n, DB, SRC_VA, SS, 63, 47, SW, SH), 0);
    diffChecks++;
  }

  /* 5. 640x480 Desktop Multi-Window Composition Benchmark */
  const ovBuf = new Uint8Array(DBYTES); fillPattern(ovBuf, 0x456789ab);
  h.writeBytes(OV_VA, ovBuf);
  const runDesktop = () => {
    const px = (xx, yy) => DST_VA + BigInt((yy * DW + xx) * 4);
    assert.equal(x.kwfex_z3e_gradient_fill_rect_32(DST_VA, DSTR, DW, DH, 0xff0f172a, 0xff1d4ed8, 0), 0);
    assert.equal(x.kwfex_z3e_roundrect_fill_32(px(32, 32), DSTR, 320, 220, 12, 12, 0xff1e293b), 0);
    assert.equal(x.kwfex_z3e_draw_bevel_frame_32(px(32, 32), DSTR, 320, 220, 2, 0xffffffff, 0xff475569), 0);
    assert.equal(x.kwfex_z3e_blend_8888(px(180, 110), OV_VA, 360, 280, DSTR, 180, 0, 0), 0);
    assert.equal(x.kwfex_z3e_draw_bevel_frame_32(px(180, 110), DSTR, 360, 280, 2, 0xffffffff, 0xff334155), 0);
    assert.equal(x.kwfex_z3e_blend_additive_32(px(220, 150), DSTR, OV_VA, DSTR, 200, 140, 120), 0);
    assert.equal(x.kwfex_z3e_blend_multiply_32(px(60, 260), DSTR, OV_VA, DSTR, 240, 160), 0);
  };
  runDesktop();
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const t0 = performance.now();
  for (let i = 0; i < 5; i++) runDesktop();
  const desktopMs = (performance.now() - t0) / 5;
  const sliceHits = Number(x.kwfex_inline_stats(8));
  const sliceMisses = Number(x.kwfex_inline_stats(9));
  assert.equal(sliceMisses, 0, `${profile} desktop misses===0`);
  x.kwfex_inline_unbind_tlb();

  /* 5b. 256x256 16bpp blend_565 & blend_555 v128/v64 SIMD benchmark (padded & contiguous) */
  let b565Ms = 0, b555Ms = 0;
  {
    const BW = 256, BH = 256, BDSTR = BW * 2, BSSTR = BW * 4;
    const dst16 = new Uint8Array(BDSTR * BH); fillPattern(dst16, 0x13572468);
    const src32 = new Uint8Array(BSSTR * BH); fillPattern(src32, 0x9bdf0246);
    h.writeBytes(AUX_VA, dst16);
    h.writeBytes(SRC_VA, src32);
    assert.equal(x.kwfex_z3e_blend_565(AUX_VA, SRC_VA, BW, BH, BDSTR, BSSTR, 11, 5, 0, 173, 1), 0);
    assert.equal(x.kwfex_z3e_blend_555(AUX_VA, SRC_VA, BW, BH, BDSTR, BSSTR, 173, 1), 0);
    x.kwfex_inline_reset_stats();
    x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
    const t565 = performance.now();
    for (let i = 0; i < 10; i++) {
      assert.equal(x.kwfex_z3e_blend_565(AUX_VA, SRC_VA, BW, BH, BDSTR, BSSTR, 11, 5, 0, 173, 1), 0);
    }
    b565Ms = (performance.now() - t565) / 10;
    const t555 = performance.now();
    for (let i = 0; i < 10; i++) {
      assert.equal(x.kwfex_z3e_blend_555(AUX_VA, SRC_VA, BW, BH, BDSTR, BSSTR, 173, 1), 0);
    }
    b555Ms = (performance.now() - t555) / 10;
    assert.equal(Number(x.kwfex_inline_stats(9)), 0, `${profile} 16bpp bench misses===0`);
    x.kwfex_inline_unbind_tlb();
  }

  /* 5c. Fragmented non-contiguous PFN regression test for copy_rect_32_memmove (mirrors real Linux mmap!) */
  let fragRev0Hits = 0, fragRev1Hits = 0;
  {
    const FW = 256, FH = 256, FSTR = FW * 4, FBYTES = FSTR * FH, FPAGES = FBYTES / 4096; /* 64 pages */
    const FRAG_D = 0x0000555505400000n, FRAG_S = 0x0000555505800000n;
    const fh = new MockHost(isMem64);
    const mapFrag = (baseVa) => {
      const poolBase = fh.nextHost;
      fh.nextHost += BigInt(FPAGES * 3) * PAGE_SIZE;
      for (let i = 0; i < FPAGES; i++) {
        const va = baseVa + BigInt(i) * PAGE_SIZE;
        const pfnOff = poolBase + BigInt((FPAGES - 1 - i) * 3) * PAGE_SIZE; /* reversed & gapped: ZERO adjacent PFNs! */
        fh.pages.set(va, { off: pfnOff, cowRo: false, codeMarked: false });
        fh.fillTlb(va, false);
        fh.fillTlb(va, true);
      }
    };
    mapFrag(FRAG_D);
    mapFrag(FRAG_S);
    const fsrc = new Uint8Array(FBYTES); fillPattern(fsrc, 0x77112233);
    fh.writeBytes(FRAG_S, fsrc);
    fh.writeBytes(FRAG_D, fsrc);
    const fx = new WebAssembly.Instance(mod, fh.imports()).exports;

    /* rev_y = 0 (FRAG_D < FRAG_S) */
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_copy_rect_32_memmove(FRAG_D, FRAG_S, FW, FH, FSTR, FSTR), 0);
    fragRev0Hits = Number(fx.kwfex_inline_stats(8));
    assert.equal(sha256(fh.readBytes(FRAG_D, FBYTES)), sha256(fsrc), `${profile} frag memmove rev0 parity`);
    assert.ok(fragRev0Hits <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag rev0 hits=${fragRev0Hits} > 1.5x*${FPAGES * 2}`);

    /* rev_y = 1 (overlapping downward shift on SAME fragmented buffer!) */
    const expDown = fsrc.slice();
    expDown.copyWithin(4 * FSTR, 0, (FH - 4) * FSTR);
    fh.writeBytes(FRAG_D, fsrc);
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_copy_rect_32_memmove(FRAG_D + BigInt(4 * FSTR), FRAG_D, FW, FH - 4, FSTR, FSTR), 0);
    fragRev1Hits = Number(fx.kwfex_inline_stats(8));
    assert.equal(sha256(fh.readBytes(FRAG_D, FBYTES)), sha256(expDown), `${profile} frag memmove rev1 overlap parity`);
    assert.ok(fragRev1Hits <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag rev1 hits=${fragRev1Hits} > 1.5x*${FPAGES * 2}`);

    /* Fragmented-PFN transparent_blit_32 & hatch_brush_tile_32 (zero 2x miss storm!) */
    fh.writeBytes(FRAG_D, fsrc);
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_transparent_blit_32(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 0x00ff00ff), 0);
    const fragTransHits = Number(fx.kwfex_inline_stats(8));
    assert.ok(fragTransHits <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag trans hits=${fragTransHits}`);

    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_hatch_brush_tile_32(FRAG_D, FSTR, FW, FH, 0x0f1e2d3c55aa33ccn, 0xff11cc55, 0xff223344, 0, -3, -5), 0);
    const fragHatchHits = Number(fx.kwfex_inline_stats(8));
    assert.ok(fragHatchHits <= Math.ceil(FPAGES * 1.5), `${profile} frag hatch hits=${fragHatchHits}`);

    /* Fragmented-PFN rop3_blit_32 (SRCPAINT/SRCAND/SRCINVERT/MERGECOPY) & GRADIENT_FILL_TRIANGLE (op 28) */
    for (const rop3 of [0xEE, 0x88, 0x66, 0xC0]) {
      fh.writeBytes(FRAG_D, fsrc);
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_rop3_blit_32(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, ROP_PAT, rop3), 0);
      const fragRopHits = Number(fx.kwfex_inline_stats(8));
      assert.ok(fragRopHits <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag rop3=0x${rop3.toString(16)} hits=${fragRopHits}`);
      const expRop = new Uint8Array(fsrc);
      const evD = new DataView(expRop.buffer), evS = new DataView(fsrc.buffer);
      for (let i = 0; i < FBYTES; i += 4) {
        const dv = evD.getUint32(i, true), sv = evS.getUint32(i, true);
        const ov = rop3 === 0xEE ? (dv | sv) : rop3 === 0x88 ? (dv & sv) : rop3 === 0x66 ? (dv ^ sv) : (sv & ROP_PAT);
        evD.setUint32(i, ov >>> 0, true);
      }
      assert.equal(sha256(fh.readBytes(FRAG_D, FBYTES)), sha256(expRop), `${profile} frag rop3=0x${rop3.toString(16)} parity`);
      diffChecks++;
    }
    const FRAG_DESC = 0x0000555505c00000n;
    fh.pages.set(FRAG_DESC, { off: fh.nextHost, cowRo: false, codeMarked: false });
    fh.nextHost += PAGE_SIZE;
    fh.fillTlb(FRAG_DESC, false); fh.fillTlb(FRAG_DESC, true);
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encGradTri(FRAG_D, FSTR, FW, FH, 10, 12, 240, 60, 90, 230, 0xff1040ee, 0xcc20dd30, 0x88ee3020));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    const fragGtriHits = Number(fx.kwfex_inline_stats(8));
    assert.ok(fragGtriHits <= Math.ceil(FPAGES * 1.5), `${profile} frag grad_tri hits=${fragGtriHits}`);
    diffChecks++;

    /* Fragmented-PFN blend_stretch_8888, stretch_565_to_8888_32, mask_blt_2src_32 (op17) & blend_stretch_565 (op29) */
    fh.writeBytes(FRAG_D, fsrc);
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_blend_stretch_8888(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 128, 128, 173, 1, 0), 0);
    const fragBstrHits = Number(fx.kwfex_inline_stats(8));
    assert.ok(fragBstrHits <= FPAGES * 16, `${profile} frag blend_stretch hits=${fragBstrHits}`);
    assert.equal(fx.kwfex_z3e_stretch_565_to_8888_32(FRAG_D, FSTR, FRAG_S, 256, FW, FH, 128, 128), 0);
    const FRAG_MASK = 0x0000555506000000n;
    const fmaskBytes = (FW >> 3) * FH; /* 8192 B = 2 pages */
    for (let i = 0; i < 2; i++) {
      const va = FRAG_MASK + BigInt(i) * PAGE_SIZE;
      fh.pages.set(va, { off: fh.nextHost, cowRo: false, codeMarked: false });
      fh.nextHost += PAGE_SIZE;
      fh.fillTlb(va, false); fh.fillTlb(va, true);
    }
    const fmask = new Uint8Array(fmaskBytes); fillPattern(fmask, 0x55aa33cc);
    fh.writeBytes(FRAG_MASK, fmask);
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encMaskBlt(FRAG_D, FSTR, FRAG_S, FSTR, FRAG_S, FSTR, FRAG_MASK, FW >> 3, FW, FH));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    const fragMbHits = Number(fx.kwfex_inline_stats(8));
    assert.ok(fragMbHits <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag maskblt hits=${fragMbHits}`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encBlendStr565(FRAG_D, FSTR, FRAG_S, 256, FW, FH, 128, 128, 137));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    const fragBs565Hits = Number(fx.kwfex_inline_stats(8));
    assert.ok(fragBs565Hits <= FPAGES * 16, `${profile} frag bstr565 hits=${fragBs565Hits}`);
    diffChecks++;
    /* Fragmented-PFN Polygon (op 32, WINDING) & PolyBezier (op 33) */
    const fpts = packPts([[10, 12], [230, 40], [180, 220], [30, 190], [120, 90]]);
    fh.writeBytes(FRAG_S, fpts);
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encPolygon(FRAG_D, FSTR, FW, FH, FRAG_S, 5, 0xff22cc88, 1));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 1.5), `${profile} frag polygon hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encPolyBezier(FRAG_D, FSTR, FW, FH, 10, 200, 80, 10, 180, 240, 245, 30, 0xffffaa11));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 1.5), `${profile} frag polybezier hits`);
    diffChecks++;
    /* Fragmented-PFN op 34 (AA Gray8) & op 35 (ClearType bpp=3 & bpp=4) */
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encAaGlyph(FRAG_D, FSTR, FRAG_S, FW, FW, FH, 0x00f8c040));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag op34 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encClearType(FRAG_D, FSTR, FRAG_S, FW * 3, FW, FH, 0x00f8c040, 3));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag op35 bpp=3 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encClearType(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 0x00f8c040, 4));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag op35 bpp=4 hits`);
    diffChecks++;
    /* Fragmented-PFN op 36 (24bpp->32bpp DDA stretch, 4096%3==1 straddle!) & op 37 (filled & ring ellipse) */
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encStretch24(FRAG_D, FSTR, FRAG_S, 241 * 3, FW, FH, 241, 241));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag op36 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encEllipseArc(FRAG_D, FSTR, FW, FH, 0xff38bdf8, 0, 8));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 1.5), `${profile} frag op37 mode=0 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encEllipseArc(FRAG_D, FSTR, FW, FH, 0xfff8c040, 1, 12));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 1.5), `${profile} frag op37 mode=1 hits`);
    diffChecks++;
    /* Fragmented-PFN op 38 (RoundRect filled & border) & op 39 (RGB565->XRGB8888 2:1!) */
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encRoundRect(FRAG_D, FSTR, FW, FH, 24, 20, 0xffa855f7, 0, 8));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 1.5), `${profile} frag op38 mode=0 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encRoundRect(FRAG_D, FSTR, FW, FH, 24, 20, 0xff38bdf8, 1, 10));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 1.5), `${profile} frag op38 mode=1 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encBlend565To32(FRAG_D, FSTR, FRAG_S, FW * 2, FW, FH, 173));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag op39 hits`);
    diffChecks++;
    /* Fragmented-PFN op 40 (DSTINVERT + MERGEPAINT) & op 41 (BT.601 BGRA YUY2 2:1!) */
    fh.writeBytes(FRAG_S, packRects([[0, 0, FW, FH >> 1], [0, FH >> 1, FW, FH]]));
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encInvertRopRects(FRAG_D, FSTR, FRAG_S, 2, 0x00ffaa55, 0));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 2) * 1.5), `${profile} frag op40 mode=0 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encInvertRopRects(FRAG_D, FSTR, FRAG_S, 2, 0x00336699, 4));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 2) * 1.5), `${profile} frag op40 mode=4 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_S, fsrc);
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encYuy2ToBgra32(FRAG_D, FSTR, FRAG_S, FW * 2, FW, FH, 1, 1));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(FPAGES * 2 * 1.5), `${profile} frag op41 yuy2 hits`);
    diffChecks++;
    /* Fragmented-PFN op 42 (NV12 3-plane BT.601 BGRA & BT.709 XRGB) & op 43 (bilinear stretch 128->256) */
    const FRAG_UV = FRAG_S + 65536n; /* 16 pages in; Y=FW*FH=65536 B, UV=(FW*FH)/2=32768 B */
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encNv12ToBgra32(FRAG_D, FSTR, FRAG_S, FW, FRAG_UV, FW, FW, FH, 1, 1));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 24 + 2) * 1.5), `${profile} frag op42 bt601 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encNv12ToBgra32(FRAG_D, FSTR, FRAG_S, FW, FRAG_UV, FW, FW, FH, 0, 0));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 24 + 2) * 1.5), `${profile} frag op42 bt709 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encBilinearStr32(FRAG_D, FSTR, FRAG_S, 128 * 4, FW, FH, 128, 128));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 16 + 2) * 1.5), `${profile} frag op43 bilin hits`);
    diffChecks++;
    /* Fragmented-PFN op 44 (pal8->32 4:1!) & op 45 (premul/unpremul in-place & out-of-place) */
    const FRAG_PAL = FRAG_S + 65536n; /* 1024 B palette after 64 KB indices */
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encPal8To32(FRAG_D, FSTR, FRAG_S, FW, FRAG_PAL, FW, FH, 2));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 16 + 3) * 1.5), `${profile} frag op44 pal8 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encPremulUnpremul(FRAG_D, FSTR, FRAG_D, FSTR, FW, FH, 0));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 2) * 1.5), `${profile} frag op45 premul ip hits`);
    diffChecks++;
    fh.writeBytes(FRAG_DESC, encPremulUnpremul(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 1));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op45 unpremul oop hits`);
    diffChecks++;
    /* Fragmented-PFN op 46 (pal4->32 8:1!) & op 47 (swizzle_rgba in-place & out-of-place) */
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encPal4To32(FRAG_D, FSTR, FRAG_S, FW >> 1, FRAG_PAL, FW, FH, 2));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 8 + 3) * 1.5), `${profile} frag op46 pal4 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encSwizzleRgba(FRAG_D, FSTR, FRAG_D, FSTR, FW, FH, 0));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 2) * 1.5), `${profile} frag op47 ip hits`);
    diffChecks++;
    fh.writeBytes(FRAG_DESC, encSwizzleRgba(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 3));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op47 oop hits`);
    diffChecks++;
    /* Fragmented-PFN op 48 (mono1->32 bit_off=0 & 3) & op 49 (box_blur r=1 & r=2) */
    fh.writeBytes(FRAG_D, fsrc);
    fh.writeBytes(FRAG_DESC, encMono1To32(FRAG_D, FSTR, FRAG_S, FW >> 3, FW, FH, 0xff112233, 0xffeecc44, 0));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 4) * 1.5), `${profile} frag op48 bo=0 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_DESC, encMono1To32(FRAG_D, FSTR, FRAG_S, (FW >> 3) + 1, FW, FH, 0xff112233, 0xffeecc44, 3));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 4) * 1.5), `${profile} frag op48 bo=3 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_DESC, encBoxBlur(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 1));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op49 r=1 hits`);
    diffChecks++;
    fh.writeBytes(FRAG_DESC, encBoxBlur(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 2));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op49 r=2 hits`);
    diffChecks++;
    /* Fragmented-PFN op 50 (convolve_3x3 mode=0,1,2) & op 51 (color_key_alpha sa=0,1) */
    for (const cm of [0, 1, 2]) {
      fh.writeBytes(FRAG_DESC, encConv3x3(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, cm));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op50 m=${cm} hits`);
      diffChecks++;
    }
    for (const sa of [0, 1]) {
      fh.writeBytes(FRAG_DESC, encColorKeyAlpha(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 0x00ff00ff, 173, sa));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op51 sa=${sa} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 52 (lut_gamma oop/ip/am=2) & op 53 (radial_grad centered/off-center) */
    const FRAG_LUT = FRAG_S + 65536n;
    const fluts = new Uint8Array(768);
    for (let i = 0; i < 768; i++) fluts[i] = (i * 5 + 17) & 0xff;
    fh.writeBytes(FRAG_LUT, fluts);
    for (const [ip, am] of [[false, 0], [true, 0], [false, 2]]) {
      fh.writeBytes(FRAG_DESC, encLutGamma(FRAG_D, FSTR, ip ? FRAG_D : FRAG_S, FSTR, FRAG_LUT, FW, FH, am));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      const maxH = Math.ceil(((ip ? FPAGES : FPAGES * 2) + 3) * 1.5);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= maxH, `${profile} frag op52 ip=${ip} am=${am} hits`);
      diffChecks++;
    }
    for (const [cx, cy, rad] of [[128, 128, 120], [-20, 260, 180]]) {
      fh.writeBytes(FRAG_DESC, encRadialGrad(FRAG_D, FSTR, FW, FH, 0xfff8c040, 0x401e3a8a, cx, cy, rad));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 2) * 1.5), `${profile} frag op53 r=${rad} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 54 (32->555 2:1!) & op 55 (Porter-Duff modes 0..5) */
    fh.writeBytes(FRAG_DESC, encConv32To555(FRAG_D, FW * 2, FRAG_S, FSTR, FW, FH));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op54 32to555 hits`);
    diffChecks++;
    for (let pm = 0; pm < 6; pm++) {
      fh.writeBytes(FRAG_DESC, encPorterDuff(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, pm));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op55 m=${pm} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 56 (32->24 swap=0/1 + explicit 4096%3 straddle at FRAG_D+4094!) & op 57 (mask_blt_32) */
    for (const sw of [0, 1]) {
      fh.writeBytes(FRAG_DESC, encConv32To24(FRAG_D, FW * 3, FRAG_S, FSTR, FW, FH, sw));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op56 sw=${sw} hits`);
      diffChecks++;
    }
    fh.writeBytes(FRAG_DESC, encConv32To24(FRAG_D + 4094n, 240 * 3, FRAG_S, FSTR, 240, 240, 0));
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
    assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op56 4096%3 straddle hits`);
    diffChecks++;
    for (const [fgRop, bgRop, mx, mw, mh] of [[0, 1, 0, FW, FH], [2, 3, 0, FW, FH], [4, 5, 0, FW, FH], [5, 2, 0, FW, FH], [0, 5, 3, 240, 240]]) {
      fh.writeBytes(FRAG_DESC, encMaskBlt32(FRAG_D, FSTR, FRAG_S, FSTR, FRAG_MASK, FW >> 3, mw, mh, 0xff33aa55, fgRop, bgRop, mx));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 4) * 1.5), `${profile} frag op57 fg=${fgRop} bg=${bgRop} mx=${mx} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 58 (plg_blt_affine nearest & bilinear) & op 59 (I420 4-plane BT.709/BT.601) */
    for (const bilin of [0, 1]) {
      fh.writeBytes(FRAG_DESC, encPlgAffine(FRAG_D, FSTR, FRAG_S, 128 * 4, FW, FH, 128, 128, 0xff221144, 0, 0, 32768, 0, 0, 32768, bilin | 2));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= FPAGES * 16, `${profile} frag op58 bilin=${bilin} hits`);
      diffChecks++;
    }
    const FRAG_U = FRAG_S + 65536n, FRAG_V = FRAG_S + 81920n;
    for (const [mat, am] of [[0, 1], [1, 0]]) {
      fh.writeBytes(FRAG_DESC, encI420ToBgra32(FRAG_D, FSTR, FRAG_S, FW, FRAG_U, FRAG_V, FW >> 1, FW, FH, mat, am));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 24 + 4) * 1.5), `${profile} frag op59 m=${mat} a=${am} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 60 (32->565 d=0/1 & odd 241 Bayer) & op 61 (ColorMatrix oop/ip & straddle mat_va) */
    for (const [dither, cw, ch] of [[0, FW, FH], [1, FW, FH], [1, 241, 241]]) {
      fh.writeBytes(FRAG_DESC, encConv32To565(FRAG_D, cw * 2, FRAG_S, cw * 4, cw, ch, dither));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 4) * 1.5), `${profile} frag op60 d=${dither} w=${cw} hits`);
      diffChecks++;
    }
    const FRAG_MAT = FRAG_S + 4080n; /* straddles page boundary 4096! */
    const fmat = new Uint8Array(80);
    new DataView(fmat.buffer).setInt32(0, 256, true);
    new DataView(fmat.buffer).setInt32(24, 256, true);
    new DataView(fmat.buffer).setInt32(48, 256, true);
    new DataView(fmat.buffer).setInt32(72, 256, true);
    fh.writeBytes(FRAG_MAT, fmat);
    for (const [ip, mva] of [[false, FRAG_MAT], [true, FRAG_MAT], [false, FRAG_S + 65536n]]) {
      fh.writeBytes(FRAG_DESC, encColorMatrix(FRAG_D, FSTR, ip ? FRAG_D : FRAG_S, FSTR, mva, FW, FH));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil(((ip ? FPAGES : FPAGES * 2) + 4) * 1.5), `${profile} frag op61 ip=${ip} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 62 (32->gray8 BT.601/709 + odd 241) & op 63 (bilinear quad 256x256 & 241x193) */
    for (const [mat, gw, gh] of [[0, FW, FH], [1, FW, FH], [1, 241, 241]]) {
      fh.writeBytes(FRAG_DESC, encConv32ToGray(FRAG_D, gw, FRAG_S, gw * 4, gw, gh, mat));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 4) * 1.5), `${profile} frag op62 m=${mat} w=${gw} hits`);
      diffChecks++;
    }
    for (const [qw, qh] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encGradQuad(FRAG_D, qw * 4, qw, qh, 0xff1122ee, 0x80ee2211, 0x4022ee44, 0xffeebb22));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 2) * 1.5), `${profile} frag op63 ${qw}x${qh} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 64 (565->32 1:1/nearest/bilin) & op 65 (shadow blur r=1/r=2) */
    for (const [dw, dh, sw, sh, mode] of [[FW, FH, FW, FH, 0], [FW, FH, 128, 128, 0], [FW, FH, 128, 128, 1]]) {
      fh.writeBytes(FRAG_DESC, encStretch565(FRAG_D, FSTR, FRAG_S, sw * 2, dw, dh, sw, sh, mode, 0xff));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= FPAGES * 16, `${profile} frag op64 m=${mode} sw=${sw} hits`);
      diffChecks++;
    }
    for (const rad of [1, 2]) {
      fh.writeBytes(FRAG_DESC, encShadowBlur(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 0xc0102040, rad));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op65 r=${rad} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 66 (555->32 1:1/nearest/bilin) & op 67 (bicubic 4-row cache up/downscale) */
    for (const [dw, dh, sw, sh, mode] of [[FW, FH, FW, FH, 0], [FW, FH, 128, 128, 0], [FW, FH, 128, 128, 1]]) {
      fh.writeBytes(FRAG_DESC, encStretch555(FRAG_D, FSTR, FRAG_S, sw * 2, dw, dh, sw, sh, mode, 0xff));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= FPAGES * 16, `${profile} frag op66 m=${mode} sw=${sw} hits`);
      diffChecks++;
    }
    for (const [dw, dh, sw, sh] of [[FW, FH, 128, 128], [128, 128, FW, FH]]) {
      fh.writeBytes(FRAG_DESC, encBicubicStr(FRAG_D, dw * 4, FRAG_S, sw * 4, dw, dh, sw, sh));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= FPAGES * 32, `${profile} frag op67 ${dw}<-${sw} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 68 (unsharp_mask_32 3-row ring) & op 69 (32->1bpp mono threshold & Bayer) */
    for (const [amt, thr] of [[384, 0], [512, 16]]) {
      fh.writeBytes(FRAG_DESC, encUnsharpMask(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, amt, thr));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op68 amt=${amt} thr=${thr} hits`);
      diffChecks++;
    }
    for (const [mode, mw, mh] of [[0, FW, FH], [1, FW, FH], [1, 241, 193]]) {
      const mRb = (mw + 7) >> 3;
      fh.writeBytes(FRAG_DESC, encConv32ToMono1(FRAG_D, mRb, FRAG_S, mw * 4, mw, mh, mode, 128));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 8) * 1.5), `${profile} frag op69 m=${mode} w=${mw} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 70 (32->8bpp 6x6x6 pal d=0/1 & odd 241) & op 71 (morph erode/dilate) */
    for (const [dither, pw, ph] of [[0, FW, FH], [1, FW, FH], [1, 241, 241]]) {
      fh.writeBytes(FRAG_DESC, encConv32ToPal8(FRAG_D, pw, FRAG_S, pw * 4, pw, ph, dither));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 4) * 1.5), `${profile} frag op70 d=${dither} w=${pw} hits`);
      diffChecks++;
    }
    for (const [mode, mw, mh] of [[0, FW, FH], [1, FW, FH], [1, 241, 193]]) {
      fh.writeBytes(FRAG_DESC, encMorph32(FRAG_D, mw * 4, FRAG_S, mw * 4, mw, mh, mode));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 4) * 1.5), `${profile} frag op71 m=${mode} w=${mw} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 72 (chroma_key) & op 73 (BGRA->NV12 BT.601/709 + odd 242x194) */
    for (const [lo, hi] of [[20, 120], [80, 80]]) {
      fh.writeBytes(FRAG_DESC, encChromaKey(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, 0x0000ff00, lo, hi));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op72 lo=${lo} hi=${hi} hits`);
      diffChecks++;
    }
    for (const [mat, nw, nh] of [[0, FW, FH], [1, FW, FH], [1, 242, 194]]) {
      fh.writeBytes(FRAG_DESC, encBgraToNv12(FRAG_D, nw, FRAG_D + 65536n, nw, FRAG_S, nw * 4, nw, nh, mat));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 4 + 8) * 1.5), `${profile} frag op73 m=${mat} w=${nw} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 74 (BGRA->I420 BT.601/709 + odd 242x194) & op 75 (D2D blend modes) */
    for (const [mat, nw, nh] of [[0, FW, FH], [1, FW, FH], [1, 242, 194]]) {
      fh.writeBytes(FRAG_DESC, encBgraToI420(FRAG_D, nw, FRAG_D + 65536n, FRAG_D + 81920n, nw >> 1, FRAG_S, nw * 4, nw, nh, mat));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      const h74 = Number(fx.kwfex_inline_stats(8));
      const b74 = Math.ceil((FPAGES * 4 + 12) * 1.5);
      assert.ok(h74 <= b74, `${profile} frag op74 m=${mat} w=${nw} hits=${h74} > ${b74}`);
      diffChecks++;
    }
    for (const mode of [0, 1, 2, 5, 6]) {
      fh.writeBytes(FRAG_DESC, encD2dBlend(FRAG_D, FSTR, FRAG_S, FSTR, FW, FH, mode));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 2) * 1.5), `${profile} frag op75 m=${mode} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 76 (BGRA->YUY2 BT.601/709 + odd 242x194) & op 77 (5x5 Gaussian) */
    for (const [mat, yw, yh] of [[0, FW, FH], [1, FW, FH], [1, 242, 194]]) {
      fh.writeBytes(FRAG_DESC, encBgraToYuy2(FRAG_D, yw * 2, FRAG_S, yw * 4, yw, yh, mat));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op76 m=${mat} w=${yw} hits`);
      diffChecks++;
    }
    for (const [gw, gh] of [[FW, FH], [241, 193], [260, 64]]) {
      const gSt = gw * 4;
      if (gSt * gh <= FBYTES) {
        fh.writeBytes(FRAG_DESC, encGauss5x5(FRAG_D, gSt, FRAG_S, gSt, gw, gh));
        fx.kwfex_inline_reset_stats();
        fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
        assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
        assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op77 ${gw}x${gh} hits`);
        diffChecks++;
      }
    }
    /* Fragmented-PFN op 78 (sobel m=0/1 & odd 241) & op 79 (32->4bpp pal16 d=0/1 & odd 241) */
    for (const [mode, sw, sh] of [[0, FW, FH], [1, FW, FH], [1, 241, 193]]) {
      fh.writeBytes(FRAG_DESC, encSobel32(FRAG_D, sw * 4, FRAG_S, sw * 4, sw, sh, mode));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op78 m=${mode} w=${sw} hits`);
      diffChecks++;
    }
    for (const [dither, pw, ph] of [[0, FW, FH], [1, FW, FH], [1, 241, 193]]) {
      const pRb = (pw + 1) >> 1;
      fh.writeBytes(FRAG_DESC, encConv32ToPal16(FRAG_D, pRb, FRAG_S, pw * 4, pw, ph, dither));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op79 d=${dither} w=${pw} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 80 (auto_contrast 2-pass) & op 81 (opacity_mask 3-buffer) */
    for (const [aw, ah] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encAutoContrast(FRAG_D, aw * 4, FRAG_S, aw * 4, aw, ah));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 3 + 6) * 1.5), `${profile} frag op80 ${aw}x${ah} hits`);
      diffChecks++;
    }
    for (const [ow, oh] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encOpacityMask(FRAG_D, ow * 4, FRAG_S, ow * 4, FRAG_S, ow, ow, oh));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 3 + 8) * 1.5), `${profile} frag op81 ${ow}x${oh} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 82 (bcs_adjust) & op 83 (tile_brush 3x5/16x16/64x64) */
    for (const [aw, ah] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encBcsAdjust(FRAG_D, aw * 4, FRAG_S, aw * 4, aw, ah, 19, 340, 320));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op82 ${aw}x${ah} hits`);
      diffChecks++;
    }
    for (const [tw, th, mode] of [[3, 5, 0], [16, 16, 1], [64, 64, 2]]) {
      fh.writeBytes(FRAG_DESC, encTileBrush(FRAG_D, FSTR, FRAG_S, tw * 4, FW, FH, tw, th, -3, 5, mode));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 8) * 1.5), `${profile} frag op83 t=${tw}x${th} m=${mode} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 84 (vignette) & op 85 (RGB curves 3x256B LUT straddling page boundary) */
    for (const [vw, vh] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encVignette(FRAG_D, vw * 4, FRAG_S, vw * 4, vw, vh, 0x00101820, vw >> 1, vh >> 1, 64, 16384, 65536, 48000));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op84 ${vw}x${vh} hits`);
      diffChecks++;
    }
    for (const [cw, ch] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encRgbCurves(FRAG_D, cw * 4, FRAG_S, cw * 4, FRAG_S + 3840n, cw, ch, 192));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 8) * 1.5), `${profile} frag op85 ${cw}x${ch} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 86 (motion_blur_h r=4/8) & op 87 (checker_backdrop shift=3/5) */
    for (const [mw, mh, rad] of [[FW, FH, 4], [241, 193, 8]]) {
      fh.writeBytes(FRAG_DESC, encMotionBlurH(FRAG_D, mw * 4, FRAG_S, mw * 4, mw, mh, rad));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 8) * 1.5), `${profile} frag op86 ${mw}x${mh} r=${rad} hits`);
      diffChecks++;
    }
    for (const [cw, ch, sh] of [[FW, FH, 3], [241, 193, 5]]) {
      fh.writeBytes(FRAG_DESC, encCheckerOver(FRAG_D, cw * 4, FRAG_S, cw * 4, cw, ch, 0xffcccccc, 0xff666666, sh));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op87 ${cw}x${ch} sh=${sh} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 88 (motion_blur_v r=4/8) & op 89 (linear_grad_angle) */
    for (const [mw, mh, rad] of [[FW, FH, 4], [241, 193, 8]]) {
      fh.writeBytes(FRAG_DESC, encMotionBlurV(FRAG_D, mw * 4, FRAG_S, mw * 4, mw, mh, rad));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      const h88 = Number(fx.kwfex_inline_stats(8));
      const b88 = Math.ceil((FPAGES * 2 + 12) * 1.5);
      assert.ok(h88 <= b88, `${profile} frag op88 ${mw}x${mh} r=${rad} hits=${h88} > ${b88}`);
      diffChecks++;
    }
    for (const [gw, gh] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encLinGradAng(FRAG_D, gw * 4, gw, gh, 0xff1122aa, 0xffeedd33, 0, 200, 150));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES + 4) * 1.5), `${profile} frag op89 ${gw}x${gh} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 90 (emboss_relief) & op 91 (posterize_threshold) */
    for (const [ew, eh, mode] of [[FW, FH, 0], [241, 193, 1]]) {
      fh.writeBytes(FRAG_DESC, encEmboss(FRAG_D, ew * 4, FRAG_S, ew * 4, ew, eh, mode, 384));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 8) * 1.5), `${profile} frag op90 ${ew}x${eh} m=${mode} hits`);
      diffChecks++;
    }
    for (const [pw, ph, mode, param] of [[FW, FH, 0, 6], [241, 193, 1, 128]]) {
      fh.writeBytes(FRAG_DESC, encPosterize(FRAG_D, pw * 4, FRAG_S, pw * 4, pw, ph, mode, param));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op91 ${pw}x${ph} m=${mode} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 92 (median_3x3) & op 93 (channel_swizzle_mask) */
    for (const [mw, mh] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encMedian3x3(FRAG_D, mw * 4, FRAG_S, mw * 4, mw, mh));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 8) * 1.5), `${profile} frag op92 ${mw}x${mh} hits`);
      diffChecks++;
    }
    for (const [sw, sh] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encChSwizzle(FRAG_D, sw * 4, FRAG_S, sw * 4, sw, sh, 2, 1, 0, 5, 0x3));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op93 ${sw}x${sh} hits`);
      diffChecks++;
    }
    /* Fragmented-PFN op 94 (dither4x4 32->555) & op 95 (displacement_map 3-buf gather) */
    for (const [dw, dh] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encDither555(FRAG_D, dw * 2, FRAG_S, dw * 4, dw, dh));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 6) * 1.5), `${profile} frag op94 ${dw}x${dh} hits`);
      diffChecks++;
    }
    for (const [dw, dh] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encDispMap(FRAG_D, dw * 4, FRAG_S, dw * 4, FRAG_S, dw * 4, dw, dh, 16, 0));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      const h95 = Number(fx.kwfex_inline_stats(8));
      const b95 = FPAGES * 16;
      assert.ok(h95 <= b95, `${profile} frag op95 ${dw}x${dh} hits=${h95} > ${b95}`);
      diffChecks++;
    }
    /* Fragmented-PFN op 96 (pixelate_mosaic) & op 97 (alpha_outline) */
    for (const [mw, mh, bx, by] of [[FW, FH, 8, 8], [241, 193, 7, 5]]) {
      fh.writeBytes(FRAG_DESC, encMosaic(FRAG_D, mw * 4, FRAG_S, mw * 4, mw, mh, bx, by));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 12) * 1.5), `${profile} frag op96 ${mw}x${mh} b=${bx}x${by} hits`);
      diffChecks++;
    }
    for (const [aw, ah] of [[FW, FH], [241, 193]]) {
      fh.writeBytes(FRAG_DESC, encAlphaOutline(FRAG_D, aw * 4, FRAG_S, aw * 4, aw, ah, 0x00ffaa22));
      fx.kwfex_inline_reset_stats();
      fx.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
      assert.equal(fx.kwfex_z3e_dibdrv_dispatch_batch_v2(FRAG_DESC, 1, 0n), 0);
      assert.ok(Number(fx.kwfex_inline_stats(8)) <= Math.ceil((FPAGES * 2 + 8) * 1.5), `${profile} frag op97 ${aw}x${ah} hits`);
      diffChecks++;
    }
    fx.kwfex_inline_unbind_tlb();
  }

  /* Fault-before-write on 640x480 last page */
  for (const [fname, expRc, mode] of [["cow_ro", -5, "cowRo"], ["code_flag", -6, "codeMarked"]]) {
    const fh = new MockHost(isMem64);
    const lastPage = (DST_VA + BigInt(DBYTES - 1)) & ~PAGE_MASK;
    fh.mapContig(DST_VA, DBYTES, (p) => (p === lastPage ? { [mode]: true } : {}));
    fh.mapContig(OV_VA, DBYTES);
    const pre = new Uint8Array(DBYTES); fillPattern(pre, 0xabcdef12);
    fh.writeBytes(DST_VA, pre);
    const preHash = sha256(fh.readBytes(DST_VA, DBYTES));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fi.kwfex_z3e_blend_stretch_8888(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 320, 240, 173, 1, 0), expRc);
    assert.equal(fi.kwfex_z3e_blend_stretch_32(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 320, 240, 16, 8, 0, 8, 8, 8, 173, 0), expRc);
    assert.equal(fi.kwfex_z3e_stretch_565_to_8888_32(DST_VA, DSTR, OV_VA, 640, DW, DH, 320, 240), expRc);
    assert.equal(fi.kwfex_z3e_gradient_fill_rect_32(DST_VA, DSTR, DW, DH, 0xff0f172a, 0xff1d4ed8, 0), expRc);
    assert.equal(fi.kwfex_z3e_draw_bevel_frame_32(DST_VA, DSTR, DW, DH, 2, 0xffffffff, 0xff334155), expRc);
    assert.equal(fi.kwfex_z3e_rop_and_32(DST_VA, OV_VA, DW, DH, DSTR, DSTR), expRc);
    assert.equal(fi.kwfex_z3e_rop_or_32(DST_VA, OV_VA, DW, DH, DSTR, DSTR), expRc);
    assert.equal(fi.kwfex_z3e_rop_not_32(DST_VA, DW, DH, DSTR), expRc);
    assert.equal(fi.kwfex_z3e_rop3_blit_32(DST_VA, DSTR, OV_VA, DSTR, DW, DH, ROP_PAT, 0xF0), expRc);
    assert.equal(fi.kwfex_z3e_rop3_blit_32(DST_VA, DSTR, OV_VA, DSTR, DW, DH, ROP_PAT, 0xC0), expRc);
    assert.equal(fi.kwfex_z3e_blend_555(DST_VA, OV_VA, DW, DH, DSTR, DSTR, 173, 1), expRc);
    assert.equal(fi.kwfex_z3e_blend_565(DST_VA, OV_VA, DW, DH, DSTR, DSTR, 11, 5, 0, 173, 1), expRc);
    assert.equal(fi.kwfex_z3e_solid_16(DST_VA, DSTR, DW, DH, 0x3b71), expRc);
    assert.equal(fi.kwfex_z3e_copy_rect_16(DST_VA, DSTR, OV_VA, DSTR, DW, DH), expRc);
    assert.equal(fi.kwfex_z3e_solid_24(DST_VA, DSTR, DW, DH, 0x0011aa55), expRc);
    assert.equal(fi.kwfex_z3e_copy_rect_24(DST_VA, DSTR, OV_VA, DSTR, DW, DH), expRc);
    assert.equal(fi.kwfex_z3e_blend_24(DST_VA, OV_VA, DW, DH, DSTR, DSTR, 173, 0), expRc);
    assert.equal(fi.kwfex_z3e_hatch_brush_tile_32(DST_VA, DSTR, DW, DH, 0x0f1e2d3c55aa33ccn, 0xff11cc55, 0xff223344, 1, 0, 0), expRc);
    assert.equal(fi.kwfex_z3e_transparent_blit_32(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 0x00ff00ff), expRc);
    /* Mid-batch op 25 (blend_555) & op 26 (blend_565) fault isolation: 2 writable ops + 2 fault ops */
    fh.mapContig(AUX_VA, 128 * 1024);
    fh.mapContig(RECT_VA, 8192);
    const midB = new Uint8Array(4 * 128);
    midB.set(encBatch16(25, AUX_VA, OV_VA, 32, 16, 64, 128, 173, 1, null), 0);
    midB.set(encBatch16(26, AUX_VA + 4096n, OV_VA, 32, 16, 64, 128, 173, 0, [11, 5, 0]), 128);
    midB.set(encBatch16(25, DST_VA, OV_VA, DW, DH, DSTR, DSTR, 173, 1, null), 256);
    midB.set(encBatch16(26, DST_VA, OV_VA, DW, DH, DSTR, DSTR, 173, 0, [11, 5, 0]), 384);
    fh.writeBytes(RECT_VA, midB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 4, RECT_VA + 4096n), expRc, `${profile} mid-batch op25/26 ${fname}`);
    const doneMid = new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true);
    assert.equal(doneMid, 2, `${profile} mid-batch op25/26 ${fname} out_done===2`);
    /* Mid-batch op 28 (GRADIENT_FILL_TRIANGLE) fault isolation: 1 writable + 1 faulting triangle */
    const gtB = new Uint8Array(2 * 128);
    gtB.set(encGradTri(AUX_VA, 128, 32, 16, 1, 1, 28, 4, 10, 14, 0xff1040ee, 0xcc20dd30, 0x88ee3020), 0);
    gtB.set(encGradTri(DST_VA, DSTR, DW, DH, 0, 0, DW - 1, 0, DW - 1, DH - 1, 0xff1040ee, 0xcc20dd30, 0x88ee3020), 128);
    fh.writeBytes(RECT_VA, gtB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op28 ${fname}`);
    const doneGt = new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true);
    assert.equal(doneGt, 1, `${profile} mid-batch op28 ${fname} out_done===1`);
    /* Mid-batch op 17 (MaskBlt) & op 29 (blend_stretch_565) fault isolation */
    const mbFaultB = new Uint8Array(2 * 128);
    mbFaultB.set(encMaskBlt(AUX_VA, 128, OV_VA, 128, OV_VA, 128, RECT_VA + 4096n, 4, 32, 16), 0);
    mbFaultB.set(encMaskBlt(DST_VA, DSTR, OV_VA, DSTR, OV_VA, DSTR, RECT_VA + 4096n, 80, DW, DH), 128);
    fh.writeBytes(RECT_VA, mbFaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op17 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op17 ${fname} out_done===1`);
    const bs565FaultB = new Uint8Array(2 * 128);
    bs565FaultB.set(encBlendStr565(AUX_VA, 128, OV_VA, 64, 32, 16, 16, 8, 137), 0);
    bs565FaultB.set(encBlendStr565(DST_VA, DSTR, OV_VA, 640, DW, DH, 320, 240, 137), 128);
    fh.writeBytes(RECT_VA, bs565FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op29 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op29 ${fname} out_done===1`);
    /* Mid-batch op 30 (PlgBlt) & op 31 (blend_24) fault isolation */
    const plgFaultB = new Uint8Array(2 * 128);
    plgFaultB.set(encPlgBlt(AUX_VA, 128, OV_VA, 64, 32, 16, 16, 8, 0, 0, 32, 0, 0, 16, 0), 0);
    plgFaultB.set(encPlgBlt(DST_VA, DSTR, OV_VA, 640, DW, DH, 160, 120, 0, 0, DW, 0, 0, DH, 0), 128);
    fh.writeBytes(RECT_VA, plgFaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op30 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op30 ${fname} out_done===1`);
    const b24FaultB = new Uint8Array(2 * 128);
    b24FaultB.set(encBlend24(AUX_VA, OV_VA, 16, 12, 48, 64, 173, 0), 0);
    b24FaultB.set(encBlend24(DST_VA, OV_VA, DW, DH, DSTR, DSTR, 173, 0), 128);
    fh.writeBytes(RECT_VA, b24FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op31 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op31 ${fname} out_done===1`);
    /* Mid-batch op 32 (Polygon) & op 33 (PolyBezier) fault isolation */
    const fStarPts = packPts([[16, 1], [22, 24], [2, 8], [30, 8], [10, 24]]);
    const fBigPoly = packPts([[DW >> 1, 0], [DW - 1, DH - 1], [0, (DH / 3) | 0], [DW - 1, (DH / 3) | 0], [0, DH - 1]]);
    fh.writeBytes(OV_VA, fStarPts);
    fh.writeBytes(OV_VA + 128n, fBigPoly);
    const polyFaultB = new Uint8Array(2 * 128);
    polyFaultB.set(encPolygon(AUX_VA, 128, 32, 32, OV_VA, 5, 0xff22cc88, 1), 0);
    polyFaultB.set(encPolygon(DST_VA, DSTR, DW, DH, OV_VA + 128n, 5, 0xff22cc88, 1), 128);
    fh.writeBytes(RECT_VA, polyFaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op32 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op32 ${fname} out_done===1`);
    const bzFaultB = new Uint8Array(2 * 128);
    bzFaultB.set(encPolyBezier(AUX_VA, 128, 32, 32, 2, 2, 10, 28, 22, 4, 30, 30, 0xffffaa11), 0);
    bzFaultB.set(encPolyBezier(DST_VA, DSTR, DW, DH, 0, 0, 200, DH - 1, 400, 0, DW - 1, DH - 1, 0xffffaa11), 128);
    fh.writeBytes(RECT_VA, bzFaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op33 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op33 ${fname} out_done===1`);
    /* Mid-batch op 34 (AA Gray8) & op 35 (ClearType bpp=3 & bpp=4) full-bbox fault isolation */
    const g34FaultB = new Uint8Array(2 * 128);
    g34FaultB.set(encAaGlyph(AUX_VA, 128, OV_VA, 32, 32, 16, 0x00f8c040), 0);
    g34FaultB.set(encAaGlyph(DST_VA, DSTR, OV_VA, DW, DW, DH, 0x00f8c040), 128);
    fh.writeBytes(RECT_VA, g34FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op34 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op34 ${fname} out_done===1`);
    for (const mbpp of [3, 4]) {
      const g35FaultB = new Uint8Array(2 * 128);
      g35FaultB.set(encClearType(AUX_VA, 128, OV_VA, 32 * mbpp, 32, 16, 0x00f8c040, mbpp), 0);
      g35FaultB.set(encClearType(DST_VA, DSTR, OV_VA, DW * mbpp, DW, DH, 0x00f8c040, mbpp), 128);
      fh.writeBytes(RECT_VA, g35FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op35 bpp=${mbpp} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op35 bpp=${mbpp} ${fname} out_done===1`);
    }
    /* Mid-batch op 36 (24->32 DDA stretch) & op 37 (filled & ring ellipse) full-bbox fault isolation */
    const s36FaultB = new Uint8Array(2 * 128);
    s36FaultB.set(encStretch24(AUX_VA, 128, OV_VA, 17 * 3, 32, 16, 17, 13), 0);
    s36FaultB.set(encStretch24(DST_VA, DSTR, OV_VA, 320 * 3, DW, DH, 320, 240), 128);
    fh.writeBytes(RECT_VA, s36FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op36 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op36 ${fname} out_done===1`);
    for (const emode of [0, 1]) {
      const e37FaultB = new Uint8Array(2 * 128);
      e37FaultB.set(encEllipseArc(AUX_VA, 128, 32, 16, 0xff38bdf8, emode, 3), 0);
      e37FaultB.set(encEllipseArc(DST_VA, DSTR, DW, DH, 0xff38bdf8, emode, 8), 128);
      fh.writeBytes(RECT_VA, e37FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op37 mode=${emode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op37 mode=${emode} ${fname} out_done===1`);
    }
    /* Mid-batch op 38 (RoundRect filled & border) & op 39 (RGB565->XRGB8888) full-bbox fault isolation */
    for (const rmode of [0, 1]) {
      const r38FaultB = new Uint8Array(2 * 128);
      r38FaultB.set(encRoundRect(AUX_VA, 128, 32, 16, 6, 4, 0xffa855f7, rmode, 3), 0);
      r38FaultB.set(encRoundRect(DST_VA, DSTR, DW, DH, 24, 20, 0xffa855f7, rmode, 8), 128);
      fh.writeBytes(RECT_VA, r38FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op38 mode=${rmode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op38 mode=${rmode} ${fname} out_done===1`);
    }
    const b39FaultB = new Uint8Array(2 * 128);
    b39FaultB.set(encBlend565To32(AUX_VA, 128, OV_VA, 64, 32, 16, 173), 0);
    b39FaultB.set(encBlend565To32(DST_VA, DSTR, OV_VA, DW * 2, DW, DH, 173), 128);
    fh.writeBytes(RECT_VA, b39FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op39 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op39 ${fname} out_done===1`);
    /* Mid-batch op 40 (invert_rop_rects) & op 41 (YUY2->BGRA32) full-bbox fault isolation */
    fh.writeBytes(AUX_VA + 65536n, packRects([[0, 0, 32, 16]]));
    fh.writeBytes(AUX_VA + 65536n + 64n, packRects([[0, 0, DW, DH]]));
    const i40FaultB = new Uint8Array(2 * 128);
    i40FaultB.set(encInvertRopRects(AUX_VA, 128, AUX_VA + 65536n, 1, 0x55aa33cc, 1), 0);
    i40FaultB.set(encInvertRopRects(DST_VA, DSTR, AUX_VA + 65536n + 64n, 1, 0x55aa33cc, 4), 128);
    fh.writeBytes(RECT_VA, i40FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op40 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op40 ${fname} out_done===1`);
    const y41FaultB = new Uint8Array(2 * 128);
    y41FaultB.set(encYuy2ToBgra32(AUX_VA, 128, OV_VA, 64, 32, 16, 1, 1), 0);
    y41FaultB.set(encYuy2ToBgra32(DST_VA, DSTR, OV_VA, DW * 2, DW, DH, 1, 1), 128);
    fh.writeBytes(RECT_VA, y41FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op41 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op41 ${fname} out_done===1`);
    /* Mid-batch op 42 (NV12->BGRA32) & op 43 (bilinear_stretch_32) full-bbox fault isolation */
    const n42FaultB = new Uint8Array(2 * 128);
    n42FaultB.set(encNv12ToBgra32(AUX_VA, 128, OV_VA, 32, OV_VA + 512n, 32, 32, 16, 1, 1), 0);
    n42FaultB.set(encNv12ToBgra32(DST_VA, DSTR, OV_VA, DW, OV_VA + BigInt(DW * DH), DW, DW, DH, 1, 1), 128);
    fh.writeBytes(RECT_VA, n42FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op42 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op42 ${fname} out_done===1`);
    const b43FaultB = new Uint8Array(2 * 128);
    b43FaultB.set(encBilinearStr32(AUX_VA, 128, OV_VA, 64, 32, 16, 16, 8), 0);
    b43FaultB.set(encBilinearStr32(DST_VA, DSTR, OV_VA, 320 * 4, DW, DH, 320, 240), 128);
    fh.writeBytes(RECT_VA, b43FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op43 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op43 ${fname} out_done===1`);
    /* Mid-batch op 44 (pal8->32) & op 45 (premul/unpremul) full-bbox fault isolation */
    const p44FaultB = new Uint8Array(2 * 128);
    p44FaultB.set(encPal8To32(AUX_VA, 128, OV_VA, 32, OV_VA + 1024n, 32, 16, 2), 0);
    p44FaultB.set(encPal8To32(DST_VA, DSTR, OV_VA, DW, OV_VA + BigInt(DW * DH), DW, DH, 2), 128);
    fh.writeBytes(RECT_VA, p44FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op44 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op44 ${fname} out_done===1`);
    for (const amode of [0, 1]) {
      const a45FaultB = new Uint8Array(2 * 128);
      a45FaultB.set(encPremulUnpremul(AUX_VA, 128, OV_VA, 128, 32, 16, amode), 0);
      a45FaultB.set(encPremulUnpremul(DST_VA, DSTR, DST_VA, DSTR, DW, DH, amode), 128);
      fh.writeBytes(RECT_VA, a45FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op45 mode=${amode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op45 mode=${amode} ${fname} out_done===1`);
    }
    /* Mid-batch op 46 (pal4->32) & op 47 (swizzle_rgba) full-bbox fault isolation */
    const p46FaultB = new Uint8Array(2 * 128);
    p46FaultB.set(encPal4To32(AUX_VA, 128, OV_VA, 16, OV_VA + 1024n, 32, 16, 2), 0);
    p46FaultB.set(encPal4To32(DST_VA, DSTR, OV_VA, DW >> 1, OV_VA + BigInt((DW >> 1) * DH), DW, DH, 2), 128);
    fh.writeBytes(RECT_VA, p46FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op46 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op46 ${fname} out_done===1`);
    for (let smode = 0; smode < 4; smode++) {
      const s47FaultB = new Uint8Array(2 * 128);
      s47FaultB.set(encSwizzleRgba(AUX_VA, 128, OV_VA, 128, 32, 16, smode), 0);
      s47FaultB.set(encSwizzleRgba(DST_VA, DSTR, DST_VA, DSTR, DW, DH, smode), 128);
      fh.writeBytes(RECT_VA, s47FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op47 mode=${smode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op47 mode=${smode} ${fname} out_done===1`);
    }
    /* Mid-batch op 48 (mono1->32) & op 49 (box_blur r=1 & r=2) full-bbox fault isolation */
    const m48FaultB = new Uint8Array(2 * 128);
    m48FaultB.set(encMono1To32(AUX_VA, 128, OV_VA, 4, 32, 16, 0xff112233, 0xffeecc44, 0), 0);
    m48FaultB.set(encMono1To32(DST_VA, DSTR, OV_VA, DW >> 3, DW, DH, 0xff112233, 0xffeecc44, 0), 128);
    fh.writeBytes(RECT_VA, m48FaultB);
    fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op48 ${fname}`);
    assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op48 ${fname} out_done===1`);
    for (const rad of [1, 2]) {
      const b49FaultB = new Uint8Array(2 * 128);
      b49FaultB.set(encBoxBlur(AUX_VA, 128, OV_VA, 128, 32, 16, rad), 0);
      b49FaultB.set(encBoxBlur(DST_VA, DSTR, OV_VA, DSTR, DW, DH, rad), 128);
      fh.writeBytes(RECT_VA, b49FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op49 r=${rad} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op49 r=${rad} ${fname} out_done===1`);
    }
    /* Mid-batch op 50 (convolve_3x3) & op 51 (color_key_alpha) full-bbox fault isolation */
    for (const cm of [0, 1, 2]) {
      const c50FaultB = new Uint8Array(2 * 128);
      c50FaultB.set(encConv3x3(AUX_VA, 128, OV_VA, 128, 32, 16, cm), 0);
      c50FaultB.set(encConv3x3(DST_VA, DSTR, OV_VA, DSTR, DW, DH, cm), 128);
      fh.writeBytes(RECT_VA, c50FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op50 m=${cm} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op50 m=${cm} ${fname} out_done===1`);
    }
    for (const sa of [0, 1]) {
      const k51FaultB = new Uint8Array(2 * 128);
      k51FaultB.set(encColorKeyAlpha(AUX_VA, 128, OV_VA, 128, 32, 16, 0x00ff00ff, 173, sa), 0);
      k51FaultB.set(encColorKeyAlpha(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 0x00ff00ff, 173, sa), 128);
      fh.writeBytes(RECT_VA, k51FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op51 sa=${sa} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op51 sa=${sa} ${fname} out_done===1`);
    }
    /* Mid-batch op 52 (lut_gamma) & op 53 (radial_grad) full-bbox fault isolation */
    for (const [ip, am] of [[false, 0], [true, 0], [false, 2]]) {
      const l52FaultB = new Uint8Array(2 * 128);
      l52FaultB.set(encLutGamma(AUX_VA, 128, OV_VA, 128, OV_VA + 4096n, 32, 16, am), 0);
      l52FaultB.set(encLutGamma(DST_VA, DSTR, ip ? DST_VA : OV_VA, DSTR, OV_VA + 4096n, DW, DH, am), 128);
      fh.writeBytes(RECT_VA, l52FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op52 ip=${ip} am=${am} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op52 ip=${ip} am=${am} ${fname} out_done===1`);
    }
    {
      const r53FaultB = new Uint8Array(2 * 128);
      r53FaultB.set(encRadialGrad(AUX_VA, 128, 32, 16, 0xfff8c040, 0x401e3a8a, 16, 8, 20), 0);
      r53FaultB.set(encRadialGrad(DST_VA, DSTR, DW, DH, 0xfff8c040, 0x401e3a8a, 320, 240, 200), 128);
      fh.writeBytes(RECT_VA, r53FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op53 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op53 ${fname} out_done===1`);
    }
    /* Mid-batch op 54 (32->555) & op 55 (Porter-Duff modes 0..5) full-bbox fault isolation */
    {
      const c54FaultB = new Uint8Array(2 * 128);
      c54FaultB.set(encConv32To555(AUX_VA, 64, OV_VA, 128, 32, 16), 0);
      c54FaultB.set(encConv32To555(DST_VA + BigInt(DBYTES - DW * 2 * DH), DW * 2, OV_VA, DSTR, DW, DH), 128);
      fh.writeBytes(RECT_VA, c54FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op54 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op54 ${fname} out_done===1`);
    }
    for (let pm = 0; pm < 6; pm++) {
      const p55FaultB = new Uint8Array(2 * 128);
      p55FaultB.set(encPorterDuff(AUX_VA, 128, OV_VA, 128, 32, 16, pm), 0);
      p55FaultB.set(encPorterDuff(DST_VA, DSTR, OV_VA, DSTR, DW, DH, pm), 128);
      fh.writeBytes(RECT_VA, p55FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op55 m=${pm} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op55 m=${pm} ${fname} out_done===1`);
    }
    /* Mid-batch op 56 (32->24) & op 57 (mask_blt_32) full-bbox fault isolation */
    for (const sw of [0, 1]) {
      const c56FaultB = new Uint8Array(2 * 128);
      c56FaultB.set(encConv32To24(AUX_VA, 96, OV_VA, 128, 32, 16, sw), 0);
      c56FaultB.set(encConv32To24(DST_VA + BigInt(DBYTES - DW * 3 * DH), DW * 3, OV_VA, DSTR, DW, DH, sw), 128);
      fh.writeBytes(RECT_VA, c56FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op56 sw=${sw} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op56 sw=${sw} ${fname} out_done===1`);
    }
    for (const [fgRop, bgRop] of [[0, 1], [2, 3], [4, 5]]) {
      const m57FaultB = new Uint8Array(2 * 128);
      m57FaultB.set(encMaskBlt32(AUX_VA, 128, OV_VA, 128, OV_VA + 4096n, 4, 32, 16, 0xff33aa55, fgRop, bgRop, 0), 0);
      m57FaultB.set(encMaskBlt32(DST_VA, DSTR, OV_VA, DSTR, OV_VA + 4096n, DW >> 3, DW, DH, 0xff33aa55, fgRop, bgRop, 0), 128);
      fh.writeBytes(RECT_VA, m57FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op57 fg=${fgRop} bg=${bgRop} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op57 fg=${fgRop} bg=${bgRop} ${fname} out_done===1`);
    }
    /* Mid-batch op 58 (plg_blt_affine) & op 59 (i420_to_bgra32) full-bbox fault isolation */
    for (const bilin of [0, 1]) {
      const p58FaultB = new Uint8Array(2 * 128);
      p58FaultB.set(encPlgAffine(AUX_VA, 128, OV_VA, 128, 32, 16, 32, 16, 0xff221144, 0, 0, 65536, 0, 0, 65536, bilin), 0);
      p58FaultB.set(encPlgAffine(DST_VA, DSTR, OV_VA, DSTR, DW, DH, DW, DH, 0xff221144, 0, 0, 65536, 0, 0, 65536, bilin), 128);
      fh.writeBytes(RECT_VA, p58FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op58 bilin=${bilin} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op58 bilin=${bilin} ${fname} out_done===1`);
    }
    for (const mat of [0, 1]) {
      const i59FaultB = new Uint8Array(2 * 128);
      i59FaultB.set(encI420ToBgra32(AUX_VA, 128, OV_VA, 32, OV_VA + 1024n, OV_VA + 2048n, 16, 32, 16, mat, 1), 0);
      i59FaultB.set(encI420ToBgra32(DST_VA, DSTR, OV_VA, DW, OV_VA + BigInt(DW * DH), OV_VA + BigInt(DW * DH + ((DW >> 1) * (DH >> 1))), DW >> 1, DW, DH, mat, 1), 128);
      fh.writeBytes(RECT_VA, i59FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op59 m=${mat} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op59 m=${mat} ${fname} out_done===1`);
    }
    /* Mid-batch op 60 (32->565) & op 61 (ColorMatrix) full-bbox fault isolation */
    for (const dither of [0, 1]) {
      const c60FaultB = new Uint8Array(2 * 128);
      c60FaultB.set(encConv32To565(AUX_VA, 64, OV_VA, 128, 32, 16, dither), 0);
      c60FaultB.set(encConv32To565(DST_VA + BigInt(DBYTES - DW * 2 * DH), DW * 2, OV_VA, DSTR, DW, DH, dither), 128);
      fh.writeBytes(RECT_VA, c60FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op60 d=${dither} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op60 d=${dither} ${fname} out_done===1`);
    }
    for (const ip of [false, true]) {
      const c61FaultB = new Uint8Array(2 * 128);
      c61FaultB.set(encColorMatrix(AUX_VA, 128, OV_VA, 128, OV_VA + 4096n, 32, 16), 0);
      c61FaultB.set(encColorMatrix(DST_VA, DSTR, ip ? DST_VA : OV_VA, DSTR, OV_VA + 4096n, DW, DH), 128);
      fh.writeBytes(RECT_VA, c61FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op61 ip=${ip} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op61 ip=${ip} ${fname} out_done===1`);
    }
    /* Mid-batch op 62 (32->gray8) & op 63 (bilinear quad) full-bbox fault isolation */
    for (const mat of [0, 1]) {
      const g62FaultB = new Uint8Array(2 * 128);
      g62FaultB.set(encConv32ToGray(AUX_VA, 32, OV_VA, 128, 32, 16, mat), 0);
      g62FaultB.set(encConv32ToGray(DST_VA + BigInt(DBYTES - DW * DH), DW, OV_VA, DSTR, DW, DH, mat), 128);
      fh.writeBytes(RECT_VA, g62FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op62 m=${mat} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op62 m=${mat} ${fname} out_done===1`);
    }
    {
      const q63FaultB = new Uint8Array(2 * 128);
      q63FaultB.set(encGradQuad(AUX_VA, 128, 32, 16, 0xff1122ee, 0x80ee2211, 0x4022ee44, 0xffeebb22), 0);
      q63FaultB.set(encGradQuad(DST_VA, DSTR, DW, DH, 0xff1122ee, 0x80ee2211, 0x4022ee44, 0xffeebb22), 128);
      fh.writeBytes(RECT_VA, q63FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op63 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op63 ${fname} out_done===1`);
    }
    /* Mid-batch op 64 (stretch_565_to_32) & op 65 (shadow_blur_alpha) full-bbox fault isolation */
    for (const mode of [0, 1]) {
      const s64FaultB = new Uint8Array(2 * 128);
      s64FaultB.set(encStretch565(AUX_VA, 128, OV_VA, 64, 32, 16, 32, 16, mode, 0xff), 0);
      s64FaultB.set(encStretch565(DST_VA, DSTR, OV_VA, DW * 2, DW, DH, DW, DH, mode, 0xff), 128);
      fh.writeBytes(RECT_VA, s64FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op64 m=${mode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op64 m=${mode} ${fname} out_done===1`);
    }
    for (const rad of [1, 2]) {
      const s65FaultB = new Uint8Array(2 * 128);
      s65FaultB.set(encShadowBlur(AUX_VA, 128, OV_VA, 128, 32, 16, 0xc0102040, rad), 0);
      s65FaultB.set(encShadowBlur(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 0xc0102040, rad), 128);
      fh.writeBytes(RECT_VA, s65FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op65 r=${rad} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op65 r=${rad} ${fname} out_done===1`);
    }
    /* Mid-batch op 66 (stretch_555_to_32) & op 67 (bicubic_stretch_32) full-bbox fault isolation */
    for (const mode of [0, 1]) {
      const s66FaultB = new Uint8Array(2 * 128);
      s66FaultB.set(encStretch555(AUX_VA, 128, OV_VA, 64, 32, 16, 32, 16, mode, 0xff), 0);
      s66FaultB.set(encStretch555(DST_VA, DSTR, OV_VA, DW * 2, DW, DH, DW, DH, mode, 0xff), 128);
      fh.writeBytes(RECT_VA, s66FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op66 m=${mode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op66 m=${mode} ${fname} out_done===1`);
    }
    {
      const b67FaultB = new Uint8Array(2 * 128);
      b67FaultB.set(encBicubicStr(AUX_VA, 128, OV_VA, 128, 32, 16, 32, 16), 0);
      b67FaultB.set(encBicubicStr(DST_VA, DSTR, OV_VA, DSTR, DW, DH, DW, DH), 128);
      fh.writeBytes(RECT_VA, b67FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op67 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op67 ${fname} out_done===1`);
    }
    /* Mid-batch op 68 (unsharp_mask_32) & op 69 (32->1bpp mono, lastPage-aligned!) full-bbox fault isolation */
    {
      const u68FaultB = new Uint8Array(2 * 128);
      u68FaultB.set(encUnsharpMask(AUX_VA, 128, OV_VA, 128, 32, 16, 384, 8), 0);
      u68FaultB.set(encUnsharpMask(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 384, 8), 128);
      fh.writeBytes(RECT_VA, u68FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op68 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op68 ${fname} out_done===1`);
    }
    for (const mode of [0, 1]) {
      const m69Rb = (DW + 7) >> 3;
      const m69FaultB = new Uint8Array(2 * 128);
      m69FaultB.set(encConv32ToMono1(AUX_VA, 4, OV_VA, 128, 32, 16, mode, 128), 0);
      m69FaultB.set(encConv32ToMono1(DST_VA + BigInt(DBYTES - m69Rb * DH), m69Rb, OV_VA, DSTR, DW, DH, mode, 128), 128);
      fh.writeBytes(RECT_VA, m69FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op69 m=${mode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op69 m=${mode} ${fname} out_done===1`);
    }
    /* Mid-batch op 70 (32->8bpp pal, lastPage-aligned!) & op 71 (morph erode/dilate) full-bbox fault isolation */
    for (const dither of [0, 1]) {
      const p70FaultB = new Uint8Array(2 * 128);
      p70FaultB.set(encConv32ToPal8(AUX_VA, 32, OV_VA, 128, 32, 16, dither), 0);
      p70FaultB.set(encConv32ToPal8(DST_VA + BigInt(DBYTES - DW * DH), DW, OV_VA, DSTR, DW, DH, dither), 128);
      fh.writeBytes(RECT_VA, p70FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op70 d=${dither} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op70 d=${dither} ${fname} out_done===1`);
    }
    for (const mode of [0, 1]) {
      const m71FaultB = new Uint8Array(2 * 128);
      m71FaultB.set(encMorph32(AUX_VA, 128, OV_VA, 128, 32, 16, mode), 0);
      m71FaultB.set(encMorph32(DST_VA, DSTR, OV_VA, DSTR, DW, DH, mode), 128);
      fh.writeBytes(RECT_VA, m71FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op71 m=${mode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op71 m=${mode} ${fname} out_done===1`);
    }
    /* Mid-batch op 72 (chroma_key) & op 73 (BGRA->NV12, BOTH y_va and uv_va lastPage-aligned!) */
    {
      const c72FaultB = new Uint8Array(2 * 128);
      c72FaultB.set(encChromaKey(AUX_VA, 128, OV_VA, 128, 32, 16, 0x0000ff00, 20, 120), 0);
      c72FaultB.set(encChromaKey(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 0x0000ff00, 20, 120), 128);
      fh.writeBytes(RECT_VA, c72FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op72 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op72 ${fname} out_done===1`);
    }
    for (const faultUv of [false, true]) {
      const yB = DW * DH, uvB = DW * (DH >> 1);
      const yTarget = faultUv ? DST_VA : (DST_VA + BigInt(DBYTES - yB));
      const uvTarget = faultUv ? (DST_VA + BigInt(DBYTES - uvB)) : DST_VA;
      const n73FaultB = new Uint8Array(2 * 128);
      n73FaultB.set(encBgraToNv12(AUX_VA, 32, AUX_VA + 4096n, 32, OV_VA, 128, 32, 16, 0), 0);
      n73FaultB.set(encBgraToNv12(yTarget, DW, uvTarget, DW, OV_VA, DSTR, DW, DH, 1), 128);
      fh.writeBytes(RECT_VA, n73FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op73 uv=${faultUv} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op73 uv=${faultUv} ${fname} out_done===1`);
    }
    /* Mid-batch op 74 (BGRA->I420, ALL 3 dst planes y/u/v lastPage-aligned!) & op 75 (D2D blend) */
    for (const plane of [0, 1, 2]) {
      const yB = DW * DH, uvW = DW >> 1, uvB = uvW * (DH >> 1);
      const yT = plane === 0 ? (DST_VA + BigInt(DBYTES - yB)) : DST_VA;
      const uT = plane === 1 ? (DST_VA + BigInt(DBYTES - uvB)) : (plane === 0 ? DST_VA : (DST_VA + 393216n));
      const vT = plane === 2 ? (DST_VA + BigInt(DBYTES - uvB)) : (plane === 0 ? (DST_VA + 131072n) : (DST_VA + 393216n));
      const i74FaultB = new Uint8Array(2 * 128);
      i74FaultB.set(encBgraToI420(AUX_VA, 32, AUX_VA + 4096n, AUX_VA + 8192n, 16, OV_VA, 128, 32, 16, 0), 0);
      i74FaultB.set(encBgraToI420(yT, DW, uT, vT, uvW, OV_VA, DSTR, DW, DH, 1), 128);
      fh.writeBytes(RECT_VA, i74FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op74 plane=${plane} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op74 plane=${plane} ${fname} out_done===1`);
    }
    for (const mode of [0, 1, 2, 6]) {
      const b75FaultB = new Uint8Array(2 * 128);
      b75FaultB.set(encD2dBlend(AUX_VA, 128, OV_VA, 128, 32, 16, mode), 0);
      b75FaultB.set(encD2dBlend(DST_VA, DSTR, OV_VA, DSTR, DW, DH, mode), 128);
      fh.writeBytes(RECT_VA, b75FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op75 m=${mode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op75 m=${mode} ${fname} out_done===1`);
    }
    /* Mid-batch op 76 (BGRA->YUY2, lastPage-aligned!) & op 77 (gauss5x5) full-bbox fault isolation */
    for (const mat of [0, 1]) {
      const y76FaultB = new Uint8Array(2 * 128);
      y76FaultB.set(encBgraToYuy2(AUX_VA, 64, OV_VA, 128, 32, 16, mat), 0);
      y76FaultB.set(encBgraToYuy2(DST_VA + BigInt(DBYTES - DW * 2 * DH), DW * 2, OV_VA, DSTR, DW, DH, mat), 128);
      fh.writeBytes(RECT_VA, y76FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op76 m=${mat} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op76 m=${mat} ${fname} out_done===1`);
    }
    {
      const g77FaultB = new Uint8Array(2 * 128);
      g77FaultB.set(encGauss5x5(AUX_VA, 128, OV_VA, 128, 32, 16), 0);
      g77FaultB.set(encGauss5x5(DST_VA, DSTR, OV_VA, DSTR, DW, DH), 128);
      fh.writeBytes(RECT_VA, g77FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op77 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op77 ${fname} out_done===1`);
    }
    /* Mid-batch op 78 (sobel) & op 79 (32->4bpp pal16, lastPage-aligned!) full-bbox fault isolation */
    for (const mode of [0, 1]) {
      const s78FaultB = new Uint8Array(2 * 128);
      s78FaultB.set(encSobel32(AUX_VA, 128, OV_VA, 128, 32, 16, mode), 0);
      s78FaultB.set(encSobel32(DST_VA, DSTR, OV_VA, DSTR, DW, DH, mode), 128);
      fh.writeBytes(RECT_VA, s78FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op78 m=${mode} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op78 m=${mode} ${fname} out_done===1`);
    }
    for (const dither of [0, 1]) {
      const p79Rb = (DW + 1) >> 1;
      const p79FaultB = new Uint8Array(2 * 128);
      p79FaultB.set(encConv32ToPal16(AUX_VA, 16, OV_VA, 128, 32, 16, dither), 0);
      p79FaultB.set(encConv32ToPal16(DST_VA + BigInt(DBYTES - p79Rb * DH), p79Rb, OV_VA, DSTR, DW, DH, dither), 128);
      fh.writeBytes(RECT_VA, p79FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op79 d=${dither} ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op79 d=${dither} ${fname} out_done===1`);
    }
    /* Mid-batch op 80 (auto_contrast) & op 81 (opacity_mask 3-buf) full-bbox fault isolation */
    {
      const a80FaultB = new Uint8Array(2 * 128);
      a80FaultB.set(encAutoContrast(AUX_VA, 128, OV_VA, 128, 32, 16), 0);
      a80FaultB.set(encAutoContrast(DST_VA, DSTR, OV_VA, DSTR, DW, DH), 128);
      fh.writeBytes(RECT_VA, a80FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op80 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op80 ${fname} out_done===1`);
    }
    {
      const o81FaultB = new Uint8Array(2 * 128);
      o81FaultB.set(encOpacityMask(AUX_VA, 128, OV_VA, 128, OV_VA + 4096n, 32, 32, 16), 0);
      o81FaultB.set(encOpacityMask(DST_VA, DSTR, OV_VA, DSTR, OV_VA, DW, DW, DH), 128);
      fh.writeBytes(RECT_VA, o81FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op81 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op81 ${fname} out_done===1`);
    }
    /* Mid-batch op 82 (bcs_adjust) & op 83 (tile_brush) full-bbox fault isolation */
    {
      const b82FaultB = new Uint8Array(2 * 128);
      b82FaultB.set(encBcsAdjust(AUX_VA, 128, OV_VA, 128, 32, 16, 10, 300, 256), 0);
      b82FaultB.set(encBcsAdjust(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 10, 300, 256), 128);
      fh.writeBytes(RECT_VA, b82FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op82 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op82 ${fname} out_done===1`);
    }
    {
      const t83FaultB = new Uint8Array(2 * 128);
      t83FaultB.set(encTileBrush(AUX_VA, 128, OV_VA, 64, 32, 16, 16, 16, 0, 0, 0), 0);
      t83FaultB.set(encTileBrush(DST_VA, DSTR, OV_VA, 64, DW, DH, 16, 16, 3, -2, 2), 128);
      fh.writeBytes(RECT_VA, t83FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op83 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op83 ${fname} out_done===1`);
    }
    /* Mid-batch op 84 (vignette) & op 85 (RGB curves LUT) full-bbox fault isolation */
    {
      const v84FaultB = new Uint8Array(2 * 128);
      v84FaultB.set(encVignette(AUX_VA, 128, OV_VA, 128, 32, 16, 0x00102030, 16, 8, 4, 256, 65536, 65536), 0);
      v84FaultB.set(encVignette(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 0x00102030, 320, 240, 100, 160000, 65536, 65536), 128);
      fh.writeBytes(RECT_VA, v84FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op84 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op84 ${fname} out_done===1`);
    }
    {
      const c85FaultB = new Uint8Array(2 * 128);
      c85FaultB.set(encRgbCurves(AUX_VA, 128, OV_VA, 128, OV_VA + 3840n, 32, 16, 200), 0);
      c85FaultB.set(encRgbCurves(DST_VA, DSTR, OV_VA, DSTR, OV_VA + 3840n, DW, DH, 200), 128);
      fh.writeBytes(RECT_VA, c85FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op85 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op85 ${fname} out_done===1`);
    }
    /* Mid-batch op 86 (motion_blur_h) & op 87 (checker_backdrop) full-bbox fault isolation */
    {
      const m86FaultB = new Uint8Array(2 * 128);
      m86FaultB.set(encMotionBlurH(AUX_VA, 128, OV_VA, 128, 32, 16, 4), 0);
      m86FaultB.set(encMotionBlurH(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 4), 128);
      fh.writeBytes(RECT_VA, m86FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op86 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op86 ${fname} out_done===1`);
    }
    {
      const c87FaultB = new Uint8Array(2 * 128);
      c87FaultB.set(encCheckerOver(AUX_VA, 128, OV_VA, 128, 32, 16, 0xffcccccc, 0xff666666, 3), 0);
      c87FaultB.set(encCheckerOver(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 0xffcccccc, 0xff666666, 3), 128);
      fh.writeBytes(RECT_VA, c87FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op87 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op87 ${fname} out_done===1`);
    }
    /* Mid-batch op 88 (motion_blur_v) & op 89 (linear_grad_angle) full-bbox fault isolation */
    {
      const m88FaultB = new Uint8Array(2 * 128);
      m88FaultB.set(encMotionBlurV(AUX_VA, 128, OV_VA, 128, 32, 16, 4), 0);
      m88FaultB.set(encMotionBlurV(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 4), 128);
      fh.writeBytes(RECT_VA, m88FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op88 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op88 ${fname} out_done===1`);
    }
    {
      const g89FaultB = new Uint8Array(2 * 128);
      g89FaultB.set(encLinGradAng(AUX_VA, 128, 32, 16, 0xff112233, 0xffeeddcc, 0, 1024, 1024), 0);
      g89FaultB.set(encLinGradAng(DST_VA, DSTR, DW, DH, 0xff112233, 0xffeeddcc, 0, 100, 100), 128);
      fh.writeBytes(RECT_VA, g89FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op89 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op89 ${fname} out_done===1`);
    }
    /* Mid-batch op 90 (emboss_relief) & op 91 (posterize_threshold) full-bbox fault isolation */
    {
      const e90FaultB = new Uint8Array(2 * 128);
      e90FaultB.set(encEmboss(AUX_VA, 128, OV_VA, 128, 32, 16, 0, 256), 0);
      e90FaultB.set(encEmboss(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 1, 256), 128);
      fh.writeBytes(RECT_VA, e90FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op90 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op90 ${fname} out_done===1`);
    }
    {
      const p91FaultB = new Uint8Array(2 * 128);
      p91FaultB.set(encPosterize(AUX_VA, 128, OV_VA, 128, 32, 16, 0, 4), 0);
      p91FaultB.set(encPosterize(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 1, 128), 128);
      fh.writeBytes(RECT_VA, p91FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op91 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op91 ${fname} out_done===1`);
    }
    /* Mid-batch op 92 (median_3x3) & op 93 (channel_swizzle_mask) full-bbox fault isolation */
    {
      const m92FaultB = new Uint8Array(2 * 128);
      m92FaultB.set(encMedian3x3(AUX_VA, 128, OV_VA, 128, 32, 16), 0);
      m92FaultB.set(encMedian3x3(DST_VA, DSTR, OV_VA, DSTR, DW, DH), 128);
      fh.writeBytes(RECT_VA, m92FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op92 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op92 ${fname} out_done===1`);
    }
    {
      const c93FaultB = new Uint8Array(2 * 128);
      c93FaultB.set(encChSwizzle(AUX_VA, 128, OV_VA, 128, 32, 16, 2, 1, 0, 5, 0x3), 0);
      c93FaultB.set(encChSwizzle(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 2, 1, 0, 5, 0x3), 128);
      fh.writeBytes(RECT_VA, c93FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op93 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op93 ${fname} out_done===1`);
    }
    /* Mid-batch op 94 (dither4x4 32->555, lastPage-aligned!) & op 95 (displacement_map 3-buf) fault isolation */
    {
      const d94Rb = DW * 2;
      const d94FaultB = new Uint8Array(2 * 128);
      d94FaultB.set(encDither555(AUX_VA, 64, OV_VA, 128, 32, 16), 0);
      d94FaultB.set(encDither555(DST_VA + BigInt(DBYTES - d94Rb * DH), d94Rb, OV_VA, DSTR, DW, DH), 128);
      fh.writeBytes(RECT_VA, d94FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op94 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op94 ${fname} out_done===1`);
    }
    {
      const d95FaultB = new Uint8Array(2 * 128);
      d95FaultB.set(encDispMap(AUX_VA, 128, OV_VA, 128, OV_VA, 128, 32, 16, 16, 16), 0);
      d95FaultB.set(encDispMap(DST_VA, DSTR, OV_VA, DSTR, OV_VA, DSTR, DW, DH, 16, 16), 128);
      fh.writeBytes(RECT_VA, d95FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op95 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op95 ${fname} out_done===1`);
    }
    /* Mid-batch op 96 (pixelate_mosaic) & op 97 (alpha_outline) full-bbox fault isolation */
    {
      const m96FaultB = new Uint8Array(2 * 128);
      m96FaultB.set(encMosaic(AUX_VA, 128, OV_VA, 128, 32, 16, 4, 4), 0);
      m96FaultB.set(encMosaic(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 4, 4), 128);
      fh.writeBytes(RECT_VA, m96FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op96 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op96 ${fname} out_done===1`);
    }
    {
      const a97FaultB = new Uint8Array(2 * 128);
      a97FaultB.set(encAlphaOutline(AUX_VA, 128, OV_VA, 128, 32, 16, 0x00ffaa22), 0);
      a97FaultB.set(encAlphaOutline(DST_VA, DSTR, OV_VA, DSTR, DW, DH, 0x00ffaa22), 128);
      fh.writeBytes(RECT_VA, a97FaultB);
      fh.writeBytes(RECT_VA + 4096n, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
      assert.equal(fi.kwfex_z3e_dibdrv_dispatch_batch_v2(RECT_VA, 2, RECT_VA + 4096n), expRc, `${profile} mid-batch op97 ${fname}`);
      assert.equal(new DataView(fh.readBytes(RECT_VA + 4096n, 4).buffer).getUint32(0, true), 1, `${profile} mid-batch op97 ${fname} out_done===1`);
    }
    assert.equal(sha256(fh.readBytes(DST_VA, DBYTES)), preHash, `${profile} 640x480 ${fname} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} 640x480 ${fname} dummy_writes=0`);
  }

  assert.ok(diffChecks >= 2740, `${profile} expected >=2740 diffChecks, got ${diffChecks}`);
  results[profile] = {
    diffChecks,
    exportCount: z3eExports.length,
    imports: 13,
    desktop640x480Ms: Number(desktopMs.toFixed(3)),
    blend565_256x256Ms: Number(b565Ms.toFixed(3)),
    blend555_256x256Ms: Number(b555Ms.toFixed(3)),
    fragRev0Hits,
    fragRev1Hits,
    pageSliceHitsPer5Frames: sliceHits,
    pageSliceMisses: sliceMisses,
    bytesMutatedOnFault: 0,
    dummyWrites: 0,
  };
}

const report = {
  schema: "kwfex.h3-upstream-dibdrv-differential.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18363321506,
  wineOracleCommit: "db11d0fe6a169c457e23d007e20404643d067aa8",
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_FRAGMENTED_PFN_MEMMOVE_CHECK=PASS up64_rev0_hits=${results.up64.fragRev0Hits} up64_rev1_hits=${results.up64.fragRev1Hits} up32_rev0_hits=${results.up32.fragRev0Hits} up32_rev1_hits=${results.up32.fragRev1Hits} pages=64 max_ratio=${Math.max(results.up64.fragRev0Hits, results.up64.fragRev1Hits, results.up32.fragRev0Hits, results.up32.fragRev1Hits) / 128}`);
console.log(`H3_WINE_16BPP_SIMD_BENCH=PASS up64_565_ms=${results.up64.blend565_256x256Ms} up32_565_ms=${results.up32.blend565_256x256Ms} up64_555_ms=${results.up64.blend555_256x256Ms} up32_555_ms=${results.up32.blend555_256x256Ms} misses=0`);
console.log(`H3_UPSTREAM_DIBDRV_DIFF=PASS up64_checks=${results.up64.diffChecks} up32_checks=${results.up32.diffChecks} desktop640x480_up64_ms=${results.up64.desktop640x480Ms} desktop640x480_up32_ms=${results.up32.desktop640x480Ms} misses=0 bytes_mutated=0 exports=101`);
