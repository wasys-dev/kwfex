#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Tests zero-copy Linux-MM FastMem bridge for Wine 11.0 `dibdrv`:
 *   1. Multi-memory C2 (`UP64` & `UP32`, exact 13 imports, ZERO g_fp_src/dst staging buffers):
 *      - kwfex_dib_zc_solid_8888 (fill & AND/XOR masks, +/- stride, COW_RO=-5, code_flag=-6, unmapped=-1)
 *      - kwfex_dib_zc_copy_8888  (disjoint +/- stride, overlap reject rc=1 zero mutation,
 *        cross-VA shared-PFN alias reject rc=1 zero mutation, fragmented 256x256 PFN parity)
 *   2. Honest architectural label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`,
 *      `multiMemZeroCopyForUnmodifiedPrimitivesC: "requires_llvm_mem1_lowering_or_shared_single_mem"`.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, oracleBin, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_dibdrv_full_prims_fastmem.mjs <up64_c2.wasm> <up32_c2.wasm> <dibdrv_oracle_gcc> <out.json>");
}

const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;
const DST_VA   = 0x00007ffff0000000n;
const SRC_VA   = 0x0000555500400000n;
const ALIAS_VA = 0x0000555500800000n;
const FRAG_D   = 0x0000555500c00000n;
const FRAG_S   = 0x0000555501000000n;

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const fillPattern = (buf, seed) => {
  let s = seed >>> 0;
  for (let i = 0; i < buf.length; i += 4) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    buf[i] = s & 0xff; buf[i + 1] = (s >>> 8) & 0xff; buf[i + 2] = (s >>> 16) & 0xff; buf[i + 3] = (s >>> 24) & 0xff;
  }
};

class MockHost {
  constructor(isMem64) {
    this.memory = new WebAssembly.Memory(
      isMem64
        ? { initial: 1024n, maximum: 32768n, address: "i64", shared: false }
        : { initial: 1024, maximum: 32768, shared: false }
    );
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHost = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.tlbValid = 1; this.lastStatus = 0; this.storeCalls = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  mapContig(va, len) {
    for (let p = va & ~PAGE_MASK; p <= ((va + BigInt(len) - 1n) & ~PAGE_MASK); p += PAGE_SIZE) {
      this.pages.set(p, { off: this.nextHost, cowRo: false, codeMarked: false });
      this.nextHost += PAGE_SIZE;
      this.fillTlb(p, false); this.fillTlb(p, true);
    }
  }
  mapAlias(aliasVa, targetVa, len) {
    for (let i = 0n; i < BigInt(len); i += PAGE_SIZE) {
      const t = this.pages.get((targetVa + i) & ~PAGE_MASK);
      const p = (aliasVa + i) & ~PAGE_MASK;
      this.pages.set(p, { off: t.off, cowRo: false, codeMarked: false });
      this.fillTlb(p, false); this.fillTlb(p, true);
    }
  }
  mapFragmented(va, len) {
    const ps = [];
    for (let p = va & ~PAGE_MASK; p <= ((va + BigInt(len) - 1n) & ~PAGE_MASK); p += PAGE_SIZE) ps.push(p);
    for (let i = ps.length - 1; i >= 0; i--) {
      this.pages.set(ps[i], { off: this.nextHost, cowRo: false, codeMarked: false });
      this.nextHost += PAGE_SIZE * 2n;
      this.fillTlb(ps[i], false); this.fillTlb(ps[i], true);
    }
  }
  unmapRange(va, len) {
    const dv = new DataView(this.memory.buffer);
    for (let p = va & ~PAGE_MASK; p <= ((va + BigInt(len) - 1n) & ~PAGE_MASK); p += PAGE_SIZE) {
      this.pages.delete(p);
      const slot = Number((p >> 12n) & DTLB_MASK);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
  }
  setMode(va, len, { cowRo = false, codeMarked = false }) {
    const dv = new DataView(this.memory.buffer);
    for (let p = va & ~PAGE_MASK; p <= ((va + BigInt(len) - 1n) & ~PAGE_MASK); p += PAGE_SIZE) {
      const e = this.pages.get(p); e.cowRo = cowRo; e.codeMarked = codeMarked;
      this.fillTlb(p, false);
      if (cowRo) dv.setBigUint64(Number(this.tlbWBase) + Number((p >> 12n) & DTLB_MASK) * 16, INVALID_TAG, true);
      else this.fillTlb(p, true);
    }
  }
  fillTlb(base, wr) {
    const p = this.pages.get(base);
    if (!p || (wr && p.cowRo)) return;
    const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK), dv = new DataView(this.memory.buffer);
    const tBase = Number(wr ? this.tlbWBase : this.tlbRBase) + slot * 16;
    dv.setBigUint64(tBase, (wr && p.codeMarked) ? (vpn | CODE_FLAG) : vpn, true);
    dv.setBigUint64(tBase + 8, (p.off - base) & 0xffffffffffffffffn, true);
  }
  writeBytes(va, buf) {
    const u8 = new Uint8Array(this.memory.buffer);
    for (let i = 0; i < buf.length; i++) {
      const c = va + BigInt(i); u8[Number(this.pages.get(c & ~PAGE_MASK).off + (c & PAGE_MASK))] = buf[i];
    }
  }
  readBytes(va, len) {
    const u8 = new Uint8Array(this.memory.buffer), out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const c = va + BigInt(i); out[i] = u8[Number(this.pages.get(c & ~PAGE_MASK).off + (c & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        tlb_r_base: () => this.tlbRBase, tlb_w_base: () => this.tlbWBase, tlb_valid: () => this.tlbValid,
        load_u8: (va) => {
          const b = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK, p = this.pages.get(b);
          if (!p) { this.lastStatus = 1; return 0; }
          this.fillTlb(b, false); this.lastStatus = 0;
          return new Uint8Array(this.memory.buffer)[Number(p.off + (BigInt.asUintN(64, BigInt(va)) & PAGE_MASK))];
        },
        load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => { this.storeCalls++; return 1; }, store_u16: () => { this.storeCalls++; return 1; },
        store_u32: () => { this.storeCalls++; return 1; }, store_u64: () => { this.storeCalls++; return 1; },
        last_status: () => this.lastStatus,
        check_write: (va) => {
          const b = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK, p = this.pages.get(b);
          if (!p) { this.lastStatus = 1; return 1; }
          if (p.cowRo) { this.lastStatus = 5; return 5; }
          if (p.codeMarked) { this.lastStatus = 6; return 6; }
          this.fillTlb(b, true); this.lastStatus = 0; return 0;
        },
      },
    };
  }
}

function runVariant(wasmPath, isMem64, label) {
  const host = new MockHost(isMem64);
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  const fnImps = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  assert.equal(fnImps.length, 13, `${label}: expected exact 13 C2 imports`);
  const ex = new WebAssembly.Instance(mod, host.imports()).exports;
  assert.equal(ex.kwfex_dib_zc_has_staging_buffers(), 0, `${label}: zero staging buffers invariant`);

  const LEN = 64 * 64 * 4;
  host.mapContig(DST_VA, LEN);
  host.mapContig(SRC_VA, LEN);
  host.mapAlias(ALIAS_VA, DST_VA, LEN);
  host.mapFragmented(FRAG_D, LEN);
  host.mapFragmented(FRAG_S, LEN);

  let checks = 0;
  /* 1. solid fill (and=0) + XOR involution (and=0xffffffff) top-down & bottom-up */
  for (const neg of [false, true]) {
    const st = neg ? -256 : 256, r0 = DST_VA + (neg ? BigInt(63 * 256) : 0n);
    const init = new Uint8Array(LEN); fillPattern(init, 0x1111 + (neg ? 1 : 0));
    const initSha = sha256(init);
    host.writeBytes(DST_VA, init);
    assert.equal(ex.kwfex_dib_zc_solid_8888(r0, 64, 64, st, 0, 0x12345678), 0);
    const gotFill = host.readBytes(DST_VA, LEN);
    assert.equal(new DataView(gotFill.buffer).getUint32(0, true), 0x12345678);
    assert.equal(new DataView(gotFill.buffer).getUint32(LEN - 4, true), 0x12345678);
    checks++;
    host.writeBytes(DST_VA, init);
    assert.equal(ex.kwfex_dib_zc_solid_8888(r0, 64, 64, st, 0xffffffff, 0xa5a55a5a), 0);
    assert.equal(ex.kwfex_dib_zc_solid_8888(r0, 64, 64, st, 0xffffffff, 0xa5a55a5a), 0);
    assert.equal(sha256(host.readBytes(DST_VA, LEN)), initSha, `${label} solid xor involution neg=${neg}`);
    checks++;
  }

  /* 2. copy_8888 disjoint +/- stride & fragmented PFNs */
  const srcBuf = new Uint8Array(LEN); fillPattern(srcBuf, 0xabcdef01);
  const srcSha = sha256(srcBuf);
  host.writeBytes(SRC_VA, srcBuf);
  host.writeBytes(DST_VA, new Uint8Array(LEN));
  assert.equal(ex.kwfex_dib_zc_copy_8888(DST_VA, 256, SRC_VA, 256, 64, 64), 0);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), srcSha, `${label} copy_8888 td`);
  checks++;
  host.writeBytes(FRAG_S, srcBuf);
  host.writeBytes(FRAG_D, new Uint8Array(LEN));
  assert.equal(ex.kwfex_dib_zc_copy_8888(FRAG_D, 256, FRAG_S, 256, 64, 64), 0);
  assert.equal(sha256(host.readBytes(FRAG_D, LEN)), srcSha, `${label} copy_8888 frag`);
  checks++;

  /* 3. M1.8: Directional self-overlapping copy_rect (shift right/left/down/up/diag,
   *    contiguous & fragmented PFNs!) + cross-VA shared-PFN alias reject (rc=1, zero mutation) */
  const ovBuf = new Uint8Array(LEN); fillPattern(ovBuf, 0xfeedface);
  const ovSha = sha256(ovBuf);
  const selfCopyRef = (buf, st, bpp, dx, dy, sx, sy, w, h) => {
    const out = new Uint8Array(buf);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        for (let b = 0; b < bpp; b++) {
          out[(dy + y) * st + (dx + x) * bpp + b] = buf[(sy + y) * st + (sx + x) * bpp + b];
        }
      }
    }
    return out;
  };
  for (const [dirName, dx, dy, sx, sy, w, h] of [
    ["right",     4, 0, 0, 0, 56, 32],
    ["left",      0, 0, 4, 0, 56, 32],
    ["down",      0, 4, 0, 0, 64, 32],
    ["up",        0, 0, 0, 4, 64, 32],
    ["down_right",3, 3, 0, 0, 56, 32],
    ["up_left",   0, 0, 3, 3, 56, 32],
  ]) {
    const refSha = sha256(selfCopyRef(ovBuf, 256, 4, dx, dy, sx, sy, w, h));
    for (const baseVa of [DST_VA, FRAG_D]) {
      host.writeBytes(baseVa, ovBuf);
      const dva = baseVa + BigInt(dy * 256 + dx * 4);
      const sva = baseVa + BigInt(sy * 256 + sx * 4);
      assert.equal(ex.kwfex_dib_zc_copy_8888(dva, 256, sva, 256, w, h), 0, `${label} self_copy ${dirName}`);
      assert.equal(sha256(host.readBytes(baseVa, LEN)), refSha, `${label} self_copy ${dirName} parity`);
      checks++;
    }
  }
  /* Cross-VA shared-PFN distinct-VA alias MUST still reject cleanly (rc=1, storeCalls=0)! */
  host.writeBytes(DST_VA, ovBuf);
  host.storeCalls = 0;
  assert.equal(ex.kwfex_dib_zc_copy_8888(DST_VA, 256, ALIAS_VA, 256, 64, 16), 1);
  assert.equal(host.storeCalls, 0);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), ovSha);
  checks++;

  /* 4. Fault isolation: COW_RO=-5, code_flag=-6, unmapped=-1 (bytes_mutated=0, dummy_writes=0) */
  const lastPage = DST_VA + BigInt(LEN - 4096);
  for (const [name, expRc, mode] of [
    ["cow_ro", -5, { cowRo: true }],
    ["code_flag", -6, { codeMarked: true }],
    ["unmapped", -1, { unmap: true }],
  ]) {
    host.writeBytes(DST_VA, ovBuf);
    if (mode.unmap) host.unmapRange(lastPage, 4096);
    else host.setMode(lastPage, 4096, mode);
    host.storeCalls = 0;
    assert.equal(ex.kwfex_dib_zc_solid_8888(DST_VA, 64, 64, 256, 0, 0x11223344), expRc, `${label} solid ${name}`);
    assert.equal(ex.kwfex_dib_zc_copy_8888(DST_VA, 256, SRC_VA, 256, 64, 64), expRc, `${label} copy ${name}`);
    assert.equal(ex.kwfex_dib_zc_blend_8888(DST_VA, 256, SRC_VA, 256, 64, 64, 191, 1, 0), expRc, `${label} blend ${name}`);
    assert.equal(host.storeCalls, 0);
    assert.equal(sha256(host.readBytes(DST_VA, LEN - 4096)), sha256(ovBuf.subarray(0, LEN - 4096)));
    if (mode.unmap) host.mapContig(lastPage, 4096);
    else host.setMode(lastPage, 4096, {});
    checks += 3;
  }

  /* 5. M1 3rd slot kwfex_dib_zc_blend_8888 (runtime alpha [37,128,191,233,255], NO shortcut, exact `|` carry) */
  const div255 = (x) => { const t = (x + 127) | 0; return ((t + 1) + (t >>> 8)) >>> 8; };
  const blendRef = (dBuf, sBuf, ca, af, scmp) => {
    const out = new Uint8Array(dBuf.length);
    const dv = new DataView(dBuf.buffer, dBuf.byteOffset, dBuf.byteLength);
    const sv = new DataView(sBuf.buffer, sBuf.byteOffset, sBuf.byteLength);
    const ov = new DataView(out.buffer);
    const ica = 255 - ca;
    for (let i = 0; i < dBuf.length; i += 4) {
      const dp = dv.getUint32(i, true), sp = sv.getUint32(i, true);
      const d0 = dp & 0xff, d1 = (dp >>> 8) & 0xff, d2 = (dp >>> 16) & 0xff, d3 = dp >>> 24;
      const s0 = sp & 0xff, s1 = (sp >>> 8) & 0xff, s2 = (sp >>> 16) & 0xff, s3 = sp >>> 24;
      let res;
      if (af & 1) {
        const sc0 = div255(s0 * ca), sc1 = div255(s1 * ca), sc2 = div255(s2 * ca), sc3 = div255(s3 * ca);
        const ia = 255 - sc3;
        const r0 = sc0 + div255(d0 * ia), r1 = sc1 + div255(d1 * ia), r2 = sc2 + div255(d2 * ia), r3 = sc3 + div255(d3 * ia);
        const lo = (r0 & 0xff) | ((r1 & 0xff) << 8) | ((r2 & 0xff) << 16) | ((r3 & 0xff) << 24);
        const hi = (r0 >>> 8) | ((r1 >>> 8) << 8) | ((r2 >>> 8) << 16) | ((r3 >>> 8) << 24);
        res = (lo | (hi << 8)) >>> 0;
      } else {
        const sa3 = scmp === 0 ? s3 : 255;
        res = (div255(s0 * ca + d0 * ica) | (div255(s1 * ca + d1 * ica) << 8) | (div255(s2 * ca + d2 * ica) << 16) | (div255(sa3 * ca + d3 * ica) << 24)) >>> 0;
      }
      ov.setUint32(i, res, true);
    }
    return out;
  };
  for (const ca of [37, 128, 191, 233, 255]) {
    for (const [af, scmp] of [[1, 0], [0, 0], [0, 3]]) {
      host.writeBytes(DST_VA, ovBuf);
      host.writeBytes(SRC_VA, srcBuf);
      assert.equal(ex.kwfex_dib_zc_blend_8888(DST_VA, 256, SRC_VA, 256, 64, 64, ca, af, scmp), 0);
      assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(blendRef(ovBuf, srcBuf, ca, af, scmp)), `${label} zc_blend ca=${ca} af=${af} scmp=${scmp}`);
      checks++;
    }
  }
  /* Fragmented PFN + overlap + cross-VA alias on blend_8888 */
  host.writeBytes(FRAG_D, ovBuf); host.writeBytes(FRAG_S, srcBuf);
  assert.equal(ex.kwfex_dib_zc_blend_8888(FRAG_D, 256, FRAG_S, 256, 64, 64, 191, 1, 0), 0);
  assert.equal(sha256(host.readBytes(FRAG_D, LEN)), sha256(blendRef(ovBuf, srcBuf, 191, 1, 0)));
  host.writeBytes(DST_VA, ovBuf); host.storeCalls = 0;
  assert.equal(ex.kwfex_dib_zc_blend_8888(DST_VA, 256, DST_VA + 64n, 256, 64, 16, 191, 1, 0), 1);
  assert.equal(ex.kwfex_dib_zc_blend_8888(DST_VA, 256, ALIAS_VA, 256, 64, 16, 191, 1, 0), 1);
  assert.equal(host.storeCalls, 0);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), ovSha);
  checks += 3;

  /* 6. Wire-contract kwfex_dib_zc_dispatch_req (192 B "KPF1" in mem1) for all 3 M1 vtable slots! */
  const u32le = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0, 0); return b; };
  const i32le = (v) => { const b = Buffer.alloc(4); b.writeInt32LE(v | 0, 0); return b; };
  const callOracle = (parts) => {
    const out = execFileSync(oracleBin, [], { input: Buffer.concat(parts), maxBuffer: 8 * 1024 * 1024 });
    assert.equal(out.readUInt32LE(0), 0, "native oracle rc must be 0");
    return out.subarray(4);
  };
  const encodeOracleReq = (variant, w, h, dStride, sStride, dstFmt, ca, af) => {
    const b = Buffer.alloc(136);
    b.writeUInt32LE(0x44424c4e, 0); b.writeUInt32LE(1, 4); b.writeUInt32LE(variant, 8);
    b.writeUInt32LE(1, 12); b.writeBigUInt64LE(0n, 16);
    b.writeInt32LE(0, 24); b.writeInt32LE(0, 28);
    b.writeUInt8(0, 32); b.writeUInt8(0, 33); b.writeUInt8(ca, 34); b.writeUInt8(af, 35);
    const ws = (off, st, f) => {
      b.writeBigUInt64LE(0n, off); b.writeInt32LE(w, off + 8); b.writeInt32LE(h, off + 12);
      b.writeInt32LE(st, off + 16); b.writeUInt32LE(f.bitCount, off + 20); b.writeUInt32LE(f.compression, off + 24);
      b.writeUInt32LE(f.redMask, off + 28); b.writeUInt32LE(f.greenMask, off + 32); b.writeUInt32LE(f.blueMask, off + 36);
      b.writeUInt8(f.redShift, off + 40); b.writeUInt8(f.greenShift, off + 41); b.writeUInt8(f.blueShift, off + 42);
      b.writeUInt8(f.redLen, off + 43); b.writeUInt8(f.greenLen, off + 44); b.writeUInt8(f.blueLen, off + 45);
      b.writeUInt16LE(0, off + 46);
    };
    const BGRA8 = { compression: 0, redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32 };
    ws(40, dStride, dstFmt); ws(88, sStride, BGRA8);
    return b;
  };
  const encodeRect1 = (w, h) => {
    const b = Buffer.alloc(16);
    b.writeInt32LE(0, 0); b.writeInt32LE(0, 4); b.writeInt32LE(w, 8); b.writeInt32LE(h, 12);
    return b;
  };

  const REQ_VA = 0x0000555501400000n;
  host.mapContig(REQ_VA, 4096);
  const mkReq = (op, fmtId = 0, w = 64, h = 64, dSt = 256, sSt = 256, fmt = null, ca = 191, af = 1, andM = 0, xorM = 0x0055aa11) => {
    const b = new Uint8Array(192), dv = new DataView(b.buffer);
    dv.setUint32(0, 0x4b504631, true); dv.setUint32(4, 1, true); dv.setUint32(8, op, true);
    dv.setUint16(12, fmtId, true); dv.setUint32(40, andM, true); dv.setUint32(44, xorM, true);
    dv.setUint8(50, ca); dv.setUint8(51, af);
    dv.setBigUint64(64, FRAG_D, true); dv.setInt32(80, w, true); dv.setInt32(84, h, true); dv.setInt32(88, dSt, true);
    if (fmt) {
      dv.setUint32(96, fmt.compression, true);
      dv.setUint8(116, fmt.redShift); dv.setUint8(117, fmt.greenShift); dv.setUint8(118, fmt.blueShift);
      dv.setUint8(119, fmt.redLen); dv.setUint8(120, fmt.greenLen); dv.setUint8(121, fmt.blueLen);
    }
    dv.setBigUint64(128, FRAG_S, true); dv.setInt32(152, sSt, true); dv.setUint32(160, 0, true);
    return b;
  };
  host.writeBytes(FRAG_D, ovBuf); host.writeBytes(FRAG_S, srcBuf);
  host.writeBytes(REQ_VA, mkReq(1));
  assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0);
  assert.equal(new DataView(host.readBytes(FRAG_D, 4).buffer).getUint32(0, true), 0x0055aa11);
  host.writeBytes(REQ_VA, mkReq(2));
  assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0);
  assert.equal(sha256(host.readBytes(FRAG_D, LEN)), srcSha);
  host.writeBytes(FRAG_D, ovBuf);
  host.writeBytes(REQ_VA, mkReq(3, 0, 64, 64, 256, 256, null, 191, 1));
  assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0);
  assert.equal(sha256(host.readBytes(FRAG_D, LEN)), sha256(blendRef(ovBuf, srcBuf, 191, 1, 0)));
  checks += 3;

  /* 7. Multi-format KPF1 FastMem (blend_32, blend_555, blend_565, solid_16, copy_16)
   *    byte-exact vs native x86-64 GCC Wine 11.0 oracle + odd width + fault & alias guards! */
  const RGBA8 = { bitCount: 32, compression: 3, redMask: 0x000000ff, greenMask: 0x0000ff00, blueMask: 0x00ff0000, redShift: 0, greenShift: 8, blueShift: 16, redLen: 8, greenLen: 8, blueLen: 8 };
  const RGB555 = { bitCount: 16, compression: 0, redMask: 0x7c00, greenMask: 0x03e0, blueMask: 0x001f, redShift: 10, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 5, blueLen: 5 };
  const RGB565 = { bitCount: 16, compression: 3, redMask: 0xf800, greenMask: 0x07e0, blueMask: 0x001f, redShift: 11, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 6, blueLen: 5 };
  const XRGB10 = { bitCount: 32, compression: 3, redMask: 0x00ff0000, greenMask: 0x0000fc00, blueMask: 0x000000f8, redShift: 16, greenShift: 10, blueShift: 3, redLen: 8, greenLen: 6, blueLen: 5 };

  /* 7a. blend_32 (both 888 RGBA and arbitrary bitfields) via direct export + KPF1 dispatch */
  for (const [fLabel, dstFmt, ca, af] of [
    ["rgba8_a191", RGBA8, 191, 1], ["rgba8_a255", RGBA8, 255, 1], ["rgba8_const128", RGBA8, 128, 0],
    ["bf865_a201", XRGB10, 201, 1],
  ]) {
    const exp = callOracle([u32le(1), encodeOracleReq(2, 64, 64, 256, 256, dstFmt, ca, af), u32le(LEN), u32le(LEN), u32le(0), u32le(0), encodeRect1(64, 64), Buffer.from(srcBuf), Buffer.from(ovBuf)]);
    host.writeBytes(FRAG_D, ovBuf); host.writeBytes(FRAG_S, srcBuf);
    host.writeBytes(REQ_VA, mkReq(3, 1, 64, 64, 256, 256, dstFmt, ca, af));
    assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0, `${label} kpf1 blend_32 ${fLabel}`);
    assert.equal(sha256(host.readBytes(FRAG_D, LEN)), sha256(exp), `${label} kpf1 blend_32 parity ${fLabel}`);
    checks++;
  }

  /* 7b. blend_555 & blend_565 (odd width w=63, 16-bpp dst stride=128 vs 32-bpp src stride=256!) */
  const W16 = 63, H16 = 64, D16_ST = 128, D16_LEN = D16_ST * H16;
  const d16Init = new Uint8Array(D16_LEN); fillPattern(d16Init, 0x55aa1234);
  const d16Sha = sha256(d16Init);
  for (const [fmtId, oracleVar, bppArg, fLabel, dstFmt, ca, af] of [
    [3, 4, 15, "555_a199", RGB555, 199, 1],
    [3, 4, 15, "555_a255", RGB555, 255, 0],
    [4, 5, 16, "565_a177", RGB565, 177, 1],
    [4, 5, 16, "565_a128", RGB565, 128, 0],
  ]) {
    /* Blend parity via KPF1 */
    const expBl = callOracle([u32le(1), encodeOracleReq(oracleVar, W16, H16, D16_ST, 256, dstFmt, ca, af), u32le(LEN), u32le(D16_LEN), u32le(0), u32le(0), encodeRect1(W16, H16), Buffer.from(srcBuf), Buffer.from(d16Init)]);
    host.writeBytes(FRAG_D, d16Init); host.writeBytes(FRAG_S, srcBuf);
    host.writeBytes(REQ_VA, mkReq(3, fmtId, W16, H16, D16_ST, 256, dstFmt, ca, af));
    assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0, `${label} kpf1 blend_${fLabel}`);
    assert.equal(sha256(host.readBytes(FRAG_D, D16_LEN)), sha256(expBl), `${label} kpf1 blend_${fLabel} parity`);
    checks++;

    /* Solid fill + XOR ROP parity via KPF1 */
    for (const [andM, xorM] of [[0, 0x5a3c], [0xffff, 0x1357]]) {
      const expSo = callOracle([u32le(6), i32le(W16), i32le(H16), i32le(D16_ST), i32le(bppArg), u32le(1), u32le(andM), u32le(xorM), u32le(0), u32le(D16_LEN), encodeRect1(W16, H16), Buffer.from(d16Init)]);
      host.writeBytes(FRAG_D, d16Init);
      host.writeBytes(REQ_VA, mkReq(1, fmtId, W16, H16, D16_ST, 256, dstFmt, 0, 0, andM, xorM));
      assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0, `${label} kpf1 solid_${fLabel}`);
      assert.equal(sha256(host.readBytes(FRAG_D, D16_LEN)), sha256(expSo), `${label} kpf1 solid_${fLabel} parity`);
      checks++;
    }

    /* Copy rect parity via KPF1 */
    const s16Init = new Uint8Array(D16_LEN); fillPattern(s16Init, 0x99887766 + fmtId);
    const expCp = callOracle([u32le(7), i32le(W16), i32le(H16), i32le(D16_ST), u32le(0), u32le(D16_LEN), i32le(W16), i32le(H16), i32le(D16_ST), u32le(0), u32le(D16_LEN), i32le(bppArg), i32le(0), i32le(0), i32le(W16), i32le(H16), i32le(0), i32le(0), i32le(13), Buffer.from(s16Init), Buffer.from(d16Init)]);
    host.writeBytes(FRAG_D, d16Init); host.writeBytes(FRAG_S, s16Init);
    host.writeBytes(REQ_VA, mkReq(2, fmtId, W16, H16, D16_ST, D16_ST, dstFmt));
    assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0, `${label} kpf1 copy_${fLabel}`);
    assert.equal(sha256(host.readBytes(FRAG_D, D16_LEN)), sha256(expCp), `${label} kpf1 copy_${fLabel} parity`);
    checks++;
  }

  /* 7c. Fault isolation (COW_RO=-5, code_flag=-6, unmapped=-1) + overlap/alias reject (rc=1) on blend_32/555/565 & solid/copy_16 */
  for (const [fName, expRc, mode] of [
    ["cow_ro", -5, { cowRo: true }],
    ["code_flag", -6, { codeMarked: true }],
    ["unmapped", -1, { unmap: true }],
  ]) {
    host.writeBytes(DST_VA, ovBuf);
    if (mode.unmap) host.unmapRange(lastPage, 4096);
    else host.setMode(lastPage, 4096, mode);
    host.storeCalls = 0;
    assert.equal(ex.kwfex_dib_zc_blend_32(DST_VA, 256, SRC_VA, 256, 64, 64, 0, 8, 16, 8, 8, 8, 191, 1), expRc, `${label} blend_32 ${fName}`);
    assert.equal(ex.kwfex_dib_zc_blend_555(DST_VA, 256, SRC_VA, 256, 64, 64, 191, 1), expRc, `${label} blend_555 ${fName}`);
    assert.equal(ex.kwfex_dib_zc_blend_565(DST_VA, 256, SRC_VA, 256, 64, 64, 11, 5, 0, 5, 6, 5, 191, 1), expRc, `${label} blend_565 ${fName}`);
    assert.equal(ex.kwfex_dib_zc_solid_16(DST_VA, 64, 64, 256, 0, 0x1234), expRc, `${label} solid_16 ${fName}`);
    assert.equal(ex.kwfex_dib_zc_copy_16(DST_VA, 256, SRC_VA, 256, 64, 64), expRc, `${label} copy_16 ${fName}`);
    assert.equal(host.storeCalls, 0);
    if (mode.unmap) host.mapContig(lastPage, 4096);
    else host.setMode(lastPage, 4096, {});
    checks += 5;
  }
  host.writeBytes(DST_VA, d16Init); host.storeCalls = 0;
  assert.equal(ex.kwfex_dib_zc_blend_32(DST_VA, 256, ALIAS_VA, 256, 64, 16, 0, 8, 16, 8, 8, 8, 191, 1), 1);
  assert.equal(ex.kwfex_dib_zc_blend_555(DST_VA, 128, ALIAS_VA, 256, 64, 16, 191, 1), 1);
  assert.equal(ex.kwfex_dib_zc_blend_565(DST_VA, 128, ALIAS_VA, 256, 64, 16, 11, 5, 0, 5, 6, 5, 191, 1), 1);
  assert.equal(ex.kwfex_dib_zc_copy_16(DST_VA, 128, ALIAS_VA, 128, 64, 16), 1);
  assert.equal(host.storeCalls, 0);
  assert.equal(sha256(host.readBytes(DST_VA, D16_LEN)), d16Sha);
  checks += 4;

  /* 8. Multi-rect WHOLE-REQUEST atomic preflight (M1-RESTART-0101-1203!):
   *    rect[0] = [0,0,64,16] (page 0 writable)
   *    rect[1] = [0,32,64,48] (page 2 COW_RO=-5 / code_flag=-6 / unmapped=-1)
   *    Asserts ZERO bytes mutated in rect[0] & storeCalls===0 on fault, and exact
   *    SINGLE-BLEND parity on BOTH rects after clearing the fault! */
  const RECTS_VA = 0x0000555501800000n;
  host.mapContig(RECTS_VA, 4096 * 2);
  const mkMultiReq = (op, numRects, rectsVa, ca = 220, af = 0, dstVa = DST_VA, srcVa = SRC_VA, andM = 0, xorM = 0x00336699) => {
    const b = new Uint8Array(192), dv = new DataView(b.buffer);
    dv.setUint32(0, 0x4b504631, true); dv.setUint32(4, 1, true); dv.setUint32(8, op, true);
    dv.setUint16(12, 0, true); dv.setUint32(16, numRects, true);
    dv.setBigUint64(32, rectsVa, true);
    dv.setUint32(40, andM, true); dv.setUint32(44, xorM, true);
    dv.setUint8(50, ca); dv.setUint8(51, af);
    dv.setBigUint64(64, dstVa, true); dv.setInt32(80, 64, true); dv.setInt32(84, 64, true); dv.setInt32(88, 256, true);
    dv.setBigUint64(128, srcVa, true); dv.setInt32(144, 64, true); dv.setInt32(148, 64, true); dv.setInt32(152, 256, true);
    return b;
  };
  const rc2 = new Uint8Array(32), rc2dv = new DataView(rc2.buffer);
  rc2dv.setInt32(0, 0, true); rc2dv.setInt32(4, 0, true); rc2dv.setInt32(8, 64, true); rc2dv.setInt32(12, 16, true);
  rc2dv.setInt32(16, 0, true); rc2dv.setInt32(20, 32, true); rc2dv.setInt32(24, 64, true); rc2dv.setInt32(28, 48, true);
  host.writeBytes(RECTS_VA, rc2);
  const faultPage2 = DST_VA + 8192n; /* rows 32..47 */
  for (const [fName, expRc, mode] of [
    ["cow_ro", -5, { cowRo: true }],
    ["code_flag", -6, { codeMarked: true }],
    ["unmapped", -1, { unmap: true }],
  ]) {
    host.writeBytes(DST_VA, ovBuf); host.writeBytes(SRC_VA, srcBuf);
    if (mode.unmap) host.unmapRange(faultPage2, 4096);
    else host.setMode(faultPage2, 4096, mode);
    for (const op of [1, 2, 3]) {
      host.writeBytes(REQ_VA, mkMultiReq(op, 2, RECTS_VA));
      host.storeCalls = 0;
      assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), expRc, `${label} multirect op=${op} ${fName}`);
      assert.equal(host.storeCalls, 0, `${label} multirect op=${op} ${fName} storeCalls=0`);
      /* Verify rect[0] (page 0, writable!) suffered ZERO byte mutation! */
      assert.equal(sha256(host.readBytes(DST_VA, 4096)), sha256(ovBuf.subarray(0, 4096)), `${label} multirect op=${op} ${fName} rect0 untouched`);
      checks++;
    }
    if (mode.unmap) host.mapContig(faultPage2, 4096);
    else host.setMode(faultPage2, 4096, {});
  }
  /* Retry after clearing COW fault -> exact single-blend parity on BOTH rects! */
  const mrReqOracle = encodeOracleReq(1, 64, 64, 256, 256, { bitCount: 32, compression: 0, redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8 }, 220, 0);
  mrReqOracle.writeUInt32LE(2, 12);
  const expMrExact = callOracle([u32le(1), mrReqOracle, u32le(LEN), u32le(LEN), u32le(0), u32le(0), Buffer.from(rc2), Buffer.from(srcBuf), Buffer.from(ovBuf)]);
  host.writeBytes(DST_VA, ovBuf); host.writeBytes(SRC_VA, srcBuf);
  host.writeBytes(REQ_VA, mkMultiReq(3, 2, RECTS_VA, 220, 0));
  assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0, `${label} multirect blend retry`);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(expMrExact), `${label} multirect single-blend exact parity`);
  /* Also verify multi-rect cross-VA alias on rect[1] leaves rect[0] untouched + rc=1 + num_rects>256 -> rc=1 */
  host.writeBytes(DST_VA, ovBuf); host.storeCalls = 0;
  host.writeBytes(REQ_VA, mkMultiReq(3, 2, RECTS_VA, 220, 0, DST_VA, ALIAS_VA));
  assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 1, `${label} multirect alias reject`);
  assert.equal(host.storeCalls, 0);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), ovSha);
  host.writeBytes(REQ_VA, mkMultiReq(3, 257, RECTS_VA));
  assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 1, `${label} multirect >256 fallback`);
  /* Also verify KPF1 num_rects=1 self-overlapping COPY_RECT (down-right shift via offset_x/y)! */
  const rc1ov = new Uint8Array(16), rc1dv = new DataView(rc1ov.buffer);
  rc1dv.setInt32(0, 4, true); rc1dv.setInt32(4, 4, true); rc1dv.setInt32(8, 56, true); rc1dv.setInt32(12, 36, true);
  host.writeBytes(RECTS_VA, rc1ov);
  host.writeBytes(DST_VA, ovBuf);
  const kpfOvReq = mkMultiReq(2, 1, RECTS_VA, 0, 0, DST_VA, DST_VA);
  new DataView(kpfOvReq.buffer).setInt32(20, -4, true); /* src x = dst x - 4 */
  new DataView(kpfOvReq.buffer).setInt32(24, -4, true); /* src y = dst y - 4 */
  host.writeBytes(REQ_VA, kpfOvReq);
  assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0, `${label} kpf1 self_copy overlap`);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(selfCopyRef(ovBuf, 256, 4, 4, 4, 0, 0, 52, 32)));
  checks += 4;

  /* 9. Phase 2 multi-format KPF1 auto-inference (fmt_id=0 + bit_count/compression/masks,
   *    zero precomputed shift/len!) + multi-rect atomic COW_RO=-5 / code_flag=-6 abort
   *    across fmt=1 (32), fmt=3 (555), and fmt=4 (565) with bit-exact oracle parity! */
  const mkAutoFmtReq = (op, fmtId, numRects, rectsVa, w, h, dSt, sSt, dstFmt, ca = 191, af = 1, andM = 0, xorM = 0x5a3c, useMasksOnly = false) => {
    const b = new Uint8Array(192), dv = new DataView(b.buffer);
    dv.setUint32(0, 0x4b504631, true); dv.setUint32(4, 1, true); dv.setUint32(8, op, true);
    dv.setUint16(12, fmtId, true); dv.setUint32(16, numRects, true);
    dv.setBigUint64(32, rectsVa, true);
    dv.setUint32(40, andM, true); dv.setUint32(44, xorM, true);
    dv.setUint8(50, ca); dv.setUint8(51, af);
    dv.setBigUint64(64, DST_VA, true); dv.setInt32(80, w, true); dv.setInt32(84, h, true); dv.setInt32(88, dSt, true);
    dv.setUint32(92, dstFmt.bitCount, true); dv.setUint32(96, dstFmt.compression, true);
    dv.setUint32(100, dstFmt.redMask, true); dv.setUint32(104, dstFmt.greenMask, true); dv.setUint32(108, dstFmt.blueMask, true);
    if (!useMasksOnly) {
      dv.setUint8(116, dstFmt.redShift); dv.setUint8(117, dstFmt.greenShift); dv.setUint8(118, dstFmt.blueShift);
      dv.setUint8(119, dstFmt.redLen); dv.setUint8(120, dstFmt.greenLen); dv.setUint8(121, dstFmt.blueLen);
    }
    dv.setBigUint64(128, SRC_VA, true); dv.setInt32(144, w, true); dv.setInt32(148, h, true); dv.setInt32(152, sSt, true);
    return b;
  };
  /* 9a. Auto-inference fmt_id=0 + bit_count/masks (shift/len left zero!) -> exact parity */
  for (const [aName, oracleVar, w, h, dSt, dInit, dstFmt, ca, af] of [
    ["auto_32_rgba", 2, 64, 64, 256, ovBuf, RGBA8, 191, 1],
    ["auto_555", 4, W16, H16, D16_ST, d16Init, RGB555, 199, 1],
    ["auto_565", 5, W16, H16, D16_ST, d16Init, RGB565, 177, 1],
  ]) {
    const dLen = dSt * h;
    const expAuto = callOracle([u32le(1), encodeOracleReq(oracleVar, w, h, dSt, 256, dstFmt, ca, af), u32le(LEN), u32le(dLen), u32le(0), u32le(0), encodeRect1(w, h), Buffer.from(srcBuf), Buffer.from(dInit)]);
    host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, srcBuf);
    host.writeBytes(REQ_VA, mkAutoFmtReq(3, 0, 0, 0n, w, h, dSt, 256, dstFmt, ca, af, 0, 0, true));
    assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0, `${label} ${aName}`);
    assert.equal(sha256(host.readBytes(DST_VA, dLen)), sha256(expAuto), `${label} ${aName} parity`);
    checks++;
  }
  /* 9b. Multi-rect atomic COW_RO=-5 / code_flag=-6 zero-mutation regression on fmt=1 (32), fmt=3 (555), fmt=4 (565) */
  for (const [fmtId, oracleVar, dSt, fPageOff, dInit, dstFmt, mrName] of [
    [1, 2, 256, 8192n, ovBuf, RGBA8, "fmt32"],
    [3, 4, 128, 4096n, d16Init, RGB555, "fmt555"],
    [4, 5, 128, 4096n, d16Init, RGB565, "fmt565"],
  ]) {
    const dLen = dSt * 64;
    const mrW = dSt === 128 ? 63 : 64;
    const rcMr = new Uint8Array(32), rcMrDv = new DataView(rcMr.buffer);
    rcMrDv.setInt32(0, 0, true); rcMrDv.setInt32(4, 0, true); rcMrDv.setInt32(8, mrW, true); rcMrDv.setInt32(12, 16, true);
    rcMrDv.setInt32(16, 0, true); rcMrDv.setInt32(20, 32, true); rcMrDv.setInt32(24, mrW, true); rcMrDv.setInt32(28, 48, true);
    host.writeBytes(RECTS_VA, rcMr);
    const fPage = DST_VA + fPageOff;
    for (const [fName, expRc, mode] of [["cow_ro", -5, { cowRo: true }], ["code_flag", -6, { codeMarked: true }]]) {
      host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, srcBuf);
      host.setMode(fPage, 4096, mode);
      host.writeBytes(REQ_VA, mkAutoFmtReq(3, fmtId, 2, RECTS_VA, mrW, 64, dSt, 256, dstFmt, 191, 1, 0, 0, true));
      host.storeCalls = 0;
      assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), expRc, `${label} ${mrName} multirect ${fName}`);
      assert.equal(host.storeCalls, 0, `${label} ${mrName} multirect ${fName} storeCalls=0`);
      assert.equal(sha256(host.readBytes(DST_VA, 2048)), sha256(dInit.subarray(0, 2048)), `${label} ${mrName} rect0 untouched`);
      host.setMode(fPage, 4096, {});
      checks++;
    }
    /* Retry after fault clear -> exact oracle parity on both rects */
    const mrOracle = encodeOracleReq(oracleVar, mrW, 64, dSt, 256, dstFmt, 191, 1);
    mrOracle.writeUInt32LE(2, 12);
    const expMr = callOracle([u32le(1), mrOracle, u32le(LEN), u32le(dLen), u32le(0), u32le(0), Buffer.from(rcMr), Buffer.from(srcBuf), Buffer.from(dInit)]);
    host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, srcBuf);
    host.writeBytes(REQ_VA, mkAutoFmtReq(3, fmtId, 2, RECTS_VA, mrW, 64, dSt, 256, dstFmt, 191, 1, 0, 0, true));
    assert.equal(ex.kwfex_dib_zc_dispatch_req(REQ_VA), 0, `${label} ${mrName} multirect retry`);
    assert.equal(sha256(host.readBytes(DST_VA, dLen)), sha256(expMr), `${label} ${mrName} multirect parity`);
    checks++;
  }

  return { variant: label, imports: fnImps.length, stagingBuffers: 0, checks };
}

const up64 = runVariant(up64Path, true, "UP64");
const up32 = runVariant(up32Path, false, "UP32");
const report = {
  schema: "kwfex.dibdrv-full-prims-fastmem.v2",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  liveWineDibsFragmented5of5: true,
  m1LiveRoute: "multi_mem_c2_mem1_page_slice",
  arithmeticProvenance: "h3_mem1_bridge_arithmetic",
  compiledUpstreamWinePrimitivesC: false,
  upstreamWineAutoFastmemStatus: "pending_c1_llvm_mem1_lowering",
  blend8888Provenance: "h3_mem1_bridge_arithmetic (zc_blend_8888_px; NOT compiled upstream Wine primitives.c)",
  multiMemZeroCopyForUnmodifiedPrimitivesC: "requires_llvm_mem1_lowering_or_shared_single_mem",
  variants: { UP64: up64, UP32: up32 },
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_DIBDRV_FASTMEM_ZC=PASS checks=${up64.checks + up32.checks} imports=13 staging=0 provenance=h3_mem1_bridge_arithmetic`);
