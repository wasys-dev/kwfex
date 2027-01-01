#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Matched 4-arm ablation for Wine 11.0 (db11d0fe) AlphaBlend (blend_8888 / blend_32)
 * on standalone UP64 and UP32 C2 binaries (zero impact on multi_z3e_v128 exports):
 *   Arm A (scalar_row)  : unflattened per-row scalar (-mno-simd128, 0 v128 ops)
 *   Arm B (scalar_flat) : flattened packed positive-stride scalar (-mno-simd128, 0 v128 ops)
 *   Arm C (simd_row)    : unflattened per-row packed-channel v128 SIMD
 *   Arm D (simd_flat)   : flattened packed positive-stride + packed-channel v128 SIMD
 *
 * Isolates row-coalescing speedup (A/B, C/D), packed-channel SIMD speedup (A/C),
 * and combined speedup (A/D) with runtime alpha ([37, 128, 191, 233, 255]),
 * NO const_alpha==255 shortcut, identical preflight/overlap/fault semantics,
 * and cross-check against unmodified upstream Wine 11.0 GCC oracle (inline_oracle_gcc).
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
  throw new Error("usage: test_h3_alphablend_4arm_ablation.mjs <up64.wasm> <up32.wasm> <inline_oracle_gcc> <out.json>");
}

const MAGIC = 0x44424c4e;
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;

/* Strictly disjoint DTLB slots spaced 4 MiB apart inside 64 MiB ring. */
const DST_VA       = 0x00007ffff0000000n;
const SRC_VA       = 0x0000555500400000n;
const FRAG_DST_VA  = 0x0000555500800000n;
const FRAG_SRC_VA  = 0x0000555500c00000n;
const FAULT_DST_VA = 0x0000555501000000n;
const FAULT_SRC_VA = 0x0000555501400000n;

const RUNTIME_ALPHAS = [37, 128, 191, 233, 255];
const WARMUP = 20;
const REPEATS = 9;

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

const statsOf = (arr) => {
  const s = [...arr].sort((a, b) => a - b);
  const q = (p) => {
    const pos = (s.length - 1) * p;
    const lo = Math.floor(pos), hi = Math.ceil(pos);
    return lo === hi ? s[lo] : s[lo] + (s[hi] - s[lo]) * (pos - lo);
  };
  return {
    min: +s[0].toFixed(4),
    median: +q(0.5).toFixed(4),
    max: +s[s.length - 1].toFixed(4),
    iqr: +(q(0.75) - q(0.25)).toFixed(4),
    samples: s.map((v) => +v.toFixed(4)),
  };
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
  mapFragmented(startVa, len) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    const pages = [];
    for (let p = first; p <= last; p += PAGE_SIZE) pages.push(p);
    /* Reverse + 1-page gap between every PFN so zero consecutive guest pages are backing-adjacent! */
    for (let i = pages.length - 1; i >= 0; i--) {
      this.pages.set(pages[i], { off: this.nextHost, cowRo: false, codeMarked: false });
      this.nextHost += PAGE_SIZE * 2n;
      this.fillTlb(pages[i], false);
      this.fillTlb(pages[i], true);
    }
  }
  unmapRange(startVa, len) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    const dv = new DataView(this.memory.buffer);
    for (let p = first; p <= last; p += PAGE_SIZE) {
      this.pages.delete(p);
      const slot = Number((p >> 12n) & DTLB_MASK);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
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

function writeSurface(dv, off, { w, h, stride, comp, rs = 16, gs = 8, bs = 0 }) {
  dv.setBigUint64(off + 0, 0n, true);
  dv.setInt32(off + 8, w, true);
  dv.setInt32(off + 12, h, true);
  dv.setInt32(off + 16, stride, true);
  dv.setUint32(off + 20, 32, true);
  dv.setUint32(off + 24, comp, true);
  dv.setUint32(off + 28, (0xff << rs) >>> 0, true);
  dv.setUint32(off + 32, (0xff << gs) >>> 0, true);
  dv.setUint32(off + 36, (0xff << bs) >>> 0, true);
  dv.setUint8(off + 40, rs);
  dv.setUint8(off + 41, gs);
  dv.setUint8(off + 42, bs);
  dv.setUint8(off + 43, 8);
  dv.setUint8(off + 44, 8);
  dv.setUint8(off + 45, 8);
  dv.setUint16(off + 46, 0, true);
}

function runWineOracle({ variant, w, h, dStride, sStride, dComp, sComp, rs = 16, gs = 8, bs = 0, ca, af, dstBuf, srcBuf }) {
  const req = new Uint8Array(136);
  const dv = new DataView(req.buffer);
  dv.setUint32(0, MAGIC, true);
  dv.setUint32(4, 1, true);
  dv.setUint32(8, variant, true);
  dv.setUint32(12, 1, true);
  dv.setUint8(34, ca);
  dv.setUint8(35, af);
  writeSurface(dv, 40, { w, h, stride: dStride, comp: dComp, rs, gs, bs });
  writeSurface(dv, 88, { w, h, stride: sStride, comp: sComp, rs: 16, gs: 8, bs: 0 });
  const hdr = new Uint8Array(16);
  const hdv = new DataView(hdr.buffer);
  const dRow0 = dStride < 0 ? (h - 1) * (-dStride) : 0;
  const sRow0 = sStride < 0 ? (h - 1) * (-sStride) : 0;
  hdv.setUint32(0, srcBuf.length, true);
  hdv.setUint32(4, dstBuf.length, true);
  hdv.setUint32(8, sRow0, true);
  hdv.setUint32(12, dRow0, true);
  const rect = new Uint8Array(16);
  const rdv = new DataView(rect.buffer);
  rdv.setInt32(8, w, true);
  rdv.setInt32(12, h, true);
  const inp = Buffer.concat([req, hdr, rect, srcBuf, dstBuf]);
  const res = spawnSync(oracleBin, { input: inp, maxBuffer: 64 * 1024 * 1024 });
  if (res.status !== 0) {
    throw new Error(`inline_oracle_gcc failed status=${res.status} stderr=${res.stderr.toString()}`);
  }
  assert.equal(res.stdout.readUInt32LE(0), 0, `inline_oracle_gcc rc != 0`);
  return new Uint8Array(res.stdout.subarray(4));
}

function runVariant(wasmPath, isMem64, label) {
  const host = new MockHost(isMem64);
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  const fnImps = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  assert.equal(fnImps.length, 13, `${label}: expected exact 13 C2 imports, got ${fnImps.length}`);
  const inst = new WebAssembly.Instance(mod, host.imports());
  const ex = inst.exports;

  const arms8888 = [
    ["A_scalar_row",  ex.ab_8888_arm_a_scalar_row],
    ["B_scalar_flat", ex.ab_8888_arm_b_scalar_flat],
    ["C_simd_row",    ex.ab_8888_arm_c_simd_row],
    ["D_simd_flat",   ex.ab_8888_arm_d_simd_flat],
    ["E_i32x4_flat",  ex.ab_8888_arm_e_i32x4_flat],
  ];
  const arms32 = [
    ["A_scalar_row",  ex.ab_32_arm_a_scalar_row],
    ["B_scalar_flat", ex.ab_32_arm_b_scalar_flat],
    ["C_simd_row",    ex.ab_32_arm_c_simd_row],
    ["D_simd_flat",   ex.ab_32_arm_d_simd_flat],
    ["E_i32x4_flat",  ex.ab_32_arm_e_i32x4_flat],
  ];

  const MAX_BUF = 256 * 256 * 4 + 256 * 32; /* 256x256 + generous row padding */
  host.mapContig(DST_VA, MAX_BUF);
  host.mapContig(SRC_VA, MAX_BUF);
  host.mapFragmented(FRAG_DST_VA, 256 * 256 * 4);
  host.mapFragmented(FRAG_SRC_VA, 256 * 256 * 4);
  host.mapContig(FAULT_DST_VA, 64 * 64 * 4);
  host.mapContig(FAULT_SRC_VA, 64 * 64 * 4);

  /* 1. Exact Wine 11.0 oracle parity across ALL 4 arms and ALL runtime alphas [37,128,191,233,255] */
  let parityChecks = 0;
  const shapes = [
    { w: 1,   h: 3,  dPad: 0,  sPad: 0,  neg: false },
    { w: 7,   h: 5,  dPad: 0,  sPad: 0,  neg: false },
    { w: 13,  h: 7,  dPad: 16, sPad: 8,  neg: false },
    { w: 63,  h: 19, dPad: 0,  sPad: 0,  neg: false },
    { w: 64,  h: 32, dPad: 0,  sPad: 0,  neg: true  },
    { w: 64,  h: 32, dPad: 16, sPad: 16, neg: true  },
  ];
  for (const sh of shapes) {
    const rb = sh.w * 4;
    const dAbs = rb + sh.dPad, sAbs = rb + sh.sPad;
    const dStride = sh.neg ? -dAbs : dAbs, sStride = sh.neg ? -sAbs : sAbs;
    const dLen = dAbs * sh.h, sLen = sAbs * sh.h;
    const dstInit = new Uint8Array(dLen), srcInit = new Uint8Array(sLen);
    fillPattern(dstInit, 0x13579bdf ^ (sh.w << 4) ^ sh.h);
    fillPattern(srcInit, 0x2468ace0 ^ (sh.w << 3) ^ (sh.neg ? 7 : 0));
    const dRow0Va = DST_VA + (sh.neg ? BigInt((sh.h - 1) * dAbs) : 0n);
    const sRow0Va = SRC_VA + (sh.neg ? BigInt((sh.h - 1) * sAbs) : 0n);

    for (const ca of RUNTIME_ALPHAS) {
      /* blend_8888: AC_SRC_ALPHA, BI_RGB, no_src_alpha (BI_BITFIELDS) */
      for (const [af, sComp] of [[1, 0], [0, 0], [0, 3]]) {
        const expected = runWineOracle({
          variant: 1, w: sh.w, h: sh.h, dStride, sStride, dComp: 0, sComp, ca, af,
          dstBuf: dstInit, srcBuf: srcInit,
        });
        const expSha = sha256(expected);
        const expectFlat = (!sh.neg && sh.dPad === 0 && sh.sPad === 0) ? 1 : 0;
        assert.equal(ex.ab_can_flatten(dRow0Va, dStride, sRow0Va, sStride, sh.w, sh.h), expectFlat);
        for (const [armName, fn] of arms8888) {
          host.writeBytes(DST_VA, dstInit);
          host.writeBytes(SRC_VA, srcInit);
          ex.ab_reset_counters();
          const rc = fn(dRow0Va, sRow0Va, sh.w, sh.h, dStride, sStride, ca, af, sComp);
          assert.equal(rc, 0, `${label} 8888 ${armName} w=${sh.w} h=${sh.h} ca=${ca} af=${af} sComp=${sComp} neg=${sh.neg}`);
          const got = host.readBytes(DST_VA, dLen);
          assert.equal(sha256(got), expSha, `${label} 8888 ${armName} SHA mismatch w=${sh.w} h=${sh.h} ca=${ca} af=${af} sComp=${sComp}`);
          if (armName.startsWith("B_") || armName.startsWith("D_") || armName.startsWith("E_")) {
            assert.equal(ex.ab_get_last_can_flatten(), expectFlat, `${label} 8888 ${armName} flat decision`);
          }
          parityChecks++;
        }
      }
      /* blend_32: RGB888 & BGR888 x {AC_SRC_ALPHA, const_alpha} */
      for (const [rs, gs, bs] of [[16, 8, 0], [0, 8, 16]]) {
        for (const af of [1, 0]) {
          const expected = runWineOracle({
            variant: 2, w: sh.w, h: sh.h, dStride, sStride, dComp: 3, sComp: 0, rs, gs, bs, ca, af,
            dstBuf: dstInit, srcBuf: srcInit,
          });
          const expSha = sha256(expected);
          for (const [armName, fn] of arms32) {
            host.writeBytes(DST_VA, dstInit);
            host.writeBytes(SRC_VA, srcInit);
            ex.ab_reset_counters();
            const rc = fn(dRow0Va, sRow0Va, sh.w, sh.h, dStride, sStride, rs, gs, bs, 8, 8, 8, ca, af);
            assert.equal(rc, 0, `${label} 32 ${armName} w=${sh.w} h=${sh.h} rs=${rs} ca=${ca} af=${af}`);
            const got = host.readBytes(DST_VA, dLen);
            assert.equal(sha256(got), expSha, `${label} 32 ${armName} SHA mismatch w=${sh.w} h=${sh.h} rs=${rs} ca=${ca} af=${af}`);
            parityChecks++;
          }
        }
      }
    }
  }

  /* 2. Explicit flatten rejection proofs (overlap, negative stride, padded stride, overflow) */
  assert.equal(ex.ab_can_flatten(DST_VA, 256, DST_VA + 64n, 256, 64, 16), 0, "overlap must reject flatten");
  assert.equal(ex.ab_can_flatten(DST_VA, -256, SRC_VA, -256, 64, 16), 0, "negative stride must reject flatten");
  assert.equal(ex.ab_can_flatten(DST_VA, 272, SRC_VA, 272, 64, 16), 0, "padded stride must reject flatten");
  assert.equal(ex.ab_can_flatten(DST_VA, 65536 * 4, SRC_VA, 65536 * 4, 65536, 8192), 0, "INT32 overflow must reject flatten");
  assert.equal(ex.ab_can_flatten(0xfffffffffffffff0n, 256, SRC_VA, 256, 64, 1), 0, "VA wrap must reject flatten");
  assert.equal(ex.ab_can_flatten(DST_VA, 256, SRC_VA, 256, 64, 16), 1, "disjoint packed positive stride must allow flatten");

  /* Overlap reject: rc=1, bytes_mutated=0, dummy_writes=0 across ALL 4 arms! */
  const ovInit = new Uint8Array(64 * 16 * 4);
  fillPattern(ovInit, 0xfeedface);
  const ovSha = sha256(ovInit);
  for (const [armName, fn] of arms8888) {
    host.writeBytes(FAULT_DST_VA, ovInit);
    host.storeCalls = 0;
    const rc = fn(FAULT_DST_VA, FAULT_DST_VA + 64n, 64, 8, 256, 256, 191, 1, 0);
    assert.equal(rc, 1, `${label} 8888 ${armName} overlap rc`);
    assert.equal(sha256(host.readBytes(FAULT_DST_VA, ovInit.length)), ovSha, `${label} 8888 ${armName} overlap mutated`);
    assert.equal(host.storeCalls, 0, `${label} 8888 ${armName} overlap dummy_writes`);
  }
  for (const [armName, fn] of arms32) {
    host.writeBytes(FAULT_DST_VA, ovInit);
    host.storeCalls = 0;
    const rc = fn(FAULT_DST_VA, FAULT_DST_VA + 64n, 64, 8, 256, 256, 16, 8, 0, 8, 8, 8, 191, 1);
    assert.equal(rc, 1, `${label} 32 ${armName} overlap rc`);
    assert.equal(sha256(host.readBytes(FAULT_DST_VA, ovInit.length)), ovSha, `${label} 32 ${armName} overlap mutated`);
    assert.equal(host.storeCalls, 0, `${label} 32 ${armName} overlap dummy_writes`);
  }

  /* 3. Identical fault isolation across ALL 4 arms (COW_RO=-5, code_flag=-6, unmapped=-1) */
  const fLen = 64 * 64 * 4;
  const fDst = new Uint8Array(fLen), fSrc = new Uint8Array(fLen);
  fillPattern(fDst, 0xcafebabe);
  fillPattern(fSrc, 0x0badc0de);
  const fDstSha = sha256(fDst);
  const lastPage = FAULT_DST_VA + BigInt(fLen - 4096);
  for (const mode of [
    { name: "cow_ro",    expRc: -5, cowRo: true,  codeMarked: false, unmap: false },
    { name: "code_flag", expRc: -6, cowRo: false, codeMarked: true,  unmap: false },
    { name: "unmapped",  expRc: -1, cowRo: false, codeMarked: false, unmap: true  },
  ]) {
    host.writeBytes(FAULT_DST_VA, fDst);
    host.writeBytes(FAULT_SRC_VA, fSrc);
    if (mode.unmap) {
      host.unmapRange(lastPage, 4096);
    } else {
      host.setRangeMode(lastPage, 4096, { cowRo: mode.cowRo, codeMarked: mode.codeMarked });
    }
    for (const [armName, fn] of arms8888) {
      host.storeCalls = 0;
      const rc = fn(FAULT_DST_VA, FAULT_SRC_VA, 64, 64, 256, 256, 191, 1, 0);
      assert.equal(rc, mode.expRc, `${label} 8888 ${armName} ${mode.name} rc`);
      assert.equal(host.storeCalls, 0, `${label} 8888 ${armName} ${mode.name} dummy_writes`);
      assert.equal(sha256(host.readBytes(FAULT_DST_VA, fLen - 4096)), sha256(fDst.subarray(0, fLen - 4096)),
        `${label} 8888 ${armName} ${mode.name} mutated`);
    }
    if (mode.unmap) {
      host.mapContig(lastPage, 4096);
    } else {
      host.setRangeMode(lastPage, 4096, { cowRo: false, codeMarked: false });
      assert.equal(sha256(host.readBytes(FAULT_DST_VA, fLen)), fDstSha,
        `${label} ${mode.name} full buffer restore mismatch`);
    }
  }

  /* 4. Fragmented PFN (256x256 reversed + gapped, zero adjacent PFNs) parity & counters */
  const fragLen = 256 * 256 * 4;
  const fragDst = new Uint8Array(fragLen), fragSrc = new Uint8Array(fragLen);
  fillPattern(fragDst, 0x55aa55aa);
  fillPattern(fragSrc, 0x33cc33cc);
  const fragReport = {};
  let fragRefSha = null;
  for (const [armName, fn] of arms8888) {
    host.writeBytes(FRAG_DST_VA, fragDst);
    host.writeBytes(FRAG_SRC_VA, fragSrc);
    ex.kwfex_inline_reset_stats();
    ex.ab_reset_counters();
    const rc = fn(FRAG_DST_VA, FRAG_SRC_VA, 256, 256, 1024, 1024, 191, 1, 0);
    assert.equal(rc, 0, `${label} frag ${armName}`);
    const s = sha256(host.readBytes(FRAG_DST_VA, fragLen));
    if (fragRefSha === null) fragRefSha = s;
    else assert.equal(s, fragRefSha, `${label} frag ${armName} SHA mismatch`);
    fragReport[armName] = {
      hits: Number(ex.kwfex_inline_stats(8)),
      misses: Number(ex.kwfex_inline_stats(9)),
      span_lookups: Number(ex.ab_get_span_lookups()),
      span_fetches: Number(ex.ab_get_span_fetches()),
    };
  }

  /* 5. Matched steady-state benchmark (rotating order, warmup separated, exact timed counters) */
  const benchOne = (opName, arms, w, h, pad, iters, callArm) => {
    const rb = w * 4, stride = rb + pad, len = stride * h;
    const dstInit = new Uint8Array(len), srcInit = new Uint8Array(len);
    fillPattern(dstInit, 0x11223344 ^ w ^ pad);
    fillPattern(srcInit, 0x55667788 ^ h ^ pad);
    host.writeBytes(DST_VA, dstInit);
    host.writeBytes(SRC_VA, srcInit);
    const ca = 191, af = 1, sComp = 0;

    /* Separate warmup/tiering phase per arm BEFORE any timing or counter collection. */
    for (const [, fn] of arms) {
      for (let k = 0; k < WARMUP; k++) {
        const rc = callArm(fn, DST_VA, SRC_VA, w, h, stride, stride, ca, af, sComp);
        assert.equal(rc, 0);
      }
    }

    const times = Object.fromEntries(arms.map(([n]) => [n, []]));
    const counters = {};
    for (let rep = 0; rep < REPEATS; rep++) {
      for (let j = 0; j < arms.length; j++) {
        const idx = (j + rep) % arms.length;
        const [armName, fn] = arms[idx];
        ex.kwfex_inline_reset_stats();
        ex.ab_reset_counters();
        const t0 = performance.now();
        for (let k = 0; k < iters; k++) {
          callArm(fn, DST_VA, SRC_VA, w, h, stride, stride, ca, af, sComp);
        }
        const dt = performance.now() - t0;
        times[armName].push(dt);
        if (rep === REPEATS - 1) {
          counters[armName] = {
            hits: Number(ex.kwfex_inline_stats(8)),
            misses: Number(ex.kwfex_inline_stats(9)),
            span_lookups: Number(ex.ab_get_span_lookups()),
            span_fetches: Number(ex.ab_get_span_fetches()),
            hits_per_call: +(Number(ex.kwfex_inline_stats(8)) / iters).toFixed(2),
            span_lookups_per_call: +(Number(ex.ab_get_span_lookups()) / iters).toFixed(2),
            span_fetches_per_call: +(Number(ex.ab_get_span_fetches()) / iters).toFixed(2),
          };
        }
      }
    }
    const perArm = {};
    for (const [armName] of arms) {
      const st = statsOf(times[armName]);
      perArm[armName] = { ...st, us_per_call: +((st.median * 1000) / iters).toFixed(2), ...counters[armName] };
    }
    const mA = perArm.A_scalar_row.median;
    const mB = perArm.B_scalar_flat.median;
    const mC = perArm.C_simd_row.median;
    const mD = perArm.D_simd_flat.median;
    const mE = perArm.E_i32x4_flat.median;
    return {
      op: opName,
      w, h, stride, pad,
      packed: pad === 0,
      const_alpha: ca,
      alpha_fmt: af,
      warmup_calls: WARMUP,
      repeats: REPEATS,
      iters_per_repeat: iters,
      arms: perArm,
      decomposed_speedups: {
        coalesce_only:    +(mA / mB).toFixed(3),
        simd_only:        +(mA / mC).toFixed(3),
        coalesce_on_simd: +(mC / mD).toFixed(3),
        combined:         +(mA / mD).toFixed(3),
        i32x4_vs_scalar:  +(mA / mE).toFixed(3),
        u16x8_vs_i32x4:   +(mE / mD).toFixed(3),
      },
    };
  };

  const call8888 = (fn, d, s, w, h, ds, ss, ca, af, sc) => fn(d, s, w, h, ds, ss, ca, af, sc);
  const call32   = (fn, d, s, w, h, ds, ss, ca, af)     => fn(d, s, w, h, ds, ss, 16, 8, 0, 8, 8, 8, ca, af);

  const benchmarks = [
    benchOne("blend_8888", arms8888, 64,  64,  0,  80, call8888),
    benchOne("blend_8888", arms8888, 256, 256, 0,  16, call8888),
    benchOne("blend_8888", arms8888, 256, 256, 16, 16, call8888),
    benchOne("blend_32",   arms32,   64,  64,  0,  80, call32),
    benchOne("blend_32",   arms32,   256, 256, 0,  16, call32),
  ];

  return {
    variant: label,
    isMem64,
    imports: fnImps.length,
    parityChecks,
    flattenRejectProofs: 5,
    overlapRejectArms: 10,
    faultIsolationModes: 3,
    fragmented256x256: fragReport,
    benchmarks,
  };
}

const up64 = runVariant(up64Path, true,  "UP64");
const up32 = runVariant(up32Path, false, "UP32");

const report = {
  schema: "kwfex.h3-alphablend-5arm-ablation.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  constAlphaShortcutRemoved: true,
  runtimeAlphasTested: RUNTIME_ALPHAS,
  variants: { UP64: up64, UP32: up32 },
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");

for (const [vName, vr] of [["UP64", up64], ["UP32", up32]]) {
  for (const b of vr.benchmarks) {
    const a = b.arms, s = b.decomposed_speedups;
    console.log(
      `AB5 ${vName} ${b.op} ${b.w}x${b.h} pad=${b.pad} ` +
      `ms=[A=${a.A_scalar_row.median},B=${a.B_scalar_flat.median},C=${a.C_simd_row.median},D=${a.D_simd_flat.median},E=${a.E_i32x4_flat.median}] ` +
      `iqr=[${a.A_scalar_row.iqr},${a.B_scalar_flat.iqr},${a.C_simd_row.iqr},${a.D_simd_flat.iqr},${a.E_i32x4_flat.iqr}] ` +
      `sp=[coal=${s.coalesce_only}x,simd=${s.simd_only}x,coal_s=${s.coalesce_on_simd}x,comb=${s.combined}x,i32x4=${s.i32x4_vs_scalar}x,u16_vs_i32=${s.u16x8_vs_i32x4}x] ` +
      `lk=[A=${a.A_scalar_row.span_lookups_per_call},B=${a.B_scalar_flat.span_lookups_per_call},D=${a.D_simd_flat.span_lookups_per_call},E=${a.E_i32x4_flat.span_lookups_per_call}] ` +
      `hits=${a.D_simd_flat.hits_per_call} fetches=${a.D_simd_flat.span_fetches_per_call}`
    );
  }
}

const b64_8888 = up64.benchmarks[1];
const b64_32   = up64.benchmarks[4];
console.log(
  `H3_ALPHABLEND_4ARM_ABLATION=PASS parity=${up64.parityChecks + up32.parityChecks} arms=5 ` +
  `up64_8888_256=[A=${b64_8888.arms.A_scalar_row.median}ms,B=${b64_8888.arms.B_scalar_flat.median}ms,C=${b64_8888.arms.C_simd_row.median}ms,D=${b64_8888.arms.D_simd_flat.median}ms,E=${b64_8888.arms.E_i32x4_flat.median}ms] ` +
  `sp_8888=[coal=${b64_8888.decomposed_speedups.coalesce_only}x,simd=${b64_8888.decomposed_speedups.simd_only}x,coal_on_simd=${b64_8888.decomposed_speedups.coalesce_on_simd}x,comb=${b64_8888.decomposed_speedups.combined}x,i32x4=${b64_8888.decomposed_speedups.i32x4_vs_scalar}x,u16_vs_i32=${b64_8888.decomposed_speedups.u16x8_vs_i32x4}x] ` +
  `sp_32=[coal=${b64_32.decomposed_speedups.coalesce_only}x,simd=${b64_32.decomposed_speedups.simd_only}x,coal_on_simd=${b64_32.decomposed_speedups.coalesce_on_simd}x,comb=${b64_32.decomposed_speedups.combined}x,i32x4=${b64_32.decomposed_speedups.i32x4_vs_scalar}x,u16_vs_i32=${b64_32.decomposed_speedups.u16x8_vs_i32x4}x]`
);
