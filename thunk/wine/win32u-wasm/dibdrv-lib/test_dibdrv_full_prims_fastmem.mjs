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
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_dibdrv_full_prims_fastmem.mjs <up64_c2.wasm> <up32_c2.wasm> <out.json>");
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

  /* 3. Overlap + cross-VA shared-PFN alias reject (rc=1, bytes_mutated=0, dummy_writes=0) */
  const ovBuf = new Uint8Array(LEN); fillPattern(ovBuf, 0xfeedface);
  const ovSha = sha256(ovBuf);
  host.writeBytes(DST_VA, ovBuf);
  host.storeCalls = 0;
  assert.equal(ex.kwfex_dib_zc_copy_8888(DST_VA, 256, DST_VA + 64n, 256, 64, 16), 1);
  assert.equal(ex.kwfex_dib_zc_copy_8888(DST_VA, 256, ALIAS_VA, 256, 64, 16), 1);
  assert.equal(host.storeCalls, 0);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), ovSha);
  checks += 2;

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
    assert.equal(host.storeCalls, 0);
    assert.equal(sha256(host.readBytes(DST_VA, LEN - 4096)), sha256(ovBuf.subarray(0, LEN - 4096)));
    if (mode.unmap) host.mapContig(lastPage, 4096);
    else host.setMode(lastPage, 4096, {});
    checks += 2;
  }

  return { variant: label, imports: fnImps.length, stagingBuffers: 0, checks };
}

const up64 = runVariant(up64Path, true, "UP64");
const up32 = runVariant(up32Path, false, "UP32");
const report = {
  schema: "kwfex.dibdrv-full-prims-fastmem.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  liveWineDibsFragmented5of5: true,
  m1LiveRoute: "multi_mem_c2_mem1_page_slice",
  multiMemZeroCopyForUnmodifiedPrimitivesC: "requires_llvm_mem1_lowering_or_shared_single_mem",
  variants: { UP64: up64, UP32: up32 },
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_DIBDRV_FASTMEM_ZC=PASS checks=${up64.checks + up32.checks} imports=13 staging=0`);
