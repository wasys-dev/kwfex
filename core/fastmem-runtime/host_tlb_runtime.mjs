// SPDX-License-Identifier: MIT
/*
 * Self-contained inline paged FastMem host TLB runtime (pure ES module, zero
 * `node:*` imports) matching `core/contracts/kwfex_fastmem_tlb_contract_v1.h`
 * and `core/contracts/tlb_layout{,_up32}_v1.json`.
 *
 * Provides:
 *   - UP64 (`memory64`) and UP32 (`wasm32`) backing memory allocation
 *   - Contiguous, fragmented (reverse-order non-adjacent PFNs), and unmap helpers
 *   - Per-page COW/RO (`-5`) and `CODE_FLAG` (`-6`) write protection controls
 *   - `kwfex_guestva` + `kwfex_guestva_backing` Wasm import bindings
 *   - Strict counters (`loadCalls`, `storeCalls`, `bindCalls`, `checkWriteCalls`)
 *
 * Note: Standalone host harness usage carries honest label `v8_mock_tlb_only`
 * (`liveLinuxIntegration: false`). Real ABI 10 Linux integration binds the active
 * `kwemu` TLB base pointers directly into the same import interface.
 */

export const PAGE_SIZE = 4096n;
export const PAGE_MASK = 4095n;
export const DTLB_ENTRIES = 16384;
export const DTLB_MASK = 16383n;
export const INVALID_TAG = 0xffffffffffffffffn;
export const CODE_FLAG = 0x8000000000000000n;
export const U64_MASK = 0xffffffffffffffffn;

export function createPagedTlbHost({
  isMem64 = true,
  initialPages = 1024,
  maxPages = 32768,
} = {}) {
  const memory = new WebAssembly.Memory(
    isMem64
      ? { initial: BigInt(initialPages), maximum: BigInt(maxPages), address: "i64", shared: false }
      : { initial: initialPages, maximum: maxPages, shared: false }
  );
  const tlbRBase = 64n;
  const tlbWBase = tlbRBase + BigInt(DTLB_ENTRIES * 16);
  let nextHost = tlbWBase + BigInt(DTLB_ENTRIES * 16);
  let tlbValid = 1;
  const pages = new Map();
  const stats = {
    loadCalls: 0,
    storeCalls: 0,
    bindCalls: 0,
    checkWriteCalls: 0,
    lastStatus: 0,
  };

  const resetTlb = () => {
    const dv = new DataView(memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(tlbWBase) + i * 16, INVALID_TAG, true);
    }
  };
  resetTlb();

  const fillTlb = (va, wr) => {
    const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
    const p = pages.get(base);
    if (!p || (wr && p.cowRo)) return;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = new DataView(memory.buffer);
    const off = Number(wr ? tlbWBase : tlbRBase) + slot * 16;
    dv.setBigUint64(off, (wr && p.codeMarked) ? (vpn | CODE_FLAG) : vpn, true);
    dv.setBigUint64(off + 8, (p.off - base) & U64_MASK, true);
  };

  const mapContig = (va, len) => {
    const start = BigInt(va) & ~PAGE_MASK;
    const end = (BigInt(va) + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = start; p <= end; p += PAGE_SIZE) {
      pages.set(p, { off: nextHost, cowRo: false, codeMarked: false });
      nextHost += PAGE_SIZE;
      fillTlb(p, false);
      fillTlb(p, true);
    }
  };

  const mapFragmented = (va, len) => {
    const start = BigInt(va) & ~PAGE_MASK;
    const end = (BigInt(va) + BigInt(len) - 1n) & ~PAGE_MASK;
    const list = [];
    for (let p = start; p <= end; p += PAGE_SIZE) list.push(p);
    for (let i = list.length - 1; i >= 0; i--) {
      pages.set(list[i], { off: nextHost, cowRo: false, codeMarked: false });
      nextHost += PAGE_SIZE * 2n; // Leave unmapped guard gap between PFNs.
      fillTlb(list[i], false);
      fillTlb(list[i], true);
    }
  };

  const unmapRange = (va, len) => {
    const dv = new DataView(memory.buffer);
    const start = BigInt(va) & ~PAGE_MASK;
    const end = (BigInt(va) + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = start; p <= end; p += PAGE_SIZE) {
      pages.delete(p);
      const slot = Number((p >> 12n) & DTLB_MASK);
      dv.setBigUint64(Number(tlbRBase) + slot * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(tlbWBase) + slot * 16, INVALID_TAG, true);
    }
  };

  const setMode = (va, len, { cowRo = false, codeMarked = false } = {}) => {
    const dv = new DataView(memory.buffer);
    const start = BigInt(va) & ~PAGE_MASK;
    const end = (BigInt(va) + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = start; p <= end; p += PAGE_SIZE) {
      const e = pages.get(p);
      if (!e) throw new Error(`PAGE_NOT_MAPPED:0x${p.toString(16)}`);
      e.cowRo = !!cowRo;
      e.codeMarked = !!codeMarked;
      fillTlb(p, false);
      if (e.cowRo) {
        const slot = Number((p >> 12n) & DTLB_MASK);
        dv.setBigUint64(Number(tlbWBase) + slot * 16, INVALID_TAG, true);
      } else {
        fillTlb(p, true);
      }
    }
  };

  const writeBytes = (va, bytes) => {
    const base = BigInt(va);
    const u8 = new Uint8Array(memory.buffer);
    for (let i = 0; i < bytes.length; i++) {
      const cur = base + BigInt(i);
      const p = pages.get(cur & ~PAGE_MASK);
      if (!p) throw new Error(`WRITE_UNMAPPED:0x${cur.toString(16)}`);
      u8[Number(p.off + (cur & PAGE_MASK))] = bytes[i];
    }
  };

  const readBytes = (va, len) => {
    const base = BigInt(va);
    const u8 = new Uint8Array(memory.buffer);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = base + BigInt(i);
      const p = pages.get(cur & ~PAGE_MASK);
      if (!p) throw new Error(`READ_UNMAPPED:0x${cur.toString(16)}`);
      out[i] = u8[Number(p.off + (cur & PAGE_MASK))];
    }
    return out;
  };

  const readInt = (va, n) => {
    const a = BigInt.asUintN(64, BigInt(va));
    const u8 = new Uint8Array(memory.buffer);
    let out = 0n;
    for (let i = 0; i < n; i++) {
      const cur = a + BigInt(i);
      const p = pages.get(cur & ~PAGE_MASK);
      if (!p) { stats.lastStatus = 1; return 0n; }
      out |= BigInt(u8[Number(p.off + (cur & PAGE_MASK))]) << BigInt(i * 8);
    }
    fillTlb(a, false);
    stats.lastStatus = 0;
    return out;
  };

  const writeInt = (va, n, val) => {
    const a = BigInt.asUintN(64, BigInt(va));
    const v = BigInt.asUintN(64, BigInt(val));
    for (let i = 0; i < n; i++) {
      const cur = a + BigInt(i);
      const p = pages.get(cur & ~PAGE_MASK);
      if (!p) { stats.lastStatus = 1; return 1; }
      if (p.cowRo) { stats.lastStatus = 5; return 5; }
      if (p.codeMarked) { stats.lastStatus = 6; return 6; }
    }
    const u8 = new Uint8Array(memory.buffer);
    for (let i = 0; i < n; i++) {
      const cur = a + BigInt(i);
      const p = pages.get(cur & ~PAGE_MASK);
      u8[Number(p.off + (cur & PAGE_MASK))] = Number((v >> BigInt(i * 8)) & 0xffn);
    }
    fillTlb(a, true);
    stats.lastStatus = 0;
    return 0;
  };

  const wasmImports = () => ({
    kwfex_guestva_backing: { mem: memory },
    kwfex_guestva: {
      tlb_r_base: () => { stats.bindCalls++; return tlbRBase; },
      tlb_w_base: () => { stats.bindCalls++; return tlbWBase; },
      tlb_valid: () => { stats.bindCalls++; return tlbValid; },
      load_u8: (va) => { stats.loadCalls++; return Number(readInt(va, 1)); },
      load_u16: (va) => { stats.loadCalls++; return Number(readInt(va, 2)); },
      load_u32: (va) => { stats.loadCalls++; return Number(readInt(va, 4)); },
      load_u64: (va) => { stats.loadCalls++; return readInt(va, 8); },
      store_u8: (va, v) => { stats.storeCalls++; return writeInt(va, 1, v); },
      store_u16: (va, v) => { stats.storeCalls++; return writeInt(va, 2, v); },
      store_u32: (va, v) => { stats.storeCalls++; return writeInt(va, 4, v); },
      store_u64: (va, v) => { stats.storeCalls++; return writeInt(va, 8, v); },
      last_status: () => stats.lastStatus,
      check_write: (va) => {
        stats.checkWriteCalls++;
        const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
        const p = pages.get(base);
        if (!p) { stats.lastStatus = 1; return 1; }
        if (p.cowRo) { stats.lastStatus = 5; return 5; }
        if (p.codeMarked) { stats.lastStatus = 6; return 6; }
        fillTlb(base, true);
        stats.lastStatus = 0;
        return 0;
      },
    },
  });

  return {
    memory,
    tlbRBase,
    tlbWBase,
    mapContig,
    mapFragmented,
    unmapRange,
    setMode,
    setTlbValid: (v) => { tlbValid = v ? 1 : 0; },
    resetTlb,
    writeBytes,
    readBytes,
    wasmImports,
    resetStats: () => {
      stats.loadCalls = 0;
      stats.storeCalls = 0;
      stats.bindCalls = 0;
      stats.checkWriteCalls = 0;
      stats.lastStatus = 0;
    },
    getStats: () => ({ ...stats }),
  };
}
