// SPDX-License-Identifier: MIT
/*
 * ABI 10 host hook bridging CPUID leaf 0x4b575843 ("KWXC") to Z3's resident
 * Abi10CoarseDispatcher (KTX1 / KAD1 / KBT1) alongside or independently of
 * WVTBL888. Matches the exact 6-import ABI of coarse_fastmem_v1.h
 * (kwfex_guestva_raw.{preflight_read_span,preflight_write_span,
 * page_slice_read_span,page_slice_write_span} +
 * kwfex_backing_raw.{copy_b2p,copy_p2b}), strictly enforces
 * codeFlagDirectWriteViolations === 0, and emits telemetry compatible with
 * profile_breakdown.mjs.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { Abi10CoarseDispatcher } from "./coarse/abi10/abi10_coarse_dispatcher.mjs";

export const KWFEX_ABI10_CPUID_COARSE_LEAF = 0x4b575843n; // "KWXC"
const PAGE_BYTES = 4096;
const MAX_SLICE_BYTES = 65536;

function writeGuestBytesFromStage(kernel, memory, cpu, dstVa, stageOff, len) {
  const n = len >>> 0;
  if (n === 0) return 0;
  const va0 = BigInt.asUintN(64, BigInt(dstVa));
  const stageU64 = BigInt(stageOff);
  if (typeof kernel.kwfex_gva_copy_to_v1 === "function") {
    return kernel.kwfex_gva_copy_to_v1(cpu, va0, n, stageU64) >>> 0;
  }
  const src = new Uint8Array(memory.buffer, Number(stageOff), n);
  const dv = new DataView(memory.buffer, Number(stageOff), n);
  let i = 0;
  while (i + 8 <= n) {
    kernel.kwfex_gva_store_u64_v1(cpu, va0 + BigInt(i), dv.getBigUint64(i, true));
    const st = kernel.kwfex_gva_last_status_v1() >>> 0;
    if (st !== 0) return st;
    i += 8;
  }
  while (i < n) {
    kernel.kwfex_gva_store_u8_v1(cpu, va0 + BigInt(i), src[i]);
    const st = kernel.kwfex_gva_last_status_v1() >>> 0;
    if (st !== 0) return st;
    i += 1;
  }
  return 0;
}

export function createCoarseAbi10Host({ ktx1Path = null, kad1Path = null, kbt1Path = null, fallbackHost = null }) {
  let active = null;
  let pendingWrite = null;
  const sliceStats = { hits: 0, misses: 0, codeViolations: 0 };

  const hostHooks = {
    createImports(getPrivMem) {
      const readU8 = (va) => {
        const { kernel, cpu } = active;
        return kernel.kwfex_gva_load_u8_v1(cpu, BigInt.asUintN(64, BigInt(va))) >>> 0;
      };
      return {
        kwfex_guestva_raw: {
          page_slice_read_span: (va, maxBytes, outOffPtr) => {
            const { kernel, cpu } = active;
            const n = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_SLICE_BYTES));
            if (n === 0) return 0;
            const stage = BigInt(kernel.kwfex_gva_external_stage_v1());
            const st = kernel.kwfex_gva_copy_from_v1(cpu, BigInt.asUintN(64, BigInt(va)), n, stage) >>> 0;
            if (st !== 0) {
              sliceStats.misses++;
              return -1;
            }
            const priv = new DataView(getPrivMem().buffer);
            priv.setBigUint64(Number(outOffPtr), stage, true);
            sliceStats.hits++;
            return n;
          },
          page_slice_write_span: (va, maxBytes, outOffPtr) => {
            const { kernel, cpu } = active;
            const n = Math.max(0, Math.min(Number(maxBytes) | 0, MAX_SLICE_BYTES));
            if (n === 0) return 0;
            const dstVa = BigInt.asUintN(64, BigInt(va));
            const st = kernel.kwfex_gva_check_write_v1(cpu, dstVa, n) >>> 0;
            if (st !== 0) {
              sliceStats.misses++;
              return st === 2 ? -6 : st === 5 ? -5 : -1;
            }
            const stage = BigInt(kernel.kwfex_gva_external_stage_v1());
            pendingWrite = { va: dstVa, len: n, stage };
            const priv = new DataView(getPrivMem().buffer);
            priv.setBigUint64(Number(outOffPtr), stage, true);
            sliceStats.hits++;
            return n;
          },
          preflight_read_span: (va, len) => {
            const { kernel } = active;
            const n = Number(len);
            if (n <= 0) return 0;
            const base = BigInt.asUintN(64, BigInt(va));
            for (let off = 0; off < n; off += PAGE_BYTES) {
              readU8(base + BigInt(off));
              if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
            }
            if ((n - 1) % PAGE_BYTES !== 0) {
              readU8(base + BigInt(n - 1));
              if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return -1;
            }
            return 0;
          },
          preflight_write_span: (va, len) => {
            const { kernel, cpu } = active;
            const n = Number(len);
            if (n <= 0) return 0;
            const base = BigInt.asUintN(64, BigInt(va));
            for (let off = 0; off < n; off += PAGE_BYTES) {
              const chunk = Math.min(PAGE_BYTES, n - off);
              const st = kernel.kwfex_gva_check_write_v1(cpu, base + BigInt(off), chunk) >>> 0;
              if (st !== 0) return st === 2 ? -6 : st === 5 ? -5 : -1;
            }
            return 0;
          },
        },
        kwfex_backing_raw: {
          copy_b2p: (dstPriv, srcBackOff, len) => {
            const n = len | 0;
            if (n <= 0) return;
            const { memory } = active;
            new Uint8Array(getPrivMem().buffer, Number(dstPriv), n)
              .set(new Uint8Array(memory.buffer, Number(srcBackOff), n));
          },
          copy_p2b: (dstBackOff, srcPriv, len) => {
            const n = len | 0;
            if (n <= 0) return;
            if (!pendingWrite || BigInt(dstBackOff) !== pendingWrite.stage || n > pendingWrite.len) {
              sliceStats.codeViolations++;
              throw new Error("FATAL: copy_p2b without matching authorized page_slice_write_span");
            }
            const { kernel, memory, cpu } = active;
            const pw = pendingWrite;
            pendingWrite = null;
            new Uint8Array(memory.buffer, Number(dstBackOff), n)
              .set(new Uint8Array(getPrivMem().buffer, Number(srcPriv), n));
            const st = writeGuestBytesFromStage(kernel, memory, cpu, pw.va, Number(dstBackOff), n);
            if (st !== 0) {
              sliceStats.misses++;
              throw new Error(`FATAL: copy_p2b flush to guest VA 0x${pw.va.toString(16)} failed status=${st}`);
            }
          },
        },
      };
    },
    getSliceStats: () => ({ ...sliceStats }),
  };

  const dispatcher = new Abi10CoarseDispatcher({
    ktx1Wasm: ktx1Path ? readFileSync(ktx1Path) : undefined,
    kad1Wasm: kad1Path ? readFileSync(kad1Path) : undefined,
    kbt1Wasm: kbt1Path ? readFileSync(kbt1Path) : undefined,
    hostHooks,
  });

  function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
    if (BigInt.asUintN(64, BigInt(a0)) === KWFEX_ABI10_CPUID_COARSE_LEAF) {
      active = { kernel, memory, cpu };
      pendingWrite = null;
      try {
        const envVa = BigInt.asUintN(64, BigInt(a1));
        const stage = BigInt(kernel.kwfex_gva_external_stage_v1());
        const st = kernel.kwfex_gva_copy_from_v1(cpu, envVa, 32, stage) >>> 0;
        if (st !== 0) return BigInt(-1);
        const dv = new DataView(memory.buffer, Number(stage), 32);
        const coarseOp = dv.getUint32(0, true);
        const reqVa = dv.getBigUint64(8, true);
        const auxVa = dv.getBigUint64(16, true);
        const auxLen = dv.getUint32(24, true);
        const rc = dispatcher.dispatch({ op: coarseOp, reqVa, auxVa, auxLen });
        dv.setInt32(28, rc | 0, true);
        const wst = writeGuestBytesFromStage(kernel, memory, cpu, envVa + 28n, Number(stage) + 28, 4);
        if (wst !== 0) return BigInt(-1);
        if (dispatcher.getTelemetry().codeFlagDirectWriteViolations !== 0) {
          throw new Error("FATAL: codeFlagDirectWriteViolations !== 0 in coarse ABI 10 host");
        }
        return BigInt(rc | 0);
      } finally {
        pendingWrite = null;
        active = null;
      }
    }
    if (fallbackHost?.dispatch) {
      return fallbackHost.dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa);
    }
    return BigInt(-8);
  }

  function getCoarseTelemetry() {
    const t = dispatcher.getTelemetry();
    return {
      ...t,
      us_per_call: t.calls > 0 ? Number(((t.hostBoundaryMs * 1000.0) / t.calls).toFixed(4)) : 0,
    };
  }

  return {
    dispatch,
    getCoarseTelemetry,
    setAutoSplitOnFirstBlend: (v) => fallbackHost?.setAutoSplitOnFirstBlend?.(v),
    snapshotAndReset: (label, path) => {
      if (fallbackHost?.snapshotAndReset) fallbackHost.snapshotAndReset(label, path);
      if (path) {
        const coarsePath = path.replace(/\.json$/, ".coarse.json");
        mkdirSync(dirname(coarsePath), { recursive: true });
        writeFileSync(coarsePath, `${JSON.stringify({ label, coarse: getCoarseTelemetry() }, null, 2)}\n`);
      }
      dispatcher.stats = {
        calls: 0, commits: 0, faultUnwinds: 0, preAcceptFallbacks: 0,
        wasmOnlyMs: 0, hostBoundaryMs: 0, pageSliceHits: 0, pageSliceMisses: 0,
        lruHits: 0, lruMisses: 0, codeFlagDirectWriteViolations: 0, byOp: {},
      };
      sliceStats.hits = 0; sliceStats.misses = 0; sliceStats.codeViolations = 0;
    },
  };
}
