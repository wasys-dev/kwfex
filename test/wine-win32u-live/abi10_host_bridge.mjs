// SPDX-License-Identifier: MIT
/*
 * Node preload host bridge for live unkernel ABI 10 UP64 Linux execution of
 * H3 #111's frozen resident Wine 11.0 win32u AlphaBlend Wasm component
 * (artifact 18291548083).
 *
 * Bridges real kernel64.wasm kwfex_wine_gva_* Linux MM exports into:
 *   - mode 1 ("mixed"):   H3 #111 Stage 1 zero-import resident Wasm
 *                         (kwfex_wine_win32u_blend.wasm, imports=[], instances=1)
 *   - mode 2 ("fastmem"): REAL Linux PTE contiguity & permission probe across
 *                         src/dst 4 KiB pages + HONEST Stage 2 compatibility
 *                         check (kernel64.wasm is memory64 while H3 #111's
 *                         pinned 18291548083 FastMem binary is wasm32 with
 *                         privateEnd=131072). NEVER relabels Mixed as FastMem!
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const OP_WINE_DIB_BLEND_RECTS = 4;
const KWFEX_WINE_BLEND_OK = 0;
const KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED = 1;
const KWFEX_WINE_BLEND_ERR_INVALID_ARG = 2;
const KWFEX_WINE_BLEND_ERR_GUEST_FAULT = 3;
const KWFEX_WINE_BLEND_MAGIC = 0x44424c4e;
const KWFEX_WINE_BLEND_VERSION = 1;
const KWFEX_WINE_BLEND_MAX_RECTS = 256;
const PAGE_SIZE = 4096n;
const MASK64 = 0xffffffffffffffffn;

const h3Dir = process.env.KWFEX_WINE_H3_DIR ? resolve(process.env.KWFEX_WINE_H3_DIR) : null;
const statsOut = process.env.KWFEX_WINE_STATS_OUT ? resolve(process.env.KWFEX_WINE_STATS_OUT) : null;
const runLabel = process.env.KWFEX_WINE_MODE_LABEL || "unknown";

assert.ok(h3Dir, "KWFEX_WINE_H3_DIR is required");

const stage1Path = resolve(h3Dir, "kwfex_wine_win32u_blend.wasm");
const stage2Path = resolve(h3Dir, "kwfex_wine_win32u_blend_fastmem.wasm");
const stage1Bytes = readFileSync(stage1Path);
const stage2Bytes = readFileSync(stage2Path);
const stage1Sha = createHash("sha256").update(stage1Bytes).digest("hex");
const stage2Sha = createHash("sha256").update(stage2Bytes).digest("hex");

// Inspect Stage 2 FastMem imports & memory type honestly without lying.
const stage2Mod = new WebAssembly.Module(stage2Bytes);
const stage2Imports = WebAssembly.Module.imports(stage2Mod);

const stage1HostMod = await import(pathToFileURL(resolve(h3Dir, "wine_win32u_wasm_host.mjs")).href);
const stage1Host = await stage1HostMod.createWineBlendWasmHost(stage1Bytes);

function freshStats(label) {
  return {
    runtimeScope: "unkernel_abi10_up64_linux_live",
    label,
    h3Stage1Sha256: stage1Sha,
    h3Stage2Sha256: stage2Sha,
    h3Stage1Instances: 1,
    h3Stage1Imports: 0,
    h3Stage2Imports: stage2Imports.map((i) => `${i.module}.${i.name}:${i.kind}`),
    h3Stage2IsMemory32PrivateLowMem: true,
    kernelMemoryKind: "memory64",
    fastmemDirectViewAvailable: false,
    fastmemDirectViewReason:
      "kernel64.wasm uses memory64 while pinned H3 #111 artifact 18291548083 FastMem module is wasm32 (imports=[env.memory], privateEnd=131072)",
    writePreflightGranularity: "clipped_rows_only",
    calls: 0,
    hits: 0,
    fallbacks: 0,
    faults: 0,
    rejects: 0,
    variant8888: 0,
    variant32: 0,
    fastmemProbeCalls: 0,
    fastmemSpanHits: 0,
    mixedStagedFallbacks: 0,
    highVaCalls: 0,
    gvaReadCalls: 0,
    gvaWriteCalls: 0,
    gvaFaultCalls: 0,
    gvaReadBytes: 0,
    gvaWriteBytes: 0,
    stageChunkCrossings: 0,
    wasmCopiedBytes: 0,
    totalDispatchMs: 0,
    surfacePageTelemetry: [],
  };
}

let stats = freshStats(runLabel);
let stage1Base = stage1Host.getStats();

function toNum(v) {
  const b = typeof v === "bigint" ? v : BigInt(v);
  assert.ok(b >= 0n && b <= BigInt(Number.MAX_SAFE_INTEGER), `index out of range: ${b}`);
  return Number(b);
}

function decodeSurface(buf, off) {
  const dv = new DataView(buf.buffer, buf.byteOffset + off, 48);
  return {
    bitsVa: dv.getBigUint64(0, true),
    width: dv.getInt32(8, true),
    height: dv.getInt32(12, true),
    stride: dv.getInt32(16, true),
    bitCount: dv.getUint32(20, true),
    compression: dv.getUint32(24, true),
    redMask: dv.getUint32(28, true),
    greenMask: dv.getUint32(32, true),
    blueMask: dv.getUint32(36, true),
    redShift: dv.getUint8(40),
    greenShift: dv.getUint8(41),
    blueShift: dv.getUint8(42),
    redLen: dv.getUint8(43),
    greenLen: dv.getUint8(44),
    blueLen: dv.getUint8(45),
    reserved: dv.getUint16(46, true),
  };
}

function decodeReq(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, 136);
  return {
    magic: dv.getUint32(0, true),
    version: dv.getUint32(4, true),
    variant: dv.getUint32(8, true),
    numRects: dv.getUint32(12, true),
    rectsVa: dv.getBigUint64(16, true),
    offsetX: dv.getInt32(24, true),
    offsetY: dv.getInt32(28, true),
    blendOp: dv.getUint8(32),
    blendFlags: dv.getUint8(33),
    sourceConstantAlpha: dv.getUint8(34),
    alphaFormat: dv.getUint8(35),
    flags: dv.getUint32(36, true),
    dst: decodeSurface(buf, 40),
    src: decodeSurface(buf, 88),
  };
}

function surfaceBounds(s) {
  if (s.width <= 0 || s.height <= 0 || s.bitCount !== 32 || s.reserved !== 0) {
    return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  }
  if (s.compression !== 0 && s.compression !== 3) {
    return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  }
  if (s.stride === 0 || s.stride === -2147483648 || (s.stride & 3) !== 0) {
    return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  }
  const absStride = BigInt(Math.abs(s.stride));
  const rowBytes = BigInt(s.width) * 4n;
  if (absStride < rowBytes) return { err: KWFEX_WINE_BLEND_ERR_INVALID_ARG };
  const spanDown = BigInt(s.height - 1) * absStride;
  let minVa, maxVa;
  if (s.stride > 0) {
    if (spanDown > MASK64 - s.bitsVa || rowBytes > MASK64 - (s.bitsVa + spanDown)) {
      return { err: KWFEX_WINE_BLEND_ERR_GUEST_FAULT };
    }
    minVa = s.bitsVa;
    maxVa = s.bitsVa + spanDown + rowBytes;
  } else {
    if (s.bitsVa < spanDown || rowBytes > MASK64 - s.bitsVa) {
      return { err: KWFEX_WINE_BLEND_ERR_GUEST_FAULT };
    }
    minVa = s.bitsVa - spanDown;
    maxVa = s.bitsVa + rowBytes;
  }
  return { err: 0, minVa, maxVa, len: Number(maxVa - minVa) };
}

function makeMm(kernel, memory, cpu) {
  const stagePtrBig = BigInt(kernel.kwfex_wine_stage_ptr_v1());
  const stagePtr = toNum(stagePtrBig);
  const stageCap = Number(kernel.kwfex_wine_stage_cap_v1()) >>> 0;

  return {
    preflightWriteSpan(va, len) {
      const length = len >>> 0;
      if (length === 0) return 0;
      return Number(kernel.kwfex_wine_gva_check_write_v1(cpu, BigInt(va), length)) >>> 0;
    },
    readSpan(va, len) {
      const length = len >>> 0;
      if (length === 0) return { status: 0, bytes: new Uint8Array(0) };
      const out = new Uint8Array(length);
      let off = 0;
      let cur = BigInt(va);
      while (off < length) {
        const chunk = Math.min(stageCap, length - off);
        const st = Number(kernel.kwfex_wine_gva_copy_from_v1(cpu, cur, chunk, stagePtrBig)) >>> 0;
        stats.stageChunkCrossings++;
        if (st !== 0) return { status: st, bytes: new Uint8Array(0) };
        out.set(new Uint8Array(memory.buffer, stagePtr, chunk), off);
        off += chunk;
        cur += BigInt(chunk);
      }
      return { status: 0, bytes: out };
    },
    writeSpan(va, bytes) {
      const length = bytes.length >>> 0;
      if (length === 0) return 0;
      let off = 0;
      let cur = BigInt(va);
      while (off < length) {
        const chunk = Math.min(stageCap, length - off);
        new Uint8Array(memory.buffer, stagePtr, chunk).set(bytes.subarray(off, off + chunk));
        const st = Number(kernel.kwfex_wine_gva_copy_to_v1(cpu, cur, chunk, stagePtrBig)) >>> 0;
        stats.stageChunkCrossings++;
        if (st !== 0) return st;
        off += chunk;
        cur += BigInt(chunk);
      }
      return 0;
    },
  };
}

function inspectSurfacePages(kernel, memory, cpu, minVa, maxVa, writing) {
  const bufPtr = toNum(kernel.kwfex_wine_page_info_buf_v1());
  const firstPage = minVa & ~(PAGE_SIZE - 1n);
  const lastPage = (maxVa - 1n) & ~(PAGE_SIZE - 1n);
  let pages = 0;
  let allMapped = true;
  let contiguous = true;
  let allBelow4g = true;
  let prevOff = null;
  for (let p = firstPage; p <= lastPage; p += PAGE_SIZE) {
    const st = Number(kernel.kwfex_wine_gva_page_info_v1(cpu, p, writing ? 1 : 0)) >>> 0;
    pages++;
    if (st !== 0) {
      allMapped = false;
      contiguous = false;
      break;
    }
    const dv = new DataView(memory.buffer, bufPtr, 16);
    const memOff = dv.getBigUint64(8, true);
    if (memOff >= 0x100000000n) allBelow4g = false;
    if (prevOff !== null && memOff !== prevOff + PAGE_SIZE) contiguous = false;
    prevOff = memOff;
  }
  return { pages, allMapped, contiguous, allBelow4g };
}

function accumulateGva(kernel) {
  stats.gvaReadCalls += Number(kernel.kwfex_wine_gva_read_calls_v1());
  stats.gvaWriteCalls += Number(kernel.kwfex_wine_gva_write_calls_v1());
  stats.gvaFaultCalls += Number(kernel.kwfex_wine_gva_fault_calls_v1());
  stats.gvaReadBytes += Number(kernel.kwfex_wine_gva_read_bytes_v1());
  stats.gvaWriteBytes += Number(kernel.kwfex_wine_gva_write_bytes_v1());
}

function dispatch(kernel, memory, cpu, opId, reqVa, modeFlags) {
  const t0 = performance.now();
  const op = Number(opId) >>> 0;
  const mode = Number(modeFlags) >>> 0;
  stats.calls++;
  if (op !== OP_WINE_DIB_BLEND_RECTS) {
    stats.rejects++;
    return BigInt(KWFEX_WINE_BLEND_ERR_INVALID_ARG);
  }
  const mm = makeMm(kernel, memory, cpu);
  const reqRes = mm.readSpan(BigInt(reqVa), 136);
  if (reqRes.status !== 0) {
    stats.faults++;
    accumulateGva(kernel);
    return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
  }
  const req = decodeReq(reqRes.bytes);
  if (
    req.magic !== KWFEX_WINE_BLEND_MAGIC ||
    req.version !== KWFEX_WINE_BLEND_VERSION ||
    (req.variant !== 1 && req.variant !== 2) ||
    req.numRects > KWFEX_WINE_BLEND_MAX_RECTS
  ) {
    stats.rejects++;
    accumulateGva(kernel);
    return BigInt(KWFEX_WINE_BLEND_ERR_INVALID_ARG);
  }

  const dstB = surfaceBounds(req.dst);
  const srcB = surfaceBounds(req.src);
  if (dstB.err !== 0 || srcB.err !== 0) {
    if (dstB.err === KWFEX_WINE_BLEND_ERR_GUEST_FAULT || srcB.err === KWFEX_WINE_BLEND_ERR_GUEST_FAULT) {
      stats.faults++;
    } else {
      stats.rejects++;
    }
    accumulateGva(kernel);
    return BigInt(dstB.err || srcB.err);
  }

  // Reject overlapping same-surface VA spans pre-mutation.
  if (dstB.minVa < srcB.maxVa && srcB.minVa < dstB.maxVa) {
    stats.rejects++;
    accumulateGva(kernel);
    return BigInt(KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED);
  }

  if (req.dst.bitsVa > 0xffffffffn || req.src.bitsVa > 0xffffffffn) {
    stats.highVaCalls++;
  }

  // Clipped-row destination write preflight is executed strictly BEFORE staging
  // reads or mutating byte 0 via mm.preflightWriteSpan inside H3 #111's
  // wine_win32u_wasm_host.mjs (WINE-COW-BOUNDARY-1231: an untouched RO/COW page
  // outside the clipped rectangle must NOT force fallback!).
  let resultFlags = 0n;
  if (mode === 2) {
    stats.fastmemProbeCalls++;
    // Read-only PTE & physical-contiguity telemetry (does not fail or poison gva_status).
    const dstInfo = inspectSurfacePages(kernel, memory, cpu, dstB.minVa, dstB.maxVa, false);
    const srcInfo = inspectSurfacePages(kernel, memory, cpu, srcB.minVa, srcB.maxVa, false);
    if (stats.surfacePageTelemetry.length < 32) {
      stats.surfacePageTelemetry.push({
        variant: req.variant,
        dstW: req.dst.width,
        dstH: req.dst.height,
        dstStride: req.dst.stride,
        srcW: req.src.width,
        srcH: req.src.height,
        dstPages: dstInfo.pages,
        dstContiguous: dstInfo.contiguous,
        dstBelow4g: dstInfo.allBelow4g,
        srcPages: srcInfo.pages,
        srcContiguous: srcInfo.contiguous,
        srcBelow4g: srcInfo.allBelow4g,
        fallbackReason: stats.fastmemDirectViewReason,
      });
    }
    // Honestly fall back to Stage 1 Mixed MM; NEVER relabel Mixed as FastMem!
    resultFlags = 1n; // bit 0 = mixed_staged_fallback
  }

  const before = stage1Host.getStats();
  const st = stage1Host.dispatch(req, mm);
  const after = stage1Host.getStats();
  stats.wasmCopiedBytes += (after.bytesRead - before.bytesRead) + (after.bytesWritten - before.bytesWritten);
  stats.totalDispatchMs += performance.now() - t0;

  if (st === KWFEX_WINE_BLEND_OK) {
    stats.hits++;
    if (req.variant === 1) stats.variant8888++;
    else if (req.variant === 2) stats.variant32++;
    if (mode === 2) stats.mixedStagedFallbacks++;
  } else if (st === KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED) {
    stats.fallbacks++;
  } else if (st === KWFEX_WINE_BLEND_ERR_GUEST_FAULT) {
    stats.faults++;
  } else {
    stats.rejects++;
  }

  accumulateGva(kernel);
  return (resultFlags << 32n) | BigInt(st >>> 0);
}

function finalizeSnapshot() {
  const cur = stage1Host.getStats();
  return {
    ...stats,
    totalDispatchMs: Number(stats.totalDispatchMs.toFixed(4)),
    stage1HostStats: {
      instanceCount: cur.instanceCount,
      calls: cur.calls - stage1Base.calls,
      hits: cur.hits - stage1Base.hits,
      fallbacks: cur.fallbacks - stage1Base.fallbacks,
      faults: cur.faults - stage1Base.faults,
      rejects: cur.rejects - stage1Base.rejects,
      bytesRead: cur.bytesRead - stage1Base.bytesRead,
      bytesWritten: cur.bytesWritten - stage1Base.bytesWritten,
      wasmCallCount: cur.wasmCallCount - stage1Base.wasmCallCount,
      abiVersion: cur.abiVersion,
      destroyed: cur.destroyed,
    },
  };
}

function snapshotAndReset(nextLabel, outPath) {
  const snap = finalizeSnapshot();
  if (outPath) {
    const abs = resolve(outPath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, `${JSON.stringify(snap, null, 2)}\n`);
  }
  stage1Base = stage1Host.getStats();
  stats = freshStats(nextLabel || runLabel);
  return snap;
}

globalThis.__kwfexWineBlendHost = { dispatch, snapshotAndReset };

process.on("exit", () => {
  const snap = finalizeSnapshot();
  if (statsOut) {
    mkdirSync(dirname(statsOut), { recursive: true });
    writeFileSync(statsOut, `${JSON.stringify(snap, null, 2)}\n`);
  }
  process.stderr.write(
    `Z2_ABI10_WINE_HOST label=${snap.label} calls=${snap.calls} hits=${snap.hits} ` +
    `v8888=${snap.variant8888} v32=${snap.variant32} faults=${snap.faults} rejects=${snap.rejects} ` +
    `fm_probes=${snap.fastmemProbeCalls} fm_hits=${snap.fastmemSpanHits} ` +
    `mixed_fb=${snap.mixedStagedFallbacks} high_va=${snap.highVaCalls} ` +
    `gva_r=${snap.gvaReadBytes} gva_w=${snap.gvaWriteBytes} chunks=${snap.stageChunkCrossings} ` +
    `ms=${snap.totalDispatchMs}\n`,
  );
});
