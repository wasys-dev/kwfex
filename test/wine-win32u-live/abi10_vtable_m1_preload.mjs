// SPDX-License-Identifier: MIT
/*
 * Node --import preload binding Wine 11.0 M1 `primitive_funcs` vtable requests
 * (`funcs_8888.{solid_rects, copy_rect, blend_rects}`, magic "KPF1" 192 B,
 * matching H3 #111 `kwfex_dibdrv_prim_contract_v1.h`) onto C2 #118 unmodified
 * ABI 10 UP64 kernel (18316168022) via multi-memory C2 `mem1` page-slice Wasm!
 *
 * Uses zero-alloc cached DataViews, cached readC2Layout(), cached
 * external_stage_v1(), and lazy faultKeyOf() so small 64x64 rects avoid
 * redundant Wasm boundary crossings and heap allocations.
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import {
  KWFEX_WINE_BLEND_ERR_GUEST_FAULT,
  KWFEX_WINE_BLEND_ERR_INVALID_ARG,
  KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED,
  KWFEX_WINE_BLEND_OK,
  toIndex,
  u64,
} from "./abi10_inline_d_bridge.mjs";
import { createMultiOpResidentDispatcher } from "./abi10_multiop_dispatcher.mjs";

const KWFEX_WINE_C2_VTABLE_MAGIC_A0 = 0x575654424c383838n; /* "WVTBL888" */
const KWFEX_DIBDRV_PRIM_MAGIC = 0x4b504631; /* "KPF1" */
const KWFEX_DIBDRV_PRIM_VERSION = 1;
const KWFEX_DIBDRV_PRIM_MAX_RECTS = 256;
const KWFEX_DIB_OP_SOLID_RECTS = 1;
const KWFEX_DIB_OP_COPY_RECT = 2;
const KWFEX_DIB_OP_BLEND_RECTS = 3;
const KWFEX_DIB_FLAG_OVERLAP = 2;

const h3Dir = process.env.KWFEX_WINE_H3_DIR ? resolve(process.env.KWFEX_WINE_H3_DIR) : null;
const c1Dir = process.env.KWFEX_WINE_C1_DIR ? resolve(process.env.KWFEX_WINE_C1_DIR) : null;
const statsOut = process.env.KWFEX_WINE_STATS_OUT ? resolve(process.env.KWFEX_WINE_STATS_OUT) : null;
const profile = process.env.KWFEX_WINE_PROFILE || "up64";
const vtableArm = process.env.KWFEX_WINE_VTABLE_ARM || "manual_v128"; // "manual_v128" | "upstream_h3" | "upstream_c1"
const isUpstreamH3 = vtableArm === "upstream_h3";
const isUpstreamC1 = vtableArm === "upstream_c1";
const isKpf1Dispatch = isUpstreamH3 || isUpstreamC1;
assert.ok(
  vtableArm === "manual_v128" || isUpstreamH3 || isUpstreamC1,
  `invalid KWFEX_WINE_VTABLE_ARM: ${vtableArm}`,
);
const moduleDir = isUpstreamC1 ? (c1Dir ?? h3Dir) : h3Dir;
assert.ok(moduleDir, isUpstreamC1 ? "KWFEX_WINE_C1_DIR (or KWFEX_WINE_H3_DIR) is required" : "KWFEX_WINE_H3_DIR is required");

const implementationClass = isUpstreamC1
  ? "llvm_auto_simd_upstream_primitives_c"
  : isUpstreamH3
    ? "h3_mem1_bridge_arithmetic"
    : "manual_simd_v128";

const wasmFile = isUpstreamC1
  ? (process.env.KWFEX_WINE_C1_WASM || `wine-m1-vtable-auto-simd-${profile}.wasm`)
  : isUpstreamH3
    ? `dibdrv_full_prims_zc_${profile}.wasm`
    : `kwfex_wine_dib_multi_z3e_v128_${profile}_c2.wasm`;
const disp = createMultiOpResidentDispatcher({
  moduleBytes: readFileSync(resolve(moduleDir, wasmFile)),
  profile,
  preferSimd: true,
  requireWriteProbe: isUpstreamC1,
});

// KPF1 already checks and copies the rectangle list into the kernel stage.
// In the paired experiment, consume that snapshot before the next kernel
// call. The C1 entry still preflights every guest pixel read and write.
const stageRects = process.env.KPF1_STAGE_RECTS === "1";
if (stageRects && (!isUpstreamC1 || !disp.supportsLocalRects))
  throw new Error("KPF1 staged rectangles require the C1 local rectangle entry");
const singleWasmOption = process.env.KPF1_SINGLE_WASM_RECTS ?? "";
if (!["", "0", "1"].includes(singleWasmOption)) throw new Error("KPF1_SINGLE_WASM_RECTS must be 0 or 1");
const singleWasmRects = singleWasmOption === "1";
if (singleWasmRects && (!isUpstreamC1 || stageRects))
  throw new Error("KPF1 single Wasm rectangles require C1 without staged rectangles");
let stagedSingle = 0, stagedPair = 0;
export function takeStagedCounts() {
  const counts = { stagedSingle, stagedPair };
  stagedSingle = stagedPair = 0;
  return counts;
}

const trace = {
  pixelStagingBytes: 0,
  metadataCopyBytes: 0,
  pageFaultUnwinds: 0,
  sameRipRestarts: 0,
  x86FallbackCalls: 0,
  preAcceptUnsupportedCalls: 0,
  postAcceptFaultCalls: 0,
  multiRectPreflightFaults: 0,
  multiRectCalls: 0,
  totalDispatchMs: 0,
  pendingFaultKeys: new Set(),
  faultTrace: [],
  autoSplitOnFirstBlend: false,
  processInitSnapshot: null,
  zeroAllocReads: 0,
  pendingFaultFastSkips: 0,
  stagePtrLookups: 0,
  stagePtrCached: 0,
  singleWasmRectCommits: 0,
  slotCommits: { solid_rects: 0, copy_rect_disjoint: 0, copy_rect_overlap: 0, blend_rects: 0 },
  copyRectSizes: {},
  copyExecution: null,
};

// Copy diagnostics are sampled at dispatch boundaries, never in the pixel loop.
// The C1/H3 Wasm entry combines preflight and pixels; its slice and read counts
// cannot be split by phase using the existing counters.
function newCopyCounters() {
  return {
    requests: 0, commits: 0, logicalBytesPerPlane: 0n, guestMetadataBytes: 0n,
    hostPreflightCalls: 0, hostPreflightsWithoutStats: 0, hostPreflightReadCalls: 0n, hostPreflightWriteCalls: 0n,
    hostPreflightReadBytes: 0n, hostPreflightWriteBytes: 0n,
    dispatchCalls: 0, dispatchesWithoutStats: 0, inlineReadHits: 0n, inlineWriteHits: 0n,
    pageSliceHits: 0n, pageSliceMisses: 0n, writePermissionProbes: 0n,
    rawReadCalls: 0n, rawWriteCallsIncludingProbes: 0n, rawReadBytes: 0n, rawWriteBytes: 0n,
    successfulRawStoreCalls: 0n, successfulRawStoreBytes: 0n,
  };
}

function newCopyGroup() {
  return { bySize: {}, lastW: 0, lastH: 0, lastN: -1, lastBucket: null };
}

function newCopyExecution() {
  return { disjoint: newCopyGroup(), overlap: newCopyGroup() };
}
trace.copyExecution = newCopyExecution();

function beginCopyMeasurement(req, rdv) {
  const kind = ((req.flags & KWFEX_DIB_FLAG_OVERLAP) !== 0 || req.dst.bitsVa === req.src.bitsVa)
    ? "overlap" : "disjoint";
  const group = trace.copyExecution[kind];
  const n = req.numRects;
  const w = n ? rdv.getInt32(8, true) - rdv.getInt32(0, true) : 0;
  const h = n ? rdv.getInt32(12, true) - rdv.getInt32(4, true) : 0;
  let bucket = group.lastBucket;
  if (!bucket || group.lastW !== w || group.lastH !== h || group.lastN !== n) {
    const size = n === 1 ? `${w}x${h}` : `${n}_rects`;
    bucket = group.bySize[size];
    if (!bucket) {
      bucket = group.bySize[size] = {
        counters: newCopyCounters(),
        size, metadataBytes: BigInt(192 + n * 16), singleRectBytes: 0n,
      };
      if (n === 1 && w > 0 && h > 0) bucket.singleRectBytes = BigInt(w) * BigInt(h) * 4n;
    }
    group.lastW = w; group.lastH = h; group.lastN = n; group.lastBucket = bucket;
  }
  let bytes = bucket.singleRectBytes;
  if (n !== 1) {
    for (let i = 0; i < n; i++) {
      const width = rdv.getInt32(i * 16 + 8, true) - rdv.getInt32(i * 16, true);
      const height = rdv.getInt32(i * 16 + 12, true) - rdv.getInt32(i * 16 + 4, true);
      if (width > 0 && height > 0) bytes += BigInt(width) * BigInt(height) * 4n;
    }
  }
  bucket.counters.requests++;
  bucket.counters.logicalBytesPerPlane += bytes;
  bucket.counters.guestMetadataBytes += bucket.metadataBytes;
  return bucket;
}

function addHostPreflight(c, measured, rc, wc, rb, wb) {
  c.hostPreflightCalls++;
  if (!measured) { c.hostPreflightsWithoutStats++; return; }
  c.hostPreflightReadCalls += rc; c.hostPreflightWriteCalls += wc;
  c.hostPreflightReadBytes += rb; c.hostPreflightWriteBytes += wb;
}

function makeFaultKey(reqVa, req) {
  return `${u64(reqVa).toString(16)}:${req.op}:${req.dst.bitsVa.toString(16)}`;
}

// Only explicit host preflights need a before/after sample: the dispatcher
// resets kernel counters on entry and collects the Wasm counters directly.
function measureCopyHostPreflight(bucket, kernel, memory, cpu, req, rdv, triggerOnly) {
  const measured = typeof kernel.kwfex_gva_read_calls_v1 === "function" &&
    typeof kernel.kwfex_gva_write_calls_v1 === "function" &&
    typeof kernel.kwfex_gva_read_bytes_v1 === "function" && typeof kernel.kwfex_gva_write_bytes_v1 === "function";
  const rc = measured ? u64(kernel.kwfex_gva_read_calls_v1()) : 0n;
  const wc = measured ? u64(kernel.kwfex_gva_write_calls_v1()) : 0n;
  const rb = measured ? u64(kernel.kwfex_gva_read_bytes_v1()) : 0n;
  const wb = measured ? u64(kernel.kwfex_gva_write_bytes_v1()) : 0n;
  const result = triggerOnly ? triggerCowFaultForRects(kernel, cpu, req, rdv)
    : preflightAllRects(kernel, memory, cpu, req, rdv);
  const drc = measured ? u64(kernel.kwfex_gva_read_calls_v1()) - rc : 0n;
  const dwc = measured ? u64(kernel.kwfex_gva_write_calls_v1()) - wc : 0n;
  const drb = measured ? u64(kernel.kwfex_gva_read_bytes_v1()) - rb : 0n;
  const dwb = measured ? u64(kernel.kwfex_gva_write_bytes_v1()) - wb : 0n;
  addHostPreflight(bucket.counters, measured, drc, dwc, drb, dwb);
  return result;
}

function copyExecutionReport() {
  const serialize = (c) => Object.fromEntries(Object.entries(c).map(([k, v]) =>
    [k, typeof v === "bigint" ? v.toString() : v]));
  // Totals are the sum of the size buckets; keep one counter set on the hot path.
  const group = (g) => {
    const total = newCopyCounters(), bySize = {}, fields = Object.keys(total);
    for (const [size, b] of Object.entries(g.bySize)) {
      for (const field of fields) total[field] += b.counters[field];
      bySize[size] = serialize(b.counters);
    }
    return { total: serialize(total), bySize };
  };
  return {
    scope: "copy requests including failed attempts; counters are per dispatch",
    attribution: {
      hostPreflight: "explicit JS preflight only; kernel write calls include permission checks",
      dispatch: "Wasm preflight and pixels combined; slice hits/misses and raw reads cannot be separated",
      writePermissionProbes: "check_write imports in either Wasm phase; not necessarily preflight only",
      successfulRawStores: "checked raw writes excluding write probes on successful dispatches; inline stores are not counted",
      bytes: "raw bytes are kernel counters; logicalBytesPerPlane is requested geometry, not measured traffic",
    },
    disjoint: group(trace.copyExecution.disjoint), overlap: group(trace.copyExecution.overlap),
  };
}

let cachedTlbBuf = null;
let cachedTlbU64 = null;

function readCurPgdRip(kernel) {
  const pgdFn = kernel.kwfex_gva_cur_pgd_v1 ?? kernel.kwfex_wine_gva_cur_pgd_v1;
  const ripFn = kernel.kwfex_gva_cur_rip_v1 ?? kernel.kwfex_wine_gva_cur_rip_v1;
  return {
    pgd: typeof pgdFn === "function" ? `0x${u64(pgdFn()).toString(16)}` : null,
    rip: typeof ripFn === "function" ? `0x${u64(ripFn()).toString(16)}` : null,
  };
}

function preflightAllRects(kernel, memory, cpu, req, rdv) {
  // Whole-request atomic preflight across ALL rects BEFORE mutating a single pixel:
  // eliminates M1-RESTART-0101-1203 multi-rect non-idempotent AlphaBlend double-blend
  // when rect[0] is writable and rect[k>0] hits a forked COW-RO page!
  let tbl = null;
  let rBaseU64 = 0;
  let wBaseU64 = 0;
  if (
    typeof kernel.kwfex_inline_binding_allowed_v1 === "function" &&
    (kernel.kwfex_inline_binding_allowed_v1(cpu) >>> 0) === 1
  ) {
    const rBase = u64(kernel.kwfex_inline_tlb_read_base_v1(cpu));
    const wBase = u64(kernel.kwfex_inline_tlb_write_base_v1(cpu));
    const buf = memory.buffer;
    const tlbBytes = 16384n * 16n;
    const bufBytes = BigInt(buf.byteLength);
    if (
      rBase !== 0n && wBase !== 0n && rBase !== wBase &&
      (rBase & 7n) === 0n && (wBase & 7n) === 0n &&
      rBase + tlbBytes <= bufBytes && wBase + tlbBytes <= bufBytes
    ) {
      if (cachedTlbBuf !== buf) {
        cachedTlbBuf = buf;
        cachedTlbU64 = new BigUint64Array(buf);
      }
      tbl = cachedTlbU64;
      rBaseU64 = Number(rBase >> 3n);
      wBaseU64 = Number(wBase >> 3n);
    }
  }
  let lastDstPage = -1n;
  let lastSrcPage = -1n;
  for (let i = 0; i < req.numRects; i++) {
    const l = rdv.getInt32(i * 16 + 0, true);
    const t = rdv.getInt32(i * 16 + 4, true);
    const ri = rdv.getInt32(i * 16 + 8, true);
    const b = rdv.getInt32(i * 16 + 12, true);
    const w = ri - l;
    const h = b - t;
    if (w <= 0 || h <= 0) continue;
    const rowBytes = BigInt(w * 4);
    for (let y = 0; y < h; y++) {
      const dstVa = rowStartVa(req.dst, l, t + y);
      for (let p = dstVa >> 12n; p <= (dstVa + rowBytes - 1n) >> 12n; p++) {
        if (p === lastDstPage) continue;
        lastDstPage = p;
        // Exact unmasked 64-bit equality rejects INVALID_TAG & CODE_FLAG (1n << 63n).
        if (tbl !== null && tbl[wBaseU64 + Number(p & 0x3fffn) * 2] === p) continue;
        const probeVa = p === (dstVa >> 12n) ? dstVa : (p << 12n);
        const st = kernel.kwfex_gva_check_write_v1(cpu, probeVa, 1) >>> 0;
        if (st !== 0) return { ok: false, faultRect: i, faultVa: `0x${probeVa.toString(16)}`, faultAccess: "write", status: st };
      }
      if (req.op !== KWFEX_DIB_OP_SOLID_RECTS && req.src.bitsVa !== 0n) {
        const srcVa = rowStartVa(req.src, l + req.offsetX, t + y + req.offsetY);
        for (let p = srcVa >> 12n; p <= (srcVa + rowBytes - 1n) >> 12n; p++) {
          if (p === lastSrcPage) continue;
          lastSrcPage = p;
          if (tbl !== null && tbl[rBaseU64 + Number(p & 0x3fffn) * 2] === p) continue;
          const probeVa = p === (srcVa >> 12n) ? srcVa : (p << 12n);
          kernel.kwfex_gva_load_u8_v1(cpu, probeVa);
          const st = kernel.kwfex_gva_last_status_v1() >>> 0;
          if (st !== 0) return { ok: false, faultRect: i, faultVa: `0x${probeVa.toString(16)}`, faultAccess: "read", status: st };
        }
      }
    }
  }
  return { ok: true };
}

let cachedStageKernel = null;
let cachedStageBuf = null;
let cachedStagePtrU64 = 0n;
let cachedStageIdx = -1;
let cachedReqView = null;
let cachedReqU8 = null;
let cachedRectsView = null;
const cachedC1ReqCopy = new Uint8Array(192);
let c1GuardLogs = 0;

function readGuestView(kernel, memory, cpu, va, len) {
  if (len === 0) return { ok: true, dv: null };
  const curBuf = memory.buffer;
  let stagePtrU64;
  let start;
  if (kernel === cachedStageKernel && curBuf === cachedStageBuf && cachedStageIdx >= 0) {
    stagePtrU64 = cachedStagePtrU64;
    start = cachedStageIdx;
    trace.stagePtrCached++;
  } else {
    stagePtrU64 = u64(kernel.kwfex_gva_external_stage_v1());
    start = toIndex(stagePtrU64, "external stage");
    cachedStageKernel = kernel;
    cachedStageBuf = curBuf;
    cachedStagePtrU64 = stagePtrU64;
    cachedStageIdx = start;
    cachedReqView = null;
    cachedReqU8 = null;
    cachedRectsView = null;
    trace.stagePtrLookups++;
  }
  const st = kernel.kwfex_gva_copy_from_v1(cpu, u64(va), len >>> 0, stagePtrU64) >>> 0;
  if (st !== 0) return { ok: false, status: st };
  trace.metadataCopyBytes += len >>> 0;
  trace.zeroAllocReads++;
  if (len === 192) {
    if (!cachedReqView) {
      cachedReqView = new DataView(curBuf, start, 192);
      cachedReqU8 = new Uint8Array(curBuf, start, 192);
    }
    return { ok: true, dv: cachedReqView, u8: cachedReqU8 };
  }
  if (len === 16) {
    if (!cachedRectsView) cachedRectsView = new DataView(curBuf, start, 16);
    return { ok: true, dv: cachedRectsView };
  }
  return { ok: true, dv: new DataView(curBuf, start, len) };
}

function decodeSurface(dv, off) {
  return {
    bitsVa: dv.getBigUint64(off + 0, true),
    width: dv.getInt32(off + 16, true),
    height: dv.getInt32(off + 20, true),
    stride: dv.getInt32(off + 24, true),
    bitCount: dv.getUint32(off + 28, true),
    compression: dv.getUint32(off + 32, true),
    fmtId: dv.getUint16(off + 58, true),
  };
}

function decodePrimReq(dv) {
  return {
    magic: dv.getUint32(0, true),
    version: dv.getUint32(4, true),
    op: dv.getUint32(8, true),
    fmtId: dv.getUint16(12, true),
    numRects: dv.getUint32(16, true),
    offsetX: dv.getInt32(20, true),
    offsetY: dv.getInt32(24, true),
    rop2: dv.getInt32(28, true),
    rectsVa: dv.getBigUint64(32, true),
    andMask: dv.getUint32(40, true),
    xorMask: dv.getUint32(44, true),
    blendOp: dv.getUint8(48),
    blendFlags: dv.getUint8(49),
    constAlpha: dv.getUint8(50),
    alphaFmt: dv.getUint8(51),
    flags: dv.getUint32(52, true),
    dst: decodeSurface(dv, 64),
    src: decodeSurface(dv, 128),
  };
}

function rowStartVa(surf, x, y) {
  return BigInt.asUintN(64, surf.bitsVa + BigInt(y) * BigInt(surf.stride) + BigInt(x) * 4n);
}

function locateFaultRect(req, rdv, faultVa) {
  const faultPage = faultVa >> 12n;
  for (let i = 0; i < req.numRects; i++) {
    const l = rdv.getInt32(i * 16 + 0, true);
    const t = rdv.getInt32(i * 16 + 4, true);
    const ri = rdv.getInt32(i * 16 + 8, true);
    const b = rdv.getInt32(i * 16 + 12, true);
    const w = ri - l;
    const h = b - t;
    if (w <= 0 || h <= 0) continue;
    const rowBytes = BigInt(w * 4);
    for (let y = 0; y < h; y++) {
      const dstVa = rowStartVa(req.dst, l, t + y);
      if (faultPage >= (dstVa >> 12n) && faultPage <= ((dstVa + rowBytes - 1n) >> 12n)) return i;
      if (req.op !== KWFEX_DIB_OP_SOLID_RECTS && req.src.bitsVa !== 0n) {
        const srcVa = rowStartVa(req.src, l + req.offsetX, t + y + req.offsetY);
        if (faultPage >= (srcVa >> 12n) && faultPage <= ((srcVa + rowBytes - 1n) >> 12n)) return i;
      }
    }
  }
  return -1;
}

function triggerCowFaultForRects(kernel, cpu, req, rdv) {
  let lastDstPage = -1n;
  let lastSrcPage = -1n;
  for (let i = 0; i < req.numRects; i++) {
    const l = rdv.getInt32(i * 16 + 0, true);
    const t = rdv.getInt32(i * 16 + 4, true);
    const ri = rdv.getInt32(i * 16 + 8, true);
    const b = rdv.getInt32(i * 16 + 12, true);
    const w = ri - l;
    const h = b - t;
    if (w <= 0 || h <= 0) continue;
    const rowBytes = BigInt(w * 4);
    for (let y = 0; y < h; y++) {
      const dstVa = rowStartVa(req.dst, l, t + y);
      for (let p = dstVa >> 12n; p <= (dstVa + rowBytes - 1n) >> 12n; p++) {
        if (p === lastDstPage) continue;
        lastDstPage = p;
        const probeVa = p === (dstVa >> 12n) ? dstVa : (p << 12n);
        if ((kernel.kwfex_gva_check_write_v1(cpu, probeVa, 1) >>> 0) !== 0) return;
      }
      if (req.op !== KWFEX_DIB_OP_SOLID_RECTS && req.src.bitsVa !== 0n) {
        const srcVa = rowStartVa(req.src, l + req.offsetX, t + y + req.offsetY);
        for (let p = srcVa >> 12n; p <= (srcVa + rowBytes - 1n) >> 12n; p++) {
          if (p === lastSrcPage) continue;
          lastSrcPage = p;
          const probeVa = p === (srcVa >> 12n) ? srcVa : (p << 12n);
          kernel.kwfex_gva_load_u8_v1(cpu, probeVa);
          if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return;
        }
      }
    }
  }
}

function resetCountersOnly(curMetaBytes, curMetaReads = curMetaBytes > 0 ? 2 : 0) {
  disp.resetStats();
  trace.pixelStagingBytes = 0;
  trace.metadataCopyBytes = curMetaBytes;
  trace.pageFaultUnwinds = 0;
  trace.sameRipRestarts = 0;
  trace.preAcceptUnsupportedCalls = 0;
  trace.postAcceptFaultCalls = 0;
  trace.multiRectPreflightFaults = 0;
  trace.multiRectCalls = 0;
  trace.faultTrace = [];
  trace.totalDispatchMs = 0;
  trace.zeroAllocReads = curMetaReads;
  trace.pendingFaultFastSkips = 0;
  trace.stagePtrLookups = 0;
  trace.stagePtrCached = curMetaReads;
  trace.singleWasmRectCommits = 0;
  trace.slotCommits = { solid_rects: 0, copy_rect_disjoint: 0, copy_rect_overlap: 0, blend_rects: 0 };
  trace.copyRectSizes = {};
  trace.copyExecution = newCopyExecution();
}

// Both dispatchers see setup work for cursor/icon DIBs. Split once on
// the first PE PatBlt. Only the KPF1 route has already staged metadata here.
export function startSolidProbe(width, height, curMetaBytes, curMetaReads = curMetaBytes > 0 ? 2 : 0) {
  if (!trace.autoSplitOnFirstBlend || width !== 64 || height !== 64) return;
  const initStats = disp.getStats();
  trace.processInitSnapshot = {
    ...initStats,
    hostOverhead: { ...initStats.hostOverhead, singleWasmRectCommits: trace.singleWasmRectCommits },
    slotCommits: { ...trace.slotCommits },
    copyRectSizes: { ...trace.copyRectSizes },
    copyExecution: copyExecutionReport(),
    copyAccounting: {
      policy: "PROTON-COUNTERS-1231-2037",
      pixelStagingBytes: trace.pixelStagingBytes,
      metadataCopyBytes: Math.max(0, trace.metadataCopyBytes - curMetaBytes),
      totalHostCopiedBytes: trace.pixelStagingBytes + Math.max(0, trace.metadataCopyBytes - curMetaBytes),
      source: "measured_copy_from_v1",
    },
  };
  resetCountersOnly(curMetaBytes, curMetaReads);
  onProbeStart?.();
  trace.autoSplitOnFirstBlend = false;
}

function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
  void op; void a2; void a3; void a4; void a5; void resultVa;
  if (u64(a0) !== KWFEX_WINE_C2_VTABLE_MAGIC_A0) {
    trace.preAcceptUnsupportedCalls++;
    return BigInt(KWFEX_WINE_BLEND_ERR_INVALID_ARG);
  }
  const t0 = performance.now();
  const reqRes = readGuestView(kernel, memory, cpu, a1, 192);
  if (!reqRes.ok) {
    if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) trace.pageFaultUnwinds++;
    return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
  }
  const req = decodePrimReq(reqRes.dv);
  if (req.magic !== KWFEX_DIBDRV_PRIM_MAGIC || req.version !== KWFEX_DIBDRV_PRIM_VERSION || req.numRects > KWFEX_DIBDRV_PRIM_MAX_RECTS) {
    trace.preAcceptUnsupportedCalls++;
    return BigInt(KWFEX_WINE_BLEND_ERR_INVALID_ARG);
  }
  // Snapshot 192B KPF1 request BEFORE readGuestView(rects) reuses external_stage_v1!
  if (isUpstreamC1) cachedC1ReqCopy.set(reqRes.u8);
  // C1 reads and checks this guest rectangle itself before any pixel store.
  // Keep the guest pointer in the request; never inspect it in JS after dispatch.
  const wasmRect = singleWasmRects && isUpstreamC1 && !stageRects && req.numRects === 1 &&
    req.rectsVa !== 0n && req.rectsVa <= 0xfffffffffffffff0n &&
    (req.op === KWFEX_DIB_OP_SOLID_RECTS || req.op === KWFEX_DIB_OP_BLEND_RECTS);
  let rdv = null;
  if (!wasmRect) {
    const rectsRes = readGuestView(kernel, memory, cpu, req.rectsVa, req.numRects * 16);
    if (!rectsRes.ok) {
      if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) trace.pageFaultUnwinds++;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
    rdv = rectsRes.dv;
  }

  if (trace.autoSplitOnFirstBlend && req.op === KWFEX_DIB_OP_SOLID_RECTS)
    startSolidProbe(req.dst.width, req.dst.height, 192 + (wasmRect ? 0 : req.numRects * 16), wasmRect ? 1 : 2);

  let faultKey = null;
  let isRestart = false;
  if (trace.pendingFaultKeys.size > 0) {
    faultKey = makeFaultKey(a1, req);
    isRestart = trace.pendingFaultKeys.has(faultKey);
  } else {
    trace.pendingFaultFastSkips++;
  }
  const copyMeasure = req.op === KWFEX_DIB_OP_COPY_RECT ? beginCopyMeasurement(req, rdv) : null;

  let finalStatus = KWFEX_WINE_BLEND_OK;
  if (isKpf1Dispatch) {
    // Merged upstream Wine path (`upstream_h3` or `upstream_c1`): execute compiled
    // upstream `primitives.c` Wasm directly via `kwfex_dib_zc_dispatch_req(req_va)`.
    // It performs whole-request atomic multi-rect preflight inside Wasm before the
    // first pixel store, returning -5/-6/-1 (fault) or 1 (pre-accept unsupported).
    if (req.numRects > 1) trace.multiRectCalls++;
    const stagedRects = stageRects && req.rectsVa !== 0n && (req.numRects === 1 || req.numRects === 2)
      ? rdv : undefined;
    const r = isUpstreamC1
      ? disp.dispatchC1Kpf1({ kernel, memory, cpu, reqBytes: cachedC1ReqCopy, stagedRects }, copyMeasure)
      : disp.dispatchOp({ kernel, memory, cpu, opId: 38, args: [u64(a1)] }, copyMeasure);
    if (r.requiredPageFault) {
      trace.pageFaultUnwinds++;
      if (req.numRects > 1) trace.multiRectPreflightFaults++;
      trace.pendingFaultKeys.add((faultKey ??= makeFaultKey(a1, req)));
      if (trace.faultTrace.length < 32) {
        const pr = readCurPgdRip(kernel);
        const fva = u64(kernel.kwfex_gva_last_fault_addr_v1());
        const faultRect = req.numRects > 1 ? locateFaultRect(req, rdv, fva) : 0;
        trace.faultTrace.push({
          event: req.numRects > 1 ? "multi_rect_preflight_fault" : "single_rect_fault",
          cpuPtr: `0x${u64(cpu).toString(16)}`,
          reqVa: `0x${u64(a1).toString(16)}`,
          op: req.op,
          numRects: req.numRects,
          faultRect,
          faultVa: `0x${fva.toString(16)}`,
          faultAccess: kernel.kwfex_gva_last_fault_access_v1() >>> 0,
          ...pr,
        });
      }
      trace.totalDispatchMs += performance.now() - t0;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
    if ((isUpstreamC1 && r.status < 0) || r.status === -5 || r.status === -6 || r.status === -1) {
      let faultRect = -1;
      let faultVa = "0x0";
      let faultAccess = "write";
      // C1's write-probed Wasm has already asked the kernel to resolve each
      // required access. Do not probe or replay after dispatch: an inline
      // failure may have occurred after a store. Only the kernel's genuine
      // page-fault record may request a same-RIP restart.
      if (!isUpstreamC1 && req.numRects > 1) {
        const pf = copyMeasure
          ? measureCopyHostPreflight(copyMeasure, kernel, memory, cpu, req, rdv, false)
          : preflightAllRects(kernel, memory, cpu, req, rdv);
        if (!pf.ok) {
          faultRect = pf.faultRect;
          faultVa = pf.faultVa;
          faultAccess = pf.faultAccess;
        }
      } else if (!isUpstreamC1) {
        if (copyMeasure) measureCopyHostPreflight(copyMeasure, kernel, memory, cpu, req, rdv, true);
        else triggerCowFaultForRects(kernel, cpu, req, rdv);
        faultRect = 0;
        faultVa = `0x${u64(kernel.kwfex_gva_last_fault_addr_v1()).toString(16)}`;
      }
      if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
        trace.pageFaultUnwinds++;
        if (req.numRects > 1) trace.multiRectPreflightFaults++;
        trace.pendingFaultKeys.add((faultKey ??= makeFaultKey(a1, req)));
        if (trace.faultTrace.length < 32) {
          const pr = readCurPgdRip(kernel);
          trace.faultTrace.push({
            event: req.numRects > 1 ? "multi_rect_preflight_fault" : "single_rect_fault",
            cpuPtr: `0x${u64(cpu).toString(16)}`,
            reqVa: `0x${u64(a1).toString(16)}`,
            op: req.op,
            numRects: req.numRects,
            faultRect,
            faultVa,
            faultAccess,
            ...pr,
          });
        }
      } else {
        trace.postAcceptFaultCalls++;
        if (c1GuardLogs < 5) {
          c1GuardLogs++;
          const r0 = rdv && req.numRects > 0
            ? [rdv.getInt32(0, true), rdv.getInt32(4, true), rdv.getInt32(8, true), rdv.getInt32(12, true)]
            : null;
          console.error(`Z2_VTABLE_M1_NEG1_REQ arm=${vtableArm} op=${req.op} numRects=${req.numRects} offset=(${req.offsetX},${req.offsetY}) rop2=${req.rop2} flags=${req.flags} status=${r.status} returned=${r.returned ?? null} guardReason=${r.guardReason ?? null} rect0=${JSON.stringify(r0)} dst={va:0x${req.dst.bitsVa.toString(16)},w:${req.dst.width},h:${req.dst.height},stride:${req.dst.stride},bc:${req.dst.bitCount}} src={va:0x${req.src.bitsVa.toString(16)},w:${req.src.width},h:${req.src.height},stride:${req.src.stride},bc:${req.src.bitCount}} faultVa=0x${u64(kernel.kwfex_gva_last_fault_addr_v1()).toString(16)} gvaStatus=${kernel.kwfex_gva_last_status_v1() >>> 0} reqPf=${kernel.kwfex_gva_required_page_fault_v1() >>> 0}`);
        }
      }
      trace.totalDispatchMs += performance.now() - t0;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
    if (r.status === 1 || r.status === 2) {
      if (isUpstreamC1 && c1GuardLogs < 5) {
        c1GuardLogs++;
        console.error(`Z2_VTABLE_M1_C1_GUARD_FALLBACK op=${req.op} numRects=${req.numRects} status=${r.status} returned=${r.returned} guardReason=${r.guardReason}`);
      }
      trace.preAcceptUnsupportedCalls++;
      finalStatus = r.status;
    } else if (r.status === KWFEX_WINE_BLEND_OK) {
      finalStatus = KWFEX_WINE_BLEND_OK;
      if (wasmRect) trace.singleWasmRectCommits++;
      if (stagedRects) {
        if (req.numRects === 1) stagedSingle++;
        else stagedPair++;
      }
      if (req.op === KWFEX_DIB_OP_SOLID_RECTS) trace.slotCommits.solid_rects++;
      else if (req.op === KWFEX_DIB_OP_COPY_RECT) {
        const isOverlap = (req.flags & KWFEX_DIB_FLAG_OVERLAP) !== 0 || req.dst.bitsVa === req.src.bitsVa;
        if (isOverlap) trace.slotCommits.copy_rect_overlap++;
        else {
          trace.slotCommits.copy_rect_disjoint++;
          const l = rdv.getInt32(0, true), t = rdv.getInt32(4, true), ri = rdv.getInt32(8, true), b = rdv.getInt32(12, true);
          const sk = req.numRects === 1 ? copyMeasure.size : `${ri - l}x${b - t}`;
          trace.copyRectSizes[sk] = (trace.copyRectSizes[sk] ?? 0) + 1;
        }
      } else if (req.op === KWFEX_DIB_OP_BLEND_RECTS) {
        trace.slotCommits.blend_rects += req.numRects;
      }
    } else {
      trace.postAcceptFaultCalls++;
      finalStatus = r.status;
    }
  } else if (req.op === KWFEX_DIB_OP_SOLID_RECTS) {
    const r = disp.dispatchOp({
      kernel, memory, cpu, opId: 7,
      args: [u64(req.dst.bitsVa), req.dst.stride | 0, u64(req.rectsVa), req.numRects | 0, req.andMask >>> 0, req.xorMask >>> 0],
    });
    if (r.requiredPageFault) {
      trace.pageFaultUnwinds++;
      trace.pendingFaultKeys.add((faultKey ??= makeFaultKey(a1, req)));
      trace.totalDispatchMs += performance.now() - t0;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
    if (r.status === -5 || r.status === -6 || r.status === -1) {
      triggerCowFaultForRects(kernel, cpu, req, rdv);
      if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
        trace.pageFaultUnwinds++;
        trace.pendingFaultKeys.add((faultKey ??= makeFaultKey(a1, req)));
      }
      trace.totalDispatchMs += performance.now() - t0;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
    finalStatus = r.status;
    if (finalStatus === KWFEX_WINE_BLEND_OK) trace.slotCommits.solid_rects++;
  } else if (req.op === KWFEX_DIB_OP_COPY_RECT || req.op === KWFEX_DIB_OP_BLEND_RECTS) {
    if (req.numRects > 1) {
      trace.multiRectCalls++;
      // Atomic whole-request preflight across ALL rects before mutating ANY pixel!
      const pf = copyMeasure
        ? measureCopyHostPreflight(copyMeasure, kernel, memory, cpu, req, rdv, false)
        : preflightAllRects(kernel, memory, cpu, req, rdv);
      if (!pf.ok) {
        if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
          trace.pageFaultUnwinds++;
          trace.multiRectPreflightFaults++;
          trace.pendingFaultKeys.add((faultKey ??= makeFaultKey(a1, req)));
          if (trace.faultTrace.length < 32) {
            const pr = readCurPgdRip(kernel);
            trace.faultTrace.push({
              event: "multi_rect_preflight_fault",
              cpuPtr: `0x${u64(cpu).toString(16)}`,
              reqVa: `0x${u64(a1).toString(16)}`,
              op: req.op,
              numRects: req.numRects,
              faultRect: pf.faultRect,
              faultVa: pf.faultVa,
              faultAccess: pf.faultAccess,
              ...pr,
            });
          }
        } else {
          trace.postAcceptFaultCalls++;
        }
        trace.totalDispatchMs += performance.now() - t0;
        return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
      }
    }
    for (let i = 0; i < req.numRects; i++) {
      const l = rdv.getInt32(i * 16 + 0, true);
      const t = rdv.getInt32(i * 16 + 4, true);
      const ri = rdv.getInt32(i * 16 + 8, true);
      const b = rdv.getInt32(i * 16 + 12, true);
      const w = ri - l;
      const h = b - t;
      if (w <= 0 || h <= 0) continue;
      const dVa = rowStartVa(req.dst, l, t);
      const sVa = rowStartVa(req.src, l + req.offsetX, t + req.offsetY);
      let opId;
      let args;
      if (req.op === KWFEX_DIB_OP_COPY_RECT) {
        const isOverlap = (req.flags & KWFEX_DIB_FLAG_OVERLAP) !== 0 || req.dst.bitsVa === req.src.bitsVa;
        opId = isOverlap ? 18 : 4;
        args = [dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.src.stride | 0];
      } else {
        opId = 1;
        args = [dVa, sVa, w | 0, h | 0, req.dst.stride | 0, req.constAlpha & 0xff, req.alphaFmt & 0xff, req.src.compression >>> 0];
      }
      const r = disp.dispatchOp({ kernel, memory, cpu, opId, args }, copyMeasure);
      if (r.requiredPageFault) {
        trace.pageFaultUnwinds++;
        trace.pendingFaultKeys.add((faultKey ??= makeFaultKey(a1, req)));
        trace.totalDispatchMs += performance.now() - t0;
        return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
      }
      if (r.status === -5 || r.status === -6 || r.status === -1) {
        if (copyMeasure) measureCopyHostPreflight(copyMeasure, kernel, memory, cpu, req, rdv, true);
        else triggerCowFaultForRects(kernel, cpu, req, rdv);
        if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
          trace.pageFaultUnwinds++;
          trace.pendingFaultKeys.add((faultKey ??= makeFaultKey(a1, req)));
        }
        trace.totalDispatchMs += performance.now() - t0;
        return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
      }
      if (r.status !== KWFEX_WINE_BLEND_OK) {
        finalStatus = r.status;
        break;
      }
      if (opId === 4) {
        trace.slotCommits.copy_rect_disjoint++;
        const sk = req.numRects === 1 ? copyMeasure.size : `${w}x${h}`;
        trace.copyRectSizes[sk] = (trace.copyRectSizes[sk] ?? 0) + 1;
      } else if (opId === 18) {
        trace.slotCommits.copy_rect_overlap++;
      } else {
        trace.slotCommits.blend_rects++;
      }
    }
  } else {
    trace.preAcceptUnsupportedCalls++;
    trace.totalDispatchMs += performance.now() - t0;
    return BigInt(KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED);
  }

  if (finalStatus === KWFEX_WINE_BLEND_OK && copyMeasure) {
    copyMeasure.counters.commits++;
  }
  if (finalStatus === KWFEX_WINE_BLEND_OK && isRestart) {
    trace.sameRipRestarts++;
    if (trace.faultTrace.length < 32) {
      const pr = readCurPgdRip(kernel);
      trace.faultTrace.push({
        event: "same_rip_restart_commit",
        cpuPtr: `0x${u64(cpu).toString(16)}`,
        reqVa: `0x${u64(a1).toString(16)}`,
        op: req.op,
        numRects: req.numRects,
        ...pr,
      });
    }
    trace.pendingFaultKeys.delete((faultKey ??= makeFaultKey(a1, req)));
  }
  trace.totalDispatchMs += performance.now() - t0;
  return BigInt(finalStatus >>> 0);
}

function buildReport(label) {
  const ds = disp.getStats();
  return {
    ...ds,
    schema: "z2.abi10.vtable_m1.stats.v1",
    label,
    vtableArm,
    implementationClass,
    wasmFile,
    contract: "kwfex_dibdrv_prim_contract_v1 (KPF1 192B)",
    m1LiveRoute: "multi_mem_c2_mem1_page_slice",
    slotCommits: { ...trace.slotCommits },
    copyRectSizes: { ...trace.copyRectSizes },
    copyExecution: copyExecutionReport(),
    copyAccounting: {
      policy: "PROTON-COUNTERS-1231-2037",
      pixelStagingBytes: trace.pixelStagingBytes,
      metadataCopyBytes: trace.metadataCopyBytes,
      totalHostCopiedBytes: trace.pixelStagingBytes + trace.metadataCopyBytes,
      source: "measured_copy_from_v1",
    },
    hostOverhead: {
      ...ds.hostOverhead,
      zeroAllocReads: trace.zeroAllocReads,
      pendingFaultFastSkips: trace.pendingFaultFastSkips,
      stagePtrLookups: trace.stagePtrLookups,
      stagePtrCached: trace.stagePtrCached,
      singleWasmRectCommits: trace.singleWasmRectCommits,
    },
    pageFaultUnwinds: trace.pageFaultUnwinds,
    sameRipRestarts: trace.sameRipRestarts,
    multiRectPreflightFaults: trace.multiRectPreflightFaults,
    multiRectCalls: trace.multiRectCalls,
    preAcceptUnsupportedCalls: trace.preAcceptUnsupportedCalls,
    postAcceptFaultCalls: trace.postAcceptFaultCalls,
    x86FallbackCalls: trace.x86FallbackCalls,
    faultTrace: trace.faultTrace,
    totalDispatchMs: Number(trace.totalDispatchMs.toFixed(4)),
    processInitStats: trace.processInitSnapshot,
  };
}

let onProbeStart;
export function setProbeStartListener(listener) { onProbeStart = listener; }

globalThis.__kwfexFastmemHost = {
  dispatch,
  setAutoSplitOnFirstBlend: (v) => { trace.autoSplitOnFirstBlend = Boolean(v); },
  snapshotAndReset: (label, path) => {
    if (!path) return;
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, `${JSON.stringify(buildReport(label), null, 2)}\n`);
    resetCountersOnly(0);
    trace.pendingFaultKeys.clear();
    trace.autoSplitOnFirstBlend = false;
    trace.processInitSnapshot = null;
  },
};

process.on("exit", () => {
  if (!statsOut) return;
  mkdirSync(dirname(statsOut), { recursive: true });
  writeFileSync(statsOut, `${JSON.stringify(buildReport("vtable_m1"), null, 2)}\n`);
});
