// SPDX-License-Identifier: MIT
// Synchronous KDF1 dispatch for Linux ABI 10 / UP64. The caller owns the
// dedicated 4096-byte guest scratch at a2 and the dispatcher implementation.
import { createKdf1DriverBridge, KDF1_BYTES, KDF1_OPS } from "./kdf1_driver_host_bridge.mjs";
import { createKdf1LinuxReader } from "./kdf1_linux_reader.mjs";

const MAGIC = 0x4b444631n;
const U64_LIMIT = 1n << 64n;
const SCRATCH_BYTES = 4096;
const FAULT = 1n; // KWFEX_FT_ERR_GUEST_FAULT in the outer transport.
const INVALID = 2n;
const INTERNAL = 4n;
const MAX_BATCHES = 4096;
const MAX_REQUESTS = 256;
const MAX_KPF1_RECTS = 256; // C1's atomic multi-rect limit.
const BLEND_FIELDS = ["driverOp", "dstVa", "srcVa", "w", "h", "stride", "constAlpha", "alphaFormat"];

class InvalidRequest extends Error {}

function wireU64(value) {
  if (typeof value !== "bigint") throw new TypeError("KDF1_LIVE_I64_REQUIRED");
  return BigInt.asUintN(64, value);
}

class GuestFault extends Error {
  constructor(phase, va, access, status) {
    super("KDF1_LIVE_GUEST_FAULT");
    this.phase = phase;
    this.va = va;
    this.access = access;
    this.status = status;
  }
}

function kernelFault(ctx, phase, expectedAccess = null) {
  const { kernel } = ctx;
  const required = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
  const status = kernel.kwfex_gva_last_status_v1() >>> 0;
  if (required !== 1 || (status !== 1 && status !== 2)) {
    throw new Error(`KDF1_LIVE_RESOLVER_ERROR:${phase}:${status}`);
  }
  const va = wireU64(kernel.kwfex_gva_last_fault_addr_v1());
  const access = kernel.kwfex_gva_last_fault_access_v1() >>> 0;
  if ((access !== 0 && access !== 1) || (expectedAccess !== null && access !== expectedAccess)) {
    throw new Error(`KDF1_LIVE_FAULT_ACCESS:${phase}:${access}`);
  }
  return new GuestFault(phase, va, access, status);
}

function requireClean(ctx) {
  const status = ctx.kernel.kwfex_gva_last_status_v1() >>> 0;
  if (status !== 0) throw new Error(`KDF1_LIVE_STICKY_STATUS:${status}`);
}

function stageView(ctx, length) {
  const ptr = ctx.stage;
  const offset = Number(ptr);
  const buffer = ctx.memory.buffer;
  if (!Number.isSafeInteger(offset) || offset <= 0 ||
      length > SCRATCH_BYTES || offset > buffer.byteLength - length) {
    throw new RangeError("KDF1_LIVE_STAGE_RANGE");
  }
  return { ptr, bytes: new Uint8Array(buffer, offset, length) };
}

function surface(dv, off) {
  const base = dv.getBigUint64(off, true);
  const width = dv.getInt32(off + 16, true);
  const height = dv.getInt32(off + 20, true);
  const stride = dv.getInt32(off + 24, true);
  if (!base || width <= 0 || height <= 0 || stride <= 0 ||
      BigInt(width) * 4n > BigInt(stride) ||
      base + BigInt(height) * BigInt(stride) > U64_LIMIT) {
    throw new Error("KDF1_LIVE_SURFACE_RANGE");
  }
  return { base, width, height, stride };
}

function intersects(a, n, b, m) {
  return a < b + m && b < a + n;
}

// All clips share a surface pair and blend parameters, but have independent bounds.
// Validate the whole private snapshot before invoking the driver even once.
function validateBlendBatch(requests, scratch) {
  const first = requests[0];
  const dx = first.offsetX ?? 0, dy = first.offsetY ?? 0;
  const sw = first.srcWidth ?? first.w, sh = first.srcHeight ?? first.h, ss = first.srcStride ?? first.stride;
  const validClip = (clip) => clip.l >= 0 && clip.t >= 0 && clip.r > clip.l && clip.b > clip.t &&
    clip.r <= first.w && clip.b <= first.h && clip.l + dx >= 0 && clip.t + dy >= 0 &&
    clip.r + dx <= sw && clip.b + dy <= sh;
  if (first.driverOp !== KDF1_OPS.ALPHABLEND || !first.dstVa || !first.srcVa ||
      first.w <= 0 || first.h <= 0 || first.stride <= 0 || (first.stride & 3) !== 0 ||
      BigInt(first.w) * 4n > BigInt(first.stride) || sw <= 0 || sh <= 0 || ss <= 0 || (ss & 3) !== 0 ||
      BigInt(sw) * 4n > BigInt(ss) ||
      !validClip(first) || first.alphaFormat > 1) {
    throw new InvalidRequest("KDF1_LIVE_BATCH_CONTRACT");
  }
  const dstSpan = BigInt(first.h) * BigInt(first.stride), srcSpan = BigInt(sh) * BigInt(ss);
  if (first.dstVa + dstSpan >= U64_LIMIT || first.srcVa + srcSpan >= U64_LIMIT ||
      (first.sourceGeometry && (dstSpan > 0x7fffffffn || srcSpan > 0x7fffffffn)) ||
      intersects(first.dstVa, dstSpan, first.srcVa, srcSpan) ||
      intersects(scratch, BigInt(SCRATCH_BYTES), first.dstVa, dstSpan) ||
      intersects(scratch, BigInt(SCRATCH_BYTES), first.srcVa, srcSpan)) {
    throw new InvalidRequest("KDF1_LIVE_BATCH_SURFACE_RANGE");
  }
  for (let i = 1; i < requests.length; ++i) {
    const clip = requests[i];
    if (BLEND_FIELDS.some((field) => clip[field] !== first[field]) ||
        clip.sourceOffset !== first.sourceOffset || clip.sourceGeometry !== first.sourceGeometry ||
        (clip.srcWidth ?? clip.w) !== sw || (clip.srcHeight ?? clip.h) !== sh || (clip.srcStride ?? clip.stride) !== ss ||
        (clip.offsetX ?? 0) !== dx || (clip.offsetY ?? 0) !== dy ||
        !validClip(clip)) {
      throw new InvalidRequest("KDF1_LIVE_BATCH_MISMATCH");
    }
  }
}

function validateBlendPlan(plan, request) {
  const dv = plan.dv;
  const sw = request.srcWidth ?? request.w, sh = request.srcHeight ?? request.h;
  const ss = request.srcStride ?? request.stride;
  if (plan.op !== 3 || plan.rects.length === 0 || plan.dst.base !== request.dstVa || !plan.src || plan.src.base !== request.srcVa ||
      plan.dst.width !== request.w || plan.dst.height !== request.h || plan.dst.stride !== request.stride ||
      plan.src.width !== sw || plan.src.height !== sh || plan.src.stride !== ss ||
      plan.dx !== (request.offsetX ?? 0) || plan.dy !== (request.offsetY ?? 0) ||
      (request.sourceOffset && dv.getUint32(52, true) !== 0) ||
      dv.getUint8(48) !== 0 || dv.getUint8(49) !== 0 ||
      dv.getUint8(50) !== request.constAlpha || dv.getUint8(51) !== request.alphaFormat ||
      plan.rects.some(({ l, t, r, b }) => l < request.l || t < request.t || r > request.r || b > request.b ||
        l + plan.dx < 0 || t + plan.dy < 0 || r + plan.dx > sw || b + plan.dy > sh)) {
    throw new Error("KDF1_LIVE_BATCH_PLAN");
  }
}

function decodePlan(plan, ctx) {
  const dv = new DataView(plan.reqBytes.buffer, plan.reqBytes.byteOffset, plan.reqBytes.byteLength);
  const rv = new DataView(plan.rectsBytes.buffer, plan.rectsBytes.byteOffset, plan.rectsBytes.byteLength);
  const op = dv.getUint32(8, true);
  if (op < 1 || op > 3 || plan.numRects < 1 || plan.numRects * 16 !== rv.byteLength ||
      dv.getUint32(16, true) !== plan.numRects || dv.getBigUint64(32, true) !== 0n) {
    throw new Error("KDF1_LIVE_KPF1_CONTRACT");
  }
  const dst = surface(dv, 64);
  const src = op === 1 ? null : surface(dv, 128);
  for (const s of [dst, src]) {
    if (!s) continue;
    const size = BigInt(s.stride) * BigInt(s.height);
    if (intersects(ctx.scratch, BigInt(SCRATCH_BYTES), s.base, size)) {
      throw new Error("KDF1_LIVE_SCRATCH_ALIASES_PIXELS");
    }
  }
  const dx = dv.getInt32(20, true), dy = dv.getInt32(24, true);
  const rects = [];
  for (let i = 0; i < plan.numRects; ++i) {
    const off = i * 16;
    const l = rv.getInt32(off, true), t = rv.getInt32(off + 4, true);
    const r = rv.getInt32(off + 8, true), b = rv.getInt32(off + 12, true);
    if (r <= l || b <= t) continue;
    if (l < 0 || t < 0 || r > dst.width || b > dst.height ||
        (src && (l + dx < 0 || t + dy < 0 || r + dx > src.width || b + dy > src.height))) {
      throw new Error("KDF1_LIVE_RECT_RANGE");
    }
    rects.push({ l, t, r, b });
  }
  return { ...plan, op, dst, src, dx, dy, rects, dv };
}

// Coalesce only a complete batch. C1's pinned M1 blend entry copies the
// rectangle list and preflights every rectangle's dst write/read and src read
// before calling the Wine multi-rect primitive. Keep the original plans for
// attribution and for the existing cross-call preflight when fusion is unsafe.
function mergeDisjointBlendPlans(plans, ctx) {
  if (plans.length < 2) return null;
  const first = plans[0];
  const rects = [];
  let count = 0;
  for (const plan of plans) {
    if (plan.op !== 3 || !plan.src || plan.dx !== first.dx || plan.dy !== first.dy ||
        plan.rects.length !== plan.numRects || plan.reqBytes.length !== first.reqBytes.length ||
        count + plan.numRects > MAX_KPF1_RECTS) return null;
    // Only num_rects may differ. rects_va is zero in every decoded plan.
    for (let i = 0; i < plan.reqBytes.length; ++i) {
      if (i >= 16 && i < 20) continue;
      if (plan.reqBytes[i] !== first.reqBytes[i]) return null;
    }
    for (const rect of plan.rects) {
      for (const other of rects) {
        if (rect.l < other.r && other.l < rect.r &&
            rect.t < other.b && other.t < rect.b) return null;
      }
      rects.push(rect);
    }
    count += plan.numRects;
  }
  const reqBytes = new Uint8Array(first.reqBytes);
  const dv = new DataView(reqBytes.buffer);
  dv.setUint32(16, count, true);
  const rectsBytes = new Uint8Array(count * 16);
  let offset = 0;
  for (const plan of plans) {
    rectsBytes.set(plan.rectsBytes, offset);
    offset += plan.rectsBytes.length;
  }
  return decodePlan({ reqBytes, rectsBytes, numRects: count }, ctx);
}

// Probe each page with the existing checked MM interface. Read probes discard
// the scalar value; no pixel data is copied into a staging buffer.
function probePlans(ctx, plans) {
  const { kernel, cpu } = ctx;
  let lastSrcRead = -1n, lastDstRead = -1n, lastWrite = -1n;
  function probe(s, x, y, width, access) {
    const writing = access === "write";
    const start = s.base + BigInt(y) * BigInt(s.stride) + BigInt(x) * 4n;
    const end = start + BigInt(width) * 4n;
    for (let page = start >> 12n; page <= (end - 1n) >> 12n; ++page) {
      if (page === (writing ? lastWrite : access === "dst" ? lastDstRead : lastSrcRead)) continue;
      const va = page === (start >> 12n) ? start : page << 12n;
      let status;
      if (writing) {
        status = kernel.kwfex_gva_check_write_v1(cpu, va, 1) >>> 0;
        lastWrite = page;
      } else {
        kernel.kwfex_gva_load_u8_v1(cpu, va);
        status = kernel.kwfex_gva_last_status_v1() >>> 0;
        if (access === "dst") lastDstRead = page;
        else lastSrcRead = page;
      }
      if (status !== 0) throw kernelFault(ctx, "pixel", writing ? 1 : 0);
    }
  }
  for (const plan of plans) {
    for (const { l, t, r, b } of plan.rects) {
      for (let y = t; y < b; ++y) {
        probe(plan.dst, l, y, r - l, "write");
        if (plan.op === 3) probe(plan.dst, l, y, r - l, "dst");
        if (plan.src) probe(plan.src, l + plan.dx, y + plan.dy, r - l, "src");
      }
    }
  }
}

function writeRects(ctx, plan) {
  const length = plan.rectsBytes.byteLength;
  if (length < 1 || length > SCRATCH_BYTES) throw new Error("KDF1_LIVE_SCRATCH_LENGTH");
  const stage = stageView(ctx, length);
  stage.bytes.set(plan.rectsBytes);
  try {
    const status = ctx.kernel.kwfex_gva_copy_to_v1(ctx.cpu, ctx.scratch, length, stage.ptr) >>> 0;
    if (status !== 0) throw kernelFault(ctx, "scratch", 1);
  } finally {
    // The copy may grow linear memory. Reacquire the view before clearing.
    stageView(ctx, length).bytes.fill(0);
  }
  plan.dv.setBigUint64(32, ctx.scratch, true);
}

function preflightScratch(ctx, length) {
  if (length < 1 || length > SCRATCH_BYTES) throw new Error("KDF1_LIVE_SCRATCH_LENGTH");
  const { kernel, cpu, scratch } = ctx;
  const status = kernel.kwfex_gva_check_write_v1(cpu, scratch, length) >>> 0;
  if (status !== 0) throw kernelFault(ctx, "scratch", 1);
  // The driver writes the rectangle list and C1 reads it. Check both rights
  // before any pixel operation, including a possible page crossing.
  const end = scratch + BigInt(length);
  for (let va = scratch; va < end; va = ((va >> 12n) + 1n) << 12n) {
    kernel.kwfex_gva_load_u8_v1(cpu, va);
    if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) throw kernelFault(ctx, "scratch", 0);
  }
}

export function createKdf1LinuxDispatch({ driverBytes, c1Bytes, c1Sha, createMultiOpResidentDispatcher, onEvent,
  localRects = false, capturePlans = false, linkSingle = false, reuseSingle = false }) {
  if (typeof c1Sha !== "string" || !/^[0-9a-f]{64}$/.test(c1Sha)) {
    throw new TypeError("KDF1_LIVE_C1_SHA256_REQUIRED");
  }
  if (typeof createMultiOpResidentDispatcher !== "function" ||
      (onEvent != null && typeof onEvent !== "function")) {
    throw new TypeError("KDF1_LIVE_DEPENDENCY_REQUIRED");
  }
  const log = onEvent ?? null;
  const c1 = createMultiOpResidentDispatcher({
    moduleBytes: c1Bytes, profile: "up64", preferSimd: true, requireWriteProbe: true,
  });
  if (localRects && c1.supportsLocalRects !== true) throw new Error("KDF1_LOCAL_RECTS_UNAVAILABLE");
  let localCommits = 0;
  let capturedCommits = 0;
  let linkedCommits = 0, reusedCommits = 0;
  if (reuseSingle && !linkSingle) throw new Error("KDF1_REUSE_REQUIRES_LINK");
  if (linkSingle && (!capturePlans || !c1.supportsLinkedPixel || !c1.supportsLocalRects))
    throw new Error("KDF1_WASM_LINK_UNAVAILABLE");

  let active = null;
  // One immutable binding only. A kernel's exported layout describes its
  // pointer ABI; a changed export or kernel forces a fresh layout query.
  let lastReaderBinding = null;
  function readerBinding(kernel, memory, cpu) {
    // The stage can change between requests, even with the same kernel.
    const stage = kernel.kwfex_gva_external_stage_v1();
    const layout = kernel.kwfex_inline_layout_value_v1;
    const last = lastReaderBinding;
    const sameLayout = last && last.kernel === kernel && last.layout === layout;
    const pointerBits = sameLayout ? last.pointerBits : Number(kernel.kwfex_inline_layout_value_v1(0));
    if (sameLayout && last.memory === memory && last.cpu === cpu &&
        last.stage === stage && last.pointerBits === pointerBits) return last;
    const reader = createKdf1LinuxReader({
      kernel, memory, cpu, stage, stageCapacity: SCRATCH_BYTES, pointerBits,
    });
    const stagePtr = pointerBits === 32 ? stage >>> 0 : BigInt.asUintN(64, stage);
    return lastReaderBinding = { kernel, memory, cpu, stage, stagePtr, layout, pointerBits, reader };
  }
  // Collect compact KPF1 metadata first. A driver operation can submit several
  // batches; no pixel stores may precede a later batch's fault preflight.
  const bridge = createKdf1DriverBridge({
    captureOnly: capturePlans,
    driverWasmBytes: driverBytes,
    pixelProviderMode: "c1_llvm_auto_fastmem",
    pixelProviderProvenance: `llvm_auto_simd_upstream_primitives_c:sha256:${c1Sha}`,
    kpf1Dispatcher: {
      dispatch(reqBytes, rectsBytes, numRects) {
        if (!active || active.plans.length >= MAX_BATCHES) {
          throw new Error("KDF1_LIVE_BATCH_LIMIT");
        }
        // The bridge supplies owned copies of both metadata spans.
        active.plans.push({ reqBytes, rectsBytes, numRects });
        return 0;
      },
    },
  });

  function canCapture(op, rop) {
    return op === KDF1_OPS.ALPHABLEND || (op === KDF1_OPS.PATBLT && rop === 0x00f00021) ||
      ((op === KDF1_OPS.BITBLT || op === KDF1_OPS.STRETCHBLT) && rop === 0x00cc0020);
  }
  function authorizeLinked(ctx, requestInfo) {
    const { scratch } = ctx;
    // The planner checks guest bounds and exact surface identity before
    // authorizing C1. Its private output never becomes a guest pointer.
    const { dstVa, srcVa, stride, h } = requestInfo;
    const srcStride = requestInfo.srcStride ?? stride, srcHeight = requestInfo.srcHeight ?? h;
    const dstLength = BigInt(stride) * BigInt(h), srcLength = BigInt(srcStride) * BigInt(srcHeight);
    if (stride <= 0 || h <= 0 || srcStride <= 0 || srcHeight <= 0 ||
        intersects(scratch, BigInt(SCRATCH_BYTES), dstVa, dstLength) ||
        (srcVa && intersects(scratch, BigInt(SCRATCH_BYTES), srcVa, srcLength))) {
      throw new InvalidRequest("KDF1_LINK_SURFACE");
    }
    requireClean(ctx);
    ctx.pixelStarted = true;
  }
  function runPixels(bindLinkedPixel) {
    const { kernel, memory, cpu } = active;
    return c1.dispatchC1Kpf1({ kernel, memory, cpu, bindLinkedPixel });
  }
  function authorizeSingle(info, rop) {
    if (!canCapture(info.driverOp, rop)) return false;
    authorizeLinked(active, info);
    active.linkInfo = info;
    return true;
  }
  function finishLinked(ctx, request, requestInfo, result) {
    const { scratch } = ctx;
    const { driverOp } = requestInfo;
    if (result.requiredPageFault) throw kernelFault(ctx, "pixel");
    if (result.status !== 0) throw new Error(`KDF1_LINK_STATUS:${result.status}`);
    ctx.completed = 1;
    ctx.pixelStarted = false;
    linkedCommits++;
    capturedCommits++;
    if (log) {
      const blend = driverOp === KDF1_OPS.ALPHABLEND;
      log("KDF1_LIVE_COMMIT", {
        requestVa: `0x${request.toString(16)}`, requestCount: 1, batches: 1,
        pixelCalls: 1, localRects: true, captured: true, linked: true,
        scratchVa: `0x${scratch.toString(16)}`,
        pixelProvider: "c1_llvm_auto_fastmem", c1Sha256: c1Sha,
        driverOp, dstWidth: requestInfo.w, dstHeight: requestInfo.h,
        constAlpha: blend ? requestInfo.constAlpha : null, alphaFormat: blend ? requestInfo.alphaFormat : null,
        selfCopy: requestInfo.selfCopy === true, sourceOffset: requestInfo.sourceOffset === true,
        ...(requestInfo.sourceGeometry ? { sourceGeometry: true, srcWidth: requestInfo.srcWidth, srcHeight, srcStride } : {}),
        offsetX: requestInfo.offsetX ?? 0, offsetY: requestInfo.offsetY ?? 0,
      });
    }
    return 0n;
  }

  // a3=0 is the original single KDF1. a3=2..256 names that many
  // consecutive 128-byte records at a1; a4/a5 are reserved and must be zero.
  function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
    void op; void resultVa;
    if (wireU64(a0) !== MAGIC) {
      if (log) log("KDF1_LIVE_ERROR", { reason: "magic" });
      return INVALID;
    }
    if (active) throw new Error("KDF1_LIVE_REENTRANT");
    // The Wasm import can widen the u32 fields in the guest envelope to
    // i64. Check the entire value before narrowing, including reserved bits.
    const count = typeof a3 === "bigint" && a3 >= 0n && a3 <= BigInt(MAX_REQUESTS)
      ? Number(a3) : a3;
    if (!Number.isInteger(count) || (count !== 0 && (count < 2 || count > MAX_REQUESTS)) ||
        (a4 !== 0 && a4 !== 0n) || (a5 !== 0 && a5 !== 0n)) {
      if (log) log("KDF1_LIVE_ERROR", { reason: "batch_arguments" });
      return INVALID;
    }
    const requestCount = count === 0 ? 1 : count;
    const request = wireU64(a1), scratch = wireU64(a2);
    const requestBytes = BigInt(requestCount) * BigInt(KDF1_BYTES);
    if (!scratch || scratch + BigInt(SCRATCH_BYTES) > U64_LIMIT ||
        request + requestBytes > U64_LIMIT || intersects(request, requestBytes, scratch, BigInt(SCRATCH_BYTES))) {
      if (log) log("KDF1_LIVE_ERROR", { reason: "scratch_or_request_range" });
      return INVALID;
    }
    const ctx = { kernel, memory, cpu, scratch, plans: [], completed: 0, pixelStarted: false,
      grouped: requestCount > 1 };
    active = ctx;
    try {
      // Never clear a fault owned by an earlier operation.
      requireClean(ctx);
      const binding = readerBinding(kernel, memory, cpu);
      ctx.stage = binding.stagePtr;
      const { reader } = binding;
      let requestInfo;
      const plans = [];
      let captured = false;
      if (!ctx.grouped && !capturePlans) {
        const result = bridge.dispatchGuestVa(request, reader, !!log);
        if (result.requestFault) throw kernelFault(ctx, "request", 0);
        if (result.status !== 0) throw new Error(`KDF1_LIVE_DRIVER_STATUS:${result.status}`);
        requestInfo = result.requestInfo;
        for (const p of ctx.plans) plans.push(decodePlan(p, ctx));
      } else {
        // Snapshot and validate every record before calling the driver.
        const single = reuseSingle && !ctx.grouped;
        const read = single ? reader.readSingle(request) : reader.readRecords(request, requestCount);
        if (read.status !== 0) throw kernelFault(ctx, "request", 0);
        if (single) {
          // Only a declined ROP may take the normal planner below, using the
          // same private bytes. Once pixels start, never dispatch them again.
          const result = bridge.tryDispatchLinked(read.bytes, authorizeSingle, runPixels);
          if (result === undefined) throw new InvalidRequest("KDF1_LIVE_REQUEST_CONTRACT");
          if (result !== null) {
            const status = finishLinked(ctx, request, ctx.linkInfo, result);
            reusedCommits++;
            return status;
          }
          if (ctx.pixelStarted) throw new Error("KDF1_LINK_DECLINE_AFTER_START");
        }
        const snapshots = [], requests = [];
        for (let offset = 0; offset < read.bytes.length; offset += KDF1_BYTES) {
          const record = bridge.preparePacked(read.bytes.subarray(offset, offset + KDF1_BYTES));
          if (!record) throw new InvalidRequest("KDF1_LIVE_REQUEST_CONTRACT");
          snapshots.push(record);
          requests.push(record.info);
        }
        if (ctx.grouped) validateBlendBatch(requests, scratch);
        requestInfo = requests[0];
        // The fixed-size capture is for complete single-plan requests. Select
        // before execution. Complex ROPs and long clips use the normal bridge.
        const rop = capturePlans ? new DataView(read.bytes.buffer, read.bytes.byteOffset, KDF1_BYTES).getUint32(60, true) : 0;
        captured = capturePlans && requestCount <= 2 && canCapture(requestInfo.driverOp, rop);
        if (linkSingle && captured && requestCount === 1) {
          authorizeLinked(ctx, requestInfo);
          return finishLinked(ctx, request, requestInfo, bridge.dispatchLinked(snapshots[0], runPixels));
        }
        if (captured) {
          const status = bridge.capturePacked(snapshots);
          if (status !== 0 || ctx.plans.length !== requestCount) {
            throw new Error(`KDF1_LIVE_CAPTURE_STATUS:${status}`);
          }
          for (let i = 0; i < requestCount; ++i) {
            const plan = decodePlan(ctx.plans[i], ctx);
            if (ctx.grouped) validateBlendPlan(plan, requests[i]);
            plans.push(plan);
          }
        } else for (let i = 0; i < requestCount; ++i) {
          const begin = ctx.plans.length;
          const status = snapshots[i].dispatch();
          if (status !== 0) throw new Error(`KDF1_LIVE_DRIVER_STATUS:${status}`);
          if (ctx.plans.length === begin) throw new Error("KDF1_LIVE_EMPTY_BATCH_PLAN");
          for (let n = begin; n < ctx.plans.length; ++n) {
            const plan = decodePlan(ctx.plans[n], ctx);
            if (ctx.grouped) validateBlendPlan(plan, requests[i]);
            plans.push(plan);
          }
        }
      }
      const merged = ctx.grouped ? mergeDisjointBlendPlans(plans, ctx) : null;
      const pixelPlans = merged ? [merged] : plans;
      // A driver-owned rectangle is metadata, not a pixel address. For a
      // single complete call pass its coordinates directly, without a
      // write to guest scratch followed by a read from the pixel module.
      // Keep the original preflight for split calls and longer clip lists.
      const local = localRects && pixelPlans.length === 1 &&
        pixelPlans[0].numRects <= 2 && pixelPlans[0].numRects === pixelPlans[0].rects.length;
      // A fused call has C1's whole-request preflight, just like a single
      // original KPF1 call. A rejected page can be retried by the guest.
      ctx.atomicC1 = !!merged;
      if (ctx.grouped || plans.length > 1) {
        // A single KPF1 call already checks the entire set of rectangles in
        // Wasm before drawing. Only cross-batch replay needs a host preflight.
        const bytes = pixelPlans.reduce((max, p) => Math.max(max, p.rectsBytes.length), 0);
        if (!local) preflightScratch(ctx, bytes);
        if (!merged) probePlans(ctx, plans);
      }
      for (const plan of pixelPlans) {
        requireClean(ctx);
        if (!local) {
          writeRects(ctx, plan);
          requireClean(ctx);
        }
        ctx.pixelStarted = true;
        const result = c1.dispatchC1Kpf1({ kernel, memory, cpu, reqBytes: plan.reqBytes,
          localRects: local ? plan.rects : undefined });
        if (result.requiredPageFault) throw kernelFault(ctx, "pixel");
        if (result.status !== 0) throw new Error(`KDF1_LIVE_C1_STATUS:${result.status}`);
        ctx.completed++;
        if (local) localCommits++;
        ctx.pixelStarted = false;
      }
      if (captured) capturedCommits++;
      if (log) {
        const { driverOp, constAlpha, alphaFormat } = requestInfo;
        const blend = driverOp === KDF1_OPS.ALPHABLEND;
        log("KDF1_LIVE_COMMIT", {
          requestVa: `0x${request.toString(16)}`, requestCount, batches: plans.length,
          pixelCalls: ctx.completed, localRects: local, captured,
          scratchVa: `0x${scratch.toString(16)}`,
          pixelProvider: "c1_llvm_auto_fastmem", c1Sha256: c1Sha,
          driverOp, pixelOps: plans.map((plan) => plan.op),
          dstWidth: plans[0]?.dst.width ?? null, dstHeight: plans[0]?.dst.height ?? null,
          constAlpha: blend ? constAlpha : null, alphaFormat: blend ? alphaFormat : null,
          selfCopy: requestInfo.selfCopy === true,
          sourceOffset: requestInfo.sourceOffset === true,
          ...(requestInfo.sourceGeometry ? {
            sourceGeometry: true, srcWidth: requestInfo.srcWidth, srcHeight: requestInfo.srcHeight, srcStride: requestInfo.srcStride,
          } : {}),
          offsetX: requestInfo.offsetX ?? 0, offsetY: requestInfo.offsetY ?? 0,
        });
      }
      return 0n;
    } catch (err) {
      if (err instanceof GuestFault) {
        if (log) log("KDF1_LIVE_PF", {
          requestVa: `0x${request.toString(16)}`,
          phase: err.phase, faultVa: `0x${err.va.toString(16)}`,
          access: err.access === 0 ? "read" : "write", mmStatus: err.status,
        });
        // A fused call and an original single call both have C1's whole-call
        // preflight. Separate grouped calls may already have stored pixels
        // when a fault occurs inside a call; never restart those.
        if (ctx.completed === 0 && (!ctx.grouped || !ctx.pixelStarted || ctx.atomicC1)) return FAULT;
        if (log) log("KDF1_LIVE_ERROR", {
          reason: ctx.completed ? "fault_after_commit" : "fault_during_pixel", completed: ctx.completed,
        });
        throw err;
      }
      if (err instanceof InvalidRequest) {
        if (log) log("KDF1_LIVE_ERROR", { reason: String(err), completed: ctx.completed });
        return INVALID;
      }
      if (log) log("KDF1_LIVE_ERROR", { reason: String(err), completed: ctx.completed });
      // A failed C1 call may have stored pixels. Never allow a retry or fallback.
      if (ctx.pixelStarted || ctx.completed !== 0) throw err;
      return INTERNAL;
    } finally {
      active = null;
      ctx.plans.length = 0;
    }
    }
  return { dispatch, localCommitCount: () => localCommits, captureCount: () => capturedCommits,
    linkedCount: () => linkedCommits, reusedCount: () => reusedCommits };
}
