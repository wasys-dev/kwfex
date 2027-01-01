// SPDX-License-Identifier: MIT
// Synchronous KDF1 dispatch for Linux ABI 10 / UP64. The caller owns the
// dedicated 4096-byte guest scratch at a2 and the dispatcher implementation.
import { createKdf1DriverBridge, KDF1_OPS } from "./kdf1_driver_host_bridge.mjs";
import { createKdf1LinuxReader } from "./kdf1_linux_reader.mjs";

const MAGIC = 0x4b444631n;
const U64_LIMIT = 1n << 64n;
const SCRATCH_BYTES = 4096;
const FAULT = 1n; // KWFEX_FT_ERR_GUEST_FAULT in the outer transport.
const INVALID = 2n;
const INTERNAL = 4n;
const MAX_BATCHES = 4096;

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

function stagePointer(ctx) {
  const bits = Number(ctx.kernel.kwfex_inline_layout_value_v1(0));
  const raw = ctx.kernel.kwfex_gva_external_stage_v1();
  if (bits === 32 && typeof raw === "number") return raw >>> 0;
  if (bits === 64 && typeof raw === "bigint") return BigInt.asUintN(64, raw);
  throw new Error("KDF1_LIVE_STAGE_POINTER_WIDTH");
}

function stageView(ctx, length) {
  const ptr = stagePointer(ctx);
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

// Probe each page with the existing checked MM interface. Read probes discard
// the scalar value; no pixel data is copied into a staging buffer.
function probePlans(ctx, plans) {
  const { kernel, cpu } = ctx;
  let lastRead = -1n, lastWrite = -1n;
  function probe(s, x, y, width, writing) {
    const start = s.base + BigInt(y) * BigInt(s.stride) + BigInt(x) * 4n;
    const end = start + BigInt(width) * 4n;
    for (let page = start >> 12n; page <= (end - 1n) >> 12n; ++page) {
      if (page === (writing ? lastWrite : lastRead)) continue;
      const va = page === (start >> 12n) ? start : page << 12n;
      let status;
      if (writing) {
        status = kernel.kwfex_gva_check_write_v1(cpu, va, 1) >>> 0;
        lastWrite = page;
      } else {
        kernel.kwfex_gva_load_u8_v1(cpu, va);
        status = kernel.kwfex_gva_last_status_v1() >>> 0;
        lastRead = page;
      }
      if (status !== 0) throw kernelFault(ctx, "pixel", writing ? 1 : 0);
    }
  }
  for (const plan of plans) {
    for (const { l, t, r, b } of plan.rects) {
      for (let y = t; y < b; ++y) {
        probe(plan.dst, l, y, r - l, true);
        if (plan.src) probe(plan.src, l + plan.dx, y + plan.dy, r - l, false);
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

export function createKdf1LinuxDispatch({ driverBytes, c1Bytes, c1Sha, createMultiOpResidentDispatcher, onEvent }) {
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

  let active = null;
  // Collect compact KPF1 metadata first. A driver operation can submit several
  // batches; no pixel stores may precede a later batch's fault preflight.
  const bridge = createKdf1DriverBridge({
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

  function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
    void op; void a3; void a4; void a5; void resultVa;
    if (wireU64(a0) !== MAGIC) {
      if (log) log("KDF1_LIVE_ERROR", { reason: "magic" });
      return INVALID;
    }
    if (active) throw new Error("KDF1_LIVE_REENTRANT");
    const request = wireU64(a1), scratch = wireU64(a2);
    if (!scratch || scratch + BigInt(SCRATCH_BYTES) > U64_LIMIT ||
        request + 128n > U64_LIMIT || intersects(request, 128n, scratch, BigInt(SCRATCH_BYTES))) {
      if (log) log("KDF1_LIVE_ERROR", { reason: "scratch_or_request_range" });
      return INVALID;
    }
    const ctx = { kernel, memory, cpu, scratch, plans: [], completed: 0, pixelStarted: false };
    active = ctx;
    try {
      // Never clear a fault owned by an earlier operation.
      requireClean(ctx);
      const pointerBits = Number(kernel.kwfex_inline_layout_value_v1(0));
      const reader = createKdf1LinuxReader({
        kernel, memory, cpu, stage: kernel.kwfex_gva_external_stage_v1(),
        stageCapacity: SCRATCH_BYTES, pointerBits,
      });
      const result = bridge.dispatchGuestVa(request, reader, !!log);
      if (result.requestFault) throw kernelFault(ctx, "request", 0);
      if (result.status !== 0) throw new Error(`KDF1_LIVE_DRIVER_STATUS:${result.status}`);

      const plans = ctx.plans.map((plan) => decodePlan(plan, ctx));
      if (plans.length > 1) {
        // A single KPF1 call already checks the entire set of rectangles in
        // Wasm before drawing. Only cross-batch replay needs a host preflight.
        const bytes = plans.reduce((max, p) => Math.max(max, p.rectsBytes.length), 0);
        const status = kernel.kwfex_gva_check_write_v1(cpu, scratch, bytes) >>> 0;
        if (status !== 0) throw kernelFault(ctx, "scratch", 1);
        probePlans(ctx, plans);
      }
      for (const plan of plans) {
        requireClean(ctx);
        writeRects(ctx, plan);
        requireClean(ctx);
        ctx.pixelStarted = true;
        const result = c1.dispatchC1Kpf1({ kernel, memory, cpu, reqBytes: plan.reqBytes });
        if (result.requiredPageFault) throw kernelFault(ctx, "pixel");
        if (result.status !== 0) throw new Error(`KDF1_LIVE_C1_STATUS:${result.status}`);
        ctx.completed++;
        ctx.pixelStarted = false;
      }
      if (log) {
        const { driverOp, constAlpha, alphaFormat } = result.requestInfo;
        const blend = driverOp === KDF1_OPS.ALPHABLEND;
        log("KDF1_LIVE_COMMIT", {
          requestVa: `0x${request.toString(16)}`, batches: ctx.completed,
          scratchVa: `0x${scratch.toString(16)}`,
          pixelProvider: "c1_llvm_auto_fastmem", c1Sha256: c1Sha,
          driverOp, pixelOps: plans.map((plan) => plan.op),
          dstWidth: plans[0]?.dst.width ?? null, dstHeight: plans[0]?.dst.height ?? null,
          constAlpha: blend ? constAlpha : null, alphaFormat: blend ? alphaFormat : null,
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
        // A fault after a completed batch cannot safely restart the whole KDF1
        // operation. Escape the Wasm call instead of returning to the kernel.
        if (ctx.completed === 0) return FAULT;
        if (log) log("KDF1_LIVE_ERROR", { reason: "fault_after_commit", completed: ctx.completed });
        throw err;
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
  return { dispatch };
}
