// SPDX-License-Identifier: MIT
/*
 * Staged single-resident-instance multi-op dispatcher + `e_auto_simd` slot
 * for Wine 11.0 ABI 10 UP64 live validation (HOLD push until CI 52957815752
 * completes and H3 #111 / C1 #116 publish exact multi-op & auto-SIMD IDs!).
 *
 * Key design:
 *   - Routes blend_8888, blend_32, solid_32, copy_rect_32, rop_xor_32,
 *     stretch_up_32, shrink_dn_32, conv_555_8888, conv_565_8888,
 *     conv_8888_24, conv_8888_565 through ONE resident WebAssembly.Instance.
 *   - Tracks per-op calls, wasmMs, inlineReadHits, inlineWriteHits, AND
 *     page_slice_hits (idx 8) / page_slice_misses (idx 9) from Z3 18325563472!
 *   - Never claims liveWineModeDAccepted without observed inline/page-slice hits.
 *   - Includes `e_auto_simd` slot ready for `wine-auto-hoist-simd-mode-d-up64-c2.wasm`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  DTLB_ENTRIES,
  KWFEX_WINE_BLEND_ERR_GUEST_FAULT,
  KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED,
  KWFEX_WINE_BLEND_OK,
  PAGE_SHIFT,
  attestC2V11Module,
  readC2Layout,
  u64,
} from "./abi10_inline_d_bridge.mjs";

export const KWFEX_WINE_C2_MULTIOP_MAGIC_A0 = 0x574d4f504e4c424dn;

export const MULTIOP_EXPORTS = Object.freeze({
  1: { name: "blend_8888", primary: "kwfex_z3e_blend_8888", fallback: null },
  2: { name: "blend_32", primary: "kwfex_z3e_blend_32", fallback: null },
  3: { name: "solid_32", primary: "kwfex_z3e_solid_32", fallback: null },
  4: { name: "copy_rect_32", primary: "kwfex_z3e_copy_rect_32", fallback: "kwfex_z3e_copy_rect_32_memmove" },
  5: { name: "rop_xor_32", primary: "kwfex_z3e_rop_xor_32", fallback: null },
  6: { name: "stretch_blit_32", primary: "kwfex_z3e_stretch_blit_32", fallback: "kwfex_z3e_stretch_32" },
  7: { name: "solid_rects_32", primary: "kwfex_z3e_solid_rects_32", fallback: null },
  8: { name: "conv_555_8888", primary: "kwfex_z3e_convert_555_to_8888", fallback: null },
  9: { name: "conv_565_8888", primary: "kwfex_z3e_convert_565_to_8888", fallback: null },
  10: { name: "conv_24_8888", primary: "kwfex_z3e_convert_24_to_8888", fallback: null },
  11: { name: "conv_8888_24", primary: "kwfex_z3e_convert_8888_to_24", fallback: null },
  12: { name: "conv_8888_565", primary: "kwfex_z3e_convert_8888_to_565", fallback: null },
  13: { name: "rop_or_32", primary: "kwfex_z3e_rop_or_32", fallback: null },
  14: { name: "rop_and_32", primary: "kwfex_z3e_rop_and_32", fallback: null },
  15: { name: "rop_not_32", primary: "kwfex_z3e_rop_not_32", fallback: null },
  16: { name: "draw_subpixel_glyph_8888", primary: "kwfex_z3e_draw_subpixel_glyph_8888", fallback: null },
  17: { name: "draw_gray_glyph_8888", primary: "kwfex_z3e_draw_gray_glyph_8888", fallback: null },
  18: { name: "copy_rect_32_memmove", primary: "kwfex_z3e_copy_rect_32_memmove", fallback: null },
  19: { name: "preflight_rect_rw", primary: "kwfex_z3e_preflight_rect_rw", fallback: null },
  20: { name: "preflight_rect_write", primary: "kwfex_z3e_preflight_rect_write", fallback: null },
  21: { name: "preflight_rect_read", primary: "kwfex_z3e_preflight_rect_read", fallback: null },
  22: { name: "preflight_rect_rw3", primary: "kwfex_z3e_preflight_rect_rw3", fallback: null },
  23: { name: "gradient_rect_32", primary: "kwfex_z3e_gradient_rect_32", fallback: null },
  24: { name: "blend_555", primary: "kwfex_z3e_blend_555", fallback: null },
  25: { name: "blend_565", primary: "kwfex_z3e_blend_565", fallback: null },
  26: { name: "blend_stretch_8888", primary: "kwfex_z3e_blend_stretch_8888", fallback: null },
  27: { name: "transparent_blit_32", primary: "kwfex_z3e_transparent_blit_32", fallback: null },
  28: { name: "gradient_triangle_32", primary: "kwfex_z3e_dibdrv_dispatch_batch_v2", fallback: null },
  29: { name: "patblt_invert_32", primary: "kwfex_z3e_dibdrv_dispatch_batch_v2", fallback: null },
  30: { name: "transparent_stretch_32", primary: "kwfex_z3e_dibdrv_dispatch_batch_v2", fallback: null },
  31: { name: "blend_24", primary: "kwfex_z3e_dibdrv_dispatch_batch_v2", fallback: null },
  32: { name: "blend_stretch_32", primary: "kwfex_z3e_blend_stretch_32", fallback: null },
  33: { name: "patblt_patinvert_32", primary: "kwfex_z3e_dibdrv_dispatch_batch_v2", fallback: null },
  34: { name: "patblt_blackness_32", primary: "kwfex_z3e_dibdrv_dispatch_batch_v2", fallback: null },
  35: { name: "patblt_whiteness_32", primary: "kwfex_z3e_dibdrv_dispatch_batch_v2", fallback: null },
  36: { name: "solid_16", primary: "kwfex_z3e_solid_16", fallback: null },
  37: { name: "copy_rect_24", primary: "kwfex_z3e_copy_rect_24", fallback: null },
  38: { name: "dib_zc_dispatch_req", primary: "kwfex_dib_zc_dispatch_req", fallback: null },
  39: { name: "c1_m1_dispatch_v1", primary: "kwfex_wine_dib_prim_dispatch_v1", fallback: null },
});

/* Ready-to-wire arm slot for C1 #116's 2-stage auto-hoist + auto-SIMD artifact */
export const STAGED_ARM_SLOTS = Object.freeze({
  e_auto_simd: {
    fileTemplate: (profile) => `wine-auto-hoist-simd-mode-d-${profile}-c2.wasm`,
    mode: "e_auto",
    note: "Awaits C1 #116 post-hoist loop-vectorize + loop-idiom artifact ID",
  },
  multi_z3e_v128: {
    fileTemplate: (profile) => `kwfex_wine_dib_multi_z3e_v128_${profile}_c2.wasm`,
    mode: "multi_z3e",
    note: "Awaits H3 #111 unified multi-op artifact ID pinned to Z3 18325563472",
  },
});

export function createMultiOpResidentDispatcher({
  moduleBytes,
  profile = "up64",
  preferSimd = true,
  requireWriteProbe = false,
}) {
  assert.ok(profile === "up32" || profile === "up64", `invalid profile: ${profile}`);
  const bytes = moduleBytes instanceof Uint8Array ? moduleBytes : new Uint8Array(moduleBytes);
  const moduleSha256 = createHash("sha256").update(bytes).digest("hex");
  const wasmModule = new WebAssembly.Module(bytes);
  const supportsLocalRects = WebAssembly.Module.exports(wasmModule).some(
    (entry) => entry.kind === "function" && entry.name === "kwfex_wine_dib_prim_local_v1",
  );
  const staticAttestation = attestC2V11Module(bytes, { profile, requireModeD: true });
  // C1's no-store preflight must resolve write permission on a cold write TLB.
  // The legacy read probe cannot resolve COW and deliberately returns -5.
  if (requireWriteProbe) {
    assert.ok(staticAttestation.hasCheckWriteImport,
      "C1 live dispatch requires the write-probed Mode D ABI");
  }

  let cachedInst = null;
  let cachedMemory = null;
  let cachedExports = null;
  let cachedLayoutKernel = null;
  let cachedLayoutMemBuf = null;
  let cachedLayoutByteLen = -1;
  let cachedStatsLen = 0;
  let cachedCanBind = false;
  let cachedHasResetFault = false;
  let cachedHasResetStats = false;
  let cachedHasStats = false;
  let cachedResolved = [];
  let currentActive = null;
  let inFlight = false;
  let residentCreates = 0;
  let residentReuses = 0;
  let layoutChecksPerformed = 0;
  let layoutChecksCached = 0;
  let hostDispatchCalls = 0;
  let writeProbeCalls = 0;
  let pageSliceStatsSupported = false;
  const perOp = {};
  const perOpArr = [];

  function opStats(opId) {
    let st = perOpArr[opId];
    if (!st) {
      const meta = MULTIOP_EXPORTS[opId];
      const key = meta ? meta.name : `op_${opId}`;
      st = perOp[key];
      if (!st) {
        st = {
          calls: 0,
          commits: 0,
          wasmMs: 0,
          inlineReadHits: 0n,
          inlineWriteHits: 0n,
          pageSliceHits: 0n,
          pageSliceMisses: 0n,
          guestAccessImports: 0,
        };
        perOp[key] = st;
      }
      perOpArr[opId] = st;
    }
    return st;
  }

  function checkBinding(active) {
    if ((active.kernel.kwfex_inline_binding_allowed_v1(active.cpu) >>> 0) !== 1) return null;
    const rBase = u64(active.kernel.kwfex_inline_tlb_read_base_v1(active.cpu));
    const wBase = u64(active.kernel.kwfex_inline_tlb_write_base_v1(active.cpu));
    const byteLen = BigInt(active.memory.buffer.byteLength);
    const tlbBytes = DTLB_ENTRIES * 16n;
    if (rBase === 0n || wBase === 0n || rBase === wBase || (rBase & 7n) !== 0n || (wBase & 7n) !== 0n) return null;
    if (rBase + tlbBytes > byteLen || wBase + tlbBytes > byteLen) return null;
    const isShared = typeof SharedArrayBuffer !== "undefined" && active.memory.buffer instanceof SharedArrayBuffer;
    return isShared === staticAttestation.backingShared ? { rBase, wBase } : null;
  }

  function validateBinding(active) {
    return checkBinding(active) !== null;
  }

  function getInstance(active) {
    if (cachedInst && cachedMemory === active.memory) {
      residentReuses++;
      return cachedInst;
    }
    residentCreates++;
    const guestva = {
      load_u8: (va) => currentActive.kernel.kwfex_gva_load_u8_v1(currentActive.cpu, u64(va)),
      load_u16: (va) => currentActive.kernel.kwfex_gva_load_u16_v1(currentActive.cpu, u64(va)),
      load_u32: (va) => currentActive.kernel.kwfex_gva_load_u32_v1(currentActive.cpu, u64(va)),
      load_u64: (va) => u64(currentActive.kernel.kwfex_gva_load_u64_v1(currentActive.cpu, u64(va))),
      store_u8: (va, v) => currentActive.kernel.kwfex_gva_store_u8_v1(currentActive.cpu, u64(va), v >>> 0),
      store_u16: (va, v) => currentActive.kernel.kwfex_gva_store_u16_v1(currentActive.cpu, u64(va), v >>> 0),
      store_u32: (va, v) => currentActive.kernel.kwfex_gva_store_u32_v1(currentActive.cpu, u64(va), v >>> 0),
      store_u64: (va, v) => currentActive.kernel.kwfex_gva_store_u64_v1(currentActive.cpu, u64(va), u64(v)),
      last_status: () => currentActive.kernel.kwfex_gva_last_status_v1(),
      tlb_r_base: () => u64(currentActive.kernel.kwfex_inline_tlb_read_base_v1(currentActive.cpu)),
      tlb_w_base: () => u64(currentActive.kernel.kwfex_inline_tlb_write_base_v1(currentActive.cpu)),
      tlb_valid: () => (validateBinding(currentActive) ? 1 : 0),
    };
    if (staticAttestation.hasCheckWriteImport) {
      guestva.check_write = (va) => {
        writeProbeCalls++;
        return currentActive.kernel.kwfex_gva_check_write_v1(currentActive.cpu, u64(va), 1);
      };
    }
    const inst = new WebAssembly.Instance(wasmModule, {
      kwfex_guestva: guestva,
      kwfex_guestva_backing: { mem: active.memory },
    });
    const info = inst.exports.kwfex_inline_layout_info;
    assert.equal(info(3), PAGE_SHIFT, "page shift mismatch");
    assert.equal(info(4), Number(DTLB_ENTRIES), "DTLB entries mismatch");
    cachedInst = inst;
    cachedMemory = active.memory;
    cachedExports = inst.exports;
    cachedCanBind =
      typeof cachedExports.kwfex_inline_bind_tlb === "function" &&
      typeof cachedExports.kwfex_inline_unbind_tlb === "function";
    cachedHasResetFault = typeof cachedExports.kwfex_guestva_reset_fault === "function";
    cachedHasResetStats = typeof cachedExports.kwfex_inline_reset_stats === "function";
    cachedHasStats = typeof cachedExports.kwfex_inline_stats === "function";
    cachedStatsLen = typeof cachedExports.kwfex_inline_layout_info === "function"
      ? Number(cachedExports.kwfex_inline_layout_info(11) | 0)
      : 0;
    if (cachedStatsLen >= 10) pageSliceStatsSupported = true;
    cachedResolved = [];
    for (const [idStr, spec] of Object.entries(MULTIOP_EXPORTS)) {
      const id = Number(idStr);
      if (preferSimd && typeof cachedExports[spec.primary] === "function") cachedResolved[id] = cachedExports[spec.primary];
      else if (spec.fallback && typeof cachedExports[spec.fallback] === "function") cachedResolved[id] = cachedExports[spec.fallback];
      else if (typeof cachedExports[spec.primary] === "function") cachedResolved[id] = cachedExports[spec.primary];
      else cachedResolved[id] = null;
    }
    return inst;
  }

  function resolveExport(ex, opId) {
    if (ex === cachedExports && cachedResolved[opId] !== undefined) return cachedResolved[opId];
    const spec = MULTIOP_EXPORTS[opId];
    if (!spec) return null;
    if (preferSimd && typeof ex[spec.primary] === "function") return ex[spec.primary];
    if (spec.fallback && typeof ex[spec.fallback] === "function") return ex[spec.fallback];
    if (typeof ex[spec.primary] === "function") return ex[spec.primary];
    return null;
  }

  // Reuse the values already read for per-op statistics. Copy buckets are
  // allocated once per size by the caller, never per dispatch.
  function addInlineCopyStats(c, rh, wh, ph, pm) {
    c.inlineReadHits += rh; c.inlineWriteHits += wh;
    c.pageSliceHits += ph; c.pageSliceMisses += pm;
  }

  function collectInlineStats(ex, st, bucket) {
    if (!cachedHasStats) return;
    const rh = u64(ex.kwfex_inline_stats(0)), wh = u64(ex.kwfex_inline_stats(1));
    st.inlineReadHits += rh; st.inlineWriteHits += wh;
    const ph = u64(ex.kwfex_inline_stats(8)), pm = u64(ex.kwfex_inline_stats(9));
    if (cachedStatsLen >= 10 || ph > 0n || pm > 0n) {
      pageSliceStatsSupported = true;
      st.pageSliceHits += ph; st.pageSliceMisses += pm;
      if (bucket) {
        addInlineCopyStats(bucket.counters, rh, wh, ph, pm);
      }
    } else if (bucket) {
      addInlineCopyStats(bucket.counters, rh, wh, 0n, 0n);
    }
  }

  function addCopyDispatch(c, hasStats, hasRaw, probes, rc, wc, rb, wb, success) {
    c.dispatchCalls++;
    if (!hasStats || !pageSliceStatsSupported || !hasRaw) c.dispatchesWithoutStats++;
    c.writePermissionProbes += probes;
    if (!hasRaw) return;
    c.rawReadCalls += rc; c.rawWriteCallsIncludingProbes += wc;
    c.rawReadBytes += rb; c.rawWriteBytes += wb;
    if (success && wc >= probes) {
      c.successfulRawStoreCalls += wc - probes;
      c.successfulRawStoreBytes += wb;
    }
  }

  function finishCopyDispatch(bucket, kernel, probeStart, success, hasStats) {
    if (!bucket) return;
    const hasRaw = typeof kernel.kwfex_gva_read_calls_v1 === "function" &&
      typeof kernel.kwfex_gva_write_calls_v1 === "function" &&
      typeof kernel.kwfex_gva_read_bytes_v1 === "function" && typeof kernel.kwfex_gva_write_bytes_v1 === "function";
    const probes = BigInt(writeProbeCalls - probeStart);
    const rc = hasRaw ? u64(kernel.kwfex_gva_read_calls_v1()) : 0n;
    const wc = hasRaw ? u64(kernel.kwfex_gva_write_calls_v1()) : 0n;
    const rb = hasRaw ? u64(kernel.kwfex_gva_read_bytes_v1()) : 0n;
    const wb = hasRaw ? u64(kernel.kwfex_gva_write_bytes_v1()) : 0n;
    addCopyDispatch(bucket.counters, hasStats, hasRaw, probes, rc, wc, rb, wb, success);
  }

  function dispatchOp({ kernel, memory, cpu, opId, args }, copyBucket = null) {
    assert.equal(inFlight, false, "reentrant multi-op dispatch forbidden");
    inFlight = true;
    currentActive = { kernel, memory, cpu };
    hostDispatchCalls++;
    const st = opStats(opId);
    st.calls++;
    const probeStart = copyBucket ? writeProbeCalls : 0;
    try {
      const curMemBuf = memory.buffer;
      const curByteLen = curMemBuf.byteLength;
      if (kernel !== cachedLayoutKernel || curMemBuf !== cachedLayoutMemBuf || curByteLen !== cachedLayoutByteLen) {
        readC2Layout(kernel, memory, profile);
        cachedLayoutKernel = kernel;
        cachedLayoutMemBuf = curMemBuf;
        cachedLayoutByteLen = curByteLen;
        layoutChecksPerformed++;
      } else {
        layoutChecksCached++;
      }
      kernel.kwfex_gva_reset_v1(cpu);
      getInstance(currentActive);
      const ex = cachedExports;
      const fn = cachedResolved[opId];
      if (!fn) {
        finishCopyDispatch(copyBucket, kernel, probeStart, false, false);
        return { status: KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED, requiredPageFault: false };
      }
      if (cachedHasResetFault) ex.kwfex_guestva_reset_fault();
      if (cachedHasResetStats) ex.kwfex_inline_reset_stats();

      const t0 = performance.now();
      let rc;
      try {
        if (cachedCanBind) {
          const bind = checkBinding(currentActive);
          if (bind !== null) {
            ex.kwfex_inline_bind_tlb(bind.rBase, bind.wBase, 1);
          } else {
            ex.kwfex_inline_bind_tlb(0n, 0n, 0);
          }
        }
        rc = fn(...args) | 0;
      } finally {
        if (cachedCanBind) ex.kwfex_inline_unbind_tlb();
        st.wasmMs += performance.now() - t0;
      }

      collectInlineStats(ex, st, copyBucket);
      const requiredPageFault = (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
      finishCopyDispatch(copyBucket, kernel, probeStart, !requiredPageFault && rc === KWFEX_WINE_BLEND_OK, cachedHasStats);
      if (requiredPageFault) {
        return { status: KWFEX_WINE_BLEND_ERR_GUEST_FAULT, requiredPageFault: true };
      }
      if (rc === KWFEX_WINE_BLEND_OK) st.commits++;
      return { status: rc, requiredPageFault: false };
    } finally {
      currentActive = null;
      inFlight = false;
    }
  }

  let cachedPrivBuf = null;
  let cachedPrivU8 = null;
  let cachedPrivDv = null;

  function dispatchC1Kpf1({ kernel, memory, cpu, reqBytes, localRects, stagedRects, bindLinkedPixel,
    reqPtr = 4096n, statusPtr = 4304n }, copyBucket = null) {
    assert.equal(inFlight, false, "reentrant multi-op dispatch forbidden");
    inFlight = true;
    try {
      let localArgs = null;
      let stagedCount = 0;
      let r0l = 0, r0t = 0, r0r = 0, r0b = 0, r1l = 0, r1t = 0, r1r = 0, r1b = 0;
      if (bindLinkedPixel !== undefined && (typeof bindLinkedPixel !== "function" || !supportsLocalRects ||
          reqBytes !== undefined || localRects !== undefined || stagedRects !== undefined ||
          reqPtr !== 4096n || statusPtr !== 4304n)) {
        throw new TypeError("C1_LINK_CONTRACT");
      }
      if (stagedRects !== undefined) {
        if (!supportsLocalRects) throw new Error("C1_LOCAL_RECTS_UNSUPPORTED");
        if (localRects !== undefined || !(reqBytes instanceof Uint8Array) || reqBytes.byteLength !== 192 ||
            !(stagedRects instanceof DataView) || (stagedRects.byteLength !== 16 && stagedRects.byteLength !== 32)) {
          throw new TypeError("C1_STAGED_RECTS_CONTRACT");
        }
        stagedCount = stagedRects.byteLength / 16;
        const headerCount = (reqBytes[16] | reqBytes[17] << 8 | reqBytes[18] << 16 | reqBytes[19] << 24) >>> 0;
        const rectsPtr = reqBytes[32] | reqBytes[33] | reqBytes[34] | reqBytes[35] |
          reqBytes[36] | reqBytes[37] | reqBytes[38] | reqBytes[39];
        if (headerCount !== stagedCount || rectsPtr === 0) throw new TypeError("C1_STAGED_RECTS_HEADER");
        // Snapshot the checked guest copy before entering the kernel or Wasm.
        r0l = stagedRects.getInt32(0, true);
        r0t = stagedRects.getInt32(4, true);
        r0r = stagedRects.getInt32(8, true);
        r0b = stagedRects.getInt32(12, true);
        if (stagedCount === 2) {
          r1l = stagedRects.getInt32(16, true);
          r1t = stagedRects.getInt32(20, true);
          r1r = stagedRects.getInt32(24, true);
          r1b = stagedRects.getInt32(28, true);
        }
      }
      if (localRects !== undefined) {
        if (!supportsLocalRects) throw new Error("C1_LOCAL_RECTS_UNSUPPORTED");
        if (!(reqBytes instanceof Uint8Array) || reqBytes.byteLength !== 192 || !Array.isArray(localRects)) {
          throw new TypeError("C1_LOCAL_RECTS_CONTRACT");
        }
        const count = localRects.length;
        if (count !== 1 && count !== 2) throw new TypeError("C1_LOCAL_RECTS_CONTRACT");
        // Check the exact private header that will be passed to Wasm.
        reqBytes = new Uint8Array(reqBytes);
        const header = new DataView(reqBytes.buffer, reqBytes.byteOffset, reqBytes.byteLength);
        if (header.getUint32(16, true) !== count || header.getBigUint64(32, true) !== 0n) {
          throw new TypeError("C1_LOCAL_RECTS_HEADER");
        }
        localArgs = new Array(8).fill(0);
        for (let i = 0; i < count; ++i) {
          const rect = localRects[i];
          if (!rect || typeof rect !== "object") throw new TypeError("C1_LOCAL_RECTS_COORDINATE");
          const coords = [rect.l, rect.t, rect.r, rect.b];
          for (let j = 0; j < 4; ++j) {
            const value = coords[j];
            if (!Number.isInteger(value) || value < -0x80000000 || value > 0x7fffffff) {
              throw new TypeError("C1_LOCAL_RECTS_COORDINATE");
            }
            localArgs[i * 4 + j] = value;
          }
        }
      }
      currentActive = { kernel, memory, cpu };
      hostDispatchCalls++;
      const st = opStats(39);
      st.calls++;
      const probeStart = copyBucket ? writeProbeCalls : 0;
      const curMemBuf = memory.buffer;
      const curByteLen = curMemBuf.byteLength;
      if (kernel !== cachedLayoutKernel || curMemBuf !== cachedLayoutMemBuf || curByteLen !== cachedLayoutByteLen) {
        readC2Layout(kernel, memory, profile);
        cachedLayoutKernel = kernel;
        cachedLayoutMemBuf = curMemBuf;
        cachedLayoutByteLen = curByteLen;
        layoutChecksPerformed++;
      } else {
        layoutChecksCached++;
      }
      kernel.kwfex_gva_reset_v1(cpu);
      getInstance(currentActive);
      const ex = cachedExports;
      const fn = bindLinkedPixel ? bindLinkedPixel(ex) :
        (localArgs || stagedCount) ? ex.kwfex_wine_dib_prim_local_v1 : cachedResolved[39];
      if ((localArgs || stagedCount) && typeof fn !== "function") throw new Error("C1_LOCAL_RECTS_EXPORT_MISSING");
      if (stagedCount && !(ex.memory instanceof WebAssembly.Memory)) throw new Error("C1_STAGED_RECTS_MEMORY_MISSING");
      if (!fn || !(ex.memory instanceof WebAssembly.Memory)) {
        finishCopyDispatch(copyBucket, kernel, probeStart, false, false);
        return { status: KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED, requiredPageFault: false, returned: -1 };
      }
      assert.equal(typeof ex.kwfex_guestva_fault_code, "function",
        "C1 live dispatch requires the Wasm GuestVA fault signal");
      if (ex.memory.buffer !== cachedPrivBuf) {
        cachedPrivBuf = ex.memory.buffer;
        cachedPrivU8 = new Uint8Array(cachedPrivBuf);
        cachedPrivDv = new DataView(cachedPrivBuf);
      }
      const reqOff = Number(reqPtr);
      const statusOff = Number(statusPtr);
      if (!bindLinkedPixel) cachedPrivU8.set(reqBytes, reqOff);
      if (stagedCount) {
        // Validate the copied header too; only the private copy loses the guest pointer.
        if (cachedPrivDv.getUint32(reqOff + 16, true) !== stagedCount ||
            cachedPrivDv.getBigUint64(reqOff + 32, true) === 0n) throw new TypeError("C1_STAGED_RECTS_HEADER");
        cachedPrivDv.setBigUint64(reqOff + 32, 0n, true);
      }
      cachedPrivDv.setInt32(statusOff, 0x7fffffff, true);
      if (cachedHasResetFault) ex.kwfex_guestva_reset_fault();
      if (cachedHasResetStats) ex.kwfex_inline_reset_stats();

      const t0 = performance.now();
      let returned;
      try {
        if (cachedCanBind) {
          const bind = checkBinding(currentActive);
          if (bind !== null) ex.kwfex_inline_bind_tlb(bind.rBase, bind.wBase, 1);
          else ex.kwfex_inline_bind_tlb(0n, 0n, 0);
        }
        returned = stagedCount ? fn(reqPtr, statusPtr, r0l, r0t, r0r, r0b, r1l, r1t, r1r, r1b) | 0 :
          localArgs ? fn(reqPtr, statusPtr, ...localArgs) | 0 : fn(reqPtr, statusPtr) | 0;
      } finally {
        if (cachedCanBind) ex.kwfex_inline_unbind_tlb();
        st.wasmMs += performance.now() - t0;
      }
      let status = cachedPrivDv.getInt32(statusOff, true);
      // An inline access can fail after the C entry has written its status.
      // Never report that call as a commit, or retry it after possible stores.
      const wasmFault = ex.kwfex_guestva_fault_code() >>> 0;
      if (wasmFault !== 0) status = -wasmFault;
      if (returned !== 0 && status === KWFEX_WINE_BLEND_OK) status = -1;
      collectInlineStats(ex, st, copyBucket);
      const requiredPageFault = (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1;
      finishCopyDispatch(copyBucket, kernel, probeStart, !requiredPageFault && status === KWFEX_WINE_BLEND_OK, cachedHasStats);
      if (requiredPageFault) {
        return { status: KWFEX_WINE_BLEND_ERR_GUEST_FAULT, requiredPageFault: true, returned };
      }
      let guardReason = null;
      if (!bindLinkedPixel && !localArgs && !stagedCount && (status === 1 || status === 2) && typeof ex.kwfex_c1_m1_dispatch_guard_v1 === "function") {
        guardReason = ex.kwfex_c1_m1_dispatch_guard_v1(reqPtr) | 0;
      }
      if (status === KWFEX_WINE_BLEND_OK) st.commits++;
      return { status, requiredPageFault: false, returned, guardReason };
    } finally {
      currentActive = null;
      inFlight = false;
    }
  }

  // Per-call diagnostics should not serialize every unrelated operator.
  // Keep the counters as BigInts until the end of the measurement window.
  function sampleOp(key) {
    const op = perOp[key];
    return {
      calls: op?.calls ?? 0,
      inlineReadHits: op?.inlineReadHits ?? 0n,
      inlineWriteHits: op?.inlineWriteHits ?? 0n,
      pageSliceHits: pageSliceStatsSupported ? (op?.pageSliceHits ?? 0n) : null,
      pageSliceMisses: pageSliceStatsSupported ? (op?.pageSliceMisses ?? 0n) : null,
      writeProbeCalls,
    };
  }

  function getStats() {
    const ops = {};
    let totalInlineHits = 0n;
    let totalPageSliceHits = 0n;
    for (const [k, v] of Object.entries(perOp)) {
      totalInlineHits += v.inlineReadHits + v.inlineWriteHits;
      totalPageSliceHits += v.pageSliceHits;
      ops[k] = {
        calls: v.calls,
        commits: v.commits,
        wasmMs: Number(v.wasmMs.toFixed(4)),
        inlineReadHits: v.inlineReadHits.toString(),
        inlineWriteHits: v.inlineWriteHits.toString(),
        pageSliceHits: pageSliceStatsSupported ? v.pageSliceHits.toString() : null,
        pageSliceMisses: pageSliceStatsSupported ? v.pageSliceMisses.toString() : null,
      };
    }
    return {
      schema: "z2.abi10.multiop_resident.stats.v1",
      policy: "WINE-METRICS-1231-1918",
      moduleSha256,
      profile,
      residentInstanceCreates: residentCreates,
      residentInstanceReuses: residentReuses,
      hostOverhead: {
        hostDispatchCalls,
        writeProbeCalls,
        layoutChecksPerformed,
        layoutChecksCached,
      },
      pageSliceStatsStatus: pageSliceStatsSupported ? "observed" : "unsupported_in_pinned_module",
      liveWineModeDAccepted: totalInlineHits > 0n || totalPageSliceHits > 0n,
      perOp: ops,
    };
  }

  function resetStats() {
    residentCreates = 0;
    residentReuses = 0;
    layoutChecksPerformed = 0;
    layoutChecksCached = 0;
    hostDispatchCalls = 0;
    writeProbeCalls = 0;
    for (const k of Object.keys(perOp)) delete perOp[k];
    perOpArr.length = 0;
  }

  return { staticAttestation, supportsLocalRects, supportsLinkedPixel: supportsLocalRects,
    dispatchOp, dispatchC1Kpf1, getStats, resetStats, sampleOp };
}
