// SPDX-License-Identifier: MIT
import { KDF1_BYTES } from "./kdf1_driver_host_bridge.mjs";

// kwfex_gva_* keeps status and fault information in kernel globals. Do not
// overlap reads through different adapters for the same kernel exports object.
const activeKernels = new WeakSet();
const LAST_REQUEST_OFFSET = 0xffffffffffffffffn - BigInt(KDF1_BYTES - 1);
const REQUEST_BYTES = BigInt(KDF1_BYTES);

function u32(value) {
  if (typeof value !== "number" || !Number.isInteger(value) ||
      value < -0x80000000 || value > 0xffffffff) {
    throw new TypeError("KDF1_LINUX_I32");
  }
  return value >>> 0;
}

function hostPointer(value, bits) {
  if (bits === 32) return BigInt(u32(value));
  if (typeof value !== "bigint" || value < -0x8000000000000000n ||
      value > 0xffffffffffffffffn) {
    throw new TypeError("KDF1_LINUX_POINTER");
  }
  return BigInt.asUintN(64, value);
}

function readError(code, mmStatus, details = {}) {
  return Object.assign(new Error(code), {
    mmStatus, retryable: false, ...details,
  });
}

/**
 * Make a synchronous reader for dispatchGuestVa. kernel is the active kernel
 * exports object; cpu and stage are pointers of its host pointer width
 * (number for 32-bit, bigint for 64-bit). pointerBits is the kernel
 * adapter's pointer width, which can differ from its backing-memory width.
 * guestVa is always a u64 bigint.
 *
 * The caller owns the active kernel/memory/cpu binding, the exclusive private
 * stage allocation and its capacity, and authorization to read guest memory.
 * The caller also resolves real page faults and resets the kernel's sticky
 * GuestVA status before retrying. This adapter never resets that status.
 */
export function createKdf1LinuxReader({
  kernel, memory, cpu, stage, stageCapacity, pointerBits,
}) {
  if (pointerBits !== 32 && pointerBits !== 64) {
    throw new RangeError("KDF1_LINUX_POINTER_BITS");
  }
  if (!kernel || (typeof kernel !== "object" && typeof kernel !== "function") ||
      !(memory instanceof WebAssembly.Memory)) {
    throw new TypeError("KDF1_LINUX_BINDING");
  }
  for (const name of [
    "kwfex_gva_copy_from_v1", "kwfex_gva_last_status_v1",
    "kwfex_gva_required_page_fault_v1", "kwfex_gva_last_fault_addr_v1",
    "kwfex_gva_last_fault_access_v1",
  ]) {
    if (typeof kernel[name] !== "function") throw new TypeError(`KDF1_LINUX_EXPORT:${name}`);
  }
  if (!Number.isSafeInteger(stageCapacity) || stageCapacity < KDF1_BYTES) {
    throw new RangeError("KDF1_LINUX_STAGE_CAPACITY");
  }
  const cpuAddress = hostPointer(cpu, pointerBits);
  const stageAddress = hostPointer(stage, pointerBits);
  if (cpuAddress === 0n || stageAddress === 0n) {
    throw new RangeError("KDF1_LINUX_NULL_POINTER");
  }
  const cpuPtr = pointerBits === 32 ? Number(cpuAddress) : cpuAddress;
  const stagePtr = pointerBits === 32 ? Number(stageAddress) : stageAddress;
  const stageEnd = stageAddress + BigInt(stageCapacity);
  const stageOffset = Number(stageAddress);

  // Reacquire the buffer after every kernel call: memory.grow may detach it.
  // Keep only addresses in the binding, never a view or a guest snapshot.
  function stageBuffer() {
    const buffer = memory.buffer;
    const limit = BigInt(buffer.byteLength);
    if (cpuAddress >= limit || stageEnd > limit) {
      throw new RangeError("KDF1_LINUX_STAGE_RANGE");
    }
    return buffer;
  }
  function stageView() {
    return new Uint8Array(stageBuffer(), stageOffset, KDF1_BYTES);
  }
  stageBuffer();

  return {
    readSpan(guestVa, length) {
      if (typeof guestVa !== "bigint" || guestVa < 0n ||
          guestVa > LAST_REQUEST_OFFSET) {
        throw new RangeError("KDF1_LINUX_GUEST_RANGE");
      }
      if (length !== KDF1_BYTES) throw new RangeError("KDF1_LINUX_LENGTH");
      if (activeKernels.has(kernel)) throw new Error("KDF1_LINUX_READER_BUSY");
      activeKernels.add(kernel);
      let touchedStage = false;
      try {
        stageBuffer();
        const previous = u32(kernel.kwfex_gva_last_status_v1());
        if (previous !== 0) throw readError("KDF1_LINUX_RESET_REQUIRED", previous);

        touchedStage = true;
        const status = u32(kernel.kwfex_gva_copy_from_v1(
          cpuPtr, guestVa, KDF1_BYTES, stagePtr,
        ));
        if (status === 0) return { status, bytes: new Uint8Array(stageView()) };

        const last = u32(kernel.kwfex_gva_last_status_v1());
        const required = u32(kernel.kwfex_gva_required_page_fault_v1());
        // The required-page-fault flag distinguishes a real guest fault from
        // overflow, unsupported context, and other resolver errors. Fault
        // fields are meaningful only when that flag is set.
        let faultVa = null, faultAccess = null;
        if (required === 1) {
          const rawVa = kernel.kwfex_gva_last_fault_addr_v1();
          if (typeof rawVa !== "bigint") throw new TypeError("KDF1_LINUX_FAULT_VA");
          faultVa = BigInt.asUintN(64, rawVa);
          faultAccess = u32(kernel.kwfex_gva_last_fault_access_v1());
        }
        if (last === status && (status === 1 || status === 2) &&
            required === 1 && faultAccess === 0 &&
            faultVa >= guestVa && faultVa < guestVa + REQUEST_BYTES) {
          return { status, faultVa, faultKind: "page_fault" };
        }
        throw readError("KDF1_LINUX_READ_ERROR", status, {
          requiredPageFault: required === 1, faultVa, faultAccess,
        });
      } finally {
        try {
          // A failed copy or a trap must never expose an earlier snapshot.
          if (touchedStage) stageView().fill(0);
        } finally {
          activeKernels.delete(kernel);
        }
      }
    },
  };
}
