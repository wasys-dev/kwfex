// SPDX-License-Identifier: MIT
import { KDF1_BYTES } from "./kdf1_driver_host_bridge.mjs";

// kwfex_gva_* keeps status and fault information in kernel globals. Do not
// overlap reads through different adapters for the same kernel exports object.
const activeKernels = new WeakSet();
const LAST_REQUEST_OFFSET = 0xffffffffffffffffn - BigInt(KDF1_BYTES - 1);
const MAX_RECORDS = 256;
const GUEST_PAGE_BYTES = 4096;
const GUEST_PAGE_MASK = 4095n;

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
  // This allocation is independent of both guest memory and Wasm stage memory.
  // readSingle lends it to the synchronous caller until the next readSingle.
  let singleBytes = null;

  // Reacquire the buffer after every kernel call: memory.grow may detach it.
  // Never keep a view into guest or stage memory across kernel calls.
  function stageBuffer() {
    const buffer = memory.buffer;
    const limit = BigInt(buffer.byteLength);
    if (cpuAddress >= limit || stageEnd > limit) {
      throw new RangeError("KDF1_LINUX_STAGE_RANGE");
    }
    return buffer;
  }
  function stageView(length) {
    return new Uint8Array(stageBuffer(), stageOffset, length);
  }
  stageBuffer();

  function beginRead() {
    if (activeKernels.has(kernel)) throw new Error("KDF1_LINUX_READER_BUSY");
    activeKernels.add(kernel);
  }

  // Called with the kernel lock held. A batch, when supplied, receives copies
  // of the staged bytes; no view of private stage memory escapes this call.
  function readChunk(guestVa, length, batch = null, offset = 0) {
    let touchedStage = false;
    try {
      stageBuffer();
      const previous = u32(kernel.kwfex_gva_last_status_v1());
      if (previous !== 0) throw readError("KDF1_LINUX_RESET_REQUIRED", previous);

      touchedStage = true;
      const status = u32(kernel.kwfex_gva_copy_from_v1(cpuPtr, guestVa, length, stagePtr));
      if (status === 0) {
        // memory.grow may have detached the previous buffer during the copy.
        const bytes = stageView(length);
        if (!batch) return { status, bytes: new Uint8Array(bytes) };
        batch.set(bytes, offset);
        return { status };
      }

      const last = u32(kernel.kwfex_gva_last_status_v1());
      const required = u32(kernel.kwfex_gva_required_page_fault_v1());
      // Fault fields are meaningful only for a required guest page fault.
      let faultVa = null, faultAccess = null;
      if (required === 1) {
        const rawVa = kernel.kwfex_gva_last_fault_addr_v1();
        if (typeof rawVa !== "bigint") throw new TypeError("KDF1_LINUX_FAULT_VA");
        faultVa = BigInt.asUintN(64, rawVa);
        faultAccess = u32(kernel.kwfex_gva_last_fault_access_v1());
      }
      if (last === status && (status === 1 || status === 2) && required === 1 &&
          faultAccess === 0 && faultVa >= guestVa && faultVa < guestVa + BigInt(length)) {
        return { status, faultVa, faultKind: "page_fault" };
      }
      throw readError("KDF1_LINUX_READ_ERROR", status, {
        requiredPageFault: required === 1, faultVa, faultAccess,
      });
    } finally {
      // A failed copy or a trap must never expose an earlier snapshot.
      if (touchedStage) stageView(length).fill(0);
    }
  }

  return {
    // The returned bytes are borrowed and must be consumed before the next
    // readSingle call. Unlike readRecords, this does not return an owned copy.
    readSingle(guestVa) {
      beginRead();
      let complete = false;
      try {
        // A caller may have transferred the previous borrowed ArrayBuffer.
        if (singleBytes?.byteLength !== KDF1_BYTES) singleBytes = new Uint8Array(KDF1_BYTES);
        if (typeof guestVa !== "bigint" || guestVa < 0n || guestVa > LAST_REQUEST_OFFSET) {
          throw new RangeError("KDF1_LINUX_GUEST_RANGE");
        }
        for (let offset = 0; offset < KDF1_BYTES;) {
          const cursor = guestVa + BigInt(offset);
          const pageLeft = GUEST_PAGE_BYTES - Number(cursor & GUEST_PAGE_MASK);
          const length = Math.min(KDF1_BYTES - offset, stageCapacity, pageLeft);
          const result = readChunk(cursor, length, singleBytes, offset);
          if (result.status !== 0) return result;
          offset += length;
        }
        complete = true;
        return { status: 0, bytes: singleBytes };
      } finally {
        try {
          if (!complete && singleBytes?.byteLength === KDF1_BYTES) singleBytes.fill(0);
        } finally {
          activeKernels.delete(kernel);
        }
      }
    },
    readSpan(guestVa, length) {
      if (typeof guestVa !== "bigint" || guestVa < 0n || guestVa > LAST_REQUEST_OFFSET) {
        throw new RangeError("KDF1_LINUX_GUEST_RANGE");
      }
      if (length !== KDF1_BYTES) throw new RangeError("KDF1_LINUX_LENGTH");
      beginRead();
      try {
        return readChunk(guestVa, length);
      } finally {
        activeKernels.delete(kernel);
      }
    },
    // Read 1..256 consecutive records in guest order. On success the caller
    // owns the packed batch; on a fault no partial records are returned. Page splits
    // preserve first-fault order even when a record straddles two pages.
    readRecords(guestVa, count) {
      if (!Number.isInteger(count) || count < 1 || count > MAX_RECORDS) {
        throw new RangeError("KDF1_LINUX_COUNT");
      }
      const total = count * KDF1_BYTES;
      if (typeof guestVa !== "bigint" || guestVa < 0n ||
          guestVa > (1n << 64n) - BigInt(total)) {
        throw new RangeError("KDF1_LINUX_GUEST_RANGE");
      }
      beginRead();
      let bytes, complete = false;
      try {
        bytes = new Uint8Array(total);
        for (let offset = 0; offset < total;) {
          const cursor = guestVa + BigInt(offset);
          const pageLeft = GUEST_PAGE_BYTES - Number(cursor & GUEST_PAGE_MASK);
          const length = Math.min(total - offset, stageCapacity, pageLeft);
          const result = readChunk(cursor, length, bytes, offset);
          if (result.status !== 0) return result;
          offset += length;
        }
        complete = true;
        return { status: 0, bytes };
      } finally {
        try {
          if (!complete && bytes) bytes.fill(0);
        } finally {
          activeKernels.delete(kernel);
        }
      }
    },
  };
}
