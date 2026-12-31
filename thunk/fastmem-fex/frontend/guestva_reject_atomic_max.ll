; SPDX-License-Identifier: MIT
target triple = "wasm64-unknown-unknown"

define i32 @kwfex_reject_atomic_umax(ptr addrspace(1) %p, i32 %value) {
entry:
  %old = atomicrmw umax ptr addrspace(1) %p, i32 %value seq_cst, align 4
  ret i32 %old
}
