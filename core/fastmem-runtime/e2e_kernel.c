// SPDX-License-Identifier: MIT
/*
 * Minimal single-tree E2E verification kernel proving:
 *   1. Ordinary `addrspace(1)` C loops compiled through freshly-built
 *      `libKwfexGuestVaFrontend.so` (`kwfex-guestva-hoist-page-slice,kwfex-guestva-lower`)
 *      lower cleanly into inline DTLB page-slice `mem1` accesses with zero helper calls.
 *   2. Upfront atomic `preflight_write_span` rejects COW/RO (-5), code_flag (-6),
 *      and unmapped (-1) spans BEFORE the first byte is mutated.
 */
#include <stdint.h>

typedef uint32_t __attribute__((address_space(1))) *guest_u32_ptr;

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t gva_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((noinline, visibility("default")))
void kwfex_core_fill_u32(guest_u32_ptr dst, uint32_t count, uint32_t value) {
  for (uint32_t i = 0; i < count; ++i) dst[i] = value;
}

__attribute__((noinline, visibility("default")))
void kwfex_core_fill_ptr_u32(guest_u32_ptr dst, uint32_t count, uint32_t value) {
  while (count != 0) {
    *dst = value;
    ++dst;
    --count;
  }
}

__attribute__((noinline, visibility("default")))
void kwfex_core_copy_xor_u32(guest_u32_ptr dst, guest_u32_ptr src,
                             uint32_t count, uint32_t mask) {
  for (uint32_t i = 0; i < count; ++i) dst[i] = src[i] ^ mask;
}

/* Atomic multi-page fill: validates full span BEFORE writing any element.
 * Passes dst_va explicitly to keep strict zero-ptrtoint/inttoptr AS1 provenance. */
__attribute__((noinline, visibility("default")))
int32_t kwfex_core_atomic_fill_u32(uint64_t dst_va, guest_u32_ptr dst,
                                   uint32_t count, uint32_t value) {
  const uint64_t bytes = (uint64_t)count * 4u;
  const int32_t prc = gva_preflight_write_span(dst_va, bytes);
  if (prc < 0) return prc;
  kwfex_core_fill_u32(dst, count, value);
  return 0;
}
