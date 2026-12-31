// SPDX-License-Identifier: MIT
// Ordinary C for the opt-in page-slice frontend. No per-access helper calls.
#include <stdint.h>

typedef uint32_t __attribute__((address_space(1))) *guest_u32_ptr;

__attribute__((noinline, visibility("default")))
void kwfex_guestva_auto_fill(guest_u32_ptr dst, uint32_t count, uint32_t value) {
  for (uint32_t i = 0; i < count; ++i) dst[i] = value;
}

__attribute__((noinline, visibility("default")))
void kwfex_guestva_auto_copy_xor(guest_u32_ptr dst, guest_u32_ptr src,
                                 uint32_t count, uint32_t mask) {
  for (uint32_t i = 0; i < count; ++i) dst[i] = src[i] ^ mask;
}
