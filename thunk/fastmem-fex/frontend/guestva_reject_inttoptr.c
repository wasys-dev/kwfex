// SPDX-License-Identifier: MIT
#include <stdint.h>
typedef uint8_t __attribute__((address_space(1))) *guest_u8_ptr;

__attribute__((visibility("default")))
uint8_t kwfex_reject_unrooted_inttoptr(uint64_t guessed_va) {
  guest_u8_ptr unrooted = (guest_u8_ptr)(uintptr_t)guessed_va;
  return *unrooted;
}
