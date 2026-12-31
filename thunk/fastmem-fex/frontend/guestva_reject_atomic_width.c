// SPDX-License-Identifier: MIT
#include <stdatomic.h>
#include <stdint.h>

typedef _Atomic(uint16_t) __attribute__((address_space(1))) *guest_atomic_u16_ptr;

__attribute__((visibility("default")))
uint16_t kwfex_reject_atomic_u16_load(guest_atomic_u16_ptr p) {
  return atomic_load_explicit(p, memory_order_seq_cst);
}
