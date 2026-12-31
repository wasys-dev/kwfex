// SPDX-License-Identifier: MIT
#include <stdint.h>
typedef uint32_t __attribute__((address_space(1))) *guest_u32_ptr;

__attribute__((visibility("default")))
uint32_t kwfex_reject_atomic_guest_load(guest_u32_ptr p) {
  return __atomic_load_n(p, __ATOMIC_SEQ_CST);
}
