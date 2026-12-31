// SPDX-License-Identifier: MIT
#include <stdint.h>
typedef volatile uint32_t __attribute__((address_space(1))) *guest_volatile_u32_ptr;

__attribute__((visibility("default")))
uint32_t kwfex_reject_volatile_guest_load(guest_volatile_u32_ptr p) {
  return *p;
}
