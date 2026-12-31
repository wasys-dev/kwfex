// SPDX-License-Identifier: MIT
#include <stdint.h>
typedef uint32_t guest_v4u32 __attribute__((vector_size(16)));
typedef guest_v4u32 __attribute__((address_space(1))) *guest_v4u32_ptr;

__attribute__((visibility("default")))
guest_v4u32 kwfex_reject_guest_vector_load(guest_v4u32_ptr p) {
  return *p;
}
