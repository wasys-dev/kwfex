// SPDX-License-Identifier: MIT
#include <stddef.h>
#include <stdint.h>
typedef uint8_t __attribute__((address_space(1))) *guest_u8_ptr;

__attribute__((visibility("default")))
void kwfex_reject_guest_memcpy_source(uint8_t *private_dst, guest_u8_ptr src, size_t n) {
  __builtin_memcpy(private_dst, src, n);
}
