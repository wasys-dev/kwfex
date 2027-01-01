// SPDX-License-Identifier: MIT
// Negative case: private and GuestVA pointers are deliberately merged without
// an ownership discriminator. The frontend must reject the AS0 -> AS1 cast.
#include <stdint.h>

typedef uint8_t __attribute__((address_space(1))) *guest_byte_ptr;

__attribute__((visibility("default")))
uint8_t kwfex_guestva_ambiguous(guest_byte_ptr guest, uint32_t choose_guest) {
  uint8_t private_byte = 7;
  guest_byte_ptr private_as_guest = (guest_byte_ptr)(void *)&private_byte;
  guest_byte_ptr merged = choose_guest ? guest : private_as_guest;
  return *merged;
}
