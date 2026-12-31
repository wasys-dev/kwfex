// SPDX-License-Identifier: MIT
// Ordinary portable-C premultiplied RGBA over kernel for GuestVA lowering.
#include <stdint.h>

typedef uint32_t __attribute__((address_space(1))) *guest_u32_ptr;

__attribute__((noinline, visibility("default")))
void kwfex_guestva_portable_over_u32(guest_u32_ptr dst, guest_u32_ptr src,
                                     uint32_t count) {
  for (uint32_t i = 0; i < count; ++i) {
    uint32_t source = src[i];
    uint32_t destination = dst[i];
    uint32_t source_alpha = source >> 24;
    uint32_t inverse_alpha = 255u - source_alpha;
    uint32_t blue = (source & 255u) +
                    (((destination & 255u) * inverse_alpha + 127u) / 255u);
    uint32_t green = ((source >> 8) & 255u) +
                     (((((destination >> 8) & 255u) * inverse_alpha) + 127u) / 255u);
    uint32_t red = ((source >> 16) & 255u) +
                   (((((destination >> 16) & 255u) * inverse_alpha) + 127u) / 255u);
    uint32_t alpha = source_alpha +
                     ((((destination >> 24) * inverse_alpha) + 127u) / 255u);
    dst[i] = (blue & 255u) | ((green & 255u) << 8) |
             ((red & 255u) << 16) | ((alpha & 255u) << 24);
  }
}
