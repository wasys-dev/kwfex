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
    uint32_t blue_product = (destination & 255u) * inverse_alpha + 127u;
    uint32_t green_product = ((destination >> 8) & 255u) * inverse_alpha + 127u;
    uint32_t red_product = ((destination >> 16) & 255u) * inverse_alpha + 127u;
    uint32_t alpha_product = (destination >> 24) * inverse_alpha + 127u;
    /* For these byte products, x <= 65152. This exact quotient identity
       avoids a scalarized divide while remaining ordinary portable C. */
    uint32_t blue_t = blue_product + 1u;
    uint32_t green_t = green_product + 1u;
    uint32_t red_t = red_product + 1u;
    uint32_t alpha_t = alpha_product + 1u;
    uint32_t blue = (source & 255u) + ((blue_t + (blue_t >> 8)) >> 8);
    uint32_t green = ((source >> 8) & 255u) + ((green_t + (green_t >> 8)) >> 8);
    uint32_t red = ((source >> 16) & 255u) + ((red_t + (red_t >> 8)) >> 8);
    uint32_t alpha = source_alpha + ((alpha_t + (alpha_t >> 8)) >> 8);
    dst[i] = (blue & 255u) | ((green & 255u) << 8) |
             ((red & 255u) << 16) | ((alpha & 255u) << 24);
  }
}

/* A separate ordinary-C straight-alpha to premultiplied-alpha kernel. */
__attribute__((noinline, visibility("default")))
void kwfex_guestva_premul_alpha_u32(guest_u32_ptr dst, guest_u32_ptr src,
                                    uint32_t count) {
  for (uint32_t i = 0; i < count; ++i) {
    uint32_t pixel = src[i];
    uint32_t alpha = pixel >> 24;
    uint32_t blue_product = (pixel & 255u) * alpha + 127u;
    uint32_t green_product = ((pixel >> 8) & 255u) * alpha + 127u;
    uint32_t red_product = ((pixel >> 16) & 255u) * alpha + 127u;
    uint32_t blue_t = blue_product + 1u;
    uint32_t green_t = green_product + 1u;
    uint32_t red_t = red_product + 1u;
    uint32_t blue = (blue_t + (blue_t >> 8)) >> 8;
    uint32_t green = (green_t + (green_t >> 8)) >> 8;
    uint32_t red = (red_t + (red_t >> 8)) >> 8;
    dst[i] = blue | (green << 8) | (red << 16) | (alpha << 24);
  }
}

/* A separate identity-copy loop exercises guarded backing memory.copy. */
__attribute__((noinline, visibility("default")))
void kwfex_guestva_portable_copy_u32(guest_u32_ptr dst, guest_u32_ptr src,
                                     uint32_t width, uint32_t rows) {
  for (uint32_t y = 0; y < rows; ++y) {
    for (uint32_t x = 0; x < width; ++x) dst[x] = src[x];
    dst += width;
    src += width;
  }
}
