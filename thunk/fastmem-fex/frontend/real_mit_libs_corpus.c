// SPDX-License-Identifier: MIT
// Small ordinary-C corpus for byte, halfword, and f32 GuestVA streams.
#include <stdint.h>

#define KWFEX_GUEST_PTR(type) type __attribute__((address_space(1))) *

__attribute__((noinline, visibility("default")))
void kwfex_mit_png_up_u8(KWFEX_GUEST_PTR(uint8_t) dst,
                         KWFEX_GUEST_PTR(uint8_t) source,
                         uint32_t count) {
  for (uint32_t i = 0; i < count; ++i) {
    const uint8_t prior = dst[i];
    const uint8_t filtered = source[i];
    dst[i] = (uint8_t)(prior + filtered);
  }
}

__attribute__((noinline, visibility("default")))
void kwfex_mit_dsp_mix_f32(KWFEX_GUEST_PTR(float) dst,
                           KWFEX_GUEST_PTR(float) source,
                           uint32_t count, float dst_gain, float src_gain) {
  for (uint32_t i = 0; i < count; ++i) {
    const float prior = dst[i];
    const float input = source[i];
    dst[i] = prior * dst_gain + input * src_gain;
  }
}

__attribute__((noinline, visibility("default")))
void kwfex_mit_pcm_mix_u16(KWFEX_GUEST_PTR(uint16_t) dst,
                           KWFEX_GUEST_PTR(uint16_t) source,
                           uint32_t count) {
  for (uint32_t i = 0; i < count; ++i) {
    const uint16_t prior = dst[i];
    const uint16_t input = source[i];
    dst[i] = (uint16_t)((uint32_t)prior + (uint32_t)input);
  }
}
