// SPDX-License-Identifier: MIT
// Ordinary-C read-only reductions and an f64 GuestVA transform.
#include <stdint.h>

#define KWFEX_GUEST_PTR(type) type __attribute__((address_space(1))) *
#define KWFEX_GUEST_RO_PTR(type) const type __attribute__((address_space(1))) *

__attribute__((noinline, visibility("default")))
uint32_t kwfex_mit_sum_u32(KWFEX_GUEST_RO_PTR(uint32_t) source,
                           uint32_t count) {
  uint32_t sum = 0;
  for (uint32_t i = 0; i < count; ++i) sum += source[i];
  return sum;
}

__attribute__((noinline, visibility("default")))
float kwfex_mit_dot_f32(KWFEX_GUEST_RO_PTR(float) left,
                        KWFEX_GUEST_RO_PTR(float) right,
                        uint32_t count) {
  float sum = 0.0f;
  for (uint32_t i = 0; i < count; ++i) sum += left[i] * right[i];
  return sum;
}

__attribute__((noinline, visibility("default")))
void kwfex_mit_axpy_f64(KWFEX_GUEST_PTR(double) destination,
                        KWFEX_GUEST_RO_PTR(double) source,
                        uint32_t count, double scale) {
  for (uint32_t i = 0; i < count; ++i)
    destination[i] = destination[i] + scale * source[i];
}

// This test-facing wrapper establishes whole-range fault atomicity before it
// calls the ordinary-C kernel. The reduction and AXPY loop bodies themselves
// contain no GuestVA page-slice or backing helper calls.
__attribute__((import_module("kwfex_guestva_raw"),
               import_name("preflight_read_span")))
extern int32_t kwfex_preflight_read_span(KWFEX_GUEST_RO_PTR(double) va,
                                         uint64_t length);
__attribute__((import_module("kwfex_guestva_raw"),
               import_name("preflight_write_span")))
extern int32_t kwfex_preflight_write_span(KWFEX_GUEST_PTR(double) va,
                                          uint64_t length);

__attribute__((noinline, visibility("default")))
int32_t kwfex_mit_axpy_f64_checked(KWFEX_GUEST_PTR(double) destination,
                                   KWFEX_GUEST_RO_PTR(double) source,
                                   uint32_t count, double scale) {
  uint64_t length = (uint64_t)count * (uint64_t)sizeof(double);
  int32_t status = kwfex_preflight_write_span(destination, length);
  if (status != 0) return status;
  status = kwfex_preflight_read_span(destination, length);
  if (status != 0) return status;
  status = kwfex_preflight_read_span(source, length);
  if (status != 0) return status;
  kwfex_mit_axpy_f64(destination, source, count, scale);
  return 0;
}
