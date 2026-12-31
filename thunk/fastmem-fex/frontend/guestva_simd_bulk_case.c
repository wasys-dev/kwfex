// SPDX-License-Identifier: MIT
// Ordinary C GuestVA SIMD/bulk fixture. There are no per-dereference helpers.
#include <stddef.h>
#include <stdint.h>

typedef uint8_t __attribute__((address_space(1))) *guest_u8_ptr;
typedef uint8_t guest_v16u8 __attribute__((vector_size(16)));
typedef uint16_t guest_v8u16 __attribute__((vector_size(16)));
typedef uint32_t guest_v4u32 __attribute__((vector_size(16)));
typedef uint64_t guest_v2u64 __attribute__((vector_size(16)));
typedef float guest_v4f32 __attribute__((vector_size(16)));
typedef double guest_v2f64 __attribute__((vector_size(16)));
typedef guest_v16u8 __attribute__((address_space(1))) *guest_v16u8_ptr;
typedef guest_v8u16 __attribute__((address_space(1))) *guest_v8u16_ptr;
typedef guest_v4u32 __attribute__((address_space(1))) *guest_v4u32_ptr;
typedef guest_v2u64 __attribute__((address_space(1))) *guest_v2u64_ptr;
typedef guest_v4f32 __attribute__((address_space(1))) *guest_v4f32_ptr;
typedef guest_v2f64 __attribute__((address_space(1))) *guest_v2f64_ptr;

#define COPY_VECTOR_AT(guest_pointer_type, offset) \
  do { \
    *(guest_pointer_type)(dst + (offset)) = *(guest_pointer_type)(src + (offset)); \
  } while (0)

__attribute__((visibility("default")))
uint32_t kwfex_guestva_simd_bulk_case(guest_u8_ptr src, guest_u8_ptr dst,
                                      guest_u8_ptr fill, uint8_t *private_heap,
                                      size_t copy_length, size_t fill_length) {
  volatile uint32_t private_stack[2];
  private_stack[0] = 0x13579bdfu;
  private_stack[1] = 0x2468ace0u;
  private_heap[0] = (uint8_t)(private_stack[0] >> 8);
  private_heap[1] = (uint8_t)private_stack[1];

  COPY_VECTOR_AT(guest_v16u8_ptr, 0);
  COPY_VECTOR_AT(guest_v8u16_ptr, 16);
  COPY_VECTOR_AT(guest_v4u32_ptr, 32);
  COPY_VECTOR_AT(guest_v2u64_ptr, 48);
  COPY_VECTOR_AT(guest_v4f32_ptr, 64);
  COPY_VECTOR_AT(guest_v2f64_ptr, 80);

  __builtin_memcpy(dst + 128, src + 128, copy_length);
  __builtin_memset(fill + 256, 0xa5, fill_length);
  return private_stack[0] ^ private_stack[1] ^ private_heap[0] ^ private_heap[1];
}
