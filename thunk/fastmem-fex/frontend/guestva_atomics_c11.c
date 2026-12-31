// SPDX-License-Identifier: MIT
// Ordinary C11 atomic operations over explicitly typed GuestVA roots.
#include <stdatomic.h>
#include <stdint.h>

typedef _Atomic(uint32_t) __attribute__((address_space(1))) *guest_atomic_u32_ptr;
typedef _Atomic(uint64_t) __attribute__((address_space(1))) *guest_atomic_u64_ptr;

#define DEFINE_GUEST_ATOMICS(bits, value_type, pointer_type)                         \
  __attribute__((visibility("default")))                                           \
  value_type kwfex_guestva_atomic_load_u##bits(pointer_type p) {                    \
    return atomic_load_explicit(p, memory_order_seq_cst);                           \
  }                                                                                 \
  __attribute__((visibility("default")))                                           \
  void kwfex_guestva_atomic_store_u##bits(pointer_type p, value_type value) {       \
    atomic_store_explicit(p, value, memory_order_seq_cst);                          \
  }                                                                                 \
  __attribute__((visibility("default")))                                           \
  value_type kwfex_guestva_atomic_rmw_add_u##bits(pointer_type p, value_type value) { \
    return atomic_fetch_add_explicit(p, value, memory_order_seq_cst);               \
  }                                                                                 \
  __attribute__((visibility("default")))                                           \
  value_type kwfex_guestva_atomic_rmw_sub_u##bits(pointer_type p, value_type value) { \
    return atomic_fetch_sub_explicit(p, value, memory_order_seq_cst);               \
  }                                                                                 \
  __attribute__((visibility("default")))                                           \
  value_type kwfex_guestva_atomic_rmw_and_u##bits(pointer_type p, value_type value) { \
    return atomic_fetch_and_explicit(p, value, memory_order_seq_cst);               \
  }                                                                                 \
  __attribute__((visibility("default")))                                           \
  value_type kwfex_guestva_atomic_rmw_or_u##bits(pointer_type p, value_type value) { \
    return atomic_fetch_or_explicit(p, value, memory_order_seq_cst);                \
  }                                                                                 \
  __attribute__((visibility("default")))                                           \
  value_type kwfex_guestva_atomic_rmw_xor_u##bits(pointer_type p, value_type value) { \
    return atomic_fetch_xor_explicit(p, value, memory_order_seq_cst);               \
  }                                                                                 \
  __attribute__((visibility("default")))                                           \
  value_type kwfex_guestva_atomic_rmw_xchg_u##bits(pointer_type p, value_type value) { \
    return atomic_exchange_explicit(p, value, memory_order_seq_cst);                \
  }                                                                                 \
  __attribute__((visibility("default")))                                           \
  value_type kwfex_guestva_atomic_cmpxchg_u##bits(                                  \
      pointer_type p, value_type expected_value, value_type desired) {             \
    value_type expected = expected_value;                                           \
    (void)atomic_compare_exchange_strong_explicit(                                  \
        p, &expected, desired, memory_order_seq_cst, memory_order_seq_cst);          \
    return expected;                                                               \
  }

DEFINE_GUEST_ATOMICS(32, uint32_t, guest_atomic_u32_ptr)
DEFINE_GUEST_ATOMICS(64, uint64_t, guest_atomic_u64_ptr)

#undef DEFINE_GUEST_ATOMICS
