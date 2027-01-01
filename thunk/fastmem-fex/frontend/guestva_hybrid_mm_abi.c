// SPDX-License-Identifier: MIT
// Boundary-layout fixture: Linux-MM GuestVA roots, Wasm-private memory, and
// an opaque handle are kept as separate address classes.
#include <stddef.h>
#include <stdint.h>

typedef uint64_t guest_va64_t;

#if __SIZEOF_POINTER__ == 8
typedef uint8_t __attribute__((address_space(1))) *guest_bytes_ptr;
typedef const uint32_t __attribute__((address_space(1))) *guest_words_ptr;
#endif

struct HybridMmDescriptor {
#if __SIZEOF_POINTER__ == 8
  guest_bytes_ptr linux_bits;
  guest_words_ptr linux_color_table;
#else
  // wasm32 carries the guest ABI value as an explicit 64-bit token. It does
  // not create a 32-bit AS1 pointer or dereference that token as private memory.
  guest_va64_t linux_bits_va64;
  guest_va64_t linux_color_table_va64;
#endif
  long signed_stride;
  uint8_t *wasm_private_cache;
  void *opaque_handle;
  uint32_t flags;
};

#if __SIZEOF_POINTER__ == 8
_Static_assert(sizeof(void *) == 8 && sizeof(long) == 8,
               "wasm64 fixture must use LP64 private ABI");
_Static_assert(sizeof(guest_bytes_ptr) == 8 && sizeof(guest_words_ptr) == 8,
               "wasm64 GuestVA roots must remain 64-bit");
_Static_assert(offsetof(struct HybridMmDescriptor, linux_bits) == 0, "bits offset");
_Static_assert(offsetof(struct HybridMmDescriptor, linux_color_table) == 8,
               "color table offset");
_Static_assert(offsetof(struct HybridMmDescriptor, signed_stride) == 16,
               "stride offset");
_Static_assert(offsetof(struct HybridMmDescriptor, wasm_private_cache) == 24,
               "private cache offset");
_Static_assert(offsetof(struct HybridMmDescriptor, opaque_handle) == 32,
               "opaque handle offset");
_Static_assert(offsetof(struct HybridMmDescriptor, flags) == 40,
               "flags offset");
_Static_assert(sizeof(struct HybridMmDescriptor) == 48,
               "wasm64 hybrid descriptor layout");
#else
_Static_assert(sizeof(void *) == 4 && sizeof(long) == 4,
               "wasm32 fixture must use ILP32 private ABI");
_Static_assert(sizeof(guest_va64_t) == 8, "wasm32 GuestVA tokens stay 64-bit");
_Static_assert(offsetof(struct HybridMmDescriptor, linux_bits_va64) == 0,
               "bits token offset");
_Static_assert(offsetof(struct HybridMmDescriptor, linux_color_table_va64) == 8,
               "color token offset");
_Static_assert(offsetof(struct HybridMmDescriptor, signed_stride) == 16,
               "stride offset");
_Static_assert(offsetof(struct HybridMmDescriptor, wasm_private_cache) == 20,
               "private cache offset");
_Static_assert(offsetof(struct HybridMmDescriptor, opaque_handle) == 24,
               "opaque handle offset");
_Static_assert(offsetof(struct HybridMmDescriptor, flags) == 28,
               "flags offset");
_Static_assert(sizeof(struct HybridMmDescriptor) == 32,
               "wasm32 hybrid descriptor layout");
#endif

__attribute__((noinline, visibility("default")))
uint64_t kwfex_hybrid_mm_provenance_probe(
    const struct HybridMmDescriptor *descriptor, void *expected_opaque_handle,
    uint32_t index) {
  volatile uint32_t private_stack[2];
  const uint32_t slot = index & 3u;
  const uint8_t private_byte = descriptor->wasm_private_cache[slot];
  private_stack[0] = descriptor->flags + private_byte +
                     (uint32_t)descriptor->signed_stride;

#if __SIZEOF_POINTER__ == 8
  // These are the only GuestVA dereferences. The descriptor, private cache,
  // stack slots, and opaque handle remain in Wasm memory 0.
  const uint8_t pixel = descriptor->linux_bits[index];
  const uint32_t color = descriptor->linux_color_table[index & 1u];
  private_stack[1] = (uint32_t)pixel ^ color;
  const uint64_t guest_values = (uint64_t)pixel + (uint64_t)color;
#else
  // wasm32 keeps the Linux-MM addresses as i64 ABI tokens and never narrows
  // them to a private pointer. AS1 dereferences are exercised on wasm64.
  const uint64_t guest_values = descriptor->linux_bits_va64 ^
                                (descriptor->linux_color_table_va64 << 1);
  private_stack[1] = (uint32_t)(guest_values >> 32) ^ (uint32_t)guest_values;
#endif

  const uint32_t handle_matches =
      descriptor->opaque_handle == expected_opaque_handle ? 1u : 0u;
  return guest_values + (uint64_t)private_stack[0] +
         (uint64_t)private_stack[1] + (uint64_t)handle_matches;
}
