// SPDX-License-Identifier: MIT
#include "checksum_service_v1_borrow.h"
#include "kwfex_guest_memory_v1.h"

extern int kwfex_resolve_readonly(void *, uint64_t, uint32_t, const uint8_t **);

uint32_t kwfex_service(void *context, const uint8_t *request, uint8_t *reply) {
  const struct kwfex_thunk_checksum_config config = {
    .enabled = 1, .max_len = KWFEX_THUNK_SVC_V1_MAX_LEN
  };
  // Only entered from the native 64-bit CPUID hook on the UP CPU. The
  // consumer completes before the CPU can resume or change mappings.
  struct kwfex_guest_borrow_context_v1 reader = {
    .resolver_context = context, .resolve_readonly = kwfex_resolve_readonly,
    .compat_mode = 0
  };
  uint32_t used = 0;
  kwfex_thunk_checksum_handle_v1_borrow(&config, request, 32, reply, 20,
      kwfex_guest_borrow_span_v1, &reader, 4096, &used);
  return used;
}
