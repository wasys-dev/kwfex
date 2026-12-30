// SPDX-License-Identifier: MIT
#include "checksum_service_v1.h"
#include <zlib.h>
_Static_assert(sizeof(z_crc_t) == 4, "Wasm zlib requires a 32-bit CRC word");

extern int kwfex_read_span(void *, uint64_t, uint32_t, uint8_t *);

uint32_t kwfex_service(void *context, const uint8_t *request, uint8_t *reply) {
  const struct kwfex_thunk_checksum_config config = {
    .enabled = 1, .max_len = KWFEX_THUNK_SVC_V1_MAX_LEN
  };
  uint32_t used = 0;
  uint8_t scratch[1024];
  kwfex_thunk_checksum_handle_v1_paged(&config, request, 32, reply, 20,
                                      kwfex_read_span, context, scratch,
                                      sizeof scratch, &used);
  return used;
}
