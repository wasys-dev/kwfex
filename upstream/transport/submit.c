// SPDX-License-Identifier: MIT
#include "kwfex_thunk_abi_v1.h"
#include <string.h>

// Private opt-in hypervisor leaf. Only an exact reply from the service
// authorizes a hit. Stock CPUs and every other reply use guest zlib.
int kwfex_submit_v1(void *ctx, const uint8_t *req, uint32_t len,
                    uint8_t *resp, uint32_t *written) {
  (void)ctx;
  if (!req || !resp || !written || len != 32) return -1;
  *written = 0;
  uint64_t q[4];
  memcpy(q, req, sizeof q);
  uint64_t a = 0x40004b57, b = q[0], c = 0x4b545731, d = q[1];
  __asm__ volatile("cpuid" : "+a"(a), "+b"(b), "+c"(c), "+d"(d)
                   : "S"(q[2]), "D"(q[3]) : "memory");
  if (a != 0x4b54574b || (uint16_t)b != 1 || (c >> 16) > 1) return 1;
  uint16_t status = (uint16_t)(b >> 16);
  if ((status == 0) != (c >> 16 == 1) || (status && d)) return -1;
  if (kwfex_thunk_abi_v1_encode_response(resp, 20, (uint16_t)c, status, (uint32_t)d))
    return -1;
  *written = 20;
  return 0;
}
