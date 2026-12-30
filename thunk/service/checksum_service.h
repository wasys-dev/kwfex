// SPDX-License-Identifier: MIT
#ifndef KWFEX_THUNK_CHECKSUM_SERVICE_H
#define KWFEX_THUNK_CHECKSUM_SERVICE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Service-namespaced op identifiers (zero enumerator collision with H3's
// thunk/guest/ KWFEX_THUNK_OP_* or C1's thunk/abi/ macros). Values match
// C1's canonical THUNK-ABI-CONTRACT-V1.md op_id values.
enum kwfex_thunk_svc_op {
  KWFEX_THUNK_SVC_OP_CRC32 = 1,
  KWFEX_THUNK_SVC_OP_ADLER32 = 2,
};

// Explicit service status codes. Callers must only treat the operation as
// executed via the Thunk service when status == KWFEX_THUNK_SVC_OK AND
// used_thunk == 1.
enum kwfex_thunk_svc_status {
  KWFEX_THUNK_SVC_OK = 0,
  KWFEX_THUNK_SVC_ERR_DISABLED = 1,
  KWFEX_THUNK_SVC_ERR_BAD_ARG = 2,
  KWFEX_THUNK_SVC_ERR_UNSUPPORTED_OP = 3,
  KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS = 4,
  KWFEX_THUNK_SVC_ERR_TOO_LARGE = 5,
  KWFEX_THUNK_SVC_ERR_UNAVAILABLE = 6,
};

// Canonical v1 hard per-call bound (1 MiB, matching C1 THUNK-ABI-CONTRACT-V1.md).
// Stronger than any caller config: larger cfg->max_len values are clamped down.
#define KWFEX_THUNK_SVC_MAX_LEN UINT64_C(1048576)

// Recommended page-local chunk size for independent-page incremental reads.
#define KWFEX_THUNK_SVC_PAGE_BYTES UINT32_C(4096)

struct kwfex_thunk_checksum_config {
  uint32_t enabled; // 0 = disabled baseline (default); nonzero = enabled.
  uint64_t max_len; // 0 selects KWFEX_THUNK_SVC_MAX_LEN; clamped to <= 1 MiB.
};

struct kwfex_thunk_checksum_request {
  uint32_t op;
  uint32_t seed;
  uint64_t offset;
  uint64_t len;
};

struct kwfex_thunk_checksum_result {
  int32_t status;
  uint32_t value;
  uint64_t bytes_processed;
  uint32_t used_thunk; // Strictly 1 iff pinned zlib service computed value.
};

// Initializes cfg to the guarded disabled baseline with the canonical 1 MiB cap.
void kwfex_thunk_checksum_config_init(struct kwfex_thunk_checksum_config *cfg);

// Width-independent overflow-safe bounds check for [offset, offset + len)
// inside a buffer of length buf_len, capped at min(effective max_len, 1 MiB).
int32_t kwfex_thunk_checksum_validate_range(uint64_t buf_len,
                                            uint64_t offset,
                                            uint64_t len,
                                            uint64_t max_len);

// Pure zero-length helper matching real zlib 1.3 (no memory access):
// - guest_buf_addr == 0 -> CRC32=0 / ADLER32=1
// - guest_buf_addr != 0 -> CRC32 preserves init_checksum; ADLER32 reduces
//   both 16-bit halves mod 65521 (matching zlib adler32(seed, non_null, 0)).
int32_t kwfex_thunk_svc_empty(uint32_t op,
                              uint64_t guest_buf_addr,
                              uint32_t init_checksum,
                              uint32_t *result);

// State-free bounded incremental checksum step for independent page-local spans
// (e.g. C2 streaming 4 KiB guest pages with zero 1 MiB scratch buffer).
//
// - Leaves *next_acc == 0 and *used_thunk == 0 on every non-OK path so partial
//   checksums cannot leak across a fault.
// - Sets *used_thunk == 1 strictly when KWFEX_THUNK_SVC_OK and pinned zlib ran.
// - For span_len == 0: span == NULL yields zlib NULL result (0 / 1);
//   span != NULL preserves `acc`.
int32_t kwfex_thunk_svc_step(const struct kwfex_thunk_checksum_config *cfg,
                             uint32_t op,
                             uint32_t acc,
                             const uint8_t *span,
                             uint32_t span_len,
                             uint32_t *next_acc,
                             uint32_t *used_thunk);

// Synchronously executes a bounded (<= 1 MiB) crc32/adler32 request over an
// ordinary buffer. Returns out->status (or KWFEX_THUNK_SVC_ERR_BAD_ARG if
// out == NULL).
int32_t kwfex_thunk_checksum_exec(const struct kwfex_thunk_checksum_config *cfg,
                                  const struct kwfex_thunk_checksum_request *req,
                                  const uint8_t *buf,
                                  uint64_t buf_len,
                                  struct kwfex_thunk_checksum_result *out);

// Returns linked zlibVersion() when compiled with KWFEX_THUNK_HAVE_ZLIB, else NULL.
const char *kwfex_thunk_checksum_zlib_version(void);

// Returns 1 iff linked zlib version matches expected exactly (non-NULL), else 0.
int kwfex_thunk_checksum_check_zlib_version(const char *expected);

#ifdef __cplusplus
}
#endif

#endif // KWFEX_THUNK_CHECKSUM_SERVICE_H
