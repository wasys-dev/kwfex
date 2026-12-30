// SPDX-License-Identifier: MIT
#ifndef KWFEX_THUNK_CHECKSUM_SERVICE_H
#define KWFEX_THUNK_CHECKSUM_SERVICE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Provisional service-internal op identifiers. Keep mapped explicitly against
// C1's versioned byte packet contract once thunk/abi/ is published.
enum kwfex_thunk_checksum_op {
  KWFEX_THUNK_OP_CRC32 = 1,
  KWFEX_THUNK_OP_ADLER32 = 2,
};

// Explicit service status codes. Callers must only treat the operation as
// executed via the Thunk service when status == KWFEX_THUNK_SVC_OK AND
// out->used_thunk == 1.
enum kwfex_thunk_checksum_status {
  KWFEX_THUNK_SVC_OK = 0,
  KWFEX_THUNK_SVC_ERR_DISABLED = 1,
  KWFEX_THUNK_SVC_ERR_BAD_ARG = 2,
  KWFEX_THUNK_SVC_ERR_UNSUPPORTED_OP = 3,
  KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS = 4,
  KWFEX_THUNK_SVC_ERR_TOO_LARGE = 5,
  KWFEX_THUNK_SVC_ERR_UNAVAILABLE = 6,
};

// Default synchronous per-call buffer cap (16 MiB).
#define KWFEX_THUNK_DEFAULT_MAX_LEN (UINT64_C(16) * UINT64_C(1024) * UINT64_C(1024))

struct kwfex_thunk_checksum_config {
  uint32_t enabled; // 0 = disabled baseline (default); nonzero = enabled.
  uint64_t max_len; // 0 selects KWFEX_THUNK_DEFAULT_MAX_LEN.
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

// Initializes cfg to the guarded disabled baseline.
void kwfex_thunk_checksum_config_init(struct kwfex_thunk_checksum_config *cfg);

// Width-independent overflow-safe bounds check for [offset, offset + len)
// inside a buffer of length buf_len, capped at effective max_len.
int32_t kwfex_thunk_checksum_validate_range(uint64_t buf_len,
                                            uint64_t offset,
                                            uint64_t len,
                                            uint64_t max_len);

// Synchronously executes a bounded crc32/adler32 request over an ordinary
// buffer. Returns out->status (or KWFEX_THUNK_SVC_ERR_BAD_ARG if out == NULL).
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
