// SPDX-License-Identifier: MIT
#include "checksum_service_v1.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(KWFEX_THUNK_SVC_V1_REQ_BYTES == 32u, "v1 request must be 32 bytes");
_Static_assert(KWFEX_THUNK_SVC_V1_RESP_BYTES == 20u, "v1 response must be 20 bytes");
_Static_assert(KWFEX_THUNK_SVC_V1_MAX_LEN == 1048576u, "v1 max len must be 1 MiB");
#endif

static uint16_t read_le16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
  return (uint32_t)p[0] |
         ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
  return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

static void write_le16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void write_le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static int has_magic(const uint8_t *p) {
  return p[0] == 0x4bu && p[1] == 0x57u && p[2] == 0x54u && p[3] == 0x4bu;
}

static uint16_t emit_resp(uint8_t *resp_pkt,
                          uint16_t op_id,
                          uint16_t status,
                          uint32_t result_checksum) {
  const uint32_t wire_result =
      (status == KWFEX_THUNK_SVC_V1_STATUS_OK) ? result_checksum : 0u;
  resp_pkt[0] = 0x4bu; // 'K'
  resp_pkt[1] = 0x57u; // 'W'
  resp_pkt[2] = 0x54u; // 'T'
  resp_pkt[3] = 0x4bu; // 'K'
  write_le16(resp_pkt + 4, KWFEX_THUNK_SVC_V1_ABI_VERSION);
  write_le16(resp_pkt + 6, status);
  write_le16(resp_pkt + 8, op_id);
  write_le16(resp_pkt + 10, 0u); // reserved
  write_le32(resp_pkt + 12, KWFEX_THUNK_SVC_V1_RESP_BYTES);
  write_le32(resp_pkt + 16, wire_result);
  return status;
}

#if defined(KWFEX_THUNK_HAVE_ZLIB)
static uint16_t map_exec_status(int32_t exec_rc) {
  switch (exec_rc) {
  case KWFEX_THUNK_SVC_OK: return KWFEX_THUNK_SVC_V1_STATUS_OK;
  case KWFEX_THUNK_SVC_ERR_DISABLED: return KWFEX_THUNK_SVC_V1_STATUS_DISABLED;
  case KWFEX_THUNK_SVC_ERR_UNAVAILABLE: return KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE;
  case KWFEX_THUNK_SVC_ERR_UNSUPPORTED_OP: return KWFEX_THUNK_SVC_V1_STATUS_INVALID_OP;
  case KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS: return KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED;
  case KWFEX_THUNK_SVC_ERR_TOO_LARGE: return KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED;
  default: return KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT;
  }
}
#endif

uint16_t kwfex_thunk_checksum_handle_v1(
    const struct kwfex_thunk_checksum_config *cfg,
    const uint8_t *req_pkt,
    uint32_t req_len,
    uint8_t *resp_pkt,
    uint32_t resp_cap,
    kwfex_thunk_guest_read_fn reader,
    void *reader_ctx,
    uint8_t *scratch,
    uint32_t scratch_cap,
    uint32_t *used_thunk) {
  if (used_thunk != NULL) {
    *used_thunk = 0u;
  }
  if (resp_pkt == NULL || resp_cap < KWFEX_THUNK_SVC_V1_RESP_BYTES) {
    return KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT;
  }
  if (req_pkt == NULL) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, 0u);
  }
  if (req_len < KWFEX_THUNK_SVC_V1_REQ_BYTES) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_TRUNCATED_PACKET, 0u);
  }
  if (req_len > KWFEX_THUNK_SVC_V1_REQ_BYTES) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, 0u);
  }
  if (!has_magic(req_pkt)) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_INVALID_MAGIC, 0u);
  }
  const uint16_t abi_version = read_le16(req_pkt + 4);
  if (abi_version != KWFEX_THUNK_SVC_V1_ABI_VERSION) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_INVALID_VERSION, 0u);
  }
  const uint32_t request_bytes = read_le32(req_pkt + 12);
  if (request_bytes != KWFEX_THUNK_SVC_V1_REQ_BYTES) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, 0u);
  }
  const uint16_t op_id = read_le16(req_pkt + 6);
  if (op_id != KWFEX_THUNK_SVC_V1_OP_CRC32 && op_id != KWFEX_THUNK_SVC_V1_OP_ADLER32) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_INVALID_OP, 0u);
  }
  const uint32_t flags = read_le32(req_pkt + 8);
  if (flags != 0u) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_INVALID_FLAGS, 0u);
  }
  const uint64_t guest_buf_addr = read_le64(req_pkt + 16);
  const uint32_t init_checksum = read_le32(req_pkt + 24);
  const uint32_t length = read_le32(req_pkt + 28);

  if (length > KWFEX_THUNK_SVC_V1_MAX_LEN) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, 0u);
  }
  if (length > 0u && (uint64_t)length > UINT64_MAX - guest_buf_addr) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_ADDR_OVERFLOW, 0u);
  }

  // Disabled baseline guard before any guest read or zlib call.
  if (cfg == NULL || cfg->enabled == 0u) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_DISABLED, 0u);
  }

  // Respect stricter caller-configured max_len bound.
  const uint64_t cfg_max = cfg->max_len == 0u ? (uint64_t)KWFEX_THUNK_SVC_V1_MAX_LEN : cfg->max_len;
  const uint64_t eff_max = cfg_max < (uint64_t)KWFEX_THUNK_SVC_V1_MAX_LEN
                               ? cfg_max
                               : (uint64_t)KWFEX_THUNK_SVC_V1_MAX_LEN;
  if ((uint64_t)length > eff_max) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, 0u);
  }

  // Explicit UNAVAILABLE when compiled without pinned zlib (before guest read).
#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  (void)reader;
  (void)reader_ctx;
  (void)scratch;
  (void)scratch_cap;
  return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE, 0u);
#else
  struct kwfex_thunk_checksum_request exec_req;
  struct kwfex_thunk_checksum_result exec_res;
  exec_req.op = (op_id == KWFEX_THUNK_SVC_V1_OP_CRC32)
                    ? (uint32_t)KWFEX_THUNK_OP_CRC32
                    : (uint32_t)KWFEX_THUNK_OP_ADLER32;
  exec_req.seed = init_checksum;
  exec_req.offset = 0u;
  exec_req.len = (uint64_t)length;

  // Enforce exact v1 zero-length rules: no guest read, address 0 = NULL semantics,
  // nonzero address = non-NULL empty buffer preserving init_checksum.
  if (length == 0u) {
    static const uint8_t dummy_nonnull = 0u;
    const uint8_t *buf_ptr = (guest_buf_addr == 0u) ? NULL : &dummy_nonnull;
    const uint64_t buf_len = (guest_buf_addr == 0u) ? 0u : 1u;
    const int32_t rc = kwfex_thunk_checksum_exec(cfg, &exec_req, buf_ptr, buf_len, &exec_res);
    const uint16_t wire_st = map_exec_status(rc);
    if (wire_st == KWFEX_THUNK_SVC_V1_STATUS_OK && exec_res.used_thunk == 1u) {
      if (used_thunk != NULL) {
        *used_thunk = 1u;
      }
      return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_OK, exec_res.value);
    }
    return emit_resp(resp_pkt, op_id,
                     wire_st == KWFEX_THUNK_SVC_V1_STATUS_OK
                         ? KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE
                         : wire_st,
                     0u);
  }

  // Nonzero length: guest_buf_addr == 0 is treated as an ordinary guest address
  // and must go through reader(). Reject missing reader/scratch cleanly.
  if (reader == NULL || scratch == NULL) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, 0u);
  }
  if (scratch_cap < length) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, 0u);
  }
  if (reader(reader_ctx, guest_buf_addr, length, scratch) != 0) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 0u);
  }

  const int32_t rc = kwfex_thunk_checksum_exec(cfg, &exec_req, scratch, (uint64_t)length, &exec_res);
  const uint16_t wire_st = map_exec_status(rc);
  if (wire_st == KWFEX_THUNK_SVC_V1_STATUS_OK && exec_res.used_thunk == 1u) {
    if (used_thunk != NULL) {
      *used_thunk = 1u;
    }
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_OK, exec_res.value);
  }
  return emit_resp(resp_pkt, op_id,
                   wire_st == KWFEX_THUNK_SVC_V1_STATUS_OK
                       ? KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE
                       : wire_st,
                   0u);
#endif
}
