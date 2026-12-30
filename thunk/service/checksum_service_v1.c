// SPDX-License-Identifier: MIT
// Freestanding C11 compatible: zero libc/OS/host-import dependencies.
#include "checksum_service_v1.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(KWFEX_THUNK_SVC_V1_REQ_BYTES == 32u, "v1 request must be 32 bytes");
_Static_assert(KWFEX_THUNK_SVC_V1_RESP_BYTES == 20u, "v1 response must be 20 bytes");
_Static_assert(KWFEX_THUNK_SVC_V1_MAX_LEN == 1048576u, "v1 max len must be 1 MiB");
_Static_assert((uint64_t)KWFEX_THUNK_SVC_V1_MAX_LEN == KWFEX_THUNK_SVC_MAX_LEN,
               "service cap must equal canonical v1 1 MiB cap");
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

struct decoded_v1_req {
  uint16_t op_id;
  uint64_t guest_buf_addr;
  uint32_t init_checksum;
  uint32_t length;
};

static uint16_t validate_and_decode_v1(
    const struct kwfex_thunk_checksum_config *cfg,
    const uint8_t *req_pkt,
    uint32_t req_len,
    uint8_t *resp_pkt,
    struct decoded_v1_req *out) {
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
  if (read_le16(req_pkt + 4) != KWFEX_THUNK_SVC_V1_ABI_VERSION) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_INVALID_VERSION, 0u);
  }
  if (read_le32(req_pkt + 12) != KWFEX_THUNK_SVC_V1_REQ_BYTES) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, 0u);
  }
  const uint16_t op_id = read_le16(req_pkt + 6);
  if (op_id != KWFEX_THUNK_SVC_V1_OP_CRC32 && op_id != KWFEX_THUNK_SVC_V1_OP_ADLER32) {
    return emit_resp(resp_pkt, KWFEX_THUNK_SVC_V1_OP_NONE,
                     KWFEX_THUNK_SVC_V1_STATUS_INVALID_OP, 0u);
  }
  if (read_le32(req_pkt + 8) != 0u) {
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
  if (cfg == NULL || cfg->enabled == 0u) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_DISABLED, 0u);
  }
  const uint64_t eff_max =
      (cfg->max_len == 0u || cfg->max_len > (uint64_t)KWFEX_THUNK_SVC_V1_MAX_LEN)
          ? (uint64_t)KWFEX_THUNK_SVC_V1_MAX_LEN
          : cfg->max_len;
  if ((uint64_t)length > eff_max) {
    return emit_resp(resp_pkt, op_id, KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, 0u);
  }

  out->op_id = op_id;
  out->guest_buf_addr = guest_buf_addr;
  out->init_checksum = init_checksum;
  out->length = length;
  return KWFEX_THUNK_SVC_V1_STATUS_OK;
}

#if defined(KWFEX_THUNK_HAVE_ZLIB)
#if defined(KWFEX_THUNK_SVC_DIRECT_READ_SPAN)
// Direct-call mode avoids clang wasm64-unknown-unknown call_indirect table-index
// mismatch (i32.wrap_i64 on table64 vmlinux). Signature of handle_v1_paged is
// preserved verbatim; callers still pass reader to satisfy the API contract.
extern int KWFEX_THUNK_SVC_DIRECT_READ_SPAN(void *ctx,
                                            uint64_t guest_addr,
                                            uint32_t len,
                                            uint8_t *dst);
#define KWFEX_THUNK_SVC_CALL_READ(fn, ctx, addr, len, dst) \
  KWFEX_THUNK_SVC_DIRECT_READ_SPAN((ctx), (addr), (len), (dst))
#else
#define KWFEX_THUNK_SVC_CALL_READ(fn, ctx, addr, len, dst) \
  (fn)((ctx), (addr), (len), (dst))
#endif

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

static uint16_t handle_zero_len(
    const struct kwfex_thunk_checksum_config *cfg,
    const struct decoded_v1_req *d,
    uint8_t *resp_pkt,
    uint32_t *used_thunk) {
  static const uint8_t dummy_nonnull = 0u;
  const uint32_t svc_op = (d->op_id == KWFEX_THUNK_SVC_V1_OP_CRC32)
                              ? (uint32_t)KWFEX_THUNK_SVC_OP_CRC32
                              : (uint32_t)KWFEX_THUNK_SVC_OP_ADLER32;
  uint32_t val = 0u;
  uint32_t used = 0u;
  const uint8_t *ptr = (d->guest_buf_addr == 0u) ? NULL : &dummy_nonnull;
  const int32_t rc = kwfex_thunk_svc_step(cfg, svc_op, d->init_checksum, ptr, 0u, &val, &used);
  const uint16_t wire_st = map_exec_status(rc);
  if (wire_st == KWFEX_THUNK_SVC_V1_STATUS_OK && used == 1u) {
    if (used_thunk != NULL) {
      *used_thunk = 1u;
    }
    return emit_resp(resp_pkt, d->op_id, KWFEX_THUNK_SVC_V1_STATUS_OK, val);
  }
  return emit_resp(resp_pkt, d->op_id,
                   wire_st == KWFEX_THUNK_SVC_V1_STATUS_OK
                       ? KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE
                       : wire_st,
                   0u);
}
#endif

uint16_t kwfex_thunk_checksum_handle_v1_paged(
    const struct kwfex_thunk_checksum_config *cfg,
    const uint8_t *req_pkt,
    uint32_t req_len,
    uint8_t *resp_pkt,
    uint32_t resp_cap,
    kwfex_thunk_guest_read_fn reader,
    void *reader_ctx,
    uint8_t *chunk_buf,
    uint32_t chunk_cap,
    uint32_t *used_thunk) {
  if (used_thunk != NULL) {
    *used_thunk = 0u;
  }
  if (resp_pkt == NULL || resp_cap < KWFEX_THUNK_SVC_V1_RESP_BYTES) {
    return KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT;
  }
  struct decoded_v1_req d;
  const uint16_t dec_st = validate_and_decode_v1(cfg, req_pkt, req_len, resp_pkt, &d);
  if (dec_st != KWFEX_THUNK_SVC_V1_STATUS_OK) {
    return dec_st;
  }
#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  (void)reader;
  (void)reader_ctx;
  (void)chunk_buf;
  (void)chunk_cap;
  return emit_resp(resp_pkt, d.op_id, KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE, 0u);
#else
  if (d.length == 0u) {
    return handle_zero_len(cfg, &d, resp_pkt, used_thunk);
  }
  // Note: still verify reader != NULL for API contract (a null check emits no
  // call_indirect; in direct-call mode the actual call targets <sym> directly).
  if (reader == NULL || chunk_buf == NULL || chunk_cap == 0u) {
    return emit_resp(resp_pkt, d.op_id, KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, 0u);
  }

  const uint32_t max_chunk =
      chunk_cap < KWFEX_THUNK_SVC_PAGE_BYTES ? chunk_cap : KWFEX_THUNK_SVC_PAGE_BYTES;
  const uint32_t svc_op = (d.op_id == KWFEX_THUNK_SVC_V1_OP_CRC32)
                              ? (uint32_t)KWFEX_THUNK_SVC_OP_CRC32
                              : (uint32_t)KWFEX_THUNK_SVC_OP_ADLER32;
  uint64_t addr = d.guest_buf_addr;
  uint32_t remaining = d.length;
  uint32_t acc = d.init_checksum;

  while (remaining > 0u) {
    const uint32_t page_rem =
        KWFEX_THUNK_SVC_PAGE_BYTES - (uint32_t)(addr & (uint64_t)(KWFEX_THUNK_SVC_PAGE_BYTES - 1u));
    uint32_t step = remaining < page_rem ? remaining : page_rem;
    if (step > max_chunk) {
      step = max_chunk;
    }
    if (KWFEX_THUNK_SVC_CALL_READ(reader, reader_ctx, addr, step, chunk_buf) != 0) {
      // First page fault: discard running checksum completely.
      return emit_resp(resp_pkt, d.op_id, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 0u);
    }
    uint32_t next_acc = 0u;
    uint32_t step_used = 0u;
    const int32_t rc = kwfex_thunk_svc_step(cfg, svc_op, acc, chunk_buf, step, &next_acc, &step_used);
    const uint16_t wire_st = map_exec_status(rc);
    if (wire_st != KWFEX_THUNK_SVC_V1_STATUS_OK || step_used != 1u) {
      return emit_resp(resp_pkt, d.op_id,
                       wire_st == KWFEX_THUNK_SVC_V1_STATUS_OK
                           ? KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE
                           : wire_st,
                       0u);
    }
    acc = next_acc;
    addr += (uint64_t)step;
    remaining -= step;
  }

  if (used_thunk != NULL) {
    *used_thunk = 1u;
  }
  return emit_resp(resp_pkt, d.op_id, KWFEX_THUNK_SVC_V1_STATUS_OK, acc);
#endif
}

#if !defined(KWFEX_THUNK_SVC_DIRECT_READ_SPAN)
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
  struct decoded_v1_req d;
  const uint16_t dec_st = validate_and_decode_v1(cfg, req_pkt, req_len, resp_pkt, &d);
  if (dec_st != KWFEX_THUNK_SVC_V1_STATUS_OK) {
    return dec_st;
  }
#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  (void)reader;
  (void)reader_ctx;
  (void)scratch;
  (void)scratch_cap;
  return emit_resp(resp_pkt, d.op_id, KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE, 0u);
#else
  if (d.length == 0u) {
    return handle_zero_len(cfg, &d, resp_pkt, used_thunk);
  }
  if (reader == NULL || scratch == NULL) {
    return emit_resp(resp_pkt, d.op_id, KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, 0u);
  }
  if (scratch_cap < d.length) {
    return emit_resp(resp_pkt, d.op_id, KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, 0u);
  }
  if (reader(reader_ctx, d.guest_buf_addr, d.length, scratch) != 0) {
    return emit_resp(resp_pkt, d.op_id, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 0u);
  }

  const uint32_t svc_op = (d.op_id == KWFEX_THUNK_SVC_V1_OP_CRC32)
                              ? (uint32_t)KWFEX_THUNK_SVC_OP_CRC32
                              : (uint32_t)KWFEX_THUNK_SVC_OP_ADLER32;
  uint32_t val = 0u;
  uint32_t used = 0u;
  const int32_t rc = kwfex_thunk_svc_step(cfg, svc_op, d.init_checksum, scratch, d.length, &val, &used);
  const uint16_t wire_st = map_exec_status(rc);
  if (wire_st == KWFEX_THUNK_SVC_V1_STATUS_OK && used == 1u) {
    if (used_thunk != NULL) {
      *used_thunk = 1u;
    }
    return emit_resp(resp_pkt, d.op_id, KWFEX_THUNK_SVC_V1_STATUS_OK, val);
  }
  return emit_resp(resp_pkt, d.op_id,
                   wire_st == KWFEX_THUNK_SVC_V1_STATUS_OK
                       ? KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE
                       : wire_st,
                   0u);
#endif
}
#endif // !defined(KWFEX_THUNK_SVC_DIRECT_READ_SPAN)
