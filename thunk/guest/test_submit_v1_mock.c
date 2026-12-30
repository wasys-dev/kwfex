/* SPDX-License-Identifier: MIT */
/*
 * CI-only test shared object defining the optional `kwfex_submit_v1` symbol
 * (exact kwfex_thunk_submit_packet_fn signature) to verify dynamic weak-symbol
 * binding in libkwfex_zlib_thunk.so. NEVER linked into production artifacts.
 */
#include "kwfex_zlib_thunk.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static _Atomic uint64_t g_submit_calls;
static pthread_once_t g_mode_once = PTHREAD_ONCE_INIT;
static int g_mode; /* 0=ok, 1=fault, 2=unavailable */

static void init_mode_once(void) {
  const int saved_errno = errno;
  const char *env = getenv("TEST_SUBMIT_V1_MODE");
  if (env != NULL && strcmp(env, "fault") == 0) {
    g_mode = 1;
  } else if (env != NULL && strcmp(env, "unavailable") == 0) {
    g_mode = 2;
  } else {
    g_mode = 0;
  }
  errno = saved_errno;
}

static uint16_t rd_u16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] |
         ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p) {
  uint64_t v = 0u;
  for (unsigned i = 0u; i < 8u; ++i) {
    v |= ((uint64_t)p[i] << (i * 8u));
  }
  return v;
}

static void wr_u16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_u32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t mock_crc32(uint32_t crc, const uint8_t *buf, uint32_t len) {
  uint32_t c = crc ^ 0xffffffffu;
  for (uint32_t i = 0u; i < len; ++i) {
    c ^= buf[i];
    for (unsigned b = 0u; b < 8u; ++b) {
      uint32_t mask = 0u - (c & 1u);
      c = (c >> 1) ^ (0xedb88320u & mask);
    }
  }
  return c ^ 0xffffffffu;
}

static uint32_t mock_adler32(uint32_t adler, const uint8_t *buf, uint32_t len) {
  uint32_t s1 = (adler & 0xffffu) % 65521u;
  uint32_t s2 = ((adler >> 16) & 0xffffu) % 65521u;
  for (uint32_t i = 0u; i < len; ++i) {
    s1 = (s1 + buf[i]) % 65521u;
    s2 = (s2 + s1) % 65521u;
  }
  return (s2 << 16) | s1;
}

static void write_resp(uint8_t resp[KWFEX_THUNK_V1_RESP_BYTES], uint16_t status, uint16_t op, uint32_t ck) {
  resp[0] = (uint8_t)'K';
  resp[1] = (uint8_t)'W';
  resp[2] = (uint8_t)'T';
  resp[3] = (uint8_t)'K';
  wr_u16(resp + 4, KWFEX_THUNK_V1_ABI_VERSION);
  wr_u16(resp + 6, status);
  wr_u16(resp + 8, op);
  wr_u16(resp + 10, 0u);
  wr_u32(resp + 12, KWFEX_THUNK_V1_RESP_BYTES);
  wr_u32(resp + 16, ck);
}

int kwfex_submit_v1(
    void *ctx,
    const uint8_t req[KWFEX_THUNK_V1_REQ_BYTES],
    uint32_t req_len,
    uint8_t resp[KWFEX_THUNK_V1_RESP_BYTES],
    uint32_t *resp_bytes_out) {
  (void)pthread_once(&g_mode_once, init_mode_once);
  atomic_fetch_add_explicit(&g_submit_calls, 1u, memory_order_relaxed);
  /* Intentionally clobber errno to prove caller errno preservation in preload path. */
  errno = EIO;

  if (ctx != NULL || req == NULL || resp == NULL || resp_bytes_out == NULL ||
      req_len != KWFEX_THUNK_V1_REQ_BYTES) {
    return -1;
  }
  if (req[0] != (uint8_t)'K' || req[1] != (uint8_t)'W' ||
      req[2] != (uint8_t)'T' || req[3] != (uint8_t)'K' ||
      rd_u16(req + 4) != KWFEX_THUNK_V1_ABI_VERSION ||
      rd_u32(req + 8) != 0u ||
      rd_u32(req + 12) != KWFEX_THUNK_V1_REQ_BYTES) {
    return -1;
  }

  uint16_t op = rd_u16(req + 6);
  uint64_t addr = rd_u64(req + 16);
  uint32_t seed = rd_u32(req + 24);
  uint32_t len = rd_u32(req + 28);
  if (len > KWFEX_THUNK_V1_MAX_LEN) {
    return -1;
  }

  if (g_mode == 2) {
    return 1;
  }
  if (g_mode == 1) {
    write_resp(resp, KWFEX_THUNK_V1_STATUS_GUEST_FAULT, op, 0u);
    *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
    return 0;
  }

  const uint8_t *buf = (const uint8_t *)(uintptr_t)addr;
  uint32_t ck = (op == KWFEX_THUNK_V1_OP_CRC32)
      ? mock_crc32(seed, buf, len)
      : mock_adler32(seed, buf, len);
  write_resp(resp, KWFEX_THUNK_V1_STATUS_OK, op, ck);
  *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
  return 0;
}

uint64_t kwfex_test_submit_v1_calls(void) {
  return atomic_load_explicit(&g_submit_calls, memory_order_relaxed);
}
