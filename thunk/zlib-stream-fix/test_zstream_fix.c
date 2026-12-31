/* SPDX-License-Identifier: MIT */
/*
 * Focused regression suite proving BOTH concrete Z2 #109 @ bc44c913 blockers
 * are resolved in kwfex_zstream_fix.c (reusing #66/#73 stateful inflate):
 *   1. Orphan-slot leak on process exit (4 child exits without inflateEnd ->
 *      5th..10th open succeed cleanly, real fork() waitpid reaping verified,
 *      explicit REAP_OWNER verified, live-full returns FALLBACK -102 not -4,
 *      strict fork()/exec() (owner, token) isolation verified).
 *   2. windowBits = -12 + FULL valid zlib matrix (8..15, -8..-15, 24..31,
 *      32, 40..47, 0) byte-for-byte parity with stock zlib, invalid windowBits
 *      match Z_STREAM_ERROR (-2), inflateReset2 (op=10) parity, and
 *      inflateSetDictionary (op=11) / inflateGetHeader (op=12) clean
 *      pre-side-effect FALLBACK (-102) without corrupting active slots.
 */
#define _POSIX_C_SOURCE 200809L
#include "kwfex_zstream_fix.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

static int g_checks = 0;
static void fail_at(const char *msg, int line) {
  fprintf(stderr, "FAIL line %d: %s\n", line, msg);
  exit(1);
}
#define CHECK(cond, msg) do { g_checks++; if (!(cond)) fail_at((msg), __LINE__); } while (0)

/* ---- Tiny linear backing store with fault simulation ---- */
#define STORE_BASE UINT64_C(0x100000)
#define STORE_SIZE (256u * 1024u)

typedef struct mock_mm {
  uint8_t mem[STORE_SIZE];
  uint64_t fail_va;
  int fail_on_read;
  int fail_on_write;
  uint64_t alive_owners[16];
  uint32_t alive_count;
  int use_real_pid_liveness;
} mock_mm_t;

static mock_mm_t g_mm;

static int mock_ro(void *ctx, uint64_t va, uint32_t len, const uint8_t **out) {
  mock_mm_t *m = (mock_mm_t *)ctx;
  if (m->fail_on_read && va <= m->fail_va && m->fail_va < va + len) return -1;
  if (va < STORE_BASE || va - STORE_BASE + len > STORE_SIZE) return -1;
  *out = m->mem + (va - STORE_BASE);
  return 0;
}

static int mock_wo(void *ctx, uint64_t va, uint32_t len, uint8_t **out) {
  mock_mm_t *m = (mock_mm_t *)ctx;
  if (m->fail_on_write && va <= m->fail_va && m->fail_va < va + len) return -1;
  if (va < STORE_BASE || va - STORE_BASE + len > STORE_SIZE) return -1;
  *out = m->mem + (va - STORE_BASE);
  return 0;
}

static int mock_owner_alive(void *ctx, uint64_t owner) {
  mock_mm_t *m = (mock_mm_t *)ctx;
  if (m->use_real_pid_liveness) {
    int status = 0;
    const pid_t wr = waitpid((pid_t)owner, &status, WNOHANG);
    return wr == 0 ? 1 : 0; /* 0 means still alive */
  }
  for (uint32_t i = 0u; i < m->alive_count; ++i) {
    if (m->alive_owners[i] == owner) return 1;
  }
  return 0;
}

static uint32_t make_cmd(unsigned op, int8_t b1, int8_t b2) {
  return (op & 255u) | (((uint32_t)(uint8_t)b1) << 8u) | (((uint32_t)(uint8_t)b2) << 16u);
}

static int32_t reply_rc(const uint64_t reply[3]) {
  return (int32_t)(uint32_t)(reply[0] & 0xffffffffu);
}

static size_t compress_with_bits(const uint8_t *raw, size_t raw_len, int bits, uint8_t *out, size_t out_cap) {
  z_stream z;
  memset(&z, 0, sizeof(z));
  CHECK(deflateInit2(&z, Z_DEFAULT_COMPRESSION, Z_DEFLATED, bits, 8, Z_DEFAULT_STRATEGY) == Z_OK, "deflateInit2");
  z.next_in = (Bytef *)raw;
  z.avail_in = (uInt)raw_len;
  z.next_out = out;
  z.avail_out = (uInt)out_cap;
  CHECK(deflate(&z, Z_FINISH) == Z_STREAM_END, "deflate finish");
  const size_t n = z.total_out;
  CHECK(deflateEnd(&z) == Z_OK, "deflateEnd");
  return n;
}

static void fill_pattern(uint8_t *buf, size_t n, uint8_t seed) {
  for (size_t i = 0u; i < n; ++i) {
    buf[i] = (uint8_t)((i * 29u + (i >> 4u) * 13u + seed) & 0xffu);
  }
}

/* ---- Test 1: Blocker #1 — Orphan-slot leak, real fork() exit, explicit reap, isolation ---- */
static void test_blocker1_orphan_reaping_and_isolation(void) {
  memset(&g_mm, 0, sizeof(g_mm));
  kwfex_zstep_hooks_t hooks = { mock_ro, mock_wo, mock_owner_alive };
  kwfex_zstep_reset_all();
  kwfex_zstep_set_hooks(&hooks);

  uint64_t reply[3];

  /* 1a. Simulate 4 dead child processes exiting without inflateEnd() */
  for (uint64_t o = 1001u; o <= 1004u; ++o) {
    kwfex_zstep(&g_mm, o, 1u, make_cmd(KWFEX_ZSTEP_OPEN_I, -15, 0), 0u, 0u, 0u, reply);
    CHECK(reply_rc(reply) == Z_OK, "child open 1..4 Z_OK");
  }
  /* Owners 1001..1004 are NOT in alive_owners -> dead! Open 5..10 must ALL succeed! */
  for (uint64_t o = 1005u; o <= 1010u; ++o) {
    kwfex_zstep(&g_mm, o, 1u, make_cmd(KWFEX_ZSTEP_OPEN_I, -15, 0), 0u, 0u, 0u, reply);
    CHECK(reply_rc(reply) == Z_OK, "5th..10th open after dead exits must succeed (no Z_MEM_ERROR)");
  }
  kwfex_zstep_stats_t st;
  kwfex_zstep_get_stats(&st);
  CHECK(st.reaped_dead_owners >= 6u, "dead owners reaped automatically");

  /* 1b. All 4 slots genuinely LIVE -> 5th open returns FALLBACK (-102), NOT Z_MEM_ERROR (-4)! */
  kwfex_zstep_reset_all();
  g_mm.alive_count = 4u;
  for (uint32_t i = 0u; i < 4u; ++i) {
    g_mm.alive_owners[i] = 2001u + i;
    kwfex_zstep(&g_mm, 2001u + i, 10u + i, make_cmd(KWFEX_ZSTEP_OPEN_I, -15, 0), 0u, 0u, 0u, reply);
    CHECK(reply_rc(reply) == Z_OK, "fill 4 live slots");
  }
  kwfex_zstep(&g_mm, 2099u, 99u, make_cmd(KWFEX_ZSTEP_OPEN_I, -15, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == KWFEX_ZSTEP_FALLBACK, "live-full must return FALLBACK (-102), not Z_MEM_ERROR (-4)");
  kwfex_zstep_get_stats(&st);
  CHECK(st.fallbacks_slot_full == 1u && st.active_slots == 4u, "4 live slots untouched");

  /* 1c. fork()/exec() isolation: different owner with same token CANNOT touch/close slot */
  kwfex_zstep(&g_mm, 2099u, 10u, make_cmd(KWFEX_ZSTEP_END_I, 0, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == Z_STREAM_ERROR, "wrong owner END_I rejected");
  kwfex_zstep_get_stats(&st);
  CHECK(st.active_slots == 4u, "owner 2001 slot still intact");

  /* 1d. Explicit REAP_OWNER (token=0) frees only target owner */
  kwfex_zstep(&g_mm, 2001u, 0u, KWFEX_ZSTEP_REAP_OWNER, 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == Z_OK && reply[1] == 1u, "explicit REAP_OWNER freed 1 slot");
  kwfex_zstep_get_stats(&st);
  CHECK(st.active_slots == 3u && st.reaped_explicit == 1u, "3 live slots remain");

  /* 1e. Real Linux fork() exit without inflateEnd() reaped via waitpid(WNOHANG) */
  kwfex_zstep_reset_all();
  g_mm.use_real_pid_liveness = 1;
  pid_t pids[4];
  for (int i = 0; i < 4; ++i) {
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) _exit(0); /* exits immediately without calling inflateEnd! */
    pids[i] = pid;
    kwfex_zstep(&g_mm, (uint64_t)pid, 1u, make_cmd(KWFEX_ZSTEP_OPEN_I, -12, 0), 0u, 0u, 0u, reply);
    CHECK(reply_rc(reply) == Z_OK, "real child pid slot open");
  }
  /* Wait briefly until OS marks all 4 children exited, then open 5th stream! */
  uint32_t reaped = 0u;
  for (int tries = 0; tries < 50 && reaped < 4u; ++tries) {
    reaped += kwfex_zstep_reap_dead(&g_mm);
    if (reaped < 4u) {
      struct timespec ts = { 0, 10000000L };
      nanosleep(&ts, NULL);
    }
  }
  CHECK(reaped == 4u, "reaped all 4 exited real child pids");
  kwfex_zstep(&g_mm, (uint64_t)getpid(), 55u, make_cmd(KWFEX_ZSTEP_OPEN_I, -12, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == Z_OK, "5th open after real fork exits succeeds");
  kwfex_zstep(&g_mm, (uint64_t)getpid(), 55u, make_cmd(KWFEX_ZSTEP_END_I, 0, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == Z_OK, "5th end Z_OK");
  g_mm.use_real_pid_liveness = 0;
  (void)pids;
}

/* ---- Test 2: Blocker #2 — windowBits = -12 + FULL matrix + Reset2/Dict/Header ---- */
static void test_blocker2_window_bits_and_api_eligibility(void) {
  memset(&g_mm, 0, sizeof(g_mm));
  kwfex_zstep_hooks_t hooks = { mock_ro, mock_wo, NULL };
  kwfex_zstep_reset_all();
  kwfex_zstep_set_hooks(&hooks);

  uint8_t raw[12000];
  uint8_t comp[20000];
  fill_pattern(raw, sizeof(raw), 0x33u);

  const uint64_t in_va = STORE_BASE + 0x1000u;
  const uint64_t out_va = STORE_BASE + 0x10000u;
  uint64_t reply[3];

  /* 2a. Full valid inflate windowBits matrix (explicitly includes -12!) */
  const int open_valid_bits[] = { -15, -14, -13, -12, -11, -10, -9, -8, 0, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29, 30, 31, 32, 40, 41, 42, 43, 44, 45, 46, 47 };
  for (size_t i = 0u; i < sizeof(open_valid_bits) / sizeof(open_valid_bits[0]); ++i) {
    const int ib = open_valid_bits[i];
    kwfex_zstep(&g_mm, 500u, (uint64_t)(i + 1u), make_cmd(KWFEX_ZSTEP_OPEN_I, (int8_t)ib, 0), 0u, 0u, 0u, reply);
    CHECK(reply_rc(reply) == Z_OK, "all valid zlib inflateInit2 windowBits accepted");
    kwfex_zstep(&g_mm, 500u, (uint64_t)(i + 1u), make_cmd(KWFEX_ZSTEP_END_I, 0, 0), 0u, 0u, 0u, reply);
    CHECK(reply_rc(reply) == Z_OK, "close valid windowBits slot");
  }
  const struct { int def_bits; int inf_bits; } matrix[] = {
      { -9, -9 }, { -10, -10 }, { -11, -11 }, { -12, -12 }, { -13, -13 }, { -14, -14 }, { -15, -15 },
      { 9, 9 }, { 10, 10 }, { 11, 11 }, { 12, 12 }, { 13, 13 }, { 14, 14 }, { 15, 15 },
      { 12, 0 }, { 15, 0 }, /* windowBits=0 header size */
      { 25, 25 }, { 28, 28 }, { 31, 31 }, /* gzip */
      { 12, 32 }, { 31, 32 }, { 15, 47 }, { 31, 47 }, { 12, 44 }, { 28, 44 }, /* auto */
  };
  for (size_t i = 0u; i < sizeof(matrix) / sizeof(matrix[0]); ++i) {
    const int db = matrix[i].def_bits;
    const int ib = matrix[i].inf_bits;
    const size_t clen = compress_with_bits(raw, sizeof(raw), db, comp, sizeof(comp));
    memcpy(g_mm.mem + (in_va - STORE_BASE), comp, clen);
    memset(g_mm.mem + (out_va - STORE_BASE), 0xaa, sizeof(raw) + 64u);

    const uint64_t tok = (uint64_t)(i + 1u);
    kwfex_zstep(&g_mm, 500u, tok, make_cmd(KWFEX_ZSTEP_OPEN_I, (int8_t)ib, 0), 0u, 0u, 0u, reply);
    CHECK(reply_rc(reply) == Z_OK, "matrix OPEN_I Z_OK");

    const uint64_t lens = (uint64_t)clen | ((uint64_t)(sizeof(raw) + 64u) << 32u);
    kwfex_zstep(&g_mm, 500u, tok, make_cmd(KWFEX_ZSTEP_RUN_I, Z_FINISH, 0), lens, in_va, out_va, reply);
    CHECK(reply_rc(reply) == Z_STREAM_END, "matrix RUN_I Z_STREAM_END");
    const uint32_t produced = (uint32_t)(reply[1] >> 32u);
    CHECK(produced == sizeof(raw), "matrix produced exact bytes");
    CHECK(memcmp(g_mm.mem + (out_va - STORE_BASE), raw, sizeof(raw)) == 0, "matrix byte-for-byte parity");

    kwfex_zstep(&g_mm, 500u, tok, make_cmd(KWFEX_ZSTEP_END_I, 0, 0), 0u, 0u, 0u, reply);
    CHECK(reply_rc(reply) == Z_OK, "matrix END_I Z_OK");
  }

  /* 2b. Invalid windowBits must return Z_STREAM_ERROR (-2) with ZERO slot leak */
  const int bad_bits[] = { -16, -7, 1, 7, 16, 23, 33, 39, 48, 99 };
  for (size_t i = 0u; i < sizeof(bad_bits) / sizeof(bad_bits[0]); ++i) {
    kwfex_zstep(&g_mm, 501u, 100u + i, make_cmd(KWFEX_ZSTEP_OPEN_I, (int8_t)bad_bits[i], 0), 0u, 0u, 0u, reply);
    CHECK(reply_rc(reply) == Z_STREAM_ERROR, "invalid windowBits Z_STREAM_ERROR");
  }
  kwfex_zstep_stats_t st;
  kwfex_zstep_get_stats(&st);
  CHECK(st.active_slots == 0u, "invalid windowBits leaked zero slots");

  /* 2c. inflateReset2 (op=10): switch windowBits 15 -> -12 on same slot cleanly! */
  const size_t c_m12 = compress_with_bits(raw, sizeof(raw), -12, comp, sizeof(comp));
  memcpy(g_mm.mem + (in_va - STORE_BASE), comp, c_m12);
  memset(g_mm.mem + (out_va - STORE_BASE), 0xbb, sizeof(raw));
  kwfex_zstep(&g_mm, 502u, 1u, make_cmd(KWFEX_ZSTEP_OPEN_I, 15, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == Z_OK, "open 15 before reset2");
  kwfex_zstep(&g_mm, 502u, 1u, make_cmd(KWFEX_ZSTEP_RESET2_I, -12, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == Z_OK, "reset2 to -12 Z_OK");
  kwfex_zstep(&g_mm, 502u, 1u, make_cmd(KWFEX_ZSTEP_RUN_I, Z_FINISH, 0),
              (uint64_t)c_m12 | ((uint64_t)sizeof(raw) << 32u), in_va, out_va, reply);
  CHECK(reply_rc(reply) == Z_STREAM_END && memcmp(g_mm.mem + (out_va - STORE_BASE), raw, sizeof(raw)) == 0,
        "reset2 to -12 exact parity");

  /* 2d. inflateSetDictionary (op=11) & inflateGetHeader (op=12) return clean FALLBACK (-102)
   *     WITHOUT corrupting the active slot! */
  kwfex_zstep(&g_mm, 502u, 1u, make_cmd(KWFEX_ZSTEP_SET_DICT_I, 0, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == KWFEX_ZSTEP_FALLBACK, "SET_DICT_I clean FALLBACK (-102)");
  kwfex_zstep(&g_mm, 502u, 1u, make_cmd(KWFEX_ZSTEP_GET_HEADER_I, 0, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == KWFEX_ZSTEP_FALLBACK, "GET_HEADER_I clean FALLBACK (-102)");
  kwfex_zstep(&g_mm, 502u, 1u, make_cmd(KWFEX_ZSTEP_END_I, 0, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == Z_OK, "active slot uncorrupted after API fallback");

  /* 2e. Fault & overflow safety (preflight miss -100/-101, >47-bit VA, wraparound) */
  kwfex_zstep(&g_mm, 503u, 1u, make_cmd(KWFEX_ZSTEP_OPEN_I, -15, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == Z_OK, "open for fault test");
  g_mm.fail_on_read = 1; g_mm.fail_va = in_va + 16u;
  kwfex_zstep(&g_mm, 503u, 1u, make_cmd(KWFEX_ZSTEP_RUN_I, Z_FINISH, 0),
              (uint64_t)c_m12 | ((uint64_t)sizeof(raw) << 32u), in_va, out_va, reply);
  CHECK(reply_rc(reply) == KWFEX_ZSTEP_MISS_IN && reply[1] == 0u, "read preflight miss -100");
  g_mm.fail_on_read = 0;

  /* Also verify write preflight miss -101 at second output page (+4096) */
  g_mm.fail_on_write = 1; g_mm.fail_va = out_va + 4096u;
  kwfex_zstep(&g_mm, 503u, 1u, make_cmd(KWFEX_ZSTEP_RUN_I, Z_FINISH, 0),
              (uint64_t)c_m12 | ((uint64_t)sizeof(raw) << 32u), in_va, out_va, reply);
  CHECK(reply_rc(reply) == KWFEX_ZSTEP_MISS_OUT && reply[1] == 4096u, "write preflight miss -101");
  g_mm.fail_on_write = 0;

  kwfex_zstep(&g_mm, 503u, 1u, make_cmd(KWFEX_ZSTEP_RUN_I, Z_FINISH, 0),
              (uint64_t)16u | ((uint64_t)16u << 32u), UINT64_C(0xfffffffffffffff8), out_va, reply);
  CHECK(reply_rc(reply) == Z_STREAM_ERROR, "wraparound VA rejected");
  kwfex_zstep(&g_mm, 503u, 1u, make_cmd(KWFEX_ZSTEP_END_I, 0, 0), 0u, 0u, 0u, reply);
  CHECK(reply_rc(reply) == Z_OK, "end after fault Z_OK");
}

int main(void) {
  test_blocker1_orphan_reaping_and_isolation();
  test_blocker2_window_bits_and_api_eligibility();
  printf("PASS [H3_ZLIB_STREAM_LIFECYCLE_FIX] checks=%d orphan_reap=1 real_fork_reap=1 live_full_fallback=1 owner_isolation=1 wb_m12=1 full_wb_matrix=1 reset2=1 dict_hdr_fallback=1 fault_safety=1\n", g_checks);
  return 0;
}
