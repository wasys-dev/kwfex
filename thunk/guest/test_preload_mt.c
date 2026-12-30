/* SPDX-License-Identifier: MIT */
/*
 * CI-only multi-threaded LD_PRELOAD smoke test for libkwfex_zlib_thunk.so.
 * Hammers concurrent first-call pthread_once init, immutable zero-lock/zero-stats
 * fast small-buffer bypass, RTLD_NEXT / RTLD_NOLOAD resolution (or builtin MIT
 * fallback when libz is absent), optional weak `kwfex_submit_v1` dynamic binding,
 * non-canonical Adler32 len==0 semantics, and thread-local errno preservation.
 */
#define _GNU_SOURCE
#include "kwfex_zlib_thunk.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uLong (*crc32_fn_t)(uLong, const Bytef *, uInt);
typedef uLong (*crc32_z_fn_t)(uLong, const Bytef *, z_size_t);
typedef uLong (*adler32_fn_t)(uLong, const Bytef *, uInt);
typedef uLong (*adler32_z_fn_t)(uLong, const Bytef *, z_size_t);
typedef void (*get_stats_fn_t)(kwfex_thunk_guest_stats_t *);
typedef uint64_t (*submit_calls_fn_t)(void);

enum {
  K_THREADS = 8,
  K_ITERS = 64,
  K_NONNULL_CALLS = K_THREADS * K_ITERS * 4,
  K_TOTAL_CALLS = K_THREADS * K_ITERS * 8,
  K_NONNULL_BYTES = K_NONNULL_CALLS * 9
};

static pthread_barrier_t g_start_barrier;
static crc32_fn_t g_crc32;
static crc32_z_fn_t g_crc32_z;
static adler32_fn_t g_adler32;
static adler32_z_fn_t g_adler32_z;

static void check_cond(int cond, const char *expr, int line) {
  if (!cond) {
    fprintf(stderr, "FAIL preload_mt line %d: %s\n", line, expr);
    exit(1);
  }
}
#define CHECK(expr) check_cond((expr), #expr, __LINE__)

static void *worker(void *argp) {
  int tid = *(const int *)argp;
  const int sentinel = 700 + tid;
  const Bytef *crc_vec = (const Bytef *)"123456789";
  const Bytef *adler_vec = (const Bytef *)"Wikipedia";

  int bar = pthread_barrier_wait(&g_start_barrier);
  CHECK(bar == 0 || bar == PTHREAD_BARRIER_SERIAL_THREAD);

  for (int i = 0; i < K_ITERS; ++i) {
    errno = sentinel;
    CHECK(g_crc32(0UL, crc_vec, 9u) == 0xcbf43926UL);
    CHECK(errno == sentinel);

    errno = sentinel;
    CHECK(g_crc32_z(0UL, crc_vec, 9u) == 0xcbf43926UL);
    CHECK(errno == sentinel);

    errno = sentinel;
    CHECK(g_adler32(1UL, adler_vec, 9u) == 0x11e60398UL);
    CHECK(errno == sentinel);

    errno = sentinel;
    CHECK(g_adler32_z(1UL, adler_vec, 9u) == 0x11e60398UL);
    CHECK(errno == sentinel);

    errno = sentinel;
    CHECK(g_crc32(99UL, NULL, 0u) == 0UL);
    CHECK(g_adler32(99UL, NULL, 0u) == 1UL);
    CHECK(errno == sentinel);

    errno = sentinel;
    CHECK(g_crc32(0x12345678UL, crc_vec, 0u) == 0x12345678UL);
    CHECK(g_adler32(0xffffffffUL, adler_vec, 0u) == 0x000e000eUL);
    CHECK(errno == sentinel);
  }
  return NULL;
}

int main(void) {
  g_crc32 = (crc32_fn_t)dlsym(RTLD_DEFAULT, "crc32");
  g_crc32_z = (crc32_z_fn_t)dlsym(RTLD_DEFAULT, "crc32_z");
  g_adler32 = (adler32_fn_t)dlsym(RTLD_DEFAULT, "adler32");
  g_adler32_z = (adler32_z_fn_t)dlsym(RTLD_DEFAULT, "adler32_z");
  CHECK(g_crc32 && g_crc32_z && g_adler32 && g_adler32_z);

  get_stats_fn_t get_stats = (get_stats_fn_t)dlsym(RTLD_DEFAULT, "kwfex_thunk_guest_get_stats");
  submit_calls_fn_t submit_calls_fn =
      (submit_calls_fn_t)dlsym(RTLD_DEFAULT, "kwfex_test_submit_v1_calls");
  CHECK(get_stats != NULL);

  CHECK(pthread_barrier_init(&g_start_barrier, NULL, K_THREADS) == 0);
  pthread_t threads[K_THREADS];
  int tids[K_THREADS];
  for (int i = 0; i < K_THREADS; ++i) {
    tids[i] = i;
    CHECK(pthread_create(&threads[i], NULL, worker, &tids[i]) == 0);
  }
  for (int i = 0; i < K_THREADS; ++i) {
    CHECK(pthread_join(threads[i], NULL) == 0);
  }
  CHECK(pthread_barrier_destroy(&g_start_barrier) == 0);

  kwfex_thunk_guest_stats_t st;
  get_stats(&st);

  const char *expect = getenv("EXPECT_TRANSPORT");
  if (expect != NULL) {
    if (strcmp(expect, "absent_disabled") == 0) {
      CHECK(submit_calls_fn == NULL);
      CHECK(st.calls_total == (uint64_t)K_TOTAL_CALLS);
      CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
      CHECK(st.fallback_disabled == (uint64_t)K_TOTAL_CALLS);
    } else if (strcmp(expect, "absent_enabled") == 0) {
      CHECK(submit_calls_fn == NULL);
      CHECK(st.calls_total == (uint64_t)K_TOTAL_CALLS);
      CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
      CHECK(st.fallback_unavailable == (uint64_t)K_NONNULL_CALLS);
    } else if (strcmp(expect, "fast_disabled") == 0) {
      /*
       * Immutable zero-lock/zero-stats fast path: at most the initial barrier
       * race before g_fast_ready=1 may enter slow path; steady-state calls
       * bypass stats completely (strictly < K_TOTAL_CALLS, typically 0..7).
       */
      CHECK(submit_calls_fn == NULL || submit_calls_fn() == 0u);
      CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
      CHECK(st.calls_total <= (uint64_t)K_THREADS);
    } else if (strcmp(expect, "fast_below_threshold") == 0) {
      CHECK(submit_calls_fn != NULL && submit_calls_fn() == 0u);
      CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
      CHECK(st.calls_total <= (uint64_t)K_THREADS);
    } else if (strcmp(expect, "stock_cpuid_unavailable") == 0) {
      CHECK(submit_calls_fn == NULL);
      CHECK(dlsym(RTLD_DEFAULT, "kwfex_submit_v1") != NULL);
      CHECK(st.calls_total == (uint64_t)K_TOTAL_CALLS);
      CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
      CHECK(st.fallback_unavailable == (uint64_t)K_NONNULL_CALLS);
    } else if (strcmp(expect, "mock_ok") == 0) {
      CHECK(submit_calls_fn != NULL && submit_calls_fn() == (uint64_t)K_NONNULL_CALLS);
      CHECK(st.calls_total == (uint64_t)K_TOTAL_CALLS);
      CHECK(st.thunk_ok == (uint64_t)K_NONNULL_CALLS);
      CHECK(st.bytes_thunked == (uint64_t)K_NONNULL_BYTES);
    } else if (strcmp(expect, "mock_ok_min_bytes") == 0) {
      /*
       * With min_thunk_bytes=9, all 9-byte calls hit kwfex_submit_v1 while
       * len==0 calls bypass locks/stats once g_fast_ready=1 is published.
       */
      CHECK(submit_calls_fn != NULL && submit_calls_fn() == (uint64_t)K_NONNULL_CALLS);
      CHECK(st.thunk_ok == (uint64_t)K_NONNULL_CALLS);
      CHECK(st.bytes_thunked == (uint64_t)K_NONNULL_BYTES);
      CHECK(st.calls_total >= (uint64_t)K_NONNULL_CALLS);
      CHECK(st.calls_total < (uint64_t)K_TOTAL_CALLS);
    } else if (strcmp(expect, "mock_fault") == 0) {
      CHECK(submit_calls_fn != NULL && submit_calls_fn() == (uint64_t)K_NONNULL_CALLS);
      CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
      CHECK(st.fallback_guest_fault == (uint64_t)K_NONNULL_CALLS);
    } else if (strcmp(expect, "mock_unavailable") == 0) {
      CHECK(submit_calls_fn != NULL && submit_calls_fn() == (uint64_t)K_NONNULL_CALLS);
      CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
      CHECK(st.fallback_unavailable == (uint64_t)K_NONNULL_CALLS);
    } else if (strcmp(expect, "mock_half_op_ok") == 0) {
      const uint64_t half = (uint64_t)(K_NONNULL_CALLS / 2);
      CHECK(submit_calls_fn != NULL && submit_calls_fn() == half);
      CHECK(st.thunk_ok == half);
      CHECK(st.bytes_thunked == half * 9u);
      CHECK(st.calls_total >= half && st.calls_total < (uint64_t)K_TOTAL_CALLS);
    } else {
      fprintf(stderr, "FAIL preload_mt: unknown EXPECT_TRANSPORT=%s\n", expect);
      return 1;
    }
  }

  printf("PASS [H3_PRELOAD_MT] pthread_once=1 errno_preserved=1 mode=%s calls_total=%llu thunk_ok=%llu below_thr=%llu\n",
         expect ? expect : "default",
         (unsigned long long)st.calls_total,
         (unsigned long long)st.thunk_ok,
         (unsigned long long)st.fallback_below_threshold);
  return 0;
}
