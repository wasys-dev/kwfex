/* SPDX-License-Identifier: MIT */
/*
 * CI-only multi-threaded LD_PRELOAD smoke test for libkwfex_zlib_thunk.so.
 * Hammers concurrent first-call pthread_once init, RTLD_NEXT resolution (or
 * builtin MIT fallback when libz is absent), and thread-local errno preservation.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

typedef unsigned char Bytef;
typedef unsigned int uInt;
typedef unsigned long uLong;
typedef size_t z_size_t;

typedef uLong (*crc32_fn_t)(uLong, const Bytef *, uInt);
typedef uLong (*crc32_z_fn_t)(uLong, const Bytef *, z_size_t);
typedef uLong (*adler32_fn_t)(uLong, const Bytef *, uInt);
typedef uLong (*adler32_z_fn_t)(uLong, const Bytef *, z_size_t);

enum { K_THREADS = 8, K_ITERS = 64 };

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
  }
  return NULL;
}

int main(void) {
  g_crc32 = (crc32_fn_t)dlsym(RTLD_DEFAULT, "crc32");
  g_crc32_z = (crc32_z_fn_t)dlsym(RTLD_DEFAULT, "crc32_z");
  g_adler32 = (adler32_fn_t)dlsym(RTLD_DEFAULT, "adler32");
  g_adler32_z = (adler32_z_fn_t)dlsym(RTLD_DEFAULT, "adler32_z");
  CHECK(g_crc32 && g_crc32_z && g_adler32 && g_adler32_z);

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
  puts("PASS [H3_PRELOAD_MT] pthread_once=1 errno_preserved=1");
  return 0;
}
