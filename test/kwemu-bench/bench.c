// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "kwfex_zlib_thunk.h"
#include <stdint.h>
#include <stdio.h>
#include <sys/reboot.h>
#include <time.h>
#include <unistd.h>

extern uLong crc32(uLong, const Bytef *, uInt);
extern uLong adler32(uLong, const Bytef *, uInt);
extern int kwfex_submit_v1(void *, const uint8_t *, uint32_t, uint8_t *, uint32_t *);
static uint8_t data[65536 + 4096] __attribute__((aligned(4096)));
typedef uLong (*checksum)(uLong, const Bytef *, uInt);

static uint64_t now(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
  return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static __attribute__((noinline)) uLong batch(checksum fn, uLong seed, const Bytef *p,
                                              unsigned len, unsigned calls) {
  for (unsigned i = 0; i < calls; ++i) seed = fn(seed, p, len);
  return seed;
}

static int sample(unsigned adler, unsigned len, unsigned calls) {
  checksum direct = adler ? adler32 : crc32;
  checksum wrapped = adler ? kwfex_thunk_adler32 : kwfex_thunk_crc32;
  const uint8_t *p = data + 4059;
  const uLong reference = batch(direct, adler, p, len, calls);
  kwfex_thunk_guest_config_t cfg = {
    .transport = { .submit_packet = kwfex_submit_v1 },
    .fallbacks = { .crc32_fn = crc32, .adler32_fn = adler32 }
  };
  // Each mode occupies both ends of the order across paired rounds.
  const int order[] = {0, 1, 2, 2, 1, 0};
  for (int i = -3; i < 12; ++i) {
    int mode = i < 0 ? i + 3 : order[i % 6];
    kwfex_thunk_guest_reset();
    cfg.enabled = mode == 2;
    if (kwfex_thunk_guest_configure(&cfg)) return 1;
    uint64_t start = now();
    uLong got = batch(mode ? wrapped : direct, adler, p, len, calls);
    uint64_t stop = now();
    if (got != reference || !start || stop <= start) return 2;
    kwfex_thunk_guest_stats_t stats;
    kwfex_thunk_guest_get_stats(&stats);
    const uint64_t total = mode ? calls : 0;
    const uint64_t hits = stats.thunk_ok;
    if (stats.calls_total != total || stats.fallback_builtin_sw ||
        (hits && (mode != 2 || hits != calls)) ||
        stats.fallback_disabled != (mode == 1 ? calls : 0) ||
        stats.fallback_unavailable != (mode == 2 ? calls - hits : 0) ||
        stats.bytes_thunked != hits * len || stats.bytes_fallback != (total - hits) * len)
      return 3;
    if (i >= 0) printf("kwbench %s %u %u %d %d %lu %lu %08lx\n",
                       adler ? "adler32" : "crc32", len, calls, i, mode,
                       (unsigned long)hits, (unsigned long)(stop - start), got);
  }
  return 0;
}

int main(void) {
  if (getpid() != 1) return 1;
  for (unsigned i = 0; i < sizeof data; ++i)
    data[i] = (uint8_t)(i * 73 + (i >> 4));
  int rc = 0;
  for (unsigned a = 0; a < 2 && !rc; ++a) {
    rc = sample(a, 64, 2048);
    if (!rc) rc = sample(a, 4096, 256);
    if (!rc) rc = sample(a, 65536, 16);
  }
  printf("kwbench-end %d\n", rc);
  fflush(stdout);
  reboot(RB_POWER_OFF);
  return 1;
}
