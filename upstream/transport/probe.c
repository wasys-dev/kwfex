// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "kwfex_zlib_thunk.h"
#include "kwfex_thunk_abi_v1.h"
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <unistd.h>

extern uLong crc32(uLong, const Bytef *, uInt);
extern uLong adler32(uLong, const Bytef *, uInt);
extern int kwfex_submit_v1(void *, const uint8_t *, uint32_t, uint8_t *, uint32_t *);
#define CHECK(x) do { if (!(x)) { printf("probe failed at %d\n", __LINE__); goto done; } } while (0)

int main(void) {
  CHECK(getpid() == 1 && sysconf(_SC_PAGESIZE) == 4096);
  uint8_t *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(p != MAP_FAILED);
  for (unsigned i = 0; i < 8192; ++i) p[i] = (uint8_t)(i * 73 + (i >> 4));
  uint8_t *buf = p + 4089;
  const unsigned n = 4097;
  const uLong crc = crc32(0, buf, n), adler = adler32(1, buf, n);
  CHECK(crc32(0, (const Bytef *)"123456789", 9) == 0xcbf43926UL);
  kwfex_thunk_guest_config_t cfg = {
    .transport = { .submit_packet = kwfex_submit_v1 },
    .fallbacks = { .crc32_fn = crc32, .adler32_fn = adler32 }
  };
  kwfex_thunk_guest_stats_t stats;
  for (int enabled = 0; enabled <= 1; ++enabled) {
    kwfex_thunk_guest_reset();
    cfg.enabled = enabled;
    CHECK(kwfex_thunk_guest_configure(&cfg) == 0);
    CHECK(kwfex_thunk_crc32(0, buf, n) == crc);
    CHECK(kwfex_thunk_adler32(1, buf, n) == adler);
    kwfex_thunk_guest_get_stats(&stats);
    CHECK(stats.calls_total == 2 && !stats.fallback_builtin_sw);
    CHECK(stats.fallback_disabled == (enabled ? 0 : 2));
    CHECK(stats.thunk_ok == 0 || (enabled && stats.thunk_ok == 2));
    CHECK(stats.bytes_fallback == (stats.thunk_ok ? 0 : 2*n));
    CHECK(stats.bytes_thunked == (stats.thunk_ok ? 2*n : 0));
    CHECK(stats.fallback_unavailable == (enabled && !stats.thunk_ok ? 2 : 0));
    printf("probe: enabled=%d used=%u bytes=%u crc=%08lx adler=%08lx\n",
           enabled, (unsigned)stats.thunk_ok, (unsigned)stats.bytes_thunked, crc, adler);
  }

  // Issue a raw packet: fallback would correctly fault on the unreadable page.
  CHECK(mprotect(p + 4096, 4096, PROT_NONE) == 0);
  uint8_t req[32], resp[20];
  uint32_t written = 0, result = 1;
  uint16_t op, status;
  CHECK(!kwfex_thunk_abi_v1_encode_request(req, 32, 1, 0, (uintptr_t)buf, 0, n));
  int rc = kwfex_submit_v1(NULL, req, 32, resp, &written);
  if (stats.thunk_ok) {
    CHECK(!rc && written == 20);
    CHECK(!kwfex_thunk_abi_v1_decode_response(resp, written, &op, &status, &result));
    CHECK(op == 1 && status == KWFEX_THUNK_ABI_V1_STATUS_GUEST_FAULT && result == 0);
    CHECK(mprotect(p + 4096, 4096, PROT_READ) == 0);
    CHECK(kwfex_thunk_crc32(0, buf, n) == crc);
    kwfex_thunk_guest_get_stats(&stats);
    CHECK(stats.thunk_ok == 3);
    puts("probe: fault discarded and retry served");
  } else {
    CHECK(rc > 0 && written == 0);
    puts("probe: stock unavailable");
  }
  puts("probe: complete");
done:
  fflush(stdout);
  reboot(RB_POWER_OFF);
  return 1;
}
