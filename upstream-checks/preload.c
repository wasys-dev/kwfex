// SPDX-License-Identifier: MIT
// Host ABI control only. The preload library has no CPU transport installed.
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
#include <zlib.h>
#include "kwfex_zlib_thunk.h"

int main(int argc, char **argv) {
  (void)argv;
  const Bytef *p = (const Bytef *)"123456789";
  const uLong s = 0x12345678UL;
  printf("%lx %lx %lx %lx\n", crc32(0, p, 9), adler32(1, p, 9),
         crc32_z(s, p, 9), adler32_z(s, p, 9));
  printf("%lx %lx %lx %lx\n", crc32(s, NULL, 0), adler32(s, NULL, 0),
         crc32_z(s, p, 0), adler32_z(s, p, 0));
  void (*stats)(kwfex_thunk_guest_stats_t *) =
      dlsym(RTLD_DEFAULT, "kwfex_thunk_guest_get_stats");
  if (argc == 1) return stats != NULL;
  assert(stats);
  kwfex_thunk_guest_stats_t result = {0};
  stats(&result);
  assert(result.calls_total == 8 && result.thunk_ok == 0);
  assert(result.bytes_thunked == 0 && result.bytes_fallback == 36);
  if (argc == 2) assert(result.fallback_disabled >= 4);
  else assert(result.fallback_unavailable >= 4);
  fprintf(stderr, "preload calls=%llu accelerated=0 fallback_bytes=36\n",
          (unsigned long long)result.calls_total);
  return 0;
}
