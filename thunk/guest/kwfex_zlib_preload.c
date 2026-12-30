/* SPDX-License-Identifier: MIT */
/*
 * Optional LD_PRELOAD shim exposing ordinary zlib checksum symbols.
 *
 * Strictly opt-in:
 * - Only activates when KWFEX_THUNK_ZLIB=1 is set in the guest environment.
 * - Thread-safe one-time initialization via pthread_once() (config is fully
 *   installed before any concurrent caller can observe readiness).
 * - Preserves caller errno across dlsym(RTLD_NEXT, ...) and getenv().
 * - If disabled or if no production transport adapter is registered, every call
 *   passes straight back to original guest libz (or builtin MIT IEEE CRC32 /
 *   Adler32 fallback when RTLD_NEXT resolves NULL — never returns seed as
 *   success for nonempty input and never claims thunk success).
 * - No global opcode takeover; no FEX/wafex dependency; no test transport hooks.
 */
#define _GNU_SOURCE
#include "kwfex_zlib_thunk.h"

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#ifdef KWFEX_THUNK_EXPORT_ZLIB_SYMBOLS

static pthread_once_t g_preload_once = PTHREAD_ONCE_INIT;

static void preload_init_once(void) {
  const int saved_errno = errno;
  kwfex_thunk_guest_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));

  cfg.fallbacks.crc32_fn = (kwfex_orig_crc32_fn)dlsym(RTLD_NEXT, "crc32");
  cfg.fallbacks.crc32_z_fn = (kwfex_orig_crc32_z_fn)dlsym(RTLD_NEXT, "crc32_z");
  cfg.fallbacks.adler32_fn = (kwfex_orig_adler32_fn)dlsym(RTLD_NEXT, "adler32");
  cfg.fallbacks.adler32_z_fn = (kwfex_orig_adler32_z_fn)dlsym(RTLD_NEXT, "adler32_z");

  const char *env = getenv("KWFEX_THUNK_ZLIB");
  cfg.enabled = (env != NULL && strcmp(env, "1") == 0) ? 1 : 0;
  cfg.max_chunk_bytes = KWFEX_THUNK_V1_MAX_LEN;
  /*
   * Production opt-in synchronous Linux x86-64 transport hook remains NULL
   * until wired by Desktop to the eventual kwemu hook.
   */
  (void)kwfex_thunk_guest_configure(&cfg);
  errno = saved_errno;
}

static void ensure_preload_init(void) {
  const int saved_errno = errno;
  (void)pthread_once(&g_preload_once, preload_init_once);
  errno = saved_errno;
}

uLong crc32(uLong crc, const Bytef *buf, uInt len) {
  ensure_preload_init();
  return kwfex_thunk_crc32(crc, buf, len);
}

uLong crc32_z(uLong crc, const Bytef *buf, z_size_t len) {
  ensure_preload_init();
  return kwfex_thunk_crc32_z(crc, buf, len);
}

uLong adler32(uLong adler, const Bytef *buf, uInt len) {
  ensure_preload_init();
  return kwfex_thunk_adler32(adler, buf, len);
}

uLong adler32_z(uLong adler, const Bytef *buf, z_size_t len) {
  ensure_preload_init();
  return kwfex_thunk_adler32_z(adler, buf, len);
}

#endif /* KWFEX_THUNK_EXPORT_ZLIB_SYMBOLS */
