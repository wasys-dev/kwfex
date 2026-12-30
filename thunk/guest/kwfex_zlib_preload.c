/* SPDX-License-Identifier: MIT */
/*
 * Optional LD_PRELOAD shim exposing ordinary zlib checksum symbols.
 *
 * Strictly opt-in:
 * - Only activates when KWFEX_THUNK_ZLIB=1 is set in the guest environment.
 * - Resolves the original guest libz symbols lazily via dlsym(RTLD_NEXT, ...).
 * - If disabled or if no thunk transport adapter is registered, every call
 *   passes straight back to original guest libz (never claims thunk success).
 * - No global opcode takeover; no FEX/wafex dependency.
 */
#define _GNU_SOURCE
#include "kwfex_zlib_thunk.h"

#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

#ifdef KWFEX_THUNK_EXPORT_ZLIB_SYMBOLS

static int g_preload_init_done;

static void ensure_preload_init(void) {
  if (g_preload_init_done) {
    return;
  }
  g_preload_init_done = 1;

  kwfex_thunk_guest_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.fallbacks.crc32_fn = (kwfex_orig_crc32_fn)dlsym(RTLD_NEXT, "crc32");
  cfg.fallbacks.crc32_z_fn = (kwfex_orig_crc32_z_fn)dlsym(RTLD_NEXT, "crc32_z");
  cfg.fallbacks.adler32_fn = (kwfex_orig_adler32_fn)dlsym(RTLD_NEXT, "adler32");
  cfg.fallbacks.adler32_z_fn = (kwfex_orig_adler32_z_fn)dlsym(RTLD_NEXT, "adler32_z");

  const char *env = getenv("KWFEX_THUNK_ZLIB");
  cfg.enabled = (env != NULL && strcmp(env, "1") == 0) ? 1 : 0;
  cfg.max_chunk_bytes = KWFEX_THUNK_GUEST_DEFAULT_MAX_CHUNK_BYTES;
  /* Transport remains NULL until wired to C1's thunk/abi/ packet adapter. */
  (void)kwfex_thunk_guest_configure(&cfg);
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
