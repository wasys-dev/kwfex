/* SPDX-License-Identifier: MIT */
/*
 * Optional LD_PRELOAD shim exposing ordinary zlib checksum symbols.
 *
 * Strictly opt-in:
 * - Only activates when KWFEX_THUNK_ZLIB=1 is set in the guest environment.
 * - Thread-safe one-time initialization via pthread_once() (config is fully
 *   installed before any concurrent caller proceeds).
 * - When KWFEX_THUNK_ZLIB=1, optionally binds the weak dynamic symbol
 *   `kwfex_submit_v1` (exact kwfex_thunk_submit_packet_fn signature, ctx=NULL)
 *   so Desktop's upstream/transport/ can supply the opt-in synchronous Linux
 *   x86-64 transport without duplicating transport logic inside thunk/guest/.
 * - When disabled (KWFEX_THUNK_ZLIB!=1), `kwfex_submit_v1` is never bound or
 *   invoked.
 * - Preserves caller errno across dlsym(RTLD_NEXT / RTLD_DEFAULT, ...) and
 *   getenv().
 * - If disabled, if `kwfex_submit_v1` is absent, or if transport returns
 *   unavailable/fault/error, every call passes straight back to original guest
 *   libz (or builtin MIT IEEE CRC32 / Adler32 fallback when RTLD_NEXT resolves
 *   NULL — never returns seed as success for nonempty input and never claims
 *   thunk success).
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

/* Optional weak symbol supplied dynamically by upstream/transport/ (absent by default). */
extern int kwfex_submit_v1(
    void *ctx,
    const uint8_t req[KWFEX_THUNK_V1_REQ_BYTES],
    uint32_t req_len,
    uint8_t resp[KWFEX_THUNK_V1_RESP_BYTES],
    uint32_t *resp_bytes_out) __attribute__((weak));

static pthread_once_t g_preload_once = PTHREAD_ONCE_INIT;

static kwfex_thunk_submit_packet_fn resolve_kwfex_submit_v1(void) {
  kwfex_thunk_submit_packet_fn fn = &kwfex_submit_v1;
  if (fn == NULL) {
    fn = (kwfex_thunk_submit_packet_fn)dlsym(RTLD_DEFAULT, "kwfex_submit_v1");
  }
  return fn;
}

uLong crc32(uLong crc, const Bytef *buf, uInt len);
uLong crc32_z(uLong crc, const Bytef *buf, z_size_t len);
uLong adler32(uLong adler, const Bytef *buf, uInt len);
uLong adler32_z(uLong adler, const Bytef *buf, z_size_t len);

static void *reject_self(void *sym, void *self_sym) {
  return (sym == self_sym) ? NULL : sym;
}

static void resolve_orig_libz_fallbacks(kwfex_thunk_guest_fallbacks_t *fb) {
  fb->crc32_fn = (kwfex_orig_crc32_fn)reject_self(
      dlsym(RTLD_NEXT, "crc32"), (void *)&crc32);
  fb->crc32_z_fn = (kwfex_orig_crc32_z_fn)reject_self(
      dlsym(RTLD_NEXT, "crc32_z"), (void *)&crc32_z);
  fb->adler32_fn = (kwfex_orig_adler32_fn)reject_self(
      dlsym(RTLD_NEXT, "adler32"), (void *)&adler32);
  fb->adler32_z_fn = (kwfex_orig_adler32_z_fn)reject_self(
      dlsym(RTLD_NEXT, "adler32_z"), (void *)&adler32_z);

  /*
   * CPython loads its zlib extension with RTLD_LOCAL, so libz.so.1 may be
   * mapped yet invisible to dlsym(RTLD_NEXT, ...). Try RTLD_NOLOAD (never adds
   * libz.so.1 to DT_NEEDED, never loads it if absent) with self-recursion
   * guard before falling back to the zlib 1.3-verified builtin MIT SW path.
   */
  if (!fb->crc32_fn || !fb->adler32_fn) {
    void *zhandle = dlopen("libz.so.1", RTLD_LAZY | RTLD_NOLOAD);
    if (zhandle != NULL) {
      if (!fb->crc32_fn) {
        fb->crc32_fn = (kwfex_orig_crc32_fn)reject_self(
            dlsym(zhandle, "crc32"), (void *)&crc32);
      }
      if (!fb->crc32_z_fn) {
        fb->crc32_z_fn = (kwfex_orig_crc32_z_fn)reject_self(
            dlsym(zhandle, "crc32_z"), (void *)&crc32_z);
      }
      if (!fb->adler32_fn) {
        fb->adler32_fn = (kwfex_orig_adler32_fn)reject_self(
            dlsym(zhandle, "adler32"), (void *)&adler32);
      }
      if (!fb->adler32_z_fn) {
        fb->adler32_z_fn = (kwfex_orig_adler32_z_fn)reject_self(
            dlsym(zhandle, "adler32_z"), (void *)&adler32_z);
      }
      /* Keep zhandle pinned while cached fallback pointers remain live. */
    }
  }
}

static uint32_t parse_min_bytes_env(void) {
  const char *env = getenv("KWFEX_THUNK_ZLIB_MIN_BYTES");
  if (env == NULL || env[0] == '\0') {
    return 0u;
  }
  /* Reject leading whitespace or signs so negative values never wrap. */
  if (env[0] < '0' || env[0] > '9') {
    return 0u;
  }
  uint64_t val = 0u;
  for (const char *p = env; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9') {
      return 0u;
    }
    uint64_t digit = (uint64_t)(*p - '0');
    if (val > ((uint64_t)KWFEX_THUNK_V1_MAX_LEN - digit) / 10u) {
      return KWFEX_THUNK_V1_MAX_LEN;
    }
    val = val * 10u + digit;
  }
  return (uint32_t)val;
}

static void preload_init_once(void) {
  const int saved_errno = errno;
  kwfex_thunk_guest_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));

  resolve_orig_libz_fallbacks(&cfg.fallbacks);

  const char *env = getenv("KWFEX_THUNK_ZLIB");
  cfg.enabled = (env != NULL && strcmp(env, "1") == 0) ? 1 : 0;
  cfg.max_chunk_bytes = KWFEX_THUNK_V1_MAX_LEN;
  cfg.min_thunk_bytes = parse_min_bytes_env();
  if (cfg.enabled) {
    cfg.transport.ctx = NULL;
    cfg.transport.submit_packet = resolve_kwfex_submit_v1();
  }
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
