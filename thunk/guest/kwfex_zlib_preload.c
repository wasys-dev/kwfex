/* SPDX-License-Identifier: MIT */
/*
 * Optional LD_PRELOAD shim exposing ordinary zlib checksum symbols.
 *
 * Strictly opt-in:
 * - Only activates when KWFEX_THUNK_ZLIB=1 is set in the guest environment.
 * - Thread-safe one-time initialization via pthread_once() publishes an
 *   immutable fast-path state (release store) before any caller can observe
 *   readiness.
 * - Fast small-buffer path (before any mutex lock, config copy, or atomic
 *   stats RMW): when ready && !stats_active && (!enabled || len < min_bytes)
 *   and real guest libz is resolved, invokes real guest libz directly with
 *   exact zlib 1.3 semantics and errno preservation.
 * - Probe TU mode (when kwfex_thunk_probe_dump_stats is linked AND
 *   KWFEX_THUNK_STATS_DUMP=1) disables the stats-bypass fast path so exact
 *   fallback_disabled / fallback_below_threshold / thunk_ok accounting stays
 *   100% accurate.
 * - Supports opt-in weak dynamic symbol `kwfex_submit_v1` (exact
 *   kwfex_thunk_submit_packet_fn signature, ctx=NULL) only when enabled.
 * - Resolves guest libz via dlsym(RTLD_NEXT) + dlopen("libz.so.1", RTLD_NOLOAD)
 *   fallback (self-recursion guarded; never adds libz.so.1 to DT_NEEDED),
 *   and preserves the zlib 1.3-verified builtin MIT SW fallback if absent.
 * - No global opcode takeover; no FEX/wafex dependency; no test transport hooks.
 */
#define _GNU_SOURCE
#include "kwfex_zlib_thunk.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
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

/* Optional weak symbol defined ONLY when kwfex_zlib_preload_probe.c is linked. */
extern void kwfex_thunk_probe_dump_stats(void) __attribute__((weak));

uLong crc32(uLong crc, const Bytef *buf, uInt len);
uLong crc32_z(uLong crc, const Bytef *buf, z_size_t len);
uLong adler32(uLong adler, const Bytef *buf, uInt len);
uLong adler32_z(uLong adler, const Bytef *buf, z_size_t len);

static pthread_once_t g_preload_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_lazy_sym_lock = PTHREAD_MUTEX_INITIALIZER;

/* Immutable control flags written once inside pthread_once before g_fast_ready=1 (release). */
static _Atomic int g_fast_ready;
static int g_fast_enabled;
static int g_fast_stats_active;
static uint32_t g_fast_min_crc32_bytes;
static uint32_t g_fast_min_adler32_bytes;
static kwfex_thunk_guest_config_t g_init_cfg;

/* Function pointers may be lazily populated once via RTLD_NOLOAD (release/acquire). */
static _Atomic(kwfex_orig_crc32_fn) g_fast_crc32;
static _Atomic(kwfex_orig_crc32_z_fn) g_fast_crc32_z;
static _Atomic(kwfex_orig_adler32_fn) g_fast_adler32;
static _Atomic(kwfex_orig_adler32_z_fn) g_fast_adler32_z;

static void *reject_self(void *sym, void *self_sym) {
  return (sym == self_sym) ? NULL : sym;
}

static int resolve_libz_noload_into(kwfex_thunk_guest_fallbacks_t *fb) {
  int updated = 0;
  void *zhandle = dlopen("libz.so.1", RTLD_LAZY | RTLD_NOLOAD);
  if (zhandle == NULL) {
    return 0;
  }
  if (!fb->crc32_fn) {
    fb->crc32_fn = (kwfex_orig_crc32_fn)reject_self(
        dlsym(zhandle, "crc32"), (void *)&crc32);
    if (fb->crc32_fn) updated = 1;
  }
  if (!fb->crc32_z_fn) {
    fb->crc32_z_fn = (kwfex_orig_crc32_z_fn)reject_self(
        dlsym(zhandle, "crc32_z"), (void *)&crc32_z);
    if (fb->crc32_z_fn) updated = 1;
  }
  if (!fb->adler32_fn) {
    fb->adler32_fn = (kwfex_orig_adler32_fn)reject_self(
        dlsym(zhandle, "adler32"), (void *)&adler32);
    if (fb->adler32_fn) updated = 1;
  }
  if (!fb->adler32_z_fn) {
    fb->adler32_z_fn = (kwfex_orig_adler32_z_fn)reject_self(
        dlsym(zhandle, "adler32_z"), (void *)&adler32_z);
    if (fb->adler32_z_fn) updated = 1;
  }
  /* Keep zhandle pinned while cached fallback pointers remain live. */
  return updated;
}

static void publish_fast_syms(const kwfex_thunk_guest_fallbacks_t *fb) {
  atomic_store_explicit(&g_fast_crc32, fb->crc32_fn, memory_order_release);
  atomic_store_explicit(&g_fast_crc32_z, fb->crc32_z_fn, memory_order_release);
  atomic_store_explicit(&g_fast_adler32, fb->adler32_fn, memory_order_release);
  atomic_store_explicit(&g_fast_adler32_z, fb->adler32_z_fn, memory_order_release);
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

  if (!fb->crc32_fn || !fb->adler32_fn) {
    (void)resolve_libz_noload_into(fb);
  }
}

static kwfex_thunk_submit_packet_fn resolve_kwfex_submit_v1(void) {
  kwfex_thunk_submit_packet_fn fn = &kwfex_submit_v1;
  if (fn == NULL) {
    fn = (kwfex_thunk_submit_packet_fn)dlsym(RTLD_DEFAULT, "kwfex_submit_v1");
  }
  return fn;
}

static uint32_t parse_threshold_env_opt(const char *name, int *out_set) {
  if (out_set) *out_set = 0;
  const char *env = getenv(name);
  if (env == NULL || env[0] == '\0') {
    return 0u;
  }
  if (env[0] < '0' || env[0] > '9') {
    return 0u;
  }
  uint64_t val = 0u;
  for (const char *p = env; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9') {
      return 0u;
    }
    uint64_t digit = (uint64_t)(*p - '0');
    if (val > ((uint64_t)KWFEX_THUNK_V1_OP_DISABLED_THRESHOLD - digit) / 10u) {
      if (out_set) *out_set = 1;
      return KWFEX_THUNK_V1_OP_DISABLED_THRESHOLD;
    }
    val = val * 10u + digit;
  }
  if (out_set) *out_set = 1;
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
  cfg.min_thunk_bytes = parse_threshold_env_opt("KWFEX_THUNK_ZLIB_MIN_BYTES", NULL);
  int crc_set = 0;
  int adler_set = 0;
  uint32_t crc_min = parse_threshold_env_opt("KWFEX_THUNK_ZLIB_MIN_CRC_BYTES", &crc_set);
  uint32_t adler_min = parse_threshold_env_opt("KWFEX_THUNK_ZLIB_MIN_ADLER_BYTES", &adler_set);
  if (crc_set) {
    cfg.min_crc32_bytes = crc_min;
    cfg.min_crc32_bytes_set = 1u;
  }
  if (adler_set) {
    cfg.min_adler32_bytes = adler_min;
    cfg.min_adler32_bytes_set = 1u;
  }
  if (cfg.enabled) {
    cfg.transport.ctx = NULL;
    cfg.transport.submit_packet = resolve_kwfex_submit_v1();
  }

  /* Only honor stats-dump mode when the separate probe TU is linked. */
  const char *dump_env = (&kwfex_thunk_probe_dump_stats != NULL)
      ? getenv("KWFEX_THUNK_STATS_DUMP")
      : NULL;
  const int stats_active = (dump_env != NULL && strcmp(dump_env, "1") == 0) ? 1 : 0;

  (void)kwfex_thunk_guest_configure(&cfg);

  g_init_cfg = cfg;
  g_fast_enabled = cfg.enabled;
  g_fast_stats_active = stats_active;
  g_fast_min_crc32_bytes = cfg.min_crc32_bytes_set ? cfg.min_crc32_bytes : cfg.min_thunk_bytes;
  g_fast_min_adler32_bytes = cfg.min_adler32_bytes_set ? cfg.min_adler32_bytes : cfg.min_thunk_bytes;
  publish_fast_syms(&cfg.fallbacks);
  atomic_store_explicit(&g_fast_ready, 1, memory_order_release);
  errno = saved_errno;
}

static void try_lazy_resolve_libz_if_missing(void) {
  if (atomic_load_explicit(&g_fast_crc32, memory_order_acquire) != NULL &&
      atomic_load_explicit(&g_fast_adler32, memory_order_acquire) != NULL) {
    return;
  }
  const int saved_errno = errno;
  pthread_mutex_lock(&g_lazy_sym_lock);
  if (resolve_libz_noload_into(&g_init_cfg.fallbacks)) {
    (void)kwfex_thunk_guest_configure(&g_init_cfg);
    publish_fast_syms(&g_init_cfg.fallbacks);
  }
  pthread_mutex_unlock(&g_lazy_sym_lock);
  errno = saved_errno;
}

static void ensure_preload_init(void) {
  const int saved_errno = errno;
  (void)pthread_once(&g_preload_once, preload_init_once);
  try_lazy_resolve_libz_if_missing();
  errno = saved_errno;
}

static inline int fast_should_bypass(uint64_t len, uint32_t op_min) {
  return !g_fast_enabled ||
         op_min >= KWFEX_THUNK_V1_OP_DISABLED_THRESHOLD ||
         len < (uint64_t)op_min;
}

uLong crc32(uLong crc, const Bytef *buf, uInt len) {
  if (__builtin_expect(
          atomic_load_explicit(&g_fast_ready, memory_order_acquire) != 0 &&
              !g_fast_stats_active &&
              fast_should_bypass((uint64_t)len, g_fast_min_crc32_bytes),
          1)) {
    kwfex_orig_crc32_fn fn = atomic_load_explicit(&g_fast_crc32, memory_order_acquire);
    if (__builtin_expect(fn != NULL, 1)) {
      return fn(crc, buf, len);
    }
  }
  ensure_preload_init();
  return kwfex_thunk_crc32(crc, buf, len);
}

uLong crc32_z(uLong crc, const Bytef *buf, z_size_t len) {
  if (__builtin_expect(
          atomic_load_explicit(&g_fast_ready, memory_order_acquire) != 0 &&
              !g_fast_stats_active &&
              fast_should_bypass((uint64_t)len, g_fast_min_crc32_bytes),
          1)) {
    kwfex_orig_crc32_z_fn fn_z = atomic_load_explicit(&g_fast_crc32_z, memory_order_acquire);
    if (__builtin_expect(fn_z != NULL, 1)) {
      return fn_z(crc, buf, len);
    }
    kwfex_orig_crc32_fn fn = atomic_load_explicit(&g_fast_crc32, memory_order_acquire);
    if (fn != NULL && len <= (z_size_t)UINT_MAX) {
      return fn(crc, buf, (uInt)len);
    }
  }
  ensure_preload_init();
  return kwfex_thunk_crc32_z(crc, buf, len);
}

uLong adler32(uLong adler, const Bytef *buf, uInt len) {
  if (__builtin_expect(
          atomic_load_explicit(&g_fast_ready, memory_order_acquire) != 0 &&
              !g_fast_stats_active &&
              fast_should_bypass((uint64_t)len, g_fast_min_adler32_bytes),
          1)) {
    kwfex_orig_adler32_fn fn = atomic_load_explicit(&g_fast_adler32, memory_order_acquire);
    if (__builtin_expect(fn != NULL, 1)) {
      return fn(adler, buf, len);
    }
  }
  ensure_preload_init();
  return kwfex_thunk_adler32(adler, buf, len);
}

uLong adler32_z(uLong adler, const Bytef *buf, z_size_t len) {
  if (__builtin_expect(
          atomic_load_explicit(&g_fast_ready, memory_order_acquire) != 0 &&
              !g_fast_stats_active &&
              fast_should_bypass((uint64_t)len, g_fast_min_adler32_bytes),
          1)) {
    kwfex_orig_adler32_z_fn fn_z = atomic_load_explicit(&g_fast_adler32_z, memory_order_acquire);
    if (__builtin_expect(fn_z != NULL, 1)) {
      return fn_z(adler, buf, len);
    }
    kwfex_orig_adler32_fn fn = atomic_load_explicit(&g_fast_adler32, memory_order_acquire);
    if (fn != NULL && len <= (z_size_t)UINT_MAX) {
      return fn(adler, buf, (uInt)len);
    }
  }
  ensure_preload_init();
  return kwfex_thunk_adler32_z(adler, buf, len);
}

#endif /* KWFEX_THUNK_EXPORT_ZLIB_SYMBOLS */
