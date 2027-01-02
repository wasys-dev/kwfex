/* SPDX-License-Identifier: MIT
 *
 * KTX2-MEM1 Live Wine win32u/freetype.c Consumer Implementation (KWXC ABI 10).
 *
 * Compiles cleanly standalone or linked into Wine's `dlls/win32u` with
 * `-std=c11 -Wall -Wextra -Werror`. Zero external dependencies beyond libc.
 */
#if 0
#pragma makedep unix
#endif

#include "ktx2_win32u_consumer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__unix__) || defined(__APPLE__)
#include <unistd.h>
#endif

struct __attribute__((packed)) kwfex_ktx2_w32_env_v1 {
  uint32_t op;
  uint32_t flags;
  uint64_t req_va;
  uint64_t aux_va;
  uint32_t aux_len;
  int32_t  status_out;
};

_Static_assert(sizeof(struct kwfex_ktx2_w32_env_v1) == 32u, "env == 32");

static int g_ktx2_w32_env_state = -1; /* -1=uninit, 0=off, 1=on */
static int g_ktx2_w32_log_stats_state = -1; /* -1=uninit, 0=off, 1=on */
static long g_ktx2_w32_proc_pid = 0;
static kwfex_ktx2_w32_counters_t g_proc_cnt;
static uint64_t g_proc_live_handles[64];
static __thread kwfex_ktx2_w32_counters_t g_tls_cnt;

static inline long ktx2_w32_cur_pid(void);
static inline void ktx2_w32_maybe_log_first_hit(uint32_t op);
static inline void ktx2_w32_sync_proc_pid(void) {
  const long pid = ktx2_w32_cur_pid();
  if (__builtin_expect(__atomic_load_n(&g_ktx2_w32_proc_pid, __ATOMIC_RELAXED) == pid, 1)) return;
  __atomic_store_n(&g_ktx2_w32_proc_pid, pid, __ATOMIC_RELAXED);
  memset(&g_proc_cnt, 0, sizeof(g_proc_cnt));
  memset(g_proc_live_handles, 0, sizeof(g_proc_live_handles));
}

static inline void ktx2_w32_track_handle_add(uint64_t h) {
  if (!h) return;
  ktx2_w32_sync_proc_pid();
  for (uint32_t i = 0u; i < 64u; ++i) {
    uint64_t exp = 0u;
    if (__atomic_compare_exchange_n(&g_proc_live_handles[i], &exp, h, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
      return;
    }
  }
}

static inline void ktx2_w32_track_handle_remove(uint64_t h) {
  if (!h) return;
  ktx2_w32_sync_proc_pid();
  for (uint32_t i = 0u; i < 64u; ++i) {
    if (__atomic_load_n(&g_proc_live_handles[i], __ATOMIC_RELAXED) == h) {
      uint64_t exp = h;
      __atomic_compare_exchange_n(&g_proc_live_handles[i], &exp, 0u, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
      return;
    }
  }
}

#define KTX2_CNT_ADD(field, delta) do { \
  ktx2_w32_sync_proc_pid(); \
  g_tls_cnt.field += (uint64_t)(delta); \
  __atomic_fetch_add(&g_proc_cnt.field, (uint64_t)(delta), __ATOMIC_RELAXED); \
} while (0)
#define KTX2_CNT_INC(field) KTX2_CNT_ADD(field, 1u)

typedef struct ktx2_w32_face_cache_t {
  const void *font_mem;
  uint32_t    font_size;
  uint64_t    fingerprint;
  uint64_t    handle;
  uint64_t    last_use;
} ktx2_w32_face_cache_t;

/* Fast 64-bit word-at-a-time FNV-1a content fingerprint (size + first 256 B +
 * last 256 B) so munmap()+re-mmap() of a different same-sized font at the same
 * VA never hits stale, while cutting serial multiply rounds ~8x (64 vs 512)
 * on every kwfex_ktx2_w32_acquire_face() call. */
static inline uint64_t ktx2_w32_fnv_chunk(uint64_t h, const uint8_t *p, uint32_t len) {
  uint32_t i = 0u;
  for (; i + 8u <= len; i += 8u) {
    uint64_t w = 0u;
    memcpy(&w, p + i, sizeof(w));
    h ^= w;
    h *= 1099511628211ull;
  }
  for (; i < len; ++i) {
    h ^= (uint64_t)p[i];
    h *= 1099511628211ull;
  }
  return h;
}

static inline uint64_t ktx2_w32_font_fingerprint(const void *font_mem, uint32_t font_size) {
  const uint8_t *p = (const uint8_t *)font_mem;
  uint64_t h = 14695981039346656037ull;
  h ^= (uint64_t)font_size;
  h *= 1099511628211ull;
  const uint32_t head = font_size < 256u ? font_size : 256u;
  h = ktx2_w32_fnv_chunk(h, p, head);
  if (font_size > 256u) {
    const uint32_t tail_off = font_size > 512u ? (font_size - 256u) : 256u;
    h = ktx2_w32_fnv_chunk(h, p + tail_off, font_size - tail_off);
  }
  return h;
}

#define KTX2_W32_GGO_CACHE_SLOTS     128u
#define KTX2_W32_GGO_CACHE_MAX_BMP   512u
#define KTX2_W32_METRICS_CACHE_SLOTS 64u

typedef struct ktx2_w32_ggo_cache_entry_t {
  uint8_t                  valid;
  uint8_t                  has_bmp;
  uint16_t                 pad;
  uint32_t                 pixel_size;
  uint32_t                 char_or_glyph;
  uint32_t                 format;
  uint64_t                 face_handle;
  ktx2_glyph_outline_req_t req;
  uint8_t                  bmp[KTX2_W32_GGO_CACHE_MAX_BMP];
} ktx2_w32_ggo_cache_entry_t;

typedef struct ktx2_w32_metrics_cache_entry_t {
  uint8_t                 valid;
  uint8_t                 pad[3];
  uint32_t                pixel_size;
  uint64_t                face_handle;
  ktx2_text_metrics_req_t req;
} ktx2_w32_metrics_cache_entry_t;

static __thread ktx2_w32_face_cache_t g_tls_faces[KTX2_W32_MAX_FACES];
static __thread uint32_t g_tls_last_face_slot = 0u;
static __thread uint64_t g_tls_faces_clock = 0u;
static __thread long g_tls_faces_pid = 0;
static __thread ktx2_w32_ggo_cache_entry_t g_tls_ggo_cache[KTX2_W32_GGO_CACHE_SLOTS];
static __thread ktx2_w32_metrics_cache_entry_t g_tls_metrics_cache[KTX2_W32_METRICS_CACHE_SLOTS];

static inline uint32_t ktx2_w32_ggo_hash(
    uint64_t h, uint32_t px, uint32_t ch, uint32_t fmt) {
  uint64_t x = h ^ ((uint64_t)px * 0x9e3779b97f4a7c15ull)
                 ^ ((uint64_t)ch * 0xbf58476d1ce4e5b9ull)
                 ^ ((uint64_t)fmt * 0x94d049bb133111ebull);
  x ^= x >> 30u;
  x *= 0xbf58476d1ce4e5b9ull;
  x ^= x >> 27u;
  return (uint32_t)(x & (KTX2_W32_GGO_CACHE_SLOTS - 1u));
}

static inline uint32_t ktx2_w32_metrics_hash(uint64_t h, uint32_t px) {
  uint64_t x = h ^ ((uint64_t)px * 0x9e3779b97f4a7c15ull);
  x ^= x >> 30u;
  x *= 0xbf58476d1ce4e5b9ull;
  x ^= x >> 27u;
  return (uint32_t)(x & (KTX2_W32_METRICS_CACHE_SLOTS - 1u));
}

static inline void ktx2_w32_inv_face_caches(uint64_t h) {
  if (!h) return;
  for (uint32_t i = 0u; i < KTX2_W32_GGO_CACHE_SLOTS; ++i) {
    if (g_tls_ggo_cache[i].valid && g_tls_ggo_cache[i].face_handle == h) {
      g_tls_ggo_cache[i].valid = 0u;
      g_tls_ggo_cache[i].has_bmp = 0u;
    }
  }
  for (uint32_t i = 0u; i < KTX2_W32_METRICS_CACHE_SLOTS; ++i) {
    if (g_tls_metrics_cache[i].valid && g_tls_metrics_cache[i].face_handle == h) {
      g_tls_metrics_cache[i].valid = 0u;
    }
  }
}

static inline long ktx2_w32_cur_pid(void) {
#if defined(__unix__) || defined(__APPLE__)
  return (long)getpid();
#else
  return 1;
#endif
}

/* On fork(), child inherits parent's TLS face handles which belong to the parent
 * address space/context — drop them locally WITHOUT issuing DONE_FACE (op=11). */
static inline void ktx2_w32_check_fork(void) {
  const long pid = ktx2_w32_cur_pid();
  if (__builtin_expect(g_tls_faces_pid == pid, 1)) return;
  if (g_tls_faces_pid != 0) {
    memset(g_tls_faces, 0, sizeof(g_tls_faces));
    memset(g_tls_ggo_cache, 0, sizeof(g_tls_ggo_cache));
    memset(g_tls_metrics_cache, 0, sizeof(g_tls_metrics_cache));
    g_tls_last_face_slot = 0u;
    g_tls_faces_clock = 0u;
    KTX2_CNT_INC(fork_invalidations);
  }
  g_tls_faces_pid = pid;
}

#ifdef KWFEX_KTX2_W32_CALL_OVERRIDE
extern int32_t kwfex_ktx2_w32_mock_call(uint32_t op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len);
#endif
#ifdef KWFEX_KTX2_W32_C2_MOCK_DISPATCH
extern uint64_t kwfex_ktx2_w32_mock_c2_dispatch(
    uint64_t rax, uint64_t rbx, uint64_t rcx, uint64_t rdx,
    uint64_t rsi, uint64_t rdi, uint64_t *out_rdx);
#endif

static inline int32_t ktx2_w32_cpuid_call(
    uint32_t op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len) {
  ktx2_w32_maybe_log_first_hit(op);
#ifdef KWFEX_KTX2_W32_CALL_OVERRIDE
  return kwfex_ktx2_w32_mock_call(op, req_va, aux_va, aux_len);
#else
  struct kwfex_ktx2_w32_env_v1 env;
  env.op = op;
  env.flags = 0u;
  env.req_va = req_va;
  env.aux_va = aux_va;
  env.aux_len = aux_len;
  env.status_out = 0;

#if defined(__x86_64__) && defined(__GNUC__) && defined(KWFEX_COARSE_USE_C2_ENVELOPE)
  struct kwfex_c2_call_envelope_v {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t args_bytes;
    uint64_t args_va;
    uint64_t result_va;
  };
  struct kwfex_c2_coarse_args40 {
    uint64_t magic;
    uint64_t env_va;
    uint64_t aux_va;
    uint32_t aux_len;
    uint32_t op;
    uint64_t flags;
  };
  _Static_assert(sizeof(struct kwfex_c2_call_envelope_v) == 32u, "c2 env == 32");
  _Static_assert(sizeof(struct kwfex_c2_coarse_args40) == 40u, "c2 args40 == 40");

  struct kwfex_c2_coarse_args40 args;
  args.magic = (uint64_t)KWFEX_ABI10_CPUID_COARSE_LEAF;
  args.env_va = (uint64_t)(uintptr_t)&env;
  args.aux_va = aux_va;
  args.aux_len = aux_len;
  args.op = op;
  args.flags = 0ULL;

  uint64_t status_out = 0ULL;
  struct kwfex_c2_call_envelope_v c2env;
  c2env.magic = 0x4b574654U;
  c2env.version = 1U;
  c2env.op = 1U;
  c2env.args_bytes = (uint32_t)sizeof(args);
  c2env.args_va = (uint64_t)(uintptr_t)&args;
  c2env.result_va = (uint64_t)(uintptr_t)&status_out;

#ifdef KWFEX_KTX2_W32_C2_MOCK_DISPATCH
  uint64_t rax = 0x40004b57ULL;
  uint64_t rbx = 1ULL;
  uint64_t rcx = 0x4b564b32ULL;
  uint64_t rdx = (uint64_t)(uintptr_t)&c2env;
  uint64_t rsi = (uint64_t)(uintptr_t)&status_out;
  uint64_t rdi = 2ULL;
  uint64_t out_rdx = 0ULL;
  rax = kwfex_ktx2_w32_mock_c2_dispatch(rax, rbx, rcx, rdx, rsi, rdi, &out_rdx);
  rdx = out_rdx;
#else
  register uint64_t rax __asm__("rax") = 0x40004b57ULL;
  register uint64_t rbx __asm__("rbx") = 1ULL;
  register uint64_t rcx __asm__("rcx") = 0x4b564b32ULL;
  register uint64_t rdx __asm__("rdx") = (uint64_t)(uintptr_t)&c2env;
  register uint64_t rsi __asm__("rsi") = (uint64_t)(uintptr_t)&status_out;
  register uint64_t rdi __asm__("rdi") = 2ULL;
  register uint64_t r8  __asm__("r8")  = 0ULL;
  register uint64_t r9  __asm__("r9")  = 0ULL;
  register uint64_t r10 __asm__("r10") = 0ULL;
  __asm__ volatile(
      "cpuid"
      : "+r"(rax), "+r"(rbx), "+r"(rcx), "+r"(rdx),
        "+r"(rsi), "+r"(rdi), "+r"(r8), "+r"(r9), "+r"(r10)
      :
      : "r11", "memory", "cc");
#endif
  if (rdx != 1ULL) return -8;
  return env.status_out != 0 ? env.status_out : (int32_t)(uint32_t)(rax & 0xffffffffULL);
#elif defined(__x86_64__) && defined(__GNUC__)
  uint32_t eax = KWFEX_ABI10_CPUID_COARSE_LEAF;
  uint32_t ebx = (uint32_t)((uintptr_t)&env & 0xffffffffu);
  uint32_t ecx = (uint32_t)((uint64_t)(uintptr_t)&env >> 32u);
  uint32_t edx = op;
  __asm__ volatile(
      "cpuid"
      : "+a"(eax), "+b"(ebx), "+c"(ecx), "+d"(edx)
      :
      : "memory");
  return env.status_out != 0 ? env.status_out : (int32_t)eax;
#else
  (void)env;
  return -KWFEX_CF_ST_BAD_ARG;
#endif
#endif
}

static int g_ktx2_w32_log_stats_reg = 0;
static long g_ktx2_w32_log_stats_pid = 0;
static long g_ktx2_w32_dumped_pid = 0;
static long g_ktx2_w32_first_hit_pid = 0;

static inline void ktx2_w32_write_stderr(const char *buf, size_t len) {
#if defined(__unix__) || defined(__APPLE__)
  size_t off = 0u;
  while (off < len) {
    ssize_t w = write(STDERR_FILENO, buf + off, len - off);
    if (w <= 0) break;
    off += (size_t)w;
  }
#else
  fwrite(buf, 1u, len, stderr);
  fflush(stderr);
#endif
}

static inline int ktx2_w32_log_stats_enabled(void) {
  int st = __atomic_load_n(&g_ktx2_w32_log_stats_state, __ATOMIC_RELAXED);
  if (__builtin_expect(st >= 0, 1)) return st;
  const char *ls = getenv("KWFEX_KTX2_LOG_STATS");
  st = (ls && ls[0] == '1') ? 1 : 0;
  __atomic_store_n(&g_ktx2_w32_log_stats_state, st, __ATOMIC_RELAXED);
  return st;
}

static inline void ktx2_w32_maybe_log_first_hit(uint32_t op) {
  if (__builtin_expect(!ktx2_w32_log_stats_enabled(), 1)) return;
  const long pid = ktx2_w32_cur_pid();
  if (__builtin_expect(__atomic_load_n(&g_ktx2_w32_first_hit_pid, __ATOMIC_RELAXED) == pid, 1)) return;
  long prev = __atomic_exchange_n(&g_ktx2_w32_first_hit_pid, pid, __ATOMIC_RELAXED);
  if (prev == pid) return;
  char buf[96];
  int n = snprintf(buf, sizeof(buf), "KTX2_W32_FIRST_HIT pid=%ld op=%u\n", pid, (unsigned)op);
  if (n > 0) {
    size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1u;
    ktx2_w32_write_stderr(buf, len);
  }
}

void kwfex_ktx2_w32_dump_stats(void) {
  ktx2_w32_sync_proc_pid();
  char buf[384];
  int n = snprintf(
      buf, sizeof(buf),
      "KTX2_W32_STATS pid=%ld calls=%llu face_loads=%llu face_hits=%llu "
      "face_evictions=%llu fork_inv=%llu measure=%llu metrics=%llu "
      "metrics_hits=%llu metrics_misses=%llu "
      "ggo=%llu ggo_hits=%llu ggo_misses=%llu ggo_batch=%llu ggo_glyphs=%llu abc=%llu fallbacks=%llu\n",
      ktx2_w32_cur_pid(),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.calls, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.face_loads, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.face_hits, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.face_evictions, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.fork_invalidations, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.measure_calls, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.metrics_calls, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.metrics_cache_hits, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.metrics_cache_misses, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.ggo_calls, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.ggo_cache_hits, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.ggo_cache_misses, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.ggo_batch_calls, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.ggo_batch_glyphs, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.abc_calls, __ATOMIC_RELAXED),
      (unsigned long long)__atomic_load_n(&g_proc_cnt.fallbacks, __ATOMIC_RELAXED));
  if (n > 0) {
    size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1u;
    ktx2_w32_write_stderr(buf, len);
  }
}

static void ktx2_w32_release_proc_handles(void) {
  const long pid = ktx2_w32_cur_pid();
  if (__atomic_load_n(&g_ktx2_w32_proc_pid, __ATOMIC_RELAXED) != pid) return;
  for (uint32_t i = 0u; i < 64u; ++i) {
    uint64_t h = __atomic_exchange_n(&g_proc_live_handles[i], 0u, __ATOMIC_RELAXED);
    if (h != 0u) {
      ktx2_w32_cpuid_call(KTX2_W32_OP_DONE_FACE, 0u, h, 0u);
    }
  }
}

static void ktx2_w32_exit_dump_stats(void) {
  const long pid = ktx2_w32_cur_pid();
  if (__atomic_load_n(&g_ktx2_w32_log_stats_pid, __ATOMIC_RELAXED) != pid) return;
  if (__atomic_exchange_n(&g_ktx2_w32_dumped_pid, pid, __ATOMIC_RELAXED) == pid) return;
  if (ktx2_w32_log_stats_enabled()) {
    kwfex_ktx2_w32_dump_stats();
  }
  ktx2_w32_release_proc_handles();
}

#if defined(__GNUC__)
__attribute__((destructor))
static void ktx2_w32_dtor_dump_stats(void) {
  ktx2_w32_exit_dump_stats();
}
#endif

static inline void ktx2_w32_maybe_register_log_stats(void) {
  if (!g_ktx2_w32_log_stats_reg) {
    __atomic_store_n(&g_ktx2_w32_log_stats_pid, ktx2_w32_cur_pid(), __ATOMIC_RELAXED);
    g_ktx2_w32_log_stats_reg = 1;
    atexit(ktx2_w32_exit_dump_stats);
  }
}

int kwfex_ktx2_w32_enabled(void) {
  int st = g_ktx2_w32_env_state;
  if (__builtin_expect(st >= 0, 1)) return st;
#if defined(__x86_64__) && defined(__GNUC__)
  const char *e = getenv("KWFEX_KTX2_WIN32U");
  st = (e && e[0] == '1') ? 1 : 0;
  if (st == 1) ktx2_w32_maybe_register_log_stats();
#else
  st = 0;
#endif
  g_ktx2_w32_env_state = st;
  return st;
}

void kwfex_ktx2_w32_reset_env_cache(void) {
  g_ktx2_w32_env_state = -1;
  __atomic_store_n(&g_ktx2_w32_log_stats_state, -1, __ATOMIC_RELAXED);
}

void kwfex_ktx2_w32_get_counters(kwfex_ktx2_w32_counters_t *out) {
  if (out) *out = g_tls_cnt;
}

void kwfex_ktx2_w32_reset_counters(void) {
  memset(&g_tls_cnt, 0, sizeof(g_tls_cnt));
  memset(&g_proc_cnt, 0, sizeof(g_proc_cnt));
}

uint64_t kwfex_ktx2_w32_get_cached_face(const void *font_mem, uint32_t font_size) {
  if (!kwfex_ktx2_w32_enabled() || !font_mem || font_size == 0u) return 0u;
  ktx2_w32_check_fork();
  const uint64_t fp = ktx2_w32_font_fingerprint(font_mem, font_size);
  const uint32_t mru = g_tls_last_face_slot;
  if (mru < KTX2_W32_MAX_FACES &&
      g_tls_faces[mru].handle != 0u &&
      g_tls_faces[mru].font_mem == font_mem &&
      g_tls_faces[mru].font_size == font_size &&
      g_tls_faces[mru].fingerprint == fp) {
    g_tls_faces[mru].last_use = ++g_tls_faces_clock;
    KTX2_CNT_INC(face_hits);
    return g_tls_faces[mru].handle;
  }
  for (uint32_t i = 0u; i < KTX2_W32_MAX_FACES; ++i) {
    if (i == mru) continue;
    if (g_tls_faces[i].handle != 0u &&
        g_tls_faces[i].font_mem == font_mem &&
        g_tls_faces[i].font_size == font_size &&
        g_tls_faces[i].fingerprint == fp) {
      g_tls_last_face_slot = i;
      g_tls_faces[i].last_use = ++g_tls_faces_clock;
      KTX2_CNT_INC(face_hits);
      return g_tls_faces[i].handle;
    }
  }
  return 0u;
}

void kwfex_ktx2_w32_evict_font_mem(const void *font_mem) {
  if (!kwfex_ktx2_w32_enabled() || !font_mem) return;
  ktx2_w32_check_fork();
  for (uint32_t i = 0u; i < KTX2_W32_MAX_FACES; ++i) {
    if (g_tls_faces[i].handle != 0u && g_tls_faces[i].font_mem == font_mem) {
      ktx2_w32_inv_face_caches(g_tls_faces[i].handle);
      ktx2_w32_cpuid_call(KTX2_W32_OP_DONE_FACE, 0u, g_tls_faces[i].handle, 0u);
      ktx2_w32_track_handle_remove(g_tls_faces[i].handle);
      KTX2_CNT_INC(face_evictions);
      memset(&g_tls_faces[i], 0, sizeof(g_tls_faces[i]));
    }
  }
}

/* Pre-touch one byte per 4 KiB page on OP_LOAD_FONT cache miss only (zero cost
 * on face_hits) so freshly mmap()'d font files resolve natively in guest Linux
 * instead of triggering ~150 KWXC->Wasm->JS->unkernel demand-fault restarts. */
static inline void ktx2_w32_pretouch_font_pages(const void *font_mem, uint32_t font_size) {
  const uint8_t *p = (const uint8_t *)font_mem;
  volatile uint8_t sink = 0u;
  for (uint32_t off = 0u; off < font_size; off += 4096u) {
    sink ^= p[off];
  }
  sink ^= p[font_size - 1u];
  (void)sink;
}

int32_t kwfex_ktx2_w32_acquire_face(
    const void *font_mem, uint32_t font_size, uint64_t *out_handle) {
  if (!kwfex_ktx2_w32_enabled() || !font_mem || font_size == 0u || !out_handle) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  ktx2_w32_check_fork();
  const uint64_t fp = ktx2_w32_font_fingerprint(font_mem, font_size);
  const uint32_t mru = g_tls_last_face_slot;
  if (mru < KTX2_W32_MAX_FACES &&
      g_tls_faces[mru].handle != 0u &&
      g_tls_faces[mru].font_mem == font_mem &&
      g_tls_faces[mru].font_size == font_size &&
      g_tls_faces[mru].fingerprint == fp) {
    g_tls_faces[mru].last_use = ++g_tls_faces_clock;
    KTX2_CNT_INC(face_hits);
    *out_handle = g_tls_faces[mru].handle;
    return KWFEX_CF_ST_OK;
  }
  for (uint32_t i = 0u; i < KTX2_W32_MAX_FACES; ++i) {
    if (g_tls_faces[i].handle != 0u && g_tls_faces[i].font_mem == font_mem) {
      if (g_tls_faces[i].font_size == font_size &&
          g_tls_faces[i].fingerprint == fp) {
        g_tls_last_face_slot = i;
        g_tls_faces[i].last_use = ++g_tls_faces_clock;
        KTX2_CNT_INC(face_hits);
        *out_handle = g_tls_faces[i].handle;
        return KWFEX_CF_ST_OK;
      }
      /* Same VA reused with different font size/content -> evict stale handle first! */
      ktx2_w32_inv_face_caches(g_tls_faces[i].handle);
      ktx2_w32_cpuid_call(KTX2_W32_OP_DONE_FACE, 0u, g_tls_faces[i].handle, 0u);
      ktx2_w32_track_handle_remove(g_tls_faces[i].handle);
      KTX2_CNT_INC(face_evictions);
      memset(&g_tls_faces[i], 0, sizeof(g_tls_faces[i]));
    }
  }
  ktx2_w32_pretouch_font_pages(font_mem, font_size);
  uint64_t h = 0u;
  KTX2_CNT_INC(calls);
  KTX2_CNT_INC(face_loads);
  const int32_t rc = ktx2_w32_cpuid_call(
      KTX2_W32_OP_LOAD_FONT, (uint64_t)(uintptr_t)font_mem, (uint64_t)(uintptr_t)&h, font_size);
  if (rc != 0 || h == 0u) {
    KTX2_CNT_INC(fallbacks);
    return rc != 0 ? rc : -KWFEX_CF_ST_PROT;
  }
  ktx2_w32_track_handle_add(h);
  uint32_t slot = KTX2_W32_MAX_FACES;
  for (uint32_t i = 0u; i < KTX2_W32_MAX_FACES; ++i) {
    if (g_tls_faces[i].handle == 0u) { slot = i; break; }
  }
  if (slot == KTX2_W32_MAX_FACES) {
    /* All 8 slots occupied -> evict LRU slot calling DONE_FACE (op=11). */
    slot = 0u;
    for (uint32_t i = 1u; i < KTX2_W32_MAX_FACES; ++i) {
      if (g_tls_faces[i].last_use < g_tls_faces[slot].last_use) slot = i;
    }
    ktx2_w32_inv_face_caches(g_tls_faces[slot].handle);
    ktx2_w32_cpuid_call(KTX2_W32_OP_DONE_FACE, 0u, g_tls_faces[slot].handle, 0u);
    ktx2_w32_track_handle_remove(g_tls_faces[slot].handle);
    KTX2_CNT_INC(face_evictions);
  }
  g_tls_faces[slot].font_mem = font_mem;
  g_tls_faces[slot].font_size = font_size;
  g_tls_faces[slot].fingerprint = fp;
  g_tls_faces[slot].handle = h;
  g_tls_faces[slot].last_use = ++g_tls_faces_clock;
  g_tls_last_face_slot = slot;
  *out_handle = h;
  return KWFEX_CF_ST_OK;
}

void kwfex_ktx2_w32_release_all_faces(void) {
  if (!kwfex_ktx2_w32_enabled()) return;
  ktx2_w32_check_fork();
  for (uint32_t i = 0u; i < KTX2_W32_MAX_FACES; ++i) {
    if (g_tls_faces[i].handle != 0u) {
      ktx2_w32_inv_face_caches(g_tls_faces[i].handle);
      ktx2_w32_cpuid_call(KTX2_W32_OP_DONE_FACE, 0u, g_tls_faces[i].handle, 0u);
      ktx2_w32_track_handle_remove(g_tls_faces[i].handle);
      memset(&g_tls_faces[i], 0, sizeof(g_tls_faces[i]));
    }
  }
}

int32_t kwfex_ktx2_w32_measure_utf16(
    uint64_t face_handle, const uint16_t *text, uint32_t text_units,
    uint32_t pixel_size, uint32_t flags, uint32_t direction,
    int32_t *out_adv_26_6, int32_t *out_width_px,
    int32_t *out_ascent_px, int32_t *out_descent_px,
    int32_t *out_advances_26_6, uint32_t out_advances_cap) {
  if (!kwfex_ktx2_w32_enabled() || face_handle == 0u || !text ||
      text_units == 0u || text_units > KTX2_MAX_UTF16_UNITS) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  ktx2_measure_utf16_req_t req;
  memset(&req, 0, sizeof(req));
  req.magic = KTX2_MEASURE_UTF16_MAGIC;
  req.version = KTX2_VERSION;
  req.text_units = text_units;
  req.pixel_size = pixel_size;
  req.face_handle = face_handle;
  req.text_va = (uint64_t)(uintptr_t)text;
  req.out_advances_va = (uint64_t)(uintptr_t)out_advances_26_6;
  req.out_advances_cap = out_advances_26_6 ? out_advances_cap : 0u;
  req.flags = flags;
  req.direction = direction;

  KTX2_CNT_INC(calls);
  KTX2_CNT_INC(measure_calls);
  const int32_t rc = ktx2_w32_cpuid_call(
      KTX2_W32_OP_MEASURE_UTF16, (uint64_t)(uintptr_t)&req, 0u, 0u);
  if (rc != 0) { KTX2_CNT_INC(fallbacks); return rc; }
  if (out_adv_26_6)   *out_adv_26_6   = req.out_advance_26_6;
  if (out_width_px)   *out_width_px   = req.out_width_px;
  if (out_ascent_px)  *out_ascent_px  = req.out_ascent_px;
  if (out_descent_px) *out_descent_px = req.out_descent_px;
  return KWFEX_CF_ST_OK;
}

int32_t kwfex_ktx2_w32_text_metrics(
    uint64_t face_handle, uint32_t pixel_size,
    const uint16_t *text, uint32_t text_units,
    uint16_t *out_gids, uint32_t out_gids_cap,
    ktx2_text_metrics_req_t *out_req) {
  if (!kwfex_ktx2_w32_enabled() || face_handle == 0u || text_units > KTX2_MAX_UTF16_UNITS) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  ktx2_w32_check_fork();

  const int metrics_only = (text == NULL || text_units == 0u);
  const uint32_t cidx = ktx2_w32_metrics_hash(face_handle, pixel_size);
  ktx2_w32_metrics_cache_entry_t *ce = &g_tls_metrics_cache[cidx];
  if (metrics_only && ce->valid &&
      ce->face_handle == face_handle &&
      ce->pixel_size == pixel_size) {
    KTX2_CNT_INC(metrics_cache_hits);
    if (out_req) {
      *out_req = ce->req;
      out_req->text_units = 0u;
      out_req->text_va = 0u;
      out_req->out_glyph_ids_va = 0u;
      out_req->out_glyph_ids_cap = 0u;
      out_req->out_glyphs_mapped = 0u;
    }
    return KWFEX_CF_ST_OK;
  }

  ktx2_text_metrics_req_t req;
  memset(&req, 0, sizeof(req));
  req.magic = KTX2_TEXT_METRICS_MAGIC;
  req.version = KTX2_VERSION;
  req.pixel_size = pixel_size;
  req.text_units = metrics_only ? 0u : text_units;
  req.face_handle = face_handle;
  req.text_va = (uint64_t)(uintptr_t)text;
  req.out_glyph_ids_va = (uint64_t)(uintptr_t)out_gids;
  req.out_glyph_ids_cap = out_gids ? out_gids_cap : 0u;

  KTX2_CNT_INC(calls);
  KTX2_CNT_INC(metrics_calls);
  KTX2_CNT_INC(metrics_cache_misses);
  const int32_t rc = ktx2_w32_cpuid_call(
      KTX2_W32_OP_GET_TEXT_METRICS, (uint64_t)(uintptr_t)&req, 0u, 0u);
  if (rc != 0) { KTX2_CNT_INC(fallbacks); return rc; }

  ce->valid = 1u;
  ce->pixel_size = pixel_size;
  ce->face_handle = face_handle;
  ce->req = req;
  ce->req.text_units = 0u;
  ce->req.text_va = 0u;
  ce->req.out_glyph_ids_va = 0u;
  ce->req.out_glyph_ids_cap = 0u;
  ce->req.out_glyphs_mapped = 0u;

  if (out_req) *out_req = req;
  return KWFEX_CF_ST_OK;
}

int32_t kwfex_ktx2_w32_glyph_outline(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_or_glyph,
    uint32_t format, uint8_t *out_bitmap, uint32_t out_bitmap_cap,
    ktx2_glyph_outline_req_t *out_req) {
  if (!kwfex_ktx2_w32_enabled() || face_handle == 0u) return -KWFEX_CF_ST_BAD_ARG;
  ktx2_w32_check_fork();

  const uint32_t cidx = ktx2_w32_ggo_hash(face_handle, pixel_size, char_or_glyph, format);
  ktx2_w32_ggo_cache_entry_t *ce = &g_tls_ggo_cache[cidx];
  const int wants_bmp = (out_bitmap != NULL && out_bitmap_cap > 0u);
  if (ce->valid &&
      ce->face_handle == face_handle &&
      ce->pixel_size == pixel_size &&
      ce->char_or_glyph == char_or_glyph &&
      ce->format == format) {
    const uint32_t nb = ce->req.out_bitmap_bytes;
    if (!wants_bmp || nb == 0u ||
        (ce->has_bmp && nb <= KTX2_W32_GGO_CACHE_MAX_BMP && out_bitmap_cap >= nb)) {
      if (wants_bmp && nb > 0u) memcpy(out_bitmap, ce->bmp, nb);
      KTX2_CNT_INC(ggo_cache_hits);
      if (out_req) {
        *out_req = ce->req;
        out_req->out_bitmap_va = (uint64_t)(uintptr_t)out_bitmap;
        out_req->out_bitmap_cap = wants_bmp ? out_bitmap_cap : 0u;
      }
      return KWFEX_CF_ST_OK;
    }
  }

  ktx2_glyph_outline_req_t req;
  memset(&req, 0, sizeof(req));
  req.magic = KTX2_GLYPH_OUTLINE_MAGIC;
  req.version = KTX2_VERSION;
  req.pixel_size = pixel_size;
  req.char_or_glyph = char_or_glyph;
  req.face_handle = face_handle;
  req.out_bitmap_va = (uint64_t)(uintptr_t)out_bitmap;
  req.out_bitmap_cap = wants_bmp ? out_bitmap_cap : 0u;
  req.format = format;

  KTX2_CNT_INC(calls);
  KTX2_CNT_INC(ggo_calls);
  KTX2_CNT_INC(ggo_cache_misses);
  const int32_t rc = ktx2_w32_cpuid_call(
      KTX2_W32_OP_GET_GLYPH_OUTLINE, (uint64_t)(uintptr_t)&req, 0u, 0u);
  if (rc != 0) { KTX2_CNT_INC(fallbacks); return rc; }

  const uint32_t nb = req.out_bitmap_bytes;
  if (nb == 0u) {
    ce->valid = 1u;
    ce->has_bmp = 0u;
    ce->pixel_size = pixel_size;
    ce->char_or_glyph = char_or_glyph;
    ce->format = format;
    ce->face_handle = face_handle;
    ce->req = req;
    ce->req.out_bitmap_va = 0u;
    ce->req.out_bitmap_cap = 0u;
  } else if (wants_bmp && nb <= KTX2_W32_GGO_CACHE_MAX_BMP && out_bitmap_cap >= nb) {
    ce->valid = 1u;
    ce->has_bmp = 1u;
    ce->pixel_size = pixel_size;
    ce->char_or_glyph = char_or_glyph;
    ce->format = format;
    ce->face_handle = face_handle;
    ce->req = req;
    ce->req.out_bitmap_va = 0u;
    ce->req.out_bitmap_cap = 0u;
    memcpy(ce->bmp, out_bitmap, nb);
  } else if (!wants_bmp &&
             !(ce->valid && ce->has_bmp && ce->face_handle == face_handle &&
               ce->pixel_size == pixel_size && ce->char_or_glyph == char_or_glyph &&
               ce->format == format)) {
    /* Cache size-probe results (out_bitmap == NULL, nb > 0) without clobbering a full bitmap entry. */
    ce->valid = 1u;
    ce->has_bmp = 0u;
    ce->pixel_size = pixel_size;
    ce->char_or_glyph = char_or_glyph;
    ce->format = format;
    ce->face_handle = face_handle;
    ce->req = req;
    ce->req.out_bitmap_va = 0u;
    ce->req.out_bitmap_cap = 0u;
  }
  if (out_req) *out_req = req;
  return KWFEX_CF_ST_OK;
}

int32_t kwfex_ktx2_w32_glyph_outline_batch(
    uint64_t face_handle, uint32_t pixel_size, uint32_t format,
    ktx2_ggo_batch_item_t *items, uint32_t item_count,
    uint8_t *out_bitmap, uint32_t out_bitmap_cap, uint32_t *out_bitmap_bytes) {
  if (!kwfex_ktx2_w32_enabled() || face_handle == 0u || !items ||
      item_count == 0u || item_count > KTX2_MAX_GGO_BATCH) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  ktx2_ggo_batch_req_t req;
  memset(&req, 0, sizeof(req));
  req.magic = KTX2_GGO_BATCH_MAGIC;
  req.version = KTX2_VERSION;
  req.item_count = item_count;
  req.pixel_size = pixel_size;
  req.face_handle = face_handle;
  req.items_va = (uint64_t)(uintptr_t)items;
  req.out_bitmap_va = (uint64_t)(uintptr_t)out_bitmap;
  req.out_bitmap_cap = out_bitmap ? out_bitmap_cap : 0u;
  req.format_and_face = format;

  KTX2_CNT_INC(calls);
  KTX2_CNT_INC(ggo_batch_calls);
  const int32_t rc = ktx2_w32_cpuid_call(
      KTX2_W32_OP_GET_GLYPH_OUTLINE_BATCH, (uint64_t)(uintptr_t)&req, 0u, 0u);
  if (rc != 0) { KTX2_CNT_INC(fallbacks); return rc; }
  KTX2_CNT_ADD(ggo_batch_glyphs, req.out_items_done);
  if (out_bitmap_bytes) *out_bitmap_bytes = req.out_bitmap_bytes;
  return KWFEX_CF_ST_OK;
}

int32_t kwfex_ktx2_w32_abc_widths(
    uint64_t face_handle, uint32_t pixel_size,
    uint32_t first_char, uint32_t char_count, ktx2_abc_entry_t *out_abc,
    ktx2_kern_pair_t *kern_pairs, uint32_t kern_pair_count) {
  if (!kwfex_ktx2_w32_enabled() || face_handle == 0u ||
      char_count > KTX2_MAX_ABC_CHARS || kern_pair_count > KTX2_MAX_KERN_PAIRS) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  ktx2_abc_widths_req_t req;
  memset(&req, 0, sizeof(req));
  req.magic = KTX2_ABC_WIDTHS_MAGIC;
  req.version = KTX2_VERSION;
  req.pixel_size = pixel_size;
  req.first_char = first_char;
  req.char_count = out_abc ? char_count : 0u;
  req.kern_pair_count = kern_pairs ? kern_pair_count : 0u;
  req.face_handle = face_handle;
  req.out_abc_va = (uint64_t)(uintptr_t)out_abc;
  req.kern_pairs_va = (uint64_t)(uintptr_t)kern_pairs;

  KTX2_CNT_INC(calls);
  KTX2_CNT_INC(abc_calls);
  const int32_t rc = ktx2_w32_cpuid_call(
      KTX2_W32_OP_GET_CHAR_ABC_WIDTHS, (uint64_t)(uintptr_t)&req, 0u, 0u);
  if (rc != 0) { KTX2_CNT_INC(fallbacks); return rc; }
  return KWFEX_CF_ST_OK;
}
