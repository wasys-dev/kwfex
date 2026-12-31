/* SPDX-License-Identifier: MIT */
/* Real x86-64 guest workload for Stock x86 and H3 op-3 Mixed-MM arms. */
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include "guest_transport.h"

#ifndef KWFEX_ZLIB_ARM
#error KWFEX_ZLIB_ARM must be 0 (stock) or 1 (mixed)
#endif

extern int kwfex_fex_uncompress(Bytef *, uLongf *, const Bytef *, uLong);

static volatile sig_atomic_t g_caught_segv;
static sigjmp_buf g_segv_jump;
static uint64_t g_native_fallbacks;

static void on_segv(int signo) {
  (void)signo;
  g_caught_segv = 1;
  siglongjmp(g_segv_jump, 1);
}

static void require(int ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "KWFEX_ZLIB_FAIL arm=%s check=%s errno=%d\n",
            KWFEX_ZLIB_ARM ? "mixed" : "stock", what, errno);
    _exit(41);
  }
}

/* Compact SHA-256 used to compare real guest output against the host result. */
static uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }
static void sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
  static const uint32_t k[64] = {
      0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
      0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
      0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
      0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
      0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abb,0x81c2c92eu,0x92722c85u,
      0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
      0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
      0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};
  uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                   0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
  const uint64_t bits = (uint64_t)len * UINT64_C(8);
  size_t pos = 0u;
  int done = 0;
  while (!done) {
    uint8_t block[64] = {0};
    size_t take = len - pos;
    if (take > 64u) take = 64u;
    if (take != 0u) memcpy(block, data + pos, take);
    pos += take;
    if (take < 64u) {
      block[take] = 0x80u;
      if (take <= 55u) {
        for (unsigned i = 0u; i < 8u; ++i) block[63u - i] = (uint8_t)(bits >> (i * 8u));
        done = 1;
      } else {
        done = 2;
      }
    }
    for (int pass = 0; pass < (done == 2 ? 2 : 1); ++pass) {
      if (pass == 1) {
        memset(block, 0, 56u);
        for (unsigned i = 0u; i < 8u; ++i) block[63u - i] = (uint8_t)(bits >> (i * 8u));
        done = 1;
      }
      uint32_t w[64];
      for (unsigned i = 0u; i < 16u; ++i) {
        const uint8_t *p = block + i * 4u;
        w[i] = ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) |
               ((uint32_t)p[2] << 8u) | (uint32_t)p[3];
      }
      for (unsigned i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(w[i-15u],7u)^rotr32(w[i-15u],18u)^(w[i-15u]>>3u);
        uint32_t s1 = rotr32(w[i-2u],17u)^rotr32(w[i-2u],19u)^(w[i-2u]>>10u);
        w[i] = w[i-16u] + s0 + w[i-7u] + s1;
      }
      uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],z=h[7];
      for (unsigned i = 0u; i < 64u; ++i) {
        uint32_t s1=rotr32(e,6u)^rotr32(e,11u)^rotr32(e,25u);
        uint32_t t1=z+s1+((e&f)^((~e)&g))+k[i]+w[i];
        uint32_t s0=rotr32(a,2u)^rotr32(a,13u)^rotr32(a,22u);
        uint32_t t2=s0+((a&b)^(a&c)^(b&c));
        z=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
      }
      h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=z;
    }
  }
  for (unsigned i = 0u; i < 8u; ++i) {
    out[i*4u]=(uint8_t)(h[i]>>24u); out[i*4u+1u]=(uint8_t)(h[i]>>16u);
    out[i*4u+2u]=(uint8_t)(h[i]>>8u); out[i*4u+3u]=(uint8_t)h[i];
  }
}

static void print_sha(const uint8_t digest[32]) {
  for (unsigned i = 0u; i < 32u; ++i) printf("%02x", digest[i]);
}

static void fill_asset(uint8_t *p, size_t len, size_t block_len) {
  uint32_t state = UINT32_C(0x6d2b79f5);
  for (size_t i = 0u; i < block_len; ++i) {
    state ^= state << 13u; state ^= state >> 17u; state ^= state << 5u;
    p[i] = (uint8_t)(state >> 11u);
  }
  for (size_t i = block_len; i < len; ++i)
    p[i] = p[i % block_len];
}

static void *map_exact(uint64_t va, size_t len) {
  void *p = mmap((void *)(uintptr_t)va, len, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  return p == MAP_FAILED ? NULL : p;
}

static int call_selected(Bytef *dest, uLongf *dest_len, const Bytef *src, uLong src_len) {
#if KWFEX_ZLIB_ARM
  int rc = kwfex_fex_uncompress(dest, dest_len, src, src_len);
  if (rc == -98 || rc == -99) {
    ++g_native_fallbacks;
    return uncompress(dest, dest_len, src, src_len);
  }
  return rc;
#else
  return uncompress(dest, dest_len, src, src_len);
#endif
}

static int make_compressed(const uint8_t *raw, size_t raw_len, uint8_t *dst, uLongf *dst_len) {
  return compress2(dst, dst_len, raw, (uLong)raw_len, Z_BEST_SPEED);
}

static int positive_case(const char *name, size_t raw_len, size_t block_len, int high) {
  const uint64_t base = high ? UINT64_C(0x8000000000) : UINT64_C(0x10000000);
  const size_t page = 4096u;
  const size_t source_cap = (size_t)compressBound((uLong)raw_len);
  const size_t source_map = (source_cap + page - 1u) & ~(page - 1u);
  const size_t dest_map = (raw_len + 64u + page - 1u) & ~(page - 1u);
  uint8_t *src = map_exact(base, source_map);
  uint8_t *dest = map_exact(base + UINT64_C(0x200000), dest_map);
  uLongf *dest_len = map_exact(base + UINT64_C(0x400000), page);
  uint8_t *raw = malloc(raw_len);
  uint8_t *compressed = malloc(source_cap);
  require(src && dest && dest_len && raw && compressed, "positive-map");
  fill_asset(raw, raw_len, block_len);
  uLongf compressed_len = (uLongf)source_cap;
  require(make_compressed(raw, raw_len, compressed, &compressed_len) == Z_OK,
          "compress-fixture");
  memcpy(src, compressed, (size_t)compressed_len);
  memset(dest, 0xa5, dest_map);
  *dest_len = (uLongf)raw_len;
  uint8_t expected[32], actual[32];
  sha256(raw, raw_len, expected);
  const int rc = call_selected(dest, dest_len, src, (uLong)compressed_len);
  require(rc == Z_OK && *dest_len == raw_len, "positive-return-and-length");
  require(memcmp(dest, raw, raw_len) == 0, "positive-byte-parity");
  for (size_t i = 0u; i < 64u; ++i)
    require(dest[raw_len + i] == 0xa5u, "positive-output-guard");
  sha256(dest, raw_len, actual);
  require(memcmp(expected, actual, sizeof(expected)) == 0, "positive-sha256");
  printf("KWFEX_ZLIB_CASE arm=%s name=%s rc=%d dest_len=%llu source_len=%llu output_bytes=%zu va=%s sha256=",
         KWFEX_ZLIB_ARM ? "mixed" : "stock", name, rc,
         (unsigned long long)*dest_len, (unsigned long long)compressed_len,
         raw_len, high ? "high" : "low");
  print_sha(actual);
  putchar('\n');
  free(raw); free(compressed);
  require(munmap(src, source_map) == 0 && munmap(dest, dest_map) == 0 &&
          munmap(dest_len, page) == 0, "positive-unmap");
  return 0;
}

static int error_case(const char *name, int corrupt, size_t capacity) {
  const size_t raw_len = 4096u;
  const size_t page = 4096u;
  const uint64_t base = UINT64_C(0x12000000);
  uint8_t *src = map_exact(base, page * 2u);
  uint8_t *dest = map_exact(base + UINT64_C(0x200000), page * 2u);
  uLongf *dest_len = map_exact(base + UINT64_C(0x400000), page);
  uint8_t raw[raw_len];
  uint8_t compressed[8192];
  require(src && dest && dest_len, "error-map");
  fill_asset(raw, sizeof(raw), 1024u);
  uLongf compressed_len = sizeof(compressed);
  require(compress2(compressed, &compressed_len, raw, sizeof(raw), Z_BEST_SPEED) == Z_OK,
          "error-compress");
  if (corrupt)
    compressed[0] ^= 0x7fu;
  memcpy(src, compressed, (size_t)compressed_len);
  memset(dest, 0x5c, page * 2u);
  *dest_len = (uLongf)capacity;
  const int rc = call_selected(dest, dest_len, src, compressed_len);
  uint8_t digest[32];
  sha256(dest, page * 2u, digest);
  printf("KWFEX_ZLIB_NEGATIVE arm=%s name=%s rc=%d dest_len=%llu x86_fallbacks=%llu dest_sha256=",
         KWFEX_ZLIB_ARM ? "mixed" : "stock", name, rc,
         (unsigned long long)*dest_len, (unsigned long long)g_native_fallbacks);
  print_sha(digest);
  putchar('\n');
  require(rc == (corrupt ? Z_DATA_ERROR : Z_BUF_ERROR), "negative-zlib-result");
  require(munmap(src, page * 2u) == 0 && munmap(dest, page * 2u) == 0 &&
          munmap(dest_len, page) == 0, "error-unmap");
  return 0;
}

static int readonly_fault_case(void) {
  const size_t page = 4096u;
  const uint64_t base = UINT64_C(0x14000000);
  uint8_t *src = map_exact(base, page * 2u);
  uint8_t *dest = map_exact(base + UINT64_C(0x200000), page * 4u);
  uLongf *dest_len = map_exact(base + UINT64_C(0x400000), page);
  uint8_t raw[8192], compressed[16384], before[page * 4u];
  require(src && dest && dest_len, "readonly-map");
  fill_asset(raw, sizeof(raw), 1024u);
  uLongf compressed_len = sizeof(compressed);
  require(compress2(compressed, &compressed_len, raw, sizeof(raw), Z_BEST_SPEED) == Z_OK,
          "readonly-compress");
  memcpy(src, compressed, (size_t)compressed_len);
  memset(dest, 0x6d, page * 4u);
  memcpy(before, dest, sizeof(before));
  *dest_len = sizeof(raw);
  const uLongf old_len = *dest_len;
  require(mprotect(dest, page * 4u, PROT_READ) == 0, "readonly-protect");
  g_caught_segv = 0;
  if (sigsetjmp(g_segv_jump, 1) == 0) {
#if KWFEX_ZLIB_ARM
    int rc = call_selected(dest, dest_len, src, compressed_len);
#else
    (void)call_selected(dest, dest_len, src, compressed_len);
#endif
#if KWFEX_ZLIB_ARM
    require(rc == -97, "mixed-readonly-guest-fault");
#endif
  }
  require(mprotect(dest, page * 4u, PROT_READ | PROT_WRITE) == 0,
          "readonly-unprotect");
  size_t readonly_first_diff = sizeof(before);
  for (size_t i = 0u; i < sizeof(before); ++i) {
    if (dest[i] != before[i]) {
      readonly_first_diff = i;
      break;
    }
  }
  fprintf(stderr,
          "KWFEX_ZLIB_FAULT_STATE arm=%s name=readonly first_diff=%zu dest_len=%llu old_len=%llu caught=%d\n",
          KWFEX_ZLIB_ARM ? "mixed" : "stock", readonly_first_diff,
          (unsigned long long)*dest_len, (unsigned long long)old_len,
          (int)g_caught_segv);
  const uLongf readonly_expected_len = KWFEX_ZLIB_ARM ? old_len : 0u;
  require(memcmp(dest, before, sizeof(before)) == 0 &&
          *dest_len == readonly_expected_len,
          "readonly-arm-specific-fault-state");
#if KWFEX_ZLIB_ARM
  require(!g_caught_segv, "mixed-readonly-no-signal");
#else
  require(g_caught_segv, "stock-readonly-first-store-fault");
#endif
  printf("KWFEX_ZLIB_NEGATIVE arm=%s name=readonly-dest fault=%u bytes_unchanged=1 dest_len=%llu expected_dest_len=%llu old_len=%llu\n",
         KWFEX_ZLIB_ARM ? "mixed" : "stock", (unsigned)g_caught_segv,
         (unsigned long long)*dest_len, (unsigned long long)readonly_expected_len,
         (unsigned long long)old_len);
  require(munmap(src, page * 2u) == 0 && munmap(dest, page * 4u) == 0 &&
          munmap(dest_len, page) == 0, "readonly-unmap");
  return 0;
}

static int unmapped_fault_case(void) {
  const size_t page = 4096u;
  const uint64_t base = UINT64_C(0x18000000);
  uint8_t *src = map_exact(base, page * 2u);
  uint8_t *dest = map_exact(base + UINT64_C(0x200000), page * 4u);
  uLongf *dest_len = map_exact(base + UINT64_C(0x400000), page);
  uint8_t raw[8192], compressed[16384], before[page * 3u];
  require(src && dest && dest_len, "unmapped-map");
  fill_asset(raw, sizeof(raw), 1024u);
  uLongf compressed_len = sizeof(compressed);
  require(compress2(compressed, &compressed_len, raw, sizeof(raw), Z_BEST_SPEED) == Z_OK,
          "unmapped-compress");
  memcpy(src, compressed, (size_t)compressed_len);
  memset(dest, 0x73, page * 4u);
  memcpy(before, dest + page, sizeof(before));
  *dest_len = sizeof(raw);
  const uLongf old_len = *dest_len;
  require(munmap(dest, page) == 0, "unmapped-first-output-page");
  g_caught_segv = 0;
  if (sigsetjmp(g_segv_jump, 1) == 0) {
#if KWFEX_ZLIB_ARM
    int rc = call_selected(dest, dest_len, src, compressed_len);
    require(rc == -97, "mixed-unmapped-guest-fault");
#else
    (void)call_selected(dest, dest_len, src, compressed_len);
#endif
  }
  size_t unmapped_first_diff = sizeof(before);
  for (size_t i = 0u; i < sizeof(before); ++i) {
    if (dest[page + i] != before[i]) {
      unmapped_first_diff = i;
      break;
    }
  }
  fprintf(stderr,
          "KWFEX_ZLIB_FAULT_STATE arm=%s name=unmapped first_diff=%zu dest_len=%llu old_len=%llu caught=%d\n",
          KWFEX_ZLIB_ARM ? "mixed" : "stock", unmapped_first_diff,
          (unsigned long long)*dest_len, (unsigned long long)old_len,
          (int)g_caught_segv);
  const uLongf unmapped_expected_len = KWFEX_ZLIB_ARM ? old_len : 0u;
  require(memcmp(dest + page, before, sizeof(before)) == 0 &&
          *dest_len == unmapped_expected_len,
          "unmapped-arm-specific-fault-state");
#if KWFEX_ZLIB_ARM
  require(!g_caught_segv, "mixed-unmapped-no-signal");
#else
  require(g_caught_segv, "stock-unmapped-first-store-fault");
#endif
  printf("KWFEX_ZLIB_NEGATIVE arm=%s name=unmapped-dest fault=%u bytes_unchanged=1 dest_len=%llu expected_dest_len=%llu old_len=%llu\n",
         KWFEX_ZLIB_ARM ? "mixed" : "stock", (unsigned)g_caught_segv,
         (unsigned long long)*dest_len, (unsigned long long)unmapped_expected_len,
         (unsigned long long)old_len);
  require(munmap(src, page * 2u) == 0 && munmap(dest + page, page * 3u) == 0 &&
          munmap(dest_len, page) == 0, "unmapped-unmap");
  return 0;
}

static int oversized_fallback_case(void) {
  const size_t page = 4096u;
  const size_t raw_len = 320u * 1024u;
  const uint64_t base = UINT64_C(0x1a000000);
  const size_t source_cap = (size_t)compressBound(raw_len);
  const size_t source_map = (source_cap + page - 1u) & ~(page - 1u);
  const size_t dest_map = (raw_len + page - 1u) & ~(page - 1u);
  uint8_t *src = map_exact(base, source_map);
  uint8_t *dest = map_exact(base + UINT64_C(0x200000), dest_map);
  uLongf *dest_len = map_exact(base + UINT64_C(0x400000), page);
  uint8_t *raw = malloc(raw_len);
  uint8_t *compressed = malloc(source_cap);
  require(src && dest && dest_len && raw && compressed, "oversized-map");
  uint32_t state = UINT32_C(0x9e3779b9);
  for (size_t i = 0u; i < raw_len; ++i) {
    state = state * UINT32_C(1664525) + UINT32_C(1013904223);
    raw[i] = (uint8_t)(state >> 24u);
  }
  uLongf compressed_len = (uLongf)source_cap;
  require(compress2(compressed, &compressed_len, raw, raw_len, Z_NO_COMPRESSION) == Z_OK,
          "oversized-compress");
  require(compressed_len > 262144u, "oversized-source-fixture");
  memcpy(src, compressed, (size_t)compressed_len);
  memset(dest, 0x91, dest_map);
  *dest_len = raw_len;
  const int rc = call_selected(dest, dest_len, src, compressed_len);
  require(rc == Z_OK && *dest_len == raw_len && memcmp(dest, raw, raw_len) == 0,
          "oversized-native-fallback-parity");
  uint8_t digest[32];
  sha256(dest, raw_len, digest);
  printf("KWFEX_ZLIB_FALLBACK arm=%s name=source-over-cap source_len=%llu rc=%d dest_len=%llu sha256=",
         KWFEX_ZLIB_ARM ? "mixed" : "stock", (unsigned long long)compressed_len,
         rc, (unsigned long long)*dest_len);
  print_sha(digest);
  putchar('\n');
  free(raw); free(compressed);
  require(munmap(src, source_map) == 0 && munmap(dest, dest_map) == 0 &&
          munmap(dest_len, page) == 0, "oversized-unmap");
  return 0;
}

static int cow_case(void) {
  const size_t page = 4096u;
  const size_t raw_len = 65536u;
  const uint64_t base = UINT64_C(0x16000000);
  const size_t dest_pages = (raw_len + page - 1u) / page;
  const size_t source_map = ((size_t)compressBound(raw_len) + page - 1u) & ~(page - 1u);
  uint8_t *src = map_exact(base, source_map);
  uint8_t *dest = map_exact(base + UINT64_C(0x200000), dest_pages * page);
  uLongf *dest_len = map_exact(base + UINT64_C(0x400000), page);
  uint8_t *raw = malloc(raw_len);
  uint8_t *compressed = malloc((size_t)compressBound(raw_len));
  require(src && dest && dest_len && raw && compressed, "cow-map");
  fill_asset(raw, raw_len, 8192u);
  uLongf compressed_len = (uLongf)compressBound(raw_len);
  require(compress2(compressed, &compressed_len, raw, raw_len, Z_BEST_SPEED) == Z_OK,
          "cow-compress");
  memcpy(src, compressed, (size_t)compressed_len);
  memset(dest, 0xa5, dest_pages * page);
  *dest_len = raw_len;
  uint8_t expected[32];
  sha256(raw, raw_len, expected);
  pid_t child = fork();
  require(child >= 0, "cow-fork");
  if (child == 0) {
    int rc;
#if KWFEX_ZLIB_ARM
    /* Resolve only the length word's COW page with an ordinary guest store;
     * the output pages remain COW and must still be rejected before writes. */
    *dest_len = raw_len;
    rc = kwfex_fex_uncompress(dest, dest_len, src, compressed_len);
    require(rc == -97 && *dest_len == raw_len,
            "cow-first-checked-reject-preserves-destlen");
    volatile uint8_t *cow_touch = dest;
    for (size_t offset = 0u; offset < dest_pages * page; offset += page)
      cow_touch[offset] = 0x5au;
    *dest_len = raw_len;
    rc = kwfex_fex_uncompress(dest, dest_len, src, compressed_len);
#else
    rc = uncompress(dest, dest_len, src, compressed_len);
#endif
    if (rc != Z_OK || *dest_len != raw_len || memcmp(dest, raw, raw_len) != 0)
      _exit(12);
    uint8_t got[32];
    sha256(dest, raw_len, got);
    _exit(memcmp(got, expected, sizeof(got)) == 0 ? 0 : 13);
  }
  int status = 0;
  require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0, "cow-child-result");
  require(*dest_len == raw_len, "cow-parent-destlen-preserved");
  for (size_t i = 0u; i < dest_pages * page; ++i)
    require(dest[i] == 0xa5u, "cow-parent-frame-unchanged");
  printf("KWFEX_ZLIB_COW arm=%s child_ok=1 parent_unchanged=1 output_bytes=%zu\n",
         KWFEX_ZLIB_ARM ? "mixed" : "stock", raw_len);
  free(raw); free(compressed);
  require(munmap(src, source_map) == 0 && munmap(dest, dest_pages * page) == 0 &&
          munmap(dest_len, page) == 0, "cow-unmap");
  return 0;
}

int main(void) {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = on_segv;
  sigemptyset(&action.sa_mask);
  require(sigaction(SIGSEGV, &action, NULL) == 0, "sigaction");
#if KWFEX_ZLIB_ARM
  kwfex_zlib_live_disable_transport();
  uint8_t raw[64] = {0};
  uint8_t compressed[256];
  uLongf compressed_len = sizeof(compressed);
  uint8_t output[64];
  uLongf output_len = sizeof(output);
  require(compress2(compressed, &compressed_len, raw, sizeof(raw), Z_BEST_SPEED) == Z_OK,
          "disabled-fixture");
  int disabled = kwfex_fex_uncompress(output, &output_len, compressed, compressed_len);
  require(disabled == -99, "disabled-transport-sentinel");
  ++g_native_fallbacks;
  require(uncompress(output, &output_len, compressed, compressed_len) == Z_OK,
          "disabled-native-fallback");
  kwfex_zlib_live_enable_transport();
#endif
  (void)positive_case("asset-64k-low", 65536u, 8192u, 0);
  (void)positive_case("asset-256k-high", 262144u, 16384u, 1);
  (void)positive_case("asset-1m-high", 1048576u, 4096u, 1);
  (void)error_case("buf-error-small-dest", 0, 1u);
  (void)error_case("data-error-corrupt-stream", 1, 4096u);
  (void)readonly_fault_case();
  (void)unmapped_fault_case();
  (void)oversized_fallback_case();
  (void)cow_case();
  printf("KWFEX_ZLIB_GUEST_SUMMARY arm=%s native_fallbacks=%llu transport_calls=%llu transport_faults=%llu transport_fallbacks=%llu\n",
         KWFEX_ZLIB_ARM ? "mixed" : "stock",
         (unsigned long long)g_native_fallbacks,
         (unsigned long long)kwfex_zlib_live_transport_calls(),
         (unsigned long long)kwfex_zlib_live_transport_faults(),
         (unsigned long long)kwfex_zlib_live_transport_fallbacks());
  printf("KWFEX_ZLIB_LIVE_PASS arm=%s cases=10 high_va=0x8000000000 clean_exit=1\n",
         KWFEX_ZLIB_ARM ? "mixed" : "stock");
  fflush(stdout);
  sync();
  if (reboot(RB_POWER_OFF) != 0) {
    perror("KWFEX_ZLIB_POWER_OFF");
    return 42;
  }
  return 0;
}
