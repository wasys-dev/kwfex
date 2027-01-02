/* SPDX-License-Identifier: MIT
 *
 * KBT1-MEM1 — True Zero-Copy Multi-Memory Whole-Frame 2D Sprite/Tilemap Batch
 * (wasm64 + SIMD128 + direct guest RAM `kwfex_guest_mem.memory`).
 *
 * Eliminates the 134 MB copy_b2p/copy_p2b bounce observed on live ABI 10 Linux
 * Wine 11.0 (53220903286):
 *   - 5 imports total after patch_kbt1_mem1.mjs:
 *       1. kwfex_guest_mem.memory  (memory64, min=0, non-shared -> memidx 0)
 *       2. kwfex_guestva_raw.preflight_read_span
 *       3. kwfex_guestva_raw.preflight_write_span
 *       4. kwfex_guestva_raw.page_slice_read_span
 *       5. kwfex_guestva_raw.page_slice_write_span
 *   - ZERO env.* / WASI / kwfex_backing_raw imports!
 *   - ZERO g_dst_buf (1 MiB) / g_atlas_buf (512 KiB) full-surface bounces!
 *   - Reads/writes framebuffer & atlas pixels directly inside guest RAM using
 *     inline v128.load/v128.store (SIMD128 i16x8 Porter-Duff & Win32 premul)
 *     and native Wasm memory.copy (`memmove`-safe even for overlapping SCROLL_SELF).
 *   - Atomic whole-batch preflight BEFORE first pixel mutation: COW_RO=-5,
 *     CODE_PAGE=-6, UNMAPPED=-1, OVERLAP=-7 -> 0 guest bytes mutated!
 *   - Split-page fallback handles arbitrarily fragmented 4 KiB PFNs bit-exactly.
 */
#include <stddef.h>
#include <stdint.h>
#ifdef __wasm_simd128__
#include <wasm_simd128.h>
#endif

#include "kbt1_contract_v1.h"
#include "kwfex_mem1_inline_dtlb.h"

#define KWFEX_CF_ST_OK         0
#define KWFEX_CF_ST_UNMAPPED   1
#define KWFEX_CF_ST_OVERFLOW   3
#define KWFEX_CF_ST_COW_RO     5
#define KWFEX_CF_ST_CODE_PAGE  6
#define KWFEX_CF_ST_OVERLAP    7
#define KWFEX_CF_ST_BAD_ARG    8

#define KBT1_MEM1_SPLIT_SLICE (-99)
#define KBT1_MAX_SLICE_BYTES  262144u /* 64 contiguous 4 KiB pages (Stage Q) */
#define KBT1_DST_WIN_SLOTS    1024u /* 4 MiB (= KBT1_MAX_DIB_BYTES) zero-conflict VPN map */
#define KBT1_ATLAS_WIN_SLOTS  1024u /* 4 MiB zero-conflict VPN map for scattered 4 KiB PFNs */
#define KBT1_PF_TAB_SLOTS     2048u /* Reduces SplitMix collisions across 160+ scattered 4K pages */

/* 4 authorized GuestVA resolver imports (exact ABI match with coarse_fastmem_v1.h). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t kwfex_cf_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t kwfex_cf_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t kwfex_cf_page_slice_read_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t kwfex_cf_page_slice_write_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

/* Stripped & inlined by patch_kbt1_mem1.mjs directly as raw memidx=0
 * (`kwfex_guest_mem.memory`) WebAssembly instructions — ZERO JS calls! */
__attribute__((import_module("kwfex_mem1_raw"), import_name("load_u32")))
extern uint32_t m1_load_u32(uint64_t guest_off);

__attribute__((import_module("kwfex_mem1_raw"), import_name("store_u32")))
extern void m1_store_u32(uint64_t guest_off, uint32_t val);

#ifdef __wasm_simd128__
__attribute__((import_module("kwfex_mem1_raw"), import_name("load_v128")))
extern v128_t m1_load_v128(uint64_t guest_off);

__attribute__((import_module("kwfex_mem1_raw"), import_name("store_v128")))
extern void m1_store_v128(uint64_t guest_off, v128_t val);
#endif

__attribute__((import_module("kwfex_mem1_raw"), import_name("copy_g2p")))
extern void m1_copy_g2p(void *dst_priv, uint64_t src_guest_off, uint64_t len);

__attribute__((import_module("kwfex_mem1_raw"), import_name("copy_p2g")))
extern void m1_copy_p2g(uint64_t dst_guest_off, const void *src_priv, uint64_t len);

__attribute__((import_module("kwfex_mem1_raw"), import_name("copy_g2g")))
extern void m1_copy_g2g(uint64_t dst_guest_off, uint64_t src_guest_off, uint64_t len);

__attribute__((import_module("kwfex_mem1_raw"), import_name("fill_g")))
extern void m1_fill_g(uint64_t dst_guest_off, uint32_t byte_val, uint64_t len);

/* Freestanding SIMD128 memcpy/memset so Clang never emits env.memcpy / env.memset. */
void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  size_t i = 0u;
#ifdef __wasm_simd128__
  for (; i + 16u <= n; i += 16u) {
    wasm_v128_store(d + i, wasm_v128_load(s + i));
  }
#endif
  for (; i + 8u <= n; i += 8u) {
    typedef uint64_t __attribute__((__aligned__(1))) kbt1_u64_ua;
    *(kbt1_u64_ua *)(d + i) = *(const kbt1_u64_ua *)(s + i);
  }
  for (; i < n; ++i) d[i] = s[i];
  return dst;
}
void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t v = (uint8_t)c;
  size_t i = 0u;
#ifdef __wasm_simd128__
  const v128_t vv = wasm_i8x16_splat((int8_t)v);
  for (; i + 16u <= n; i += 16u) wasm_v128_store(d + i, vv);
#endif
  const uint64_t v64 = (uint64_t)v * 0x0101010101010101ull;
  for (; i + 8u <= n; i += 8u) {
    typedef uint64_t __attribute__((__aligned__(1))) kbt1_u64_ua;
    *(kbt1_u64_ua *)(d + i) = v64;
  }
  for (; i < n; ++i) d[i] = v;
  return dst;
}

static struct kbt1_cmd_v1 g_cmds[KBT1_MAX_CMDS];
static uint8_t g_src_row[KBT1_MAX_DIB_W * 4u] __attribute__((aligned(16)));
static uint8_t g_dst_row[KBT1_MAX_DIB_W * 4u] __attribute__((aligned(16)));

/* Per-batch SplitMix-hashed slice caches + O(1) epoch-stamped preflight dedup tables
 * (strictly invalidated via epoch bump on EVERY kbt1_exec_batch_mem1 entry!). */
struct slice_win {
  uint64_t va0;
  uint64_t va1;
  uint64_t off;
  uint32_t epoch;
};

struct pf_tag {
  uint64_t vpn;
  uint32_t epoch;
};

static uint32_t g_batch_epoch;
static struct slice_win g_dst_mru[2];
static struct slice_win g_dst_win[KBT1_DST_WIN_SLOTS];
static uint64_t g_dst_base_va;

static struct slice_win g_src_mru[2];
static struct slice_win g_src_win[KBT1_ATLAS_WIN_SLOTS];
static uint64_t g_src_base_va;

static struct pf_tag g_pf_r_tab[KBT1_PF_TAB_SLOTS];
static struct pf_tag g_pf_w_tab[KBT1_PF_TAB_SLOTS];
static struct kwfex_inline_dtlb_state g_dtlb;

void kwfex_mem1_bind_dtlb(uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes) {
  kwfex_dtlb_bind(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes);
}

void kwfex_mem1_bind_dtlb_v2(
    uint64_t tlb_r_base, uint64_t tlb_w_base, uint64_t guest_mem_bytes, uint64_t asid_id) {
  kwfex_dtlb_bind_v2(&g_dtlb, tlb_r_base, tlb_w_base, guest_mem_bytes, asid_id);
}

void kwfex_mem1_bind_gen_v2(uint64_t gen_off, uint64_t guest_mem_bytes, uint64_t asid_id) {
  kwfex_dtlb_bind_gen_v2(&g_dtlb, gen_off, guest_mem_bytes, asid_id);
}

uint32_t kbt1_mem1_asid_switches(void) { return g_dtlb.asid_switches; }
uint32_t kbt1_mem1_dirty_epoch(void) { return g_dtlb.dirty_epoch; }

void kbt1_mem1_dtlb_victim_warm(uint64_t page_va, uint64_t host_off, uint32_t is_write) {
  kwfex_dtlb_victim_insert(&g_dtlb, page_va & ~4095ull, host_off & ~4095ull, is_write ? 1 : 0);
}

uint32_t kbt1_mem1_dtlb_invalidate_range(uint64_t va, uint64_t len) {
  return kwfex_dtlb_invalidate_range(&g_dtlb, va, len);
}

uint32_t kwfex_mem1_dtlb_invalidate_range(uint64_t va, uint64_t len) {
  return kwfex_dtlb_invalidate_range(&g_dtlb, va, len);
}

void kwfex_mem1_cache_reset(void) {
  kwfex_dtlb_cache_reset(&g_dtlb);
}

void kwfex_mem1_dtlb_get_asid_info(uint64_t out_ptr) {
  kwfex_dtlb_write_asid_info(&g_dtlb, out_ptr);
}

void kwfex_mem1_bind_gen(uint64_t gen_off, uint64_t guest_mem_bytes) {
  kwfex_dtlb_bind_gen(&g_dtlb, gen_off, guest_mem_bytes);
}

uint32_t kbt1_mem1_gen_reloads(void) { return g_dtlb.gen_reloads; }

static inline uint32_t splitmix_slot(uint64_t key, uint32_t mask) {
  uint32_t h = (uint32_t)(key ^ (key >> 32u));
  h ^= h >> 16u;
  h *= 0x7feb352du;
  h ^= h >> 15u;
  h *= 0x846ca68bu;
  h ^= h >> 16u;
  return h & mask;
}

static inline void reset_batch_caches(uint64_t dst_base_va) {
  g_batch_epoch++;
  if (g_batch_epoch == 0u) {
    g_batch_epoch = 1u;
    for (uint32_t i = 0u; i < KBT1_DST_WIN_SLOTS; ++i) g_dst_win[i].epoch = 0u;
    for (uint32_t i = 0u; i < KBT1_ATLAS_WIN_SLOTS; ++i) g_src_win[i].epoch = 0u;
    for (uint32_t i = 0u; i < KBT1_PF_TAB_SLOTS; ++i) {
      g_pf_r_tab[i].epoch = 0u;
      g_pf_w_tab[i].epoch = 0u;
    }
  }
  g_dst_mru[0].epoch = 0u; g_dst_mru[1].epoch = 0u;
  g_src_mru[0].epoch = 0u; g_src_mru[1].epoch = 0u;
  g_dst_base_va = dst_base_va;
  g_src_base_va = 0u;
}

static int32_t preflight_read_span_dedup(uint64_t va, uint64_t len) {
  if (len == 0u) return KWFEX_CF_ST_OK;
  const int32_t fast_rc = kwfex_dtlb_preflight_span(&g_dtlb, va, len, 0);
  if (fast_rc == 1) return KWFEX_CF_ST_OK;
  if (fast_rc < 0) return fast_rc;
  const uint64_t end = va + len;
  if (end < va) return -KWFEX_CF_ST_OVERFLOW;
  const uint64_t p0 = va & ~4095ull;
  const uint64_t p_last = (end - 1ull) & ~4095ull;
  uint64_t run_start = 0u;
  int in_run = 0;
  for (uint64_t p = p0; ; p += 4096ull) {
    const uint64_t vpn = p >> 12u;
    const uint32_t slot = splitmix_slot(vpn, KBT1_PF_TAB_SLOTS - 1u);
    int hit = (g_pf_r_tab[slot].epoch == g_batch_epoch && g_pf_r_tab[slot].vpn == vpn);
    if (!hit && g_dtlb.tlb_r_base != 0u) {
      uint64_t hp = 0u;
      const int32_t drc = kwfex_dtlb_lookup_page(&g_dtlb, p, 0, &hp);
      if (drc < 0) return drc;
      if (drc == 1) hit = 1;
    }
    if (!hit && !in_run) {
      run_start = p;
      in_run = 1;
    } else if (hit && in_run) {
      const uint64_t q_va = (run_start < va) ? va : run_start;
      const int32_t rc = kwfex_cf_preflight_read_span(q_va, p - q_va);
      if (rc != 0) return rc;
      for (uint64_t q = run_start; q < p; q += 4096ull) {
        const uint64_t qvpn = q >> 12u;
        const uint32_t qs = splitmix_slot(qvpn, KBT1_PF_TAB_SLOTS - 1u);
        g_pf_r_tab[qs].vpn = qvpn;
        g_pf_r_tab[qs].epoch = g_batch_epoch;
      }
      in_run = 0;
    }
    if (p == p_last) break;
  }
  if (in_run) {
    const uint64_t q_va = (run_start < va) ? va : run_start;
    const uint64_t q_end = (p_last == ~4095ull) ? end : ((p_last + 4096ull > end) ? end : p_last + 4096ull);
    const int32_t rc = kwfex_cf_preflight_read_span(q_va, q_end - q_va);
    if (rc != 0) return rc;
    for (uint64_t q = run_start; ; q += 4096ull) {
      const uint64_t qvpn = q >> 12u;
      const uint32_t qs = splitmix_slot(qvpn, KBT1_PF_TAB_SLOTS - 1u);
      g_pf_r_tab[qs].vpn = qvpn;
      g_pf_r_tab[qs].epoch = g_batch_epoch;
      if (q == p_last) break;
    }
  }
  return KWFEX_CF_ST_OK;
}

static int32_t preflight_write_span_dedup(uint64_t va, uint64_t len) {
  if (len == 0u) return KWFEX_CF_ST_OK;
  const int32_t fast_rc = kwfex_dtlb_preflight_span(&g_dtlb, va, len, 1);
  if (fast_rc == 1) return KWFEX_CF_ST_OK;
  if (fast_rc < 0) return fast_rc;
  const uint64_t end = va + len;
  if (end < va) return -KWFEX_CF_ST_OVERFLOW;
  const uint64_t p0 = va & ~4095ull;
  const uint64_t p_last = (end - 1ull) & ~4095ull;
  uint64_t run_start = 0u;
  int in_run = 0;
  for (uint64_t p = p0; ; p += 4096ull) {
    const uint64_t vpn = p >> 12u;
    const uint32_t slot = splitmix_slot(vpn, KBT1_PF_TAB_SLOTS - 1u);
    int hit = (g_pf_w_tab[slot].epoch == g_batch_epoch && g_pf_w_tab[slot].vpn == vpn);
    if (!hit && g_dtlb.tlb_w_base != 0u) {
      uint64_t hp = 0u;
      const int32_t drc = kwfex_dtlb_lookup_page(&g_dtlb, p, 1, &hp);
      if (drc < 0) return drc;
      if (drc == 1) hit = 1;
    }
    if (!hit && !in_run) {
      run_start = p;
      in_run = 1;
    } else if (hit && in_run) {
      const uint64_t q_va = (run_start < va) ? va : run_start;
      const int32_t rc = kwfex_cf_preflight_write_span(q_va, p - q_va);
      if (rc != 0) return rc;
      for (uint64_t q = run_start; q < p; q += 4096ull) {
        const uint64_t qvpn = q >> 12u;
        const uint32_t qs = splitmix_slot(qvpn, KBT1_PF_TAB_SLOTS - 1u);
        g_pf_w_tab[qs].vpn = qvpn;
        g_pf_w_tab[qs].epoch = g_batch_epoch;
      }
      in_run = 0;
    }
    if (p == p_last) break;
  }
  if (in_run) {
    const uint64_t q_va = (run_start < va) ? va : run_start;
    const uint64_t q_end = (p_last == ~4095ull) ? end : ((p_last + 4096ull > end) ? end : p_last + 4096ull);
    const int32_t rc = kwfex_cf_preflight_write_span(q_va, q_end - q_va);
    if (rc != 0) return rc;
    for (uint64_t q = run_start; ; q += 4096ull) {
      const uint64_t qvpn = q >> 12u;
      const uint32_t qs = splitmix_slot(qvpn, KBT1_PF_TAB_SLOTS - 1u);
      g_pf_w_tab[qs].vpn = qvpn;
      g_pf_w_tab[qs].epoch = g_batch_epoch;
      if (q == p_last) break;
    }
  }
  return KWFEX_CF_ST_OK;
}

static inline int ranges_overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
  if (alen == 0u || blen == 0u) return 0;
  const uint64_t a_end = a + alen;
  const uint64_t b_end = b + blen;
  if (a_end < a || b_end < b) return 1;
  return (a < b_end) && (b < a_end);
}

static int32_t g_read_all(uint64_t va, void *dst, uint32_t len) {
  uint8_t *out = (uint8_t *)dst;
  uint32_t pos = 0u;
  uint64_t off = 0u;
  while (pos < len) {
    const uint32_t rem = len - pos;
    const int32_t req = (int32_t)(rem > KBT1_MAX_SLICE_BYTES ? KBT1_MAX_SLICE_BYTES : rem);
    const uint64_t cur = va + (uint64_t)pos;
    int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, cur, req, 0, &off);
    if (n == 0) n = kwfex_cf_page_slice_read_span(cur, req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    m1_copy_g2p(out + pos, off, (uint64_t)(uint32_t)n);
    pos += (uint32_t)n;
  }
  return KWFEX_CF_ST_OK;
}

static int32_t g_write_all(uint64_t va, const void *src, uint32_t len) {
  const uint8_t *in = (const uint8_t *)src;
  uint32_t pos = 0u;
  uint64_t off = 0u;
  while (pos < len) {
    const uint32_t rem = len - pos;
    const int32_t req = (int32_t)(rem > KBT1_MAX_SLICE_BYTES ? KBT1_MAX_SLICE_BYTES : rem);
    const uint64_t cur = va + (uint64_t)pos;
    int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, cur, req, 1, &off);
    if (n == 0) n = kwfex_cf_page_slice_write_span(cur, req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    m1_copy_p2g(off, in + pos, (uint64_t)(uint32_t)n);
    pos += (uint32_t)n;
  }
  return KWFEX_CF_ST_OK;
}

static inline int win_hit(const struct slice_win *w, uint64_t va, uint32_t bytes, uint64_t *out_off) {
  if (w->epoch == g_batch_epoch && va >= w->va0 && va < w->va1 && (uint64_t)bytes <= (w->va1 - va)) {
    *out_off = w->off + (va - w->va0);
    return 1;
  }
  return 0;
}

static inline void mru_promote(struct slice_win mru[2], const struct slice_win *w) {
  if (mru[0].epoch != g_batch_epoch || mru[0].va0 != w->va0) {
    mru[1] = mru[0];
    mru[0] = *w;
  }
}

static inline int win_lookup(
    struct slice_win mru[2],
    struct slice_win *tab,
    uint32_t mask,
    uint64_t va,
    uint32_t bytes,
    uint64_t *out_off) {
  if (win_hit(&mru[0], va, bytes, out_off)) return 1;
  if (win_hit(&mru[1], va, bytes, out_off)) {
    const struct slice_win tmp = mru[1];
    mru[1] = mru[0];
    mru[0] = tmp;
    return 1;
  }
  /* Direct-mapped 4 KiB VPN index: 0 intra-DIB conflicts up to 4 MiB even on
   * completely scattered demand-paged Linux 4 KiB PFNs! */
  const uint32_t slot = (uint32_t)(va >> 12u) & mask;
  if (win_hit(&tab[slot], va, bytes, out_off)) {
    mru_promote(mru, &tab[slot]);
    return 1;
  }
  return 0;
}

static inline void win_insert_span(
    struct slice_win mru[2],
    struct slice_win *tab,
    uint32_t mask,
    uint64_t va0,
    uint64_t va1,
    uint64_t off) {
  const struct slice_win w = { va0, va1, off, g_batch_epoch };
  const uint64_t p_first = va0 & ~4095ull;
  const uint64_t p_last = (va1 - 1ull) & ~4095ull;
  for (uint64_t p = p_first; ; p += 4096ull) {
    tab[(uint32_t)(p >> 12u) & mask] = w;
    if (p == p_last) break;
  }
  mru_promote(mru, &w);
}

static inline int32_t dst_row_slice(uint64_t va, uint32_t bytes, uint64_t dib_end, uint64_t *out_off) {
  if (win_lookup(g_dst_mru, g_dst_win, KBT1_DST_WIN_SLOTS - 1u, va, bytes, out_off)) {
    return KWFEX_CF_ST_OK;
  }
  /* Align down ONLY to the current 4 KiB page (clamped >= g_dst_base_va):
   * 1 host call per scattered 4 KiB PFN, or 1 call per contiguous 64 KiB run! */
  uint64_t page_va = va & ~4095ull;
  if (page_va < g_dst_base_va) page_va = g_dst_base_va;
  const uint64_t rem = dib_end - page_va;
  const int32_t req = (int32_t)(rem > KBT1_MAX_SLICE_BYTES ? KBT1_MAX_SLICE_BYTES : rem);
  uint64_t off = 0u;
  int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, page_va, req, 1, &off);
  if (n == 0) n = kwfex_cf_page_slice_write_span(page_va, req, &off);
  if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
  const uint64_t q_end = page_va + (uint64_t)(uint32_t)n;
  if (va >= page_va && va < q_end) {
    win_insert_span(g_dst_mru, g_dst_win, KBT1_DST_WIN_SLOTS - 1u, page_va, q_end, off);
    if ((uint64_t)bytes <= (q_end - va)) {
      *out_off = off + (va - page_va);
      return KWFEX_CF_ST_OK;
    }
    /* Current 4 KiB page is now cached; row crosses a scattered page boundary. */
    return KBT1_MEM1_SPLIT_SLICE;
  }
  if (page_va == va) return KBT1_MEM1_SPLIT_SLICE;
  /* Rare sub-page boundary before va: query exact row VA once. */
  const uint64_t rrem = dib_end - va;
  const int32_t rreq = (int32_t)(rrem > KBT1_MAX_SLICE_BYTES ? KBT1_MAX_SLICE_BYTES : rrem);
  const int32_t rn = kwfex_cf_page_slice_write_span(va, rreq, &off);
  if (rn <= 0) return rn < 0 ? rn : -KWFEX_CF_ST_UNMAPPED;
  if ((uint32_t)rn >= bytes) {
    win_insert_span(g_dst_mru, g_dst_win, KBT1_DST_WIN_SLOTS - 1u, va, va + (uint64_t)(uint32_t)rn, off);
    *out_off = off;
    return KWFEX_CF_ST_OK;
  }
  return KBT1_MEM1_SPLIT_SLICE;
}

static inline int32_t src_row_slice(uint64_t va, uint32_t bytes, uint64_t atlas_end, uint64_t *out_off) {
  if (win_lookup(g_src_mru, g_src_win, KBT1_ATLAS_WIN_SLOTS - 1u, va, bytes, out_off)) {
    return KWFEX_CF_ST_OK;
  }
  /* Align down ONLY to the current 4 KiB page (clamped >= g_src_base_va when set):
   * zero wasted 64 KiB speculative probes on scattered Linux 4 KiB PFNs! */
  uint64_t page_va = (g_src_base_va != 0u) ? (va & ~4095ull) : va;
  if (g_src_base_va != 0u && page_va < g_src_base_va) page_va = g_src_base_va;
  const uint64_t rem = atlas_end - page_va;
  const int32_t req = (int32_t)(rem > KBT1_MAX_SLICE_BYTES ? KBT1_MAX_SLICE_BYTES : rem);
  uint64_t off = 0u;
  int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, page_va, req, 0, &off);
  if (n == 0) n = kwfex_cf_page_slice_read_span(page_va, req, &off);
  if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
  const uint64_t q_end = page_va + (uint64_t)(uint32_t)n;
  if (va >= page_va && va < q_end) {
    win_insert_span(g_src_mru, g_src_win, KBT1_ATLAS_WIN_SLOTS - 1u, page_va, q_end, off);
    if ((uint64_t)bytes <= (q_end - va)) {
      *out_off = off + (va - page_va);
      return KWFEX_CF_ST_OK;
    }
    return KBT1_MEM1_SPLIT_SLICE;
  }
  if (page_va == va) return KBT1_MEM1_SPLIT_SLICE;
  const uint64_t rrem = atlas_end - va;
  const int32_t rreq = (int32_t)(rrem > KBT1_MAX_SLICE_BYTES ? KBT1_MAX_SLICE_BYTES : rrem);
  const int32_t rn = kwfex_cf_page_slice_read_span(va, rreq, &off);
  if (rn <= 0) return rn < 0 ? rn : -KWFEX_CF_ST_UNMAPPED;
  if ((uint32_t)rn >= bytes) {
    win_insert_span(g_src_mru, g_src_win, KBT1_ATLAS_WIN_SLOTS - 1u, va, va + (uint64_t)(uint32_t)rn, off);
    *out_off = off;
    return KWFEX_CF_ST_OK;
  }
  return KBT1_MEM1_SPLIT_SLICE;
}

static inline uint32_t pack_color(uint32_t argb, uint32_t fmt) {
  const uint32_t a = (argb >> 24u) & 0xffu;
  const uint32_t r = (argb >> 16u) & 0xffu;
  const uint32_t g = (argb >> 8u) & 0xffu;
  const uint32_t b = argb & 0xffu;
  if (fmt == KBT1_FMT_BGRA) return b | (g << 8u) | (r << 16u) | (a << 24u);
  return r | (g << 8u) | (b << 16u) | (a << 24u);
}

static inline uint32_t kbt1_div255_round_u32(uint32_t x) {
  const uint32_t t = x + 128u;
  return (t + (t >> 8u)) >> 8u;
}
static inline uint32_t kbt1_div255_bias_u32(uint32_t x, uint32_t bias) {
  const uint32_t t = x + bias + 1u;
  return (t + (t >> 8u)) >> 8u;
}

static inline uint32_t blend_px_u32(uint32_t dpx, uint32_t spx, uint32_t dst_fmt, uint32_t src_fmt, uint32_t const_a, int use_const_a) {
  const uint32_t sa = (spx >> 24u) & 0xffu;
  const uint32_t eff_a = use_const_a ? kbt1_div255_round_u32(sa * const_a) : sa;
  if (eff_a == 0u) return dpx;
  const uint32_t inv_a = 255u - eff_a;
  const uint32_t sr = (src_fmt == KBT1_FMT_BGRA) ? ((spx >> 16u) & 0xffu) : (spx & 0xffu);
  const uint32_t sg = (spx >> 8u) & 0xffu;
  const uint32_t sb = (src_fmt == KBT1_FMT_BGRA) ? (spx & 0xffu) : ((spx >> 16u) & 0xffu);
  const uint32_t dr = (dst_fmt == KBT1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KBT1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  const uint32_t or_ = kbt1_div255_round_u32(sr * eff_a + dr * inv_a);
  const uint32_t og_ = kbt1_div255_round_u32(sg * eff_a + dg * inv_a);
  const uint32_t ob_ = kbt1_div255_round_u32(sb * eff_a + db * inv_a);
  const uint32_t oa_ = eff_a + kbt1_div255_round_u32(da * inv_a);
  if (dst_fmt == KBT1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

static inline uint32_t blend_premul_px_u32(uint32_t dpx, uint32_t spx, uint32_t dst_fmt, uint32_t src_fmt, uint32_t flags) {
  const uint32_t const_a = flags & 0xffu;
  if (const_a == 0u) return dpx;
  const int const_only = (flags & KBT1_PREMUL_FLAG_CONST_ONLY) != 0u;
  const uint32_t bias = (flags & KBT1_PREMUL_FLAG_TRUNC255) ? 0u : 127u;
  if (const_only) {
    /* Exact Wine 11.0 AlphaFormat=0: single-round (s*ca + d*(255-ca))/255 across all 4 channels! */
    const uint32_t ica = 255u - const_a;
    const uint32_t sr0 = (src_fmt == KBT1_FMT_BGRA) ? ((spx >> 16u) & 0xffu) : (spx & 0xffu);
    const uint32_t sg0 = (spx >> 8u) & 0xffu;
    const uint32_t sb0 = (src_fmt == KBT1_FMT_BGRA) ? (spx & 0xffu) : ((spx >> 16u) & 0xffu);
    const uint32_t sa0 = (spx >> 24u) & 0xffu;
    const uint32_t dr = (dst_fmt == KBT1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
    const uint32_t dg = (dpx >> 8u) & 0xffu;
    const uint32_t db = (dst_fmt == KBT1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
    const uint32_t da = (dpx >> 24u) & 0xffu;
    const uint32_t or_ = kbt1_div255_bias_u32(sr0 * const_a + dr * ica, bias);
    const uint32_t og_ = kbt1_div255_bias_u32(sg0 * const_a + dg * ica, bias);
    const uint32_t ob_ = kbt1_div255_bias_u32(sb0 * const_a + db * ica, bias);
    const uint32_t oa_ = kbt1_div255_bias_u32(sa0 * const_a + da * ica, bias);
    if (dst_fmt == KBT1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
    return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
  }
  const uint32_t sa = const_only ? 255u : ((spx >> 24u) & 0xffu);
  if (!const_only && sa == 0u) return dpx;
  const uint32_t sa_eff = (const_a == 255u) ? sa : kbt1_div255_bias_u32(sa * const_a, bias);
  const uint32_t sr0 = (src_fmt == KBT1_FMT_BGRA) ? ((spx >> 16u) & 0xffu) : (spx & 0xffu);
  const uint32_t sg0 = (spx >> 8u) & 0xffu;
  const uint32_t sb0 = (src_fmt == KBT1_FMT_BGRA) ? (spx & 0xffu) : ((spx >> 16u) & 0xffu);
  if (sa_eff == 255u && const_a == 255u) {
    const uint32_t oa = const_only ? 255u : sa;
    if (dst_fmt == KBT1_FMT_BGRA) return sb0 | (sg0 << 8u) | (sr0 << 16u) | (oa << 24u);
    return sr0 | (sg0 << 8u) | (sb0 << 16u) | (oa << 24u);
  }
  const uint32_t inv_a = 255u - sa_eff;
  const uint32_t dr = (dst_fmt == KBT1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KBT1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  const uint32_t sr = (const_a == 255u) ? sr0 : kbt1_div255_bias_u32(sr0 * const_a, bias);
  const uint32_t sg = (const_a == 255u) ? sg0 : kbt1_div255_bias_u32(sg0 * const_a, bias);
  const uint32_t sb = (const_a == 255u) ? sb0 : kbt1_div255_bias_u32(sb0 * const_a, bias);
  uint32_t or_ = sr + kbt1_div255_bias_u32(dr * inv_a, bias);
  uint32_t og_ = sg + kbt1_div255_bias_u32(dg * inv_a, bias);
  uint32_t ob_ = sb + kbt1_div255_bias_u32(db * inv_a, bias);
  uint32_t oa_ = sa_eff + kbt1_div255_bias_u32(da * inv_a, bias);
  if (or_ > 255u) or_ = 255u;
  if (og_ > 255u) og_ = 255u;
  if (ob_ > 255u) ob_ = 255u;
  if (oa_ > 255u) oa_ = 255u;
  if (dst_fmt == KBT1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

#ifdef __wasm_simd128__
static inline v128_t div255_round_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(128));
  return wasm_u16x8_shr(wasm_i16x8_add(t, wasm_u16x8_shr(t, 8)), 8);
}
static inline v128_t div255_trunc_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(wasm_i16x8_add(x, wasm_i16x8_splat(1)), wasm_u16x8_shr(x, 8));
  return wasm_u16x8_shr(t, 8);
}
static inline v128_t blend_pair_u16x8(
    v128_t d16, v128_t s16, v128_t v255, v128_t v_const_a, v128_t alpha_mask, int use_const_a) {
  const v128_t sa = wasm_i16x8_shuffle(s16, s16, 3, 3, 3, 3, 7, 7, 7, 7);
  const v128_t eff_a = use_const_a ? div255_round_u16x8(wasm_i16x8_mul(sa, v_const_a)) : sa;
  const v128_t inv_a = wasm_i16x8_sub(v255, eff_a);
  const v128_t d_inv = wasm_i16x8_mul(d16, inv_a);
  const v128_t rgb = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(s16, eff_a), d_inv));
  const v128_t a_out = wasm_i16x8_add(eff_a, div255_round_u16x8(d_inv));
  return wasm_v128_bitselect(a_out, rgb, alpha_mask);
}
static inline v128_t blend_premul_pair_u16x8(
    v128_t d16, v128_t s16, v128_t v255, v128_t v_const_a, int use_const_a) {
  const v128_t s_eff = use_const_a ? div255_round_u16x8(wasm_i16x8_mul(s16, v_const_a)) : s16;
  const v128_t sa_eff = wasm_i16x8_shuffle(s_eff, s_eff, 3, 3, 3, 3, 7, 7, 7, 7);
  const v128_t inv_a = wasm_i16x8_sub(v255, sa_eff);
  return wasm_i16x8_add(s_eff, div255_round_u16x8(wasm_i16x8_mul(d16, inv_a)));
}
#endif

/* Direct zero-copy mem1 row kernels (operate straight on kwfex_guest_mem.memory!). */
static inline int is_uniform_byte_u32(uint32_t px, uint32_t *out_byte) {
  const uint32_t b0 = px & 0xffu;
  if (px == (b0 * 0x01010101u)) {
    *out_byte = b0;
    return 1;
  }
  return 0;
}

static inline void fill_row_m1(uint64_t d_off, uint32_t count, uint32_t px) {
  uint32_t fill_b = 0u;
  /* Stage AD: keep short uniform-byte spans (< 256 B / 64 px) on unrolled v128.store
   * to avoid memory.fill dispatch overhead on small UI borders/widgets. */
  if (count >= 64u && is_uniform_byte_u32(px, &fill_b)) {
    m1_fill_g(d_off, fill_b, (uint64_t)count * 4u);
    return;
  }
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  const v128_t v = wasm_i32x4_splat((int32_t)px);
  for (; i + 16u <= count; i += 16u) {
    const uint64_t o = d_off + (uint64_t)i * 4u;
    m1_store_v128(o, v);
    m1_store_v128(o + 16u, v);
    m1_store_v128(o + 32u, v);
    m1_store_v128(o + 48u, v);
  }
  for (; i + 8u <= count; i += 8u) {
    const uint64_t o = d_off + (uint64_t)i * 4u;
    m1_store_v128(o, v);
    m1_store_v128(o + 16u, v);
  }
  for (; i + 4u <= count; i += 4u) {
    m1_store_v128(d_off + (uint64_t)i * 4u, v);
  }
#endif
  for (; i < count; ++i) m1_store_u32(d_off + (uint64_t)i * 4u, px);
}

static inline void copy_opaque_m1(uint64_t d_off, uint64_t s_off, uint32_t count, uint32_t dst_fmt, uint32_t src_fmt) {
  if (dst_fmt == src_fmt) {
    m1_copy_g2g(d_off, s_off, (uint64_t)count * 4u);
    return;
  }
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  for (; i + 8u <= count; i += 8u) {
    const uint64_t soff = s_off + (uint64_t)i * 4u;
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    const v128_t sv0 = m1_load_v128(soff);
    const v128_t sv1 = m1_load_v128(soff + 16u);
    m1_store_v128(doff, wasm_i8x16_shuffle(sv0, sv0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15));
    m1_store_v128(doff + 16u, wasm_i8x16_shuffle(sv1, sv1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15));
  }
  for (; i + 4u <= count; i += 4u) {
    const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
    const v128_t sw = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
    m1_store_v128(d_off + (uint64_t)i * 4u, sw);
  }
#endif
  for (; i < count; ++i) {
    const uint32_t spx = m1_load_u32(s_off + (uint64_t)i * 4u);
    const uint32_t sw = ((spx & 0xffu) << 16u) | ((spx >> 16u) & 0xffu) | (spx & 0xff00ff00u);
    m1_store_u32(d_off + (uint64_t)i * 4u, sw);
  }
}

#ifdef __wasm_simd128__
static inline void blend_premul_4px_m1(
    uint64_t doff, v128_t sv, v128_t v255, v128_t v_ca, v128_t a_byte_mask, int use_ca) {
  const v128_t ab = wasm_v128_and(sv, a_byte_mask);
  if (!wasm_v128_any_true(ab)) return;
  if (!use_ca && wasm_i32x4_all_true(wasm_i32x4_eq(ab, a_byte_mask))) {
    m1_store_v128(doff, sv);
    return;
  }
  const v128_t dv = m1_load_v128(doff);
  const v128_t lo = blend_premul_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, v_ca, use_ca);
  const v128_t hi = blend_premul_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, v_ca, use_ca);
  m1_store_v128(doff, wasm_u8x16_narrow_i16x8(lo, hi));
}
#endif

static inline void blend_premul_m1(uint64_t d_off, uint64_t s_off, uint32_t count, uint32_t dst_fmt, uint32_t src_fmt, uint32_t flags) {
  const uint32_t ca = flags & 0xffu;
  if (ca == 0u) return;
  const int const_only = (flags & KBT1_PREMUL_FLAG_CONST_ONLY) != 0u;
  const int trunc255 = (flags & KBT1_PREMUL_FLAG_TRUNC255) != 0u;
  if (const_only && dst_fmt == src_fmt && ca == 255u) {
    m1_copy_g2g(d_off, s_off, (uint64_t)count * 4u);
    return;
  }
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (!const_only && !trunc255) {
    const v128_t v255 = wasm_i16x8_splat(255);
    const v128_t v_ca = wasm_i16x8_splat((int16_t)ca);
    const v128_t a_byte_mask = wasm_i32x4_splat((int32_t)0xff000000u);
    const int use_ca = (ca != 255u);
    if (dst_fmt == src_fmt) {
      if (!use_ca) {
        for (; i + 8u <= count; i += 8u) {
          const uint64_t soff = s_off + (uint64_t)i * 4u;
          const uint64_t doff = d_off + (uint64_t)i * 4u;
          const v128_t sv0 = m1_load_v128(soff);
          const v128_t sv1 = m1_load_v128(soff + 16u);
          blend_premul_4px_m1(doff, sv0, v255, v255, a_byte_mask, 0);
          blend_premul_4px_m1(doff + 16u, sv1, v255, v255, a_byte_mask, 0);
        }
        for (; i + 4u <= count; i += 4u) {
          const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
          blend_premul_4px_m1(d_off + (uint64_t)i * 4u, sv, v255, v255, a_byte_mask, 0);
        }
      } else {
        for (; i + 8u <= count; i += 8u) {
          const uint64_t soff = s_off + (uint64_t)i * 4u;
          const uint64_t doff = d_off + (uint64_t)i * 4u;
          const v128_t sv0 = m1_load_v128(soff);
          const v128_t sv1 = m1_load_v128(soff + 16u);
          blend_premul_4px_m1(doff, sv0, v255, v_ca, a_byte_mask, 1);
          blend_premul_4px_m1(doff + 16u, sv1, v255, v_ca, a_byte_mask, 1);
        }
        for (; i + 4u <= count; i += 4u) {
          const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
          blend_premul_4px_m1(d_off + (uint64_t)i * 4u, sv, v255, v_ca, a_byte_mask, 1);
        }
      }
    } else {
      for (; i + 8u <= count; i += 8u) {
        const uint64_t soff = s_off + (uint64_t)i * 4u;
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        v128_t sv0 = m1_load_v128(soff);
        v128_t sv1 = m1_load_v128(soff + 16u);
        const v128_t ab0 = wasm_v128_and(sv0, a_byte_mask);
        const v128_t ab1 = wasm_v128_and(sv1, a_byte_mask);
        if (!wasm_v128_any_true(wasm_v128_or(ab0, ab1))) continue;
        sv0 = wasm_i8x16_shuffle(sv0, sv0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
        sv1 = wasm_i8x16_shuffle(sv1, sv1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
        if (!use_ca && wasm_i32x4_all_true(wasm_i32x4_eq(wasm_v128_and(ab0, ab1), a_byte_mask))) {
          m1_store_v128(doff, sv0);
          m1_store_v128(doff + 16u, sv1);
          continue;
        }
        blend_premul_4px_m1(doff, sv0, v255, v_ca, a_byte_mask, use_ca);
        blend_premul_4px_m1(doff + 16u, sv1, v255, v_ca, a_byte_mask, use_ca);
      }
      for (; i + 4u <= count; i += 4u) {
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
        const v128_t ab = wasm_v128_and(sv, a_byte_mask);
        if (!wasm_v128_any_true(ab)) continue;
        sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
        blend_premul_4px_m1(doff, sv, v255, v_ca, a_byte_mask, use_ca);
      }
    }
  } else if (const_only && dst_fmt == src_fmt) {
    /* Exact Wine 11.0 AlphaFormat=0 single-round zero-copy SIMD128 path (2x unrolled). */
    const v128_t v_ca = wasm_i16x8_splat((int16_t)ca);
    const v128_t v_inv = wasm_i16x8_splat((int16_t)(255u - ca));
    for (; i + 8u <= count; i += 8u) {
      const uint64_t soff = s_off + (uint64_t)i * 4u;
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      const v128_t sv0 = m1_load_v128(soff);
      const v128_t sv1 = m1_load_v128(soff + 16u);
      const v128_t dv0 = m1_load_v128(doff);
      const v128_t dv1 = m1_load_v128(doff + 16u);
      const v128_t s0l = wasm_i16x8_add(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv0), v_ca), wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv0), v_inv));
      const v128_t s0h = wasm_i16x8_add(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv0), v_ca), wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv0), v_inv));
      const v128_t s1l = wasm_i16x8_add(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv1), v_ca), wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv1), v_inv));
      const v128_t s1h = wasm_i16x8_add(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv1), v_ca), wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv1), v_inv));
      m1_store_v128(doff, wasm_u8x16_narrow_i16x8(trunc255 ? div255_trunc_u16x8(s0l) : div255_round_u16x8(s0l),
                                                  trunc255 ? div255_trunc_u16x8(s0h) : div255_round_u16x8(s0h)));
      m1_store_v128(doff + 16u, wasm_u8x16_narrow_i16x8(trunc255 ? div255_trunc_u16x8(s1l) : div255_round_u16x8(s1l),
                                                        trunc255 ? div255_trunc_u16x8(s1h) : div255_round_u16x8(s1h)));
    }
    for (; i + 4u <= count; i += 4u) {
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
      const v128_t dv = m1_load_v128(doff);
      const v128_t sum_lo = wasm_i16x8_add(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), v_ca),
                                           wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), v_inv));
      const v128_t sum_hi = wasm_i16x8_add(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), v_ca),
                                           wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), v_inv));
      const v128_t lo = trunc255 ? div255_trunc_u16x8(sum_lo) : div255_round_u16x8(sum_lo);
      const v128_t hi = trunc255 ? div255_trunc_u16x8(sum_hi) : div255_round_u16x8(sum_hi);
      m1_store_v128(doff, wasm_u8x16_narrow_i16x8(lo, hi));
    }
  }
#endif
  for (; i < count; ++i) {
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    const uint32_t spx = m1_load_u32(s_off + (uint64_t)i * 4u);
    const uint32_t dpx = m1_load_u32(doff);
    const uint32_t out = blend_premul_px_u32(dpx, spx, dst_fmt, src_fmt, flags);
    if (out != dpx) m1_store_u32(doff, out);
  }
}

static inline void blend_row_m1(uint64_t d_off, uint64_t s_off, uint32_t count, uint32_t dst_fmt, uint32_t src_fmt, uint32_t const_a, int use_const_a) {
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t v_ca = wasm_i16x8_splat((int16_t)(const_a & 0xffu));
  const v128_t a_mask = wasm_i16x8_make(0, 0, 0, -1, 0, 0, 0, -1);
  const v128_t a_byte_mask = wasm_i32x4_splat((int32_t)0xff000000u);
  const int full_op = (!use_const_a || (const_a & 0xffu) == 255u);
  if (dst_fmt == src_fmt) {
    for (; i + 8u <= count; i += 8u) {
      const uint64_t soff = s_off + (uint64_t)i * 4u;
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      const v128_t sv0 = m1_load_v128(soff);
      const v128_t sv1 = m1_load_v128(soff + 16u);
      const v128_t ab0 = wasm_v128_and(sv0, a_byte_mask);
      const v128_t ab1 = wasm_v128_and(sv1, a_byte_mask);
      if (!wasm_v128_any_true(wasm_v128_or(ab0, ab1))) continue;
      if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(wasm_v128_and(ab0, ab1), a_byte_mask))) {
        m1_store_v128(doff, sv0);
        m1_store_v128(doff + 16u, sv1);
        continue;
      }
      if (wasm_v128_any_true(ab0)) {
        if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(ab0, a_byte_mask))) {
          m1_store_v128(doff, sv0);
        } else {
          const v128_t dv0 = m1_load_v128(doff);
          const v128_t lo0 = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv0), wasm_u16x8_extend_low_u8x16(sv0), v255, v_ca, a_mask, use_const_a);
          const v128_t hi0 = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv0), wasm_u16x8_extend_high_u8x16(sv0), v255, v_ca, a_mask, use_const_a);
          m1_store_v128(doff, wasm_u8x16_narrow_i16x8(lo0, hi0));
        }
      }
      if (wasm_v128_any_true(ab1)) {
        if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(ab1, a_byte_mask))) {
          m1_store_v128(doff + 16u, sv1);
        } else {
          const v128_t dv1 = m1_load_v128(doff + 16u);
          const v128_t lo1 = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv1), wasm_u16x8_extend_low_u8x16(sv1), v255, v_ca, a_mask, use_const_a);
          const v128_t hi1 = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv1), wasm_u16x8_extend_high_u8x16(sv1), v255, v_ca, a_mask, use_const_a);
          m1_store_v128(doff + 16u, wasm_u8x16_narrow_i16x8(lo1, hi1));
        }
      }
    }
    for (; i + 4u <= count; i += 4u) {
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
      const v128_t ab = wasm_v128_and(sv, a_byte_mask);
      if (!wasm_v128_any_true(ab)) continue;
      if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(ab, a_byte_mask))) {
        m1_store_v128(doff, sv);
        continue;
      }
      const v128_t dv = m1_load_v128(doff);
      const v128_t lo = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, v_ca, a_mask, use_const_a);
      const v128_t hi = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, v_ca, a_mask, use_const_a);
      m1_store_v128(doff, wasm_u8x16_narrow_i16x8(lo, hi));
    }
  } else {
    for (; i + 8u <= count; i += 8u) {
      const uint64_t soff = s_off + (uint64_t)i * 4u;
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      v128_t sv0 = m1_load_v128(soff);
      v128_t sv1 = m1_load_v128(soff + 16u);
      const v128_t ab0 = wasm_v128_and(sv0, a_byte_mask);
      const v128_t ab1 = wasm_v128_and(sv1, a_byte_mask);
      if (!wasm_v128_any_true(wasm_v128_or(ab0, ab1))) continue;
      sv0 = wasm_i8x16_shuffle(sv0, sv0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
      sv1 = wasm_i8x16_shuffle(sv1, sv1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
      if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(wasm_v128_and(ab0, ab1), a_byte_mask))) {
        m1_store_v128(doff, sv0);
        m1_store_v128(doff + 16u, sv1);
        continue;
      }
      if (wasm_v128_any_true(ab0)) {
        if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(ab0, a_byte_mask))) {
          m1_store_v128(doff, sv0);
        } else {
          const v128_t dv0 = m1_load_v128(doff);
          const v128_t lo0 = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv0), wasm_u16x8_extend_low_u8x16(sv0), v255, v_ca, a_mask, use_const_a);
          const v128_t hi0 = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv0), wasm_u16x8_extend_high_u8x16(sv0), v255, v_ca, a_mask, use_const_a);
          m1_store_v128(doff, wasm_u8x16_narrow_i16x8(lo0, hi0));
        }
      }
      if (wasm_v128_any_true(ab1)) {
        if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(ab1, a_byte_mask))) {
          m1_store_v128(doff + 16u, sv1);
        } else {
          const v128_t dv1 = m1_load_v128(doff + 16u);
          const v128_t lo1 = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv1), wasm_u16x8_extend_low_u8x16(sv1), v255, v_ca, a_mask, use_const_a);
          const v128_t hi1 = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv1), wasm_u16x8_extend_high_u8x16(sv1), v255, v_ca, a_mask, use_const_a);
          m1_store_v128(doff + 16u, wasm_u8x16_narrow_i16x8(lo1, hi1));
        }
      }
    }
    for (; i + 4u <= count; i += 4u) {
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
      const v128_t ab = wasm_v128_and(sv, a_byte_mask);
      if (!wasm_v128_any_true(ab)) continue;
      sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
      if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(ab, a_byte_mask))) {
        m1_store_v128(doff, sv);
        continue;
      }
      const v128_t dv = m1_load_v128(doff);
      const v128_t lo = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, v_ca, a_mask, use_const_a);
      const v128_t hi = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, v_ca, a_mask, use_const_a);
      m1_store_v128(doff, wasm_u8x16_narrow_i16x8(lo, hi));
    }
  }
#endif
  for (; i < count; ++i) {
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    const uint32_t spx = m1_load_u32(s_off + (uint64_t)i * 4u);
    const uint32_t dpx = m1_load_u32(doff);
    const uint32_t out = blend_px_u32(dpx, spx, dst_fmt, src_fmt, const_a, use_const_a);
    if (out != dpx) m1_store_u32(doff, out);
  }
}

static inline uint32_t swap_rb_u32(uint32_t px) {
  return ((px & 0xffu) << 16u) | ((px >> 16u) & 0xffu) | (px & 0xff00ff00u);
}

static inline uint32_t fmt_bpp(uint32_t fmt) {
  if (fmt == KBT1_FMT_RGB565) return 2u;
  if (fmt == KBT1_FMT_BGR24)  return 3u;
  return 4u;
}

static inline uint32_t promote_rgb565_to_px(uint16_t v, uint32_t dst_fmt) {
  const uint32_t r5 = (v >> 11u) & 31u;
  const uint32_t g6 = (v >> 5u) & 63u;
  const uint32_t b5 = v & 31u;
  const uint32_t r8 = (r5 << 3u) | (r5 >> 2u);
  const uint32_t g8 = (g6 << 2u) | (g6 >> 4u);
  const uint32_t b8 = (b5 << 3u) | (b5 >> 2u);
  if (dst_fmt == KBT1_FMT_BGRA) return b8 | (g8 << 8u) | (r8 << 16u) | 0xff000000u;
  return r8 | (g8 << 8u) | (b8 << 16u) | 0xff000000u;
}

static inline uint32_t promote_bgr24_to_px(uint32_t b, uint32_t g, uint32_t r, uint32_t dst_fmt) {
  if (dst_fmt == KBT1_FMT_BGRA) return b | (g << 8u) | (r << 16u) | 0xff000000u;
  return r | (g << 8u) | (b << 16u) | 0xff000000u;
}

/* Read one pixel from a packed BGR24 row in guest mem0 (byte-safe via u32 load). */
static inline uint32_t load_bgr24_px_m1(uint64_t row_off, uint32_t x, uint32_t dst_fmt) {
  const uint64_t p = row_off + (uint64_t)x * 3u;
  const uint64_t a = p & ~3ull;
  const uint32_t sh = (uint32_t)(p & 3ull) * 8u;
  uint64_t v = (uint64_t)m1_load_u32(a) >> sh;
  if ((p & 3ull) > 1ull) v |= (uint64_t)m1_load_u32(a + 4u) << (32u - sh);
  return promote_bgr24_to_px((uint32_t)(v & 0xffu), (uint32_t)((v >> 8u) & 0xffu), (uint32_t)((v >> 16u) & 0xffu), dst_fmt);
}

static inline uint32_t load_rgb565_px_m1(uint64_t row_off, uint32_t x, uint32_t dst_fmt) {
  const uint64_t p = row_off + (uint64_t)x * 2u;
  const uint32_t w = m1_load_u32(p & ~3ull);
  const uint16_t v = (uint16_t)((w >> ((uint32_t)(p & 2ull) * 8u)) & 0xffffu);
  return promote_rgb565_to_px(v, dst_fmt);
}

static inline void copy_rgb565_row_m1(
    uint64_t d_off, uint64_t s_off, uint32_t count, uint32_t dst_fmt, int use_simd) {
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t m31 = wasm_i32x4_splat(31);
    const v128_t m63 = wasm_i32x4_splat(63);
    const v128_t va  = wasm_i32x4_splat((int32_t)0xff000000u);
    const int is_bgra = (dst_fmt == KBT1_FMT_BGRA);
    for (; i + 8u <= count; i += 8u) {
      const v128_t wv = m1_load_v128(s_off + (uint64_t)i * 2u);
      const v128_t px0 = wasm_u32x4_extend_low_u16x8(wv);
      const v128_t px1 = wasm_u32x4_extend_high_u16x8(wv);
      const v128_t r50 = wasm_v128_and(wasm_u32x4_shr(px0, 11), m31);
      const v128_t g60 = wasm_v128_and(wasm_u32x4_shr(px0, 5), m63);
      const v128_t b50 = wasm_v128_and(px0, m31);
      const v128_t r80 = wasm_v128_or(wasm_i32x4_shl(r50, 3), wasm_u32x4_shr(r50, 2));
      const v128_t g80 = wasm_v128_or(wasm_i32x4_shl(g60, 2), wasm_u32x4_shr(g60, 4));
      const v128_t b80 = wasm_v128_or(wasm_i32x4_shl(b50, 3), wasm_u32x4_shr(b50, 2));
      const v128_t out0 = is_bgra
          ? wasm_v128_or(wasm_v128_or(b80, wasm_i32x4_shl(g80, 8)), wasm_v128_or(wasm_i32x4_shl(r80, 16), va))
          : wasm_v128_or(wasm_v128_or(r80, wasm_i32x4_shl(g80, 8)), wasm_v128_or(wasm_i32x4_shl(b80, 16), va));
      const v128_t r51 = wasm_v128_and(wasm_u32x4_shr(px1, 11), m31);
      const v128_t g61 = wasm_v128_and(wasm_u32x4_shr(px1, 5), m63);
      const v128_t b51 = wasm_v128_and(px1, m31);
      const v128_t r81 = wasm_v128_or(wasm_i32x4_shl(r51, 3), wasm_u32x4_shr(r51, 2));
      const v128_t g81 = wasm_v128_or(wasm_i32x4_shl(g61, 2), wasm_u32x4_shr(g61, 4));
      const v128_t b81 = wasm_v128_or(wasm_i32x4_shl(b51, 3), wasm_u32x4_shr(b51, 2));
      const v128_t out1 = is_bgra
          ? wasm_v128_or(wasm_v128_or(b81, wasm_i32x4_shl(g81, 8)), wasm_v128_or(wasm_i32x4_shl(r81, 16), va))
          : wasm_v128_or(wasm_v128_or(r81, wasm_i32x4_shl(g81, 8)), wasm_v128_or(wasm_i32x4_shl(b81, 16), va));
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      m1_store_v128(doff, out0);
      m1_store_v128(doff + 16u, out1);
    }
    for (; i + 4u <= count; i += 4u) {
      const uint32_t w0 = m1_load_u32(s_off + (uint64_t)i * 2u);
      const uint32_t w1 = m1_load_u32(s_off + (uint64_t)i * 2u + 4u);
      const v128_t px = wasm_i32x4_make(
          (int32_t)(w0 & 0xffffu), (int32_t)(w0 >> 16u),
          (int32_t)(w1 & 0xffffu), (int32_t)(w1 >> 16u));
      const v128_t r5 = wasm_v128_and(wasm_u32x4_shr(px, 11), m31);
      const v128_t g6 = wasm_v128_and(wasm_u32x4_shr(px, 5), m63);
      const v128_t b5 = wasm_v128_and(px, m31);
      const v128_t r8 = wasm_v128_or(wasm_i32x4_shl(r5, 3), wasm_u32x4_shr(r5, 2));
      const v128_t g8 = wasm_v128_or(wasm_i32x4_shl(g6, 2), wasm_u32x4_shr(g6, 4));
      const v128_t b8 = wasm_v128_or(wasm_i32x4_shl(b5, 3), wasm_u32x4_shr(b5, 2));
      const v128_t out = is_bgra
          ? wasm_v128_or(wasm_v128_or(b8, wasm_i32x4_shl(g8, 8)), wasm_v128_or(wasm_i32x4_shl(r8, 16), va))
          : wasm_v128_or(wasm_v128_or(r8, wasm_i32x4_shl(g8, 8)), wasm_v128_or(wasm_i32x4_shl(b8, 16), va));
      m1_store_v128(d_off + (uint64_t)i * 4u, out);
    }
  }
#else
  (void)use_simd;
#endif
  for (; i < count; ++i) {
    m1_store_u32(d_off + (uint64_t)i * 4u, load_rgb565_px_m1(s_off, i, dst_fmt));
  }
}

static inline void copy_bgr24_row_m1(
    uint64_t d_off, uint64_t s_off, uint32_t count, uint32_t dst_fmt, int use_simd) {
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t va = wasm_i32x4_splat((int32_t)0xff000000u);
    if (dst_fmt == KBT1_FMT_BGRA) {
      for (; i + 10u <= count; i += 8u) {
        const uint64_t p = s_off + (uint64_t)i * 3u;
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        const v128_t sv0 = m1_load_v128(p);
        const v128_t sv1 = m1_load_v128(p + 12u);
        m1_store_v128(doff, wasm_i8x16_shuffle(sv0, va, 0, 1, 2, 19, 3, 4, 5, 19, 6, 7, 8, 19, 9, 10, 11, 19));
        m1_store_v128(doff + 16u, wasm_i8x16_shuffle(sv1, va, 0, 1, 2, 19, 3, 4, 5, 19, 6, 7, 8, 19, 9, 10, 11, 19));
      }
      for (; i + 6u <= count; i += 4u) {
        const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 3u);
        m1_store_v128(d_off + (uint64_t)i * 4u,
            wasm_i8x16_shuffle(sv, va, 0, 1, 2, 19, 3, 4, 5, 19, 6, 7, 8, 19, 9, 10, 11, 19));
      }
    } else {
      for (; i + 10u <= count; i += 8u) {
        const uint64_t p = s_off + (uint64_t)i * 3u;
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        const v128_t sv0 = m1_load_v128(p);
        const v128_t sv1 = m1_load_v128(p + 12u);
        m1_store_v128(doff, wasm_i8x16_shuffle(sv0, va, 2, 1, 0, 19, 5, 4, 3, 19, 8, 7, 6, 19, 11, 10, 9, 19));
        m1_store_v128(doff + 16u, wasm_i8x16_shuffle(sv1, va, 2, 1, 0, 19, 5, 4, 3, 19, 8, 7, 6, 19, 11, 10, 9, 19));
      }
      for (; i + 6u <= count; i += 4u) {
        const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 3u);
        m1_store_v128(d_off + (uint64_t)i * 4u,
            wasm_i8x16_shuffle(sv, va, 2, 1, 0, 19, 5, 4, 3, 19, 8, 7, 6, 19, 11, 10, 9, 19));
      }
    }
  }
#else
  (void)use_simd;
#endif
  for (; i + 4u <= count; i += 4u) {
    const uint64_t p = s_off + (uint64_t)i * 3u;
    const uint32_t w0 = m1_load_u32(p);
    const uint32_t w1 = m1_load_u32(p + 4u);
    const uint32_t w2 = m1_load_u32(p + 8u);
    const uint32_t p0 = promote_bgr24_to_px(w0 & 0xffu, (w0 >> 8u) & 0xffu, (w0 >> 16u) & 0xffu, dst_fmt);
    const uint32_t p1 = promote_bgr24_to_px((w0 >> 24u) & 0xffu, w1 & 0xffu, (w1 >> 8u) & 0xffu, dst_fmt);
    const uint32_t p2 = promote_bgr24_to_px((w1 >> 16u) & 0xffu, (w1 >> 24u) & 0xffu, w2 & 0xffu, dst_fmt);
    const uint32_t p3 = promote_bgr24_to_px((w2 >> 8u) & 0xffu, (w2 >> 16u) & 0xffu, (w2 >> 24u) & 0xffu, dst_fmt);
    m1_store_u32(d_off + (uint64_t)i * 4u + 0u,  p0);
    m1_store_u32(d_off + (uint64_t)i * 4u + 4u,  p1);
    m1_store_u32(d_off + (uint64_t)i * 4u + 8u,  p2);
    m1_store_u32(d_off + (uint64_t)i * 4u + 12u, p3);
  }
  for (; i < count; ++i) {
    m1_store_u32(d_off + (uint64_t)i * 4u, load_bgr24_px_m1(s_off, i, dst_fmt));
  }
}

static inline uint32_t rop_apply_px(uint32_t d, uint32_t s, uint32_t rop, uint32_t flags) {
  uint32_t r = d;
  if (rop == KBT1_ROP_DSTINVERT) r = ~d;
  else if (rop == KBT1_ROP_PATINVERT) r = d ^ s;
  else if (rop == KBT1_ROP_SRCINVERT) r = d ^ s;
  else if (rop == KBT1_ROP_SRCAND)    r = d & s;
  else if (rop == KBT1_ROP_SRCPAINT)  r = d | s;
  if (flags & KBT1_ROP_MASK_RGB24) r = (r & 0x00ffffffu) | (d & 0xff000000u);
  else if (flags & KBT1_ROP_ZERO_ALPHA) r &= 0x00ffffffu;
  return r;
}

static inline void rop_no_src_row_m1(
    uint64_t d_off, uint32_t count, uint32_t rop, uint32_t flags, uint32_t pat_px, int use_simd) {
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t v_pat = wasm_i32x4_splat((int32_t)pat_px);
    const v128_t v_rgb = wasm_i32x4_splat(0x00ffffff);
    const v128_t v_a   = wasm_i32x4_splat((int32_t)0xff000000u);
    const int keep_a = (flags & KBT1_ROP_MASK_RGB24) != 0u;
    const int zero_a = (flags & KBT1_ROP_ZERO_ALPHA) != 0u;
    const int is_dstinv = (rop == KBT1_ROP_DSTINVERT);
    for (; i + 8u <= count; i += 8u) {
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      const v128_t dv0 = m1_load_v128(doff);
      const v128_t dv1 = m1_load_v128(doff + 16u);
      v128_t rv0 = is_dstinv ? wasm_v128_not(dv0) : wasm_v128_xor(dv0, v_pat);
      v128_t rv1 = is_dstinv ? wasm_v128_not(dv1) : wasm_v128_xor(dv1, v_pat);
      if (keep_a) {
        rv0 = wasm_v128_bitselect(dv0, rv0, v_a);
        rv1 = wasm_v128_bitselect(dv1, rv1, v_a);
      } else if (zero_a) {
        rv0 = wasm_v128_and(rv0, v_rgb);
        rv1 = wasm_v128_and(rv1, v_rgb);
      }
      m1_store_v128(doff, rv0);
      m1_store_v128(doff + 16u, rv1);
    }
    for (; i + 4u <= count; i += 4u) {
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      const v128_t dv = m1_load_v128(doff);
      v128_t rv = is_dstinv ? wasm_v128_not(dv) : wasm_v128_xor(dv, v_pat);
      if (keep_a) rv = wasm_v128_bitselect(dv, rv, v_a);
      else if (zero_a) rv = wasm_v128_and(rv, v_rgb);
      m1_store_v128(doff, rv);
    }
  }
#else
  (void)use_simd;
#endif
  for (; i < count; ++i) {
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    m1_store_u32(doff, rop_apply_px(m1_load_u32(doff), pat_px, rop, flags));
  }
}

static inline void rop_src_row_m1(
    uint64_t d_off, uint64_t s_off, uint32_t count, uint32_t dst_fmt, uint32_t src_fmt,
    uint32_t rop, uint32_t flags, int use_simd) {
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t v_rgb = wasm_i32x4_splat(0x00ffffff);
    const v128_t v_a   = wasm_i32x4_splat((int32_t)0xff000000u);
    const int keep_a = (flags & KBT1_ROP_MASK_RGB24) != 0u;
    const int zero_a = (flags & KBT1_ROP_ZERO_ALPHA) != 0u;
    const int swap = (dst_fmt != src_fmt);
    if (rop == KBT1_ROP_SRCINVERT) {
      for (; i + 8u <= count; i += 8u) {
        const uint64_t soff = s_off + (uint64_t)i * 4u, doff = d_off + (uint64_t)i * 4u;
        v128_t s0 = m1_load_v128(soff), s1 = m1_load_v128(soff + 16u);
        if (swap) {
          s0 = wasm_i8x16_shuffle(s0, s0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
          s1 = wasm_i8x16_shuffle(s1, s1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
        }
        const v128_t d0 = m1_load_v128(doff), d1 = m1_load_v128(doff + 16u);
        v128_t r0 = wasm_v128_xor(d0, s0), r1 = wasm_v128_xor(d1, s1);
        if (keep_a) { r0 = wasm_v128_bitselect(d0, r0, v_a); r1 = wasm_v128_bitselect(d1, r1, v_a); }
        else if (zero_a) { r0 = wasm_v128_and(r0, v_rgb); r1 = wasm_v128_and(r1, v_rgb); }
        m1_store_v128(doff, r0); m1_store_v128(doff + 16u, r1);
      }
    } else if (rop == KBT1_ROP_SRCAND) {
      for (; i + 8u <= count; i += 8u) {
        const uint64_t soff = s_off + (uint64_t)i * 4u, doff = d_off + (uint64_t)i * 4u;
        v128_t s0 = m1_load_v128(soff), s1 = m1_load_v128(soff + 16u);
        if (swap) {
          s0 = wasm_i8x16_shuffle(s0, s0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
          s1 = wasm_i8x16_shuffle(s1, s1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
        }
        const v128_t d0 = m1_load_v128(doff), d1 = m1_load_v128(doff + 16u);
        v128_t r0 = wasm_v128_and(d0, s0), r1 = wasm_v128_and(d1, s1);
        if (keep_a) { r0 = wasm_v128_bitselect(d0, r0, v_a); r1 = wasm_v128_bitselect(d1, r1, v_a); }
        else if (zero_a) { r0 = wasm_v128_and(r0, v_rgb); r1 = wasm_v128_and(r1, v_rgb); }
        m1_store_v128(doff, r0); m1_store_v128(doff + 16u, r1);
      }
    } else if (rop == KBT1_ROP_SRCPAINT) {
      for (; i + 8u <= count; i += 8u) {
        const uint64_t soff = s_off + (uint64_t)i * 4u, doff = d_off + (uint64_t)i * 4u;
        v128_t s0 = m1_load_v128(soff), s1 = m1_load_v128(soff + 16u);
        if (swap) {
          s0 = wasm_i8x16_shuffle(s0, s0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
          s1 = wasm_i8x16_shuffle(s1, s1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
        }
        const v128_t d0 = m1_load_v128(doff), d1 = m1_load_v128(doff + 16u);
        v128_t r0 = wasm_v128_or(d0, s0), r1 = wasm_v128_or(d1, s1);
        if (keep_a) { r0 = wasm_v128_bitselect(d0, r0, v_a); r1 = wasm_v128_bitselect(d1, r1, v_a); }
        else if (zero_a) { r0 = wasm_v128_and(r0, v_rgb); r1 = wasm_v128_and(r1, v_rgb); }
        m1_store_v128(doff, r0); m1_store_v128(doff + 16u, r1);
      }
    }
    for (; i + 4u <= count; i += 4u) {
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
      if (swap) {
        sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
      }
      const v128_t dv = m1_load_v128(doff);
      v128_t rv = dv;
      if (rop == KBT1_ROP_SRCINVERT)     rv = wasm_v128_xor(dv, sv);
      else if (rop == KBT1_ROP_SRCAND)   rv = wasm_v128_and(dv, sv);
      else if (rop == KBT1_ROP_SRCPAINT) rv = wasm_v128_or(dv, sv);
      if (keep_a) rv = wasm_v128_bitselect(dv, rv, v_a);
      else if (zero_a) rv = wasm_v128_and(rv, v_rgb);
      m1_store_v128(doff, rv);
    }
  }
#else
  (void)use_simd;
#endif
  for (; i < count; ++i) {
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    uint32_t spx = m1_load_u32(s_off + (uint64_t)i * 4u);
    if (dst_fmt != src_fmt) spx = swap_rb_u32(spx);
    m1_store_u32(doff, rop_apply_px(m1_load_u32(doff), spx, rop, flags));
  }
}

static inline uint32_t blend_src_alpha_px_u32(
    uint32_t dpx, uint32_t spx, uint32_t dst_fmt, uint32_t src_fmt, uint32_t ca) {
  const uint32_t sr0 = (src_fmt == KBT1_FMT_BGRA) ? ((spx >> 16u) & 0xffu) : (spx & 0xffu);
  const uint32_t sg0 = (spx >> 8u) & 0xffu;
  const uint32_t sb0 = (src_fmt == KBT1_FMT_BGRA) ? (spx & 0xffu) : ((spx >> 16u) & 0xffu);
  const uint32_t sa0 = (spx >> 24u) & 0xffu;
  const uint32_t sc_r = (ca == 255u) ? sr0 : kbt1_div255_round_u32(sr0 * ca);
  const uint32_t sc_g = (ca == 255u) ? sg0 : kbt1_div255_round_u32(sg0 * ca);
  const uint32_t sc_b = (ca == 255u) ? sb0 : kbt1_div255_round_u32(sb0 * ca);
  const uint32_t sc_a = (ca == 255u) ? sa0 : kbt1_div255_round_u32(sa0 * ca);
  const uint32_t ia = 255u - sc_a;
  const uint32_t dr = (dst_fmt == KBT1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KBT1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  uint32_t or_ = sc_r + kbt1_div255_round_u32(dr * ia);
  uint32_t og_ = sc_g + kbt1_div255_round_u32(dg * ia);
  uint32_t ob_ = sc_b + kbt1_div255_round_u32(db * ia);
  uint32_t oa_ = sc_a + kbt1_div255_round_u32(da * ia);
  if (or_ > 255u) or_ = 255u;
  if (og_ > 255u) og_ = 255u;
  if (ob_ > 255u) ob_ = 255u;
  if (oa_ > 255u) oa_ = 255u;
  if (dst_fmt == KBT1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

static inline uint32_t key_to_src_fmt(uint32_t key_argb, uint32_t src_fmt) {
  const uint32_t r = (key_argb >> 16u) & 0xffu;
  const uint32_t g = (key_argb >> 8u) & 0xffu;
  const uint32_t b = key_argb & 0xffu;
  return (src_fmt == KBT1_FMT_BGRA) ? (b | (g << 8u) | (r << 16u)) : (r | (g << 8u) | (b << 16u));
}

#ifdef __wasm_simd128__
static inline void transparent_blt_4px_m1(
    uint64_t doff, v128_t sv, v128_t rgb_mask, v128_t key_vec, int swap_rb) {
  const v128_t eq = wasm_i32x4_eq(wasm_v128_and(sv, rgb_mask), key_vec);
  if (wasm_i32x4_all_true(eq)) return;
  if (swap_rb) {
    sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
  }
  if (!wasm_v128_any_true(eq)) {
    m1_store_v128(doff, sv);
    return;
  }
  const v128_t dv = m1_load_v128(doff);
  m1_store_v128(doff, wasm_v128_bitselect(dv, sv, eq));
}

static inline void blend_src_alpha_4px_m1(
    uint64_t doff, v128_t sv, v128_t v255, v128_t v_ca, v128_t a_byte_mask,
    int swap_rb, int use_ca) {
  if (!wasm_v128_any_true(sv)) return;
  if (swap_rb) {
    sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
  }
  if (!use_ca && wasm_i32x4_all_true(wasm_i32x4_eq(wasm_v128_and(sv, a_byte_mask), a_byte_mask))) {
    m1_store_v128(doff, sv);
    return;
  }
  const v128_t dv = m1_load_v128(doff);
  const v128_t lo = blend_premul_pair_u16x8(
      wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, v_ca, use_ca);
  const v128_t hi = blend_premul_pair_u16x8(
      wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, v_ca, use_ca);
  m1_store_v128(doff, wasm_u8x16_narrow_i16x8(lo, hi));
}
#endif

static inline void transparent_blt_m1(
    uint64_t d_off, uint64_t s_off, uint32_t count,
    uint32_t dst_fmt, uint32_t src_fmt, uint32_t key_argb, int use_simd) {
  const uint32_t key_src = key_to_src_fmt(key_argb, src_fmt);
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t rgb_mask = wasm_i32x4_splat(0x00ffffff);
    const v128_t key_vec = wasm_i32x4_splat((int32_t)key_src);
    if (dst_fmt == src_fmt) {
      for (; i + 8u <= count; i += 8u) {
        const uint64_t soff = s_off + (uint64_t)i * 4u;
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        const v128_t sv0 = m1_load_v128(soff);
        const v128_t sv1 = m1_load_v128(soff + 16u);
        const v128_t eq0 = wasm_i32x4_eq(wasm_v128_and(sv0, rgb_mask), key_vec);
        const v128_t eq1 = wasm_i32x4_eq(wasm_v128_and(sv1, rgb_mask), key_vec);
        /* Stage AH: 8-px combined skip / solid fast-paths halve branch count on sprites. */
        if (wasm_i32x4_all_true(wasm_v128_and(eq0, eq1))) continue;
        if (!wasm_v128_any_true(wasm_v128_or(eq0, eq1))) {
          m1_store_v128(doff, sv0);
          m1_store_v128(doff + 16u, sv1);
          continue;
        }
        if (!wasm_i32x4_all_true(eq0)) {
          if (!wasm_v128_any_true(eq0)) m1_store_v128(doff, sv0);
          else m1_store_v128(doff, wasm_v128_bitselect(m1_load_v128(doff), sv0, eq0));
        }
        if (!wasm_i32x4_all_true(eq1)) {
          if (!wasm_v128_any_true(eq1)) m1_store_v128(doff + 16u, sv1);
          else m1_store_v128(doff + 16u, wasm_v128_bitselect(m1_load_v128(doff + 16u), sv1, eq1));
        }
      }
      for (; i + 4u <= count; i += 4u) {
        const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
        transparent_blt_4px_m1(d_off + (uint64_t)i * 4u, sv, rgb_mask, key_vec, 0);
      }
    } else {
      for (; i + 8u <= count; i += 8u) {
        const uint64_t soff = s_off + (uint64_t)i * 4u;
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        v128_t sv0 = m1_load_v128(soff);
        v128_t sv1 = m1_load_v128(soff + 16u);
        const v128_t eq0 = wasm_i32x4_eq(wasm_v128_and(sv0, rgb_mask), key_vec);
        const v128_t eq1 = wasm_i32x4_eq(wasm_v128_and(sv1, rgb_mask), key_vec);
        if (wasm_i32x4_all_true(wasm_v128_and(eq0, eq1))) continue;
        if (!wasm_v128_any_true(wasm_v128_or(eq0, eq1))) {
          sv0 = wasm_i8x16_shuffle(sv0, sv0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
          sv1 = wasm_i8x16_shuffle(sv1, sv1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
          m1_store_v128(doff, sv0);
          m1_store_v128(doff + 16u, sv1);
          continue;
        }
        if (!wasm_i32x4_all_true(eq0)) {
          sv0 = wasm_i8x16_shuffle(sv0, sv0, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
          if (!wasm_v128_any_true(eq0)) m1_store_v128(doff, sv0);
          else m1_store_v128(doff, wasm_v128_bitselect(m1_load_v128(doff), sv0, eq0));
        }
        if (!wasm_i32x4_all_true(eq1)) {
          sv1 = wasm_i8x16_shuffle(sv1, sv1, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
          if (!wasm_v128_any_true(eq1)) m1_store_v128(doff + 16u, sv1);
          else m1_store_v128(doff + 16u, wasm_v128_bitselect(m1_load_v128(doff + 16u), sv1, eq1));
        }
      }
      for (; i + 4u <= count; i += 4u) {
        const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
        transparent_blt_4px_m1(d_off + (uint64_t)i * 4u, sv, rgb_mask, key_vec, 1);
      }
    }
  }
#else
  (void)use_simd;
#endif
  for (; i < count; ++i) {
    const uint32_t spx = m1_load_u32(s_off + (uint64_t)i * 4u);
    if ((spx & 0x00ffffffu) == key_src) continue;
    m1_store_u32(d_off + (uint64_t)i * 4u, (dst_fmt == src_fmt) ? spx : swap_rb_u32(spx));
  }
}

static inline void blend_src_alpha_m1(
    uint64_t d_off, uint64_t s_off, uint32_t count,
    uint32_t dst_fmt, uint32_t src_fmt, uint32_t ca, int use_simd) {
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t v255 = wasm_i16x8_splat(255);
    const v128_t v_ca = wasm_i16x8_splat((int16_t)ca);
    const v128_t a_byte_mask = wasm_i32x4_splat((int32_t)0xff000000u);
    if (dst_fmt == src_fmt) {
      if (ca == 255u) {
        for (; i + 8u <= count; i += 8u) {
          const uint64_t soff = s_off + (uint64_t)i * 4u;
          const uint64_t doff = d_off + (uint64_t)i * 4u;
          const v128_t sv0 = m1_load_v128(soff);
          const v128_t sv1 = m1_load_v128(soff + 16u);
          blend_src_alpha_4px_m1(doff, sv0, v255, v_ca, a_byte_mask, 0, 0);
          blend_src_alpha_4px_m1(doff + 16u, sv1, v255, v_ca, a_byte_mask, 0, 0);
        }
        for (; i + 4u <= count; i += 4u) {
          const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
          blend_src_alpha_4px_m1(d_off + (uint64_t)i * 4u, sv, v255, v_ca, a_byte_mask, 0, 0);
        }
      } else {
        for (; i + 8u <= count; i += 8u) {
          const uint64_t soff = s_off + (uint64_t)i * 4u;
          const uint64_t doff = d_off + (uint64_t)i * 4u;
          const v128_t sv0 = m1_load_v128(soff);
          const v128_t sv1 = m1_load_v128(soff + 16u);
          blend_src_alpha_4px_m1(doff, sv0, v255, v_ca, a_byte_mask, 0, 1);
          blend_src_alpha_4px_m1(doff + 16u, sv1, v255, v_ca, a_byte_mask, 0, 1);
        }
        for (; i + 4u <= count; i += 4u) {
          const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
          blend_src_alpha_4px_m1(d_off + (uint64_t)i * 4u, sv, v255, v_ca, a_byte_mask, 0, 1);
        }
      }
    } else {
      if (ca == 255u) {
        for (; i + 8u <= count; i += 8u) {
          const uint64_t soff = s_off + (uint64_t)i * 4u;
          const uint64_t doff = d_off + (uint64_t)i * 4u;
          const v128_t sv0 = m1_load_v128(soff);
          const v128_t sv1 = m1_load_v128(soff + 16u);
          blend_src_alpha_4px_m1(doff, sv0, v255, v_ca, a_byte_mask, 1, 0);
          blend_src_alpha_4px_m1(doff + 16u, sv1, v255, v_ca, a_byte_mask, 1, 0);
        }
        for (; i + 4u <= count; i += 4u) {
          const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
          blend_src_alpha_4px_m1(d_off + (uint64_t)i * 4u, sv, v255, v_ca, a_byte_mask, 1, 0);
        }
      } else {
        for (; i + 8u <= count; i += 8u) {
          const uint64_t soff = s_off + (uint64_t)i * 4u;
          const uint64_t doff = d_off + (uint64_t)i * 4u;
          const v128_t sv0 = m1_load_v128(soff);
          const v128_t sv1 = m1_load_v128(soff + 16u);
          blend_src_alpha_4px_m1(doff, sv0, v255, v_ca, a_byte_mask, 1, 1);
          blend_src_alpha_4px_m1(doff + 16u, sv1, v255, v_ca, a_byte_mask, 1, 1);
        }
        for (; i + 4u <= count; i += 4u) {
          const v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
          blend_src_alpha_4px_m1(d_off + (uint64_t)i * 4u, sv, v255, v_ca, a_byte_mask, 1, 1);
        }
      }
    }
  }
#else
  (void)use_simd;
#endif
  for (; i < count; ++i) {
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    const uint32_t spx = m1_load_u32(s_off + (uint64_t)i * 4u);
    const uint32_t dpx = m1_load_u32(doff);
    m1_store_u32(doff, blend_src_alpha_px_u32(dpx, spx, dst_fmt, src_fmt, ca));
  }
}

/* Page-safe single-byte load from mem0 via aligned u32 load (zero new imports). */
static inline uint32_t m1_load_u8_safe(uint64_t off) {
  return (m1_load_u32(off & ~3ull) >> (uint32_t)((off & 3ull) * 8u)) & 0xffu;
}

static inline uint32_t cmd_src_bpp(const struct kbt1_cmd_v1 *c) {
  return (c->op == KBT1_CMD_GLYPH_ALPHA8) ? 1u : fmt_bpp(c->src_fmt);
}

static struct kbt1_wine_aa16_range_v1 g_aa16_ranges[17];

/* Exact precomputed integer reciprocal tables for Wine 11.0 aa_color:
 * For any d in [1, 255] and x = delta * k in [0, d*d]:
 *   M = ceil(2^24 / d) = (16777216 + d - 1) / d
 *   (x * M) >> 24 == floor(x / d) identically (0 errors across all 5.59M triples),
 *   and x * M <= d * (2^24 + d) <= 4,278,255,105 < 2^32. */
struct kbt1_wine_aa16_lut_v1 {
  int valid;
  uint32_t m_hi[3], m_lo[3];
  uint8_t sw_k_hi[3][16] __attribute__((aligned(16)));
  uint8_t sw_k_lo[3][16] __attribute__((aligned(16)));
};
static struct kbt1_wine_aa16_lut_v1 g_aa16_lut;
static uint32_t g_aa16_cached_valid = 0u;
static uint32_t g_aa16_cached_color = 0u;
static uint8_t  g_aa16_cached_ranges[sizeof(g_aa16_ranges)] __attribute__((aligned(8)));
static uint32_t g_aa16_cache_hits = 0u;
static uint32_t g_aa16_cache_misses = 0u;
static uint64_t g_op_stats[6]; /* [solid, copy, glyph_aa16, reuse_hits, other, batches] */
static uint32_t g_pat_tile[8][8];

void kbt1_mem1_reset_op_stats(void) {
  for (uint32_t i = 0u; i < 6u; ++i) g_op_stats[i] = 0u;
}

void kbt1_mem1_get_op_stats(uint64_t out_ptr) {
  if (out_ptr == 0u) return;
  uint64_t *p = (uint64_t *)(uintptr_t)out_ptr;
  for (uint32_t i = 0u; i < 6u; ++i) p[i] = g_op_stats[i];
}

static inline void record_op_stat(uint32_t op, uint32_t flags) {
  if (op == KBT1_CMD_SOLID_RECT) g_op_stats[0]++;
  else if (op == KBT1_CMD_BLIT_OPAQUE) g_op_stats[1]++;
  else if (op == KBT1_CMD_GLYPH_ALPHA8 && (flags & KBT1_GLYPH_WINE_AA16)) {
    g_op_stats[2]++;
    if (flags & KBT1_GLYPH_REUSE_LAST_RANGES) g_op_stats[3]++;
  } else g_op_stats[4]++;
}

typedef uint64_t __attribute__((__aligned__(1))) kbt1_u64_ua;
typedef uint32_t __attribute__((__aligned__(1))) kbt1_u32_ua;
typedef uint16_t __attribute__((__aligned__(1))) kbt1_u16_ua;

static inline int aa16_ranges_eq_102(const uint8_t *a, const uint8_t *b) {
  for (uint32_t i = 0u; i < 96u; i += 8u) {
    if (*(const kbt1_u64_ua *)(a + i) != *(const kbt1_u64_ua *)(b + i)) return 0;
  }
  if (*(const kbt1_u32_ua *)(a + 96u) != *(const kbt1_u32_ua *)(b + 96u)) return 0;
  return *(const kbt1_u16_ua *)(a + 100u) == *(const kbt1_u16_ua *)(b + 100u);
}

static inline void aa16_ranges_copy_102(uint8_t *dst, const uint8_t *src) {
  for (uint32_t i = 0u; i < 96u; i += 8u) {
    *(kbt1_u64_ua *)(dst + i) = *(const kbt1_u64_ua *)(src + i);
  }
  *(kbt1_u32_ua *)(dst + 96u) = *(const kbt1_u32_ua *)(src + 96u);
  *(kbt1_u16_ua *)(dst + 100u) = *(const kbt1_u16_ua *)(src + 100u);
}

uint32_t kbt1_mem1_aa16_cache_hits(void) { return g_aa16_cache_hits; }
uint32_t kbt1_mem1_aa16_cache_misses(void) { return g_aa16_cache_misses; }

static inline void prepare_aa16_lut(uint32_t text_argb) {
  /* Exact (color_argb, ranges[102 B]) cache — zero hash collision risk! */
  if (g_aa16_cached_valid &&
      text_argb == g_aa16_cached_color &&
      aa16_ranges_eq_102((const uint8_t *)g_aa16_ranges, g_aa16_cached_ranges)) {
    g_aa16_cache_hits++;
    return;
  }
  g_aa16_cache_misses++;
  const uint32_t tr = (text_argb >> 16u) & 0xffu;
  const uint32_t tg = (text_argb >> 8u) & 0xffu;
  const uint32_t tb = text_argb & 0xffu;
  g_aa16_lut.m_hi[0] = (tr < 255u) ? ((16777216u + (254u - tr)) / (255u - tr)) : 0u;
  g_aa16_lut.m_hi[1] = (tg < 255u) ? ((16777216u + (254u - tg)) / (255u - tg)) : 0u;
  g_aa16_lut.m_hi[2] = (tb < 255u) ? ((16777216u + (254u - tb)) / (255u - tb)) : 0u;
  g_aa16_lut.m_lo[0] = (tr > 0u) ? ((16777216u + (tr - 1u)) / tr) : 0u;
  g_aa16_lut.m_lo[1] = (tg > 0u) ? ((16777216u + (tg - 1u)) / tg) : 0u;
  g_aa16_lut.m_lo[2] = (tb > 0u) ? ((16777216u + (tb - 1u)) / tb) : 0u;
  int ok = 1;
  for (uint32_t ch = 0u; ch < 3u; ++ch) {
    g_aa16_lut.sw_k_hi[ch][0] = 0u;
    g_aa16_lut.sw_k_lo[ch][0] = 0u;
  }
  for (uint32_t i = 0u; i < 17u; ++i) {
    const struct kbt1_wine_aa16_range_v1 *rg = &g_aa16_ranges[i];
    if (rg->r_min > tr || rg->r_max < tr ||
        rg->g_min > tg || rg->g_max < tg ||
        rg->b_min > tb || rg->b_max < tb) {
      ok = 0;
      if (i > 0u && i < 16u) {
        g_aa16_lut.sw_k_hi[0][i] = g_aa16_lut.sw_k_hi[1][i] = g_aa16_lut.sw_k_hi[2][i] = 0u;
        g_aa16_lut.sw_k_lo[0][i] = g_aa16_lut.sw_k_lo[1][i] = g_aa16_lut.sw_k_lo[2][i] = 0u;
      }
    } else if (i > 0u && i < 16u) {
      g_aa16_lut.sw_k_hi[0][i] = (uint8_t)((uint32_t)rg->r_max - tr);
      g_aa16_lut.sw_k_hi[1][i] = (uint8_t)((uint32_t)rg->g_max - tg);
      g_aa16_lut.sw_k_hi[2][i] = (uint8_t)((uint32_t)rg->b_max - tb);
      g_aa16_lut.sw_k_lo[0][i] = (uint8_t)(tr - (uint32_t)rg->r_min);
      g_aa16_lut.sw_k_lo[1][i] = (uint8_t)(tg - (uint32_t)rg->g_min);
      g_aa16_lut.sw_k_lo[2][i] = (uint8_t)(tb - (uint32_t)rg->b_min);
    }
  }
  g_aa16_lut.valid = ok;
  g_aa16_cached_color = text_argb;
  aa16_ranges_copy_102(g_aa16_cached_ranges, (const uint8_t *)g_aa16_ranges);
  g_aa16_cached_valid = 1u;
}

static inline uint32_t wine_aa_color(uint32_t dst, uint32_t text, uint32_t min_c, uint32_t max_c) {
  if (dst == text) return dst;
  if (dst > text) {
    return text + ((dst - text) * (max_c - text)) / (255u - text);
  }
  return text - ((text - dst) * (text - min_c)) / text;
}

#ifdef __wasm_simd128__
static inline v128_t wine_aa_ch_u32x4(
    v128_t ch, v128_t vt, v128_t v0,
    v128_t k_hi, v128_t m_hi, v128_t k_lo, v128_t m_lo) {
  const v128_t d_hi = wasm_i32x4_max(wasm_i32x4_sub(ch, vt), v0);
  const v128_t d_lo = wasm_i32x4_max(wasm_i32x4_sub(vt, ch), v0);
  const v128_t adj_hi = wasm_u32x4_shr(wasm_i32x4_mul(wasm_i32x4_mul(d_hi, k_hi), m_hi), 24);
  const v128_t adj_lo = wasm_u32x4_shr(wasm_i32x4_mul(wasm_i32x4_mul(d_lo, k_lo), m_lo), 24);
  return wasm_i32x4_sub(wasm_i32x4_add(vt, adj_hi), adj_lo);
}
#endif

static inline uint32_t glyph_wine_aa16_px_u32(
    uint32_t dpx, uint32_t cov, uint32_t dst_fmt, uint32_t text_argb,
    const struct kbt1_wine_aa16_range_v1 *ranges) {
  if (cov <= 1u) return dpx;
  if (cov >= 16u) return pack_color(text_argb, dst_fmt);
  const struct kbt1_wine_aa16_range_v1 *rg = &ranges[cov];
  const uint32_t tr = (text_argb >> 16u) & 0xffu;
  const uint32_t tg = (text_argb >> 8u) & 0xffu;
  const uint32_t tb = text_argb & 0xffu;
  const uint32_t dr = (dst_fmt == KBT1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KBT1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t or_ = wine_aa_color(dr, tr, rg->r_min, rg->r_max);
  const uint32_t og_ = wine_aa_color(dg, tg, rg->g_min, rg->g_max);
  const uint32_t ob_ = wine_aa_color(db, tb, rg->b_min, rg->b_max);
  if (dst_fmt == KBT1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u);
  return or_ | (og_ << 8u) | (ob_ << 16u);
}

static inline void glyph_wine_aa16_m1(
    uint64_t d_off, uint64_t s_off, uint32_t count,
    uint32_t dst_fmt, uint32_t text_argb, const struct kbt1_wine_aa16_range_v1 *ranges, int use_simd) {
  const uint32_t solid_px = pack_color(text_argb, dst_fmt);
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t solid_vec = wasm_i32x4_splat((int32_t)solid_px);
    const v128_t v_one_u8 = wasm_i8x16_splat(1);
    const v128_t v_16_u8 = wasm_i8x16_splat(16);
    const v128_t v0 = wasm_i32x4_splat(0);
    const v128_t v1 = wasm_i32x4_splat(1);
    const v128_t v16 = wasm_i32x4_splat(16);
    const v128_t vff = wasm_i32x4_splat(0xff);
    const v128_t vtr = wasm_i32x4_splat((int32_t)((text_argb >> 16u) & 0xffu));
    const v128_t vtg = wasm_i32x4_splat((int32_t)((text_argb >> 8u) & 0xffu));
    const v128_t vtb = wasm_i32x4_splat((int32_t)(text_argb & 0xffu));
    const v128_t mhr = wasm_i32x4_splat((int32_t)g_aa16_lut.m_hi[0]);
    const v128_t mhg = wasm_i32x4_splat((int32_t)g_aa16_lut.m_hi[1]);
    const v128_t mhb = wasm_i32x4_splat((int32_t)g_aa16_lut.m_hi[2]);
    const v128_t mlr = wasm_i32x4_splat((int32_t)g_aa16_lut.m_lo[0]);
    const v128_t mlg = wasm_i32x4_splat((int32_t)g_aa16_lut.m_lo[1]);
    const v128_t mlb = wasm_i32x4_splat((int32_t)g_aa16_lut.m_lo[2]);
    const int is_bgra = (dst_fmt == KBT1_FMT_BGRA);
    const int lut_ok = g_aa16_lut.valid;
    /* Stage AE: hoist all 14 active k_hi/k_lo entries ([2..15]) into 6 v128 registers so
     * per-4px lookup uses 6 single-cycle i8x16.swizzle ops instead of 24 scalar loads + 24 replace_lanes. */
    const v128_t t_khr = lut_ok ? wasm_v128_load(g_aa16_lut.sw_k_hi[0]) : v0;
    const v128_t t_khg = lut_ok ? wasm_v128_load(g_aa16_lut.sw_k_hi[1]) : v0;
    const v128_t t_khb = lut_ok ? wasm_v128_load(g_aa16_lut.sw_k_hi[2]) : v0;
    const v128_t t_klr = lut_ok ? wasm_v128_load(g_aa16_lut.sw_k_lo[0]) : v0;
    const v128_t t_klg = lut_ok ? wasm_v128_load(g_aa16_lut.sw_k_lo[1]) : v0;
    const v128_t t_klb = lut_ok ? wasm_v128_load(g_aa16_lut.sw_k_lo[2]) : v0;
    while (i + 4u <= count) {
      /* 16-byte v128 skip/solid scan: bypass 16 transparent (<=1) or solid (>=16) pixels in 1 op. */
      if (i + 16u <= count) {
        const v128_t c16 = m1_load_v128(s_off + (uint64_t)i);
        if (!wasm_v128_any_true(wasm_u8x16_gt(c16, v_one_u8))) {
          i += 16u;
          continue;
        }
        if (!wasm_v128_any_true(wasm_u8x16_lt(c16, v_16_u8))) {
          const uint64_t doff16 = d_off + (uint64_t)i * 4u;
          m1_store_v128(doff16, solid_vec);
          m1_store_v128(doff16 + 16u, solid_vec);
          m1_store_v128(doff16 + 32u, solid_vec);
          m1_store_v128(doff16 + 48u, solid_vec);
          i += 16u;
          continue;
        }
      }
      const uint64_t soff = s_off + (uint64_t)i;
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      uint32_t c0, c1, c2, c3;
      v128_t cov_v;
      if ((soff & 3ull) == 0u) {
        const uint32_t c4 = m1_load_u32(soff);
        /* 1-op skip: all 4 bytes <= 1 iff (c4 & 0xfefefefe) == 0. */
        if ((c4 & 0xfefefefeu) == 0u) {
          i += 4u;
          continue;
        }
        /* 1-op solid fast-store when all 4 bytes are in [16..31]. */
        if ((c4 & 0xf0f0f0f0u) == 0x10101010u) {
          m1_store_v128(doff, solid_vec);
          i += 4u;
          continue;
        }
        if (lut_ok) {
          cov_v = wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)c4)));
          goto do_aa16_simd;
        }
        c0 = c4 & 0xffu;
        c1 = (c4 >> 8u) & 0xffu;
        c2 = (c4 >> 16u) & 0xffu;
        c3 = c4 >> 24u;
      } else {
        c0 = m1_load_u8_safe(soff + 0u);
        c1 = m1_load_u8_safe(soff + 1u);
        c2 = m1_load_u8_safe(soff + 2u);
        c3 = m1_load_u8_safe(soff + 3u);
        if ((c0 | c1 | c2 | c3) <= 1u) {
          i += 4u;
          continue;
        }
        /* Fast-store 4 opaque glyph stem pixels (zero dst load). */
        if (c0 >= 16u && c1 >= 16u && c2 >= 16u && c3 >= 16u) {
          m1_store_v128(doff, solid_vec);
          i += 4u;
          continue;
        }
        if (lut_ok) {
          cov_v = wasm_i32x4_make((int32_t)c0, (int32_t)c1, (int32_t)c2, (int32_t)c3);
          goto do_aa16_simd;
        }
      }
      if (c0 >= 2u) {
        m1_store_u32(doff + 0u, (c0 >= 16u) ? solid_px : glyph_wine_aa16_px_u32(m1_load_u32(doff + 0u), c0, dst_fmt, text_argb, ranges));
      }
      if (c1 >= 2u) {
        m1_store_u32(doff + 4u, (c1 >= 16u) ? solid_px : glyph_wine_aa16_px_u32(m1_load_u32(doff + 4u), c1, dst_fmt, text_argb, ranges));
      }
      if (c2 >= 2u) {
        m1_store_u32(doff + 8u, (c2 >= 16u) ? solid_px : glyph_wine_aa16_px_u32(m1_load_u32(doff + 8u), c2, dst_fmt, text_argb, ranges));
      }
      if (c3 >= 2u) {
        m1_store_u32(doff + 12u, (c3 >= 16u) ? solid_px : glyph_wine_aa16_px_u32(m1_load_u32(doff + 12u), c3, dst_fmt, text_argb, ranges));
      }
      i += 4u;
      continue;
    do_aa16_simd: {
        const v128_t dv = m1_load_v128(doff);
        const v128_t ch0 = wasm_v128_and(dv, vff);
        const v128_t dg = wasm_v128_and(wasm_u32x4_shr(dv, 8), vff);
        const v128_t ch2 = wasm_v128_and(wasm_u32x4_shr(dv, 16), vff);
        const v128_t dr = is_bgra ? ch2 : ch0;
        const v128_t db = is_bgra ? ch0 : ch2;
        const v128_t khr = wasm_i8x16_swizzle(t_khr, cov_v);
        const v128_t khg = wasm_i8x16_swizzle(t_khg, cov_v);
        const v128_t khb = wasm_i8x16_swizzle(t_khb, cov_v);
        const v128_t klr = wasm_i8x16_swizzle(t_klr, cov_v);
        const v128_t klg = wasm_i8x16_swizzle(t_klg, cov_v);
        const v128_t klb = wasm_i8x16_swizzle(t_klb, cov_v);
        const v128_t orv = wine_aa_ch_u32x4(dr, vtr, v0, khr, mhr, klr, mlr);
        const v128_t ogv = wine_aa_ch_u32x4(dg, vtg, v0, khg, mhg, klg, mlg);
        const v128_t obv = wine_aa_ch_u32x4(db, vtb, v0, khb, mhb, klb, mlb);
        const v128_t aa_px = is_bgra
            ? wasm_v128_or(wasm_v128_or(obv, wasm_i32x4_shl(ogv, 8)), wasm_i32x4_shl(orv, 16))
            : wasm_v128_or(wasm_v128_or(orv, wasm_i32x4_shl(ogv, 8)), wasm_i32x4_shl(obv, 16));
        const v128_t skip_mask = wasm_u32x4_le(cov_v, v1);
        const v128_t solid_mask = wasm_u32x4_ge(cov_v, v16);
        const v128_t res = wasm_v128_bitselect(dv, wasm_v128_bitselect(solid_vec, aa_px, solid_mask), skip_mask);
        m1_store_v128(doff, res);
      }
      i += 4u;
    }
  }
#else
  (void)use_simd;
#endif
  for (; i < count; ++i) {
    const uint32_t cov = m1_load_u8_safe(s_off + (uint64_t)i);
    if (cov <= 1u) continue;
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    if (cov >= 16u) {
      m1_store_u32(doff, solid_px);
      continue;
    }
    m1_store_u32(doff, glyph_wine_aa16_px_u32(m1_load_u32(doff), cov, dst_fmt, text_argb, ranges));
  }
}

static inline uint32_t glyph_alpha8_px_u32(
    uint32_t dpx, uint32_t cov, uint32_t dst_fmt, uint32_t fg_argb, uint32_t flags) {
  if (cov == 0u) return dpx;
  const uint32_t fg_a = (fg_argb >> 24u) & 0xffu;
  if (fg_a == 0u) return dpx;
  const uint32_t eff_a = (fg_a == 255u) ? cov : kbt1_div255_round_u32(cov * fg_a);
  if (eff_a == 0u) return dpx;
  const uint32_t inv_a = 255u - eff_a;
  const uint32_t fg_r = (fg_argb >> 16u) & 0xffu;
  const uint32_t fg_g = (fg_argb >> 8u) & 0xffu;
  const uint32_t fg_b = fg_argb & 0xffu;
  const uint32_t dr = (dst_fmt == KBT1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KBT1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  const uint32_t or_ = kbt1_div255_round_u32(fg_r * eff_a + dr * inv_a);
  const uint32_t og_ = kbt1_div255_round_u32(fg_g * eff_a + dg * inv_a);
  const uint32_t ob_ = kbt1_div255_round_u32(fg_b * eff_a + db * inv_a);
  const uint32_t oa_ = (flags & KBT1_GLYPH_ZERO_DST_ALPHA)
      ? 0u
      : ((flags & KBT1_GLYPH_PRESERVE_DST_ALPHA) ? da : (eff_a + kbt1_div255_round_u32(da * inv_a)));
  if (dst_fmt == KBT1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

static inline uint32_t glyph_lcd_px_u32(
    uint32_t dpx, uint32_t spx, uint32_t dst_fmt, uint32_t src_fmt, uint32_t fg_argb, uint32_t flags) {
  const uint32_t fg_a = (fg_argb >> 24u) & 0xffu;
  if (fg_a == 0u || (spx & 0x00ffffffu) == 0u) return dpx;
  const uint32_t sr = (src_fmt == KBT1_FMT_BGRA) ? ((spx >> 16u) & 0xffu) : (spx & 0xffu);
  const uint32_t sg = (spx >> 8u) & 0xffu;
  const uint32_t sb = (src_fmt == KBT1_FMT_BGRA) ? (spx & 0xffu) : ((spx >> 16u) & 0xffu);
  const uint32_t ar = (fg_a == 255u) ? sr : kbt1_div255_round_u32(sr * fg_a);
  const uint32_t ag = (fg_a == 255u) ? sg : kbt1_div255_round_u32(sg * fg_a);
  const uint32_t ab = (fg_a == 255u) ? sb : kbt1_div255_round_u32(sb * fg_a);
  const uint32_t amax = ar > ag ? (ar > ab ? ar : ab) : (ag > ab ? ag : ab);
  if (amax == 0u) return dpx;
  const uint32_t fg_r = (fg_argb >> 16u) & 0xffu;
  const uint32_t fg_g = (fg_argb >> 8u) & 0xffu;
  const uint32_t fg_b = fg_argb & 0xffu;
  const uint32_t dr = (dst_fmt == KBT1_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KBT1_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  const uint32_t or_ = kbt1_div255_round_u32(fg_r * ar + dr * (255u - ar));
  const uint32_t og_ = kbt1_div255_round_u32(fg_g * ag + dg * (255u - ag));
  const uint32_t ob_ = kbt1_div255_round_u32(fg_b * ab + db * (255u - ab));
  const uint32_t oa_ = (flags & KBT1_GLYPH_ZERO_DST_ALPHA)
      ? 0u
      : ((flags & KBT1_GLYPH_PRESERVE_DST_ALPHA) ? da : (amax + kbt1_div255_round_u32(da * (255u - amax))));
  if (dst_fmt == KBT1_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

static inline void glyph_alpha8_m1(
    uint64_t d_off, uint64_t s_off, uint32_t count,
    uint32_t dst_fmt, uint32_t fg_argb, uint32_t flags, int use_simd) {
  const uint32_t fg_a = (fg_argb >> 24u) & 0xffu;
  if (fg_a == 0u) return;
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t v255 = wasm_i16x8_splat(255);
    const v128_t a_mask = wasm_i16x8_make(0, 0, 0, -1, 0, 0, 0, -1);
    const int16_t fg_r = (int16_t)((fg_argb >> 16u) & 0xffu);
    const int16_t fg_g = (int16_t)((fg_argb >> 8u) & 0xffu);
    const int16_t fg_b = (int16_t)(fg_argb & 0xffu);
    const int16_t c0 = (dst_fmt == KBT1_FMT_BGRA) ? fg_b : fg_r;
    const int16_t c2 = (dst_fmt == KBT1_FMT_BGRA) ? fg_r : fg_b;
    const v128_t fg16 = wasm_i16x8_make(c0, fg_g, c2, 0, c0, fg_g, c2, 0);
    const int preserve_a = (flags & KBT1_GLYPH_PRESERVE_DST_ALPHA) != 0u;
    const int zero_a = (flags & KBT1_GLYPH_ZERO_DST_ALPHA) != 0u;
    const v128_t v0 = wasm_i16x8_splat(0);
    const v128_t v0_32 = wasm_i32x4_splat(0);
    const v128_t sw_lo = wasm_i8x16_make(0, -1, 0, -1, 0, -1, 0, -1, 1, -1, 1, -1, 1, -1, 1, -1);
    const v128_t sw_hi = wasm_i8x16_make(2, -1, 2, -1, 2, -1, 2, -1, 3, -1, 3, -1, 3, -1, 3, -1);
    const uint32_t solid_px_a = ((uint32_t)(uint16_t)c0) | (((uint32_t)(uint16_t)fg_g) << 8u) |
                                (((uint32_t)(uint16_t)c2) << 16u) | (zero_a ? 0u : 0xff000000u);
    const v128_t solid_vec_a = wasm_i32x4_splat((int32_t)solid_px_a);
    const v128_t v_all_ff = wasm_i32x4_splat(-1);
    while (i + 4u <= count) {
      if (i + 16u <= count) {
        const v128_t c16 = m1_load_v128(s_off + (uint64_t)i);
        if (!wasm_v128_any_true(c16)) {
          i += 16u;
          continue;
        }
        if (fg_a == 255u && !preserve_a && wasm_i32x4_all_true(wasm_i32x4_eq(c16, v_all_ff))) {
          const uint64_t doff16 = d_off + (uint64_t)i * 4u;
          m1_store_v128(doff16, solid_vec_a);
          m1_store_v128(doff16 + 16u, solid_vec_a);
          m1_store_v128(doff16 + 32u, solid_vec_a);
          m1_store_v128(doff16 + 48u, solid_vec_a);
          i += 16u;
          continue;
        }
      }
      const uint64_t soff = s_off + (uint64_t)i;
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      v128_t a_lo, a_hi, nz_mask;
      if (fg_a == 255u) {
        uint32_t c4;
        if ((soff & 3ull) == 0u) {
          c4 = m1_load_u32(soff);
          if (c4 == 0u) { i += 4u; continue; }
        } else {
          const uint32_t cov0 = m1_load_u8_safe(soff + 0u);
          const uint32_t cov1 = m1_load_u8_safe(soff + 1u);
          const uint32_t cov2 = m1_load_u8_safe(soff + 2u);
          const uint32_t cov3 = m1_load_u8_safe(soff + 3u);
          c4 = cov0 | (cov1 << 8u) | (cov2 << 16u) | (cov3 << 24u);
          if (c4 == 0u) { i += 4u; continue; }
        }
        if (c4 == 0xffffffffu && !preserve_a) {
          m1_store_v128(doff, solid_vec_a);
          i += 4u;
          continue;
        }
        const v128_t cv = wasm_i32x4_splat((int32_t)c4);
        a_lo = wasm_i8x16_swizzle(cv, sw_lo);
        a_hi = wasm_i8x16_swizzle(cv, sw_hi);
        const v128_t cv32 = wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(cv));
        nz_mask = wasm_v128_not(wasm_i32x4_eq(cv32, v0_32));
      } else {
        uint32_t cov0, cov1, cov2, cov3;
        if ((soff & 3ull) == 0u) {
          const uint32_t c4 = m1_load_u32(soff);
          if (c4 == 0u) { i += 4u; continue; }
          cov0 = c4 & 0xffu;
          cov1 = (c4 >> 8u) & 0xffu;
          cov2 = (c4 >> 16u) & 0xffu;
          cov3 = c4 >> 24u;
        } else {
          cov0 = m1_load_u8_safe(soff + 0u);
          cov1 = m1_load_u8_safe(soff + 1u);
          cov2 = m1_load_u8_safe(soff + 2u);
          cov3 = m1_load_u8_safe(soff + 3u);
          if ((cov0 | cov1 | cov2 | cov3) == 0u) { i += 4u; continue; }
        }
        const uint32_t ea0 = kbt1_div255_round_u32(cov0 * fg_a);
        const uint32_t ea1 = kbt1_div255_round_u32(cov1 * fg_a);
        const uint32_t ea2 = kbt1_div255_round_u32(cov2 * fg_a);
        const uint32_t ea3 = kbt1_div255_round_u32(cov3 * fg_a);
        if ((ea0 | ea1 | ea2 | ea3) == 0u) { i += 4u; continue; }
        const v128_t ev = wasm_i32x4_splat((int32_t)(ea0 | (ea1 << 8u) | (ea2 << 16u) | (ea3 << 24u)));
        a_lo = wasm_i8x16_swizzle(ev, sw_lo);
        a_hi = wasm_i8x16_swizzle(ev, sw_hi);
        nz_mask = wasm_i32x4_make(ea0 ? -1 : 0, ea1 ? -1 : 0, ea2 ? -1 : 0, ea3 ? -1 : 0);
      }
      const v128_t dv = m1_load_v128(doff);
      const v128_t d_lo = wasm_u16x8_extend_low_u8x16(dv);
      const v128_t d_hi = wasm_u16x8_extend_high_u8x16(dv);
      const v128_t inv_lo = wasm_i16x8_sub(v255, a_lo);
      const v128_t inv_hi = wasm_i16x8_sub(v255, a_hi);
      const v128_t d_inv_lo = wasm_i16x8_mul(d_lo, inv_lo);
      const v128_t d_inv_hi = wasm_i16x8_mul(d_hi, inv_hi);
      const v128_t rgb_lo = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(fg16, a_lo), d_inv_lo));
      const v128_t rgb_hi = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(fg16, a_hi), d_inv_hi));
      const v128_t ao_lo = zero_a ? v0 : (preserve_a ? d_lo : wasm_i16x8_add(a_lo, div255_round_u16x8(d_inv_lo)));
      const v128_t ao_hi = zero_a ? v0 : (preserve_a ? d_hi : wasm_i16x8_add(a_hi, div255_round_u16x8(d_inv_hi)));
      const v128_t lo = wasm_v128_bitselect(ao_lo, rgb_lo, a_mask);
      const v128_t hi = wasm_v128_bitselect(ao_hi, rgb_hi, a_mask);
      m1_store_v128(doff, wasm_v128_bitselect(wasm_u8x16_narrow_i16x8(lo, hi), dv, nz_mask));
      i += 4u;
    }
  }
#else
  (void)use_simd;
#endif
  for (; i < count; ++i) {
    const uint32_t cov = m1_load_u8_safe(s_off + (uint64_t)i);
    if (cov == 0u) continue;
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    m1_store_u32(doff, glyph_alpha8_px_u32(m1_load_u32(doff), cov, dst_fmt, fg_argb, flags));
  }
}

static inline void glyph_lcd_m1(
    uint64_t d_off, uint64_t s_off, uint32_t count,
    uint32_t dst_fmt, uint32_t src_fmt, uint32_t fg_argb, uint32_t flags, int use_simd) {
  const uint32_t fg_a = (fg_argb >> 24u) & 0xffu;
  if (fg_a == 0u) return;
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t v255 = wasm_i16x8_splat(255);
    const v128_t v_fga = wasm_i16x8_splat((int16_t)fg_a);
    const v128_t rgb_mask = wasm_i32x4_splat(0x00ffffff);
    const v128_t a_mask = wasm_i16x8_make(0, 0, 0, -1, 0, 0, 0, -1);
    const int16_t fg_r = (int16_t)((fg_argb >> 16u) & 0xffu);
    const int16_t fg_g = (int16_t)((fg_argb >> 8u) & 0xffu);
    const int16_t fg_b = (int16_t)(fg_argb & 0xffu);
    const int16_t c0 = (dst_fmt == KBT1_FMT_BGRA) ? fg_b : fg_r;
    const int16_t c2 = (dst_fmt == KBT1_FMT_BGRA) ? fg_r : fg_b;
    const v128_t fg16 = wasm_i16x8_make(c0, fg_g, c2, 0, c0, fg_g, c2, 0);
    const int swap_rb = (dst_fmt != src_fmt);
    const int preserve_a = (flags & KBT1_GLYPH_PRESERVE_DST_ALPHA) != 0u;
    const int zero_a = (flags & KBT1_GLYPH_ZERO_DST_ALPHA) != 0u;
    const v128_t v0 = wasm_i16x8_splat(0);
    const int scale_a = (fg_a != 255u);
    const int keep_or_zero_a = zero_a | preserve_a;
    for (; i + 4u <= count; i += 4u) {
      v128_t sv = m1_load_v128(s_off + (uint64_t)i * 4u);
      const v128_t sv_rgb = wasm_v128_and(sv, rgb_mask);
      if (!wasm_v128_any_true(sv_rgb)) continue;
      if (swap_rb) {
        sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
      }
      v128_t a_lo = wasm_u16x8_extend_low_u8x16(sv);
      v128_t a_hi = wasm_u16x8_extend_high_u8x16(sv);
      if (scale_a) {
        a_lo = div255_round_u16x8(wasm_i16x8_mul(a_lo, v_fga));
        a_hi = div255_round_u16x8(wasm_i16x8_mul(a_hi, v_fga));
      }
      const uint64_t doff = d_off + (uint64_t)i * 4u;
      const v128_t dv = m1_load_v128(doff);
      const v128_t d_lo = wasm_u16x8_extend_low_u8x16(dv);
      const v128_t d_hi = wasm_u16x8_extend_high_u8x16(dv);
      const v128_t rgb_lo = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(fg16, a_lo), wasm_i16x8_mul(d_lo, wasm_i16x8_sub(v255, a_lo))));
      const v128_t rgb_hi = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(fg16, a_hi), wasm_i16x8_mul(d_hi, wasm_i16x8_sub(v255, a_hi))));
      v128_t ao_lo, ao_hi;
      if (keep_or_zero_a) {
        ao_lo = zero_a ? v0 : d_lo;
        ao_hi = zero_a ? v0 : d_hi;
      } else {
        const v128_t mx_lo0 = wasm_u16x8_max(
            wasm_i16x8_shuffle(a_lo, a_lo, 0, 0, 0, 0, 4, 4, 4, 4),
            wasm_i16x8_shuffle(a_lo, a_lo, 1, 1, 1, 1, 5, 5, 5, 5));
        const v128_t am_lo = wasm_u16x8_max(mx_lo0, wasm_i16x8_shuffle(a_lo, a_lo, 2, 2, 2, 2, 6, 6, 6, 6));
        const v128_t mx_hi0 = wasm_u16x8_max(
            wasm_i16x8_shuffle(a_hi, a_hi, 0, 0, 0, 0, 4, 4, 4, 4),
            wasm_i16x8_shuffle(a_hi, a_hi, 1, 1, 1, 1, 5, 5, 5, 5));
        const v128_t am_hi = wasm_u16x8_max(mx_hi0, wasm_i16x8_shuffle(a_hi, a_hi, 2, 2, 2, 2, 6, 6, 6, 6));
        ao_lo = wasm_i16x8_add(am_lo, div255_round_u16x8(wasm_i16x8_mul(d_lo, wasm_i16x8_sub(v255, am_lo))));
        ao_hi = wasm_i16x8_add(am_hi, div255_round_u16x8(wasm_i16x8_mul(d_hi, wasm_i16x8_sub(v255, am_hi))));
      }
      const v128_t lo = wasm_v128_bitselect(ao_lo, rgb_lo, a_mask);
      const v128_t hi = wasm_v128_bitselect(ao_hi, rgb_hi, a_mask);
      const v128_t nz_mask = wasm_v128_not(wasm_i32x4_eq(sv_rgb, v0));
      m1_store_v128(doff, wasm_v128_bitselect(wasm_u8x16_narrow_i16x8(lo, hi), dv, nz_mask));
    }
  }
#else
  (void)use_simd;
#endif
  for (; i < count; ++i) {
    const uint32_t spx = m1_load_u32(s_off + (uint64_t)i * 4u);
    if ((spx & 0x00ffffffu) == 0u) continue;
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    m1_store_u32(doff, glyph_lcd_px_u32(m1_load_u32(doff), spx, dst_fmt, src_fmt, fg_argb, flags));
  }
}

static inline uint32_t bilerp_px_u32(
    uint32_t p00, uint32_t p10, uint32_t p01, uint32_t p11, uint32_t fx, uint32_t fy) {
  const uint32_t ifx = 256u - fx;
  const uint32_t ify = 256u - fy;
  uint32_t out = 0u;
  for (uint32_t sh = 0u; sh < 32u; sh += 8u) {
    const uint32_t c00 = (p00 >> sh) & 0xffu;
    const uint32_t c10 = (p10 >> sh) & 0xffu;
    const uint32_t c01 = (p01 >> sh) & 0xffu;
    const uint32_t c11 = (p11 >> sh) & 0xffu;
    const uint32_t top = c00 * ifx + c10 * fx;
    const uint32_t bot = c01 * ifx + c11 * fx;
    const uint32_t v = (top * ify + bot * fy + 32768u) >> 16u;
    out |= (v > 255u ? 255u : v) << sh;
  }
  return out;
}

static int32_t read_src_px_fmt_m1(
    uint64_t src_va, uint64_t atlas_end, uint32_t src_stride,
    uint32_t src_fmt, uint32_t dst_fmt, uint32_t sx, uint32_t sy, uint32_t *out_px) {
  const uint32_t bpp = fmt_bpp(src_fmt);
  const uint64_t pva = src_va + (uint64_t)sy * src_stride + (uint64_t)sx * bpp;
  uint64_t off = 0u;
  const int32_t rc = src_row_slice(pva, bpp, atlas_end, &off);
  if (rc == 0) {
    if (src_fmt == KBT1_FMT_RGB565) *out_px = load_rgb565_px_m1(off, 0u, dst_fmt);
    else if (src_fmt == KBT1_FMT_BGR24) *out_px = load_bgr24_px_m1(off, 0u, dst_fmt);
    else {
      const uint32_t spx = m1_load_u32(off);
      *out_px = (dst_fmt == src_fmt) ? spx : swap_rb_u32(spx);
    }
    return KWFEX_CF_ST_OK;
  }
  if (rc == KBT1_MEM1_SPLIT_SLICE) {
    uint8_t tmp[4] = { 0u, 0u, 0u, 0u };
    const int32_t rrc = g_read_all(pva, tmp, bpp);
    if (rrc != 0) return rrc;
    if (src_fmt == KBT1_FMT_RGB565) {
      *out_px = promote_rgb565_to_px((uint16_t)(tmp[0] | ((uint16_t)tmp[1] << 8u)), dst_fmt);
    } else if (src_fmt == KBT1_FMT_BGR24) {
      *out_px = promote_bgr24_to_px(tmp[0], tmp[1], tmp[2], dst_fmt);
    } else {
      const uint32_t spx = (uint32_t)tmp[0] | ((uint32_t)tmp[1] << 8u) | ((uint32_t)tmp[2] << 16u) | ((uint32_t)tmp[3] << 24u);
      *out_px = (dst_fmt == src_fmt) ? spx : swap_rb_u32(spx);
    }
    return KWFEX_CF_ST_OK;
  }
  return rc;
}

/* Pure-MIT Wine 11.0 db11d0fe STRETCH_DELETESCANS (COLORONCOLOR) Bresenham mapping:
 *   - X/Y stretch (src <= dst): err = 3*src - 2*dst, add1 = 2*(src - dst), add2 = 2*src;
 *     emit src[s], step s++ on strict (err > 0)  [primitives.c:6912-6922, bitblt.c:1266-1290].
 *   - X-shrink (src_w > dst_w): err = 3*dst - 2*src, LAST s in each bucket wins
 *     [primitives.c:7167-7177].
 *   - Y-shrink (src_h > dst_h): err = 3*dst - 2*src, FIRST s in each bucket wins
 *     [bitblt.c:1296-1310].
 * Zero LGPL code copied. */
static uint32_t g_stretch_x[KBT1_MAX_DIB_W];
static uint32_t g_stretch_y[KBT1_MAX_DIB_H];

static void wine_exact_fill_lut(uint32_t *lut, uint32_t src_ext, uint32_t dst_ext, uint32_t cap, int is_y_axis) {
  const uint32_t lim = dst_ext < cap ? dst_ext : cap;
  if (src_ext <= 1u || dst_ext <= 1u) {
    for (uint32_t d = 0u; d < lim; ++d) lut[d] = 0u;
    return;
  }
  if (src_ext == dst_ext) {
    for (uint32_t d = 0u; d < lim; ++d) lut[d] = d;
    return;
  }
  if (src_ext < dst_ext) {
    int64_t err = 3ll * (int64_t)src_ext - 2ll * (int64_t)dst_ext;
    const int64_t add1 = 2ll * ((int64_t)src_ext - (int64_t)dst_ext);
    const int64_t add2 = 2ll * (int64_t)src_ext;
    uint32_t s = 0u;
    for (uint32_t d = 0u; d < lim; ++d) {
      lut[d] = s < src_ext ? s : (src_ext - 1u);
      if (err > 0) { s++; err += add1; }
      else err += add2;
    }
    return;
  }
  int64_t err = 3ll * (int64_t)dst_ext - 2ll * (int64_t)src_ext;
  const int64_t add1 = 2ll * ((int64_t)dst_ext - (int64_t)src_ext);
  const int64_t add2 = 2ll * (int64_t)dst_ext;
  uint32_t d = 0u;
  int have_d = 0;
  for (uint32_t s = 0u; s < src_ext && d < lim; ++s) {
    if (!is_y_axis) {
      lut[d] = s;
    } else if (!have_d) {
      lut[d] = s;
      have_d = 1;
    }
    if (err > 0) {
      d++;
      have_d = 0;
      err += add1;
    } else {
      err += add2;
    }
  }
  for (; d < lim; ++d) lut[d] = src_ext - 1u;
}

static inline uint32_t wine_exact_stretch_coord(uint32_t rel, uint32_t src_ext, uint32_t dst_ext, int is_y_axis) {
  if (src_ext <= 1u || dst_ext <= 1u) return 0u;
  if (src_ext == dst_ext) return rel;
  if (src_ext < dst_ext) {
    int64_t err = 3ll * (int64_t)src_ext - 2ll * (int64_t)dst_ext;
    const int64_t add1 = 2ll * ((int64_t)src_ext - (int64_t)dst_ext);
    const int64_t add2 = 2ll * (int64_t)src_ext;
    uint32_t s = 0u;
    for (uint32_t d = 0u; d < rel; ++d) {
      if (err > 0) { s++; err += add1; }
      else err += add2;
    }
    return s < src_ext ? s : (src_ext - 1u);
  }
  int64_t err = 3ll * (int64_t)dst_ext - 2ll * (int64_t)src_ext;
  const int64_t add1 = 2ll * ((int64_t)dst_ext - (int64_t)src_ext);
  const int64_t add2 = 2ll * (int64_t)dst_ext;
  uint32_t d = 0u;
  uint32_t first_s = 0u, last_s = 0u;
  int have_first = 0;
  for (uint32_t s = 0u; s < src_ext; ++s) {
    if (d == rel) {
      if (!have_first) { first_s = s; have_first = 1; }
      last_s = s;
    }
    if (err > 0) {
      if (d == rel) break;
      d++;
      err += add1;
    } else {
      err += add2;
    }
  }
  const uint32_t picked = is_y_axis ? first_s : last_s;
  return picked < src_ext ? picked : (src_ext - 1u);
}

static int32_t exec_stretch_rect_m1(
    const struct kbt1_cmd_v1 *c, uint64_t dst_va, uint64_t dib_end,
    uint32_t dst_stride, uint32_t dst_fmt,
    int32_t cx0, int32_t cy0, int32_t cx1, int32_t cy1, uint32_t *out_px) {
  const uint32_t src_w = KBT1_STRETCH_SRC_W(c);
  const uint32_t src_h = KBT1_STRETCH_SRC_H(c);
  const int bilinear = (c->flags & KBT1_STRETCH_BILINEAR) != 0u;
  const int wine_exact = (!bilinear) && ((c->flags & KBT1_STRETCH_WINE_EXACT) != 0u);
  const uint64_t atlas_end = c->src_va + (uint64_t)c->src_stride * (uint64_t)c->src_atlas_h;
  const uint32_t bpp = fmt_bpp(c->src_fmt);
  const uint32_t src_row_bytes = src_w * bpp;

  int32_t x_lo = c->dst_x < cx0 ? cx0 : c->dst_x;
  int32_t y_lo = c->dst_y < cy0 ? cy0 : c->dst_y;
  int32_t x_hi = (c->dst_x + (int32_t)c->width) > cx1 ? cx1 : (c->dst_x + (int32_t)c->width);
  int32_t y_hi = (c->dst_y + (int32_t)c->height) > cy1 ? cy1 : (c->dst_y + (int32_t)c->height);
  if (x_lo >= x_hi || y_lo >= y_hi) return KWFEX_CF_ST_OK;

  const uint32_t cw = (uint32_t)(x_hi - x_lo);
  const uint32_t rel_x0 = (uint32_t)(x_lo - c->dst_x);
  const uint32_t dst_row_bytes = cw * 4u;
  const int same_fmt = (dst_fmt == c->src_fmt);
  const int use_x_lut = (c->width <= KBT1_MAX_DIB_W);
  const int use_y_lut = wine_exact && (c->height <= KBT1_MAX_DIB_H);
  /* Stage AF: precompute clipped X coordinate / u_fp LUT once per rect (eliminates (ch-1)*cw
   * 64-bit divisions across nearest, wine_exact, and bilinear!) + inline MRU window stepping. */
  if (!bilinear) {
    if (wine_exact && use_x_lut) {
      wine_exact_fill_lut(g_stretch_x, src_w, c->width, KBT1_MAX_DIB_W, 0);
    } else if (use_x_lut) {
      for (uint32_t i = 0u; i < cw; ++i) {
        const uint32_t rx = rel_x0 + i;
        g_stretch_x[rx] = (uint32_t)(((uint64_t)rx * src_w) / c->width);
      }
    }
    if (use_y_lut) wine_exact_fill_lut(g_stretch_y, src_h, c->height, KBT1_MAX_DIB_H, 1);
  } else if (use_x_lut) {
    const int scale_u = (c->width > 1u && src_w > 1u);
    const uint64_t num_scale = (uint64_t)(src_w - 1u) * 256u;
    const uint64_t den = scale_u ? (uint64_t)(c->width - 1u) : 1u;
    for (uint32_t i = 0u; i < cw; ++i) {
      const uint32_t rx = rel_x0 + i;
      g_stretch_x[rx] = scale_u ? (uint32_t)(((uint64_t)rx * num_scale) / den) : 0u;
    }
  }

  const uint64_t d_stride64 = (uint64_t)dst_stride;
  const uint64_t s_stride64 = (uint64_t)c->src_stride;
  uint64_t d_rva = dst_va + (uint64_t)(uint32_t)y_lo * d_stride64 + (uint64_t)(uint32_t)x_lo * 4u;
  uint64_t dw_va0 = 0u, dw_va1 = 0u, dw_off = 0u;
  uint64_t sw_va0 = 0u, sw_va1 = 0u, sw_off = 0u;
  uint32_t prev_sy = 0xffffffffu;
  int32_t prev_src_rc = KBT1_MEM1_SPLIT_SLICE;
  uint64_t prev_s_off = 0u;
  uint32_t prev_sy0 = 0xffffffffu, prev_sy1 = 0xffffffffu;
  int32_t prev_s0_rc = KBT1_MEM1_SPLIT_SLICE, prev_s1_rc = KBT1_MEM1_SPLIT_SLICE;
  uint64_t prev_s0_off = 0u, prev_s1_off = 0u;

  for (int32_t dy = y_lo; dy < y_hi; ++dy) {
    const uint32_t rel_y = (uint32_t)(dy - c->dst_y);
    uint64_t d_off = 0u;
    int32_t drc = 0;
    if (d_rva >= dw_va0 && d_rva < dw_va1 && (uint64_t)dst_row_bytes <= (dw_va1 - d_rva)) {
      d_off = dw_off + (d_rva - dw_va0);
    } else {
      drc = dst_row_slice(d_rva, dst_row_bytes, dib_end, &d_off);
      if (drc < 0 && drc != KBT1_MEM1_SPLIT_SLICE) return drc;
      if (drc == 0 && g_dst_mru[0].epoch == g_batch_epoch) {
        dw_va0 = g_dst_mru[0].va0;
        dw_va1 = g_dst_mru[0].va1;
        dw_off = g_dst_mru[0].off;
      }
    }
    uint32_t *dw = (uint32_t *)g_dst_row;

    if (!bilinear) {
      const uint32_t sy = c->src_y + (wine_exact
          ? (use_y_lut ? g_stretch_y[rel_y] : wine_exact_stretch_coord(rel_y, src_h, c->height, 1))
          : (uint32_t)(((uint64_t)rel_y * src_h) / c->height));
      uint64_t s_off = 0u;
      int32_t src_rc;
      if (sy == prev_sy) {
        src_rc = prev_src_rc;
        s_off = prev_s_off;
      } else {
        const uint64_t s_rva = c->src_va + (uint64_t)sy * s_stride64 + (uint64_t)c->src_x * bpp;
        if (s_rva >= sw_va0 && s_rva < sw_va1 && (uint64_t)src_row_bytes <= (sw_va1 - s_rva)) {
          s_off = sw_off + (s_rva - sw_va0);
          src_rc = 0;
        } else {
          src_rc = src_row_slice(s_rva, src_row_bytes, atlas_end, &s_off);
          if (src_rc < 0 && src_rc != KBT1_MEM1_SPLIT_SLICE) return src_rc;
          if (src_rc == 0 && g_src_mru[0].epoch == g_batch_epoch) {
            sw_va0 = g_src_mru[0].va0;
            sw_va1 = g_src_mru[0].va1;
            sw_off = g_src_mru[0].off;
          }
        }
        if (src_rc != 0) {
          const int32_t rrc = g_read_all(s_rva, g_src_row, src_row_bytes);
          if (rrc != 0) return rrc;
        }
        prev_sy = sy;
        prev_src_rc = src_rc;
        prev_s_off = s_off;
      }
      if (drc == 0 && src_rc == 0 && c->src_fmt <= KBT1_FMT_RGBA && use_x_lut) {
        const uint32_t *sx_lut = g_stretch_x + rel_x0;
        if (same_fmt) {
          for (uint32_t i = 0u; i < cw; ++i) {
            m1_store_u32(d_off + (uint64_t)i * 4u, m1_load_u32(s_off + (uint64_t)sx_lut[i] * 4u));
          }
        } else {
          for (uint32_t i = 0u; i < cw; ++i) {
            m1_store_u32(d_off + (uint64_t)i * 4u, swap_rb_u32(m1_load_u32(s_off + (uint64_t)sx_lut[i] * 4u)));
          }
        }
      } else {
        for (uint32_t i = 0u; i < cw; ++i) {
          const uint32_t rel_x = rel_x0 + i;
          const uint32_t sx = use_x_lut ? g_stretch_x[rel_x] : (wine_exact
              ? wine_exact_stretch_coord(rel_x, src_w, c->width, 0)
              : (uint32_t)(((uint64_t)rel_x * src_w) / c->width));
          uint32_t opx = 0u;
          if (src_rc == 0) {
            if (c->src_fmt == KBT1_FMT_RGB565) opx = load_rgb565_px_m1(s_off, sx, dst_fmt);
            else if (c->src_fmt == KBT1_FMT_BGR24) opx = load_bgr24_px_m1(s_off, sx, dst_fmt);
            else {
              const uint32_t spx = m1_load_u32(s_off + (uint64_t)sx * 4u);
              opx = same_fmt ? spx : swap_rb_u32(spx);
            }
          } else if (c->src_fmt == KBT1_FMT_RGB565) {
            const uint16_t v = (uint16_t)(g_src_row[sx * 2u] | ((uint16_t)g_src_row[sx * 2u + 1u] << 8u));
            opx = promote_rgb565_to_px(v, dst_fmt);
          } else if (c->src_fmt == KBT1_FMT_BGR24) {
            opx = promote_bgr24_to_px(g_src_row[sx * 3u], g_src_row[sx * 3u + 1u], g_src_row[sx * 3u + 2u], dst_fmt);
          } else {
            const uint32_t spx = ((const uint32_t *)g_src_row)[sx];
            opx = same_fmt ? spx : swap_rb_u32(spx);
          }
          if (drc == 0) m1_store_u32(d_off + (uint64_t)i * 4u, opx);
          else dw[i] = opx;
        }
      }
    } else {
      const uint64_t v_fp = (c->height > 1u && src_h > 1u)
          ? (((uint64_t)rel_y * (uint64_t)(src_h - 1u) * 256u) / (uint64_t)(c->height - 1u))
          : 0u;
      const uint32_t ry0 = (uint32_t)(v_fp >> 8u);
      const uint32_t fy = (uint32_t)(v_fp & 255u);
      const uint32_t sy0 = c->src_y + ry0;
      const uint32_t sy1 = (ry0 + 1u < src_h) ? (sy0 + 1u) : sy0;
      uint64_t s0_off = 0u, s1_off = 0u;
      int32_t s0_rc, s1_rc;
      if (sy0 == prev_sy0 && sy1 == prev_sy1) {
        s0_rc = prev_s0_rc; s1_rc = prev_s1_rc;
        s0_off = prev_s0_off; s1_off = prev_s1_off;
      } else {
        const uint64_t s0_rva = c->src_va + (uint64_t)sy0 * s_stride64 + (uint64_t)c->src_x * bpp;
        const uint64_t s1_rva = c->src_va + (uint64_t)sy1 * s_stride64 + (uint64_t)c->src_x * bpp;
        if (s0_rva >= sw_va0 && s0_rva < sw_va1 && (uint64_t)src_row_bytes <= (sw_va1 - s0_rva)) {
          s0_off = sw_off + (s0_rva - sw_va0);
          s0_rc = 0;
        } else {
          s0_rc = src_row_slice(s0_rva, src_row_bytes, atlas_end, &s0_off);
          if (s0_rc < 0 && s0_rc != KBT1_MEM1_SPLIT_SLICE) return s0_rc;
          if (s0_rc == 0 && g_src_mru[0].epoch == g_batch_epoch) {
            sw_va0 = g_src_mru[0].va0;
            sw_va1 = g_src_mru[0].va1;
            sw_off = g_src_mru[0].off;
          }
        }
        if (sy1 == sy0) {
          s1_rc = s0_rc;
          s1_off = s0_off;
        } else if (s1_rva >= sw_va0 && s1_rva < sw_va1 && (uint64_t)src_row_bytes <= (sw_va1 - s1_rva)) {
          s1_off = sw_off + (s1_rva - sw_va0);
          s1_rc = 0;
        } else {
          s1_rc = src_row_slice(s1_rva, src_row_bytes, atlas_end, &s1_off);
          if (s1_rc < 0 && s1_rc != KBT1_MEM1_SPLIT_SLICE) return s1_rc;
          if (s1_rc == 0 && g_src_mru[0].epoch == g_batch_epoch) {
            sw_va0 = g_src_mru[0].va0;
            sw_va1 = g_src_mru[0].va1;
            sw_off = g_src_mru[0].off;
          }
        }
        prev_sy0 = sy0; prev_sy1 = sy1;
        prev_s0_rc = s0_rc; prev_s1_rc = s1_rc;
        prev_s0_off = s0_off; prev_s1_off = s1_off;
      }

      if (drc == 0 && s0_rc == 0 && s1_rc == 0 && c->src_fmt <= KBT1_FMT_RGBA && use_x_lut) {
        const uint32_t *u_lut = g_stretch_x + rel_x0;
        if (same_fmt) {
          for (uint32_t i = 0u; i < cw; ++i) {
            const uint32_t u_fp = u_lut[i];
            const uint32_t rx0 = u_fp >> 8u;
            const uint32_t fx = u_fp & 255u;
            const uint32_t rx1 = (rx0 + 1u < src_w) ? (rx0 + 1u) : rx0;
            const uint32_t p00 = m1_load_u32(s0_off + (uint64_t)rx0 * 4u);
            const uint32_t p10 = m1_load_u32(s0_off + (uint64_t)rx1 * 4u);
            const uint32_t p01 = m1_load_u32(s1_off + (uint64_t)rx0 * 4u);
            const uint32_t p11 = m1_load_u32(s1_off + (uint64_t)rx1 * 4u);
            m1_store_u32(d_off + (uint64_t)i * 4u, bilerp_px_u32(p00, p10, p01, p11, fx, fy));
          }
        } else {
          for (uint32_t i = 0u; i < cw; ++i) {
            const uint32_t u_fp = u_lut[i];
            const uint32_t rx0 = u_fp >> 8u;
            const uint32_t fx = u_fp & 255u;
            const uint32_t rx1 = (rx0 + 1u < src_w) ? (rx0 + 1u) : rx0;
            const uint32_t p00 = swap_rb_u32(m1_load_u32(s0_off + (uint64_t)rx0 * 4u));
            const uint32_t p10 = swap_rb_u32(m1_load_u32(s0_off + (uint64_t)rx1 * 4u));
            const uint32_t p01 = swap_rb_u32(m1_load_u32(s1_off + (uint64_t)rx0 * 4u));
            const uint32_t p11 = swap_rb_u32(m1_load_u32(s1_off + (uint64_t)rx1 * 4u));
            m1_store_u32(d_off + (uint64_t)i * 4u, bilerp_px_u32(p00, p10, p01, p11, fx, fy));
          }
        }
      } else {
        for (uint32_t i = 0u; i < cw; ++i) {
          const uint32_t rel_x = rel_x0 + i;
          const uint64_t u_fp = use_x_lut
              ? (uint64_t)g_stretch_x[rel_x]
              : ((c->width > 1u && src_w > 1u)
                  ? (((uint64_t)rel_x * (uint64_t)(src_w - 1u) * 256u) / (uint64_t)(c->width - 1u))
                  : 0u);
          const uint32_t rx0 = (uint32_t)(u_fp >> 8u);
          const uint32_t fx = (uint32_t)(u_fp & 255u);
          const uint32_t rx1 = (rx0 + 1u < src_w) ? (rx0 + 1u) : rx0;
          uint32_t p00 = 0u, p10 = 0u, p01 = 0u, p11 = 0u;
          if (s0_rc == 0 && s1_rc == 0 && c->src_fmt <= KBT1_FMT_RGBA) {
            p00 = same_fmt ? m1_load_u32(s0_off + (uint64_t)rx0 * 4u) : swap_rb_u32(m1_load_u32(s0_off + (uint64_t)rx0 * 4u));
            p10 = same_fmt ? m1_load_u32(s0_off + (uint64_t)rx1 * 4u) : swap_rb_u32(m1_load_u32(s0_off + (uint64_t)rx1 * 4u));
            p01 = same_fmt ? m1_load_u32(s1_off + (uint64_t)rx0 * 4u) : swap_rb_u32(m1_load_u32(s1_off + (uint64_t)rx0 * 4u));
            p11 = same_fmt ? m1_load_u32(s1_off + (uint64_t)rx1 * 4u) : swap_rb_u32(m1_load_u32(s1_off + (uint64_t)rx1 * 4u));
          } else {
            int32_t rrc;
            if ((rrc = read_src_px_fmt_m1(c->src_va, atlas_end, c->src_stride, c->src_fmt, dst_fmt, c->src_x + rx0, sy0, &p00)) != 0) return rrc;
            if ((rrc = read_src_px_fmt_m1(c->src_va, atlas_end, c->src_stride, c->src_fmt, dst_fmt, c->src_x + rx1, sy0, &p10)) != 0) return rrc;
            if ((rrc = read_src_px_fmt_m1(c->src_va, atlas_end, c->src_stride, c->src_fmt, dst_fmt, c->src_x + rx0, sy1, &p01)) != 0) return rrc;
            if ((rrc = read_src_px_fmt_m1(c->src_va, atlas_end, c->src_stride, c->src_fmt, dst_fmt, c->src_x + rx1, sy1, &p11)) != 0) return rrc;
          }
          const uint32_t opx = bilerp_px_u32(p00, p10, p01, p11, fx, fy);
          if (drc == 0) m1_store_u32(d_off + (uint64_t)i * 4u, opx);
          else dw[i] = opx;
        }
      }
    }

    if (drc == KBT1_MEM1_SPLIT_SLICE) {
      const int32_t wrc = g_write_all(d_rva, g_dst_row, dst_row_bytes);
      if (wrc != 0) return wrc;
    }
    *out_px += cw;
    d_rva += d_stride64;
  }
  return KWFEX_CF_ST_OK;
}

/* Split-page fallback helper (private row staging via zero-JS memory.copy!). */
static int32_t exec_row_split_fallback(
    const struct kbt1_cmd_v1 *c, uint64_t dst_rva, uint64_t src_rva, uint32_t cw, uint32_t dst_fmt) {
  int32_t rc = 0;
  const uint32_t row_bytes = cw * 4u;
  if (c->op == KBT1_CMD_SOLID_RECT) {
    const uint32_t px = pack_color(c->color_argb, dst_fmt);
    uint32_t *dw = (uint32_t *)g_dst_row;
    for (uint32_t i = 0u; i < cw; ++i) dw[i] = px;
    return g_write_all(dst_rva, g_dst_row, row_bytes);
  }
  if (c->op == KBT1_CMD_ROP_BLT) {
    const uint32_t rop = c->flags & 0xffu;
    if ((rc = g_read_all(dst_rva, g_dst_row, row_bytes)) != 0) return rc;
    uint32_t *dw = (uint32_t *)g_dst_row;
    if (rop == KBT1_ROP_DSTINVERT || rop == KBT1_ROP_PATINVERT) {
      const uint32_t pat_px = pack_color(c->color_argb, dst_fmt);
      for (uint32_t i = 0u; i < cw; ++i) dw[i] = rop_apply_px(dw[i], pat_px, rop, c->flags);
    } else {
      if ((rc = g_read_all(src_rva, g_src_row, row_bytes)) != 0) return rc;
      const uint32_t *sw = (const uint32_t *)g_src_row;
      for (uint32_t i = 0u; i < cw; ++i) {
        const uint32_t spx = (dst_fmt == c->src_fmt) ? sw[i] : swap_rb_u32(sw[i]);
        dw[i] = rop_apply_px(dw[i], spx, rop, c->flags);
      }
    }
    return g_write_all(dst_rva, g_dst_row, row_bytes);
  }
  if (c->op == KBT1_CMD_BLIT_OPAQUE && c->src_fmt > KBT1_FMT_RGBA) {
    const uint32_t bpp = fmt_bpp(c->src_fmt);
    const uint32_t sbytes = cw * bpp;
    if ((rc = g_read_all(src_rva, g_src_row, sbytes)) != 0) return rc;
    uint32_t *dw = (uint32_t *)g_dst_row;
    if (c->src_fmt == KBT1_FMT_RGB565) {
      for (uint32_t i = 0u; i < cw; ++i) {
        const uint16_t v = (uint16_t)(g_src_row[i * 2u] | ((uint16_t)g_src_row[i * 2u + 1u] << 8u));
        dw[i] = promote_rgb565_to_px(v, dst_fmt);
      }
    } else {
      for (uint32_t i = 0u; i < cw; ++i) {
        dw[i] = promote_bgr24_to_px(g_src_row[i * 3u], g_src_row[i * 3u + 1u], g_src_row[i * 3u + 2u], dst_fmt);
      }
    }
    return g_write_all(dst_rva, g_dst_row, row_bytes);
  }
  if (c->op == KBT1_CMD_GLYPH_ALPHA8) {
    if ((rc = g_read_all(src_rva, g_src_row, cw)) != 0) return rc;
    if ((rc = g_read_all(dst_rva, g_dst_row, row_bytes)) != 0) return rc;
    uint32_t *dw = (uint32_t *)g_dst_row;
    if (c->flags & KBT1_GLYPH_WINE_AA16) {
      const struct kbt1_wine_aa16_range_v1 *aa16_rg =
          (const struct kbt1_wine_aa16_range_v1 *)g_aa16_cached_ranges;
      for (uint32_t i = 0u; i < cw; ++i) {
        dw[i] = glyph_wine_aa16_px_u32(dw[i], g_src_row[i], dst_fmt, c->color_argb, aa16_rg);
      }
    } else {
      for (uint32_t i = 0u; i < cw; ++i) {
        dw[i] = glyph_alpha8_px_u32(dw[i], g_src_row[i], dst_fmt, c->color_argb, c->flags);
      }
    }
    return g_write_all(dst_rva, g_dst_row, row_bytes);
  }
  if ((rc = g_read_all(src_rva, g_src_row, row_bytes)) != 0) return rc;
  const uint32_t *sw = (const uint32_t *)g_src_row;
  uint32_t *dw = (uint32_t *)g_dst_row;
  if (c->op == KBT1_CMD_BLIT_OPAQUE) {
    if (dst_fmt == c->src_fmt) {
      return g_write_all(dst_rva, g_src_row, row_bytes);
    }
    for (uint32_t i = 0u; i < cw; ++i) {
      const uint32_t spx = sw[i];
      dw[i] = ((spx & 0xffu) << 16u) | ((spx >> 16u) & 0xffu) | (spx & 0xff00ff00u);
    }
    return g_write_all(dst_rva, g_dst_row, row_bytes);
  }
  if ((rc = g_read_all(dst_rva, g_dst_row, row_bytes)) != 0) return rc;
  if (c->op == KBT1_CMD_BLIT_ALPHA_OVER) {
    for (uint32_t i = 0u; i < cw; ++i) dw[i] = blend_px_u32(dw[i], sw[i], dst_fmt, c->src_fmt, 255u, 0);
  } else if (c->op == KBT1_CMD_BLIT_PREMUL_ALPHA) {
    for (uint32_t i = 0u; i < cw; ++i) dw[i] = blend_premul_px_u32(dw[i], sw[i], dst_fmt, c->src_fmt, c->flags);
  } else if (c->op == KBT1_CMD_TRANSPARENT_BLT) {
    const uint32_t key_src = key_to_src_fmt(c->color_argb, c->src_fmt);
    for (uint32_t i = 0u; i < cw; ++i) {
      if ((sw[i] & 0x00ffffffu) != key_src) dw[i] = (dst_fmt == c->src_fmt) ? sw[i] : swap_rb_u32(sw[i]);
    }
  } else if (c->op == KBT1_CMD_BLEND_SRC_ALPHA) {
    const uint32_t ca = c->flags & 0xffu;
    for (uint32_t i = 0u; i < cw; ++i) dw[i] = blend_src_alpha_px_u32(dw[i], sw[i], dst_fmt, c->src_fmt, ca);
  } else if (c->op == KBT1_CMD_GLYPH_SUBPIXEL_LCD) {
    for (uint32_t i = 0u; i < cw; ++i) dw[i] = glyph_lcd_px_u32(dw[i], sw[i], dst_fmt, c->src_fmt, c->color_argb, c->flags);
  } else {
    for (uint32_t i = 0u; i < cw; ++i) dw[i] = blend_px_u32(dw[i], sw[i], dst_fmt, c->src_fmt, c->flags & 0xffu, 1);
  }
  return g_write_all(dst_rva, g_dst_row, row_bytes);
}

static inline uint32_t pat_apply_px(uint32_t d, uint32_t p, uint32_t rop, uint32_t flags) {
  uint32_t r = p;
  if (rop == KBT1_PAT_ROP_DSTINVERT) r = ~d;
  else if (rop == KBT1_PAT_ROP_PATINVERT) r = d ^ p;
  if (flags & KBT1_ROP_MASK_RGB24) r = (r & 0x00ffffffu) | (d & 0xff000000u);
  else if (flags & KBT1_ROP_ZERO_ALPHA) r &= 0x00ffffffu;
  return r;
}

static int32_t load_pat_tile_m1(const struct kbt1_cmd_v1 *c, uint32_t dst_fmt) {
  const uint32_t rop = c->flags & 0xffu;
  if (rop == KBT1_PAT_ROP_DSTINVERT) return KWFEX_CF_ST_OK;
  if (c->src_va == 0u) {
    const uint32_t solid = pack_color(c->color_argb, dst_fmt);
    for (uint32_t y = 0u; y < 8u; ++y) {
      for (uint32_t x = 0u; x < 8u; ++x) g_pat_tile[y][x] = solid;
    }
    return KWFEX_CF_ST_OK;
  }
  if (c->flags & KBT1_PAT_FLAG_MONO_MASK) {
    uint8_t bits[8];
    const int32_t rc = g_read_all(c->src_va, bits, 8u);
    if (rc != 0) return rc;
    const uint32_t fg = pack_color(c->color_argb, dst_fmt);
    const uint32_t bg = pack_color(c->reserved0, dst_fmt);
    for (uint32_t y = 0u; y < 8u; ++y) {
      const uint32_t b = bits[y];
      for (uint32_t x = 0u; x < 8u; ++x) {
        g_pat_tile[y][x] = ((b >> (7u - x)) & 1u) ? fg : bg;
      }
    }
    return KWFEX_CF_ST_OK;
  }
  for (uint32_t y = 0u; y < 8u; ++y) {
    uint32_t row[8];
    const int32_t rc = g_read_all(c->src_va + (uint64_t)y * (uint64_t)c->src_stride, row, 32u);
    if (rc != 0) return rc;
    for (uint32_t x = 0u; x < 8u; ++x) {
      g_pat_tile[y][x] = (dst_fmt == c->src_fmt) ? row[x] : swap_rb_u32(row[x]);
    }
  }
  return KWFEX_CF_ST_OK;
}

static inline void pat_blt_row_m1(
    uint64_t d_off, uint32_t count, const uint32_t *p8, uint32_t rop, uint32_t flags, int use_simd) {
  const int keep_a = (flags & KBT1_ROP_MASK_RGB24) != 0u;
  const int zero_a = (flags & KBT1_ROP_ZERO_ALPHA) != 0u;
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t pv0 = wasm_v128_load(p8);
    const v128_t pv1 = wasm_v128_load(p8 + 4);
    const v128_t v_rgb = wasm_i32x4_splat(0x00ffffff);
    const v128_t v_a   = wasm_i32x4_splat((int32_t)0xff000000u);
    if (rop == KBT1_PAT_ROP_COPY && !keep_a && !zero_a) {
      for (; i + 16u <= count; i += 16u) {
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        m1_store_v128(doff, pv0);
        m1_store_v128(doff + 16u, pv1);
        m1_store_v128(doff + 32u, pv0);
        m1_store_v128(doff + 48u, pv1);
      }
      for (; i + 8u <= count; i += 8u) {
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        m1_store_v128(doff, pv0);
        m1_store_v128(doff + 16u, pv1);
      }
      if (i + 4u <= count) {
        m1_store_v128(d_off + (uint64_t)i * 4u, pv0);
        i += 4u;
      }
    } else if (rop == KBT1_PAT_ROP_DSTINVERT) {
      for (; i + 8u <= count; i += 8u) {
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        const v128_t dv0 = m1_load_v128(doff);
        const v128_t dv1 = m1_load_v128(doff + 16u);
        v128_t rv0 = wasm_v128_not(dv0), rv1 = wasm_v128_not(dv1);
        if (keep_a) { rv0 = wasm_v128_bitselect(dv0, rv0, v_a); rv1 = wasm_v128_bitselect(dv1, rv1, v_a); }
        else if (zero_a) { rv0 = wasm_v128_and(rv0, v_rgb); rv1 = wasm_v128_and(rv1, v_rgb); }
        m1_store_v128(doff, rv0);
        m1_store_v128(doff + 16u, rv1);
      }
      if (i + 4u <= count) {
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        const v128_t dv0 = m1_load_v128(doff);
        v128_t rv0 = wasm_v128_not(dv0);
        if (keep_a) rv0 = wasm_v128_bitselect(dv0, rv0, v_a);
        else if (zero_a) rv0 = wasm_v128_and(rv0, v_rgb);
        m1_store_v128(doff, rv0);
        i += 4u;
      }
    } else if (rop == KBT1_PAT_ROP_PATINVERT) {
      for (; i + 8u <= count; i += 8u) {
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        const v128_t dv0 = m1_load_v128(doff);
        const v128_t dv1 = m1_load_v128(doff + 16u);
        v128_t rv0 = wasm_v128_xor(dv0, pv0), rv1 = wasm_v128_xor(dv1, pv1);
        if (keep_a) { rv0 = wasm_v128_bitselect(dv0, rv0, v_a); rv1 = wasm_v128_bitselect(dv1, rv1, v_a); }
        else if (zero_a) { rv0 = wasm_v128_and(rv0, v_rgb); rv1 = wasm_v128_and(rv1, v_rgb); }
        m1_store_v128(doff, rv0);
        m1_store_v128(doff + 16u, rv1);
      }
      if (i + 4u <= count) {
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        const v128_t dv0 = m1_load_v128(doff);
        v128_t rv0 = wasm_v128_xor(dv0, pv0);
        if (keep_a) rv0 = wasm_v128_bitselect(dv0, rv0, v_a);
        else if (zero_a) rv0 = wasm_v128_and(rv0, v_rgb);
        m1_store_v128(doff, rv0);
        i += 4u;
      }
    } else {
      const v128_t pv0_z = zero_a ? wasm_v128_and(pv0, v_rgb) : pv0;
      const v128_t pv1_z = zero_a ? wasm_v128_and(pv1, v_rgb) : pv1;
      for (; i + 8u <= count; i += 8u) {
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        if (keep_a) {
          const v128_t dv0 = m1_load_v128(doff);
          const v128_t dv1 = m1_load_v128(doff + 16u);
          m1_store_v128(doff, wasm_v128_bitselect(dv0, pv0, v_a));
          m1_store_v128(doff + 16u, wasm_v128_bitselect(dv1, pv1, v_a));
        } else {
          m1_store_v128(doff, pv0_z);
          m1_store_v128(doff + 16u, pv1_z);
        }
      }
      if (i + 4u <= count) {
        const uint64_t doff = d_off + (uint64_t)i * 4u;
        if (keep_a) m1_store_v128(doff, wasm_v128_bitselect(m1_load_v128(doff), pv0, v_a));
        else m1_store_v128(doff, pv0_z);
        i += 4u;
      }
    }
  }
#else
  (void)use_simd;
#endif
  for (; i < count; ++i) {
    const uint64_t doff = d_off + (uint64_t)i * 4u;
    const uint32_t dpx = (rop == KBT1_PAT_ROP_COPY && !keep_a) ? 0u : m1_load_u32(doff);
    m1_store_u32(doff, pat_apply_px(dpx, p8[i & 7u], rop, flags));
  }
}

static int32_t exec_pat_blt_m1(
    const struct kbt1_cmd_v1 *c, uint64_t dst_va, uint64_t dib_end,
    uint32_t dst_stride, uint32_t dst_fmt,
    int32_t cx0, int32_t cy0, int32_t cx1, int32_t cy1, int use_simd, uint32_t *out_px) {
  int32_t x_lo = c->dst_x < cx0 ? cx0 : c->dst_x;
  int32_t y_lo = c->dst_y < cy0 ? cy0 : c->dst_y;
  int32_t x_hi = (c->dst_x + (int32_t)c->width) > cx1 ? cx1 : (c->dst_x + (int32_t)c->width);
  int32_t y_hi = (c->dst_y + (int32_t)c->height) > cy1 ? cy1 : (c->dst_y + (int32_t)c->height);
  if (x_lo >= x_hi || y_lo >= y_hi) return KWFEX_CF_ST_OK;

  const int32_t lrc = load_pat_tile_m1(c, dst_fmt);
  if (lrc != 0) return lrc;

  const uint32_t rop = c->flags & 0xffu;
  const int need_dst = (rop != KBT1_PAT_ROP_COPY) || ((c->flags & KBT1_ROP_MASK_RGB24) != 0u);
  const uint32_t cw = (uint32_t)(x_hi - x_lo);
  const uint32_t row_bytes = cw * 4u;
  const uint32_t phase_x = (uint32_t)(x_lo + (int32_t)c->src_x) & 7u;
  /* Stage AH: pre-rotate all 8 tile rows once per command + inline dst MRU window stepping. */
  uint32_t rot_tile[8][8] __attribute__((aligned(16)));
  if (phase_x == 0u) {
    for (uint32_t ty = 0u; ty < 8u; ++ty) {
      for (uint32_t k = 0u; k < 8u; ++k) rot_tile[ty][k] = g_pat_tile[ty][k];
    }
  } else {
    for (uint32_t ty = 0u; ty < 8u; ++ty) {
      for (uint32_t k = 0u; k < 8u; ++k) rot_tile[ty][k] = g_pat_tile[ty][(phase_x + k) & 7u];
    }
  }

  const uint64_t d_stride64 = (uint64_t)dst_stride;
  uint64_t d_rva = dst_va + (uint64_t)(uint32_t)y_lo * d_stride64 + (uint64_t)(uint32_t)x_lo * 4u;
  uint64_t dw_va0 = 0u, dw_va1 = 0u, dw_off = 0u;
  for (int32_t dy = y_lo; dy < y_hi; ++dy) {
    const uint32_t *p8 = rot_tile[(uint32_t)(dy + (int32_t)c->src_y) & 7u];
    uint64_t d_off = 0u;
    int32_t drc = 0;
    if (d_rva >= dw_va0 && d_rva < dw_va1 && (uint64_t)row_bytes <= (dw_va1 - d_rva)) {
      d_off = dw_off + (d_rva - dw_va0);
    } else {
      drc = dst_row_slice(d_rva, row_bytes, dib_end, &d_off);
      if (drc == 0 && g_dst_mru[0].epoch == g_batch_epoch) {
        dw_va0 = g_dst_mru[0].va0;
        dw_va1 = g_dst_mru[0].va1;
        dw_off = g_dst_mru[0].off;
      }
    }
    if (drc == 0) {
      pat_blt_row_m1(d_off, cw, p8, rop, c->flags, use_simd);
    } else if (drc == KBT1_MEM1_SPLIT_SLICE) {
      int32_t rc = 0;
      if (need_dst && (rc = g_read_all(d_rva, g_dst_row, row_bytes)) != 0) return rc;
      uint32_t *dw = (uint32_t *)g_dst_row;
      for (uint32_t i = 0u; i < cw; ++i) dw[i] = pat_apply_px(dw[i], p8[i & 7u], rop, c->flags);
      if ((rc = g_write_all(d_rva, g_dst_row, row_bytes)) != 0) return rc;
    } else {
      return drc;
    }
    *out_px += cw;
    d_rva += d_stride64;
  }
  return KWFEX_CF_ST_OK;
}

static int32_t validate_cmd(
    const struct kbt1_cmd_v1 *c, uint64_t dst_va, uint64_t dst_bytes,
    uint32_t *sim_aa16_valid, uint32_t *sim_aa16_color) {
  if (c->op < KBT1_CMD_SOLID_RECT || c->op > KBT1_CMD_PAT_BLT) return -KWFEX_CF_ST_BAD_ARG;
  if (c->op == KBT1_CMD_SOLID_RECT || c->op == KBT1_CMD_SCROLL_SELF) return KWFEX_CF_ST_OK;
  if (c->op == KBT1_CMD_ROP_BLT) {
    const uint32_t rop = c->flags & 0xffu;
    if (rop < KBT1_ROP_DSTINVERT || rop > KBT1_ROP_SRCPAINT) return -KWFEX_CF_ST_BAD_ARG;
    if (rop == KBT1_ROP_DSTINVERT || rop == KBT1_ROP_PATINVERT) return KWFEX_CF_ST_OK;
  }
  if (c->op == KBT1_CMD_PAT_BLT) {
    const uint32_t rop = c->flags & 0xffu;
    if (rop > KBT1_PAT_ROP_PATINVERT) return -KWFEX_CF_ST_BAD_ARG;
    if (rop == KBT1_PAT_ROP_DSTINVERT || c->src_va == 0u) return KWFEX_CF_ST_OK;
    if (c->flags & KBT1_PAT_FLAG_MONO_MASK) {
      if (ranges_overlap(c->src_va, 8u, dst_va, dst_bytes)) return -KWFEX_CF_ST_OVERLAP;
      return preflight_read_span_dedup(c->src_va, 8u);
    }
    if (c->src_fmt > KBT1_FMT_RGBA) return -KWFEX_CF_ST_BAD_ARG;
    if (c->src_atlas_w != 8u || c->src_atlas_h != 8u || c->src_stride < 32u) return -KWFEX_CF_ST_BAD_ARG;
    const uint64_t pat_bytes = (uint64_t)c->src_stride * 8u;
    if (pat_bytes > KBT1_MAX_SRC_BYTES) return -KWFEX_CF_ST_OVERFLOW;
    if (ranges_overlap(c->src_va, pat_bytes, dst_va, dst_bytes)) return -KWFEX_CF_ST_OVERLAP;
    return preflight_read_span_dedup(c->src_va, pat_bytes);
  }
  const int allow_packed_fmt = (c->op == KBT1_CMD_BLIT_OPAQUE || c->op == KBT1_CMD_STRETCH_RECT);
  if (c->src_fmt > (allow_packed_fmt ? KBT1_FMT_BGR24 : KBT1_FMT_RGBA)) return -KWFEX_CF_ST_BAD_ARG;
  const uint32_t bpp = cmd_src_bpp(c);
  if (c->src_atlas_w == 0u || c->src_atlas_h == 0u || c->src_stride < c->src_atlas_w * bpp) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  if (c->op == KBT1_CMD_STRETCH_RECT) {
    const uint32_t sw = KBT1_STRETCH_SRC_W(c);
    const uint32_t sh = KBT1_STRETCH_SRC_H(c);
    if (sw == 0u || sh == 0u || c->width == 0u || c->height == 0u) return -KWFEX_CF_ST_BAD_ARG;
    if (c->src_x > c->src_atlas_w || c->src_y > c->src_atlas_h ||
        sw > c->src_atlas_w - c->src_x || sh > c->src_atlas_h - c->src_y) {
      return -KWFEX_CF_ST_BAD_ARG;
    }
  } else {
    if (c->src_x > c->src_atlas_w || c->src_y > c->src_atlas_h ||
        c->width > c->src_atlas_w - c->src_x || c->height > c->src_atlas_h - c->src_y) {
      return -KWFEX_CF_ST_BAD_ARG;
    }
  }
  const int is_a8 = (c->op == KBT1_CMD_GLYPH_ALPHA8);
  const int is_aa16 = is_a8 && ((c->flags & KBT1_GLYPH_WINE_AA16) != 0u);
  const int is_reuse = is_a8 && ((c->flags & KBT1_GLYPH_REUSE_LAST_RANGES) != 0u);
  if (is_reuse) {
    if (!is_aa16) return -KWFEX_CF_ST_BAD_ARG;
    if (!*sim_aa16_valid || c->color_argb != *sim_aa16_color) return -KWFEX_CF_ST_BAD_ARG;
  }
  const uint64_t aa16_hdr = (is_aa16 && !is_reuse) ? KBT1_WINE_AA16_HDR_BYTES : 0u;
  const uint64_t atlas_bytes = aa16_hdr + (uint64_t)c->src_stride * (uint64_t)c->src_atlas_h;
  if (atlas_bytes > KBT1_MAX_SRC_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  if (ranges_overlap(c->src_va, atlas_bytes, dst_va, dst_bytes)) return -KWFEX_CF_ST_OVERLAP;
  const int32_t prc = preflight_read_span_dedup(c->src_va, atlas_bytes);
  if (prc != 0) return prc;
  if (is_aa16 && !is_reuse) {
    *sim_aa16_valid = 1u;
    *sim_aa16_color = c->color_argb;
  }
  return KWFEX_CF_ST_OK;
}

#ifdef __wasm_simd128__
static inline void copy_row_memmove_v128_m1(uint64_t d_off, uint64_t s_off, uint32_t bytes) {
  if (d_off == s_off || bytes == 0u) return;
  if (d_off < s_off || d_off >= s_off + (uint64_t)bytes) {
    uint32_t i = 0u;
    for (; i + 16u <= bytes; i += 16u) {
      const v128_t v = m1_load_v128(s_off + (uint64_t)i);
      m1_store_v128(d_off + (uint64_t)i, v);
    }
    for (; i + 4u <= bytes; i += 4u) {
      m1_store_u32(d_off + (uint64_t)i, m1_load_u32(s_off + (uint64_t)i));
    }
  } else {
    uint32_t i = bytes;
    while (i >= 16u) {
      i -= 16u;
      const v128_t v = m1_load_v128(s_off + (uint64_t)i);
      m1_store_v128(d_off + (uint64_t)i, v);
    }
    while (i >= 4u) {
      i -= 4u;
      m1_store_u32(d_off + (uint64_t)i, m1_load_u32(s_off + (uint64_t)i));
    }
  }
}
#endif

static int32_t exec_scroll_self_m1(
    const struct kbt1_cmd_v1 *c, uint64_t dst_va, uint64_t dib_end,
    uint32_t dst_w, uint32_t dst_h, uint32_t dst_stride,
    int32_t cx0, int32_t cy0, int32_t cx1, int32_t cy1, uint32_t *out_px) {
  const int32_t dx = c->dst_x - (int32_t)c->src_x;
  const int32_t dy = c->dst_y - (int32_t)c->src_y;
  if (dx == 0 && dy == 0) return KWFEX_CF_ST_OK;
  int32_t x_lo = c->dst_x < cx0 ? cx0 : c->dst_x;
  int32_t y_lo = c->dst_y < cy0 ? cy0 : c->dst_y;
  int32_t x_hi = (c->dst_x + (int32_t)c->width) > cx1 ? cx1 : (c->dst_x + (int32_t)c->width);
  int32_t y_hi = (c->dst_y + (int32_t)c->height) > cy1 ? cy1 : (c->dst_y + (int32_t)c->height);
  if (x_lo - dx < 0) x_lo = dx;
  if (y_lo - dy < 0) y_lo = dy;
  if (x_hi - dx > (int32_t)dst_w) x_hi = (int32_t)dst_w + dx;
  if (y_hi - dy > (int32_t)dst_h) y_hi = (int32_t)dst_h + dy;
  if (x_lo >= x_hi || y_lo >= y_hi) return KWFEX_CF_ST_OK;
  const uint32_t cw = (uint32_t)(x_hi - x_lo);
  const uint32_t ch = (uint32_t)(y_hi - y_lo);
  const uint32_t row_bytes = cw * 4u;

  /* Stage AG: full-width vertical scroll (dx==0, row_bytes==dst_stride) collapses rows into
   * contiguous memmove-safe memory.copy chunks (up to 256 KiB forward, 4 KiB page-aligned reverse). */
  if (dx == 0 && row_bytes == dst_stride && x_lo == 0) {
    uint64_t rem = (uint64_t)ch * (uint64_t)dst_stride;
    if (dy < 0) {
      uint64_t d_cur = dst_va + (uint64_t)(uint32_t)y_lo * (uint64_t)dst_stride;
      uint64_t s_cur = dst_va + (uint64_t)(uint32_t)(y_lo - dy) * (uint64_t)dst_stride;
      while (rem > 0u) {
        const uint32_t probe = rem > KBT1_MAX_SLICE_BYTES ? KBT1_MAX_SLICE_BYTES : (uint32_t)rem;
        uint64_t d_off = 0u, s_off = 0u;
        int32_t d_n = kwfex_dtlb_resolve_slice(&g_dtlb, d_cur, (int32_t)probe, 1, &d_off);
        if (d_n == 0) d_n = kwfex_cf_page_slice_write_span(d_cur, (int32_t)probe, &d_off);
        if (d_n <= 0) return d_n < 0 ? d_n : -KWFEX_CF_ST_UNMAPPED;
        const int32_t s_probe = d_n < (int32_t)probe ? d_n : (int32_t)probe;
        int32_t s_n = kwfex_dtlb_resolve_slice(&g_dtlb, s_cur, s_probe, 0, &s_off);
        if (s_n == 0) s_n = kwfex_cf_page_slice_read_span(s_cur, s_probe, &s_off);
        if (s_n <= 0) return s_n < 0 ? s_n : -KWFEX_CF_ST_UNMAPPED;
        const uint32_t n = (uint32_t)(d_n < s_n ? d_n : s_n);
        m1_copy_g2g(d_off, s_off, (uint64_t)n);
        d_cur += (uint64_t)n;
        s_cur += (uint64_t)n;
        rem -= (uint64_t)n;
      }
    } else {
      uint64_t d_end = dst_va + (uint64_t)(uint32_t)y_hi * (uint64_t)dst_stride;
      uint64_t s_end = dst_va + (uint64_t)(uint32_t)(y_hi - dy) * (uint64_t)dst_stride;
      while (rem > 0u) {
        const uint64_t d_pstart = (d_end - 1u) & ~4095ull;
        const uint64_t s_pstart = (s_end - 1u) & ~4095ull;
        const uint64_t d_back = d_end - d_pstart;
        const uint64_t s_back = s_end - s_pstart;
        uint64_t ch64 = rem < d_back ? rem : d_back;
        if (s_back < ch64) ch64 = s_back;
        const uint32_t chunk = (uint32_t)ch64;
        const uint64_t d_cur = d_end - ch64;
        const uint64_t s_cur = s_end - ch64;
        uint64_t d_off = 0u, s_off = 0u;
        int32_t d_n = kwfex_dtlb_resolve_slice(&g_dtlb, d_cur, (int32_t)chunk, 1, &d_off);
        if (d_n == 0) d_n = kwfex_cf_page_slice_write_span(d_cur, (int32_t)chunk, &d_off);
        if (d_n < (int32_t)chunk) return d_n < 0 ? d_n : -KWFEX_CF_ST_UNMAPPED;
        int32_t s_n = kwfex_dtlb_resolve_slice(&g_dtlb, s_cur, (int32_t)chunk, 0, &s_off);
        if (s_n == 0) s_n = kwfex_cf_page_slice_read_span(s_cur, (int32_t)chunk, &s_off);
        if (s_n < (int32_t)chunk) return s_n < 0 ? s_n : -KWFEX_CF_ST_UNMAPPED;
        m1_copy_g2g(d_off, s_off, ch64);
        d_end = d_cur;
        s_end = s_cur;
        rem -= ch64;
      }
    }
    *out_px += cw * ch;
    return KWFEX_CF_ST_OK;
  }

  const int32_t y_start = (dy > 0) ? (y_hi - 1) : y_lo;
  const int32_t y_end   = (dy > 0) ? (y_lo - 1) : y_hi;
  const int32_t y_step  = (dy > 0) ? -1 : 1;
  const int64_t row_step64 = (dy > 0) ? -(int64_t)dst_stride : (int64_t)dst_stride;
  uint64_t d_rva = dst_va + (uint64_t)(uint32_t)y_start * (uint64_t)dst_stride + (uint64_t)(uint32_t)x_lo * 4u;
  uint64_t s_rva = dst_va + (uint64_t)(uint32_t)(y_start - dy) * (uint64_t)dst_stride + (uint64_t)(uint32_t)(x_lo - dx) * 4u;
  uint64_t dw_va0 = 0u, dw_va1 = 0u, dw_off = 0u;
  uint64_t sw_va0 = 0u, sw_va1 = 0u, sw_off = 0u;

  for (int32_t y = y_start; y != y_end; y += y_step) {
    uint64_t d_off = 0u, s_off = 0u;
    int32_t drc = 0;
    if (d_rva >= dw_va0 && d_rva < dw_va1 && (uint64_t)row_bytes <= (dw_va1 - d_rva)) {
      d_off = dw_off + (d_rva - dw_va0);
    } else {
      drc = dst_row_slice(d_rva, row_bytes, dib_end, &d_off);
      if (drc < 0 && drc != KBT1_MEM1_SPLIT_SLICE) return drc;
      if (drc == 0 && g_dst_mru[0].epoch == g_batch_epoch) {
        dw_va0 = g_dst_mru[0].va0;
        dw_va1 = g_dst_mru[0].va1;
        dw_off = g_dst_mru[0].off;
      }
    }
    int32_t src_ok = KBT1_MEM1_SPLIT_SLICE;
    if (drc == 0) {
      if (s_rva >= sw_va0 && s_rva < sw_va1 && (uint64_t)row_bytes <= (sw_va1 - s_rva)) {
        s_off = sw_off + (s_rva - sw_va0);
        src_ok = 0;
      } else if (s_rva >= dw_va0 && s_rva < dw_va1 && (uint64_t)row_bytes <= (dw_va1 - s_rva)) {
        s_off = dw_off + (s_rva - dw_va0);
        src_ok = 0;
      } else if (win_lookup(g_dst_mru, g_dst_win, KBT1_DST_WIN_SLOTS - 1u, s_rva, row_bytes, &s_off)) {
        src_ok = 0;
        if (g_dst_mru[0].epoch == g_batch_epoch) {
          sw_va0 = g_dst_mru[0].va0;
          sw_va1 = g_dst_mru[0].va1;
          sw_off = g_dst_mru[0].off;
        }
      } else {
        src_ok = src_row_slice(s_rva, row_bytes, dib_end, &s_off);
        if (src_ok < 0 && src_ok != KBT1_MEM1_SPLIT_SLICE) return src_ok;
        if (src_ok == 0 && g_src_mru[0].epoch == g_batch_epoch) {
          sw_va0 = g_src_mru[0].va0;
          sw_va1 = g_src_mru[0].va1;
          sw_off = g_src_mru[0].off;
        }
      }
    }
    if (drc == 0 && src_ok == 0) {
#ifdef __wasm_simd128__
      if (row_bytes < 256u) {
        copy_row_memmove_v128_m1(d_off, s_off, row_bytes);
      } else {
        m1_copy_g2g(d_off, s_off, (uint64_t)row_bytes);
      }
#else
      m1_copy_g2g(d_off, s_off, (uint64_t)row_bytes);
#endif
    } else {
      int32_t rc = g_read_all(s_rva, g_dst_row, row_bytes);
      if (rc != 0) return rc;
      rc = g_write_all(d_rva, g_dst_row, row_bytes);
      if (rc != 0) return rc;
    }
    *out_px += cw;
    d_rva = (uint64_t)((int64_t)d_rva + row_step64);
    s_rva = (uint64_t)((int64_t)s_rva + row_step64);
  }
  return KWFEX_CF_ST_OK;
}

uint32_t kbt1_mem1_ptr_size(void) { return (uint32_t)sizeof(void *); }
uint32_t kbt1_mem1_long_size(void) { return (uint32_t)sizeof(long); }

static int32_t exec_tiny_batch_mem1(
    uint64_t req_va,
    const struct kbt1_batch_req_v1 *req,
    uint64_t dib_bytes,
    int use_simd) {
  if (g_dtlb.tlb_r_base == 0u || g_dtlb.tlb_w_base == 0u) return 1;
  const uint32_t n_cmds = req->cmd_count;
  const uint64_t cmds_bytes = (uint64_t)n_cmds * sizeof(struct kbt1_cmd_v1);
  if (ranges_overlap(req->cmds_va, cmds_bytes, req->dst_dib_va, dib_bytes)) {
    return -KWFEX_CF_ST_OVERLAP;
  }
  /* Single-pass combined R+W inline DTLB check on full dst_dib (preserves atomic CODE_FLAG -6!). */
  int32_t rc = kwfex_dtlb_preflight_rw_span(&g_dtlb, req->dst_dib_va, dib_bytes);
  if (rc < 0) return rc;
  if (rc == 0) return 1; /* miss -> full fallback */

  /* Resolve cmds_va in 1 DTLB slice (fallback if >1 scattered page or miss). */
  uint64_t cmds_off = 0u;
  const int32_t cn = kwfex_dtlb_resolve_slice(&g_dtlb, req->cmds_va, (int32_t)cmds_bytes, 0, &cmds_off);
  if (cn < 0) return cn;
  if (cn < (int32_t)cmds_bytes) return 1;
  m1_copy_g2p(g_cmds, cmds_off, cmds_bytes);

  /* Validate & inline-DTLB preflight all 1..4 cmds BEFORE writing byte 0. */
  uint32_t sim_aa16_valid = g_aa16_cached_valid;
  uint32_t sim_aa16_color = g_aa16_cached_color;
  for (uint32_t i = 0u; i < n_cmds; ++i) {
    const struct kbt1_cmd_v1 *c = &g_cmds[i];
    if (c->op != KBT1_CMD_SOLID_RECT &&
        c->op != KBT1_CMD_BLIT_OPAQUE &&
        c->op != KBT1_CMD_TRANSPARENT_BLT &&
        c->op != KBT1_CMD_BLEND_SRC_ALPHA &&
        c->op != KBT1_CMD_GLYPH_ALPHA8 &&
        c->op != KBT1_CMD_GLYPH_SUBPIXEL_LCD) {
      return 1; /* let general path handle STRETCH/SCROLL/ROP/ALPHA_OVER/PREMUL */
    }
    if (c->op == KBT1_CMD_SOLID_RECT) continue;
    if (c->src_fmt > KBT1_FMT_RGBA) return -KWFEX_CF_ST_BAD_ARG;
    const uint32_t bpp = cmd_src_bpp(c);
    if (c->src_atlas_w == 0u || c->src_atlas_h == 0u || c->src_stride < c->src_atlas_w * bpp) {
      return -KWFEX_CF_ST_BAD_ARG;
    }
    if (c->src_x > c->src_atlas_w || c->src_y > c->src_atlas_h ||
        c->width > c->src_atlas_w - c->src_x || c->height > c->src_atlas_h - c->src_y) {
      return -KWFEX_CF_ST_BAD_ARG;
    }
    const int is_a8 = (c->op == KBT1_CMD_GLYPH_ALPHA8);
    const int is_aa16 = is_a8 && ((c->flags & KBT1_GLYPH_WINE_AA16) != 0u);
    const int is_reuse = is_a8 && ((c->flags & KBT1_GLYPH_REUSE_LAST_RANGES) != 0u);
    if (is_reuse) {
      if (!is_aa16) return -KWFEX_CF_ST_BAD_ARG;
      if (!sim_aa16_valid || c->color_argb != sim_aa16_color) return -KWFEX_CF_ST_BAD_ARG;
    }
    const uint64_t aa16_hdr = (is_aa16 && !is_reuse) ? KBT1_WINE_AA16_HDR_BYTES : 0u;
    const uint64_t atlas_bytes = aa16_hdr + (uint64_t)c->src_stride * (uint64_t)c->src_atlas_h;
    if (atlas_bytes > KBT1_MAX_SRC_BYTES) return -KWFEX_CF_ST_OVERFLOW;
    if (ranges_overlap(c->src_va, atlas_bytes, req->dst_dib_va, dib_bytes)) {
      return -KWFEX_CF_ST_OVERLAP;
    }
    rc = kwfex_dtlb_preflight_span(&g_dtlb, c->src_va, atlas_bytes, 0);
    if (rc < 0) return rc;
    if (rc == 0) return 1;
    if (is_aa16 && !is_reuse) {
      sim_aa16_valid = 1u;
      sim_aa16_color = c->color_argb;
    }
  }

  /* Execute with 1-slot page-aligned MRU registers (zero 1024-slot table writes / SplitMix!). */
  const int32_t cx0 = req->clip_x0 < 0 ? 0 : req->clip_x0;
  const int32_t cy0 = req->clip_y0 < 0 ? 0 : req->clip_y0;
  const int32_t cx1 = req->clip_x1 > (int32_t)req->dst_width ? (int32_t)req->dst_width : req->clip_x1;
  const int32_t cy1 = req->clip_y1 > (int32_t)req->dst_height ? (int32_t)req->dst_height : req->clip_y1;
  uint64_t last_d_pva = ~0ull, last_d_hp = 0u;
  uint64_t last_s_pva = ~0ull, last_s_hp = 0u;
  uint32_t px_drawn = 0u;
  for (uint32_t ci = 0u; ci < n_cmds; ++ci) {
    const struct kbt1_cmd_v1 *c = &g_cmds[ci];
    record_op_stat(c->op, c->flags);
    const int is_wine_aa16 = (c->op == KBT1_CMD_GLYPH_ALPHA8 && (c->flags & KBT1_GLYPH_WINE_AA16));
    const int reuse_aa16 = is_wine_aa16 && ((c->flags & KBT1_GLYPH_REUSE_LAST_RANGES) != 0u);
    if (is_wine_aa16) {
      if (reuse_aa16) {
        if (!g_aa16_cached_valid || c->color_argb != g_aa16_cached_color) {
          return -KWFEX_CF_ST_BAD_ARG;
        }
        g_aa16_cache_hits++;
      } else {
        if ((rc = g_read_all(c->src_va, g_aa16_ranges, (uint32_t)sizeof(g_aa16_ranges))) != 0) return rc;
        prepare_aa16_lut(c->color_argb);
      }
    }
    const int32_t x_lo = c->dst_x < cx0 ? cx0 : c->dst_x;
    const int32_t y_lo = c->dst_y < cy0 ? cy0 : c->dst_y;
    const int32_t x_hi = (c->dst_x + (int32_t)c->width) > cx1 ? cx1 : (c->dst_x + (int32_t)c->width);
    const int32_t y_hi = (c->dst_y + (int32_t)c->height) > cy1 ? cy1 : (c->dst_y + (int32_t)c->height);
    if (x_lo >= x_hi || y_lo >= y_hi) continue;
    const uint32_t cw = (uint32_t)(x_hi - x_lo);
    const uint32_t row_bytes = cw * 4u;
    if (c->op == KBT1_CMD_SOLID_RECT) {
      const uint32_t px = pack_color(c->color_argb, req->dst_fmt);
      for (int32_t dy = y_lo; dy < y_hi; ++dy) {
        const uint64_t d_rva = req->dst_dib_va + (uint64_t)(uint32_t)dy * req->dst_stride + (uint64_t)(uint32_t)x_lo * 4u;
        const uint32_t d_poff = (uint32_t)(d_rva & 4095ull);
        if (d_poff + row_bytes <= 4096u) {
          const uint64_t d_pva = d_rva & ~4095ull;
          if (d_pva != last_d_pva) {
            if (kwfex_dtlb_lookup_page(&g_dtlb, d_pva, 1, &last_d_hp) != 1) return -KWFEX_CF_ST_UNMAPPED;
            last_d_pva = d_pva;
          }
          fill_row_m1(last_d_hp + (uint64_t)d_poff, cw, px);
        } else {
          if ((rc = exec_row_split_fallback(c, d_rva, 0u, cw, req->dst_fmt)) != 0) return rc;
        }
        px_drawn += cw;
      }
      continue;
    }
    const uint32_t sx_off = (uint32_t)(x_lo - c->dst_x);
    const uint32_t s_bpp = cmd_src_bpp(c);
    const uint32_t s_row_bytes = cw * s_bpp;
    const uint64_t s_base_va = c->src_va + ((is_wine_aa16 && !reuse_aa16) ? KBT1_WINE_AA16_HDR_BYTES : 0u);
    const struct kbt1_wine_aa16_range_v1 *aa16_rg =
        (const struct kbt1_wine_aa16_range_v1 *)g_aa16_cached_ranges;
    for (int32_t dy = y_lo; dy < y_hi; ++dy) {
      const uint32_t sy = c->src_y + (uint32_t)(dy - c->dst_y);
      const uint64_t d_rva = req->dst_dib_va + (uint64_t)(uint32_t)dy * req->dst_stride + (uint64_t)(uint32_t)x_lo * 4u;
      const uint64_t s_rva = s_base_va + (uint64_t)sy * c->src_stride + (uint64_t)(c->src_x + sx_off) * s_bpp;
      const uint32_t d_poff = (uint32_t)(d_rva & 4095ull);
      const uint32_t s_poff = (uint32_t)(s_rva & 4095ull);
      if (d_poff + row_bytes <= 4096u && s_poff + s_row_bytes <= 4096u) {
        const uint64_t d_pva = d_rva & ~4095ull;
        const uint64_t s_pva = s_rva & ~4095ull;
        if (d_pva != last_d_pva) {
          if (kwfex_dtlb_lookup_page(&g_dtlb, d_pva, 1, &last_d_hp) != 1) return -KWFEX_CF_ST_UNMAPPED;
          last_d_pva = d_pva;
        }
        if (s_pva != last_s_pva) {
          if (kwfex_dtlb_lookup_page(&g_dtlb, s_pva, 0, &last_s_hp) != 1) return -KWFEX_CF_ST_UNMAPPED;
          last_s_pva = s_pva;
        }
        const uint64_t d_off = last_d_hp + (uint64_t)d_poff;
        const uint64_t s_off = last_s_hp + (uint64_t)s_poff;
        if (c->op == KBT1_CMD_BLIT_OPAQUE) {
          copy_opaque_m1(d_off, s_off, cw, req->dst_fmt, c->src_fmt);
        } else if (c->op == KBT1_CMD_TRANSPARENT_BLT) {
          transparent_blt_m1(d_off, s_off, cw, req->dst_fmt, c->src_fmt, c->color_argb, use_simd);
        } else if (c->op == KBT1_CMD_GLYPH_ALPHA8) {
          if (is_wine_aa16) {
            glyph_wine_aa16_m1(d_off, s_off, cw, req->dst_fmt, c->color_argb, aa16_rg, use_simd);
          } else {
            glyph_alpha8_m1(d_off, s_off, cw, req->dst_fmt, c->color_argb, c->flags, use_simd);
          }
        } else if (c->op == KBT1_CMD_GLYPH_SUBPIXEL_LCD) {
          glyph_lcd_m1(d_off, s_off, cw, req->dst_fmt, c->src_fmt, c->color_argb, c->flags, use_simd);
        } else {
          blend_src_alpha_m1(d_off, s_off, cw, req->dst_fmt, c->src_fmt, c->flags & 0xffu, use_simd);
        }
      } else {
        if ((rc = exec_row_split_fallback(c, d_rva, s_rva, cw, req->dst_fmt)) != 0) return rc;
      }
      px_drawn += cw;
    }
  }
  const uint32_t out_stats[2] = { n_cmds, px_drawn };
  const int32_t wrc = g_write_all(req_va + offsetof(struct kbt1_batch_req_v1, out_cmds_done), out_stats, 8u);
  if (wrc == 0) g_op_stats[5]++;
  return wrc;
}

static int32_t exec_batch_mem1_impl(uint64_t req_va, int use_simd) {
  int32_t rc = 0;
  /* Bump O(1) batch epoch BEFORE any preflight so ZERO tags survive across calls! */
  (void)kwfex_dtlb_check_gen(&g_dtlb);
  reset_batch_caches(0u);
  if ((rc = preflight_read_span_dedup(req_va, sizeof(struct kbt1_batch_req_v1))) != 0) return rc;
  if ((rc = preflight_write_span_dedup(req_va + offsetof(struct kbt1_batch_req_v1, out_cmds_done), 8u)) != 0) return rc;

  struct kbt1_batch_req_v1 req;
  if ((rc = g_read_all(req_va, &req, (uint32_t)sizeof(req))) != 0) return rc;
  if (req.magic != KBT1_MAGIC || req.version != KBT1_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.cmd_count == 0u || req.cmd_count > KBT1_MAX_CMDS) return -KWFEX_CF_ST_BAD_ARG;
  if (req.dst_fmt > KBT1_FMT_RGBA) return -KWFEX_CF_ST_BAD_ARG;
  if (req.dst_width == 0u || req.dst_width > KBT1_MAX_DIB_W ||
      req.dst_height == 0u || req.dst_height > KBT1_MAX_DIB_H ||
      req.dst_stride < req.dst_width * 4u) return -KWFEX_CF_ST_BAD_ARG;
  const uint64_t dib_bytes = (uint64_t)req.dst_stride * (uint64_t)req.dst_height;
  if (dib_bytes > KBT1_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  if (req.cmd_count <= 4u && g_dtlb.tlb_r_base != 0u && g_dtlb.tlb_w_base != 0u) {
    const int32_t trc = exec_tiny_batch_mem1(req_va, &req, dib_bytes, use_simd);
    if (trc != 1) return trc;
  }
  const uint64_t cmds_bytes = (uint64_t)req.cmd_count * sizeof(struct kbt1_cmd_v1);
  if (ranges_overlap(req.cmds_va, cmds_bytes, req.dst_dib_va, dib_bytes)) return -KWFEX_CF_ST_OVERLAP;

  /* Whole-batch atomic preflight BEFORE any guest framebuffer mutation (deduped intra-batch)! */
  if ((rc = preflight_read_span_dedup(req.cmds_va, cmds_bytes)) != 0) return rc;
  if ((rc = g_read_all(req.cmds_va, g_cmds, (uint32_t)cmds_bytes)) != 0) return rc;
  /* Honor KBT1_FLAG_SKIP_INIT_READ fail-closed ONLY when every command is a pure overwrite. */
  int can_skip_dst_read = 0;
  if ((req.flags & KBT1_FLAG_SKIP_INIT_READ) != 0u) {
    can_skip_dst_read = 1;
    for (uint32_t i = 0u; i < req.cmd_count; ++i) {
      const uint32_t op = g_cmds[i].op;
      const uint32_t fl = g_cmds[i].flags;
      const int pure_ow = (op == KBT1_CMD_SOLID_RECT) ||
                          (op == KBT1_CMD_BLIT_OPAQUE) ||
                          (op == KBT1_CMD_PAT_BLT &&
                           (fl & 0xffu) == KBT1_PAT_ROP_COPY &&
                           !(fl & KBT1_ROP_MASK_RGB24));
      if (!pure_ow) {
        can_skip_dst_read = 0;
        break;
      }
    }
  }
  const int32_t rw_rc = can_skip_dst_read
      ? kwfex_dtlb_preflight_span(&g_dtlb, req.dst_dib_va, dib_bytes, 1)
      : kwfex_dtlb_preflight_rw_span(&g_dtlb, req.dst_dib_va, dib_bytes);
  if (rw_rc < 0) return rw_rc;
  if (rw_rc != 1) {
    /* Write-first preflight (Stage Z): resolves COW + page mapping in 1 fault/page
     * instead of 2 (RO read fault then COW write fault) on cold live-Linux surfaces! */
    if ((rc = preflight_write_span_dedup(req.dst_dib_va, dib_bytes)) != 0) return rc;
    if (!can_skip_dst_read) {
      if ((rc = preflight_read_span_dedup(req.dst_dib_va, dib_bytes)) != 0) return rc;
    }
  }
  uint32_t sim_aa16_valid = g_aa16_cached_valid;
  uint32_t sim_aa16_color = g_aa16_cached_color;
  for (uint32_t i = 0u; i < req.cmd_count; ++i) {
    if ((rc = validate_cmd(&g_cmds[i], req.dst_dib_va, dib_bytes, &sim_aa16_valid, &sim_aa16_color)) != 0) return rc;
  }
  g_dst_base_va = req.dst_dib_va;

  const uint64_t dib_end = req.dst_dib_va + dib_bytes;
  const int32_t cx0 = req.clip_x0 < 0 ? 0 : req.clip_x0;
  const int32_t cy0 = req.clip_y0 < 0 ? 0 : req.clip_y0;
  const int32_t cx1 = req.clip_x1 > (int32_t)req.dst_width ? (int32_t)req.dst_width : req.clip_x1;
  const int32_t cy1 = req.clip_y1 > (int32_t)req.dst_height ? (int32_t)req.dst_height : req.clip_y1;

  uint32_t px_drawn = 0u;
  for (uint32_t ci = 0u; ci < req.cmd_count; ++ci) {
    const struct kbt1_cmd_v1 *c = &g_cmds[ci];
    record_op_stat(c->op, c->flags);
    if (c->op == KBT1_CMD_SCROLL_SELF) {
      g_src_base_va = req.dst_dib_va;
      rc = exec_scroll_self_m1(c, req.dst_dib_va, dib_end, req.dst_width, req.dst_height,
                               req.dst_stride, cx0, cy0, cx1, cy1, &px_drawn);
      if (rc != 0) return rc;
      continue;
    }
    if (c->op == KBT1_CMD_STRETCH_RECT) {
      g_src_base_va = c->src_va;
      rc = exec_stretch_rect_m1(c, req.dst_dib_va, dib_end, req.dst_stride, req.dst_fmt,
                                cx0, cy0, cx1, cy1, &px_drawn);
      if (rc != 0) return rc;
      continue;
    }
    if (c->op == KBT1_CMD_PAT_BLT) {
      g_src_base_va = c->src_va;
      rc = exec_pat_blt_m1(c, req.dst_dib_va, dib_end, req.dst_stride, req.dst_fmt,
                           cx0, cy0, cx1, cy1, use_simd, &px_drawn);
      if (rc != 0) return rc;
      continue;
    }

    const int is_wine_aa16 = (c->op == KBT1_CMD_GLYPH_ALPHA8 && (c->flags & KBT1_GLYPH_WINE_AA16));
    const int reuse_aa16 = is_wine_aa16 && ((c->flags & KBT1_GLYPH_REUSE_LAST_RANGES) != 0u);
    if (is_wine_aa16) {
      if (reuse_aa16) {
        if (!g_aa16_cached_valid || c->color_argb != g_aa16_cached_color) {
          return -KWFEX_CF_ST_BAD_ARG;
        }
        g_aa16_cache_hits++;
      } else {
        if ((rc = g_read_all(c->src_va, g_aa16_ranges, (uint32_t)sizeof(g_aa16_ranges))) != 0) return rc;
        prepare_aa16_lut(c->color_argb);
      }
    }

    int32_t x_lo = c->dst_x < cx0 ? cx0 : c->dst_x;
    int32_t y_lo = c->dst_y < cy0 ? cy0 : c->dst_y;
    int32_t x_hi = (c->dst_x + (int32_t)c->width) > cx1 ? cx1 : (c->dst_x + (int32_t)c->width);
    int32_t y_hi = (c->dst_y + (int32_t)c->height) > cy1 ? cy1 : (c->dst_y + (int32_t)c->height);
    if (x_lo >= x_hi || y_lo >= y_hi) continue;

    const uint32_t cw = (uint32_t)(x_hi - x_lo);
    const uint32_t row_bytes = cw * 4u;
    const uint32_t sx_off = (uint32_t)(x_lo - c->dst_x);

    if (c->op == KBT1_CMD_SOLID_RECT) {
      const uint32_t px = pack_color(c->color_argb, req.dst_fmt);
      const uint32_t ch = (uint32_t)(y_hi - y_lo);
      uint32_t fill_b = 0u;
      /* Full-width uniform-byte bulk fill (memory.fill 0) collapses H rows -> 1 op per 64 KiB span.
       * Short spans (< 256 B) stay on unrolled v128.store to avoid memory.fill dispatch overhead. */
      if (row_bytes == req.dst_stride && (uint64_t)ch * (uint64_t)req.dst_stride >= 256u &&
          is_uniform_byte_u32(px, &fill_b)) {
        uint64_t cur_va = req.dst_dib_va + (uint64_t)(uint32_t)y_lo * req.dst_stride;
        uint64_t rem = (uint64_t)ch * (uint64_t)req.dst_stride;
        while (rem > 0u) {
          const uint32_t chunk = rem > KBT1_MAX_SLICE_BYTES ? KBT1_MAX_SLICE_BYTES : (uint32_t)rem;
          uint64_t d_off = 0u;
          int32_t n = kwfex_dtlb_resolve_slice(&g_dtlb, cur_va, (int32_t)chunk, 1, &d_off);
          if (n == 0) n = kwfex_cf_page_slice_write_span(cur_va, (int32_t)chunk, &d_off);
          if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
          if ((uint32_t)n < 256u && (((uint32_t)n) & 3u) == 0u) {
            fill_row_m1(d_off, (uint32_t)n >> 2u, px);
          } else {
            m1_fill_g(d_off, fill_b, (uint64_t)(uint32_t)n);
          }
          cur_va += (uint64_t)(uint32_t)n;
          rem -= (uint64_t)(uint32_t)n;
        }
        px_drawn += cw * ch;
        continue;
      }
      /* Tightened multi-row window-step SOLID_RECT (1px vertical fast path for tp2 lines). */
      uint64_t d_rva = req.dst_dib_va + (uint64_t)(uint32_t)y_lo * req.dst_stride + (uint64_t)(uint32_t)x_lo * 4u;
      uint64_t w_va0 = 0u, w_va1 = 0u, w_off = 0u;
      const uint64_t stride64 = (uint64_t)req.dst_stride;
      if (cw == 1u) {
        for (int32_t dy = y_lo; dy < y_hi; ++dy) {
          if (d_rva >= w_va0 && d_rva < w_va1 && 4ull <= (w_va1 - d_rva)) {
            m1_store_u32(w_off + (d_rva - w_va0), px);
          } else {
            uint64_t d_off = 0u;
            const int32_t drc = dst_row_slice(d_rva, 4u, dib_end, &d_off);
            if (drc == 0) {
              m1_store_u32(d_off, px);
              if (g_dst_mru[0].epoch == g_batch_epoch) {
                w_va0 = g_dst_mru[0].va0;
                w_va1 = g_dst_mru[0].va1;
                w_off = g_dst_mru[0].off;
              }
            } else if (drc == KBT1_MEM1_SPLIT_SLICE) {
              if ((rc = exec_row_split_fallback(c, d_rva, 0u, 1u, req.dst_fmt)) != 0) return rc;
            } else return drc;
          }
          d_rva += stride64;
        }
        px_drawn += ch;
        continue;
      }
      for (int32_t dy = y_lo; dy < y_hi; ++dy) {
        if (d_rva >= w_va0 && d_rva < w_va1 && (uint64_t)row_bytes <= (w_va1 - d_rva)) {
          fill_row_m1(w_off + (d_rva - w_va0), cw, px);
        } else {
          uint64_t d_off = 0u;
          const int32_t drc = dst_row_slice(d_rva, row_bytes, dib_end, &d_off);
          if (drc == 0) {
            fill_row_m1(d_off, cw, px);
            if (g_dst_mru[0].epoch == g_batch_epoch) {
              w_va0 = g_dst_mru[0].va0;
              w_va1 = g_dst_mru[0].va1;
              w_off = g_dst_mru[0].off;
            }
          } else if (drc == KBT1_MEM1_SPLIT_SLICE) {
            if ((rc = exec_row_split_fallback(c, d_rva, 0u, cw, req.dst_fmt)) != 0) return rc;
          } else return drc;
        }
        d_rva += stride64;
      }
      px_drawn += cw * ch;
      continue;
    }
    if (c->op == KBT1_CMD_ROP_BLT) {
      const uint32_t rop = c->flags & 0xffu;
      if (rop == KBT1_ROP_DSTINVERT || rop == KBT1_ROP_PATINVERT) {
        const uint32_t pat_px = pack_color(c->color_argb, req.dst_fmt);
        for (int32_t dy = y_lo; dy < y_hi; ++dy) {
          const uint64_t d_rva = req.dst_dib_va + (uint64_t)(uint32_t)dy * req.dst_stride + (uint64_t)(uint32_t)x_lo * 4u;
          uint64_t d_off = 0u;
          const int32_t drc = dst_row_slice(d_rva, row_bytes, dib_end, &d_off);
          if (drc == 0) rop_no_src_row_m1(d_off, cw, rop, c->flags, pat_px, use_simd);
          else if (drc == KBT1_MEM1_SPLIT_SLICE) {
            if ((rc = exec_row_split_fallback(c, d_rva, 0u, cw, req.dst_fmt)) != 0) return rc;
          } else return drc;
          px_drawn += cw;
        }
        continue;
      }
    }

    const uint32_t s_bpp = cmd_src_bpp(c);
    const uint32_t s_row_bytes = cw * s_bpp;
    const uint64_t s_base_va = c->src_va + ((is_wine_aa16 && !reuse_aa16) ? KBT1_WINE_AA16_HDR_BYTES : 0u);
    const uint64_t atlas_end = s_base_va + (uint64_t)c->src_stride * (uint64_t)c->src_atlas_h;
    const struct kbt1_wine_aa16_range_v1 *aa16_rg =
        (const struct kbt1_wine_aa16_range_v1 *)g_aa16_cached_ranges;
    g_src_base_va = s_base_va;
    /* Stage AC: inline dst+src MRU window stepping across scanlines (skips win_lookup on
     * consecutive rows of AA16/ALPHA8/LCD glyphs & blits inside the same 4 KiB/256 KiB slice). */
    const uint64_t d_stride64 = (uint64_t)req.dst_stride;
    const uint64_t s_stride64 = (uint64_t)c->src_stride;
    uint64_t d_rva = req.dst_dib_va + (uint64_t)(uint32_t)y_lo * d_stride64 + (uint64_t)(uint32_t)x_lo * 4u;
    uint64_t s_rva = s_base_va + (uint64_t)(c->src_y + (uint32_t)(y_lo - c->dst_y)) * s_stride64 + (uint64_t)(c->src_x + sx_off) * s_bpp;
    uint64_t dw_va0 = 0u, dw_va1 = 0u, dw_off = 0u;
    uint64_t sw_va0 = 0u, sw_va1 = 0u, sw_off = 0u;
    for (int32_t dy = y_lo; dy < y_hi; ++dy) {
      uint64_t d_off = 0u, s_off = 0u;
      int32_t drc = 0;
      if (d_rva >= dw_va0 && d_rva < dw_va1 && (uint64_t)row_bytes <= (dw_va1 - d_rva)) {
        d_off = dw_off + (d_rva - dw_va0);
      } else {
        drc = dst_row_slice(d_rva, row_bytes, dib_end, &d_off);
        if (drc < 0 && drc != KBT1_MEM1_SPLIT_SLICE) return drc;
        if (drc == 0 && g_dst_mru[0].epoch == g_batch_epoch) {
          dw_va0 = g_dst_mru[0].va0;
          dw_va1 = g_dst_mru[0].va1;
          dw_off = g_dst_mru[0].off;
        }
      }
      int32_t src_rc = KBT1_MEM1_SPLIT_SLICE;
      if (drc == 0) {
        if (s_rva >= sw_va0 && s_rva < sw_va1 && (uint64_t)s_row_bytes <= (sw_va1 - s_rva)) {
          s_off = sw_off + (s_rva - sw_va0);
          src_rc = 0;
        } else {
          src_rc = src_row_slice(s_rva, s_row_bytes, atlas_end, &s_off);
          if (src_rc < 0 && src_rc != KBT1_MEM1_SPLIT_SLICE) return src_rc;
          if (src_rc == 0 && g_src_mru[0].epoch == g_batch_epoch) {
            sw_va0 = g_src_mru[0].va0;
            sw_va1 = g_src_mru[0].va1;
            sw_off = g_src_mru[0].off;
          }
        }
      }

      if (drc == 0 && src_rc == 0) {
        if (c->op == KBT1_CMD_BLIT_OPAQUE) {
          if (c->src_fmt == KBT1_FMT_RGB565) copy_rgb565_row_m1(d_off, s_off, cw, req.dst_fmt, use_simd);
          else if (c->src_fmt == KBT1_FMT_BGR24) copy_bgr24_row_m1(d_off, s_off, cw, req.dst_fmt, use_simd);
          else copy_opaque_m1(d_off, s_off, cw, req.dst_fmt, c->src_fmt);
        } else if (c->op == KBT1_CMD_ROP_BLT) {
          rop_src_row_m1(d_off, s_off, cw, req.dst_fmt, c->src_fmt, c->flags & 0xffu, c->flags, use_simd);
        } else if (c->op == KBT1_CMD_BLIT_ALPHA_OVER) {
          blend_row_m1(d_off, s_off, cw, req.dst_fmt, c->src_fmt, 255u, 0);
        } else if (c->op == KBT1_CMD_BLIT_PREMUL_ALPHA) {
          blend_premul_m1(d_off, s_off, cw, req.dst_fmt, c->src_fmt, c->flags);
        } else if (c->op == KBT1_CMD_TRANSPARENT_BLT) {
          transparent_blt_m1(d_off, s_off, cw, req.dst_fmt, c->src_fmt, c->color_argb, use_simd);
        } else if (c->op == KBT1_CMD_BLEND_SRC_ALPHA) {
          blend_src_alpha_m1(d_off, s_off, cw, req.dst_fmt, c->src_fmt, c->flags & 0xffu, use_simd);
        } else if (c->op == KBT1_CMD_GLYPH_ALPHA8) {
          if (is_wine_aa16) {
            glyph_wine_aa16_m1(d_off, s_off, cw, req.dst_fmt, c->color_argb, aa16_rg, use_simd);
          } else {
            glyph_alpha8_m1(d_off, s_off, cw, req.dst_fmt, c->color_argb, c->flags, use_simd);
          }
        } else if (c->op == KBT1_CMD_GLYPH_SUBPIXEL_LCD) {
          glyph_lcd_m1(d_off, s_off, cw, req.dst_fmt, c->src_fmt, c->color_argb, c->flags, use_simd);
        } else {
          blend_row_m1(d_off, s_off, cw, req.dst_fmt, c->src_fmt, c->flags & 0xffu, 1);
        }
      } else {
        if ((rc = exec_row_split_fallback(c, d_rva, s_rva, cw, req.dst_fmt)) != 0) return rc;
      }
      px_drawn += cw;
      d_rva += d_stride64;
      s_rva += s_stride64;
    }
  }

  const uint32_t out_stats[2] = { req.cmd_count, px_drawn };
  const int32_t wrc = g_write_all(req_va + offsetof(struct kbt1_batch_req_v1, out_cmds_done), out_stats, 8u);
  if (wrc == 0) g_op_stats[5]++;
  return wrc;
}

int32_t kbt1_exec_batch_mem1(uint64_t req_va) { return exec_batch_mem1_impl(req_va, 1); }
int32_t kbt1_exec_batch_mem1_scalar(uint64_t req_va) { return exec_batch_mem1_impl(req_va, 0); }
