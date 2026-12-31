/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Stage 2 Scoped FastMem guest-pixel Wasm unit for Wine 11.0
 * (db11d0fe6a169c457e23d007e20404643d067aa8) win32u DIB AlphaBlend.
 *
 * Architecture (matching #92/#96 scoped FastMem design):
 *   - Imports ONLY shared linear memory `env.memory` (ZERO function imports ->
 *     structurally ZERO per-pixel JS dispatch!).
 *   - Wasm-owned stack, .data, .bss, req (136 B), rects (256 * 16 B), and
 *     epoch-tagged TLB/span table (64 * 24 B) reside strictly in
 *     [0 .. kwfex_wbfm_private_end()).
 *   - Guest pixel reads/writes execute DIRECTLY inside env.memory via the
 *     exact unchanged verbatim Wine 11.0 blend_rects_8888 / blend_rects_32
 *     definitions included from wine_dib_blend_subset.inc — ZERO pixel copies
 *     on FastMem hits (`copied_pixel_bytes == 0`).
 *   - Every covered 4 KiB page / span is verified for mapping, active epoch,
 *     contiguity, private-region disjointness, VA & physical-offset overlap,
 *     and writeability (!COW_RO) across all touched clip rects BEFORE any
 *     pixel mutation.
 */
#include <stddef.h>
#include <stdint.h>

#include "kwfex_wine_win32u_abi.h"

#if !defined(__wasm32__)
#error "wine_dib_blend_fastmem_unit.c is freestanding wasm32-only"
#endif

extern uint8_t __heap_base[];

/* Minimal Win32/Wine scalar & DIB descriptor types matching primitives.c usage. */
typedef uint8_t  BYTE;
typedef uint32_t DWORD;
typedef int32_t  BOOL;
typedef int32_t  LONG;

#define BI_RGB       KWFEX_WINE_BI_RGB
#define BI_BITFIELDS KWFEX_WINE_BI_BITFIELDS
#define AC_SRC_ALPHA KWFEX_WINE_AC_SRC_ALPHA

typedef struct {
  LONG left;
  LONG top;
  LONG right;
  LONG bottom;
} RECT;

typedef struct {
  LONG x;
  LONG y;
} POINT;

typedef struct {
  BYTE BlendOp;
  BYTE BlendFlags;
  BYTE SourceConstantAlpha;
  BYTE AlphaFormat;
} BLENDFUNCTION;

struct dib_bits {
  void *ptr;
};

typedef struct {
  struct dib_bits bits;
  RECT rect;
  int32_t stride;
  uint32_t compression;
  int red_shift;
  int green_shift;
  int blue_shift;
  int red_len;
  int green_len;
  int blue_len;
} dib_info;

/* Verbatim extracted Wine 11.0 definitions (zero math changes). */
#include "wine_dib_blend_subset.inc"

/* Wasm-owned private control & TLB state (strictly below kwfex_wbfm_private_end()). */
static _Alignas(16) kwfex_wine_blend_req_v1 g_wbfm_req;
static _Alignas(16) kwfex_wine_rect_v1 g_wbfm_rects[KWFEX_WINE_BLEND_MAX_RECTS];
static _Alignas(16) kwfex_wine_fm_tlb_entry_v1 g_wbfm_tlb[KWFEX_WINE_FM_MAX_TLB];

static uint32_t g_wbfm_tlb_count = 0u;
static uint32_t g_wbfm_epoch = 1u;
static uint32_t g_wbfm_last_status = KWFEX_WINE_BLEND_OK;
static uint32_t g_wbfm_last_reason = KWFEX_WINE_FM_REASON_OK;

static uint32_t g_wbfm_calls = 0u;
static uint32_t g_wbfm_span_hits = 0u;
static uint32_t g_wbfm_misses = 0u;
static uint32_t g_wbfm_epoch_rejects = 0u;
static uint32_t g_wbfm_perm_faults = 0u;

static uint32_t private_end_aligned(void) {
  const uint32_t raw = (uint32_t)(uintptr_t)__heap_base;
  return (raw + 65535u) & ~65535u;
}

static uint64_t linear_mem_bytes(void) {
  return (uint64_t)__builtin_wasm_memory_size(0) << 16;
}

static int validate_surface_meta(const kwfex_wine_dib_surface_v1 *s) {
  if (s->width <= 0 || s->height <= 0) return 0;
  if (s->bit_count != 32u || s->reserved != 0u) return 0;
  if (s->compression != BI_RGB && s->compression != BI_BITFIELDS) return 0;
  if (s->red_shift > 31u || s->green_shift > 31u || s->blue_shift > 31u) return 0;
  if (s->red_len > 8u || s->green_len > 8u || s->blue_len > 8u) return 0;
  if (s->stride == 0 || s->stride == INT32_MIN) return 0;
  if ((s->stride & 3) != 0) return 0;
  const int64_t abs_stride = s->stride < 0 ? -(int64_t)s->stride : (int64_t)s->stride;
  const int64_t row_bytes = (int64_t)s->width * 4;
  if (abs_stride < row_bytes) return 0;
  return 1;
}

static int surface_va_bounds(
    const kwfex_wine_dib_surface_v1 *s,
    uint64_t *min_va_out,
    uint64_t *max_va_out,
    uint32_t *row0_off_out) {
  const uint64_t va = s->bits_va;
  const uint64_t abs_stride = (uint64_t)(s->stride < 0 ? -(int64_t)s->stride : (int64_t)s->stride);
  const uint64_t row_bytes = (uint64_t)s->width * 4u;
  const uint64_t span_down = (uint64_t)(s->height - 1) * abs_stride;
  const uint64_t u64_max = UINT64_MAX;
  uint64_t min_va, max_va;
  if (s->stride > 0) {
    if (span_down > u64_max - va) return 0;
    if (row_bytes > u64_max - (va + span_down)) return 0;
    min_va = va;
    max_va = va + span_down + row_bytes;
  } else {
    if (va < span_down) return 0;
    if (row_bytes > u64_max - va) return 0;
    min_va = va - span_down;
    max_va = va + row_bytes;
  }
  const uint64_t total = max_va - min_va;
  if (total == 0u || total > UINT32_MAX) return 0;
  *min_va_out = min_va;
  *max_va_out = max_va;
  *row0_off_out = (uint32_t)(va - min_va);
  return 1;
}

/*
 * Find a TLB entry covering guest VA `va`.
 * Prefers a matching-epoch entry if duplicates exist; remembers if a stale-epoch
 * match was seen so we report KWFEX_WINE_FM_REASON_STALE_EPOCH truthfully.
 */
static const kwfex_wine_fm_tlb_entry_v1 *find_tlb_entry(uint64_t va, int *saw_stale) {
  const kwfex_wine_fm_tlb_entry_v1 *hit = NULL;
  for (uint32_t i = 0u; i < g_wbfm_tlb_count; ++i) {
    const kwfex_wine_fm_tlb_entry_v1 *e = &g_wbfm_tlb[i];
    if (e->len == 0u) continue;
    if ((uint64_t)e->len > UINT64_MAX - e->gva_base) continue;
    if (va >= e->gva_base && va < e->gva_base + (uint64_t)e->len) {
      if (e->epoch == g_wbfm_epoch) {
        hit = e;
        break;
      }
      *saw_stale = 1;
    }
  }
  return hit;
}

/*
 * Resolve a guest VA span [min_va, max_va) into a single contiguous linear-memory
 * span [mem_off_out, mem_off_out + (max_va - min_va)) inside env.memory.
 * Checks EVERY covering TLB entry for active epoch, contiguity, bounds,
 * private-region disjointness, and required read permission.
 */
static uint32_t resolve_contiguous_span(
    uint64_t min_va,
    uint64_t max_va,
    uint32_t *mem_off_out,
    uint32_t *reason_out) {
  const uint32_t priv_end = private_end_aligned();
  const uint64_t mem_lim = linear_mem_bytes();
  uint64_t cur_va = min_va;
  uint64_t expected_mem = 0u;
  uint64_t base_mem = 0u;
  int first = 1;

  while (cur_va < max_va) {
    int saw_stale = 0;
    const kwfex_wine_fm_tlb_entry_v1 *e = find_tlb_entry(cur_va, &saw_stale);
    if (!e) {
      if (saw_stale) {
        *reason_out = KWFEX_WINE_FM_REASON_STALE_EPOCH;
        g_wbfm_epoch_rejects++;
      } else {
        *reason_out = KWFEX_WINE_FM_REASON_UNMAPPED;
      }
      g_wbfm_misses++;
      return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    }
    if ((e->perms & KWFEX_WINE_FM_PERM_READ) == 0u) {
      *reason_out = KWFEX_WINE_FM_REASON_PERM_FAULT;
      g_wbfm_perm_faults++;
      return KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    }
    if (e->mem_off < priv_end || (uint64_t)e->mem_off + (uint64_t)e->len > mem_lim) {
      *reason_out = KWFEX_WINE_FM_REASON_PRIVATE_GUARD;
      g_wbfm_perm_faults++;
      return KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    }
    const uint64_t off_in_e = cur_va - e->gva_base;
    const uint64_t avail = (uint64_t)e->len - off_in_e;
    const uint64_t rem = max_va - cur_va;
    const uint64_t take = avail < rem ? avail : rem;
    const uint64_t seg_mem = (uint64_t)e->mem_off + off_in_e;

    if (first) {
      base_mem = seg_mem;
      expected_mem = seg_mem + take;
      first = 0;
    } else {
      if (seg_mem != expected_mem) {
        *reason_out = KWFEX_WINE_FM_REASON_NONCONTIG;
        g_wbfm_misses++;
        return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
      }
      expected_mem += take;
    }
    cur_va += take;
  }

  *mem_off_out = (uint32_t)base_mem;
  *reason_out = KWFEX_WINE_FM_REASON_OK;
  return KWFEX_WINE_BLEND_OK;
}

/* Preflight writeability (!COW_RO && PERM_WRITE) across every byte of a touched span. */
static uint32_t preflight_write_va_span(uint64_t va, uint64_t len, uint32_t *reason_out) {
  const uint64_t end = va + len;
  uint64_t cur = va;
  while (cur < end) {
    int saw_stale = 0;
    const kwfex_wine_fm_tlb_entry_v1 *e = find_tlb_entry(cur, &saw_stale);
    if (!e) {
      if (saw_stale) {
        *reason_out = KWFEX_WINE_FM_REASON_STALE_EPOCH;
        g_wbfm_epoch_rejects++;
      } else {
        *reason_out = KWFEX_WINE_FM_REASON_UNMAPPED;
      }
      g_wbfm_misses++;
      return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    }
    if ((e->perms & KWFEX_WINE_FM_PERM_WRITE) == 0u ||
        (e->perms & KWFEX_WINE_FM_PERM_COWRO) != 0u) {
      *reason_out = KWFEX_WINE_FM_REASON_PERM_FAULT;
      g_wbfm_perm_faults++;
      return KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    }
    const uint64_t off_in_e = cur - e->gva_base;
    const uint64_t avail = (uint64_t)e->len - off_in_e;
    const uint64_t rem = end - cur;
    cur += avail < rem ? avail : rem;
  }
  return KWFEX_WINE_BLEND_OK;
}

static void fill_dib_info(
    dib_info *d,
    uint8_t *row0_ptr,
    const kwfex_wine_dib_surface_v1 *s) {
  d->bits.ptr = row0_ptr;
  d->rect.left = 0;
  d->rect.top = 0;
  d->rect.right = s->width;
  d->rect.bottom = s->height;
  d->stride = s->stride;
  d->compression = s->compression;
  d->red_shift = (int)s->red_shift;
  d->green_shift = (int)s->green_shift;
  d->blue_shift = (int)s->blue_shift;
  d->red_len = (int)s->red_len;
  d->green_len = (int)s->green_len;
  d->blue_len = (int)s->blue_len;
}

/* ---------- Exported Scoped FastMem API (zero imported functions!) ---------- */

__attribute__((visibility("default")))
kwfex_wine_blend_req_v1 *kwfex_wbfm_req_ptr(void) { return &g_wbfm_req; }

__attribute__((visibility("default")))
kwfex_wine_rect_v1 *kwfex_wbfm_rects_ptr(void) { return g_wbfm_rects; }

__attribute__((visibility("default")))
kwfex_wine_fm_tlb_entry_v1 *kwfex_wbfm_tlb_ptr(void) { return g_wbfm_tlb; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_max_tlb(void) { return KWFEX_WINE_FM_MAX_TLB; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_max_rects(void) { return KWFEX_WINE_BLEND_MAX_RECTS; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_private_end(void) { return private_end_aligned(); }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_abi_version(void) { return KWFEX_WINE_BLEND_VERSION; }

__attribute__((visibility("default")))
void kwfex_wbfm_set_tlb_count(uint32_t count) {
  g_wbfm_tlb_count = count > KWFEX_WINE_FM_MAX_TLB ? KWFEX_WINE_FM_MAX_TLB : count;
}

__attribute__((visibility("default")))
void kwfex_wbfm_set_epoch(uint32_t epoch) { g_wbfm_epoch = epoch; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_epoch(void) { return g_wbfm_epoch; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_call_count(void) { return g_wbfm_calls; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_span_hits(void) { return g_wbfm_span_hits; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_misses(void) { return g_wbfm_misses; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_epoch_rejects(void) { return g_wbfm_epoch_rejects; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_perm_faults(void) { return g_wbfm_perm_faults; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_last_status(void) { return g_wbfm_last_status; }

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_last_reason(void) { return g_wbfm_last_reason; }

__attribute__((visibility("default")))
void kwfex_wbfm_reset(void) {
  g_wbfm_tlb_count = 0u;
  g_wbfm_epoch++;
  g_wbfm_last_status = KWFEX_WINE_BLEND_OK;
  g_wbfm_last_reason = KWFEX_WINE_FM_REASON_OK;
  for (uint32_t i = 0u; i < KWFEX_WINE_BLEND_MAX_RECTS; ++i) {
    g_wbfm_rects[i].left = 0;
    g_wbfm_rects[i].top = 0;
    g_wbfm_rects[i].right = 0;
    g_wbfm_rects[i].bottom = 0;
  }
}

__attribute__((visibility("default")))
uint32_t kwfex_wbfm_dispatch_req(void) {
  const kwfex_wine_blend_req_v1 *req = &g_wbfm_req;
  g_wbfm_calls++;

  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_wbfm_last_reason = KWFEX_WINE_FM_REASON_INVALID_ARG;
    g_wbfm_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbfm_last_status;
  }
  if (req->variant != KWFEX_WINE_DIB_BLEND_8888 && req->variant != KWFEX_WINE_DIB_BLEND_32) {
    g_wbfm_last_reason = KWFEX_WINE_FM_REASON_UNSUPPORTED;
    g_wbfm_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_wbfm_last_status;
  }
  if (req->blend_op != KWFEX_WINE_AC_SRC_OVER || req->blend_flags != 0u ||
      (req->alpha_format & (uint8_t)~AC_SRC_ALPHA) != 0u) {
    g_wbfm_last_reason = KWFEX_WINE_FM_REASON_UNSUPPORTED;
    g_wbfm_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_wbfm_last_status;
  }
  if (req->num_rects > KWFEX_WINE_BLEND_MAX_RECTS) {
    g_wbfm_last_reason = KWFEX_WINE_FM_REASON_UNSUPPORTED;
    g_wbfm_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_wbfm_last_status;
  }
  if (!validate_surface_meta(&req->dst) || !validate_surface_meta(&req->src)) {
    g_wbfm_last_reason = KWFEX_WINE_FM_REASON_INVALID_ARG;
    g_wbfm_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbfm_last_status;
  }

  uint64_t dst_min_va = 0u, dst_max_va = 0u;
  uint64_t src_min_va = 0u, src_max_va = 0u;
  uint32_t dst_row0_off = 0u, src_row0_off = 0u;
  if (!surface_va_bounds(&req->dst, &dst_min_va, &dst_max_va, &dst_row0_off) ||
      !surface_va_bounds(&req->src, &src_min_va, &src_max_va, &src_row0_off)) {
    g_wbfm_last_reason = KWFEX_WINE_FM_REASON_INVALID_ARG;
    g_wbfm_last_status = KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    return g_wbfm_last_status;
  }

  if (req->num_rects == 0u) {
    g_wbfm_last_reason = KWFEX_WINE_FM_REASON_OK;
    g_wbfm_last_status = KWFEX_WINE_BLEND_OK;
    return g_wbfm_last_status;
  }

  /* 1. Strict guest-VA overlap check before touching memory. */
  if (dst_min_va < src_max_va && src_min_va < dst_max_va) {
    g_wbfm_last_reason = KWFEX_WINE_FM_REASON_OVERLAP_VA;
    g_wbfm_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_wbfm_last_status;
  }

  /* 2. Strict pre-mutation bounds validation on every clipped rectangle. */
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < req->num_rects; ++i) {
    const int64_t l = g_wbfm_rects[i].left;
    const int64_t t = g_wbfm_rects[i].top;
    const int64_t r = g_wbfm_rects[i].right;
    const int64_t b = g_wbfm_rects[i].bottom;
    if (l < 0 || t < 0 || l >= r || t >= b || r > req->dst.width || b > req->dst.height) {
      g_wbfm_last_reason = KWFEX_WINE_FM_REASON_INVALID_ARG;
      g_wbfm_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_wbfm_last_status;
    }
    const int64_t sl = l + (int64_t)req->offset_x;
    const int64_t st = t + (int64_t)req->offset_y;
    const int64_t sr = r + (int64_t)req->offset_x;
    const int64_t sb = b + (int64_t)req->offset_y;
    if (sl < 0 || st < 0 || sr > req->src.width || sb > req->src.height) {
      g_wbfm_last_reason = KWFEX_WINE_FM_REASON_INVALID_ARG;
      g_wbfm_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_wbfm_last_status;
    }
    wine_rects[i].left = (LONG)l;
    wine_rects[i].top = (LONG)t;
    wine_rects[i].right = (LONG)r;
    wine_rects[i].bottom = (LONG)b;
  }

  /* 3. Resolve src & dst bounding guest pixel spans to contiguous FastMem offsets. */
  uint32_t src_mem_min = 0u, dst_mem_min = 0u;
  uint32_t reason = KWFEX_WINE_FM_REASON_OK;
  uint32_t st = resolve_contiguous_span(src_min_va, src_max_va, &src_mem_min, &reason);
  if (st != KWFEX_WINE_BLEND_OK) {
    g_wbfm_last_reason = reason;
    g_wbfm_last_status = st;
    return st;
  }
  st = resolve_contiguous_span(dst_min_va, dst_max_va, &dst_mem_min, &reason);
  if (st != KWFEX_WINE_BLEND_OK) {
    g_wbfm_last_reason = reason;
    g_wbfm_last_status = st;
    return st;
  }

  /* 4. Catch dual-VA aliasing onto overlapping physical linear-memory offsets! */
  const uint64_t src_mem_max = (uint64_t)src_mem_min + (src_max_va - src_min_va);
  const uint64_t dst_mem_max = (uint64_t)dst_mem_min + (dst_max_va - dst_min_va);
  if ((uint64_t)dst_mem_min < src_mem_max && (uint64_t)src_mem_min < dst_mem_max) {
    g_wbfm_last_reason = KWFEX_WINE_FM_REASON_OVERLAP_MEM;
    g_wbfm_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_wbfm_last_status;
  }

  /* 5. Preflight writeability (!COW_RO && PERM_WRITE) across ALL touched clip rows! */
  for (uint32_t i = 0u; i < req->num_rects; ++i) {
    const uint64_t span_len = (uint64_t)(wine_rects[i].right - wine_rects[i].left) * 4u;
    for (LONG y = wine_rects[i].top; y < wine_rects[i].bottom; ++y) {
      const int64_t row_delta = (int64_t)y * (int64_t)req->dst.stride + (int64_t)wine_rects[i].left * 4;
      const uint64_t row_va = (uint64_t)((int64_t)req->dst.bits_va + row_delta);
      st = preflight_write_va_span(row_va, span_len, &reason);
      if (st != KWFEX_WINE_BLEND_OK) {
        g_wbfm_last_reason = reason;
        g_wbfm_last_status = st;
        return st;
      }
    }
  }

  /* 6. Zero-copy FastMem execution: original Wine 11.0 code runs DIRECTLY on env.memory! */
  dib_info dst_dib;
  dib_info src_dib;
  fill_dib_info(&dst_dib, (uint8_t *)(uintptr_t)(dst_mem_min + dst_row0_off), &req->dst);
  fill_dib_info(&src_dib, (uint8_t *)(uintptr_t)(src_mem_min + src_row0_off), &req->src);

  POINT off;
  off.x = req->offset_x;
  off.y = req->offset_y;

  BLENDFUNCTION bf;
  bf.BlendOp = req->blend_op;
  bf.BlendFlags = req->blend_flags;
  bf.SourceConstantAlpha = req->source_constant_alpha;
  bf.AlphaFormat = req->alpha_format;

  if (req->variant == KWFEX_WINE_DIB_BLEND_8888) {
    blend_rects_8888(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  } else {
    blend_rects_32(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  }

  g_wbfm_span_hits++;
  g_wbfm_last_reason = KWFEX_WINE_FM_REASON_OK;
  g_wbfm_last_status = KWFEX_WINE_BLEND_OK;
  return KWFEX_WINE_BLEND_OK;
}

__attribute__((used))
void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  return dst;
}

__attribute__((used))
void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t b = (uint8_t)(unsigned int)c;
  for (size_t i = 0u; i < n; ++i) d[i] = b;
  return dst;
}
