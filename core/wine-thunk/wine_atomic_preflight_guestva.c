// SPDX-License-Identifier: MIT
// C1 atomic preflight wrappers around the separately pinned Wine primitives.
#include <limits.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t __attribute__((address_space(1))) *guest_u8_ptr;

typedef struct {
  int32_t left, top, right, bottom;
} RECT;
typedef const RECT __attribute__((address_space(1))) *guest_rect_ptr;
typedef struct {
  int32_t x, y;
} POINT;
typedef struct { uint8_t blue, green, red, reserved; } RGBQUAD;
typedef const RGBQUAD __attribute__((address_space(1))) *guest_rgbquad_ptr;
typedef struct kwfex_wine_dib_guest_info_v1 {
  guest_u8_ptr bits_va;
  guest_rgbquad_ptr color_table_va;
  int32_t bit_count;
  int32_t width;
  int32_t height;
  int32_t stride;
  uint32_t compression;
  uint32_t red_mask;
  uint32_t green_mask;
  uint32_t blue_mask;
  int32_t red_shift;
  int32_t green_shift;
  int32_t blue_shift;
  int32_t red_len;
  int32_t green_len;
  int32_t blue_len;
  uint32_t access_perms;
  uint32_t reserved;
} dib_info;

_Static_assert(sizeof(guest_u8_ptr) == 8u, "Wine GuestVA pointers remain 64-bit");
_Static_assert(sizeof(guest_rgbquad_ptr) == 8u, "Wine color GuestVA pointers remain 64-bit");
_Static_assert(sizeof(dib_info) == 80u, "Wine private descriptor ABI");
_Static_assert(offsetof(dib_info, bits_va) == 0u, "Wine bits_va ABI");
_Static_assert(offsetof(dib_info, color_table_va) == 8u, "Wine color_table_va ABI");
_Static_assert(offsetof(dib_info, stride) == 28u, "Wine signed stride ABI");

// The page-slice helpers provide efficient spans; the preflight helpers
// distinguish faults when a slice miss returns zero, without dummy writes.
extern int32_t __kwfex_auto_page_slice_read_span(uint64_t va,
    int32_t max_bytes, uint32_t private_out_offset)
    __attribute__((import_module("kwfex_guestva_raw"),
                   import_name("page_slice_read_span")));
extern int32_t __kwfex_auto_page_slice_write_span(uint64_t va,
    int32_t max_bytes, uint32_t private_out_offset)
    __attribute__((import_module("kwfex_guestva_raw"),
                   import_name("page_slice_write_span")));
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t kwfex_raw_preflight_read_span(uint64_t va, uint64_t len);
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t kwfex_raw_preflight_write_span(uint64_t va, uint64_t len);

extern void kwfex_wine_blend_8888(const dib_info *, const RECT *,
                                  const dib_info *, const POINT *);
extern void kwfex_wine_blend_8888_runtime_alpha(
    const dib_info *, const RECT *, const dib_info *, const POINT *,
    uint32_t source_alpha, uint32_t alpha_format);
extern void kwfex_wine_blend_32(const dib_info *, const RECT *,
                                const dib_info *, const POINT *);
extern void kwfex_wine_blend_8888_src_alpha_255(const dib_info *, const RECT *,
                                                const dib_info *, const POINT *);
extern void kwfex_wine_blend_8888_src_alpha_200(const dib_info *, const RECT *,
                                                const dib_info *, const POINT *);
extern void kwfex_wine_blend_32_src_alpha_255(const dib_info *, const RECT *,
                                              const dib_info *, const POINT *);
extern void kwfex_wine_blend_32_src_alpha_200(const dib_info *, const RECT *,
                                              const dib_info *, const POINT *);
extern void kwfex_wine_blend_555(const dib_info *, const RECT *,
                                 const dib_info *, const POINT *);
extern void kwfex_wine_blend_565(const dib_info *, const RECT *,
                                 const dib_info *, const POINT *);
extern void kwfex_wine_blend_555_src_alpha_255(const dib_info *, const RECT *,
                                               const dib_info *, const POINT *);
extern void kwfex_wine_blend_555_src_alpha_200(const dib_info *, const RECT *,
                                               const dib_info *, const POINT *);
extern void kwfex_wine_blend_565_src_alpha_255(const dib_info *, const RECT *,
                                               const dib_info *, const POINT *);
extern void kwfex_wine_blend_565_src_alpha_200(const dib_info *, const RECT *,
                                               const dib_info *, const POINT *);
extern void kwfex_wine_solid_32(const dib_info *, const RECT *, uint32_t);
extern void kwfex_wine_copy_rect_32(const dib_info *, const RECT *,
                                    const dib_info *, const POINT *);
extern void kwfex_wine_m1_solid_rects_8888(const dib_info *, int32_t,
                                           const RECT *, uint32_t, uint32_t);
extern void kwfex_wine_m1_copy_rect_8888(const dib_info *, const RECT *,
                                         const dib_info *, const POINT *,
                                         int32_t, int32_t);
#if defined(KWFEX_UP_COPY_RUNS) && KWFEX_UP_COPY_RUNS
enum { C1_MAX_COPY_EXTENT_BYTES = 262144 };
extern int32_t kwfex_up_try_copy_runs(uint64_t dst, uint64_t src, int32_t stride,
                                    int32_t row_bytes, int32_t height, int32_t reverse);
#endif
extern void kwfex_wine_m1_blend_rects_8888(const dib_info *, int32_t,
                                           const RECT *, const dib_info *,
                                           const POINT *, uint32_t, uint32_t);
extern void kwfex_wine_blend_32_runtime_alpha(const dib_info *, const RECT *,
                                              const dib_info *, const POINT *,
                                              uint32_t, uint32_t);
extern void kwfex_wine_solid_16(const dib_info *, const RECT *, uint32_t, uint32_t);
extern void kwfex_wine_solid_24(const dib_info *, const RECT *, uint32_t, uint32_t);
extern void kwfex_wine_copy_rect_16(const dib_info *, const RECT *,
                                    const dib_info *, const POINT *,
                                    int32_t, int32_t);
extern void kwfex_wine_copy_rect_24(const dib_info *, const RECT *,
                                    const dib_info *, const POINT *,
                                    int32_t, int32_t);
extern void kwfex_wine_blend_555_runtime_alpha(const dib_info *, const RECT *,
                                               const dib_info *, const POINT *,
                                               uint32_t, uint32_t);
extern void kwfex_wine_blend_565_runtime_alpha(const dib_info *, const RECT *,
                                               const dib_info *, const POINT *,
                                               uint32_t, uint32_t);
typedef struct kwfex_stretch_params_v1 {
  int32_t err_start, err_add_1, err_add_2;
  uint32_t length;
  int32_t dst_inc, src_inc;
} kwfex_stretch_params_v1;
extern void kwfex_wine_stretch_row_32(const dib_info *, const POINT *,
                                      const dib_info *, const POINT *,
                                      const kwfex_stretch_params_v1 *, int32_t, int32_t);
extern void kwfex_wine_shrink_row_32(const dib_info *, const POINT *,
                                     const dib_info *, const POINT *,
                                     const kwfex_stretch_params_v1 *, int32_t, int32_t);

enum { C1_M1_MAX_RECTS = 256, C1_M1_R2_COPYPEN = 13,
       C1_M1_OVERLAP_BELOW = 1, C1_M1_OVERLAP_RIGHT = 2,
       C1_M1_FALLBACK_UNSUPPORTED = 1 };

/* KPF1's stable 192-byte M1 request, with its two GuestVA roots typed AS1. */
typedef struct {
  guest_u8_ptr bits_va;
  guest_rgbquad_ptr color_table_va;
  int32_t width, height, stride;
  uint32_t bit_count, compression, red_mask, green_mask, blue_mask;
  uint32_t color_table_size;
  uint8_t red_shift, green_shift, blue_shift;
  uint8_t red_len, green_len, blue_len;
  uint16_t fmt_id;
  uint32_t reserved;
} c1_m1_surface_v1;
typedef struct {
  uint32_t magic, version, op;
  uint16_t fmt_id, reserved0;
  uint32_t num_rects;
  int32_t offset_x, offset_y, rop2;
  guest_rect_ptr rects_va;
  uint32_t and_mask, xor_mask;
  uint8_t blend_op, blend_flags, const_alpha, alpha_fmt;
  uint32_t flags;
  uint64_t epoch;
  c1_m1_surface_v1 dst, src;
} c1_m1_request_v1;
_Static_assert(sizeof(c1_m1_surface_v1) == 64u, "KPF1 surface layout");
_Static_assert(offsetof(c1_m1_surface_v1, bits_va) == 0u,
               "KPF1 surface bits_va offset");
_Static_assert(offsetof(c1_m1_surface_v1, color_table_va) == 8u,
               "KPF1 surface color_table_va offset");
_Static_assert(offsetof(c1_m1_surface_v1, width) == 16u,
               "KPF1 surface width offset");
_Static_assert(offsetof(c1_m1_surface_v1, height) == 20u,
               "KPF1 surface height offset");
_Static_assert(offsetof(c1_m1_surface_v1, stride) == 24u,
               "KPF1 surface stride offset");
_Static_assert(offsetof(c1_m1_surface_v1, bit_count) == 28u,
               "KPF1 surface bit_count offset");
_Static_assert(offsetof(c1_m1_surface_v1, compression) == 32u,
               "KPF1 surface compression offset");
_Static_assert(offsetof(c1_m1_surface_v1, color_table_size) == 48u,
               "KPF1 surface color_table_size offset");
_Static_assert(offsetof(c1_m1_surface_v1, fmt_id) == 58u,
               "KPF1 surface fmt_id offset");
_Static_assert(sizeof(c1_m1_request_v1) == 192u, "KPF1 request layout");
_Static_assert(offsetof(c1_m1_request_v1, magic) == 0u, "KPF1 magic offset");
_Static_assert(offsetof(c1_m1_request_v1, version) == 4u,
               "KPF1 version offset");
_Static_assert(offsetof(c1_m1_request_v1, op) == 8u, "KPF1 op offset");
_Static_assert(offsetof(c1_m1_request_v1, fmt_id) == 12u,
               "KPF1 fmt_id offset");
_Static_assert(offsetof(c1_m1_request_v1, reserved0) == 14u,
               "KPF1 reserved0 offset");
_Static_assert(offsetof(c1_m1_request_v1, num_rects) == 16u,
               "KPF1 num_rects offset");
_Static_assert(offsetof(c1_m1_request_v1, offset_x) == 20u,
               "KPF1 offset_x offset");
_Static_assert(offsetof(c1_m1_request_v1, offset_y) == 24u,
               "KPF1 offset_y offset");
_Static_assert(offsetof(c1_m1_request_v1, rop2) == 28u, "KPF1 rop2 offset");
_Static_assert(offsetof(c1_m1_request_v1, rects_va) == 32u, "KPF1 rects_va offset");
_Static_assert(offsetof(c1_m1_request_v1, and_mask) == 40u,
               "KPF1 and_mask offset");
_Static_assert(offsetof(c1_m1_request_v1, xor_mask) == 44u,
               "KPF1 xor_mask offset");
_Static_assert(offsetof(c1_m1_request_v1, blend_op) == 48u,
               "KPF1 blend_op offset");
_Static_assert(offsetof(c1_m1_request_v1, flags) == 52u, "KPF1 flags offset");
_Static_assert(offsetof(c1_m1_request_v1, epoch) == 56u, "KPF1 epoch offset");
_Static_assert(offsetof(c1_m1_request_v1, dst) == 64u, "KPF1 dst offset");
_Static_assert(offsetof(c1_m1_request_v1, src) == 128u, "KPF1 src offset");
enum { C1_M1_MAGIC = 0x4b504631u, C1_M1_VERSION = 1u,
       C1_M1_OP_SOLID = 1u, C1_M1_OP_COPY = 2u, C1_M1_OP_BLEND = 3u,
       C1_M1_FMT_8888 = 0u, C1_M1_FLAG_REQUIRE_FLAT = 1u,
       C1_M1_FLAG_OVERLAP = 2u };

/* Read-only KPF1 guard classifier used by CI diagnostics. It mirrors the
 * dispatcher's unsupported-request branches without changing their status. */
static int32_t c1_m1_dispatch_guard_reason(const void *request_ptr,
                                           int local_rects) {
  if (!request_ptr) return 1;
  const c1_m1_request_v1 *request = (const c1_m1_request_v1 *)request_ptr;
  if (request->magic != C1_M1_MAGIC) return 10;
  if (request->version != C1_M1_VERSION) return 11;
  if (request->reserved0 != 0u) return 12;
  if (request->fmt_id != C1_M1_FMT_8888) return 13;
  if (request->dst.fmt_id != C1_M1_FMT_8888) return 14;
  if (request->src.fmt_id != C1_M1_FMT_8888) return 15;
  if (request->dst.reserved != 0u) return 16;
  if (request->src.reserved != 0u) return 17;
  if ((request->flags & ~(C1_M1_FLAG_REQUIRE_FLAT | C1_M1_FLAG_OVERLAP)) != 0u)
    return 18;
  if (local_rects) {
    /* The local entry accepts exactly one or two private rectangles and
     * never follows a GuestVA rectangle pointer. */
    if (request->num_rects != 1u && request->num_rects != 2u) return 20;
    if (request->rects_va) return 21;
  } else {
    if (request->num_rects > C1_M1_MAX_RECTS) return 20;
    if (request->num_rects != 0u && !request->rects_va) return 21;
  }
  if (request->op == C1_M1_OP_SOLID) {
    if (request->dst.bit_count != 32u) return 31;
    return 0;
  }
  if (request->op == C1_M1_OP_COPY) {
    if (request->num_rects != 1u) return 40;
    if (request->rop2 != C1_M1_R2_COPYPEN) return 41;
    if (request->dst.bit_count != 32u || request->src.bit_count != 32u)
      return 42;
    return 0;
  }
  if (request->op == C1_M1_OP_BLEND) {
    if (request->blend_op != 0u || request->blend_flags != 0u ||
        request->alpha_fmt > 1u) return 50;
    if (request->dst.bit_count != 32u || request->src.bit_count != 32u)
      return 52;
    return 0;
  }
  return 90;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_m1_dispatch_guard_v1(const void *request_ptr) {
  return c1_m1_dispatch_guard_reason(request_ptr, 0);
}

static int add_signed_va(uint64_t base, int64_t delta, uint64_t *result) {
  if (delta >= 0) {
    uint64_t amount = (uint64_t)delta;
    if (base > UINT64_MAX - amount) return 0;
    *result = base + amount;
    return 1;
  }
  uint64_t amount = (uint64_t)(-(delta + 1)) + 1u;
  if (base < amount) return 0;
  *result = base - amount;
  return 1;
}

enum { C1_SPAN_READ = 0, C1_SPAN_WRITE = 1, C1_MAX_SPAN_BYTES = 262144,
       C1_GUEST_PAGE_BYTES = 4096 };

static uint32_t private_offset_pointer(uint64_t *offset) {
  return (uint32_t)(uintptr_t)offset;
}

static int32_t probe_region(uint64_t va, uint64_t bytes, int access) {
  while (bytes != 0u) {
    int32_t request = bytes > (uint64_t)C1_MAX_SPAN_BYTES
        ? C1_MAX_SPAN_BYTES : (int32_t)bytes;
    uint64_t backing_offset = 0u;
    uint32_t out = private_offset_pointer(&backing_offset);
    int32_t accepted = access == C1_SPAN_WRITE
        ? __kwfex_auto_page_slice_write_span(va, request, out)
        : __kwfex_auto_page_slice_read_span(va, request, out);
    if (accepted < 0) {
      if (accepted == -5 || accepted == -6) return accepted;
      return -1;
    }
    if (accepted == 0) {
      int32_t status = access == C1_SPAN_WRITE
          ? kwfex_raw_preflight_write_span(va, (uint64_t)(uint32_t)request)
          : kwfex_raw_preflight_read_span(va, (uint64_t)(uint32_t)request);
      if (status != 0) return status;
      // A status preflight can refresh a cold TLB. Retry slice acquisition
      // once after that refresh; retain fail-closed behavior if it still misses.
      accepted = access == C1_SPAN_WRITE
          ? __kwfex_auto_page_slice_write_span(va, request, out)
          : __kwfex_auto_page_slice_read_span(va, request, out);
    }
    if (accepted <= 0 || accepted > request) return -1;
    if (va > UINT64_MAX - (uint32_t)accepted) return -1;
    va += (uint32_t)accepted;
    bytes -= (uint32_t)accepted;
  }
  return 0;
}

#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
/* The UP write probe unwinds before a COW mapping changes. While a request
 * is being preflighted, no guest stores or mapping changes can occur. Cache
 * only successful virtual-page permissions, separately for each access. */
enum { C1_PAGE_CACHE_RANGES = 4 };
typedef struct {
  uint64_t first, last;  // Inclusive virtual page numbers.
} c1_page_range;
typedef struct {
  unsigned count, victim;
  c1_page_range ranges[C1_PAGE_CACHE_RANGES];
} c1_page_cache;
typedef struct {
  c1_page_cache dst_write, src_read, dst_read;
} c1_blend_page_cache;

static void remember_page_range(c1_page_cache *cache, uint64_t first, uint64_t last) {
  // Merge only overlapping or adjacent authorized ranges. A missing page
  // must be probed before the ranges on either side can be joined.
  unsigned i = 0;
  while (i < cache->count) {
    c1_page_range r = cache->ranges[i];
    if (last + 1u < r.first || r.last + 1u < first) {
      ++i;
      continue;
    }
    if (r.first < first) first = r.first;
    if (r.last > last) last = r.last;
    cache->ranges[i] = cache->ranges[--cache->count];
  }
  if (cache->count < C1_PAGE_CACHE_RANGES) {
    cache->ranges[cache->count++] = (c1_page_range){first, last};
  } else {
    // Eviction only loses a hit; it cannot authorize an unchecked page.
    cache->ranges[cache->victim] = (c1_page_range){first, last};
    cache->victim = (cache->victim + 1u) % C1_PAGE_CACHE_RANGES;
  }
}

static int32_t probe_region_cached(uint64_t va, uint64_t bytes, int access,
                                    c1_page_cache *cache) {
  if (!cache || !bytes || va > UINT64_MAX - bytes)
    return probe_region(va, bytes, access);

  // Skip only a previously authorized prefix. Ranges are page granular;
  // padding between rows and other access types never contribute grants.
  uint64_t end_page = (va + bytes - 1u) / C1_GUEST_PAGE_BYTES;
  for (;;) {
    uint64_t page = va / C1_GUEST_PAGE_BYTES;
    unsigned i = 0;
    while (i < cache->count &&
           (page < cache->ranges[i].first || page > cache->ranges[i].last)) ++i;
    if (i == cache->count) break;
    uint64_t last = cache->ranges[i].last;
    if (last >= end_page) return 0;
    // last < end_page, so the next page address cannot overflow.
    uint64_t next = (last + 1u) * C1_GUEST_PAGE_BYTES;
    bytes -= next - va;
    va = next;
  }
  int32_t status = probe_region(va, bytes, access);
  if (status != 0) return status;

  // The successful span covers every page from first through last.
  uint64_t first = va / C1_GUEST_PAGE_BYTES;
  uint64_t last = (va + bytes - 1u) / C1_GUEST_PAGE_BYTES;
  remember_page_range(cache, first, last);
  return 0;
}
#define C1_PROBE_REGION(va, bytes, access) probe_region_cached((va), (bytes), (access), cache)
#else
#define C1_PROBE_REGION(va, bytes, access) probe_region((va), (bytes), (access))
#endif

#if defined(KWFEX_UP_FAULT_UNWIND) && KWFEX_UP_FAULT_UNWIND
#define C1_DEFAULT_PAGE_SKIP 1
#else
#define C1_DEFAULT_PAGE_SKIP 0
#endif
#if (defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE) || (defined(KWFEX_UP_COPY_RUNS) && KWFEX_UP_COPY_RUNS)
#define C1_RECT_PLANE_OPTIONS
static int32_t preflight_rect_plane_impl(uint64_t first_row_va, int32_t stride,
                                        int32_t row_bytes, int32_t height,
                                        int access, int skip_page_rows
#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
                                        , c1_page_cache *cache
#endif
                                        ) {
#else
static int32_t preflight_rect_plane(uint64_t first_row_va, int32_t stride,
                                    int32_t row_bytes, int32_t height,
                                    int access) {
  const int skip_page_rows = C1_DEFAULT_PAGE_SKIP;
#endif
  if (row_bytes < 0 || height < 0) return -1;
  if (row_bytes == 0 || height == 0) return 0;
  uint64_t row = (uint32_t)row_bytes;
  uint64_t rows = (uint32_t)height;
  uint64_t stride_magnitude = stride < 0
      ? (uint64_t)(-(int64_t)stride) : (uint64_t)(uint32_t)stride;

  // A packed rectangle is one checked address interval even with a negative
  // DIB stride. Span probes keep the contiguous case bounded to 16-page chunks.
  if (stride_magnitude == row) {
    uint64_t length = row * rows;
    uint64_t low_va = first_row_va;
    if (stride < 0) {
      int64_t back = -(int64_t)((rows - 1u) * row);
      if (!add_signed_va(first_row_va, back, &low_va)) return -1;
    }
    return C1_PROBE_REGION(low_va, length, access);
  }

#if (defined(KWFEX_UP_FAULT_UNWIND) && KWFEX_UP_FAULT_UNWIND) || \
    (defined(KWFEX_UP_COPY_RUNS) && KWFEX_UP_COPY_RUNS)
  // The synchronous UP binding authorizes at 4 KiB granularity. A successful
  // write probe cannot resolve COW: a fault unwinds the request before the
  // mapping changes. No guest code or stores run between these probes.
  // For forward, nonoverlapping rows, only the previous row's final page
  // can also contain bytes in this row. Never probe the row padding.
  int forward_disjoint = skip_page_rows && stride > 0 && stride_magnitude >= row;
  uint64_t last_page = 0;
#else
  (void)skip_page_rows;
#endif
  for (uint64_t y = 0; y < rows; ++y) {
    int64_t delta = (int64_t)y * (int64_t)stride;
    uint64_t row_va;
    if (!add_signed_va(first_row_va, delta, &row_va)) return -1;
    uint64_t skip = 0;
#if (defined(KWFEX_UP_FAULT_UNWIND) && KWFEX_UP_FAULT_UNWIND) || \
    (defined(KWFEX_UP_COPY_RUNS) && KWFEX_UP_COPY_RUNS)
    if (forward_disjoint && y != 0 && row_va <= UINT64_MAX - row &&
        row_va / C1_GUEST_PAGE_BYTES == last_page) {
      uint64_t page_left = C1_GUEST_PAGE_BYTES -
          (row_va & (C1_GUEST_PAGE_BYTES - 1u));
      skip = row < page_left ? row : page_left;
    }
#endif
    if (skip != row) {
      int32_t status = C1_PROBE_REGION(row_va + skip, row - skip, access);
      if (status != 0) return status;
    }
#if (defined(KWFEX_UP_FAULT_UNWIND) && KWFEX_UP_FAULT_UNWIND) || \
    (defined(KWFEX_UP_COPY_RUNS) && KWFEX_UP_COPY_RUNS)
    // probe_region rejects an overflowing exclusive end, including on its
    // final span. The skip path also checks that end before using it.
#if defined(KWFEX_UP_COPY_RUNS) && KWFEX_UP_COPY_RUNS
    if (skip_page_rows && stride < 0 && stride_magnitude >= row) {
      // Following logical rows end at or below this row's first byte.
      // Skip only rows wholly within its already authorized first page.
      // Probe a straddling row normally to preserve the first fault VA.
      uint32_t room = (uint32_t)(row_va & (C1_GUEST_PAGE_BYTES - 1u));
      if (stride_magnitude <= room) {
        uint64_t jump = room / (uint32_t)stride_magnitude;
        uint64_t remaining = rows - 1u - y;
        y += jump < remaining ? jump : remaining;
      }
    }
#endif
    if (forward_disjoint) {
      uint64_t row_end = row_va + row;  // exclusive, validated above
      last_page = (row_end - 1u) / C1_GUEST_PAGE_BYTES;
      if (y + 1u < rows) {
        // Jump over only complete rows in the page just authorized. The next
        // iteration still checks any row that reaches a new page, starting
        // at its first unprobed byte. Do not include a row whose exclusive
        // end would overflow even on the final address-space page.
        uint32_t used = (uint32_t)(row_end & (C1_GUEST_PAGE_BYTES - 1u));
        uint32_t room = used ? C1_GUEST_PAGE_BYTES - used : 0u;
        if (UINT64_MAX - row_end < room) room = (uint32_t)(UINT64_MAX - row_end);
        if (stride_magnitude <= room) {
          uint32_t jump = room / (uint32_t)stride_magnitude;
          uint64_t remaining = rows - 1u - y;
          if (jump > remaining) jump = (uint32_t)remaining;
          y += jump;
        }
      }
    }
#endif
  }
  return 0;
}
#undef C1_PROBE_REGION
#ifdef C1_RECT_PLANE_OPTIONS
static int32_t preflight_rect_plane(uint64_t va, int32_t stride,
                                    int32_t row_bytes, int32_t height, int access) {
  return preflight_rect_plane_impl(va, stride, row_bytes, height, access, C1_DEFAULT_PAGE_SKIP
#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
                                   , NULL
#endif
                                   );
}
#endif

static int rect_dimensions(const RECT *rect, int32_t *width,
                           int32_t *height) {
  if (!rect || !width || !height) return -1;
  int64_t width64 = (int64_t)rect->right - (int64_t)rect->left;
  int64_t rows = (int64_t)rect->bottom - (int64_t)rect->top;
  if (width64 < 0 || rows < 0 || width64 > (int64_t)(INT32_MAX / 4) ||
      rows > INT32_MAX)
    return -1;
  *width = (int32_t)width64;
  *height = (int32_t)rows;
  return width64 == 0 || rows == 0 ? 0 : 1;
}

static int rect_geometry(const RECT *rect, int32_t *row_bytes,
                         int32_t *height) {
  int32_t width;
  int shape = rect_dimensions(rect, &width, height);
  if (shape < 0) return shape;
  *row_bytes = width * 4;
  return shape;
}

static int region_in_dib(const dib_info *dib, int32_t x, int32_t y,
                         int32_t width, int32_t height) {
  if (!dib || x < 0 || y < 0 || width < 0 || height < 0 ||
      dib->width < 0 || dib->height < 0)
    return 0;
  return (int64_t)x + width <= dib->width &&
         (int64_t)y + height <= dib->height;
}

static int32_t pixel_rect_start_bytes(const dib_info *dib, int32_t x,
                                      int32_t y, int32_t pixel_bytes,
                                      uint64_t *va) {
  if (!dib || !va) return -1;
  /* Read the stored GuestVA representation from its private descriptor slot.
   * Converting the AS1 pointer value itself with ptrtoint loses provenance
   * before kwfex-guestva-lower can rewrite the GuestVA memory operations. */
  const unsigned char *source =
      (const unsigned char *)(const void *)&dib->bits_va;
  uint64_t bits;
  unsigned char *destination = (unsigned char *)(void *)&bits;
  for (size_t i = 0; i < sizeof(bits); ++i) destination[i] = source[i];
  int64_t row_delta = (int64_t)y * (int64_t)dib->stride;
  int64_t pixel_delta = (int64_t)x * pixel_bytes;
  return add_signed_va(bits, row_delta + pixel_delta, va) ? 0 : -1;
}

static int32_t pixel_rect_start(const dib_info *dib, int32_t x, int32_t y,
                                uint64_t *va) {
  return pixel_rect_start_bytes(dib, x, y, 4, va);
}

static int32_t checked_coordinate_add(int32_t value, int32_t offset,
                                      int32_t *result) {
  int64_t sum = (int64_t)value + (int64_t)offset;
  if (sum < INT32_MIN || sum > INT32_MAX) return -1;
  *result = (int32_t)sum;
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_preflight_rect_rw(uint64_t dst_va, int32_t dst_stride,
                                   uint64_t src_va, int32_t src_stride,
                                   int32_t row_bytes, int32_t height) {
  int32_t status = preflight_rect_plane(dst_va, dst_stride, row_bytes, height,
                                        C1_SPAN_WRITE);
  if (status != 0) return status;
  return preflight_rect_plane(src_va, src_stride, row_bytes, height,
                              C1_SPAN_READ);
}

__attribute__((visibility("default")))
int32_t kwfex_c1_preflight_rect_write(uint64_t dst_va, int32_t dst_stride,
                                      int32_t row_bytes, int32_t height) {
  return preflight_rect_plane(dst_va, dst_stride, row_bytes, height,
                              C1_SPAN_WRITE);
}

static int32_t preflight_rect_read(uint64_t va, int32_t stride,
                                   int32_t row_bytes, int32_t height) {
  return preflight_rect_plane(va, stride, row_bytes, height, C1_SPAN_READ);
}

#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
static int32_t blend_preflight_impl(const dib_info *dst, const RECT *rect,
                                    const dib_info *src, const POINT *offset,
                                    int32_t *row_bytes, int32_t *height,
                                    uint64_t *dst_va, uint64_t *src_va,
                                    c1_blend_page_cache *cache) {
#else
static int32_t blend_preflight(const dib_info *dst, const RECT *rect,
                               const dib_info *src, const POINT *offset,
                               int32_t *row_bytes, int32_t *height,
                               uint64_t *dst_va, uint64_t *src_va) {
#endif
  int32_t shape = rect_geometry(rect, row_bytes, height);
  if (shape <= 0) return shape;
  if (!dst || !src || !offset) return -1;
  int32_t source_x, source_y;
  int32_t width = *row_bytes / 4;
  if (checked_coordinate_add(rect->left, offset->x, &source_x) != 0 ||
      checked_coordinate_add(rect->top, offset->y, &source_y) != 0 ||
      !region_in_dib(dst, rect->left, rect->top, width, *height) ||
      !region_in_dib(src, source_x, source_y, width, *height) ||
      pixel_rect_start(dst, rect->left, rect->top, dst_va) != 0 ||
      pixel_rect_start(src, source_x, source_y, src_va) != 0)
    return -1;
#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
  if (cache) {
    // Preserve the original per-rectangle order: destination write, source
    // read, destination read. A write grant never substitutes for a read.
    int32_t status = preflight_rect_plane_impl(
        *dst_va, dst->stride, *row_bytes, *height, C1_SPAN_WRITE, C1_DEFAULT_PAGE_SKIP, &cache->dst_write);
    if (status != 0) return status < 0 ? status : -1;
    status = preflight_rect_plane_impl(
        *src_va, src->stride, *row_bytes, *height, C1_SPAN_READ, C1_DEFAULT_PAGE_SKIP, &cache->src_read);
    if (status != 0) return status < 0 ? status : -1;
    status = preflight_rect_plane_impl(
        *dst_va, dst->stride, *row_bytes, *height, C1_SPAN_READ, C1_DEFAULT_PAGE_SKIP, &cache->dst_read);
    return status == 0 ? 1 : status < 0 ? status : -1;
  }
#endif
  int32_t status = kwfex_c1_preflight_rect_rw(
      *dst_va, dst->stride, *src_va, src->stride, *row_bytes, *height);
  if (status != 0) return status;
  // Alpha blend reads dst as well as writing it. Check that permission plane
  // separately because page_slice_rw_span's second stream is the source.
  status = preflight_rect_read(*dst_va, dst->stride, *row_bytes, *height);
  return status == 0 ? 1 : status;
}

#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
static int32_t blend_preflight(const dib_info *dst, const RECT *rect,
                               const dib_info *src, const POINT *offset,
                               int32_t *row_bytes, int32_t *height,
                               uint64_t *dst_va, uint64_t *src_va) {
  return blend_preflight_impl(dst, rect, src, offset, row_bytes, height, dst_va, src_va, NULL);
}
#endif

#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
// Request-local only. The caller performs no guest stores until every
// rectangle has passed, and a failed write probe unwinds before COW changes
// the mapping. The restarted request starts with an empty cache.
static __attribute__((noinline)) int32_t blend_preflight_batch(
    const dib_info *dst, int32_t num_rects, const RECT *rects,
    const dib_info *src, const POINT *offset) {
  c1_blend_page_cache cache;
  cache.dst_write.count = cache.src_read.count = cache.dst_read.count = 0u;
  cache.dst_write.victim = cache.src_read.victim = cache.dst_read.victim = 0u;
  for (int32_t i = 0; i < num_rects; ++i) {
    int32_t row_bytes, height;
    uint64_t dst_va, src_va;
    int32_t status = blend_preflight_impl(dst, &rects[i], src, offset,
        &row_bytes, &height, &dst_va, &src_va, &cache);
    if (status < 0) return status;
  }
  return 0;
}
#endif

static int32_t blend_preflight_16(const dib_info *dst, const RECT *rect,
                                  const dib_info *src, const POINT *offset,
                                  int32_t *dst_row_bytes, int32_t *height,
                                  uint64_t *dst_va, uint64_t *src_va) {
  int32_t width;
  int32_t shape = rect_dimensions(rect, &width, height);
  if (shape <= 0) return shape;
  if (!dst || !src || !offset || width > INT32_MAX / 4) return -1;
  *dst_row_bytes = width * 2;
  int32_t src_row_bytes = width * 4;
  int32_t source_x, source_y;
  if (checked_coordinate_add(rect->left, offset->x, &source_x) != 0 ||
      checked_coordinate_add(rect->top, offset->y, &source_y) != 0 ||
      pixel_rect_start_bytes(dst, rect->left, rect->top, 2, dst_va) != 0 ||
      pixel_rect_start_bytes(src, source_x, source_y, 4, src_va) != 0)
    return -1;
  int32_t status = preflight_rect_plane(
      *dst_va, dst->stride, *dst_row_bytes, *height, C1_SPAN_WRITE);
  if (status != 0) return status;
  status = preflight_rect_plane(*src_va, src->stride, src_row_bytes, *height,
                                C1_SPAN_READ);
  if (status != 0) return status;
  status = preflight_rect_plane(*dst_va, dst->stride, *dst_row_bytes, *height,
                                C1_SPAN_READ);
  return status == 0 ? 1 : status;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_8888(const dib_info *dst, const RECT *rect,
                                   const dib_info *src, const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight(dst, rect, src, offset, &row_bytes,
                                   &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_8888(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_8888_runtime_alpha(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset, uint32_t source_alpha, uint32_t alpha_format) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight(dst, rect, src, offset, &row_bytes,
                                   &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_8888_runtime_alpha(dst, rect, src, offset,
                                      source_alpha, alpha_format);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_32(const dib_info *dst, const RECT *rect,
                                 const dib_info *src, const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight(dst, rect, src, offset, &row_bytes,
                                   &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_32(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_555(const dib_info *dst, const RECT *rect,
                                  const dib_info *src, const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight_16(dst, rect, src, offset, &row_bytes,
                                      &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_555(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_565(const dib_info *dst, const RECT *rect,
                                  const dib_info *src, const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight_16(dst, rect, src, offset, &row_bytes,
                                      &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_565(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_555_src_alpha_255(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight_16(dst, rect, src, offset, &row_bytes,
                                      &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_555_src_alpha_255(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_555_src_alpha_200(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight_16(dst, rect, src, offset, &row_bytes,
                                      &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_555_src_alpha_200(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_565_src_alpha_255(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight_16(dst, rect, src, offset, &row_bytes,
                                      &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_565_src_alpha_255(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_565_src_alpha_200(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight_16(dst, rect, src, offset, &row_bytes,
                                      &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_565_src_alpha_200(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_8888_src_alpha_255(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight(dst, rect, src, offset, &row_bytes,
                                   &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_8888_src_alpha_255(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_8888_src_alpha_200(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight(dst, rect, src, offset, &row_bytes,
                                   &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_8888_src_alpha_200(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_32_src_alpha_255(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight(dst, rect, src, offset, &row_bytes,
                                   &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_32_src_alpha_255(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_32_src_alpha_200(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight(dst, rect, src, offset, &row_bytes,
                                   &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_32_src_alpha_200(dst, rect, src, offset);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_solid_32(const dib_info *dst, const RECT *rect,
                                 uint32_t value) {
  int32_t row_bytes, height;
  int32_t shape = rect_geometry(rect, &row_bytes, &height);
  if (shape <= 0) return shape;
  if (!dst) return -1;
  uint64_t dst_va;
  if (pixel_rect_start(dst, rect->left, rect->top, &dst_va) != 0) return -1;
  int32_t status = kwfex_c1_preflight_rect_write(
      dst_va, dst->stride, row_bytes, height);
  if (status != 0) return status;
  kwfex_wine_solid_32(dst, rect, value);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_copy_rect_32(const dib_info *dst, const RECT *rect,
                                     const dib_info *src,
                                     const POINT *origin) {
  int32_t row_bytes, height;
  int32_t shape = rect_geometry(rect, &row_bytes, &height);
  if (shape <= 0) return shape;
  if (!dst || !src || !origin) return -1;
  uint64_t dst_va, src_va;
  if (pixel_rect_start(dst, rect->left, rect->top, &dst_va) != 0 ||
      pixel_rect_start(src, origin->x, origin->y, &src_va) != 0)
    return -1;
  /* Unlike blend, copy_rect must allow overlapping source/destination spans.
   * The paired rw-span helper intentionally rejects physical aliasing, so
   * validate the write and read planes independently before calling Wine's
   * overlap-aware copy body. */
  int32_t status = preflight_rect_plane(
      dst_va, dst->stride, row_bytes, height, C1_SPAN_WRITE);
  if (status != 0) return status;
  status = preflight_rect_plane(
      src_va, src->stride, row_bytes, height, C1_SPAN_READ);
  if (status != 0) return status;
  // The pinned C1 Wine wrapper selects R2_XORPEN, whose operation also reads
  // the destination pixels before writing them.
  status = preflight_rect_read(dst_va, dst->stride, row_bytes, height);
  if (status != 0) return status;
  kwfex_wine_copy_rect_32(dst, rect, src, origin);
  return 0;
}

#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
static __attribute__((noinline)) int32_t solid_preflight_batch(
    const dib_info *dst, int32_t num_rects, const RECT *rects, uint32_t and_mask) {
  c1_page_cache write_cache, read_cache;
  write_cache.count = read_cache.count = 0u;
  write_cache.victim = read_cache.victim = 0u;
  for (int32_t i = 0; i < num_rects; ++i) {
    int32_t row_bytes, height;
    int32_t shape = rect_geometry(&rects[i], &row_bytes, &height);
    if (shape < 0) return -1;
    if (shape == 0) continue;
    if (!region_in_dib(dst, rects[i].left, rects[i].top,
                       row_bytes / 4, height)) return -1;
    uint64_t dst_va;
    if (pixel_rect_start(dst, rects[i].left, rects[i].top, &dst_va) != 0)
      return -1;
    int32_t status = preflight_rect_plane_impl(
        dst_va, dst->stride, row_bytes, height, C1_SPAN_WRITE, C1_DEFAULT_PAGE_SKIP, &write_cache);
    if (status != 0) return status;
    if (and_mask != 0u) {
      status = preflight_rect_plane_impl(
          dst_va, dst->stride, row_bytes, height, C1_SPAN_READ, C1_DEFAULT_PAGE_SKIP, &read_cache);
      if (status != 0) return status;
    }
  }
  return 0;
}
#endif

/* M1 `primitive_funcs.solid_rects` for the `funcs_8888` table. The full
 * rectangle list is checked before the unchanged upstream Wine loop starts. */
__attribute__((visibility("default")))
int32_t kwfex_c1_m1_solid_rects_8888(const dib_info *dst, int32_t num_rects,
                                     const RECT *rects, uint32_t and_mask,
                                     uint32_t xor_mask) {
  if (num_rects < 0 || (num_rects > 0 && (!dst || !rects))) return -1;
  if (num_rects > C1_M1_MAX_RECTS) return C1_M1_FALLBACK_UNSUPPORTED;
  if (num_rects == 0) return 0;
  if (dst->bit_count != 32) return C1_M1_FALLBACK_UNSUPPORTED;
#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
  if (num_rects > 1 && dst->stride > 0) {
    int32_t status = solid_preflight_batch(dst, num_rects, rects, and_mask);
    if (status != 0) return status;
  } else
#endif
  for (int32_t i = 0; i < num_rects; ++i) {
    int32_t row_bytes, height;
    int32_t shape = rect_geometry(&rects[i], &row_bytes, &height);
    if (shape < 0) return -1;
    if (shape == 0) continue;
    if (!region_in_dib(dst, rects[i].left, rects[i].top,
                       row_bytes / 4, height)) return -1;
    uint64_t dst_va;
    if (pixel_rect_start(dst, rects[i].left, rects[i].top, &dst_va) != 0)
      return -1;
    int32_t status = kwfex_c1_preflight_rect_write(
        dst_va, dst->stride, row_bytes, height);
    if (status != 0) return status;
    if (and_mask != 0u) {
      status = preflight_rect_read(dst_va, dst->stride, row_bytes, height);
      if (status != 0) return status;
    }
  }
  kwfex_wine_m1_solid_rects_8888(dst, num_rects, rects, and_mask, xor_mask);
  return 0;
}

/* M1 `primitive_funcs.copy_rect` is a single-rectangle slot. Wine's pinned
 * R2_COPYPEN path uses memmove plus its overlap direction; unsupported ROPs
 * are reported before any write so the caller can retain its stock path. */
__attribute__((visibility("default")))
int32_t kwfex_c1_m1_copy_rect_8888(const dib_info *dst, const RECT *rect,
                                   const dib_info *src, const POINT *origin,
                                   int32_t rop2, int32_t overlap) {
  if (!dst || !rect || !src || !origin) return -1;
  if (rop2 != C1_M1_R2_COPYPEN || overlap < 0 ||
      (overlap & ~(C1_M1_OVERLAP_BELOW | C1_M1_OVERLAP_RIGHT)) != 0)
    return C1_M1_FALLBACK_UNSUPPORTED;
  if (dst->bit_count != 32 || src->bit_count != 32)
    return C1_M1_FALLBACK_UNSUPPORTED;
  int32_t row_bytes, height;
  int32_t shape = rect_geometry(rect, &row_bytes, &height);
  if (shape <= 0) return shape;
  if (!region_in_dib(dst, rect->left, rect->top, row_bytes / 4, height) ||
      !region_in_dib(src, origin->x, origin->y, row_bytes / 4, height))
    return -1;
  uint64_t dst_va, src_va;
  if (pixel_rect_start(dst, rect->left, rect->top, &dst_va) != 0 ||
      pixel_rect_start(src, origin->x, origin->y, &src_va) != 0)
    return -1;
#if defined(KWFEX_UP_COPY_RUNS) && KWFEX_UP_COPY_RUNS
  /* Match the run helper's supported shape. Other copy shapes and all other
   * operations keep their normal preflight. */
  int32_t width = row_bytes / 4;
  uint64_t stride_bytes = dst->stride < 0 ? (uint64_t)(-(int64_t)dst->stride) :
                                          (uint64_t)(uint32_t)dst->stride;
  uint64_t run_back = 0;
  int use_copy_runs = row_bytes > 0 && height > 1 && stride_bytes >= (uint32_t)row_bytes &&
      stride_bytes <= C1_GUEST_PAGE_BYTES && dst->bits_va == src->bits_va &&
      dst->stride == src->stride &&
      (uint64_t)dst->width * 4u <= stride_bytes && (uint64_t)src->width * 4u <= stride_bytes &&
      rect->left < (int64_t)origin->x + width && origin->x < rect->right &&
      rect->top < (int64_t)origin->y + height && origin->y < rect->bottom;
  if (use_copy_runs) {
    run_back = (uint64_t)(uint32_t)(height - 1) * stride_bytes;
    uint64_t extent = run_back + (uint32_t)row_bytes;
    use_copy_runs = extent <= C1_MAX_COPY_EXTENT_BYTES && (dst->stride < 0
        ? dst_va >= run_back && src_va >= run_back &&
          dst_va <= UINT64_MAX - (uint32_t)row_bytes && src_va <= UINT64_MAX - (uint32_t)row_bytes
        : dst_va <= UINT64_MAX - extent && src_va <= UINT64_MAX - extent);
  }
#endif
  int32_t status;
#if defined(KWFEX_UP_COPY_RUNS) && KWFEX_UP_COPY_RUNS
  if (use_copy_runs) {
    // Preserve the full destination-write pass before the source-read pass.
    // UP authorization remains valid until return; a COW/code fault unwinds
    // before any stores or mapping changes. Skip only already checked pages.
    status = preflight_rect_plane_impl(dst_va, dst->stride, row_bytes, height, C1_SPAN_WRITE, 1
#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
                                       , NULL
#endif
                                       );
    if (status != 0) return status;
    status = preflight_rect_plane_impl(src_va, src->stride, row_bytes, height, C1_SPAN_READ, 1
#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
                                       , NULL
#endif
                                       );
  } else
#endif
    status = kwfex_c1_preflight_rect_rw(
        dst_va, dst->stride, src_va, src->stride, row_bytes, height);
  if (status != 0) return status;
#if defined(KWFEX_UP_COPY_RUNS) && KWFEX_UP_COPY_RUNS
  if (use_copy_runs) {
    /* Normalize only after the original logical preflight. Reversing the
     * address order for a negative stride reverses the row traversal too. */
    uint64_t run_dst = dst_va, run_src = src_va;
    if (dst->stride < 0) {
      run_dst -= run_back;
      run_src -= run_back;
    }
    int32_t reverse = ((overlap & C1_M1_OVERLAP_BELOW) != 0) ^ (dst->stride < 0);
    int32_t copied = kwfex_up_try_copy_runs(run_dst, run_src, (int32_t)stride_bytes,
                                            row_bytes, height, reverse);
    if (copied == 1) return 0;
    if (copied < 0) return copied;
    if (copied != 0) return -1;
  }
#endif
  kwfex_wine_m1_copy_rect_8888(dst, rect, src, origin, rop2, overlap);
  return 0;
}

/* M1 `primitive_funcs.blend_rects` accepts runtime constant/source alpha.
 * Every destination and source span for every rect is proven first, so a
 * later COW/code-guard rejection cannot replay an earlier non-idempotent
 * AlphaBlend rectangle after a Linux COW restart. */
__attribute__((visibility("default")))
int32_t kwfex_c1_m1_blend_rects_8888(
    const dib_info *dst, int32_t num_rects, const RECT *rects,
    const dib_info *src, const POINT *offset, uint32_t source_alpha,
    uint32_t alpha_format) {
  if (num_rects < 0 || (num_rects > 0 &&
      (!dst || !rects || !src || !offset))) return -1;
  if (num_rects > C1_M1_MAX_RECTS || source_alpha > 255u || alpha_format > 1u)
    return C1_M1_FALLBACK_UNSUPPORTED;
  if (num_rects == 0) return 0;
  if (dst->bit_count != 32 || src->bit_count != 32)
    return C1_M1_FALLBACK_UNSUPPORTED;
#if defined(KWFEX_UP_MULTI_RECT_REUSE) && KWFEX_UP_MULTI_RECT_REUSE
  if (num_rects > 1 && dst->stride > 0 && src->stride > 0) {
    int32_t status = blend_preflight_batch(dst, num_rects, rects, src, offset);
    if (status != 0) return status;
  } else
#endif
  for (int32_t i = 0; i < num_rects; ++i) {
    int32_t row_bytes, height;
    uint64_t dst_va, src_va;
    int32_t status = blend_preflight(dst, &rects[i], src, offset,
                                     &row_bytes, &height, &dst_va, &src_va);
    if (status < 0) return status;
  }
  kwfex_wine_m1_blend_rects_8888(dst, num_rects, rects, src, offset,
                                  source_alpha, alpha_format);
  return 0;
}

static void c1_m1_surface_to_dib(dib_info *out,
                                 const c1_m1_surface_v1 *in) {
  out->bits_va = in->bits_va;
  out->color_table_va = in->color_table_va;
  out->bit_count = (int32_t)in->bit_count;
  out->width = in->width;
  out->height = in->height;
  out->stride = in->stride;
  out->compression = in->compression;
  out->red_mask = in->red_mask;
  out->green_mask = in->green_mask;
  out->blue_mask = in->blue_mask;
  out->red_shift = (int32_t)in->red_shift;
  out->green_shift = (int32_t)in->green_shift;
  out->blue_shift = (int32_t)in->blue_shift;
  out->red_len = (int32_t)in->red_len;
  out->green_len = (int32_t)in->green_len;
  out->blue_len = (int32_t)in->blue_len;
  out->access_perms = 3u;
  out->reserved = 0u;
}

/* Both entrypoints use the same execution and status handling after their
 * respective rectangle source has been resolved. */
static int32_t c1_m1_dispatch_rects(const c1_m1_request_v1 *request,
                                     int32_t *status_out, const RECT *rects) {
  int32_t status = C1_M1_FALLBACK_UNSUPPORTED;
  dib_info dst, src;
  c1_m1_surface_to_dib(&dst, &request->dst);
  c1_m1_surface_to_dib(&src, &request->src);
  if (request->op == C1_M1_OP_SOLID) {
    status = kwfex_c1_m1_solid_rects_8888(
        &dst, (int32_t)request->num_rects, rects,
        request->and_mask, request->xor_mask);
  } else if (request->op == C1_M1_OP_BLEND) {
    if (request->blend_op != 0u || request->blend_flags != 0u ||
        request->alpha_fmt > 1u) {
      status = C1_M1_FALLBACK_UNSUPPORTED;
    } else {
      POINT offset = { request->offset_x, request->offset_y };
      status = kwfex_c1_m1_blend_rects_8888(
          &dst, (int32_t)request->num_rects, rects, &src, &offset,
          request->const_alpha, request->alpha_fmt);
    }
  } else if (request->op == C1_M1_OP_COPY) {
    if (request->num_rects != 1u) {
      status = C1_M1_FALLBACK_UNSUPPORTED;
    } else {
      int32_t origin_x, origin_y;
      if (checked_coordinate_add(rects[0].left, request->offset_x,
                                 &origin_x) != 0 ||
          checked_coordinate_add(rects[0].top, request->offset_y,
                                 &origin_y) != 0) {
        status = -1;
      } else {
        int32_t overlap = 0;
        if ((request->flags & C1_M1_FLAG_OVERLAP) != 0u ||
            request->dst.bits_va == request->src.bits_va) {
          if (request->offset_y < 0) overlap |= C1_M1_OVERLAP_BELOW;
          if (request->offset_x < 0) overlap |= C1_M1_OVERLAP_RIGHT;
        }
        POINT origin = { origin_x, origin_y };
        status = kwfex_c1_m1_copy_rect_8888(
            &dst, &rects[0], &src, &origin, request->rop2, overlap);
      }
    }
  }
  *status_out = status;
  return status == 0 ? 0 : -1;
}

/* KPF1-compatible dispatch entry for Z2's M1 bridge. The request itself is
 * private Wasm data; rects_va and surface GuestVA fields remain typed AS1.
 * All rectangle records are copied from GuestVA before any destination write. */
__attribute__((visibility("default")))
int32_t kwfex_wine_dib_prim_dispatch_v1(const void *request_ptr,
                                        int32_t *status_out) {
  if (!request_ptr || !status_out) return -1;
  int32_t guard_reason = c1_m1_dispatch_guard_reason(request_ptr, 0);
  if (guard_reason != 0) {
    *status_out = guard_reason == 21 ? -1 : C1_M1_FALLBACK_UNSUPPORTED;
    return -1;
  }
  const c1_m1_request_v1 *request = (const c1_m1_request_v1 *)request_ptr;
  RECT rects[C1_M1_MAX_RECTS];
  for (uint32_t i = 0; i < request->num_rects; ++i) {
    rects[i].left = request->rects_va[i].left;
    rects[i].top = request->rects_va[i].top;
    rects[i].right = request->rects_va[i].right;
    rects[i].bottom = request->rects_va[i].bottom;
  }
  return c1_m1_dispatch_rects(request, status_out, rects);
}

/* Trusted driver entry: the caller supplies one or two private RECTs in
 * scalar arguments. rects_va must be zero; no guest rectangle memory is
 * accessed. Surface accesses retain the normal preflight and MM checks. */
__attribute__((visibility("default")))
int32_t kwfex_wine_dib_prim_local_v1(
    const void *request_ptr, int32_t *status_out,
    int32_t l0, int32_t t0, int32_t r0, int32_t b0,
    int32_t l1, int32_t t1, int32_t r1, int32_t b1) {
  if (!request_ptr || !status_out) return -1;
  int32_t guard_reason = c1_m1_dispatch_guard_reason(request_ptr, 1);
  if (guard_reason != 0) {
    *status_out = guard_reason == 21 ? -1 : C1_M1_FALLBACK_UNSUPPORTED;
    return -1;
  }
  const c1_m1_request_v1 *request = (const c1_m1_request_v1 *)request_ptr;
  RECT rects[2];
  rects[0] = (RECT){ l0, t0, r0, b0 };
  if (request->num_rects == 2u) rects[1] = (RECT){ l1, t1, r1, b1 };
  return c1_m1_dispatch_rects(request, status_out, rects);
}

/* Multi-bpp atomic preflight wrappers around verbatim Wine 11.0 primitives.c. */
__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_32_runtime_alpha(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset, uint32_t source_alpha, uint32_t alpha_format) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight(dst, rect, src, offset, &row_bytes,
                                   &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_32_runtime_alpha(dst, rect, src, offset,
                                    source_alpha, alpha_format);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_solid_16(const dib_info *dst, const RECT *rect,
                                 uint32_t and_mask, uint32_t xor_mask) {
  int32_t width, height;
  int32_t shape = rect_dimensions(rect, &width, &height);
  if (shape <= 0) return shape;
  if (!dst || dst->bit_count != 16) return -1;
  uint64_t dst_va;
  if (pixel_rect_start_bytes(dst, rect->left, rect->top, 2, &dst_va) != 0) return -1;
  int32_t row_bytes = width * 2;
  int32_t status = preflight_rect_plane(dst_va, dst->stride, row_bytes, height, C1_SPAN_WRITE);
  if (status != 0) return status;
  if (and_mask != 0u) {
    status = preflight_rect_plane(dst_va, dst->stride, row_bytes, height, C1_SPAN_READ);
    if (status != 0) return status;
  }
  kwfex_wine_solid_16(dst, rect, and_mask, xor_mask);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_solid_24(const dib_info *dst, const RECT *rect,
                                 uint32_t and_mask, uint32_t xor_mask) {
  int32_t width, height;
  int32_t shape = rect_dimensions(rect, &width, &height);
  if (shape <= 0) return shape;
  if (!dst || dst->bit_count != 24) return -1;
  uint64_t dst_va;
  if (pixel_rect_start_bytes(dst, rect->left, rect->top, 3, &dst_va) != 0) return -1;
  int32_t row_bytes = width * 3;
  int32_t status = preflight_rect_plane(dst_va, dst->stride, row_bytes, height, C1_SPAN_WRITE);
  if (status != 0) return status;
  if (and_mask != 0u) {
    status = preflight_rect_plane(dst_va, dst->stride, row_bytes, height, C1_SPAN_READ);
    if (status != 0) return status;
  }
  kwfex_wine_solid_24(dst, rect, and_mask, xor_mask);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_copy_rect_16(const dib_info *dst, const RECT *rect,
                                     const dib_info *src, const POINT *origin,
                                     int32_t rop2, int32_t overlap) {
  int32_t width, height;
  int32_t shape = rect_dimensions(rect, &width, &height);
  if (shape <= 0) return shape;
  if (!dst || !src || !origin || dst->bit_count != 16 || src->bit_count != 16) return -1;
  if (rop2 != C1_M1_R2_COPYPEN) return C1_M1_FALLBACK_UNSUPPORTED;
  uint64_t dst_va, src_va;
  if (pixel_rect_start_bytes(dst, rect->left, rect->top, 2, &dst_va) != 0 ||
      pixel_rect_start_bytes(src, origin->x, origin->y, 2, &src_va) != 0)
    return -1;
  int32_t row_bytes = width * 2;
  int32_t status = preflight_rect_plane(dst_va, dst->stride, row_bytes, height, C1_SPAN_WRITE);
  if (status != 0) return status;
  status = preflight_rect_plane(src_va, src->stride, row_bytes, height, C1_SPAN_READ);
  if (status != 0) return status;
  kwfex_wine_copy_rect_16(dst, rect, src, origin, rop2, overlap);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_copy_rect_24(const dib_info *dst, const RECT *rect,
                                     const dib_info *src, const POINT *origin,
                                     int32_t rop2, int32_t overlap) {
  int32_t width, height;
  int32_t shape = rect_dimensions(rect, &width, &height);
  if (shape <= 0) return shape;
  if (!dst || !src || !origin || dst->bit_count != 24 || src->bit_count != 24) return -1;
  if (rop2 != C1_M1_R2_COPYPEN) return C1_M1_FALLBACK_UNSUPPORTED;
  uint64_t dst_va, src_va;
  if (pixel_rect_start_bytes(dst, rect->left, rect->top, 3, &dst_va) != 0 ||
      pixel_rect_start_bytes(src, origin->x, origin->y, 3, &src_va) != 0)
    return -1;
  int32_t row_bytes = width * 3;
  int32_t status = preflight_rect_plane(dst_va, dst->stride, row_bytes, height, C1_SPAN_WRITE);
  if (status != 0) return status;
  status = preflight_rect_plane(src_va, src->stride, row_bytes, height, C1_SPAN_READ);
  if (status != 0) return status;
  kwfex_wine_copy_rect_24(dst, rect, src, origin, rop2, overlap);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_555_runtime_alpha(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset, uint32_t source_alpha, uint32_t alpha_format) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight_16(dst, rect, src, offset, &row_bytes,
                                      &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_555_runtime_alpha(dst, rect, src, offset,
                                     source_alpha, alpha_format);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_blend_565_runtime_alpha(
    const dib_info *dst, const RECT *rect, const dib_info *src,
    const POINT *offset, uint32_t source_alpha, uint32_t alpha_format) {
  int32_t row_bytes, height;
  uint64_t dst_va, src_va;
  int32_t status = blend_preflight_16(dst, rect, src, offset, &row_bytes,
                                      &height, &dst_va, &src_va);
  if (status < 0) return status;
  if (status == 0) return 0;
  kwfex_wine_blend_565_runtime_alpha(dst, rect, src, offset,
                                     source_alpha, alpha_format);
  return 0;
}

static int32_t stretch_row_preflight_32(
    const dib_info *dst, const POINT *dst_start,
    const dib_info *src, const POINT *src_start,
    const kwfex_stretch_params_v1 *params, int32_t mode, int32_t keep_dst, int is_shrink) {
  if (!dst || !dst_start || !src || !src_start || !params) return -1;
  if (dst->bit_count != 32 || src->bit_count != 32) return C1_M1_FALLBACK_UNSUPPORTED;
  if (mode < 1 || mode > 3) return C1_M1_FALLBACK_UNSUPPORTED;
  if (params->length == 0u) return 0;
  if (params->length > 65536u) return -1;
  if (params->dst_inc != 1 && params->dst_inc != -1 && params->dst_inc != 0) return -1;
  if (params->src_inc != 1 && params->src_inc != -1 && params->src_inc != 0) return -1;
  if (dst_start->y < 0 || dst_start->y >= dst->height ||
      src_start->y < 0 || src_start->y >= src->height) return -1;

  uint32_t len = params->length;
  /* Compute exact secondary-axis step count using int64_t (zero UB). */
  uint32_t sec_steps = 0u;
  int64_t err = (int64_t)params->err_start;
  for (uint32_t i = 0u; i + 1u < len; ++i) {
    if (err > 0) {
      sec_steps++;
      err += (int64_t)params->err_add_1;
    } else {
      err += (int64_t)params->err_add_2;
    }
  }
  uint32_t dst_span = is_shrink ? (sec_steps + 1u) : len;
  uint32_t src_span = is_shrink ? len : (sec_steps + 1u);

  int64_t dst_end_x = (int64_t)dst_start->x + (int64_t)(dst_span - 1u) * (int64_t)params->dst_inc;
  int64_t src_end_x = (int64_t)src_start->x + (int64_t)(src_span - 1u) * (int64_t)params->src_inc;
  int64_t dmin = (int64_t)dst_start->x < dst_end_x ? (int64_t)dst_start->x : dst_end_x;
  int64_t dmax = (int64_t)dst_start->x > dst_end_x ? (int64_t)dst_start->x : dst_end_x;
  int64_t smin = (int64_t)src_start->x < src_end_x ? (int64_t)src_start->x : src_end_x;
  int64_t smax = (int64_t)src_start->x > src_end_x ? (int64_t)src_start->x : src_end_x;
  if (dmin < 0 || dmax >= dst->width || smin < 0 || smax >= src->width) return -1;

  uint64_t dst_va = 0u, src_va = 0u;
  if (pixel_rect_start(dst, (int32_t)dmin, dst_start->y, &dst_va) != 0 ||
      pixel_rect_start(src, (int32_t)smin, src_start->y, &src_va) != 0) return -1;
  uint64_t dbytes = (uint64_t)(dmax - dmin + 1) * 4u;
  uint64_t sbytes = (uint64_t)(smax - smin + 1) * 4u;
  int32_t st = probe_region(dst_va, dbytes, C1_SPAN_WRITE);
  if (st != 0) return st;
  st = probe_region(src_va, sbytes, C1_SPAN_READ);
  if (st != 0) return st;
  if (mode != 3 && (is_shrink || keep_dst)) {
    st = probe_region(dst_va, dbytes, C1_SPAN_READ);
    if (st != 0) return st;
  }
  return 1;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_stretch_row_32(
    const dib_info *dst, const POINT *dst_start,
    const dib_info *src, const POINT *src_start,
    const kwfex_stretch_params_v1 *params, int32_t mode, int32_t keep_dst) {
  int32_t st = stretch_row_preflight_32(dst, dst_start, src, src_start, params, mode, keep_dst, 0);
  if (st <= 0) return st;
  kwfex_wine_stretch_row_32(dst, dst_start, src, src_start, params, mode, keep_dst);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_c1_atomic_shrink_row_32(
    const dib_info *dst, const POINT *dst_start,
    const dib_info *src, const POINT *src_start,
    const kwfex_stretch_params_v1 *params, int32_t mode, int32_t keep_dst) {
  int32_t st = stretch_row_preflight_32(dst, dst_start, src, src_start, params, mode, keep_dst, 1);
  if (st <= 0) return st;
  kwfex_wine_shrink_row_32(dst, dst_start, src, src_start, params, mode, keep_dst);
  return 0;
}
