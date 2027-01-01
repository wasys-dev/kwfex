// SPDX-License-Identifier: MIT
// C1 atomic preflight wrappers around the separately pinned Wine primitives.
#include <limits.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t __attribute__((address_space(1))) *guest_u8_ptr;

typedef struct {
  int32_t left, top, right, bottom;
} RECT;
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

enum { C1_SPAN_READ = 0, C1_SPAN_WRITE = 1, C1_MAX_SPAN_BYTES = 65536 };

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

static int32_t preflight_rect_plane(uint64_t first_row_va, int32_t stride,
                                    int32_t row_bytes, int32_t height,
                                    int access) {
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
    return probe_region(low_va, length, access);
  }

  for (uint64_t y = 0; y < rows; ++y) {
    int64_t delta = (int64_t)y * (int64_t)stride;
    uint64_t row_va;
    if (!add_signed_va(first_row_va, delta, &row_va)) return -1;
    int32_t status = probe_region(row_va, row, access);
    if (status != 0) return status;
  }
  return 0;
}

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

static int32_t pixel_rect_start_bytes(const dib_info *dib, int32_t x,
                                      int32_t y, int32_t pixel_bytes,
                                      uint64_t *va) {
  if (!dib || !va) return -1;
  uint64_t bits = (uint64_t)(uintptr_t)dib->bits_va;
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

static int32_t blend_preflight(const dib_info *dst, const RECT *rect,
                               const dib_info *src, const POINT *offset,
                               int32_t *row_bytes, int32_t *height,
                               uint64_t *dst_va, uint64_t *src_va) {
  int32_t shape = rect_geometry(rect, row_bytes, height);
  if (shape <= 0) return shape;
  if (!dst || !src || !offset) return -1;
  int32_t source_x, source_y;
  if (checked_coordinate_add(rect->left, offset->x, &source_x) != 0 ||
      checked_coordinate_add(rect->top, offset->y, &source_y) != 0 ||
      pixel_rect_start(dst, rect->left, rect->top, dst_va) != 0 ||
      pixel_rect_start(src, source_x, source_y, src_va) != 0)
    return -1;
  int32_t status = kwfex_c1_preflight_rect_rw(
      *dst_va, dst->stride, *src_va, src->stride, *row_bytes, *height);
  if (status != 0) return status;
  // Alpha blend reads dst as well as writing it. Check that permission plane
  // separately because page_slice_rw_span's second stream is the source.
  status = preflight_rect_read(*dst_va, dst->stride, *row_bytes, *height);
  return status == 0 ? 1 : status;
}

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
  int32_t status = kwfex_c1_preflight_rect_rw(
      dst_va, dst->stride, src_va, src->stride, row_bytes, height);
  if (status != 0) return status;
  // The pinned C1 Wine wrapper selects R2_XORPEN, whose operation also reads
  // the destination pixels before writing them.
  status = preflight_rect_read(dst_va, dst->stride, row_bytes, height);
  if (status != 0) return status;
  kwfex_wine_copy_rect_32(dst, rect, src, origin);
  return 0;
}
