// SPDX-License-Identifier: MIT
// Synchronous UP-only fast path, called after the whole rectangle preflight.
// The UP write probe unwinds on COW before mappings can change. No guest code
// runs between acquiring these slices and consuming the plan.
#include <stdint.h>

extern int32_t __kwfex_auto_page_slice_read_span(uint64_t, int32_t, uint32_t)
    __attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")));
extern int32_t __kwfex_auto_page_slice_write_span(uint64_t, int32_t, uint32_t)
    __attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")));
extern void __kwfex_backing_raw_copy_b2b(uint64_t, uint64_t, int32_t)
    __attribute__((import_module("kwfex_backing_raw"), import_name("copy_b2b")));

// Each plane can cross at most 64 page boundaries in a 256 KiB span.
// Either plane can cause a split, including at different row offsets.
// Arbitrarily shorter grants still hit the pre-store bailout below.
enum { MAX_SLICE_SPAN = 65536, MAX_EXTENT = 262144,
       MAX_RUNS = 1 + 2 * (MAX_EXTENT / 4096) };
typedef struct {
  uint64_t dst, src;
  uint32_t rows;
} copy_run;

static int32_t slice_status(int32_t n, int32_t request, uint64_t offset) {
  if (n == -5 || n == -6) return n;
  if (n < 0 || n > request) return -1;
  if (n && offset > UINT64_MAX - (uint32_t)n) return -1;
  return 0;
}

static uint32_t whole_rows(uint32_t bytes, uint32_t row, uint32_t stride) {
  return bytes < row ? 0u : 1u + (bytes - row) / stride;
}

// Returns 1 only after completion, 0 without stores for an unsupported shape or
// slice, and a negative status for a fault or invalid address/import result.
int32_t kwfex_up_try_copy_runs(uint64_t dst, uint64_t src, int32_t stride,
                              int32_t row_bytes, int32_t height, int32_t reverse) {
  if (row_bytes <= 0 || stride < row_bytes || stride > 4096 || height <= 1 ||
      (reverse != 0 && reverse != 1))
    return 0;

  uint32_t row = (uint32_t)row_bytes, step = (uint32_t)stride;
  uint32_t count = (uint32_t)height;
  uint64_t extent = (uint64_t)(count - 1u) * step + row;
  if (extent > MAX_EXTENT) return 0;
  if (dst > UINT64_MAX - extent || src > UINT64_MAX - extent) return -1;
  if (dst == src) return 1;

  // Acquire all slices before the first store. Each run covers complete rows
  // in both contiguous backing slices; no physical adjacency is inferred.
  // With step <= 4096 and nonempty rows, every guest page between the
  // first and last row contains pixels. Slice requests cannot cross a
  // page containing only padding; the copy itself never writes padding.
  // Each run is at most 64 KiB. Keep the plan within a 4 KiB stack budget.
  _Static_assert(sizeof(copy_run) * MAX_RUNS <= 4096, "copy plan stack budget");
  copy_run runs[MAX_RUNS];
  uint32_t nr = 0, done = 0;
  while (done < count) {
    if (nr == MAX_RUNS) return 0;
    uint32_t rows = 1u + (MAX_SLICE_SPAN - row) / step;
    if (rows > count - done) rows = count - done;
    uint32_t span = (rows - 1u) * step + row;
    uint64_t delta = (uint64_t)done * step, so = 0, d = 0;
    int32_t n = __kwfex_auto_page_slice_read_span(
        src + delta, (int32_t)span, (uint32_t)(uintptr_t)&so);
    int32_t status = slice_status(n, (int32_t)span, so);
    if (status) return status;
    rows = whole_rows((uint32_t)n, row, step);
    if (!rows) return 0;
    // Do not ask for trailing padding or a partial row on the write side.
    span = (rows - 1u) * step + row;
    n = __kwfex_auto_page_slice_write_span(
        dst + delta, (int32_t)span, (uint32_t)(uintptr_t)&d);
    status = slice_status(n, (int32_t)span, d);
    if (status) return status;
    rows = whole_rows((uint32_t)n, row, step);
    if (!rows) return 0;

    // A row's guest memmove follows guest address order. If backing aliases
    // reverse that order within a row, leave the checked implementation to
    // handle it. The difference is constant throughout this run.
    if ((dst < src && d > so && d - so < row) ||
        (dst > src && so > d && so - d < row))
      return 0;
    runs[nr].dst = d;
    runs[nr].src = so;
    runs[nr].rows = rows;
    ++nr;
    done += rows;
  }

  for (uint32_t i = 0; i < nr; ++i) {
    const copy_run *run = &runs[reverse ? nr - 1u - i : i];
    uint64_t d = run->dst, s = run->src;
    uint32_t bytes = (run->rows - 1u) * step + row;
    // Packed rows can be copied in one operation only when the backing
    // memmove direction agrees with the required row order (or is disjoint).
    int packed_safe = step == row &&
        (d == s || (d < s ? s - d >= bytes || !reverse
                            : d - s >= bytes || reverse));
    if (packed_safe) {
      if (d != s) __kwfex_backing_raw_copy_b2b(d, s, (int32_t)bytes);
      continue;
    }
    for (uint32_t j = 0; j < run->rows; ++j) {
      uint64_t off = (uint64_t)(reverse ? run->rows - 1u - j : j) * step;
      if (d != s) __kwfex_backing_raw_copy_b2b(d + off, s + off, row_bytes);
    }
  }
  return 1;
}
