/* SPDX-License-Identifier: MIT
 *
 * Reusable Generic FEX thunkgen -> GuestVA FastMem Bridge (Z3 #115).
 *
 * Reuses the exact #105 LP64 guest_layout<T*> wire representation (uint64_t on
 * wasm32 — intentionally compiled WITHOUT -DIS_32BIT_THUNK!) so unmodified
 * FEX ThunkLibs/Generator (thunkgen @ 77f89219, #102) thunkgen_host_<lib>.inl
 * packed-args structs plug straight into #115's validated GuestVA FastMem spans.
 *
 * Memory-domain contract (NO-PRIVATE-POINTER-ESCAPE INVARIANT):
 *   1. Wasm-private linear memory (mem0): stack, non-escaping internal heap,
 *      codec scratch buffers, resettable bump arena (kwfex_tg_arena_t), AND
 *      library-internal opaque handles (never dereferenced by guest x86 code).
 *      NEVER write a mem0 address into a Linux-MM shared struct field!
 *   2. Linux-MM shared objects/buffers (GuestVA): always carried as opaque
 *      uint64_t (guest_layout<T*>), NEVER inferred from fixed/high/low address
 *      heuristics, ALWAYS validated against live kwemu TLB + Linux MM via
 *      #115's zero-extra-import primitives (imports=12, unmasked code_flag=1<<63,
 *      COW_RO=-5, non-packed=-4 no latch, physical alias/overlap=-7 no latch).
 *   3. Target ABI note: guest_layout<T*> preserves full 64-bit LP64 width on
 *      wasm32 compute modules AND aligns directly with wasm64 LP64 modules
 *      (sizeof(void*) == sizeof(long) == 8) for shared x86-64 structs.
 *
 * Freestanding C++20 safe: zero libc++, zero libdl, zero WASI imports.
 */
#ifndef KWFEX_FEX_THUNKGEN_GUESTVA_BRIDGE_H
#define KWFEX_FEX_THUNKGEN_GUESTVA_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#include "kwfex_guestva_group_e.h"

#ifdef __cplusplus

/* Exact #105 fex_host_wasm_shim.h LP64 guest_layout<T> contract (opt out if
 * fex_host_wasm_shim.h is already included first in the same TU). */
#ifndef KWFEX_SKIP_FEX_GUEST_LAYOUT
template<typename T>
struct __attribute__((packed)) guest_layout {
  using type = T;
  type data;
};

template<typename T>
struct __attribute__((packed)) guest_layout<T *> {
  using type = uint64_t; /* Full x86-64 LP64 GuestVA wire width even on wasm32! */
  type data;
};

template<typename T>
struct __attribute__((packed)) guest_layout<T * const> {
  using type = uint64_t;
  type data;
};
#endif

static_assert(sizeof(guest_layout<void *>) == 8u, "guest_layout<void*> must be LP64 8 bytes");
static_assert(sizeof(guest_layout<const uint8_t *>) == 8u, "guest_layout<const u8*> must be LP64 8 bytes");

/* Resettable Wasm-private scratch arena (strictly in mem0 — NEVER escaped to GuestVA!). */
struct kwfex_tg_arena_t {
  uint8_t *base;
  uint32_t cap;
  uint32_t top;
};

static inline void kwfex_tg_arena_reset(kwfex_tg_arena_t *a) {
  a->top = 0u;
}

static inline void *kwfex_tg_arena_alloc_priv(kwfex_tg_arena_t *a, uint32_t bytes) {
  if (!a || !a->base || bytes == 0u) return nullptr;
  const uint32_t aligned = (bytes + 15u) & ~15u;
  if (aligned < bytes || aligned > a->cap - a->top) return nullptr;
  uint8_t *p = a->base + a->top;
  a->top += aligned;
  /* Volatile byte zero to keep freestanding Clang free of env.memset imports. */
  volatile uint8_t *vp = p;
  for (uint32_t i = 0u; i < aligned; ++i) vp[i] = 0u;
  return p;
}

/* ---- Generic zero-copy GuestVA span validators (wrapping #115 primitives) ---- */

template<typename D, typename S>
static inline int32_t kwfex_tg_validate_rw(
    guest_layout<D *> dst, uint64_t dst_len,
    guest_layout<S *> src, uint64_t src_len) {
  return kwfex_raw_preflight_span_disjoint(dst.data, dst_len, src.data, src_len, 1);
}

template<typename D, typename S, typename A>
static inline int32_t kwfex_tg_validate_rw3(
    guest_layout<D *> dst, uint64_t dst_len,
    guest_layout<S *> src, uint64_t src_len,
    guest_layout<A *> aux, uint64_t aux_len) {
  return kwfex_raw_preflight_span_disjoint_rw3(
      dst.data, dst_len, src.data, src_len, aux.data, aux_len);
}

template<typename D>
static inline int32_t kwfex_tg_validate_rect_coalesce_write(
    guest_layout<D *> dst, int64_t dst_stride, int32_t row_bytes, int32_t h) {
  return kwfex_raw_preflight_rect_coalesce_write(dst.data, dst_stride, row_bytes, h);
}

template<typename D, typename S>
static inline int32_t kwfex_tg_validate_rect_coalesce_rw(
    guest_layout<D *> dst, int64_t dst_stride,
    guest_layout<S *> src, int64_t src_stride,
    int32_t row_bytes, int32_t h) {
  return kwfex_raw_preflight_rect_coalesce_rw(
      dst.data, dst_stride, src.data, src_stride, row_bytes, h);
}

template<typename D, typename S, typename A>
static inline int32_t kwfex_tg_validate_rect_coalesce_rw3(
    guest_layout<D *> dst, int64_t dst_stride,
    guest_layout<S *> src, int64_t src_stride,
    guest_layout<A *> aux, int64_t aux_stride,
    int32_t row_bytes, int32_t h) {
  return kwfex_raw_preflight_rect_coalesce_rw3(
      dst.data, dst_stride, src.data, src_stride, aux.data, aux_stride, row_bytes, h);
}

/* ---- Checked LP64 shared-struct read/write helpers (Linux MM <-> mem0 local) ---- */

static inline int32_t kwfex_tg_read_struct_checked(
    uint64_t guest_va, void *priv_dst, int32_t bytes) {
  if (bytes < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (bytes == 0) return KWFEX_GVA_ST_OK;
  const int32_t pf = kwfex_raw_preflight_read_span(guest_va, static_cast<uint64_t>(bytes));
  if (pf != 0) return pf;
  uint8_t *out = static_cast<uint8_t *>(priv_dst);
  int32_t pos = 0;
  uint64_t off = 0u;
  while (pos < bytes) {
    const int32_t n = kwfex_raw_page_slice_read_span(
        guest_va + static_cast<uint64_t>(pos), bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(out + pos, off, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

static inline int32_t kwfex_tg_write_struct_checked(
    uint64_t guest_va, const void *priv_src, int32_t bytes) {
  if (bytes < 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (bytes == 0) return KWFEX_GVA_ST_OK;
  const int32_t pf = kwfex_raw_preflight_write_span(guest_va, static_cast<uint64_t>(bytes));
  if (pf != 0) return pf;
  const uint8_t *in = static_cast<const uint8_t *>(priv_src);
  int32_t pos = 0;
  uint64_t off = 0u;
  while (pos < bytes) {
    const int32_t n = kwfex_raw_page_slice_write_span(
        guest_va + static_cast<uint64_t>(pos), bytes - pos, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, in + pos, n);
    pos += n;
  }
  return KWFEX_GVA_ST_OK;
}

static inline int32_t kwfex_tg_write_u32_checked(uint64_t guest_va, uint32_t val) {
  const uint8_t b[4] = {
      static_cast<uint8_t>(val & 0xffu),
      static_cast<uint8_t>((val >> 8u) & 0xffu),
      static_cast<uint8_t>((val >> 16u) & 0xffu),
      static_cast<uint8_t>((val >> 24u) & 0xffu),
  };
  return kwfex_tg_write_struct_checked(guest_va, b, 4);
}

static inline int32_t kwfex_tg_write_u64_checked(uint64_t guest_va, uint64_t val) {
  const uint8_t b[8] = {
      static_cast<uint8_t>(val & 0xffu),
      static_cast<uint8_t>((val >> 8u) & 0xffu),
      static_cast<uint8_t>((val >> 16u) & 0xffu),
      static_cast<uint8_t>((val >> 24u) & 0xffu),
      static_cast<uint8_t>((val >> 32u) & 0xffu),
      static_cast<uint8_t>((val >> 40u) & 0xffu),
      static_cast<uint8_t>((val >> 48u) & 0xffu),
      static_cast<uint8_t>((val >> 56u) & 0xffu),
  };
  return kwfex_tg_write_struct_checked(guest_va, b, 8);
}

/* Explicit typed wrapper emphasizing the NO-PRIVATE-POINTER-ESCAPE invariant:
 * callers may only write a known GuestVA (guest_layout<T*>), never a mem0 pointer. */
template<typename T>
static inline int32_t kwfex_tg_write_guest_ptr_checked(
    uint64_t field_guest_va, guest_layout<T *> value_guest_va) {
  return kwfex_tg_write_u64_checked(field_guest_va, value_guest_va.data);
}

#endif /* __cplusplus */
#endif /* KWFEX_FEX_THUNKGEN_GUESTVA_BRIDGE_H */
