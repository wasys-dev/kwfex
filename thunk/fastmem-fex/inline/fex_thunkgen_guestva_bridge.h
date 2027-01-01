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
#if defined(__wasm64__)
static_assert(sizeof(void *) == 8u && sizeof(long) == 8u, "wasm64 target must be LP64");
#elif defined(__wasm32__)
static_assert(sizeof(void *) == 4u && sizeof(guest_layout<void *>) == 8u,
              "wasm32 target must keep 64-bit LP64 guest_layout<T*>");
#endif

/* Reverse-callback boundary status: guest function pointer cannot be invoked
 * directly inside Wasm; host transport must dispatch back to x86. */
#define KWFEX_GVA_ST_CALLBACK_BOUNDARY 9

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

/* ---- 1. Opaque-handle table (strictly in mem0; x86 NEVER dereferences!) ---- */
#define KWFEX_TG_MAX_HANDLES 64u

struct kwfex_tg_handle_slot_t {
  void *ptr;
  uint32_t kind;
  uint32_t gen;
  uint8_t used;
  uint8_t pad[3];
};

struct kwfex_tg_handle_table_t {
  kwfex_tg_handle_slot_t slots[KWFEX_TG_MAX_HANDLES];
};

static inline void kwfex_tg_handle_table_init(kwfex_tg_handle_table_t *tbl) {
  for (uint32_t i = 0u; i < KWFEX_TG_MAX_HANDLES; ++i) {
    tbl->slots[i].ptr = nullptr;
    tbl->slots[i].kind = 0u;
    tbl->slots[i].gen = 1u;
    tbl->slots[i].used = 0u;
    tbl->slots[i].pad[0] = 0u;
    tbl->slots[i].pad[1] = 0u;
    tbl->slots[i].pad[2] = 0u;
  }
}

/* Encodes opaque handle as (gen << 32) | (slot + 1) — never a raw mem0 pointer! */
static inline uint64_t kwfex_tg_handle_alloc(
    kwfex_tg_handle_table_t *tbl, void *priv_ptr, uint32_t kind) {
  if (!tbl || !priv_ptr) return 0u;
  for (uint32_t i = 0u; i < KWFEX_TG_MAX_HANDLES; ++i) {
    if (!tbl->slots[i].used) {
      tbl->slots[i].ptr = priv_ptr;
      tbl->slots[i].kind = kind;
      tbl->slots[i].used = 1u;
      if (tbl->slots[i].gen == 0u) tbl->slots[i].gen = 1u;
      return (static_cast<uint64_t>(tbl->slots[i].gen) << 32u) | static_cast<uint64_t>(i + 1u);
    }
  }
  return 0u;
}

static inline void *kwfex_tg_handle_resolve(
    const kwfex_tg_handle_table_t *tbl, uint64_t handle, uint32_t expected_kind) {
  if (!tbl || handle == 0u) return nullptr;
  const uint32_t idx1 = static_cast<uint32_t>(handle & 0xffffffffu);
  const uint32_t gen = static_cast<uint32_t>(handle >> 32u);
  if (idx1 == 0u || idx1 > KWFEX_TG_MAX_HANDLES || gen == 0u) return nullptr;
  const kwfex_tg_handle_slot_t *s = &tbl->slots[idx1 - 1u];
  if (!s->used || s->gen != gen || s->kind != expected_kind) return nullptr;
  return s->ptr;
}

static inline int32_t kwfex_tg_handle_free(
    kwfex_tg_handle_table_t *tbl, uint64_t handle, uint32_t expected_kind) {
  if (!tbl || handle == 0u) return -KWFEX_GVA_ST_PROT;
  const uint32_t idx1 = static_cast<uint32_t>(handle & 0xffffffffu);
  const uint32_t gen = static_cast<uint32_t>(handle >> 32u);
  if (idx1 == 0u || idx1 > KWFEX_TG_MAX_HANDLES || gen == 0u) return -KWFEX_GVA_ST_PROT;
  kwfex_tg_handle_slot_t *s = &tbl->slots[idx1 - 1u];
  if (!s->used || s->gen != gen || s->kind != expected_kind) return -KWFEX_GVA_ST_PROT;
  s->ptr = nullptr;
  s->kind = 0u;
  s->used = 0u;
  s->gen++;
  if (s->gen == 0u) s->gen = 1u;
  return KWFEX_GVA_ST_OK;
}

/* ---- 2. FreeType / Hybrid-MM public-object edge-case helpers ---- */

/* (a) Publish Wasm .rodata C string into caller-owned Linux-MM buffer (never leak mem0 addr!). */
static inline int32_t kwfex_tg_publish_cstr_checked(
    uint64_t dst_guest_va, uint32_t dst_cap, const char *rodata_cstr,
    guest_layout<const char *> *out_guest_ptr) {
  if (!rodata_cstr || !out_guest_ptr) return -KWFEX_GVA_ST_OVERFLOW;
  uint32_t len = 0u;
  while (rodata_cstr[len] != '\0') {
    if (len >= dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
    ++len;
  }
  const uint32_t need = len + 1u;
  if (need == 0u || need > dst_cap) return -KWFEX_GVA_ST_OVERFLOW;
  const int32_t rc = kwfex_tg_write_struct_checked(
      dst_guest_va, rodata_cstr, static_cast<int32_t>(need));
  if (rc != 0) return rc;
  out_guest_ptr->data = dst_guest_va;
  return static_cast<int32_t>(need);
}

/* (b) FT_Generic.finalizer-style reverse-callback boundary check. */
struct __attribute__((packed)) kwfex_tg_generic_cb_lp64 {
  guest_layout<void *> data;
  guest_layout<void *> finalizer;
};
static_assert(sizeof(kwfex_tg_generic_cb_lp64) == 16u, "generic_cb LP64 == 16");
static_assert(offsetof(kwfex_tg_generic_cb_lp64, finalizer) == 8u, "finalizer @ 8");

static inline int32_t kwfex_tg_check_finalizer_boundary(
    const kwfex_tg_generic_cb_lp64 *gen) {
  if (!gen) return -KWFEX_GVA_ST_OVERFLOW;
  /* Never cast/call a guest VA as a Wasm indirect function pointer! */
  if (gen->finalizer.data != 0u) return -KWFEX_GVA_ST_CALLBACK_BOUNDARY;
  return KWFEX_GVA_ST_OK;
}

/* (c) FT_New_Memory_Face-style caller-retained Linux-MM buffer reference (no dual copy). */
struct __attribute__((packed)) kwfex_tg_retained_buf_lp64 {
  guest_layout<const uint8_t *> base;
  uint64_t size;
  uint64_t epoch;
};
static_assert(sizeof(kwfex_tg_retained_buf_lp64) == 24u, "retained_buf LP64 == 24");
static_assert(offsetof(kwfex_tg_retained_buf_lp64, size) == 8u, "size @ 8");
static_assert(offsetof(kwfex_tg_retained_buf_lp64, epoch) == 16u, "epoch @ 16");

/* Metadata validation is separate so a caller can authorize its outputs
 * before touching a potentially large retained input span. */
static inline int32_t kwfex_tg_check_retained_buf(
    const kwfex_tg_retained_buf_lp64 *ref, uint64_t live_epoch) {
  if (!ref || ref->epoch != live_epoch || ref->size == 0u) return -KWFEX_GVA_ST_UNMAPPED;
  return KWFEX_GVA_ST_OK;
}

static inline int32_t kwfex_tg_validate_retained_buf(
    const kwfex_tg_retained_buf_lp64 *ref, uint64_t live_epoch) {
  const int32_t rc = kwfex_tg_check_retained_buf(ref, live_epoch);
  if (rc != 0) return rc;
  return kwfex_raw_preflight_read_span(ref->base.data, ref->size);
}

#endif /* __cplusplus */
#endif /* KWFEX_FEX_THUNKGEN_GUESTVA_BRIDGE_H */
