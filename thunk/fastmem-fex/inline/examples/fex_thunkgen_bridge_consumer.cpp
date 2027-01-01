/* SPDX-License-Identifier: MIT
 *
 * Freestanding C++20 reference consumer exercising fex_thunkgen_guestva_bridge.h:
 *   - Pattern A (1D buffer library, e.g. zlib/libpng):
 *       Unmodified FEX thunkgen-style LP64 packed-args struct in Linux MM
 *       carrying guest_layout<T*> pointers; transforms 64 KiB src -> dst
 *       directly in-place via FastMem (zero staging buffer copy), using a
 *       resettable Wasm-private mem0 arena ONLY for a 256-byte scratch table.
 *   - Pattern B (Shared Linux-MM structs w/ nested GuestVA pointers, e.g.
 *       FreeType FT_Face->glyph->bitmap.buffer + Wine dib_info->bits):
 *       Walks LP64 nested GuestVA pointers directly, validates strict packed
 *       positive-stride coalescing + physical disjointness BEFORE any write,
 *       blits glyph -> dib in-place via FastMem, and updates render_count and
 *       written_pixels directly in Linux MM (zero dual-copy sync, zero mem0
 *       pointer escape!).
 */
#include <stddef.h>
#include <stdint.h>

#include "../fex_thunkgen_guestva_bridge.h"

/* Wasm-private scratch arena (strictly in mem0 — NEVER escaped to GuestVA!). */
static _Alignas(16) uint8_t g_tg_priv_arena_mem[1024];

/* Pattern A packed-args struct matching unmodified thunkgen_host_<lib>.inl LP64 layout. */
struct __attribute__((packed)) fex_tg_buf_args_lp64 {
  guest_layout<uint8_t *> dst;
  guest_layout<const uint8_t *> src;
  uint64_t len;
  uint32_t key;
  uint32_t pad;
};
static_assert(sizeof(fex_tg_buf_args_lp64) == 32u, "buf_args LP64 == 32");
static_assert(offsetof(fex_tg_buf_args_lp64, dst) == 0u, "dst @ 0");
static_assert(offsetof(fex_tg_buf_args_lp64, src) == 8u, "src @ 8");
static_assert(offsetof(fex_tg_buf_args_lp64, len) == 16u, "len @ 16");
static_assert(offsetof(fex_tg_buf_args_lp64, key) == 24u, "key @ 24");

/* Pattern B LP64 structs mirroring FreeType FT_Face/FT_GlyphSlot/FT_Bitmap + Wine dib_info. */
struct __attribute__((packed)) fex_tg_ft_bitmap_lp64 {
  uint32_t width;
  uint32_t rows;
  int32_t pitch;
  uint32_t pad;
  guest_layout<const uint8_t *> buffer;
};
static_assert(sizeof(fex_tg_ft_bitmap_lp64) == 24u, "ft_bitmap LP64 == 24");
static_assert(offsetof(fex_tg_ft_bitmap_lp64, buffer) == 16u, "buffer @ 16");

struct __attribute__((packed)) fex_tg_ft_glyph_slot_lp64 {
  guest_layout<fex_tg_ft_bitmap_lp64 *> bitmap_ptr;
  int64_t advance_x;
  uint32_t render_count;
  uint32_t pad;
};
static_assert(sizeof(fex_tg_ft_glyph_slot_lp64) == 24u, "ft_glyph_slot LP64 == 24");
static_assert(offsetof(fex_tg_ft_glyph_slot_lp64, render_count) == 16u, "render_count @ 16");

struct __attribute__((packed)) fex_tg_ft_face_lp64 {
  uint64_t num_glyphs;
  guest_layout<fex_tg_ft_glyph_slot_lp64 *> glyph_slot_ptr;
};
static_assert(sizeof(fex_tg_ft_face_lp64) == 16u, "ft_face LP64 == 16");
static_assert(offsetof(fex_tg_ft_face_lp64, glyph_slot_ptr) == 8u, "glyph_slot_ptr @ 8");

struct __attribute__((packed)) fex_tg_dib_info_lp64 {
  uint32_t width;
  uint32_t height;
  int32_t stride;
  uint32_t pad;
  guest_layout<uint8_t *> bits;
  uint64_t written_pixels;
};
static_assert(sizeof(fex_tg_dib_info_lp64) == 32u, "dib_info LP64 == 32");
static_assert(offsetof(fex_tg_dib_info_lp64, bits) == 16u, "bits @ 16");
static_assert(offsetof(fex_tg_dib_info_lp64, written_pixels) == 24u, "written_pixels @ 24");

extern "C" int32_t fex_tg_pattern_a_buf_xor_copy(uint64_t packed_args_va) {
  fex_tg_buf_args_lp64 args;
  const int32_t r_rc = kwfex_tg_read_struct_checked(
      packed_args_va, &args, static_cast<int32_t>(sizeof(args)));
  if (r_rc != 0) return r_rc;
  if (args.len > 65536u || (args.len & 3u) != 0u) return -KWFEX_GVA_ST_OVERFLOW;

  /* Strict RW authorization + physical backing-offset disjointness (no latch on -7). */
  const int32_t v_rc = kwfex_tg_validate_rw(args.dst, args.len, args.src, args.len);
  if (v_rc != 0) return v_rc;

  /* Wasm-private mem0 scratch table (never escaped to Linux MM!). */
  kwfex_tg_arena_t arena;
  arena.base = g_tg_priv_arena_mem;
  arena.cap = static_cast<uint32_t>(sizeof(g_tg_priv_arena_mem));
  kwfex_tg_arena_reset(&arena);
  uint32_t *lut = static_cast<uint32_t *>(kwfex_tg_arena_alloc_priv(&arena, 256u));
  if (!lut) return -KWFEX_GVA_ST_OVERFLOW;
  for (uint32_t i = 0u; i < 64u; ++i) {
    lut[i] = args.key ^ (i * 0x01010101u);
  }

  /* Zero-copy in-place GuestVA transform via page_slice_rw_span + backing load/store. */
  uint64_t cur_d = args.dst.data;
  uint64_t cur_s = args.src.data;
  int32_t rem = static_cast<int32_t>(args.len);
  int32_t word_idx = 0;
  uint64_t offs[2];
  while (rem > 0) {
    const int32_t n = kwfex_raw_page_slice_rw_span(cur_d, cur_s, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_OVERLAP;
    const uint64_t d_off = offs[0];
    const uint64_t s_off = offs[1];
    for (int32_t i = 0; i < n; i += 4) {
      const uint32_t v = kwfex_back_load_u32(s_off + static_cast<uint64_t>(i));
      kwfex_back_store_u32(d_off + static_cast<uint64_t>(i), v ^ lut[word_idx & 63]);
      word_idx++;
    }
    cur_d += static_cast<uint64_t>(n);
    cur_s += static_cast<uint64_t>(n);
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

extern "C" int32_t fex_tg_pattern_b_shared_glyph_dib_op(
    uint64_t face_va, uint64_t dib_va, uint64_t out_status_va) {
  fex_tg_ft_face_lp64 face;
  fex_tg_ft_glyph_slot_lp64 slot;
  fex_tg_ft_bitmap_lp64 bmp;
  fex_tg_dib_info_lp64 dib;

  int32_t rc;
  if ((rc = kwfex_tg_read_struct_checked(face_va, &face, sizeof(face))) != 0) return rc;
  if ((rc = kwfex_tg_read_struct_checked(face.glyph_slot_ptr.data, &slot, sizeof(slot))) != 0) return rc;
  if ((rc = kwfex_tg_read_struct_checked(slot.bitmap_ptr.data, &bmp, sizeof(bmp))) != 0) return rc;
  if ((rc = kwfex_tg_read_struct_checked(dib_va, &dib, sizeof(dib))) != 0) return rc;

  /* Validate all write targets BEFORE any mutation! */
  const int32_t rb = static_cast<int32_t>(bmp.width);
  const int32_t rows = static_cast<int32_t>(bmp.rows);
  if (rb <= 0 || rows <= 0 || static_cast<uint64_t>(rb) * static_cast<uint64_t>(rows) > 65536u) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (bmp.width > dib.width || bmp.rows > dib.height) return -KWFEX_GVA_ST_OVERFLOW;

  /* Pre-validate metadata output fields (no partial mutation on COW_RO / code_flag!). */
  const uint64_t render_cnt_va = face.glyph_slot_ptr.data + offsetof(fex_tg_ft_glyph_slot_lp64, render_count);
  const uint64_t written_px_va = dib_va + offsetof(fex_tg_dib_info_lp64, written_pixels);
  if ((rc = kwfex_raw_preflight_write_span(render_cnt_va, 4u)) != 0) return rc;
  if ((rc = kwfex_raw_preflight_write_span(written_px_va, 8u)) != 0) return rc;
  if ((rc = kwfex_raw_preflight_write_span(out_status_va, 4u)) != 0) return rc;

  /* Strict packed positive-stride coalescing + physical disjointness validation. */
  const int32_t c_rc = kwfex_tg_validate_rect_coalesce_rw(
      dib.bits, static_cast<int64_t>(dib.stride),
      bmp.buffer, static_cast<int64_t>(bmp.pitch), rb, rows);
  if (c_rc != 0) return c_rc;

  /* Wasm-private mem0 scratch checksum (never escaped to Linux MM!). */
  kwfex_tg_arena_t arena;
  arena.base = g_tg_priv_arena_mem;
  arena.cap = static_cast<uint32_t>(sizeof(g_tg_priv_arena_mem));
  kwfex_tg_arena_reset(&arena);
  uint32_t *hist = static_cast<uint32_t *>(kwfex_tg_arena_alloc_priv(&arena, 256u));
  if (!hist) return -KWFEX_GVA_ST_OVERFLOW;

  /* Direct in-place FastMem blit (zero staging buffer copy!). */
  const int32_t total = rb * rows;
  uint64_t cur_d = dib.bits.data;
  uint64_t cur_s = bmp.buffer.data;
  int32_t rem = total;
  uint64_t offs[2];
  uint32_t sum = 0u;
  while (rem > 0) {
    const int32_t n = kwfex_raw_page_slice_rw_span(cur_d, cur_s, rem, offs);
    if (n <= 0) return -KWFEX_GVA_ST_OVERLAP;
    const uint64_t d_off = offs[0];
    const uint64_t s_off = offs[1];
    for (int32_t i = 0; i < n; ++i) {
      const uint32_t g = kwfex_back_load_u8(s_off + static_cast<uint64_t>(i));
      const uint32_t out_b = (g + 1u) & 0xffu;
      kwfex_back_store_u8(d_off + static_cast<uint64_t>(i), out_b);
      hist[out_b & 63u]++;
      sum += out_b;
    }
    cur_d += static_cast<uint64_t>(n);
    cur_s += static_cast<uint64_t>(n);
    rem -= n;
  }

  /* Update shared Linux-MM struct fields in-place (zero dual-copy sync!). */
  const uint32_t new_rc = slot.render_count + 1u;
  const uint64_t new_wp = dib.written_pixels + static_cast<uint64_t>(total);
  if ((rc = kwfex_tg_write_u32_checked(render_cnt_va, new_rc)) != 0) return rc;
  if ((rc = kwfex_tg_write_u64_checked(written_px_va, new_wp)) != 0) return rc;
  if ((rc = kwfex_tg_write_u32_checked(out_status_va, sum ^ hist[0])) != 0) return rc;
  return KWFEX_GVA_ST_OK;
}

/* ---- Pattern C: Hybrid-MM + FreeType 4-pitfall & opaque-handle contract ---- */
struct __attribute__((packed)) fex_tg_ft_outline_lp64 {
  int16_t n_contours;
  int16_t n_points;
  uint32_t pad0;
  guest_layout<void *> points;    /* FT_Vector_lp64[n_points] (16B each: i64 x, i64 y) */
  guest_layout<uint8_t *> tags;   /* uint8_t[n_points] */
  guest_layout<uint16_t *> contours; /* uint16_t[n_contours] */
  int32_t flags;
  uint32_t pad1;
};
static_assert(sizeof(fex_tg_ft_outline_lp64) == 40u, "ft_outline LP64 == 40");
static_assert(offsetof(fex_tg_ft_outline_lp64, points) == 8u, "points @ 8");
static_assert(offsetof(fex_tg_ft_outline_lp64, tags) == 16u, "tags @ 16");
static_assert(offsetof(fex_tg_ft_outline_lp64, contours) == 24u, "contours @ 24");

static kwfex_tg_handle_table_t g_tg_handles;
static uint32_t g_tg_handles_ready = 0u;
static uint32_t g_tg_opaque_obj = 0x46544f42u; /* "FTOB" private in mem0 */

extern "C" int32_t fex_tg_pattern_c_hybrid_mm_edges(
    uint64_t str_dst_va, uint32_t str_dst_cap,
    uint64_t generic_va, uint64_t retained_va, uint64_t live_epoch,
    uint64_t outline_va, uint64_t out_sum_va, int32_t mode) {
  if (!g_tg_handles_ready) {
    kwfex_tg_handle_table_init(&g_tg_handles);
    g_tg_handles_ready = 1u;
  }
  if (mode == 0) {
    /* Opaque-handle lifecycle: alloc -> resolve -> kind-reject -> free -> UAF-reject -> double-free-reject */
    const uint64_t h = kwfex_tg_handle_alloc(&g_tg_handles, &g_tg_opaque_obj, 7u);
    if (h == 0u) return -10;
    /* Handle must NEVER equal the raw mem0 pointer! */
    if (h == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&g_tg_opaque_obj))) return -11;
    void *p = kwfex_tg_handle_resolve(&g_tg_handles, h, 7u);
    if (p != &g_tg_opaque_obj) return -12;
    if (kwfex_tg_handle_resolve(&g_tg_handles, h, 99u) != nullptr) return -13; /* wrong kind */
    if (kwfex_tg_handle_free(&g_tg_handles, h, 7u) != 0) return -14;
    if (kwfex_tg_handle_resolve(&g_tg_handles, h, 7u) != nullptr) return -15; /* stale/UAF */
    if (kwfex_tg_handle_free(&g_tg_handles, h, 7u) == 0) return -16;           /* double-free */
    return KWFEX_GVA_ST_OK;
  }
  if (mode == 1) {
    /* (a) Publish .rodata C string into caller-owned Linux-MM buffer (never leak mem0 addr!). */
    guest_layout<const char *> pub;
    pub.data = 0u;
    const int32_t n = kwfex_tg_publish_cstr_checked(
        str_dst_va, str_dst_cap, "FreeType-MIT-Test", &pub);
    if (n < 0) return n;
    if (pub.data != str_dst_va) return -17;
    return n;
  }
  if (mode == 2) {
    /* (b) FT_Generic.finalizer-style reverse-callback boundary check. */
    kwfex_tg_generic_cb_lp64 gen;
    const int32_t rc = kwfex_tg_read_struct_checked(generic_va, &gen, sizeof(gen));
    if (rc != 0) return rc;
    return kwfex_tg_check_finalizer_boundary(&gen);
  }
  if (mode == 3) {
    /* (c) FT_New_Memory_Face-style caller-retained Linux-MM buffer reference. */
    kwfex_tg_retained_buf_lp64 ref;
    const int32_t rc = kwfex_tg_read_struct_checked(retained_va, &ref, sizeof(ref));
    if (rc != 0) return rc;
    return kwfex_tg_validate_retained_buf(&ref, live_epoch);
  }
  if (mode == 4) {
    /* (d) Nested FT_Outline pointer graph: points + tags + contours directly in Linux MM. */
    fex_tg_ft_outline_lp64 ol;
    int32_t rc;
    if ((rc = kwfex_tg_read_struct_checked(outline_va, &ol, sizeof(ol))) != 0) return rc;
    if (ol.n_points < 0 || ol.n_contours < 0 || ol.n_points > 256 || ol.n_contours > 64) {
      return -KWFEX_GVA_ST_OVERFLOW;
    }
    const uint64_t pts_bytes = static_cast<uint64_t>(ol.n_points) * 16u;
    const uint64_t tags_bytes = static_cast<uint64_t>(ol.n_points);
    const uint64_t cnt_bytes = static_cast<uint64_t>(ol.n_contours) * 2u;
    if ((rc = kwfex_raw_preflight_write_span(out_sum_va, 4u)) != 0) return rc;
    if (pts_bytes > 0u && (rc = kwfex_raw_preflight_read_span(ol.points.data, pts_bytes)) != 0) return rc;
    if (tags_bytes > 0u && (rc = kwfex_raw_preflight_read_span(ol.tags.data, tags_bytes)) != 0) return rc;
    if (cnt_bytes > 0u && (rc = kwfex_raw_preflight_read_span(ol.contours.data, cnt_bytes)) != 0) return rc;

    uint32_t acc = 0u;
    uint64_t off = 0u;
    if (pts_bytes > 0u) {
      const int32_t n = kwfex_raw_page_slice_read_span(ol.points.data, static_cast<int32_t>(pts_bytes), &off);
      if (n != static_cast<int32_t>(pts_bytes)) return -KWFEX_GVA_ST_UNMAPPED;
      for (int32_t i = 0; i < ol.n_points; ++i) {
        acc += kwfex_back_load_u32(off + static_cast<uint64_t>(i * 16));
        acc += kwfex_back_load_u32(off + static_cast<uint64_t>(i * 16 + 8));
      }
    }
    if (tags_bytes > 0u) {
      const int32_t n = kwfex_raw_page_slice_read_span(ol.tags.data, static_cast<int32_t>(tags_bytes), &off);
      if (n != static_cast<int32_t>(tags_bytes)) return -KWFEX_GVA_ST_UNMAPPED;
      for (int32_t i = 0; i < ol.n_points; ++i) {
        acc += kwfex_back_load_u8(off + static_cast<uint64_t>(i));
      }
    }
    if (cnt_bytes > 0u) {
      const int32_t n = kwfex_raw_page_slice_read_span(ol.contours.data, static_cast<int32_t>(cnt_bytes), &off);
      if (n != static_cast<int32_t>(cnt_bytes)) return -KWFEX_GVA_ST_UNMAPPED;
      for (int32_t i = 0; i < ol.n_contours; ++i) {
        acc += kwfex_back_load_u16(off + static_cast<uint64_t>(i * 2));
      }
    }
    if ((rc = kwfex_tg_write_u32_checked(out_sum_va, acc)) != 0) return rc;
    return KWFEX_GVA_ST_OK;
  }
  return -KWFEX_GVA_ST_OVERFLOW;
}
