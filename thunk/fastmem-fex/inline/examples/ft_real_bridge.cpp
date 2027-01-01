/* SPDX-License-Identifier: MIT
 *
 * Real Upstream FreeType 2.13.3 (FTL, zero GPL) <-> Z3 #115 GuestVA Bridge.
 * Directly #includes gen_freetype_core.hpp emitted by gen_fex_thunkgen_bridge.mjs
 * (manifests/freetype_core.json), proving REAL upstream FreeType executes on
 * BOTH wasm32 (lowered via emitGuestVAVariants, imports=12) AND wasm64 LP64!
 *
 * Hybrid-MM contract (NO-PRIVATE-POINTER-ESCAPE):
 *   - Internal FreeType C state (FT_Library, FT_FaceRec, TT driver/interp)
 *     lives in Wasm-private mem0 via hooked FT_Memory (opaque (gen<<32)|(slot+1)
 *     handles returned to x86, NEVER raw mem0 pointers!).
 *   - Public shared graph (FT_Face LP64 -> FT_GlyphSlot LP64 w/ exact
 *     FT_Glyph_Metrics -> FT_Outline LP64 + points[]/tags[]/contours[] +
 *     family_name C string) is allocated strictly inside Linux-MM GuestVA via
 *     lmm_alloc() using 64-bit LP64 guest_layout<T*> pointers!
 *   - Caller's TrueType font buffer is validated against live epoch + TLB
 *     via generated kwfex_tg_validate_FT_New_Memory_Face() before reading.
 */
#include <stddef.h>
#include <stdint.h>

#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_SYSTEM_H
#include FT_MODULE_H

#include "gen_freetype_core.hpp"

extern "C" {
  void *kwfex_ft_priv_alloc(size_t size);
  void *kwfex_ft_priv_realloc(void *ptr, size_t new_size);
  void  kwfex_ft_priv_free(void *ptr);
  uint32_t kwfex_ft_priv_alloc_count(void);
  uint32_t kwfex_ft_priv_free_count(void);
  uint32_t kwfex_ft_priv_bytes_live(void);
}

static void *bridge_ft_alloc(FT_Memory mem, long size) {
  (void)mem;
  return size > 0 ? kwfex_ft_priv_alloc(static_cast<size_t>(size)) : nullptr;
}
static void bridge_ft_free(FT_Memory mem, void *block) {
  (void)mem;
  kwfex_ft_priv_free(block);
}
static void *bridge_ft_realloc(FT_Memory mem, long cur_size, long new_size, void *block) {
  (void)mem; (void)cur_size;
  return kwfex_ft_priv_realloc(block, new_size > 0 ? static_cast<size_t>(new_size) : 0u);
}

/* Fixed LP64 Linux-MM shared ABI structs (identical on wasm32, wasm64, x86-64). */
struct __attribute__((packed)) ft_real_metrics_lp64 {
  int64_t width;        /* @0 */
  int64_t height;       /* @8 */
  int64_t horiBearingX; /* @16 */
  int64_t horiBearingY; /* @24 */
  int64_t horiAdvance;  /* @32 */
  int64_t vertBearingX; /* @40 */
  int64_t vertBearingY; /* @48 */
  int64_t vertAdvance;  /* @56 */
};
static_assert(sizeof(ft_real_metrics_lp64) == 64u, "ft_real_metrics_lp64 == 64");

struct __attribute__((packed)) ft_real_outline_lp64 {
  int16_t n_contours;              /* @0 */
  int16_t n_points;                /* @2 */
  int32_t flags;                   /* @4 */
  guest_layout<void *> points;     /* @8 */
  guest_layout<uint8_t *> tags;    /* @16 */
  guest_layout<int16_t *> contours;/* @24 */
};
static_assert(sizeof(ft_real_outline_lp64) == 32u, "ft_real_outline_lp64 == 32");

struct __attribute__((packed)) ft_real_slot_lp64 {
  ft_real_metrics_lp64 metrics;   /* @0..63 */
  int64_t advance_x;              /* @64 */
  int64_t advance_y;              /* @72 */
  guest_layout<void *> outline;   /* @80 */
};
static_assert(sizeof(ft_real_slot_lp64) == 88u, "ft_real_slot_lp64 == 88");

struct ft_priv_face_wrap_t {
  FT_Face face;
  uint64_t face_va;
};

#define KWFEX_FT_MAX_FONT_BYTES (1024u * 1024u)
static uint8_t g_font_buf[KWFEX_FT_MAX_FONT_BYTES] __attribute__((aligned(16)));
static struct FT_MemoryRec_ g_ft_mem;
static kwfex_tg_handle_table_t g_ft_handles;
static uint32_t g_init_done = 0u;
static FT_Library g_ft_lib = nullptr;
static ft_priv_face_wrap_t g_ft_face_wrap;
static uint32_t g_lmm_top = 0u;

static inline void ensure_init(void) {
  if (!g_init_done) {
    kwfex_tg_handle_table_init(&g_ft_handles);
    g_ft_mem.user = nullptr;
    g_ft_mem.alloc = bridge_ft_alloc;
    g_ft_mem.free = bridge_ft_free;
    g_ft_mem.realloc = bridge_ft_realloc;
    g_ft_face_wrap.face = nullptr;
    g_ft_face_wrap.face_va = 0u;
    g_init_done = 1u;
  }
}

static inline uint64_t lmm_alloc(uint64_t arena_va, uint32_t arena_cap, uint32_t bytes) {
  const uint32_t aligned = (bytes + 15u) & ~15u;
  if (aligned < bytes || aligned > arena_cap - g_lmm_top) return 0u;
  const uint64_t ptr = arena_va + static_cast<uint64_t>(g_lmm_top);
  g_lmm_top += aligned;
  return ptr;
}

extern "C" uint32_t m2r_ptr_size(void) { return static_cast<uint32_t>(sizeof(void *)); }
extern "C" uint32_t m2r_long_size(void) { return static_cast<uint32_t>(sizeof(long)); }
extern "C" uint32_t m2r_priv_alloc_count(void) { return kwfex_ft_priv_alloc_count(); }
extern "C" uint32_t m2r_priv_free_count(void) { return kwfex_ft_priv_free_count(); }
extern "C" uint32_t m2r_priv_bytes_live(void) { return kwfex_ft_priv_bytes_live(); }
extern "C" uint32_t m2r_lmm_arena_used(void) { return g_lmm_top; }

extern "C" int32_t m2r_init_library(uint64_t out_lib_handle_va) {
  ensure_init();
  if (!g_ft_lib) {
    if (FT_New_Library(&g_ft_mem, &g_ft_lib) != 0) return -20;
    FT_Add_Default_Modules(g_ft_lib);
  }
  const uint64_t h = kwfex_tg_handle_alloc(&g_ft_handles, g_ft_lib, 1u);
  if (h == 0u) return -KWFEX_GVA_ST_OVERFLOW;
  if (h == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(g_ft_lib))) return -11;
  g_lmm_top = 0u;
  return kwfex_tg_write_u64_checked(out_lib_handle_va, h);
}

extern "C" int32_t m2r_new_memory_face(
    uint64_t packed_args_va, uint64_t live_epoch,
    uint64_t lmm_arena_va, uint32_t lmm_arena_cap,
    uint64_t out_face_handle_va, uint64_t out_face_va_slot) {
  ensure_init();
  kwfex_tg_args_FT_New_Memory_Face_lp64 args;
  kwfex_ft_face_min_lp64 caller_face;
  /* Generated validator prologue from gen_freetype_core.hpp! */
  int32_t rc = kwfex_tg_validate_FT_New_Memory_Face(
      packed_args_va, &args, &g_ft_handles, live_epoch, &caller_face, nullptr);
  if (rc != 0) return rc;

  FT_Library lib = static_cast<FT_Library>(
      kwfex_tg_handle_resolve(&g_ft_handles, args.lib_handle, 1u));
  if (!lib) return -KWFEX_GVA_ST_PROT;

  kwfex_tg_retained_buf_lp64 rb;
  if ((rc = kwfex_tg_read_struct_checked(args.retained_font.data, &rb, sizeof(rb))) != 0) return rc;
  if (rb.size == 0u || rb.size > KWFEX_FT_MAX_FONT_BYTES) return -KWFEX_GVA_ST_OVERFLOW;

  /* Read real TrueType font bytes from Linux-MM GuestVA via validated page-slices. */
  if ((rc = kwfex_tg_read_struct_checked(
          rb.base.data, g_font_buf, static_cast<int32_t>(rb.size))) != 0) {
    return rc;
  }

  FT_Face face = nullptr;
  const FT_Error ferr = FT_New_Memory_Face(
      lib, g_font_buf, static_cast<FT_Long>(rb.size), 0, &face);
  if (ferr != 0 || !face) return -30 - static_cast<int32_t>(ferr);

  if ((rc = kwfex_raw_preflight_write_span(lmm_arena_va, lmm_arena_cap)) != 0) {
    FT_Done_Face(face);
    return rc;
  }
  const uint64_t face_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, sizeof(kwfex_ft_face_min_lp64));
  const uint64_t name_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, 128u);
  if (!face_va || !name_va) { FT_Done_Face(face); return -KWFEX_GVA_ST_OVERFLOW; }

  guest_layout<const char *> pub_name;
  pub_name.data = 0u;
  const char *fam = face->family_name ? face->family_name : "";
  if ((rc = kwfex_tg_publish_cstr_checked(name_va, 128u, fam, &pub_name)) < 0) {
    FT_Done_Face(face);
    return rc;
  }

  kwfex_ft_face_min_lp64 out_face;
  out_face.num_glyphs = static_cast<uint64_t>(face->num_glyphs);
  out_face.glyph_slot.data = 0u;
  out_face.family_name = pub_name;
  if ((rc = kwfex_tg_write_struct_checked(face_va, &out_face, sizeof(out_face))) != 0) {
    FT_Done_Face(face);
    return rc;
  }

  g_ft_face_wrap.face = face;
  g_ft_face_wrap.face_va = face_va;
  const uint64_t fh = kwfex_tg_handle_alloc(&g_ft_handles, &g_ft_face_wrap, 2u);
  if (fh == 0u) { FT_Done_Face(face); return -KWFEX_GVA_ST_OVERFLOW; }
  if (fh == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&g_ft_face_wrap))) return -11;

  if ((rc = kwfex_tg_write_u64_checked(out_face_handle_va, fh)) != 0) return rc;
  if ((rc = kwfex_tg_write_u64_checked(out_face_va_slot, face_va)) != 0) return rc;
  return KWFEX_GVA_ST_OK;
}

extern "C" int32_t m2r_load_char_publish(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_code,
    uint64_t lmm_arena_va, uint32_t lmm_arena_cap, uint64_t out_slot_va_slot) {
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;

  FT_Error ferr = FT_Set_Pixel_Sizes(fw->face, 0u, pixel_size);
  if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
  ferr = FT_Load_Char(fw->face, static_cast<FT_ULong>(char_code), FT_LOAD_NO_BITMAP);
  if (ferr != 0) return -50 - static_cast<int32_t>(ferr);

  const FT_GlyphSlot s = fw->face->glyph;
  const FT_Outline *ol = &s->outline;
  const uint32_t n_pts = ol->n_points > 0 ? static_cast<uint32_t>(ol->n_points) : 0u;
  const uint32_t n_cnt = ol->n_contours > 0 ? static_cast<uint32_t>(ol->n_contours) : 0u;

  const uint64_t slot_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, sizeof(ft_real_slot_lp64));
  const uint64_t ol_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, sizeof(ft_real_outline_lp64));
  const uint64_t pts_va = n_pts ? lmm_alloc(lmm_arena_va, lmm_arena_cap, n_pts * 16u) : 0u;
  const uint64_t tags_va = n_pts ? lmm_alloc(lmm_arena_va, lmm_arena_cap, n_pts) : 0u;
  const uint64_t cnts_va = n_cnt ? lmm_alloc(lmm_arena_va, lmm_arena_cap, n_cnt * 2u) : 0u;
  if (!slot_va || !ol_va || (n_pts && (!pts_va || !tags_va)) || (n_cnt && !cnts_va)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }

  int32_t rc = 0;
  for (uint32_t i = 0u; i < n_pts; ++i) {
    struct __attribute__((packed)) { int64_t x; int64_t y; } pt;
    pt.x = static_cast<int64_t>(ol->points[i].x);
    pt.y = static_cast<int64_t>(ol->points[i].y);
    if ((rc = kwfex_tg_write_struct_checked(pts_va + static_cast<uint64_t>(i) * 16u, &pt, 16)) != 0) {
      return rc;
    }
  }
  if (n_pts) {
    if ((rc = kwfex_tg_write_struct_checked(tags_va, ol->tags, static_cast<int32_t>(n_pts))) != 0) {
      return rc;
    }
  }
  for (uint32_t i = 0u; i < n_cnt; ++i) {
    const int16_t cv = static_cast<int16_t>(ol->contours[i]);
    if ((rc = kwfex_tg_write_struct_checked(cnts_va + static_cast<uint64_t>(i) * 2u, &cv, 2)) != 0) {
      return rc;
    }
  }

  ft_real_outline_lp64 pub_ol;
  pub_ol.n_contours = static_cast<int16_t>(ol->n_contours);
  pub_ol.n_points = static_cast<int16_t>(ol->n_points);
  pub_ol.flags = static_cast<int32_t>(ol->flags);
  pub_ol.points.data = pts_va;
  pub_ol.tags.data = tags_va;
  pub_ol.contours.data = cnts_va;
  if ((rc = kwfex_tg_write_struct_checked(ol_va, &pub_ol, sizeof(pub_ol))) != 0) return rc;

  ft_real_slot_lp64 pub_slot;
  pub_slot.metrics.width = static_cast<int64_t>(s->metrics.width);
  pub_slot.metrics.height = static_cast<int64_t>(s->metrics.height);
  pub_slot.metrics.horiBearingX = static_cast<int64_t>(s->metrics.horiBearingX);
  pub_slot.metrics.horiBearingY = static_cast<int64_t>(s->metrics.horiBearingY);
  pub_slot.metrics.horiAdvance = static_cast<int64_t>(s->metrics.horiAdvance);
  pub_slot.metrics.vertBearingX = static_cast<int64_t>(s->metrics.vertBearingX);
  pub_slot.metrics.vertBearingY = static_cast<int64_t>(s->metrics.vertBearingY);
  pub_slot.metrics.vertAdvance = static_cast<int64_t>(s->metrics.vertAdvance);
  pub_slot.advance_x = static_cast<int64_t>(s->advance.x);
  pub_slot.advance_y = static_cast<int64_t>(s->advance.y);
  pub_slot.outline.data = ol_va;
  if ((rc = kwfex_tg_write_struct_checked(slot_va, &pub_slot, sizeof(pub_slot))) != 0) return rc;

  /* Update FT_Face.glyph_slot LP64 GuestVA pointer in Linux-MM! */
  if ((rc = kwfex_tg_write_u64_checked(fw->face_va + 8u, slot_va)) != 0) return rc;
  return kwfex_tg_write_u64_checked(out_slot_va_slot, slot_va);
}

extern "C" int32_t m2r_get_family_name_gen(uint64_t face_handle, uint64_t packed_args_va) {
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  kwfex_tg_args_FT_Get_Family_Name_lp64 args;
  return kwfex_tg_validate_FT_Get_Family_Name(
      packed_args_va, &args, &g_ft_handles, fw->face->family_name ? fw->face->family_name : "");
}

extern "C" int32_t m2r_done_face(uint64_t face_handle) {
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  uint8_t zeros[sizeof(kwfex_ft_face_min_lp64)];
  volatile uint8_t *vz = zeros;
  for (uint32_t i = 0u; i < sizeof(zeros); ++i) vz[i] = 0u;
  const int32_t wrc = kwfex_tg_write_struct_checked(fw->face_va, zeros, sizeof(zeros));
  if (wrc != 0) return wrc;
  FT_Done_Face(fw->face);
  fw->face = nullptr;
  fw->face_va = 0u;
  g_lmm_top = 0u;
  return kwfex_tg_handle_free(&g_ft_handles, face_handle, 2u);
}
