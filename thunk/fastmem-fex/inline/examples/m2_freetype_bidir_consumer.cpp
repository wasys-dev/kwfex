/* SPDX-License-Identifier: MIT
 *
 * Executable M2 FreeType Bidirectional Shared-Object Prototype (Z3 #115).
 * Directly #includes gen_freetype_core.hpp emitted by gen_fex_thunkgen_bridge.mjs
 * (manifest: manifests/freetype_core.json), proving generated wrappers execute
 * end-to-end under BOTH wasm32 AND wasm64 LP64!
 *
 * Memory domains:
 *   - Opaque FT_Library / FT_Face internal state -> Wasm-private mem0 (handle table).
 *   - Public FT_Face -> FT_GlyphSlot -> FT_Outline graph + published .rodata
 *     family_name -> Linux-MM GuestVA (ZERO mem0 pointer escape!).
 *   - FT_New_Memory_Face retained font buffer -> caller-owned Linux-MM GuestVA
 *     validated against live epoch + TLB (ZERO dual copy!).
 *   - FT_Generic.finalizer -> -9 (KWFEX_GVA_ST_CALLBACK_BOUNDARY) reverse cb guard.
 */
#include <stddef.h>
#include <stdint.h>

#include "gen_freetype_core.hpp"

struct ft_priv_lib_t {
  uint32_t magic;
  uint32_t faces_open;
};
struct ft_priv_face_t {
  uint32_t magic;
  uint64_t face_va;
  uint64_t retained_base;
  uint64_t retained_size;
  uint64_t retained_epoch;
};

struct __attribute__((packed)) ft_slot_bidir_lp64 {
  guest_layout<void *> outline_ptr; /* @0 */
  int64_t advance_x;                /* @8 (x86-writable shared field!) */
  uint32_t render_count;            /* @16 */
  uint32_t pad;                     /* @20 */
};
static_assert(sizeof(ft_slot_bidir_lp64) == 24u, "ft_slot_bidir_lp64 == 24");

struct __attribute__((packed)) ft_outline_bidir_lp64 {
  int16_t n_contours;               /* @0 */
  int16_t n_points;                 /* @2 */
  uint32_t pad0;                    /* @4 */
  guest_layout<void *> points;      /* @8 */
  guest_layout<uint8_t *> tags;     /* @16 */
  guest_layout<uint16_t *> contours;/* @24 */
  int32_t flags;                    /* @32 */
  uint32_t pad1;                    /* @36 */
};
static_assert(sizeof(ft_outline_bidir_lp64) == 40u, "ft_outline_bidir_lp64 == 40");

static kwfex_tg_handle_table_t g_ft_handles;
static uint32_t g_ft_handles_init = 0u;
static ft_priv_lib_t g_ft_lib;
static ft_priv_face_t g_ft_face;
static uint32_t g_lmm_arena_top = 0u;

static inline void ensure_init(void) {
  if (!g_ft_handles_init) {
    kwfex_tg_handle_table_init(&g_ft_handles);
    g_ft_lib.magic = 0x46544c42u;
    g_ft_lib.faces_open = 0u;
    g_ft_face.magic = 0u;
    g_ft_handles_init = 1u;
  }
}

static inline uint64_t lmm_alloc(uint64_t arena_va, uint32_t arena_cap, uint32_t bytes) {
  const uint32_t aligned = (bytes + 15u) & ~15u;
  if (aligned < bytes || aligned > arena_cap - g_lmm_arena_top) return 0u;
  const uint64_t ptr = arena_va + static_cast<uint64_t>(g_lmm_arena_top);
  g_lmm_arena_top += aligned;
  return ptr;
}

extern "C" uint32_t m2_ft_ptr_size(void) {
  return static_cast<uint32_t>(sizeof(void *));
}

extern "C" uint32_t m2_ft_long_size(void) {
  return static_cast<uint32_t>(sizeof(long));
}

extern "C" int32_t m2_ft_init_library(uint64_t out_handle_va) {
  ensure_init();
  const uint64_t h = kwfex_tg_handle_alloc(&g_ft_handles, &g_ft_lib, 1u);
  if (h == 0u) return -KWFEX_GVA_ST_OVERFLOW;
  /* Enforce NO-PRIVATE-POINTER-ESCAPE: opaque handle != raw mem0 pointer! */
  if (h == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&g_ft_lib))) return -11;
  g_lmm_arena_top = 0u;
  return kwfex_tg_write_u64_checked(out_handle_va, h);
}

extern "C" int32_t m2_ft_new_memory_face_bidir(
    uint64_t packed_args_va, uint64_t live_epoch,
    uint64_t lmm_arena_va, uint32_t lmm_arena_cap,
    uint64_t out_face_handle_va, uint64_t out_face_va_slot) {
  ensure_init();
  kwfex_tg_args_FT_New_Memory_Face_lp64 args;
  kwfex_ft_face_min_lp64 caller_face;
  /* Execute the GENERATED validator prologue from gen_freetype_core.hpp! */
  int32_t rc = kwfex_tg_validate_FT_New_Memory_Face(
      packed_args_va, &args, &g_ft_handles, live_epoch, &caller_face, nullptr);
  if (rc != 0) return rc;

  /* Read retained font buffer metadata (no dual copy!). */
  kwfex_tg_retained_buf_lp64 rb;
  if ((rc = kwfex_tg_read_struct_checked(args.retained_font.data, &rb, sizeof(rb))) != 0) return rc;

  /* Pre-validate Linux-MM arena + output slots BEFORE mutating any state! */
  if ((rc = kwfex_raw_preflight_write_span(lmm_arena_va, lmm_arena_cap)) != 0) return rc;
  if ((rc = kwfex_raw_preflight_write_span(out_face_handle_va, 8u)) != 0) return rc;
  if ((rc = kwfex_raw_preflight_write_span(out_face_va_slot, 8u)) != 0) return rc;

  /* Allocate FT_Face -> FT_GlyphSlot -> FT_Outline + points/tags/contours + family_name
   * strictly inside Linux-MM via FT_Memory-style bump arena (ZERO mem0 pointers!). */
  const uint64_t face_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, 24u);
  const uint64_t slot_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, 24u);
  const uint64_t ol_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, 40u);
  const uint64_t pts_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, 64u);
  const uint64_t tags_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, 4u);
  const uint64_t cnts_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, 4u);
  const uint64_t name_va = lmm_alloc(lmm_arena_va, lmm_arena_cap, 32u);
  if (!face_va || !slot_va || !ol_va || !pts_va || !tags_va || !cnts_va || !name_va) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }

  guest_layout<const char *> pub_name;
  pub_name.data = 0u;
  if ((rc = kwfex_tg_publish_cstr_checked(name_va, 32u, "FreeType-MIT-Bidir", &pub_name)) < 0) {
    return rc;
  }

  const uint8_t tags[4] = {1u, 0u, 1u, 2u};
  const uint8_t cnts[4] = {1u, 0u, 3u, 0u};
  uint8_t pts[64];
  volatile uint8_t *vpts = pts;
  for (uint32_t i = 0u; i < 64u; ++i) vpts[i] = 0u;
  for (uint32_t i = 0u; i < 4u; ++i) {
    pts[i * 16u] = static_cast<uint8_t>(10u + i * 5u);
    pts[i * 16u + 8u] = static_cast<uint8_t>(20u + i * 7u);
  }
  if ((rc = kwfex_tg_write_struct_checked(pts_va, pts, 64)) != 0) return rc;
  if ((rc = kwfex_tg_write_struct_checked(tags_va, tags, 4)) != 0) return rc;
  if ((rc = kwfex_tg_write_struct_checked(cnts_va, cnts, 4)) != 0) return rc;

  ft_outline_bidir_lp64 ol;
  ol.n_contours = 2; ol.n_points = 4; ol.pad0 = 0u;
  ol.points.data = pts_va; ol.tags.data = tags_va; ol.contours.data = cnts_va;
  ol.flags = 0x1; ol.pad1 = 0u;
  if ((rc = kwfex_tg_write_struct_checked(ol_va, &ol, sizeof(ol))) != 0) return rc;

  ft_slot_bidir_lp64 slot;
  slot.outline_ptr.data = ol_va; slot.advance_x = 128; slot.render_count = 1u; slot.pad = 0u;
  if ((rc = kwfex_tg_write_struct_checked(slot_va, &slot, sizeof(slot))) != 0) return rc;

  kwfex_ft_face_min_lp64 face;
  face.num_glyphs = 256u; face.glyph_slot.data = slot_va; face.family_name = pub_name;
  if ((rc = kwfex_tg_write_struct_checked(face_va, &face, sizeof(face))) != 0) return rc;

  g_ft_face.magic = 0x46544643u;
  g_ft_face.face_va = face_va;
  g_ft_face.retained_base = rb.base.data;
  g_ft_face.retained_size = rb.size;
  g_ft_face.retained_epoch = rb.epoch;
  const uint64_t fh = kwfex_tg_handle_alloc(&g_ft_handles, &g_ft_face, 2u);
  if (fh == 0u) return -KWFEX_GVA_ST_OVERFLOW;
  if (fh == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&g_ft_face))) return -11;
  g_ft_lib.faces_open++;

  if ((rc = kwfex_tg_write_u64_checked(out_face_handle_va, fh)) != 0) return rc;
  if ((rc = kwfex_tg_write_u64_checked(out_face_va_slot, face_va)) != 0) return rc;
  return KWFEX_GVA_ST_OK;
}

extern "C" int32_t m2_ft_get_family_name_gen(uint64_t packed_args_va) {
  ensure_init();
  kwfex_tg_args_FT_Get_Family_Name_lp64 args;
  /* Execute the GENERATED validator prologue publishing .rodata into Linux MM! */
  return kwfex_tg_validate_FT_Get_Family_Name(
      packed_args_va, &args, &g_ft_handles, "FreeType-MIT-Gen");
}

extern "C" int32_t m2_ft_observe_x86_mutation(
    uint64_t face_handle, uint64_t out_adv_va) {
  ensure_init();
  ft_priv_face_t *pf = static_cast<ft_priv_face_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!pf) return -KWFEX_GVA_ST_PROT;
  kwfex_ft_face_min_lp64 face;
  ft_slot_bidir_lp64 slot;
  int32_t rc;
  if ((rc = kwfex_tg_read_struct_checked(pf->face_va, &face, sizeof(face))) != 0) return rc;
  if ((rc = kwfex_tg_read_struct_checked(face.glyph_slot.data, &slot, sizeof(slot))) != 0) return rc;
  return kwfex_tg_write_u64_checked(out_adv_va, static_cast<uint64_t>(slot.advance_x));
}

extern "C" int32_t m2_ft_done_face_bidir(uint64_t face_handle) {
  ensure_init();
  ft_priv_face_t *pf = static_cast<ft_priv_face_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!pf) return -KWFEX_GVA_ST_PROT;
  /* Clear shared Linux-MM face header before releasing opaque handle! */
  uint8_t zeros[24];
  volatile uint8_t *vzeros = zeros;
  for (uint32_t i = 0u; i < 24u; ++i) vzeros[i] = 0u;
  const int32_t wrc = kwfex_tg_write_struct_checked(pf->face_va, zeros, 24);
  if (wrc != 0) return wrc;
  pf->magic = 0u;
  pf->face_va = 0u;
  g_lmm_arena_top = 0u;
  if (g_ft_lib.faces_open > 0u) g_ft_lib.faces_open--;
  return kwfex_tg_handle_free(&g_ft_handles, face_handle, 2u);
}
