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
 *     an aligned GuestVA arena using 64-bit LP64 guest_layout<T*> pointers!
 *   - Caller's TrueType font buffer is validated against live epoch + TLB
 *     via generated kwfex_tg_validate_FT_New_Memory_Face() before reading.
 */
#include <stddef.h>
#include <stdint.h>

#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_ERRORS_H
#include FT_OUTLINE_H
#include FT_SFNT_NAMES_H
#include FT_TRUETYPE_TABLES_H
#include FT_SYSTEM_H
#include FT_MODULE_H
#if defined(__wasm64__)
#include <freetype/internal/ftobjs.h> /* renderer bitmap ownership and preset */
#endif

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


#define KWFEX_FT_MAX_FONT_BYTES (1024u * 1024u)
/* Each live face owns its font snapshot, handle and arena records. */
static constexpr uint32_t KWFEX_FT_MAX_FACES = 8u;
static constexpr uint32_t KWFEX_FT_MAX_ARENAS = 8u;
struct ft_guest_buffer_t { uint64_t va; uint32_t cap; };
struct ft_outline_buffers_t {
  ft_guest_buffer_t points, tags, contours;
};
struct ft_compact_buffers_t {
  ft_guest_buffer_t slot, outline;
  ft_outline_buffers_t data;
};
struct ft_lmm_arena_ctx_t {
  uint64_t base_va;
  uint32_t cap;
  uint32_t top;
  /* Published addresses only; every use is authorized again against the
   * current mapping. The 24-byte NEW_MEMORY_FACE record is separate. */
  uint64_t pub_face_va;
  uint64_t pub_slot_va;
  uint64_t pub_size_va;
  uint64_t pub_fam_va;
  uint64_t pub_sty_va;
  uint64_t pub_charmaps_va;
  uint64_t pub_charmap_records_va;
  uint32_t pub_charmap_count;
  /* Two banks retain the last published image while the next is written.
   * Addresses and capacities are logical only, never physical grants. */
  ft_guest_buffer_t bitmaps[2];
  ft_outline_buffers_t outlines[2];
  /* Compact op3 views have their own banks: the full slot can reference
   * either op3's outline or op5's outline at the same time. */
  ft_compact_buffers_t compact[2];
  uint32_t next_bitmap;
  uint32_t next_outline;
  uint32_t next_compact;
};

/* Keep the exact point and DPI request independently of the private size
 * identity. A rounded ppem alone cannot reconstruct a fractional size. */
struct ft_char_size_request_t {
  int64_t width, height;
  uint32_t hdpi, vdpi, ppem;
  bool active;
};

struct ft_priv_face_wrap_t {
  FT_Face face;
  uint8_t *font_buf; /* FT_New_Memory_Face retains this private allocation. */
  uint32_t font_bytes; /* Size of the retained font snapshot. */
  uint64_t lib_handle; /* The particular library handle that opened this face. */
  bool glyph_started;
  bool empty_view_published;
  uint64_t face_va;
  /* Private FreeType identity only; never a guest address or permission. */
  FT_Size set_size_identity;
  uint32_t set_size_px;
  bool set_size_valid;
  ft_char_size_request_t char_size;
  struct {
    uint64_t arena_va;
    uint32_t arena_cap, pixel_size, char_code;
    FT_Int32 flags;
    bool valid;
    bool rendered;
  } pending;
  /* One use, bound to the private slot and size that produced the public
   * outline. Guest addresses are logical identities, never write grants. */
  struct {
    uint64_t arena_va, face_va, slot_va, generation;
    uint32_t arena_cap, ppem, glyph_index, outline_bank, load_target;
    FT_Short n_points, n_contours;
    FT_Int outline_flags;
    FT_GlyphSlot slot_identity;
    FT_Size size_identity;
    FT_Vector *points_identity;
    decltype(FT_Outline::tags) tags_identity;
    decltype(FT_Outline::contours) contours_identity;
    bool valid;
  } outline;
  ft_lmm_arena_ctx_t arenas[KWFEX_FT_MAX_ARENAS];
};
static ft_priv_face_wrap_t g_ft_faces[KWFEX_FT_MAX_FACES];
/* Guest writes may call into the host. Reject recursive face operations while
 * a publication is in progress, including close and operations on other faces
 * that could race the arena plan. This module is built without Wasm atomics. */
static bool g_face_call_busy;
struct ft_face_call_guard {
  bool acquired;
  ft_face_call_guard() : acquired(!g_face_call_busy) { if (acquired) g_face_call_busy = true; }
  ~ft_face_call_guard() { if (acquired) g_face_call_busy = false; }
};
static uint64_t g_pending_generation;
/* Set_Pixel_Sizes, Load_Char, Render_Glyph, Get_Char_Index, Load_Glyph,
 * Get_Kerning, Set_Char_Size, Set_Transform, Charmap_Page, Change_Charmap,
 * Sfnt_Table, Sfnt_Table_Info, Sfnt_Name, Sfnt_Tables, Outline_Bitmap, Library_Info,
 * WinFNT_Header, Get_Advances, Get_Glyph_Name, Get_Name_Index, GetCharVariantIndex.
 * Keep the first three counters stable for existing consumers. */
static uint32_t g_pub_ft_calls[21];
static inline void forget_size(ft_priv_face_wrap_t *fw) {
  fw->set_size_valid = false;
  fw->set_size_identity = nullptr;
}
static inline bool size_matches(const ft_priv_face_wrap_t *fw, uint32_t px) {
  if (!fw->set_size_valid || !fw->face || !px) return false;
  const FT_Size size = fw->face->size;
  return size && size == fw->set_size_identity && size->face == fw->face &&
      fw->set_size_px == px && size->metrics.x_ppem == px && size->metrics.y_ppem == px;
}
static inline FT_Error pub_set_size(ft_priv_face_wrap_t *fw, uint32_t px, bool force_pixel = false) {
  if (size_matches(fw, px) && (!force_pixel || !fw->char_size.active)) return 0;
  /* A failed or partial size change must never leave the old key valid. */
  forget_size(fw);
  const bool restore_char = !force_pixel && fw->char_size.active && fw->char_size.ppem == px;
  FT_Error error;
  if (restore_char) {
    ++g_pub_ft_calls[6];
    const ft_char_size_request_t &r = fw->char_size;
    error = FT_Set_Char_Size(fw->face, static_cast<FT_F26Dot6>(r.width),
        static_cast<FT_F26Dot6>(r.height), r.hdpi, r.vdpi);
  } else {
    ++g_pub_ft_calls[0];
    error = FT_Set_Pixel_Sizes(fw->face, 0u, px);
    if (!error) fw->char_size = {};
  }
  const FT_Size size = fw->face->size;
  if (!error && px && size && size->face == fw->face &&
      size->metrics.x_ppem == px && size->metrics.y_ppem == px) {
    fw->set_size_identity = size;
    fw->set_size_px = px;
    fw->set_size_valid = true;
  }
  return error;
}
/* A failed publication also forgets the size, even if FreeType had already
 * accepted it. Host callbacks may independently invalidate it during a call. */
struct ft_size_result_guard {
  ft_priv_face_wrap_t *fw;
  ft_char_size_request_t previous_char_size;
  bool success;
  explicit ft_size_result_guard(ft_priv_face_wrap_t *face)
      : fw(face), previous_char_size(face->char_size), success(false) {}
  ~ft_size_result_guard() {
    if (!success) {
      forget_size(fw);
      fw->char_size = previous_char_size;
    }
  }
  void commit() { success = true; }
};
static inline FT_Error pub_load_char(
    ft_priv_face_wrap_t *fw, uint32_t code, FT_Int32 flags = FT_LOAD_NO_BITMAP) {
  fw->outline.valid = false;
  fw->glyph_started = true;
  ++g_pub_ft_calls[1];
  return FT_Load_Char(fw->face, static_cast<FT_ULong>(code), flags);
}
#if defined(__wasm64__)
static inline FT_Error pub_load_glyph(
    ft_priv_face_wrap_t *fw, uint32_t index, FT_Int32 flags = FT_LOAD_NO_BITMAP) {
  fw->outline.valid = false;
  fw->glyph_started = true;
  ++g_pub_ft_calls[4];
  return FT_Load_Glyph(fw->face, static_cast<FT_UInt>(index), flags);
}
#endif
static inline FT_Error pub_render(FT_GlyphSlot slot, FT_Render_Mode mode = FT_RENDER_MODE_NORMAL) {
  ++g_pub_ft_calls[2];
  return FT_Render_Glyph(slot, mode);
}
extern "C" uint32_t m2r_glyph_call_count(uint32_t kind) {
  return kind < 21u ? g_pub_ft_calls[kind] : 0u;
}
/* Call after restoring or rebuilding a forked instance, before dispatching
 * requests. Size identities are private to the old instance as well. A
 * generation change prevents an in-flight publication from recreating a
 * pending glyph after a host callback invalidated it. */
extern "C" void m2r_invalidate_pending_glyphs(void) {
  ++g_pending_generation;
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_FACES; ++i) {
    g_ft_faces[i].pending.valid = false;
    g_ft_faces[i].outline.valid = false;
    forget_size(&g_ft_faces[i]);
  }
}
static uint32_t g_lmm_alloc_count;
static struct FT_MemoryRec_ g_ft_mem;     /* Heap 1: private mem0 (opaque internals) */
static kwfex_tg_handle_table_t g_ft_handles;
static uint32_t g_init_done = 0u;


/* Plan the public allocations without changing the live arena. GuestVAs stay
 * 64-bit even on wasm32; alignment advances the cursor but padding is never
 * written or preflighted. A failed preflight leaves the cursor unchanged. */
struct ft_lmm_plan_t {
  uint64_t base_va;
  uint32_t cap;
  uint32_t top;
  uint32_t allocs;
  ft_lmm_arena_ctx_t *ctx;
};
static inline ft_lmm_plan_t lmm_plan(ft_priv_face_wrap_t *fw, uint64_t base_va, uint32_t cap) {
  if (!base_va || !cap || static_cast<uint64_t>(cap) > UINT64_MAX - base_va) return {};
  ft_lmm_arena_ctx_t *selected = nullptr;
  ft_lmm_arena_ctx_t *empty = nullptr;
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_FACES; ++i) {
    ft_priv_face_wrap_t *owner = &g_ft_faces[i];
    if (owner != fw && !owner->face) continue;
    for (uint32_t j = 0u; j < KWFEX_FT_MAX_ARENAS; ++j) {
      ft_lmm_arena_ctx_t *other = &owner->arenas[j];
      if (!other->cap) {
        if (owner == fw && !empty) empty = other;
        continue;
      }
      if (owner == fw && other->base_va == base_va && other->cap == cap) {
        selected = other;
        continue;
      }
      if (base_va < other->base_va + other->cap && other->base_va < base_va + cap) return {};
    }
  }
  if (!selected) selected = empty;
  if (!selected) return {};
  return {base_va, cap, selected->top, 0u, selected};
}
static inline uint64_t lmm_reserve(ft_lmm_plan_t *plan, uint32_t bytes) {
  const uint64_t aligned = (static_cast<uint64_t>(bytes) + 15u) & ~uint64_t(15u);
  if (!bytes || !plan->base_va || plan->top > plan->cap ||
      static_cast<uint64_t>(plan->cap) > UINT64_MAX - plan->base_va ||
      aligned > plan->cap - plan->top) return 0u;
  const uint64_t va = plan->base_va + plan->top;
  plan->top += static_cast<uint32_t>(aligned);
  plan->allocs++;
  return va;
}
/* Grow geometrically within the bump arena. Old allocations remain in the
 * arena, so total growth per bank is bounded by the largest requested size.
 * The caller commits the returned descriptor only after successful writes. */
static inline uint64_t lmm_buffer(
    ft_lmm_plan_t *plan, ft_guest_buffer_t *buf, uint32_t bytes) {
  if (!bytes) return 0u;
  if (buf->va && buf->cap >= bytes) return buf->va;
  uint64_t cap = buf->cap ? buf->cap : 16u;
  while (cap < bytes) cap *= 2u;
  const uint64_t exact = (static_cast<uint64_t>(bytes) + 15u) & ~uint64_t(15u);
  if (cap > UINT32_MAX || plan->top > plan->cap || cap > plan->cap - plan->top) cap = exact;
  if (cap > UINT32_MAX) return 0u;
  const uint64_t va = lmm_reserve(plan, static_cast<uint32_t>(cap));
  if (va) { buf->va = va; buf->cap = static_cast<uint32_t>(cap); }
  return va;
}
static inline void lmm_commit(const ft_lmm_plan_t *plan) {
  ft_lmm_arena_ctx_t *ctx = plan->ctx;
  ctx->base_va = plan->base_va;
  ctx->cap = plan->cap;
  ctx->top = plan->top;
  g_lmm_alloc_count += plan->allocs;
}
static inline int32_t preflight_output(uint64_t va, uint32_t bytes) {
  return bytes ? kwfex_raw_preflight_write_span(va, bytes) : 0;
}
struct ft_output_span_t { uint64_t va; uint32_t bytes; };
static inline int32_t preflight_outputs(const ft_output_span_t *spans, size_t count) {
  for (size_t i = 0u; i < count; ++i) {
    const int32_t rc = preflight_output(spans[i].va, spans[i].bytes);
    if (rc != 0) return rc;
  }
  return 0;
}
/* All inputs have already been checked for end overflow. */
static inline bool spans_overlap(uint64_t a, uint64_t a_len, uint64_t b, uint64_t b_len) {
  return a < b + b_len && b < a + a_len;
}
static inline bool full_outputs_disjoint(uint64_t arena, uint32_t cap, uint64_t face_out, uint64_t slot_out) {
  if (face_out > UINT64_MAX - 8u || slot_out > UINT64_MAX - 8u ||
      spans_overlap(face_out, 8u, slot_out, 8u) ||
      spans_overlap(face_out, 8u, arena, cap) || spans_overlap(slot_out, 8u, arena, cap)) return false;
  /* Caller-owned result slots must not overwrite another live arena either. */
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_FACES; ++i) {
    for (uint32_t j = 0u; j < KWFEX_FT_MAX_ARENAS; ++j) {
      const ft_lmm_arena_ctx_t *ctx = &g_ft_faces[i].arenas[j];
      if (ctx->cap && (spans_overlap(face_out, 8u, ctx->base_va, ctx->cap) ||
                       spans_overlap(slot_out, 8u, ctx->base_va, ctx->cap))) return false;
    }
  }
  return true;
}
#if defined(__wasm64__)
/* Only the face back pointer and scalar metrics belong to the public size.
 * In particular, never copy FreeType's generic callbacks or internal state. */
static inline int32_t write_pub_size(uint64_t size_va, uint64_t face_va, FT_Face face) {
  FT_SizeRec pub;
  volatile uint8_t *bytes = reinterpret_cast<volatile uint8_t *>(&pub);
  for (size_t i = 0u; i < sizeof(pub); ++i) bytes[i] = 0u;
  pub.face = reinterpret_cast<FT_Face>(static_cast<uintptr_t>(face_va));
  const FT_Size_Metrics *m = &face->size->metrics;
  pub.metrics.x_ppem = m->x_ppem;
  pub.metrics.y_ppem = m->y_ppem;
  pub.metrics.x_scale = m->x_scale;
  pub.metrics.y_scale = m->y_scale;
  pub.metrics.ascender = m->ascender;
  pub.metrics.descender = m->descender;
  pub.metrics.height = m->height;
  pub.metrics.max_advance = m->max_advance;
  return kwfex_tg_write_struct_checked(size_va, &pub, static_cast<int32_t>(sizeof(pub)));
}
#endif
static inline uint32_t cstr_output_bytes(const char *str, uint32_t cap) {
  if (!str) return 0u;
  for (uint32_t i = 0u; i < cap; ++i) {
    if (str[i] == 0) return i + 1u;
  }
  return 0u;
}
static inline int32_t bitmap_output_bytes(const FT_Bitmap *bmp, uint32_t *bytes) {
  const int64_t pitch = bmp->pitch;
  const uint64_t stride = static_cast<uint64_t>(pitch < 0 ? -pitch : pitch);
  const uint64_t n = static_cast<uint64_t>(bmp->rows) * stride;
  if (n > 0x7fffffffu || (n && !bmp->buffer)) return -KWFEX_GVA_ST_OVERFLOW;
  *bytes = static_cast<uint32_t>(n);
  return 0;
}

static inline void ensure_init(void) {
  if (!g_init_done) {
    kwfex_tg_handle_table_init(&g_ft_handles);
    g_ft_mem.user = nullptr;
    g_ft_mem.alloc = bridge_ft_alloc;
    g_ft_mem.free = bridge_ft_free;
    g_ft_mem.realloc = bridge_ft_realloc;
    g_init_done = 1u;
  }
}

extern "C" uint32_t m2r_ptr_size(void) { return static_cast<uint32_t>(sizeof(void *)); }
extern "C" uint32_t m2r_long_size(void) { return static_cast<uint32_t>(sizeof(long)); }
extern "C" uint32_t m2r_priv_alloc_count(void) { return kwfex_ft_priv_alloc_count(); }
extern "C" uint32_t m2r_priv_free_count(void) { return kwfex_ft_priv_free_count(); }
extern "C" uint32_t m2r_priv_bytes_live(void) { return kwfex_ft_priv_bytes_live(); }
extern "C" uint32_t m2r_lmm_arena_used(void) {
  uint64_t n = 0u;
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_FACES; ++i)
    for (uint32_t j = 0u; j < KWFEX_FT_MAX_ARENAS; ++j) n += g_ft_faces[i].arenas[j].top;
  return n > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(n);
}
extern "C" uint32_t m2r_lmm_alloc_count(void) { return g_lmm_alloc_count; }

extern "C" int32_t m2r_query_abi_lp64(uint64_t out_va) {
#if defined(__wasm64__)
  const uint32_t tbl[27] = {
    static_cast<uint32_t>(sizeof(FT_FaceRec)),
    static_cast<uint32_t>(sizeof(FT_GlyphSlotRec)),
    static_cast<uint32_t>(sizeof(FT_Glyph_Metrics)),
    static_cast<uint32_t>(sizeof(FT_Outline)),
    static_cast<uint32_t>(sizeof(FT_Vector)),
    static_cast<uint32_t>(offsetof(FT_FaceRec, num_glyphs)),
    static_cast<uint32_t>(offsetof(FT_FaceRec, family_name)),
    static_cast<uint32_t>(offsetof(FT_FaceRec, style_name)),
    static_cast<uint32_t>(offsetof(FT_FaceRec, glyph)),
    static_cast<uint32_t>(offsetof(FT_GlyphSlotRec, metrics)),
    static_cast<uint32_t>(offsetof(FT_GlyphSlotRec, advance)),
    static_cast<uint32_t>(offsetof(FT_GlyphSlotRec, format)),
    static_cast<uint32_t>(offsetof(FT_GlyphSlotRec, outline)),
    static_cast<uint32_t>(offsetof(FT_Outline, n_contours)),
    static_cast<uint32_t>(offsetof(FT_Outline, n_points)),
    static_cast<uint32_t>(offsetof(FT_Outline, points)),
    static_cast<uint32_t>(offsetof(FT_Outline, tags)),
    static_cast<uint32_t>(offsetof(FT_Outline, contours)),
    static_cast<uint32_t>(offsetof(FT_Outline, flags)),
    static_cast<uint32_t>(offsetof(FT_Glyph_Metrics, width)),
    static_cast<uint32_t>(offsetof(FT_Glyph_Metrics, height)),
    static_cast<uint32_t>(offsetof(FT_Glyph_Metrics, horiBearingX)),
    static_cast<uint32_t>(offsetof(FT_Glyph_Metrics, horiBearingY)),
    static_cast<uint32_t>(offsetof(FT_Glyph_Metrics, horiAdvance)),
    static_cast<uint32_t>(offsetof(FT_Glyph_Metrics, vertBearingX)),
    static_cast<uint32_t>(offsetof(FT_Glyph_Metrics, vertBearingY)),
    static_cast<uint32_t>(offsetof(FT_Glyph_Metrics, vertAdvance)),
  };
  return kwfex_tg_write_struct_checked(out_va, tbl, static_cast<int32_t>(sizeof(tbl)));
#else
  (void)out_va;
  return 0; /* wasm32 uses explicit LP64 wire structs, not native FT_FaceRec */
#endif
}

enum ft_full_kind {
  FT_FULL_CHAR, FT_FULL_INDEX, FT_FULL_EMPTY, FT_FULL_RENDER_CHAR, FT_FULL_RENDER_INDEX,
  FT_FULL_OUTLINE_CHAR, FT_FULL_OUTLINE_INDEX, FT_FULL_CURRENT, FT_FULL_CURRENT_MODE,
  FT_FULL_RENDER_FLAGS_CHAR, FT_FULL_RENDER_FLAGS_INDEX
};

#if defined(__wasm64__)
/* Compare the immutable public outline fields with the private original. */
static int32_t outline_bytes_match(uint64_t va, const void *data, uint32_t bytes, bool *matches) {
  if (!bytes) return 0;
  if (!va || !data || va > UINT64_MAX - bytes) { *matches = false; return 0; }
  const uint8_t *expected = static_cast<const uint8_t *>(data);
  uint8_t chunk[256];
  for (uint32_t off = 0u; off < bytes;) {
    const uint32_t n = bytes - off < sizeof(chunk) ? bytes - off : sizeof(chunk);
    const int32_t rc = kwfex_tg_read_struct_checked(va + off, chunk, static_cast<int32_t>(n));
    if (rc != 0) return rc;
    for (uint32_t i = 0u; i < n; ++i)
      if (chunk[i] != expected[off + i]) { *matches = false; return 0; }
    off += n;
  }
  return 0;
}

/* One bounded private snapshot, released on every exit including preflight
 * failures. FT_Short limits a published outline to 32767 points. */
struct ft_staged_points {
  FT_Vector *data;
  ft_staged_points() : data(nullptr) {}
  ~ft_staged_points() { if (data) kwfex_ft_priv_free(data); }
  bool allocate(uint32_t count) {
    if (!count) return true;
    if (count > 32767u) return false;
    data = static_cast<FT_Vector *>(kwfex_ft_priv_alloc(static_cast<size_t>(count) * sizeof(FT_Vector)));
    return data != nullptr;
  }
};

static bool lcd_bitmap_layout(const FT_Bitmap &bmp, FT_Render_Mode mode, bool rendered) {
  const bool horizontal = mode == FT_RENDER_MODE_LCD;
  if ((!horizontal && mode != FT_RENDER_MODE_LCD_V) || bmp.num_grays != 256 ||
      bmp.pixel_mode != (horizontal ? FT_PIXEL_MODE_LCD : FT_PIXEL_MODE_LCD_V) || bmp.pitch < 0)
    return false;
  if (horizontal ? (bmp.width % 3u != 0u ||
                    static_cast<uint64_t>(bmp.pitch) != ((static_cast<uint64_t>(bmp.width) + 3u) & ~3ull)) :
                   (bmp.rows % 3u != 0u || static_cast<uint64_t>(bmp.pitch) != bmp.width))
    return false;
  const bool has_bytes = bmp.rows && bmp.pitch;
  return rendered ? (has_bytes == (bmp.buffer != nullptr)) : !bmp.buffer;
}
#endif

/* Publish real full-size x86-64 FT_FaceRec + FT_GlyphSlotRec into Linux-MM via
 * the public arena, with EVERY internal pointer strictly zeroed so ZERO
 * mem0 pointers ever escape to x86! */
static int32_t publish_full_x86(
    uint64_t face_handle, uint32_t pixel_size, uint32_t code_or_index, ft_full_kind kind,
    uint64_t lmm_arena_va, uint32_t lmm_arena_cap,
    uint64_t out_face_va_slot, uint64_t out_slot_va_slot,
    uint32_t load_flags = FT_LOAD_DEFAULT, uint32_t render_mode = FT_RENDER_MODE_NORMAL) {
#if defined(__wasm64__)
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  const auto current = fw->outline;
  /* A current-slot request can fault during output preflight. Keep its
   * credential until the request is rejected or rendering actually starts. */
  if (kind != FT_FULL_CURRENT && kind != FT_FULL_CURRENT_MODE) fw->outline.valid = false;
  /* The empty view must come from a genuinely fresh face. Even a failed
   * glyph load disqualifies it; do not synthesize a clean slot after use. */
  if (kind == FT_FULL_EMPTY &&
      (fw->glyph_started || fw->empty_view_published || !fw->face->size ||
       fw->face->size->face != fw->face || fw->face->size->metrics.x_ppem ||
       fw->face->size->metrics.y_ppem || !fw->face->glyph ||
       fw->face->glyph->face != fw->face || fw->face->glyph->format != FT_GLYPH_FORMAT_NONE))
    return -KWFEX_GVA_ST_PROT;
  fw->pending.valid = false;
  ft_size_result_guard size_guard(fw);
  const uint64_t generation = g_pending_generation;
  const bool render_flags_load = kind == FT_FULL_RENDER_FLAGS_CHAR || kind == FT_FULL_RENDER_FLAGS_INDEX;
  const bool by_index = kind == FT_FULL_INDEX || kind == FT_FULL_RENDER_INDEX || kind == FT_FULL_OUTLINE_INDEX ||
      kind == FT_FULL_RENDER_FLAGS_INDEX;
  const bool load_render = kind == FT_FULL_RENDER_CHAR || kind == FT_FULL_RENDER_INDEX || render_flags_load;
  const bool load_outline = kind == FT_FULL_OUTLINE_CHAR || kind == FT_FULL_OUTLINE_INDEX;
  const bool render_current = kind == FT_FULL_CURRENT || kind == FT_FULL_CURRENT_MODE;
  const bool render_lcd = kind == FT_FULL_CURRENT_MODE;
  /* Outline loads never render. Accept only these independent FreeType
   * flags and an explicitly supported hinting target. The old exports use DEFAULT.
   * The previous outline was consumed above, including on invalid input. */
  constexpr uint32_t allowed_outline_flags = static_cast<uint32_t>(
      FT_LOAD_NO_BITMAP | FT_LOAD_NO_HINTING | FT_LOAD_NO_AUTOHINT |
      FT_LOAD_IGNORE_GLOBAL_ADVANCE_WIDTH | FT_LOAD_PEDANTIC | FT_LOAD_VERTICAL_LAYOUT);
  constexpr uint32_t target_mask = 15u << 16;
  const uint32_t target = (load_flags & target_mask) >> 16;
  if (load_outline && ((load_flags & ~(allowed_outline_flags | target_mask)) ||
      (target != FT_RENDER_MODE_NORMAL && target != FT_RENDER_MODE_MONO &&
       target != FT_RENDER_MODE_LCD && target != FT_RENDER_MODE_LCD_V)))
    return -KWFEX_GVA_ST_PROT;
  /* Direct renders accept only these exact combinations. Keep grayscale
   * hinting and bitmap-strike behavior identical to the supplied flags. */
  constexpr uint32_t gray_unhinted = FT_LOAD_RENDER | FT_LOAD_NO_HINTING;
  constexpr uint32_t gray_unhinted_outline = FT_LOAD_RENDER | FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP;
  constexpr uint32_t gray_light = FT_LOAD_RENDER | FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LIGHT;
  constexpr uint32_t lcd = FT_LOAD_RENDER | FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LCD;
  constexpr uint32_t lcd_v = FT_LOAD_RENDER | FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LCD_V;
  const bool lcd_load = load_flags == lcd || load_flags == (lcd | FT_LOAD_NO_HINTING) ||
      load_flags == lcd_v || load_flags == (lcd_v | FT_LOAD_NO_HINTING);
  const bool gray_load = load_flags == gray_unhinted || load_flags == gray_unhinted_outline || load_flags == gray_light;
  if (render_flags_load && !lcd_load && !gray_load)
    return -KWFEX_GVA_ST_PROT;
  const bool lcd_output = render_lcd || (render_flags_load && lcd_load);
  uint64_t expected_bmp_va = 0u;
  uint32_t expected_bmp_bytes = 0u, expected_width = 0u, expected_rows = 0u;
  int expected_pitch = 0;
  int expected_left = 0, expected_top = 0;
  if (by_index && (fw->face->num_glyphs <= 0 ||
      static_cast<FT_ULong>(code_or_index) >= static_cast<FT_ULong>(fw->face->num_glyphs)))
    return -50 - static_cast<int32_t>(FT_Err_Invalid_Glyph_Index);

  if (render_current) {
    const auto reject = [fw](int32_t error) {
      fw->outline.valid = false;
      return error;
    };
    if (render_lcd && render_mode != FT_RENDER_MODE_LCD && render_mode != FT_RENDER_MODE_LCD_V)
      return reject(-KWFEX_GVA_ST_PROT);
    const uint32_t requested_px = !pixel_size && fw->char_size.active ? fw->char_size.ppem : pixel_size;
    if (!current.valid || current.generation != generation || current.arena_va != lmm_arena_va ||
        current.arena_cap != lmm_arena_cap || current.ppem != requested_px ||
        current.glyph_index != code_or_index || current.outline_bank >= 2u ||
        !size_matches(fw, current.ppem) || fw->face->size != current.size_identity ||
        fw->face->glyph != current.slot_identity || !fw->face->glyph ||
        fw->face->glyph->face != fw->face || fw->face->glyph->glyph_index != current.glyph_index ||
        fw->face->glyph->format != FT_GLYPH_FORMAT_OUTLINE)
      return reject(-KWFEX_GVA_ST_PROT);
    const ft_lmm_plan_t existing = lmm_plan(fw, lmm_arena_va, lmm_arena_cap);
    if (!existing.ctx || existing.ctx->pub_face_va != current.face_va ||
        existing.ctx->pub_slot_va != current.slot_va || !existing.ctx->pub_size_va ||
        !full_outputs_disjoint(lmm_arena_va, lmm_arena_cap, out_face_va_slot, out_slot_va_slot))
      return reject(-KWFEX_GVA_ST_PROT);
    const ft_outline_buffers_t *bank = &existing.ctx->outlines[current.outline_bank];
    const FT_Outline *outline = &fw->face->glyph->outline;
    if (outline->n_points != current.n_points || outline->n_contours != current.n_contours ||
        outline->flags != current.outline_flags) return reject(-KWFEX_GVA_ST_PROT);
    const uint32_t np = static_cast<uint32_t>(current.n_points);
    const uint32_t nc = static_cast<uint32_t>(current.n_contours);
    if ((np && (!bank->points.va || bank->points.cap < np * sizeof(FT_Vector) ||
                !bank->tags.va || bank->tags.cap < np)) ||
        (nc && (!bank->contours.va || bank->contours.cap < nc * 2u)))
      return reject(-KWFEX_GVA_ST_PROT);
    ft_staged_points staged;
    if (render_lcd) {
      if (current.n_points < 0 || current.n_contours < 0 ||
          outline->points != current.points_identity || outline->tags != current.tags_identity ||
          outline->contours != current.contours_identity ||
          (np && (!outline->points || !outline->tags)) || (nc && !outline->contours))
        return reject(-KWFEX_GVA_ST_PROT);
      FT_Outline public_outline;
      bool matches = true;
      int32_t checked = kwfex_tg_read_struct_checked(
          current.slot_va + offsetof(FT_GlyphSlotRec, outline), &public_outline, sizeof(public_outline));
      if (checked == 0 && (public_outline.n_points != current.n_points ||
          public_outline.n_contours != current.n_contours || public_outline.flags != current.outline_flags ||
          reinterpret_cast<uintptr_t>(public_outline.points) != (np ? bank->points.va : 0u) ||
          reinterpret_cast<uintptr_t>(public_outline.tags) != (np ? bank->tags.va : 0u) ||
          reinterpret_cast<uintptr_t>(public_outline.contours) != (nc ? bank->contours.va : 0u)))
        matches = false;
      if (checked == 0 && matches) checked = outline_bytes_match(bank->tags.va, outline->tags, np, &matches);
      if (checked == 0 && matches) checked = outline_bytes_match(bank->contours.va, outline->contours, nc * 2u, &matches);
      if (checked != 0) {
        if (generation == g_pending_generation && fw->outline.valid) size_guard.commit();
        else fw->outline.valid = false;
        return checked;
      }
      if (!matches) return reject(-KWFEX_GVA_ST_PROT);
      /* Wine may transform the points in the published bank in place. Read
       * them once into private storage; the live slot stays untouched until
       * every output has been authorized. Topology and pointers stay fixed. */
      if (!staged.allocate(np)) return reject(-60 - static_cast<int32_t>(FT_Err_Out_Of_Memory));
      if (np) checked = kwfex_tg_read_struct_checked(
          bank->points.va, staged.data, static_cast<int32_t>(np * sizeof(FT_Vector)));
      if (checked != 0) {
        if (generation == g_pending_generation && fw->outline.valid) size_guard.commit();
        else fw->outline.valid = false;
        return checked;
      }
      constexpr FT_Pos coord_limit = static_cast<FT_Pos>(1) << 22;
      for (uint32_t i = 0u; i < np; ++i) {
        const FT_Vector &p = staged.data[i];
        if (p.x < -coord_limit || p.x > coord_limit || p.y < -coord_limit || p.y > coord_limit)
          return reject(-KWFEX_GVA_ST_PROT);
      }
    }
    const uint32_t family_bytes = cstr_output_bytes(fw->face->family_name ? fw->face->family_name : "", 128u);
    const uint32_t style_bytes = cstr_output_bytes(fw->face->style_name ? fw->face->style_name : "", 128u);
    if (!family_bytes || !style_bytes || !existing.ctx->pub_fam_va || !existing.ctx->pub_sty_va)
      return reject(-KWFEX_GVA_ST_PROT);
    /* The load target may differ from the render mode. Recompute the renderer's
     * preset on a private slot copy; never reuse LCD dimensions for NORMAL. */
    const FT_Bitmap &loaded = fw->face->glyph->bitmap;
    const unsigned int loaded_mode = current.load_target == FT_RENDER_MODE_LCD ? FT_PIXEL_MODE_LCD :
        current.load_target == FT_RENDER_MODE_LCD_V ? FT_PIXEL_MODE_LCD_V :
        current.load_target == FT_RENDER_MODE_MONO ? FT_PIXEL_MODE_MONO : FT_PIXEL_MODE_GRAY;
    if (loaded.buffer || loaded.pixel_mode != loaded_mode || loaded.num_grays != 256 ||
        (!render_lcd && current.load_target == FT_RENDER_MODE_MONO) || existing.ctx->next_bitmap >= 2u)
      return reject(-60 - static_cast<int32_t>(FT_Err_Cannot_Render_Glyph));
    const FT_Render_Mode mode = render_lcd ? static_cast<FT_Render_Mode>(render_mode) : FT_RENDER_MODE_NORMAL;
    /* Use the smooth renderer's preset on a copy before touching the live slot. */
    FT_GlyphSlotRec preset_slot = *fw->face->glyph;
    if (render_lcd && np) preset_slot.outline.points = staged.data;
    if (ft_glyphslot_preset_bitmap(&preset_slot, mode, nullptr))
      return reject(-60 - static_cast<int32_t>(FT_Err_Cannot_Render_Glyph));
    const FT_Bitmap &preset = preset_slot.bitmap;
    if (render_lcd ? !lcd_bitmap_layout(preset, mode, false) :
        (preset.buffer || preset.pixel_mode != FT_PIXEL_MODE_GRAY || preset.num_grays != 256 ||
         ((preset.width || preset.rows) &&
          (!preset.width || !preset.rows || preset.pitch <= 0 ||
           static_cast<uint64_t>(preset.pitch) < preset.width)) || preset.pitch < 0))
      return reject(-60 - static_cast<int32_t>(FT_Err_Cannot_Render_Glyph));
    const uint64_t bitmap_bytes = static_cast<uint64_t>(preset.rows) * static_cast<uint64_t>(preset.pitch);
    if (bitmap_bytes > 0x7fffffffu) return reject(-KWFEX_GVA_ST_OVERFLOW);
    expected_width = preset.width;
    expected_rows = preset.rows;
    expected_pitch = preset.pitch;
    expected_left = preset_slot.bitmap_left;
    expected_top = preset_slot.bitmap_top;
    expected_bmp_bytes = static_cast<uint32_t>(bitmap_bytes);
    ft_lmm_plan_t bitmap_plan = existing;
    ft_guest_buffer_t bitmap_buf = existing.ctx->bitmaps[existing.ctx->next_bitmap];
    expected_bmp_va = lmm_buffer(&bitmap_plan, &bitmap_buf, expected_bmp_bytes);
    if (expected_bmp_bytes && !expected_bmp_va) return reject(-KWFEX_GVA_ST_OVERFLOW);
    const ft_output_span_t spans[] = {
      {current.face_va, sizeof(FT_FaceRec)}, {current.slot_va, sizeof(FT_GlyphSlotRec)},
      {existing.ctx->pub_size_va, sizeof(FT_SizeRec)},
      {existing.ctx->pub_fam_va, family_bytes}, {existing.ctx->pub_sty_va, style_bytes},
      /* LCD already read these banks; the current-slot path never writes them. */
      {bank->points.va, render_lcd ? 0u : np * static_cast<uint32_t>(sizeof(FT_Vector))},
      {bank->tags.va, render_lcd ? 0u : np}, {bank->contours.va, render_lcd ? 0u : nc * 2u},
      {existing.ctx->pub_charmaps_va, existing.ctx->pub_charmap_count * static_cast<uint32_t>(sizeof(FT_CharMap))},
      {existing.ctx->pub_charmap_records_va, existing.ctx->pub_charmap_count * static_cast<uint32_t>(sizeof(FT_CharMapRec))},
      {expected_bmp_va, expected_bmp_bytes},
      {out_face_va_slot, 8u}, {out_slot_va_slot, 8u}
    };
    const int32_t pf = preflight_outputs(spans, sizeof(spans) / sizeof(spans[0]));
    if (pf != 0) {
      /* A pure authorization failure has not rendered or written anything.
       * Preserve only a still-live credential; retries recheck every span. */
      if (generation == g_pending_generation && fw->outline.valid) size_guard.commit();
      else fw->outline.valid = false;
      return pf;
    }
    if (generation != g_pending_generation || !fw->outline.valid)
      return reject(-KWFEX_GVA_ST_PROT);
    if (render_lcd) {
      FT_Vector *points = fw->face->glyph->outline.points;
      for (uint32_t i = 0u; i < np; ++i) points[i] = staged.data[i];
    }
    fw->outline.valid = false; /* Consume immediately before the native render. */
    const FT_Error ferr = pub_render(fw->face->glyph, mode);
    if (ferr != 0) return -60 - static_cast<int32_t>(ferr);
  } else if (kind != FT_FULL_EMPTY) {
    /* A point-sized face retains its fractional scale. The render-load
     * request may name its rounded ppem (or zero for current size), but
     * cannot silently replace it with a pixel size. Use op 7 to override. */
    if ((load_render || load_outline) && fw->char_size.active && pixel_size && pixel_size != fw->char_size.ppem)
      return -KWFEX_GVA_ST_PROT;
    const uint32_t load_px = (load_render || load_outline) && fw->char_size.active ? fw->char_size.ppem : pixel_size;
    FT_Error ferr = pub_set_size(fw, load_px);
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    /* The legacy render load permits embedded bitmaps. The flagged LCD load
     * supplies its exact validated flags to the same single FT_Load_* call. */
    const FT_Int32 flags = (load_outline || render_flags_load) ? static_cast<FT_Int32>(load_flags) :
        load_render ? FT_LOAD_RENDER : FT_LOAD_NO_BITMAP;
    ferr = by_index ? pub_load_glyph(fw, code_or_index, flags) : pub_load_char(fw, code_or_index, flags);
    if (ferr != 0) {
      /* FreeType can leave the previous slot contents after a failed load.
       * Never publish them or issue a current-slot credential on failure. */
      fw->outline.valid = false;
      return -50 - static_cast<int32_t>(ferr);
    }
    if (!load_render && !load_outline) {
      ferr = pub_render(fw->face->glyph);
      if (ferr != 0) return -60 - static_cast<int32_t>(ferr);
    }
  }
  if (!fw->face->size) return -KWFEX_GVA_ST_PROT;
  static_assert(alignof(FT_FaceRec) <= 16u && alignof(FT_GlyphSlotRec) <= 16u &&
                alignof(FT_SizeRec) <= 16u, "arena alignment must cover public records");
  if (lmm_arena_va & 15u) return -KWFEX_GVA_ST_OVERFLOW;

  const FT_GlyphSlot s = fw->face->glyph;
  if (render_flags_load && (generation != g_pending_generation || !s || s->face != fw->face ||
      fw->face->num_glyphs <= 0 || static_cast<FT_ULong>(s->glyph_index) >= static_cast<FT_ULong>(fw->face->num_glyphs) ||
      (by_index && s->glyph_index != code_or_index) || s->outline.n_points < 0 || s->outline.n_contours < 0 ||
      s->outline.n_contours > s->outline.n_points ||
      (s->outline.n_points && (!s->outline.points || !s->outline.tags)) ||
      (s->outline.n_contours && !s->outline.contours)))
    return -KWFEX_GVA_ST_PROT;
  if (load_outline && (generation != g_pending_generation || !s || s->face != fw->face ||
      fw->face->num_glyphs <= 0 || static_cast<FT_ULong>(s->glyph_index) >= static_cast<FT_ULong>(fw->face->num_glyphs) ||
      (by_index && s->glyph_index != code_or_index)))
    return -KWFEX_GVA_ST_PROT;
  if (load_outline && (!FT_IS_SCALABLE(fw->face) || !s || s->format != FT_GLYPH_FORMAT_OUTLINE ||
      s->outline.n_points < 0 || s->outline.n_contours < 0 ||
      s->bitmap.buffer ||
      (s->outline.n_points && (!s->outline.points || !s->outline.tags)) ||
      (s->outline.n_contours && !s->outline.contours)))
    return -50 - static_cast<int32_t>(FT_Err_Invalid_Glyph_Format);
  if (load_render || render_current) {
    /* Subpixel data is confined to the explicit LCD operations. */
    if (!s || s->format != FT_GLYPH_FORMAT_BITMAP ||
        (lcd_output ? !lcd_bitmap_layout(s->bitmap,
            static_cast<FT_Render_Mode>(render_flags_load ? target : render_mode), true) :
         (s->bitmap.pixel_mode != FT_PIXEL_MODE_GRAY || s->bitmap.num_grays != 256 ||
          ((s->bitmap.width || s->bitmap.rows) &&
           (!s->bitmap.width || !s->bitmap.rows || !s->bitmap.buffer ||
            s->bitmap.pitch <= 0 || static_cast<uint64_t>(s->bitmap.pitch) < s->bitmap.width)))))
      return -60 - static_cast<int32_t>(FT_Err_Cannot_Render_Glyph);
  }
  const FT_Outline *ol = &s->outline;
  /* The bitmap slot's outline is not defined by the FreeType API. Keep the
   * already published outline image and metadata for current-slot rendering. */
  const uint32_t n_pts = render_current ? static_cast<uint32_t>(current.n_points) :
      ol->n_points > 0 ? static_cast<uint32_t>(ol->n_points) : 0u;
  const uint32_t n_cnt = render_current ? static_cast<uint32_t>(current.n_contours) :
      ol->n_contours > 0 ? static_cast<uint32_t>(ol->n_contours) : 0u;
  uint32_t bmp_bytes = 0u;
  /* FT_LOAD_DEFAULT can preset bitmap dimensions for an outline without
   * allocating a buffer. Publish those dimensions, but no bitmap bytes. */
  int32_t rc = load_outline ? 0 : bitmap_output_bytes(&s->bitmap, &bmp_bytes);
  if (rc != 0) return rc;
  /* Only an owned bitmap produced by the selected LCD renderer may be
   * sanitized in place. Smooth LCD rendering allocates it and sets this flag. */
  if (lcd_output && ((render_lcd && s != current.slot_identity) || s->face != fw->face ||
      (bmp_bytes && (!s->internal || !(s->internal->flags & FT_GLYPH_OWN_BITMAP)))))
    return -60 - static_cast<int32_t>(FT_Err_Cannot_Render_Glyph);
  if (render_current && (s->bitmap.width != expected_width || s->bitmap.rows != expected_rows ||
      s->bitmap.pitch != expected_pitch || bmp_bytes != expected_bmp_bytes ||
      s->bitmap_left != expected_left || s->bitmap_top != expected_top))
    return -60 - static_cast<int32_t>(FT_Err_Cannot_Render_Glyph);
  const char *family = fw->face->family_name ? fw->face->family_name : "";
  const char *style = fw->face->style_name ? fw->face->style_name : "";
  const uint32_t family_bytes = cstr_output_bytes(family, 128u);
  const uint32_t style_bytes = cstr_output_bytes(style, 128u);
  if (!family_bytes || !style_bytes) return -KWFEX_GVA_ST_OVERFLOW;

  ft_lmm_plan_t plan = lmm_plan(fw, lmm_arena_va, lmm_arena_cap);
  if (!plan.ctx) return -KWFEX_GVA_ST_OVERFLOW;
  if (!full_outputs_disjoint(lmm_arena_va, lmm_arena_cap, out_face_va_slot, out_slot_va_slot))
    return -KWFEX_GVA_ST_PROT;
  /* Keep the x86 face, slot and strings at stable GuestVAs for this arena.
   * The plan is committed only after all writes have been preflighted. */
  const uint64_t pub_face_va = plan.ctx->pub_face_va ? plan.ctx->pub_face_va : lmm_reserve(&plan, sizeof(FT_FaceRec));
  const uint64_t pub_slot_va = plan.ctx->pub_slot_va ? plan.ctx->pub_slot_va : lmm_reserve(&plan, sizeof(FT_GlyphSlotRec));
  const uint64_t pub_size_va = plan.ctx->pub_size_va ? plan.ctx->pub_size_va : lmm_reserve(&plan, sizeof(FT_SizeRec));
  const uint64_t fam_va = plan.ctx->pub_fam_va ? plan.ctx->pub_fam_va : lmm_reserve(&plan, 128u);
  const uint64_t sty_va = plan.ctx->pub_sty_va ? plan.ctx->pub_sty_va : lmm_reserve(&plan, 128u);
  /* op 12 opts this face into a complete public charmap graph. Older faces
   * retain the original null charmap pointers. Each arena owns stable records
   * and a pointer array; neither contains a private FreeType address. */
  const bool publish_charmaps = kind == FT_FULL_EMPTY || fw->empty_view_published;
  uint32_t charmap_count = 0u;
  uint64_t charmaps_va = 0u, charmap_records_va = 0u, selected_charmap_va = 0u;
  static constexpr uint32_t KWFEX_FT_MAX_CHARMAPS = 64u;
  FT_CharMapRec charmap_records[KWFEX_FT_MAX_CHARMAPS];
  FT_CharMap charmap_ptrs[KWFEX_FT_MAX_CHARMAPS];
  if (publish_charmaps) {
    static_assert(sizeof(FT_CharMap) == 8u && sizeof(FT_CharMapRec) == 16u &&
                  alignof(FT_CharMapRec) <= 16u, "LP64 charmap ABI required");
    if (fw->face->num_charmaps < 0 ||
        static_cast<uint32_t>(fw->face->num_charmaps) > KWFEX_FT_MAX_CHARMAPS)
      return -KWFEX_GVA_ST_OVERFLOW;
    charmap_count = static_cast<uint32_t>(fw->face->num_charmaps);
    if ((charmap_count && !fw->face->charmaps) ||
        (plan.ctx->pub_face_va && plan.ctx->pub_charmap_count != charmap_count))
      return -KWFEX_GVA_ST_PROT;
    if (charmap_count) {
      charmaps_va = plan.ctx->pub_charmaps_va ? plan.ctx->pub_charmaps_va :
          lmm_reserve(&plan, charmap_count * static_cast<uint32_t>(sizeof(FT_CharMap)));
      charmap_records_va = plan.ctx->pub_charmap_records_va ? plan.ctx->pub_charmap_records_va :
          lmm_reserve(&plan, charmap_count * static_cast<uint32_t>(sizeof(FT_CharMapRec)));
      if (!charmaps_va || !charmap_records_va) return -KWFEX_GVA_ST_OVERFLOW;
    }
    for (uint32_t i = 0u; i < charmap_count; ++i) {
      const FT_CharMap src = fw->face->charmaps[i];
      if (!src || src->face != fw->face) return -KWFEX_GVA_ST_PROT;
      const uint64_t record_va = charmap_records_va + static_cast<uint64_t>(i) * sizeof(FT_CharMapRec);
      FT_CharMapRec *dst = &charmap_records[i];
      volatile uint8_t *raw = reinterpret_cast<volatile uint8_t *>(dst);
      for (size_t j = 0u; j < sizeof(*dst); ++j) raw[j] = 0u;
      dst->face = reinterpret_cast<FT_Face>(static_cast<uintptr_t>(pub_face_va));
      dst->encoding = src->encoding;
      dst->platform_id = src->platform_id;
      dst->encoding_id = src->encoding_id;
      charmap_ptrs[i] = reinterpret_cast<FT_CharMap>(static_cast<uintptr_t>(record_va));
      if (src == fw->face->charmap) selected_charmap_va = record_va;
    }
    if (fw->face->charmap && !selected_charmap_va) return -KWFEX_GVA_ST_PROT;
  }
  const uint32_t oi = render_current ? current.outline_bank : plan.ctx->next_outline;
  const uint32_t bi = plan.ctx->next_bitmap;
  ft_outline_buffers_t outline_buf = plan.ctx->outlines[oi];
  ft_guest_buffer_t bitmap_buf = plan.ctx->bitmaps[bi];
  const uint64_t pts_va = render_current ? (n_pts ? outline_buf.points.va : 0u) :
      lmm_buffer(&plan, &outline_buf.points, n_pts * static_cast<uint32_t>(sizeof(FT_Vector)));
  const uint64_t tags_va = render_current ? (n_pts ? outline_buf.tags.va : 0u) :
      lmm_buffer(&plan, &outline_buf.tags, n_pts);
  const uint64_t cnts_va = render_current ? (n_cnt ? outline_buf.contours.va : 0u) :
      lmm_buffer(&plan, &outline_buf.contours, n_cnt * 2u);
  const uint64_t bmp_va = lmm_buffer(&plan, &bitmap_buf, bmp_bytes);
  if (render_current && bmp_va != expected_bmp_va) return -KWFEX_GVA_ST_PROT;
  if (!pub_face_va || !pub_slot_va || !pub_size_va || !fam_va || !sty_va ||
      (n_pts && (!pts_va || !tags_va)) || (n_cnt && !cnts_va) ||
      (bmp_bytes && !bmp_va)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  /* Only the published bytes are authorized; arena capacity and alignment
   * padding may refer to unmapped or protected pages. */
  const ft_output_span_t outputs[] = {
    {pub_face_va, sizeof(FT_FaceRec)}, {pub_slot_va, sizeof(FT_GlyphSlotRec)}, {pub_size_va, sizeof(FT_SizeRec)},
    {fam_va, family_bytes}, {sty_va, style_bytes},
    {pts_va, render_lcd ? 0u : n_pts * static_cast<uint32_t>(sizeof(FT_Vector))},
    {tags_va, render_lcd ? 0u : n_pts}, {cnts_va, render_lcd ? 0u : n_cnt * 2u}, {bmp_va, bmp_bytes},
    {out_face_va_slot, 8u}, {out_slot_va_slot, 8u},
  };
  if ((rc = preflight_outputs(outputs, sizeof(outputs) / sizeof(outputs[0]))) != 0) return rc;
  if (publish_charmaps && charmap_count) {
    const ft_output_span_t maps[] = {
      {charmaps_va, charmap_count * static_cast<uint32_t>(sizeof(FT_CharMap))},
      {charmap_records_va, charmap_count * static_cast<uint32_t>(sizeof(FT_CharMapRec))}
    };
    if ((rc = preflight_outputs(maps, sizeof(maps) / sizeof(maps[0]))) != 0) return rc;
  }
  /* Preflight can enter the host. Do not publish an outline invalidated
   * during that call, even if the native slot still has outline format. */
  if (render_flags_load && (generation != g_pending_generation || fw->face->glyph != s))
    return -KWFEX_GVA_ST_PROT;
  if (load_outline && (generation != g_pending_generation || fw->face->glyph != s ||
      !fw->face->size || !size_matches(fw, fw->face->size->metrics.y_ppem)))
    return -KWFEX_GVA_ST_PROT;

  guest_layout<const char *> pub_fam, pub_sty;
  pub_fam.data = 0u; pub_sty.data = 0u;
  if ((rc = kwfex_tg_publish_cstr_checked(fam_va, 128u, family, &pub_fam)) < 0) return rc;
  if ((rc = kwfex_tg_publish_cstr_checked(sty_va, 128u, style, &pub_sty)) < 0) return rc;
  if (publish_charmaps && charmap_count) {
    if ((rc = kwfex_tg_write_struct_checked(charmap_records_va, charmap_records,
            static_cast<int32_t>(charmap_count * sizeof(FT_CharMapRec)))) != 0) return rc;
    if ((rc = kwfex_tg_write_struct_checked(charmaps_va, charmap_ptrs,
            static_cast<int32_t>(charmap_count * sizeof(FT_CharMap)))) != 0) return rc;
  }
  if (n_pts && !render_current) {
    if ((rc = kwfex_tg_write_struct_checked(pts_va, ol->points, static_cast<int32_t>(n_pts * sizeof(FT_Vector)))) != 0) return rc;
    if ((rc = kwfex_tg_write_struct_checked(tags_va, ol->tags, static_cast<int32_t>(n_pts))) != 0) return rc;
  }
  if (n_cnt && !render_current) {
    if ((rc = kwfex_tg_write_struct_checked(cnts_va, ol->contours, static_cast<int32_t>(n_cnt * 2u))) != 0) return rc;
  }
  if (bmp_va) {
    if (lcd_output) {
      /* The checked positive LCD pitch has at most three padding bytes.
       * Clear them in the owned private bitmap before a single publication. */
      const uint32_t pitch = static_cast<uint32_t>(s->bitmap.pitch);
      const uint32_t width = s->bitmap.width;
      if (pitch > width) {
        for (uint32_t row = 0u; row < s->bitmap.rows; ++row) {
          const uint32_t off = row * pitch;
          for (uint32_t col = width; col < pitch; ++col) s->bitmap.buffer[off + col] = 0u;
        }
      }
    }
    if ((rc = kwfex_tg_write_struct_checked(bmp_va, s->bitmap.buffer, static_cast<int32_t>(bmp_bytes))) != 0) return rc;
  }

  /* Zero entire structs via volatile so ZERO mem0 pointers can ever leak! */
  FT_FaceRec fpub;
  volatile uint8_t *vf = reinterpret_cast<volatile uint8_t *>(&fpub);
  for (size_t i = 0u; i < sizeof(fpub); ++i) vf[i] = 0u;
  fpub.num_faces = fw->face->num_faces;
  fpub.face_index = fw->face->face_index;
  fpub.num_glyphs = fw->face->num_glyphs;
  if (publish_charmaps) {
    fpub.face_flags = fw->face->face_flags;
    fpub.style_flags = fw->face->style_flags;
    fpub.max_advance_height = fw->face->max_advance_height;
    fpub.num_charmaps = fw->face->num_charmaps;
    fpub.charmaps = reinterpret_cast<FT_CharMap *>(static_cast<uintptr_t>(charmaps_va));
    fpub.charmap = reinterpret_cast<FT_CharMap>(static_cast<uintptr_t>(selected_charmap_va));
  }
  fpub.bbox = fw->face->bbox;
  fpub.units_per_EM = fw->face->units_per_EM;
  fpub.ascender = fw->face->ascender;
  fpub.descender = fw->face->descender;
  fpub.height = fw->face->height;
  fpub.max_advance_width = fw->face->max_advance_width;
  fpub.underline_position = fw->face->underline_position;
  fpub.underline_thickness = fw->face->underline_thickness;
  fpub.family_name = reinterpret_cast<FT_String *>(static_cast<uintptr_t>(pub_fam.data));
  fpub.style_name = reinterpret_cast<FT_String *>(static_cast<uintptr_t>(pub_sty.data));
  fpub.glyph = reinterpret_cast<FT_GlyphSlot>(static_cast<uintptr_t>(pub_slot_va));
  fpub.size = reinterpret_cast<FT_Size>(static_cast<uintptr_t>(pub_size_va));
  if ((rc = write_pub_size(pub_size_va, pub_face_va, fw->face)) != 0) return rc;
  if ((rc = kwfex_tg_write_struct_checked(pub_face_va, &fpub, static_cast<int32_t>(sizeof(fpub)))) != 0) return rc;

  FT_GlyphSlotRec spub;
  volatile uint8_t *vs = reinterpret_cast<volatile uint8_t *>(&spub);
  for (size_t i = 0u; i < sizeof(spub); ++i) vs[i] = 0u;
  spub.face = reinterpret_cast<FT_Face>(static_cast<uintptr_t>(pub_face_va));
  spub.glyph_index = s->glyph_index;
  spub.linearHoriAdvance = s->linearHoriAdvance;
  spub.linearVertAdvance = s->linearVertAdvance;
  spub.metrics = s->metrics;
  spub.advance = s->advance;
  spub.format = s->format;
  /* Populate ALL FT_Bitmap + bitmap_left/top directly in producer so x86
   * consumers are 100% read-only with ZERO slot repair/backfill! */
  spub.bitmap.rows = s->bitmap.rows;
  spub.bitmap.width = s->bitmap.width;
  spub.bitmap.pitch = s->bitmap.pitch;
  spub.bitmap.buffer = reinterpret_cast<decltype(spub.bitmap.buffer)>(static_cast<uintptr_t>(bmp_va));
  spub.bitmap.num_grays = s->bitmap.num_grays;
  spub.bitmap.pixel_mode = s->bitmap.pixel_mode;
  spub.bitmap.palette_mode = s->bitmap.palette_mode;
  spub.bitmap.palette = nullptr;
  spub.bitmap_left = s->bitmap_left;
  spub.bitmap_top = s->bitmap_top;
  spub.outline.n_contours = render_current ? current.n_contours : ol->n_contours;
  spub.outline.n_points = render_current ? current.n_points : ol->n_points;
  spub.outline.points = reinterpret_cast<decltype(spub.outline.points)>(static_cast<uintptr_t>(pts_va));
  spub.outline.tags = reinterpret_cast<decltype(spub.outline.tags)>(static_cast<uintptr_t>(tags_va));
  spub.outline.contours = reinterpret_cast<decltype(spub.outline.contours)>(static_cast<uintptr_t>(cnts_va));
  spub.outline.flags = render_current ? current.outline_flags : ol->flags;
  if ((rc = kwfex_tg_write_struct_checked(pub_slot_va, &spub, static_cast<int32_t>(sizeof(spub)))) != 0) return rc;
  if ((rc = kwfex_tg_write_u64_checked(out_face_va_slot, pub_face_va)) != 0) return rc;
  if ((rc = kwfex_tg_write_u64_checked(out_slot_va_slot, pub_slot_va)) != 0) return rc;
  lmm_commit(&plan);
  plan.ctx->pub_face_va = pub_face_va;
  plan.ctx->pub_slot_va = pub_slot_va;
  plan.ctx->pub_size_va = pub_size_va;
  plan.ctx->pub_fam_va = fam_va;
  plan.ctx->pub_sty_va = sty_va;
  if (publish_charmaps) {
    plan.ctx->pub_charmaps_va = charmaps_va;
    plan.ctx->pub_charmap_records_va = charmap_records_va;
    plan.ctx->pub_charmap_count = charmap_count;
  }
  if (n_pts || n_cnt) {
    plan.ctx->outlines[oi] = outline_buf;
    plan.ctx->next_outline = oi ^ 1u;
  }
  if (bmp_bytes) {
    plan.ctx->bitmaps[bi] = bitmap_buf;
    plan.ctx->next_bitmap = bi ^ 1u;
  }
  /* The private bitmap remains available until the next face operation.
   * A later render publication still authorizes and copies every output. */
  /* A glyph index is not a character code, even if their values coincide.
   * Never offer an index publication to the character-keyed op 4 cache. */
  if (kind == FT_FULL_EMPTY) fw->empty_view_published = true;
  if (load_outline) {
    const uint32_t ppem = fw->face->size->metrics.y_ppem;
    if (generation != g_pending_generation || !size_matches(fw, ppem)) return -KWFEX_GVA_ST_PROT;
    fw->outline.arena_va = lmm_arena_va;
    fw->outline.arena_cap = lmm_arena_cap;
    fw->outline.face_va = pub_face_va;
    fw->outline.slot_va = pub_slot_va;
    fw->outline.generation = generation;
    fw->outline.ppem = ppem;
    fw->outline.glyph_index = s->glyph_index;
    fw->outline.outline_bank = oi;
    fw->outline.n_points = ol->n_points;
    fw->outline.n_contours = ol->n_contours;
    fw->outline.outline_flags = ol->flags;
    fw->outline.load_target = target;
    fw->outline.slot_identity = s;
    fw->outline.size_identity = fw->face->size;
    fw->outline.points_identity = ol->points;
    fw->outline.tags_identity = ol->tags;
    fw->outline.contours_identity = ol->contours;
    fw->outline.valid = true;
  }
  if (kind == FT_FULL_CHAR && generation == g_pending_generation && s->format == FT_GLYPH_FORMAT_BITMAP) {
    fw->pending.arena_va = lmm_arena_va;
    fw->pending.arena_cap = lmm_arena_cap;
    fw->pending.pixel_size = pixel_size;
    fw->pending.char_code = code_or_index;
    fw->pending.flags = FT_LOAD_NO_BITMAP;
    fw->pending.rendered = true;
    fw->pending.valid = true;
  }
  size_guard.commit();
  return 0;
#else
  (void)face_handle; (void)pixel_size; (void)code_or_index; (void)kind;
  (void)lmm_arena_va; (void)lmm_arena_cap; (void)out_face_va_slot; (void)out_slot_va_slot;
  (void)load_flags; (void)render_mode;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}

extern "C" int32_t m2r_publish_full_x86_slot(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_code,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot) {
  return publish_full_x86(face_handle, pixel_size, char_code, FT_FULL_CHAR, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot);
}

extern "C" int32_t m2r_publish_full_x86_glyph(
    uint64_t face_handle, uint32_t pixel_size, uint32_t glyph_index,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot) {
  return publish_full_x86(face_handle, pixel_size, glyph_index, FT_FULL_INDEX, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot);
}

/* These paths use FT_LOAD_RENDER directly and never seed the op 4 pending
 * cache: its key represents a different load flag contract. The load counters
 * count the actual FT_Load_* calls; the render counter counts explicit
 * FT_Render_Glyph calls only. */
extern "C" int32_t m2r_publish_render_char(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_code,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot) {
  return publish_full_x86(face_handle, pixel_size, char_code, FT_FULL_RENDER_CHAR, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot);
}

extern "C" int32_t m2r_publish_render_glyph(
    uint64_t face_handle, uint32_t pixel_size, uint32_t glyph_index,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot) {
  return publish_full_x86(face_handle, pixel_size, glyph_index, FT_FULL_RENDER_INDEX, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot);
}

/* FT_Load_* performs the requested render itself. These operations never issue a
 * current-slot credential or seed the character-keyed pending cache. */
extern "C" int32_t m2r_publish_render_char_flags(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_code,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot,
    uint32_t load_flags) {
  return publish_full_x86(face_handle, pixel_size, char_code, FT_FULL_RENDER_FLAGS_CHAR, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot, load_flags);
}

extern "C" int32_t m2r_publish_render_glyph_flags(
    uint64_t face_handle, uint32_t pixel_size, uint32_t glyph_index,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot,
    uint32_t load_flags) {
  return publish_full_x86(face_handle, pixel_size, glyph_index, FT_FULL_RENDER_FLAGS_INDEX, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot, load_flags);
}

/* FT_LOAD_DEFAULT publishes an unrendered outline. The current-slot operation
 * consumes that successful publication once and never calls a load function. */
extern "C" int32_t m2r_publish_outline_char(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_code,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot) {
  return publish_full_x86(face_handle, pixel_size, char_code, FT_FULL_OUTLINE_CHAR, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot);
}

extern "C" int32_t m2r_publish_outline_glyph(
    uint64_t face_handle, uint32_t pixel_size, uint32_t glyph_index,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot) {
  return publish_full_x86(face_handle, pixel_size, glyph_index, FT_FULL_OUTLINE_INDEX, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot);
}

/* Flagged outline loads use the same publication and one-use current-slot
 * credential as the default exports. No render flag is accepted. */
extern "C" int32_t m2r_publish_outline_char_flags(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_code,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot,
    uint32_t load_flags) {
  return publish_full_x86(face_handle, pixel_size, char_code, FT_FULL_OUTLINE_CHAR, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot, load_flags);
}

extern "C" int32_t m2r_publish_outline_glyph_flags(
    uint64_t face_handle, uint32_t pixel_size, uint32_t glyph_index,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot,
    uint32_t load_flags) {
  return publish_full_x86(face_handle, pixel_size, glyph_index, FT_FULL_OUTLINE_INDEX, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot, load_flags);
}

extern "C" int32_t m2r_render_current_slot(
    uint64_t face_handle, uint32_t pixel_size, uint32_t glyph_index,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot) {
  return publish_full_x86(face_handle, pixel_size, glyph_index, FT_FULL_CURRENT, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot);
}

extern "C" int32_t m2r_render_current_slot_mode(
    uint64_t face_handle, uint32_t pixel_size, uint32_t glyph_index,
    uint64_t arena_va, uint32_t arena_cap, uint64_t out_face_va_slot, uint64_t out_slot_va_slot,
    uint32_t mode) {
  return publish_full_x86(face_handle, pixel_size, glyph_index, FT_FULL_CURRENT_MODE, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot, FT_LOAD_DEFAULT, mode);
}

extern "C" int32_t m2r_publish_new_x86_face(
    uint64_t face_handle, uint64_t arena_va, uint32_t arena_cap,
    uint64_t out_face_va_slot, uint64_t out_slot_va_slot) {
  return publish_full_x86(face_handle, 0u, 0u, FT_FULL_EMPTY, arena_va, arena_cap,
                          out_face_va_slot, out_slot_va_slot);
}

/* Scalar result slots must not overlap any live face's arena. All arena
 * endpoints were checked for overflow when their plans were created. */
static bool result_outside_arenas(uint64_t va, uint32_t bytes) {
  if (!va || !bytes || va > UINT64_MAX - bytes) return false;
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_FACES; ++i) {
    for (uint32_t j = 0u; j < KWFEX_FT_MAX_ARENAS; ++j) {
      const ft_lmm_arena_ctx_t *ctx = &g_ft_faces[i].arenas[j];
      if (ctx->cap && va < ctx->base_va + ctx->cap && ctx->base_va < va + bytes)
        return false;
    }
  }
  return true;
}

extern "C" int32_t m2r_get_char_index(uint64_t face_handle, uint32_t char_code, uint64_t out_handle_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) {
    m2r_invalidate_pending_glyphs();
    return -KWFEX_GVA_ST_PROT;
  }
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || !result_outside_arenas(out_handle_va, 8u))
    return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = kwfex_raw_preflight_write_span(out_handle_va, 8u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[3];
  const FT_UInt index = FT_Get_Char_Index(fw->face, static_cast<FT_ULong>(char_code));
  /* Glyph zero is a successful mapping to .notdef. */
  rc = kwfex_tg_write_u64_checked(out_handle_va, static_cast<uint64_t>(index));
  if (rc != 0) return rc;
  return generation == g_pending_generation ? 0 : -KWFEX_GVA_ST_PROT;
}

/* A page contains up to 64 little-endian (character, glyph) pairs. Glyph
 * zero terminates the page; character zero with a nonzero glyph is valid.
 * This query leaves the current slot and its outline credential untouched. */
extern "C" int32_t m2r_charmap_page(uint64_t face_handle, uint32_t after, uint32_t first, uint64_t out_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || first > 1u || (first && after) || !result_outside_arenas(out_va, 512u))
    return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = kwfex_raw_preflight_write_span(out_va, 512u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  uint8_t bytes[512] = {};
  FT_UInt glyph = 0u;
  FT_ULong code = first ? FT_Get_First_Char(fw->face, &glyph) :
                          FT_Get_Next_Char(fw->face, static_cast<FT_ULong>(after), &glyph);
  uint64_t previous = after;
  bool require_progress = !first;
  for (uint32_t i = 0u; i < 64u && glyph; ++i) {
    const uint64_t value = static_cast<uint64_t>(code);
    if (value > UINT32_MAX || (require_progress && value <= previous) ||
        fw->face->num_glyphs <= 0 || static_cast<FT_ULong>(glyph) >= static_cast<FT_ULong>(fw->face->num_glyphs))
      return -KWFEX_GVA_ST_PROT;
    for (uint32_t j = 0u; j < 4u; ++j) {
      bytes[i * 8u + j] = static_cast<uint8_t>(value >> (j * 8u));
      bytes[i * 8u + 4u + j] = static_cast<uint8_t>(static_cast<uint32_t>(glyph) >> (j * 8u));
    }
    previous = value;
    require_progress = true;
    if (i + 1u < 64u) code = FT_Get_Next_Char(fw->face, code, &glyph);
  }
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[8]; /* One generated page, independent of its entry count. */
  rc = kwfex_tg_write_struct_checked(out_va, bytes, static_cast<int32_t>(sizeof(bytes)));
  if (rc != 0) return rc;
  return generation == g_pending_generation ? 0 : -KWFEX_GVA_ST_PROT;
}

/* Query a table's full length, or copy a bounded slice into caller memory.
 * Tag zero denotes the whole font. FreeType's table reader can read beyond a
 * table into the next one, so validate against a separate length query. */
extern "C" int32_t m2r_load_sfnt_table(
    uint64_t face_handle, uint32_t tag, int64_t offset, uint64_t length, uint64_t out_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || !fw->font_bytes || offset < 0) return -KWFEX_GVA_ST_PROT;
  if (static_cast<uint64_t>(offset) > fw->font_bytes || length > fw->font_bytes)
    return -KWFEX_GVA_ST_OVERFLOW;
  const uint32_t output_bytes = length ? static_cast<uint32_t>(length) : 8u;
  if (!result_outside_arenas(out_va, output_bytes)) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = kwfex_raw_preflight_write_span(out_va, output_bytes);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  FT_ULong table_bytes = 0u;
  FT_Error error = FT_Load_Sfnt_Table(fw->face, static_cast<FT_ULong>(tag), 0, nullptr, &table_bytes);
  if (error) return static_cast<int32_t>(error);
  const uint64_t table_size = static_cast<uint64_t>(table_bytes);
  const uint64_t start = static_cast<uint64_t>(offset);
  if (table_size > fw->font_bytes || (!tag && table_size != fw->font_bytes) ||
      start > table_size || length > table_size - start) return -KWFEX_GVA_ST_OVERFLOW;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  if (!length) {
    /* The query result is a little-endian u64, even at an unaligned VA. */
    rc = kwfex_tg_write_u64_checked(out_va, table_size);
  } else {
    uint8_t *buffer = static_cast<uint8_t *>(kwfex_ft_priv_alloc(static_cast<size_t>(length)));
    if (!buffer) return -KWFEX_GVA_ST_OVERFLOW;
    FT_ULong read_bytes = static_cast<FT_ULong>(length);
    error = FT_Load_Sfnt_Table(fw->face, static_cast<FT_ULong>(tag), static_cast<FT_Long>(start), buffer, &read_bytes);
    if (error || static_cast<uint64_t>(read_bytes) != length || generation != g_pending_generation) {
      kwfex_ft_priv_free(buffer);
      if (error) return static_cast<int32_t>(error);
      return -KWFEX_GVA_ST_PROT;
    }
    rc = kwfex_tg_write_struct_checked(out_va, buffer, static_cast<int32_t>(length));
    kwfex_ft_priv_free(buffer);
  }
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[10]; /* Count successful requests, not the internal query/read calls. */
  return 0;
}

/* Return an SFNT table's tag and length, or the table count when tag is
 * omitted from the FreeType call. The output is two little-endian u64s. */
extern "C" int32_t m2r_sfnt_table_info(
    uint64_t face_handle, uint32_t index, uint32_t count_only, uint64_t out_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || !fw->font_bytes || count_only > 1u || !result_outside_arenas(out_va, 16u))
    return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = kwfex_raw_preflight_write_span(out_va, 16u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  FT_ULong tag = 0u, length = 0u;
  const FT_Error error = FT_Sfnt_Table_Info(fw->face, static_cast<FT_UInt>(index), count_only ? nullptr : &tag, &length);
  if (error) return static_cast<int32_t>(error);
  const uint64_t values[2] = {static_cast<uint64_t>(tag), static_cast<uint64_t>(length)};
  if (values[0] > UINT32_MAX || values[1] > fw->font_bytes || generation != g_pending_generation)
    return -KWFEX_GVA_ST_PROT;
  uint8_t bytes[16];
  for (uint32_t j = 0u; j < 2u; ++j)
    for (uint32_t i = 0u; i < 8u; ++i) bytes[j * 8u + i] = static_cast<uint8_t>(values[j] >> (i * 8u));

  /* The live transport has a single pending span. After preflighting the
   * entire record, consume each slice before requesting the next one. */
  rc = kwfex_tg_write_struct_checked(out_va, bytes, static_cast<int32_t>(sizeof(bytes)));
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[11]; /* Count successful requests only. */
  return 0;
}

/* Return one SFNT name as a 16-byte header followed by its raw string, or
 * just the header with the name count when count_only is set. */
extern "C" int32_t m2r_sfnt_name(
    uint64_t face_handle, uint32_t index, uint32_t count_only, uint64_t out_va) {
  static_assert(sizeof(FT_UShort) == 2u && sizeof(FT_UInt) == 4u, "SFNT name field sizes required");
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || count_only > 1u || !result_outside_arenas(out_va, 16u))
    return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  const FT_UInt count = FT_Get_Sfnt_Name_Count(fw->face);
  FT_SfntName name = {};
  if (!count_only) {
    const FT_Error error = FT_Get_Sfnt_Name(fw->face, static_cast<FT_UInt>(index), &name);
    if (error) return static_cast<int32_t>(error);
    if (name.string_len > 65535u || (name.string_len && !name.string)) return -KWFEX_GVA_ST_OVERFLOW;
  }
  const uint32_t string_len = count_only ? 0u : static_cast<uint32_t>(name.string_len);
  const uint32_t total = 16u + string_len;
  if (generation != g_pending_generation || !result_outside_arenas(out_va, total))
    return -KWFEX_GVA_ST_PROT;
  int32_t rc = kwfex_raw_preflight_write_span(out_va, total);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  uint8_t *record = static_cast<uint8_t *>(kwfex_ft_priv_alloc(total));
  if (!record) return -KWFEX_GVA_ST_OVERFLOW;
  const uint16_t ids[4] = {name.platform_id, name.encoding_id, name.language_id, name.name_id};
  for (uint32_t i = 0u; i < 4u; ++i) {
    record[i * 2u] = static_cast<uint8_t>(ids[i]);
    record[i * 2u + 1u] = static_cast<uint8_t>(ids[i] >> 8u);
  }
  for (uint32_t i = 0u; i < 4u; ++i) {
    record[8u + i] = static_cast<uint8_t>(string_len >> (i * 8u));
    record[12u + i] = static_cast<uint8_t>(static_cast<uint32_t>(count) >> (i * 8u));
  }
  for (uint32_t i = 0u; i < string_len; ++i) record[16u + i] = name.string[i];
  rc = kwfex_tg_write_struct_checked(out_va, record, static_cast<int32_t>(total));
  kwfex_ft_priv_free(record);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[12]; /* Count successful requests only. */
  return 0;
}

#if defined(__wasm64__)
/* Copy only the representation of each named scalar or scalar array.
 * Struct padding and FreeType's private pointers never enter the record. */
template <typename T>
static inline void copy_sfnt_field(uint8_t *slot, size_t offset, const T &field) {
  const uint8_t *src = reinterpret_cast<const uint8_t *>(&field);
  for (size_t i = 0u; i < sizeof(T); ++i) slot[offset + i] = src[i];
}

#define M2_SFNT_FIELD(field) copy_sfnt_field(slot, offsetof(table_type, field), src->field)
static bool copy_sfnt_table(uint8_t *slot, FT_Sfnt_Tag tag, const void *table) {
  switch (tag) {
  case FT_SFNT_HEAD: {
    using table_type = TT_Header;
    const table_type *src = static_cast<const table_type *>(table);
    M2_SFNT_FIELD(Table_Version); M2_SFNT_FIELD(Font_Revision);
    M2_SFNT_FIELD(CheckSum_Adjust); M2_SFNT_FIELD(Magic_Number);
    M2_SFNT_FIELD(Flags); M2_SFNT_FIELD(Units_Per_EM);
    M2_SFNT_FIELD(Created); M2_SFNT_FIELD(Modified);
    M2_SFNT_FIELD(xMin); M2_SFNT_FIELD(yMin); M2_SFNT_FIELD(xMax); M2_SFNT_FIELD(yMax);
    M2_SFNT_FIELD(Mac_Style); M2_SFNT_FIELD(Lowest_Rec_PPEM);
    M2_SFNT_FIELD(Font_Direction); M2_SFNT_FIELD(Index_To_Loc_Format); M2_SFNT_FIELD(Glyph_Data_Format);
    return true;
  }
  case FT_SFNT_MAXP: {
    using table_type = TT_MaxProfile;
    const table_type *src = static_cast<const table_type *>(table);
    M2_SFNT_FIELD(version); M2_SFNT_FIELD(numGlyphs); M2_SFNT_FIELD(maxPoints);
    M2_SFNT_FIELD(maxContours); M2_SFNT_FIELD(maxCompositePoints); M2_SFNT_FIELD(maxCompositeContours);
    M2_SFNT_FIELD(maxZones); M2_SFNT_FIELD(maxTwilightPoints); M2_SFNT_FIELD(maxStorage);
    M2_SFNT_FIELD(maxFunctionDefs); M2_SFNT_FIELD(maxInstructionDefs); M2_SFNT_FIELD(maxStackElements);
    M2_SFNT_FIELD(maxSizeOfInstructions); M2_SFNT_FIELD(maxComponentElements); M2_SFNT_FIELD(maxComponentDepth);
    return true;
  }
  case FT_SFNT_OS2: {
    using table_type = TT_OS2;
    const table_type *src = static_cast<const table_type *>(table);
    M2_SFNT_FIELD(version); M2_SFNT_FIELD(xAvgCharWidth); M2_SFNT_FIELD(usWeightClass);
    M2_SFNT_FIELD(usWidthClass); M2_SFNT_FIELD(fsType);
    M2_SFNT_FIELD(ySubscriptXSize); M2_SFNT_FIELD(ySubscriptYSize);
    M2_SFNT_FIELD(ySubscriptXOffset); M2_SFNT_FIELD(ySubscriptYOffset);
    M2_SFNT_FIELD(ySuperscriptXSize); M2_SFNT_FIELD(ySuperscriptYSize);
    M2_SFNT_FIELD(ySuperscriptXOffset); M2_SFNT_FIELD(ySuperscriptYOffset);
    M2_SFNT_FIELD(yStrikeoutSize); M2_SFNT_FIELD(yStrikeoutPosition); M2_SFNT_FIELD(sFamilyClass);
    M2_SFNT_FIELD(panose);
    M2_SFNT_FIELD(ulUnicodeRange1); M2_SFNT_FIELD(ulUnicodeRange2);
    M2_SFNT_FIELD(ulUnicodeRange3); M2_SFNT_FIELD(ulUnicodeRange4); M2_SFNT_FIELD(achVendID);
    M2_SFNT_FIELD(fsSelection); M2_SFNT_FIELD(usFirstCharIndex); M2_SFNT_FIELD(usLastCharIndex);
    M2_SFNT_FIELD(sTypoAscender); M2_SFNT_FIELD(sTypoDescender); M2_SFNT_FIELD(sTypoLineGap);
    M2_SFNT_FIELD(usWinAscent); M2_SFNT_FIELD(usWinDescent);
    M2_SFNT_FIELD(ulCodePageRange1); M2_SFNT_FIELD(ulCodePageRange2);
    M2_SFNT_FIELD(sxHeight); M2_SFNT_FIELD(sCapHeight); M2_SFNT_FIELD(usDefaultChar);
    M2_SFNT_FIELD(usBreakChar); M2_SFNT_FIELD(usMaxContext);
    M2_SFNT_FIELD(usLowerOpticalPointSize); M2_SFNT_FIELD(usUpperOpticalPointSize);
    return true;
  }
  case FT_SFNT_HHEA: {
    using table_type = TT_HoriHeader;
    const table_type *src = static_cast<const table_type *>(table);
    if (src->long_metrics || src->short_metrics) return false;
    M2_SFNT_FIELD(Version); M2_SFNT_FIELD(Ascender); M2_SFNT_FIELD(Descender); M2_SFNT_FIELD(Line_Gap);
    M2_SFNT_FIELD(advance_Width_Max); M2_SFNT_FIELD(min_Left_Side_Bearing);
    M2_SFNT_FIELD(min_Right_Side_Bearing); M2_SFNT_FIELD(xMax_Extent);
    M2_SFNT_FIELD(caret_Slope_Rise); M2_SFNT_FIELD(caret_Slope_Run); M2_SFNT_FIELD(caret_Offset);
    M2_SFNT_FIELD(Reserved); M2_SFNT_FIELD(metric_Data_Format); M2_SFNT_FIELD(number_Of_HMetrics);
    return true;
  }
  case FT_SFNT_VHEA: {
    using table_type = TT_VertHeader;
    const table_type *src = static_cast<const table_type *>(table);
    if (src->long_metrics || src->short_metrics) return false;
    M2_SFNT_FIELD(Version); M2_SFNT_FIELD(Ascender); M2_SFNT_FIELD(Descender); M2_SFNT_FIELD(Line_Gap);
    M2_SFNT_FIELD(advance_Height_Max); M2_SFNT_FIELD(min_Top_Side_Bearing);
    M2_SFNT_FIELD(min_Bottom_Side_Bearing); M2_SFNT_FIELD(yMax_Extent);
    M2_SFNT_FIELD(caret_Slope_Rise); M2_SFNT_FIELD(caret_Slope_Run); M2_SFNT_FIELD(caret_Offset);
    M2_SFNT_FIELD(Reserved); M2_SFNT_FIELD(metric_Data_Format); M2_SFNT_FIELD(number_Of_VMetrics);
    return true;
  }
  case FT_SFNT_POST: {
    using table_type = TT_Postscript;
    const table_type *src = static_cast<const table_type *>(table);
    M2_SFNT_FIELD(FormatType); M2_SFNT_FIELD(italicAngle);
    M2_SFNT_FIELD(underlinePosition); M2_SFNT_FIELD(underlineThickness); M2_SFNT_FIELD(isFixedPitch);
    M2_SFNT_FIELD(minMemType42); M2_SFNT_FIELD(maxMemType42); M2_SFNT_FIELD(minMemType1); M2_SFNT_FIELD(maxMemType1);
    return true;
  }
  case FT_SFNT_PCLT: {
    using table_type = TT_PCLT;
    const table_type *src = static_cast<const table_type *>(table);
    M2_SFNT_FIELD(Version); M2_SFNT_FIELD(FontNumber); M2_SFNT_FIELD(Pitch); M2_SFNT_FIELD(xHeight);
    M2_SFNT_FIELD(Style); M2_SFNT_FIELD(TypeFamily); M2_SFNT_FIELD(CapHeight); M2_SFNT_FIELD(SymbolSet);
    M2_SFNT_FIELD(TypeFace); M2_SFNT_FIELD(CharacterComplement); M2_SFNT_FIELD(FileName);
    M2_SFNT_FIELD(StrokeWeight); M2_SFNT_FIELD(WidthType); M2_SFNT_FIELD(SerifStyle); M2_SFNT_FIELD(Reserved);
    return true;
  }
  default: return false;
  }
}
#undef M2_SFNT_FIELD
#endif

/* LP64 public table image: seven u16 sizes, two reserved bytes, then seven
 * 256-byte slots. A missing table has size zero and an all-zero slot. */
extern "C" int32_t m2r_sfnt_tables(uint64_t face_handle, uint64_t out_va) {
#if defined(__wasm64__)
  static_assert(sizeof(void *) == 8u && sizeof(long) == 8u &&
      FT_SFNT_HEAD == 0 && FT_SFNT_MAXP == 1 && FT_SFNT_OS2 == 2 && FT_SFNT_HHEA == 3 &&
      FT_SFNT_VHEA == 4 && FT_SFNT_POST == 5 && FT_SFNT_PCLT == 6, "LP64 SFNT table ABI required");
  static_assert(sizeof(TT_Header) <= 256u && sizeof(TT_MaxProfile) <= 256u && sizeof(TT_OS2) <= 256u &&
      sizeof(TT_HoriHeader) <= 256u && sizeof(TT_VertHeader) <= 256u &&
      sizeof(TT_Postscript) <= 256u && sizeof(TT_PCLT) <= 256u, "SFNT table slot overflow");
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || !result_outside_arenas(out_va, 1808u)) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = kwfex_raw_preflight_write_span(out_va, 1808u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  const uint16_t sizes[7] = {sizeof(TT_Header), sizeof(TT_MaxProfile), sizeof(TT_OS2), sizeof(TT_HoriHeader),
      sizeof(TT_VertHeader), sizeof(TT_Postscript), sizeof(TT_PCLT)};
  uint8_t record[1808] = {};
  for (uint32_t i = 0u; i < 7u; ++i) {
    const FT_Sfnt_Tag tag = static_cast<FT_Sfnt_Tag>(i);
    const void *table = FT_Get_Sfnt_Table(fw->face, tag);
    if (!table) continue;
    if (!copy_sfnt_table(record + 16u + i * 256u, tag, table)) return -KWFEX_GVA_ST_PROT;
    record[i * 2u] = static_cast<uint8_t>(sizes[i]);
    record[i * 2u + 1u] = static_cast<uint8_t>(sizes[i] >> 8u);
  }
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  rc = kwfex_tg_write_struct_checked(out_va, record, static_cast<int32_t>(sizeof(record)));
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[13];
  return 0;
#else
  (void)face_handle; (void)out_va;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}

/* The inputs are glyph indices, and the current face size supplies scaling
 * for DEFAULT and UNFITTED. This query never changes the slot or its cache. */
extern "C" int32_t m2r_get_kerning(
    uint64_t face_handle, uint32_t left, uint32_t right, uint32_t mode, uint64_t out_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || !result_outside_arenas(out_va, 16u) ||
      (mode != FT_KERNING_DEFAULT && mode != FT_KERNING_UNFITTED && mode != FT_KERNING_UNSCALED))
    return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = kwfex_raw_preflight_write_span(out_va, 16u);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  FT_Vector kerning = {};
  ++g_pub_ft_calls[5];
  const FT_Error error = FT_Get_Kerning(fw->face, static_cast<FT_UInt>(left),
      static_cast<FT_UInt>(right), static_cast<FT_UInt>(mode), &kerning);
  if (error) return -70 - static_cast<int32_t>(error);
  /* Publish one checked 16-byte span in the x86 signed i64 layout. */
  const uint64_t values[2] = {
    static_cast<uint64_t>(static_cast<int64_t>(kerning.x)),
    static_cast<uint64_t>(static_cast<int64_t>(kerning.y))
  };
  uint8_t bytes[16];
  for (unsigned j = 0u; j < 2u; ++j)
    for (unsigned i = 0u; i < 8u; ++i)
      bytes[j * 8u + i] = static_cast<uint8_t>(values[j] >> (8u * i));
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  rc = kwfex_tg_write_struct_checked(out_va, bytes, static_cast<int32_t>(sizeof(bytes)));
  if (rc != 0) return rc;
  return generation == g_pending_generation ? 0 : -KWFEX_GVA_ST_PROT;
}

#if defined(__wasm64__)
static inline uint16_t outline_wire_u16(const uint8_t *p) {
  return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8u));
}
static inline uint32_t outline_wire_u32(const uint8_t *p) {
  uint32_t v = 0u;
  for (uint32_t i = 0u; i < 4u; ++i) v |= static_cast<uint32_t>(p[i]) << (i * 8u);
  return v;
}
static inline uint64_t outline_wire_u64(const uint8_t *p) {
  uint64_t v = 0u;
  for (uint32_t i = 0u; i < 8u; ++i) v |= static_cast<uint64_t>(p[i]) << (i * 8u);
  return v;
}

/* Match FreeType's contour decomposition: conic controls may be consecutive,
 * while cubic controls occur in pairs followed by an on-curve point or close
 * the contour. High tag bits are retained for the native rasterizer. */
static bool valid_raster_outline(const FT_Outline &outline) {
  constexpr FT_Pos coord_limit = static_cast<FT_Pos>(1) << 26;
  for (int i = 0; i < outline.n_points; ++i) {
    const FT_Vector &p = outline.points[i];
    if (p.x < -coord_limit || p.x > coord_limit || p.y < -coord_limit || p.y > coord_limit ||
        FT_CURVE_TAG(static_cast<uint8_t>(outline.tags[i])) == 3) return false;
  }
  int first = 0;
  for (int c = 0; c < outline.n_contours; ++c) {
    const int last = outline.contours[c];
    if (last < first || last >= outline.n_points) return false;
    int limit = last;
    const auto tag_at = [&outline](int i) { return FT_CURVE_TAG(static_cast<uint8_t>(outline.tags[i])); };
    const int initial = tag_at(first);
    if (initial == FT_CURVE_TAG_CUBIC) return false;
    int i = first + 1;
    if (initial == FT_CURVE_TAG_CONIC) {
      const int end_tag = tag_at(last);
      if (end_tag == FT_CURVE_TAG_ON) --limit;
      else if (end_tag != FT_CURVE_TAG_CONIC) return false;
      i = first;
    }
    while (i <= limit) {
      const int tag = tag_at(i++);
      if (tag == FT_CURVE_TAG_ON) continue;
      if (tag == FT_CURVE_TAG_CONIC) {
        if (i <= limit && tag_at(i) != FT_CURVE_TAG_ON && tag_at(i) != FT_CURVE_TAG_CONIC) return false;
        if (i <= limit && tag_at(i) == FT_CURVE_TAG_ON) ++i;
      } else {
        if (i > limit || tag_at(i) != FT_CURVE_TAG_CUBIC) return false;
        ++i;
        if (i <= limit && tag_at(i++) != FT_CURVE_TAG_ON) return false;
      }
    }
    first = last + 1;
  }
  return first == outline.n_points;
}
#endif

/* Rasterize an x86 LP64 outline into its existing gray or mono bitmap. All
 * guest pointers are copied and validated; FreeType sees only private data. */
extern "C" int32_t m2r_outline_bitmap(
    uint64_t lib_handle, uint64_t outline_va, uint64_t bitmap_va, uint64_t out_va, uint32_t bytes) {
#if defined(__wasm64__)
  static_assert(sizeof(void *) == 8u && sizeof(long) == 8u &&
      sizeof(FT_Vector) == 16u && offsetof(FT_Vector, y) == 8u &&
      sizeof(FT_Outline) == 40u && offsetof(FT_Outline, points) == 8u &&
      offsetof(FT_Outline, tags) == 16u && offsetof(FT_Outline, contours) == 24u &&
      offsetof(FT_Outline, flags) == 32u && sizeof(FT_Bitmap) == 40u &&
      offsetof(FT_Bitmap, buffer) == 16u && offsetof(FT_Bitmap, num_grays) == 24u &&
      offsetof(FT_Bitmap, pixel_mode) == 26u && offsetof(FT_Bitmap, palette) == 32u,
      "LP64 outline and bitmap ABI required");
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  FT_Library lib = static_cast<FT_Library>(kwfex_tg_handle_resolve(&g_ft_handles, lib_handle, 1u));
  const auto valid_span = [](uint64_t va, uint64_t len) {
    return va && len && va <= UINT64_MAX - len;
  };
  if (!lib || !valid_span(outline_va, sizeof(FT_Outline)) || !valid_span(bitmap_va, sizeof(FT_Bitmap)) ||
      !bytes || bytes > KWFEX_FT_MAX_FONT_BYTES || !result_outside_arenas(out_va, bytes))
    return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  uint8_t oh[sizeof(FT_Outline)], bh[sizeof(FT_Bitmap)];
  int32_t rc = kwfex_tg_read_struct_checked(outline_va, oh, sizeof(oh));
  if (rc != 0) return rc;
  rc = kwfex_tg_read_struct_checked(bitmap_va, bh, sizeof(bh));
  if (rc != 0) return rc;
  const uint32_t nc = outline_wire_u16(oh + offsetof(FT_Outline, n_contours));
  const uint32_t np = outline_wire_u16(oh + offsetof(FT_Outline, n_points));
  const uint64_t points_va = outline_wire_u64(oh + offsetof(FT_Outline, points));
  const uint64_t tags_va = outline_wire_u64(oh + offsetof(FT_Outline, tags));
  const uint64_t contours_va = outline_wire_u64(oh + offsetof(FT_Outline, contours));
  const uint32_t flags = outline_wire_u32(oh + offsetof(FT_Outline, flags));
  const uint32_t rows = outline_wire_u32(bh + offsetof(FT_Bitmap, rows));
  const uint32_t width = outline_wire_u32(bh + offsetof(FT_Bitmap, width));
  const uint32_t pitch = outline_wire_u32(bh + offsetof(FT_Bitmap, pitch));
  const uint64_t buffer_va = outline_wire_u64(bh + offsetof(FT_Bitmap, buffer));
  constexpr uint32_t allowed_flags = FT_OUTLINE_OWNER | FT_OUTLINE_EVEN_ODD_FILL | FT_OUTLINE_REVERSE_FILL |
      FT_OUTLINE_IGNORE_DROPOUTS | FT_OUTLINE_SMART_DROPOUTS | FT_OUTLINE_INCLUDE_STUBS |
      FT_OUTLINE_OVERLAP | FT_OUTLINE_HIGH_PRECISION | FT_OUTLINE_SINGLE_PASS;
  // Wine supplies geometry, pixel mode and buffer. Its num_grays and
  // palette fields need not be initialized, in either mode.
  const uint8_t pixel_mode = bh[offsetof(FT_Bitmap, pixel_mode)];
  if (pixel_mode != FT_PIXEL_MODE_GRAY && pixel_mode != FT_PIXEL_MODE_MONO)
    return -KWFEX_GVA_ST_PROT;
  // Avoid width + 7 overflow when rounding a monochrome row to bytes.
  const uint32_t row_bytes = pixel_mode == FT_PIXEL_MODE_GRAY ? width :
      width / 8u + static_cast<uint32_t>((width & 7u) != 0u);
  if (!nc || nc > 1024u || !np || np > 4096u || nc > np || (flags & ~allowed_flags) ||
      !rows || !width || !pitch || pitch > INT32_MAX || row_bytes > pitch ||
      static_cast<uint64_t>(rows) * pitch != bytes || buffer_va != out_va)
    return -KWFEX_GVA_ST_PROT;
  const uint32_t point_bytes = np * static_cast<uint32_t>(sizeof(FT_Vector));
  const uint32_t contour_bytes = nc * static_cast<uint32_t>(sizeof(FT_UShort));
  const ft_output_span_t inputs[] = {
    {outline_va, sizeof(oh)}, {bitmap_va, sizeof(bh)}, {points_va, point_bytes},
    {tags_va, np}, {contours_va, contour_bytes}
  };
  for (size_t i = 0u; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
    if (!valid_span(inputs[i].va, inputs[i].bytes) ||
        spans_overlap(out_va, bytes, inputs[i].va, inputs[i].bytes)) return -KWFEX_GVA_ST_PROT;
  }
  rc = kwfex_raw_preflight_write_span(out_va, bytes);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  /* One aligned private allocation holds both the copied outline and the
   * original bitmap, including row padding. */
  const size_t contour_off = (static_cast<size_t>(point_bytes) + np + alignof(FT_UShort) - 1u) &
      ~(static_cast<size_t>(alignof(FT_UShort)) - 1u);
  const size_t pixel_off = contour_off + contour_bytes;
  // Preserve the unused low bits of the last mono byte in each row.
  const uint32_t tail_bytes = pixel_mode == FT_PIXEL_MODE_MONO && (width & 7u) ? rows : 0u;
  uint8_t *storage = static_cast<uint8_t *>(kwfex_ft_priv_alloc(pixel_off + bytes + tail_bytes));
  if (!storage) return -KWFEX_GVA_ST_OVERFLOW;
  const auto finish = [storage](int32_t status) { kwfex_ft_priv_free(storage); return status; };
  FT_Outline outline = {};
  outline.n_contours = static_cast<FT_UShort>(nc);
  outline.n_points = static_cast<FT_UShort>(np);
  outline.points = reinterpret_cast<FT_Vector *>(storage);
  outline.tags = storage + point_bytes;
  outline.contours = reinterpret_cast<FT_UShort *>(storage + contour_off);
  outline.flags = static_cast<int>(flags & ~static_cast<uint32_t>(FT_OUTLINE_OWNER));
  uint8_t *pixels = storage + pixel_off;
  if ((rc = kwfex_tg_read_struct_checked(points_va, outline.points, static_cast<int32_t>(point_bytes))) != 0 ||
      (rc = kwfex_tg_read_struct_checked(tags_va, outline.tags, static_cast<int32_t>(np))) != 0 ||
      (rc = kwfex_tg_read_struct_checked(contours_va, outline.contours, static_cast<int32_t>(contour_bytes))) != 0 ||
      (rc = kwfex_tg_read_struct_checked(out_va, pixels, static_cast<int32_t>(bytes))) != 0)
    return finish(rc);
  if (generation != g_pending_generation) return finish(-KWFEX_GVA_ST_PROT);
  if (!valid_raster_outline(outline)) return finish(FT_Err_Invalid_Outline);
  FT_Error error = FT_Outline_Check(&outline);
  if (error) return finish(static_cast<int32_t>(error));
  uint8_t *tails = pixels + bytes;
  if (tail_bytes) {
    for (uint32_t y = 0u; y < rows; ++y)
      tails[y] = pixels[static_cast<size_t>(y) * pitch + row_bytes - 1u];
  }
  FT_Bitmap bitmap = {};
  bitmap.rows = rows;
  bitmap.width = width;
  bitmap.pitch = static_cast<int>(pitch);
  bitmap.buffer = pixels;
  bitmap.num_grays = pixel_mode == FT_PIXEL_MODE_GRAY ? 256u : 0u;
  bitmap.pixel_mode = pixel_mode;
  error = FT_Outline_Get_Bitmap(lib, &outline, &bitmap);
  if (error) return finish(static_cast<int32_t>(error));
  if (generation != g_pending_generation) return finish(-KWFEX_GVA_ST_PROT);
  if (tail_bytes) {
    const uint8_t mask = static_cast<uint8_t>(0xffu << (8u - (width & 7u)));
    for (uint32_t y = 0u; y < rows; ++y) {
      uint8_t &last = pixels[static_cast<size_t>(y) * pitch + row_bytes - 1u];
      last = static_cast<uint8_t>((last & mask) | (tails[y] & static_cast<uint8_t>(~mask)));
    }
  }
  // Never write mono row padding back to the guest.
  if (pixel_mode == FT_PIXEL_MODE_MONO && row_bytes != pitch) {
    for (uint32_t y = 0u; y < rows; ++y) {
      const uint32_t offset = y * pitch; /* rows * pitch == bytes <= 1 MiB */
      rc = kwfex_tg_write_struct_checked(out_va + offset, pixels + offset, static_cast<int32_t>(row_bytes));
      if (rc != 0 || generation != g_pending_generation)
        return finish(rc != 0 ? rc : -KWFEX_GVA_ST_PROT);
    }
  } else {
    rc = kwfex_tg_write_struct_checked(out_va, pixels, static_cast<int32_t>(bytes));
  }
  kwfex_ft_priv_free(storage);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  ++g_pub_ft_calls[14];
  return 0;
#else
  (void)lib_handle; (void)outline_va; (void)bitmap_va; (void)out_va; (void)bytes;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}

#include "ft_library_info.inc"
#include "ft_wine_properties.inc"
#include "ft_winfnt.inc"
#include "ft_advances.inc"
#include "ft_glyph_names.inc"

extern "C" int32_t m2r_init_library(uint64_t out_lib_handle_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  if (!result_outside_arenas(out_lib_handle_va, 8u)) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  const int32_t pf = preflight_output(out_lib_handle_va, 8u);
  if (pf != 0) return pf;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  /* A library owns its modules and their properties. Sharing one library
   * across handles lets one caller's property changes affect another. */
  FT_Library lib = nullptr;
  const FT_Error error = FT_New_Library(&g_ft_mem, &lib);
  if (error || !lib) {
    if (lib) FT_Done_Library(lib);
    return -20;
  }
  FT_Add_Default_Modules(lib);
  /* FT_Add_Default_Modules has no error return. The configured modules must
   * all be present before this library is published. */
  if (!FT_Get_Module(lib, "truetype") || !FT_Get_Module(lib, "sfnt") || !FT_Get_Module(lib, "smooth")) {
    FT_Done_Library(lib);
    return -20;
  }
  if (generation != g_pending_generation) {
    FT_Done_Library(lib);
    return -KWFEX_GVA_ST_PROT;
  }
  const uint64_t h = kwfex_tg_handle_alloc(&g_ft_handles, lib, 1u);
  if (h == 0u) {
    FT_Done_Library(lib);
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (h == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(lib))) {
    kwfex_tg_handle_free(&g_ft_handles, h, 1u);
    FT_Done_Library(lib);
    return -11;
  }
  const int32_t rc = kwfex_tg_write_u64_checked(out_lib_handle_va, h);
  if (rc != 0 || generation != g_pending_generation) {
    kwfex_tg_handle_free(&g_ft_handles, h, 1u);
    FT_Done_Library(lib);
    return rc != 0 ? rc : -KWFEX_GVA_ST_PROT;
  }
  return 0;
}

extern "C" int32_t m2r_done_library(uint64_t lib_handle) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  FT_Library lib = static_cast<FT_Library>(kwfex_tg_handle_resolve(&g_ft_handles, lib_handle, 1u));
  if (!lib) return -KWFEX_GVA_ST_PROT;
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_FACES; ++i)
    if (g_ft_faces[i].face && g_ft_faces[i].lib_handle == lib_handle)
      return -KWFEX_GVA_ST_PROT;
  /* Each handle owns one library. Refuse an unexpected alias before
   * FT_Done_Library can destroy faces belonging to another owner. */
  for (uint32_t i = 0u; i < KWFEX_TG_MAX_HANDLES; ++i) {
    const kwfex_tg_handle_slot_t *slot = &g_ft_handles.slots[i];
    if (slot->used && slot->kind == 1u && slot->ptr == lib &&
        i + 1u != static_cast<uint32_t>(lib_handle)) return -KWFEX_GVA_ST_PROT;
  }
  const FT_Error error = FT_Done_Library(lib);
  if (error) return -80 - static_cast<int32_t>(error);
  return kwfex_tg_handle_free(&g_ft_handles, lib_handle, 1u);
}

/* Host-only shutdown, after guest execution has stopped. In contrast to
 * m2r_done_face, this never reads or writes GuestVA: public views may already
 * have been unmapped. Keep the handle table initialized so freed generations
 * stay invalid if the host later creates another library. */
extern "C" int32_t m2r_dispose_private(void) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  if (!g_init_done) return 0;

  uint64_t face_handles[KWFEX_FT_MAX_FACES] = {};
  /* Check ownership before freeing anything. A library must not destroy a
   * face still owned by another handle, and aliases must not be freed twice. */
  for (uint32_t i = 0u; i < KWFEX_TG_MAX_HANDLES; ++i) {
    const kwfex_tg_handle_slot_t *slot = &g_ft_handles.slots[i];
    if (!slot->used) continue;
    if (!slot->ptr || !slot->gen) return -KWFEX_GVA_ST_PROT;
    const uint64_t handle = (static_cast<uint64_t>(slot->gen) << 32u) | (i + 1u);
    if (slot->kind == 1u) {
      for (uint32_t j = 0u; j < i; ++j) {
        const kwfex_tg_handle_slot_t *other = &g_ft_handles.slots[j];
        if (other->used && other->kind == 1u && other->ptr == slot->ptr)
          return -KWFEX_GVA_ST_PROT;
      }
    } else if (slot->kind == 2u) {
      uint32_t f = 0u;
      while (f < KWFEX_FT_MAX_FACES && slot->ptr != &g_ft_faces[f]) ++f;
      if (f == KWFEX_FT_MAX_FACES || face_handles[f]) return -KWFEX_GVA_ST_PROT;
      const ft_priv_face_wrap_t *fw = &g_ft_faces[f];
      if (!fw->face || !fw->font_buf ||
          !kwfex_tg_handle_resolve(&g_ft_handles, fw->lib_handle, 1u))
        return -KWFEX_GVA_ST_PROT;
      face_handles[f] = handle;
    } else {
      return -KWFEX_GVA_ST_PROT;
    }
  }
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_FACES; ++i) {
    const ft_priv_face_wrap_t *fw = &g_ft_faces[i];
    if ((fw->face != nullptr) != (face_handles[i] != 0u) ||
        (!fw->face && fw->font_buf)) return -KWFEX_GVA_ST_PROT;
    if (!fw->face) continue;
    for (uint32_t j = 0u; j < i; ++j) {
      const ft_priv_face_wrap_t *other = &g_ft_faces[j];
      if (other->face == fw->face || other->font_buf == fw->font_buf)
        return -KWFEX_GVA_ST_PROT;
    }
  }

  m2r_invalidate_pending_glyphs();
  uint32_t faces = 0u, libraries = 0u;
  int32_t failure = 0;
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_FACES; ++i) {
    if (!face_handles[i]) continue;
    ft_priv_face_wrap_t *fw = &g_ft_faces[i];
    const FT_Error error = FT_Done_Face(fw->face);
    if (error) {
      if (!failure) failure = -30 - static_cast<int32_t>(error);
      continue;
    }
    ++faces;
    kwfex_ft_priv_free(fw->font_buf);
    *fw = {};
    const int32_t rc = kwfex_tg_handle_free(&g_ft_handles, face_handles[i], 2u);
    if (rc != 0 && !failure) failure = rc;
  }
  for (uint32_t i = 0u; i < KWFEX_TG_MAX_HANDLES; ++i) {
    const kwfex_tg_handle_slot_t *slot = &g_ft_handles.slots[i];
    if (!slot->used || slot->kind != 1u) continue;
    const uint64_t handle = (static_cast<uint64_t>(slot->gen) << 32u) | (i + 1u);
    bool has_face = false;
    for (uint32_t f = 0u; f < KWFEX_FT_MAX_FACES; ++f)
      if (g_ft_faces[f].face && g_ft_faces[f].lib_handle == handle) has_face = true;
    /* If a face could not be closed, leave its library and handle intact. */
    if (has_face) {
      if (!failure) failure = -KWFEX_GVA_ST_PROT;
      continue;
    }
    const FT_Error error = FT_Done_Library(static_cast<FT_Library>(slot->ptr));
    if (error) {
      if (!failure) failure = -80 - static_cast<int32_t>(error);
      continue;
    }
    ++libraries;
    const int32_t rc = kwfex_tg_handle_free(&g_ft_handles, handle, 1u);
    if (rc != 0 && !failure) failure = rc;
  }
  return failure ? failure : static_cast<int32_t>((libraries << 16u) | faces);
}

static int32_t new_memory_face_indexed(
    uint64_t packed_args_va, uint64_t live_epoch,
    uint64_t lmm_arena_va, uint32_t lmm_arena_cap,
    uint64_t out_face_handle_va, uint64_t out_face_va_slot, uint32_t collection_index) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  /* Only the low 16-bit collection index is supported. Negative probes
   * and the named-instance bits of FreeType's face_index are not accepted. */
  if (collection_index > 0xffffu) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  kwfex_tg_args_FT_New_Memory_Face_lp64 args;
  kwfex_ft_face_min_lp64 caller_face;
  kwfex_tg_retained_buf_lp64 rb;
  /* Capture and validate metadata once. Authorize the retained span only
   * after the fixed outputs, so an output fault never stages the font. */
  int32_t rc = kwfex_tg_validate_FT_New_Memory_Face_stage_retained(
      packed_args_va, &args, &g_ft_handles, live_epoch, &rb, &caller_face, nullptr);
  if (rc != 0) return rc;

  FT_Library lib = static_cast<FT_Library>(
      kwfex_tg_handle_resolve(&g_ft_handles, args.lib_handle, 1u));
  if (!lib) return -KWFEX_GVA_ST_PROT;

  if (rb.size == 0u || rb.size > KWFEX_FT_MAX_FONT_BYTES) return -KWFEX_GVA_ST_OVERFLOW;

  uint32_t face_slot = 0u;
  while (face_slot < KWFEX_FT_MAX_FACES && g_ft_faces[face_slot].face) ++face_slot;
  if (face_slot == KWFEX_FT_MAX_FACES) return -KWFEX_GVA_ST_OVERFLOW;
  ft_priv_face_wrap_t *fw = &g_ft_faces[face_slot];
  /* Check the known outputs before copying the font. The name always writes
   * at least its terminator; its exact length is known after opening the
   * face. In particular, never
   * preflight the arena capacity: a large arena can contain thousands of pages
   * that this operation will never publish. The exact name length is known
   * only after FreeType opens the face. */
  ft_lmm_plan_t plan = lmm_plan(fw, lmm_arena_va, lmm_arena_cap);
  const uint64_t face_va = lmm_reserve(&plan, sizeof(kwfex_ft_face_min_lp64));
  const uint64_t name_va = lmm_reserve(&plan, 128u);
  if (!face_va || !name_va) return -KWFEX_GVA_ST_OVERFLOW;
  if (!out_face_handle_va || !out_face_va_slot ||
      !full_outputs_disjoint(lmm_arena_va, lmm_arena_cap, out_face_handle_va, out_face_va_slot))
    return -KWFEX_GVA_ST_PROT;
  const ft_output_span_t fixed_outputs[] = {
    {face_va, sizeof(kwfex_ft_face_min_lp64)},
    {name_va, 1u},
    {out_face_handle_va, 8u}, {out_face_va_slot, 8u},
  };
  if ((rc = preflight_outputs(fixed_outputs, sizeof(fixed_outputs) / sizeof(fixed_outputs[0]))) != 0) return rc;

  if ((rc = kwfex_raw_preflight_read_span(rb.base.data, rb.size)) != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  /* The private allocator splits and coalesces freed blocks. Each face owns
   * its snapshot even when two opens use the same mutable GuestVA. */
  uint8_t *font_buf = static_cast<uint8_t *>(kwfex_ft_priv_alloc(static_cast<size_t>(rb.size)));
  if (!font_buf) return -KWFEX_GVA_ST_OVERFLOW;
  /* Read real TrueType font bytes from Linux-MM GuestVA using multi-page
   * span-batched reads (up to 16 pages = 64 KiB per page_slice_read_span call,
   * cutting cold host crossings ~10-15x vs 4 KiB loops on contiguous PFNs!). */
  {
    const uint32_t total = static_cast<uint32_t>(rb.size);
    uint32_t pos = 0u;
    uint64_t off = 0u;
    while (pos < total) {
      const uint32_t rem = total - pos;
      const int32_t req = static_cast<int32_t>(rem > 65536u ? 65536u : rem);
      const int32_t n = kwfex_raw_page_slice_read_span(
          rb.base.data + static_cast<uint64_t>(pos), req, &off);
      if (n <= 0 || n > req) {
        kwfex_ft_priv_free(font_buf);
        return -KWFEX_GVA_ST_UNMAPPED;
      }
      kwfex_back_copy_b2p(font_buf + pos, off, n);
      pos += static_cast<uint32_t>(n);
    }
  }

  if (generation != g_pending_generation) {
    kwfex_ft_priv_free(font_buf);
    return -KWFEX_GVA_ST_PROT;
  }
  FT_Face face = nullptr;
  const FT_Error ferr = FT_New_Memory_Face(
      lib, font_buf, static_cast<FT_Long>(rb.size), static_cast<FT_Long>(collection_index), &face);
  if (ferr != 0 || !face) {
    if (face) FT_Done_Face(face);
    kwfex_ft_priv_free(font_buf);
    return -30 - static_cast<int32_t>(ferr);
  }

  const char *fam = face->family_name ? face->family_name : "";
  const uint32_t name_bytes = cstr_output_bytes(fam, 128u);
  if (!name_bytes) {
    FT_Done_Face(face);
    kwfex_ft_priv_free(font_buf);
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if ((rc = preflight_output(name_va, name_bytes)) != 0) {
    FT_Done_Face(face);
    kwfex_ft_priv_free(font_buf);
    return rc;
  }
  if (generation != g_pending_generation) {
    FT_Done_Face(face);
    kwfex_ft_priv_free(font_buf);
    return -KWFEX_GVA_ST_PROT;
  }
  /* No guest store or arena/handle allocation occurs until every output is
   * checked. Reserve the handle before writing so exhaustion is atomic too. */
  const uint64_t fh = kwfex_tg_handle_alloc(&g_ft_handles, fw, 2u);
  if (fh == 0u) {
    FT_Done_Face(face);
    kwfex_ft_priv_free(font_buf);
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  auto discard = [face, font_buf, fh](int32_t err) {
    kwfex_tg_handle_free(&g_ft_handles, fh, 2u);
    FT_Done_Face(face);
    kwfex_ft_priv_free(font_buf);
    return err;
  };
  if (fh == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(fw))) return discard(-11);

  guest_layout<const char *> pub_name;
  pub_name.data = 0u;
  if ((rc = kwfex_tg_publish_cstr_checked(name_va, 128u, fam, &pub_name)) < 0) {
    return discard(rc);
  }

  kwfex_ft_face_min_lp64 out_face;
  out_face.num_glyphs = static_cast<uint64_t>(face->num_glyphs);
  out_face.glyph_slot.data = 0u;
  out_face.family_name = pub_name;
  if ((rc = kwfex_tg_write_struct_checked(face_va, &out_face, sizeof(out_face))) != 0) {
    return discard(rc);
  }

  if ((rc = kwfex_tg_write_u64_checked(out_face_handle_va, fh)) != 0) return discard(rc);
  if ((rc = kwfex_tg_write_u64_checked(out_face_va_slot, face_va)) != 0) return discard(rc);
  fw->face = face;
  forget_size(fw);
  fw->pending.valid = false;
  fw->font_buf = font_buf;
  fw->font_bytes = static_cast<uint32_t>(rb.size);
  fw->lib_handle = args.lib_handle;
  fw->glyph_started = false;
  fw->empty_view_published = false;
  fw->char_size = {};
  fw->outline = {};
  fw->face_va = face_va;
  lmm_commit(&plan);
  return KWFEX_GVA_ST_OK;
}

extern "C" int32_t m2r_new_memory_face(
    uint64_t packed_args_va, uint64_t live_epoch,
    uint64_t lmm_arena_va, uint32_t lmm_arena_cap,
    uint64_t out_face_handle_va, uint64_t out_face_va_slot) {
  return new_memory_face_indexed(packed_args_va, live_epoch, lmm_arena_va, lmm_arena_cap,
                                 out_face_handle_va, out_face_va_slot, 0u);
}

extern "C" int32_t m2r_new_memory_face_indexed(
    uint64_t packed_args_va, uint64_t live_epoch,
    uint64_t lmm_arena_va, uint32_t lmm_arena_cap,
    uint64_t out_face_handle_va, uint64_t out_face_va_slot, uint32_t collection_index) {
  return new_memory_face_indexed(packed_args_va, live_epoch, lmm_arena_va, lmm_arena_cap,
                                 out_face_handle_va, out_face_va_slot, collection_index);
}

#if defined(__wasm64__)
static inline const ft_lmm_arena_ctx_t *get_pub_view(const ft_priv_face_wrap_t *fw, uint64_t lmm_arena_va, uint32_t lmm_arena_cap) {
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_ARENAS; ++i) {
    const ft_lmm_arena_ctx_t *ctx = &fw->arenas[i];
    if (ctx->base_va == lmm_arena_va && ctx->cap == lmm_arena_cap && ctx->pub_slot_va && ctx->pub_face_va && ctx->pub_size_va) return ctx;
  }
  return 0u;
}
static inline int32_t preflight_pub_slot_header(uint64_t slot_update_va) {
  static_assert(offsetof(FT_GlyphSlotRec, linearVertAdvance) ==
      offsetof(FT_GlyphSlotRec, linearHoriAdvance) + sizeof(FT_Fixed), "linear advances contiguous");
  int32_t rc = kwfex_raw_preflight_write_span(slot_update_va + offsetof(FT_GlyphSlotRec, face), sizeof(FT_Face));
  if (rc != 0) return rc;
  rc = kwfex_raw_preflight_write_span(slot_update_va + offsetof(FT_GlyphSlotRec, glyph_index), sizeof(FT_UInt));
  if (rc != 0) return rc;
  rc = kwfex_raw_preflight_write_span(slot_update_va + offsetof(FT_GlyphSlotRec, linearHoriAdvance), 2u * sizeof(FT_Fixed));
  if (rc != 0) return rc;
  rc = kwfex_raw_preflight_write_span(
      slot_update_va + offsetof(FT_GlyphSlotRec, metrics), sizeof(FT_Glyph_Metrics));
  if (rc != 0) return rc;
  rc = kwfex_raw_preflight_write_span(
      slot_update_va + offsetof(FT_GlyphSlotRec, advance), sizeof(FT_Vector));
  if (rc != 0) return rc;
  return kwfex_raw_preflight_write_span(
      slot_update_va + offsetof(FT_GlyphSlotRec, format), sizeof(FT_Glyph_Format));
}
static inline int32_t write_pub_slot_header(uint64_t slot_update_va, uint64_t face_va, const FT_GlyphSlot s) {
  int32_t rc = kwfex_tg_write_u64_checked(slot_update_va + offsetof(FT_GlyphSlotRec, face), face_va);
  if (rc != 0) return rc;
  rc = kwfex_tg_write_struct_checked(slot_update_va + offsetof(FT_GlyphSlotRec, glyph_index), &s->glyph_index, sizeof(s->glyph_index));
  if (rc != 0) return rc;
  const FT_Fixed linear[2] = {s->linearHoriAdvance, s->linearVertAdvance};
  rc = kwfex_tg_write_struct_checked(slot_update_va + offsetof(FT_GlyphSlotRec, linearHoriAdvance), linear, sizeof(linear));
  if (rc != 0) return rc;
  rc = kwfex_tg_write_struct_checked(
      slot_update_va + offsetof(FT_GlyphSlotRec, metrics), &s->metrics, static_cast<int32_t>(sizeof(s->metrics)));
  if (rc != 0) return rc;
  rc = kwfex_tg_write_struct_checked(
      slot_update_va + offsetof(FT_GlyphSlotRec, advance), &s->advance, static_cast<int32_t>(sizeof(s->advance)));
  if (rc != 0) return rc;
  return kwfex_tg_write_struct_checked(
      slot_update_va + offsetof(FT_GlyphSlotRec, format), &s->format, static_cast<int32_t>(sizeof(s->format)));
}
static inline int32_t preflight_pub_slot_bitmap(uint64_t slot_update_va) {
  static_assert(
      offsetof(FT_GlyphSlotRec, bitmap_top) == offsetof(FT_GlyphSlotRec, bitmap_left) + 4u,
      "FT_GlyphSlotRec bitmap_left/bitmap_top must be contiguous 32-bit ints");
  int32_t rc = kwfex_raw_preflight_write_span(
      slot_update_va + offsetof(FT_GlyphSlotRec, bitmap), sizeof(FT_Bitmap));
  if (rc != 0) return rc;
  return kwfex_raw_preflight_write_span(
      slot_update_va + offsetof(FT_GlyphSlotRec, bitmap_left), 8u);
}
static inline int32_t write_pub_slot_bitmap(uint64_t slot_update_va, const FT_GlyphSlot s, uint64_t buf_va) {
  FT_Bitmap bmp;
  volatile uint8_t *vb = reinterpret_cast<volatile uint8_t *>(&bmp);
  for (size_t i = 0u; i < sizeof(bmp); ++i) vb[i] = 0u;
  bmp.rows = s->bitmap.rows;
  bmp.width = s->bitmap.width;
  bmp.pitch = s->bitmap.pitch;
  bmp.buffer = reinterpret_cast<decltype(bmp.buffer)>(static_cast<uintptr_t>(buf_va));
  bmp.num_grays = s->bitmap.num_grays;
  bmp.pixel_mode = s->bitmap.pixel_mode;
  bmp.palette_mode = s->bitmap.palette_mode;
  bmp.palette = nullptr;
  int32_t rc = kwfex_tg_write_struct_checked(
      slot_update_va + offsetof(FT_GlyphSlotRec, bitmap), &bmp, static_cast<int32_t>(sizeof(bmp)));
  if (rc != 0) return rc;
  const int32_t lt[2] = { s->bitmap_left, s->bitmap_top };
  return kwfex_tg_write_struct_checked(
      slot_update_va + offsetof(FT_GlyphSlotRec, bitmap_left), lt, 8);
}
#endif

/* Change the selected charmap on a face with one complete op-12 view.
 * FreeType owns the maps; the public view receives only the matching arena
 * record address. No size, glyph or outline state is changed. */
extern "C" int32_t m2r_change_charmap(
    uint64_t face_handle, uint32_t by_encoding, uint32_t selector, uint64_t arena_va, uint32_t arena_cap) {
#if defined(__wasm64__)
  static_assert(sizeof(FT_CharMap) == 8u && sizeof(FT_CharMapRec) == 16u, "LP64 charmap ABI required");
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face || !fw->empty_view_published || by_encoding > 1u ||
      !arena_va || !arena_cap || arena_va > UINT64_MAX - arena_cap) return -KWFEX_GVA_ST_PROT;
  const ft_lmm_arena_ctx_t *view = get_pub_view(fw, arena_va, arena_cap);
  if (!view) return -KWFEX_GVA_ST_PROT;
  uint32_t views = 0u;
  for (uint32_t i = 0u; i < KWFEX_FT_MAX_ARENAS; ++i)
    if (fw->arenas[i].pub_face_va) ++views;
  if (views != 1u || fw->face->num_charmaps < 0 || fw->face->num_charmaps > 64 ||
      view->pub_charmap_count != static_cast<uint32_t>(fw->face->num_charmaps))
    return -KWFEX_GVA_ST_PROT;
  const uint32_t count = view->pub_charmap_count;
  const auto in_arena = [arena_va, arena_cap](uint64_t va, uint64_t bytes) {
    return va >= arena_va && va - arena_va <= arena_cap && bytes <= arena_cap - (va - arena_va);
  };
  if (!in_arena(view->pub_face_va, sizeof(FT_FaceRec)) ||
      (count && (!fw->face->charmaps ||
        !in_arena(view->pub_charmaps_va, static_cast<uint64_t>(count) * sizeof(FT_CharMap)) ||
        !in_arena(view->pub_charmap_records_va, static_cast<uint64_t>(count) * sizeof(FT_CharMapRec)))))
    return -KWFEX_GVA_ST_PROT;
  const FT_CharMap previous = fw->face->charmap;
  bool previous_bound = !previous;
  for (uint32_t i = 0u; i < count; ++i) {
    const FT_CharMap map = fw->face->charmaps[i];
    if (!map || map->face != fw->face) return -KWFEX_GVA_ST_PROT;
    if (map == previous) previous_bound = true;
  }
  if (!previous_bound) return -KWFEX_GVA_ST_PROT;
  if (!by_encoding && selector >= count) return static_cast<int32_t>(FT_Err_Invalid_Argument);
  /* All public FT_Encoding tags fit in 31 bits; avoid an out-of-range enum cast. */
  if (by_encoding && selector > INT32_MAX) return static_cast<int32_t>(FT_Err_Invalid_Argument);
  const uint64_t field_va = view->pub_face_va + offsetof(FT_FaceRec, charmap);
  const uint64_t generation = g_pending_generation;
  int32_t rc = kwfex_raw_preflight_write_span(field_va, sizeof(FT_CharMap));
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;

  ++g_pub_ft_calls[9];
  const FT_Error error = by_encoding ? FT_Select_Charmap(fw->face, static_cast<FT_Encoding>(selector)) :
      FT_Set_Charmap(fw->face, fw->face->charmaps[selector]);
  /* Both FreeType selection functions change only face->charmap. Restore
   * that exact private pointer on any failure, including a null selection. */
  const auto restore = [fw, previous]() { fw->face->charmap = previous; };
  if (error) {
    restore();
    return static_cast<int32_t>(error);
  }
  uint32_t selected = count;
  for (uint32_t i = 0u; i < count; ++i)
    if (fw->face->charmaps[i] == fw->face->charmap) { selected = i; break; }
  if (generation != g_pending_generation || selected == count ||
      (!by_encoding && selected != selector) ||
      (by_encoding && static_cast<uint32_t>(fw->face->charmap->encoding) != selector)) {
    restore();
    return -KWFEX_GVA_ST_PROT;
  }
  const uint64_t selected_va = view->pub_charmap_records_va + static_cast<uint64_t>(selected) * sizeof(FT_CharMapRec);
  rc = kwfex_tg_write_u64_checked(field_va, selected_va);
  if (rc != 0 || generation != g_pending_generation) {
    restore();
    return rc != 0 ? rc : -KWFEX_GVA_ST_PROT;
  }
  /* A character-keyed pending load refers to the old mapping. The current
   * glyph and index-bound outline remain valid after changing the charmap. */
  if (fw->face->charmap != previous) fw->pending.valid = false;
  return 0;
#else
  (void)face_handle; (void)by_encoding; (void)selector; (void)arena_va; (void)arena_cap;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}

/* Set the size of an already published full view. This operation never loads
 * or renders a glyph and never changes the arena plan or the public slot. */
extern "C" int32_t m2r_set_pixel_sizes(
    uint64_t face_handle, uint32_t pixel_size, uint64_t arena_va, uint32_t arena_cap) {
#if defined(__wasm64__)
  static_assert(sizeof(void *) == 8u && sizeof(long) == 8u, "LP64 FreeType view required");
  ft_face_call_guard guard;
  if (!guard.acquired) {
    /* A callback can invalidate an in-flight operation's size and pending
     * state. The caller's generation check prevents it from being restored. */
    m2r_invalidate_pending_glyphs();
    return -KWFEX_GVA_ST_PROT;
  }
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  fw->pending.valid = false;
  fw->outline.valid = false;
  ft_size_result_guard size_guard(fw);
  if (!pixel_size || pixel_size > 65535u) return -KWFEX_GVA_ST_PROT;
  const ft_lmm_arena_ctx_t *view = get_pub_view(fw, arena_va, arena_cap);
  if (!view) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  /* A cache hit still needs current write permission for this exact record.
   * Check before changing FreeType's private size. */
  int32_t rc = kwfex_raw_preflight_write_span(view->pub_size_va, sizeof(FT_SizeRec));
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  const FT_Error error = pub_set_size(fw, pixel_size, true);
  if (error != 0) return -40 - static_cast<int32_t>(error);
  if (!size_matches(fw, pixel_size) || generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  rc = write_pub_size(view->pub_size_va, view->pub_face_va, fw->face);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  size_guard.commit();
  return 0;
#else
  (void)face_handle; (void)pixel_size; (void)arena_va; (void)arena_cap;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}

/* Set a square point size on an existing full view. Preserve the original
 * 26.6 values and DPI, including zero defaults, for later glyph loads. */
extern "C" int32_t m2r_set_char_size(
    uint64_t face_handle, int64_t width, int64_t height, uint32_t hdpi, uint32_t vdpi,
    uint64_t arena_va, uint32_t arena_cap) {
#if defined(__wasm64__)
  static_assert(sizeof(FT_F26Dot6) == 8u && sizeof(FT_UInt) == 4u, "LP64 FreeType size ABI required");
  ft_face_call_guard guard;
  if (!guard.acquired) {
    m2r_invalidate_pending_glyphs();
    return -KWFEX_GVA_ST_PROT;
  }
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  fw->pending.valid = false;
  fw->outline.valid = false;
  ft_size_result_guard size_guard(fw);
  /* Mirror FreeType's zero defaults and minimum point size to check the
   * supported square subset. Pass the original request to FreeType. */
  if (width < 0 || height < 0 || width > INT32_MAX || height > INT32_MAX ||
      hdpi > 65535u || vdpi > 65535u) return -KWFEX_GVA_ST_PROT;
  int64_t w = width, h = height;
  uint32_t xdpi = hdpi, ydpi = vdpi;
  if (!w) w = h;
  if (!h) h = w;
  if (w < 64) w = 64;
  if (h < 64) h = 64;
  if (!xdpi) xdpi = ydpi;
  if (!ydpi) ydpi = xdpi;
  if (!xdpi) xdpi = ydpi = 72u;
  if (w != h || xdpi != ydpi ||
      (static_cast<uint64_t>(w) * xdpi + 36u) / 72u > UINT64_C(65535) * 64u)
    return -KWFEX_GVA_ST_PROT;
  const ft_lmm_arena_ctx_t *view = get_pub_view(fw, arena_va, arena_cap);
  if (!view) return -KWFEX_GVA_ST_PROT;
  const uint64_t generation = g_pending_generation;
  int32_t rc = kwfex_raw_preflight_write_span(view->pub_size_va, sizeof(FT_SizeRec));
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  forget_size(fw);
  ++g_pub_ft_calls[6];
  const FT_Error error = FT_Set_Char_Size(fw->face, static_cast<FT_F26Dot6>(width),
      static_cast<FT_F26Dot6>(height), static_cast<FT_UInt>(hdpi), static_cast<FT_UInt>(vdpi));
  if (error) return -40 - static_cast<int32_t>(error);
  const FT_Size size = fw->face->size;
  if (!size || size->face != fw->face || !size->metrics.x_ppem ||
      size->metrics.x_ppem != size->metrics.y_ppem ||
      size->metrics.x_scale != size->metrics.y_scale || generation != g_pending_generation)
    return -KWFEX_GVA_ST_PROT;
  fw->char_size = {width, height, hdpi, vdpi, size->metrics.y_ppem, true};
  fw->set_size_identity = size;
  fw->set_size_px = size->metrics.y_ppem;
  fw->set_size_valid = true;
  rc = write_pub_size(view->pub_size_va, view->pub_face_va, fw->face);
  if (rc != 0) return rc;
  if (generation != g_pending_generation) return -KWFEX_GVA_ST_PROT;
  size_guard.commit();
  return 0;
#else
  (void)face_handle; (void)width; (void)height; (void)hdpi; (void)vdpi;
  (void)arena_va; (void)arena_cap;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}

/* FreeType copies the matrix and translation into its private face. The wire
 * uses signed i64; accept signed 32-bit 16.16 coefficients and 26.6 offsets. */
extern "C" int32_t m2r_set_transform(
    uint64_t face_handle, int64_t xx, int64_t xy, int64_t yx, int64_t yy, int64_t dx, int64_t dy) {
#if defined(__wasm64__)
  static_assert(sizeof(FT_Fixed) == 8u && sizeof(FT_Pos) == 8u, "LP64 FreeType transform ABI required");
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  fw->pending.valid = false;
  fw->outline.valid = false;
  const int64_t values[] = {xx, xy, yx, yy, dx, dy};
  for (unsigned i = 0u; i < sizeof(values) / sizeof(values[0]); ++i)
    if (values[i] < INT32_MIN || values[i] > INT32_MAX) return -KWFEX_GVA_ST_PROT;
  FT_Matrix matrix = {static_cast<FT_Fixed>(xx), static_cast<FT_Fixed>(xy),
      static_cast<FT_Fixed>(yx), static_cast<FT_Fixed>(yy)};
  FT_Vector delta = {static_cast<FT_Pos>(dx), static_cast<FT_Pos>(dy)};
  ++g_pub_ft_calls[7];
  FT_Set_Transform(fw->face, &matrix, &delta);
  return 0;
#else
  (void)face_handle; (void)xx; (void)xy; (void)yx; (void)yy; (void)dx; (void)dy;
  return -KWFEX_GVA_ST_UNMAPPED;
#endif
}

extern "C" int32_t m2r_load_char_publish(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_code,
    uint64_t lmm_arena_va, uint32_t lmm_arena_cap, uint64_t out_slot_va_slot) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  fw->pending.valid = false;
  fw->outline.valid = false;
  ft_size_result_guard size_guard(fw);
  const uint64_t generation = g_pending_generation;

  FT_Error ferr = pub_set_size(fw, pixel_size);
  if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
  ferr = pub_load_char(fw, char_code);
  if (ferr != 0) return -50 - static_cast<int32_t>(ferr);

  const FT_GlyphSlot s = fw->face->glyph;
  const FT_Outline *ol = &s->outline;
  const uint32_t n_pts = ol->n_points > 0 ? static_cast<uint32_t>(ol->n_points) : 0u;
  const uint32_t n_cnt = ol->n_contours > 0 ? static_cast<uint32_t>(ol->n_contours) : 0u;

  ft_lmm_plan_t plan = lmm_plan(fw, lmm_arena_va, lmm_arena_cap);
  if (!plan.ctx) return -KWFEX_GVA_ST_OVERFLOW;
  const uint32_t ci = plan.ctx->next_compact;
  ft_compact_buffers_t compact = plan.ctx->compact[ci];
  const uint64_t slot_va = lmm_buffer(&plan, &compact.slot, sizeof(ft_real_slot_lp64));
  const uint64_t ol_va = lmm_buffer(&plan, &compact.outline, sizeof(ft_real_outline_lp64));
  const uint64_t pts_va = lmm_buffer(&plan, &compact.data.points, n_pts * 16u);
  const uint64_t tags_va = lmm_buffer(&plan, &compact.data.tags, n_pts);
  const uint64_t cnts_va = lmm_buffer(&plan, &compact.data.contours, n_cnt * 2u);
  if (!slot_va || !ol_va || (n_pts && (!pts_va || !tags_va)) || (n_cnt && !cnts_va)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }

  /* Check every actual write before publishing or advancing the arena. */
  int32_t rc = 0;
  const ft_output_span_t outputs[] = {
    {slot_va, sizeof(ft_real_slot_lp64)}, {ol_va, sizeof(ft_real_outline_lp64)},
    {pts_va, n_pts * 16u}, {tags_va, n_pts}, {cnts_va, n_cnt * 2u},
  };
  if ((rc = preflight_outputs(outputs, sizeof(outputs) / sizeof(outputs[0]))) != 0) return rc;
  if ((rc = kwfex_raw_preflight_write_span(fw->face_va + 8u, 8u)) != 0) return rc;
  if ((rc = kwfex_raw_preflight_write_span(out_slot_va_slot, 8u)) != 0) return rc;
#if defined(__wasm64__)
  const ft_lmm_arena_ctx_t *view = get_pub_view(fw, lmm_arena_va, lmm_arena_cap);
  const uint64_t slot_update_va = view ? view->pub_slot_va : 0u;
  if (slot_update_va) {
    if (!fw->face->size) return -KWFEX_GVA_ST_PROT;
    if ((rc = kwfex_raw_preflight_write_span(view->pub_size_va, sizeof(FT_SizeRec))) != 0) return rc;
    if ((rc = preflight_pub_slot_header(slot_update_va)) != 0) return rc;
    if ((rc = kwfex_raw_preflight_write_span(
            slot_update_va + offsetof(FT_GlyphSlotRec, outline), sizeof(FT_Outline))) != 0) return rc;
  }
#endif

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

#if defined(__wasm64__)
  if (slot_update_va) {
    if ((rc = write_pub_size(view->pub_size_va, view->pub_face_va, fw->face)) != 0) return rc;
    if ((rc = write_pub_slot_header(slot_update_va, view->pub_face_va, s)) != 0) return rc;
    FT_Outline pub_ol_full;
    volatile uint8_t *vo = reinterpret_cast<volatile uint8_t *>(&pub_ol_full);
    for (size_t i = 0u; i < sizeof(pub_ol_full); ++i) vo[i] = 0u;
    pub_ol_full.n_contours = ol->n_contours;
    pub_ol_full.n_points = ol->n_points;
    pub_ol_full.points = reinterpret_cast<decltype(pub_ol_full.points)>(static_cast<uintptr_t>(pts_va));
    pub_ol_full.tags = reinterpret_cast<decltype(pub_ol_full.tags)>(static_cast<uintptr_t>(tags_va));
    pub_ol_full.contours = reinterpret_cast<decltype(pub_ol_full.contours)>(static_cast<uintptr_t>(cnts_va));
    pub_ol_full.flags = ol->flags;
    if ((rc = kwfex_tg_write_struct_checked(
            slot_update_va + offsetof(FT_GlyphSlotRec, outline), &pub_ol_full, static_cast<int32_t>(sizeof(pub_ol_full)))) != 0) return rc;
  }
#endif

  /* Update FT_Face.glyph_slot LP64 GuestVA pointer in Linux-MM! */
  if ((rc = kwfex_tg_write_u64_checked(fw->face_va + 8u, slot_va)) != 0) return rc;
  if ((rc = kwfex_tg_write_u64_checked(out_slot_va_slot, slot_va)) != 0) return rc;
  lmm_commit(&plan);
  plan.ctx->compact[ci] = compact;
  plan.ctx->next_compact = ci ^ 1u;
  /* The guest receives copies, never the private outline. Render continues
   * to use the private glyph even if the guest edits its published copy. */
  if (generation == g_pending_generation && s->format == FT_GLYPH_FORMAT_OUTLINE) {
    fw->pending.arena_va = lmm_arena_va;
    fw->pending.arena_cap = lmm_arena_cap;
    fw->pending.pixel_size = pixel_size;
    fw->pending.char_code = char_code;
    fw->pending.flags = FT_LOAD_NO_BITMAP;
    fw->pending.rendered = false;
    fw->pending.valid = true;
  }
  size_guard.commit();
  return 0;
}

extern "C" int32_t m2r_get_family_name_gen(uint64_t face_handle, uint64_t packed_args_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  fw->pending.valid = false;
  fw->outline.valid = false;
  kwfex_tg_args_FT_Get_Family_Name_lp64 args;
  return kwfex_tg_validate_FT_Get_Family_Name(
      packed_args_va, &args, &g_ft_handles, fw->face->family_name ? fw->face->family_name : "");
}

extern "C" int32_t m2r_done_face(uint64_t face_handle) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  fw->pending.valid = false;
  fw->outline.valid = false;
  forget_size(fw);
  uint8_t zeros[sizeof(kwfex_ft_face_min_lp64)];
  volatile uint8_t *vz = zeros;
  for (uint32_t i = 0u; i < sizeof(zeros); ++i) vz[i] = 0u;
  const int32_t wrc = kwfex_tg_write_struct_checked(fw->face_va, zeros, sizeof(zeros));
  if (wrc != 0) return wrc;
  FT_Done_Face(fw->face);
  kwfex_ft_priv_free(fw->font_buf);
  *fw = {};
  return kwfex_tg_handle_free(&g_ft_handles, face_handle, 2u);
}

struct __attribute__((packed)) ft_real_bmp_meta_lp64 {
  uint32_t width;            /* @0 */
  uint32_t rows;             /* @4 */
  int32_t  pitch;            /* @8 */
  int32_t  bitmap_left;      /* @12 */
  int32_t  bitmap_top;       /* @16 */
  uint32_t pixel_mode;       /* @20 */
  guest_layout<uint8_t *> buffer; /* @24 */
  uint32_t byte_len;         /* @32 */
  uint32_t pad;              /* @36 */
};
static_assert(sizeof(ft_real_bmp_meta_lp64) == 40u, "ft_real_bmp_meta_lp64 == 40");

/* Real upstream FT_Render_Glyph(FT_RENDER_MODE_NORMAL) writing 8-bit grayscale
 * bitmap directly into Linux-MM via validated FastMem spans (COW_RO=-5,
 * code_flag=-6, unmapped=-1; ZERO mem0 pointer escape!). */
extern "C" int32_t m2r_render_glyph_publish(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_code,
    uint64_t lmm_arena_va, uint32_t lmm_arena_cap, uint64_t out_bmp_meta_va) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  fw->outline.valid = false;
  ft_size_result_guard size_guard(fw);
  const bool reuse = size_matches(fw, pixel_size) && fw->pending.valid && fw->pending.arena_va == lmm_arena_va &&
      fw->pending.arena_cap == lmm_arena_cap && fw->pending.pixel_size == pixel_size &&
      fw->pending.char_code == char_code && fw->pending.flags == FT_LOAD_NO_BITMAP &&
      fw->face->glyph && fw->face->glyph->format ==
          (fw->pending.rendered ? FT_GLYPH_FORMAT_BITMAP : FT_GLYPH_FORMAT_OUTLINE);
  const bool already_rendered = reuse && fw->pending.rendered;
  fw->pending.valid = false; /* One use, including on render or output failure. */
  FT_Error ferr = 0;
  if (!reuse) {
    ferr = pub_set_size(fw, pixel_size);
    if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
    ferr = pub_load_char(fw, char_code);
    if (ferr != 0) return -50 - static_cast<int32_t>(ferr);
  }
  if (!already_rendered) {
    ferr = pub_render(fw->face->glyph);
    if (ferr != 0) return -60 - static_cast<int32_t>(ferr);
  }

  const FT_GlyphSlot s = fw->face->glyph;
  uint32_t byte_len = 0u;
  int32_t rc = bitmap_output_bytes(&s->bitmap, &byte_len);
  if (rc != 0) return rc;
  ft_lmm_plan_t plan = lmm_plan(fw, lmm_arena_va, lmm_arena_cap);
  if (!plan.ctx) return -KWFEX_GVA_ST_OVERFLOW;
  const uint32_t bi = plan.ctx->next_bitmap;
  ft_guest_buffer_t bitmap_buf = plan.ctx->bitmaps[bi];
  const uint64_t buf_va = lmm_buffer(&plan, &bitmap_buf, byte_len);
  if (byte_len && !buf_va) return -KWFEX_GVA_ST_OVERFLOW;

  /* Preflight the bitmap, metadata and live slot before any guest writes. */
  if ((rc = preflight_output(buf_va, byte_len)) != 0) return rc;
  if ((rc = kwfex_raw_preflight_write_span(out_bmp_meta_va, sizeof(ft_real_bmp_meta_lp64))) != 0) return rc;
#if defined(__wasm64__)
  const ft_lmm_arena_ctx_t *view = get_pub_view(fw, lmm_arena_va, lmm_arena_cap);
  const uint64_t slot_update_va = view ? view->pub_slot_va : 0u;
  if (slot_update_va) {
    if (!fw->face->size) return -KWFEX_GVA_ST_PROT;
    if ((rc = kwfex_raw_preflight_write_span(view->pub_size_va, sizeof(FT_SizeRec))) != 0) return rc;
    if ((rc = preflight_pub_slot_header(slot_update_va)) != 0) return rc;
    if ((rc = preflight_pub_slot_bitmap(slot_update_va)) != 0) return rc;
  }
#endif

  if (byte_len) {
    if ((rc = kwfex_tg_write_struct_checked(
            buf_va, s->bitmap.buffer, static_cast<int32_t>(byte_len))) != 0) {
      return rc;
    }
  }

#if defined(__wasm64__)
  if (slot_update_va) {
    if ((rc = write_pub_size(view->pub_size_va, view->pub_face_va, fw->face)) != 0) return rc;
    if ((rc = write_pub_slot_header(slot_update_va, view->pub_face_va, s)) != 0) return rc;
    if ((rc = write_pub_slot_bitmap(slot_update_va, s, buf_va)) != 0) return rc;
  }
#endif

  ft_real_bmp_meta_lp64 meta;
  meta.width = s->bitmap.width;
  meta.rows = s->bitmap.rows;
  meta.pitch = s->bitmap.pitch;
  meta.bitmap_left = s->bitmap_left;
  meta.bitmap_top = s->bitmap_top;
  meta.pixel_mode = s->bitmap.pixel_mode;
  meta.buffer.data = buf_va;
  meta.byte_len = byte_len;
  meta.pad = 0u;
  if ((rc = kwfex_tg_write_struct_checked(out_bmp_meta_va, &meta, sizeof(meta))) != 0) return rc;
  if (byte_len) {
    lmm_commit(&plan);
    plan.ctx->bitmaps[bi] = bitmap_buf;
    plan.ctx->next_bitmap = bi ^ 1u;
  }
  size_guard.commit();
  return 0;
}

/* Matched 64-glyph load + anti-aliased render benchmark writing rendered bitmap
 * buffers into a reusable Linux-MM scratch arena via validated FastMem spans. */
extern "C" int32_t m2r_bench_render_batch(
    uint64_t face_handle, uint32_t pixel_size, uint32_t start_code, uint32_t count,
    uint64_t scratch_va, uint32_t scratch_cap) {
  ft_face_call_guard guard;
  if (!guard.acquired) return -KWFEX_GVA_ST_PROT;
  ensure_init();
  ft_priv_face_wrap_t *fw = static_cast<ft_priv_face_wrap_t *>(
      kwfex_tg_handle_resolve(&g_ft_handles, face_handle, 2u));
  if (!fw || !fw->face) return -KWFEX_GVA_ST_PROT;
  fw->pending.valid = false;
  fw->outline.valid = false;
  /* This benchmark calls FreeType directly rather than using pub_set_size. */
  forget_size(fw);
  FT_Error ferr = FT_Set_Pixel_Sizes(fw->face, 0u, pixel_size);
  if (ferr != 0) return -40 - static_cast<int32_t>(ferr);
  fw->char_size = {};
  /* Whole-batch atomic pre-write preflight BEFORE rendering/writing glyph 0! */
  int32_t pre_rc = kwfex_raw_preflight_write_span(scratch_va, scratch_cap);
  if (pre_rc != 0) return pre_rc;
  int32_t total_bytes = 0;
  for (uint32_t i = 0u; i < count; ++i) {
    fw->glyph_started = true;
    ferr = FT_Load_Char(fw->face, static_cast<FT_ULong>(start_code + i), FT_LOAD_NO_BITMAP);
    if (ferr != 0) return -50 - static_cast<int32_t>(ferr);
    const FT_GlyphSlot s = fw->face->glyph;
    ferr = FT_Render_Glyph(s, FT_RENDER_MODE_NORMAL);
    if (ferr != 0) return -60 - static_cast<int32_t>(ferr);
    const uint32_t abs_pitch = s->bitmap.pitch < 0
        ? static_cast<uint32_t>(-s->bitmap.pitch)
        : static_cast<uint32_t>(s->bitmap.pitch);
    const uint32_t byte_len = s->bitmap.rows * abs_pitch;
    if (byte_len > scratch_cap) return -KWFEX_GVA_ST_OVERFLOW;
    if (byte_len > 0u && s->bitmap.buffer) {
      const int32_t rc = kwfex_tg_write_struct_checked(
          scratch_va, s->bitmap.buffer, static_cast<int32_t>(byte_len));
      if (rc != 0) return rc;
      total_bytes += static_cast<int32_t>(byte_len);
    }
  }
  return total_bytes;
}
