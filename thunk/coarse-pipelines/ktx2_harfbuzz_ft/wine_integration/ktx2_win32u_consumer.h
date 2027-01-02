/* SPDX-License-Identifier: MIT
 *
 * KTX2-MEM1 Live Wine win32u/freetype.c Consumer Interface (KWXC ABI 10).
 *
 * Pure-MIT helper header allowing Wine's `dlls/win32u/freetype.c` (consumed by
 * PR #124 / #129 / #130) to offload:
 *   - op=9/11 : resident face load/free (keyed by (font_mem, font_size))
 *   - op=16   : GetTextExtentPoint32W / GetTextExtentExPointW
 *   - op=17   : batched UTF-16LE measure
 *   - op=18   : GetTextMetricsW + GetGlyphIndicesW
 *   - op=19   : NtGdiGetGlyphOutline (GGO_METRICS / NATIVE / GRAY8 / WINE_AA16)
 *   - op=20   : batched NtGdiGetGlyphOutline (1..64 glyphs per KWXC crossing)
 *   - op=21   : GetCharABCWidthsW / GetCharWidth32W + OpenType GPOS kerning pairs
 *
 * Zero-cost bypass: when `KWFEX_KTX2_WIN32U=0` (or unset on non-x86_64 hosts)
 * or KWXC returns non-zero, callers fall straight back to stock Wine FreeType.
 */
#ifndef KWFEX_KTX2_WIN32U_CONSUMER_H
#define KWFEX_KTX2_WIN32U_CONSUMER_H

#include <stdint.h>
#include "ktx2_contract_v1.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_ABI10_CPUID_COARSE_LEAF 0x4b575843u /* "KWXC" LE */
#define KTX2_W32_MAX_FACES            8u          /* matches ktx2_max_faces() */

enum kwfex_ktx2_w32_op {
  KTX2_W32_OP_LOAD_FONT               = 9u,
  KTX2_W32_OP_SHAPE_PARAGRAPH         = 10u,
  KTX2_W32_OP_DONE_FACE               = 11u,
  KTX2_W32_OP_EXPORT_LAYOUT           = 12u,
  KTX2_W32_OP_SHAPE_UTF16             = 13u,
  KTX2_W32_OP_SHAPE_UTF16_BATCH       = 14u,
  /* 15u reserved for KDF2 (#128) */
  KTX2_W32_OP_MEASURE_UTF16           = 16u,
  KTX2_W32_OP_MEASURE_UTF16_BATCH     = 17u,
  KTX2_W32_OP_GET_TEXT_METRICS        = 18u,
  KTX2_W32_OP_GET_GLYPH_OUTLINE       = 19u,
  KTX2_W32_OP_GET_GLYPH_OUTLINE_BATCH = 20u,
  KTX2_W32_OP_GET_CHAR_ABC_WIDTHS     = 21u,
};

typedef struct kwfex_ktx2_w32_counters_t {
  uint64_t calls;
  uint64_t fallbacks;
  uint64_t face_hits;
  uint64_t face_loads;
  uint64_t face_evictions;
  uint64_t fork_invalidations;
  uint64_t measure_calls;
  uint64_t metrics_calls;
  uint64_t metrics_cache_hits;
  uint64_t metrics_cache_misses;
  uint64_t ggo_calls;
  uint64_t ggo_cache_hits;
  uint64_t ggo_cache_misses;
  uint64_t ggo_batch_calls;
  uint64_t ggo_batch_glyphs;
  uint64_t abc_calls;
} kwfex_ktx2_w32_counters_t;

int kwfex_ktx2_w32_enabled(void);
void kwfex_ktx2_w32_reset_env_cache(void);
void kwfex_ktx2_w32_get_counters(kwfex_ktx2_w32_counters_t *out);
void kwfex_ktx2_w32_reset_counters(void);
void kwfex_ktx2_w32_dump_stats(void);

int32_t kwfex_ktx2_w32_acquire_face(
    const void *font_mem, uint32_t font_size, uint64_t *out_handle);
uint64_t kwfex_ktx2_w32_get_cached_face(const void *font_mem, uint32_t font_size);
void kwfex_ktx2_w32_evict_font_mem(const void *font_mem);
void kwfex_ktx2_w32_release_all_faces(void);

int32_t kwfex_ktx2_w32_measure_utf16(
    uint64_t face_handle, const uint16_t *text, uint32_t text_units,
    uint32_t pixel_size, uint32_t flags, uint32_t direction,
    int32_t *out_adv_26_6, int32_t *out_width_px,
    int32_t *out_ascent_px, int32_t *out_descent_px,
    int32_t *out_advances_26_6, uint32_t out_advances_cap);

int32_t kwfex_ktx2_w32_text_metrics(
    uint64_t face_handle, uint32_t pixel_size,
    const uint16_t *text, uint32_t text_units,
    uint16_t *out_gids, uint32_t out_gids_cap,
    ktx2_text_metrics_req_t *out_req);

int32_t kwfex_ktx2_w32_glyph_outline(
    uint64_t face_handle, uint32_t pixel_size, uint32_t char_or_glyph,
    uint32_t format, uint8_t *out_bitmap, uint32_t out_bitmap_cap,
    ktx2_glyph_outline_req_t *out_req);

int32_t kwfex_ktx2_w32_glyph_outline_batch(
    uint64_t face_handle, uint32_t pixel_size, uint32_t format,
    ktx2_ggo_batch_item_t *items, uint32_t item_count,
    uint8_t *out_bitmap, uint32_t out_bitmap_cap, uint32_t *out_bitmap_bytes);

int32_t kwfex_ktx2_w32_abc_widths(
    uint64_t face_handle, uint32_t pixel_size,
    uint32_t first_char, uint32_t char_count, ktx2_abc_entry_t *out_abc,
    ktx2_kern_pair_t *kern_pairs, uint32_t kern_pair_count);

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_KTX2_WIN32U_CONSUMER_H */
