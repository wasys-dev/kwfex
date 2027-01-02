/* SPDX-License-Identifier: MIT
 *
 * Host/guest compile & zero-cost-bypass + mock live-shim unit test for ktx2_win32u_consumer.c.
 * Verifies clean -std=c11 -Wall -Wextra -Werror build and exercises face cache hit/miss,
 * ops 16/18/19/20/21 marshaling, and counter updates without touching real CPUID.
 */
#define _POSIX_C_SOURCE 200809L
#include "ktx2_win32u_consumer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef KWFEX_KTX2_W32_CALL_OVERRIDE
static uint32_t g_mock_calls = 0u;
int32_t kwfex_ktx2_w32_mock_call(uint32_t op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len) {
  (void)aux_len;
  g_mock_calls++;
  if (op == KTX2_W32_OP_LOAD_FONT) {
    *(uint64_t *)(uintptr_t)aux_va = 0x100000001ull;
    return 0;
  }
  if (op == KTX2_W32_OP_DONE_FACE) return 0;
  if (op == KTX2_W32_OP_MEASURE_UTF16) {
    ktx2_measure_utf16_req_t *r = (ktx2_measure_utf16_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_MEASURE_UTF16_MAGIC) return -1;
    r->out_advance_26_6 = 1280; r->out_width_px = 20; r->out_ascent_px = 14; r->out_descent_px = -4;
    return 0;
  }
  if (op == KTX2_W32_OP_GET_TEXT_METRICS) {
    ktx2_text_metrics_req_t *r = (ktx2_text_metrics_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_TEXT_METRICS_MAGIC) return -1;
    r->out_ascent_px = 19; r->out_descent_px = -5; r->out_height_px = 23;
    return 0;
  }
  if (op == KTX2_W32_OP_GET_GLYPH_OUTLINE) {
    ktx2_glyph_outline_req_t *r = (ktx2_glyph_outline_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_GLYPH_OUTLINE_MAGIC) return -1;
    r->out_glyph_index = 36u; r->out_black_box_x = 17u; r->out_black_box_y = 18u;
    r->out_bitmap_bytes = 360u;
    return 0;
  }
  if (op == KTX2_W32_OP_GET_GLYPH_OUTLINE_BATCH) {
    ktx2_ggo_batch_req_t *r = (ktx2_ggo_batch_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_GGO_BATCH_MAGIC) return -1;
    r->out_items_done = r->item_count; r->out_bitmap_bytes = 512u;
    return 0;
  }
  if (op == KTX2_W32_OP_GET_CHAR_ABC_WIDTHS) {
    ktx2_abc_widths_req_t *r = (ktx2_abc_widths_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_ABC_WIDTHS_MAGIC) return -1;
    ktx2_abc_entry_t *abc = (ktx2_abc_entry_t *)(uintptr_t)r->out_abc_va;
    if (abc && r->char_count > 0u) { abc[0].abc_a = -1; abc[0].abc_b = 12; abc[0].abc_c = 1; abc[0].advance_26_6 = 768; }
    r->out_chars_done = r->char_count; r->out_pairs_done = r->kern_pair_count;
    return 0;
  }
  return -2;
}
#endif

int main(void) {
  uint64_t fh = 0u, fh2 = 0u;
  uint8_t dummy[16] = {0};
  uint16_t u16[2] = { 'A', 'V' };
  ktx2_abc_entry_t abc[2];
  ktx2_kern_pair_t kp = { 'A', 'V', 0 };
  ktx2_ggo_batch_item_t bi = {0};
  bi.char_or_glyph = 'A';

#ifdef KWFEX_KTX2_W32_CALL_OVERRIDE
  setenv("KWFEX_KTX2_WIN32U", "1", 1);
  if (kwfex_ktx2_w32_enabled() != 1) return 10;
  if (kwfex_ktx2_w32_acquire_face(dummy, sizeof(dummy), &fh) != 0 || fh == 0u) return 11;
  if (kwfex_ktx2_w32_acquire_face(dummy, sizeof(dummy), &fh2) != 0 || fh2 != fh) return 12;

  int32_t adv = 0, wpx = 0, asc = 0, desc = 0;
  if (kwfex_ktx2_w32_measure_utf16(fh, u16, 2u, 16u, 0u, 0u, &adv, &wpx, &asc, &desc, NULL, 0u) != 0 || wpx != 20) return 13;
  ktx2_text_metrics_req_t tm;
  if (kwfex_ktx2_w32_text_metrics(fh, 20u, NULL, 0u, NULL, 0u, &tm) != 0 || tm.out_ascent_px != 19) return 14;
  ktx2_glyph_outline_req_t go;
  if (kwfex_ktx2_w32_glyph_outline(fh, 24u, 'A', KTX2_GGO_WINE_AA16, dummy, 16u, &go) != 0 || go.out_bitmap_bytes != 360u) return 15;
  uint32_t bbytes = 0u;
  if (kwfex_ktx2_w32_glyph_outline_batch(fh, 20u, KTX2_GGO_WINE_AA16, &bi, 1u, dummy, 16u, &bbytes) != 0 || bbytes != 512u) return 16;
  memset(abc, 0, sizeof(abc));
  if (kwfex_ktx2_w32_abc_widths(fh, 24u, 'A', 2u, abc, &kp, 1u) != 0 || abc[0].abc_a != -1 || abc[0].abc_c != 1) return 17;
  kwfex_ktx2_w32_release_all_faces();

  kwfex_ktx2_w32_counters_t cnt;
  kwfex_ktx2_w32_get_counters(&cnt);
  if (cnt.face_loads != 1u || cnt.face_hits != 1u || cnt.ggo_batch_glyphs != 1u || cnt.fallbacks != 0u || cnt.calls != 6u) return 18;
  printf("KTX2_W32_CONSUMER_LIVE_SHIM_OK calls=%llu face_hits=%llu fallbacks=%llu mock_cpuid=%u\n",
         (unsigned long long)cnt.calls, (unsigned long long)cnt.face_hits, (unsigned long long)cnt.fallbacks, g_mock_calls);
  return 0;
#else
  (void)fh2;
  unsetenv("KWFEX_KTX2_WIN32U");
  if (kwfex_ktx2_w32_enabled() != 0) {
    fprintf(stderr, "expected disabled by default\n");
    return 1;
  }
  if (kwfex_ktx2_w32_acquire_face(dummy, sizeof(dummy), &fh) != -KWFEX_CF_ST_BAD_ARG) return 2;
  if (kwfex_ktx2_w32_measure_utf16(1u, u16, 2u, 16u, 0u, 0u, NULL, NULL, NULL, NULL, NULL, 0u) != -KWFEX_CF_ST_BAD_ARG) return 3;
  if (kwfex_ktx2_w32_text_metrics(1u, 16u, u16, 2u, NULL, 0u, NULL) != -KWFEX_CF_ST_BAD_ARG) return 4;
  if (kwfex_ktx2_w32_glyph_outline(1u, 16u, 'A', KTX2_GGO_WINE_AA16, NULL, 0u, NULL) != -KWFEX_CF_ST_BAD_ARG) return 5;
  if (kwfex_ktx2_w32_glyph_outline_batch(1u, 16u, KTX2_GGO_WINE_AA16, &bi, 1u, NULL, 0u, NULL) != -KWFEX_CF_ST_BAD_ARG) return 6;
  if (kwfex_ktx2_w32_abc_widths(1u, 16u, 'A', 2u, abc, &kp, 1u) != -KWFEX_CF_ST_BAD_ARG) return 7;

  kwfex_ktx2_w32_counters_t cnt;
  kwfex_ktx2_w32_get_counters(&cnt);
  if (cnt.calls != 0u || cnt.fallbacks != 0u) {
    fprintf(stderr, "expected zero calls when bypassed\n");
    return 8;
  }
  printf("KTX2_W32_CONSUMER_BYPASS_OK calls=0 fallbacks=0\n");
  return 0;
#endif
}
