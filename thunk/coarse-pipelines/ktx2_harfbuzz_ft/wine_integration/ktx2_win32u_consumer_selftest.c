/* SPDX-License-Identifier: MIT
 *
 * Host/guest compile & zero-cost-bypass sanity test for ktx2_win32u_consumer.c.
 * Verifies clean -std=c11 -Wall -Wextra -Werror build and that every hook
 * safely returns -KWFEX_CF_ST_BAD_ARG without touching CPUID when disabled.
 */
#define _POSIX_C_SOURCE 200809L
#include "ktx2_win32u_consumer.h"

#include <stdio.h>
#include <stdlib.h>

int main(void) {
  /* Default unset/0 MUST bypass cleanly with zero KWXC crossings. */
  unsetenv("KWFEX_KTX2_WIN32U");
  if (kwfex_ktx2_w32_enabled() != 0) {
    fprintf(stderr, "expected disabled by default\n");
    return 1;
  }

  uint64_t fh = 0u;
  uint8_t dummy[16] = {0};
  uint16_t u16[2] = { 'A', 'V' };
  ktx2_abc_entry_t abc[2];
  ktx2_kern_pair_t kp = { 'A', 'V', 0 };
  ktx2_ggo_batch_item_t bi = {0};
  bi.char_or_glyph = 'A';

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
}
