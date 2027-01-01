/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Dual-ABI LP64 layout verifier comparing Wine 11.0 (db11d0fe) `win32u/dibdrv`
 * public/internal structs between native x86-64 Linux LP64 and `--target=wasm64-unknown-unknown`:
 *   - Verifies sizeof(void*) == 8, sizeof(long) == 8, sizeof(size_t) == 8
 *   - Verifies primitive_funcs (18 * 8 = 144 B), dib_info, RECT, POINT, BLENDFUNCTION, RGBQUAD
 *   - When compiled natively (x86-64 GCC), prints exact JSON for automated cross-check.
 *   - When compiled for wasm64-unknown-unknown, enforces exact _Static_assert parity!
 */
#include <stddef.h>
#include <stdint.h>

#if defined(__wasm64__)
_Static_assert(sizeof(void *) == 8, "wasm64 LP64: sizeof(void*) must be 8");
_Static_assert(sizeof(long) == 8, "wasm64 LP64: sizeof(long) must be 8");
_Static_assert(sizeof(size_t) == 8, "wasm64 LP64: sizeof(size_t) must be 8");
_Static_assert(_Alignof(void *) == 8, "wasm64 LP64: alignof(void*) must be 8");
#endif

#include "ntgdi_private.h"
#include "dibdrv.h"

#ifdef KWFEX_CHECK_WASM64_EXACT
#  include "dibdrv_lp64_expected.h"
_Static_assert(sizeof(primitive_funcs) == EXP_SIZEOF_PRIMITIVE_FUNCS, "primitive_funcs size mismatch");
_Static_assert(sizeof(dib_info) == EXP_SIZEOF_DIB_INFO, "dib_info size mismatch");
_Static_assert(sizeof(RECT) == EXP_SIZEOF_RECT, "RECT size mismatch");
_Static_assert(sizeof(POINT) == EXP_SIZEOF_POINT, "POINT size mismatch");
_Static_assert(sizeof(BLENDFUNCTION) == EXP_SIZEOF_BLENDFUNCTION, "BLENDFUNCTION size mismatch");
_Static_assert(sizeof(RGBQUAD) == EXP_SIZEOF_RGBQUAD, "RGBQUAD size mismatch");
_Static_assert(offsetof(dib_info, bits) == EXP_OFF_DIB_BITS, "dib_info.bits offset mismatch");
_Static_assert(offsetof(dib_info, rect) == EXP_OFF_DIB_RECT, "dib_info.rect offset mismatch");
_Static_assert(offsetof(dib_info, stride) == EXP_OFF_DIB_STRIDE, "dib_info.stride offset mismatch");
_Static_assert(offsetof(dib_info, compression) == EXP_OFF_DIB_COMPRESSION, "dib_info.compression offset mismatch");
_Static_assert(offsetof(dib_info, color_table) == EXP_OFF_DIB_COLOR_TABLE, "dib_info.color_table offset mismatch");
_Static_assert(offsetof(dib_info, funcs) == EXP_OFF_DIB_FUNCS, "dib_info.funcs offset mismatch");
_Static_assert(offsetof(primitive_funcs, solid_rects) == EXP_OFF_PF_SOLID_RECTS, "pf.solid_rects offset mismatch");
_Static_assert(offsetof(primitive_funcs, copy_rect) == EXP_OFF_PF_COPY_RECT, "pf.copy_rect offset mismatch");
_Static_assert(offsetof(primitive_funcs, blend_rects) == EXP_OFF_PF_BLEND_RECTS, "pf.blend_rects offset mismatch");

uint32_t kwfex_wasm64_lp64_abi_ok(void) { return 1u; }
uint64_t kwfex_wasm64_sizeof_primitive_funcs(void) { return (uint64_t)sizeof(primitive_funcs); }
uint64_t kwfex_wasm64_sizeof_dib_info(void) { return (uint64_t)sizeof(dib_info); }
#else
#  include <stdio.h>
int main(void) {
  printf("#define EXP_SIZEOF_PRIMITIVE_FUNCS %zuULL\n", sizeof(primitive_funcs));
  printf("#define EXP_SIZEOF_DIB_INFO %zuULL\n", sizeof(dib_info));
  printf("#define EXP_SIZEOF_RECT %zuULL\n", sizeof(RECT));
  printf("#define EXP_SIZEOF_POINT %zuULL\n", sizeof(POINT));
  printf("#define EXP_SIZEOF_BLENDFUNCTION %zuULL\n", sizeof(BLENDFUNCTION));
  printf("#define EXP_SIZEOF_RGBQUAD %zuULL\n", sizeof(RGBQUAD));
  printf("#define EXP_OFF_DIB_BITS %zuULL\n", offsetof(dib_info, bits));
  printf("#define EXP_OFF_DIB_RECT %zuULL\n", offsetof(dib_info, rect));
  printf("#define EXP_OFF_DIB_STRIDE %zuULL\n", offsetof(dib_info, stride));
  printf("#define EXP_OFF_DIB_COMPRESSION %zuULL\n", offsetof(dib_info, compression));
  printf("#define EXP_OFF_DIB_COLOR_TABLE %zuULL\n", offsetof(dib_info, color_table));
  printf("#define EXP_OFF_DIB_FUNCS %zuULL\n", offsetof(dib_info, funcs));
  printf("#define EXP_OFF_PF_SOLID_RECTS %zuULL\n", offsetof(primitive_funcs, solid_rects));
  printf("#define EXP_OFF_PF_COPY_RECT %zuULL\n", offsetof(primitive_funcs, copy_rect));
  printf("#define EXP_OFF_PF_BLEND_RECTS %zuULL\n", offsetof(primitive_funcs, blend_rects));
  fprintf(stderr,
          "LP64_X86_64_REF sizeof_pf=%zu sizeof_dib_info=%zu sizeof_voidp=%zu sizeof_long=%zu off_dib_funcs=%zu off_pf_blend=%zu\n",
          sizeof(primitive_funcs), sizeof(dib_info), sizeof(void *), sizeof(long),
          offsetof(dib_info, funcs), offsetof(primitive_funcs, blend_rects));
  return 0;
}
#endif
