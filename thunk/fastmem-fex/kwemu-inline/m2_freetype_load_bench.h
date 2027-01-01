/* SPDX-License-Identifier: MIT */
#ifndef M2_FREETYPE_LOAD_BENCH_H
#define M2_FREETYPE_LOAD_BENCH_H

#include <stddef.h>
#include <ft2build.h>
#include FT_FREETYPE_H

#ifdef __cplusplus
extern "C" {
#endif

/* The caller supplies a live face already set to 32 pixels. Returns zero on
 * success and emits one KWFEX_M2_FREETYPE_BENCH JSON line. */
int m2_ft_bench(FT_Face face);

/* Independent text layout and grayscale composition, outside benchmark timing.
 * The caller supplies a live 32-pixel face. */
int m2_ft_text(FT_Face face);

/* Exercise size changes on the same live face after the text consumer. */
int m2_ft_resize(FT_Face face);

/* Resolve and load six glyph indices on the same live 32-pixel face. */
int m2_ft_indexed(FT_Face face);

/* Query kerning in all three modes without changing the live glyph or size. */
int m2_ft_kerning(FT_Face face);

/* Create and destroy independent FreeType library/face objects from font bytes. */
int m2_ft_lifecycle(const unsigned char *font, size_t bytes);

#ifdef __cplusplus
}
#endif
#endif
