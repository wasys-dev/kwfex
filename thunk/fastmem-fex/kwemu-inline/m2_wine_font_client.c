/* SPDX-License-Identifier: MIT */
/* The generated Wine function bodies carry their original LGPL notice. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_TRUETYPE_TABLES_H

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint16_t USHORT;
typedef int16_t SHORT;
static __typeof__(&FT_Get_Sfnt_Table) pFT_Get_Sfnt_Table = &FT_Get_Sfnt_Table;
static __typeof__(&FT_MulDiv) pFT_MulDiv = &FT_MulDiv;
static unsigned warnings;
#define WARN(...) do { ++warnings; fprintf(stderr, __VA_ARGS__); } while (0)

#include "wine-freetype-functions.inc"

int main(void)
{
	static const int heights[] = {
		INT_MIN, -65536, -65535, -65534, -256, -32, -1, 0, 1, 2, 8, 16,
		31, 32, 48, 64, 255, 32767, 65535, 65536, INT_MAX
	};
	enum { N = sizeof(heights) / sizeof(heights[0]), RENDER_HEIGHT = 48 };
	int ppem[N], render_ppem = 0, rc = 1;
	FT_Library library = NULL;
	FT_Face face = NULL;
	FT_Fixed version = 0;
	uint64_t hash = UINT64_C(14695981039346656037);
	size_t ink = 0;
	if (FT_Init_FreeType(&library) || FT_New_Face(library, "/DejaVuSans.ttf", 0, &face)) goto done;
	/* Wine's calculation expects both tables. Check before calling it. */
	if (!pFT_Get_Sfnt_Table(face, ft_sfnt_head) || !pFT_Get_Sfnt_Table(face, ft_sfnt_os2) ||
	    !pFT_Get_Sfnt_Table(face, ft_sfnt_hhea) || !face->units_per_EM) goto done;
	version = get_font_version(face);
	if (!version) goto done;
	for (unsigned i = 0; i < N; ++i) {
		ppem[i] = calc_ppem_for_height(face, heights[i]);
		if (ppem[i] < 1 || ppem[i] > 65535 ||
		    (heights[i] < 0 && heights[i] >= -65535 && ppem[i] != -heights[i]) ||
		    (heights[i] < -65535 && ppem[i] != 1)) goto done;
		if (heights[i] == RENDER_HEIGHT) render_ppem = ppem[i];
	}
	/* Zero height follows Wine's default of 16 pixels. */
	if (calc_ppem_for_height(face, 0) != calc_ppem_for_height(face, 16) ||
	    render_ppem < 1 || render_ppem > 256 || FT_Set_Pixel_Sizes(face, 0, render_ppem) ||
	    FT_Load_Char(face, 'W', FT_LOAD_RENDER)) goto done;
	const FT_Bitmap *bitmap = &face->glyph->bitmap;
	if (face->glyph->format != FT_GLYPH_FORMAT_BITMAP || !bitmap->buffer || !bitmap->width ||
	    !bitmap->rows || bitmap->pixel_mode != FT_PIXEL_MODE_GRAY || bitmap->num_grays != 256 ||
	    bitmap->pitch <= 0 || bitmap->width > (unsigned)bitmap->pitch ||
	    bitmap->width > 1024 || bitmap->rows > 1024) goto done;
	for (unsigned y = 0; y < bitmap->rows; ++y) for (unsigned x = 0; x < bitmap->width; ++x) {
		unsigned pixel = bitmap->buffer[(size_t)y * (unsigned)bitmap->pitch + x];
		ink += pixel != 0;
		hash = (hash ^ pixel) * UINT64_C(1099511628211);
	}
	if (!ink) goto done;
	rc = 0;
done:
	if (face && FT_Done_Face(face)) rc = 1;
	if (library && FT_Done_FreeType(library)) rc = 1;
	if (rc) {
		fprintf(stderr, "KWFEX_FT_WINE_ERROR\n");
		return rc;
	}
	printf("KWFEX_FT_WINE {\"version\":\"%08" PRIx32 "\",\"heights\":[", (uint32_t)version);
	for (unsigned i = 0; i < N; ++i) printf("%s%d", i ? "," : "", heights[i]);
	printf("],\"ppem\":[");
	for (unsigned i = 0; i < N; ++i) printf("%s%d", i ? "," : "", ppem[i]);
	printf("],\"renderHeight\":%d,\"renderPpem\":%d,\"ink\":%zu,\"pixelHash\":\"%016" PRIx64 "\",\"warnings\":%u}\n",
	       RENDER_HEIGHT, render_ppem, ink, hash, warnings);
	return 0;
}
