/* SPDX-License-Identifier: MIT */
/* The generated Wine function bodies carry their original LGPL notice. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_MODULE_H
#include FT_OUTLINE_H
#include FT_TRUETYPE_TABLES_H

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint16_t USHORT;
typedef int16_t SHORT;
typedef uint32_t DWORD, UINT;
typedef int32_t BOOL, INT;
typedef uint8_t BYTE;
static __typeof__(&FT_Get_Sfnt_Table) pFT_Get_Sfnt_Table = &FT_Get_Sfnt_Table;
static __typeof__(&FT_MulDiv) pFT_MulDiv = &FT_MulDiv;
static __typeof__(&FT_Outline_Transform) pFT_Outline_Transform = &FT_Outline_Transform;
static __typeof__(&FT_Outline_Translate) pFT_Outline_Translate = &FT_Outline_Translate;
static __typeof__(&FT_Outline_Get_Bitmap) pFT_Outline_Get_Bitmap = &FT_Outline_Get_Bitmap;
static FT_Library library;
static unsigned warnings;
#define WARN(...) do { ++warnings; fprintf(stderr, __VA_ARGS__); } while (0)
#define FIXME(...) do { ++warnings; fprintf(stderr, __VA_ARGS__); } while (0)
#define GDI_ERROR UINT32_MAX
#define GGO_GRAY2_BITMAP 4
#define GGO_GRAY4_BITMAP 5
#define GGO_GRAY8_BITMAP 6
#define min(a,b) ((a) < (b) ? (a) : (b))
enum { matrix_hori, matrix_vert, matrix_unrotated };
static const BYTE masks[8] = {0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01};

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#include "wine-freetype-functions.inc"
#pragma GCC diagnostic pop

int main(void)
{
	static const int heights[] = {
		INT_MIN, -65536, -65535, -65534, -256, -32, -1, 0, 1, 2, 8, 16,
		31, 32, 48, 64, 255, 32767, 65535, 65536, INT_MAX
	};
	enum { N = sizeof(heights) / sizeof(heights[0]), RENDER_HEIGHT = 48 };
	int ppem[N], render_ppem = 0, rc = 1;
	FT_Face face = NULL;
	FT_Int major = 0, minor = 0, patch = 0;
	FT_TrueTypeEngineType engine = FT_TRUETYPE_ENGINE_TYPE_NONE;
	FT_Fixed version = 0;
	uint64_t hash = UINT64_C(14695981039346656037);
	uint64_t wine_gray_hash = UINT64_C(14695981039346656037);
	size_t ink = 0;
	size_t wine_gray_ink = 0;
	DWORD wine_gray_bytes = 0;
	BYTE *wine_gray = NULL;
	if (FT_Init_FreeType(&library) || FT_New_Face(library, "/DejaVuSans.ttf", 0, &face)) goto done;
	FT_Library_Version(library, &major, &minor, &patch);
	engine = FT_Get_TrueType_Engine_Type(library);
	if (major <= 0 || minor < 0 || patch < 0 ||
	    (unsigned)engine > FT_TRUETYPE_ENGINE_TYPE_PATENTED) goto done;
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
	/* Wine translates the loaded slot's outline in place. Its lifetime remains
	 * owned by the face; no glyph or outline is freed separately. */
	if (FT_Load_Char(face, 'g', FT_LOAD_DEFAULT) ||
	    face->glyph->format != FT_GLYPH_FORMAT_OUTLINE) goto done;
	FT_BBox bbox;
	FT_Outline_Get_CBox(&face->glyph->outline, &bbox);
	if (bbox.xMin < -65536L * 64 || bbox.yMin < -65536L * 64 ||
	    bbox.xMax > 65536L * 64 || bbox.yMax > 65536L * 64 ||
	    bbox.xMax <= bbox.xMin || bbox.yMax <= bbox.yMin) goto done;
	bbox.xMin &= ~63L;
	bbox.yMin &= ~63L;
	bbox.xMax = (bbox.xMax + 63) & ~63L;
	bbox.yMax = (bbox.yMax + 63) & ~63L;
	if (bbox.xMax - bbox.xMin > 1024L * 64 || bbox.yMax - bbox.yMin > 1024L * 64) goto done;
	wine_gray_bytes = get_antialias_glyph_bitmap(face->glyph, bbox, GGO_GRAY8_BITMAP, 0, NULL, 0, NULL);
	if (!wine_gray_bytes || wine_gray_bytes > 1024u * 1024u ||
	    !(wine_gray = malloc(wine_gray_bytes))) goto done;
	if (get_antialias_glyph_bitmap(face->glyph, bbox, GGO_GRAY8_BITMAP, 0, NULL,
	                               wine_gray_bytes, wine_gray) != wine_gray_bytes) goto done;
	for (DWORD i = 0; i < wine_gray_bytes; ++i) {
		unsigned pixel = wine_gray[i];
		if (pixel > 64) goto done;
		wine_gray_ink += pixel != 0;
		wine_gray_hash = (wine_gray_hash ^ pixel) * UINT64_C(1099511628211);
	}
	if (!wine_gray_ink) goto done;
	rc = 0;
done:
	free(wine_gray);
	if (face && FT_Done_Face(face)) rc = 1;
	if (library && FT_Done_FreeType(library)) rc = 1;
	if (rc) {
		fprintf(stderr, "KWFEX_FT_WINE_ERROR\n");
		return rc;
	}
	printf("KWFEX_FT_WINE {\"version\":\"%08" PRIx32 "\",\"libraryVersion\":[%d,%d,%d],\"engine\":%d,\"heights\":[",
	       (uint32_t)version, major, minor, patch, (int)engine);
	for (unsigned i = 0; i < N; ++i) printf("%s%d", i ? "," : "", heights[i]);
	printf("],\"ppem\":[");
	for (unsigned i = 0; i < N; ++i) printf("%s%d", i ? "," : "", ppem[i]);
	printf("],\"renderHeight\":%d,\"renderPpem\":%d,\"ink\":%zu,\"pixelHash\":\"%016" PRIx64 "\",\"warnings\":%u,"
	       "\"wineGrayHash\":\"%016" PRIx64 "\",\"wineGrayBytes\":%" PRIu32 ",\"wineGrayInk\":%zu}\n",
	       RENDER_HEIGHT, render_ppem, ink, hash, warnings, wine_gray_hash, wine_gray_bytes, wine_gray_ink);
	return 0;
}
