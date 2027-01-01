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

/* A fresh load must reproduce the outline before the second raster call.
 * Wine's mono function translates the slot in place. */
struct outline_copy {
	short points_count, contours_count;
	int flags;
	FT_Vector points[4096];
	BYTE tags[4096];
	short contours[1024];
};

static int copy_outline(struct outline_copy *copy, const FT_Outline *outline, int compare)
{
	if (!outline || outline->n_points < 1 || outline->n_points > 4096 ||
	    outline->n_contours < 1 || outline->n_contours > 1024 ||
	    !outline->points || !outline->tags || !outline->contours) return 0;
	size_t points = (size_t)outline->n_points * sizeof(*outline->points);
	size_t tags = (size_t)outline->n_points;
	size_t contours = (size_t)outline->n_contours * sizeof(*outline->contours);
	if (compare)
		return copy->points_count == outline->n_points && copy->contours_count == outline->n_contours &&
		       copy->flags == outline->flags && !memcmp(copy->points, outline->points, points) &&
		       !memcmp(copy->tags, outline->tags, tags) && !memcmp(copy->contours, outline->contours, contours);
	copy->points_count = outline->n_points;
	copy->contours_count = outline->n_contours;
	copy->flags = outline->flags;
	memcpy(copy->points, outline->points, points);
	memcpy(copy->tags, outline->tags, tags);
	memcpy(copy->contours, outline->contours, contours);
	return 1;
}

enum { MONO_GUARD = 16 };
static int mono_guards_ok(const BYTE *storage, DWORD bytes)
{
	for (unsigned i = 0; i < MONO_GUARD; ++i)
		if (storage[i] != 0xa5 || storage[MONO_GUARD + bytes + i] != 0xa5) return 0;
	return 1;
}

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
	BYTE *wine_gray = NULL, *mono_storage = NULL, *seed_storage = NULL;
	struct outline_copy *original = NULL;
	DWORD mono_width = 0, mono_rows = 0, mono_pitch = 0, mono_bytes = 0;
	size_t mono_ink = 0;
	uint64_t mono_hash = UINT64_C(14695981039346656037);
	uint64_t seed_hash = UINT64_C(14695981039346656037);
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

	/* Reload the original outline. Extend the right side of the pixel box
	 * minimally to exercise both a partial byte and whole padding bytes. */
	if (FT_Load_Char(face, 'g', FT_LOAD_DEFAULT) ||
	    face->glyph->format != FT_GLYPH_FORMAT_OUTLINE ||
	    !(original = malloc(sizeof(*original))) ||
	    !copy_outline(original, &face->glyph->outline, 0)) goto done;
	FT_BBox mono_box;
	FT_Outline_Get_CBox(&face->glyph->outline, &mono_box);
	if (mono_box.xMin < -65536L * 64 || mono_box.yMin < -65536L * 64 ||
	    mono_box.xMax > 65536L * 64 || mono_box.yMax > 65536L * 64 ||
	    mono_box.xMax <= mono_box.xMin || mono_box.yMax <= mono_box.yMin) goto done;
	mono_box.xMin &= ~63L;
	mono_box.yMin &= ~63L;
	mono_box.xMax = (mono_box.xMax + 63) & ~63L;
	mono_box.yMax = (mono_box.yMax + 63) & ~63L;
	if (mono_box.xMax - mono_box.xMin > 1024L * 64 ||
	    mono_box.yMax - mono_box.yMin > 1024L * 64) goto done;
	mono_width = (DWORD)((mono_box.xMax - mono_box.xMin) >> 6);
	mono_rows = (DWORD)((mono_box.yMax - mono_box.yMin) >> 6);
	while (!(mono_width & 7u) || ((mono_width + 7u) >> 3) >= (((mono_width + 31u) >> 5) << 2)) {
		if (++mono_width > 1024u) goto done;
		mono_box.xMax += 64;
	}
	mono_pitch = ((mono_width + 31u) >> 5) << 2;
	mono_bytes = get_mono_glyph_bitmap(face->glyph, mono_box, 0, NULL, 0, NULL);
	if (!mono_bytes || mono_bytes != mono_pitch * mono_rows || mono_bytes > 1048576u ||
	    !(mono_storage = malloc((size_t)mono_bytes + 2 * MONO_GUARD)) ||
	    !(seed_storage = malloc((size_t)mono_bytes + 2 * MONO_GUARD))) goto done;
	memset(mono_storage, 0xa5, (size_t)mono_bytes + 2 * MONO_GUARD);
	memset(seed_storage, 0xa5, (size_t)mono_bytes + 2 * MONO_GUARD);
	BYTE *mono = mono_storage + MONO_GUARD, *seed = seed_storage + MONO_GUARD;
	if (get_mono_glyph_bitmap(face->glyph, mono_box, 0, NULL, mono_bytes, mono) != mono_bytes ||
	    !mono_guards_ok(mono_storage, mono_bytes)) goto done;
	DWORD row_bytes = (mono_width + 7u) >> 3;
	BYTE tail_mask = (BYTE)(0xffu << (8u - (mono_width & 7u)));
	for (DWORD y = 0; y < mono_rows; ++y) {
		BYTE *row = mono + (size_t)y * mono_pitch;
		if (row[row_bytes - 1] & (BYTE)~tail_mask) goto done;
		for (DWORD x = row_bytes; x < mono_pitch; ++x) if (row[x]) goto done;
		for (DWORD x = 0; x < mono_width; ++x) mono_ink += (row[x >> 3] >> (7u - (x & 7u))) & 1u;
		memset(seed + (size_t)y * mono_pitch, 0, row_bytes);
		seed[(size_t)y * mono_pitch + row_bytes - 1] = (BYTE)(0xa5 & (BYTE)~tail_mask);
	}
	if (!mono_ink || FT_Load_Char(face, 'g', FT_LOAD_DEFAULT) ||
	    face->glyph->format != FT_GLYPH_FORMAT_OUTLINE ||
	    !copy_outline(original, &face->glyph->outline, 1)) goto done;
	/* Rasterize the reloaded outline into a target with nonzero tail bits and
	 * row padding. The active pixels start clear so dropout decisions match. */
	FT_Outline_Translate(&face->glyph->outline, -mono_box.xMin, -mono_box.yMin);
	FT_Bitmap mono_bitmap = {0};
	mono_bitmap.width = mono_width;
	mono_bitmap.rows = mono_rows;
	mono_bitmap.pitch = (int)mono_pitch;
	mono_bitmap.buffer = seed;
	mono_bitmap.num_grays = 2;
	mono_bitmap.pixel_mode = FT_PIXEL_MODE_MONO;
	if (FT_Outline_Get_Bitmap(library, &face->glyph->outline, &mono_bitmap) ||
	    !mono_guards_ok(seed_storage, mono_bytes)) goto done;
	for (DWORD y = 0; y < mono_rows; ++y) for (DWORD x = 0; x < mono_pitch; ++x) {
		size_t i = (size_t)y * mono_pitch + x;
		BYTE initial = x >= row_bytes ? 0xa5 : x == row_bytes - 1 ? (BYTE)(0xa5 & (BYTE)~tail_mask) : 0;
		if (seed[i] != (BYTE)(mono[i] | initial)) goto done;
		mono_hash = (mono_hash ^ mono[i]) * UINT64_C(1099511628211);
		seed_hash = (seed_hash ^ seed[i]) * UINT64_C(1099511628211);
	}
	rc = 0;
done:
	free(original);
	free(seed_storage);
	free(mono_storage);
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
	       "\"wineGrayHash\":\"%016" PRIx64 "\",\"wineGrayBytes\":%" PRIu32 ",\"wineGrayInk\":%zu,",
	       RENDER_HEIGHT, render_ppem, ink, hash, warnings, wine_gray_hash, wine_gray_bytes, wine_gray_ink);
	printf("\"wineMonoHash\":\"%016" PRIx64 "\",\"wineMonoSeedHash\":\"%016" PRIx64 "\","
	       "\"wineMonoBytes\":%" PRIu32 ",\"wineMonoInk\":%zu,\"wineMonoWidth\":%" PRIu32 ","
	       "\"wineMonoRows\":%" PRIu32 ",\"wineMonoPitch\":%" PRIu32 "}\n",
	       mono_hash, seed_hash, mono_bytes, mono_ink, mono_width, mono_rows, mono_pitch);
	return 0;
}
