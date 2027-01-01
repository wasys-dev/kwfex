/* SPDX-License-Identifier: MIT */
/* The generated include contains the unmodified Wine subpixel function and
 * its original license notice. Exercise it using real FreeType outlines. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_OUTLINE_H

#include <inttypes.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t DWORD, UINT;
typedef int32_t BOOL, INT;
typedef uint8_t BYTE;
typedef struct { int32_t x, y; } POINT;
typedef struct {
	UINT gmBlackBoxX, gmBlackBoxY;
	POINT gmptGlyphOrigin;
	int16_t gmCellIncX, gmCellIncY;
} GLYPHMETRICS;

#define WINE_GGO_HRGB_BITMAP 0x11
#define WINE_GGO_HBGR_BITMAP 0x12
#define WINE_GGO_VRGB_BITMAP 0x13
#define WINE_GGO_VBGR_BITMAP 0x14
#define GDI_ERROR UINT32_MAX
#define min(a,b) ((a) < (b) ? (a) : (b))
#define FIXME(...) do { ++warnings; fprintf(stderr, __VA_ARGS__); } while (0)
enum { matrix_hori, matrix_vert, matrix_unrotated };
static const BYTE masks[8] = {0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01};
static unsigned warnings, render_calls;
static FT_Error render_error;
static FT_Render_Mode expected_mode;
static jmp_buf render_jump;
static __typeof__(&FT_Outline_Transform) pFT_Outline_Transform = &FT_Outline_Transform;

/* Wine does not check the render result here. Stop before it can dereference
 * an invalid bitmap, and report the actual error to the caller. */
static FT_Error checked_render(FT_GlyphSlot glyph, FT_Render_Mode mode)
{
	++render_calls;
	if (mode != expected_mode) {
		render_error = -1;
		longjmp(render_jump, 1);
	}
	render_error = FT_Render_Glyph(glyph, mode);
	if (render_error) longjmp(render_jump, 1);
	if (glyph->format != FT_GLYPH_FORMAT_BITMAP || !glyph->bitmap.buffer ||
	    glyph->bitmap.pitch <= 0 || !glyph->bitmap.width || !glyph->bitmap.rows ||
	    glyph->bitmap.width > (unsigned)glyph->bitmap.pitch ||
	    (mode == FT_RENDER_MODE_LCD && (glyph->bitmap.pixel_mode != FT_PIXEL_MODE_LCD ||
	                                    glyph->bitmap.width % 3)) ||
	    (mode == FT_RENDER_MODE_LCD_V && (glyph->bitmap.pixel_mode != FT_PIXEL_MODE_LCD_V ||
	                                      glyph->bitmap.rows % 3))) {
		render_error = -1;
		longjmp(render_jump, 1);
	}
	return render_error;
}
static __typeof__(&FT_Render_Glyph) pFT_Render_Glyph = &checked_render;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#include "wine-subpixel.inc"
#pragma GCC diagnostic pop

enum { GUARD = 32 };
struct result {
	unsigned width, height, ink;
	uint64_t hash, swapped;
};

/* Match the transformed, pixel aligned metrics box used for Wine's glyph
 * metrics. The outline is transformed only by the extracted Wine function. */
static int metrics_box(const FT_Glyph_Metrics *m, const FT_Matrix *matrices,
		       FT_BBox *box, GLYPHMETRICS *gm)
{
	const FT_Pos limit = 65536L * 64;
	if (m->width <= 0 || m->height <= 0 || m->width > limit || m->height > limit ||
	    m->horiBearingX < -limit || m->horiBearingX > limit ||
	    m->horiBearingY < -limit || m->horiBearingY > limit) return 0;
	box->xMin = box->yMin = limit;
	box->xMax = box->yMax = -limit;
	for (unsigned x = 0; x < 2; ++x) for (unsigned y = 0; y < 2; ++y) {
		FT_Vector v = {m->horiBearingX + x * m->width, m->horiBearingY - y * m->height};
		if (matrices) FT_Vector_Transform(&v, &matrices[matrix_vert]);
		if (v.x < box->xMin) box->xMin = v.x;
		if (v.x > box->xMax) box->xMax = v.x;
		if (v.y < box->yMin) box->yMin = v.y;
		if (v.y > box->yMax) box->yMax = v.y;
	}
	if (box->xMin < -limit || box->xMax > limit || box->yMin < -limit || box->yMax > limit)
		return 0;
	box->xMin &= ~63L;
	box->yMin &= ~63L;
	box->xMax = (box->xMax + 63) & ~63L;
	box->yMax = (box->yMax + 63) & ~63L;
	if (box->xMax <= box->xMin || box->yMax <= box->yMin ||
	    box->xMax - box->xMin > 1024L * 64 || box->yMax - box->yMin > 1024L * 64) return 0;
	memset(gm, 0, sizeof(*gm));
	gm->gmBlackBoxX = (UINT)((box->xMax - box->xMin) >> 6);
	gm->gmBlackBoxY = (UINT)((box->yMax - box->yMin) >> 6);
	gm->gmptGlyphOrigin.x = (int32_t)(box->xMin >> 6);
	gm->gmptGlyphOrigin.y = (int32_t)(box->yMax >> 6);
	return 1;
}

/* Keep Wine's mutable pixel cursors out of the setjmp frame. A failed
 * renderer escapes the whole call, so none of those locals are reused. */
__attribute__((noinline, noclone))
static DWORD invoke_wine(FT_GlyphSlot glyph, FT_BBox box, UINT format,
			 const FT_Matrix *matrices, GLYPHMETRICS *gm, DWORD bytes, BYTE *out)
{
	return get_subpixel_glyph_bitmap(glyph, box, format, 0, matrices, gm, bytes, out);
}

static DWORD render_wine(FT_GlyphSlot glyph, FT_BBox box, UINT format,
			 const FT_Matrix *matrices, GLYPHMETRICS *gm, DWORD bytes, BYTE *out)
{
	if (setjmp(render_jump)) return GDI_ERROR;
	return invoke_wine(glyph, box, format, matrices, gm, bytes, out);
}

static int guards_ok(const BYTE *storage, DWORD bytes)
{
	for (unsigned i = 0; i < GUARD; ++i)
		if (storage[i] != 0xa5 || storage[GUARD + bytes + i] != 0xa5) return 0;
	return 1;
}

static int run_case(FT_Face face, FT_UInt index, UINT format, int vertical,
		    const FT_Matrix *matrices, struct result *result)
{
	FT_BBox box;
	GLYPHMETRICS base, query, actual;
	BYTE *storage = NULL;
	DWORD needed;
	int ok = 0;
	FT_Int32 flags = FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP |
	                 (vertical ? FT_LOAD_TARGET_LCD_V : FT_LOAD_TARGET_LCD);
	if (FT_Load_Glyph(face, index, flags) || !face->glyph ||
	    face->glyph->glyph_index != index || face->glyph->format != FT_GLYPH_FORMAT_OUTLINE ||
	    !metrics_box(&face->glyph->metrics, matrices, &box, &base)) goto done;
	/* The size query adjusts GLYPHMETRICS, so it must get its own copy. */
	query = base;
	needed = render_wine(face->glyph, box, format, matrices, &query, 0, NULL);
	if (!needed || needed == GDI_ERROR || query.gmBlackBoxX > 1026 || query.gmBlackBoxY > 1026 ||
	    query.gmBlackBoxX != base.gmBlackBoxX + (vertical ? 0u : 2u) ||
	    query.gmBlackBoxY != base.gmBlackBoxY + (vertical ? 2u : 0u) ||
	    query.gmptGlyphOrigin.x != base.gmptGlyphOrigin.x - (vertical ? 0 : 1) ||
	    query.gmptGlyphOrigin.y != base.gmptGlyphOrigin.y + (vertical ? 1 : 0) ||
	    needed != query.gmBlackBoxX * query.gmBlackBoxY * 4u) goto done;
	storage = malloc((size_t)needed + 2 * GUARD);
	if (!storage) goto done;
	memset(storage, 0xa5, (size_t)needed + 2 * GUARD);
	actual = base;
	unsigned before = render_calls;
	expected_mode = vertical ? FT_RENDER_MODE_LCD_V : FT_RENDER_MODE_LCD;
	render_error = 0;
	if (render_wine(face->glyph, box, format, matrices, &actual, needed, storage + GUARD) != needed ||
	    render_error || render_calls != before + 1 || !guards_ok(storage, needed) ||
	    actual.gmBlackBoxX != query.gmBlackBoxX || actual.gmBlackBoxY != query.gmBlackBoxY ||
	    actual.gmptGlyphOrigin.x != query.gmptGlyphOrigin.x ||
	    actual.gmptGlyphOrigin.y != query.gmptGlyphOrigin.y) goto done;
	result->width = actual.gmBlackBoxX;
	result->height = actual.gmBlackBoxY;
	result->ink = 0;
	result->hash = result->swapped = UINT64_C(14695981039346656037);
	unsigned colored = 0;
	for (unsigned y = 0; y < result->height; ++y) for (unsigned x = 0; x < result->width; ++x) {
		uint32_t pixel;
		memcpy(&pixel, storage + GUARD + ((size_t)y * result->width + x) * 4, sizeof(pixel));
		if (pixel & UINT32_C(0xff000000)) goto done;
		unsigned r = (pixel >> 16) & 255u, g = (pixel >> 8) & 255u, b = pixel & 255u;
		result->ink += (r | g | b) != 0;
		colored += r != g || g != b;
		result->hash = (result->hash ^ r) * UINT64_C(1099511628211);
		result->hash = (result->hash ^ g) * UINT64_C(1099511628211);
		result->hash = (result->hash ^ b) * UINT64_C(1099511628211);
		result->swapped = (result->swapped ^ b) * UINT64_C(1099511628211);
		result->swapped = (result->swapped ^ g) * UINT64_C(1099511628211);
		result->swapped = (result->swapped ^ r) * UINT64_C(1099511628211);
	}
	ok = result->ink && colored && result->hash != result->swapped;
done:
	free(storage);
	return ok;
}

int main(void)
{
	static const UINT formats[] = {WINE_GGO_HRGB_BITMAP, WINE_GGO_HBGR_BITMAP,
	                               WINE_GGO_VRGB_BITMAP, WINE_GGO_VBGR_BITMAP};
	static const char *const names[] = {"hrgb", "hbgr", "vrgb", "vbgr"};
	static const unsigned codes[] = {'A', 'g'};
	FT_Matrix matrices[3];
	FT_Library lib = NULL;
	FT_Face face = NULL;
	FT_UInt indices[2];
	struct result results[4][2][2];
	const char *stage = "init";
	int ok = 0;
	for (unsigned i = 0; i < 3; ++i)
		matrices[i] = (FT_Matrix){0x10000L, 0, 0, 0x10000L};
	matrices[matrix_vert].xx = 0xc000L;
	if (FT_Init_FreeType(&lib) || FT_New_Face(lib, "/DejaVuSans.ttf", 0, &face) ||
	    FT_Set_Pixel_Sizes(face, 0, 32)) goto done;
	stage = "indices";
	for (unsigned i = 0; i < 2; ++i)
		if (!(indices[i] = FT_Get_Char_Index(face, codes[i])) || (i && indices[i] == indices[0])) goto done;
	stage = "render";
	for (unsigned f = 0; f < 4; ++f) for (unsigned i = 0; i < 2; ++i)
		for (unsigned scaled = 0; scaled < 2; ++scaled)
			if (!run_case(face, indices[i], formats[f], f >= 2,
			              scaled ? matrices : NULL, &results[f][i][scaled])) goto done;
	stage = "channels";
	for (unsigned f = 0; f < 4; f += 2) for (unsigned i = 0; i < 2; ++i)
		for (unsigned s = 0; s < 2; ++s) {
			const struct result *a = &results[f][i][s], *b = &results[f + 1][i][s];
			if (a->width != b->width || a->height != b->height || a->ink != b->ink ||
			    a->hash != b->swapped || a->swapped != b->hash) goto done;
		}
	stage = "scale";
	for (unsigned f = 0; f < 4; ++f) for (unsigned i = 0; i < 2; ++i)
		if (results[f][i][1].width >= results[f][i][0].width ||
		    results[f][i][1].hash == results[f][i][0].hash) goto done;
	if (render_calls != 16 || warnings) goto done;
	ok = 1;
done:
	if (face && FT_Done_Face(face)) { ok = 0; stage = "done_face"; }
	if (lib && FT_Done_FreeType(lib)) { ok = 0; stage = "done_library"; }
	if (!ok) {
		fprintf(stderr, "KWFEX_WINE_SUBPIXEL_ERROR stage=%s render_error=%d calls=%u warnings=%u\n",
		        stage, (int)render_error, render_calls, warnings);
		return 1;
	}
	printf("KWFEX_WINE_SUBPIXEL {\"cases\":[");
	for (unsigned f = 0; f < 4; ++f) for (unsigned i = 0; i < 2; ++i) for (unsigned s = 0; s < 2; ++s) {
		const struct result *r = &results[f][i][s];
		printf("%s{\"format\":\"%s\",\"code\":%u,\"scaled\":%u,\"width\":%u,\"height\":%u,"
		       "\"ink\":%u,\"hash\":\"%016" PRIx64 "\",\"swapped\":\"%016" PRIx64 "\"}",
		       (f || i || s) ? "," : "", names[f], codes[i], s, r->width, r->height, r->ink, r->hash, r->swapped);
	}
	printf("]}\n");
	return 0;
}
