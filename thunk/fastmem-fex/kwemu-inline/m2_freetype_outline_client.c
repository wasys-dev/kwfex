/* SPDX-License-Identifier: MIT */
/* Exercise the public outline and rasterization APIs on the same glyph. */
#include <ft2build.h>
#include FT_FREETYPE_H

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { PPEM = 48, MAX_POINTS = 4096, MAX_CONTOURS = 1024, MAX_BITMAP = 256 * 256 };

struct outline_copy {
	int np, nc, flags;
	FT_Vector *points;
	unsigned char *tags;
	short *ends;
	FT_Pos metrics[12];
};

struct bitmap_copy {
	unsigned width, rows;
	int left, top;
	FT_Pos metrics[12];
	unsigned char *pixels;
	size_t ink;
};

static void metrics_of(FT_GlyphSlot slot, FT_Pos out[12])
{
	const FT_Pos m[] = {slot->metrics.width, slot->metrics.height,
		slot->metrics.horiBearingX, slot->metrics.horiBearingY, slot->metrics.horiAdvance,
		slot->metrics.vertBearingX, slot->metrics.vertBearingY, slot->metrics.vertAdvance,
		slot->advance.x, slot->advance.y, slot->linearHoriAdvance, slot->linearVertAdvance};
	memcpy(out, m, sizeof(m));
}

static int valid_slot(FT_Face face, FT_Size size, FT_GlyphSlot slot, FT_UInt index)
{
	return face && face->size == size && face->glyph == slot && size && slot &&
		size->face == face && slot->face == face && size->metrics.x_ppem == PPEM &&
		size->metrics.y_ppem == PPEM && slot->glyph_index == index;
}

static int capture_outline(FT_GlyphSlot slot, struct outline_copy *out)
{
	if (!slot || slot->format != FT_GLYPH_FORMAT_OUTLINE) return 0;
	const FT_Outline *o = &slot->outline;
	if (o->n_points <= 0 || o->n_points > MAX_POINTS || o->n_contours <= 0 || o->n_contours > MAX_CONTOURS ||
	    !o->points || !o->tags || !o->contours || slot->advance.x <= 0 || slot->advance.y) return 0;
	for (int i = 0; i < o->n_contours; ++i)
		if (o->contours[i] < 0 || o->contours[i] >= o->n_points ||
		    (i && o->contours[i] <= o->contours[i - 1])) return 0;
	if (o->contours[o->n_contours - 1] != o->n_points - 1) return 0;
	for (int i = 0; i < o->n_points; ++i) if (FT_CURVE_TAG(o->tags[i]) == 3) return 0;
	out->np = o->n_points; out->nc = o->n_contours;
	/* Ownership of the outline arrays is an implementation detail. */
	out->flags = o->flags & ~FT_OUTLINE_OWNER;
	out->points = malloc((size_t)out->np * sizeof(*out->points));
	out->tags = malloc((size_t)out->np);
	out->ends = malloc((size_t)out->nc * sizeof(*out->ends));
	if (!out->points || !out->tags || !out->ends) return 0;
	for (int i = 0; i < out->np; ++i) out->points[i] = o->points[i];
	memcpy(out->tags, o->tags, (size_t)out->np);
	memcpy(out->ends, o->contours, (size_t)out->nc * sizeof(*out->ends));
	metrics_of(slot, out->metrics);
	return 1;
}

static int same_outline(const struct outline_copy *a, const struct outline_copy *b)
{
	if (a->np != b->np || a->nc != b->nc || a->flags != b->flags ||
	    memcmp(a->metrics, b->metrics, sizeof(a->metrics)) ||
	    memcmp(a->tags, b->tags, (size_t)a->np) ||
	    memcmp(a->ends, b->ends, (size_t)a->nc * sizeof(*a->ends))) return 0;
	for (int i = 0; i < a->np; ++i)
		if (a->points[i].x != b->points[i].x || a->points[i].y != b->points[i].y) return 0;
	return 1;
}

static int capture_bitmap(FT_GlyphSlot slot, struct bitmap_copy *out)
{
	if (!slot || slot->format != FT_GLYPH_FORMAT_BITMAP) return 0;
	const FT_Bitmap *b = &slot->bitmap;
	if (!b->width || !b->rows || !b->buffer || b->pixel_mode != FT_PIXEL_MODE_GRAY || b->num_grays != 256 ||
	    b->pitch <= 0 || (unsigned)b->pitch < b->width || b->width > MAX_BITMAP / b->rows) return 0;
	out->width = b->width; out->rows = b->rows;
	out->left = slot->bitmap_left; out->top = slot->bitmap_top;
	out->pixels = malloc((size_t)b->width * b->rows);
	if (!out->pixels) return 0;
	for (unsigned y = 0; y < b->rows; ++y) {
		unsigned char *dst = out->pixels + (size_t)y * b->width;
		memcpy(dst, b->buffer + (size_t)y * (unsigned)b->pitch, b->width);
		for (unsigned x = 0; x < b->width; ++x) out->ink += dst[x] != 0;
	}
	metrics_of(slot, out->metrics);
	return out->ink != 0;
}

static int same_bitmap(const struct bitmap_copy *a, const struct bitmap_copy *b)
{
	return a->width == b->width && a->rows == b->rows && a->left == b->left && a->top == b->top &&
		!memcmp(a->metrics, b->metrics, sizeof(a->metrics)) &&
		!memcmp(a->pixels, b->pixels, (size_t)a->width * a->rows);
}

static void hash_u64(uint64_t *hash, uint64_t value)
{
	for (unsigned i = 0; i < 8; ++i) {
		*hash = (*hash ^ (unsigned char)(value >> (8 * i))) * UINT64_C(1099511628211);
	}
}

static uint64_t image_hash(const struct outline_copy *o, const struct bitmap_copy *b)
{
	uint64_t h = UINT64_C(14695981039346656037);
	hash_u64(&h, (uint64_t)o->np); hash_u64(&h, (uint64_t)o->nc); hash_u64(&h, (uint64_t)o->flags);
	for (unsigned i = 0; i < 12; ++i) hash_u64(&h, (uint64_t)o->metrics[i]);
	for (int i = 0; i < o->np; ++i) {
		hash_u64(&h, (uint64_t)o->points[i].x); hash_u64(&h, (uint64_t)o->points[i].y);
		hash_u64(&h, o->tags[i]);
	}
	for (int i = 0; i < o->nc; ++i) hash_u64(&h, (uint64_t)o->ends[i]);
	hash_u64(&h, b->width); hash_u64(&h, b->rows); hash_u64(&h, (uint64_t)b->left); hash_u64(&h, (uint64_t)b->top);
	for (unsigned i = 0; i < 12; ++i) hash_u64(&h, (uint64_t)b->metrics[i]);
	for (size_t i = 0; i < (size_t)b->width * b->rows; ++i)
		h = (h ^ b->pixels[i]) * UINT64_C(1099511628211);
	return h;
}

int main(void)
{
	FT_Library library = NULL;
	FT_Face face = NULL;
	struct outline_copy outlines[2] = {{0}};
	struct bitmap_copy bitmaps[2] = {{0}};
	const char *stage = "init";
	int ok = 0;
	uint64_t hash = 0;
	if (FT_Init_FreeType(&library)) goto done;
	stage = "face";
	if (FT_New_Face(library, "/DejaVuSans.ttf", 0, &face)) goto done;
	stage = "size";
	if (FT_Set_Pixel_Sizes(face, 0, PPEM) || !face->size || !face->glyph) goto done;
	const FT_Size size = face->size;
	const FT_GlyphSlot slot = face->glyph;
	const FT_UInt index = FT_Get_Char_Index(face, 'A');
	if (!index) goto done;
	for (unsigned i = 0; i < 2; ++i) {
		stage = "load_outline";
		/* Only read the outline. The renderer receives the original slot. */
		if ((i == 0 ? FT_Load_Char(face, 'A', FT_LOAD_DEFAULT) : FT_Load_Glyph(face, index, FT_LOAD_DEFAULT)) ||
		    !valid_slot(face, size, slot, index) || !capture_outline(slot, &outlines[i])) goto done;
		stage = "render";
		if (FT_Render_Glyph(slot, FT_RENDER_MODE_NORMAL) || !valid_slot(face, size, slot, index) ||
		    !capture_bitmap(slot, &bitmaps[i])) goto done;
	}
	stage = "compare";
	if (!same_outline(&outlines[0], &outlines[1]) || !same_bitmap(&bitmaps[0], &bitmaps[1])) goto done;
	hash = image_hash(&outlines[0], &bitmaps[0]);
	stage = "done_face";
	if (FT_Done_Face(face)) { face = NULL; goto done; }
	face = NULL;
	stage = "done_library";
	if (FT_Done_FreeType(library)) { library = NULL; goto done; }
	library = NULL;
	ok = 1;
done:
	if (face) FT_Done_Face(face);
	if (library) FT_Done_FreeType(library);
	if (ok)
		printf("KWFEX_FT_OUTLINE {\"loads\":2,\"renders\":2,\"points\":%d,\"contours\":%d,\"ink\":%zu,\"hash\":\"%016" PRIx64 "\"}\n",
		       outlines[0].np, outlines[0].nc, bitmaps[0].ink, hash);
	for (unsigned i = 0; i < 2; ++i) {
		free(outlines[i].points); free(outlines[i].tags); free(outlines[i].ends); free(bitmaps[i].pixels);
	}
	if (!ok) fprintf(stderr, "KWFEX_FT_OUTLINE_ERROR stage=%s\n", stage);
	return ok ? 0 : 1;
}
