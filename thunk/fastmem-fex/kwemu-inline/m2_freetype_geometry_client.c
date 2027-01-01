/* SPDX-License-Identifier: MIT */
/* Mutate private outline copies; render only the original FreeType slots. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_OUTLINE_H

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { PPEM = 48, MAX_POINTS = 4096, MAX_CONTOURS = 1024 };

static void hash_word(uint64_t *hash, uint64_t value)
{
	for (unsigned i = 0; i < 8; ++i)
		*hash = (*hash ^ (uint8_t)(value >> (8 * i))) * UINT64_C(1099511628211);
}

static void free_outline(FT_Outline *o)
{
	free(o->points);
	free(o->tags);
	free(o->contours);
}

static int valid_outline(const FT_Outline *o)
{
	if (o->n_points <= 0 || o->n_points > MAX_POINTS || o->n_contours <= 0 ||
	    o->n_contours > MAX_CONTOURS || !o->points || !o->tags || !o->contours) return 0;
	for (int i = 0; i < o->n_contours; ++i)
		if ((unsigned)o->contours[i] >= (unsigned)o->n_points ||
		    (i && o->contours[i] <= o->contours[i - 1])) return 0;
	return o->contours[o->n_contours - 1] == o->n_points - 1;
}

static int copy_outline(FT_Outline *dst, const FT_Outline *src)
{
	*dst = *src;
	dst->flags &= ~FT_OUTLINE_OWNER;
	dst->points = NULL;
	dst->tags = NULL;
	dst->contours = NULL;
	size_t np = (size_t)src->n_points, nc = (size_t)src->n_contours;
	dst->points = malloc(np * sizeof(*dst->points));
	dst->tags = malloc(np * sizeof(*dst->tags));
	dst->contours = malloc(nc * sizeof(*dst->contours));
	if (!dst->points || !dst->tags || !dst->contours) return 0;
	memcpy(dst->points, src->points, np * sizeof(*dst->points));
	memcpy(dst->tags, src->tags, np * sizeof(*dst->tags));
	memcpy(dst->contours, src->contours, nc * sizeof(*dst->contours));
	return 1;
}

static int same_structure(const FT_Outline *a, const FT_Outline *b)
{
	return a->n_points == b->n_points && a->n_contours == b->n_contours &&
	       !memcmp(a->tags, b->tags, (size_t)a->n_points * sizeof(*a->tags)) &&
	       !memcmp(a->contours, b->contours, (size_t)a->n_contours * sizeof(*a->contours));
}

static int same_points(const FT_Outline *a, const FT_Outline *b)
{
	if (a->n_points != b->n_points) return 0;
	for (int i = 0; i < a->n_points; ++i)
		if (a->points[i].x != b->points[i].x || a->points[i].y != b->points[i].y) return 0;
	return 1;
}

static int checked_box(const FT_Outline *o, FT_BBox *box)
{
	FT_Outline_Get_CBox(o, box);
	FT_BBox expected = {o->points[0].x, o->points[0].y, o->points[0].x, o->points[0].y};
	for (int i = 1; i < o->n_points; ++i) {
		FT_Pos x = o->points[i].x, y = o->points[i].y;
		if (x < expected.xMin) expected.xMin = x;
		if (x > expected.xMax) expected.xMax = x;
		if (y < expected.yMin) expected.yMin = y;
		if (y > expected.yMax) expected.yMax = y;
	}
	return box->xMin == expected.xMin && box->xMax == expected.xMax &&
	       box->yMin == expected.yMin && box->yMax == expected.yMax;
}

static void hash_box(uint64_t *hash, const FT_BBox *box)
{
	hash_word(hash, (uint64_t)box->xMin); hash_word(hash, (uint64_t)box->yMin);
	hash_word(hash, (uint64_t)box->xMax); hash_word(hash, (uint64_t)box->yMax);
}

static int rasterize_copy(FT_Library lib, FT_Outline *work, FT_Vector *saved,
			  const FT_BBox *box, FT_ULong code, uint64_t *coverage,
			  size_t *changed, size_t *bitmap_bytes, const char **stage)
{
	enum { PAGE = 4096, GUARD = 32, BG = 17, PAD = 0xa5, GUARD_BYTE = 0x6d, LIMIT = 1048576 };
	unsigned char *allocation = NULL, *buffer = NULL;
	FT_BBox shifted;
	int ok = 0;
	*stage = "bitmap_bounds";
	if (box->xMin < -1048576L || box->yMin < -1048576L || box->xMax > 1048576L ||
	    box->yMax > 1048576L || box->xMax <= box->xMin || box->yMax <= box->yMin) goto done;
	FT_Outline_Translate(work, 128 - box->xMin, 128 - box->yMin);
	if (!checked_box(work, &shifted) || shifted.xMin != 128 || shifted.yMin != 128 ||
	    shifted.xMax != box->xMax - box->xMin + 128 ||
	    shifted.yMax != box->yMax - box->yMin + 128) goto done;
	/* 26.6 coordinates, with two clear pixels on every side. */
	unsigned width = (unsigned)((shifted.xMax + 63) / 64) + 2;
	unsigned rows = (unsigned)((shifted.yMax + 63) / 64) + 2;
	if (width > 4096 || rows > 4096 || !width || !rows) goto done;
	unsigned pitch = width + 7;
	size_t bytes = (size_t)pitch * rows;
	if (bytes <= 256 || bytes > LIMIT) goto done;
	allocation = malloc(bytes + 2 * GUARD + PAGE - 1);
	if (!allocation) goto done;
	/* Put a 4 KiB boundary in the middle of the target, so both pages
	 * receive coverage even when the glyph itself is smaller than a page. */
	unsigned char *base = allocation + GUARD;
	size_t offset = (PAGE - (((uintptr_t)base + bytes / 2) & (PAGE - 1))) & (PAGE - 1);
	buffer = base + offset;
	if ((((uintptr_t)buffer + bytes / 2) & (PAGE - 1)) != 0) goto done;
	memset(buffer - GUARD, GUARD_BYTE, GUARD);
	memset(buffer + bytes, GUARD_BYTE, GUARD);
	for (unsigned y = 0; y < rows; ++y) {
		memset(buffer + (size_t)y * pitch, BG, width);
		memset(buffer + (size_t)y * pitch + width, PAD, pitch - width);
	}
	for (int i = 0; i < work->n_points; ++i) saved[i] = work->points[i];
	FT_Bitmap bitmap = {0};
	bitmap.width = width;
	bitmap.rows = rows;
	bitmap.pitch = (int)pitch;
	bitmap.buffer = buffer;
	bitmap.pixel_mode = FT_PIXEL_MODE_GRAY;
	bitmap.num_grays = 256;
	*stage = "bitmap_render";
	if (FT_Outline_Get_Bitmap(lib, work, &bitmap)) goto done;
	for (int i = 0; i < work->n_points; ++i)
		if (saved[i].x != work->points[i].x || saved[i].y != work->points[i].y) goto done;
	*stage = "bitmap_verify";
	for (unsigned i = 0; i < GUARD; ++i)
		if (buffer[-GUARD + (int)i] != GUARD_BYTE || buffer[bytes + i] != GUARD_BYTE) goto done;
	size_t left = 0, right = 0, changed_here = 0;
	for (unsigned y = 0; y < rows; ++y) {
		const unsigned char *row = buffer + (size_t)y * pitch;
		for (unsigned x = 0; x < width; ++x) {
			if ((x < 2 || y < 2 || x >= width - 2 || y >= rows - 2) && row[x] != BG) goto done;
			if (row[x] != BG) {
				++changed_here;
				if ((size_t)y * pitch + x < bytes / 2) ++left; else ++right;
			}
		}
		for (unsigned x = width; x < pitch; ++x) if (row[x] != PAD) goto done;
	}
	if (!left || !right || changed_here >= (size_t)width * rows) goto done;
	hash_word(coverage, code); hash_word(coverage, width); hash_word(coverage, rows); hash_word(coverage, pitch);
	for (size_t i = 0; i < bytes; ++i) *coverage = (*coverage ^ buffer[i]) * UINT64_C(1099511628211);
	*changed += changed_here;
	*bitmap_bytes += bytes;
	ok = 1;
done:
	free(allocation);
	return ok;
}

static int check_glyph(FT_Library lib, FT_Face face, FT_ULong code, uint64_t *coordinates, uint64_t *pixels,
		       uint64_t *coverage, size_t *changed, size_t *bitmap_bytes,
		       size_t *points, size_t *contours, size_t *ink, const char **stage)
{
	FT_Outline original = {0}, work = {0};
	FT_Vector *rotated = NULL;
	int ok = 0;
	*stage = "load";
	if (FT_Load_Char(face, code, FT_LOAD_DEFAULT)) goto done;
	FT_GlyphSlot slot = face->glyph;
	FT_Size size = face->size;
	if (!slot || !size || slot->format != FT_GLYPH_FORMAT_OUTLINE || !slot->glyph_index ||
	    !valid_outline(&slot->outline)) goto done;
	FT_UInt index = slot->glyph_index;
	FT_Outline source = slot->outline; /* Borrowed pointers, checked before rendering. */
	*stage = "copy";
	if (!copy_outline(&original, &source) || !copy_outline(&work, &source)) goto done;
	rotated = malloc((size_t)source.n_points * sizeof(*rotated));
	if (!rotated) goto done;
	FT_BBox before, bold, translated, after;
	*stage = "bounds";
	if (!checked_box(&original, &before)) goto done;
	*stage = "embolden";
	if (FT_Outline_Embolden(&work, 32) || same_points(&work, &original) ||
	    !same_structure(&work, &original) || !checked_box(&work, &bold)) goto done;
	*stage = "translate";
	FT_Outline_Translate(&work, 64, -32);
	if (!checked_box(&work, &translated) || translated.xMin != bold.xMin + 64 ||
	    translated.xMax != bold.xMax + 64 || translated.yMin != bold.yMin - 32 ||
	    translated.yMax != bold.yMax - 32) goto done;
	const FT_Matrix matrix = {0x0000b505L, -0x0000b505L, 0x0000b505L, 0x0000b505L};
	*stage = "rotate";
	int rotated_any = 0;
	for (int i = 0; i < work.n_points; ++i) {
		rotated[i] = work.points[i];
		FT_Vector_Transform(&rotated[i], &matrix);
		rotated_any |= rotated[i].x != work.points[i].x || rotated[i].y != work.points[i].y;
	}
	FT_Outline_Transform(&work, &matrix);
	if (!rotated_any || !same_structure(&work, &original) || !checked_box(&work, &after)) goto done;
	for (int i = 0; i < work.n_points; ++i)
		if (rotated[i].x != work.points[i].x || rotated[i].y != work.points[i].y) goto done;
	hash_word(coordinates, code); hash_word(coordinates, index);
	hash_word(coordinates, (uint64_t)original.n_points); hash_word(coordinates, (uint64_t)original.n_contours);
	hash_box(coordinates, &before); hash_box(coordinates, &bold);
	hash_box(coordinates, &translated); hash_box(coordinates, &after);
	for (int i = 0; i < original.n_points; ++i) {
		hash_word(coordinates, (uint64_t)original.points[i].x);
		hash_word(coordinates, (uint64_t)original.points[i].y);
		hash_word(coordinates, (uint8_t)original.tags[i]);
		hash_word(coordinates, (uint64_t)work.points[i].x);
		hash_word(coordinates, (uint64_t)work.points[i].y);
	}
	for (int i = 0; i < original.n_contours; ++i) hash_word(coordinates, (uint64_t)original.contours[i]);
	if (!rasterize_copy(lib, &work, rotated, &after, code, coverage, changed, bitmap_bytes, stage)) goto done;
	*stage = "source_unchanged";
	if (face->glyph != slot || face->size != size || slot->format != FT_GLYPH_FORMAT_OUTLINE ||
	    slot->glyph_index != index || slot->outline.points != source.points ||
	    slot->outline.tags != source.tags || slot->outline.contours != source.contours ||
	    !same_structure(&slot->outline, &original) || !same_points(&slot->outline, &original) ||
	    (slot->outline.flags & ~FT_OUTLINE_OWNER) != original.flags) goto done;
	*stage = "render_original";
	if (FT_Render_Glyph(slot, FT_RENDER_MODE_NORMAL) || face->glyph != slot || face->size != size ||
	    slot->glyph_index != index || slot->format != FT_GLYPH_FORMAT_BITMAP) goto done;
	const FT_Bitmap *b = &slot->bitmap;
	if (!b->buffer || !b->width || !b->rows || b->pixel_mode != FT_PIXEL_MODE_GRAY ||
	    b->num_grays != 256 || b->pitch <= 0 || b->width > (unsigned)b->pitch ||
	    b->width > 512 || b->rows > 512 || b->pitch > 4096) goto done;
	hash_word(pixels, code); hash_word(pixels, b->width); hash_word(pixels, b->rows);
	hash_word(pixels, (uint64_t)slot->bitmap_left); hash_word(pixels, (uint64_t)slot->bitmap_top);
	size_t glyph_ink = 0;
	for (unsigned y = 0; y < b->rows; ++y)
		for (unsigned x = 0; x < b->width; ++x) {
			uint8_t p = b->buffer[(size_t)y * (unsigned)b->pitch + x];
			*pixels = (*pixels ^ p) * UINT64_C(1099511628211);
			glyph_ink += p != 0;
		}
	if (!glyph_ink) goto done;
	*points += (size_t)original.n_points;
	*contours += (size_t)original.n_contours;
	*ink += glyph_ink;
	ok = 1;
done:
	free(rotated);
	free_outline(&work);
	free_outline(&original);
	return ok;
}

int main(void)
{
	FT_Library lib = NULL;
	FT_Face face = NULL;
	uint64_t coordinates = UINT64_C(14695981039346656037), pixels = UINT64_C(14695981039346656037);
	uint64_t coverage = UINT64_C(14695981039346656037);
	size_t points = 0, contours = 0, ink = 0, changed = 0, bitmap_bytes = 0;
	const char *stage = "init";
	int ok = 0;
	if (FT_Init_FreeType(&lib)) goto done;
	stage = "face";
	if (FT_New_Face(lib, "/DejaVuSans.ttf", 0, &face)) goto done;
	stage = "size";
	if (FT_Set_Pixel_Sizes(face, 0, PPEM)) goto done;
	if (!check_glyph(lib, face, 'A', &coordinates, &pixels, &coverage, &changed, &bitmap_bytes,
			 &points, &contours, &ink, &stage) ||
	    !check_glyph(lib, face, 'g', &coordinates, &pixels, &coverage, &changed, &bitmap_bytes,
			 &points, &contours, &ink, &stage)) goto done;
	ok = 1;
done:
	if (face && FT_Done_Face(face)) { ok = 0; stage = "done_face"; }
	if (lib && FT_Done_FreeType(lib)) { ok = 0; stage = "done_library"; }
	if (!ok) {
		fprintf(stderr, "KWFEX_FT_GEOMETRY_ERROR stage=%s\n", stage);
		return 1;
	}
	printf("KWFEX_FT_GEOMETRY {\"glyphs\":2,\"points\":%zu,\"contours\":%zu,\"ink\":%zu,"
	       "\"coordinateHash\":\"%016" PRIx64 "\",\"pixelHash\":\"%016" PRIx64 "\","
	       "\"coverageHash\":\"%016" PRIx64 "\",\"changed\":%zu,\"bitmapBytes\":%zu}\n",
	       points, contours, ink, coordinates, pixels, coverage, changed, bitmap_bytes);
	return 0;
}
