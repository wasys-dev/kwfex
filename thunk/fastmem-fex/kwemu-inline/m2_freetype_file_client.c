/* SPDX-License-Identifier: MIT */
/* Standalone FreeType client. Read /DejaVuSans.ttf and summarize a grayscale line. */
#include <ft2build.h>
#include FT_FREETYPE_H

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { WIDTH = 768, HEIGHT = 112, BASELINE = 78, PIXELS = 48, MARGIN = 16 };

/* The selected outline font renders to an 8-bit, downward-flowing bitmap. */
static int gray_bitmap(const FT_GlyphSlot slot)
{
	if (!slot) return 0;
	const FT_Bitmap *b = &slot->bitmap;
	return slot->format == FT_GLYPH_FORMAT_BITMAP && b->width && b->rows && b->buffer &&
		b->pixel_mode == FT_PIXEL_MODE_GRAY && b->num_grays == 256 &&
		b->pitch > 0 && (unsigned)b->pitch >= b->width && b->width <= WIDTH && b->rows <= HEIGHT;
}

/* Check the character-loading convenience API against an explicit glyph load.
 * Copy the bitmap before the next load replaces the face's glyph slot. */
static int check_load_char(FT_Face face)
{
	const FT_UInt index = FT_Get_Char_Index(face, 'A');
	if (!index || FT_Load_Glyph(face, index, FT_LOAD_RENDER) || !gray_bitmap(face->glyph))
		return 0;
	const FT_GlyphSlot slot = face->glyph;
	const FT_Glyph_Metrics m = slot->metrics;
	const FT_Vector advance = slot->advance;
	const int left = slot->bitmap_left, top = slot->bitmap_top;
	const unsigned width = slot->bitmap.width, rows = slot->bitmap.rows;
	uint8_t *copy = malloc((size_t)width * rows);
	if (!copy) return 0;
	for (unsigned y = 0; y < rows; ++y)
		memcpy(copy + (size_t)y * width, slot->bitmap.buffer + (size_t)y * (unsigned)slot->bitmap.pitch, width);
	int ok = !FT_Load_Char(face, 'A', FT_LOAD_RENDER) && face->glyph == slot && gray_bitmap(slot) && slot->glyph_index == index &&
		slot->bitmap.width == width && slot->bitmap.rows == rows && slot->bitmap_left == left && slot->bitmap_top == top &&
		slot->advance.x == advance.x && slot->advance.y == advance.y &&
		slot->metrics.width == m.width && slot->metrics.height == m.height &&
		slot->metrics.horiBearingX == m.horiBearingX && slot->metrics.horiBearingY == m.horiBearingY &&
		slot->metrics.horiAdvance == m.horiAdvance && slot->metrics.vertBearingX == m.vertBearingX &&
		slot->metrics.vertBearingY == m.vertBearingY && slot->metrics.vertAdvance == m.vertAdvance;
	for (unsigned y = 0; ok && y < rows; ++y)
		if (memcmp(copy + (size_t)y * width, slot->bitmap.buffer + (size_t)y * (unsigned)slot->bitmap.pitch, width)) ok = 0;
	free(copy);
	return ok;
}

static int render_line(FT_Face face, uint8_t *canvas, size_t *glyphs)
{
	static const FT_ULong codes[] = {'A', 'V', ' ', 'T', 'o', ' ', 'c', 'a', 'f', 0x00e9,
		' ', 0x03a9, ' ', 0x0416, '!'};
	int64_t pen = MARGIN * 64;
	FT_UInt previous = 0;
	int negative_kerning = 0;
	for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i) {
		const FT_UInt index = FT_Get_Char_Index(face, codes[i]);
		if (!index) return 0;
		if (previous) {
			FT_Vector kern;
			if (FT_Get_Kerning(face, previous, index, FT_KERNING_DEFAULT, &kern) || kern.y ||
			    kern.x < -WIDTH * 64 || kern.x > WIDTH * 64) return 0;
			negative_kerning |= kern.x < 0;
			pen += kern.x;
		}
		if (pen < 0 || pen > WIDTH * 64 || FT_Load_Glyph(face, index, FT_LOAD_RENDER)) return 0;
		const FT_GlyphSlot slot = face->glyph;
		if (!slot || slot->glyph_index != index || slot->format != FT_GLYPH_FORMAT_BITMAP ||
		    slot->advance.x <= 0 || slot->advance.x > WIDTH * 64 || slot->advance.y) return 0;
		if (codes[i] == ' ') {
			if (slot->bitmap.width || slot->bitmap.rows) return 0;
		} else {
			if (!gray_bitmap(slot)) return 0;
			const FT_Bitmap *b = &slot->bitmap;
			const int64_t x = pen / 64 + slot->bitmap_left, y = BASELINE - (int64_t)slot->bitmap_top;
			if (x < 0 || y < 0 || x > WIDTH || y > HEIGHT || b->width > (uint64_t)(WIDTH - x) ||
			    b->rows > (uint64_t)(HEIGHT - y)) return 0;
			for (unsigned row = 0; row < b->rows; ++row) {
				const uint8_t *src = b->buffer + (size_t)row * (unsigned)b->pitch;
				uint8_t *dst = canvas + (size_t)(y + row) * WIDTH + (size_t)x;
				for (unsigned col = 0; col < b->width; ++col) {
					/* Source-over white on black, retaining overlapping glyph coverage. */
					dst[col] = (uint8_t)(src[col] + ((unsigned)dst[col] * (255u - src[col]) + 127u) / 255u);
				}
			}
		}
		pen += slot->advance.x;
		previous = index;
		++*glyphs;
	}
	return negative_kerning && pen <= WIDTH * 64;
}

int main(void)
{
	FT_Library library = NULL;
	FT_Face face = NULL;
	uint8_t *canvas = NULL;
	size_t glyphs = 0, ink = 0;
	uint64_t hash = UINT64_C(14695981039346656037);
	const char *stage = "init";
	int ok = 0;
	if (FT_Init_FreeType(&library)) goto done;
	stage = "face";
	if (FT_New_Face(library, "/DejaVuSans.ttf", 0, &face)) goto done;
	stage = "size";
	if (FT_Set_Pixel_Sizes(face, 0, PIXELS)) goto done;
	stage = "load_char_control";
	if (!check_load_char(face)) goto done;
	stage = "render";
	canvas = calloc(WIDTH * HEIGHT, 1);
	if (!canvas || !render_line(face, canvas, &glyphs)) goto done;
	for (size_t i = 0; i < (size_t)WIDTH * HEIGHT; ++i) {
		ink += canvas[i] != 0;
		hash = (hash ^ canvas[i]) * UINT64_C(1099511628211);
	}
	if (!ink || !glyphs) goto done;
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
	free(canvas);
	if (!ok) {
		fprintf(stderr, "KWFEX_FT_FILE_LINE_ERROR stage=%s\n", stage);
		return 1;
	}
	printf("KWFEX_FT_FILE_LINE {\"width\":%d,\"height\":%d,\"glyphs\":%zu,\"ink\":%zu,\"hash\":\"%016" PRIx64 "\"}\n",
	       WIDTH, HEIGHT, glyphs, ink, hash);
	return 0;
}
