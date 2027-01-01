/* SPDX-License-Identifier: MIT */
/* Exercise library-local TrueType and LCD settings with two live libraries. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_MODULE_H
#include FT_DRIVER_H
#include FT_LCD_FILTER_H
#include FT_CONFIG_OPTIONS_H

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>

enum { PPEM = 32 };

struct image {
	uint64_t hash;
	size_t ink;
	unsigned width, rows;
	int left, top;
};

static int get_version(FT_Library lib, FT_UInt *version)
{
	*version = UINT_MAX;
	if (FT_Property_Get(lib, "truetype", "interpreter-version", version)) return 0;
	return *version == TT_INTERPRETER_VERSION_35 || *version == TT_INTERPRETER_VERSION_40 ||
	       *version == TT_INTERPRETER_VERSION_38;
}

static int render(FT_Face face, struct image *out)
{
	if (FT_Load_Char(face, 'A', FT_LOAD_RENDER) || !face->glyph ||
	    face->glyph->format != FT_GLYPH_FORMAT_BITMAP || !face->glyph->glyph_index) return 0;
	FT_GlyphSlot slot = face->glyph;
	const FT_Bitmap *b = &slot->bitmap;
	if (!b->buffer || !b->width || !b->rows || b->pixel_mode != FT_PIXEL_MODE_GRAY ||
	    b->num_grays != 256 || b->pitch <= 0 || b->width > (unsigned)b->pitch ||
	    b->pitch > 4096 || b->rows > 256) return 0;
	out->hash = UINT64_C(14695981039346656037);
	out->ink = 0;
	out->width = b->width;
	out->rows = b->rows;
	out->left = slot->bitmap_left;
	out->top = slot->bitmap_top;
	for (unsigned y = 0; y < b->rows; ++y)
		for (unsigned x = 0; x < b->width; ++x) {
			unsigned char pixel = b->buffer[(size_t)y * (unsigned)b->pitch + x];
			out->hash = (out->hash ^ pixel) * UINT64_C(1099511628211);
			out->ink += pixel != 0;
		}
	return out->ink != 0;
}

static int same_image(const struct image *a, const struct image *b)
{
	return a->hash == b->hash && a->ink == b->ink && a->width == b->width && a->rows == b->rows &&
	       a->left == b->left && a->top == b->top;
}

int main(void)
{
	FT_Library a = NULL, b = NULL;
	FT_Face fa = NULL, fb = NULL;
	FT_UInt initial_a = 0, initial_b = 0, version_a = 0, version_b = 0, after_b = 0;
	FT_Error lcd_errors[3] = {-1, -1, -1};
	struct image image_a = {0}, image_b = {0}, image_after = {0};
	const char *stage = "init";
	int ok = 0;
	if (FT_Init_FreeType(&a) || FT_Init_FreeType(&b)) goto done;
	if (a == b) { b = NULL; goto done; }
	stage = "initial_property";
	if (!get_version(a, &initial_a) || !get_version(b, &initial_b)) goto done;
	FT_UInt requested = initial_a == TT_INTERPRETER_VERSION_35 ?
		TT_INTERPRETER_VERSION_40 : TT_INTERPRETER_VERSION_35;
	stage = "set_property";
	if (FT_Property_Set(a, "truetype", "interpreter-version", &requested)) goto done;
	stage = "isolated_property";
	if (!get_version(a, &version_a) || !get_version(b, &version_b) ||
	    version_a != requested || version_a == initial_a || version_b != initial_b) goto done;
	stage = "lcd_filter";
	/* FreeType 2.13.3 returns Unimplemented_Feature for every argument when
	 * subpixel rendering is disabled.  The NULL probe matches Wine's check. */
	lcd_errors[0] = FT_Library_SetLcdFilter(a, FT_LCD_FILTER_DEFAULT);
	lcd_errors[1] = FT_Library_SetLcdFilter(b, FT_LCD_FILTER_NONE);
	lcd_errors[2] = FT_Library_SetLcdFilter(NULL, (FT_LcdFilter)0);
#ifdef FT_CONFIG_OPTION_SUBPIXEL_RENDERING
	if (lcd_errors[0] || lcd_errors[1] ||
	    FT_ERROR_BASE(lcd_errors[2]) != FT_ERROR_BASE(FT_Err_Invalid_Library_Handle)) goto done;
#else
	for (unsigned i = 0; i < 3; ++i)
		if (FT_ERROR_BASE(lcd_errors[i]) != FT_ERROR_BASE(FT_Err_Unimplemented_Feature)) goto done;
#endif
	stage = "faces";
	if (FT_New_Face(a, "/DejaVuSans.ttf", 0, &fa) || FT_New_Face(b, "/DejaVuSans.ttf", 0, &fb)) goto done;
	if (fa == fb) { fb = NULL; goto done; }
	stage = "sizes";
	if (FT_Set_Pixel_Sizes(fa, 0, PPEM) || FT_Set_Pixel_Sizes(fb, 0, PPEM)) goto done;
	stage = "render_both";
	if (!render(fa, &image_a) || !render(fb, &image_b)) goto done;
	stage = "close_first_face";
	FT_Error err = FT_Done_Face(fa);
	fa = NULL;
	if (err) goto done;
	stage = "close_first_library";
	err = FT_Done_FreeType(a);
	a = NULL;
	if (err) goto done;
	stage = "second_after_close";
	if (!get_version(b, &after_b) || after_b != initial_b ||
	    !render(fb, &image_after) || !same_image(&image_b, &image_after)) goto done;
	ok = 1;
done:
	if (fa && FT_Done_Face(fa)) { ok = 0; stage = "done_face_a"; }
	if (fb && FT_Done_Face(fb)) { ok = 0; stage = "done_face_b"; }
	if (a && FT_Done_FreeType(a)) { ok = 0; stage = "done_library_a"; }
	if (b && FT_Done_FreeType(b)) { ok = 0; stage = "done_library_b"; }
	if (!ok) {
		fprintf(stderr, "KWFEX_FT_SETTINGS_ERROR stage=%s lcdErrors=[%d,%d,%d]\n",
			stage, lcd_errors[0], lcd_errors[1], lcd_errors[2]);
		return 1;
	}
	printf("KWFEX_FT_SETTINGS {\"initialA\":%u,\"initialB\":%u,\"versionA\":%u,\"versionB\":%u,"
	       "\"versionBAfterClose\":%u,\"lcdFilters\":[%u,%u],\"lcdErrors\":[%d,%d,%d],"
	       "\"pixelHashA\":\"%016" PRIx64 "\","
	       "\"pixelHashB\":\"%016" PRIx64 "\",\"pixelHashBAfterClose\":\"%016" PRIx64 "\","
	       "\"inkA\":%zu,\"inkB\":%zu,\"propertyGets\":5,\"propertySets\":1,\"lcdSets\":3,\"renders\":3}\n",
	       initial_a, initial_b, version_a, version_b, after_b,
	       (unsigned)FT_LCD_FILTER_DEFAULT, (unsigned)FT_LCD_FILTER_NONE,
	       lcd_errors[0], lcd_errors[1], lcd_errors[2],
	       image_a.hash, image_b.hash, image_after.hash, image_a.ink, image_b.ink);
	return 0;
}
