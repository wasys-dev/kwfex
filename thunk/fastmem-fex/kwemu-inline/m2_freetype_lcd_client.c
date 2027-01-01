/* SPDX-License-Identifier: MIT */
/* Native FreeType LCD, vertical LCD and grayscale rendering on one face. */
#include <ft2build.h>
#include FT_FREETYPE_H

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct image {
	int mode, pixel_mode, pitch, left, top;
	unsigned code, width, rows, ink;
	uint64_t hash;
	FT_Byte *pixels;
};

static FT_Int32 target_for(FT_Render_Mode mode)
{
	return mode == FT_RENDER_MODE_LCD ? FT_LOAD_TARGET_LCD :
	       mode == FT_RENDER_MODE_LCD_V ? FT_LOAD_TARGET_LCD_V : FT_LOAD_TARGET_NORMAL;
}

/* Keep only meaningful pixels from the two-step reference. Direct loads are
 * compared row by row; pitch padding is never read. */
static int capture(FT_Face face, FT_UInt index, unsigned code, FT_Render_Mode mode,
		   int pixel_mode, struct image *out, const struct image *reference)
{
	FT_GlyphSlot slot = face->glyph;
	if (!slot || slot->glyph_index != index || slot->format != FT_GLYPH_FORMAT_BITMAP) return 0;
	const FT_Bitmap *bm = &slot->bitmap;
	if (!bm->buffer || !bm->width || !bm->rows || bm->width > 4096 || bm->rows > 4096 ||
	    bm->pitch <= 0 || bm->pitch > 16384 || bm->width > (unsigned)bm->pitch ||
	    bm->pixel_mode != pixel_mode ||
	    (mode == FT_RENDER_MODE_LCD && bm->width % 3) ||
	    (mode == FT_RENDER_MODE_LCD_V && bm->rows % 3) ||
	    (mode == FT_RENDER_MODE_NORMAL && bm->num_grays != 256)) return 0;
	out->mode = (int)mode;
	out->code = code;
	out->pixel_mode = bm->pixel_mode;
	out->width = bm->width;
	out->rows = bm->rows;
	out->pitch = bm->pitch;
	out->left = slot->bitmap_left;
	out->top = slot->bitmap_top;
	out->ink = 0;
	out->hash = UINT64_C(14695981039346656037);
	if (reference) {
		if (out->width != reference->width || out->rows != reference->rows ||
		    out->pitch != reference->pitch || out->left != reference->left ||
		    out->top != reference->top || !reference->pixels) return 0;
	} else {
		out->pixels = malloc((size_t)bm->width * bm->rows);
		if (!out->pixels) return 0;
	}
	unsigned partial = 0;
	/* Width is the number of meaningful bytes for these 8-bit modes.
	 * Never include pitch padding in the digest or coverage count. */
	for (unsigned y = 0; y < bm->rows; ++y) {
		const FT_Byte *row = bm->buffer + (size_t)y * (unsigned)bm->pitch;
		if (reference) {
			if (memcmp(row, reference->pixels + (size_t)y * bm->width, bm->width)) return 0;
		} else {
			memcpy(out->pixels + (size_t)y * bm->width, row, bm->width);
		}
		for (unsigned x = 0; x < bm->width; ++x) {
			unsigned value = row[x];
			out->hash = (out->hash ^ value) * UINT64_C(1099511628211);
			out->ink += value != 0;
			partial += value != 0 && value != 255;
		}
	}
	return out->ink != 0 && partial != 0 &&
	       (!reference || (out->ink == reference->ink && out->hash == reference->hash));
}

static int render(FT_Face face, FT_UInt index, unsigned code, FT_Render_Mode mode,
		  int pixel_mode, struct image *out, FT_Error *error)
{
	/* Each render starts from a freshly loaded outline, including NORMAL
	 * after the two LCD modes. No bitmap is reused across modes. */
	*error = FT_Load_Glyph(face, index, FT_LOAD_NO_BITMAP | FT_LOAD_NO_HINTING | target_for(mode));
	if (*error) return 0;
	FT_GlyphSlot slot = face->glyph;
	if (!slot || slot->glyph_index != index || slot->format != FT_GLYPH_FORMAT_OUTLINE ||
	    slot->outline.n_points <= 0 || slot->outline.n_contours <= 0) return 0;
	*error = FT_Render_Glyph(slot, mode);
	return !*error && capture(face, index, code, mode, pixel_mode, out, NULL);
}

int main(void)
{
	static const unsigned codes[] = { 'A', 'g' };
	static const FT_Render_Mode modes[] = { FT_RENDER_MODE_LCD, FT_RENDER_MODE_LCD_V, FT_RENDER_MODE_NORMAL };
	static const int pixel_modes[] = { FT_PIXEL_MODE_LCD, FT_PIXEL_MODE_LCD_V, FT_PIXEL_MODE_GRAY };
	static const FT_Int32 gray_flags[] = {
		FT_LOAD_RENDER | FT_LOAD_NO_HINTING,
		FT_LOAD_RENDER | FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP,
		FT_LOAD_RENDER | FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LIGHT,
	};
	_Static_assert((FT_LOAD_RENDER | FT_LOAD_NO_HINTING) == 0x6, "gray flags");
	_Static_assert((FT_LOAD_RENDER | FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP) == 0xe, "gray flags");
	_Static_assert((FT_LOAD_RENDER | FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LIGHT) == 0x1000c, "gray flags");
	FT_Library lib = NULL;
	FT_Face face = NULL;
	FT_UInt indices[2];
	struct image images[3][2] = {0};
	struct image direct_char[2][2] = {0}, direct_glyph[2][2] = {0};
	struct image gray_char[3][2] = {0}, gray_glyph[3][2] = {0};
	FT_Error error = 0;
	const char *stage = "init";
	unsigned code = 0;
	int mode = -1, ok = 0;
	if ((error = FT_Init_FreeType(&lib))) goto done;
	stage = "face";
	if ((error = FT_New_Face(lib, "/DejaVuSans.ttf", 0, &face))) goto done;
	stage = "size";
	if ((error = FT_Set_Pixel_Sizes(face, 0, 32))) goto done;
	stage = "indices";
	for (unsigned i = 0; i < 2; ++i) {
		code = codes[i];
		indices[i] = FT_Get_Char_Index(face, code);
		if (!indices[i] || (i && indices[i] == indices[0])) goto done;
	}
	stage = "render";
	for (unsigned m = 0; m < 3; ++m) {
		mode = (int)modes[m];
		for (unsigned i = 0; i < 2; ++i) {
			code = codes[i];
			if (!render(face, indices[i], code, modes[m], pixel_modes[m], &images[m][i], &error)) goto done;
		}
		if (images[m][0].hash == images[m][1].hash) goto done;
	}
	for (unsigned m = 0; m < 2; ++m) {
		mode = (int)modes[m];
		const FT_Int32 flags = FT_LOAD_RENDER | FT_LOAD_NO_BITMAP | FT_LOAD_NO_HINTING | target_for(modes[m]);
		for (unsigned i = 0; i < 2; ++i) {
			code = codes[i];
			stage = "direct_char";
			if ((error = FT_Load_Char(face, code, flags)) ||
			    !capture(face, indices[i], code, modes[m], pixel_modes[m], &direct_char[m][i], &images[m][i])) goto done;
			stage = "direct_glyph";
			if ((error = FT_Load_Glyph(face, indices[i], flags)) ||
			    !capture(face, indices[i], code, modes[m], pixel_modes[m], &direct_glyph[m][i], &images[m][i])) goto done;
		}
	}
	/* Compare each direct character and glyph load byte for byte. These
	 * flags render in the load itself, including the LIGHT target. */
	mode = FT_RENDER_MODE_NORMAL;
	for (unsigned m = 0; m < 3; ++m) {
		for (unsigned i = 0; i < 2; ++i) {
			code = codes[i];
			stage = "gray_char";
			if ((error = FT_Load_Char(face, code, gray_flags[m])) ||
			    !capture(face, indices[i], code, FT_RENDER_MODE_NORMAL, FT_PIXEL_MODE_GRAY,
			             &gray_char[m][i], NULL)) goto done;
			stage = "gray_glyph";
			if ((error = FT_Load_Glyph(face, indices[i], gray_flags[m])) ||
			    !capture(face, indices[i], code, FT_RENDER_MODE_NORMAL, FT_PIXEL_MODE_GRAY,
			             &gray_glyph[m][i], &gray_char[m][i])) goto done;
		}
	}
	ok = 1;
done:
	for (unsigned m = 0; m < 3; ++m) for (unsigned i = 0; i < 2; ++i) free(images[m][i].pixels);
	for (unsigned m = 0; m < 3; ++m) for (unsigned i = 0; i < 2; ++i) free(gray_char[m][i].pixels);
	if (face) {
		FT_Error e = FT_Done_Face(face);
		if (e) { ok = 0; stage = "done_face"; error = e; }
	}
	if (lib) {
		FT_Error e = FT_Done_FreeType(lib);
		if (e) { ok = 0; stage = "done_library"; error = e; }
	}
	if (!ok) {
		fprintf(stderr, "KWFEX_FT_LCD_ERROR stage=%s mode=%d code=%u error=%d\n",
			stage, mode, code, (int)error);
		return 1;
	}
	printf("KWFEX_FT_LCD {");
	const char *names[] = { "cases", "directChar", "directGlyph" };
	for (unsigned a = 0; a < 3; ++a) {
		printf("%s\"%s\":[", a ? "," : "", names[a]);
		for (unsigned m = 0; m < (a ? 2u : 3u); ++m) for (unsigned i = 0; i < 2; ++i) {
			const struct image *im = a == 0 ? &images[m][i] : a == 1 ? &direct_char[m][i] : &direct_glyph[m][i];
			printf("%s{\"mode\":%d,\"code\":%u,\"pixelMode\":%d,\"width\":%u,\"rows\":%u,"
			       "\"pitch\":%d,\"left\":%d,\"top\":%d,\"ink\":%u,\"hash\":\"%016" PRIx64 "\"}",
			       (m || i) ? "," : "", im->mode, im->code, im->pixel_mode, im->width,
			       im->rows, im->pitch, im->left, im->top, im->ink, im->hash);
		}
		printf("]");
	}
	for (unsigned a = 0; a < 2; ++a) {
		printf(",\"%s\":[", a ? "grayGlyph" : "grayChar");
		for (unsigned m = 0; m < 3; ++m) for (unsigned i = 0; i < 2; ++i) {
			const struct image *im = a ? &gray_glyph[m][i] : &gray_char[m][i];
			printf("%s{\"flags\":%" PRIu32 ",\"mode\":%d,\"code\":%u,\"pixelMode\":%d,\"width\":%u,\"rows\":%u,"
			       "\"pitch\":%d,\"left\":%d,\"top\":%d,\"ink\":%u,\"hash\":\"%016" PRIx64 "\"}",
			       (m || i) ? "," : "", (uint32_t)gray_flags[m], im->mode, im->code, im->pixel_mode,
			       im->width, im->rows, im->pitch, im->left, im->top, im->ink, im->hash);
		}
		printf("]");
	}
	printf("}\n");
	return 0;
}
