/* SPDX-License-Identifier: MIT */
#include <ft2build.h>
#include FT_FREETYPE_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void print_hex(const uint8_t *bytes, size_t length)
{
	for (size_t i = 0; i < length; ++i)
		printf("%02x", (unsigned)bytes[i]);
}

static void print_face_fields(FT_Face face)
{
	printf("{\"num_faces\":%lld,\"face_index\":%lld,\"units_per_EM\":%u,"
	       "\"ascender\":%d,\"descender\":%d,\"height\":%d,"
	       "\"max_advance_width\":%d,\"underline_position\":%d,"
	       "\"underline_thickness\":%d,\"bbox\":{\"xMin\":%lld,\"yMin\":%lld,"
	       "\"xMax\":%lld,\"yMax\":%lld}}",
	       (long long)face->num_faces, (long long)face->face_index,
	       (unsigned)face->units_per_EM, (int)face->ascender,
	       (int)face->descender, (int)face->height, (int)face->max_advance_width,
	       (int)face->underline_position, (int)face->underline_thickness,
	       (long long)face->bbox.xMin, (long long)face->bbox.yMin,
	       (long long)face->bbox.xMax, (long long)face->bbox.yMax);
}

static void print_size_fields(FT_Size size)
{
	const FT_Size_Metrics *m = &size->metrics;
	printf("{\"x_ppem\":%u,\"y_ppem\":%u,\"x_scale\":%lld,\"y_scale\":%lld,"
	       "\"ascender\":%lld,\"descender\":%lld,\"height\":%lld,\"max_advance\":%lld}",
	       (unsigned)m->x_ppem, (unsigned)m->y_ppem,
	       (long long)m->x_scale, (long long)m->y_scale,
	       (long long)m->ascender, (long long)m->descender,
	       (long long)m->height, (long long)m->max_advance);
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s font.ttf pixel-size\n", argv[0]);
		return 2;
	}
	FILE *file = fopen(argv[1], "rb");
	if (!file)
		return 3;
	if (fseek(file, 0, SEEK_END) != 0) {
		fclose(file);
		return 4;
	}
	const long file_size = ftell(file);
	if (file_size <= 0 || fseek(file, 0, SEEK_SET) != 0) {
		fclose(file);
		return 5;
	}
	uint8_t *font = malloc((size_t)file_size);
	if (!font || fread(font, 1, (size_t)file_size, file) != (size_t)file_size) {
		free(font);
		fclose(file);
		return 6;
	}
	fclose(file);
	const unsigned pixel_size = (unsigned)strtoul(argv[2], NULL, 10);
	FT_Library library = NULL;
	FT_Face face = NULL;
	if (FT_Init_FreeType(&library) != 0 ||
	    FT_New_Memory_Face(library, font, file_size, 0, &face) != 0 ||
	    FT_Set_Pixel_Sizes(face, 0, pixel_size) != 0 ||
	    !face->size || face->size->face != face)
		return 7;

	printf("{\"freetype_version\":\"%d.%d.%d\",\"family_name\":\"%s\","
	       "\"pixel_size\":%u,\"first_code\":33,\"glyph_count\":64,\"face_fields\":",
	       FREETYPE_MAJOR, FREETYPE_MINOR, FREETYPE_PATCH,
	       face->family_name ? face->family_name : "", pixel_size);
	print_face_fields(face);
	printf(",\"size_fields\":");
	print_size_fields(face->size);
	printf(",\"glyphs\":[\n");
	for (unsigned code = 0x21; code <= 0x60; ++code) {
		if (FT_Load_Char(face, code, FT_LOAD_NO_BITMAP) != 0 ||
		    FT_Render_Glyph(face->glyph, FT_RENDER_MODE_NORMAL) != 0)
			return 8;
		const FT_GlyphSlot slot = face->glyph;
		const unsigned pitch = slot->bitmap.pitch < 0
			? (unsigned)(-slot->bitmap.pitch) : (unsigned)slot->bitmap.pitch;
		const size_t byte_length = (size_t)slot->bitmap.rows * pitch;
		if ((byte_length != 0 && !slot->bitmap.buffer) || slot->face != face ||
		    !face->size || face->size->face != face ||
		    slot->glyph_index == 0 || slot->glyph_index != FT_Get_Char_Index(face, code))
			return 9;
		printf("{\"code\":%u,\"metrics\":{\"width\":%lld,\"height\":%lld,"
		       "\"horiBearingX\":%lld,\"horiBearingY\":%lld,\"horiAdvance\":%lld,"
		       "\"vertBearingX\":%lld,\"vertBearingY\":%lld,\"vertAdvance\":%lld},"
		       "\"advance_x\":%lld,\"advance_y\":%lld,"
		       "\"slot_fields\":{\"glyph_index\":%u,\"linear_hori_advance\":%lld,"
		       "\"linear_vert_advance\":%lld,\"face_matches\":true},",
		       code,
		       (long long)slot->metrics.width, (long long)slot->metrics.height,
		       (long long)slot->metrics.horiBearingX,
		       (long long)slot->metrics.horiBearingY,
		       (long long)slot->metrics.horiAdvance,
		       (long long)slot->metrics.vertBearingX,
		       (long long)slot->metrics.vertBearingY,
		       (long long)slot->metrics.vertAdvance,
		       (long long)slot->advance.x, (long long)slot->advance.y,
		       (unsigned)slot->glyph_index, (long long)slot->linearHoriAdvance,
		       (long long)slot->linearVertAdvance);
		printf("\"size_fields\":");
		print_size_fields(face->size);
		printf(",\"bitmap_width\":%u,\"bitmap_rows\":%u,\"bitmap_pitch\":%d,"
		       "\"bitmap_left\":%d,\"bitmap_top\":%d,\"pixel_mode\":%u,"
		       "\"bitmap_bytes\":%zu,\"bitmap_hex\":\"",
		       (unsigned)slot->bitmap.width, (unsigned)slot->bitmap.rows,
		       (int)slot->bitmap.pitch, (int)slot->bitmap_left,
		       (int)slot->bitmap_top, (unsigned)slot->bitmap.pixel_mode,
		       byte_length);
		if (byte_length != 0)
			print_hex(slot->bitmap.buffer, byte_length);
		printf("\"}%s\n", code == 0x60 ? "" : ",");
	}
	printf("]}\n");
	FT_Done_Face(face);
	FT_Done_FreeType(library);
	free(font);
	return 0;
}
