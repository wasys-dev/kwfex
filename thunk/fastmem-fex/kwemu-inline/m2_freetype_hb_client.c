/* SPDX-License-Identifier: MIT */
/* An ordinary client of the public FreeType and HarfBuzz APIs. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_TRUETYPE_TABLES_H
#include <hb.h>
#include <hb-ot.h>

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { MAX_TABLES = 256, PPEM = 32, CANVAS_W = 1024, CANVAS_H = 128, BASELINE = 64 };

struct sfnt_table { FT_ULong tag, length; };
struct table_source {
	FT_Face face;
	struct sfnt_table tables[MAX_TABLES];
	unsigned count, calls, loaded, missing, seen;
	uint64_t bytes;
	int failed;
};

static uint64_t mix(uint64_t hash, uint32_t value)
{
	for (unsigned i = 0; i < 4; ++i, value >>= 8)
		hash = (hash ^ (value & 255u)) * UINT64_C(1099511628211);
	return hash;
}

static int enumerate_tables(struct table_source *source)
{
	FT_ULong count = 0;
	if (FT_Sfnt_Table_Info(source->face, 0, NULL, &count) || !count || count > MAX_TABLES)
		return 0;
	source->count = (unsigned)count;
	for (unsigned i = 0; i < source->count; ++i) {
		struct sfnt_table *table = &source->tables[i];
		if (FT_Sfnt_Table_Info(source->face, i, &table->tag, &table->length) ||
		    !table->tag || table->tag > UINT32_MAX || !table->length || table->length > 16u * 1024u * 1024u)
			return 0;
		for (unsigned j = 0; j < i; ++j)
			if (source->tables[j].tag == table->tag) return 0;
	}
	return 1;
}

/* The face owns each returned blob. Missing tables are answered locally;
 * only tags found in the enumerated directory cross the FreeType boundary. */
static hb_blob_t *reference_table(hb_face_t *face, hb_tag_t tag, void *user_data)
{
	struct table_source *source = user_data;
	(void)face;
	++source->calls;
	for (unsigned i = 0; i < source->count; ++i) {
		const struct sfnt_table *table = &source->tables[i];
		if (table->tag != tag) continue;
		FT_ULong length = table->length;
		FT_Byte *data = malloc((size_t)length);
		if (!data || FT_Load_Sfnt_Table(source->face, table->tag, 0, data, &length) || length != table->length) {
			free(data);
			source->failed = 1;
			return hb_blob_get_empty();
		}
		hb_blob_t *blob = hb_blob_create((const char *)data, (unsigned)length, HB_MEMORY_MODE_READONLY, data, free);
		if (hb_blob_get_length(blob) != length) {
			hb_blob_destroy(blob);
			source->failed = 1;
			return hb_blob_get_empty();
		}
		++source->loaded;
		source->bytes += length;
		if (tag == HB_TAG('h','e','a','d')) source->seen |= 1u;
		if (tag == HB_TAG('c','m','a','p')) source->seen |= 2u;
		if (tag == HB_TAG('G','S','U','B')) source->seen |= 4u;
		return blob;
	}
	++source->missing;
	return hb_blob_get_empty();
}

static int round_26_6(int64_t value)
{
	/* Bounds are checked before this conversion. */
	return value >= 0 ? (int)((value + 32) / 64) : -(int)((-value + 32) / 64);
}

struct shape_result { unsigned glyphs; uint64_t shape_hash, pixel_hash; size_t ink; };

static int shape_and_render(FT_Face ft_face, hb_font_t *font, const char *utf8,
			    hb_direction_t direction, hb_script_t script, const char *language,
			    int office, struct shape_result *result)
{
	hb_buffer_t *buffer = hb_buffer_create();
	unsigned count = 0, pos_count = 0;
	uint8_t *canvas = NULL;
	int ok = 0;
	if (buffer == hb_buffer_get_empty()) goto done;
	hb_buffer_set_direction(buffer, direction);
	hb_buffer_set_script(buffer, script);
	hb_buffer_set_language(buffer, hb_language_from_string(language, -1));
	hb_buffer_add_utf8(buffer, utf8, -1, 0, -1);
	hb_shape(font, buffer, NULL, 0);
	if (!hb_buffer_allocation_successful(buffer) || !hb_buffer_get_length(buffer)) goto done;
	hb_glyph_info_t *info = hb_buffer_get_glyph_infos(buffer, &count);
	hb_glyph_position_t *pos = hb_buffer_get_glyph_positions(buffer, &pos_count);
	if (!info || !pos || !count || count != pos_count || count > 64) goto done;
	/* The Latin "ffi" must be one ligature, with byte clusters 0,1,4,5.
	 * Arabic may use contextual forms with or without a ligature. */
	if (office) {
		static const unsigned clusters[] = { 0, 1, 4, 5 };
		if (count != 4) goto done;
		for (unsigned i = 0; i < count; ++i) if (info[i].cluster != clusters[i]) goto done;
	} else if (count < 8 || count > 12) goto done;

	canvas = calloc((size_t)CANVAS_W * CANVAS_H, 1);
	if (!canvas) goto done;
	uint64_t hash = UINT64_C(14695981039346656037);
	int64_t pen_x = 8 * 64, pen_y = 0;
	unsigned substitutions = 0;
	for (unsigned i = 0; i < count; ++i) {
		const hb_glyph_position_t *p = &pos[i];
		if (!info[i].codepoint || info[i].codepoint >= (FT_ULong)ft_face->num_glyphs ||
		    info[i].cluster >= strlen(utf8) ||
		    (i && (direction == HB_DIRECTION_RTL ? info[i].cluster > info[i-1].cluster :
						 info[i].cluster < info[i-1].cluster))) goto done;
		if (!office) {
			const unsigned char *ptext = (const unsigned char *)utf8 + info[i].cluster;
			uint32_t unicode = ptext[0];
			hb_codepoint_t nominal;
			if (unicode >= 0xc0u) {
				if (unicode > 0xdfu || (ptext[1] & 0xc0u) != 0x80u) goto done;
				unicode = ((unicode & 0x1fu) << 6) | (ptext[1] & 0x3fu);
			}
			if (!hb_font_get_nominal_glyph(font, unicode, &nominal)) goto done;
			substitutions += nominal != info[i].codepoint;
		}
		hash = mix(mix(hash, info[i].codepoint), info[i].cluster);
		hash = mix(mix(hash, (uint32_t)p->x_advance), (uint32_t)p->y_advance);
		hash = mix(mix(hash, (uint32_t)p->x_offset), (uint32_t)p->y_offset);
		if (FT_Load_Glyph(ft_face, info[i].codepoint, FT_LOAD_NO_BITMAP | FT_LOAD_RENDER)) goto done;
		FT_GlyphSlot slot = ft_face->glyph;
		if (!slot || slot->glyph_index != info[i].codepoint || slot->format != FT_GLYPH_FORMAT_BITMAP) goto done;
		const FT_Bitmap *bitmap = &slot->bitmap;
		int64_t bx = pen_x + p->x_offset, by = pen_y + p->y_offset;
		if (bx < -CANVAS_W * 64 || bx > CANVAS_W * 64 || by < -CANVAS_H * 64 || by > CANVAS_H * 64)
			goto done;
		int x0 = round_26_6(bx) + slot->bitmap_left;
		int y0 = BASELINE - round_26_6(by) - slot->bitmap_top;
		if (bitmap->width || bitmap->rows) {
			if (!bitmap->buffer || bitmap->pixel_mode != FT_PIXEL_MODE_GRAY || bitmap->num_grays != 256 ||
			    bitmap->pitch <= 0 || bitmap->width > (unsigned)bitmap->pitch ||
			    x0 < 0 || y0 < 0 || x0 > CANVAS_W || y0 > CANVAS_H ||
			    bitmap->width > (unsigned)(CANVAS_W - x0) || bitmap->rows > (unsigned)(CANVAS_H - y0))
				goto done;
			for (unsigned y = 0; y < bitmap->rows; ++y) for (unsigned x = 0; x < bitmap->width; ++x) {
				unsigned coverage = bitmap->buffer[(size_t)y * (unsigned)bitmap->pitch + x];
				uint8_t *pixel = &canvas[(size_t)(y0 + (int)y) * CANVAS_W + x0 + x];
				*pixel = (uint8_t)(*pixel + ((255u - *pixel) * coverage + 127u) / 255u);
			}
		}
		pen_x += p->x_advance;
		pen_y += p->y_advance;
		if (pen_x < -CANVAS_W * 64 || pen_x > CANVAS_W * 64 ||
		    pen_y < -CANVAS_H * 64 || pen_y > CANVAS_H * 64) goto done;
	}
	if (!office && !substitutions) goto done;
	result->glyphs = count;
	result->shape_hash = hash;
	result->pixel_hash = UINT64_C(14695981039346656037);
	for (size_t i = 0; i < (size_t)CANVAS_W * CANVAS_H; ++i) {
		result->pixel_hash = (result->pixel_hash ^ canvas[i]) * UINT64_C(1099511628211);
		result->ink += canvas[i] != 0;
	}
	ok = result->ink > 0;
done:
	free(canvas);
	hb_buffer_destroy(buffer);
	return ok;
}

int main(void)
{
	static const char arabic[] = "\xd8\xa7\xd9\x84\xd8\xb3\xd9\x84\xd8\xa7\xd9\x85 "
		"\xd8\xb9\xd9\x84\xd9\x8a\xd9\x83\xd9\x85"; /* السلام عليكم */
	FT_Library library = NULL;
	FT_Face ft_face = NULL;
	hb_face_t *face = NULL;
	hb_font_t *font = NULL;
	struct table_source source = {0};
	struct shape_result results[2] = {{0}};
	int rc = 1;
	if (FT_Init_FreeType(&library) || FT_New_Face(library, "/DejaVuSans.ttf", 0, &ft_face) ||
	    FT_Set_Pixel_Sizes(ft_face, 0, PPEM)) goto done;
	source.face = ft_face;
	if (!enumerate_tables(&source)) goto done;
	face = hb_face_create_for_tables(reference_table, &source, NULL);
	if (face == hb_face_get_empty() || !ft_face->units_per_EM || hb_face_get_upem(face) != ft_face->units_per_EM)
		goto done;
	font = hb_font_create(face);
	if (font == hb_font_get_empty()) goto done;
	hb_ot_font_set_funcs(font);
	hb_font_set_scale(font, PPEM * 64, PPEM * 64);
	hb_font_set_ppem(font, PPEM, PPEM);
	if (!shape_and_render(ft_face, font, "office", HB_DIRECTION_LTR, HB_SCRIPT_LATIN, "en", 1, &results[0]) ||
	    !shape_and_render(ft_face, font, arabic, HB_DIRECTION_RTL, HB_SCRIPT_ARABIC, "ar", 0, &results[1]) ||
	    source.failed || (source.seen & 7u) != 7u || !source.loaded || !source.bytes) goto done;
	rc = 0;
done:
	if (font) hb_font_destroy(font);
	if (face) hb_face_destroy(face);
	if (ft_face && FT_Done_Face(ft_face)) rc = 1;
	if (library && FT_Done_FreeType(library)) rc = 1;
	if (rc) fprintf(stderr, "KWFEX_FT_HB_ERROR calls=%u loaded=%u missing=%u failed=%d\n",
			source.calls, source.loaded, source.missing, source.failed);
	else printf("KWFEX_FT_HB {\"cases\":2,\"glyphCounts\":[%u,%u],\"shapeHashes\":[\"%016" PRIx64 "\",\"%016" PRIx64 "\"],"
		    "\"pixelHashes\":[\"%016" PRIx64 "\",\"%016" PRIx64 "\"],\"ink\":[%zu,%zu],"
		    "\"tableCalls\":%u,\"tablesLoaded\":%u,\"missingTables\":%u,\"tableBytes\":%" PRIu64 "}\n",
		    results[0].glyphs, results[1].glyphs, results[0].shape_hash, results[1].shape_hash,
		    results[0].pixel_hash, results[1].pixel_hash, results[0].ink, results[1].ink,
		    source.calls, source.loaded, source.missing, source.bytes);
	return rc;
}
