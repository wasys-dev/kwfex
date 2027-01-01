/* SPDX-License-Identifier: MIT */
/* Public hb-ft font callbacks, shaping and rasterization on one live face. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_ADVANCES_H
#include <hb.h>
#include <hb-ft.h>

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { PPEM = 32, W = 1024, H = 128, BASELINE = 64, ROUNDS = 2,
       SHAPE_ROUNDS = 5, SHAPE_PAIRS = 8, SHAPE_WARMUPS = 1 };
static const FT_Int32 load_flags = FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP;
static const char arabic[] = "\xd8\xa7\xd9\x84\xd8\xb3\xd9\x84\xd8\xa7\xd9\x85 "
	"\xd8\xb9\xd9\x84\xd9\x8a\xd9\x83\xd9\x85"; /* السلام عليكم */

struct result {
	unsigned glyphs;
	uint64_t shape_hash, pixel_hash;
	size_t ink;
};

static uint64_t mix(uint64_t h, uint32_t v)
{
	for (unsigned i = 0; i < 4; ++i, v >>= 8)
		h = (h ^ (v & 255u)) * UINT64_C(1099511628211);
	return h;
}

static int round_26_6(int64_t v)
{
	return v >= 0 ? (int)((v + 32) / 64) : -(int)((-v + 32) / 64);
}

static hb_buffer_t *shape_buffer(hb_font_t *font, const char *text, int latin)
{
	hb_buffer_t *buf = hb_buffer_create();
	if (buf == hb_buffer_get_empty()) {
		hb_buffer_destroy(buf);
		return NULL;
	}
	hb_buffer_set_direction(buf, latin ? HB_DIRECTION_LTR : HB_DIRECTION_RTL);
	hb_buffer_set_script(buf, latin ? HB_SCRIPT_LATIN : HB_SCRIPT_ARABIC);
	hb_buffer_set_language(buf, hb_language_from_string(latin ? "en" : "ar", -1));
	hb_buffer_add_utf8(buf, text, -1, 0, -1);
	hb_shape(font, buf, NULL, 0);
	if (!hb_buffer_allocation_successful(buf)) {
		hb_buffer_destroy(buf);
		return NULL;
	}
	return buf;
}

static uint64_t glyph_hash(uint64_t h, const hb_glyph_info_t *info, const hb_glyph_position_t *pos)
{
	h = mix(mix(h, info->codepoint), info->cluster);
	h = mix(mix(h, (uint32_t)pos->x_advance), (uint32_t)pos->y_advance);
	return mix(mix(h, (uint32_t)pos->x_offset), (uint32_t)pos->y_offset);
}

static int shape_render(FT_Face face, hb_font_t *font, const char *text, int latin,
			struct result *out)
{
	hb_buffer_t *buf = shape_buffer(font, text, latin);
	uint8_t *pixels = NULL;
	int ok = 0;
	unsigned count = 0, pos_count = 0, substitutions = 0;
	memset(out, 0, sizeof(*out));
	if (!buf) return 0;
	hb_glyph_info_t *info = hb_buffer_get_glyph_infos(buf, &count);
	hb_glyph_position_t *pos = hb_buffer_get_glyph_positions(buf, &pos_count);
	if (!info || !pos || count != pos_count || !count || count > 64) goto done;
	if (latin) {
		static const unsigned clusters[] = { 0, 1, 4, 5 };
		if (count != 4) goto done;
		for (unsigned i = 0; i < count; ++i) if (info[i].cluster != clusters[i]) goto done;
	} else if (count < 8 || count > 12) goto done;
	pixels = calloc((size_t)W * H, 1);
	if (!pixels) goto done;
	uint64_t h = UINT64_C(14695981039346656037);
	int64_t pen_x = 8 * 64, pen_y = 0;
	for (unsigned i = 0; i < count; ++i) {
		const hb_glyph_position_t *p = &pos[i];
		if (!info[i].codepoint || info[i].codepoint >= (FT_ULong)face->num_glyphs ||
		    info[i].cluster >= strlen(text) ||
		    (i && (latin ? info[i].cluster < info[i-1].cluster : info[i].cluster > info[i-1].cluster)))
			goto done;
		if (!latin) {
			const unsigned char *s = (const unsigned char *)text + info[i].cluster;
			uint32_t code = s[0];
			hb_codepoint_t nominal;
			if (code >= 0xc0u) {
				if (code > 0xdfu || (s[1] & 0xc0u) != 0x80u) goto done;
				code = ((code & 0x1fu) << 6) | (s[1] & 0x3fu);
			}
			if (!hb_font_get_nominal_glyph(font, code, &nominal)) goto done;
			substitutions += nominal != info[i].codepoint;
		}
		h = glyph_hash(h, &info[i], p);
		if (FT_Load_Glyph(face, info[i].codepoint, load_flags) ||
		    FT_Render_Glyph(face->glyph, FT_RENDER_MODE_NORMAL)) goto done;
		FT_GlyphSlot slot = face->glyph;
		if (!slot || slot->glyph_index != info[i].codepoint || slot->format != FT_GLYPH_FORMAT_BITMAP)
			goto done;
		const FT_Bitmap *bm = &slot->bitmap;
		int64_t bx = pen_x + p->x_offset, by = pen_y + p->y_offset;
		if (bx < -W * 64 || bx > W * 64 || by < -H * 64 || by > H * 64) goto done;
		int x0 = round_26_6(bx) + slot->bitmap_left;
		int y0 = BASELINE - round_26_6(by) - slot->bitmap_top;
		if (bm->width || bm->rows) {
			if (!bm->buffer || bm->pixel_mode != FT_PIXEL_MODE_GRAY || bm->num_grays != 256 ||
			    bm->pitch <= 0 || bm->width > (unsigned)bm->pitch ||
			    x0 < 0 || y0 < 0 || x0 > W || y0 > H ||
			    bm->width > (unsigned)(W - x0) || bm->rows > (unsigned)(H - y0)) goto done;
			for (unsigned y = 0; y < bm->rows; ++y) for (unsigned x = 0; x < bm->width; ++x) {
				unsigned coverage = bm->buffer[(size_t)y * (unsigned)bm->pitch + x];
				uint8_t *d = &pixels[(size_t)(y0 + (int)y) * W + x0 + x];
				*d = (uint8_t)(*d + ((255u - *d) * coverage + 127u) / 255u);
			}
		}
		pen_x += p->x_advance;
		pen_y += p->y_advance;
		if (pen_x < -W * 64 || pen_x > W * 64 || pen_y < -H * 64 || pen_y > H * 64) goto done;
	}
	if (!latin && !substitutions) goto done;
	out->glyphs = count;
	out->shape_hash = h;
	out->pixel_hash = UINT64_C(14695981039346656037);
	for (size_t i = 0; i < (size_t)W * H; ++i) {
		out->pixel_hash = (out->pixel_hash ^ pixels[i]) * UINT64_C(1099511628211);
		out->ink += pixels[i] != 0;
	}
	ok = out->ink != 0;
done:
	free(pixels);
	hb_buffer_destroy(buf);
	return ok;
}

static int same_result(const struct result *a, const struct result *b)
{
	return a->glyphs == b->glyphs && a->shape_hash == b->shape_hash &&
	       a->pixel_hash == b->pixel_hash && a->ink == b->ink;
}

static int monotonic_ns(uint64_t *out)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) || ts.tv_sec < 0 ||
	    ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) return 0;
	*out = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
	return 1;
}

/* Match the complete glyph sequence and positions hashed by shape_render. */
static int shape_matches(hb_buffer_t *buf, const struct result *expected)
{
	unsigned count = 0, pos_count = 0;
	hb_glyph_info_t *info = hb_buffer_get_glyph_infos(buf, &count);
	hb_glyph_position_t *pos = hb_buffer_get_glyph_positions(buf, &pos_count);
	if (!info || !pos || !count || count != pos_count || count != expected->glyphs) return 0;
	uint64_t hash = UINT64_C(14695981039346656037);
	for (unsigned i = 0; i < count; ++i) hash = glyph_hash(hash, &info[i], &pos[i]);
	return hash == expected->shape_hash;
}

static int measure_shapes(FT_Face face, hb_font_t *reused_font, const struct result expected[2],
			  uint64_t samples[SHAPE_ROUNDS])
{
	for (unsigned r = 0; r < SHAPE_WARMUPS + SHAPE_ROUNDS; ++r) {
		hb_buffer_t *buffers[SHAPE_PAIRS][2] = {{NULL}};
		uint64_t begin = 0, end = 0;
		int ok = 0;
		/* Keep shaped buffers for validation and destruction after the clock
		 * stops. In the fresh-font case font lifetime is inside the interval. */
		if (r >= SHAPE_WARMUPS && !monotonic_ns(&begin)) goto cleanup;
		for (unsigned p = 0; p < SHAPE_PAIRS; ++p) {
			hb_font_t *font = reused_font;
			if (!font) {
				font = hb_ft_font_create_referenced(face);
				if (font == hb_font_get_empty() || hb_ft_font_get_ft_face(font) != face) {
					hb_font_destroy(font);
					goto cleanup;
				}
				hb_ft_font_set_load_flags(font, load_flags);
			}
			buffers[p][0] = shape_buffer(font, "office", 1);
			if (buffers[p][0]) buffers[p][1] = shape_buffer(font, arabic, 0);
			if (!reused_font) hb_font_destroy(font);
			if (!buffers[p][0] || !buffers[p][1]) goto cleanup;
		}
		if (r >= SHAPE_WARMUPS) {
			if (!monotonic_ns(&end) || end <= begin) goto cleanup;
			samples[r - SHAPE_WARMUPS] = end - begin;
		}
		for (unsigned p = 0; p < SHAPE_PAIRS; ++p)
			for (unsigned lang = 0; lang < 2; ++lang)
				if (!shape_matches(buffers[p][lang], &expected[lang])) goto cleanup;
		ok = 1;
cleanup:
		for (unsigned p = 0; p < SHAPE_PAIRS; ++p)
			for (unsigned lang = 0; lang < 2; ++lang)
				if (buffers[p][lang]) hb_buffer_destroy(buffers[p][lang]);
		if (!ok) return 0;
	}
	return 1;
}

#include "m2_freetype_hb_draw.inc"

int main(void)
{
	static const FT_ULong codes[] = { 'A', 'g', 0x03a9, 0x0633 };
	FT_Library lib = NULL;
	FT_Face face = NULL, borrowed = NULL;
	hb_font_t *font = NULL;
	struct result first[2] = {{0}}, current[2];
	hb_position_t advances[sizeof(codes) / sizeof(codes[0])];
	uint64_t shape_ns[SHAPE_ROUNDS], reused_font_ns[SHAPE_ROUNDS];
	uint64_t draw_hash = 0;
	unsigned moves = 0, lines = 0, quadratics = 0, closes = 0;
	uint64_t advance_hash = UINT64_C(14695981039346656037);
	unsigned checks = 0;
	hb_codepoint_t name_glyph = 0, from_name = 0, variation = 0;
	const char *stage = "init";
	int ok = 0;
	if (FT_Init_FreeType(&lib) || FT_New_Face(lib, "/DejaVuSans.ttf", 0, &face) ||
	    FT_Set_Pixel_Sizes(face, 0, PPEM)) goto done;
	stage = "font";
	font = hb_ft_font_create_referenced(face);
	if (font == hb_font_get_empty() || hb_ft_font_get_ft_face(font) != face) goto done;
	hb_ft_font_set_load_flags(font, load_flags);
	if (hb_ft_font_get_load_flags(font) != load_flags) goto done;
	int x_scale = 0, y_scale = 0;
	hb_font_get_scale(font, &x_scale, &y_scale);
	if (x_scale != PPEM * 64 || y_scale != PPEM * 64) goto done;
	stage = "names";
	char name[128] = {0};
	name_glyph = FT_Get_Char_Index(face, 'A');
	hb_codepoint_t nominal = 0;
	if (!name_glyph || !hb_font_get_nominal_glyph(font, 'A', &nominal) || nominal != name_glyph ||
	    !hb_font_get_glyph_name(font, name_glyph, name, sizeof(name)) || strcmp(name, "A") ||
	    !hb_font_get_glyph_from_name(font, name, -1, &from_name) || from_name != name_glyph) goto done;
	stage = "variation";
	if (hb_font_get_variation_glyph(font, 'A', 0xfe0f, &variation)) goto done;
	stage = "advances";
	for (unsigned i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i) {
		FT_UInt index = FT_Get_Char_Index(face, codes[i]);
		FT_Fixed ft_advance = 0;
		if (!index || FT_Get_Advance(face, index, load_flags, &ft_advance) || ft_advance <= 0) goto done;
		advances[i] = hb_font_get_glyph_h_advance(font, index);
		/* hb-ft converts the positive 16.16 advance to 26.6. */
		if (advances[i] != (ft_advance + 512) / 1024) goto done;
		advance_hash = mix(mix(advance_hash, index), (uint32_t)advances[i]);
		++checks;
	}
	/* The referenced hb-ft font must keep the face alive on its own. */
	stage = "release_reference";
	borrowed = face;
	if (FT_Done_Face(face)) goto done;
	face = NULL;
	stage = "shape";
	for (unsigned r = 0; r < ROUNDS; ++r) {
		if (!shape_render(borrowed, font, "office", 1, &current[0]) ||
		    !shape_render(borrowed, font, arabic, 0, &current[1])) goto done;
		if (!r) memcpy(first, current, sizeof(first));
		else if (!same_result(&first[0], &current[0]) || !same_result(&first[1], &current[1])) goto done;
	}
	stage = "shape_timing";
	if (!measure_shapes(borrowed, NULL, first, shape_ns)) goto done;
	stage = "shape_reused_timing";
	if (!measure_shapes(borrowed, font, first, reused_font_ns)) goto done;
	stage = "outline_callbacks";
	if (!measure_outline_paths(font, &draw_hash, &moves, &lines, &quadratics, &closes))
		goto done;
	ok = 1;
done:
	if (font) hb_font_destroy(font);
	if (face && FT_Done_Face(face)) ok = 0;
	if (lib && FT_Done_FreeType(lib)) ok = 0;
	if (!ok) {
		fprintf(stderr, "KWFEX_FT_HB_FONT_ERROR stage=%s\n", stage);
		return 1;
	}
	printf("KWFEX_FT_HB_FONT {\"cases\":2,\"rounds\":%d,\"loadFlags\":%d,\"scale\":[%d,%d],"
	       "\"glyphCounts\":[%u,%u],\"shapeHashes\":[\"%016" PRIx64 "\",\"%016" PRIx64 "\"],"
	       "\"pixelHashes\":[\"%016" PRIx64 "\",\"%016" PRIx64 "\"],\"ink\":[%zu,%zu],"
	       "\"nameGlyph\":%u,\"nameRoundTrips\":1,\"variationMissing\":true,\"advanceChecks\":%u,"
	       "\"advanceHash\":\"%016" PRIx64 "\",\"advances26_6\":[%d,%d,%d,%d],"
	       "\"shapePairs\":%d,\"shapeWarmups\":%d,\"shapeNs\":[",
	       ROUNDS, (int)load_flags, x_scale, y_scale, first[0].glyphs, first[1].glyphs,
	       first[0].shape_hash, first[1].shape_hash, first[0].pixel_hash, first[1].pixel_hash,
	       first[0].ink, first[1].ink, name_glyph, checks, advance_hash,
	       (int)advances[0], (int)advances[1], (int)advances[2], (int)advances[3], SHAPE_PAIRS, SHAPE_WARMUPS);
	for (unsigned i = 0; i < SHAPE_ROUNDS; ++i)
		printf("%s%" PRIu64, i ? "," : "", shape_ns[i]);
	printf("],\"reusedFontNs\":[");
	for (unsigned i = 0; i < SHAPE_ROUNDS; ++i)
		printf("%s%" PRIu64, i ? "," : "", reused_font_ns[i]);
	printf("],\"drawHash\":\"%016" PRIx64 "\",\"drawCounts\":[%u,%u,%u,%u]}\n",
	       draw_hash, moves, lines, quadratics, closes);
	return 0;
}
