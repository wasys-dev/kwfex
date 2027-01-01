/* SPDX-License-Identifier: MIT */
/* Differential outline loads; no glyph is rendered. */
#include <ft2build.h>
#include FT_FREETYPE_H

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { MAX_POINTS = 4096, MAX_CONTOURS = 1024 };

struct shape {
	FT_UInt index;
	int points, contours, flags;
	FT_Pos metrics[12];
	FT_Vector xy[MAX_POINTS];
	char tags[MAX_POINTS];
	short ends[MAX_CONTOURS];
};

static void word(uint64_t *hash, uint64_t value)
{
	for (unsigned i = 0; i < 8; ++i)
		*hash = (*hash ^ (uint8_t)(value >> (8 * i))) * UINT64_C(1099511628211);
}

static int capture(FT_Face face, FT_UInt index, unsigned ppem, struct shape *s)
{
	if (!face->size || !face->glyph || face->size->metrics.x_ppem != ppem ||
	    face->size->metrics.y_ppem != ppem) return 0;
	FT_GlyphSlot slot = face->glyph;
	const FT_Outline *o = &slot->outline;
	if (slot->format != FT_GLYPH_FORMAT_OUTLINE || slot->glyph_index != index ||
	    o->n_points <= 0 || o->n_points > MAX_POINTS || o->n_contours <= 0 ||
	    o->n_contours > MAX_CONTOURS || !o->points || !o->tags || !o->contours) return 0;
	for (int i = 0; i < o->n_contours; ++i)
		if ((unsigned)o->contours[i] >= (unsigned)o->n_points ||
		    (i && o->contours[i] <= o->contours[i - 1])) return 0;
	if (o->contours[o->n_contours - 1] != o->n_points - 1) return 0;
	for (int i = 0; i < o->n_points; ++i) if (FT_CURVE_TAG(o->tags[i]) == 3) return 0;
	s->index = index;
	s->points = o->n_points;
	s->contours = o->n_contours;
	s->flags = o->flags & ~FT_OUTLINE_OWNER;
	const FT_Pos metrics[12] = {slot->metrics.width, slot->metrics.height,
		slot->metrics.horiBearingX, slot->metrics.horiBearingY, slot->metrics.horiAdvance,
		slot->metrics.vertBearingX, slot->metrics.vertBearingY, slot->metrics.vertAdvance,
		slot->advance.x, slot->advance.y, slot->linearHoriAdvance, slot->linearVertAdvance};
	memcpy(s->metrics, metrics, sizeof(metrics));
	for (int i = 0; i < s->points; ++i) s->xy[i] = o->points[i];
	memcpy(s->tags, o->tags, (size_t)s->points);
	memcpy(s->ends, o->contours, (size_t)s->contours * sizeof(*s->ends));
	return 1;
}

static int same_geometry(const struct shape *a, const struct shape *b)
{
	if (a->points != b->points || a->contours != b->contours ||
	    memcmp(a->tags, b->tags, (size_t)a->points) ||
	    memcmp(a->ends, b->ends, (size_t)a->contours * sizeof(*a->ends))) return 0;
	for (int i = 0; i < a->points; ++i)
		if (a->xy[i].x != b->xy[i].x || a->xy[i].y != b->xy[i].y) return 0;
	return 1;
}

static int same_metrics(const struct shape *a, const struct shape *b)
{
	return !memcmp(a->metrics, b->metrics, sizeof(a->metrics));
}

static int same_shape(const struct shape *a, const struct shape *b)
{
	return a->index == b->index && a->flags == b->flags && same_geometry(a, b) && same_metrics(a, b);
}

static void hash_shape(const struct shape *s, unsigned ppem, FT_ULong code, FT_Int32 flags,
		       uint64_t *geometry, uint64_t *metrics)
{
	word(geometry, ppem); word(geometry, code); word(geometry, (uint32_t)flags);
	word(geometry, s->index); word(geometry, (uint64_t)s->points);
	word(geometry, (uint64_t)s->contours); word(geometry, (uint32_t)s->flags);
	for (int i = 0; i < s->points; ++i) {
		word(geometry, (uint64_t)s->xy[i].x); word(geometry, (uint64_t)s->xy[i].y);
		word(geometry, (uint8_t)s->tags[i]);
	}
	for (int i = 0; i < s->contours; ++i) word(geometry, (uint64_t)s->ends[i]);
	word(metrics, ppem); word(metrics, code); word(metrics, (uint32_t)flags);
	for (unsigned i = 0; i < 12; ++i) word(metrics, (uint64_t)s->metrics[i]);
}

int main(void)
{
	static const FT_ULong codes[] = {'A', 'g', 0x00e9, 0x03a9};
	static const unsigned sizes[] = {13, 17, 29};
	static const FT_Int32 flags[] = {FT_LOAD_NO_BITMAP, FT_LOAD_NO_HINTING, FT_LOAD_NO_AUTOHINT,
		FT_LOAD_TARGET_MONO, FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP};
	static struct shape by_char, by_glyph, hinted, unhinted;
	FT_Library lib = NULL;
	FT_Face face = NULL;
	FT_UInt indices[sizeof(codes) / sizeof(codes[0])];
	uint64_t geometry = UINT64_C(14695981039346656037), metrics = UINT64_C(14695981039346656037);
	unsigned char_loads = 0, glyph_loads = 0, hint_geometry = 0, hint_metrics = 0;
	const char *stage = "init";
	int ok = 0;
	if (FT_Init_FreeType(&lib)) goto done;
	stage = "face";
	if (FT_New_Face(lib, "/DejaVuSans.ttf", 0, &face)) goto done;
	stage = "indices";
	for (unsigned c = 0; c < sizeof(codes) / sizeof(codes[0]); ++c)
		if (!(indices[c] = FT_Get_Char_Index(face, codes[c]))) goto done;
	for (unsigned z = 0; z < sizeof(sizes) / sizeof(sizes[0]); ++z) {
		stage = "size";
		if (FT_Set_Pixel_Sizes(face, 0, sizes[z])) goto done;
		for (unsigned c = 0; c < sizeof(codes) / sizeof(codes[0]); ++c) {
			for (unsigned f = 0; f < sizeof(flags) / sizeof(flags[0]); ++f) {
				stage = "char_load";
				if (FT_Load_Char(face, codes[c], flags[f]) ||
				    !capture(face, indices[c], sizes[z], &by_char)) goto done;
				++char_loads;
				stage = "glyph_load";
				if (FT_Load_Glyph(face, indices[c], flags[f]) ||
				    !capture(face, indices[c], sizes[z], &by_glyph)) goto done;
				++glyph_loads;
				stage = "char_glyph_parity";
				if (!same_shape(&by_char, &by_glyph)) goto done;
				if (f == 0) hinted = by_char;
				if (f == 1) unhinted = by_char;
				if (f == 4) {
					if (!same_shape(&unhinted, &by_char)) goto done;
					hint_geometry += !same_geometry(&hinted, &by_char);
					hint_metrics += !same_metrics(&hinted, &by_char);
				}
				hash_shape(&by_char, sizes[z], codes[c], flags[f], &geometry, &metrics);
			}
		}
	}
	stage = "hint_effect";
	if (!hint_geometry && !hint_metrics) goto done;
	ok = 1;
done:
	if (face && FT_Done_Face(face)) { ok = 0; stage = "done_face"; }
	if (lib && FT_Done_FreeType(lib)) { ok = 0; stage = "done_library"; }
	if (!ok) {
		fprintf(stderr, "KWFEX_FT_FLAGS_ERROR stage=%s\n", stage);
		return 1;
	}
	printf("KWFEX_FT_FLAGS {\"glyphs\":4,\"sizes\":3,\"flags\":5,\"charLoads\":%u,\"glyphLoads\":%u,"
	       "\"hintGeometryChanges\":%u,\"hintMetricChanges\":%u,\"geometryHash\":\"%016" PRIx64 "\","
	       "\"metricsHash\":\"%016" PRIx64 "\"}\n",
	       char_loads, glyph_loads, hint_geometry, hint_metrics, geometry, metrics);
	return 0;
}
