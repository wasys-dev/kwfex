/* SPDX-License-Identifier: MIT */
/* Exercise the public FreeType advance APIs on a live TrueType face. */
#define _POSIX_C_SOURCE 200809L
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_ADVANCES_H

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

enum { GLYPHS = 32, SIZES = 3, MODES = 4, WARMUPS = 1, ROUNDS = 5, ITERS = 16 };
static const unsigned sizes[SIZES] = { 13, 27, 43 };
static const FT_Int32 flags[MODES] = {
	FT_LOAD_NO_HINTING, FT_LOAD_NO_SCALE,
	FT_LOAD_NO_HINTING | FT_LOAD_VERTICAL_LAYOUT,
	FT_LOAD_NO_SCALE | FT_LOAD_VERTICAL_LAYOUT
};
static const FT_Fixed sentinel = 0x13579bdfL;

static void word(uint64_t *hash, uint64_t value)
{
	for (unsigned i = 0; i < 8; ++i)
		*hash = (*hash ^ (uint8_t)(value >> (8 * i))) * UINT64_C(1099511628211);
}

struct slot_view {
	FT_GlyphSlot slot;
	uint64_t hash;
};

/* Check the public slot, including the outline data, without retaining
 * pointers to mutable outline storage. */
static int slot_view(FT_Face face, struct slot_view *out)
{
	FT_GlyphSlot s = face->glyph;
	if (!s || s->format != FT_GLYPH_FORMAT_OUTLINE ||
	    s->outline.n_points <= 0 || s->outline.n_points > 4096 ||
	    s->outline.n_contours <= 0 || s->outline.n_contours > 1024 ||
	    !s->outline.points || !s->outline.tags || !s->outline.contours) return 0;
	uint64_t h = UINT64_C(14695981039346656037);
	const FT_Pos metrics[] = {
		s->metrics.width, s->metrics.height, s->metrics.horiBearingX,
		s->metrics.horiBearingY, s->metrics.horiAdvance,
		s->metrics.vertBearingX, s->metrics.vertBearingY, s->metrics.vertAdvance,
		s->advance.x, s->advance.y, s->linearHoriAdvance, s->linearVertAdvance
	};
	word(&h, s->glyph_index);
	word(&h, s->format);
	word(&h, (uint64_t)s->bitmap_left);
	word(&h, (uint64_t)s->bitmap_top);
	word(&h, (uint64_t)s->lsb_delta);
	word(&h, (uint64_t)s->rsb_delta);
	for (unsigned i = 0; i < sizeof(metrics) / sizeof(metrics[0]); ++i)
		word(&h, (uint64_t)metrics[i]);
	word(&h, (uint64_t)s->outline.n_points);
	word(&h, (uint64_t)s->outline.n_contours);
	word(&h, (uint64_t)s->outline.flags);
	for (int i = 0; i < s->outline.n_points; ++i) {
		word(&h, (uint64_t)s->outline.points[i].x);
		word(&h, (uint64_t)s->outline.points[i].y);
		word(&h, (uint8_t)s->outline.tags[i]);
	}
	for (int i = 0; i < s->outline.n_contours; ++i)
		word(&h, (uint64_t)s->outline.contours[i]);
	out->slot = s;
	out->hash = h;
	return 1;
}

static int slot_unchanged(FT_Face face, const struct slot_view *before)
{
	struct slot_view after;
	return slot_view(face, &after) && after.slot == before->slot && after.hash == before->hash;
}

static uint64_t now_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
	return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

/* The timed region contains only the API calls and their error checks.
 * Compare every iteration's values after stopping the clock. */
static int measure(FT_Face face, FT_UInt start, int batch,
		   const FT_Fixed expected[GLYPHS], uint64_t *elapsed)
{
	static FT_Fixed values[ITERS][GLYPHS];
	uint64_t begin = now_ns();
	if (!begin) return 0;
	for (unsigned i = 0; i < ITERS; ++i) {
		if (batch) {
			if (FT_Get_Advances(face, start, GLYPHS, flags[0], values[i])) return 0;
		} else {
			for (unsigned j = 0; j < GLYPHS; ++j)
				if (FT_Get_Advance(face, start + j, flags[0], &values[i][j])) return 0;
		}
	}
	uint64_t end = now_ns();
	if (end <= begin) return 0;
	*elapsed = end - begin;
	for (unsigned i = 0; i < ITERS; ++i)
		if (memcmp(values[i], expected, sizeof(values[i]))) return 0;
	return 1;
}

static void print_samples(const char *name, const uint64_t samples[ROUNDS])
{
	printf(",\"%s\":[", name);
	for (unsigned i = 0; i < ROUNDS; ++i)
		printf("%s%" PRIu64, i ? "," : "", samples[i]);
	printf("]");
}

int main(void)
{
	FT_Library lib = NULL;
	FT_Face face = NULL;
	FT_Fixed reference[SIZES][MODES][GLYPHS];
	uint64_t hash = UINT64_C(14695981039346656037);
	uint64_t workload_hash = UINT64_C(14695981039346656037);
	uint64_t single_ns[ROUNDS], batch_ns[ROUNDS];
	unsigned comparisons = 0, fast_errors = 0;
	const char *stage = "init";
	int ok = 0;

	if (FT_Init_FreeType(&lib)) goto done;
	stage = "open";
	if (FT_New_Face(lib, "/DejaVuSans.ttf", 0, &face)) goto done;
	stage = "indices";
	FT_UInt start = FT_Get_Char_Index(face, 'A');
	if (!start || face->num_glyphs < (FT_Long)(start + GLYPHS)) goto done;
	struct slot_view slot;
	for (unsigned z = 0; z < SIZES; ++z) {
		stage = "slot";
		if (FT_Set_Pixel_Sizes(face, 0, sizes[z]) ||
		    FT_Load_Char(face, 'g', FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP) ||
		    !slot_view(face, &slot)) goto done;
		/* Cross each size transition with the same scaled flags: a stale
		 * scalar cache must disagree with the new uncached batch. */
		static const unsigned order[MODES] = { 0, 1, 3, 2 };
		for (unsigned pass = 0; pass < MODES; ++pass) {
			const unsigned m = order[(z & 1) ? MODES - 1 - pass : pass];
			FT_Fixed batch[GLYPHS], single;
			stage = "batch";
			if (FT_Get_Advances(face, start, GLYPHS, flags[m], batch) ||
			    !slot_unchanged(face, &slot)) goto done;
			for (unsigned j = 0; j < GLYPHS; ++j) {
				stage = "single";
				if (FT_Get_Advance(face, start + j, flags[m], &single) ||
				    single != batch[j] || single <= 0 || !slot_unchanged(face, &slot)) goto done;
				reference[z][m][j] = single;
				if (z && (m == 1 || m == 3) && single != reference[0][m][j]) goto done;
				word(&hash, sizes[z]); word(&hash, (uint32_t)flags[m]);
				word(&hash, start + j); word(&hash, (uint64_t)single);
				++comparisons;
			}
		}
		/* Default hinted mode cannot use the fast advance path.  Both
		 * entry points must return Unimplemented_Feature without writes. */
		stage = "fast_only";
		FT_Fixed single = sentinel, guarded[GLYPHS + 2];
		for (unsigned j = 0; j < GLYPHS + 2; ++j) guarded[j] = sentinel;
		FT_Error e1 = FT_Get_Advance(face, start, FT_ADVANCE_FLAG_FAST_ONLY, &single);
		FT_Error e2 = FT_Get_Advances(face, start, GLYPHS, FT_ADVANCE_FLAG_FAST_ONLY, guarded + 1);
		if (FT_ERROR_BASE(e1) != FT_Err_Unimplemented_Feature ||
		    FT_ERROR_BASE(e2) != FT_Err_Unimplemented_Feature || single != sentinel ||
		    !slot_unchanged(face, &slot)) goto done;
		for (unsigned j = 0; j < GLYPHS + 2; ++j) if (guarded[j] != sentinel) goto done;
		fast_errors += 2;
	}
	stage = "scale";
	if (reference[0][0][0] == reference[SIZES - 1][0][0] ||
	    reference[0][2][0] == reference[SIZES - 1][2][0]) goto done;
	for (unsigned j = 0; j < GLYPHS; ++j) {
		word(&workload_hash, start + j);
		word(&workload_hash, (uint64_t)reference[SIZES - 1][0][j]);
	}
	for (unsigned r = 0; r < WARMUPS + ROUNDS; ++r) {
		uint64_t a, b;
		stage = "timing";
		/* Alternate order to reduce a fixed ordering bias. */
		if (r & 1) {
			if (!measure(face, start, 1, reference[SIZES - 1][0], &b) ||
			    !measure(face, start, 0, reference[SIZES - 1][0], &a)) goto done;
		} else {
			if (!measure(face, start, 0, reference[SIZES - 1][0], &a) ||
			    !measure(face, start, 1, reference[SIZES - 1][0], &b)) goto done;
		}
		if (!slot_unchanged(face, &slot)) goto done;
		if (r >= WARMUPS) {
			single_ns[r - WARMUPS] = a;
			batch_ns[r - WARMUPS] = b;
		}
	}
	ok = 1;
done:
	if (face && FT_Done_Face(face)) { ok = 0; stage = "done_face"; }
	if (lib && FT_Done_FreeType(lib)) { ok = 0; stage = "done_library"; }
	if (!ok) {
		fprintf(stderr, "KWFEX_FT_ADVANCES_ERROR stage=%s\n", stage);
		return 1;
	}
	printf("KWFEX_FT_ADVANCES {\"glyphs\":%u,\"sizes\":[13,27,43],\"modes\":%u,"
	       "\"comparisons\":%u,\"fastErrors\":%u,\"hash\":\"%016" PRIx64 "\","
	       "\"workloadHash\":\"%016" PRIx64 "\",\"warmups\":%u,\"rounds\":%u,\"iters\":%u",
	       GLYPHS, MODES, comparisons, fast_errors, hash, workload_hash, WARMUPS, ROUNDS, ITERS);
	print_samples("singleNs", single_ns);
	print_samples("batchNs", batch_ns);
	printf("}\n");
	return 0;
}
