/* SPDX-License-Identifier: MIT */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "m2_freetype_load_bench.h"

#include <stdint.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef M2_FT_BENCH_STOCK
#include <linux/reboot.h>
#include <sys/reboot.h>
#include <unistd.h>
#endif

#include "sha256.h"

enum { FIRST_CODE = 0x21, GLYPH_COUNT = 64, WARMUP_ROUNDS = 1, TIMED_ROUNDS = 5,
       PIXEL_SIZE = 32, CANONICAL_CAP = 1024 * 1024 };
#define LOAD_FLAGS (FT_LOAD_RENDER | FT_LOAD_NO_BITMAP)

struct bench_result {
	const char *stage;
	int error;
	unsigned failed_code;
	unsigned warmup_glyphs, timed_glyphs, digest_glyphs, completed_rounds;
	uint64_t elapsed_ns[TIMED_ROUNDS];
	size_t canonical_bytes;
	char sha256[65];
};

static int monotonic_ns(uint64_t *value)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t) != 0 || t.tv_sec < 0 || t.tv_nsec < 0)
		return -1;
	*value = (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
	return 0;
}

/* No reporting, validation of the published graph, or hashing in this loop. */
static int load_round(FT_Face face, unsigned *failed_code)
{
	for (unsigned code = FIRST_CODE; code < FIRST_CODE + GLYPH_COUNT; ++code) {
		const FT_Error error = FT_Load_Char(face, code, LOAD_FLAGS);
		if (error) {
			*failed_code = code;
			return error;
		}
	}
	return 0;
}

static int append(uint8_t *dst, size_t *used, const void *src, size_t n)
{
	if (*used > CANONICAL_CAP || n > CANONICAL_CAP - *used || (n && !src))
		return -1;
	if (n)
		memcpy(dst + *used, src, n);
	*used += n;
	return 0;
}

static int append_u32(uint8_t *dst, size_t *used, uint32_t n)
{
	uint8_t bytes[4];
	for (unsigned i = 0; i < 4; ++i)
		bytes[i] = (uint8_t)(n >> (i * 8u));
	return append(dst, used, bytes, sizeof(bytes));
}

static int append_i64(uint8_t *dst, size_t *used, int64_t n)
{
	uint8_t bytes[8];
	const uint64_t bits = (uint64_t)n;
	for (unsigned i = 0; i < 8; ++i)
		bytes[i] = (uint8_t)(bits >> (i * 8u));
	return append(dst, used, bytes, sizeof(bytes));
}

/* Same canonical little-endian record as m2_freetype_live_guest.c:
 * code, 8 metrics, advance, bitmap fields and raw bitmap bytes. */
static int append_glyph(uint8_t *dst, size_t *used, FT_Face face, unsigned code)
{
	const FT_GlyphSlot s = face->glyph;
	if (!s || s->face != face || s->format != FT_GLYPH_FORMAT_BITMAP ||
	    (!(code == ' ' && !s->bitmap.width && !s->bitmap.rows) &&
	     (s->bitmap.pixel_mode != FT_PIXEL_MODE_GRAY || s->bitmap.num_grays != 256)))
		return -1;
	const int64_t pitch = s->bitmap.pitch;
	const uint64_t stride = (uint64_t)(pitch < 0 ? -pitch : pitch);
	const uint64_t length = (uint64_t)s->bitmap.rows * stride;
	if (stride < s->bitmap.width || length > UINT32_MAX ||
	    (length && !s->bitmap.buffer))
		return -1;
	const int64_t metrics[] = {
		s->metrics.width, s->metrics.height, s->metrics.horiBearingX,
		s->metrics.horiBearingY, s->metrics.horiAdvance, s->metrics.vertBearingX,
		s->metrics.vertBearingY, s->metrics.vertAdvance, s->advance.x, s->advance.y
	};
	if (append_u32(dst, used, code))
		return -1;
	for (size_t i = 0; i < sizeof(metrics) / sizeof(metrics[0]); ++i)
		if (append_i64(dst, used, metrics[i]))
			return -1;
	if (append_u32(dst, used, s->bitmap.width) ||
	    append_u32(dst, used, s->bitmap.rows) ||
	    append_u32(dst, used, (uint32_t)s->bitmap.pitch) ||
	    append_u32(dst, used, (uint32_t)s->bitmap_left) ||
	    append_u32(dst, used, (uint32_t)s->bitmap_top) ||
	    append_u32(dst, used, s->bitmap.pixel_mode) ||
	    append_u32(dst, used, (uint32_t)length) ||
	    append(dst, used, s->bitmap.buffer, (size_t)length))
		return -1;
	return 0;
}

static void report(const struct bench_result *r)
{
	printf("KWFEX_M2_FREETYPE_BENCH {\"schema\":\"kwfex-m2-freetype-bench/v1\","
	       "\"status\":\"%s\",\"stage\":\"%s\",\"error\":%d,\"failed_code\":%u,"
	       "\"pixel_size\":%u,\"first_code\":%u,\"last_code\":%u,"
	       "\"load_flags\":%d,\"glyphs_per_round\":%u,\"warmup_rounds\":%u,"
	       "\"measured_rounds\":%u,\"completed_rounds\":%u,\"warmup_glyphs\":%u,"
	       "\"timed_glyphs\":%u,\"digest_glyphs\":%u,\"completed_glyphs\":%u,"
	       "\"elapsed_ns\":[",
	       r->error ? "error" : "ok", r->stage, r->error, r->failed_code,
	       PIXEL_SIZE, FIRST_CODE, FIRST_CODE + GLYPH_COUNT - 1, (int)LOAD_FLAGS,
	       GLYPH_COUNT, WARMUP_ROUNDS, TIMED_ROUNDS, r->completed_rounds,
	       r->warmup_glyphs, r->timed_glyphs, r->digest_glyphs,
	       r->warmup_glyphs + r->timed_glyphs + r->digest_glyphs);
	for (unsigned i = 0; i < TIMED_ROUNDS; ++i)
		printf("%s%llu", i ? "," : "", (unsigned long long)r->elapsed_ns[i]);
	printf("],\"canonical_bytes\":%zu,\"combined_sha256\":\"%s\"}\n",
	       r->canonical_bytes, r->sha256);
	fflush(stdout);
}

int m2_ft_bench(FT_Face face)
{
	struct bench_result r = {0};
	uint8_t *canonical = NULL;
	r.stage = "face";
	if (!face || !face->size || face->size->metrics.x_ppem != PIXEL_SIZE ||
	    face->size->metrics.y_ppem != PIXEL_SIZE) {
		r.error = -1;
		goto done;
	}

	r.stage = "warmup";
	r.failed_code = FIRST_CODE;
	r.error = load_round(face, &r.failed_code);
	if (r.error) {
		r.warmup_glyphs = r.failed_code - FIRST_CODE;
		goto done;
	}
	r.warmup_glyphs = GLYPH_COUNT;

	for (unsigned round = 0; round < TIMED_ROUNDS; ++round) {
		uint64_t start, end;
		r.failed_code = FIRST_CODE;
		r.stage = "timed_load";
		if (monotonic_ns(&start)) {
			r.stage = "clock";
			r.error = -1;
			goto done;
		}
		const int load_error = load_round(face, &r.failed_code);
		/* Read the clock before any error handling or bookkeeping. */
		const int clock_error = monotonic_ns(&end);
		r.error = load_error;
		if (r.error) {
			r.timed_glyphs += r.failed_code - FIRST_CODE;
			goto done;
		}
		r.timed_glyphs += GLYPH_COUNT;
		if (clock_error || end < start) {
			r.stage = "clock";
			r.error = -1;
			goto done;
		}
		r.elapsed_ns[round] = end - start;
		++r.completed_rounds;
	}

	r.stage = "canonical_alloc";
	canonical = malloc(CANONICAL_CAP);
	if (!canonical) {
		r.error = -1;
		goto done;
	}
	for (unsigned code = FIRST_CODE; code < FIRST_CODE + GLYPH_COUNT; ++code) {
		r.stage = "digest_load";
		r.failed_code = code;
		r.error = FT_Load_Char(face, code, LOAD_FLAGS);
		if (r.error)
			goto done;
		r.stage = "canonical_glyph";
		if (append_glyph(canonical, &r.canonical_bytes, face, code)) {
			r.error = -1;
			goto done;
		}
		++r.digest_glyphs;
	}
	{
		uint8_t digest[32];
		static const char hex[] = "0123456789abcdef";
		kwfex_sha256(canonical, r.canonical_bytes, digest);
		for (unsigned i = 0; i < sizeof(digest); ++i) {
			r.sha256[i * 2u] = hex[digest[i] >> 4];
			r.sha256[i * 2u + 1u] = hex[digest[i] & 15u];
		}
		r.sha256[64] = '\0';
	}
	r.stage = "complete";
	r.failed_code = 0;

done:
	free(canonical);
	report(&r);
	return r.error ? 1 : 0;
}

/* This consumer runs after the benchmark. It uses only the public FreeType
 * interface and copies each rendered glyph before the next load changes it. */
int m2_ft_text(FT_Face face)
{
	enum { WIDTH = 640, HEIGHT = 96, BASELINE = 64, ORIGIN = 8 };
	static const FT_ULong codes[] = {
		'H', 'e', 'l', 'l', 'o', ' ', 'c', 'a', 'f', 0x00e9,
		' ', 0x03a9, 0x0416, ' ', 0x10ffff, '!'
	};
	_Static_assert(sizeof(codes) / sizeof(codes[0]) == 16, "text has 16 code points");
	uint8_t *canvas = NULL;
	int64_t pen = ORIGIN * 64;
	unsigned blanks = 0, missing = 0;
	size_t ink = 0;
	int rc = 1;

	if (!face || !face->size || face->size->metrics.x_ppem != PIXEL_SIZE ||
	    face->size->metrics.y_ppem != PIXEL_SIZE)
		goto done;
	canvas = calloc(WIDTH * HEIGHT, 1);
	if (!canvas)
		goto done;

	for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i) {
		const FT_ULong code = codes[i];
		if (FT_Load_Char(face, code, LOAD_FLAGS))
			goto done;
		const FT_GlyphSlot slot = face->glyph;
		if (!slot || slot->face != face || slot->format != FT_GLYPH_FORMAT_BITMAP ||
		    slot->advance.x <= 0 || slot->advance.y != 0 ||
		    slot->advance.x > WIDTH * 64 - pen)
			goto done;
		const FT_Bitmap *bmp = &slot->bitmap;
		if (code == ' ') {
			/* Spaces must advance the pen without contributing any ink. */
			if (!slot->glyph_index || bmp->width || bmp->rows)
				goto done;
			++blanks;
		} else {
			/* DejaVu Sans maps U+10FFFF to glyph zero (.notdef). */
			if ((code == 0x10ffff) != (slot->glyph_index == 0))
				goto done;
			if (code == 0x10ffff)
				++missing;
			if (bmp->pixel_mode != FT_PIXEL_MODE_GRAY || bmp->num_grays != 256 ||
			    !bmp->buffer || !bmp->width || !bmp->rows ||
			    bmp->pitch <= 0 || (unsigned)bmp->pitch < bmp->width)
				goto done;
			const int64_t x = pen / 64 + slot->bitmap_left;
			const int64_t y = BASELINE - (int64_t)slot->bitmap_top;
			if (x < 0 || y < 0 || x > WIDTH || y > HEIGHT ||
			    bmp->width > (uint64_t)(WIDTH - x) ||
			    bmp->rows > (uint64_t)(HEIGHT - y))
				goto done;
			int has_ink = 0;
			for (unsigned row = 0; row < bmp->rows; ++row) {
				const uint8_t *src = bmp->buffer + (size_t)row * (unsigned)bmp->pitch;
				uint8_t *dst = canvas + (size_t)(y + row) * WIDTH + (size_t)x;
				for (unsigned col = 0; col < bmp->width; ++col) {
					if (src[col]) has_ink = 1;
					if (src[col] > dst[col]) dst[col] = src[col];
				}
			}
			if (!has_ink)
				goto done;
		}
		pen += slot->advance.x;
	}
	if (blanks != 3 || missing != 1)
		goto done;
	for (size_t i = 0; i < WIDTH * HEIGHT; ++i)
		ink += canvas[i] != 0;
	if (!ink)
		goto done;
	{
		uint8_t digest[32];
		char hex_digest[65];
		static const char hex[] = "0123456789abcdef";
		kwfex_sha256(canvas, WIDTH * HEIGHT, digest);
		for (unsigned i = 0; i < sizeof(digest); ++i) {
			hex_digest[i * 2u] = hex[digest[i] >> 4];
			hex_digest[i * 2u + 1u] = hex[digest[i] & 15u];
		}
		hex_digest[64] = '\0';
		printf("KWFEX_M2_FREETYPE_TEXT {\"glyphs\":16,\"ink_pixels\":%zu,"
		       "\"advance_26_6\":%lld,\"sha256\":\"%s\","
		       "\"missing_glyphs\":%u,\"blanks\":%u}\n",
		       ink, (long long)(pen - ORIGIN * 64), hex_digest, missing, blanks);
		fflush(stdout);
	}
	rc = 0;
done:
	free(canvas);
	if (rc)
		fprintf(stderr, "KWFEX_M2_FREETYPE_TEXT_ERROR\n");
	return rc;
}

/* Capture only slot scalars across a size change; the bitmap storage may no
 * longer be usable. No glyph image is read until the next successful load. */
static void slot_scalars(FT_GlyphSlot s, int64_t out[18])
{
	const int64_t values[] = {
		s->glyph_index, s->format, s->metrics.width, s->metrics.height,
		s->metrics.horiBearingX, s->metrics.horiBearingY, s->metrics.horiAdvance,
		s->metrics.vertBearingX, s->metrics.vertBearingY, s->metrics.vertAdvance,
		s->advance.x, s->advance.y, s->linearHoriAdvance, s->linearVertAdvance,
		s->lsb_delta, s->rsb_delta, s->bitmap_left, s->bitmap_top
	};
	_Static_assert(sizeof(values) == 18 * sizeof(int64_t), "slot scalar count");
	memcpy(out, values, sizeof(values));
}

static void bitmap_scalars(FT_GlyphSlot s, int64_t out[6])
{
	const int64_t values[] = {s->bitmap.width, s->bitmap.rows, s->bitmap.pitch,
		s->bitmap.pixel_mode, s->bitmap.num_grays, s->bitmap.palette_mode};
	memcpy(out, values, sizeof(values));
}

int m2_ft_resize(FT_Face face)
{
	static const FT_UInt sizes[] = {24, 48, 32};
	uint8_t *canonical = malloc(CANONICAL_CAP);
	size_t used = 0;
	const char *stage = "face";
	unsigned step = 0;
	if (!canonical || !face || !face->size || !face->glyph ||
	    face->size->face != face || face->glyph->face != face)
		goto fail;
	const FT_Size size = face->size;
	const FT_GlyphSlot slot = face->glyph;
	for (step = 0; step < sizeof(sizes) / sizeof(sizes[0]); ++step) {
		int64_t before[18], after[18];
		slot_scalars(slot, before);
		stage = "set_size";
		if (FT_Set_Pixel_Sizes(face, 0, sizes[step]))
			goto fail;
		/* Check the published size and object graph before loading a glyph. */
		stage = "size_graph";
		if (face->size != size || face->glyph != slot || size->face != face || slot->face != face ||
		    size->metrics.x_ppem != sizes[step] || size->metrics.y_ppem != sizes[step])
			goto fail;
		slot_scalars(slot, after);
		if (memcmp(before, after, sizeof(before)))
			goto fail;
		stage = "load_A";
		if (FT_Load_Char(face, 'A', LOAD_FLAGS) || face->size != size || face->glyph != slot ||
		    size->face != face || slot->face != face || !slot->glyph_index ||
		    size->metrics.x_ppem != sizes[step] || size->metrics.y_ppem != sizes[step] ||
		    slot->bitmap.pitch <= 0 || !slot->bitmap.width || !slot->bitmap.rows || !slot->bitmap.buffer)
			goto fail;
		stage = "canonical";
		const FT_Size_Metrics *m = &size->metrics;
		const int64_t metrics[] = {m->x_ppem, m->y_ppem, m->x_scale, m->y_scale,
			m->ascender, m->descender, m->height, m->max_advance};
		if (append_u32(canonical, &used, sizes[step]))
			goto fail;
		for (size_t i = 0; i < sizeof(metrics) / sizeof(metrics[0]); ++i)
			if (append_i64(canonical, &used, metrics[i]))
				goto fail;
		if (append_u32(canonical, &used, slot->glyph_index) ||
		    append_u32(canonical, &used, (uint32_t)slot->format) ||
		    append_i64(canonical, &used, slot->linearHoriAdvance) ||
		    append_i64(canonical, &used, slot->linearVertAdvance) ||
		    append_i64(canonical, &used, slot->lsb_delta) || append_i64(canonical, &used, slot->rsb_delta) ||
		    append_u32(canonical, &used, slot->bitmap.num_grays) ||
		    append_u32(canonical, &used, slot->bitmap.palette_mode) ||
		    append_glyph(canonical, &used, face, 'A'))
			goto fail;
	}
	{
		uint8_t digest[32];
		char hex_digest[65];
		static const char hex[] = "0123456789abcdef";
		kwfex_sha256(canonical, used, digest);
		for (unsigned i = 0; i < sizeof(digest); ++i) {
			hex_digest[i * 2u] = hex[digest[i] >> 4];
			hex_digest[i * 2u + 1u] = hex[digest[i] & 15u];
		}
		hex_digest[64] = '\0';
		printf("KWFEX_M2_FREETYPE_RESIZE {\"sizes\":[%u,%u,%u],\"calls\":%u,\"sha256\":\"%s\"}\n",
		       sizes[0], sizes[1], sizes[2], step, hex_digest);
		fflush(stdout);
	}
	free(canonical);
	return 0;
fail:
	fprintf(stderr, "KWFEX_M2_FREETYPE_RESIZE_ERROR stage=%s step=%u\n", stage, step);
	free(canonical);
	return 1;
}

/* Resolve and load explicitly, including glyph zero. A character-map lookup
 * must not replace the current slot or its bitmap. Hash each image before the
 * next load can invalidate its storage. */
int m2_ft_indexed(FT_Face face)
{
	static const FT_ULong codes[] = {'A', ' ', 0x00e9, 0x03a9, 0x0416, 0x10ffff};
	enum { COUNT = sizeof(codes) / sizeof(codes[0]) };
	FT_UInt indices[COUNT];
	unsigned missing = 0, calls = 0, step = 0;
	uint8_t *canonical = malloc(CANONICAL_CAP);
	size_t used = 0;
	const char *stage = "face";
	if (!canonical || !face || !face->size || !face->glyph || face->size->face != face ||
	    face->glyph->face != face || face->size->metrics.x_ppem != PIXEL_SIZE ||
	    face->size->metrics.y_ppem != PIXEL_SIZE)
		goto fail;
	const FT_Size size = face->size;
	const FT_GlyphSlot slot = face->glyph;
	for (step = 0; step < COUNT; ++step) {
		int64_t before[18], after[18], bitmap_before[6], bitmap_after[6];
		slot_scalars(slot, before);
		bitmap_scalars(slot, bitmap_before);
		const uintptr_t bitmap_address = (uintptr_t)slot->bitmap.buffer;
		stage = "lookup";
		const FT_UInt index = FT_Get_Char_Index(face, codes[step]);
		indices[step] = index;
		missing += index == 0;
		if ((codes[step] == 0x10ffff) != (index == 0) || face->size != size || face->glyph != slot ||
		    size->face != face || slot->face != face || size->metrics.x_ppem != PIXEL_SIZE ||
		    size->metrics.y_ppem != PIXEL_SIZE)
			goto fail;
		slot_scalars(slot, after);
		bitmap_scalars(slot, bitmap_after);
		if (memcmp(before, after, sizeof(before)) || memcmp(bitmap_before, bitmap_after, sizeof(bitmap_before)) ||
		    (uintptr_t)slot->bitmap.buffer != bitmap_address)
			goto fail;
		stage = "load_index";
		if (FT_Load_Glyph(face, index, LOAD_FLAGS))
			goto fail;
		++calls;
		if (face->size != size || face->glyph != slot || size->face != face || slot->face != face ||
		    slot->glyph_index != index || slot->advance.x <= 0 || slot->advance.y != 0 ||
		    size->metrics.x_ppem != PIXEL_SIZE || size->metrics.y_ppem != PIXEL_SIZE)
			goto fail;
		if (codes[step] == ' ') {
			if (slot->bitmap.width || slot->bitmap.rows)
				goto fail;
		} else if (!slot->bitmap.width || !slot->bitmap.rows || !slot->bitmap.buffer ||
		           slot->bitmap.pitch <= 0 || (unsigned)slot->bitmap.pitch < slot->bitmap.width) {
			goto fail;
		}
		stage = "canonical";
		if (append_u32(canonical, &used, index) || append_u32(canonical, &used, (uint32_t)slot->format) ||
		    append_i64(canonical, &used, slot->linearHoriAdvance) ||
		    append_i64(canonical, &used, slot->linearVertAdvance) ||
		    append_i64(canonical, &used, slot->lsb_delta) || append_i64(canonical, &used, slot->rsb_delta) ||
		    append_u32(canonical, &used, slot->bitmap.num_grays) ||
		    append_u32(canonical, &used, slot->bitmap.palette_mode) ||
		    append_glyph(canonical, &used, face, (unsigned)codes[step]))
			goto fail;
	}
	{
		uint8_t digest[32];
		char hex_digest[65];
		static const char hex[] = "0123456789abcdef";
		kwfex_sha256(canonical, used, digest);
		for (unsigned i = 0; i < sizeof(digest); ++i) {
			hex_digest[i * 2u] = hex[digest[i] >> 4];
			hex_digest[i * 2u + 1u] = hex[digest[i] & 15u];
		}
		hex_digest[64] = '\0';
		printf("KWFEX_M2_FREETYPE_INDEX {\"calls\":%u,\"missing\":%u,\"indices\":[", calls, missing);
		for (unsigned i = 0; i < COUNT; ++i)
			printf("%s%u", i ? "," : "", indices[i]);
		printf("],\"sha256\":\"%s\"}\n", hex_digest);
		fflush(stdout);
	}
	free(canonical);
	return 0;
fail:
	fprintf(stderr, "KWFEX_M2_FREETYPE_INDEX_ERROR stage=%s step=%u\n", stage, step);
	free(canonical);
	return 1;
}

/* Public queries must leave the active size and the previously loaded glyph
 * untouched. Compare scalar fields and the bitmap address without reading
 * bitmap storage after a query. */
struct query_state {
	FT_Size size;
	FT_GlyphSlot slot;
	uintptr_t bitmap_address;
	int64_t slot_fields[18], bitmap_fields[6], size_fields[8];
};

static void size_scalars(FT_Size size, int64_t out[8])
{
	const FT_Size_Metrics *m = &size->metrics;
	const int64_t values[] = {m->x_ppem, m->y_ppem, m->x_scale, m->y_scale,
		m->ascender, m->descender, m->height, m->max_advance};
	memcpy(out, values, sizeof(values));
}

static void capture_query_state(FT_Face face, struct query_state *state)
{
	state->size = face->size;
	state->slot = face->glyph;
	state->bitmap_address = (uintptr_t)face->glyph->bitmap.buffer;
	slot_scalars(face->glyph, state->slot_fields);
	bitmap_scalars(face->glyph, state->bitmap_fields);
	size_scalars(face->size, state->size_fields);
}

static int query_state_unchanged(FT_Face face, const struct query_state *before)
{
	struct query_state after;
	if (!face || face->size != before->size || face->glyph != before->slot ||
	    !face->size || !face->glyph || face->size->face != face || face->glyph->face != face)
		return 0;
	capture_query_state(face, &after);
	return after.bitmap_address == before->bitmap_address &&
	       !memcmp(after.slot_fields, before->slot_fields, sizeof(after.slot_fields)) &&
	       !memcmp(after.bitmap_fields, before->bitmap_fields, sizeof(after.bitmap_fields)) &&
	       !memcmp(after.size_fields, before->size_fields, sizeof(after.size_fields));
}

int m2_ft_kerning(FT_Face face)
{
	static const FT_ULong codes[] = {'A', 'V', 'T', 'o'};
	static const FT_UInt modes[] = {FT_KERNING_DEFAULT, FT_KERNING_UNFITTED, FT_KERNING_UNSCALED};
	FT_UInt indices[4];
	FT_Vector vectors[9];
	struct query_state before;
	unsigned calls = 0, step = 0;
	int negative = 0;
	const char *stage = "face";
	if (!face || !face->size || !face->glyph || face->size->face != face || face->glyph->face != face ||
	    face->size->metrics.x_ppem != PIXEL_SIZE || face->size->metrics.y_ppem != PIXEL_SIZE)
		goto fail;
	capture_query_state(face, &before);
	stage = "lookup";
	for (step = 0; step < sizeof(codes) / sizeof(codes[0]); ++step) {
		indices[step] = FT_Get_Char_Index(face, codes[step]);
		if (!indices[step] || !query_state_unchanged(face, &before))
			goto fail;
	}
	const FT_UInt left[] = {indices[0], indices[2], indices[0]};
	const FT_UInt right[] = {indices[1], indices[3], indices[0]};
	stage = "kerning";
	for (unsigned mode = 0; mode < sizeof(modes) / sizeof(modes[0]); ++mode) {
		for (unsigned pair = 0; pair < sizeof(left) / sizeof(left[0]); ++pair) {
			step = calls;
			if (FT_Get_Kerning(face, left[pair], right[pair], modes[mode], &vectors[calls]) ||
			    vectors[calls].y != 0 || !query_state_unchanged(face, &before))
				goto fail;
			negative |= vectors[calls].x < 0;
			++calls;
		}
	}
	stage = "witness";
	if (calls != 9 || !negative)
		goto fail;
	printf("KWFEX_M2_FREETYPE_KERN {\"calls\":%u,\"vectors\":[", calls);
	for (unsigned i = 0; i < calls; ++i)
		printf("%s[%lld,%lld]", i ? "," : "", (long long)vectors[i].x, (long long)vectors[i].y);
	puts("]}");
	fflush(stdout);
	return 0;
fail:
	fprintf(stderr, "KWFEX_M2_FREETYPE_KERN_ERROR stage=%s step=%u\n", stage, step);
	return 1;
}

static int unloaded_slot(FT_Face face)
{
	int64_t fields[18], bitmap[6];
	if (!face || !face->glyph || face->glyph->face != face || face->glyph->next ||
	    face->glyph->bitmap.buffer || face->glyph->format != FT_GLYPH_FORMAT_NONE)
		return 0;
	slot_scalars(face->glyph, fields);
	bitmap_scalars(face->glyph, bitmap);
	for (unsigned i = 0; i < 18; ++i) if (fields[i]) return 0;
	for (unsigned i = 0; i < 6; ++i) if (bitmap[i]) return 0;
	return 1;
}

static int initial_face(FT_Face face, FT_Library library)
{
	int64_t metrics[8];
	if (!face || face->face_index != 0 || face->num_faces < 1 || face->num_glyphs < 1 ||
	    !FT_IS_SCALABLE(face) || !face->units_per_EM || !face->charmap || face->charmap->face != face ||
	    !face->size || face->size->face != face || !unloaded_slot(face) || face->glyph->library != library)
		return 0;
	size_scalars(face->size, metrics);
	for (unsigned i = 0; i < 8; ++i) if (metrics[i]) return 0;
	return 1;
}

static int loaded_face(FT_Face face, FT_Size size, FT_GlyphSlot slot, FT_UInt ppem)
{
	return face && face->size == size && face->glyph == slot && face->charmap &&
		face->charmap->face == face && size && slot &&
		size->face == face && slot->face == face && size->metrics.x_ppem == ppem &&
		size->metrics.y_ppem == ppem && slot->glyph_index && slot->advance.x > 0 &&
		!slot->advance.y && slot->format == FT_GLYPH_FORMAT_BITMAP && slot->bitmap.width &&
		slot->bitmap.rows && slot->bitmap.buffer && slot->bitmap.pitch > 0 &&
		(unsigned)slot->bitmap.pitch >= slot->bitmap.width;
}

/* Normalize public scalar state and the rendered bitmap; never encode pointers. */
static int append_face_image(uint8_t *dst, size_t *used, FT_Face face)
{
	const int64_t fields[] = {
		face->face_index, face->num_faces, face->num_glyphs, face->face_flags, face->style_flags,
		face->num_fixed_sizes, face->num_charmaps, face->units_per_EM, face->ascender,
		face->descender, face->height, face->max_advance_width, face->max_advance_height,
		face->underline_position, face->underline_thickness, face->bbox.xMin, face->bbox.yMin,
		face->bbox.xMax, face->bbox.yMax, face->charmap->encoding, face->charmap->platform_id,
		face->charmap->encoding_id
	};
	int64_t size_fields[8], slot_fields[18], bitmap_fields[6];
	size_scalars(face->size, size_fields);
	slot_scalars(face->glyph, slot_fields);
	bitmap_scalars(face->glyph, bitmap_fields);
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i)
		if (append_i64(dst, used, fields[i])) return -1;
	for (unsigned i = 0; i < 8; ++i) if (append_i64(dst, used, size_fields[i])) return -1;
	for (unsigned i = 0; i < 18; ++i) if (append_i64(dst, used, slot_fields[i])) return -1;
	for (unsigned i = 0; i < 6; ++i) if (append_i64(dst, used, bitmap_fields[i])) return -1;
	return append_glyph(dst, used, face, 'A');
}

static int first_image_unchanged(FT_Face face, FT_Size size, FT_GlyphSlot slot, uintptr_t bitmap,
	const uint8_t *original, size_t length, uint8_t *scratch)
{
	size_t used = 0;
	if (!loaded_face(face, size, slot, 24) || (uintptr_t)slot->bitmap.buffer != bitmap ||
	    append_face_image(scratch, &used, face) || used != length)
		return 0;
	return !memcmp(original, scratch, length);
}

int m2_ft_lifecycle(const unsigned char *font, size_t bytes)
{
	FT_Library library = NULL;
	FT_Face faces[2] = {NULL, NULL};
	uint8_t *canonical = NULL, *scratch = NULL;
	size_t used = 0, first_length = 0;
	uintptr_t first_bitmap = 0;
	char hex_digest[65];
	const char *stage = "font";
	unsigned step = 0;
	int ok = 0;
	if (!font || !bytes || bytes > (size_t)LONG_MAX) goto cleanup;
	canonical = malloc(CANONICAL_CAP);
	scratch = malloc(CANONICAL_CAP);
	if (!canonical || !scratch) goto cleanup;
	stage = "init";
	if (FT_Init_FreeType(&library)) goto cleanup;
	stage = "new_face";
	for (step = 0; step < 2; ++step) {
		if (FT_New_Memory_Face(library, font, (FT_Long)bytes, 0, &faces[step]) ||
		    !initial_face(faces[step], library)) goto cleanup;
	}
	FT_Size sizes[2] = {faces[0]->size, faces[1]->size};
	FT_GlyphSlot slots[2] = {faces[0]->glyph, faces[1]->glyph};
	if (faces[0] == faces[1] || sizes[0] == sizes[1] || slots[0] == slots[1] ||
	    !initial_face(faces[0], library)) goto cleanup;
	for (step = 0; step < 2; ++step) {
		const FT_UInt ppem = step == 0 ? 24 : 48;
		stage = "set_size";
		if (FT_Set_Pixel_Sizes(faces[step], 0, ppem) || faces[step]->size != sizes[step] ||
		    faces[step]->glyph != slots[step] || sizes[step]->face != faces[step] ||
		    sizes[step]->metrics.x_ppem != ppem || sizes[step]->metrics.y_ppem != ppem ||
		    !unloaded_slot(faces[step])) goto cleanup;
		if (step && !first_image_unchanged(faces[0], sizes[0], slots[0], first_bitmap, canonical, first_length, scratch))
			goto cleanup;
		stage = "load";
		if (FT_Load_Char(faces[step], 'A', LOAD_FLAGS) || !loaded_face(faces[step], sizes[step], slots[step], ppem))
			goto cleanup;
		if (step && !first_image_unchanged(faces[0], sizes[0], slots[0], first_bitmap, canonical, first_length, scratch))
			goto cleanup;
		stage = "canonical";
		if (append_face_image(canonical, &used, faces[step])) goto cleanup;
		if (!step) {
			first_length = used;
			first_bitmap = (uintptr_t)slots[0]->bitmap.buffer;
		}
	}
	{
		uint8_t digest[32];
		static const char hex[] = "0123456789abcdef";
		kwfex_sha256(canonical, used, digest);
		for (unsigned i = 0; i < sizeof(digest); ++i) {
			hex_digest[i * 2u] = hex[digest[i] >> 4];
			hex_digest[i * 2u + 1u] = hex[digest[i] & 15u];
		}
		hex_digest[64] = '\0';
	}
	stage = "done_second";
	if (FT_Done_Face(faces[1])) { faces[1] = NULL; goto cleanup; }
	faces[1] = NULL;
	if (!first_image_unchanged(faces[0], sizes[0], slots[0], first_bitmap, canonical, first_length, scratch)) goto cleanup;
	stage = "done_first";
	if (FT_Done_Face(faces[0])) { faces[0] = NULL; goto cleanup; }
	faces[0] = NULL;
	stage = "done_library";
	if (FT_Done_FreeType(library)) { library = NULL; goto cleanup; }
	library = NULL;
	ok = 1;
cleanup:
	if (faces[1]) FT_Done_Face(faces[1]);
	if (faces[0]) FT_Done_Face(faces[0]);
	if (library) FT_Done_FreeType(library);
	free(scratch);
	free(canonical);
	if (!ok) {
		fprintf(stderr, "KWFEX_M2_FREETYPE_LIFECYCLE_ERROR stage=%s step=%u\n", stage, step);
		return 1;
	}
	printf("KWFEX_M2_FREETYPE_LIFECYCLE {\"faces\":2,\"sha256\":\"%s\"}\n", hex_digest);
	fflush(stdout);
	return 0;
}

#ifdef M2_FT_BENCH_STOCK
/* Linux initramfs entry for a statically linked stock x86 FreeType build.
 * The same m2_ft_bench object is linked with the thunk in the other guest. */
int main(void)
{
	FILE *file = NULL;
	uint8_t *font = NULL;
	FT_Library library = NULL;
	FT_Face face = NULL;
	int rc = 1;
	long length = 0;

	file = fopen("/DejaVuSans.ttf", "rb");
	if (!file || fseek(file, 0, SEEK_END) ||
	    (length = ftell(file)) <= 0 || length > 1048576 ||
	    fseek(file, 0, SEEK_SET))
		goto cleanup;
	font = malloc((size_t)length);
	if (!font || fread(font, 1, (size_t)length, file) != (size_t)length)
		goto cleanup;
	fclose(file);
	file = NULL;
	if (FT_Init_FreeType(&library) ||
	    FT_New_Memory_Face(library, font, length, 0, &face) ||
	    FT_Set_Pixel_Sizes(face, 0, PIXEL_SIZE))
		goto cleanup;
	rc = m2_ft_bench(face);
	if (!rc)
		rc = m2_ft_text(face);
	if (!rc)
		rc = m2_ft_resize(face);
	if (!rc)
		rc = m2_ft_indexed(face);
	if (!rc)
		rc = m2_ft_kerning(face);
	if (!rc)
		rc = m2_ft_lifecycle(font, (size_t)length);

cleanup:
	if (file)
		fclose(file);
	if (face && FT_Done_Face(face))
		rc = 1;
	if (library && FT_Done_FreeType(library))
		rc = 1;
	free(font);
	if (rc) {
		fprintf(stderr, "KWFEX_M2_FREETYPE_BENCH_STOCK_ERROR\n");
		return rc;
	}
	puts("KWFEX_M2_FREETYPE_BENCH_STOCK_PASS");
	fflush(NULL);
	/* Do not power off a host if this binary is started outside an initramfs. */
	if (getpid() == 1) {
		sync();
		reboot(RB_POWER_OFF);
	}
	return rc;
}
#endif
