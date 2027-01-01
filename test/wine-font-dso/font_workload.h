/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_FONT_WORKLOAD_H
#define KWFEX_FONT_WORKLOAD_H

#include <windows.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { KWFEX_GDI_GLYPHS = 32, KWFEX_GDI_WARMUPS = 1, KWFEX_GDI_ROUNDS = 5 };
struct kwfex_gdi_glyph {
	WORD index;
	DWORD size, written, pitch;
	GLYPHMETRICS expected, rendered;
	BYTE *buffer;
};

static int kwfex_gdi_metrics_equal(const GLYPHMETRICS *a, const GLYPHMETRICS *b)
{
	return a->gmBlackBoxX == b->gmBlackBoxX && a->gmBlackBoxY == b->gmBlackBoxY &&
	       a->gmptGlyphOrigin.x == b->gmptGlyphOrigin.x && a->gmptGlyphOrigin.y == b->gmptGlyphOrigin.y &&
	       a->gmCellIncX == b->gmCellIncX && a->gmCellIncY == b->gmCellIncY;
}

/* The caller has already selected DejaVu Sans into dc. All allocation, size
 * queries, buffer initialization, and validation are outside the timed loop. */
static int measure_gdi_outlines(HDC dc)
{
	static const WCHAR text[] = L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
	struct kwfex_gdi_glyph glyphs[KWFEX_GDI_GLYPHS];
	WORD indices[KWFEX_GDI_GLYPHS];
	MAT2 transform = {0};
	LARGE_INTEGER frequency;
	uint64_t elapsed[KWFEX_GDI_ROUNDS] = {0}, reference_hash = 0;
	size_t reference_ink = 0;
	const char *stage = "arguments";
	int ok = 0;
	memset(glyphs, 0, sizeof(glyphs));
	_Static_assert(sizeof(text) / sizeof(text[0]) == KWFEX_GDI_GLYPHS + 1, "glyph count");
	if (!dc) goto done;
	stage = "frequency";
	if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0) goto done;
	stage = "indices";
	if (GetGlyphIndicesW(dc, text, KWFEX_GDI_GLYPHS, indices, GGI_MARK_NONEXISTING_GLYPHS) != KWFEX_GDI_GLYPHS)
		goto done;
	transform.eM11.value = 1;
	transform.eM22.value = 1;
	for (unsigned i = 0; i < KWFEX_GDI_GLYPHS; ++i) {
		stage = "index";
		if (!indices[i] || indices[i] == 0xffff) goto done;
		for (unsigned j = 0; j < i; ++j) if (indices[i] == indices[j]) goto done;
		struct kwfex_gdi_glyph *g = &glyphs[i];
		g->index = indices[i];
		stage = "size";
		g->size = GetGlyphOutlineW(dc, g->index, GGO_GRAY8_BITMAP | GGO_GLYPH_INDEX,
		                          &g->expected, 0, NULL, &transform);
		if (g->size == GDI_ERROR || !g->size || !g->expected.gmBlackBoxX || !g->expected.gmBlackBoxY ||
		    g->expected.gmBlackBoxX > 1024 || g->expected.gmBlackBoxY > 1024) goto done;
		g->pitch = (g->expected.gmBlackBoxX + 3u) & ~3u;
		if ((uint64_t)g->pitch * g->expected.gmBlackBoxY != g->size) goto done;
		stage = "allocation";
		g->buffer = malloc(g->size);
		if (!g->buffer) goto done;
	}
	for (unsigned round = 0; round < KWFEX_GDI_WARMUPS + KWFEX_GDI_ROUNDS; ++round) {
		for (unsigned i = 0; i < KWFEX_GDI_GLYPHS; ++i) {
			memset(glyphs[i].buffer, 0xff, glyphs[i].size);
			memset(&glyphs[i].rendered, 0, sizeof(glyphs[i].rendered));
		}
		LARGE_INTEGER begin, end;
		int timed = round >= KWFEX_GDI_WARMUPS;
		stage = "clock";
		if (timed && !QueryPerformanceCounter(&begin)) goto done;
		for (unsigned i = 0; i < KWFEX_GDI_GLYPHS; ++i) {
			struct kwfex_gdi_glyph *g = &glyphs[i];
			g->written = GetGlyphOutlineW(dc, g->index, GGO_GRAY8_BITMAP | GGO_GLYPH_INDEX,
			                              &g->rendered, g->size, g->buffer, &transform);
		}
		if (timed) {
			if (!QueryPerformanceCounter(&end) || end.QuadPart <= begin.QuadPart) goto done;
			uint64_t ticks = (uint64_t)(end.QuadPart - begin.QuadPart);
			if (ticks > UINT64_MAX / UINT64_C(1000000000)) goto done;
			elapsed[round - KWFEX_GDI_WARMUPS] =
			    ticks * UINT64_C(1000000000) / (uint64_t)frequency.QuadPart;
			if (!elapsed[round - KWFEX_GDI_WARMUPS]) goto done;
		}
		stage = "render";
		uint64_t hash = UINT64_C(14695981039346656037);
		size_t ink = 0;
		for (unsigned i = 0; i < KWFEX_GDI_GLYPHS; ++i) {
			const struct kwfex_gdi_glyph *g = &glyphs[i];
			if (g->written != g->size || !kwfex_gdi_metrics_equal(&g->expected, &g->rendered)) goto done;
			hash = hash_u32(hash, g->index);
			hash = hash_u32(hash, g->expected.gmBlackBoxX);
			hash = hash_u32(hash, g->expected.gmBlackBoxY);
			hash = hash_u32(hash, g->pitch);
			size_t glyph_ink = 0;
			for (UINT y = 0; y < g->expected.gmBlackBoxY; ++y)
				for (UINT x = 0; x < g->expected.gmBlackBoxX; ++x) {
					unsigned pixel = g->buffer[(size_t)y * g->pitch + x];
					if (pixel > 64) goto done;
					glyph_ink += pixel != 0;
					hash = hash_byte(hash, pixel);
				}
			if (!glyph_ink) goto done;
			ink += glyph_ink;
		}
		if (!round) {
			reference_hash = hash;
			reference_ink = ink;
		} else if (hash != reference_hash || ink != reference_ink) goto done;
	}
	ok = 1;
done:
	for (unsigned i = 0; i < KWFEX_GDI_GLYPHS; ++i) free(glyphs[i].buffer);
	if (!ok) {
		fprintf(stderr, "KWFEX_WINE_GDI_TIMING_ERROR stage=%s\n", stage);
		return 0;
	}
	printf("KWFEX_WINE_GDI_TIMING {\"glyphs\":%u,\"warmups\":%u,\"rounds\":%u,\"elapsedNs\":[",
	       (unsigned)KWFEX_GDI_GLYPHS, (unsigned)KWFEX_GDI_WARMUPS, (unsigned)KWFEX_GDI_ROUNDS);
	for (unsigned i = 0; i < KWFEX_GDI_ROUNDS; ++i) printf("%s%" PRIu64, i ? "," : "", elapsed[i]);
	printf("],\"pixelHash\":\"%016" PRIx64 "\",\"ink\":%zu}\n", reference_hash, reference_ink);
	return 1;
}

#endif
