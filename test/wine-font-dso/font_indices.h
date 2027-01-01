/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_FONT_INDICES_H
#define KWFEX_FONT_INDICES_H

#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum { INDEX_ROUNDS = 5 };
/* The caller has selected DejaVu Sans. Each timing output receives five samples. */
static int measure_gdi_indices(HDC dc, uint64_t *hash, unsigned *missing, uint64_t *elapsed_ns,
                               uint64_t *mixed_hash, uint64_t *mixed_ns)
{
	enum { COUNT = 2048, MIX_STEP = 701, WARMUPS = 1, ROUNDS = INDEX_ROUNDS };
	/* Latin, Greek and Cyrillic runs, followed by sparse symbols and CJK.
	 * All ranges are disjoint BMP values and exclude UTF-16 surrogates. */
	static const struct { unsigned first, count, step; } ranges[] = {
		{0x0020, 95, 1}, {0x00a0, 432, 1}, {0x0370, 144, 1}, {0x0400, 304, 1},
		{0x1e00, 256, 1}, {0x2000, 256, 3}, {0x2600, 128, 5}, {0x4e00, 433, 37}
	};
	_Static_assert(95 + 432 + 144 + 304 + 256 + 256 + 128 + 433 == COUNT, "character count");
	_Static_assert(!(COUNT & (COUNT - 1)) && (MIX_STEP & 1), "permutation covers the full vector");
	WCHAR *text = NULL, *mixed = NULL;
	WORD *indices = NULL, *reference = NULL;
	uint64_t measured[ROUNDS] = {0}, mixed_measured[ROUNDS] = {0};
	uint64_t reference_hash = 0, mixed_reference_hash = 0;
	unsigned reference_missing = 0;
	LARGE_INTEGER frequency;
	size_t count = 0;
	int ok = 0;
	if (!dc || !hash || !missing || !elapsed_ns || !mixed_hash || !mixed_ns) return 0;
	text = malloc(COUNT * sizeof(*text));
	indices = malloc(COUNT * sizeof(*indices));
	reference = malloc(COUNT * sizeof(*reference));
	if (!text || !indices || !reference || !QueryPerformanceFrequency(&frequency) ||
	    frequency.QuadPart <= 0) goto done;
	for (size_t r = 0; r < sizeof(ranges) / sizeof(ranges[0]); ++r)
		for (unsigned j = 0; j < ranges[r].count; ++j) {
			unsigned value = ranges[r].first + j * ranges[r].step;
			if (count >= COUNT || !value || value > 0xffff ||
			    (value >= 0xd800 && value <= 0xdfff) || (count && value <= (unsigned)text[count - 1])) goto done;
			text[count++] = (WCHAR)value;
		}
	if (count != COUNT) goto done;

	for (unsigned round = 0; round < WARMUPS + ROUNDS; ++round) {
		/* Poison the output outside the measured interval. */
		memset(indices, 0xa5, COUNT * sizeof(*indices));
		LARGE_INTEGER begin, end;
		int timed = round >= WARMUPS;
		if (timed && !QueryPerformanceCounter(&begin)) goto done;
		DWORD written = GetGlyphIndicesW(dc, text, COUNT, indices, GGI_MARK_NONEXISTING_GLYPHS);
		if (timed) {
			if (!QueryPerformanceCounter(&end) || begin.QuadPart < 0 || end.QuadPart <= begin.QuadPart) goto done;
			uint64_t ticks = (uint64_t)end.QuadPart - (uint64_t)begin.QuadPart;
			if (ticks > UINT64_MAX / UINT64_C(1000000000)) goto done;
			measured[round - WARMUPS] = ticks * UINT64_C(1000000000) / (uint64_t)frequency.QuadPart;
			if (!measured[round - WARMUPS]) goto done;
		}
		if (written != COUNT) goto done;
		uint64_t current_hash = UINT64_C(14695981039346656037);
		unsigned current_missing = 0, hits = 0;
		for (size_t i = 0; i < COUNT; ++i) {
			WORD glyph = indices[i];
			if (glyph == 0xa5a5) goto done; /* Unwritten poison; absent from DejaVu Sans. */
			current_missing += glyph == 0xffff;
			hits += glyph != 0 && glyph != 0xffff;
			/* Fixed little-endian encoding, independent of host layout. */
			current_hash = (current_hash ^ (glyph & 255u)) * UINT64_C(1099511628211);
			current_hash = (current_hash ^ (glyph >> 8)) * UINT64_C(1099511628211);
		}
		if (!current_missing || !hits) goto done;
		if (!round) {
			memcpy(reference, indices, COUNT * sizeof(*indices));
			reference_hash = current_hash;
			reference_missing = current_missing;
		} else if (memcmp(reference, indices, COUNT * sizeof(*indices)) ||
		           current_hash != reference_hash || current_missing != reference_missing) goto done;
	}

	/* An odd step permutes the power-of-two vector without repetitions.
	 * Compare every result against its position in the ordered reference. */
	mixed = malloc(COUNT * sizeof(*mixed));
	if (!mixed) goto done;
	for (size_t i = 0; i < COUNT; ++i) mixed[i] = text[(i * MIX_STEP) & (COUNT - 1)];
	for (unsigned round = 0; round < WARMUPS + ROUNDS; ++round) {
		memset(indices, 0xa5, COUNT * sizeof(*indices));
		LARGE_INTEGER begin, end;
		int timed = round >= WARMUPS;
		if (timed && !QueryPerformanceCounter(&begin)) goto done;
		DWORD written = GetGlyphIndicesW(dc, mixed, COUNT, indices, GGI_MARK_NONEXISTING_GLYPHS);
		if (timed) {
			if (!QueryPerformanceCounter(&end) || begin.QuadPart < 0 || end.QuadPart <= begin.QuadPart) goto done;
			uint64_t ticks = (uint64_t)end.QuadPart - (uint64_t)begin.QuadPart;
			if (ticks > UINT64_MAX / UINT64_C(1000000000)) goto done;
			mixed_measured[round - WARMUPS] = ticks * UINT64_C(1000000000) / (uint64_t)frequency.QuadPart;
			if (!mixed_measured[round - WARMUPS]) goto done;
		}
		if (written != COUNT) goto done;
		uint64_t current_hash = UINT64_C(14695981039346656037);
		unsigned current_missing = 0;
		for (size_t i = 0; i < COUNT; ++i) {
			WORD glyph = indices[i];
			if (glyph != reference[(i * MIX_STEP) & (COUNT - 1)]) goto done;
			current_missing += glyph == 0xffff;
			current_hash = (current_hash ^ (glyph & 255u)) * UINT64_C(1099511628211);
			current_hash = (current_hash ^ (glyph >> 8)) * UINT64_C(1099511628211);
		}
		if (current_missing != reference_missing) goto done;
		if (!round) mixed_reference_hash = current_hash;
		else if (current_hash != mixed_reference_hash) goto done;
	}
	ok = 1;
done:
	free(mixed);
	free(reference);
	free(indices);
	free(text);
	if (ok) {
		*hash = reference_hash;
		*missing = reference_missing;
		memcpy(elapsed_ns, measured, sizeof(measured));
		*mixed_hash = mixed_reference_hash;
		memcpy(mixed_ns, mixed_measured, sizeof(mixed_measured));
	}
	return ok;
}

#endif
