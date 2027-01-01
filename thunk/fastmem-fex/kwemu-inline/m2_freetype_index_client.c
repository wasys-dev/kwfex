/* SPDX-License-Identifier: MIT */
/* Compare ordered and permuted FreeType character lookups on the same face. */
#define _POSIX_C_SOURCE 200809L
#include <ft2build.h>
#include FT_FREETYPE_H

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { COUNT = 2048, MIX_STEP = 701, ROUNDS = 5 };
_Static_assert(!(COUNT & (COUNT - 1)) && (MIX_STEP & 1), "full permutation");

static int monotonic_ns(uint64_t *out)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0 || t.tv_nsec < 0 ||
	    t.tv_nsec >= 1000000000L ||
	    (uint64_t)t.tv_sec > (UINT64_MAX - (uint64_t)t.tv_nsec) / UINT64_C(1000000000))
		return 0;
	*out = (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
	return 1;
}

/* Match the GDI probe's exact BMP vector, in the same order. */
static int make_codes(FT_ULong codes[COUNT])
{
	static const struct { unsigned first, count, step; } ranges[] = {
		{0x0020, 95, 1}, {0x00a0, 432, 1}, {0x0370, 144, 1}, {0x0400, 304, 1},
		{0x1e00, 256, 1}, {0x2000, 256, 3}, {0x2600, 128, 5}, {0x4e00, 433, 37}
	};
	size_t n = 0;
	for (size_t r = 0; r < sizeof(ranges) / sizeof(ranges[0]); ++r)
		for (unsigned j = 0; j < ranges[r].count; ++j) {
			unsigned code = ranges[r].first + j * ranges[r].step;
			if (n >= COUNT || !code || code > 0xffff || (code >= 0xd800 && code <= 0xdfff) ||
			    (n && code <= codes[n - 1])) return 0;
			codes[n++] = code;
		}
	return n == COUNT;
}

/* GDI_MARK_NONEXISTING_GLYPHS represents FreeType's missing glyph 0 as
 * 0xffff. Hash the resulting 16-bit values in little-endian order. */
static uint64_t hash_glyph(uint64_t hash, FT_UInt glyph)
{
	uint16_t value = glyph ? (uint16_t)glyph : UINT16_MAX;
	hash = (hash ^ (value & 255u)) * UINT64_C(1099511628211);
	return (hash ^ (value >> 8)) * UINT64_C(1099511628211);
}

static int valid_glyph(FT_Face face, FT_UInt glyph)
{
	return face->num_glyphs > 0 && glyph < UINT16_MAX && (FT_ULong)glyph < (FT_ULong)face->num_glyphs;
}

static int measure(FT_Face face, const FT_ULong codes[COUNT], FT_UInt reference[COUNT],
		   uint64_t *hash, uint64_t elapsed[ROUNDS], unsigned *missing, int mixed)
{
	FT_UInt result[COUNT];
	uint64_t expected_hash = 0;
	for (unsigned round = 0; round <= ROUNDS; ++round) {
		uint64_t start = 0, end = 0;
		memset(result, 0xa5, sizeof(result));
		if (round && !monotonic_ns(&start)) return 0;
		for (unsigned i = 0; i < COUNT; ++i) {
			unsigned index = mixed ? (i * MIX_STEP) & (COUNT - 1) : i;
			result[i] = FT_Get_Char_Index(face, codes[index]);
		}
		if (round) {
			if (!monotonic_ns(&end) || end <= start) return 0;
			elapsed[round - 1] = end - start;
		}
		uint64_t current_hash = UINT64_C(14695981039346656037);
		unsigned current_missing = 0;
		for (unsigned i = 0; i < COUNT; ++i) {
			unsigned index = mixed ? (i * MIX_STEP) & (COUNT - 1) : i;
			if (!valid_glyph(face, result[i])) return 0;
			if (!mixed && !round) reference[index] = result[i];
			else if (result[i] != reference[index]) return 0;
			current_missing += result[i] == 0;
			current_hash = hash_glyph(current_hash, result[i]);
		}
		if (!current_missing || current_missing == COUNT) return 0;
		if (!round) {
			expected_hash = current_hash;
			if (!mixed) *missing = current_missing;
		} else if (current_hash != expected_hash) return 0;
		if (current_missing != *missing) return 0;
	}
	*hash = expected_hash;
	return 1;
}

static int check_switch(FT_Face face, const FT_ULong codes[COUNT], const FT_UInt reference[COUNT],
			uint64_t *hash)
{
	FT_CharMap unicode = face->charmap, other = NULL;
	FT_GlyphSlot slot = face->glyph;
	FT_Size size = face->size;
	if (!unicode || unicode->encoding != FT_ENCODING_UNICODE || !slot || !size || !face->charmaps)
		return 0;
	for (int i = 0; i < face->num_charmaps; ++i)
		if (face->charmaps[i] && face->charmaps[i]->encoding == FT_ENCODING_APPLE_ROMAN) {
			other = face->charmaps[i];
			break;
		}
	if (!other || other == unicode || FT_Set_Charmap(face, other) || face->charmap != other ||
	    face->glyph != slot || face->size != size) return 0;
	uint64_t switched = UINT64_C(14695981039346656037);
	unsigned hits = 0;
	for (unsigned code = 0; code < 256; ++code) {
		FT_UInt glyph = FT_Get_Char_Index(face, code);
		if (!valid_glyph(face, glyph)) return 0;
		hits += glyph != 0;
		switched = hash_glyph(switched, glyph);
	}
	if (hits < 100 || FT_Set_Charmap(face, unicode) || face->charmap != unicode ||
	    face->glyph != slot || face->size != size) return 0;
	/* Check Latin, Greek, Cyrillic, CJK, and a confirmed missing character
	 * after restoring the original Unicode charmap. */
	static const unsigned checks[] = {0, 33, 71, 527, 671, COUNT - 1};
	for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); ++i) {
		unsigned index = checks[i];
		if (FT_Get_Char_Index(face, codes[index]) != reference[index]) return 0;
	}
	unsigned missing_index = 0;
	while (missing_index < COUNT && reference[missing_index]) ++missing_index;
	if (missing_index == COUNT || FT_Get_Char_Index(face, codes[missing_index]) != 0 ||
	    face->glyph != slot || face->size != size) return 0;
	*hash = switched;
	return 1;
}

/* Observe the inherited face after fork, without changing the parent's face.
 * Use distinct exit codes so a rejected lookup cannot be confused with an
 * unexpected glyph, a signal, or a failed wait. */
static const char *check_inherited(FT_Face face, const FT_ULong codes[COUNT],
				   const FT_UInt reference[COUNT])
{
	enum { VISIBLE = 41, REJECTED = 42, UNEXPECTED = 43 };
	const unsigned index = 33; /* U+0041, known present in DejaVu Sans. */
	const FT_UInt expected = reference[index];
	if (!expected || FT_Get_Char_Index(face, codes[index]) != expected ||
	    FT_Get_Char_Index(face, codes[index]) != expected) return NULL;
	pid_t child = fork();
	if (child < 0) return NULL;
	if (!child) {
		FT_UInt glyph = FT_Get_Char_Index(face, codes[index]);
		_exit(glyph == expected ? VISIBLE : glyph == 0 ? REJECTED : UNEXPECTED);
	}
	int status;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	if (waited != child || !WIFEXITED(status) ||
	    FT_Get_Char_Index(face, codes[index]) != expected) return NULL;
	if (WEXITSTATUS(status) == VISIBLE) return "visible";
	if (WEXITSTATUS(status) == REJECTED) return "rejected";
	return NULL;
}

/* The stock library owns its records and must never see corrupted pointers.
 * On the thunk, warm a known nonzero mapping before each mutation: a stale
 * memo hit would return that glyph instead of rejecting the changed graph.
 * Restore each field before testing the next case or returning to cleanup. */
static int check_tampering(FT_Face face, FT_ULong code, FT_UInt expected, unsigned *checks)
{
	FT_CharMap active = face->charmap, inactive = NULL;
	FT_CharMap *maps = face->charmaps;
	FT_Int active_index = -1, inactive_index = -1;
	if (!expected || !active || !maps || face->num_charmaps < 2) return 0;
	for (FT_Int i = 0; i < face->num_charmaps; ++i) {
		if (maps[i] == active) active_index = i;
		else if (maps[i] && inactive_index < 0) {
			inactive = maps[i];
			inactive_index = i;
		}
	}
	if (active_index < 0 || inactive_index < 0 || !inactive) return 0;
	const FT_Int num_maps = face->num_charmaps;
	const FT_Long num_glyphs = face->num_glyphs;
	FT_CharMapRec saved_active, saved_inactive;
	memcpy(&saved_active, active, sizeof(saved_active));
	memcpy(&saved_inactive, inactive, sizeof(saved_inactive));

#define CHECK_TAMPER(change, restore) do { \
	if (FT_Get_Char_Index(face, code) != expected) return 0; \
	change; \
	FT_UInt rejected = FT_Get_Char_Index(face, code); \
	restore; \
	if (rejected || FT_Get_Char_Index(face, code) != expected) return 0; \
	++*checks; \
} while (0)
	CHECK_TAMPER(face->charmap = inactive, face->charmap = active);
	CHECK_TAMPER(face->charmap = NULL, face->charmap = active);
	CHECK_TAMPER(face->charmaps = NULL, face->charmaps = maps);
	CHECK_TAMPER(maps[active_index] = inactive, maps[active_index] = active);
	CHECK_TAMPER(maps[inactive_index] = active, maps[inactive_index] = inactive);
	CHECK_TAMPER(face->num_charmaps = num_maps - 1, face->num_charmaps = num_maps);
	CHECK_TAMPER(face->num_glyphs = num_glyphs - 1, face->num_glyphs = num_glyphs);
	CHECK_TAMPER(active->face = NULL, memcpy(active, &saved_active, sizeof(saved_active)));
	CHECK_TAMPER(active->encoding = (FT_Encoding)((uint32_t)active->encoding ^ 1u),
		     memcpy(active, &saved_active, sizeof(saved_active)));
	CHECK_TAMPER(active->platform_id ^= 1u, memcpy(active, &saved_active, sizeof(saved_active)));
	CHECK_TAMPER(active->encoding_id ^= 1u, memcpy(active, &saved_active, sizeof(saved_active)));
	CHECK_TAMPER(inactive->face = NULL, memcpy(inactive, &saved_inactive, sizeof(saved_inactive)));
	CHECK_TAMPER(inactive->encoding = (FT_Encoding)((uint32_t)inactive->encoding ^ 1u),
		     memcpy(inactive, &saved_inactive, sizeof(saved_inactive)));
	CHECK_TAMPER(inactive->platform_id ^= 1u, memcpy(inactive, &saved_inactive, sizeof(saved_inactive)));
	CHECK_TAMPER(inactive->encoding_id ^= 1u, memcpy(inactive, &saved_inactive, sizeof(saved_inactive)));
#undef CHECK_TAMPER
	return 1;
}

static void print_samples(const uint64_t samples[ROUNDS])
{
	putchar('[');
	for (unsigned i = 0; i < ROUNDS; ++i) printf("%s%" PRIu64, i ? "," : "", samples[i]);
	putchar(']');
}

int main(void)
{
	FT_Library library = NULL;
	FT_Face face = NULL;
	FT_ULong codes[COUNT];
	FT_UInt reference[COUNT];
	uint64_t index_hash = 0, mixed_hash = 0, switch_hash = 0;
	uint64_t index_ns[ROUNDS] = {0}, mixed_ns[ROUNDS] = {0};
	unsigned missing = 0, extra_refs = 0, acquired_refs = 0, tamper_checks = 0;
	const char *stage = "scope";
	const char *scoped = getenv("KWFEX_FT_SCOPED");
	const char *inherited = NULL;
	int ok = 0;
	if (!scoped || strcmp(scoped, "1")) goto done;
	stage = "codes";
	if (!make_codes(codes)) goto done;
	stage = "init";
	if (FT_Init_FreeType(&library)) goto done;
	stage = "face";
	if (FT_New_Face(library, "/DejaVuSans.ttf", 0, &face)) goto done;
	stage = "unicode";
	if (FT_Select_Charmap(face, FT_ENCODING_UNICODE)) goto done;
	stage = "ordered";
	if (!measure(face, codes, reference, &index_hash, index_ns, &missing, 0)) goto done;
	stage = "mixed";
	if (!measure(face, codes, reference, &mixed_hash, mixed_ns, &missing, 1)) goto done;
	/* Keep the original face alive across partial releases and the switch/fork
	 * checks. Each successful reference must have a matching Done_Face. */
	stage = "reference";
	for (unsigned i = 0; i < 2; ++i) {
		if (FT_Reference_Face(face)) goto done;
		++extra_refs;
		++acquired_refs;
	}
	stage = "release_partial";
	if (FT_Done_Face(face)) goto done;
	--extra_refs;
	if (!reference[33] || FT_Get_Char_Index(face, codes[33]) != reference[33]) goto done;
	stage = "switch";
	if (!check_switch(face, codes, reference, &switch_hash)) goto done;
	stage = "inherited";
	inherited = check_inherited(face, codes, reference);
	if (!inherited) goto done;
	/* Only the thunk rejects inherited faces; do not corrupt stock FreeType. */
	stage = "tamper";
	if (!strcmp(inherited, "rejected") &&
	    !check_tampering(face, codes[33], reference[33], &tamper_checks)) goto done;
	stage = "release_extra";
	if (FT_Done_Face(face)) goto done;
	--extra_refs;
	if (FT_Get_Char_Index(face, codes[33]) != reference[33]) goto done;
	ok = 1;
done:
	while (face && extra_refs) {
		--extra_refs;
		if (FT_Done_Face(face)) { stage = "done_extra"; ok = 0; }
	}
	if (face && FT_Done_Face(face)) { stage = "done_face"; ok = 0; }
	if (library && FT_Done_FreeType(library)) { stage = "done_library"; ok = 0; }
	if (!ok) {
		fprintf(stderr, "KWFEX_FT_INDEX_ERROR stage=%s\n", stage);
		return 1;
	}
	printf("KWFEX_FT_INDEX {\"indexHash\":\"%016" PRIx64 "\",\"mixedHash\":\"%016" PRIx64
	       "\",\"switchHash\":\"%016" PRIx64 "\",\"missing\":%u,\"indexNs\":",
	       index_hash, mixed_hash, switch_hash, missing);
	print_samples(index_ns);
	printf(",\"mixedNs\":");
	print_samples(mixed_ns);
	printf(",\"inheritedIndex\":\"%s\",\"faceReferences\":%u,\"tamperChecks\":%u}\n",
	       inherited, acquired_refs, tamper_checks);
	return 0;
}
