/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
/* Exercise the pinned Wine FreeType symbol requirements with a real dlopen.
 * This is a requirements probe, not a copy of Wine's loader. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_WINFONTS_H

#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum {
#define M2_WINE_SYMBOL(name) M2_SYM_##name,
#include "wine-freetype-symbols.inc"
#undef M2_WINE_SYMBOL
	M2_SYMBOL_COUNT
};

static const char *const symbol_names[] = {
#define M2_WINE_SYMBOL(name) #name,
#include "wine-freetype-symbols.inc"
#undef M2_WINE_SYMBOL
};
_Static_assert(sizeof(symbol_names) / sizeof(symbol_names[0]) == M2_SYMBOL_COUNT,
	       "symbol list mismatch");

struct round_result {
	FT_Int major, minor, patch;
	FT_Error winfnt_error;
	size_t ink;
	uint64_t hash;
};

static void *resolve(void *handle, const char *name)
{
	dlerror();
	void *symbol = dlsym(handle, name);
	const char *error = dlerror();
	if (error || !symbol) {
		fprintf(stderr, "KWFEX_FT_LOADER: missing %s: %s\n", name,
			error ? error : "null symbol");
		return NULL;
	}
	return symbol;
}

static int exercise(void *handle, struct round_result *result, int leave_live)
{
	void *symbols[M2_SYMBOL_COUNT];
	for (size_t i = 0; i < M2_SYMBOL_COUNT; ++i)
		if (!(symbols[i] = resolve(handle, symbol_names[i])))
			return 1;

	/* These two calls are needed by this probe in addition to Wine's list. */
	void *load_char = resolve(handle, "FT_Load_Char");
	void *done_library = resolve(handle, "FT_Done_FreeType");
	if (!load_char || !done_library)
		return 1;

	/* POSIX dlsym returns a void pointer; copy its representation into the
	 * correctly typed function pointer without violating aliasing rules. */
#define BIND_PTR(name, address) \
	__typeof__(&name) p##name; \
	_Static_assert(sizeof(p##name) == sizeof(void *), "dlsym pointer size"); \
	memcpy(&p##name, &(address), sizeof(p##name))
#define BIND_WINE(name) BIND_PTR(name, symbols[M2_SYM_##name])
	BIND_WINE(FT_Init_FreeType);
	BIND_WINE(FT_Library_Version);
	BIND_WINE(FT_New_Face);
	BIND_WINE(FT_Get_WinFNT_Header);
	BIND_WINE(FT_Set_Pixel_Sizes);
	BIND_WINE(FT_Done_Face);
	BIND_PTR(FT_Load_Char, load_char);
	BIND_PTR(FT_Done_FreeType, done_library);
#undef BIND_WINE
#undef BIND_PTR

	FT_Library library = NULL;
	FT_Face face = NULL;
	FT_WinFNT_HeaderRec winfnt;
	int rc = 1;
	if (pFT_Init_FreeType(&library)) goto done;
	pFT_Library_Version(library, &result->major, &result->minor, &result->patch);
	if (result->major <= 0 || result->minor < 0 || result->patch < 0) goto done;
	if (pFT_New_Face(library, "/DejaVuSans.ttf", 0, &face)) goto done;
	result->winfnt_error = pFT_Get_WinFNT_Header(face, &winfnt);
	if (!result->winfnt_error || pFT_Set_Pixel_Sizes(face, 0, 48) ||
	    pFT_Load_Char(face, 'W', FT_LOAD_RENDER)) goto done;
	const FT_Bitmap *bitmap = &face->glyph->bitmap;
	if (face->glyph->format != FT_GLYPH_FORMAT_BITMAP || !bitmap->buffer ||
	    !bitmap->width || !bitmap->rows || bitmap->pixel_mode != FT_PIXEL_MODE_GRAY ||
	    bitmap->num_grays != 256 || bitmap->pitch <= 0 ||
	    bitmap->width > (unsigned)bitmap->pitch || bitmap->width > 1024 || bitmap->rows > 1024)
		goto done;
	result->hash = UINT64_C(14695981039346656037);
	for (unsigned y = 0; y < bitmap->rows; ++y)
		for (unsigned x = 0; x < bitmap->width; ++x) {
			unsigned pixel = bitmap->buffer[(size_t)y * (unsigned)bitmap->pitch + x];
			result->ink += pixel != 0;
			result->hash = (result->hash ^ pixel) * UINT64_C(1099511628211);
		}
	if (result->ink) rc = 0;
done:
	/* Match Wine's unload pattern: leave both objects live for dlclose.
	 * Only the thunk arm can establish that its destructor releases them. */
	if (!rc && leave_live) return 0;
	if (face && pFT_Done_Face(face)) rc = 1;
	if (library && pFT_Done_FreeType(library)) rc = 1;
	return rc;
}

static int same_result(const struct round_result *a, const struct round_result *b)
{
	return a->major == b->major && a->minor == b->minor && a->patch == b->patch &&
	       a->winfnt_error == b->winfnt_error && a->ink == b->ink && a->hash == b->hash;
}

int main(void)
{
	struct round_result results[3] = {{0}};
	unsigned explicit_rounds = 0, live_faces = 0, unload_checks = 0;
	for (unsigned i = 0; i < 3; ++i) {
		int leave_live = i == 1;
		void *handle = dlopen("libfreetype.so.6", RTLD_NOW | RTLD_LOCAL);
		if (!handle) {
			fprintf(stderr, "KWFEX_FT_LOADER: dlopen: %s\n", dlerror());
			return 1;
		}
		int rc = exercise(handle, &results[i], leave_live);
		if (dlclose(handle)) {
			fprintf(stderr, "KWFEX_FT_LOADER: dlclose: %s\n", dlerror());
			rc = 1;
		}
		if (rc) {
			fprintf(stderr, "KWFEX_FT_LOADER: round %u failed\n", i + 1);
			return 1;
		}
		/* A successful dlclose alone does not prove the DSO was unloaded. */
		void *still_loaded = dlopen("libfreetype.so.6", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
		if (still_loaded) {
			dlclose(still_loaded);
			fprintf(stderr, "KWFEX_FT_LOADER: DSO remained loaded after round %u\n", i + 1);
			return 1;
		}
		(void)dlerror();
		++unload_checks;
		if (leave_live) ++live_faces;
		else ++explicit_rounds;
		if (i && !same_result(&results[0], &results[i])) {
			fprintf(stderr, "KWFEX_FT_LOADER: rounds differ\n");
			return 1;
		}
	}
	const struct round_result *a = &results[0];
	printf("KWFEX_FT_LOADER {\"symbols\":%u,\"rounds\":3,\"explicitRounds\":%u,"
	       "\"liveFaceAtDlclose\":%u,\"unloadChecks\":%u,\"winFntError\":%d,"
	       "\"ink\":%zu,\"pixelHash\":\"%016" PRIx64 "\"}\n",
	       (unsigned)M2_SYMBOL_COUNT, explicit_rounds, live_faces, unload_checks,
	       (int)a->winfnt_error, a->ink, a->hash);
	return 0;
}
