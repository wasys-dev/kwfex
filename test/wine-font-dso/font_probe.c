/* SPDX-License-Identifier: MIT */
/* Exercise the public GDI font API in a native Windows process. */
#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void error_stage(const char *stage)
{
	fprintf(stderr, "KWFEX_WINE_FONT_PE_ERROR stage=%s\n", stage);
}

static uint64_t hash_byte(uint64_t hash, unsigned value)
{
	return (hash ^ (value & 255u)) * UINT64_C(1099511628211);
}

/* Include the glyph index and dimensions in the digest in a fixed byte order. */
static uint64_t hash_u32(uint64_t hash, uint32_t value)
{
	for (unsigned i = 0; i < 4; ++i) {
		hash = hash_byte(hash, value);
		value >>= 8;
	}
	return hash;
}

#include "font_workload.h"

#define FAIL(stage) do { error_stage(stage); goto cleanup; } while (0)

int main(int argc, char **argv)
{
	if (argc != 1 && (argc != 2 || strcmp(argv[1], "--bench"))) return 2;
	HANDLE file = INVALID_HANDLE_VALUE, resource = NULL;
	HDC dc = NULL;
	HFONT font = NULL;
	HGDIOBJ previous = NULL;
	BYTE *font_data = NULL, *bitmap = NULL;
	DWORD font_bytes = 0, offset = 0, added = 0;
	LARGE_INTEGER file_size;
	WCHAR face[256];
	WORD indices[2];
	const WCHAR chars[2] = {L'A', L'g'};
	MAT2 transform = {0};
	unsigned glyphs = 0, ink = 0;
	uint64_t hash = UINT64_C(14695981039346656037);
	int rc = 1;

	file = CreateFileW(L"Z:\\mnt\\ft\\DejaVuSans.ttf", GENERIC_READ,
	                   FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (file == INVALID_HANDLE_VALUE) FAIL("open_font");
	if (!GetFileSizeEx(file, &file_size) || file_size.QuadPart <= 0 ||
	    file_size.QuadPart > 32 * 1024 * 1024) FAIL("font_size");
	font_bytes = (DWORD)file_size.QuadPart;
	font_data = malloc(font_bytes);
	if (!font_data) FAIL("font_alloc");
	while (offset < font_bytes) {
		DWORD got = 0;
		if (!ReadFile(file, font_data + offset, font_bytes - offset, &got, NULL) ||
		    !got || got > font_bytes - offset) FAIL("read_font");
		offset += got;
	}
	resource = AddFontMemResourceEx(font_data, font_bytes, NULL, &added);
	if (!resource || !added) FAIL("add_font");
	dc = CreateCompatibleDC(NULL);
	if (!dc) FAIL("create_dc");
	font = CreateFontW(-48, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
	                   DEFAULT_CHARSET, OUT_TT_ONLY_PRECIS, CLIP_DEFAULT_PRECIS,
	                   ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"DejaVu Sans");
	if (!font) FAIL("create_font");
	previous = SelectObject(dc, (HGDIOBJ)font);
	if (!previous || previous == HGDI_ERROR) {
		previous = NULL;
		FAIL("select_font");
	}
	if (!GetTextFaceW(dc, (int)(sizeof(face) / sizeof(face[0])), face) ||
	    lstrcmpiW(face, L"DejaVu Sans") != 0) FAIL("selected_face");
	if (GetGlyphIndicesW(dc, chars, 2, indices, GGI_MARK_NONEXISTING_GLYPHS) != 2 ||
	    !indices[0] || !indices[1] || indices[0] == 0xffff || indices[1] == 0xffff ||
	    indices[0] == indices[1]) FAIL("glyph_indices");
	transform.eM11.value = 1;
	transform.eM22.value = 1;
	for (unsigned i = 0; i < 2; ++i) {
		GLYPHMETRICS metrics = {0}, rendered = {0};
		DWORD format = GGO_GRAY8_BITMAP | GGO_GLYPH_INDEX;
		DWORD needed = GetGlyphOutlineW(dc, indices[i], format, &metrics, 0, NULL, &transform);
		if (needed == GDI_ERROR || !needed || !metrics.gmBlackBoxX || !metrics.gmBlackBoxY ||
		    metrics.gmBlackBoxX > 1024 || metrics.gmBlackBoxY > 1024) FAIL("outline_size");
		DWORD pitch = (metrics.gmBlackBoxX + 3u) & ~3u;
		if ((uint64_t)pitch * metrics.gmBlackBoxY != needed) FAIL("outline_geometry");
		bitmap = calloc(1, needed);
		if (!bitmap) FAIL("bitmap_alloc");
		DWORD written = GetGlyphOutlineW(dc, indices[i], format, &rendered, needed, bitmap, &transform);
		if (written != needed || rendered.gmBlackBoxX != metrics.gmBlackBoxX ||
		    rendered.gmBlackBoxY != metrics.gmBlackBoxY) FAIL("outline_render");
		hash = hash_u32(hash, indices[i]);
		hash = hash_u32(hash, metrics.gmBlackBoxX);
		hash = hash_u32(hash, metrics.gmBlackBoxY);
		hash = hash_u32(hash, pitch);
		unsigned glyph_ink = 0, partial = 0;
		for (DWORD y = 0; y < metrics.gmBlackBoxY; ++y)
			for (DWORD x = 0; x < metrics.gmBlackBoxX; ++x) {
				unsigned pixel = bitmap[(size_t)y * pitch + x];
				if (pixel > 64) FAIL("coverage_range");
				glyph_ink += pixel != 0;
				partial += pixel > 0 && pixel < 64;
				hash = hash_byte(hash, pixel);
			}
		if (!glyph_ink || !partial) FAIL("coverage_empty_or_solid");
		ink += glyph_ink;
		++glyphs;
		free(bitmap);
		bitmap = NULL;
	}
	if (argc == 2 && !measure_gdi_outlines(dc)) FAIL("timed_outlines");
	rc = 0;

cleanup:
	free(bitmap);
	if (previous) {
		HGDIOBJ restored = SelectObject(dc, previous);
		if (!restored || restored == HGDI_ERROR) { error_stage("restore_font"); rc = 1; }
	}
	if (font && !DeleteObject((HGDIOBJ)font)) { error_stage("delete_font"); rc = 1; }
	if (dc && !DeleteDC(dc)) { error_stage("delete_dc"); rc = 1; }
	if (resource && !RemoveFontMemResourceEx(resource)) { error_stage("remove_font"); rc = 1; }
	if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) { error_stage("close_font"); rc = 1; }
	free(font_data);
	if (!rc)
		printf("KWFEX_WINE_FONT_PE {\"glyphs\":%u,\"ink\":%u,\"pixelHash\":\"%016" PRIx64 "\","
		       "\"face\":\"DejaVu Sans\"}\n", glyphs, ink, hash);
	return rc;
}
