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

static void error_api(const char *stage, const char *api, DWORD error)
{
	fprintf(stderr, "KWFEX_WINE_FONT_PE_ERROR stage=%s api=%s lastError=%lu",
	        stage, api, (unsigned long)error);
	if (!strcmp(stage, "create_font") || !strcmp(stage, "select_font") || !strcmp(stage, "get_text_face"))
		fputs(" requested=\"DejaVu Sans\" actual=unqueried", stderr);
	fputc('\n', stderr);
}

/* Report the actual face only after GetTextFaceW succeeds. Escape non-ASCII
 * code units without relying on the process locale. */
static void error_face_mismatch(const WCHAR *face, DWORD error)
{
	fprintf(stderr, "KWFEX_WINE_FONT_PE_ERROR stage=face_mismatch api=GetTextFaceW "
	        "apiSucceeded=1 lastError=%lu requested=\"DejaVu Sans\" actual=\"", (unsigned long)error);
	for (unsigned i = 0; i < 255 && face[i]; ++i) {
		unsigned c = face[i];
		if (c >= 32 && c <= 126 && c != '\"' && c != '\\') fputc((int)c, stderr);
		else fprintf(stderr, "\\u%04x", c);
	}
	fputs("\"\n", stderr);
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
#include "font_dib.h"
#include "font_indices.h"
#include "font_layout.h"

#define FAIL(stage) do { error_stage(stage); goto cleanup; } while (0)
#define FAIL_API(stage, api) do { DWORD e = GetLastError(); error_api(stage, api, e); goto cleanup; } while (0)

int main(int argc, char **argv)
{
	const int composite = argc == 2 && !strcmp(argv[1], "--composite");
	const int timing = argc == 2 && !strcmp(argv[1], "--bench");
	const int scan = argc == 2 && !strcmp(argv[1], "--indices");
	const int cleartype = argc == 2 && !strcmp(argv[1], "--cleartype");
	const int ct_composite = argc == 2 && !strcmp(argv[1], "--cleartype-composite");
	if (argc != 1 && !timing && !composite && !scan && !cleartype && !ct_composite) return 2;
	HANDLE file = INVALID_HANDLE_VALUE, resource = NULL;
	HDC dc = NULL;
	HFONT font = NULL;
	HGDIOBJ previous = NULL;
	BYTE *font_data = NULL, *bitmap = NULL;
	DWORD font_bytes = 0, offset = 0, added = 0;
	LARGE_INTEGER file_size;
	WCHAR face[256] = {0};
	WORD indices[2];
	const WCHAR chars[2] = {L'A', L'g'};
	MAT2 transform = {0};
	unsigned glyphs = 0, ink = 0;
	unsigned dib_ink = 0, blend_ink = 0;
	uint64_t dib_hash = 0, blend_hash = 0;
	uint64_t composite_ns[COMPOSITE_ROUNDS] = {0};
	uint64_t index_hash = 0, index_ns[INDEX_ROUNDS] = {0};
	uint64_t mixed_hash = 0, mixed_ns[INDEX_ROUNDS] = {0};
	uint64_t layout_hash = 0, layout_ns[INDEX_ROUNDS] = {0};
	unsigned layout_ink = 0, layout_height = 0;
	struct gdi_ct_composite ct = {0};
	unsigned missing = 0;
	uint64_t hash = UINT64_C(14695981039346656037);
	int rc = 1;

	file = CreateFileW(L"Z:\\mnt\\ft\\DejaVuSans.ttf", GENERIC_READ,
	                   FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (file == INVALID_HANDLE_VALUE) FAIL_API("open_font", "CreateFileW");
	if (!GetFileSizeEx(file, &file_size)) FAIL_API("font_size", "GetFileSizeEx");
	if (file_size.QuadPart <= 0 || file_size.QuadPart > 32 * 1024 * 1024) FAIL("font_size_range");
	font_bytes = (DWORD)file_size.QuadPart;
	font_data = malloc(font_bytes);
	if (!font_data) FAIL("font_alloc");
	while (offset < font_bytes) {
		DWORD got = 0;
		if (!ReadFile(file, font_data + offset, font_bytes - offset, &got, NULL)) FAIL_API("read_font", "ReadFile");
		if (!got || got > font_bytes - offset) FAIL("read_font_length");
		offset += got;
	}
	resource = AddFontMemResourceEx(font_data, font_bytes, NULL, &added);
	if (!resource) FAIL_API("add_font", "AddFontMemResourceEx");
	if (!added) FAIL("add_font_count");
	dc = CreateCompatibleDC(NULL);
	if (!dc) FAIL_API("create_dc", "CreateCompatibleDC");
	font = CreateFontW(-48, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
	                   DEFAULT_CHARSET, OUT_TT_ONLY_PRECIS, CLIP_DEFAULT_PRECIS,
	                   ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"DejaVu Sans");
	if (!font) FAIL_API("create_font", "CreateFontW");
	previous = SelectObject(dc, (HGDIOBJ)font);
	if (!previous || previous == HGDI_ERROR) {
		DWORD error = GetLastError();
		previous = NULL;
		error_api("select_font", "SelectObject", error);
		goto cleanup;
	}
	int face_length = GetTextFaceW(dc, (int)(sizeof(face) / sizeof(face[0])), face);
	if (!face_length) FAIL_API("get_text_face", "GetTextFaceW");
	DWORD face_error = GetLastError(); /* Snapshot before the comparison. */
	if (lstrcmpiW(face, L"DejaVu Sans") != 0) {
		error_face_mismatch(face, face_error);
		goto cleanup;
	}
	DWORD index_count = GetGlyphIndicesW(dc, chars, 2, indices, GGI_MARK_NONEXISTING_GLYPHS);
	if (index_count == GDI_ERROR) FAIL_API("glyph_indices", "GetGlyphIndicesW");
	if (index_count != 2 || !indices[0] || !indices[1] || indices[0] == 0xffff || indices[1] == 0xffff ||
	    indices[0] == indices[1]) FAIL("glyph_indices");
	transform.eM11.value = 1;
	transform.eM22.value = 1;
	for (unsigned i = 0; i < 2; ++i) {
		GLYPHMETRICS metrics = {0}, rendered = {0};
		DWORD format = GGO_GRAY8_BITMAP | GGO_GLYPH_INDEX;
		DWORD needed = GetGlyphOutlineW(dc, indices[i], format, &metrics, 0, NULL, &transform);
		if (needed == GDI_ERROR) FAIL_API("outline_size", "GetGlyphOutlineW");
		if (!needed || !metrics.gmBlackBoxX || !metrics.gmBlackBoxY ||
		    metrics.gmBlackBoxX > 1024 || metrics.gmBlackBoxY > 1024) FAIL("outline_size");
		DWORD pitch = (metrics.gmBlackBoxX + 3u) & ~3u;
		if ((uint64_t)pitch * metrics.gmBlackBoxY != needed) FAIL("outline_geometry");
		bitmap = calloc(1, needed);
		if (!bitmap) FAIL("bitmap_alloc");
		DWORD written = GetGlyphOutlineW(dc, indices[i], format, &rendered, needed, bitmap, &transform);
		if (written == GDI_ERROR) FAIL_API("outline_render", "GetGlyphOutlineW");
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
	if (timing && !measure_gdi_outlines(dc)) FAIL("timed_outlines");
	if (scan && !measure_gdi_indices(dc, &index_hash, &missing, index_ns, &mixed_hash, mixed_ns))
		FAIL("character_indices");
	if (!timing && !draw_gdi_text(dc, &dib_hash, &dib_ink,
	                              composite || ct_composite ? &blend_hash : NULL,
	                              composite || ct_composite ? &blend_ink : NULL,
	                              composite || ct_composite ? composite_ns : NULL,
	                              ct_composite ? &ct : NULL))
		FAIL("dib_text");
	if (cleartype && !measure_gdi_cleartype(dc, &ct.hash, &ct.ink, &ct.color))
		FAIL("cleartype");
	/* Keep this separate from the per-character timings above. */
	if (scan && !measure_gdi_layout(dc, &layout_hash, &layout_ink, &layout_height, layout_ns))
		FAIL("draw_text_layout");
	rc = 0;

cleanup:
	free(bitmap);
	if (previous) {
		HGDIOBJ restored = SelectObject(dc, previous);
		if (!restored || restored == HGDI_ERROR) { error_api("restore_font", "SelectObject", GetLastError()); rc = 1; }
	}
	if (font && !DeleteObject((HGDIOBJ)font)) { error_api("delete_font", "DeleteObject", GetLastError()); rc = 1; }
	if (dc && !DeleteDC(dc)) { error_api("delete_dc", "DeleteDC", GetLastError()); rc = 1; }
	if (resource && !RemoveFontMemResourceEx(resource)) {
		error_api("remove_font", "RemoveFontMemResourceEx", GetLastError()); rc = 1;
	}
	if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) { error_api("close_font", "CloseHandle", GetLastError()); rc = 1; }
	free(font_data);
	if (!rc) {
		printf("KWFEX_WINE_FONT_PE {\"glyphs\":%u,\"ink\":%u,\"pixelHash\":\"%016" PRIx64 "\","
		       "\"face\":\"DejaVu Sans\"", glyphs, ink, hash);
		if (!timing) printf(",\"dibInk\":%u,\"dibHash\":\"%016" PRIx64 "\"", dib_ink, dib_hash);
		if (cleartype || ct_composite)
			printf(",\"ctHash\":\"%016" PRIx64 "\",\"ctInk\":%u,\"ctColor\":%u", ct.hash, ct.ink, ct.color);
		if (ct_composite)
			printf(",\"ctBlendSourceHash\":\"%016" PRIx64 "\",\"ctBlendSourceColor\":%u", ct.source_hash, ct.source_color);
		if (scan) {
			printf(",\"missing\":%u,\"indexHash\":\"%016" PRIx64 "\",\"indexNs\":[",
			       missing, index_hash);
			for (unsigned i = 0; i < INDEX_ROUNDS; ++i)
				printf("%s%" PRIu64, i ? "," : "", index_ns[i]);
			printf("],\"mixedHash\":\"%016" PRIx64 "\",\"mixedNs\":[", mixed_hash);
			for (unsigned i = 0; i < INDEX_ROUNDS; ++i)
				printf("%s%" PRIu64, i ? "," : "", mixed_ns[i]);
			printf("],\"layoutHash\":\"%016" PRIx64 "\",\"layoutInk\":%u,\"layoutHeight\":%u,\"layoutNs\":[",
			       layout_hash, layout_ink, layout_height);
			for (unsigned i = 0; i < INDEX_ROUNDS; ++i)
				printf("%s%" PRIu64, i ? "," : "", layout_ns[i]);
			putchar(']');
		}
		if (composite || ct_composite) {
			printf(",\"blendInk\":%u,\"blendHash\":\"%016" PRIx64 "\",\"compositeNs\":[",
			       blend_ink, blend_hash);
			for (unsigned i = 0; i < COMPOSITE_ROUNDS; ++i)
				printf("%s%" PRIu64, i ? "," : "", composite_ns[i]);
			putchar(']');
		}
		puts("}");
	}
	return rc;
}
