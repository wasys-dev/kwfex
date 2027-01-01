/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_FONT_CLEARTYPE_H
#define KWFEX_FONT_CLEARTYPE_H

#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { CT_WIDTH = 512, CT_HEIGHT = 96, CT_STRIDE = CT_WIDTH * 4 };

/* Both the standalone check and the composite use the same text and origin. */
static int draw_cleartype_text(HDC dc)
{
	static const WCHAR text[] = L"Wasm Wine 42";
	return TextOutW(dc, 16, 16, text, (int)(sizeof(text) / sizeof(text[0]) - 1));
}

/* When requested, transfer the exact validated font to the composite caller. */
static int measure_gdi_cleartype_font(HDC dc, uint64_t *hash, unsigned *ink, unsigned *color,
				     HFONT *retained_font)
{
	enum { WIDTH = CT_WIDTH, HEIGHT = CT_HEIGHT, STRIDE = CT_STRIDE, ROUNDS = 2 };
	BITMAPINFO info = {0};
	HFONT font = NULL;
	HBITMAP bitmap = NULL;
	HGDIOBJ old_font = NULL, old_bitmap = NULL;
	void *bits = NULL;
	WCHAR face[LF_FACESIZE] = {0};
	const char *stage = "arguments";
	DWORD error = 0;
	uint64_t reference_hash = 0;
	unsigned reference_ink = 0, reference_color = 0;
	unsigned round = 0, current_ink = 0, current_color = 0;
	int saved = 0, ok = 0;

#define CT_API(name, condition) do { \
	if (!(condition)) { error = GetLastError(); stage = (name); goto done; } \
} while (0)
	if (!dc || !hash || !ink || !color) goto done;
	CT_API("save_dc", (saved = SaveDC(dc)) != 0);
	CT_API("create_font", (font = CreateFontW(-48, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
	       DEFAULT_CHARSET, OUT_TT_ONLY_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
	       DEFAULT_PITCH | FF_DONTCARE, L"DejaVu Sans")) != NULL);
	old_font = SelectObject(dc, (HGDIOBJ)font);
	if (!old_font || old_font == HGDI_ERROR) {
		error = GetLastError(); stage = "select_font"; old_font = NULL; goto done;
	}
	CT_API("get_face", GetTextFaceW(dc, LF_FACESIZE, face) != 0);
	if (lstrcmpiW(face, L"DejaVu Sans")) { stage = "face_mismatch"; goto done; }

	info.bmiHeader.biSize = sizeof(info.bmiHeader);
	info.bmiHeader.biWidth = WIDTH;
	info.bmiHeader.biHeight = -HEIGHT;
	info.bmiHeader.biPlanes = 1;
	info.bmiHeader.biBitCount = 32;
	info.bmiHeader.biCompression = BI_RGB;
	info.bmiHeader.biSizeImage = STRIDE * HEIGHT;
	CT_API("create_dib", (bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &bits, NULL, 0)) != NULL && bits);
	old_bitmap = SelectObject(dc, (HGDIOBJ)bitmap);
	if (!old_bitmap || old_bitmap == HGDI_ERROR) {
		error = GetLastError(); stage = "select_dib"; old_bitmap = NULL; goto done;
	}
	CT_API("map_mode", SetMapMode(dc, MM_TEXT) != 0);
	CT_API("window_origin", SetWindowOrgEx(dc, 0, 0, NULL));
	CT_API("viewport_origin", SetViewportOrgEx(dc, 0, 0, NULL));
	CT_API("clip", SelectClipRgn(dc, NULL) != ERROR);
	CT_API("text_align", SetTextAlign(dc, TA_LEFT | TA_TOP | TA_NOUPDATECP) != GDI_ERROR);
	CT_API("text_color", SetTextColor(dc, RGB(0, 0, 0)) != CLR_INVALID);
	CT_API("background_color", SetBkColor(dc, RGB(255, 255, 255)) != CLR_INVALID);
	CT_API("background_mode", SetBkMode(dc, OPAQUE) != 0);
	for (round = 0; round < ROUNDS; ++round) {
		memset(bits, 0xff, (size_t)STRIDE * HEIGHT);
		CT_API("text_out", draw_cleartype_text(dc));
		CT_API("flush", GdiFlush());
		const BYTE *pixels = bits;
		uint64_t current_hash = UINT64_C(14695981039346656037);
		unsigned dark = 0;
		current_ink = current_color = 0;
		for (unsigned y = 0; y < HEIGHT; ++y) for (unsigned x = 0; x < WIDTH; ++x) {
			const BYTE *p = pixels + (size_t)y * STRIDE + x * 4u;
			BYTE r = p[2], g = p[1], b = p[0];
			current_hash = (current_hash ^ r) * UINT64_C(1099511628211);
			current_hash = (current_hash ^ g) * UINT64_C(1099511628211);
			current_hash = (current_hash ^ b) * UINT64_C(1099511628211);
			if (r != 255 || g != 255 || b != 255) {
				if (x < 8 || x >= WIDTH - 8 || y < 8 || y >= HEIGHT - 8) {
					stage = "border"; goto done;
				}
				++current_ink;
				current_color += r != g || g != b;
				dark += r < 128 && g < 128 && b < 128;
			}
		}
		if (current_ink < 32 || current_ink > WIDTH * HEIGHT / 2 || !current_color || !dark) {
			stage = "coverage"; goto done;
		}
		if (!round) {
			reference_hash = current_hash;
			reference_ink = current_ink;
			reference_color = current_color;
		} else if (current_hash != reference_hash || current_ink != reference_ink ||
		           current_color != reference_color) {
			stage = "repeat"; goto done;
		}
	}
	ok = 1;
done:
	if (saved && !RestoreDC(dc, saved)) {
		if (ok) { error = GetLastError(); stage = "restore_dc"; }
		ok = 0;
		if (old_bitmap) (void)SelectObject(dc, old_bitmap);
		if (old_font) (void)SelectObject(dc, old_font);
	}
	if (bitmap && !DeleteObject((HGDIOBJ)bitmap)) {
		if (ok) { error = GetLastError(); stage = "delete_dib"; }
		ok = 0;
	}
	if (ok && retained_font) {
		*retained_font = font;
		font = NULL;
	}
	if (font && !DeleteObject((HGDIOBJ)font)) {
		if (ok) { error = GetLastError(); stage = "delete_font"; }
		ok = 0;
	}
	if (ok) {
		*hash = reference_hash;
		*ink = reference_ink;
		*color = reference_color;
	} else {
		fprintf(stderr, "KWFEX_WINE_CLEARTYPE_ERROR stage=%s round=%u ink=%u color=%u lastError=%lu\n",
		        stage, round, current_ink, current_color, (unsigned long)error);
	}
#undef CT_API
	return ok;
}

static int measure_gdi_cleartype(HDC dc, uint64_t *hash, unsigned *ink, unsigned *color)
{
	return measure_gdi_cleartype_font(dc, hash, ink, color, NULL);
}

#endif
