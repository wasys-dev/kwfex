/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_FONT_LAYOUT_H
#define KWFEX_FONT_LAYOUT_H

#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The caller has selected DejaVu Sans. samples receives five nanosecond
 * measurements of calculation, drawing, and flushing together. */
static int measure_gdi_layout(HDC dc, uint64_t *hash, unsigned *ink, unsigned *height, uint64_t *samples)
{
	enum { WIDTH = 1024, HEIGHT = 512, STRIDE = WIDTH * 4, MARGIN_X = 24, MARGIN_Y = 16,
	       WARMUPS = 1, ROUNDS = 5 };
	static const WCHAR text[] =
		L"English: The quick brown fox jumps over the lazy dog & returns home. "
		L"Greek: \u0395\u03bb\u03bb\u03b7\u03bd\u03b9\u03ba\u03ac \u03ba\u03b5\u03af\u03bc\u03b5\u03bd\u03bf \u03ba\u03b1\u03b9 \u03bb\u03ad\u03be\u03b5\u03b9\u03c2 \u03b3\u03b9\u03b1 \u03c4\u03b7 \u03b4\u03bf\u03ba\u03b9\u03bc\u03ae. "
		L"Russian: \u041f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440, \u043f\u0440\u043e\u0432\u0435\u0440\u044f\u0435\u043c \u043f\u0435\u0440\u0435\u043d\u043e\u0441 \u0441\u043b\u043e\u0432 \u0438 \u0441\u043c\u0435\u0448\u0430\u043d\u043d\u044b\u0439 \u0442\u0435\u043a\u0441\u0442. "
		L"English: Words wrap naturally at the available width without explicit line breaks.";
	static const UINT flags = DT_WORDBREAK | DT_NOPREFIX | DT_LEFT | DT_TOP;
	BITMAPINFO info = {0};
	HBITMAP bitmap = NULL;
	HGDIOBJ previous = NULL;
	void *bits = NULL;
	LARGE_INTEGER frequency;
	TEXTMETRICW metrics;
	uint64_t measured[ROUNDS] = {0}, reference_hash = 0;
	unsigned reference_ink = 0, reference_height = 0;
	int saved = 0, ok = 0;
	if (!dc || !hash || !ink || !height || !samples) return 0;
	if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0) return 0;
	saved = SaveDC(dc);
	if (!saved) return 0;
	info.bmiHeader.biSize = sizeof(info.bmiHeader);
	info.bmiHeader.biWidth = WIDTH;
	info.bmiHeader.biHeight = -HEIGHT;
	info.bmiHeader.biPlanes = 1;
	info.bmiHeader.biBitCount = 32;
	info.bmiHeader.biCompression = BI_RGB;
	info.bmiHeader.biSizeImage = STRIDE * HEIGHT;
	bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &bits, NULL, 0);
	if (!bitmap || !bits) goto done;
	previous = SelectObject(dc, (HGDIOBJ)bitmap);
	if (!previous || previous == HGDI_ERROR) {
		previous = NULL;
		goto done;
	}
	if (!SetMapMode(dc, MM_TEXT) || !SetWindowOrgEx(dc, 0, 0, NULL) ||
	    !SetViewportOrgEx(dc, 0, 0, NULL) || SelectClipRgn(dc, NULL) == ERROR ||
	    SetTextAlign(dc, TA_LEFT | TA_TOP | TA_NOUPDATECP) == GDI_ERROR ||
	    SetTextColor(dc, RGB(0, 0, 0)) == CLR_INVALID ||
	    SetBkColor(dc, RGB(255, 255, 255)) == CLR_INVALID || !SetBkMode(dc, TRANSPARENT) ||
	    !GetTextMetricsW(dc, &metrics) || metrics.tmHeight <= 0) goto done;

	for (unsigned round = 0; round < WARMUPS + ROUNDS; ++round) {
		/* Flush from the previous round before touching the DIB. Clearing
		 * and all pixel inspection are outside the timed interval. */
		memset(bits, 0xff, (size_t)STRIDE * HEIGHT);
		RECT calculated = {MARGIN_X, MARGIN_Y, WIDTH - MARGIN_X, HEIGHT - MARGIN_Y};
		RECT drawing = calculated;
		LARGE_INTEGER begin, end;
		int timed = round >= WARMUPS;
		if (timed && !QueryPerformanceCounter(&begin)) goto done;
		int calc_height = DrawTextW(dc, text, -1, &calculated, flags | DT_CALCRECT);
		int draw_height = DrawTextW(dc, text, -1, &drawing, flags);
		BOOL flushed = GdiFlush();
		if (timed) {
			if (!QueryPerformanceCounter(&end) || begin.QuadPart < 0 || end.QuadPart <= begin.QuadPart) goto done;
			uint64_t ticks = (uint64_t)end.QuadPart - (uint64_t)begin.QuadPart;
			if (ticks > UINT64_MAX / UINT64_C(1000000000)) goto done;
			measured[round - WARMUPS] = ticks * UINT64_C(1000000000) / (uint64_t)frequency.QuadPart;
			if (!measured[round - WARMUPS]) goto done;
		}
		if (!flushed || calc_height <= metrics.tmHeight || draw_height != calc_height ||
		    calculated.bottom - calculated.top != calc_height ||
		    calculated.right > WIDTH - MARGIN_X || calculated.bottom > HEIGHT - MARGIN_Y) goto done;
		const BYTE *pixels = bits;
		uint64_t current_hash = UINT64_C(14695981039346656037);
		unsigned current_ink = 0, dark = 0;
		for (unsigned y = 0; y < HEIGHT; ++y) for (unsigned x = 0; x < WIDTH; ++x) {
			const BYTE *pixel = pixels + (size_t)y * STRIDE + 4u * x;
			BYTE r = pixel[2], g = pixel[1], b = pixel[0];
			current_hash = (current_hash ^ r) * UINT64_C(1099511628211);
			current_hash = (current_hash ^ g) * UINT64_C(1099511628211);
			current_hash = (current_hash ^ b) * UINT64_C(1099511628211);
			if (r != 255 || g != 255 || b != 255) {
				if (x < 8 || x >= WIDTH - 8 || y < 8 || y >= HEIGHT - 8) goto done;
				++current_ink;
				dark += r < 128 && g < 128 && b < 128;
			}
		}
		if (current_ink < 32 || current_ink > WIDTH * HEIGHT / 2 || !dark) goto done;
		if (!round) {
			reference_hash = current_hash;
			reference_ink = current_ink;
			reference_height = (unsigned)calc_height;
		} else if (current_hash != reference_hash || current_ink != reference_ink ||
		           (unsigned)calc_height != reference_height) goto done;
	}
	ok = 1;
done:
	if (!RestoreDC(dc, saved)) {
		if (previous) (void)SelectObject(dc, previous);
		ok = 0;
	}
	if (bitmap && !DeleteObject((HGDIOBJ)bitmap)) ok = 0;
	if (ok) {
		*hash = reference_hash;
		*ink = reference_ink;
		*height = reference_height;
		memcpy(samples, measured, sizeof(measured));
	}
	return ok;
}

#endif
