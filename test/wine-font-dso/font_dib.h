/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_FONT_DIB_H
#define KWFEX_FONT_DIB_H

#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum { COMPOSITE_ROUNDS = 5 };

/* Render into the caller's selected font without changing its DC state.
 * Publish results only after drawing, validation, and cleanup succeed. */
static int draw_gdi_text(HDC dc, uint64_t *hash, unsigned *ink,
                         uint64_t *blend_hash, unsigned *blend_ink, uint64_t *elapsed_ns)
{
	enum { WIDTH = 512, HEIGHT = 96, STRIDE = WIDTH * 4, WARMUPS = 1 };
	static const WCHAR text[] = L"Wasm Wine 42";
	BITMAPINFO info = {0};
	RECT background = {0, 0, WIDTH, HEIGHT};
	HBITMAP bitmap = NULL;
	HGDIOBJ previous = NULL;
	HBITMAP blend_bitmap = NULL;
	HDC blend_dc = NULL;
	HGDIOBJ blend_previous = NULL;
	void *bits = NULL;
	void *blend_bits = NULL;
	uint64_t result_hash = UINT64_C(14695981039346656037);
	uint64_t result_blend_hash = UINT64_C(14695981039346656037);
	uint64_t measured[COMPOSITE_ROUNDS] = {0};
	unsigned result_ink = 0, dark = 0;
	unsigned result_blend_ink = 0;
	int saved = 0, ok = 0;
	if (!dc || !hash || !ink || (!!blend_hash != !!blend_ink) || (!!blend_hash != !!elapsed_ns)) return 0;
	saved = SaveDC(dc);
	if (!saved) goto done;
	info.bmiHeader.biSize = sizeof(info.bmiHeader);
	info.bmiHeader.biWidth = WIDTH;
	info.bmiHeader.biHeight = -HEIGHT; /* top-down */
	info.bmiHeader.biPlanes = 1;
	info.bmiHeader.biBitCount = 32;
	info.bmiHeader.biCompression = BI_RGB;
	info.bmiHeader.biSizeImage = STRIDE * HEIGHT;
	bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &bits, NULL, 0);
	if (!bitmap || !bits) goto done;
	memset(bits, 0xff, (size_t)STRIDE * HEIGHT);
	previous = SelectObject(dc, (HGDIOBJ)bitmap);
	if (!previous || previous == HGDI_ERROR) {
		previous = NULL;
		goto done;
	}
	/* The probe uses a fresh compatible DC; explicitly set pixel coordinates
	 * and text attributes for the draw. RestoreDC restores all of them. */
	if (!SetMapMode(dc, MM_TEXT) || !SetWindowOrgEx(dc, 0, 0, NULL) ||
	    !SetViewportOrgEx(dc, 0, 0, NULL) || SelectClipRgn(dc, NULL) == ERROR ||
	    SetTextAlign(dc, TA_LEFT | TA_TOP | TA_NOUPDATECP) == GDI_ERROR ||
	    SetTextColor(dc, RGB(0, 0, 0)) == CLR_INVALID ||
	    SetBkColor(dc, RGB(255, 255, 255)) == CLR_INVALID || !SetBkMode(dc, OPAQUE)) goto done;
	if (!ExtTextOutW(dc, 16, 16, ETO_OPAQUE, &background, text,
	                 (UINT)(sizeof(text) / sizeof(text[0]) - 1), NULL) || !GdiFlush()) goto done;
	/* BI_RGB 32bpp stores B,G,R,unused. Hash RGB only, in that order's
	 * canonical R,G,B representation, across every pixel of the DIB. */
	const BYTE *pixels = bits;
	for (unsigned y = 0; y < HEIGHT; ++y) for (unsigned x = 0; x < WIDTH; ++x) {
		const BYTE *pixel = pixels + (size_t)y * STRIDE + 4u * x;
		BYTE r = pixel[2], g = pixel[1], b = pixel[0];
		result_hash = (result_hash ^ r) * UINT64_C(1099511628211);
		result_hash = (result_hash ^ g) * UINT64_C(1099511628211);
		result_hash = (result_hash ^ b) * UINT64_C(1099511628211);
		if (r != 255 || g != 255 || b != 255) {
			/* Text must stay inside the white border. */
			if (x < 8 || x >= WIDTH - 8 || y < 8 || y >= HEIGHT - 8) goto done;
			++result_ink;
			dark += r < 128 && g < 128 && b < 128;
		}
	}
	if (result_ink < 32 || result_ink > WIDTH * HEIGHT / 2 || !dark) goto done;
	if (blend_hash) {
		/* AlphaFormat=0 ignores the source's unused byte. Both DIBs and
		 * their selected DCs are reused for every draw and blend. */
		const BYTE *source = bits;
		LARGE_INTEGER frequency;
		if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0) goto done;
		blend_dc = CreateCompatibleDC(dc);
		if (!blend_dc) goto done;
		blend_bitmap = CreateDIBSection(blend_dc, &info, DIB_RGB_COLORS, &blend_bits, NULL, 0);
		if (!blend_bitmap || !blend_bits) goto done;
		BYTE *target = blend_bits;
		blend_previous = SelectObject(blend_dc, (HGDIOBJ)blend_bitmap);
		if (!blend_previous || blend_previous == HGDI_ERROR) {
			blend_previous = NULL;
			goto done;
		}
		BLENDFUNCTION blend = { AC_SRC_OVER, 0, 220, 0 };
		for (unsigned round = 0; round < WARMUPS + COMPOSITE_ROUNDS; ++round) {
			/* Reset the destination outside the timed interval. The
			 * opaque text draw repaints the entire source itself. */
			for (size_t i = 0; i < (size_t)STRIDE * HEIGHT; i += 4) {
				target[i] = 96;
				target[i + 1] = 64;
				target[i + 2] = 32;
				target[i + 3] = 255;
			}
			LARGE_INTEGER begin, end;
			int timed = round >= WARMUPS;
			if (timed && !QueryPerformanceCounter(&begin)) goto done;
			if (!ExtTextOutW(dc, 16, 16, ETO_OPAQUE, &background, text,
			                 (UINT)(sizeof(text) / sizeof(text[0]) - 1), NULL) ||
			    !AlphaBlend(blend_dc, 0, 0, WIDTH, HEIGHT, dc, 0, 0, WIDTH, HEIGHT, blend) ||
			    !GdiFlush()) goto done;
			if (timed) {
				if (!QueryPerformanceCounter(&end) || end.QuadPart <= begin.QuadPart) goto done;
				uint64_t ticks = (uint64_t)(end.QuadPart - begin.QuadPart);
				if (ticks > UINT64_MAX / UINT64_C(1000000000)) goto done;
				measured[round - WARMUPS] = ticks * UINT64_C(1000000000) / (uint64_t)frequency.QuadPart;
				if (!measured[round - WARMUPS]) goto done;
			}
			/* Validate both complete RGB images after stopping QPC. */
			BYTE bg_r = target[2], bg_g = target[1], bg_b = target[0];
			if ((bg_r == 32 && bg_g == 64 && bg_b == 96) ||
			    (bg_r == 255 && bg_g == 255 && bg_b == 255)) goto done;
			uint64_t source_hash = UINT64_C(14695981039346656037);
			uint64_t target_hash = UINT64_C(14695981039346656037);
			unsigned changed = 0, text_changed = 0;
			for (size_t i = 0; i < (size_t)STRIDE * HEIGHT; i += 4) {
				BYTE r = target[i + 2], g = target[i + 1], b = target[i];
				target_hash = (target_hash ^ r) * UINT64_C(1099511628211);
				target_hash = (target_hash ^ g) * UINT64_C(1099511628211);
				target_hash = (target_hash ^ b) * UINT64_C(1099511628211);
				source_hash = (source_hash ^ source[i + 2]) * UINT64_C(1099511628211);
				source_hash = (source_hash ^ source[i + 1]) * UINT64_C(1099511628211);
				source_hash = (source_hash ^ source[i]) * UINT64_C(1099511628211);
				int background_pixel = source[i] == 255 && source[i + 1] == 255 && source[i + 2] == 255;
				int same_background = r == bg_r && g == bg_g && b == bg_b;
				if (background_pixel && !same_background) goto done;
				if (!background_pixel && !same_background) ++text_changed;
				changed += r != 32 || g != 64 || b != 96;
			}
			if (source_hash != result_hash || !changed || !text_changed) goto done;
			if (!round) {
				result_blend_hash = target_hash;
				result_blend_ink = changed;
			} else if (target_hash != result_blend_hash || changed != result_blend_ink) goto done;
		}
	}
	ok = 1;
done:
	if (blend_previous) {
		HGDIOBJ restored = SelectObject(blend_dc, blend_previous);
		if (!restored || restored == HGDI_ERROR) ok = 0;
	}
	if (blend_dc && !DeleteDC(blend_dc)) ok = 0;
	if (blend_bitmap && !DeleteObject((HGDIOBJ)blend_bitmap)) ok = 0;
	if (saved && !RestoreDC(dc, saved)) {
		/* A failed restore is reported even if deselecting succeeds. */
		if (previous) (void)SelectObject(dc, previous);
		ok = 0;
	}
	if (bitmap && !DeleteObject((HGDIOBJ)bitmap)) ok = 0;
	if (ok) {
		*hash = result_hash;
		*ink = result_ink;
		if (blend_hash) {
			*blend_hash = result_blend_hash;
			*blend_ink = result_blend_ink;
			memcpy(elapsed_ns, measured, sizeof(measured));
		}
	}
	return ok;
}

#endif
