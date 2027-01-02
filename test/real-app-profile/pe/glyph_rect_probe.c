/* SPDX-License-Identifier: MIT
 *
 * Live Win32 PE glyph + rectangle interleaved micro-probe mimicking Nuklear
 * 4.12.8's `FillRect` + `ExtTextOutW` widget draw pattern on a TRUE DDB
 * (`CreateCompatibleBitmap(GetDC(NULL), W, H)`).
 *
 * Verifies:
 *   1. Deterministic 64-bit FNV-1a framebuffer parity (`stock_x86` vs autobatch)
 *      across interleaved solid fills, grayscale AA / LCD text runs, two text
 *      colors, two font sizes, and `DeleteObject(hfont)` (proving glyph mask
 *      arena lifetime safety when glyph caches are freed/evicted before flush!).
 *   2. Barrier flush collapse once `KBT1_GLYPH_WINE_AA16` / `SUBPIXEL_LCD`
 *      are enabled in `win32u.so` (`gl_queued` / `gl_fallback` counters).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define W 256
#define H 128
#define WIDGET_ROWS 6

static uint64_t fnv1a_64_u32(const uint32_t *buf, size_t count) {
    const uint8_t *b = (const uint8_t *)buf;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count * 4u; ++i) {
        h ^= (uint64_t)b[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

int main(void) {
    HDC screen_dc = GetDC(NULL);
    HDC ddb_dc = CreateCompatibleDC(screen_dc);
    HDC dib_dc = CreateCompatibleDC(screen_dc);
    if (!screen_dc || !ddb_dc || !dib_dc) return 2;

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = W;
    bmi.bmiHeader.biHeight = -H;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    uint32_t *dib_bits = NULL;
    HBITMAP ddb_bmp = CreateCompatibleBitmap(screen_dc, W, H);
    HBITMAP dib_bmp = CreateDIBSection(screen_dc, &bmi, DIB_RGB_COLORS, (void **)&dib_bits, NULL, 0);
    if (!ddb_bmp || !dib_bmp || !dib_bits) return 3;

    HGDIOBJ old_ddb = SelectObject(ddb_dc, ddb_bmp);
    HGDIOBJ old_dib = SelectObject(dib_dc, dib_bmp);

    HBRUSH br_bg = CreateSolidBrush(RGB(0x20, 0x24, 0x2c));
    HBRUSH br_btn = CreateSolidBrush(RGB(0x36, 0x44, 0x58));
    HBRUSH br_hi = CreateSolidBrush(RGB(0x2a, 0x62, 0x4a));

    RECT full = { 0, 0, W, H };
    FillRect(ddb_dc, &full, br_bg);
    SetBkMode(ddb_dc, TRANSPARENT);

    HFONT f1 = CreateFontW(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                           ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"DejaVu Sans");
    HFONT f2 = CreateFontW(16, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                           CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"DejaVu Sans");
    if (!f1 || !f2) return 4;

    HGDIOBJ old_font = SelectObject(ddb_dc, f1);
    const wchar_t *labels[WIDGET_ROWS] = {
        L"Button 0 [OK]",
        L"Slider 1: 42%",
        L"Toggle 2: ON",
        L"Label 3: WAVE",
        L"Input 4: fi/fl",
        L"Status 5: Done",
    };

    int fill_rects = 1;
    int glyph_runs = 0;
    for (int r = 0; r < WIDGET_ROWS; ++r) {
        int y0 = 6 + r * 20;
        RECT wr = { 8, y0, W - 8, y0 + 18 };
        FillRect(ddb_dc, &wr, (r & 1) ? br_hi : br_btn);
        fill_rects++;
        SelectObject(ddb_dc, (r & 1) ? f2 : f1);
        SetTextColor(ddb_dc, (r & 1) ? RGB(0xf4, 0xf8, 0xff) : RGB(0xd8, 0xe2, 0xee));
        ExtTextOutW(ddb_dc, 14, y0 + 2, ETO_CLIPPED, &wr, labels[r], (UINT)wcslen(labels[r]), NULL);
        glyph_runs++;
    }

    /* Delete fonts before GdiFlush() to exercise glyph-mask lifetime safety! */
    SelectObject(ddb_dc, old_font);
    DeleteObject(f1);
    DeleteObject(f2);

    BitBlt(dib_dc, 0, 0, W, H, ddb_dc, 0, 0, SRCCOPY);
    GdiFlush();

    uint64_t fb_fnv = fnv1a_64_u32(dib_bits, (size_t)W * (size_t)H);
    int screen_bpp = GetDeviceCaps(screen_dc, BITSPIXEL);

    DeleteObject(br_bg);
    DeleteObject(br_btn);
    DeleteObject(br_hi);
    SelectObject(ddb_dc, old_ddb);
    SelectObject(dib_dc, old_dib);
    DeleteObject(ddb_bmp);
    DeleteObject(dib_bmp);
    DeleteDC(ddb_dc);
    DeleteDC(dib_dc);
    ReleaseDC(NULL, screen_dc);

    printf("GLYPH_RECT_PROBE_RESULT {\"ok\":true,\"screen_bpp\":%d,\"fill_rects\":%d,\"glyph_runs\":%d,\"fb_fnv\":\"%016llx\"}\n",
           screen_bpp, fill_rects, glyph_runs, (unsigned long long)fb_fnv);
    fflush(stdout);
    return 0;
}
