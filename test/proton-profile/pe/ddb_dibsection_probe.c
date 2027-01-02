/* SPDX-License-Identifier: MIT
 * Lightweight live GE-Proton11-20 probe verifying KWFEX_WINE_AUTOBATCH mode gating:
 *   - Draws FillRect + BitBlt onto a CreateCompatibleBitmap (DDB)
 *   - Draws FillRect + BitBlt onto a CreateDIBSection (32bpp top-down BI_RGB)
 *   - Verifies exact pixel values after GdiFlush() / GetDIBits()
 * Paired with Z2_AUTOBATCH_GUEST_COUNTERS in run_proton_multisub_profile.mjs:
 *   - KWFEX_WINE_AUTOBATCH=ddb        -> expects dibsection_skipped >= 1 && errors == 0
 *   - KWFEX_WINE_AUTOBATCH=dibsection -> expects dibsection_skipped == 0 && queued >= 2 && errors == 0
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SZ 64

static int verify_solid_dib(uint32_t *bits, uint32_t expected_rgb, const char *label) {
    uint32_t px = bits[10 * SZ + 10] & 0x00ffffffu;
    if (px != expected_rgb) {
        fprintf(stderr, "DDB_PROBE mismatch (%s): got=0x%06x exp=0x%06x\n",
                label, (unsigned)px, (unsigned)expected_rgb);
        return 0;
    }
    return 1;
}

int main(void) {
    HDC screen_dc = GetDC(NULL);
    HDC ddb_dc = CreateCompatibleDC(screen_dc);
    HDC dib_dc = CreateCompatibleDC(screen_dc);
    HDC src_dc = CreateCompatibleDC(screen_dc);
    if (!screen_dc || !ddb_dc || !dib_dc || !src_dc) return 2;

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = SZ;
    bmi.bmiHeader.biHeight = -SZ;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    uint32_t *dib_bits = NULL, *src_bits = NULL;
    HBITMAP dib_bmp = CreateDIBSection(screen_dc, &bmi, DIB_RGB_COLORS, (void **)&dib_bits, NULL, 0);
    HBITMAP src_bmp = CreateDIBSection(screen_dc, &bmi, DIB_RGB_COLORS, (void **)&src_bits, NULL, 0);
    HBITMAP ddb_bmp = CreateCompatibleBitmap(screen_dc, SZ, SZ);
    if (!dib_bmp || !src_bmp || !ddb_bmp) return 3;

    BITMAP bm;
    memset(&bm, 0, sizeof(bm));
    GetObjectA(ddb_bmp, sizeof(bm), &bm);

    HGDIOBJ old_ddb = SelectObject(ddb_dc, ddb_bmp);
    HGDIOBJ old_dib = SelectObject(dib_dc, dib_bmp);
    HGDIOBJ old_src = SelectObject(src_dc, src_bmp);

    for (int i = 0; i < SZ * SZ; ++i) src_bits[i] = 0x00336699u; /* RGB(0x33, 0x66, 0x99) */

    HBRUSH br_red = CreateSolidBrush(RGB(0xcc, 0x22, 0x44));
    HBRUSH br_grn = CreateSolidBrush(RGB(0x22, 0xaa, 0x55));
    RECT rc = { 0, 0, SZ, SZ };

    /* 1. DDB writes (eligible in BOTH ddb and dibsection modes when 32bpp) */
    FillRect(ddb_dc, &rc, br_grn);
    BitBlt(ddb_dc, 0, 0, SZ, SZ, src_dc, 0, 0, SRCCOPY);
    FillRect(ddb_dc, &rc, br_red);

    /* 2. DIBSection writes (MUST be skipped in ddb mode, queued in dibsection mode!) */
    FillRect(dib_dc, &rc, br_grn);
    BitBlt(dib_dc, 0, 0, SZ, SZ, src_dc, 0, 0, SRCCOPY);
    FillRect(dib_dc, &rc, br_red);

    GdiFlush();

    uint32_t ddb_px = 0;
    BITMAPINFO rb;
    memset(&rb, 0, sizeof(rb));
    rb.bmiHeader = bmi.bmiHeader;
    uint32_t ddb_buf[SZ * SZ];
    memset(ddb_buf, 0, sizeof(ddb_buf));
    int got_lines = GetDIBits(ddb_dc, ddb_bmp, 0, SZ, ddb_buf, &rb, DIB_RGB_COLORS);
    ddb_px = ddb_buf[10 * SZ + 10] & 0x00ffffffu;

    uint32_t dib_px = dib_bits[10 * SZ + 10] & 0x00ffffffu;
    int dib_ok = verify_solid_dib(dib_bits, 0x00cc2244u, "dib_red");
    int ddb_ok = (got_lines == SZ) && (ddb_px == 0x00cc2244u);

    DeleteObject(br_red);
    DeleteObject(br_grn);
    SelectObject(ddb_dc, old_ddb);
    SelectObject(dib_dc, old_dib);
    SelectObject(src_dc, old_src);
    DeleteObject(ddb_bmp);
    DeleteObject(dib_bmp);
    DeleteObject(src_bmp);
    DeleteDC(ddb_dc);
    DeleteDC(dib_dc);
    DeleteDC(src_dc);
    ReleaseDC(NULL, screen_dc);

    int ok = dib_ok && ddb_ok;
    printf("DDB_DIBSECTION_PROBE_RESULT {\"ok\":%s,\"ddb_bpp\":%d,\"ddb_ok\":%s,\"dib_ok\":%s,\"ddb_px\":\"0x%06x\",\"dib_px\":\"0x%06x\"}\n",
           ok ? "true" : "false",
           (int)bm.bmBitsPixel,
           ddb_ok ? "true" : "false",
           dib_ok ? "true" : "false",
           (unsigned)ddb_px,
           (unsigned)dib_px);
    fflush(stdout);
    return ok ? 0 : 1;
}
