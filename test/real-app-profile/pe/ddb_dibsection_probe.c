/* SPDX-License-Identifier: MIT
 * Lightweight live Wine 11.0 probe verifying KWFEX_WINE_AUTOBATCH mode gating:
 *   - Draws FillRect + BitBlt onto a CreateCompatibleBitmap (DDB)
 *   - Draws FillRect + BitBlt onto a CreateDIBSection (32bpp top-down BI_RGB)
 *   - Verifies exact pixel values after GdiFlush() / GetDIBits()
 * Paired with Z2_AUTOBATCH_GUEST_COUNTERS in run_real_app_profile.mjs:
 *   - KWFEX_WINE_AUTOBATCH=ddb        -> expects dibsection_skipped >= 1
 *   - KWFEX_WINE_AUTOBATCH=dibsection -> expects dibsection_skipped == 0
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SZ 64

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

    /* 3. TransparentBlt chroma-key parity check (magenta RGB(255,0,255) skipped) */
    GdiFlush();
    for (int y = 0; y < SZ; ++y) {
        for (int x = 0; x < SZ; ++x) {
            src_bits[y * SZ + x] = ((x + y) & 1) ? 0x00ff00ffu : 0x0033cc77u;
        }
    }
    RECT trc = { 0, 0, 32, 32 };
    FillRect(dib_dc, &trc, br_grn); /* RGB(0x22, 0xaa, 0x55) background */
    TransparentBlt(dib_dc, 0, 0, 32, 32, src_dc, 0, 0, 32, 32, RGB(255, 0, 255));
    /* Flush queued reads of src_bits before overwriting src_bits for StretchBlt! */
    GdiFlush();

    /* 4. StretchBlt (COLORONCOLOR) wine-exact parity check (scale up + scale down) */
    for (int y = 0; y < SZ; ++y) {
        for (int x = 0; x < SZ; ++x) {
            uint32_t r = (uint32_t)((x * 5 + y * 3) & 0xff);
            uint32_t g = (uint32_t)((y * 7 + x) & 0xff);
            uint32_t b = (uint32_t)(((x ^ y) * 9) & 0xff);
            src_bits[y * SZ + x] = 0xff000000u | (r << 16) | (g << 8) | b;
        }
    }
    SetStretchBltMode(dib_dc, COLORONCOLOR);
    StretchBlt(dib_dc, 0, 32, 48, 32, src_dc, 0, 0, 16, 16, SRCCOPY);
    StretchBlt(dib_dc, 48, 0, 16, 24, src_dc, 0, 0, 48, 48, SRCCOPY);

    GdiFlush();

    uint32_t ddb_px = 0;
    BITMAPINFO rb;
    memset(&rb, 0, sizeof(rb));
    rb.bmiHeader = bmi.bmiHeader;
    uint32_t ddb_buf[SZ * SZ];
    memset(ddb_buf, 0, sizeof(ddb_buf));
    int got_lines = GetDIBits(ddb_dc, ddb_bmp, 0, SZ, ddb_buf, &rb, DIB_RGB_COLORS);
    ddb_px = ddb_buf[10 * SZ + 10] & 0x00ffffffu;

    uint32_t dib_px = dib_bits[40 * SZ + 40] & 0x00ffffffu;
    uint32_t tb_keep = dib_bits[1 * SZ + 0] & 0x00ffffffu; /* (0,1): odd -> key skipped -> bg 0x22aa55 */
    uint32_t tb_copy = dib_bits[0 * SZ + 0] & 0x00ffffffu; /* (0,0): even -> copied -> 0x33cc77 */
    uint32_t sb_buf[48 * 32 + 16 * 24];
    for (int y = 0; y < 32; ++y) {
        for (int x = 0; x < 48; ++x) sb_buf[y * 48 + x] = dib_bits[(32 + y) * SZ + x] & 0x00ffffffu;
    }
    for (int y = 0; y < 24; ++y) {
        for (int x = 0; x < 16; ++x) sb_buf[48 * 32 + y * 16 + x] = dib_bits[y * SZ + (48 + x)] & 0x00ffffffu;
    }
    uint64_t sb_fnv = fnv1a_64_u32(sb_buf, 48 * 32 + 16 * 24);
    int dib_ok = ((dib_bits[40 * SZ + 56] & 0x00ffffffu) == 0x00cc2244u);
    (void)dib_px;
    dib_px = dib_bits[40 * SZ + 56] & 0x00ffffffu;
    int tb_ok = (tb_keep == 0x0022aa55u) && (tb_copy == 0x0033cc77u);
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

    int ok = dib_ok && ddb_ok && tb_ok;
    printf("DDB_DIBSECTION_PROBE_RESULT {\"ok\":%s,\"ddb_bpp\":%d,\"ddb_ok\":%s,\"dib_ok\":%s,\"tb_ok\":%s,\"ddb_px\":\"0x%06x\",\"dib_px\":\"0x%06x\",\"tb_keep\":\"0x%06x\",\"tb_copy\":\"0x%06x\",\"sb_fnv\":\"%016llx\"}\n",
           ok ? "true" : "false",
           (int)bm.bmBitsPixel,
           ddb_ok ? "true" : "false",
           dib_ok ? "true" : "false",
           tb_ok ? "true" : "false",
           (unsigned)ddb_px,
           (unsigned)dib_px,
           (unsigned)tb_keep,
           (unsigned)tb_copy,
           (unsigned long long)sb_fnv);
    fflush(stdout);
    return ok ? 0 : 1;
}
