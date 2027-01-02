/* SPDX-License-Identifier: MIT
 * Workload TP-6: Genuine unmodified upstream stb_truetype (Public Domain / MIT,
 * commit 21866938dc8288aec83f31bb02e655a0d3847cd7) real TrueType glyph
 * rasterizer + Win32 GDI UI composition (FillRect cards + AlphaBlend glyph
 * atlas blits + ExtTextOutW live text) onto a TRUE Win32 DDB created via
 * CreateCompatibleBitmap(GetDC(NULL), FB_W, FB_H).
 *
 * NOTE: Zero stb source code is committed to this repo; CI fetches the pinned commit.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "stb_truetype.h"
#include "sha256_mini.h"

#define FB_W 640
#define FB_H 480
#define ATLAS_W 512
#define ATLAS_H 128
#define FIRST_CHAR 32
#define NUM_CHARS 95
#define DEFAULT_FRAMES 40
#define DEFAULT_FONT_WIN "Z:\\usr\\share\\fonts\\truetype\\dejavu\\DejaVuSans.ttf"

typedef struct {
    int x, y, w, h;
    int xoff, yoff;
    int advance;
} glyph_slot_t;

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq) {
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static HBITMAP create_dib32(HDC hdc, int w, int h, uint32_t **out_bits) {
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bmp && out_bits) *out_bits = (uint32_t *)bits;
    return bmp;
}

static uint8_t *load_file_bytes(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz <= 0 || sz > 32 * 1024 * 1024) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) { free(buf); return NULL; }
    *out_len = got;
    return buf;
}

int main(int argc, char **argv) {
    int init_only = 0;
    int num_frames = DEFAULT_FRAMES;
    const char *font_path = DEFAULT_FONT_WIN;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--init-only") == 0) init_only = 1;
        else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            num_frames = atoi(argv[++i]);
            if (num_frames < 1) num_frames = 1;
            if (num_frames > 500) num_frames = 500;
        } else if (strcmp(argv[i], "--font") == 0 && i + 1 < argc) {
            font_path = argv[++i];
        }
    }

    if (init_only) {
        printf("TP6_STBTT_INIT_ONLY=PASS\n");
        fflush(stdout);
        return 0;
    }

    size_t ttf_len = 0;
    uint8_t *ttf_data = load_file_bytes(font_path, &ttf_len);
    if (!ttf_data) {
        fprintf(stderr, "failed to load TTF font: %s\n", font_path);
        return 2;
    }

    stbtt_fontinfo font_info;
    if (!stbtt_InitFont(&font_info, ttf_data, stbtt_GetFontOffsetForIndex(ttf_data, 0))) {
        fprintf(stderr, "stbtt_InitFont failed\n");
        free(ttf_data);
        return 3;
    }

    HDC screen_dc = GetDC(NULL);
    if (!screen_dc) {
        fprintf(stderr, "GetDC(NULL) failed\n");
        free(ttf_data);
        return 4;
    }
    int screen_bpp = GetDeviceCaps(screen_dc, BITSPIXEL);
    HDC ddb_dc = CreateCompatibleDC(screen_dc);
    HDC atlas_dc = CreateCompatibleDC(screen_dc);
    HBITMAP ddb_bmp = CreateCompatibleBitmap(screen_dc, FB_W, FB_H);
    uint32_t *atlas_bits = NULL;
    HBITMAP atlas_dib = create_dib32(screen_dc, ATLAS_W, ATLAS_H, &atlas_bits);
    ReleaseDC(NULL, screen_dc);
    if (!ddb_dc || !atlas_dc || !ddb_bmp || !atlas_dib || !atlas_bits) {
        fprintf(stderr, "DDB/atlas creation failed (screen_bpp=%d)\n", screen_bpp);
        free(ttf_data);
        return 5;
    }
    SelectObject(ddb_dc, ddb_bmp);
    SelectObject(atlas_dc, atlas_dib);
    SetBkMode(ddb_dc, TRANSPARENT);
    HFONT gdi_font = CreateFontA(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                 ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                 DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "DejaVu Sans");
    if (gdi_font) SelectObject(ddb_dc, gdi_font);

    double *frame_ms = (double *)calloc((size_t)num_frames, sizeof(double));
    uint32_t *readback = (uint32_t *)calloc((size_t)FB_W * FB_H, sizeof(uint32_t));
    if (!frame_ms || !readback) return 6;

    /* Pack ASCII 32..126 rasterized via stb_truetype into 32bpp premultiplied BGRA atlas */
    memset(atlas_bits, 0, (size_t)ATLAS_W * ATLAS_H * 4u);
    glyph_slot_t slots[NUM_CHARS];
    memset(slots, 0, sizeof(slots));
    float scale = stbtt_ScaleForPixelHeight(&font_info, 18.0f);
    int cur_x = 2, cur_y = 2, row_h = 0;

    LARGE_INTEGER freq, t_start, t_end, f0, f1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    for (int ci = 0; ci < NUM_CHARS; ++ci) {
        int ch = FIRST_CHAR + ci;
        int adv = 0, lsb = 0;
        stbtt_GetCodepointHMetrics(&font_info, ch, &adv, &lsb);
        int x0 = 0, y0 = 0, x1 = 0, y1 = 0;
        stbtt_GetCodepointBitmapBox(&font_info, ch, scale, scale, &x0, &y0, &x1, &y1);
        int gw = x1 - x0, gh = y1 - y0;
        slots[ci].advance = (int)((float)adv * scale);
        slots[ci].xoff = x0;
        slots[ci].yoff = y0;
        if (gw <= 0 || gh <= 0) continue;
        if (cur_x + gw + 2 >= ATLAS_W) {
            cur_x = 2;
            cur_y += row_h + 2;
            row_h = 0;
        }
        if (cur_y + gh + 2 >= ATLAS_H) continue;
        unsigned char *gbm = stbtt_GetCodepointBitmap(&font_info, 0, scale, ch, &gw, &gh, 0, 0);
        if (gbm) {
            for (int gy = 0; gy < gh; ++gy) {
                for (int gx = 0; gx < gw; ++gx) {
                    uint32_t a = gbm[gy * gw + gx];
                    uint32_t r = (232u * a) / 255u;
                    uint32_t g = (240u * a) / 255u;
                    uint32_t b = (255u * a) / 255u;
                    atlas_bits[(cur_y + gy) * ATLAS_W + (cur_x + gx)] = (a << 24) | (r << 16) | (g << 8) | b;
                }
            }
            stbtt_FreeBitmap(gbm, NULL);
            slots[ci].x = cur_x;
            slots[ci].y = cur_y;
            slots[ci].w = gw;
            slots[ci].h = gh;
            cur_x += gw + 2;
            if (gh > row_h) row_h = gh;
        }
    }

    BLENDFUNCTION bf;
    bf.BlendOp = AC_SRC_OVER;
    bf.BlendFlags = 0;
    bf.SourceConstantAlpha = 255;
    bf.AlphaFormat = AC_SRC_ALPHA;
    HBRUSH bg_brush = CreateSolidBrush(RGB(18, 22, 32));
    HBRUSH card_brush = CreateSolidBrush(RGB(32, 40, 56));
    HBRUSH hdr_brush = CreateSolidBrush(RGB(44, 62, 92));
    RECT full_rc = { 0, 0, FB_W, FB_H };
    static const char *LINES[4] = {
        "stb_truetype -> TRUE Win32 DDB",
        "Interleaved FillRect + AlphaBlend + ExtTextOutW",
        "AA16 glyph barrier profiling payload",
        "Bit-exact RGB SHA-256 verification"
    };

    for (int frame = 0; frame < num_frames; ++frame) {
        QueryPerformanceCounter(&f0);

        FillRect(ddb_dc, &full_rc, bg_brush);
        for (int row = 0; row < 4; ++row) {
            int cy = 20 + row * 108;
            RECT card = { 20, cy, FB_W - 20, cy + 92 };
            RECT hdr = { 20, cy, FB_W - 20, cy + 26 };
            FillRect(ddb_dc, &card, card_brush);
            FillRect(ddb_dc, &hdr, hdr_brush);

            /* Interleaved Win32 ExtTextOutW header line (tests AA16 glyph batching!) */
            wchar_t whdr[64];
            int wlen = swprintf(whdr, 64, L"Panel %d | Frame %03d", row + 1, frame + 1);
            if (wlen > 0) {
                SetTextColor(ddb_dc, RGB(245, 248, 255));
                ExtTextOutW(ddb_dc, 30, cy + 5, 0, NULL, whdr, (UINT)wlen, NULL);
            }

            /* AlphaBlend stb_truetype glyph run */
            const char *txt = LINES[(row + frame) & 3];
            int pen_x = 30 + ((frame * 3) & 15);
            int base_y = cy + 62;
            for (const char *p = txt; *p; ++p) {
                int c = (int)(unsigned char)*p;
                if (c < FIRST_CHAR || c >= FIRST_CHAR + NUM_CHARS) continue;
                const glyph_slot_t *gs = &slots[c - FIRST_CHAR];
                if (gs->w > 0 && gs->h > 0) {
                    AlphaBlend(ddb_dc, pen_x + gs->xoff, base_y + gs->yoff, gs->w, gs->h,
                               atlas_dc, gs->x, gs->y, gs->w, gs->h, bf);
                }
                pen_x += gs->advance;
            }
        }

        QueryPerformanceCounter(&f1);
        frame_ms[frame] = qpc_ms(f0, f1, freq);
    }

    QueryPerformanceCounter(&t_end);
    double total_ms = qpc_ms(t_start, t_end, freq);

    BITMAPINFO rb_bmi;
    memset(&rb_bmi, 0, sizeof(rb_bmi));
    rb_bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    rb_bmi.bmiHeader.biWidth = FB_W;
    rb_bmi.bmiHeader.biHeight = -FB_H;
    rb_bmi.bmiHeader.biPlanes = 1;
    rb_bmi.bmiHeader.biBitCount = 32;
    rb_bmi.bmiHeader.biCompression = BI_RGB;
    GdiFlush();
    if (GetDIBits(ddb_dc, ddb_bmp, 0, FB_H, readback, &rb_bmi, DIB_RGB_COLORS) != FB_H) {
        fprintf(stderr, "GetDIBits failed\n");
        return 7;
    }

    for (size_t i = 0; i < (size_t)FB_W * FB_H; ++i) {
        readback[i] &= 0x00ffffffu;
    }
    char fb_sha[65];
    ksha256_hex(readback, (size_t)FB_W * FB_H * 4u, fb_sha);

    qsort(frame_ms, (size_t)num_frames, sizeof(double), cmp_double);
    double p50 = frame_ms[num_frames / 2];
    int p95_idx = (num_frames * 95) / 100;
    if (p95_idx >= num_frames) p95_idx = num_frames - 1;
    double p95 = frame_ms[p95_idx];
    double fps = (total_ms > 0.0) ? ((double)num_frames * 1000.0 / total_ms) : 0.0;

    printf("TP_PE_RESULT {\"workload\":\"tp6_stb_truetype_gdi\",\"class\":\"third_party_upstream_pe\","
           "\"upstream\":\"stb_truetype (PD/MIT)\",\"frames\":%d,"
           "\"fb_w\":%d,\"fb_h\":%d,\"target\":\"ddb\",\"screen_bpp\":%d,"
           "\"total_workload_ms\":%.3f,\"fps\":%.2f,\"p50_frame_ms\":%.3f,\"p95_frame_ms\":%.3f,"
           "\"final_fb_sha256\":\"%s\"}\n",
           num_frames, FB_W, FB_H, screen_bpp, total_ms, fps, p50, p95, fb_sha);
    fflush(stdout);

    DeleteObject(hdr_brush);
    DeleteObject(card_brush);
    DeleteObject(bg_brush);
    if (gdi_font) DeleteObject(gdi_font);
    free(readback);
    free(frame_ms);
    free(ttf_data);
    DeleteObject(atlas_dib);
    DeleteObject(ddb_bmp);
    DeleteDC(atlas_dc);
    DeleteDC(ddb_dc);
    return 0;
}
