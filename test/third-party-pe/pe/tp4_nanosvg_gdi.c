/* SPDX-License-Identifier: MIT
 * Workload TP-4: Genuine unmodified upstream NanoSVG (zlib license) vector
 * SVG parser + software rasterizer compositing multi-shape gradient icons
 * across 24 frames onto a TRUE Win32 DDB (CreateCompatibleBitmap(GetDC(NULL)))
 * via Win32 GDI FillRect + AlphaBlend.
 *
 * NOTE: Zero NanoSVG source code is committed to this repo; CI fetches the
 * pinned commit from memononen/nanosvg.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nanosvg.h"
#include "nanosvgrast.h"

#include "sha256_mini.h"

#define FB_W 512
#define FB_H 512
#define ICON_SZ 96
#define NUM_SCALES 4
#define DEFAULT_FRAMES 24

static const char *SVG_SRC =
    "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"128\" height=\"128\" viewBox=\"0 0 128 128\">"
    "  <defs>"
    "    <linearGradient id=\"g1\" x1=\"0\" y1=\"0\" x2=\"128\" y2=\"128\" gradientUnits=\"userSpaceOnUse\">"
    "      <stop offset=\"0%\" stop-color=\"#38bdf8\" stop-opacity=\"0.92\"/>"
    "      <stop offset=\"100%\" stop-color=\"#1d4ed8\" stop-opacity=\"0.88\"/>"
    "    </linearGradient>"
    "    <linearGradient id=\"g2\" x1=\"128\" y1=\"0\" x2=\"0\" y2=\"128\" gradientUnits=\"userSpaceOnUse\">"
    "      <stop offset=\"0%\" stop-color=\"#f472b6\" stop-opacity=\"0.90\"/>"
    "      <stop offset=\"100%\" stop-color=\"#f59e0b\" stop-opacity=\"0.82\"/>"
    "    </linearGradient>"
    "  </defs>"
    "  <rect x=\"10\" y=\"10\" width=\"108\" height=\"108\" rx=\"20\" ry=\"20\" fill=\"url(#g1)\" stroke=\"#e0f2fe\" stroke-width=\"4\"/>"
    "  <circle cx=\"64\" cy=\"64\" r=\"36\" fill=\"url(#g2)\" stroke=\"#ffffff\" stroke-width=\"3\"/>"
    "  <path d=\"M24 84 C44 26, 84 26, 104 84 C84 64, 44 64, 24 84 Z\" fill=\"#0f172a\" fill-opacity=\"0.65\"/>"
    "  <polygon points=\"64,22 76,50 106,52 82,70 90,98 64,82 38,98 46,70 22,52 52,50\" fill=\"#fef08a\" fill-opacity=\"0.85\"/>"
    "</svg>";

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

static void rgba_to_premul_bgra(const uint8_t *rgba, uint32_t *bgra, int count) {
    for (int i = 0; i < count; ++i) {
        uint32_t r = rgba[i * 4 + 0];
        uint32_t g = rgba[i * 4 + 1];
        uint32_t b = rgba[i * 4 + 2];
        uint32_t a = rgba[i * 4 + 3];
        uint32_t pr = (r * a + 127u) / 255u;
        uint32_t pg = (g * a + 127u) / 255u;
        uint32_t pb = (b * a + 127u) / 255u;
        bgra[i] = (a << 24) | (pr << 16) | (pg << 8) | pb;
    }
}

int main(int argc, char **argv) {
    int init_only = 0;
    int num_frames = DEFAULT_FRAMES;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--init-only") == 0) init_only = 1;
        else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            num_frames = atoi(argv[++i]);
            if (num_frames < 1) num_frames = 1;
            if (num_frames > 500) num_frames = 500;
        }
    }

    size_t svg_len = strlen(SVG_SRC);
    char *svg_mut = (char *)malloc(svg_len + 1u);
    if (!svg_mut) return 2;
    memcpy(svg_mut, SVG_SRC, svg_len + 1u);
    NSVGimage *img = nsvgParse(svg_mut, "px", 96.0f);
    free(svg_mut);
    if (!img) {
        fprintf(stderr, "nsvgParse failed\n");
        return 3;
    }
    NSVGrasterizer *rast = nsvgCreateRasterizer();
    if (!rast) {
        fprintf(stderr, "nsvgCreateRasterizer failed\n");
        nsvgDelete(img);
        return 4;
    }

    if (init_only) {
        printf("TP4_NANOSVG_INIT_ONLY=PASS width=%.0f height=%.0f\n", img->width, img->height);
        fflush(stdout);
        nsvgDeleteRasterizer(rast);
        nsvgDelete(img);
        return 0;
    }

    /* Use real desktop/screen DC so CreateCompatibleBitmap produces a TRUE Win32 DDB. */
    HDC screen_dc = GetDC(NULL);
    if (!screen_dc) {
        fprintf(stderr, "GetDC(NULL) failed\n");
        return 5;
    }
    int screen_bpp = GetDeviceCaps(screen_dc, BITSPIXEL);
    HDC ddb_dc = CreateCompatibleDC(screen_dc);
    HDC atlas_dc = CreateCompatibleDC(screen_dc);
    HBITMAP ddb_bmp = CreateCompatibleBitmap(screen_dc, FB_W, FB_H);
    uint32_t *atlas_bits = NULL;
    HBITMAP atlas_dib = create_dib32(screen_dc, ICON_SZ * NUM_SCALES, ICON_SZ, &atlas_bits);
    ReleaseDC(NULL, screen_dc);
    if (!ddb_dc || !atlas_dc || !ddb_bmp || !atlas_dib || !atlas_bits) {
        fprintf(stderr, "DDB/atlas creation failed (screen_bpp=%d)\n", screen_bpp);
        return 6;
    }
    SelectObject(ddb_dc, ddb_bmp);
    SelectObject(atlas_dc, atlas_dib);

    uint8_t *rgba_tmp = (uint8_t *)malloc((size_t)ICON_SZ * ICON_SZ * 4u);
    double *frame_ms = (double *)calloc((size_t)num_frames, sizeof(double));
    uint32_t *readback = (uint32_t *)calloc((size_t)FB_W * FB_H, sizeof(uint32_t));
    if (!rgba_tmp || !frame_ms || !readback) return 7;

    LARGE_INTEGER freq, t_start, t_end, f0, f1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    /* Rasterize 4 deterministic vector scales into a 32-bit DIB atlas via NanoSVG */
    const float scales[NUM_SCALES] = { 0.45f, 0.55f, 0.65f, 0.75f };
    for (int k = 0; k < NUM_SCALES; ++k) {
        memset(rgba_tmp, 0, (size_t)ICON_SZ * ICON_SZ * 4u);
        float s = scales[k];
        float tx = ((float)ICON_SZ - img->width * s) * 0.5f;
        float ty = ((float)ICON_SZ - img->height * s) * 0.5f;
        nsvgRasterize(rast, img, tx, ty, s, rgba_tmp, ICON_SZ, ICON_SZ, ICON_SZ * 4);
        uint32_t row_buf[ICON_SZ];
        for (int y = 0; y < ICON_SZ; ++y) {
            rgba_to_premul_bgra(rgba_tmp + (size_t)y * ICON_SZ * 4u, row_buf, ICON_SZ);
            memcpy(atlas_bits + (size_t)y * (ICON_SZ * NUM_SCALES) + (size_t)k * ICON_SZ, row_buf, ICON_SZ * 4u);
        }
    }

    BLENDFUNCTION bf;
    bf.BlendOp = AC_SRC_OVER;
    bf.BlendFlags = 0;
    bf.SourceConstantAlpha = 255;
    bf.AlphaFormat = AC_SRC_ALPHA;
    HBRUSH bg_brush = CreateSolidBrush(RGB(18, 24, 38));
    RECT full_rc = { 0, 0, FB_W, FB_H };

    for (int frame = 0; frame < num_frames; ++frame) {
        QueryPerformanceCounter(&f0);

        FillRect(ddb_dc, &full_rc, bg_brush);
        for (int i = 0; i < 16; ++i) {
            int k = (i + frame) & (NUM_SCALES - 1);
            int dx = ((i * 71 + frame * 11) % (FB_W - ICON_SZ));
            int dy = ((i * 53 + frame * 7) % (FB_H - ICON_SZ));
            AlphaBlend(ddb_dc, dx, dy, ICON_SZ, ICON_SZ, atlas_dc, k * ICON_SZ, 0, ICON_SZ, ICON_SZ, bf);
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
        return 8;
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

    printf("TP_PE_RESULT {\"workload\":\"tp4_nanosvg_gdi\",\"class\":\"third_party_upstream_pe\","
           "\"upstream\":\"NanoSVG (zlib)\",\"frames\":%d,"
           "\"fb_w\":%d,\"fb_h\":%d,\"target\":\"ddb\",\"screen_bpp\":%d,"
           "\"total_workload_ms\":%.3f,\"fps\":%.2f,\"p50_frame_ms\":%.3f,\"p95_frame_ms\":%.3f,"
           "\"final_fb_sha256\":\"%s\"}\n",
           num_frames, FB_W, FB_H, screen_bpp, total_ms, fps, p50, p95, fb_sha);
    fflush(stdout);

    DeleteObject(bg_brush);
    free(readback);
    free(frame_ms);
    free(rgba_tmp);
    DeleteObject(atlas_dib);
    DeleteObject(ddb_bmp);
    DeleteDC(atlas_dc);
    DeleteDC(ddb_dc);
    nsvgDeleteRasterizer(rast);
    nsvgDelete(img);
    return 0;
}
