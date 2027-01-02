/* SPDX-License-Identifier: MIT
 * Workload TP-2: Genuine unmodified upstream Nuklear 4.12.8 (Public Domain / MIT)
 * immediate-mode GUI rendered through its official Win32 GDI backend
 * (demo/gdi/nuklear_gdi.h) into a headless Win32 DDB (CreateCompatibleBitmap)
 * across 60 deterministic frames (windows, buttons, sliders, charts, text).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NK_INCLUDE_FIXED_TYPES
#define NK_INCLUDE_STANDARD_IO
#define NK_INCLUDE_STANDARD_VARARGS
#define NK_INCLUDE_DEFAULT_ALLOCATOR
#include "nuklear.h"
#include "nuklear_gdi.h"

#include "sha256_mini.h"

#define FB_W 640
#define FB_H 480
#define DEFAULT_FRAMES 60

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq) {
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

int main(int argc, char **argv) {
    int init_only = 0;
    int num_frames = DEFAULT_FRAMES;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--init-only") == 0) init_only = 1;
        else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            num_frames = atoi(argv[++i]);
            if (num_frames < 1) num_frames = 1;
            if (num_frames > 1000) num_frames = 1000;
        }
    }

    /* Use real desktop/screen DC so CreateCompatibleBitmap produces a TRUE Win32 DDB,
     * matching real Windows apps & upstream nuklear_gdi.h (is_bitmapobj_dib == 0). */
    HDC screen_dc = GetDC(NULL);
    if (!screen_dc) {
        fprintf(stderr, "GetDC(NULL) failed\n");
        return 2;
    }
    int screen_bpp = GetDeviceCaps(screen_dc, BITSPIXEL);
    HDC ddb_dc = CreateCompatibleDC(screen_dc);
    HBITMAP ddb_bmp = CreateCompatibleBitmap(screen_dc, FB_W, FB_H);
    ReleaseDC(NULL, screen_dc);
    if (!ddb_dc || !ddb_bmp) {
        fprintf(stderr, "CreateCompatibleDC/CreateCompatibleBitmap failed (screen_bpp=%d)\n", screen_bpp);
        return 3;
    }
    SelectObject(ddb_dc, ddb_bmp);

    GdiFont *font = nk_gdifont_create("DejaVu Sans", 13);
    if (!font) {
        fprintf(stderr, "nk_gdifont_create failed\n");
        return 4;
    }
    struct nk_context *ctx = nk_gdi_init(font, ddb_dc, FB_W, FB_H);
    if (!ctx) {
        fprintf(stderr, "nk_gdi_init failed\n");
        return 5;
    }

    if (init_only) {
        printf("TP2_NUKLEAR_INIT_ONLY=PASS nuklear_version=4.12.8 screen_bpp=%d\n", screen_bpp);
        fflush(stdout);
        nk_gdi_shutdown();
        nk_gdifont_del(font);
        DeleteObject(ddb_bmp);
        DeleteDC(ddb_dc);
        return 0;
    }

    double *frame_ms = (double *)calloc((size_t)num_frames, sizeof(double));
    uint32_t *readback = (uint32_t *)calloc((size_t)FB_W * FB_H, sizeof(uint32_t));
    if (!frame_ms || !readback) return 6;

    LARGE_INTEGER freq, t_start, t_end, f0, f1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    for (int frame = 0; frame < num_frames; ++frame) {
        QueryPerformanceCounter(&f0);

        nk_input_begin(ctx);
        nk_input_end(ctx);

        int active_opt = frame & 1;
        int prop_val = (frame * 3) % 100;
        float slider_val = (float)(frame % 50) / 50.0f;
        nk_size prog_val = (nk_size)((frame * 2) % 101);
        int chk_a = (frame / 10) & 1;
        int chk_b = ((frame / 5) + 1) & 1;

        if (nk_begin(ctx, "Control Panel", nk_rect(16, 16, 280, 260),
                     NK_WINDOW_BORDER | NK_WINDOW_TITLE | NK_WINDOW_NO_SCROLLBAR)) {
            nk_layout_row_static(ctx, 26, 110, 2);
            (void)nk_button_label(ctx, "Apply");
            (void)nk_button_label(ctx, "Reset");

            nk_layout_row_dynamic(ctx, 22, 2);
            (void)nk_option_label(ctx, "Fast Path", active_opt == 0);
            (void)nk_option_label(ctx, "Safe Path", active_opt == 1);

            nk_layout_row_dynamic(ctx, 22, 2);
            nk_checkbox_label(ctx, "DDB Batch", &chk_a);
            nk_checkbox_label(ctx, "Verify", &chk_b);

            nk_layout_row_dynamic(ctx, 22, 1);
            nk_property_int(ctx, "Threshold:", 0, &prop_val, 100, 1, 1);
            nk_slider_float(ctx, 0.0f, &slider_val, 1.0f, 0.02f);
            nk_progress(ctx, &prog_val, 100, NK_FIXED);
        }
        nk_end(ctx);

        if (nk_begin(ctx, "Telemetry Charts", nk_rect(316, 16, 308, 260),
                     NK_WINDOW_BORDER | NK_WINDOW_TITLE | NK_WINDOW_NO_SCROLLBAR)) {
            nk_layout_row_dynamic(ctx, 96, 1);
            if (nk_chart_begin(ctx, NK_CHART_LINES, 24, 0.0f, 100.0f)) {
                for (int i = 0; i < 24; ++i) {
                    int v = ((i * 11 + frame * 7) % 90) + 5;
                    nk_chart_push(ctx, (float)v);
                }
                nk_chart_end(ctx);
            }
            nk_layout_row_dynamic(ctx, 96, 1);
            if (nk_chart_begin(ctx, NK_CHART_COLUMN, 16, 0.0f, 100.0f)) {
                for (int i = 0; i < 16; ++i) {
                    int v = ((i * 17 + frame * 5) % 85) + 10;
                    nk_chart_push(ctx, (float)v);
                }
                nk_chart_end(ctx);
            }
        }
        nk_end(ctx);

        if (nk_begin(ctx, "Status Log", nk_rect(16, 294, 608, 168),
                     NK_WINDOW_BORDER | NK_WINDOW_TITLE | NK_WINDOW_NO_SCROLLBAR)) {
            char line[128];
            nk_layout_row_dynamic(ctx, 20, 1);
            snprintf(line, sizeof(line), "Frame %03d / %03d  |  Target: Win32 DDB (CreateCompatibleBitmap)", frame + 1, num_frames);
            nk_label(ctx, line, NK_TEXT_LEFT);
            snprintf(line, sizeof(line), "Active: %s  |  Threshold: %d  |  Progress: %u%%",
                     active_opt == 0 ? "Fast" : "Safe", prop_val, (unsigned)prog_val);
            nk_label(ctx, line, NK_TEXT_LEFT);
            nk_layout_row_dynamic(ctx, 24, 4);
            (void)nk_button_label(ctx, "Start");
            (void)nk_button_label(ctx, "Pause");
            (void)nk_button_label(ctx, "Step");
            (void)nk_button_label(ctx, "Dump");
        }
        nk_end(ctx);

        nk_gdi_render(nk_rgb(28, 32, 42));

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
    if (getenv("TP_FB_TILES") != NULL) {
        /* Diagnostic only (opt-in): 16x16 tile FNV-1a of the final framebuffer so CI can localize
         * a cross-arm pixel difference without committing any third-party output. */
        fprintf(stderr, "TP_FB_TILES w=%d h=%d tile=16 ", FB_W, FB_H);
        for (int ty = 0; ty < FB_H / 16; ++ty) {
            for (int tx = 0; tx < FB_W / 16; ++tx) {
                uint32_t h = 2166136261u;
                for (int y = 0; y < 16; ++y) {
                    for (int x = 0; x < 16; ++x) {
                        h ^= readback[(size_t)(ty * 16 + y) * FB_W + (size_t)(tx * 16 + x)];
                        h *= 16777619u;
                    }
                }
                fprintf(stderr, "%08x", (unsigned)h);
            }
        }
        fprintf(stderr, "\n");
        fflush(stderr);
        if (getenv("TP_FB_TILES")[0] == '2') {
            /* Opt-in (TP_FB_TILES=2): full 24-bit RGB dump (8 hex chars/pixel, row-major) for exact diffing in CI. */
            fprintf(stderr, "TP_FB_PIXELS w=%d h=%d ", FB_W, FB_H);
            for (size_t i = 0; i < (size_t)FB_W * FB_H; ++i) fprintf(stderr, "%08x", (unsigned)readback[i]);
            fprintf(stderr, "\n");
            fflush(stderr);
        }
    }

    qsort(frame_ms, (size_t)num_frames, sizeof(double), cmp_double);
    double p50 = frame_ms[num_frames / 2];
    int p95_idx = (num_frames * 95) / 100;
    if (p95_idx >= num_frames) p95_idx = num_frames - 1;
    double p95 = frame_ms[p95_idx];
    double fps = (total_ms > 0.0) ? ((double)num_frames * 1000.0 / total_ms) : 0.0;

    printf("TP_PE_RESULT {\"workload\":\"tp2_nuklear_gdi\",\"class\":\"third_party_upstream_pe\","
           "\"upstream\":\"Nuklear 4.12.8 (Public Domain/MIT)\",\"frames\":%d,"
           "\"fb_w\":%d,\"fb_h\":%d,\"target\":\"ddb\",\"screen_bpp\":%d,"
           "\"total_workload_ms\":%.3f,\"fps\":%.2f,\"p50_frame_ms\":%.3f,\"p95_frame_ms\":%.3f,"
           "\"final_fb_sha256\":\"%s\"}\n",
           num_frames, FB_W, FB_H, screen_bpp, total_ms, fps, p50, p95, fb_sha);
    fflush(stdout);

    free(readback);
    free(frame_ms);
    nk_gdi_shutdown();
    nk_gdifont_del(font);
    DeleteObject(ddb_bmp);
    DeleteDC(ddb_dc);
    return 0;
}
