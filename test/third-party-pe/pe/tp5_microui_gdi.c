/* SPDX-License-Identifier: MIT
 * Workload TP-5: Genuine unmodified upstream rxi/microui v2.02 (MIT license)
 * immediate-mode GUI rendered through a minimal Win32 GDI backend onto a
 * TRUE Win32 DDB (CreateCompatibleBitmap(GetDC(NULL))) across 60 deterministic
 * frames (windows, headers, buttons, checkboxes, sliders, treenodes, icons, text).
 *
 * NOTE: Zero microui source code is committed to this repo; CI fetches the
 * pinned commit from rxi/microui.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "microui.h"
#include "sha256_mini.h"

#define FB_W 640
#define FB_H 480
#define DEFAULT_FRAMES 60

static HDC g_metric_dc = NULL;

static int gdi_text_width(mu_Font font, const char *text, int len) {
    (void)font;
    if (!g_metric_dc || !text) return 0;
    if (len < 0) len = (int)strlen(text);
    if (len <= 0) return 0;
    SIZE sz;
    sz.cx = 0;
    sz.cy = 0;
    GetTextExtentPoint32A(g_metric_dc, text, len, &sz);
    return (int)sz.cx;
}

static int gdi_text_height(mu_Font font) {
    (void)font;
    return 14;
}

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq) {
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static void fill_mu_rect(HDC dc, mu_Rect r, mu_Color c) {
    if (r.w <= 0 || r.h <= 0) return;
    RECT rc = { r.x, r.y, r.x + r.w, r.y + r.h };
    HBRUSH br = CreateSolidBrush(RGB(c.r, c.g, c.b));
    if (br) {
        FillRect(dc, &rc, br);
        DeleteObject(br);
    }
}

static void draw_mu_icon(HDC dc, int id, mu_Rect r, mu_Color c) {
    int cx = r.x + r.w / 2;
    int cy = r.y + r.h / 2;
    if (id == MU_ICON_CHECK) {
        mu_Rect box = { cx - 4, cy - 4, 8, 8 };
        fill_mu_rect(dc, box, c);
    } else if (id == MU_ICON_CLOSE) {
        mu_Rect bar1 = { cx - 4, cy - 1, 8, 2 };
        mu_Rect bar2 = { cx - 1, cy - 4, 2, 8 };
        fill_mu_rect(dc, bar1, c);
        fill_mu_rect(dc, bar2, c);
    } else if (id == MU_ICON_COLLAPSED) {
        mu_Rect tri = { cx - 2, cy - 4, 4, 8 };
        fill_mu_rect(dc, tri, c);
    } else if (id == MU_ICON_EXPANDED) {
        mu_Rect tri = { cx - 4, cy - 2, 8, 4 };
        fill_mu_rect(dc, tri, c);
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
            if (num_frames > 1000) num_frames = 1000;
        }
    }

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

    HFONT font = CreateFontA(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "DejaVu Sans");
    if (font) SelectObject(ddb_dc, font);
    SetBkMode(ddb_dc, TRANSPARENT);
    g_metric_dc = ddb_dc;

    mu_Context *ctx = (mu_Context *)calloc(1, sizeof(mu_Context));
    if (!ctx) return 4;
    mu_init(ctx);
    ctx->text_width = gdi_text_width;
    ctx->text_height = gdi_text_height;

    if (init_only) {
        printf("TP5_MICROUI_INIT_ONLY=PASS microui_version=%s screen_bpp=%d\n", MU_VERSION, screen_bpp);
        fflush(stdout);
        free(ctx);
        if (font) DeleteObject(font);
        DeleteObject(ddb_bmp);
        DeleteDC(ddb_dc);
        return 0;
    }

    double *frame_ms = (double *)calloc((size_t)num_frames, sizeof(double));
    uint32_t *readback = (uint32_t *)calloc((size_t)FB_W * FB_H, sizeof(uint32_t));
    if (!frame_ms || !readback) return 5;

    LARGE_INTEGER freq, t_start, t_end, f0, f1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    mu_Color bg_color = mu_color(24, 30, 42, 255);
    RECT full_rc = { 0, 0, FB_W, FB_H };
    HBRUSH bg_brush = CreateSolidBrush(RGB(bg_color.r, bg_color.g, bg_color.b));

    for (int frame = 0; frame < num_frames; ++frame) {
        QueryPerformanceCounter(&f0);

        mu_begin(ctx);

        int chk_a = (frame / 8) & 1;
        int chk_b = ((frame / 4) + 1) & 1;
        int chk_c = (frame / 6) & 1;
        float sl_r = (float)((frame * 3) % 256);
        float sl_g = (float)((frame * 5 + 64) % 256);
        float sl_b = (float)((frame * 7 + 128) % 256);

        if (mu_begin_window_ex(ctx, "MicroUI Controls", mu_rect(16, 16, 290, 440), MU_OPT_NOCLOSE | MU_OPT_NORESIZE)) {
            if (mu_header_ex(ctx, "Actions", MU_OPT_EXPANDED)) {
                int widths[] = { 86, 86, -1 };
                mu_layout_row(ctx, 3, widths, 24);
                (void)mu_button(ctx, "Apply");
                (void)mu_button(ctx, "Reset");
                (void)mu_button(ctx, "Save");
            }
            if (mu_header_ex(ctx, "Flags", MU_OPT_EXPANDED)) {
                int w1[] = { -1 };
                mu_layout_row(ctx, 1, w1, 20);
                mu_checkbox(ctx, "True DDB Target", &chk_a);
                mu_checkbox(ctx, "Inline DTLB", &chk_b);
                mu_checkbox(ctx, "Verify SHA256", &chk_c);
            }
            if (mu_header_ex(ctx, "Color Sliders", MU_OPT_EXPANDED)) {
                int w2[] = { 56, -1 };
                mu_layout_row(ctx, 2, w2, 20);
                mu_label(ctx, "Red:");
                mu_slider_ex(ctx, &sl_r, 0, 255, 1, "%.0f", MU_OPT_ALIGNCENTER);
                mu_label(ctx, "Green:");
                mu_slider_ex(ctx, &sl_g, 0, 255, 1, "%.0f", MU_OPT_ALIGNCENTER);
                mu_label(ctx, "Blue:");
                mu_slider_ex(ctx, &sl_b, 0, 255, 1, "%.0f", MU_OPT_ALIGNCENTER);
            }
            if (mu_begin_treenode_ex(ctx, "Diagnostics", MU_OPT_EXPANDED)) {
                char buf[96];
                int w1[] = { -1 };
                mu_layout_row(ctx, 1, w1, 18);
                snprintf(buf, sizeof(buf), "Frame %03d / %03d", frame + 1, num_frames);
                mu_label(ctx, buf);
                snprintf(buf, sizeof(buf), "RGB(%.0f, %.0f, %.0f)", sl_r, sl_g, sl_b);
                mu_label(ctx, buf);
                mu_end_treenode(ctx);
            }
            mu_end_window(ctx);
        }

        if (mu_begin_window_ex(ctx, "Widget Grid", mu_rect(322, 16, 302, 440), MU_OPT_NOCLOSE | MU_OPT_NORESIZE)) {
            int w4[] = { 66, 66, 66, -1 };
            for (int row = 0; row < 12; ++row) {
                mu_layout_row(ctx, 4, w4, 24);
                for (int col = 0; col < 4; ++col) {
                    char lbl[16];
                    snprintf(lbl, sizeof(lbl), "B%d.%d", row, col);
                    if (((row + col + frame) & 3) == 0) {
                        (void)mu_button(ctx, lbl);
                    } else {
                        mu_label(ctx, lbl);
                    }
                }
            }
            mu_end_window(ctx);
        }

        mu_end(ctx);

        SelectClipRgn(ddb_dc, NULL);
        FillRect(ddb_dc, &full_rc, bg_brush);
        mu_Command *cmd = NULL;
        while (mu_next_command(ctx, &cmd)) {
            switch (cmd->type) {
                case MU_COMMAND_CLIP: {
                    SelectClipRgn(ddb_dc, NULL);
                    mu_Rect cr = cmd->clip.rect;
                    IntersectClipRect(ddb_dc, cr.x, cr.y, cr.x + cr.w, cr.y + cr.h);
                    break;
                }
                case MU_COMMAND_RECT:
                    fill_mu_rect(ddb_dc, cmd->rect.rect, cmd->rect.color);
                    break;
                case MU_COMMAND_ICON:
                    draw_mu_icon(ddb_dc, cmd->icon.id, cmd->icon.rect, cmd->icon.color);
                    break;
                case MU_COMMAND_TEXT: {
                    SetTextColor(ddb_dc, RGB(cmd->text.color.r, cmd->text.color.g, cmd->text.color.b));
                    TextOutA(ddb_dc, cmd->text.pos.x, cmd->text.pos.y,
                             cmd->text.str, (int)strlen(cmd->text.str));
                    break;
                }
                default:
                    break;
            }
        }
        SelectClipRgn(ddb_dc, NULL);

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
        return 6;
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

    printf("TP_PE_RESULT {\"workload\":\"tp5_microui_gdi\",\"class\":\"third_party_upstream_pe\","
           "\"upstream\":\"microui %s (MIT)\",\"frames\":%d,"
           "\"fb_w\":%d,\"fb_h\":%d,\"target\":\"ddb\",\"screen_bpp\":%d,"
           "\"total_workload_ms\":%.3f,\"fps\":%.2f,\"p50_frame_ms\":%.3f,\"p95_frame_ms\":%.3f,"
           "\"final_fb_sha256\":\"%s\"}\n",
           MU_VERSION, num_frames, FB_W, FB_H, screen_bpp, total_ms, fps, p50, p95, fb_sha);
    fflush(stdout);

    DeleteObject(bg_brush);
    free(readback);
    free(frame_ms);
    free(ctx);
    if (font) DeleteObject(font);
    DeleteObject(ddb_bmp);
    DeleteDC(ddb_dc);
    return 0;
}
