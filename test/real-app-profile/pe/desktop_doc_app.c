/* SPDX-License-Identifier: MIT
 * Workload A: Realistic Desktop Document/Viewer & Archive Session (Windows x86-64 PE).
 * Combines real upstream zlib 1.3.1 compress2/uncompress, embedded RGBA image
 * decode & AlphaBlend, Win32 GDI font/text/UI chrome rendering, and 12 frames of
 * self-overlapping vertical scroll + dirty-strip compositing in ONE process.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include "sha256_mini.h"
#include "ktx1_guest_helper.h"

#define VIEW_W 512
#define VIEW_H 512
#define BANNER_W 128
#define BANNER_H 64
#define SCROLL_FRAMES 12
#define PAYLOAD_TEXT_LINES 96
#define PAYLOAD_BYTES (PAYLOAD_TEXT_LINES * 80 + BANNER_W * BANNER_H * 4)

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq) {
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static HBITMAP create_dib32(HDC hdc, int w, int h, uint32_t **out_bits) {
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h; /* top-down */
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bmp && out_bits) *out_bits = (uint32_t *)bits;
    return bmp;
}

static void build_source_payload(uint8_t *buf) {
    static const char *phrases[] = {
        "Section %02d: Hybrid FastMem paging reduces guest-to-host copies cleanly.   ",
        "Section %02d: Whole-app Amdahl profiling isolates true wall-time hot spots. ",
        "Section %02d: Coarse Wasm pipelines amortize host boundary crossing cost.   ",
        "Section %02d: AlphaBlend, BitBlt, and ExtTextOut drive real desktop chrome. ",
    };
    size_t off = 0;
    for (int i = 0; i < PAYLOAD_TEXT_LINES; ++i) {
        char line[88];
        int n = snprintf(line, sizeof(line), phrases[i & 3], i);
        if (n < 0) n = 0;
        if (n > 79) n = 79;
        memset(line + n, ' ', (size_t)(79 - n));
        line[79] = '\n';
        memcpy(buf + off, line, 80);
        off += 80;
    }
    uint32_t *px = (uint32_t *)(buf + off);
    for (int y = 0; y < BANNER_H; ++y) {
        for (int x = 0; x < BANNER_W; ++x) {
            uint8_t a = (uint8_t)(160 + ((x + y) & 63));
            uint8_t r = (uint8_t)((x * 2) & 255);
            uint8_t g = (uint8_t)((y * 4) & 255);
            uint8_t b = (uint8_t)(192 - (x & 127));
            /* Premultiplied BGRA for AC_SRC_ALPHA */
            uint32_t pr = ((uint32_t)r * a + 127u) / 255u;
            uint32_t pg = ((uint32_t)g * a + 127u) / 255u;
            uint32_t pb = ((uint32_t)b * a + 127u) / 255u;
            px[y * BANNER_W + x] = ((uint32_t)a << 24) | (pr << 16) | (pg << 8) | pb;
        }
    }
}

int main(int argc, char **argv) {
    int coarse_text = 0;
    int coarse_zlib = 0;
    const char *font_path = NULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--init-only") == 0) {
            puts("REAL_APP_DOC_INIT_ONLY=PASS");
            fflush(stdout);
            return 0;
        }
        if (strcmp(argv[i], "--coarse-text") == 0) {
            coarse_text = 1;
        } else if (strcmp(argv[i], "--coarse-zlib") == 0) {
            coarse_zlib = 1;
        } else if (strcmp(argv[i], "--font-path") == 0 && i + 1 < argc) {
            font_path = argv[++i];
        }
    }

    LARGE_INTEGER freq, t_start, t_end, p0, p1, s0, s1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    uint64_t gdi_calls = 0, text_calls = 0, alpha_calls = 0, bitblt_calls = 0, patblt_calls = 0;
    uint64_t coarse_calls = 0, coarse_text_calls = 0, coarse_zlib_calls = 0;
    uint32_t ktx1_glyphs = 0, ktx1_hits = 0, ktx1_misses = 0;
    double setup_and_teardown_ms = 0.0;

    /* Prepare compressed archive in memory outside timed inflate */
    QueryPerformanceCounter(&s0);
    uint8_t *raw_payload = (uint8_t *)malloc(PAYLOAD_BYTES);
    uint8_t *extracted = (uint8_t *)malloc(PAYLOAD_BYTES);
    uLongf comp_cap = compressBound((uLong)PAYLOAD_BYTES);
    uint8_t *comp_buf = (uint8_t *)malloc((size_t)comp_cap);
    if (!raw_payload || !extracted || !comp_buf) return 2;
    build_source_payload(raw_payload);
    uLongf comp_len = comp_cap;
    if (compress2(comp_buf, &comp_len, raw_payload, (uLong)PAYLOAD_BYTES, 6) != Z_OK) return 3;
    uLong expected_crc = crc32(0L, raw_payload, (uInt)PAYLOAD_BYTES);
    QueryPerformanceCounter(&s1);
    setup_and_teardown_ms += qpc_ms(s0, s1, freq);

    /* Phase 1: Real zlib 1.3.1 archive inflate + CRC-32 verify (x8 repeats ~320KB) */
    QueryPerformanceCounter(&p0);
    for (int rep = 0; rep < 8; ++rep) {
        if (coarse_zlib) {
            struct kad1_zlib_req_v1 zreq;
            memset(&zreq, 0, sizeof(zreq));
            zreq.magic = KAD1_ZLIB_MAGIC;
            zreq.version = KAD1_VERSION;
            zreq.src_va = (uint64_t)(uintptr_t)comp_buf;
            zreq.src_len = (uint32_t)comp_len;
            zreq.dst_cap = (uint32_t)PAYLOAD_BYTES;
            zreq.dst_va = (uint64_t)(uintptr_t)extracted;
            int32_t rc = kwfex_coarse_submit(
                KWFEX_COARSE_OP_KAD1_ZLIB_UNCOMPRESS, (uint64_t)(uintptr_t)&zreq, 0u, 0u);
            if (rc != 0 || zreq.out_len != (uint32_t)PAYLOAD_BYTES ||
                zreq.out_crc32 != (uint32_t)expected_crc) {
                fprintf(stderr, "KAD1_ZLIB_UNCOMPRESS failed rep=%d rc=%d len=%u crc=0x%x\n",
                        rep, (int)rc, (unsigned)zreq.out_len, (unsigned)zreq.out_crc32);
                return 12;
            }
            ++coarse_calls; ++coarse_zlib_calls;
        } else {
            uLongf out_len = (uLongf)PAYLOAD_BYTES;
            if (uncompress(extracted, &out_len, comp_buf, comp_len) != Z_OK) return 4;
            if (out_len != (uLongf)PAYLOAD_BYTES) return 5;
            if (crc32(0L, extracted, (uInt)out_len) != expected_crc) return 6;
        }
    }
    QueryPerformanceCounter(&p1);
    double archive_inflate_ms = qpc_ms(p0, p1, freq);

    /* Create GDI surfaces */
    QueryPerformanceCounter(&s0);
    HDC screen_dc = GetDC(NULL);
    HDC view_dc = CreateCompatibleDC(screen_dc);
    HDC banner_dc = CreateCompatibleDC(screen_dc);
    HDC panel_dc = CreateCompatibleDC(screen_dc);
    if (!screen_dc || !view_dc || !banner_dc || !panel_dc) return 7;

    uint32_t *view_bits = NULL, *banner_bits = NULL, *panel_bits = NULL;
    HBITMAP view_bmp = create_dib32(screen_dc, VIEW_W, VIEW_H, &view_bits);
    HBITMAP banner_bmp = create_dib32(screen_dc, BANNER_W, BANNER_H, &banner_bits);
    HBITMAP panel_bmp = create_dib32(screen_dc, 256, 64, &panel_bits);
    if (!view_bmp || !banner_bmp || !panel_bmp) return 8;

    HGDIOBJ old_view = SelectObject(view_dc, view_bmp);
    HGDIOBJ old_banner = SelectObject(banner_dc, banner_bmp);
    HGDIOBJ old_panel = SelectObject(panel_dc, panel_bmp);

    uint64_t ktx1_face = 0u;
    uint8_t *ktx1_font_buf = NULL;
    uint32_t ktx1_font_len = 0u;
    if (coarse_text) {
        if (ktx1_load_default_font(font_path, &ktx1_face, &ktx1_font_buf, &ktx1_font_len) != 0) {
            return 10;
        }
        ++coarse_calls;
    }
    QueryPerformanceCounter(&s1);
    setup_and_teardown_ms += qpc_ms(s0, s1, freq);

    /* Phase 2: Decode extracted RGBA banner & panel + AlphaBlend */
    QueryPerformanceCounter(&p0);
    const uint8_t *banner_src = extracted + (PAYLOAD_TEXT_LINES * 80);
    memcpy(banner_bits, banner_src, (size_t)BANNER_W * BANNER_H * 4u);
    for (int i = 0; i < 256 * 64; ++i) {
        panel_bits[i] = 0xc0204060u;
    }
    SelectObject(view_dc, GetStockObject(WHITE_BRUSH));
    PatBlt(view_dc, 0, 0, VIEW_W, VIEW_H, WHITENESS); ++patblt_calls; ++gdi_calls;
    BLENDFUNCTION bf_src = { AC_SRC_OVER, 0, 220, AC_SRC_ALPHA };
    BLENDFUNCTION bf_const = { AC_SRC_OVER, 0, 140, 0 };
    for (int i = 0; i < 4; ++i) {
        AlphaBlend(view_dc, 16 + i * 116, 48, BANNER_W, BANNER_H, banner_dc, 0, 0, BANNER_W, BANNER_H, bf_src);
        ++alpha_calls; ++gdi_calls;
    }
    AlphaBlend(view_dc, 24, 128, 256, 64, panel_dc, 0, 0, 256, 64, bf_const);
    ++alpha_calls; ++gdi_calls;
    QueryPerformanceCounter(&p1);
    double image_decode_blit_ms = qpc_ms(p0, p1, freq);

    /* Phase 3: Multi-line formatted Win32 GDI text & UI chrome */
    QueryPerformanceCounter(&p0);
    HFONT font = CreateFontA(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             ANTIALIASED_QUALITY, FIXED_PITCH | FF_MODERN, "Courier New");
    HGDIOBJ old_font = SelectObject(view_dc, font);
    SetBkMode(view_dc, TRANSPARENT);
    SetTextColor(view_dc, RGB(24, 32, 48));

    HBRUSH tb_brush = CreateSolidBrush(RGB(230, 236, 244));
    HBRUSH hl_brush = CreateSolidBrush(RGB(210, 228, 252));
    HPEN border_pen = CreatePen(PS_SOLID, 1, RGB(120, 140, 170));
    HGDIOBJ old_pen = SelectObject(view_dc, border_pen);
    HGDIOBJ old_brush = SelectObject(view_dc, tb_brush);

    const uint32_t doc_fg_argb = 0xff000000u | (24u << 16) | (32u << 8) | 48u;
    RECT tb_rc = { 0, 0, VIEW_W, 36 };
    FillRect(view_dc, &tb_rc, tb_brush); ++patblt_calls; ++gdi_calls;
    for (int b = 0; b < 5; ++b) {
        Rectangle(view_dc, 8 + b * 96, 6, 96 + b * 96, 30); ++gdi_calls;
        char lbl[16];
        int ln = snprintf(lbl, sizeof(lbl), "Button %d", b + 1);
        if (coarse_text) {
            GdiFlush();
            if (ktx1_draw_ascii_run(ktx1_face, 14u, doc_fg_argb, 18 + b * 96, 11, lbl, ln,
                                    view_bits, VIEW_W, VIEW_H, &ktx1_glyphs, &ktx1_hits, &ktx1_misses) != 0) {
                return 11;
            }
            ++coarse_calls; ++coarse_text_calls;
        } else {
            TextOutA(view_dc, 18 + b * 96, 11, lbl, ln);
        }
        ++text_calls; ++gdi_calls;
    }
    MoveToEx(view_dc, 0, 36, NULL);
    LineTo(view_dc, VIEW_W, 36); ++gdi_calls;

    RECT hl_rc = { 12, 228, VIEW_W - 12, 248 };
    FillRect(view_dc, &hl_rc, hl_brush); ++patblt_calls; ++gdi_calls;

    if (coarse_text) GdiFlush();
    for (int line = 0; line < 18; ++line) {
        const char *txt = (const char *)(extracted + (size_t)line * 80u);
        if (coarse_text) {
            if (ktx1_draw_ascii_run(ktx1_face, 14u, doc_fg_argb, 16, 132 + line * 20, txt, 60,
                                    view_bits, VIEW_W, VIEW_H, &ktx1_glyphs, &ktx1_hits, &ktx1_misses) != 0) {
                return 11;
            }
            ++coarse_calls; ++coarse_text_calls;
        } else {
            ExtTextOutA(view_dc, 16, 132 + line * 20, ETO_CLIPPED, NULL, txt, 60, NULL);
        }
        ++text_calls; ++gdi_calls;
    }
    RECT status_rc = { 0, VIEW_H - 24, VIEW_W, VIEW_H };
    FillRect(view_dc, &status_rc, tb_brush); ++patblt_calls; ++gdi_calls;
    const char *st_line = "Ready | 96 lines | zlib 1.3.1 CRC OK";
    if (coarse_text) {
        GdiFlush();
        if (ktx1_draw_ascii_run(ktx1_face, 14u, doc_fg_argb, 12, VIEW_H - 20, st_line, (int)strlen(st_line),
                                view_bits, VIEW_W, VIEW_H, &ktx1_glyphs, &ktx1_hits, &ktx1_misses) != 0) {
            return 11;
        }
        ++coarse_calls; ++coarse_text_calls;
    } else {
        TextOutA(view_dc, 12, VIEW_H - 20, st_line, (int)strlen(st_line));
    }
    ++text_calls; ++gdi_calls;
    QueryPerformanceCounter(&p1);
    double text_and_ui_ms = qpc_ms(p0, p1, freq);

    /* Phase 4: 12 scroll + dirty-strip composite frames */
    QueryPerformanceCounter(&p0);
    const int scroll_top = 40;
    const int scroll_h = VIEW_H - 68;
    const int step_y = 20;
    for (int f = 0; f < SCROLL_FRAMES; ++f) {
        /* Self-overlapping vertical BitBlt scroll */
        BitBlt(view_dc, 0, scroll_top, VIEW_W, scroll_h - step_y,
               view_dc, 0, scroll_top + step_y, SRCCOPY);
        ++bitblt_calls; ++gdi_calls;
        /* Dirty strip clear + newly revealed line + thumbnail + translucent overlay */
        RECT dirty = { 0, scroll_top + scroll_h - step_y, VIEW_W, scroll_top + scroll_h };
        FillRect(view_dc, &dirty, (f & 1) ? hl_brush : (HBRUSH)GetStockObject(WHITE_BRUSH));
        ++patblt_calls; ++gdi_calls;
        int line_idx = (18 + f) % PAYLOAD_TEXT_LINES;
        const char *txt = (const char *)(extracted + (size_t)line_idx * 80u);
        if (coarse_text) {
            GdiFlush();
            if (ktx1_draw_ascii_run(ktx1_face, 14u, doc_fg_argb, 16, scroll_top + scroll_h - step_y + 2, txt, 60,
                                    view_bits, VIEW_W, VIEW_H, &ktx1_glyphs, &ktx1_hits, &ktx1_misses) != 0) {
                return 11;
            }
            ++coarse_calls; ++coarse_text_calls;
        } else {
            TextOutA(view_dc, 16, scroll_top + scroll_h - step_y + 2, txt, 60);
        }
        ++text_calls; ++gdi_calls;
        AlphaBlend(view_dc, VIEW_W - 140, scroll_top + scroll_h - step_y, 128, step_y,
                   banner_dc, 0, (f * 4) % (BANNER_H - step_y), 128, step_y, bf_src);
        ++alpha_calls; ++gdi_calls;
        AlphaBlend(view_dc, 24, 60 + (f % 4) * 16, 192, 48, panel_dc, 0, 0, 192, 48, bf_const);
        ++alpha_calls; ++gdi_calls;
    }
    GdiFlush();
    QueryPerformanceCounter(&p1);
    double scroll_composite_ms = qpc_ms(p0, p1, freq);

    /* Phase 5: Hash verification */
    QueryPerformanceCounter(&p0);
    char payload_sha[65], fb_sha[65];
    ksha256_hex(extracted, PAYLOAD_BYTES, payload_sha);
    ksha256_hex(view_bits, (size_t)VIEW_W * VIEW_H * 4u, fb_sha);
    QueryPerformanceCounter(&p1);
    double hash_verify_ms = qpc_ms(p0, p1, freq);

    QueryPerformanceCounter(&s0);
    if (coarse_text) {
        ktx1_done_font(ktx1_face, ktx1_font_buf);
        ++coarse_calls;
    }
    SelectObject(view_dc, old_font);
    SelectObject(view_dc, old_pen);
    SelectObject(view_dc, old_brush);
    DeleteObject(font);
    DeleteObject(tb_brush);
    DeleteObject(hl_brush);
    DeleteObject(border_pen);
    SelectObject(view_dc, old_view);
    SelectObject(banner_dc, old_banner);
    SelectObject(panel_dc, old_panel);
    DeleteObject(view_bmp);
    DeleteObject(banner_bmp);
    DeleteObject(panel_bmp);
    DeleteDC(view_dc);
    DeleteDC(banner_dc);
    DeleteDC(panel_dc);
    ReleaseDC(NULL, screen_dc);
    free(comp_buf);
    free(extracted);
    free(raw_payload);
    QueryPerformanceCounter(&s1);
    setup_and_teardown_ms += qpc_ms(s0, s1, freq);

    QueryPerformanceCounter(&t_end);
    double total_workload_ms = qpc_ms(t_start, t_end, freq);
    double accounted_ms = archive_inflate_ms + image_decode_blit_ms + text_and_ui_ms +
                          scroll_composite_ms + hash_verify_ms + setup_and_teardown_ms;
    double untimed_other_ms = total_workload_ms > accounted_ms ? (total_workload_ms - accounted_ms) : 0.0;

    const char *doc_mode = (coarse_text && coarse_zlib) ? "coarse_ktx1+kaz1"
                         : coarse_text ? "coarse_ktx1"
                         : coarse_zlib ? "coarse_kaz1"
                         : "gdi_default";

    printf("REAL_APP_DOC_RESULT {\"workload\":\"desktop_doc_app\",\"mode\":\"%s\",\"view_w\":%d,\"view_h\":%d,\"frames\":%d,"
           "\"zlib_version\":\"%s\",\"comp_bytes\":%lu,\"raw_bytes\":%d,"
           "\"archive_inflate_ms\":%.4f,\"image_decode_blit_ms\":%.4f,\"text_and_ui_ms\":%.4f,"
           "\"scroll_composite_ms\":%.4f,\"hash_verify_ms\":%.4f,"
           "\"setup_and_teardown_ms\":%.4f,\"untimed_other_ms\":%.4f,\"total_workload_ms\":%.4f,"
           "\"gdi_calls\":%llu,\"text_calls\":%llu,\"alpha_calls\":%llu,\"bitblt_calls\":%llu,\"patblt_calls\":%llu,"
           "\"coarse_calls\":%llu,\"coarse_text_calls\":%llu,\"coarse_zlib_calls\":%llu,\"ktx1_glyphs_drawn\":%u,"
           "\"ktx1_cache_hits\":%u,\"ktx1_cache_misses\":%u,"
           "\"payload_sha256\":\"%s\",\"final_fb_sha256\":\"%s\"}\n",
           doc_mode,
           VIEW_W, VIEW_H, SCROLL_FRAMES, zlibVersion(), (unsigned long)comp_len, PAYLOAD_BYTES,
           archive_inflate_ms, image_decode_blit_ms, text_and_ui_ms,
           scroll_composite_ms, hash_verify_ms,
           setup_and_teardown_ms, untimed_other_ms, total_workload_ms,
           (unsigned long long)gdi_calls, (unsigned long long)text_calls,
           (unsigned long long)alpha_calls, (unsigned long long)bitblt_calls,
           (unsigned long long)patblt_calls,
           (unsigned long long)coarse_calls, (unsigned long long)coarse_text_calls,
           (unsigned long long)coarse_zlib_calls,
           ktx1_glyphs, ktx1_hits, ktx1_misses, payload_sha, fb_sha);
    fflush(stdout);
    return 0;
}
