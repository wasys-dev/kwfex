/* SPDX-License-Identifier: MIT
 * Workload C: Real Windows PNG/zlib Asset Loader + UI/Sprite Scene (x86-64 PE).
 * Builds 4 real RFC 2083 PNG RGBA8 assets (IHDR + zlib 1.3.1 IDAT + CRC-32 + IEND),
 * parses/verifies/decodes them into 32bpp DIBs, composites sprite sheets, alpha
 * UI overlays, and multi-line text labels across 8 frames, and hashes both the
 * decoded RGBA bytes and the final 512x512 framebuffer.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include "sha256_mini.h"
#include "c2_coarse_call.h"

#define FB_W 512
#define FB_H 512
#define SCENE_FRAMES 8
#define NUM_TEXTURES 4

typedef struct {
    int w;
    int h;
    uint8_t *png_bytes;
    size_t png_len;
    uint8_t *rgba_out;
    uint32_t *bgra_dib;
    HBITMAP bmp;
    HDC dc;
    HGDIOBJ old_bmp;
} tex_asset_t;

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq) {
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static size_t write_png_chunk(uint8_t *dst, const char tag[4], const uint8_t *data, uint32_t len) {
    put_be32(dst, len);
    memcpy(dst + 4, tag, 4);
    if (len > 0 && data) memcpy(dst + 8, data, len);
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, dst + 4, 4u + len);
    put_be32(dst + 8 + len, (uint32_t)crc);
    return (size_t)len + 12u;
}

static int encode_png_rgba8(const uint8_t *rgba, int w, int h, uint8_t **out_buf, size_t *out_len) {
    size_t row_bytes = (size_t)w * 4u + 1u;
    size_t raw_len = row_bytes * (size_t)h;
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    if (!raw) return -1;
    for (int y = 0; y < h; ++y) {
        uint8_t *dst = raw + (size_t)y * row_bytes;
        const uint8_t *src = rgba + (size_t)y * (size_t)w * 4u;
        dst[0] = (uint8_t)(y & 1); /* alternate filter None (0) and Sub (1) */
        if (dst[0] == 0) {
            memcpy(dst + 1, src, (size_t)w * 4u);
        } else {
            for (int x = 0; x < w * 4; ++x) {
                uint8_t prev = (x >= 4) ? src[x - 4] : 0u;
                dst[1 + x] = (uint8_t)(src[x] - prev);
            }
        }
    }
    uLongf zcap = compressBound((uLong)raw_len);
    uint8_t *zbuf = (uint8_t *)malloc((size_t)zcap);
    if (!zbuf) { free(raw); return -2; }
    uLongf zlen = zcap;
    if (compress2(zbuf, &zlen, raw, (uLong)raw_len, 6) != Z_OK) {
        free(zbuf); free(raw); return -3;
    }
    free(raw);

    size_t total_cap = 8u + (12u + 13u) + (12u + (size_t)zlen) + 12u;
    uint8_t *png = (uint8_t *)malloc(total_cap);
    if (!png) { free(zbuf); return -4; }
    static const uint8_t sig[8] = { 137, 80, 78, 71, 13, 10, 26, 10 };
    size_t pos = 0;
    memcpy(png + pos, sig, 8); pos += 8;
    uint8_t ihdr[13];
    put_be32(ihdr, (uint32_t)w);
    put_be32(ihdr + 4, (uint32_t)h);
    ihdr[8] = 8; /* bit depth */
    ihdr[9] = 6; /* RGBA */
    ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
    pos += write_png_chunk(png + pos, "IHDR", ihdr, 13);
    pos += write_png_chunk(png + pos, "IDAT", zbuf, (uint32_t)zlen);
    pos += write_png_chunk(png + pos, "IEND", NULL, 0);
    free(zbuf);
    *out_buf = png;
    *out_len = pos;
    return 0;
}

static int decode_png_rgba8(const uint8_t *png, size_t png_len, int *out_w, int *out_h, uint8_t *out_rgba, size_t out_cap) {
    static const uint8_t sig[8] = { 137, 80, 78, 71, 13, 10, 26, 10 };
    if (png_len < 8 || memcmp(png, sig, 8) != 0) return -1;
    size_t pos = 8;
    int w = 0, h = 0, seen_ihdr = 0, seen_iend = 0;
    const uint8_t *idat_ptr = NULL;
    uint32_t idat_len = 0;
    while (pos + 12u <= png_len) {
        uint32_t len = get_be32(png + pos);
        if (pos + 12u + (size_t)len > png_len) return -2;
        const uint8_t *tag = png + pos + 4;
        const uint8_t *data = png + pos + 8;
        uint32_t exp_crc = get_be32(data + len);
        uLong got_crc = crc32(0L, tag, 4u + len);
        if ((uint32_t)got_crc != exp_crc) return -3;
        if (memcmp(tag, "IHDR", 4) == 0) {
            if (len != 13 || data[8] != 8 || data[9] != 6 || data[10] != 0 || data[11] != 0 || data[12] != 0) return -4;
            w = (int)get_be32(data);
            h = (int)get_be32(data + 4);
            seen_ihdr = 1;
        } else if (memcmp(tag, "IDAT", 4) == 0) {
            idat_ptr = data;
            idat_len = len;
        } else if (memcmp(tag, "IEND", 4) == 0) {
            seen_iend = 1;
            break;
        }
        pos += 12u + (size_t)len;
    }
    if (!seen_ihdr || !seen_iend || !idat_ptr || w <= 0 || h <= 0) return -5;
    size_t row_bytes = (size_t)w * 4u + 1u;
    size_t raw_len = row_bytes * (size_t)h;
    size_t rgba_len = (size_t)w * (size_t)h * 4u;
    if (rgba_len > out_cap) return -6;
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    if (!raw) return -7;
    uLongf zout = (uLongf)raw_len;
    if (uncompress(raw, &zout, idat_ptr, (uLong)idat_len) != Z_OK || zout != (uLongf)raw_len) {
        free(raw); return -8;
    }
    for (int y = 0; y < h; ++y) {
        const uint8_t *sr = raw + (size_t)y * row_bytes;
        uint8_t *dr = out_rgba + (size_t)y * (size_t)w * 4u;
        uint8_t filt = sr[0];
        if (filt == 0) {
            memcpy(dr, sr + 1, (size_t)w * 4u);
        } else if (filt == 1) {
            for (int x = 0; x < w * 4; ++x) {
                uint8_t left = (x >= 4) ? dr[x - 4] : 0u;
                dr[x] = (uint8_t)(sr[1 + x] + left);
            }
        } else {
            free(raw); return -9;
        }
    }
    free(raw);
    *out_w = w;
    *out_h = h;
    return 0;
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

static void generate_texture_rgba(uint8_t *rgba, int w, int h, int seed) {
    for (int y = 0; y < h; ++y) {
        for (int x = 0; x < w; ++x) {
            size_t o = ((size_t)y * (size_t)w + (size_t)x) * 4u;
            uint32_t v = (uint32_t)((x * 3 + y * 5 + seed * 37) & 255);
            rgba[o + 0] = (uint8_t)((v + seed * 41) & 255);
            rgba[o + 1] = (uint8_t)(((x * 2) ^ (y * 4) ^ (seed * 19)) & 255);
            rgba[o + 2] = (uint8_t)((255 - y * 2 + seed * 13) & 255);
            rgba[o + 3] = (seed == 2) ? 255u : (uint8_t)(128 + ((x + y + seed * 11) & 127));
        }
    }
}

int main(int argc, char **argv) {
    int coarse_decode = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--init-only") == 0) {
            puts("REAL_APP_ASSET_INIT_ONLY=PASS");
            fflush(stdout);
            return 0;
        }
        if (strcmp(argv[i], "--coarse-decode") == 0) {
            coarse_decode = 1;
        }
    }

    LARGE_INTEGER freq, t_start, t_end, p0, p1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    const int dims[NUM_TEXTURES][2] = { {128, 128}, {64, 64}, {64, 64}, {256, 64} };
    tex_asset_t tex[NUM_TEXTURES];
    memset(tex, 0, sizeof(tex));
    size_t png_total_bytes = 0, rgba_total_bytes = 0;

    HDC screen_dc = GetDC(NULL);
    HDC fb_dc = CreateCompatibleDC(screen_dc);
    uint32_t *fb_bits = NULL;
    HBITMAP fb_bmp = create_dib32(screen_dc, FB_W, FB_H, &fb_bits);
    if (!screen_dc || !fb_dc || !fb_bmp) return 6;
    HGDIOBJ old_fb = SelectObject(fb_dc, fb_bmp);

    for (int i = 0; i < NUM_TEXTURES; ++i) {
        tex[i].w = dims[i][0];
        tex[i].h = dims[i][1];
        size_t sz = (size_t)tex[i].w * (size_t)tex[i].h * 4u;
        uint8_t *src_rgba = (uint8_t *)malloc(sz);
        tex[i].rgba_out = (uint8_t *)malloc(sz);
        if (!src_rgba || !tex[i].rgba_out) return 2;
        generate_texture_rgba(src_rgba, tex[i].w, tex[i].h, i);
        if (encode_png_rgba8(src_rgba, tex[i].w, tex[i].h, &tex[i].png_bytes, &tex[i].png_len) != 0) return 3;
        free(src_rgba);
        tex[i].dc = CreateCompatibleDC(screen_dc);
        tex[i].bmp = create_dib32(screen_dc, tex[i].w, tex[i].h, &tex[i].bgra_dib);
        if (!tex[i].dc || !tex[i].bmp) return 7;
        tex[i].old_bmp = SelectObject(tex[i].dc, tex[i].bmp);
        png_total_bytes += tex[i].png_len;
        rgba_total_bytes += sz;
    }

    uint64_t coarse_calls = 0;

    /* Phase 1: Real PNG/zlib asset decode (x4 passes for realistic pack load) */
    if (coarse_decode) GdiFlush();
    QueryPerformanceCounter(&p0);
    if (coarse_decode) {
        /* Single KAB1 batch call decoding all 4 passes x 4 textures = 16 PNGs atomically. */
        struct kad1_decode_req_v1 items[4 * NUM_TEXTURES];
        memset(items, 0, sizeof(items));
        uint32_t idx = 0u;
        for (int pass = 0; pass < 4; ++pass) {
            for (int i = 0; i < NUM_TEXTURES; ++i) {
                struct kad1_decode_req_v1 *req = &items[idx++];
                req->magic = KAD1_MAGIC;
                req->version = KAD1_VERSION;
                req->flags = KAD1_FLAG_OVERWRITE;
                req->dst_fmt = KAD1_FMT_BGRA;
                req->src_va = (uint64_t)(uintptr_t)tex[i].png_bytes;
                req->src_len = (uint32_t)tex[i].png_len;
                req->dst_dib_va = (uint64_t)(uintptr_t)tex[i].bgra_dib;
                req->dst_width = (uint32_t)tex[i].w;
                req->dst_height = (uint32_t)tex[i].h;
                req->dst_stride = (uint32_t)tex[i].w * 4u;
                req->dst_x = 0;
                req->dst_y = 0;
            }
        }
        struct kad1_batch_req_v1 breq;
        memset(&breq, 0, sizeof(breq));
        breq.magic = KAD1_BATCH_MAGIC;
        breq.version = KAD1_VERSION;
        breq.count = idx;
        breq.items_va = (uint64_t)(uintptr_t)items;
        int32_t status_out = 0;
        int32_t rc = kwfex_coarse_submit(
            KWFEX_COARSE_OP_KAD1_DECODE_BATCH,
            (uint64_t)(uintptr_t)&breq,
            (uint64_t)(uintptr_t)&status_out,
            0u);
        if (rc != 0 || status_out != 0 || breq.out_decoded != idx) {
            fprintf(stderr, "KAD1_DECODE_BATCH failed rc=%d status=%d decoded=%u/%u\n",
                    (int)rc, (int)status_out, (unsigned)breq.out_decoded, (unsigned)idx);
            return 9;
        }
        ++coarse_calls;
    } else {
        for (int pass = 0; pass < 4; ++pass) {
            for (int i = 0; i < NUM_TEXTURES; ++i) {
                int dw = 0, dh = 0;
                size_t cap = (size_t)tex[i].w * (size_t)tex[i].h * 4u;
                if (decode_png_rgba8(tex[i].png_bytes, tex[i].png_len, &dw, &dh, tex[i].rgba_out, cap) != 0) return 4;
                if (dw != tex[i].w || dh != tex[i].h) return 5;
            }
        }
    }
    QueryPerformanceCounter(&p1);
    double png_decode_ms = qpc_ms(p0, p1, freq);

    /* Sync straight RGBA (asset_sha256) and premultiplied BGRA DIBSection (AlphaBlend) */
    for (int i = 0; i < NUM_TEXTURES; ++i) {
        size_t px_n = (size_t)tex[i].w * (size_t)tex[i].h;
        if (coarse_decode) {
            /* KAD1_FLAG_OVERWRITE writes straight BGRA; mirror to rgba_out and premultiply DIB in place. */
            for (size_t k = 0; k < px_n; ++k) {
                uint32_t px = tex[i].bgra_dib[k];
                uint32_t b = px & 0xffu;
                uint32_t g = (px >> 8) & 0xffu;
                uint32_t r = (px >> 16) & 0xffu;
                uint32_t a = (px >> 24) & 0xffu;
                tex[i].rgba_out[k * 4u + 0] = (uint8_t)r;
                tex[i].rgba_out[k * 4u + 1] = (uint8_t)g;
                tex[i].rgba_out[k * 4u + 2] = (uint8_t)b;
                tex[i].rgba_out[k * 4u + 3] = (uint8_t)a;
                uint32_t pr = (r * a + 127u) / 255u;
                uint32_t pg = (g * a + 127u) / 255u;
                uint32_t pb = (b * a + 127u) / 255u;
                tex[i].bgra_dib[k] = (a << 24) | (pr << 16) | (pg << 8) | pb;
            }
        } else {
            for (size_t k = 0; k < px_n; ++k) {
                uint32_t r = tex[i].rgba_out[k * 4u + 0];
                uint32_t g = tex[i].rgba_out[k * 4u + 1];
                uint32_t b = tex[i].rgba_out[k * 4u + 2];
                uint32_t a = tex[i].rgba_out[k * 4u + 3];
                uint32_t pr = (r * a + 127u) / 255u;
                uint32_t pg = (g * a + 127u) / 255u;
                uint32_t pb = (b * a + 127u) / 255u;
                tex[i].bgra_dib[k] = (a << 24) | (pr << 16) | (pg << 8) | pb;
            }
        }
    }

    HFONT font = CreateFontA(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             ANTIALIASED_QUALITY, FIXED_PITCH | FF_MODERN, "Courier New");
    HGDIOBJ old_font = SelectObject(fb_dc, font);
    SetBkMode(fb_dc, TRANSPARENT);
    SetTextColor(fb_dc, RGB(240, 245, 255));
    HBRUSH bg_brush = CreateSolidBrush(RGB(20, 26, 36));
    BLENDFUNCTION bf_src = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    BLENDFUNCTION bf_ui = { AC_SRC_OVER, 0, 196, 0 };

    double sprite_blit_ms = 0.0, ui_overlay_alpha_ms = 0.0, text_labels_ms = 0.0;
    uint64_t bitblt_calls = 0, alpha_calls = 0, text_calls = 0;

    for (int f = 0; f < SCENE_FRAMES; ++f) {
        RECT full = { 0, 0, FB_W, FB_H };
        FillRect(fb_dc, &full, bg_brush);

        /* Phase 2: Tiled sprite sheet blits (opaque tile + atlas slices) */
        QueryPerformanceCounter(&p0);
        for (int ty = 0; ty < FB_H; ty += 64) {
            for (int tx = 0; tx < FB_W; tx += 64) {
                BitBlt(fb_dc, tx, ty, 64, 64, tex[2].dc, 0, 0, SRCCOPY);
                ++bitblt_calls;
            }
        }
        for (int i = 0; i < 4; ++i) {
            BitBlt(fb_dc, 16 + i * 120 + (f * 3), 80 + (f % 3) * 16, 96, 96, tex[0].dc, (i * 8) & 31, 0, SRCCOPY);
            ++bitblt_calls;
        }
        QueryPerformanceCounter(&p1);
        sprite_blit_ms += qpc_ms(p0, p1, freq);

        /* Phase 3: Alpha-blended UI overlays & emblems */
        QueryPerformanceCounter(&p0);
        for (int i = 0; i < 6; ++i) {
            AlphaBlend(fb_dc, 20 + i * 76, 200 + ((i + f) & 1) * 24, 64, 64, tex[1].dc, 0, 0, 64, 64, bf_src);
            ++alpha_calls;
        }
        AlphaBlend(fb_dc, 16, 12, 256, 64, tex[3].dc, 0, 0, 256, 64, bf_ui);
        AlphaBlend(fb_dc, 240, 320, 256, 64, tex[3].dc, 0, 0, 256, 64, bf_ui);
        alpha_calls += 2;
        QueryPerformanceCounter(&p1);
        ui_overlay_alpha_ms += qpc_ms(p0, p1, freq);

        /* Phase 4: Multi-line asset pack HUD & metadata text labels */
        QueryPerformanceCounter(&p0);
        for (int row = 0; row < 6; ++row) {
            char line[96];
            int ln = snprintf(line, sizeof(line),
                              "ASSET[%d] %dx%d PNG=%uB FRAME=%d/%d OK",
                              row & 3, tex[row & 3].w, tex[row & 3].h,
                              (unsigned)tex[row & 3].png_len, f + 1, SCENE_FRAMES);
            TextOutA(fb_dc, 24, 340 + row * 24, line, ln);
            ++text_calls;
        }
        QueryPerformanceCounter(&p1);
        text_labels_ms += qpc_ms(p0, p1, freq);
    }
    GdiFlush();

    /* Phase 5: Hash concatenated decoded RGBA bytes + final framebuffer */
    QueryPerformanceCounter(&p0);
    uint8_t *concat = (uint8_t *)malloc(rgba_total_bytes);
    if (!concat) return 8;
    size_t off = 0;
    for (int i = 0; i < NUM_TEXTURES; ++i) {
        size_t sz = (size_t)tex[i].w * (size_t)tex[i].h * 4u;
        memcpy(concat + off, tex[i].rgba_out, sz);
        off += sz;
    }
    char asset_sha[65], fb_sha[65];
    ksha256_hex(concat, rgba_total_bytes, asset_sha);
    ksha256_hex(fb_bits, (size_t)FB_W * FB_H * 4u, fb_sha);
    free(concat);
    QueryPerformanceCounter(&p1);
    double hash_verify_ms = qpc_ms(p0, p1, freq);

    QueryPerformanceCounter(&t_end);
    double total_workload_ms = qpc_ms(t_start, t_end, freq);

    printf("REAL_APP_ASSET_RESULT {\"workload\":\"asset_pack_app\",\"mode\":\"%s\",\"fb_w\":%d,\"fb_h\":%d,\"frames\":%d,"
           "\"textures\":%d,\"png_total_bytes\":%zu,\"decoded_rgba_bytes\":%zu,"
           "\"png_decode_ms\":%.4f,\"sprite_blit_ms\":%.4f,\"ui_overlay_alpha_ms\":%.4f,"
           "\"text_labels_ms\":%.4f,\"hash_verify_ms\":%.4f,\"total_workload_ms\":%.4f,"
           "\"bitblt_calls\":%llu,\"alpha_calls\":%llu,\"text_calls\":%llu,\"coarse_calls\":%llu,"
           "\"asset_sha256\":\"%s\",\"final_fb_sha256\":\"%s\"}\n",
           coarse_decode ? "coarse_kad1" : "gdi_default",
           FB_W, FB_H, SCENE_FRAMES, NUM_TEXTURES, png_total_bytes, rgba_total_bytes,
           png_decode_ms, sprite_blit_ms, ui_overlay_alpha_ms,
           text_labels_ms, hash_verify_ms, total_workload_ms,
           (unsigned long long)bitblt_calls, (unsigned long long)alpha_calls,
           (unsigned long long)text_calls, (unsigned long long)coarse_calls, asset_sha, fb_sha);
    fflush(stdout);

    SelectObject(fb_dc, old_font);
    DeleteObject(font);
    DeleteObject(bg_brush);
    for (int i = 0; i < NUM_TEXTURES; ++i) {
        SelectObject(tex[i].dc, tex[i].old_bmp);
        DeleteObject(tex[i].bmp);
        DeleteDC(tex[i].dc);
        free(tex[i].png_bytes);
        free(tex[i].rgba_out);
    }
    SelectObject(fb_dc, old_fb);
    DeleteObject(fb_bmp);
    DeleteDC(fb_dc);
    ReleaseDC(NULL, screen_dc);
    return 0;
}
