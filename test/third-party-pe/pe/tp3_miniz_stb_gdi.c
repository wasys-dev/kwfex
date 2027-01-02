/* SPDX-License-Identifier: MIT
 * Workload TP-3: Genuine unmodified upstream miniz 3.1.2 (MIT) +
 * stb_image / stb_image_write / stb_truetype (Public Domain / MIT)
 * real asset pipeline PE:
 *   1. Generates 8 deterministic 64x64 RGBA textures and encodes them to PNG via stbi_write_png_to_func.
 *   2. Packs & DEFLATE-compresses all PNG assets into a single bundle via miniz mz_compress2.
 *   3. Decompresses via miniz mz_uncompress and decodes all PNGs via stbi_load_from_memory.
 *   4. Rasterizes real TrueType glyphs from DejaVuSans.ttf via stb_truetype.
 *   5. Composites 40 frames of decoded PNG sprites + TTF glyph masks via Win32 GDI
 *      BitBlt + AlphaBlend onto a real Win32 DDB (CreateCompatibleBitmap).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "miniz.h"
#include "stb_image.h"
#include "stb_image_write.h"
#include "stb_truetype.h"

#include "sha256_mini.h"

#define FB_W 512
#define FB_H 512
#define TEX_SZ 64
#define NUM_TEX 8
#define DEFAULT_FRAMES 40
#define DEFAULT_FONT_WIN "Z:\\usr\\share\\fonts\\truetype\\dejavu\\DejaVuSans.ttf"

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} mem_buf_t;

static void mem_buf_write(void *ctx, void *data, int size) {
    mem_buf_t *b = (mem_buf_t *)ctx;
    if (!b || size <= 0) return;
    size_t need = b->len + (size_t)size;
    if (need > b->cap) {
        size_t ncap = b->cap ? b->cap * 2u : 4096u;
        while (ncap < need) ncap *= 2u;
        uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
        if (!nd) return;
        b->data = nd;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, data, (size_t)size);
    b->len += (size_t)size;
}

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq) {
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static HDC create_root_32bit_dc(HBITMAP *out_proto) {
    HDC mem = CreateCompatibleDC(NULL);
    if (!mem) return NULL;
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 16;
    bmi.bmiHeader.biHeight = -16;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP proto = CreateDIBSection(mem, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!proto) {
        DeleteDC(mem);
        return NULL;
    }
    SelectObject(mem, proto);
    *out_proto = proto;
    return mem;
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
        printf("TP3_MINIZ_STB_INIT_ONLY=PASS miniz_version=%s\n", MZ_VERSION);
        fflush(stdout);
        return 0;
    }

    /* Stage 1: build 8 real PNG blobs in memory and pack into a miniz DEFLATE bundle */
    mem_buf_t raw_bundle = { NULL, 0, 0 };
    uint8_t *rgba_tmp = (uint8_t *)malloc((size_t)TEX_SZ * TEX_SZ * 4u);
    if (!rgba_tmp) return 2;

    for (int k = 0; k < NUM_TEX; ++k) {
        for (int y = 0; y < TEX_SZ; ++y) {
            for (int x = 0; x < TEX_SZ; ++x) {
                int dx = x - 31, dy = y - 31;
                int d2 = dx * dx + dy * dy;
                uint8_t a = (d2 <= 900) ? (uint8_t)(255 - (d2 * 180) / 900) : 0u;
                uint8_t r = (uint8_t)((x * 3 + k * 29) & 255);
                uint8_t g = (uint8_t)((y * 3 + (7 - k) * 31) & 255);
                uint8_t b = (uint8_t)(((x ^ y) * 4 + k * 19) & 255);
                size_t idx = ((size_t)y * TEX_SZ + (size_t)x) * 4u;
                rgba_tmp[idx + 0] = r;
                rgba_tmp[idx + 1] = g;
                rgba_tmp[idx + 2] = b;
                rgba_tmp[idx + 3] = a;
            }
        }
        mem_buf_t png = { NULL, 0, 0 };
        if (!stbi_write_png_to_func(mem_buf_write, &png, TEX_SZ, TEX_SZ, 4, rgba_tmp, (int)(TEX_SZ * 4)) || !png.data) {
            fprintf(stderr, "stbi_write_png_to_func failed for tex %d\n", k);
            return 3;
        }
        uint32_t sz32 = (uint32_t)png.len;
        mem_buf_write(&raw_bundle, &sz32, 4);
        mem_buf_write(&raw_bundle, png.data, (int)png.len);
        free(png.data);
    }
    free(rgba_tmp);

    mz_ulong comp_cap = mz_compressBound((mz_ulong)raw_bundle.len);
    uint8_t *comp_buf = (uint8_t *)malloc((size_t)comp_cap);
    if (!comp_buf) return 4;
    mz_ulong comp_len = comp_cap;
    int zrc = mz_compress2(comp_buf, &comp_len, raw_bundle.data, (mz_ulong)raw_bundle.len, 6);
    if (zrc != MZ_OK) {
        fprintf(stderr, "mz_compress2 failed: %d\n", zrc);
        return 5;
    }

    size_t ttf_len = 0;
    uint8_t *ttf_data = load_file_bytes(font_path, &ttf_len);
    if (!ttf_data) {
        fprintf(stderr, "failed to load TTF font: %s\n", font_path);
        return 6;
    }

    /* Setup headless 32-bit root DC + real Win32 DDB target */
    HBITMAP proto_bmp = NULL;
    HDC root_dc = create_root_32bit_dc(&proto_bmp);
    HDC ddb_dc = CreateCompatibleDC(root_dc);
    HDC spr_dc = CreateCompatibleDC(root_dc);
    HDC banner_dc = CreateCompatibleDC(root_dc);
    if (!root_dc || !ddb_dc || !spr_dc || !banner_dc) return 7;

    HBITMAP ddb_bmp = CreateCompatibleBitmap(root_dc, FB_W, FB_H);
    uint32_t *spr_bits = NULL;
    HBITMAP spr_dib = create_dib32(root_dc, TEX_SZ * NUM_TEX, TEX_SZ, &spr_bits);
    uint32_t *banner_bits = NULL;
    HBITMAP banner_dib = create_dib32(root_dc, 384, 48, &banner_bits);
    if (!ddb_bmp || !spr_dib || !banner_dib || !spr_bits || !banner_bits) return 8;
    SelectObject(ddb_dc, ddb_bmp);
    SelectObject(spr_dc, spr_dib);
    SelectObject(banner_dc, banner_dib);

    /* Timed real asset pipeline: miniz decompress -> stb_image PNG decode -> stb_truetype raster -> GDI DDB composite */
    double *frame_ms = (double *)calloc((size_t)num_frames, sizeof(double));
    uint32_t *readback = (uint32_t *)calloc((size_t)FB_W * FB_H, sizeof(uint32_t));
    if (!frame_ms || !readback) return 9;

    LARGE_INTEGER freq, t_start, t_end, f0, f1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    uint8_t *decomp = (uint8_t *)malloc(raw_bundle.len);
    if (!decomp) return 10;
    mz_ulong decomp_len = (mz_ulong)raw_bundle.len;
    if (mz_uncompress(decomp, &decomp_len, comp_buf, comp_len) != MZ_OK || decomp_len != (mz_ulong)raw_bundle.len) {
        fprintf(stderr, "mz_uncompress failed\n");
        return 11;
    }

    size_t off = 0;
    for (int k = 0; k < NUM_TEX; ++k) {
        uint32_t sz32 = 0;
        memcpy(&sz32, decomp + off, 4);
        off += 4;
        int iw = 0, ih = 0, ic = 0;
        uint8_t *decoded = stbi_load_from_memory(decomp + off, (int)sz32, &iw, &ih, &ic, 4);
        off += sz32;
        if (!decoded || iw != TEX_SZ || ih != TEX_SZ) {
            fprintf(stderr, "stbi_load_from_memory failed for tex %d\n", k);
            return 12;
        }
        uint32_t tmp_row[TEX_SZ];
        for (int y = 0; y < TEX_SZ; ++y) {
            rgba_to_premul_bgra(decoded + (size_t)y * TEX_SZ * 4u, tmp_row, TEX_SZ);
            memcpy(spr_bits + (size_t)y * (TEX_SZ * NUM_TEX) + (size_t)k * TEX_SZ, tmp_row, TEX_SZ * 4u);
        }
        stbi_image_free(decoded);
    }

    /* Rasterize real TTF headline banner via stb_truetype */
    stbtt_fontinfo font_info;
    if (!stbtt_InitFont(&font_info, ttf_data, stbtt_GetFontOffsetForIndex(ttf_data, 0))) {
        fprintf(stderr, "stbtt_InitFont failed\n");
        return 13;
    }
    memset(banner_bits, 0, 384u * 48u * 4u);
    float scale = stbtt_ScaleForPixelHeight(&font_info, 28.0f);
    int ascent = 0, descent = 0, line_gap = 0;
    stbtt_GetFontVMetrics(&font_info, &ascent, &descent, &line_gap);
    int baseline = (int)((float)ascent * scale) + 8;
    const char *msg = "miniz + stb PNG/TTF -> DDB";
    int pen_x = 12;
    for (const char *c = msg; *c; ++c) {
        int adv = 0, lsb = 0;
        stbtt_GetCodepointHMetrics(&font_info, *c, &adv, &lsb);
        int x0 = 0, y0 = 0, x1 = 0, y1 = 0;
        stbtt_GetCodepointBitmapBox(&font_info, *c, scale, scale, &x0, &y0, &x1, &y1);
        int gw = x1 - x0, gh = y1 - y0;
        if (gw > 0 && gh > 0) {
            unsigned char *gbm = stbtt_GetCodepointBitmap(&font_info, 0, scale, *c, &gw, &gh, 0, 0);
            if (gbm) {
                for (int gy = 0; gy < gh; ++gy) {
                    int dy = baseline + y0 + gy;
                    if (dy < 0 || dy >= 48) continue;
                    for (int gx = 0; gx < gw; ++gx) {
                        int dx = pen_x + x0 + gx;
                        if (dx < 0 || dx >= 384) continue;
                        uint32_t a = gbm[gy * gw + gx];
                        if (a) {
                            uint32_t r = (240u * a) / 255u;
                            uint32_t g = (245u * a) / 255u;
                            uint32_t b = (255u * a) / 255u;
                            banner_bits[dy * 384 + dx] = (a << 24) | (r << 16) | (g << 8) | b;
                        }
                    }
                }
                stbtt_FreeBitmap(gbm, NULL);
            }
        }
        pen_x += (int)((float)adv * scale);
    }

    BLENDFUNCTION bf;
    bf.BlendOp = AC_SRC_OVER;
    bf.BlendFlags = 0;
    bf.SourceConstantAlpha = 255;
    bf.AlphaFormat = AC_SRC_ALPHA;
    HBRUSH bg_brush = CreateSolidBrush(RGB(22, 30, 46));
    RECT full_rc = { 0, 0, FB_W, FB_H };

    for (int frame = 0; frame < num_frames; ++frame) {
        QueryPerformanceCounter(&f0);

        FillRect(ddb_dc, &full_rc, bg_brush);
        for (int i = 0; i < 32; ++i) {
            int k = (i + frame) & (NUM_TEX - 1);
            int dx = ((i * 53 + frame * 7) % (FB_W - TEX_SZ));
            int dy = ((i * 37 + frame * 5) % (FB_H - 64 - TEX_SZ)) + 56;
            AlphaBlend(ddb_dc, dx, dy, TEX_SZ, TEX_SZ, spr_dc, k * TEX_SZ, 0, TEX_SZ, TEX_SZ, bf);
        }
        AlphaBlend(ddb_dc, 16, 4, 384, 48, banner_dc, 0, 0, 384, 48, bf);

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
        return 14;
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

    printf("TP_PE_RESULT {\"workload\":\"tp3_miniz_stb_gdi\",\"class\":\"third_party_upstream_pe\","
           "\"upstream\":\"miniz %s (MIT) + stb_image/stb_truetype (PD/MIT)\",\"frames\":%d,"
           "\"bundle_raw_bytes\":%lu,\"bundle_comp_bytes\":%lu,"
           "\"fb_w\":%d,\"fb_h\":%d,\"target\":\"ddb\","
           "\"total_workload_ms\":%.3f,\"fps\":%.2f,\"p50_frame_ms\":%.3f,\"p95_frame_ms\":%.3f,"
           "\"final_fb_sha256\":\"%s\"}\n",
           MZ_VERSION, num_frames, (unsigned long)raw_bundle.len, (unsigned long)comp_len,
           FB_W, FB_H, total_ms, fps, p50, p95, fb_sha);
    fflush(stdout);

    DeleteObject(bg_brush);
    free(decomp);
    free(readback);
    free(frame_ms);
    free(ttf_data);
    free(comp_buf);
    free(raw_bundle.data);
    DeleteObject(banner_dib);
    DeleteObject(spr_dib);
    DeleteObject(ddb_bmp);
    DeleteObject(proto_bmp);
    DeleteDC(banner_dc);
    DeleteDC(spr_dc);
    DeleteDC(ddb_dc);
    DeleteDC(root_dc);
    return 0;
}
