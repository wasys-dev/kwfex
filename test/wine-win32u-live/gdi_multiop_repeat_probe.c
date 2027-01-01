/* SPDX-License-Identifier: MIT
 * Staged fair TRACE=0 multi-op real Windows PE GDI benchmark & parity probe:
 *   - Exercises Wine 11.0 dibdrv hot ops across 64x64 and 256x256 (warmup=4, iters=64):
 *       1. AlphaBlend BI_RGB (blend_8888, sca=220, af=0)
 *       2. AlphaBlend BI_BITFIELDS 32-bpp BGRX8888 (blend_32, sca=220, af=0)
 *       3. PatBlt PATCOPY solid brush (solid_32)
 *       4. BitBlt SRCCOPY disjoint DIBs (copy_rect_32)
 *       5. BitBlt SRCCOPY self-overlapping scroll (+4,+4 AND -4,-4 memmove check)
 *       6. BitBlt SRCINVERT XOR (rop_xor_32)
 *       7. StretchBlt SRCCOPY COLORONCOLOR 2x upscale (32x32->64x64, 128x128->256x256)
 *       8. GradientFill GRADIENT_FILL_RECT_H (gradient_fill_h_32)
 *       9. GradientFill GRADIENT_FILL_RECT_V (gradient_fill_v_32)
 *      10. AlphaBlend BI_RGB src -> 16-bpp RGB565 dst (blend_565, sca=220, af=0)
 *      11. AlphaBlend BI_RGB src -> 16-bpp RGB555 dst (blend_555, sca=220, af=0)
 *   - Measures guest-side QueryPerformanceCounter & GetTickCount64 per op & size.
 *   - Emits bit-exact dst SHA-256 per (op, size) for cross-arm parity gates.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t idx; } sha256_ctx;
static const uint32_t K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
static uint32_t ror(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }
static void sha_block(sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=c->h[0],b=c->h[1],d0=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ror(e,6)^ror(e,11)^ror(e,25);
        uint32_t ch = (e&f)^((~e)&g);
        uint32_t t1 = h+S1+ch+K[i]+w[i];
        uint32_t S0 = ror(a,2)^ror(a,13)^ror(a,22);
        uint32_t maj = (a&b)^(a&d0)^(b&d0);
        uint32_t t2 = S0+maj;
        h=g; g=f; f=e; e=d+t1; d=d0; d0=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=d0; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
static void sha_init(sha256_ctx *c) {
    c->h[0]=0x6a09e667u; c->h[1]=0xbb67ae85u; c->h[2]=0x3c6ef372u; c->h[3]=0xa54ff53au;
    c->h[4]=0x510e527fu; c->h[5]=0x9b05688cu; c->h[6]=0x1f83d9abu; c->h[7]=0x5be0cd19u;
    c->len=0; c->idx=0;
}
static void sha_update(sha256_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    c->len += (uint64_t)n * 8u;
    while (n--) {
        c->buf[c->idx++] = *p++;
        if (c->idx == 64) { sha_block(c, c->buf); c->idx = 0; }
    }
}
static void sha_hex(sha256_ctx *c, char out[65]) {
    uint64_t bits = c->len;
    uint8_t pad = 0x80;
    sha_update(c, &pad, 1);
    pad = 0;
    while (c->idx != 56) sha_update(c, &pad, 1);
    uint8_t lb[8];
    for (int i = 0; i < 8; ++i) lb[i] = (uint8_t)(bits >> (56 - i*8));
    sha_update(c, lb, 8);
    for (int i = 0; i < 8; ++i) sprintf(out + i*8, "%08x", c->h[i]);
    out[64] = '\0';
}

typedef struct {
    BITMAPINFOHEADER bmiHeader;
    DWORD bmiColors[3];
} BITMAPINFO_BF32;

static HBITMAP create_dib32(HDC dc, int w, int h, int bitfields, uint32_t **bits_out) {
    BITMAPINFO_BF32 bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h; /* top-down */
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = bitfields ? BI_BITFIELDS : BI_RGB;
    if (bitfields) {
        /* BGRX masks so Wine 11.0 actually selects funcs_32 (op=2, blend_32)
         * instead of normalizing standard RGB888 masks to funcs_8888! */
        bmi.bmiColors[0] = 0x000000ffu;
        bmi.bmiColors[1] = 0x0000ff00u;
        bmi.bmiColors[2] = 0x00ff0000u;
    }
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, (BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    *bits_out = (uint32_t *)bits;
    return bmp;
}

static HBITMAP create_dib16(HDC dc, int w, int h, int is565, uint16_t **bits_out) {
    BITMAPINFO_BF32 bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h; /* top-down */
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 16;
    bmi.bmiHeader.biCompression = is565 ? BI_BITFIELDS : BI_RGB;
    if (is565) {
        bmi.bmiColors[0] = 0x0000f800u;
        bmi.bmiColors[1] = 0x000007e0u;
        bmi.bmiColors[2] = 0x0000001fu;
    }
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, (BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    *bits_out = (uint16_t *)bits;
    return bmp;
}

static HBITMAP create_dib24(HDC dc, int w, int h, uint8_t **bits_out) {
    BITMAPINFOHEADER bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.biSize = sizeof(BITMAPINFOHEADER);
    bmi.biWidth = w;
    bmi.biHeight = -h; /* top-down */
    bmi.biPlanes = 1;
    bmi.biBitCount = 24;
    bmi.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, (BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    *bits_out = (uint8_t *)bits;
    return bmp;
}

static void seed_patterns(uint32_t *dpx, uint32_t *spx, int W, int H) {
    const size_t N = (size_t)W * (size_t)H;
    for (size_t i = 0; i < N; ++i) {
        uint32_t x = (uint32_t)(i % (size_t)W);
        uint32_t y = (uint32_t)(i / (size_t)W);
        dpx[i] = 0xff000000u | (((x * 4u) & 0xffu) << 16) | (((y * 4u) & 0xffu) << 8) | (((x ^ y) * 3u) & 0xffu);
        uint32_t sa = (uint32_t)((x * 3u + y * 5u + 17u) & 0xffu);
        spx[i] = (sa << 24) | (((x * 5u) & 0xffu) << 16) | (((y * 3u) & 0xffu) << 8) | (((x + y) * 2u) & 0xffu);
    }
}

static void emit_result_bytes(const char *op, int W, int H, int warmup, int iters, int ok, double qpc_ms, double gtc_ms, const void *dpx, size_t nbytes) {
    sha256_ctx sc;
    sha_init(&sc);
    sha_update(&sc, dpx, nbytes);
    char hex[65];
    sha_hex(&sc, hex);
    printf("Z2_MULTIOP_RESULT {\"op\":\"%s\",\"w\":%d,\"h\":%d,\"warmup\":%d,\"iters\":%d,\"ok_count\":%d,\"qpc_ms\":%.4f,\"gtc_ms\":%.4f,\"dst_sha256\":\"%s\"}\n",
           op, W, H, warmup, iters, ok, qpc_ms, gtc_ms, hex);
    fflush(stdout);
}

static void emit_result(const char *op, int W, int H, int warmup, int iters, int ok, double qpc_ms, double gtc_ms, const uint32_t *dpx) {
    emit_result_bytes(op, W, H, warmup, iters, ok, qpc_ms, gtc_ms, dpx, (size_t)W * (size_t)H * 4u);
}

static int run_size(int W, int H, int WARMUP, int ITERS) {
    HDC dst_dc = CreateCompatibleDC(NULL);
    HDC src_dc = CreateCompatibleDC(NULL);
    HDC bf_dst_dc = CreateCompatibleDC(NULL);
    HDC bf_src_dc = CreateCompatibleDC(NULL);
    HDC half_dc = CreateCompatibleDC(NULL);
    if (!dst_dc || !src_dc || !bf_dst_dc || !bf_src_dc || !half_dc) return 2;

    uint32_t *dpx = NULL, *spx = NULL, *bdpx = NULL, *bspx = NULL, *hpx = NULL;
    HBITMAP dst_bmp = create_dib32(dst_dc, W, H, 0, &dpx);
    HBITMAP src_bmp = create_dib32(src_dc, W, H, 0, &spx);
    HBITMAP bf_dst_bmp = create_dib32(bf_dst_dc, W, H, 1, &bdpx);
    HBITMAP bf_src_bmp = create_dib32(bf_src_dc, W, H, 1, &bspx);
    HBITMAP half_bmp = create_dib32(half_dc, W / 2, H / 2, 0, &hpx);
    if (!dst_bmp || !src_bmp || !bf_dst_bmp || !bf_src_bmp || !half_bmp) return 3;

    HGDIOBJ od = SelectObject(dst_dc, dst_bmp);
    HGDIOBJ os = SelectObject(src_dc, src_bmp);
    HGDIOBJ obd = SelectObject(bf_dst_dc, bf_dst_bmp);
    HGDIOBJ obs = SelectObject(bf_src_dc, bf_src_bmp);
    HGDIOBJ oh = SelectObject(half_dc, half_bmp);
    HBRUSH brush = CreateSolidBrush(RGB(0x40, 0x80, 0xc0));
    HGDIOBJ ob = SelectObject(dst_dc, brush);

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    double ms_scale = (freq.QuadPart > 0) ? (1000.0 / (double)freq.QuadPart) : 0.0;
    ULONGLONG g0, g1;
    int ok;

    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 220, 0 };

    /* 1. AlphaBlend BI_RGB (blend_8888) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) return 10;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("blend_8888", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 11;

    /* 2. AlphaBlend BI_RGB src -> BI_BITFIELDS 32-bpp BGRX dst (blend_32).
     * Note: Wine 11.0 dibdrv_BlendImage rejects BI_BITFIELDS src masks != 0xff0000/0x00ff00/0x0000ff
     * and converts via BitBlt/copy_rect_32 on every call; using BI_RGB src_dc -> BGRX bf_dst_dc
     * hits funcs_32 (op=2) directly with zero hidden copy_rect_32 format conversions! */
    seed_patterns(bdpx, bspx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(bf_dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) return 12;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (AlphaBlend(bf_dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("blend_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), bdpx);
    if (ok != ITERS) return 13;

    /* 3. PatBlt PATCOPY solid fill (solid_32) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!PatBlt(dst_dc, 0, 0, W, H, PATCOPY)) return 14;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (PatBlt(dst_dc, 0, 0, W, H, PATCOPY)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("solid_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 15;

    /* 4. BitBlt SRCCOPY disjoint (copy_rect_32) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCCOPY)) return 16;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCCOPY)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("copy_rect_32_disjoint", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 17;

    /* 5. BitBlt SRCCOPY self-overlapping scroll (+4,+4 down-right AND -4,-4 up-left) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) {
        if (!BitBlt(dst_dc, 4, 4, W - 4, H - 4, dst_dc, 0, 0, SRCCOPY)) return 18;
        if (!BitBlt(dst_dc, 0, 0, W - 4, H - 4, dst_dc, 4, 4, SRCCOPY)) return 18;
    }
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) {
        int a = BitBlt(dst_dc, 4, 4, W - 4, H - 4, dst_dc, 0, 0, SRCCOPY);
        int b = BitBlt(dst_dc, 0, 0, W - 4, H - 4, dst_dc, 4, 4, SRCCOPY);
        if (a && b) ok++;
    }
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("copy_rect_32_overlap", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 19;

    /* 6. BitBlt SRCINVERT XOR (rop_xor_32) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCINVERT)) return 20;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCINVERT)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("rop_xor_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 21;

    /* 7. StretchBlt 2x upscale (stretch_up_32) */
    seed_patterns(dpx, spx, W, H);
    for (int y = 0; y < H / 2; ++y)
        for (int x = 0; x < W / 2; ++x)
            hpx[(size_t)y * (size_t)(W / 2) + (size_t)x] = spx[(size_t)(y * 2) * (size_t)W + (size_t)(x * 2)];
    SetStretchBltMode(dst_dc, COLORONCOLOR);
    for (int i = 0; i < WARMUP; ++i) if (!StretchBlt(dst_dc, 0, 0, W, H, half_dc, 0, 0, W / 2, H / 2, SRCCOPY)) return 22;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (StretchBlt(dst_dc, 0, 0, W, H, half_dc, 0, 0, W / 2, H / 2, SRCCOPY)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("stretch_up_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 23;

    /* 8. GradientFill GRADIENT_FILL_RECT_H (gradient_fill_h_32) */
    TRIVERTEX gv[2] = {
        { 0, 0, 0x1000, 0x2000, 0x3000, 0x0000 },
        { W, H, 0xe000, 0xd000, 0xc000, 0x0000 },
    };
    GRADIENT_RECT g_rect = { 0, 1 };
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!GradientFill(dst_dc, gv, 2, &g_rect, 1, GRADIENT_FILL_RECT_H)) return 24;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (GradientFill(dst_dc, gv, 2, &g_rect, 1, GRADIENT_FILL_RECT_H)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("gradient_fill_h_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 25;

    /* 9. GradientFill GRADIENT_FILL_RECT_V (gradient_fill_v_32) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!GradientFill(dst_dc, gv, 2, &g_rect, 1, GRADIENT_FILL_RECT_V)) return 26;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (GradientFill(dst_dc, gv, 2, &g_rect, 1, GRADIENT_FILL_RECT_V)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("gradient_fill_v_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 27;

    /* 10. AlphaBlend BI_RGB src -> 16-bpp RGB565 dst (blend_565) */
    HDC d565_dc = CreateCompatibleDC(NULL);
    HDC d555_dc = CreateCompatibleDC(NULL);
    uint16_t *p565 = NULL, *p555 = NULL;
    HBITMAP b565 = d565_dc ? create_dib16(d565_dc, W, H, 1, &p565) : NULL;
    HBITMAP b555 = d555_dc ? create_dib16(d555_dc, W, H, 0, &p555) : NULL;
    if (!d565_dc || !d555_dc || !b565 || !b555) return 28;
    HGDIOBJ o565 = SelectObject(d565_dc, b565);
    HGDIOBJ o555 = SelectObject(d555_dc, b555);
    for (size_t i = 0; i < (size_t)W * (size_t)H; ++i) p565[i] = (uint16_t)(0x3184u ^ (uint16_t)(i * 17u));
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(d565_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) return 29;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (AlphaBlend(d565_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result_bytes("blend_565", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), p565, (size_t)W * (size_t)H * 2u);
    if (ok != ITERS) return 30;

    /* 11. AlphaBlend BI_RGB src -> 16-bpp RGB555 dst (blend_555) */
    for (size_t i = 0; i < (size_t)W * (size_t)H; ++i) p555[i] = (uint16_t)(0x18c3u ^ (uint16_t)(i * 23u));
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(d555_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) return 31;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (AlphaBlend(d555_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result_bytes("blend_555", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), p555, (size_t)W * (size_t)H * 2u);
    if (ok != ITERS) return 32;

    /* 12. Scaled AlphaBlend BI_RGB 2x upscale (blend_stretch_8888: 32x32->64x64, 128x128->256x256) */
    seed_patterns(dpx, spx, W, H);
    for (int y = 0; y < H / 2; ++y)
        for (int x = 0; x < W / 2; ++x)
            hpx[(size_t)y * (size_t)(W / 2) + (size_t)x] = spx[(size_t)(y * 2) * (size_t)W + (size_t)(x * 2)];
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(dst_dc, 0, 0, W, H, half_dc, 0, 0, W / 2, H / 2, bf)) return 33;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (AlphaBlend(dst_dc, 0, 0, W, H, half_dc, 0, 0, W / 2, H / 2, bf)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("blend_stretch_8888", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 34;

    /* 13. GdiTransparentBlt 32-bpp color-keyed blit (transparent_blt_32).
     * Use XRGB8888 (byte 3 = 0x00) to match Wine NtGdiTransparentBlt SRCAND bk_color=0x00ffffff
     * and raw-pixel color-key comparison against RGB(0xff, 0x00, 0xff) -> 0x00ff00ff. */
    for (size_t i = 0; i < (size_t)W * (size_t)H; ++i) {
        uint32_t x = (uint32_t)(i % (size_t)W);
        uint32_t y = (uint32_t)(i / (size_t)W);
        dpx[i] = (((x * 4u) & 0xffu) << 16) | (((y * 4u) & 0xffu) << 8) | (((x ^ y) * 3u) & 0xffu);
        if (((x + y * 3u) % 3u) == 0u) spx[i] = 0x00ff00ffu;
        else spx[i] = (((x * 5u) & 0xffu) << 16) | (((y * 3u) & 0xffu) << 8) | (((x + y) * 2u) & 0xffu);
    }
    const UINT cr_key = RGB(0xff, 0x00, 0xff);
    for (int i = 0; i < WARMUP; ++i) if (!GdiTransparentBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, cr_key)) return 35;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (GdiTransparentBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, cr_key)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("transparent_blt_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 36;

    /* 14. GradientFill GRADIENT_FILL_TRIANGLE (gradient_triangle_32 -> batch_v2 op 28) */
    TRIVERTEX gt[3] = {
        { 0, 0, 0x1000, 0x2000, 0x3000, 0x0000 },
        { W, 0, 0x9000, 0x6000, 0x3000, 0x0000 },
        { 0, H, 0x1000, 0xe000, 0xb000, 0x0000 },
    };
    GRADIENT_TRIANGLE g_tri = { 0, 1, 2 };
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!GradientFill(dst_dc, gt, 3, &g_tri, 1, GRADIENT_FILL_TRIANGLE)) return 37;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (GradientFill(dst_dc, gt, 3, &g_tri, 1, GRADIENT_FILL_TRIANGLE)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("gradient_triangle_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 38;

    /* 15. PatBlt DSTINVERT (patblt_invert_32 -> batch_v2 op 40 mode=0 v128.xor) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!PatBlt(dst_dc, 0, 0, W, H, DSTINVERT)) return 39;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (PatBlt(dst_dc, 0, 0, W, H, DSTINVERT)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("patblt_invert_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 40;

    /* 16. Scaled GdiTransparentBlt 32-bpp 2x upscale (transparent_stretch_32 -> batch_v2 op 27) */
    for (size_t i = 0; i < (size_t)W * (size_t)H; ++i) {
        uint32_t x = (uint32_t)(i % (size_t)W);
        uint32_t y = (uint32_t)(i / (size_t)W);
        dpx[i] = (((x * 4u) & 0xffu) << 16) | (((y * 4u) & 0xffu) << 8) | (((x ^ y) * 3u) & 0xffu);
    }
    for (int y = 0; y < H / 2; ++y) {
        for (int x = 0; x < W / 2; ++x) {
            if (((x + y * 3) % 3) == 0) hpx[(size_t)y * (size_t)(W / 2) + (size_t)x] = 0x00ff00ffu;
            else hpx[(size_t)y * (size_t)(W / 2) + (size_t)x] = (((uint32_t)x * 5u & 0xffu) << 16) | (((uint32_t)y * 3u & 0xffu) << 8) | (((uint32_t)(x + y) * 2u) & 0xffu);
        }
    }
    for (int i = 0; i < WARMUP; ++i) if (!GdiTransparentBlt(dst_dc, 0, 0, W, H, half_dc, 0, 0, W / 2, H / 2, cr_key)) return 41;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (GdiTransparentBlt(dst_dc, 0, 0, W, H, half_dc, 0, 0, W / 2, H / 2, cr_key)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("transparent_stretch_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 42;

    /* 17. AlphaBlend 32bpp BI_RGB src -> 24bpp BI_RGB dst (blend_24 -> batch_v2 op 31) */
    HDC d24_dc = CreateCompatibleDC(NULL);
    uint8_t *p24 = NULL;
    HBITMAP b24 = d24_dc ? create_dib24(d24_dc, W, H, &p24) : NULL;
    if (!d24_dc || !b24) return 43;
    HGDIOBJ o24 = SelectObject(d24_dc, b24);
    seed_patterns(dpx, spx, W, H);
    const size_t n24 = (size_t)W * (size_t)H * 3u;
    for (size_t i = 0; i < n24; ++i) p24[i] = (uint8_t)((i * 13u + 7u) & 0xffu);
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(d24_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) return 44;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (AlphaBlend(d24_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result_bytes("blend_24", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), p24, n24);
    if (ok != ITERS) return 45;

    /* 18. Scaled AlphaBlend BI_RGB src -> BI_BITFIELDS 32-bpp BGRX dst (blend_stretch_32) */
    seed_patterns(bdpx, bspx, W, H);
    for (int y = 0; y < H / 2; ++y)
        for (int x = 0; x < W / 2; ++x)
            hpx[(size_t)y * (size_t)(W / 2) + (size_t)x] = spx[(size_t)(y * 2) * (size_t)W + (size_t)(x * 2)];
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(bf_dst_dc, 0, 0, W, H, half_dc, 0, 0, W / 2, H / 2, bf)) return 46;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (AlphaBlend(bf_dst_dc, 0, 0, W, H, half_dc, 0, 0, W / 2, H / 2, bf)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("blend_stretch_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), bdpx);
    if (ok != ITERS) return 47;

    /* 19. PatBlt PATINVERT (patblt_patinvert_32 -> batch_v2 op 40 mode=1 v128.xor) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!PatBlt(dst_dc, 0, 0, W, H, PATINVERT)) return 48;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (PatBlt(dst_dc, 0, 0, W, H, PATINVERT)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("patblt_patinvert_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 49;

    /* 20. BitBlt SRCAND (rop_and_32 -> kwfex_z3e_rop_and_32) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCAND)) return 50;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCAND)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("rop_and_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 51;

    /* 21. BitBlt SRCPAINT (rop_or_32 -> kwfex_z3e_rop_or_32) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCPAINT)) return 52;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCPAINT)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("rop_or_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 53;

    /* 22. PatBlt BLACKNESS (patblt_blackness_32 -> batch_v2 op 40 mode=2 memory.fill 0x00) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!PatBlt(dst_dc, 0, 0, W, H, BLACKNESS)) return 54;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (PatBlt(dst_dc, 0, 0, W, H, BLACKNESS)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("patblt_blackness_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 55;

    /* 23. PatBlt WHITENESS (patblt_whiteness_32 -> batch_v2 op 40 mode=3 memory.fill 0xff) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!PatBlt(dst_dc, 0, 0, W, H, WHITENESS)) return 56;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (PatBlt(dst_dc, 0, 0, W, H, WHITENESS)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result("patblt_whiteness_32", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), dpx);
    if (ok != ITERS) return 57;

    /* 24. PatBlt PATCOPY 16-bpp RGB565 (solid_16 -> kwfex_z3e_solid_16) */
    HGDIOBJ ob565 = SelectObject(d565_dc, brush);
    for (size_t i = 0; i < (size_t)W * (size_t)H; ++i) p565[i] = (uint16_t)(0x1234u ^ (uint16_t)(i * 11u));
    for (int i = 0; i < WARMUP; ++i) if (!PatBlt(d565_dc, 0, 0, W, H, PATCOPY)) return 58;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (PatBlt(d565_dc, 0, 0, W, H, PATCOPY)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result_bytes("solid_16_565", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), p565, (size_t)W * (size_t)H * 2u);
    if (ok != ITERS) return 59;
    SelectObject(d565_dc, ob565);

    /* 25. BitBlt SRCCOPY 24-bpp disjoint (copy_rect_24 -> kwfex_z3e_copy_rect_24) */
    HDC s24_dc = CreateCompatibleDC(NULL);
    uint8_t *sp24 = NULL;
    HBITMAP sb24 = s24_dc ? create_dib24(s24_dc, W, H, &sp24) : NULL;
    if (!s24_dc || !sb24) return 60;
    HGDIOBJ os24 = SelectObject(s24_dc, sb24);
    for (size_t i = 0; i < n24; ++i) { p24[i] = (uint8_t)(i & 0xffu); sp24[i] = (uint8_t)((i * 7u + 31u) & 0xffu); }
    for (int i = 0; i < WARMUP; ++i) if (!BitBlt(d24_dc, 0, 0, W, H, s24_dc, 0, 0, SRCCOPY)) return 61;
    GdiFlush(); ok = 0; g0 = GetTickCount64(); QueryPerformanceCounter(&t0);
    for (int i = 0; i < ITERS; ++i) if (BitBlt(d24_dc, 0, 0, W, H, s24_dc, 0, 0, SRCCOPY)) ok++;
    GdiFlush(); QueryPerformanceCounter(&t1); g1 = GetTickCount64();
    emit_result_bytes("copy_rect_24_disjoint", W, H, WARMUP, ITERS, ok, (double)(t1.QuadPart - t0.QuadPart) * ms_scale, (double)(g1 - g0), p24, n24);
    if (ok != ITERS) return 62;
    SelectObject(s24_dc, os24);
    DeleteObject(sb24);
    DeleteDC(s24_dc);

    SelectObject(d24_dc, o24);
    DeleteObject(b24);
    DeleteDC(d24_dc);

    SelectObject(d565_dc, o565); SelectObject(d555_dc, o555);
    DeleteObject(b565); DeleteObject(b555);
    DeleteDC(d565_dc); DeleteDC(d555_dc);

    SelectObject(dst_dc, ob);
    DeleteObject(brush);
    SelectObject(dst_dc, od); SelectObject(src_dc, os);
    SelectObject(bf_dst_dc, obd); SelectObject(bf_src_dc, obs);
    SelectObject(half_dc, oh);
    DeleteObject(dst_bmp); DeleteObject(src_bmp);
    DeleteObject(bf_dst_bmp); DeleteObject(bf_src_bmp);
    DeleteObject(half_bmp);
    DeleteDC(dst_dc); DeleteDC(src_dc);
    DeleteDC(bf_dst_dc); DeleteDC(bf_src_dc);
    DeleteDC(half_dc);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--init-only") == 0) {
        /* Warm Wine GDI / explorer desktop startup inside persistent wineserver
         * so startup StretchBlt/copy_rect calls are attributed strictly to
         * startupPerOp, never mixed into probePerOp (GDI-ATTRIBUTION-0101-0030). */
        HDC screen = GetDC(NULL);
        HDC mem = CreateCompatibleDC(NULL);
        if (mem) DeleteDC(mem);
        if (screen) ReleaseDC(NULL, screen);
        GdiFlush();
        Sleep(500);
        printf("Z2_MULTIOP_INIT_ONLY=PASS\n");
        fflush(stdout);
        return 0;
    }
    int rc = run_size(64, 64, 4, 64);
    if (rc != 0) return rc;
    rc = run_size(256, 256, 4, 64);
    if (rc != 0) return rc;
    printf("Z2_MULTIOP_PROBE_PASS cases=50 iters=64\n");
    fflush(stdout);
    return 0;
}
