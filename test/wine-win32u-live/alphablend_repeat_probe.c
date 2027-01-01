/* SPDX-License-Identifier: MIT
 * Fair, TRACE=0 repeated-iteration real Windows PE AlphaBlend A/B benchmark:
 *   - Runs BOTH 64x64 (small-rect break-even) AND 256x256 (typical HUD/UI surface)
 *     top-down 32-bpp BI_RGB DIB sections with warmup=4 + iters=64 each!
 *   - BLENDFUNCTION = { AC_SRC_OVER(0), 0, SourceConstantAlpha=220, AlphaFormat=0 }
 *     — exact match to C1 #116 @ 4ca3415d's auto-hoisted kwfex_wine_blend_8888!
 *   - Measures guest-side QueryPerformanceCounter & GetTickCount64 around the
 *     EXACT same N=64 calls across ALL arms (including a_stock pure kwemu!).
 *   - Emits final dst SHA-256 per size so CI verifies bit-exact parity on all 7 arms.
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

static HBITMAP create_dib32(HDC dc, int w, int h, uint32_t **bits_out) {
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h; /* top-down */
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    *bits_out = (uint32_t *)bits;
    return bmp;
}

static int run_size(int W, int H, int WARMUP, int ITERS, const char *label) {
    const size_t N = (size_t)W * (size_t)H;
    HDC dst_dc = CreateCompatibleDC(NULL);
    HDC src_dc = CreateCompatibleDC(NULL);
    if (!dst_dc || !src_dc) return 2;

    uint32_t *dpx = NULL, *spx = NULL;
    HBITMAP dst_bmp = create_dib32(dst_dc, W, H, &dpx);
    HBITMAP src_bmp = create_dib32(src_dc, W, H, &spx);
    if (!dst_bmp || !src_bmp || !dpx || !spx) return 3;

    HGDIOBJ old_d = SelectObject(dst_dc, dst_bmp);
    HGDIOBJ old_s = SelectObject(src_dc, src_bmp);

    for (size_t i = 0; i < N; ++i) {
        uint32_t x = (uint32_t)(i % (size_t)W);
        uint32_t y = (uint32_t)(i / (size_t)W);
        dpx[i] = 0xff000000u | (((x * 4u) & 0xffu) << 16) | (((y * 4u) & 0xffu) << 8) | (((x ^ y) * 3u) & 0xffu);
        uint32_t sa = (uint32_t)((x * 3u + y * 5u + 17u) & 0xffu);
        spx[i] = (sa << 24) | (((x * 5u) & 0xffu) << 16) | (((y * 3u) & 0xffu) << 8) | (((x + y) * 2u) & 0xffu);
    }

    BLENDFUNCTION bf;
    bf.BlendOp = AC_SRC_OVER;
    bf.BlendFlags = 0;
    bf.SourceConstantAlpha = 220;
    bf.AlphaFormat = 0;

    const int ROUNDS = 4;
    const int R_ITERS = ITERS / ROUNDS;
    if (ROUNDS * R_ITERS != ITERS) return 1;

    int ok_count = 0;
    for (int i = 0; i < WARMUP; ++i) {
        if (!AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) return 4;
    }

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    double ms_scale = (freq.QuadPart > 0) ? (1000.0 / (double)freq.QuadPart) : 0.0;
    double raw[4];
    double gtc_ms = 0.0;
    for (int r = 0; r < ROUNDS; ++r) {
        GdiFlush();
        ULONGLONG g0 = GetTickCount64();
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < R_ITERS; ++i) {
            if (AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf)) ok_count++;
        }
        GdiFlush();
        QueryPerformanceCounter(&t1);
        ULONGLONG g1 = GetTickCount64();
        raw[r] = (double)(t1.QuadPart - t0.QuadPart) * ms_scale;
        gtc_ms += (double)(g1 - g0);
    }

    double s[4] = { raw[0], raw[1], raw[2], raw[3] };
    for (int i = 0; i < 4; ++i)
        for (int j = i + 1; j < 4; ++j)
            if (s[j] < s[i]) { double tmp = s[i]; s[i] = s[j]; s[j] = tmp; }
    double minv = s[0], maxv = s[3];
    double med = 0.5 * (s[1] + s[2]);
    double iqr = 0.5 * (s[2] + s[3]) - 0.5 * (s[0] + s[1]);
    double qpc_ms = med * (double)ROUNDS;

    sha256_ctx sc;
    sha_init(&sc);
    sha_update(&sc, dpx, N * 4u);
    char hex[65];
    sha_hex(&sc, hex);

    printf("Z2_REPEAT_AB_RESULT {\"case\":\"%s\",\"w\":%d,\"h\":%d,\"warmup\":%d,\"rounds\":%d,\"round_iters\":%d,\"iters\":%d,\"ok_count\":%d,\"qpc_ms\":%.4f,\"qpc_batch_median_ms\":%.4f,\"qpc_batch_min_ms\":%.4f,\"qpc_batch_max_ms\":%.4f,\"qpc_batch_iqr_ms\":%.4f,\"samples\":[%.4f,%.4f,%.4f,%.4f],\"gtc_ms\":%.4f,\"dst_sha256\":\"%s\"}\n",
           label, W, H, WARMUP, ROUNDS, R_ITERS, ITERS, ok_count,
           qpc_ms, med, minv, maxv, iqr,
           raw[0], raw[1], raw[2], raw[3], gtc_ms, hex);
    fflush(stdout);

    SelectObject(dst_dc, old_d);
    SelectObject(src_dc, old_s);
    DeleteObject(dst_bmp);
    DeleteObject(src_bmp);
    DeleteDC(dst_dc);
    DeleteDC(src_dc);
    return (ok_count == ITERS) ? 0 : 5;
}

int main(void) {
    int rc = run_size(64, 64, 4, 64, "repeat_64x64_bi_rgb_sca220_af0");
    if (rc != 0) return rc;
    rc = run_size(256, 256, 4, 64, "repeat_256x256_bi_rgb_sca220_af0");
    if (rc != 0) return rc;
    printf("Z2_ALPHABLEND_REPEAT_PASS cases=2 iters=64\n");
    fflush(stdout);
    return 0;
}
