/* SPDX-License-Identifier: MIT
 * Real unchanged Windows x86-64 PE workload exercising GDI AlphaBlend
 * (msimg32.dll -> GdiAlphaBlend -> win32u.so blend_rect) on 32-bit DIB sections.
 * Tests BOTH top-down (negative biHeight, positive stride) and bottom-up
 * (positive biHeight, negative stride), BI_RGB + BI_BITFIELDS (8888 + BGRX),
 * AC_SRC_ALPHA + constant alpha, guard/padding bands, and overlapping aliasing.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; uint32_t bpos; } sha256_ctx;
static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static uint32_t ror(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
static void sha_block(sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64], a,b,cc,d,e,f,g,h;
    for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=c->h[0]; b=c->h[1]; cc=c->h[2]; d=c->h[3]; e=c->h[4]; f=c->h[5]; g=c->h[6]; h=c->h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ror(e,6)^ror(e,11)^ror(e,25);
        uint32_t ch = (e&f)^((~e)&g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = ror(a,2)^ror(a,13)^ror(a,22);
        uint32_t maj = (a&b)^(a&cc)^(b&cc);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
static void sha_init(sha256_ctx *c) {
    c->h[0]=0x6a09e667; c->h[1]=0xbb67ae85; c->h[2]=0x3c6ef372; c->h[3]=0xa54ff53a;
    c->h[4]=0x510e527f; c->h[5]=0x9b05688c; c->h[6]=0x1f83d9ab; c->h[7]=0x5be0cd19;
    c->len=0; c->bpos=0;
}
static void sha_update(sha256_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    c->len += n * 8;
    while (n--) {
        c->buf[c->bpos++] = *p++;
        if (c->bpos == 64) { sha_block(c, c->buf); c->bpos = 0; }
    }
}
static void sha_hex(sha256_ctx *c, char out[65]) {
    uint8_t pad = 0x80, zero = 0;
    uint64_t bits = c->len;
    sha_update(c, &pad, 1);
    while (c->bpos != 56) sha_update(c, &zero, 1);
    uint8_t lb[8];
    for (int i = 0; i < 8; ++i) lb[i] = (uint8_t)(bits >> (56 - i * 8));
    c->len -= 8; /* unused after block */
    for (int i = 0; i < 8; ++i) c->buf[c->bpos++] = lb[i];
    sha_block(c, c->buf);
    for (int i = 0; i < 8; ++i) snprintf(out + i * 8, 9, "%08x", c->h[i]);
    out[64] = '\0';
}

static uint32_t rng_next(uint32_t *s) {
    uint32_t x = *s;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    *s = x;
    return x;
}

typedef struct {
    BITMAPINFOHEADER bmiHeader;
    DWORD bmiColors[3];
} bmi_bf;

static HBITMAP make_dib(HDC hdc, int w, int h, int top_down, int use_bitfields,
                        DWORD rm, DWORD gm, DWORD bm, void **bits) {
    bmi_bf bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = top_down ? -h : h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = use_bitfields ? BI_BITFIELDS : BI_RGB;
    bi.bmiColors[0] = rm;
    bi.bmiColors[1] = gm;
    bi.bmiColors[2] = bm;
    return CreateDIBSection(hdc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, bits, NULL, 0);
}

static int run_case(const char *name, int w, int h, int top_down, int use_bf,
                    DWORD rm, DWORD gm, DWORD bm, BYTE sca, BYTE af, int overlap) {
    HDC dst_dc = CreateCompatibleDC(NULL);
    HDC src_dc = overlap ? dst_dc : CreateCompatibleDC(NULL);
    void *dst_bits = NULL, *src_bits = NULL;
    HBITMAP dst_bmp = make_dib(dst_dc, w, h, top_down, use_bf, rm, gm, bm, &dst_bits);
    HBITMAP src_bmp = overlap ? NULL : make_dib(src_dc, w, h, top_down, use_bf, rm, gm, bm, &src_bits);
    if (!dst_bmp || (!overlap && !src_bmp) || !dst_bits || (!overlap && !src_bits)) {
        printf("Z2_ALPHABLEND_FAIL case=%s reason=CreateDIBSection\n", name);
        return 1;
    }
    if (overlap) src_bits = dst_bits;
    HGDIOBJ old_d = SelectObject(dst_dc, dst_bmp);
    HGDIOBJ old_s = overlap ? NULL : SelectObject(src_dc, src_bmp);

    size_t n = (size_t)w * (size_t)h;
    uint32_t *dpx = (uint32_t *)dst_bits;
    uint32_t *spx = (uint32_t *)src_bits;
    uint32_t *guard_ref = (uint32_t *)malloc(n * 4);
    uint32_t seed_d = 0x12345678u, seed_s = 0x9e3779b9u;
    for (size_t i = 0; i < n; ++i) {
        dpx[i] = rng_next(&seed_d);
        guard_ref[i] = dpx[i];
        if (!overlap) {
            uint32_t v = rng_next(&seed_s);
            /* Premultiplied RGB for valid AC_SRC_ALPHA inputs */
            uint32_t a = (v >> 24) & 0xffu;
            uint32_t r = (((v >> 16) & 0xffu) * a) / 255u;
            uint32_t g = (((v >> 8) & 0xffu) * a) / 255u;
            uint32_t b = ((v & 0xffu) * a) / 255u;
            spx[i] = (a << 24) | (r << 16) | (g << 8) | b;
        }
    }

    int rx = 7, ry = 5, rw = w - 15, rh = h - 13;
    int sx = overlap ? 11 : 3, sy = overlap ? 9 : 4;
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, sca, af };
    BOOL ok = AlphaBlend(dst_dc, rx, ry, rw, rh, src_dc, sx, sy, rw, rh, bf);
    GdiFlush();

    /* Verify every guard pixel outside [rx, rx+rw) x [ry, ry+rh) is 100% untouched! */
    int guard_ok = 1;
    for (int y = 0; y < h; ++y) {
        int mem_y = top_down ? y : (h - 1 - y);
        for (int x = 0; x < w; ++x) {
            if (x >= rx && x < rx + rw && y >= ry && y < ry + rh) continue;
            size_t idx = (size_t)mem_y * (size_t)w + (size_t)x;
            if (dpx[idx] != guard_ref[idx]) guard_ok = 0;
        }
    }

    sha256_ctx sc;
    sha_init(&sc);
    sha_update(&sc, dpx, n * 4);
    char hex[65];
    sha_hex(&sc, hex);

    BOOL expect_ok = overlap ? FALSE : TRUE;
    printf("Z2_ALPHABLEND_CASE {\"case\":\"%s\",\"ok\":%s,\"expect_ok\":%s,\"guard_ok\":%s,\"w\":%d,\"h\":%d,\"top_down\":%s,\"bf\":%s,\"sca\":%u,\"af\":%u,\"overlap\":%s,\"dst_sha256\":\"%s\"}\n",
           name, ok ? "true" : "false", expect_ok ? "true" : "false", guard_ok ? "true" : "false",
           w, h, top_down ? "true" : "false", use_bf ? "true" : "false",
           (unsigned)sca, (unsigned)af, overlap ? "true" : "false", hex);
    fflush(stdout);

    free(guard_ref);
    SelectObject(dst_dc, old_d);
    if (!overlap) {
        SelectObject(src_dc, old_s);
        DeleteObject(src_bmp);
        DeleteDC(src_dc);
    }
    DeleteObject(dst_bmp);
    DeleteDC(dst_dc);
    return (ok == expect_ok && guard_ok) ? 0 : 1;
}

int main(void) {
    int fails = 0;
    fails += run_case("topdown_birgb_src_alpha_255", 64, 64, 1, 0, 0, 0, 0, 255, AC_SRC_ALPHA, 0);
    fails += run_case("bottomup_birgb_src_alpha_128", 64, 64, 0, 0, 0, 0, 0, 128, AC_SRC_ALPHA, 0);
    fails += run_case("topdown_birgb_const_alpha", 64, 64, 1, 0, 0, 0, 0, 180, 0, 0);
    fails += run_case("topdown_bitfields_8888", 64, 64, 1, 1, 0x00ff0000u, 0x0000ff00u, 0x000000ffu, 200, AC_SRC_ALPHA, 0);
    fails += run_case("topdown_bitfields_bgrx_const", 64, 64, 1, 1, 0x000000ffu, 0x0000ff00u, 0x00ff0000u, 200, 0, 0);
    fails += run_case("overlap_same_dib_alias", 64, 64, 1, 0, 0, 0, 0, 200, AC_SRC_ALPHA, 1);
    if (fails == 0) printf("Z2_ALPHABLEND_PROBE_PASS cases=6\n");
    return fails ? 1 : 0;
}
