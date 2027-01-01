/* SPDX-License-Identifier: MIT
 * Milestone M1 real Windows PE probe validating all 3 `funcs_8888` vtable slots
 * (`solid_rects`, `copy_rect` disjoint+overlap, `blend_rects` sca=220/af=0,
 * sca=255/af=1, sca=200/af=1) with 4x16 steady-state median/IQR sampling and
 * bit-exact SHA-256 parity across 64x64 and 256x256 (12 cases total).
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
    bmi.bmiHeader.biHeight = -h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    *bits_out = (uint32_t *)bits;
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

static void emit_4x16(const char *op, int W, int H, int warmup, int rounds, int r_iters, int ok, const double raw[4], const uint32_t *dpx) {
    double s[4] = { raw[0], raw[1], raw[2], raw[3] };
    for (int i = 0; i < 4; ++i)
        for (int j = i + 1; j < 4; ++j)
            if (s[j] < s[i]) { double t = s[i]; s[i] = s[j]; s[j] = t; }
    double med = 0.5 * (s[1] + s[2]);
    double iqr = 0.5 * (s[2] + s[3]) - 0.5 * (s[0] + s[1]);
    sha256_ctx sc;
    sha_init(&sc);
    sha_update(&sc, dpx, (size_t)W * (size_t)H * 4u);
    char hex[65];
    sha_hex(&sc, hex);
    printf("Z2_VTABLE_M1_RESULT {\"op\":\"%s\",\"w\":%d,\"h\":%d,\"warmup\":%d,\"rounds\":%d,\"round_iters\":%d,\"iters\":%d,\"ok_count\":%d,\"qpc_ms\":%.4f,\"qpc_batch_median_ms\":%.4f,\"qpc_batch_iqr_ms\":%.4f,\"samples\":[%.4f,%.4f,%.4f,%.4f],\"dst_sha256\":\"%s\"}\n",
           op, W, H, warmup, rounds, r_iters, rounds * r_iters, ok, med * (double)rounds, med, iqr,
           raw[0], raw[1], raw[2], raw[3], hex);
    fflush(stdout);
}

#define TIME_4X16(ok_expr) do { \
    ok = 0; \
    for (int _r = 0; _r < ROUNDS; ++_r) { \
        GdiFlush(); \
        QueryPerformanceCounter(&t0); \
        for (int _i = 0; _i < R_ITERS; ++_i) { if (ok_expr) ok++; } \
        GdiFlush(); \
        QueryPerformanceCounter(&t1); \
        samples[_r] = (double)(t1.QuadPart - t0.QuadPart) * ms_scale; \
    } \
} while (0)

static int run_size(int W, int H, int WARMUP, int ITERS) {
    HDC dst_dc = CreateCompatibleDC(NULL);
    HDC src_dc = CreateCompatibleDC(NULL);
    if (!dst_dc || !src_dc) return 2;
    uint32_t *dpx = NULL, *spx = NULL;
    HBITMAP dst_bmp = create_dib32(dst_dc, W, H, &dpx);
    HBITMAP src_bmp = create_dib32(src_dc, W, H, &spx);
    if (!dst_bmp || !src_bmp || !dpx || !spx) return 3;
    HGDIOBJ od = SelectObject(dst_dc, dst_bmp);
    HGDIOBJ os = SelectObject(src_dc, src_bmp);
    HBRUSH brush = CreateSolidBrush(RGB(0x40, 0x80, 0xc0));
    HGDIOBJ ob = SelectObject(dst_dc, brush);

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    double ms_scale = (freq.QuadPart > 0) ? (1000.0 / (double)freq.QuadPart) : 0.0;
    double samples[4];
    const int ROUNDS = 4;
    const int R_ITERS = ITERS / ROUNDS;
    int ok;

    /* 1. solid_rects (PatBlt PATCOPY -> funcs_8888.solid_rects) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!PatBlt(dst_dc, 0, 0, W, H, PATCOPY)) return 10;
    TIME_4X16(PatBlt(dst_dc, 0, 0, W, H, PATCOPY));
    emit_4x16("vtable_solid_rects_32", W, H, WARMUP, ROUNDS, R_ITERS, ok, samples, dpx);
    if (ok != ITERS) return 11;

    /* 2. copy_rect disjoint (BitBlt SRCCOPY -> funcs_8888.copy_rect) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCCOPY)) return 12;
    TIME_4X16(BitBlt(dst_dc, 0, 0, W, H, src_dc, 0, 0, SRCCOPY));
    emit_4x16("vtable_copy_rect_32_disjoint", W, H, WARMUP, ROUNDS, R_ITERS, ok, samples, dpx);
    if (ok != ITERS) return 13;

    /* 3. copy_rect overlap scroll (+4,+4 and -4,-4 -> funcs_8888.copy_rect overlap) */
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) {
        if (!BitBlt(dst_dc, 4, 4, W - 4, H - 4, dst_dc, 0, 0, SRCCOPY)) return 14;
        if (!BitBlt(dst_dc, 0, 0, W - 4, H - 4, dst_dc, 4, 4, SRCCOPY)) return 14;
    }
    ok = 0;
    for (int _r = 0; _r < ROUNDS; ++_r) {
        GdiFlush();
        QueryPerformanceCounter(&t0);
        for (int _i = 0; _i < R_ITERS; ++_i) {
            int a = BitBlt(dst_dc, 4, 4, W - 4, H - 4, dst_dc, 0, 0, SRCCOPY);
            int b = BitBlt(dst_dc, 0, 0, W - 4, H - 4, dst_dc, 4, 4, SRCCOPY);
            if (a && b) ok++;
        }
        GdiFlush();
        QueryPerformanceCounter(&t1);
        samples[_r] = (double)(t1.QuadPart - t0.QuadPart) * ms_scale;
    }
    emit_4x16("vtable_copy_rect_32_overlap", W, H, WARMUP, ROUNDS, R_ITERS, ok, samples, dpx);
    if (ok != ITERS) return 15;

    /* 4. blend_rects sca=220, af=0 */
    BLENDFUNCTION bf220 = { AC_SRC_OVER, 0, 220, 0 };
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf220)) return 16;
    TIME_4X16(AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf220));
    emit_4x16("vtable_blend_rects_8888_sca220", W, H, WARMUP, ROUNDS, R_ITERS, ok, samples, dpx);
    if (ok != ITERS) return 17;

    /* 5. blend_rects sca=255, af=AC_SRC_ALPHA */
    BLENDFUNCTION bf255 = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf255)) return 18;
    TIME_4X16(AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf255));
    emit_4x16("vtable_blend_rects_8888_af255", W, H, WARMUP, ROUNDS, R_ITERS, ok, samples, dpx);
    if (ok != ITERS) return 19;

    /* 6. blend_rects sca=200, af=AC_SRC_ALPHA */
    BLENDFUNCTION bf200 = { AC_SRC_OVER, 0, 200, AC_SRC_ALPHA };
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf200)) return 20;
    TIME_4X16(AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf200));
    emit_4x16("vtable_blend_rects_8888_af200", W, H, WARMUP, ROUNDS, R_ITERS, ok, samples, dpx);
    if (ok != ITERS) return 21;

    /* 7. Real Wine clipped 2-rect AlphaBlend (r0 on page 0, r1 on a later page):
     * exercises Wine region clipping -> funcs_8888.blend_rects(num_rects=2) ->
     * host atomic whole-request preflightAllRects() (M1-RESTART-0101-1203). */
    HRGN rgn0 = CreateRectRgn(0, 0, W, 16);
    HRGN rgn1 = CreateRectRgn(0, 32, W, 48);
    if (!rgn0 || !rgn1) return 22;
    CombineRgn(rgn0, rgn0, rgn1, RGN_OR);
    DeleteObject(rgn1);
    SelectClipRgn(dst_dc, rgn0);
    seed_patterns(dpx, spx, W, H);
    for (int i = 0; i < WARMUP; ++i) if (!AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf220)) return 23;
    TIME_4X16(AlphaBlend(dst_dc, 0, 0, W, H, src_dc, 0, 0, W, H, bf220));
    SelectClipRgn(dst_dc, NULL);
    DeleteObject(rgn0);
    emit_4x16("vtable_blend_rects_8888_clipped_2rect", W, H, WARMUP, ROUNDS, R_ITERS, ok, samples, dpx);
    if (ok != ITERS) return 24;

    SelectObject(dst_dc, ob);
    DeleteObject(brush);
    SelectObject(dst_dc, od); SelectObject(src_dc, os);
    DeleteObject(dst_bmp); DeleteObject(src_bmp);
    DeleteDC(dst_dc); DeleteDC(src_dc);
    return 0;
}

/* Wine 11.0 BI_RGB blend_argb_constant_alpha, with AlphaFormat = 0. */
static uint32_t blend_constant_128(uint32_t dst, uint32_t src) {
    uint32_t result = 0;
    for (unsigned int shift = 0; shift < 32; shift += 8) {
        const uint32_t d = (dst >> shift) & 255u, s = (src >> shift) & 255u;
        result |= ((s * 128u + d * 127u + 127u) / 255u) << shift;
    }
    return result;
}

static void emit_atlas_result(const char *op, const double raw[4], const uint32_t *dst, size_t pixels) {
    double s[4] = { raw[0], raw[1], raw[2], raw[3] };
    for (int i = 0; i < 4; ++i)
        for (int j = i + 1; j < 4; ++j)
            if (s[j] < s[i]) { double t = s[i]; s[i] = s[j]; s[j] = t; }
    const double med = 0.5 * (s[1] + s[2]);
    const double iqr = 0.5 * (s[2] + s[3]) - 0.5 * (s[0] + s[1]);
    sha256_ctx sc;
    char hex[65];
    sha_init(&sc);
    sha_update(&sc, dst, pixels * sizeof(*dst));
    sha_hex(&sc, hex);
    printf("KDF1_ATLAS_RESULT {\"op\":\"%s\",\"verify_calls\":1,\"warmup\":4,\"rounds\":4,\"round_iters\":16,"
           "\"iters\":64,\"ok_count\":64,\"total_calls\":69,\"qpc_ms\":%.4f,\"qpc_batch_median_ms\":%.4f,"
           "\"qpc_batch_iqr_ms\":%.4f,\"samples\":[%.4f,%.4f,%.4f,%.4f],\"dst_sha256\":\"%s\"}\n",
           op, med * 4.0, med, iqr, raw[0], raw[1], raw[2], raw[3], hex);
    fflush(stdout);
}

/* Separate, untimed DIBs keep these checks out of the 14 benchmark cases.
 * Offsets are source minus destination, in pixels. */
static int run_source_offset(void) {
    enum { W = 64, H = 64, L = 8, T = 8, CW = 48, CH = 48,
           CL = 13, CT = 15, CR = 49, CB = 43 };
    static const int dx[2] = { 4, -4 }, dy[2] = { -4, 4 };
    uint32_t dst_before[W * H], src_before[W * H];
    uint32_t *dpx = NULL, *spx = NULL;
    HDC dst_dc = NULL, src_dc = NULL;
    HBITMAP dst_bmp = NULL, src_bmp = NULL;
    HRGN clip = NULL;
    HGDIOBJ old_dst = NULL, old_src = NULL;
    int rc = 30;
    dst_dc = CreateCompatibleDC(NULL);
    src_dc = CreateCompatibleDC(NULL);
    if (!dst_dc || !src_dc) goto done;
    dst_bmp = create_dib32(dst_dc, W, H, &dpx);
    src_bmp = create_dib32(src_dc, W, H, &spx);
    if (!dst_bmp || !src_bmp || !dpx || !spx) goto done;
    old_dst = SelectObject(dst_dc, dst_bmp);
    old_src = SelectObject(src_dc, src_bmp);
    if (!old_dst || old_dst == HGDI_ERROR || !old_src || old_src == HGDI_ERROR) goto done;

    for (int direction = 0; direction < 2; ++direction) {
        if (!GdiFlush()) goto done;
        seed_patterns(dpx, spx, W, H);
        memcpy(dst_before, dpx, sizeof(dst_before));
        memcpy(src_before, spx, sizeof(src_before));
        if (!BitBlt(dst_dc, L, T, CW, CH, src_dc, L + dx[direction], T + dy[direction], SRCCOPY) ||
            !GdiFlush()) goto done;
        if (memcmp(spx, src_before, sizeof(src_before)) != 0) {
            fprintf(stderr, "KDF1_SOURCE_OFFSET_PE_FAIL source direction=%d\n", direction);
            goto done;
        }
        int changed = 0;
        for (int y = 0; y < H; ++y) {
            for (int x = 0; x < W; ++x) {
                const int i = y * W + x;
                const int inside = x >= L && x < L + CW && y >= T && y < T + CH;
                const uint32_t expected = inside ? src_before[(y + dy[direction]) * W + x + dx[direction]] : dst_before[i];
                if (dpx[i] != expected) {
                    fprintf(stderr, "KDF1_SOURCE_OFFSET_PE_FAIL destination direction=%d x=%d y=%d\n", direction, x, y);
                    goto done;
                }
                if (inside && dpx[i] != dst_before[i]) ++changed;
            }
        }
        if (!changed) {
            fprintf(stderr, "KDF1_SOURCE_OFFSET_PE_FAIL unchanged direction=%d\n", direction);
            goto done;
        }
    }
    printf("KDF1_SOURCE_OFFSET_PE_PASS count=2\n");
    fflush(stdout);

    /* One clip per blend exercises the real GDI clipping path. Pixels outside
     * the clip, including the unpainted part of the requested rectangle, are
     * byte-exact guards. Reseed for each direction to detect repeated blends. */
    rc = 31;
    clip = CreateRectRgn(CL, CT, CR, CB);
    if (!clip || SelectClipRgn(dst_dc, clip) == ERROR) goto done;
    {
        const BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
        for (int direction = 0; direction < 2; ++direction) {
            if (!GdiFlush()) goto done;
            seed_patterns(dpx, spx, W, H);
            for (int i = 0; i < W * H; ++i) spx[i] |= 0xff000000u;
            memcpy(dst_before, dpx, sizeof(dst_before));
            memcpy(src_before, spx, sizeof(src_before));
            if (!AlphaBlend(dst_dc, L, T, CW, CH, src_dc, L + dx[direction], T + dy[direction],
                            CW, CH, bf) || !GdiFlush()) goto done;
            if (memcmp(spx, src_before, sizeof(src_before)) != 0) {
                fprintf(stderr, "KDF1_BLEND_OFFSET_PE_FAIL source direction=%d\n", direction);
                goto done;
            }
            int changed = 0;
            for (int y = 0; y < H; ++y) {
                for (int x = 0; x < W; ++x) {
                    const int i = y * W + x;
                    const int inside = x >= CL && x < CR && y >= CT && y < CB;
                    const uint32_t expected = inside ? blend_constant_128(dst_before[i],
                        src_before[(y + dy[direction]) * W + x + dx[direction]]) : dst_before[i];
                    if (dpx[i] != expected) {
                        fprintf(stderr, "KDF1_BLEND_OFFSET_PE_FAIL destination direction=%d x=%d y=%d\n",
                                direction, x, y);
                        goto done;
                    }
                    if (inside && dpx[i] != dst_before[i]) ++changed;
                }
            }
            if (!changed) {
                fprintf(stderr, "KDF1_BLEND_OFFSET_PE_FAIL unchanged direction=%d\n", direction);
                goto done;
            }
        }
    }
    rc = 0;
done:
    GdiFlush();
    if (dst_dc && clip) SelectClipRgn(dst_dc, NULL);
    if (clip) DeleteObject(clip);
    if (old_dst && old_dst != HGDI_ERROR) SelectObject(dst_dc, old_dst);
    if (old_src && old_src != HGDI_ERROR) SelectObject(src_dc, old_src);
    if (dst_bmp) DeleteObject(dst_bmp);
    if (src_bmp) DeleteObject(src_bmp);
    if (dst_dc) DeleteDC(dst_dc);
    if (src_dc) DeleteDC(src_dc);
    if (rc) fprintf(stderr, "%s\n", rc == 31 ? "KDF1_BLEND_OFFSET_PE_FAIL" : "KDF1_SOURCE_OFFSET_PE_FAIL");
    return rc;
}

/* Distinct top-down 32-bit DIBs have different dimensions and row strides.
 * Both source rectangles touch the atlas's right and bottom edges. */
static int run_source_geometry(void) {
    enum { DW = 96, DH = 80, SW = 72, SH = 64, CW = 24, CH = 20, SX = SW - CW, SY = SH - CH,
           WARMUP = 4, ROUNDS = 4, R_ITERS = 16, TOTAL_CALLS = 1 + WARMUP + ROUNDS * R_ITERS };
    static const int dest_x[2] = { 70, 8 }, dest_y[2] = { 59, 9 };
    uint32_t dst_before[DW * DH], src_before[SW * SH];
    uint32_t *dpx = NULL, *spx = NULL;
    HDC dst_dc = NULL, src_dc = NULL;
    HBITMAP dst_bmp = NULL, src_bmp = NULL;
    HGDIOBJ old_dst = NULL, old_src = NULL;
    HRGN clip = NULL;
    const BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
    LARGE_INTEGER freq, t0, t1;
    double samples[ROUNDS];
    int ok;
    int rc = 32;
    dst_dc = CreateCompatibleDC(NULL);
    src_dc = CreateCompatibleDC(NULL);
    if (!dst_dc || !src_dc) goto done;
    dst_bmp = create_dib32(dst_dc, DW, DH, &dpx);
    src_bmp = create_dib32(src_dc, SW, SH, &spx);
    if (!dst_bmp || !src_bmp || !dpx || !spx) goto done;
    old_dst = SelectObject(dst_dc, dst_bmp);
    old_src = SelectObject(src_dc, src_bmp);
    if (!old_dst || old_dst == HGDI_ERROR || !old_src || old_src == HGDI_ERROR) goto done;
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) goto done;
    const double ms_scale = 1000.0 / (double)freq.QuadPart;

    for (int op = 0; op < 2; ++op) {
        const int l = dest_x[op], t = dest_y[op];
        const int cl = l + 2, ct = t + 2, cr = l + CW - 2, cb = t + CH - 2;
        if (!GdiFlush()) goto done;
        for (int y = 0; y < DH; ++y) for (int x = 0; x < DW; ++x)
            dpx[y * DW + x] = 0xff000000u | (((x * 7u + y * 3u + 19u) & 255u) << 16) |
                (((x * 2u + y * 11u + 31u) & 255u) << 8) | ((x ^ (y * 5u)) & 255u);
        for (int y = 0; y < SH; ++y) for (int x = 0; x < SW; ++x)
            spx[y * SW + x] = 0xff000000u | (((x * 13u + y * 5u + 47u) & 255u) << 16) |
                (((x * 3u + y * 7u + 83u) & 255u) << 8) | ((x * 9u + y * 11u + 101u) & 255u);
        memcpy(dst_before, dpx, sizeof(dst_before));
        memcpy(src_before, spx, sizeof(src_before));
        clip = CreateRectRgn(cl, ct, cr, cb);
        if (!clip || SelectClipRgn(dst_dc, clip) == ERROR) goto done;
        const BOOL first_ok = op == 0 ? BitBlt(dst_dc, l, t, CW, CH, src_dc, SX, SY, SRCCOPY) :
            AlphaBlend(dst_dc, l, t, CW, CH, src_dc, SX, SY, CW, CH, bf);
        if (!first_ok || !GdiFlush()) goto done;
        for (int phase = 0; phase < 2; ++phase) {
            if (phase) {
                /* Same flush and QPC boundaries as the 14 benchmark rows.
                 * No pixel inspection or output occurs in the timed loops. */
                if (op == 0) {
                    for (int i = 0; i < WARMUP; ++i)
                        if (!BitBlt(dst_dc, l, t, CW, CH, src_dc, SX, SY, SRCCOPY)) goto done;
                    TIME_4X16(BitBlt(dst_dc, l, t, CW, CH, src_dc, SX, SY, SRCCOPY));
                } else {
                    for (int i = 0; i < WARMUP; ++i)
                        if (!AlphaBlend(dst_dc, l, t, CW, CH, src_dc, SX, SY, CW, CH, bf)) goto done;
                    TIME_4X16(AlphaBlend(dst_dc, l, t, CW, CH, src_dc, SX, SY, CW, CH, bf));
                }
                if (ok != ROUNDS * R_ITERS) goto done;
            }
            if (memcmp(spx, src_before, sizeof(src_before)) != 0) {
                fprintf(stderr, "KDF1_GEOMETRY_PE_FAIL source op=%d phase=%d\n", op, phase);
                goto done;
            }
            int changed = 0;
            for (int y = 0; y < DH; ++y) for (int x = 0; x < DW; ++x) {
                const int i = y * DW + x;
                const int inside = x >= cl && x < cr && y >= ct && y < cb;
                uint32_t expected = dst_before[i];
                if (inside) {
                    const uint32_t src = src_before[(SY + y - t) * SW + SX + x - l];
                    if (op == 0) expected = src;
                    else for (int n = 0; n < (phase ? TOTAL_CALLS : 1); ++n)
                        expected = blend_constant_128(expected, src);
                }
                if (dpx[i] != expected) {
                    fprintf(stderr, "KDF1_GEOMETRY_PE_FAIL destination op=%d phase=%d x=%d y=%d\n", op, phase, x, y);
                    goto done;
                }
                if (inside && dpx[i] != dst_before[i]) ++changed;
            }
            if (!changed) {
                fprintf(stderr, "KDF1_GEOMETRY_PE_FAIL unchanged op=%d phase=%d\n", op, phase);
                goto done;
            }
        }
        emit_atlas_result(op == 0 ? "copy" : "blend", samples, dpx, DW * DH);
        SelectClipRgn(dst_dc, NULL);
        DeleteObject(clip);
        clip = NULL;
    }
    rc = 0;
done:
    GdiFlush();
    if (dst_dc && clip) SelectClipRgn(dst_dc, NULL);
    if (clip) DeleteObject(clip);
    if (old_dst && old_dst != HGDI_ERROR) SelectObject(dst_dc, old_dst);
    if (old_src && old_src != HGDI_ERROR) SelectObject(src_dc, old_src);
    if (dst_bmp) DeleteObject(dst_bmp);
    if (src_bmp) DeleteObject(src_bmp);
    if (dst_dc) DeleteDC(dst_dc);
    if (src_dc) DeleteDC(src_dc);
    if (rc) fprintf(stderr, "KDF1_GEOMETRY_PE_FAIL\n");
    return rc;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--init-only") == 0) {
        HDC screen = GetDC(NULL);
        HDC mem = CreateCompatibleDC(NULL);
        if (mem) DeleteDC(mem);
        if (screen) ReleaseDC(NULL, screen);
        GdiFlush();
        Sleep(500);
        printf("Z2_VTABLE_M1_INIT_ONLY=PASS\n");
        fflush(stdout);
        return 0;
    }
    int rc = run_size(64, 64, 4, 64);
    if (rc != 0) return rc;
    rc = run_size(256, 256, 4, 64);
    if (rc != 0) return rc;
    printf("Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64\n");
    fflush(stdout);
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--source-offset") == 0) {
            rc = run_source_offset();
            if (rc != 0) return rc;
            printf("KDF1_BLEND_OFFSET_PE_PASS count=2\n");
            fflush(stdout);
            rc = run_source_geometry();
            if (rc != 0) return rc;
            printf("KDF1_GEOMETRY_PE_PASS count=2\n");
            fflush(stdout);
            break;
        }
    }
    return 0;
}
