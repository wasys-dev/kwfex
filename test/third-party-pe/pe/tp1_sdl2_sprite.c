/* SPDX-License-Identifier: MIT
 * Workload TP-1: Genuine unmodified upstream SDL2 2.30.11 (zlib license)
 * software renderer driving 100 alpha-blended moving sprites x 120 frames,
 * presenting every frame onto a CreateCompatibleBitmap created from a
 * DIBSection-selected DC (intentionally kept as a real-world DIBSection safety
 * regression test verifying KWFEX_WINE_AUTOBATCH=ddb skips DIBSections cleanly).
 *
 * NOTE: Zero SDL2 source code is committed to this repo; CI downloads the
 * pinned SDL2-2.30.11.tar.gz release tarball and verifies its SHA-256.
 */
#define SDL_MAIN_HANDLED
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <SDL.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sha256_mini.h"

#define FB_W 512
#define FB_H 512
#define SPRITE_SZ 32
#define NUM_SPRITES 100
#define DEFAULT_FRAMES 120

typedef struct {
    int x, y;
    int vx, vy;
    int tex_idx;
} tp_sprite_t;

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

static void init_sprites(tp_sprite_t sprites[NUM_SPRITES]) {
    uint32_t rng = 0x2468ace1u;
    for (int i = 0; i < NUM_SPRITES; ++i) {
        rng = rng * 1664525u + 1013904223u;
        sprites[i].x = (int)(rng % (FB_W - SPRITE_SZ));
        rng = rng * 1664525u + 1013904223u;
        sprites[i].y = (int)(rng % (FB_H - SPRITE_SZ));
        rng = rng * 1664525u + 1013904223u;
        sprites[i].vx = ((int)(rng & 7u) - 3);
        if (sprites[i].vx == 0) sprites[i].vx = 2;
        rng = rng * 1664525u + 1013904223u;
        sprites[i].vy = ((int)(rng & 7u) - 3);
        if (sprites[i].vy == 0) sprites[i].vy = -2;
        sprites[i].tex_idx = i & 3;
    }
}

static SDL_Texture *build_sprite_texture(SDL_Renderer *ren, int kind) {
    SDL_Surface *surf = SDL_CreateRGBSurfaceWithFormat(0, SPRITE_SZ, SPRITE_SZ, 32, SDL_PIXELFORMAT_ARGB8888);
    if (!surf) return NULL;
    uint32_t *px = (uint32_t *)surf->pixels;
    int pitch_px = surf->pitch / 4;
    for (int y = 0; y < SPRITE_SZ; ++y) {
        for (int x = 0; x < SPRITE_SZ; ++x) {
            int dx = x - 15, dy = y - 15;
            int d2 = dx * dx + dy * dy;
            uint32_t a = (d2 <= 210) ? (uint32_t)(255 - (d2 * 180) / 210) : 0u;
            uint32_t r = (kind == 0 || kind == 3) ? (uint32_t)(100 + x * 4) : 40u;
            uint32_t g = (kind == 1 || kind == 3) ? (uint32_t)(110 + y * 4) : 60u;
            uint32_t b = (kind == 2) ? (uint32_t)(180 + ((x ^ y) * 2)) : 85u;
            if (r > 255u) r = 255u;
            if (g > 255u) g = 255u;
            if (b > 255u) b = 255u;
            px[y * pitch_px + x] = (a << 24) | (r << 16) | (g << 8) | b;
        }
    }
    SDL_Texture *tex = SDL_CreateTextureFromSurface(ren, surf);
    SDL_FreeSurface(surf);
    if (tex) SDL_SetTextureBlendMode(tex, SDL_BLENDMODE_BLEND);
    return tex;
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

    SDL_SetMainReady();
    if (SDL_Init(0) != 0) {
        fprintf(stderr, "SDL_Init failed: %s\n", SDL_GetError());
        return 2;
    }
    SDL_version ver;
    SDL_GetVersion(&ver);

    if (init_only) {
        printf("TP1_SDL2_INIT_ONLY=PASS sdl_version=%u.%u.%u\n", ver.major, ver.minor, ver.patch);
        fflush(stdout);
        SDL_Quit();
        return 0;
    }

    HBITMAP proto_bmp = NULL;
    HDC root_dc = create_root_32bit_dc(&proto_bmp);
    HDC stage_dc = CreateCompatibleDC(root_dc);
    HDC ddb_dc = CreateCompatibleDC(root_dc);
    HDC hud_dc = CreateCompatibleDC(root_dc);
    if (!root_dc || !stage_dc || !ddb_dc || !hud_dc) {
        fprintf(stderr, "CreateCompatibleDC failed\n");
        SDL_Quit();
        return 3;
    }

    uint32_t *stage_bits = NULL;
    HBITMAP stage_dib = create_dib32(root_dc, FB_W, FB_H, &stage_bits);
    HBITMAP ddb_bmp = CreateCompatibleBitmap(root_dc, FB_W, FB_H);
    uint32_t *hud_bits = NULL;
    HBITMAP hud_dib = create_dib32(root_dc, 128, 32, &hud_bits);
    if (!stage_dib || !ddb_bmp || !hud_dib || !stage_bits || !hud_bits) {
        fprintf(stderr, "Bitmap creation failed\n");
        SDL_Quit();
        return 4;
    }
    SelectObject(stage_dc, stage_dib);
    SelectObject(ddb_dc, ddb_bmp);
    SelectObject(hud_dc, hud_dib);

    /* Premultiplied ARGB HUD badge for Win32 GDI AlphaBlend onto the DDB */
    for (int y = 0; y < 32; ++y) {
        for (int x = 0; x < 128; ++x) {
            uint32_t a = (x == 0 || x == 127 || y == 0 || y == 31) ? 220u : 128u;
            uint32_t r = (24u * a) / 255u;
            uint32_t g = (140u * a) / 255u;
            uint32_t b = (220u * a) / 255u;
            hud_bits[y * 128 + x] = (a << 24) | (r << 16) | (g << 8) | b;
        }
    }

    SDL_Surface *fb_surf = SDL_CreateRGBSurfaceWithFormat(0, FB_W, FB_H, 32, SDL_PIXELFORMAT_ARGB8888);
    if (!fb_surf) {
        fprintf(stderr, "SDL_CreateRGBSurfaceWithFormat failed: %s\n", SDL_GetError());
        return 5;
    }
    SDL_Renderer *ren = SDL_CreateSoftwareRenderer(fb_surf);
    if (!ren) {
        fprintf(stderr, "SDL_CreateSoftwareRenderer failed: %s\n", SDL_GetError());
        return 6;
    }

    SDL_Texture *textures[4];
    for (int k = 0; k < 4; ++k) {
        textures[k] = build_sprite_texture(ren, k);
        if (!textures[k]) {
            fprintf(stderr, "build_sprite_texture(%d) failed: %s\n", k, SDL_GetError());
            return 7;
        }
    }

    tp_sprite_t sprites[NUM_SPRITES];
    init_sprites(sprites);

    double *frame_ms = (double *)calloc((size_t)num_frames, sizeof(double));
    uint32_t *readback = (uint32_t *)calloc((size_t)FB_W * FB_H, sizeof(uint32_t));
    if (!frame_ms || !readback) return 8;

    BLENDFUNCTION bf;
    bf.BlendOp = AC_SRC_OVER;
    bf.BlendFlags = 0;
    bf.SourceConstantAlpha = 255;
    bf.AlphaFormat = AC_SRC_ALPHA;

    LARGE_INTEGER freq, t_start, t_end, f0, f1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    for (int frame = 0; frame < num_frames; ++frame) {
        QueryPerformanceCounter(&f0);

        SDL_SetRenderDrawColor(ren, (Uint8)(16 + (frame & 15)), (Uint8)(24 + ((frame * 3) & 31)), 42, 255);
        SDL_RenderClear(ren);

        /* Subtle deterministic background grid via SDL software renderer */
        SDL_SetRenderDrawColor(ren, 36, 52, 74, 255);
        for (int gx = 0; gx < FB_W; gx += 64) {
            SDL_RenderDrawLine(ren, gx, 0, gx, FB_H - 1);
        }
        for (int gy = 0; gy < FB_H; gy += 64) {
            SDL_RenderDrawLine(ren, 0, gy, FB_W - 1, gy);
        }

        /* 100 moving alpha-blended sprites via official SDL2 software renderer */
        for (int i = 0; i < NUM_SPRITES; ++i) {
            tp_sprite_t *s = &sprites[i];
            s->x += s->vx;
            s->y += s->vy;
            if (s->x < 0) { s->x = 0; s->vx = -s->vx; }
            if (s->x > FB_W - SPRITE_SZ) { s->x = FB_W - SPRITE_SZ; s->vx = -s->vx; }
            if (s->y < 0) { s->y = 0; s->vy = -s->vy; }
            if (s->y > FB_H - SPRITE_SZ) { s->y = FB_H - SPRITE_SZ; s->vy = -s->vy; }
            SDL_Rect dst = { s->x, s->y, SPRITE_SZ, SPRITE_SZ };
            SDL_RenderCopy(ren, textures[s->tex_idx], NULL, &dst);
        }
        SDL_RenderPresent(ren);

        /* Copy SDL surface into staging DIB, then present onto real Win32 DDB via BitBlt + AlphaBlend */
        const uint8_t *src_row = (const uint8_t *)fb_surf->pixels;
        for (int y = 0; y < FB_H; ++y) {
            memcpy(stage_bits + (size_t)y * FB_W, src_row + (size_t)y * (size_t)fb_surf->pitch, (size_t)FB_W * 4u);
        }
        BitBlt(ddb_dc, 0, 0, FB_W, FB_H, stage_dc, 0, 0, SRCCOPY);
        AlphaBlend(ddb_dc, 12, 12, 128, 32, hud_dc, 0, 0, 128, 32, bf);

        QueryPerformanceCounter(&f1);
        frame_ms[frame] = qpc_ms(f0, f1, freq);
    }

    QueryPerformanceCounter(&t_end);
    double total_ms = qpc_ms(t_start, t_end, freq);

    /* Flush & read back DDB strictly AFTER timing completes */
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
        return 9;
    }

    /* Mask out reserved top byte (XRGB vs ARGB on DDB) for cross-driver exact RGB parity */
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

    printf("TP_PE_RESULT {\"workload\":\"tp1_sdl2_sprite\",\"class\":\"third_party_upstream_pe\","
           "\"upstream\":\"SDL2 %u.%u.%u (zlib)\",\"frames\":%d,\"sprites\":%d,"
           "\"fb_w\":%d,\"fb_h\":%d,\"target\":\"dibsection_via_proto_dc\","
           "\"total_workload_ms\":%.3f,\"fps\":%.2f,\"p50_frame_ms\":%.3f,\"p95_frame_ms\":%.3f,"
           "\"final_fb_sha256\":\"%s\"}\n",
           ver.major, ver.minor, ver.patch, num_frames, NUM_SPRITES,
           FB_W, FB_H, total_ms, fps, p50, p95, fb_sha);
    fflush(stdout);

    for (int k = 0; k < 4; ++k) SDL_DestroyTexture(textures[k]);
    SDL_DestroyRenderer(ren);
    SDL_FreeSurface(fb_surf);
    free(readback);
    free(frame_ms);
    DeleteObject(hud_dib);
    DeleteObject(ddb_bmp);
    DeleteObject(stage_dib);
    DeleteObject(proto_bmp);
    DeleteDC(hud_dc);
    DeleteDC(ddb_dc);
    DeleteDC(stage_dc);
    DeleteDC(root_dc);
    SDL_Quit();
    return 0;
}
