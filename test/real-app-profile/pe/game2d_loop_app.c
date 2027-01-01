/* SPDX-License-Identifier: MIT
 * Workload B: Light 2D Game Frame Loop (60 frames, Windows x86-64 PE).
 * Per frame: x86-64 physics/collision/AI + scrolling tilemap BitBlt +
 * 48 alpha-blended moving sprites + translucent vignette + HUD text + present.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sha256_mini.h"

#define FB_W 512
#define FB_H 512
#define TILE_SZ 32
#define SPRITE_SZ 32
#define NUM_ENTITIES 48
#define NUM_FRAMES 60

typedef struct {
    int32_t x, y;   /* 16.16 fixed point */
    int32_t vx, vy; /* 16.16 fixed point */
    int32_t hp;
    uint32_t kind;
} entity_t;

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq) {
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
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

static void init_entities(entity_t ents[NUM_ENTITIES]) {
    uint32_t rng = 0x13579bdfu;
    for (int i = 0; i < NUM_ENTITIES; ++i) {
        rng = rng * 1664525u + 1013904223u;
        ents[i].x = (int32_t)((rng % (FB_W - SPRITE_SZ)) << 16);
        rng = rng * 1664525u + 1013904223u;
        ents[i].y = (int32_t)((40u + (rng % (FB_H - 40 - SPRITE_SZ))) << 16);
        rng = rng * 1664525u + 1013904223u;
        ents[i].vx = (int32_t)(((int32_t)(rng & 7u) - 3) * 65536 + 32768);
        rng = rng * 1664525u + 1013904223u;
        ents[i].vy = (int32_t)(((int32_t)(rng & 7u) - 3) * 65536 + 16384);
        ents[i].hp = 100;
        ents[i].kind = (uint32_t)(i & 3);
    }
}

static void build_tile_and_sprites(uint32_t *tiles, uint32_t *sprites, uint32_t *vig) {
    /* 4x 32x32 tiles stacked horizontally (128x32) */
    for (int y = 0; y < TILE_SZ; ++y) {
        for (int t = 0; t < 4; ++t) {
            for (int x = 0; x < TILE_SZ; ++x) {
                uint32_t checker = ((x >> 3) ^ (y >> 3)) & 1u;
                uint32_t r = 24u + (uint32_t)t * 14u + checker * 10u;
                uint32_t g = 42u + (uint32_t)t * 10u + checker * 12u;
                uint32_t b = 56u + (uint32_t)(3 - t) * 16u;
                tiles[y * (TILE_SZ * 4) + t * TILE_SZ + x] = 0xff000000u | (r << 16) | (g << 8) | b;
            }
        }
    }
    /* 4x 32x32 premultiplied ARGB sprites stacked horizontally (128x32) */
    for (int y = 0; y < SPRITE_SZ; ++y) {
        for (int k = 0; k < 4; ++k) {
            for (int x = 0; x < SPRITE_SZ; ++x) {
                int dx = x - 15, dy = y - 15;
                int d2 = dx * dx + dy * dy;
                uint32_t a = (d2 <= 196) ? (uint32_t)(255 - d2) : 0u;
                if (a > 255u) a = 255u;
                uint32_t r = (k == 0 || k == 3) ? 230u : 80u;
                uint32_t g = (k == 1 || k == 3) ? 210u : 90u;
                uint32_t b = (k == 2) ? 240u : 70u;
                uint32_t pr = (r * a + 127u) / 255u;
                uint32_t pg = (g * a + 127u) / 255u;
                uint32_t pb = (b * a + 127u) / 255u;
                sprites[y * (SPRITE_SZ * 4) + k * SPRITE_SZ + x] = (a << 24) | (pr << 16) | (pg << 8) | pb;
            }
        }
    }
    for (int i = 0; i < 128 * 128; ++i) vig[i] = 0x40101824u;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--init-only") == 0) {
        puts("REAL_APP_GAME2D_INIT_ONLY=PASS");
        fflush(stdout);
        return 0;
    }

    LARGE_INTEGER freq, t_start, t_end, f0, f1, p0, p1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);

    HDC screen_dc = GetDC(NULL);
    HDC back_dc = CreateCompatibleDC(screen_dc);
    HDC front_dc = CreateCompatibleDC(screen_dc);
    HDC tile_dc = CreateCompatibleDC(screen_dc);
    HDC spr_dc = CreateCompatibleDC(screen_dc);
    HDC vig_dc = CreateCompatibleDC(screen_dc);
    if (!screen_dc || !back_dc || !front_dc || !tile_dc || !spr_dc || !vig_dc) return 2;

    uint32_t *back_bits = NULL, *front_bits = NULL, *tile_bits = NULL, *spr_bits = NULL, *vig_bits = NULL;
    HBITMAP back_bmp = create_dib32(screen_dc, FB_W, FB_H, &back_bits);
    HBITMAP front_bmp = create_dib32(screen_dc, FB_W, FB_H, &front_bits);
    HBITMAP tile_bmp = create_dib32(screen_dc, TILE_SZ * 4, TILE_SZ, &tile_bits);
    HBITMAP spr_bmp = create_dib32(screen_dc, SPRITE_SZ * 4, SPRITE_SZ, &spr_bits);
    HBITMAP vig_bmp = create_dib32(screen_dc, 128, 128, &vig_bits);
    if (!back_bmp || !front_bmp || !tile_bmp || !spr_bmp || !vig_bmp) return 3;

    HGDIOBJ old_back = SelectObject(back_dc, back_bmp);
    HGDIOBJ old_front = SelectObject(front_dc, front_bmp);
    HGDIOBJ old_tile = SelectObject(tile_dc, tile_bmp);
    HGDIOBJ old_spr = SelectObject(spr_dc, spr_bmp);
    HGDIOBJ old_vig = SelectObject(vig_dc, vig_bmp);

    build_tile_and_sprites(tile_bits, spr_bits, vig_bits);
    entity_t ents[NUM_ENTITIES];
    init_entities(ents);

    HBRUSH hud_bg = CreateSolidBrush(RGB(18, 24, 34));
    HBRUSH hp_ok = CreateSolidBrush(RGB(60, 200, 110));
    HFONT hud_font = CreateFontA(-13, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                 ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                 ANTIALIASED_QUALITY, FIXED_PITCH | FF_MODERN, "Courier New");
    HGDIOBJ old_font = SelectObject(back_dc, hud_font);
    SetBkMode(back_dc, TRANSPARENT);
    SetTextColor(back_dc, RGB(230, 240, 255));

    double physics_ai_ms = 0.0, tilemap_bg_ms = 0.0, sprite_blend_ms = 0.0;
    double hud_text_ms = 0.0, present_ms = 0.0;
    double frame_ms[NUM_FRAMES];
    uint64_t bitblt_calls = 0, alpha_calls = 0, text_calls = 0, patblt_calls = 0;
    uint32_t score = 0;
    uint64_t checksum_state = 0;
    BLENDFUNCTION bf_spr = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    BLENDFUNCTION bf_hit = { AC_SRC_OVER, 0, 180, 0 };

    for (int f = 0; f < NUM_FRAMES; ++f) {
        QueryPerformanceCounter(&f0);

        /* 1. Physics / Collision / AI (pure x86-64) */
        QueryPerformanceCounter(&p0);
        for (int i = 0; i < NUM_ENTITIES; ++i) {
            ents[i].x += ents[i].vx;
            ents[i].y += ents[i].vy;
            int32_t max_x = (FB_W - SPRITE_SZ) << 16;
            int32_t min_y = 32 << 16;
            int32_t max_y = (FB_H - SPRITE_SZ) << 16;
            if (ents[i].x < 0) { ents[i].x = 0; ents[i].vx = -ents[i].vx; }
            if (ents[i].x > max_x) { ents[i].x = max_x; ents[i].vx = -ents[i].vx; }
            if (ents[i].y < min_y) { ents[i].y = min_y; ents[i].vy = -ents[i].vy; }
            if (ents[i].y > max_y) { ents[i].y = max_y; ents[i].vy = -ents[i].vy; }
            if ((i & 7) == (f & 7)) {
                ents[i].vx += (int32_t)(((f * 13 + i * 7) & 31) - 16) * 512;
            }
        }
        for (int i = 0; i < NUM_ENTITIES; ++i) {
            int ix = ents[i].x >> 16, iy = ents[i].y >> 16;
            for (int j = i + 1; j < NUM_ENTITIES; ++j) {
                int jx = ents[j].x >> 16, jy = ents[j].y >> 16;
                if (abs(ix - jx) < 20 && abs(iy - jy) < 20) {
                    int32_t tvx = ents[i].vx; ents[i].vx = ents[j].vx; ents[j].vx = tvx;
                    int32_t tvy = ents[i].vy; ents[i].vy = ents[j].vy; ents[j].vy = tvy;
                    if (ents[i].hp > 10) ents[i].hp -= 1;
                    score += 5u;
                }
            }
            checksum_state ^= (uint64_t)(uint32_t)(ents[i].x + ents[i].y + ents[i].hp);
        }
        QueryPerformanceCounter(&p1);
        physics_ai_ms += qpc_ms(p0, p1, freq);

        /* 2. Scrolling tilemap background */
        QueryPerformanceCounter(&p0);
        int cam_x = (f * 4) % (TILE_SZ * 4);
        if (f == 0) {
            for (int ty = 32; ty < FB_H; ty += TILE_SZ) {
                for (int tx = 0; tx < FB_W; tx += TILE_SZ) {
                    int tid = ((tx / TILE_SZ) + (ty / TILE_SZ)) & 3;
                    BitBlt(back_dc, tx, ty, TILE_SZ, TILE_SZ, tile_dc, tid * TILE_SZ, 0, SRCCOPY);
                    ++bitblt_calls;
                }
            }
        } else {
            /* Self-overlapping horizontal pan + refill right strip */
            BitBlt(back_dc, 0, 32, FB_W - 4, FB_H - 32, back_dc, 4, 32, SRCCOPY);
            ++bitblt_calls;
            for (int ty = 32; ty < FB_H; ty += TILE_SZ) {
                int tid = ((cam_x / TILE_SZ) + (ty / TILE_SZ)) & 3;
                BitBlt(back_dc, FB_W - 4, ty, 4, TILE_SZ, tile_dc, tid * TILE_SZ + (cam_x & 27), 0, SRCCOPY);
                ++bitblt_calls;
            }
        }
        QueryPerformanceCounter(&p1);
        tilemap_bg_ms += qpc_ms(p0, p1, freq);

        /* 3. Alpha-blended moving sprites + translucent vignette */
        QueryPerformanceCounter(&p0);
        for (int i = 0; i < NUM_ENTITIES; ++i) {
            int dx = ents[i].x >> 16;
            int dy = ents[i].y >> 16;
            int sx = (int)ents[i].kind * SPRITE_SZ;
            BLENDFUNCTION bf = ((i + f) & 15) == 0 ? bf_hit : bf_spr;
            AlphaBlend(back_dc, dx, dy, SPRITE_SZ, SPRITE_SZ, spr_dc, sx, 0, SPRITE_SZ, SPRITE_SZ, bf);
            ++alpha_calls;
        }
        AlphaBlend(back_dc, 0, 32, 128, 128, vig_dc, 0, 0, 128, 128, bf_hit);
        ++alpha_calls;
        QueryPerformanceCounter(&p1);
        sprite_blend_ms += qpc_ms(p0, p1, freq);

        /* 4. HUD bar + HP meter + score text */
        QueryPerformanceCounter(&p0);
        RECT bar = { 0, 0, FB_W, 32 };
        FillRect(back_dc, &bar, hud_bg); ++patblt_calls;
        int hp_w = 120 - (f % 40);
        RECT hp_rc = { 360, 8, 360 + hp_w, 24 };
        FillRect(back_dc, &hp_rc, hp_ok); ++patblt_calls;
        char hud[64];
        int hn = snprintf(hud, sizeof(hud), "FRAME %02d/%d  SCORE %06u  ENT %d",
                          f + 1, NUM_FRAMES, score, NUM_ENTITIES);
        TextOutA(back_dc, 12, 9, hud, hn); ++text_calls;
        QueryPerformanceCounter(&p1);
        hud_text_ms += qpc_ms(p0, p1, freq);

        /* 5. Present backbuffer -> frontbuffer */
        QueryPerformanceCounter(&p0);
        BitBlt(front_dc, 0, 0, FB_W, FB_H, back_dc, 0, 0, SRCCOPY);
        ++bitblt_calls;
        QueryPerformanceCounter(&p1);
        present_ms += qpc_ms(p0, p1, freq);

        QueryPerformanceCounter(&f1);
        frame_ms[f] = qpc_ms(f0, f1, freq);
    }
    GdiFlush();
    QueryPerformanceCounter(&t_end);
    double total_workload_ms = qpc_ms(t_start, t_end, freq);

    double sorted[NUM_FRAMES];
    memcpy(sorted, frame_ms, sizeof(sorted));
    qsort(sorted, NUM_FRAMES, sizeof(double), cmp_double);
    double p50_ms = sorted[NUM_FRAMES / 2];
    double p95_ms = sorted[(NUM_FRAMES * 95) / 100];
    double fps = total_workload_ms > 0.0 ? (1000.0 * NUM_FRAMES) / total_workload_ms : 0.0;

    char fb_sha[65];
    ksha256_hex(front_bits, (size_t)FB_W * FB_H * 4u, fb_sha);

    printf("REAL_APP_GAME2D_RESULT {\"workload\":\"game2d_loop_app\",\"fb_w\":%d,\"fb_h\":%d,\"frames\":%d,\"entities\":%d,"
           "\"physics_ai_ms\":%.4f,\"tilemap_bg_ms\":%.4f,\"sprite_blend_ms\":%.4f,"
           "\"hud_text_ms\":%.4f,\"present_ms\":%.4f,\"total_workload_ms\":%.4f,"
           "\"p50_frame_ms\":%.4f,\"p95_frame_ms\":%.4f,\"fps\":%.2f,"
           "\"bitblt_calls\":%llu,\"alpha_calls\":%llu,\"text_calls\":%llu,\"patblt_calls\":%llu,"
           "\"score\":%u,\"checksum_state\":\"0x%llx\",\"final_fb_sha256\":\"%s\"}\n",
           FB_W, FB_H, NUM_FRAMES, NUM_ENTITIES,
           physics_ai_ms, tilemap_bg_ms, sprite_blend_ms,
           hud_text_ms, present_ms, total_workload_ms,
           p50_ms, p95_ms, fps,
           (unsigned long long)bitblt_calls, (unsigned long long)alpha_calls,
           (unsigned long long)text_calls, (unsigned long long)patblt_calls,
           score, (unsigned long long)checksum_state, fb_sha);
    fflush(stdout);

    SelectObject(back_dc, old_font);
    DeleteObject(hud_font);
    DeleteObject(hud_bg);
    DeleteObject(hp_ok);
    SelectObject(back_dc, old_back);
    SelectObject(front_dc, old_front);
    SelectObject(tile_dc, old_tile);
    SelectObject(spr_dc, old_spr);
    SelectObject(vig_dc, old_vig);
    DeleteObject(back_bmp);
    DeleteObject(front_bmp);
    DeleteObject(tile_bmp);
    DeleteObject(spr_bmp);
    DeleteObject(vig_bmp);
    DeleteDC(back_dc);
    DeleteDC(front_dc);
    DeleteDC(tile_dc);
    DeleteDC(spr_dc);
    DeleteDC(vig_dc);
    ReleaseDC(NULL, screen_dc);
    return 0;
}
