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
#include "ktx1_guest_helper.h"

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

static void build_tile_and_sprites(uint32_t *tiles, uint32_t *sprites, uint32_t *vig,
                                   uint32_t *spr_straight, uint32_t *vig_straight) {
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
                if (spr_straight) {
                    spr_straight[y * (SPRITE_SZ * 4) + k * SPRITE_SZ + x] = (a << 24) | (r << 16) | (g << 8) | b;
                }
            }
        }
    }
    for (int i = 0; i < 128 * 128; ++i) {
        vig[i] = 0x40101824u;
        if (vig_straight) vig_straight[i] = 0xff101824u;
    }
}

static int32_t kbt1_submit_batch(struct kbt1_cmd_v1 *cmds, uint32_t count, uint32_t *back_bits,
                                 uint32_t req_flags, int frame) {
    struct kbt1_batch_req_v1 req;
    memset(&req, 0, sizeof(req));
    req.magic = KBT1_MAGIC;
    req.version = KBT1_VERSION;
    req.cmd_count = count;
    req.dst_fmt = KBT1_FMT_BGRA;
    req.cmds_va = (uint64_t)(uintptr_t)cmds;
    req.dst_dib_va = (uint64_t)(uintptr_t)back_bits;
    req.dst_width = FB_W;
    req.dst_height = FB_H;
    req.dst_stride = (uint32_t)FB_W * 4u;
    req.flags = req_flags;
    req.clip_x0 = 0;
    req.clip_y0 = 0;
    req.clip_x1 = FB_W;
    req.clip_y1 = FB_H;
    int32_t rc = kwfex_coarse_submit(
        KWFEX_COARSE_OP_KBT1_EXEC_BATCH, (uint64_t)(uintptr_t)&req, 0u, 0u);
    if (rc != 0) {
        fprintf(stderr, "KBT1_EXEC_BATCH failed frame=%d count=%u rc=%d\n",
                frame, (unsigned)count, (int)rc);
    }
    return rc;
}

int main(int argc, char **argv) {
    int coarse_batch = 0;
    int coarse_text = 0;
    int num_frames = NUM_FRAMES;
    const char *font_path = NULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--init-only") == 0) {
            puts("REAL_APP_GAME2D_INIT_ONLY=PASS");
            fflush(stdout);
            return 0;
        }
        if (strcmp(argv[i], "--coarse-batch") == 0) {
            coarse_batch = 1;
        } else if (strcmp(argv[i], "--coarse-text") == 0) {
            coarse_text = 1;
        } else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v < 1 || v > 1200) {
                fprintf(stderr, "invalid --frames: %d (expected 1..1200)\n", v);
                return 1;
            }
            num_frames = v;
        } else if (strcmp(argv[i], "--font-path") == 0 && i + 1 < argc) {
            font_path = argv[++i];
        }
    }

    LARGE_INTEGER freq, t_start, t_end, f0, f1, p0, p1, s0, s1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t_start);
    double setup_and_teardown_ms = 0.0;

    QueryPerformanceCounter(&s0);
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

    uint32_t *spr_straight = NULL, *vig_straight = NULL;
    if (coarse_batch) {
        spr_straight = (uint32_t *)malloc((size_t)SPRITE_SZ * 4u * SPRITE_SZ * sizeof(uint32_t));
        vig_straight = (uint32_t *)malloc((size_t)128u * 128u * sizeof(uint32_t));
        if (!spr_straight || !vig_straight) return 4;
    }
    build_tile_and_sprites(tile_bits, spr_bits, vig_bits, spr_straight, vig_straight);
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

    uint64_t ktx1_face = 0u;
    uint8_t *ktx1_font_buf = NULL;
    uint32_t ktx1_font_len = 0u;
    uint64_t coarse_calls = 0, coarse_text_calls = 0;
    uint32_t ktx1_glyphs = 0, ktx1_hits = 0, ktx1_misses = 0;
    if (coarse_text) {
        if (ktx1_load_default_font(font_path, &ktx1_face, &ktx1_font_buf, &ktx1_font_len) != 0) {
            return 10;
        }
        ++coarse_calls;
    }
    QueryPerformanceCounter(&s1);
    setup_and_teardown_ms += qpc_ms(s0, s1, freq);

    double physics_ai_ms = 0.0, tilemap_bg_ms = 0.0, sprite_blend_ms = 0.0;
    double hud_text_ms = 0.0, present_ms = 0.0;
    double *frame_ms = (double *)malloc(sizeof(double) * (size_t)num_frames);
    if (!frame_ms) return 5;
    uint64_t bitblt_calls = 0, alpha_calls = 0, text_calls = 0, patblt_calls = 0;
    const uint32_t hud_fg_argb = 0xff000000u | (230u << 16) | (240u << 8) | 255u;
    uint32_t score = 0;
    uint64_t checksum_state = 0;
    BLENDFUNCTION bf_spr = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    BLENDFUNCTION bf_hit = { AC_SRC_OVER, 0, 180, 0 };
    struct kbt1_cmd_v1 kbt_cmds[KBT1_MAX_CMDS];

    for (int f = 0; f < num_frames; ++f) {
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

        int cam_x = (f * 4) % (TILE_SZ * 4);
        int hp_w = 120 - (f % 40);

        if (coarse_batch) {
            /* 2-3-4a. Opt-in KBT1 coarse display-list batch (TRUE 1-call/frame for f > 0):
             *   f==0: 240 tile blits -> KBT1, then 48 premul sprites + 1 vig + 2 HUD rects -> KBT1
             *   f>0:  1 KBT1_CMD_SCROLL_SELF + 15 strips + 48 premul sprites + 1 vig + 2 HUD rects
             *         = 67 cmds in ONE KBT1_EXEC_BATCH hypercall (0 GDI BitBlt pan calls!). */
            QueryPerformanceCounter(&p0);
            if (f == 0) {
                uint32_t tc = 0u;
                for (int ty = 32; ty < FB_H; ty += TILE_SZ) {
                    for (int tx = 0; tx < FB_W; tx += TILE_SZ) {
                        int tid = ((tx / TILE_SZ) + (ty / TILE_SZ)) & 3;
                        struct kbt1_cmd_v1 *c = &kbt_cmds[tc++];
                        memset(c, 0, sizeof(*c));
                        c->op = KBT1_CMD_BLIT_OPAQUE;
                        c->dst_x = tx;
                        c->dst_y = ty;
                        c->width = TILE_SZ;
                        c->height = TILE_SZ;
                        c->src_fmt = KBT1_FMT_BGRA;
                        c->src_va = (uint64_t)(uintptr_t)tile_bits;
                        c->src_stride = (uint32_t)TILE_SZ * 4u * 4u;
                        c->src_x = (uint32_t)(tid * TILE_SZ);
                        c->src_y = 0u;
                        c->src_atlas_w = (uint32_t)TILE_SZ * 4u;
                        c->src_atlas_h = (uint32_t)TILE_SZ;
                    }
                }
                GdiFlush();
                if (kbt1_submit_batch(kbt_cmds, tc, back_bits, KBT1_FLAG_SKIP_INIT_READ, f) != 0) return 9;
                ++coarse_calls;
                bitblt_calls += tc;
            }
            QueryPerformanceCounter(&p1);
            tilemap_bg_ms += qpc_ms(p0, p1, freq);

            QueryPerformanceCounter(&p0);
            uint32_t nc = 0u;
            if (f > 0) {
                /* Sync any prior GDI HUD TextOutA before KBT1 reads back_bits */
                if (!coarse_text) GdiFlush();
                struct kbt1_cmd_v1 *sc = &kbt_cmds[nc++];
                memset(sc, 0, sizeof(*sc));
                sc->op = KBT1_CMD_SCROLL_SELF;
                sc->dst_x = 0;
                sc->dst_y = 32;
                sc->src_x = 4u;
                sc->src_y = 32u;
                sc->width = (uint32_t)(FB_W - 4);
                sc->height = (uint32_t)(FB_H - 32);
                ++bitblt_calls;
                for (int ty = 32; ty < FB_H; ty += TILE_SZ) {
                    int tid = ((cam_x / TILE_SZ) + (ty / TILE_SZ)) & 3;
                    struct kbt1_cmd_v1 *c = &kbt_cmds[nc++];
                    memset(c, 0, sizeof(*c));
                    c->op = KBT1_CMD_BLIT_OPAQUE;
                    c->dst_x = FB_W - 4;
                    c->dst_y = ty;
                    c->width = 4u;
                    c->height = TILE_SZ;
                    c->src_fmt = KBT1_FMT_BGRA;
                    c->src_va = (uint64_t)(uintptr_t)tile_bits;
                    c->src_stride = (uint32_t)TILE_SZ * 4u * 4u;
                    c->src_x = (uint32_t)(tid * TILE_SZ + (cam_x & 27));
                    c->src_y = 0u;
                    c->src_atlas_w = (uint32_t)TILE_SZ * 4u;
                    c->src_atlas_h = (uint32_t)TILE_SZ;
                    ++bitblt_calls;
                }
            }
            for (int i = 0; i < NUM_ENTITIES; ++i) {
                struct kbt1_cmd_v1 *c = &kbt_cmds[nc++];
                memset(c, 0, sizeof(*c));
                int is_hit = (((i + f) & 15) == 0);
                c->op = KBT1_CMD_BLIT_PREMUL_ALPHA;
                c->flags = is_hit ? (KBT1_PREMUL_FLAG_CONST_ONLY | 180u) : 255u;
                c->dst_x = ents[i].x >> 16;
                c->dst_y = ents[i].y >> 16;
                c->width = SPRITE_SZ;
                c->height = SPRITE_SZ;
                c->src_fmt = KBT1_FMT_BGRA;
                c->src_va = (uint64_t)(uintptr_t)spr_bits;
                c->src_stride = (uint32_t)SPRITE_SZ * 4u * 4u;
                c->src_x = ents[i].kind * (uint32_t)SPRITE_SZ;
                c->src_y = 0u;
                c->src_atlas_w = (uint32_t)SPRITE_SZ * 4u;
                c->src_atlas_h = (uint32_t)SPRITE_SZ;
                ++alpha_calls;
            }
            {
                struct kbt1_cmd_v1 *c = &kbt_cmds[nc++];
                memset(c, 0, sizeof(*c));
                c->op = KBT1_CMD_BLIT_PREMUL_ALPHA;
                c->flags = KBT1_PREMUL_FLAG_CONST_ONLY | 180u;
                c->dst_x = 0;
                c->dst_y = 32;
                c->width = 128u;
                c->height = 128u;
                c->src_fmt = KBT1_FMT_BGRA;
                c->src_va = (uint64_t)(uintptr_t)vig_bits;
                c->src_stride = 128u * 4u;
                c->src_x = 0u;
                c->src_y = 0u;
                c->src_atlas_w = 128u;
                c->src_atlas_h = 128u;
                ++alpha_calls;
            }
            {
                struct kbt1_cmd_v1 *c = &kbt_cmds[nc++];
                memset(c, 0, sizeof(*c));
                c->op = KBT1_CMD_SOLID_RECT;
                c->dst_x = 0;
                c->dst_y = 0;
                c->width = FB_W;
                c->height = 32u;
                /* Win32 FillRect/PatBlt on 32bpp BI_RGB DIB writes alpha byte 0x00. */
                c->color_argb = (18u << 16) | (24u << 8) | 34u;
                ++patblt_calls;
            }
            {
                struct kbt1_cmd_v1 *c = &kbt_cmds[nc++];
                memset(c, 0, sizeof(*c));
                c->op = KBT1_CMD_SOLID_RECT;
                c->dst_x = 360;
                c->dst_y = 8;
                c->width = (uint32_t)hp_w;
                c->height = 16u;
                c->color_argb = (60u << 16) | (200u << 8) | 110u;
                ++patblt_calls;
            }
            if (kbt1_submit_batch(kbt_cmds, nc, back_bits, 0u, f) != 0) return 9;
            ++coarse_calls;
            QueryPerformanceCounter(&p1);
            sprite_blend_ms += qpc_ms(p0, p1, freq);

            QueryPerformanceCounter(&p0);
            char hud[64];
            int hn = snprintf(hud, sizeof(hud), "FRAME %02d/%d  SCORE %06u  ENT %d",
                              f + 1, num_frames, score, NUM_ENTITIES);
            if (coarse_text) {
                if (ktx1_draw_ascii_run(ktx1_face, 13u, hud_fg_argb, 12, 9, hud, hn,
                                        back_bits, FB_W, FB_H, &ktx1_glyphs, &ktx1_hits, &ktx1_misses) != 0) {
                    return 11;
                }
                ++coarse_calls; ++coarse_text_calls;
            } else {
                TextOutA(back_dc, 12, 9, hud, hn);
            }
            ++text_calls;
            QueryPerformanceCounter(&p1);
            hud_text_ms += qpc_ms(p0, p1, freq);
        } else {
            /* 2. Scrolling tilemap background */
            QueryPerformanceCounter(&p0);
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
            RECT hp_rc = { 360, 8, 360 + hp_w, 24 };
            FillRect(back_dc, &hp_rc, hp_ok); ++patblt_calls;
            char hud[64];
            int hn = snprintf(hud, sizeof(hud), "FRAME %02d/%d  SCORE %06u  ENT %d",
                              f + 1, num_frames, score, NUM_ENTITIES);
            if (coarse_text) {
                GdiFlush();
                if (ktx1_draw_ascii_run(ktx1_face, 13u, hud_fg_argb, 12, 9, hud, hn,
                                        back_bits, FB_W, FB_H, &ktx1_glyphs, &ktx1_hits, &ktx1_misses) != 0) {
                    return 11;
                }
                ++coarse_calls; ++coarse_text_calls;
            } else {
                TextOutA(back_dc, 12, 9, hud, hn);
            }
            ++text_calls;
            QueryPerformanceCounter(&p1);
            hud_text_ms += qpc_ms(p0, p1, freq);
        }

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

    double *sorted = (double *)malloc(sizeof(double) * (size_t)num_frames);
    if (!sorted) {
        free(frame_ms);
        return 6;
    }
    memcpy(sorted, frame_ms, sizeof(double) * (size_t)num_frames);
    qsort(sorted, (size_t)num_frames, sizeof(double), cmp_double);
    double p50_ms = sorted[num_frames / 2];
    double p95_ms = sorted[(num_frames * 95) / 100];
    free(sorted);
    free(frame_ms);

    char fb_sha[65];
    ksha256_hex(front_bits, (size_t)FB_W * FB_H * 4u, fb_sha);

    QueryPerformanceCounter(&s0);
    if (coarse_text) {
        ktx1_done_font(ktx1_face, ktx1_font_buf);
        ++coarse_calls;
    }
    free(spr_straight);
    free(vig_straight);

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
    QueryPerformanceCounter(&s1);
    setup_and_teardown_ms += qpc_ms(s0, s1, freq);

    QueryPerformanceCounter(&t_end);
    double total_workload_ms = qpc_ms(t_start, t_end, freq);
    double accounted_ms = physics_ai_ms + tilemap_bg_ms + sprite_blend_ms +
                          hud_text_ms + present_ms + setup_and_teardown_ms;
    double untimed_other_ms = total_workload_ms > accounted_ms ? (total_workload_ms - accounted_ms) : 0.0;
    double fps = total_workload_ms > 0.0 ? (1000.0 * (double)num_frames) / total_workload_ms : 0.0;

    const char *mode_str = (coarse_batch && coarse_text) ? "coarse_kbt1+ktx1"
                         : coarse_batch ? "coarse_kbt1"
                         : coarse_text ? "coarse_ktx1"
                         : "gdi_default";

    printf("REAL_APP_GAME2D_RESULT {\"workload\":\"game2d_loop_app\",\"mode\":\"%s\",\"fb_w\":%d,\"fb_h\":%d,\"frames\":%d,\"entities\":%d,"
           "\"physics_ai_ms\":%.4f,\"tilemap_bg_ms\":%.4f,\"sprite_blend_ms\":%.4f,"
           "\"hud_text_ms\":%.4f,\"present_ms\":%.4f,\"setup_and_teardown_ms\":%.4f,"
           "\"untimed_other_ms\":%.4f,\"total_workload_ms\":%.4f,"
           "\"p50_frame_ms\":%.4f,\"p95_frame_ms\":%.4f,\"fps\":%.2f,"
           "\"bitblt_calls\":%llu,\"alpha_calls\":%llu,\"text_calls\":%llu,\"patblt_calls\":%llu,"
           "\"coarse_calls\":%llu,\"coarse_text_calls\":%llu,\"ktx1_glyphs_drawn\":%u,"
           "\"ktx1_cache_hits\":%u,\"ktx1_cache_misses\":%u,"
           "\"score\":%u,\"checksum_state\":\"0x%llx\",\"final_fb_sha256\":\"%s\"}\n",
           mode_str,
           FB_W, FB_H, num_frames, NUM_ENTITIES,
           physics_ai_ms, tilemap_bg_ms, sprite_blend_ms,
           hud_text_ms, present_ms, setup_and_teardown_ms,
           untimed_other_ms, total_workload_ms,
           p50_ms, p95_ms, fps,
           (unsigned long long)bitblt_calls, (unsigned long long)alpha_calls,
           (unsigned long long)text_calls, (unsigned long long)patblt_calls,
           (unsigned long long)coarse_calls, (unsigned long long)coarse_text_calls,
           ktx1_glyphs, ktx1_hits, ktx1_misses,
           score, (unsigned long long)checksum_state, fb_sha);
    fflush(stdout);
    return 0;
}
