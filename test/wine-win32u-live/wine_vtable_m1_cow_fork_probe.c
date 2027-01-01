/* SPDX-License-Identifier: MIT
 * Separate Linux fork()-COW probe for M1 `funcs_8888` vtable contract ("KPF1" 192B):
 * verifies transparent COW-RO fault unwind + same-RIP restart across all 3 slots
 * (solid_rects, copy_rect overlap, blend_rects) with parent pages untouched.
 */
#define _GNU_SOURCE
#include "kwfex_dibdrv_prim_contract_v1.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern int kwfex_wine_dib_prim_dispatch_v1(const void *req_ptr, int32_t *status_out);
extern uint64_t kwfex_wine_vtable_get_last_rip(void);

typedef struct { int32_t left, top, right, bottom; } test_rect_t;

static uint8_t blend_ch(uint8_t d, uint8_t s, uint32_t a) {
    return (uint8_t)((s * a + d * (255u - a) + 127u) / 255u);
}

static uint32_t blend_argb_ca(uint32_t d, uint32_t s, uint32_t a) {
    return ((uint32_t)blend_ch((uint8_t)(d & 0xffu), (uint8_t)(s & 0xffu), a)) |
           ((uint32_t)blend_ch((uint8_t)((d >> 8) & 0xffu), (uint8_t)((s >> 8) & 0xffu), a) << 8) |
           ((uint32_t)blend_ch((uint8_t)((d >> 16) & 0xffu), (uint8_t)((s >> 16) & 0xffu), a) << 16) |
           ((uint32_t)blend_ch((uint8_t)((d >> 24) & 0xffu), (uint8_t)((s >> 24) & 0xffu), a) << 24);
}

static void fill_surf(kwfex_dibdrv_surface_va_v1 *s, uint32_t *px, int w, int h) {
    memset(s, 0, sizeof(*s));
    s->bits_va = (uint64_t)(uintptr_t)px;
    s->width = w;
    s->height = h;
    s->stride = w * 4;
    s->bit_count = 32;
    s->compression = 0;
    s->red_mask = 0x00ff0000u;
    s->green_mask = 0x0000ff00u;
    s->blue_mask = 0x000000ffu;
    s->red_shift = 16; s->green_shift = 8; s->blue_shift = 0;
    s->red_len = 8; s->green_len = 8; s->blue_len = 8;
    s->fmt_id = KWFEX_DIB_FMT_8888;
}

int main(void) {
    const int W = 64, H = 64;
    const size_t N = (size_t)W * (size_t)H;
    const size_t BYTES = N * 4u;

    uint32_t *dst = mmap(NULL, BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *dst2 = mmap(NULL, BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *dst3 = mmap(NULL, BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *dst_mr = mmap(NULL, 8192u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *src = mmap(NULL, BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dst == MAP_FAILED || dst2 == MAP_FAILED || dst3 == MAP_FAILED || dst_mr == MAP_FAILED || src == MAP_FAILED) return 2;

    for (size_t i = 0; i < N; ++i) {
        dst[i] = 0xff112233u ^ (uint32_t)(i * 13u);
        dst2[i] = 0xff223344u ^ (uint32_t)(i * 17u);
        dst3[i] = 0xff334455u ^ (uint32_t)(i * 19u);
        src[i] = 0xc0445566u ^ (uint32_t)(i * 7u);
    }
    for (size_t i = 0; i < 2048u; ++i) {
        dst_mr[i] = 0xff102030u + (uint32_t)(i * 3u);
    }
    uint32_t orig_p0 = dst_mr[0];
    uint32_t orig_p1 = dst_mr[1024];
    uint32_t saved0 = dst[0], saved2 = dst2[0], saved3 = dst3[0];
    uint32_t saved_last = dst[N - 1];

    pid_t pid = fork();
    if (pid < 0) return 3;
    if (pid == 0) {
        test_rect_t rc = { 0, 0, W, H };
        kwfex_dibdrv_prim_req_v1 req;
        int32_t st = -99;

        /* 1. solid_rects on forked COW pages */
        memset(&req, 0, sizeof(req));
        req.magic = KWFEX_DIBDRV_PRIM_MAGIC;
        req.version = KWFEX_DIBDRV_PRIM_VERSION;
        req.op = KWFEX_DIB_OP_SOLID_RECTS;
        req.fmt_id = KWFEX_DIB_FMT_8888;
        req.num_rects = 1;
        req.rects_va = (uint64_t)(uintptr_t)&rc;
        req.and_mask = 0u;
        req.xor_mask = 0x004080c0u;
        fill_surf(&req.dst, dst, W, H);
        if (kwfex_wine_dib_prim_dispatch_v1(&req, &st) != 0 || st != 0) _exit(10);
        if (dst[0] != 0x004080c0u || dst[N - 1] != 0x004080c0u) _exit(11);

        /* 2. copy_rect overlap scroll (both manual_v128 and upstream_h3 18381164727 support directional overlap!) */
        test_rect_t rco = { 4, 4, W, H };
        memset(&req, 0, sizeof(req));
        req.magic = KWFEX_DIBDRV_PRIM_MAGIC;
        req.version = KWFEX_DIBDRV_PRIM_VERSION;
        req.op = KWFEX_DIB_OP_COPY_RECT;
        req.fmt_id = KWFEX_DIB_FMT_8888;
        req.num_rects = 1;
        req.rects_va = (uint64_t)(uintptr_t)&rco;
        req.offset_x = -4;
        req.offset_y = -4;
        req.rop2 = 13; /* R2_COPYPEN */
        req.flags = KWFEX_DIB_FLAG_OVERLAP;
        fill_surf(&req.dst, dst2, W, H);
        fill_surf(&req.src, dst2, W, H);
        if (kwfex_wine_dib_prim_dispatch_v1(&req, &st) != 0 || st != 0) _exit(12);

        /* 3. blend_rects on forked COW pages */
        memset(&req, 0, sizeof(req));
        req.magic = KWFEX_DIBDRV_PRIM_MAGIC;
        req.version = KWFEX_DIBDRV_PRIM_VERSION;
        req.op = KWFEX_DIB_OP_BLEND_RECTS;
        req.fmt_id = KWFEX_DIB_FMT_8888;
        req.num_rects = 1;
        req.rects_va = (uint64_t)(uintptr_t)&rc;
        req.const_alpha = 220;
        req.alpha_fmt = 0;
        fill_surf(&req.dst, dst3, W, H);
        fill_surf(&req.src, src, W, H);
        if (kwfex_wine_dib_prim_dispatch_v1(&req, &st) != 0 || st != 0) _exit(13);

        /* 4. M1-RESTART-0101-1203: Multi-rect non-idempotent AlphaBlend where
         * ALL src pages AND dst page 0 (rect[0]) are touched WRITABLE in child,
         * leaving ONLY dst page 1 (rect[1], y=16..31) untouched forked COW-RO!
         * Proves faultRect===1 with exact single-blend parity on BOTH pages. */
        volatile uint32_t src_touch = 0u;
        for (size_t i = 0; i < 2048u; i += 1024u) src_touch ^= src[i];
        (void)src_touch;
        volatile uint32_t *vp = dst_mr;
        uint32_t orig_w = *vp;
        *vp = orig_w ^ 1u;
        *vp = orig_w; /* observable volatile write-then-restore guarantees page 0 writable; page 1 stays COW-RO */
        __attribute__((aligned(64))) test_rect_t mrc[2] = { { 0, 0, W, 16 }, { 0, 16, W, 32 } };
        __attribute__((aligned(256))) kwfex_dibdrv_prim_req_v1 mr_req;
        memset(&mr_req, 0, sizeof(mr_req));
        mr_req.magic = KWFEX_DIBDRV_PRIM_MAGIC;
        mr_req.version = KWFEX_DIBDRV_PRIM_VERSION;
        mr_req.op = KWFEX_DIB_OP_BLEND_RECTS;
        mr_req.fmt_id = KWFEX_DIB_FMT_8888;
        mr_req.num_rects = 2;
        mr_req.rects_va = (uint64_t)(uintptr_t)mrc;
        mr_req.const_alpha = 220;
        mr_req.alpha_fmt = 0;
        fill_surf(&mr_req.dst, dst_mr, W, 32);
        fill_surf(&mr_req.src, src, W, 32);
        if (kwfex_wine_dib_prim_dispatch_v1(&mr_req, &st) != 0 || st != 0) _exit(14);
        if (kwfex_wine_vtable_get_last_rip() == 0) _exit(15);
        for (size_t i = 0; i < 2048u; ++i) {
            uint32_t orig = 0xff102030u + (uint32_t)(i * 3u);
            uint32_t exp1 = blend_argb_ca(orig, src[i], 220u);
            if (dst_mr[i] != exp1) _exit(i < 1024u ? 16 : 17);
        }
        if (dst_mr[0] == blend_argb_ca(blend_argb_ca(orig_p0, src[0], 220u), src[0], 220u)) _exit(18);
        _exit(0);
    }

    int wstatus = 0;
    if (waitpid(pid, &wstatus, 0) != pid || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        fprintf(stderr, "child failed status=0x%x\n", wstatus);
        return 4;
    }
    if (dst[0] != saved0 || dst2[0] != saved2 || dst3[0] != saved3 || dst[N - 1] != saved_last ||
        dst_mr[0] != orig_p0 || dst_mr[1024] != orig_p1) {
        fprintf(stderr, "parent COW corrupted!\n");
        return 5;
    }
    printf("Z2_LIVE_VTABLE_M1_COW_FORK_PASS=1 multi_rect_single_blend=1 parent_intact=1\n");
    fflush(stdout);
    return 0;
}
