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

typedef struct { int32_t left, top, right, bottom; } test_rect_t;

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
    uint32_t *src = mmap(NULL, BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dst == MAP_FAILED || dst2 == MAP_FAILED || dst3 == MAP_FAILED || src == MAP_FAILED) return 2;

    for (size_t i = 0; i < N; ++i) {
        dst[i] = 0xff112233u ^ (uint32_t)(i * 13u);
        dst2[i] = 0xff223344u ^ (uint32_t)(i * 17u);
        dst3[i] = 0xff334455u ^ (uint32_t)(i * 19u);
        src[i] = 0xc0445566u ^ (uint32_t)(i * 7u);
    }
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

        /* 2. copy_rect overlap scroll */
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
        _exit(0);
    }

    int wstatus = 0;
    if (waitpid(pid, &wstatus, 0) != pid || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        fprintf(stderr, "child failed status=0x%x\n", wstatus);
        return 4;
    }
    if (dst[0] != saved0 || dst2[0] != saved2 || dst3[0] != saved3 || dst[N - 1] != saved_last) {
        fprintf(stderr, "parent COW corrupted!\n");
        return 5;
    }
    printf("Z2_LIVE_VTABLE_M1_COW_FORK_PASS=1 parent_intact=1\n");
    fflush(stdout);
    return 0;
}
