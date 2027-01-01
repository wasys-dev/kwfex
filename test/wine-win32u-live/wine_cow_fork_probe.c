/* SPDX-License-Identifier: MIT
 * Real live Linux fork-COW Wine AlphaBlend probe for C2 #118 + H3 #111:
 *   - Allocates 3-page (12 KiB) dst DIB and 3-page src DIB (stride = 4096 B,
 *     so row 0 -> page 0, row 1 -> page 1, row 2 -> page 2).
 *   - Forks parent & child:
 *       * Parent waits and verifies ALL 3 dst pages remain 100% intact.
 *       * Child writes ONLY untouched sentinel dst[1023] = 0xdeadbeefu on page 0
 *         (so page 0 is warm-writable while pages 1 & 2 remain genuine Linux
 *         fork-COW read-only PTEs!).
 *       * Child executes ONE AlphaBlend call (v8888, then v32) spanning rows 0..2
 *         with NO pretouch, NO manual retry, and NO mprotect hack!
 *       * Row k > 0 hits a real Linux fork-COW write fault -> Phase-1 preflight
 *         must unwind BEFORE row 0 blends -> transparent same-RIP restart ->
 *         exact Wine 11.0 primitives.c:4655 (+127)/255 pixel parity (zero double-blend!).
 */
#define _GNU_SOURCE
#include "kwfex_wine_dib_blend_contract_v1.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern uint32_t kwfex_wine_blend_submit_v1(const struct kwfex_wine_blend_req_v1 *req);

static uint32_t expected_blend_8888(uint32_t dst, uint32_t src) {
    uint32_t sa = (src >> 24) & 0xffu;
    uint32_t inv = 255u - sa;
    uint32_t r = ((src >> 16) & 0xffu) + ((((dst >> 16) & 0xffu) * inv + 127u) / 255u);
    uint32_t g = ((src >> 8) & 0xffu) + ((((dst >> 8) & 0xffu) * inv + 127u) / 255u);
    uint32_t b = (src & 0xffu) + (((dst & 0xffu) * inv + 127u) / 255u);
    uint32_t a = sa + ((((dst >> 24) & 0xffu) * inv + 127u) / 255u);
    if (r > 255u) r = 255u;
    if (g > 255u) g = 255u;
    if (b > 255u) b = 255u;
    if (a > 255u) a = 255u;
    return (a << 24) | (r << 16) | (g << 8) | b;
}

static uint32_t expected_blend_const_alpha(uint32_t dst, uint32_t src, uint32_t alpha) {
    /* Exact Wine 11.0 db11d0fe primitives.c:4627 blend_argb_constant_alpha() */
    uint32_t inv = 255u - alpha;
    uint32_t b = ((src & 0xffu) * alpha + (dst & 0xffu) * inv + 127u) / 255u;
    uint32_t g = (((src >> 8) & 0xffu) * alpha + ((dst >> 8) & 0xffu) * inv + 127u) / 255u;
    uint32_t r = (((src >> 16) & 0xffu) * alpha + ((dst >> 16) & 0xffu) * inv + 127u) / 255u;
    uint32_t a = (((src >> 24) & 0xffu) * alpha + ((dst >> 24) & 0xffu) * inv + 127u) / 255u;
    return (a << 24) | (r << 16) | (g << 8) | b;
}

static int run_cow_case_ex(uint32_t variant, uint8_t sca, uint8_t af, const char *label) {
    const size_t bytes = 3u * 4096u;
    uint32_t *dst = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *src = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dst == MAP_FAILED || src == MAP_FAILED) return 10;

    const uint32_t init_dst = 0xff204060u;
    const uint32_t init_src = 0x80a05020u;
    for (size_t i = 0; i < bytes / 4u; ++i) {
        dst[i] = init_dst;
        src[i] = init_src;
    }

    pid_t pid = fork();
    if (pid < 0) return 11;
    if (pid == 0) {
        /* Make ONLY page 0 writable (outside rect width=16 px); pages 1 & 2 stay COW-RO! */
        dst[1023] = 0xdeadbeefu;

        struct kwfex_wine_rect_v1 rect = { 0, 0, 16, 3 };
        struct kwfex_wine_blend_req_v1 req;
        memset(&req, 0, sizeof(req));
        req.magic = KWFEX_WINE_BLEND_MAGIC;
        req.version = KWFEX_WINE_BLEND_VERSION;
        req.variant = variant;
        req.num_rects = 1;
        req.rects_va = (uint64_t)(uintptr_t)&rect;
        req.blend_op = 0;
        req.source_constant_alpha = sca;
        req.alpha_format = af;
        req.dst.bits_va = (uint64_t)(uintptr_t)dst;
        req.dst.width = 16;
        req.dst.height = 3;
        req.dst.stride = 4096;
        req.dst.bit_count = 32;
        req.dst.compression = 0; /* BI_RGB */
        req.dst.red_mask = 0x00ff0000u;
        req.dst.green_mask = 0x0000ff00u;
        req.dst.blue_mask = 0x000000ffu;
        req.dst.red_shift = 16;
        req.dst.green_shift = 8;
        req.dst.blue_shift = 0;
        req.dst.red_len = 8;
        req.dst.green_len = 8;
        req.dst.blue_len = 8;
        req.src = req.dst;
        req.src.bits_va = (uint64_t)(uintptr_t)src;

        uint32_t st = kwfex_wine_blend_submit_v1(&req);
        if (st != KWFEX_WINE_BLEND_OK) {
            fprintf(stderr, "COW_SUBMIT_FAIL %s st=%u\n", label, st);
            _exit(20);
        }

        /* Real Wine 11.0 blend_rects_32 (rgb_to_pixel_masks) writes
         * (r<<r_shift)|(g<<g_shift)|(b<<b_shift) with top byte 0x00 (no alpha mask). */
        uint32_t exp = (af & 1u)
            ? expected_blend_8888(init_dst, init_src)
            : expected_blend_const_alpha(init_dst, init_src, sca);
        if (variant == KWFEX_WINE_DIB_BLEND_32) exp &= 0x00ffffffu;
        for (int y = 0; y < 3; ++y) {
            for (int x = 0; x < 16; ++x) {
                uint32_t got = dst[(size_t)y * 1024u + (size_t)x];
                if (got != exp) {
                    fprintf(stderr, "COW_MISMATCH %s y=%d x=%d got=0x%08x exp=0x%08x\n", label, y, x, got, exp);
                    _exit(21);
                }
            }
        }
        if (dst[1023] != 0xdeadbeefu) _exit(22);
        _exit(0);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return 12;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 13;

    for (size_t i = 0; i < bytes / 4u; ++i) {
        if (dst[i] != init_dst) {
            fprintf(stderr, "PARENT_CORRUPT %s idx=%zu got=0x%08x\n", label, i, dst[i]);
            return 14;
        }
    }
    munmap(dst, bytes);
    munmap(src, bytes);
    printf("Z2_LIVE_COW_CASE=%s pretouch=0 manual_retry=0 x86_fb=0 zero_double_blend=1 pixel_exact=1 parent_intact=1 child_exit=0 PASS\n", label);
    return 0;
}

static int run_cow_case(uint32_t variant, const char *label) {
    return run_cow_case_ex(variant, 255u, 1u, label);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--e-auto-only") == 0) {
        int rc = run_cow_case_ex(KWFEX_WINE_DIB_BLEND_8888, 220u, 0u, "cow_e_auto_v8888_sca220_af0");
        if (rc != 0) return rc;
        printf("Z2_LIVE_E_AUTO_COW_FORK_PASS=1\n");
        return 0;
    }
    int rc = run_cow_case(KWFEX_WINE_DIB_BLEND_8888, "cow_v8888_row_k");
    if (rc != 0) return rc;
    rc = run_cow_case(KWFEX_WINE_DIB_BLEND_32, "cow_v32_row_k");
    if (rc != 0) return rc;
    printf("Z2_LIVE_WINE_COW_FORK_PASS=1\n");
    return 0;
}
