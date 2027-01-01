/* SPDX-License-Identifier: MIT */
/* Static x86-64 /init for live KDF1 BitBlt, AlphaBlend and PatBlt checks. */
#define _GNU_SOURCE
#include "kwfex_dibdrv_driver_contract_v1.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error "KDF1 live init requires x86-64"
#endif

enum {
    PAGE_BYTES = 4096, SURFACE_PAGES = 5, SURFACE_PAD = 128,
    WIDTH = 64, HEIGHT = 64, STRIDE = WIDTH * 4,
    LEFT = 4, TOP = 12, RIGHT = 48, BOTTOM = 56,
    SRCCOPY_ROP = 0x00cc0020,
    BLEND_ALPHA = 128, BLEND_DST_SEED = 0x123456, BLEND_SRC_SEED = 0xabcdef,
    CONST_DST_SEED = 0x223344, CONST_SRC_SEED = 0x556677,
    PAT_LEFT = 7, PAT_TOP = 9, PAT_RIGHT = 37, PAT_BOTTOM = 39,
    PATCOPY_ROP = 0x00f00021, PAT_BRUSH_COLORREF = 0x0056a2e3,
    PAT_PIXEL = 0x00e3a256, PAT_DST_SEED = 0x778899,
    PAIR_BOTTOM1 = 15, PAIR_TOP2 = 24, PAIR_BOTTOM2 = 40,
    WITNESS_OFFSET = SURFACE_PAD + TOP * STRIDE + LEFT * 4,
};

/* Same CPUID transport as the C2 provider; the argument tag selects KDF1. */
struct call_envelope {
    uint32_t magic, version, op, args_bytes;
    uint64_t args_va, result_va;
};
struct call_args {
    uint64_t a0, a1, a2;
    uint32_t a3, a4;
    uint64_t a5;
};
_Static_assert(sizeof(struct call_envelope) == 32, "C2 envelope size");
_Static_assert(sizeof(struct call_args) == 40, "C2 arguments size");

static int32_t submit_kdf1_count(const kwfex_dibdrv_drv_req_v1 *req, void *scratch, uint32_t count)
{
    struct call_args args = { KWFEX_DIBDRV_DRV_MAGIC, (uintptr_t)req,
                              (uintptr_t)scratch, count, 0, 0 };
    uint64_t result = 0;
    struct call_envelope env = {
        0x4b574654u, 1u, 1u, sizeof(args), (uintptr_t)&args, (uintptr_t)&result,
    };
    register uint64_t ax __asm__("rax") = 0x40004b57ULL;
    register uint64_t bx __asm__("rbx") = 1;
    register uint64_t cx __asm__("rcx") = 0x4b564b32ULL;
    register uint64_t dx __asm__("rdx") = (uintptr_t)&env;
    register uint64_t si __asm__("rsi") = (uintptr_t)&result;
    register uint64_t di __asm__("rdi") = 2;
    register uint64_t r8 __asm__("r8") = 0;
    register uint64_t r9 __asm__("r9") = 0;
    register uint64_t r10 __asm__("r10") = 0;
    __asm__ volatile("cpuid"
        : "+r"(ax), "+r"(bx), "+r"(cx), "+r"(dx), "+r"(si), "+r"(di),
          "+r"(r8), "+r"(r9), "+r"(r10)
        : : "r11", "memory", "cc");
    if (dx != 1) {
        fprintf(stderr, "KDF1_LIVE_TRANSPORT_FAIL rdx=%llu\n", (unsigned long long)dx);
        return -10000;
    }
    return (int32_t)(uint32_t)ax;
}

static int32_t submit_kdf1(const kwfex_dibdrv_drv_req_v1 *req, void *scratch)
{
    return submit_kdf1_count(req, scratch, 0);
}

/* Guard both ends, and touch the accessible pages before using guest VAs. */
static unsigned char *guarded_pages(size_t pages, int shared)
{
    size_t len = (pages + 2) * PAGE_BYTES;
    int flags = MAP_ANONYMOUS | (shared ? MAP_SHARED : MAP_PRIVATE);
    unsigned char *base = mmap(NULL, len, PROT_NONE, flags, -1, 0);
    if (base == MAP_FAILED) { perror("KDF1_LIVE_mmap"); return NULL; }
    unsigned char *data = base + PAGE_BYTES;
    if (mprotect(data, pages * PAGE_BYTES, PROT_READ | PROT_WRITE) != 0) {
        perror("KDF1_LIVE_mprotect");
        return NULL;
    }
    memset(data, 0, pages * PAGE_BYTES);
    return data;
}

static unsigned char pattern(size_t i, uint32_t seed)
{
    uint32_t x = (uint32_t)i * 0x9e3779b1u + seed;
    x ^= x >> 16;
    x *= 0x85ebca6bu;
    return (unsigned char)(x ^ (x >> 13) ^ (x >> 24));
}

static void fill_region(unsigned char *p, uint32_t seed)
{
    for (size_t i = 0; i < SURFACE_PAGES * PAGE_BYTES; ++i) p[i] = pattern(i, seed);
}

/* Check every pixel and every byte of the surrounding canaries. */
static int check_region(const unsigned char *p, int copied, uint32_t seed, const char *phase)
{
    for (size_t i = 0; i < SURFACE_PAGES * PAGE_BYTES; ++i) {
        uint32_t expected_seed = seed;
        if (copied && i >= SURFACE_PAD && i < SURFACE_PAD + STRIDE * HEIGHT) {
            size_t offset = i - SURFACE_PAD;
            size_t y = offset / STRIDE, x_byte = offset % STRIDE;
            if (y >= TOP && y < BOTTOM && x_byte >= LEFT * 4 && x_byte < RIGHT * 4)
                expected_seed = 0x271828u;
        }
        unsigned char expected = pattern(i, expected_seed);
        if (p[i] != expected) {
            fprintf(stderr, "KDF1_LIVE_PIXEL_FAIL phase=%s offset=%zu got=%u expected=%u\n",
                    phase, i, (unsigned)p[i], (unsigned)expected);
            return 0;
        }
    }
    return 1;
}

static unsigned char request_image[2 * PAGE_BYTES];

static int run_copy(const kwfex_dibdrv_drv_req_v1 *req, unsigned char *scratch,
                    const unsigned char *dst, const unsigned char *src,
                    const unsigned char *request_pages, const char *phase)
{
    int32_t rc = submit_kdf1(req, scratch);
    if (rc != 0) {
        fprintf(stderr, "KDF1_LIVE_DISPATCH_FAIL phase=%s status=%d\n", phase, rc);
        return 0;
    }
    if (memcmp(request_pages, request_image, sizeof(request_image)) != 0) {
        fprintf(stderr, "KDF1_LIVE_REQUEST_MUTATED phase=%s\n", phase);
        return 0;
    }
    return check_region(dst, 1, 0x314159u, phase) &&
           check_region(src, 0, 0x271828u, "source");
}

static unsigned char blend_initial_byte(size_t i, uint32_t seed)
{
    if (i >= SURFACE_PAD && i < SURFACE_PAD + STRIDE * HEIGHT) {
        size_t pixel_byte = (i - SURFACE_PAD) % 4;
        if (pixel_byte == 3) return 255; /* Premultiplied, opaque input. */
        if (i >= WITNESS_OFFSET && i < WITNESS_OFFSET + 3) {
            static const unsigned char src_rgb[3] = {32, 128, 224};
            static const unsigned char dst_rgb[3] = {128, 64, 32};
            static const unsigned char const_src_rgb[3] = {1, 128, 224};
            static const unsigned char const_dst_rgb[3] = {2, 64, 32};
            if (seed == CONST_SRC_SEED) return const_src_rgb[pixel_byte];
            if (seed == CONST_DST_SEED) return const_dst_rgb[pixel_byte];
            return (seed == BLEND_SRC_SEED ? src_rgb : dst_rgb)[pixel_byte];
        }
    }
    return pattern(i, seed);
}

static void fill_blend_region(unsigned char *p, uint32_t seed)
{
    for (size_t i = 0; i < SURFACE_PAGES * PAGE_BYTES; ++i) p[i] = blend_initial_byte(i, seed);
}

/* Wine's premultiplied source alpha path rounds each product to /255.
 * Source alpha is 255, so the effective alpha is BLEND_ALPHA. */
static unsigned char blend_channel(unsigned char dst, unsigned char src)
{
    return (unsigned char)(((unsigned)src * BLEND_ALPHA + 127) / 255 +
                           ((unsigned)dst * (255 - BLEND_ALPHA) + 127) / 255);
}

static int check_blend_region(const unsigned char *p, uint32_t seed, int blended, const char *phase)
{
    for (size_t i = 0; i < SURFACE_PAGES * PAGE_BYTES; ++i) {
        unsigned char expected = blend_initial_byte(i, seed);
        if (blended && i >= SURFACE_PAD && i < SURFACE_PAD + STRIDE * HEIGHT) {
            size_t offset = i - SURFACE_PAD;
            size_t y = offset / STRIDE, x_byte = offset % STRIDE;
            if (y >= TOP && y < BOTTOM && x_byte >= LEFT * 4 && x_byte < RIGHT * 4) {
                if (seed == CONST_DST_SEED) {
                    unsigned src = blend_initial_byte(i, CONST_SRC_SEED);
                    /* No source alpha: round the weighted sum once. */
                    expected = (unsigned char)((src * BLEND_ALPHA +
                        (unsigned)expected * (255 - BLEND_ALPHA) + 127) / 255);
                } else {
                    expected = blend_channel(expected, blend_initial_byte(i, BLEND_SRC_SEED));
                }
            }
        }
        if (p[i] != expected) {
            fprintf(stderr, "KDF1_LIVE_BLEND_PIXEL_FAIL phase=%s offset=%zu got=%u expected=%u\n",
                    phase, i, (unsigned)p[i], (unsigned)expected);
            return 0;
        }
    }
    return 1;
}

static unsigned char blend_request_image[2 * PAGE_BYTES];

static int run_blend(const kwfex_dibdrv_drv_req_v1 *req, unsigned char *scratch,
                     const unsigned char *dst, const unsigned char *src,
                     const unsigned char *request_pages, const char *phase)
{
    int32_t rc = submit_kdf1(req, scratch);
    if (rc != 0) {
        fprintf(stderr, "KDF1_LIVE_BLEND_DISPATCH_FAIL phase=%s status=%d\n", phase, rc);
        return 0;
    }
    if (memcmp(request_pages, blend_request_image, sizeof(blend_request_image)) != 0) {
        fprintf(stderr, "KDF1_LIVE_BLEND_REQUEST_MUTATED phase=%s\n", phase);
        return 0;
    }
    /* Independent witness on the first output page: 50 60 80 ff once,
     * versus 38 70 b0 ff if the same pixel were blended twice. */
    static const unsigned char once[4] = {0x50, 0x60, 0x80, 0xff};
    if (memcmp(dst + WITNESS_OFFSET, once, sizeof(once)) != 0) {
        fprintf(stderr, "KDF1_LIVE_BLEND_WITNESS_FAIL phase=%s\n", phase);
        return 0;
    }
    return check_blend_region(dst, BLEND_DST_SEED, 1, phase) &&
           check_blend_region(src, BLEND_SRC_SEED, 0, "source");
}

static int exercise_late_blend(unsigned char *scratch)
{
    unsigned char *dst = guarded_pages(SURFACE_PAGES, 0);
    unsigned char *src = guarded_pages(SURFACE_PAGES, 0);
    unsigned char *request_pages = guarded_pages(2, 0);
    if (!dst || !src || !request_pages) return 21;
    fill_blend_region(dst, BLEND_DST_SEED);
    fill_blend_region(src, BLEND_SRC_SEED);

    kwfex_dibdrv_drv_req_v1 wire = {0};
    wire.magic = KWFEX_DIBDRV_DRV_MAGIC;
    wire.version = KWFEX_DIBDRV_DRV_VERSION;
    wire.op = KWFEX_KDF_OP_ALPHABLEND;
    wire.dst_va = (uintptr_t)(dst + SURFACE_PAD);
    wire.src_va = (uintptr_t)(src + SURFACE_PAD);
    wire.w = WIDTH; wire.h = HEIGHT; wire.stride = STRIDE;
    wire.l = LEFT; wire.t = TOP; wire.r = RIGHT; wire.b = BOTTOM;
    wire.const_alpha = BLEND_ALPHA; wire.alpha_fmt = 1; /* AC_SRC_ALPHA */
    unsigned char *req_bytes = request_pages + PAGE_BYTES - sizeof(wire) / 2;
    memcpy(req_bytes, &wire, sizeof(wire));
    memcpy(blend_request_image, request_pages, sizeof(blend_request_image));
    if (mprotect(src, SURFACE_PAGES * PAGE_BYTES, PROT_READ) != 0 ||
        mprotect(request_pages, 2 * PAGE_BYTES, PROT_READ) != 0) {
        perror("KDF1_LIVE_BLEND_readonly");
        return 22;
    }
    const kwfex_dibdrv_drv_req_v1 *req = (const void *)req_bytes;
    memset(scratch, 0, PAGE_BYTES);
    /* Establish a nonfaulting reference with the same request. */
    if (!run_blend(req, scratch, dst, src, request_pages, "direct")) return 23;
    fill_blend_region(dst, BLEND_DST_SEED);
    memset(scratch, 0, PAGE_BYTES);

    pid_t child = fork();
    if (child < 0) { perror("KDF1_LIVE_BLEND_fork"); return 24; }
    if (child == 0) {
        if (!check_blend_region(dst, BLEND_DST_SEED, 0, "child-before")) _exit(25);
        /* Privatize only the page containing the first output pixel. The
         * remaining output pages stay COW until the driver accesses them. */
        volatile unsigned char *first = dst + WITNESS_OFFSET;
        *first = *first;
        int ok = run_blend(req, scratch, dst, src, request_pages, "child-late-cow");
        fflush(stderr);
        _exit(ok ? 0 : 26);
    }
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) continue;
        perror("KDF1_LIVE_BLEND_waitpid");
        return 27;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "KDF1_LIVE_BLEND_CHILD_FAIL wait_status=%d\n", status);
        return 28;
    }
    if (!check_blend_region(dst, BLEND_DST_SEED, 0, "parent-after-cow") ||
        !check_blend_region(src, BLEND_SRC_SEED, 0, "parent-source") ||
        memcmp(request_pages, blend_request_image, sizeof(blend_request_image)) != 0) return 29;
    printf("KDF1_LIVE_BLEND_PASS dstStart=0x%llx dstEnd=0x%llx "
           "firstUnprivatizedPage=0x%llx requestVa=0x%llx\n",
           (unsigned long long)(uintptr_t)(dst + SURFACE_PAD),
           (unsigned long long)(uintptr_t)(dst + SURFACE_PAD + STRIDE * HEIGHT),
           (unsigned long long)(uintptr_t)(dst + PAGE_BYTES),
           (unsigned long long)(uintptr_t)req);
    return 0;
}

/* Separate final request for the alphaFormat=0 path. The first blue channel
 * distinguishes rounding the sum (1) from rounding each product (2). */
static int exercise_const_blend(unsigned char *scratch)
{
    unsigned char *dst = guarded_pages(SURFACE_PAGES, 0);
    unsigned char *src = guarded_pages(SURFACE_PAGES, 0);
    unsigned char *request_pages = guarded_pages(2, 0);
    if (!dst || !src || !request_pages) return 30;
    fill_blend_region(dst, CONST_DST_SEED);
    fill_blend_region(src, CONST_SRC_SEED);

    kwfex_dibdrv_drv_req_v1 wire = {0};
    wire.magic = KWFEX_DIBDRV_DRV_MAGIC;
    wire.version = KWFEX_DIBDRV_DRV_VERSION;
    wire.op = KWFEX_KDF_OP_ALPHABLEND;
    wire.dst_va = (uintptr_t)(dst + SURFACE_PAD);
    wire.src_va = (uintptr_t)(src + SURFACE_PAD);
    wire.w = WIDTH; wire.h = HEIGHT; wire.stride = STRIDE;
    wire.l = LEFT; wire.t = TOP; wire.r = RIGHT; wire.b = BOTTOM;
    wire.const_alpha = BLEND_ALPHA; wire.alpha_fmt = 0;
    unsigned char *req_bytes = request_pages + PAGE_BYTES - sizeof(wire) / 2;
    memcpy(req_bytes, &wire, sizeof(wire));
    memcpy(blend_request_image, request_pages, sizeof(blend_request_image));
    if (mprotect(src, SURFACE_PAGES * PAGE_BYTES, PROT_READ) != 0 ||
        mprotect(request_pages, 2 * PAGE_BYTES, PROT_READ) != 0) {
        perror("KDF1_LIVE_CONST_readonly");
        return 31;
    }
    const kwfex_dibdrv_drv_req_v1 *req = (const void *)req_bytes;
    memset(scratch, 0, PAGE_BYTES);
    int32_t rc = submit_kdf1(req, scratch);
    if (rc != 0) {
        fprintf(stderr, "KDF1_LIVE_CONST_DISPATCH_FAIL status=%d\n", rc);
        return 32;
    }
    static const unsigned char once[4] = {0x01, 0x60, 0x80, 0xff};
    if (memcmp(dst + WITNESS_OFFSET, once, sizeof(once)) != 0 ||
        memcmp(request_pages, blend_request_image, sizeof(blend_request_image)) != 0 ||
        !check_blend_region(dst, CONST_DST_SEED, 1, "constant-alpha") ||
        !check_blend_region(src, CONST_SRC_SEED, 0, "constant-alpha-source")) {
        fprintf(stderr, "KDF1_LIVE_CONST_VERIFY_FAIL\n");
        return 33;
    }
    printf("KDF1_LIVE_BLEND_CONST_PASS requestVa=0x%llx\n", (unsigned long long)(uintptr_t)req);
    return 0;
}

static int check_patcopy_region(const unsigned char *dst)
{
    for (size_t i = 0; i < SURFACE_PAGES * PAGE_BYTES; ++i) {
        unsigned char expected = pattern(i, PAT_DST_SEED);
        if (i >= SURFACE_PAD && i < SURFACE_PAD + STRIDE * HEIGHT) {
            size_t offset = i - SURFACE_PAD;
            size_t y = offset / STRIDE, x_byte = offset % STRIDE;
            if (y >= PAT_TOP && y < PAT_BOTTOM && x_byte >= PAT_LEFT * 4 && x_byte < PAT_RIGHT * 4)
                expected = (unsigned char)((uint32_t)PAT_PIXEL >> (8 * (x_byte % 4)));
        }
        if (dst[i] != expected) {
            fprintf(stderr, "KDF1_LIVE_PATCOPY_PIXEL_FAIL offset=%zu got=%u expected=%u\n",
                    i, (unsigned)dst[i], (unsigned)expected);
            return 0;
        }
    }
    return 1;
}

/* The native Wine solid brush and PATCOPY lower to KPF1 solid_rects. */
static int exercise_patcopy(unsigned char *scratch)
{
    unsigned char *dst = guarded_pages(SURFACE_PAGES, 0);
    unsigned char *request_pages = guarded_pages(2, 0);
    if (!dst || !request_pages) return 34;
    fill_region(dst, PAT_DST_SEED);

    kwfex_dibdrv_drv_req_v1 wire = {0};
    wire.magic = KWFEX_DIBDRV_DRV_MAGIC;
    wire.version = KWFEX_DIBDRV_DRV_VERSION;
    wire.op = KWFEX_KDF_OP_PATBLT;
    wire.dst_va = (uintptr_t)(dst + SURFACE_PAD);
    wire.src_va = 0; /* PATCOPY has no source surface. */
    wire.w = WIDTH; wire.h = HEIGHT; wire.stride = STRIDE;
    wire.l = PAT_LEFT; wire.t = PAT_TOP; wire.r = PAT_RIGHT; wire.b = PAT_BOTTOM;
    wire.rop = PATCOPY_ROP;
    wire.brush_colorref = PAT_BRUSH_COLORREF;
    unsigned char *req_bytes = request_pages + PAGE_BYTES - sizeof(wire) / 2;
    memcpy(req_bytes, &wire, sizeof(wire));
    memcpy(blend_request_image, request_pages, sizeof(blend_request_image));
    if (mprotect(request_pages, 2 * PAGE_BYTES, PROT_READ) != 0) {
        perror("KDF1_LIVE_PATCOPY_readonly");
        return 35;
    }
    const kwfex_dibdrv_drv_req_v1 *req = (const void *)req_bytes;
    memset(scratch, 0, PAGE_BYTES);
    int32_t rc = submit_kdf1(req, scratch);
    if (rc != 0) {
        fprintf(stderr, "KDF1_LIVE_PATCOPY_DISPATCH_FAIL status=%d\n", rc);
        return 36;
    }
    if (memcmp(request_pages, blend_request_image, sizeof(blend_request_image)) != 0 ||
        !check_patcopy_region(dst)) {
        fprintf(stderr, "KDF1_LIVE_PATCOPY_VERIFY_FAIL\n");
        return 37;
    }
    printf("KDF1_LIVE_PATCOPY_PASS requestVa=0x%llx brushColorref=0x%08x pixel=0x%08x rop=0x%08x\n",
           (unsigned long long)(uintptr_t)req, (unsigned)PAT_BRUSH_COLORREF,
           (unsigned)PAT_PIXEL, (unsigned)PATCOPY_ROP);
    return 0;
}

/* The first rectangle fits on page zero; the second begins on a later page.
 * A single envelope carries both records so a late COW fault must not replay
 * the first rectangle's non-idempotent blend. */
_Static_assert(SURFACE_PAD + (PAIR_BOTTOM1 - 1) * STRIDE + RIGHT * 4 <= PAGE_BYTES,
               "first rectangle must fit in the privatized page");
_Static_assert(SURFACE_PAD + PAIR_TOP2 * STRIDE + LEFT * 4 >= PAGE_BYTES,
               "second rectangle must begin on a COW page");

static int check_pair_blend_region(const unsigned char *dst, const char *phase)
{
    for (size_t i = 0; i < SURFACE_PAGES * PAGE_BYTES; ++i) {
        unsigned char expected = blend_initial_byte(i, BLEND_DST_SEED);
        if (i >= SURFACE_PAD && i < SURFACE_PAD + STRIDE * HEIGHT) {
            size_t offset = i - SURFACE_PAD;
            size_t y = offset / STRIDE, x_byte = offset % STRIDE;
            int in_rows = (y >= TOP && y < PAIR_BOTTOM1) ||
                          (y >= PAIR_TOP2 && y < PAIR_BOTTOM2);
            if (in_rows && x_byte >= LEFT * 4 && x_byte < RIGHT * 4)
                expected = blend_channel(expected, blend_initial_byte(i, BLEND_SRC_SEED));
        }
        if (dst[i] != expected) {
            fprintf(stderr, "KDF1_LIVE_BLEND_PAIR_PIXEL_FAIL phase=%s offset=%zu got=%u expected=%u\n",
                    phase, i, (unsigned)dst[i], (unsigned)expected);
            return 0;
        }
    }
    return 1;
}

static int exercise_pair_blend(unsigned char *scratch)
{
    unsigned char *dst = guarded_pages(SURFACE_PAGES, 0);
    unsigned char *src = guarded_pages(SURFACE_PAGES, 0);
    unsigned char *request_pages = guarded_pages(2, 0);
    if (!dst || !src || !request_pages) return 38;
    fill_blend_region(dst, BLEND_DST_SEED);
    fill_blend_region(src, BLEND_SRC_SEED);

    kwfex_dibdrv_drv_req_v1 wire[2] = {{0}};
    wire[0].magic = KWFEX_DIBDRV_DRV_MAGIC;
    wire[0].version = KWFEX_DIBDRV_DRV_VERSION;
    wire[0].op = KWFEX_KDF_OP_ALPHABLEND;
    wire[0].dst_va = (uintptr_t)(dst + SURFACE_PAD);
    wire[0].src_va = (uintptr_t)(src + SURFACE_PAD);
    wire[0].w = WIDTH; wire[0].h = HEIGHT; wire[0].stride = STRIDE;
    wire[0].l = LEFT; wire[0].t = TOP; wire[0].r = RIGHT; wire[0].b = PAIR_BOTTOM1;
    wire[0].const_alpha = BLEND_ALPHA; wire[0].alpha_fmt = 1;
    wire[1] = wire[0];
    wire[1].t = PAIR_TOP2; wire[1].b = PAIR_BOTTOM2;
    unsigned char *req_bytes = request_pages + PAGE_BYTES - sizeof(wire[0]);
    memcpy(req_bytes, wire, sizeof(wire));
    memcpy(blend_request_image, request_pages, sizeof(blend_request_image));
    if (mprotect(src, SURFACE_PAGES * PAGE_BYTES, PROT_READ) != 0 ||
        mprotect(request_pages, 2 * PAGE_BYTES, PROT_READ) != 0) {
        perror("KDF1_LIVE_BLEND_PAIR_readonly");
        return 39;
    }
    const kwfex_dibdrv_drv_req_v1 *req = (const void *)req_bytes;
    memset(scratch, 0, PAGE_BYTES);
    pid_t child = fork();
    if (child < 0) { perror("KDF1_LIVE_BLEND_PAIR_fork"); return 40; }
    if (child == 0) {
        int ok = check_blend_region(dst, BLEND_DST_SEED, 0, "pair-child-before");
        if (ok) {
            /* This store privatizes page zero only. The second rectangle's
             * destination pages remain shared and must fault on write. */
            volatile unsigned char *first = dst + WITNESS_OFFSET;
            *first = *first;
            /* Keep any COW fault in this witness specific to the pixels. */
            ((volatile unsigned char *)scratch)[0] = 0;
            int32_t rc = submit_kdf1_count(req, scratch, 2);
            if (rc != 0) {
                fprintf(stderr, "KDF1_LIVE_BLEND_PAIR_DISPATCH_FAIL status=%d\n", rc);
                ok = 0;
            }
        }
        /* A second application would produce 38 70 b0 ff here. */
        static const unsigned char once[4] = {0x50, 0x60, 0x80, 0xff};
        if (ok && (memcmp(dst + WITNESS_OFFSET, once, sizeof(once)) != 0 ||
                   memcmp(request_pages, blend_request_image, sizeof(blend_request_image)) != 0 ||
                   !check_pair_blend_region(dst, "pair-child-after") ||
                   !check_blend_region(src, BLEND_SRC_SEED, 0, "pair-source"))) {
            fprintf(stderr, "KDF1_LIVE_BLEND_PAIR_VERIFY_FAIL\n");
            ok = 0;
        }
        fflush(stderr);
        _exit(ok ? 0 : 41);
    }
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) continue;
        perror("KDF1_LIVE_BLEND_PAIR_waitpid");
        return 42;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "KDF1_LIVE_BLEND_PAIR_CHILD_FAIL wait_status=%d\n", status);
        return 43;
    }
    if (!check_blend_region(dst, BLEND_DST_SEED, 0, "pair-parent-after") ||
        !check_blend_region(src, BLEND_SRC_SEED, 0, "pair-parent-source") ||
        memcmp(request_pages, blend_request_image, sizeof(blend_request_image)) != 0) return 44;
    printf("KDF1_LIVE_BLEND_PAIR_PASS firstPrivatePage=0x%llx secondFirstPage=0x%llx "
           "secondEnd=0x%llx requestVa=0x%llx\n",
           (unsigned long long)(uintptr_t)dst,
           (unsigned long long)((uintptr_t)(dst + SURFACE_PAD + PAIR_TOP2 * STRIDE + LEFT * 4) &
                                ~(uintptr_t)(PAGE_BYTES - 1)),
           (unsigned long long)(uintptr_t)(dst + SURFACE_PAD + (PAIR_BOTTOM2 - 1) * STRIDE + RIGHT * 4),
           (unsigned long long)(uintptr_t)req);
    return 0;
}

/* Each direction starts from its own original image. Compare the entire
 * allocation against that snapshot so a reverse scroll cannot hide an error. */
enum { SELF_LEFT = 8, SELF_TOP = 8, SELF_RIGHT = 60, SELF_BOTTOM = 60 };
static unsigned char self_copy_original[SURFACE_PAGES * PAGE_BYTES];

_Static_assert(SELF_LEFT >= 4 && SELF_TOP >= 4 && SELF_RIGHT + 4 <= WIDTH && SELF_BOTTOM + 4 <= HEIGHT,
               "both self-copy source rectangles must fit the surface");
_Static_assert(SURFACE_PAD + SELF_TOP * STRIDE < PAGE_BYTES &&
               SURFACE_PAD + (SELF_BOTTOM - 1) * STRIDE >= 2 * PAGE_BYTES,
               "self-copy must cross guest pages");

static int exercise_self_copy(unsigned char *scratch)
{
    for (int direction = 0; direction < 2; ++direction) {
        const int32_t dx = direction == 0 ? 4 : -4;
        const int32_t dy = direction == 0 ? 4 : -4;
        unsigned char *surface = guarded_pages(SURFACE_PAGES, 0);
        unsigned char *request_pages = guarded_pages(2, 0);
        if (!surface || !request_pages) return 45;
        fill_region(surface, direction == 0 ? 0x13579bu : 0x2468acu);
        memcpy(self_copy_original, surface, sizeof(self_copy_original));

        kwfex_dibdrv_drv_req_v1 wire = {0};
        wire.magic = KWFEX_DIBDRV_DRV_MAGIC;
        wire.version = KWFEX_DIBDRV_DRV_VERSION;
        wire.op = KWFEX_KDF_OP_BITBLT;
        wire.flags = KWFEX_KDF_FLAG_SELF_COPY;
        wire.dst_va = wire.src_va = (uintptr_t)(surface + SURFACE_PAD);
        wire.w = WIDTH; wire.h = HEIGHT; wire.stride = STRIDE;
        wire.l = SELF_LEFT; wire.t = SELF_TOP; wire.r = SELF_RIGHT; wire.b = SELF_BOTTOM;
        wire.rop = SRCCOPY_ROP;
        wire.reserved[0] = (uint32_t)dx;
        wire.reserved[1] = (uint32_t)dy;
        unsigned char *req_bytes = request_pages + PAGE_BYTES - sizeof(wire) / 2;
        memcpy(req_bytes, &wire, sizeof(wire));
        memcpy(request_image, request_pages, sizeof(request_image));
        if (mprotect(request_pages, 2 * PAGE_BYTES, PROT_READ) != 0) {
            perror("KDF1_LIVE_SELF_COPY_readonly");
            return 46;
        }
        const kwfex_dibdrv_drv_req_v1 *req = (const void *)req_bytes;
        memset(scratch, 0, PAGE_BYTES);
        int32_t rc = submit_kdf1(req, scratch);
        if (rc != 0 || memcmp(request_pages, request_image, sizeof(request_image)) != 0) {
            fprintf(stderr, "KDF1_LIVE_SELF_COPY_DISPATCH_FAIL dx=%d dy=%d status=%d\n", dx, dy, rc);
            return 47;
        }
        size_t changed = 0;
        for (size_t i = 0; i < sizeof(self_copy_original); ++i) {
            unsigned char expected = self_copy_original[i];
            if (i >= SURFACE_PAD && i < SURFACE_PAD + STRIDE * HEIGHT) {
                int offset = (int)(i - SURFACE_PAD);
                int y = offset / STRIDE, x_byte = offset % STRIDE;
                if (y >= SELF_TOP && y < SELF_BOTTOM && x_byte >= SELF_LEFT * 4 && x_byte < SELF_RIGHT * 4)
                    expected = self_copy_original[SURFACE_PAD + (y + dy) * STRIDE + x_byte + dx * 4];
            }
            if (expected != self_copy_original[i]) ++changed;
            if (surface[i] != expected) {
                fprintf(stderr, "KDF1_LIVE_SELF_COPY_PIXEL_FAIL dx=%d dy=%d offset=%zu got=%u expected=%u\n",
                        dx, dy, i, (unsigned)surface[i], (unsigned)expected);
                return 48;
            }
        }
        if (changed == 0) {
            fprintf(stderr, "KDF1_LIVE_SELF_COPY_WITNESS_FAIL dx=%d dy=%d\n", dx, dy);
            return 49;
        }
        printf("KDF1_LIVE_SELF_COPY_DIRECTION_PASS dx=%d dy=%d changedBytes=%zu requestVa=0x%llx\n",
               dx, dy, changed, (unsigned long long)(uintptr_t)req);
    }
    puts("KDF1_LIVE_SELF_COPY_PASS directions=2");
    return 0;
}

/* Independent surfaces exercise the source-offset flag without self aliasing.
 * Keep both originals so every destination pixel and both guard regions are checked. */
static unsigned char offset_src_original[SURFACE_PAGES * PAGE_BYTES];
static unsigned char offset_dst_original[SURFACE_PAGES * PAGE_BYTES];

static int exercise_source_offset(unsigned char *scratch)
{
    /* The final two cases use a smaller source. The copied rectangle
     * reaches its right edge; the blend reaches both right and bottom. */
    for (int direction = 0; direction < 6; ++direction) {
        const int geometry = direction >= 4;
        const int blend = direction == 2 || direction == 3 || direction == 5;
        const int32_t dx = geometry ? (blend ? -4 : 0) : ((direction & 1) ? -4 : 4);
        const int32_t dy = geometry ? dx : (blend ? -dx : dx);
        const int src_width = geometry ? (blend ? 56 : 60) : WIDTH;
        const int src_height = geometry ? (blend ? 56 : 61) : HEIGHT;
        const int src_stride = 4 * src_width;
        unsigned char *dst = guarded_pages(SURFACE_PAGES, 0);
        unsigned char *src = guarded_pages(SURFACE_PAGES, 0);
        unsigned char *request_pages = guarded_pages(2, 0);
        if (!dst || !src || !request_pages) return 50;
        fill_region(dst, direction == 0 ? 0x12345u : 0x54321u);
        fill_region(src, direction == 0 ? 0x98765u : 0x56789u);
        if (blend) {
            /* Keep both surfaces opaque but vary RGB with each pixel so
             * sampling at the destination origin cannot pass this test. */
            for (size_t i = SURFACE_PAD + 3; i < SURFACE_PAD + STRIDE * HEIGHT; i += 4)
                dst[i] = src[i] = 255;
        }
        memcpy(offset_dst_original, dst, sizeof(offset_dst_original));
        memcpy(offset_src_original, src, sizeof(offset_src_original));

        kwfex_dibdrv_drv_req_v1 wire = {0};
        wire.magic = KWFEX_DIBDRV_DRV_MAGIC;
        wire.version = KWFEX_DIBDRV_DRV_VERSION;
        wire.op = blend ? KWFEX_KDF_OP_ALPHABLEND : KWFEX_KDF_OP_BITBLT;
        wire.flags = geometry ? KWFEX_KDF_FLAG_SOURCE_GEOMETRY : KWFEX_KDF_FLAG_SOURCE_OFFSET;
        wire.dst_va = (uintptr_t)(dst + SURFACE_PAD);
        wire.src_va = (uintptr_t)(src + SURFACE_PAD);
        wire.w = WIDTH; wire.h = HEIGHT; wire.stride = STRIDE;
        wire.l = SELF_LEFT; wire.t = SELF_TOP; wire.r = SELF_RIGHT; wire.b = SELF_BOTTOM;
        if (blend) wire.const_alpha = BLEND_ALPHA;
        else wire.rop = SRCCOPY_ROP;
        wire.reserved[0] = (uint32_t)dx;
        wire.reserved[1] = (uint32_t)dy;
        if (geometry) {
            wire.reserved[2] = src_width;
            wire.reserved[3] = src_height;
            wire.reserved[4] = src_stride;
        }
        unsigned char *req_bytes = request_pages + PAGE_BYTES - sizeof(wire) / 2;
        memcpy(req_bytes, &wire, sizeof(wire));
        memcpy(request_image, request_pages, sizeof(request_image));
        if (mprotect(src, SURFACE_PAGES * PAGE_BYTES, PROT_READ) != 0 ||
            mprotect(request_pages, 2 * PAGE_BYTES, PROT_READ) != 0) {
            perror("KDF1_LIVE_SOURCE_OFFSET_readonly");
            return 51;
        }
        const kwfex_dibdrv_drv_req_v1 *req = (const void *)req_bytes;
        memset(scratch, 0, PAGE_BYTES);
        int32_t rc = submit_kdf1(req, scratch);
        if (rc != 0 || memcmp(request_pages, request_image, sizeof(request_image)) != 0 ||
            memcmp(src, offset_src_original, sizeof(offset_src_original)) != 0) {
            fprintf(stderr, "KDF1_LIVE_SOURCE_OFFSET_DISPATCH_FAIL dx=%d dy=%d status=%d\n", dx, dy, rc);
            return 52;
        }
        size_t changed = 0;
        for (size_t i = 0; i < sizeof(offset_dst_original); ++i) {
            unsigned char expected = offset_dst_original[i];
            if (i >= SURFACE_PAD && i < SURFACE_PAD + STRIDE * HEIGHT) {
                int offset = (int)(i - SURFACE_PAD);
                int y = offset / STRIDE, x_byte = offset % STRIDE;
                if (y >= SELF_TOP && y < SELF_BOTTOM && x_byte >= SELF_LEFT * 4 && x_byte < SELF_RIGHT * 4) {
                    size_t from = (size_t)(SURFACE_PAD + (y + dy) * src_stride + x_byte + dx * 4);
                    expected = blend ? (unsigned char)((offset_src_original[from] * BLEND_ALPHA +
                        (unsigned)expected * (255 - BLEND_ALPHA) + 127) / 255) : offset_src_original[from];
                    if ((x_byte & 3) == 3 && memcmp(dst + i - 3, offset_dst_original + i - 3, 4)) ++changed;
                }
            }
            if (dst[i] != expected) {
                fprintf(stderr, "KDF1_LIVE_SOURCE_OFFSET_PIXEL_FAIL dx=%d dy=%d offset=%zu got=%u expected=%u\n",
                        dx, dy, i, (unsigned)dst[i], (unsigned)expected);
                return 53;
            }
        }
        if (!changed) {
            fprintf(stderr, "KDF1_LIVE_SOURCE_OFFSET_WITNESS_FAIL dx=%d dy=%d\n", dx, dy);
            return 54;
        }
        printf("KDF1_LIVE_SOURCE_OFFSET_PASS dx=%d dy=%d changed=%zu srcWidth=%d srcHeight=%d srcStride=%d\n",
               dx, dy, changed, src_width, src_height, src_stride);
        if (munmap(dst - PAGE_BYTES, (SURFACE_PAGES + 2) * PAGE_BYTES) ||
            munmap(src - PAGE_BYTES, (SURFACE_PAGES + 2) * PAGE_BYTES) ||
            munmap(request_pages - PAGE_BYTES, 4 * PAGE_BYTES)) return 55;
    }
    return 0;
}

int main(void)
{
    if (sysconf(_SC_PAGESIZE) != PAGE_BYTES) {
        fprintf(stderr, "KDF1_LIVE_PAGE_SIZE_FAIL\n");
        return 10;
    }
    unsigned char *dst = guarded_pages(SURFACE_PAGES, 0);
    unsigned char *src = guarded_pages(SURFACE_PAGES, 0);
    unsigned char *request_pages = guarded_pages(2, 0);
    unsigned char *scratch = guarded_pages(1, 1);
    if (!dst || !src || !request_pages || !scratch) return 11;
    fill_region(dst, 0x314159u);
    fill_region(src, 0x271828u);

    kwfex_dibdrv_drv_req_v1 wire = {0};
    wire.magic = KWFEX_DIBDRV_DRV_MAGIC;
    wire.version = KWFEX_DIBDRV_DRV_VERSION;
    wire.op = KWFEX_KDF_OP_BITBLT;
    wire.dst_va = (uintptr_t)(dst + SURFACE_PAD);
    wire.src_va = (uintptr_t)(src + SURFACE_PAD);
    wire.w = WIDTH; wire.h = HEIGHT; wire.stride = STRIDE;
    wire.l = LEFT; wire.t = TOP; wire.r = RIGHT; wire.b = BOTTOM;
    wire.rop = SRCCOPY_ROP;
    /* The 128-byte request straddles two resident guest pages. */
    unsigned char *req_bytes = request_pages + PAGE_BYTES - sizeof(wire) / 2;
    memcpy(req_bytes, &wire, sizeof(wire));
    memcpy(request_image, request_pages, sizeof(request_image));
    if (mprotect(src, SURFACE_PAGES * PAGE_BYTES, PROT_READ) != 0 ||
        mprotect(request_pages, 2 * PAGE_BYTES, PROT_READ) != 0) {
        perror("KDF1_LIVE_readonly");
        return 12;
    }
    const kwfex_dibdrv_drv_req_v1 *req = (const void *)req_bytes;
    if (!run_copy(req, scratch, dst, src, request_pages, "direct")) return 13;

    /* Restore before fork. The child must not write the destination before
     * submitting, so the first driver write encounters the fork COW mapping. */
    fill_region(dst, 0x314159u);
    memset(scratch, 0, PAGE_BYTES);
    pid_t child = fork();
    if (child < 0) { perror("KDF1_LIVE_fork"); return 14; }
    if (child == 0) {
        int ok = check_region(dst, 0, 0x314159u, "child-before") &&
            run_copy(req, scratch, dst, src, request_pages, "child-cow");
        fflush(stderr);
        _exit(ok ? 0 : 15);
    }
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) continue;
        perror("KDF1_LIVE_waitpid");
        return 16;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "KDF1_LIVE_CHILD_FAIL wait_status=%d\n", status);
        return 17;
    }
    if (!check_region(dst, 0, 0x314159u, "parent-after-cow") ||
        !check_region(src, 0, 0x271828u, "parent-source")) return 18;
    int blend_status = exercise_late_blend(scratch);
    if (blend_status != 0) return blend_status;
    int const_status = exercise_const_blend(scratch);
    if (const_status != 0) return const_status;
    int pat_status = exercise_patcopy(scratch);
    if (pat_status != 0) return pat_status;
    int pair_status = exercise_pair_blend(scratch);
    if (pair_status != 0) return pair_status;
    int self_status = exercise_self_copy(scratch);
    if (self_status != 0) return self_status;
    int offset_status = exercise_source_offset(scratch);
    if (offset_status != 0) return offset_status;
    puts("KDF1_LIVE_GUEST_PASS");
    if (fflush(stdout) != 0) { perror("KDF1_LIVE_flush"); return 19; }
    if (reboot(RB_POWER_OFF) != 0) { perror("KDF1_LIVE_reboot"); return 20; }
    return 0;
}
