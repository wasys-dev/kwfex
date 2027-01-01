/* SPDX-License-Identifier: MIT */
/* Static x86-64 /init for a live KDF1 BitBlt and fork/COW check. */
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

static int32_t submit_kdf1(const kwfex_dibdrv_drv_req_v1 *req, void *scratch)
{
    struct call_args args = { KWFEX_DIBDRV_DRV_MAGIC, (uintptr_t)req,
                              (uintptr_t)scratch, 0, 0, 0 };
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
    puts("KDF1_LIVE_GUEST_PASS");
    if (fflush(stdout) != 0) { perror("KDF1_LIVE_flush"); return 19; }
    if (reboot(RB_POWER_OFF) != 0) { perror("KDF1_LIVE_reboot"); return 20; }
    return 0;
}
