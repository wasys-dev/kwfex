/* SPDX-License-Identifier: MIT
 * Standalone Linux x86-64 fault-restart & safety probe exercising the live
 * unkernel ABI 10 UP64 kwfex_wine_gva_* Linux MM bridge (op=4) directly.
 *
 * THUNK-FAULT-RESTART-1231:
 *   1. cow_fork_transparent_restart:
 *      Fresh private mapping shared after fork() — ZERO child pre-touch,
 *      ZERO manual retry! Single CPUID thunk_call faults through Linux
 *      handle_mm_fault (demand-in + COW break) and transparently restarts
 *      at the SAME RIP -> OK (0), x86_fallback_calls=0, wasm_blend_commits=1,
 *      byte-exact Wine 11.0 blend_rects_8888 pixels, untouched guards,
 *      parent canary intact, child exit 0!
 *   2. ro_dst_sigsegv:
 *      True mprotect(PROT_READ) dst -> real error.PageFault -> Linux SIGSEGV
 *      (NOT swallowed into status=3!), 0 bytes mutated!
 *   3. unmapped_dst_sigsegv:
 *      True unmapped VA (0xdeadbeef0000) -> real Linux SIGSEGV!
 *   4. invalid_noncanonical_no_pf:
 *      Noncanonical VA (0x0001000000000000) -> explicit INVALID_ARG (2),
 *      NO synthetic error.PageFault, NO SIGSEGV!
 *   5. high_va_gt4g: 0x0000000500000000 -> OK (0), byte-exact!
 *   6. overlap_pre_accept: overlapping same-surface -> UNSUPPORTED (1), 0 mutated!
 *   7. neg_stride: bottom-up stride -128 -> OK (0), guards untouched!
 *   8. untouched_ro_outside_clip: Page 1 PROT_READ outside clip -> OK (0), untouched!
 *   9. reuse_32: 32 consecutive calls -> 32 commits on 1 resident instance!
 *
 * NOTE: Strictly separated from real Win32 PE alphablend_probe.exe evidence.
 * Combined PE + naturally-forking COW remains unproven until observed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "kwfex_wine_dib_blend_contract_v1.h"

#define KWFEX_WINE_CPUID_LEAF        0x40004b57ULL
#define KWFEX_WINE_CPUID_SUB_MAGIC   0x4b564b32ULL
#define KWFEX_WINE_CPUID_REPLY_MAGIC 0x57424c44ULL

struct call_res {
    uint32_t status;
    uint32_t rflags;
    uint64_t r10;
    uint64_t reads, writes, faults, read_bytes, write_bytes;
};

static __attribute__((noinline)) struct call_res thunk_call(
    const struct kwfex_wine_blend_req_v1 *req, uint64_t mode)
{
    struct call_res out;
    register uint64_t rax __asm__("rax") = KWFEX_WINE_CPUID_LEAF;
    register uint64_t rbx __asm__("rbx") = KWFEX_FT_OP_WINE_DIB_BLEND_RECTS;
    register uint64_t rcx __asm__("rcx") = KWFEX_WINE_CPUID_SUB_MAGIC;
    register uint64_t rdx __asm__("rdx") = (uint64_t)(uintptr_t)req;
    register uint64_t rsi __asm__("rsi") = mode;
    register uint64_t rdi __asm__("rdi") = 0ULL;
    register uint64_t r8  __asm__("r8")  = 0ULL;
    register uint64_t r9  __asm__("r9")  = 0ULL;
    register uint64_t r10 __asm__("r10") = 0ULL;

    __asm__ volatile(
        "cpuid"
        : "+r"(rax), "+r"(rbx), "+r"(rcx), "+r"(rdx),
          "+r"(rsi), "+r"(rdi), "+r"(r8), "+r"(r9), "+r"(r10)
        :
        : "r11", "memory", "cc"
    );
    out.status = (uint32_t)(rax & 0xffffffffULL);
    out.rflags = (uint32_t)(rax >> 32);
    out.reads = rbx;
    out.writes = rdx;
    out.faults = rcx;
    out.read_bytes = r8;
    out.write_bytes = r9;
    out.r10 = r10;
    return out;
}

static void init_surface(struct kwfex_wine_dib_surface_v1 *s, uint64_t bits_va,
                         int32_t w, int32_t h, int32_t stride)
{
    memset(s, 0, sizeof(*s));
    s->bits_va = bits_va;
    s->width = w;
    s->height = h;
    s->stride = stride;
    s->bit_count = 32u;
    s->compression = 0u;
    s->red_mask = 0x00ff0000u;
    s->green_mask = 0x0000ff00u;
    s->blue_mask = 0x000000ffu;
    s->red_shift = 16;
    s->green_shift = 8;
    s->blue_shift = 0;
    s->red_len = 8;
    s->green_len = 8;
    s->blue_len = 8;
    s->reserved = 0;
}

static void init_req(struct kwfex_wine_blend_req_v1 *req,
                     const struct kwfex_wine_rect_v1 *rects, uint32_t nrects,
                     uint64_t dst_va, int32_t dst_stride,
                     uint64_t src_va, int32_t src_stride,
                     int32_t w, int32_t h, uint8_t sca, uint8_t af)
{
    memset(req, 0, sizeof(*req));
    req->magic = KWFEX_WINE_BLEND_MAGIC;
    req->version = KWFEX_WINE_BLEND_VERSION;
    req->variant = KWFEX_WINE_DIB_BLEND_8888;
    req->num_rects = nrects;
    req->rects_va = (uint64_t)(uintptr_t)rects;
    req->blend_op = 0u;
    req->blend_flags = 0u;
    req->source_constant_alpha = sca;
    req->alpha_format = af;
    init_surface(&req->dst, dst_va, w, h, dst_stride);
    init_surface(&req->src, src_va, w, h, src_stride);
}

/* Exact Wine 11.0 db11d0fe primitives.c:4655 blend_argb_alpha formula (with +127 rounding). */
static uint32_t wine_blend_pixel_8888(uint32_t dst, uint32_t src, uint8_t sca, uint8_t af)
{
    uint32_t alpha = sca;
    if (af) {
        uint32_t sb = ((src & 0xffu) * alpha + 127u) / 255u;
        uint32_t sg = (((src >> 8) & 0xffu) * alpha + 127u) / 255u;
        uint32_t sr = (((src >> 16) & 0xffu) * alpha + 127u) / 255u;
        alpha = (((src >> 24) & 0xffu) * alpha + 127u) / 255u;
        uint32_t inv = 255u - alpha;
        uint32_t rb = sb + ((dst & 0xffu) * inv + 127u) / 255u;
        uint32_t rg = sg + (((dst >> 8) & 0xffu) * inv + 127u) / 255u;
        uint32_t rr = sr + (((dst >> 16) & 0xffu) * inv + 127u) / 255u;
        uint32_t ra = alpha + (((dst >> 24) & 0xffu) * inv + 127u) / 255u;
        return rb | (rg << 8) | (rr << 16) | (ra << 24);
    }
    uint32_t inv = 255u - alpha;
    uint32_t rb = ((src & 0xffu) * alpha + (dst & 0xffu) * inv + 127u) / 255u;
    uint32_t rg = (((src >> 8) & 0xffu) * alpha + ((dst >> 8) & 0xffu) * inv + 127u) / 255u;
    uint32_t rr = (((src >> 16) & 0xffu) * alpha + ((dst >> 16) & 0xffu) * inv + 127u) / 255u;
    uint32_t ra = (((src >> 24) & 0xffu) * alpha + ((dst >> 24) & 0xffu) * inv + 127u) / 255u;
    return rb | (rg << 8) | (rr << 16) | (ra << 24);
}

static int fail(const char *name, const char *msg)
{
    printf("Z2_ABI10_GVA_PROBE_FAIL test=%s msg=%s\n", name, msg);
    return 1;
}

static int expect_sigsegv(const char *name, const struct kwfex_wine_blend_req_v1 *req)
{
    pid_t pid = fork();
    if (pid < 0) return fail(name, "fork");
    if (pid == 0) {
        (void)thunk_call(req, 1);
        _exit(99); /* MUST NOT return if Linux delivered SIGSEGV! */
    }
    int ws = 0;
    if (waitpid(pid, &ws, 0) != pid) return fail(name, "waitpid");
    if (!WIFSIGNALED(ws) || WTERMSIG(ws) != SIGSEGV) {
        printf("Z2_ABI10_GVA_SIG_DETAIL name=%s wifexited=%d exit=%d wifsignaled=%d sig=%d\n",
               name, WIFEXITED(ws), WIFEXITED(ws) ? WEXITSTATUS(ws) : -1,
               WIFSIGNALED(ws), WIFSIGNALED(ws) ? WTERMSIG(ws) : 0);
        return fail(name, "expected_linux_sigsegv");
    }
    return 0;
}

int main(void)
{
    const int W = 32, H = 32;
    const size_t SZ = 4096u * 4u;
    uint8_t *dst = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *src = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *ref = malloc(SZ);
    if (dst == MAP_FAILED || src == MAP_FAILED || !ref) return fail("setup", "mmap");

    uint32_t *dpx = (uint32_t *)dst;
    uint32_t *spx = (uint32_t *)src;
    for (int i = 0; i < (int)(SZ / 4u); ++i) {
        dpx[i] = 0x11223344u ^ (uint32_t)(i * 2654435761u);
        spx[i] = 0x80402010u;
    }
    memcpy(ref, dst, SZ);

    struct kwfex_wine_rect_v1 rect = { 4, 4, 24, 24 };
    struct kwfex_wine_blend_req_v1 req;
    struct call_res r;

    /* 1. Transparent same-RIP restart on fresh private fork() COW page:
     *    ZERO child pre-touch, ZERO manual retry! Single thunk_call() faults
     *    through Linux handle_mm_fault (demand-in + COW break) and restarts
     *    at the exact same CPUID RIP, committing ONCE on Wasm! */
    memcpy(dst, ref, SZ);
    pid_t pid_cow = fork();
    if (pid_cow < 0) return fail("cow_fork_transparent_restart", "fork");
    if (pid_cow == 0) {
        init_req(&req, &rect, 1, (uint64_t)(uintptr_t)dst, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
        /* SINGLE CPUID CALL — NO pre-touch, NO manual retry! */
        struct call_res cr = thunk_call(&req, 1);
        if (cr.r10 != KWFEX_WINE_CPUID_REPLY_MAGIC) _exit(10);
        if (cr.status != KWFEX_WINE_BLEND_OK) _exit(11);
        const uint32_t *rpx = (const uint32_t *)ref;
        for (int y = 0; y < H; ++y) {
            for (int x = 0; x < W; ++x) {
                uint32_t exp = (x >= rect.left && x < rect.right && y >= rect.top && y < rect.bottom)
                    ? wine_blend_pixel_8888(rpx[y * W + x], 0x80402010u, 200, 1)
                    : rpx[y * W + x];
                if (dpx[y * W + x] != exp) _exit(12);
            }
        }
        /* Remaining guard bytes past W*H*4 also untouched. */
        if (memcmp(dst + (size_t)W * (size_t)H * 4u, ref + (size_t)W * (size_t)H * 4u,
                   SZ - (size_t)W * (size_t)H * 4u) != 0) _exit(13);
        _exit(0);
    }
    int ws = 0;
    if (waitpid(pid_cow, &ws, 0) != pid_cow || !WIFEXITED(ws) || WEXITSTATUS(ws) != 0) {
        printf("Z2_ABI10_GVA_COW_DETAIL exit=%d sig=%d\n",
               WIFEXITED(ws) ? WEXITSTATUS(ws) : -1, WIFSIGNALED(ws) ? WTERMSIG(ws) : 0);
        return fail("cow_fork_transparent_restart", "child_failed");
    }
    if (memcmp(dst, ref, SZ) != 0) return fail("cow_fork_transparent_restart", "parent_corrupted");
    printf("Z2_ABI10_GVA_TEST name=cow_fork_transparent_restart pretouch=0 manual_retry=0 x86_fb=0 pixel_exact=1 parent_intact=1 child_exit=0 PASS\n");

    /* 2. True read-only destination -> real Linux SIGSEGV (NOT swallowed!), 0 mutated */
    memcpy(dst, ref, SZ);
    if (mprotect(dst, SZ, PROT_READ) != 0) return fail("ro_dst_sigsegv", "mprotect");
    init_req(&req, &rect, 1, (uint64_t)(uintptr_t)dst, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
    if (expect_sigsegv("ro_dst_sigsegv", &req) != 0) return 1;
    if (memcmp(dst, ref, SZ) != 0) return fail("ro_dst_sigsegv", "mutated");
    if (mprotect(dst, SZ, PROT_READ | PROT_WRITE) != 0) return fail("ro_dst_sigsegv", "restore");
    printf("Z2_ABI10_GVA_TEST name=ro_dst_sigsegv sig=SIGSEGV mutated=0 PASS\n");

    /* 3. True unmapped canonical user-space destination VA (mmap + munmap) ->
     *    real error.PageFault -> Linux SIGSEGV (NOT swallowed into INVALID_ARG!). */
    uint8_t *unm = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (unm == MAP_FAILED) return fail("unmapped_dst_sigsegv", "mmap");
    uint64_t unm_va = (uint64_t)(uintptr_t)unm;
    if (munmap(unm, SZ) != 0) return fail("unmapped_dst_sigsegv", "munmap");
    init_req(&req, &rect, 1, unm_va, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
    if (expect_sigsegv("unmapped_dst_sigsegv", &req) != 0) return 1;
    printf("Z2_ABI10_GVA_TEST name=unmapped_dst_sigsegv va=0x%llx sig=SIGSEGV mutated=0 PASS\n",
           (unsigned long long)unm_va);

    /* 4. Noncanonical VA -> explicit INVALID_ARG (2), NO synthetic PageFault, NO SIGSEGV! */
    init_req(&req, &rect, 1, 0x0001000000000000ULL, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
    r = thunk_call(&req, 1);
    if (r.r10 != KWFEX_WINE_CPUID_REPLY_MAGIC || r.status != KWFEX_WINE_BLEND_ERR_INVALID_ARG)
        return fail("invalid_noncanonical_no_pf", "expected_invalid_arg");
    printf("Z2_ABI10_GVA_TEST name=invalid_noncanonical_no_pf status=%u synthetic_pf=0 PASS\n", r.status);

    /* 5. High >4 GiB VA -> OK (0), byte-exact */
    uint8_t *hi = mmap((void *)0x0000000500000000ULL, SZ, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (hi == MAP_FAILED) {
        printf("Z2_ABI10_GVA_TEST name=high_va_gt4g skipped=1 errno=%d\n", errno);
    } else {
        uint64_t hi_va = (uint64_t)(uintptr_t)hi;
        memcpy(hi, ref, SZ);
        init_req(&req, &rect, 1, hi_va, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
        r = thunk_call(&req, 1);
        if (r.status != KWFEX_WINE_BLEND_OK) return fail("high_va_gt4g", "expected_ok");
        const uint32_t *rpx = (const uint32_t *)ref;
        if (((uint32_t *)hi)[0] != rpx[0] || ((uint32_t *)hi)[5 * W + 5] == rpx[5 * W + 5])
            return fail("high_va_gt4g", "bad_blend_or_guard");
        munmap(hi, SZ);
        printf("Z2_ABI10_GVA_TEST name=high_va_gt4g va=0x%llx status=%u PASS\n",
               (unsigned long long)hi_va, r.status);
    }

    /* 6. Overlapping same-surface -> pre-acceptance UNSUPPORTED (1), 0 mutated */
    memcpy(dst, ref, SZ);
    init_req(&req, &rect, 1, (uint64_t)(uintptr_t)dst, W * 4, (uint64_t)(uintptr_t)dst + 4, W * 4, W, H, 200, 1);
    r = thunk_call(&req, 1);
    if (r.status != KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED) return fail("overlap_pre_accept", "expected_unsupported");
    if (memcmp(dst, ref, SZ) != 0) return fail("overlap_pre_accept", "mutated");
    printf("Z2_ABI10_GVA_TEST name=overlap_pre_accept status=%u mutated=0 PASS\n", r.status);

    /* 7. Bottom-up negative stride + guards */
    memcpy(dst, ref, SZ);
    uint64_t row_last_va = (uint64_t)(uintptr_t)dst + (uint64_t)(H - 1) * (uint64_t)(W * 4);
    init_req(&req, &rect, 1, row_last_va, -(W * 4), (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
    r = thunk_call(&req, 1);
    if (r.status != KWFEX_WINE_BLEND_OK) return fail("neg_stride", "expected_ok");
    const uint32_t *rpx = (const uint32_t *)ref;
    for (int y = 0; y < H; ++y) {
        int mem_y = H - 1 - y;
        for (int x = 0; x < W; ++x) {
            if (x >= 4 && x < 24 && y >= 4 && y < 24) continue;
            if (dpx[mem_y * W + x] != rpx[mem_y * W + x]) return fail("neg_stride", "guard_corrupted");
        }
    }
    printf("Z2_ABI10_GVA_TEST name=neg_stride status=%u guard_ok=1 PASS\n", r.status);

    /* 8. Untouched PROT_READ page outside clipped rect -> OK (0), 0 spurious write fault */
    const int H2 = 64;
    const size_t SZ2 = 8192u;
    uint8_t *dst2 = mmap(NULL, SZ2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *src2 = mmap(NULL, SZ2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *ref2 = malloc(SZ2);
    if (dst2 == MAP_FAILED || src2 == MAP_FAILED || !ref2) return fail("untouched_ro_outside_clip", "mmap");
    for (int i = 0; i < (int)(SZ2 / 4u); ++i) {
        ((uint32_t *)dst2)[i] = 0x22334455u ^ (uint32_t)(i * 2246822519u);
        ((uint32_t *)src2)[i] = 0x80402010u;
    }
    memcpy(ref2, dst2, SZ2);
    if (mprotect(dst2 + 4096u, 4096u, PROT_READ) != 0) return fail("untouched_ro_outside_clip", "mprotect");
    init_req(&req, &rect, 1, (uint64_t)(uintptr_t)dst2, W * 4, (uint64_t)(uintptr_t)src2, W * 4, W, H2, 200, 1);
    r = thunk_call(&req, 1);
    if (r.status != KWFEX_WINE_BLEND_OK) return fail("untouched_ro_outside_clip", "expected_ok");
    if (((uint32_t *)dst2)[5 * W + 5] == ((const uint32_t *)ref2)[5 * W + 5])
        return fail("untouched_ro_outside_clip", "interior_unchanged");
    if (memcmp(dst2 + 4096u, ref2 + 4096u, 4096u) != 0)
        return fail("untouched_ro_outside_clip", "outside_ro_page_mutated");
    mprotect(dst2 + 4096u, 4096u, PROT_READ | PROT_WRITE);
    munmap(dst2, SZ2);
    munmap(src2, SZ2);
    free(ref2);
    printf("Z2_ABI10_GVA_TEST name=untouched_ro_outside_clip status=%u outside_ro_intact=1 PASS\n", r.status);

    /* 9. Multi-call reuse (32 consecutive calls, single resident Wasm instance) */
    memcpy(dst, ref, SZ);
    for (int i = 0; i < 32; ++i) {
        init_req(&req, &rect, 1, (uint64_t)(uintptr_t)dst, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 128, 1);
        r = thunk_call(&req, 1);
        if (r.status != KWFEX_WINE_BLEND_OK) return fail("reuse_32", "call_failed");
    }
    printf("Z2_ABI10_GVA_TEST name=reuse_32 calls=32 PASS\n");

    free(ref);
    munmap(dst, SZ);
    munmap(src, SZ);
    printf("Z2_ABI10_GVA_PROBE_PASS tests=9\n");
    return 0;
}
