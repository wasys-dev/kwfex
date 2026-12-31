/* SPDX-License-Identifier: MIT
 * Standalone Linux x86-64 negative-safety & high-VA probe exercising the live
 * unkernel ABI 10 UP64 kwfex_wine_gva_* Linux MM bridge (op=4) directly.
 *
 * Tests:
 *   1. RO mprotect(PROT_READ) dst -> ERR_GUEST_FAULT (3), 0 bytes mutated
 *   2. Unmapped VA dst (0xdeadbeef0000) -> ERR_GUEST_FAULT (3), 0 bytes mutated
 *   3. High >4 GiB VA (0x0000000500000000) -> OK (0), byte-exact, NO truncation
 *   4. COW fork(): child writes via thunk, parent keeps original canary intact
 *   5. Overlapping same-surface dst/src -> rejected pre-mutation, 0 mutated
 *   6. Bottom-up negative stride + guard bands -> OK (0), guards untouched
 *   7. Multi-call reuse (32 consecutive calls, single resident Wasm instance)
 */
#define _GNU_SOURCE
#include <errno.h>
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

static struct call_res thunk_call(const struct kwfex_wine_blend_req_v1 *req, uint64_t mode)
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
    s->compression = 0u; /* BI_RGB */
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

static int fail(const char *name, const char *msg)
{
    printf("Z2_ABI10_GVA_PROBE_FAIL test=%s msg=%s\n", name, msg);
    return 1;
}

int main(void)
{
    const int W = 32, H = 32;
    const size_t SZ = 4096u * 4u; /* 16 KiB per buffer (4 pages) */
    uint8_t *dst = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *src = mmap(NULL, SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *ref = malloc(SZ);
    if (dst == MAP_FAILED || src == MAP_FAILED || !ref) return fail("setup", "mmap");

    uint32_t *dpx = (uint32_t *)dst;
    uint32_t *spx = (uint32_t *)src;
    for (int i = 0; i < (int)(SZ / 4u); ++i) {
        dpx[i] = 0x11223344u ^ (uint32_t)(i * 2654435761u);
        spx[i] = 0x80402010u; /* premultiplied alpha=0x80 */
    }
    memcpy(ref, dst, SZ);

    struct kwfex_wine_rect_v1 rect = { 4, 4, 24, 24 };
    struct kwfex_wine_blend_req_v1 req;
    struct call_res r;

    /* 1. Read-only mprotect destination: must fault pre-mutation with 0 changes */
    if (mprotect(dst, SZ, PROT_READ) != 0) return fail("ro_dst", "mprotect");
    init_req(&req, &rect, 1, (uint64_t)(uintptr_t)dst, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
    r = thunk_call(&req, 1);
    if (r.r10 != KWFEX_WINE_CPUID_REPLY_MAGIC) return fail("ro_dst", "missing_reply_magic");
    if (r.status != KWFEX_WINE_BLEND_ERR_GUEST_FAULT) {
        printf("ro_dst status=%u\n", r.status);
        return fail("ro_dst", "expected_fault");
    }
    if (memcmp(dst, ref, SZ) != 0) return fail("ro_dst", "mutated");
    if (mprotect(dst, SZ, PROT_READ | PROT_WRITE) != 0) return fail("ro_dst", "restore");
    printf("Z2_ABI10_GVA_TEST name=ro_dst status=%u faults=%llu mutated=0 PASS\n",
           r.status, (unsigned long long)r.faults);

    /* 2. Unmapped destination VA: must fault cleanly */
    init_req(&req, &rect, 1, 0x0000deadbeef0000ULL, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
    r = thunk_call(&req, 1);
    if (r.status != KWFEX_WINE_BLEND_ERR_GUEST_FAULT) return fail("unmapped_dst", "expected_fault");
    printf("Z2_ABI10_GVA_TEST name=unmapped_dst status=%u faults=%llu mutated=0 PASS\n",
           r.status, (unsigned long long)r.faults);

    /* 3. High >4 GiB VA: proves zero 32-bit pointer truncation */
    uint8_t *hi = mmap((void *)0x0000000500000000ULL, SZ, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (hi == MAP_FAILED) {
        printf("Z2_ABI10_GVA_TEST name=high_va_gt4g skipped=1 errno=%d\n", errno);
    } else {
        uint64_t hi_va = (uint64_t)(uintptr_t)hi;
        if (hi_va <= 0xffffffffULL) return fail("high_va_gt4g", "not_above_4g");
        memcpy(hi, ref, SZ);
        init_req(&req, &rect, 1, hi_va, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
        r = thunk_call(&req, 1);
        if (r.status != KWFEX_WINE_BLEND_OK) return fail("high_va_gt4g", "expected_ok");
        /* Guard row 0 untouched, interior [4,24)x[4,24) modified */
        uint32_t *hpx = (uint32_t *)hi;
        const uint32_t *rpx = (const uint32_t *)ref;
        if (hpx[0] != rpx[0] || hpx[5 * W + 5] == rpx[5 * W + 5])
            return fail("high_va_gt4g", "bad_blend_or_guard");
        munmap(hi, SZ);
        printf("Z2_ABI10_GVA_TEST name=high_va_gt4g va=0x%llx status=%u read_bytes=%llu write_bytes=%llu PASS\n",
               (unsigned long long)hi_va, r.status,
               (unsigned long long)r.read_bytes, (unsigned long long)r.write_bytes);
    }

    /* 4. Overlapping same-surface dst/src: must reject pre-mutation */
    memcpy(dst, ref, SZ);
    init_req(&req, &rect, 1, (uint64_t)(uintptr_t)dst, W * 4, (uint64_t)(uintptr_t)dst + 4, W * 4, W, H, 200, 1);
    r = thunk_call(&req, 1);
    if (r.status == KWFEX_WINE_BLEND_OK) return fail("overlap", "unexpected_ok");
    if (memcmp(dst, ref, SZ) != 0) return fail("overlap", "mutated");
    printf("Z2_ABI10_GVA_TEST name=overlap status=%u mutated=0 PASS\n", r.status);

    /* 5. Bottom-up negative stride + guard verification */
    memcpy(dst, ref, SZ);
    uint64_t row_last_va = (uint64_t)(uintptr_t)dst + (uint64_t)(H - 1) * (uint64_t)(W * 4);
    init_req(&req, &rect, 1, row_last_va, -(W * 4), (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
    r = thunk_call(&req, 1);
    if (r.status != KWFEX_WINE_BLEND_OK) return fail("neg_stride", "expected_ok");
    int guard_ok = 1;
    const uint32_t *rpx = (const uint32_t *)ref;
    for (int y = 0; y < H; ++y) {
        int mem_y = H - 1 - y;
        for (int x = 0; x < W; ++x) {
            if (x >= 4 && x < 24 && y >= 4 && y < 24) continue;
            if (dpx[mem_y * W + x] != rpx[mem_y * W + x]) guard_ok = 0;
        }
    }
    if (!guard_ok) return fail("neg_stride", "guard_corrupted");
    printf("Z2_ABI10_GVA_TEST name=neg_stride status=%u guard_ok=1 PASS\n", r.status);

    /* 6. Two-phase bridge check on Linux COW fork() (WINE-COW-BOUNDARY-1231):
     *    NOTE: This is strictly a two-phase bridge check (refusal -> ordinary
     *    x86 read/store -> retry), NOT a COW implementation fix or proof of
     *    transparent Wine first-write. Stock Linux MM owns COW. */
    memcpy(dst, ref, SZ);
    pid_t pid = fork();
    if (pid < 0) return fail("cow_two_phase_bridge_check", "fork");
    if (pid == 0) {
        init_req(&req, &rect, 1, (uint64_t)(uintptr_t)dst, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
        struct call_res first = thunk_call(&req, 1);
        if (first.status != KWFEX_WINE_BLEND_ERR_GUEST_FAULT) _exit(10);
        if (memcmp(dst, ref, SZ) != 0) _exit(11);
        /* Ordinary guest read on src (fault-in cold child PTE) + ordinary
         * guest store per 4 KiB page on dst (trigger Linux COW fault). */
        for (size_t off = 0; off < SZ; off += 4096u) {
            volatile uint8_t *ps = src + off;
            (void)*ps;
            volatile uint8_t *pd = dst + off;
            *pd = *pd;
        }
        struct call_res retry = thunk_call(&req, 1);
        if (retry.status != KWFEX_WINE_BLEND_OK) _exit(12);
        if (dpx[5 * W + 5] == rpx[5 * W + 5]) _exit(13);
        if (dpx[0] != rpx[0]) _exit(14);
        _exit(0);
    }
    int wstatus = 0;
    if (waitpid(pid, &wstatus, 0) != pid || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        printf("Z2_ABI10_GVA_COW_DETAIL waited=%d wifexited=%d exit=%d sig=%d\n",
               (int)pid, WIFEXITED(wstatus),
               WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1,
               WIFSIGNALED(wstatus) ? WTERMSIG(wstatus) : 0);
        return fail("cow_two_phase_bridge_check", "child_failed");
    }
    if (memcmp(dst, ref, SZ) != 0) return fail("cow_two_phase_bridge_check", "parent_corrupted");
    printf("Z2_ABI10_GVA_TEST name=cow_two_phase_bridge_check kind=refusal_x86_retry first_status=3 unchanged=1 retry_status=0 parent_intact=1 child_exit=0 PASS\n");

    /* 7. Fresh private COW page WITHOUT any test pre-touch:
     *    Thunk MUST refuse pre-mutation (status=3, 0 mutated); caller executes
     *    EXACTLY ONE fallback write path (no pre-touch!), child gets updated
     *    pixel output with guard intact, parent retains unmodified canary. */
    memcpy(dst, ref, SZ);
    pid_t pid2 = fork();
    if (pid2 < 0) return fail("cow_unpretouched_fallback", "fork");
    if (pid2 == 0) {
        init_req(&req, &rect, 1, (uint64_t)(uintptr_t)dst, W * 4, (uint64_t)(uintptr_t)src, W * 4, W, H, 200, 1);
        struct call_res first = thunk_call(&req, 1);
        if (first.status != KWFEX_WINE_BLEND_ERR_GUEST_FAULT) _exit(20);
        if (memcmp(dst, ref, SZ) != 0) _exit(21);
        /* Exactly one ordinary fallback write (NO pre-touch, NO retry). */
        for (int y = rect.top; y < rect.bottom; ++y) {
            for (int x = rect.left; x < rect.right; ++x) {
                dpx[y * W + x] ^= 0x00ffffffu;
            }
        }
        if (dpx[5 * W + 5] != (rpx[5 * W + 5] ^ 0x00ffffffu)) _exit(22);
        if (dpx[0] != rpx[0]) _exit(23);
        _exit(0);
    }
    wstatus = 0;
    if (waitpid(pid2, &wstatus, 0) != pid2 || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0)
        return fail("cow_unpretouched_fallback", "child_failed");
    if (memcmp(dst, ref, SZ) != 0) return fail("cow_unpretouched_fallback", "parent_corrupted");
    printf("Z2_ABI10_GVA_TEST name=cow_unpretouched_fallback first_status=3 unchanged=1 fallback_calls=1 parent_intact=1 child_exit=0 PASS\n");

    /* 8. Clipped-row write preflight check (WINE-COW-BOUNDARY-1231):
     *    Page 0 (rows 0..31, 4 KiB) is RW and holds rect [4,4,24,24].
     *    Page 1 (rows 32..63, 4 KiB) is PROT_READ (outside clipped rect!).
     *    Clipped-row preflight MUST succeed (OK=0) without touching Page 1. */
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
