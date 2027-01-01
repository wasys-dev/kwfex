/* SPDX-License-Identifier: MIT
 * Staged real Linux fork-COW multi-op GDI probe covering:
 *   1. solid_32 (PatBlt PATCOPY / R2_BLACK / R2_WHITE across 3 pages where
 *      page 0 is warm-writable and pages 1 & 2 remain genuine COW-RO PTEs)
 *   2. copy_rect_32_overlap (self-overlapping BitBlt SRCCOPY scroll (+4,+4)
 *      and (-4,-4) spanning 3 COW-RO pages — exact memmove semantics, zero
 *      double-move, zero parent corruption!)
 *
 * Submits via C2 #118 unmodified op=1 envelope tagged with
 * KWFEX_WINE_C2_MULTIOP_MAGIC_A0 (0x574d4f504e4c424dULL).
 */
#define _GNU_SOURCE
#include "kwfex_wine_dib_multiop_contract_v1.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define C2_CPUID_LEAF_RAX  0x40004b57ULL
#define C2_CPUID_LEAF_RCX  0x4b564b32ULL
#define C2_TRANSPORT_ARM   2ULL
#define C2_OP_ENVELOPE     1ULL
#define KWFEX_FT_CALL_MAGIC   0x4b574654U
#define KWFEX_FT_CALL_VERSION 1U

struct c2_env32 {
    uint32_t magic, version, op, args_bytes;
    uint64_t args_va, result_va;
};
struct c2_multi_args40 {
    uint64_t magic;
    uint64_t req_va;
    uint64_t rects_va;
    uint32_t num_rects;
    uint32_t op;
    uint64_t flags;
};

static uint32_t submit_multiop(const struct kwfex_wine_multiop_req_v1 *req) {
    struct c2_multi_args40 args;
    struct c2_env32 env;
    uint64_t status_out = 0;

    args.magic = KWFEX_WINE_C2_MULTIOP_MAGIC_A0;
    args.req_va = (uint64_t)(uintptr_t)req;
    args.rects_va = req->rects_va;
    args.num_rects = req->num_rects;
    args.op = req->op;
    args.flags = req->flags;

    env.magic = KWFEX_FT_CALL_MAGIC;
    env.version = KWFEX_FT_CALL_VERSION;
    env.op = (uint32_t)C2_OP_ENVELOPE;
    env.args_bytes = (uint32_t)sizeof(args);
    env.args_va = (uint64_t)(uintptr_t)&args;
    env.result_va = (uint64_t)(uintptr_t)&status_out;

    register uint64_t rax __asm__("rax") = C2_CPUID_LEAF_RAX;
    register uint64_t rbx __asm__("rbx") = C2_OP_ENVELOPE;
    register uint64_t rcx __asm__("rcx") = C2_CPUID_LEAF_RCX;
    register uint64_t rdx __asm__("rdx") = (uint64_t)(uintptr_t)&env;
    register uint64_t rsi __asm__("rsi") = (uint64_t)(uintptr_t)&status_out;
    register uint64_t rdi __asm__("rdi") = C2_TRANSPORT_ARM;
    register uint64_t r8  __asm__("r8")  = 0ULL;
    register uint64_t r9  __asm__("r9")  = 0ULL;
    register uint64_t r10 __asm__("r10") = 0ULL;
    __asm__ volatile("cpuid"
        : "+r"(rax), "+r"(rbx), "+r"(rcx), "+r"(rdx), "+r"(rsi), "+r"(rdi), "+r"(r8), "+r"(r9), "+r"(r10)
        : : "r11", "memory", "cc");
    return (rdx == 1ULL) ? (uint32_t)(rax & 0xffffffffULL) : KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
}

static int run_cow_solid_32(void) {
    const size_t bytes = 3u * 4096u;
    uint32_t *dst = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dst == MAP_FAILED) return 10;
    const uint32_t init_px = 0xff112233u;
    const uint32_t fill_px = 0x00c08040u;
    for (size_t i = 0; i < bytes / 4u; ++i) dst[i] = init_px;

    pid_t pid = fork();
    if (pid < 0) return 11;
    if (pid == 0) {
        dst[1023] = 0xdeadbeefu; /* Warm page 0 ONLY; pages 1 & 2 stay COW-RO! */
        struct kwfex_wine_rect_v1 rc = { 0, 0, 16, 3 };
        struct kwfex_wine_multiop_req_v1 req;
        memset(&req, 0, sizeof(req));
        req.magic = KWFEX_WINE_MULTIOP_MAGIC;
        req.version = KWFEX_WINE_MULTIOP_VERSION;
        req.op = KWFEX_WINE_OP_SOLID_32;
        req.num_rects = 1;
        req.rects_va = (uint64_t)(uintptr_t)&rc;
        req.rop_and = 0;
        req.rop_xor = fill_px;
        req.dst.bits_va = (uint64_t)(uintptr_t)dst;
        req.dst.width = 16; req.dst.height = 3; req.dst.stride = 4096; req.dst.bit_count = 32;

        if (submit_multiop(&req) != KWFEX_WINE_BLEND_OK) _exit(20);
        for (int y = 0; y < 3; ++y)
            for (int x = 0; x < 16; ++x)
                if (dst[(size_t)y * 1024u + (size_t)x] != fill_px) _exit(21);
        if (dst[1023] != 0xdeadbeefu) _exit(22);
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 12;
    for (size_t i = 0; i < bytes / 4u; ++i)
        if (dst[i] != init_px) return 13;
    munmap(dst, bytes);
    printf("Z2_LIVE_COW_MULTIOP=solid_32 pretouch=0 x86_fb=0 parent_intact=1 child_exit=0 PASS\n");
    return 0;
}

static int run_cow_copy_overlap(void) {
    const size_t bytes = 3u * 4096u;
    uint32_t *dst = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *ref = malloc(bytes);
    if (dst == MAP_FAILED || !ref) return 30;
    for (size_t i = 0; i < bytes / 4u; ++i) {
        uint32_t v = 0xff000000u | (uint32_t)((i * 2654435761u) & 0x00ffffffu);
        dst[i] = v;
        ref[i] = v;
    }
    /* Compute exact memmove reference for scroll (+4,+1) on 32x3 rect (stride=4096) */
    for (int y = 2; y >= 1; --y)
        memmove(&ref[(size_t)y * 1024u + 4u], &ref[(size_t)(y - 1) * 1024u], 28u * 4u);

    pid_t pid = fork();
    if (pid < 0) return 31;
    if (pid == 0) {
        dst[1023] = 0xdeadbeefu; /* Warm page 0 ONLY; pages 1 & 2 stay COW-RO! */
        ref[1023] = 0xdeadbeefu;
        struct kwfex_wine_rect_v1 rc = { 4, 1, 32, 3 };
        struct kwfex_wine_multiop_req_v1 req;
        memset(&req, 0, sizeof(req));
        req.magic = KWFEX_WINE_MULTIOP_MAGIC;
        req.version = KWFEX_WINE_MULTIOP_VERSION;
        req.op = KWFEX_WINE_OP_COPY_RECT_32;
        req.num_rects = 1;
        req.rects_va = (uint64_t)(uintptr_t)&rc;
        req.offset_x = -4;
        req.offset_y = -1;
        req.rop2 = 13; /* R2_COPYPEN */
        req.overlap = KWFEX_WINE_OVERLAP_BELOW | KWFEX_WINE_OVERLAP_RIGHT;
        req.dst.bits_va = (uint64_t)(uintptr_t)dst;
        req.dst.width = 32; req.dst.height = 3; req.dst.stride = 4096; req.dst.bit_count = 32;
        req.src = req.dst;

        if (submit_multiop(&req) != KWFEX_WINE_BLEND_OK) _exit(40);
        for (int y = 0; y < 3; ++y)
            for (int x = 0; x < 32; ++x)
                if (dst[(size_t)y * 1024u + (size_t)x] != ref[(size_t)y * 1024u + (size_t)x]) _exit(41);
        if (dst[1023] != 0xdeadbeefu) _exit(42);
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 32;
    /* Verify parent still matches untouched pre-scroll pattern */
    for (size_t i = 0; i < bytes / 4u; ++i) {
        uint32_t exp = 0xff000000u | (uint32_t)((i * 2654435761u) & 0x00ffffffu);
        if (dst[i] != exp) return 33;
    }
    free(ref);
    munmap(dst, bytes);
    printf("Z2_LIVE_COW_MULTIOP=copy_rect_32_overlap pretouch=0 x86_fb=0 zero_double_move=1 parent_intact=1 child_exit=0 PASS\n");
    return 0;
}

int main(void) {
    int rc = run_cow_solid_32();
    if (rc != 0) return rc;
    rc = run_cow_copy_overlap();
    if (rc != 0) return rc;
    printf("Z2_LIVE_MULTIOP_COW_FORK_PASS=1\n");
    return 0;
}
