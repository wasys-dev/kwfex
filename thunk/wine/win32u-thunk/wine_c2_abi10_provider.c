/* SPDX-License-Identifier: MIT
 * Wine 11.0 x86-64 ABI 10 provider routing ALL 5 live PE AlphaBlend calls
 * (v8888=4, v32=1) through C2 #118's EXACT unmodified kernel binary
 * (artifact 18316168022, RAX=0x40004b57, RCX=0x4b564b32, arm=2).
 *
 * Zero fork of C2's Zig/kwemu resolver and zero duplicate kernel rebuild!
 * C2's frozen #96 guest_service.c forwards op=1 (40-byte args -> a0..a5)
 * verbatim to imports.kwfex_fex.dispatch without reading/writing result_va
 * on arm=2. We tag args.a0 with KWFEX_WINE_C2_MAGIC_A0 (0x57424c444e4c4244ULL)
 * so the host preload cleanly demuxes Wine DIB calls from Vulkan op=1 calls.
 *
 * Exports BOTH:
 *   - int kwfex_wine_dib_blend_dispatch_v1(const void *req_ptr, uint32_t *status_out)
 *     (exact symbol & return contract expected by win32u.so dlopen/dlsym)
 *   - uint32_t kwfex_wine_blend_submit_v1(const struct kwfex_wine_blend_req_v1 *req)
 *     (clean helper for wine_cow_fork_probe.c)
 */
#include "kwfex_wine_dib_blend_contract_v1.h"

#include <stdint.h>
#include <stdlib.h>

#define C2_CPUID_LEAF_RAX      0x40004b57ULL
#define C2_CPUID_LEAF_RCX      0x4b564b32ULL
#define C2_TRANSPORT_ARM       2ULL
#define C2_OP_ENVELOPE         1ULL /* 40-byte args forwarded untouched by guest_service.c */

#define KWFEX_FT_CALL_MAGIC    0x4b574654U /* frozen #96 contract.h:29 ("KWFT") */
#define KWFEX_FT_CALL_VERSION  1U
#define KWFEX_WINE_C2_MAGIC_A0 0x57424c444e4c4244ULL

struct c2_call_envelope {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t args_bytes;
    uint64_t args_va;
    uint64_t result_va;
};

struct c2_wine_args40 {
    uint64_t wine_magic; /* a0: KWFEX_WINE_C2_MAGIC_A0 */
    uint64_t req_va;     /* a1: guest VA of 136-byte kwfex_wine_blend_req_v1 */
    uint64_t rects_va;   /* a2: guest VA of kwfex_wine_rect_v1[num_rects] */
    uint32_t num_rects;  /* a3 */
    uint32_t variant;    /* a4: 1 (8888) or 2 (32) */
    uint64_t flags;      /* a5: reserved (0) */
};

_Static_assert(sizeof(struct c2_call_envelope) == 32, "envelope must match #96 kwfex_ft_call_v1");
_Static_assert(sizeof(struct c2_wine_args40) == 40, "args40 must match #96 op=1 size");

static uint32_t cpuid_c2_wine_blend(const struct kwfex_wine_blend_req_v1 *req) {
    struct c2_wine_args40 args;
    struct c2_call_envelope env;
    uint64_t status_out = 0;

    args.wine_magic = KWFEX_WINE_C2_MAGIC_A0;
    args.req_va = (uint64_t)(uintptr_t)req;
    args.rects_va = req->rects_va;
    args.num_rects = req->num_rects;
    args.variant = req->variant;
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

    __asm__ volatile(
        "cpuid"
        : "+r"(rax), "+r"(rbx), "+r"(rcx), "+r"(rdx),
          "+r"(rsi), "+r"(rdi), "+r"(r8), "+r"(r9), "+r"(r10)
        :
        : "r11", "memory", "cc");

    /* C2's guest_service.c always writes reply[2] = 1u into RDX. */
    if (rdx != 1ULL) {
        return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    }
    return (uint32_t)(rax & 0xffffffffULL);
}

uint32_t kwfex_wine_blend_submit_v1(const struct kwfex_wine_blend_req_v1 *req) {
    if (!req || req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
        return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    }
    return cpuid_c2_wine_blend(req);
}

int kwfex_wine_dib_blend_dispatch_v1(const void *req_ptr, uint32_t *status_out) {
    const struct kwfex_wine_blend_req_v1 *req = (const struct kwfex_wine_blend_req_v1 *)req_ptr;
    if (!req || !status_out) {
        if (status_out) *status_out = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
        return -1;
    }
    uint32_t st = kwfex_wine_blend_submit_v1(req);
    *status_out = st;
    return (st == KWFEX_WINE_BLEND_OK) ? 0 : -1;
}
