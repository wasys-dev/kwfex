/* SPDX-License-Identifier: MIT
 * Staged Wine 11.0 x86-64 ABI 10 multi-op provider routing GDI DIB ops
 * (solid_32, copy_rect_32, rop_xor_32, stretch_32, etc.) through C2 #118's
 * EXACT unmodified kernel binary (artifact 18316168022, RAX=0x40004b57,
 * RCX=0x4b564b32, arm=2, op=1 envelope).
 *
 * Tagged with KWFEX_WINE_C2_MULTIOP_MAGIC_A0 (0x574d4f504e4c424dULL) so host
 * preload cleanly demuxes multi-op calls from AlphaBlend and Vulkan calls.
 */
#include "kwfex_wine_dib_multiop_contract_v1.h"

#include <stdint.h>

#define C2_CPUID_LEAF_RAX      0x40004b57ULL
#define C2_CPUID_LEAF_RCX      0x4b564b32ULL
#define C2_TRANSPORT_ARM       2ULL
#define C2_OP_ENVELOPE         1ULL
#define KWFEX_FT_CALL_MAGIC    0x4b574654U
#define KWFEX_FT_CALL_VERSION  1U

struct c2_call_envelope_m {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t args_bytes;
    uint64_t args_va;
    uint64_t result_va;
};

struct c2_multiop_args40 {
    uint64_t magic;    /* a0: KWFEX_WINE_C2_MULTIOP_MAGIC_A0 */
    uint64_t req_va;   /* a1: guest VA of 160-byte kwfex_wine_multiop_req_v1 */
    uint64_t rects_va; /* a2: guest VA of kwfex_wine_rect_v1[num_rects] */
    uint32_t num_rects;/* a3 */
    uint32_t op;       /* a4: KWFEX_WINE_OP_* */
    uint64_t flags;    /* a5: reserved (0) */
};

_Static_assert(sizeof(struct c2_call_envelope_m) == 32, "envelope must be 32 bytes");
_Static_assert(sizeof(struct c2_multiop_args40) == 40, "args40 must be 40 bytes");

uint32_t kwfex_wine_multiop_submit_v1(const struct kwfex_wine_multiop_req_v1 *req) {
    if (!req || req->magic != KWFEX_WINE_MULTIOP_MAGIC || req->version != KWFEX_WINE_MULTIOP_VERSION) {
        return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    }
    struct c2_multiop_args40 args;
    struct c2_call_envelope_m env;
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

    __asm__ volatile(
        "cpuid"
        : "+r"(rax), "+r"(rbx), "+r"(rcx), "+r"(rdx),
          "+r"(rsi), "+r"(rdi), "+r"(r8), "+r"(r9), "+r"(r10)
        :
        : "r11", "memory", "cc");

    if (rdx != 1ULL) {
        return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    }
    return (uint32_t)(rax & 0xffffffffULL);
}

int kwfex_wine_dib_multiop_dispatch_v1(const void *req_ptr, uint32_t *status_out) {
    const struct kwfex_wine_multiop_req_v1 *req = (const struct kwfex_wine_multiop_req_v1 *)req_ptr;
    if (!req || !status_out) {
        if (status_out) *status_out = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
        return -1;
    }
    uint32_t st = kwfex_wine_multiop_submit_v1(req);
    *status_out = st;
    return (st == KWFEX_WINE_BLEND_OK) ? 0 : -1;
}
