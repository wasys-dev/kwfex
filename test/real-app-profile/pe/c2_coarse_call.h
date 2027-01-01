/* SPDX-License-Identifier: MIT
 * Routes ABI 10 coarse-pipeline calls (KWFEX_ABI10_CPUID_COARSE_LEAF = 0x4b575843 "KWXC")
 * through C2 #118's unmodified live kernel envelope (artifact 18316168022:
 * RAX=0x40004b57, RCX=0x4b564b32, arm=2, op=1) when KWFEX_COARSE_USE_C2_ENVELOPE
 * is defined; otherwise delegates directly to abi10_coarse_guest_v1.h's raw CPUID leaf.
 */
#ifndef KWFEX_REAL_APP_C2_COARSE_CALL_H
#define KWFEX_REAL_APP_C2_COARSE_CALL_H

#include "abi10_coarse_guest_v1.h"

#ifdef KWFEX_COARSE_USE_C2_ENVELOPE

#define KWFEX_C2_CPUID_LEAF_RAX  0x40004b57ULL
#define KWFEX_C2_CPUID_LEAF_RCX  0x4b564b32ULL
#define KWFEX_C2_TRANSPORT_ARM   2ULL
#define KWFEX_C2_OP_ENVELOPE     1ULL
#define KWFEX_C2_FT_CALL_MAGIC   0x4b574654U
#define KWFEX_C2_FT_CALL_VERSION 1U

struct kwfex_c2_call_envelope_v {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t args_bytes;
    uint64_t args_va;
    uint64_t result_va;
};

struct kwfex_c2_coarse_args40 {
    uint64_t magic;   /* a0: KWFEX_ABI10_CPUID_COARSE_LEAF ("KWXC") */
    uint64_t env_va;  /* a1: guest VA of 32-byte kwfex_abi10_coarse_env_v1 */
    uint64_t aux_va;  /* a2 */
    uint32_t aux_len; /* a3 */
    uint32_t op;      /* a4: enum kwfex_coarse_op_v1 */
    uint64_t flags;   /* a5 */
};

_Static_assert(sizeof(struct kwfex_c2_call_envelope_v) == 32u, "c2 envelope == 32");
_Static_assert(sizeof(struct kwfex_c2_coarse_args40) == 40u, "c2 coarse args40 == 40");

static inline int32_t kwfex_coarse_submit(
    uint32_t op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len) {
    struct kwfex_abi10_coarse_env_v1 cenv;
    cenv.op = op;
    cenv.flags = 0u;
    cenv.req_va = req_va;
    cenv.aux_va = aux_va;
    cenv.aux_len = aux_len;
    cenv.status_out = 0;

    struct kwfex_c2_coarse_args40 args;
    args.magic = (uint64_t)KWFEX_ABI10_CPUID_COARSE_LEAF;
    args.env_va = (uint64_t)(uintptr_t)&cenv;
    args.aux_va = aux_va;
    args.aux_len = aux_len;
    args.op = op;
    args.flags = 0ULL;

    uint64_t status_out = 0ULL;
    struct kwfex_c2_call_envelope_v env;
    env.magic = KWFEX_C2_FT_CALL_MAGIC;
    env.version = KWFEX_C2_FT_CALL_VERSION;
    env.op = (uint32_t)KWFEX_C2_OP_ENVELOPE;
    env.args_bytes = (uint32_t)sizeof(args);
    env.args_va = (uint64_t)(uintptr_t)&args;
    env.result_va = (uint64_t)(uintptr_t)&status_out;

    register uint64_t rax __asm__("rax") = KWFEX_C2_CPUID_LEAF_RAX;
    register uint64_t rbx __asm__("rbx") = KWFEX_C2_OP_ENVELOPE;
    register uint64_t rcx __asm__("rcx") = KWFEX_C2_CPUID_LEAF_RCX;
    register uint64_t rdx __asm__("rdx") = (uint64_t)(uintptr_t)&env;
    register uint64_t rsi __asm__("rsi") = (uint64_t)(uintptr_t)&status_out;
    register uint64_t rdi __asm__("rdi") = KWFEX_C2_TRANSPORT_ARM;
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
        return -8;
    }
    return cenv.status_out != 0 ? cenv.status_out : (int32_t)(uint32_t)(rax & 0xffffffffULL);
}

#else

static inline int32_t kwfex_coarse_submit(
    uint32_t op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len) {
    return kwfex_abi10_coarse_call(op, req_va, aux_va, aux_len);
}

#endif /* KWFEX_COARSE_USE_C2_ENVELOPE */

#endif /* KWFEX_REAL_APP_C2_COARSE_CALL_H */
