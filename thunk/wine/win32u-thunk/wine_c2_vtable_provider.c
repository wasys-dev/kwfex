/* SPDX-License-Identifier: MIT
 * Wine 11.0 x86-64 ABI 10 M1 `primitive_funcs` vtable provider routing
 * `funcs_8888.{solid_rects, copy_rect, blend_rects}` through C2 #118's
 * unmodified kernel binary (artifact 18316168022, RAX=0x40004b57,
 * RCX=0x4b564b32, arm=2, op=1 envelope).
 *
 * Tagged with KWFEX_WINE_C2_VTABLE_MAGIC_A0 ("WVTBL888") using H3 #111's
 * exact 192-byte kwfex_dibdrv_prim_req_v1 ("KPF1") wire layout.
 */
#include "kwfex_dibdrv_prim_contract_v1.h"

#include <stdint.h>

#define C2_CPUID_LEAF_RAX      0x40004b57ULL
#define C2_CPUID_LEAF_RCX      0x4b564b32ULL
#define C2_TRANSPORT_ARM       2ULL
#define C2_OP_ENVELOPE         1ULL
#define KWFEX_FT_CALL_MAGIC    0x4b574654U
#define KWFEX_FT_CALL_VERSION  1U

struct c2_call_envelope_v {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t args_bytes;
    uint64_t args_va;
    uint64_t result_va;
};

struct c2_vtable_args40 {
    uint64_t magic;    /* a0: KWFEX_WINE_C2_VTABLE_MAGIC_A0 */
    uint64_t req_va;   /* a1: guest VA of 192-byte kwfex_dibdrv_prim_req_v1 */
    uint64_t rects_va; /* a2: guest VA of RECT[num_rects] */
    uint32_t num_rects;/* a3 */
    uint32_t op;       /* a4: KWFEX_DIB_OP_* */
    uint64_t flags;    /* a5: req->flags */
};

_Static_assert(sizeof(struct c2_call_envelope_v) == 32, "envelope must be 32 bytes");
_Static_assert(sizeof(struct c2_vtable_args40) == 40, "args40 must be 40 bytes");

static uint64_t g_last_restart_rip = 0;

uint64_t kwfex_wine_vtable_get_last_rip(void) {
    return g_last_restart_rip;
}

int32_t kwfex_wine_dib_prim_submit_v1(const kwfex_dibdrv_prim_req_v1 *req) {
    if (!req || req->magic != KWFEX_DIBDRV_PRIM_MAGIC || req->version != KWFEX_DIBDRV_PRIM_VERSION) {
        return KWFEX_DIB_ST_EINVAL;
    }
    struct c2_vtable_args40 args;
    struct c2_call_envelope_v env;
    uint64_t status_out = 0;

    args.magic = KWFEX_WINE_C2_VTABLE_MAGIC_A0;
    args.req_va = (uint64_t)(uintptr_t)req;
    args.rects_va = req->rects_va;
    args.num_rects = req->num_rects;
    args.op = req->op;
    args.flags = (uint64_t)req->flags;

    env.magic = KWFEX_FT_CALL_MAGIC;
    env.version = KWFEX_FT_CALL_VERSION;
    env.op = (uint32_t)C2_OP_ENVELOPE;
    env.args_bytes = (uint32_t)sizeof(args);
    env.args_va = (uint64_t)(uintptr_t)&args;
    env.result_va = (uint64_t)(uintptr_t)&status_out;

    uint64_t call_rip = 0;
    __asm__ volatile("leaq 1f(%%rip), %0\n1:" : "=r"(call_rip));
    g_last_restart_rip = call_rip;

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
        return KWFEX_DIB_ST_FALLBACK;
    }
    return (int32_t)(uint32_t)(rax & 0xffffffffULL);
}

int kwfex_wine_dib_prim_dispatch_v1(const void *req_ptr, int32_t *status_out) {
    const kwfex_dibdrv_prim_req_v1 *req = (const kwfex_dibdrv_prim_req_v1 *)req_ptr;
    if (!req || !status_out) {
        if (status_out) *status_out = KWFEX_DIB_ST_EINVAL;
        return -1;
    }
    int32_t st = kwfex_wine_dib_prim_submit_v1(req);
    *status_out = st;
    return (st == KWFEX_DIB_ST_OK) ? 0 : -1;
}
