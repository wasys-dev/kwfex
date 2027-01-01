/* SPDX-License-Identifier: MIT
 * Opt-in x86-64 Wine 11.0 win32u provider for real unkernel ABI 10 UP64 Linux.
 * Dispatches KWFEX_FT_OP_WINE_DIB_BLEND_RECTS (op=4) via CPUID leaf
 * (RAX=0x40004b57, RCX=0x4b564b32) over real Linux MM (kwfex_wine_gva_*).
 *
 * Returns FALLBACK_UNSUPPORTED (1) immediately if the running kernel does not
 * return the reply magic 0x57424c44 in R10, so stock kernels are untouched.
 */
#include <stdint.h>
#include <stdlib.h>

#include "kwfex_wine_dib_blend_contract_v1.h"

#define KWFEX_WINE_CPUID_LEAF        0x40004b57ULL
#define KWFEX_WINE_CPUID_SUB_MAGIC   0x4b564b32ULL
#define KWFEX_WINE_CPUID_REPLY_MAGIC 0x57424c44ULL

int kwfex_wine_dib_blend_dispatch_v1(const void *req_ptr, uint32_t *status_out)
{
    const struct kwfex_wine_blend_req_v1 *req = (const struct kwfex_wine_blend_req_v1 *)req_ptr;
    const char *fm_env = getenv("KWFEX_WINE_DIB_BLEND_FASTMEM");
    uint64_t mode_flags = 1ULL;

    if (!req || !status_out) {
        if (status_out) *status_out = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
        return -1;
    }
    if ((fm_env && fm_env[0] == '1') || (req->flags & KWFEX_WINE_BLEND_FLAG_FASTMEM)) {
        mode_flags = 2ULL;
    }

    register uint64_t rax __asm__("rax") = KWFEX_WINE_CPUID_LEAF;
    register uint64_t rbx __asm__("rbx") = (uint64_t)KWFEX_FT_OP_WINE_DIB_BLEND_RECTS;
    register uint64_t rcx __asm__("rcx") = KWFEX_WINE_CPUID_SUB_MAGIC;
    register uint64_t rdx __asm__("rdx") = (uint64_t)(uintptr_t)req_ptr;
    register uint64_t rsi __asm__("rsi") = mode_flags;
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

    if (r10 != KWFEX_WINE_CPUID_REPLY_MAGIC) {
        *status_out = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
        return -1;
    }

    *status_out = (uint32_t)(rax & 0xffffffffULL);
    return (*status_out == KWFEX_WINE_BLEND_OK) ? 0 : -1;
}
