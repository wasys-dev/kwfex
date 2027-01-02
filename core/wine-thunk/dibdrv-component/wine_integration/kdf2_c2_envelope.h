/* SPDX-License-Identifier: MIT */
/*
 * Pure-MIT C2 #118 ABI 10 6-register envelope wire helper matching
 * `test/real-app-profile/pe/c2_coarse_call.h` (artifact 18316168022)
 * byte-for-byte for `KWXC op=15` (`KDF2`).
 *
 * ZERO Wine LGPL source. Compiles cleanly under `-std=c11 -Wall -Wextra -Werror`.
 */
#ifndef KWFEX_KDF2_C2_ENVELOPE_H
#define KWFEX_KDF2_C2_ENVELOPE_H

#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_KDF2_CPUID_COARSE_LEAF  UINT32_C(0x4b575843) /* "KWXC" */
#define KWFEX_KDF2_C2_CPUID_LEAF_RAX  UINT64_C(0x40004b57)
#define KWFEX_KDF2_C2_CPUID_LEAF_RCX  UINT64_C(0x4b564b32)
#define KWFEX_KDF2_C2_TRANSPORT_ARM   UINT64_C(2)
#define KWFEX_KDF2_C2_OP_ENVELOPE     UINT64_C(1)
#define KWFEX_KDF2_C2_FT_CALL_MAGIC   UINT32_C(0x4b574654) /* "KWFT" */
#define KWFEX_KDF2_C2_FT_CALL_VERSION UINT32_C(1)
#define KWFEX_KDF2_C2_OP_DISPATCH     UINT32_C(15)

typedef struct kwfex_kdf2_c2_coarse_env_v1 {
  uint32_t op;
  uint32_t flags;
  uint64_t req_va;
  uint64_t aux_va;
  uint32_t aux_len;
  int32_t  status_out;
} kwfex_kdf2_c2_coarse_env_v1;

typedef struct kwfex_kdf2_c2_call_envelope_v {
  uint32_t magic;
  uint32_t version;
  uint32_t op;
  uint32_t args_bytes;
  uint64_t args_va;
  uint64_t result_va;
} kwfex_kdf2_c2_call_envelope_v;

typedef struct kwfex_kdf2_c2_coarse_args40 {
  uint64_t magic;   /* a0: KWFEX_KDF2_CPUID_COARSE_LEAF ("KWXC") */
  uint64_t env_va;  /* a1: guest VA of 32-byte coarse_env_v1 */
  uint64_t aux_va;  /* a2 */
  uint32_t aux_len; /* a3 */
  uint32_t op;      /* a4: KWXC op (15 for KDF2) */
  uint64_t flags;   /* a5 */
} kwfex_kdf2_c2_coarse_args40;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kwfex_kdf2_c2_coarse_env_v1) == 32u, "coarse_env_v1 == 32");
_Static_assert(sizeof(kwfex_kdf2_c2_call_envelope_v) == 32u, "c2 envelope == 32");
_Static_assert(sizeof(kwfex_kdf2_c2_coarse_args40) == 40u, "c2 coarse args40 == 40");
#endif

static inline void kwfex_kdf2_c2_build_envelope(
    uint32_t kwxc_op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len,
    kwfex_kdf2_c2_coarse_env_v1 *cenv,
    kwfex_kdf2_c2_coarse_args40 *args,
    kwfex_kdf2_c2_call_envelope_v *env,
    uint64_t *status_out) {
  memset(cenv, 0, sizeof(*cenv));
  cenv->op = kwxc_op;
  cenv->req_va = req_va;
  cenv->aux_va = aux_va;
  cenv->aux_len = aux_len;

  memset(args, 0, sizeof(*args));
  args->magic = (uint64_t)KWFEX_KDF2_CPUID_COARSE_LEAF;
  args->env_va = (uint64_t)(uintptr_t)cenv;
  args->aux_va = aux_va;
  args->aux_len = aux_len;
  args->op = kwxc_op;

  *status_out = 0ULL;
  memset(env, 0, sizeof(*env));
  env->magic = KWFEX_KDF2_C2_FT_CALL_MAGIC;
  env->version = KWFEX_KDF2_C2_FT_CALL_VERSION;
  env->op = (uint32_t)KWFEX_KDF2_C2_OP_ENVELOPE;
  env->args_bytes = (uint32_t)sizeof(*args);
  env->args_va = (uint64_t)(uintptr_t)args;
  env->result_va = (uint64_t)(uintptr_t)status_out;
}

static inline int32_t kwfex_kdf2_c2_decode_result(
    uint64_t out_rax, uint64_t out_rdx, int32_t cenv_status_out) {
  if (out_rdx != 1ULL) return -8;
  return cenv_status_out != 0 ? cenv_status_out : (int32_t)(uint32_t)(out_rax & 0xffffffffULL);
}

#if defined(KWFEX_COARSE_USE_C2_ENVELOPE) && defined(__x86_64__)
static inline int32_t kwfex_kdf2_c2_cpuid_submit(
    uint32_t kwxc_op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len) {
  kwfex_kdf2_c2_coarse_env_v1 cenv;
  kwfex_kdf2_c2_coarse_args40 args;
  kwfex_kdf2_c2_call_envelope_v env;
  uint64_t status_out = 0ULL;
  kwfex_kdf2_c2_build_envelope(kwxc_op, req_va, aux_va, aux_len, &cenv, &args, &env, &status_out);

  register uint64_t rax __asm__("rax") = KWFEX_KDF2_C2_CPUID_LEAF_RAX;
  register uint64_t rbx __asm__("rbx") = KWFEX_KDF2_C2_OP_ENVELOPE;
  register uint64_t rcx __asm__("rcx") = KWFEX_KDF2_C2_CPUID_LEAF_RCX;
  register uint64_t rdx __asm__("rdx") = (uint64_t)(uintptr_t)&env;
  register uint64_t rsi __asm__("rsi") = (uint64_t)(uintptr_t)&status_out;
  register uint64_t rdi __asm__("rdi") = KWFEX_KDF2_C2_TRANSPORT_ARM;
  register uint64_t r8  __asm__("r8")  = 0ULL;
  register uint64_t r9  __asm__("r9")  = 0ULL;
  register uint64_t r10 __asm__("r10") = 0ULL;

  __asm__ volatile(
      "cpuid"
      : "+r"(rax), "+r"(rbx), "+r"(rcx), "+r"(rdx),
        "+r"(rsi), "+r"(rdi), "+r"(r8), "+r"(r9), "+r"(r10)
      :
      : "r11", "memory", "cc");

  return kwfex_kdf2_c2_decode_result(rax, rdx, cenv.status_out);
}
#endif

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_KDF2_C2_ENVELOPE_H */
