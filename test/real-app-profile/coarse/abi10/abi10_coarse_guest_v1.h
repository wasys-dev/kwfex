/* SPDX-License-Identifier: MIT
 *
 * ABI 10 Single-Hypercall Guest Integration Header for Coarse Wasm Pipelines:
 *   - KTX1: Batched Text-Run Rasterize + DIB Composite (FreeType 2.13.3 + LRU)
 *   - KAD1: Batched Asset Decode + DIB Blit (libpng 1.6.44 + zlib 1.3.1)
 *   - KBT1: Whole-Frame 2D Sprite/Tilemap Display-List Batch (SIMD128)
 *
 * Fault & Linux COW/Demand-Page Retry Semantics:
 *   - Every pipeline executes an atomic whole-request preflight before mutating
 *     any guest framebuffer/DIB byte.
 *   - On ABI 10 return status:
 *       0  = committed cleanly (request out_* fields populated).
 *      -1  = UNMAPPED (host may demand-page & re-issue same RIP / packet).
 *      -5  = COW_RO   (host triggers Linux wp_page_copy & retries same packet).
 *      -6  = CODE_PAGE (never bypassed for direct write; 0 bytes mutated).
 *      -7  = OVERLAP  (src/dst range collision; 0 bytes mutated).
 *      -8  = BAD_ARG / unsupported packet (pre-accept fallback to stock x86).
 *
 * Directly consumable by @z2-wf's real-app profiler (PR #120) workloads!
 */
#ifndef KWFEX_ABI10_COARSE_GUEST_V1_H
#define KWFEX_ABI10_COARSE_GUEST_V1_H

#include <stdint.h>
#include <stddef.h>

#include "../ktx1_text_run/ktx1_contract_v1.h"
#include "../kad1_asset_decode/kad1_contract_v1.h"
#include "../kbt1_sprite_batch/kbt1_contract_v1.h"

/* Single ABI 10 CPUID hypercall selector for coarse-grained pipelines.
 * Keeps existing ABI 10 vtable/KPF1/KDF1/KFT1/KZL1 leaves untouched. */
#define KWFEX_ABI10_CPUID_COARSE_LEAF 0x4b575843u /* "KWXC" LE */

enum kwfex_coarse_op_v1 {
  KWFEX_COARSE_OP_KTX1_LOAD_FONT   = 1u, /* Load TTF from GuestVA -> opaque handle */
  KWFEX_COARSE_OP_KTX1_RENDER_RUN  = 2u, /* Render 1..512 positioned glyphs -> DIB */
  KWFEX_COARSE_OP_KTX1_DONE_FACE   = 3u, /* Free opaque font face handle */
  KWFEX_COARSE_OP_KAD1_DECODE_DIB   = 4u, /* Decode PNG/zlib -> DIB */
  KWFEX_COARSE_OP_KBT1_EXEC_BATCH   = 5u, /* Execute 1..256 2D blits/rects -> DIB */
  KWFEX_COARSE_OP_KAD1_DECODE_BATCH    = 6u, /* Decode 1..32 PNG/zlib assets atomically -> DIBs */
  KWFEX_COARSE_OP_KAD1_ZLIB_UNCOMPRESS = 7u, /* Raw guest->guest zlib 1.3.1 inflate + CRC-32 */
  KWFEX_COARSE_OP_KTX1_RENDER_BATCH    = 8u, /* Render 1..32 text runs ("KTB1") atomically -> DIB(s) */
};

struct __attribute__((packed)) kwfex_abi10_coarse_env_v1 {
  uint32_t op;          /* @0  enum kwfex_coarse_op_v1 */
  uint32_t flags;       /* @4  Reserved (0) */
  uint64_t req_va;      /* @8  GuestVA -> ktx1/kad1/kbt1 request packet (or font_va for LOAD_FONT) */
  uint64_t aux_va;      /* @16 out_handle_va (LOAD_FONT) or face_handle (DONE_FACE) */
  uint32_t aux_len;     /* @24 font_size (LOAD_FONT) */
  int32_t  status_out;  /* @28 Host writes signed KWFEX_CF_ST_* status */
};

#ifdef __cplusplus
static_assert(sizeof(kwfex_abi10_coarse_env_v1) == 32u, "kwfex_abi10_coarse_env_v1 == 32");
#else
_Static_assert(sizeof(struct kwfex_abi10_coarse_env_v1) == 32u, "kwfex_abi10_coarse_env_v1 == 32");
#endif

#if defined(__x86_64__) && defined(__GNUC__)
static inline int32_t kwfex_abi10_coarse_call(
    uint32_t op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len) {
  struct kwfex_abi10_coarse_env_v1 env;
  env.op = op;
  env.flags = 0u;
  env.req_va = req_va;
  env.aux_va = aux_va;
  env.aux_len = aux_len;
  env.status_out = 0;

  uint32_t eax = KWFEX_ABI10_CPUID_COARSE_LEAF;
  uint32_t ebx = (uint32_t)((uintptr_t)&env & 0xffffffffu);
  uint32_t ecx = (uint32_t)((uint64_t)(uintptr_t)&env >> 32u);
  uint32_t edx = op;
  __asm__ volatile(
      "cpuid"
      : "+a"(eax), "+b"(ebx), "+c"(ecx), "+d"(edx)
      :
      : "memory");
  return env.status_out != 0 ? env.status_out : (int32_t)eax;
}
#endif

#endif /* KWFEX_ABI10_COARSE_GUEST_V1_H */
