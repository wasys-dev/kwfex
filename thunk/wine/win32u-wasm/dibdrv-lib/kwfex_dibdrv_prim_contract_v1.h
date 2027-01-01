/* SPDX-License-Identifier: MIT */
/*
 * Zero-copy Linux-MM `primitive_funcs` vtable dispatch contract (v1) for live
 * Wine 11.0 / GE-Proton 11-20 `dibdrv` hooking by Z2 (#112).
 *
 * Pure MIT wire header (zero Wine LGPL code, zero pointers, identical fixed
 * layout across x86-64 LP64, wasm64 LP64, and wasm32).
 *
 * Core invariants:
 *   1. ZERO `g_fp_src[] / g_fp_dst[]` private staging copies on the hot path.
 *   2. ZERO Wasm `mem0` private-pointer escapes into Linux-MM `dib_info` /
 *      `dibdrv_physdev` structs.
 *   3. Atomic preflight validates all GuestVA spans BEFORE mutating any byte:
 *      -1 (unmapped/tlb_valid=0), -4 (non-packed stride), -5 (COW_RO),
 *      -6 (code_flag=1<<63), -7 (VA/cross-VA shared-PFN overlap), -3 (overflow)
 *      with dummy_writes=0 and bytes_mutated=0.
 *   4. Live Wine 11.0 DIBs are fragmented across non-contiguous PFNs (5/5
 *      verified by Z2 #8001 on unkernel Linux), so live M1 MUST route via
 *      multi-memory C2 `mem1` page-slice (NOT contiguous single-mem direct);
 *      unmodified upstream `primitives.c` pointers target `mem0` and require
 *      C1/Z3 LLVM GuestVA lowering to `mem1` for zero-copy live execution.
 */
#ifndef KWFEX_DIBDRV_PRIM_CONTRACT_V1_H
#define KWFEX_DIBDRV_PRIM_CONTRACT_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_DIBDRV_PRIM_MAGIC     UINT32_C(0x4b504631) /* "KPF1" LE */
#define KWFEX_DIBDRV_PRIM_VERSION   UINT32_C(1)

/* Upstream Wine `dibdrv` `primitive_funcs` table selector (all 8 formats). */
#define KWFEX_DIB_FMT_8888          UINT16_C(0)
#define KWFEX_DIB_FMT_32            UINT16_C(1)
#define KWFEX_DIB_FMT_24            UINT16_C(2)
#define KWFEX_DIB_FMT_555           UINT16_C(3)
#define KWFEX_DIB_FMT_16            UINT16_C(4)
#define KWFEX_DIB_FMT_8             UINT16_C(5)
#define KWFEX_DIB_FMT_4             UINT16_C(6)
#define KWFEX_DIB_FMT_1             UINT16_C(7)

/* Dispatch ops mirroring `primitive_funcs` (`dibdrv.h`). */
#define KWFEX_DIB_OP_SOLID_RECTS    UINT32_C(1)
#define KWFEX_DIB_OP_COPY_RECT      UINT32_C(2)
#define KWFEX_DIB_OP_BLEND_RECTS    UINT32_C(3)

/* Status codes matching Z3 #115 preflight / span contract. */
#define KWFEX_DIB_ST_OK             INT32_C(0)
#define KWFEX_DIB_ST_FALLBACK       INT32_C(1)
#define KWFEX_DIB_ST_EINVAL         INT32_C(2)
#define KWFEX_DIB_ST_UNMAPPED       INT32_C(-1)
#define KWFEX_DIB_ST_OVERFLOW       INT32_C(-3)
#define KWFEX_DIB_ST_NOT_PACKED     INT32_C(-4)
#define KWFEX_DIB_ST_COW_RO         INT32_C(-5)
#define KWFEX_DIB_ST_CODE_FLAG      INT32_C(-6)
#define KWFEX_DIB_ST_OVERLAP        INT32_C(-7)

/* 64 B: LP64-neutral GuestVA DIB surface descriptor (zero raw pointers). */
typedef struct kwfex_dibdrv_surface_va_v1 {
  uint64_t bits_va;          /* +0: GuestVA of DIB row 0 */
  uint64_t color_table_va;   /* +8: GuestVA of RGBQUAD[] (0 for >=16 bpp) */
  int32_t  width;            /* +16 */
  int32_t  height;           /* +20 */
  int32_t  stride;           /* +24: signed bytes/row (+ top-down, - bottom-up) */
  uint32_t bit_count;        /* +28: 1/4/8/16/24/32 */
  uint32_t compression;      /* +32: BI_RGB(0) or BI_BITFIELDS(3) */
  uint32_t red_mask;         /* +36 */
  uint32_t green_mask;       /* +40 */
  uint32_t blue_mask;        /* +44 */
  uint32_t color_table_size; /* +48 */
  uint8_t  red_shift;        /* +52 */
  uint8_t  green_shift;      /* +53 */
  uint8_t  blue_shift;       /* +54 */
  uint8_t  red_len;          /* +55 */
  uint8_t  green_len;        /* +56 */
  uint8_t  blue_len;         /* +57 */
  uint16_t fmt_id;           /* +58: KWFEX_DIB_FMT_* (0..7) */
  uint32_t reserved;         /* +60: must be 0 */
} kwfex_dibdrv_surface_va_v1;

/* 48 B: Minimal `dibdrv_physdev` metadata snapshot in GuestVA (no host pointers). */
typedef struct kwfex_dibdrv_physdev_meta_v1 {
  uint64_t dib_info_va;      /* +0: GuestVA of live Wine dib_info */
  uint64_t bits_va;          /* +8: GuestVA of row 0 */
  int32_t  bounds[4];        /* +16: left, top, right, bottom */
  uint32_t rop2;             /* +32: Win32 R2_* (1..16) */
  uint32_t flags;            /* +36: bit0 = has_clip_rects */
  uint64_t mapping_epoch;    /* +40: host mprotect/COW epoch */
} kwfex_dibdrv_physdev_meta_v1;

/* 192 B: Zero-copy `primitive_funcs` dispatch request. */
typedef struct kwfex_dibdrv_prim_req_v1 {
  uint32_t                   magic;       /* +0: KWFEX_DIBDRV_PRIM_MAGIC */
  uint32_t                   version;     /* +4: KWFEX_DIBDRV_PRIM_VERSION */
  uint32_t                   op;          /* +8: KWFEX_DIB_OP_* */
  uint16_t                   fmt_id;      /* +12: KWFEX_DIB_FMT_* */
  uint16_t                   reserved0;   /* +14: must be 0 */
  uint32_t                   num_rects;   /* +16: 0..256 */
  int32_t                    offset_x;    /* +20 */
  int32_t                    offset_y;    /* +24 */
  int32_t                    rop2;        /* +28 */
  uint64_t                   rects_va;    /* +32: GuestVA of RECT[num_rects] */
  uint32_t                   and_mask;    /* +40 */
  uint32_t                   xor_mask;    /* +44 */
  uint8_t                    blend_op;    /* +48 */
  uint8_t                    blend_flags; /* +49 */
  uint8_t                    const_alpha; /* +50: runtime alpha 0..255 */
  uint8_t                    alpha_fmt;   /* +51: 0 or AC_SRC_ALPHA(1) */
  uint32_t                   flags;       /* +52: bit0 = require_flat_coalesce */
  uint64_t                   epoch;       /* +56: host mapping epoch */
  kwfex_dibdrv_surface_va_v1 dst;         /* +64: 64 B */
  kwfex_dibdrv_surface_va_v1 src;         /* +128: 64 B */
} kwfex_dibdrv_prim_req_v1;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kwfex_dibdrv_surface_va_v1) == 64u, "surface_va_v1 must be 64 bytes");
_Static_assert(sizeof(kwfex_dibdrv_physdev_meta_v1) == 48u, "physdev_meta_v1 must be 48 bytes");
_Static_assert(sizeof(kwfex_dibdrv_prim_req_v1) == 192u, "prim_req_v1 must be 192 bytes");
_Static_assert(offsetof(kwfex_dibdrv_prim_req_v1, dst) == 64u, "dst offset must be 64");
_Static_assert(offsetof(kwfex_dibdrv_prim_req_v1, src) == 128u, "src offset must be 128");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_DIBDRV_PRIM_CONTRACT_V1_H */
