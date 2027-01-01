/* SPDX-License-Identifier: MIT */
/*
 * Phase 2 `dib_driver`-level `wasm64` LP64 dispatch contract (v1, "KDF1") for
 * live Wine 11.0 `dibdrv` integration into fragmented Linux-MM `mem1` PFNs.
 *
 * Pure MIT wire header (zero Wine LGPL code, zero raw pointers, identical fixed
 * 128-byte layout across x86-64 LP64, wasm64 LP64, and wasm32).
 *
 * Core invariants:
 *   1. All pixel buffers stay strictly in Linux-MM `mem1` via `KPF1` (`staging=0`).
 *   2. ZERO Wasm `mem0` private-pointer escapes into Linux-MM structs.
 *   3. Note: Wine 11.0 `dibdrv` has NO `dibdrv_BitBlt` symbol — `BITBLT` (op=4)
 *      routes 1:1 through unmodified `dibdrv_StretchBlt -> GetImage + PutImage`.
 *   4. All 12 irreducible Win32u reverse callbacks remain strictly trapped
 *      (`kwfex_dibdrv_12cb_contract_v1.json`, `trapHits=0` on all 6 KDF1 ops).
 */
#ifndef KWFEX_DIBDRV_DRIVER_CONTRACT_V1_H
#define KWFEX_DIBDRV_DRIVER_CONTRACT_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_DIBDRV_DRV_MAGIC      UINT32_C(0x4b444631) /* "KDF1" LE */
#define KWFEX_DIBDRV_DRV_VERSION    UINT32_C(1)

/* Driver-level dispatch ops routed through unmodified Wine 11.0 `dib_driver`. */
#define KWFEX_KDF_OP_PATBLT         UINT32_C(1)
#define KWFEX_KDF_OP_ALPHABLEND     UINT32_C(2)
#define KWFEX_KDF_OP_STRETCHBLT     UINT32_C(3)
#define KWFEX_KDF_OP_BITBLT         UINT32_C(4)
#define KWFEX_KDF_OP_RECTANGLE      UINT32_C(5)
#define KWFEX_KDF_OP_LINETO         UINT32_C(6)

/* BITBLT only: same-surface, 1:1 SRCCOPY. reserved[0..1] contain signed
 * int32 source-minus-destination x/y offsets in two's complement. */
#define KWFEX_KDF_FLAG_SELF_COPY     UINT32_C(1)

/* BITBLT (SRCCOPY) or ALPHABLEND: disjoint, equally sized 8888 surfaces,
 * 1:1 source and destination rectangles.
 * reserved[0..1] contain signed source-minus-destination x/y offsets;
 * at least one must be nonzero. Mutually exclusive with SELF_COPY. For
 * ALPHABLEND rop is zero, alpha_fmt is 0 or 1, const_alpha is 0..255. */
#define KWFEX_KDF_FLAG_SOURCE_OFFSET  UINT32_C(2)

/* BITBLT (SRCCOPY) or ALPHABLEND, disjoint 8888 surfaces with different
 * geometry, 1:1 rectangles. reserved[0..1] are signed source-minus-destination
 * x/y offsets (possibly zero); reserved[2..4] are positive int32 source width,
 * height and stride. At least one differs from the destination. Both spans
 * must fit INT32_MAX and the GuestVA ranges must be disjoint. */
#define KWFEX_KDF_FLAG_SOURCE_GEOMETRY UINT32_C(4)

/* 128 B: LP64-neutral driver-level dispatch request (zero raw pointers). */
typedef struct kwfex_dibdrv_drv_req_v1 {
  uint32_t magic;          /* +0: KWFEX_DIBDRV_DRV_MAGIC */
  uint32_t version;        /* +4: KWFEX_DIBDRV_DRV_VERSION */
  uint32_t op;             /* +8: KWFEX_KDF_OP_* (1..6) */
  uint32_t flags;          /* +12: 0, SELF_COPY, SOURCE_OFFSET or SOURCE_GEOMETRY */
  uint64_t dst_va;         /* +16: GuestVA of destination DIB row 0 in mem1 */
  uint64_t src_va;         /* +24: GuestVA of source DIB row 0 in mem1 (or 0) */
  int32_t  w;              /* +32: surface width in pixels */
  int32_t  h;              /* +36: surface height in pixels */
  int32_t  stride;         /* +40: signed/positive row stride in bytes */
  int32_t  l;              /* +44: left (or LineTo x0) */
  int32_t  t;              /* +48: top (or LineTo y0) */
  int32_t  r;              /* +52: right (or LineTo x1) */
  int32_t  b;              /* +56: bottom (or LineTo y1) */
  uint32_t rop;            /* +60: Win32 ROP3 (PatBlt/BitBlt/StretchBlt) */
  uint32_t pen_colorref;   /* +64: Win32 COLORREF 0x00BBGGRR */
  uint32_t brush_colorref; /* +68: Win32 COLORREF 0x00BBGGRR */
  uint8_t  const_alpha;    /* +72: BLENDFUNCTION.SourceConstantAlpha (0..255) */
  uint8_t  alpha_fmt;      /* +73: BLENDFUNCTION.AlphaFormat (0 or AC_SRC_ALPHA) */
  uint16_t reserved0;      /* +74: must be 0 */
  uint32_t reserved[13];   /* +76: offsets [0..1], source geometry [2..4] only if flagged */
} kwfex_dibdrv_drv_req_v1;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kwfex_dibdrv_drv_req_v1) == 128u, "drv_req_v1 must be 128 bytes");
_Static_assert(offsetof(kwfex_dibdrv_drv_req_v1, dst_va) == 16u, "dst_va offset must be 16");
_Static_assert(offsetof(kwfex_dibdrv_drv_req_v1, src_va) == 24u, "src_va offset must be 24");
_Static_assert(offsetof(kwfex_dibdrv_drv_req_v1, rop) == 60u, "rop offset must be 60");
_Static_assert(offsetof(kwfex_dibdrv_drv_req_v1, const_alpha) == 72u, "const_alpha offset must be 72");
_Static_assert(offsetof(kwfex_dibdrv_drv_req_v1, reserved) == 76u, "reserved offset must be 76");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_DIBDRV_DRIVER_CONTRACT_V1_H */
