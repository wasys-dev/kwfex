/* SPDX-License-Identifier: MIT */
/*
 * KDF2 (v1) ABI 10 component-driver batch dispatch contract for the unified
 * zero-copy multi-memory `mem1` Wine 11.0 `dibdrv` component
 * (`wine-dibdrv-component-mem1.wasm`).
 *
 * Pure MIT wire header (zero Wine LGPL code, zero raw pointers, identical fixed
 * layout across x86-64 LP64, wasm64 LP64, and wasm32).
 *
 * Allows x86-64 Wine `win32u.so` to submit an entire `dib_driver` GDI batch
 * (`PatBlt` + `Rectangle` + `LineTo` + `Polyline` + `Ellipse` + `RoundRect` +
 * `ExtFloodFill` + `StretchBlt` + `AlphaBlend` + `BitBlt` + clip `RGNDATA` +
 * solid/hatch/pattern brushes) into ONE resident `wine-dibdrv-component-mem1.wasm`
 * instance with:
 *   - ZERO pixel staging (`copy_b2p=0`, `copy_p2b=0`)
 *   - ZERO cross-module `KPF1` bridge overhead (in-module `kwfex_mem1_dispatch_v1`)
 *   - ZERO `env.*` or `wasi_*` imports
 *   - Atomic preflight validation before mutation (`-1`/`-5`/`-6`/`-7`)
 */
#ifndef KWFEX_DIBDRV_KDF2_CONTRACT_V1_H
#define KWFEX_DIBDRV_KDF2_CONTRACT_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_KDF2_MAGIC            UINT32_C(0x4b444632) /* "KDF2" LE */
#define KWFEX_KDF2_VERSION          UINT32_C(1)
#define KWFEX_KDF2_MAX_BATCH_CMDS   UINT32_C(256)
#define KWFEX_KDF2_MAX_CLIP_RECTS   UINT32_C(64)
#define KWFEX_KDF2_MAX_POLY_PTS     UINT32_C(64)

/* Component-driver opcodes (1..12). */
#define KWFEX_KDF2_OP_PATBLT        UINT32_C(1)
#define KWFEX_KDF2_OP_ALPHABLEND    UINT32_C(2)
#define KWFEX_KDF2_OP_STRETCHBLT    UINT32_C(3)
#define KWFEX_KDF2_OP_BITBLT        UINT32_C(4)
#define KWFEX_KDF2_OP_RECTANGLE     UINT32_C(5)
#define KWFEX_KDF2_OP_LINETO        UINT32_C(6)
#define KWFEX_KDF2_OP_POLYLINE      UINT32_C(7)
#define KWFEX_KDF2_OP_ELLIPSE       UINT32_C(8)
#define KWFEX_KDF2_OP_ROUNDRECT     UINT32_C(9)
#define KWFEX_KDF2_OP_EXTFLOODFILL  UINT32_C(10)
#define KWFEX_KDF2_OP_SET_CLIP_RGN  UINT32_C(11)
#define KWFEX_KDF2_OP_SELECT_BRUSH  UINT32_C(12)
#define KWFEX_KDF2_OP_POLYGON       UINT32_C(13)
#define KWFEX_KDF2_OP_ARC           UINT32_C(14)
#define KWFEX_KDF2_OP_CHORD         UINT32_C(15)
#define KWFEX_KDF2_OP_POLYPOLYLINE  UINT32_C(16)
#define KWFEX_KDF2_OP_PIE           UINT32_C(17)
#define KWFEX_KDF2_OP_GRADIENT_FILL UINT32_C(18)
#define KWFEX_KDF2_OP_GLYPH_ALPHA8  UINT32_C(19)
#define KWFEX_KDF2_OP_GLYPH_LCD     UINT32_C(20)
#define KWFEX_KDF2_OP_NON32_BATCH   UINT32_C(21)

/* Command flags. */
#define KWFEX_KDF2_FLAG_SELF_COPY       UINT32_C(1)
#define KWFEX_KDF2_FLAG_SOURCE_OFFSET   UINT32_C(2)
#define KWFEX_KDF2_FLAG_SOURCE_GEOMETRY UINT32_C(4)
#define KWFEX_KDF2_FLAG_HAS_EXT_SRC_RC  UINT32_C(8)

/* Brush style constants matching Win32 LOGBRUSH.lbStyle. */
#define KWFEX_KDF2_BS_SOLID         UINT32_C(0)
#define KWFEX_KDF2_BS_NULL          UINT32_C(1)
#define KWFEX_KDF2_BS_HATCHED       UINT32_C(2)
#define KWFEX_KDF2_BS_PATTERN       UINT32_C(3)

/* Flood-fill type constants matching Win32 ExtFloodFill. */
#define KWFEX_KDF2_FLOODFILLBORDER  UINT32_C(0)
#define KWFEX_KDF2_FLOODFILLSURFACE UINT32_C(1)

/* 64 B: Batch dispatch header (zero raw pointers). */
typedef struct kwfex_kdf2_batch_hdr_v1 {
  uint32_t magic;                /* +0: KWFEX_KDF2_MAGIC */
  uint32_t version;              /* +4: KWFEX_KDF2_VERSION */
  uint32_t cmd_count;            /* +8: 1..KWFEX_KDF2_MAX_BATCH_CMDS */
  uint32_t flags;                /* +12: reserved (0) */
  uint64_t dst_va;               /* +16: GuestVA of destination DIB row 0 in mem0 */
  uint64_t src_va;               /* +24: GuestVA of default source DIB row 0 (or 0) */
  int32_t  dst_w;                /* +32 */
  int32_t  dst_h;                /* +36 */
  int32_t  dst_stride;           /* +40: bytes/row (> 0, multiple of 4) */
  int32_t  src_w;                /* +44 */
  int32_t  src_h;                /* +48 */
  int32_t  src_stride;           /* +52: bytes/row */
  uint64_t rect_scratch_va;      /* +56: optional disjoint GuestVA scratch for KPF1 rects */
} kwfex_kdf2_batch_hdr_v1;

/* 128 B: Single command record inside a KDF2 batch (zero raw pointers). */
typedef struct kwfex_kdf2_cmd_v1 {
  uint32_t op;                   /* +0: KWFEX_KDF2_OP_* */
  uint32_t flags;                /* +4: KWFEX_KDF2_FLAG_* */
  uint64_t dst_va;               /* +8: 0 -> inherit batch header dst_va */
  uint64_t src_va;               /* +16: 0 -> inherit batch header src_va */
  int32_t  l;                    /* +24: left / x0 / flood x */
  int32_t  t;                    /* +28: top / y0 / flood y */
  int32_t  r;                    /* +32: right / x1 */
  int32_t  b;                    /* +36: bottom / y1 */
  int32_t  sx;                   /* +40: src left (STRETCHBLT/BITBLT/ALPHABLEND) */
  int32_t  sy;                   /* +44: src top */
  int32_t  sw;                   /* +48: src width (0 -> r - l) */
  int32_t  sh;                   /* +52: src height (0 -> b - t) */
  uint32_t rop;                  /* +56: Win32 ROP3 / floodfill type */
  uint32_t pen_colorref;         /* +60: 0x00BBGGRR */
  uint32_t brush_colorref;       /* +64: 0x00BBGGRR (or floodfill color) */
  uint32_t brush_style;          /* +68: KWFEX_KDF2_BS_* */
  uint32_t brush_hatch;          /* +72: Win32 HS_* hatch style (0..5) */
  uint32_t aux0;                 /* +76: RoundRect ew / Polyline count / clip rect count / pattern seed */
  uint32_t aux1;                 /* +80: RoundRect eh / pattern w / RGN flag */
  uint8_t  const_alpha;          /* +84: BLENDFUNCTION.SourceConstantAlpha */
  uint8_t  alpha_fmt;            /* +85: BLENDFUNCTION.AlphaFormat (0 or AC_SRC_ALPHA) */
  uint16_t pen_width;            /* +86: 0 or 1+ */
  uint64_t aux_va;               /* +88: GuestVA of POINT[] / RGNDATA / 8x8 pattern pixels (or 0) */
  uint32_t aux_bytes;            /* +96: byte length of aux_va buffer */
  int32_t  dst_w;                /* +100: 0 -> inherit header dst_w */
  int32_t  dst_h;                /* +104: 0 -> inherit header dst_h */
  int32_t  dst_stride;           /* +108: 0 -> inherit header dst_stride */
  int32_t  src_w;                /* +112: 0 -> inherit header src_w */
  int32_t  src_h;                /* +116: 0 -> inherit header src_h */
  int32_t  src_stride;           /* +120: 0 -> inherit header src_stride */
  uint32_t reserved;             /* +124: must be 0 */
} kwfex_kdf2_cmd_v1;

/* 32 B: Batch execution telemetry & status summary. */
typedef struct kwfex_kdf2_result_v1 {
  int32_t  status;               /* +0: 0 = OK, else negative fault (-1/-5/-6/-7) or >0 EINVAL */
  uint32_t cmds_completed;       /* +4 */
  uint32_t in_module_kpf1_calls; /* +8: direct in-module kwfex_mem1_dispatch_v1 calls */
  uint32_t mem0_pixel_ops;       /* +12: zero-copy mem0 helper ops (non-KPF1 fallback primitives) */
  uint32_t trap_hits;            /* +16: must remain 0 */
  uint32_t fault_cmd_index;      /* +20 */
  uint64_t reserved;             /* +24 */
} kwfex_kdf2_result_v1;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kwfex_kdf2_batch_hdr_v1) == 64u, "kdf2 batch header must be 64 bytes");
_Static_assert(offsetof(kwfex_kdf2_batch_hdr_v1, dst_va) == 16u, "dst_va offset");
_Static_assert(offsetof(kwfex_kdf2_batch_hdr_v1, rect_scratch_va) == 56u, "rect_scratch_va offset");
_Static_assert(sizeof(kwfex_kdf2_cmd_v1) == 128u, "kdf2 cmd must be 128 bytes");
_Static_assert(offsetof(kwfex_kdf2_cmd_v1, aux_va) == 88u, "aux_va offset");
_Static_assert(sizeof(kwfex_kdf2_result_v1) == 32u, "kdf2 result must be 32 bytes");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_DIBDRV_KDF2_CONTRACT_V1_H */
