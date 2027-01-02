/* SPDX-License-Identifier: MIT */
/*
 * Authoritative FastMem DTLB layout & fault-status contract (v1) for the
 * converged kwfex single-tree production core.
 *
 * Pure MIT wire header (zero Wine LGPL code, zero GPL code, zero raw pointers).
 * Layout constants mirror `core/contracts/tlb_layout_v1.json` (UP64 memory64)
 * and `core/contracts/tlb_layout_up32_v1.json` (UP32 wasm32).
 *
 * Runtime TLB bases (`tlb_r_base`, `tlb_w_base`) and validity (`tlb_valid`)
 * are ALWAYS obtained from the host binding (never hardcoded offsets).
 */
#ifndef KWFEX_FASTMEM_TLB_CONTRACT_V1_H
#define KWFEX_FASTMEM_TLB_CONTRACT_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_TLB_SCHEMA_VERSION   UINT32_C(1)
#define KWFEX_TLB_PAGE_SHIFT       UINT32_C(12)
#define KWFEX_TLB_PAGE_SIZE        UINT32_C(4096)
#define KWFEX_TLB_PAGE_MASK        UINT64_C(0xfff)

#define KWFEX_TLB_BITS             UINT32_C(14)
#define KWFEX_TLB_ENTRIES          UINT32_C(16384)
#define KWFEX_TLB_INDEX_MASK       UINT32_C(16383)
#define KWFEX_TLB_ENTRY_BYTES      UINT32_C(16)
#define KWFEX_TLB_TABLE_BYTES      UINT32_C(262144) /* 16384 * 16 B */

#define KWFEX_TLB_INVALID_TAG      UINT64_C(0xffffffffffffffff)
#define KWFEX_TLB_CODE_FLAG        UINT64_C(0x8000000000000000)

/* Shared FastMem preflight / page-slice status codes. */
#define KWFEX_FM_ST_OK             INT32_C(0)
#define KWFEX_FM_ST_FALLBACK       INT32_C(1)
#define KWFEX_FM_ST_EINVAL         INT32_C(2)
#define KWFEX_FM_ST_UNMAPPED       INT32_C(-1)
#define KWFEX_FM_ST_OVERFLOW       INT32_C(-3)
#define KWFEX_FM_ST_NOT_PACKED     INT32_C(-4)
#define KWFEX_FM_ST_COW_RO         INT32_C(-5)
#define KWFEX_FM_ST_CODE_FLAG      INT32_C(-6)
#define KWFEX_FM_ST_OVERLAP        INT32_C(-7)

/* 16 B: Direct-mapped DTLB entry matching kwemu paged backing layout. */
typedef struct kwfex_dtlb_entry_v1 {
  uint64_t tag; /* +0: vpn (or INVALID_TAG, or vpn | CODE_FLAG on write table) */
  uint64_t add; /* +8: (backing_offset - page_va) mod 2^64 */
} kwfex_dtlb_entry_v1;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kwfex_dtlb_entry_v1) == KWFEX_TLB_ENTRY_BYTES, "dtlb entry must be 16 bytes");
_Static_assert(offsetof(kwfex_dtlb_entry_v1, tag) == 0u, "tag offset must be 0");
_Static_assert(offsetof(kwfex_dtlb_entry_v1, add) == 8u, "add offset must be 8");
_Static_assert(KWFEX_TLB_ENTRIES * KWFEX_TLB_ENTRY_BYTES == KWFEX_TLB_TABLE_BYTES, "table size mismatch");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_FASTMEM_TLB_CONTRACT_V1_H */
