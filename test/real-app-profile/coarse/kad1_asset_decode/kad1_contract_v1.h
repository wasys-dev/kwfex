/* SPDX-License-Identifier: MIT
 *
 * KAD1 — Coarse-Grained Asset Decode (PNG/zlib) + DIB Blit Contract v1.
 * Fixed-layout LP64 wire struct (_Static_assert verified) shared across
 * x86-64 guest callers, host dispatcher, native oracle, and wasm64 pipeline.
 */
#ifndef KWFEX_KAD1_CONTRACT_V1_H
#define KWFEX_KAD1_CONTRACT_V1_H

#include <stdint.h>
#include <stddef.h>

#define KAD1_MAGIC         0x3144414bu /* "KAD1" LE */
#define KAD1_BATCH_MAGIC   0x3142414bu /* "KAB1" LE */
#define KAD1_ZLIB_MAGIC    0x315a414bu /* "KAZ1" LE */
#define KAD1_VERSION       1u
#define KAD1_MAX_BATCH     32u
#define KAD1_MAX_SRC_BYTES (256u * 1024u)
#define KAD1_MAX_DIM       512u
#define KAD1_MAX_DIB_BYTES (1024u * 1024u)

#define KAD1_FMT_BGRA 0u
#define KAD1_FMT_RGBA 1u

#define KAD1_FLAG_OVERWRITE    0u /* Direct pixel copy into dst DIB */
#define KAD1_FLAG_ALPHA_BLEND  1u /* Porter-Duff src-over alpha blend */
#define KAD1_FLAG_ZLIB_RAW_RGBA 2u /* Payload is zlib-compressed raw RGBA8 */

struct __attribute__((packed)) kad1_decode_req_v1 {
  uint32_t magic;            /* @0  KAD1_MAGIC */
  uint32_t version;          /* @4  KAD1_VERSION */
  uint32_t flags;            /* @8  KAD1_FLAG_* bitmask */
  uint32_t dst_fmt;          /* @12 KAD1_FMT_BGRA or KAD1_FMT_RGBA */
  uint64_t src_va;           /* @16 GuestVA -> compressed PNG or zlib asset */
  uint32_t src_len;          /* @24 Compressed input byte length */
  uint32_t raw_width;        /* @28 Required for KAD1_FLAG_ZLIB_RAW_RGBA; ignored for PNG */
  uint32_t raw_height;       /* @32 Required for KAD1_FLAG_ZLIB_RAW_RGBA; ignored for PNG */
  uint32_t reserved0;        /* @36 */
  uint64_t dst_dib_va;       /* @40 GuestVA -> destination 32bpp DIB */
  uint32_t dst_width;        /* @48 DIB width in pixels */
  uint32_t dst_height;       /* @52 DIB height in pixels */
  uint32_t dst_stride;       /* @56 DIB row stride in bytes (>= dst_width * 4) */
  int32_t  dst_x;            /* @60 Destination blit origin X */
  int32_t  dst_y;            /* @64 Destination blit origin Y */
  uint32_t out_img_width;    /* @68 Output: decoded image width */
  uint32_t out_img_height;   /* @72 Output: decoded image height */
  uint32_t out_bytes_written;/* @76 Output: decoded byte span written to DIB */
};

struct __attribute__((packed)) kad1_batch_req_v1 {
  uint32_t magic;           /* @0  KAD1_BATCH_MAGIC */
  uint32_t version;         /* @4  KAD1_VERSION */
  uint32_t count;           /* @8  1..KAD1_MAX_BATCH */
  uint32_t reserved0;       /* @12 */
  uint64_t items_va;        /* @16 GuestVA -> kad1_decode_req_v1[count] */
  uint32_t out_decoded;     /* @24 Output: assets decoded & blitted */
  uint32_t out_bytes_total; /* @28 Output: total DIB bytes written */
};

struct __attribute__((packed)) kad1_zlib_req_v1 {
  uint32_t magic;      /* @0  KAD1_ZLIB_MAGIC */
  uint32_t version;    /* @4  KAD1_VERSION */
  uint64_t src_va;     /* @8  GuestVA -> zlib-compressed input */
  uint32_t src_len;    /* @16 Compressed byte length */
  uint32_t dst_cap;    /* @20 Output buffer capacity (<= KAD1_MAX_DIB_BYTES) */
  uint64_t dst_va;     /* @24 GuestVA -> uncompressed output */
  uint32_t out_len;    /* @32 Output: uncompressed byte length */
  uint32_t out_crc32;  /* @36 Output: zlib 1.3.1 CRC-32 of uncompressed bytes */
  int32_t  status_out; /* @40 Output: KWFEX_CF_ST_* status */
  uint32_t reserved0;  /* @44 */
};

#ifdef __cplusplus
static_assert(sizeof(kad1_decode_req_v1) == 80u, "kad1_decode_req_v1 == 80");
static_assert(sizeof(kad1_batch_req_v1) == 32u, "kad1_batch_req_v1 == 32");
static_assert(sizeof(kad1_zlib_req_v1) == 48u, "kad1_zlib_req_v1 == 48");
static_assert(offsetof(kad1_decode_req_v1, src_va) == 16u, "src_va @ 16");
static_assert(offsetof(kad1_decode_req_v1, dst_dib_va) == 40u, "dst_dib_va @ 40");
static_assert(offsetof(kad1_decode_req_v1, out_img_width) == 68u, "out_img_width @ 68");
static_assert(offsetof(kad1_zlib_req_v1, out_len) == 32u, "zlib out_len @ 32");
#else
_Static_assert(sizeof(struct kad1_decode_req_v1) == 80u, "kad1_decode_req_v1 == 80");
_Static_assert(sizeof(struct kad1_batch_req_v1) == 32u, "kad1_batch_req_v1 == 32");
_Static_assert(sizeof(struct kad1_zlib_req_v1) == 48u, "kad1_zlib_req_v1 == 48");
_Static_assert(offsetof(struct kad1_decode_req_v1, src_va) == 16u, "src_va @ 16");
_Static_assert(offsetof(struct kad1_decode_req_v1, dst_dib_va) == 40u, "dst_dib_va @ 40");
_Static_assert(offsetof(struct kad1_decode_req_v1, out_img_width) == 68u, "out_img_width @ 68");
_Static_assert(offsetof(struct kad1_zlib_req_v1, out_len) == 32u, "zlib out_len @ 32");
#endif

#endif /* KWFEX_KAD1_CONTRACT_V1_H */
