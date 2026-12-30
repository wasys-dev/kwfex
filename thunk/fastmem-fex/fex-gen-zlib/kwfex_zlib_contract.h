/* SPDX-License-Identifier: MIT */
/*
 * Shared contract for FEX ThunkLibs-generated zlib::uncompress adapted onto
 * the verified #96 @ 68c381da kwemu CPUID/GuestVA transport & Mixed MM envelope.
 *
 * Pure MIT, zero GPL code.
 * NO second ABI, NO second CPU, NO Group D.
 */
#ifndef KWFEX_ZLIB_CONTRACT_H
#define KWFEX_ZLIB_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Frozen #96 @ 68c381da envelope constants + new op_id = 3 ---- */
#define KWFEX_FT_OP_VK_CMD_COPY_BUFFER         UINT32_C(1)
#define KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS  UINT32_C(2)
#define KWFEX_FT_OP_ZLIB_UNCOMPRESS            UINT32_C(3)

#define KWFEX_FT_OK                            UINT32_C(0)
#define KWFEX_FT_ERR_GUEST_FAULT               UINT32_C(1)
#define KWFEX_FT_ERR_INVALID_ARG               UINT32_C(2)
#define KWFEX_FT_ERR_FALLBACK_UNSUPPORTED      UINT32_C(3)

/* Checked GuestVA Mixed MM status codes (matches #92/#96). */
#define KWFEX_GVA_ST_OK                        UINT32_C(0)
#define KWFEX_GVA_ST_FAULT_UNMAPPED            UINT32_C(1)
#define KWFEX_GVA_ST_FAULT_PROT                UINT32_C(2)
#define KWFEX_GVA_ST_FAULT_OVERFLOW            UINT32_C(3)
#define KWFEX_GVA_ST_FAULT_COW_RO              UINT32_C(4)
#define KWFEX_GVA_ST_FALLBACK_UNSUPPORTED      UINT32_C(5)

#define KWFEX_FT_OUT_MAGIC                     UINT32_C(0x5446574b) /* "KWFT" LE */
#define KWFEX_FT_RESULT_HEADER_SIZE            UINT32_C(64)

/* Wave-1 bounded staging limits (oversized calls return FALLBACK_UNSUPPORTED before side effects). */
#define KWFEX_FT_ZLIB_MAX_SRC_BYTES            UINT32_C(262144)  /* 256 KiB */
#define KWFEX_FT_ZLIB_MAX_DST_BYTES            UINT32_C(1048576) /* 1 MiB */

/* Exact wire args struct matching #96 kwfex_ft_call_v1 payload for op_id = 3. */
typedef struct kwfex_ft_zlib_uncompress_args_v1 {
  uint64_t dest_va;
  uint64_t dest_len_va;
  uint64_t source_va;
  uint64_t source_len;
} kwfex_ft_zlib_uncompress_args_v1;

/* Exact 64-byte result header matching #96 kwfex_ft_result_v1 layout:
 *   +0  committed (u32 == 1)
 *   +4  payload_bytes (u32 == 0; output written directly to dest_va / dest_len_va)
 *   +8  magic (u32 == 0x5446574b)
 *   +12 op_id (u32 == 3)
 *   +16 count_a (u32 == bit-cast int32_t zlib_rc)
 *   +20 count_b (u32 == transport status: 0=OK, 1=FAULT, 2=INVALID, 3=FALLBACK)
 *   +24 total_bytes (u64 == out_len on Z_OK, 0 otherwise)
 *   +32 digest[32] (SHA-256 of output bytes[0..out_len-1] on Z_OK, zeroed otherwise) */
typedef struct kwfex_ft_zlib_result_v1 {
  uint32_t committed;
  uint32_t payload_bytes;
  uint32_t magic;
  uint32_t op_id;
  uint32_t count_a;
  uint32_t count_b;
  uint64_t total_bytes;
  uint8_t digest[32];
} kwfex_ft_zlib_result_v1;

#if defined(__cplusplus)
static_assert(sizeof(kwfex_ft_zlib_uncompress_args_v1) == 32u, "args_v1 must be 32 bytes");
static_assert(sizeof(kwfex_ft_zlib_result_v1) == 64u, "result_v1 must be 64 bytes");
#else
_Static_assert(sizeof(kwfex_ft_zlib_uncompress_args_v1) == 32u, "args_v1 must be 32 bytes");
_Static_assert(sizeof(kwfex_ft_zlib_result_v1) == 64u, "result_v1 must be 64 bytes");
#endif

/* Checked GuestVA Mixed MM resolver interface supplied by C2 live harness or unit test. */
typedef struct kwfex_gva_ops {
  void *user;
  /* Returns KWFEX_GVA_ST_* (0 == OK). Must reject unmapped/PROT/COW_RO/overflow atomically. */
  uint32_t (*load_u64)(void *user, uint64_t va, uint64_t *out_val);
  uint32_t (*store_u64)(void *user, uint64_t va, uint64_t val);
  uint32_t (*read_span)(void *user, uint64_t va, void *host_dst, uint64_t len);
  uint32_t (*write_span)(void *user, uint64_t va, const void *host_src, uint64_t len);
} kwfex_gva_ops_t;

/* Guest transport callback invoked by the FEX thunkgen-generated guest packer shim.
 * Returns KWFEX_FT_OK (0) on handled call, KWFEX_FT_ERR_FALLBACK_UNSUPPORTED (3) for
 * pre-side-effect stock fallback, or KWFEX_FT_ERR_GUEST_FAULT (1) / INVALID_ARG (2). */
typedef int (*kwfex_zlib_guest_transport_fn)(
    void *user,
    uint32_t op_id,
    const uint8_t thunk_sha256[32],
    const kwfex_ft_zlib_uncompress_args_v1 *args,
    int *out_zlib_rc,
    kwfex_ft_zlib_result_v1 *out_result);

/* Guest module control exports (libz_kwfex_guest.so). */
typedef void (*kwfex_guest_set_transport_fn)(kwfex_zlib_guest_transport_fn fn, void *user);
typedef const uint8_t *(*kwfex_guest_thunk_id_fn)(void);
typedef int (*kwfex_guest_uncompress_fn)(uint8_t *dest, uint64_t *destLen, const uint8_t *source, uint64_t sourceLen);

/* Host module dispatch exports (libz_kwfex_host.so). */
typedef int (*kwfex_host_dispatch_fn)(
    const uint8_t thunk_sha256[32],
    const kwfex_ft_zlib_uncompress_args_v1 *args,
    const kwfex_gva_ops_t *mm,
    kwfex_ft_zlib_result_v1 *out_result,
    int *out_zlib_rc);
typedef const uint8_t *(*kwfex_host_thunk_id_fn)(void);

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_ZLIB_CONTRACT_H */
