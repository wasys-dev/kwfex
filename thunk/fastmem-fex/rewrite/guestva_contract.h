/* SPDX-License-Identifier: MIT */
/*
 * Canonical FastMem x FEX Thunk V1 shared constants & x86-64 SysV ABI structs.
 * Matches handoffs/cold-ir/FASTMEM-FEX-THUNK-CONTRACT-V1.md verbatim.
 * Pure MIT; FEX-Emu/FEX @ 77f89219 is design reference ONLY (zero GPL code).
 */
#ifndef KWFEX_GUESTVA_CONTRACT_H
#define KWFEX_GUESTVA_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

/* Op IDs (Section 3). */
#define KWFEX_FT_OP_VK_CMD_COPY_BUFFER         UINT32_C(1)
#define KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS  UINT32_C(2)

/* Canonical call return status codes (Section 5). */
#define KWFEX_FT_OK                            UINT32_C(0)
#define KWFEX_FT_ERR_GUEST_FAULT               UINT32_C(1)
#define KWFEX_FT_ERR_INVALID_ARG               UINT32_C(2)
#define KWFEX_FT_ERR_FALLBACK_UNSUPPORTED      UINT32_C(3)

/* Checked resolver last_status() codes (Section 4). */
#define KWFEX_GVA_ST_OK                        UINT32_C(0)
#define KWFEX_GVA_ST_FAULT_UNMAPPED            UINT32_C(1)
#define KWFEX_GVA_ST_FAULT_PROT                UINT32_C(2)
#define KWFEX_GVA_ST_FAULT_OVERFLOW            UINT32_C(3)
#define KWFEX_GVA_ST_FAULT_COW_RO              UINT32_C(4)
#define KWFEX_GVA_ST_FALLBACK_UNSUPPORTED      UINT32_C(5)

/* Wave-1 bounds (Section 3). */
#define KWFEX_FT_MAX_COPY_REGIONS              UINT32_C(4096)
#define KWFEX_FT_MAX_DESC_WRITES               UINT32_C(1024)
#define KWFEX_FT_MAX_DESC_PER_WRITE            UINT32_C(1024)
#define KWFEX_FT_MAX_TOTAL_BUFFER_INFOS        UINT32_C(4096)

/* Vulkan constants (x86-64 SysV ABI). */
#define KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET UINT32_C(35)
#define KWFEX_VK_DESC_UNIFORM_BUFFER           UINT32_C(6)
#define KWFEX_VK_DESC_STORAGE_BUFFER           UINT32_C(7)
#define KWFEX_VK_DESC_UNIFORM_BUFFER_DYNAMIC   UINT32_C(8)
#define KWFEX_VK_DESC_STORAGE_BUFFER_DYNAMIC   UINT32_C(9)

/* Exact x86-64 SysV struct sizes & field offsets. */
#define KWFEX_VK_BUFFER_COPY_SIZE              UINT32_C(24)
#define KWFEX_VK_BUFFER_COPY_OFF_SRC           UINT32_C(0)
#define KWFEX_VK_BUFFER_COPY_OFF_DST           UINT32_C(8)
#define KWFEX_VK_BUFFER_COPY_OFF_SIZE          UINT32_C(16)

#define KWFEX_VK_WRITE_DESC_SET_SIZE           UINT32_C(64)
#define KWFEX_VK_WDS_OFF_STYPE                 UINT32_C(0)
#define KWFEX_VK_WDS_OFF_PAD0                  UINT32_C(4)
#define KWFEX_VK_WDS_OFF_PNEXT                 UINT32_C(8)
#define KWFEX_VK_WDS_OFF_DST_SET               UINT32_C(16)
#define KWFEX_VK_WDS_OFF_DST_BINDING           UINT32_C(24)
#define KWFEX_VK_WDS_OFF_DST_ARRAY_ELEM        UINT32_C(28)
#define KWFEX_VK_WDS_OFF_DESC_COUNT            UINT32_C(32)
#define KWFEX_VK_WDS_OFF_DESC_TYPE             UINT32_C(36)
#define KWFEX_VK_WDS_OFF_PIMAGE_INFO           UINT32_C(40)
#define KWFEX_VK_WDS_OFF_PBUFFER_INFO          UINT32_C(48)
#define KWFEX_VK_WDS_OFF_PTEXEL_VIEW           UINT32_C(56)

#define KWFEX_VK_DESC_BUFFER_INFO_SIZE         UINT32_C(24)
#define KWFEX_VK_DBI_OFF_BUFFER                UINT32_C(0)
#define KWFEX_VK_DBI_OFF_OFFSET                UINT32_C(8)
#define KWFEX_VK_DBI_OFF_RANGE                 UINT32_C(16)

/* Canonical output header layout in Memory 0 (private_mem), 64 bytes.
 * Offset +0 (committed) and +4 (payload_bytes) are zeroed on ANY fault/error. */
#define KWFEX_FT_OUT_HDR_SIZE                  UINT32_C(64)
#define KWFEX_FT_OUT_MAGIC                     UINT32_C(0x5446574bu) /* "KWFT" LE */

#define KWFEX_FT_OUT_OFF_COMMITTED             UINT32_C(0)
#define KWFEX_FT_OUT_OFF_PAYLOAD_BYTES         UINT32_C(4)
#define KWFEX_FT_OUT_OFF_MAGIC                 UINT32_C(8)
#define KWFEX_FT_OUT_OFF_OP_ID                 UINT32_C(12)
#define KWFEX_FT_OUT_OFF_COUNT_A               UINT32_C(16) /* regionCount / writeCount */
#define KWFEX_FT_OUT_OFF_COUNT_B               UINT32_C(20) /* 0 / totalBufferInfoCount */
#define KWFEX_FT_OUT_OFF_TOTAL_BYTES           UINT32_C(24) /* uint64: sum of copy sizes / 0 */
#define KWFEX_FT_OUT_OFF_DIGEST                UINT32_C(32) /* 32-byte SHA-256 of canonical payload */

/* Canonical serialized record sizes inside Memory 0 payload. */
#define KWFEX_FT_COPY_CMD_HDR_BYTES            UINT32_C(32) /* cmdBuf, srcBuf, dstBuf, regionCount, reserved */
#define KWFEX_FT_COPY_REC_BYTES                UINT32_C(24) /* srcOffset, dstOffset, size */
#define KWFEX_FT_WDS_HDR_BYTES                 UINT32_C(24) /* device, writeCount, reserved, totalInfos, reserved */
#define KWFEX_FT_WDS_REC_BYTES                 UINT32_C(24) /* dstSet, dstBinding, dstArrayElem, descCount, descType */
#define KWFEX_FT_DBI_REC_BYTES                 UINT32_C(24) /* buffer, offset, range */

#endif /* KWFEX_GUESTVA_CONTRACT_H */
