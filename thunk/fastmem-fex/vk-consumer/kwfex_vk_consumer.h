/* SPDX-License-Identifier: MIT */
/*
 * Isolated, bounded real-Vulkan payload consumer & wrapper for
 * FastMem x FEX Thunk V1 (Coordinator-frozen FASTMEM-VK-CONSUMER-CONTRACT-V1.md).
 *
 * Pure MIT, zero external library dependencies.
 * Matches #96 @ 68c381da 64-byte kwfex_ft_result_v1 header & payloads byte-for-byte.
 *
 * Strict Guarantees:
 *   - Reconstructs VkBufferCopy[] and VkWriteDescriptorSet[] + VkDescriptorBufferInfo[]
 *     SOLELY from validated payload bytes (NEVER forwards caller arrays on hit).
 *   - Validates magic, committed, op_id, exact layout size, zero reserved bits,
 *     checked u64 sums, descriptor types {6,7,8,9}, SHA-256(payload), and live
 *     in-process Vulkan handles BEFORE any ICD function pointer call.
 *   - Fail-closed on corrupt/malformed/invalid results (0 ICD calls, rejected_invalid++).
 *   - Pre-side-effect stock fallback ONLY when transport is disabled/NULL or returns
 *     KWFEX_FT_ERR_FALLBACK_UNSUPPORTED (1 ICD call, stock_fallbacks++).
 *   - Zero duplicate submit, zero heap allocation in consume path, zero dangling pointers.
 */
#ifndef KWFEX_VK_CONSUMER_H
#define KWFEX_VK_CONSUMER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Frozen Contract Constants (FASTMEM-VK-CONSUMER-CONTRACT-V1.md §2.1) ---- */
#define KWFEX_FT_OP_VK_CMD_COPY_BUFFER         UINT32_C(1)
#define KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS  UINT32_C(2)

#define KWFEX_FT_OK                            UINT32_C(0)
#define KWFEX_FT_ERR_GUEST_FAULT               UINT32_C(1)
#define KWFEX_FT_ERR_INVALID_ARG               UINT32_C(2)
#define KWFEX_FT_ERR_FALLBACK_UNSUPPORTED      UINT32_C(3)

#define KWFEX_FT_OUT_MAGIC                     UINT32_C(0x5446574b) /* "KWFT" LE */
#define KWFEX_FT_RESULT_HEADER_SIZE            UINT32_C(64)

#define KWFEX_FT_MAX_COPY_REGIONS              UINT32_C(4096)
#define KWFEX_FT_MAX_DESC_WRITES               UINT32_C(1024)
#define KWFEX_FT_MAX_DESC_PER_WRITE            UINT32_C(1024)
#define KWFEX_FT_MAX_TOTAL_BUFFER_INFOS        UINT32_C(4096)
#define KWFEX_FT_MAX_PAYLOAD                   UINT32_C(196608) /* total g_out cap incl. 64 B header */
#define KWFEX_FT_MAX_PAYLOAD_BODY              (KWFEX_FT_MAX_PAYLOAD - KWFEX_FT_RESULT_HEADER_SIZE)

#define KWFEX_FT_COPY_HDR_BYTES                UINT32_C(32)
#define KWFEX_FT_COPY_REC_BYTES                UINT32_C(24)
#define KWFEX_FT_WDS_HDR_BYTES                 UINT32_C(24)
#define KWFEX_FT_WDS_REC_BYTES                 UINT32_C(24)
#define KWFEX_FT_DBI_REC_BYTES                 UINT32_C(24)

#define KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET UINT32_C(35)
#define KWFEX_VK_DESC_UNIFORM_BUFFER           UINT32_C(6)
#define KWFEX_VK_DESC_STORAGE_BUFFER           UINT32_C(7)
#define KWFEX_VK_DESC_UNIFORM_BUFFER_DYNAMIC   UINT32_C(8)
#define KWFEX_VK_DESC_STORAGE_BUFFER_DYNAMIC   UINT32_C(9)
#define KWFEX_VK_WHOLE_SIZE_U64                UINT64_MAX

/* Bounded in-process live handle table capacity. */
#ifndef KWFEX_VK_HANDLE_TABLE_CAP
#define KWFEX_VK_HANDLE_TABLE_CAP              UINT32_C(1024)
#endif

/* Consumer return codes. */
#define KWFEX_VKC_OK_CANDIDATE                 (0)  /* validated & dispatched from payload ONLY */
#define KWFEX_VKC_OK_FALLBACK                  (1)  /* pre-side-effect single stock fallback */
#define KWFEX_VKC_ERR_INVALID_RESULT           (-1) /* bad header/magic/op/size/sha256/overflow */
#define KWFEX_VKC_ERR_BAD_HANDLE               (-2) /* unknown/forged/wrong-kind/mismatched handle */
#define KWFEX_VKC_ERR_BAD_ARG                  (-3) /* null ctx/dispatch or invalid arg */
#define KWFEX_VKC_ERR_NO_FALLBACK              (-4) /* fallback requested with no stock path */

/* ---- Binary-compatible Vulkan ABI structs (zero SDK header dependency) ---- */
typedef struct kwfex_vk_buffer_copy {
  uint64_t srcOffset;
  uint64_t dstOffset;
  uint64_t size;
} kwfex_vk_buffer_copy_t;

typedef struct kwfex_vk_descriptor_buffer_info {
  uint64_t buffer;
  uint64_t offset;
  uint64_t range;
} kwfex_vk_descriptor_buffer_info_t;

typedef struct kwfex_vk_write_descriptor_set {
  uint32_t sType;
  const void *pNext;
  uint64_t dstSet;
  uint32_t dstBinding;
  uint32_t dstArrayElement;
  uint32_t descriptorCount;
  uint32_t descriptorType;
  const void *pImageInfo;
  const kwfex_vk_descriptor_buffer_info_t *pBufferInfo;
  const void *pTexelBufferView;
} kwfex_vk_write_descriptor_set_t;

_Static_assert(sizeof(kwfex_vk_buffer_copy_t) == 24u, "VkBufferCopy must be 24 bytes");
_Static_assert(offsetof(kwfex_vk_buffer_copy_t, srcOffset) == 0u, "srcOffset at 0");
_Static_assert(offsetof(kwfex_vk_buffer_copy_t, dstOffset) == 8u, "dstOffset at 8");
_Static_assert(offsetof(kwfex_vk_buffer_copy_t, size) == 16u, "size at 16");
_Static_assert(sizeof(kwfex_vk_descriptor_buffer_info_t) == 24u, "VkDescriptorBufferInfo must be 24 bytes");
_Static_assert(offsetof(kwfex_vk_descriptor_buffer_info_t, buffer) == 0u, "buffer at 0");
_Static_assert(offsetof(kwfex_vk_descriptor_buffer_info_t, offset) == 8u, "offset at 8");
_Static_assert(offsetof(kwfex_vk_descriptor_buffer_info_t, range) == 16u, "range at 16");
#if UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(kwfex_vk_write_descriptor_set_t) == 64u, "VkWriteDescriptorSet must be 64 bytes on LP64");
_Static_assert(offsetof(kwfex_vk_write_descriptor_set_t, pNext) == 8u, "pNext at 8");
_Static_assert(offsetof(kwfex_vk_write_descriptor_set_t, dstSet) == 16u, "dstSet at 16");
_Static_assert(offsetof(kwfex_vk_write_descriptor_set_t, dstBinding) == 24u, "dstBinding at 24");
_Static_assert(offsetof(kwfex_vk_write_descriptor_set_t, dstArrayElement) == 28u, "dstArrayElement at 28");
_Static_assert(offsetof(kwfex_vk_write_descriptor_set_t, descriptorCount) == 32u, "descriptorCount at 32");
_Static_assert(offsetof(kwfex_vk_write_descriptor_set_t, descriptorType) == 36u, "descriptorType at 36");
_Static_assert(offsetof(kwfex_vk_write_descriptor_set_t, pImageInfo) == 40u, "pImageInfo at 40");
_Static_assert(offsetof(kwfex_vk_write_descriptor_set_t, pBufferInfo) == 48u, "pBufferInfo at 48");
_Static_assert(offsetof(kwfex_vk_write_descriptor_set_t, pTexelBufferView) == 56u, "pTexelBufferView at 56");
#endif

/* Live handle kinds validated strictly within the calling process. */
typedef enum kwfex_vk_handle_kind {
  KWFEX_VK_HANDLE_CMD_BUFFER     = 1,
  KWFEX_VK_HANDLE_DEVICE         = 2,
  KWFEX_VK_HANDLE_BUFFER         = 3,
  KWFEX_VK_HANDLE_DESCRIPTOR_SET = 4
} kwfex_vk_handle_kind_t;

typedef struct kwfex_vk_handle_entry {
  uint64_t handle;
  uint32_t kind;
  uint32_t active;
} kwfex_vk_handle_entry_t;

typedef struct kwfex_vk_handle_table {
  kwfex_vk_handle_entry_t entries[KWFEX_VK_HANDLE_TABLE_CAP];
  uint32_t count;
} kwfex_vk_handle_table_t;

/* Separate accounting counters (never conflate hits, fallbacks, rejections). */
typedef struct kwfex_vk_consumer_counters {
  uint64_t candidate_hits;
  uint64_t stock_fallbacks;
  uint64_t rejected_invalid;
  uint64_t icd_calls_copy;
  uint64_t icd_calls_update_desc;
} kwfex_vk_consumer_counters_t;

/* Upstream ICD dispatch & handle resolution callbacks. */
typedef struct kwfex_vk_dispatch {
  void *user;
  void (*pfn_cmd_copy_buffer)(
      void *user,
      uint64_t command_buffer,
      uint64_t src_buffer,
      uint64_t dst_buffer,
      uint32_t region_count,
      const kwfex_vk_buffer_copy_t *regions);
  void (*pfn_update_descriptor_sets)(
      void *user,
      uint64_t device,
      uint32_t write_count,
      const kwfex_vk_write_descriptor_set_t *writes,
      uint32_t copy_count,
      const void *copies);
  /* Optional external live handle validator; if NULL, handle_table is used.
   * Must return non-zero ONLY for a currently live handle of the exact kind. */
  int (*pfn_validate_handle)(
      void *user,
      kwfex_vk_handle_kind_t kind,
      uint64_t handle_bits);
} kwfex_vk_dispatch_t;

/* Optional transport evaluation callbacks for full wrapper entry points.
 * Return KWFEX_FT_OK (0) with *out_buf / *out_len pointing to the 64+N byte result,
 * KWFEX_FT_ERR_FALLBACK_UNSUPPORTED (3) to trigger clean pre-effect stock fallback,
 * or KWFEX_FT_ERR_GUEST_FAULT (1) / KWFEX_FT_ERR_INVALID_ARG (2) to fail closed. */
typedef struct kwfex_vk_transport {
  void *user;
  int (*pfn_eval_copy_buffer)(
      void *user,
      uint64_t command_buffer,
      uint64_t src_buffer,
      uint64_t dst_buffer,
      uint32_t region_count,
      const kwfex_vk_buffer_copy_t *regions,
      const uint8_t **out_buf,
      size_t *out_len);
  int (*pfn_eval_update_descriptor_sets)(
      void *user,
      uint64_t device,
      uint32_t write_count,
      const kwfex_vk_write_descriptor_set_t *writes,
      uint32_t copy_count,
      const void *copies,
      const uint8_t **out_buf,
      size_t *out_len);
} kwfex_vk_transport_t;

/* Caller-owned consumer context (bounded scratch, zero heap allocation). */
typedef struct kwfex_vk_consumer {
  kwfex_vk_dispatch_t dispatch;
  kwfex_vk_transport_t transport;
  int use_handle_table; /* non-zero to validate via built-in handle_table */
  kwfex_vk_handle_table_t handle_table;
  kwfex_vk_consumer_counters_t counters;
  /* Bounded synchronous scratch arrays valid across the entire ICD call. */
  kwfex_vk_buffer_copy_t scratch_copies[KWFEX_FT_MAX_COPY_REGIONS];
  kwfex_vk_write_descriptor_set_t scratch_writes[KWFEX_FT_MAX_DESC_WRITES];
  kwfex_vk_descriptor_buffer_info_t scratch_infos[KWFEX_FT_MAX_TOTAL_BUFFER_INFOS];
} kwfex_vk_consumer_t;

/* ---- Lifecycle & Handle Table API ---- */
void kwfex_vk_consumer_init(
    kwfex_vk_consumer_t *ctx,
    const kwfex_vk_dispatch_t *dispatch,
    const kwfex_vk_transport_t *transport,
    int use_builtin_handle_table);

void kwfex_vk_consumer_reset_counters(kwfex_vk_consumer_t *ctx);
void kwfex_vk_consumer_get_counters(
    const kwfex_vk_consumer_t *ctx,
    kwfex_vk_consumer_counters_t *out);

int kwfex_vk_handle_register(
    kwfex_vk_consumer_t *ctx,
    kwfex_vk_handle_kind_t kind,
    uint64_t handle_bits);

int kwfex_vk_handle_unregister(
    kwfex_vk_consumer_t *ctx,
    kwfex_vk_handle_kind_t kind,
    uint64_t handle_bits);

int kwfex_vk_handle_is_live(
    const kwfex_vk_consumer_t *ctx,
    kwfex_vk_handle_kind_t kind,
    uint64_t handle_bits);

/* ---- Direct Result Consumer API (validates & dispatches solely from payload) ---- */
int kwfex_vk_consume_copy_buffer_result(
    kwfex_vk_consumer_t *ctx,
    const uint8_t *result_buf,
    size_t result_len);

int kwfex_vk_consume_update_descriptor_sets_result(
    kwfex_vk_consumer_t *ctx,
    const uint8_t *result_buf,
    size_t result_len);

/* ---- Full Guest Wrapper API (transport eval + strict consume OR pre-effect fallback) ---- */
int kwfex_vk_cmd_copy_buffer(
    kwfex_vk_consumer_t *ctx,
    uint64_t command_buffer,
    uint64_t src_buffer,
    uint64_t dst_buffer,
    uint32_t region_count,
    const kwfex_vk_buffer_copy_t *p_regions);

int kwfex_vk_update_descriptor_sets(
    kwfex_vk_consumer_t *ctx,
    uint64_t device,
    uint32_t write_count,
    const kwfex_vk_write_descriptor_set_t *p_writes,
    uint32_t copy_count,
    const void *p_copies);

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_VK_CONSUMER_H */
