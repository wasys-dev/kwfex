/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_FASTMEM_FEX_MM_CONTRACT_H
#define KWFEX_FASTMEM_FEX_MM_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

#define KWFEX_FT_OP_VK_CMD_COPY_BUFFER UINT32_C(1)
#define KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS UINT32_C(2)

#define KWFEX_FT_OK UINT32_C(0)
#define KWFEX_FT_ERR_GUEST_FAULT UINT32_C(1)
#define KWFEX_FT_ERR_INVALID_ARG UINT32_C(2)
#define KWFEX_FT_ERR_FALLBACK_UNSUPPORTED UINT32_C(3)

#define KWFEX_FT_GVA_OK UINT32_C(0)
#define KWFEX_FT_GVA_UNMAPPED UINT32_C(1)
#define KWFEX_FT_GVA_PROTECTION UINT32_C(2)
#define KWFEX_FT_GVA_OVERFLOW UINT32_C(3)
#define KWFEX_FT_GVA_COW_RO UINT32_C(4)
#define KWFEX_FT_GVA_UNSUPPORTED UINT32_C(5)

#define KWFEX_FT_MAX_COPY_REGIONS UINT32_C(4096)
#define KWFEX_FT_MAX_DESC_WRITES UINT32_C(1024)
#define KWFEX_FT_MAX_DESC_PER_WRITE UINT32_C(1024)
#define KWFEX_FT_MAX_TOTAL_BUFFER_INFOS UINT32_C(4096)
#define KWFEX_FT_MAX_PAYLOAD UINT32_C(196608)
#define KWFEX_FT_RESULT_HEADER_SIZE UINT32_C(64)
#define KWFEX_FT_CALL_MAGIC UINT32_C(0x4b574654)
#define KWFEX_FT_CALL_VERSION UINT32_C(1)
#define KWFEX_FT_OUT_MAGIC UINT32_C(0x5446574b)
#define KWFEX_FT_CPUID_LEAF UINT64_C(0x40004b57)
#define KWFEX_FT_CPUID_MAGIC UINT64_C(0x4b564b32)

#define KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET UINT32_C(35)
#define KWFEX_VK_DESC_UNIFORM_BUFFER UINT32_C(6)
#define KWFEX_VK_DESC_STORAGE_BUFFER UINT32_C(7)
#define KWFEX_VK_DESC_UNIFORM_BUFFER_DYNAMIC UINT32_C(8)
#define KWFEX_VK_DESC_STORAGE_BUFFER_DYNAMIC UINT32_C(9)

/* x86-64 SysV Vulkan record layouts from the coordinator contract. */
struct kwfex_vk_buffer_copy_v1 {
	uint64_t src_offset;
	uint64_t dst_offset;
	uint64_t size;
};

struct kwfex_vk_write_descriptor_set_v1 {
	uint32_t s_type;
	uint32_t pad0;
	uint64_t p_next;
	uint64_t dst_set;
	uint32_t dst_binding;
	uint32_t dst_array_element;
	uint32_t descriptor_count;
	uint32_t descriptor_type;
	uint64_t p_image_info;
	uint64_t p_buffer_info;
	uint64_t p_texel_buffer_view;
};

struct kwfex_vk_descriptor_buffer_info_v1 {
	uint64_t buffer;
	uint64_t offset;
	uint64_t range;
};

struct kwfex_ft_result_v1 {
	uint32_t committed;
	uint32_t payload_bytes;
	uint32_t magic;
	uint32_t op_id;
	uint32_t count_a;
	uint32_t count_b;
	uint64_t total_bytes;
	uint8_t digest[32];
};

struct kwfex_ft_call_v1 {
	uint32_t magic;
	uint32_t version;
	uint32_t op_id;
	uint32_t args_bytes;
	uint64_t args_va;
	uint64_t result_va;
};

struct kwfex_ft_copy_args_v1 {
	uint64_t command_buffer;
	uint64_t src_buffer;
	uint64_t dst_buffer;
	uint32_t region_count;
	uint32_t reserved;
	uint64_t regions_va;
};

struct kwfex_ft_update_args_v1 {
	uint64_t device;
	uint32_t write_count;
	uint32_t copy_count;
	uint64_t writes_va;
	uint64_t copies_va;
};

_Static_assert(sizeof(struct kwfex_vk_buffer_copy_v1) == 24,
	       "VkBufferCopy x86-64 SysV layout");
_Static_assert(sizeof(struct kwfex_vk_write_descriptor_set_v1) == 64,
	       "VkWriteDescriptorSet x86-64 SysV layout");
_Static_assert(offsetof(struct kwfex_vk_write_descriptor_set_v1, p_next) == 8,
	       "VkWriteDescriptorSet.pNext offset");
_Static_assert(offsetof(struct kwfex_vk_write_descriptor_set_v1, p_buffer_info) == 48,
	       "VkWriteDescriptorSet.pBufferInfo offset");
_Static_assert(sizeof(struct kwfex_vk_descriptor_buffer_info_v1) == 24,
	       "VkDescriptorBufferInfo x86-64 SysV layout");
_Static_assert(sizeof(struct kwfex_ft_result_v1) == 64,
	       "FastMem canonical output header layout");
_Static_assert(sizeof(struct kwfex_ft_call_v1) == 32,
	       "FastMem call envelope layout");
_Static_assert(sizeof(struct kwfex_ft_copy_args_v1) == 40,
	       "vkCmdCopyBuffer argument layout");
_Static_assert(sizeof(struct kwfex_ft_update_args_v1) == 32,
	       "vkUpdateDescriptorSets argument layout");

/* Resolver surface implemented by the pinned ABI 10 CPU overlay. */
uint32_t kwfex_gva_reset_v1(const void *cpu_state);
uint32_t kwfex_gva_copy_from_v1(const void *cpu_state, uint64_t guest_va,
				uint32_t length, uint8_t *private_dst);
uint32_t kwfex_gva_copy_to_v1(const void *cpu_state, uint64_t guest_va,
			       uint32_t length, const uint8_t *private_src);
uint32_t kwfex_gva_check_write_v1(const void *cpu_state, uint64_t guest_va,
				  uint32_t length);
uint32_t kwfex_gva_load_u8_v1(const void *cpu_state, uint64_t guest_va);
uint32_t kwfex_gva_load_u16_v1(const void *cpu_state, uint64_t guest_va);
uint32_t kwfex_gva_load_u32_v1(const void *cpu_state, uint64_t guest_va);
uint64_t kwfex_gva_load_u64_v1(const void *cpu_state, uint64_t guest_va);
uint32_t kwfex_gva_store_u8_v1(const void *cpu_state, uint64_t guest_va,
			       uint32_t value);
uint32_t kwfex_gva_store_u16_v1(const void *cpu_state, uint64_t guest_va,
				uint32_t value);
uint32_t kwfex_gva_store_u32_v1(const void *cpu_state, uint64_t guest_va,
				uint32_t value);
uint32_t kwfex_gva_store_u64_v1(const void *cpu_state, uint64_t guest_va,
				uint64_t value);
uint32_t kwfex_gva_last_status_v1(void);
uint64_t kwfex_gva_read_calls_v1(void);
uint64_t kwfex_gva_write_calls_v1(void);
uint64_t kwfex_gva_fault_calls_v1(void);
uint64_t kwfex_gva_read_bytes_v1(void);
uint64_t kwfex_gva_write_bytes_v1(void);
uint64_t kwfex_gva_last_fault_addr_v1(void);
uint32_t kwfex_gva_last_fault_access_v1(void);

#endif
