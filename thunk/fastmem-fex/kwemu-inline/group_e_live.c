/* SPDX-License-Identifier: MIT */
#include <stdint.h>

#define GROUP_E_BYTES UINT64_C(65536)
#define GROUP_E_WORDS INT32_C(16384)
#define GROUP_E_ROUNDS INT32_C(64)

#if defined(KWFEX_GROUP_E_CHECKED)

/* Mode C baseline: every store is checked through the pinned GuestVA bridge.
 * The whole range is preflighted before the first byte is changed. */
__attribute__((import_module("kwfex_guestva"), import_name("check_write")))
extern int32_t kwfex_gva_check_write(uint64_t guest_va, uint32_t length);
__attribute__((import_module("kwfex_guestva"), import_name("store_u64")))
extern int32_t kwfex_gva_store_u64(uint64_t guest_va, uint64_t value);

__attribute__((export_name("kwfex_group_e_fill_u32")))
int32_t kwfex_group_e_fill_u32(uint64_t dst_va, uint32_t first_byte,
			       int32_t words, int32_t rounds)
{
	if (words != GROUP_E_WORDS || rounds != GROUP_E_ROUNDS)
		return -3;
	const int32_t preflight = kwfex_gva_check_write(dst_va,
							(uint32_t)GROUP_E_BYTES);
	if (preflight != 0)
		return preflight;

	for (int32_t round = 0; round < rounds; ++round) {
		const uint64_t byte = (uint64_t)((first_byte + (uint32_t)round) & 0xffu);
		const uint64_t pattern = byte * UINT64_C(0x0101010101010101);
		for (uint64_t offset = 0; offset < GROUP_E_BYTES; offset += 8u) {
			const int32_t status = kwfex_gva_store_u64(dst_va + offset, pattern);
			if (status != 0)
				return status;
		}
	}
	return 0;
}

#else

#include "kwfex_guestva_group_e.h"

__attribute__((export_name("kwfex_group_e_fill_u32")))
int32_t kwfex_group_e_fill_u32(uint64_t dst_va, uint32_t first_byte,
			       int32_t words, int32_t rounds)
{
	if (words != GROUP_E_WORDS || rounds != GROUP_E_ROUNDS)
		return -KWFEX_GVA_ST_OVERFLOW;

	const int32_t preflight = kwfex_raw_preflight_write_span(
		dst_va, GROUP_E_BYTES);
	if (preflight != KWFEX_GVA_ST_OK)
		return preflight;

	for (int32_t round = 0; round < rounds; ++round) {
		uint64_t cursor = dst_va;
		int32_t remaining = (int32_t)GROUP_E_BYTES;
		const int32_t byte_value = (int32_t)((first_byte + (uint32_t)round) & 0xffu);
		while (remaining > 0) {
			uint64_t backing_offset = 0;
			const int32_t span = kwfex_raw_page_slice_write_span(
				cursor, remaining, &backing_offset);
			if (span <= 0 || span > remaining)
				return -KWFEX_GVA_ST_COW_RO;
			kwfex_back_fill_b(backing_offset, byte_value, span);
			cursor += (uint64_t)(uint32_t)span;
			remaining -= span;
		}
	}
	return KWFEX_GVA_ST_OK;
}

#endif
