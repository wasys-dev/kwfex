/* SPDX-License-Identifier: MIT */
#include "kwfex_guest_memory_v1.h"

#include <string.h>

static int buffers_overlap(const uint8_t *a, const uint8_t *b, size_t length)
{
#if defined(UINTPTR_MAX)
	uintptr_t a_start = (uintptr_t)a;
	uintptr_t b_start = (uintptr_t)b;
	uintptr_t span = (uintptr_t)length;
	uintptr_t a_end;
	uintptr_t b_end;

	if ((size_t)span != length || a_start > UINTPTR_MAX - span ||
	    b_start > UINTPTR_MAX - span)
		return 1;
	a_end = a_start + span;
	b_end = b_start + span;
	return a_start < b_end && b_start < a_end;
#else
	/* Without uintptr_t, accept only buffers with visibly distinct bases. */
	(void)length;
	return a == b;
#endif
}

enum kwfex_guest_read_result_v1
kwfex_guest_read_exact_v1(const struct kwfex_guest_reader_v1 *reader,
			  uint64_t guest_addr, uint32_t length,
			  uint8_t *destination,
			  size_t destination_capacity,
			  uint8_t *scratch, size_t scratch_capacity,
			  uint64_t *fault_addr)
{
	uint64_t current;
	uint32_t remaining;
	size_t staged_length;

	if (fault_addr)
		*fault_addr = 0;
	if (length == 0)
		return KWFEX_GUEST_READ_OK_V1;
	if (length > KWFEX_GUEST_READ_MAX_BYTES_V1)
		return KWFEX_GUEST_READ_BOUNDS_EXCEEDED_V1;
	/* Match C1 ABI v1's checked exclusive-end rule exactly. */
	if ((uint64_t)length > UINT64_MAX - guest_addr)
		return KWFEX_GUEST_READ_ADDR_OVERFLOW_V1;
	if (!reader || !reader->read_page || !destination || !scratch ||
	    !fault_addr)
		return KWFEX_GUEST_READ_INVALID_ARGUMENT_V1;
	if ((uint64_t)length > (uint64_t)SIZE_MAX ||
	    length > (uint64_t)destination_capacity ||
	    length > (uint64_t)scratch_capacity)
		return KWFEX_GUEST_READ_BOUNDS_EXCEEDED_V1;

	staged_length = (size_t)length;
	if (buffers_overlap(destination, scratch, staged_length))
		return KWFEX_GUEST_READ_INVALID_ARGUMENT_V1;

	/* A private staging buffer makes a later-page fault all-or-nothing. */
	memset(scratch, 0, staged_length);
	current = guest_addr;
	remaining = length;
	while (remaining != 0) {
		uint64_t page_base = current &
			~((uint64_t)KWFEX_GUEST_MEMORY_PAGE_SIZE - 1);
		uint32_t page_offset = (uint32_t)(current - page_base);
		uint32_t page_remaining = KWFEX_GUEST_MEMORY_PAGE_SIZE - page_offset;
		uint32_t chunk = remaining < page_remaining ? remaining : page_remaining;
		uint64_t callback_fault = 0;
		enum kwfex_guest_page_read_result_v1 page_result;

		page_result = reader->read_page(reader->context, page_base,
						page_offset, chunk,
						scratch + (size_t)(length - remaining),
						&callback_fault);
		if (page_result == KWFEX_GUEST_PAGE_READ_FAULT_V1) {
			uint64_t chunk_last = current + (uint64_t)chunk - 1;

			if (callback_fault < current || callback_fault > chunk_last) {
				memset(scratch, 0, staged_length);
				return KWFEX_GUEST_READ_CALLBACK_ERROR_V1;
			}
			*fault_addr = callback_fault;
			memset(scratch, 0, staged_length);
			return KWFEX_GUEST_READ_GUEST_FAULT_V1;
		}
		if (page_result != KWFEX_GUEST_PAGE_READ_OK_V1) {
			memset(scratch, 0, staged_length);
			return KWFEX_GUEST_READ_CALLBACK_ERROR_V1;
		}

		remaining -= chunk;
		if (remaining != 0)
			current += chunk;
	}

	memcpy(destination, scratch, staged_length);
	memset(scratch, 0, staged_length);
	return KWFEX_GUEST_READ_OK_V1;
}
