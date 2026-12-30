/* SPDX-License-Identifier: MIT */
#include "kwfex_guest_memory_v1.h"

enum kwfex_guest_read_span_result_v1
kwfex_guest_read_span_checked_v1(
	const struct kwfex_guest_span_reader_v1 *reader, uint64_t guest_addr,
	uint32_t length, uint8_t *destination)
{
	uint64_t page_offset;
	uint64_t page_remaining;

	if (length == 0 || destination == 0)
		return KWFEX_GUEST_SPAN_INVALID_ARGUMENT_V1;
	if ((uint64_t)length > UINT64_MAX - guest_addr)
		return KWFEX_GUEST_SPAN_ADDR_OVERFLOW_V1;
	if (guest_addr >= KWFEX_GUEST_MEMORY_USER_LIMIT_V1 ||
	    (uint64_t)length > KWFEX_GUEST_MEMORY_USER_LIMIT_V1 - guest_addr)
		return KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1;
	page_offset = guest_addr & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u);
	page_remaining = KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - page_offset;
	if ((uint64_t)length > page_remaining)
		return KWFEX_GUEST_SPAN_BOUNDS_EXCEEDED_V1;
	if (!reader || !reader->read_span)
		return KWFEX_GUEST_SPAN_UNAVAILABLE_V1;

	/* No intermediate buffer: this is the one copy into the service scratch. */
	if (reader->read_span(reader->context, guest_addr, length, destination) != 0)
		return KWFEX_GUEST_SPAN_GUEST_FAULT_V1;
	return KWFEX_GUEST_SPAN_OK_V1;
}

int kwfex_guest_read_span_adapter_v1(void *context, uint64_t guest_addr,
				     uint32_t length, uint8_t *destination)
{
	enum kwfex_guest_read_span_result_v1 result =
		kwfex_guest_read_span_checked_v1(
			(const struct kwfex_guest_span_reader_v1 *)context,
			guest_addr, length, destination);

	return result == KWFEX_GUEST_SPAN_OK_V1 ? 0 : 1;
}
