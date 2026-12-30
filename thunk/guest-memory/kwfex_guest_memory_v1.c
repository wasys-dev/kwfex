/* SPDX-License-Identifier: MIT */
#include "kwfex_guest_memory_v1.h"

#include <string.h>

static enum kwfex_guest_read_result_v1
fail_transaction(const struct kwfex_guest_stream_sink_v1 *sink,
		 uint8_t *page_scratch,
		 enum kwfex_guest_read_result_v1 result)
{
	memset(page_scratch, 0, KWFEX_GUEST_MEMORY_PAGE_SIZE);
	sink->abort(sink->context);
	return result;
}

enum kwfex_guest_read_result_v1
kwfex_guest_read_stream_v1(const struct kwfex_guest_reader_v1 *reader,
			   uint64_t guest_addr, uint32_t length,
			   uint8_t *page_scratch,
			   size_t page_scratch_capacity,
			   const struct kwfex_guest_stream_sink_v1 *sink,
			   uint64_t *fault_addr)
{
	uint64_t current;
	uint32_t remaining;
	enum kwfex_guest_consume_result_v1 consume_result;

	if (fault_addr)
		*fault_addr = 0;
	if (length == 0)
		return KWFEX_GUEST_READ_OK_V1;
	if (length > KWFEX_GUEST_READ_MAX_BYTES_V1)
		return KWFEX_GUEST_READ_BOUNDS_EXCEEDED_V1;
	/* Match C1 Thunk ABI v1's checked exclusive-end rule exactly. */
	if ((uint64_t)length > UINT64_MAX - guest_addr)
		return KWFEX_GUEST_READ_ADDR_OVERFLOW_V1;
	if (!reader || !reader->read_page || !page_scratch || !sink ||
	    !sink->begin || !sink->consume_span || !sink->finish || !sink->abort ||
	    !fault_addr)
		return KWFEX_GUEST_READ_INVALID_ARGUMENT_V1;
	if (page_scratch_capacity < KWFEX_GUEST_MEMORY_PAGE_SIZE)
		return KWFEX_GUEST_READ_BOUNDS_EXCEEDED_V1;

	consume_result = sink->begin(sink->context, guest_addr, length);
	if (consume_result != KWFEX_GUEST_CONSUME_OK_V1)
		return KWFEX_GUEST_READ_CONSUMER_ERROR_V1;

	current = guest_addr;
	remaining = length;
	while (remaining != 0) {
		uint64_t page_base = current &
			~((uint64_t)KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u);
		uint32_t page_offset = (uint32_t)(current - page_base);
		uint32_t page_remaining = KWFEX_GUEST_MEMORY_PAGE_SIZE - page_offset;
		uint32_t chunk = remaining < page_remaining ? remaining : page_remaining;
		uint64_t callback_fault = 0;
		enum kwfex_guest_page_read_result_v1 page_result;

		memset(page_scratch, 0, KWFEX_GUEST_MEMORY_PAGE_SIZE);
		page_result = reader->read_page(reader->context, page_base,
						page_offset, chunk, page_scratch,
						&callback_fault);
		if (page_result == KWFEX_GUEST_PAGE_READ_FAULT_V1) {
			uint64_t chunk_last = current + (uint64_t)chunk - 1u;

			if (callback_fault < current || callback_fault > chunk_last)
				return fail_transaction(sink, page_scratch,
						       KWFEX_GUEST_READ_CALLBACK_ERROR_V1);
			*fault_addr = callback_fault;
			return fail_transaction(sink, page_scratch,
						KWFEX_GUEST_READ_GUEST_FAULT_V1);
		}
		if (page_result != KWFEX_GUEST_PAGE_READ_OK_V1)
			return fail_transaction(sink, page_scratch,
						KWFEX_GUEST_READ_CALLBACK_ERROR_V1);

		consume_result = sink->consume_span(sink->context, current,
						    page_scratch, chunk);
		memset(page_scratch, 0, KWFEX_GUEST_MEMORY_PAGE_SIZE);
		if (consume_result != KWFEX_GUEST_CONSUME_OK_V1)
			return fail_transaction(sink, page_scratch,
						KWFEX_GUEST_READ_CONSUMER_ERROR_V1);

		remaining -= chunk;
		if (remaining != 0)
			current += chunk;
	}

	consume_result = sink->finish(sink->context);
	if (consume_result != KWFEX_GUEST_CONSUME_OK_V1)
		return fail_transaction(sink, page_scratch,
					KWFEX_GUEST_READ_CONSUMER_ERROR_V1);
	return KWFEX_GUEST_READ_OK_V1;
}
