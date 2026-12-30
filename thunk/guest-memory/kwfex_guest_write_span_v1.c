/* SPDX-License-Identifier: MIT */
#include "kwfex_guest_write_span_v1.h"

enum kwfex_guest_write_span_result_v1
kwfex_guest_write_span_checked_v1(
	const struct kwfex_guest_write_context_v1 *writer, uint64_t guest_addr,
	uint32_t length, kwfex_guest_write_consume_fn_v1 consume,
	void *consume_context, uint32_t *written)
{
	uint8_t *host_span = 0;
	uint64_t page_offset;
	uint32_t committed = 0u;
	int status;

	if (written)
		*written = 0u;
	if (!written || !writer || !consume || length == 0u)
		return KWFEX_GUEST_WRITE_INVALID_ARGUMENT_V1;
	if ((uint64_t)length > UINT64_MAX - guest_addr)
		return KWFEX_GUEST_WRITE_ADDR_OVERFLOW_V1;
	if (guest_addr >= KWFEX_GUEST_WRITE_USER_LIMIT_V1 ||
	    (uint64_t)length > KWFEX_GUEST_WRITE_USER_LIMIT_V1 - guest_addr)
		return KWFEX_GUEST_WRITE_NOT_USER_ADDRESS_V1;
	page_offset = guest_addr & (KWFEX_GUEST_WRITE_PAGE_SIZE_V1 - 1u);
	if ((uint64_t)length > KWFEX_GUEST_WRITE_PAGE_SIZE_V1 - page_offset)
		return KWFEX_GUEST_WRITE_BOUNDS_EXCEEDED_V1;
	if (writer->compat_mode != 0u)
		return KWFEX_GUEST_WRITE_INVALID_ARGUMENT_V1;
	if (!writer->resolve_writable)
		return KWFEX_GUEST_WRITE_UNAVAILABLE_V1;

	/* The resolver proves PTE_P | PTE_U | PTE_W and owns fault restoration. */
	status = writer->resolve_writable(writer->resolver_context, guest_addr,
					  length, &host_span);
	if (status != 0 || !host_span)
		return KWFEX_GUEST_WRITE_GUEST_FAULT_V1;

	/* This pointer is valid only for this synchronous call; never retain it. */
	status = consume(consume_context, host_span, length, &committed);
	if (committed > length)
		return KWFEX_GUEST_WRITE_INVALID_ARGUMENT_V1;
	*written = committed;
	if (status != 0)
		return KWFEX_GUEST_WRITE_CONSUMER_ABORT_V1;
	return KWFEX_GUEST_WRITE_OK_V1;
}

static enum kwfex_guest_span_overlap_result_v1
validate_guest_range(uint64_t addr, uint64_t length)
{
	if (length > UINT64_MAX - addr)
		return KWFEX_GUEST_OVERLAP_ADDR_OVERFLOW_V1;
	if (length == 0u) {
		if (addr > KWFEX_GUEST_WRITE_USER_LIMIT_V1)
			return KWFEX_GUEST_OVERLAP_NOT_USER_ADDRESS_V1;
		return KWFEX_GUEST_OVERLAP_OK_V1;
	}
	if (addr >= KWFEX_GUEST_WRITE_USER_LIMIT_V1 ||
	    length > KWFEX_GUEST_WRITE_USER_LIMIT_V1 - addr)
		return KWFEX_GUEST_OVERLAP_NOT_USER_ADDRESS_V1;
	return KWFEX_GUEST_OVERLAP_OK_V1;
}

enum kwfex_guest_span_overlap_result_v1
kwfex_guest_spans_overlap_v1(uint64_t in_addr, uint64_t in_length,
			     uint64_t out_addr, uint64_t out_length,
			     int *overlap)
{
	enum kwfex_guest_span_overlap_result_v1 status;

	if (!overlap)
		return KWFEX_GUEST_OVERLAP_INVALID_ARGUMENT_V1;
	*overlap = 0;
	status = validate_guest_range(in_addr, in_length);
	if (status != KWFEX_GUEST_OVERLAP_OK_V1)
		return status;
	status = validate_guest_range(out_addr, out_length);
	if (status != KWFEX_GUEST_OVERLAP_OK_V1)
		return status;
	if (in_length == 0u || out_length == 0u)
		return KWFEX_GUEST_OVERLAP_OK_V1;

	*overlap = in_addr < out_addr + out_length &&
		   out_addr < in_addr + in_length;
	return KWFEX_GUEST_OVERLAP_OK_V1;
}
