/* SPDX-License-Identifier: MIT */
#include "real_lib_lto.h"

#include <stddef.h>

#if defined(KWFEX_REAL_LIB_WASM)
#include "kwfex_guestva_group_e.h"

typedef struct {
	uint64_t source0;
	uint64_t source1;
	uint64_t output;
} real_lib_io_t;

static inline uint8_t source_byte(const real_lib_io_t *io, uint32_t index)
{
	const uint64_t offset = index < 32768u
		? io->source0 + index : io->source1 + (index - 32768u);
	return (uint8_t)kwfex_back_load_u8(offset);
}

static inline void output_u32(const real_lib_io_t *io, uint32_t index,
			      uint32_t value)
{
	kwfex_back_store_u32(io->output + index, value);
}

static inline void output_byte(const real_lib_io_t *io, uint32_t index,
			       uint8_t value)
{
	kwfex_back_store_u8(io->output + index, value);
}
#else
typedef struct {
	const uint8_t *source;
	uint8_t *output;
} real_lib_io_t;

static inline uint8_t source_byte(const real_lib_io_t *io, uint32_t index)
{
	return io->source[index];
}

static inline void output_u32(const real_lib_io_t *io, uint32_t index,
			      uint32_t value)
{
	io->output[index] = (uint8_t)value;
	io->output[index + 1u] = (uint8_t)(value >> 8);
	io->output[index + 2u] = (uint8_t)(value >> 16);
	io->output[index + 3u] = (uint8_t)(value >> 24);
}

static inline void output_byte(const real_lib_io_t *io, uint32_t index,
			       uint8_t value)
{
	io->output[index] = value;
}
#endif

/* One shared C implementation is compiled for the native x86 guest and the
 * Wasm D module. Only byte access differs: the native arm dereferences its
 * ordinary Linux mapping, while D loads directly from the checked backing
 * memory offsets returned by the synchronous page-slice resolver. */
static void checksum_rounds(const real_lib_io_t *io, uint32_t rounds)
{
	for (uint32_t round = 0; round < rounds; ++round) {
		/* Seed each measured round differently so LTO cannot fold 64
		 * identical checksum passes into one pass plus output replication. */
		uint32_t crc = UINT32_C(0xffffffff) ^ round;
		uint32_t adler_a = round + 1u;
		uint32_t adler_b = 0u;
		for (uint32_t index = 0; index < KWFEX_REAL_LIB_OUTPUT_BYTES - 8u;
		     ++index) {
			const uint32_t byte = (uint8_t)(source_byte(io, index) +
				(uint8_t)(round * 13u + index * 7u));
			output_byte(io, index, (uint8_t)byte);
			crc ^= byte;
			for (uint32_t bit = 0; bit < 8u; ++bit) {
				const uint32_t mask = 0u - (crc & 1u);
				crc = (crc >> 1) ^ (UINT32_C(0xedb88320) & mask);
			}
			adler_a += byte;
			if (adler_a >= 65521u)
				adler_a -= 65521u;
			adler_b += adler_a;
			if (adler_b >= 65521u)
				adler_b -= 65521u;
		}
		output_u32(io, KWFEX_REAL_LIB_OUTPUT_BYTES - 8u,
			   crc ^ UINT32_C(0xffffffff));
		output_u32(io, KWFEX_REAL_LIB_OUTPUT_BYTES - 4u,
			   (adler_b << 16) | adler_a);
	}
}

#if defined(KWFEX_REAL_LIB_WASM)
static int ranges_overlap(uint64_t left, uint64_t left_length,
			  uint64_t right, uint64_t right_length)
{
	if (left_length > UINT64_MAX - left || right_length > UINT64_MAX - right)
		return 1;
	const uint64_t left_end = left + left_length;
	const uint64_t right_end = right + right_length;
	return left < right_end && right < left_end;
}

/* Resolve and validate every input and output span before checksum_rounds()
 * can modify output. A failed first pass may mean the current CPU TLB has not
 * been warmed yet; the caller then performs the complete checked preflight
 * and retries all four spans. */
static int32_t resolve_real_lib_spans(uint64_t source_va, uint64_t output_va,
				      real_lib_io_t *io)
{
	int32_t span = kwfex_raw_page_slice_read_span(source_va, 32768,
						      &io->source0);
	if (span != 32768)
		return -KWFEX_GVA_ST_UNMAPPED;
	span = kwfex_raw_page_slice_read_span(source_va + 32768u, 32768,
					      &io->source1);
	if (span != 32768)
		return -KWFEX_GVA_ST_UNMAPPED;
	span = kwfex_raw_page_slice_write_span(output_va, 32768, &io->output);
	if (span != 32768)
		return -KWFEX_GVA_ST_COW_RO;
	uint64_t output1;
	span = kwfex_raw_page_slice_write_span(output_va + 32768u,
						 32768, &output1);
	if (span != 32768 || output1 != io->output + 32768u)
		return -KWFEX_GVA_ST_COW_RO;
	return KWFEX_GVA_ST_OK;
}

__attribute__((export_name("kwfex_real_lib_lto_run")))
int32_t kwfex_real_lib_lto_run(uint64_t source_va, uint64_t output_va,
			       uint32_t input_bytes, uint32_t rounds)
{
	if (input_bytes != KWFEX_REAL_LIB_INPUT_BYTES || rounds == 0u ||
	    rounds > KWFEX_REAL_LIB_MEASURED_ROUNDS)
		return -KWFEX_GVA_ST_OVERFLOW;
	const uint64_t output_bytes = KWFEX_REAL_LIB_OUTPUT_BYTES;
	if (ranges_overlap(source_va, input_bytes, output_va, output_bytes))
		return -KWFEX_GVA_ST_OVERFLOW;

	real_lib_io_t io;
	int32_t status = resolve_real_lib_spans(source_va, output_va, &io);
	if (status != KWFEX_GVA_ST_OK) {
		/* Cold or stale TLB entries take the checked path. It validates both
		 * complete ranges before any output byte is changed. */
		status = kwfex_raw_preflight_read_span(source_va, input_bytes);
		if (status != 0)
			return status;
		status = kwfex_raw_preflight_write_span(output_va, output_bytes);
		if (status != 0)
			return status;
		status = resolve_real_lib_spans(source_va, output_va, &io);
		if (status != KWFEX_GVA_ST_OK)
			return status;
	}
	checksum_rounds(&io, rounds);
	return KWFEX_GVA_ST_OK;
}

__attribute__((export_name("kwfex_real_lib_lto_probe_write")))
int32_t kwfex_real_lib_lto_probe_write(uint64_t output_va, uint32_t bytes)
{
	if (bytes == 0u)
		return -KWFEX_GVA_ST_OVERFLOW;
	/* This probe must not fall through to a checked store. Resolve the exact
	 * one-page write span through the guarded FastMem path; code-marked or
	 * otherwise unwritable pages return no writable span and remain untouched. */
	if (bytes > 4096u || (output_va & UINT64_C(4095)) + bytes > 4096u)
		return -KWFEX_GVA_ST_OVERFLOW;
	uint64_t backing_offset = 0;
	const int32_t span = kwfex_raw_page_slice_write_span(
		output_va, (int32_t)bytes, &backing_offset);
	if (span != (int32_t)bytes)
		return -KWFEX_GVA_ST_COW_RO;
	return KWFEX_GVA_ST_OK;
}
#else
int32_t kwfex_real_lib_lto_native(const uint8_t *source, uint8_t *output,
				  uint32_t rounds)
{
	if (source == NULL || output == NULL || rounds == 0u ||
	    rounds > KWFEX_REAL_LIB_MEASURED_ROUNDS)
		return -1;
	const real_lib_io_t io = { .source = source, .output = output };
	checksum_rounds(&io, rounds);
	return 0;
}
#endif
