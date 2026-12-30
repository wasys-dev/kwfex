/* SPDX-License-Identifier: MIT */
#include "contract.h"
#include "sha256.h"

#include <stdint.h>

#define COPY_ARGS_BYTES 40u
#define UPDATE_ARGS_BYTES 32u
#define COPY_BYTES 24u
#define WRITE_BYTES 64u
#define INFO_BYTES 24u
#define COPY_HEADER_BYTES 32u
#define UPDATE_HEADER_BYTES 24u
#define WRITE_RECORD_BYTES 24u
#define RESULT_CAP (KWFEX_FT_RESULT_HEADER_SIZE + KWFEX_FT_MAX_PAYLOAD)

static uint8_t g_args[UPDATE_ARGS_BYTES > COPY_ARGS_BYTES ? UPDATE_ARGS_BYTES : COPY_ARGS_BYTES];
static uint8_t g_envelope[sizeof(struct kwfex_ft_call_v1)];
static uint8_t g_regions[KWFEX_FT_MAX_COPY_REGIONS * COPY_BYTES];
static uint8_t g_writes[KWFEX_FT_MAX_DESC_WRITES * WRITE_BYTES];
static uint8_t g_infos[KWFEX_FT_MAX_TOTAL_BUFFER_INFOS * INFO_BYTES];
static uint8_t g_payload[KWFEX_FT_MAX_PAYLOAD];
static uint8_t g_result[RESULT_CAP];
static uint8_t g_external_stage[RESULT_CAP];

__attribute__((import_module("kwfex_fex"), import_name("dispatch")))
extern uint64_t kwfex_fex_dispatch(
	const void *cpu_state, uint32_t op_id, uint64_t a0, uint64_t a1,
	uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5,
	uint64_t result_va);

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p)
{
	uint64_t value = 0;
	for (uint32_t i = 0; i < 8u; ++i)
		value |= (uint64_t)p[i] << (i * 8u);
	return value;
}

static void put32(uint8_t *p, uint32_t value)
{
	for (uint32_t i = 0; i < 4u; ++i)
		p[i] = (uint8_t)(value >> (i * 8u));
}

static void put64(uint8_t *p, uint64_t value)
{
	for (uint32_t i = 0; i < 8u; ++i)
		p[i] = (uint8_t)(value >> (i * 8u));
}

static uint32_t read_guest(const void *cpu_state, uint64_t va,
			   uint32_t length, uint8_t *dst)
{
	if (length == 0u)
		return KWFEX_FT_GVA_OK;
	return kwfex_gva_copy_from_v1(cpu_state, va, length, dst);
}

static void result_header(uint8_t *result, uint32_t op_id,
			  uint32_t count_a, uint32_t count_b,
			  const uint8_t *payload, uint32_t payload_bytes,
			  uint64_t total_bytes)
{
	uint8_t digest[32];
	put32(result + 0u, 1u);
	put32(result + 4u, payload_bytes);
	put32(result + 8u, KWFEX_FT_OUT_MAGIC);
	put32(result + 12u, op_id);
	put32(result + 16u, count_a);
	put32(result + 20u, count_b);
	put64(result + 24u, total_bytes);
	kwfex_sha256(payload, payload_bytes, digest);
	for (uint32_t i = 0; i < 32u; ++i)
		result[32u + i] = digest[i];
}

static uint32_t mixed_copy_buffer(const void *cpu_state, uint64_t args_va,
				  uint64_t result_va, uint32_t *out_bytes)
{
	uint64_t command_buffer, src_buffer, dst_buffer, regions_va, total = 0;
	uint32_t region_count, reserved, array_bytes, payload_bytes, result_bytes;
	uint32_t status = read_guest(cpu_state, args_va, COPY_ARGS_BYTES, g_args);
	if (status != KWFEX_FT_GVA_OK)
		return KWFEX_FT_ERR_GUEST_FAULT;
	command_buffer = get64(g_args + 0u);
	src_buffer = get64(g_args + 8u);
	dst_buffer = get64(g_args + 16u);
	region_count = get32(g_args + 24u);
	reserved = get32(g_args + 28u);
	regions_va = get64(g_args + 32u);
	if (reserved != 0u || region_count > KWFEX_FT_MAX_COPY_REGIONS)
		return KWFEX_FT_ERR_INVALID_ARG;
	array_bytes = region_count * COPY_BYTES;
	if (region_count != 0u && regions_va == 0u)
		return KWFEX_FT_ERR_GUEST_FAULT;
	if (array_bytes != 0u) {
		status = read_guest(cpu_state, regions_va, array_bytes, g_regions);
		if (status != KWFEX_FT_GVA_OK)
			return KWFEX_FT_ERR_GUEST_FAULT;
	}
	put64(g_payload + 0u, command_buffer);
	put64(g_payload + 8u, src_buffer);
	put64(g_payload + 16u, dst_buffer);
	put32(g_payload + 24u, region_count);
	put32(g_payload + 28u, 0u);
	for (uint32_t i = 0; i < region_count; ++i) {
		const uint8_t *region = g_regions + i * COPY_BYTES;
		uint64_t size = get64(region + 16u);
		if (size > UINT64_MAX - total)
			return KWFEX_FT_ERR_INVALID_ARG;
		total += size;
		for (uint32_t j = 0; j < COPY_BYTES; ++j)
			g_payload[COPY_HEADER_BYTES + i * COPY_BYTES + j] = region[j];
	}
	payload_bytes = COPY_HEADER_BYTES + array_bytes;
	result_bytes = KWFEX_FT_RESULT_HEADER_SIZE + payload_bytes;
	result_header(g_result, KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
		      region_count, 0u, g_payload, payload_bytes, total);
	for (uint32_t i = 0; i < payload_bytes; ++i)
		g_result[KWFEX_FT_RESULT_HEADER_SIZE + i] = g_payload[i];
	status = kwfex_gva_copy_to_v1(cpu_state, result_va, result_bytes, g_result);
	if (status != KWFEX_FT_GVA_OK)
		return KWFEX_FT_ERR_GUEST_FAULT;
	*out_bytes = result_bytes;
	return KWFEX_FT_OK;
}

static uint32_t mixed_update_sets(const void *cpu_state, uint64_t args_va,
				  uint64_t result_va, uint32_t *out_bytes)
{
	uint64_t device, writes_va, copies_va;
	uint32_t write_count, copy_count, total_infos = 0, payload_bytes;
	uint32_t status = read_guest(cpu_state, args_va, UPDATE_ARGS_BYTES, g_args);
	if (status != KWFEX_FT_GVA_OK)
		return KWFEX_FT_ERR_GUEST_FAULT;
	device = get64(g_args + 0u);
	write_count = get32(g_args + 8u);
	copy_count = get32(g_args + 12u);
	writes_va = get64(g_args + 16u);
	copies_va = get64(g_args + 24u);
	if (copy_count != 0u || copies_va != 0u)
		return KWFEX_FT_ERR_FALLBACK_UNSUPPORTED;
	if (write_count > KWFEX_FT_MAX_DESC_WRITES)
		return KWFEX_FT_ERR_INVALID_ARG;
	if (write_count != 0u && writes_va == 0u)
		return KWFEX_FT_ERR_GUEST_FAULT;
	if (write_count != 0u) {
		status = read_guest(cpu_state, writes_va, write_count * WRITE_BYTES, g_writes);
		if (status != KWFEX_FT_GVA_OK)
			return KWFEX_FT_ERR_GUEST_FAULT;
	}
	put64(g_payload + 0u, device);
	put32(g_payload + 8u, write_count);
	put32(g_payload + 12u, 0u);
	put32(g_payload + 16u, 0u);
	put32(g_payload + 20u, 0u);
	payload_bytes = UPDATE_HEADER_BYTES;
	for (uint32_t i = 0; i < write_count; ++i) {
		const uint8_t *write = g_writes + i * WRITE_BYTES;
		uint32_t s_type = get32(write + 0u);
		uint64_t p_next = get64(write + 8u);
		uint64_t dst_set = get64(write + 16u);
		uint32_t dst_binding = get32(write + 24u);
		uint32_t dst_array_element = get32(write + 28u);
		uint32_t descriptor_count = get32(write + 32u);
		uint32_t descriptor_type = get32(write + 36u);
		uint64_t infos_va = get64(write + 48u);
		uint32_t info_bytes;
		uint32_t record_at;
		if (s_type != KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET)
			return KWFEX_FT_ERR_INVALID_ARG;
		if (p_next != 0u ||
		    (descriptor_type < KWFEX_VK_DESC_UNIFORM_BUFFER ||
		     descriptor_type > KWFEX_VK_DESC_STORAGE_BUFFER_DYNAMIC))
			return KWFEX_FT_ERR_FALLBACK_UNSUPPORTED;
		if (descriptor_count > KWFEX_FT_MAX_DESC_PER_WRITE ||
		    descriptor_count > KWFEX_FT_MAX_TOTAL_BUFFER_INFOS - total_infos)
			return KWFEX_FT_ERR_INVALID_ARG;
		info_bytes = descriptor_count * INFO_BYTES;
		if (descriptor_count != 0u && infos_va == 0u)
			return KWFEX_FT_ERR_GUEST_FAULT;
		if (info_bytes != 0u) {
			status = read_guest(cpu_state, infos_va, info_bytes,
					    g_infos + total_infos * INFO_BYTES);
			if (status != KWFEX_FT_GVA_OK)
				return KWFEX_FT_ERR_GUEST_FAULT;
		}
		record_at = payload_bytes;
		put64(g_payload + record_at + 0u, dst_set);
		put32(g_payload + record_at + 8u, dst_binding);
		put32(g_payload + record_at + 12u, dst_array_element);
		put32(g_payload + record_at + 16u, descriptor_count);
		put32(g_payload + record_at + 20u, descriptor_type);
		payload_bytes += WRITE_RECORD_BYTES;
		for (uint32_t j = 0; j < info_bytes; ++j)
			g_payload[payload_bytes + j] = g_infos[total_infos * INFO_BYTES + j];
		payload_bytes += info_bytes;
		total_infos += descriptor_count;
	}
	put32(g_payload + 16u, total_infos);
	if (payload_bytes > KWFEX_FT_MAX_PAYLOAD - KWFEX_FT_RESULT_HEADER_SIZE)
		return KWFEX_FT_ERR_INVALID_ARG;
	result_header(g_result, KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS,
		      write_count, total_infos, g_payload, payload_bytes, 0u);
	for (uint32_t i = 0; i < payload_bytes; ++i)
		g_result[KWFEX_FT_RESULT_HEADER_SIZE + i] = g_payload[i];
	status = kwfex_gva_copy_to_v1(cpu_state, result_va,
				       KWFEX_FT_RESULT_HEADER_SIZE + payload_bytes,
				       g_result);
	if (status != KWFEX_FT_GVA_OK)
		return KWFEX_FT_ERR_GUEST_FAULT;
	*out_bytes = KWFEX_FT_RESULT_HEADER_SIZE + payload_bytes;
	return KWFEX_FT_OK;
}

uint8_t *kwfex_ft_external_stage_v1(void)
{
	return g_external_stage;
}

void kwfex_ft_dispatch_v1(const void *cpu_state, const uint64_t request[4],
			  uint64_t reply[8])
{
	uint32_t op = (uint32_t)request[0];
	uint64_t call_va = request[1];
	uint64_t result_va = request[2];
	uint32_t arm = (uint32_t)request[3];
	uint32_t status = KWFEX_FT_ERR_FALLBACK_UNSUPPORTED;
	uint32_t result_bytes = 0;
	uint64_t args_va = 0;
	uint32_t args_bytes = 0;

	(void)kwfex_gva_reset_v1(cpu_state);
	status = read_guest(cpu_state, call_va, sizeof(g_envelope), g_envelope) ==
		KWFEX_FT_GVA_OK ? KWFEX_FT_OK : KWFEX_FT_ERR_GUEST_FAULT;
	if (status == KWFEX_FT_OK) {
		args_va = get64(g_envelope + 16u);
		args_bytes = get32(g_envelope + 12u);
		if (get32(g_envelope + 0u) != KWFEX_FT_CALL_MAGIC ||
		    get32(g_envelope + 4u) != KWFEX_FT_CALL_VERSION ||
		    get32(g_envelope + 8u) != op ||
		    get64(g_envelope + 24u) != result_va ||
		    (op == KWFEX_FT_OP_VK_CMD_COPY_BUFFER && args_bytes != COPY_ARGS_BYTES) ||
		    (op == KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS && args_bytes != UPDATE_ARGS_BYTES) ||
		    (op != KWFEX_FT_OP_VK_CMD_COPY_BUFFER &&
		     op != KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS))
			status = KWFEX_FT_ERR_INVALID_ARG;
	}
	if (status == KWFEX_FT_OK && arm == 1u) {
		if (op == KWFEX_FT_OP_VK_CMD_COPY_BUFFER)
			status = mixed_copy_buffer(cpu_state, args_va, result_va,
						   &result_bytes);
		else if (op == KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS)
			status = mixed_update_sets(cpu_state, args_va, result_va,
						   &result_bytes);
	} else if (status == KWFEX_FT_OK && arm == 2u) {
		uint64_t a[6] = {0, 0, 0, 0, 0, 0};
		uint32_t read_status = read_guest(cpu_state, args_va, args_bytes, g_args);
		if (read_status != KWFEX_FT_GVA_OK) {
			status = KWFEX_FT_ERR_GUEST_FAULT;
		} else if (op == KWFEX_FT_OP_VK_CMD_COPY_BUFFER) {
			a[0] = get64(g_args + 0u);
			a[1] = get64(g_args + 8u);
			a[2] = get64(g_args + 16u);
			a[3] = get32(g_args + 24u);
			a[4] = get32(g_args + 28u);
			a[5] = get64(g_args + 32u);
		} else if (op == KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS) {
			a[0] = get64(g_args + 0u);
			a[1] = get32(g_args + 8u);
			a[2] = get32(g_args + 12u);
			a[3] = get64(g_args + 16u);
			a[4] = get64(g_args + 24u);
		} else {
			status = KWFEX_FT_ERR_INVALID_ARG;
		}
		if (read_status == KWFEX_FT_GVA_OK &&
		    (op == KWFEX_FT_OP_VK_CMD_COPY_BUFFER ||
		     op == KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS)) {
			uint64_t packed = kwfex_fex_dispatch(cpu_state, op,
				a[0], a[1], a[2], a[3], a[4], a[5], result_va);
			status = (uint32_t)packed;
			result_bytes = (uint32_t)(packed >> 32);
		}
	} else if (status == KWFEX_FT_OK) {
		status = KWFEX_FT_ERR_INVALID_ARG;
	}

	reply[0] = status;
	reply[1] = status == KWFEX_FT_ERR_GUEST_FAULT ?
		kwfex_gva_last_status_v1() : result_bytes;
	reply[2] = 1u;
	reply[3] = kwfex_gva_read_calls_v1();
	reply[4] = kwfex_gva_fault_calls_v1();
	reply[5] = kwfex_gva_write_calls_v1();
	reply[6] = status == KWFEX_FT_ERR_GUEST_FAULT ?
		kwfex_gva_last_fault_access_v1() : kwfex_gva_read_bytes_v1();
	reply[7] = status == KWFEX_FT_ERR_GUEST_FAULT ?
		kwfex_gva_last_fault_addr_v1() : kwfex_gva_write_bytes_v1();
}
