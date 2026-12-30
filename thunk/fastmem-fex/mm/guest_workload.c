/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "contract.h"
#include "sha256.h"

#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef KWFEX_ARM
#error "KWFEX_ARM must select stock, mixed, or rewritten"
#endif

#define PAGE_BYTES 4096u
#define CASE_OUTPUT_CAP 8192u
#define MAX_CASE_PAYLOAD 196608u
#define CPUID_LEAF UINT32_C(0x40004b57)
#define CPUID_MAGIC UINT32_C(0x4b564b32)
#define HIGH_ALIAS_ADDR ((uintptr_t)(UINT64_C(512) << 30))

struct call_metrics {
	uint32_t fast_status;
	uint32_t final_status;
	uint32_t bytes;
	uint32_t fallback_count;
	uint32_t hits;
	uint32_t reads;
	uint32_t faults;
	uint32_t writes;
	uint32_t gva_status;
	uint32_t fault_access;
	uint64_t read_bytes;
	uint64_t write_bytes;
	uint64_t fault_addr;
};

struct mapping_pair {
	uint8_t *low;
	uint8_t *high;
	size_t size;
};

static sigjmp_buf g_fault_jump;
static volatile sig_atomic_t g_fault_armed;
static uint32_t g_calls;
static uint32_t g_fallbacks;
static uint32_t g_transport_hits;
static uint32_t g_demand_fault_retries;
static uint64_t g_resolver_reads;
static uint64_t g_resolver_faults;
static uint64_t g_resolver_writes;
static uint64_t g_resolver_read_bytes;
static uint64_t g_resolver_write_bytes;
static const char *const arm_names[] = {"stock", "mixed", "rewritten"};

static void fault_handler(int signal_number)
{
	(void)signal_number;
	if (g_fault_armed) {
		siglongjmp(g_fault_jump, 1);
	}
	_exit(128 + SIGSEGV);
}

static void require(int condition, const char *what)
{
	if (!condition) {
		fprintf(stderr, "KWFEX_FT_FAIL arm=%s check=%s errno=%d\n",
			arm_names[KWFEX_ARM], what, errno);
		_exit(31);
	}
}

static void put32(uint8_t *p, uint32_t value)
{
	for (unsigned i = 0; i < 4u; ++i)
		p[i] = (uint8_t)(value >> (i * 8u));
}

static void put64(uint8_t *p, uint64_t value)
{
	for (unsigned i = 0; i < 8u; ++i)
		p[i] = (uint8_t)(value >> (i * 8u));
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p)
{
	uint64_t value = 0;
	for (unsigned i = 0; i < 8u; ++i)
		value |= (uint64_t)p[i] << (i * 8u);
	return value;
}

static int is_buffer_type(uint32_t type)
{
	return type >= KWFEX_VK_DESC_UNIFORM_BUFFER &&
	       type <= KWFEX_VK_DESC_STORAGE_BUFFER_DYNAMIC;
}

static uint32_t stock_apply(uint32_t op, const void *args,
			    uint8_t *output, uint32_t *output_bytes)
{
	uint8_t payload[MAX_CASE_PAYLOAD];
	uint32_t payload_bytes = 0;
	uint32_t count_a = 0;
	uint32_t count_b = 0;
	uint64_t total_bytes = 0;

	if (op == KWFEX_FT_OP_VK_CMD_COPY_BUFFER) {
		const struct kwfex_ft_copy_args_v1 *call = args;
		if (call->reserved != 0u ||
		    call->region_count > KWFEX_FT_MAX_COPY_REGIONS)
			return KWFEX_FT_ERR_INVALID_ARG;
		if (call->region_count != 0u && call->regions_va == 0u)
			return KWFEX_FT_ERR_GUEST_FAULT;
		payload_bytes = 32u + call->region_count * 24u;
		put64(payload + 0u, call->command_buffer);
		put64(payload + 8u, call->src_buffer);
		put64(payload + 16u, call->dst_buffer);
		put32(payload + 24u, call->region_count);
		put32(payload + 28u, 0u);
		for (uint32_t i = 0; i < call->region_count; ++i) {
			const uint8_t *region =
				(const uint8_t *)(uintptr_t)call->regions_va + i * 24u;
			uint64_t size = get64(region + 16u);
			if (size > UINT64_MAX - total_bytes)
				return KWFEX_FT_ERR_INVALID_ARG;
			total_bytes += size;
			for (unsigned j = 0; j < 24u; ++j)
				payload[32u + i * 24u + j] = region[j];
		}
		count_a = call->region_count;
	} else if (op == KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS) {
		const struct kwfex_ft_update_args_v1 *call = args;
		if (call->write_count > KWFEX_FT_MAX_DESC_WRITES ||
		    call->copy_count > KWFEX_FT_MAX_DESC_WRITES)
			return KWFEX_FT_ERR_INVALID_ARG;
		if (call->write_count != 0u && call->writes_va == 0u)
			return KWFEX_FT_ERR_GUEST_FAULT;
		put64(payload + 0u, call->device);
		put32(payload + 8u, call->write_count);
		put32(payload + 12u, call->copy_count);
		put32(payload + 16u, 0u);
		put32(payload + 20u, 0u);
		payload_bytes = 24u;
		for (uint32_t i = 0; i < call->write_count; ++i) {
			const uint8_t *write =
				(const uint8_t *)(uintptr_t)call->writes_va + i * 64u;
			uint32_t descriptor_count = get32(write + 32u);
			uint32_t descriptor_type = get32(write + 36u);
			uint64_t infos_va = is_buffer_type(descriptor_type) ?
				get64(write + 48u) : get64(write + 40u);
			if (get32(write) != KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET)
				return KWFEX_FT_ERR_INVALID_ARG;
			if (descriptor_count > KWFEX_FT_MAX_DESC_PER_WRITE ||
			    descriptor_count > KWFEX_FT_MAX_TOTAL_BUFFER_INFOS - count_b)
				return KWFEX_FT_ERR_INVALID_ARG;
			if (descriptor_count != 0u && infos_va == 0u)
				return KWFEX_FT_ERR_GUEST_FAULT;
			put64(payload + payload_bytes + 0u, get64(write + 16u));
			put32(payload + payload_bytes + 8u, get32(write + 24u));
			put32(payload + payload_bytes + 12u, get32(write + 28u));
			put32(payload + payload_bytes + 16u, descriptor_count);
			put32(payload + payload_bytes + 20u, descriptor_type);
			payload_bytes += 24u;
			for (uint32_t j = 0; j < descriptor_count; ++j) {
				const uint8_t *info =
					(const uint8_t *)(uintptr_t)infos_va + j * 24u;
				for (unsigned k = 0; k < 24u; ++k)
					payload[payload_bytes + k] = info[k];
				payload_bytes += 24u;
			}
			count_b += descriptor_count;
		}
		put32(payload + 16u, count_b);
		if (call->copy_count != 0u && call->copies_va == 0u)
			return KWFEX_FT_ERR_GUEST_FAULT;
		for (uint32_t i = 0; i < call->copy_count; ++i) {
			const uint8_t *copy =
				(const uint8_t *)(uintptr_t)call->copies_va + i * 48u;
			for (unsigned j = 0; j < 48u; ++j)
				payload[payload_bytes + j] = copy[j];
			payload_bytes += 48u;
		}
		count_a = call->write_count;
	} else {
		return KWFEX_FT_ERR_INVALID_ARG;
	}

	put32(output + 0u, 1u);
	put32(output + 4u, payload_bytes);
	put32(output + 8u, KWFEX_FT_OUT_MAGIC);
	put32(output + 12u, op);
	put32(output + 16u, count_a);
	put32(output + 20u, count_b);
	put64(output + 24u, total_bytes);
	kwfex_sha256(payload, payload_bytes, output + 32u);
	for (uint32_t i = 0; i < payload_bytes; ++i)
		output[KWFEX_FT_RESULT_HEADER_SIZE + i] = payload[i];
	*output_bytes = KWFEX_FT_RESULT_HEADER_SIZE + payload_bytes;
	return KWFEX_FT_OK;
}

static uint32_t protected_stock_apply(uint32_t op, const void *args,
				      uint8_t *output, uint32_t *bytes)
{
	uint32_t status;
	g_fault_armed = 1;
	if (sigsetjmp(g_fault_jump, 1) != 0) {
		g_fault_armed = 0;
		return KWFEX_FT_ERR_GUEST_FAULT;
	}
	status = stock_apply(op, args, output, bytes);
	g_fault_armed = 0;
	return status;
}

static struct call_metrics transport_call(uint32_t op, const void *args,
					  uint8_t *output, uint32_t arm)
{
	struct kwfex_ft_call_v1 envelope = {0};
	struct call_metrics metrics = {0};
	register uint64_t a __asm__("rax");
	register uint64_t b __asm__("rbx");
	register uint64_t c __asm__("rcx");
	register uint64_t d __asm__("rdx");
	register uint64_t si __asm__("rsi");
	register uint64_t di __asm__("rdi");
	register uint64_t r8 __asm__("r8");
	register uint64_t r9 __asm__("r9");
	register uint64_t r10 __asm__("r10") = 0;
	register uint64_t r11 __asm__("r11") = 0;
	uint32_t args_bytes = op == KWFEX_FT_OP_VK_CMD_COPY_BUFFER ?
		(uint32_t)sizeof(struct kwfex_ft_copy_args_v1) :
		(uint32_t)sizeof(struct kwfex_ft_update_args_v1);

	envelope.magic = KWFEX_FT_CALL_MAGIC;
	envelope.version = KWFEX_FT_CALL_VERSION;
	envelope.op_id = op;
	envelope.args_bytes = args_bytes;
	envelope.args_va = (uint64_t)(uintptr_t)args;
	envelope.result_va = (uint64_t)(uintptr_t)output;
	a = CPUID_LEAF;
	b = op;
	c = CPUID_MAGIC;
	d = (uint64_t)(uintptr_t)&envelope;
	si = (uint64_t)(uintptr_t)output;
	di = arm;
	r8 = 0;
	r9 = 0;
	__asm__ volatile("cpuid"
		: "+a"(a), "+b"(b), "+c"(c), "+d"(d),
		  "+S"(si), "+D"(di), "+r"(r8), "+r"(r9),
		  "+r"(r10), "+r"(r11)
		:
		: "memory");
	metrics.fast_status = (uint32_t)a;
	metrics.final_status = metrics.fast_status;
	metrics.bytes = (uint32_t)b;
	metrics.hits = (uint32_t)d;
	metrics.reads = (uint32_t)c;
	metrics.faults = (uint32_t)r8;
	metrics.writes = (uint32_t)r9;
	if (metrics.fast_status == KWFEX_FT_ERR_GUEST_FAULT) {
		metrics.gva_status = (uint32_t)b;
		metrics.fault_access = (uint32_t)r10;
		metrics.fault_addr = r11;
	} else {
		metrics.read_bytes = r10;
		metrics.write_bytes = r11;
	}
	return metrics;
}

static void print_hex(const uint8_t *bytes, uint32_t count)
{
	static const char digits[] = "0123456789abcdef";
	for (uint32_t i = 0; i < count; ++i) {
		putchar(digits[bytes[i] >> 4]);
		putchar(digits[bytes[i] & 15u]);
	}
}

static int is_fill(const uint8_t *bytes, size_t length, uint8_t value)
{
	for (size_t i = 0; i < length; ++i)
		if (bytes[i] != value)
			return 0;
	return 1;
}

static uint8_t touch_high_alias_pages(const uint8_t *high_alias)
{
	volatile const uint8_t *bytes = high_alias;
	return bytes[PAGE_BYTES - 12u] ^ bytes[PAGE_BYTES];
}

static uint64_t monotonic_ns(void)
{
	struct timespec value;
	if (clock_gettime(CLOCK_MONOTONIC, &value) != 0)
		return 0;
	return (uint64_t)value.tv_sec * UINT64_C(1000000000) +
	       (uint64_t)value.tv_nsec;
}

static struct call_metrics run_case(const char *name, uint32_t op,
				    const void *args, uint8_t *output,
				    size_t output_capacity, int expect_fault,
				    int fill_output)
{
	struct call_metrics metrics = {0};
	uint32_t bytes = 0;
	int unchanged_before_fallback = 1;
	uint64_t started = monotonic_ns();
	if (fill_output)
		memset(output, 0xa5, output_capacity);
	if (KWFEX_ARM == 0) {
		metrics.fast_status = KWFEX_FT_OK;
		metrics.final_status = protected_stock_apply(op, args, output, &bytes);
		metrics.bytes = metrics.final_status == KWFEX_FT_OK ? bytes : 0u;
	} else {
		metrics = transport_call(op, args, output, KWFEX_ARM);
		if (metrics.fast_status == KWFEX_FT_ERR_FALLBACK_UNSUPPORTED) {
			unchanged_before_fallback = is_fill(output, output_capacity, 0xa5u);
			require(unchanged_before_fallback,
				"unsupported-has-zero-side-effects-before-fallback");
			metrics.fallback_count = 1u;
			metrics.final_status = protected_stock_apply(op, args, output, &bytes);
			metrics.bytes = metrics.final_status == KWFEX_FT_OK ? bytes : 0u;
		} else if (metrics.fast_status == KWFEX_FT_OK) {
			metrics.final_status = KWFEX_FT_OK;
		} else {
			metrics.bytes = 0u;
		}
	}
	if (expect_fault) {
		require(metrics.final_status == KWFEX_FT_ERR_GUEST_FAULT,
			"fault-status-parity");
		require(is_fill(output, output_capacity, 0xa5u),
			"fault-has-zero-output-commit");
		metrics.bytes = 0u;
	} else {
		if (metrics.final_status != KWFEX_FT_OK) {
			fprintf(stderr,
				"KWFEX_FT_CASE_FAIL arm=%s name=%s fast=%u status=%u hits=%u reads=%u faults=%u writes=%u read_bytes=%llu write_bytes=%llu gva_status=%u fault_access=%u fault_addr=0x%llx fallback=%u\n",
				arm_names[KWFEX_ARM], name, metrics.fast_status,
				metrics.final_status, metrics.hits, metrics.reads,
				metrics.faults, metrics.writes,
				(unsigned long long)metrics.read_bytes,
				(unsigned long long)metrics.write_bytes,
				metrics.gva_status, metrics.fault_access,
				(unsigned long long)metrics.fault_addr,
				metrics.fallback_count);
		}
		require(metrics.final_status == KWFEX_FT_OK,
			"successful-call-status");
		require(metrics.bytes >= KWFEX_FT_RESULT_HEADER_SIZE,
			"successful-call-header");
		require(get32(output) == 1u && get32(output + 8u) == KWFEX_FT_OUT_MAGIC,
			"canonical-committed-header");
	}
	g_calls++;
	g_fallbacks += metrics.fallback_count;
	g_transport_hits += metrics.hits;
	g_resolver_reads += metrics.reads;
	g_resolver_faults += metrics.faults;
	g_resolver_writes += metrics.writes;
	g_resolver_read_bytes += metrics.read_bytes;
	g_resolver_write_bytes += metrics.write_bytes;
	fprintf(stdout,
		"KWFEX_FT_CASE arm=%s name=%s fast=%u status=%u bytes=%u hits=%u reads=%u faults=%u writes=%u read_bytes=%llu write_bytes=%llu fallback=%u zero_before_fallback=%d wire=",
		arm_names[KWFEX_ARM], name, metrics.fast_status,
		metrics.final_status, metrics.bytes, metrics.hits, metrics.reads,
		metrics.faults, metrics.writes,
		(unsigned long long)metrics.read_bytes,
		(unsigned long long)metrics.write_bytes, metrics.fallback_count,
		unchanged_before_fallback);
	if (metrics.final_status == KWFEX_FT_OK)
		print_hex(output, metrics.bytes);
	else
		fputs("none", stdout);
	fprintf(stdout, " elapsed_ns=%llu\n",
		(unsigned long long)(monotonic_ns() - started));
	return metrics;
}

static void timing_loop(const char *name, uint32_t op, const void *args,
		       uint8_t *output)
{
	const uint32_t iterations = 64u;
	uint64_t started = monotonic_ns();
	uint64_t read_bytes = 0;
	uint64_t write_bytes = 0;
	for (uint32_t i = 0; i < iterations; ++i) {
		if (KWFEX_ARM == 0) {
			uint32_t bytes = 0;
			require(protected_stock_apply(op, args, output, &bytes) ==
				KWFEX_FT_OK, "timing-stock-status");
		} else {
			struct call_metrics metrics = transport_call(op, args, output,
								    KWFEX_ARM);
			require(metrics.fast_status == KWFEX_FT_OK &&
				metrics.hits == 1u, "timing-transport-status");
			g_transport_hits += metrics.hits;
			g_resolver_reads += metrics.reads;
			g_resolver_faults += metrics.faults;
			g_resolver_writes += metrics.writes;
			g_resolver_read_bytes += metrics.read_bytes;
			g_resolver_write_bytes += metrics.write_bytes;
			read_bytes += metrics.read_bytes;
			write_bytes += metrics.write_bytes;
		}
	}
	uint64_t elapsed = monotonic_ns() - started;
	g_calls += iterations;
	printf("KWFEX_FT_TIMING arm=%s op=%s iterations=%u elapsed_ns=%llu bytes=%u read_bytes=%llu write_bytes=%llu\n",
	       arm_names[KWFEX_ARM], name, iterations,
	       (unsigned long long)elapsed, get32(output + 4u) +
	       KWFEX_FT_RESULT_HEADER_SIZE,
	       (unsigned long long)read_bytes,
	       (unsigned long long)write_bytes);
}

static int create_mapping_pair(struct mapping_pair *pair)
{
	int fd = memfd_create("kwfex-fastmem-fex", MFD_CLOEXEC);
	void *high;
	if (fd < 0)
		return 0;
	pair->size = 2u * PAGE_BYTES;
	if (ftruncate(fd, (off_t)pair->size) != 0) {
		close(fd);
		return 0;
	}
	pair->low = mmap(NULL, pair->size, PROT_READ | PROT_WRITE,
			 MAP_SHARED, fd, 0);
	high = mmap((void *)HIGH_ALIAS_ADDR, pair->size,
		    PROT_READ | PROT_WRITE,
		    MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
	close(fd);
	if (pair->low == MAP_FAILED || high == MAP_FAILED) {
		if (pair->low != MAP_FAILED)
			munmap(pair->low, pair->size);
		if (high != MAP_FAILED)
			munmap(high, pair->size);
		return 0;
	}
	pair->high = high;
	return 1;
}

static void setup_copy_args(struct kwfex_ft_copy_args_v1 *args,
			    const struct kwfex_vk_buffer_copy_v1 *regions,
			    uint32_t count)
{
	args->command_buffer = UINT64_C(0x1111222233334444);
	args->src_buffer = UINT64_C(0x5555666677778888);
	args->dst_buffer = UINT64_C(0x9999aaaabbbbcccc);
	args->region_count = count;
	args->reserved = 0;
	args->regions_va = (uint64_t)(uintptr_t)regions;
}

static void setup_descriptor(struct kwfex_vk_write_descriptor_set_v1 *write,
			     uint64_t set, uint32_t binding,
			     uint32_t count, uint32_t type,
			     const struct kwfex_vk_descriptor_buffer_info_v1 *infos)
{
	memset(write, 0, sizeof(*write));
	write->s_type = KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET;
	write->dst_set = set;
	write->dst_binding = binding;
	write->dst_array_element = 3u;
	write->descriptor_count = count;
	write->descriptor_type = type;
	write->p_buffer_info = (uint64_t)(uintptr_t)infos;
}

static void test_fork_cow(const struct kwfex_vk_buffer_copy_v1 *initial_regions)
{
	struct kwfex_vk_buffer_copy_v1 *cow_regions = mmap(
		NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *cow_output = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
				    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	pid_t child;
	int status = 0;
	require(cow_regions != MAP_FAILED && cow_output != MAP_FAILED,
		"fork-cow-map");
	memcpy(cow_regions, initial_regions, 2u * sizeof(*cow_regions));
	memset(cow_output, 0xa5, PAGE_BYTES);
	child = fork();
	require(child >= 0, "fork-create");
	if (child == 0) {
		struct kwfex_ft_copy_args_v1 args;
		setup_copy_args(&args, cow_regions, 2u);
		cow_regions[0].size = UINT64_C(0x303); /* ordinary store resolves COW */
		if (KWFEX_ARM != 0) {
			struct call_metrics first = transport_call(
				KWFEX_FT_OP_VK_CMD_COPY_BUFFER, &args, cow_output,
				KWFEX_ARM);
			if (first.fast_status != KWFEX_FT_ERR_GUEST_FAULT ||
			    !is_fill(cow_output, PAGE_BYTES, 0xa5u))
				_exit(41);
			printf("KWFEX_FT_COW_PROBE arm=%s first_status=%u unchanged=1\n",
			       arm_names[KWFEX_ARM], first.fast_status);
			cow_output[0] = 0xa5u; /* ordinary store takes Linux's COW path */
		}
		struct call_metrics result = run_case(
			"fork-cow-retry", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&args, cow_output, PAGE_BYTES, 0, 1);
		if (result.final_status != KWFEX_FT_OK ||
		    get64(cow_output + KWFEX_FT_RESULT_HEADER_SIZE + 48u) !=
			UINT64_C(0x303))
			_exit(42);
		fflush(stdout);
		_exit(0);
	}
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
		WEXITSTATUS(status) == 0, "fork-cow-child-result");
	require(cow_regions[0].size == initial_regions[0].size,
		"fork-cow-parent-snapshot");
	require(is_fill(cow_output, PAGE_BYTES, 0xa5u),
		"fork-cow-output-parent-snapshot");
	require(munmap(cow_regions, PAGE_BYTES) == 0, "fork-cow-unmap-input");
	require(munmap(cow_output, PAGE_BYTES) == 0, "fork-cow-unmap-output");
}

int main(void)
{
	struct sigaction action = {0};
	struct mapping_pair mapping = {0};
	struct kwfex_ft_copy_args_v1 copy_args;
	struct kwfex_ft_update_args_v1 update_args;
	struct kwfex_vk_buffer_copy_v1 normal_regions[2] = {
		{ UINT64_C(0x10), UINT64_C(0x20), UINT64_C(0x30) },
		{ UINT64_C(0x40), UINT64_C(0x50), UINT64_C(0x60) },
	};
	struct kwfex_vk_buffer_copy_v1 wide_region = {
		UINT64_C(0x101), UINT64_C(0x202), UINT64_C(0x100000123),
	};
	struct kwfex_vk_write_descriptor_set_v1 writes[2];
	struct kwfex_vk_descriptor_buffer_info_v1 infos[3] = {
		{ UINT64_C(0x1001), UINT64_C(0x2002), UINT64_C(0x3003) },
		{ UINT64_C(0x4004), UINT64_C(0x5005), UINT64_C(0x6006) },
		{ UINT64_C(0x7007), UINT64_C(0x8008), UINT64_C(0x9009) },
	};
	uint8_t descriptor_copy[48];
	uint8_t *output;
	uint8_t *cross_output_map;
	uint8_t *cross_output;
	uint8_t *fault_map;
	uint8_t *mremap_old;
	uint8_t *mremap_new;
	uint8_t *mremap_reused;
	void *mremap_target;

	require(sizeof(void *) == 8u, "x86-64-guest-abi");
	action.sa_handler = fault_handler;
	action.sa_flags = SA_NODEFER;
	sigemptyset(&action.sa_mask);
	require(sigaction(SIGSEGV, &action, NULL) == 0, "sigaction-segv");
	require(sigaction(SIGBUS, &action, NULL) == 0, "sigaction-bus");
	require(create_mapping_pair(&mapping), "512gib-shared-alias-map");
	require((uintptr_t)mapping.high == HIGH_ALIAS_ADDR,
		"512gib-exact-alias-address");
	output = mmap(NULL, CASE_OUTPUT_CAP, PROT_READ | PROT_WRITE,
		      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(output != MAP_FAILED, "output-map");
	cross_output_map = mmap(NULL, 2u * PAGE_BYTES,
				PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(cross_output_map != MAP_FAILED, "cross-output-map");
	cross_output = cross_output_map + PAGE_BYTES - 16u;

	setup_copy_args(&copy_args, normal_regions, 2u);
	(void)run_case("copy-normal", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, output, CASE_OUTPUT_CAP, 0, 1);
	fault_map = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(fault_map != MAP_FAILED, "stale-unmap-source");
	struct kwfex_vk_buffer_copy_v1 *one_region =
		(struct kwfex_vk_buffer_copy_v1 *)(void *)fault_map;
	one_region->src_offset = 1u;
	one_region->dst_offset = 2u;
	one_region->size = 3u;
	setup_copy_args(&copy_args, one_region, 1u);
	require(munmap(fault_map, PAGE_BYTES) == 0, "stale-unmap-revoke");
	(void)run_case("stale-after-munmap", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, output, CASE_OUTPUT_CAP, 1, 1);
	setup_copy_args(&copy_args, &wide_region, 1u);
	(void)run_case("copy-wide-total-bytes", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, output, CASE_OUTPUT_CAP, 0, 1);
	require(get64(output + 24u) == wide_region.size,
		"wide-total-bytes-preserved");
	setup_copy_args(&copy_args, normal_regions, 2u);
	(void)run_case("copy-cross-output", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, cross_output, 256u, 0, 1);
	setup_copy_args(&copy_args, normal_regions, 2u);
	memcpy(mapping.low + PAGE_BYTES - 12u, normal_regions,
	       sizeof(normal_regions));
	setup_copy_args(&copy_args,
		(const struct kwfex_vk_buffer_copy_v1 *)(const void *)
		(mapping.high + PAGE_BYTES - 12u), 2u);
	printf("KWFEX_FT_HIGH_ALIAS_COLD_BEGIN arm=%s va=0x%llx pages=2\n",
	       arm_names[KWFEX_ARM], (unsigned long long)(uintptr_t)mapping.high);
	if (KWFEX_ARM == 0) {
		/* The stock translated x86 load is the cold, restartable control. */
		(void)run_case("copy-cross-high-alias-cold",
				KWFEX_FT_OP_VK_CMD_COPY_BUFFER, &copy_args,
				output, CASE_OUTPUT_CAP, 0, 1);
		printf("KWFEX_FT_HIGH_ALIAS_COLD arm=stock path=stock-restartable attempts=1 retries=0 fault_in_pages=0\n");
	} else {
		/* A checked non-faulting resolver must miss before publishing output.
		 * Fault both pages through ordinary guest loads, then retry the whole
		 * call once so every pointer is revalidated after Linux resolves them. */
		struct call_metrics cold_miss = run_case(
			"copy-cross-high-alias-cold-miss",
			KWFEX_FT_OP_VK_CMD_COPY_BUFFER, &copy_args,
			output, CASE_OUTPUT_CAP, 1, 1);
		require(cold_miss.fast_status == KWFEX_FT_ERR_GUEST_FAULT &&
			cold_miss.hits == 1u && cold_miss.fallback_count == 0u,
			"cold-alias-miss-stays-on-checked-transport");
		printf("KWFEX_FT_HIGH_ALIAS_COLD_MISS_ZERO_OUTPUT arm=%s\n",
		       arm_names[KWFEX_ARM]);
		(void)touch_high_alias_pages(mapping.high);
		g_demand_fault_retries++;
		(void)run_case("copy-cross-high-alias-cold",
				KWFEX_FT_OP_VK_CMD_COPY_BUFFER, &copy_args,
				output, CASE_OUTPUT_CAP, 0, 1);
		printf("KWFEX_FT_HIGH_ALIAS_COLD arm=%s path=guest-fault-in-retry attempts=2 retries=1 fault_in_pages=2\n",
		       arm_names[KWFEX_ARM]);
	}
	uint8_t warm_touch = touch_high_alias_pages(mapping.high);
	printf("KWFEX_FT_HIGH_ALIAS_WARM_READY arm=%s va=0x%llx pages=2 guest_reads=2 touch=%u\n",
	       arm_names[KWFEX_ARM], (unsigned long long)(uintptr_t)mapping.high,
	       (unsigned)warm_touch);
	(void)run_case("copy-cross-high-alias-warm",
			KWFEX_FT_OP_VK_CMD_COPY_BUFFER, &copy_args,
			output, CASE_OUTPUT_CAP, 0, 1);

	setup_descriptor(&writes[0], UINT64_C(0xabc001), 2u, 2u,
			 KWFEX_VK_DESC_STORAGE_BUFFER, infos);
	setup_descriptor(&writes[1], UINT64_C(0xabc002), 7u, 1u,
			 KWFEX_VK_DESC_UNIFORM_BUFFER, infos + 2u);
	update_args.device = UINT64_C(0xdef001);
	update_args.write_count = 2u;
	update_args.copy_count = 0u;
	update_args.writes_va = (uint64_t)(uintptr_t)writes;
	update_args.copies_va = 0u;
	(void)run_case("descriptor-nested", KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS,
			&update_args, output, CASE_OUTPUT_CAP, 0, 1);

	memcpy(mapping.low + PAGE_BYTES - 32u, &writes[0], sizeof(writes[0]));
	memcpy(mapping.low + PAGE_BYTES + 256u, infos, 2u * sizeof(infos[0]));
	struct kwfex_vk_write_descriptor_set_v1 *high_write =
		(struct kwfex_vk_write_descriptor_set_v1 *)(void *)
		(mapping.high + PAGE_BYTES - 32u);
	high_write->p_buffer_info = (uint64_t)(uintptr_t)
		(mapping.high + PAGE_BYTES + 256u);
	update_args.write_count = 1u;
	update_args.writes_va = (uint64_t)(uintptr_t)high_write;
	(void)run_case("descriptor-cross-high-alias",
			KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS,
			&update_args, output, CASE_OUTPUT_CAP, 0, 1);

	high_write->p_next = (uint64_t)(uintptr_t)(mapping.high + 128u);
	(void)run_case("unsupported-pnext-stock-fallback",
			KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS,
			&update_args, output, CASE_OUTPUT_CAP, 0, 1);
	high_write->p_next = 0u;

	update_args.write_count = 0u;
	update_args.copy_count = 1u;
	update_args.writes_va = 0u;
	update_args.copies_va = (uint64_t)(uintptr_t)descriptor_copy;
	for (unsigned i = 0; i < sizeof(descriptor_copy); ++i)
		descriptor_copy[i] = (uint8_t)(i * 7u + 3u);
	(void)run_case("unsupported-copy-count-stock-fallback",
			KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS,
			&update_args, output, CASE_OUTPUT_CAP, 0, 1);

	update_args.write_count = 1u;
	update_args.copy_count = 0u;
	update_args.writes_va = (uint64_t)(uintptr_t)high_write;
	update_args.copies_va = 0u;
	high_write->descriptor_type = 2u; /* image descriptor: stock fallback */
	high_write->descriptor_count = 1u;
	high_write->p_image_info = (uint64_t)(uintptr_t)infos;
	(void)run_case("unsupported-image-type-stock-fallback",
			KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS,
			&update_args, output, CASE_OUTPUT_CAP, 0, 1);
	high_write->descriptor_type = KWFEX_VK_DESC_STORAGE_BUFFER;
	high_write->descriptor_count = 2u;
	high_write->p_image_info = 0u;

	setup_copy_args(&copy_args, normal_regions, 2u);
	timing_loop("vkCmdCopyBuffer", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
		    &copy_args, output);
	update_args.write_count = 2u;
	update_args.copy_count = 0u;
	update_args.writes_va = (uint64_t)(uintptr_t)writes;
	update_args.copies_va = 0u;
	timing_loop("vkUpdateDescriptorSets",
		    KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS,
		    &update_args, output);

	mremap_old = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(mremap_old != MAP_FAILED, "stale-mremap-source");
	memcpy(mremap_old, normal_regions, sizeof(normal_regions));
	mremap_target = mmap(NULL, PAGE_BYTES, PROT_NONE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(mremap_target != MAP_FAILED, "stale-mremap-target");
	mremap_new = mremap(mremap_old, PAGE_BYTES, PAGE_BYTES,
			    MREMAP_MAYMOVE | MREMAP_FIXED, mremap_target);
	require(mremap_new == mremap_target, "stale-mremap-moved");
	setup_copy_args(&copy_args,
		(const struct kwfex_vk_buffer_copy_v1 *)(const void *)mremap_old,
		2u);
	(void)run_case("stale-after-mremap", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, output, CASE_OUTPUT_CAP, 1, 1);
	setup_copy_args(&copy_args,
		(const struct kwfex_vk_buffer_copy_v1 *)(const void *)mremap_new,
		2u);
	(void)run_case("current-after-mremap", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, output, CASE_OUTPUT_CAP, 0, 1);
	mremap_reused = mmap(mremap_old, PAGE_BYTES, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
			     -1, 0);
	require(mremap_reused == mremap_old, "mremap-old-va-reuse");
	struct kwfex_vk_buffer_copy_v1 *reused_region =
		(struct kwfex_vk_buffer_copy_v1 *)(void *)mremap_reused;
	reused_region[0] = normal_regions[0];
	reused_region[0].size = UINT64_C(0x707);
	setup_copy_args(&copy_args, reused_region, 1u);
	(void)run_case("remap-reused-old-va", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, output, CASE_OUTPUT_CAP, 0, 1);
	require(get64(output + KWFEX_FT_RESULT_HEADER_SIZE + 32u + 16u) ==
		UINT64_C(0x707), "mremap-reused-va-reads-new-backing");

	struct kwfex_vk_buffer_copy_v1 *readonly_regions =
		(struct kwfex_vk_buffer_copy_v1 *)(void *)mapping.low;
	readonly_regions[0] = normal_regions[0];
	setup_copy_args(&copy_args, readonly_regions, 1u);
	require(mprotect(mapping.low, PAGE_BYTES, PROT_NONE) == 0,
		"mprotect-prot-none");
	(void)run_case("mprotect-prot-none-input", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, output, CASE_OUTPUT_CAP, 1, 1);
	require(mprotect(mapping.low, PAGE_BYTES, PROT_READ | PROT_WRITE) == 0,
		"mprotect-first-page-restore");
	setup_copy_args(&copy_args,
		(const struct kwfex_vk_buffer_copy_v1 *)(const void *)
		(mapping.low + PAGE_BYTES - 12u), 2u);
	require(mprotect(mapping.low + PAGE_BYTES, PAGE_BYTES, PROT_NONE) == 0,
		"mprotect-second-page-prot-none");
	(void)run_case("mprotect-cross-page-input-fault",
			KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, output, CASE_OUTPUT_CAP, 1, 1);
	require(mprotect(mapping.low + PAGE_BYTES, PAGE_BYTES,
			 PROT_READ | PROT_WRITE) == 0,
		"mprotect-second-page-restore");
	uint8_t *protected_output = mmap(NULL, PAGE_BYTES,
			PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(protected_output != MAP_FAILED, "readonly-output-map");
	memset(protected_output, 0xa5, PAGE_BYTES);
	require(mprotect(protected_output, PAGE_BYTES, PROT_READ) == 0,
		"readonly-output-protect");
	(void)run_case("mprotect-readonly-result", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&copy_args, protected_output, PAGE_BYTES, 1, 0);
	require(is_fill(protected_output, PAGE_BYTES, 0xa5u),
		"readonly-result-unchanged");

	/* A child first receives the fork-shared read-only PTE, then performs an
	 * ordinary guest store so Linux resolves COW before the checked call. */
	test_fork_cow(normal_regions);
	printf("KWFEX_FT_SUMMARY arm=%s calls=%u fallback=%u hits=%u reads=%llu faults=%llu writes=%llu read_bytes=%llu write_bytes=%llu high_va=0x%llx demand_retries=%u\n",
	       arm_names[KWFEX_ARM], g_calls, g_fallbacks, g_transport_hits,
	       (unsigned long long)g_resolver_reads,
	       (unsigned long long)g_resolver_faults,
	       (unsigned long long)g_resolver_writes,
	       (unsigned long long)g_resolver_read_bytes,
	       (unsigned long long)g_resolver_write_bytes,
	       (unsigned long long)(uintptr_t)mapping.high,
	       g_demand_fault_retries);
	require(munmap(protected_output, PAGE_BYTES) == 0,
		"readonly-output-unmap");
	require(munmap(output, CASE_OUTPUT_CAP) == 0, "output-unmap");
	require(munmap(cross_output_map, 2u * PAGE_BYTES) == 0,
		"cross-output-unmap");
	require(munmap(mapping.low, mapping.size) == 0, "low-alias-unmap");
	require(munmap(mapping.high, mapping.size) == 0, "high-alias-unmap");
	require(munmap(mremap_new, PAGE_BYTES) == 0, "mremap-new-unmap");
	require(munmap(mremap_reused, PAGE_BYTES) == 0, "mremap-reused-unmap");
	printf("KWFEX_FT_LIVE_PASS arm=%s cases=%u fallback=%u\n",
	       arm_names[KWFEX_ARM], g_calls, g_fallbacks);
	sync();
	if (reboot(RB_POWER_OFF) != 0) {
		perror("KWFEX_FT_POWER_OFF");
		return 32;
	}
	return 33;
}
