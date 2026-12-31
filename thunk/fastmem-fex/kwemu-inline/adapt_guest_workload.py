#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Adapt the frozen #96 live guest into C/D, restart, and PFN-witness cases."""

from pathlib import Path
import os
import sys

PR96_SHA = "68c381dad47320701a1bb7d0bb6f439f4e0dc3b0"


def replace_once(source: str, old: str, new: str, label: str) -> str:
    count = source.count(old)
    if count != 1:
        raise SystemExit(f"expected one #96 {label} anchor, found {count}")
    return source.replace(old, new, 1)


def replace_between(source: str, start: str, end: str, new: str, label: str) -> str:
    if source.count(start) != 1 or source.count(end) != 1:
        raise SystemExit(f"expected unique #96 {label} boundaries")
    begin = source.index(start)
    finish = source.index(end, begin)
    if finish <= begin:
        raise SystemExit(f"invalid #96 {label} boundaries")
    return source[:begin] + new + source[finish:]


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: adapt_guest_workload.py PINNED_PR96_ROOT OUTPUT_C")
    pr96 = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    runner_temp = os.environ.get("RUNNER_TEMP")
    if not runner_temp or not out.is_relative_to(Path(runner_temp).resolve()):
        raise SystemExit("adapted guest source must remain under RUNNER_TEMP")
    source_path = pr96 / "thunk/fastmem-fex/mm/guest_workload.c"
    source = source_path.read_text()

    source = replace_once(
        source,
        "#include <errno.h>\n",
        "#include <errno.h>\n#include <fcntl.h>\n#include <sys/mount.h>\n#include <sys/stat.h>\n",
        "pagemap headers",
    )
    source = replace_once(
        source,
        "static const char *const arm_names[] = {\"stock\", \"mixed\", \"rewritten\"};",
        "static const char *const arm_names[] = {\"stock\", \"checked\", \"inline\"};",
        "C/D arm names",
    )
    source = replace_once(
        source,
        "#define CPUID_MAGIC UINT32_C(0x4b564b32)\n",
        "#define CPUID_MAGIC UINT32_C(0x4b564b32)\n"
        "/* Arm 1 is kernel-local mixed C; arm 2 enters the imported Wasm bridge. */\n"
        "#define KWFEX_FT_WASM_DISPATCH_ARM UINT32_C(2)\n",
        "route checked C and inline D to the host Wasm dispatcher",
    )
    source = replace_once(
        source,
        "demand_retries=%u",
        "manual_demand_retries=%u",
        "distinguish manual pre-touch from Linux restart",
    )
    source = replace_once(
        source,
        "\tuint8_t *output;\n\tuint8_t *cross_output_map;\n",
        "\tuint8_t *output;\n\tuint8_t *smc_output;\n\tuint8_t *cross_output_map;\n",
        "dedicated executable SMC result page declaration",
    )
    source = replace_once(
        source,
        "static volatile sig_atomic_t g_fault_armed;\n",
        "static volatile sig_atomic_t g_fault_armed;\nstatic volatile sig_atomic_t g_guest_fault_signals;\n",
        "count actual Linux-delivered guest fault signals",
    )

    source = replace_once(
        source,
        "static void print_hex(const uint8_t *bytes, uint32_t count)\n",
        """static struct call_metrics protected_transport_call(
    uint32_t op, const void *args, uint8_t *output, uint32_t arm)
{
    struct call_metrics metrics = {0};
    g_fault_armed = 1;
    if (sigsetjmp(g_fault_jump, 1) != 0) {
        g_guest_fault_signals++;
        g_fault_armed = 0;
        metrics.fast_status = KWFEX_FT_ERR_GUEST_FAULT;
        metrics.final_status = KWFEX_FT_ERR_GUEST_FAULT;
        return metrics;
    }
    metrics = transport_call(op, args, output, arm);
    g_fault_armed = 0;
    return metrics;
}

static int inline_smoke_matches(const uint8_t *p)
{
    const uint64_t tag = UINT64_C(0x9a7bc6d5e4f31201);
    return p[0] == (uint8_t)tag &&
           p[2] == (uint8_t)(tag >> 8) &&
           p[3] == (uint8_t)(tag >> 16) &&
           get32(p + 4u) == (uint32_t)(tag >> 24) &&
           get64(p + 8u) == tag;
}

static void print_hex(const uint8_t *bytes, uint32_t count)
""",
        "same-RIP transport fault catcher and write witness",
    )
    source = replace_once(
        source,
        "\t\tmetrics = transport_call(op, args, output, KWFEX_ARM);\n",
        "\t\tmetrics = protected_transport_call(\n"
        "\t\t\top, args, output, KWFEX_FT_WASM_DISPATCH_ARM);\n",
        "protected C/D call",
    )
    source = replace_once(
        source,
        "\t\t\tstruct call_metrics metrics = transport_call(op, args, output,\n"
        "\t\t\t\t\t\t\t\t    KWFEX_ARM);\n",
        "\t\t\tstruct call_metrics metrics = protected_transport_call(op, args, output,\n"
        "\t\t\t\t\t\t\t\t    KWFEX_FT_WASM_DISPATCH_ARM);\n",
        "route both C/D timing loops through the host Wasm dispatcher",
    )
    source = replace_once(
        source,
        "\t\trequire(get32(output) == 1u && get32(output + 8u) == KWFEX_FT_OUT_MAGIC,\n\t\t\t\"canonical-committed-header\");\n",
        "\t\trequire(get32(output) == 1u && get32(output + 8u) == KWFEX_FT_OUT_MAGIC,\n\t\t\t\"canonical-committed-header\");\n\t\tif (KWFEX_ARM == 2u &&\n\t\t    metrics.fast_status == KWFEX_FT_OK &&\n\t\t    metrics.fallback_count == 0u)\n\t\t\trequire(inline_smoke_matches(output + 512u),\n\t\t\t\t\"C/D inline write/read smoke witness\");\n",
        "live C/D write witness",
    )
    source = replace_once(
        source,
        '\trequire(output != MAP_FAILED, "output-map");\n\tcross_output_map = mmap(NULL, 2u * PAGE_BYTES,\n',
        """\trequire(output != MAP_FAILED, "output-map");
\tsmc_output = mmap(NULL, CASE_OUTPUT_CAP, PROT_READ | PROT_WRITE | PROT_EXEC,
\t\t\t  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
\trequire(smc_output != MAP_FAILED, "smc-output-map");
\tsmc_output[1024u] = 0xc3u;
\t__builtin___clear_cache((char *)(void *)(smc_output + 1024u),
\t\t\t\t(char *)(void *)(smc_output + 1025u));
\t((void (*)(void))(void *)(smc_output + 1024u))();
\tprintf("KWFEX_INLINE_SMC_PAGE_ARMED arm=%s code_va=0x%llx page_va=0x%llx\\n",
\t       arm_names[KWFEX_ARM],
\t       (unsigned long long)(uintptr_t)(smc_output + 1024u),
\t       (unsigned long long)(uintptr_t)smc_output);
\tcross_output_map = mmap(NULL, 2u * PAGE_BYTES,
""",
        "executable code-marked page setup",
    )
    source = replace_once(
        source,
        "\t(void)run_case(\"copy-normal\", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,\n\t\t\t&copy_args, output, CASE_OUTPUT_CAP, 0, 1);\n",
        "\t(void)run_case(\"copy-normal\", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,\n\t\t\t&copy_args, output, CASE_OUTPUT_CAP, 0, 1);\n\t(void)run_case(\"code-page-write\", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,\n\t\t\t&copy_args, smc_output, CASE_OUTPUT_CAP, 0, 0);\n\trequire(smc_output[1024u] == 0x01u, \"code-page-byte-written-through-checked-path\");\n\tprintf(\"KWFEX_INLINE_SMC_CODE_BYTE_WRITTEN arm=%s va=0x%llx value=%u\\n\", arm_names[KWFEX_ARM], (unsigned long long)(uintptr_t)(smc_output + 1024u), (unsigned)smc_output[1024u]);\n",
        "real code-marked page write and committed-byte witness",
    )
    source = replace_once(
        source,
        '\trequire(munmap(fault_map, PAGE_BYTES) == 0, "stale-unmap-revoke");\n',
        '\trequire(munmap(fault_map, PAGE_BYTES) == 0, "stale-unmap-revoke");\n\tprintf("KWFEX_INLINE_EXPECT_FAULT arm=%s name=stale-after-munmap va=0x%llx access=0\\n", arm_names[KWFEX_ARM], (unsigned long long)(uintptr_t)one_region);\n',
        "exact stale-unmap read fault expectation",
    )
    source = replace_once(
        source,
        '\t(void)run_case("stale-after-mremap", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,\n',
        '\tprintf("KWFEX_INLINE_EXPECT_FAULT arm=%s name=stale-after-mremap va=0x%llx access=0\\n", arm_names[KWFEX_ARM], (unsigned long long)(uintptr_t)mremap_old);\n\t(void)run_case("stale-after-mremap", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,\n',
        "exact stale-mremap read fault expectation",
    )
    source = replace_once(
        source,
        '\t(void)run_case("mprotect-prot-none-input", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,\n',
        '\tprintf("KWFEX_INLINE_EXPECT_FAULT arm=%s name=mprotect-prot-none-input va=0x%llx access=0\\n", arm_names[KWFEX_ARM], (unsigned long long)copy_args.regions_va);\n\t(void)run_case("mprotect-prot-none-input", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,\n',
        "exact no-access input fault expectation",
    )
    source = replace_once(
        source,
        '\t(void)run_case("mprotect-cross-page-input-fault",\n',
        '\tprintf("KWFEX_INLINE_EXPECT_FAULT arm=%s name=mprotect-cross-page-input-fault va=0x%llx access=0\\n", arm_names[KWFEX_ARM], (unsigned long long)(uintptr_t)(mapping.low + PAGE_BYTES));\n\t(void)run_case("mprotect-cross-page-input-fault",\n',
        "exact cross-page second-PFN fault expectation",
    )
    source = replace_once(
        source,
        '\t(void)run_case("mprotect-readonly-result", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,\n',
        '\tprintf("KWFEX_INLINE_EXPECT_FAULT arm=%s name=mprotect-readonly-result va=0x%llx access=1\\n", arm_names[KWFEX_ARM], (unsigned long long)(uintptr_t)protected_output);\n\t(void)run_case("mprotect-readonly-result", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,\n',
        "exact read-only result write fault expectation",
    )
    source = replace_once(
        source,
        '\trequire(munmap(output, CASE_OUTPUT_CAP) == 0, "output-unmap");\n',
        '\trequire(munmap(smc_output, CASE_OUTPUT_CAP) == 0, "smc-output-unmap");\n\trequire(munmap(output, CASE_OUTPUT_CAP) == 0, "output-unmap");\n',
        "SMC page cleanup",
    )
    source = replace_once(
        source,
        '\tprintf("KWFEX_FT_SUMMARY arm=%s calls=%u fallback=%u hits=%u reads=%llu faults=%llu writes=%llu read_bytes=%llu write_bytes=%llu high_va=0x%llx manual_demand_retries=%u\\n",\n',
        '\tprintf("KWFEX_INLINE_LINUX_FAULT_SIGNALS arm=%s caught=%d\\n", arm_names[KWFEX_ARM], (int)g_guest_fault_signals);\n\tprintf("KWFEX_FT_SUMMARY arm=%s calls=%u fallback=%u hits=%u reads=%llu faults=%llu writes=%llu read_bytes=%llu write_bytes=%llu high_va=0x%llx manual_demand_retries=%u\\n",\n',
        "record delivered Linux SIGSEGV/SIGBUS count",
    )

    mapping_helpers = r'''static int pagemap_pfn(int pagemap, const void *address, uint64_t *pfn)
{
	uint64_t entry = 0;
	const uintptr_t page = (uintptr_t)address / PAGE_BYTES;
	const off_t offset = (off_t)(page * sizeof(entry));
	if (pread(pagemap, &entry, sizeof(entry), offset) != (ssize_t)sizeof(entry))
		return 0;
	if ((entry & (UINT64_C(1) << 63)) == 0u)
		return 0;
	*pfn = entry & ((UINT64_C(1) << 55) - 1u);
	return 1;
}

static int create_mapping_pair(struct mapping_pair *pair)
{
	const size_t source_pages = 256u;
	const size_t source_bytes = source_pages * PAGE_BYTES;
	int fd = -1;
	int pagemap = -1;
	uint8_t *source = MAP_FAILED;
	void *high_reservation = MAP_FAILED;
	void *low_reservation = MAP_FAILED;
	size_t page_a = 0;
	size_t page_b = 0;
	uint64_t pfn_a = 0;
	uint64_t pfn_b = 0;
	uint64_t mapped_a = 0;
	uint64_t mapped_b = 0;
	char *proc_dir = "/proc";
	(void)mkdir(proc_dir, 0755);
	if (mount("proc", proc_dir, "proc", 0, NULL) != 0 && errno != EBUSY)
		return 0;
	pagemap = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
	if (pagemap < 0)
		return 0;
	fd = memfd_create("kwfex-inline-noncontiguous", MFD_CLOEXEC);
	if (fd < 0 || ftruncate(fd, (off_t)source_bytes) != 0)
		goto fail;
	source = mmap(NULL, source_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (source == MAP_FAILED)
		goto fail;
	for (size_t i = 0; i < source_pages; ++i)
		source[i * PAGE_BYTES] = (uint8_t)(i * 29u + 7u);
	for (size_t i = 0; i < source_pages && page_a == page_b; ++i) {
		uint64_t left;
		if (!pagemap_pfn(pagemap, source + i * PAGE_BYTES, &left))
			continue;
		for (size_t j = i + 1u; j < source_pages; ++j) {
			uint64_t right;
			if (!pagemap_pfn(pagemap, source + j * PAGE_BYTES, &right))
				continue;
			if (left != right && left + 1u != right && right + 1u != left) {
				page_a = i;
				page_b = j;
				pfn_a = left;
				pfn_b = right;
				break;
			}
		}
	}
	if (page_a == page_b)
		goto fail;
	pair->size = 2u * PAGE_BYTES;
	low_reservation = mmap(NULL, pair->size, PROT_NONE,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	high_reservation = mmap((void *)HIGH_ALIAS_ADDR, pair->size, PROT_NONE,
				MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
				-1, 0);
	if (low_reservation == MAP_FAILED || high_reservation == MAP_FAILED)
		goto fail;
	for (size_t slot = 0; slot < 2u; ++slot) {
		size_t source_page = slot == 0u ? page_a : page_b;
		void *low = mmap((uint8_t *)low_reservation + slot * PAGE_BYTES,
				 PAGE_BYTES, PROT_READ | PROT_WRITE,
				 MAP_SHARED | MAP_FIXED, fd,
				 (off_t)(source_page * PAGE_BYTES));
		void *high = mmap((uint8_t *)high_reservation + slot * PAGE_BYTES,
				  PAGE_BYTES, PROT_READ | PROT_WRITE,
				  MAP_SHARED | MAP_FIXED, fd,
				  (off_t)(source_page * PAGE_BYTES));
		if (low == MAP_FAILED || high == MAP_FAILED)
			goto fail;
		/* Fault only the low aliases in. Keep the high aliases genuinely cold
		 * so the first D/C read goes through Linux's same-RIP fault restart. */
		((volatile uint8_t *)low_reservation)[slot * PAGE_BYTES] =
			(uint8_t)(0x70u + slot);
	}
	if (!pagemap_pfn(pagemap, low_reservation, &mapped_a) ||
	    !pagemap_pfn(pagemap, (uint8_t *)low_reservation + PAGE_BYTES, &mapped_b) ||
	    mapped_a != pfn_a || mapped_b != pfn_b ||
	    mapped_a == mapped_b || mapped_a + 1u == mapped_b || mapped_b + 1u == mapped_a)
		goto fail;
	pair->low = low_reservation;
	pair->high = high_reservation;
	(void)munmap(source, source_bytes);
	(void)close(pagemap);
	(void)close(fd);
	printf("KWFEX_INLINE_NONCONTIG_PFNS low=0x%llx high=0x%llx pfn0=%llu pfn1=%llu file_pages=%zu,%zu\n",
	       (unsigned long long)(uintptr_t)pair->low,
	       (unsigned long long)(uintptr_t)pair->high,
	       (unsigned long long)mapped_a, (unsigned long long)mapped_b,
	       page_a, page_b);
	return 1;
fail:
	if (source != MAP_FAILED)
		(void)munmap(source, source_bytes);
	if (low_reservation != MAP_FAILED)
		(void)munmap(low_reservation, pair->size);
	if (high_reservation != MAP_FAILED)
		(void)munmap(high_reservation, pair->size);
	if (pagemap >= 0)
		(void)close(pagemap);
	if (fd >= 0)
		(void)close(fd);
	return 0;
}

'''
    source = replace_between(
        source,
        "static int create_mapping_pair(struct mapping_pair *pair)\n",
        "static void setup_copy_args(",
        mapping_helpers,
        "noncontiguous PFN mapping helper",
    )

    source = replace_between(
        source,
        "\tif (child == 0) {\n",
        "\t\tfflush(stdout);\n",
        """\tif (child == 0) {
		struct kwfex_ft_copy_args_v1 args;
		setup_copy_args(&args, cow_regions, 2u);
		printf("KWFEX_INLINE_EXPECT_FAULT arm=%s name=fork-cow-retry va=0x%llx access=1\\n",
		       arm_names[KWFEX_ARM], (unsigned long long)(uintptr_t)cow_output);
		struct call_metrics result = run_case(
			"fork-cow-retry", KWFEX_FT_OP_VK_CMD_COPY_BUFFER,
			&args, cow_output, PAGE_BYTES, 0, 0);
		if (result.final_status != KWFEX_FT_OK ||
		    get64(cow_output + KWFEX_FT_RESULT_HEADER_SIZE + 48u) !=
			initial_regions[0].size)
			_exit(42);
		printf("KWFEX_INLINE_COW_RESTART arm=%s same_rip=1 parent_output_unchanged=1 regions_va=0x%llx result_va=0x%llx\\n",
		       arm_names[KWFEX_ARM], (unsigned long long)args.regions_va,
		       (unsigned long long)(uintptr_t)cow_output);
""",
        "fork COW without child pre-touch",
    )
    source = replace_between(
        source,
        "\tif (KWFEX_ARM == 0) {\n\t\t/* The stock translated x86 load is the cold, restartable control. */\n",
        "\tuint8_t warm_touch = touch_high_alias_pages(mapping.high);\n",
        """\t(void)run_case("copy-cross-high-alias-cold",
			KWFEX_FT_OP_VK_CMD_COPY_BUFFER, &copy_args,
			output, CASE_OUTPUT_CAP, 0, 1);
	printf("KWFEX_FT_HIGH_ALIAS_COLD arm=%s path=linux-same-rip-restart no_manual_pretouch=1 regions_va=0x%llx result_va=0x%llx\\n",
	       arm_names[KWFEX_ARM], (unsigned long long)copy_args.regions_va,
	       (unsigned long long)(uintptr_t)output);
""",
        "remove manual demand-page pre-touch and retry",
    )
    source = replace_once(
        source,
        "\t(void)run_case(\"copy-cross-high-alias-warm\",\n\t\t\tKWFEX_FT_OP_VK_CMD_COPY_BUFFER, &copy_args,\n\t\t\toutput, CASE_OUTPUT_CAP, 0, 1);\n",
        "\tprintf(\"KWFEX_FT_HIGH_ALIAS_WARM_CALL arm=%s regions_va=0x%llx result_va=0x%llx\\n\",\n"
        "\t       arm_names[KWFEX_ARM], (unsigned long long)copy_args.regions_va,\n"
        "\t       (unsigned long long)(uintptr_t)mapping.low);\n"
        "\t(void)run_case(\"copy-cross-high-alias-warm\",\n\t\t\tKWFEX_FT_OP_VK_CMD_COPY_BUFFER, &copy_args,\n\t\t\tmapping.low, mapping.size, 0, 0);\n",
        "warm noncontiguous alias read and write D-hit witness",
    )
    source = replace_once(
        source,
        "\tmemcpy(mapping.low + PAGE_BYTES - 12u, normal_regions,\n"
        "\t       sizeof(normal_regions));\n",
        "\t/* Keep the 48-byte array cross-page while each u64 stays in one page. */\n"
        "\tmemcpy(mapping.low + PAGE_BYTES - 16u, normal_regions,\n"
        "\t       sizeof(normal_regions));\n",
        "keep the noncontiguous warm witness cross-page without split scalar fields",
    )
    source = replace_once(
        source,
        "\t\t(mapping.high + PAGE_BYTES - 12u), 2u);\n",
        "\t\t(mapping.high + PAGE_BYTES - 16u), 2u);\n",
        "align warm witness fields within both noncontiguous pages",
    )

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(source)
    print(f"KWFEX_INLINE_GUEST_ADAPTED source_pin={PR96_SHA} output={out}")


if __name__ == "__main__":
    main()
