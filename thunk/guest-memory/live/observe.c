// SPDX-License-Identifier: MIT
// ABI-10 UP guest workload. The pinned GPL ICD is included at build time from
// the runner's pristine unkernel checkout; no upstream source is vendored here.
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "icd.c"

#ifndef KWFEX_LIVE_ARM
#define KWFEX_LIVE_ARM "unknown"
#endif

enum {
	PAGE_BYTES = 4096,
	BUFFER_BYTES = 3 * PAGE_BYTES,
	ROUNDS = 12,
	WIRE_CAPACITY = 2 * 1024 * 1024,
	WIRE_CHUNK_BYTES = 2304
};

static uint8_t received[BUFFER_BYTES];
static uint8_t wire_capture[WIRE_CAPACITY];
static size_t wire_length;

static void require(int condition, const char *name)
{
	if (!condition) {
		fprintf(stderr, "KWFEX_VK_MM_FAIL check=%s arm=%s\n", name,
			KWFEX_LIVE_ARM);
		_exit(1);
	}
}

static void capture(const void *bytes, size_t length)
{
	require(length <= sizeof(wire_capture) - wire_length, "wire-capacity");
	memcpy(wire_capture + wire_length, bytes, length);
	wire_length += length;
}

static void take(int fd, void *destination, size_t length)
{
	uint8_t *out = (uint8_t *)destination;
	while (length != 0u) {
		ssize_t count = read(fd, out, length);
		require(count > 0, "wire-read");
		capture(out, (size_t)count);
		out += count;
		length -= (size_t)count;
	}
}

static size_t receive_write(int fd, size_t expected_buffer)
{
	uint32_t header[2];
	char json[256] = {0};
	size_t padded, payload, offset = 0;
	unsigned buffer = 0;

	take(fd, header, sizeof(header));
	padded = ((size_t)header[1] + 3u) & ~(size_t)3u;
	require(header[1] < sizeof(json) && padded <= sizeof(json),
		"json-size");
	require((size_t)header[0] >= padded, "frame-size");
	take(fd, json, padded);
	json[header[1]] = '\0';
	require(sscanf(json, "{\"op\":\"writeBuffer\",\"buffer\":%u,\"offset\":%zu",
		       &buffer, &offset) == 2,
		"write-buffer-json");
	require(buffer == 7u, "write-buffer-id");
	payload = (size_t)header[0] - padded;
	require(offset <= expected_buffer &&
		payload <= expected_buffer - offset,
		"write-buffer-bounds");
	take(fd, received + offset, payload);
	return payload;
}

static void emit_wire_capture(void)
{
	static const char alphabet[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t at = 0;
	unsigned sequence = 0;

	printf("KWFEX_WIRE_BEGIN arm=%s bytes=%zu\n", KWFEX_LIVE_ARM,
	       wire_length);
	while (at < wire_length) {
		size_t count = wire_length - at;
		size_t end, i;
		if (count > WIRE_CHUNK_BYTES)
			count = WIRE_CHUNK_BYTES;
		end = (count + 2u) / 3u * 3u;
		printf("KWFEX_WIRE_CHUNK arm=%s seq=%u data=", KWFEX_LIVE_ARM,
		       sequence++);
		for (i = 0; i < end; i += 3u) {
			uint32_t value = (uint32_t)wire_capture[at + i] << 16;
			if (i + 1u < count)
				value |= (uint32_t)wire_capture[at + i + 1u] << 8;
			if (i + 2u < count)
				value |= wire_capture[at + i + 2u];
			putchar(alphabet[(value >> 18) & 63u]);
			putchar(alphabet[(value >> 12) & 63u]);
			putchar(i + 1u < count ? alphabet[(value >> 6) & 63u] : '=');
			putchar(i + 2u < count ? alphabet[value & 63u] : '=');
		}
		putchar('\n');
		at += count;
	}
	printf("KWFEX_WIRE_END arm=%s chunks=%u\n", KWFEX_LIVE_ARM,
	       sequence);
}

static void run_submit_case(struct kw_device *device, int reader,
			    uint8_t *alias, int dense)
{
	struct kw_buffer *buffer = device->buffers;
	struct kw_memory *memory = buffer->mem;
	struct kw_written entry = {.buf = buffer};
	uint64_t elapsed = 0;
	size_t wire_before = wire_length;
	uint64_t writes_before = 0;

	memset(alias, 0, BUFFER_BYTES);
	memset(memory->sent, 0, BUFFER_BYTES + 4u);
	memset(received, 0, sizeof(received));
	memset(&kw_stats, 0, sizeof(kw_stats));
	entry.r.n = 0;
	for (unsigned round = 0; round < ROUNDS; ++round) {
		uint8_t value = (uint8_t)(round + (dense ? 41u : 9u));
		uint64_t lo, hi;
		int64_t start;
		if (dense) {
			memset(alias, value, BUFFER_BYTES);
			lo = 0;
			hi = BUFFER_BYTES;
		} else {
			lo = (uint64_t)PAGE_BYTES + PAGE_BYTES - 2u;
			hi = lo + 8u;
			memset(alias + lo, value, 8u);
		}
		kw_ranges_add(&entry.r, lo, hi);
		pthread_mutex_lock(&device->mu);
		writes_before = kw_stats.writes;
		start = kw_now();
		flush_list(device, &entry, 1u);
		elapsed += (uint64_t)(kw_now() - start);
		pthread_mutex_unlock(&device->mu);
		for (uint64_t sent = writes_before; sent < kw_stats.writes; ++sent)
			(void)receive_write(reader, BUFFER_BYTES);
		require(!device->link->dead, "link-alive");
	}
	require(memcmp(memory->shadow, received, BUFFER_BYTES) == 0,
		"decoded-shadow-equal");
	require(memcmp(memory->sent, received, BUFFER_BYTES) == 0,
		"decoded-sent-equal");
	printf("KWFEX_VK_MM_CASE arm=%s case=%s rounds=%u scanned=%" PRIu64
	       " payload=%" PRIu64 " wire=%zu messages=%" PRIu64
	       " elapsed_us=%" PRIu64 "\n",
	       KWFEX_LIVE_ARM, dense ? "dense" : "sparse", ROUNDS,
	       kw_stats.scan_bytes, kw_stats.write_bytes,
	       wire_length - wire_before,
	       kw_stats.writes, elapsed / 1000u);
}

static void run_mapping_probes(uint8_t *placed_alias, uint8_t *shadow)
{
	uint8_t source[PAGE_BYTES];
	uint8_t *output;
	uint8_t *old_map, *new_map;
	uint8_t *cow;
	void *reserved;
	pid_t child;
	int status = 0;
	unsigned committed = 0;

	for (size_t i = 0; i < sizeof(source); ++i)
		source[i] = (uint8_t)(i * 29u + 7u);
	output = mmap(NULL, 2u * PAGE_BYTES, PROT_READ | PROT_WRITE,
		      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(output != MAP_FAILED, "output-map");
	memset(output, 0, 2u * PAGE_BYTES); /* make both pages resident first */

#if defined(KWFEX_LIVE_INSTRUMENTED)
	if (kwfex_live_mode == 1) {
		uint32_t scanned = 0;
		int same = kwfex_live_compare(output, output + PAGE_BYTES,
					      16u, &scanned);
		/* Separate anonymous pages need not match; the call exercises both. */
		require(same == 1 && scanned == 16u, "two-page-read-resolve");
		/* 512 GiB placed alias and its original shadow name the same pages. */
		same = kwfex_live_compare(placed_alias + PAGE_BYTES - 1u,
					  shadow + PAGE_BYTES - 1u, 2u, &scanned);
		require(same == 1 && scanned == 2u,
			"high-va-alias-cross-page-compare");
	}
#endif

	memset(output, 0xa5, 2u * PAGE_BYTES);
#if defined(KWFEX_LIVE_INSTRUMENTED)
	if (kwfex_live_mode == 1) {
		int rc = kwfex_live_writeback(source, output + PAGE_BYTES - 1u,
					      PAGE_BYTES, &committed);
		require(rc == 1 && committed == PAGE_BYTES,
			"cross-page-writeback");
	} else
#endif
	{
		memcpy(output + PAGE_BYTES - 1u, source, PAGE_BYTES);
		committed = PAGE_BYTES;
	}
	require(committed == PAGE_BYTES &&
		output[PAGE_BYTES - 1u] == source[0] &&
		memcmp(output + PAGE_BYTES, source + 1u, PAGE_BYTES - 1u) == 0,
		"cross-page-output-bytes");

	require(mprotect(output + PAGE_BYTES, PAGE_BYTES, PROT_READ) == 0,
		"mprotect-readonly");
#if defined(KWFEX_LIVE_INSTRUMENTED)
	if (kwfex_live_mode == 1) {
		uint8_t old_second = output[PAGE_BYTES];
		int rc = kwfex_live_writeback(source, output + PAGE_BYTES - 1u,
					      2u, &committed);
		require(rc == 0 && committed == 1u,
			"partial-writeback-commit-count");
		require(output[PAGE_BYTES - 1u] == source[0] &&
			output[PAGE_BYTES] == old_second,
			"partial-writeback-no-tail-change");
		require(mprotect(output + PAGE_BYTES, PAGE_BYTES,
				 PROT_READ | PROT_WRITE) == 0,
			"mprotect-restore-write");
		rc = kwfex_live_writeback(source + 1u, output + PAGE_BYTES,
					  1u, &committed);
		require(rc == 1 && committed == 1u &&
			output[PAGE_BYTES] == source[1],
			"partial-writeback-resume");
	} else
#endif
	{
		require(mprotect(output + PAGE_BYTES, PAGE_BYTES,
				 PROT_READ | PROT_WRITE) == 0,
			"mprotect-restore-write-off");
	}

	old_map = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(old_map != MAP_FAILED, "mremap-source-map");
	old_map[0] = 0x31u;
	reserved = mmap(NULL, PAGE_BYTES, PROT_NONE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(reserved != MAP_FAILED, "mremap-target-reserve");
	new_map = mremap(old_map, PAGE_BYTES, PAGE_BYTES,
			 MREMAP_MAYMOVE | MREMAP_FIXED, reserved);
	require(new_map == reserved && new_map[0] == 0x31u, "mremap-move");
#if defined(KWFEX_LIVE_INSTRUMENTED)
	if (kwfex_live_mode == 1) {
		uint32_t scanned = 0;
		int rc = kwfex_live_writeback(source, new_map, 1u, &committed);
		require(rc == 1 && committed == 1u && new_map[0] == source[0],
			"mremap-current-mapping");
		rc = kwfex_live_compare(old_map, source, 1u, &scanned);
		require(rc == -1, "mremap-old-va-rejected");
	}
#endif

	cow = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	require(cow != MAP_FAILED, "cow-map");
	cow[0] = 0x42u;
	child = fork();
	require(child >= 0, "fork");
	if (child == 0) {
#if defined(KWFEX_LIVE_INSTRUMENTED)
		if (kwfex_live_mode == 1) {
			int rc = kwfex_live_writeback(source, cow, 1u, &committed);
			if (rc != 0 || committed != 0u || cow[0] != 0x42u)
				_exit(12);
		}
#endif
		cow[0] = 0x63u; /* ordinary guest store takes Linux's COW path */
#if defined(KWFEX_LIVE_INSTRUMENTED)
		if (kwfex_live_mode == 1) {
			int rc = kwfex_live_writeback(source, cow, 1u, &committed);
			if (rc != 1 || committed != 1u || cow[0] != source[0])
				_exit(13);
		}
#endif
		_exit(0);
	}
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
		WEXITSTATUS(status) == 0,
		"fork-cow-child");
	require(cow[0] == 0x42u, "fork-parent-snapshot");

#if defined(KWFEX_LIVE_INSTRUMENTED)
	if (kwfex_live_mode == 1) {
		uint8_t *unmapped = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
					 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		uint32_t scanned = 0;
		int rc;
		require(unmapped != MAP_FAILED, "unmap-probe-map");
		require(munmap(unmapped, PAGE_BYTES) == 0, "unmap-probe-unmap");
		rc = kwfex_live_compare(output, unmapped, 1u, &scanned);
		require(rc == -1, "unmapped-current-va-rejected");
	}
#endif

	require(munmap(output, 2u * PAGE_BYTES) == 0, "output-unmap");
	require(munmap(new_map, PAGE_BYTES) == 0, "mremap-unmap");
	require(munmap(cow, PAGE_BYTES) == 0, "cow-unmap");
}

int main(void)
{
	int fds[2];
	struct kw_link link = {
		.fd = -1,
		.send_mu = PTHREAD_MUTEX_INITIALIZER,
	};
	struct kw_memory memory = {
		.size = BUFFER_BYTES,
		.mapped = 1,
		.touched = 1,
	};
	struct kw_buffer buffer = {
		.id = 7,
		.size = BUFFER_BYTES,
		.mem = &memory,
	};
	struct kw_device device = {
		.link = &link,
		.map_placed = 1,
		.mu = PTHREAD_MUTEX_INITIALIZER,
		.buffers = &buffer,
		.mems = &memory,
	};
	void *wanted = (void *)(uintptr_t)(512ull << 30);
	void *alias;

	require(getpid() == 1 && kw_page() == PAGE_BYTES, "guest-init-context");
	require(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0,
		"socketpair");
	link.fd = fds[0];
	require(shadow_alloc(&device, &memory), "shadow-allocate");
	memory.sent = calloc(1u, BUFFER_BYTES + 4u);
	require(memory.sent != NULL, "sent-allocate");
	alias = mmap(wanted, BUFFER_BYTES + PAGE_BYTES, PROT_NONE,
		     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	require(alias == wanted && map_place(&memory, alias),
		"placed-512gib-alias");
	require((uint8_t *)alias != memory.shadow, "distinct-alias-va");
	require(((uint8_t *)alias)[17] == memory.shadow[17],
		"alias-shares-shadow-backing");

#if defined(KWFEX_LIVE_INSTRUMENTED) && defined(KWFEX_LIVE_ACTIVE)
	require(kwfex_live_enable(), "active-opt-in");
#endif
#if defined(KWFEX_LIVE_INSTRUMENTED) && !defined(KWFEX_LIVE_ACTIVE)
	require(kwfex_live_mode == 0, "inactive-default-off");
#endif

#if defined(KWFEX_LIVE_INSTRUMENTED)
	kwfex_live_reset_stats();
#endif
	run_submit_case(&device, fds[1], alias, 0);
	run_submit_case(&device, fds[1], alias, 1);
	run_mapping_probes(alias, memory.shadow);
	printf("KWFEX_VK_MM_LIVE_PASS arm=%s alias_gib=512 sparse=1 dense=1 "
	       "readback=1 cow=1 remap=1 mprotect=1 munmap=1\n",
	       KWFEX_LIVE_ARM);
#if defined(KWFEX_LIVE_INSTRUMENTED)
	kwfex_live_report();
#endif
	emit_wire_capture();
	fflush(stdout);
	require(map_unplace(&memory, 1), "alias-unplace");
	require(munmap(alias, BUFFER_BYTES + PAGE_BYTES) == 0,
		"alias-unmap");
	require(munmap(memory.shadow, memory.maplen) == 0,
		"shadow-unmap");
	free(memory.sent);
	close(fds[0]);
	close(fds[1]);
	reboot(RB_POWER_OFF);
	return 1;
}
