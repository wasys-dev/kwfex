/* SPDX-License-Identifier: MIT */
#include "kwfex_client_buffer_v1.h"

static const uint64_t wine_guest_addresses[] = {
	UINT64_C(0x0000000000010000),
	UINT64_C(0x0000001000000000),
	UINT64_C(0x0000008000000000),
	UINT64_C(0x00007f03e6490000),
	UINT64_C(0x00007fff00000000),
	UINT64_C(0x00007ffffa000000),
	UINT64_C(0x00007ffffffeffff)
};

struct wasm_mm_probe {
	uint32_t next_address;
	uint32_t calls;
	uint64_t last_address;
};

static uint8_t guest_bytes[sizeof(wine_guest_addresses) /
			   sizeof(wine_guest_addresses[0])];

_Static_assert(sizeof(struct kwfex_client_buffer_desc_v1) == 24u,
	       "descriptor must contain guest VA and scalar fields only");
_Static_assert(sizeof(struct kwfex_client_buffer_handle_v1) == 16u,
	       "handle must be pointer-free");
_Static_assert(sizeof(struct kwfex_client_buffer_fence_v1) == 24u,
	       "fence must be pointer-free");
_Static_assert(sizeof(struct kwfex_client_buffer_lifecycle_v1) == 64u,
	       "lifecycle ABI must not acquire a pointer field");

static int resolve_guest_read(void *context, uint64_t guest_addr,
			      uint32_t length, const uint8_t **host_span)
{
	struct wasm_mm_probe *probe = (struct wasm_mm_probe *)context;
	uint32_t index = probe->next_address;

	if (!host_span || length != 1u ||
	    index >= sizeof(wine_guest_addresses) /
		    sizeof(wine_guest_addresses[0]) ||
	    guest_addr != wine_guest_addresses[index])
		return 1;
	*host_span = &guest_bytes[index];
	probe->last_address = guest_addr;
	probe->next_address = index + 1u;
	++probe->calls;
	return 0;
}

int run_checks(void)
{
	struct wasm_mm_probe probe = { 0u, 0u, 0u };
	struct kwfex_guest_borrow_context_v1 borrower = {
		&probe, resolve_guest_read, 0u
	};
	uint32_t count = (uint32_t)(sizeof(wine_guest_addresses) /
				    sizeof(wine_guest_addresses[0]));
	uint32_t i;

	for (i = 0; i < count; ++i) {
		struct kwfex_client_buffer_lifecycle_v1 lifecycle = { 0 };
		struct kwfex_client_buffer_handle_v1 handle = { 0u, 0u };
		struct kwfex_client_buffer_fence_v1 fence = { 0u, 0u, 0u };
		struct kwfex_client_buffer_desc_v1 desc;
		uint8_t staging = 0u;
		uint64_t copied = 0u;
		uint64_t id = UINT64_C(0x1122334400000000) + i + 1u;
		uint64_t generation = UINT64_C(0x5566778800000000) + i + 1u;

		guest_bytes[i] = (uint8_t)(0x40u + i);
		desc.guest_addr = wine_guest_addresses[i];
		desc.length = 1u;
		desc.usage = KWFEX_CLIENT_READ_ONLY_UPLOAD_V1;
		desc.reserved = 0u;
		if (kwfex_client_buffer_init_v1(&lifecycle, &desc, id,
						generation, &handle) !=
		    KWFEX_CLIENT_BUFFER_OK_V1)
			return 1;
		if (handle.id != id || handle.generation != generation ||
		    handle.id == (uint64_t)(uintptr_t)&lifecycle ||
		    handle.generation == (uint64_t)(uintptr_t)&staging)
			return 2;
		if (kwfex_client_buffer_stage_read_v1(
				&lifecycle, handle, &borrower, &staging,
				1u, &copied) != KWFEX_CLIENT_BUFFER_OK_V1 ||
		    copied != 1u || staging != guest_bytes[i] ||
		    probe.last_address != wine_guest_addresses[i])
			return 3;
		if (kwfex_client_buffer_acquire_fence_v1(
				&lifecycle, handle, UINT64_C(0x7788990000000000) + i + 1u,
				1u, &fence) != KWFEX_CLIENT_BUFFER_OK_V1 ||
		    fence.buffer_id != id || fence.generation != generation ||
		    fence.fence_id == (uint64_t)(uintptr_t)&lifecycle)
			return 4;
		if (kwfex_client_buffer_complete_fence_v1(
				&lifecycle, fence, 1u) != KWFEX_CLIENT_BUFFER_OK_V1 ||
		    kwfex_client_buffer_reclaim_v1(&lifecycle, handle) !=
			KWFEX_CLIENT_BUFFER_OK_V1)
			return 5;
	}
	return probe.calls == count && probe.next_address == count ? 0 : 6;
}
