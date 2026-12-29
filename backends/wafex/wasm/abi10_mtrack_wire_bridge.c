// SPDX-License-Identifier: MIT
// C1's fdfe5489 WafexExternalMMMTrack.h is the only public wire declaration.
// C2 tracker types remain private to abi10_mm_glue.h.
#include "abi10_mm_glue.h"

#include <wafex/WafexExternalMMMTrack.h>

_Static_assert(WAFEX_EXTERNALMM_MTRACK_ABI_V1 == 1u,
               "unsupported Wafex ExternalMM MTrack ABI");
_Static_assert(WAFEX_MTRACK_MAX_PAGES == 2u,
               "Wafex MTrack page span limit changed");
_Static_assert(WAFEX_MTRACK_PAGE_TRANSIENT == 0u &&
               WAFEX_MTRACK_PAGE_CODE_GUARD == 1u &&
               WAFEX_MTRACK_PAGE_WRITE_PENDING == 2u,
               "Wafex page-state wire flags changed");
_Static_assert(sizeof(struct WafexExternalMMPageDescV1) == 48u,
               "Wafex MTrack page descriptor size changed");
_Static_assert(offsetof(struct WafexExternalMMPageDescV1, asid) == 0u &&
               offsetof(struct WafexExternalMMPageDescV1, va_page) == 8u &&
               offsetof(struct WafexExternalMMPageDescV1, phys_pfn) == 16u &&
               offsetof(struct WafexExternalMMPageDescV1, mapping_gen) == 24u &&
               offsetof(struct WafexExternalMMPageDescV1, content_gen) == 32u &&
               offsetof(struct WafexExternalMMPageDescV1, flags) == 40u &&
               offsetof(struct WafexExternalMMPageDescV1, reserved) == 44u,
               "Wafex MTrack page descriptor offsets changed");
_Static_assert(WAFEX_MTRACK_GUARD_RETRY_ONCE == 0u &&
               WAFEX_MTRACK_GUARD_TRANSIENT == 1u &&
               WAFEX_MTRACK_GUARD_REJECT == 2u,
               "Wafex guard result wire values changed");
_Static_assert(WAFEX_MTRACK_ACCESS_INVALID == 0u &&
               WAFEX_MTRACK_ACCESS_SCALAR == 1u &&
               WAFEX_MTRACK_ACCESS_VECTOR == 2u &&
               WAFEX_MTRACK_ACCESS_ATOMIC == 3u &&
               WAFEX_MTRACK_ACCESS_MEMOP == 4u &&
               WAFEX_MTRACK_ACCESS_KERNEL == 5u,
               "Wafex access-kind wire values changed");
_Static_assert(KWFEX_ABI10_GUARD_REJECT == 0 &&
               KWFEX_ABI10_GUARD_RETRY_ONCE == 1 &&
               KWFEX_ABI10_GUARD_TRANSIENT == 2,
               "KWFEX internal guard values changed");
_Static_assert(KWFEX_MTRACK_ACCESS_SCALAR == 1 &&
               KWFEX_MTRACK_ACCESS_VECTOR == 2 &&
               KWFEX_MTRACK_ACCESS_ATOMIC == 3 &&
               KWFEX_MTRACK_ACCESS_MEMOP == 4 &&
               KWFEX_MTRACK_ACCESS_KERNEL == 5,
               "KWFEX normalized access-kind values changed");

static WafexExternalMMGuardResultV1 wire_result(
    enum kwfex_abi10_guard_result result) {
    switch (result) {
        case KWFEX_ABI10_GUARD_RETRY_ONCE:
            return WAFEX_MTRACK_GUARD_RETRY_ONCE;
        case KWFEX_ABI10_GUARD_TRANSIENT:
            return WAFEX_MTRACK_GUARD_TRANSIENT;
        case KWFEX_ABI10_GUARD_REJECT:
            return WAFEX_MTRACK_GUARD_REJECT;
        default:
            return WAFEX_MTRACK_GUARD_REJECT;
    }
}

static int wire_access_kind(uint32_t wire, uint32_t *internal) {
    if (!internal) return 0;
    switch (wire) {
        case WAFEX_MTRACK_ACCESS_SCALAR:
            *internal = KWFEX_MTRACK_ACCESS_SCALAR;
            return 1;
        case WAFEX_MTRACK_ACCESS_VECTOR:
            *internal = KWFEX_MTRACK_ACCESS_VECTOR;
            return 1;
        case WAFEX_MTRACK_ACCESS_ATOMIC:
            *internal = KWFEX_MTRACK_ACCESS_ATOMIC;
            return 1;
        case WAFEX_MTRACK_ACCESS_MEMOP:
            *internal = KWFEX_MTRACK_ACCESS_MEMOP;
            return 1;
        case WAFEX_MTRACK_ACCESS_KERNEL:
            *internal = KWFEX_MTRACK_ACCESS_KERNEL;
            return 1;
        default:
            return 0;
    }
}

static int wire_descriptor_from_internal(
    const struct kwfex_mtrack_page_desc_v1 *source,
    struct WafexExternalMMPageDescV1 *destination) {
    const uint32_t known_flags = KWFEX_MTRACK_PAGE_CODE_GUARD |
                                 KWFEX_MTRACK_PAGE_WRITE_PENDING;
    if (!source || !destination || source->reserved != 0u ||
        (source->flags & ~known_flags) != 0u)
        return 0;

    destination->asid = source->asid;
    destination->va_page = source->va_page;
    destination->phys_pfn = source->phys_pfn;
    destination->mapping_gen = source->mapping_gen;
    destination->content_gen = source->content_gen;
    destination->flags = WAFEX_MTRACK_PAGE_TRANSIENT;
    if (source->flags & KWFEX_MTRACK_PAGE_CODE_GUARD)
        destination->flags |= WAFEX_MTRACK_PAGE_CODE_GUARD;
    if (source->flags & KWFEX_MTRACK_PAGE_WRITE_PENDING)
        destination->flags |= WAFEX_MTRACK_PAGE_WRITE_PENDING;
    destination->reserved = 0u;
    return 1;
}

int32_t kwfex_code_describe_page_v1(
    void *cpu, uint64_t va,
    struct WafexExternalMMPageDescV1 *out_desc) {
    if (!out_desc) return -1;
    struct kwfex_mtrack_page_desc_v1 internal = {0};
    const uint64_t va_page = va & ~((uint64_t)KWFEX_ABI10_PAGE_MASK);
    const int described =
        kwfex_abi10_mtrack_describe_frame(cpu, va_page, &internal);
    if (described != 1) return described;
    return wire_descriptor_from_internal(&internal, out_desc) ? 1 : -1;
}

WafexExternalMMGuardResultV1 kwfex_code_write_begin_v1(
    void *cpu, uint64_t asid, uint64_t va, uint64_t pfn,
    uint64_t mapping_gen, uint64_t content_gen, uint32_t store_len,
    uint32_t access_kind, uint64_t *out_token) {
    uint32_t internal_access = UINT32_MAX;
    (void)wire_access_kind(access_kind, &internal_access);
    return wire_result(kwfex_abi10_mtrack_write_begin_frame(
        cpu, asid, va, pfn, mapping_gen, content_gen, store_len,
        internal_access, out_token));
}

WafexExternalMMGuardResultV1 kwfex_code_write_commit_v1(
    void *cpu, uint64_t token, uint64_t asid, uint64_t va, uint64_t pfn,
    uint64_t mapping_gen, uint32_t written_len, uint32_t access_kind) {
    uint32_t internal_access = UINT32_MAX;
    (void)wire_access_kind(access_kind, &internal_access);
    return wire_result(kwfex_abi10_mtrack_write_commit_frame(
        cpu, token, asid, va, pfn, mapping_gen, written_len, internal_access));
}
