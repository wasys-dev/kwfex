// SPDX-License-Identifier: MIT
// Compile-only ABI preflight. Actions supplies the exact pinned C1 include
// directory and the production KWFEX/Wafex include order.
#include "abi10_mm_glue.h"
#include <ExternalCodeCacheFreestanding.h>
#include <wafex/WafexExternalMMMTrack.h>

_Static_assert(sizeof(struct WafexExternalMMPageDescV1) == 48u,
               "joint MTrack descriptor layout changed");
_Static_assert(WAFEX_MTRACK_ACCESS_MEMOP == 4u &&
               WAFEX_MTRACK_ACCESS_KERNEL == 5u,
               "joint MTrack access-kind wire values changed");

void kwfex_mtrack_joint_headers_probe(
    void *frame, uint64_t asid, uint64_t va, uint64_t pfn,
    const struct WafexExternalMMPageDescV1 *desc) {
    uint64_t token = 0ULL;
    struct WafexExternalMMPageDescV1 current = {0};
    (void)kwfex_code_describe_page_v1(frame, va, &current);
    const WafexExternalMMGuardResultV1 result = kwfex_code_write_begin_v1(
        frame, asid, va, pfn, desc->mapping_gen, desc->content_gen,
        1u, WAFEX_MTRACK_ACCESS_SCALAR, &token);
    if (result == WAFEX_MTRACK_GUARD_RETRY_ONCE)
        (void)kwfex_code_write_commit_v1(
            frame, token, asid, va, pfn, desc->mapping_gen,
            1u, WAFEX_MTRACK_ACCESS_SCALAR);
}
