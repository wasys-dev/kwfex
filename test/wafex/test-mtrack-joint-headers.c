// SPDX-License-Identifier: MIT
// Compile-only ABI preflight. Actions supplies the exact pinned C1 include
// directory and the production KWFEX/Wafex include order.
#include "abi10_mm_glue.h"
#include <ExternalCodeCacheFreestanding.h>
#include <wafex/WafexExternalMMMTrack.h>

_Static_assert(sizeof(struct WafexMTrackPageDescV1) == 48u,
               "joint MTrack descriptor layout changed");

void kwfex_mtrack_joint_headers_probe(
    void *frame, uint64_t asid, uint64_t va, uint64_t pfn,
    const struct WafexMTrackPageDescV1 *desc) {
    uint64_t token = 0ULL;
    struct WafexMTrackPageDescV1 current = {0};
    (void)kwfex_code_describe_page_v1(frame, va, &current);
    const enum WafexMTrackGuardResult result = kwfex_code_write_begin(
        frame, asid, va, pfn, desc->mapping_gen, desc->content_gen,
        1u, WAFEX_MTRACK_ACCESS_SCALAR, &token);
    if (result == KWFEX_GUARD_RETRY_ONCE)
        (void)kwfex_code_write_commit(
            frame, token, asid, va, pfn, desc->mapping_gen,
            1u, WAFEX_MTRACK_ACCESS_SCALAR);
}
