/* SPDX-License-Identifier: MIT
 * Z2 W595: Unit test for kwfex diagnostic-only eviction-reason accounting.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "z2_eviction_diag.h"

static uint64_t mk_handle(uint32_t slot, uint32_t gen) {
    return ((uint64_t)gen << 32) | (uint64_t)(slot + 1u);
}

static void assert_invariants(const uint64_t *s) {
    uint64_t sum = s[Z2_ES_FIRST_COMPILE] + s[Z2_ES_AFTER_FULL_FLUSH] +
                   s[Z2_ES_AFTER_SET_CONFLICT] + s[Z2_ES_AFTER_INVALIDATION] +
                   s[Z2_ES_OTHER_OR_TRANSIENT];
    assert(sum == s[Z2_ES_TOTAL_INSTALL_CALLS]);
    uint64_t rep = s[Z2_ES_AFTER_FULL_FLUSH] + s[Z2_ES_AFTER_SET_CONFLICT] +
                   s[Z2_ES_AFTER_INVALIDATION] + s[Z2_ES_OTHER_OR_TRANSIENT];
    assert(rep == s[Z2_ES_TOTAL_REPEAT_PC_COMPILES]);
}

int main(void) {
    /* 1. Default OFF: zero mutations. */
    assert(z2_evict_diag_is_enabled() == 0u);
    z2_evict_diag_on_install_enter(1ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x401000ULL, 0, mk_handle(0, 1), 1u, 16u, 0ULL, 0ULL);
    assert(z2_evict_diag_stats()[Z2_ES_TOTAL_INSTALL_CALLS] == 0ULL);

    /* 2. Enable: fresh counters + first_compile + cross-ASID hint. */
    assert(z2_evict_diag_set_enabled(1u) == 1u);
    uint64_t h0 = mk_handle(0, 1);
    z2_evict_diag_on_install_enter(1ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x401000ULL, 0, h0, 1u, 16u, 0ULL, 0ULL);

    /* Same PC in ASID 2 counts as first_compile + first_other_asid_seen. */
    uint64_t h1 = mk_handle(1, 1);
    z2_evict_diag_on_install_enter(2ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(2ULL, 0x401000ULL, 0, h1, 1u, 16u, 0ULL, 0ULL);

    /* 3. Targeted phys_range invalidation on h0. */
    z2_evict_diag_scope_begin(Z2_SCOPE_PHYS_INVAL);
    z2_evict_diag_on_release_batch(&h0, 1u);
    z2_evict_diag_scope_end();
    uint64_t h0b = mk_handle(0, 2);
    z2_evict_diag_on_install_enter(1ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x401000ULL, 0, h0b, 1u, 16u, 0ULL, 0ULL);

    /* 4. Sync invalidation: FLUSH_RANGE (KWRITE). */
    z2_evict_diag_on_poll_event(5u /* KWFEX_INV_KERNEL_WRITE */);
    z2_evict_diag_scope_begin(Z2_SCOPE_SYNC_INVAL);
    z2_evict_diag_on_release_batch(&h0b, 1u);
    z2_evict_diag_sync_end(0ULL, 1ULL, 0ULL);
    uint64_t h0c = mk_handle(0, 3);
    z2_evict_diag_on_install_enter(1ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x401000ULL, 0, h0c, 1u, 16u, 0ULL, 0ULL);

    /* 5. Sync invalidation: UNBIND_ALL (full flush). */
    z2_evict_diag_on_poll_event(7u /* KWFEX_INV_UNBIND_ALL_MAPPINGS */);
    z2_evict_diag_scope_begin(Z2_SCOPE_SYNC_INVAL);
    z2_evict_diag_on_release_batch(&h0c, 1u);
    z2_evict_diag_sync_end(1ULL, 0ULL, 0ULL);
    uint64_t h0d = mk_handle(0, 4);
    z2_evict_diag_on_install_enter(1ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x401000ULL, 0, h0d, 1u, 16u, 0ULL, 0ULL);

    /* 6. release_all (full flush). */
    z2_evict_diag_on_release_all();
    uint64_t h0e = mk_handle(0, 5);
    z2_evict_diag_on_install_enter(1ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x401000ULL, 0, h0e, 1u, 16u, 0ULL, 0ULL);

    /* 7. Set conflict eviction inside install_block. */
    uint64_t h2 = mk_handle(2, 1);
    z2_evict_diag_on_install_enter(1ULL, 0x402000ULL);
    z2_evict_diag_on_release_batch(&h0e, 1u);
    z2_evict_diag_on_install_exit(1ULL, 0x402000ULL, 0, h2, 1u, 16u, 0ULL, 0ULL);
    uint64_t h0f = mk_handle(0, 6);
    z2_evict_diag_on_install_enter(1ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x401000ULL, 0, h0f, 1u, 16u, 0ULL, 0ULL);

    /* 8. Stale replace inside install_block -> invalidation. */
    uint64_t h3 = mk_handle(3, 1);
    z2_evict_diag_on_install_enter(1ULL, 0x403000ULL);
    z2_evict_diag_on_release_batch(&h0f, 1u);
    z2_evict_diag_on_install_exit(1ULL, 0x403000ULL, 0, h3, 1u, 16u, 1ULL, 0ULL);
    uint64_t h0g = mk_handle(0, 7);
    z2_evict_diag_on_install_enter(1ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x401000ULL, 0, h0g, 1u, 16u, 0ULL, 0ULL);

    /* 9. Transient RWX (limit=1, persistent=0) repeat. */
    z2_evict_diag_on_install_enter(1ULL, 0x7fff5f445000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x7fff5f445000ULL, 0, mk_handle(4, 1), 0u, 1u, 0ULL, 0ULL);
    z2_evict_diag_on_install_enter(1ULL, 0x7fff5f445000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x7fff5f445000ULL, 0, mk_handle(5, 1), 0u, 1u, 0ULL, 0ULL);

    /* 10. Mixed flush + inval honesty counter. */
    z2_evict_diag_on_poll_event(2u);
    z2_evict_diag_scope_begin(Z2_SCOPE_SYNC_INVAL);
    z2_evict_diag_on_release_batch(&h0g, 1u);
    z2_evict_diag_sync_end(1ULL, 2ULL, 0ULL);
    z2_evict_diag_on_install_enter(1ULL, 0x401000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x401000ULL, 0, mk_handle(0, 8), 1u, 16u, 0ULL, 0ULL);

    const uint64_t *s = z2_evict_diag_stats();
    const uint64_t *m = z2_evict_diag_meta();
    assert_invariants(s);
    assert(s[Z2_ES_FIRST_COMPILE] == 5ULL);
    assert(s[Z2_ES_FIRST_OTHER_ASID_SEEN] == 1ULL);
    assert(s[Z2_ES_AFTER_FULL_FLUSH] == 3ULL);
    assert(s[Z2_ES_FLUSH_SUB_UNBIND_ALL] == 1ULL);
    assert(s[Z2_ES_FLUSH_SUB_RELEASE_ALL] == 1ULL);
    assert(s[Z2_ES_FLUSH_SUB_FLUSH_ALL_EVENT] == 1ULL);
    assert(s[Z2_ES_AFTER_SET_CONFLICT] == 1ULL);
    assert(s[Z2_ES_CONFLICT_SUB_INSTALL_EVICT] == 1ULL);
    assert(s[Z2_ES_AFTER_INVALIDATION] == 3ULL);
    assert(s[Z2_ES_INVAL_SUB_PHYS_RANGE] == 1ULL);
    assert(s[Z2_ES_INVAL_SUB_KWRITE] == 1ULL);
    assert(s[Z2_ES_INVAL_SUB_STALE_REPLACE] == 1ULL);
    assert(s[Z2_ES_OTHER_OR_TRANSIENT] == 1ULL);
    assert(s[Z2_ES_OTHER_SUB_TRANSIENT_REPEAT] == 1ULL);
    assert(s[Z2_ES_TOTAL_TRANSIENT_INSTALLS] == 2ULL);
    assert(m[Z2_EM_MIXED_FLUSH_AND_INVAL] == 1ULL);
    assert(m[Z2_EM_VERSION] == 1ULL);
    assert(m[Z2_EM_HANDLE_OOB] == 0ULL);
    assert(m[Z2_EM_HANDLE_STALE_MISMATCH] == 0ULL);

    /* 11. Disable stops counting; re-enable resets cleanly. */
    assert(z2_evict_diag_set_enabled(0u) == 0u);
    uint64_t before = s[Z2_ES_TOTAL_INSTALL_CALLS];
    z2_evict_diag_on_install_enter(1ULL, 0x500000ULL);
    z2_evict_diag_on_install_exit(1ULL, 0x500000ULL, 0, mk_handle(6, 1), 1u, 16u, 0ULL, 0ULL);
    assert(z2_evict_diag_stats()[Z2_ES_TOTAL_INSTALL_CALLS] == before);
    assert(z2_evict_diag_set_enabled(1u) == 1u);
    assert(z2_evict_diag_stats()[Z2_ES_TOTAL_INSTALL_CALLS] == 0ULL);

    printf("Z2_W595_EVICTION_DIAG_PASS total=%llu first=%llu flush=%llu conflict=%llu inval=%llu other=%llu mixed=%llu\n",
           (unsigned long long)before, 5ULL, 3ULL, 1ULL, 3ULL, 1ULL, 1ULL);
    return 0;
}
