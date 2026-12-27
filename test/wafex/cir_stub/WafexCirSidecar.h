// SPDX-License-Identifier: MIT
// Minimal standalone C11 contract stub mirroring wafex WafexCirSidecar.h
// for test/wafex/test_optin_cir_seam_standalone.c ONLY.
// Cross-repo scripts/test-optin-cir-deferred-seam.sh always uses real wafex headers.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define WAFEX_CIR_SIDECAR_CAP 256u
#define WAFEX_CIR_SIDECAR_SLOT_NONE 0xffffffffu
#define WAFEX_CIR_SIDECAR_BLOB_MAX 2088u
#define WAFEX_CIR_SIDECAR_GUEST_MAX 256u
#define WAFEX_CIR_SIDECAR_MIN_BLOB 40u
#define WAFEX_CIR_SRC_FIXTURE 0u
#define WAFEX_CIR_SRC_REAL_FEX_IR 1u
#define WAFEX_CIR_TRACE_CAP 64u

enum WafexCirTraceKind {
    WAFEX_CIR_TRACE_DRAFT_REDISPATCH = 1u,
    WAFEX_CIR_TRACE_CIR_EXEC         = 2u,
    WAFEX_CIR_TRACE_PROMOTE_HANDOFF  = 3u,
};

struct WafexCirPageAuthOps {
    void *ctx;
    int (*sync_and_get_epoch)(void *ctx, uint64_t *out_asid,
                              uint64_t *out_code_gen, uint64_t *out_link_epoch);
    int (*authorize_exec_block)(void *ctx, uint64_t pc, uint32_t guest_len,
                                const uint8_t *expected_bytes,
                                uint64_t expected_pfn0, uint64_t expected_pfn1,
                                uint64_t *out_pfn0, uint64_t *out_pfn1);
};

struct WafexCirSidecarStats {
    uint64_t records_registered;
    uint64_t real_fex_cir_exports;
    uint64_t real_fex_cir4_exports;
    uint64_t fixture_cir_exports;
    uint64_t blocks_executed;
    uint64_t insns_executed;
    uint64_t cir4_blocks_executed;
    uint64_t cir4_insns_executed;
    uint64_t promote_requests;
    uint64_t promoted_entries;
    uint64_t postra_ir_replay_hits;
    uint64_t fallback_jit;
    uint64_t invalidated_before_exec;
    uint64_t pfn_invalidations;
    uint64_t pc_invalidations;
    uint64_t table_flushes;
    uint64_t rollback_failed;
    uint64_t evictions;
    uint64_t auth_rejects;
    uint64_t draft_staged;
    uint64_t draft_published;
    uint64_t draft_discarded_flush;
    uint64_t draft_rejected_auth;
    uint64_t draft_rejected_promote;
    uint64_t register_while_busy_violations;
};

struct WafexCirTraceEvent {
    uint32_t kind;
    uint32_t insns;
    uint64_t expected_pc;
    uint64_t before_pc;
    uint64_t after_pc;
    uint64_t before_budget;
    uint64_t after_budget;
    uint64_t before_retired;
    uint64_t after_retired;
};

struct WafexCirSidecar {
    uint32_t enabled;
    uint32_t promote_threshold;
    uint32_t cir_draft_valid;
    uint32_t cir_draft_guest_len;
    uint32_t cir_draft_len;
    uint32_t cir_draft_slot;
    uint64_t cir_draft_pc;
    uint8_t cir_draft_buf[WAFEX_CIR_SIDECAR_BLOB_MAX];
    uint32_t hash_used;
    struct WafexCirPageAuthOps auth;
    struct WafexCirSidecarStats stats;
    uint32_t trace_head;
    uint32_t trace_count;
    struct WafexCirTraceEvent trace[WAFEX_CIR_TRACE_CAP];
};

static inline uint16_t wafex_cir_rd16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}
static inline uint32_t wafex_cir_rd32(const uint8_t *p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t wafex_cir_rd64(const uint8_t *p) {
    return (uint64_t)wafex_cir_rd32(p) | ((uint64_t)wafex_cir_rd32(p + 4u) << 32);
}
static inline void wafex_cir_wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}
static inline void wafex_cir_wr64(uint8_t *p, uint64_t v) {
    wafex_cir_wr32(p, (uint32_t)(v & 0xffffffffULL));
    wafex_cir_wr32(p + 4u, (uint32_t)(v >> 32));
}

static inline void wafex_cir_record_trace(struct WafexCirSidecar *sc,
                                          uint32_t kind, uint32_t insns,
                                          uint64_t expected_pc,
                                          uint64_t before_pc, uint64_t after_pc,
                                          uint64_t before_budget, uint64_t after_budget,
                                          uint64_t before_retired, uint64_t after_retired) {
    if (!sc) return;
    struct WafexCirTraceEvent *ev = &sc->trace[sc->trace_head & (WAFEX_CIR_TRACE_CAP - 1u)];
    ev->kind = kind;
    ev->insns = insns;
    ev->expected_pc = expected_pc;
    ev->before_pc = before_pc;
    ev->after_pc = after_pc;
    ev->before_budget = before_budget;
    ev->after_budget = after_budget;
    ev->before_retired = before_retired;
    ev->after_retired = after_retired;
    sc->trace_head = (sc->trace_head + 1u) & (WAFEX_CIR_TRACE_CAP - 1u);
    if (sc->trace_count < WAFEX_CIR_TRACE_CAP) ++sc->trace_count;
}

static inline void WafexCirSidecarInit(struct WafexCirSidecar *sc,
                                       const struct WafexCirPageAuthOps *auth,
                                       uint32_t enabled, uint32_t promote_threshold) {
    if (!sc) return;
    memset(sc, 0, sizeof(*sc));
    if (auth) sc->auth = *auth;
    sc->enabled = enabled ? 1u : 0u;
    sc->promote_threshold = promote_threshold ? promote_threshold : 32u;
    sc->cir_draft_slot = WAFEX_CIR_SIDECAR_SLOT_NONE;
}

static inline void WafexCirSidecarDiscardDraft(struct WafexCirSidecar *sc) {
    if (!sc) return;
    sc->cir_draft_valid = 0u;
    sc->cir_draft_guest_len = 0u;
    sc->cir_draft_len = 0u;
    sc->cir_draft_pc = 0ULL;
    sc->cir_draft_slot = WAFEX_CIR_SIDECAR_SLOT_NONE;
}

static inline void WafexCirSidecarFlush(struct WafexCirSidecar *sc) {
    if (!sc) return;
    WafexCirSidecarDiscardDraft(sc);
    ++sc->stats.table_flushes;
}

static inline int WafexCirSidecarShouldBypassCold(const struct WafexCirSidecar *sc, uint64_t pc) {
    (void)sc; (void)pc;
    return 0;
}

static inline int WafexCirSidecarStageDraft(struct WafexCirSidecar *sc,
                                            uint64_t pc, uint32_t guest_len,
                                            const uint8_t *cir3_bytes, uint32_t cir3_len) {
    if (!sc || !sc->enabled) return 0;
    WafexCirSidecarDiscardDraft(sc);
    if (guest_len == 0u || guest_len > WAFEX_CIR_SIDECAR_GUEST_MAX ||
        !cir3_bytes || cir3_len < WAFEX_CIR_SIDECAR_MIN_BLOB ||
        cir3_len > WAFEX_CIR_SIDECAR_BLOB_MAX) {
        ++sc->stats.draft_rejected_auth;
        return 0;
    }
    if (cir3_bytes[0] != 'C' || cir3_bytes[1] != 'I' ||
        cir3_bytes[2] != 'R' || cir3_bytes[3] != '3') {
        ++sc->stats.draft_rejected_auth;
        return 0;
    }
    if (wafex_cir_rd32(cir3_bytes + 4u) != cir3_len ||
        wafex_cir_rd64(cir3_bytes + 8u) != pc) {
        ++sc->stats.draft_rejected_auth;
        return 0;
    }
    const uint32_t insns = (uint32_t)wafex_cir_rd16(cir3_bytes + 34u);
    if (insns == 0u || insns > 64u) {
        ++sc->stats.draft_rejected_auth;
        return 0;
    }
    sc->cir_draft_valid = 1u;
    sc->cir_draft_pc = pc;
    sc->cir_draft_guest_len = guest_len;
    sc->cir_draft_len = cir3_len;
    memcpy(sc->cir_draft_buf, cir3_bytes, cir3_len);
    ++sc->stats.draft_staged;
    return 1;
}

static inline int WafexCirSidecarConsumeDeferredDraft(struct WafexCirSidecar *sc,
                                                      uint64_t pc,
                                                      const uint8_t *fetched_bytes,
                                                      uint32_t fetched_len,
                                                      int flush_occurred,
                                                      int epoch_changed) {
    if (!sc || !sc->enabled || !sc->cir_draft_valid) return 0;
    const uint64_t d_pc = sc->cir_draft_pc;
    const uint32_t d_glen = sc->cir_draft_guest_len;
    WafexCirSidecarDiscardDraft(sc);
    if (flush_occurred || epoch_changed) {
        ++sc->stats.draft_discarded_flush;
        return 0;
    }
    if (d_pc != pc || !fetched_bytes || d_glen == 0u || d_glen > fetched_len) {
        ++sc->stats.draft_rejected_auth;
        return 0;
    }
    uint64_t pfn0 = 0ULL, pfn1 = 0ULL;
    if (!sc->auth.authorize_exec_block ||
        !sc->auth.authorize_exec_block(sc->auth.ctx, pc, d_glen, fetched_bytes,
                                       0ULL, 0ULL, &pfn0, &pfn1)) {
        ++sc->stats.draft_rejected_auth;
        return 0;
    }
    ++sc->stats.draft_published;
    ++sc->stats.records_registered;
    return 1;
}
