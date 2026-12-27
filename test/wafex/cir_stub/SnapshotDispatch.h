// SPDX-License-Identifier: MIT
// Minimal standalone C11 contract stub for test/wafex/test_optin_cir_seam_standalone.c.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define WAFEX_PERSISTENT_DIRECT_CHAIN_EXIT_SLOT 0u

typedef void (*WafexSnapshotBlock)(void *frame);

enum WafexAccess {
    WafexRead = 0,
    WafexWrite = 1,
    WafexReadWrite = 2,
    WafexExecute = 3,
};

enum WafexInstallStatus {
    WafexRejected = 0,
    WafexInstalled = 1,
    WafexNeedPage = 2,
};

enum WafexSnapshotCompileStatus {
    WafexSnapshotCompileNeedBranchPage = -4,
    WafexSnapshotCompileCirDraft = -5,
};

enum WafexStop {
    WafexSlice = 0,
    WafexSyscall = 1,
    WafexFetchFault = 2,
    WafexDataFault = 3,
    WafexException = 4,
    WafexInterrupted = 5,
    WafexUnsupported = 6,
};

struct WafexPage {
    const uint8_t *bytes;
    uint64_t length;
    uint32_t writable;
    uint32_t pad0;
};

struct WafexInstallation {
    WafexSnapshotBlock block;
    unsigned count;
};

struct WafexExceptionInfo {
    uint32_t vector;
    uint32_t signal;
    uint32_t code;
    uint32_t pad0;
    uint64_t error;
};

struct WafexX87State {
    uint64_t (*st)[2];
    uint64_t instruction_pointer;
    uint16_t control;
    uint16_t status;
    uint16_t tag;
    uint16_t pad0;
};

struct WafexRun {
    uint64_t *gpr;
    uint64_t (*xmm)[2];
    uint64_t pc;
    uint64_t flags;
    uint64_t budget;
    uint64_t retired;
    uint64_t blocks;
    uint64_t fs_base;
    uint64_t gs_base;
    uint32_t mxcsr;
    uint32_t irq;
    struct WafexX87State x87;
    enum WafexAccess fault_access;
    uint32_t pad0;
    uint64_t fault_address;
    struct WafexExceptionInfo exception;
    void *opaque;
    int (*resolve)(void *opaque, uint64_t address, struct WafexPage *page);
    enum WafexInstallStatus (*install)(uint64_t pc, const unsigned char *bytes,
                                       unsigned length, unsigned limit,
                                       struct WafexInstallation *out);
    void (*release)(void);
    void (*bind_memory)(void *frame);
};

struct WafexPersistentDispatchStats {
    uint64_t calls;
};

struct WafexPersistentDispatchHooks {
    uint32_t enable_direct_chaining;
    uint32_t pad0;
    int (*install_block)(void *opaque, uint64_t guest_pc,
                         const unsigned char *bytes, unsigned length,
                         unsigned limit, unsigned writable,
                         uint64_t *out_handle, uint64_t *out_table_slot,
                         WafexSnapshotBlock *out_function,
                         unsigned *out_count, unsigned *out_persistent);
    int (*sync_invalidation)(void *opaque, uint64_t *out_epoch, uint32_t *out_flags);
    int (*bind_tail_source)(void *opaque, uint64_t handle,
                            uint64_t table_slot, uint32_t exit_slot);
    void (*clear_tail_source)(void *opaque);
    struct WafexPersistentDispatchStats *stats;
    size_t stats_size;
};

struct WafexCirSidecar;
struct WafexSnapshotDispatchInstance {
    uint32_t dummy;
};

struct WafexSnapshotDispatchHooks {
    size_t hooks_size;
    int (*lookup_block_with_snapshot)(void *opaque, uint64_t pc,
                                      uint64_t *out_handle,
                                      uint64_t *out_table_slot,
                                      WafexSnapshotBlock *out_function,
                                      unsigned *out_count);
    uint64_t *pfn_rebind_hits;
    struct WafexCirSidecar *cir_sidecar;
};

static inline void WafexBindExternalMemory(struct WafexRun *run, void *frame) {
    (void)run; (void)frame;
}
static inline uint64_t WafexResolveExternalTailTarget(uint64_t frame) {
    (void)frame;
    return 0ULL;
}
static inline enum WafexStop WafexDispatchSnapshots(struct WafexRun *run) {
    (void)run;
    return WafexUnsupported;
}
static inline enum WafexStop WafexDispatchPersistentInstance(
    struct WafexSnapshotDispatchInstance *di, struct WafexRun *run,
    const struct WafexPersistentDispatchHooks *ph,
    const struct WafexSnapshotDispatchHooks *sh) {
    (void)di; (void)run; (void)ph; (void)sh;
    return WafexUnsupported;
}
static inline int WafexPersistentDispatchReleaseAll(
    const struct WafexPersistentDispatchHooks *ph) {
    (void)ph;
    return 1;
}
