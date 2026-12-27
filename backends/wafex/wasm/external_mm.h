// SPDX-License-Identifier: MIT
#pragma once
#include <kw_x86_emu.h>
#include <SnapshotDispatch.h>

// Single-vCPU x86 Linux, Sv48 page tables and 4 KiB leaves. The kernel
// owns PTE mutation, including accessed/dirty transitions and COW.
enum {
    KwValid = 1, KwRead = 2, KwWrite = 4, KwExec = 8, KwUser = 16,
    KwAccessed = 64, KwDirty = 128,
};

static inline uint64_t kwfex_pa(uint64_t pte) {
    return ((pte >> 10) & ((1ULL << 44) - 1)) << 12;
}

static inline uint64_t kwfex_leaf(const struct kw_x86_cpu *cpu, uint64_t va) {
    if (va >> 47) return 0;
    uint64_t table = cpu->pgd;
    for (int level = 3; level >= 0; --level) {
        uint64_t index = (va >> (12 + level * 9)) & 511;
        uint64_t pte = *(const volatile uint64_t *)(cpu->phys_base + table + index * 8);
        if (!(pte & KwValid)) return 0;
        if (pte & (KwRead | KwWrite | KwExec)) {
            if (level) __builtin_trap(); // No huge-page support in this profile.
            return pte;
        }
        table = kwfex_pa(pte);
    }
    return 0;
}

static inline struct WafexPage kwfex_grant(const struct kw_x86_cpu *cpu, uint64_t pte,
                                           enum WafexAccess access) {
    unsigned required = KwValid | KwUser | KwAccessed;
    struct WafexPage result = {.present = !!(pte & KwValid), .writable = !!(pte & KwWrite)};
    switch (access) {
    case WafexExecute:
        required |= KwExec;
        break;
    case WafexRead: required |= KwRead; break;
    case WafexWrite:
    case WafexReadWrite: required |= KwRead | KwWrite | KwDirty; break;
    default: __builtin_trap();
    }
    if ((pte & required) == required)
        result.base = (void *)(cpu->phys_base + kwfex_pa(pte));
    return result;
}

static inline struct WafexPage kwfex_resolve(void *opaque, uint64_t va, enum WafexAccess access,
                                            uint64_t rip, unsigned completed) {
    (void)rip;
    (void)completed;
    return kwfex_grant(opaque, kwfex_leaf(opaque, va), access);
}

// Report the original denied lookup. Do not rewalk the PTE on Linux entry.
static inline uint32_t kwfex_fault(struct kw_x86_cpu *cpu, const struct WafexRun *run) {
    unsigned exec = run->fault_access == WafexExecute;
    unsigned write = run->fault_access == WafexWrite || run->fault_access == WafexReadWrite;
    cpu->ev = (struct kw_x86_event){
        .kind = KW_X86_EV_FAULT, .rip = run->pc, .addr = run->fault_address,
        .access = exec ? KW_X86_ACCESS_EXEC : write ? KW_X86_ACCESS_WRITE : KW_X86_ACCESS_READ,
        .reserved = 4 | (exec << 4) | (write << 1) | !!run->fault_present,
    };
    return cpu->ev.kind;
}

// Only accept fault records that the selected Linux entry can deliver
// faithfully. In particular, a #GP is not a page fault at address zero.
static inline uint32_t kwfex_exception(struct kw_x86_cpu *cpu, const struct WafexRun *run) {
    const struct WafexExceptionInfo e = run->exception;
    uint32_t kind;
    if (e.error) __builtin_trap();
    if (e.vector == 0 && e.signal == 8 && e.code == 1)
        kind = KW_X86_EV_DIVIDE_ERROR;
    else if (e.vector == 6 && e.signal == 4 && e.code == 2)
        kind = KW_X86_EV_ILLEGAL;
#ifdef KWFEX_LINUX_GP
    else if (e.vector == 13 && e.signal == 11 && e.code == 128)
        kind = KW_X86_EV_GENERAL_PROTECTION;
#endif
    else
        __builtin_trap();
    cpu->ev = (struct kw_x86_event){.kind = kind, .rip = run->pc, .access = KW_X86_ACCESS_EXEC};
    return kind;
}
