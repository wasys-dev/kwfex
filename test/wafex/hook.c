// SPDX-License-Identifier: MIT
// Fixture-only link wrapper. Never install as the default kw_x86_run.
// A trusted static ELF, fixed RX bytes, no page crossing, one vCPU.
#include <kw_x86_emu.h>
#include <SnapshotExecutor.h>
#include "fixture.h"

extern void *kw_user_addr(const void *, unsigned long, _Bool);
extern uint32_t __real_kw_x86_run(struct kw_x86_cpu *, struct kw_x86_regs *);
__attribute__((import_module("kwfex_test"), import_name("compile")))
extern unsigned compile_snapshot(uint64_t, const void *, unsigned, unsigned, void *, unsigned);
__attribute__((import_module("unkernel"), import_name("kw_host_jit_compile")))
extern int kw_host_jit_compile(void *, unsigned long, unsigned, unsigned);
__attribute__((import_module("unkernel"), import_name("kw_host_jit_free")))
extern void kw_host_jit_free(unsigned);

static uint64_t stub(uint64_t frame) { (void)frame; __builtin_trap(); }
static WafexSnapshotBlock volatile installed = stub;
static unsigned char output[8192];
static uint64_t stats[13];
enum { instruction_count = 6 };
uintptr_t wfx_slot(void) { return (uintptr_t)installed; }
uintptr_t wfx_stats(void) { return (uintptr_t)stats; }

static void attempt(struct kw_x86_cpu *cpu, struct kw_x86_regs *regs) {
    if (regs->mode != KW_X86_MODE_LONG64 || regs->rip != ENTRY_PC ||
        regs->gpr[3] != DATA_VA || cpu->budget < instruction_count)
        return;
    ++stats[0];
    unsigned char snapshot[sizeof code];
    _Static_assert((ENTRY_PC & 4095) + sizeof code <= 4096, "fixture crosses page");
    const void *p = kw_user_addr((const void *)ENTRY_PC, sizeof code, 0);
    if (!p) return;
    __builtin_memcpy(snapshot, p, sizeof code);
    for (unsigned i = 0; i < sizeof code; ++i)
        if (snapshot[i] != code[i]) return;
    ++stats[1];
    unsigned n = compile_snapshot(ENTRY_PC, snapshot, sizeof code, instruction_count, output, sizeof output);
    if (!n || n > sizeof output) return;
    stats[2] = n;
    unsigned slot = (unsigned)wfx_slot();
    if (kw_host_jit_compile(output, n, slot, 0) < 0) return;
    ++stats[3];
    // A single known private RW page. The first translation is evidence only.
    // Resolve COW after module installation, immediately before the call.
    _Static_assert((DATA_VA & 4095) <= 4092, "fixture crosses data page");
    const void *va = (const void *)DATA_VA;
    stats[7] = (uintptr_t)kw_user_addr(va, 4, 0);
    void *rw = stats[7] ? kw_user_addr(va, 4, 1) : 0;
    stats[8] = (uintptr_t)rw;
    // Never replay a potentially committed store on a malformed block exit.
    if (!rw || !WafexExecuteSnapshot(installed, regs->rip, ENTRY_PC + sizeof code,
                                      regs->gpr, regs->xmm, rw))
        __builtin_trap();
    regs->rip = ENTRY_PC + sizeof code;
    cpu->budget -= instruction_count;
    cpu->icount += instruction_count;
    ++stats[4];
    stats[5] = regs->gpr[0];
    uint32_t written;
    __builtin_memcpy(&written, rw, 4);
    stats[9] = written;
    kw_host_jit_free(slot);
    ++stats[6];
}

uint32_t __wrap_kw_x86_run(struct kw_x86_cpu *cpu, struct kw_x86_regs *regs) {
    attempt(cpu, regs);
    uint32_t event = __real_kw_x86_run(cpu, regs);
    if (regs->rip == ENTRY_PC && stats[1] && !stats[3]) {
        ++stats[10];
        stats[11] = event;
        stats[12] = cpu->ev.addr;
    }
    return event;
}
