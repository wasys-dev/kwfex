// SPDX-License-Identifier: MIT
// Track B hybrid link forwarders: ABI 10 calls reach BOTH engines. The
// KWFEX prepare-linux hook adds one typed flush_tlb_mm bridge callsite; the
// pinned kernel ABI itself remains unchanged.
//
//   The final hybrid kernel link must add:
//     --wrap=kw_set_pgd --wrap=kw_flush_tlb_all --wrap=kw_flush_tlb_range
//     --wrap=kw_host_reset --wrap=kw_run
//   With those, references to kw_set_pgd etc. bind to these __wrap_*
//   definitions and the ARM64 kwemu's own definitions become
//   __real_kw_* (wasm-ld --wrap), which the wrappers call before the kwfex
//   side notifies. No objcopy renames, no kernel patches.
//
//   kwfex_abi10_* requires the shared struct kw_cpu * to be registered via
//   kwfex_abi10_register_cpu() before the first call; unregistered CPUs
//   skip the kwfex-side notifications (the ARM64 kwemu always runs).
//
// Per-CPU state is keyed by the struct kw_cpu * identity inside the abi10
// glue; ARM64 private storage in kw_cpu is never read or written here.
#include <stdint.h>

// ARM64 kwemu (wasm-ld --wrap renames its definitions to __real_*).
void __real_kw_set_pgd(void *cpu, uint64_t pgd);
void __real_kw_flush_tlb_all(void *cpu);
void __real_kw_flush_tlb_range(void *cpu, uint64_t start, uint64_t end);
void __real_kw_host_reset(void *cpu);
uint32_t __real_kw_run(void *cpu, void *regs);

// kwfex side (abi10_mm_glue.c).
void kwfex_abi10_set_pgd(void *cpu, uint64_t pgd);
void kwfex_abi10_flush_tlb_all(void *cpu);
void kwfex_abi10_flush_tlb_mm(void *cpu);
void kwfex_abi10_flush_tlb_range(void *cpu, uint64_t start, uint64_t end);
void kwfex_abi10_host_reset(void *cpu);
void kwfex_abi10_backend_host_reset(void *cpu);

void __wrap_kw_set_pgd(void *cpu, uint64_t pgd) {
    __real_kw_set_pgd(cpu, pgd);
    kwfex_abi10_set_pgd(cpu, pgd);
}

void __wrap_kw_flush_tlb_all(void *cpu) {
    __real_kw_flush_tlb_all(cpu);
    kwfex_abi10_flush_tlb_all(cpu);
}

// The pinned kernel calls this bridge only for a full flush scoped to its
// currently loaded mm. ARM64 still gets its real whole-TLB flush; KWFEX gets
// the additional source proof needed to unbind just the current ASID.
void kw_flush_tlb_mm(void *cpu) {
    __real_kw_flush_tlb_all(cpu);
    kwfex_abi10_flush_tlb_mm(cpu);
}

void __wrap_kw_flush_tlb_range(void *cpu, uint64_t start, uint64_t end) {
    __real_kw_flush_tlb_range(cpu, start, end);
    kwfex_abi10_flush_tlb_range(cpu, start, end);
}

void __wrap_kw_host_reset(void *cpu) {
    __real_kw_host_reset(cpu);
    kwfex_abi10_host_reset(cpu);
    kwfex_abi10_backend_host_reset(cpu);
}

// The hybrid kw_run dispatcher continues to run ARM64 through kwemu. x86-64
// tasks enter the separate ABI 10 kw_x64_run adapter.
uint32_t __wrap_kw_run(void *cpu, void *regs) {
    return __real_kw_run(cpu, regs);
}
