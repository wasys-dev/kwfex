// SPDX-License-Identifier: MIT
// Minimal clean-room ABI-10 type/constant definitions for standalone host CI
// verification of backends/wafex/wasm/abi10_cpu_backend.c under
// -DWAFEX_EXPERIMENTAL_CIR_SIDECAR=1. Used only by test_optin_cir_seam_standalone.c.
#ifndef KW_EMU_H
#define KW_EMU_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KW_ABI_VERSION 10

enum kw_event_kind {
    KW_EV_BUDGET = 0,
    KW_EV_SYSCALL = 1,
    KW_EV_FAULT = 2,
    KW_EV_ILLEGAL = 3,
    KW_EV_BREAKPOINT = 4,
    KW_EV_MISALIGNED = 5,
    KW_EV_INTERRUPT = 6,
    KW_EV_FPE = 7,
    KW_EV_GPF = 8,
    KW_EV_ENTROPY = 9,
};

enum kw_access {
    KW_ACCESS_READ = 0,
    KW_ACCESS_WRITE = 1,
    KW_ACCESS_EXEC = 2,
};

#define KW_FPE_INTDIV 0u
#define KW_FPE_INTOVF 1u
#define KW_SYSCALL_64 0u

#define KW_X64_ISA_SSE3      (1ULL << 0)
#define KW_X64_ISA_SSSE3     (1ULL << 1)
#define KW_X64_ISA_SSE4_1    (1ULL << 2)
#define KW_X64_ISA_SSE4_2    (1ULL << 3)
#define KW_X64_ISA_POPCNT    (1ULL << 4)
#define KW_X64_ISA_PCLMULQDQ (1ULL << 5)
#define KW_X64_ISA_CX16      (1ULL << 6)
#define KW_X64_ISA_MOVBE     (1ULL << 7)
#define KW_X64_ISA_XSAVE     (1ULL << 8)
#define KW_X64_ISA_XSAVEOPT  (1ULL << 9)
#define KW_X64_ISA_AVX       (1ULL << 10)
#define KW_X64_ISA_AVX2      (1ULL << 11)
#define KW_X64_ISA_FMA       (1ULL << 12)
#define KW_X64_ISA_BMI1      (1ULL << 13)
#define KW_X64_ISA_BMI2      (1ULL << 14)
#define KW_X64_ISA_LZCNT     (1ULL << 15)
#define KW_X64_ISA_F16C      (1ULL << 16)

struct kw_event {
    uint32_t kind;
    uint32_t access;
    uint64_t addr;
    uint64_t insn;
};

struct kw_cpu {
    uint64_t phys_base;
    uint64_t pgd;
    const volatile uint32_t *irq_pending;
    uint64_t budget;
    uint64_t icount;
    struct kw_event ev;
    uint32_t jit_busy;
    uint32_t flush_all;
};

struct kw_x64_st {
    uint64_t sig;
    uint16_t exp;
    uint16_t _pad[3];
};

struct kw_x64_regs {
    uint64_t gpr[16];          // 0..127
    uint64_t rip;              // 128
    uint64_t rflags;           // 136
    uint16_t cs, ss, ds, es;   // 144..151
    uint64_t fs_base;          // 152
    uint64_t gs_base;          // 160
    uint16_t fs, gs;           // 168..171
    uint8_t is_compat;         // 172
    uint8_t interrupt_shadow;  // 173
    uint16_t _pad0;            // 174
    uint32_t seg_base[4];      // 176..191
    uint32_t seg_limit[6];     // 192..215
    uint32_t seg_attr[6];      // 216..239
    uint32_t tls_base[3];      // 240..251
    uint32_t tls_limit[3];     // 252..263
    uint32_t tls_flags[3];     // 264..275
    uint32_t _pad1;            // 276..279
    uint16_t fpu_cw;           // 280
    uint16_t fpu_sw;           // 282
    uint32_t mxcsr;            // 284
    uint16_t fpu_tw;           // 288
    uint16_t _pad2[3];         // 290..295
    uint64_t fpu_rip;          // 296
    uint64_t xcr0;             // 304
    uint64_t _pad3;            // 312
    struct kw_x64_st st[8];    // 320..447 (128B)
    uint64_t ymm[16][4];       // 448..959 (512B)
    uint64_t _pad4[4];         // 960..991 (32B -> total 992B)
};

void kw_cpu_init(struct kw_cpu *cpu);
void kw_set_pgd(struct kw_cpu *cpu, uint64_t pgd);
void kw_flush_tlb_all(struct kw_cpu *cpu);
void kw_flush_tlb_range(struct kw_cpu *cpu, uint64_t start, uint64_t end);
void kw_clear_reservation(struct kw_cpu *cpu);
void kw_host_reset(struct kw_cpu *cpu);

uint32_t kw_x64_run(struct kw_cpu *cpu, struct kw_x64_regs *regs);
uint64_t kw_x64_isa_supported(void);
uint64_t kw_x64_set_isa(struct kw_cpu *cpu, uint64_t isa);
void kw_x64_set_tsc_aux(struct kw_cpu *cpu, uint32_t tsc_aux);
uint64_t kw_x64_load_segment(struct kw_x64_regs *regs, uint32_t segment, uint32_t selector);
void kw_x64_complete_entropy(struct kw_cpu *cpu, struct kw_x64_regs *regs, uint64_t value, uint32_t ok);
void kw_x64_code_written(struct kw_cpu *cpu, uint64_t host, uint64_t len);
void kw_x64_sync(struct kw_cpu *cpu);

#ifdef __cplusplus
}
#endif

#endif /* KW_EMU_H */
