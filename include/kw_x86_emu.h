/* SPDX-License-Identifier: MIT */
/*
 * Frozen x86_64 / x86-32 kwfex emulator ABI (v1).
 * Independent of AArch64 KW_ABI_VERSION 7 in include/kw_emu.h.
 * Layout matches src/x86/state.zig byte-for-byte (verified at compile time).
 */
#ifndef KW_X86_EMU_H
#define KW_X86_EMU_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KW_X86_ABI_MAGIC   0x5846574bu /* "KWFX" */
#define KW_X86_ABI_VERSION 1u
#define KW_X86_CPU_SIZE    (9u * 1024u * 1024u)

enum kw_x86_mode {
	KW_X86_MODE_LONG64 = 0,
	KW_X86_MODE_COMPAT32 = 1,
};

struct kw_x86_segment {
	uint64_t base;
	uint32_t limit;
	uint32_t attributes;
	uint16_t selector;
	uint16_t _pad;
};

struct kw_x86_x87 {
	uint16_t control;
	uint16_t status;
	uint16_t tag;
	uint16_t opcode;
	uint64_t instruction_pointer;
	uint64_t data_pointer;
	uint64_t st[8][2] __attribute__((aligned(16)));
} __attribute__((aligned(16)));

/*
 * Fixed 752-byte, 16-byte-aligned x86 architectural register state:
 *   0:   gpr[16] (RAX,RCX,RDX,RBX,RSP,RBP,RSI,RDI,R8..R15)
 *   128: rip
 *   136: rflags
 *   144: mode (KW_X86_MODE_*)
 *   152: segments[6] (CS,SS,DS,ES,FS,GS)
 *   296: fs_base
 *   304: gs_base
 *   320: x87 (160 B)
 *   480: mxcsr
 *   484: mxcsr_mask
 *   496: xmm[16][2] (256 B, 16-byte aligned)
 */
struct kw_x86_regs {
	uint64_t gpr[16];
	uint64_t rip;
	uint64_t rflags;
	uint32_t mode;
	uint32_t _mode_pad;
	struct kw_x86_segment segments[6];
	uint64_t fs_base;
	uint64_t gs_base;
	uint8_t _segment_pad[8];
	struct kw_x86_x87 x87;
	uint32_t mxcsr;
	uint32_t mxcsr_mask;
	uint64_t _fp_pad;
	uint64_t xmm[16][2] __attribute__((aligned(16)));
} __attribute__((aligned(16)));

enum kw_x86_event_kind {
	KW_X86_EV_BUDGET = 0,
	KW_X86_EV_SYSCALL = 1,
	KW_X86_EV_FAULT = 2,
	KW_X86_EV_ILLEGAL = 3,
	KW_X86_EV_BREAKPOINT = 4,
	KW_X86_EV_DIVIDE_ERROR = 5,
	KW_X86_EV_INTERRUPT = 6,
};

enum kw_x86_access {
	KW_X86_ACCESS_READ = 0,
	KW_X86_ACCESS_WRITE = 1,
	KW_X86_ACCESS_EXEC = 2,
};

struct kw_x86_event {
	uint32_t kind;
	uint32_t access;
	uint64_t rip;
	uint64_t addr;
	uint32_t insn_len;
	/* Page-fault error code for KW_X86_EV_FAULT; zero for other events. */
	uint32_t reserved;
	uint8_t insn[16];
};

struct kw_x86_cpu {
	uint64_t phys_base;
	uint64_t pgd;
	const volatile uint32_t *irq_pending;
	uint64_t budget;
	uint64_t icount;
	struct kw_x86_event ev;
	uint32_t jit_busy;
	uint32_t flush_all;
};

uint32_t kw_x86_abi_magic(void);
uint32_t kw_x86_abi_version(void);
void kw_x86_cpu_init(struct kw_x86_cpu *cpu);
uint32_t kw_x86_run(struct kw_x86_cpu *cpu, struct kw_x86_regs *regs);
void kw_x86_set_pgd(struct kw_x86_cpu *cpu, uint64_t pgd);
void kw_x86_flush_tlb_all(struct kw_x86_cpu *cpu);
void kw_x86_flush_tlb_range(struct kw_x86_cpu *cpu, uint64_t start, uint64_t end);
uint64_t kw_x86_set_features(struct kw_x86_cpu *cpu, uint64_t features);
void kw_x86_host_reset(struct kw_x86_cpu *cpu);

#ifdef __cplusplus
}
#endif

#endif /* KW_X86_EMU_H */
