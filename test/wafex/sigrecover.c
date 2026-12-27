/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <sys/ucontext.h>

extern const unsigned char kwfex_sigrecover_de[];
extern const unsigned char kwfex_sigrecover_de_end[];
extern const unsigned char kwfex_sigrecover_ud[];
extern const unsigned char kwfex_sigrecover_ud_end[];
extern const unsigned char kwfex_sigrecover_gp[];
extern const unsigned char kwfex_sigrecover_gp_end[];

static volatile sig_atomic_t stage;
static volatile sig_atomic_t seen[3];

static long raw_write(int fd, const void *buffer, unsigned long length)
{
	long result;
	__asm__ volatile("syscall"
		: "=a" (result)
		: "0" (1UL), "D" ((unsigned long)fd), "S" (buffer), "d" (length)
		: "rcx", "r11", "memory");
	return result;
}

static __attribute__((noreturn)) void fail(unsigned code)
{
	__asm__ volatile("syscall"
		: : "a" (60UL), "D" ((unsigned long)code) : "rcx", "r11", "memory");
	__builtin_unreachable();
}

__attribute__((noinline, noclone)) static void fault_de(void)
{
	__asm__ volatile(
		"movl $1, %%eax\n\t"
		"xorl %%edx, %%edx\n\t"
		"xorl %%ecx, %%ecx\n\t"
		".globl kwfex_sigrecover_de\n"
		"kwfex_sigrecover_de:\n\t"
		"divl %%ecx\n"
		".globl kwfex_sigrecover_de_end\n"
		"kwfex_sigrecover_de_end:\n\t"
		: : : "rax", "rdx", "rcx", "cc");
}

__attribute__((noinline, noclone)) static void fault_ud(void)
{
	__asm__ volatile(
		".globl kwfex_sigrecover_ud\n"
		"kwfex_sigrecover_ud:\n\t"
		"ud2\n"
		".globl kwfex_sigrecover_ud_end\n"
		"kwfex_sigrecover_ud_end:\n\t"
		: : : "memory");
}

static unsigned char gp_area[32] __attribute__((aligned(16)));

__attribute__((noinline, noclone)) static void fault_gp(void)
{
	const void *unaligned = gp_area + 1;
	__asm__ volatile(
		"mov %[address], %%rax\n\t"
		".globl kwfex_sigrecover_gp\n"
		"kwfex_sigrecover_gp:\n\t"
		"movaps (%%rax), %%xmm0\n"
		".globl kwfex_sigrecover_gp_end\n"
		"kwfex_sigrecover_gp_end:\n\t"
		: : [address] "r" (unaligned) : "rax", "xmm0", "memory");
}

struct expected_fault {
	int signal;
	int code;
	int vector;
	const unsigned char *start;
	const unsigned char *end;
};

static const struct expected_fault expected[] = {
	{ SIGFPE, FPE_INTDIV, 0, kwfex_sigrecover_de, kwfex_sigrecover_de_end },
	{ SIGILL, ILL_ILLOPN, 6, kwfex_sigrecover_ud, kwfex_sigrecover_ud_end },
	{ SIGSEGV, SI_KERNEL, 13, kwfex_sigrecover_gp, kwfex_sigrecover_gp_end },
};

static void handle_fault(int signal, siginfo_t *info, void *context)
{
	ucontext_t *uc = context;
	int index = (int)stage - 1;
	greg_t rip;

	if (index < 0 || index >= (int)(sizeof(expected) / sizeof(expected[0])))
		fail(80);
	rip = uc->uc_mcontext.gregs[REG_RIP];
	if (signal != expected[index].signal || info->si_code != expected[index].code ||
	    uc->uc_mcontext.gregs[REG_TRAPNO] != expected[index].vector ||
	    (uintptr_t)rip != (uintptr_t)expected[index].start ||
	    info->si_addr != (void *)(uintptr_t)rip)
		fail(81 + (unsigned)index);
	uc->uc_mcontext.gregs[REG_RIP] =
		(greg_t)(uintptr_t)expected[index].end;
	seen[index] = 1;
}

int main(void)
{
	struct sigaction action = { 0 };
	static const char passed[] = "SIGRECOVER_PASS\n";

	action.sa_sigaction = handle_fault;
	action.sa_flags = SA_SIGINFO;
	if (sigemptyset(&action.sa_mask) || sigaction(SIGFPE, &action, 0) ||
	    sigaction(SIGILL, &action, 0) || sigaction(SIGSEGV, &action, 0))
		fail(1);

	stage = 1;
	fault_de();
	stage = 2;
	fault_ud();
	stage = 3;
	fault_gp();
	if (!seen[0] || !seen[1] || !seen[2])
		fail(2);
	if (raw_write(1, passed, sizeof(passed) - 1) != sizeof(passed) - 1)
		fail(3);
	return 0;
}
