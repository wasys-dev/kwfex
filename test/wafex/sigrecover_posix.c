/* SPDX-License-Identifier: MIT
 * Native Linux x86-64 POSIX signal recovery check (#DE, #UD, #GP).
 * Unlike older custom harnesses that expected si_addr == rip on #GP,
 * real Linux x86-64 delivers si_addr == NULL with si_code == SI_KERNEL
 * on unaligned movaps #GP.
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ucontext.h>
#include <unistd.h>

extern const unsigned char kw_posix_de[], kw_posix_de_end[];
extern const unsigned char kw_posix_ud[], kw_posix_ud_end[];
extern const unsigned char kw_posix_gp[], kw_posix_gp_end[];

static volatile sig_atomic_t g_stage;
static volatile sig_atomic_t g_seen[3];
static unsigned char g_gp_area[32] __attribute__((aligned(16)));

struct fault_expect {
    int sig;
    int si_code;
    greg_t trapno;
    int si_addr_is_rip;
    const unsigned char *start;
    const unsigned char *end;
};

static const struct fault_expect g_expect[3] = {
    { SIGFPE,  FPE_INTDIV,  0, 1, kw_posix_de, kw_posix_de_end },
    { SIGILL,  ILL_ILLOPN,  6, 1, kw_posix_ud, kw_posix_ud_end },
    { SIGSEGV, SI_KERNEL,  13, 0, kw_posix_gp, kw_posix_gp_end },
};

__attribute__((noinline, noclone)) static void fault_de(void) {
    __asm__ volatile(
        "movl $1, %%eax\n\t"
        "xorl %%edx, %%edx\n\t"
        "xorl %%ecx, %%ecx\n\t"
        ".globl kw_posix_de\n"
        "kw_posix_de:\n\t"
        "divl %%ecx\n"
        ".globl kw_posix_de_end\n"
        "kw_posix_de_end:\n\t"
        ::: "rax", "rdx", "rcx", "cc");
}

__attribute__((noinline, noclone)) static void fault_ud(void) {
    __asm__ volatile(
        ".globl kw_posix_ud\n"
        "kw_posix_ud:\n\t"
        "ud2\n"
        ".globl kw_posix_ud_end\n"
        "kw_posix_ud_end:\n\t"
        ::: "memory");
}

__attribute__((noinline, noclone)) static void fault_gp(void) {
    const void *unaligned = g_gp_area + 1;
    __asm__ volatile(
        "mov %[addr], %%rax\n\t"
        ".globl kw_posix_gp\n"
        "kw_posix_gp:\n\t"
        "movaps (%%rax), %%xmm0\n"
        ".globl kw_posix_gp_end\n"
        "kw_posix_gp_end:\n\t"
        :: [addr] "r" (unaligned) : "rax", "xmm0", "memory");
}

static void handle_fault(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    int idx = (int)g_stage - 1;
    if (idx < 0 || idx >= 3) {
        _exit(80);
    }
    const struct fault_expect *e = &g_expect[idx];
    greg_t rip = uc->uc_mcontext.gregs[REG_RIP];
    greg_t trapno = uc->uc_mcontext.gregs[REG_TRAPNO];
    uintptr_t want_addr = e->si_addr_is_rip ? (uintptr_t)rip : 0;

    if (sig != e->sig || si->si_code != e->si_code || trapno != e->trapno ||
        (uintptr_t)rip != (uintptr_t)e->start ||
        (uintptr_t)si->si_addr != want_addr) {
        printf("FAIL stage=%d sig=%d/%d code=%d/%d trap=%lld/%lld addr=0x%lx/0x%lx\n",
               idx + 1, sig, e->sig, si->si_code, e->si_code,
               (long long)trapno, (long long)e->trapno,
               (unsigned long)(uintptr_t)si->si_addr, (unsigned long)want_addr);
        fflush(stdout);
        _exit(81 + idx);
    }
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)e->end;
    g_seen[idx] = 1;
}

int main(void) {
    struct sigaction sa = {0};
    sa.sa_sigaction = handle_fault;
    sa.sa_flags = SA_SIGINFO;
    if (sigemptyset(&sa.sa_mask) ||
        sigaction(SIGFPE, &sa, 0) ||
        sigaction(SIGILL, &sa, 0) ||
        sigaction(SIGSEGV, &sa, 0)) {
        return 1;
    }

    g_stage = 1; fault_de();
    g_stage = 2; fault_ud();
    g_stage = 3; fault_gp();

    if (!g_seen[0] || !g_seen[1] || !g_seen[2]) {
        return 2;
    }
    printf("POSIX_SIGRECOVER_PASS\n");
    fflush(stdout);
    return 0;
}
