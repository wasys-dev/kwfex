// SPDX-License-Identifier: MIT
// Freestanding static x86-64 Linux guest exercising real MM invalidation cases:
//   (a) mmap RW -> write v1 -> mprotect RX -> exec -> mprotect RW -> write v2 -> mprotect RX -> exec
//   (b) munmap + remap same VA with code v3 -> exec
//   (c) Order-B memfd_create/MAP_SHARED writable alias (VA_RW write v1 -> VA_RX exec -> VA_RW write v2 -> VA_RX exec)
//   (d) fork() + COW on executable/data page with parent/child isolation
//   (e) kernel read() from pipe into a mapped RWX code page
#include <stdint.h>

#define SYS_read         0
#define SYS_write        1
#define SYS_close        3
#define SYS_mmap         9
#define SYS_mprotect     10
#define SYS_munmap       11
#define SYS_pipe         22
#define SYS_getpid       39
#define SYS_fork         57
#define SYS_wait4        61
#define SYS_pwrite64     18
#define SYS_kill         62
#define SYS_rt_sigaction 13
#define SYS_ftruncate    77
#define SYS_reboot       169
#define SYS_exit_group   231
#define SYS_memfd_create 319

#define SIGUSR1      10
#define SA_RESTORER  0x04000000UL

static volatile uint32_t sig_ran = 0;

static void sigusr1_handler(int sig) {
    (void)sig;
    sig_ran = 1;
}

__attribute__((naked)) static void sig_restorer(void) {
    __asm__ volatile("mov $15, %rax; syscall");
}

struct k_sigaction {
    uint64_t sa_handler;
    uint64_t sa_flags;
    uint64_t sa_restorer;
    uint64_t sa_mask;
};

#define PROT_READ   1
#define PROT_WRITE  2
#define PROT_EXEC   4

#define MAP_SHARED    0x01
#define MAP_PRIVATE   0x02
#define MAP_FIXED     0x10
#define MAP_ANONYMOUS 0x20

#define LINUX_REBOOT_MAGIC1  0xfee1deadUL
#define LINUX_REBOOT_MAGIC2  672274793UL
#define LINUX_REBOOT_CMD_POWER_OFF 0x4321fedcUL

static inline long sc6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline long sc3(long n, long a1, long a2, long a3) {
    return sc6(n, a1, a2, a3, 0, 0, 0);
}

static inline long sc2(long n, long a1, long a2) {
    return sc6(n, a1, a2, 0, 0, 0, 0);
}

static inline long sc1(long n, long a1) {
    return sc6(n, a1, 0, 0, 0, 0, 0);
}

static void write_str(const char *s) {
    long len = 0;
    while (s[len]) ++len;
    sc3(SYS_write, 1, (long)s, len);
}

static void fail(const char *msg) {
    write_str("CPU_FAIL ");
    write_str(msg);
    write_str("\n");
    sc6(SYS_reboot, (long)LINUX_REBOOT_MAGIC1, (long)LINUX_REBOOT_MAGIC2,
        (long)LINUX_REBOOT_CMD_POWER_OFF, 0, 0, 0);
    sc1(SYS_exit_group, 1);
    for (;;) {}
}

static void poweroff_ok(void) {
    write_str("CPU_PASS mm_invalidation_e2e\n");
    sc6(SYS_reboot, (long)LINUX_REBOOT_MAGIC1, (long)LINUX_REBOOT_MAGIC2,
        (long)LINUX_REBOOT_CMD_POWER_OFF, 0, 0, 0);
    sc1(SYS_exit_group, 0);
    for (;;) {}
}

// Emit x86-64: mov eax, imm32; ret
static inline void emit_ret_imm32(volatile uint8_t *dst, uint32_t val) {
    dst[0] = 0xb8;
    dst[1] = (uint8_t)(val & 0xffu);
    dst[2] = (uint8_t)((val >> 8) & 0xffu);
    dst[3] = (uint8_t)((val >> 16) & 0xffu);
    dst[4] = (uint8_t)((val >> 24) & 0xffu);
    dst[5] = 0xc3;
}

typedef uint32_t (*fn_t)(void);

void _start(void) {
    // (a) mmap RW -> write v1 -> mprotect RX -> exec -> mprotect RW -> write v2 -> mprotect RX -> exec
    long p = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p < 0) fail("a_mmap");
    volatile uint8_t *code = (volatile uint8_t *)p;
    emit_ret_imm32(code, 0x1111u);
    if (sc3(SYS_mprotect, p, 4096, PROT_READ | PROT_EXEC) != 0) fail("a_mprot_rx1");
    if (((fn_t)p)() != 0x1111u) fail("a_exec_v1");

    if (sc3(SYS_mprotect, p, 4096, PROT_READ | PROT_WRITE) != 0) fail("a_mprot_rw");
    emit_ret_imm32(code, 0x2222u);
    if (sc3(SYS_mprotect, p, 4096, PROT_READ | PROT_EXEC) != 0) fail("a_mprot_rx2");
    if (((fn_t)p)() != 0x2222u) fail("a_exec_v2");

    // (b) munmap + remap same VA with code v3 -> exec
    if (sc2(SYS_munmap, p, 4096) != 0) fail("b_munmap");
    long p2 = sc6(SYS_mmap, p, 4096, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (p2 != p) fail("b_remap");
    emit_ret_imm32((volatile uint8_t *)p2, 0x3333u);
    if (sc3(SYS_mprotect, p2, 4096, PROT_READ | PROT_EXEC) != 0) fail("b_mprot_rx3");
    if (((fn_t)p2)() != 0x3333u) fail("b_exec_v3");

    // (c) Order-B writable alias: memfd_create + MAP_SHARED mapped at VA_RW and VA_RX
    long mfd = sc2(SYS_memfd_create, (long)"wfx", 0);
    if (mfd < 0) fail("c_memfd");
    if (sc2(SYS_ftruncate, mfd, 4096) != 0) fail("c_ftrunc");
    long va_rw = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (va_rw < 0) fail("c_map_rw");
    long va_rx = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, mfd, 0);
    if (va_rx < 0 || va_rx == va_rw) fail("c_map_rx");

    // No syscall between write to VA_RW and exec at VA_RX so Order-B hits
    // active_write_pfns in the exact same execution slice!
    emit_ret_imm32((volatile uint8_t *)va_rw, 0x4444u);
    uint32_t r1 = ((fn_t)va_rx)();
    if (r1 != 0x4444u) fail("c_order_b_v1");
    emit_ret_imm32((volatile uint8_t *)va_rw, 0x5555u);
    uint32_t r2 = ((fn_t)va_rx)();
    if (r2 != 0x5555u) fail("c_order_b_v2");

    // (d) fork() + COW on executable/data page
    long cp = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cp < 0) fail("d_mmap");
    emit_ret_imm32((volatile uint8_t *)cp, 0x6666u);
    if (sc3(SYS_mprotect, cp, 4096, PROT_READ | PROT_EXEC) != 0) fail("d_mprot_rx");
    if (((fn_t)cp)() != 0x6666u) fail("d_parent_before");

    long pid = sc1(SYS_fork, 0);
    if (pid < 0) fail("d_fork");
    if (pid == 0) {
        if (sc3(SYS_mprotect, cp, 4096, PROT_READ | PROT_WRITE) != 0)
            sc1(SYS_exit_group, 11);
        emit_ret_imm32((volatile uint8_t *)cp, 0x7777u);
        if (sc3(SYS_mprotect, cp, 4096, PROT_READ | PROT_EXEC) != 0)
            sc1(SYS_exit_group, 12);
        if (((fn_t)cp)() != 0x7777u)
            sc1(SYS_exit_group, 13);
        sc1(SYS_exit_group, 0);
    } else {
        static int status;
        status = 0;
        long w = sc6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
        if (w != pid || status != 0) fail("d_wait_child");
        // Parent's private COW copy must still return 0x6666.
        if (((fn_t)cp)() != 0x6666u) fail("d_parent_after");
    }

    // (e) Kernel read() from pipe directly into a mapped RWX code page
    long kp = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (kp < 0) fail("e_mmap");
    emit_ret_imm32((volatile uint8_t *)kp, 0x8888u);
    if (((fn_t)kp)() != 0x8888u) fail("e_exec_v1");

    static int fds[2];
    fds[0] = -1;
    fds[1] = -1;
    if (sc1(SYS_pipe, (long)fds) != 0) fail("e_pipe");

    // (e1) read() into a pure non-exec data page (syscall filter skips flush).
    static uint8_t data_buf[16];
    static const uint8_t data_src[6] = {1, 2, 3, 4, 5, 6};
    if (sc3(SYS_write, fds[1], (long)data_src, 6) != 6) fail("e_write_data");
    if (sc3(SYS_read, fds[0], (long)data_buf, 6) != 6) fail("e_read_data");
    if (data_buf[0] != 1 || data_buf[5] != 6) fail("e_check_data");

    // (e2) read() directly into a tracked executable code page (MUST flush!).
    static uint8_t patch[6];
    emit_ret_imm32(patch, 0x9999u);
    if (sc3(SYS_write, fds[1], (long)patch, 6) != 6) fail("e_write_pipe");
    if (sc3(SYS_read, fds[0], kp, 6) != 6) fail("e_read_code");
    if (((fn_t)kp)() != 0x9999u) fail("e_exec_v2");

    sc1(SYS_close, fds[0]);
    sc1(SYS_close, fds[1]);
    sc1(SYS_close, mfd);

    // (f) Real Linux signal delivery redirects RIP and pushes sigframe on RSP,
    // triggering the signal-delivery fail-closed guard on syscall return.
    static struct k_sigaction sa;
    sa.sa_handler = (uint64_t)sigusr1_handler;
    sa.sa_flags = SA_RESTORER;
    sa.sa_restorer = (uint64_t)sig_restorer;
    sa.sa_mask = 0;
    if (sc6(SYS_rt_sigaction, SIGUSR1, (long)&sa, 0, 8, 0, 0) != 0) fail("f_sigaction");
    long self_pid = sc1(SYS_getpid, 0);
    if (sc2(SYS_kill, self_pid, SIGUSR1) != 0) fail("f_kill");
    if (sig_ran != 1) fail("f_sig_not_ran");

    // (g) Kernel write to a read-only executable memfd mapping. The RX
    // block can enter Wafex's persistent cache after the first execution;
    // pwrite() must invalidate that exact physical PFN before the second.
    long wfd = sc2(SYS_memfd_create, (long)"wfx-pfn", 0);
    if (wfd < 0 || sc2(SYS_ftruncate, wfd, 4096) != 0) fail("g_memfd");
    static uint8_t version1[6];
    static uint8_t version2[6];
    emit_ret_imm32(version1, 0xaaaau);
    emit_ret_imm32(version2, 0xbbbbu);
    if (sc6(SYS_pwrite64, wfd, (long)version1, 6, 0, 0, 0) != 6)
        fail("g_pwrite_v1");
    long ro_exec = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_EXEC,
                       MAP_SHARED, wfd, 0);
    if (ro_exec < 0 || ((fn_t)ro_exec)() != 0xaaaau)
        fail("g_exec_v1");
    if (sc6(SYS_pwrite64, wfd, (long)version2, 6, 0, 0, 0) != 6)
        fail("g_pwrite_v2");
    if (((fn_t)ro_exec)() != 0xbbbbu)
        fail("g_exec_after_kernel_write");
    if (sc2(SYS_munmap, ro_exec, 4096) != 0) fail("g_munmap");
    sc1(SYS_close, wfd);

    poweroff_ok();
}
