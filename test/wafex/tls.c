// SPDX-License-Identifier: MIT
// Freestanding x86-64 Linux. The compiler and linker choose the TLS offset.
#include <stdint.h>
#include <sys/syscall.h>
#include <asm/prctl.h>
#include <linux/reboot.h>

_Thread_local volatile unsigned value;
static unsigned char tls[4096] __attribute__((aligned(4096)));
static unsigned status;
static unsigned control;

static inline long call(long nr, long a, long b, long c) {
    register long fourth __asm__("r10") = 0;
    __asm__ volatile("syscall" : "+a"(nr) : "D"(a), "S"(b), "d"(c), "r"(fourth) : "rcx", "r11", "cc", "memory");
    return nr;
}

static inline unsigned read_control(void) {
    __asm__ volatile("stmxcsr %0" : "=m"(control));
    return control;
}

static inline void set_control(unsigned word) {
    control = word;
    __asm__ volatile("ldmxcsr %0" : : "m"(control));
}

__attribute__((noreturn)) void _start(void) {
    const char *message = "CPU_FAIL\n";
    if (call(SYS_arch_prctl, ARCH_SET_FS, (long)(tls + sizeof tls), 0) || read_control() != 0x1f80)
        goto shutdown;
    value = 41;
    set_control(0x3f80);
    long pid = call(SYS_fork, 0, 0, 0);
    if (!pid) {
        if (value != 41 || read_control() != 0x3f80) goto child_fail;
        value += 1;
        set_control(0x5f80);
        if (call(SYS_getpid, 0, 0, 0) <= 1 || value != 42 || read_control() != 0x5f80)
            goto child_fail;
        call(SYS_exit, 37, 0, 0);
child_fail:
        call(SYS_exit, 2, 0, 0);
        __builtin_unreachable();
    }
    if (pid > 0 && call(SYS_wait4, pid, (long)&status, 0) == pid &&
        status == (37 << 8) && value == 41 && read_control() == 0x3f80)
        message = "CPU_PASS\n";
shutdown:
    call(SYS_write, 1, (long)message, 9);
    call(SYS_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, LINUX_REBOOT_CMD_POWER_OFF);
    __builtin_unreachable();
}
