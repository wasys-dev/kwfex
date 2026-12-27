// SPDX-License-Identifier: MIT
// Small initramfs-side Alpine RC launcher. It creates its mountpoint before
// mounting the read-only ext4 device, then keeps an interactive shell for the
// Node harness to run the Alpine parity command.
#include <stdint.h>

static inline long syscall6(long nr, long a1, long a2, long a3,
                            long a4, long a5, long a6) {
    long result;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall"
        : "=a"(result)
        : "a"(nr), "D"(a1), "S"(a2), "d"(a3),
          "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return result;
}

static void put(const char *text) {
    long length = 0;
    while (text[length]) ++length;
    (void)syscall6(1, 1, (long)text, length, 0, 0, 0);
}

static void poweroff(void) {
    (void)syscall6(162, 0, 0, 0, 0, 0, 0);
    (void)syscall6(169, 0xfee1deadL, 672274793L, 0x4321fedcL, 0, 0, 0);
    (void)syscall6(231, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

void _start(void) {
    (void)syscall6(83, (long)"/mnt", 0755, 0, 0, 0, 0);
    (void)syscall6(83, (long)"/mnt/root", 0755, 0, 0, 0, 0);
    (void)syscall6(165, (long)"proc", (long)"/proc", (long)"proc", 0, 0, 0);
    (void)syscall6(165, (long)"sysfs", (long)"/sys", (long)"sysfs", 0, 0, 0);
    (void)syscall6(165, (long)"devtmpfs", (long)"/dev", (long)"devtmpfs", 0, 0, 0);
    if (syscall6(165, (long)"/dev/wda", (long)"/mnt/root",
                 (long)"ext4", 1, 0, 0) != 0) {
        put("ALPINE_RC_MOUNT_FAIL\n");
        poweroff();
    }
    if (syscall6(161, (long)"/mnt/root", 0, 0, 0, 0, 0) != 0 ||
        syscall6(80, (long)"/", 0, 0, 0, 0, 0) != 0) {
        put("ALPINE_RC_CHROOT_FAIL\n");
        poweroff();
    }

    static const char *const argv[] = {"/bin/sh", "-i", 0};
    static const char *const envp[] = {
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME=/root", "TERM=xterm", 0
    };
    put("MOUNTED_KWROOT=/dev/wda\nALPINE_READY\n");
    long pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if (pid == 0) {
        (void)syscall6(59, (long)"/bin/sh", (long)argv, (long)envp, 0, 0, 0);
        put("ALPINE_RC_EXEC_FAIL\n");
        (void)syscall6(231, 127, 0, 0, 0, 0, 0);
    }
    static int status;
    if (pid < 0 || syscall6(61, pid, (long)&status, 0, 0, 0, 0) != pid) {
        put("ALPINE_RC_WAIT_FAIL\n");
        poweroff();
    }
    if (status == 0) put("ALPINE_CHILD_OK\n");
    else put("ALPINE_CHILD_FAIL\n");
    poweroff();
}
