/* SPDX-License-Identifier: MIT
 * Z2 W598: Freestanding static x86-64 Linux PID 1 adversarial safety probe.
 * Exercises real Linux syscalls across kwfex_abi10_z2_optin_set(0x0..0x7):
 *   1. mprotect RW<->RX SMC mutation (0x11 -> 0x42, zero stale)
 *   2. munmap + re-mmap PFN reuse (0x77, zero stale)
 *   3. read() from pipe directly onto live RWX code page (0x55, zero stale)
 *   4. ioctl(pipefd[0], FIONREAD=0x541b, code_page + 1) mutating mov immediate
 *      from 0x11 -> 0x04 inside live executable code (MUST return 0x04!)
 *   5. Non-code tty/pipe ioctl burst (0x540f, 0x541b, 0x802c542a) + read()
 *      data burst so optin_mask 0x0 vs 0x1 vs 0x2 vs 0x4 vs 0x7 deltas show up
 *   6. fork() COW code mutation (parent 0x22, child 0x33, exit_group, wait4)
 *   7. Clean reboot(POWER_OFF) shutdown
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;
typedef long i64;

static inline i64 sys1(i64 nr, i64 a1) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return r;
}
static inline i64 sys2(i64 nr, i64 a1, i64 a2) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return r;
}
static inline i64 sys3(i64 nr, i64 a1, i64 a2, i64 a3) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}
static inline i64 sys4(i64 nr, i64 a1, i64 a2, i64 a3, i64 a4) {
    register i64 r10 __asm__("r10") = a4;
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static inline i64 sys6(i64 nr, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 a6) {
    register i64 r10 __asm__("r10") = a4;
    register i64 r8 __asm__("r8") = a5;
    register i64 r9 __asm__("r9") = a6;
    i64 r;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return r;
}

static void put(const char *s) {
    i64 n = 0;
    while (s[n]) ++n;
    (void)sys3(1, 1, (i64)s, n);
}

static void fail(const char *msg) {
    put("Z2_W598_GUEST_FAIL ");
    put(msg);
    put("\n");
    (void)sys4(169, 0xfee1deadL, 672274793L, 0x4321fedcL, 0L);
    (void)sys1(231, 1);
    __builtin_unreachable();
}

/* mov eax, imm32; ret */
static void emit_ret_imm(u8 *p, u32 v) {
    p[0] = 0xb8u;
    p[1] = (u8)(v & 0xffu);
    p[2] = (u8)((v >> 8) & 0xffu);
    p[3] = (u8)((v >> 16) & 0xffu);
    p[4] = (u8)((v >> 24) & 0xffu);
    p[5] = 0xc3u;
}

typedef u32 (*ret_fn_t)(void);

void _start(void) {
    put("Z2_W598_GUEST_BEGIN\n");

    /* 1. mprotect RW <-> RX SMC mutation */
    i64 p = sys6(9, 0, 4096, 3 /* RW */, 0x22 /* PRIV|ANON */, -1, 0);
    if (p < 0) fail("mmap_smc");
    u8 *page = (u8 *)p;
    emit_ret_imm(page, 0x11u);
    if (sys3(10, p, 4096, 5 /* RX */) != 0) fail("mprotect_rx1");
    ret_fn_t fn = (ret_fn_t)page;
    if (fn() != 0x11u) fail("smc_initial");
    if (sys3(10, p, 4096, 3 /* RW */) != 0) fail("mprotect_rw2");
    emit_ret_imm(page, 0x42u);
    if (sys3(10, p, 4096, 5 /* RX */) != 0) fail("mprotect_rx2");
    if (fn() != 0x42u) fail("smc_patched");

    /* 2. munmap + re-mmap PFN reuse */
    if (sys2(11, p, 4096) != 0) fail("munmap");
    p = sys6(9, p, 4096, 7 /* RWX */, 0x22, -1, 0);
    if (p < 0) fail("mmap_reuse");
    page = (u8 *)p;
    fn = (ret_fn_t)page;
    emit_ret_imm(page, 0x77u);
    if (fn() != 0x77u) fail("munmap_reuse");

    /* 3. read() from pipe directly onto live executable code page */
    int pfd[2] = { -1, -1 };
    if (sys2(293, (i64)pfd, 0) != 0) fail("pipe2");
    u8 code55[6];
    emit_ret_imm(code55, 0x55u);
    if (sys3(1, pfd[1], (i64)code55, 6) != 6) fail("pipe_write_code");
    if (sys3(0, pfd[0], p, 6) != 6) fail("pipe_read_onto_code");
    if (fn() != 0x55u) fail("read_code_stale");

    /* 4. ioctl(pipefd[0], FIONREAD=0x541b, code_page + 1) mutating live imm32 */
    emit_ret_imm(page, 0x11u);
    if (fn() != 0x11u) fail("ioctl_pre_call");
    const char four[4] = { 'A', 'B', 'C', 'D' };
    if (sys3(1, pfd[1], (i64)four, 4) != 4) fail("pipe_write_4");
    if (sys3(16, pfd[0], 0x541bL, p + 1) != 0) fail("ioctl_fionread_code");
    if (fn() != 0x04u) fail("ioctl_fionread_code_stale");
    char drain4[4];
    if (sys3(0, pfd[0], (i64)drain4, 4) != 4) fail("pipe_drain_4");

    /* 5. Non-code ioctl & data read burst (exercises optin bits 0 & 2) */
    u8 scratch[64];
    int nbytes = 0;
    for (int i = 0; i < 40; ++i) {
        (void)sys3(16, pfd[0], 0x541bL, (i64)&nbytes);   /* FIONREAD -> 4 B non-exec */
        (void)sys3(16, 0, 0x540fL, (i64)&nbytes);        /* TIOCGPGRP -> 4 B non-exec */
        (void)sys3(16, 0, 0x802c542aL, (i64)scratch);    /* TCGETS2 -> 44 B non-exec */
        (void)sys3(1, pfd[1], (i64)four, 4);
        (void)sys3(0, pfd[0], (i64)drain4, 4);
    }

    /* 6. fork() COW code mutation + child exit_group(0) + wait4 */
    emit_ret_imm(page, 0x22u);
    if (fn() != 0x22u) fail("cow_pre");
    for (int r = 0; r < 3; ++r) {
        i64 pid = sys1(57, 0); /* fork */
        if (pid < 0) fail("fork");
        if (pid == 0) {
            emit_ret_imm(page, 0x33u + (u32)r);
            if (fn() != 0x33u + (u32)r) fail("cow_child_stale");
            (void)sys1(231, 0);
            __builtin_unreachable();
        }
        i64 st = 0;
        for (;;) {
            i64 w = sys4(61, pid, (i64)&st, 0, 0); /* wait4 */
            if (w >= 0 || -w != 4) break;
        }
        if ((st & 0xffff) != 0) fail("cow_child_status");
        if (fn() != 0x22u) fail("cow_parent_clobbered");
    }

    /* 7. fork() + execve("/z2_exec_child") + wait4 */
    {
        i64 pid = sys1(57, 0);
        if (pid < 0) fail("fork_exec");
        if (pid == 0) {
            static char arg0[] = "/z2_exec_child";
            static char *argv[2] = { arg0, 0 };
            static char *envp[1] = { 0 };
            (void)sys3(59, (i64)arg0, (i64)argv, (i64)envp);
            (void)sys1(231, 9);
            __builtin_unreachable();
        }
        i64 st = 0;
        for (;;) {
            i64 w = sys4(61, pid, (i64)&st, 0, 0);
            if (w >= 0 || -w != 4) break;
        }
        if ((st & 0xffff) != 0) fail("exec_child_status");
    }

    (void)sys1(3, pfd[0]);
    (void)sys1(3, pfd[1]);
    put("Z2_W598_GUEST_PASS smc=1 munmap=1 read_code=1 ioctl_fionread_code=1 fork_cow=1 execve=1\n");
    (void)sys4(169, 0xfee1deadL, 672274793L, 0x4321fedcL, 0L);
    (void)sys1(231, 0);
    __builtin_unreachable();
}
