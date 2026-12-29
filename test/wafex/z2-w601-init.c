/* SPDX-License-Identifier: MIT
 * Z2 W601: Tiny PID 1 supervisor that forks & execs each repro binary inside
 * real wafex Linux, printing exact wait4 status / exit code / signal, then powers off.
 */
typedef long i64;
typedef unsigned long u64;

static inline i64 sys1(i64 nr, i64 a1) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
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
static void put(const char *s) {
    i64 n = 0;
    while (s[n]) ++n;
    (void)sys3(1, 1, (i64)s, n);
}
static void put_u(u64 v) {
    char b[21];
    int i = 20;
    b[i] = 0;
    if (v == 0) b[--i] = '0';
    while (v > 0) { b[--i] = (char)('0' + (v % 10)); v /= 10; }
    put(b + i);
}
static void run_one(const char *label, char *path, int send_x) {
    put("Z2_W601_RUN "); put(label); put("\n");
    int pfd[2] = { -1, -1 };
    if (send_x) {
        (void)sys3(22, (i64)pfd, 0, 0);
        static const char xbuf[] = "x\n";
        (void)sys3(1, pfd[1], (i64)xbuf, 2);
        (void)sys1(3, pfd[1]);
    }
    i64 pid = sys1(57, 0);
    if (pid == 0) {
        if (send_x) {
            (void)sys3(33, pfd[0], 0, 0); /* dup2(pfd[0], 0) */
            (void)sys1(3, pfd[0]);
        }
        char *argv[2] = { path, 0 };
        char *envp[1] = { 0 };
        (void)sys3(59, (i64)path, (i64)argv, (i64)envp);
        (void)sys1(231, 127);
        __builtin_unreachable();
    }
    i64 st = 0;
    for (;;) {
        i64 w = sys4(61, pid, (i64)&st, 0, 0);
        if (w >= 0 || -w != 4) break;
    }
    u64 sig = (u64)(st & 0x7f);
    if (send_x) (void)sys1(3, pfd[0]);
    u64 rc = sig ? (128u + sig) : (u64)((st >> 8) & 0xff);
    put("Z2_W601_WAFEX_RC "); put(label); put(" rc="); put_u(rc);
    put(" sig="); put_u(sig); put("\n");
}

void _start(void) {
    static char p1[] = "/c2_5752b687_exact";
    static char p2[] = "/min_c_start";
    static char p3[] = "/min_asm_start";
    static char p4[] = "/min_force_align";
    static char p5[] = "/min_static_const";
    run_one("c2_5752b687_exact", p1, 1);
    run_one("min_c_start", p2, 0);
    run_one("min_asm_start", p3, 0);
    run_one("min_force_align", p4, 0);
    run_one("min_static_const", p5, 0);
    put("Z2_W601_ALL_DONE\n");
    (void)sys4(169, 0xfee1deadL, 672274793L, 0x4321fedcL, 0L);
    (void)sys1(231, 0);
    __builtin_unreachable();
}
