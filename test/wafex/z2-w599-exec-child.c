/* SPDX-License-Identifier: MIT
 * Z2 W599: Tiny freestanding execve target for the real-Linux 0x0 vs 0x4 probe.
 */
typedef long i64;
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
void _start(void) {
    static const char msg[] = "Z2_EXEC_CHILD_OK\n";
    (void)sys3(1, 1, (i64)msg, (i64)(sizeof(msg) - 1));
    (void)sys1(231, 0);
    __builtin_unreachable();
}
