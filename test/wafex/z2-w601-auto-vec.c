/* SPDX-License-Identifier: MIT
 * Z2 W601: Minimal standalone reproducer for automatic 16-byte vector init
 * inside a freestanding x86-64 Linux entry point (_start).
 * Variants via -D flags:
 *   (default)       C _start(void) with automatic const u8 vector_bytes[16]
 *   -DUSE_ASM_START Real asm _start aligning RSP%16==0 before calling vec_main
 *   -DUSE_FORCE_ALN __attribute__((force_align_arg_pointer)) on C _start
 *   -DUSE_STATIC    static const u8 vector_bytes[16] (760e439e control)
 */
typedef unsigned long usize;
typedef unsigned int u32;
typedef unsigned char u8;
typedef long isize;

static inline isize sys1(isize nr, isize a1) {
    isize r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return r;
}
static inline isize sys3(isize nr, isize a1, isize a2, isize a3) {
    isize r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}
static inline isize sys6(isize nr, isize a1, isize a2, isize a3, isize a4, isize a5, isize a6) {
    register isize r10 __asm__("r10") = a4;
    register isize r8  __asm__("r8")  = a5;
    register isize r9  __asm__("r9")  = a6;
    isize r;
    __asm__ volatile("syscall" : "=a"(r)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return r;
}

static void put(const char *s, usize n) {
    (void)sys3(1, 1, (isize)s, (isize)n);
}

static void put_rsp_mod16(const char *tag, usize tag_len, usize rsp) {
    char buf[4];
    u8 v = (u8)(rsp & 15u);
    buf[0] = (char)(v < 10u ? ('0' + v) : ('a' + v - 10u));
    buf[1] = '\n';
    put(tag, tag_len);
    put(buf, 2);
}

__attribute__((noreturn))
#if defined(USE_FORCE_ALN)
__attribute__((force_align_arg_pointer))
#endif
#if defined(USE_ASM_START)
void vec_main(void)
#else
void _start(void)
#endif
{
    usize entry_rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(entry_rsp));
    static const char rsp_tag[] = "Z2_W601_RSP_MOD16=";
    put_rsp_mod16(rsp_tag, sizeof(rsp_tag) - 1u, entry_rsp);

    isize p = sys6(9, 0, 4096, 3 /* RW */, 0x22 /* PRIV|ANON */, -1, 0);
    if (p < 0) sys1(231, 10);
    u8 *base = (u8 *)(usize)p;

#if defined(USE_STATIC)
    static const u8 vector_bytes[16] = {
#else
    const u8 vector_bytes[16] = {
#endif
        1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u,
        9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u,
    };
    static const char s_start[] = "Z2_W601_STAGE vector_start\n";
    put(s_start, sizeof(s_start) - 1u);
    __asm__ volatile("movdqu %1, %%xmm0\n\tmovdqu %%xmm0, 128(%0)"
                     : : "r"(base), "m"(vector_bytes)
                     : "xmm0", "memory");
    for (u32 i = 0; i < 16u; ++i) {
        if (base[128u + i] != (u8)(i + 1u)) {
            static const char s_bad[] = "Z2_W601_FAIL mismatch\n";
            put(s_bad, sizeof(s_bad) - 1u);
            sys1(231, 13);
        }
    }
    static const char s_ok[] = "Z2_W601_PASS vector_ok\n";
    put(s_ok, sizeof(s_ok) - 1u);
    sys1(231, 0);
    __builtin_unreachable();
}

#if defined(USE_ASM_START)
__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "  andq $-16, %rsp\n"
    "  xorl %ebp, %ebp\n"
    "  call vec_main\n"
    "  ud2\n"
);
#endif
