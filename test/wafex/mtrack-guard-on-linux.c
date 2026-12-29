// SPDX-License-Identifier: MIT
// Freestanding x86-64 guest probe; compiled and executed only by GitHub Actions.
typedef unsigned long usize;
typedef long isize;
typedef unsigned char u8;
typedef unsigned int u32;

static isize linux_call6(isize number, isize a1, isize a2, isize a3,
                         isize a4, isize a5, isize a6) {
    register isize r10 __asm__("r10") = a4;
    register isize r8 __asm__("r8") = a5;
    register isize r9 __asm__("r9") = a6;
    isize result;
    __asm__ volatile("syscall"
                     : "=a"(result)
                     : "a"(number), "D"(a1), "S"(a2), "d"(a3),
                       "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return result;
}

static isize linux_call3(isize number, isize a1, isize a2, isize a3) {
    return linux_call6(number, a1, a2, a3, 0, 0, 0);
}

static void output(const char *text, usize length) {
    (void)linux_call3(1, 1, (isize)text, (isize)length);
}

static void output_hex32(const char *label, u32 value) {
    static const char digits[] = "0123456789abcdef";
    char encoded[8];
    usize length = 0u;
    while (label[length] != '\0') ++length;
    for (usize i = 0u; i < sizeof(encoded); ++i)
        encoded[i] = digits[(value >> ((sizeof(encoded) - 1u - i) * 4u)) & 15u];
    output(label, length);
    output(encoded, sizeof(encoded));
    output("\n", 1u);
}

__attribute__((noreturn)) static void fail(const char *text, usize length,
                                           int code) {
    output(text, length);
    (void)linux_call3(60, code, 0, 0);
    __builtin_unreachable();
}

#define FAIL(message, code) fail((message), sizeof(message) - 1u, (code))

typedef int (*guest_fn)(void);

static void put_return_code(volatile u8 *page, u8 value) {
    page[0] = 0xb8u; // mov imm32, %eax
    page[1] = value;
    page[2] = 0u;
    page[3] = 0u;
    page[4] = 0u;
    page[5] = 0xc3u; // ret
}

struct guest_iovec {
    void *base;
    usize length;
};

static volatile u8 *cross_base;

__attribute__((noreturn)) static void cross_fault_handler(int signal_number) {
    (void)signal_number;
    if (cross_base[4095] == 0x12u && cross_base[4096] == 0x34u) {
        static const char rejected[] =
            "MTRACK_GUEST_PASS hot=1024 scalar=1 vector=1 atomic=1 memop=1 read=1 "
            "process_vm=1 fork_cow=1 mremap=1 mprotect=1 munmap=1 "
            "shared_alias=1 cross=reject_zero signal=1\n";
        output(rejected, sizeof(rejected) - 1u);
        (void)linux_call3(60, 0, 0, 0);
        __builtin_unreachable();
    }
    FAIL("MTRACK_GUEST_FAIL cross_modified_before_signal\n", 29);
}

__attribute__((noreturn)) void _start(void) {
    volatile u8 *base = (volatile u8 *)0x400000UL;
    const isize mapped = linux_call6(9, (isize)base, 12288, 7,
                                     0x100022, -1, 0);
    if (mapped != (isize)base)
        FAIL("MTRACK_GUEST_FAIL mmap\n", 10);

    put_return_code(base + 0x122u, 42u);
    put_return_code(base + 4112, 7u);
    volatile u8 *hot_bytes = base + 0x122u;
    guest_fn hot = (guest_fn)(usize)hot_bytes;
    guest_fn second = (guest_fn)(usize)(base + 4112);
    volatile u32 sum = 0u;
    for (volatile u32 i = 0; i < 1024u; ++i) sum += (u32)hot();
    if (sum != 42u * 1024u || second() != 7)
        FAIL("MTRACK_GUEST_FAIL hot\n", 11);
    static const char hot_ready[] = "MTRACK_GUEST_HOT_READY\n";
    output(hot_ready, sizeof(hot_ready) - 1u);
    u8 resume = 0u;
    if (linux_call3(0, 0, (isize)&resume, 1) != 1)
        FAIL("MTRACK_GUEST_FAIL hot_resume\n", 33);
    static const char resume_ready[] = "MTRACK_GUEST_STAGE resume_returned\n";
    output(resume_ready, sizeof(resume_ready) - 1u);

    hot_bytes[1] = 43u; // the exact guest write address is 0x400123
    static const char scalar_stored[] = "MTRACK_GUEST_STAGE scalar_stored\n";
    output(scalar_stored, sizeof(scalar_stored) - 1u);
    const int scalar_result = hot();
    static const char scalar_executed[] = "MTRACK_GUEST_STAGE scalar_executed\n";
    output(scalar_executed, sizeof(scalar_executed) - 1u);
    if (scalar_result != 43)
        FAIL("MTRACK_GUEST_FAIL scalar\n", 12);

    static const u8 vector_bytes[16] = {
        1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u,
        9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u,
    };
    static const char vector_start[] = "MTRACK_GUEST_STAGE vector_start\n";
    output(vector_start, sizeof(vector_start) - 1u);
    __asm__ volatile("movdqu %1, %%xmm0\n\tmovdqu %%xmm0, 128(%0)"
                     : : "r"(base), "m"(vector_bytes)
                     : "xmm0", "memory");
    static const char vector_stored[] = "MTRACK_GUEST_STAGE vector_stored\n";
    output(vector_stored, sizeof(vector_stored) - 1u);
    for (u32 i = 0; i < 16u; ++i)
        if (base[128u + i] != vector_bytes[i])
            FAIL("MTRACK_GUEST_FAIL vector\n", 13);
    static const char vector_verified[] = "MTRACK_GUEST_STAGE vector_verified\n";
    output(vector_verified, sizeof(vector_verified) - 1u);

    u8 *memop_dst = (u8 *)(usize)(base + 256);
    usize memop_count = 16u;
    static const char memop_start[] = "MTRACK_GUEST_STAGE memop_start\n";
    output(memop_start, sizeof(memop_start) - 1u);
    __asm__ volatile("cld\n\trep stosb"
                     : "+D"(memop_dst), "+c"(memop_count)
                     : "a"(0x5au) : "memory");
    static const char memop_stored[] = "MTRACK_GUEST_STAGE memop_stored\n";
    output(memop_stored, sizeof(memop_stored) - 1u);
    for (u32 i = 0; i < 16u; ++i)
        if (base[256u + i] != 0x5au)
            FAIL("MTRACK_GUEST_FAIL memop\n", 14);
    static const char memop_verified[] = "MTRACK_GUEST_STAGE memop_verified\n";
    output(memop_verified, sizeof(memop_verified) - 1u);

    // Keep the atomic target on the already executed RWX code page so it
    // exercises the same pre-store guard as scalar/vector/memop writes.
    volatile u32 *atomic_target = (volatile u32 *)(usize)(base + 300);
    *atomic_target = 10u;
    // Use a locked memory-destination operation here. The pinned executor
    // snapshot updates memory for LOCK XADD but does not return the prior
    // memory value to its register operand, which is independent of the
    // MTrack pre-store barrier being exercised by this probe.
    __asm__ volatile("lock addl $3, (%0)"
                     : : "r"(atomic_target) : "memory", "cc");
    static const char atomic_stored[] = "MTRACK_GUEST_STAGE atomic_stored\n";
    output(atomic_stored, sizeof(atomic_stored) - 1u);
    const u32 atomic_value = *atomic_target;
    if (atomic_value != 13u)
        output_hex32("MTRACK_ATOMIC_NEW=0x", atomic_value);
    if (atomic_value != 13u)
        FAIL("MTRACK_GUEST_FAIL atomic_new_value\n", 34);
    static const char atomic_verified[] = "MTRACK_GUEST_STAGE atomic_verified\n";
    output(atomic_verified, sizeof(atomic_verified) - 1u);

    static const char pipe_start[] = "MTRACK_GUEST_STAGE pipe_start\n";
    output(pipe_start, sizeof(pipe_start) - 1u);
    isize pipefd[2] = {-1, -1};
    if (linux_call3(22, (isize)pipefd, 0, 0) != 0)
        FAIL("MTRACK_GUEST_FAIL pipe_create\n", 35);
    static const char pipe_created[] = "MTRACK_GUEST_STAGE pipe_created\n";
    output(pipe_created, sizeof(pipe_created) - 1u);
    if (linux_call3(1, pipefd[1], (isize)"D", 1) != 1)
        FAIL("MTRACK_GUEST_FAIL pipe_write\n", 36);
    static const char pipe_written[] = "MTRACK_GUEST_STAGE pipe_written\n";
    output(pipe_written, sizeof(pipe_written) - 1u);
    if (linux_call3(0, pipefd[0], (isize)(hot_bytes + 1), 1) != 1)
        FAIL("MTRACK_GUEST_FAIL pipe_read\n", 37);
    static const char pipe_read[] = "MTRACK_GUEST_STAGE pipe_read\n";
    output(pipe_read, sizeof(pipe_read) - 1u);
    if (hot() != 'D')
        FAIL("MTRACK_GUEST_FAIL read_uaccess\n", 15);
    (void)linux_call3(3, pipefd[0], 0, 0);
    (void)linux_call3(3, pipefd[1], 0, 0);

    static const char process_vm_start[] = "MTRACK_GUEST_STAGE process_vm_start\n";
    output(process_vm_start, sizeof(process_vm_start) - 1u);
    const u8 process_value = 'E';
    struct guest_iovec local = {(void *)&process_value, 1u};
    struct guest_iovec remote = {(void *)(usize)(hot_bytes + 1), 1u};
    const isize pid = linux_call3(39, 0, 0, 0);
    if (linux_call6(311, pid, (isize)&local, 1, (isize)&remote, 1, 0) != 1 ||
        hot() != 'E')
        FAIL("MTRACK_GUEST_FAIL process_vm_writev\n", 16);
    static const char process_vm_done[] = "MTRACK_GUEST_STAGE process_vm_done\n";
    output(process_vm_done, sizeof(process_vm_done) - 1u);

    static const char fork_start[] = "MTRACK_GUEST_STAGE fork_start\n";
    output(fork_start, sizeof(fork_start) - 1u);
    const isize child = linux_call3(57, 0, 0, 0);
    if (child < 0) FAIL("MTRACK_GUEST_FAIL fork\n", 17);
    if (child == 0) {
        hot_bytes[1] = 'F';
        (void)linux_call3(60, hot() == 'F' ? 0 : 18, 0, 0);
        __builtin_unreachable();
    }
    int child_status = 0;
    if (linux_call6(61, child, (isize)&child_status, 0, 0, 0, 0) != child ||
        child_status != 0 || hot() != 'E')
        FAIL("MTRACK_GUEST_FAIL fork_cow\n", 19);
    static const char fork_done[] = "MTRACK_GUEST_STAGE fork_done\n";
    output(fork_done, sizeof(fork_done) - 1u);

    const isize remapped = linux_call6(25, (isize)base, 12288, 12288,
                                       1, 0, 0);
    if (remapped < 0 || ((guest_fn)(usize)(remapped + 0x122))() != 'E')
        FAIL("MTRACK_GUEST_FAIL mremap\n", 20);
    base = (volatile u8 *)(usize)remapped;
    hot_bytes = base + 0x122u;
    hot = (guest_fn)(usize)hot_bytes;
    if (linux_call3(10, (isize)base, 12288, 5) != 0 ||
        linux_call3(10, (isize)base, 12288, 7) != 0 || hot() != 'E')
        FAIL("MTRACK_GUEST_FAIL mprotect\n", 21);
    if (linux_call3(11, (isize)base, 12288, 0) != 0)
        FAIL("MTRACK_GUEST_FAIL munmap\n", 22);

    const isize remapped_again = linux_call6(9, 0x400000, 12288, 7,
                                             0x100022, -1, 0);
    if (remapped_again != 0x400000)
        FAIL("MTRACK_GUEST_FAIL remap_reuse\n", 23);
    base = (volatile u8 *)(usize)remapped_again;
    hot_bytes = base + 0x122u;
    hot = (guest_fn)(usize)hot_bytes;
    put_return_code(base + 0x122u, 88u);
    put_return_code(base + 4112, 9u);
    base[4095] = 0x12u;
    base[4096] = 0x34u;
    if (hot() != 88 ||
        ((guest_fn)(usize)(base + 4112))() != 9)
        FAIL("MTRACK_GUEST_FAIL remap_code\n", 24);

    const isize fd = linux_call6(319, (isize)"kw-mtrack-alias", 1, 0, 0, 0, 0);
    if (fd < 0 || linux_call3(77, fd, 4096, 0) != 0)
        FAIL("MTRACK_GUEST_FAIL memfd\n", 25);
    volatile u8 *alias_a = (volatile u8 *)(usize)linux_call6(
        9, 0, 4096, 7, 1, fd, 0);
    volatile u8 *alias_b = (volatile u8 *)(usize)linux_call6(
        9, 0, 4096, 7, 1, fd, 0);
    if ((isize)alias_a < 0 || (isize)alias_b < 0 || alias_a == alias_b)
        FAIL("MTRACK_GUEST_FAIL shared_alias_map\n", 26);
    put_return_code(alias_a, 81u);
    guest_fn shared_code = (guest_fn)(usize)alias_a;
    if (shared_code() != 81) FAIL("MTRACK_GUEST_FAIL shared_exec\n", 27);
    alias_b[1] = 82u;
    if (shared_code() != 82)
        FAIL("MTRACK_GUEST_FAIL shared_alias_write\n", 28);
    (void)linux_call3(11, (isize)alias_a, 4096, 0);
    (void)linux_call3(11, (isize)alias_b, 4096, 0);
    (void)linux_call3(3, fd, 0, 0);

    cross_base = base;
    struct guest_sigaction {
        void (*handler)(int);
        usize flags;
        void (*restorer)(void);
        usize mask;
    } action = {cross_fault_handler, 0u, 0, 0u};
    if (linux_call6(13, 4, (isize)&action, 0, 8, 0, 0) != 0 ||
        linux_call6(13, 11, (isize)&action, 0, 8, 0, 0) != 0 ||
        linux_call6(13, 7, (isize)&action, 0, 8, 0, 0) != 0)
        FAIL("MTRACK_GUEST_FAIL cross_signal_setup\n", 30);
    *(volatile unsigned short *)(usize)(base + 4095) = 0x9090u;
    const int cross_committed = base[4095] == 0x90u && base[4096] == 0x90u;
    const int cross_rejected = base[4095] == 0x12u && base[4096] == 0x34u;
    if (!cross_committed && !cross_rejected)
        FAIL("MTRACK_GUEST_FAIL cross_partial_write\n", 31);

    static const char pass_committed[] =
        "MTRACK_GUEST_PASS hot=1024 scalar=1 vector=1 atomic=1 memop=1 read=1 "
        "process_vm=1 fork_cow=1 mremap=1 mprotect=1 munmap=1 "
        "shared_alias=1 cross=committed\n";
    static const char pass_rejected[] =
        "MTRACK_GUEST_PASS hot=1024 scalar=1 vector=1 atomic=1 memop=1 read=1 "
        "process_vm=1 fork_cow=1 mremap=1 mprotect=1 munmap=1 "
        "shared_alias=1 cross=reject_zero\n";
    if (cross_committed) output(pass_committed, sizeof(pass_committed) - 1u);
    else output(pass_rejected, sizeof(pass_rejected) - 1u);
    (void)linux_call3(60, 0, 0, 0);
    __builtin_unreachable();
}
