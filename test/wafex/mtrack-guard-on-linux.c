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

static void output_cstr(const char *text) {
    usize length = 0u;
    while (text[length] != '\0') ++length;
    output(text, length);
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

static void wait_for_host(char expected) {
    u8 token[2] = {0u, 0u};
    if (linux_call3(0, 0, (isize)token, (isize)sizeof(token)) !=
            (isize)sizeof(token) ||
        token[0] != (u8)expected || token[1] != (u8)'\n')
        FAIL("MTRACK_GUEST_FAIL host_handshake\n", 35);
}

typedef int (*guest_fn)(void);

static void put_return_code(volatile u8 *page, u8 value) {
    page[0] = 0xb8u; // mov imm32, %eax
    page[1] = value;
    page[2] = 0u;
    page[3] = 0u;
    page[4] = 0u;
    page[5] = 0xc3u; // ret
}

static void put_return_code_traced(volatile u8 *page, u8 value) {
    static const char *const markers[6] = {
        "MTRACK_GUEST_STAGE remap_store2_byte0_done\n",
        "MTRACK_GUEST_STAGE remap_store2_byte1_done\n",
        "MTRACK_GUEST_STAGE remap_store2_byte2_done\n",
        "MTRACK_GUEST_STAGE remap_store2_byte3_done\n",
        "MTRACK_GUEST_STAGE remap_store2_byte4_done\n",
        "MTRACK_GUEST_STAGE remap_store2_byte5_done\n",
    };
    const u8 bytes[6] = {0xb8u, value, 0u, 0u, 0u, 0xc3u};
    for (u32 i = 0; i < 6u; ++i) {
        page[i] = bytes[i];
        output_cstr(markers[i]);
    }
}

struct guest_iovec {
    void *base;
    usize length;
};

struct guest_sigaction {
    void (*handler)(int);
    usize flags;
    void (*restorer)(void);
    usize mask;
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

static const struct guest_sigaction cross_action = {
    cross_fault_handler, 0u, 0, 0u,
};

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
    wait_for_host('g');
    static const char scalar_pre_store[] =
        "MTRACK_GUEST_STAGE scalar_pre_store\n";
    output(scalar_pre_store, sizeof(scalar_pre_store) - 1u);
    wait_for_host('w');

    hot_bytes[1] = 43u; // the exact guest write address is 0x400123
    static const char scalar_stored[] = "MTRACK_GUEST_STAGE scalar_stored\n";
    output(scalar_stored, sizeof(scalar_stored) - 1u);
    wait_for_host('s');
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

    static const char read_uaccess_start[] = "MTRACK_GUEST_STAGE read_uaccess_start\n";
    output(read_uaccess_start, sizeof(read_uaccess_start) - 1u);
    if (linux_call3(0, 0, (isize)(hot_bytes + 1), 1) != 1 || hot() != 'x')
        FAIL("MTRACK_GUEST_FAIL read_uaccess\n", 33);
    static const char read_uaccess_done[] = "MTRACK_GUEST_STAGE read_uaccess_done\n";
    output(read_uaccess_done, sizeof(read_uaccess_done) - 1u);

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

    static const char mremap_start[] = "MTRACK_GUEST_STAGE mremap_start\n";
    output(mremap_start, sizeof(mremap_start) - 1u);
    const isize remapped = linux_call6(25, (isize)base, 12288, 12288,
                                       1, 0, 0);
    if (remapped < 0 || ((guest_fn)(usize)(remapped + 0x122))() != 'E')
        FAIL("MTRACK_GUEST_FAIL mremap\n", 20);
    static const char mremap_done[] = "MTRACK_GUEST_STAGE mremap_done\n";
    output(mremap_done, sizeof(mremap_done) - 1u);
    base = (volatile u8 *)(usize)remapped;
    hot_bytes = base + 0x122u;
    hot = (guest_fn)(usize)hot_bytes;
    static const char mprotect_start[] = "MTRACK_GUEST_STAGE mprotect_start\n";
    output(mprotect_start, sizeof(mprotect_start) - 1u);
    if (linux_call3(10, (isize)base, 12288, 5) != 0 ||
        linux_call3(10, (isize)base, 12288, 7) != 0 || hot() != 'E')
        FAIL("MTRACK_GUEST_FAIL mprotect\n", 21);
    static const char mprotect_done[] = "MTRACK_GUEST_STAGE mprotect_done\n";
    output(mprotect_done, sizeof(mprotect_done) - 1u);
    static const char munmap_start[] = "MTRACK_GUEST_STAGE munmap_start\n";
    output(munmap_start, sizeof(munmap_start) - 1u);
    if (linux_call3(11, (isize)base, 12288, 0) != 0)
        FAIL("MTRACK_GUEST_FAIL munmap\n", 22);

    static const char remap_reuse_start[] = "MTRACK_GUEST_STAGE remap_reuse_start\n";
    output(remap_reuse_start, sizeof(remap_reuse_start) - 1u);
    const isize remapped_again = linux_call6(9, 0x400000, 12288, 7,
                                             0x100022, -1, 0);
    if (remapped_again != 0x400000)
        FAIL("MTRACK_GUEST_FAIL remap_reuse\n", 23);
    static const char remap_reuse_done[] = "MTRACK_GUEST_STAGE remap_reuse_done\n";
    output(remap_reuse_done, sizeof(remap_reuse_done) - 1u);
    base = (volatile u8 *)(usize)remapped_again;
    hot_bytes = base + 0x122u;
    hot = (guest_fn)(usize)hot_bytes;
    static const char remap_store1_start[] =
        "MTRACK_GUEST_STAGE remap_store1_start\n";
    output(remap_store1_start, sizeof(remap_store1_start) - 1u);
    put_return_code(base + 0x122u, 88u);
    static const char remap_store1_done[] =
        "MTRACK_GUEST_STAGE remap_store1_done\n";
    output(remap_store1_done, sizeof(remap_store1_done) - 1u);
    static const char remap_store2_start[] =
        "MTRACK_GUEST_STAGE remap_store2_start\n";
    output(remap_store2_start, sizeof(remap_store2_start) - 1u);
    put_return_code_traced(base + 4112, 9u);
    static const char remap_store2_done[] =
        "MTRACK_GUEST_STAGE remap_store2_done\n";
    output(remap_store2_done, sizeof(remap_store2_done) - 1u);
    static const char remap_boundary_start[] =
        "MTRACK_GUEST_STAGE remap_boundary_start\n";
    output(remap_boundary_start, sizeof(remap_boundary_start) - 1u);
    base[4095] = 0x12u;
    base[4096] = 0x34u;
    static const char remap_boundary_done[] =
        "MTRACK_GUEST_STAGE remap_boundary_done\n";
    output(remap_boundary_done, sizeof(remap_boundary_done) - 1u);
    static const char remap_exec1_start[] =
        "MTRACK_GUEST_STAGE remap_exec1_start\n";
    output(remap_exec1_start, sizeof(remap_exec1_start) - 1u);
    const int remap_result1 = hot();
    static const char remap_exec1_done[] =
        "MTRACK_GUEST_STAGE remap_exec1_done\n";
    output(remap_exec1_done, sizeof(remap_exec1_done) - 1u);
    static const char remap_exec2_start[] =
        "MTRACK_GUEST_STAGE remap_exec2_start\n";
    output(remap_exec2_start, sizeof(remap_exec2_start) - 1u);
    const int remap_result2 = ((guest_fn)(usize)(base + 4112))();
    static const char remap_exec2_done[] =
        "MTRACK_GUEST_STAGE remap_exec2_done\n";
    output(remap_exec2_done, sizeof(remap_exec2_done) - 1u);
    if (remap_result1 != 88 || remap_result2 != 9)
        FAIL("MTRACK_GUEST_FAIL remap_code\n", 24);

    static const char shared_alias_start[] = "MTRACK_GUEST_STAGE shared_alias_start\n";
    output(shared_alias_start, sizeof(shared_alias_start) - 1u);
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
    static const char shared_alias_done[] = "MTRACK_GUEST_STAGE shared_alias_done\n";
    output(shared_alias_done, sizeof(shared_alias_done) - 1u);
    (void)linux_call3(11, (isize)alias_a, 4096, 0);
    (void)linux_call3(11, (isize)alias_b, 4096, 0);
    (void)linux_call3(3, fd, 0, 0);

    static const char cross_start[] = "MTRACK_GUEST_STAGE cross_start\n";
    output(cross_start, sizeof(cross_start) - 1u);
    cross_base = base;
    static const char cross_base_ready[] = "MTRACK_GUEST_STAGE cross_base_ready\n";
    output(cross_base_ready, sizeof(cross_base_ready) - 1u);
    static const char cross_action_ready[] = "MTRACK_GUEST_STAGE cross_action_ready\n";
    output(cross_action_ready, sizeof(cross_action_ready) - 1u);
    static const char sigill_start[] = "MTRACK_GUEST_STAGE sigill_start\n";
    output(sigill_start, sizeof(sigill_start) - 1u);
    if (linux_call6(13, 4, (isize)&cross_action, 0, 8, 0, 0) != 0)
        FAIL("MTRACK_GUEST_FAIL cross_signal_ill\n", 30);
    static const char sigill_done[] = "MTRACK_GUEST_STAGE sigill_done\n";
    output(sigill_done, sizeof(sigill_done) - 1u);
    if (linux_call6(13, 11, (isize)&cross_action, 0, 8, 0, 0) != 0)
        FAIL("MTRACK_GUEST_FAIL cross_signal_segv\n", 38);
    static const char sigsegv_done[] = "MTRACK_GUEST_STAGE sigsegv_done\n";
    output(sigsegv_done, sizeof(sigsegv_done) - 1u);
    if (linux_call6(13, 7, (isize)&cross_action, 0, 8, 0, 0) != 0)
        FAIL("MTRACK_GUEST_FAIL cross_signal_setup\n", 30);
    static const char signals_done[] = "MTRACK_GUEST_STAGE signals_done\n";
    output(signals_done, sizeof(signals_done) - 1u);
    static const char cross_store_start[] = "MTRACK_GUEST_STAGE cross_store_start\n";
    output(cross_store_start, sizeof(cross_store_start) - 1u);
    *(volatile unsigned short *)(usize)(base + 4095) = 0x9090u;
    static const char cross_store_done[] = "MTRACK_GUEST_STAGE cross_store_done\n";
    output(cross_store_done, sizeof(cross_store_done) - 1u);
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
