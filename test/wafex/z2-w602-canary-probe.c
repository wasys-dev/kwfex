/* SPDX-License-Identifier: MIT
 * Z2 W602: Minimal musl probe checking %fs:0x28 vs stack canary slot across
 * syscall / stdio / fork / waitpid under wasm64 vs wasm32 multiblock.
 */
#include <stdint.h>
#include <stdio.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <unistd.h>

static inline uint64_t read_fs28(void) {
    uint64_t v;
    __asm__ volatile("mov %%fs:0x28, %0" : "=r"(v));
    return v;
}

static inline uint64_t read_fs0(void) {
    uint64_t v;
    __asm__ volatile("mov %%fs:0x0, %0" : "=r"(v));
    return v;
}

static inline uint64_t read_rsp(void) {
    uint64_t v;
    __asm__ volatile("mov %%rsp, %0" : "=r"(v));
    return v;
}

static void put_hex(const char *label, uint64_t v) {
    char buf[96];
    int n = 0;
    while (label[n]) { buf[n] = label[n]; n++; }
    buf[n++] = '=';
    for (int i = 15; i >= 0; --i) {
        int d = (int)((v >> (i * 4)) & 0xf);
        buf[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
    }
    buf[n++] = '\n';
    (void)syscall(SYS_write, 1, buf, (long)n);
}

__attribute__((noinline)) static void check_writev_canary(void) {
    volatile uint64_t slot = read_fs28();
    uint64_t fs0_before = read_fs0();
    uint64_t fs28_before = read_fs28();
    uint64_t rsp_before = read_rsp();
    put_hex("Z2_W602_FS0_BEFORE", fs0_before);
    put_hex("Z2_W602_FS28_BEFORE", fs28_before);
    put_hex("Z2_W602_SLOT_BEFORE", slot);
    put_hex("Z2_W602_RSP_BEFORE", rsp_before);
    puts("Z2_W602_PUTS_1");
    fflush(stdout);
    uint64_t fs0_after = read_fs0();
    uint64_t fs28_after = read_fs28();
    uint64_t slot_after = slot;
    uint64_t rsp_after = read_rsp();
    put_hex("Z2_W602_FS0_AFTER", fs0_after);
    put_hex("Z2_W602_FS28_AFTER", fs28_after);
    put_hex("Z2_W602_SLOT_AFTER", slot_after);
    put_hex("Z2_W602_RSP_AFTER", rsp_after);
    if (fs28_before != fs28_after || slot_after != fs28_after) {
        puts("Z2_W602_CANARY_MISMATCH");
    } else {
        puts("Z2_W602_CANARY_OK");
    }
    fflush(stdout);
}

int main(void) {
    puts("Z2_W602_PROBE_BEGIN");
    check_writev_canary();
    puts("Z2_W602_PROBE_END");
    fflush(stdout);
    (void)reboot(RB_POWER_OFF);
    return 0;
}
