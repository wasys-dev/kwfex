// SPDX-License-Identifier: MIT
// Concrete blocker reproducer for #66/#73 zstream.c SLOTS=4 (no process-exit reaping)
// and unsupported windowBits (-12). Runs inside #73 UP64 kernel.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

static int cpuid_cmd_raw(uint64_t token, unsigned cmd) {
    register uint64_t arg __asm__("r8") = cmd;
    uint64_t a = 0x40004b57, b = token, c = 0x5a533031, d = 0;
    const void *input = NULL;
    void *out = NULL;
    __asm__ volatile("cpuid" : "+a"(a), "+b"(b), "+c"(c), "+d"(d)
                     : "S"(input), "D"(out), "r"(arg) : "memory");
    if (a != 0x5a533031) return -999;
    return (int32_t)b;
}

static int cpuid_open_raw(uint64_t token, int bits) {
    unsigned cmd = 2u | ((unsigned)(uint8_t)bits << 8); // OPEN_I = 2
    return cpuid_cmd_raw(token, cmd);
}

int main(void) {
    // 1. Verify non-standard windowBits (-12) is rejected by zstream.c (Z_STREAM_ERROR = -2).
    int rc_wb12 = cpuid_open_raw(0x11001, -12);
    // 2. Spawn 4 child processes that OPEN_I(bits=15) and _exit(0) WITHOUT END_I!
    int child_rcs[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; ++i) {
        pid_t pid = fork();
        if (pid == 0) {
            int rc = cpuid_open_raw(0x20001u + (uint64_t)i, 15);
            _exit(rc == Z_OK ? 0 : (rc < 0 ? -rc : 99));
        }
        int st = 0;
        waitpid(pid, &st, 0);
        child_rcs[i] = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    }
    // 3. After all 4 children have EXITED, attempt to open a 5th stream in the parent.
    int rc_5th = cpuid_open_raw(0x30001, 15);
    printf("Z2_ORPHAN_REPRO={\"wb_m12_rc\":%d,\"child_open_rcs\":[%d,%d,%d,%d],\"fifth_after_exit_rc\":%d,\"z_mem_error\":%d,\"z_stream_error\":%d,\"slot_leak_reproduced\":%s}\n",
           rc_wb12,
           child_rcs[0], child_rcs[1], child_rcs[2], child_rcs[3],
           rc_5th, Z_MEM_ERROR, Z_STREAM_ERROR,
           (rc_5th == Z_MEM_ERROR) ? "true" : "false");
    fflush(stdout);
    return 0;
}
