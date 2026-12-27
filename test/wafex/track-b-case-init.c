// SPDX-License-Identifier: MIT
// Tiny static Linux init wrapper for Track B guest stdout parity cases.
#include <stdint.h>

#ifndef TRACK_B_CASE_ID
#error "TRACK_B_CASE_ID must select a guest workload"
#endif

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

static void put(const char *text, long length) {
    (void)syscall6(1, 1, (long)text, length, 0, 0, 0);
}

#if TRACK_B_CASE_ID == 1
#define CASE_NAME "busybox-ash"
#define EXEC_PATH "/bin/busybox"
static char *const guest_argv[] = {
    "busybox", "ash", "-c",
    "i=0; s=0; while [ $i -lt 100 ]; do s=$((s+i)); i=$((i+1)); done; echo sum=$s",
    0
};
#elif TRACK_B_CASE_ID == 2
#define CASE_NAME "busybox-sha256sum"
#define EXEC_PATH "/bin/busybox"
static char *const guest_argv[] = {"busybox", "sha256sum", "/data/hello.txt", 0};
#elif TRACK_B_CASE_ID == 3
#define CASE_NAME "busybox-gzip"
#define EXEC_PATH "/bin/busybox"
static char *const guest_argv[] = {
    "busybox", "ash", "-c",
    "/bin/busybox gzip -c /data/hello.txt | /bin/busybox gzip -dc",
    0
};
#elif TRACK_B_CASE_ID == 4
#define CASE_NAME "busybox-sort"
#define EXEC_PATH "/bin/busybox"
static char *const guest_argv[] = {"busybox", "sort", "/data/list.txt", 0};
#elif TRACK_B_CASE_ID == 5
#define CASE_NAME "busybox-fs-walk"
#define EXEC_PATH "/bin/busybox"
static char *const guest_argv[] = {
    "busybox", "ash", "-c",
    "/bin/busybox find /data/walk | /bin/busybox sort",
    0
};
#elif TRACK_B_CASE_ID == 6
#define CASE_NAME "sigrecover-posix"
#define EXEC_PATH "/sigrecover_posix"
static char *const guest_argv[] = {"sigrecover_posix", 0};
#elif TRACK_B_CASE_ID == 7
#define CASE_NAME "python3-minimal"
#define EXEC_PATH "/bin/python3.12"
static char *const guest_argv[] = {
    "python3.12", "-I", "-S", "-c", "print('PY_MIN_OK', 6*7)", 0
};
#else
#error "unknown TRACK_B_CASE_ID"
#endif

static char *const guest_envp[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", 0};

static void poweroff(void) {
    (void)syscall6(169, 0xfee1deadL, 672274793L, 0x4321fedcL, 0, 0, 0);
    (void)syscall6(231, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

void _start(void) {
    static const char begin[] = "TRACK_B_GUEST_OUTPUT_BEGIN\n";
    static const char end[] = "TRACK_B_GUEST_OUTPUT_END\n";
    static const char child_status[] = "CHILD_STATUS=0000\n";
    static const char pass[] = "CPU_PASS " CASE_NAME "\n";
    static const char fail[] = "CPU_FAIL " CASE_NAME "\n";

    long pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if (pid < 0) {
        put(fail, sizeof(fail) - 1);
        poweroff();
    }
    if (pid == 0) {
        put(begin, sizeof(begin) - 1);
        (void)syscall6(59, (long)EXEC_PATH, (long)guest_argv,
                       (long)guest_envp, 0, 0, 0);
        (void)syscall6(231, 127, 0, 0, 0, 0, 0);
        for (;;) {}
    }

    static int status;
    status = -1;
    if (syscall6(61, pid, (long)&status, 0, 0, 0, 0) != pid || status != 0) {
        put(fail, sizeof(fail) - 1);
        poweroff();
    }
    put(child_status, sizeof(child_status) - 1);
    put(end, sizeof(end) - 1);
    put(pass, sizeof(pass) - 1);
    poweroff();
}
