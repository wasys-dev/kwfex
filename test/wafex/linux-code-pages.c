// SPDX-License-Identifier: MIT
// Exercise x86 instruction visibility with Linux-owned mappings.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define REQUIRE(cond) do { if (!(cond)) { \
    fprintf(stderr, "PAGE_CHECK_FAILED line=%d %s errno=%d\n", __LINE__, #cond, errno); \
    exit(1); } } while (0)

enum { page = 4096, rw = PROT_READ | PROT_WRITE, rx = PROT_READ | PROT_EXEC };
typedef int (*function)(void);

static void put(unsigned char *base, unsigned char value) {
    // mov eax, imm32 ; ret. The immediate starts at an unaligned address.
    const unsigned char code[] = {0xb8, value, 0, 0, 0, 0xc3};
    memcpy(base, code, sizeof code);
}
static void expect(unsigned char *base, int value) {
    function volatile run = (function)base;
    for (int i = 0; i < 64; ++i) REQUIRE(run() == value);
}
static int64_t now_ns(void) {
    struct timespec t;
    REQUIRE(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

// Same x86 loop at the same offset in two different pages. No syscalls in
// the loop and no writes after setup. Use both orders across the two runs.
static unsigned char *hot_pages(int reverse) {
    // xor eax,eax; mov ecx,1024; add eax,7; dec ecx; jnz add; ret
    static const unsigned char loop[] = {
        0x31, 0xc0, 0xb9, 0, 4, 0, 0, 0x83, 0xc0, 7, 0xff, 0xc9, 0x75, 0xf9, 0xc3
    };
    unsigned char *both = mmap(NULL, 2 * page, rw, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(both != MAP_FAILED);
    for (int i = 0; i < 2; ++i) {
        memcpy(both + i * page, loop, sizeof loop);
        REQUIRE(mprotect(both + i * page, page, rx | (i ? PROT_WRITE : 0)) == 0);
    }
    for (int i = 0; i < 2; ++i) {
        int index = i ^ reverse;
        unsigned char *entry = both + index * page;
        function volatile run = (function)entry;
        int64_t start = now_ns();
        int result = run();
        int64_t elapsed = now_ns() - start;
        REQUIRE(result == 7168 && elapsed >= 0);
        printf("HOT_%s %p %lld %d\n", index ? "RWX" : "RX", (void *)entry,
               (long long)elapsed, result);
    }
    puts("PAGE_HOT 7168 7168");
    // Keep both addresses reserved until the other fixtures finish.
    return both;
}
int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    REQUIRE(sysconf(_SC_PAGESIZE) == page);
    unsigned char *hot = hot_pages(argc == 2 && !strcmp(argv[1], "reverse"));
    unsigned char *p = mmap(NULL, page, rw | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(p != MAP_FAILED);
    put(p, 11);
    expect(p, 11);
    *(volatile unsigned char *)(p + 1) = 73;
    expect(p, 73);
    puts("PAGE_RWX 11 73");

    int fds[2];
    REQUIRE(pipe(fds) == 0);
    unsigned char value = 42;
    REQUIRE(write(fds[1], &value, 1) == 1);
    REQUIRE(read(fds[0], p + 1, 1) == 1);
    REQUIRE(close(fds[1]) == 0 && close(fds[0]) == 0);
    expect(p, 42);
    puts("PAGE_KERNEL_WRITE 42");

    pid_t child = fork();
    REQUIRE(child >= 0);
    if (!child) {
        expect(p, 42);
        *(volatile unsigned char *)(p + 1) = 99;
        expect(p, 99);
        _exit(17);
    }
    int status;
    REQUIRE(waitpid(child, &status, 0) == child);
    REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 17);
    expect(p, 42);
    puts("PAGE_COW child=99 parent=42");

    REQUIRE(mprotect(p, page, rw) == 0);
    put(p, 55);
    REQUIRE(mprotect(p, page, rx) == 0);
    expect(p, 55);
    REQUIRE(mmap(p, page, rw, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == p);
    put(p, 88);
    REQUIRE(mprotect(p, page, rx) == 0);
    expect(p, 88);
    REQUIRE(munmap(p, page) == 0);
    puts("PAGE_REMAP 55 88");

    char path[] = "/tmp/wafex-page-XXXXXX";
    int fd = mkstemp(path);
    REQUIRE(fd >= 0);
    REQUIRE(unlink(path) == 0 && ftruncate(fd, page) == 0);
    unsigned char *w = mmap(NULL, page, rw, MAP_SHARED, fd, 0);
    unsigned char *x = mmap(NULL, page, rx, MAP_SHARED, fd, 0);
    REQUIRE(w != MAP_FAILED && x != MAP_FAILED && x != w);
    REQUIRE(close(fd) == 0);
    put(w, 13);
    expect(x, 13);
    *(volatile unsigned char *)(w + 1) = 71;
    expect(x, 71);
    REQUIRE(munmap(x, page) == 0 && munmap(w, page) == 0);
    puts("PAGE_ALIAS 13 71");
    REQUIRE(munmap(hot, 2 * page) == 0);
    return 0;
}
