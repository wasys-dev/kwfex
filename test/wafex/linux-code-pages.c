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
int main(void) {
    setbuf(stdout, NULL);
    REQUIRE(sysconf(_SC_PAGESIZE) == page);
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
    return 0;
}
