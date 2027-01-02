/* SPDX-License-Identifier: MIT
 * Live ABI 10 Linux MM COW + PROT_READ safety probe for zero-copy mem1 KBT1
 * (kbt1_exec_batch_mem1 via C2 #118 envelope).
 *
 * Subtest 1 (fork() COW):
 *   Parent allocates a 2-page (8192 B) MAP_PRIVATE|MAP_ANONYMOUS framebuffer
 *   (64x32 BGRA), fills with 0x11223344u, forks a child that executes a
 *   KBT1_EXEC_BATCH SOLID_RECT (0x00aabbccu) across all 8192 B.
 *   Asserts: child exit 0, all 2048 child pixels == 0x00aabbccu,
 *            all 2048 parent pixels untouched (0x11223344u).
 *
 * Subtest 2 (PROT_READ 0xA5):
 *   Allocates a 1-page buffer filled with 0xA5, mprotect(..., PROT_READ),
 *   forks a child that submits KBT1_EXEC_BATCH SOLID_RECT (0x55555555u).
 *   Asserts: 0 of 4096 bytes mutated AND child rejected (SIGSEGV or rc != 0).
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "c2_coarse_call.h"

#define FB_W 64u
#define FB_H 32u
#define FB_BYTES (FB_W * FB_H * 4u) /* 8192 B = 2 x 4 KiB pages */
#define SENTINEL_PX 0x11223344u
#define PAINT_PX    0x00aabbccu

static void ro_sigsegv_handler(int sig) {
    (void)sig;
    _exit(42);
}

static int32_t submit_solid_fb(uint32_t *fb, uint32_t w, uint32_t h, uint32_t color_argb) {
    struct kbt1_cmd_v1 cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.op = KBT1_CMD_SOLID_RECT;
    cmd.dst_x = 0;
    cmd.dst_y = 0;
    cmd.width = w;
    cmd.height = h;
    cmd.color_argb = color_argb;

    struct kbt1_batch_req_v1 req;
    memset(&req, 0, sizeof(req));
    req.magic = KBT1_MAGIC;
    req.version = KBT1_VERSION;
    req.cmd_count = 1u;
    req.dst_fmt = KBT1_FMT_BGRA;
    req.cmds_va = (uint64_t)(uintptr_t)&cmd;
    req.dst_dib_va = (uint64_t)(uintptr_t)fb;
    req.dst_width = w;
    req.dst_height = h;
    req.dst_stride = w * 4u;
    req.clip_x0 = 0;
    req.clip_y0 = 0;
    req.clip_x1 = (int32_t)w;
    req.clip_y1 = (int32_t)h;

    return kwfex_coarse_submit(
        KWFEX_COARSE_OP_KBT1_EXEC_BATCH, (uint64_t)(uintptr_t)&req, 0u, 0u);
}

int main(void) {
    /* Subtest 1: fork() COW over 2-page MAP_PRIVATE framebuffer */
    uint32_t *cow_fb = (uint32_t *)mmap(
        NULL, FB_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cow_fb == MAP_FAILED) {
        perror("mmap cow_fb");
        return 2;
    }
    for (size_t i = 0; i < FB_BYTES / 4u; ++i) cow_fb[i] = SENTINEL_PX;

    int minflt_pipe[2];
    if (pipe(minflt_pipe) != 0) {
        perror("pipe");
        return 3;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork cow");
        return 4;
    }
    if (pid == 0) {
        close(minflt_pipe[0]);
        struct rusage r0, r1;
        getrusage(RUSAGE_SELF, &r0);
        int32_t rc = submit_solid_fb(cow_fb, FB_W, FB_H, PAINT_PX);
        getrusage(RUSAGE_SELF, &r1);
        long delta = r1.ru_minflt - r0.ru_minflt;
        if (write(minflt_pipe[1], &delta, sizeof(delta)) != (ssize_t)sizeof(delta)) {
            _exit(22);
        }
        close(minflt_pipe[1]);
        if (rc != 0) {
            fprintf(stderr, "COW child KBT1 failed rc=%d\n", (int)rc);
            _exit(20);
        }
        for (size_t i = 0; i < FB_BYTES / 4u; ++i) {
            if (cow_fb[i] != PAINT_PX) {
                fprintf(stderr, "COW child pixel mismatch @%zu got=0x%08x\n", i, cow_fb[i]);
                _exit(21);
            }
        }
        _exit(0);
    }

    close(minflt_pipe[1]);
    long minflt_delta = -1;
    if (read(minflt_pipe[0], &minflt_delta, sizeof(minflt_delta)) != (ssize_t)sizeof(minflt_delta)) {
        minflt_delta = -1;
    }
    close(minflt_pipe[0]);

    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return 5;
    int cow_child_exit = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
    int parent_untouched = 1;
    for (size_t i = 0; i < FB_BYTES / 4u; ++i) {
        if (cow_fb[i] != SENTINEL_PX) {
            parent_untouched = 0;
            break;
        }
    }

    /* Subtest 2: PROT_READ (0xA5) page safety */
    uint8_t *ro_page = (uint8_t *)mmap(
        NULL, 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro_page == MAP_FAILED) {
        perror("mmap ro_page");
        return 6;
    }
    memset(ro_page, 0xa5, 4096u);
    if (mprotect(ro_page, 4096u, PROT_READ) != 0) {
        perror("mprotect");
        return 7;
    }

    pid_t rpid = fork();
    if (rpid < 0) {
        perror("fork ro");
        return 8;
    }
    if (rpid == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = ro_sigsegv_handler;
        sigaction(SIGSEGV, &sa, NULL);
        int32_t rc = submit_solid_fb((uint32_t *)ro_page, 64u, 16u, 0x55555555u);
        _exit(rc != 0 ? 10 : 0);
    }

    int rstatus = 0;
    if (waitpid(rpid, &rstatus, 0) != rpid) return 9;
    const char *ro_mode = "unexpected_ok";
    int ro_rejected = 0;
    if (WIFSIGNALED(rstatus) && WTERMSIG(rstatus) == SIGSEGV) {
        ro_mode = "sigsegv";
        ro_rejected = 1;
    } else if (WIFEXITED(rstatus) && WEXITSTATUS(rstatus) == 42) {
        ro_mode = "caught_sigsegv";
        ro_rejected = 1;
    } else if (WIFEXITED(rstatus) && WEXITSTATUS(rstatus) == 10) {
        ro_mode = "rc_rejected";
        ro_rejected = 1;
    }

    size_t ro_mutated = 0;
    for (size_t i = 0; i < 4096u; ++i) {
        if (ro_page[i] != 0xa5u) ++ro_mutated;
    }

    int ok = (cow_child_exit == 0) && parent_untouched && ro_rejected && (ro_mutated == 0);
    printf("KBT1_MEM1_COW_PROBE_RESULT {\"ok\":%s,\"cow_child_exit\":%d,\"parent_untouched\":%s,"
           "\"minflt_delta\":%ld,\"ro_mode\":\"%s\",\"ro_rejected\":%s,\"ro_mutated_bytes\":%zu}\n",
           ok ? "true" : "false",
           cow_child_exit,
           parent_untouched ? "true" : "false",
           minflt_delta,
           ro_mode,
           ro_rejected ? "true" : "false",
           ro_mutated);
    fflush(stdout);

    munmap(ro_page, 4096u);
    munmap(cow_fb, FB_BYTES);
    return ok ? 0 : 1;
}
