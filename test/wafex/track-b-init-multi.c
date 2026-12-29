/* SPDX-License-Identifier: MIT */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/reboot.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_guest(const char *path) {
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        execl(path, path, (char *)0);
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

int main(void) {
    puts("TRACK_B_INIT_BEGIN");
    for (int i = 0; i < 4; ++i) {
        if (run_guest("/minimal") != 0) {
            puts("TRACK_B_MINIMAL_FAIL");
            fflush(stdout);
            return 1;
        }
        if (run_guest("/musl-probe") != 0) {
            puts("TRACK_B_MUSL_FAIL");
            fflush(stdout);
            return 1;
        }
    }
    puts("TRACK_B_MULTI_PASS");
    if (run_guest("/a64-smoke") != 0) {
        puts("TRACK_B_A64_FAIL");
        fflush(stdout);
        return 1;
    }
    puts("TRACK_B_ELFS_PASS");
    fflush(stdout);
    sync();
    if (reboot(RB_POWER_OFF) != 0) {
        perror("reboot");
        return 1;
    }
    return 0;
}
