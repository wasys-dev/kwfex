// SPDX-License-Identifier: MIT
#include <errno.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    (void)mkdir("/proc", 0555);
    if (mount("proc", "/proc", "proc", 0, 0) != 0 && errno != EBUSY) {
        perror("mount /proc");
        return 10;
    }

    puts("TRACK_B_DUAL_BEGIN");
    puts("TRACK_B_GUEST_OUTPUT_BEGIN");
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) return 11;
    if (child == 0) {
        char *const argv[] = {"/mm_dual_va_pfn_smc", 0};
        char *const envp[] = {"PATH=/", 0};
        execve(argv[0], argv, envp);
        _exit(127);
    }

    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return 12;
    }
    puts("TRACK_B_GUEST_OUTPUT_END");
    fflush(stdout);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 13;
    sync();
    if (reboot(RB_POWER_OFF) != 0) return 14;
    return 0;
}
