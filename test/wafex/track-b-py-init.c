/* SPDX-License-Identifier: MIT */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/reboot.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_cmd(const char *const argv[]) {
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        execv(argv[0], (char *const *)argv);
        perror("execv");
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

int main(void) {
    puts("TRACK_B_PY_INIT_BEGIN");
    puts("TRACK_B_GUEST_OUTPUT_BEGIN");
    fflush(stdout);
    const char *py_bin = access("/usr/local/bin/python3", X_OK) == 0
        ? "/usr/local/bin/python3"
        : "/usr/bin/python3";
    const char *const py_full[] = {
        py_bin, "-c",
        "print('PY_FULL=' + str(sum(i*i for i in range(1000))))",
        (const char *)0
    };
    const char *const py_nosite[] = {
        py_bin, "-S", "-c",
        "print('PY_S=' + str(sum(i*i for i in range(1000))))",
        (const char *)0
    };
    if (run_cmd(py_full) != 0) {
        puts("TRACK_B_PY_FULL_FAIL");
        fflush(stdout);
        return 1;
    }
    if (run_cmd(py_nosite) != 0) {
        puts("TRACK_B_PY_S1_FAIL");
        fflush(stdout);
        return 1;
    }
    if (run_cmd(py_nosite) != 0) {
        puts("TRACK_B_PY_S2_FAIL");
        fflush(stdout);
        return 1;
    }
    puts("TRACK_B_GUEST_OUTPUT_END");
    puts("TRACK_B_PY_PASS");
    fflush(stdout);
    sync();
    if (reboot(RB_POWER_OFF) != 0) {
        perror("reboot");
        return 1;
    }
    return 0;
}
