/* SPDX-License-Identifier: MIT */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_cmd(const char *label, const char *const argv[], char *const envp[]) {
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        execve(argv[0], (char *const *)argv, envp);
        perror("execve");
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) {
        printf("CMD_EXIT %s code=%d\n", label, WEXITSTATUS(status));
        fflush(stdout);
        return WEXITSTATUS(status) == 0 ? 0 : -1;
    }
    if (WIFSIGNALED(status)) {
        printf("CMD_SIG %s sig=%d\n", label, WTERMSIG(status));
        fflush(stdout);
    }
    return -1;
}

int main(void) {
    mkdir("/dev", 0755);
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/tmp", 01777);
    (void)mount("proc", "/proc", "proc", 0, 0);
    (void)mount("sysfs", "/sys", "sysfs", 0, 0);
    (void)mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3));
    (void)mknod("/dev/zero", S_IFCHR | 0666, makedev(1, 5));
    (void)mknod("/dev/random", S_IFCHR | 0666, makedev(1, 8));
    (void)mknod("/dev/urandom", S_IFCHR | 0666, makedev(1, 9));
    char *const envp[] = {
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "HOME=/tmp",
        "TMPDIR=/tmp",
        "PYTHONUNBUFFERED=1",
        (char *)0
    };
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
    int ok = 1;
    if (run_cmd("py_full", py_full, envp) != 0) ok = 0;
    if (run_cmd("py_s1", py_nosite, envp) != 0) ok = 0;
    if (run_cmd("py_s2", py_nosite, envp) != 0) ok = 0;
    puts("TRACK_B_GUEST_OUTPUT_END");
    puts(ok ? "TRACK_B_PY_PASS" : "TRACK_B_PY_FAIL");
    fflush(stdout);
    sync();
    if (reboot(RB_POWER_OFF) != 0) {
        perror("reboot");
        return 1;
    }
    return ok ? 0 : 1;
}
