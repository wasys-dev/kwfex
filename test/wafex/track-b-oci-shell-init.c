// SPDX-License-Identifier: MIT
// Mount and launch the pinned OCI image like the browser's image launcher.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

static char config[65536], *envp[256];

static void poweroff(void) {
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    _exit(1);
}

static void fail(const char *where) {
    printf("WASYS_ERROR=%s errno=%d\n", where, errno);
    poweroff();
}

static void mountfs(const char *type, const char *path) {
    if (mount(type, path, type, 0, NULL) != 0) fail(path);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    FILE *f = fopen("/config", "rb");
    if (!f) fail("config open");
    size_t n = fread(config, 1, sizeof(config), f);
    if (ferror(f) || n < 2 || n == sizeof(config) || config[n - 1] != 0)
        fail("config read");
    fclose(f);
    char *cwd = config;
    size_t pos = strlen(cwd) + 1, count = 0;
    while (pos < n) {
        if (count >= 255 || !strchr(config + pos, '=')) fail("config env");
        envp[count++] = config + pos;
        pos += strlen(config + pos) + 1;
    }
    envp[count] = NULL;
    mountfs("devtmpfs", "/dev");
    if (mount("/dev/wda", "/root", "erofs", MS_RDONLY, NULL)) fail("EROFS mount");
    if (chroot("/root") || chdir("/")) fail("chroot");
    mountfs("devtmpfs", "/dev");
    mountfs("proc", "/proc");
    mountfs("sysfs", "/sys");
    mountfs("tmpfs", "/tmp");
    if (chdir(cwd)) fail("working directory");
    puts("WASYS_READY");
    pid_t child = fork();
    if (child < 0) fail("fork");
    if (!child) {
        char *const argv[] = {"/bin/sh", "-l", NULL};
        execve(argv[0], argv, envp);
        perror("execve /bin/sh");
        _exit(127);
    }
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) fail("waitpid");
    }
    int code = WIFSIGNALED(status) ? 128 + WTERMSIG(status) :
        WIFEXITED(status) ? WEXITSTATUS(status) : 255;
    printf("\nWASYS_EXIT=%d\n", code);
    poweroff();
    return 1;
}
