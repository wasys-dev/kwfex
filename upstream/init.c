// SPDX-License-Identifier: MIT
// Keep PID 1 alive while the upstream mixed-ISA test execs its peers.
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

static int run(char *const args[]) {
  pid_t pid = fork();
  if (pid == 0) {
    execv(args[0], args);
    _exit(127);
  }
  int status;
  if (pid < 0 || waitpid(pid, &status, 0) != pid ||
      !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    return -1;
  return 0;
}

int main(void) {
  if (getpid() != 1 || mount("proc", "/proc", "proc", 0, NULL) != 0)
    return 1;
  if (run((char *const[]){"/usr/bin/flagmtest", NULL}))
    return 2;
  puts("kwfex: flagm child reaped");
  fflush(stdout);
  if (run((char *const[]){"/usr/bin/mixed-x86_64", "2", NULL}))
    return 3;
  puts("kwfex: mixed child reaped");
  fflush(stdout);
  reboot(RB_POWER_OFF);
  return 4;
}
