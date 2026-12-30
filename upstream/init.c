// SPDX-License-Identifier: MIT
// Keep PID 1 alive while the upstream mixed-ISA test execs its peers.
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
  if (getpid() != 1 || mount("proc", "/proc", "proc", 0, NULL) != 0)
    return 1;
  pid_t pid = fork();
  if (pid == 0) {
    execl("/usr/bin/mixed-x86_64", "mixed-x86_64", "2", (char *)NULL);
    _exit(127);
  }
  int status;
  if (pid < 0 || waitpid(pid, &status, 0) != pid ||
      !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    return 2;
  puts("kwfex: mixed child reaped");
  fflush(stdout);
  reboot(RB_POWER_OFF);
  return 3;
}
