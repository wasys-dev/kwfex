/* SPDX-License-Identifier: MIT */
/* Run the unmodified FreeType tutorial executable and verify its stdout. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include "sha256.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/reboot.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

enum { WIDTH = 640, HEIGHT = 480, OUTPUT_BYTES = (WIDTH + 1) * HEIGHT };
static uint8_t output[OUTPUT_BYTES];

static int capture_example(void)
{
	int fd[2], status = 0, failed = 0;
	if (pipe(fd)) return 0;
	pid_t child = fork();
	if (child < 0) {
		close(fd[0]);
		close(fd[1]);
		return 0;
	}
	if (!child) {
		char *const argv[] = {"/example1", "/DejaVuSans.ttf", "Wasys!", NULL};
		char *const envp[] = {NULL};
		close(fd[0]);
		if (fd[1] != STDOUT_FILENO) {
			if (dup2(fd[1], STDOUT_FILENO) < 0) _exit(126);
			close(fd[1]);
		}
		execve(argv[0], argv, envp);
		perror("KWFEX_FT_EXEC_EXECVE");
		_exit(127);
	}
	close(fd[1]);
	size_t used = 0;
	for (;;) {
		uint8_t extra;
		void *dst = used == sizeof(output) ? (void *)&extra : (void *)(output + used);
		size_t capacity = used == sizeof(output) ? 1 : sizeof(output) - used;
		ssize_t n = read(fd[0], dst, capacity);
		if (n < 0 && errno == EINTR) continue;
		if (n < 0 || (n > 0 && used == sizeof(output))) {
			failed = 1;
			kill(child, SIGKILL);
			break;
		}
		if (!n) break;
		used += (size_t)n;
	}
	close(fd[0]);
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	return !failed && used == sizeof(output) && waited == child &&
	       WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(void)
{
	static const char hex[] = "0123456789abcdef";
	uint8_t digest[32];
	char sha[65];
	size_t ink = 0;
	if (!capture_example()) {
		fprintf(stderr, "KWFEX_FT_EXEC_ERROR stage=child_or_output\n");
		return 1;
	}
	for (size_t y = 0; y < HEIGHT; ++y) {
		for (size_t x = 0; x < WIDTH; ++x) {
			uint8_t c = output[y * (WIDTH + 1) + x];
			if (c != ' ' && c != '+' && c != '*') {
				fprintf(stderr, "KWFEX_FT_EXEC_ERROR stage=pixel\n");
				return 1;
			}
			ink += c != ' ';
		}
		if (output[y * (WIDTH + 1) + WIDTH] != '\n') {
			fprintf(stderr, "KWFEX_FT_EXEC_ERROR stage=row\n");
			return 1;
		}
	}
	if (ink < 64 || ink >= WIDTH * HEIGHT) {
		fprintf(stderr, "KWFEX_FT_EXEC_ERROR stage=ink count=%zu\n", ink);
		return 1;
	}
	kwfex_sha256(output, sizeof(output), digest);
	for (size_t i = 0; i < sizeof(digest); ++i) {
		sha[2 * i] = hex[digest[i] >> 4];
		sha[2 * i + 1] = hex[digest[i] & 15];
	}
	sha[64] = '\0';
	printf("KWFEX_FT_EXEC {\"sha256\":\"%s\",\"bytes\":%zu,\"ink\":%zu}\n",
	       sha, sizeof(output), ink);
	if (fflush(NULL) == EOF) return 1;
	if (getpid() == 1) {
		sync();
		if (reboot(RB_POWER_OFF)) {
			perror("KWFEX_FT_EXEC_POWER_OFF");
			return 1;
		}
	}
	return 0;
}
