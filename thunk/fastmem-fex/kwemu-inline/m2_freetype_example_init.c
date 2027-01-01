/* SPDX-License-Identifier: MIT */
/* Run the unmodified FreeType tutorial example as a Linux initramfs client. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include "sha256.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/reboot.h>
#include <unistd.h>

extern int ft_example_main(int argc, char **argv);
extern unsigned char image[480][640];

static int run_example(void)
{
	char program[] = "ft_example";
	char font[] = "/DejaVuSans.ttf";
	char text[] = "Wasys!";
	char *argv[] = {program, font, text, NULL};
	int saved = -1, sink = -1, status = -1;
	if (fflush(stdout) == EOF) goto done;
	saved = dup(STDOUT_FILENO);
	sink = open("/dev/null", O_WRONLY);
	if (saved < 0 || sink < 0 || dup2(sink, STDOUT_FILENO) < 0) goto done;
	status = ft_example_main(3, argv);
	if (fflush(stdout) == EOF) status = -1;
	if (dup2(saved, STDOUT_FILENO) < 0) status = -1;
done:
	if (sink >= 0) close(sink);
	if (saved >= 0) close(saved);
	return status;
}

int main(void)
{
	static const char hex[] = "0123456789abcdef";
	uint8_t digest[32];
	char sha[65];
	size_t ink = 0;
	if (run_example() != 0) {
		fprintf(stderr, "KWFEX_FT_EXAMPLE_ERROR stage=example_or_stdout\n");
		return 1;
	}
	for (size_t y = 0; y < 480; ++y)
		for (size_t x = 0; x < 640; ++x) ink += image[y][x] != 0;
	if (ink < 64 || ink >= sizeof(image)) {
		fprintf(stderr, "KWFEX_FT_EXAMPLE_ERROR stage=ink count=%zu\n", ink);
		return 1;
	}
	kwfex_sha256(&image[0][0], sizeof(image), digest);
	for (size_t i = 0; i < sizeof(digest); ++i) {
		sha[2 * i] = hex[digest[i] >> 4];
		sha[2 * i + 1] = hex[digest[i] & 15];
	}
	sha[64] = '\0';
	printf("KWFEX_FT_EXAMPLE {\"sha256\":\"%s\",\"ink\":%zu}\n", sha, ink);
	if (fflush(NULL) == EOF) return 1;
	if (getpid() == 1) {
		sync();
		if (reboot(RB_POWER_OFF) != 0) {
			perror("KWFEX_FT_EXAMPLE_POWER_OFF");
			return 1;
		}
	}
	return 0;
}
