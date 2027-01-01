/* SPDX-License-Identifier: MIT */
/* Keep the application independent of initramfs shutdown conventions. */
#include <stdio.h>
#include <sys/reboot.h>
#include <unistd.h>

extern int file_client_main(void);

int main(void)
{
	int rc = file_client_main();
	if (fflush(NULL)) return 2;
	if (rc || getpid() != 1) return rc;
	sync();
	return reboot(RB_POWER_OFF) ? 3 : 4;
}
