/* SPDX-License-Identifier: MIT */
#include <unistd.h>

int main(void) {
    static const char message[] = "TRACK_B_A64_PASS\n";
    return write(STDOUT_FILENO, message, sizeof(message) - 1) ==
                   (ssize_t)(sizeof(message) - 1)
               ? 0
               : 1;
}
