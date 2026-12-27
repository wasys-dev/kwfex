// SPDX-License-Identifier: MIT
#include <stdio.h>

static int ascending(char a, char b) {
    return a < b;
}

static int (*volatile before)(char, char) = ascending;

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char *s = argv[1];
    for (int i = 1; s[i]; ++i) {
        char current = s[i];
        int j = i;
        while (j && before(current, s[j - 1])) {
            s[j] = s[j - 1];
            --j;
        }
        s[j] = current;
    }
    return puts(s) < 0;
}
