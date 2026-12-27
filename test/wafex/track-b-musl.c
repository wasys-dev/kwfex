/* SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <stdlib.h>

static int compare_ints(const void *left, const void *right) {
    int a = *(const int *)left;
    int b = *(const int *)right;
    return (a > b) - (a < b);
}

static int add_seven(int value) {
    return value + 7;
}

static int (*volatile indirect_call)(int) = add_seven;

int main(void) {
    int values[] = { 9, 2, 7, 1, 8, 3, 6, 4, 5 };
    const size_t count = sizeof(values) / sizeof(values[0]);
    qsort(values, count, sizeof(values[0]), compare_ints);
    int checksum = 0;
    int ordered = 1;
    for (size_t i = 0; i < count; ++i) {
        checksum += values[i];
        if (values[i] != (int)i + 1) ordered = 0;
    }
    int indirect = indirect_call(35);
    unsigned int aux = ~0u;
    unsigned int tsc_low, tsc_high;
    __asm__ volatile("rdtscp" : "=a"(tsc_low), "=d"(tsc_high), "=c"(aux) :: "memory");
    (void)tsc_low;
    (void)tsc_high;
#ifdef KWFEX_EXPECT_TSC_AUX
    if (aux != KWFEX_EXPECT_TSC_AUX) return 1;
#endif
    if (!ordered || checksum != 45 || indirect != 42) return 1;
    printf("TRACK_B_MUSL_PASS checksum=%d indirect=%d\n", checksum, indirect);
    return 0;
}
