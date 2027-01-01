/* SPDX-License-Identifier: MIT
 * Minimal freestanding <string.h> shim for upstream zlib 1.3.1 (-DZ_SOLO).
 */
#ifndef KWFEX_ZLIB_SHIM_STRING_H_
#define KWFEX_ZLIB_SHIM_STRING_H_
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int   memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
#endif
