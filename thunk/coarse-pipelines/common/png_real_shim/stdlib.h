/* SPDX-License-Identifier: MIT
 * Minimal freestanding <stdlib.h> shim for upstream libpng 1.6.44 + zlib 1.3.1.
 */
#ifndef KWFEX_PNG_SHIM_STDLIB_H_
#define KWFEX_PNG_SHIM_STDLIB_H_
#include <stddef.h>
void *malloc(size_t n);
void *calloc(size_t nmemb, size_t size);
void  free(void *ptr);
void  abort(void);
int   abs(int x);
#endif
