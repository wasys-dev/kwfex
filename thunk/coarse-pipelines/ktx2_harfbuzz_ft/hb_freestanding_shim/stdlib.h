/* SPDX-License-Identifier: MIT
 * Minimal freestanding stdlib.h shim for upstream HarfBuzz 10.1.0 (wasm64, zero libc). */
#ifndef KWFEX_HB_SHIM_STDLIB_H
#define KWFEX_HB_SHIM_STDLIB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1

void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);
void  free(void *ptr);
void  abort(void) __attribute__((noreturn));
void  exit(int status) __attribute__((noreturn));
int   abs(int x);
long  labs(long x);
void  qsort(void *base, size_t nmemb, size_t size, int (*cmp)(const void *, const void *));
void *bsearch(const void *key, const void *base, size_t nmemb, size_t size,
              int (*cmp)(const void *, const void *));
long          strtol(const char *nptr, char **endptr, int base);
unsigned long strtoul(const char *nptr, char **endptr, int base);
double        strtod(const char *nptr, char **endptr);
float         strtof(const char *nptr, char **endptr);
int           atoi(const char *nptr);
double        atof(const char *nptr);
char         *getenv(const char *name);

#ifdef __cplusplus
}
#endif

#endif
