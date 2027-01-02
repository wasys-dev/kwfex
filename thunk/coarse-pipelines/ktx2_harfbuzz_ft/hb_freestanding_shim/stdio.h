/* SPDX-License-Identifier: MIT
 * Minimal freestanding stdio.h shim for upstream HarfBuzz 10.1.0 (zero file I/O). */
#ifndef KWFEX_HB_SHIM_STDIO_H
#define KWFEX_HB_SHIM_STDIO_H

#include <stdarg.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct kwfex_dummy_file FILE;
extern FILE *stderr;
extern FILE *stdout;
extern FILE *stdin;

#define EOF (-1)

int    fprintf(FILE *stream, const char *fmt, ...);
int    vfprintf(FILE *stream, const char *fmt, va_list ap);
int    printf(const char *fmt, ...);
int    snprintf(char *buf, size_t size, const char *fmt, ...);
int    vsnprintf(char *buf, size_t size, const char *fmt, va_list ap);
int    sscanf(const char *str, const char *fmt, ...);
int    fputs(const char *s, FILE *stream);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
int    fflush(FILE *stream);

#ifdef __cplusplus
}
#endif

#endif
