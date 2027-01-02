/* SPDX-License-Identifier: MIT
 * Freestanding ftstdlib.h for upstream FreeType 2.13.3 (wasm32/wasm64, zero libc).
 */
#ifndef KWFEX_FTSTDLIB_FREESTANDING_H_
#define KWFEX_FTSTDLIB_FREESTANDING_H_

#include <stddef.h>
#include <stdint.h>
#include <limits.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ft_ptrdiff_t ptrdiff_t

/* Numeric limits */
#define FT_CHAR_BIT    CHAR_BIT
#define FT_USHORT_MAX  USHRT_MAX
#define FT_INT_MAX     INT_MAX
#define FT_INT_MIN     INT_MIN
#define FT_UINT_MAX    UINT_MAX
#define FT_LONG_MIN    LONG_MIN
#define FT_LONG_MAX    LONG_MAX
#define FT_ULONG_MAX   ULONG_MAX
#ifdef LLONG_MAX
#define FT_LLONG_MAX   LLONG_MAX
#define FT_LLONG_MIN   LLONG_MIN
#define FT_ULLONG_MAX  ULLONG_MAX
#endif

/* Freestanding allocator hooks (implemented in ft_freestanding_libc.c) */
void *kwfex_ft_priv_alloc(size_t size);
void *kwfex_ft_priv_calloc(size_t nmemb, size_t size);
void *kwfex_ft_priv_realloc(void *ptr, size_t new_size);
void  kwfex_ft_priv_free(void *ptr);

/* Freestanding memory/string/util routines */
void  *kwfex_ft_memcpy(void *dst, const void *src, size_t n);
void  *kwfex_ft_memmove(void *dst, const void *src, size_t n);
void  *kwfex_ft_memset(void *dst, int c, size_t n);
int    kwfex_ft_memcmp(const void *a, const void *b, size_t n);
void  *kwfex_ft_memchr(const void *s, int c, size_t n);
size_t kwfex_ft_strlen(const char *s);
int    kwfex_ft_strcmp(const char *a, const char *b);
int    kwfex_ft_strncmp(const char *a, const char *b, size_t n);
char  *kwfex_ft_strcpy(char *dst, const char *src);
char  *kwfex_ft_strncpy(char *dst, const char *src, size_t n);
char  *kwfex_ft_strcat(char *dst, const char *src);
char  *kwfex_ft_strrchr(const char *s, int c);
char  *kwfex_ft_strstr(const char *hay, const char *ndl);
void   kwfex_ft_qsort(void *base, size_t nmemb, size_t size,
                      int (*cmp)(const void *, const void *));
long   kwfex_ft_strtol(const char *nptr, char **endptr, int base);

#define ft_memchr   kwfex_ft_memchr
#define ft_memcmp   kwfex_ft_memcmp
#define ft_memcpy   kwfex_ft_memcpy
#define ft_memmove  kwfex_ft_memmove
#define ft_memset   kwfex_ft_memset

#define ft_strcat   kwfex_ft_strcat
#define ft_strcmp   kwfex_ft_strcmp
#define ft_strcpy   kwfex_ft_strcpy
#define ft_strlen   kwfex_ft_strlen
#define ft_strncmp  kwfex_ft_strncmp
#define ft_strncpy  kwfex_ft_strncpy
#define ft_strrchr  kwfex_ft_strrchr
#define ft_strstr   kwfex_ft_strstr

#define ft_isalnum(c)  (((c) >= '0' && (c) <= '9') || ((c) >= 'a' && (c) <= 'z') || ((c) >= 'A' && (c) <= 'Z'))
#define ft_isdigit(c)  ((c) >= '0' && (c) <= '9')
#define ft_isxdigit(c) (ft_isdigit(c) || ((c) >= 'a' && (c) <= 'f') || ((c) >= 'A' && (c) <= 'F'))
#define ft_islower(c)  ((c) >= 'a' && (c) <= 'z')
#define ft_isupper(c)  ((c) >= 'A' && (c) <= 'Z')
#define ft_tolower(c)  (ft_isupper(c) ? ((c) + 32) : (c))
#define ft_toupper(c)  (ft_islower(c) ? ((c) - 32) : (c))

#define ft_smalloc(sz)   kwfex_ft_priv_alloc((size_t)(sz))
#define ft_scalloc(n, s) kwfex_ft_priv_calloc((size_t)(n), (size_t)(s))
#define ft_srealloc(b, o, n) ((void)(o), kwfex_ft_priv_realloc((b), (size_t)(n)))
#define ft_sfree(b)      kwfex_ft_priv_free((b))

#define ft_qsort    kwfex_ft_qsort
#define ft_strtol   kwfex_ft_strtol
#define ft_atol(s)  kwfex_ft_strtol((s), (char **)0, 10)
#define ft_getenv(s) ((const char *)0)

/* File I/O stubs (we load solely via FT_New_Memory_Face) */
#define FT_FILE      void
#define ft_fclose(f) ((void)(f), 0)
#define ft_fopen(p, m) ((void)(p), (void)(m), (void *)0)
#define ft_fread(p, s, n, f) ((void)(p), (void)(s), (void)(n), (void)(f), (size_t)0)
#define ft_fseek(f, o, w) ((void)(f), (void)(o), (void)(w), -1)
#define ft_ftell(f) ((void)(f), -1L)
#define ft_SEEK_SET 0
#define ft_SEEK_CUR 1
#define ft_SEEK_END 2

/* setjmp/longjmp stubs (unused by sfnt + truetype + ftbase) */
typedef int kwfex_ft_jmp_buf[1];
#define ft_jmp_buf      kwfex_ft_jmp_buf
#define ft_setjmp(env)  ((void)(env), 0)
#define ft_longjmp(env, val) do { (void)(env); (void)(val); __builtin_trap(); } while (0)

#define ft_sprintf  kwfex_ft_sprintf_stub
#define ft_snprintf kwfex_ft_snprintf_stub
static inline int kwfex_ft_sprintf_stub(char *buf, const char *fmt, ...) {
  (void)fmt;
  if (buf) buf[0] = '\0';
  return 0;
}
static inline int kwfex_ft_snprintf_stub(char *buf, size_t n, const char *fmt, ...) {
  (void)fmt;
  if (buf && n > 0u) buf[0] = '\0';
  return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_FTSTDLIB_FREESTANDING_H_ */
