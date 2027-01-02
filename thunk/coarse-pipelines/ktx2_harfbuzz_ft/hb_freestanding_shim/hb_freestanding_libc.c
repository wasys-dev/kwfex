/* SPDX-License-Identifier: MIT
 * Freestanding libc + custom allocator hooks + minimal math for upstream
 * HarfBuzz 10.1.0 on wasm64 (zero WASI, zero libc, zero libm, zero env.*).
 *
 * Reuses the single bounded private mem1 freelist heap from ft_freestanding_libc.c
 * (no duplicate memcpy/memmove/memset symbols!).
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include "errno.h"
#include "math.h"
#include "stdio.h"
#include "stdlib.h"
#include "string.h"

/* Provided by common/ft_real_config/ft_freestanding_libc.c */
extern void  *kwfex_ft_priv_alloc(size_t size);
extern void  *kwfex_ft_priv_calloc(size_t nmemb, size_t size);
extern void  *kwfex_ft_priv_realloc(void *ptr, size_t new_size);
extern void   kwfex_ft_priv_free(void *ptr);
extern int    kwfex_ft_memcmp(const void *a, const void *b, size_t n);
extern void  *kwfex_ft_memchr(const void *s, int c, size_t n);
extern size_t kwfex_ft_strlen(const char *s);
extern int    kwfex_ft_strcmp(const char *a, const char *b);
extern int    kwfex_ft_strncmp(const char *a, const char *b, size_t n);
extern char  *kwfex_ft_strcpy(char *dst, const char *src);
extern char  *kwfex_ft_strncpy(char *dst, const char *src, size_t n);
extern char  *kwfex_ft_strcat(char *dst, const char *src);
extern char  *kwfex_ft_strrchr(const char *s, int c);
extern char  *kwfex_ft_strstr(const char *hay, const char *ndl);
extern void   kwfex_ft_qsort(void *base, size_t nmemb, size_t size,
                             int (*cmp)(const void *, const void *));
extern long   kwfex_ft_strtol(const char *nptr, char **endptr, int base);

/* Global errno & dummy stdio handles */
int kwfex_hb_errno = 0;
FILE *stderr = NULL;
FILE *stdout = NULL;
FILE *stdin  = NULL;

/* C++ ABI minimal stubs for -fno-exceptions -fno-rtti freestanding wasm64 */
void *__dso_handle = NULL;
int __cxa_atexit(void (*func)(void *), void *arg, void *dso) {
  (void)func; (void)arg; (void)dso;
  return 0;
}
/* 128-bit integer multiply helper (compiler-rt __multi3) via 32-bit limbs (zero recursion, zero env.*). */
#if defined(__SIZEOF_INT128__)
__attribute__((used)) __int128 __multi3(__int128 a, __int128 b) {
  const uint64_t a_lo = (uint64_t)(unsigned __int128)a;
  const uint64_t a_hi = (uint64_t)((unsigned __int128)a >> 64);
  const uint64_t b_lo = (uint64_t)(unsigned __int128)b;
  const uint64_t b_hi = (uint64_t)((unsigned __int128)b >> 64);
  const uint64_t a0 = a_lo & 0xffffffffULL, a1 = a_lo >> 32;
  const uint64_t b0 = b_lo & 0xffffffffULL, b1 = b_lo >> 32;
  const uint64_t t0 = a0 * b0;
  const uint64_t t1 = a1 * b0 + (t0 >> 32);
  const uint64_t t2 = a0 * b1 + (t1 & 0xffffffffULL);
  const uint64_t lo = (t0 & 0xffffffffULL) | (t2 << 32);
  const uint64_t hi = a1 * b1 + (t1 >> 32) + (t2 >> 32) + a_hi * b_lo + a_lo * b_hi;
  return (__int128)(((unsigned __int128)hi << 64) | (unsigned __int128)lo);
}
#endif
/* HarfBuzz 10.1.0 HB_TINY omits hb_blob_create_from_file_or_fail definition. */
__attribute__((weak)) void *hb_blob_create_from_file_or_fail(const char *filename) {
  (void)filename;
  return NULL;
}

/* HarfBuzz compile-time custom allocator hooks (-DHB_CUSTOM_MALLOC) */
void *hb_malloc_impl(size_t size) { return kwfex_ft_priv_alloc(size); }
void *hb_calloc_impl(size_t nmemb, size_t size) { return kwfex_ft_priv_calloc(nmemb, size); }
void *hb_realloc_impl(void *ptr, size_t size) { return kwfex_ft_priv_realloc(ptr, size); }
void  hb_free_impl(void *ptr) { kwfex_ft_priv_free(ptr); }

/* Standard C allocator names */
void *malloc(size_t size) { return kwfex_ft_priv_alloc(size); }
void *calloc(size_t nmemb, size_t size) { return kwfex_ft_priv_calloc(nmemb, size); }
void *realloc(void *ptr, size_t size) { return kwfex_ft_priv_realloc(ptr, size); }
void  free(void *ptr) { kwfex_ft_priv_free(ptr); }

void abort(void) { __builtin_trap(); }
void exit(int status) { (void)status; __builtin_trap(); }
int  abs(int x) { return x < 0 ? -x : x; }
long labs(long x) { return x < 0 ? -x : x; }
char *getenv(const char *name) { (void)name; return NULL; }

/* String & memory helpers delegating to ft_freestanding_libc.c */
int    memcmp(const void *a, const void *b, size_t n) { return kwfex_ft_memcmp(a, b, n); }
void  *memchr(const void *s, int c, size_t n) { return kwfex_ft_memchr(s, c, n); }
size_t strlen(const char *s) { return kwfex_ft_strlen(s); }
int    strcmp(const char *a, const char *b) { return kwfex_ft_strcmp(a, b); }
int    strncmp(const char *a, const char *b, size_t n) { return kwfex_ft_strncmp(a, b, n); }
char  *strcpy(char *dst, const char *src) { return kwfex_ft_strcpy(dst, src); }
char  *strncpy(char *dst, const char *src, size_t n) { return kwfex_ft_strncpy(dst, src, n); }
char  *strcat(char *dst, const char *src) { return kwfex_ft_strcat(dst, src); }
char  *strrchr(const char *s, int c) { return kwfex_ft_strrchr(s, c); }
char  *strstr(const char *hay, const char *ndl) { return kwfex_ft_strstr(hay, ndl); }
void   qsort(void *base, size_t nmemb, size_t size, int (*cmp)(const void *, const void *)) {
  kwfex_ft_qsort(base, nmemb, size, cmp);
}
long strtol(const char *nptr, char **endptr, int base) {
  return kwfex_ft_strtol(nptr, endptr, base);
}

size_t strnlen(const char *s, size_t maxlen) {
  size_t n = 0;
  while (s && n < maxlen && s[n] != '\0') ++n;
  return n;
}

char *strncat(char *dst, const char *src, size_t n) {
  char *d = dst + strlen(dst);
  size_t i = 0;
  while (i < n && src[i] != '\0') { d[i] = src[i]; ++i; }
  d[i] = '\0';
  return dst;
}

char *strchr(const char *s, int c) {
  const char ch = (char)c;
  for (;;) {
    if (*s == ch) return (char *)s;
    if (*s == '\0') return NULL;
    ++s;
  }
}

void *bsearch(const void *key, const void *base, size_t nmemb, size_t size,
              int (*cmp)(const void *, const void *)) {
  const uint8_t *arr = (const uint8_t *)base;
  size_t lo = 0, hi = nmemb;
  while (lo < hi) {
    const size_t mid = lo + (hi - lo) / 2;
    const void *elem = arr + mid * size;
    const int c = cmp(key, elem);
    if (c < 0) hi = mid;
    else if (c > 0) lo = mid + 1;
    else return (void *)elem;
  }
  return NULL;
}

unsigned long strtoul(const char *nptr, char **endptr, int base) {
  const char *s = nptr;
  while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') ++s;
  if (*s == '+') ++s;
  if (base == 0) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    else if (s[0] == '0') { base = 8; ++s; }
    else { base = 10; }
  } else if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    s += 2;
  }
  unsigned long acc = 0;
  while (*s) {
    int d;
    if (*s >= '0' && *s <= '9') d = *s - '0';
    else if (*s >= 'a' && *s <= 'f') d = 10 + (*s - 'a');
    else if (*s >= 'A' && *s <= 'F') d = 10 + (*s - 'A');
    else break;
    if (d >= base) break;
    acc = acc * (unsigned long)base + (unsigned long)d;
    ++s;
  }
  if (endptr) *endptr = (char *)s;
  return acc;
}

int atoi(const char *nptr) { return (int)strtol(nptr, NULL, 10); }

double strtod(const char *nptr, char **endptr) {
  const char *s = nptr;
  while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') ++s;
  double sign = 1.0;
  if (*s == '-') { sign = -1.0; ++s; }
  else if (*s == '+') { ++s; }
  double val = 0.0;
  while (*s >= '0' && *s <= '9') { val = val * 10.0 + (double)(*s - '0'); ++s; }
  if (*s == '.') {
    ++s;
    double frac = 0.1;
    while (*s >= '0' && *s <= '9') { val += (double)(*s - '0') * frac; frac *= 0.1; ++s; }
  }
  if (*s == 'e' || *s == 'E') {
    ++s;
    int esign = 1, exp = 0;
    if (*s == '-') { esign = -1; ++s; }
    else if (*s == '+') { ++s; }
    while (*s >= '0' && *s <= '9') { exp = exp * 10 + (*s - '0'); ++s; }
    double p = 1.0;
    for (int i = 0; i < exp && i < 308; ++i) p *= 10.0;
    val = esign > 0 ? val * p : val / p;
  }
  if (endptr) *endptr = (char *)s;
  return sign * val;
}

float  strtof(const char *nptr, char **endptr) { return (float)strtod(nptr, endptr); }
double atof(const char *nptr) { return strtod(nptr, NULL); }

/* Minimal stdio stubs (no filesystem, no console output in wasm64). */
int    fprintf(FILE *stream, const char *fmt, ...) { (void)stream; (void)fmt; return 0; }
int    vfprintf(FILE *stream, const char *fmt, va_list ap) { (void)stream; (void)fmt; (void)ap; return 0; }
int    printf(const char *fmt, ...) { (void)fmt; return 0; }
int    sscanf(const char *str, const char *fmt, ...) { (void)str; (void)fmt; return 0; }
int    fputs(const char *s, FILE *stream) { (void)s; (void)stream; return 0; }
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
  (void)ptr; (void)size; (void)stream; return nmemb;
}
int    fflush(FILE *stream) { (void)stream; return 0; }

int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap) {
  (void)ap;
  if (!buf || size == 0) return 0;
  size_t i = 0;
  while (fmt && fmt[i] && i + 1 < size) { buf[i] = fmt[i]; ++i; }
  buf[i] = '\0';
  return (int)i;
}

int snprintf(char *buf, size_t size, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  const int r = vsnprintf(buf, size, fmt, ap);
  va_end(ap);
  return r;
}

/* Minimal freestanding math (native wasm64 f32/f64 ops via Clang builtins). */
double fabs(double x) { return __builtin_fabs(x); }
float  fabsf(float x) { return __builtin_fabsf(x); }
double floor(double x) { return __builtin_floor(x); }
float  floorf(float x) { return __builtin_floorf(x); }
double ceil(double x) { return __builtin_ceil(x); }
float  ceilf(float x) { return __builtin_ceilf(x); }
double trunc(double x) { return __builtin_trunc(x); }
float  truncf(float x) { return __builtin_truncf(x); }
double rint(double x) { return __builtin_rint(x); }
float  rintf(float x) { return __builtin_rintf(x); }
double nearbyint(double x) { return __builtin_rint(x); }
float  nearbyintf(float x) { return __builtin_rintf(x); }
double round(double x) { return x >= 0.0 ? floor(x + 0.5) : ceil(x - 0.5); }
float  roundf(float x) { return x >= 0.0f ? floorf(x + 0.5f) : ceilf(x - 0.5f); }
long   lrint(double x) { return (long)rint(x); }
long   lrintf(float x) { return (long)rintf(x); }
long   lround(double x) { return (long)round(x); }
long   lroundf(float x) { return (long)roundf(x); }
double sqrt(double x) { return __builtin_sqrt(x); }
float  sqrtf(float x) { return __builtin_sqrtf(x); }
double copysign(double x, double y) { return __builtin_copysign(x, y); }
float  copysignf(float x, float y) { return __builtin_copysignf(x, y); }
double fmin(double x, double y) { return __builtin_fmin(x, y); }
double fmax(double x, double y) { return __builtin_fmax(x, y); }
float  fminf(float x, float y) { return __builtin_fminf(x, y); }
float  fmaxf(float x, float y) { return __builtin_fmaxf(x, y); }

double fmod(double x, double y) {
  if (y == 0.0 || isnan(x) || isnan(y) || isinf(x)) return (double)NAN;
  return x - trunc(x / y) * y;
}
float fmodf(float x, float y) { return (float)fmod((double)x, (double)y); }

double scalbn(double x, int n) {
  double s = 1.0;
  if (n > 0) {
    while (n > 0) { s *= 2.0; --n; }
    return x * s;
  }
  while (n < 0) { s *= 0.5; ++n; }
  return x * s;
}
float  scalbnf(float x, int n) { return (float)scalbn((double)x, n); }
double ldexp(double x, int exp) { return scalbn(x, exp); }
float  ldexpf(float x, int exp) { return scalbnf(x, exp); }

double frexp(double x, int *exp) {
  if (x == 0.0 || !isfinite(x)) { if (exp) *exp = 0; return x; }
  double ax = fabs(x);
  int e = 0;
  while (ax >= 1.0) { ax *= 0.5; ++e; }
  while (ax < 0.5)  { ax *= 2.0; --e; }
  if (exp) *exp = e;
  return copysign(ax, x);
}
float frexpf(float x, int *exp) { return (float)frexp((double)x, exp); }

double hypot(double x, double y) { return sqrt(x * x + y * y); }
float  hypotf(float x, float y) { return sqrtf(x * x + y * y); }

/* Lightweight polynomial approximations (unused in integer OpenType shaping). */
static double reduce_pi(double x) {
  const double two_pi = 2.0 * M_PI;
  double k = round(x / two_pi);
  return x - k * two_pi;
}
double sin(double x) {
  x = reduce_pi(x);
  double x2 = x * x, term = x, sum = x;
  for (int i = 1; i <= 7; ++i) {
    term *= -x2 / (double)((2 * i) * (2 * i + 1));
    sum += term;
  }
  return sum;
}
float  sinf(float x) { return (float)sin((double)x); }
double cos(double x) { return sin(x + M_PI_2); }
float  cosf(float x) { return (float)cos((double)x); }
double tan(double x) { return sin(x) / cos(x); }
float  tanf(float x) { return (float)tan((double)x); }

double atan(double x) {
  int neg = 0, inv = 0;
  if (x < 0.0) { neg = 1; x = -x; }
  if (x > 1.0) { inv = 1; x = 1.0 / x; }
  double x2 = x * x, term = x, sum = x;
  for (int i = 1; i <= 11; ++i) {
    term *= -x2;
    sum += term / (double)(2 * i + 1);
  }
  if (inv) sum = M_PI_2 - sum;
  return neg ? -sum : sum;
}
float  atanf(float x) { return (float)atan((double)x); }
double atan2(double y, double x) {
  if (x > 0.0) return atan(y / x);
  if (x < 0.0 && y >= 0.0) return atan(y / x) + M_PI;
  if (x < 0.0 && y < 0.0) return atan(y / x) - M_PI;
  if (y > 0.0) return M_PI_2;
  if (y < 0.0) return -M_PI_2;
  return 0.0;
}
float  atan2f(float y, float x) { return (float)atan2((double)y, (double)x); }
double asin(double x) { return atan2(x, sqrt(fmax(0.0, 1.0 - x * x))); }
float  asinf(float x) { return (float)asin((double)x); }
double acos(double x) { return M_PI_2 - asin(x); }
float  acosf(float x) { return (float)acos((double)x); }

double exp(double x) {
  if (x > 709.0) return HUGE_VAL;
  if (x < -709.0) return 0.0;
  int n = 0;
  while (x > 1.0) { x *= 0.5; ++n; }
  double term = 1.0, sum = 1.0;
  for (int i = 1; i <= 16; ++i) {
    term *= x / (double)i;
    sum += term;
  }
  while (n-- > 0) sum *= sum;
  return sum;
}
float expf(float x) { return (float)exp((double)x); }

double log(double x) {
  if (x <= 0.0) return x == 0.0 ? -HUGE_VAL : (double)NAN;
  int e = 0;
  double m = frexp(x, &e);
  /* m in [0.5, 1.0), center around 1.0 via (m-1)/(m+1) */
  double t = (m - 1.0) / (m + 1.0), t2 = t * t, term = t, sum = t;
  for (int i = 1; i <= 12; ++i) { term *= t2; sum += term / (double)(2 * i + 1); }
  return 2.0 * sum + (double)e * 0.69314718055994530942;
}
float  logf(float x) { return (float)log((double)x); }
double log2(double x) { return log(x) / 0.69314718055994530942; }
float  log2f(float x) { return (float)log2((double)x); }

double pow(double x, double y) {
  if (y == 0.0) return 1.0;
  if (x == 0.0) return y > 0.0 ? 0.0 : HUGE_VAL;
  if (x < 0.0) {
    double iy = trunc(y);
    if (iy != y) return (double)NAN;
    double r = exp(y * log(-x));
    return (((long)iy) & 1L) ? -r : r;
  }
  return exp(y * log(x));
}
float powf(float x, float y) { return (float)pow((double)x, (double)y); }
