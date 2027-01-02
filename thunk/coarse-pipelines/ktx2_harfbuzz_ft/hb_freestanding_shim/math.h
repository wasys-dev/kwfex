/* SPDX-License-Identifier: MIT
 * Minimal freestanding math.h shim for upstream HarfBuzz 10.1.0 (wasm64, zero libm). */
#ifndef KWFEX_HB_SHIM_MATH_H
#define KWFEX_HB_SHIM_MATH_H

#ifdef __cplusplus
extern "C" {
#endif

#define M_PI       3.14159265358979323846
#define M_PI_2     1.57079632679489661923
#define M_E        2.71828182845904523536
#define INFINITY   __builtin_inff()
#define NAN        __builtin_nanf("")
#define HUGE_VAL   __builtin_huge_val()
#define HUGE_VALF  __builtin_huge_valf()

#define isnan(x)    __builtin_isnan(x)
#define isinf(x)    __builtin_isinf(x)
#define isfinite(x) __builtin_isfinite(x)
#define signbit(x)  __builtin_signbit(x)

double fabs(double x);
float  fabsf(float x);
double floor(double x);
float  floorf(float x);
double ceil(double x);
float  ceilf(float x);
double trunc(double x);
float  truncf(float x);
double round(double x);
float  roundf(float x);
double rint(double x);
float  rintf(float x);
double nearbyint(double x);
float  nearbyintf(float x);
long   lrint(double x);
long   lrintf(float x);
long   lround(double x);
long   lroundf(float x);
double sqrt(double x);
float  sqrtf(float x);
double fmod(double x, double y);
float  fmodf(float x, float y);
double copysign(double x, double y);
float  copysignf(float x, float y);
double fmin(double x, double y);
double fmax(double x, double y);
float  fminf(float x, float y);
float  fmaxf(float x, float y);
double ldexp(double x, int exp);
float  ldexpf(float x, int exp);
double frexp(double x, int *exp);
float  frexpf(float x, int *exp);
double scalbn(double x, int n);
float  scalbnf(float x, int n);
double sin(double x);
float  sinf(float x);
double cos(double x);
float  cosf(float x);
double tan(double x);
float  tanf(float x);
double atan2(double y, double x);
float  atan2f(float y, float x);
double atan(double x);
float  atanf(float x);
double acos(double x);
float  acosf(float x);
double asin(double x);
float  asinf(float x);
double exp(double x);
float  expf(float x);
double log(double x);
float  logf(float x);
double log2(double x);
float  log2f(float x);
double pow(double x, double y);
float  powf(float x, float y);
double hypot(double x, double y);
float  hypotf(float x, float y);

#ifdef __cplusplus
}
#endif

#endif
