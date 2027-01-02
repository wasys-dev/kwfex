/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_HB_SHIM_TIME_H
#define KWFEX_HB_SHIM_TIME_H
#include <stdint.h>
typedef int64_t time_t;
static inline time_t time(time_t *t) { if (t) *t = 0; return 0; }
#endif
