/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_HB_SHIM_LOCALE_H
#define KWFEX_HB_SHIM_LOCALE_H
#define LC_ALL 0
#define LC_NUMERIC 1
struct lconv { const char *decimal_point; };
static inline struct lconv *localeconv(void) {
  static struct lconv l = { "." };
  return &l;
}
static inline char *setlocale(int category, const char *locale) {
  (void)category; (void)locale;
  return (char *)"C";
}
#endif
