/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_HB_SHIM_ASSERT_H
#define KWFEX_HB_SHIM_ASSERT_H
#ifndef assert
#define assert(expr) ((void)0)
#endif
#ifndef __cplusplus
#ifndef static_assert
#define static_assert _Static_assert
#endif
#endif
#endif
