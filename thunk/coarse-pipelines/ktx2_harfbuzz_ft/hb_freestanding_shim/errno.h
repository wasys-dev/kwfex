/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_HB_SHIM_ERRNO_H
#define KWFEX_HB_SHIM_ERRNO_H
#ifdef __cplusplus
extern "C" {
#endif
extern int kwfex_hb_errno;
#define errno kwfex_hb_errno
#define ENOMEM 12
#define EINVAL 22
#define ERANGE 34
#ifdef __cplusplus
}
#endif
#endif
