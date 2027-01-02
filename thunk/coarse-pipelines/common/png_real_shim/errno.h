/* SPDX-License-Identifier: MIT
 * Minimal freestanding <errno.h> shim for upstream libpng 1.6.44.
 */
#ifndef KWFEX_PNG_SHIM_ERRNO_H_
#define KWFEX_PNG_SHIM_ERRNO_H_
static int kwfex_png_errno_slot = 0;
#define errno kwfex_png_errno_slot
#define ENOMEM 12
#define EINVAL 22
#define ERANGE 34
#endif
