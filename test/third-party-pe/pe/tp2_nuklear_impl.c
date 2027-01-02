/* SPDX-License-Identifier: MIT
 * Separate compilation unit hosting unmodified upstream Nuklear 4.12.8
 * (Public Domain / MIT) + official Win32 GDI backend (demo/gdi/nuklear_gdi.h).
 * Zero Nuklear source code is committed to this repository; CI fetches pinned
 * commit 242f35efa067a46c595645eeda7b1771ea1f83b1.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define NK_INCLUDE_FIXED_TYPES
#define NK_INCLUDE_STANDARD_IO
#define NK_INCLUDE_STANDARD_VARARGS
#define NK_INCLUDE_DEFAULT_ALLOCATOR
#define NK_IMPLEMENTATION
#define NK_GDI_IMPLEMENTATION
#include "nuklear.h"
#include "nuklear_gdi.h"
