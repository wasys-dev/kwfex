/* SPDX-License-Identifier: MIT */
/*
 * Minimal generated-style Wine Unix config.h for freestanding wasm32-unknown-unknown.
 * Designed to be reusable and retargetable to C1's exact GE-Proton Wine revision.
 *
 * Truthful target configuration:
 *   - 32-bit little-endian wasm32 (SIZEOF_VOID_P == 4, WORDS_BIGENDIAN undefined)
 *   - No X11 / Wayland / Vulkan / FreeType / OpenGL required by dibdrv/primitives.c
 *   - No fake OS feature claims.
 */
#ifndef __WINE_CONFIG_H
#define __WINE_CONFIG_H

#define __WINE_CONFIG_H_WASYS_WASM 1

/* Standard C headers */
#define HAVE_ASSERT_H 1
#define HAVE_CTYPE_H 1
#define HAVE_ERRNO_H 1
#define HAVE_FLOAT_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_LIMITS_H 1
#define HAVE_MATH_H 1
#define HAVE_STDARG_H 1
#define HAVE_STDBOOL_H 1
#define HAVE_STDDEF_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDIO_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1

/* Target properties */
#define SIZEOF_INT 4
#define SIZEOF_LONG 4
#define SIZEOF_LONG_LONG 8
#define SIZEOF_PTRDIFF_T 4
#define SIZEOF_SIZE_T 4
#define SIZEOF_VOID_P 4

/* Wine paths (unused by pure CPU DIB rasterizer) */
#define BINDIR "/usr/bin"
#define DATADIR "/usr/share"
#define LIBDIR "/usr/lib"
#define PACKAGE_VERSION "11.0"
#define SOEXT ".so"

/* Pure wasm32 build: no host syscalls / windowing backends */
#define HAVE_ISFINITE 1
#define HAVE_ISNAN 1
#define HAVE_FLOOR 1
#define HAVE_CEIL 1
#define HAVE_ROUND 1
#define HAVE_RINT 1
#define HAVE_SQRT 1
#define HAVE_COPYSIGN 1

#endif /* __WINE_CONFIG_H */
