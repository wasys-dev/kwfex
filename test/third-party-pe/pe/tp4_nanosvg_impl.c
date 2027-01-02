/* SPDX-License-Identifier: MIT
 * Separate compilation unit hosting unmodified upstream NanoSVG
 * (zlib license, commit 239e102ec2c691f2902e20ace2ed36ee4a35cfe6).
 * Zero NanoSVG source code is committed to this repository; CI fetches the pinned commit.
 */
#include <stdio.h>
#include <string.h>
#include <math.h>

#define NANOSVG_IMPLEMENTATION
#include "nanosvg.h"

#define NANOSVGRAST_IMPLEMENTATION
#include "nanosvgrast.h"
