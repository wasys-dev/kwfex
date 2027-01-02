/* SPDX-License-Identifier: MIT
 * Separate compilation unit hosting unmodified upstream stb_image,
 * stb_image_write, and stb_truetype (Public Domain / MIT, commit
 * 21866938dc8288aec83f31bb02e655a0d3847cd7).
 * Zero stb source code is committed to this repository; CI fetches the pinned commit.
 */
#define STB_IMAGE_IMPLEMENTATION
#define STBI_NO_STDIO
#define STBI_ONLY_PNG
#include "stb_image.h"

#define STB_IMAGE_WRITE_IMPLEMENTATION
#define STBI_WRITE_NO_STDIO
#include "stb_image_write.h"

#define STB_TRUETYPE_IMPLEMENTATION
#include "stb_truetype.h"
