/* SPDX-License-Identifier: MIT
 * Freestanding FreeType 2.13.3 options wrapper (FTL license, zero GPL).
 */
#include_next <freetype/config/ftoption.h>

#undef FT_CONFIG_OPTION_ENVIRONMENT_PROPERTIES
#undef FT_CONFIG_OPTION_USE_LZW
#undef FT_CONFIG_OPTION_USE_ZLIB
#undef FT_CONFIG_OPTION_USE_BZIP2
#undef FT_CONFIG_OPTION_USE_PNG
#undef FT_CONFIG_OPTION_USE_HARFBUZZ
#undef FT_CONFIG_OPTION_USE_BROTLI
#undef FT_CONFIG_OPTION_SVG
#undef FT_CONFIG_OPTION_MAC_FONTS
#undef FT_CONFIG_OPTION_PIC
#undef FT_CONFIG_OPTION_ERROR_STRINGS
#undef TT_CONFIG_OPTION_COLOR_LAYERS
#undef TT_CONFIG_OPTION_COLRV1
#undef TT_CONFIG_OPTION_GX_VAR_SUPPORT
#undef TT_CONFIG_OPTION_EMBEDDED_BITMAPS

/* ftmodule.h ships SFNT/TrueType without a psnames service. Use the
 * upstream SFNT driver's own standard-name table for the 'post' table.
 * Keep TT_CONFIG_OPTION_POSTSCRIPT_NAMES enabled for glyph dictionaries. */
#undef FT_CONFIG_OPTION_POSTSCRIPT_NAMES
