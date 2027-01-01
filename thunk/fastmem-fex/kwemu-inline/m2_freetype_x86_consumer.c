/* SPDX-License-Identifier: MIT */
/* An independent consumer: only the original FreeType API is visible here.
 * The linked thunk supplies FT_Load_Char; no FreeType library is linked. */
#include <ft2build.h>
#include FT_FREETYPE_H

FT_Error m2_freetype_x86_consumer_load_char(FT_Face face, FT_ULong char_code,
					    FT_Int32 load_flags)
{
	return FT_Load_Char(face, char_code, load_flags);
}
