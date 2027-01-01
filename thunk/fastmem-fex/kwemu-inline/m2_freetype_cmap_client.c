/* SPDX-License-Identifier: MIT */
/* One dynamically linked executable, including the same PID 1 wrapper. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include <inttypes.h>
#include <stdio.h>

static uint64_t mix(uint64_t hash, uint32_t value)
{
	for (unsigned i = 0; i < 4; i++, value >>= 8)
		hash = (hash ^ (value & 255u)) * UINT64_C(1099511628211);
	return hash;
}

int main(void)
{
	FT_Library lib;
	FT_Face face = NULL;
	FT_UInt glyph = 0;
	unsigned entries = 0, ink = 0;
	uint64_t hash = UINT64_C(14695981039346656037);
	int rc = 1;
	if (FT_Init_FreeType(&lib)) return 1;
	if (FT_New_Face(lib, "/DejaVuSans.ttf", 0, &face)) goto done;
	/* Enumeration is independent of the current glyph size. */
	FT_ULong code = FT_Get_First_Char(face, &glyph);
	while (glyph) {
		if (code > 0x10ffff || face->num_glyphs <= 0 || glyph >= (FT_ULong)face->num_glyphs)
			goto done;
		if (!(entries % 1024) && FT_Get_Char_Index(face, code) != glyph) goto done;
		hash = mix(mix(hash, code), glyph);
		++entries;
		FT_ULong next = FT_Get_Next_Char(face, code, &glyph);
		if (glyph && next <= code) goto done;
		code = next;
	}
	if (code || entries < 4000 || FT_Get_Next_Char(face, 'A', &glyph) != 'B' ||
	    !glyph || FT_Get_Char_Index(face, 'B') != glyph ||
	    FT_Get_Next_Char(face, 0x10ffff, &glyph) || glyph) goto done;
	if (FT_Set_Pixel_Sizes(face, 0, 32) || FT_Load_Char(face, 'B', FT_LOAD_RENDER))
		goto done;
	const FT_Bitmap *b = &face->glyph->bitmap;
	if (!b->buffer || b->pixel_mode != FT_PIXEL_MODE_GRAY ||
	    b->pitch <= 0 || b->width > (unsigned)b->pitch || b->rows > 128 || b->pitch > 256)
		goto done;
	for (unsigned y = 0; y < b->rows; ++y)
		for (unsigned x = 0; x < b->width; ++x) {
			unsigned pixel = b->buffer[y * b->pitch + x];
			ink += pixel != 0;
			hash = mix(hash, pixel);
		}
	if (ink) rc = 0;
done:
	if (face && FT_Done_Face(face)) rc = 1;
	if (FT_Done_FreeType(lib)) rc = 1;
	if (rc) fprintf(stderr, "KWFEX_FT_DSO_ERROR entries=%u ink=%u\n", entries, ink);
	else printf("KWFEX_FT_DSO {\"entries\":%u,\"hash\":\"%016" PRIx64 "\",\"ink\":%u}\n",
		    entries, hash, ink);
	return rc;
}
