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

static int check_charmaps(FT_Face face, FT_ULong original_code, FT_UInt original_glyph,
			  unsigned *entries, int *selected, uint64_t *digest)
{
	FT_CharMap unicode = face->charmap;
	FT_GlyphSlot slot = face->glyph;
	FT_Size size = face->size;
	if (!unicode || unicode->encoding != FT_ENCODING_UNICODE || !slot || !size ||
	    !face->charmaps) return 0;
	for (int i = 0; i < face->num_charmaps; ++i) {
		FT_CharMap map = face->charmaps[i];
		if (map && map->encoding == FT_ENCODING_APPLE_ROMAN) {
			*selected = i;
			break;
		}
	}
	if (*selected < 0 || FT_Set_Charmap(face, face->charmaps[*selected]) ||
	    face->charmap != face->charmaps[*selected] || face->glyph != slot || face->size != size)
		return 0;
	FT_UInt glyph = 0, again_glyph = 0;
	FT_ULong code = FT_Get_First_Char(face, &glyph);
	FT_ULong again = FT_Get_First_Char(face, &again_glyph);
	if (!glyph || code != again || glyph != again_glyph) return 0;
	while (glyph) {
		if (code > 255 || *entries >= 256 || glyph >= (FT_ULong)face->num_glyphs ||
		    FT_Get_Char_Index(face, code) != glyph || face->glyph != slot || face->size != size)
			return 0;
		*digest = mix(mix(*digest, code), glyph);
		++*entries;
		FT_ULong next = FT_Get_Next_Char(face, code, &glyph);
		again = FT_Get_Next_Char(face, code, &again_glyph);
		if (next != again || glyph != again_glyph || (glyph ? next <= code : next != 0))
			return 0;
		code = next;
	}
	if (*entries < 100 || FT_Select_Charmap(face, FT_ENCODING_UNICODE) ||
	    face->charmap != unicode || face->glyph != slot || face->size != size)
		return 0;
	code = FT_Get_First_Char(face, &glyph);
	return code == original_code && glyph == original_glyph && glyph &&
	       FT_Get_Char_Index(face, code) == glyph && face->glyph == slot && face->size == size;
}

int main(void)
{
	FT_Library lib;
	FT_Face face = NULL;
	FT_UInt glyph = 0;
	unsigned entries = 0, ink = 0, switched_entries = 0;
	int selected_index = -1;
	uint64_t hash = UINT64_C(14695981039346656037);
	uint64_t switched_hash = UINT64_C(14695981039346656037);
	int rc = 1;
	if (FT_Init_FreeType(&lib)) return 1;
	if (FT_New_Face(lib, "/DejaVuSans.ttf", 0, &face)) goto done;
	/* Enumeration is independent of the current glyph size. */
	FT_ULong code = FT_Get_First_Char(face, &glyph);
	const FT_ULong original_code = code;
	const FT_UInt original_glyph = glyph;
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
	if (!check_charmaps(face, original_code, original_glyph, &switched_entries,
			    &selected_index, &switched_hash)) goto done;
	hash = mix(mix(hash, (uint32_t)switched_hash), (uint32_t)(switched_hash >> 32));
	hash = mix(mix(hash, switched_entries), (uint32_t)selected_index);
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
	else printf("KWFEX_FT_DSO {\"entries\":%u,\"hash\":\"%016" PRIx64 "\",\"ink\":%u,"
		    "\"switchedEntries\":%u,\"selectedIndex\":%d}\n",
		    entries, hash, ink, switched_entries, selected_index);
	return rc;
}
