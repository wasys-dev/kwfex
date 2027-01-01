/* SPDX-License-Identifier: MIT */
/* One dynamically linked executable, including the same PID 1 wrapper. */
#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_TRUETYPE_TABLES_H
#include FT_TRUETYPE_TAGS_H
#include FT_TRUETYPE_IDS_H
#include FT_SFNT_NAMES_H
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static unsigned be16(const FT_Byte *p)
{
	return (unsigned)p[0] << 8 | p[1];
}

static uint32_t be32(const FT_Byte *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static int read_sfnt(FT_Face face, FT_ULong tag, FT_Long offset, FT_Byte *buf,
		     FT_ULong size, size_t *bytes)
{
	FT_ULong length = size;
	if (FT_Load_Sfnt_Table(face, tag, offset, buf, &length) || length != size) return 0;
	*bytes += (size_t)size;
	return 1;
}

static void hash_bytes(uint64_t *hash, const FT_Byte *p, size_t n)
{
	for (size_t i = 0; i < n; ++i) *hash = mix(*hash, p[i]);
}

struct table_views {
	const void *ptr[FT_SFNT_MAX];
	unsigned mask;
	uint64_t digest;
};

/* Hash public scalar fields only: FreeType's native structs contain padding
 * and, in the horizontal header, implementation-dependent pointers. */
static int get_table_views(FT_Face face, struct table_views *views)
{
	memset(views, 0, sizeof(*views));
	for (int i = 0; i < FT_SFNT_MAX; ++i) {
		views->ptr[i] = FT_Get_Sfnt_Table(face, (FT_Sfnt_Tag)i);
		if (views->ptr[i]) views->mask |= 1u << i;
	}
	const unsigned expected = (1u << FT_SFNT_HEAD) | (1u << FT_SFNT_MAXP) |
		(1u << FT_SFNT_OS2) | (1u << FT_SFNT_HHEA) | (1u << FT_SFNT_POST);
	if (views->mask != expected) return 0; /* No vhea or PCLT in this font. */
	const TT_Header *head = views->ptr[FT_SFNT_HEAD];
	const TT_MaxProfile *maxp = views->ptr[FT_SFNT_MAXP];
	const TT_OS2 *os = views->ptr[FT_SFNT_OS2];
	const TT_HoriHeader *hhea = views->ptr[FT_SFNT_HHEA];
	const TT_Postscript *post = views->ptr[FT_SFNT_POST];
	if ((uint32_t)head->Magic_Number != UINT32_C(0x5f0f3cf5) ||
	    head->Units_Per_EM != face->units_per_EM || maxp->numGlyphs != face->num_glyphs ||
	    (uint32_t)maxp->version != UINT32_C(0x00010000) || os->version == 0xffff ||
	    !os->usWeightClass || os->usWeightClass > 1000 || hhea->Ascender <= hhea->Descender ||
	    !hhea->number_Of_HMetrics || hhea->number_Of_HMetrics > maxp->numGlyphs || !post->FormatType)
		return 0;
	uint64_t hash = mix(UINT64_C(14695981039346656037), views->mask);
#define ADD_FIELD(value) (hash = mix(hash, (uint32_t)(value)))
	ADD_FIELD(head->Table_Version); ADD_FIELD(head->Font_Revision);
	ADD_FIELD(head->CheckSum_Adjust); ADD_FIELD(head->Magic_Number);
	ADD_FIELD(head->Flags); ADD_FIELD(head->Units_Per_EM);
	for (unsigned i = 0; i < 2; ++i) { ADD_FIELD(head->Created[i]); ADD_FIELD(head->Modified[i]); }
	ADD_FIELD(head->xMin); ADD_FIELD(head->yMin); ADD_FIELD(head->xMax); ADD_FIELD(head->yMax);
	ADD_FIELD(head->Mac_Style); ADD_FIELD(head->Lowest_Rec_PPEM); ADD_FIELD(head->Font_Direction);
	ADD_FIELD(head->Index_To_Loc_Format); ADD_FIELD(head->Glyph_Data_Format);
	ADD_FIELD(maxp->version); ADD_FIELD(maxp->numGlyphs); ADD_FIELD(maxp->maxPoints);
	ADD_FIELD(maxp->maxContours); ADD_FIELD(maxp->maxCompositePoints); ADD_FIELD(maxp->maxCompositeContours);
	ADD_FIELD(maxp->maxZones); ADD_FIELD(maxp->maxTwilightPoints); ADD_FIELD(maxp->maxStorage);
	ADD_FIELD(maxp->maxFunctionDefs); ADD_FIELD(maxp->maxInstructionDefs); ADD_FIELD(maxp->maxStackElements);
	ADD_FIELD(maxp->maxSizeOfInstructions); ADD_FIELD(maxp->maxComponentElements); ADD_FIELD(maxp->maxComponentDepth);
	ADD_FIELD(os->version); ADD_FIELD(os->xAvgCharWidth); ADD_FIELD(os->usWeightClass);
	ADD_FIELD(os->usWidthClass); ADD_FIELD(os->fsType); ADD_FIELD(os->sFamilyClass);
	for (unsigned i = 0; i < sizeof(os->panose); ++i) ADD_FIELD(os->panose[i]);
	ADD_FIELD(os->ulUnicodeRange1); ADD_FIELD(os->ulUnicodeRange2);
	ADD_FIELD(os->ulUnicodeRange3); ADD_FIELD(os->ulUnicodeRange4);
	for (unsigned i = 0; i < sizeof(os->achVendID); ++i) ADD_FIELD(os->achVendID[i]);
	ADD_FIELD(os->fsSelection); ADD_FIELD(os->usFirstCharIndex); ADD_FIELD(os->usLastCharIndex);
	ADD_FIELD(os->sTypoAscender); ADD_FIELD(os->sTypoDescender); ADD_FIELD(os->sTypoLineGap);
	ADD_FIELD(os->usWinAscent); ADD_FIELD(os->usWinDescent);
	if (os->version >= 1) { ADD_FIELD(os->ulCodePageRange1); ADD_FIELD(os->ulCodePageRange2); }
	if (os->version >= 2) { ADD_FIELD(os->sxHeight); ADD_FIELD(os->sCapHeight); ADD_FIELD(os->usMaxContext); }
	if (os->version >= 5) { ADD_FIELD(os->usLowerOpticalPointSize); ADD_FIELD(os->usUpperOpticalPointSize); }
	ADD_FIELD(hhea->Version); ADD_FIELD(hhea->Ascender); ADD_FIELD(hhea->Descender); ADD_FIELD(hhea->Line_Gap);
	ADD_FIELD(hhea->advance_Width_Max); ADD_FIELD(hhea->min_Left_Side_Bearing);
	ADD_FIELD(hhea->min_Right_Side_Bearing); ADD_FIELD(hhea->xMax_Extent);
	ADD_FIELD(hhea->caret_Slope_Rise); ADD_FIELD(hhea->caret_Slope_Run);
	ADD_FIELD(hhea->caret_Offset); ADD_FIELD(hhea->metric_Data_Format); ADD_FIELD(hhea->number_Of_HMetrics);
	ADD_FIELD(post->FormatType); ADD_FIELD(post->italicAngle); ADD_FIELD(post->underlinePosition);
	ADD_FIELD(post->underlineThickness); ADD_FIELD(post->isFixedPitch);
	ADD_FIELD(post->minMemType42); ADD_FIELD(post->maxMemType42); ADD_FIELD(post->minMemType1); ADD_FIELD(post->maxMemType1);
#undef ADD_FIELD
	views->digest = hash;
	return 1;
}

static int same_table_views(FT_Face face, const struct table_views *before)
{
	struct table_views after;
	if (!get_table_views(face, &after) || after.mask != before->mask || after.digest != before->digest)
		return 0;
	for (int i = 0; i < FT_SFNT_MAX; ++i)
		if (after.ptr[i] != before->ptr[i]) return 0;
	return 1;
}

struct name_snapshot {
	FT_SfntName name;
	const FT_Byte *original;
	FT_Byte *copy;
};

static int windows_family(const FT_SfntName *name)
{
	static const char family[] = "DejaVu Sans";
	if (name->platform_id != TT_PLATFORM_MICROSOFT || name->name_id != TT_NAME_ID_FONT_FAMILY ||
	    (name->encoding_id != TT_MS_ID_UNICODE_CS && name->encoding_id != TT_MS_ID_UCS_4) ||
	    name->string_len != 2 * (sizeof(family) - 1)) return 0;
	for (size_t i = 0; i < sizeof(family) - 1; ++i)
		if (name->string[2 * i] || name->string[2 * i + 1] != (FT_Byte)family[i]) return 0;
	return 1;
}

static int names_unchanged(const struct name_snapshot *names, FT_UInt count)
{
	for (FT_UInt i = 0; i < count; ++i)
		if (names[i].name.string != names[i].original ||
		    memcmp(names[i].original, names[i].copy, names[i].name.string_len)) return 0;
	return 1;
}

static int check_names(FT_Face face, FT_UInt *name_count, size_t *bytes, uint64_t *hash)
{
	FT_GlyphSlot slot = face->glyph;
	FT_Size size = face->size;
	if (!slot || !size) return 0;
	FT_UInt previous_glyph = slot->glyph_index;
	FT_UInt count = FT_Get_Sfnt_Name_Count(face);
	if (!count || count > 1024) return 0;
	struct name_snapshot *names = calloc(count, sizeof(*names));
	if (!names) return 0;
	int ok = 0, family = 0;
	for (FT_UInt i = 0; i < count; ++i) {
		FT_SfntName *name = &names[i].name;
		if (FT_Get_Sfnt_Name(face, i, name) || !name->string || !name->string_len ||
		    name->string_len > 65535 || *bytes > 1048576 - name->string_len) goto done;
		names[i].original = name->string;
		names[i].copy = malloc(name->string_len);
		if (!names[i].copy) goto done;
		memcpy(names[i].copy, name->string, name->string_len);
		*bytes += name->string_len;
		family |= windows_family(name);
		*hash = mix(mix(mix(mix(mix(*hash, name->platform_id), name->encoding_id),
				    name->language_id), name->name_id), name->string_len);
		hash_bytes(hash, name->string, name->string_len);
	}
	if (!family || !names_unchanged(names, count) || face->glyph != slot || face->size != size ||
	    FT_Load_Char(face, 'A', FT_LOAD_RENDER) || face->glyph != slot || face->size != size ||
	    !slot->glyph_index || slot->glyph_index == previous_glyph || !slot->bitmap.buffer ||
	    !slot->bitmap.width || !slot->bitmap.rows || !names_unchanged(names, count)) goto done;
	/* Re-read after replacing the glyph slot. A retained name must remain
	 * face-owned and accessible without another host request. */
	if (FT_Get_Sfnt_Name_Count(face) != count) goto done;
	for (FT_UInt i = 0; i < count; ++i) {
		FT_SfntName again;
		if (FT_Get_Sfnt_Name(face, i, &again) || again.string != names[i].original ||
		    again.string_len != names[i].name.string_len ||
		    memcmp(again.string, names[i].copy, again.string_len)) goto done;
	}
	*name_count = count;
	ok = 1;
done:
	for (FT_UInt i = 0; i < count; ++i) free(names[i].copy);
	free(names);
	return ok;
}

static int check_sfnt(FT_Face face, size_t *bytes, unsigned *info_calls, uint64_t *hash)
{
	FT_GlyphSlot slot = face->glyph;
	FT_Size size = face->size;
	if (!slot || !size) return 0;
	FT_Bitmap bitmap = slot->bitmap;
	FT_Glyph_Metrics metrics = slot->metrics;
	FT_Vector advance = slot->advance;
	FT_UInt index = slot->glyph_index;
	int left = slot->bitmap_left, top = slot->bitmap_top;
	unsigned x_ppem = size->metrics.x_ppem, y_ppem = size->metrics.y_ppem;
	FT_Byte pixels[128 * 256];
	if (!bitmap.buffer || bitmap.pixel_mode != FT_PIXEL_MODE_GRAY || bitmap.pitch <= 0 ||
	    bitmap.width > (unsigned)bitmap.pitch || bitmap.pitch > 256 || bitmap.rows > 128)
		return 0;
	for (unsigned y = 0; y < bitmap.rows; ++y)
		memcpy(pixels + y * bitmap.width, bitmap.buffer + y * bitmap.pitch, bitmap.width);

	/* DejaVu Sans has no VDMX. Wine falls back to height calculation
	 * when the optional metrics query reports Table_Missing. */
	FT_ULong missing = 0;
	if (FT_Load_Sfnt_Table(face, FT_MAKE_TAG('V', 'D', 'M', 'X'), 0, NULL, &missing)
	    != FT_Err_Table_Missing || missing) return 0;

	FT_ULong head_len = 0, cmap_len = 0, file_len = 0;
	FT_Byte head[54], slice[33], raw[19], header[12], dir[12 + 16 * 128];
	FT_Byte *cmap = NULL;
	int ok = 0;
	if (FT_Load_Sfnt_Table(face, TTAG_head, 0, NULL, &head_len) || head_len != sizeof(head) ||
	    !read_sfnt(face, TTAG_head, 0, head, head_len, bytes) || be32(head + 12) != 0x5f0f3cf5 ||
	    FT_Load_Sfnt_Table(face, TTAG_cmap, 0, NULL, &cmap_len) ||
	    cmap_len <= 4096 || cmap_len > 65536) goto done;
	cmap = malloc((size_t)cmap_len);
	if (!cmap || !read_sfnt(face, TTAG_cmap, 0, cmap, cmap_len, bytes) ||
	    be16(cmap) || !be16(cmap + 2) ||
	    !read_sfnt(face, TTAG_cmap, 3, slice, sizeof(slice), bytes) ||
	    memcmp(slice, cmap + 3, sizeof(slice)) ||
	    FT_Load_Sfnt_Table(face, 0, 0, NULL, &file_len) || file_len < cmap_len ||
	    !read_sfnt(face, 0, 0, header, sizeof(header), bytes) || be32(header) != 0x00010000)
		goto done;
	unsigned tables = be16(header + 4);
	if (tables < 2 || tables > 128) goto done;
	size_t dir_len = 12 + 16 * tables;
	if (dir_len > file_len || !read_sfnt(face, 0, 0, dir, dir_len, bytes) ||
	    memcmp(header, dir, sizeof(header))) goto done;
	uint32_t head_offset = 0;
	unsigned found = 0;
	for (unsigned i = 0; i < tables; ++i) {
		const FT_Byte *record = dir + 12 + 16 * i;
		uint32_t tag = be32(record), offset = be32(record + 8), length = be32(record + 12);
		if (offset > file_len || length > file_len - offset || (offset & 3)) goto done;
		if (tag == TTAG_head) {
			if (length != head_len || (found & 1)) goto done;
			head_offset = offset;
			found |= 1;
		} else if (tag == TTAG_cmap) {
			if (length != cmap_len || (found & 2)) goto done;
			found |= 2;
		}
	}
	if (found != 3 || !read_sfnt(face, 0, (FT_Long)head_offset + 1, raw, sizeof(raw), bytes) ||
	    memcmp(raw, head + 1, sizeof(raw))) goto done;
	FT_ULong count = 0;
	if (FT_Sfnt_Table_Info(face, 0, NULL, &count) || count != tables) goto done;
	++*info_calls;
	for (unsigned i = 0; i < tables; ++i) {
		FT_ULong tag = 0, length = 0;
		const FT_Byte *record = dir + 12 + 16 * i;
		if (FT_Sfnt_Table_Info(face, i, &tag, &length) ||
		    tag != be32(record) || length != be32(record + 12)) goto done;
		++*info_calls;
		*hash = mix(mix(*hash, (uint32_t)tag), (uint32_t)length);
	}
	if (face->glyph != slot || face->size != size || slot->glyph_index != index ||
	    memcmp(&slot->metrics, &metrics, sizeof(metrics)) ||
	    slot->advance.x != advance.x || slot->advance.y != advance.y ||
	    slot->bitmap_left != left || slot->bitmap_top != top ||
	    size->metrics.x_ppem != x_ppem || size->metrics.y_ppem != y_ppem) goto done;
	const FT_Bitmap *after = &slot->bitmap;
	if (after->buffer != bitmap.buffer || after->width != bitmap.width || after->rows != bitmap.rows ||
	    after->pitch != bitmap.pitch || after->pixel_mode != bitmap.pixel_mode ||
	    after->num_grays != bitmap.num_grays) goto done;
	for (unsigned y = 0; y < bitmap.rows; ++y)
		if (memcmp(after->buffer + y * after->pitch, pixels + y * bitmap.width, bitmap.width)) goto done;
	hash_bytes(hash, head, sizeof(head));
	hash_bytes(hash, cmap, (size_t)cmap_len);
	hash_bytes(hash, slice, sizeof(slice));
	hash_bytes(hash, header, sizeof(header));
	hash_bytes(hash, dir, dir_len);
	hash_bytes(hash, raw, sizeof(raw));
	ok = 1;
done:
	free(cmap);
	return ok;
}

int main(void)
{
	FT_Library lib;
	FT_Face face = NULL;
	FT_UInt glyph = 0;
	unsigned entries = 0, ink = 0, switched_entries = 0, info_calls = 0, name_count = 0, table_mask = 0;
	size_t sfnt_bytes = 0, name_bytes = 0;
	int selected_index = -1;
	uint64_t hash = UINT64_C(14695981039346656037);
	uint64_t switched_hash = UINT64_C(14695981039346656037);
	struct table_views tables;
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
	if (ink && check_sfnt(face, &sfnt_bytes, &info_calls, &hash) && get_table_views(face, &tables) &&
	    check_names(face, &name_count, &name_bytes, &hash) && same_table_views(face, &tables)) {
		table_mask = tables.mask;
		hash = mix(mix(hash, (uint32_t)tables.digest), (uint32_t)(tables.digest >> 32));
		rc = 0;
	}
done:
	if (face && FT_Done_Face(face)) rc = 1;
	if (FT_Done_FreeType(lib)) rc = 1;
	if (rc) fprintf(stderr, "KWFEX_FT_DSO_ERROR entries=%u ink=%u\n", entries, ink);
	else printf("KWFEX_FT_DSO {\"entries\":%u,\"hash\":\"%016" PRIx64 "\",\"ink\":%u,"
		    "\"switchedEntries\":%u,\"selectedIndex\":%d,\"sfntBytes\":%zu,\"sfntInfoCalls\":%u,"
		    "\"sfntNameCount\":%u,\"sfntNameBytes\":%zu,\"sfntTableMask\":%u}\n",
		    entries, hash, ink, switched_entries, selected_index, sfnt_bytes, info_calls,
		    name_count, name_bytes, table_mask);
	return rc;
}
