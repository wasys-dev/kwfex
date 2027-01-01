/* SPDX-License-Identifier: MIT */
/* Glyph dictionary and variation lookups use private, bounded staging. */
static struct m2_x86_owned_face *glyph_names_face(FT_Face face)
{
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	return owned && valid_file_client_face(owned) && valid_charmap_identity(&owned->transport)
		? owned : NULL;
}

static FT_Error glyph_names_request(struct m2_x86_owned_face *owned, uint32_t op,
				   uint32_t code, uint32_t selector,
				   const char *name, size_t name_size, void *output)
{
	uint32_t status = UINT32_MAX;
	struct m2_freetype_req_v1 request = lifecycle_request(op, &status);
	request.face_handle = owned->transport.handle;
	request.char_code = code;
	request.pixel_size = selector;
	request.font_va = (uint64_t)(uintptr_t)name;
	request.font_size = name_size;
	request.out_handle_va = (uint64_t)(uintptr_t)output;
	request.arena_va = owned->transport.arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	const uint32_t transport = m2_transport(&request, 0);
	if (transport || (int32_t)status < 0)
		return FT_Err_Invalid_Stream_Operation;
	return (FT_Error)status;
}

FT_Error FT_Get_Glyph_Name(FT_Face face, FT_UInt glyph_index, FT_Pointer buffer,
			   FT_UInt buffer_max)
{
	struct m2_x86_owned_face *owned = glyph_names_face(face);
	if (!owned)
		return FT_Err_Invalid_Face_Handle;
	if (!buffer || !buffer_max || !valid_sfnt_output(buffer, buffer_max))
		return FT_Err_Invalid_Argument;
	/* FreeType clears the first byte even for an invalid glyph or missing
	 * glyph dictionary. A successful result is always NUL terminated. */
	((FT_Byte *)buffer)[0] = 0;
	if ((FT_ULong)glyph_index >= (FT_ULong)face->num_glyphs)
		return FT_Err_Invalid_Glyph_Index;
	if (!FT_HAS_GLYPH_NAMES(face))
		return FT_Err_Invalid_Argument;
	_Alignas(4) FT_Byte name[256] = {0};
	FT_Error error = glyph_names_request(owned, M2_FT_GET_GLYPH_NAME, glyph_index, 0,
					    NULL, 0, name);
	if (error)
		return error;
	const FT_Byte *end = memchr(name, 0, sizeof(name));
	if (!end)
		return FT_Err_Invalid_Stream_Operation;
	size_t length = (size_t)(end - name);
	if (length >= buffer_max)
		length = (size_t)buffer_max - 1u;
	memcpy(buffer, name, length);
	((FT_Byte *)buffer)[length] = 0;
	return 0;
}

FT_UInt FT_Get_Name_Index(FT_Face face, const FT_String *glyph_name)
{
	struct m2_x86_owned_face *owned = glyph_names_face(face);
	if (!owned || !FT_HAS_GLYPH_NAMES(face) || !glyph_name)
		return 0;
	size_t length = 0;
	while (length < 256u && glyph_name[length])
		++length;
	if (length == 256u || !valid_guest_span(glyph_name, length + 1u, 1))
		return 0;
	char name[256];
	memcpy(name, glyph_name, length + 1u);
	_Alignas(4) uint32_t index = UINT32_MAX;
	if (glyph_names_request(owned, M2_FT_GET_NAME_INDEX, 0, 0, name, length + 1u, &index) ||
	    index >= (FT_ULong)face->num_glyphs)
		return 0;
	return (FT_UInt)index;
}

FT_UInt FT_Face_GetCharVariantIndex(FT_Face face, FT_ULong charcode, FT_ULong selector)
{
	struct m2_x86_owned_face *owned = glyph_names_face(face);
	if (!owned || !face->charmap || face->charmap->encoding != FT_ENCODING_UNICODE)
		return 0;
	/* FreeType passes the low 32 bits to the cmap service. */
	_Alignas(4) uint32_t index = UINT32_MAX;
	if (glyph_names_request(owned, M2_FT_GET_CHAR_VARIANT_INDEX, (uint32_t)charcode,
				(uint32_t)selector, NULL, 0, &index) ||
	    index >= (FT_ULong)face->num_glyphs)
		return 0;
	return (FT_UInt)index;
}
