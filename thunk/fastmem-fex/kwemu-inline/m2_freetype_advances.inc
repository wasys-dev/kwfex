/* SPDX-License-Identifier: MIT */
/* Included by the file client after the face and output validators. */
static FT_Error get_advances(FT_Face face, FT_UInt start, FT_UInt count,
			     FT_Int32 flags, FT_Fixed *advances)
{
	_Static_assert(sizeof(FT_Fixed) == 8 && _Alignof(FT_Fixed) >= 8 &&
		       sizeof(FT_UInt) == 4 && sizeof(FT_Int32) == 4,
		       "KFT1 advances require the LP64 FreeType ABI");
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned || !valid_file_client_face(owned) ||
	    !valid_charmap_identity(&owned->transport))
		return FT_Err_Invalid_Face_Handle;
	/* Upstream checks the output and index range even for count zero. */
	if (!advances)
		return FT_Err_Invalid_Argument;
	if (count > M2_FT_MAX_ADVANCES)
		return FT_Err_Unimplemented_Feature;
	const FT_UInt glyphs = (FT_UInt)face->num_glyphs;
	if (start >= glyphs || count > glyphs - start)
		return FT_Err_Invalid_Glyph_Index;
	if (!count)
		return 0;
	if ((uint32_t)flags & ~UINT32_C(0x200f0a1b))
		return FT_Err_Unimplemented_Feature;
	if ((uintptr_t)advances % _Alignof(FT_Fixed) ||
	    !valid_sfnt_output(advances, (uint64_t)count * sizeof(*advances)))
		return FT_Err_Invalid_Argument;

	/* The producer writes only this aligned staging array. Caller output is
	 * untouched on transport, FreeType or validation errors. */
	_Alignas(8) FT_Fixed result[M2_FT_MAX_ADVANCES] = {0};
	uint32_t status = UINT32_MAX;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_GET_ADVANCES, &status);
	request.face_handle = owned->transport.handle;
	request.pixel_size = count;
	request.char_code = start;
	request.flags = (uint32_t)flags;
	request.arena_va = owned->transport.arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_handle_va = (uint64_t)(uintptr_t)result;
	const uint32_t transport = m2_transport(&request, 0);
	if (transport || (int32_t)status < 0)
		return FT_Err_Invalid_Stream_Operation;
	if (status)
		return (FT_Error)status;
	memcpy(advances, result, (size_t)count * sizeof(*advances));
	return 0;
}

FT_Error FT_Get_Advance(FT_Face face, FT_UInt glyph_index, FT_Int32 flags,
			FT_Fixed *advance)
{
	return get_advances(face, glyph_index, 1, flags, advance);
}

FT_Error FT_Get_Advances(FT_Face face, FT_UInt start, FT_UInt count,
			 FT_Int32 flags, FT_Fixed *advances)
{
	return get_advances(face, start, count, flags, advances);
}
