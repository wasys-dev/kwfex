/* SPDX-License-Identifier: MIT */
/* Included by the file client after the face and output validators. */
static FT_Error fetch_advances(struct m2_x86_owned_face *owned, FT_UInt start, FT_UInt count,
			       FT_Int32 flags, FT_Fixed *result, int *transport_failed)
{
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
	*transport_failed = transport || (int32_t)status < 0;
	if (*transport_failed)
		return FT_Err_Invalid_Stream_Operation;
	return (FT_Error)status;
}

#ifdef M2_FT_ADVANCE_CACHE
_Static_assert((M2_ADVANCE_WINDOW_ITEMS & (M2_ADVANCE_WINDOW_ITEMS - 1)) == 0, "power-of-two advance window");

/* Called after all normal input and output checks. Only successful page
 * results are retained; an unsuccessful page can still contain a glyph
 * whose individual fast advance is available. */
static int get_advance_window(struct m2_x86_owned_face *owned, FT_UInt glyph, FT_UInt glyphs,
			      FT_Int32 flags, FT_Fixed *advance, FT_Error *error)
{
	struct m2_advance_page *pages = owned->transport.advance_pages;
	const FT_UInt start = glyph & ~(FT_UInt)(M2_ADVANCE_WINDOW_ITEMS - 1u);
	const FT_UInt remaining = glyphs - start;
	const FT_UInt count = remaining < M2_ADVANCE_WINDOW_ITEMS ? remaining : M2_ADVANCE_WINDOW_ITEMS;
	struct m2_advance_page *page = &pages[(start / M2_ADVANCE_WINDOW_ITEMS) % M2_ADVANCE_PAGES];
	_Static_assert(sizeof(page->values) / sizeof(page->values[0]) == M2_ADVANCE_WINDOW_ITEMS,
		       "advance page layout");
	if (page->count == count && page->start == start && page->flags == flags) {
		*advance = page->values[glyph - start];
		*error = 0;
		return 1;
	}
	_Alignas(8) FT_Fixed values[M2_ADVANCE_WINDOW_ITEMS] = {0};
	int transport_failed = 0;
	*error = fetch_advances(owned, start, count, flags | FT_ADVANCE_FLAG_FAST_ONLY,
				values, &transport_failed);
	if (*error)
		/* Return 0 only for a FreeType error, allowing a single-item retry. */
		return transport_failed;
	memcpy(page->values, values, (size_t)count * sizeof(values[0]));
	page->start = start;
	page->flags = flags;
	page->count = count;
	*advance = values[glyph - start];
	return 1;
}
#endif

static FT_Error get_advances(FT_Face face, FT_UInt start, FT_UInt count,
			     FT_Int32 flags, FT_Fixed *advances, int single)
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

#ifdef M2_FT_ADVANCE_CACHE
	if (single && count == 1 && (flags & (FT_LOAD_NO_SCALE | FT_LOAD_NO_HINTING))) {
		FT_Error error;
		if (get_advance_window(owned, start, glyphs, flags, advances, &error))
			return error;
	}
#else
	(void)single;
#endif
	/* The producer writes only this aligned staging array. Caller output is
	 * untouched on transport, FreeType or validation errors. */
	_Alignas(8) FT_Fixed result[M2_FT_MAX_ADVANCES] = {0};
	int transport_failed = 0;
	FT_Error error = fetch_advances(owned, start, count, flags, result, &transport_failed);
	if (error)
		return error;
	memcpy(advances, result, (size_t)count * sizeof(*advances));
	return 0;
}

FT_Error FT_Get_Advance(FT_Face face, FT_UInt glyph_index, FT_Int32 flags,
			FT_Fixed *advance)
{
	return get_advances(face, glyph_index, 1, flags, advance, 1);
}

FT_Error FT_Get_Advances(FT_Face face, FT_UInt start, FT_UInt count,
			 FT_Int32 flags, FT_Fixed *advances)
{
	return get_advances(face, start, count, flags, advances, 0);
}
