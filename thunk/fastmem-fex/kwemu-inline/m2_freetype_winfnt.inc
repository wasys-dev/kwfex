/* SPDX-License-Identifier: MIT */
#include <stddef.h>
#include FT_WINFONTS_H

FT_Error FT_Get_WinFNT_Header(FT_Face face, FT_WinFNT_HeaderRec *header)
{
	/* The producer and guest use the same LP64 FreeType record layout. */
	_Static_assert(sizeof(FT_ULong) == 8 && sizeof(FT_WinFNT_HeaderRec) == 208 &&
		       offsetof(FT_WinFNT_HeaderRec, file_size) == 8 &&
		       offsetof(FT_WinFNT_HeaderRec, flags) == 160 &&
		       offsetof(FT_WinFNT_HeaderRec, reserved1) == 176,
		       "KFT1 WinFNT LP64 ABI");
	struct m2_x86_owned_face *owned = find_file_client_face(face);
	if (!owned || !valid_file_client_face(owned))
		return FT_Err_Invalid_Face_Handle;
	if (!header || (uintptr_t)header % _Alignof(FT_WinFNT_HeaderRec) ||
	    !valid_sfnt_output(header, sizeof(*header)))
		return FT_Err_Invalid_Argument;

	/* Upstream leaves the output untouched when no WinFNT service exists
	 * (including TrueType faces). Publish only a successful native result. */
	FT_WinFNT_HeaderRec result = {0};
	uint32_t status;
	struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_WINFNT_HEADER, &status);
	request.face_handle = owned->transport.handle;
	request.arena_va = owned->transport.arena_va;
	request.arena_cap = M2_FREETYPE_ARENA_BYTES;
	request.out_handle_va = (uint64_t)(uintptr_t)&result;
	const int32_t rc = lifecycle_call(&request, 0);
	if (rc < 0)
		return FT_Err_Invalid_Stream_Operation;
	if (rc)
		return (FT_Error)rc;
	memcpy(header, &result, sizeof(result));
	return 0;
}
