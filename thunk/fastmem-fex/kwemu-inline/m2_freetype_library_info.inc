/* SPDX-License-Identifier: MIT */
#include FT_MODULE_H

/* The reply belongs to the library, and is published only after a successful
 * transport and validation. Neither public query needs a second host call. */
static const uint32_t *m2_ft_library_info(FT_Library library)
{
	struct m2_x86_library *lib = find_library(library);
	if (!lib || !lib->handle)
		return NULL;
	if (!lib->library_info_known) {
		uint32_t status, info[4] = {0};
		struct m2_freetype_req_v1 request = lifecycle_request(M2_FT_LIBRARY_INFO, &status);
		request.lib_handle = lib->handle;
		request.out_handle_va = (uint64_t)(uintptr_t)info;
		if (lifecycle_call(&request, 0) || !info[0] || info[0] > INT32_MAX ||
		    info[1] > INT32_MAX || info[2] > INT32_MAX ||
		    info[3] > FT_TRUETYPE_ENGINE_TYPE_PATENTED)
			return NULL;
		memcpy(lib->library_info, info, sizeof(info));
		lib->library_info_known = 1;
	}
	return lib->library_info;
}

void FT_Library_Version(FT_Library library, FT_Int *major, FT_Int *minor, FT_Int *patch)
{
	const uint32_t *info = m2_ft_library_info(library);
	if (major) *major = info ? (FT_Int)info[0] : 0;
	if (minor) *minor = info ? (FT_Int)info[1] : 0;
	if (patch) *patch = info ? (FT_Int)info[2] : 0;
}

FT_TrueTypeEngineType FT_Get_TrueType_Engine_Type(FT_Library library)
{
	const uint32_t *info = m2_ft_library_info(library);
	return info ? (FT_TrueTypeEngineType)info[3] : FT_TRUETYPE_ENGINE_TYPE_NONE;
}
