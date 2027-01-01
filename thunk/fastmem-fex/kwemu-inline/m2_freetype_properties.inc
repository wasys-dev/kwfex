/* SPDX-License-Identifier: MIT */
#include FT_MODULE_H
#include FT_LCD_FILTER_H

/* The public library is an owned x86 proxy. Only its handle crosses the
 * transport; the property names and value pointers remain in this process. */
static FT_Error m2_ft_property_call(struct m2_x86_library *lib, uint32_t op,
				   uint32_t selector, uint32_t value, uint32_t *out)
{
	uint32_t status;
	struct m2_freetype_req_v1 request = lifecycle_request(op, &status);
	request.lib_handle = lib->handle;
	request.pixel_size = selector;
	request.char_code = value;
	request.out_handle_va = (uint64_t)(uintptr_t)out;
	const int32_t rc = lifecycle_call(&request, 0);
	return rc < 0 ? FT_Err_Invalid_Stream_Operation : (FT_Error)rc;
}

static FT_Error m2_ft_property_check(FT_Library library, const FT_String *module,
				    const FT_String *property, const void *value,
				    struct m2_x86_library **lib_out)
{
	struct m2_x86_library *lib = find_library(library);
	if (!lib || !lib->handle)
		return FT_Err_Invalid_Library_Handle;
	if (!module || !property || !value)
		return FT_Err_Invalid_Argument;
	if (strcmp(module, "truetype")) {
		/* The configured sfnt and smooth modules have no property service. */
		if (!strcmp(module, "sfnt") || !strcmp(module, "smooth"))
			return FT_Err_Unimplemented_Feature;
		return FT_Err_Missing_Module;
	}
	if (strcmp(property, "interpreter-version"))
		return FT_Err_Missing_Property;
	*lib_out = lib;
	return 0;
}

FT_Error FT_Property_Set(FT_Library library, const FT_String *module,
			 const FT_String *property, const void *value)
{
	struct m2_x86_library *lib;
	FT_Error error = m2_ft_property_check(library, module, property, value, &lib);
	FT_UInt version;
	if (error)
		return error;
	memcpy(&version, value, sizeof(version));
	return m2_ft_property_call(lib, M2_FT_SET_LIBRARY_PROPERTY, 1,
				   (uint32_t)version, NULL);
}

FT_Error FT_Property_Get(FT_Library library, const FT_String *module,
			 const FT_String *property, void *value)
{
	struct m2_x86_library *lib;
	FT_Error error = m2_ft_property_check(library, module, property, value, &lib);
	uint32_t result = 0;
	if (error)
		return error;
	error = m2_ft_property_call(lib, M2_FT_GET_TT_VERSION, 0, 0, &result);
	if (!error) {
		const FT_UInt version = (FT_UInt)result;
		memcpy(value, &version, sizeof(version));
	}
	return error;
}

FT_Error FT_Library_SetLcdFilter(FT_Library library, FT_LcdFilter filter)
{
	struct m2_x86_library *lib = find_library(library);
	/* FreeType 2.13.3's default config leaves subpixel rendering disabled.
	 * Its ftlcdfil.c returns Unimplemented_Feature even for NULL in that
	 * configuration; Wine uses that exact call as a capability probe. */
	if (!lib || !lib->handle)
		return FT_Err_Unimplemented_Feature;
	return m2_ft_property_call(lib, M2_FT_SET_LIBRARY_PROPERTY, 2,
				   (uint32_t)filter, NULL);
}
