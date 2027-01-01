/* SPDX-License-Identifier: MIT */
#include "m2_freetype_x86_load.h"
#include FT_ERRORS_H
#include <stdint.h>

_Static_assert(sizeof(void *) == 8 && sizeof(FT_Long) == 8 &&
	       sizeof(FT_Int32) == 4, "the published FreeType ABI is LP64");

/* The caller serializes binding changes and loads. No public FreeType record
 * contains adapter state; unknown faces are rejected before dereferencing. */
static struct m2_x86_ft_binding *bindings;

static int valid_view(FT_Face face, FT_GlyphSlot slot, FT_Size size,
		      FT_UInt pixel_size)
{
	return face && slot && size && face->glyph == slot && face->size == size &&
		slot->face == face && size->face == face &&
		size->metrics.x_ppem == pixel_size &&
		size->metrics.y_ppem == pixel_size;
}

FT_Error m2_x86_ft_bind(struct m2_x86_ft_binding *binding, FT_Face face,
			void *context, m2_x86_ft_load_render_fn load_render,
			m2_x86_ft_set_size_fn set_size,
			m2_x86_ft_get_char_index_fn get_char_index,
			m2_x86_ft_load_glyph_fn load_glyph)
{
	if (!binding || !face || !context || !load_render || !set_size ||
	    !get_char_index || !load_glyph)
		return FT_Err_Invalid_Argument;
	for (struct m2_x86_ft_binding *it = bindings; it; it = it->next)
		if (it == binding || it->face == face)
			return FT_Err_Invalid_Argument;
	if (!valid_view(face, face->glyph, face->size, M2_X86_FT_PPEM))
		return FT_Err_Invalid_Face_Handle;
	binding->face = face;
	binding->slot = face->glyph;
	binding->size = face->size;
	binding->context = context;
	binding->load_render = load_render;
	binding->set_size = set_size;
	binding->get_char_index = get_char_index;
	binding->load_glyph = load_glyph;
	binding->pixel_size = M2_X86_FT_PPEM;
	binding->next = bindings;
	bindings = binding;
	return 0;
}

FT_Error m2_x86_ft_unbind(struct m2_x86_ft_binding *binding)
{
	struct m2_x86_ft_binding **link = &bindings;
	while (*link && *link != binding)
		link = &(*link)->next;
	if (!*link)
		return FT_Err_Invalid_Argument;
	*link = binding->next;
	*binding = (struct m2_x86_ft_binding){0};
	return 0;
}

/* A real C ABI symbol with the original FreeType signature. This adapter
 * supports only the registered, sized faces and the verified grayscale mode. */
FT_Error FT_Load_Char(FT_Face face, FT_ULong char_code, FT_Int32 load_flags)
{
	struct m2_x86_ft_binding *binding = bindings;
	while (binding && binding->face != face)
		binding = binding->next;
	if (!binding)
		return FT_Err_Invalid_Face_Handle;
	if (load_flags != M2_X86_FT_LOAD_FLAGS)
		return FT_Err_Invalid_Argument;
	if (char_code > UINT32_MAX)
		return FT_Err_Invalid_Character_Code;
	if (!valid_view(face, binding->slot, binding->size, binding->pixel_size))
		return FT_Err_Invalid_Face_Handle;
	FT_Error error = binding->load_render(binding->context, face, char_code);
	if (error)
		return error;
	if (!valid_view(face, binding->slot, binding->size, binding->pixel_size) ||
	    binding->slot->bitmap.pixel_mode != FT_PIXEL_MODE_GRAY ||
	    binding->slot->bitmap.num_grays != 256)
		return FT_Err_Cannot_Render_Glyph;
	return 0;
}

/* Only square pixel sizes are supported by the registered transport. The
 * producer updates the existing size record; no public pointer is repaired
 * here. Commit the requested size only after the new view is verified. */
FT_Error FT_Set_Pixel_Sizes(FT_Face face, FT_UInt pixel_width,
			   FT_UInt pixel_height)
{
	struct m2_x86_ft_binding *binding = bindings;
	while (binding && binding->face != face)
		binding = binding->next;
	if (!binding)
		return FT_Err_Invalid_Face_Handle;
	if (!pixel_height || pixel_height > UINT16_MAX ||
	    (pixel_width && pixel_width != pixel_height))
		return FT_Err_Invalid_Argument;
	if (!valid_view(face, binding->slot, binding->size, binding->pixel_size))
		return FT_Err_Invalid_Face_Handle;
	FT_Error error = binding->set_size(binding->context, face, pixel_height);
	if (error)
		return error;
	if (!valid_view(face, binding->slot, binding->size, pixel_height))
		return FT_Err_Invalid_Face_Handle;
	binding->pixel_size = pixel_height;
	return 0;
}

/* FreeType returns zero for both a missing mapping and an error. The
 * transport callback keeps those cases distinct in its private accounting. */
FT_UInt FT_Get_Char_Index(FT_Face face, FT_ULong char_code)
{
	struct m2_x86_ft_binding *binding = bindings;
	while (binding && binding->face != face)
		binding = binding->next;
	if (!binding || !valid_view(face, binding->slot, binding->size, binding->pixel_size))
		return 0;
	FT_UInt index = 0;
	if (binding->get_char_index(binding->context, face, char_code, &index))
		return 0;
	return index;
}

/* Index zero is the valid .notdef glyph. Never convert an index to a
 * character code or fall back to FT_Load_Char. */
FT_Error FT_Load_Glyph(FT_Face face, FT_UInt glyph_index, FT_Int32 load_flags)
{
	struct m2_x86_ft_binding *binding = bindings;
	while (binding && binding->face != face)
		binding = binding->next;
	if (!binding || !valid_view(face, binding->slot, binding->size, binding->pixel_size))
		return FT_Err_Invalid_Face_Handle;
	if (load_flags != M2_X86_FT_LOAD_FLAGS)
		return FT_Err_Invalid_Argument;
	if (face->num_glyphs <= 0 || (FT_ULong)glyph_index >= (FT_ULong)face->num_glyphs)
		return FT_Err_Invalid_Glyph_Index;
	FT_Error error = binding->load_glyph(binding->context, face, glyph_index);
	if (error)
		return error;
	if (!valid_view(face, binding->slot, binding->size, binding->pixel_size) ||
	    binding->slot->glyph_index != glyph_index ||
	    binding->slot->bitmap.pixel_mode != FT_PIXEL_MODE_GRAY ||
	    binding->slot->bitmap.num_grays != 256)
		return FT_Err_Cannot_Render_Glyph;
	return 0;
}
