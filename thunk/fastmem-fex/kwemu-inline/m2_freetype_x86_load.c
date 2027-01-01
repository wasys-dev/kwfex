/* SPDX-License-Identifier: MIT */
#include "m2_freetype_x86_load.h"
#include FT_ERRORS_H
#include <stdint.h>
#ifdef M2_FT_FILE_CLIENT
extern void m2_ft_file_invalidate_outline(FT_Face face);
#endif

_Static_assert(sizeof(void *) == 8 && sizeof(FT_Long) == 8 &&
	       sizeof(FT_Int32) == 4 && sizeof(FT_Vector) == 16,
	       "the published FreeType ABI is LP64");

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

static int valid_load_flags(FT_Int32 flags)
{
#ifdef M2_FT_FILE_CLIENT
	if (m2_ft_outline_flags(flags) || m2_ft_lcd_render_flags(flags) || m2_ft_gray_render_flags(flags))
		return 1;
#endif
	return flags == (FT_Int32)FT_LOAD_RENDER || flags == M2_X86_FT_LOAD_FLAGS;
}

static int valid_loaded_format(FT_GlyphSlot slot, FT_Int32 flags)
{
#ifdef M2_FT_FILE_CLIENT
	if (m2_ft_outline_flags(flags))
		return slot->format == FT_GLYPH_FORMAT_OUTLINE;
	if (m2_ft_lcd_render_flags(flags)) {
		const int pixel_mode = FT_LOAD_TARGET_MODE(flags) == FT_RENDER_MODE_LCD ?
			FT_PIXEL_MODE_LCD : FT_PIXEL_MODE_LCD_V;
		return slot->format == FT_GLYPH_FORMAT_BITMAP &&
			slot->bitmap.pixel_mode == pixel_mode && slot->bitmap.num_grays == 256;
	}
#else
	(void)flags;
#endif
	return slot->format == FT_GLYPH_FORMAT_BITMAP &&
		slot->bitmap.pixel_mode == FT_PIXEL_MODE_GRAY && slot->bitmap.num_grays == 256;
}

FT_Error m2_x86_ft_bind(struct m2_x86_ft_binding *binding, FT_Face face,
			FT_UInt initial_pixel_size, void *context,
			m2_x86_ft_load_render_fn load_render,
			m2_x86_ft_set_size_fn set_size,
			m2_x86_ft_get_char_index_fn get_char_index,
			m2_x86_ft_load_glyph_fn load_glyph,
			m2_x86_ft_kerning_fn kerning)
{
	if (!binding || !face || initial_pixel_size > UINT16_MAX || !context || !load_render || !set_size ||
	    !get_char_index || !load_glyph || !kerning)
		return FT_Err_Invalid_Argument;
	for (struct m2_x86_ft_binding *it = bindings; it; it = it->next)
		if (it == binding || it->face == face)
			return FT_Err_Invalid_Argument;
	if (!valid_view(face, face->glyph, face->size, initial_pixel_size))
		return FT_Err_Invalid_Face_Handle;
	binding->face = face;
	binding->slot = face->glyph;
	binding->size = face->size;
	binding->context = context;
	binding->load_render = load_render;
	binding->set_size = set_size;
	binding->get_char_index = get_char_index;
	binding->load_glyph = load_glyph;
	binding->kerning = kerning;
	binding->pixel_size = initial_pixel_size;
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
 * supports only registered, sized faces and the verified render modes. */
FT_Error FT_Load_Char(FT_Face face, FT_ULong char_code, FT_Int32 load_flags)
{
#ifdef M2_FT_FILE_CLIENT
	m2_ft_file_invalidate_outline(face);
#endif
	struct m2_x86_ft_binding *binding = bindings;
	while (binding && binding->face != face)
		binding = binding->next;
	if (!binding)
		return FT_Err_Invalid_Face_Handle;
	if (!binding->pixel_size)
		return FT_Err_Invalid_Pixel_Size;
	if (!valid_load_flags(load_flags))
		return FT_Err_Invalid_Argument;
	if (char_code > UINT32_MAX)
		return FT_Err_Invalid_Character_Code;
	if (!valid_view(face, binding->slot, binding->size, binding->pixel_size))
		return FT_Err_Invalid_Face_Handle;
	FT_Error error = binding->load_render(binding->context, face, char_code, load_flags);
	if (error)
		return error;
	if (!valid_view(face, binding->slot, binding->size, binding->pixel_size) ||
	    !valid_loaded_format(binding->slot, load_flags))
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
#ifdef M2_FT_FILE_CLIENT
	m2_ft_file_invalidate_outline(face);
#endif
	struct m2_x86_ft_binding *binding = bindings;
	while (binding && binding->face != face)
		binding = binding->next;
	if (!binding || !valid_view(face, binding->slot, binding->size, binding->pixel_size))
		return FT_Err_Invalid_Face_Handle;
	if (!binding->pixel_size)
		return FT_Err_Invalid_Pixel_Size;
	if (!valid_load_flags(load_flags))
		return FT_Err_Invalid_Argument;
	if (face->num_glyphs <= 0 || (FT_ULong)glyph_index >= (FT_ULong)face->num_glyphs)
		return FT_Err_Invalid_Glyph_Index;
	FT_Error error = binding->load_glyph(binding->context, face, glyph_index, load_flags);
	if (error)
		return error;
	if (!valid_view(face, binding->slot, binding->size, binding->pixel_size) ||
	    binding->slot->glyph_index != glyph_index || !valid_loaded_format(binding->slot, load_flags))
		return FT_Err_Cannot_Render_Glyph;
	return 0;
}

static int overlaps(const void *a, uint64_t a_size, const void *b, uint64_t b_size)
{
	if (!a || !b || !a_size || !b_size)
		return 0;
	const uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
	return x <= y ? y - x < a_size : x - y < b_size;
}

/* A caller's result must not overwrite a published face or glyph, including
 * the arrays addressed by its slot. */
static int overlaps_public_view(const FT_Vector *result)
{
	for (const struct m2_x86_ft_binding *it = bindings; it; it = it->next) {
		const FT_GlyphSlot slot = it->slot;
		const int64_t pitch = slot->bitmap.pitch;
		const uint64_t stride = (uint64_t)(pitch < 0 ? -pitch : pitch);
		const uint64_t points = slot->outline.n_points > 0 ? slot->outline.n_points : 0;
		const uint64_t contours = slot->outline.n_contours > 0 ? slot->outline.n_contours : 0;
		if (overlaps(result, sizeof(*result), it->face, sizeof(*it->face)) ||
		    overlaps(result, sizeof(*result), slot, sizeof(*slot)) ||
		    overlaps(result, sizeof(*result), it->size, sizeof(*it->size)) ||
		    overlaps(result, sizeof(*result), slot->bitmap.buffer,
			     (uint64_t)slot->bitmap.rows * stride) ||
		    overlaps(result, sizeof(*result), slot->outline.points, points * sizeof(FT_Vector)) ||
		    overlaps(result, sizeof(*result), slot->outline.tags, points) ||
		    overlaps(result, sizeof(*result), slot->outline.contours, contours * sizeof(short)))
			return 1;
	}
	return 0;
}

/* Kerning queries never load a glyph. Publish the caller's vector only after
 * a successful request and a second check of the registered view. */
FT_Error FT_Get_Kerning(FT_Face face, FT_UInt left, FT_UInt right,
			FT_UInt mode, FT_Vector *kerning)
{
	struct m2_x86_ft_binding *binding = bindings;
	while (binding && binding->face != face)
		binding = binding->next;
	if (!binding || !valid_view(face, binding->slot, binding->size, binding->pixel_size))
		return FT_Err_Invalid_Face_Handle;
	if (!kerning || overlaps_public_view(kerning) ||
	    (mode != FT_KERNING_DEFAULT && mode != FT_KERNING_UNFITTED &&
			 mode != FT_KERNING_UNSCALED))
		return FT_Err_Invalid_Argument;
	if (!binding->pixel_size && mode != FT_KERNING_UNSCALED)
		return FT_Err_Invalid_Pixel_Size;
	if (face->num_glyphs <= 0 || (FT_ULong)left >= (FT_ULong)face->num_glyphs ||
	    (FT_ULong)right >= (FT_ULong)face->num_glyphs)
		return FT_Err_Invalid_Glyph_Index;
	FT_Vector result = {0, 0};
	FT_Error error = binding->kerning(binding->context, face, left, right, mode, &result);
	if (error)
		return error;
	if (!valid_view(face, binding->slot, binding->size, binding->pixel_size))
		return FT_Err_Invalid_Face_Handle;
	*kerning = result;
	return 0;
}
