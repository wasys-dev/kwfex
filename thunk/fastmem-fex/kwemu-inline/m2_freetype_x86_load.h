/* SPDX-License-Identifier: MIT */
#ifndef M2_FREETYPE_X86_LOAD_H
#define M2_FREETYPE_X86_LOAD_H

#include <ft2build.h>
#include FT_FREETYPE_H

/* Registration API for the owner of published faces. Consumers need only the
 * original FreeType headers and link to the separate FT_Load_Char thunk. */
#define M2_X86_FT_PPEM 32u
#define M2_X86_FT_LOAD_FLAGS ((FT_Int32)(FT_LOAD_NO_BITMAP | FT_LOAD_RENDER))

#ifdef M2_FT_FILE_CLIENT
/* Hinting targets are load-time choices. LIGHT still publishes gray pixels. */
static inline int m2_ft_gray_render_flags(FT_Int32 flags)
{
	return flags == (FT_LOAD_RENDER | FT_LOAD_NO_HINTING) ||
		flags == (FT_LOAD_RENDER | FT_LOAD_NO_HINTING | FT_LOAD_NO_BITMAP) ||
		flags == (FT_LOAD_RENDER | FT_LOAD_NO_BITMAP | FT_LOAD_TARGET_LIGHT);
}

/* The single-call LCD render path supports only these exact flag sets. */
static inline int m2_ft_lcd_render_flags(FT_Int32 flags)
{
	const FT_Int32 base = (FT_Int32)(FT_LOAD_RENDER | FT_LOAD_NO_BITMAP);
	return flags == (base | FT_LOAD_TARGET_LCD) ||
		flags == (base | FT_LOAD_TARGET_LCD | FT_LOAD_NO_HINTING) ||
		flags == (base | FT_LOAD_TARGET_LCD_V) ||
		flags == (base | FT_LOAD_TARGET_LCD_V | FT_LOAD_NO_HINTING);
}

/* Only these flags can be carried by the outline operations. */
static inline int m2_ft_outline_flags(FT_Int32 flags)
{
	const FT_Render_Mode target = FT_LOAD_TARGET_MODE(flags);
	if (target != FT_RENDER_MODE_NORMAL && target != FT_RENDER_MODE_MONO &&
	    target != FT_RENDER_MODE_LCD && target != FT_RENDER_MODE_LCD_V)
		return 0;
	return (flags & ~(FT_Int32)(FT_LOAD_NO_BITMAP | FT_LOAD_NO_HINTING |
				    FT_LOAD_NO_AUTOHINT | 0x000f0000L |
				    FT_LOAD_IGNORE_GLOBAL_ADVANCE_WIDTH | FT_LOAD_PEDANTIC |
				    FT_LOAD_VERTICAL_LAYOUT)) == 0;
}
#endif

typedef FT_Error (*m2_x86_ft_load_render_fn)(void *context, FT_Face face,
					    FT_ULong char_code, FT_Int32 load_flags);
typedef FT_Error (*m2_x86_ft_set_size_fn)(void *context, FT_Face face,
					 FT_UInt pixel_size);
typedef FT_Error (*m2_x86_ft_get_char_index_fn)(void *context, FT_Face face,
					       FT_ULong char_code, FT_UInt *index);
typedef FT_Error (*m2_x86_ft_load_glyph_fn)(void *context, FT_Face face,
					   FT_UInt index, FT_Int32 load_flags);
typedef FT_Error (*m2_x86_ft_kerning_fn)(void *context, FT_Face face,
					FT_UInt left, FT_UInt right,
					FT_UInt mode, FT_Vector *kerning);

/* The caller owns the binding and context until unbind. No transport state is
 * stored in the public FreeType records. */
struct m2_x86_ft_binding {
	FT_Face face;
	FT_GlyphSlot slot;
	FT_Size size;
	void *context;
	m2_x86_ft_load_render_fn load_render;
	m2_x86_ft_set_size_fn set_size;
	m2_x86_ft_get_char_index_fn get_char_index;
	m2_x86_ft_load_glyph_fn load_glyph;
	m2_x86_ft_kerning_fn kerning;
	FT_UInt pixel_size;
	struct m2_x86_ft_binding *next;
};

#ifdef __cplusplus
extern "C" {
#endif
FT_Error m2_x86_ft_bind(struct m2_x86_ft_binding *binding, FT_Face face,
			FT_UInt initial_pixel_size, void *context,
			m2_x86_ft_load_render_fn load_render,
			m2_x86_ft_set_size_fn set_size,
			m2_x86_ft_get_char_index_fn get_char_index,
			m2_x86_ft_load_glyph_fn load_glyph,
			m2_x86_ft_kerning_fn kerning);
FT_Error m2_x86_ft_unbind(struct m2_x86_ft_binding *binding);
#ifdef __cplusplus
}
#endif
#endif
