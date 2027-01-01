/* SPDX-License-Identifier: MIT
 * Minimal upstream FreeType 2.13.3 module list (FTL license, zero GPL):
 * TrueType, SFNT, and the smooth and monochrome renderers.
 */
FT_USE_MODULE( FT_Driver_ClassRec, tt_driver_class )
FT_USE_MODULE( FT_Module_Class,    sfnt_module_class )
FT_USE_MODULE( FT_Renderer_Class,  ft_smooth_renderer_class )
FT_USE_MODULE( FT_Renderer_Class,  ft_raster1_renderer_class )
