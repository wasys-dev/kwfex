/* SPDX-License-Identifier: MIT */
/*
 * kwfex_wine_dibdrv_z3e_abi.h
 *
 * Stable C-ABI descriptor contract (v2) between live Wine 11.0 / GE-Proton11-20
 * `dlls/win32u/dibdrv/` (Z2) and the 100-export `multi_z3e_v128` Wasm module (H3).
 *
 * Matches ALL 18 hooks declared in `wine_dibdrv_dispatch_manifest_v2.json`.
 * Zero external dependencies; C99/C11 clean.
 *
 * Evidence/license split:
 *   - This header & descriptor ABI: MIT.
 *   - Wine-derived kernel implementations inside multi_z3e_v128: LGPL-2.1-or-later
 *     (wine-mirror/wine@db11d0fe, license/WINE-COPYING.LIB).
 */
#ifndef KWFEX_WINE_DIBDRV_Z3E_ABI_H
#define KWFEX_WINE_DIBDRV_Z3E_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_DIBDRV_DESC_V2_MAGIC   0x4b443332u /* "KD32" */
#define KWFEX_DIBDRV_DESC_V2_VERSION 2u
#define KWFEX_DIBDRV_HOOK_COUNT_V2   18u

/* Descriptor flags (`kwfex_dibdrv_desc_v2_t.flags`). */
#define KWFEX_DIBDRV_FLAG_BOTTOM_UP_DST  (1u << 0) /* dst_va points to row 0; dst_stride < 0 */
#define KWFEX_DIBDRV_FLAG_BOTTOM_UP_SRC  (1u << 1) /* src_va points to row 0; src_stride < 0 */
#define KWFEX_DIBDRV_FLAG_HAS_CLIP_RECTS (1u << 2) /* rects_va holds rect_count RECT entries */

/* Standard return codes across all kwfex_z3e_* exports (atomic fault-before-write). */
#define KWFEX_Z3E_RC_OK             0
#define KWFEX_Z3E_RC_REJECT_FALLBK  1  /* alias overlap or slice < min bytes; fall back to Mode C / host */
#define KWFEX_Z3E_RC_EINVAL         2  /* invalid arguments */
#define KWFEX_Z3E_RC_EUNMAPPED     (-1) /* unmapped guest page; 0 bytes mutated */
#define KWFEX_Z3E_RC_ECOW_RO       (-5) /* COW_RO dst page or tlb_valid==0; safe same-RIP restart */
#define KWFEX_Z3E_RC_ECODE_FLAG    (-6) /* code_flag=(1<<63) SMC-marked dst page; route to slow path */

/* Exact 18-hook op_id mapping matching wine_dibdrv_dispatch_manifest_v2.json (hooks[op_id - 1]). */
enum kwfex_dibdrv_op_id_v2 {
  KWFEX_DIBDRV_OP_BLEND_8888           = 1,  /* kwfex_z3e_blend_8888 */
  KWFEX_DIBDRV_OP_BLEND_32             = 2,  /* kwfex_z3e_blend_32 */
  KWFEX_DIBDRV_OP_SOLID_RECTS_32       = 3,  /* kwfex_z3e_solid_rects_32 */
  KWFEX_DIBDRV_OP_COPY_RECT_32         = 4,  /* kwfex_z3e_copy_rect_32 */
  KWFEX_DIBDRV_OP_COPY_RECT_32_MEMMOVE = 5,  /* kwfex_z3e_copy_rect_32_memmove */
  KWFEX_DIBDRV_OP_ROP_XOR_32           = 6,  /* kwfex_z3e_rop_xor_32 */
  KWFEX_DIBDRV_OP_STRETCH_BLIT_32      = 7,  /* kwfex_z3e_stretch_blit_32 */
  KWFEX_DIBDRV_OP_GRADIENT_FILL_H      = 8,  /* kwfex_z3e_gradient_fill_rect_32 (mode=0) */
  KWFEX_DIBDRV_OP_GRADIENT_FILL_V      = 9,  /* kwfex_z3e_gradient_fill_rect_32 (mode=1) */
  KWFEX_DIBDRV_OP_TEXT_AA_8_TO_32      = 10, /* kwfex_z3e_text_aa_8_to_32 */
  KWFEX_DIBDRV_OP_TEXT_LCD_SUBPIXEL_32 = 11, /* kwfex_z3e_text_lcd_subpixel_32 */
  KWFEX_DIBDRV_OP_ROUNDRECT_FILL_32    = 12, /* kwfex_z3e_roundrect_fill_32 */
  KWFEX_DIBDRV_OP_LINE_BRESENHAM_32    = 13, /* kwfex_z3e_line_bresenham_32 */
  KWFEX_DIBDRV_OP_ELLIPSE_FILL_32      = 14, /* kwfex_z3e_ellipse_fill_32 */
  KWFEX_DIBDRV_OP_BLEND_565_TO_8888_32 = 15, /* kwfex_z3e_blend_565_to_8888_32 */
  KWFEX_DIBDRV_OP_BLIT_24_TO_32_STR    = 16, /* kwfex_z3e_blit_24bpp_to_32_stretch */
  KWFEX_DIBDRV_OP_MASK_BLT_2SRC_32     = 17, /* kwfex_z3e_mask_blt_2src_32 */
  KWFEX_DIBDRV_OP_BLIT_BILINEAR_AFFINE = 18, /* kwfex_z3e_blit_bilinear_affine_32 */
  /* Optional HUD/composition extensions supported by kwfex_z3e_dibdrv_dispatch_batch_v2: */
  KWFEX_DIBDRV_OP_EXT_HATCH_BRUSH_32   = 19, /* kwfex_z3e_hatch_brush_tile_32: aux[0..1]=pattern lo/hi, aux[2]=bg, aux[3]=opaque, aux[4..5]=org_x/y */
  KWFEX_DIBDRV_OP_EXT_TRIANGLE_FILL_32 = 20, /* kwfex_z3e_triangle_fill_flat_32: aux[0..5]=x0,y0,x1,y1,x2,y2 */
  KWFEX_DIBDRV_OP_EXT_BOX_BLUR_3X3_32  = 21, /* kwfex_z3e_box_blur_3x3_32 */
  KWFEX_DIBDRV_OP_EXT_BLEND_ADDITIVE   = 22, /* kwfex_z3e_blend_additive_32: color_or_alpha=alpha */
  KWFEX_DIBDRV_OP_EXT_BLEND_MULTIPLY   = 23, /* kwfex_z3e_blend_multiply_32 */
  KWFEX_DIBDRV_OP_EXT_DRAW_BEVEL_32    = 24, /* kwfex_z3e_draw_bevel_frame_32: aux[0]=bevel_w, aux[1]=hi, aux[2]=lo */
  KWFEX_DIBDRV_OP_EXT_BLEND_555        = 25, /* kwfex_z3e_blend_555: color_or_alpha=const_alpha, aux[0]=alpha_fmt */
  KWFEX_DIBDRV_OP_EXT_BLEND_565        = 26, /* kwfex_z3e_blend_565: color_or_alpha=const_alpha, aux[0]=alpha_fmt, aux[1..3]=r/g/b_shift */
  KWFEX_DIBDRV_OP_EXT_TRANSPARENT_STR  = 27, /* kwfex_z3e_transparent_stretch_32: color_or_alpha=transparent_color */
  KWFEX_DIBDRV_OP_EXT_GRADIENT_TRI     = 28, /* GRADIENT_FILL_TRIANGLE: color_or_alpha=c0, reserved0=c1, aux[0..5]=x0,y0,x1,y1,x2,y2, aux[6]=c2 */
  KWFEX_DIBDRV_OP_EXT_BLEND_STR_565    = 29, /* blend_stretch_565: RGB565->XRGB8888 scaled AlphaBlend, color_or_alpha=const_alpha */
  KWFEX_DIBDRV_OP_EXT_PLG_BLT_32       = 30, /* PlgBlt 3-point affine blit: aux[0..5]=x0,y0,x1,y1,x2,y2, aux[6]=oob_mode */
  KWFEX_DIBDRV_OP_EXT_BLEND_24         = 31, /* blend_rects_24: color_or_alpha=const_alpha, aux[0]=alpha_fmt */
  KWFEX_DIBDRV_OP_EXT_POLYGON_32       = 32, /* Polygon scanline fill: src_va=pts_va, rect_count=n_pts, color_or_alpha=color, aux[0]=mode(0=ALT,1=WIND) */
  KWFEX_DIBDRV_OP_EXT_POLYBEZIER_32    = 33, /* PolyBezier cubic stroke: color_or_alpha=color, aux[0..7]=x0,y0,x1,y1,x2,y2,x3,y3 */
  KWFEX_DIBDRV_OP_EXT_AA_GLYPH_GRAY8   = 34, /* aa_glyph_gray8_32_bsc: 8-bit AA glyph mask blend, color_or_alpha=fg_color */
  KWFEX_DIBDRV_OP_EXT_CLEARTYPE_RGB    = 35, /* cleartype_rgb_glyph_32_bsc: RGB/BGRX subpixel glyph blend, aux[0]=mask_bpp(3|4) */
  KWFEX_DIBDRV_OP_EXT_STRETCH_24_TO_32 = 36, /* stretch_dibits_24_to_32_bsc: 24bpp BGR->32bpp XRGB8888 DDA stretch via row-cached bsc */
  KWFEX_DIBDRV_OP_EXT_ELLIPSE_ARC_32   = 37, /* ellipse_arc_fill_32_bsc: filled/ring ellipse scanline rasterizer, aux[0]=mode(0=fill,1=ring), aux[1]=border_w */
  KWFEX_DIBDRV_OP_EXT_ROUND_RECT_32    = 38, /* round_rect_32_bsc: filled/ring RoundRect via row-cached bsc, aux[0..3]=rx,ry,mode(0|1),border_w */
  KWFEX_DIBDRV_OP_EXT_BLEND_565_TO_32  = 39, /* blend_565_to_32_bsc: RGB565->XRGB8888 v128 alpha blend via row-cached bsc, color_or_alpha=const_alpha */
  KWFEX_DIBDRV_OP_EXT_INVERT_ROP_RECTS_32 = 40, /* invert_rop_rects_32_bsc: v128 multi-mode PatBlt/ROP clip-rect list, color_or_alpha=color, aux[0]=mode(0..7) */
  KWFEX_DIBDRV_OP_EXT_YUY2_TO_BGRA32   = 41, /* yuy2_to_bgra32_bsc: v128 BT.709/BT.601 YUY2->XRGB8888/BGRA8888, aux[0]=matrix(0|1), aux[1]=alpha(0|1) */
  KWFEX_DIBDRV_OP_EXT_NV12_TO_BGRA32   = 42, /* nv12_to_bgra32_bsc: v128 BT.709/BT.601 NV12->XRGB8888/BGRA8888, src=Y, mask=UV, aux[0]=matrix(0|1), aux[1]=alpha(0|1) */
  KWFEX_DIBDRV_OP_EXT_BILINEAR_STR_32  = 43, /* bilinear_stretch_32_bsc: v128 8.8 fixed-point 2D bilinear 32bpp stretch via row-cached bsc */
  KWFEX_DIBDRV_OP_EXT_CONVERT_PAL8_TO_32 = 44, /* convert_pal8_to_32_bsc: 8bpp indexed->32bpp, mask_va=pal256(1KB), aux[0]=alpha(0=0x00,1=keep,2=0xff) */
  KWFEX_DIBDRV_OP_EXT_PREMUL_UNPREMUL_32 = 45, /* premul/unpremul_alpha_32_bsc: v128 BGRA32 alpha convert, aux[0]=mode(0=premul,1=unpremul) */
  KWFEX_DIBDRV_OP_EXT_CONVERT_PAL4_TO_32 = 46, /* convert_pal4_to_32_bsc: 4bpp indexed->32bpp i8x16.swizzle, mask_va=pal16(64B), aux[0]=alpha(0|1|2) */
  KWFEX_DIBDRV_OP_EXT_SWIZZLE_RGBA_32    = 47, /* swizzle_rgba_32_bsc: v128 i8x16.swizzle channel permutation, aux[0]=mode(0:BGRA<->RGBA,1:->RGBX,2:ARGB->BGRA,3:ABGR->BGRA) */
  KWFEX_DIBDRV_OP_EXT_CONVERT_MONO1_TO_32 = 48, /* convert_mono1_to_32_bsc: 1bpp MSB-first->32bpp bitselect, color_or_alpha=c0, reserved0=c1, aux[0]=bit_off(0..7) */
  KWFEX_DIBDRV_OP_EXT_BOX_BLUR_32        = 49, /* box_blur_32_bsc: v128 separable 3x3 (r=1) / 5x5 (r=2) edge-clamped BGRA32 box blur, aux[0]=radius(1|2) */
  KWFEX_DIBDRV_OP_EXT_CONVOLVE_3X3_32    = 50, /* convolve_3x3_sharpen_edge_32_bsc: v128 3x3 kernel, aux[0]=mode(0=sharpen,1=emboss,2=sobel), 3-row ring */
  KWFEX_DIBDRV_OP_EXT_COLOR_KEY_ALPHA_32 = 51, /* color_key_alpha_blend_32_bsc: v128 color-key + alpha blend, color_or_alpha=key, reserved0=ca, aux[0]=use_sa(0|1) */
  KWFEX_DIBDRV_OP_EXT_LUT_GAMMA_32       = 52, /* lut_gamma_curves_32_bsc: 3x256B R/G/B LUT (mask_va), aux[0]=alpha_mode(0=src,1=dst,2=0xff), alias-safe in-place */
  KWFEX_DIBDRV_OP_EXT_RADIAL_GRAD_32     = 53, /* radial_gradient_32_bsc: v128 f32x4 2-stop radial gradient, ca=inner, res0=outer, aux[0..2]=cx,cy,radius */
  KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_555  = 54, /* convert_32_to_16_555_bsc: v128 8-px XRGB8888->RGB555 (0RRRRRGGGGGBBBBB), 1:2 dual-cursor */
  KWFEX_DIBDRV_OP_EXT_PORTER_DUFF_32     = 55, /* porter_duff_modes_32_bsc: v128 premul BGRA8888 Porter-Duff, aux[0]=0:SRC_IN,1:DST_IN,2:SRC_OUT,3:DST_OUT,4:SRC_ATOP,5:XOR */
  KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_24_BGR = 56, /* convert_32_to_24_bgr_bsc: v128 i8x16.swizzle 32bpp->24bpp packed, aux[0]=swap_rb(0|1), 4096%3 straddle-safe */
  KWFEX_DIBDRV_OP_EXT_MASK_BLT_32        = 57, /* mask_blt_32_bsc: v128 1bpp MSB-first mask blit onto 32bpp, ca=pat, aux[0..2]=fg_rop,bg_rop,mask_x */
  KWFEX_DIBDRV_OP_EXT_PLG_AFFINE_32      = 58, /* plg_blt_affine_32_bsc: 16.16 fixed-point affine transform blit, aux[0..5]=u0,v0,dudx,dvdx,dudy,dvdy, aux[6]=flags(bit0=bilin,bit1=oob_fill) */
  KWFEX_DIBDRV_OP_EXT_I420_TO_BGRA32     = 59, /* i420_bt709_to_bgra32_bsc: v128 8-px 3-plane YUV420p/I420->BGRA32, src=Y, mask=U, aux_va=V, m_str=uv_str, aux[0]=matrix(0:709,1:601), aux[1]=alpha(0|1) */
  KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_565  = 60, /* convert_32_to_16_565_bsc: v128 8-px BGRA32->RGB565, aux[0]=dither(0=trunc,1=2x2 Bayer) */
  KWFEX_DIBDRV_OP_EXT_COLOR_MATRIX_32    = 61, /* color_matrix_4x4_32_bsc: v128 i32x4 4x4 Q8.8 ColorMatrix+bias (mask_va=80B, 20xi32), alias-safe in-place */
  KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_8_GRAY = 62, /* convert_32_to_8_gray_bsc: v128 16-px BGRA32->8bpp gray, aux[0]=matrix(0=BT.601,1=BT.709) */
  KWFEX_DIBDRV_OP_EXT_GRADIENT_QUAD_32   = 63, /* gradient_bilinear_quad_32_bsc: v128 4-px i32x4 4-corner bilinear gradient, ca=c00, res0=c10, aux[0..1]=c01,c11 */
  KWFEX_DIBDRV_OP_EXT_STRETCH_565_TO_32  = 64, /* stretch_16_565_to_32_bsc: scaled RGB565->BGRA32 (1:1 v128 fast path + nearest/bilin), aux[0]=mode(0|1), aux[1]=alpha */
  KWFEX_DIBDRV_OP_EXT_SHADOW_BLUR_32     = 65, /* shadow_blur_alpha_32_bsc: v128 alpha-blur drop shadow SRC_OVER, ca=shadow_argb, aux[0]=radius(1|2) */
  KWFEX_DIBDRV_OP_EXT_STRETCH_555_TO_32  = 66, /* stretch_16_555_to_32_bsc: scaled XRGB1555->BGRA32 (1:1 v128 fast path + nearest/bilin), aux[0]=mode(0|1), aux[1]=alpha */
  KWFEX_DIBDRV_OP_EXT_BICUBIC_STR_32     = 67, /* bicubic_stretch_32_bsc: Catmull-Rom 4x4 Q8 fixed-point bicubic resize BGRA32, 4-row span cache */
  KWFEX_DIBDRV_OP_EXT_UNSHARP_MASK_32    = 68, /* unsharp_mask_32_bsc: v128 3x3 Unsharp Mask BGRA32, 3-row ring, aux[0]=amount_q8(0..1024), aux[1]=threshold(0..255) */
  KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_1_MONO = 69, /* convert_32_to_1_mono_bsc: v128 8-px i8x16.bitmask BGRA32->1bpp MSB-first, aux[0]=mode(0=thr,1=Bayer4x4), aux[1]=threshold */
  KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_8_PAL  = 70, /* convert_32_to_8_pal_bsc: v128 16-px BGRA32->8bpp 6x6x6 RGB cube palette, aux[0]=dither(0=nearest,1=Bayer2x2) */
  KWFEX_DIBDRV_OP_EXT_MORPH_ERODE_DILATE_32 = 71, /* morph_erode_dilate_32_bsc: v128 3x3 bytewise u8x16.min/max erode/dilate BGRA32, aux[0]=mode(0=erode,1=dilate) */
  KWFEX_DIBDRV_OP_EXT_CHROMA_KEY_32        = 72, /* chroma_key_blend_32_bsc: v128 4-px Manhattan RGB tolerance chroma-key SRC_OVER, ca=key_rgb, aux[0..1]=tol_lo,tol_hi */
  KWFEX_DIBDRV_OP_EXT_BGRA32_TO_NV12       = 73, /* convert_bgra32_to_nv12_bsc: v128 BGRA32->2-plane NV12 (dst=Y, mask=UV, m_str=uv_str), aux[0]=matrix(0:601,1:709) */
  KWFEX_DIBDRV_OP_EXT_BGRA32_TO_I420       = 74, /* convert_bgra32_to_i420_bsc: v128 BGRA32->3-plane I420 (dst=Y, mask=U, aux_va=V, m_str=uv_str), aux[0]=matrix(0:601,1:709) */
  KWFEX_DIBDRV_OP_EXT_BLEND_MODES_D2D_32   = 75, /* blend_modes_d2d_32_bsc: v128 4-px D2D blend modes 0..7 (ADD/MUL/SCREEN/DARK/LIGHT/DIFF/EXCL/SUB), preserves dst alpha */
  KWFEX_DIBDRV_OP_EXT_BGRA32_TO_YUY2       = 76, /* convert_bgra32_to_yuy2_bsc: v128 8-px BGRA32->packed YUY2 4:2:2, aux[0]=matrix(0:601,1:709) */
  KWFEX_DIBDRV_OP_EXT_GAUSSIAN_5X5_32      = 77, /* gaussian_5x5_32_bsc: v128 5x5 binomial Gaussian [1,4,6,4,1]^2 / 256, 5-row ring reusing blur_stage_row_r2_sc */
  KWFEX_DIBDRV_OP_EXT_SOBEL_EDGE_32        = 78, /* sobel_edge_32_bsc: v128 3x3 Sobel |Gx|+|Gy| edge magnitude BGRA32, 3-row ring, aux[0]=mode(0=RGB,1=luma), preserves alpha */
  KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_4_PAL16 = 79, /* convert_32_to_4_pal16_bsc: v128 32-px BGRA32->4bpp MSB-first 16-color RGBI DIB, aux[0]=dither(0=nearest,1=Bayer2x2) */
  KWFEX_DIBDRV_OP_EXT_AUTO_CONTRAST_32     = 80, /* auto_contrast_stretch_32_bsc: 2-pass v128 u8x16 min/max + Q16 auto-contrast stretch BGRA32, preserves alpha */
  KWFEX_DIBDRV_OP_EXT_OPACITY_MASK_32      = 81, /* opacity_mask_blt_32_bsc: v128 4-px 8bpp opacity mask * src_a SRC_OVER compositor, 3-buffer preflight */
  KWFEX_DIBDRV_OP_EXT_BCS_ADJUST_32        = 82, /* bcs_adjust_32_bsc: v128 4-px brightness/contrast/saturation Q8 BGRA32, aux[0..2]=bright,con_q8,sat_q8 */
  KWFEX_DIBDRV_OP_EXT_TILE_BRUSH_32        = 83, /* tile_brush_blt_32_bsc: v128 4-px tw*th (1..64) tiled bitmap brush, aux[0..2]=org_x,org_y,mode(0..2) */
  KWFEX_DIBDRV_OP_EXT_VIGNETTE_32          = 84, /* vignette_radial_32_bsc: v128 4-px elliptical radial vignette toward tint_bgr, aux[0..5]=cx,cy,r0_sq,r1_sq,rxi,ryi */
  KWFEX_DIBDRV_OP_EXT_RGB_CURVES_3LUT_32   = 85, /* rgb_curves_3lut_32_bsc: 3x256B BGR curves LUT (aux_va=768B) with Q8 strength blend, aux[0]=strength_q8 */
  KWFEX_DIBDRV_OP_EXT_MOTION_BLUR_H_32     = 86, /* motion_blur_horiz_32_bsc: O(1)/px sliding-window horizontal directional blur r=1..8, Q16 recip, preserves alpha */
  KWFEX_DIBDRV_OP_EXT_CHECKER_BACKDROP_32  = 87, /* checker_backdrop_over_32_bsc: v128 4-px checkerboard backdrop + SRC_OVER, ca=color_a, res0=color_b, aux[0]=cell_shift(2..5) */
  KWFEX_DIBDRV_OP_EXT_MOTION_BLUR_V_32     = 88, /* motion_blur_vert_32_bsc: v128 4-px vertical directional blur r=1..8, Q16 recip, preserves alpha */
  KWFEX_DIBDRV_OP_EXT_LINEAR_GRAD_ANGLE_32 = 89, /* linear_gradient_angle_32_bsc: v128 4-px arbitrary-angle 2-stop Q16 linear gradient, ca=c0, res0=c1, aux[0..2]=t0,dx,dy */
  KWFEX_DIBDRV_OP_EXT_EMBOSS_RELIEF_32     = 90, /* emboss_relief_32_bsc: v128 4-px 3x3 directional emboss/relief, 3-row ring, aux[0]=mode(0:RGB,1:luma), aux[1]=strength_q8 */
  KWFEX_DIBDRV_OP_EXT_POSTERIZE_THRESH_32  = 91, /* posterize_threshold_32_bsc: v128 4-px posterize(levels=2..16)/threshold(0..255), preserves alpha, in-place safe */
  KWFEX_DIBDRV_OP_EXT_MEDIAN_3X3_32        = 92, /* median_3x3_32_bsc: v128 4-px branchless 19-CAS 3x3 sorting-network median filter, 3-row ring, preserves alpha */
  KWFEX_DIBDRV_OP_EXT_CHANNEL_SWIZZLE_32   = 93, /* channel_swizzle_mask_32_bsc: v128 4-px i8x16.swizzle lane map(0..5) + inv_mask(0..15), alias-safe in-place */
  KWFEX_DIBDRV_OP_EXT_DITHER4X4_32_TO_555  = 94, /* dither4x4_32_to_555_bsc: v128 8-px BGRA32->XRGB1555 w/ zero-.rodata bit-interleaved 4x4 Bayer dither */
  KWFEX_DIBDRV_OP_EXT_DISPLACEMENT_MAP_32  = 95, /* displacement_map_32_bsc: 3-buf BGRA32 refraction distortion (aux_va=disp, m_str=disp_str, aux[0..1]=sx,sy) */
  KWFEX_DIBDRV_OP_EXT_PIXELATE_MOSAIC_32   = 96, /* pixelate_mosaic_32_bsc: bx*by (2..16) block-avg mosaic w/ Q16 recip & strip-buffered v128 splat fill */
  KWFEX_DIBDRV_OP_EXT_ALPHA_OUTLINE_32     = 97  /* alpha_outline_32_bsc: v128 4-px 3x3 alpha-dilated outer stroke/outline, 3-row ring, ca=outline_bgr */
};

/* Wasm-internal command-stream batch entrypoint (101st export in multi_z3e_v128). */
int32_t kwfex_z3e_dibdrv_dispatch_batch_v2(
    uint64_t descs_va, uint32_t count, uint64_t out_done_va);

/* Win32-compatible 16-byte RECT in GuestVA memory. */
typedef struct kwfex_dibdrv_rect {
  int32_t left;
  int32_t top;
  int32_t right;
  int32_t bottom;
} kwfex_dibdrv_rect_t;

/*
 * Exact 128-byte descriptor passed across the Z2 -> H3 boundary.
 *
 * Conventions:
 *   - `dst_va`, `src_va`, `mask_va`, `aux_va` always point to ROW 0.
 *     For bottom-up DIBs (negative stride), row 0 is `base + (height - 1) * abs(stride)`.
 *   - All offsets are naturally aligned (no packed-struct penalty on x86_64/wasm64/wasm32).
 *
 * Per-op `color_or_alpha` / `reserved0` / `aux[8]` / `aux_va` contract:
 *   OP  1 (blend_8888):           color_or_alpha=const_alpha, aux[0]=alpha_fmt, aux[1]=src_compression
 *   OP  2 (blend_32):             color_or_alpha=const_alpha, aux[0]=alpha_fmt,
 *                                 aux[1..3]=r/g/b_shift, aux[4..6]=r/g/b_len
 *   OP  3 (solid_rects_32):       reserved0=rop_and, color_or_alpha=rop_xor, rects_va/rect_count
 *   OP  4 (copy_rect_32):         dst_va/dst_stride, src_va/src_stride, w, h
 *   OP  5 (copy_rect_32_memmove): dst_va/dst_stride, src_va/src_stride, w, h
 *   OP  6 (rop_xor_32):           dst_va/dst_stride, src_va/src_stride, w, h
 *   OP  7 (stretch_blit_32):      dst_va/dst_stride, src_va/src_stride, w=dst_w, h=dst_h, src_w, src_h
 *   OP  8 (gradient_fill_h):      color_or_alpha=c0_bgra, aux[0]=c1_bgra, aux[1]=0
 *   OP  9 (gradient_fill_v):      color_or_alpha=c0_bgra, aux[0]=c1_bgra, aux[1]=1
 *   OP 10 (text_aa_8_to_32):      src_va=mask_va, src_stride=m_stride, color_or_alpha=fg_color
 *   OP 11 (text_lcd_subpixel_32): src_va=mask_va, src_stride=m_stride, color_or_alpha=fg_color, aux[0]=mask_bpp(3|4)
 *   OP 12 (roundrect_fill_32):    color_or_alpha=fill_color, aux[0]=rx, aux[1]=ry
 *   OP 13 (line_bresenham_32):    w=bounds_w, h=bounds_h, color_or_alpha=color, aux[0..3]=x0,y0,x1,y1
 *   OP 14 (ellipse_fill_32):      color_or_alpha=fill_color
 *   OP 15 (blend_565_to_8888_32): color_or_alpha=const_alpha
 *   OP 16 (blit_24_to_32_str):    w=dst_w, h=dst_h, src_w, src_h
 *   OP 17 (mask_blt_2src_32):     src_va=src_fg_va, src_stride=fg_stride, aux_va=src_bg_va,
 *                                 aux[0]=bg_stride, mask_va=mask_va, mask_stride=m_stride
 *   OP 18 (blit_bilinear_affine): w=dst_w, h=dst_h, src_w, src_h,
 *                                 aux[0..5]=u0,v0,dudx,dvdx,dudy,dvdy (Q16), aux[6]=oob_mode
 */
typedef struct kwfex_dibdrv_desc_v2 {
  uint32_t magic;          /* 0x00 */
  uint32_t abi_version;    /* 0x04 */
  uint32_t op_id;          /* 0x08 */
  uint32_t flags;          /* 0x0c */
  uint64_t dst_va;         /* 0x10 */
  uint64_t src_va;         /* 0x18 */
  uint64_t mask_va;        /* 0x20 */
  uint64_t rects_va;       /* 0x28 */
  int32_t  dst_stride;     /* 0x30 */
  int32_t  src_stride;     /* 0x34 */
  int32_t  mask_stride;    /* 0x38 */
  int32_t  w;              /* 0x3c */
  int32_t  h;              /* 0x40 */
  int32_t  src_w;          /* 0x44 */
  int32_t  src_h;          /* 0x48 */
  uint32_t rect_count;     /* 0x4c */
  uint32_t color_or_alpha; /* 0x50 */
  uint32_t reserved0;      /* 0x54 */
  int32_t  aux[8];         /* 0x58 */
  uint64_t aux_va;         /* 0x78 */
} kwfex_dibdrv_desc_v2_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kwfex_dibdrv_rect_t) == 16u, "kwfex_dibdrv_rect_t must be 16 bytes");
_Static_assert(sizeof(kwfex_dibdrv_desc_v2_t) == 128u, "kwfex_dibdrv_desc_v2_t must be 128 bytes");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, op_id) == 0x08u, "op_id offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, dst_va) == 0x10u, "dst_va offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, src_va) == 0x18u, "src_va offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, mask_va) == 0x20u, "mask_va offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, rects_va) == 0x28u, "rects_va offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, dst_stride) == 0x30u, "dst_stride offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, src_stride) == 0x34u, "src_stride offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, mask_stride) == 0x38u, "mask_stride offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, w) == 0x3cu, "w offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, h) == 0x40u, "h offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, src_w) == 0x44u, "src_w offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, src_h) == 0x48u, "src_h offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, rect_count) == 0x4cu, "rect_count offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, color_or_alpha) == 0x50u, "color_or_alpha offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, reserved0) == 0x54u, "reserved0 offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, aux) == 0x58u, "aux offset");
_Static_assert(offsetof(kwfex_dibdrv_desc_v2_t, aux_va) == 0x78u, "aux_va offset");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_WINE_DIBDRV_Z3E_ABI_H */
