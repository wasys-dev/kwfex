/* SPDX-License-Identifier: MIT */
/*
 * Optional Wine dib_driver entry routing. Include after ntgdi_private.h and
 * dibdrv.h in dc.c. The provider owns the synchronous transport and its
 * fault/restart contract; this layer only snapshots rectangle metadata.
 */
#ifndef KWFEX_KDF1_DRIVER_H
#define KWFEX_KDF1_DRIVER_H

#include <stdint.h>
#include <stdlib.h>
#include "kwfex_kdf1_provider.h"

#define KWFEX_KDF1_DRIVER_MAX_RECTS 256

/* Restrict the fast path to full, top-down, canonical 8888 DIBs. GetImage
 * preserves the positive stride in biSizeImage when reconstructing the DIB. */
static BOOL kwfex_kdf1_driver_surface( const dib_info *dib, uint64_t *base, uint64_t *size )
{
    if (!dib || !dib->bits.ptr || dib->bits.is_copy || dib->funcs != &funcs_8888 ||
        dib->bit_count != 32 || dib->compression != BI_RGB ||
        dib->width <= 0 || dib->height <= 0 || dib->stride <= 0 || (dib->stride & 3) ||
        (uint64_t)dib->width * 4 > (uint32_t)dib->stride ||
        dib->rect.left || dib->rect.top || dib->rect.right != dib->width ||
        dib->rect.bottom != dib->height || dib->color_table || dib->color_table_size ||
        dib->red_mask != 0xff0000 || dib->green_mask != 0x00ff00 || dib->blue_mask != 0x0000ff ||
        dib->red_shift != 16 || dib->green_shift != 8 || dib->blue_shift != 0 ||
        dib->red_len != 8 || dib->green_len != 8 || dib->blue_len != 8)
        return FALSE;
    *base = (uintptr_t)dib->bits.ptr;
    *size = (uint64_t)(uint32_t)dib->stride * (uint32_t)dib->height;
    return *size <= UINTPTR_MAX - *base;
}

static BOOL kwfex_kdf1_driver_rect( const RECT *r, int width, int height )
{
    return r->left >= 0 && r->top >= 0 && r->right > r->left && r->bottom > r->top &&
           r->right <= width && r->bottom <= height;
}

static BOOL kwfex_kdf1_driver_intersects( const RECT *a, const RECT *b )
{
    return a->left < b->right && b->left < a->right &&
           a->top < b->bottom && b->top < a->bottom;
}

/* -1 means not accepted: the caller may use the original Wine entrypoint.
 * Once submit is called, return only TRUE/FALSE and never replay on x86. */
static int kwfex_kdf1_driver_try( PHYSDEV dst_dev, struct bitblt_coords *dst,
                                  PHYSDEV src_dev, struct bitblt_coords *src,
                                  DWORD rop, const BLENDFUNCTION *blend )
{
    dibdrv_physdev *pdev, *spdev;
    const dib_info *ddib, *sdib;
    struct clipped_rects clipped;
    kwfex_dibdrv_drv_req_v1 pair[2], *records;
    uint64_t dbase, sbase, dsize, ssize;
    int64_t ox, oy;
    BOOL self, same_geometry;
    int i, j, ret = -1;

    if (!dst_dev || !src_dev || !dst || !src || dst_dev->funcs != &dib_driver ||
        src_dev->funcs != &dib_driver || !kwfex_kdf1_ready()) return -1;
    if (dst->width <= 0 || dst->height <= 0 || src->width != dst->width ||
        src->height != dst->height || ((dst->layout | src->layout) & LAYOUT_RTL) ||
        (blend ? (blend->BlendOp != AC_SRC_OVER || blend->BlendFlags || blend->AlphaFormat > AC_SRC_ALPHA)
               : rop != SRCCOPY)) return -1;
    pdev = get_dibdrv_pdev( dst_dev );
    spdev = get_dibdrv_pdev( src_dev );
    ddib = &pdev->dib;
    sdib = &spdev->dib;
    if (!kwfex_kdf1_driver_surface( ddib, &dbase, &dsize ) ||
        !kwfex_kdf1_driver_surface( sdib, &sbase, &ssize ) ||
        !kwfex_kdf1_driver_rect( &dst->visrect, ddib->width, ddib->height ) ||
        !kwfex_kdf1_driver_rect( &src->visrect, sdib->width, sdib->height )) return -1;

    ox = (int64_t)src->visrect.left - dst->visrect.left;
    oy = (int64_t)src->visrect.top - dst->visrect.top;
    if ((int64_t)dst->visrect.right + ox != src->visrect.right ||
        (int64_t)dst->visrect.bottom + oy != src->visrect.bottom) return -1;
    self = dbase == sbase;
    same_geometry = ddib->width == sdib->width && ddib->height == sdib->height && ddib->stride == sdib->stride;
    if (self ? (!!blend || !same_geometry) : (dbase < sbase + ssize && sbase < dbase + dsize)) return -1;
    /* The selective provider leaves common operations to the existing Wine
     * primitive hook, which submits KPF1. No KDF1 request has been accepted. */
    if (kwfex_kdf1_selective_ready() && same_geometry && (self || (!ox && !oy))) return -1;
    if (!same_geometry)
    {
#ifdef KWFEX_KDF_FLAG_SOURCE_GEOMETRY
        if (!kwfex_kdf1_geometry_ready() || dsize > INT32_MAX || ssize > INT32_MAX ||
            ox < INT32_MIN || ox > INT32_MAX || oy < INT32_MIN || oy > INT32_MAX) return -1;
#else
        return -1;
#endif
    }
    else
    {
        /* Preserve the existing packed-row contract for the older flags. */
        if ((uint64_t)ddib->width * 4 != (uint32_t)ddib->stride) return -1;
        if (!self && (ox || oy))
        {
#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
            /* The shared Wine TU checks the provider's copy and blend
             * capabilities before accepting the operation. */
            if ((blend ? !kwfex_kdf1_blend_offset_ready() : !kwfex_kdf1_source_offset_ready()) ||
                dsize > INT32_MAX || ox < INT32_MIN || ox > INT32_MAX ||
                oy < INT32_MIN || oy > INT32_MAX) return -1;
#else
            return -1;
#endif
        }
    }

    if (!get_clipped_rects( ddib, &dst->visrect, pdev->clip, &clipped )) return -1;
    if (clipped.count < 1 || clipped.count > KWFEX_KDF1_DRIVER_MAX_RECTS ||
        (!blend && clipped.count != 1)) goto done;
    for (i = 0; i < clipped.count; ++i)
    {
        const RECT *r = &clipped.rects[i];
        if (!kwfex_kdf1_driver_rect( r, ddib->width, ddib->height ) ||
            r->left < dst->visrect.left || r->top < dst->visrect.top ||
            r->right > dst->visrect.right || r->bottom > dst->visrect.bottom ||
            (int64_t)r->left + ox < 0 || (int64_t)r->top + oy < 0 ||
            (int64_t)r->right + ox > sdib->width || (int64_t)r->bottom + oy > sdib->height)
            goto done;
        for (j = 0; j < i; ++j)
            if (kwfex_kdf1_driver_intersects( r, &clipped.rects[j] )) goto done;
    }

    records = clipped.count <= 2 ? pair : malloc( (size_t)clipped.count * sizeof(*records) );
    if (!records) goto done;
    for (i = 0; i < clipped.count; ++i)
    {
        const RECT *r = &clipped.rects[i];
        kwfex_dibdrv_drv_req_v1 zero = {0};
        records[i] = zero;
        records[i].magic = KWFEX_DIBDRV_DRV_MAGIC;
        records[i].version = KWFEX_DIBDRV_DRV_VERSION;
        records[i].op = blend ? KWFEX_KDF_OP_ALPHABLEND : KWFEX_KDF_OP_BITBLT;
        records[i].dst_va = dbase;
        records[i].src_va = sbase;
        records[i].w = ddib->width;
        records[i].h = ddib->height;
        records[i].stride = ddib->stride;
        records[i].l = r->left;
        records[i].t = r->top;
        records[i].r = r->right;
        records[i].b = r->bottom;
        if (blend)
        {
            records[i].const_alpha = blend->SourceConstantAlpha;
            records[i].alpha_fmt = blend->AlphaFormat;
        }
        else
        {
            records[i].rop = rop;
            if (self)
            {
                records[i].flags = KWFEX_KDF_FLAG_SELF_COPY;
                records[i].reserved[0] = (uint32_t)ox;
                records[i].reserved[1] = (uint32_t)oy;
            }
        }
#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
        if (same_geometry && !self && (ox || oy))
        {
            records[i].flags = KWFEX_KDF_FLAG_SOURCE_OFFSET;
            records[i].reserved[0] = (uint32_t)ox;
            records[i].reserved[1] = (uint32_t)oy;
        }
#endif
#ifdef KWFEX_KDF_FLAG_SOURCE_GEOMETRY
        if (!same_geometry)
        {
            records[i].flags = KWFEX_KDF_FLAG_SOURCE_GEOMETRY;
            records[i].reserved[0] = (uint32_t)ox;
            records[i].reserved[1] = (uint32_t)oy;
            records[i].reserved[2] = (uint32_t)sdib->width;
            records[i].reserved[3] = (uint32_t)sdib->height;
            records[i].reserved[4] = (uint32_t)sdib->stride;
        }
#endif
    }
    ret = !kwfex_kdf1_submit( records, clipped.count );
    if (ret) add_clipped_bounds( pdev, &dst->visrect, pdev->clip );
    if (records != pair) free( records );
done:
    free_clipped_rects( &clipped );
    return ret;
}

static BOOL kwfex_kdf1_stretch_blt( PHYSDEV dst_dev, struct bitblt_coords *dst,
                                    PHYSDEV src_dev, struct bitblt_coords *src, DWORD rop )
{
    int ret = kwfex_kdf1_driver_try( dst_dev, dst, src_dev, src, rop, NULL );
    if (ret < 0) return dibdrv_StretchBlt( dst_dev, dst, src_dev, src, rop );
    return ret;
}

static BOOL kwfex_kdf1_alpha_blend( PHYSDEV dst_dev, struct bitblt_coords *dst,
                                    PHYSDEV src_dev, struct bitblt_coords *src, BLENDFUNCTION blend )
{
    int ret = kwfex_kdf1_driver_try( dst_dev, dst, src_dev, src, 0, &blend );
    if (ret < 0) return dibdrv_AlphaBlend( dst_dev, dst, src_dev, src, blend );
    if (!ret) RtlSetLastWin32Error( ERROR_GEN_FAILURE );
    return ret;
}

#endif /* KWFEX_KDF1_DRIVER_H */
