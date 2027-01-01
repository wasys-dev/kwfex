/* SPDX-License-Identifier: MIT
 * Shared opt-in KTX1 guest helper for Windows x86-64 PE profiling workloads.
 * Uses ABI 10 CPUID leaf 0x4b575843 ("KWXC") via abi10_coarse_guest_v1.h.
 */
#ifndef KWFEX_REAL_APP_KTX1_GUEST_HELPER_H
#define KWFEX_REAL_APP_KTX1_GUEST_HELPER_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "abi10_coarse_guest_v1.h"

static int ktx1_load_default_font(const char *override_path, uint64_t *out_face,
                                  uint8_t **out_buf, uint32_t *out_len) {
    const char *candidates[4];
    int n_cand = 0;
    if (override_path && override_path[0]) candidates[n_cand++] = override_path;
    candidates[n_cand++] = "C:\\windows\\Fonts\\cour.ttf";
    candidates[n_cand++] = "Z:\\usr\\share\\fonts\\truetype\\dejavu\\DejaVuSansMono.ttf";
    candidates[n_cand++] = "Z:\\usr\\share\\fonts\\truetype\\liberation\\LiberationMono-Regular.ttf";

    for (int i = 0; i < n_cand; ++i) {
        FILE *fp = fopen(candidates[i], "rb");
        if (!fp) continue;
        if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); continue; }
        long sz = ftell(fp);
        if (sz <= 0 || (uint64_t)sz > (uint64_t)KTX1_MAX_FONT_SIZE) { fclose(fp); continue; }
        if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); continue; }
        uint8_t *buf = (uint8_t *)malloc((size_t)sz);
        if (!buf) { fclose(fp); return -2; }
        size_t got = fread(buf, 1, (size_t)sz, fp);
        fclose(fp);
        if (got != (size_t)sz) { free(buf); continue; }

        uint64_t face = 0u;
        int32_t rc = kwfex_abi10_coarse_call(
            KWFEX_COARSE_OP_KTX1_LOAD_FONT,
            (uint64_t)(uintptr_t)buf,
            (uint64_t)(uintptr_t)&face,
            (uint32_t)sz);
        if (rc != 0 || face == 0u) {
            fprintf(stderr, "KTX1_LOAD_FONT failed path=%s rc=%d\n", candidates[i], (int)rc);
            free(buf);
            return rc != 0 ? (int)rc : -3;
        }
        *out_face = face;
        *out_buf = buf;
        *out_len = (uint32_t)sz;
        return 0;
    }
    fprintf(stderr, "KTX1_LOAD_FONT: no readable TTF font found\n");
    return -1;
}

static int32_t ktx1_draw_ascii_run(uint64_t face, uint32_t pixel_size, uint32_t fg_argb,
                                   int x, int y, const char *str, int len,
                                   uint32_t *dib_bits, uint32_t dib_w, uint32_t dib_h,
                                   uint32_t *out_glyphs, uint32_t *out_hits, uint32_t *out_misses) {
    if (len <= 0) return 0;
    if ((uint32_t)len > KTX1_MAX_ITEMS) len = (int)KTX1_MAX_ITEMS;

    struct ktx1_glyph_item_v1 items[KTX1_MAX_ITEMS];
    int adv_x = (int)((pixel_size * 3u) / 5u);
    if (adv_x < 6) adv_x = 6;
    int base_y = y + (int)((pixel_size * 4u) / 5u);
    for (int i = 0; i < len; ++i) {
        items[i].codepoint = (uint32_t)(unsigned char)str[i];
        items[i].pen_x = x + i * adv_x;
        items[i].pen_y = base_y;
        items[i].flags = 0u;
    }

    struct ktx1_text_run_req_v1 req;
    memset(&req, 0, sizeof(req));
    req.magic = KTX1_MAGIC;
    req.version = KTX1_VERSION;
    req.item_count = (uint32_t)len;
    req.pixel_size = pixel_size;
    req.face_handle = face;
    req.items_va = (uint64_t)(uintptr_t)items;
    req.fg_argb = fg_argb;
    req.dst_fmt = KTX1_FMT_BGRA;
    req.clip_x0 = 0;
    req.clip_y0 = 0;
    req.clip_x1 = (int32_t)dib_w;
    req.clip_y1 = (int32_t)dib_h;
    req.dst_dib_va = (uint64_t)(uintptr_t)dib_bits;
    req.dst_width = dib_w;
    req.dst_height = dib_h;
    req.dst_stride = dib_w * 4u;

    int32_t rc = kwfex_abi10_coarse_call(
        KWFEX_COARSE_OP_KTX1_RENDER_RUN,
        (uint64_t)(uintptr_t)&req,
        0u, 0u);
    if (rc != 0) {
        fprintf(stderr, "KTX1_RENDER_RUN failed len=%d rc=%d\n", len, (int)rc);
        return rc;
    }
    if (out_glyphs) *out_glyphs += req.out_glyphs_drawn;
    if (out_hits) *out_hits += req.out_cache_hits;
    if (out_misses) *out_misses += req.out_cache_misses;
    return 0;
}

static void ktx1_done_font(uint64_t face, uint8_t *buf) {
    if (face != 0u) {
        (void)kwfex_abi10_coarse_call(KWFEX_COARSE_OP_KTX1_DONE_FACE, 0u, face, 0u);
    }
    free(buf);
}

#endif /* KWFEX_REAL_APP_KTX1_GUEST_HELPER_H */
