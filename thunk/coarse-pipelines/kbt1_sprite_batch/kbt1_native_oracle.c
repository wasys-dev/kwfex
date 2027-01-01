/* SPDX-License-Identifier: MIT
 *
 * Native x86-64 reference oracle for KBT1 whole-frame 2D sprite/tilemap batch.
 * Synthesizes a 128x128 RGBA8 sprite/tile atlas and runs a 64-command frame
 * (background clear, 32 opaque tiles, 24 alpha-over sprites, 7 const-alpha
 * particles/shadows + HUD solid rect) into a 512x256 BGRA framebuffer!
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kbt1_contract_v1.h"

static void blend_px(uint8_t *dst, uint8_t sr, uint8_t sg, uint8_t sb, uint8_t eff_a) {
  if (!eff_a) return;
  const uint32_t inv_a = 255u - (uint32_t)eff_a;
  const uint32_t db = dst[0], dg = dst[1], dr = dst[2], da = dst[3];
  dst[2] = (uint8_t)(((uint32_t)sr * eff_a + dr * inv_a + 127u) / 255u);
  dst[1] = (uint8_t)(((uint32_t)sg * eff_a + dg * inv_a + 127u) / 255u);
  dst[0] = (uint8_t)(((uint32_t)sb * eff_a + db * inv_a + 127u) / 255u);
  dst[3] = (uint8_t)((uint32_t)eff_a + (da * inv_a + 127u) / 255u);
}

static int write_all(const char *path, const void *buf, size_t n) {
  FILE *fp = fopen(path, "wb");
  if (!fp) return 1;
  if (fwrite(buf, 1, n, fp) != n) { fclose(fp); return 1; }
  fclose(fp);
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: %s <out_atlas.rgba> <out_cmds.bin> <out_frame.bgra>\n", argv[0]);
    return 2;
  }
  const uint32_t AW = 128u, AH = 128u, FW = 512u, FH = 256u;
  uint8_t *atlas = (uint8_t *)malloc(AW * AH * 4u);
  for (uint32_t y = 0; y < AH; ++y) {
    for (uint32_t x = 0; x < AW; ++x) {
      uint8_t *p = atlas + (y * AW + x) * 4u;
      uint32_t lx = x & 31u, ly = y & 31u;
      int dx = (int)lx - 16, dy = (int)ly - 16;
      uint32_t d2 = (uint32_t)(dx * dx + dy * dy);
      p[0] = (uint8_t)((x * 3u + y) & 0xffu);
      p[1] = (uint8_t)((y * 3u + x) & 0xffu);
      p[2] = (uint8_t)(((x ^ y) * 5u) & 0xffu);
      p[3] = (y < 64u) ? 255u : (d2 < 120u ? 255u : (d2 < 220u ? (uint8_t)((220u - d2) * 255u / 100u) : 0u));
    }
  }

  struct kbt1_cmd_v1 cmds[64];
  memset(cmds, 0, sizeof(cmds));
  /* cmd 0: full framebuffer clear */
  cmds[0].op = KBT1_CMD_SOLID_RECT;
  cmds[0].dst_x = 0; cmds[0].dst_y = 0;
  cmds[0].width = FW; cmds[0].height = FH;
  cmds[0].color_argb = 0xff141c28u;

  /* cmds 1..32: 32 opaque 32x32 tiles */
  for (uint32_t i = 0; i < 32u; ++i) {
    struct kbt1_cmd_v1 *c = &cmds[1u + i];
    c->op = KBT1_CMD_BLIT_OPAQUE;
    c->dst_x = (int32_t)((i % 8u) * 64u);
    c->dst_y = (int32_t)((i / 8u) * 64u);
    c->width = 32u; c->height = 32u;
    c->src_fmt = KBT1_FMT_RGBA;
    c->src_stride = AW * 4u;
    c->src_x = (i & 3u) * 32u;
    c->src_y = ((i >> 2u) & 1u) * 32u;
    c->src_atlas_w = AW; c->src_atlas_h = AH;
  }

  /* cmds 33..56: 24 alpha-over 32x32 sprites */
  for (uint32_t i = 0; i < 24u; ++i) {
    struct kbt1_cmd_v1 *c = &cmds[33u + i];
    c->op = KBT1_CMD_BLIT_ALPHA_OVER;
    c->dst_x = (int32_t)((i * 21u) % (FW - 32u));
    c->dst_y = (int32_t)((i * 19u + 24u) % (FH - 32u));
    c->width = 32u; c->height = 32u;
    c->src_fmt = KBT1_FMT_RGBA;
    c->src_stride = AW * 4u;
    c->src_x = (i & 3u) * 32u;
    c->src_y = 64u + ((i >> 2u) & 1u) * 32u;
    c->src_atlas_w = AW; c->src_atlas_h = AH;
  }

  /* cmds 57..62: 6 const-alpha sprites (shadows/glows) */
  for (uint32_t i = 0; i < 6u; ++i) {
    struct kbt1_cmd_v1 *c = &cmds[57u + i];
    c->op = KBT1_CMD_BLIT_CONST_ALPHA;
    c->flags = 96u + i * 24u;
    c->dst_x = (int32_t)(30u + i * 76u);
    c->dst_y = 112;
    c->width = 32u; c->height = 32u;
    c->src_fmt = KBT1_FMT_RGBA;
    c->src_stride = AW * 4u;
    c->src_x = (i & 3u) * 32u;
    c->src_y = 64u;
    c->src_atlas_w = AW; c->src_atlas_h = AH;
  }

  /* cmd 63: HUD bar solid rect */
  cmds[63].op = KBT1_CMD_SOLID_RECT;
  cmds[63].dst_x = 16; cmds[63].dst_y = 12;
  cmds[63].width = 180u; cmds[63].height = 18u;
  cmds[63].color_argb = 0xff28a864u;

  uint8_t *fb = (uint8_t *)calloc(FW * FH * 4u, 1u);
  for (uint32_t i = 0; i < 64u; ++i) {
    const struct kbt1_cmd_v1 *c = &cmds[i];
    for (uint32_t r = 0; r < c->height; ++r) {
      int32_t dy = c->dst_y + (int32_t)r;
      if (dy < 0 || dy >= (int32_t)FH) continue;
      for (uint32_t x = 0; x < c->width; ++x) {
        int32_t dx = c->dst_x + (int32_t)x;
        if (dx < 0 || dx >= (int32_t)FW) continue;
        uint8_t *d = fb + ((uint32_t)dy * FW + (uint32_t)dx) * 4u;
        if (c->op == KBT1_CMD_SOLID_RECT) {
          d[0] = (uint8_t)(c->color_argb & 0xffu);
          d[1] = (uint8_t)((c->color_argb >> 8u) & 0xffu);
          d[2] = (uint8_t)((c->color_argb >> 16u) & 0xffu);
          d[3] = (uint8_t)((c->color_argb >> 24u) & 0xffu);
        } else {
          const uint8_t *s = atlas + ((c->src_y + r) * AW + (c->src_x + x)) * 4u;
          if (c->op == KBT1_CMD_BLIT_OPAQUE) {
            d[0] = s[2]; d[1] = s[1]; d[2] = s[0]; d[3] = s[3];
          } else if (c->op == KBT1_CMD_BLIT_ALPHA_OVER) {
            blend_px(d, s[0], s[1], s[2], s[3]);
          } else {
            uint8_t ea = (uint8_t)(((uint32_t)s[3] * (c->flags & 0xffu) + 127u) / 255u);
            blend_px(d, s[0], s[1], s[2], ea);
          }
        }
      }
    }
  }

  if (write_all(argv[1], atlas, AW * AH * 4u) != 0) return 1;
  if (write_all(argv[2], cmds, sizeof(cmds)) != 0) return 1;
  if (write_all(argv[3], fb, FW * FH * 4u) != 0) return 1;
  free(fb); free(atlas);
  return 0;
}
