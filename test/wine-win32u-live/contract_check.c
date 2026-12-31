/* SPDX-License-Identifier: MIT */
#include <stdio.h>
#include "kwfex_wine_dib_blend_contract_v1.h"

int main(void) {
    printf("Z2_WINE_DIB_CONTRACT_V1_OK op=%u v8888=%u v32=%u surf=%zu rect=%zu req=%zu\n",
           KWFEX_FT_OP_WINE_DIB_BLEND_RECTS,
           KWFEX_WINE_DIB_BLEND_8888,
           KWFEX_WINE_DIB_BLEND_32,
           sizeof(struct kwfex_wine_dib_surface_v1),
           sizeof(struct kwfex_wine_rect_v1),
           sizeof(struct kwfex_wine_blend_req_v1));
    return 0;
}
