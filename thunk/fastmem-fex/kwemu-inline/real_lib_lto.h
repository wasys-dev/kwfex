/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_REAL_LIB_LTO_H
#define KWFEX_REAL_LIB_LTO_H

#include <stdint.h>

#define KWFEX_REAL_LIB_INPUT_BYTES 65536u
#define KWFEX_REAL_LIB_MEASURED_ROUNDS 64u
#define KWFEX_REAL_LIB_OUTPUT_BYTES KWFEX_REAL_LIB_INPUT_BYTES

int32_t kwfex_real_lib_lto_native(const uint8_t *source, uint8_t *output,
				  uint32_t rounds);

#endif
