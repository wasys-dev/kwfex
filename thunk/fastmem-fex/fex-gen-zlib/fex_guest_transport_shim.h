/* SPDX-License-Identifier: MIT */
/*
 * Handwritten MIT transport shim replacing FEX's AArch64-host `.byte 0x0f, 0x3f`
 * MAKE_THUNK opcode with kwfex's #96 @ 68c381da transport callback.
 * Allows unmodified thunkgen_guest_libz_kwfex.inl to compile and execute natively.
 */
#pragma once

#include <cstdint>

#include "common/PackedArguments.h"
#include "kwfex_zlib_contract.h"

#define THUNK_ABI
#if defined(__clang__)
#define FEX_PACKFN_LINKAGE
#else
#define FEX_PACKFN_LINKAGE static
#endif

extern void kwfex_guest_invoke_thunk_uncompress(
    const uint8_t sha256[32],
    void *packed_args);

#define MAKE_THUNK(lib, name, hash_csv)                                        \
  static const uint8_t kwfex_thunk_hash_##lib##_##name[32] = { hash_csv };     \
  static int fexthunks_##lib##_##name(void *args) {                            \
    kwfex_guest_invoke_thunk_uncompress(kwfex_thunk_hash_##lib##_##name, args);\
    return 0;                                                                  \
  }
