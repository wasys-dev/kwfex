/* SPDX-License-Identifier: MIT */
/*
 * FEX ThunkLibs interface definition for zlib::uncompress.
 * Consumed directly by pinned FEX-Emu/FEX @ 77f89219 ThunkLibs/Generator/thunkgen
 * to emit thunkgen_guest_libz_kwfex.inl and thunkgen_host_libz_kwfex.inl.
 */
#include <common/GeneratorInterface.h>

#include "libz_kwfex_api.h"

template<auto>
struct fex_gen_config {};

template<typename>
struct fex_gen_type {};

template<auto, int, typename>
struct fex_gen_param {};

template<>
struct fex_gen_config<uncompress> : fexgen::custom_host_impl {};

template<>
struct fex_gen_param<uncompress, 0, uint8_t*> : fexgen::ptr_passthrough {};

template<>
struct fex_gen_param<uncompress, 1, uint64_t*> : fexgen::ptr_passthrough {};

template<>
struct fex_gen_param<uncompress, 2, const uint8_t*> : fexgen::ptr_passthrough {};
