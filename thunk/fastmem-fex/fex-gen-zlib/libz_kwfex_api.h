/* SPDX-License-Identifier: MIT */
/*
 * Minimal C signature header fed to real FEX ThunkLibs/Generator (thunkgen @ 77f89219).
 * Matches x86-64 Linux SysV zlib::uncompress(Bytef*, uLongf*, const Bytef*, uLong).
 */
#pragma once

#include <stdint.h>

extern "C" {
int uncompress(uint8_t* dest, uint64_t* destLen, const uint8_t* source, uint64_t sourceLen);
}
