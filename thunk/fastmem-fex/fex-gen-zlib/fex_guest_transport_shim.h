/* SPDX-License-Identifier: MIT */
/*
 * Handwritten MIT transport shim replacing FEX's AArch64-host `.byte 0x0f, 0x3f`
 * MAKE_THUNK opcode with kwfex's #96 @ 68c381da transport callback.
 * Allows unmodified thunkgen_guest_libz_kwfex.inl to compile and execute natively.
 */
#pragma once

#include <array>
#include <cstdint>

#include "common/PackedArguments.h"
#include "kwfex_zlib_contract.h"

#define THUNK_ABI
#if defined(__clang__)
#define FEX_PACKFN_LINKAGE
#else
#define FEX_PACKFN_LINKAGE static
#endif

constexpr uint8_t kwfex_hex_val(char c) {
  if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
  if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
  if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
  return 0u;
}

constexpr std::array<uint8_t, 32> kwfex_parse_thunk_hash(const char *s) {
  std::array<uint8_t, 32> out{};
  size_t idx = 0u;
  size_t i = 0u;
  while (s[i] != '\0' && idx < 32u) {
    if (s[i] == '0' && (s[i + 1u] == 'x' || s[i + 1u] == 'X')) {
      i += 2u;
      uint8_t v = 0u;
      while ((s[i] >= '0' && s[i] <= '9') ||
             (s[i] >= 'a' && s[i] <= 'f') ||
             (s[i] >= 'A' && s[i] <= 'F')) {
        v = static_cast<uint8_t>((v << 4u) | kwfex_hex_val(s[i]));
        ++i;
      }
      out[idx++] = v;
    } else {
      ++i;
    }
  }
  return out;
}

extern void kwfex_guest_invoke_thunk_uncompress(
    const uint8_t sha256[32],
    void *packed_args);

#define MAKE_THUNK(lib, name, hash_str)                                                \
  static constexpr std::array<uint8_t, 32> kwfex_thunk_hash_##lib##_##name =           \
      kwfex_parse_thunk_hash(hash_str);                                                \
  static int fexthunks_##lib##_##name(void *args) {                                    \
    kwfex_guest_invoke_thunk_uncompress(kwfex_thunk_hash_##lib##_##name.data(), args); \
    return 0;                                                                          \
  }
