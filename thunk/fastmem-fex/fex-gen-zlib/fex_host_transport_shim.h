/* SPDX-License-Identifier: MIT */
/*
 * Handwritten MIT host shim providing minimal guest_layout<T>, ExportEntry,
 * and EXPORTS(name) definitions needed by unmodified thunkgen_host_libz_kwfex.inl.
 * Keeps host thunk library completely free of FEX::HLE / libdl dependencies.
 */
#pragma once

#include <cstdint>
#include <type_traits>

template<typename T>
struct __attribute__((packed)) guest_layout {
  using type = std::enable_if_t<!std::is_pointer_v<T>, T>;
  type data;
  guest_layout &operator=(const T from) {
    data = from;
    return *this;
  }
};

template<typename T>
struct guest_layout<T *> {
#ifdef IS_32BIT_THUNK
  using type = uint32_t;
#else
  using type = uint64_t;
#endif
  type data;
};

template<typename T>
struct guest_layout<T * const> {
#ifdef IS_32BIT_THUNK
  using type = uint32_t;
#else
  using type = uint64_t;
#endif
  type data;
};

struct ExportEntry {
  uint8_t *sha256;
  void (*fn)(void *);
};

#define EXPORTS(name)                       \
  extern "C" {                              \
  ExportEntry *fexthunks_exports_##name() { \
    return exports;                         \
  }                                         \
  }
