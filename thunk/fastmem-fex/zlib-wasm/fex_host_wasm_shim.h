/* SPDX-License-Identifier: MIT */
/*
 * Freestanding wasm32-unknown-unknown shim providing the minimal layout &
 * loader symbols referenced by unmodified FEX thunkgen-generated
 * thunkgen_host_libz_kwfex.inl (from #102 @ 19cb423a, FEX @ 77f89219).
 *
 * IMPORTANT: Intentionally compiled WITHOUT -DIS_32BIT_THUNK so guest_layout<T*>
 * preserves full x86 LP64 64-bit wire width (uint64_t) on wasm32!
 * Zero libc++, zero libdl, zero WASI imports.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define RTLD_GLOBAL 0
#define RTLD_LAZY   0

template<typename T>
struct __attribute__((packed)) guest_layout {
  using type = T;
  type data;
  guest_layout &operator=(const T from) {
    data = from;
    return *this;
  }
};

template<typename T>
struct __attribute__((packed)) host_layout {
  using type = T;
  T data;
  host_layout() = default;
  explicit host_layout(T v) : data(v) {}
  explicit host_layout(guest_layout<T> g) : data(g.data) {}
};

template<typename T>
inline host_layout<T> to_host_layout(T v) {
  return host_layout<T>(v);
}

template<typename T>
inline guest_layout<T> to_guest(host_layout<T> h) {
  guest_layout<T> g{};
  g.data = h.data;
  return g;
}

template<typename T>
inline T unwrap_host(host_layout<T> h) {
  return h.data;
}

/* Full 64-bit guest VA width preserved on wasm32 wire! */
template<typename T>
struct guest_layout<T *> {
  using type = uint64_t;
  type data;
};

template<typename T>
struct guest_layout<T * const> {
  using type = uint64_t;
  type data;
};

struct ExportEntry {
  uint8_t *sha256;
  void (*fn)(void *);
};

/* Stub loader hooks for the emitted (and never called) fexldr_init_libz_kwfex(). */
inline void *dlopen(const char *, int) { return nullptr; }
inline void *dlsym_default(void *, const char *) { return nullptr; }

#define EXPORTS(name)                       \
  extern "C" {                              \
  ExportEntry *fexthunks_exports_##name() { \
    return exports;                         \
  }                                         \
  }
