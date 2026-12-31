/* SPDX-License-Identifier: MIT */
#include <cstdint>
#include <cstring>
#include <cstdio>

#include "guest_transport.h"
#include "kwfex_zlib_contract.h"

extern "C" void kwfex_guest_set_transport(
    kwfex_zlib_guest_transport_fn fn, void *user);

namespace {
constexpr uint64_t kCpuidLeaf = UINT64_C(0x40004b57);
constexpr uint64_t kCpuidMagic = UINT64_C(0x4b564b32);
constexpr uint32_t kCallMagic = UINT32_C(0x4b574654);
constexpr uint32_t kCallVersion = 1u;

struct CallEnvelope {
  uint32_t magic;
  uint32_t version;
  uint32_t op_id;
  uint32_t args_bytes;
  uint64_t args_va;
  uint64_t result_va;
};
static_assert(sizeof(CallEnvelope) == 32u, "#96 call envelope layout");

struct ZlibWireArgs {
  uint8_t thunk_sha256[32];
  kwfex_ft_zlib_uncompress_args_v1 args;
};
static_assert(sizeof(ZlibWireArgs) == 64u, "zlib op-3 arguments are 64 bytes");

uint64_t g_calls = 0u;
uint64_t g_faults = 0u;
uint64_t g_fallbacks = 0u;

int live_transport(void *, uint32_t op_id, const uint8_t thunk_sha256[32],
                   const kwfex_ft_zlib_uncompress_args_v1 *args,
                   int *out_zlib_rc, kwfex_ft_zlib_result_v1 *out_result) {
  if (op_id != KWFEX_FT_OP_ZLIB_UNCOMPRESS || !thunk_sha256 || !args ||
      !out_zlib_rc || !out_result)
    return static_cast<int>(KWFEX_FT_ERR_INVALID_ARG);
  ZlibWireArgs wire{};
  std::memcpy(wire.thunk_sha256, thunk_sha256, sizeof(wire.thunk_sha256));
  wire.args = *args;
  /* The live CPUID transport may overwrite caller-saved registers beyond the
   * architectural CPUID outputs. Keep callback destinations in memory across
   * the boundary, then reload them instead of trusting a register-held pointer. */
  volatile uintptr_t saved_result_address =
      reinterpret_cast<uintptr_t>(out_result);
  volatile uintptr_t saved_zlib_rc_address =
      reinterpret_cast<uintptr_t>(out_zlib_rc);
  CallEnvelope envelope{kCallMagic, kCallVersion, KWFEX_FT_OP_ZLIB_UNCOMPRESS,
                        static_cast<uint32_t>(sizeof(wire)),
                        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&wire)),
                        static_cast<uint64_t>(saved_result_address)};
  uint64_t rax = kCpuidLeaf;
  uint64_t rbx = KWFEX_FT_OP_ZLIB_UNCOMPRESS;
  uint64_t rcx = kCpuidMagic;
  uint64_t rdx = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&envelope));
  uint64_t rsi = envelope.result_va;
  uint64_t rdi = 2u; /* #96 host dispatch arm: checked Mixed MM */
  asm volatile("cpuid"
               : "+a"(rax), "+b"(rbx), "+c"(rcx), "+d"(rdx),
                 "+S"(rsi), "+D"(rdi)
               :
               : "r8", "r9", "memory");
  ++g_calls;
  const int status = static_cast<int>(static_cast<uint32_t>(rax));
  auto *result_after_transport = reinterpret_cast<kwfex_ft_zlib_result_v1 *>(
      saved_result_address);
  auto *zlib_rc_after_transport = reinterpret_cast<int *>(saved_zlib_rc_address);
  int32_t result_zlib_rc = -97;
  std::fprintf(stderr,
               "KWFEX_ZLIB_GUEST_CPUID_RETURN status=%d result_ptr=%p zlib_rc_ptr=%p\n",
               status, static_cast<void *>(result_after_transport),
               static_cast<void *>(zlib_rc_after_transport));
  if (status == static_cast<int>(KWFEX_FT_OK)) {
    uint32_t committed = 0u;
    uint32_t magic = 0u;
    uint32_t op_id = 0u;
    int32_t count_a = 0;
    std::memcpy(&committed, reinterpret_cast<const uint8_t *>(result_after_transport) + 0u, sizeof(committed));
    std::memcpy(&magic, reinterpret_cast<const uint8_t *>(result_after_transport) + 8u, sizeof(magic));
    std::memcpy(&op_id, reinterpret_cast<const uint8_t *>(result_after_transport) + 12u, sizeof(op_id));
    std::memcpy(&count_a, reinterpret_cast<const uint8_t *>(result_after_transport) + 16u, sizeof(count_a));
    std::fprintf(stderr,
                 "KWFEX_ZLIB_GUEST_RESULT committed=%u magic=%08x op=%u count_a=%d\n",
                 committed, magic, op_id, count_a);
    result_zlib_rc = count_a;
  }
  if (status == static_cast<int>(KWFEX_FT_ERR_GUEST_FAULT))
    ++g_faults;
  if (status == static_cast<int>(KWFEX_FT_ERR_FALLBACK_UNSUPPORTED))
    ++g_fallbacks;
  if (status == static_cast<int>(KWFEX_FT_OK))
    *zlib_rc_after_transport = result_zlib_rc;
  else
    *zlib_rc_after_transport = -97;
  return status;
}
} // namespace

extern "C" void kwfex_zlib_live_enable_transport(void) {
  kwfex_guest_set_transport(live_transport, nullptr);
}

extern "C" void kwfex_zlib_live_disable_transport(void) {
  kwfex_guest_set_transport(nullptr, nullptr);
}

extern "C" uint64_t kwfex_zlib_live_transport_calls(void) { return g_calls; }
extern "C" uint64_t kwfex_zlib_live_transport_faults(void) { return g_faults; }
extern "C" uint64_t kwfex_zlib_live_transport_fallbacks(void) { return g_fallbacks; }
