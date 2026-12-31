/* SPDX-License-Identifier: MIT */
/* One synchronous host call through H3's pinned generated host thunk. */
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

#include "kwfex_zlib_contract.h"

extern "C" int kwfex_host_dispatch_uncompress(
    const uint8_t thunk_sha256[32],
    const kwfex_ft_zlib_uncompress_args_v1 *args,
    const kwfex_gva_ops_t *mm,
    kwfex_ft_zlib_result_v1 *out_result,
    int *out_zlib_rc);

namespace {
constexpr uint32_t kRequestMagic = UINT32_C(0x31575a4b); /* KZW1 */
constexpr uint32_t kReplyMagic = UINT32_C(0x31525a4b);   /* KZR1 */
constexpr uint64_t kMaxSource = UINT64_C(262144);
constexpr uint64_t kMaxDest = UINT64_C(1048576);

bool read_exact(void *dst, size_t bytes) {
  return std::fread(dst, 1u, bytes, stdin) == bytes;
}

bool write_exact(const void *src, size_t bytes) {
  return std::fwrite(src, 1u, bytes, stdout) == bytes;
}

uint64_t get64le(const uint8_t *p) {
  uint64_t value = 0u;
  for (unsigned i = 0u; i < 8u; ++i)
    value |= static_cast<uint64_t>(p[i]) << (i * 8u);
  return value;
}

uint32_t get32le(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8u) |
         (static_cast<uint32_t>(p[2]) << 16u) |
         (static_cast<uint32_t>(p[3]) << 24u);
}

void put32le(uint8_t *p, uint32_t value) {
  for (unsigned i = 0u; i < 4u; ++i)
    p[i] = static_cast<uint8_t>(value >> (i * 8u));
}

void put64le(uint8_t *p, uint64_t value) {
  for (unsigned i = 0u; i < 8u; ++i)
    p[i] = static_cast<uint8_t>(value >> (i * 8u));
}

struct GuestImage {
  uint64_t dest_va = 0u;
  uint64_t dest_len_va = 0u;
  uint64_t source_va = 0u;
  uint64_t source_len = 0u;
  uint64_t dest_cap = 0u;
  uint64_t updated_len = 0u;
  std::vector<uint8_t> source;
  std::vector<uint8_t> dest;
};

uint32_t load_u64(void *opaque, uint64_t va, uint64_t *out) {
  auto *image = static_cast<GuestImage *>(opaque);
  if (!image || !out || va != image->dest_len_va)
    return KWFEX_GVA_ST_FAULT_UNMAPPED;
  *out = image->dest_cap;
  return KWFEX_GVA_ST_OK;
}

uint32_t store_u64(void *opaque, uint64_t va, uint64_t value) {
  auto *image = static_cast<GuestImage *>(opaque);
  if (!image || va != image->dest_len_va)
    return KWFEX_GVA_ST_FAULT_UNMAPPED;
  image->updated_len = value;
  return KWFEX_GVA_ST_OK;
}

uint32_t read_span(void *opaque, uint64_t va, void *dst, uint64_t len) {
  auto *image = static_cast<GuestImage *>(opaque);
  if (!image || (!dst && len != 0u) || va < image->source_va ||
      len > UINT64_MAX - va || va - image->source_va > image->source_len ||
      len > image->source_len - (va - image->source_va))
    return KWFEX_GVA_ST_FAULT_UNMAPPED;
  if (len != 0u)
    std::memcpy(dst, image->source.data() + static_cast<size_t>(va - image->source_va),
                static_cast<size_t>(len));
  return KWFEX_GVA_ST_OK;
}

uint32_t write_span(void *opaque, uint64_t va, const void *src, uint64_t len) {
  auto *image = static_cast<GuestImage *>(opaque);
  if (!image || (!src && len != 0u) || va < image->dest_va ||
      len > UINT64_MAX - va || va - image->dest_va > image->dest_cap ||
      len > image->dest_cap - (va - image->dest_va))
    return KWFEX_GVA_ST_FAULT_PROT;
  if (len != 0u)
    std::memcpy(image->dest.data() + static_cast<size_t>(va - image->dest_va),
                src, static_cast<size_t>(len));
  return KWFEX_GVA_ST_OK;
}
} // namespace

int main() {
  uint8_t header[4];
  uint8_t hash[32];
  uint8_t args_wire[40];
  if (!read_exact(header, sizeof(header)) || get32le(header) != kRequestMagic ||
      !read_exact(hash, sizeof(hash)) || !read_exact(args_wire, sizeof(args_wire)))
    return 2;

  GuestImage image;
  image.dest_va = get64le(args_wire + 0u);
  image.dest_len_va = get64le(args_wire + 8u);
  image.source_va = get64le(args_wire + 16u);
  image.source_len = get64le(args_wire + 24u);
  image.dest_cap = get64le(args_wire + 32u);
  image.updated_len = image.dest_cap;
  if (image.source_len > kMaxSource || image.dest_cap > kMaxDest ||
      image.source_len > static_cast<uint64_t>(std::numeric_limits<size_t>::max()) ||
      image.dest_cap > static_cast<uint64_t>(std::numeric_limits<size_t>::max()))
    return 3;
  image.source.resize(static_cast<size_t>(image.source_len));
  image.dest.assign(static_cast<size_t>(image.dest_cap), UINT8_C(0xa5));
  if (!image.source.empty() && !read_exact(image.source.data(), image.source.size()))
    return 4;

  const kwfex_ft_zlib_uncompress_args_v1 args{
      image.dest_va, image.dest_len_va, image.source_va, image.source_len};
  const kwfex_gva_ops_t mm{&image, load_u64, store_u64, read_span, write_span};
  kwfex_ft_zlib_result_v1 result{};
  int zlib_rc = -999;
  const int transport_rc = kwfex_host_dispatch_uncompress(
      hash, &args, &mm, &result, &zlib_rc);

  uint8_t reply[96]{};
  put32le(reply + 0u, kReplyMagic);
  put32le(reply + 4u, static_cast<uint32_t>(transport_rc));
  put32le(reply + 8u, static_cast<uint32_t>(zlib_rc));
  put64le(reply + 16u, image.updated_len);
  const uint64_t output_bytes =
      (transport_rc == static_cast<int>(KWFEX_FT_OK) && zlib_rc == 0)
          ? result.total_bytes
          : 0u;
  put64le(reply + 24u, output_bytes);
  std::memcpy(reply + 32u, &result, sizeof(result));
  if (!write_exact(reply, sizeof(reply)))
    return 5;
  if (output_bytes > image.dest.size() ||
      (output_bytes != 0u && !write_exact(image.dest.data(), static_cast<size_t>(output_bytes))))
    return 6;
  std::fflush(stdout);
  return 0;
}
