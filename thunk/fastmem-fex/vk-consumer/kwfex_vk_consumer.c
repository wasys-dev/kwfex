/* SPDX-License-Identifier: MIT */
/*
 * Isolated, bounded real-Vulkan payload consumer & wrapper for
 * FastMem x FEX Thunk V1 (FASTMEM-VK-CONSUMER-CONTRACT-V1.md).
 *
 * Pure MIT, zero external library dependencies.
 */
#include "kwfex_vk_consumer.h"

#include <string.h>

/* ---- Little-endian safe decoders (zero unaligned cast / strict-aliasing UB) ---- */
static uint32_t rd_u32_le(const uint8_t *p) {
  return ((uint32_t)p[0]) |
         ((uint32_t)p[1] << 8u) |
         ((uint32_t)p[2] << 16u) |
         ((uint32_t)p[3] << 24u);
}

static uint64_t rd_u64_le(const uint8_t *p) {
  uint64_t v = 0u;
  for (unsigned i = 0u; i < 8u; ++i) {
    v |= ((uint64_t)p[i]) << (i * 8u);
  }
  return v;
}

/* ---- Pure MIT FIPS 180-4 SHA-256 ---- */
static uint32_t rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32u - n));
}

static void sha256_compute(const uint8_t *data, size_t len, uint8_t out[32]) {
  static const uint32_t K[64] = {
      0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
      0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
      0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
      0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
      0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
      0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
      0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
      0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
  };
  uint32_t h[8] = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
  };
  const uint64_t bit_len = (uint64_t)len * UINT64_C(8);
  size_t pos = 0u;
  uint8_t blk[64];
  int done_pad = 0;

  while (!done_pad) {
    size_t take = 0u;
    if (pos < len) {
      take = len - pos;
      if (take > 64u) take = 64u;
      memcpy(blk, data + pos, take);
      pos += take;
    }
    if (take < 64u) {
      memset(blk + take, 0, 64u - take);
      blk[take] = 0x80u;
      if (take <= 55u) {
        for (unsigned i = 0u; i < 8u; ++i) {
          blk[63u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
        }
        done_pad = 1;
      } else {
        done_pad = 2;
      }
    }
    for (int extra = 0; extra < (done_pad == 2 ? 2 : 1); ++extra) {
      if (extra == 1) {
        memset(blk, 0, 56u);
        for (unsigned i = 0u; i < 8u; ++i) {
          blk[63u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
        }
        done_pad = 1;
      }
      uint32_t w[64];
      for (unsigned i = 0u; i < 16u; ++i) {
        const uint8_t *p = blk + (size_t)i * 4u;
        w[i] = ((uint32_t)p[0] << 24u) |
               ((uint32_t)p[1] << 16u) |
               ((uint32_t)p[2] << 8u) |
               ((uint32_t)p[3]);
      }
      for (unsigned i = 16u; i < 64u; ++i) {
        const uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        const uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
      }
      uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
      uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
      for (unsigned i = 0u; i < 64u; ++i) {
        const uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        const uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + maj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
      }
      h[0] += a;
      h[1] += b;
      h[2] += c;
      h[3] += d;
      h[4] += e;
      h[5] += f;
      h[6] += g;
      h[7] += hh;
    }
  }
  for (unsigned i = 0u; i < 8u; ++i) {
    out[i * 4u + 0u] = (uint8_t)((h[i] >> 24u) & 0xffu);
    out[i * 4u + 1u] = (uint8_t)((h[i] >> 16u) & 0xffu);
    out[i * 4u + 2u] = (uint8_t)((h[i] >> 8u) & 0xffu);
    out[i * 4u + 3u] = (uint8_t)(h[i] & 0xffu);
  }
}

static int digest_equal_ct(const uint8_t a[32], const uint8_t b[32]) {
  uint8_t diff = 0u;
  for (unsigned i = 0u; i < 32u; ++i) {
    diff |= (uint8_t)(a[i] ^ b[i]);
  }
  return diff == 0u;
}

static int is_valid_wave1_desc_type(uint32_t t) {
  return (t == KWFEX_VK_DESC_UNIFORM_BUFFER ||
          t == KWFEX_VK_DESC_STORAGE_BUFFER ||
          t == KWFEX_VK_DESC_UNIFORM_BUFFER_DYNAMIC ||
          t == KWFEX_VK_DESC_STORAGE_BUFFER_DYNAMIC);
}

static int is_valid_handle_kind(kwfex_vk_handle_kind_t k) {
  return (k == KWFEX_VK_HANDLE_CMD_BUFFER ||
          k == KWFEX_VK_HANDLE_DEVICE ||
          k == KWFEX_VK_HANDLE_BUFFER ||
          k == KWFEX_VK_HANDLE_DESCRIPTOR_SET);
}

/* ---- Lifecycle & Handle Table ---- */
void kwfex_vk_consumer_init(
    kwfex_vk_consumer_t *ctx,
    const kwfex_vk_dispatch_t *dispatch,
    const kwfex_vk_transport_t *transport,
    int use_builtin_handle_table) {
  if (!ctx) return;
  memset(ctx, 0, sizeof(*ctx));
  if (dispatch) ctx->dispatch = *dispatch;
  if (transport) ctx->transport = *transport;
  ctx->use_handle_table = use_builtin_handle_table ? 1 : 0;
}

void kwfex_vk_consumer_reset_counters(kwfex_vk_consumer_t *ctx) {
  if (!ctx) return;
  memset(&ctx->counters, 0, sizeof(ctx->counters));
}

void kwfex_vk_consumer_get_counters(
    const kwfex_vk_consumer_t *ctx,
    kwfex_vk_consumer_counters_t *out) {
  if (!out) return;
  if (!ctx) {
    memset(out, 0, sizeof(*out));
    return;
  }
  *out = ctx->counters;
}

int kwfex_vk_handle_register(
    kwfex_vk_consumer_t *ctx,
    kwfex_vk_handle_kind_t kind,
    uint64_t handle_bits) {
  if (!ctx || !is_valid_handle_kind(kind) || handle_bits == 0u) return 0;
  int free_idx = -1;
  for (uint32_t i = 0u; i < KWFEX_VK_HANDLE_TABLE_CAP; ++i) {
    const kwfex_vk_handle_entry_t *e = &ctx->handle_table.entries[i];
    if (e->active) {
      if (e->handle == handle_bits) {
        /* Reject duplicate/conflicting kind registration. */
        return (e->kind == (uint32_t)kind) ? 1 : 0;
      }
    } else if (free_idx < 0) {
      free_idx = (int)i;
    }
  }
  if (free_idx < 0) return 0;
  ctx->handle_table.entries[free_idx].handle = handle_bits;
  ctx->handle_table.entries[free_idx].kind = (uint32_t)kind;
  ctx->handle_table.entries[free_idx].active = 1u;
  ctx->handle_table.count++;
  return 1;
}

int kwfex_vk_handle_unregister(
    kwfex_vk_consumer_t *ctx,
    kwfex_vk_handle_kind_t kind,
    uint64_t handle_bits) {
  if (!ctx || !is_valid_handle_kind(kind) || handle_bits == 0u) return 0;
  for (uint32_t i = 0u; i < KWFEX_VK_HANDLE_TABLE_CAP; ++i) {
    kwfex_vk_handle_entry_t *e = &ctx->handle_table.entries[i];
    if (e->active && e->handle == handle_bits && e->kind == (uint32_t)kind) {
      e->handle = 0u;
      e->kind = 0u;
      e->active = 0u;
      if (ctx->handle_table.count > 0u) ctx->handle_table.count--;
      return 1;
    }
  }
  return 0;
}

int kwfex_vk_handle_is_live(
    const kwfex_vk_consumer_t *ctx,
    kwfex_vk_handle_kind_t kind,
    uint64_t handle_bits) {
  if (!ctx || !is_valid_handle_kind(kind) || handle_bits == 0u) return 0;
  if (ctx->dispatch.pfn_validate_handle) {
    return ctx->dispatch.pfn_validate_handle(ctx->dispatch.user, kind, handle_bits) ? 1 : 0;
  }
  if (!ctx->use_handle_table) {
    /* Fail-closed: no validator configured. */
    return 0;
  }
  for (uint32_t i = 0u; i < KWFEX_VK_HANDLE_TABLE_CAP; ++i) {
    const kwfex_vk_handle_entry_t *e = &ctx->handle_table.entries[i];
    if (e->active && e->handle == handle_bits && e->kind == (uint32_t)kind) {
      return 1;
    }
  }
  return 0;
}

/* ---- Shared 64-byte header + SHA-256 validator ---- */
typedef struct parsed_header {
  uint32_t payload_bytes;
  uint32_t count_a;
  uint32_t count_b;
  uint64_t total_bytes;
  const uint8_t *payload;
} parsed_header_t;

static int validate_common_header(
    const uint8_t *buf,
    size_t buf_len,
    uint32_t expected_op,
    parsed_header_t *out) {
  if (!buf || buf_len < (size_t)KWFEX_FT_RESULT_HEADER_SIZE) return 0;

  const uint32_t committed     = rd_u32_le(buf + 0u);
  const uint32_t payload_bytes = rd_u32_le(buf + 4u);
  const uint32_t magic         = rd_u32_le(buf + 8u);
  const uint32_t op_id         = rd_u32_le(buf + 12u);
  const uint32_t count_a       = rd_u32_le(buf + 16u);
  const uint32_t count_b       = rd_u32_le(buf + 20u);
  const uint64_t total_bytes   = rd_u64_le(buf + 24u);
  const uint8_t *expected_dig  = buf + 32u;

  if (committed != 1u) return 0;
  if (magic != KWFEX_FT_OUT_MAGIC) return 0;
  if (op_id != expected_op) return 0;
  if (payload_bytes > KWFEX_FT_MAX_PAYLOAD_BODY) return 0;
  if ((size_t)payload_bytes > buf_len - (size_t)KWFEX_FT_RESULT_HEADER_SIZE) return 0;

  const uint8_t *payload = buf + KWFEX_FT_RESULT_HEADER_SIZE;
  uint8_t actual_dig[32];
  sha256_compute(payload, (size_t)payload_bytes, actual_dig);
  if (!digest_equal_ct(actual_dig, expected_dig)) return 0;

  out->payload_bytes = payload_bytes;
  out->count_a = count_a;
  out->count_b = count_b;
  out->total_bytes = total_bytes;
  out->payload = payload;
  return 1;
}

/* ---- Internal copy-buffer consumer with optional wrapper handle pinning ---- */
static int consume_copy_internal(
    kwfex_vk_consumer_t *ctx,
    const uint8_t *result_buf,
    size_t result_len,
    int pin_handles,
    uint64_t exp_cmd,
    uint64_t exp_src,
    uint64_t exp_dst) {
  if (!ctx || !ctx->dispatch.pfn_cmd_copy_buffer) return KWFEX_VKC_ERR_BAD_ARG;

  parsed_header_t hdr;
  if (!validate_common_header(result_buf, result_len, KWFEX_FT_OP_VK_CMD_COPY_BUFFER, &hdr)) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  if (hdr.count_b != 0u || hdr.count_a > KWFEX_FT_MAX_COPY_REGIONS) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }
  if (hdr.payload_bytes < KWFEX_FT_COPY_HDR_BYTES) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  const uint8_t *pl = hdr.payload;
  const uint64_t cmd          = rd_u64_le(pl + 0u);
  const uint64_t src          = rd_u64_le(pl + 8u);
  const uint64_t dst          = rd_u64_le(pl + 16u);
  const uint32_t region_count = rd_u32_le(pl + 24u);
  const uint32_t reserved     = rd_u32_le(pl + 28u);

  if (reserved != 0u || region_count != hdr.count_a || region_count > KWFEX_FT_MAX_COPY_REGIONS) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  const uint64_t expected_bytes =
      (uint64_t)KWFEX_FT_COPY_HDR_BYTES +
      (uint64_t)region_count * (uint64_t)KWFEX_FT_COPY_REC_BYTES;
  if (expected_bytes != (uint64_t)hdr.payload_bytes) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  if (pin_handles && (cmd != exp_cmd || src != exp_src || dst != exp_dst)) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_BAD_HANDLE;
  }

  /* Validate all live process handles BEFORE decoding into scratch or invoking ICD. */
  if (!kwfex_vk_handle_is_live(ctx, KWFEX_VK_HANDLE_CMD_BUFFER, cmd) ||
      !kwfex_vk_handle_is_live(ctx, KWFEX_VK_HANDLE_BUFFER, src) ||
      !kwfex_vk_handle_is_live(ctx, KWFEX_VK_HANDLE_BUFFER, dst)) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_BAD_HANDLE;
  }

  /* Decode regions solely from payload bytes + check u64 total_bytes sum. */
  uint64_t sum = 0u;
  uint32_t off = KWFEX_FT_COPY_HDR_BYTES;
  for (uint32_t i = 0u; i < region_count; ++i) {
    const uint64_t s_off = rd_u64_le(pl + off + 0u);
    const uint64_t d_off = rd_u64_le(pl + off + 8u);
    const uint64_t sz    = rd_u64_le(pl + off + 16u);
    if (sz > UINT64_MAX - sum) {
      ctx->counters.rejected_invalid++;
      return KWFEX_VKC_ERR_INVALID_RESULT;
    }
    sum += sz;
    ctx->scratch_copies[i].srcOffset = s_off;
    ctx->scratch_copies[i].dstOffset = d_off;
    ctx->scratch_copies[i].size = sz;
    off += KWFEX_FT_COPY_REC_BYTES;
  }
  if (off != hdr.payload_bytes || sum != hdr.total_bytes) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  /* Single synchronous ICD call using ONLY payload-reconstructed scratch array. */
  const kwfex_vk_buffer_copy_t *regions = (region_count > 0u) ? ctx->scratch_copies : NULL;
  ctx->counters.candidate_hits++;
  ctx->counters.icd_calls_copy++;
  ctx->dispatch.pfn_cmd_copy_buffer(ctx->dispatch.user, cmd, src, dst, region_count, regions);
  return KWFEX_VKC_OK_CANDIDATE;
}

/* ---- Internal update-descriptor-sets consumer with optional wrapper pinning ---- */
static int consume_update_desc_internal(
    kwfex_vk_consumer_t *ctx,
    const uint8_t *result_buf,
    size_t result_len,
    int pin_device,
    uint64_t exp_device) {
  if (!ctx || !ctx->dispatch.pfn_update_descriptor_sets) return KWFEX_VKC_ERR_BAD_ARG;

  parsed_header_t hdr;
  if (!validate_common_header(result_buf, result_len, KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS, &hdr)) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  if (hdr.total_bytes != 0u ||
      hdr.count_a > KWFEX_FT_MAX_DESC_WRITES ||
      hdr.count_b > KWFEX_FT_MAX_TOTAL_BUFFER_INFOS) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }
  if (hdr.payload_bytes < KWFEX_FT_WDS_HDR_BYTES) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  const uint8_t *pl = hdr.payload;
  const uint64_t device      = rd_u64_le(pl + 0u);
  const uint32_t write_count = rd_u32_le(pl + 8u);
  const uint32_t reserved0   = rd_u32_le(pl + 12u);
  const uint32_t total_infos = rd_u32_le(pl + 16u);
  const uint32_t reserved1   = rd_u32_le(pl + 20u);

  if (reserved0 != 0u || reserved1 != 0u ||
      write_count != hdr.count_a || total_infos != hdr.count_b ||
      write_count > KWFEX_FT_MAX_DESC_WRITES ||
      total_infos > KWFEX_FT_MAX_TOTAL_BUFFER_INFOS) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  const uint64_t expected_bytes =
      (uint64_t)KWFEX_FT_WDS_HDR_BYTES +
      (uint64_t)write_count * (uint64_t)KWFEX_FT_WDS_REC_BYTES +
      (uint64_t)total_infos * (uint64_t)KWFEX_FT_DBI_REC_BYTES;
  if (expected_bytes > (uint64_t)KWFEX_FT_MAX_PAYLOAD_BODY ||
      expected_bytes != (uint64_t)hdr.payload_bytes) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  if (pin_device && device != exp_device) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_BAD_HANDLE;
  }

  if (!kwfex_vk_handle_is_live(ctx, KWFEX_VK_HANDLE_DEVICE, device)) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_BAD_HANDLE;
  }

  /* Decode ALL writes & nested buffer infos into bounded scratch BEFORE ICD call. */
  uint32_t off = KWFEX_FT_WDS_HDR_BYTES;
  uint32_t info_cursor = 0u;
  for (uint32_t i = 0u; i < write_count; ++i) {
    if (off > hdr.payload_bytes || hdr.payload_bytes - off < KWFEX_FT_WDS_REC_BYTES) {
      ctx->counters.rejected_invalid++;
      return KWFEX_VKC_ERR_INVALID_RESULT;
    }
    const uint64_t dst_set        = rd_u64_le(pl + off + 0u);
    const uint32_t dst_binding    = rd_u32_le(pl + off + 8u);
    const uint32_t dst_array_elem = rd_u32_le(pl + off + 12u);
    const uint32_t desc_count     = rd_u32_le(pl + off + 16u);
    const uint32_t desc_type      = rd_u32_le(pl + off + 20u);
    off += KWFEX_FT_WDS_REC_BYTES;

    if (desc_count > KWFEX_FT_MAX_DESC_PER_WRITE ||
        desc_count > total_infos - info_cursor ||
        !is_valid_wave1_desc_type(desc_type)) {
      ctx->counters.rejected_invalid++;
      return KWFEX_VKC_ERR_INVALID_RESULT;
    }

    const uint64_t need_info_bytes = (uint64_t)desc_count * (uint64_t)KWFEX_FT_DBI_REC_BYTES;
    if (need_info_bytes > (uint64_t)(hdr.payload_bytes - off)) {
      ctx->counters.rejected_invalid++;
      return KWFEX_VKC_ERR_INVALID_RESULT;
    }

    if (!kwfex_vk_handle_is_live(ctx, KWFEX_VK_HANDLE_DESCRIPTOR_SET, dst_set)) {
      ctx->counters.rejected_invalid++;
      return KWFEX_VKC_ERR_BAD_HANDLE;
    }

    const kwfex_vk_descriptor_buffer_info_t *infos_base =
        (desc_count > 0u) ? &ctx->scratch_infos[info_cursor] : NULL;
    for (uint32_t j = 0u; j < desc_count; ++j) {
      const uint64_t buf = rd_u64_le(pl + off + 0u);
      const uint64_t bof = rd_u64_le(pl + off + 8u);
      const uint64_t rng = rd_u64_le(pl + off + 16u); /* preserves VK_WHOLE_SIZE == UINT64_MAX */
      off += KWFEX_FT_DBI_REC_BYTES;

      if (!kwfex_vk_handle_is_live(ctx, KWFEX_VK_HANDLE_BUFFER, buf)) {
        ctx->counters.rejected_invalid++;
        return KWFEX_VKC_ERR_BAD_HANDLE;
      }
      ctx->scratch_infos[info_cursor + j].buffer = buf;
      ctx->scratch_infos[info_cursor + j].offset = bof;
      ctx->scratch_infos[info_cursor + j].range  = rng;
    }

    ctx->scratch_writes[i].sType            = KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET;
    ctx->scratch_writes[i].pNext            = NULL;
    ctx->scratch_writes[i].dstSet           = dst_set;
    ctx->scratch_writes[i].dstBinding       = dst_binding;
    ctx->scratch_writes[i].dstArrayElement  = dst_array_elem;
    ctx->scratch_writes[i].descriptorCount  = desc_count;
    ctx->scratch_writes[i].descriptorType   = desc_type;
    ctx->scratch_writes[i].pImageInfo       = NULL;
    ctx->scratch_writes[i].pBufferInfo      = infos_base;
    ctx->scratch_writes[i].pTexelBufferView = NULL;
    info_cursor += desc_count;
  }

  if (off != hdr.payload_bytes || info_cursor != total_infos) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  /* Single synchronous ICD call using ONLY payload-reconstructed scratch arrays. */
  const kwfex_vk_write_descriptor_set_t *writes = (write_count > 0u) ? ctx->scratch_writes : NULL;
  ctx->counters.candidate_hits++;
  ctx->counters.icd_calls_update_desc++;
  ctx->dispatch.pfn_update_descriptor_sets(ctx->dispatch.user, device, write_count, writes, 0u, NULL);
  return KWFEX_VKC_OK_CANDIDATE;
}

/* ---- Public Direct Consumer API ---- */
int kwfex_vk_consume_copy_buffer_result(
    kwfex_vk_consumer_t *ctx,
    const uint8_t *result_buf,
    size_t result_len) {
  return consume_copy_internal(ctx, result_buf, result_len, 0, 0u, 0u, 0u);
}

int kwfex_vk_consume_update_descriptor_sets_result(
    kwfex_vk_consumer_t *ctx,
    const uint8_t *result_buf,
    size_t result_len) {
  return consume_update_desc_internal(ctx, result_buf, result_len, 0, 0u);
}

/* ---- Public Guest Wrapper API ---- */
int kwfex_vk_cmd_copy_buffer(
    kwfex_vk_consumer_t *ctx,
    uint64_t command_buffer,
    uint64_t src_buffer,
    uint64_t dst_buffer,
    uint32_t region_count,
    const kwfex_vk_buffer_copy_t *p_regions) {
  if (!ctx || !ctx->dispatch.pfn_cmd_copy_buffer) return KWFEX_VKC_ERR_BAD_ARG;

  if (!ctx->transport.pfn_eval_copy_buffer) {
    /* Transport unavailable/disabled -> clean single pre-side-effect stock fallback. */
    ctx->counters.stock_fallbacks++;
    ctx->counters.icd_calls_copy++;
    ctx->dispatch.pfn_cmd_copy_buffer(ctx->dispatch.user, command_buffer, src_buffer, dst_buffer, region_count, p_regions);
    return KWFEX_VKC_OK_FALLBACK;
  }

  const uint8_t *res_buf = NULL;
  size_t res_len = 0u;
  const int trc = ctx->transport.pfn_eval_copy_buffer(
      ctx->transport.user, command_buffer, src_buffer, dst_buffer,
      region_count, p_regions, &res_buf, &res_len);

  if (trc == (int)KWFEX_FT_ERR_FALLBACK_UNSUPPORTED) {
    ctx->counters.stock_fallbacks++;
    ctx->counters.icd_calls_copy++;
    ctx->dispatch.pfn_cmd_copy_buffer(ctx->dispatch.user, command_buffer, src_buffer, dst_buffer, region_count, p_regions);
    return KWFEX_VKC_OK_FALLBACK;
  }
  if (trc != (int)KWFEX_FT_OK) {
    /* Fail-closed on transport/guest fault — ZERO ICD call, NO silent fallback. */
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  return consume_copy_internal(ctx, res_buf, res_len, 1, command_buffer, src_buffer, dst_buffer);
}

int kwfex_vk_update_descriptor_sets(
    kwfex_vk_consumer_t *ctx,
    uint64_t device,
    uint32_t write_count,
    const kwfex_vk_write_descriptor_set_t *p_writes,
    uint32_t copy_count,
    const void *p_copies) {
  if (!ctx || !ctx->dispatch.pfn_update_descriptor_sets) return KWFEX_VKC_ERR_BAD_ARG;

  if (!ctx->transport.pfn_eval_update_descriptor_sets) {
    ctx->counters.stock_fallbacks++;
    ctx->counters.icd_calls_update_desc++;
    ctx->dispatch.pfn_update_descriptor_sets(ctx->dispatch.user, device, write_count, p_writes, copy_count, p_copies);
    return KWFEX_VKC_OK_FALLBACK;
  }

  const uint8_t *res_buf = NULL;
  size_t res_len = 0u;
  const int trc = ctx->transport.pfn_eval_update_descriptor_sets(
      ctx->transport.user, device, write_count, p_writes, copy_count, p_copies, &res_buf, &res_len);

  if (trc == (int)KWFEX_FT_ERR_FALLBACK_UNSUPPORTED) {
    ctx->counters.stock_fallbacks++;
    ctx->counters.icd_calls_update_desc++;
    ctx->dispatch.pfn_update_descriptor_sets(ctx->dispatch.user, device, write_count, p_writes, copy_count, p_copies);
    return KWFEX_VKC_OK_FALLBACK;
  }
  if (trc != (int)KWFEX_FT_OK) {
    ctx->counters.rejected_invalid++;
    return KWFEX_VKC_ERR_INVALID_RESULT;
  }

  return consume_update_desc_internal(ctx, res_buf, res_len, 1, device);
}
