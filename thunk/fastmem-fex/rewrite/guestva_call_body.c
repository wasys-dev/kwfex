/* SPDX-License-Identifier: MIT */
/*
 * Equivalent freestanding C -> Wasm call body for FastMem x FEX Thunk Wave 1:
 *   1. vkCmdCopyBuffer (contiguous VkBufferCopy[regionCount], 24 B each)
 *   2. vkUpdateDescriptorSets (nested VkWriteDescriptorSet[64 B] -> pBufferInfo_va[24 B])
 *   3. guestva_store_roundtrip_test (exercises Memory 1 integer stores)
 *
 * Strict Address-Space Separation:
 *   - ALL C pointers/stack/static scratch/output buffers live in Memory 0 (private_mem).
 *   - ALL GuestVA accesses go strictly through __kwfex_gva_raw_* helper calls,
 *     which build_raw_guestva_module.mjs binds to real Memory 1 (memory64) integer
 *     load/store opcodes and guestva_rewriter.mjs rewrites into checked
 *     "kwfex_guestva" resolver imports with 64-bit offset overflow checking and
 *     fail-closed fault abort (ZERO partial commits!).
 */
#include "guestva_contract.h"

#include <stddef.h>
#include <stdint.h>

/* Raw Memory 1 integer load/store hooks (bound to real memidx=1 opcodes before rewrite). */
extern uint32_t __kwfex_gva_raw_load_u8(uint64_t va);
extern uint32_t __kwfex_gva_raw_load_u16(uint64_t va);
extern uint32_t __kwfex_gva_raw_load_u32(uint64_t va);
extern uint64_t __kwfex_gva_raw_load_u64(uint64_t va);
extern uint64_t __kwfex_gva_raw_load_u64_off8(uint64_t va);
extern uint64_t __kwfex_gva_raw_load_u64_off16(uint64_t va);
extern void __kwfex_gva_raw_store_u8(uint64_t va, uint32_t val);
extern void __kwfex_gva_raw_store_u16(uint64_t va, uint32_t val);
extern void __kwfex_gva_raw_store_u32(uint64_t va, uint32_t val);
extern void __kwfex_gva_raw_store_u64(uint64_t va, uint64_t val);

/* Private Memory 0 staging arena (192 KiB BSS — zero dynamic memory.grow needed). */
#define KW_STAGE_CAP UINT32_C(196608)
static _Alignas(16) uint8_t g_stage[KW_STAGE_CAP];
static _Alignas(16) uint8_t g_out[KW_STAGE_CAP];

static void wr_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void wr_u64_le(uint8_t *p, uint64_t v) {
  for (unsigned i = 0u; i < 8u; ++i) {
    p[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
  }
}

static void zero_bytes(uint8_t *p, uint32_t n) {
  for (uint32_t i = 0u; i < n; ++i) p[i] = 0u;
}

static uint32_t rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32u - n));
}

static void sha256_private(const uint8_t *data, uint32_t len, uint8_t out[32]) {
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
  const uint64_t bit_len = (uint64_t)len * 8u;
  uint32_t pos = 0u;
  uint8_t blk[64];
  int done_pad = 0;

  while (!done_pad) {
    uint32_t take = 0u;
    if (pos < len) {
      take = len - pos;
      if (take > 64u) take = 64u;
      for (uint32_t i = 0u; i < take; ++i) blk[i] = data[pos + i];
      pos += take;
    }
    if (take < 64u) {
      zero_bytes(blk + take, 64u - take);
      blk[take] = 0x80u;
      if (take <= 55u) {
        for (unsigned i = 0u; i < 8u; ++i) blk[63u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
        done_pad = 1;
      } else {
        /* Need one extra zero-padded block holding bit_len. */
        done_pad = 2;
      }
    }
    for (int extra = 0; extra < (done_pad == 2 ? 2 : 1); ++extra) {
      if (extra == 1) {
        zero_bytes(blk, 56u);
        for (unsigned i = 0u; i < 8u; ++i) blk[63u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
        done_pad = 1;
      }
      uint32_t w[64];
      for (unsigned i = 0u; i < 16u; ++i) {
        const uint8_t *p = blk + i * 4u;
        w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
      }
      for (unsigned i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
      }
      uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (unsigned i = 0u; i < 64u; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d;
      h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
  }
  for (unsigned i = 0u; i < 8u; ++i) {
    out[i * 4u + 0u] = (uint8_t)((h[i] >> 24) & 0xffu);
    out[i * 4u + 1u] = (uint8_t)((h[i] >> 16) & 0xffu);
    out[i * 4u + 2u] = (uint8_t)((h[i] >> 8) & 0xffu);
    out[i * 4u + 3u] = (uint8_t)(h[i] & 0xffu);
  }
}

static int va_range_overflows(uint64_t va, uint64_t bytes) {
  return (bytes > 0u) && (bytes > UINT64_MAX - va);
}

static int is_wave1_buffer_desc(uint32_t t) {
  return (t == KWFEX_VK_DESC_UNIFORM_BUFFER ||
          t == KWFEX_VK_DESC_STORAGE_BUFFER ||
          t == KWFEX_VK_DESC_UNIFORM_BUFFER_DYNAMIC ||
          t == KWFEX_VK_DESC_STORAGE_BUFFER_DYNAMIC);
}

/* Exported Memory 0 output buffer helpers (for host/C2 harness inspection). */
__attribute__((visibility("default")))
uint8_t *kwfex_ft_out_base(void) { return g_out; }

__attribute__((visibility("default")))
uint32_t kwfex_ft_out_cap(void) { return KW_STAGE_CAP; }

/*
 * Call 1: vkCmdCopyBuffer (Section 3.1).
 * Stages all canonical bytes into g_stage, checks bounds/overflow, and ONLY
 * commits into g_out once all validations pass (rewriter wrapper ALSO clears
 * committed/payload_bytes and returns 1/3 if any GuestVA fault latched).
 */
__attribute__((visibility("default")))
uint32_t kwfex_ft_vk_cmd_copy_buffer(
    uint64_t commandBuffer,
    uint64_t srcBuffer,
    uint64_t dstBuffer,
    uint32_t regionCount,
    uint32_t reserved,
    uint64_t pRegions_va) {
  zero_bytes(g_out, KWFEX_FT_OUT_HDR_SIZE);

  if (reserved != 0u || regionCount > KWFEX_FT_MAX_COPY_REGIONS) {
    return KWFEX_FT_ERR_INVALID_ARG;
  }
  const uint64_t arr_bytes = (uint64_t)regionCount * (uint64_t)KWFEX_VK_BUFFER_COPY_SIZE;
  if (regionCount > 0u) {
    if (pRegions_va == 0u || va_range_overflows(pRegions_va, arr_bytes)) {
      return KWFEX_FT_ERR_GUEST_FAULT;
    }
  }

  const uint32_t payload_bytes = KWFEX_FT_COPY_CMD_HDR_BYTES + (uint32_t)arr_bytes;
  if (KWFEX_FT_OUT_HDR_SIZE + payload_bytes > KW_STAGE_CAP) {
    return KWFEX_FT_ERR_INVALID_ARG;
  }

  wr_u64_le(g_stage + 0u, commandBuffer);
  wr_u64_le(g_stage + 8u, srcBuffer);
  wr_u64_le(g_stage + 16u, dstBuffer);
  wr_u32_le(g_stage + 24u, regionCount);
  wr_u32_le(g_stage + 28u, 0u);

  uint64_t total_size = 0u;
  uint32_t off = KWFEX_FT_COPY_CMD_HDR_BYTES;
  for (uint32_t i = 0u; i < regionCount; ++i) {
    const uint64_t elem_va = pRegions_va + (uint64_t)i * (uint64_t)KWFEX_VK_BUFFER_COPY_SIZE;
    /* Exercises static memarg.offset=0, 8, and 16 on Memory 1! */
    const uint64_t src_off = __kwfex_gva_raw_load_u64(elem_va);
    const uint64_t dst_off = __kwfex_gva_raw_load_u64_off8(elem_va);
    const uint64_t sz      = __kwfex_gva_raw_load_u64_off16(elem_va);
    if (sz > UINT64_MAX - total_size) {
      return KWFEX_FT_ERR_INVALID_ARG;
    }
    total_size += sz;
    wr_u64_le(g_stage + off + 0u, src_off);
    wr_u64_le(g_stage + off + 8u, dst_off);
    wr_u64_le(g_stage + off + 16u, sz);
    off += KWFEX_FT_COPY_REC_BYTES;
  }

  /* Commit canonical payload + header into g_out (wrapper cancels if $kw_fault != 0). */
  for (uint32_t i = 0u; i < payload_bytes; ++i) {
    g_out[KWFEX_FT_OUT_HDR_SIZE + i] = g_stage[i];
  }
  uint8_t digest[32];
  sha256_private(g_stage, payload_bytes, digest);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_MAGIC, KWFEX_FT_OUT_MAGIC);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_OP_ID, KWFEX_FT_OP_VK_CMD_COPY_BUFFER);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_COUNT_A, regionCount);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_COUNT_B, 0u);
  wr_u64_le(g_out + KWFEX_FT_OUT_OFF_TOTAL_BYTES, total_size);
  for (unsigned i = 0u; i < 32u; ++i) g_out[KWFEX_FT_OUT_OFF_DIGEST + i] = digest[i];
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_PAYLOAD_BYTES, payload_bytes);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_COMMITTED, 1u);
  return KWFEX_FT_OK;
}

/*
 * Call 2: nested vkUpdateDescriptorSets (Section 3.2).
 * Atomicity: ALL reads & checks across VkWriteDescriptorSet[64 B] and nested
 * pBufferInfo_va -> VkDescriptorBufferInfo[24 B] complete in g_stage BEFORE
 * committing to g_out (rewriter wrapper ALSO aborts on any latched fault).
 */
__attribute__((visibility("default")))
uint32_t kwfex_ft_vk_update_descriptor_sets(
    uint64_t device,
    uint32_t descriptorWriteCount,
    uint32_t descriptorCopyCount,
    uint64_t pDescriptorWrites_va,
    uint64_t pDescriptorCopies_va) {
  zero_bytes(g_out, KWFEX_FT_OUT_HDR_SIZE);

  /* Wave-1 fallback rules: descriptorCopyCount > 0 refuses cleanly BEFORE side effects. */
  if (descriptorCopyCount != 0u || pDescriptorCopies_va != 0u) {
    return KWFEX_FT_ERR_FALLBACK_UNSUPPORTED;
  }
  if (descriptorWriteCount > KWFEX_FT_MAX_DESC_WRITES) {
    return KWFEX_FT_ERR_INVALID_ARG;
  }
  const uint64_t writes_bytes =
      (uint64_t)descriptorWriteCount * (uint64_t)KWFEX_VK_WRITE_DESC_SET_SIZE;
  if (descriptorWriteCount > 0u) {
    if (pDescriptorWrites_va == 0u || va_range_overflows(pDescriptorWrites_va, writes_bytes)) {
      return KWFEX_FT_ERR_GUEST_FAULT;
    }
  }

  uint32_t off = KWFEX_FT_WDS_HDR_BYTES;
  uint32_t total_infos = 0u;

  for (uint32_t i = 0u; i < descriptorWriteCount; ++i) {
    const uint64_t wva = pDescriptorWrites_va + (uint64_t)i * (uint64_t)KWFEX_VK_WRITE_DESC_SET_SIZE;
    const uint32_t sType = __kwfex_gva_raw_load_u32(wva + KWFEX_VK_WDS_OFF_STYPE);
    const uint64_t pNext = __kwfex_gva_raw_load_u64_off8(wva);
    const uint64_t dstSet = __kwfex_gva_raw_load_u64_off16(wva);
    const uint32_t dstBinding = __kwfex_gva_raw_load_u32(wva + KWFEX_VK_WDS_OFF_DST_BINDING);
    const uint32_t dstArrayElem = __kwfex_gva_raw_load_u32(wva + KWFEX_VK_WDS_OFF_DST_ARRAY_ELEM);
    const uint32_t descCount = __kwfex_gva_raw_load_u32(wva + KWFEX_VK_WDS_OFF_DESC_COUNT);
    const uint32_t descType = __kwfex_gva_raw_load_u32(wva + KWFEX_VK_WDS_OFF_DESC_TYPE);
    const uint64_t pBufferInfo = __kwfex_gva_raw_load_u64(wva + KWFEX_VK_WDS_OFF_PBUFFER_INFO);

    if (sType != KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET) {
      return KWFEX_FT_ERR_INVALID_ARG;
    }
    if (pNext != 0u || !is_wave1_buffer_desc(descType)) {
      return KWFEX_FT_ERR_FALLBACK_UNSUPPORTED;
    }
    if (descCount > KWFEX_FT_MAX_DESC_PER_WRITE ||
        total_infos + descCount > KWFEX_FT_MAX_TOTAL_BUFFER_INFOS) {
      return KWFEX_FT_ERR_INVALID_ARG;
    }
    const uint64_t info_bytes = (uint64_t)descCount * (uint64_t)KWFEX_VK_DESC_BUFFER_INFO_SIZE;
    if (descCount > 0u && (pBufferInfo == 0u || va_range_overflows(pBufferInfo, info_bytes))) {
      return KWFEX_FT_ERR_GUEST_FAULT;
    }
    if (off + KWFEX_FT_WDS_REC_BYTES + (uint32_t)info_bytes > KW_STAGE_CAP) {
      return KWFEX_FT_ERR_INVALID_ARG;
    }

    wr_u64_le(g_stage + off + 0u, dstSet);
    wr_u32_le(g_stage + off + 8u, dstBinding);
    wr_u32_le(g_stage + off + 12u, dstArrayElem);
    wr_u32_le(g_stage + off + 16u, descCount);
    wr_u32_le(g_stage + off + 20u, descType);
    off += KWFEX_FT_WDS_REC_BYTES;

    for (uint32_t j = 0u; j < descCount; ++j) {
      const uint64_t bva = pBufferInfo + (uint64_t)j * (uint64_t)KWFEX_VK_DESC_BUFFER_INFO_SIZE;
      const uint64_t buf = __kwfex_gva_raw_load_u64(bva);
      const uint64_t boff = __kwfex_gva_raw_load_u64_off8(bva);
      const uint64_t brng = __kwfex_gva_raw_load_u64_off16(bva);
      wr_u64_le(g_stage + off + 0u, buf);
      wr_u64_le(g_stage + off + 8u, boff);
      wr_u64_le(g_stage + off + 16u, brng);
      off += KWFEX_FT_DBI_REC_BYTES;
    }
    total_infos += descCount;
  }

  wr_u64_le(g_stage + 0u, device);
  wr_u32_le(g_stage + 8u, descriptorWriteCount);
  wr_u32_le(g_stage + 12u, 0u);
  wr_u32_le(g_stage + 16u, total_infos);
  wr_u32_le(g_stage + 20u, 0u);

  for (uint32_t i = 0u; i < off; ++i) g_out[KWFEX_FT_OUT_HDR_SIZE + i] = g_stage[i];
  uint8_t digest[32];
  sha256_private(g_stage, off, digest);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_MAGIC, KWFEX_FT_OUT_MAGIC);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_OP_ID, KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_COUNT_A, descriptorWriteCount);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_COUNT_B, total_infos);
  wr_u64_le(g_out + KWFEX_FT_OUT_OFF_TOTAL_BYTES, 0u);
  for (unsigned i = 0u; i < 32u; ++i) g_out[KWFEX_FT_OUT_OFF_DIGEST + i] = digest[i];
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_PAYLOAD_BYTES, off);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_COMMITTED, 1u);
  return KWFEX_FT_OK;
}

/* Exercises Memory 1 checked integer stores (u8/u16/u32/u64) & reads (u8/u16/u32/u64). */
__attribute__((visibility("default")))
uint32_t kwfex_ft_guestva_store_smoke(uint64_t va, uint64_t tag) {
  zero_bytes(g_out, KWFEX_FT_OUT_HDR_SIZE);
  __kwfex_gva_raw_store_u8(va + 0u, (uint32_t)(tag & 0xffu));
  __kwfex_gva_raw_store_u16(va + 2u, (uint32_t)((tag >> 8) & 0xffffu));
  __kwfex_gva_raw_store_u32(va + 4u, (uint32_t)((tag >> 24) & 0xffffffffu));
  __kwfex_gva_raw_store_u64(va + 8u, tag);
  uint64_t sum = 0u;
  sum += (uint64_t)__kwfex_gva_raw_load_u8(va + 0u);
  sum += (uint64_t)__kwfex_gva_raw_load_u16(va + 2u);
  sum += (uint64_t)__kwfex_gva_raw_load_u32(va + 4u);
  sum += __kwfex_gva_raw_load_u64(va + 8u);
  wr_u64_le(g_out + KWFEX_FT_OUT_OFF_TOTAL_BYTES, sum);
  wr_u32_le(g_out + KWFEX_FT_OUT_OFF_COMMITTED, 1u);
  return KWFEX_FT_OK;
}
