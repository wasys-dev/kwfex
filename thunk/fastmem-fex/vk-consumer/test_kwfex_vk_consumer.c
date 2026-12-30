/* SPDX-License-Identifier: MIT */
/*
 * Self-contained CI conformance & anti-shadowing proof suite for
 * kwfex_vk_consumer (FASTMEM-VK-CONSUMER-CONTRACT-V1.md).
 *
 * Covers:
 *   1. Exact #96 @ 68c381da payload decoding for vkCmdCopyBuffer & vkUpdateDescriptorSets
 *      (incl. non-page-multiple vk-map copy, VK_WHOLE_SIZE vk-compute storage descriptor,
 *      0-count no-ops, descriptor types 6..9, fixed 192 KiB g_out buffer cap).
 *   2. Positive Consumption Witness (Anti-Shadowing) for BOTH ops: caller passes
 *      poisoned alternate regions / decoy buffer handle while payload carries true
 *      sentinel offset/region/buffer — proves mock ICD receives ONLY payload-reconstructed
 *      structs, produces exact sentinel output, and executes exactly 1 submit.
 *   3. Comprehensive Negative Rejection Suite (0 ICD calls, rejected_invalid++).
 *   4. Pre-Side-Effect Fallback Suite (single stock fallback vs fail-closed transport fault).
 *   5. In-process handle table lifecycle, wrong-kind rejection, unregister, capacity cap.
 */
#include "kwfex_vk_consumer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

static void fail_at(const char *msg, int line) {
  fprintf(stderr, "FAIL line %d: %s\n", line, msg);
  exit(1);
}

#define CHECK(cond, msg) do { \
  g_checks++; \
  if (!(cond)) fail_at((msg), __LINE__); \
} while (0)

/* ---- Independent LE writers + SHA-256 test encoder ---- */
static void wr_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8u) & 0xffu);
  p[2] = (uint8_t)((v >> 16u) & 0xffu);
  p[3] = (uint8_t)((v >> 24u) & 0xffu);
}

static void wr_u64_le(uint8_t *p, uint64_t v) {
  for (unsigned i = 0u; i < 8u; ++i) {
    p[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
  }
}

static uint32_t ref_rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32u - n));
}

static void ref_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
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
  int done = 0;
  while (!done) {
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
        for (unsigned i = 0u; i < 8u; ++i) blk[63u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
        done = 1;
      } else {
        done = 2;
      }
    }
    for (int ex = 0; ex < (done == 2 ? 2 : 1); ++ex) {
      if (ex == 1) {
        memset(blk, 0, 56u);
        for (unsigned i = 0u; i < 8u; ++i) blk[63u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
        done = 1;
      }
      uint32_t w[64];
      for (unsigned i = 0u; i < 16u; ++i) {
        const uint8_t *p = blk + (size_t)i * 4u;
        w[i] = ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) | ((uint32_t)p[2] << 8u) | p[3];
      }
      for (unsigned i = 16u; i < 64u; ++i) {
        const uint32_t s0 = ref_rotr32(w[i - 15u], 7u) ^ ref_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        const uint32_t s1 = ref_rotr32(w[i - 2u], 17u) ^ ref_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
      }
      uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (unsigned i = 0u; i < 64u; ++i) {
        const uint32_t S1 = ref_rotr32(e, 6u) ^ ref_rotr32(e, 11u) ^ ref_rotr32(e, 25u);
        const uint32_t t1 = hh + S1 + ((e & f) ^ ((~e) & g)) + K[i] + w[i];
        const uint32_t S0 = ref_rotr32(a, 2u) ^ ref_rotr32(a, 13u) ^ ref_rotr32(a, 22u);
        const uint32_t t2 = S0 + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d;
      h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
  }
  for (unsigned i = 0u; i < 8u; ++i) {
    out[i * 4u + 0u] = (uint8_t)((h[i] >> 24u) & 0xffu);
    out[i * 4u + 1u] = (uint8_t)((h[i] >> 16u) & 0xffu);
    out[i * 4u + 2u] = (uint8_t)((h[i] >> 8u) & 0xffu);
    out[i * 4u + 3u] = (uint8_t)(h[i] & 0xffu);
  }
}

static void seal_header(
    uint8_t *buf,
    uint32_t payload_bytes,
    uint32_t op_id,
    uint32_t count_a,
    uint32_t count_b,
    uint64_t total_bytes) {
  uint8_t dig[32];
  ref_sha256(buf + KWFEX_FT_RESULT_HEADER_SIZE, (size_t)payload_bytes, dig);
  wr_u32_le(buf + 0u, 1u);
  wr_u32_le(buf + 4u, payload_bytes);
  wr_u32_le(buf + 8u, KWFEX_FT_OUT_MAGIC);
  wr_u32_le(buf + 12u, op_id);
  wr_u32_le(buf + 16u, count_a);
  wr_u32_le(buf + 20u, count_b);
  wr_u64_le(buf + 24u, total_bytes);
  memcpy(buf + 32u, dig, 32u);
}

static size_t build_copy_packet(
    uint8_t *buf,
    uint64_t cmd,
    uint64_t src,
    uint64_t dst,
    uint32_t region_count,
    const kwfex_vk_buffer_copy_t *regions,
    int override_total,
    uint64_t forced_total) {
  uint8_t *pl = buf + KWFEX_FT_RESULT_HEADER_SIZE;
  wr_u64_le(pl + 0u, cmd);
  wr_u64_le(pl + 8u, src);
  wr_u64_le(pl + 16u, dst);
  wr_u32_le(pl + 24u, region_count);
  wr_u32_le(pl + 28u, 0u);
  uint64_t total = 0u;
  uint32_t off = KWFEX_FT_COPY_HDR_BYTES;
  for (uint32_t i = 0u; i < region_count; ++i) {
    wr_u64_le(pl + off + 0u, regions[i].srcOffset);
    wr_u64_le(pl + off + 8u, regions[i].dstOffset);
    wr_u64_le(pl + off + 16u, regions[i].size);
    total += regions[i].size;
    off += KWFEX_FT_COPY_REC_BYTES;
  }
  seal_header(buf, off, KWFEX_FT_OP_VK_CMD_COPY_BUFFER, region_count, 0u,
              override_total ? forced_total : total);
  return (size_t)KWFEX_FT_RESULT_HEADER_SIZE + (size_t)off;
}

static size_t build_update_desc_packet(
    uint8_t *buf,
    uint64_t device,
    uint32_t write_count,
    const kwfex_vk_write_descriptor_set_t *writes) {
  uint8_t *pl = buf + KWFEX_FT_RESULT_HEADER_SIZE;
  uint32_t total_infos = 0u;
  uint32_t off = KWFEX_FT_WDS_HDR_BYTES;
  for (uint32_t i = 0u; i < write_count; ++i) {
    wr_u64_le(pl + off + 0u, writes[i].dstSet);
    wr_u32_le(pl + off + 8u, writes[i].dstBinding);
    wr_u32_le(pl + off + 12u, writes[i].dstArrayElement);
    wr_u32_le(pl + off + 16u, writes[i].descriptorCount);
    wr_u32_le(pl + off + 20u, writes[i].descriptorType);
    off += KWFEX_FT_WDS_REC_BYTES;
    for (uint32_t j = 0u; j < writes[i].descriptorCount; ++j) {
      wr_u64_le(pl + off + 0u, writes[i].pBufferInfo[j].buffer);
      wr_u64_le(pl + off + 8u, writes[i].pBufferInfo[j].offset);
      wr_u64_le(pl + off + 16u, writes[i].pBufferInfo[j].range);
      off += KWFEX_FT_DBI_REC_BYTES;
    }
    total_infos += writes[i].descriptorCount;
  }
  wr_u64_le(pl + 0u, device);
  wr_u32_le(pl + 8u, write_count);
  wr_u32_le(pl + 12u, 0u);
  wr_u32_le(pl + 16u, total_infos);
  wr_u32_le(pl + 20u, 0u);
  seal_header(buf, off, KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS, write_count, total_infos, 0u);
  return (size_t)KWFEX_FT_RESULT_HEADER_SIZE + (size_t)off;
}

/* ---- Mock recording ICD ---- */
#define MOCK_BUF_SIZE 1024u

typedef struct mock_icd {
  uint32_t copy_calls;
  uint64_t last_cmd, last_src, last_dst;
  uint32_t last_region_count;
  const kwfex_vk_buffer_copy_t *last_regions_ptr;
  kwfex_vk_buffer_copy_t last_regions[64];
  uint8_t src_mem[MOCK_BUF_SIZE];
  uint8_t dst_mem[MOCK_BUF_SIZE];

  uint32_t desc_calls;
  uint64_t last_device;
  uint32_t last_write_count;
  uint32_t last_copy_count;
  const void *last_copies_ptr;
  const kwfex_vk_write_descriptor_set_t *last_writes_ptr;
  const kwfex_vk_descriptor_buffer_info_t *last_infos0_ptr;
  kwfex_vk_write_descriptor_set_t last_writes[16];
  kwfex_vk_descriptor_buffer_info_t last_infos[32];
  uint32_t last_infos_count;

  /* Transport stub state */
  int stub_rc;
  const uint8_t *stub_buf;
  size_t stub_len;
  uint32_t transport_calls;
} mock_icd_t;

static void mock_reset_calls(mock_icd_t *m) {
  m->copy_calls = 0u;
  m->desc_calls = 0u;
  m->transport_calls = 0u;
  m->last_regions_ptr = NULL;
  m->last_writes_ptr = NULL;
  m->last_infos0_ptr = NULL;
  m->last_copies_ptr = NULL;
  m->last_infos_count = 0u;
}

static void mock_cmd_copy_buffer(
    void *user,
    uint64_t cmd,
    uint64_t src,
    uint64_t dst,
    uint32_t region_count,
    const kwfex_vk_buffer_copy_t *regions) {
  mock_icd_t *m = (mock_icd_t *)user;
  m->copy_calls++;
  m->last_cmd = cmd;
  m->last_src = src;
  m->last_dst = dst;
  m->last_region_count = region_count;
  m->last_regions_ptr = regions;
  for (uint32_t i = 0u; i < region_count && i < 64u; ++i) {
    m->last_regions[i] = regions[i];
    if (regions[i].srcOffset + regions[i].size <= MOCK_BUF_SIZE &&
        regions[i].dstOffset + regions[i].size <= MOCK_BUF_SIZE) {
      memcpy(m->dst_mem + regions[i].dstOffset,
             m->src_mem + regions[i].srcOffset,
             (size_t)regions[i].size);
    }
  }
}

static void mock_update_desc_sets(
    void *user,
    uint64_t device,
    uint32_t write_count,
    const kwfex_vk_write_descriptor_set_t *writes,
    uint32_t copy_count,
    const void *copies) {
  mock_icd_t *m = (mock_icd_t *)user;
  m->desc_calls++;
  m->last_device = device;
  m->last_write_count = write_count;
  m->last_copy_count = copy_count;
  m->last_copies_ptr = copies;
  m->last_writes_ptr = writes;
  m->last_infos0_ptr = (write_count > 0u) ? writes[0].pBufferInfo : NULL;
  uint32_t cur = 0u;
  for (uint32_t i = 0u; i < write_count && i < 16u; ++i) {
    m->last_writes[i] = writes[i];
    for (uint32_t j = 0u; j < writes[i].descriptorCount && cur < 32u; ++j) {
      m->last_infos[cur++] = writes[i].pBufferInfo[j];
    }
  }
  m->last_infos_count = cur;
}

static int mock_eval_copy(
    void *user,
    uint64_t cmd,
    uint64_t src,
    uint64_t dst,
    uint32_t region_count,
    const kwfex_vk_buffer_copy_t *regions,
    const uint8_t **out_buf,
    size_t *out_len) {
  (void)cmd; (void)src; (void)dst; (void)region_count; (void)regions;
  mock_icd_t *m = (mock_icd_t *)user;
  m->transport_calls++;
  *out_buf = m->stub_buf;
  *out_len = m->stub_len;
  return m->stub_rc;
}

static int mock_eval_desc(
    void *user,
    uint64_t device,
    uint32_t write_count,
    const kwfex_vk_write_descriptor_set_t *writes,
    uint32_t copy_count,
    const void *copies,
    const uint8_t **out_buf,
    size_t *out_len) {
  (void)device; (void)write_count; (void)writes; (void)copy_count; (void)copies;
  mock_icd_t *m = (mock_icd_t *)user;
  m->transport_calls++;
  *out_buf = m->stub_buf;
  *out_len = m->stub_len;
  return m->stub_rc;
}

/* Global scratch (keep stack tiny for ASan/32-bit safety). */
static kwfex_vk_consumer_t g_ctx;
static mock_icd_t g_mock;
static uint8_t g_pkt[KWFEX_FT_MAX_PAYLOAD];

static const uint64_t H_CMD      = UINT64_C(0x1000000000010001);
static const uint64_t H_DEV      = UINT64_C(0x2000000000020002);
static const uint64_t H_SRC      = UINT64_C(0x3000000000030003);
static const uint64_t H_DST      = UINT64_C(0x3000000000030004);
static const uint64_t H_SENTINEL = UINT64_C(0x3000000000030099);
static const uint64_t H_DECOY    = UINT64_C(0x30000000000300dd);
static const uint64_t H_SET0     = UINT64_C(0x4000000000040001);
static const uint64_t H_SET1     = UINT64_C(0x4000000000040002);

static void setup_ctx(int with_transport) {
  memset(&g_mock, 0, sizeof(g_mock));
  kwfex_vk_dispatch_t disp = {
      &g_mock,
      mock_cmd_copy_buffer,
      mock_update_desc_sets,
      NULL
  };
  kwfex_vk_transport_t tr = {
      &g_mock,
      with_transport ? mock_eval_copy : NULL,
      with_transport ? mock_eval_desc : NULL
  };
  kwfex_vk_consumer_init(&g_ctx, &disp, with_transport ? &tr : NULL, 1);
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_CMD_BUFFER, H_CMD) == 1, "reg cmd");
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_DEVICE, H_DEV) == 1, "reg dev");
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_BUFFER, H_SRC) == 1, "reg src");
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_BUFFER, H_DST) == 1, "reg dst");
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_BUFFER, H_SENTINEL) == 1, "reg sentinel");
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_BUFFER, H_DECOY) == 1, "reg decoy");
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_DESCRIPTOR_SET, H_SET0) == 1, "reg set0");
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_DESCRIPTOR_SET, H_SET1) == 1, "reg set1");
}

static void test_positive_and_anti_shadowing(void) {
  setup_ctx(1);
  kwfex_vk_consumer_counters_t c;

  /* 1a. 0-region copy no-op (also tested against fixed 192 KiB g_out cap!) */
  memset(g_pkt, 0xaa, sizeof(g_pkt));
  (void)build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 0u, NULL, 0, 0u);
  CHECK(kwfex_vk_consume_copy_buffer_result(&g_ctx, g_pkt, sizeof(g_pkt)) == KWFEX_VKC_OK_CANDIDATE, "0-region copy");
  CHECK(g_mock.copy_calls == 1u && g_mock.last_region_count == 0u && g_mock.last_regions_ptr == NULL, "0-region icd");

  /* 1b. Anti-shadowing copy witness (vk-map non-page-multiple copy = 31 bytes) */
  mock_reset_calls(&g_mock);
  memset(g_mock.src_mem, 0x11, sizeof(g_mock.src_mem));
  memset(g_mock.dst_mem, 0xee, sizeof(g_mock.dst_mem));
  const char *sentinel = "PAYLOAD_CONSUMED_NOT_SHADOWED!!"; /* 31 bytes */
  memcpy(g_mock.src_mem + 0x37u, sentinel, 31u);
  memcpy(g_mock.src_mem + 0x100u, "POIS", 4u);

  const kwfex_vk_buffer_copy_t true_reg = { 0x37u, 0x89u, 31u };
  const kwfex_vk_buffer_copy_t poisoned_caller_reg = { 0x100u, 0x200u, 4u };
  size_t len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &true_reg, 0, 0u);
  g_mock.stub_rc = (int)KWFEX_FT_OK;
  g_mock.stub_buf = g_pkt;
  g_mock.stub_len = len;

  CHECK(kwfex_vk_cmd_copy_buffer(&g_ctx, H_CMD, H_SRC, H_DST, 1u, &poisoned_caller_reg) == KWFEX_VKC_OK_CANDIDATE,
        "anti-shadow copy rc");
  CHECK(g_mock.copy_calls == 1u, "exact 1 copy submit");
  CHECK(g_mock.transport_calls == 1u, "exact 1 transport call");
  CHECK(g_mock.last_regions_ptr != &poisoned_caller_reg, "ICD must NEVER receive caller array ptr");
  CHECK(g_mock.last_regions[0].srcOffset == 0x37u &&
        g_mock.last_regions[0].dstOffset == 0x89u &&
        g_mock.last_regions[0].size == 31u, "ICD received payload region");
  CHECK(memcmp(g_mock.dst_mem + 0x89u, sentinel, 31u) == 0, "sentinel bytes copied");
  CHECK(g_mock.dst_mem[0x200u] == 0xeeu && g_mock.dst_mem[0x203u] == 0xeeu, "poisoned dst untouched");

  /* 1c. Anti-shadowing update_descriptor_sets witness (vk-compute VK_WHOLE_SIZE!) */
  mock_reset_calls(&g_mock);
  const kwfex_vk_descriptor_buffer_info_t decoy_info = { H_DECOY, 0u, 16u };
  const kwfex_vk_write_descriptor_set_t poisoned_write = {
      KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET, NULL, H_SET0, 0u, 0u, 1u,
      KWFEX_VK_DESC_STORAGE_BUFFER, NULL, &decoy_info, NULL
  };
  const kwfex_vk_descriptor_buffer_info_t true_infos0[2] = {
      { H_SENTINEL, 64u, KWFEX_VK_WHOLE_SIZE_U64 },
      { H_SRC, 128u, 512u }
  };
  const kwfex_vk_descriptor_buffer_info_t true_info1 = { H_DST, 0u, 256u };
  const kwfex_vk_write_descriptor_set_t true_writes[4] = {
      { KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET, NULL, H_SET0, 0u, 0u, 2u, KWFEX_VK_DESC_STORAGE_BUFFER, NULL, true_infos0, NULL },
      { KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET, NULL, H_SET1, 1u, 3u, 1u, KWFEX_VK_DESC_UNIFORM_BUFFER, NULL, &true_info1, NULL },
      { KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET, NULL, H_SET0, 2u, 0u, 0u, KWFEX_VK_DESC_UNIFORM_BUFFER_DYNAMIC, NULL, NULL, NULL },
      { KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET, NULL, H_SET1, 3u, 1u, 1u, KWFEX_VK_DESC_STORAGE_BUFFER_DYNAMIC, NULL, &true_info1, NULL }
  };
  len = build_update_desc_packet(g_pkt, H_DEV, 4u, true_writes);
  g_mock.stub_rc = (int)KWFEX_FT_OK;
  g_mock.stub_buf = g_pkt;
  g_mock.stub_len = len;

  CHECK(kwfex_vk_update_descriptor_sets(&g_ctx, H_DEV, 1u, &poisoned_write, 0u, NULL) == KWFEX_VKC_OK_CANDIDATE,
        "anti-shadow desc rc");
  CHECK(g_mock.desc_calls == 1u && g_mock.last_copy_count == 0u && g_mock.last_copies_ptr == NULL, "exact 1 desc submit");
  CHECK(g_mock.last_writes_ptr != &poisoned_write, "ICD must NEVER receive caller writes ptr");
  CHECK(g_mock.last_infos0_ptr != &decoy_info, "ICD must NEVER receive caller infos ptr");
  CHECK(g_mock.last_write_count == 4u && g_mock.last_infos_count == 4u, "decoded write/info counts");
  CHECK(g_mock.last_writes[0].sType == 35u && g_mock.last_writes[0].pNext == NULL &&
        g_mock.last_writes[0].pImageInfo == NULL && g_mock.last_writes[0].pTexelBufferView == NULL, "clean write hdr");
  CHECK(g_mock.last_infos[0].buffer == H_SENTINEL &&
        g_mock.last_infos[0].offset == 64u &&
        g_mock.last_infos[0].range == KWFEX_VK_WHOLE_SIZE_U64, "VK_WHOLE_SIZE sentinel preserved");
  CHECK(g_mock.last_writes[2].descriptorCount == 0u && g_mock.last_writes[2].pBufferInfo == NULL, "0-info write NULL ptr");

  /* 1d. 0-write update no-op */
  mock_reset_calls(&g_mock);
  len = build_update_desc_packet(g_pkt, H_DEV, 0u, NULL);
  CHECK(kwfex_vk_consume_update_descriptor_sets_result(&g_ctx, g_pkt, len) == KWFEX_VKC_OK_CANDIDATE, "0-write noop");
  CHECK(g_mock.desc_calls == 1u && g_mock.last_write_count == 0u && g_mock.last_writes_ptr == NULL, "0-write icd");

  kwfex_vk_consumer_get_counters(&g_ctx, &c);
  CHECK(c.candidate_hits == 4u && c.stock_fallbacks == 0u && c.rejected_invalid == 0u &&
        c.icd_calls_copy == 2u && c.icd_calls_update_desc == 2u, "positive counters");
}

static void expect_copy_rejected(const uint8_t *buf, size_t len, int expected_rc, const char *label) {
  kwfex_vk_consumer_counters_t before, after;
  kwfex_vk_consumer_get_counters(&g_ctx, &before);
  mock_reset_calls(&g_mock);
  const int rc = kwfex_vk_consume_copy_buffer_result(&g_ctx, buf, len);
  kwfex_vk_consumer_get_counters(&g_ctx, &after);
  CHECK(rc == expected_rc, label);
  CHECK(g_mock.copy_calls == 0u, label);
  CHECK(after.rejected_invalid == before.rejected_invalid + 1u, label);
  CHECK(after.candidate_hits == before.candidate_hits, label);
}

static void expect_desc_rejected(const uint8_t *buf, size_t len, int expected_rc, const char *label) {
  kwfex_vk_consumer_counters_t before, after;
  kwfex_vk_consumer_get_counters(&g_ctx, &before);
  mock_reset_calls(&g_mock);
  const int rc = kwfex_vk_consume_update_descriptor_sets_result(&g_ctx, buf, len);
  kwfex_vk_consumer_get_counters(&g_ctx, &after);
  CHECK(rc == expected_rc, label);
  CHECK(g_mock.desc_calls == 0u, label);
  CHECK(after.rejected_invalid == before.rejected_invalid + 1u, label);
  CHECK(after.candidate_hits == before.candidate_hits, label);
}

static void test_negative_rejections(void) {
  setup_ctx(1);
  const kwfex_vk_buffer_copy_t reg1 = { 0u, 8u, 16u };
  size_t len;

  /* Truncated header */
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  expect_copy_rejected(g_pkt, 63u, KWFEX_VKC_ERR_INVALID_RESULT, "truncated hdr");
  /* Truncated payload */
  expect_copy_rejected(g_pkt, len - 1u, KWFEX_VKC_ERR_INVALID_RESULT, "truncated payload");
  /* Corrupt committed */
  wr_u32_le(g_pkt + 0u, 0u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "committed=0");
  wr_u32_le(g_pkt + 0u, 2u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "committed=2");
  /* Corrupt magic */
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  wr_u32_le(g_pkt + 8u, 0xdeadbeefu);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "bad magic");
  /* Wrong op_id */
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  wr_u32_le(g_pkt + 12u, KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "wrong op_id copy");
  /* 1-bit payload flip (SHA-256 mismatch) */
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  g_pkt[KWFEX_FT_RESULT_HEADER_SIZE + 32u] ^= 0x01u;
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "sha256 payload flip");
  /* 1-bit digest flip */
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  g_pkt[32u] ^= 0x80u;
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "sha256 digest flip");
  /* Trailing bytes inside payload_bytes even WITH valid recomputed SHA-256 */
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  wr_u32_le(g_pkt + len, 0x12345678u);
  seal_header(g_pkt, (uint32_t)(len - 64u + 4u), KWFEX_FT_OP_VK_CMD_COPY_BUFFER, 1u, 0u, 16u);
  expect_copy_rejected(g_pkt, len + 4u, KWFEX_VKC_ERR_INVALID_RESULT, "trailing bytes in payload");
  /* Nonzero reserved field in copy header */
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  wr_u32_le(g_pkt + 64u + 28u, 1u);
  seal_header(g_pkt, (uint32_t)(len - 64u), KWFEX_FT_OP_VK_CMD_COPY_BUFFER, 1u, 0u, 16u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "nonzero copy reserved");
  /* count_b != 0 on copy */
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  seal_header(g_pkt, (uint32_t)(len - 64u), KWFEX_FT_OP_VK_CMD_COPY_BUFFER, 1u, 1u, 16u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "count_b != 0 copy");
  /* total_bytes mismatch */
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 1, 999u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "total_bytes mismatch");
  /* u64 total_bytes overflow */
  const kwfex_vk_buffer_copy_t ov_regs[2] = {
      { 0u, 0u, UINT64_MAX - 3u },
      { 0u, 0u, 10u }
  };
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 2u, ov_regs, 1, 6u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "u64 total_bytes overflow");
  /* region_count > 4096 */
  wr_u32_le(g_pkt + 64u + 24u, 4097u);
  seal_header(g_pkt, 32u, KWFEX_FT_OP_VK_CMD_COPY_BUFFER, 4097u, 0u, 0u);
  expect_copy_rejected(g_pkt, 96u, KWFEX_VKC_ERR_INVALID_RESULT, "region_count > 4096");
  /* payload_bytes > MAX_PAYLOAD_BODY (rejected before SHA-256 read) */
  wr_u32_le(g_pkt + 0u, 1u);
  wr_u32_le(g_pkt + 4u, KWFEX_FT_MAX_PAYLOAD_BODY + 1u);
  wr_u32_le(g_pkt + 8u, KWFEX_FT_OUT_MAGIC);
  wr_u32_le(g_pkt + 12u, KWFEX_FT_OP_VK_CMD_COPY_BUFFER);
  expect_copy_rejected(g_pkt, sizeof(g_pkt), KWFEX_VKC_ERR_INVALID_RESULT, "payload > MAX_PAYLOAD_BODY");
  /* Unknown / forged handle + wrong-kind handle */
  len = build_copy_packet(g_pkt, UINT64_C(0xdead), H_SRC, H_DST, 1u, &reg1, 0, 0u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_BAD_HANDLE, "forged cmd handle");
  len = build_copy_packet(g_pkt, H_CMD, UINT64_C(0xbadbad), H_DST, 1u, &reg1, 0, 0u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_BAD_HANDLE, "forged src handle");
  len = build_copy_packet(g_pkt, H_SRC /* buffer as cmd! */, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_BAD_HANDLE, "wrong-kind cmd handle");
  /* Wrapper pinned handle mismatch */
  len = build_copy_packet(g_pkt, H_CMD, H_SENTINEL, H_DST, 1u, &reg1, 0, 0u);
  g_mock.stub_rc = (int)KWFEX_FT_OK;
  g_mock.stub_buf = g_pkt;
  g_mock.stub_len = len;
  mock_reset_calls(&g_mock);
  CHECK(kwfex_vk_cmd_copy_buffer(&g_ctx, H_CMD, H_SRC, H_DST, 1u, &reg1) == KWFEX_VKC_ERR_BAD_HANDLE &&
        g_mock.copy_calls == 0u, "wrapper src mismatch rejected");

  /* Descriptor update negatives */
  const kwfex_vk_descriptor_buffer_info_t bi = { H_SRC, 0u, 64u };
  const kwfex_vk_write_descriptor_set_t w_ok = {
      KWFEX_VK_STRUCTURE_TYPE_WRITE_DESC_SET, NULL, H_SET0, 0u, 0u, 1u,
      KWFEX_VK_DESC_STORAGE_BUFFER, NULL, &bi, NULL
  };
  /* Unsupported descriptor_type (image = 2) */
  kwfex_vk_write_descriptor_set_t w_bad = w_ok;
  w_bad.descriptorType = 2u;
  len = build_update_desc_packet(g_pkt, H_DEV, 1u, &w_bad);
  expect_desc_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "unsupported desc type 2");
  /* Nonzero reserved0 */
  len = build_update_desc_packet(g_pkt, H_DEV, 1u, &w_ok);
  wr_u32_le(g_pkt + 64u + 12u, 1u);
  seal_header(g_pkt, (uint32_t)(len - 64u), KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS, 1u, 1u, 0u);
  expect_desc_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "desc reserved0 != 0");
  /* Nonzero reserved1 */
  len = build_update_desc_packet(g_pkt, H_DEV, 1u, &w_ok);
  wr_u32_le(g_pkt + 64u + 20u, 1u);
  seal_header(g_pkt, (uint32_t)(len - 64u), KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS, 1u, 1u, 0u);
  expect_desc_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "desc reserved1 != 0");
  /* Nonzero total_bytes on desc update */
  len = build_update_desc_packet(g_pkt, H_DEV, 1u, &w_ok);
  seal_header(g_pkt, (uint32_t)(len - 64u), KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS, 1u, 1u, 4u);
  expect_desc_rejected(g_pkt, len, KWFEX_VKC_ERR_INVALID_RESULT, "desc total_bytes != 0");
  /* Forged descriptor_set handle & forged buffer handle */
  w_bad = w_ok;
  w_bad.dstSet = UINT64_C(0x9999);
  len = build_update_desc_packet(g_pkt, H_DEV, 1u, &w_bad);
  expect_desc_rejected(g_pkt, len, KWFEX_VKC_ERR_BAD_HANDLE, "forged dstSet");
  const kwfex_vk_descriptor_buffer_info_t bi_bad = { UINT64_C(0x8888), 0u, 64u };
  w_bad = w_ok;
  w_bad.pBufferInfo = &bi_bad;
  len = build_update_desc_packet(g_pkt, H_DEV, 1u, &w_bad);
  expect_desc_rejected(g_pkt, len, KWFEX_VKC_ERR_BAD_HANDLE, "forged info.buffer");
  /* Wrong-kind handle: descriptor set passed as buffer */
  const kwfex_vk_descriptor_buffer_info_t bi_wrong = { H_SET0, 0u, 64u };
  w_bad = w_ok;
  w_bad.pBufferInfo = &bi_wrong;
  len = build_update_desc_packet(g_pkt, H_DEV, 1u, &w_bad);
  expect_desc_rejected(g_pkt, len, KWFEX_VKC_ERR_BAD_HANDLE, "wrong-kind info.buffer");
  /* Unregistered (destroyed) handle rejected */
  CHECK(kwfex_vk_handle_unregister(&g_ctx, KWFEX_VK_HANDLE_BUFFER, H_DST) == 1, "unregister dst");
  len = build_copy_packet(g_pkt, H_CMD, H_SRC, H_DST, 1u, &reg1, 0, 0u);
  expect_copy_rejected(g_pkt, len, KWFEX_VKC_ERR_BAD_HANDLE, "stale unregistered dst handle");
  /* write_count > 1024 */
  wr_u32_le(g_pkt + 64u + 8u, 1025u);
  wr_u32_le(g_pkt + 64u + 16u, 0u);
  seal_header(g_pkt, 24u, KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS, 1025u, 0u, 0u);
  expect_desc_rejected(g_pkt, 88u, KWFEX_VKC_ERR_INVALID_RESULT, "write_count > 1024");
  /* total_infos > 4096 */
  wr_u32_le(g_pkt + 64u + 8u, 0u);
  wr_u32_le(g_pkt + 64u + 16u, 4097u);
  seal_header(g_pkt, 24u, KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS, 0u, 4097u, 0u);
  expect_desc_rejected(g_pkt, 88u, KWFEX_VKC_ERR_INVALID_RESULT, "total_infos > 4096");
  /* desc_per_write > 1024 */
  wr_u64_le(g_pkt + 64u + 0u, H_DEV);
  wr_u32_le(g_pkt + 64u + 8u, 1u);
  wr_u32_le(g_pkt + 64u + 12u, 0u);
  wr_u32_le(g_pkt + 64u + 16u, 1025u);
  wr_u32_le(g_pkt + 64u + 20u, 0u);
  wr_u64_le(g_pkt + 64u + 24u, H_SET0);
  wr_u32_le(g_pkt + 64u + 32u, 0u);
  wr_u32_le(g_pkt + 64u + 36u, 0u);
  wr_u32_le(g_pkt + 64u + 40u, 1025u);
  wr_u32_le(g_pkt + 64u + 44u, KWFEX_VK_DESC_STORAGE_BUFFER);
  seal_header(g_pkt, 24u + 24u + 1025u * 24u, KWFEX_FT_OP_VK_UPDATE_DESCRIPTOR_SETS, 1u, 1025u, 0u);
  expect_desc_rejected(g_pkt, 64u + 24u + 24u + 1025u * 24u, KWFEX_VKC_ERR_INVALID_RESULT, "desc_per_write > 1024");
  /* Duplicate handle registration with conflicting kind rejected */
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_CMD_BUFFER, H_SRC) == 0, "conflicting kind reg rejected");
}

static void test_fallback_and_fail_closed(void) {
  kwfex_vk_consumer_counters_t c;
  const kwfex_vk_buffer_copy_t reg1 = { 0u, 0u, 16u };

  /* 3a. Transport disabled (NULL) -> clean single stock fallback */
  setup_ctx(0);
  CHECK(kwfex_vk_cmd_copy_buffer(&g_ctx, H_CMD, H_SRC, H_DST, 1u, &reg1) == KWFEX_VKC_OK_FALLBACK, "null transport copy fallback");
  CHECK(kwfex_vk_update_descriptor_sets(&g_ctx, H_DEV, 0u, NULL, 0u, NULL) == KWFEX_VKC_OK_FALLBACK, "null transport desc fallback");
  kwfex_vk_consumer_get_counters(&g_ctx, &c);
  CHECK(c.stock_fallbacks == 2u && c.candidate_hits == 0u && c.rejected_invalid == 0u &&
        g_mock.copy_calls == 1u && g_mock.desc_calls == 1u, "null transport counters");

  /* 3b. Explicit KWFEX_FT_ERR_FALLBACK_UNSUPPORTED -> single pre-effect stock fallback */
  setup_ctx(1);
  g_mock.stub_rc = (int)KWFEX_FT_ERR_FALLBACK_UNSUPPORTED;
  g_mock.stub_buf = NULL;
  g_mock.stub_len = 0u;
  CHECK(kwfex_vk_update_descriptor_sets(&g_ctx, H_DEV, 0u, NULL, 1u, &reg1) == KWFEX_VKC_OK_FALLBACK, "copy_count>0 fallback");
  CHECK(g_mock.desc_calls == 1u && g_mock.last_copy_count == 1u, "single stock desc call");

  /* 3c. KWFEX_FT_ERR_GUEST_FAULT -> fail closed (0 ICD calls, NO fallback!) */
  mock_reset_calls(&g_mock);
  g_mock.stub_rc = (int)KWFEX_FT_ERR_GUEST_FAULT;
  CHECK(kwfex_vk_cmd_copy_buffer(&g_ctx, H_CMD, H_SRC, H_DST, 1u, &reg1) == KWFEX_VKC_ERR_INVALID_RESULT, "guest fault fail-closed");
  CHECK(g_mock.copy_calls == 0u, "zero ICD calls on guest fault");

  /* 3d. Transport returns OK with corrupt packet -> fail closed (0 ICD calls, NO fallback!) */
  mock_reset_calls(&g_mock);
  memset(g_pkt, 0, 64u);
  g_mock.stub_rc = (int)KWFEX_FT_OK;
  g_mock.stub_buf = g_pkt;
  g_mock.stub_len = 64u;
  CHECK(kwfex_vk_cmd_copy_buffer(&g_ctx, H_CMD, H_SRC, H_DST, 1u, &reg1) == KWFEX_VKC_ERR_INVALID_RESULT, "corrupt ok fail-closed");
  CHECK(g_mock.copy_calls == 0u, "zero ICD calls on corrupt ok");

  kwfex_vk_consumer_get_counters(&g_ctx, &c);
  CHECK(c.stock_fallbacks == 1u && c.candidate_hits == 0u && c.rejected_invalid == 2u, "fallback vs rejected counters");
}

static void test_handle_table_capacity(void) {
  memset(&g_mock, 0, sizeof(g_mock));
  kwfex_vk_dispatch_t disp = { &g_mock, mock_cmd_copy_buffer, mock_update_desc_sets, NULL };
  kwfex_vk_consumer_init(&g_ctx, &disp, NULL, 1);
  for (uint32_t i = 0u; i < KWFEX_VK_HANDLE_TABLE_CAP; ++i) {
    CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_BUFFER, (uint64_t)(i + 1u)) == 1, "fill cap");
  }
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_BUFFER, (uint64_t)(KWFEX_VK_HANDLE_TABLE_CAP + 1u)) == 0,
        "overflow cap rejected");
  CHECK(kwfex_vk_handle_unregister(&g_ctx, KWFEX_VK_HANDLE_BUFFER, 1u) == 1, "free 1 slot");
  CHECK(kwfex_vk_handle_register(&g_ctx, KWFEX_VK_HANDLE_BUFFER, (uint64_t)(KWFEX_VK_HANDLE_TABLE_CAP + 1u)) == 1,
        "reuse freed slot");
}

int main(void) {
  test_positive_and_anti_shadowing();
  test_negative_rejections();
  test_fallback_and_fail_closed();
  test_handle_table_capacity();
  printf("PASS [H3_FASTMEM_VK_CONSUMER] checks=%d anti_shadow_copy=1 anti_shadow_desc=1 vk_whole_size=1 negatives=1 fallback=1 handle_table=1\n", g_checks);
  return 0;
}
