/* SPDX-License-Identifier: MIT */
/*
 * CI conformance harness proving end-to-end real FEX thunkgen-generated
 * guest packer -> kwfex #96 envelope -> checked GuestVA Mixed MM ->
 * real FEX thunkgen-generated host unpacker -> real upstream zlib::uncompress().
 */
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <map>
#include <vector>

#include <zlib.h>

#include "kwfex_zlib_contract.h"

static int g_checks = 0;
static void fail_at(const char *msg, int line) {
  std::fprintf(stderr, "FAIL line %d: %s\n", line, msg);
  std::exit(1);
}
#define CHECK(cond, msg) do { g_checks++; if (!(cond)) fail_at((msg), __LINE__); } while (0)

/* ---- Synthetic Multi-Page GuestVA Mixed MM ---- */
static constexpr uint64_t kPageSize = 4096u;
static constexpr uint64_t kPageMask = kPageSize - 1u;

struct SynthPage {
  uint8_t data[kPageSize]{};
  bool read = true;
  bool write = true;
  bool cow_ro = false;
};

struct SynthMM {
  std::map<uint64_t, SynthPage> pages;
  uint64_t loads = 0u, stores = 0u, read_bytes = 0u, write_bytes = 0u, faults = 0u;

  void map_page(uint64_t va, bool rd = true, bool wr = true, bool cow = false, uint8_t fill = 0u) {
    SynthPage p;
    p.read = rd; p.write = wr; p.cow_ro = cow;
    std::memset(p.data, fill, kPageSize);
    pages[va & ~kPageMask] = p;
  }
  void map_range(uint64_t va, uint64_t len, bool rd = true, bool wr = true, bool cow = false, uint8_t fill = 0u) {
    if (len == 0u) return;
    const uint64_t start = va & ~kPageMask;
    const uint64_t end = (va + len - 1u) & ~kPageMask;
    for (uint64_t p = start; ; p += kPageSize) {
      map_page(p, rd, wr, cow, fill);
      if (p == end) break;
    }
  }
  void seed_bytes(uint64_t va, const void *src, uint64_t len) {
    const auto *b = static_cast<const uint8_t *>(src);
    for (uint64_t i = 0u; i < len; ++i) {
      const uint64_t a = va + i;
      auto it = pages.find(a & ~kPageMask);
      if (it == pages.end()) fail_at("seed_bytes unmapped", __LINE__);
      it->second.data[a & kPageMask] = b[i];
    }
  }
  std::vector<uint8_t> dump_bytes(uint64_t va, uint64_t len) const {
    std::vector<uint8_t> out(static_cast<size_t>(len));
    for (uint64_t i = 0u; i < len; ++i) {
      const uint64_t a = va + i;
      auto it = pages.find(a & ~kPageMask);
      if (it == pages.end()) fail_at("dump_bytes unmapped", __LINE__);
      out[static_cast<size_t>(i)] = it->second.data[a & kPageMask];
    }
    return out;
  }
  void reset_counters() { loads = stores = read_bytes = write_bytes = faults = 0u; }
};

static uint32_t mm_read_span(void *user, uint64_t va, void *host_dst, uint64_t len) {
  auto *mm = static_cast<SynthMM *>(user);
  if (len == 0u) return KWFEX_GVA_ST_OK;
  if (len > UINT64_MAX - va) { mm->faults++; return KWFEX_GVA_ST_FAULT_OVERFLOW; }
  auto *dst = static_cast<uint8_t *>(host_dst);
  for (uint64_t i = 0u; i < len; ++i) {
    const uint64_t a = va + i;
    auto it = mm->pages.find(a & ~kPageMask);
    if (it == mm->pages.end()) { mm->faults++; return KWFEX_GVA_ST_FAULT_UNMAPPED; }
    if (!it->second.read) { mm->faults++; return KWFEX_GVA_ST_FAULT_PROT; }
    dst[i] = it->second.data[a & kPageMask];
  }
  mm->loads++;
  mm->read_bytes += len;
  return KWFEX_GVA_ST_OK;
}

static uint32_t mm_write_span(void *user, uint64_t va, const void *host_src, uint64_t len) {
  auto *mm = static_cast<SynthMM *>(user);
  if (len == 0u) return KWFEX_GVA_ST_OK;
  if (len > UINT64_MAX - va) { mm->faults++; return KWFEX_GVA_ST_FAULT_OVERFLOW; }
  /* Validate ALL target pages before writing ANY byte (cross-page atomicity!). */
  for (uint64_t i = 0u; i < len; ++i) {
    const uint64_t a = va + i;
    auto it = mm->pages.find(a & ~kPageMask);
    if (it == mm->pages.end()) { mm->faults++; return KWFEX_GVA_ST_FAULT_UNMAPPED; }
    if (!it->second.write) { mm->faults++; return KWFEX_GVA_ST_FAULT_PROT; }
    if (it->second.cow_ro) { mm->faults++; return KWFEX_GVA_ST_FAULT_COW_RO; }
  }
  const auto *src = static_cast<const uint8_t *>(host_src);
  for (uint64_t i = 0u; i < len; ++i) {
    const uint64_t a = va + i;
    mm->pages[a & ~kPageMask].data[a & kPageMask] = src[i];
  }
  mm->stores++;
  mm->write_bytes += len;
  return KWFEX_GVA_ST_OK;
}

static uint32_t mm_load_u64(void *user, uint64_t va, uint64_t *out_val) {
  uint8_t b[8];
  const uint32_t st = mm_read_span(user, va, b, 8u);
  if (st != KWFEX_GVA_ST_OK) return st;
  uint64_t v = 0u;
  for (unsigned i = 0u; i < 8u; ++i) v |= (static_cast<uint64_t>(b[i]) << (i * 8u));
  *out_val = v;
  return KWFEX_GVA_ST_OK;
}

static uint32_t mm_store_u64(void *user, uint64_t va, uint64_t val) {
  uint8_t b[8];
  for (unsigned i = 0u; i < 8u; ++i) b[i] = static_cast<uint8_t>((val >> (i * 8u)) & 0xffu);
  return mm_write_span(user, va, b, 8u);
}

struct Bridge {
  SynthMM *mm = nullptr;
  kwfex_gva_ops_t ops{};
  kwfex_host_dispatch_fn host_dispatch = nullptr;
  int last_trc = -1;
  int last_zrc = -999;
  kwfex_ft_zlib_result_v1 last_res{};
  uint32_t calls = 0u;
  bool corrupt_thunk_id = false;
};

static int bridge_transport(
    void *user,
    uint32_t op_id,
    const uint8_t thunk_sha256[32],
    const kwfex_ft_zlib_uncompress_args_v1 *args,
    int *out_zlib_rc,
    kwfex_ft_zlib_result_v1 *out_result) {
  auto *br = static_cast<Bridge *>(user);
  br->calls++;
  CHECK(op_id == KWFEX_FT_OP_ZLIB_UNCOMPRESS, "op_id == 3");
  uint8_t id_copy[32];
  std::memcpy(id_copy, thunk_sha256, 32u);
  if (br->corrupt_thunk_id) id_copy[0] ^= 0xffu;

  int zrc = -999;
  kwfex_ft_zlib_result_v1 res{};
  const int trc = br->host_dispatch(id_copy, args, &br->ops, &res, &zrc);
  br->last_trc = trc;
  br->last_zrc = zrc;
  br->last_res = res;
  *out_zlib_rc = zrc;
  *out_result = res;
  return trc;
}

static std::vector<uint8_t> make_payload(size_t n) {
  std::vector<uint8_t> p(n);
  for (size_t i = 0u; i < n; ++i) {
    p[i] = static_cast<uint8_t>((i * 37u + (i >> 5u) * 13u + (i % 7u)) & 0xffu);
  }
  return p;
}

static std::vector<uint8_t> do_compress(const std::vector<uint8_t> &raw) {
  uLongf cap = compressBound(static_cast<uLong>(raw.size()));
  std::vector<uint8_t> out(static_cast<size_t>(cap));
  CHECK(compress2(out.data(), &cap, raw.data(), static_cast<uLong>(raw.size()), Z_DEFAULT_COMPRESSION) == Z_OK, "compress2");
  out.resize(static_cast<size_t>(cap));
  return out;
}

int main(int argc, char **argv) {
  if (argc != 3) {
    std::fprintf(stderr, "usage: %s <libz_kwfex_guest.so> <libz_kwfex_host.so>\n", argv[0]);
    return 2;
  }
  void *gh = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  void *hh = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
  CHECK(gh != nullptr, dlerror());
  CHECK(hh != nullptr, dlerror());

  auto g_set_tr = reinterpret_cast<kwfex_guest_set_transport_fn>(dlsym(gh, "kwfex_guest_set_transport"));
  auto g_id_fn  = reinterpret_cast<kwfex_guest_thunk_id_fn>(dlsym(gh, "kwfex_guest_thunk_id"));
  auto g_uncomp = reinterpret_cast<kwfex_guest_uncompress_fn>(dlsym(gh, "uncompress"));
  auto h_id_fn  = reinterpret_cast<kwfex_host_thunk_id_fn>(dlsym(hh, "kwfex_host_thunk_id"));
  auto h_disp   = reinterpret_cast<kwfex_host_dispatch_fn>(dlsym(hh, "kwfex_host_dispatch_uncompress"));
  CHECK(g_set_tr && g_id_fn && g_uncomp && h_id_fn && h_disp, "dlsym all exports");

  /* 1. Prove REAL FEX thunkgen generated matching 32-byte SHA-256 function IDs! */
  const uint8_t *gid = g_id_fn();
  const uint8_t *hid = h_id_fn();
  CHECK(std::memcmp(gid, hid, 32u) == 0, "guest & host thunkgen SHA-256 IDs must match");
  char hex[65];
  for (unsigned i = 0u; i < 32u; ++i) std::snprintf(hex + i * 2u, 3u, "%02x", gid[i]);

  SynthMM mm;
  Bridge br;
  br.mm = &mm;
  br.ops = { &mm, mm_load_u64, mm_store_u64, mm_read_span, mm_write_span };
  br.host_dispatch = h_disp;
  g_set_tr(bridge_transport, &br);

  /* 2. Multi-size real zlib uncompress tests including cross-page + 512 GiB high GuestVA! */
  const struct { size_t raw_len; uint64_t base_va; } cases[] = {
      { 64u,    UINT64_C(0x10000) },
      { 4096u,  UINT64_C(0x20ff0) },       /* crosses page boundary! */
      { 65537u, UINT64_C(0x8000000ff0) },  /* 512 GiB high GuestVA, 17 pages, unaligned! */
  };
  for (const auto &tc : cases) {
    mm.pages.clear();
    mm.reset_counters();
    const auto raw = make_payload(tc.raw_len);
    const auto zdata = do_compress(raw);
    const uint64_t src_va = tc.base_va;
    const uint64_t dst_va = tc.base_va + UINT64_C(0x40000);
    const uint64_t len_va = tc.base_va + UINT64_C(0x80ff8); /* crosses page boundary! */
    mm.map_range(src_va, zdata.size());
    mm.map_range(dst_va, tc.raw_len + 16u, true, true, false, 0x5au);
    mm.map_range(len_va, 8u);
    mm.seed_bytes(src_va, zdata.data(), zdata.size());
    const uint64_t cap = static_cast<uint64_t>(tc.raw_len + 16u);
    CHECK(mm_store_u64(&mm, len_va, cap) == KWFEX_GVA_ST_OK, "seed destLen");

    const int rc = g_uncomp(
        reinterpret_cast<uint8_t *>(dst_va),
        reinterpret_cast<uint64_t *>(len_va),
        reinterpret_cast<const uint8_t *>(src_va),
        static_cast<uint64_t>(zdata.size()));
    CHECK(rc == Z_OK, "uncompress Z_OK");
    CHECK(br.last_trc == static_cast<int>(KWFEX_FT_OK), "trc OK");
    CHECK(br.last_res.committed == 1u && br.last_res.magic == KWFEX_FT_OUT_MAGIC &&
          br.last_res.op_id == KWFEX_FT_OP_ZLIB_UNCOMPRESS &&
          br.last_res.total_bytes == tc.raw_len, "result header");
    uint64_t out_len = 0u;
    CHECK(mm_load_u64(&mm, len_va, &out_len) == KWFEX_GVA_ST_OK && out_len == tc.raw_len, "updated destLen");
    const auto got = mm.dump_bytes(dst_va, tc.raw_len);
    CHECK(got == raw, "exact byte-for-byte parity");
    const auto guard = mm.dump_bytes(dst_va + tc.raw_len, 16u);
    for (uint8_t b : guard) CHECK(b == 0x5au, "guard bytes untouched");
  }

  /* 3. Z_BUF_ERROR (tiny destLen) -> zero partial writes! */
  {
    mm.pages.clear();
    const auto raw = make_payload(1024u);
    const auto zdata = do_compress(raw);
    const uint64_t src_va = 0x10000u, dst_va = 0x20000u, len_va = 0x30000u;
    mm.map_range(src_va, zdata.size());
    mm.map_range(dst_va, 64u, true, true, false, 0xaa);
    mm.map_range(len_va, 8u);
    mm.seed_bytes(src_va, zdata.data(), zdata.size());
    mm_store_u64(&mm, len_va, 16u);
    const int rc = g_uncomp(reinterpret_cast<uint8_t *>(dst_va), reinterpret_cast<uint64_t *>(len_va),
                            reinterpret_cast<const uint8_t *>(src_va), zdata.size());
    CHECK(rc == Z_BUF_ERROR && br.last_res.committed == 1u && br.last_res.total_bytes == 0u, "Z_BUF_ERROR");
    for (uint8_t b : mm.dump_bytes(dst_va, 64u)) CHECK(b == 0xaau, "Z_BUF_ERROR zero partial write");
  }

  /* 4. Z_DATA_ERROR (corrupt stream) -> zero partial writes! */
  {
    mm.pages.clear();
    const auto raw = make_payload(512u);
    auto zdata = do_compress(raw);
    zdata[zdata.size() / 2u] ^= 0xffu;
    const uint64_t src_va = 0x10000u, dst_va = 0x20000u, len_va = 0x30000u;
    mm.map_range(src_va, zdata.size());
    mm.map_range(dst_va, 512u, true, true, false, 0xcc);
    mm.map_range(len_va, 8u);
    mm.seed_bytes(src_va, zdata.data(), zdata.size());
    mm_store_u64(&mm, len_va, 512u);
    const int rc = g_uncomp(reinterpret_cast<uint8_t *>(dst_va), reinterpret_cast<uint64_t *>(len_va),
                            reinterpret_cast<const uint8_t *>(src_va), zdata.size());
    CHECK(rc == Z_DATA_ERROR && br.last_res.committed == 1u && br.last_res.total_bytes == 0u, "Z_DATA_ERROR");
    for (uint8_t b : mm.dump_bytes(dst_va, 512u)) CHECK(b == 0xccu, "Z_DATA_ERROR zero partial write");
  }

  /* 5. Faults: COW_RO dest, PROT_NONE source, unmapped destLen, 64-bit wraparound overflow! */
  {
    mm.pages.clear();
    const auto raw = make_payload(256u);
    const auto zdata = do_compress(raw);
    const uint64_t src_va = 0x10000u, dst_va = 0x20000u, len_va = 0x30000u;
    mm.map_range(src_va, zdata.size());
    mm.map_range(dst_va, 256u, true, true, true /* cow_ro! */, 0x77);
    mm.map_range(len_va, 8u);
    mm.seed_bytes(src_va, zdata.data(), zdata.size());
    mm_store_u64(&mm, len_va, 256u);
    int rc = g_uncomp(reinterpret_cast<uint8_t *>(dst_va), reinterpret_cast<uint64_t *>(len_va),
                      reinterpret_cast<const uint8_t *>(src_va), zdata.size());
    CHECK(rc == -97 && br.last_trc == static_cast<int>(KWFEX_FT_ERR_GUEST_FAULT), "COW_RO fault");
    for (uint8_t b : mm.dump_bytes(dst_va, 256u)) CHECK(b == 0x77u, "COW_RO zero write");

    mm.map_range(src_va, zdata.size(), false, false); /* PROT_NONE */
    rc = g_uncomp(reinterpret_cast<uint8_t *>(dst_va), reinterpret_cast<uint64_t *>(len_va),
                  reinterpret_cast<const uint8_t *>(src_va), zdata.size());
    CHECK(rc == -97 && br.last_trc == static_cast<int>(KWFEX_FT_ERR_GUEST_FAULT), "PROT_NONE fault");

    rc = g_uncomp(reinterpret_cast<uint8_t *>(dst_va), reinterpret_cast<uint64_t *>(UINT64_C(0xfffffffffffffffc)),
                  reinterpret_cast<const uint8_t *>(src_va), zdata.size());
    CHECK(rc == -97 && br.last_trc == static_cast<int>(KWFEX_FT_ERR_GUEST_FAULT), "wraparound overflow");
  }

  /* 6. Pre-side-effect oversized fallback -> KWFEX_FT_ERR_FALLBACK_UNSUPPORTED (3)! */
  {
    mm.pages.clear();
    const uint64_t src_va = 0x10000u, dst_va = 0x20000u, len_va = 0x30000u;
    mm.map_range(len_va, 8u);
    mm_store_u64(&mm, len_va, KWFEX_FT_ZLIB_MAX_DST_BYTES + 1u);
    const int rc = g_uncomp(reinterpret_cast<uint8_t *>(dst_va), reinterpret_cast<uint64_t *>(len_va),
                            reinterpret_cast<const uint8_t *>(src_va), 64u);
    CHECK(rc == -98 && br.last_trc == static_cast<int>(KWFEX_FT_ERR_FALLBACK_UNSUPPORTED), "oversized fallback");
  }

  /* 7. Mismatched FEX thunkgen SHA-256 ID rejected before host dispatch! */
  {
    br.corrupt_thunk_id = true;
    const int rc = g_uncomp(reinterpret_cast<uint8_t *>(0x20000u), reinterpret_cast<uint64_t *>(0x30000u),
                            reinterpret_cast<const uint8_t *>(0x10000u), 64u);
    CHECK(rc == -97 && br.last_trc == static_cast<int>(KWFEX_FT_ERR_INVALID_ARG), "wrong thunk_id rejected");
    br.corrupt_thunk_id = false;
  }

  std::printf("PASS [H3_FEX_THUNKGEN_ZLIB] checks=%d thunk_id=%s multi_page=1 high_va_512g=1 z_buf_err=1 z_data_err=1 cow_ro=1 prot_none=1 overflow=1 fallback=1 bad_id=1\n",
              g_checks, hex);
  dlclose(gh);
  dlclose(hh);
  return 0;
}
