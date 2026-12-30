// SPDX-License-Identifier: MIT
// Deterministic streaming inflate/deflate correctness fixture suite compiled
// against pinned madler/zlib 1.3.1 (51b7f2ab) using #53 flags:
//   -DZ_SOLO -DZ_PREFIX -DZ_U4=unsigned -fno-strict-aliasing
// Uses a counting caller-supplied allocator to enforce zero leaks (allocs==frees,
// live_bytes==0) and prove pure Z_SOLO compatibility (zero malloc inside zlib).
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#if defined(Z_SOLO) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(z_crc_t) == 4, "Wasm zlib requires a 32-bit CRC word");
#endif

static int g_failures = 0;

static void fail_msg(const char *ctx, const char *detail) {
  fprintf(stderr, "FAIL [%s]: %s\n", ctx, detail);
  ++g_failures;
}

static uint64_t rng_next(uint64_t *s) {
  uint64_t z = (*s += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
}

struct alloc_stats {
  uint64_t allocs;
  uint64_t frees;
  uint64_t live_bytes;
  uint64_t peak_bytes;
};

struct alloc_hdr {
  size_t bytes;
};

static voidpf counting_alloc(voidpf opaque, uInt items, uInt size) {
  struct alloc_stats *st = (struct alloc_stats *)opaque;
  const size_t total = (size_t)items * (size_t)size;
  struct alloc_hdr *h = (struct alloc_hdr *)calloc(1u, sizeof(*h) + total);
  if (h == NULL) {
    return Z_NULL;
  }
  h->bytes = total;
  ++st->allocs;
  st->live_bytes += (uint64_t)total;
  if (st->live_bytes > st->peak_bytes) {
    st->peak_bytes = st->live_bytes;
  }
  return (voidpf)(h + 1);
}

static void counting_free(voidpf opaque, voidpf address) {
  if (address == Z_NULL) {
    return;
  }
  struct alloc_stats *st = (struct alloc_stats *)opaque;
  struct alloc_hdr *h = ((struct alloc_hdr *)address) - 1;
  ++st->frees;
  st->live_bytes -= (uint64_t)h->bytes;
  free(h);
}

static void init_zalloc(z_stream *strm, struct alloc_stats *st) {
  memset(strm, 0, sizeof(*strm));
  strm->zalloc = counting_alloc;
  strm->zfree = counting_free;
  strm->opaque = st;
}

static void fill_pattern(uint8_t *dst, size_t n, int pat, uint64_t seed) {
  if (pat == 0) {
    // Incompressible PRNG bytes
    uint64_t rng = seed;
    for (size_t i = 0u; i < n; ++i) {
      dst[i] = (uint8_t)(rng_next(&rng) & 0xffu);
    }
  } else if (pat == 1) {
    // Text-like compressible ASCII
    static const char phrase[] =
        "kwfex stream fixture: alpha=0123456789 beta=abcdefg gamma=xyz\n";
    const size_t plen = sizeof(phrase) - 1u;
    for (size_t i = 0u; i < n; ++i) {
      dst[i] = (uint8_t)phrase[i % plen];
    }
  } else {
    // All zeros (maximum compression ratio)
    memset(dst, 0, n);
  }
}

static int compress_chunked(const uint8_t *src,
                            size_t src_len,
                            int wbits,
                            int level,
                            uInt avail_in_cap,
                            uInt avail_out_cap,
                            uint8_t **out_buf,
                            size_t *out_len,
                            uLong *out_adler,
                            struct alloc_stats *st) {
  z_stream zs;
  init_zalloc(&zs, st);
  int rc = deflateInit2(&zs, level, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY);
  if (rc != Z_OK) {
    return rc;
  }
  size_t cap = src_len + (src_len >> 3) + 1024u;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (buf == NULL) {
    (void)deflateEnd(&zs);
    return Z_MEM_ERROR;
  }
  size_t in_pos = 0u, out_pos = 0u;
  for (;;) {
    if (out_pos == cap) {
      cap *= 2u;
      uint8_t *nb = (uint8_t *)realloc(buf, cap);
      if (nb == NULL) {
        free(buf);
        (void)deflateEnd(&zs);
        return Z_MEM_ERROR;
      }
      buf = nb;
    }
    const size_t in_rem = src_len - in_pos;
    const uInt ain = (in_rem > (size_t)avail_in_cap) ? avail_in_cap : (uInt)in_rem;
    const size_t out_rem = cap - out_pos;
    const uInt aout = (out_rem > (size_t)avail_out_cap) ? avail_out_cap : (uInt)out_rem;
    const int flush = (in_pos + (size_t)ain == src_len) ? Z_FINISH : Z_NO_FLUSH;

    zs.next_in = (Bytef *)(src + in_pos);
    zs.avail_in = ain;
    zs.next_out = buf + out_pos;
    zs.avail_out = aout;
    rc = deflate(&zs, flush);
    in_pos += (size_t)(ain - zs.avail_in);
    out_pos += (size_t)(aout - zs.avail_out);
    if (rc == Z_STREAM_END) {
      break;
    }
    if (rc != Z_OK) {
      free(buf);
      (void)deflateEnd(&zs);
      return rc;
    }
  }
  if (zs.total_in != (uLong)src_len || zs.total_out != (uLong)out_pos) {
    free(buf);
    (void)deflateEnd(&zs);
    return Z_DATA_ERROR;
  }
  *out_buf = buf;
  *out_len = out_pos;
  *out_adler = zs.adler;
  return deflateEnd(&zs);
}

static int decompress_chunked(const uint8_t *src,
                              size_t src_len,
                              int wbits,
                              uInt avail_in_cap,
                              uInt avail_out_cap,
                              uint8_t **out_buf,
                              size_t *out_len,
                              size_t *consumed_in,
                              uLong *out_adler,
                              struct alloc_stats *st) {
  z_stream zs;
  init_zalloc(&zs, st);
  int rc = inflateInit2(&zs, wbits);
  if (rc != Z_OK) {
    return rc;
  }
  size_t cap = 64u;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (buf == NULL) {
    (void)inflateEnd(&zs);
    return Z_MEM_ERROR;
  }
  size_t in_pos = 0u, out_pos = 0u;
  uInt stalls = 0u;
  for (;;) {
    if (out_pos == cap) {
      cap *= 2u;
      uint8_t *nb = (uint8_t *)realloc(buf, cap);
      if (nb == NULL) {
        free(buf);
        (void)inflateEnd(&zs);
        return Z_MEM_ERROR;
      }
      buf = nb;
    }
    const size_t in_rem = src_len - in_pos;
    const uInt ain = (in_rem > (size_t)avail_in_cap) ? avail_in_cap : (uInt)in_rem;
    const size_t out_rem = cap - out_pos;
    const uInt aout = (out_rem > (size_t)avail_out_cap) ? avail_out_cap : (uInt)out_rem;

    zs.next_in = (Bytef *)(src + in_pos);
    zs.avail_in = ain;
    zs.next_out = buf + out_pos;
    zs.avail_out = aout;
    rc = inflate(&zs, Z_NO_FLUSH);
    const size_t did_in = (size_t)(ain - zs.avail_in);
    const size_t did_out = (size_t)(aout - zs.avail_out);
    in_pos += did_in;
    out_pos += did_out;
    if (rc == Z_STREAM_END) {
      break;
    }
    if (rc == Z_BUF_ERROR && in_pos == src_len && did_in == 0u && did_out == 0u) {
      free(buf);
      (void)inflateEnd(&zs);
      return Z_BUF_ERROR;
    }
    if (rc != Z_OK && rc != Z_BUF_ERROR) {
      free(buf);
      (void)inflateEnd(&zs);
      return rc;
    }
    if (did_in == 0u && did_out == 0u) {
      if (++stalls > 16u) {
        free(buf);
        (void)inflateEnd(&zs);
        return Z_BUF_ERROR;
      }
    } else {
      stalls = 0u;
    }
  }
  if (zs.total_in != (uLong)in_pos || zs.total_out != (uLong)out_pos) {
    free(buf);
    (void)inflateEnd(&zs);
    return Z_DATA_ERROR;
  }
  *out_buf = buf;
  *out_len = out_pos;
  *consumed_in = in_pos;
  *out_adler = zs.adler;
  return inflateEnd(&zs);
}

static void check_no_leak(const struct alloc_stats *st, const char *ctx) {
  if (st->allocs != st->frees || st->live_bytes != 0u) {
    char msg[128];
    snprintf(msg, sizeof(msg), "alloc leak allocs=%llu frees=%llu live=%llu",
             (unsigned long long)st->allocs,
             (unsigned long long)st->frees,
             (unsigned long long)st->live_bytes);
    fail_msg(ctx, msg);
  }
}

static uint32_t run_format_matrix(struct alloc_stats *st) {
  static const int def_wbits[3] = { -15, 15, 15 + 16 };
  static const int levels[4] = { 0, 1, 6, 9 };
  static const size_t sizes[5] = { 0u, 1u, 64u, 4096u, 65536u };
  uint32_t cases = 0u;
  uint8_t *plain = (uint8_t *)malloc(65536u);
  fill_pattern(plain, 65536u, 1, UINT64_C(0x1111));

  for (size_t si = 0u; si < 5u; ++si) {
    const size_t n = sizes[si];
    const uLong want_crc = crc32(0UL, n ? plain : Z_NULL, (uInt)n);
    const uLong want_adler = adler32(1UL, n ? plain : Z_NULL, (uInt)n);
    for (size_t li = 0u; li < 4u; ++li) {
      for (size_t fi = 0u; fi < 3u; ++fi) {
        const int wb = def_wbits[fi];
        uint8_t *comp = NULL, *dec = NULL;
        size_t comp_len = 0u, dec_len = 0u, cons = 0u;
        uLong c_adl = 0UL, d_adl = 0UL;
        if (compress_chunked(plain, n, wb, levels[li], 4096u, 4096u, &comp, &comp_len, &c_adl, st) != Z_OK) {
          fail_msg("format_matrix", "compress failed");
        } else {
          if (wb == 15 + 16 && (comp_len < 18u || comp[0] != 0x1fu || comp[1] != 0x8bu)) {
            fail_msg("format_matrix", "bad gzip header magic");
          }
          if (decompress_chunked(comp, comp_len, wb, 4096u, 4096u, &dec, &dec_len, &cons, &d_adl, st) != Z_OK ||
              dec_len != n || cons != comp_len || (n && memcmp(dec, plain, n) != 0)) {
            fail_msg("format_matrix", "round-trip mismatch");
          }
          if (wb == 15 && (c_adl != want_adler || d_adl != want_adler)) {
            fail_msg("format_matrix", "zlib adler mismatch");
          }
          if (wb == 15 + 16 && (c_adl != want_crc || d_adl != want_crc)) {
            fail_msg("format_matrix", "gzip crc mismatch");
          }
          ++cases;
          free(dec);
          dec = NULL;
          // Auto-detect inflate (wbits = 15 + 32) on both zlib and gzip.
          if (wb == 15 || wb == 15 + 16) {
            if (decompress_chunked(comp, comp_len, 15 + 32, 4096u, 4096u, &dec, &dec_len, &cons, &d_adl, st) != Z_OK ||
                dec_len != n || cons != comp_len || (n && memcmp(dec, plain, n) != 0)) {
              fail_msg("format_matrix", "auto-detect (15+32) mismatch");
            }
            ++cases;
            free(dec);
          }
          free(comp);
        }
      }
    }
  }
  free(plain);
  check_no_leak(st, "format_matrix");
  return cases;
}

static uint32_t run_flush_matrix(struct alloc_stats *st) {
  static const int wbits_list[3] = { -15, 15, 15 + 16 };
  static const int flush_modes[6] = {
    Z_NO_FLUSH, Z_SYNC_FLUSH, Z_PARTIAL_FLUSH, Z_FULL_FLUSH, Z_BLOCK, Z_FINISH
  };
  const size_t c1 = 4096u, c2 = 4096u, c3 = 17u;
  const size_t total = c1 + c2 + c3;
  uint8_t *plain = (uint8_t *)malloc(total);
  fill_pattern(plain, total, 1, UINT64_C(0x2222));
  const uLong want_crc = crc32(0UL, plain, (uInt)total);
  const uLong want_adler = adler32(1UL, plain, (uInt)total);
  uint32_t cases = 0u;

  for (size_t wi = 0u; wi < 3u; ++wi) {
    const int wb = wbits_list[wi];
    for (size_t mi = 0u; mi < 6u; ++mi) {
      const int fmode = flush_modes[mi];
      uint8_t comp[32768];
      size_t comp_len = 0u;
      z_stream ds;
      init_zalloc(&ds, st);
      if (deflateInit2(&ds, 6, Z_DEFLATED, wb, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        fail_msg("flush_matrix", "deflateInit2 failed");
        continue;
      }

      if (fmode == Z_FINISH) {
        ds.next_in = plain;
        ds.avail_in = (uInt)total;
        ds.next_out = comp;
        ds.avail_out = (uInt)sizeof(comp);
        if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
          fail_msg("flush_matrix", "Z_FINISH did not end stream");
        }
        comp_len = (size_t)ds.total_out;
      } else {
        const size_t lens[3] = { c1, c2, c3 };
        size_t off = 0u;
        size_t after_c1 = 0u;
        for (int k = 0; k < 3; ++k) {
          ds.next_in = plain + off;
          ds.avail_in = (uInt)lens[k];
          ds.next_out = comp + comp_len;
          ds.avail_out = (uInt)(sizeof(comp) - comp_len);
          const int rc = deflate(&ds, (k == 2) ? Z_FINISH : fmode);
          comp_len = sizeof(comp) - ds.avail_out;
          off += lens[k];
          if (k == 0) {
            after_c1 = comp_len;
          }
          if ((k < 2 && rc != Z_OK) || (k == 2 && rc != Z_STREAM_END)) {
            fail_msg("flush_matrix", "deflate flush step failed");
          }
        }
        // For sync/partial/full flush, prove chunk 1 inflates completely BEFORE chunk 2 arrives!
        if (fmode == Z_SYNC_FLUSH || fmode == Z_PARTIAL_FLUSH || fmode == Z_FULL_FLUSH) {
          z_stream is;
          uint8_t out1[8192];
          init_zalloc(&is, st);
          if (inflateInit2(&is, wb) != Z_OK) {
            fail_msg("flush_matrix", "inflateInit2 flush-check failed");
          } else {
            is.next_in = comp;
            is.avail_in = (uInt)after_c1;
            is.next_out = out1;
            is.avail_out = (uInt)sizeof(out1);
            const int irc = inflate(&is, Z_SYNC_FLUSH);
            if (irc != Z_OK || is.total_out != (uLong)c1 || memcmp(out1, plain, c1) != 0) {
              fail_msg("flush_matrix", "early flush boundary did not yield chunk 1");
            }
            (void)inflateEnd(&is);
          }
        }
      }
      const uLong def_adl = ds.adler;
      (void)deflateEnd(&ds);

      // Verify full round-trip + Z_BLOCK check when fmode == Z_BLOCK.
      uint8_t *dec = NULL;
      size_t dec_len = 0u, cons = 0u;
      uLong inf_adl = 0UL;
      if (fmode == Z_BLOCK) {
        z_stream is;
        uint8_t out[16384];
        init_zalloc(&is, st);
        if (inflateInit2(&is, wb) != Z_OK) {
          fail_msg("flush_matrix", "inflateInit2 Z_BLOCK failed");
        } else {
          is.next_in = comp;
          is.avail_in = (uInt)comp_len;
          is.next_out = out;
          is.avail_out = (uInt)sizeof(out);
          int rc = Z_OK;
          int saw_block_stop = 0;
          while (rc == Z_OK) {
            rc = inflate(&is, Z_BLOCK);
            if (is.data_type & 128) {
              saw_block_stop = 1;
            }
          }
          if (rc != Z_STREAM_END || !saw_block_stop || is.total_out != (uLong)total ||
              memcmp(out, plain, total) != 0) {
            fail_msg("flush_matrix", "Z_BLOCK inflate mismatch");
          }
          inf_adl = is.adler;
          (void)inflateEnd(&is);
        }
      } else {
        if (decompress_chunked(comp, comp_len, wb, 1024u, 1024u, &dec, &dec_len, &cons, &inf_adl, st) != Z_OK ||
            dec_len != total || cons != comp_len || memcmp(dec, plain, total) != 0) {
          fail_msg("flush_matrix", "flush round-trip mismatch");
        }
        free(dec);
      }
      if (wb == 15 && (def_adl != want_adler || inf_adl != want_adler)) {
        fail_msg("flush_matrix", "zlib adler mismatch");
      }
      if (wb == 15 + 16 && (def_adl != want_crc || inf_adl != want_crc)) {
        fail_msg("flush_matrix", "gzip crc mismatch");
      }
      ++cases;
    }
  }
  free(plain);
  check_no_leak(st, "flush_matrix");
  return cases;
}

static uint32_t run_partial_out_stress(struct alloc_stats *st) {
  static const int wbits_list[3] = { -15, 15, 15 + 16 };
  static const uInt out_caps[6] = { 1u, 7u, 17u, 64u, 1024u, 4096u };
  static const uInt in_caps[5] = { 1u, 13u, 4095u, 4096u, 4097u };
  static const size_t sizes[6] = { 0u, 1u, 64u, 4096u, 65536u, 524288u };
  static const struct { uInt outc; uInt inc; } big_pairs[5] = {
    { 1u, 1u }, { 17u, 13u }, { 64u, 4095u }, { 1024u, 4096u }, { 4096u, 4097u },
  };
  uint32_t cases = 0u;
  uint8_t *plain = (uint8_t *)malloc(524288u);

  for (size_t si = 0u; si < 6u; ++si) {
    const size_t n = sizes[si];
    for (int pat = 0; pat < 3; ++pat) {
      fill_pattern(plain, n, pat, UINT64_C(0x51a00000) + (uint64_t)(si * 16u + (size_t)pat));
      const uLong want_crc = crc32(0UL, n ? plain : Z_NULL, (uInt)n);
      const uLong want_adler = adler32(1UL, n ? plain : Z_NULL, (uInt)n);
      for (size_t wi = 0u; wi < 3u; ++wi) {
        const int wb = wbits_list[wi];
        uint8_t *comp = NULL;
        size_t comp_len = 0u;
        uLong c_adl = 0UL;
        if (compress_chunked(plain, n, wb, 6, 4096u, 4096u, &comp, &comp_len, &c_adl, st) != Z_OK) {
          fail_msg("partial_out", "ref compress failed");
          continue;
        }
        const size_t np = (n == 524288u) ? 5u : 30u;
        for (size_t pi = 0u; pi < np; ++pi) {
          const uInt oc = (n == 524288u) ? big_pairs[pi].outc : out_caps[pi / 5u];
          const uInt ic = (n == 524288u) ? big_pairs[pi].inc : in_caps[pi % 5u];
          uint8_t *dec = NULL;
          size_t dec_len = 0u, cons = 0u;
          uLong d_adl = 0UL;
          const int rc = decompress_chunked(comp, comp_len, wb, ic, oc, &dec, &dec_len, &cons, &d_adl, st);
          if (rc != Z_OK || dec_len != n || cons != comp_len || (n && memcmp(dec, plain, n) != 0)) {
            fail_msg("partial_out", "chunked inflate mismatch");
          }
          if (wb == 15 && d_adl != want_adler) {
            fail_msg("partial_out", "zlib adler mismatch");
          }
          if (wb == 15 + 16 && d_adl != want_crc) {
            fail_msg("partial_out", "gzip crc mismatch");
          }
          free(dec);
          ++cases;
        }
        free(comp);
      }
    }
  }
  free(plain);
  check_no_leak(st, "partial_out");
  return cases;
}

static uint32_t run_corrupt_cases(struct alloc_stats *st) {
  static const int wbits_list[3] = { -15, 15, 15 + 16 };
  const size_t n = 4096u;
  uint8_t *plain = (uint8_t *)malloc(n);
  fill_pattern(plain, n, 1, UINT64_C(0xc0001));
  uint32_t cases = 0u;

  for (size_t wi = 0u; wi < 3u; ++wi) {
    const int wb = wbits_list[wi];
    uint8_t *comp = NULL;
    size_t comp_len = 0u;
    uLong c_adl = 0UL;
    if (compress_chunked(plain, n, wb, 6, 4096u, 4096u, &comp, &comp_len, &c_adl, st) != Z_OK) {
      fail_msg("corrupt_cases", "compress failed");
      continue;
    }

    // 1. Corrupt header (zlib & gzip)
    if (wb == 15 || wb == 15 + 16) {
      uint8_t *bad = (uint8_t *)malloc(comp_len);
      memcpy(bad, comp, comp_len);
      bad[0] ^= 0x55u;
      uint8_t *dec = NULL;
      size_t dl = 0u, cons = 0u;
      uLong da = 0UL;
      if (decompress_chunked(bad, comp_len, wb, 64u, 64u, &dec, &dl, &cons, &da, st) != Z_DATA_ERROR) {
        fail_msg("corrupt_cases", "corrupt header did not return Z_DATA_ERROR");
      }
      free(dec);
      free(bad);
      ++cases;
    }

    // 2. Bad trailer (zlib Adler32, gzip CRC32, gzip ISIZE)
    if (wb == 15) {
      uint8_t *bad = (uint8_t *)malloc(comp_len);
      memcpy(bad, comp, comp_len);
      bad[comp_len - 1u] ^= 0x01u;
      uint8_t *dec = NULL;
      size_t dl = 0u, cons = 0u;
      uLong da = 0UL;
      if (decompress_chunked(bad, comp_len, wb, 64u, 64u, &dec, &dl, &cons, &da, st) != Z_DATA_ERROR) {
        fail_msg("corrupt_cases", "bad zlib adler32 trailer did not return Z_DATA_ERROR");
      }
      free(dec);
      free(bad);
      ++cases;
    } else if (wb == 15 + 16) {
      const size_t flips[2] = { comp_len - 8u, comp_len - 4u };
      for (int k = 0; k < 2; ++k) {
        uint8_t *bad = (uint8_t *)malloc(comp_len);
        memcpy(bad, comp, comp_len);
        bad[flips[k]] ^= 0x01u;
        uint8_t *dec = NULL;
        size_t dl = 0u, cons = 0u;
        uLong da = 0UL;
        if (decompress_chunked(bad, comp_len, wb, 64u, 64u, &dec, &dl, &cons, &da, st) != Z_DATA_ERROR) {
          fail_msg("corrupt_cases", "bad gzip trailer did not return Z_DATA_ERROR");
        }
        free(dec);
        free(bad);
        ++cases;
      }
    }

    // 3. Single-bit flip in compressed body
    {
      uint8_t *bad = (uint8_t *)malloc(comp_len);
      memcpy(bad, comp, comp_len);
      const size_t mid = comp_len / 2u;
      bad[mid] ^= 0x08u;
      uint8_t *dec = NULL;
      size_t dl = 0u, cons = 0u;
      uLong da = 0UL;
      const int rc = decompress_chunked(bad, comp_len, wb, 64u, 64u, &dec, &dl, &cons, &da, st);
      if (wb == -15) {
        if (rc == Z_OK && dl == n && memcmp(dec, plain, n) == 0) {
          fail_msg("corrupt_cases", "raw body bit-flip silently matched original");
        }
      } else if (rc != Z_DATA_ERROR) {
        fail_msg("corrupt_cases", "zlib/gzip body bit-flip did not return Z_DATA_ERROR");
      }
      free(dec);
      free(bad);
      ++cases;
    }

    // 4. Truncated mid-stream (1/4, 1/2, comp_len - 1)
    const size_t truncs[3] = { comp_len / 4u, comp_len / 2u, comp_len - 1u };
    for (int ti = 0; ti < 3; ++ti) {
      uint8_t *dec = NULL;
      size_t dl = 0u, cons = 0u;
      uLong da = 0UL;
      const int rc = decompress_chunked(comp, truncs[ti], wb, 64u, 64u, &dec, &dl, &cons, &da, st);
      if (rc == Z_OK) {
        fail_msg("corrupt_cases", "truncated stream unexpectedly succeeded");
      }
      free(dec);
      ++cases;
    }

    // 5. Trailing bytes after Z_STREAM_END (exact unconsumed avail_in)
    {
      const size_t extra = 17u;
      uint8_t *padded = (uint8_t *)malloc(comp_len + extra);
      memcpy(padded, comp, comp_len);
      memset(padded + comp_len, 0xee, extra);
      uint8_t *dec = NULL;
      size_t dl = 0u, cons = 0u;
      uLong da = 0UL;
      const int rc = decompress_chunked(padded, comp_len + extra, wb, 1024u, 1024u, &dec, &dl, &cons, &da, st);
      if (rc != Z_OK || cons != comp_len || dl != n || memcmp(dec, plain, n) != 0) {
        fail_msg("corrupt_cases", "trailing bytes unconsumed count mismatch");
      }
      free(dec);
      free(padded);
      ++cases;
    }

    free(comp);
  }
  free(plain);
  check_no_leak(st, "corrupt_cases");
  return cases;
}

static uint32_t run_dict_cases(struct alloc_stats *st) {
  static const uint8_t dict[] = "kwfex-preset-dictionary-0123456789-abcdef";
  static const uint8_t wrong_dict[] = "wrong-preset-dictionary-9876543210-fedcba";
  static const uint8_t payload[] =
      "hello kwfex-preset-dictionary-0123456789-abcdef world kwfex-preset-dictionary-0123456789-abcdef!";
  const size_t dlen = sizeof(dict) - 1u;
  const size_t plen = sizeof(payload) - 1u;
  uint8_t comp[512], out[512];
  uint32_t cases = 0u;

  z_stream ds;
  init_zalloc(&ds, st);
  if (deflateInit2(&ds, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY) != Z_OK ||
      deflateSetDictionary(&ds, dict, (uInt)dlen) != Z_OK) {
    fail_msg("dict_cases", "deflateSetDictionary failed");
    return 0u;
  }
  const uLong dict_id = ds.adler;
  ds.next_in = (Bytef *)payload;
  ds.avail_in = (uInt)plen;
  ds.next_out = comp;
  ds.avail_out = (uInt)sizeof(comp);
  if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
    fail_msg("dict_cases", "deflate with dict failed");
  }
  const size_t comp_len = (size_t)ds.total_out;
  (void)deflateEnd(&ds);

  // Case 1: wrong dict rejected with Z_DATA_ERROR
  {
    z_stream is;
    init_zalloc(&is, st);
    (void)inflateInit2(&is, 15);
    is.next_in = comp;
    is.avail_in = (uInt)comp_len;
    is.next_out = out;
    is.avail_out = (uInt)sizeof(out);
    if (inflate(&is, Z_NO_FLUSH) != Z_NEED_DICT || is.adler != dict_id) {
      fail_msg("dict_cases", "expected Z_NEED_DICT with matching dict_id");
    }
    if (inflateSetDictionary(&is, wrong_dict, (uInt)(sizeof(wrong_dict) - 1u)) != Z_DATA_ERROR) {
      fail_msg("dict_cases", "wrong dict was not rejected with Z_DATA_ERROR");
    }
    (void)inflateEnd(&is);
    ++cases;
  }

  // Case 2: right dict completes bit-identically
  {
    z_stream is;
    init_zalloc(&is, st);
    (void)inflateInit2(&is, 15);
    is.next_in = comp;
    is.avail_in = (uInt)comp_len;
    is.next_out = out;
    is.avail_out = (uInt)sizeof(out);
    if (inflate(&is, Z_NO_FLUSH) != Z_NEED_DICT || is.adler != dict_id) {
      fail_msg("dict_cases", "expected Z_NEED_DICT before right dict");
    }
    if (inflateSetDictionary(&is, dict, (uInt)dlen) != Z_OK) {
      fail_msg("dict_cases", "inflateSetDictionary failed");
    }
    if (inflate(&is, Z_FINISH) != Z_STREAM_END || is.total_out != (uLong)plen ||
        memcmp(out, payload, plen) != 0) {
      fail_msg("dict_cases", "dict inflate mismatch");
    }
    (void)inflateEnd(&is);
    ++cases;
  }

  check_no_leak(st, "dict_cases");
  return cases;
}

static uint32_t run_reset_cases(struct alloc_stats *st) {
  static const int seq_wb[4] = { 15, -15, 15 + 16, 15 + 32 };
  static const int def_wb[4] = { 15, -15, 15 + 16, 15 + 16 };
  uint8_t plain[4096];
  uint8_t out[8192];
  uint32_t cases = 0u;

  // 1. deflateReset across 3 payloads
  z_stream ds;
  init_zalloc(&ds, st);
  if (deflateInit2(&ds, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
    fail_msg("reset_cases", "deflateInit2 failed");
    return 0u;
  }
  for (int i = 0; i < 3; ++i) {
    const size_t n = 100u + (size_t)i * 777u;
    fill_pattern(plain, n, i % 3, UINT64_C(0x7000) + (uint64_t)i);
    if (deflateReset(&ds) != Z_OK) {
      fail_msg("reset_cases", "deflateReset failed");
    }
    ds.next_in = plain;
    ds.avail_in = (uInt)n;
    ds.next_out = out;
    ds.avail_out = (uInt)sizeof(out);
    if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
      fail_msg("reset_cases", "deflate after reset failed");
    }
    uint8_t *dec = NULL;
    size_t dl = 0u, cons = 0u;
    uLong da = 0UL;
    if (decompress_chunked(out, (size_t)ds.total_out, 15, 128u, 128u, &dec, &dl, &cons, &da, st) != Z_OK ||
        dl != n || memcmp(dec, plain, n) != 0) {
      fail_msg("reset_cases", "deflateReset round-trip mismatch");
    }
    free(dec);
    ++cases;
  }
  (void)deflateEnd(&ds);

  // 2. inflateReset & inflateReset2 switching zlib -> raw -> gzip -> auto
  z_stream is;
  init_zalloc(&is, st);
  if (inflateInit2(&is, 15) != Z_OK) {
    fail_msg("reset_cases", "inflateInit2 failed");
    return cases;
  }
  for (int i = 0; i < 4; ++i) {
    const size_t n = 256u + (size_t)i * 513u;
    fill_pattern(plain, n, i % 3, UINT64_C(0x8000) + (uint64_t)i);
    uint8_t *comp = NULL;
    size_t cl = 0u;
    uLong ca = 0UL;
    if (compress_chunked(plain, n, def_wb[i], 6, 4096u, 4096u, &comp, &cl, &ca, st) != Z_OK) {
      fail_msg("reset_cases", "compress for reset2 failed");
      continue;
    }
    const int rrc = (i == 0) ? inflateReset(&is) : inflateReset2(&is, seq_wb[i]);
    if (rrc != Z_OK) {
      fail_msg("reset_cases", "inflateReset/Reset2 failed");
    }
    is.next_in = comp;
    is.avail_in = (uInt)cl;
    is.next_out = out;
    is.avail_out = (uInt)sizeof(out);
    if (inflate(&is, Z_FINISH) != Z_STREAM_END || is.total_out != (uLong)n ||
        memcmp(out, plain, n) != 0) {
      fail_msg("reset_cases", "inflateReset2 round-trip mismatch");
    }
    free(comp);
    ++cases;
  }
  (void)inflateEnd(&is);

  check_no_leak(st, "reset_cases");
  return cases;
}

static void write_manifest(const char *path,
                           uint32_t fmt_n,
                           uint32_t flush_n,
                           uint32_t part_n,
                           uint32_t corr_n,
                           uint32_t dict_n,
                           uint32_t reset_n,
                           const struct alloc_stats *st) {
  FILE *fp = fopen(path, "wb");
  if (fp == NULL) {
    fail_msg("manifest", "failed to open manifest output");
    return;
  }
  fprintf(fp,
          "{\n"
          "  \"zlib_version\": \"%s\",\n"
          "  \"zlib_commit\": \"51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf\",\n"
          "  \"crc_word_bytes\": %zu,\n"
          "  \"flags\": \"-DZ_SOLO -DZ_PREFIX -DZ_U4=unsigned -fno-strict-aliasing\",\n"
          "  \"format_matrix\": %u,\n"
          "  \"flush_matrix\": %u,\n"
          "  \"partial_out\": %u,\n"
          "  \"corrupt_cases\": %u,\n"
          "  \"dict_cases\": %u,\n"
          "  \"reset_cases\": %u,\n"
          "  \"allocs\": %llu,\n"
          "  \"frees\": %llu,\n"
          "  \"live_bytes\": %llu,\n"
          "  \"peak_bytes\": %llu\n"
          "}\n",
          zlibVersion(),
          sizeof(z_crc_t),
          fmt_n, flush_n, part_n, corr_n, dict_n, reset_n,
          (unsigned long long)st->allocs,
          (unsigned long long)st->frees,
          (unsigned long long)st->live_bytes,
          (unsigned long long)st->peak_bytes);
  fclose(fp);
}

int main(int argc, char **argv) {
  const char *manifest_path = NULL;
  for (int i = 1; i + 1 < argc; ++i) {
    if (strcmp(argv[i], "--manifest") == 0) {
      manifest_path = argv[i + 1];
    }
  }
  struct alloc_stats st;
  memset(&st, 0, sizeof(st));

  const uint32_t fmt_n = run_format_matrix(&st);
  const uint32_t flush_n = run_flush_matrix(&st);
  const uint32_t part_n = run_partial_out_stress(&st);
  const uint32_t corr_n = run_corrupt_cases(&st);
  const uint32_t dict_n = run_dict_cases(&st);
  const uint32_t reset_n = run_reset_cases(&st);
  check_no_leak(&st, "final");

  if (manifest_path != NULL) {
    write_manifest(manifest_path, fmt_n, flush_n, part_n, corr_n, dict_n, reset_n, &st);
  }
  if (g_failures != 0) {
    fprintf(stderr, "STREAM_FIXTURES_FAIL failures=%d\n", g_failures);
    return 1;
  }
  printf("STREAM_FIXTURES_PASS format_matrix=%u flush_matrix=%u partial_out=%u "
         "corrupt_cases=%u dict_cases=%u reset_cases=%u alloc_leaks=%llu "
         "crc_word_bytes=%zu zlib=%s\n",
         fmt_n, flush_n, part_n, corr_n, dict_n, reset_n,
         (unsigned long long)st.live_bytes,
         sizeof(z_crc_t),
         zlibVersion());
  return 0;
}
