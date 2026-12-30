// SPDX-License-Identifier: MIT
// HOST CONTROL ONLY (NOT guest acceptance).
// Focused corrupt-member visibility vs deflate/inflate fallback exercise against
// pinned madler/zlib 1.3.1 (51b7f2ab) compiled with #53 flags:
//   -DZ_SOLO -DZ_PREFIX -DZ_U4=unsigned -fno-strict-aliasing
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

struct alloc_stats {
  uint64_t allocs;
  uint64_t frees;
  uint64_t live_bytes;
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

static void check_no_leak(const struct alloc_stats *st, const char *ctx) {
  if (st->allocs != st->frees || st->live_bytes != 0u) {
    char buf[128];
    snprintf(buf, sizeof(buf), "leak allocs=%llu frees=%llu live=%llu",
             (unsigned long long)st->allocs,
             (unsigned long long)st->frees,
             (unsigned long long)st->live_bytes);
    fail_msg(ctx, buf);
  }
}

static void fill_text(uint8_t *dst, size_t n, uint32_t salt) {
  static const char pat[] =
      "kwfex-corrupt-member-visibility: alpha=0123456789 beta=abcdefg gamma=xyz\n";
  const size_t plen = sizeof(pat) - 1u;
  for (size_t i = 0u; i < n; ++i) {
    dst[i] = (uint8_t)pat[(i + (size_t)salt) % plen];
  }
}

static size_t compress_one(const uint8_t *src,
                           size_t src_len,
                           int wbits,
                           int level,
                           int strategy,
                           const uint8_t *dict,
                           uInt dict_len,
                           uint8_t *dst,
                           size_t dst_cap,
                           struct alloc_stats *st) {
  z_stream ds;
  init_zalloc(&ds, st);
  if (deflateInit2(&ds, level, Z_DEFLATED, wbits, 8, strategy) != Z_OK) {
    fail_msg("compress_one", "deflateInit2 failed");
    return 0u;
  }
  if (dict != NULL && dict_len > 0u) {
    if (deflateSetDictionary(&ds, dict, dict_len) != Z_OK) {
      fail_msg("compress_one", "deflateSetDictionary failed");
      (void)deflateEnd(&ds);
      return 0u;
    }
  }
  ds.next_in = (Bytef *)src;
  ds.avail_in = (uInt)src_len;
  ds.next_out = dst;
  ds.avail_out = (uInt)dst_cap;
  if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
    fail_msg("compress_one", "deflate did not reach Z_STREAM_END");
    (void)deflateEnd(&ds);
    return 0u;
  }
  const size_t out_len = (size_t)ds.total_out;
  (void)deflateEnd(&ds);
  return out_len;
}

static int inflate_stream_cap(const uint8_t *src,
                              size_t src_len,
                              int wbits,
                              uInt out_cap,
                              uint8_t *out,
                              size_t out_cap_total,
                              size_t *out_len,
                              size_t *consumed_in,
                              struct alloc_stats *st) {
  z_stream is;
  init_zalloc(&is, st);
  int rc = inflateInit2(&is, wbits);
  if (rc != Z_OK) {
    return rc;
  }
  size_t in_pos = 0u, out_pos = 0u;
  for (;;) {
    const size_t orem = out_cap_total - out_pos;
    const uInt aout = (orem > (size_t)out_cap) ? out_cap : (uInt)orem;
    is.next_in = (Bytef *)(src + in_pos);
    is.avail_in = (uInt)(src_len - in_pos);
    is.next_out = out + out_pos;
    is.avail_out = aout;
    rc = inflate(&is, Z_NO_FLUSH);
    const size_t did_in = (src_len - in_pos) - (size_t)is.avail_in;
    const size_t did_out = (size_t)(aout - is.avail_out);
    in_pos += did_in;
    out_pos += did_out;
    if (rc != Z_OK) {
      break;
    }
    if (did_in == 0u && did_out == 0u) {
      rc = Z_BUF_ERROR;
      break;
    }
  }
  *out_len = out_pos;
  *consumed_in = in_pos;
  (void)inflateEnd(&is);
  return rc;
}

static uint32_t run_multimember_gzip(struct alloc_stats *st) {
  static const int wbits_modes[2] = { 15 + 16, 15 + 32 };
  static const uInt out_caps[4] = { 1u, 17u, 1024u, 4096u };
  uint8_t p1[2048], p2[2048];
  uint8_t m1[4096], m2[4096], combo[8192], out[8192];
  fill_text(p1, sizeof(p1), 1u);
  fill_text(p2, sizeof(p2), 19u);

  const size_t m1_len = compress_one(p1, sizeof(p1), 15 + 16, 6, Z_DEFAULT_STRATEGY, NULL, 0u, m1, sizeof(m1), st);
  const size_t m2_len = compress_one(p2, sizeof(p2), 15 + 16, 6, Z_DEFAULT_STRATEGY, NULL, 0u, m2, sizeof(m2), st);
  if (m1_len == 0u || m2_len < 20u) {
    fail_msg("gzip_multi", "failed to build members");
    return 0u;
  }

  uint32_t checks = 0u;
  // 4 corruption modes for member 2:
  //   0 = payload bit-flip (Z_DATA_ERROR)
  //   1 = CRC32 trailer flip (Z_DATA_ERROR)
  //   2 = ISIZE trailer flip (Z_DATA_ERROR)
  //   3 = truncated member 2 (Z_BUF_ERROR or Z_DATA_ERROR, never Z_STREAM_END)
  for (size_t wi = 0u; wi < 2u; ++wi) {
    const int wb = wbits_modes[wi];
    for (size_t ci = 0u; ci < 4u; ++ci) {
      for (int mode = 0; mode < 4; ++mode) {
        uint8_t bad2[4096];
        memcpy(bad2, m2, m2_len);
        size_t bad2_len = m2_len;
        if (mode == 0) {
          bad2[10u + (m2_len - 18u) / 2u] ^= 0x04u;
        } else if (mode == 1) {
          bad2[m2_len - 8u] ^= 0x01u;
        } else if (mode == 2) {
          bad2[m2_len - 4u] ^= 0x01u;
        } else {
          bad2_len = m2_len - 3u; // truncate inside trailer
        }
        memcpy(combo, m1, m1_len);
        memcpy(combo + m1_len, bad2, bad2_len);
        const size_t combo_len = m1_len + bad2_len;

        z_stream is;
        init_zalloc(&is, st);
        if (inflateInit2(&is, wb) != Z_OK) {
          fail_msg("gzip_multi", "inflateInit2 failed");
          continue;
        }
        // Member 1 must finish cleanly and leave exact member 2 bytes unconsumed.
        size_t in_pos = 0u, out_pos = 0u;
        int rc = Z_OK;
        for (;;) {
          const uInt aout = (sizeof(out) - out_pos > (size_t)out_caps[ci])
                                ? out_caps[ci]
                                : (uInt)(sizeof(out) - out_pos);
          is.next_in = combo + in_pos;
          is.avail_in = (uInt)(combo_len - in_pos);
          is.next_out = out + out_pos;
          is.avail_out = aout;
          rc = inflate(&is, Z_NO_FLUSH);
          in_pos = combo_len - (size_t)is.avail_in;
          out_pos += (size_t)(aout - is.avail_out);
          if (rc != Z_OK) {
            break;
          }
        }
        if (rc != Z_STREAM_END || in_pos != m1_len || is.avail_in != (uInt)bad2_len ||
            out_pos != sizeof(p1) || memcmp(out, p1, sizeof(p1)) != 0) {
          fail_msg("gzip_multi", "member 1 did not terminate cleanly before member 2");
        }
        // Reset and inflate member 2: MUST surface exact error, never Z_STREAM_END!
        if (inflateReset(&is) != Z_OK) {
          fail_msg("gzip_multi", "inflateReset before member 2 failed");
        }
        size_t out2 = 0u;
        rc = Z_OK;
        for (;;) {
          const uInt aout = (sizeof(out) - out2 > (size_t)out_caps[ci])
                                ? out_caps[ci]
                                : (uInt)(sizeof(out) - out2);
          is.next_in = combo + in_pos;
          is.avail_in = (uInt)(combo_len - in_pos);
          is.next_out = out + out2;
          is.avail_out = aout;
          rc = inflate(&is, Z_NO_FLUSH);
          const size_t did_in = (combo_len - in_pos) - (size_t)is.avail_in;
          const size_t did_out = (size_t)(aout - is.avail_out);
          in_pos += did_in;
          out2 += did_out;
          if (rc != Z_OK) {
            break;
          }
          if (did_in == 0u && did_out == 0u) {
            rc = Z_BUF_ERROR;
            break;
          }
        }
        if (mode < 3) {
          if (rc != Z_DATA_ERROR) {
            fail_msg("gzip_multi", "corrupt member 2 did not return Z_DATA_ERROR");
          }
        } else {
          if (rc != Z_BUF_ERROR && rc != Z_DATA_ERROR) {
            fail_msg("gzip_multi", "truncated member 2 did not surface error");
          }
        }
        if (rc == Z_STREAM_END) {
          fail_msg("gzip_multi", "member 2 error was silently swallowed as Z_STREAM_END");
        }
        (void)inflateEnd(&is);
        ++checks;
      }
    }
  }
  check_no_leak(st, "gzip_multi");
  return checks;
}

static uint32_t run_zip_raw_members(struct alloc_stats *st) {
  uint8_t p1[1024], p3_orig[1024], p3_mod[1024], p5[512];
  uint8_t c1[2048], c2_bad_stored[64], c3[2048], c4[2048], c5[1024], out[4096];
  fill_text(p1, sizeof(p1), 2u);
  fill_text(p3_orig, sizeof(p3_orig), 5u);
  memcpy(p3_mod, p3_orig, sizeof(p3_orig));
  p3_mod[500] ^= 0x01u;
  fill_text(p5, sizeof(p5), 9u);

  const uLong p1_crc = crc32(0UL, p1, (uInt)sizeof(p1));
  const uLong p3_expected_crc = crc32(0UL, p3_orig, (uInt)sizeof(p3_orig));
  uint32_t checks = 0u;

  // Member 1: valid raw DEFLATE member.
  {
    const size_t n1 = compress_one(p1, sizeof(p1), -15, 6, Z_DEFAULT_STRATEGY, NULL, 0u, c1, sizeof(c1), st);
    size_t ol = 0u, cons = 0u;
    if (inflate_stream_cap(c1, n1, -15, 1024u, out, sizeof(out), &ol, &cons, st) != Z_STREAM_END ||
        ol != sizeof(p1) || cons != n1 || crc32(0UL, out, (uInt)ol) != p1_crc ||
        memcmp(out, p1, sizeof(p1)) != 0) {
      fail_msg("zip_raw", "member 1 valid raw inflate mismatch");
    }
    ++checks;
  }

  // Member 2: deterministic stored-block LEN/NLEN mismatch -> exact Z_DATA_ERROR.
  {
    const size_t n2 = compress_one(p1, 16u, -15, 0, Z_DEFAULT_STRATEGY, NULL, 0u, c2_bad_stored, sizeof(c2_bad_stored), st);
    if (n2 < 5u) {
      fail_msg("zip_raw", "stored raw compress too short");
    }
    c2_bad_stored[3] ^= 0xffu; // corrupt NLEN
    size_t ol = 0u, cons = 0u;
    if (inflate_stream_cap(c2_bad_stored, n2, -15, 17u, out, sizeof(out), &ol, &cons, st) != Z_DATA_ERROR) {
      fail_msg("zip_raw", "member 2 corrupted LEN/NLEN did not return Z_DATA_ERROR");
    }
    ++checks;
  }

  // Member 3: valid DEFLATE stream carrying altered byte -> external CRC32 catches corruption!
  {
    const size_t n3 = compress_one(p3_mod, sizeof(p3_mod), -15, 6, Z_DEFAULT_STRATEGY, NULL, 0u, c3, sizeof(c3), st);
    size_t ol = 0u, cons = 0u;
    if (inflate_stream_cap(c3, n3, -15, 1024u, out, sizeof(out), &ol, &cons, st) != Z_STREAM_END ||
        ol != sizeof(p3_mod) || memcmp(out, p3_mod, sizeof(p3_mod)) != 0 ||
        crc32(0UL, out, (uInt)ol) == p3_expected_crc) {
      fail_msg("zip_raw", "member 3 bad external CRC32 was not exposed");
    }
    ++checks;
  }

  // Member 4: truncated raw DEFLATE -> Z_BUF_ERROR (never Z_STREAM_END).
  {
    const size_t n4 = compress_one(p1, sizeof(p1), -15, 6, Z_DEFAULT_STRATEGY, NULL, 0u, c4, sizeof(c4), st);
    size_t ol = 0u, cons = 0u;
    const int rc = inflate_stream_cap(c4, n4 - 2u, -15, 64u, out, sizeof(out), &ol, &cons, st);
    if (rc != Z_BUF_ERROR) {
      fail_msg("zip_raw", "member 4 truncated raw did not return Z_BUF_ERROR");
    }
    ++checks;
  }

  // Member 5: valid raw DEFLATE + 19 trailing garbage bytes -> exact unconsumed avail_in == 19.
  {
    const size_t extra = 19u;
    const size_t n5 = compress_one(p5, sizeof(p5), -15, 6, Z_DEFAULT_STRATEGY, NULL, 0u, c5, sizeof(c5), st);
    uint8_t padded[1024];
    memcpy(padded, c5, n5);
    memset(padded + n5, 0xa5, extra);
    size_t ol = 0u, cons = 0u;
    if (inflate_stream_cap(padded, n5 + extra, -15, 1024u, out, sizeof(out), &ol, &cons, st) != Z_STREAM_END ||
        cons != n5 || (n5 + extra - cons) != extra ||
        ol != sizeof(p5) || memcmp(out, p5, sizeof(p5)) != 0) {
      fail_msg("zip_raw", "member 5 trailing garbage avail_in mismatch");
    }
    ++checks;
  }

  check_no_leak(st, "zip_raw");
  return checks;
}

static uint32_t run_fallback_parity_checks(struct alloc_stats *st) {
  uint8_t plain[2048], comp[4096], comp_ref[4096], out[4096];
  fill_text(plain, sizeof(plain), 13u);
  uint32_t checks = 0u;

  // 1. inflateReset after Z_DATA_ERROR clears error state cleanly and decodes valid stream.
  {
    const size_t clen = compress_one(plain, sizeof(plain), 15, 6, Z_DEFAULT_STRATEGY, NULL, 0u, comp, sizeof(comp), st);
    uint8_t bad[64];
    memset(bad, 0xff, sizeof(bad));
    z_stream is;
    init_zalloc(&is, st);
    (void)inflateInit2(&is, 15);
    is.next_in = bad;
    is.avail_in = (uInt)sizeof(bad);
    is.next_out = out;
    is.avail_out = (uInt)sizeof(out);
    if (inflate(&is, Z_FINISH) != Z_DATA_ERROR) {
      fail_msg("fallback", "expected Z_DATA_ERROR before inflateReset");
    }
    if (inflateReset(&is) != Z_OK) {
      fail_msg("fallback", "inflateReset after Z_DATA_ERROR failed");
    }
    is.next_in = comp;
    is.avail_in = (uInt)clen;
    is.next_out = out;
    is.avail_out = (uInt)sizeof(out);
    if (inflate(&is, Z_FINISH) != Z_STREAM_END || is.total_out != (uLong)sizeof(plain) ||
        memcmp(out, plain, sizeof(plain)) != 0) {
      fail_msg("fallback", "inflateReset did not recover cleanly");
    }
    (void)inflateEnd(&is);
    ++checks;
  }

  // 2. deflateReset after unfinished deflate matches fresh deflateInit2 byte-for-byte.
  {
    const size_t ref_len = compress_one(plain, sizeof(plain), 15, 6, Z_DEFAULT_STRATEGY, NULL, 0u, comp_ref, sizeof(comp_ref), st);
    z_stream ds;
    init_zalloc(&ds, st);
    (void)deflateInit2(&ds, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY);
    ds.next_in = plain;
    ds.avail_in = 123u;
    ds.next_out = comp;
    ds.avail_out = (uInt)sizeof(comp);
    (void)deflate(&ds, Z_NO_FLUSH);
    if (deflateReset(&ds) != Z_OK) {
      fail_msg("fallback", "deflateReset after partial deflate failed");
    }
    ds.next_in = plain;
    ds.avail_in = (uInt)sizeof(plain);
    ds.next_out = comp;
    ds.avail_out = (uInt)sizeof(comp);
    if (deflate(&ds, Z_FINISH) != Z_STREAM_END || (size_t)ds.total_out != ref_len ||
        memcmp(comp, comp_ref, ref_len) != 0) {
      fail_msg("fallback", "deflateReset output differed from fresh stream");
    }
    (void)deflateEnd(&ds);
    ++checks;
  }

  // 3. Fallback modes (Z_HUFFMAN_ONLY, Z_FIXED, stored level=0) preserve Z_DATA_ERROR / Z_BUF_ERROR.
  static const struct { int level; int strat; } modes[3] = {
    { 6, Z_HUFFMAN_ONLY }, { 6, Z_FIXED }, { 0, Z_DEFAULT_STRATEGY }
  };
  for (size_t mi = 0u; mi < 3u; ++mi) {
    const size_t clen = compress_one(plain, sizeof(plain), 15, modes[mi].level, modes[mi].strat, NULL, 0u, comp, sizeof(comp), st);
    comp[clen - 1u] ^= 0x01u; // corrupt Adler32 trailer
    size_t ol = 0u, cons = 0u;
    if (inflate_stream_cap(comp, clen, 15, 256u, out, sizeof(out), &ol, &cons, st) != Z_DATA_ERROR) {
      fail_msg("fallback", "fallback mode bad trailer did not return Z_DATA_ERROR");
    }
    if (inflate_stream_cap(comp, clen - 2u, 15, 256u, out, sizeof(out), &ol, &cons, st) != Z_BUF_ERROR) {
      fail_msg("fallback", "fallback mode truncated stream did not return Z_BUF_ERROR");
    }
    ++checks;
  }

  // 4. Preset dictionary mode preserves Z_NEED_DICT when dictionary is omitted.
  {
    static const uint8_t dict[] = "kwfex-fallback-dict-0123456789";
    const size_t clen = compress_one(plain, sizeof(plain), 15, 6, Z_DEFAULT_STRATEGY,
                                     dict, (uInt)(sizeof(dict) - 1u), comp, sizeof(comp), st);
    size_t ol = 0u, cons = 0u;
    if (inflate_stream_cap(comp, clen, 15, 1024u, out, sizeof(out), &ol, &cons, st) != Z_NEED_DICT) {
      fail_msg("fallback", "omitted dictionary did not return Z_NEED_DICT");
    }
    ++checks;
  }

  check_no_leak(st, "fallback_parity");
  return checks;
}

int main(int argc, char **argv) {
  const char *manifest = NULL;
  for (int i = 1; i + 1 < argc; ++i) {
    if (strcmp(argv[i], "--manifest") == 0) {
      manifest = argv[i + 1];
    }
  }
  struct alloc_stats st;
  memset(&st, 0, sizeof(st));

  const uint32_t gz_n = run_multimember_gzip(&st);
  const uint32_t zip_n = run_zip_raw_members(&st);
  const uint32_t fb_n = run_fallback_parity_checks(&st);
  check_no_leak(&st, "final");

  if (manifest != NULL) {
    FILE *fp = fopen(manifest, "wb");
    if (fp == NULL) {
      fail_msg("manifest", "fopen failed");
    } else {
      fprintf(fp,
              "{\n"
              "  \"scope\": \"host_control_only\",\n"
              "  \"zlib_version\": \"%s\",\n"
              "  \"zlib_commit\": \"51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf\",\n"
              "  \"crc_word_bytes\": %zu,\n"
              "  \"gzip_members\": %u,\n"
              "  \"zip_members\": %u,\n"
              "  \"fallback_checks\": %u,\n"
              "  \"alloc_leaks\": %llu,\n"
              "  \"allocs\": %llu,\n"
              "  \"frees\": %llu\n"
              "}\n",
              zlibVersion(),
              sizeof(z_crc_t),
              gz_n, zip_n, fb_n,
              (unsigned long long)st.live_bytes,
              (unsigned long long)st.allocs,
              (unsigned long long)st.frees);
      fclose(fp);
    }
  }
  if (g_failures != 0) {
    fprintf(stderr, "STREAM_CORRUPT_VISIBILITY_FAIL failures=%d\n", g_failures);
    return 1;
  }
  printf("STREAM_CORRUPT_VISIBILITY_PASS scope=host_control_only gzip_members=%u "
         "zip_members=%u fallback_checks=%u alloc_leaks=%llu crc_word_bytes=%zu zlib=%s\n",
         gz_n, zip_n, fb_n,
         (unsigned long long)st.live_bytes,
         sizeof(z_crc_t),
         zlibVersion());
  return 0;
}
