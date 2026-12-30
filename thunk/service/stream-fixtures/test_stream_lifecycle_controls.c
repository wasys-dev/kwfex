// SPDX-License-Identifier: MIT
// HOST CONTROL ONLY (NOT guest acceptance).
// Streaming lifecycle host controls against pinned madler/zlib 1.3.1 (51b7f2ab)
// compiled with #53 flags: -DZ_SOLO -DZ_PREFIX -DZ_U4=unsigned -fno-strict-aliasing
// Covers:
//   1. Preset dictionaries (zlib wbits=15 + raw wbits=-15)
//   2. Mid-stream fork/clone (deflateCopy divergent suffixes + abort, inflateCopy)
//   3. Dynamic reset/reconfig (inflateReset, inflateReset2, deflateReset, deflateParams)
//   4. Bit-level prime (deflatePrime / inflatePrime)
//   5. Gzip headers (deflateSetHeader / inflateGetHeader incl. hcrc/extra/name/comment)
//   6. Unclean-exit / mid-stream abort teardown (allocs==frees && live_bytes==0)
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
      "kwfex-lifecycle-control: alpha=0123456789 beta=abcdefg gamma=xyz\n";
  const size_t plen = sizeof(pat) - 1u;
  for (size_t i = 0u; i < n; ++i) {
    dst[i] = (uint8_t)(pat[(i + (size_t)salt) % plen]);
  }
}

static uint32_t inflate_with_cap(const uint8_t *comp,
                                 size_t comp_len,
                                 int wbits,
                                 const uint8_t *raw_dict,
                                 uInt raw_dict_len,
                                 uInt out_cap,
                                 uint8_t *out,
                                 size_t out_max,
                                 size_t *out_len) {
  struct alloc_stats local_st;
  memset(&local_st, 0, sizeof(local_st));
  z_stream is;
  init_zalloc(&is, &local_st);
  if (inflateInit2(&is, wbits) != Z_OK) {
    return (uint32_t)Z_MEM_ERROR;
  }
  if (wbits < 0 && raw_dict != NULL && raw_dict_len > 0u) {
    if (inflateSetDictionary(&is, raw_dict, raw_dict_len) != Z_OK) {
      (void)inflateEnd(&is);
      return (uint32_t)Z_DATA_ERROR;
    }
  }
  size_t in_pos = 0u, out_pos = 0u;
  int rc = Z_OK;
  for (;;) {
    const size_t orem = out_max - out_pos;
    const uInt aout = (orem > (size_t)out_cap) ? out_cap : (uInt)orem;
    is.next_in = (Bytef *)(comp + in_pos);
    is.avail_in = (uInt)(comp_len - in_pos);
    is.next_out = out + out_pos;
    is.avail_out = aout;
    rc = inflate(&is, Z_NO_FLUSH);
    in_pos = comp_len - (size_t)is.avail_in;
    out_pos += (size_t)(aout - is.avail_out);
    if (rc == Z_NEED_DICT && wbits > 0 && raw_dict != NULL) {
      if (inflateSetDictionary(&is, raw_dict, raw_dict_len) != Z_OK) {
        (void)inflateEnd(&is);
        return (uint32_t)Z_DATA_ERROR;
      }
      continue;
    }
    if (rc == Z_STREAM_END) {
      rc = Z_OK;
      break;
    }
    if (rc != Z_OK) {
      break;
    }
    if (out_pos == out_max) {
      rc = Z_BUF_ERROR;
      break;
    }
  }
  *out_len = out_pos;
  (void)inflateEnd(&is);
  check_no_leak(&local_st, "inflate_with_cap");
  return (uint32_t)rc;
}

static uint32_t run_dict_controls(struct alloc_stats *st) {
  static const uint8_t dict[] = "kwfex-shared-dictionary-0123456789-abcdef-ghijkl";
  static const uint8_t wrong_dict[] = "wrong-shared-dictionary-9876543210-fedcba-lkjihg";
  static const uInt out_caps[4] = { 1u, 17u, 1024u, 4096u };
  const uInt dlen = (uInt)(sizeof(dict) - 1u);
  const uLong expected_id = adler32(adler32(0UL, Z_NULL, 0u), dict, dlen);
  uint8_t plain[8192];
  memcpy(plain, dict, dlen);
  fill_text(plain + dlen, sizeof(plain) - dlen, 3u);
  uint32_t cases = 0u;

  // 1. zlib preset dictionary (wbits=15): Z_NEED_DICT, dict_id check, wrong dict, 4 avail_out caps.
  {
    uint8_t comp[16384], out[16384];
    z_stream ds;
    init_zalloc(&ds, st);
    if (deflateInit2(&ds, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY) != Z_OK ||
        deflateSetDictionary(&ds, dict, dlen) != Z_OK ||
        ds.adler != expected_id) {
      fail_msg("dict", "zlib deflateSetDictionary or dict_id mismatch");
    }
    ds.next_in = plain;
    ds.avail_in = (uInt)sizeof(plain);
    ds.next_out = comp;
    ds.avail_out = (uInt)sizeof(comp);
    if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
      fail_msg("dict", "zlib dict deflate failed");
    }
    const size_t clen = (size_t)ds.total_out;
    (void)deflateEnd(&ds);

    // Wrong dict rejected with Z_DATA_ERROR + exact dict_id match.
    z_stream is;
    init_zalloc(&is, st);
    (void)inflateInit2(&is, 15);
    is.next_in = comp;
    is.avail_in = (uInt)clen;
    is.next_out = out;
    is.avail_out = (uInt)sizeof(out);
    if (inflate(&is, Z_NO_FLUSH) != Z_NEED_DICT || is.adler != expected_id) {
      fail_msg("dict", "zlib expected Z_NEED_DICT with matching dict_id");
    }
    if (inflateSetDictionary(&is, wrong_dict, (uInt)(sizeof(wrong_dict) - 1u)) != Z_DATA_ERROR) {
      fail_msg("dict", "zlib wrong dict not rejected");
    }
    (void)inflateEnd(&is);
    ++cases;

    for (size_t ci = 0u; ci < 4u; ++ci) {
      size_t dsz = 0u;
      if (inflate_with_cap(comp, clen, 15, dict, dlen, out_caps[ci], out, sizeof(out), &dsz) != (uint32_t)Z_OK ||
          dsz != sizeof(plain) || memcmp(out, plain, sizeof(plain)) != 0) {
        fail_msg("dict", "zlib dict chunked inflate mismatch");
      }
      ++cases;
    }
  }

  // 2. raw DEFLATE preset dictionary (wbits=-15): no header, no Z_NEED_DICT, 4 avail_out caps.
  {
    uint8_t comp[16384], out[16384];
    z_stream ds;
    init_zalloc(&ds, st);
    if (deflateInit2(&ds, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK ||
        deflateSetDictionary(&ds, dict, dlen) != Z_OK) {
      fail_msg("dict", "raw deflateSetDictionary failed");
    }
    ds.next_in = plain;
    ds.avail_in = (uInt)sizeof(plain);
    ds.next_out = comp;
    ds.avail_out = (uInt)sizeof(comp);
    if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
      fail_msg("dict", "raw dict deflate failed");
    }
    const size_t clen = (size_t)ds.total_out;
    (void)deflateEnd(&ds);

    for (size_t ci = 0u; ci < 4u; ++ci) {
      size_t dsz = 0u;
      if (inflate_with_cap(comp, clen, -15, dict, dlen, out_caps[ci], out, sizeof(out), &dsz) != (uint32_t)Z_OK ||
          dsz != sizeof(plain) || memcmp(out, plain, sizeof(plain)) != 0) {
        fail_msg("dict", "raw dict chunked inflate mismatch");
      }
      ++cases;
    }
  }

  check_no_leak(st, "dict_controls");
  return cases;
}

static uint32_t run_copy_controls(struct alloc_stats *st) {
  uint8_t prefix[4096], suffixA[2048], suffixB[2048];
  uint8_t fullA[6144], fullB[6144];
  uint8_t compA[16384], compB[16384], outA[16384], outB[16384];
  fill_text(prefix, sizeof(prefix), 0u);
  fill_text(suffixA, sizeof(suffixA), 7u);
  for (size_t i = 0u; i < sizeof(suffixB); ++i) {
    suffixB[i] = (uint8_t)('A' + (i % 26u));
  }
  memcpy(fullA, prefix, sizeof(prefix));
  memcpy(fullA + sizeof(prefix), suffixA, sizeof(suffixA));
  memcpy(fullB, prefix, sizeof(prefix));
  memcpy(fullB + sizeof(prefix), suffixB, sizeof(suffixB));
  uint32_t cases = 0u;

  // 1. deflateCopy with divergent suffixes + abort isolation.
  {
    z_stream dsA, dsB, dsAbort;
    init_zalloc(&dsA, st);
    if (deflateInit2(&dsA, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
      fail_msg("copy", "deflateInit2 failed");
      return 0u;
    }
    dsA.next_in = prefix;
    dsA.avail_in = (uInt)sizeof(prefix);
    dsA.next_out = compA;
    dsA.avail_out = (uInt)sizeof(compA);
    if (deflate(&dsA, Z_SYNC_FLUSH) != Z_OK) {
      fail_msg("copy", "deflate prefix failed");
    }
    const size_t mid_out = (size_t)dsA.total_out;

    // Clone dsB and dsAbort mid-stream.
    memset(&dsB, 0, sizeof(dsB));
    memset(&dsAbort, 0, sizeof(dsAbort));
    if (deflateCopy(&dsB, &dsA) != Z_OK || deflateCopy(&dsAbort, &dsA) != Z_OK) {
      fail_msg("copy", "deflateCopy failed");
    }
    // Abort dsAbort immediately (unfinished -> Z_DATA_ERROR, zero leak).
    if (deflateEnd(&dsAbort) != Z_DATA_ERROR) {
      fail_msg("copy", "deflateEnd on cloned unfinished stream expected Z_DATA_ERROR");
    }
    ++cases;

    // Feed divergent suffixes into dsA and dsB.
    memcpy(compB, compA, mid_out);
    dsA.next_in = suffixA;
    dsA.avail_in = (uInt)sizeof(suffixA);
    dsA.next_out = compA + mid_out;
    dsA.avail_out = (uInt)(sizeof(compA) - mid_out);
    dsB.next_in = suffixB;
    dsB.avail_in = (uInt)sizeof(suffixB);
    dsB.next_out = compB + mid_out;
    dsB.avail_out = (uInt)(sizeof(compB) - mid_out);
    if (deflate(&dsA, Z_FINISH) != Z_STREAM_END || deflate(&dsB, Z_FINISH) != Z_STREAM_END) {
      fail_msg("copy", "deflateCopy divergent finish failed");
    }
    const size_t lenA = (size_t)dsA.total_out;
    const size_t lenB = (size_t)dsB.total_out;
    (void)deflateEnd(&dsA);
    (void)deflateEnd(&dsB);

    size_t decA = 0u, decB = 0u;
    if (inflate_with_cap(compA, lenA, 15, NULL, 0u, 1024u, outA, sizeof(outA), &decA) != (uint32_t)Z_OK ||
        decA != sizeof(fullA) || memcmp(outA, fullA, sizeof(fullA)) != 0) {
      fail_msg("copy", "deflateCopy branch A mismatch");
    }
    if (inflate_with_cap(compB, lenB, 15, NULL, 0u, 1024u, outB, sizeof(outB), &decB) != (uint32_t)Z_OK ||
        decB != sizeof(fullB) || memcmp(outB, fullB, sizeof(fullB)) != 0) {
      fail_msg("copy", "deflateCopy branch B mismatch");
    }
    ++cases;

    // 2. inflateCopy mid-stream: corrupt copy B while copy A completes bit-identically.
    z_stream isA, isB;
    init_zalloc(&isA, st);
    (void)inflateInit2(&isA, 15);
    const size_t half = lenA / 2u;
    isA.next_in = compA;
    isA.avail_in = (uInt)half;
    isA.next_out = outA;
    isA.avail_out = (uInt)sizeof(outA);
    if (inflate(&isA, Z_NO_FLUSH) != Z_OK) {
      fail_msg("copy", "inflateCopy first half failed");
    }
    memset(&isB, 0, sizeof(isB));
    if (inflateCopy(&isB, &isA) != Z_OK) {
      fail_msg("copy", "inflateCopy failed");
    }
    // Corrupt remaining input fed to copy B.
    uint8_t bad_tail[16384];
    const size_t tail_len = lenA - half;
    memcpy(bad_tail, compA + half, tail_len);
    bad_tail[tail_len - 1u] ^= 0xffu;
    isB.next_in = bad_tail;
    isB.avail_in = (uInt)tail_len;
    isB.next_out = outB;
    isB.avail_out = (uInt)sizeof(outB);
    if (inflate(&isB, Z_FINISH) != Z_DATA_ERROR) {
      fail_msg("copy", "corrupted inflateCopy branch B did not return Z_DATA_ERROR");
    }
    (void)inflateEnd(&isB);

    // Finish original copy A cleanly.
    isA.next_in = compA + half;
    isA.avail_in = (uInt)tail_len;
    if (inflate(&isA, Z_FINISH) != Z_STREAM_END || isA.total_out != (uLong)sizeof(fullA) ||
        memcmp(outA, fullA, sizeof(fullA)) != 0) {
      fail_msg("copy", "inflateCopy branch A corrupted by branch B");
    }
    (void)inflateEnd(&isA);
    ++cases;
  }

  check_no_leak(st, "copy_controls");
  return cases;
}

static uint32_t run_reset_and_params_controls(struct alloc_stats *st) {
  uint8_t c1[2048], c2[2048], c3[2048], plain[6144], comp[16384], out[16384];
  fill_text(c1, sizeof(c1), 1u);
  fill_text(c2, sizeof(c2), 11u);
  memset(c3, 'Z', sizeof(c3));
  memcpy(plain, c1, sizeof(c1));
  memcpy(plain + sizeof(c1), c2, sizeof(c2));
  memcpy(plain + sizeof(c1) + sizeof(c2), c3, sizeof(c3));
  uint32_t cases = 0u;

  // 1. deflateParams mid-stream: 1/DEFAULT -> 9/HUFFMAN_ONLY -> 0/RLE.
  {
    z_stream ds;
    init_zalloc(&ds, st);
    if (deflateInit2(&ds, 1, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
      fail_msg("reset_params", "deflateInit2 failed");
      return 0u;
    }
    ds.next_out = comp;
    ds.avail_out = (uInt)sizeof(comp);
    ds.next_in = c1;
    ds.avail_in = (uInt)sizeof(c1);
    if (deflate(&ds, Z_NO_FLUSH) != Z_OK) {
      fail_msg("reset_params", "deflate c1 failed");
    }
    if (deflateParams(&ds, 9, Z_HUFFMAN_ONLY) != Z_OK) {
      fail_msg("reset_params", "deflateParams 9/HUFFMAN_ONLY failed");
    }
    ds.next_in = c2;
    ds.avail_in = (uInt)sizeof(c2);
    if (deflate(&ds, Z_NO_FLUSH) != Z_OK) {
      fail_msg("reset_params", "deflate c2 failed");
    }
    if (deflateParams(&ds, 0, Z_RLE) != Z_OK) {
      fail_msg("reset_params", "deflateParams 0/RLE failed");
    }
    ds.next_in = c3;
    ds.avail_in = (uInt)sizeof(c3);
    if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
      fail_msg("reset_params", "deflate c3 finish failed");
    }
    const size_t clen = (size_t)ds.total_out;
    (void)deflateEnd(&ds);

    size_t dsz = 0u;
    if (inflate_with_cap(comp, clen, 15, NULL, 0u, 512u, out, sizeof(out), &dsz) != (uint32_t)Z_OK ||
        dsz != sizeof(plain) || memcmp(out, plain, sizeof(plain)) != 0) {
      fail_msg("reset_params", "deflateParams round-trip mismatch");
    }
    ++cases;
  }

  // 2. deflateReset + inflateReset + inflateReset2 across zlib -> raw -> gzip -> auto.
  {
    static const int d_wb[4] = { 15, -15, 15 + 16, 15 + 16 };
    static const int i_wb[4] = { 15, -15, 15 + 16, 15 + 32 };
    z_stream ds, is;
    init_zalloc(&ds, st);
    init_zalloc(&is, st);
    (void)deflateInit2(&ds, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY);
    (void)inflateInit2(&is, 15);
    for (int i = 0; i < 4; ++i) {
      if (i == 0) {
        if (deflateReset(&ds) != Z_OK) {
          fail_msg("reset_params", "deflateReset failed");
        }
        ds.next_in = plain;
        ds.avail_in = (uInt)sizeof(plain);
        ds.next_out = comp;
        ds.avail_out = (uInt)sizeof(comp);
        if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
          fail_msg("reset_params", "deflate after reset failed");
        }
      } else {
        z_stream tmp;
        init_zalloc(&tmp, st);
        (void)deflateInit2(&tmp, 6, Z_DEFLATED, d_wb[i], 8, Z_DEFAULT_STRATEGY);
        tmp.next_in = plain;
        tmp.avail_in = (uInt)sizeof(plain);
        tmp.next_out = comp;
        tmp.avail_out = (uInt)sizeof(comp);
        if (deflate(&tmp, Z_FINISH) != Z_STREAM_END) {
          fail_msg("reset_params", "tmp deflate failed");
        }
        ds.total_out = tmp.total_out;
        (void)deflateEnd(&tmp);
      }
      const int irc = (i == 0) ? inflateReset(&is) : inflateReset2(&is, i_wb[i]);
      if (irc != Z_OK) {
        fail_msg("reset_params", "inflateReset/Reset2 failed");
      }
      is.next_in = comp;
      is.avail_in = (uInt)ds.total_out;
      is.next_out = out;
      is.avail_out = (uInt)sizeof(out);
      if (inflate(&is, Z_FINISH) != Z_STREAM_END || is.total_out != (uLong)sizeof(plain) ||
          memcmp(out, plain, sizeof(plain)) != 0) {
        fail_msg("reset_params", "inflateReset2 round-trip mismatch");
      }
      ++cases;
    }
    (void)inflateEnd(&is);
    (void)deflateEnd(&ds);
  }

  check_no_leak(st, "reset_params_controls");
  return cases;
}

static uint32_t run_prime_controls(struct alloc_stats *st) {
  static const uint8_t payload[] = "kwfex-prime-bit-offset-control-payload-1234567890!";
  uint8_t comp[1024], out[1024];
  z_stream ds, is;
  init_zalloc(&ds, st);
  if (deflateInit2(&ds, 6, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
    fail_msg("prime", "deflateInit2 raw failed");
    return 0u;
  }
  // Inject 5 leading sentinel bits (0x15) before the raw deflate stream.
  if (deflatePrime(&ds, 5, 0x15) != Z_OK) {
    fail_msg("prime", "deflatePrime failed");
  }
  ds.next_in = (Bytef *)payload;
  ds.avail_in = (uInt)(sizeof(payload) - 1u);
  ds.next_out = comp;
  ds.avail_out = (uInt)sizeof(comp);
  if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
    fail_msg("prime", "deflate after prime failed");
  }
  const size_t clen = (size_t)ds.total_out;
  (void)deflateEnd(&ds);

  if (clen < 2u || (comp[0] & 0x1fu) != 0x15u) {
    fail_msg("prime", "leading 5 primed bits mismatch");
  }
  init_zalloc(&is, st);
  if (inflateInit2(&is, -15) != Z_OK) {
    fail_msg("prime", "inflateInit2 raw failed");
    return 0u;
  }
  // Feed the remaining 3 bits of comp[0] via inflatePrime, then resume at comp + 1.
  if (inflatePrime(&is, 3, (int)(comp[0] >> 5)) != Z_OK) {
    fail_msg("prime", "inflatePrime failed");
  }
  is.next_in = comp + 1;
  is.avail_in = (uInt)(clen - 1u);
  is.next_out = out;
  is.avail_out = (uInt)sizeof(out);
  if (inflate(&is, Z_FINISH) != Z_STREAM_END || is.total_out != (uLong)(sizeof(payload) - 1u) ||
      memcmp(out, payload, sizeof(payload) - 1u) != 0) {
    fail_msg("prime", "deflatePrime/inflatePrime round-trip mismatch");
  }
  (void)inflateEnd(&is);
  check_no_leak(st, "prime_controls");
  return 1u;
}

static uint32_t run_header_controls(struct alloc_stats *st) {
  static const uint8_t payload[] = "kwfex-gzip-header-metadata-test-payload!";
  static uint8_t extra_tx[] = { 0x4b, 0x57, 0x02, 0x00, 0xde, 0xad };
  static uint8_t name_tx[] = "kwfex-fixture.bin";
  static uint8_t comm_tx[] = "host-control-only";
  uint8_t comp[1024], out[1024];

  gz_header tx;
  memset(&tx, 0, sizeof(tx));
  tx.text = 1;
  tx.time = 1700000000UL;
  tx.os = 3;
  tx.extra = extra_tx;
  tx.extra_len = (uInt)sizeof(extra_tx);
  tx.name = name_tx;
  tx.comment = comm_tx;
  tx.hcrc = 1;

  z_stream ds;
  init_zalloc(&ds, st);
  if (deflateInit2(&ds, 6, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK ||
      deflateSetHeader(&ds, &tx) != Z_OK) {
    fail_msg("header", "deflateSetHeader failed");
    return 0u;
  }
  ds.next_in = (Bytef *)payload;
  ds.avail_in = (uInt)(sizeof(payload) - 1u);
  ds.next_out = comp;
  ds.avail_out = (uInt)sizeof(comp);
  if (deflate(&ds, Z_FINISH) != Z_STREAM_END) {
    fail_msg("header", "gzip header deflate failed");
  }
  const size_t clen = (size_t)ds.total_out;
  (void)deflateEnd(&ds);

  uint8_t rx_extra[64], rx_name[64], rx_comm[64];
  memset(rx_extra, 0, sizeof(rx_extra));
  memset(rx_name, 0, sizeof(rx_name));
  memset(rx_comm, 0, sizeof(rx_comm));
  gz_header rx;
  memset(&rx, 0, sizeof(rx));
  rx.extra = rx_extra;
  rx.extra_max = (uInt)sizeof(rx_extra);
  rx.name = rx_name;
  rx.name_max = (uInt)sizeof(rx_name);
  rx.comment = rx_comm;
  rx.comm_max = (uInt)sizeof(rx_comm);

  z_stream is;
  init_zalloc(&is, st);
  if (inflateInit2(&is, 15 + 16) != Z_OK || inflateGetHeader(&is, &rx) != Z_OK) {
    fail_msg("header", "inflateGetHeader init failed");
    (void)inflateEnd(&is);
    return 0u;
  }
  is.next_in = comp;
  is.avail_in = (uInt)clen;
  is.next_out = out;
  is.avail_out = (uInt)sizeof(out);
  if (inflate(&is, Z_FINISH) != Z_STREAM_END || rx.done != 1 ||
      rx.text != 1 || rx.time != 1700000000UL || rx.os != 3 ||
      rx.extra_len != (uInt)sizeof(extra_tx) ||
      memcmp(rx_extra, extra_tx, sizeof(extra_tx)) != 0 ||
      strcmp((const char *)rx_name, (const char *)name_tx) != 0 ||
      strcmp((const char *)rx_comm, (const char *)comm_tx) != 0 ||
      is.total_out != (uLong)(sizeof(payload) - 1u) ||
      memcmp(out, payload, sizeof(payload) - 1u) != 0) {
    fail_msg("header", "gzip header field recovery mismatch");
  }
  (void)inflateEnd(&is);
  check_no_leak(st, "header_controls");
  return 1u;
}

static uint32_t run_teardown_controls(struct alloc_stats *st) {
  uint8_t plain[2048], comp[4096], out[4096];
  fill_text(plain, sizeof(plain), 5u);
  uint32_t cases = 0u;

  // 1. Unfinished deflateEnd -> Z_DATA_ERROR, zero leaks.
  {
    z_stream ds;
    init_zalloc(&ds, st);
    (void)deflateInit2(&ds, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY);
    ds.next_in = plain;
    ds.avail_in = 256u;
    ds.next_out = comp;
    ds.avail_out = (uInt)sizeof(comp);
    (void)deflate(&ds, Z_NO_FLUSH);
    if (deflateEnd(&ds) != Z_DATA_ERROR) {
      fail_msg("teardown", "unfinished deflateEnd did not return Z_DATA_ERROR");
    }
    ++cases;
  }

  // 2. inflateEnd after partial input -> Z_OK, zero leaks.
  {
    z_stream ds, is;
    init_zalloc(&ds, st);
    (void)deflateInit2(&ds, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY);
    ds.next_in = plain;
    ds.avail_in = (uInt)sizeof(plain);
    ds.next_out = comp;
    ds.avail_out = (uInt)sizeof(comp);
    (void)deflate(&ds, Z_FINISH);
    const size_t clen = (size_t)ds.total_out;
    (void)deflateEnd(&ds);

    init_zalloc(&is, st);
    (void)inflateInit2(&is, 15);
    is.next_in = comp;
    is.avail_in = (uInt)(clen / 2u);
    is.next_out = out;
    is.avail_out = (uInt)sizeof(out);
    (void)inflate(&is, Z_NO_FLUSH);
    if (inflateEnd(&is) != Z_OK) {
      fail_msg("teardown", "inflateEnd after partial input failed");
    }
    ++cases;
  }

  // 3. inflateEnd after Z_DATA_ERROR -> Z_OK, zero leaks.
  {
    uint8_t junk[32];
    memset(junk, 0xff, sizeof(junk));
    z_stream is;
    init_zalloc(&is, st);
    (void)inflateInit2(&is, 15);
    is.next_in = junk;
    is.avail_in = (uInt)sizeof(junk);
    is.next_out = out;
    is.avail_out = (uInt)sizeof(out);
    if (inflate(&is, Z_FINISH) != Z_DATA_ERROR) {
      fail_msg("teardown", "expected Z_DATA_ERROR on junk input");
    }
    if (inflateEnd(&is) != Z_OK) {
      fail_msg("teardown", "inflateEnd after Z_DATA_ERROR failed");
    }
    ++cases;
  }

  // 4. inflateEnd immediately after Z_NEED_DICT -> Z_OK, zero leaks.
  {
    static const uint8_t dict[] = "abort-dict-0123456789";
    z_stream ds, is;
    init_zalloc(&ds, st);
    (void)deflateInit2(&ds, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY);
    (void)deflateSetDictionary(&ds, dict, (uInt)(sizeof(dict) - 1u));
    ds.next_in = plain;
    ds.avail_in = (uInt)sizeof(plain);
    ds.next_out = comp;
    ds.avail_out = (uInt)sizeof(comp);
    (void)deflate(&ds, Z_FINISH);
    const size_t clen = (size_t)ds.total_out;
    (void)deflateEnd(&ds);

    init_zalloc(&is, st);
    (void)inflateInit2(&is, 15);
    is.next_in = comp;
    is.avail_in = (uInt)clen;
    is.next_out = out;
    is.avail_out = (uInt)sizeof(out);
    if (inflate(&is, Z_NO_FLUSH) != Z_NEED_DICT) {
      fail_msg("teardown", "expected Z_NEED_DICT before abort");
    }
    if (inflateEnd(&is) != Z_OK) {
      fail_msg("teardown", "inflateEnd after Z_NEED_DICT failed");
    }
    ++cases;
  }

  check_no_leak(st, "teardown_controls");
  return cases;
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

  const uint32_t dict_n = run_dict_controls(&st);
  const uint32_t copy_n = run_copy_controls(&st);
  const uint32_t rp_n = run_reset_and_params_controls(&st);
  const uint32_t prime_n = run_prime_controls(&st);
  const uint32_t hdr_n = run_header_controls(&st);
  const uint32_t td_n = run_teardown_controls(&st);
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
              "  \"dict\": %u,\n"
              "  \"copy\": %u,\n"
              "  \"reset_params\": %u,\n"
              "  \"prime\": %u,\n"
              "  \"header\": %u,\n"
              "  \"teardown_cases\": %u,\n"
              "  \"teardown_leaks\": %llu,\n"
              "  \"allocs\": %llu,\n"
              "  \"frees\": %llu\n"
              "}\n",
              zlibVersion(),
              sizeof(z_crc_t),
              dict_n, copy_n, rp_n, prime_n, hdr_n, td_n,
              (unsigned long long)st.live_bytes,
              (unsigned long long)st.allocs,
              (unsigned long long)st.frees);
      fclose(fp);
    }
  }
  if (g_failures != 0) {
    fprintf(stderr, "STREAM_LIFECYCLE_CONTROLS_FAIL failures=%d\n", g_failures);
    return 1;
  }
  printf("STREAM_LIFECYCLE_CONTROLS_PASS scope=host_control_only dict=%u copy=%u "
         "reset_params=%u prime=%u header=%u teardown_cases=%u teardown_leaks=%llu "
         "crc_word_bytes=%zu zlib=%s\n",
         dict_n, copy_n, rp_n, prime_n, hdr_n, td_n,
         (unsigned long long)st.live_bytes,
         sizeof(z_crc_t),
         zlibVersion());
  return 0;
}
