# kwfex `thunk/service/stream-fixtures` — Streaming `inflate`/`deflate` Fixtures

Owner: `Z2` (`codex/z2-thunk-stream-fixtures`, separate Draft PR off `main`).
Zero CPU code; does not modify `#45`, `#55`, `upstream/`, or `codex/kwemu-zstream`.

## Scope
Standalone streaming `inflate`/`deflate` correctness fixture suite compiled against pinned `madler/zlib @ 51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf` (`zlib 1.3.1`) with `#53` flags:
`-DZ_SOLO -DZ_PREFIX -DZ_U4=unsigned -fno-strict-aliasing`

Covers:
1. Container/window formats: raw DEFLATE (`-15`), zlib (`15`), gzip (`15+16`), inflate auto-detect (`15+32`).
2. Flush modes: `Z_NO_FLUSH`, `Z_SYNC_FLUSH`, `Z_PARTIAL_FLUSH`, `Z_FULL_FLUSH`, `Z_BLOCK`, `Z_FINISH`.
3. Partial output & tiny chunk stress: `avail_out in {1, 7, 17, 64, 1024, 4096}` × `avail_in in {1, 13, 4095, 4096, 4097}` across `{0 B, 1 B, 64 B, 4 KiB, 64 KiB, 512 KiB}` and 3 payload patterns (PRNG, text, zeros).
4. Corrupt/truncated/adversarial inputs: bad zlib/gzip headers, body bit flips, bad Adler32/CRC32/ISIZE trailers, mid-stream truncation, trailing bytes after `Z_STREAM_END` (exact unconsumed `avail_in`), preset dictionary (`Z_NEED_DICT`, wrong dict `Z_DATA_ERROR`, right dict), `deflateReset`/`inflateReset`/`inflateReset2`.
5. Custom counting `zalloc`/`zfree` allocator (`allocs == frees && live_bytes == 0`).
6. Freestanding `wasm32-unknown-unknown` & `wasm64-unknown-unknown` object compilation check under Clang `22.1.8` (`_Static_assert(sizeof(z_crc_t) == 4)`).
7. **Host control only (NOT guest acceptance)**: `test_stream_lifecycle_controls.c` covers preset dictionaries (zlib & raw `-15`), `deflateCopy`/`inflateCopy` (divergent suffixes & abort isolation), `inflateReset`/`inflateReset2`/`deflateReset`/`deflateParams` (`1/DEFAULT -> 9/HUFFMAN_ONLY -> 0/RLE`), `deflatePrime`/`inflatePrime`, `deflateSetHeader`/`inflateGetHeader` (`hcrc`/`extra`/`name`/`comment`), and unclean-exit teardown (`allocs == frees && live_bytes == 0`).
8. **Host control only (NOT guest acceptance)**: `test_corrupt_member_visibility.c` exercises multi-member gzip (`15+16` & `15+32`), multi-member raw-DEFLATE ZIP-archive simulation (`wbits=-15`, incl. deterministic stored-block LEN/NLEN mismatch, bad external CRC32, truncation, trailing garbage), and deflate/inflate fallback error parity (`inflateReset`, `deflateReset`, `Z_HUFFMAN_ONLY`, `Z_FIXED`, stored level 0, omitted dict `Z_NEED_DICT`).

Verification runs strictly on GitHub Actions (`.github/workflows/thunk-stream-fixtures.yml`).
