/* SPDX-License-Identifier: MIT
 *
 * Pure-MIT static x86-64 Linux guest probe for live ABI 10 zlib 1.3.1 verification.
 * Uses real system <zlib.h> to verify z_stream (112B LP64) directly in x86-64 C.
 *
 * Wire contract: "KZL1" (128B packed LP64 request packet for zlib_live_c2_dispatch.mjs):
 *   op=1 DEFLATE_INIT, op=2 DEFLATE_CHUNK, op=3 DEFLATE_END,
 *   op=4 INFLATE_INIT, op=5 INFLATE_CHUNK, op=6 INFLATE_END.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <zlib.h>

#define KWFEX_ZL_REQ_MAGIC 0x314c5a4bu /* "KZL1" LE */
#define KWFEX_ZL_REQ_VER   1u

enum {
  KWFEX_ZL_OP_DEFLATE_INIT  = 1u,
  KWFEX_ZL_OP_DEFLATE_CHUNK = 2u,
  KWFEX_ZL_OP_DEFLATE_END   = 3u,
  KWFEX_ZL_OP_INFLATE_INIT  = 4u,
  KWFEX_ZL_OP_INFLATE_CHUNK = 5u,
  KWFEX_ZL_OP_INFLATE_END   = 6u,
};

struct __attribute__((packed)) kwfex_zl_abi10_req_v1 {
  uint32_t magic;         /* @0  "KZL1" */
  uint32_t version;       /* @4  1 */
  uint32_t op;            /* @8  KWFEX_ZL_OP_* */
  int32_t  level_or_flush;/* @12 */
  uint64_t state_handle;  /* @16 opaque (gen<<32)|(slot+1), never raw mem0 ptr */
  uint64_t strm_va;       /* @24 guest z_stream (112B LP64) */
  uint64_t src_va;        /* @32 */
  uint64_t src_len;       /* @40 */
  uint64_t dst_va;        /* @48 */
  uint64_t dst_cap;       /* @56 */
  uint64_t packed_args_va;/* @64 */
  uint64_t status_out;    /* @72 host writes signed status */
  uint64_t reserved[6];   /* @80..127 */
};

_Static_assert(sizeof(struct kwfex_zl_abi10_req_v1) == 128u, "kwfex_zl_abi10_req_v1 == 128");
_Static_assert(sizeof(z_stream) == 112u, "x86-64 LP64 z_stream == 112");
_Static_assert(offsetof(z_stream, state) == 56u, "z_stream.state @ 56");
_Static_assert(offsetof(z_stream, adler) == 96u, "z_stream.adler @ 96");

static void emit_abi_json(void) {
  printf("{\n");
  printf("  \"schema\": \"kwfex-zlib-live-x86-probe-abi/v1\",\n");
  printf("  \"req_magic\": \"KZL1\",\n");
  printf("  \"req_struct_bytes\": %zu,\n", sizeof(struct kwfex_zl_abi10_req_v1));
  printf("  \"ptr_bytes\": %zu,\n", sizeof(void *));
  printf("  \"long_bytes\": %zu,\n", sizeof(long));
  printf("  \"sizeof_z_stream\": %zu,\n", sizeof(z_stream));
  printf("  \"off_next_in\": %zu,\n", offsetof(z_stream, next_in));
  printf("  \"off_avail_in\": %zu,\n", offsetof(z_stream, avail_in));
  printf("  \"off_total_in\": %zu,\n", offsetof(z_stream, total_in));
  printf("  \"off_next_out\": %zu,\n", offsetof(z_stream, next_out));
  printf("  \"off_avail_out\": %zu,\n", offsetof(z_stream, avail_out));
  printf("  \"off_total_out\": %zu,\n", offsetof(z_stream, total_out));
  printf("  \"off_msg\": %zu,\n", offsetof(z_stream, msg));
  printf("  \"off_state\": %zu,\n", offsetof(z_stream, state));
  printf("  \"off_zalloc\": %zu,\n", offsetof(z_stream, zalloc));
  printf("  \"off_zfree\": %zu,\n", offsetof(z_stream, zfree));
  printf("  \"off_opaque\": %zu,\n", offsetof(z_stream, opaque));
  printf("  \"off_data_type\": %zu,\n", offsetof(z_stream, data_type));
  printf("  \"off_adler\": %zu,\n", offsetof(z_stream, adler));
  printf("  \"off_reserved\": %zu\n", offsetof(z_stream, reserved));
  printf("}\n");
}

int main(int argc, char **argv) {
  if (argc >= 2 && strcmp(argv[1], "--selftest-abi") == 0) {
    emit_abi_json();
    return 0;
  }
  fprintf(stderr, "usage: %s --selftest-abi\n", argv[0]);
  return 2;
}
