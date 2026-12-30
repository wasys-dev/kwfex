// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

static int inflate_roundtrip(const Bytef *compressed, uInt compressed_size,
                             const Bytef *expected, uInt expected_size) {
  z_stream stream = {0};
  Bytef output[4096];
  if (inflateInit2_(&stream, 47, ZLIB_VERSION, (int)sizeof(stream)) != Z_OK) return 1;
  stream.next_in = (Bytef *)compressed;
  stream.avail_in = compressed_size;
  stream.next_out = output;
  stream.avail_out = sizeof(output);
  int rc = inflate(&stream, Z_FINISH);
  if (rc != Z_STREAM_END || stream.total_out != expected_size ||
      memcmp(output, expected, expected_size) != 0) {
    inflateEnd(&stream);
    return 2;
  }
  if (inflateReset(&stream) != Z_OK) {
    inflateEnd(&stream);
    return 3;
  }
  stream.next_in = (Bytef *)compressed;
  stream.avail_in = compressed_size;
  stream.next_out = output;
  stream.avail_out = sizeof(output);
  rc = inflate(&stream, Z_FINISH);
  if (rc != Z_STREAM_END || stream.total_out != expected_size ||
      memcmp(output, expected, expected_size) != 0) {
    inflateEnd(&stream);
    return 4;
  }
  return inflateEnd(&stream) == Z_OK ? 0 : 5;
}

int main(void) {
  static const Bytef payload[] = "single mode reset and native fallback";
  Bytef compressed[1024];
  uLongf compressed_size = sizeof(compressed);
  if (compress2(compressed, &compressed_size, payload, sizeof(payload) - 1, 6) != Z_OK)
    return 10;
  if (inflate_roundtrip(compressed, (uInt)compressed_size, payload, sizeof(payload) - 1))
    return 11;

  pid_t child = fork();
  if (child < 0) return 19;
  if (child == 0)
    _exit(inflate_roundtrip(compressed, (uInt)compressed_size,
                            payload, sizeof(payload) - 1) ? 20 : 0);
  int child_status = 0;
  if (waitpid(child, &child_status, 0) != child || !WIFEXITED(child_status) ||
      WEXITSTATUS(child_status) != 0)
    return 21;

  z_stream invalid = {0};
  if (inflateInit2_(&invalid, 1, ZLIB_VERSION, (int)sizeof(invalid)) != Z_STREAM_ERROR)
    return 12;

  static const Bytef dictionary[] = "preset dictionary bytes";
  z_stream deflater = {0};
  z_stream deflate_copy = {0};
  if (deflateInit2_(&deflater, 6, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY,
                    ZLIB_VERSION, (int)sizeof(deflater)) != Z_OK)
    return 13;
  if (deflateSetDictionary(&deflater, dictionary, sizeof(dictionary) - 1) != Z_OK ||
      deflateCopy(&deflate_copy, &deflater) != Z_OK)
    return 14;
  int copy_end = deflateEnd(&deflate_copy);
  int source_end = deflateEnd(&deflater);
  if ((copy_end != Z_OK && copy_end != Z_DATA_ERROR) ||
      (source_end != Z_OK && source_end != Z_DATA_ERROR))
    return 15;

  z_stream inflater = {0};
  z_stream inflate_copy = {0};
  if (inflateInit2_(&inflater, 47, ZLIB_VERSION, (int)sizeof(inflater)) != Z_OK)
    return 16;
  if (inflateCopy(&inflate_copy, &inflater) != Z_OK) return 17;
  if (inflateEnd(&inflate_copy) != Z_OK || inflateEnd(&inflater) != Z_OK) return 18;

  puts("GLIBC_ZSTREAM_C_LIFECYCLE_PASS auto47_reset=ok fork_child_native=ok invalid_bits=native_error dictionary=ok copy=ok");
  return 0;
}
