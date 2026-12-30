/* SPDX-License-Identifier: MIT */
/*
 * Separate read-only stats probe translation unit linked ONLY into the test
 * preload library (libkwfex_zlib_thunk_musl_probe.so). Never linked into the
 * production preload .so.
 *
 * When KWFEX_THUNK_STATS_DUMP=1 is set in the target process environment, emits
 * one parseable KWFEX_THUNK_STATS line at process exit (to KWFEX_THUNK_STATS_FILE
 * if set, otherwise stderr). Callers may also invoke kwfex_thunk_probe_dump_stats()
 * explicitly. Preserves errno across inspection and I/O.
 */
#include "kwfex_zlib_thunk.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void write_all_fd(int fd, const char *buf, size_t len) {
  size_t off = 0u;
  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      break;
    }
    off += (size_t)n;
  }
}

void kwfex_thunk_probe_dump_stats(void) {
  const int saved_errno = errno;
  kwfex_thunk_guest_stats_t st;
  kwfex_thunk_guest_get_stats(&st);

  char line[512];
  int len = snprintf(
      line,
      sizeof(line),
      "KWFEX_THUNK_STATS calls_total=%llu thunk_ok=%llu thunk_chunks=%llu "
      "bytes_thunked=%llu fallback_disabled=%llu fallback_unavailable=%llu "
      "fallback_guest_fault=%llu fallback_invalid=%llu fallback_overflow=%llu "
      "fallback_bad_response=%llu fallback_transport_error=%llu "
      "fallback_builtin_sw=%llu fallback_below_threshold=%llu bytes_fallback=%llu last_status=%d "
      "last_wire_status=%u\n",
      (unsigned long long)st.calls_total,
      (unsigned long long)st.thunk_ok,
      (unsigned long long)st.thunk_chunks,
      (unsigned long long)st.bytes_thunked,
      (unsigned long long)st.fallback_disabled,
      (unsigned long long)st.fallback_unavailable,
      (unsigned long long)st.fallback_guest_fault,
      (unsigned long long)st.fallback_invalid,
      (unsigned long long)st.fallback_overflow,
      (unsigned long long)st.fallback_bad_response,
      (unsigned long long)st.fallback_transport_error,
      (unsigned long long)st.fallback_builtin_sw,
      (unsigned long long)st.fallback_below_threshold,
      (unsigned long long)st.bytes_fallback,
      st.last_status,
      (unsigned)st.last_wire_status);
  if (len > 0) {
    size_t nbytes = (size_t)len;
    if (nbytes >= sizeof(line)) {
      nbytes = sizeof(line) - 1u;
    }
    const char *path = getenv("KWFEX_THUNK_STATS_FILE");
    if (path != NULL && path[0] != '\0') {
      int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (fd >= 0) {
        write_all_fd(fd, line, nbytes);
        (void)close(fd);
      }
    } else {
      write_all_fd(STDERR_FILENO, line, nbytes);
    }
  }
  errno = saved_errno;
}

__attribute__((destructor))
static void kwfex_thunk_probe_dtor(void) {
  const int saved_errno = errno;
  const char *dump = getenv("KWFEX_THUNK_STATS_DUMP");
  if (dump != NULL && strcmp(dump, "1") == 0) {
    kwfex_thunk_probe_dump_stats();
  }
  errno = saved_errno;
}
