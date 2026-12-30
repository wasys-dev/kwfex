// SPDX-License-Identifier: MIT
// Opt-in, single-process glibc adaptation of the Desktop zstream CPUID pilot.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/types.h>
#include <unistd.h>
#include <zlib.h>

#if !defined(__x86_64__)
#error "the kw zstream CPUID packet ABI is x86_64-only"
#endif

enum { OPEN_D = 1, OPEN_I, RUN_D, RUN_I, END_D, END_I, RESET_I = 8, LIMIT = 65536 };

struct kwfex_zstream_stats {
  uint64_t extension_detected;
  uint64_t stream_hits;
  uint64_t native_fallback;
};

static _Atomic uint64_t extension_detected;
static _Atomic uint64_t stream_hits;
static _Atomic uint64_t native_fallback;

typedef int (*deflate_init2_fn)(z_streamp, int, int, int, int, int, const char *, int);
typedef int (*inflate_init2_fn)(z_streamp, int, const char *, int);
typedef int (*stream_fn)(z_streamp, int);
typedef int (*end_fn)(z_streamp);
typedef int (*reset_fn)(z_streamp);
typedef int (*reset2_fn)(z_streamp, int);
typedef int (*dict_fn)(z_streamp, const Bytef *, uInt);
typedef int (*copy_fn)(z_streamp, z_streamp);

static pthread_once_t once = PTHREAD_ONCE_INIT;
static void *libz_handle;
static int pilot_enabled;
static pid_t resolver_pid;
static volatile sig_atomic_t forked_child;
static deflate_init2_fn native_deflate_init2;
static inflate_init2_fn native_inflate_init2;
static stream_fn native_deflate;
static stream_fn native_inflate;
static end_fn native_deflate_end;
static end_fn native_inflate_end;
static reset_fn native_deflate_reset;
static reset_fn native_inflate_reset;
static reset2_fn native_inflate_reset2;
static dict_fn native_deflate_set_dictionary;
static dict_fn native_inflate_set_dictionary;
static copy_fn native_deflate_copy;
static copy_fn native_inflate_copy;

static void mark_forked_child(void) { forked_child = 1; }

#define RESOLVE_NATIVE(slot, symbol)                                            \
  do {                                                                          \
    void *address = dlsym(RTLD_NEXT, #symbol);                                  \
    if (address == (void *)&symbol) address = NULL;                             \
    if (!address && libz_handle) {                                              \
      address = dlsym(libz_handle, #symbol);                                    \
      if (address == (void *)&symbol) address = NULL;                           \
    }                                                                           \
    slot = (__typeof__(slot))address;                                           \
  } while (0)

static void resolve(void) {
  resolver_pid = getpid();
  (void)pthread_atfork(NULL, NULL, mark_forked_child);
  const char *pilot = getenv("KW_ZSTREAM_PILOT");
  pilot_enabled = pilot && strcmp(pilot, "cpython-v1") == 0;
  libz_handle = dlopen("libz.so.1", RTLD_LAZY | RTLD_NOLOAD);
  if (!libz_handle) libz_handle = dlopen("libz.so.1", RTLD_LAZY);

  RESOLVE_NATIVE(native_deflate_init2, deflateInit2_);
  RESOLVE_NATIVE(native_inflate_init2, inflateInit2_);
  RESOLVE_NATIVE(native_deflate, deflate);
  RESOLVE_NATIVE(native_inflate, inflate);
  RESOLVE_NATIVE(native_deflate_end, deflateEnd);
  RESOLVE_NATIVE(native_inflate_end, inflateEnd);
  RESOLVE_NATIVE(native_deflate_reset, deflateReset);
  RESOLVE_NATIVE(native_inflate_reset, inflateReset);
  RESOLVE_NATIVE(native_inflate_reset2, inflateReset2);
  RESOLVE_NATIVE(native_deflate_set_dictionary, deflateSetDictionary);
  RESOLVE_NATIVE(native_inflate_set_dictionary, inflateSetDictionary);
  RESOLVE_NATIVE(native_deflate_copy, deflateCopy);
  RESOLVE_NATIVE(native_inflate_copy, inflateCopy);
}

void kwfex_zstream_get_stats(struct kwfex_zstream_stats *out) {
  if (!out) return;
  out->extension_detected = atomic_load_explicit(&extension_detected, memory_order_relaxed);
  out->stream_hits = atomic_load_explicit(&stream_hits, memory_order_relaxed);
  out->native_fallback = atomic_load_explicit(&native_fallback, memory_order_relaxed);
}

struct slot {
  _Atomic int busy;
  z_streamp stream;
  pid_t owner_pid;
  uint64_t token;
  int deflate_mode;
  int window_bits;
};
static struct slot slots[4];

static struct slot *find_slot(z_streamp stream) {
  if (!stream) return NULL;
  for (unsigned i = 0; i < 4; ++i) {
    if (stream->state == (struct internal_state *)&slots[i] && slots[i].stream == stream)
      return &slots[i];
  }
  return NULL;
}

static struct slot *lookup(z_streamp stream) {
  struct slot *slot = find_slot(stream);
  if (!slot || forked_child || slot->owner_pid != getpid()) return NULL;
  return slot;
}

static int inherited_pilot_stream(z_streamp stream) {
  struct slot *slot = find_slot(stream);
  return slot && (forked_child || slot->owner_pid != getpid());
}

struct result {
  uint32_t used;
  uint32_t made;
  uint32_t check;
  uint32_t type;
};

static int issue(uint64_t token, unsigned command, const void *input, unsigned input_size,
                 void *output, unsigned output_size, struct result *result) {
  register uint64_t operation __asm__("r8") = command;
  uint64_t a = 0x40004b57u;
  uint64_t b = token;
  uint64_t c = 0x5a533031u;
  uint64_t d = input_size | ((uint64_t)output_size << 32);
  __asm__ volatile("cpuid" : "+a"(a), "+b"(b), "+c"(c), "+d"(d)
                   : "S"(input), "D"(output), "r"(operation) : "memory");
  if (a != 0x5a533031u) return Z_STREAM_ERROR;

  atomic_store_explicit(&extension_detected, 1, memory_order_relaxed);
  result->used = (uint32_t)c;
  result->made = (uint32_t)(c >> 32);
  result->check = (uint32_t)d;
  result->type = (uint32_t)(b >> 32);
  const int status = (int32_t)b;
  if (status == Z_OK || status == Z_BUF_ERROR) {
    atomic_fetch_add_explicit(&stream_hits, 1, memory_order_relaxed);
  }
  return status;
}

static int supported_bits(int deflate_mode, int bits) {
  return bits == 15 || bits == -15 || bits == 31 || (!deflate_mode && bits == 47);
}

static int start(z_streamp stream, int deflate_mode, int bits, int level,
                 const char *version, int stream_size) {
  if (!pilot_enabled || resolver_pid != getpid() || forked_child || !libz_handle || !stream || !version ||
      version[0] != ZLIB_VERSION[0] || stream_size != (int)sizeof(*stream) ||
      !supported_bits(deflate_mode, bits) || level < -1 || level > 9)
    return 0;

  for (unsigned i = 0; i < 4; ++i) {
    struct slot *slot = &slots[i];
    int expected_free = 0;
    if (!atomic_compare_exchange_strong(&slot->busy, &expected_free, 1)) continue;
    uint64_t token = 0;
    struct result reply = {0};
    const unsigned operation = (deflate_mode ? OPEN_D : OPEN_I) |
        ((unsigned)(uint8_t)bits << 8) | ((unsigned)(uint8_t)level << 16);
    const ssize_t got = getrandom(&token, sizeof(token), 0);
    const int status = got == (ssize_t)sizeof(token) && token
        ? issue(token, operation, NULL, 0, NULL, 0, &reply) : Z_STREAM_ERROR;
    if (status != Z_OK) {
      slot->token = 0;
      slot->stream = NULL;
      atomic_store(&slot->busy, 0);
      return 0;
    }

    slot->stream = stream;
    slot->owner_pid = getpid();
    slot->token = token;
    slot->deflate_mode = deflate_mode;
    slot->window_bits = bits;
    stream->state = (struct internal_state *)slot;
    stream->total_in = stream->total_out = 0;
    stream->msg = Z_NULL;
    stream->data_type = Z_UNKNOWN;
    stream->adler = reply.check;
    return 1;
  }
  return 0;
}

int deflateInit2_(z_streamp stream, int level, int method, int window_bits,
                  int memory_level, int strategy, const char *version, int stream_size) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  if (method == Z_DEFLATED && memory_level == 8 && strategy == Z_DEFAULT_STRATEGY &&
      start(stream, 1, window_bits, level, version, stream_size)) {
    errno = saved_errno;
    return Z_OK;
  }
  atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
  errno = saved_errno;
  return native_deflate_init2
      ? native_deflate_init2(stream, level, method, window_bits, memory_level,
                             strategy, version, stream_size)
      : Z_STREAM_ERROR;
}

int inflateInit2_(z_streamp stream, int window_bits, const char *version, int stream_size) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  if (start(stream, 0, window_bits, 0, version, stream_size)) {
    errno = saved_errno;
    return Z_OK;
  }
  atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
  errno = saved_errno;
  return native_inflate_init2
      ? native_inflate_init2(stream, window_bits, version, stream_size)
      : Z_STREAM_ERROR;
}

static int run_stream(z_streamp stream, int deflate_mode, int flush, struct slot *slot) {
  if (stream != slot->stream || slot->deflate_mode != deflate_mode ||
      !stream->next_out || (stream->avail_in && !stream->next_in) ||
      flush < 0 || flush > Z_FINISH)
    return Z_STREAM_ERROR;
  if (!stream->avail_out) return Z_BUF_ERROR;

  int made_progress = 0;
  for (;;) {
    const unsigned input_size = stream->avail_in > LIMIT ? LIMIT : stream->avail_in;
    const unsigned output_size = stream->avail_out > LIMIT ? LIMIT : stream->avail_out;
    const int final_chunk = input_size == stream->avail_in;
    const unsigned operation = (deflate_mode ? RUN_D : RUN_I) |
        ((unsigned)(final_chunk ? flush : Z_NO_FLUSH) << 8);
    struct result reply = {0};
    int status;
    for (unsigned retries = 0;; ++retries) {
      status = issue(slot->token, operation, stream->next_in, input_size,
                     stream->next_out, output_size, &reply);
      if (status != -100 && status != -101) break;
      if (retries >= 36) return Z_STREAM_ERROR;
      if (status == -100 && reply.used < input_size) {
        (void)*(volatile const unsigned char *)(stream->next_in + reply.used);
      } else if (status == -101 && reply.used < output_size) {
        volatile unsigned char *byte = stream->next_out + reply.used;
        *byte = *byte;
      } else {
        return Z_STREAM_ERROR;
      }
    }
    if (status == Z_STREAM_ERROR || reply.used > input_size || reply.made > output_size)
      return Z_STREAM_ERROR;

    if (reply.used) stream->next_in += reply.used;
    stream->avail_in -= reply.used;
    stream->total_in += reply.used;
    stream->next_out += reply.made;
    stream->avail_out -= reply.made;
    stream->total_out += reply.made;
    stream->adler = reply.check;
    stream->data_type = (int)reply.type;
    if (status != Z_OK && status != Z_BUF_ERROR) return status;
    if (!reply.used && !reply.made)
      return made_progress && flush != Z_FINISH ? Z_OK : Z_BUF_ERROR;
    made_progress = 1;
    if (!stream->avail_out) return status;
    if (stream->avail_in || reply.made == output_size) continue;
    return status;
  }
}

static int dispatch(z_streamp stream, int deflate_mode, int ending, int flush) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  struct slot *slot = lookup(stream);
  if (!slot) {
    if (inherited_pilot_stream(stream)) {
      errno = saved_errno;
      return Z_STREAM_ERROR;
    }
    atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
    errno = saved_errno;
    if (ending && deflate_mode) return native_deflate_end ? native_deflate_end(stream) : Z_STREAM_ERROR;
    if (ending) return native_inflate_end ? native_inflate_end(stream) : Z_STREAM_ERROR;
    if (deflate_mode) return native_deflate ? native_deflate(stream, flush) : Z_STREAM_ERROR;
    return native_inflate ? native_inflate(stream, flush) : Z_STREAM_ERROR;
  }
  if (slot->deflate_mode != deflate_mode || slot->stream != stream) return Z_STREAM_ERROR;

  if (!ending) {
    const int status = run_stream(stream, deflate_mode, flush, slot);
    errno = saved_errno;
    return status;
  }

  struct result reply = {0};
  const int status = issue(slot->token, deflate_mode ? END_D : END_I,
                           NULL, 0, NULL, 0, &reply);
  if (status == Z_OK || (deflate_mode && status == Z_DATA_ERROR)) {
    stream->state = Z_NULL;
    slot->token = 0;
    slot->stream = NULL;
    atomic_store(&slot->busy, 0);
  }
  errno = saved_errno;
  return status;
}

int deflate(z_streamp stream, int flush) { return dispatch(stream, 1, 0, flush); }
int inflate(z_streamp stream, int flush) { return dispatch(stream, 0, 0, flush); }
int deflateEnd(z_streamp stream) { return dispatch(stream, 1, 1, 0); }
int inflateEnd(z_streamp stream) { return dispatch(stream, 0, 1, 0); }

static int reset_inflate(z_streamp stream, struct slot *slot) {
  if (slot->deflate_mode || slot->stream != stream) return Z_STREAM_ERROR;
  struct result reply = {0};
  const int status = issue(slot->token, RESET_I, NULL, 0, NULL, 0, &reply);
  if (status == Z_OK) {
    stream->total_in = stream->total_out = 0;
    stream->msg = Z_NULL;
    stream->data_type = Z_UNKNOWN;
    stream->adler = reply.check;
  }
  return status;
}

int inflateReset(z_streamp stream) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  struct slot *slot = lookup(stream);
  if (slot) {
    const int status = reset_inflate(stream, slot);
    errno = saved_errno;
    return status;
  }
  if (inherited_pilot_stream(stream)) {
    errno = saved_errno;
    return Z_STREAM_ERROR;
  }
  atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
  errno = saved_errno;
  return native_inflate_reset ? native_inflate_reset(stream) : Z_STREAM_ERROR;
}

int inflateReset2(z_streamp stream, int window_bits) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  struct slot *slot = lookup(stream);
  if (slot) {
    // The service RESET_I preserves the existing mode/window only.
    const int status = slot->window_bits == window_bits
        ? reset_inflate(stream, slot) : Z_STREAM_ERROR;
    errno = saved_errno;
    return status;
  }
  if (inherited_pilot_stream(stream)) {
    errno = saved_errno;
    return Z_STREAM_ERROR;
  }
  atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
  errno = saved_errno;
  return native_inflate_reset2 ? native_inflate_reset2(stream, window_bits) : Z_STREAM_ERROR;
}

int deflateReset(z_streamp stream) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  if (lookup(stream) || inherited_pilot_stream(stream)) return Z_STREAM_ERROR;
  atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
  errno = saved_errno;
  return native_deflate_reset ? native_deflate_reset(stream) : Z_STREAM_ERROR;
}

int deflateSetDictionary(z_streamp stream, const Bytef *dictionary, uInt length) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  if (lookup(stream) || inherited_pilot_stream(stream)) return Z_STREAM_ERROR;
  atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
  errno = saved_errno;
  return native_deflate_set_dictionary
      ? native_deflate_set_dictionary(stream, dictionary, length) : Z_STREAM_ERROR;
}

int inflateSetDictionary(z_streamp stream, const Bytef *dictionary, uInt length) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  if (lookup(stream)) return Z_STREAM_ERROR;
  atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
  errno = saved_errno;
  return native_inflate_set_dictionary
      ? native_inflate_set_dictionary(stream, dictionary, length) : Z_STREAM_ERROR;
}

int deflateCopy(z_streamp destination, z_streamp source) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  if (lookup(source) || inherited_pilot_stream(source)) return Z_STREAM_ERROR;
  atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
  errno = saved_errno;
  return native_deflate_copy ? native_deflate_copy(destination, source) : Z_STREAM_ERROR;
}

int inflateCopy(z_streamp destination, z_streamp source) {
  const int saved_errno = errno;
  pthread_once(&once, resolve);
  if (lookup(source) || inherited_pilot_stream(source)) return Z_STREAM_ERROR;
  atomic_fetch_add_explicit(&native_fallback, 1, memory_order_relaxed);
  errno = saved_errno;
  return native_inflate_copy ? native_inflate_copy(destination, source) : Z_STREAM_ERROR;
}
