/* SPDX-License-Identifier: MIT */
/*
 * Optional LD_PRELOAD shim exposing ONLY libpng's simplified in-memory
 * png_image API (begin_read_from_memory / finish_read / free).
 *
 * Strictly opt-in (default OFF):
 * - Activates only when KWFEX_LIBPNG_THUNK_ENABLE=1.
 * - Never touches stateful png_struct / progressive / custom-IO APIs (zero
 *   silent mid-stream switching of stateful objects).
 * - Resolves real guest libpng16.so.16 via dlsym(RTLD_NEXT) + RTLD_NOLOAD
 *   fallback (self-recursion guarded; never adds libpng16.so.16 to DT_NEEDED).
 * - Binds optional weak `kwfex_libpng_submit_v1` (exact
 *   kwfex_libpng_submit_packet_fn signature, ctx=NULL) only when enabled.
 * - Falls back strictly to unmodified native guest libpng on disabled,
 *   unavailable, below-threshold, unsupported format/background/colormap, or
 *   error (thunk_ok == 0).
 */
#define _GNU_SOURCE
#include "kwfex_libpng_thunk.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <png.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef KWFEX_LIBPNG_EXPORT_SYMBOLS

extern int kwfex_libpng_submit_v1(
    void *ctx,
    const uint8_t req[KWFEX_LIBPNG_V1_REQ_BYTES],
    uint32_t req_len,
    uint8_t resp[KWFEX_LIBPNG_V1_RESP_BYTES],
    uint32_t *resp_bytes_out) __attribute__((weak));

typedef int (*orig_begin_mem_fn_t)(png_imagep image, png_const_voidp memory, size_t size);
typedef int (*orig_begin_file_fn_t)(png_imagep image, const char *file_name);
typedef int (*orig_finish_read_fn_t)(
    png_imagep image,
    png_const_colorp background,
    void *buffer,
    png_int_32 row_stride,
    void *colormap);
typedef void (*orig_free_fn_t)(png_imagep image);

int png_image_begin_read_from_memory(png_imagep image, png_const_voidp memory, size_t size);
int png_image_begin_read_from_file(png_imagep image, const char *file_name);
int png_image_finish_read(
    png_imagep image,
    png_const_colorp background,
    void *buffer,
    png_int_32 row_stride,
    void *colormap);
void png_image_free(png_imagep image);

/* Small bounded side-table mapping active png_imagep -> memory span (borrowed or owned file copy). */
enum { K_TRACK_SLOTS = 64 };
typedef struct tracked_mem_read {
  png_imagep image;
  uint8_t *memory;
  size_t size;
  int owned;
} tracked_mem_read_t;

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_track_lock = PTHREAD_MUTEX_INITIALIZER;
static tracked_mem_read_t g_tracks[K_TRACK_SLOTS];

static _Atomic int g_ready;
static int g_enabled;
static orig_begin_mem_fn_t g_orig_begin_mem;
static orig_begin_file_fn_t g_orig_begin_file;
static orig_finish_read_fn_t g_orig_finish_read;
static orig_free_fn_t g_orig_free;

static void *reject_self(void *sym, void *self_sym) {
  return (sym == self_sym) ? NULL : sym;
}

static uint32_t parse_u32_env(const char *name) {
  const char *env = getenv(name);
  if (!env || env[0] < '0' || env[0] > '9') {
    return 0u;
  }
  uint64_t v = 0u;
  for (const char *p = env; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9') {
      return 0u;
    }
    uint64_t d = (uint64_t)(*p - '0');
    if (v > ((uint64_t)UINT32_MAX - d) / 10u) {
      return UINT32_MAX;
    }
    v = v * 10u + d;
  }
  return (uint32_t)v;
}

static void init_once(void) {
  const int saved_errno = errno;

  g_orig_begin_mem = (orig_begin_mem_fn_t)reject_self(
      dlsym(RTLD_NEXT, "png_image_begin_read_from_memory"),
      (void *)&png_image_begin_read_from_memory);
  g_orig_begin_file = (orig_begin_file_fn_t)reject_self(
      dlsym(RTLD_NEXT, "png_image_begin_read_from_file"),
      (void *)&png_image_begin_read_from_file);
  g_orig_finish_read = (orig_finish_read_fn_t)reject_self(
      dlsym(RTLD_NEXT, "png_image_finish_read"),
      (void *)&png_image_finish_read);
  g_orig_free = (orig_free_fn_t)reject_self(
      dlsym(RTLD_NEXT, "png_image_free"),
      (void *)&png_image_free);

  if (!g_orig_begin_mem || !g_orig_begin_file || !g_orig_finish_read || !g_orig_free) {
    void *h = dlopen("libpng16.so.16", RTLD_LAZY | RTLD_NOLOAD);
    if (h != NULL) {
      if (!g_orig_begin_mem) {
        g_orig_begin_mem = (orig_begin_mem_fn_t)reject_self(
            dlsym(h, "png_image_begin_read_from_memory"),
            (void *)&png_image_begin_read_from_memory);
      }
      if (!g_orig_begin_file) {
        g_orig_begin_file = (orig_begin_file_fn_t)reject_self(
            dlsym(h, "png_image_begin_read_from_file"),
            (void *)&png_image_begin_read_from_file);
      }
      if (!g_orig_finish_read) {
        g_orig_finish_read = (orig_finish_read_fn_t)reject_self(
            dlsym(h, "png_image_finish_read"),
            (void *)&png_image_finish_read);
      }
      if (!g_orig_free) {
        g_orig_free = (orig_free_fn_t)reject_self(
            dlsym(h, "png_image_free"),
            (void *)&png_image_free);
      }
      /* Keep handle pinned while cached function pointers remain live. */
    }
  }

  kwfex_libpng_thunk_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  const char *en = getenv("KWFEX_LIBPNG_THUNK_ENABLE");
  cfg.enabled = (en != NULL && strcmp(en, "1") == 0) ? 1 : 0;
  cfg.min_pixels = parse_u32_env("KWFEX_LIBPNG_MIN_PIXELS");
  cfg.min_png_bytes = parse_u32_env("KWFEX_LIBPNG_MIN_PNG_BYTES");
  if (cfg.enabled) {
    kwfex_libpng_submit_packet_fn fn = &kwfex_libpng_submit_v1;
    if (fn == NULL) {
      fn = (kwfex_libpng_submit_packet_fn)dlsym(RTLD_DEFAULT, "kwfex_libpng_submit_v1");
    }
    cfg.transport.ctx = NULL;
    cfg.transport.submit_packet = fn;
  }

  (void)kwfex_libpng_thunk_configure(&cfg);
  g_enabled = cfg.enabled;
  atomic_store_explicit(&g_ready, 1, memory_order_release);
  errno = saved_errno;
}

static void ensure_init(void) {
  if (__builtin_expect(atomic_load_explicit(&g_ready, memory_order_acquire) != 0, 1)) {
    return;
  }
  (void)pthread_once(&g_once, init_once);
}

static void track_put(png_imagep image, uint8_t *mem, size_t size, int owned) {
  pthread_mutex_lock(&g_track_lock);
  int empty = -1;
  for (int i = 0; i < K_TRACK_SLOTS; ++i) {
    if (g_tracks[i].image == image) {
      if (g_tracks[i].owned && g_tracks[i].memory) free(g_tracks[i].memory);
      g_tracks[i].memory = mem;
      g_tracks[i].size = size;
      g_tracks[i].owned = owned;
      pthread_mutex_unlock(&g_track_lock);
      return;
    }
    if (empty < 0 && g_tracks[i].image == NULL) {
      empty = i;
    }
  }
  if (empty >= 0) {
    g_tracks[empty].image = image;
    g_tracks[empty].memory = mem;
    g_tracks[empty].size = size;
    g_tracks[empty].owned = owned;
    pthread_mutex_unlock(&g_track_lock);
    return;
  }
  pthread_mutex_unlock(&g_track_lock);
  /* Table full: never leak owned file copy; simply fall back to native libpng. */
  if (owned && mem) free(mem);
}

static int track_take(png_imagep image, uint8_t **out_mem, size_t *out_size, int *out_owned) {
  int found = 0;
  pthread_mutex_lock(&g_track_lock);
  for (int i = 0; i < K_TRACK_SLOTS; ++i) {
    if (g_tracks[i].image == image) {
      if (out_mem) *out_mem = g_tracks[i].memory;
      else if (g_tracks[i].owned && g_tracks[i].memory) free(g_tracks[i].memory);
      if (out_size) *out_size = g_tracks[i].size;
      if (out_owned) *out_owned = g_tracks[i].owned;
      g_tracks[i].image = NULL;
      g_tracks[i].memory = NULL;
      g_tracks[i].size = 0u;
      g_tracks[i].owned = 0;
      found = 1;
      break;
    }
  }
  pthread_mutex_unlock(&g_track_lock);
  return found;
}

static uint8_t *read_regular_file_bounded(const char *file_name, size_t *out_size) {
  *out_size = 0u;
  const int saved_errno = errno;
  int fd = open(file_name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) {
    errno = saved_errno;
    return NULL;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      (uint64_t)st.st_size > (uint64_t)KWFEX_LIBPNG_V1_MAX_PNG_BYTES) {
    close(fd);
    errno = saved_errno;
    return NULL;
  }
  const size_t total = (size_t)st.st_size;
  uint8_t *buf = (uint8_t *)malloc(total);
  if (!buf) {
    close(fd);
    errno = saved_errno;
    return NULL;
  }
  size_t off = 0u;
  while (off < total) {
    ssize_t n = read(fd, buf + off, total - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      free(buf);
      close(fd);
      errno = saved_errno;
      return NULL;
    }
    if (n == 0) break;
    off += (size_t)n;
  }
  close(fd);
  errno = saved_errno;
  if (off != total) {
    free(buf);
    return NULL;
  }
  *out_size = total;
  return buf;
}

int png_image_begin_read_from_memory(png_imagep image, png_const_voidp memory, size_t size) {
  ensure_init();
  if (!g_orig_begin_mem) {
    return 0;
  }
  int rc = g_orig_begin_mem(image, memory, size);
  if (rc && g_enabled && image != NULL && memory != NULL &&
      size > 0u && size <= (size_t)KWFEX_LIBPNG_V1_MAX_PNG_BYTES) {
    track_put(image, (uint8_t *)memory, size, 0);
  } else if (image != NULL && g_enabled) {
    (void)track_take(image, NULL, NULL, NULL);
  }
  return rc;
}

int png_image_begin_read_from_file(png_imagep image, const char *file_name) {
  ensure_init();
  if (!g_orig_begin_file) {
    return 0;
  }
  int rc = g_orig_begin_file(image, file_name);
  if (rc && g_enabled && image != NULL && file_name != NULL) {
    size_t fsize = 0u;
    uint8_t *copy = read_regular_file_bounded(file_name, &fsize);
    if (copy != NULL) {
      track_put(image, copy, fsize, 1);
    } else {
      (void)track_take(image, NULL, NULL, NULL);
    }
  } else if (image != NULL && g_enabled) {
    (void)track_take(image, NULL, NULL, NULL);
  }
  return rc;
}

int png_image_finish_read(
    png_imagep image,
    png_const_colorp background,
    void *buffer,
    png_int_32 row_stride,
    void *colormap) {
  ensure_init();
  uint8_t *mem = NULL;
  size_t mem_size = 0u;
  int owned = 0;
  const int tracked = (g_enabled && image != NULL) ? track_take(image, &mem, &mem_size, &owned) : 0;

  int ok = 0;
  int handled = 0;
  if (tracked && mem != NULL && background == NULL && colormap == NULL && buffer != NULL &&
      row_stride >= 0 &&
      (image->format == PNG_FORMAT_RGBA || image->format == PNG_FORMAT_BGRA) &&
      image->width > 0u && image->height > 0u &&
      image->width <= KWFEX_LIBPNG_V1_MAX_DIM &&
      image->height <= KWFEX_LIBPNG_V1_MAX_DIM) {
    const uint32_t eff_stride = (row_stride == 0) ? (image->width * 4u) : (uint32_t)row_stride;
    const uint64_t out_bytes = (uint64_t)eff_stride * (uint64_t)image->height;
    if (out_bytes <= (uint64_t)KWFEX_LIBPNG_V1_MAX_OUT_BYTES &&
        mem_size <= (size_t)KWFEX_LIBPNG_V1_MAX_PNG_BYTES) {
      const uint16_t dst_fmt = (image->format == PNG_FORMAT_BGRA)
          ? KWFEX_LIBPNG_V1_FMT_BGRA8
          : KWFEX_LIBPNG_V1_FMT_RGBA8;
      kwfex_libpng_v1_response_t resp;
      uint16_t st = kwfex_libpng_thunk_try_decode_memory(
          mem,
          (uint32_t)mem_size,
          (uint8_t *)buffer,
          (uint32_t)out_bytes,
          eff_stride,
          dst_fmt,
          (uint16_t)image->width,
          (uint16_t)image->height,
          KWFEX_LIBPNG_V1_FLAG_NONE,
          &resp);
      if (st == KWFEX_LIBPNG_V1_STATUS_OK &&
          resp.out_width == image->width &&
          resp.out_height == image->height) {
        if (g_orig_free) {
          g_orig_free(image);
        }
        ok = 1;
        handled = 1;
      }
    }
  }
  if (owned && mem) {
    free(mem);
  }
  if (handled) {
    return ok;
  }

  if (!g_orig_finish_read) {
    return 0;
  }
  return g_orig_finish_read(image, background, buffer, row_stride, colormap);
}

void png_image_free(png_imagep image) {
  ensure_init();
  if (image != NULL && g_enabled) {
    (void)track_take(image, NULL, NULL, NULL);
  }
  if (g_orig_free) {
    g_orig_free(image);
  }
}

#endif /* KWFEX_LIBPNG_EXPORT_SYMBOLS */
