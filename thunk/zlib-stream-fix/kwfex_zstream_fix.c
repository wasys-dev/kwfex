/* SPDX-License-Identifier: MIT */
/*
 * Minimal lifecycle & eligibility fix derived directly from #66/#73
 * upstream/transport/zstream.c (97c5da1c2194ed364cb094fbaa0ea397f9ff7973).
 *
 * Pure MIT; NO new decoder (reuses system/linked zlib deflateInit2/inflateInit2/
 * inflateReset/inflateReset2/inflate/deflate directly).
 */
#include "kwfex_zstream_fix.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <zlib.h>

struct kw_stream {
  uint64_t owner;
  uint64_t token;
  unsigned kind;
  unsigned top;
  z_stream z;
  _Alignas(16) uint8_t arena[KWFEX_ZSTEP_ARENA];
};

static struct kw_stream g_slots[KWFEX_ZSTEP_SLOTS];
static uint8_t g_source[KWFEX_ZSTEP_LIMIT];
static uint8_t g_dest[KWFEX_ZSTEP_LIMIT];
static kwfex_zstep_hooks_t g_hooks;
static kwfex_zstep_stats_t g_stats;

static voidpf allocate(voidpf opaque, uInt n, uInt size) {
  struct kw_stream *s = (struct kw_stream *)opaque;
  unsigned pos = (s->top + 15u) & ~15u;
  if (pos >= KWFEX_ZSTEP_ARENA) return NULL;
  uint64_t bytes = (uint64_t)n * (uint64_t)size;
  if (!bytes || bytes > (uint64_t)(KWFEX_ZSTEP_ARENA - pos)) return NULL;
  s->top = pos + (unsigned)bytes;
  void *ptr = s->arena + pos;
  memset(ptr, 0, (size_t)bytes);
  return ptr;
}

static void release(voidpf opaque, voidpf ptr) {
  (void)opaque;
  (void)ptr;
}

static uint32_t span(uint64_t addr, uint32_t left) {
  uint32_t page = 4096u - (uint32_t)(addr & 4095u);
  return page < left ? page : left;
}

static int va_range_invalid(uint64_t addr, uint32_t len) {
  if (len == 0u) return 0;
  if (addr == 0u) return 1;
  if (addr >= (UINT64_C(1) << 47)) return 1;
  if ((uint64_t)len > UINT64_MAX - addr) return 1;
  if (addr + (uint64_t)(len - 1u) >= (UINT64_C(1) << 47)) return 1;
  return 0;
}

static void slot_clear(struct kw_stream *s) {
  if (s->token != 0u) {
    if (s->kind) {
      (void)deflateEnd(&s->z);
    } else {
      (void)inflateEnd(&s->z);
    }
  }
  /* Wipe used arena prefix so zero bytes from a prior owner can ever leak. */
  if (s->top > 0u && s->top <= KWFEX_ZSTEP_ARENA) {
    memset(s->arena, 0, (size_t)s->top);
  }
  s->owner = 0u;
  s->token = 0u;
  s->kind = 0u;
  s->top = 0u;
  memset(&s->z, 0, sizeof(s->z));
}

int kwfex_zstep_valid_window_bits(int def, int bits) {
  if (def) {
    /* zlib deflateInit2 accepts 8..15, -8..-15, 24..31 (note: zlib itself maps quirks). */
    return (bits >= 8 && bits <= 15) ||
           (bits <= -8 && bits >= -15) ||
           (bits >= 24 && bits <= 31);
  }
  /* zlib inflateInit2 accepts:
   *   0 (header window size)
   *   8..15 (zlib wrapper)
   *   -8..-15 (raw deflate, e.g. -12!)
   *   24..31 (gzip wrapper)
   *   32 (auto zlib/gzip, header window size)
   *   40..47 (auto zlib/gzip, explicit window size) */
  return bits == 0 ||
         bits == 32 ||
         (bits >= 8 && bits <= 15) ||
         (bits <= -8 && bits >= -15) ||
         (bits >= 24 && bits <= 31) ||
         (bits >= 40 && bits <= 47);
}

static uint32_t count_active_slots(void) {
  uint32_t n = 0u;
  for (unsigned i = 0u; i < KWFEX_ZSTEP_SLOTS; ++i) {
    if (g_slots[i].token != 0u) n++;
  }
  return n;
}

void kwfex_zstep_reset_all(void) {
  for (unsigned i = 0u; i < KWFEX_ZSTEP_SLOTS; ++i) {
    slot_clear(&g_slots[i]);
  }
  memset(g_source, 0, sizeof(g_source));
  memset(g_dest, 0, sizeof(g_dest));
  memset(&g_stats, 0, sizeof(g_stats));
}

void kwfex_zstep_set_hooks(const kwfex_zstep_hooks_t *hooks) {
  if (hooks) g_hooks = *hooks;
  else memset(&g_hooks, 0, sizeof(g_hooks));
}

void kwfex_zstep_get_stats(kwfex_zstep_stats_t *out) {
  if (!out) return;
  g_stats.active_slots = count_active_slots();
  *out = g_stats;
}

uint32_t kwfex_zstep_reap_dead(void *ctx) {
  if (!g_hooks.is_owner_alive) return 0u;
  uint32_t reaped = 0u;
  for (unsigned i = 0u; i < KWFEX_ZSTEP_SLOTS; ++i) {
    if (g_slots[i].token != 0u && !g_hooks.is_owner_alive(ctx, g_slots[i].owner)) {
      slot_clear(&g_slots[i]);
      reaped++;
      g_stats.reaped_dead_owners++;
    }
  }
  return reaped;
}

uint32_t kwfex_zstep_reap_owner(uint64_t owner) {
  if (owner == 0u) return 0u;
  uint32_t reaped = 0u;
  for (unsigned i = 0u; i < KWFEX_ZSTEP_SLOTS; ++i) {
    if (g_slots[i].token != 0u && g_slots[i].owner == owner) {
      slot_clear(&g_slots[i]);
      reaped++;
      g_stats.reaped_explicit++;
    }
  }
  return reaped;
}

void kwfex_zstep(
    void *ctx,
    uint64_t owner,
    uint64_t token,
    uint32_t cmd,
    uint64_t lengths,
    uint64_t in,
    uint64_t out,
    uint64_t reply[3]) {
  const unsigned op = cmd & 255u;
  const int def = (int)(op & 1u);
  const unsigned ni = (uint32_t)lengths;
  const unsigned no = (uint32_t)(lengths >> 32u);

  reply[0] = (uint32_t)Z_STREAM_ERROR;
  reply[1] = 0u;
  reply[2] = 0u;

  /* Explicit process-exit / exec reaping (token may be 0). */
  if (op == KWFEX_ZSTEP_REAP_OWNER) {
    if (owner == 0u) return;
    const uint32_t reaped = kwfex_zstep_reap_owner(owner);
    reply[0] = (uint32_t)Z_OK;
    reply[1] = reaped;
    return;
  }

  if (!token || !owner) return;

  const int valid_op =
      (op >= KWFEX_ZSTEP_OPEN_D && op <= KWFEX_ZSTEP_END_I) ||
      op == KWFEX_ZSTEP_RESET_I ||
      op == KWFEX_ZSTEP_RESET2_I ||
      op == KWFEX_ZSTEP_SET_DICT_I ||
      op == KWFEX_ZSTEP_GET_HEADER_I;
  if (!valid_op) return;

  struct kw_stream *s = NULL;
  struct kw_stream *empty = NULL;
  for (unsigned i = 0u; i < KWFEX_ZSTEP_SLOTS; ++i) {
    if (!g_slots[i].token) {
      if (!empty) empty = &g_slots[i];
    } else if (g_slots[i].token == token && g_slots[i].owner == owner) {
      s = &g_slots[i];
    }
  }

  int rc = Z_STREAM_ERROR;
  uint64_t borrow_flag = 0u;

  if (op <= KWFEX_ZSTEP_OPEN_I) {
    const int bits = (int)(int8_t)(cmd >> 8u);
    const int level = (int)(int8_t)(cmd >> 16u);
    if (s || !kwfex_zstep_valid_window_bits(def, bits)) {
      reply[0] = (uint32_t)Z_STREAM_ERROR;
      return;
    }
    /* Blocker #1 fix: auto-reap dead owners before declaring slots full! */
    if (!empty) {
      (void)kwfex_zstep_reap_dead(ctx);
      for (unsigned i = 0u; i < KWFEX_ZSTEP_SLOTS; ++i) {
        if (!g_slots[i].token) {
          empty = &g_slots[i];
          break;
        }
      }
    }
    /* If all slots are genuinely LIVE, return explicit pre-side-effect FALLBACK
     * instead of spurious Z_MEM_ERROR (-4) to healthy callers! */
    if (!empty) {
      g_stats.fallbacks_slot_full++;
      reply[0] = (uint32_t)KWFEX_ZSTEP_FALLBACK;
      return;
    }

    s = empty;
    s->top = 0u;
    s->kind = (unsigned)def;
    memset(&s->z, 0, sizeof(s->z));
    s->z.zalloc = allocate;
    s->z.zfree = release;
    s->z.opaque = s;
    rc = def ? deflateInit2(&s->z, level, Z_DEFLATED, bits, 8, Z_DEFAULT_STRATEGY)
             : inflateInit2(&s->z, bits);
    if (rc == Z_OK) {
      s->owner = owner;
      s->token = token;
      g_stats.opens++;
    } else {
      /* Ensure failed init never leaves a half-initialized slot or stale arena data. */
      const uint32_t top_used = s->top;
      if (top_used > 0u && top_used <= KWFEX_ZSTEP_ARENA) {
        memset(s->arena, 0, (size_t)top_used);
      }
      s->owner = 0u;
      s->token = 0u;
      s->kind = 0u;
      s->top = 0u;
      memset(&s->z, 0, sizeof(s->z));
      reply[0] = (uint32_t)rc;
      return;
    }
  } else if (op == KWFEX_ZSTEP_SET_DICT_I || op == KWFEX_ZSTEP_GET_HEADER_I) {
    /* Blocker #2 fix: explicit pre-side-effect fallback without corrupting slot! */
    if (!s || s->kind != 0u) return;
    g_stats.fallbacks_api++;
    reply[0] = (uint32_t)KWFEX_ZSTEP_FALLBACK;
    return;
  } else if (op == KWFEX_ZSTEP_RESET2_I) {
    if (!s || s->kind != 0u) return;
    const int bits = (int)(int8_t)(cmd >> 8u);
    if (!kwfex_zstep_valid_window_bits(0, bits)) {
      reply[0] = (uint32_t)Z_STREAM_ERROR;
      return;
    }
    rc = inflateReset2(&s->z, bits);
  } else if (op == KWFEX_ZSTEP_RESET_I) {
    if (!s || s->kind != 0u) return;
    rc = inflateReset(&s->z);
  } else if (op >= KWFEX_ZSTEP_END_D) {
    if (!s || s->kind != (unsigned)def) return;
    const uint32_t dt = (uint32_t)s->z.data_type;
    const uint32_t ad = (uint32_t)s->z.adler;
    rc = def ? deflateEnd(&s->z) : inflateEnd(&s->z);
    if (s->top > 0u && s->top <= KWFEX_ZSTEP_ARENA) {
      memset(s->arena, 0, (size_t)s->top);
    }
    s->owner = 0u;
    s->token = 0u;
    s->kind = 0u;
    s->top = 0u;
    g_stats.closes++;
    reply[0] = (uint32_t)rc | ((uint64_t)dt << 32u);
    reply[2] = ad;
    return;
  } else {
    /* RUN_D / RUN_I */
    if (!s || s->kind != (unsigned)def) return;
    if (!g_hooks.resolve_ro || !g_hooks.resolve_wo) return;
    const int flush = (int)((cmd >> 8u) & 255u);
    if (ni > KWFEX_ZSTEP_LIMIT || no > KWFEX_ZSTEP_LIMIT || !no ||
        flush > Z_FINISH || va_range_invalid(in, ni) || va_range_invalid(out, no)) {
      return;
    }
    const uint8_t *input = g_source;
    const int borrow = !def && (cmd & (1u << 16u)) && ni > 0u && ni == span(in, ni);
    for (unsigned off = 0u, n = 0u; off < ni; off += n) {
      const uint8_t *p = NULL;
      n = span(in + off, ni - off);
      if (g_hooks.resolve_ro(ctx, in + off, n, &p) != 0 || !p) {
        reply[0] = (uint32_t)KWFEX_ZSTEP_MISS_IN;
        reply[1] = off;
        return;
      }
      if (borrow) input = p;
      else memcpy(g_source + off, p, n);
    }
    uint8_t *pages[17];
    unsigned np = 0u;
    for (unsigned off = 0u, n = 0u; off < no; off += n) {
      n = span(out + off, no - off);
      if (g_hooks.resolve_wo(ctx, out + off, n, &pages[np]) != 0 || !pages[np]) {
        reply[0] = (uint32_t)KWFEX_ZSTEP_MISS_OUT;
        reply[1] = off;
        return;
      }
      np++;
    }
    z_stream *z = &s->z;
    z->next_in = (Bytef *)input;
    z->avail_in = ni;
    z->next_out = g_dest;
    z->avail_out = no;
    rc = def ? deflate(z, flush) : inflate(z, flush);
    const unsigned produced = no - z->avail_out;
    const unsigned consumed = ni - z->avail_in;
    z->next_in = NULL;
    z->next_out = NULL;
    for (unsigned i = 0u, off = 0u, n = 0u; off < produced; ++i, off += n) {
      n = span(out + off, produced - off);
      memcpy(pages[i], g_dest + off, n);
    }
    reply[1] = (uint64_t)consumed | ((uint64_t)produced << 32u);
    if (borrow && ni) borrow_flag = UINT64_C(1) << 63u;
  }

  reply[0] = borrow_flag | (uint32_t)rc | ((uint64_t)(uint32_t)s->z.data_type << 32u);
  reply[2] = (uint32_t)s->z.adler;
}
