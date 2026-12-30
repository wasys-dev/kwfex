// SPDX-License-Identifier: MIT
// UP-only experimental zlib service. No guest structs or guest callbacks.
// One synchronous call handles <=64 KiB. No page address survives a call.
#include <stdint.h>
#include <stddef.h>
#include "zlib.h"

enum { LIMIT = 65536, SLOTS = 4, ARENA = 320 * 1024 };
enum { OPEN_D = 1, OPEN_I, RUN_D, RUN_I, END_D, END_I, RESET_I=8 };
struct stream {
    uint64_t owner, token;
    unsigned kind, top;
    z_stream z;
    _Alignas(16) uint8_t arena[ARENA];
};
static struct stream slots[SLOTS];
static uint8_t source[LIMIT], dest[LIMIT];
extern int kwfex_resolve_readonly(void *,uint64_t,uint32_t,const uint8_t **);
extern int kwfex_resolve_output(void *,uint64_t,uint32_t,uint8_t **);

static voidpf allocate(voidpf opaque, uInt n, uInt size) {
    struct stream *s = opaque;
    unsigned pos = (s->top + 15u) & ~15u;
    uint64_t bytes = (uint64_t)n * size;
    if (!bytes || bytes > ARENA - pos) return NULL;
    s->top = pos + (unsigned)bytes;
    void *ptr = s->arena + pos;
    __builtin_memset(ptr, 0, (unsigned)bytes);
    return ptr;
}
static void release(voidpf opaque, voidpf ptr) { (void)opaque; (void)ptr; }

static uint32_t span(uint64_t addr, uint32_t left) {
    uint32_t page = 4096 - (addr & 4095);
    return page < left ? page : left;
}

// Reply words: signed status + data type, consumed + produced, checksum.
// On a preflight miss the second word is instead a byte offset for the
// guest to fault in normally. zlib has not seen this step yet.
void kwfex_zstep(void *ctx, uint64_t owner, uint64_t token, uint32_t cmd,
                 uint64_t lengths, uint64_t in, uint64_t out, uint64_t reply[3]) {
    const unsigned op = cmd & 255;
    const int def = op & 1;
    const unsigned ni = (uint32_t)lengths, no = (uint32_t)(lengths >> 32);
    reply[0] = (uint32_t)Z_STREAM_ERROR;
    if (!token || op < OPEN_D || (op > END_I && op != RESET_I)) return;
    struct stream *s = NULL, *empty = NULL;
    for (unsigned i=0; i<SLOTS; ++i) {
        if (!slots[i].token) empty = &slots[i];
        else if (slots[i].token == token && slots[i].owner == owner) s = &slots[i];
    }
    int rc;
    if (op <= OPEN_I) {
        int bits = (int8_t)(cmd >> 8);
        int level = (int8_t)(cmd >> 16);
        // Preserve the full windowBits value. In auto mode Node passes
        // 32 (derive the window from the header), not 47 (fixed maximum).
        const int automatic = !def && (bits == 32 || bits == 47);
        if (s || (bits != 15 && bits != -15 && bits != 31 && !automatic)) return;
        if (!empty) { reply[0] = (uint32_t)Z_MEM_ERROR; return; }
        s = empty;
        s->top = 0;
        s->kind = def;
        s->z = (z_stream){.zalloc=allocate, .zfree=release, .opaque=s};
        rc = def ? deflateInit2(&s->z,level,Z_DEFLATED,bits,8,Z_DEFAULT_STRATEGY)
                 : inflateInit2(&s->z,bits);
        if (rc == Z_OK) { s->owner=owner; s->token=token; }
    } else {
        if (!s || s->kind != (unsigned)def) return;
        if (op == RESET_I) {
            // Preserve the allocated window and wrapper mode across gzip members.
            rc = inflateReset(&s->z);
        } else if (op >= END_D) {
            rc = def ? deflateEnd(&s->z) : inflateEnd(&s->z);
            s->owner = s->token = 0;
        } else {
            int flush = (cmd >> 8) & 255;
            if (ni > LIMIT || no > LIMIT || !no || (ni && !in) || !out ||
                in >= (1ull<<47) || out >= (1ull<<47) || flush > Z_FINISH) return;
            // A single page grant can be consumed synchronously. Keep the
            // separate output buffer even for overlapping virtual aliases.
            // No input is borrowed by deflate, nor across page boundaries.
            const uint8_t *input = source;
            const int borrow = !def && (cmd & (1u << 16)) && ni == span(in, ni);
            for (unsigned off=0, n; off<ni; off+=n) {
                const uint8_t *p = NULL;
                n = span(in+off, ni-off);
                if (kwfex_resolve_readonly(ctx, in+off, n, &p) || !p) {
                    reply[0]=(uint32_t)-100; reply[1]=off; return;
                }
                if (borrow) input = p;
                else __builtin_memcpy(source+off,p,n);
            }
            uint8_t *pages[17];
            unsigned np=0;
            for (unsigned off=0, n; off<no; off+=n) {
                n = span(out+off, no-off);
                if (kwfex_resolve_output(ctx,out+off,n,&pages[np])) {
                    reply[0]=(uint32_t)-101; reply[1]=off; return;
                }
                ++np;
            }
            z_stream *z = &s->z;
            z->next_in=(Bytef *)input; z->avail_in=ni;
            z->next_out=dest; z->avail_out=no;
            rc = def ? deflate(z, flush) : inflate(z, flush);
            unsigned produced = no - z->avail_out;
            unsigned consumed = ni - z->avail_in;
            z->next_in = z->next_out = NULL;
            for (unsigned i=0, off=0, n; off<produced; ++i, off+=n) {
                n=span(out+off,produced-off);
                __builtin_memcpy(pages[i],dest+off,n);
            }
            reply[1] = consumed | ((uint64_t)produced << 32);
            // The high bit in the upper word is outside the zlib data_type
            // range. Only report it to a caller that opted into borrowing.
            if (borrow && ni) reply[0] = (uint64_t)1 << 63;
        }
    }
    reply[0] = (reply[0] & ((uint64_t)1 << 63)) | (uint32_t)rc | ((uint64_t)(uint32_t)s->z.data_type << 32);
    reply[2] = (uint32_t)s->z.adler;
}
