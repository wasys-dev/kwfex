// SPDX-License-Identifier: MIT
// Opt-in for the pinned, CPython and npm workloads only. Guest zlib
// remains authoritative until an OPEN succeeds. Never replay a started stream.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <zlib.h>

enum { OPEN_D=1, OPEN_I, RUN_D, RUN_I, END_D, END_I, RESET_I=8, LIMIT=65536 };
enum { DEFLATERS, INFLATERS, CLOSED, FALLBACK, STEPS, READ_FAULT, WRITE_FAULT,
       DIN, DOUT, IIN, IOUT, NSTATS };
static _Atomic uint64_t counts[NSTATS];
void kw_zstream_counts(uint64_t *p) {
    for (int i=0; i<NSTATS; ++i) p[i]=atomic_load(&counts[i]);
}

static pthread_once_t once=PTHREAD_ONCE_INIT;
static void *lib;
static int enabled, batch_faults, unpack, borrow;
static _Atomic uint64_t autodetect, resets, borrowed, borrowed_bytes;

static unsigned close_remaining(void);

__attribute__((destructor)) static void report(void) {
    unsigned reaped=close_remaining();
    if (!getenv("KW_ZSTREAM_REPORT")) return;
    fprintf(stderr,"ZS_REAPED=%u\n",reaped);
    fprintf(stderr,"ZS_DETAIL=[%llu,%llu,%llu,%llu]\n",
            (unsigned long long)autodetect,(unsigned long long)resets,
            (unsigned long long)borrowed,(unsigned long long)borrowed_bytes);
    uint64_t c[NSTATS];
    kw_zstream_counts(c);
    fprintf(stderr,"ZS_STATS=[");
    for (int i=0;i<NSTATS;i++) fprintf(stderr,"%s%llu",i?",":"",(unsigned long long)c[i]);
    fprintf(stderr,"]\n");
}
static void resolve(void) {
    lib=dlopen("libz.so.1",RTLD_NOLOAD|RTLD_NOW);
    const char *v=getenv("KW_ZSTREAM_PILOT");
    unpack=v && !strcmp(v,"unpack-v1");
    const char *read_page=getenv("KW_ZSTREAM_BORROW");
    borrow=unpack && read_page && !strcmp(read_page,"1");
    enabled=unpack || (v && !strcmp(v,"cpython-v1"));
    const char *batch=getenv("KW_ZSTREAM_BATCH");
    batch_faults=batch && !strcmp(batch,"1");
}
#define REAL(fn, args) do { \
    __typeof__(&fn) orig=lib ? (__typeof__(&fn))dlsym(lib,#fn) : NULL; \
    errno=saved; \
    return orig && orig!=&fn ? orig args : Z_STREAM_ERROR; \
} while (0)

struct slot {
    void *reserved;
    _Atomic int busy;
    z_streamp stream;
    uint64_t token;
    int def;
};
static struct slot slots[4];
// Only publish an owned token after OPEN succeeds. The exit hook cannot
// assume the application still owns a live z_stream or its backing memory.
static _Atomic uint64_t exit_tokens[4];

static struct slot *lookup(z_streamp z) {
    if (z) for (unsigned i=0;i<4;i++)
        if ((void *)z->state == (void *)&slots[i]) return &slots[i];
    return NULL;
}
struct result { uint32_t used, made, check, type; };

static int issue(uint64_t token, unsigned cmd, const void *input, unsigned ni,
                 void *out, unsigned no, struct result *r) {
    register uint64_t arg __asm__("r8")=cmd;
    uint64_t a=0x40004b57, b=token, c=0x5a533031, d=ni|((uint64_t)no<<32);
    __asm__ volatile("cpuid" : "+a"(a),"+b"(b),"+c"(c),"+d"(d) :
                     "S"(input),"D"(out),"r"(arg) : "memory");
    if (a!=0x5a533031) return Z_STREAM_ERROR;
    *r=(struct result){(uint32_t)c,(uint32_t)(c>>32),(uint32_t)d,(uint32_t)(b>>32)};
    return (int32_t)b;
}

static unsigned close_remaining(void) {
    unsigned reaped=0;
    int saved=errno;
    for (unsigned i=0;i<4;i++) {
        uint64_t token=atomic_exchange(&exit_tokens[i],0);
        if (!token) continue;
        struct result r;
        if (issue(token,END_I,NULL,0,NULL,0,&r)==Z_OK &&
            issue(token,RESET_I,NULL,0,NULL,0,&r)==Z_STREAM_ERROR) ++reaped;
    }
    errno=saved;
    return reaped;
}

static int start(z_streamp z,int def,int bits,int level,const char *ver,int size) {
    const int automatic=unpack && !def && (bits==32 || bits==47);
    if (!enabled || (def && unpack) || !lib || !z || !ver || ver[0]!=ZLIB_VERSION[0] ||
        size!=sizeof(*z) || (bits!=15 && bits!=-15 && bits!=31 && !automatic) ||
        level < -1 || level > 9) return 0;
    for (unsigned i=0;i<4;i++) {
        struct slot *s=&slots[i];
        int free_slot=0;
        if (!atomic_compare_exchange_strong(&s->busy,&free_slot,1)) continue;
        struct result r;
        const unsigned cmd=(def?OPEN_D:OPEN_I) | ((unsigned)(uint8_t)bits<<8) |
                           ((unsigned)(uint8_t)level<<16);
        if (getrandom(&s->token,sizeof(s->token),0)!=sizeof(s->token) ||
            !s->token || issue(s->token,cmd,NULL,0,NULL,0,&r)!=Z_OK) {
            atomic_store(&s->busy,0);
            return 0;
        }
        if (unpack && !def) atomic_store(&exit_tokens[i],s->token);
        s->stream=z;
        s->def=def;
        z->state=(struct internal_state *)s;
        z->total_in=z->total_out=0;
        z->msg=NULL;
        z->data_type=Z_UNKNOWN;
        z->adler=r.check;
        if (automatic) autodetect++;
        counts[def?DEFLATERS:INFLATERS]++;
        return 1;
    }
    return 0;
}
int deflateInit2_(z_streamp z,int level,int method,int bits,int mem,int strategy,
                  const char *version,int size) {
    int saved=errno;
    pthread_once(&once,resolve);
    if (method==Z_DEFLATED && mem==8 && strategy==Z_DEFAULT_STRATEGY &&
        start(z,1,bits,level,version,size)) { errno=saved; return Z_OK; }
    counts[FALLBACK]++;
    REAL(deflateInit2_,(z,level,method,bits,mem,strategy,version,size));
}
int inflateInit2_(z_streamp z,int bits,const char *version,int size) {
    int saved=errno;
    pthread_once(&once,resolve);
    if (start(z,0,bits,0,version,size)) { errno=saved; return Z_OK; }
    if (unpack && getenv("KW_ZSTREAM_REPORT"))
        fprintf(stderr,"ZS_FALLBACK=inflate bits:%d shared:%d\n",bits,lib!=NULL);
    counts[FALLBACK]++;
    REAL(inflateInit2_,(z,bits,version,size));
}

static int step(z_streamp z,int def,int flush,struct slot *s) {
    if (z!=s->stream || s->def!=def || !z->next_out || (z->avail_in && !z->next_in)
        || flush<0 || flush>Z_FINISH) return Z_STREAM_ERROR;
    if (!z->avail_out) return Z_BUF_ERROR;
    int progress=0;
    for (;;) {
        const unsigned ni=z->avail_in>LIMIT?LIMIT:z->avail_in;
        const unsigned no=z->avail_out>LIMIT?LIMIT:z->avail_out;
        const int last=(ni==z->avail_in);
        const unsigned cmd=(def?RUN_D:RUN_I) | ((unsigned)(last?flush:Z_NO_FLUSH)<<8) |
                           ((unsigned)(borrow && !def)<<16);
        int rc;
        struct result r;
        for (unsigned tries=0;;tries++) {
            rc=issue(s->token,cmd,z->next_in,ni,z->next_out,no,&r);
            if (rc!=-100 && rc!=-101) break;
            // All faults here precede changes to the stream or guest output.
            if (tries>=36) return Z_STREAM_ERROR;
            if (rc==-100 && r.used<ni) {
                (void)*(volatile const unsigned char *)(z->next_in+r.used);
                counts[READ_FAULT]++;
            } else if (rc==-101 && r.used<no) {
                volatile unsigned char *p=z->next_out+r.used;
                *p=*p;
                // Same validated output capacity as the reference path.
                // After the first miss, finish faulting this bounded chunk
                // in the guest, then revalidate the whole range on the CPU.
                if (batch_faults && !def) {
                    unsigned off=r.used + (4096 - ((uintptr_t)p & 4095u));
                    for (;off<no;off+=4096) {
                        volatile unsigned char *q=z->next_out+off;
                        *q=*q;
                    }
                }
                counts[WRITE_FAULT]++;
            } else return Z_STREAM_ERROR;
        }
        if (rc==Z_STREAM_ERROR || r.used>ni || r.made>no) return Z_STREAM_ERROR;
        if (borrow && !def && (r.type>>31)) {
            borrowed++;
            borrowed_bytes+=r.used;
            r.type&=0x7fffffffu;
        }
        counts[STEPS]++;
        counts[def?DIN:IIN]+=r.used;
        counts[def?DOUT:IOUT]+=r.made;
        if (r.used) z->next_in+=r.used;
        z->avail_in-=r.used; z->total_in+=r.used;
        z->next_out+=r.made; z->avail_out-=r.made; z->total_out+=r.made;
        z->adler=r.check;
        z->data_type=(int)r.type;
        if (rc!=Z_OK && rc!=Z_BUF_ERROR) return rc;
        if (!r.used && !r.made) return progress && flush!=Z_FINISH ? Z_OK : Z_BUF_ERROR;
        progress=1;
        if (!z->avail_out) return rc;
        if (z->avail_in || r.made==no) continue;
        return rc;
    }
}

static int dispatch(z_streamp z,int def,int end,int flush) {
    int saved=errno;
    pthread_once(&once,resolve);
    struct slot *s=lookup(z);
    if (!s) {
        if (end && def) REAL(deflateEnd,(z));
        if (end) REAL(inflateEnd,(z));
        if (def) REAL(deflate,(z,flush));
        REAL(inflate,(z,flush));
    }
    if (s->def!=def || s->stream!=z) return Z_STREAM_ERROR;
    int rc;
    if (end) {
        struct result r;
        uint64_t token=unpack && !def ? atomic_exchange(&exit_tokens[s-slots],0) : s->token;
        if (!token) return Z_STREAM_ERROR;
        rc=issue(token,def?END_D:END_I,NULL,0,NULL,0,&r);
        z->state=NULL;
        s->token=0; s->stream=NULL;
        atomic_store(&s->busy,0);
        if (rc==Z_OK || (def && rc==Z_DATA_ERROR)) counts[CLOSED]++;
    } else rc=step(z,def,flush,s);
    errno=saved;
    return rc;
}

int inflateReset(z_streamp z) {
    int saved=errno;
    pthread_once(&once,resolve);
    struct slot *s=lookup(z);
    if (!s) REAL(inflateReset,(z));
    if (s->def || s->stream!=z) return Z_STREAM_ERROR;
    struct result r;
    int rc=issue(s->token,RESET_I,NULL,0,NULL,0,&r);
    if (rc==Z_OK) {
        z->total_in=z->total_out=0;
        z->msg=NULL;
        z->adler=r.check;
        resets++;
    }
    errno=saved;
    return rc;
}

int deflate(z_streamp z,int f) { return dispatch(z,1,0,f); }
int inflate(z_streamp z,int f) { return dispatch(z,0,0,f); }
int deflateEnd(z_streamp z) { return dispatch(z,1,1,0); }
int inflateEnd(z_streamp z) { return dispatch(z,0,1,0); }
