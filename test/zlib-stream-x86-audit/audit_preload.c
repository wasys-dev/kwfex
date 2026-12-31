// SPDX-License-Identifier: MIT
// Pure musl-compatible LD_PRELOAD libz.so.1 audit shim for REAL x86-64 Linux guest.
// Captures exact call counts, windowBits histogram, and input/output byte distributions
// on unmodified CPython zipfile reading real librequake-0.09-beta-lite.zip entries.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned char Bytef;
typedef unsigned long uLong;
typedef unsigned long uLongf;
typedef unsigned int uInt;
typedef struct z_stream_s {
    const Bytef *next_in;
    uInt avail_in;
    uLong total_in;
    Bytef *next_out;
    uInt avail_out;
    uLong total_out;
    const char *msg;
    void *state;
    void *zalloc;
    void *zfree;
    void *opaque;
    int data_type;
    uLong adler;
    uLong reserved;
} z_stream;
typedef z_stream *z_streamp;

#define MAX_SAMP 1024
enum { S_UNCOMP=0, S_UNCOMP2, S_INF, S_INIT, S_INIT2, S_END, S_RST, S_RST2, S_CRC, S_ADLER, S_N };
static const char *NAMES[S_N] = {
    "uncompress","uncompress2","inflate","inflateInit_","inflateInit2_",
    "inflateEnd","inflateReset","inflateReset2","crc32","adler32"
};
static uint64_t g_calls[S_N], g_in[S_N], g_out[S_N];
static uint64_t g_in_s[S_N][MAX_SAMP], g_out_s[S_N][MAX_SAMP];
static size_t g_ns[S_N];
static uint64_t g_wb_15, g_wb_m15, g_wb_31, g_wb_32, g_wb_47, g_wb_other;
static int g_wb_other_last;
static int g_in_hook;

static void rec(int i, uint64_t ib, uint64_t ob) {
    g_calls[i]++;
    g_in[i] += ib;
    g_out[i] += ob;
    if (g_ns[i] < MAX_SAMP) {
        g_in_s[i][g_ns[i]] = ib;
        g_out_s[i][g_ns[i]] = ob;
        g_ns[i]++;
    } else {
        size_t slot = (size_t)(g_calls[i] % MAX_SAMP);
        g_in_s[i][slot] = ib;
        g_out_s[i][slot] = ob;
    }
}
static int cmp64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static void print_dist(uint64_t *arr, size_t n) {
    if (!n) { printf("[0,0,0,0]"); return; }
    qsort(arr, n, sizeof(uint64_t), cmp64);
    printf("[%llu,%llu,%llu,%llu]",
           (unsigned long long)arr[0],
           (unsigned long long)arr[(n - 1) / 2],
           (unsigned long long)arr[((n - 1) * 95) / 100],
           (unsigned long long)arr[n - 1]);
}
__attribute__((destructor)) static void dump(void) {
    uint64_t tot = 0;
    for (int i = 0; i < S_N; ++i) tot += g_calls[i];
    if (!tot) return;
    printf("Z2_X86_LIBZ_AUDIT={\"total_calls\":%llu,\"windowBits\":{\"15\":%llu,\"-15\":%llu,\"31\":%llu,\"32\":%llu,\"47\":%llu,\"other\":%llu,\"other_last\":%d},\"symbols\":{",
           (unsigned long long)tot,
           (unsigned long long)g_wb_15, (unsigned long long)g_wb_m15,
           (unsigned long long)g_wb_31, (unsigned long long)g_wb_32,
           (unsigned long long)g_wb_47, (unsigned long long)g_wb_other,
           g_wb_other_last);
    int first = 1;
    for (int i = 0; i < S_N; ++i) {
        if (!g_calls[i]) continue;
        if (!first) putchar(',');
        first = 0;
        printf("\"%s\":{\"calls\":%llu,\"in_total\":%llu,\"out_total\":%llu,\"in\":",
               NAMES[i], (unsigned long long)g_calls[i],
               (unsigned long long)g_in[i], (unsigned long long)g_out[i]);
        print_dist(g_in_s[i], g_ns[i]);
        printf(",\"out\":");
        print_dist(g_out_s[i], g_ns[i]);
        putchar('}');
    }
    puts("}}");
    fflush(stdout);
}
static void *sym(const char *n) {
    void *h = dlopen("libz.so.1", RTLD_NOLOAD | RTLD_NOW);
    void *p = dlsym(RTLD_NEXT, n);
    if (!p && h) p = dlsym(h, n);
    return p;
}
int uncompress(Bytef *d, uLongf *dl, const Bytef *s, uLong sl) {
    static int (*fn)(Bytef *, uLongf *, const Bytef *, uLong);
    if (!fn) fn = sym("uncompress");
    int p = g_in_hook; g_in_hook = 1;
    int rc = fn(d, dl, s, sl);
    g_in_hook = p;
    if (!p) rec(S_UNCOMP, sl, dl ? *dl : 0);
    return rc;
}
int uncompress2(Bytef *d, uLongf *dl, const Bytef *s, uLong *sl) {
    static int (*fn)(Bytef *, uLongf *, const Bytef *, uLong *);
    if (!fn) fn = sym("uncompress2");
    uint64_t ib = sl ? *sl : 0;
    int p = g_in_hook; g_in_hook = 1;
    int rc = fn(d, dl, s, sl);
    g_in_hook = p;
    if (!p) rec(S_UNCOMP2, ib, dl ? *dl : 0);
    return rc;
}
int inflate(z_streamp z, int fl) {
    static int (*fn)(z_streamp, int);
    if (!fn) fn = sym("inflate");
    uInt ib = z ? z->avail_in : 0, ob = z ? z->avail_out : 0;
    int p = g_in_hook; g_in_hook = 1;
    int rc = fn(z, fl);
    g_in_hook = p;
    if (!p) rec(S_INF, (z && ib >= z->avail_in) ? ib - z->avail_in : 0,
                (z && ob >= z->avail_out) ? ob - z->avail_out : 0);
    return rc;
}
int inflateInit_(z_streamp z, const char *v, int sz) {
    static int (*fn)(z_streamp, const char *, int);
    if (!fn) fn = sym("inflateInit_");
    int p = g_in_hook; g_in_hook = 1;
    int rc = fn(z, v, sz);
    g_in_hook = p;
    if (!p) { g_wb_15++; rec(S_INIT, 0, 0); }
    return rc;
}
int inflateInit2_(z_streamp z, int wb, const char *v, int sz) {
    static int (*fn)(z_streamp, int, const char *, int);
    if (!fn) fn = sym("inflateInit2_");
    int p = g_in_hook; g_in_hook = 1;
    int rc = fn(z, wb, v, sz);
    g_in_hook = p;
    if (!p) {
        if (wb == 15) g_wb_15++;
        else if (wb == -15) g_wb_m15++;
        else if (wb == 31) g_wb_31++;
        else if (wb == 32) g_wb_32++;
        else if (wb == 47) g_wb_47++;
        else { g_wb_other++; g_wb_other_last = wb; }
        rec(S_INIT2, 0, 0);
    }
    return rc;
}
int inflateEnd(z_streamp z) {
    static int (*fn)(z_streamp);
    if (!fn) fn = sym("inflateEnd");
    int p = g_in_hook; g_in_hook = 1;
    int rc = fn(z);
    g_in_hook = p;
    if (!p) rec(S_END, 0, 0);
    return rc;
}
int inflateReset(z_streamp z) {
    static int (*fn)(z_streamp);
    if (!fn) fn = sym("inflateReset");
    int p = g_in_hook; g_in_hook = 1;
    int rc = fn(z);
    g_in_hook = p;
    if (!p) rec(S_RST, 0, 0);
    return rc;
}
int inflateReset2(z_streamp z, int wb) {
    static int (*fn)(z_streamp, int);
    if (!fn) fn = sym("inflateReset2");
    int p = g_in_hook; g_in_hook = 1;
    int rc = fn(z, wb);
    g_in_hook = p;
    if (!p) rec(S_RST2, 0, 0);
    return rc;
}
uLong crc32(uLong c, const Bytef *b, uInt l) {
    static uLong (*fn)(uLong, const Bytef *, uInt);
    if (!fn) fn = sym("crc32");
    int p = g_in_hook; g_in_hook = 1;
    uLong rc = fn(c, b, l);
    g_in_hook = p;
    if (!p) rec(S_CRC, b ? l : 0, 0);
    return rc;
}
uLong adler32(uLong a, const Bytef *b, uInt l) {
    static uLong (*fn)(uLong, const Bytef *, uInt);
    if (!fn) fn = sym("adler32");
    int p = g_in_hook; g_in_hook = 1;
    uLong rc = fn(a, b, l);
    g_in_hook = p;
    if (!p) rec(S_ADLER, b ? l : 0, 0);
    return rc;
}
