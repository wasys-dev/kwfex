// SPDX-License-Identifier: MIT
// Pure-C LD_PRELOAD libz symbol interposer for read-only symbol call-count and
// input/output byte-distribution auditing in GitHub Actions CI.
// ZERO performance or speedup claims; pure symbol & byte-distribution accounting.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef unsigned char Bytef;
typedef unsigned long uLong;
typedef unsigned long uLongf;
typedef unsigned int uInt;
typedef void *voidpf;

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
    voidpf opaque;
    int data_type;
    uLong adler;
    uLong reserved;
} z_stream;

typedef z_stream *z_streamp;
typedef void *gzFile;

#define MAX_SAMPLES 2048

enum SymIdx {
    SYM_UNCOMPRESS = 0,
    SYM_UNCOMPRESS2,
    SYM_COMPRESS,
    SYM_COMPRESS2,
    SYM_INFLATE,
    SYM_INFLATE_INIT,
    SYM_INFLATE_INIT2,
    SYM_INFLATE_END,
    SYM_INFLATE_RESET,
    SYM_INFLATE_RESET2,
    SYM_DEFLATE,
    SYM_DEFLATE_INIT,
    SYM_DEFLATE_INIT2,
    SYM_DEFLATE_END,
    SYM_CRC32,
    SYM_CRC32_Z,
    SYM_ADLER32,
    SYM_ADLER32_Z,
    SYM_GZREAD,
    SYM_GZWRITE,
    SYM_GZOPEN,
    SYM_GZOPEN64,
    SYM_GZCLOSE,
    SYM_COUNT
};

static const char *SYM_NAMES[SYM_COUNT] = {
    "uncompress", "uncompress2", "compress", "compress2",
    "inflate", "inflateInit_", "inflateInit2_", "inflateEnd",
    "inflateReset", "inflateReset2",
    "deflate", "deflateInit_", "deflateInit2_", "deflateEnd",
    "crc32", "crc32_z", "adler32", "adler32_z",
    "gzread", "gzwrite", "gzopen", "gzopen64", "gzclose",
};

typedef struct {
    uint64_t calls;
    uint64_t in_total;
    uint64_t out_total;
    uint64_t in_samples[MAX_SAMPLES];
    uint64_t out_samples[MAX_SAMPLES];
    size_t n_samples;
} sym_stat_t;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static sym_stat_t g_stats[SYM_COUNT];
static int g_in_hook = 0;

static void record_call(enum SymIdx idx, uint64_t in_b, uint64_t out_b) {
    if (g_in_hook) return;
    pthread_mutex_lock(&g_mu);
    sym_stat_t *s = &g_stats[idx];
    s->calls++;
    s->in_total += in_b;
    s->out_total += out_b;
    if (s->n_samples < MAX_SAMPLES) {
        s->in_samples[s->n_samples] = in_b;
        s->out_samples[s->n_samples] = out_b;
        s->n_samples++;
    } else {
        // Deterministic stride replacement keeps representative spread within cap.
        size_t slot = (size_t)(s->calls % MAX_SAMPLES);
        s->in_samples[slot] = in_b;
        s->out_samples[slot] = out_b;
    }
    pthread_mutex_unlock(&g_mu);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void write_dist(FILE *fp, const uint64_t *vals, size_t n) {
    if (n == 0) {
        fprintf(fp, "{\"min\":0,\"p50\":0,\"p95\":0,\"max\":0,\"samples\":0}");
        return;
    }
    uint64_t *tmp = malloc(n * sizeof(uint64_t));
    if (!tmp) {
        fprintf(fp, "{\"min\":0,\"p50\":0,\"p95\":0,\"max\":0,\"samples\":0}");
        return;
    }
    memcpy(tmp, vals, n * sizeof(uint64_t));
    qsort(tmp, n, sizeof(uint64_t), cmp_u64);
    size_t i50 = (n - 1) / 2;
    size_t i95 = ((n - 1) * 95) / 100;
    fprintf(fp, "{\"min\":%llu,\"p50\":%llu,\"p95\":%llu,\"max\":%llu,\"samples\":%zu}",
            (unsigned long long)tmp[0],
            (unsigned long long)tmp[i50],
            (unsigned long long)tmp[i95],
            (unsigned long long)tmp[n - 1],
            n);
    free(tmp);
}

static void json_escape(FILE *fp, const char *s) {
    fputc('"', fp);
    for (const char *p = s ? s : ""; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') { fputc('\\', fp); fputc(c, fp); }
        else if (c < 0x20) { fprintf(fp, "\\u%04x", c); }
        else { fputc(c, fp); }
    }
    fputc('"', fp);
}

__attribute__((destructor))
static void dump_audit_log(void) {
    const char *log_path = getenv("Z2_LIBZ_AUDIT_LOG");
    if (!log_path || !*log_path) return;
    uint64_t total_calls = 0;
    for (int i = 0; i < SYM_COUNT; ++i) total_calls += g_stats[i].calls;
    if (total_calls == 0) return;

    char exe[512];
    ssize_t elen = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (elen > 0) exe[elen] = '\0'; else strcpy(exe, "unknown");
    const char *wl = getenv("Z2_LIBZ_AUDIT_WORKLOAD");
    if (!wl || !*wl) wl = "unnamed";

    FILE *fp = fopen(log_path, "a");
    if (!fp) return;
    flockfile(fp);
    fprintf(fp, "{\"workload\":");
    json_escape(fp, wl);
    fprintf(fp, ",\"pid\":%d,\"exe\":", (int)getpid());
    json_escape(fp, exe);
    fprintf(fp, ",\"total_calls\":%llu,\"symbols\":{", (unsigned long long)total_calls);
    int first = 1;
    for (int i = 0; i < SYM_COUNT; ++i) {
        sym_stat_t *s = &g_stats[i];
        if (s->calls == 0) continue;
        if (!first) fputc(',', fp);
        first = 0;
        fprintf(fp, "\"%s\":{\"calls\":%llu,\"in_total\":%llu,\"out_total\":%llu,\"in\":",
                SYM_NAMES[i],
                (unsigned long long)s->calls,
                (unsigned long long)s->in_total,
                (unsigned long long)s->out_total);
        write_dist(fp, s->in_samples, s->n_samples);
        fprintf(fp, ",\"out\":");
        write_dist(fp, s->out_samples, s->n_samples);
        fputc('}', fp);
    }
    fprintf(fp, "}}\n");
    funlockfile(fp);
    fclose(fp);
}

static void *real_sym(const char *name) {
    return dlsym(RTLD_NEXT, name);
}

int uncompress(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen) {
    static int (*fn)(Bytef *, uLongf *, const Bytef *, uLong) = NULL;
    if (!fn) fn = real_sym("uncompress");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(dest, destLen, source, sourceLen);
    g_in_hook = prev;
    record_call(SYM_UNCOMPRESS, (uint64_t)sourceLen, destLen ? (uint64_t)(*destLen) : 0);
    return rc;
}

int uncompress2(Bytef *dest, uLongf *destLen, const Bytef *source, uLong *sourceLen) {
    static int (*fn)(Bytef *, uLongf *, const Bytef *, uLong *) = NULL;
    if (!fn) fn = real_sym("uncompress2");
    uint64_t in_b = sourceLen ? (uint64_t)(*sourceLen) : 0;
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(dest, destLen, source, sourceLen);
    g_in_hook = prev;
    record_call(SYM_UNCOMPRESS2, in_b, destLen ? (uint64_t)(*destLen) : 0);
    return rc;
}

int compress(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen) {
    static int (*fn)(Bytef *, uLongf *, const Bytef *, uLong) = NULL;
    if (!fn) fn = real_sym("compress");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(dest, destLen, source, sourceLen);
    g_in_hook = prev;
    record_call(SYM_COMPRESS, (uint64_t)sourceLen, destLen ? (uint64_t)(*destLen) : 0);
    return rc;
}

int compress2(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen, int level) {
    static int (*fn)(Bytef *, uLongf *, const Bytef *, uLong, int) = NULL;
    if (!fn) fn = real_sym("compress2");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(dest, destLen, source, sourceLen, level);
    g_in_hook = prev;
    record_call(SYM_COMPRESS2, (uint64_t)sourceLen, destLen ? (uint64_t)(*destLen) : 0);
    return rc;
}

int inflate(z_streamp strm, int flush) {
    static int (*fn)(z_streamp, int) = NULL;
    if (!fn) fn = real_sym("inflate");
    uInt in_before = strm ? strm->avail_in : 0;
    uInt out_before = strm ? strm->avail_out : 0;
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm, flush);
    g_in_hook = prev;
    uInt in_used = (strm && in_before >= strm->avail_in) ? (in_before - strm->avail_in) : 0;
    uInt out_prod = (strm && out_before >= strm->avail_out) ? (out_before - strm->avail_out) : 0;
    record_call(SYM_INFLATE, (uint64_t)in_used, (uint64_t)out_prod);
    return rc;
}

int inflateInit_(z_streamp strm, const char *version, int stream_size) {
    static int (*fn)(z_streamp, const char *, int) = NULL;
    if (!fn) fn = real_sym("inflateInit_");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm, version, stream_size);
    g_in_hook = prev;
    record_call(SYM_INFLATE_INIT, 0, 0);
    return rc;
}

int inflateInit2_(z_streamp strm, int windowBits, const char *version, int stream_size) {
    static int (*fn)(z_streamp, int, const char *, int) = NULL;
    if (!fn) fn = real_sym("inflateInit2_");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm, windowBits, version, stream_size);
    g_in_hook = prev;
    record_call(SYM_INFLATE_INIT2, 0, 0);
    return rc;
}

int inflateEnd(z_streamp strm) {
    static int (*fn)(z_streamp) = NULL;
    if (!fn) fn = real_sym("inflateEnd");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm);
    g_in_hook = prev;
    record_call(SYM_INFLATE_END, 0, 0);
    return rc;
}

int inflateReset(z_streamp strm) {
    static int (*fn)(z_streamp) = NULL;
    if (!fn) fn = real_sym("inflateReset");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm);
    g_in_hook = prev;
    record_call(SYM_INFLATE_RESET, 0, 0);
    return rc;
}

int inflateReset2(z_streamp strm, int windowBits) {
    static int (*fn)(z_streamp, int) = NULL;
    if (!fn) fn = real_sym("inflateReset2");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm, windowBits);
    g_in_hook = prev;
    record_call(SYM_INFLATE_RESET2, 0, 0);
    return rc;
}

int deflate(z_streamp strm, int flush) {
    static int (*fn)(z_streamp, int) = NULL;
    if (!fn) fn = real_sym("deflate");
    uInt in_before = strm ? strm->avail_in : 0;
    uInt out_before = strm ? strm->avail_out : 0;
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm, flush);
    g_in_hook = prev;
    uInt in_used = (strm && in_before >= strm->avail_in) ? (in_before - strm->avail_in) : 0;
    uInt out_prod = (strm && out_before >= strm->avail_out) ? (out_before - strm->avail_out) : 0;
    record_call(SYM_DEFLATE, (uint64_t)in_used, (uint64_t)out_prod);
    return rc;
}

int deflateInit_(z_streamp strm, int level, const char *version, int stream_size) {
    static int (*fn)(z_streamp, int, const char *, int) = NULL;
    if (!fn) fn = real_sym("deflateInit_");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm, level, version, stream_size);
    g_in_hook = prev;
    record_call(SYM_DEFLATE_INIT, 0, 0);
    return rc;
}

int deflateInit2_(z_streamp strm, int level, int method, int windowBits, int memLevel, int strategy, const char *version, int stream_size) {
    static int (*fn)(z_streamp, int, int, int, int, int, const char *, int) = NULL;
    if (!fn) fn = real_sym("deflateInit2_");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm, level, method, windowBits, memLevel, strategy, version, stream_size);
    g_in_hook = prev;
    record_call(SYM_DEFLATE_INIT2, 0, 0);
    return rc;
}

int deflateEnd(z_streamp strm) {
    static int (*fn)(z_streamp) = NULL;
    if (!fn) fn = real_sym("deflateEnd");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(strm);
    g_in_hook = prev;
    record_call(SYM_DEFLATE_END, 0, 0);
    return rc;
}

uLong crc32(uLong crc, const Bytef *buf, uInt len) {
    static uLong (*fn)(uLong, const Bytef *, uInt) = NULL;
    if (!fn) fn = real_sym("crc32");
    int prev = g_in_hook; g_in_hook = 1;
    uLong rc = fn(crc, buf, len);
    g_in_hook = prev;
    record_call(SYM_CRC32, buf ? (uint64_t)len : 0, 0);
    return rc;
}

uLong crc32_z(uLong crc, const Bytef *buf, size_t len) {
    static uLong (*fn)(uLong, const Bytef *, size_t) = NULL;
    if (!fn) fn = real_sym("crc32_z");
    int prev = g_in_hook; g_in_hook = 1;
    uLong rc = fn(crc, buf, len);
    g_in_hook = prev;
    record_call(SYM_CRC32_Z, buf ? (uint64_t)len : 0, 0);
    return rc;
}

uLong adler32(uLong adler, const Bytef *buf, uInt len) {
    static uLong (*fn)(uLong, const Bytef *, uInt) = NULL;
    if (!fn) fn = real_sym("adler32");
    int prev = g_in_hook; g_in_hook = 1;
    uLong rc = fn(adler, buf, len);
    g_in_hook = prev;
    record_call(SYM_ADLER32, buf ? (uint64_t)len : 0, 0);
    return rc;
}

uLong adler32_z(uLong adler, const Bytef *buf, size_t len) {
    static uLong (*fn)(uLong, const Bytef *, size_t) = NULL;
    if (!fn) fn = real_sym("adler32_z");
    int prev = g_in_hook; g_in_hook = 1;
    uLong rc = fn(adler, buf, len);
    g_in_hook = prev;
    record_call(SYM_ADLER32_Z, buf ? (uint64_t)len : 0, 0);
    return rc;
}

int gzread(gzFile file, void *buf, unsigned len) {
    static int (*fn)(gzFile, void *, unsigned) = NULL;
    if (!fn) fn = real_sym("gzread");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(file, buf, len);
    g_in_hook = prev;
    record_call(SYM_GZREAD, 0, rc > 0 ? (uint64_t)rc : 0);
    return rc;
}

int gzwrite(gzFile file, const void *buf, unsigned len) {
    static int (*fn)(gzFile, const void *, unsigned) = NULL;
    if (!fn) fn = real_sym("gzwrite");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(file, buf, len);
    g_in_hook = prev;
    record_call(SYM_GZWRITE, (uint64_t)len, rc > 0 ? (uint64_t)rc : 0);
    return rc;
}

gzFile gzopen(const char *path, const char *mode) {
    static gzFile (*fn)(const char *, const char *) = NULL;
    if (!fn) fn = real_sym("gzopen");
    int prev = g_in_hook; g_in_hook = 1;
    gzFile rc = fn(path, mode);
    g_in_hook = prev;
    record_call(SYM_GZOPEN, 0, 0);
    return rc;
}

gzFile gzopen64(const char *path, const char *mode) {
    static gzFile (*fn)(const char *, const char *) = NULL;
    if (!fn) fn = real_sym("gzopen64");
    int prev = g_in_hook; g_in_hook = 1;
    gzFile rc = fn(path, mode);
    g_in_hook = prev;
    record_call(SYM_GZOPEN64, 0, 0);
    return rc;
}

int gzclose(gzFile file) {
    static int (*fn)(gzFile) = NULL;
    if (!fn) fn = real_sym("gzclose");
    int prev = g_in_hook; g_in_hook = 1;
    int rc = fn(file);
    g_in_hook = prev;
    record_call(SYM_GZCLOSE, 0, 0);
    return rc;
}
