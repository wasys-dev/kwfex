/* SPDX-License-Identifier: MIT
 * Live ABI 10 Linux MM COW + PROT_READ safety probe for zero-copy mem1 KAD1
 * (kad1_decode_asset_to_dib + kad1_zlib_uncompress_v1 via C2 #118 envelope).
 *
 * Subtest 1 (fork() COW):
 *   Parent allocates two 2-page (8192 B) MAP_PRIVATE|MAP_ANONYMOUS buffers
 *   filled with 0xA5, forks a child that executes:
 *     - KAD1_DECODE_DIB (op=4) of a real RFC 2083 64x32 RGBA8 PNG (8192 B)
 *     - KAD1_ZLIB_UNCOMPRESS (op=7) of a real zlib-compressed 8192 B payload
 *   Asserts: child exit 0, child buffers match expected bytes & CRC-32 bit-for-bit,
 *            ALL 8192 parent bytes in BOTH buffers remain untouched (0xA5).
 *
 * Subtest 2 (PROT_READ 0xA5):
 *   Allocates two 1-page (4096 B) PROT_READ buffers filled with 0xA5, forks a
 *   child for KAD1 PNG decode (64x16 = 4096 B) and a child for KAZ1 inflate
 *   (4096 B). Asserts: 0 of 4096 bytes mutated in BOTH AND rejected (SIGSEGV or rc != 0).
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include "c2_coarse_call.h"

#define PNG_W 64u
#define COW_H 32u
#define COW_BYTES (PNG_W * COW_H * 4u) /* 8192 B = 2 x 4 KiB pages */
#define RO_H 16u
#define RO_BYTES (PNG_W * RO_H * 4u)   /* 4096 B = 1 x 4 KiB page */

static void ro_sigsegv_handler(int sig) {
    (void)sig;
    _exit(42);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24u);
    p[1] = (uint8_t)(v >> 16u);
    p[2] = (uint8_t)(v >> 8u);
    p[3] = (uint8_t)(v & 0xffu);
}

static size_t append_png_chunk(uint8_t *out, size_t off, const char type[4],
                               const uint8_t *data, uint32_t len) {
    put_be32(out + off, len);
    memcpy(out + off + 4u, type, 4u);
    if (len > 0u) memcpy(out + off + 8u, data, len);
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, out + off + 4u, 4u + len);
    put_be32(out + off + 8u + len, (uint32_t)crc);
    return off + 12u + len;
}

static size_t build_test_png_rgba(uint32_t w, uint32_t h, uint8_t *out_png,
                                  uint32_t *out_expected_bgra) {
    const size_t raw_len = (size_t)h * (1u + (size_t)w * 4u);
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    if (!raw) return 0u;
    for (uint32_t y = 0u; y < h; ++y) {
        uint8_t *row = raw + (size_t)y * (1u + (size_t)w * 4u);
        row[0] = 0u; /* filter: None */
        for (uint32_t x = 0u; x < w; ++x) {
            uint8_t r = (uint8_t)((x * 4u + y) & 0xffu);
            uint8_t g = (uint8_t)((y * 7u + 13u) & 0xffu);
            uint8_t b = (uint8_t)((x * 3u ^ y * 5u) & 0xffu);
            uint8_t a = 0xffu;
            row[1u + x * 4u + 0u] = r;
            row[1u + x * 4u + 1u] = g;
            row[1u + x * 4u + 2u] = b;
            row[1u + x * 4u + 3u] = a;
            out_expected_bgra[y * w + x] =
                (uint32_t)b | ((uint32_t)g << 8u) | ((uint32_t)r << 16u) | ((uint32_t)a << 24u);
        }
    }
    uLongf zlen = compressBound((uLong)raw_len);
    uint8_t *zbuf = (uint8_t *)malloc(zlen);
    if (!zbuf || compress2(zbuf, &zlen, raw, (uLong)raw_len, Z_DEFAULT_COMPRESSION) != Z_OK) {
        free(raw);
        free(zbuf);
        return 0u;
    }
    static const uint8_t sig[8] = { 137, 80, 78, 71, 13, 10, 26, 10 };
    memcpy(out_png, sig, 8u);
    size_t off = 8u;
    uint8_t ihdr[13];
    put_be32(ihdr + 0u, w);
    put_be32(ihdr + 4u, h);
    ihdr[8] = 8u;  /* bit depth */
    ihdr[9] = 6u;  /* color type: RGBA */
    ihdr[10] = 0u; /* compression */
    ihdr[11] = 0u; /* filter */
    ihdr[12] = 0u; /* interlace */
    off = append_png_chunk(out_png, off, "IHDR", ihdr, 13u);
    off = append_png_chunk(out_png, off, "IDAT", zbuf, (uint32_t)zlen);
    off = append_png_chunk(out_png, off, "IEND", NULL, 0u);
    free(raw);
    free(zbuf);
    return off;
}

static int32_t submit_kad1_png(const uint8_t *png, uint32_t png_len,
                               uint32_t *dst_fb, uint32_t w, uint32_t h) {
    struct kad1_decode_req_v1 req;
    memset(&req, 0, sizeof(req));
    req.magic = KAD1_MAGIC;
    req.version = KAD1_VERSION;
    req.flags = KAD1_FLAG_OVERWRITE;
    req.dst_fmt = KAD1_FMT_BGRA;
    req.src_va = (uint64_t)(uintptr_t)png;
    req.src_len = png_len;
    req.dst_dib_va = (uint64_t)(uintptr_t)dst_fb;
    req.dst_width = w;
    req.dst_height = h;
    req.dst_stride = w * 4u;
    return kwfex_coarse_submit(
        KWFEX_COARSE_OP_KAD1_DECODE_DIB, (uint64_t)(uintptr_t)&req, 0u, 0u);
}

static int32_t submit_kaz1_inflate(const uint8_t *zsrc, uint32_t zlen,
                                   uint8_t *dst, uint32_t dst_cap,
                                   uint32_t *out_len, uint32_t *out_crc) {
    struct kad1_zlib_req_v1 req;
    memset(&req, 0, sizeof(req));
    req.magic = KAD1_ZLIB_MAGIC;
    req.version = KAD1_VERSION;
    req.src_va = (uint64_t)(uintptr_t)zsrc;
    req.src_len = zlen;
    req.dst_cap = dst_cap;
    req.dst_va = (uint64_t)(uintptr_t)dst;
    int32_t rc = kwfex_coarse_submit(
        KWFEX_COARSE_OP_KAD1_ZLIB_UNCOMPRESS, (uint64_t)(uintptr_t)&req, 0u, 0u);
    if (out_len) *out_len = req.out_len;
    if (out_crc) *out_crc = req.out_crc32;
    return rc;
}

static int run_ro_child(int is_kaz1, const uint8_t *src, uint32_t src_len,
                        uint8_t *ro_page, const char **out_mode, int *out_rejected) {
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = ro_sigsegv_handler;
        sigaction(SIGSEGV, &sa, NULL);
        int32_t rc = is_kaz1
            ? submit_kaz1_inflate(src, src_len, ro_page, RO_BYTES, NULL, NULL)
            : submit_kad1_png(src, src_len, (uint32_t *)ro_page, PNG_W, RO_H);
        _exit(rc != 0 ? 10 : 0);
    }
    int st = 0;
    if (waitpid(p, &st, 0) != p) return -1;
    *out_mode = "unexpected_ok";
    *out_rejected = 0;
    if (WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV) {
        *out_mode = "sigsegv";
        *out_rejected = 1;
    } else if (WIFEXITED(st) && WEXITSTATUS(st) == 42) {
        *out_mode = "caught_sigsegv";
        *out_rejected = 1;
    } else if (WIFEXITED(st) && WEXITSTATUS(st) == 10) {
        *out_mode = "rc_rejected";
        *out_rejected = 1;
    }
    return 0;
}

int main(void) {
    uint32_t expected_bgra[PNG_W * COW_H];
    uint32_t expected_ro_bgra[PNG_W * RO_H];
    uint8_t cow_png[16384];
    uint8_t ro_png[16384];
    size_t cow_png_len = build_test_png_rgba(PNG_W, COW_H, cow_png, expected_bgra);
    size_t ro_png_len = build_test_png_rgba(PNG_W, RO_H, ro_png, expected_ro_bgra);
    if (cow_png_len == 0u || ro_png_len == 0u) {
        fprintf(stderr, "failed to construct test PNG\n");
        return 2;
    }

    uint8_t raw_zdata[COW_BYTES];
    for (size_t i = 0u; i < COW_BYTES; ++i) raw_zdata[i] = (uint8_t)((i * 37u + 19u) & 0xffu);
    uint32_t expected_crc = (uint32_t)crc32(crc32(0L, Z_NULL, 0), raw_zdata, COW_BYTES);
    uLongf cow_zlen = compressBound(COW_BYTES);
    uint8_t cow_zbuf[16384];
    if (compress2(cow_zbuf, &cow_zlen, raw_zdata, COW_BYTES, Z_DEFAULT_COMPRESSION) != Z_OK) {
        return 2;
    }
    uLongf ro_zlen = compressBound(RO_BYTES);
    uint8_t ro_zbuf[16384];
    if (compress2(ro_zbuf, &ro_zlen, raw_zdata, RO_BYTES, Z_DEFAULT_COMPRESSION) != Z_OK) {
        return 2;
    }

    uint8_t *cow_fb = (uint8_t *)mmap(
        NULL, COW_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *cow_out = (uint8_t *)mmap(
        NULL, COW_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cow_fb == MAP_FAILED || cow_out == MAP_FAILED) {
        perror("mmap cow");
        return 3;
    }
    memset(cow_fb, 0xa5, COW_BYTES);
    memset(cow_out, 0xa5, COW_BYTES);

    int info_pipe[2];
    if (pipe(info_pipe) != 0) return 4;
    struct child_info { long minflt_delta; int32_t kad1_rc; int32_t kaz1_rc; };

    pid_t pid = fork();
    if (pid < 0) return 5;
    if (pid == 0) {
        close(info_pipe[0]);
        struct rusage r0, r1;
        getrusage(RUSAGE_SELF, &r0);
        struct child_info ci;
        ci.kad1_rc = submit_kad1_png(cow_png, (uint32_t)cow_png_len, (uint32_t *)cow_fb, PNG_W, COW_H);
        uint32_t out_len = 0u, out_crc = 0u;
        ci.kaz1_rc = submit_kaz1_inflate(cow_zbuf, (uint32_t)cow_zlen, cow_out, COW_BYTES, &out_len, &out_crc);
        getrusage(RUSAGE_SELF, &r1);
        ci.minflt_delta = r1.ru_minflt - r0.ru_minflt;
        if (write(info_pipe[1], &ci, sizeof(ci)) != (ssize_t)sizeof(ci)) _exit(22);
        close(info_pipe[1]);
        if (ci.kad1_rc != 0) _exit(20);
        if (memcmp(cow_fb, expected_bgra, COW_BYTES) != 0) _exit(21);
        if (ci.kaz1_rc != 0 || out_len != COW_BYTES || out_crc != expected_crc) _exit(23);
        if (memcmp(cow_out, raw_zdata, COW_BYTES) != 0) _exit(24);
        _exit(0);
    }

    close(info_pipe[1]);
    struct child_info ci = { -1, -99, -99 };
    if (read(info_pipe[0], &ci, sizeof(ci)) != (ssize_t)sizeof(ci)) ci.minflt_delta = -1;
    close(info_pipe[0]);

    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return 6;
    int cow_child_exit = WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);

    int parent_untouched = 1;
    for (size_t i = 0u; i < COW_BYTES; ++i) {
        if (cow_fb[i] != 0xa5u || cow_out[i] != 0xa5u) {
            parent_untouched = 0;
            break;
        }
    }

    /* Subtest 2: PROT_READ (0xA5) for both KAD1 PNG decode & KAZ1 inflate */
    uint8_t *ro1 = (uint8_t *)mmap(NULL, RO_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *ro2 = (uint8_t *)mmap(NULL, RO_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro1 == MAP_FAILED || ro2 == MAP_FAILED) return 7;
    memset(ro1, 0xa5, RO_BYTES);
    memset(ro2, 0xa5, RO_BYTES);
    if (mprotect(ro1, RO_BYTES, PROT_READ) != 0 || mprotect(ro2, RO_BYTES, PROT_READ) != 0) return 8;

    const char *kad1_ro_mode = "err", *kaz1_ro_mode = "err";
    int kad1_ro_rej = 0, kaz1_ro_rej = 0;
    if (run_ro_child(0, ro_png, (uint32_t)ro_png_len, ro1, &kad1_ro_mode, &kad1_ro_rej) != 0) return 9;
    if (run_ro_child(1, ro_zbuf, (uint32_t)ro_zlen, ro2, &kaz1_ro_mode, &kaz1_ro_rej) != 0) return 10;

    size_t kad1_mut = 0u, kaz1_mut = 0u;
    for (size_t i = 0u; i < RO_BYTES; ++i) {
        if (ro1[i] != 0xa5u) ++kad1_mut;
        if (ro2[i] != 0xa5u) ++kaz1_mut;
    }

    int ok = (cow_child_exit == 0) && parent_untouched &&
             kad1_ro_rej && kaz1_ro_rej && (kad1_mut == 0u) && (kaz1_mut == 0u);
    printf("KAD1_MEM1_COW_PROBE_RESULT {\"ok\":%s,\"kad1_rc\":%d,\"kaz1_rc\":%d,"
           "\"cow_child_exit\":%d,\"parent_untouched\":%s,\"minflt_delta\":%ld,"
           "\"kad1_ro_mode\":\"%s\",\"kaz1_ro_mode\":\"%s\","
           "\"kad1_ro_mutated_bytes\":%zu,\"kaz1_ro_mutated_bytes\":%zu,"
           "\"ro_mutated_bytes\":%zu}\n",
           ok ? "true" : "false",
           (int)ci.kad1_rc, (int)ci.kaz1_rc,
           cow_child_exit,
           parent_untouched ? "true" : "false",
           ci.minflt_delta,
           kad1_ro_mode, kaz1_ro_mode,
           kad1_mut, kaz1_mut,
           kad1_mut + kaz1_mut);
    fflush(stdout);

    munmap(ro1, RO_BYTES);
    munmap(ro2, RO_BYTES);
    munmap(cow_fb, COW_BYTES);
    munmap(cow_out, COW_BYTES);
    return ok ? 0 : 1;
}
