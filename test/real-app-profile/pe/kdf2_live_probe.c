/* SPDX-License-Identifier: MIT
 *
 * Live ABI 10 Linux guest probe for the unified 6/6 Wine 11.0 `dib_driver`
 * zero-copy multi-memory `mem1` component (`KDF2`, CPUID leaf 0x4b575843).
 *
 * Canonical 15-command KDF2 batch extends PR #128 `dibdrv_kdf2_live_probe.c`
 * (`hdr=64 B`, `cmd=128 B`, `res=32 B`, zero raw pointers in private memory,
 * pure MIT, zero Wine GPL/LGPL source):
 *   1..8: PatBlt (PATCOPY/PATINVERT), Rectangle, Ellipse, RoundRect, LineTo,
 *         AlphaBlend, BitBlt (SELF_COPY)
 *   9..10: GLYPH_ALPHA8 (19), GLYPH_LCD (20)
 *   11..15: NON32_BATCH (21) across 24/16/15/8/1bpp into dedicated non32_dst
 *
 * Subtests on real Linux ABI 10:
 *   - fork() COW isolation: child executes KDF2 batch on MAP_PRIVATE DIB;
 *     parent's DIB stays 100% byte-identical (`parent_untouched == true`).
 *   - PROT_READ zero-mutation: child executes KDF2 batch on PROT_READ 0xA5
 *     pages; verifies rejected (`rc != 0` or `SIGSEGV`) & `ro_mutated_bytes == 0`.
 *   - Zero unexpected win32u traps (`trap_hits == 0`).
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#define KWFEX_ABI10_CPUID_COARSE_LEAF 0x4b575843u /* "KWXC" LE */
#define KWFEX_COARSE_OP_KDF2_BATCH    15u

#define KWFEX_KDF2_MAGIC              0x4b444632u /* "KDF2" LE */
#define KWFEX_KDF2_VERSION            1u

#define KWFEX_KDF2_OP_PATBLT          1u
#define KWFEX_KDF2_OP_ALPHABLEND      2u
#define KWFEX_KDF2_OP_BITBLT          4u
#define KWFEX_KDF2_OP_RECTANGLE       5u
#define KWFEX_KDF2_OP_LINETO          6u
#define KWFEX_KDF2_OP_ELLIPSE         8u
#define KWFEX_KDF2_OP_ROUNDRECT       9u
#define KWFEX_KDF2_OP_GLYPH_ALPHA8    19u
#define KWFEX_KDF2_OP_GLYPH_LCD       20u
#define KWFEX_KDF2_OP_NON32_BATCH     21u
#define KWFEX_KDF2_FLAG_SELF_COPY     1u

#define PROBE_W                       64
#define PROBE_H                       64
#define PROBE_STRIDE                  (PROBE_W * 4)
#define PROBE_BYTES                   (PROBE_STRIDE * PROBE_H)
#define PROBE_CMDS                    15u
#define GLYPH_W                       16u
#define GLYPH_H                       16u
#define GLYPH_ALPHA_BYTES             (GLYPH_W * GLYPH_H)
#define GLYPH_LCD_BYTES               (GLYPH_W * GLYPH_H * 4u)

struct __attribute__((packed)) kwfex_kdf2_env_v1 {
    uint32_t op;
    uint32_t flags;
    uint64_t req_va;
    uint64_t aux_va;
    uint32_t aux_len;
    int32_t  status_out;
};

struct kwfex_kdf2_batch_hdr_v1 {
    uint32_t magic;
    uint32_t version;
    uint32_t cmd_count;
    uint32_t flags;
    uint64_t dst_va;
    uint64_t src_va;
    int32_t  dst_w;
    int32_t  dst_h;
    int32_t  dst_stride;
    int32_t  src_w;
    int32_t  src_h;
    int32_t  src_stride;
    uint64_t rect_scratch_va;
};

struct kwfex_kdf2_cmd_v1 {
    uint32_t op;
    uint32_t flags;
    uint64_t dst_va;
    uint64_t src_va;
    int32_t  l, t, r, b;
    int32_t  sx, sy, sw, sh;
    uint32_t rop;
    uint32_t pen_colorref;
    uint32_t brush_colorref;
    uint32_t brush_style;
    uint32_t brush_hatch;
    uint32_t aux0;
    uint32_t aux1;
    uint8_t  const_alpha;
    uint8_t  alpha_fmt;
    uint16_t pen_width;
    uint64_t aux_va;
    uint32_t aux_bytes;
    int32_t  dst_w, dst_h, dst_stride;
    int32_t  src_w, src_h, src_stride;
    uint32_t reserved;
};

struct kwfex_kdf2_result_v1 {
    int32_t  status;
    uint32_t cmds_completed;
    uint32_t in_module_kpf1_calls;
    uint32_t mem0_pixel_ops;
    uint32_t trap_hits;
    uint32_t fault_cmd_index;
    uint64_t reserved;
};

_Static_assert(sizeof(struct kwfex_kdf2_env_v1) == 32u, "env == 32");
_Static_assert(sizeof(struct kwfex_kdf2_batch_hdr_v1) == 64u, "hdr == 64");
_Static_assert(sizeof(struct kwfex_kdf2_cmd_v1) == 128u, "cmd == 128");
_Static_assert(sizeof(struct kwfex_kdf2_result_v1) == 32u, "res == 32");

static void ro_sigsegv_handler(int sig) {
    (void)sig;
    _exit(42);
}

static uint64_t fnv1a_64(const uint8_t *buf, size_t len) {
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)buf[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static int32_t kwfex_kdf2_call(const void *pkg_va, struct kwfex_kdf2_result_v1 *res_out, uint32_t cmd_count) {
    struct kwfex_kdf2_env_v1 env;
    memset(&env, 0, sizeof(env));
    env.op = KWFEX_COARSE_OP_KDF2_BATCH;
    env.req_va = (uint64_t)(uintptr_t)pkg_va;
    env.aux_va = (uint64_t)(uintptr_t)res_out;
    env.aux_len = cmd_count;
    env.status_out = -99;
    uint32_t eax = KWFEX_ABI10_CPUID_COARSE_LEAF;
    uint32_t ebx = 0u, ecx = 0u, edx = 0u;
    uint64_t rsi = (uint64_t)(uintptr_t)&env;
    __asm__ volatile("cpuid"
                     : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "S"(rsi)
                     : "memory");
    return env.status_out;
}

static void init_surfaces(uint32_t *dst, uint32_t *src) {
    for (int y = 0; y < PROBE_H; ++y) {
        for (int x = 0; x < PROBE_W; ++x) {
            size_t idx = (size_t)y * PROBE_W + (size_t)x;
            uint32_t dr = (uint32_t)((x * 3 + y) & 0xff);
            uint32_t dg = (uint32_t)((y * 3 + x) & 0xff);
            uint32_t db = (uint32_t)(((x ^ y) * 5) & 0xff);
            dst[idx] = 0xff000000u | (dr << 16) | (dg << 8) | db;

            uint32_t sr = (uint32_t)((x * 4) & 0xff);
            uint32_t sg = (uint32_t)((y * 4) & 0xff);
            uint32_t sb = (uint32_t)(((x + y) * 2) & 0xff);
            uint32_t sa = (uint32_t)(64 + ((x * 3 + y * 5) % 192));
            src[idx] = (sa << 24) | (sr << 16) | (sg << 8) | sb;
        }
    }
}

static void fill_canonical_batch(
    struct kwfex_kdf2_batch_hdr_v1 *hdr,
    struct kwfex_kdf2_cmd_v1 *cmds,
    uint64_t dst_va, uint64_t src_va, uint64_t scratch_va,
    uint64_t glyph_a_va, uint64_t glyph_lcd_va,
    uint64_t non32_dst_va) {
    memset(hdr, 0, sizeof(*hdr));
    memset(cmds, 0, PROBE_CMDS * sizeof(*cmds));
    hdr->magic = KWFEX_KDF2_MAGIC;
    hdr->version = KWFEX_KDF2_VERSION;
    hdr->cmd_count = PROBE_CMDS;
    hdr->dst_va = dst_va;
    hdr->src_va = src_va;
    hdr->dst_w = PROBE_W;
    hdr->dst_h = PROBE_H;
    hdr->dst_stride = PROBE_STRIDE;
    hdr->src_w = PROBE_W;
    hdr->src_h = PROBE_H;
    hdr->src_stride = PROBE_STRIDE;
    hdr->rect_scratch_va = scratch_va;

    cmds[0].op = KWFEX_KDF2_OP_PATBLT;
    cmds[0].l = 0; cmds[0].t = 0; cmds[0].r = 64; cmds[0].b = 64;
    cmds[0].rop = 0x00f00021u;
    cmds[0].brush_colorref = 0x00201008u;

    cmds[1].op = KWFEX_KDF2_OP_PATBLT;
    cmds[1].l = 4; cmds[1].t = 4; cmds[1].r = 28; cmds[1].b = 28;
    cmds[1].rop = 0x005a0049u;
    cmds[1].brush_colorref = 0x0055aa33u;

    cmds[2].op = KWFEX_KDF2_OP_RECTANGLE;
    cmds[2].l = 6; cmds[2].t = 6; cmds[2].r = 58; cmds[2].b = 58;
    cmds[2].pen_colorref = 0x00eecc44u;
    cmds[2].brush_colorref = 0x00334455u;

    cmds[3].op = KWFEX_KDF2_OP_ELLIPSE;
    cmds[3].l = 12; cmds[3].t = 12; cmds[3].r = 52; cmds[3].b = 52;
    cmds[3].pen_colorref = 0x00ffffffu;
    cmds[3].brush_colorref = 0x00992244u;

    cmds[4].op = KWFEX_KDF2_OP_ROUNDRECT;
    cmds[4].l = 16; cmds[4].t = 16; cmds[4].r = 48; cmds[4].b = 48;
    cmds[4].aux0 = 12u; cmds[4].aux1 = 12u;
    cmds[4].pen_colorref = 0x0000ffccu;
    cmds[4].brush_colorref = 0x00334477u;

    cmds[5].op = KWFEX_KDF2_OP_LINETO;
    cmds[5].l = 4; cmds[5].t = 4; cmds[5].r = 59; cmds[5].b = 59;
    cmds[5].pen_colorref = 0x0000ff88u;

    cmds[6].op = KWFEX_KDF2_OP_ALPHABLEND;
    cmds[6].l = 10; cmds[6].t = 18; cmds[6].r = 42; cmds[6].b = 50;
    cmds[6].sx = 8; cmds[6].sy = 8;
    cmds[6].const_alpha = 180u; cmds[6].alpha_fmt = 1u;

    cmds[7].op = KWFEX_KDF2_OP_BITBLT;
    cmds[7].flags = KWFEX_KDF2_FLAG_SELF_COPY;
    cmds[7].l = 4; cmds[7].t = 40; cmds[7].r = 28; cmds[7].b = 58;
    cmds[7].sx = 16; cmds[7].sy = 16;
    cmds[7].rop = 0x00cc0020u;

    cmds[8].op = KWFEX_KDF2_OP_GLYPH_ALPHA8;
    cmds[8].l = 16; cmds[8].t = 16;
    cmds[8].aux0 = GLYPH_W; cmds[8].aux1 = GLYPH_H;
    cmds[8].aux_va = glyph_a_va;
    cmds[8].aux_bytes = GLYPH_ALPHA_BYTES;
    cmds[8].pen_colorref = 0x00ffeeaau;

    cmds[9].op = KWFEX_KDF2_OP_GLYPH_LCD;
    cmds[9].l = 20; cmds[9].t = 20;
    cmds[9].aux0 = GLYPH_W; cmds[9].aux1 = GLYPH_H;
    cmds[9].aux_va = glyph_lcd_va;
    cmds[9].aux_bytes = GLYPH_LCD_BYTES;
    cmds[9].pen_colorref = 0x00ffdd66u;

    static const uint32_t k_non32_bpps[5] = { 24u, 16u, 15u, 8u, 1u };
    for (uint32_t i = 0u; i < 5u; ++i) {
        cmds[10u + i].op = KWFEX_KDF2_OP_NON32_BATCH;
        cmds[10u + i].dst_va = non32_dst_va;
        cmds[10u + i].aux0 = k_non32_bpps[i];
    }
}

struct child_info {
    int32_t  rc;
    struct kwfex_kdf2_result_v1 res;
    uint64_t dst_fnv;
    uint64_t non32_fnv;
    long     minflt_delta;
};

int main(void) {
    uint32_t *dst = (uint32_t *)mmap(NULL, PROBE_BYTES, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *non32_dst = (uint32_t *)mmap(NULL, PROBE_BYTES, PROT_READ | PROT_WRITE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *src = (uint32_t *)mmap(NULL, PROBE_BYTES, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *scratch = (uint8_t *)mmap(NULL, 4096u, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *glyph_page = (uint8_t *)mmap(NULL, 4096u, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *ro_page = (uint8_t *)mmap(NULL, PROBE_BYTES, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dst == MAP_FAILED || non32_dst == MAP_FAILED || src == MAP_FAILED ||
        scratch == MAP_FAILED || glyph_page == MAP_FAILED || ro_page == MAP_FAILED) {
        return 2;
    }
    memset(non32_dst, 0x3cu, PROBE_BYTES);
    memset(scratch, 0, 4096u);
    memset(glyph_page, 0, 4096u);
    uint8_t *glyph_a = glyph_page;
    uint32_t *glyph_lcd = (uint32_t *)(glyph_page + 512u);
    for (uint32_t y = 0; y < GLYPH_H; ++y) {
        for (uint32_t x = 0; x < GLYPH_W; ++x) {
            glyph_a[y * GLYPH_W + x] = (uint8_t)((x + y) & 15u ? ((x + y) % 17u) : 16u);
            uint32_t r = (x * 23u) & 0xffu;
            uint32_t g = (y * 23u) & 0xffu;
            uint32_t b = ((x + y) * 12u) & 0xffu;
            glyph_lcd[y * GLYPH_W + x] = (x == 0u && y == 0u) ? 0u : (x == GLYPH_W - 1u ? 0x00ffffffu : ((r << 16) | (g << 8) | b));
        }
    }
    init_surfaces(dst, src);
    memset(ro_page, 0xa5, PROBE_BYTES);
    if (mprotect(ro_page, PROBE_BYTES, PROT_READ) != 0) return 3;

    uint64_t init_dst_fnv = fnv1a_64((const uint8_t *)dst, PROBE_BYTES);
    uint64_t init_non32_fnv = fnv1a_64((const uint8_t *)non32_dst, PROBE_BYTES);

    struct {
        struct kwfex_kdf2_batch_hdr_v1 hdr;
        struct kwfex_kdf2_cmd_v1 cmds[PROBE_CMDS];
    } pkg;
    fill_canonical_batch(&pkg.hdr, pkg.cmds,
                         (uint64_t)(uintptr_t)dst,
                         (uint64_t)(uintptr_t)src,
                         (uint64_t)(uintptr_t)scratch,
                         (uint64_t)(uintptr_t)glyph_a,
                         (uint64_t)(uintptr_t)glyph_lcd,
                         (uint64_t)(uintptr_t)non32_dst);

    /* 1. fork() COW isolation test */
    int pfd[2];
    if (pipe(pfd) != 0) return 4;
    pid_t pid = fork();
    if (pid < 0) return 5;
    if (pid == 0) {
        close(pfd[0]);
        struct kwfex_kdf2_result_v1 res;
        memset(&res, 0, sizeof(res));
        struct rusage r0, r1;
        getrusage(RUSAGE_SELF, &r0);
        int32_t rc = kwfex_kdf2_call(&pkg, &res, PROBE_CMDS);
        getrusage(RUSAGE_SELF, &r1);
        struct child_info ci;
        ci.rc = rc;
        ci.res = res;
        ci.dst_fnv = fnv1a_64((const uint8_t *)dst, PROBE_BYTES);
        ci.non32_fnv = fnv1a_64((const uint8_t *)non32_dst, PROBE_BYTES);
        ci.minflt_delta = r1.ru_minflt - r0.ru_minflt;
        if (write(pfd[1], &ci, sizeof(ci)) != (ssize_t)sizeof(ci)) _exit(22);
        close(pfd[1]);
        if (rc != 0 || res.status != 0) _exit(20);
        if (res.cmds_completed != PROBE_CMDS || res.trap_hits != 0u) _exit(21);
        _exit(0);
    }
    close(pfd[1]);
    struct child_info ci;
    memset(&ci, 0, sizeof(ci));
    ci.rc = -99;
    if (read(pfd[0], &ci, sizeof(ci)) != (ssize_t)sizeof(ci)) ci.minflt_delta = -1;
    close(pfd[0]);
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return 6;
    int cow_child_exit = WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
    int parent_untouched = (fnv1a_64((const uint8_t *)dst, PROBE_BYTES) == init_dst_fnv) &&
                           (fnv1a_64((const uint8_t *)non32_dst, PROBE_BYTES) == init_non32_fnv);

    /* 2. PROT_READ zero-mutation test */
    fill_canonical_batch(&pkg.hdr, pkg.cmds,
                         (uint64_t)(uintptr_t)ro_page,
                         (uint64_t)(uintptr_t)src,
                         (uint64_t)(uintptr_t)scratch,
                         (uint64_t)(uintptr_t)glyph_a,
                         (uint64_t)(uintptr_t)glyph_lcd,
                         (uint64_t)(uintptr_t)ro_page);
    pid_t rpid = fork();
    if (rpid < 0) return 7;
    if (rpid == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = ro_sigsegv_handler;
        sigaction(SIGSEGV, &sa, NULL);
        struct kwfex_kdf2_result_v1 rres;
        memset(&rres, 0, sizeof(rres));
        int32_t rrc = kwfex_kdf2_call(&pkg, &rres, PROBE_CMDS);
        _exit(rrc != 0 ? 10 : 0);
    }
    int rst = 0;
    if (waitpid(rpid, &rst, 0) != rpid) return 8;
    const char *ro_mode = "unexpected_ok";
    int ro_rejected = 0;
    if (WIFSIGNALED(rst) && WTERMSIG(rst) == SIGSEGV) { ro_mode = "sigsegv"; ro_rejected = 1; }
    else if (WIFEXITED(rst) && WEXITSTATUS(rst) == 42) { ro_mode = "caught_sigsegv"; ro_rejected = 1; }
    else if (WIFEXITED(rst) && WEXITSTATUS(rst) == 10) { ro_mode = "rc_rejected"; ro_rejected = 1; }

    size_t ro_mut = 0u;
    for (size_t i = 0u; i < PROBE_BYTES; ++i) {
        if (ro_page[i] != 0xa5u) ro_mut++;
    }

    int dst_changed = (ci.dst_fnv != init_dst_fnv);
    int non32_changed = (ci.non32_fnv != init_non32_fnv);
    int ok = (cow_child_exit == 0) && parent_untouched && dst_changed && non32_changed &&
             (ci.res.cmds_completed == PROBE_CMDS) && (ci.res.trap_hits == 0u) &&
             ro_rejected && (ro_mut == 0u);

    printf("KDF2_LIVE_PROBE_RESULT {\"ok\":%s,\"kdf2_rc\":%d,\"cmds_completed\":%u,"
           "\"in_module_kpf1_calls\":%u,\"mem0_pixel_ops\":%u,\"trap_hits\":%u,"
           "\"dst_changed\":%s,\"dst_fnv\":\"%016llx\","
           "\"non32_changed\":%s,\"non32_fnv\":\"%016llx\",\"cow_child_exit\":%d,"
           "\"parent_untouched\":%s,\"minflt_delta\":%ld,\"ro_mode\":\"%s\","
           "\"ro_mutated_bytes\":%zu}\n",
           ok ? "true" : "false",
           (int)ci.rc,
           ci.res.cmds_completed,
           ci.res.in_module_kpf1_calls,
           ci.res.mem0_pixel_ops,
           ci.res.trap_hits,
           dst_changed ? "true" : "false",
           (unsigned long long)ci.dst_fnv,
           non32_changed ? "true" : "false",
           (unsigned long long)ci.non32_fnv,
           cow_child_exit,
           parent_untouched ? "true" : "false",
           ci.minflt_delta,
           ro_mode,
           ro_mut);
    fflush(stdout);

    munmap(ro_page, PROBE_BYTES);
    munmap(glyph_page, 4096u);
    munmap(scratch, 4096u);
    munmap(src, PROBE_BYTES);
    munmap(non32_dst, PROBE_BYTES);
    munmap(dst, PROBE_BYTES);
    return ok ? 0 : 1;
}
