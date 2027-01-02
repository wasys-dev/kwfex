/* SPDX-License-Identifier: MIT
 * Live ABI 10 Linux end-to-end probe for KTX1/KTB1 (FreeType 2.13.3) via C2 #118:
 *   1. KTX1_LOAD_FONT (real TTF from guest path /mnt/app/probe_font.ttf or fallback)
 *   2. KTX1_RENDER_RUN grayscale (KTX1_FLAG_GRAY=0) cold + warm LRU hit check
 *   3. KTX1_RENDER_RUN ClearType LCD RGB (KTX1_FLAG_LCD_RGB=1)
 *   4. KTX1_RENDER_BATCH ("KTB1" op=8, 4 lines in 1 hypercall)
 *   5. fork() COW over 2-page MAP_PRIVATE FB -> child writes cleanly, parent untouched
 *   6. PROT_READ (0xA5) page safety -> rejected (SIGSEGV or rc != 0), 0 bytes mutated
 *   7. KTX1_DONE_FACE cleanup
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

#include "c2_coarse_call.h"

#define FB_W 256u
#define FB_H 128u
#define FB_BYTES (FB_W * FB_H * 4u)
#define COW_W 64u
#define COW_H 32u
#define COW_BYTES (COW_W * COW_H * 4u) /* 8192 B = 2 x 4 KiB pages */
#define SENTINEL_PX 0x10203040u

static void ro_sigsegv_handler(int sig) {
    (void)sig;
    _exit(42);
}

static uint32_t build_items(struct ktx1_glyph_item_v1 *items, const char *s, int x0, int y0, int adv) {
    uint32_t n = 0u;
    for (; s[n] && n < KTX1_MAX_ITEMS; ++n) {
        items[n].codepoint = (uint32_t)(unsigned char)s[n];
        items[n].pen_x = x0 + (int)n * adv;
        items[n].pen_y = y0;
        items[n].flags = 0u;
    }
    return n;
}

static uint8_t *load_font_file(const char *arg_path, uint32_t *out_len) {
    const char *cands[5];
    int nc = 0;
    if (arg_path && arg_path[0]) cands[nc++] = arg_path;
    cands[nc++] = "/mnt/app/probe_font.ttf";
    cands[nc++] = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf";
    cands[nc++] = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf";
    cands[nc++] = "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf";

    for (int i = 0; i < nc; ++i) {
        FILE *fp = fopen(cands[i], "rb");
        if (!fp) continue;
        if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); continue; }
        long sz = ftell(fp);
        if (sz <= 0 || (uint64_t)sz > (uint64_t)KTX1_MAX_FONT_SIZE) { fclose(fp); continue; }
        if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); continue; }
        uint8_t *buf = (uint8_t *)malloc((size_t)sz);
        if (!buf) { fclose(fp); return NULL; }
        size_t got = fread(buf, 1, (size_t)sz, fp);
        fclose(fp);
        if (got == (size_t)sz) {
            *out_len = (uint32_t)sz;
            return buf;
        }
        free(buf);
    }
    return NULL;
}

static void init_run(struct ktx1_text_run_req_v1 *r, uint64_t face,
                     struct ktx1_glyph_item_v1 *items, uint32_t nitems,
                     uint32_t *fb, uint32_t w, uint32_t h, uint32_t flags, uint32_t fg) {
    memset(r, 0, sizeof(*r));
    r->magic = KTX1_MAGIC;
    r->version = KTX1_VERSION;
    r->item_count = nitems;
    r->pixel_size = 14u;
    r->face_handle = face;
    r->items_va = (uint64_t)(uintptr_t)items;
    r->fg_argb = fg;
    r->dst_fmt = KTX1_FMT_BGRA;
    r->clip_x0 = 0;
    r->clip_y0 = 0;
    r->clip_x1 = (int32_t)w;
    r->clip_y1 = (int32_t)h;
    r->dst_dib_va = (uint64_t)(uintptr_t)fb;
    r->dst_width = w;
    r->dst_height = h;
    r->dst_stride = w * 4u;
    r->flags = flags;
}

int main(int argc, char **argv) {
    uint32_t font_len = 0u;
    uint8_t *font_buf = load_font_file(argc > 1 ? argv[1] : NULL, &font_len);
    if (!font_buf) {
        fprintf(stderr, "ktx1_live_probe: no readable TTF font found\n");
        return 2;
    }

    uint64_t face = 0u;
    int32_t rc = kwfex_coarse_submit(
        KWFEX_COARSE_OP_KTX1_LOAD_FONT,
        (uint64_t)(uintptr_t)font_buf,
        (uint64_t)(uintptr_t)&face,
        font_len);
    if (rc != 0 || face == 0u) {
        fprintf(stderr, "ktx1_live_probe: LOAD_FONT failed rc=%d face=%llu\n",
                (int)rc, (unsigned long long)face);
        free(font_buf);
        return 3;
    }

    uint32_t *fb = (uint32_t *)calloc(FB_BYTES / 4u, 4u);
    if (!fb) return 4;

    /* 1. Grayscale run (cold + warm LRU hit); KTX1 counts only inked (non-space) glyphs */
    struct ktx1_glyph_item_v1 items[64];
    uint32_t n = build_items(items, "ABI10 KTX1 OK!", 4, 20, 9);
    uint32_t inked = 0u;
    for (uint32_t i = 0u; i < n; ++i) {
        if (items[i].codepoint != (uint32_t)' ') ++inked;
    }
    struct ktx1_text_run_req_v1 req_g;
    init_run(&req_g, face, items, n, fb, FB_W, FB_H, KTX1_FLAG_GRAY, 0xffeef4ffu);
    rc = kwfex_coarse_submit(KWFEX_COARSE_OP_KTX1_RENDER_RUN, (uint64_t)(uintptr_t)&req_g, 0u, 0u);
    if (rc != 0 || req_g.out_glyphs_drawn != inked || req_g.out_pixels_hit == 0u) {
        fprintf(stderr, "ktx1_live_probe: GRAY cold failed rc=%d drawn=%u/%u px=%u\n",
                (int)rc, (unsigned)req_g.out_glyphs_drawn, (unsigned)inked, (unsigned)req_g.out_pixels_hit);
        return 5;
    }
    struct ktx1_text_run_req_v1 req_gw;
    init_run(&req_gw, face, items, n, fb, FB_W, FB_H, KTX1_FLAG_GRAY, 0xffeef4ffu);
    rc = kwfex_coarse_submit(KWFEX_COARSE_OP_KTX1_RENDER_RUN, (uint64_t)(uintptr_t)&req_gw, 0u, 0u);
    if (rc != 0 || req_gw.out_cache_hits < inked || req_gw.out_cache_misses != 0u) {
        fprintf(stderr, "ktx1_live_probe: GRAY warm failed rc=%d hits=%u/%u misses=%u\n",
                (int)rc, (unsigned)req_gw.out_cache_hits, (unsigned)inked, (unsigned)req_gw.out_cache_misses);
        return 6;
    }

    /* 2. ClearType LCD RGB run */
    struct ktx1_text_run_req_v1 req_lcd;
    init_run(&req_lcd, face, items, n, fb, FB_W, FB_H, KTX1_FLAG_LCD_RGB, 0xffffd880u);
    rc = kwfex_coarse_submit(KWFEX_COARSE_OP_KTX1_RENDER_RUN, (uint64_t)(uintptr_t)&req_lcd, 0u, 0u);
    if (rc != 0 || req_lcd.out_glyphs_drawn != inked || req_lcd.out_pixels_hit == 0u) {
        fprintf(stderr, "ktx1_live_probe: LCD failed rc=%d drawn=%u/%u px=%u\n",
                (int)rc, (unsigned)req_lcd.out_glyphs_drawn, (unsigned)inked, (unsigned)req_lcd.out_pixels_hit);
        return 7;
    }

    /* 3. KTB1 multi-line batch (4 runs in 1 hypercall) */
    struct ktx1_glyph_item_v1 bitems[4][32];
    struct ktx1_text_run_req_v1 runs[4];
    static const char *lines[4] = { "LINE0 GRAY", "LINE1 LCD", "LINE2 KTB1", "LINE3 OK!" };
    for (int i = 0; i < 4; ++i) {
        uint32_t ln = build_items(bitems[i], lines[i], 4, 48 + i * 18, 9);
        uint32_t fl = (i & 1) ? KTX1_FLAG_LCD_RGB : KTX1_FLAG_GRAY;
        init_run(&runs[i], face, bitems[i], ln, fb, FB_W, FB_H, fl, 0xffffffffu);
    }
    struct ktx1_runs_batch_req_v1 breq;
    memset(&breq, 0, sizeof(breq));
    breq.magic = KTX1_BATCH_MAGIC;
    breq.version = KTX1_VERSION;
    breq.count = 4u;
    breq.runs_va = (uint64_t)(uintptr_t)runs;
    rc = kwfex_coarse_submit(KWFEX_COARSE_OP_KTX1_RENDER_BATCH, (uint64_t)(uintptr_t)&breq, 0u, 0u);
    if (rc != 0 || breq.out_runs_drawn != 4u || breq.out_glyphs_total == 0u) {
        fprintf(stderr, "ktx1_live_probe: KTB1 batch failed rc=%d runs=%u glyphs=%u\n",
                (int)rc, (unsigned)breq.out_runs_drawn, (unsigned)breq.out_glyphs_total);
        return 8;
    }

    /* 4. fork() COW over 2-page MAP_PRIVATE FB */
    uint32_t *cow_fb = (uint32_t *)mmap(
        NULL, COW_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cow_fb == MAP_FAILED) return 9;
    for (size_t i = 0; i < COW_BYTES / 4u; ++i) cow_fb[i] = SENTINEL_PX;

    int pipefd[2];
    if (pipe(pipefd) != 0) return 10;
    pid_t pid = fork();
    if (pid < 0) return 11;
    if (pid == 0) {
        close(pipefd[0]);
        struct ktx1_glyph_item_v1 citems[16];
        uint32_t cn = build_items(citems, "COW!", 2, 20, 12);
        struct ktx1_text_run_req_v1 creq;
        init_run(&creq, face, citems, cn, cow_fb, COW_W, COW_H, KTX1_FLAG_GRAY, 0xffffffffu);
        struct rusage r0, r1;
        getrusage(RUSAGE_SELF, &r0);
        int32_t crc = kwfex_coarse_submit(KWFEX_COARSE_OP_KTX1_RENDER_RUN, (uint64_t)(uintptr_t)&creq, 0u, 0u);
        getrusage(RUSAGE_SELF, &r1);
        long delta = r1.ru_minflt - r0.ru_minflt;
        if (write(pipefd[1], &delta, sizeof(delta)) != (ssize_t)sizeof(delta)) _exit(22);
        close(pipefd[1]);
        if (crc != 0 || creq.out_pixels_hit == 0u) _exit(20);
        int changed = 0;
        for (size_t i = 0; i < COW_BYTES / 4u; ++i) {
            if (cow_fb[i] != SENTINEL_PX) { changed = 1; break; }
        }
        _exit(changed ? 0 : 21);
    }
    close(pipefd[1]);
    long minflt_delta = -1;
    if (read(pipefd[0], &minflt_delta, sizeof(minflt_delta)) != (ssize_t)sizeof(minflt_delta)) {
        minflt_delta = -1;
    }
    close(pipefd[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return 12;
    int cow_child_exit = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
    int parent_untouched = 1;
    for (size_t i = 0; i < COW_BYTES / 4u; ++i) {
        if (cow_fb[i] != SENTINEL_PX) { parent_untouched = 0; break; }
    }

    /* 5. PROT_READ (0xA5) page safety */
    uint8_t *ro_page = (uint8_t *)mmap(
        NULL, 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro_page == MAP_FAILED) return 13;
    memset(ro_page, 0xa5, 4096u);
    if (mprotect(ro_page, 4096u, PROT_READ) != 0) return 14;
    pid_t rpid = fork();
    if (rpid < 0) return 15;
    if (rpid == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = ro_sigsegv_handler;
        sigaction(SIGSEGV, &sa, NULL);
        struct ktx1_glyph_item_v1 ritems[8];
        uint32_t rn = build_items(ritems, "RO", 2, 12, 10);
        struct ktx1_text_run_req_v1 rreq;
        init_run(&rreq, face, ritems, rn, (uint32_t *)ro_page, 64u, 16u, KTX1_FLAG_GRAY, 0xffffffffu);
        int32_t rrc = kwfex_coarse_submit(KWFEX_COARSE_OP_KTX1_RENDER_RUN, (uint64_t)(uintptr_t)&rreq, 0u, 0u);
        _exit(rrc != 0 ? 10 : 0);
    }
    int rstatus = 0;
    if (waitpid(rpid, &rstatus, 0) != rpid) return 16;
    const char *ro_mode = "unexpected_ok";
    int ro_rejected = 0;
    if (WIFSIGNALED(rstatus) && WTERMSIG(rstatus) == SIGSEGV) {
        ro_mode = "sigsegv";
        ro_rejected = 1;
    } else if (WIFEXITED(rstatus) && WEXITSTATUS(rstatus) == 42) {
        ro_mode = "caught_sigsegv";
        ro_rejected = 1;
    } else if (WIFEXITED(rstatus) && WEXITSTATUS(rstatus) == 10) {
        ro_mode = "rc_rejected";
        ro_rejected = 1;
    }
    size_t ro_mutated = 0;
    for (size_t i = 0; i < 4096u; ++i) {
        if (ro_page[i] != 0xa5u) ++ro_mutated;
    }

    (void)kwfex_coarse_submit(KWFEX_COARSE_OP_KTX1_DONE_FACE, 0u, face, 0u);

    int ok = (cow_child_exit == 0) && parent_untouched && ro_rejected && (ro_mutated == 0);
    printf("KTX1_LIVE_PROBE_RESULT {\"ok\":%s,\"font_bytes\":%u,"
           "\"gray_glyphs\":%u,\"gray_px\":%u,\"gray_warm_hits\":%u,"
           "\"lcd_glyphs\":%u,\"lcd_px\":%u,"
           "\"ktb1_runs\":%u,\"ktb1_glyphs\":%u,\"ktb1_hits\":%u,"
           "\"cow_child_exit\":%d,\"parent_untouched\":%s,\"minflt_delta\":%ld,"
           "\"ro_mode\":\"%s\",\"ro_rejected\":%s,\"ro_mutated_bytes\":%zu}\n",
           ok ? "true" : "false", (unsigned)font_len,
           (unsigned)req_g.out_glyphs_drawn, (unsigned)req_g.out_pixels_hit, (unsigned)req_gw.out_cache_hits,
           (unsigned)req_lcd.out_glyphs_drawn, (unsigned)req_lcd.out_pixels_hit,
           (unsigned)breq.out_runs_drawn, (unsigned)breq.out_glyphs_total, (unsigned)breq.out_cache_hits,
           cow_child_exit, parent_untouched ? "true" : "false", minflt_delta,
           ro_mode, ro_rejected ? "true" : "false", ro_mutated);
    fflush(stdout);

    munmap(ro_page, 4096u);
    munmap(cow_fb, COW_BYTES);
    free(fb);
    free(font_buf);
    return ok ? 0 : 1;
}
