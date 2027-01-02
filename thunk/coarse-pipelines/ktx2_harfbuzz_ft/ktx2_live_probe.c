/* SPDX-License-Identifier: MIT
 *
 * Stage B Live ABI 10 Linux Guest Probe for KTX2-MEM1
 * (FreeType 2.13.3 + HarfBuzz 10.1.0, CPUID leaf 0x4b575843 "KWXC").
 *
 * Matches PR #124's exact KWXC ABI 10 envelope (`kwfex_abi10_coarse_env_v1`,
 * 32 bytes) with non-colliding KTX2 op selectors:
 *   9  = KTX2_LOAD_FONT       (req_va = font_va, aux_va = out_handle_va, aux_len = font_size)
 *   10 = KTX2_SHAPE_PARAGRAPH (req_va = ktx2_paragraph_req_t*)
 *   11 = KTX2_DONE_FACE       (aux_va = face_handle)
 *   12 = KTX2_EXPORT_LAYOUT   (aux_va = out_layout_va)
 *
 * Subtests executed on real Linux ABI 10 (via fork() + mmap() + mprotect()):
 *   1. LP64 Transparent Shared-Object Layout Proof (0 consumer struct patching).
 *   2. HarfBuzz OpenType shaping (ligatures + kerning) & FreeType rasterization.
 *   3. fork() COW isolation: child renders paragraph into shared MAP_PRIVATE DIB
 *      and writes shaped glyphs/descs; parent's 0xA5 pages remain 100% untouched.
 *   4. PROT_READ zero-mutation: child attempts paragraph blit onto PROT_READ 0xA5
 *      page; verifies rejected (rc == -5 / -2 / SIGSEGV) AND 0 bytes mutated.
 *   5. Zero private-memory pointer leaks (every glyph_desc.reserved_zero == 0).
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

#include "ktx2_contract_v1.h"

#define KWFEX_ABI10_CPUID_COARSE_LEAF 0x4b575843u /* "KWXC" LE */

enum kwfex_ktx2_coarse_op {
  KWFEX_COARSE_OP_KTX2_LOAD_FONT       = 9u,
  KWFEX_COARSE_OP_KTX2_SHAPE_PARAGRAPH = 10u,
  KWFEX_COARSE_OP_KTX2_DONE_FACE       = 11u,
  KWFEX_COARSE_OP_KTX2_EXPORT_LAYOUT   = 12u,
};

struct __attribute__((packed)) kwfex_ktx2_env_v1 {
  uint32_t op;
  uint32_t flags;
  uint64_t req_va;
  uint64_t aux_va;
  uint32_t aux_len;
  int32_t  status_out;
};

_Static_assert(sizeof(struct kwfex_ktx2_env_v1) == 32u, "env == 32");

static void ro_sigsegv_handler(int sig) {
  (void)sig;
  _exit(42);
}

static inline int32_t kwfex_ktx2_call(
    uint32_t op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len) {
  struct kwfex_ktx2_env_v1 env;
  env.op = op;
  env.flags = 0u;
  env.req_va = req_va;
  env.aux_va = aux_va;
  env.aux_len = aux_len;
  env.status_out = 0;

#if defined(__x86_64__) && defined(__GNUC__)
  uint32_t eax = KWFEX_ABI10_CPUID_COARSE_LEAF;
  uint32_t ebx = (uint32_t)((uintptr_t)&env & 0xffffffffu);
  uint32_t ecx = (uint32_t)((uint64_t)(uintptr_t)&env >> 32u);
  uint32_t edx = op;
  __asm__ volatile(
      "cpuid"
      : "+a"(eax), "+b"(ebx), "+c"(ecx), "+d"(edx)
      :
      : "memory");
  return env.status_out != 0 ? env.status_out : (int32_t)eax;
#else
  (void)env;
  return -KWFEX_CF_ST_BAD_ARG;
#endif
}

static uint8_t *load_font_file(const char *path, uint32_t *out_len) {
  FILE *f = fopen(path, "rb");
  if (!f) return NULL;
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (sz <= 0 || (uint64_t)sz > KTX2_MAX_FONT_SIZE) { fclose(f); return NULL; }
  uint8_t *buf = (uint8_t *)malloc((size_t)sz);
  if (!buf) { fclose(f); return NULL; }
  if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
  fclose(f);
  *out_len = (uint32_t)sz;
  return buf;
}

static uint32_t fnv1a_32(const uint8_t *p, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 16777619u; }
  return h;
}

int main(int argc, char **argv) {
  const char *font_path = (argc >= 2) ? argv[1] : "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf";
  uint32_t font_len = 0u;
  uint8_t *font_buf = load_font_file(font_path, &font_len);
  if (!font_buf) {
    fprintf(stderr, "KTX2_LIVE_PROBE: cannot read font %s\n", font_path);
    return 2;
  }

  /* 1. LP64 layout parity check against host wasm64 */
  ktx2_layout_report_t native_layout, host_layout;
  ktx2_fill_layout_report(&native_layout);
  memset(&host_layout, 0, sizeof(host_layout));
  int32_t layout_rc = kwfex_ktx2_call(
      KWFEX_COARSE_OP_KTX2_EXPORT_LAYOUT, 0u, (uint64_t)(uintptr_t)&host_layout, sizeof(host_layout));
  int layout_ok = (layout_rc == 0) && (memcmp(&native_layout, &host_layout, sizeof(native_layout)) == 0);

  /* 2. Load font into resident KTX2-MEM1 instance */
  uint64_t face_handle = 0u;
  int32_t load_rc = kwfex_ktx2_call(
      KWFEX_COARSE_OP_KTX2_LOAD_FONT,
      (uint64_t)(uintptr_t)font_buf,
      (uint64_t)(uintptr_t)&face_handle,
      font_len);
  if (load_rc != 0 || face_handle == 0u) {
    fprintf(stderr, "KTX2_LIVE_PROBE: LOAD_FONT failed rc=%d\n", (int)load_rc);
    free(font_buf);
    return 3;
  }

  const char *text = "WAVE To AV fi fl ffi office waffle KTX2 live Linux!";
  const uint32_t text_len = (uint32_t)strlen(text);
  const uint32_t dib_w = 512u, dib_h = 64u;
  const size_t dib_bytes = (size_t)dib_w * (size_t)dib_h * 4u; /* 128 KiB */

  uint8_t *cow_dib = (uint8_t *)mmap(NULL, dib_bytes, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (cow_dib == MAP_FAILED) { free(font_buf); return 4; }
  memset(cow_dib, 0xa5, dib_bytes);

  int info_pipe[2];
  if (pipe(info_pipe) != 0) { munmap(cow_dib, dib_bytes); free(font_buf); return 5; }

  struct child_stats {
    int32_t  rc;
    uint32_t glyph_count;
    uint32_t glyphs_drawn;
    uint32_t pixels_hit;
    uint32_t ptr_leaks;
    uint32_t dib_hash;
    long     minflt_delta;
  };

  /* 3. fork() COW isolation subtest */
  pid_t pid = fork();
  if (pid < 0) return 6;
  if (pid == 0) {
    close(info_pipe[0]);
    ktx2_shaped_glyph_t shaped[256];
    ktx2_glyph_desc_t descs[256];
    memset(shaped, 0, sizeof(shaped));
    memset(descs, 0, sizeof(descs));

    ktx2_paragraph_req_t req;
    memset(&req, 0, sizeof(req));
    req.magic = KTX2_MAGIC;
    req.version = KTX2_VERSION;
    req.text_len = text_len;
    req.pixel_size = 20u;
    req.face_handle = face_handle;
    req.text_va = (uint64_t)(uintptr_t)text;
    req.out_glyphs_va = (uint64_t)(uintptr_t)shaped;
    req.out_glyphs_cap = 256u;
    req.out_metrics_va = (uint64_t)(uintptr_t)descs;
    req.out_metrics_cap = 256u;
    req.pen_x0 = 8;
    req.pen_y0 = 28;
    req.fg_argb = 0xffffffffu;
    req.dst_fmt = KTX2_FMT_BGRA;
    req.clip_x0 = 0; req.clip_y0 = 0; req.clip_x1 = (int32_t)dib_w; req.clip_y1 = (int32_t)dib_h;
    req.dst_dib_va = (uint64_t)(uintptr_t)cow_dib;
    req.dst_width = dib_w;
    req.dst_height = dib_h;
    req.dst_stride = dib_w * 4u;
    req.flags = KTX2_FLAG_GRAY;

    struct rusage r0, r1;
    getrusage(RUSAGE_SELF, &r0);
    int32_t rc = kwfex_ktx2_call(
        KWFEX_COARSE_OP_KTX2_SHAPE_PARAGRAPH, (uint64_t)(uintptr_t)&req, 0u, 0u);
    getrusage(RUSAGE_SELF, &r1);

    uint32_t ptr_leaks = 0u;
    for (uint32_t i = 0u; i < req.out_glyph_count && i < 256u; ++i) {
      if (descs[i].reserved_zero != 0u) ptr_leaks++;
    }

    struct child_stats cs;
    cs.rc = rc;
    cs.glyph_count = req.out_glyph_count;
    cs.glyphs_drawn = req.out_glyphs_drawn;
    cs.pixels_hit = req.out_pixels_hit;
    cs.ptr_leaks = ptr_leaks;
    cs.dib_hash = fnv1a_32(cow_dib, dib_bytes);
    cs.minflt_delta = r1.ru_minflt - r0.ru_minflt;
    if (write(info_pipe[1], &cs, sizeof(cs)) != (ssize_t)sizeof(cs)) _exit(22);
    close(info_pipe[1]);
    if (rc != 0) _exit(20);
    if (req.out_glyph_count == 0u || req.out_glyphs_drawn == 0u || req.out_pixels_hit == 0u) _exit(21);
    if (ptr_leaks != 0u) _exit(23);
    _exit(0);
  }

  close(info_pipe[1]);
  struct child_stats cs;
  memset(&cs, 0, sizeof(cs));
  cs.rc = -99;
  if (read(info_pipe[0], &cs, sizeof(cs)) != (ssize_t)sizeof(cs)) cs.minflt_delta = -1;
  close(info_pipe[0]);

  int st = 0;
  if (waitpid(pid, &st, 0) != pid) return 7;
  int cow_child_exit = WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);

  int parent_untouched = 1;
  for (size_t i = 0; i < dib_bytes; ++i) {
    if (cow_dib[i] != 0xa5u) { parent_untouched = 0; break; }
  }

  /* 4. PROT_READ zero-mutation subtest */
  const size_t ro_bytes = 4096u;
  uint8_t *ro_page = (uint8_t *)mmap(NULL, ro_bytes, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (ro_page == MAP_FAILED) return 8;
  memset(ro_page, 0xa5, ro_bytes);
  if (mprotect(ro_page, ro_bytes, PROT_READ) != 0) return 9;

  pid_t rpid = fork();
  if (rpid < 0) return 10;
  if (rpid == 0) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = ro_sigsegv_handler;
    sigaction(SIGSEGV, &sa, NULL);
    ktx2_paragraph_req_t req;
    memset(&req, 0, sizeof(req));
    req.magic = KTX2_MAGIC;
    req.version = KTX2_VERSION;
    req.text_len = text_len;
    req.pixel_size = 16u;
    req.face_handle = face_handle;
    req.text_va = (uint64_t)(uintptr_t)text;
    req.pen_x0 = 2; req.pen_y0 = 14;
    req.fg_argb = 0xffffffffu;
    req.dst_fmt = KTX2_FMT_BGRA;
    req.clip_x0 = 0; req.clip_y0 = 0; req.clip_x1 = 64; req.clip_y1 = 16;
    req.dst_dib_va = (uint64_t)(uintptr_t)ro_page;
    req.dst_width = 64u; req.dst_height = 16u; req.dst_stride = 256u;
    int32_t rc = kwfex_ktx2_call(
        KWFEX_COARSE_OP_KTX2_SHAPE_PARAGRAPH, (uint64_t)(uintptr_t)&req, 0u, 0u);
    _exit(rc != 0 ? 10 : 0);
  }
  int rst = 0;
  if (waitpid(rpid, &rst, 0) != rpid) return 11;
  const char *ro_mode = "unexpected_ok";
  int ro_rejected = 0;
  if (WIFSIGNALED(rst) && WTERMSIG(rst) == SIGSEGV) { ro_mode = "sigsegv"; ro_rejected = 1; }
  else if (WIFEXITED(rst) && WEXITSTATUS(rst) == 42) { ro_mode = "caught_sigsegv"; ro_rejected = 1; }
  else if (WIFEXITED(rst) && WEXITSTATUS(rst) == 10) { ro_mode = "rc_rejected"; ro_rejected = 1; }

  size_t ro_mut = 0u;
  for (size_t i = 0u; i < ro_bytes; ++i) {
    if (ro_page[i] != 0xa5u) ro_mut++;
  }

  kwfex_ktx2_call(KWFEX_COARSE_OP_KTX2_DONE_FACE, 0u, face_handle, 0u);

  int ok = layout_ok && (cow_child_exit == 0) && parent_untouched &&
           (cs.ptr_leaks == 0u) && ro_rejected && (ro_mut == 0u);
  printf("KTX2_LIVE_PROBE_RESULT {\"ok\":%s,\"lp64_layout_ok\":%s,\"ktx2_rc\":%d,"
         "\"glyph_count\":%u,\"glyphs_drawn\":%u,\"pixels_hit\":%u,\"ptr_leaks\":%u,"
         "\"dib_fnv1a\":\"%08x\",\"cow_child_exit\":%d,\"parent_untouched\":%s,"
         "\"minflt_delta\":%ld,\"ro_mode\":\"%s\",\"ro_mutated_bytes\":%zu}\n",
         ok ? "true" : "false",
         layout_ok ? "true" : "false",
         (int)cs.rc, cs.glyph_count, cs.glyphs_drawn, cs.pixels_hit, cs.ptr_leaks,
         cs.dib_hash, cow_child_exit,
         parent_untouched ? "true" : "false",
         cs.minflt_delta, ro_mode, ro_mut);
  fflush(stdout);

  munmap(ro_page, ro_bytes);
  munmap(cow_dib, dib_bytes);
  free(font_buf);
  return ok ? 0 : 1;
}
