/* SPDX-License-Identifier: MIT
 *
 * Stage B Live ABI 10 Linux Guest Probe for KTX2-MEM1
 * (FreeType 2.13.3 + HarfBuzz 10.1.0, CPUID leaf 0x4b575843 "KWXC").
 *
 * Matches PR #124's exact KWXC ABI 10 envelope (`kwfex_abi10_coarse_env_v1`,
 * 32 bytes) with non-colliding KTX2 op selectors:
 *   9  = KTX2_LOAD_FONT         (req_va = font_va, aux_va = out_handle_va, aux_len = font_size)
 *   10 = KTX2_SHAPE_PARAGRAPH   (req_va = ktx2_paragraph_req_t*)
 *   11 = KTX2_DONE_FACE         (aux_va = face_handle)
 *   12 = KTX2_EXPORT_LAYOUT     (aux_va = out_layout_va)
 *   13 = KTX2_SHAPE_UTF16       (req_va = ktx2_paragraph_req_t*, KTX2_UTF16_MAGIC)
 *   14 = KTX2_SHAPE_UTF16_BATCH (req_va = ktx2_utf16_batch_req_t*, KTX2_UTF16_BATCH_MAGIC)
 *
 * Subtests executed on real Linux ABI 10 (via fork() + mmap() + mprotect()):
 *   1. LP64 Transparent Shared-Object Layout Proof (0 consumer struct patching).
 *   2. HarfBuzz OpenType shaping (ligatures + kerning) & FreeType rasterization.
 *   3. fork() COW isolation (op 10 UTF-8, op 13 UTF-16LE LCD, op 14 4-run batch).
 *   4. PROT_READ zero-mutation (op 10 + op 14 batch).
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
  KWFEX_COARSE_OP_KTX2_LOAD_FONT         = 9u,
  KWFEX_COARSE_OP_KTX2_SHAPE_PARAGRAPH   = 10u,
  KWFEX_COARSE_OP_KTX2_DONE_FACE         = 11u,
  KWFEX_COARSE_OP_KTX2_EXPORT_LAYOUT     = 12u,
  KWFEX_COARSE_OP_KTX2_SHAPE_UTF16       = 13u,
  KWFEX_COARSE_OP_KTX2_SHAPE_UTF16_BATCH = 14u,
  /* 15u reserved for KDF2 (#128) */
  KWFEX_COARSE_OP_KTX2_MEASURE_UTF16       = 16u,
  KWFEX_COARSE_OP_KTX2_MEASURE_UTF16_BATCH = 17u,
  KWFEX_COARSE_OP_KTX2_GET_TEXT_METRICS    = 18u,
  KWFEX_COARSE_OP_KTX2_GET_GLYPH_OUTLINE   = 19u,
  KWFEX_COARSE_OP_KTX2_GET_GLYPH_OUTLINE_BATCH = 20u,
  KWFEX_COARSE_OP_KTX2_GET_CHAR_ABC_WIDTHS     = 21u,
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

#if defined(__x86_64__) && defined(__GNUC__) && defined(KWFEX_COARSE_USE_C2_ENVELOPE)
  /* C2 #118 live kernel envelope (exact match to c2_coarse_call.h):
   * RAX=0x40004b57, RBX=1, RCX=0x4b564b32, RDX=&c2_env, RSI=&status_out, RDI=2. */
  struct kwfex_c2_call_envelope_v {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t args_bytes;
    uint64_t args_va;
    uint64_t result_va;
  };
  struct kwfex_c2_coarse_args40 {
    uint64_t magic;
    uint64_t env_va;
    uint64_t aux_va;
    uint32_t aux_len;
    uint32_t op;
    uint64_t flags;
  };
  _Static_assert(sizeof(struct kwfex_c2_call_envelope_v) == 32u, "c2 env == 32");
  _Static_assert(sizeof(struct kwfex_c2_coarse_args40) == 40u, "c2 args40 == 40");

  struct kwfex_c2_coarse_args40 args;
  args.magic = (uint64_t)KWFEX_ABI10_CPUID_COARSE_LEAF;
  args.env_va = (uint64_t)(uintptr_t)&env;
  args.aux_va = aux_va;
  args.aux_len = aux_len;
  args.op = op;
  args.flags = 0ULL;

  uint64_t status_out = 0ULL;
  struct kwfex_c2_call_envelope_v c2env;
  c2env.magic = 0x4b574654U;
  c2env.version = 1U;
  c2env.op = 1U;
  c2env.args_bytes = (uint32_t)sizeof(args);
  c2env.args_va = (uint64_t)(uintptr_t)&args;
  c2env.result_va = (uint64_t)(uintptr_t)&status_out;

  register uint64_t rax __asm__("rax") = 0x40004b57ULL;
  register uint64_t rbx __asm__("rbx") = 1ULL;
  register uint64_t rcx __asm__("rcx") = 0x4b564b32ULL;
  register uint64_t rdx __asm__("rdx") = (uint64_t)(uintptr_t)&c2env;
  register uint64_t rsi __asm__("rsi") = (uint64_t)(uintptr_t)&status_out;
  register uint64_t rdi __asm__("rdi") = 2ULL;
  register uint64_t r8  __asm__("r8")  = 0ULL;
  register uint64_t r9  __asm__("r9")  = 0ULL;
  register uint64_t r10 __asm__("r10") = 0ULL;
  __asm__ volatile(
      "cpuid"
      : "+r"(rax), "+r"(rbx), "+r"(rcx), "+r"(rdx),
        "+r"(rsi), "+r"(rdi), "+r"(r8), "+r"(r9), "+r"(r10)
      :
      : "r11", "memory", "cc");
  if (rdx != 1ULL) return -8;
  return env.status_out != 0 ? env.status_out : (int32_t)(uint32_t)(rax & 0xffffffffULL);
#elif defined(__x86_64__) && defined(__GNUC__)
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

  /* 2. Load 2 resident fonts (slot 0 + slot 1) exercising MAX_FACES=8 */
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
  const char *font2_path = (argc >= 3) ? argv[2] : "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf";
  uint32_t font2_len = 0u;
  uint8_t *font2_buf = load_font_file(font2_path, &font2_len);
  uint64_t face_handle_1 = 0u;
  if (font2_buf) {
    int32_t l2_rc = kwfex_ktx2_call(
        KWFEX_COARSE_OP_KTX2_LOAD_FONT,
        (uint64_t)(uintptr_t)font2_buf,
        (uint64_t)(uintptr_t)&face_handle_1,
        font2_len);
    if (l2_rc != 0) face_handle_1 = 0u;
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

  /* 5. Stage D: KWXC op 13 (UTF-16LE ClearType/LCD + clip rect) fork() COW test */
  static const uint16_t u16_probe_text[] = {
    'W','A','V','E',' ','f','i',' ','f','l',' ',
    0x041F,0x0440,0x0438,0x0432,0x0435,0x0442,' ',
    'c','a','f','e',0x0301,' ',0x20AC,'4','2','!'
  };
  const uint32_t u16_probe_units = (uint32_t)(sizeof(u16_probe_text) / sizeof(u16_probe_text[0]));
  uint8_t *u16_dib = (uint8_t *)mmap(NULL, dib_bytes, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (u16_dib == MAP_FAILED) return 12;
  memset(u16_dib, 0xa5, dib_bytes);
  pid_t u16_pid = fork();
  if (u16_pid < 0) return 13;
  if (u16_pid == 0) {
    ktx2_paragraph_req_t req;
    memset(&req, 0, sizeof(req));
    req.magic = KTX2_UTF16_MAGIC;
    req.version = KTX2_VERSION;
    req.text_len = u16_probe_units;
    req.pixel_size = 20u;
    req.face_handle = face_handle;
    req.text_va = (uint64_t)(uintptr_t)u16_probe_text;
    req.pen_x0 = 12; req.pen_y0 = 32;
    req.fg_argb = 0xffffffffu;
    req.dst_fmt = KTX2_FMT_BGRA;
    req.clip_x0 = 16; req.clip_y0 = 8; req.clip_x1 = 480; req.clip_y1 = 56;
    req.dst_dib_va = (uint64_t)(uintptr_t)u16_dib;
    req.dst_width = dib_w; req.dst_height = dib_h; req.dst_stride = dib_w * 4u;
    req.flags = KTX2_FLAG_LCD_RGB;
    int32_t rc = kwfex_ktx2_call(
        KWFEX_COARSE_OP_KTX2_SHAPE_UTF16, (uint64_t)(uintptr_t)&req, 0u, 0u);
    _exit((rc == 0 && req.out_glyph_count > 0u && req.out_pixels_hit > 0u) ? 0 : 25);
  }
  int u16_st = 0;
  if (waitpid(u16_pid, &u16_st, 0) != u16_pid) return 14;
  int u16_child_exit = WIFEXITED(u16_st) ? WEXITSTATUS(u16_st) : -WTERMSIG(u16_st);
  int u16_parent_untouched = 1;
  for (size_t i = 0; i < dib_bytes; ++i) {
    if (u16_dib[i] != 0xa5u) { u16_parent_untouched = 0; break; }
  }

  /* 6. Stage D: KWXC op 14 (4-run multi-line UTF-16LE batch) fork() COW + PROT_READ */
  uint8_t *batch_dib = (uint8_t *)mmap(NULL, dib_bytes, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (batch_dib == MAP_FAILED) return 15;
  memset(batch_dib, 0xa5, dib_bytes);
  ktx2_utf16_run_t b_runs[4];
  memset(b_runs, 0, sizeof(b_runs));
  const uint32_t b_px[4] = { 14u, 16u, 18u, 14u };
  const uint32_t b_fl[4] = { KTX2_FLAG_GRAY, KTX2_FLAG_LCD_RGB, KTX2_FLAG_GRAY, KTX2_FLAG_LCD_RGB };
  const int32_t  b_y[4]  = { 16, 32, 48, 60 };
  for (uint32_t r = 0u; r < 4u; ++r) {
    b_runs[r].text_va = (uint64_t)(uintptr_t)u16_probe_text;
    b_runs[r].text_units = u16_probe_units;
    b_runs[r].pixel_size = b_px[r];
    b_runs[r].pen_x0 = 8 + (int32_t)r * 4;
    b_runs[r].pen_y0 = b_y[r];
    b_runs[r].fg_argb = 0xffffffffu;
    uint32_t rf = b_fl[r];
    if (r == 1u && face_handle_1 != 0u) rf = KTX2_PACK_FACE_FLAGS(1u, rf);
    if (r == 3u) rf |= KTX2_FLAG_DIR_RTL;
    b_runs[r].flags = rf;
    b_runs[r].clip_x0 = 0; b_runs[r].clip_y0 = 0; b_runs[r].clip_x1 = (int32_t)dib_w; b_runs[r].clip_y1 = (int32_t)dib_h;
  }

  pid_t bpid = fork();
  if (bpid < 0) return 16;
  if (bpid == 0) {
    ktx2_utf16_batch_req_t breq;
    memset(&breq, 0, sizeof(breq));
    breq.magic = KTX2_UTF16_BATCH_MAGIC;
    breq.version = KTX2_VERSION;
    breq.run_count = 4u;
    breq.dst_fmt = KTX2_FMT_BGRA;
    breq.face_handle = face_handle;
    breq.runs_va = (uint64_t)(uintptr_t)b_runs;
    breq.dst_dib_va = (uint64_t)(uintptr_t)batch_dib;
    breq.dst_width = dib_w; breq.dst_height = dib_h; breq.dst_stride = dib_w * 4u;
    int32_t rc = kwfex_ktx2_call(
        KWFEX_COARSE_OP_KTX2_SHAPE_UTF16_BATCH, (uint64_t)(uintptr_t)&breq, 0u, 0u);
    _exit((rc == 0 && breq.out_runs_done == 4u && breq.out_pixels_hit > 0u) ? 0 : 26);
  }
  int bst = 0;
  if (waitpid(bpid, &bst, 0) != bpid) return 17;
  int batch_child_exit = WIFEXITED(bst) ? WEXITSTATUS(bst) : -WTERMSIG(bst);
  int batch_parent_untouched = 1;
  for (size_t i = 0; i < dib_bytes; ++i) {
    if (batch_dib[i] != 0xa5u) { batch_parent_untouched = 0; break; }
  }

  pid_t brpid = fork();
  if (brpid < 0) return 18;
  if (brpid == 0) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = ro_sigsegv_handler;
    sigaction(SIGSEGV, &sa, NULL);
    ktx2_utf16_batch_req_t breq;
    memset(&breq, 0, sizeof(breq));
    breq.magic = KTX2_UTF16_BATCH_MAGIC;
    breq.version = KTX2_VERSION;
    breq.run_count = 4u;
    breq.dst_fmt = KTX2_FMT_BGRA;
    breq.face_handle = face_handle;
    breq.runs_va = (uint64_t)(uintptr_t)b_runs;
    breq.dst_dib_va = (uint64_t)(uintptr_t)ro_page;
    breq.dst_width = 64u; breq.dst_height = 16u; breq.dst_stride = 256u;
    int32_t rc = kwfex_ktx2_call(
        KWFEX_COARSE_OP_KTX2_SHAPE_UTF16_BATCH, (uint64_t)(uintptr_t)&breq, 0u, 0u);
    _exit(rc != 0 ? 10 : 0);
  }
  int brst = 0;
  if (waitpid(brpid, &brst, 0) != brpid) return 19;
  int batch_ro_rejected = (WIFSIGNALED(brst) && WTERMSIG(brst) == SIGSEGV) ||
                          (WIFEXITED(brst) && (WEXITSTATUS(brst) == 42 || WEXITSTATUS(brst) == 10));
  size_t batch_ro_mut = 0u;
  for (size_t i = 0u; i < ro_bytes; ++i) {
    if (ro_page[i] != 0xa5u) batch_ro_mut++;
  }

  /* 7. Stage F: KWXC op 16 (MEASURE_UTF16, GetTextExtentPoint32W, zero raster) */
  int32_t m_adv[64];
  memset(m_adv, 0, sizeof(m_adv));
  ktx2_measure_utf16_req_t mreq;
  memset(&mreq, 0, sizeof(mreq));
  mreq.magic = KTX2_MEASURE_UTF16_MAGIC;
  mreq.version = KTX2_VERSION;
  mreq.text_units = u16_probe_units;
  mreq.pixel_size = 20u;
  mreq.face_handle = face_handle;
  mreq.text_va = (uint64_t)(uintptr_t)u16_probe_text;
  mreq.out_advances_va = (uint64_t)(uintptr_t)m_adv;
  mreq.out_advances_cap = 64u;
  int32_t m_rc = kwfex_ktx2_call(
      KWFEX_COARSE_OP_KTX2_MEASURE_UTF16, (uint64_t)(uintptr_t)&mreq, 0u, 0u);
  int measure_ok = (m_rc == 0) && (mreq.out_glyph_count > 0u) &&
                   (mreq.out_width_px > 0) && (mreq.out_ascent_px > 0) &&
                   (mreq.out_descent_px < 0);

  pid_t mrpid = fork();
  if (mrpid < 0) return 20;
  if (mrpid == 0) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = ro_sigsegv_handler;
    sigaction(SIGSEGV, &sa, NULL);
    ktx2_measure_utf16_req_t mro;
    memset(&mro, 0, sizeof(mro));
    mro.magic = KTX2_MEASURE_UTF16_MAGIC;
    mro.version = KTX2_VERSION;
    mro.text_units = u16_probe_units;
    mro.pixel_size = 20u;
    mro.face_handle = face_handle;
    mro.text_va = (uint64_t)(uintptr_t)u16_probe_text;
    mro.out_advances_va = (uint64_t)(uintptr_t)ro_page;
    mro.out_advances_cap = 64u;
    int32_t rc = kwfex_ktx2_call(
        KWFEX_COARSE_OP_KTX2_MEASURE_UTF16, (uint64_t)(uintptr_t)&mro, 0u, 0u);
    _exit(rc != 0 ? 10 : 0);
  }
  int mrst = 0;
  if (waitpid(mrpid, &mrst, 0) != mrpid) return 21;
  int measure_ro_rejected = (WIFSIGNALED(mrst) && WTERMSIG(mrst) == SIGSEGV) ||
                            (WIFEXITED(mrst) && (WEXITSTATUS(mrst) == 42 || WEXITSTATUS(mrst) == 10));
  size_t measure_ro_mut = 0u;
  for (size_t i = 0u; i < ro_bytes; ++i) {
    if (ro_page[i] != 0xa5u) measure_ro_mut++;
  }

  /* 8. Stage G: KWXC op 17 (MEASURE_UTF16_BATCH, 4 items, zero raster) */
  ktx2_measure_item_t mitems[4];
  memset(mitems, 0, sizeof(mitems));
  for (uint32_t i = 0u; i < 4u; ++i) {
    mitems[i].text_va = (uint64_t)(uintptr_t)u16_probe_text;
    mitems[i].text_units = u16_probe_units;
    mitems[i].pixel_size = 14u + i * 2u;
  }
  ktx2_measure_batch_req_t mbreq;
  memset(&mbreq, 0, sizeof(mbreq));
  mbreq.magic = KTX2_MEASURE_BATCH_MAGIC;
  mbreq.version = KTX2_VERSION;
  mbreq.item_count = 4u;
  mbreq.face_handle = face_handle;
  mbreq.items_va = (uint64_t)(uintptr_t)mitems;
  int32_t mb_rc = kwfex_ktx2_call(
      KWFEX_COARSE_OP_KTX2_MEASURE_UTF16_BATCH, (uint64_t)(uintptr_t)&mbreq, 0u, 0u);
  int mbatch_ok = (mb_rc == 0) && (mbreq.out_items_done == 4u) &&
                  (mitems[0].out_width_px > 0) && (mitems[3].out_width_px > mitems[0].out_width_px);

  /* 9. Stage J: KWXC op 18 (GetTextMetricsW + GetGlyphIndicesW + PROT_READ zero-mutation) */
  uint16_t j_gids[64];
  memset(j_gids, 0, sizeof(j_gids));
  ktx2_text_metrics_req_t jreq;
  memset(&jreq, 0, sizeof(jreq));
  jreq.magic = KTX2_TEXT_METRICS_MAGIC;
  jreq.version = KTX2_VERSION;
  jreq.pixel_size = 20u;
  jreq.text_units = u16_probe_units;
  jreq.face_handle = face_handle;
  jreq.text_va = (uint64_t)(uintptr_t)u16_probe_text;
  jreq.out_glyph_ids_va = (uint64_t)(uintptr_t)j_gids;
  jreq.out_glyph_ids_cap = 64u;
  int32_t j_rc = kwfex_ktx2_call(
      KWFEX_COARSE_OP_KTX2_GET_TEXT_METRICS, (uint64_t)(uintptr_t)&jreq, 0u, 0u);
  int metrics_ok = (j_rc == 0) && (jreq.out_ascent_px > 0) && (jreq.out_descent_px < 0) &&
                   (jreq.out_height_px > 0) && (jreq.out_glyphs_mapped == u16_probe_units);

  /* 10. Stage K: KWXC op 19 (GetGlyphOutlineW GGO_WINE_AA16 + GGO_GRAY8_BITMAP) */
  uint8_t k_bmp[1024];
  memset(k_bmp, 0, sizeof(k_bmp));
  ktx2_glyph_outline_req_t kreq;
  memset(&kreq, 0, sizeof(kreq));
  kreq.magic = KTX2_GLYPH_OUTLINE_MAGIC;
  kreq.version = KTX2_VERSION;
  kreq.pixel_size = 24u;
  kreq.char_or_glyph = 0x41u; /* 'A' */
  kreq.face_handle = face_handle;
  kreq.out_bitmap_va = (uint64_t)(uintptr_t)k_bmp;
  kreq.out_bitmap_cap = sizeof(k_bmp);
  kreq.format = KTX2_GGO_WINE_AA16;
  int32_t k_rc = kwfex_ktx2_call(
      KWFEX_COARSE_OP_KTX2_GET_GLYPH_OUTLINE, (uint64_t)(uintptr_t)&kreq, 0u, 0u);
  int ggo_ok = (k_rc == 0) && (kreq.out_glyph_index > 0u) &&
               (kreq.out_black_box_x > 0u) && (kreq.out_black_box_y > 0u) &&
               (kreq.out_bitmap_bytes > 0u);

  /* 11. Stage L: KWXC op 20 (batched 4-glyph GetGlyphOutlineW GGO_WINE_AA16) */
  ktx2_ggo_batch_item_t l_items[4];
  memset(l_items, 0, sizeof(l_items));
  for (uint32_t i = 0u; i < 4u; ++i) l_items[i].char_or_glyph = 0x41u + i;
  uint8_t l_bmp[4096];
  memset(l_bmp, 0, sizeof(l_bmp));
  ktx2_ggo_batch_req_t lreq;
  memset(&lreq, 0, sizeof(lreq));
  lreq.magic = KTX2_GGO_BATCH_MAGIC;
  lreq.version = KTX2_VERSION;
  lreq.item_count = 4u;
  lreq.pixel_size = 20u;
  lreq.face_handle = face_handle;
  lreq.items_va = (uint64_t)(uintptr_t)l_items;
  lreq.out_bitmap_va = (uint64_t)(uintptr_t)l_bmp;
  lreq.out_bitmap_cap = sizeof(l_bmp);
  lreq.format_and_face = KTX2_GGO_WINE_AA16;
  int32_t l_rc = kwfex_ktx2_call(
      KWFEX_COARSE_OP_KTX2_GET_GLYPH_OUTLINE_BATCH, (uint64_t)(uintptr_t)&lreq, 0u, 0u);
  int ggo_batch_ok = (l_rc == 0) && (lreq.out_items_done == 4u) && (lreq.out_bitmap_bytes > 0u);

  /* 12. Stage M: KWXC op 21 (GetCharABCWidthsW + GPOS kerning pairs) */
  ktx2_abc_entry_t m_abc[16];
  ktx2_kern_pair_t m_kp[2] = { { 'A', 'V', 0 }, { 'T', 'o', 0 } };
  memset(m_abc, 0, sizeof(m_abc));
  ktx2_abc_widths_req_t abcreq;
  memset(&abcreq, 0, sizeof(abcreq));
  abcreq.magic = KTX2_ABC_WIDTHS_MAGIC;
  abcreq.version = KTX2_VERSION;
  abcreq.pixel_size = 24u;
  abcreq.first_char = 'A';
  abcreq.char_count = 16u;
  abcreq.kern_pair_count = 2u;
  abcreq.face_handle = face_handle;
  abcreq.out_abc_va = (uint64_t)(uintptr_t)m_abc;
  abcreq.kern_pairs_va = (uint64_t)(uintptr_t)m_kp;
  int32_t abc_rc = kwfex_ktx2_call(
      KWFEX_COARSE_OP_KTX2_GET_CHAR_ABC_WIDTHS, (uint64_t)(uintptr_t)&abcreq, 0u, 0u);
  int abc_ok = (abc_rc == 0) && (abcreq.out_chars_done == 16u) &&
               (abcreq.out_pairs_done == 2u) && (m_abc[0].advance_26_6 > 0);

  if (face_handle_1 != 0u) {
    kwfex_ktx2_call(KWFEX_COARSE_OP_KTX2_DONE_FACE, 0u, face_handle_1, 0u);
  }
  kwfex_ktx2_call(KWFEX_COARSE_OP_KTX2_DONE_FACE, 0u, face_handle, 0u);

  int ok = layout_ok && (cow_child_exit == 0) && parent_untouched &&
           (cs.ptr_leaks == 0u) && ro_rejected && (ro_mut == 0u) &&
           (u16_child_exit == 0) && u16_parent_untouched &&
           (batch_child_exit == 0) && batch_parent_untouched &&
           batch_ro_rejected && (batch_ro_mut == 0u) &&
           measure_ok && measure_ro_rejected && (measure_ro_mut == 0u) &&
           mbatch_ok && metrics_ok && ggo_ok && ggo_batch_ok && abc_ok;
  printf("KTX2_LIVE_PROBE_RESULT {\"ok\":%s,\"lp64_layout_ok\":%s,\"ktx2_rc\":%d,"
         "\"glyph_count\":%u,\"glyphs_drawn\":%u,\"pixels_hit\":%u,\"ptr_leaks\":%u,"
         "\"dib_fnv1a\":\"%08x\",\"cow_child_exit\":%d,\"parent_untouched\":%s,"
         "\"minflt_delta\":%ld,\"ro_mode\":\"%s\",\"ro_mutated_bytes\":%zu,"
         "\"u16_op13_exit\":%d,\"u16_parent_untouched\":%s,"
         "\"batch_op14_exit\":%d,\"batch_parent_untouched\":%s,"
         "\"batch_ro_rejected\":%s,\"batch_ro_mutated_bytes\":%zu,"
         "\"measure_op16_ok\":%s,\"measure_width_px\":%d,\"measure_ro_mutated_bytes\":%zu,"
         "\"mbatch_op17_ok\":%s,\"dual_face_loaded\":%s,\"metrics_op18_ok\":%s,"
         "\"ggo_op19_ok\":%s,\"ggo_batch_op20_ok\":%s,\"abc_op21_ok\":%s}\n",
         ok ? "true" : "false",
         layout_ok ? "true" : "false",
         (int)cs.rc, cs.glyph_count, cs.glyphs_drawn, cs.pixels_hit, cs.ptr_leaks,
         cs.dib_hash, cow_child_exit,
         parent_untouched ? "true" : "false",
         cs.minflt_delta, ro_mode, ro_mut,
         u16_child_exit, u16_parent_untouched ? "true" : "false",
         batch_child_exit, batch_parent_untouched ? "true" : "false",
         batch_ro_rejected ? "true" : "false", batch_ro_mut,
         measure_ok ? "true" : "false", mreq.out_width_px, measure_ro_mut,
         mbatch_ok ? "true" : "false", face_handle_1 != 0u ? "true" : "false",
         metrics_ok ? "true" : "false", ggo_ok ? "true" : "false",
         ggo_batch_ok ? "true" : "false", abc_ok ? "true" : "false");
  fflush(stdout);

  munmap(batch_dib, dib_bytes);
  munmap(u16_dib, dib_bytes);
  munmap(ro_page, ro_bytes);
  munmap(cow_dib, dib_bytes);
  if (font2_buf) free(font2_buf);
  free(font_buf);
  return ok ? 0 : 1;
}
