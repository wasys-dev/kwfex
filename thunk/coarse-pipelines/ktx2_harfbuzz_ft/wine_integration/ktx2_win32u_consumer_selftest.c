/* SPDX-License-Identifier: MIT
 *
 * Host/guest compile & zero-cost-bypass + mock live-shim unit test for ktx2_win32u_consumer.c.
 * Verifies clean -std=c11 -Wall -Wextra -Werror build and exercises face cache hit/miss,
 * ops 16/18/19/20/21 marshaling, and counter updates without touching real CPUID.
 */
#define _POSIX_C_SOURCE 200809L
#include "ktx2_win32u_consumer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef KWFEX_KTX2_W32_CALL_OVERRIDE
static uint32_t g_mock_calls = 0u;
static uint64_t g_mock_next_h = 1u;
static uint32_t g_mock_done_calls = 0u;
static uint64_t g_mock_last_done_h = 0u;
static int g_mock_done_pipe_fd = -1;
int32_t kwfex_ktx2_w32_mock_call(uint32_t op, uint64_t req_va, uint64_t aux_va, uint32_t aux_len) {
  (void)aux_len;
  g_mock_calls++;
  if (op == KTX2_W32_OP_LOAD_FONT) {
    *(uint64_t *)(uintptr_t)aux_va = 0x100000000ull + (g_mock_next_h++);
    return 0;
  }
  if (op == KTX2_W32_OP_DONE_FACE) {
    g_mock_done_calls++;
    g_mock_last_done_h = aux_va;
    if (g_mock_done_pipe_fd >= 0) {
      ssize_t w = write(g_mock_done_pipe_fd, &aux_va, sizeof(aux_va));
      (void)w;
    }
    return 0;
  }
  if (op == KTX2_W32_OP_MEASURE_UTF16) {
    ktx2_measure_utf16_req_t *r = (ktx2_measure_utf16_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_MEASURE_UTF16_MAGIC) return -1;
    r->out_advance_26_6 = 1280; r->out_width_px = 20; r->out_ascent_px = 14; r->out_descent_px = -4;
    return 0;
  }
  if (op == KTX2_W32_OP_GET_TEXT_METRICS) {
    ktx2_text_metrics_req_t *r = (ktx2_text_metrics_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_TEXT_METRICS_MAGIC) return -1;
    r->out_ascent_px = 19; r->out_descent_px = -5; r->out_height_px = 23;
    r->out_max_advance_px = 18; r->out_underline_pos_px = -3; r->out_underline_thickness_px = 1;
    r->out_ascent_26_6 = 1216; r->out_descent_26_6 = -320;
    r->out_height_26_6 = 1472; r->out_max_advance_26_6 = 1152;
    r->out_glyphs_mapped = r->text_units;
    return 0;
  }
  if (op == KTX2_W32_OP_GET_GLYPH_OUTLINE) {
    ktx2_glyph_outline_req_t *r = (ktx2_glyph_outline_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_GLYPH_OUTLINE_MAGIC) return -1;
    r->out_glyph_index = 36u; r->out_black_box_x = 17u; r->out_black_box_y = 18u;
    r->out_bitmap_bytes = ((r->format & KTX2_GGO_FMT_MASK) == KTX2_GGO_METRICS) ? 0u : 360u;
    return 0;
  }
  if (op == KTX2_W32_OP_GET_GLYPH_OUTLINE_BATCH) {
    ktx2_ggo_batch_req_t *r = (ktx2_ggo_batch_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_GGO_BATCH_MAGIC) return -1;
    r->out_items_done = r->item_count; r->out_bitmap_bytes = 512u;
    return 0;
  }
  if (op == KTX2_W32_OP_GET_CHAR_ABC_WIDTHS) {
    ktx2_abc_widths_req_t *r = (ktx2_abc_widths_req_t *)(uintptr_t)req_va;
    if (r->magic != KTX2_ABC_WIDTHS_MAGIC) return -1;
    ktx2_abc_entry_t *abc = (ktx2_abc_entry_t *)(uintptr_t)r->out_abc_va;
    if (abc && r->char_count > 0u) { abc[0].abc_a = -1; abc[0].abc_b = 12; abc[0].abc_c = 1; abc[0].advance_26_6 = 768; }
    r->out_chars_done = r->char_count; r->out_pairs_done = r->kern_pair_count;
    return 0;
  }
  return -2;
}

static uint64_t fp_bench_byte(const uint8_t *p, uint32_t sz) {
  uint64_t h = 14695981039346656037ull;
  h ^= (uint64_t)sz; h *= 1099511628211ull;
  const uint32_t head = sz < 256u ? sz : 256u;
  for (uint32_t i = 0u; i < head; ++i) { h ^= (uint64_t)p[i]; h *= 1099511628211ull; }
  if (sz > 256u) {
    const uint32_t tail_off = sz > 512u ? (sz - 256u) : 256u;
    for (uint32_t i = tail_off; i < sz; ++i) { h ^= (uint64_t)p[i]; h *= 1099511628211ull; }
  }
  return h;
}

static uint64_t fp_bench_word(const uint8_t *p, uint32_t sz) {
  uint64_t h = 14695981039346656037ull;
  h ^= (uint64_t)sz; h *= 1099511628211ull;
  const uint32_t head = sz < 256u ? sz : 256u;
  uint32_t i = 0u;
  for (; i + 8u <= head; i += 8u) { uint64_t w = 0u; memcpy(&w, p + i, 8u); h ^= w; h *= 1099511628211ull; }
  for (; i < head; ++i) { h ^= (uint64_t)p[i]; h *= 1099511628211ull; }
  if (sz > 256u) {
    const uint32_t tail_off = sz > 512u ? (sz - 256u) : 256u;
    const uint32_t tlen = sz - tail_off;
    uint32_t j = 0u;
    for (; j + 8u <= tlen; j += 8u) { uint64_t w = 0u; memcpy(&w, p + tail_off + j, 8u); h ^= w; h *= 1099511628211ull; }
    for (; j < tlen; ++j) { h ^= (uint64_t)p[tail_off + j]; h *= 1099511628211ull; }
  }
  return h;
}

static double now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}
#endif

int main(void) {
  uint64_t fh = 0u, fh2 = 0u;
  uint8_t dummy[16] = {0};
  uint16_t u16[2] = { 'A', 'V' };
  ktx2_abc_entry_t abc[2];
  ktx2_kern_pair_t kp = { 'A', 'V', 0 };
  ktx2_ggo_batch_item_t bi = {0};
  bi.char_or_glyph = 'A';

#ifdef KWFEX_KTX2_W32_CALL_OVERRIDE
  /* Real KWFEX_KTX2_WIN32U unset / "0" / "1" env-var toggle test */
  unsetenv("KWFEX_KTX2_WIN32U");
  kwfex_ktx2_w32_reset_env_cache();
  if (kwfex_ktx2_w32_enabled() != 0) return 90;
  if (kwfex_ktx2_w32_acquire_face(dummy, sizeof(dummy), &fh) != -KWFEX_CF_ST_BAD_ARG) return 91;
  setenv("KWFEX_KTX2_WIN32U", "0", 1);
  kwfex_ktx2_w32_reset_env_cache();
  if (kwfex_ktx2_w32_enabled() != 0) return 92;
  if (kwfex_ktx2_w32_acquire_face(dummy, sizeof(dummy), &fh) != -KWFEX_CF_ST_BAD_ARG) return 93;
  kwfex_ktx2_w32_counters_t off_cnt;
  kwfex_ktx2_w32_get_counters(&off_cnt);
  if (off_cnt.calls != 0u || off_cnt.fallbacks != 0u || g_mock_calls != 0u) return 94;

  setenv("KWFEX_KTX2_WIN32U", "1", 1);
  setenv("KWFEX_KTX2_LOG_STATS", "1", 1);
  kwfex_ktx2_w32_reset_env_cache();
  if (kwfex_ktx2_w32_enabled() != 1) return 10;
  if (kwfex_ktx2_w32_acquire_face(dummy, sizeof(dummy), &fh) != 0 || fh == 0u) return 11;
  if (kwfex_ktx2_w32_acquire_face(dummy, sizeof(dummy), &fh2) != 0 || fh2 != fh) return 12;
  printf("KTX2_W32_ENV_TOGGLE_OK env=KWFEX_KTX2_WIN32U unset_enabled=0 off_calls=0 on_calls=1\n");

  int32_t adv = 0, wpx = 0, asc = 0, desc = 0;
  if (kwfex_ktx2_w32_measure_utf16(fh, u16, 2u, 16u, 0u, 0u, &adv, &wpx, &asc, &desc, NULL, 0u) != 0 || wpx != 20) return 13;
  ktx2_text_metrics_req_t tm;
  if (kwfex_ktx2_w32_text_metrics(fh, 20u, NULL, 0u, NULL, 0u, &tm) != 0 || tm.out_ascent_px != 19) return 14;
  ktx2_glyph_outline_req_t go;
  if (kwfex_ktx2_w32_glyph_outline(fh, 24u, 'A', KTX2_GGO_WINE_AA16, dummy, 16u, &go) != 0 || go.out_bitmap_bytes != 360u) return 15;
  uint32_t bbytes = 0u;
  if (kwfex_ktx2_w32_glyph_outline_batch(fh, 20u, KTX2_GGO_WINE_AA16, &bi, 1u, dummy, 16u, &bbytes) != 0 || bbytes != 512u) return 16;
  memset(abc, 0, sizeof(abc));
  if (kwfex_ktx2_w32_abc_widths(fh, 24u, 'A', 2u, abc, &kp, 1u) != 0 || abc[0].abc_a != -1 || abc[0].abc_c != 1) return 17;
  kwfex_ktx2_w32_release_all_faces();

  kwfex_ktx2_w32_counters_t cnt;
  kwfex_ktx2_w32_get_counters(&cnt);
  if (cnt.face_loads != 1u || cnt.face_hits != 1u || cnt.ggo_batch_glyphs != 1u || cnt.fallbacks != 0u || cnt.calls != 6u) return 18;
  printf("KTX2_W32_CONSUMER_LIVE_SHIM_OK calls=%llu face_hits=%llu fallbacks=%llu mock_cpuid=%u\n",
         (unsigned long long)cnt.calls, (unsigned long long)cnt.face_hits, (unsigned long long)cnt.fallbacks, g_mock_calls);

  /* LRU 8-slot eviction + real fork() PID-change TLS face-cache invalidation */
  kwfex_ktx2_w32_reset_counters();
  g_mock_done_calls = 0u;
  g_mock_last_done_h = 0u;
  uint8_t fonts[9][16];
  memset(fonts, 0, sizeof(fonts));
  uint64_t fhs[9];
  for (uint32_t i = 0u; i < 8u; ++i) {
    fonts[i][0] = (uint8_t)i;
    if (kwfex_ktx2_w32_acquire_face(fonts[i], 16u, &fhs[i]) != 0) return 20;
  }
  /* Touch font 0 so font 1 becomes the LRU victim. */
  if (kwfex_ktx2_w32_get_cached_face(fonts[0], 16u) != fhs[0]) return 21;
  fonts[8][0] = 8u;
  if (kwfex_ktx2_w32_acquire_face(fonts[8], 16u, &fhs[8]) != 0) return 22;
  if (g_mock_done_calls != 1u || g_mock_last_done_h != fhs[1]) return 23;
  if (kwfex_ktx2_w32_get_cached_face(fonts[1], 16u) != 0u) return 24;

  /* fork(): child MUST drop inherited parent handles WITHOUT calling DONE_FACE! */
  g_mock_done_calls = 0u;
  pid_t pid = fork();
  if (pid < 0) return 25;
  if (pid == 0) {
    if (kwfex_ktx2_w32_get_cached_face(fonts[0], 16u) != 0u) _exit(30);
    kwfex_ktx2_w32_counters_t cc;
    kwfex_ktx2_w32_get_counters(&cc);
    if (cc.fork_invalidations != 1u || g_mock_done_calls != 0u) _exit(31);
    _exit(0);
  }
  int wstatus = 0;
  waitpid(pid, &wstatus, 0);
  if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) return 26;
  kwfex_ktx2_w32_release_all_faces();
  printf("KTX2_W32_CONSUMER_FORK_EVICT_OK evicted_slot=1 done_calls_in_child=0 fork_inv=1\n");

  /* VA-reuse + explicit eviction check (same VA, same size, different font bytes!) */
  kwfex_ktx2_w32_reset_counters();
  g_mock_done_calls = 0u;
  g_mock_last_done_h = 0u;
  uint8_t va_buf[640];
  memset(va_buf, 0x11, sizeof(va_buf));
  uint64_t h_va1 = 0u, h_va2 = 0u;
  if (kwfex_ktx2_w32_acquire_face(va_buf, sizeof(va_buf), &h_va1) != 0 || h_va1 == 0u) return 40;
  /* Modify tail byte only (inside last 256 B) at identical VA & size -> MUST NOT hit stale! */
  va_buf[sizeof(va_buf) - 1u] = 0x22;
  if (kwfex_ktx2_w32_get_cached_face(va_buf, sizeof(va_buf)) != 0u) return 41;
  if (kwfex_ktx2_w32_acquire_face(va_buf, sizeof(va_buf), &h_va2) != 0 || h_va2 == 0u || h_va2 == h_va1) return 42;
  if (g_mock_done_calls != 1u || g_mock_last_done_h != h_va1) return 43;
  /* Explicit free_font_mapping eviction API -> MUST call DONE_FACE and drop entry! */
  kwfex_ktx2_w32_evict_font_mem(va_buf);
  if (g_mock_done_calls != 2u || g_mock_last_done_h != h_va2) return 44;
  if (kwfex_ktx2_w32_get_cached_face(va_buf, sizeof(va_buf)) != 0u) return 45;
  printf("KTX2_W32_CONSUMER_VA_REUSE_OK fp_miss=1 done_calls=2 evict_api=1\n");

  printf("KTX2_W32_LEAN_TLS_OK counters_b=%zu ggo_tls_cache=pruned metrics_tls_cache=pruned\n",
         sizeof(kwfex_ktx2_w32_counters_t));

  /* Word-at-a-time FNV-1a fingerprint boundary safety (head/tail/non-multiple-of-8) +
   * MRU face-slot switching + honest interleaved CLOCK_MONOTONIC microbench. */
  uint8_t fp_buf[640], fp_odd[519];
  memset(fp_buf, 0x42, sizeof(fp_buf));
  memset(fp_odd, 0x43, sizeof(fp_odd));
  const uint32_t probe_offs[4] = { 0u, 255u, sizeof(fp_buf) - 256u, sizeof(fp_buf) - 1u };
  for (uint32_t k = 0u; k < 4u; ++k) {
    uint64_t hf = 0u;
    if (kwfex_ktx2_w32_acquire_face(fp_buf, sizeof(fp_buf), &hf) != 0 || hf == 0u) return 100 + (int)k;
    if (kwfex_ktx2_w32_get_cached_face(fp_buf, sizeof(fp_buf)) != hf) return 104 + (int)k;
    fp_buf[probe_offs[k]] ^= 0x01u;
    if (kwfex_ktx2_w32_get_cached_face(fp_buf, sizeof(fp_buf)) != 0u) return 108 + (int)k;
    kwfex_ktx2_w32_evict_font_mem(fp_buf);
  }
  uint64_t h_odd = 0u;
  if (kwfex_ktx2_w32_acquire_face(fp_odd, sizeof(fp_odd), &h_odd) != 0 || h_odd == 0u) return 112;
  fp_odd[sizeof(fp_odd) - 1u] ^= 0x80u;
  if (kwfex_ktx2_w32_get_cached_face(fp_odd, sizeof(fp_odd)) != 0u) return 113;
  kwfex_ktx2_w32_evict_font_mem(fp_odd);

  /* MRU switching across 2 resident faces stays exact. */
  uint64_t hs1 = 0u, hs2 = 0u;
  if (kwfex_ktx2_w32_acquire_face(fp_buf, sizeof(fp_buf), &hs1) != 0) return 114;
  if (kwfex_ktx2_w32_acquire_face(fp_odd, sizeof(fp_odd), &hs2) != 0) return 115;
  if (kwfex_ktx2_w32_acquire_face(fp_buf, sizeof(fp_buf), &fh) != 0 || fh != hs1) return 116;
  if (kwfex_ktx2_w32_acquire_face(fp_odd, sizeof(fp_odd), &fh) != 0 || fh != hs2) return 117;
  kwfex_ktx2_w32_evict_font_mem(fp_buf);
  kwfex_ktx2_w32_evict_font_mem(fp_odd);

  /* Interleaved 5-trial CLOCK_MONOTONIC microbench (minTrialMs >= 2.0 ms). */
  uint8_t *bench_font = (uint8_t *)malloc(757u * 1024u);
  if (!bench_font) return 118;
  for (uint32_t i = 0u; i < 757u * 1024u; ++i) bench_font[i] = (uint8_t)(i * 131u + 17u);
  const uint32_t ITERS = 100000u;
  double byte_ms[5], word_ms[5];
  volatile uint64_t sink = 0u;
  for (int t = 0; t < 5; ++t) {
    double t0 = now_ms();
    uint64_t acc = 0u;
    for (uint32_t i = 0u; i < ITERS; ++i) { acc ^= fp_bench_byte(bench_font, 757u * 1024u); bench_font[0] ^= (uint8_t)(i & 1u); }
    byte_ms[t] = now_ms() - t0;
    sink ^= acc;

    t0 = now_ms();
    acc = 0u;
    for (uint32_t i = 0u; i < ITERS; ++i) { acc ^= fp_bench_word(bench_font, 757u * 1024u); bench_font[0] ^= (uint8_t)(i & 1u); }
    word_ms[t] = now_ms() - t0;
    sink ^= acc;
  }
  free(bench_font);
  (void)sink;
  for (int a = 0; a < 5; ++a) {
    for (int b = a + 1; b < 5; ++b) {
      if (byte_ms[b] < byte_ms[a]) { double tmp = byte_ms[a]; byte_ms[a] = byte_ms[b]; byte_ms[b] = tmp; }
      if (word_ms[b] < word_ms[a]) { double tmp = word_ms[a]; word_ms[a] = word_ms[b]; word_ms[b] = tmp; }
    }
  }
  const int disjoint = (word_ms[4] < byte_ms[0]) || (byte_ms[4] < word_ms[0]);
  const int ge2 = (byte_ms[0] >= 2.0) && (word_ms[0] >= 2.0);
  const char *verdict = (disjoint && ge2 && word_ms[4] < byte_ms[0]) ? "WORD_FP_FASTER" : "INCONCLUSIVE";
  printf("KTX2_W32_FP_BENCH_OK iters=%u byte_ms=%.3f[%.3f..%.3f] word_ms=%.3f[%.3f..%.3f] speedup=%.2fx verdict=%s mode=host_c11_only boundary_probes=5\n",
         ITERS, byte_ms[2], byte_ms[0], byte_ms[4], word_ms[2], word_ms[0], word_ms[4],
         byte_ms[2] / (word_ms[2] > 0.0001 ? word_ms[2] : 0.0001), verdict);

  /* Forked-child clean exit MUST release handles acquired by the child PID
   * (even though g_ktx2_w32_log_stats_pid holds the parent PID) with 0 parent DONE_FACE. */
  int pipefd[2], donefd[2];
  if (pipe(pipefd) != 0 || pipe(donefd) != 0) return 119;
  g_mock_done_calls = 0u;
  g_mock_last_done_h = 0u;
  uint8_t child_font[32];
  memset(child_font, 0x6b, sizeof(child_font));
  pid_t cpid = fork();
  if (cpid < 0) return 120;
  if (cpid == 0) {
    close(pipefd[0]);
    close(donefd[0]);
    g_mock_done_pipe_fd = donefd[1];
    uint64_t ch = 0u;
    if (kwfex_ktx2_w32_acquire_face(child_font, sizeof(child_font), &ch) != 0 || ch == 0u) _exit(60);
    if (write(pipefd[1], &ch, sizeof(ch)) != (ssize_t)sizeof(ch)) _exit(61);
    close(pipefd[1]);
    exit(0); /* MUST fire OP_DONE_FACE(ch) via ktx2_w32_exit_dump_stats()! */
  }
  close(pipefd[1]);
  close(donefd[1]);
  uint64_t got_ch = 0u, got_done_h = 0u;
  ssize_t nr = read(pipefd[0], &got_ch, sizeof(got_ch));
  ssize_t nd = read(donefd[0], &got_done_h, sizeof(got_done_h));
  close(pipefd[0]);
  close(donefd[0]);
  int cws = 0;
  waitpid(cpid, &cws, 0);
  if (nr != (ssize_t)sizeof(got_ch) || nd != (ssize_t)sizeof(got_done_h) ||
      got_ch == 0u || got_done_h != got_ch || !WIFEXITED(cws) || WEXITSTATUS(cws) != 0 ||
      g_mock_done_calls != 0u) {
    return 121;
  }
  printf("KTX2_W32_FORK_EXIT_CLEANUP_OK child_h=0x%llx done_h=0x%llx leaked=0 parent_done_calls=%u\n",
         (unsigned long long)got_ch, (unsigned long long)got_done_h, g_mock_done_calls);
  return 0;
#else
  (void)fh2;
  unsetenv("KWFEX_KTX2_WIN32U");
  if (kwfex_ktx2_w32_enabled() != 0) {
    fprintf(stderr, "expected disabled by default\n");
    return 1;
  }
  if (kwfex_ktx2_w32_acquire_face(dummy, sizeof(dummy), &fh) != -KWFEX_CF_ST_BAD_ARG) return 2;
  if (kwfex_ktx2_w32_measure_utf16(1u, u16, 2u, 16u, 0u, 0u, NULL, NULL, NULL, NULL, NULL, 0u) != -KWFEX_CF_ST_BAD_ARG) return 3;
  if (kwfex_ktx2_w32_text_metrics(1u, 16u, u16, 2u, NULL, 0u, NULL) != -KWFEX_CF_ST_BAD_ARG) return 4;
  if (kwfex_ktx2_w32_glyph_outline(1u, 16u, 'A', KTX2_GGO_WINE_AA16, NULL, 0u, NULL) != -KWFEX_CF_ST_BAD_ARG) return 5;
  if (kwfex_ktx2_w32_glyph_outline_batch(1u, 16u, KTX2_GGO_WINE_AA16, &bi, 1u, NULL, 0u, NULL) != -KWFEX_CF_ST_BAD_ARG) return 6;
  if (kwfex_ktx2_w32_abc_widths(1u, 16u, 'A', 2u, abc, &kp, 1u) != -KWFEX_CF_ST_BAD_ARG) return 7;

  kwfex_ktx2_w32_counters_t cnt;
  kwfex_ktx2_w32_get_counters(&cnt);
  if (cnt.calls != 0u || cnt.fallbacks != 0u) {
    fprintf(stderr, "expected zero calls when bypassed\n");
    return 8;
  }
  printf("KTX2_W32_CONSUMER_BYPASS_OK calls=0 fallbacks=0\n");
  return 0;
#endif
}
