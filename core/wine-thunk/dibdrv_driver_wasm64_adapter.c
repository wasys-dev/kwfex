/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Phase 2 `dib_driver`-level `wasm64` LP64 adapter linking ALL 6 unmodified
 * upstream Wine 11.0 `dibdrv` TUs (`primitives.c`, `bitblt.c`, `dc.c`,
 * `graphics.c`, `objects.c`, `dib.c`) archived in `libwine_dibdrv_w64.a`.
 *
 * Exports unmodified upstream entrypoints (`dib_driver`, `dibdrv_AlphaBlend`,
 * `dibdrv_StretchBlt`, `dibdrv_PatBlt`, `dibdrv_SelectBrush`, `dibdrv_GetImage`,
 * `dibdrv_PutImage`, `dibdrv_BlendImage`). Note: Wine 11.0 `dibdrv` has NO
 * `dibdrv_BitBlt` symbol — 1:1 `BitBlt` routes through `dibdrv_StretchBlt`!
 *
 * Minimal explicit Win32u boundary shims ONLY (no fake success stubs!):
 *   - `null_driver.{pAlphaBlend,pStretchBlt}` mirror Wine's nulldrv dispatch
 *     into unmodified `dibdrv_GetImage` + `dibdrv_BlendImage`/`dibdrv_PutImage`.
 *   - `NtGdiExtGetObjectW` / `GetStockObject` serve only the single test solid
 *     `LOGBRUSH` handle used by `dibdrv_SelectBrush`.
 *   - All other unresolved Win32u callbacks remain REAL Wasm `env.*` imports
 *     recorded in `dibdrv-driver-wasm64.json` and bound to throwing traps in
 *     `test_dibdrv_driver_wasm64.mjs` (zero unexpected calls allowed).
 */
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#if !defined(__wasm64__)
#  error "dibdrv_driver_wasm64_adapter.c targets wasm64 LP64 only"
#endif

#include "ntgdi_private.h"
#include "dibdrv.h"
#include "kwfex_dibdrv_prim_contract_v1.h"
#include "kwfex_dibdrv_driver_contract_v1.h"

#define DRV_BUF_BYTES (64u * 64u * 4u)
static _Alignas(16) uint8_t g_drv_dst[DRV_BUF_BYTES];
static _Alignas(16) uint8_t g_drv_src[DRV_BUF_BYTES];
static _Alignas(16) uint8_t g_drv_kpf1_req[sizeof(kwfex_dibdrv_prim_req_v1)];
static _Alignas(16) uint8_t g_drv_kdf1_req[sizeof(kwfex_dibdrv_drv_req_v1)];
static uint32_t g_drv_calls = 0u;
static int32_t  g_drv_status = 0;

static DC             g_dst_dc;
static DC             g_src_dc;
static DC_ATTR        g_dst_attr;
static DC_ATTR        g_src_attr;
static dibdrv_physdev g_dst_pdev;
static dibdrv_physdev g_src_pdev;
static LOGBRUSH       g_solid_logbrush;
static LOGPEN         g_solid_logpen;
#define SOLID_BRUSH_HANDLE ((HBRUSH)(uintptr_t)0x00001001u)
#define SOLID_PEN_HANDLE   ((HPEN)(uintptr_t)0x00001002u)

/* Mirror Wine 11.0 nulldrv_AlphaBlend -> dibdrv_GetImage + dibdrv_BlendImage. */
static BOOL shim_nulldrv_AlphaBlend(
    PHYSDEV dst_dev, struct bitblt_coords *dst,
    PHYSDEV src_dev, struct bitblt_coords *src, BLENDFUNCTION blend) {
  uint8_t bmi_buf[sizeof(BITMAPINFOHEADER) + 256u * sizeof(RGBQUAD)];
  memset(bmi_buf, 0, sizeof(bmi_buf));
  BITMAPINFO *info = (BITMAPINFO *)bmi_buf;
  struct gdi_image_bits bits;
  memset(&bits, 0, sizeof(bits));
  DWORD err = dibdrv_GetImage(src_dev, info, &bits, src);
  if (err != ERROR_SUCCESS) return FALSE;
  err = dibdrv_BlendImage(dst_dev->next, info, &bits, src, dst, blend);
  return (err == ERROR_SUCCESS);
}

/* Mirror Wine 11.0 nulldrv_StretchBlt (1:1 BitBlt path) -> dibdrv_GetImage + dibdrv_PutImage. */
static BOOL shim_nulldrv_StretchBlt(
    PHYSDEV dst_dev, struct bitblt_coords *dst,
    PHYSDEV src_dev, struct bitblt_coords *src, DWORD rop) {
  uint8_t bmi_buf[sizeof(BITMAPINFOHEADER) + 256u * sizeof(RGBQUAD)];
  memset(bmi_buf, 0, sizeof(bmi_buf));
  BITMAPINFO *info = (BITMAPINFO *)bmi_buf;
  struct gdi_image_bits bits;
  memset(&bits, 0, sizeof(bits));
  DWORD err = dibdrv_GetImage(src_dev, info, &bits, src);
  if (err != ERROR_SUCCESS) return FALSE;
  err = dibdrv_PutImage(dst_dev->next, 0, info, &bits, src, dst, rop);
  if (err == ERROR_BAD_FORMAT && info->bmiHeader.biBitCount == 32 &&
      info->bmiHeader.biCompression == BI_BITFIELDS) {
    /* Exact Wine format renegotiation retry (bitblt.c:942 matching_color_info checks
     * dst->funcs == &funcs_8888 for BI_RGB, so non-&funcs_8888 vtables take BI_BITFIELDS). */
    err = dibdrv_PutImage(dst_dev->next, 0, info, &bits, src, dst, rop);
  }
  return (err == ERROR_SUCCESS);
}

/* Explicit null_driver sentinel required by `get_physdev_dc` (`dev->funcs == &null_driver`). */
const struct gdi_dc_funcs null_driver = {
  .pAlphaBlend = shim_nulldrv_AlphaBlend,
  .pStretchBlt = shim_nulldrv_StretchBlt,
};

/* Minimal explicit Win32u callbacks for solid brush/pen selection & identity LP->DP. */
INT NtGdiExtGetObjectW(HGDIOBJ handle, INT count, LPVOID buffer) {
  if (handle == SOLID_BRUSH_HANDLE && buffer && count >= (INT)sizeof(LOGBRUSH)) {
    memcpy(buffer, &g_solid_logbrush, sizeof(LOGBRUSH));
    return (INT)sizeof(LOGBRUSH);
  }
  if (handle == SOLID_PEN_HANDLE && buffer && count >= (INT)sizeof(LOGPEN)) {
    memcpy(buffer, &g_solid_logpen, sizeof(LOGPEN));
    return (INT)sizeof(LOGPEN);
  }
  __builtin_trap();
}

void lp_to_dp(DC *dc, POINT *points, INT count) {
  (void)points; (void)count;
  if (!dc || !dc->attr || (dc->attr->map_mode != 0 && dc->attr->map_mode != MM_TEXT)) {
    __builtin_trap();
  }
}

HGDIOBJ GetStockObject(INT obj) {
  (void)obj;
  return 0;
}

/* Silent Wine debug-channel sinks ONLY (all real Win32u GDI/NT callbacks remain trapped!). */
unsigned char __cdecl __wine_dbg_get_channel_flags(struct __wine_debug_channel *channel) {
  (void)channel;
  return 0;
}

int __cdecl __wine_dbg_header(enum __wine_debug_class cls, struct __wine_debug_channel *channel,
                              const char *function) {
  (void)cls; (void)channel; (void)function;
  return -1; /* skips wine_dbg_vprintf cleanly */
}

int __cdecl __wine_dbg_output(const char *str) {
  (void)str;
  return 0;
}

const char *__cdecl __wine_dbg_strdup(const char *str) {
  return str;
}

/* Freestanding libm hypot (lowers to wasm64 f64.sqrt; Wine Win32u callbacks stay trapped!). */
__attribute__((used))
double hypot(double x, double y) {
  if (x < 0.0) x = -x;
  if (y < 0.0) y = -y;
  if (x < y) { double t = x; x = y; y = t; }
  if (x == 0.0) return 0.0;
  double r = y / x;
  return x * __builtin_sqrt(1.0 + r * r);
}

/* M1.9: 5 pure-MIT helpers (reduces imports 24 -> 19). */
int pthread_mutex_lock(pthread_mutex_t *m) {
  if (!m) __builtin_trap();
  return 0;
}

int pthread_mutex_unlock(pthread_mutex_t *m) {
  if (!m) __builtin_trap();
  return 0;
}

int vsnprintf(char *buf, size_t n, const char *fmt, va_list ap) {
  (void)fmt; (void)ap;
  if (buf && n > 0u) buf[0] = '\0';
  return 0; /* Unreachable while __wine_dbg_header returns -1. */
}

WCHAR WINAPI RtlUpcaseUnicodeChar(WCHAR ch) {
  if (ch >= (WCHAR)'a' && ch <= (WCHAR)'z') return (WCHAR)(ch - ('a' - 'A'));
  return ch;
}

int ntdll_wcsicmp(const WCHAR *s1, const WCHAR *s2) {
  if (!s1 || !s2) __builtin_trap();
  while (*s1 && *s2) {
    WCHAR c1 = RtlUpcaseUnicodeChar(*s1++), c2 = RtlUpcaseUnicodeChar(*s2++);
    if (c1 != c2) return (int)c1 - (int)c2;
  }
  return (int)RtlUpcaseUnicodeChar(*s1) - (int)RtlUpcaseUnicodeChar(*s2);
}

/* M1.9: 7 Linux-MM shared-read adapters (reduces imports 19 -> 12 irreducible x86 Win32u callbacks!).
 * Fail-closed (__builtin_trap) for unknown handles — zero fake-success stubs! */
void get_mono_dc_colors(DC *dc, int color_table_size, BITMAPINFO *info, int count) {
  if (!dc || !dc->attr || !info || count < 2) __builtin_trap();
  (void)color_table_size;
  RGBQUAD *ct = info->bmiColors;
  const COLORREF fg = dc->attr->text_color, bg = dc->attr->background_color;
  ct[0].rgbRed = (BYTE)(fg & 0xffu); ct[0].rgbGreen = (BYTE)((fg >> 8) & 0xffu);
  ct[0].rgbBlue = (BYTE)((fg >> 16) & 0xffu); ct[0].rgbReserved = 0;
  ct[1].rgbRed = (BYTE)(bg & 0xffu); ct[1].rgbGreen = (BYTE)((bg >> 8) & 0xffu);
  ct[1].rgbBlue = (BYTE)((bg >> 16) & 0xffu); ct[1].rgbReserved = 0;
}

UINT get_palette_entries(HPALETTE hpalette, UINT start, UINT count, PALETTEENTRY *entries) {
  (void)hpalette; (void)start; (void)count; (void)entries;
  __builtin_trap();
}

struct gdi_path *get_gdi_flat_path(DC *dc, HRGN *rgn) {
  (void)dc; (void)rgn;
  __builtin_trap();
}

int get_gdi_path_data(struct gdi_path *path, POINT **points, BYTE **flags) {
  (void)path; (void)points; (void)flags;
  __builtin_trap();
}

INT WINAPI NtGdiGetRgnBox(HRGN hrgn, RECT *rect) {
  (void)hrgn; (void)rect;
  __builtin_trap();
}

BOOL WINAPI NtGdiPtInRegion(HRGN hrgn, INT x, INT y) {
  (void)hrgn; (void)x; (void)y;
  __builtin_trap();
}

HANDLE WINAPI NtGdiGetDCObject(HDC hdc, UINT type) {
  (void)hdc; (void)type;
  __builtin_trap();
}

__attribute__((visibility("default")))
int32_t kwfex_drv_test_mit_helpers(void) {
  pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
  if (pthread_mutex_lock(&m) != 0 || pthread_mutex_unlock(&m) != 0) return 1;
  if (RtlUpcaseUnicodeChar((WCHAR)'a') != (WCHAR)'A') return 2;
  if (RtlUpcaseUnicodeChar((WCHAR)'Z') != (WCHAR)'Z') return 3;
  static const WCHAR s1[] = { 'A', 'b', 'C', 0 };
  static const WCHAR s2[] = { 'a', 'B', 'c', 0 };
  static const WCHAR s3[] = { 'a', 'B', 'd', 0 };
  if (ntdll_wcsicmp(s1, s2) != 0) return 4;
  if (ntdll_wcsicmp(s1, s3) >= 0) return 5;
  return 0;
}

/* Freestanding private mem0 arena allocator (malloc/calloc/realloc/free) —
 * strictly confined to Wasm private mem0 (ZERO escape into Linux-MM!). */
#define DRV_HEAP_BYTES 65536u
typedef struct drv_blk_hdr {
  size_t size;
  size_t used;
} drv_blk_hdr;
static _Alignas(16) uint8_t g_drv_heap[DRV_HEAP_BYTES];
static size_t g_drv_heap_off = 0u;

__attribute__((used))
void *malloc(size_t n) {
  if (n == 0u) n = 16u;
  const size_t align_n = (n + 15u) & ~(size_t)15u;
  const size_t need = sizeof(drv_blk_hdr) + align_n;
  if (need < align_n || g_drv_heap_off + need > DRV_HEAP_BYTES) return NULL;
  drv_blk_hdr *h = (drv_blk_hdr *)(g_drv_heap + g_drv_heap_off);
  h->size = align_n;
  h->used = 1u;
  g_drv_heap_off += need;
  return (void *)(h + 1);
}

__attribute__((used))
void *calloc(size_t nmemb, size_t sz) {
  if (sz != 0u && nmemb > DRV_HEAP_BYTES / sz) return NULL;
  const size_t total = nmemb * sz;
  void *p = malloc(total);
  if (p) memset(p, 0, total);
  return p;
}

__attribute__((used))
void free(void *p) {
  if (!p) return;
  uint8_t *bp = (uint8_t *)p;
  if (bp >= g_drv_heap + sizeof(drv_blk_hdr) && bp < g_drv_heap + DRV_HEAP_BYTES) {
    drv_blk_hdr *h = ((drv_blk_hdr *)bp) - 1;
    h->used = 0u;
    if ((size_t)(bp - g_drv_heap) + h->size == g_drv_heap_off) {
      g_drv_heap_off = (size_t)((uint8_t *)h - g_drv_heap);
    }
    return;
  }
  __builtin_trap();
}

__attribute__((used))
void *realloc(void *p, size_t n) {
  if (!p) return malloc(n);
  if (n == 0u) { free(p); return NULL; }
  drv_blk_hdr *h = ((drv_blk_hdr *)p) - 1;
  if (n <= h->size) return p;
  void *np = malloc(n);
  if (!np) return NULL;
  memcpy(np, p, h->size);
  free(p);
  return np;
}

void free_heap_bits(struct gdi_image_bits *bits) {
  if (bits && bits->is_copy) __builtin_trap();
}

__attribute__((used))
void __assert_fail(const char *e, const char *f, int l, const char *fn) {
  (void)e; (void)f; (void)l; (void)fn; __builtin_trap();
}

__attribute__((used))
int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
  for (size_t i = 0; i < n; ++i) if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  return 0;
}

__attribute__((used))
void *memcpy(void *d, const void *s, size_t n) {
  uint8_t *pd = (uint8_t *)d; const uint8_t *ps = (const uint8_t *)s;
  for (size_t i = 0; i < n; ++i) pd[i] = ps[i];
  return d;
}

__attribute__((used))
void *memmove(void *d, const void *s, size_t n) {
  uint8_t *pd = (uint8_t *)d; const uint8_t *ps = (const uint8_t *)s;
  if (pd < ps) for (size_t i = 0; i < n; ++i) pd[i] = ps[i];
  else if (pd > ps) for (size_t i = n; i > 0; --i) pd[i - 1] = ps[i - 1];
  return d;
}

__attribute__((used))
void *memset(void *d, int c, size_t n) {
  uint8_t *pd = (uint8_t *)d;
  for (size_t i = 0; i < n; ++i) pd[i] = (uint8_t)(unsigned int)c;
  return d;
}

static void init_dib32_pdev(
    DC *dc, DC_ATTR *attr, dibdrv_physdev *pdev, uint8_t *buf, int w, int h, int stride) {
  memset(dc, 0, sizeof(*dc));
  memset(attr, 0, sizeof(*attr));
  memset(pdev, 0, sizeof(*pdev));
  dc->attr = attr;
  dc->nulldrv.funcs = &null_driver;
  dc->nulldrv.next = &pdev->dev; /* let shim_nulldrv_* find dibdrv physdev cleanly */
  pdev->dev.funcs = &dib_driver;
  pdev->dev.next = &dc->nulldrv;
  pdev->dib.bit_count = 32;
  pdev->dib.width = w;
  pdev->dib.height = h;
  pdev->dib.compression = BI_RGB;
  pdev->dib.rect.left = 0;
  pdev->dib.rect.top = 0;
  pdev->dib.rect.right = w;
  pdev->dib.rect.bottom = h;
  pdev->dib.stride = stride;
  pdev->dib.bits.ptr = buf;
  pdev->dib.bits.free = NULL;
  pdev->dib.bits.is_copy = FALSE;
  pdev->dib.red_mask = 0x00ff0000u;
  pdev->dib.green_mask = 0x0000ff00u;
  pdev->dib.blue_mask = 0x000000ffu;
  pdev->dib.red_shift = 16;
  pdev->dib.green_shift = 8;
  pdev->dib.blue_shift = 0;
  pdev->dib.red_len = 8;
  pdev->dib.green_len = 8;
  pdev->dib.blue_len = 8;
  pdev->dib.funcs = &funcs_8888;
}

static void fill_coords(struct bitblt_coords *c, int x, int y, int w, int h) {
  memset(c, 0, sizeof(*c));
  c->log_x = x; c->log_y = y; c->log_width = w; c->log_height = h;
  c->x = x; c->y = y; c->width = w; c->height = h;
  c->visrect.left = x; c->visrect.top = y;
  c->visrect.right = x + w; c->visrect.bottom = y + h;
}

__attribute__((visibility("default"))) uint8_t *kwfex_drv_dst_ptr(void) { return g_drv_dst; }
__attribute__((visibility("default"))) uint8_t *kwfex_drv_src_ptr(void) { return g_drv_src; }
__attribute__((visibility("default"))) const struct gdi_dc_funcs *kwfex_drv_driver_ptr(void) { return &dib_driver; }
__attribute__((visibility("default"))) uint32_t kwfex_drv_driver_size(void) { return (uint32_t)sizeof(struct gdi_dc_funcs); }
__attribute__((visibility("default"))) uint32_t kwfex_drv_physdev_size(void) { return (uint32_t)sizeof(dibdrv_physdev); }
__attribute__((visibility("default"))) uint32_t kwfex_drv_call_count(void) { return g_drv_calls; }
__attribute__((visibility("default"))) int32_t  kwfex_drv_last_status(void) { return g_drv_status; }

/* Real unmodified Wine 11.0 `dibdrv_AlphaBlend` -> `dibdrv_GetImage` + `dibdrv_BlendImage`! */
__attribute__((visibility("default")))
int32_t kwfex_drv_alpha_blend(
    int32_t w, int32_t h, int32_t stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || stride <= 0 || (uint64_t)stride * (uint64_t)h > DRV_BUF_BYTES) return 2;
  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, g_drv_dst, w, h, stride);
  init_dib32_pdev(&g_src_dc, &g_src_attr, &g_src_pdev, g_drv_src, w, h, stride);
  struct bitblt_coords dc, sc;
  fill_coords(&dc, l, t, r - l, b - t);
  fill_coords(&sc, l, t, r - l, b - t);
  BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  g_drv_calls++;
  BOOL ok = dibdrv_AlphaBlend(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, bf);
  g_drv_status = ok ? 0 : 1;
  return g_drv_status;
}

/* Real unmodified Wine 11.0 `dibdrv_StretchBlt` (1:1 BitBlt path) -> `dibdrv_GetImage` + `dibdrv_PutImage`! */
__attribute__((visibility("default")))
int32_t kwfex_drv_bitblt(
    int32_t w, int32_t h, int32_t stride,
    int32_t l, int32_t t, int32_t r, int32_t b, uint32_t rop) {
  if (w <= 0 || h <= 0 || stride <= 0 || (uint64_t)stride * (uint64_t)h > DRV_BUF_BYTES) return 2;
  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, g_drv_dst, w, h, stride);
  init_dib32_pdev(&g_src_dc, &g_src_attr, &g_src_pdev, g_drv_src, w, h, stride);
  struct bitblt_coords dc, sc;
  fill_coords(&dc, l, t, r - l, b - t);
  fill_coords(&sc, l, t, r - l, b - t);
  g_drv_calls++;
  BOOL ok = dibdrv_StretchBlt(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, rop);
  g_drv_status = ok ? 0 : 1;
  return g_drv_status;
}

/* Real unmodified Wine 11.0 `dibdrv_SelectBrush` + `dibdrv_PatBlt`! */
__attribute__((visibility("default")))
int32_t kwfex_drv_patblt(
    int32_t w, int32_t h, int32_t stride,
    int32_t l, int32_t t, int32_t r, int32_t b, uint32_t rop, uint32_t colorref) {
  if (w <= 0 || h <= 0 || stride <= 0 || (uint64_t)stride * (uint64_t)h > DRV_BUF_BYTES) return 2;
  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, g_drv_dst, w, h, stride);
  g_solid_logbrush.lbStyle = BS_SOLID;
  g_solid_logbrush.lbColor = colorref;
  g_solid_logbrush.lbHatch = 0;
  dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
  struct bitblt_coords dc;
  fill_coords(&dc, l, t, r - l, b - t);
  g_drv_calls++;
  BOOL ok = dibdrv_PatBlt(&g_dst_pdev.dev, &dc, rop);
  g_drv_status = ok ? 0 : 1;
  return g_drv_status;
}

/* Real unmodified Wine 11.0 `dibdrv_SelectPen` + `dibdrv_LineTo` (vector graphics.c)! */
__attribute__((visibility("default")))
int32_t kwfex_drv_line_to(
    int32_t w, int32_t h, int32_t stride,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint32_t pen_colorref) {
  if (w <= 0 || h <= 0 || stride <= 0 || (uint64_t)stride * (uint64_t)h > DRV_BUF_BYTES) return 2;
  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, g_drv_dst, w, h, stride);
  g_dst_attr.map_mode = MM_TEXT;
  g_dst_attr.rop_mode = R2_COPYPEN;
  g_dst_attr.cur_pos.x = x0;
  g_dst_attr.cur_pos.y = y0;
  g_solid_logpen.lopnStyle = PS_SOLID;
  g_solid_logpen.lopnWidth.x = 1;
  g_solid_logpen.lopnWidth.y = 0;
  g_solid_logpen.lopnColor = pen_colorref;
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  g_drv_calls++;
  BOOL ok = dibdrv_LineTo(&g_dst_pdev.dev, x1, y1);
  g_drv_status = ok ? 0 : 1;
  return g_drv_status;
}

/* Real unmodified Wine 11.0 `dibdrv_SelectPen` + `dibdrv_SelectBrush` + `dibdrv_Rectangle`! */
__attribute__((visibility("default")))
int32_t kwfex_drv_rectangle(
    int32_t w, int32_t h, int32_t stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    uint32_t pen_colorref, uint32_t brush_colorref) {
  if (w <= 0 || h <= 0 || stride <= 0 || (uint64_t)stride * (uint64_t)h > DRV_BUF_BYTES) return 2;
  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, g_drv_dst, w, h, stride);
  g_dst_attr.map_mode = MM_TEXT;
  g_dst_attr.rop_mode = R2_COPYPEN;
  g_dst_attr.graphics_mode = GM_COMPATIBLE;
  g_dst_attr.arc_direction = AD_COUNTERCLOCKWISE;
  g_solid_logpen.lopnStyle = PS_SOLID;
  g_solid_logpen.lopnWidth.x = 1;
  g_solid_logpen.lopnWidth.y = 0;
  g_solid_logpen.lopnColor = pen_colorref;
  g_solid_logbrush.lbStyle = BS_SOLID;
  g_solid_logbrush.lbColor = brush_colorref;
  g_solid_logbrush.lbHatch = 0;
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
  g_drv_calls++;
  BOOL ok = dibdrv_Rectangle(&g_dst_pdev.dev, l, t, r, b);
  g_drv_status = ok ? 0 : 1;
  return g_drv_status;
}

/* M1.7: 7-op composite GDI scene on a single 64x64 surface via unmodified Wine 11.0 dib_driver:
 *   1. PatBlt background  (0,0,64,64)  PATCOPY  RGB(0x08,0x10,0x20)
 *   2. Rectangle panel    (4,4,60,60)  pen=0x44ccee brush=0x554433
 *   3. Rectangle card     (12,12,36,36) pen=0xffffff brush=0xaa2211
 *   4. LineTo diag1       (4,4)->(59,59) pen=0x88ff00
 *   5. LineTo diag2       (59,4)->(4,59) pen=0x0088ff
 *   6. StretchBlt sprite  (32,16,24,24) <- src SRCCOPY
 *   7. AlphaBlend overlay (20,20,32,32) <- src (ca, af) */
__attribute__((visibility("default")))
int32_t kwfex_drv_composite_scene(uint8_t ca, uint8_t af) {
  const int32_t W = 64, H = 64, ST = 256;
  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, g_drv_dst, W, H, ST);
  init_dib32_pdev(&g_src_dc, &g_src_attr, &g_src_pdev, g_drv_src, W, H, ST);
  g_dst_attr.map_mode = MM_TEXT;
  g_dst_attr.rop_mode = R2_COPYPEN;
  g_dst_attr.graphics_mode = GM_COMPATIBLE;
  g_dst_attr.arc_direction = AD_COUNTERCLOCKWISE;
  g_solid_logpen.lopnStyle = PS_SOLID;
  g_solid_logpen.lopnWidth.x = 1;
  g_solid_logpen.lopnWidth.y = 0;
  g_solid_logbrush.lbStyle = BS_SOLID;
  g_solid_logbrush.lbHatch = 0;

  struct bitblt_coords dc, sc;
  BOOL ok = TRUE;
  g_solid_logbrush.lbColor = 0x00201008u; /* RGB(0x08,0x10,0x20) */
  dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
  fill_coords(&dc, 0, 0, W, H);
  ok = ok && dibdrv_PatBlt(&g_dst_pdev.dev, &dc, PATCOPY);

  g_solid_logpen.lopnColor = 0x00eecc44u;   /* RGB(0x44,0xcc,0xee) */
  g_solid_logbrush.lbColor = 0x00334455u;   /* RGB(0x55,0x44,0x33) */
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
  ok = ok && dibdrv_Rectangle(&g_dst_pdev.dev, 4, 4, 60, 60);

  g_solid_logpen.lopnColor = 0x00ffffffu;
  g_solid_logbrush.lbColor = 0x001122aau;   /* RGB(0xaa,0x22,0x11) */
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
  ok = ok && dibdrv_Rectangle(&g_dst_pdev.dev, 12, 12, 36, 36);

  g_solid_logpen.lopnColor = 0x0000ff88u;   /* RGB(0x88,0xff,0x00) */
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  g_dst_attr.cur_pos.x = 4; g_dst_attr.cur_pos.y = 4;
  ok = ok && dibdrv_LineTo(&g_dst_pdev.dev, 59, 59);

  g_solid_logpen.lopnColor = 0x00ff8800u;   /* RGB(0x00,0x88,0xff) */
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  g_dst_attr.cur_pos.x = 59; g_dst_attr.cur_pos.y = 4;
  ok = ok && dibdrv_LineTo(&g_dst_pdev.dev, 4, 59);

  fill_coords(&dc, 32, 16, 24, 24);
  fill_coords(&sc, 32, 16, 24, 24);
  ok = ok && dibdrv_StretchBlt(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, SRCCOPY);

  fill_coords(&dc, 20, 20, 32, 32);
  fill_coords(&sc, 20, 20, 32, 32);
  BLENDFUNCTION bf = { 0, 0, ca, af };
  ok = ok && dibdrv_AlphaBlend(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, bf);

  g_drv_calls += 7u;
  g_drv_status = ok ? 0 : 1;
  return ok ? 7 : -1;
}

/* M1.10: Direct Linux-MM `mem1` pixel integration via `primitive_funcs` -> `KPF1` `192B`.
 * ZERO pixel bytes enter mem0 during `kwfex_drv_composite_scene_lmm`! */
__attribute__((import_module("kwfex_lmm"), import_name("kpf1_commit")))
extern int32_t kwfex_lmm_kpf1_commit(const void *req_mem0, const RECT *rects_mem0, uint32_t num_rects);

static primitive_funcs g_lmm_funcs_8888;
static int32_t  g_lmm_fault = 0;
static uint32_t g_lmm_commits = 0u;
static int32_t  g_lmm_step = 0;

/* Optional metadata-only capture. The wire records contain no pixel bytes:
 * each is a KPF1 header followed by space for 256 RECTs. rects_va stays zero;
 * the consumer supplies the local RECTs separately. A negative slot means
 * normal synchronous import dispatch. No import is made while capturing. */
typedef struct {
  kwfex_dibdrv_prim_req_v1 req;
  RECT rects[256];
} drv_capture_record_v1;
_Static_assert(sizeof(RECT) == 16u, "capture RECT must be 16 bytes");
_Static_assert(offsetof(drv_capture_record_v1, rects) == 192u, "capture RECT offset");
_Static_assert(sizeof(drv_capture_record_v1) == 4288u, "capture record size");
static _Alignas(16) kwfex_dibdrv_drv_req_v1 g_capture_inputs[2];
static _Alignas(16) drv_capture_record_v1 g_capture_outputs[2];
static int g_capture_slot = -1;
static int g_capture_emitted;

static void lmm_fill_base_req(kwfex_dibdrv_prim_req_v1 *q, uint32_t op, const dib_info *dst, const dib_info *src) {
  memset(q, 0, sizeof(*q));
  q->magic = KWFEX_DIBDRV_PRIM_MAGIC;
  q->version = KWFEX_DIBDRV_PRIM_VERSION;
  q->op = op;
  q->fmt_id = KWFEX_DIB_FMT_8888;
  q->dst.bits_va = (uint64_t)(uintptr_t)dst->bits.ptr;
  q->dst.width = dst->width;
  q->dst.height = dst->height;
  q->dst.stride = dst->stride;
  q->dst.bit_count = 32u;
  q->dst.fmt_id = KWFEX_DIB_FMT_8888;
  if (src) {
    q->src.bits_va = (uint64_t)(uintptr_t)src->bits.ptr;
    q->src.width = src->width;
    q->src.height = src->height;
    q->src.stride = src->stride;
    q->src.bit_count = 32u;
    q->src.fmt_id = KWFEX_DIB_FMT_8888;
  }
}

static void lmm_submit_batch(kwfex_dibdrv_prim_req_v1 *q, const RECT *rcs, int num) {
  if (g_lmm_fault != 0 || num <= 0) return;
  if (g_capture_slot >= 0) {
    /* Exactly one batch per input. Do not split, and never call the old
     * import on an unexpected path. Failed captures are erased at exit. */
    if (g_capture_emitted || !rcs || num > 256) {
      g_lmm_fault = KWFEX_DIB_ST_EINVAL;
      return;
    }
    q->num_rects = (uint32_t)num;
    drv_capture_record_v1 *out = &g_capture_outputs[g_capture_slot];
    out->req = *q;
    memcpy(out->rects, rcs, (size_t)num * sizeof(*rcs));
    g_capture_emitted = 1;
    g_lmm_commits++;
    return;
  }
  int idx = 0;
  while (idx < num && g_lmm_fault == 0) {
    int n = num - idx;
    if (n > 256) n = 256;
    q->num_rects = (uint32_t)n;
    g_lmm_commits++;
    const int32_t rc = kwfex_lmm_kpf1_commit(q, rcs + idx, (uint32_t)n);
    if (rc != 0) g_lmm_fault = rc;
    idx += n;
  }
}

static void lmm_solid_rects(const dib_info *dib, int num, const RECT *rc, DWORD and_m, DWORD xor_m) {
  kwfex_dibdrv_prim_req_v1 q;
  lmm_fill_base_req(&q, KWFEX_DIB_OP_SOLID_RECTS, dib, NULL);
  q.and_mask = and_m;
  q.xor_mask = xor_m;
  lmm_submit_batch(&q, rc, num);
}

static void lmm_solid_line(const dib_info *dib, const POINT *start, const struct line_params *params,
                           DWORD and_m, DWORD xor_m) {
  if (g_lmm_fault != 0 || !params || params->length == 0u) return;
  RECT batch[256];
  int count = 0;
  int x = start->x, y = start->y;
  int err = params->err_start;
  int major_dx = params->x_major ? params->x_inc : 0;
  int major_dy = params->x_major ? 0 : params->y_inc;
  int minor_dx = params->x_major ? 0 : params->x_inc;
  int minor_dy = params->x_major ? params->y_inc : 0;
  kwfex_dibdrv_prim_req_v1 q;
  lmm_fill_base_req(&q, KWFEX_DIB_OP_SOLID_RECTS, dib, NULL);
  q.and_mask = and_m;
  q.xor_mask = xor_m;
  for (unsigned int i = 0u; i < params->length; ++i) {
    batch[count].left = x;
    batch[count].top = y;
    batch[count].right = x + 1;
    batch[count].bottom = y + 1;
    count++;
    if (count == 256) {
      lmm_submit_batch(&q, batch, count);
      count = 0;
      if (g_lmm_fault != 0) return;
    }
    if (err + params->bias > 0) {
      x += minor_dx; y += minor_dy;
      err += params->err_add_1;
    } else {
      err += params->err_add_2;
    }
    x += major_dx; y += major_dy;
  }
  if (count > 0) lmm_submit_batch(&q, batch, count);
}

static void lmm_copy_rect(const dib_info *dst, const RECT *rc, const dib_info *src,
                          const POINT *origin, int rop2, int overlap) {
  (void)overlap;
  if (g_lmm_fault != 0) return;
  if (rop2 != R2_COPYPEN) { g_lmm_fault = 1; return; }
  kwfex_dibdrv_prim_req_v1 q;
  lmm_fill_base_req(&q, KWFEX_DIB_OP_COPY_RECT, dst, src);
  q.offset_x = origin->x - rc->left;
  q.offset_y = origin->y - rc->top;
  q.rop2 = rop2;
  lmm_submit_batch(&q, rc, 1);
}

static void lmm_blend_rects(const dib_info *dst, int num, const RECT *rc, const dib_info *src,
                            const POINT *offset, BLENDFUNCTION blend) {
  kwfex_dibdrv_prim_req_v1 q;
  lmm_fill_base_req(&q, KWFEX_DIB_OP_BLEND_RECTS, dst, src);
  q.offset_x = offset->x;
  q.offset_y = offset->y;
  q.blend_op = blend.BlendOp;
  q.blend_flags = blend.BlendFlags;
  q.const_alpha = blend.SourceConstantAlpha;
  q.alpha_fmt = blend.AlphaFormat;
  lmm_submit_batch(&q, rc, num);
}

/* The table contains only fixed function pointers. LMM entrypoints share the
 * same overrides for the lifetime of this Wasm instance; per-call DC, fault
 * and drawing state remains separate from the table. Like the existing LMM
 * globals, initialization requires the instance's synchronous dispatch. */
static void init_lmm_funcs_8888(void) {
  static int initialized;
  if (initialized) return;
  g_lmm_funcs_8888 = funcs_8888;
  g_lmm_funcs_8888.solid_rects = lmm_solid_rects;
  g_lmm_funcs_8888.solid_line  = lmm_solid_line;
  g_lmm_funcs_8888.copy_rect   = lmm_copy_rect;
  g_lmm_funcs_8888.blend_rects = lmm_blend_rects;
  initialized = 1;
}

__attribute__((visibility("default")))
uint32_t kwfex_drv_lmm_commits(void) { return g_lmm_commits; }

__attribute__((visibility("default")))
int32_t kwfex_drv_lmm_fault(void) { return g_lmm_fault; }

__attribute__((visibility("default")))
int32_t kwfex_drv_lmm_step(void) { return g_lmm_step; }

/* Runs ALL 7 unmodified Wine 11.0 dib_driver ops with pixel buffers strictly in Linux-MM mem1! */
__attribute__((visibility("default")))
int32_t kwfex_drv_composite_scene_lmm(uint64_t dst_va, uint64_t src_va, uint8_t ca, uint8_t af) {
  const int32_t W = 64, H = 64, ST = 256;
  init_lmm_funcs_8888();
  g_lmm_fault = 0;
  g_lmm_commits = 0u;
  g_lmm_step = 0;

  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, (uint8_t *)(uintptr_t)dst_va, W, H, ST);
  init_dib32_pdev(&g_src_dc, &g_src_attr, &g_src_pdev, (uint8_t *)(uintptr_t)src_va, W, H, ST);
  /* Override ONLY dst vtable: Wine bitblt.c:836 set_color_info() checks `src->funcs == &funcs_8888`
   * to keep BI_RGB instead of BI_BITFIELDS (required by AC_SRC_ALPHA in dibdrv_BlendImage!). */
  g_dst_pdev.dib.funcs = &g_lmm_funcs_8888;
  g_dst_attr.map_mode = MM_TEXT;
  g_dst_attr.rop_mode = R2_COPYPEN;
  g_dst_attr.graphics_mode = GM_COMPATIBLE;
  g_dst_attr.arc_direction = AD_COUNTERCLOCKWISE;
  g_solid_logpen.lopnStyle = PS_SOLID;
  g_solid_logpen.lopnWidth.x = 1;
  g_solid_logpen.lopnWidth.y = 0;
  g_solid_logbrush.lbStyle = BS_SOLID;
  g_solid_logbrush.lbHatch = 0;

  struct bitblt_coords dc, sc;
  BOOL ok = TRUE;
  g_lmm_step = 1;
  g_solid_logbrush.lbColor = 0x00201008u;
  dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
  fill_coords(&dc, 0, 0, W, H);
  ok = dibdrv_PatBlt(&g_dst_pdev.dev, &dc, PATCOPY);
  if (g_lmm_fault != 0) return g_lmm_fault;
  if (!ok) return -(100 + g_lmm_step);

  g_lmm_step = 2;
  g_solid_logpen.lopnColor = 0x00eecc44u;
  g_solid_logbrush.lbColor = 0x00334455u;
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
  ok = dibdrv_Rectangle(&g_dst_pdev.dev, 4, 4, 60, 60);
  if (g_lmm_fault != 0) return g_lmm_fault;
  if (!ok) return -(100 + g_lmm_step);

  g_lmm_step = 3;
  g_solid_logpen.lopnColor = 0x00ffffffu;
  g_solid_logbrush.lbColor = 0x001122aau;
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
  ok = dibdrv_Rectangle(&g_dst_pdev.dev, 12, 12, 36, 36);
  if (g_lmm_fault != 0) return g_lmm_fault;
  if (!ok) return -(100 + g_lmm_step);

  g_lmm_step = 4;
  g_solid_logpen.lopnColor = 0x0000ff88u;
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  g_dst_attr.cur_pos.x = 4; g_dst_attr.cur_pos.y = 4;
  ok = dibdrv_LineTo(&g_dst_pdev.dev, 59, 59);
  if (g_lmm_fault != 0) return g_lmm_fault;
  if (!ok) return -(100 + g_lmm_step);

  g_lmm_step = 5;
  g_solid_logpen.lopnColor = 0x00ff8800u;
  dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
  g_dst_attr.cur_pos.x = 59; g_dst_attr.cur_pos.y = 4;
  ok = dibdrv_LineTo(&g_dst_pdev.dev, 4, 59);
  if (g_lmm_fault != 0) return g_lmm_fault;
  if (!ok) return -(100 + g_lmm_step);

  g_lmm_step = 6;
  fill_coords(&dc, 32, 16, 24, 24);
  fill_coords(&sc, 32, 16, 24, 24);
  ok = dibdrv_StretchBlt(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, SRCCOPY);
  if (g_lmm_fault != 0) return g_lmm_fault;
  if (!ok) return -(100 + g_lmm_step);

  g_lmm_step = 7;
  fill_coords(&dc, 20, 20, 32, 32);
  fill_coords(&sc, 20, 20, 32, 32);
  BLENDFUNCTION bf = { 0, 0, ca, af };
  ok = dibdrv_AlphaBlend(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, bf);
  if (g_lmm_fault != 0) return g_lmm_fault;
  if (!ok) return -(100 + g_lmm_step);

  return 7;
}

/* Hybrid-MM proof: expose private mem0 physdev address + emit pure GuestVA 192B KPF1 req (ZERO mem0 escapes!). */
__attribute__((visibility("default")))
uint64_t kwfex_drv_physdev_mem0_addr(void) {
  return (uint64_t)(uintptr_t)&g_dst_pdev;
}

__attribute__((visibility("default")))
uint8_t *kwfex_drv_kpf1_req_ptr(void) {
  return g_drv_kpf1_req;
}

__attribute__((visibility("default")))
uint8_t *kwfex_drv_kdf1_req_ptr(void) {
  return g_drv_kdf1_req;
}

/* The self-copy implementation below runs Wine's same-physdev StretchBlt.
 * Its copy_rect callback emits KPF1 with the original source offset and the
 * same GuestVA for both surfaces; the pixel provider selects copy direction. */
int32_t kwfex_drv_bitblt_overlap_lmm(
    uint64_t dst_va, int32_t w, int32_t h, int32_t stride,
    int32_t dx, int32_t dy, int32_t sx, int32_t sy,
    int32_t bw, int32_t bh, uint32_t rop);

typedef struct { int32_t w, h, stride; } drv_surface_geometry;

/* Decode exclusive 1:1 surface offsets and geometry. Check both complete
 * surface ranges before passing coordinates to Wine. */
static int drv_decode_surface_offset(const kwfex_dibdrv_drv_req_v1 *req,
                                     int32_t *dx, int32_t *dy, drv_surface_geometry *src) {
  if ((req->flags != KWFEX_KDF_FLAG_SELF_COPY &&
       req->flags != KWFEX_KDF_FLAG_SOURCE_OFFSET &&
       req->flags != KWFEX_KDF_FLAG_SOURCE_GEOMETRY) ||
      req->pen_colorref || req->brush_colorref || req->reserved0 ||
      !req->dst_va || !req->src_va ||
      req->w <= 0 || req->h <= 0 || req->stride <= 0 || (req->stride & 3) ||
      (int64_t)req->w * 4 > req->stride || req->l < 0 || req->t < 0 ||
      req->r <= req->l || req->b <= req->t || req->r > req->w || req->b > req->h)
    return 0;
  if (req->op == KWFEX_KDF_OP_BITBLT) {
    if (req->rop != UINT32_C(0x00cc0020) || req->const_alpha || req->alpha_fmt) return 0;
  } else if (req->op != KWFEX_KDF_OP_ALPHABLEND ||
             req->flags == KWFEX_KDF_FLAG_SELF_COPY || req->rop || req->alpha_fmt > 1u)
    return 0;
  unsigned int first_reserved = 2;
  src->w = req->w;
  src->h = req->h;
  src->stride = req->stride;
  if (req->flags == KWFEX_KDF_FLAG_SOURCE_GEOMETRY) {
    if (!req->reserved[2] || req->reserved[2] > INT32_MAX ||
        !req->reserved[3] || req->reserved[3] > INT32_MAX ||
        !req->reserved[4] || req->reserved[4] > INT32_MAX) return 0;
    src->w = (int32_t)req->reserved[2];
    src->h = (int32_t)req->reserved[3];
    src->stride = (int32_t)req->reserved[4];
    if ((src->stride & 3) || (int64_t)src->w * 4 > src->stride ||
        (src->w == req->w && src->h == req->h && src->stride == req->stride)) return 0;
    first_reserved = 5;
  }
  for (unsigned int i = first_reserved; i < 13; ++i)
    if (req->reserved[i]) return 0;
  /* Preserve the two's-complement representation without narrowing an
   * unsigned value to a signed value. */
  memcpy(dx, &req->reserved[0], sizeof(*dx));
  memcpy(dy, &req->reserved[1], sizeof(*dy));
  int64_t sl = (int64_t)req->l + *dx, st = (int64_t)req->t + *dy;
  int64_t sr = (int64_t)req->r + *dx, sb = (int64_t)req->b + *dy;
  uint64_t dst_span = (uint64_t)(uint32_t)req->stride * (uint32_t)req->h;
  uint64_t src_span = (uint64_t)(uint32_t)src->stride * (uint32_t)src->h;
  if (sl < 0 || st < 0 || sr > src->w || sb > src->h ||
      req->dst_va > UINT64_MAX - dst_span || req->src_va > UINT64_MAX - src_span) return 0;
  if (req->flags == KWFEX_KDF_FLAG_SELF_COPY) return req->dst_va == req->src_va;
  /* The distinct-surface Wine path builds a BITMAPINFO using signed
   * height * stride for both GetImage and AlphaBlend. Keep it in range. */
  if (dst_span > INT32_MAX || src_span > INT32_MAX ||
      (req->flags == KWFEX_KDF_FLAG_SOURCE_OFFSET && !*dx && !*dy)) return 0;
  return req->dst_va + dst_span <= req->src_va || req->src_va + src_span <= req->dst_va;
}

/* Phase 2 KDF1 (128 B) driver-level dispatch entrypoint: routes all 6 ops
 * (PATBLT, ALPHABLEND, STRETCHBLT, BITBLT, RECTANGLE, LINETO) through unmodified
 * Wine 11.0 `dib_driver` into fragmented Linux-MM `mem1` PFNs via `KPF1` (`staging=0`). */
__attribute__((visibility("default")))
int32_t kwfex_drv_dispatch_kdf1_lmm(const kwfex_dibdrv_drv_req_v1 *req) {
  if (!req || req->magic != KWFEX_DIBDRV_DRV_MAGIC || req->version != KWFEX_DIBDRV_DRV_VERSION) {
    return KWFEX_DIB_ST_EINVAL;
  }
  if (req->w <= 0 || req->h <= 0 || req->stride <= 0 || (req->stride & 3) != 0 ||
      (int64_t)req->w * 4 > (int64_t)req->stride || req->dst_va == 0u) {
    return KWFEX_DIB_ST_EINVAL;
  }
  int32_t dx = 0, dy = 0;
  drv_surface_geometry src_geom = { req->w, req->h, req->stride };
  if (req->flags == KWFEX_KDF_FLAG_SELF_COPY || req->flags == KWFEX_KDF_FLAG_SOURCE_OFFSET ||
      req->flags == KWFEX_KDF_FLAG_SOURCE_GEOMETRY) {
    if (!drv_decode_surface_offset(req, &dx, &dy, &src_geom)) return KWFEX_DIB_ST_EINVAL;
  } else if (req->flags) return KWFEX_DIB_ST_EINVAL;
  if (req->flags == KWFEX_KDF_FLAG_SELF_COPY) {
    return kwfex_drv_bitblt_overlap_lmm(req->dst_va, req->w, req->h, req->stride,
        req->l, req->t, (int32_t)((int64_t)req->l + dx), (int32_t)((int64_t)req->t + dy),
        req->r - req->l, req->b - req->t, req->rop);
  }
  const int32_t need_src = (req->op == KWFEX_KDF_OP_ALPHABLEND ||
                            req->op == KWFEX_KDF_OP_STRETCHBLT ||
                            req->op == KWFEX_KDF_OP_BITBLT);
  if (need_src && req->src_va == 0u) return KWFEX_DIB_ST_EINVAL;

  init_lmm_funcs_8888();
  g_lmm_fault = 0;
  g_lmm_commits = 0u;
  g_lmm_step = (int32_t)req->op;

  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, (uint8_t *)(uintptr_t)req->dst_va, req->w, req->h, req->stride);
  init_dib32_pdev(&g_src_dc, &g_src_attr, &g_src_pdev, (uint8_t *)(uintptr_t)req->src_va,
                  src_geom.w, src_geom.h, src_geom.stride);
  /* Override ONLY dst vtable: keep src->funcs == &funcs_8888 for Wine bitblt.c:836 BI_RGB! */
  g_dst_pdev.dib.funcs = &g_lmm_funcs_8888;
  g_dst_attr.map_mode = MM_TEXT;
  g_dst_attr.rop_mode = R2_COPYPEN;
  g_dst_attr.graphics_mode = GM_COMPATIBLE;
  g_dst_attr.arc_direction = AD_COUNTERCLOCKWISE;
  g_solid_logpen.lopnStyle = PS_SOLID;
  g_solid_logpen.lopnWidth.x = 1;
  g_solid_logpen.lopnWidth.y = 0;
  g_solid_logpen.lopnColor = req->pen_colorref;
  g_solid_logbrush.lbStyle = BS_SOLID;
  g_solid_logbrush.lbColor = req->brush_colorref;
  g_solid_logbrush.lbHatch = 0;

  struct bitblt_coords dc, sc;
  BOOL ok = FALSE;
  g_drv_calls++;
  switch (req->op) {
    case KWFEX_KDF_OP_PATBLT:
      if (req->l >= req->r || req->t >= req->b) return KWFEX_DIB_ST_EINVAL;
      dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
      fill_coords(&dc, req->l, req->t, req->r - req->l, req->b - req->t);
      ok = dibdrv_PatBlt(&g_dst_pdev.dev, &dc, req->rop);
      break;
    case KWFEX_KDF_OP_ALPHABLEND: {
      if (req->l >= req->r || req->t >= req->b) return KWFEX_DIB_ST_EINVAL;
      fill_coords(&dc, req->l, req->t, req->r - req->l, req->b - req->t);
      fill_coords(&sc, (int32_t)((int64_t)req->l + dx), (int32_t)((int64_t)req->t + dy),
                  req->r - req->l, req->b - req->t);
      BLENDFUNCTION bf = { 0, 0, req->const_alpha, req->alpha_fmt };
      ok = dibdrv_AlphaBlend(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, bf);
      break;
    }
    case KWFEX_KDF_OP_STRETCHBLT:
    case KWFEX_KDF_OP_BITBLT:
      if (req->l >= req->r || req->t >= req->b) return KWFEX_DIB_ST_EINVAL;
      fill_coords(&dc, req->l, req->t, req->r - req->l, req->b - req->t);
      fill_coords(&sc, (int32_t)((int64_t)req->l + dx), (int32_t)((int64_t)req->t + dy),
                  req->r - req->l, req->b - req->t);
      ok = dibdrv_StretchBlt(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, req->rop);
      break;
    case KWFEX_KDF_OP_RECTANGLE:
      if (req->l >= req->r || req->t >= req->b) return KWFEX_DIB_ST_EINVAL;
      dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
      dibdrv_SelectBrush(&g_dst_pdev.dev, SOLID_BRUSH_HANDLE, NULL);
      ok = dibdrv_Rectangle(&g_dst_pdev.dev, req->l, req->t, req->r, req->b);
      break;
    case KWFEX_KDF_OP_LINETO:
      dibdrv_SelectPen(&g_dst_pdev.dev, SOLID_PEN_HANDLE, NULL);
      g_dst_attr.cur_pos.x = req->l;
      g_dst_attr.cur_pos.y = req->t;
      ok = dibdrv_LineTo(&g_dst_pdev.dev, req->r, req->b);
      break;
    default:
      return KWFEX_DIB_ST_EINVAL;
  }
  if (g_lmm_fault != 0) {
    g_drv_status = g_lmm_fault;
    return g_lmm_fault;
  }
  g_drv_status = ok ? 0 : -(100 + (int32_t)req->op);
  return g_drv_status;
}

/* The bridge fills only these private metadata slots. The two input records
 * have a 128-byte stride; the two output records have a 4288-byte stride.
 * Output rects_va is zero and the RECTs follow the header at offset 192.
 * Successful capture does not invoke the pixel provider. */
__attribute__((visibility("default")))
uintptr_t kwfex_drv_capture_input_ptr(void) { return (uintptr_t)g_capture_inputs; }

__attribute__((visibility("default")))
uintptr_t kwfex_drv_capture_output_ptr(void) { return (uintptr_t)g_capture_outputs; }

static int drv_capture_supported(const kwfex_dibdrv_drv_req_v1 *req) {
  if (req->magic != KWFEX_DIBDRV_DRV_MAGIC || req->version != KWFEX_DIBDRV_DRV_VERSION ||
      req->w <= 0 || req->h <= 0 || req->stride <= 0 || (req->stride & 3) ||
      (int64_t)req->w * 4 > req->stride || !req->dst_va ||
      req->l < 0 || req->t < 0 || req->r <= req->l || req->b <= req->t ||
      req->r > req->w || req->b > req->h || req->reserved0) return 0;
  uint64_t span = (uint64_t)(uint32_t)req->stride * (uint32_t)req->h;
  if (req->dst_va > UINT64_MAX - span) return 0;
  if (req->flags == KWFEX_KDF_FLAG_SELF_COPY || req->flags == KWFEX_KDF_FLAG_SOURCE_OFFSET ||
      req->flags == KWFEX_KDF_FLAG_SOURCE_GEOMETRY) {
    int32_t dx, dy;
    drv_surface_geometry src;
    return drv_decode_surface_offset(req, &dx, &dy, &src);
  }
  if (req->flags) return 0;
  if (req->op == KWFEX_KDF_OP_PATBLT) return 1;
  if (req->op != KWFEX_KDF_OP_ALPHABLEND &&
      !((req->op == KWFEX_KDF_OP_BITBLT || req->op == KWFEX_KDF_OP_STRETCHBLT) &&
        req->rop == UINT32_C(0x00cc0020))) return 0;
  return req->src_va && req->src_va <= UINT64_MAX - span;
}

static int drv_captured_source_matches(const kwfex_dibdrv_drv_req_v1 *req,
                                        const drv_capture_record_v1 *out) {
  int32_t dx, dy;
  drv_surface_geometry src;
  if (!drv_decode_surface_offset(req, &dx, &dy, &src)) return 0;
  const kwfex_dibdrv_prim_req_v1 *q = &out->req;
  const RECT *r = &out->rects[0];
  if (q->num_rects != 1u || q->offset_x != dx || q->offset_y != dy ||
      q->dst.bits_va != req->dst_va || q->dst.width != req->w ||
      q->dst.height != req->h || q->dst.stride != req->stride ||
      q->src.bits_va != req->src_va || q->src.width != src.w ||
      q->src.height != src.h || q->src.stride != src.stride ||
      r->left != req->l || r->top != req->t || r->right != req->r || r->bottom != req->b)
    return 0;
  if (req->op == KWFEX_KDF_OP_ALPHABLEND)
    return q->op == KWFEX_DIB_OP_BLEND_RECTS && !q->rop2 && !q->blend_op && !q->blend_flags &&
           q->const_alpha == req->const_alpha && q->alpha_fmt == req->alpha_fmt;
  return q->op == KWFEX_DIB_OP_COPY_RECT && q->rop2 == R2_COPYPEN &&
         !q->blend_op && !q->blend_flags && !q->const_alpha && !q->alpha_fmt;
}

/* Capture one or two validated KDF1 requests through the original Wine
 * dispatch. Each must produce exactly one KPF1 batch. Restore the ordinary
 * dispatch state even on failure; erase all outputs on any error so a caller
 * cannot mistake an earlier slot for a successful batch. This entry requires
 * the same synchronous, single-instance dispatch discipline as the driver. */
__attribute__((visibility("default")))
int32_t kwfex_drv_capture_kdf1(uint32_t count) {
  if (g_capture_slot >= 0) return KWFEX_DIB_ST_EINVAL;
  memset(&g_capture_outputs[0].req, 0, sizeof(g_capture_outputs[0].req));
  memset(&g_capture_outputs[1].req, 0, sizeof(g_capture_outputs[1].req));
  if (count == 0u || count > 2u) {
    memset(g_capture_outputs, 0, sizeof(g_capture_outputs));
    return KWFEX_DIB_ST_EINVAL;
  }
  for (uint32_t i = 0; i < count; ++i) {
    if (!drv_capture_supported(&g_capture_inputs[i])) {
      memset(g_capture_outputs, 0, sizeof(g_capture_outputs));
      return KWFEX_DIB_ST_EINVAL;
    }
  }

  int32_t saved_fault = g_lmm_fault, saved_step = g_lmm_step, saved_status = g_drv_status;
  uint32_t saved_commits = g_lmm_commits, saved_calls = g_drv_calls;
  int32_t rc = KWFEX_DIB_ST_OK;
  for (uint32_t i = 0; i < count; ++i) {
    g_capture_slot = (int)i;
    g_capture_emitted = 0;
    rc = kwfex_drv_dispatch_kdf1_lmm(&g_capture_inputs[i]);
    if (rc == KWFEX_DIB_ST_OK && g_capture_emitted &&
        (g_capture_inputs[i].flags == KWFEX_KDF_FLAG_SOURCE_GEOMETRY ||
         (g_capture_inputs[i].flags == KWFEX_KDF_FLAG_SOURCE_OFFSET &&
          g_capture_inputs[i].op == KWFEX_KDF_OP_ALPHABLEND)) &&
        !drv_captured_source_matches(&g_capture_inputs[i], &g_capture_outputs[i]))
      rc = KWFEX_DIB_ST_EINVAL;
    if (rc != KWFEX_DIB_ST_OK || !g_capture_emitted || g_lmm_commits != 1u) {
      if (rc == KWFEX_DIB_ST_OK) rc = KWFEX_DIB_ST_EINVAL;
      break;
    }
  }
  g_capture_slot = -1;
  g_capture_emitted = 0;
  g_lmm_fault = saved_fault;
  g_lmm_step = saved_step;
  g_lmm_commits = saved_commits;
  g_drv_status = saved_status;
  g_drv_calls = saved_calls;
  if (rc != KWFEX_DIB_ST_OK) memset(g_capture_outputs, 0, sizeof(g_capture_outputs));
  return rc;
}

/* The direct Wasm route accepts only the canonical single-rectangle subset.
 * Validate the entire wire record before publishing a captured plan. */
static int drv_single_request_valid(const kwfex_dibdrv_drv_req_v1 *req,
                                    int32_t *dx, int32_t *dy, drv_surface_geometry *src) {
  *dx = *dy = 0;
  src->w = req->w;
  src->h = req->h;
  src->stride = req->stride;
  if (!drv_capture_supported(req) || req->reserved0) return 0;
  unsigned int first_reserved = 0;
  if (req->flags == KWFEX_KDF_FLAG_SELF_COPY || req->flags == KWFEX_KDF_FLAG_SOURCE_OFFSET ||
      req->flags == KWFEX_KDF_FLAG_SOURCE_GEOMETRY) {
    first_reserved = req->flags == KWFEX_KDF_FLAG_SOURCE_GEOMETRY ? 5 : 2;
    if (!drv_decode_surface_offset(req, dx, dy, src)) return 0;
  }
  for (unsigned int i = first_reserved; i < 13; ++i)
    if (req->reserved[i]) return 0;

  if (req->op == KWFEX_KDF_OP_PATBLT)
    return !req->flags && !req->src_va && req->rop == UINT32_C(0x00f00021) &&
           !req->pen_colorref && !(req->brush_colorref & UINT32_C(0xff000000)) &&
           !req->const_alpha && !req->alpha_fmt;

  if (req->pen_colorref || req->brush_colorref) return 0;
  if (req->op == KWFEX_KDF_OP_ALPHABLEND) {
    if ((req->flags && req->flags != KWFEX_KDF_FLAG_SOURCE_OFFSET &&
         req->flags != KWFEX_KDF_FLAG_SOURCE_GEOMETRY) ||
        req->rop || req->alpha_fmt > 1u) return 0;
  } else {
    if ((req->op != KWFEX_KDF_OP_BITBLT && req->op != KWFEX_KDF_OP_STRETCHBLT) ||
        req->rop != UINT32_C(0x00cc0020) || req->const_alpha || req->alpha_fmt) return 0;
  }

  if (req->flags == KWFEX_KDF_FLAG_SELF_COPY || req->flags == KWFEX_KDF_FLAG_SOURCE_OFFSET ||
      req->flags == KWFEX_KDF_FLAG_SOURCE_GEOMETRY)
    return 1; /* Complete range and flag checks were performed above. */
  if (req->flags) return 0;
  uint64_t span = (uint64_t)(uint32_t)req->stride * (uint32_t)req->h;
  if (!req->src_va || req->src_va > UINT64_MAX - span) return 0;
  /* A non-self plan must have disjoint surface ranges. */
  return req->dst_va + span <= req->src_va || req->src_va + span <= req->dst_va;
}

static void drv_single_surface(kwfex_dibdrv_surface_va_v1 *surface, uint64_t va,
                               drv_surface_geometry geom) {
  surface->bits_va = va;
  surface->width = geom.w;
  surface->height = geom.h;
  surface->stride = geom.stride;
  surface->bit_count = 32u;
  surface->fmt_id = KWFEX_DIB_FMT_8888;
}

/* Plan metadata only. The bridge owns the input slot and checks its separation
 * from guest scratch. No pixel provider is called. On failure no output slot
 * contains a valid plan. */
__attribute__((visibility("default")))
int32_t kwfex_drv_plan_single(void) {
  if (g_capture_slot >= 0) return KWFEX_DIB_ST_EINVAL;
  const kwfex_dibdrv_drv_req_v1 *req = &g_capture_inputs[0];
  drv_surface_geometry dst_geom = { req->w, req->h, req->stride }, src_geom;
  int32_t dx, dy;
  int32_t rc = KWFEX_DIB_ST_EINVAL;
  if (!drv_single_request_valid(req, &dx, &dy, &src_geom)) goto fail;
  rc = kwfex_drv_capture_kdf1(1u);
  if (rc != KWFEX_DIB_ST_OK) goto fail;

  const drv_capture_record_v1 *out = &g_capture_outputs[0];
  const RECT *rect = &out->rects[0];
  const kwfex_dibdrv_prim_req_v1 *actual = &out->req;
  kwfex_dibdrv_prim_req_v1 expected;
  memset(&expected, 0, sizeof(expected));
  expected.magic = KWFEX_DIBDRV_PRIM_MAGIC;
  expected.version = KWFEX_DIBDRV_PRIM_VERSION;
  expected.fmt_id = KWFEX_DIB_FMT_8888;
  expected.num_rects = 1u;
  drv_single_surface(&expected.dst, req->dst_va, dst_geom);
  if (req->op == KWFEX_KDF_OP_PATBLT) {
    expected.op = KWFEX_DIB_OP_SOLID_RECTS;
    /* Use Wine's existing COLORREF conversion for the metadata comparison. */
    expected.xor_mask = funcs_8888.colorref_to_pixel(&g_dst_pdev.dib, req->brush_colorref);
  } else {
    drv_single_surface(&expected.src, req->src_va, src_geom);
    if (req->op == KWFEX_KDF_OP_ALPHABLEND) {
      expected.op = KWFEX_DIB_OP_BLEND_RECTS;
      expected.offset_x = dx;
      expected.offset_y = dy;
      expected.const_alpha = req->const_alpha;
      expected.alpha_fmt = req->alpha_fmt;
    } else {
      expected.op = KWFEX_DIB_OP_COPY_RECT;
      expected.offset_x = dx;
      expected.offset_y = dy;
      expected.rop2 = R2_COPYPEN;
    }
  }
  if (memcmp(actual, &expected, sizeof(expected)) != 0 || rect->left != req->l ||
      rect->top != req->t || rect->right != req->r || rect->bottom != req->b) {
    rc = KWFEX_DIB_ST_EINVAL;
    goto fail;
  }
  return KWFEX_DIB_ST_OK;

fail:
  memset(g_capture_outputs, 0, sizeof(g_capture_outputs));
  return rc;
}

/* Phase 2: Real unmodified Wine 11.0 `dibdrv_StretchBlt` with arbitrary src/dst rects
 * (covers scale-up & scale-down on standalone mem0 where pixel ops stay inside mem0). */
__attribute__((visibility("default")))
int32_t kwfex_drv_stretchblt_mem0(
    int32_t w, int32_t h, int32_t stride,
    int32_t dx, int32_t dy, int32_t dw, int32_t dh,
    int32_t sx, int32_t sy, int32_t sw, int32_t sh, uint32_t rop) {
  if (w <= 0 || h <= 0 || stride <= 0 || (uint64_t)stride * (uint64_t)h > DRV_BUF_BYTES) return 2;
  if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) return 2;
  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, g_drv_dst, w, h, stride);
  init_dib32_pdev(&g_src_dc, &g_src_attr, &g_src_pdev, g_drv_src, w, h, stride);
  struct bitblt_coords dc, sc;
  fill_coords(&dc, dx, dy, dw, dh);
  fill_coords(&sc, sx, sy, sw, sh);
  g_drv_calls++;
  BOOL ok = dibdrv_StretchBlt(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, rop);
  g_drv_status = ok ? 0 : 1;
  return g_drv_status;
}

/* Phase 2: 1:1 self-overlapping `dibdrv_StretchBlt` (`dst_va == src_va`) directly into
 * fragmented Linux-MM `mem1` PFNs via `KPF1` directional copy_rect (`staging=0`). */
__attribute__((visibility("default")))
int32_t kwfex_drv_bitblt_overlap_lmm(
    uint64_t dst_va, int32_t w, int32_t h, int32_t stride,
    int32_t dx, int32_t dy, int32_t sx, int32_t sy,
    int32_t bw, int32_t bh, uint32_t rop) {
  if (dst_va == 0u || w <= 0 || h <= 0 || stride <= 0 || (stride & 3) != 0 || bw <= 0 || bh <= 0) return 2;
  init_lmm_funcs_8888();
  g_lmm_fault = 0;
  g_lmm_commits = 0u;
  g_lmm_step = KWFEX_KDF_OP_BITBLT;
  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, (uint8_t *)(uintptr_t)dst_va, w, h, stride);
  g_dst_pdev.dib.funcs = &g_lmm_funcs_8888;
  g_dst_attr.map_mode = MM_TEXT;
  g_dst_attr.rop_mode = R2_COPYPEN;
  struct bitblt_coords dc, sc;
  fill_coords(&dc, dx, dy, bw, bh);
  fill_coords(&sc, sx, sy, bw, bh);
  g_drv_calls++;
  BOOL ok = dibdrv_StretchBlt(&g_dst_pdev.dev, &dc, &g_dst_pdev.dev, &sc, rop);
  if (g_lmm_fault != 0) {
    g_drv_status = g_lmm_fault;
    return g_lmm_fault;
  }
  g_drv_status = ok ? 0 : -(100 + KWFEX_KDF_OP_BITBLT);
  return g_drv_status;
}

__attribute__((visibility("default")))
uint32_t kwfex_drv_build_kpf1_req(
    uint32_t op, int32_t w, int32_t h, int32_t stride,
    uint64_t dst_va, uint64_t src_va,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t and_mask, uint32_t xor_mask) {
  kwfex_dibdrv_prim_req_v1 *q = (kwfex_dibdrv_prim_req_v1 *)g_drv_kpf1_req;
  memset(q, 0, sizeof(*q));
  q->magic = KWFEX_DIBDRV_PRIM_MAGIC;
  q->version = KWFEX_DIBDRV_PRIM_VERSION;
  q->op = op;
  q->fmt_id = KWFEX_DIB_FMT_8888;
  q->and_mask = and_mask;
  q->xor_mask = xor_mask;
  q->const_alpha = const_alpha;
  q->alpha_fmt = alpha_fmt;
  q->dst.bits_va = dst_va;
  q->dst.width = w;
  q->dst.height = h;
  q->dst.stride = stride;
  q->dst.bit_count = 32u;
  q->dst.fmt_id = KWFEX_DIB_FMT_8888;
  q->src.bits_va = src_va;
  q->src.width = w;
  q->src.height = h;
  q->src.stride = stride;
  q->src.bit_count = 32u;
  q->src.fmt_id = KWFEX_DIB_FMT_8888;
  return (uint32_t)sizeof(*q);
}

/* Explicit non-env trap forwarders for the 12 irreducible Win32u reverse callbacks
 * so wine-dibdrv-core-w64.wasm keeps env_imports=0 and wasi_imports=0 while still
 * failing loudly if any unexpected Win32u callback is ever invoked (trapHits=0). */
#define KWFEX_TRAP_IMP(nm) __attribute__((import_module("kwfex_win32u_trap"), import_name(nm)))
KWFEX_TRAP_IMP("GDI_GetObjPtr") extern void *kwfex_trap_GDI_GetObjPtr(HGDIOBJ, DWORD);
KWFEX_TRAP_IMP("GDI_ReleaseObj") extern void kwfex_trap_GDI_ReleaseObj(HGDIOBJ);
KWFEX_TRAP_IMP("NtGdiCombineRgn") extern INT kwfex_trap_NtGdiCombineRgn(HRGN, HRGN, HRGN, INT);
KWFEX_TRAP_IMP("NtGdiCreateEllipticRgn") extern HRGN kwfex_trap_NtGdiCreateEllipticRgn(INT, INT, INT, INT);
KWFEX_TRAP_IMP("NtGdiCreateRectRgn") extern HRGN kwfex_trap_NtGdiCreateRectRgn(INT, INT, INT, INT);
KWFEX_TRAP_IMP("NtGdiCreateRoundRectRgn") extern HRGN kwfex_trap_NtGdiCreateRoundRectRgn(INT, INT, INT, INT, INT, INT);
KWFEX_TRAP_IMP("NtGdiDeleteObjectApp") extern BOOL kwfex_trap_NtGdiDeleteObjectApp(HANDLE);
KWFEX_TRAP_IMP("NtGdiGetGlyphOutline") extern ULONG kwfex_trap_NtGdiGetGlyphOutline(HDC, UINT, UINT, GLYPHMETRICS *, ULONG, void *, const MAT2 *, BOOL);
KWFEX_TRAP_IMP("NtGdiOffsetRgn") extern INT kwfex_trap_NtGdiOffsetRgn(HRGN, INT, INT);
KWFEX_TRAP_IMP("add_rect_to_region") extern BOOL kwfex_trap_add_rect_to_region(HRGN, const RECT *);
KWFEX_TRAP_IMP("create_polypolygon_region") extern HRGN kwfex_trap_create_polypolygon_region(const POINT *, const INT *, INT, INT, const RECT *);
KWFEX_TRAP_IMP("free_gdi_path") extern void kwfex_trap_free_gdi_path(struct gdi_path *);

void *GDI_GetObjPtr(HGDIOBJ h, DWORD t) { return kwfex_trap_GDI_GetObjPtr(h, t); }
void GDI_ReleaseObj(HGDIOBJ h) { kwfex_trap_GDI_ReleaseObj(h); }
INT NtGdiCombineRgn(HRGN d, HRGN s1, HRGN s2, INT m) { return kwfex_trap_NtGdiCombineRgn(d, s1, s2, m); }
HRGN NtGdiCreateEllipticRgn(INT l, INT t, INT r, INT b) { return kwfex_trap_NtGdiCreateEllipticRgn(l, t, r, b); }
HRGN NtGdiCreateRectRgn(INT l, INT t, INT r, INT b) { return kwfex_trap_NtGdiCreateRectRgn(l, t, r, b); }
HRGN NtGdiCreateRoundRectRgn(INT l, INT t, INT r, INT b, INT ew, INT eh) { return kwfex_trap_NtGdiCreateRoundRectRgn(l, t, r, b, ew, eh); }
BOOL NtGdiDeleteObjectApp(HANDLE o) { return kwfex_trap_NtGdiDeleteObjectApp(o); }
ULONG NtGdiGetGlyphOutline(HDC hdc, UINT ch, UINT fmt, GLYPHMETRICS *gm, ULONG sz, void *buf, const MAT2 *mat, BOOL ir) { return kwfex_trap_NtGdiGetGlyphOutline(hdc, ch, fmt, gm, sz, buf, mat, ir); }
INT NtGdiOffsetRgn(HRGN h, INT x, INT y) { return kwfex_trap_NtGdiOffsetRgn(h, x, y); }
BOOL add_rect_to_region(HRGN h, const RECT *r) { return kwfex_trap_add_rect_to_region(h, r); }
HRGN create_polypolygon_region(const POINT *p, const INT *c, INT n, INT m, const RECT *clip) { return kwfex_trap_create_polypolygon_region(p, c, n, m, clip); }
void free_gdi_path(struct gdi_path *p) { kwfex_trap_free_gdi_path(p); }
