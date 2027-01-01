/* SPDX-License-Identifier: MIT
 * Wine 11.0 x86-64 ABI 10 M1 `primitive_funcs` vtable provider routing
 * `funcs_8888.{solid_rects, copy_rect, blend_rects}` through C2 #118's
 * unmodified kernel binary (artifact 18316168022, RAX=0x40004b57,
 * RCX=0x4b564b32, arm=2, op=1 envelope).
 *
 * Tagged with KWFEX_WINE_C2_VTABLE_MAGIC_A0 ("WVTBL888") using H3 #111's
 * exact 192-byte kwfex_dibdrv_prim_req_v1 ("KPF1") wire layout.
 */
#include "kwfex_dibdrv_prim_contract_v1.h"

#include <stdint.h>

#if defined(KWFEX_WINE_SELECTIVE_DRIVER) && KWFEX_WINE_SELECTIVE_DRIVER == 1 && \
    (!defined(KWFEX_WINE_KDF1_PROVIDER) || KWFEX_WINE_KDF1_PROVIDER != 1 || \
     !defined(KWFEX_WINE_DIRECT_DRIVER) || KWFEX_WINE_DIRECT_DRIVER != 1)
#error "KWFEX_WINE_SELECTIVE_DRIVER requires the direct KDF1 provider"
#endif

#if defined(KWFEX_WINE_KDF1_PROVIDER) && KWFEX_WINE_KDF1_PROVIDER == 1
#include "kwfex_dibdrv_driver_contract_v1.h"
#include <stdlib.h>
#include <string.h>
#endif

#define C2_CPUID_LEAF_RAX      0x40004b57ULL
#define C2_CPUID_LEAF_RCX      0x4b564b32ULL
#define C2_TRANSPORT_ARM       2ULL
#define C2_OP_ENVELOPE         1ULL
#define KWFEX_FT_CALL_MAGIC    0x4b574654U
#define KWFEX_FT_CALL_VERSION  1U

struct c2_call_envelope_v {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t args_bytes;
    uint64_t args_va;
    uint64_t result_va;
};

struct c2_vtable_args40 {
    uint64_t magic;    /* a0: WVTBL888 or KDF1 tag */
    uint64_t req_va;   /* a1: KPF1 request or contiguous KDF1 records */
    uint64_t rects_va; /* a2: KPF1 RECTs or separate KDF1 RECT scratch */
    uint32_t num_rects;/* a3: KPF1 count, or 0 (single KDF1) / KDF1 count */
    uint32_t op;       /* a4: KPF1 op, or 0 for KDF1 */
    uint64_t flags;    /* a5: KPF1 flags, or 0 for KDF1 */
};

_Static_assert(sizeof(struct c2_call_envelope_v) == 32, "envelope must be 32 bytes");
_Static_assert(sizeof(struct c2_vtable_args40) == 40, "args40 must be 40 bytes");

#if defined(KWFEX_WINE_KDF1_PROVIDER) && KWFEX_WINE_KDF1_PROVIDER == 1 && \
    defined(KWFEX_WINE_DIRECT_DRIVER) && KWFEX_WINE_DIRECT_DRIVER == 1
static __thread uint64_t g_last_restart_rip;
#else
static uint64_t g_last_restart_rip = 0;
#endif

uint64_t kwfex_wine_vtable_get_last_rip(void) {
    return g_last_restart_rip;
}

/* Both tags use the same C2 CPUID envelope and register convention. */
static int32_t c2_submit_args(const struct c2_vtable_args40 *args) {
    struct c2_call_envelope_v env;
    uint64_t status_out = 0;

    env.magic = KWFEX_FT_CALL_MAGIC;
    env.version = KWFEX_FT_CALL_VERSION;
    env.op = (uint32_t)C2_OP_ENVELOPE;
    env.args_bytes = (uint32_t)sizeof(*args);
    env.args_va = (uint64_t)(uintptr_t)args;
    env.result_va = (uint64_t)(uintptr_t)&status_out;

    uint64_t call_rip = 0;
    __asm__ volatile("leaq 1f(%%rip), %0\n1:" : "=r"(call_rip));
    g_last_restart_rip = call_rip;

    register uint64_t rax __asm__("rax") = C2_CPUID_LEAF_RAX;
    register uint64_t rbx __asm__("rbx") = C2_OP_ENVELOPE;
    register uint64_t rcx __asm__("rcx") = C2_CPUID_LEAF_RCX;
    register uint64_t rdx __asm__("rdx") = (uint64_t)(uintptr_t)&env;
    register uint64_t rsi __asm__("rsi") = (uint64_t)(uintptr_t)&status_out;
    register uint64_t rdi __asm__("rdi") = C2_TRANSPORT_ARM;
    register uint64_t r8  __asm__("r8")  = 0ULL;
    register uint64_t r9  __asm__("r9")  = 0ULL;
    register uint64_t r10 __asm__("r10") = 0ULL;

    __asm__ volatile(
        "cpuid"
        : "+r"(rax), "+r"(rbx), "+r"(rcx), "+r"(rdx),
          "+r"(rsi), "+r"(rdi), "+r"(r8), "+r"(r9), "+r"(r10)
        :
        : "r11", "memory", "cc");

    if (rdx != 1ULL) {
        return KWFEX_DIB_ST_FALLBACK;
    }
    return (int32_t)(uint32_t)(rax & 0xffffffffULL);
}

#if defined(KWFEX_WINE_KDF1_PROVIDER) && KWFEX_WINE_KDF1_PROVIDER == 1
/* KDF1 reconstructs canonical top-down 8888 surfaces; accept only the exact
 * subset it can represent. Multiple records are supported only for blends.
 * The per-thread guest scratch is exclusively for up to 256 RECTs and is
 * alive throughout the synchronous CPUID and any Linux fault restart. */
static __thread unsigned char g_kdf1_rect_scratch[4096] __attribute__((aligned(4096)));
#if defined(KWFEX_WINE_DIRECT_DRIVER) && KWFEX_WINE_DIRECT_DRIVER == 1
/* Both the primitive adapter and the direct entry share this scratch. A
 * signal or nested hook must never reuse it during a CPUID or its restart. */
static __thread int g_kdf1_submit_busy;
#endif

#if !defined(KWFEX_WINE_SELECTIVE_DRIVER) || KWFEX_WINE_SELECTIVE_DRIVER != 1
static int kdf1_canonical_surface(const kwfex_dibdrv_surface_va_v1 *s)
{
    return s->bits_va && !s->color_table_va && s->width > 0 && s->height > 0 &&
           s->stride > 0 && !(s->stride & 3) &&
           (uint64_t)(uint32_t)s->width * 4 <= (uint32_t)s->stride &&
           s->bit_count == 32 && s->compression == 0 &&
           s->red_mask == 0x00ff0000u && s->green_mask == 0x0000ff00u &&
           s->blue_mask == 0x000000ffu && !s->color_table_size &&
           s->red_shift == 16 && s->green_shift == 8 && s->blue_shift == 0 &&
           s->red_len == 8 && s->green_len == 8 && s->blue_len == 8 &&
           s->fmt_id == KWFEX_DIB_FMT_8888 && !s->reserved;
}

static int kdf1_primitive_request(const kwfex_dibdrv_prim_req_v1 *req,
                                  uint32_t num_rects, kwfex_dibdrv_drv_req_v1 *out)
{
    static const kwfex_dibdrv_surface_va_v1 empty_surface = {0};
    const kwfex_dibdrv_surface_va_v1 *dst = &req->dst, *src = &req->src;
    const int solid = req->op == KWFEX_DIB_OP_SOLID_RECTS;
    const int copy = req->op == KWFEX_DIB_OP_COPY_RECT;
    const int blend = req->op == KWFEX_DIB_OP_BLEND_RECTS;
    const int self_copy = copy && dst->bits_va && dst->bits_va == src->bits_va;
    uint64_t bytes;
    int32_t rect[4];

    /* PATCOPY is (dst & 0) ^ pixel. A canonical 8888 COLORREF can
     * represent only the low 24 bits; retain no implicit high-byte data.
     * R2_COPYPEN is the copy_rect operation for SRCCOPY. AlphaBlend
     * requires AC_SRC_OVER, zero BlendFlags and either AlphaFormat 0 or 1. */
    if ((!solid && !copy && !blend) || req->fmt_id != KWFEX_DIB_FMT_8888 ||
        req->reserved0 || !num_rects || num_rects > KWFEX_DIBDRV_PRIM_MAX_RECTS ||
        (num_rects != 1 && !blend) || !req->rects_va ||
        (!self_copy && (req->offset_x || req->offset_y || req->flags)) ||
        (self_copy && (req->flags & ~KWFEX_DIB_FLAG_OVERLAP)) ||
        req->and_mask || req->blend_op || req->blend_flags ||
        req->epoch ||
        (solid && (req->rop2 || req->const_alpha || req->alpha_fmt ||
                   (req->xor_mask & 0xff000000u) ||
                   memcmp(src, &empty_surface, sizeof(*src)))) ||
        (!solid && req->xor_mask) ||
        (copy && (req->rop2 != 13 || req->const_alpha || req->alpha_fmt)) ||
        (blend && (req->rop2 || req->alpha_fmt > 1)) ||
        !kdf1_canonical_surface(dst))
        return 0;

    if (!solid && (!kdf1_canonical_surface(src) || dst->width != src->width ||
                   dst->height != src->height || dst->stride != src->stride))
        return 0;

    bytes = (uint64_t)(uint32_t)dst->stride * (uint32_t)dst->height;
    if (dst->bits_va > UINT64_MAX - bytes ||
        (!solid && src->bits_va > UINT64_MAX - bytes) ||
        (!solid && !self_copy &&
         !(dst->bits_va + bytes <= src->bits_va || src->bits_va + bytes <= dst->bits_va)))
        return 0;

    uint64_t rects_va = req->rects_va;
    if (rects_va > UINT64_MAX - (uint64_t)num_rects * sizeof(rect))
        return 0;

    memset(out, 0, sizeof(*out));
    out->magic = KWFEX_DIBDRV_DRV_MAGIC;
    out->version = KWFEX_DIBDRV_DRV_VERSION;
    out->op = solid ? KWFEX_KDF_OP_PATBLT : copy ? KWFEX_KDF_OP_BITBLT : KWFEX_KDF_OP_ALPHABLEND;
    out->dst_va = dst->bits_va;
    out->src_va = solid ? 0 : src->bits_va;
    out->w = dst->width;
    out->h = dst->height;
    out->stride = dst->stride;
    if (solid)
    {
        /* Wine's 8888 pixel is 0x00RRGGBB; Win32 COLORREF is 0x00BBGGRR.
         * This is the inverse of colorref_to_pixel_888. */
        uint32_t pixel = req->xor_mask;
        out->rop = 0x00f00021u; /* PATCOPY */
        out->brush_colorref = ((pixel & 0xffu) << 16) | (pixel & 0xff00u) | ((pixel >> 16) & 0xffu);
    }
    else if (copy)
    {
        out->rop = 0x00cc0020u; /* SRCCOPY */
        if (self_copy)
        {
            out->flags = KWFEX_KDF_FLAG_SELF_COPY;
            /* Signed-to-unsigned conversion preserves the two's-complement wire bits. */
            out->reserved[0] = (uint32_t)req->offset_x;
            out->reserved[1] = (uint32_t)req->offset_y;
        }
    }
    else
    {
        out->const_alpha = req->const_alpha;
        out->alpha_fmt = req->alpha_fmt;
    }

    /* Snapshot and validate every RECT before submitting any of them. The
     * records share the surface and blend fields but retain caller order. */
    for (uint32_t i = 0; i < num_rects; ++i)
    {
        memcpy(rect, (const void *)(uintptr_t)(rects_va + (uint64_t)i * sizeof(rect)), sizeof(rect));
        if (rect[0] < 0 || rect[1] < 0 || rect[2] <= rect[0] || rect[3] <= rect[1] ||
            rect[2] > dst->width || rect[3] > dst->height)
            return 0;
        if (self_copy)
        {
            /* The input offset is source minus destination. Validate all four
             * source edges before narrowing or submitting any record. The
             * checked full surface span above covers every in-bounds row. */
            int64_t sl = (int64_t)rect[0] + req->offset_x;
            int64_t st = (int64_t)rect[1] + req->offset_y;
            int64_t sr = (int64_t)rect[2] + req->offset_x;
            int64_t sb = (int64_t)rect[3] + req->offset_y;
            if (sl < 0 || st < 0 || sr > src->width || sb > src->height)
                return 0;
        }
        if (i) out[i] = out[0];
        out[i].l = rect[0];
        out[i].t = rect[1];
        out[i].r = rect[2];
        out[i].b = rect[3];
    }
    return 1;
}
#endif

static int32_t kdf1_submit_records(const kwfex_dibdrv_drv_req_v1 *records, uint32_t num_rects)
{
    struct c2_vtable_args40 args;
#if defined(KWFEX_WINE_DIRECT_DRIVER) && KWFEX_WINE_DIRECT_DRIVER == 1
    int32_t status;
    if (__atomic_exchange_n(&g_kdf1_submit_busy, 1, __ATOMIC_ACQUIRE))
        return KWFEX_DIB_ST_UNMAPPED;
#endif
    /* Scratch is separate from the read-only records and survives a fault
     * restart. The host reconstructs the RECTs from the records on entry. */
    args.magic = KWFEX_DIBDRV_DRV_MAGIC;
    args.req_va = (uint64_t)(uintptr_t)records;
    args.rects_va = (uint64_t)(uintptr_t)g_kdf1_rect_scratch;
    args.num_rects = num_rects == 1 ? 0 : num_rects;
    args.op = 0;
    args.flags = 0;
    /* Once routed, no status may trigger the vtable's stock retry. Real
     * page faults unwind in Linux before CPUID returns. */
#if defined(KWFEX_WINE_DIRECT_DRIVER) && KWFEX_WINE_DIRECT_DRIVER == 1
    status = c2_submit_args(&args);
    __atomic_store_n(&g_kdf1_submit_busy, 0, __ATOMIC_RELEASE);
    return status == KWFEX_DIB_ST_OK ? KWFEX_DIB_ST_OK : KWFEX_DIB_ST_UNMAPPED;
#else
    return c2_submit_args(&args) == KWFEX_DIB_ST_OK ? KWFEX_DIB_ST_OK : KWFEX_DIB_ST_UNMAPPED;
#endif
}

#if defined(KWFEX_WINE_DIRECT_DRIVER) && KWFEX_WINE_DIRECT_DRIVER == 1
#if defined(KWFEX_WINE_SELECTIVE_DRIVER) && KWFEX_WINE_SELECTIVE_DRIVER == 1
/* Only this direct provider leaves ordinary operations to the KPF1 hook. */
__attribute__((visibility("default")))
void kwfex_wine_direct_selective_v1(void) {}
#endif
#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
/* Presence of this symbol advertises the direct-only wire extension to the
 * Wine TU. Replay providers must not advertise it. */
__attribute__((visibility("default")))
void kwfex_wine_direct_source_offset_v1(void) {}
__attribute__((visibility("default")))
void kwfex_wine_direct_blend_offset_v1(void) {}
#endif
#ifdef KWFEX_KDF_FLAG_SOURCE_GEOMETRY
__attribute__((visibility("default")))
void kwfex_wine_direct_geometry_v1(void) {}
#endif

/* Direct records are supplied by Wine, but still validate the entire batch
 * before accepting it. The primitive adapter retains its original subset. */
static int kdf1_direct_records_valid(const kwfex_dibdrv_drv_req_v1 *records, uint32_t count)
{
    const kwfex_dibdrv_drv_req_v1 *first = records;
    for (uint32_t i = 0; i < count; ++i)
    {
        const kwfex_dibdrv_drv_req_v1 *r = records + i;
        int32_t dx = 0, dy = 0;
        int32_t sw = r->w, sh = r->h, ss = r->stride;
        int source_offset = 0, source_geometry = 0;
        uint64_t dst_span, src_span;
#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
        source_offset = r->flags == KWFEX_KDF_FLAG_SOURCE_OFFSET;
#endif
#ifdef KWFEX_KDF_FLAG_SOURCE_GEOMETRY
        source_geometry = r->flags == KWFEX_KDF_FLAG_SOURCE_GEOMETRY;
#endif
        if (r->magic != KWFEX_DIBDRV_DRV_MAGIC || r->version != KWFEX_DIBDRV_DRV_VERSION ||
            (r->op != KWFEX_KDF_OP_BITBLT && r->op != KWFEX_KDF_OP_ALPHABLEND) ||
            !r->dst_va || !r->src_va || r->w <= 0 || r->h <= 0 || r->stride <= 0 ||
            (r->stride & 3) || (uint64_t)(uint32_t)r->w * 4u > (uint32_t)r->stride ||
            r->l < 0 || r->t < 0 || r->r <= r->l || r->b <= r->t ||
            r->r > r->w || r->b > r->h || r->pen_colorref || r->brush_colorref || r->reserved0)
            return 0;
        if (r->op == KWFEX_KDF_OP_BITBLT)
        {
            if (count != 1 || r->rop != 0x00cc0020u || r->const_alpha || r->alpha_fmt ||
                (r->flags != 0 && r->flags != KWFEX_KDF_FLAG_SELF_COPY &&
                 !source_offset && !source_geometry)) return 0;
        }
        else if ((r->flags && !source_offset && !source_geometry) || r->rop || r->alpha_fmt > 1) return 0;

        if (source_geometry)
        {
            if (!r->reserved[2] || r->reserved[2] > INT32_MAX ||
                !r->reserved[3] || r->reserved[3] > INT32_MAX ||
                !r->reserved[4] || r->reserved[4] > INT32_MAX) return 0;
            sw = (int32_t)r->reserved[2];
            sh = (int32_t)r->reserved[3];
            ss = (int32_t)r->reserved[4];
            if ((ss & 3) || (int64_t)sw * 4 > ss ||
                (sw == r->w && sh == r->h && ss == r->stride)) return 0;
        }
        if (r->flags == KWFEX_KDF_FLAG_SELF_COPY || source_offset || source_geometry)
        {
            if (r->flags == KWFEX_KDF_FLAG_SELF_COPY && r->dst_va != r->src_va) return 0;
            memcpy(&dx, &r->reserved[0], sizeof(dx));
            memcpy(&dy, &r->reserved[1], sizeof(dy));
            if ((source_offset && !dx && !dy) || (int64_t)r->l + dx < 0 || (int64_t)r->t + dy < 0 ||
                (int64_t)r->r + dx > sw || (int64_t)r->b + dy > sh) return 0;
        }
        for (unsigned int j = source_geometry ? 5 :
             r->flags == KWFEX_KDF_FLAG_SELF_COPY || source_offset ? 2 : 0; j < 13; ++j)
            if (r->reserved[j]) return 0;
        dst_span = (uint64_t)(uint32_t)r->stride * (uint32_t)r->h;
        src_span = (uint64_t)(uint32_t)ss * (uint32_t)sh;
        if (r->dst_va > UINT64_MAX - dst_span || r->src_va > UINT64_MAX - src_span) return 0;
        if ((source_offset || source_geometry) && (dst_span > INT32_MAX || src_span > INT32_MAX)) return 0;
        if (r->flags != KWFEX_KDF_FLAG_SELF_COPY &&
            !(r->dst_va + dst_span <= r->src_va || r->src_va + src_span <= r->dst_va)) return 0;
        if (i && (r->op != first->op || r->dst_va != first->dst_va || r->src_va != first->src_va ||
                  r->w != first->w || r->h != first->h || r->stride != first->stride ||
                  r->const_alpha != first->const_alpha || r->alpha_fmt != first->alpha_fmt ||
                  r->flags != first->flags || memcmp(r->reserved, first->reserved, 5 * sizeof(uint32_t)))) return 0;
        if (source_geometry)
            for (uint32_t j = 0; j < i; ++j)
                if (r->l < records[j].r && records[j].l < r->r &&
                    r->t < records[j].b && records[j].t < r->b) return 0;
    }
    return 1;
}

/* The caller's records are copied before validation. The private copy and
 * per-thread RECT scratch remain live until the synchronous CPUID returns. */
__attribute__((visibility("default")))
int32_t kwfex_wine_direct_kdf1_v1(const kwfex_dibdrv_drv_req_v1 *records, uint32_t count)
{
    kwfex_dibdrv_drv_req_v1 pair[2], *snapshot;
    int32_t status;
    if (!records || !count || count > KWFEX_DIBDRV_PRIM_MAX_RECTS) return KWFEX_DIB_ST_EINVAL;
    snapshot = count <= 2 ? pair : malloc((size_t)count * sizeof(*snapshot));
    if (!snapshot) return KWFEX_DIB_ST_UNMAPPED;
    memcpy(snapshot, records, (size_t)count * sizeof(*snapshot));
    status = kdf1_direct_records_valid(snapshot, count) ? kdf1_submit_records(snapshot, count) : KWFEX_DIB_ST_EINVAL;
    if (snapshot != pair) free(snapshot);
    return status;
}
#endif

#if !defined(KWFEX_WINE_SELECTIVE_DRIVER) || KWFEX_WINE_SELECTIVE_DRIVER != 1
/* Keep the common clipped pair off the heap and the single-RECT stack small.
 * Each invocation owns its records until CPUID returns, including on restart. */
static __attribute__((noinline)) int kdf1_submit_multiple(
    const kwfex_dibdrv_prim_req_v1 *req, uint32_t num_rects, int32_t *status)
{
    kwfex_dibdrv_drv_req_v1 pair[2];
    kwfex_dibdrv_drv_req_v1 *records = num_rects == 2 ? pair :
        malloc((size_t)num_rects * sizeof(*records));
    int submitted = 0;
    if (records && kdf1_primitive_request(req, num_rects, records))
    {
        *status = kdf1_submit_records(records, num_rects);
        submitted = 1;
    }
    if (records && records != pair) free(records);
    return submitted;
}
#endif
#endif

int32_t kwfex_wine_dib_prim_submit_v1(const kwfex_dibdrv_prim_req_v1 *req) {
    struct c2_vtable_args40 args;
    if (!req || req->magic != KWFEX_DIBDRV_PRIM_MAGIC || req->version != KWFEX_DIBDRV_PRIM_VERSION) {
        return KWFEX_DIB_ST_EINVAL;
    }

#if defined(KWFEX_WINE_KDF1_PROVIDER) && KWFEX_WINE_KDF1_PROVIDER == 1 && \
    (!defined(KWFEX_WINE_SELECTIVE_DRIVER) || KWFEX_WINE_SELECTIVE_DRIVER != 1)
    {
        kwfex_dibdrv_drv_req_v1 wire;
        uint32_t num_rects = req->num_rects;
        int32_t status;
        if (num_rects == 1 && kdf1_primitive_request(req, 1, &wire))
            return kdf1_submit_records(&wire, 1);
        if (num_rects > 1 && num_rects <= KWFEX_DIBDRV_PRIM_MAX_RECTS &&
            req->op == KWFEX_DIB_OP_BLEND_RECTS)
        {
            if (kdf1_submit_multiple(req, num_rects, &status)) return status;
        }
    }
#endif

    args.magic = KWFEX_WINE_C2_VTABLE_MAGIC_A0;
    args.req_va = (uint64_t)(uintptr_t)req;
    args.rects_va = req->rects_va;
    args.num_rects = req->num_rects;
    args.op = req->op;
    args.flags = (uint64_t)req->flags;
#if defined(KWFEX_WINE_SELECTIVE_DRIVER) && KWFEX_WINE_SELECTIVE_DRIVER == 1
    /* A submitted KPF1 must never be replayed by the Wine primitive hook.
     * Preserve negative faults; map positive transport statuses away from
     * the hook's pre-accept fallback codes. */
    int32_t status = c2_submit_args(&args);
    return status == 0 ? 0 : status < 0 ? status : KWFEX_DIB_ST_UNMAPPED;
#else
    return c2_submit_args(&args);
#endif
}

int kwfex_wine_dib_prim_dispatch_v1(const void *req_ptr, int32_t *status_out) {
    const kwfex_dibdrv_prim_req_v1 *req = (const kwfex_dibdrv_prim_req_v1 *)req_ptr;
    if (!req || !status_out) {
        if (status_out) *status_out = KWFEX_DIB_ST_EINVAL;
        return -1;
    }
    int32_t st = kwfex_wine_dib_prim_submit_v1(req);
    *status_out = st;
    return (st == KWFEX_DIB_ST_OK) ? 0 : -1;
}
