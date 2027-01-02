/* SPDX-License-Identifier: MIT
 * Wine 11.0 x86-64 ABI 10 M1 `primitive_funcs` vtable provider routing:
 *   1. Fine-grained M1 mode (default): `funcs_8888.{solid_rects, copy_rect,
 *      blend_rects}` via C2 #118 envelope ("WVTBL888" / "KPF1" 192 B).
 *   2. Transparent auto-batch mode (`KWFEX_WINE_AUTOBATCH=1`): queues eligible
 *      32bpp top-down BI_RGB `solid_rects`, `copy_rect` (incl. `SCROLL_SELF`),
 *      and `blend_rects` (`AC_SRC_ALPHA` + `AlphaFormat=0` `CONST_ONLY`) in a
 *      64-entry thread-local `kbt1_cmd_v1` ring buffer and flushes in ONE
 *      zero-copy `KBT1_EXEC_BATCH` ("KWXC", op=5) hypercall on coherency
 *      barriers (dst switch, RAW src==pending_dst, unbatched primitive,
 *      GdiFlush, DeleteObject, or queue full).
 *
 * Pure MIT, zero Wine LGPL code.
 */
#include "kwfex_dibdrv_prim_contract_v1.h"
#include "kbt1_contract_v1.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C2_CPUID_LEAF_RAX         0x40004b57ULL
#define C2_CPUID_LEAF_RCX         0x4b564b32ULL
#define C2_TRANSPORT_ARM          2ULL
#define C2_OP_ENVELOPE            1ULL
#define KWFEX_FT_CALL_MAGIC       0x4b574654U
#define KWFEX_FT_CALL_VERSION     1U

#define KWFEX_COARSE_MAGIC_KWXC   0x4b575843ULL
#define KWFEX_COARSE_OP_KBT1      5U

#define KWFEX_R2_COPYPEN          13
#define KWFEX_AC_SRC_OVER         0U
#define KWFEX_AC_SRC_ALPHA        1U
#define KWFEX_AUTOBATCH_CAP       1024U

struct c2_call_envelope_v {
    uint32_t magic;
    uint32_t version;
    uint32_t op;
    uint32_t args_bytes;
    uint64_t args_va;
    uint64_t result_va;
};

struct c2_vtable_args40 {
    uint64_t magic;    /* a0: KWFEX_WINE_C2_VTABLE_MAGIC_A0 */
    uint64_t req_va;   /* a1: guest VA of 192-byte kwfex_dibdrv_prim_req_v1 */
    uint64_t rects_va; /* a2: guest VA of RECT[num_rects] */
    uint32_t num_rects;/* a3 */
    uint32_t op;       /* a4: KWFEX_DIB_OP_* */
    uint64_t flags;    /* a5: req->flags */
};

struct __attribute__((packed)) kwfex_ab_coarse_env_v1 {
    uint32_t op;
    uint32_t flags;
    uint64_t req_va;
    uint64_t aux_va;
    uint32_t aux_len;
    int32_t  status_out;
};

struct kwfex_ab_rect_i32 {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
};

_Static_assert(sizeof(struct c2_call_envelope_v) == 32, "envelope must be 32 bytes");
_Static_assert(sizeof(struct c2_vtable_args40) == 40, "args40 must be 40 bytes");
_Static_assert(sizeof(struct kwfex_ab_coarse_env_v1) == 32, "coarse env must be 32 bytes");
_Static_assert(sizeof(struct kwfex_ab_rect_i32) == 16, "rect must be 16 bytes");

static uint64_t g_last_restart_rip = 0;

uint64_t kwfex_wine_vtable_get_last_rip(void) {
    return g_last_restart_rip;
}

static inline int32_t c2_cpuid_call(struct c2_vtable_args40 *args, uint64_t *status_out) {
    struct c2_call_envelope_v env;
    env.magic = KWFEX_FT_CALL_MAGIC;
    env.version = KWFEX_FT_CALL_VERSION;
    env.op = (uint32_t)C2_OP_ENVELOPE;
    env.args_bytes = (uint32_t)sizeof(*args);
    env.args_va = (uint64_t)(uintptr_t)args;
    env.result_va = (uint64_t)(uintptr_t)status_out;

    uint64_t call_rip = 0;
    __asm__ volatile("leaq 1f(%%rip), %0\n1:" : "=r"(call_rip));
    g_last_restart_rip = call_rip;

    register uint64_t rax __asm__("rax") = C2_CPUID_LEAF_RAX;
    register uint64_t rbx __asm__("rbx") = C2_OP_ENVELOPE;
    register uint64_t rcx __asm__("rcx") = C2_CPUID_LEAF_RCX;
    register uint64_t rdx __asm__("rdx") = (uint64_t)(uintptr_t)&env;
    register uint64_t rsi __asm__("rsi") = (uint64_t)(uintptr_t)status_out;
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
        return -8;
    }
    return (int32_t)(uint32_t)(rax & 0xffffffffULL);
}

int32_t kwfex_wine_dib_prim_submit_v1(const kwfex_dibdrv_prim_req_v1 *req) {
    if (!req || req->magic != KWFEX_DIBDRV_PRIM_MAGIC || req->version != KWFEX_DIBDRV_PRIM_VERSION) {
        return KWFEX_DIB_ST_EINVAL;
    }
    struct c2_vtable_args40 args;
    uint64_t status_out = 0;

    args.magic = KWFEX_WINE_C2_VTABLE_MAGIC_A0;
    args.req_va = (uint64_t)(uintptr_t)req;
    args.rects_va = req->rects_va;
    args.num_rects = req->num_rects;
    args.op = req->op;
    args.flags = (uint64_t)req->flags;

    int32_t st = c2_cpuid_call(&args, &status_out);
    if (st == -8) {
        return KWFEX_DIB_ST_FALLBACK;
    }
    return st;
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

/* ---------- Transparent 64-entry KBT1_MEM1 Auto-Batch Queue ---------- */

static inline int ab_ranges_overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
    if (alen == 0u || blen == 0u) return 0;
    uint64_t aend = a + alen;
    uint64_t bend = b + blen;
    if (aend < a || bend < b) return 1;
    return (a < bend) && (b < aend);
}

static int32_t ab_submit_kbt1(const struct kbt1_batch_req_v1 *req) {
    struct kwfex_ab_coarse_env_v1 cenv;
    cenv.op = KWFEX_COARSE_OP_KBT1;
    cenv.flags = 0u;
    cenv.req_va = (uint64_t)(uintptr_t)req;
    cenv.aux_va = 0ULL;
    cenv.aux_len = 0u;
    cenv.status_out = 0;

    struct c2_vtable_args40 args;
    args.magic = KWFEX_COARSE_MAGIC_KWXC;
    args.req_va = (uint64_t)(uintptr_t)&cenv;
    args.rects_va = 0ULL;
    args.num_rects = 0u;
    args.op = KWFEX_COARSE_OP_KBT1;
    args.flags = 0ULL;

    uint64_t status_out = 0ULL;
    int32_t rc = c2_cpuid_call(&args, &status_out);
    if (rc == -8) return -8;
    return cenv.status_out != 0 ? cenv.status_out : rc;
}

struct kwfex_ab_queue_state {
    uint32_t count;
    uint64_t dst_dib_va;
    uint32_t dst_w;
    uint32_t dst_h;
    uint32_t dst_stride;
    uint64_t dst_bytes;
    uint8_t  has_dst_read;
    struct kbt1_cmd_v1 cmds[KWFEX_AUTOBATCH_CAP];
};

#define KWFEX_AB_GLYPH_ARENA_BYTES (256u * 1024u)

static __thread struct kwfex_ab_queue_state g_ab = { 0 };
static __thread struct kbt1_cmd_v1 g_ab_staged[KWFEX_AUTOBATCH_CAP];
static __thread uint8_t g_ab_glyph_arena[KWFEX_AB_GLYPH_ARENA_BYTES];
static __thread uint32_t g_ab_glyph_arena_off = 0u;
static __thread uint8_t g_ab_last_aa16_valid = 0u;
static __thread uint32_t g_ab_last_aa16_color = 0u;
static __thread uint8_t g_ab_last_aa16_ranges[17u * sizeof(struct kbt1_wine_aa16_range_v1)];

static uint64_t g_ab_queued_cmds = 0;
static uint64_t g_ab_flushed_batches = 0;
static uint64_t g_ab_flushed_cmds = 0;
static uint64_t g_ab_dst_switch_flushes = 0;
static uint64_t g_ab_hazard_flushes = 0;
static uint64_t g_ab_overflow_flushes = 0;
static uint64_t g_ab_barrier_flushes = 0;
static uint64_t g_ab_self_scrolls = 0;
static uint64_t g_ab_ineligible_fb = 0;
static uint64_t g_ab_dibsection_skipped = 0;
static uint64_t g_ab_tb_queued = 0;
static uint64_t g_ab_sb_queued = 0;
static uint64_t g_ab_gl_queued = 0;
static uint64_t g_ab_gl_fallback = 0;
static uint64_t g_ab_exec_errors = 0;
static int g_ab_used = 0;
static __thread uint8_t g_ab_used_tls = 0u;
static __thread uint64_t g_ab_queued_cmds_tls = 0u;
static __thread uint64_t g_ab_gl_queued_tls = 0u;

static inline void ab_mark_used(void) {
    if (__builtin_expect(!g_ab_used_tls, 0)) {
        g_ab_used_tls = 1u;
        __atomic_store_n(&g_ab_used, 1, __ATOMIC_RELEASE);
    }
}

static inline void ab_sync_tls_counters(void) {
    if (g_ab_queued_cmds_tls) {
        __atomic_add_fetch(&g_ab_queued_cmds, g_ab_queued_cmds_tls, __ATOMIC_RELAXED);
        g_ab_queued_cmds_tls = 0u;
    }
    if (g_ab_gl_queued_tls) {
        __atomic_add_fetch(&g_ab_gl_queued, g_ab_gl_queued_tls, __ATOMIC_RELAXED);
        g_ab_gl_queued_tls = 0u;
    }
}

static void __attribute__((destructor)) kwfex_ab_dump_counters(void) {
    ab_sync_tls_counters();
    if (__atomic_load_n(&g_ab_used, __ATOMIC_ACQUIRE) != 0) {
        fprintf(stderr,
                "Z2_AUTOBATCH_GUEST_COUNTERS queued=%llu batches=%llu flushed=%llu "
                "dst_sw=%llu hazard=%llu overflow=%llu barrier=%llu scroll=%llu "
                "ineligible=%llu dibsection_skipped=%llu tb_queued=%llu sb_queued=%llu gl_queued=%llu gl_fallback=%llu errors=%llu\n",
                (unsigned long long)g_ab_queued_cmds,
                (unsigned long long)g_ab_flushed_batches,
                (unsigned long long)g_ab_flushed_cmds,
                (unsigned long long)g_ab_dst_switch_flushes,
                (unsigned long long)g_ab_hazard_flushes,
                (unsigned long long)g_ab_overflow_flushes,
                (unsigned long long)g_ab_barrier_flushes,
                (unsigned long long)g_ab_self_scrolls,
                (unsigned long long)g_ab_ineligible_fb,
                (unsigned long long)g_ab_dibsection_skipped,
                (unsigned long long)g_ab_tb_queued,
                (unsigned long long)g_ab_sb_queued,
                (unsigned long long)g_ab_gl_queued,
                (unsigned long long)g_ab_gl_fallback,
                (unsigned long long)g_ab_exec_errors);
        fflush(stderr);
    }
}

static int ab_flush_internal(int is_barrier) {
    uint32_t n = g_ab.count;
    if (n == 0u) return 0;

    struct kbt1_batch_req_v1 breq;
    memset(&breq, 0, sizeof(breq));
    breq.magic = KBT1_MAGIC;
    breq.version = KBT1_VERSION;
    breq.cmd_count = n;
    breq.dst_fmt = KBT1_FMT_BGRA;
    breq.cmds_va = (uint64_t)(uintptr_t)g_ab.cmds;
    breq.dst_dib_va = g_ab.dst_dib_va;
    breq.dst_width = g_ab.dst_w;
    breq.dst_height = g_ab.dst_h;
    breq.dst_stride = g_ab.dst_stride;
    breq.flags = (g_ab.has_dst_read == 0u) ? KBT1_FLAG_SKIP_INIT_READ : 0u;
    breq.clip_x0 = 0;
    breq.clip_y0 = 0;
    breq.clip_x1 = (int32_t)g_ab.dst_w;
    breq.clip_y1 = (int32_t)g_ab.dst_h;

    g_ab.count = 0u;
    g_ab.dst_dib_va = 0ULL;
    g_ab.dst_bytes = 0ULL;
    g_ab.has_dst_read = 0u;

    if (is_barrier) {
        __atomic_add_fetch(&g_ab_barrier_flushes, 1u, __ATOMIC_RELAXED);
    }
    int32_t rc = ab_submit_kbt1(&breq);
    g_ab_glyph_arena_off = 0u;
    g_ab_last_aa16_valid = 0u;
    if (rc != 0) {
        __atomic_add_fetch(&g_ab_exec_errors, 1u, __ATOMIC_RELAXED);
        fprintf(stderr, "Z2_AUTOBATCH_EXEC_FAULT rc=%d n=%u dst_va=0x%llx w=%u h=%u stride=%u\n",
                (int)rc, (unsigned)n, (unsigned long long)breq.dst_dib_va,
                (unsigned)breq.dst_width, (unsigned)breq.dst_height, (unsigned)breq.dst_stride);
        fflush(stderr);
        _Exit(242);
    }
    __atomic_add_fetch(&g_ab_flushed_batches, 1u, __ATOMIC_RELAXED);
    __atomic_add_fetch(&g_ab_flushed_cmds, (uint64_t)n, __ATOMIC_RELAXED);
    ab_sync_tls_counters();
    return 0;
}

int kwfex_wine_autobatch_flush_v1(void) {
    if (g_ab.count == 0u) return 0;
    return ab_flush_internal(1);
}

int kwfex_wine_autobatch_flush_if_dst_v1(uint64_t surface_bits_va) {
    if (g_ab.count == 0u || surface_bits_va == 0ULL) return 0;
    if (g_ab.dst_dib_va != surface_bits_va) return 0;
    return ab_flush_internal(1);
}

int kwfex_wine_autobatch_pending_v1(void) {
    return g_ab.count != 0u ? 1 : 0;
}

int kwfex_wine_autobatch_exec_v1(const void *batch_req_ptr, int32_t *status_out) {
    if (!batch_req_ptr || !status_out) {
        if (status_out) *status_out = -8;
        return -1;
    }
    int32_t rc = ab_submit_kbt1((const struct kbt1_batch_req_v1 *)batch_req_ptr);
    *status_out = rc;
    return rc == 0 ? 0 : -1;
}

/* Returns:
 *   0  = command(s) accepted into zero-copy KBT1 queue (caller MUST return!)
 *   1  = pre-accept ineligible (queue already flushed; caller runs stock x86!)
 */
int kwfex_wine_autobatch_enqueue_v1(const void *req_ptr, int32_t *status_out) {
    const kwfex_dibdrv_prim_req_v1 *req = (const kwfex_dibdrv_prim_req_v1 *)req_ptr;
    ab_mark_used();
    if (status_out) *status_out = KWFEX_DIB_ST_FALLBACK;

    if (!req || req->magic != KWFEX_DIBDRV_PRIM_MAGIC || req->version != KWFEX_DIBDRV_PRIM_VERSION ||
        req->num_rects == 0u || req->num_rects > KWFEX_AUTOBATCH_CAP || req->rects_va == 0ULL) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }

    const kwfex_dibdrv_surface_va_v1 *dst = &req->dst;
    if ((dst->reserved & 1u) != 0u) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_store_n(&g_ab_dibsection_skipped, __atomic_load_n(&g_ab_dibsection_skipped, __ATOMIC_RELAXED) + 1u, __ATOMIC_RELAXED);
        return 1;
    }
    if (dst->bits_va == 0ULL || dst->bit_count != 32u || dst->compression != 0u ||
        dst->width <= 0 || dst->width > (int32_t)KBT1_MAX_DIB_W ||
        dst->height <= 0 || dst->height > (int32_t)KBT1_MAX_DIB_H ||
        dst->stride <= 0 || (uint32_t)dst->stride < (uint32_t)dst->width * 4u) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }
    const uint64_t dst_bytes = (uint64_t)(uint32_t)dst->stride * (uint64_t)(uint32_t)dst->height;
    if (dst_bytes > (uint64_t)KBT1_MAX_DIB_BYTES) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }

    const struct kwfex_ab_rect_i32 *rects = (const struct kwfex_ab_rect_i32 *)(uintptr_t)req->rects_va;
    struct kbt1_cmd_v1 *staged = g_ab_staged;
    uint32_t staged_n = 0u;
    int is_self_scroll = 0;
    uint64_t src_va = 0ULL;
    uint64_t src_bytes = 0ULL;

    if (req->op == KWFEX_DIB_OP_SOLID_RECTS) {
        if (req->and_mask != 0u) {
            kwfex_wine_autobatch_flush_v1();
            __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
            return 1;
        }
        if (req->num_rects == 1u) {
            const struct kwfex_ab_rect_i32 r = rects[0];
            if (r.right <= r.left || r.bottom <= r.top ||
                r.left < 0 || r.top < 0 || r.right > dst->width || r.bottom > dst->height) {
                kwfex_wine_autobatch_flush_v1();
                __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
                return 1;
            }
            if (g_ab.count > 0u) {
                if (dst->bits_va != g_ab.dst_dib_va ||
                    (uint32_t)dst->width != g_ab.dst_w ||
                    (uint32_t)dst->height != g_ab.dst_h ||
                    (uint32_t)dst->stride != g_ab.dst_stride) {
                    __atomic_add_fetch(&g_ab_dst_switch_flushes, 1u, __ATOMIC_RELAXED);
                    ab_flush_internal(0);
                } else if (g_ab.count + 1u > KWFEX_AUTOBATCH_CAP) {
                    __atomic_add_fetch(&g_ab_overflow_flushes, 1u, __ATOMIC_RELAXED);
                    ab_flush_internal(0);
                }
            }
            if (g_ab.count == 0u) {
                g_ab.dst_dib_va = dst->bits_va;
                g_ab.dst_w = (uint32_t)dst->width;
                g_ab.dst_h = (uint32_t)dst->height;
                g_ab.dst_stride = (uint32_t)dst->stride;
                g_ab.dst_bytes = dst_bytes;
            }
            struct kbt1_cmd_v1 *c = &g_ab.cmds[g_ab.count++];
            c->op = KBT1_CMD_SOLID_RECT;
            c->flags = 0u;
            c->dst_x = r.left;
            c->dst_y = r.top;
            c->width = (uint32_t)(r.right - r.left);
            c->height = (uint32_t)(r.bottom - r.top);
            /* Win32 BI_RGB solid_rects_32 writes xor directly (alpha byte 0x00). */
            c->color_argb = req->xor_mask;
            c->src_fmt = 0u;
            c->src_va = 0ULL;
            c->src_stride = 0u;
            c->src_x = 0u;
            c->src_y = 0u;
            c->reserved0 = 0u;
            c->src_atlas_w = 0u;
            c->src_atlas_h = 0u;
            g_ab_queued_cmds_tls++;
            if (status_out) *status_out = KWFEX_DIB_ST_OK;
            return 0;
        }
        for (uint32_t i = 0u; i < req->num_rects; ++i) {
            const struct kwfex_ab_rect_i32 r = rects[i];
            if (r.right <= r.left || r.bottom <= r.top ||
                r.left < 0 || r.top < 0 || r.right > dst->width || r.bottom > dst->height) {
                kwfex_wine_autobatch_flush_v1();
                __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
                return 1;
            }
            struct kbt1_cmd_v1 *c = &staged[staged_n++];
            memset(c, 0, sizeof(*c));
            c->op = KBT1_CMD_SOLID_RECT;
            c->dst_x = r.left;
            c->dst_y = r.top;
            c->width = (uint32_t)(r.right - r.left);
            c->height = (uint32_t)(r.bottom - r.top);
            /* Win32 BI_RGB solid_rects_32 writes xor directly (alpha byte 0x00). */
            c->color_argb = req->xor_mask;
        }
    } else if (req->op == KWFEX_DIB_OP_COPY_RECT) {
        const kwfex_dibdrv_surface_va_v1 *src = &req->src;
        if (req->rop2 != KWFEX_R2_COPYPEN || req->num_rects != 1u ||
            src->bits_va == 0ULL || src->bit_count != 32u || src->compression != 0u ||
            src->width <= 0 || src->height <= 0 || src->stride <= 0 ||
            (uint32_t)src->stride < (uint32_t)src->width * 4u) {
            kwfex_wine_autobatch_flush_v1();
            __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
            return 1;
        }
        src_va = src->bits_va;
        src_bytes = (uint64_t)(uint32_t)src->stride * (uint64_t)(uint32_t)src->height;
        const struct kwfex_ab_rect_i32 r = rects[0];
        const int32_t w = r.right - r.left;
        const int32_t h = r.bottom - r.top;
        const int32_t sx = r.left + req->offset_x;
        const int32_t sy = r.top + req->offset_y;
        if (w <= 0 || h <= 0 ||
            r.left < 0 || r.top < 0 || r.right > dst->width || r.bottom > dst->height ||
            sx < 0 || sy < 0 || (uint32_t)sx + (uint32_t)w > (uint32_t)src->width ||
            (uint32_t)sy + (uint32_t)h > (uint32_t)src->height) {
            kwfex_wine_autobatch_flush_v1();
            __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
            return 1;
        }
        struct kbt1_cmd_v1 *c = &staged[staged_n++];
        memset(c, 0, sizeof(*c));
        if (src->bits_va == dst->bits_va &&
            src->width == dst->width && src->height == dst->height && src->stride == dst->stride) {
            is_self_scroll = 1;
            c->op = KBT1_CMD_SCROLL_SELF;
            c->dst_x = r.left;
            c->dst_y = r.top;
            c->width = (uint32_t)w;
            c->height = (uint32_t)h;
            c->src_x = (uint32_t)sx;
            c->src_y = (uint32_t)sy;
            __atomic_add_fetch(&g_ab_self_scrolls, 1u, __ATOMIC_RELAXED);
        } else {
            if (src_bytes > (uint64_t)KBT1_MAX_SRC_BYTES ||
                ab_ranges_overlap(src_va, src_bytes, dst->bits_va, dst_bytes)) {
                kwfex_wine_autobatch_flush_v1();
                __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
                return 1;
            }
            c->op = KBT1_CMD_BLIT_OPAQUE;
            c->dst_x = r.left;
            c->dst_y = r.top;
            c->width = (uint32_t)w;
            c->height = (uint32_t)h;
            c->src_fmt = KBT1_FMT_BGRA;
            c->src_va = src->bits_va;
            c->src_stride = (uint32_t)src->stride;
            c->src_x = (uint32_t)sx;
            c->src_y = (uint32_t)sy;
            c->src_atlas_w = (uint32_t)src->width;
            c->src_atlas_h = (uint32_t)src->height;
        }
    } else if (req->op == KWFEX_DIB_OP_BLEND_RECTS) {
        const kwfex_dibdrv_surface_va_v1 *src = &req->src;
        if (req->blend_op != KWFEX_AC_SRC_OVER || req->blend_flags != 0u ||
            src->bits_va == 0ULL || src->bit_count != 32u || src->compression != 0u ||
            src->width <= 0 || src->height <= 0 || src->stride <= 0 ||
            (uint32_t)src->stride < (uint32_t)src->width * 4u) {
            kwfex_wine_autobatch_flush_v1();
            __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
            return 1;
        }
        src_va = src->bits_va;
        src_bytes = (uint64_t)(uint32_t)src->stride * (uint64_t)(uint32_t)src->height;
        if (src_bytes > (uint64_t)KBT1_MAX_SRC_BYTES ||
            ab_ranges_overlap(src_va, src_bytes, dst->bits_va, dst_bytes)) {
            kwfex_wine_autobatch_flush_v1();
            __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
            return 1;
        }
        const uint32_t bflags = ((req->alpha_fmt & KWFEX_AC_SRC_ALPHA) != 0u)
            ? (uint32_t)req->const_alpha
            : (KBT1_PREMUL_FLAG_CONST_ONLY | (uint32_t)req->const_alpha);
        for (uint32_t i = 0u; i < req->num_rects; ++i) {
            const struct kwfex_ab_rect_i32 r = rects[i];
            const int32_t w = r.right - r.left;
            const int32_t h = r.bottom - r.top;
            const int32_t sx = r.left + req->offset_x;
            const int32_t sy = r.top + req->offset_y;
            if (w <= 0 || h <= 0 ||
                r.left < 0 || r.top < 0 || r.right > dst->width || r.bottom > dst->height ||
                sx < 0 || sy < 0 || (uint32_t)sx + (uint32_t)w > (uint32_t)src->width ||
                (uint32_t)sy + (uint32_t)h > (uint32_t)src->height) {
                kwfex_wine_autobatch_flush_v1();
                __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
                return 1;
            }
            struct kbt1_cmd_v1 *c = &staged[staged_n++];
            memset(c, 0, sizeof(*c));
            c->op = KBT1_CMD_BLIT_PREMUL_ALPHA;
            c->flags = bflags;
            c->dst_x = r.left;
            c->dst_y = r.top;
            c->width = (uint32_t)w;
            c->height = (uint32_t)h;
            c->src_fmt = KBT1_FMT_BGRA;
            c->src_va = src->bits_va;
            c->src_stride = (uint32_t)src->stride;
            c->src_x = (uint32_t)sx;
            c->src_y = (uint32_t)sy;
            c->src_atlas_w = (uint32_t)src->width;
            c->src_atlas_h = (uint32_t)src->height;
        }
    } else {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }

    /* Enforce strict coherency & capacity before appending. */
    if (g_ab.count > 0u) {
        if (dst->bits_va != g_ab.dst_dib_va ||
            (uint32_t)dst->width != g_ab.dst_w ||
            (uint32_t)dst->height != g_ab.dst_h ||
            (uint32_t)dst->stride != g_ab.dst_stride) {
            __atomic_add_fetch(&g_ab_dst_switch_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        } else if (!is_self_scroll && src_bytes > 0u &&
                   ab_ranges_overlap(src_va, src_bytes, g_ab.dst_dib_va, g_ab.dst_bytes)) {
            __atomic_add_fetch(&g_ab_hazard_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        } else if (g_ab.count + staged_n > KWFEX_AUTOBATCH_CAP) {
            __atomic_add_fetch(&g_ab_overflow_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        }
    }

    if (g_ab.count == 0u) {
        g_ab.dst_dib_va = dst->bits_va;
        g_ab.dst_w = (uint32_t)dst->width;
        g_ab.dst_h = (uint32_t)dst->height;
        g_ab.dst_stride = (uint32_t)dst->stride;
        g_ab.dst_bytes = dst_bytes;
    }
    if (is_self_scroll || req->op == KWFEX_DIB_OP_BLEND_RECTS) {
        g_ab.has_dst_read = 1u;
    }
    memcpy(&g_ab.cmds[g_ab.count], staged, (size_t)staged_n * sizeof(struct kbt1_cmd_v1));
    g_ab.count += staged_n;
    g_ab_queued_cmds_tls += (uint64_t)staged_n;

    if (status_out) *status_out = KWFEX_DIB_ST_OK;
    return 0;
}

/* TransparentBlt fast-path queueing KBT1_CMD_TRANSPARENT_BLT (op=8).
 * Returns 0 if accepted into KBT1_MEM1 queue, 1 if ineligible (queue flushed). */
int kwfex_wine_autobatch_transparent_blt_v1(
    const void *dst_bits, int dst_w, int dst_h, int dst_stride, int dst_is_dib,
    const void *src_bits, int src_w, int src_h, int src_stride,
    int dst_x, int dst_y, int src_x, int src_y, int w, int h,
    unsigned int key_argb) {
    ab_mark_used();
    if (dst_is_dib) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_store_n(&g_ab_dibsection_skipped, __atomic_load_n(&g_ab_dibsection_skipped, __ATOMIC_RELAXED) + 1u, __ATOMIC_RELAXED);
        return 1;
    }
    if (!dst_bits || !src_bits || dst_bits == src_bits ||
        w <= 0 || h <= 0 ||
        dst_w <= 0 || dst_w > (int)KBT1_MAX_DIB_W ||
        dst_h <= 0 || dst_h > (int)KBT1_MAX_DIB_H ||
        dst_stride <= 0 || (uint32_t)dst_stride < (uint32_t)dst_w * 4u ||
        src_w <= 0 || src_h <= 0 || src_stride <= 0 ||
        (uint32_t)src_stride < (uint32_t)src_w * 4u ||
        dst_x < 0 || dst_y < 0 ||
        (uint32_t)dst_x > (uint32_t)dst_w || (uint32_t)w > (uint32_t)dst_w - (uint32_t)dst_x ||
        (uint32_t)dst_y > (uint32_t)dst_h || (uint32_t)h > (uint32_t)dst_h - (uint32_t)dst_y ||
        src_x < 0 || src_y < 0 ||
        (uint32_t)src_x > (uint32_t)src_w || (uint32_t)w > (uint32_t)src_w - (uint32_t)src_x ||
        (uint32_t)src_y > (uint32_t)src_h || (uint32_t)h > (uint32_t)src_h - (uint32_t)src_y) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }
    const uint64_t dst_va = (uint64_t)(uintptr_t)dst_bits;
    const uint64_t src_va = (uint64_t)(uintptr_t)src_bits;
    const uint64_t dst_bytes = (uint64_t)(uint32_t)dst_stride * (uint64_t)(uint32_t)dst_h;
    const uint64_t src_bytes = (uint64_t)(uint32_t)src_stride * (uint64_t)(uint32_t)src_h;
    if (dst_bytes > (uint64_t)KBT1_MAX_DIB_BYTES ||
        src_bytes > (uint64_t)KBT1_MAX_SRC_BYTES ||
        ab_ranges_overlap(src_va, src_bytes, dst_va, dst_bytes)) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }

    if (g_ab.count > 0u) {
        if (dst_va != g_ab.dst_dib_va ||
            (uint32_t)dst_w != g_ab.dst_w ||
            (uint32_t)dst_h != g_ab.dst_h ||
            (uint32_t)dst_stride != g_ab.dst_stride) {
            __atomic_add_fetch(&g_ab_dst_switch_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        } else if (ab_ranges_overlap(src_va, src_bytes, g_ab.dst_dib_va, g_ab.dst_bytes)) {
            __atomic_add_fetch(&g_ab_hazard_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        } else if (g_ab.count + 1u > KWFEX_AUTOBATCH_CAP) {
            __atomic_add_fetch(&g_ab_overflow_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        }
    }

    if (g_ab.count == 0u) {
        g_ab.dst_dib_va = dst_va;
        g_ab.dst_w = (uint32_t)dst_w;
        g_ab.dst_h = (uint32_t)dst_h;
        g_ab.dst_stride = (uint32_t)dst_stride;
        g_ab.dst_bytes = dst_bytes;
    }
    struct kbt1_cmd_v1 *c = &g_ab.cmds[g_ab.count++];
    memset(c, 0, sizeof(*c));
    c->op = KBT1_CMD_TRANSPARENT_BLT;
    g_ab.has_dst_read = 1u;
    c->dst_x = dst_x;
    c->dst_y = dst_y;
    c->width = (uint32_t)w;
    c->height = (uint32_t)h;
    c->color_argb = key_argb & 0x00ffffffu;
    c->src_fmt = KBT1_FMT_BGRA;
    c->src_va = src_va;
    c->src_stride = (uint32_t)src_stride;
    c->src_x = (uint32_t)src_x;
    c->src_y = (uint32_t)src_y;
    c->src_atlas_w = (uint32_t)src_w;
    c->src_atlas_h = (uint32_t)src_h;
    g_ab_queued_cmds_tls++;
    __atomic_add_fetch(&g_ab_tb_queued, 1u, __ATOMIC_RELAXED);
    return 0;
}

/* StretchBlt (COLORONCOLOR, SRCCOPY) fast-path queueing KBT1_CMD_STRETCH_RECT
 * (op=7) with KBT1_STRETCH_WINE_EXACT (exact Wine 11.0 midpoint Bresenham).
 * Returns 0 if accepted into KBT1_MEM1 queue, 1 if ineligible (queue flushed). */
int kwfex_wine_autobatch_stretch_blt_v1(
    const void *dst_bits, int dst_w, int dst_h, int dst_stride, int dst_is_dib,
    const void *src_bits, int src_w, int src_h, int src_stride,
    int dst_x, int dst_y, int dst_rw, int dst_rh,
    int src_x, int src_y, int src_rw, int src_rh) {
    ab_mark_used();
    if (dst_is_dib) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_store_n(&g_ab_dibsection_skipped, __atomic_load_n(&g_ab_dibsection_skipped, __ATOMIC_RELAXED) + 1u, __ATOMIC_RELAXED);
        return 1;
    }
    if (!dst_bits || !src_bits || dst_bits == src_bits ||
        dst_rw <= 0 || dst_rh <= 0 || src_rw <= 0 || src_rh <= 0 ||
        dst_w <= 0 || dst_w > (int)KBT1_MAX_DIB_W ||
        dst_h <= 0 || dst_h > (int)KBT1_MAX_DIB_H ||
        dst_stride <= 0 || (uint32_t)dst_stride < (uint32_t)dst_w * 4u ||
        src_w <= 0 || src_w > 65535 || src_h <= 0 || src_h > 65535 ||
        src_stride <= 0 || (uint32_t)src_stride < (uint32_t)src_w * 4u ||
        dst_x < 0 || dst_y < 0 ||
        (uint32_t)dst_x > (uint32_t)dst_w || (uint32_t)dst_rw > (uint32_t)dst_w - (uint32_t)dst_x ||
        (uint32_t)dst_y > (uint32_t)dst_h || (uint32_t)dst_rh > (uint32_t)dst_h - (uint32_t)dst_y ||
        src_x < 0 || src_y < 0 ||
        (uint32_t)src_x > (uint32_t)src_w || (uint32_t)src_rw > (uint32_t)src_w - (uint32_t)src_x ||
        (uint32_t)src_y > (uint32_t)src_h || (uint32_t)src_rh > (uint32_t)src_h - (uint32_t)src_y) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }
    const uint64_t dst_va = (uint64_t)(uintptr_t)dst_bits;
    const uint64_t src_va = (uint64_t)(uintptr_t)src_bits;
    const uint64_t dst_bytes = (uint64_t)(uint32_t)dst_stride * (uint64_t)(uint32_t)dst_h;
    const uint64_t src_bytes = (uint64_t)(uint32_t)src_stride * (uint64_t)(uint32_t)src_h;
    if (dst_bytes > (uint64_t)KBT1_MAX_DIB_BYTES ||
        src_bytes > (uint64_t)KBT1_MAX_SRC_BYTES ||
        ab_ranges_overlap(src_va, src_bytes, dst_va, dst_bytes)) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }

    if (g_ab.count > 0u) {
        if (dst_va != g_ab.dst_dib_va ||
            (uint32_t)dst_w != g_ab.dst_w ||
            (uint32_t)dst_h != g_ab.dst_h ||
            (uint32_t)dst_stride != g_ab.dst_stride) {
            __atomic_add_fetch(&g_ab_dst_switch_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        } else if (ab_ranges_overlap(src_va, src_bytes, g_ab.dst_dib_va, g_ab.dst_bytes)) {
            __atomic_add_fetch(&g_ab_hazard_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        } else if (g_ab.count + 1u > KWFEX_AUTOBATCH_CAP) {
            __atomic_add_fetch(&g_ab_overflow_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        }
    }

    if (g_ab.count == 0u) {
        g_ab.dst_dib_va = dst_va;
        g_ab.dst_w = (uint32_t)dst_w;
        g_ab.dst_h = (uint32_t)dst_h;
        g_ab.dst_stride = (uint32_t)dst_stride;
        g_ab.dst_bytes = dst_bytes;
    }
    struct kbt1_cmd_v1 *c = &g_ab.cmds[g_ab.count++];
    memset(c, 0, sizeof(*c));
    c->op = KBT1_CMD_STRETCH_RECT;
    g_ab.has_dst_read = 1u;
    c->flags = KBT1_STRETCH_WINE_EXACT;
    c->dst_x = dst_x;
    c->dst_y = dst_y;
    c->width = (uint32_t)dst_rw;
    c->height = (uint32_t)dst_rh;
    c->color_argb = KBT1_STRETCH_SRC_WH(src_rw, src_rh);
    c->src_fmt = KBT1_FMT_BGRA;
    c->src_va = src_va;
    c->src_stride = (uint32_t)src_stride;
    c->src_x = (uint32_t)src_x;
    c->src_y = (uint32_t)src_y;
    c->src_atlas_w = (uint32_t)src_w;
    c->src_atlas_h = (uint32_t)src_h;
    g_ab_queued_cmds_tls++;
    __atomic_add_fetch(&g_ab_sb_queued, 1u, __ATOMIC_RELAXED);
    return 0;
}

/* ClearType/LCD subpixel glyph fast-path queueing KBT1_CMD_GLYPH_SUBPIXEL_LCD (op=12).
 * Copies the transient glyph mask rows into the TLS 64 KiB bump arena `g_ab_glyph_arena`
 * so `src_va` stays 100% valid until flush even if Wine evicts/frees `glyph->bits`.
 * Caller MUST ensure gamma_ramp == NULL || gamma_ramp->gamma == 1000.
 * Returns 0 if queued, 1 if ineligible (queue flushed). */
int kwfex_wine_autobatch_glyph_lcd_v1(
    const void *dst_bits, int dst_w, int dst_h, int dst_stride, int dst_is_dib,
    const void *glyph_bits, int glyph_stride, int ox, int oy,
    int dst_x, int dst_y, int w, int h, unsigned int text_pixel) {
    ab_mark_used();
    if (dst_is_dib) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_store_n(&g_ab_dibsection_skipped, __atomic_load_n(&g_ab_dibsection_skipped, __ATOMIC_RELAXED) + 1u, __ATOMIC_RELAXED);
        return 1;
    }
    if (!dst_bits || !glyph_bits || w <= 0 || h <= 0 || ox < 0 || oy < 0 ||
        glyph_stride <= 0 ||
        dst_w <= 0 || dst_w > (int)KBT1_MAX_DIB_W ||
        dst_h <= 0 || dst_h > (int)KBT1_MAX_DIB_H ||
        dst_stride <= 0 || (uint32_t)dst_stride < (uint32_t)dst_w * 4u ||
        dst_x < 0 || dst_y < 0 ||
        (uint32_t)dst_x > (uint32_t)dst_w || (uint32_t)w > (uint32_t)dst_w - (uint32_t)dst_x ||
        (uint32_t)dst_y > (uint32_t)dst_h || (uint32_t)h > (uint32_t)dst_h - (uint32_t)dst_y ||
        (uint64_t)(uint32_t)ox > (uint64_t)(uint32_t)glyph_stride / 4u ||
        (uint64_t)(uint32_t)w > (uint64_t)(uint32_t)glyph_stride / 4u - (uint64_t)(uint32_t)ox) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_gl_fallback, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }
    const uint64_t row_bytes64 = (uint64_t)(uint32_t)w * 4u;
    const uint64_t copy_bytes64 = row_bytes64 * (uint64_t)(uint32_t)h;
    if (copy_bytes64 == 0u || copy_bytes64 > KWFEX_AB_GLYPH_ARENA_BYTES) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_gl_fallback, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }
    const uint32_t row_bytes = (uint32_t)row_bytes64;
    const uint32_t copy_bytes = (uint32_t)copy_bytes64;
    const uint64_t dst_va = (uint64_t)(uintptr_t)dst_bits;
    const uint64_t dst_bytes = (uint64_t)(uint32_t)dst_stride * (uint64_t)(uint32_t)dst_h;
    if (dst_bytes > (uint64_t)KBT1_MAX_DIB_BYTES) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }

    if (g_ab.count > 0u) {
        if (dst_va != g_ab.dst_dib_va ||
            (uint32_t)dst_w != g_ab.dst_w ||
            (uint32_t)dst_h != g_ab.dst_h ||
            (uint32_t)dst_stride != g_ab.dst_stride) {
            __atomic_add_fetch(&g_ab_dst_switch_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        } else if (g_ab.count + 1u > KWFEX_AUTOBATCH_CAP ||
                   g_ab_glyph_arena_off > KWFEX_AB_GLYPH_ARENA_BYTES - copy_bytes) {
            __atomic_add_fetch(&g_ab_overflow_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
        }
    }

    uint8_t *arena_dst = g_ab_glyph_arena + g_ab_glyph_arena_off;
    const uint8_t *src_base = (const uint8_t *)glyph_bits + (size_t)oy * (size_t)glyph_stride + (size_t)ox * 4u;
    if (ox == 0 && row_bytes == (uint32_t)glyph_stride && (((uint32_t)glyph_stride & 3u) == 0u)) {
        memcpy(arena_dst, src_base, copy_bytes);
    } else {
        for (int row = 0; row < h; ++row) {
            memcpy(arena_dst + (size_t)row * row_bytes, src_base + (size_t)row * (size_t)glyph_stride, row_bytes);
        }
    }
    g_ab_glyph_arena_off += copy_bytes;

    if (g_ab.count == 0u) {
        g_ab.dst_dib_va = dst_va;
        g_ab.dst_w = (uint32_t)dst_w;
        g_ab.dst_h = (uint32_t)dst_h;
        g_ab.dst_stride = (uint32_t)dst_stride;
        g_ab.dst_bytes = dst_bytes;
    }
    struct kbt1_cmd_v1 *c = &g_ab.cmds[g_ab.count++];
    c->op = KBT1_CMD_GLYPH_SUBPIXEL_LCD;
    g_ab.has_dst_read = 1u;
    c->flags = KBT1_GLYPH_ZERO_DST_ALPHA; /* Wine 11.0 draw_subpixel_glyph_8888 clears byte 3 (0x00RRGGBB) */
    c->dst_x = dst_x;
    c->dst_y = dst_y;
    c->width = (uint32_t)w;
    c->height = (uint32_t)h;
    c->color_argb = 0xff000000u | (text_pixel & 0x00ffffffu);
    c->src_fmt = KBT1_FMT_BGRA;
    c->src_va = (uint64_t)(uintptr_t)arena_dst;
    c->src_stride = row_bytes;
    c->src_x = 0u;
    c->src_y = 0u;
    c->reserved0 = 0u;
    c->src_atlas_w = (uint32_t)w;
    c->src_atlas_h = (uint32_t)h;
    g_ab_queued_cmds_tls++;
    g_ab_gl_queued_tls++;
    return 0;
}

/* Grayscale AA16 glyph fast-path queueing KBT1_CMD_GLYPH_ALPHA8 (op=11) with
 * flags = KBT1_GLYPH_WINE_AA16 (0x2u). Matches Wine 11.0 `draw_glyph_8888`
 * (`primitives.c:6136-6154`) and PR #122 `3b45ced2` wire layout byte-for-byte:
 *   - `src_va + 0`:   128 B header (17 x 6 B intensity_range + 26 B zero pad)
 *   - `src_va + 128`: w * h bytes of 0..16 coverage mask (`bpp = 1`).
 * Copies BOTH `ranges[17]` and the mask rows into the TLS 64 KiB bump arena. */
int kwfex_wine_autobatch_glyph_aa16_v1(
    const void *dst_bits, int dst_w, int dst_h, int dst_stride, int dst_is_dib,
    const void *glyph_bits, int glyph_stride, int ox, int oy,
    int dst_x, int dst_y, int w, int h, unsigned int text_pixel,
    const void *ranges_17) {
    ab_mark_used();
    if (dst_is_dib) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_store_n(&g_ab_dibsection_skipped, __atomic_load_n(&g_ab_dibsection_skipped, __ATOMIC_RELAXED) + 1u, __ATOMIC_RELAXED);
        return 1;
    }
    if (!dst_bits || !glyph_bits || !ranges_17 || w <= 0 || h <= 0 || ox < 0 || oy < 0 ||
        glyph_stride <= 0 ||
        dst_w <= 0 || dst_w > (int)KBT1_MAX_DIB_W ||
        dst_h <= 0 || dst_h > (int)KBT1_MAX_DIB_H ||
        dst_stride <= 0 || (uint32_t)dst_stride < (uint32_t)dst_w * 4u ||
        dst_x < 0 || dst_y < 0 ||
        (uint32_t)dst_x > (uint32_t)dst_w || (uint32_t)w > (uint32_t)dst_w - (uint32_t)dst_x ||
        (uint32_t)dst_y > (uint32_t)dst_h || (uint32_t)h > (uint32_t)dst_h - (uint32_t)dst_y ||
        (uint32_t)ox > (uint32_t)glyph_stride ||
        (uint32_t)w > (uint32_t)glyph_stride - (uint32_t)ox) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_gl_fallback, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }
    const uint64_t mask_bytes64 = (uint64_t)(uint32_t)w * (uint64_t)(uint32_t)h;
    const uint64_t total_bytes64 = (uint64_t)KBT1_WINE_AA16_HDR_BYTES + mask_bytes64;
    if (mask_bytes64 == 0u || total_bytes64 > KWFEX_AB_GLYPH_ARENA_BYTES) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_gl_fallback, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }
    const uint32_t row_bytes = (uint32_t)w;
    const uint32_t total_bytes = (uint32_t)total_bytes64;
    const uint64_t dst_va = (uint64_t)(uintptr_t)dst_bits;
    const uint64_t dst_bytes = (uint64_t)(uint32_t)dst_stride * (uint64_t)(uint32_t)dst_h;
    if (dst_bytes > (uint64_t)KBT1_MAX_DIB_BYTES) {
        kwfex_wine_autobatch_flush_v1();
        __atomic_add_fetch(&g_ab_gl_fallback, 1u, __ATOMIC_RELAXED);
        __atomic_add_fetch(&g_ab_ineligible_fb, 1u, __ATOMIC_RELAXED);
        return 1;
    }

    const uint32_t color_rgb = text_pixel & 0x00ffffffu;
    const uint32_t ranges_bytes = (uint32_t)(17u * sizeof(struct kbt1_wine_aa16_range_v1));
    int reuse_ranges = 0;
    if (g_ab.count > 0u && g_ab_last_aa16_valid &&
        g_ab_last_aa16_color == color_rgb &&
        memcmp(g_ab_last_aa16_ranges, ranges_17, ranges_bytes) == 0) {
        reuse_ranges = 1;
    }
    const uint32_t need_bytes = reuse_ranges ? (uint32_t)mask_bytes64 : total_bytes;

    if (g_ab.count > 0u) {
        if (dst_va != g_ab.dst_dib_va ||
            (uint32_t)dst_w != g_ab.dst_w ||
            (uint32_t)dst_h != g_ab.dst_h ||
            (uint32_t)dst_stride != g_ab.dst_stride) {
            __atomic_add_fetch(&g_ab_dst_switch_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
            reuse_ranges = 0;
        } else if (g_ab.count + 1u > KWFEX_AUTOBATCH_CAP ||
                   g_ab_glyph_arena_off > KWFEX_AB_GLYPH_ARENA_BYTES - need_bytes) {
            __atomic_add_fetch(&g_ab_overflow_flushes, 1u, __ATOMIC_RELAXED);
            ab_flush_internal(0);
            reuse_ranges = 0;
        }
    }

    const uint32_t write_bytes = reuse_ranges ? (uint32_t)mask_bytes64 : total_bytes;
    uint8_t *arena_dst = g_ab_glyph_arena + g_ab_glyph_arena_off;
    uint8_t *mask_dst;
    if (reuse_ranges) {
        mask_dst = arena_dst;
    } else {
        memcpy(arena_dst, ranges_17, ranges_bytes);
        /* Zero 26-byte tail pad (102..128) with inline stores instead of memset call. */
        uint64_t z0 = 0ULL;
        memcpy(arena_dst + 102u, &z0, 8u);
        memcpy(arena_dst + 110u, &z0, 8u);
        memcpy(arena_dst + 118u, &z0, 8u);
        arena_dst[126u] = 0u;
        arena_dst[127u] = 0u;
        mask_dst = arena_dst + KBT1_WINE_AA16_HDR_BYTES;
        g_ab_last_aa16_valid = 1u;
        g_ab_last_aa16_color = color_rgb;
        memcpy(g_ab_last_aa16_ranges, ranges_17, ranges_bytes);
    }
    const uint8_t *src_base = (const uint8_t *)glyph_bits + (size_t)oy * (size_t)glyph_stride + (size_t)ox;
    if (ox == 0 && row_bytes == (uint32_t)glyph_stride) {
        memcpy(mask_dst, src_base, (size_t)mask_bytes64);
    } else {
        for (int row = 0; row < h; ++row) {
            memcpy(mask_dst + (size_t)row * row_bytes, src_base + (size_t)row * (size_t)glyph_stride, row_bytes);
        }
    }
    g_ab_glyph_arena_off += write_bytes;

    if (g_ab.count == 0u) {
        g_ab.dst_dib_va = dst_va;
        g_ab.dst_w = (uint32_t)dst_w;
        g_ab.dst_h = (uint32_t)dst_h;
        g_ab.dst_stride = (uint32_t)dst_stride;
        g_ab.dst_bytes = dst_bytes;
    }
    struct kbt1_cmd_v1 *c = &g_ab.cmds[g_ab.count++];
    c->op = KBT1_CMD_GLYPH_ALPHA8;
    g_ab.has_dst_read = 1u;
    c->flags = reuse_ranges ? (KBT1_GLYPH_WINE_AA16 | KBT1_GLYPH_REUSE_LAST_RANGES) : KBT1_GLYPH_WINE_AA16;
    c->dst_x = dst_x;
    c->dst_y = dst_y;
    c->width = (uint32_t)w;
    c->height = (uint32_t)h;
    c->color_argb = color_rgb;
    c->src_fmt = KBT1_FMT_BGRA;
    c->src_va = (uint64_t)(uintptr_t)arena_dst;
    c->src_stride = row_bytes;
    c->src_x = 0u;
    c->src_y = 0u;
    c->reserved0 = 0u;
    c->src_atlas_w = (uint32_t)w;
    c->src_atlas_h = (uint32_t)h;
    g_ab_queued_cmds_tls++;
    g_ab_gl_queued_tls++;
    return 0;
}
