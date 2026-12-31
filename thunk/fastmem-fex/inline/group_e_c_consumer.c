// SPDX-License-Identifier: MIT
/*
 * Real Clang-compiled Group E consumer for kwfex_guestva_raw.page_slice_{read,write,rw}
 * AND in-place lowered kwfex_backing_raw.* backing-memory intrinsics.
 * Compiled with: clang --target=wasm32-unknown-unknown -std=c11 -ffreestanding
 *   -fno-builtin -O2 -msimd128 -mno-atomics -Wall -Wextra -Werror
 *
 * Strictly MIT, zero external deps.
 */
#include <stdint.h>
#include <wasm_simd128.h>

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read")))
extern int32_t gva_ps_read(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write")))
extern int32_t gva_ps_write(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw")))
extern int32_t gva_ps_rw(uint64_t dst_va, uint64_t src_va, int32_t max_bytes, uint64_t *out_offs);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw3")))
extern int32_t gva_ps_rw3(uint64_t dst_va, uint64_t src1_va, uint64_t src2_va, int32_t max_bytes, uint64_t *out_offs);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u8")))
extern uint32_t back_load_u8(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u8")))
extern void back_store_u8(uint64_t off, uint32_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u16")))
extern uint32_t back_load_u16(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u16")))
extern void back_store_u16(uint64_t off, uint32_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u32")))
extern uint32_t back_load_u32(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u32")))
extern void back_store_u32(uint64_t off, uint32_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u64")))
extern uint64_t back_load_u64(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u64")))
extern void back_store_u64(uint64_t off, uint64_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_v128")))
extern v128_t back_load_v128(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_v128")))
extern void back_store_v128(uint64_t off, v128_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy_b2b")))
extern void back_copy_b2b(uint64_t dst_off, uint64_t src_off, int32_t len);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy_b2p")))
extern void back_copy_b2p(void *priv_dst, uint64_t back_src, int32_t len);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy_p2b")))
extern void back_copy_p2b(uint64_t back_dst, const void *priv_src, int32_t len);

__attribute__((import_module("kwfex_backing_raw"), import_name("fill_b")))
extern void back_fill_b(uint64_t dst_off, int32_t byte_val, int32_t len);

__attribute__((import_module("kwfex_backing_raw"), import_name("fill_u32")))
extern void back_fill_u32(uint64_t dst_off, uint32_t val, int32_t count_u32);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_f32")))
extern float back_load_f32(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_f32")))
extern void back_store_f32(uint64_t off, float val);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_f64")))
extern double back_load_f64(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_f64")))
extern void back_store_f64(uint64_t off, double val);

__attribute__((export_name("test_ps_read")))
int32_t test_ps_read(uint64_t va, int32_t max_bytes, uint64_t *out_off) {
    return gva_ps_read(va, max_bytes, out_off);
}

__attribute__((export_name("test_ps_write")))
int32_t test_ps_write(uint64_t va, int32_t max_bytes, uint64_t *out_off) {
    return gva_ps_write(va, max_bytes, out_off);
}

__attribute__((export_name("test_ps_rw")))
int32_t test_ps_rw(uint64_t dst_va, uint64_t src_va, int32_t max_bytes, uint64_t *out_offs) {
    return gva_ps_rw(dst_va, src_va, max_bytes, out_offs);
}

__attribute__((export_name("test_ps_rw3")))
int32_t test_ps_rw3(uint64_t dst_va, uint64_t src1_va, uint64_t src2_va, int32_t max_bytes, uint64_t *out_offs) {
    return gva_ps_rw3(dst_va, src1_va, src2_va, max_bytes, out_offs);
}

__attribute__((export_name("walk_ps_rw")))
int32_t walk_ps_rw(uint64_t dst_va, uint64_t src_va, int32_t total_bytes,
                   uint64_t *log_buf, int32_t max_entries, int32_t *out_counts) {
    int32_t rem = total_bytes;
    int32_t fast_chunks = 0;
    int32_t fallbacks = 0;
    int32_t idx = 0;
    while (rem > 0) {
        uint64_t offs[2] = { 0, 0 };
        int32_t n = gva_ps_rw(dst_va, src_va, rem, offs);
        if (n <= 0) {
            fallbacks++;
            dst_va += 1;
            src_va += 1;
            rem -= 1;
        } else {
            fast_chunks++;
            if (idx < max_entries) {
                log_buf[idx * 3 + 0] = offs[0];
                log_buf[idx * 3 + 1] = offs[1];
                log_buf[idx * 3 + 2] = (uint64_t)(uint32_t)n;
                idx++;
            }
            dst_va += (uint64_t)(uint32_t)n;
            src_va += (uint64_t)(uint32_t)n;
            rem -= n;
        }
    }
    out_counts[0] = fast_chunks;
    out_counts[1] = fallbacks;
    return idx;
}

/* Real Clang-compiled Group E copy_xor_u32 (scalar): returns 0 if 100% fast path, >0 on fallback needed. */
__attribute__((export_name("c_group_e_copy_xor_u32")))
int32_t c_group_e_copy_xor_u32(uint64_t dst_va, uint64_t src_va, int32_t n_u32) {
    int32_t rem = n_u32 * 4;
    int32_t fallbacks = 0;
    while (rem > 0) {
        uint64_t offs[2];
        int32_t n = gva_ps_rw(dst_va, src_va, rem, offs);
        if (n < 4) {
            fallbacks++;
            return fallbacks; /* caller runs checked C fallback with 0 partial corruption */
        }
        uint64_t d = offs[0];
        uint64_t s = offs[1];
        int32_t chunk = n & ~3;
        for (int32_t i = 0; i < chunk; i += 4) {
            uint32_t v = back_load_u32(s + (uint64_t)i) ^ 0x5a5a5a5au;
            back_store_u32(d + (uint64_t)i, v);
        }
        dst_va += (uint64_t)(uint32_t)chunk;
        src_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
    }
    return fallbacks;
}

/* Real Clang-compiled Group E copy_xor_v128 (SIMD 4 px/iter + scalar tail). */
__attribute__((export_name("c_group_e_copy_xor_v128")))
int32_t c_group_e_copy_xor_v128(uint64_t dst_va, uint64_t src_va, int32_t n_u32) {
    int32_t rem = n_u32 * 4;
    int32_t fallbacks = 0;
    const v128_t key = wasm_i32x4_splat(0x5a5a5a5a);
    while (rem > 0) {
        uint64_t offs[2];
        int32_t n = gva_ps_rw(dst_va, src_va, rem, offs);
        if (n < 4) {
            fallbacks++;
            return fallbacks;
        }
        uint64_t d = offs[0];
        uint64_t s = offs[1];
        int32_t chunk = n & ~3;
        int32_t vec_end = chunk & ~15;
        int32_t i = 0;
        for (; i < vec_end; i += 16) {
            v128_t v = wasm_v128_xor(back_load_v128(s + (uint64_t)i), key);
            back_store_v128(d + (uint64_t)i, v);
        }
        for (; i < chunk; i += 4) {
            back_store_u32(d + (uint64_t)i, back_load_u32(s + (uint64_t)i) ^ 0x5a5a5a5au);
        }
        dst_va += (uint64_t)(uint32_t)chunk;
        src_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
    }
    return fallbacks;
}

/* Real Clang-compiled Group E blend_3stream_u32 (scalar, single page_slice_rw3 call!). */
__attribute__((export_name("c_group_e_blend_3stream_u32")))
int32_t c_group_e_blend_3stream_u32(uint64_t dst_va, uint64_t a_va, uint64_t b_va, int32_t n_u32) {
    int32_t rem = n_u32 * 4;
    while (rem > 0) {
        uint64_t offs[3];
        int32_t n = gva_ps_rw3(dst_va, a_va, b_va, rem, offs);
        if (n < 4) return 1;
        uint64_t d = offs[0];
        uint64_t a = offs[1];
        uint64_t b = offs[2];
        int32_t chunk = n & ~3;
        for (int32_t i = 0; i < chunk; i += 4) {
            uint32_t pa = (back_load_u32(a + (uint64_t)i) >> 1) & 0x7f7f7f7fu;
            uint32_t pb = (back_load_u32(b + (uint64_t)i) >> 1) & 0x7f7f7f7fu;
            back_store_u32(d + (uint64_t)i, pa + pb);
        }
        dst_va += (uint64_t)(uint32_t)chunk;
        a_va += (uint64_t)(uint32_t)chunk;
        b_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
    }
    return 0;
}

/* Real Clang-compiled Group E blend_3stream_v128 (SIMD 4 px/iter, single page_slice_rw3 call!). */
__attribute__((export_name("c_group_e_blend_3stream_v128")))
int32_t c_group_e_blend_3stream_v128(uint64_t dst_va, uint64_t a_va, uint64_t b_va, int32_t n_u32) {
    int32_t rem = n_u32 * 4;
    const v128_t mask = wasm_i32x4_splat(0x7f7f7f7f);
    while (rem > 0) {
        uint64_t offs[3];
        int32_t n = gva_ps_rw3(dst_va, a_va, b_va, rem, offs);
        if (n < 4) return 1;
        uint64_t d = offs[0];
        uint64_t a = offs[1];
        uint64_t b = offs[2];
        int32_t chunk = n & ~3;
        int32_t vec_end = chunk & ~15;
        int32_t i = 0;
        for (; i < vec_end; i += 16) {
            v128_t pa = wasm_v128_and(wasm_u32x4_shr(back_load_v128(a + (uint64_t)i), 1), mask);
            v128_t pb = wasm_v128_and(wasm_u32x4_shr(back_load_v128(b + (uint64_t)i), 1), mask);
            back_store_v128(d + (uint64_t)i, wasm_i32x4_add(pa, pb));
        }
        for (; i < chunk; i += 4) {
            uint32_t pa = (back_load_u32(a + (uint64_t)i) >> 1) & 0x7f7f7f7fu;
            uint32_t pb = (back_load_u32(b + (uint64_t)i) >> 1) & 0x7f7f7f7fu;
            back_store_u32(d + (uint64_t)i, pa + pb);
        }
        dst_va += (uint64_t)(uint32_t)chunk;
        a_va += (uint64_t)(uint32_t)chunk;
        b_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
    }
    return 0;
}

/* Real Clang-compiled Group E blend_4stream_u32 (scalar, page_slice_rw3 + page_slice_read). */
__attribute__((export_name("c_group_e_blend_4stream_u32")))
int32_t c_group_e_blend_4stream_u32(uint64_t dst_va, uint64_t a_va, uint64_t b_va, uint64_t m_va, int32_t n_u32) {
    int32_t rem = n_u32 * 4;
    while (rem > 0) {
        uint64_t offs[3];
        uint64_t m_off = 0;
        int32_t n = gva_ps_rw3(dst_va, a_va, b_va, rem, offs);
        if (n < 4) return 1;
        int32_t nm = gva_ps_read(m_va, n, &m_off);
        if (nm < 4) return 1;
        uint64_t d = offs[0];
        uint64_t a = offs[1];
        uint64_t b = offs[2];
        int32_t chunk = nm & ~3;
        uint64_t diff_dm = d >= m_off ? (d - m_off) : (m_off - d);
        if (diff_dm < (uint64_t)(uint32_t)chunk) return 1;
        for (int32_t i = 0; i < chunk; i += 4) {
            uint32_t pa = (back_load_u32(a + (uint64_t)i) >> 1) & 0x7f7f7f7fu;
            uint32_t pb = (back_load_u32(b + (uint64_t)i) >> 1) & 0x7f7f7f7fu;
            uint32_t pm = back_load_u32(m_off + (uint64_t)i);
            back_store_u32(d + (uint64_t)i, (pa + pb) ^ pm);
        }
        dst_va += (uint64_t)(uint32_t)chunk;
        a_va += (uint64_t)(uint32_t)chunk;
        b_va += (uint64_t)(uint32_t)chunk;
        m_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
    }
    return 0;
}

/* Real Clang-compiled Group E blend_4stream_v128 (SIMD 4 px/iter). */
__attribute__((export_name("c_group_e_blend_4stream_v128")))
int32_t c_group_e_blend_4stream_v128(uint64_t dst_va, uint64_t a_va, uint64_t b_va, uint64_t m_va, int32_t n_u32) {
    int32_t rem = n_u32 * 4;
    const v128_t mask = wasm_i32x4_splat(0x7f7f7f7f);
    while (rem > 0) {
        uint64_t offs[3];
        uint64_t m_off = 0;
        int32_t n = gva_ps_rw3(dst_va, a_va, b_va, rem, offs);
        if (n < 4) return 1;
        int32_t nm = gva_ps_read(m_va, n, &m_off);
        if (nm < 4) return 1;
        uint64_t d = offs[0];
        uint64_t a = offs[1];
        uint64_t b = offs[2];
        int32_t chunk = nm & ~3;
        uint64_t diff_dm = d >= m_off ? (d - m_off) : (m_off - d);
        if (diff_dm < (uint64_t)(uint32_t)chunk) return 1;
        int32_t vec_end = chunk & ~15;
        int32_t i = 0;
        for (; i < vec_end; i += 16) {
            v128_t pa = wasm_v128_and(wasm_u32x4_shr(back_load_v128(a + (uint64_t)i), 1), mask);
            v128_t pb = wasm_v128_and(wasm_u32x4_shr(back_load_v128(b + (uint64_t)i), 1), mask);
            v128_t pm = back_load_v128(m_off + (uint64_t)i);
            back_store_v128(d + (uint64_t)i, wasm_v128_xor(wasm_i32x4_add(pa, pb), pm));
        }
        for (; i < chunk; i += 4) {
            uint32_t pa = (back_load_u32(a + (uint64_t)i) >> 1) & 0x7f7f7f7fu;
            uint32_t pb = (back_load_u32(b + (uint64_t)i) >> 1) & 0x7f7f7f7fu;
            uint32_t pm = back_load_u32(m_off + (uint64_t)i);
            back_store_u32(d + (uint64_t)i, (pa + pb) ^ pm);
        }
        dst_va += (uint64_t)(uint32_t)chunk;
        a_va += (uint64_t)(uint32_t)chunk;
        b_va += (uint64_t)(uint32_t)chunk;
        m_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
    }
    return 0;
}

__attribute__((export_name("c_group_e_copy_b2b")))
int32_t c_group_e_copy_b2b(uint64_t dst_va, uint64_t src_va, int32_t total_bytes) {
    int32_t rem = total_bytes;
    while (rem > 0) {
        uint64_t offs[2];
        int32_t n = gva_ps_rw(dst_va, src_va, rem, offs);
        if (n <= 0) return 1;
        back_copy_b2b(offs[0], offs[1], n);
        dst_va += (uint64_t)(uint32_t)n;
        src_va += (uint64_t)(uint32_t)n;
        rem -= n;
    }
    return 0;
}

__attribute__((export_name("c_group_e_fill_b")))
int32_t c_group_e_fill_b(uint64_t dst_va, int32_t byte_val, int32_t total_bytes) {
    int32_t rem = total_bytes;
    while (rem > 0) {
        uint64_t d_off = 0;
        int32_t n = gva_ps_write(dst_va, rem, &d_off);
        if (n <= 0) return 1;
        back_fill_b(d_off, byte_val, n);
        dst_va += (uint64_t)(uint32_t)n;
        rem -= n;
    }
    return 0;
}

__attribute__((export_name("c_group_e_fill_u32")))
int32_t c_group_e_fill_u32(uint64_t dst_va, uint32_t color, int32_t n_u32) {
    int32_t rem = n_u32 * 4;
    while (rem > 0) {
        uint64_t d_off = 0;
        int32_t n = gva_ps_write(dst_va, rem, &d_off);
        if (n < 4) return 1;
        int32_t chunk_px = n >> 2;
        back_fill_u32(d_off, color, chunk_px);
        int32_t chunk_b = chunk_px << 2;
        dst_va += (uint64_t)(uint32_t)chunk_b;
        rem -= chunk_b;
    }
    return 0;
}

__attribute__((export_name("c_group_e_scale_add_f32")))
int32_t c_group_e_scale_add_f32(uint64_t dst_va, uint64_t src_va, float scale, float bias, int32_t n_f32) {
    int32_t rem = n_f32 * 4;
    while (rem > 0) {
        uint64_t offs[2];
        int32_t n = gva_ps_rw(dst_va, src_va, rem, offs);
        if (n < 4) return 1;
        uint64_t d = offs[0];
        uint64_t s = offs[1];
        int32_t chunk = n & ~3;
        for (int32_t i = 0; i < chunk; i += 4) {
            back_store_f32(d + (uint64_t)i, back_load_f32(s + (uint64_t)i) * scale + bias);
        }
        dst_va += (uint64_t)(uint32_t)chunk;
        src_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
    }
    return 0;
}

__attribute__((export_name("c_group_e_scale_add_f64")))
int32_t c_group_e_scale_add_f64(uint64_t dst_va, uint64_t src_va, double scale, double bias, int32_t n_f64) {
    int32_t rem = n_f64 * 8;
    while (rem > 0) {
        uint64_t offs[2];
        int32_t n = gva_ps_rw(dst_va, src_va, rem, offs);
        if (n < 8) return 1;
        uint64_t d = offs[0];
        uint64_t s = offs[1];
        int32_t chunk = n & ~7;
        for (int32_t i = 0; i < chunk; i += 8) {
            back_store_f64(d + (uint64_t)i, back_load_f64(s + (uint64_t)i) * scale + bias);
        }
        dst_va += (uint64_t)(uint32_t)chunk;
        src_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
    }
    return 0;
}

__attribute__((export_name("c_group_e_rw_u8_u16_u64_unaligned")))
int32_t c_group_e_rw_u8_u16_u64_unaligned(uint64_t dst_va, uint64_t src_va, int32_t total_bytes) {
    int32_t rem = total_bytes;
    while (rem > 0) {
        uint64_t offs[2];
        int32_t n = gva_ps_rw(dst_va, src_va, rem, offs);
        if (n <= 0) return 1;
        uint64_t d = offs[0];
        uint64_t s = offs[1];
        int32_t i = 0;
        for (; i + 8 <= n; i += 8) {
            back_store_u64(d + (uint64_t)i, back_load_u64(s + (uint64_t)i) ^ 0x5a5a5a5a5a5a5a5aULL);
        }
        for (; i + 2 <= n; i += 2) {
            back_store_u16(d + (uint64_t)i, back_load_u16(s + (uint64_t)i) ^ 0x5a5au);
        }
        for (; i < n; i++) {
            back_store_u8(d + (uint64_t)i, back_load_u8(s + (uint64_t)i) ^ 0x5au);
        }
        dst_va += (uint64_t)(uint32_t)n;
        src_va += (uint64_t)(uint32_t)n;
        rem -= n;
    }
    return 0;
}

/* Page-chunked copy_b2p -> private -O2 -msimd128 transform -> copy_p2b stream loop! */
__attribute__((export_name("c_group_e_stream_xor_v128")))
int32_t c_group_e_stream_xor_v128(uint64_t dst_va, uint64_t src_va, int32_t n_u32) {
    uint32_t scratch[1024]; /* 4 KiB private linear memory scratch buffer */
    int32_t rem = n_u32 * 4;
    const v128_t key = wasm_i32x4_splat(0x5a5a5a5a);
    while (rem > 0) {
        uint64_t offs[2];
        int32_t n = gva_ps_rw(dst_va, src_va, rem, offs);
        if (n < 4) return 1;
        int32_t chunk = n & ~3;
        back_copy_b2p(scratch, offs[1], chunk);
        int32_t vec_end = chunk & ~15;
        int32_t i = 0;
        for (; i < vec_end; i += 16) {
            v128_t *p = (v128_t *)((uint8_t *)scratch + i);
            *p = wasm_v128_xor(*p, key);
        }
        for (; i < chunk; i += 4) {
            scratch[i >> 2] ^= 0x5a5a5a5au;
        }
        back_copy_p2b(offs[0], scratch, chunk);
        dst_va += (uint64_t)(uint32_t)chunk;
        src_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
    }
    return 0;
}

/* Companion -O2 -msimd128 private-memory vector loop proving Clang SIMD coexists cleanly. */
__attribute__((export_name("simd_xor_private")))
void simd_xor_private(uint32_t *dst, const uint32_t *src, int32_t n_u32) {
    for (int32_t i = 0; i < n_u32; i++) {
        dst[i] = src[i] ^ 0x5a5a5a5au;
    }
}
