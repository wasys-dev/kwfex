// SPDX-License-Identifier: MIT
/*
 * Real Clang-compiled Group E consumer for kwfex_guestva_raw.page_slice_{read,write,rw}.
 * Compiled with: clang --target=wasm32-unknown-unknown -std=c11 -ffreestanding
 *   -fno-builtin -O2 -msimd128 -Wall -Wextra -Werror
 *
 * Strictly MIT, zero external deps. Tests Z3 #115's lowered C-callable
 * page-slice intrinsics across up64, up64_shared, and up32_shared.
 */
#include <stdint.h>

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read")))
extern int32_t gva_ps_read(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write")))
extern int32_t gva_ps_write(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw")))
extern int32_t gva_ps_rw(uint64_t dst_va, uint64_t src_va, int32_t max_bytes, uint64_t *out_offs);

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

/* Walks a multi-page range calling page_slice_rw; records (fast_chunks, fallbacks)
 * and every chunk's translated (dst_off, src_off, len) into caller's private log buffer. */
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
            /* Step forward 1 byte on fallback (test harness handles checked C path). */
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

/* Companion -O2 -msimd128 private-memory vector loop proving Clang SIMD coexists cleanly. */
__attribute__((export_name("simd_xor_private")))
void simd_xor_private(uint32_t *dst, const uint32_t *src, int32_t n_u32) {
    for (int32_t i = 0; i < n_u32; i++) {
        dst[i] = src[i] ^ 0x5a5a5a5au;
    }
}
