/* SPDX-License-Identifier: MIT
 * Persistent single-socket AF_UNIX provider bridging Wine 11.0 win32u.so
 * blend_rect() to H3 #111's resident single-instance Wasm host.
 * ZERO per-call subprocess, ZERO per-call Wasm instance, ZERO mutation on fallback!
 *
 * NOTE: This bridge proves end-to-end host Wine 11.0 -> win32u.so -> H3 #111
 * resident Wasm byte-exact parity. It is explicitly labeled
 * host_x86_64_wine11_resident_wasm_end_to_end (distinct from in-guest ABI 10 MM).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "kwfex_wine_dib_blend_contract_v1.h"

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_fd = -1;

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int read_all(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        ssize_t r = recv(fd, p, n, 0);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

static int surface_span(const struct kwfex_wine_dib_surface_v1 *s, uint64_t *min_va, uint32_t *len) {
    if (s->width <= 0 || s->height <= 0 || s->bit_count != 32 || s->stride == 0) return -1;
    uint64_t abs_s = (uint64_t)(s->stride < 0 ? -(int64_t)s->stride : s->stride);
    uint64_t row_b = (uint64_t)s->width * 4u;
    if ((abs_s & 3u) != 0 || abs_s < row_b) return -1;
    uint64_t span_down = abs_s * (uint64_t)(s->height - 1);
    uint64_t total = span_down + row_b;
    if (total > (1u << 20)) return -1; /* match H3 1 MiB cap */
    *min_va = (s->stride > 0) ? s->bits_va : (s->bits_va - span_down);
    *len = (uint32_t)total;
    return 0;
}

static int ensure_connected(void) {
    if (g_fd >= 0) return g_fd;
    const char *path = getenv("KWFEX_WINE_DIB_BLEND_SOCK");
    if (!path || !path[0]) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sun.sun_path)) { close(fd); return -1; }
    strcpy(sun.sun_path, path);
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
        close(fd);
        return -1;
    }
    g_fd = fd;
    return g_fd;
}

__attribute__((destructor))
static void close_sock(void) {
    if (g_fd >= 0) { close(g_fd); g_fd = -1; }
}

int kwfex_wine_dib_blend_dispatch_v1(const struct kwfex_wine_blend_req_v1 *req, uint32_t *status_out) {
    if (status_out) *status_out = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    if (!req || req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
        if (status_out) *status_out = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
        return -1;
    }
    if (req->num_rects == 0 || req->num_rects > KWFEX_WINE_BLEND_MAX_RECTS) return -1;

    uint64_t dst_min = 0, src_min = 0;
    uint32_t dst_len = 0, src_len = 0;
    if (surface_span(&req->dst, &dst_min, &dst_len) != 0 ||
        surface_span(&req->src, &src_min, &src_len) != 0) {
        return -1;
    }
    uint32_t rect_bytes = req->num_rects * 16u;

    pthread_mutex_lock(&g_mu);
    int fd = ensure_connected();
    if (fd < 0) {
        pthread_mutex_unlock(&g_mu);
        return -1;
    }

    uint32_t hdr[3] = { src_len, dst_len, rect_bytes };
    uint64_t vas[2] = { src_min, dst_min };
    int rc = -1;
    if (write_all(fd, req, sizeof(*req)) == 0 &&
        write_all(fd, hdr, sizeof(hdr)) == 0 &&
        write_all(fd, vas, sizeof(vas)) == 0 &&
        write_all(fd, (const void *)(uintptr_t)req->rects_va, rect_bytes) == 0 &&
        write_all(fd, (const void *)(uintptr_t)src_min, src_len) == 0 &&
        write_all(fd, (const void *)(uintptr_t)dst_min, dst_len) == 0) {
        uint32_t reply[2] = { KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED, 0 };
        if (read_all(fd, reply, sizeof(reply)) == 0) {
            if (status_out) *status_out = reply[0];
            uint32_t nwrites = reply[1];
            /* Buffer all writes first? Server only emits nwrites > 0 when reply[0] == OK! */
            int ok = 1;
            for (uint32_t i = 0; i < nwrites; ++i) {
                uint64_t wva = 0;
                uint32_t wlen = 0;
                if (read_all(fd, &wva, 8) != 0 || read_all(fd, &wlen, 4) != 0 || wlen > dst_len ||
                    wva < dst_min || (wva - dst_min) + wlen > dst_len) {
                    ok = 0; break;
                }
                if (read_all(fd, (void *)(uintptr_t)wva, wlen) != 0) {
                    ok = 0; break;
                }
            }
            if (ok && reply[0] == KWFEX_WINE_BLEND_OK) rc = 0;
            else if (!ok) { close(fd); g_fd = -1; }
        } else {
            close(fd); g_fd = -1;
        }
    } else {
        close(fd); g_fd = -1;
    }
    pthread_mutex_unlock(&g_mu);
    return rc;
}
