/* SPDX-License-Identifier: MIT
 * Pure-libc bridge from Linux evdev (/dev/input/event0, fed by unkernel kwinput)
 * to X11 XTEST over /tmp/.X11-unix/X9 (used because unkernel test/wine runs Xvfb,
 * which lacks xf86-input-evdev). Zero external library dependencies.
 *
 * On SIGUSR1 (sent once before the input/idle window opens), logs QueryTree
 * child windows + GetInputFocus, warps pointer to the game window center via
 * XTEST MotionNotify + left click, and ensures input focus is on the viewable
 * game window (never injecting any keys!).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_focus_req = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }
static void on_usr1(int s) { (void)s; g_focus_req = 1; }

static int write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int read_all(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static uint16_t get_u16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static int16_t get_i16(const uint8_t *p) { return (int16_t)get_u16(p); }
static uint32_t get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t evdev_to_keysym(uint16_t code) {
    switch (code) {
    case KEY_ESC: return 0xff1b;
    case KEY_ENTER: return 0xff0d;
    case KEY_SPACE: return 0x0020;
    case KEY_TAB: return 0xff09;
    case KEY_BACKSPACE: return 0xff08;
    case KEY_LEFTCTRL: return 0xffe3;
    case KEY_RIGHTCTRL: return 0xffe4;
    case KEY_LEFTSHIFT: return 0xffe1;
    case KEY_RIGHTSHIFT: return 0xffe2;
    case KEY_LEFTALT: return 0xffe9;
    case KEY_RIGHTALT: return 0xffea;
    case KEY_UP: return 0xff52;
    case KEY_DOWN: return 0xff54;
    case KEY_LEFT: return 0xff51;
    case KEY_RIGHT: return 0xff53;
    case KEY_W: return 'w';
    case KEY_A: return 'a';
    case KEY_S: return 's';
    case KEY_D: return 'd';
    case KEY_E: return 'e';
    case KEY_F: return 'f';
    case KEY_Q: return 'q';
    case KEY_R: return 'r';
    case KEY_T: return 't';
    case KEY_1: return '1';
    case KEY_2: return '2';
    case KEY_3: return '3';
    default: return 0;
    }
}

static int x11_read_reply(int xfd, uint8_t rep[32]) {
    for (;;) {
        if (read_all(xfd, rep, 32) != 0) return -1;
        if (rep[0] == 1) return 0;
        if (rep[0] == 0) return -2; /* X11 error */
    }
}

static uint32_t x11_get_focus(int xfd, uint8_t *revert_out) {
    uint8_t req[4] = { 43, 0, 1, 0 }; /* GetInputFocus */
    uint8_t rep[32];
    if (write_all(xfd, req, sizeof(req)) != 0) return 0;
    if (x11_read_reply(xfd, rep) != 0) return 0;
    if (revert_out) *revert_out = rep[1];
    return get_u32(rep + 8);
}

static int x11_set_focus(int xfd, uint32_t win) {
    uint8_t req[12];
    memset(req, 0, sizeof(req));
    req[0] = 42; /* SetInputFocus */
    req[1] = 1;  /* RevertToPointerRoot */
    put_u16(req + 2, 3);
    put_u32(req + 4, win);
    return write_all(xfd, req, sizeof(req));
}

static int x11_query_keymap_bit(int xfd, uint8_t kc) {
    uint8_t req[4] = { 44, 0, 1, 0 }; /* QueryKeymap */
    uint8_t rep[32];
    if (write_all(xfd, req, sizeof(req)) != 0) return -1;
    if (x11_read_reply(xfd, rep) != 0) return -1;
    /* Wait: QueryKeymap reply is 40 bytes (32 + 8 extra bytes)! Drain the 8 extra bytes. */
    uint8_t extra[8];
    if (read_all(xfd, extra, sizeof(extra)) != 0) return -1;
    uint8_t keys[32];
    memcpy(keys, rep + 8, 24);
    memcpy(keys + 24, extra, 8);
    return (keys[kc >> 3] >> (kc & 7)) & 1;
}

static void x11_log_children(int xfd, uint32_t parent, const char *tag, FILE *logf) {
    uint8_t qt[8];
    memset(qt, 0, sizeof(qt));
    qt[0] = 15;
    put_u16(qt + 2, 2);
    put_u32(qt + 4, parent);
    if (write_all(xfd, qt, sizeof(qt)) != 0) return;
    uint8_t qrep[32];
    if (x11_read_reply(xfd, qrep) != 0) return;
    uint16_t nchild = get_u16(qrep + 16);
    size_t extra = (size_t)get_u32(qrep + 4) * 4;
    uint8_t *cbuf = (uint8_t *)malloc(extra ? extra : 4);
    if (!cbuf || (extra && read_all(xfd, cbuf, extra) != 0)) { free(cbuf); return; }
    for (uint16_t i = 0; i < nchild && (size_t)(i + 1) * 4 <= extra; i++) {
        uint32_t w = get_u32(cbuf + i * 4);
        fprintf(logf, "FOCUS_SUB tag=%s parent=0x%x child=0x%x\n", tag, parent, w);
    }
    free(cbuf);
}

static int xtest_fake_event(int xfd, uint8_t xtest_op, uint8_t type, uint8_t detail, int16_t rx, int16_t ry) {
    uint8_t req[36];
    memset(req, 0, sizeof(req));
    req[0] = xtest_op;
    req[1] = 2; /* X_XTestFakeInput */
    put_u16(req + 2, 9);
    req[4] = type;
    req[5] = detail;
    put_u16(req + 24, (uint16_t)rx);
    put_u16(req + 26, (uint16_t)ry);
    return write_all(xfd, req, sizeof(req));
}

static void x11_focus_game_window(int xfd, uint32_t root, uint8_t xtest_op, FILE *logf) {
    uint8_t frev = 0;
    uint32_t fbefore = x11_get_focus(xfd, &frev);

    /* QueryTree(root) */
    uint8_t qt[8];
    memset(qt, 0, sizeof(qt));
    qt[0] = 15;
    put_u16(qt + 2, 2);
    put_u32(qt + 4, root);
    if (write_all(xfd, qt, sizeof(qt)) != 0) return;
    uint8_t qrep[32];
    if (x11_read_reply(xfd, qrep) != 0) return;
    uint16_t nchild = get_u16(qrep + 16);
    size_t extra = (size_t)get_u32(qrep + 4) * 4;
    uint8_t *cbuf = (uint8_t *)malloc(extra ? extra : 4);
    if (!cbuf || (extra && read_all(xfd, cbuf, extra) != 0)) { free(cbuf); return; }

    uint32_t best_win = 0;
    uint32_t best_area = 0;
    int16_t cx = 512, cy = 384;
    for (uint16_t i = 0; i < nchild && (size_t)(i + 1) * 4 <= extra; i++) {
        uint32_t w = get_u32(cbuf + i * 4);
        /* GetWindowAttributes (3): reply is 44 bytes (32 + 12 extra) */
        uint8_t wa[8];
        memset(wa, 0, sizeof(wa));
        wa[0] = 3;
        put_u16(wa + 2, 2);
        put_u32(wa + 4, w);
        if (write_all(xfd, wa, sizeof(wa)) != 0) continue;
        uint8_t wrep[32];
        if (x11_read_reply(xfd, wrep) != 0) continue;
        size_t wext = (size_t)get_u32(wrep + 4) * 4;
        if (wext > 0) {
            uint8_t *dump = (uint8_t *)malloc(wext);
            if (dump) { (void)read_all(xfd, dump, wext); free(dump); }
        }
        uint8_t map_state = wrep[26]; /* 2 = IsViewable */
        /* GetGeometry (14) */
        uint8_t gg[8];
        memset(gg, 0, sizeof(gg));
        gg[0] = 14;
        put_u16(gg + 2, 2);
        put_u32(gg + 4, w);
        if (write_all(xfd, gg, sizeof(gg)) != 0) continue;
        uint8_t grep[32];
        if (x11_read_reply(xfd, grep) != 0) continue;
        int16_t gx = get_i16(grep + 12);
        int16_t gy = get_i16(grep + 14);
        uint16_t gw = get_u16(grep + 16);
        uint16_t gh = get_u16(grep + 18);
        fprintf(logf, "FOCUS_CHILD win=0x%x map=%u geom=%dx%d+%d+%d\n", w, (unsigned)map_state, (int)gw, (int)gh, (int)gx, (int)gy);
        uint32_t area = (uint32_t)gw * (uint32_t)gh;
        if (map_state == 2 && area > best_area && gw >= 100 && gh >= 100) {
            best_area = area;
            best_win = w;
            cx = (int16_t)(gx + gw / 2);
            cy = (int16_t)(gy + gh / 2);
        }
    }
    free(cbuf);

    /* Move pointer to game window center and click once to mirror user focusing the game window. */
    (void)xtest_fake_event(xfd, xtest_op, 6 /* MotionNotify */, 0, cx, cy);
    (void)xtest_fake_event(xfd, xtest_op, 4 /* ButtonPress */, 1, cx, cy);
    usleep(50000);
    (void)xtest_fake_event(xfd, xtest_op, 5 /* ButtonRelease */, 1, cx, cy);
    usleep(50000);
    uint32_t fafter_click = x11_get_focus(xfd, &frev);
    int forced_focus = 0;
    if (best_win != 0 && (fafter_click == 0 || fafter_click == 1)) {
        (void)x11_set_focus(xfd, best_win);
        forced_focus = 1;
    }
    uint32_t fafter = x11_get_focus(xfd, &frev);
    if (best_win != 0) x11_log_children(xfd, best_win, "best_win", logf);
    fprintf(logf,
        "FOCUS_READY nchild=%u best_win=0x%x center=%d,%d before=0x%x after_click=0x%x forced=%d after=0x%x\n",
        (unsigned)nchild, best_win, (int)cx, (int)cy, fbefore, fafter_click, forced_focus, fafter);
}

static int x11_connect(const char *sock_path, uint32_t *root_out, uint8_t *xtest_op_out, uint8_t sym_to_kc[65536]) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return -1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect X11");
        close(fd);
        return -1;
    }
    uint8_t setup[12] = { 'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    if (write_all(fd, setup, sizeof(setup)) != 0) { close(fd); return -1; }
    uint8_t hdr[8];
    if (read_all(fd, hdr, sizeof(hdr)) != 0 || hdr[0] != 1) {
        fprintf(stderr, "X11 setup failed status=%u\n", (unsigned)hdr[0]);
        close(fd);
        return -1;
    }
    size_t body_len = (size_t)get_u16(hdr + 6) * 4;
    uint8_t *body = (uint8_t *)malloc(body_len);
    if (!body || read_all(fd, body, body_len) != 0) { free(body); close(fd); return -1; }
    uint16_t vendor_len = get_u16(body + 16);
    uint8_t num_formats = body[21];
    uint8_t min_kc = body[26];
    uint8_t max_kc = body[27];
    size_t vendor_pad = (vendor_len + 3u) & ~3u;
    size_t screen_off = 32 + vendor_pad + (size_t)num_formats * 8;
    *root_out = (screen_off + 4 <= body_len) ? get_u32(body + screen_off) : 0;
    free(body);

    /* QueryExtension("XTEST") */
    uint8_t qext[16];
    memset(qext, 0, sizeof(qext));
    qext[0] = 98;
    put_u16(qext + 2, 4);
    put_u16(qext + 4, 5);
    memcpy(qext + 8, "XTEST", 5);
    if (write_all(fd, qext, sizeof(qext)) != 0) { close(fd); return -1; }
    uint8_t qrep[32];
    if (read_all(fd, qrep, sizeof(qrep)) != 0 || qrep[0] != 1 || qrep[8] != 1) {
        fprintf(stderr, "XTEST extension unavailable reply=%u present=%u\n", (unsigned)qrep[0], (unsigned)qrep[8]);
        close(fd);
        return -1;
    }
    *xtest_op_out = qrep[9];

    /* GetKeyboardMapping */
    uint8_t kmreq[8];
    memset(kmreq, 0, sizeof(kmreq));
    kmreq[0] = 101;
    put_u16(kmreq + 2, 2);
    kmreq[4] = min_kc;
    kmreq[5] = (uint8_t)(max_kc - min_kc + 1);
    if (write_all(fd, kmreq, sizeof(kmreq)) != 0) { close(fd); return -1; }
    uint8_t kmrep[32];
    if (read_all(fd, kmrep, sizeof(kmrep)) != 0 || kmrep[0] != 1) {
        fprintf(stderr, "GetKeyboardMapping failed\n");
        close(fd);
        return -1;
    }
    uint8_t per = kmrep[1];
    size_t km_bytes = (size_t)get_u32(kmrep + 4) * 4;
    uint8_t *kmbuf = (uint8_t *)malloc(km_bytes ? km_bytes : 4);
    if (!kmbuf || (km_bytes && read_all(fd, kmbuf, km_bytes) != 0)) { free(kmbuf); close(fd); return -1; }
    size_t count = (size_t)(max_kc - min_kc + 1);
    for (size_t i = 0; i < count; i++) {
        uint8_t kc = (uint8_t)(min_kc + i);
        for (size_t j = 0; j < per; j++) {
            size_t off = (i * per + j) * 4;
            if (off + 4 > km_bytes) break;
            uint32_t sym = get_u32(kmbuf + off);
            if (sym < 65536 && sym != 0 && sym_to_kc[sym] == 0) sym_to_kc[sym] = kc;
        }
    }
    free(kmbuf);
    return fd;
}

int main(int argc, char **argv) {
    const char *evdev_path = argc > 1 ? argv[1] : "/dev/input/event0";
    const char *x11_sock = argc > 2 ? argv[2] : "/tmp/.X11-unix/X9";
    const char *log_path = argc > 3 ? argv[3] : "/tmp/evdev-bridge.log";

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    signal(SIGUSR1, on_usr1);

    FILE *logf = fopen(log_path, "w");
    if (!logf) { perror("fopen log"); return 1; }
    setvbuf(logf, NULL, _IOLBF, 0);

    int efd = -1;
    for (int i = 0; i < 100 && !g_stop; i++) {
        efd = open(evdev_path, O_RDONLY);
        if (efd >= 0) break;
        usleep(100000);
    }
    if (efd < 0) {
        fprintf(logf, "BRIDGE_ERROR open_evdev=%s errno=%d\n", evdev_path, errno);
        return 2;
    }

    uint32_t root = 0;
    uint8_t xtest_op = 0;
    uint8_t sym_to_kc[65536];
    memset(sym_to_kc, 0, sizeof(sym_to_kc));
    int xfd = -1;
    for (int i = 0; i < 100 && !g_stop; i++) {
        xfd = x11_connect(x11_sock, &root, &xtest_op, sym_to_kc);
        if (xfd >= 0) break;
        usleep(100000);
    }
    if (xfd < 0) {
        fprintf(logf, "BRIDGE_ERROR connect_x11=%s\n", x11_sock);
        close(efd);
        return 3;
    }

    uint8_t rev = 0;
    uint32_t focus = x11_get_focus(xfd, &rev);
    fprintf(logf,
        "XTEST_READY pid=%d evdev=%s sock=%s root=0x%x xtest_op=%u focus=0x%x revert=%u "
        "map_w=%u map_d=%u map_space=%u\n",
        (int)getpid(), evdev_path, x11_sock, root, (unsigned)xtest_op, focus, (unsigned)rev,
        (unsigned)sym_to_kc['w'], (unsigned)sym_to_kc['d'], (unsigned)sym_to_kc[0x0020]);

    uint8_t held[256];
    memset(held, 0, sizeof(held));
    unsigned long presses = 0, releases = 0, ignored = 0;
    struct input_event ev;
    struct pollfd pfd = { .fd = efd, .events = POLLIN, .revents = 0 };

    while (!g_stop) {
        if (g_focus_req) {
            g_focus_req = 0;
            x11_focus_game_window(xfd, root, xtest_op, logf);
        }
        int pr = poll(&pfd, 1, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0 || !(pfd.revents & POLLIN)) continue;
        ssize_t r = read(efd, &ev, sizeof(ev));
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(logf, "BRIDGE_READ_END errno=%d\n", errno);
            break;
        }
        if (r != (ssize_t)sizeof(ev)) continue;
        if (ev.type != EV_KEY || ev.value == 2) { ignored++; continue; }
        int down = (ev.value != 0);
        uint32_t sym = evdev_to_keysym(ev.code);
        uint8_t kc = (sym && sym < 65536 && sym_to_kc[sym]) ? sym_to_kc[sym] : (uint8_t)(ev.code + 8);
        if (xtest_fake_event(xfd, xtest_op, down ? 2 : 3, kc, 0, 0) != 0) {
            fprintf(logf, "BRIDGE_ERROR xtest_write code=%u kc=%u\n", (unsigned)ev.code, (unsigned)kc);
            break;
        }
        uint8_t frev = 0;
        uint32_t fwin = x11_get_focus(xfd, &frev);
        int qbit = x11_query_keymap_bit(xfd, kc);
        if (down) { presses++; held[kc] = 1; } else { releases++; held[kc] = 0; }
        unsigned held_cnt = 0;
        for (int k = 0; k < 256; k++) if (held[k]) held_cnt++;
        fprintf(logf, "EV_KEY code=%u sym=0x%x kc=%u down=%d qbit=%d focus=0x%x presses=%lu releases=%lu held=%u\n",
            (unsigned)ev.code, sym, (unsigned)kc, down, qbit, fwin, presses, releases, held_cnt);
    }

    unsigned held_end = 0;
    for (int k = 0; k < 256; k++) if (held[k]) held_end++;
    fprintf(logf, "BRIDGE_SUMMARY presses=%lu releases=%lu ignored=%lu held_end=%u\n",
        presses, releases, ignored, held_end);
    close(xfd);
    close(efd);
    fclose(logf);
    return 0;
}
