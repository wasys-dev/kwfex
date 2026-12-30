// SPDX-License-Identifier: MIT
// Build against the pinned ICD in CI. The included upstream source and
// transport retain their own GPL-2.0-or-later license. No GPU is simulated.
#define _GNU_SOURCE
#include <sys/reboot.h>
#include <sys/socket.h>
#include "icd.c"

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "OBS_FAIL %d %s\n", __LINE__, #x); _exit(1); } } while (0)
enum { PAGE = 4096, BYTES = 256 * PAGE, ROUNDS = 12 };
static unsigned char received[BYTES];

static void take(int fd, void *dst, size_t n)
{
    while (n) {
        ssize_t r = read(fd, dst, n);
        REQUIRE(r > 0);
        n -= (size_t)r;
        dst = (unsigned char *)dst + r;
    }
}

// Decode the upstream socket stream independently of its last-sent shadow.
static size_t receive_write(int fd)
{
    uint32_t header[2];
    char json[192] = {0};
    take(fd, header, sizeof(header));
    size_t padded = (header[1] + 3ull) & ~3ull;
    REQUIRE(padded < sizeof(json) && header[0] > padded);
    take(fd, json, padded);
    size_t offset, len = header[0] - padded;
    int used = 0;
    REQUIRE(sscanf(json, "{\"op\":\"writeBuffer\",\"buffer\":7,\"offset\":%zu}%n",
                   &offset, &used) == 1 && used == (int)header[1]);
    REQUIRE(offset < BYTES && len <= BYTES - offset);
    take(fd, received + offset, len);
    return len;
}

static void measure(struct kw_device *device, int reader, unsigned char *alias,
                    int narrow, int reverse, int dense)
{
    struct kw_buffer *buf = device->buffers;
    struct kw_memory *mem = buf->mem;
    memset(alias, 0, BYTES);
    memset(mem->sent, 0, BYTES);
    memset(received, 0, BYTES);
    memset(&kw_stats, 0, sizeof kw_stats);
    int64_t elapsed = 0;
    for (unsigned i = 0; i < ROUNDS; ++i) {
        size_t base = (2 + 17 * i) * PAGE;
        // The first two pages straddle a write, the third is changed via the
        // original mapping. The rest of the submitted range stays unchanged.
        if (dense) {
            memset(alias + base, (int)i + 1, PAGE * 3);
        } else {
            memset(alias + base + PAGE - 2, (int)i + 1, 8);
            mem->shadow[base + 2 * PAGE + 20] = (unsigned char)(i + 9);
        }
        const size_t lo = dense ? base : 0, hi = dense ? base + 3 * PAGE : BYTES;
        struct kw_written entry = { .buf = buf };
        int64_t start = kw_now();
        // Best possible page selection, known only to this writer. Does not
        // model tracking overhead. Dense submissions already cover these pages.
        kw_ranges_add(&entry.r, narrow ? base : lo, narrow ? base + 3 * PAGE : hi);
        pthread_mutex_lock(&device->mu);
        int64_t writes = kw_stats.writes, bytes = kw_stats.write_bytes;
        flush_list(device, &entry, 1);
        pthread_mutex_unlock(&device->mu);
        elapsed += kw_now() - start;
        REQUIRE(!device->link->dead && kw_stats.writes > writes);
        size_t wire = 0;
        for (; writes < kw_stats.writes; ++writes) wire += receive_write(reader);
        REQUIRE(wire == (size_t)(kw_stats.write_bytes - bytes));
        REQUIRE(!memcmp(mem->shadow, received, BYTES));
        REQUIRE(!memcmp(mem->sent, received, BYTES));
    }
    REQUIRE(kw_stats.scan_bytes == (int64_t)ROUNDS * ((narrow || dense) ? 3 * PAGE : BYTES));
    printf("OBS case=%s route=%s order=%d rounds=%d scan=%lld sent=%lld messages=%lld ns=%lld\n",
           dense ? "dense" : "sparse", narrow ? "known-pages" : "stock", reverse, ROUNDS,
           (long long)kw_stats.scan_bytes, (long long)kw_stats.write_bytes,
           (long long)kw_stats.writes, (long long)elapsed);
}

int main(void)
{
    REQUIRE(getpid() == 1 && kw_page() == PAGE);
    int fds[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    struct kw_link link = { .fd = fds[0], .send_mu = PTHREAD_MUTEX_INITIALIZER };
    struct kw_memory memory = { .size = BYTES, .mapped = 1, .touched = 1 };
    struct kw_buffer buffer = { .id = 7, .size = BYTES, .mem = &memory };
    struct kw_device device = { .link = &link, .map_placed = 1, .mu = PTHREAD_MUTEX_INITIALIZER,
                                .buffers = &buffer, .mems = &memory };
    REQUIRE(shadow_alloc(&device, &memory));
    memory.sent = calloc(1, BYTES + 4);
    REQUIRE(memory.sent);
    void *wanted = (void *)(512ull << 30);
    void *at = mmap(wanted, BYTES + PAGE, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    REQUIRE(at == wanted && map_place(&memory, at));
    for (int order = 0; order < 2; ++order)
        for (int dense = 0; dense < 2; ++dense)
            for (int j = 0; j < 2; ++j)
                measure(&device, fds[1], at, order ^ j, order, dense);
    REQUIRE(map_unplace(&memory, 1));
    REQUIRE(munmap(at, BYTES + PAGE) == 0);
    REQUIRE(munmap(memory.shadow, memory.maplen) == 0);
    free(memory.sent);
    close(fds[0]);
    char byte;
    REQUIRE(read(fds[1], &byte, 1) == 0);
    close(fds[1]);
    puts("OBS_PASS alias_gib=512 wire_equal=1 cases=8");
    fflush(stdout);
    reboot(RB_POWER_OFF);
    return 1;
}
