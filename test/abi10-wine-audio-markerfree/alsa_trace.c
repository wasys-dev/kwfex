/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <alsa/asoundlib.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct real_alsa {
    int (*open)(snd_pcm_t **, const char *, snd_pcm_stream_t, int);
    int (*close)(snd_pcm_t *);
    int (*hw_params)(snd_pcm_t *, snd_pcm_hw_params_t *);
    int (*sw_params)(snd_pcm_t *, snd_pcm_sw_params_t *);
    int (*prepare)(snd_pcm_t *);
    int (*start)(snd_pcm_t *);
    snd_pcm_sframes_t (*writei)(snd_pcm_t *, const void *, snd_pcm_uframes_t);
    int (*mmap_begin)(snd_pcm_t *, const snd_pcm_channel_area_t **,
                      snd_pcm_uframes_t *, snd_pcm_uframes_t *);
    snd_pcm_sframes_t (*mmap_commit)(snd_pcm_t *, snd_pcm_uframes_t,
                                     snd_pcm_uframes_t);
    snd_pcm_sframes_t (*avail)(snd_pcm_t *);
    snd_pcm_sframes_t (*avail_update)(snd_pcm_t *);
    int (*delay)(snd_pcm_t *, snd_pcm_sframes_t *);
    int (*avail_delay)(snd_pcm_t *, snd_pcm_sframes_t *, snd_pcm_sframes_t *);
    snd_pcm_state_t (*state)(snd_pcm_t *);
    int (*status)(snd_pcm_t *, snd_pcm_status_t *);
    int (*hwsync)(snd_pcm_t *);
    int (*drop)(snd_pcm_t *);
    int (*drain)(snd_pcm_t *);
    int (*wait)(snd_pcm_t *, int);
    int (*pause)(snd_pcm_t *, int);
    int (*reset)(snd_pcm_t *);
    int (*recover)(snd_pcm_t *, int, int);
    snd_pcm_state_t (*status_get_state)(const snd_pcm_status_t *);
    snd_pcm_uframes_t (*status_get_avail)(const snd_pcm_status_t *);
    snd_pcm_sframes_t (*status_get_delay)(const snd_pcm_status_t *);
    int (*hw_get_period_size)(const snd_pcm_hw_params_t *, snd_pcm_uframes_t *, int *);
    int (*hw_get_buffer_size)(const snd_pcm_hw_params_t *, snd_pcm_uframes_t *);
    int (*hw_get_rate)(const snd_pcm_hw_params_t *, unsigned int *, int *);
    int (*hw_get_channels)(const snd_pcm_hw_params_t *, unsigned int *);
    int (*hw_get_format)(const snd_pcm_hw_params_t *, snd_pcm_format_t *);
};

static struct real_alsa real;
static pthread_once_t resolve_once = PTHREAD_ONCE_INIT;
static unsigned long long next_sequence;
static void *local_alsa_handle;
static pthread_mutex_t track_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int bounded_drain_active;

enum { TRACKED_PCM_LIMIT = 64, BOUNDED_DRAIN_LIMIT_US = 250000,
       BOUNDED_DRAIN_WAIT_MS = 10, BOUNDED_DRAIN_MAX_ATTEMPTS = 32 };

struct tracked_pcm {
    snd_pcm_t *pcm;
    int used;
    int reset_pending;
};

static struct tracked_pcm tracked[TRACKED_PCM_LIMIT];

static void track_open(snd_pcm_t *pcm) {
    if (!pcm) return;
    pthread_mutex_lock(&track_lock);
    size_t free_slot = TRACKED_PCM_LIMIT;
    for (size_t i = 0; i < TRACKED_PCM_LIMIT; ++i) {
        if (tracked[i].used && tracked[i].pcm == pcm) {
            tracked[i].reset_pending = 0;
            pthread_mutex_unlock(&track_lock);
            return;
        }
        if (!tracked[i].used && free_slot == TRACKED_PCM_LIMIT) free_slot = i;
    }
    if (free_slot < TRACKED_PCM_LIMIT) {
        tracked[free_slot].pcm = pcm;
        tracked[free_slot].used = 1;
        tracked[free_slot].reset_pending = 0;
    }
    pthread_mutex_unlock(&track_lock);
}

static void track_close(snd_pcm_t *pcm) {
    pthread_mutex_lock(&track_lock);
    for (size_t i = 0; i < TRACKED_PCM_LIMIT; ++i) {
        if (tracked[i].used && tracked[i].pcm == pcm) {
            memset(&tracked[i], 0, sizeof(tracked[i]));
            break;
        }
    }
    pthread_mutex_unlock(&track_lock);
}

static void track_mark_reset(snd_pcm_t *pcm) {
    pthread_mutex_lock(&track_lock);
    for (size_t i = 0; i < TRACKED_PCM_LIMIT; ++i) {
        if (tracked[i].used && tracked[i].pcm == pcm) {
            tracked[i].reset_pending = 1;
            break;
        }
    }
    pthread_mutex_unlock(&track_lock);
}

static void track_note_write(snd_pcm_t *pcm) {
    pthread_mutex_lock(&track_lock);
    for (size_t i = 0; i < TRACKED_PCM_LIMIT; ++i) {
        if (tracked[i].used && tracked[i].pcm == pcm) {
            tracked[i].reset_pending = 0;
            break;
        }
    }
    pthread_mutex_unlock(&track_lock);
}

/* -1 means untracked; the prototype fails closed for untracked handles. */
static int track_reset_pending(snd_pcm_t *pcm) {
    int result = -1;
    pthread_mutex_lock(&track_lock);
    for (size_t i = 0; i < TRACKED_PCM_LIMIT; ++i) {
        if (tracked[i].used && tracked[i].pcm == pcm) {
            result = tracked[i].reset_pending;
            break;
        }
    }
    pthread_mutex_unlock(&track_lock);
    return result;
}

struct call_stamp {
    unsigned long long sequence;
    unsigned long long begin_us;
    long tid;
};

static unsigned long long monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (unsigned long long)ts.tv_sec * 1000000ULL +
           (unsigned long long)ts.tv_nsec / 1000ULL;
}

static void describe_caller(void *address, const char **object, const char **symbol,
                            unsigned long long *offset) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    *object = "unknown";
    *symbol = "unknown";
    *offset = 0;
    if (dladdr(address, &info) != 0) {
        if (info.dli_fname) *object = info.dli_fname;
        if (info.dli_sname) *symbol = info.dli_sname;
        if (info.dli_fbase)
            *offset = (unsigned long long)((uintptr_t)address - (uintptr_t)info.dli_fbase);
    }
}

static struct call_stamp begin_call(void) {
    struct call_stamp s;
    s.begin_us = monotonic_us();
    s.sequence = __atomic_add_fetch(&next_sequence, 1ULL, __ATOMIC_RELAXED);
    s.tid = (long)syscall(SYS_gettid);
    return s;
}

static void emit_record(struct call_stamp s, const char *fmt, ...) {
    int saved_errno = errno;
    char line[1536];
    int n = snprintf(line, sizeof(line),
                     "WINEALSA_TRACE seq=%llu begin_us=%llu end_us=%llu tid=%ld ",
                     s.sequence, s.begin_us, monotonic_us(), s.tid);
    if (n > 0 && (size_t)n < sizeof(line)) {
        va_list ap;
        va_start(ap, fmt);
        int m = vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
        va_end(ap);
        if (m > 0) {
            size_t total = (size_t)n + (size_t)m;
            if (total >= sizeof(line)) total = sizeof(line) - 1;
            if (total + 1 < sizeof(line)) line[total++] = '\n';
            (void)write(STDERR_FILENO, line, total);
        }
    }
    errno = saved_errno;
}

static void *lookup_symbol(const char *name, int *from_next) {
    *from_next = 0;
    void *address = dlsym(RTLD_NEXT, name);
    if (address) {
        *from_next = 1;
        return address;
    }
    if (!local_alsa_handle)
        local_alsa_handle = dlopen("libasound.so.2", RTLD_LAZY | RTLD_NOLOAD);
    return local_alsa_handle ? dlsym(local_alsa_handle, name) : NULL;
}

#define LOAD(member, symbol) do { \
    int from_next = 0; \
    void *address = lookup_symbol(symbol, &from_next); \
    memcpy(&real.member, &address, sizeof(address)); \
    if (address) { resolved++; if (from_next) next_count++; else local_count++; } \
} while (0)

static void resolve_symbols(void) {
    unsigned resolved = 0;
    unsigned next_count = 0, local_count = 0;
    LOAD(open, "snd_pcm_open");
    LOAD(close, "snd_pcm_close");
    LOAD(hw_params, "snd_pcm_hw_params");
    LOAD(sw_params, "snd_pcm_sw_params");
    LOAD(prepare, "snd_pcm_prepare");
    LOAD(start, "snd_pcm_start");
    LOAD(writei, "snd_pcm_writei");
    LOAD(mmap_begin, "snd_pcm_mmap_begin");
    LOAD(mmap_commit, "snd_pcm_mmap_commit");
    LOAD(avail, "snd_pcm_avail");
    LOAD(avail_update, "snd_pcm_avail_update");
    LOAD(delay, "snd_pcm_delay");
    LOAD(avail_delay, "snd_pcm_avail_delay");
    LOAD(state, "snd_pcm_state");
    LOAD(status, "snd_pcm_status");
    LOAD(hwsync, "snd_pcm_hwsync");
    LOAD(drop, "snd_pcm_drop");
    LOAD(drain, "snd_pcm_drain");
    LOAD(wait, "snd_pcm_wait");
    LOAD(pause, "snd_pcm_pause");
    LOAD(reset, "snd_pcm_reset");
    LOAD(recover, "snd_pcm_recover");
    LOAD(status_get_state, "snd_pcm_status_get_state");
    LOAD(status_get_avail, "snd_pcm_status_get_avail");
    LOAD(status_get_delay, "snd_pcm_status_get_delay");
    LOAD(hw_get_period_size, "snd_pcm_hw_params_get_period_size");
    LOAD(hw_get_buffer_size, "snd_pcm_hw_params_get_buffer_size");
    LOAD(hw_get_rate, "snd_pcm_hw_params_get_rate");
    LOAD(hw_get_channels, "snd_pcm_hw_params_get_channels");
    LOAD(hw_get_format, "snd_pcm_hw_params_get_format");
    int saved_errno = errno;
    struct call_stamp s = begin_call();
    emit_record(s, "call=interposer_init resolved=%u expected=30 rtld_next=%u local_noload=%u",
                resolved, next_count, local_count);
    errno = saved_errno;
}

#undef LOAD

static void ensure_symbols(void) {
    (void)pthread_once(&resolve_once, resolve_symbols);
}

__attribute__((constructor)) static void tracer_loaded(void) {
    int saved_errno = errno;
    struct call_stamp s = begin_call();
    emit_record(s, "call=interposer_active");
    errno = saved_errno;
}

int snd_pcm_open(snd_pcm_t **pcm, const char *name, snd_pcm_stream_t stream,
                 int mode) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.open ? real.open(pcm, name, stream, mode) : -ENOSYS;
    int call_errno = real.open ? errno : ENOSYS;
    if (rc >= 0 && pcm) track_open(*pcm);
    emit_record(s, "call=snd_pcm_open pcm_arg=%p name=\"%s\" stream=%d mode=0x%x rc=%d pcm_out=%p errno=%d",
                (void *)pcm, name ? name : "(null)", (int)stream, mode, rc,
                (rc >= 0 && pcm) ? (void *)*pcm : NULL, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_close(snd_pcm_t *pcm) {
    int entry_errno = errno;
    void *caller = __builtin_return_address(0);
    const char *caller_object, *caller_symbol;
    unsigned long long caller_offset;
    describe_caller(caller, &caller_object, &caller_symbol, &caller_offset);
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.close ? real.close(pcm) : -ENOSYS;
    int call_errno = real.close ? errno : ENOSYS;
    if (rc >= 0) track_close(pcm);
    emit_record(s, "call=snd_pcm_close pcm=%p rc=%d errno=%d caller_object=%s caller_offset=0x%llx caller_symbol=%s",
                (void *)pcm, rc, call_errno, caller_object, caller_offset, caller_symbol);
    errno = call_errno;
    return rc;
}

int snd_pcm_hw_params(snd_pcm_t *pcm, snd_pcm_hw_params_t *params) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    snd_pcm_uframes_t period = 0, buffer = 0;
    unsigned int rate = 0, channels = 0;
    snd_pcm_format_t format = SND_PCM_FORMAT_UNKNOWN;
    int period_dir = 0, rate_dir = 0;
    int period_rc = (params && real.hw_get_period_size) ?
        real.hw_get_period_size(params, &period, &period_dir) : -ENOSYS;
    int buffer_rc = (params && real.hw_get_buffer_size) ?
        real.hw_get_buffer_size(params, &buffer) : -ENOSYS;
    int rate_rc = (params && real.hw_get_rate) ?
        real.hw_get_rate(params, &rate, &rate_dir) : -ENOSYS;
    int channels_rc = (params && real.hw_get_channels) ?
        real.hw_get_channels(params, &channels) : -ENOSYS;
    int format_rc = (params && real.hw_get_format) ?
        real.hw_get_format(params, &format) : -ENOSYS;
    errno = entry_errno;
    int rc = real.hw_params ? real.hw_params(pcm, params) : -ENOSYS;
    int call_errno = real.hw_params ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_hw_params pcm=%p params=%p rate=%u rate_dir=%d rate_rc=%d channels=%u channels_rc=%d format=%d format_rc=%d period=%llu period_dir=%d period_rc=%d buffer=%llu buffer_rc=%d rc=%d errno=%d",
                (void *)pcm, (void *)params, rate, rate_dir, rate_rc, channels,
                channels_rc, (int)format, format_rc, (unsigned long long)period,
                period_dir, period_rc, (unsigned long long)buffer, buffer_rc,
                rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_sw_params(snd_pcm_t *pcm, snd_pcm_sw_params_t *params) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.sw_params ? real.sw_params(pcm, params) : -ENOSYS;
    int call_errno = real.sw_params ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_sw_params pcm=%p params=%p rc=%d errno=%d",
                (void *)pcm, (void *)params, rc, call_errno);
    errno = call_errno;
    return rc;
}

#define DEFINE_PCM_INT(name) \
int snd_pcm_##name(snd_pcm_t *pcm) { \
    int entry_errno = errno; \
    ensure_symbols(); \
    struct call_stamp s = begin_call(); \
    errno = entry_errno; \
    int rc = real.name ? real.name(pcm) : -ENOSYS; \
    int call_errno = real.name ? errno : ENOSYS; \
    emit_record(s, "call=snd_pcm_%s pcm=%p rc=%d errno=%d", #name, (void *)pcm, rc, call_errno); \
    errno = call_errno; \
    return rc; \
}

DEFINE_PCM_INT(prepare)
DEFINE_PCM_INT(start)
DEFINE_PCM_INT(hwsync)

#undef DEFINE_PCM_INT

int snd_pcm_drain(snd_pcm_t *pcm) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.drain ? real.drain(pcm) : -ENOSYS;
    int call_errno = real.drain ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_drain pcm=%p rc=%d errno=%d origin=%s",
                (void *)pcm, rc, call_errno,
                bounded_drain_active ? "markerfree_release" : "wine");
    errno = call_errno;
    return rc;
}

int snd_pcm_reset(snd_pcm_t *pcm) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.reset ? real.reset(pcm) : -ENOSYS;
    int call_errno = real.reset ? errno : ENOSYS;
    /* The Wine reset path is authoritative even when ALSA reports -EBADFD. */
    track_mark_reset(pcm);
    emit_record(s, "call=snd_pcm_reset pcm=%p rc=%d errno=%d",
                (void *)pcm, rc, call_errno);
    errno = call_errno;
    return rc;
}

struct pcm_snapshot {
    int avail_delay_rc;
    long long avail;
    long long delay;
    int state;
};

static struct pcm_snapshot snapshot_pcm(snd_pcm_t *pcm) {
    struct pcm_snapshot snapshot = { .avail_delay_rc = -ENOSYS,
        .avail = 0, .delay = 0, .state = (int)SND_PCM_STATE_DISCONNECTED };
    if (real.avail_delay) {
        snd_pcm_sframes_t avail = 0, delay = 0;
        snapshot.avail_delay_rc = real.avail_delay(pcm, &avail, &delay);
        snapshot.avail = (long long)avail;
        snapshot.delay = (long long)delay;
    }
    if (real.state) snapshot.state = (int)real.state(pcm);
    return snapshot;
}

static int bounded_release_drain(snd_pcm_t *pcm, unsigned *attempts,
                                 unsigned long long *elapsed_us) {
    unsigned long long started = monotonic_us();
    int result = -ETIMEDOUT;
    *attempts = 0;
    bounded_drain_active = 1;
    for (unsigned i = 0; i < BOUNDED_DRAIN_MAX_ATTEMPTS; ++i) {
        unsigned long long now = monotonic_us();
        if (now - started >= BOUNDED_DRAIN_LIMIT_US) break;
        ++*attempts;
        int rc = snd_pcm_drain(pcm);
        int drain_errno = errno;
        if (rc >= 0) {
            result = rc;
            break;
        }
        if (rc != -EAGAIN && rc != -EINTR) {
            result = rc;
            break;
        }
        if (!real.wait) {
            result = -ENOSYS;
            break;
        }
        unsigned long long remaining = BOUNDED_DRAIN_LIMIT_US - (now - started);
        int wait_ms = BOUNDED_DRAIN_WAIT_MS;
        if (remaining < (unsigned long long)wait_ms * 1000ULL)
            wait_ms = (int)((remaining + 999ULL) / 1000ULL);
        if (wait_ms < 1) break;
        errno = drain_errno;
        int wait_rc = real.wait(pcm, wait_ms);
        if (real.state && real.state(pcm) == SND_PCM_STATE_SETUP) {
            result = 0;
            break;
        }
        if (wait_rc < 0 && wait_rc != -EINTR && wait_rc != -EAGAIN) {
            result = wait_rc;
            break;
        }
    }
    bounded_drain_active = 0;
    *elapsed_us = monotonic_us() - started;
    return result;
}

int snd_pcm_drop(snd_pcm_t *pcm) {
    int entry_errno = errno;
    void *caller = __builtin_return_address(0);
    const char *caller_object, *caller_symbol;
    unsigned long long caller_offset;
    describe_caller(caller, &caller_object, &caller_symbol, &caller_offset);
    ensure_symbols();
    struct call_stamp s = begin_call();
    const char *enable_value = getenv("KWFEX_WINE_MARKERFREE_DRAIN");
    int enabled = enable_value && strcmp(enable_value, "1") == 0;
    int wine_release_site = strstr(caller_object, "winealsa.so") != NULL &&
                            caller_offset == 0x421fULL;
    int reset_pending = track_reset_pending(pcm);
    int eligible = enabled && wine_release_site && reset_pending == 0;
    struct pcm_snapshot before = { .avail_delay_rc = -ENOSYS, .avail = 0,
        .delay = 0, .state = (int)SND_PCM_STATE_DISCONNECTED };
    if (enabled) before = snapshot_pcm(pcm);
    unsigned drain_attempts = 0;
    unsigned long long drain_elapsed_us = 0;
    int drain_rc = 0;
    if (eligible)
        drain_rc = bounded_release_drain(pcm, &drain_attempts, &drain_elapsed_us);
    struct pcm_snapshot after = before;
    if (enabled) after = snapshot_pcm(pcm);
    errno = entry_errno;
    int rc = real.drop ? real.drop(pcm) : -ENOSYS;
    int call_errno = real.drop ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_drop pcm=%p rc=%d errno=%d caller_object=%s caller_offset=0x%llx caller_symbol=%s enabled=%d wine_release_site=%d reset_pending=%d release_eligible=%d drain_attempts=%u drain_rc=%d drain_us=%llu pre_avail_delay_rc=%d pre_avail=%lld pre_delay=%lld pre_state=%d post_avail_delay_rc=%d post_avail=%lld post_delay=%lld post_state=%d",
                (void *)pcm, rc, call_errno, caller_object, caller_offset,
                caller_symbol, enabled, wine_release_site, reset_pending,
                eligible, drain_attempts, drain_rc, drain_elapsed_us,
                before.avail_delay_rc, before.avail, before.delay, before.state,
                after.avail_delay_rc, after.avail, after.delay, after.state);
    errno = call_errno;
    return rc;
}

snd_pcm_sframes_t snd_pcm_writei(snd_pcm_t *pcm, const void *buffer,
                                 snd_pcm_uframes_t size) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    snd_pcm_sframes_t rc = real.writei ? real.writei(pcm, buffer, size) : -ENOSYS;
    int call_errno = real.writei ? errno : ENOSYS;
    if (rc > 0) track_note_write(pcm);
    emit_record(s, "call=snd_pcm_writei pcm=%p buffer=%p requested=%llu rc=%lld errno=%d",
                (void *)pcm, buffer, (unsigned long long)size, (long long)rc,
                call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_mmap_begin(snd_pcm_t *pcm, const snd_pcm_channel_area_t **areas,
                       snd_pcm_uframes_t *offset, snd_pcm_uframes_t *frames) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.mmap_begin ? real.mmap_begin(pcm, areas, offset, frames) : -ENOSYS;
    int call_errno = real.mmap_begin ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_mmap_begin pcm=%p areas_arg=%p areas_value=%p offset_arg=%p offset=%llu frames_arg=%p frames=%llu rc=%d errno=%d",
                (void *)pcm, (void *)areas,
                (rc >= 0 && areas) ? (const void *)*areas : NULL,
                (void *)offset,
                (unsigned long long)((rc >= 0 && offset) ? *offset : 0),
                (void *)frames,
                (unsigned long long)((rc >= 0 && frames) ? *frames : 0), rc, call_errno);
    errno = call_errno;
    return rc;
}

snd_pcm_sframes_t snd_pcm_mmap_commit(snd_pcm_t *pcm, snd_pcm_uframes_t offset,
                                      snd_pcm_uframes_t frames) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    snd_pcm_sframes_t rc = real.mmap_commit ? real.mmap_commit(pcm, offset, frames) : -ENOSYS;
    int call_errno = real.mmap_commit ? errno : ENOSYS;
    if (rc > 0) track_note_write(pcm);
    emit_record(s, "call=snd_pcm_mmap_commit pcm=%p offset=%llu frames=%llu rc=%lld errno=%d",
                (void *)pcm, (unsigned long long)offset,
                (unsigned long long)frames, (long long)rc, call_errno);
    errno = call_errno;
    return rc;
}

#define DEFINE_PCM_SFRAMES(name) \
snd_pcm_sframes_t snd_pcm_##name(snd_pcm_t *pcm) { \
    int entry_errno = errno; \
    ensure_symbols(); \
    struct call_stamp s = begin_call(); \
    errno = entry_errno; \
    snd_pcm_sframes_t rc = real.name ? real.name(pcm) : -ENOSYS; \
    int call_errno = real.name ? errno : ENOSYS; \
    emit_record(s, "call=snd_pcm_%s pcm=%p rc=%lld errno=%d", #name, (void *)pcm, (long long)rc, call_errno); \
    errno = call_errno; \
    return rc; \
}

DEFINE_PCM_SFRAMES(avail)
DEFINE_PCM_SFRAMES(avail_update)

#undef DEFINE_PCM_SFRAMES

int snd_pcm_delay(snd_pcm_t *pcm, snd_pcm_sframes_t *delayp) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.delay ? real.delay(pcm, delayp) : -ENOSYS;
    int call_errno = real.delay ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_delay pcm=%p delay_arg=%p delay_out=%lld rc=%d errno=%d",
                (void *)pcm, (void *)delayp,
                (long long)((rc >= 0 && delayp) ? *delayp : 0), rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_avail_delay(snd_pcm_t *pcm, snd_pcm_sframes_t *availp,
                        snd_pcm_sframes_t *delayp) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.avail_delay ? real.avail_delay(pcm, availp, delayp) : -ENOSYS;
    int call_errno = real.avail_delay ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_avail_delay pcm=%p avail_arg=%p avail_out=%lld delay_arg=%p delay_out=%lld rc=%d errno=%d",
                (void *)pcm, (void *)availp,
                (long long)((rc >= 0 && availp) ? *availp : 0), (void *)delayp,
                (long long)((rc >= 0 && delayp) ? *delayp : 0), rc, call_errno);
    errno = call_errno;
    return rc;
}

snd_pcm_state_t snd_pcm_state(snd_pcm_t *pcm) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    snd_pcm_state_t rc = real.state ? real.state(pcm) : SND_PCM_STATE_DISCONNECTED;
    int call_errno = real.state ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_state pcm=%p rc=%d errno=%d", (void *)pcm,
                (int)rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_status(snd_pcm_t *pcm, snd_pcm_status_t *status) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.status ? real.status(pcm, status) : -ENOSYS;
    int call_errno = real.status ? errno : ENOSYS;
    int state = -1;
    long long avail = 0, delay = 0;
    if (rc >= 0 && status) {
        if (real.status_get_state) state = (int)real.status_get_state(status);
        if (real.status_get_avail) avail = (long long)real.status_get_avail(status);
        if (real.status_get_delay) delay = (long long)real.status_get_delay(status);
    }
    emit_record(s, "call=snd_pcm_status pcm=%p status_out=%p state=%d avail=%lld delay=%lld rc=%d errno=%d",
                (void *)pcm, (void *)status, state, avail, delay, rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_pause(snd_pcm_t *pcm, int enable) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.pause ? real.pause(pcm, enable) : -ENOSYS;
    int call_errno = real.pause ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_pause pcm=%p enable=%d rc=%d errno=%d",
                (void *)pcm, enable, rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_recover(snd_pcm_t *pcm, int err, int silent) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real.recover ? real.recover(pcm, err, silent) : -ENOSYS;
    int call_errno = real.recover ? errno : ENOSYS;
    emit_record(s, "call=snd_pcm_recover pcm=%p err=%d silent=%d rc=%d errno=%d",
                (void *)pcm, err, silent, rc, call_errno);
    errno = call_errno;
    return rc;
}
