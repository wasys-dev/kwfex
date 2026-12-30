/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <alsa/asoundlib.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct alsa_api {
    int (*open)(snd_pcm_t **, const char *, snd_pcm_stream_t, int);
    int (*close)(snd_pcm_t *);
    snd_pcm_sframes_t (*writei)(snd_pcm_t *, const void *, snd_pcm_uframes_t);
    snd_pcm_sframes_t (*avail_update)(snd_pcm_t *);
    int (*delay)(snd_pcm_t *, snd_pcm_sframes_t *);
    snd_pcm_state_t (*state)(snd_pcm_t *);
    int (*drop)(snd_pcm_t *);
    int (*drain)(snd_pcm_t *);
    int (*wait)(snd_pcm_t *, int);
    int (*get_params)(snd_pcm_t *, snd_pcm_uframes_t *, snd_pcm_uframes_t *);
};

struct pcm_track {
    snd_pcm_t *pcm;
    uint64_t accepted_frames;
    unsigned write_calls;
    int drained;
    int used;
};

static struct alsa_api real_api;
static struct pcm_track tracks[32];
static pthread_mutex_t tracks_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t resolve_once = PTHREAD_ONCE_INIT;
static void *local_alsa;
static unsigned long long sequence;
static __thread unsigned close_depth;

struct call_stamp {
    unsigned long long seq;
    unsigned long long begin_us;
    long tid;
};

static unsigned long long monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (unsigned long long)ts.tv_sec * 1000000ULL +
           (unsigned long long)ts.tv_nsec / 1000ULL;
}

static struct call_stamp begin_call(void) {
    struct call_stamp s;
    s.seq = __atomic_add_fetch(&sequence, 1ULL, __ATOMIC_RELAXED);
    s.begin_us = monotonic_us();
    s.tid = (long)syscall(SYS_gettid);
    return s;
}

static void emit(struct call_stamp s, const char *fmt, ...) {
    int saved_errno = errno;
    char line[2048];
    int n = snprintf(line, sizeof(line),
                     "WINEALSA_COMPLETION seq=%llu begin_us=%llu end_us=%llu tid=%ld ",
                     s.seq, s.begin_us, monotonic_us(), s.tid);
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

static void *lookup(const char *name) {
    void *p = dlsym(RTLD_NEXT, name);
    if (p) return p;
    if (!local_alsa)
        local_alsa = dlopen("libasound.so.2", RTLD_LAZY | RTLD_NOLOAD);
    return local_alsa ? dlsym(local_alsa, name) : NULL;
}

#define LOAD(member, symbol) do { \
    void *p = lookup(symbol); \
    memcpy(&real_api.member, &p, sizeof(p)); \
    if (p) resolved++; \
} while (0)

static void resolve_symbols(void) {
    unsigned resolved = 0;
    LOAD(open, "snd_pcm_open");
    LOAD(close, "snd_pcm_close");
    LOAD(writei, "snd_pcm_writei");
    LOAD(avail_update, "snd_pcm_avail_update");
    LOAD(delay, "snd_pcm_delay");
    LOAD(state, "snd_pcm_state");
    LOAD(drop, "snd_pcm_drop");
    LOAD(drain, "snd_pcm_drain");
    LOAD(wait, "snd_pcm_wait");
    LOAD(get_params, "snd_pcm_get_params");
    int saved_errno = errno;
    struct call_stamp s = begin_call();
    emit(s, "call=interposer_init resolved=%u required=10 arm=%s",
         resolved, getenv("KWFEX_WINEALSA_ARM") ?: "unset");
    errno = saved_errno;
}

#undef LOAD

static void ensure_symbols(void) {
    (void)pthread_once(&resolve_once, resolve_symbols);
}

static struct pcm_track *track_locked(snd_pcm_t *pcm) {
    for (size_t i = 0; i < sizeof(tracks) / sizeof(tracks[0]); i++)
        if (tracks[i].used && tracks[i].pcm == pcm) return &tracks[i];
    return NULL;
}

static void track_open(snd_pcm_t *pcm) {
    pthread_mutex_lock(&tracks_lock);
    struct pcm_track *slot = track_locked(pcm);
    if (!slot) {
        for (size_t i = 0; i < sizeof(tracks) / sizeof(tracks[0]); i++) {
            if (!tracks[i].used) {
                slot = &tracks[i];
                break;
            }
        }
    }
    if (slot) {
        *slot = (struct pcm_track){.pcm = pcm, .used = 1};
    }
    pthread_mutex_unlock(&tracks_lock);
}

static void track_close(snd_pcm_t *pcm) {
    pthread_mutex_lock(&tracks_lock);
    struct pcm_track *slot = track_locked(pcm);
    if (slot) memset(slot, 0, sizeof(*slot));
    pthread_mutex_unlock(&tracks_lock);
}

static uint64_t accepted_for(snd_pcm_t *pcm) {
    uint64_t accepted = 0;
    pthread_mutex_lock(&tracks_lock);
    struct pcm_track *slot = track_locked(pcm);
    if (slot) accepted = slot->accepted_frames;
    pthread_mutex_unlock(&tracks_lock);
    return accepted;
}

static int mark_drained_if_eligible(snd_pcm_t *pcm, uint64_t *accepted_out) {
    int eligible = 0;
    pthread_mutex_lock(&tracks_lock);
    struct pcm_track *slot = track_locked(pcm);
    if (slot) {
        *accepted_out = slot->accepted_frames;
        if (!slot->drained && slot->accepted_frames == 9600) {
            slot->drained = 1;
            eligible = 1;
        }
    }
    pthread_mutex_unlock(&tracks_lock);
    return eligible;
}

static void add_write(snd_pcm_t *pcm, snd_pcm_sframes_t result) {
    if (result <= 0) return;
    pthread_mutex_lock(&tracks_lock);
    struct pcm_track *slot = track_locked(pcm);
    if (slot) {
        uint64_t frames = (uint64_t)result;
        if (UINT64_MAX - slot->accepted_frames < frames)
            slot->accepted_frames = UINT64_MAX;
        else
            slot->accepted_frames += frames;
        slot->write_calls++;
    }
    pthread_mutex_unlock(&tracks_lock);
}

static void sample_pcm(snd_pcm_t *pcm, const char *phase, uint64_t accepted) {
    int entry_errno = errno;
    snd_pcm_uframes_t buffer_frames = 0, period_frames = 0;
    int params_rc = real_api.get_params ?
        real_api.get_params(pcm, &buffer_frames, &period_frames) : -ENOSYS;
    int params_errno = errno;
    snd_pcm_sframes_t avail = 0, delay = 0;
    int avail_rc = real_api.avail_update ?
        (int)real_api.avail_update(pcm) : -ENOSYS;
    int avail_errno = errno;
    int delay_rc = real_api.delay ? real_api.delay(pcm, &delay) : -ENOSYS;
    int delay_errno = errno;
    snd_pcm_state_t state = real_api.state ?
        real_api.state(pcm) : SND_PCM_STATE_DISCONNECTED;
    int state_errno = errno;
    if (avail_rc >= 0) avail = (snd_pcm_sframes_t)avail_rc;
    long long queued = -1;
    if (params_rc >= 0 && avail_rc >= 0 && buffer_frames >= (snd_pcm_uframes_t)avail)
        queued = (long long)(buffer_frames - (snd_pcm_uframes_t)avail);
    struct call_stamp s = begin_call();
    emit(s, "call=pcm_snapshot phase=%s pcm=%p accepted=%llu buffer_rc=%d buffer=%llu period=%llu params_errno=%d avail_rc=%d avail=%lld avail_errno=%d queued_est=%lld delay_rc=%d delay=%lld delay_errno=%d state=%d state_errno=%d",
         phase, (void *)pcm, (unsigned long long)accepted, params_rc,
         (unsigned long long)buffer_frames, (unsigned long long)period_frames,
         params_errno, avail_rc, (long long)avail, avail_errno, queued,
         delay_rc, (long long)delay, delay_errno, (int)state, state_errno);
    errno = entry_errno;
}

static int drain_until_complete_bounded(snd_pcm_t *pcm,
                                        unsigned *drain_attempts_out,
                                        unsigned long long *duration_us_out,
                                        int *errno_out) {
    const unsigned long long started = monotonic_us();
    const unsigned long long deadline = started + 2000000ULL;
    unsigned drain_attempts = 0;
    int result_errno = errno;
    int rc = -EAGAIN;
    for (;;) {
        drain_attempts++;
        rc = real_api.drain ? real_api.drain(pcm) : -ENOSYS;
        result_errno = errno;
        if (rc != -EAGAIN) break;
        unsigned long long now = monotonic_us();
        if (now >= deadline) {
            rc = -ETIMEDOUT;
            result_errno = ETIMEDOUT;
            break;
        }
        unsigned long long remain_us = deadline - now;
        unsigned long long pause_us = remain_us < 1000ULL ? remain_us : 1000ULL;
        struct timespec pause = {
            .tv_sec = (time_t)(pause_us / 1000000ULL),
            .tv_nsec = (long)((pause_us % 1000000ULL) * 1000ULL),
        };
        if (nanosleep(&pause, NULL) != 0 && errno != EINTR) {
            result_errno = errno;
            rc = -result_errno;
            break;
        }
    }
    *drain_attempts_out = drain_attempts;
    *duration_us_out = monotonic_us() - started;
    *errno_out = result_errno;
    return rc;
}

__attribute__((constructor)) static void interposer_active(void) {
    int saved_errno = errno;
    struct call_stamp s = begin_call();
    emit(s, "call=interposer_active");
    errno = saved_errno;
}

int snd_pcm_open(snd_pcm_t **pcm, const char *name, snd_pcm_stream_t stream,
                 int mode) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real_api.open ? real_api.open(pcm, name, stream, mode) : -ENOSYS;
    int call_errno = real_api.open ? errno : ENOSYS;
    if (rc >= 0 && pcm && *pcm) track_open(*pcm);
    emit(s, "call=snd_pcm_open name=\"%s\" stream=%d mode=0x%x rc=%d pcm=%p errno=%d",
         name ? name : "(null)", (int)stream, mode, rc,
         (rc >= 0 && pcm) ? (void *)*pcm : NULL, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_close(snd_pcm_t *pcm) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    close_depth++;
    errno = entry_errno;
    int rc = real_api.close ? real_api.close(pcm) : -ENOSYS;
    int call_errno = real_api.close ? errno : ENOSYS;
    close_depth--;
    if (rc >= 0) track_close(pcm);
    emit(s, "call=snd_pcm_close pcm=%p rc=%d errno=%d", (void *)pcm, rc,
         call_errno);
    errno = call_errno;
    return rc;
}

snd_pcm_sframes_t snd_pcm_writei(snd_pcm_t *pcm, const void *buffer,
                                 snd_pcm_uframes_t frames) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    snd_pcm_sframes_t rc = real_api.writei ?
        real_api.writei(pcm, buffer, frames) : -ENOSYS;
    int call_errno = real_api.writei ? errno : ENOSYS;
    add_write(pcm, rc);
    uint64_t accepted = accepted_for(pcm);
    emit(s, "call=snd_pcm_writei pcm=%p requested=%llu rc=%lld accepted_total=%llu errno=%d",
         (void *)pcm, (unsigned long long)frames, (long long)rc,
         (unsigned long long)accepted, call_errno);
    errno = call_errno;
    return rc;
}

snd_pcm_sframes_t snd_pcm_avail_update(snd_pcm_t *pcm) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    snd_pcm_sframes_t rc = real_api.avail_update ?
        real_api.avail_update(pcm) : -ENOSYS;
    int call_errno = real_api.avail_update ? errno : ENOSYS;
    emit(s, "call=snd_pcm_avail_update pcm=%p rc=%lld errno=%d", (void *)pcm,
         (long long)rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_delay(snd_pcm_t *pcm, snd_pcm_sframes_t *delayp) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real_api.delay ? real_api.delay(pcm, delayp) : -ENOSYS;
    int call_errno = real_api.delay ? errno : ENOSYS;
    emit(s, "call=snd_pcm_delay pcm=%p delay=%lld rc=%d errno=%d",
         (void *)pcm, (long long)((rc >= 0 && delayp) ? *delayp : 0), rc,
         call_errno);
    errno = call_errno;
    return rc;
}

snd_pcm_state_t snd_pcm_state(snd_pcm_t *pcm) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    snd_pcm_state_t rc = real_api.state ?
        real_api.state(pcm) : SND_PCM_STATE_DISCONNECTED;
    int call_errno = real_api.state ? errno : ENOSYS;
    emit(s, "call=snd_pcm_state pcm=%p rc=%d errno=%d", (void *)pcm,
         (int)rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_drain(snd_pcm_t *pcm) {
    int entry_errno = errno;
    ensure_symbols();
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real_api.drain ? real_api.drain(pcm) : -ENOSYS;
    int call_errno = real_api.drain ? errno : ENOSYS;
    emit(s, "call=snd_pcm_drain pcm=%p rc=%d errno=%d source=caller",
         (void *)pcm, rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_drop(snd_pcm_t *pcm) {
    int entry_errno = errno;
    ensure_symbols();
    uint64_t accepted = accepted_for(pcm);
    sample_pcm(pcm, "pre_drop", accepted);
    if (!close_depth &&
        strcmp(getenv("KWFEX_WINEALSA_ARM") ?: "", "drain") == 0) {
        uint64_t gate_frames = 0;
        if (mark_drained_if_eligible(pcm, &gate_frames)) {
            sample_pcm(pcm, "pre_drain", gate_frames);
            errno = entry_errno;
            unsigned drain_attempts = 0;
            unsigned long long drain_us = 0;
            int drain_errno = entry_errno;
            int drain_rc = drain_until_complete_bounded(pcm, &drain_attempts,
                                                        &drain_us, &drain_errno);
            struct call_stamp ds = begin_call();
            emit(ds, "call=bounded_drain pcm=%p accepted=%llu close_depth=0 rc=%d errno=%d duration_us=%llu drain_attempts=%u deadline_ms=2000 gate=exact_9600_one_shot",
                 (void *)pcm, (unsigned long long)gate_frames, drain_rc,
                 drain_errno, drain_us, drain_attempts);
            sample_pcm(pcm, "post_drain", gate_frames);
        }
    }
    struct call_stamp s = begin_call();
    errno = entry_errno;
    int rc = real_api.drop ? real_api.drop(pcm) : -ENOSYS;
    int call_errno = real_api.drop ? errno : ENOSYS;
    sample_pcm(pcm, "post_drop", accepted);
    emit(s, "call=snd_pcm_drop pcm=%p accepted=%llu close_depth=%u rc=%d errno=%d",
         (void *)pcm, (unsigned long long)accepted, close_depth, rc, call_errno);
    errno = call_errno;
    return rc;
}
