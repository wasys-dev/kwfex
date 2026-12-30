/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <alsa/asoundlib.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct real_alsa {
    int (*open)(snd_pcm_t **, const char *, snd_pcm_stream_t, int);
    int (*close)(snd_pcm_t *);
    snd_pcm_sframes_t (*writei)(snd_pcm_t *, const void *, snd_pcm_uframes_t);
    int (*mmap_begin)(snd_pcm_t *, const snd_pcm_channel_area_t **,
                      snd_pcm_uframes_t *, snd_pcm_uframes_t *);
    snd_pcm_sframes_t (*mmap_commit)(snd_pcm_t *, snd_pcm_uframes_t,
                                     snd_pcm_uframes_t);
    snd_pcm_sframes_t (*avail_update)(snd_pcm_t *);
    int (*delay)(snd_pcm_t *, snd_pcm_sframes_t *);
    snd_pcm_state_t (*state)(snd_pcm_t *);
    int (*nonblock)(snd_pcm_t *, int);
    int (*drop)(snd_pcm_t *);
    int (*drain)(snd_pcm_t *);
    int (*wait)(snd_pcm_t *, int);
};

struct pcm_snapshot {
    int delay_rc;
    long long delay;
    long long avail;
    int state;
};

struct pcm_counter {
    snd_pcm_t *pcm;
    unsigned long long accepted_frames;
    unsigned writei_calls;
    unsigned mmap_commit_calls;
    int nonblock_mode;
    int used;
};

static struct real_alsa api;
static void *alsa_handle;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static pthread_mutex_t counter_lock = PTHREAD_MUTEX_INITIALIZER;
static struct pcm_counter counters[32];
static unsigned long long sequence;
static unsigned natural_markers;
static unsigned reset_markers;
static unsigned natural_drain_events;
static unsigned reset_drain_events;
static unsigned unclassified_drops;
static unsigned wine_drain_calls;
static unsigned bounded_drain_calls;
static unsigned reset_window_drain_calls;
static int reset_marker_seen;
static __thread int inside_bounded_natural_drain;

int snd_pcm_drain(snd_pcm_t *pcm);

static unsigned long long monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (unsigned long long)ts.tv_sec * 1000000ULL +
           (unsigned long long)ts.tv_nsec / 1000ULL;
}

static void *resolve_one(const char *name) {
    void *symbol = dlsym(RTLD_NEXT, name);
    if (symbol) return symbol;
    if (!alsa_handle) alsa_handle = dlopen("libasound.so.2", RTLD_LAZY | RTLD_NOLOAD);
    return alsa_handle ? dlsym(alsa_handle, name) : NULL;
}

#define LOAD(member, name) do { \
    void *symbol = resolve_one(name); \
    memcpy(&api.member, &symbol, sizeof(symbol)); \
} while (0)

static void resolve_api(void) {
    LOAD(open, "snd_pcm_open");
    LOAD(close, "snd_pcm_close");
    LOAD(writei, "snd_pcm_writei");
    LOAD(mmap_begin, "snd_pcm_mmap_begin");
    LOAD(mmap_commit, "snd_pcm_mmap_commit");
    LOAD(avail_update, "snd_pcm_avail_update");
    LOAD(delay, "snd_pcm_delay");
    LOAD(state, "snd_pcm_state");
    LOAD(nonblock, "snd_pcm_nonblock");
    LOAD(drop, "snd_pcm_drop");
    LOAD(drain, "snd_pcm_drain");
    LOAD(wait, "snd_pcm_wait");
}

#undef LOAD

static void ensure_api(void) {
    (void)pthread_once(&once, resolve_api);
}

static int enabled(void) {
    const char *value = getenv("KWFEX_WINE_LIFECYCLE_DRAIN");
    return value && strcmp(value, "1") == 0;
}

static int reset_window_active(void) {
    char text[96]={0};
    int fd=open("/tmp/kwfex-wine-lifecycle.signal",O_RDONLY|O_CLOEXEC);
    if(fd<0) return 0;
    ssize_t count=read(fd,text,sizeof(text)-1);
    (void)close(fd);
    if(count<=0) return 0;
    text[count]='\0';
    return strncmp(text,"EXPLICIT_RESET_BEGIN",20)==0;
}

static void emit(const char *format, ...) {
    int saved_errno = errno;
    va_list args;
    va_start(args, format);
    (void)vdprintf(STDERR_FILENO, format, args);
    va_end(args);
    errno = saved_errno;
}

static const char *consume_marker(char *text, size_t capacity) {
    const char *path = "/tmp/kwfex-wine-lifecycle.signal";
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "none";
    ssize_t count = read(fd, text, capacity - 1);
    int saved_errno = errno;
    (void)close(fd);
    errno = saved_errno;
    if (count <= 0) { (void)unlink(path); return "invalid"; }
    text[count] = '\0';
    for (ssize_t i = 0; i < count; i++) {
        if (text[i] == '\n' || text[i] == '\r') { text[i] = '\0'; break; }
    }
    if (strncmp(text, "NATURAL_COMPLETE", 16) == 0) {
        (void)unlink(path);
        return "natural";
    }
    if (strncmp(text, "EXPLICIT_RESET_BEGIN", 20) == 0 ||
        strncmp(text, "EXPLICIT_RESET_END", 18) == 0) {
        if(!reset_marker_seen) { reset_markers++; reset_marker_seen=1; }
        if(strncmp(text,"EXPLICIT_RESET_END",18)==0) (void)unlink(path);
        return "reset";
    }
    (void)unlink(path);
    return "invalid";
}

static struct pcm_snapshot snapshot(snd_pcm_t *pcm) {
    struct pcm_snapshot result = {.delay_rc = -ENOSYS, .delay = 0,
                                  .avail = -ENOSYS, .state = -1};
    int saved_errno = errno;
    snd_pcm_sframes_t delay = 0;
    if (api.delay) {
        result.delay_rc = api.delay(pcm, &delay);
        if (result.delay_rc >= 0) result.delay = (long long)delay;
    }
    if (api.avail_update) result.avail = (long long)api.avail_update(pcm);
    if (api.state) result.state = (int)api.state(pcm);
    errno = saved_errno;
    return result;
}

static struct pcm_counter *find_counter(snd_pcm_t *pcm) {
    for (size_t i = 0; i < sizeof(counters) / sizeof(counters[0]); i++)
        if (counters[i].used && counters[i].pcm == pcm) return &counters[i];
    return NULL;
}

static void counter_open(snd_pcm_t *pcm, int mode) {
    pthread_mutex_lock(&counter_lock);
    struct pcm_counter *slot = find_counter(pcm);
    if (!slot) {
        for (size_t i = 0; i < sizeof(counters) / sizeof(counters[0]); i++) {
            if (!counters[i].used) { slot = &counters[i]; break; }
        }
    }
    if (slot) *slot = (struct pcm_counter){.pcm = pcm,
        .nonblock_mode = (mode & SND_PCM_NONBLOCK) != 0, .used = 1};
    pthread_mutex_unlock(&counter_lock);
}

static void counter_commit(snd_pcm_t *pcm, snd_pcm_sframes_t frames, int mmap_path) {
    if (frames <= 0) return;
    pthread_mutex_lock(&counter_lock);
    struct pcm_counter *slot = find_counter(pcm);
    if (slot) {
        unsigned long long positive = (unsigned long long)frames;
        if (ULLONG_MAX - slot->accepted_frames < positive)
            slot->accepted_frames = ULLONG_MAX;
        else
            slot->accepted_frames += positive;
        if (mmap_path) slot->mmap_commit_calls++;
        else slot->writei_calls++;
    }
    pthread_mutex_unlock(&counter_lock);
}

static void counter_snapshot(snd_pcm_t *pcm, unsigned long long *frames,
                             unsigned *writei_calls, unsigned *mmap_calls) {
    *frames = 0;
    *writei_calls = 0;
    *mmap_calls = 0;
    pthread_mutex_lock(&counter_lock);
    struct pcm_counter *slot = find_counter(pcm);
    if (slot) {
        *frames = slot->accepted_frames;
        *writei_calls = slot->writei_calls;
        *mmap_calls = slot->mmap_commit_calls;
    }
    pthread_mutex_unlock(&counter_lock);
}

static int counter_nonblock_mode(snd_pcm_t *pcm, int *known) {
    int mode = 0;
    *known = 0;
    pthread_mutex_lock(&counter_lock);
    struct pcm_counter *slot = find_counter(pcm);
    if (slot) {
        mode = slot->nonblock_mode;
        *known = 1;
    }
    pthread_mutex_unlock(&counter_lock);
    return mode;
}

static void counter_close(snd_pcm_t *pcm) {
    pthread_mutex_lock(&counter_lock);
    struct pcm_counter *slot = find_counter(pcm);
    if (slot) memset(slot, 0, sizeof(*slot));
    pthread_mutex_unlock(&counter_lock);
}

static int bounded_natural_drain(snd_pcm_t *pcm, unsigned *attempts_out,
                                 unsigned long long *duration_us_out,
                                 int *restore_rc_out, int *wait_rc_out,
                                 int *completion_state_out) {
    const unsigned long long start = monotonic_us();
    const unsigned long long deadline = start + 1000000ULL;
    unsigned attempts = 0;
    int rc = -EAGAIN;
    int wait_rc = -9999;
    int completion_state = -1;
    int mode_known = 0;
    int original_nonblock = counter_nonblock_mode(pcm, &mode_known);
    int restore_rc = -ENOSYS;
    if (!mode_known || !api.nonblock || !api.drain) {
        *attempts_out = 0;
        *duration_us_out = monotonic_us() - start;
        *restore_rc_out = -ENOSYS;
        *wait_rc_out = wait_rc;
        *completion_state_out = completion_state;
        return -ENOSYS;
    }
    int set_rc = api.nonblock(pcm, 1);
    if (set_rc < 0) {
        *attempts_out = 0;
        *duration_us_out = monotonic_us() - start;
        *restore_rc_out = set_rc;
        *wait_rc_out = wait_rc;
        *completion_state_out = completion_state;
        return set_rc;
    }
    do {
        attempts++;
        inside_bounded_natural_drain = 1;
        rc = snd_pcm_drain(pcm);
        inside_bounded_natural_drain = 0;
        if (rc == 0 || (rc != -EAGAIN && rc != -EINTR)) break;
        if (monotonic_us() >= deadline) break;
        if (api.wait) {
            wait_rc = api.wait(pcm, 10);
            if (wait_rc < 0 && wait_rc != -EAGAIN && wait_rc != -EINTR) {
                completion_state = api.state ? (int)api.state(pcm) : -1;
                rc = completion_state == SND_PCM_STATE_SETUP ? 0 : wait_rc;
                break;
            }
        }
    } while (monotonic_us() < deadline && attempts < 128);
    restore_rc = api.nonblock(pcm, original_nonblock);
    *attempts_out = attempts;
    *duration_us_out = monotonic_us() - start;
    *restore_rc_out = restore_rc;
    *wait_rc_out = wait_rc;
    *completion_state_out = completion_state;
    return rc;
}

int snd_pcm_open(snd_pcm_t **pcm, const char *name, snd_pcm_stream_t stream,
                 int mode) {
    ensure_api();
    int entry_errno = errno;
    unsigned long long seq = __atomic_add_fetch(&sequence, 1ULL, __ATOMIC_RELAXED);
    errno = entry_errno;
    int rc = api.open ? api.open(pcm, name, stream, mode) : -ENOSYS;
    int call_errno = api.open ? errno : ENOSYS;
    if (rc == 0 && pcm && *pcm) counter_open(*pcm, mode);
    emit("WINEALSA_LIFECYCLE_CALL seq=%llu event_us=%llu call=open name=%s stream=%d mode=%d pcm=%p rc=%d errno=%d\n",
         seq, monotonic_us(), name ? name : "(null)", (int)stream, mode,
         pcm ? (void *)*pcm : NULL, rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_close(snd_pcm_t *pcm) {
    ensure_api();
    int entry_errno = errno;
    unsigned long long seq = __atomic_add_fetch(&sequence, 1ULL, __ATOMIC_RELAXED);
    errno = entry_errno;
    int rc = api.close ? api.close(pcm) : -ENOSYS;
    int call_errno = api.close ? errno : ENOSYS;
    unsigned long long accepted=0;
    unsigned writei_calls=0, mmap_calls=0;
    counter_snapshot(pcm,&accepted,&writei_calls,&mmap_calls);
    if (rc == 0) counter_close(pcm);
    emit("WINEALSA_LIFECYCLE_CALL seq=%llu event_us=%llu call=close pcm=%p accepted_frames=%llu writei_calls=%u mmap_commit_calls=%u rc=%d errno=%d\n",
         seq, monotonic_us(), (void *)pcm, accepted, writei_calls, mmap_calls, rc, call_errno);
    errno = call_errno;
    return rc;
}

snd_pcm_sframes_t snd_pcm_writei(snd_pcm_t *pcm, const void *buffer,
                                 snd_pcm_uframes_t size) {
    ensure_api();
    int entry_errno = errno;
    unsigned long long seq = __atomic_add_fetch(&sequence, 1ULL, __ATOMIC_RELAXED);
    errno = entry_errno;
    snd_pcm_sframes_t rc = api.writei ? api.writei(pcm, buffer, size) : -ENOSYS;
    int call_errno = api.writei ? errno : ENOSYS;
    counter_commit(pcm,rc,0);
    emit("WINEALSA_LIFECYCLE_CALL seq=%llu event_us=%llu call=writei pcm=%p requested=%llu rc=%lld errno=%d\n",
         seq, monotonic_us(), (void *)pcm, (unsigned long long)size, (long long)rc, call_errno);
    errno = call_errno;
    return rc;
}

int snd_pcm_mmap_begin(snd_pcm_t *pcm, const snd_pcm_channel_area_t **areas,
                       snd_pcm_uframes_t *offset, snd_pcm_uframes_t *frames) {
    ensure_api();
    int entry_errno=errno;
    unsigned long long seq=__atomic_add_fetch(&sequence,1ULL,__ATOMIC_RELAXED);
    errno=entry_errno;
    int rc=api.mmap_begin?api.mmap_begin(pcm,areas,offset,frames):-ENOSYS;
    int call_errno=api.mmap_begin?errno:ENOSYS;
    emit("WINEALSA_LIFECYCLE_CALL seq=%llu event_us=%llu call=mmap_begin pcm=%p offset=%llu frames=%llu rc=%d errno=%d\n",
         seq,monotonic_us(),(void *)pcm,
         (unsigned long long)(offset?*offset:0),
         (unsigned long long)(frames?*frames:0),rc,call_errno);
    errno=call_errno;
    return rc;
}

snd_pcm_sframes_t snd_pcm_mmap_commit(snd_pcm_t *pcm,snd_pcm_uframes_t offset,
                                      snd_pcm_uframes_t frames) {
    ensure_api();
    int entry_errno=errno;
    unsigned long long seq=__atomic_add_fetch(&sequence,1ULL,__ATOMIC_RELAXED);
    errno=entry_errno;
    snd_pcm_sframes_t rc=api.mmap_commit?api.mmap_commit(pcm,offset,frames):-ENOSYS;
    int call_errno=api.mmap_commit?errno:ENOSYS;
    counter_commit(pcm,rc,1);
    emit("WINEALSA_LIFECYCLE_CALL seq=%llu event_us=%llu call=mmap_commit pcm=%p offset=%llu frames=%llu rc=%lld errno=%d\n",
         seq,monotonic_us(),(void *)pcm,(unsigned long long)offset,
         (unsigned long long)frames,(long long)rc,call_errno);
    errno=call_errno;
    return rc;
}

int snd_pcm_drain(snd_pcm_t *pcm) {
    ensure_api();
    int entry_errno=errno;
    unsigned long long seq=__atomic_add_fetch(&sequence,1ULL,__ATOMIC_RELAXED);
    errno=entry_errno;
    int rc=api.drain?api.drain(pcm):-ENOSYS;
    int call_errno=api.drain?errno:ENOSYS;
    int during_reset=reset_window_active();
    if(inside_bounded_natural_drain) bounded_drain_calls++;
    else {
        wine_drain_calls++;
        if(during_reset) {
            reset_window_drain_calls++;
            reset_drain_events++;
        }
    }
    emit("WINEALSA_LIFECYCLE_CALL seq=%llu event_us=%llu call=drain pcm=%p origin=%s during_reset=%d rc=%d errno=%d\n",
         seq,monotonic_us(),(void *)pcm,
         inside_bounded_natural_drain?"bounded_natural":"wine",during_reset,rc,call_errno);
    errno=call_errno;
    return rc;
}

int snd_pcm_drop(snd_pcm_t *pcm) {
    ensure_api();
    int entry_errno = errno;
    unsigned long long seq = __atomic_add_fetch(&sequence, 1ULL, __ATOMIC_RELAXED);
    char marker_text[96] = {0};
    const char *marker = consume_marker(marker_text, sizeof(marker_text));
    int during_reset=reset_window_active();
    struct pcm_snapshot before = snapshot(pcm);
    struct pcm_snapshot after_drain = before;
    unsigned drain_attempts = 0;
    unsigned long long drain_us = 0;
    int drain_rc = -9999;
    int drain_restore_rc = -9999;
    int drain_wait_rc = -9999;
    int drain_completion_state = -1;
    int do_drain = enabled() && strcmp(marker, "natural") == 0;
    unsigned long long accepted_frames=0;
    unsigned writei_calls=0, mmap_calls=0;
    counter_snapshot(pcm,&accepted_frames,&writei_calls,&mmap_calls);
    if (strcmp(marker, "natural") == 0) natural_markers++;
    else if (strcmp(marker, "none") == 0) unclassified_drops++;
    if (do_drain) {
        natural_drain_events++;
        drain_rc = bounded_natural_drain(pcm, &drain_attempts, &drain_us,
                                         &drain_restore_rc, &drain_wait_rc,
                                         &drain_completion_state);
        after_drain = snapshot(pcm);
    }

    errno = entry_errno;
    int rc = api.drop ? api.drop(pcm) : -ENOSYS;
    int call_errno = api.drop ? errno : ENOSYS;
    struct pcm_snapshot after_drop = snapshot(pcm);
    emit("WINEALSA_LIFECYCLE_DROP seq=%llu event_us=%llu pcm=%p marker=%s during_reset=%d signal=\"%s\" enabled=%d accepted_frames=%llu writei_calls=%u mmap_commit_calls=%u delay_before_rc=%d delay_before=%lld avail_before=%lld state_before=%d drain_attempts=%u drain_rc=%d drain_restore_rc=%d drain_wait_rc=%d drain_completion_state=%d drain_us=%llu delay_after_drain_rc=%d delay_after_drain=%lld avail_after_drain=%lld state_after_drain=%d drop_rc=%d drop_errno=%d delay_after_drop_rc=%d delay_after_drop=%lld avail_after_drop=%lld state_after_drop=%d\n",
         seq, monotonic_us(), (void *)pcm, marker, during_reset, marker_text, enabled(),
         accepted_frames, writei_calls, mmap_calls, before.delay_rc,
         before.delay, before.avail, before.state, drain_attempts, drain_rc,
         drain_restore_rc, drain_wait_rc, drain_completion_state,
         drain_us, after_drain.delay_rc, after_drain.delay, after_drain.avail,
         after_drain.state, rc, call_errno, after_drop.delay_rc,
         after_drop.delay, after_drop.avail, after_drop.state);
    errno = call_errno;
    return rc;
}

__attribute__((destructor)) static void report_summary(void) {
    if (natural_markers == 0 && reset_markers == 0 &&
        natural_drain_events == 0 && reset_drain_events == 0) return;
    emit("WINEALSA_LIFECYCLE_SUMMARY natural_markers=%u reset_markers=%u natural_drain_events=%u reset_drain_events=%u reset_window_drain_calls=%u unclassified_drops=%u wine_drain_calls=%u bounded_drain_calls=%u enabled=%d\n",
         natural_markers, reset_markers, natural_drain_events,
         reset_drain_events, reset_window_drain_calls, unclassified_drops, wine_drain_calls,
         bounded_drain_calls, enabled());
}
