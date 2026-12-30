/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <alsa/asoundlib.h>
#include "kwfex_asound_preload.h"
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

/*
 * The optional callback is an in-process transport boundary. Its arguments
 * point only at a bounded, private packet assembled by this shim. PCM source
 * pointers are copied into the packet and are never serialized.
 */
__attribute__((weak)) int kwfex_asound_submit_v1(const uint8_t *request,
	uint32_t request_bytes, uint8_t *response, uint32_t response_capacity);

#define SHIM_REQUEST_BYTES KWFEX_ASOUND_SHIM_REQUEST_BYTES
#define SHIM_RESPONSE_BYTES KWFEX_ASOUND_SHIM_RESPONSE_BYTES
#define SHIM_MAX_BYTES KWFEX_ASOUND_SHIM_MAX_BYTES
#define SHIM_SLOTS 128u
#define SHIM_MAGIC_0 ((uint8_t)'K')
#define SHIM_MAGIC_1 ((uint8_t)'A')
#define SHIM_MAGIC_2 ((uint8_t)'S')
#define SHIM_MAGIC_3 ((uint8_t)'1')

#define SHIM_OPEN KWFEX_ASOUND_SHIM_OPEN
#define SHIM_CLOSE KWFEX_ASOUND_SHIM_CLOSE
#define SHIM_SET_PARAMS KWFEX_ASOUND_SHIM_SET_PARAMS
#define SHIM_WRITEI KWFEX_ASOUND_SHIM_WRITEI
#define SHIM_WRITEN KWFEX_ASOUND_SHIM_WRITEN
#define SHIM_PREPARE KWFEX_ASOUND_SHIM_PREPARE
#define SHIM_RECOVER KWFEX_ASOUND_SHIM_RECOVER
#define SHIM_DRAIN KWFEX_ASOUND_SHIM_DRAIN
#define SHIM_DROP KWFEX_ASOUND_SHIM_DROP
#define SHIM_AVAIL KWFEX_ASOUND_SHIM_AVAIL
#define SHIM_DELAY KWFEX_ASOUND_SHIM_DELAY
#define SHIM_STATE KWFEX_ASOUND_SHIM_STATE
#define SHIM_POLL_COUNT KWFEX_ASOUND_SHIM_POLL_COUNT
#define SHIM_POLL_DESCRIPTORS KWFEX_ASOUND_SHIM_POLL_DESCRIPTORS
#define SHIM_POLL_REVENTS KWFEX_ASOUND_SHIM_POLL_REVENTS
#define SHIM_START KWFEX_ASOUND_SHIM_START

struct service_slot {
	unsigned used;
	unsigned active;
	unsigned forked;
	unsigned retired;
	uint64_t token;
	snd_pcm_stream_t stream;
	snd_pcm_format_t format;
	snd_pcm_format_t format_hint;
	snd_pcm_access_t access_hint;
	unsigned channels;
	snd_pcm_state_t state;
	int poll_fd;
};

static struct service_slot slots[SHIM_SLOTS];
static pthread_mutex_t slot_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t native_once = PTHREAD_ONCE_INIT;
static void *alsa_handle;
static _Atomic uint32_t request_id = 1;
static _Atomic uint64_t next_token = UINT64_C(0x0000000100000001);
#if defined(KWFEX_ASOUND_PRELOAD_MEASUREMENT)
static _Atomic uint64_t stat_calls_total;
static _Atomic uint64_t stat_thunk_ok;
static _Atomic uint64_t stat_fallback_disabled;
static _Atomic uint64_t stat_unavailable;
static _Atomic uint64_t stat_unsupported;
static _Atomic uint64_t stat_native_fallback;
#endif

#define NATIVE_FN(name) static __typeof__(&name) native_##name
NATIVE_FN(snd_pcm_open);
NATIVE_FN(snd_pcm_close);
NATIVE_FN(snd_pcm_set_params);
NATIVE_FN(snd_pcm_hw_params_any);
NATIVE_FN(snd_pcm_hw_params_set_access);
NATIVE_FN(snd_pcm_hw_params_set_format);
NATIVE_FN(snd_pcm_hw_params_set_channels);
NATIVE_FN(snd_pcm_hw_params_set_channels_near);
NATIVE_FN(snd_pcm_hw_params_set_rate);
NATIVE_FN(snd_pcm_hw_params_set_rate_near);
NATIVE_FN(snd_pcm_hw_params_set_period_size);
NATIVE_FN(snd_pcm_hw_params_set_period_size_near);
NATIVE_FN(snd_pcm_hw_params_set_buffer_size);
NATIVE_FN(snd_pcm_hw_params_set_buffer_size_near);
NATIVE_FN(snd_pcm_hw_params);
NATIVE_FN(snd_pcm_hw_params_current);
NATIVE_FN(snd_pcm_hw_params_get_access);
NATIVE_FN(snd_pcm_hw_params_get_format);
NATIVE_FN(snd_pcm_hw_params_get_channels);
NATIVE_FN(snd_pcm_hw_params_get_rate);
NATIVE_FN(snd_pcm_hw_params_get_period_size);
NATIVE_FN(snd_pcm_hw_params_get_buffer_size);
NATIVE_FN(snd_pcm_sw_params_current);
NATIVE_FN(snd_pcm_sw_params_set_start_threshold);
NATIVE_FN(snd_pcm_sw_params_set_avail_min);
NATIVE_FN(snd_pcm_sw_params_set_stop_threshold);
NATIVE_FN(snd_pcm_sw_params);
NATIVE_FN(snd_pcm_sw_params_get_start_threshold);
NATIVE_FN(snd_pcm_sw_params_get_avail_min);
NATIVE_FN(snd_pcm_sw_params_get_stop_threshold);
NATIVE_FN(snd_pcm_prepare);
NATIVE_FN(snd_pcm_recover);
NATIVE_FN(snd_pcm_writei);
NATIVE_FN(snd_pcm_writen);
NATIVE_FN(snd_pcm_drain);
NATIVE_FN(snd_pcm_drop);
NATIVE_FN(snd_pcm_avail_update);
NATIVE_FN(snd_pcm_delay);
NATIVE_FN(snd_pcm_state);
NATIVE_FN(snd_pcm_poll_descriptors_count);
NATIVE_FN(snd_pcm_poll_descriptors);
NATIVE_FN(snd_pcm_poll_descriptors_revents);
NATIVE_FN(snd_pcm_start);
#undef NATIVE_FN

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
		((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p)
{
	return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

static int64_t get_i64(const uint8_t *p)
{
	uint64_t bits = get64(p);
	if (bits <= INT64_MAX)
		return (int64_t)bits;
	return -1 - (int64_t)(~bits);
}

static void put16(uint8_t *p, uint16_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
}

static void put32(uint8_t *p, uint32_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
	p[2] = (uint8_t)(value >> 16);
	p[3] = (uint8_t)(value >> 24);
}

static void put64(uint8_t *p, uint64_t value)
{
	put32(p, (uint32_t)value);
	put32(p + 4, (uint32_t)(value >> 32));
}

#if defined(KWFEX_ASOUND_PRELOAD_MEASUREMENT)
static int stats_enabled(void)
{
	const char *value = getenv("KWFEX_ASOUND_THUNK_STATS");
	return value != NULL && strcmp(value, "1") == 0;
}

static void stats_add(_Atomic uint64_t *counter)
{
	if (stats_enabled())
		(void)atomic_fetch_add_explicit(counter, 1, memory_order_relaxed);
}

#else
#define stats_add(counter) ((void)0)
#endif

#if defined(KWFEX_ASOUND_PRELOAD_MEASUREMENT)
void kwfex_asound_thunk_get_stats_v1(struct kwfex_asound_preload_stats_v1 *stats)
{
	if (stats == NULL)
		return;
	stats->version = 1;
	stats->struct_bytes = (uint32_t)sizeof(*stats);
	stats->calls_total = atomic_load_explicit(&stat_calls_total, memory_order_relaxed);
	stats->thunk_ok = atomic_load_explicit(&stat_thunk_ok, memory_order_relaxed);
	stats->fallback_disabled = atomic_load_explicit(&stat_fallback_disabled, memory_order_relaxed);
	stats->unavailable = atomic_load_explicit(&stat_unavailable, memory_order_relaxed);
	stats->unsupported = atomic_load_explicit(&stat_unsupported, memory_order_relaxed);
	stats->native_fallback = atomic_load_explicit(&stat_native_fallback, memory_order_relaxed);
}
#endif

static void resolve_native(void)
{
	void *symbol;
	alsa_handle = dlopen("libasound.so.2", RTLD_LAZY | RTLD_NOLOAD);
#define RESOLVE(name) do { \
	symbol = dlsym(RTLD_NEXT, #name); \
	if (symbol == NULL && alsa_handle != NULL) symbol = dlsym(alsa_handle, #name); \
	memcpy(&native_##name, &symbol, sizeof(native_##name)); \
} while (0)
	RESOLVE(snd_pcm_open);
	RESOLVE(snd_pcm_close);
	RESOLVE(snd_pcm_set_params);
	RESOLVE(snd_pcm_hw_params_any);
	RESOLVE(snd_pcm_hw_params_set_access);
	RESOLVE(snd_pcm_hw_params_set_format);
	RESOLVE(snd_pcm_hw_params_set_channels);
	RESOLVE(snd_pcm_hw_params_set_channels_near);
	RESOLVE(snd_pcm_hw_params_set_rate);
	RESOLVE(snd_pcm_hw_params_set_rate_near);
	RESOLVE(snd_pcm_hw_params_set_period_size);
	RESOLVE(snd_pcm_hw_params_set_period_size_near);
	RESOLVE(snd_pcm_hw_params_set_buffer_size);
	RESOLVE(snd_pcm_hw_params_set_buffer_size_near);
	RESOLVE(snd_pcm_hw_params);
	RESOLVE(snd_pcm_hw_params_current);
	RESOLVE(snd_pcm_hw_params_get_access);
	RESOLVE(snd_pcm_hw_params_get_format);
	RESOLVE(snd_pcm_hw_params_get_channels);
	RESOLVE(snd_pcm_hw_params_get_rate);
	RESOLVE(snd_pcm_hw_params_get_period_size);
	RESOLVE(snd_pcm_hw_params_get_buffer_size);
	RESOLVE(snd_pcm_sw_params_current);
	RESOLVE(snd_pcm_sw_params_set_start_threshold);
	RESOLVE(snd_pcm_sw_params_set_avail_min);
	RESOLVE(snd_pcm_sw_params_set_stop_threshold);
	RESOLVE(snd_pcm_sw_params);
	RESOLVE(snd_pcm_sw_params_get_start_threshold);
	RESOLVE(snd_pcm_sw_params_get_avail_min);
	RESOLVE(snd_pcm_sw_params_get_stop_threshold);
	RESOLVE(snd_pcm_prepare);
	RESOLVE(snd_pcm_recover);
	RESOLVE(snd_pcm_writei);
	RESOLVE(snd_pcm_writen);
	RESOLVE(snd_pcm_drain);
	RESOLVE(snd_pcm_drop);
	RESOLVE(snd_pcm_avail_update);
	RESOLVE(snd_pcm_delay);
	RESOLVE(snd_pcm_state);
	RESOLVE(snd_pcm_poll_descriptors_count);
	RESOLVE(snd_pcm_poll_descriptors);
	RESOLVE(snd_pcm_poll_descriptors_revents);
	RESOLVE(snd_pcm_start);
#undef RESOLVE
}

static struct service_slot *find_slot_locked(const snd_pcm_t *pcm)
{
	unsigned i;
	for (i = 0; i < SHIM_SLOTS; ++i) {
		if ((slots[i].used || slots[i].retired) &&
			(const void *)&slots[i] == (const void *)pcm)
			return &slots[i];
	}
	return NULL;
}

static void atfork_prepare(void)
{
	(void)pthread_mutex_lock(&slot_lock);
}

static void atfork_parent(void)
{
	(void)pthread_mutex_unlock(&slot_lock);
}

static void atfork_child(void)
{
	unsigned i;
	for (i = 0; i < SHIM_SLOTS; ++i) {
		if (slots[i].used && slots[i].active) {
			if (slots[i].poll_fd >= 0)
				(void)close(slots[i].poll_fd);
			slots[i].poll_fd = -1;
			slots[i].active = 0;
			slots[i].forked = 1;
		}
	}
	(void)pthread_mutex_unlock(&slot_lock);
}

__attribute__((constructor)) static void register_fork_handlers(void)
{
	(void)pthread_atfork(atfork_prepare, atfork_parent, atfork_child);
}

static int service_call(uint16_t op, uint64_t token, const uint8_t *payload,
	uint32_t payload_bytes, int64_t *result)
{
	uint8_t response[SHIM_RESPONSE_BYTES] = {0};
	uint8_t *request;
	uint32_t id;
	int rc;
	if (kwfex_asound_submit_v1 == NULL)
		return -ENOSYS;
	if (payload_bytes > SHIM_MAX_BYTES ||
		(uint64_t)payload_bytes + SHIM_REQUEST_BYTES > UINT32_MAX)
		return -E2BIG;
	request = (uint8_t *)calloc(1, (size_t)SHIM_REQUEST_BYTES + payload_bytes);
	if (request == NULL)
		return -ENOMEM;
	request[0] = SHIM_MAGIC_0;
	request[1] = SHIM_MAGIC_1;
	request[2] = SHIM_MAGIC_2;
	request[3] = SHIM_MAGIC_3;
	put16(request + 4, 1);
	put16(request + 6, op);
	id = atomic_fetch_add_explicit(&request_id, 1, memory_order_relaxed);
	put32(request + 8, id);
	put64(request + 12, token);
	put32(request + 20, payload_bytes);
	if (payload_bytes != 0)
		memcpy(request + SHIM_REQUEST_BYTES, payload, payload_bytes);
	rc = kwfex_asound_submit_v1(request, SHIM_REQUEST_BYTES + payload_bytes,
		response, sizeof(response));
	free(request);
	if (rc != 0)
		return rc < 0 ? rc : -EIO;
	if (response[0] != SHIM_MAGIC_0 || response[1] != SHIM_MAGIC_1 ||
		response[2] != SHIM_MAGIC_2 || response[3] != SHIM_MAGIC_3 ||
		get16(response + 4) != 1 || get16(response + 6) != op ||
		get32(response + 12) != id ||
		get64(response + 16) != token)
		return -EPROTO;
	if (get32(response + 8) != 0)
		return -EIO;
	if (result != NULL)
		*result = get_i64(response + 24);
	return 0;
}

static int native_missing(void)
{
	(void)pthread_once(&native_once, resolve_native);
	return -ENOSYS;
}

static snd_pcm_format_t configured_format_hint(void)
{
	const char *format = getenv("KWFEX_ASOUND_THUNK_FORMAT_HINT");
	if (format != NULL && strcmp(format, "S16_LE") == 0)
		return SND_PCM_FORMAT_S16_LE;
	if (format != NULL && strcmp(format, "FLOAT_LE") == 0)
		return SND_PCM_FORMAT_FLOAT_LE;
	return SND_PCM_FORMAT_UNKNOWN;
}

static snd_pcm_access_t configured_access_hint(void)
{
	const char *access = getenv("KWFEX_ASOUND_THUNK_ACCESS_HINT");
	if (access != NULL && strcmp(access, "RW_INTERLEAVED") == 0)
		return SND_PCM_ACCESS_RW_INTERLEAVED;
	if (access != NULL && strcmp(access, "RW_NONINTERLEAVED") == 0)
		return SND_PCM_ACCESS_RW_NONINTERLEAVED;
	return SND_PCM_ACCESS_MMAP_COMPLEX;
}

static int service_enabled(const char *name, snd_pcm_stream_t stream, int mode,
	snd_pcm_format_t format_hint, snd_pcm_access_t access_hint)
{
	const char *enabled = getenv("KWFEX_ASOUND_THUNK_ENABLE");
	(void)pthread_once(&native_once, resolve_native);
	return enabled != NULL && strcmp(enabled, "1") == 0 &&
		kwfex_asound_submit_v1 != NULL && stream == SND_PCM_STREAM_PLAYBACK &&
		(mode & SND_PCM_ASYNC) == 0 && name != NULL &&
		(access_hint == SND_PCM_ACCESS_RW_INTERLEAVED ||
		 access_hint == SND_PCM_ACCESS_RW_NONINTERLEAVED) &&
		(format_hint == SND_PCM_FORMAT_S16_LE || format_hint == SND_PCM_FORMAT_FLOAT_LE);
}

static int send_simple(struct service_slot *slot, uint16_t op, const uint8_t *payload,
	uint32_t payload_bytes, int64_t *result)
{
	int rc = service_call(op, slot->token, payload, payload_bytes, result);
	if (rc != 0)
		return rc;
	if (result != NULL && *result < 0)
		return (int)*result;
	return 0;
}

int snd_pcm_open(snd_pcm_t **pcmp, const char *name, snd_pcm_stream_t stream, int mode)
{
	struct service_slot *slot = NULL;
	uint8_t payload[8] = {0};
	int64_t result = 0;
	unsigned i;
	int rc;
	const char *enabled_value;
	int enabled;
	int hook_available;
	int eligible;
	snd_pcm_format_t format_hint;
	snd_pcm_access_t access_hint;
	(void)pthread_once(&native_once, resolve_native);
	if (pcmp == NULL)
		return -EINVAL;
	enabled_value = getenv("KWFEX_ASOUND_THUNK_ENABLE");
	enabled = enabled_value != NULL && strcmp(enabled_value, "1") == 0;
	hook_available = kwfex_asound_submit_v1 != NULL;
	format_hint = configured_format_hint();
	access_hint = configured_access_hint();
	eligible = service_enabled(name, stream, mode, format_hint, access_hint);
	#if defined(KWFEX_ASOUND_PRELOAD_MEASUREMENT)
	if (stats_enabled())
		(void)atomic_fetch_add_explicit(&stat_calls_total, 1, memory_order_relaxed);
	#endif
	if (!enabled) {
		stats_add(&stat_fallback_disabled);
	} else if (!hook_available) {
		stats_add(&stat_unavailable);
	} else if (!eligible) {
		stats_add(&stat_unsupported);
	}
	if (eligible) {
		(void)name;
		put32(payload, (uint32_t)stream);
		put32(payload + 4, (uint32_t)mode);
		(void)pthread_mutex_lock(&slot_lock);
		for (i = 0; i < SHIM_SLOTS; ++i) {
			if (!slots[i].used) {
				slot = &slots[i];
				slot->used = 1;
				slot->active = 0;
				slot->forked = 0;
				slot->retired = 0;
				slot->token = atomic_fetch_add_explicit(&next_token, 1,
					memory_order_relaxed);
				slot->stream = stream;
				slot->format = SND_PCM_FORMAT_UNKNOWN;
				slot->format_hint = format_hint;
				slot->access_hint = access_hint;
				slot->channels = 0;
				slot->state = SND_PCM_STATE_OPEN;
				slot->poll_fd = -1;
				break;
			}
		}
		if (slot != NULL) {
			rc = service_call(SHIM_OPEN, slot->token, payload, sizeof(payload), &result);
			if (rc == 0 && result == 0) {
				slot->poll_fd = eventfd(1, EFD_CLOEXEC | EFD_NONBLOCK);
				if (slot->poll_fd >= 0) {
					slot->active = 1;
					stats_add(&stat_thunk_ok);
					*pcmp = (snd_pcm_t *)(void *)slot;
					(void)pthread_mutex_unlock(&slot_lock);
					return 0;
				}
				(void)service_call(SHIM_CLOSE, slot->token, NULL, 0, &result);
			}
			stats_add(&stat_unavailable);
			memset(slot, 0, sizeof(*slot));
			slot->poll_fd = -1;
		} else {
			stats_add(&stat_unsupported);
		}
		(void)pthread_mutex_unlock(&slot_lock);
	}
	stats_add(&stat_native_fallback);
	if (native_snd_pcm_open == NULL)
		return native_missing();
	return native_snd_pcm_open(pcmp, name, stream, mode);
}

int snd_pcm_close(snd_pcm_t *pcm)
{
	struct service_slot *slot;
	int64_t result = 0;
	int rc;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock);
	slot = find_slot_locked(pcm);
	if (slot != NULL) {
		if (!slot->active || slot->forked) {
			(void)pthread_mutex_unlock(&slot_lock);
			return -EBADF;
		}
		rc = service_call(SHIM_CLOSE, slot->token, NULL, 0, &result);
		if (rc != 0 || result < 0) {
			(void)pthread_mutex_unlock(&slot_lock);
			return rc != 0 ? rc : (int)result;
		}
		if (slot->poll_fd >= 0)
			(void)close(slot->poll_fd);
		slot->used = 0;
		slot->active = 0;
		slot->forked = 0;
		slot->retired = 1;
		slot->poll_fd = -1;
		(void)pthread_mutex_unlock(&slot_lock);
		return (int)result;
	}
	(void)pthread_mutex_unlock(&slot_lock);
	return native_snd_pcm_close != NULL ? native_snd_pcm_close(pcm) : native_missing();
}

int snd_pcm_set_params(snd_pcm_t *pcm, snd_pcm_format_t format, snd_pcm_access_t access,
	unsigned int channels, unsigned int rate, int soft_resample, unsigned int latency)
{
	struct service_slot *slot;
	uint8_t payload[20] = {0};
	int64_t result = 0;
	int rc;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock);
	slot = find_slot_locked(pcm);
	if (slot == NULL) {
		(void)pthread_mutex_unlock(&slot_lock);
		return native_snd_pcm_set_params != NULL ?
			native_snd_pcm_set_params(pcm, format, access, channels, rate, soft_resample, latency) : native_missing();
	}
	if (!slot->active || access != slot->access_hint ||
		(format != SND_PCM_FORMAT_S16_LE && format != SND_PCM_FORMAT_FLOAT_LE) ||
		format != slot->format_hint ||
		channels == 0 || channels > 32 || rate < 8000 || rate > 192000) {
		(void)pthread_mutex_unlock(&slot_lock);
		return -ENOTSUP;
	}
	put32(payload, (uint32_t)format);
	put32(payload + 4, (uint32_t)access);
	put32(payload + 8, channels);
	put32(payload + 12, rate);
	put32(payload + 16, (uint32_t)latency);
	(void)soft_resample;
	rc = send_simple(slot, SHIM_SET_PARAMS, payload, sizeof(payload), &result);
	if (rc == 0) {
		slot->format = format;
		slot->channels = channels;
		slot->state = SND_PCM_STATE_SETUP;
	}
	(void)pthread_mutex_unlock(&slot_lock);
	return rc;
}

#define NATIVE_OR_UNSUPPORTED(name, args, callargs) \
int name args { \
	struct service_slot *slot; \
	(void)pthread_once(&native_once, resolve_native); \
	(void)pthread_mutex_lock(&slot_lock); \
	slot = find_slot_locked(pcm); \
	(void)pthread_mutex_unlock(&slot_lock); \
	if (slot != NULL) return -ENOTSUP; \
	return native_##name != NULL ? native_##name callargs : native_missing(); \
}

NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_any,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params), (pcm, params))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_access,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, snd_pcm_access_t access), (pcm, params, access))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_format,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, snd_pcm_format_t format), (pcm, params, format))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_channels,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, unsigned int channels), (pcm, params, channels))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_channels_near,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, unsigned int *channels), (pcm, params, channels))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_rate,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, unsigned int rate, int dir), (pcm, params, rate, dir))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_rate_near,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, unsigned int *rate, int *dir), (pcm, params, rate, dir))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_period_size,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, snd_pcm_uframes_t frames, int dir), (pcm, params, frames, dir))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_period_size_near,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, snd_pcm_uframes_t *frames, int *dir), (pcm, params, frames, dir))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_buffer_size,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, snd_pcm_uframes_t frames), (pcm, params, frames))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_set_buffer_size_near,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params, snd_pcm_uframes_t *frames), (pcm, params, frames))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params), (pcm, params))
NATIVE_OR_UNSUPPORTED(snd_pcm_hw_params_current,
	(snd_pcm_t *pcm, snd_pcm_hw_params_t *params), (pcm, params))
NATIVE_OR_UNSUPPORTED(snd_pcm_sw_params_current,
	(snd_pcm_t *pcm, snd_pcm_sw_params_t *params), (pcm, params))
NATIVE_OR_UNSUPPORTED(snd_pcm_sw_params_set_start_threshold,
	(snd_pcm_t *pcm, snd_pcm_sw_params_t *params, snd_pcm_uframes_t frames), (pcm, params, frames))
NATIVE_OR_UNSUPPORTED(snd_pcm_sw_params_set_avail_min,
	(snd_pcm_t *pcm, snd_pcm_sw_params_t *params, snd_pcm_uframes_t frames), (pcm, params, frames))
NATIVE_OR_UNSUPPORTED(snd_pcm_sw_params_set_stop_threshold,
	(snd_pcm_t *pcm, snd_pcm_sw_params_t *params, snd_pcm_uframes_t frames), (pcm, params, frames))
NATIVE_OR_UNSUPPORTED(snd_pcm_sw_params,
	(snd_pcm_t *pcm, snd_pcm_sw_params_t *params), (pcm, params))
#undef NATIVE_OR_UNSUPPORTED

#define NATIVE_PARAMS_ONLY(name, args, callargs) \
int name args { \
	(void)pthread_once(&native_once, resolve_native); \
	return native_##name != NULL ? native_##name callargs : native_missing(); \
}
NATIVE_PARAMS_ONLY(snd_pcm_hw_params_get_access,
	(const snd_pcm_hw_params_t *params, snd_pcm_access_t *access), (params, access))
NATIVE_PARAMS_ONLY(snd_pcm_hw_params_get_format,
	(const snd_pcm_hw_params_t *params, snd_pcm_format_t *format), (params, format))
NATIVE_PARAMS_ONLY(snd_pcm_hw_params_get_channels,
	(const snd_pcm_hw_params_t *params, unsigned int *channels), (params, channels))
NATIVE_PARAMS_ONLY(snd_pcm_hw_params_get_rate,
	(const snd_pcm_hw_params_t *params, unsigned int *rate, int *dir), (params, rate, dir))
NATIVE_PARAMS_ONLY(snd_pcm_hw_params_get_period_size,
	(const snd_pcm_hw_params_t *params, snd_pcm_uframes_t *frames, int *dir), (params, frames, dir))
NATIVE_PARAMS_ONLY(snd_pcm_hw_params_get_buffer_size,
	(const snd_pcm_hw_params_t *params, snd_pcm_uframes_t *frames), (params, frames))
NATIVE_PARAMS_ONLY(snd_pcm_sw_params_get_start_threshold,
	(const snd_pcm_sw_params_t *params, snd_pcm_uframes_t *frames), (params, frames))
NATIVE_PARAMS_ONLY(snd_pcm_sw_params_get_avail_min,
	(const snd_pcm_sw_params_t *params, snd_pcm_uframes_t *frames), (params, frames))
NATIVE_PARAMS_ONLY(snd_pcm_sw_params_get_stop_threshold,
	(const snd_pcm_sw_params_t *params, snd_pcm_uframes_t *frames), (params, frames))
#undef NATIVE_PARAMS_ONLY

static int enter_service(snd_pcm_t *pcm, struct service_slot **slot)
{
	*slot = find_slot_locked(pcm);
	if (*slot == NULL)
		return 0;
	return ((*slot)->active && !(*slot)->forked) ? 1 : -EBADF;
}

int snd_pcm_prepare(snd_pcm_t *pcm)
{
	struct service_slot *slot;
	int64_t result = 0;
	int found, rc;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock);
	found = enter_service(pcm, &slot);
	if (found == 0) {
		(void)pthread_mutex_unlock(&slot_lock);
		return native_snd_pcm_prepare != NULL ? native_snd_pcm_prepare(pcm) : native_missing();
	}
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; }
	rc = send_simple(slot, SHIM_PREPARE, NULL, 0, &result);
	if (rc == 0) slot->state = SND_PCM_STATE_PREPARED;
	(void)pthread_mutex_unlock(&slot_lock);
	return rc;
}

int snd_pcm_recover(snd_pcm_t *pcm, int err, int silent)
{
	struct service_slot *slot;
	uint8_t payload[8] = {0};
	int64_t result = 0;
	int found, rc;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock);
	found = enter_service(pcm, &slot);
	if (found == 0) {
		(void)pthread_mutex_unlock(&slot_lock);
		return native_snd_pcm_recover != NULL ? native_snd_pcm_recover(pcm, err, silent) : native_missing();
	}
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; }
	put32(payload, (uint32_t)err);
	put32(payload + 4, (uint32_t)silent);
	rc = send_simple(slot, SHIM_RECOVER, payload, sizeof(payload), &result);
	if (rc == 0) slot->state = SND_PCM_STATE_PREPARED;
	(void)pthread_mutex_unlock(&slot_lock);
	return rc;
}

static uint32_t sample_bytes(snd_pcm_format_t format)
{
	if (format == SND_PCM_FORMAT_S16_LE) return 2;
	if (format == SND_PCM_FORMAT_FLOAT_LE) return 4;
	return 0;
}

static snd_pcm_sframes_t write_service(struct service_slot *slot, uint16_t op,
	const void *const *buffers, snd_pcm_uframes_t frames)
{
	uint32_t bytes_per_sample = sample_bytes(slot->format);
	uint64_t frame_bytes = (uint64_t)bytes_per_sample * slot->channels;
	uint64_t bytes;
	uint8_t *payload;
	int64_t result = 0;
	int rc;
	unsigned channel;
	if (bytes_per_sample == 0 || slot->channels == 0 || frame_bytes == 0 ||
		(uint64_t)frames > UINT64_MAX / frame_bytes)
		return -E2BIG;
	bytes = (uint64_t)frames * frame_bytes;
	if (bytes > SHIM_MAX_BYTES ||
		bytes > UINT32_MAX || frames > UINT32_MAX)
		return -E2BIG;
	if (frames == 0)
		return 0;
	if ((op == SHIM_WRITEI && slot->access_hint != SND_PCM_ACCESS_RW_INTERLEAVED) ||
		(op == SHIM_WRITEN && slot->access_hint != SND_PCM_ACCESS_RW_NONINTERLEAVED))
		return -EINVAL;
	if (buffers == NULL)
		return -EFAULT;
	payload = (uint8_t *)malloc(8u + (size_t)bytes);
	if (payload == NULL)
		return -ENOMEM;
	put32(payload, (uint32_t)frames);
	put16(payload + 4, (uint16_t)slot->channels);
	put16(payload + 6, (uint16_t)slot->format);
	if (op == SHIM_WRITEI) {
		if (buffers[0] == NULL) { free(payload); return -EFAULT; }
		memcpy(payload + 8, buffers[0], (size_t)bytes);
	} else {
		uint64_t plane_bytes = (uint64_t)frames * bytes_per_sample;
		for (channel = 0; channel < slot->channels; ++channel) {
			if (buffers[channel] == NULL) { free(payload); return -EFAULT; }
			memcpy(payload + 8 + channel * plane_bytes, buffers[channel], (size_t)plane_bytes);
		}
	}
	rc = service_call(op, slot->token, payload, 8u + (uint32_t)bytes, &result);
	free(payload);
	if (rc != 0) return rc;
	if (result > (int64_t)frames) return -EPROTO;
	if (result == -EPIPE) slot->state = SND_PCM_STATE_XRUN;
	else if (result == -ESTRPIPE) slot->state = SND_PCM_STATE_SUSPENDED;
	else if (result >= 0) slot->state = SND_PCM_STATE_RUNNING;
	return (snd_pcm_sframes_t)result;
}

snd_pcm_sframes_t snd_pcm_writei(snd_pcm_t *pcm, const void *buffer, snd_pcm_uframes_t size)
{
	struct service_slot *slot;
	const void *buffers[1] = {buffer};
	snd_pcm_sframes_t result;
	int found;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock);
	found = enter_service(pcm, &slot);
	if (found == 0) {
		(void)pthread_mutex_unlock(&slot_lock);
		return native_snd_pcm_writei != NULL ? native_snd_pcm_writei(pcm, buffer, size) : native_missing();
	}
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; }
	result = write_service(slot, SHIM_WRITEI, buffers, size);
	(void)pthread_mutex_unlock(&slot_lock);
	return result;
}

snd_pcm_sframes_t snd_pcm_writen(snd_pcm_t *pcm, void **buffers, snd_pcm_uframes_t size)
{
	struct service_slot *slot;
	snd_pcm_sframes_t result;
	int found;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock);
	found = enter_service(pcm, &slot);
	if (found == 0) {
		(void)pthread_mutex_unlock(&slot_lock);
		return native_snd_pcm_writen != NULL ? native_snd_pcm_writen(pcm, buffers, size) : native_missing();
	}
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; }
	result = write_service(slot, SHIM_WRITEN, (const void *const *)buffers, size);
	(void)pthread_mutex_unlock(&slot_lock);
	return result;
}

#define SIMPLE_PCM_INT(name, op, state_value) \
int name(snd_pcm_t *pcm) { \
	struct service_slot *slot; int found, rc; int64_t result = 0; \
	(void)pthread_once(&native_once, resolve_native); \
	(void)pthread_mutex_lock(&slot_lock); found = enter_service(pcm, &slot); \
	if (found == 0) { (void)pthread_mutex_unlock(&slot_lock); return native_##name != NULL ? native_##name(pcm) : native_missing(); } \
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; } \
	rc = send_simple(slot, op, NULL, 0, &result); if (rc == 0) slot->state = state_value; \
	(void)pthread_mutex_unlock(&slot_lock); return rc; \
}
SIMPLE_PCM_INT(snd_pcm_drain, SHIM_DRAIN, SND_PCM_STATE_SETUP)
SIMPLE_PCM_INT(snd_pcm_drop, SHIM_DROP, SND_PCM_STATE_SETUP)
SIMPLE_PCM_INT(snd_pcm_start, SHIM_START, SND_PCM_STATE_RUNNING)
#undef SIMPLE_PCM_INT

snd_pcm_sframes_t snd_pcm_avail_update(snd_pcm_t *pcm)
{
	struct service_slot *slot; int found, rc; int64_t result = 0;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock); found = enter_service(pcm, &slot);
	if (found == 0) { (void)pthread_mutex_unlock(&slot_lock); return native_snd_pcm_avail_update != NULL ? native_snd_pcm_avail_update(pcm) : native_missing(); }
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; }
	rc = service_call(SHIM_AVAIL, slot->token, NULL, 0, &result);
	(void)pthread_mutex_unlock(&slot_lock); return rc != 0 ? rc : (snd_pcm_sframes_t)result;
}

int snd_pcm_delay(snd_pcm_t *pcm, snd_pcm_sframes_t *delayp)
{
	struct service_slot *slot; int found, rc; int64_t result = 0;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock); found = enter_service(pcm, &slot);
	if (found == 0) { (void)pthread_mutex_unlock(&slot_lock); return native_snd_pcm_delay != NULL ? native_snd_pcm_delay(pcm, delayp) : native_missing(); }
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; }
	if (delayp == NULL) { (void)pthread_mutex_unlock(&slot_lock); return -EINVAL; }
	rc = service_call(SHIM_DELAY, slot->token, NULL, 0, &result);
	if (rc == 0) { if (result < 0) rc = (int)result; else *delayp = (snd_pcm_sframes_t)result; }
	(void)pthread_mutex_unlock(&slot_lock); return rc;
}

snd_pcm_state_t snd_pcm_state(snd_pcm_t *pcm)
{
	struct service_slot *slot; int found, rc; int64_t result = 0;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock); found = enter_service(pcm, &slot);
	if (found == 0) { (void)pthread_mutex_unlock(&slot_lock); return native_snd_pcm_state != NULL ? native_snd_pcm_state(pcm) : SND_PCM_STATE_DISCONNECTED; }
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return SND_PCM_STATE_DISCONNECTED; }
	rc = service_call(SHIM_STATE, slot->token, NULL, 0, &result);
	(void)pthread_mutex_unlock(&slot_lock);
	return rc == 0 && result >= SND_PCM_STATE_OPEN && result <= SND_PCM_STATE_DISCONNECTED ?
		(snd_pcm_state_t)result : SND_PCM_STATE_DISCONNECTED;
}

int snd_pcm_poll_descriptors_count(snd_pcm_t *pcm)
{
	struct service_slot *slot; int found, rc; int64_t result = 0;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock); found = enter_service(pcm, &slot);
	if (found == 0) { (void)pthread_mutex_unlock(&slot_lock); return native_snd_pcm_poll_descriptors_count != NULL ? native_snd_pcm_poll_descriptors_count(pcm) : native_missing(); }
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; }
	rc = service_call(SHIM_POLL_COUNT, slot->token, NULL, 0, &result);
	(void)pthread_mutex_unlock(&slot_lock); return rc != 0 ? rc : (int)result;
}

int snd_pcm_poll_descriptors(snd_pcm_t *pcm, struct pollfd *pfds, unsigned int space)
{
	struct service_slot *slot; int found, rc; int64_t result = 0;
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock); found = enter_service(pcm, &slot);
	if (found == 0) { (void)pthread_mutex_unlock(&slot_lock); return native_snd_pcm_poll_descriptors != NULL ? native_snd_pcm_poll_descriptors(pcm, pfds, space) : native_missing(); }
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; }
	if (pfds == NULL || space < 1 || slot->poll_fd < 0) { (void)pthread_mutex_unlock(&slot_lock); return -EINVAL; }
	rc = service_call(SHIM_POLL_DESCRIPTORS, slot->token, NULL, 0, &result);
	if (rc == 0) { pfds[0].fd = slot->poll_fd; pfds[0].events = POLLIN; pfds[0].revents = 0; }
	(void)pthread_mutex_unlock(&slot_lock); return rc != 0 ? rc : 1;
}

int snd_pcm_poll_descriptors_revents(snd_pcm_t *pcm, struct pollfd *pfds,
	unsigned int count, unsigned short *revents)
{
	struct service_slot *slot; int found, rc; int64_t result = 0; uint8_t payload[8] = {0};
	(void)pthread_once(&native_once, resolve_native);
	(void)pthread_mutex_lock(&slot_lock); found = enter_service(pcm, &slot);
	if (found == 0) { (void)pthread_mutex_unlock(&slot_lock); return native_snd_pcm_poll_descriptors_revents != NULL ? native_snd_pcm_poll_descriptors_revents(pcm, pfds, count, revents) : native_missing(); }
	if (found < 0) { (void)pthread_mutex_unlock(&slot_lock); return found; }
	if (pfds == NULL || count != 1 || revents == NULL || pfds[0].fd != slot->poll_fd) { (void)pthread_mutex_unlock(&slot_lock); return -EINVAL; }
	put16(payload, (uint16_t)pfds[0].events); put16(payload + 2, (uint16_t)pfds[0].revents);
	rc = service_call(SHIM_POLL_REVENTS, slot->token, payload, sizeof(payload), &result);
	if (rc == 0) {
		if (result < 0) rc = (int)result;
		else if (result > USHRT_MAX) rc = -EPROTO;
		else *revents = (unsigned short)result;
	}
	(void)pthread_mutex_unlock(&slot_lock); return rc;
}
