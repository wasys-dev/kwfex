/* SPDX-License-Identifier: MIT */
/* Direct KDF1 provider for Wine's dib_driver entry points. Include once in
 * the translation unit owning the vtable hooks. The provider stays loaded
 * while the resolved function is in use. */
#ifndef KWFEX_KDF1_PROVIDER_H
#define KWFEX_KDF1_PROVIDER_H

#include "kwfex_dibdrv_driver_contract_v1.h"
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int32_t (*kwfex_kdf1_fn)(const kwfex_dibdrv_drv_req_v1 *, uint32_t);
static pthread_once_t kwfex_kdf1_once = PTHREAD_ONCE_INIT;
static kwfex_kdf1_fn kwfex_kdf1_dispatch;
static __thread int kwfex_kdf1_initializing, kwfex_kdf1_busy;
static int kwfex_kdf1_enabled;
static int kwfex_kdf1_has_selective;
static unsigned long long kwfex_kdf1_copies, kwfex_kdf1_self, kwfex_kdf1_blends;
static unsigned long long kwfex_kdf1_pairs, kwfex_kdf1_errors;
#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
static unsigned long long kwfex_kdf1_source_offset;
static unsigned long long kwfex_kdf1_blend_offset;
static int kwfex_kdf1_has_source_offset, kwfex_kdf1_has_blend_offset;
#endif
#ifdef KWFEX_KDF_FLAG_SOURCE_GEOMETRY
static unsigned long long kwfex_kdf1_geometry;
static int kwfex_kdf1_has_geometry;
#endif

static void kwfex_kdf1_init(void)
{
    const char *en = getenv("KWFEX_WINE_DIB_VTABLE_THUNK");
    const char *path = getenv("KWFEX_WINE_DIB_BLEND_PROVIDER");
    void *handle;
    if (!en || strcmp(en, "1") || !path || !*path) goto disabled;
    handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) goto disabled;
    kwfex_kdf1_dispatch = (kwfex_kdf1_fn)dlsym(handle, "kwfex_wine_direct_kdf1_v1");
    if (!kwfex_kdf1_dispatch) { dlclose(handle); goto disabled; }
    /* The Wine TU is shared by all provider builds. */
    kwfex_kdf1_has_selective = dlsym(handle, "kwfex_wine_direct_selective_v1") != NULL;
#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
    /* The Wine TU is shared by direct and replay providers. Only the direct
     * provider exports this capability. Older providers keep the old route. */
    kwfex_kdf1_has_source_offset = dlsym(handle, "kwfex_wine_direct_source_offset_v1") != NULL;
    kwfex_kdf1_has_blend_offset = dlsym(handle, "kwfex_wine_direct_blend_offset_v1") != NULL;
#endif
#ifdef KWFEX_KDF_FLAG_SOURCE_GEOMETRY
    kwfex_kdf1_has_geometry = dlsym(handle, "kwfex_wine_direct_geometry_v1") != NULL;
#endif
    __atomic_store_n(&kwfex_kdf1_enabled, 1, __ATOMIC_RELEASE);
    return;
disabled:
    __atomic_store_n(&kwfex_kdf1_enabled, -1, __ATOMIC_RELEASE);
}

static int kwfex_kdf1_ready(void)
{
    int state = __atomic_load_n(&kwfex_kdf1_enabled, __ATOMIC_ACQUIRE);
    if (state) return state == 1;
    /* Do not deadlock if loading the provider enters a Wine drawing hook. */
    if (kwfex_kdf1_initializing) return 0;
    kwfex_kdf1_initializing = 1;
    pthread_once(&kwfex_kdf1_once, kwfex_kdf1_init);
    kwfex_kdf1_initializing = 0;
    return __atomic_load_n(&kwfex_kdf1_enabled, __ATOMIC_ACQUIRE) == 1;
}

static int kwfex_kdf1_selective_ready(void)
{
    return kwfex_kdf1_ready() && kwfex_kdf1_has_selective;
}

#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
static int kwfex_kdf1_source_offset_ready(void)
{
    return kwfex_kdf1_ready() && kwfex_kdf1_has_source_offset;
}

static int kwfex_kdf1_blend_offset_ready(void)
{
    return kwfex_kdf1_ready() && kwfex_kdf1_has_blend_offset;
}
#endif

#ifdef KWFEX_KDF_FLAG_SOURCE_GEOMETRY
static int kwfex_kdf1_geometry_ready(void)
{
    return kwfex_kdf1_ready() && kwfex_kdf1_has_geometry;
}
#endif

/* Once ready, every nonzero result is a failure. The caller must not replay
 * the operation through a stock path, including on a reentrant submission. */
static int32_t kwfex_kdf1_submit(const kwfex_dibdrv_drv_req_v1 *records, uint32_t count)
{
    int32_t status;
    if (!kwfex_kdf1_ready()) return -1;
    if (records && count) {
#ifdef KWFEX_KDF_FLAG_SOURCE_GEOMETRY
        if (records[0].flags == KWFEX_KDF_FLAG_SOURCE_GEOMETRY)
            __atomic_add_fetch(&kwfex_kdf1_geometry, 1, __ATOMIC_RELAXED);
#endif
        if (records[0].op == KWFEX_KDF_OP_BITBLT) {
            if (records[0].flags == KWFEX_KDF_FLAG_SELF_COPY)
                __atomic_add_fetch(&kwfex_kdf1_self, 1, __ATOMIC_RELAXED);
            else
            {
                __atomic_add_fetch(&kwfex_kdf1_copies, 1, __ATOMIC_RELAXED);
#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
                if (records[0].flags == KWFEX_KDF_FLAG_SOURCE_OFFSET)
                    __atomic_add_fetch(&kwfex_kdf1_source_offset, 1, __ATOMIC_RELAXED);
#endif
            }
        } else if (records[0].op == KWFEX_KDF_OP_ALPHABLEND) {
            __atomic_add_fetch(&kwfex_kdf1_blends, 1, __ATOMIC_RELAXED);
            if (count == 2) __atomic_add_fetch(&kwfex_kdf1_pairs, 1, __ATOMIC_RELAXED);
#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
            if (records[0].flags == KWFEX_KDF_FLAG_SOURCE_OFFSET)
                __atomic_add_fetch(&kwfex_kdf1_blend_offset, 1, __ATOMIC_RELAXED);
#endif
        }
    }
    if (!records || !count || count > 256 ||
        __atomic_exchange_n(&kwfex_kdf1_busy, 1, __ATOMIC_ACQUIRE)) {
        __atomic_add_fetch(&kwfex_kdf1_errors, 1, __ATOMIC_RELAXED);
        return -1;
    }
    status = kwfex_kdf1_dispatch(records, count);
    __atomic_store_n(&kwfex_kdf1_busy, 0, __ATOMIC_RELEASE);
    if (status) __atomic_add_fetch(&kwfex_kdf1_errors, 1, __ATOMIC_RELAXED);
    return status;
}

static void __attribute__((destructor)) kwfex_kdf1_dump(void)
{
    if (__atomic_load_n(&kwfex_kdf1_enabled, __ATOMIC_ACQUIRE) == 1)
    {
        fprintf(stderr, "Z2_DRIVER_DIRECT_COUNTERS copy=%llu self=%llu blend=%llu pair=%llu errors=%llu\n",
                __atomic_load_n(&kwfex_kdf1_copies, __ATOMIC_RELAXED),
                __atomic_load_n(&kwfex_kdf1_self, __ATOMIC_RELAXED),
                __atomic_load_n(&kwfex_kdf1_blends, __ATOMIC_RELAXED),
                __atomic_load_n(&kwfex_kdf1_pairs, __ATOMIC_RELAXED),
                __atomic_load_n(&kwfex_kdf1_errors, __ATOMIC_RELAXED));
#ifdef KWFEX_KDF_FLAG_SOURCE_OFFSET
        unsigned long long offsets = __atomic_load_n(&kwfex_kdf1_source_offset, __ATOMIC_RELAXED);
        if (offsets) fprintf(stderr, "KDF1_SOURCE_OFFSET_COUNT=%llu\n", offsets);
        offsets = __atomic_load_n(&kwfex_kdf1_blend_offset, __ATOMIC_RELAXED);
        if (offsets) fprintf(stderr, "KDF1_BLEND_OFFSET_COUNT=%llu\n", offsets);
#endif
#ifdef KWFEX_KDF_FLAG_SOURCE_GEOMETRY
        unsigned long long geometry = __atomic_load_n(&kwfex_kdf1_geometry, __ATOMIC_RELAXED);
        if (geometry) fprintf(stderr, "KDF1_GEOMETRY_COUNT=%llu\n", geometry);
#endif
    }
}

#endif /* KWFEX_KDF1_PROVIDER_H */
