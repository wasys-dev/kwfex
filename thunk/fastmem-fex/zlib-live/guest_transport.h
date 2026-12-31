/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_ZLIB_LIVE_GUEST_TRANSPORT_H
#define KWFEX_ZLIB_LIVE_GUEST_TRANSPORT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void kwfex_zlib_live_enable_transport(void);
void kwfex_zlib_live_disable_transport(void);
uint64_t kwfex_zlib_live_transport_calls(void);
uint64_t kwfex_zlib_live_transport_faults(void);
uint64_t kwfex_zlib_live_transport_fallbacks(void);

#ifdef __cplusplus
}
#endif

#endif
