/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_WAFEX_CPU_BACKEND_H
#define KWFEX_WAFEX_CPU_BACKEND_H

#include <kw_x86_emu.h>

/* Negotiated separately from the broad x86 instruction feature query. */
#define KWFEX_X86_FEAT_GP_EVENT (UINT64_C(1) << 0)
#define KWFEX_X86_EV_GENERAL_PROTECTION 7u

#ifdef KWFEX_BACKEND_TEST
/* runs, installs, frees, live_slots, retired_instructions, gp_events */
uintptr_t kwfex_backend_test_stats(void);
uintptr_t kwfex_backend_test_slot_stats(void);
#endif

#endif /* KWFEX_WAFEX_CPU_BACKEND_H */
