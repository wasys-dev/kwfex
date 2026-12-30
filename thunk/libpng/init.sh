#!/bin/sh
# SPDX-License-Identifier: MIT
export PATH=/bin
export LD_LIBRARY_PATH=/lib/x86_64-linux-gnu
/bin/libpng_guest_bench stock || echo "LIBPNG_RC mode=stock rc=$?"
LD_PRELOAD=/lib/libkwfex_libpng_thunk_glibc.so KWFEX_LIBPNG_THUNK_ENABLE=0 /bin/libpng_guest_bench disabled || echo "LIBPNG_RC mode=disabled rc=$?"
LD_PRELOAD=/lib/libkwfex_libpng_thunk_glibc.so KWFEX_LIBPNG_THUNK_ENABLE=1 /bin/libpng_guest_bench enabled_unavail || echo "LIBPNG_RC mode=enabled_unavail rc=$?"
/bin/libpng_guest_bench --poweroff
