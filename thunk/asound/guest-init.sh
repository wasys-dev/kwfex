#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
export PATH=/bin:/usr/bin
export LD_LIBRARY_PATH=/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu
mkdir -p /tmp
/usr/bin/mount -t proc proc /proc 2>/dev/null || true
/usr/bin/mount -t sysfs sysfs /sys 2>/dev/null || true
/usr/bin/mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

echo "ASOUND_GUEST_CARDS_BEGIN"
if [ -r /proc/asound/cards ]; then cat /proc/asound/cards; else echo "no /proc/asound/cards"; fi
if [ -d /dev/snd ]; then ls -l /dev/snd; else echo "no /dev/snd"; fi
echo "ASOUND_GUEST_CARDS_END"

for mode in stock disabled enabled_unavailable; do
	for format in s16 float; do
		for period in 128 256 512 1024; do
			for frames in 4800 9600; do
				case "$mode" in
					stock)
						/usr/bin/asound_guest_bench "$mode" "$format" "$period" "$frames"
						;;
					disabled)
						LD_PRELOAD=/lib/libkwfex_asound_thunk_glibc_meas.so \
						KWFEX_ASOUND_THUNK_ENABLE=0 KWFEX_ASOUND_THUNK_STATS=1 \
							/usr/bin/asound_guest_bench "$mode" "$format" "$period" "$frames"
						;;
					enabled_unavailable)
						LD_PRELOAD=/lib/libkwfex_asound_thunk_glibc_meas.so \
						KWFEX_ASOUND_THUNK_ENABLE=1 KWFEX_ASOUND_THUNK_STATS=1 \
							/usr/bin/asound_guest_bench "$mode" "$format" "$period" "$frames"
						;;
				esac
				expected_line=$(/usr/bin/sha256sum /tmp/asound.expected)
				capture_line=$(/usr/bin/sha256sum /tmp/asound.capture)
				expected_sha=${expected_line%% *}
				capture_sha=${capture_line%% *}
				[ "$expected_sha" = "$capture_sha" ]
				echo "ASOUND_GUEST_SHA mode=$mode format=$format period=$period frames=$frames expected=$expected_sha capture=$capture_sha parity=1"
			done
		done
	done
done

echo "ASOUND_GUEST_KWSND_PROBE_BEGIN"
for mode in stock disabled enabled_unavailable; do
	case "$mode" in
		stock)
			/usr/bin/asound_guest_bench --probe-kwsnd "$mode"
			;;
		disabled)
			LD_PRELOAD=/lib/libkwfex_asound_thunk_glibc_meas.so \
			KWFEX_ASOUND_THUNK_ENABLE=0 KWFEX_ASOUND_THUNK_STATS=1 \
				/usr/bin/asound_guest_bench --probe-kwsnd "$mode"
			;;
		enabled_unavailable)
			LD_PRELOAD=/lib/libkwfex_asound_thunk_glibc_meas.so \
			KWFEX_ASOUND_THUNK_ENABLE=1 KWFEX_ASOUND_THUNK_STATS=1 \
				/usr/bin/asound_guest_bench --probe-kwsnd "$mode"
			;;
	esac
done
echo "ASOUND_GUEST_KWSND_PROBE_END"
/usr/bin/asound_guest_bench --poweroff
echo "ASOUND_GUEST_INIT_RETURNED=1"
