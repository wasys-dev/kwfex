#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

src=/src/thunk/asound
out=/out
mkdir -p "$out/captures"

for cc in gcc clang; do
	"$cc" -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared -pthread \
		-I"$src" "$src/kwfex_asound_preload.c" \
		-Wl,--version-script="$src/asound_glibc.map" -ldl \
		-o "$out/libkwfex_asound_thunk_glibc_${cc}.so"
	"$cc" -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared -pthread \
		-DKWFEX_ASOUND_PRELOAD_MEASUREMENT=1 -I"$src" "$src/kwfex_asound_preload.c" \
		-Wl,--version-script="$src/asound_glibc_measure.map" -ldl \
		-o "$out/libkwfex_asound_thunk_glibc_meas_${cc}.so"
	"$cc" -std=c11 -O2 -Wall -Wextra -Werror -rdynamic -pthread \
		-DASOUND_TEST_WITH_TRANSPORT -I"$src" \
		"$src/test_asound_preload.c" "$src/test_asound_transport.c" \
		-lasound -ldl -o "$out/test_asound_transport_${cc}"
	"$cc" -std=c11 -O2 -Wall -Wextra -Werror -I"$src" \
		"$src/test_asound_preload.c" -lasound -ldl \
		-o "$out/test_asound_native_${cc}"
	"$cc" -std=c11 -O2 -Wall -Wextra -Werror -I"$src" \
		"$src/test_asound_tail_drain.c" -lasound -ldl \
		-o "$out/test_asound_tail_drain_${cc}"

	so="$out/libkwfex_asound_thunk_glibc_${cc}.so"
	meas_so="$out/libkwfex_asound_thunk_glibc_meas_${cc}.so"
	elf_header=$(readelf -h "$so")
	printf '%s\n' "$elf_header" | grep -Eq 'Class:[[:space:]]+ELF64'
	printf '%s\n' "$elf_header" | grep -Eq 'Type:[[:space:]]+DYN'
	printf '%s\n' "$elf_header" | grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64'
	needed=$(readelf -d "$so" | awk '/\(NEEDED\)/{print $NF}' | paste -sd, -)
	test "$needed" = '[libc.so.6]'
	expected_exports=$(sed -n '/global:/,/local:/p' "$src/asound_glibc.map" | \
		sed -n 's/^[[:space:]]*\(snd_pcm_[a-z0-9_]*\);$/\1/p' | sort | paste -sd, -)
	actual_exports=$(nm -D --defined-only "$so" | awk '$2 == "T" {print $3}' | sort | paste -sd, -)
	test "$actual_exports" = "$expected_exports"
	meas_exports=$(nm -D --defined-only "$meas_so" | awk '$2 == "T" {print $3}' | sort | paste -sd, -)
	expected_meas_exports=$(printf '%s\n%s\n' "$expected_exports" 'kwfex_asound_thunk_get_stats_v1' | tr ',' '\n' | sort | paste -sd, -)
	test "$meas_exports" = "$expected_meas_exports"
	! readelf -d "$so" | grep -Eqi 'libasound|musl|wafex|fex'
	undefined_wafex=$(nm -u "$so" | awk '{print $NF}' | grep -E 'wafex|fex' || true)
	test "$undefined_wafex" = kwfex_asound_submit_v1
	! nm -D --defined-only "$so" | grep -Eqi 'kwfex_asound_submit_v1|test_transport|stats|wafex|fex'
	max_glibc=$(readelf --version-info "$so" | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sort -Vu | tail -n 1 | cut -d_ -f2)
	dpkg --compare-versions "$max_glibc" le 2.34
	meas_needed=$(readelf -d "$meas_so" | awk '/\(NEEDED\)/{print $NF}' | paste -sd, -)
	test "$meas_needed" = '[libc.so.6]'
	meas_header=$(readelf -h "$meas_so")
	printf '%s\n' "$meas_header" | grep -Eq 'Class:[[:space:]]+ELF64'
	printf '%s\n' "$meas_header" | grep -Eq 'Type:[[:space:]]+DYN'
	printf '%s\n' "$meas_header" | grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64'
	meas_max_glibc=$(readelf --version-info "$meas_so" | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sort -Vu | tail -n 1 | cut -d_ -f2)
	dpkg --compare-versions "$meas_max_glibc" le 2.34
	! readelf -d "$meas_so" | grep -Eqi 'libasound|musl|wafex|fex'
	! nm -D --defined-only "$so" | grep -q 'kwfex_asound_thunk_get_stats_v1'
	printf 'ASOUND_PRELOAD_AUDIT cc=%s class=ELF64 type=DYN machine=X86-64 needed=%s exports=%s max_glibc=%s\n' "$cc" "$needed" \
		"$(echo "$actual_exports" | awk -F, '{print NF}')" "$max_glibc"
	printf 'ASOUND_PRELOAD_MEAS_EXPORT_AUDIT cc=%s class=ELF64 type=DYN machine=X86-64 needed=%s exports=%s max_glibc=%s stats_symbol=1\n' \
		"$cc" "$meas_needed" "$(echo "$meas_exports" | awk -F, '{print NF}')" "$meas_max_glibc"

	for mode in stock disabled enabled_unavailable unsupported_hint unsupported_access_hint transport transport_writen; do
		for format in s16 float; do
		for period in 128 256 512 1024; do
				for frames in 4800 9600; do
					case "$format" in s16) format_hint=S16_LE ;; float) format_hint=FLOAT_LE ;; esac
					id="${cc}-${mode}-${format}-${period}-${frames}"
					capture="$out/captures/${id}.pcm"
					expected="$out/captures/${id}.expected"
					conf="$out/asound-${id}.conf"
					rm -f "$capture" "$expected"
					cat > "$conf" <<EOF
pcm.null {
  type null
}
pcm.c1_file {
  type file
  slave.pcm "null"
  file "$capture"
  format "raw"
}
EOF
					case "$mode" in
						stock)
							ALSA_CONFIG_PATH="$conf" "$out/test_asound_native_${cc}" \
								"$mode" "$format" "$period" "$frames" "$capture" "$expected"
							;;
						disabled)
							ALSA_CONFIG_PATH="$conf" KWFEX_ASOUND_THUNK_ENABLE=0 \
								KWFEX_ASOUND_THUNK_STATS=1 LD_PRELOAD="$meas_so" "$out/test_asound_native_${cc}" \
								"$mode" "$format" "$period" "$frames" "$capture" "$expected"
							;;
						enabled_unavailable)
							ALSA_CONFIG_PATH="$conf" KWFEX_ASOUND_THUNK_ENABLE=1 \
								KWFEX_ASOUND_THUNK_STATS=1 LD_PRELOAD="$meas_so" "$out/test_asound_native_${cc}" \
								"$mode" "$format" "$period" "$frames" "$capture" "$expected"
							;;
						unsupported_hint)
							ALSA_CONFIG_PATH="$conf" KWFEX_ASOUND_THUNK_ENABLE=1 \
								KWFEX_ASOUND_THUNK_ACCESS_HINT=RW_INTERLEAVED \
								KWFEX_ASOUND_THUNK_FORMAT_HINT=S24_LE KWFEX_ASOUND_THUNK_STATS=1 LD_PRELOAD="$meas_so" \
								"$out/test_asound_transport_${cc}" "$mode" "$format" "$period" \
								"$frames" "$capture" "$expected"
							;;
						unsupported_access_hint)
							ALSA_CONFIG_PATH="$conf" KWFEX_ASOUND_THUNK_ENABLE=1 \
								KWFEX_ASOUND_THUNK_ACCESS_HINT=MMAP_INTERLEAVED \
								KWFEX_ASOUND_THUNK_FORMAT_HINT="$format_hint" \
								KWFEX_ASOUND_THUNK_STATS=1 LD_PRELOAD="$meas_so" \
								"$out/test_asound_transport_${cc}" "$mode" "$format" "$period" \
								"$frames" "$capture" "$expected"
							;;
						transport)
							ALSA_CONFIG_PATH="$conf" KWFEX_ASOUND_THUNK_ENABLE=1 \
								KWFEX_ASOUND_THUNK_ACCESS_HINT=RW_INTERLEAVED \
								KWFEX_ASOUND_THUNK_FORMAT_HINT="$format_hint" \
								KWFEX_ASOUND_THUNK_STATS=1 LD_PRELOAD="$meas_so" \
								"$out/test_asound_transport_${cc}" "$mode" "$format" "$period" \
								"$frames" "$capture" "$expected"
							;;
						transport_writen)
							ALSA_CONFIG_PATH="$conf" KWFEX_ASOUND_THUNK_ENABLE=1 \
								KWFEX_ASOUND_THUNK_ACCESS_HINT=RW_NONINTERLEAVED \
								KWFEX_ASOUND_THUNK_FORMAT_HINT="$format_hint" \
								KWFEX_ASOUND_THUNK_STATS=1 LD_PRELOAD="$meas_so" \
								"$out/test_asound_transport_${cc}" "$mode" "$format" "$period" \
								"$frames" "$capture" "$expected"
							;;
					esac
					cmp "$expected" "$capture"
					expected_sha=$(sha256sum "$expected" | cut -d' ' -f1)
					capture_sha=$(sha256sum "$capture" | cut -d' ' -f1)
					test "$expected_sha" = "$capture_sha"
					printf 'ASOUND_PCM_SHA_PARITY cc=%s mode=%s format=%s period=%s frames=%s sha256=%s parity=1\n' \
						"$cc" "$mode" "$format" "$period" "$frames" "$capture_sha"
					done
			done
		done
	done
	echo "ASOUND_TYPE_FILE_DIFFERENTIAL=PASS cc=$cc cases=80 sha_parity=1"
	echo "ASOUND_TEST_TRANSPORT_PARTIAL_EAGAIN_EPIPE_POLL=PASS cc=$cc writei=16 writen=16 active_handles=0"
	echo "ASOUND_PRELOAD_MATRIX=PASS cc=$cc cases=112 transport=32"
	tail_cases=0
	tail_log="$out/tail-drain-host-${cc}.log"
	rm -f "$tail_log"
	for mode in stock disabled enabled_unavailable; do
		for period in 256 480 512; do
			for frames in 1200 4800 9600; do
				for operation in drop drain; do
					tail_cases=$((tail_cases + 1))
					id="${cc}-${mode}-${period}-${frames}-${operation}"
					capture="$out/captures/${id}.pcm"
					expected="$out/captures/${id}.expected"
					conf="$out/asound-${id}.conf"
					rm -f "$capture" "$expected"
					cat > "$conf" <<EOF
pcm.null {
  type null
}
pcm.c1_file {
  type file
  slave.pcm "null"
  file "$capture"
  format "raw"
}
EOF
					case "$mode" in
						stock)
							ALSA_CONFIG_PATH="$conf" "$out/test_asound_tail_drain_${cc}" \
								c1_file "$mode" "$period" "$frames" "$operation" "$tail_cases" "$capture" "$expected" >> "$tail_log"
							;;
						disabled)
							ALSA_CONFIG_PATH="$conf" KWFEX_ASOUND_THUNK_ENABLE=0 \
								KWFEX_ASOUND_THUNK_STATS=1 LD_PRELOAD="$meas_so" \
								"$out/test_asound_tail_drain_${cc}" c1_file "$mode" "$period" \
								"$frames" "$operation" "$tail_cases" "$capture" "$expected" >> "$tail_log"
							;;
						enabled_unavailable)
							ALSA_CONFIG_PATH="$conf" KWFEX_ASOUND_THUNK_ENABLE=1 \
								KWFEX_ASOUND_THUNK_STATS=1 LD_PRELOAD="$meas_so" \
								"$out/test_asound_tail_drain_${cc}" c1_file "$mode" "$period" \
								"$frames" "$operation" "$tail_cases" "$capture" "$expected" >> "$tail_log"
							;;
					esac
					cmp "$expected" "$capture"
					sha_expected=$(sha256sum "$expected" | cut -d' ' -f1)
					sha_capture=$(sha256sum "$capture" | cut -d' ' -f1)
					test "$sha_expected" = "$sha_capture"
					printf 'ASOUND_TAIL_FILE_SHA cc=%s mode=%s period=%s frames=%s op=%s sha256=%s parity=1\n' \
						"$cc" "$mode" "$period" "$frames" "$operation" "$sha_capture" >> "$tail_log"
				done
			done
		done
	done
	test "$tail_cases" -eq 54
	cat "$tail_log"
	echo "ASOUND_TAIL_DRAIN_STOP_MATRIX=PASS cc=$cc cases=$tail_cases host_scope=alsa_type_file_control"
	prod_capture="$out/captures/${cc}-production-disabled.pcm"
	prod_expected="$out/captures/${cc}-production-disabled.expected"
	prod_conf="$out/asound-${cc}-production-disabled.conf"
	cat > "$prod_conf" <<EOF
pcm.null {
  type null
}
pcm.c1_file {
  type file
  slave.pcm "null"
  file "$prod_capture"
  format "raw"
}
EOF
	ALSA_CONFIG_PATH="$prod_conf" KWFEX_ASOUND_THUNK_ENABLE=0 LD_PRELOAD="$so" \
		"$out/test_asound_native_${cc}" production s16 128 4800 "$prod_capture" "$prod_expected"
	cmp "$prod_expected" "$prod_capture"
	echo "ASOUND_PRODUCTION_PRELOAD_NATIVE_FALLBACK=PASS cc=$cc"
done

cp "$out/libkwfex_asound_thunk_glibc_gcc.so" "$out/libkwfex_asound_thunk_glibc.so"
cp "$out/libkwfex_asound_thunk_glibc_meas_gcc.so" "$out/libkwfex_asound_thunk_glibc_meas.so"

gcc -std=c11 -O2 -Wall -Wextra -Werror -I"$src" "$src/asound_guest_bench.c" \
	-lasound -ldl -o "$out/asound_guest_bench"
gcc -std=c11 -O2 -Wall -Wextra -Werror -I"$src" "$src/test_asound_tail_drain.c" \
	-lasound -ldl -o "$out/asound_tail_probe"

root=/tmp/asound-guest-root
rm -rf "$root"
mkdir -p "$root/bin" "$root/usr/bin" "$root/lib64" "$root/lib/x86_64-linux-gnu" \
	"$root/usr/lib/x86_64-linux-gnu/alsa-lib" "$root/usr/share/alsa" "$root/etc" \
	"$root/dev" "$root/proc" "$root/sys" "$root/tmp"
cp /bin/dash "$root/bin/sh"
cp "$out/asound_guest_bench" "$root/usr/bin/asound_guest_bench"
cp "$out/asound_tail_probe" "$root/usr/bin/asound_tail_probe"
cp "$out/libkwfex_asound_thunk_glibc_gcc.so" "$root/lib/libkwfex_asound_thunk_glibc.so"
cp "$out/libkwfex_asound_thunk_glibc_meas_gcc.so" "$root/lib/libkwfex_asound_thunk_glibc_meas.so"
cp /usr/bin/sha256sum /usr/bin/cat /usr/bin/ls /usr/bin/mkdir /usr/bin/rm /usr/bin/mount "$root/usr/bin/"
cp -a /usr/share/alsa/. "$root/usr/share/alsa/"
cp -a /usr/lib/x86_64-linux-gnu/alsa-lib/. "$root/usr/lib/x86_64-linux-gnu/alsa-lib/"
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/ld-linux-x86-64.so.2"
cp -L /lib/x86_64-linux-gnu/libasound.so.2 "$root/lib/x86_64-linux-gnu/libasound.so.2"
cat > "$root/etc/asound.conf" <<'EOF'
pcm.null {
  type null
}
pcm.c1_file {
  type file
  slave.pcm "null"
  file "/tmp/asound.capture"
  format "raw"
}
EOF
cp "$src/guest-init.sh" "$root/init"
chmod 0755 "$root/init" "$root/bin/sh" "$root/usr/bin/asound_guest_bench" \
	"$root/usr/bin/asound_tail_probe"

copy_needed()
{
	file=$1
	ldd "$file" | sed -nE 's/.*=> (\/[^ ]+).*/\1/p; s/^[[:space:]]*(\/[^ ]+).*/\1/p' | while IFS= read -r lib; do
		[ -e "$lib" ] || continue
		dest="$root/${lib#/}"
		mkdir -p "$(dirname "$dest")"
		cp -L "$lib" "$dest"
	done
}
for file in "$root/bin/sh" "$root/usr/bin/asound_guest_bench" "$root/usr/bin/asound_tail_probe" "$root/usr/bin/sha256sum" \
	"$root/usr/bin/cat" "$root/usr/bin/ls" "$root/usr/bin/mkdir" "$root/usr/bin/rm" "$root/usr/bin/mount" \
	"$root/lib/libkwfex_asound_thunk_glibc.so" "$root/lib/x86_64-linux-gnu/libasound.so.2" \
	"$root/lib/libkwfex_asound_thunk_glibc_meas.so" \
	"$root/usr/lib/x86_64-linux-gnu/alsa-lib"/*.so; do
	copy_needed "$file"
done

(
	cd "$root"
	find . -print | cpio -o -H newc --quiet
) > "$out/asound-guest.cpio"

cat > "$out/metadata.json" <<EOF
{
  "source_sha": "${SOURCE_SHA}",
  "base_image": "debian:bookworm-slim",
  "libc_package": "$(dpkg-query -W libc6 | cut -f2)",
  "preload": "libkwfex_asound_thunk_glibc.so",
  "measurement_preload": "libkwfex_asound_thunk_glibc_meas.so",
  "preload_dt_needed": ["libc.so.6"],
  "max_glibc_symbol": "<= 2.34",
	"host_matrix_cases_per_compiler": 166,
	"host_test_scope": "ALSA type file to null plus staged mock transport",
	"tail_drain_matrix_cases_per_compiler": 54,
	"tail_drain_host_scope": "ALSA type file control; actual emitted guest PCM is captured from SoundSink",
  "guest_kernel_run": "52721160423",
  "guest_kernel_artifact": "18229420799",
  "sound_comparison_source": "pithings/unkernel@242405bba3ba617b63044c03e6d7d8ce53bf82f1",
  "sound_comparison_delta": "test/wine/apps/sanity/sound.c only; driver and SoundHost paths unchanged",
  "guest_kernel_sha256_up32": "fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24",
  "guest_kernel_sha256_up64": "bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505",
  "guest_rootfs_included": true,
  "guest_browser_speedup_claim": false
}
EOF
(cd "$out" && sha256sum libkwfex_asound_thunk_glibc_gcc.so \
	libkwfex_asound_thunk_glibc_clang.so libkwfex_asound_thunk_glibc.so \
	libkwfex_asound_thunk_glibc_meas.so libkwfex_asound_thunk_glibc_meas_gcc.so \
	libkwfex_asound_thunk_glibc_meas_clang.so asound-guest.cpio metadata.json \
	tail-drain-host-gcc.log tail-drain-host-clang.log > SHA256SUMS && cat SHA256SUMS)
echo "ASOUND_BOOKWORM_PRELOAD_BUILD=PASS"
