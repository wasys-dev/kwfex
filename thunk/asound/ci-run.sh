#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

src=/src/thunk/asound
out=/out
mkdir -p "$out"
for cc in gcc clang; do
	"$cc" -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
		-I"$src" "$src/kwfex_asound_pcm_v1.c" \
		-Wl,-soname,libkwfex_asound_pcm_v1.so.1 \
		-o "$out/libkwfex_asound_pcm_v1_${cc}.so"
	"$cc" -std=c11 -O2 -Wall -Wextra -Werror -I"$src" \
		"$src/test_asound_contract.c" "$src/kwfex_asound_pcm_v1.c" \
		-o "$out/test_asound_${cc}_linked"
	mkdir -p "$out/${cc}-linked" "$out/${cc}-inline"
	"$out/test_asound_${cc}_linked" "$out/${cc}-linked" | tee "$out/${cc}-linked.log"
	"$cc" -std=c11 -O2 -Wall -Wextra -Werror -DKWFEX_ASOUND_PCM_V1_STATIC_INLINE \
		-I"$src" "$src/test_asound_contract.c" -o "$out/test_asound_${cc}_inline"
	"$out/test_asound_${cc}_inline" "$out/${cc}-inline" | tee "$out/${cc}-inline.log"
	for mode in linked inline; do
		expected=$(sha256sum "$out/${cc}-${mode}/expected.pcm" | cut -d' ' -f1)
		rendered=$(sha256sum "$out/${cc}-${mode}/rendered.pcm" | cut -d' ' -f1)
		test "$expected" = "$rendered"
		printf '%s %s\n' "$expected" "${cc}-${mode}-pcm" >> "$out/pcm-sha256.txt"
	done
	"$cc" -std=c11 -O2 -Wall -Wextra -Werror "$src/bench_alsa_null.c" \
		-lasound -o "$out/bench_asound_${cc}"
	"$out/bench_asound_${cc}" | tee "$out/benchmark-${cc}.jsonl"
	grep -qF 'ASOUND_BUFFERED_NULL_METRICS=PASS scope=host_control_only' \
		"$out/benchmark-${cc}.jsonl"
done

cat > "$out/metadata.json" <<EOF
{
  "source_sha": "${SOURCE_SHA}",
  "base_image": "debian:bookworm-slim",
  "libc_package": "$(dpkg-query -W -f='${Version}' libc6)",
  "scope": "host_control_only",
  "contract_marker": "KWFEX_ASOUND_PCM_CONTRACT_V1_PASS",
  "alsa_device": "null",
  "formats": ["S16_LE", "FLOAT_LE"],
  "period_frames": [128, 256, 512, 1024],
  "guest_browser_speedup_claim": false,
  "artifact_contents_are_production_preload": false
}
EOF
find "$out" -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > "$out/SHA256SUMS"
cat "$out/pcm-sha256.txt"
