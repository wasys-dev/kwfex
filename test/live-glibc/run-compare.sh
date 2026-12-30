#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
width=${1:?expected 32 or 64}

declare -A EXPECT_STOCK=(
  [32]=fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24
  [64]=bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505
)
declare -A EXPECT_COPY53=(
  [32]=ebcca72a06fa57cf435223088d84b0dd8db1d2e7a345db52ded3c650fbe770d5
  [64]=01d85cbfb7e090824c3ceac7ba8ca503e7c91ecdf6abdf7ee0871d4bdb880776
)
declare -A EXPECT_BORROW62=(
  [32]=fcfe769d55f9f941e5d6d419cea0b5909a577699148d93fe46ed6a71c95518e4
  [64]=a67ac351ca4cbcacbade672e340ffa19a2fd47eb6270c060937e8b13f5f3c33e
)

echo "${EXPECT_STOCK[$width]}  copy53/up/kernel$width.wasm" | sha256sum -c -
echo "${EXPECT_COPY53[$width]}  copy53/thunk/up/kernel$width.wasm" | sha256sum -c -
echo "${EXPECT_BORROW62[$width]}  borrow62/thunk/up/kernel$width.wasm" | sha256sum -c -

mkdir -p results inputs/thunk
ln -sfn "$PWD/copy53/up" inputs/up

legs=(direct copy53-fast borrow62-fast)
run_paths=()
for pass in 1 2; do
  order=("${legs[@]}")
  if [[ $pass == 2 ]]; then order=(borrow62-fast copy53-fast direct); fi
  for mode in "${order[@]}"; do
    cpu=thunk
    if [[ $mode == direct ]]; then
      cpu=stock
    elif [[ $mode == copy53-* ]]; then
      ln -sfn "$PWD/copy53/thunk/up" inputs/thunk/up
    else
      ln -sfn "$PWD/borrow62/thunk/up" inputs/thunk/up
    fi
    log="results/$width-$pass-$mode.log"
    echo "Booting $mode $width pass $pass"
    timeout 210 node --input-type=module -e '
      import { createKernel } from "./vendor/unkernel/js/node.ts";
      import { resolve } from "node:path";
      import { writeFileSync } from "node:fs";
      const [width, cpu, mode, pass] = process.argv.slice(1);
      const root = cpu === "stock" ? "up" : "thunk/up";
      const serial = [], logs = [];
      const start = performance.now();
      const vm = await createKernel({
        kernel: resolve(`inputs/${root}/kernel${width}.wasm`),
        initrd: resolve("results/glibc-compare.cpio"),
        cpus: 1, memoryMiB: 1024,
        cmdline: `console=hvc0 rdinit=/init kw_mode=${mode}`,
        net: false, vsock: false, worker: false,
        log: (l) => logs.push(String(l)),
        onOutput: (c) => { serial.push(Buffer.from(c)); process.stdout.write(c); },
      });
      const exit = await vm.exited;
      const stdout = Buffer.concat(serial).toString().replaceAll("\r", "");
      writeFileSync(`results/${width}-${pass}-${mode}.json`, JSON.stringify({
        label: mode, stdout, stderr: logs.join("\n"), exit, shutdownMs: performance.now() - start,
      }));
      if (exit.kind !== "halt" || exit.reason !== "halt" || exit.code !== 0 ||
          !/^Z3_POWERDOWN=1$/m.test(stdout) || !/^PY_ZLIB_EXIT=0$/m.test(stdout)) {
        throw Error(`unclean boot: ${mode}`);
      }
    ' "$width" "$cpu" "$mode" "$pass" >"$log" 2>&1 || {
      tail -n 50 "$log"
      exit 1
    }
    grep -E '^(Z3_|PY_ZLIB_EXIT=|CASE_DELTAS=|KWFEX_THUNK_STATS)' "$log"
    run_paths+=("results/$width-$pass-$mode.json")
  done
done

# One paired 6-export fast_meas.so ctypes verification leg per CPU (KWFEX_THUNK_STATS_DUMP UNSET on ALL legs).
probe_paths=()
for mode in copy53-meas borrow62-meas; do
  if [[ $mode == copy53-meas ]]; then
    ln -sfn "$PWD/copy53/thunk/up" inputs/thunk/up
  else
    ln -sfn "$PWD/borrow62/thunk/up" inputs/thunk/up
  fi
  log="results/$width-meas-$mode.log"
  echo "Booting $mode $width (6-export fast_meas.so ctypes deltas, no STATS_DUMP)"
  timeout 210 node --input-type=module -e '
    import { createKernel } from "./vendor/unkernel/js/node.ts";
    import { resolve } from "node:path";
    import { writeFileSync } from "node:fs";
    const [width, mode] = process.argv.slice(1);
    const serial = [], logs = [];
    const start = performance.now();
    const vm = await createKernel({
      kernel: resolve(`inputs/thunk/up/kernel${width}.wasm`),
      initrd: resolve("results/glibc-compare.cpio"),
      cpus: 1, memoryMiB: 1024,
      cmdline: `console=hvc0 rdinit=/init kw_mode=${mode}`,
      net: false, vsock: false, worker: false,
      log: (l) => logs.push(String(l)),
      onOutput: (c) => { serial.push(Buffer.from(c)); process.stdout.write(c); },
    });
    const exit = await vm.exited;
    const stdout = Buffer.concat(serial).toString().replaceAll("\r", "");
    writeFileSync(`results/${width}-meas-${mode}.json`, JSON.stringify({
      label: mode, stdout, stderr: logs.join("\n"), exit, shutdownMs: performance.now() - start,
    }));
    if (exit.kind !== "halt" || exit.reason !== "halt" || exit.code !== 0 ||
        !/^Z3_POWERDOWN=1$/m.test(stdout) || !/^PY_ZLIB_EXIT=0$/m.test(stdout)) {
      throw Error(`unclean meas boot: ${mode}`);
    }
  ' "$width" "$mode" >"$log" 2>&1 || {
    tail -n 50 "$log"
    exit 1
  }
  grep -E '^(Z3_|PY_ZLIB_EXIT=|CASE_DELTAS=|KWFEX_THUNK_STATS)' "$log"
  probe_paths+=("results/$width-meas-${mode}.json")
done

jq -n --arg native "results/native.txt" --args '{
  nativePath: $native,
  expectThunkLabels: ["copy53-meas", "borrow62-meas"],
  runPaths: $ARGS.positional
}' "${run_paths[@]}" "${probe_paths[@]}" > "results/matrix-$width.json"

node test/live-glibc/compare-matrix.mjs "$width" "results/matrix-$width.json" | tee "results/compare-$width.md"
cat "results/compare-$width.md" >> "$GITHUB_STEP_SUMMARY"
