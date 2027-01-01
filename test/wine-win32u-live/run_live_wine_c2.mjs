#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Live unkernel ABI 10 UP64 Linux runner consuming C2 #118's EXACT unmodified
 * kernel64.wasm (artifact 18316168022) for Wine 11.0 wow64 AlphaBlend:
 *   - Runs pure real Wine 11.0 alphablend_probe.exe (v8888=4, v32=1) FIRST
 *     and snapshots stats cleanly.
 *   - Optionally runs real Linux fork-COW probe (wine_cow_fork_probe) AFTER
 *     snapshotAndReset() so probe counts never pollute pure PE 5/5 parity!
 *   - Asserts clean poweroff tuple { code: 0, kind: "halt", reason: "halt" }.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const arm = opt("--arm"); // "a_stock" | "c" | "d0" | "z3e" | "z3e_wp"
const kernelPath = resolve(opt("--kernel"));
const bundleDir = resolve(opt("--bundle"));
const upstreamDir = resolve(opt("--upstream"));
const workDir = resolve(opt("--work"));
const outDir = resolve(opt("--out"));
const overlayWin32u = opt("--overlay-win32u") ? resolve(opt("--overlay-win32u")) : null;
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const pePath = resolve(opt("--pe"));
const repeatPePath = opt("--repeat-pe") ? resolve(opt("--repeat-pe")) : null;
const cowProbePath = opt("--cow-probe") ? resolve(opt("--cow-probe")) : null;
const timeoutSecs = Number(opt("--timeout", "360"));

mkdirSync(outDir, { recursive: true });
mkdirSync(workDir, { recursive: true });

const bundleMod = new WebAssembly.Module(readFileSync(join(bundleDir, "components/unkernel.wasm")));
const initrdSections = WebAssembly.Module.customSections(bundleMod, "unkernel.initrd");
const cmdlineSections = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
if (initrdSections.length !== 1) {
  throw new Error(`expected 1 unkernel.initrd section in #91 unkernel.wasm, got ${initrdSections.length}`);
}
const initrd = new Uint8Array(initrdSections[0]);
const cmdline = cmdlineSections.length
  ? new TextDecoder().decode(new Uint8Array(cmdlineSections[0])).trim()
  : "console=hvc0 rdinit=/init";

const baseData = join(bundleDir, "components/wine-data.img");
const modeData = join(workDir, `wine-data-c2-${arm}.img`);
rmSync(modeData, { force: true });
if (spawnSync("cp", ["--reflink=auto", "--sparse=always", baseData, modeData], { stdio: "inherit" }).status !== 0) {
  throw new Error(`failed to sparse-copy ${baseData}`);
}

const mountDir = join(workDir, `guest-assets-c2-${arm}`);
rmSync(mountDir, { recursive: true, force: true });
mkdirSync(mountDir, { recursive: true });
const cpAsset = (src, dst) => {
  if (spawnSync("cp", ["-f", src, join(mountDir, dst)], { stdio: "inherit" }).status !== 0) {
    throw new Error(`failed to stage ${src}`);
  }
};
cpAsset(pePath, "alphablend_probe.exe");
if (repeatPePath) cpAsset(repeatPePath, "alphablend_repeat_probe.exe");
if (overlayWin32u) cpAsset(overlayWin32u, "win32u.so");
if (providerSo) cpAsset(providerSo, "win32u_blend_c2_provider.so");
if (cowProbePath) cpAsset(cowProbePath, "wine_cow_fork_probe");

const { createKernel, nodeFs } = await import(pathToFileURL(join(upstreamDir, "js/node.ts")).href);
const vm = await createKernel({
  kernel: kernelPath,
  initrd,
  cmdline,
  distro: join(bundleDir, "components/debian.erofs"),
  disks: [
    { kind: "file", path: modeData },
    { kind: "file", path: join(bundleDir, "components/wine-opt.ext4"), readOnly: true },
  ],
  memoryMiB: 2048,
  cpus: 1,
  mounts: {
    "/mnt/z2": { fs: nodeFs(mountDir), readOnly: true },
    "/mnt/out": { fs: nodeFs(outDir) },
  },
  log: (m) => console.error(`[vm:c2:${arm}] ${m}`),
});

let consoleOut = "";
vm.onOutput((b) => { consoleOut += Buffer.from(b).toString("latin1"); });

async function runCmd(cmd, { user = "user", timeout = timeoutSecs } = {}) {
  const t0 = performance.now();
  const p = await vm.spawn("bash", ["-c", cmd], { user, pty: false });
  let out = "", err = "", timedOut = false;
  const drain = async (stream, cb) => {
    const dec = new TextDecoder();
    for await (const chunk of stream) cb(dec.decode(chunk, { stream: true }));
  };
  const timer = setTimeout(() => { timedOut = true; p.kill("SIGKILL"); p.close(); }, timeout * 1000);
  await Promise.all([drain(p.stdout, (s) => { out += s; }), drain(p.stderr, (s) => { err += s; })]).catch(() => {});
  const end = await p.ended.catch((e) => ({ type: String(e?.code ?? e) }));
  clearTimeout(timer);
  const code = timedOut ? "timeout" : end.type === "exit" ? end.code : end.type === "signal" ? `signal ${end.signal}` : end.type;
  return { code, out, err, ms: Math.round(performance.now() - t0) };
}

try {
  const prep = await runCmd([
    "set -euo pipefail",
    "if [ ! -e /opt/wine/wow64/bin/wine ]; then",
    "  d=$(blkid -L kwwine 2>/dev/null || true)",
    "  [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true",
    "fi",
    "mkdir -p /tmp/z2-c2",
    "if [ -f /mnt/z2/wine_cow_fork_probe ]; then cp /mnt/z2/wine_cow_fork_probe /tmp/z2-c2/cow_probe && chmod +x /tmp/z2-c2/cow_probe; fi",
    "if [ -f /mnt/z2/win32u_blend_c2_provider.so ]; then cp /mnt/z2/win32u_blend_c2_provider.so /tmp/z2-c2/provider.so && chmod +x /tmp/z2-c2/provider.so; fi",
    "if [ -f /mnt/z2/win32u.so ]; then",
    "  cp /mnt/z2/win32u.so /tmp/z2-c2/win32u.so && chmod +x /tmp/z2-c2/win32u.so",
    "  mount --bind /tmp/z2-c2/win32u.so /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
    "fi",
  ].join("\n"), { user: "root", timeout: 90 });
  writeFileSync(join(outDir, `${arm}-prep.log`), `code=${prep.code}\n${prep.out}\n${prep.err}\n`);
  if (prep.code !== 0) throw new Error(`prep failed for ${arm}: code=${prep.code}\n${prep.out}\n${prep.err}`);

  // 1. Run pure real Wine 11.0 alphablend_probe.exe FIRST.
  const wineEnv = [
    "set -euo pipefail",
    "export PATH=/opt/wine/wow64/bin:$PATH",
    "export WINEARCH=win64",
    "export WINEPREFIX=/tmp/z2-wineprefix",
    "export WINEDEBUG=-all",
    "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
  ];
  if (arm !== "a_stock") {
    wineEnv.push(
      "export KWFEX_WINE_DIB_BLEND_TRACE=1",
      "export KWFEX_WINE_DIB_BLEND_THUNK=1",
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-c2/provider.so",
    );
  }
  wineEnv.push(
    "if [ -d \"$HOME/.kw-wine/wow64\" ] && [ ! -e \"$WINEPREFIX\" ]; then cp -a \"$HOME/.kw-wine/wow64\" \"$WINEPREFIX\"; fi",
    "wine /mnt/z2/alphablend_probe.exe",
    "rc=$?",
    "wineserver -k || true",
    "exit $rc",
  );
  const wr = await runCmd(wineEnv.join("\n"), { user: "user", timeout: timeoutSecs });
  writeFileSync(join(outDir, `${arm}-stdout.txt`), wr.out);
  writeFileSync(join(outDir, `${arm}-stderr.txt`), wr.err);
  if (wr.code !== 0 || !wr.out.includes("Z2_ALPHABLEND_PROBE_PASS cases=6")) {
    throw new Error(`alphablend_probe failed for ${arm}: code=${wr.code}\n${wr.out}\n${wr.err}`);
  }
  // Snapshot pure PE stats (5/5 calls) and reset before running the fork-COW probe!
  if (arm !== "a_stock") {
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(arm, join(outDir, `${arm}-stats.json`));
  }
  console.log(`Z2_C2_WINE_RUN=PASS arm=${arm} ms=${wr.ms}`);

  // 2. Run controlled repeated-iteration real Windows PE A/B benchmark (isolated stats file!).
  if (repeatPePath) {
    const repEnv = [
      "set -euo pipefail",
      "export PATH=/opt/wine/wow64/bin:$PATH",
      "export WINEARCH=win64",
      "export WINEPREFIX=/tmp/z2-wineprefix",
      "export WINEDEBUG=-all",
      "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
    ];
    // Fair TRACE=0 across ALL arms during timed repeat A/B (eliminates 64x stderr write(2) asymmetry!).
    if (arm !== "a_stock") {
      repEnv.push(
        "unset KWFEX_WINE_DIB_BLEND_TRACE || true",
        "export KWFEX_WINE_DIB_BLEND_THUNK=1",
        "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-c2/provider.so",
      );
    }
    repEnv.push(
      "wine /mnt/z2/alphablend_repeat_probe.exe",
      "rc=$?",
      "wineserver -k || true",
      "exit $rc",
    );
    globalThis.__kwfexFastmemHost?.setQuietEvents?.(true);
    const rr = await runCmd(repEnv.join("\n"), { user: "user", timeout: timeoutSecs });
    globalThis.__kwfexFastmemHost?.setQuietEvents?.(false);
    writeFileSync(join(outDir, `${arm}-repeat-stdout.txt`), rr.out);
    writeFileSync(join(outDir, `${arm}-repeat-stderr.txt`), rr.err);
    if (rr.code !== 0 || !rr.out.includes("Z2_ALPHABLEND_REPEAT_PASS cases=2 iters=64")) {
      throw new Error(`alphablend_repeat_probe failed for ${arm}: code=${rr.code}\n${rr.out}\n${rr.err}`);
    }
    if (arm !== "a_stock") {
      globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_repeat_ab`, join(outDir, `${arm}-repeat-stats.json`));
    }
    console.log(`Z2_C2_REPEAT_AB=PASS arm=${arm} ms=${rr.ms}`);
  }

  // 3. Run real Linux fork-COW Wine AlphaBlend probe (isolated stats file).
  if (cowProbePath && arm !== "a_stock") {
    const cr = await runCmd("/tmp/z2-c2/cow_probe", { user: "user", timeout: 60 });
    writeFileSync(join(outDir, `${arm}-cow-probe.log`), `code=${cr.code}\n---stdout---\n${cr.out}\n---stderr---\n${cr.err}\n`);
    if (cr.code !== 0 || !cr.out.includes("Z2_LIVE_WINE_COW_FORK_PASS=1")) {
      throw new Error(`wine_cow_fork_probe failed for ${arm}: code=${cr.code}\n${cr.out}\n${cr.err}`);
    }
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_cow_probe`, join(outDir, `${arm}-cow-stats.json`));
    console.log(`Z2_C2_COW_PROBE=PASS arm=${arm} ms=${cr.ms}`);

    // 4. For e_auto / e_auto_simd, ALSO prove real Linux fork-COW executed by the
    //    PRIMARY auto-hoisted Wasm module itself (sca=220, af=0, fallback_commits=0)!
    if (arm === "e_auto" || arm === "e_auto_simd") {
      const er = await runCmd("/tmp/z2-c2/cow_probe --e-auto-only", { user: "user", timeout: 60 });
      writeFileSync(join(outDir, `${arm}-eauto-cow-probe.log`), `code=${er.code}\n---stdout---\n${er.out}\n---stderr---\n${er.err}\n`);
      if (er.code !== 0 || !er.out.includes("Z2_LIVE_E_AUTO_COW_FORK_PASS=1")) {
        throw new Error(`wine_cow_fork_probe --e-auto-only failed for ${arm}: code=${er.code}\n${er.out}\n${er.err}`);
      }
      globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_eauto_primary_cow`, join(outDir, `${arm}-eauto-cow-stats.json`));
      console.log(`Z2_C2_EAUTO_PRIMARY_COW_PROBE=PASS arm=${arm} ms=${er.ms}`);
    }
  }
} finally {
  if (overlayWin32u) {
    await runCmd("umount /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so || true", { user: "root", timeout: 30 }).catch(() => {});
  }
  vm.write("\nsudo poweroff\n");
  let poweroffTimer, exitTuple;
  try {
    exitTuple = await Promise.race([
      vm.exited.then((res) => res),
      new Promise((res) => { poweroffTimer = setTimeout(() => res({ code: "timeout", kind: "timeout", reason: "poweroff-timeout" }), 120_000); }),
    ]);
  } finally {
    clearTimeout(poweroffTimer);
  }
  writeFileSync(join(outDir, `${arm}-exit.json`), `${JSON.stringify(exitTuple, null, 2)}\n`);
  writeFileSync(join(outDir, `${arm}-console.log`), consoleOut);
  rmSync(modeData, { force: true });
  if (exitTuple?.code !== 0 || exitTuple?.kind !== "halt" || exitTuple?.reason !== "halt") {
    await vm.stop?.().catch(() => {});
    throw new Error(`VM did not halt cleanly for ${arm}: ${JSON.stringify(exitTuple)}`);
  }
  console.log(`Z2_C2_VM_CLOSE=PASS arm=${arm} code=0 kind=halt reason=halt`);
}
