#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Staged live unkernel ABI 10 UP64 Linux Mode D (zero-copy inline kwemu TLB)
 * runner for MATCHED GE-Proton11-20 (strictly separate from vanilla Wine 11.0!).
 *
 * Reuses ONLY verified pinned artifacts (zero rebuilds, zero mixing):
 *   - #91 (18270370386): wine-opt.ext4 (ro), debian.erofs, unkernel.wasm
 *   - Z3 #113 (52880264292): writable proton-x64-data.img overlay
 *   - C1 #114 (52880690426): matched GE-Proton11-20 win32u.so pair:
 *       * stock:    sha256:8ac3e8b5bb7b3ddc1cd6b4a8d95967ffb4406e91456bb244f3038d3d9603054f
 *       * modified: sha256:a7912af7a8bb84541739869d79d310a9fbbaf00d2102740bb6550b6e1bbdcbcc
 *   - C2 #118 (18316168022): unmodified ABI 10 UP64 kernel64.wasm
 *   - H3 #111 (18324197637): drop-in kwfex_wine_dib_z3e_v128_wp_up64_c2.wasm
 *     via abi10_c2_wine_preload.mjs (copied_bytes=0, inline kwemu TLB!).
 *
 * Modes:
 *   - proton_d_stock:  matched GE-Proton stock win32u.so + #86 stock kernel64.wasm
 *   - proton_z3e_v128: matched GE-Proton Z2-modified win32u.so + C2 #118 + H3 z3e_v128_wp
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const EXPECTED_GE_STOCK_SHA = "8ac3e8b5bb7b3ddc1cd6b4a8d95967ffb4406e91456bb244f3038d3d9603054f";
const EXPECTED_GE_MOD_SHA = "a7912af7a8bb84541739869d79d310a9fbbaf00d2102740bb6550b6e1bbdcbcc";
const EXPECTED_OPT_SHA = "97096adaae7f30470743d83dc878f3c0d578bf3903b2635a768ee4d37e95031d";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const mode = opt("--mode"); // "proton_d_stock" | "proton_z3e_v128"
const kernelPath = resolve(opt("--kernel"));
const bundleDir = resolve(opt("--bundle"));
const protonDataBase = resolve(opt("--proton-data"));
const upstreamDir = resolve(opt("--upstream"));
const workDir = resolve(opt("--work"));
const outDir = resolve(opt("--out"));
const win32uSo = resolve(opt("--win32u-so"));
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const pePath = resolve(opt("--pe"));
const repeatPePath = opt("--repeat-pe") ? resolve(opt("--repeat-pe")) : null;
const cowProbePath = opt("--cow-probe") ? resolve(opt("--cow-probe")) : null;
const timeoutSecs = Number(opt("--timeout", "360"));

if (mode !== "proton_d_stock" && mode !== "proton_z3e_v128") {
  throw new Error(`unsupported GE-Proton Mode D mode: ${mode}`);
}

mkdirSync(outDir, { recursive: true });
mkdirSync(workDir, { recursive: true });

// Fail-closed identity guard: never mix vanilla Wine 11.0 with GE-Proton11-20!
const win32uSha = createHash("sha256").update(readFileSync(win32uSo)).digest("hex");
const expectedSha = mode === "proton_d_stock" ? EXPECTED_GE_STOCK_SHA : EXPECTED_GE_MOD_SHA;
if (win32uSha !== expectedSha) {
  throw new Error(`GE-Proton win32u.so SHA mismatch for ${mode}: got ${win32uSha}, expected ${expectedSha}`);
}

const bundleMod = new WebAssembly.Module(readFileSync(join(bundleDir, "components/unkernel.wasm")));
const initrdSections = WebAssembly.Module.customSections(bundleMod, "unkernel.initrd");
const cmdlineSections = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
if (initrdSections.length !== 1) {
  throw new Error(`expected 1 unkernel.initrd section, got ${initrdSections.length}`);
}
const initrd = new Uint8Array(initrdSections[0]);
const cmdline = cmdlineSections.length
  ? new TextDecoder().decode(new Uint8Array(cmdlineSections[0])).trim()
  : "console=hvc0 rdinit=/init";

const modeData = join(workDir, `proton-data-${mode}.img`);
rmSync(modeData, { force: true });
if (spawnSync("cp", ["--reflink=auto", "--sparse=always", protonDataBase, modeData], { stdio: "inherit" }).status !== 0) {
  throw new Error(`failed to sparse-copy ${protonDataBase}`);
}

const mountDir = join(workDir, `guest-assets-${mode}`);
rmSync(mountDir, { recursive: true, force: true });
mkdirSync(mountDir, { recursive: true });
const cpAsset = (src, dst) => {
  if (spawnSync("cp", ["-f", src, join(mountDir, dst)], { stdio: "inherit" }).status !== 0) {
    throw new Error(`failed to stage ${src}`);
  }
};
cpAsset(pePath, "alphablend_probe.exe");
if (repeatPePath) cpAsset(repeatPePath, "alphablend_repeat_probe.exe");
cpAsset(win32uSo, "ge_proton_win32u.so");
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
  log: (m) => console.error(`[vm:${mode}] ${m}`),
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

const TARGET_SO = "/opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/win32u.so";

try {
  const prep = await runCmd([
    "set -euo pipefail",
    "if [ ! -e /opt/wine/proton-x86_64/files/bin/wine ]; then",
    "  d=$(blkid -L kwwine 2>/dev/null || true)",
    "  [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true",
    "fi",
    "test -d /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix",
    "test -d /home/user/.kw-wine/proton-x86_64",
    "test ! -e /home/user/.kw-wine/proton-arm64",
    "echo \"Z2_PROTON_OPT_SHA_PIN=" + EXPECTED_OPT_SHA + "\"",
    "mkdir -p /tmp/z2-ge-d",
    "cp /mnt/z2/ge_proton_win32u.so /tmp/z2-ge-d/win32u.so && chmod +x /tmp/z2-ge-d/win32u.so",
    "if [ -f /mnt/z2/win32u_blend_c2_provider.so ]; then cp /mnt/z2/win32u_blend_c2_provider.so /tmp/z2-ge-d/provider.so && chmod +x /tmp/z2-ge-d/provider.so; fi",
    "if [ -f /mnt/z2/wine_cow_fork_probe ]; then cp /mnt/z2/wine_cow_fork_probe /tmp/z2-ge-d/cow_probe && chmod +x /tmp/z2-ge-d/cow_probe; fi",
    `mount --bind /tmp/z2-ge-d/win32u.so ${TARGET_SO}`,
    `echo "Z2_GE_D_MOUNTED_WIN32U_SHA=$(sha256sum ${TARGET_SO} | awk '{print $1}')"`,
  ].join("\n"), { user: "root", timeout: 90 });
  writeFileSync(join(outDir, `${mode}-prep.log`), `code=${prep.code}\n${prep.out}\n${prep.err}\n`);
  if (prep.code !== 0 || !prep.out.includes(expectedSha)) {
    throw new Error(`GE-Proton Mode D prep failed for ${mode}: code=${prep.code}\n${prep.out}\n${prep.err}`);
  }

  // 1. Pure 5-call real GE-Proton11-20 AlphaBlend smoke parity (TRACE=1).
  const peEnv = [
    "set -euo pipefail",
    "set +u; . /usr/local/bin/kw-wine-env proton-x86_64; set -u",
    "export WINEDEBUG=-all",
  ];
  if (mode === "proton_z3e_v128") {
    peEnv.push(
      "export KWFEX_WINE_DIB_BLEND_TRACE=1",
      "export KWFEX_WINE_DIB_BLEND_THUNK=1",
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-ge-d/provider.so",
    );
  }
  peEnv.push("wine /mnt/z2/alphablend_probe.exe", "rc=$?", "wineserver -k || true", "exit $rc");
  const wr = await runCmd(peEnv.join("\n"), { user: "user", timeout: timeoutSecs });
  writeFileSync(join(outDir, `${mode}-stdout.txt`), wr.out);
  writeFileSync(join(outDir, `${mode}-stderr.txt`), wr.err);
  if (wr.code !== 0 || !wr.out.includes("Z2_ALPHABLEND_PROBE_PASS cases=6")) {
    throw new Error(`GE-Proton Mode D alphablend_probe failed for ${mode}: code=${wr.code}\n${wr.out}\n${wr.err}`);
  }
  if (mode === "proton_z3e_v128") {
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${mode}_pe_smoke`, join(outDir, `${mode}-stats.json`));
  }
  console.log(`Z2_GE_PROTON_MODE_D_PE=PASS mode=${mode} ms=${wr.ms}`);

  // 2. Fair TRACE=0 repeated A/B QPC-to-QPC (64x64 + 256x256, warmup=4, iters=64).
  if (repeatPePath) {
    const repEnv = [
      "set -euo pipefail",
      "set +u; . /usr/local/bin/kw-wine-env proton-x86_64; set -u",
      "export WINEDEBUG=-all",
    ];
    if (mode === "proton_z3e_v128") {
      repEnv.push(
        "unset KWFEX_WINE_DIB_BLEND_TRACE || true",
        "export KWFEX_WINE_DIB_BLEND_THUNK=1",
        "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-ge-d/provider.so",
      );
    }
    repEnv.push("wine /mnt/z2/alphablend_repeat_probe.exe", "rc=$?", "wineserver -k || true", "exit $rc");
    globalThis.__kwfexFastmemHost?.setQuietEvents?.(true);
    const rr = await runCmd(repEnv.join("\n"), { user: "user", timeout: timeoutSecs });
    globalThis.__kwfexFastmemHost?.setQuietEvents?.(false);
    writeFileSync(join(outDir, `${mode}-repeat-stdout.txt`), rr.out);
    writeFileSync(join(outDir, `${mode}-repeat-stderr.txt`), rr.err);
    if (rr.code !== 0 || !rr.out.includes("Z2_ALPHABLEND_REPEAT_PASS cases=2 iters=64")) {
      throw new Error(`GE-Proton Mode D repeat probe failed for ${mode}: code=${rr.code}\n${rr.out}\n${rr.err}`);
    }
    if (mode === "proton_z3e_v128") {
      globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${mode}_repeat_ab`, join(outDir, `${mode}-repeat-stats.json`));
    }
    console.log(`Z2_GE_PROTON_MODE_D_REPEAT=PASS mode=${mode} ms=${rr.ms}`);
  }

  // 3. Separate real Linux fork() COW probe.
  if (cowProbePath && mode === "proton_z3e_v128") {
    const cr = await runCmd("/tmp/z2-ge-d/cow_probe", { user: "user", timeout: 60 });
    writeFileSync(join(outDir, `${mode}-cow-probe.log`), `code=${cr.code}\n${cr.out}\n${cr.err}\n`);
    if (cr.code !== 0 || !cr.out.includes("Z2_LIVE_WINE_COW_FORK_PASS=1")) {
      throw new Error(`GE-Proton Mode D cow_probe failed: code=${cr.code}\n${cr.out}\n${cr.err}`);
    }
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${mode}_cow_probe`, join(outDir, `${mode}-cow-stats.json`));
    console.log(`Z2_GE_PROTON_MODE_D_COW=PASS mode=${mode} ms=${cr.ms}`);
  }
} finally {
  await runCmd(`umount ${TARGET_SO} || true`, { user: "root", timeout: 30 }).catch(() => {});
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
  writeFileSync(join(outDir, `${mode}-exit.json`), `${JSON.stringify(exitTuple, null, 2)}\n`);
  writeFileSync(join(outDir, `${mode}-console.log`), consoleOut);
  rmSync(modeData, { force: true });
  if (exitTuple?.code !== 0 || exitTuple?.kind !== "halt" || exitTuple?.reason !== "halt") {
    await vm.stop?.().catch(() => {});
    throw new Error(`GE-Proton Mode D VM did not halt cleanly for ${mode}: ${JSON.stringify(exitTuple)}`);
  }
  console.log(`Z2_GE_PROTON_MODE_D_VM_CLOSE=PASS mode=${mode} code=0 kind=halt reason=halt`);
}
