#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Live unkernel ABI 10 UP64 Linux runner for Milestone M1 Wine 11.0
 * `funcs_8888` `primitive_funcs` vtable hook (`solid_rects`, `copy_rect`,
 * `blend_rects`, KPF1 192B contract) on unmodified C2 #118 kernel (18316168022).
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

const arm = opt("--arm"); // "v_stock" | "v_m1_vtable"
const kernelPath = resolve(opt("--kernel"));
const bundleDir = resolve(opt("--bundle"));
const upstreamDir = resolve(opt("--upstream"));
const workDir = resolve(opt("--work"));
const outDir = resolve(opt("--out"));
const overlayWin32u = opt("--overlay-win32u") ? resolve(opt("--overlay-win32u")) : null;
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const pePath = resolve(opt("--vtable-pe"));
const cowProbePath = opt("--cow-probe") ? resolve(opt("--cow-probe")) : null;
const timeoutSecs = Number(opt("--timeout", "360"));
const repeatArg = opt("--repeat-pe", "1");
const repeatPe = Number(repeatArg);
if (!/^[1-9]\d*$/.test(repeatArg ?? "") || !Number.isSafeInteger(repeatPe)) {
  throw new Error("--repeat-pe must be a positive integer");
}

mkdirSync(outDir, { recursive: true });
mkdirSync(workDir, { recursive: true });

const bundleMod = new WebAssembly.Module(readFileSync(join(bundleDir, "components/unkernel.wasm")));
const initrd = new Uint8Array(WebAssembly.Module.customSections(bundleMod, "unkernel.initrd")[0]);
const cmdlineSections = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
const cmdline = cmdlineSections.length
  ? new TextDecoder().decode(new Uint8Array(cmdlineSections[0])).trim()
  : "console=hvc0 rdinit=/init";

const baseData = join(bundleDir, "components/wine-data.img");
const modeData = join(workDir, `wine-data-vtable-m1-${arm}.img`);
rmSync(modeData, { force: true });
if (spawnSync("cp", ["--reflink=auto", "--sparse=always", baseData, modeData], { stdio: "inherit" }).status !== 0) {
  throw new Error(`failed to sparse-copy ${baseData}`);
}

const mountDir = join(workDir, `guest-assets-vtable-m1-${arm}`);
rmSync(mountDir, { recursive: true, force: true });
mkdirSync(mountDir, { recursive: true });
const cpAsset = (src, dst) => {
  if (spawnSync("cp", ["-f", src, join(mountDir, dst)], { stdio: "inherit" }).status !== 0) {
    throw new Error(`failed to stage ${src}`);
  }
};
cpAsset(pePath, "gdi_vtable_m1_probe.exe");
if (overlayWin32u) cpAsset(overlayWin32u, "win32u_vtable_m1.so");
if (providerSo) cpAsset(providerSo, "win32u_vtable_c2_provider.so");
if (cowProbePath) cpAsset(cowProbePath, "wine_vtable_m1_cow_fork_probe");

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
  log: (m) => console.error(`[vm:vtable-m1:${arm}] ${m}`),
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
    "mkdir -p /tmp/z2-vt",
    "if [ -f /mnt/z2/wine_vtable_m1_cow_fork_probe ]; then cp /mnt/z2/wine_vtable_m1_cow_fork_probe /tmp/z2-vt/cow_probe && chmod +x /tmp/z2-vt/cow_probe; fi",
    "if [ -f /mnt/z2/win32u_vtable_c2_provider.so ]; then cp /mnt/z2/win32u_vtable_c2_provider.so /tmp/z2-vt/provider.so && chmod +x /tmp/z2-vt/provider.so; fi",
    "if [ -f /mnt/z2/win32u_vtable_m1.so ]; then",
    "  cp /mnt/z2/win32u_vtable_m1.so /tmp/z2-vt/win32u.so && chmod +x /tmp/z2-vt/win32u.so",
    "  mount --bind /tmp/z2-vt/win32u.so /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
    "fi",
  ].join("\n"), { user: "root", timeout: 90 });
  if (prep.code !== 0) throw new Error(`vtable-m1 prep failed for ${arm}: code=${prep.code}\n${prep.out}\n${prep.err}`);

  const envHeader = [
    "set -euo pipefail",
    "export PATH=/opt/wine/wow64/bin:$PATH",
    "export WINEARCH=win64",
    "export WINEPREFIX=/tmp/z2-wineprefix",
    "export WINEDEBUG=-all",
    "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
  ];
  if (arm !== "v_stock") {
    envHeader.push(
      "export KWFEX_WINE_DIB_VTABLE_THUNK=1",
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-vt/provider.so",
    );
    // Only the upstream C1 path receives both source and destination strides.
    if (process.env.KWFEX_WINE_VTABLE_ARM === "upstream_c1" && process.env.KDF1_SOURCE_OFFSET === "1")
      envHeader.push("export KWFEX_WINE_KPF1_TWO_STRIDES=1");
  }
  const initCmd = [
    ...envHeader,
    "if [ -d \"$HOME/.kw-wine/wow64\" ] && [ ! -e \"$WINEPREFIX\" ]; then cp -a \"$HOME/.kw-wine/wow64\" \"$WINEPREFIX\"; fi",
    "wineserver -p60 >/dev/null 2>&1 || true",
    "wine /mnt/z2/gdi_vtable_m1_probe.exe --init-only",
  ];
  const ir = await runCmd(initCmd.join("\n"), { user: "user", timeout: timeoutSecs });
  writeFileSync(join(outDir, `${arm}-startup-stdout.txt`), ir.out);
  writeFileSync(join(outDir, `${arm}-startup-stderr.txt`), ir.err);
  if (ir.code !== 0 || !ir.out.includes("Z2_VTABLE_M1_INIT_ONLY=PASS")) {
    throw new Error(`gdi_vtable_m1_probe --init-only failed for ${arm}: code=${ir.code}\n${ir.out}\n${ir.err}`);
  }
  if (arm !== "v_stock") {
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_startup`, join(outDir, `${arm}-startup-stats.json`));
  }
  console.log(`Z2_VTABLE_M1_STARTUP_INIT=PASS arm=${arm} ms=${ir.ms}`);

  const probeCmd = [
    ...envHeader,
    "wine /mnt/z2/gdi_vtable_m1_probe.exe" + (process.env.KDF1_SOURCE_OFFSET === "1" ? " --source-offset" : ""),
    "rc=$?",
    "wineserver -k || true",
    "exit $rc",
  ];
  const host = globalThis.__kwfexFastmemHost;
  if (repeatPe > 1 && arm !== "v_stock" && (!host?.snapshotAndReset || !host?.setAutoSplitOnFirstBlend)) {
    throw new Error("PE repeats require the trace host");
  }
  let firstHashes, firstSlots;
  for (let round = 1; round <= repeatPe; ++round) {
    const name = round === 1 ? arm : `${arm}-repeat-${round}`;
    if (arm !== "v_stock") host?.setAutoSplitOnFirstBlend?.(true);
    let mr;
    try {
      mr = await runCmd(probeCmd.join("\n"), { user: "user", timeout: timeoutSecs });
    } finally {
      if (arm !== "v_stock") host?.setAutoSplitOnFirstBlend?.(false);
    }
    writeFileSync(join(outDir, `${name}-stdout.txt`), mr.out);
    writeFileSync(join(outDir, `${name}-stderr.txt`), mr.err);
    if (round > 1 && arm !== "v_stock") host.snapshotAndReset(`${name}_probe`, join(outDir, `${name}-stats.json`));
    if (mr.code !== 0 || !mr.out.includes("Z2_VTABLE_M1_PROBE_PASS cases=14")) {
      throw new Error(`gdi_vtable_m1_probe failed for ${name}: code=${mr.code}\n${mr.out}\n${mr.err}`);
    }
    if (round === 1 && arm !== "v_stock") host?.snapshotAndReset?.(`${arm}_probe`, join(outDir, `${arm}-stats.json`));
    if (repeatPe > 1) {
      const records = [...mr.out.matchAll(/^Z2_VTABLE_M1_RESULT (\{.*\})$/gm)].map((m) => JSON.parse(m[1]));
      const hashes = Object.fromEntries(records.map((r) => [`${r.op}/${r.w}x${r.h}`, r.dst_sha256]));
      if (records.length !== 14 || Object.keys(hashes).length !== 14 ||
          records.some((r) => !/^[0-9a-f]{64}$/.test(r.dst_sha256 ?? "")) ||
          (round > 1 && Object.keys(hashes).some((key) => hashes[key] !== firstHashes[key]))) {
        throw new Error(`PE repeat pixel parity mismatch for ${name}`);
      }
      if (round === 1) firstHashes = hashes;
      if (arm !== "v_stock") {
        const stats = JSON.parse(readFileSync(join(outDir, `${name}-stats.json`), "utf8"));
        const counters = (mr.err.match(/Z2_VTABLE_M1_GUEST_COUNTERS .*/g) ?? [])
          .map((line) => line.match(/^Z2_VTABLE_M1_GUEST_COUNTERS accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0\r?$/));
        if (!counters.length || counters.some((c) => !c) || stats.liveWineModeDAccepted !== true ||
            stats.x86FallbackCalls !== 0 || stats.preAcceptUnsupportedCalls !== 0 || stats.postAcceptFaultCalls !== 0) {
          throw new Error(`PE repeat fallback or counter mismatch for ${name}`);
        }
        const accepted = Math.max(...counters.map((c) => Number(c[1])));
        if (accepted < 1088 || (round > 1 && JSON.stringify(stats.slotCommits) !== JSON.stringify(firstSlots))) {
          throw new Error(`PE repeat accepted or slot count mismatch for ${name}`);
        }
        if (round === 1) firstSlots = stats.slotCommits;
      }
    }
    console.log(round === 1 ? `Z2_VTABLE_M1_WINE_RUN=PASS arm=${arm} ms=${mr.ms}`
      : `Z2_VTABLE_M1_WINE_RUN=PASS arm=${arm} round=${round} ms=${mr.ms}`);
  }

  if (cowProbePath && arm !== "v_stock") {
    const vtArm = process.env.KWFEX_WINE_VTABLE_ARM || "manual_v128";
    const cr = await runCmd(`KWFEX_WINE_VTABLE_ARM=${vtArm} /tmp/z2-vt/cow_probe`, { user: "user", timeout: 60 });
    writeFileSync(join(outDir, `${arm}-cow-probe.log`), `code=${cr.code}\n${cr.out}\n${cr.err}\n`);
    if (cr.code !== 0 || !cr.out.includes("Z2_LIVE_VTABLE_M1_COW_FORK_PASS=1")) {
      throw new Error(`wine_vtable_m1_cow_fork_probe failed for ${arm}: code=${cr.code}\n${cr.out}\n${cr.err}`);
    }
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_cow`, join(outDir, `${arm}-cow-stats.json`));
    console.log(`Z2_VTABLE_M1_COW_PROBE=PASS arm=${arm} ms=${cr.ms}`);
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
    throw new Error(`vtable-m1 VM did not halt cleanly for ${arm}: ${JSON.stringify(exitTuple)}`);
  }
  console.log(`Z2_VTABLE_M1_VM_CLOSE=PASS arm=${arm} code=0 kind=halt reason=halt`);
}
