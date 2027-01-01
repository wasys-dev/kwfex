#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Live unkernel ABI 10 UP64 Linux runner for Milestone M1 GE-Proton11-20
 * `funcs_8888` `primitive_funcs` vtable hook (`solid_rects`, `copy_rect`,
 * `blend_rects`, KPF1 192B contract, ZERO `bitblt.c` patch!) on unmodified
 * C2 #118 kernel (18316168022). Strictly separate from vanilla Wine 11.0!
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const EXPECTED_GE_STOCK_SHA = "8ac3e8b5bb7b3ddc1cd6b4a8d95967ffb4406e91456bb244f3038d3d9603054f";
const TARGET_SO = "/opt/wine/proton-x86_64/files/lib/wine/x86_64-unix/win32u.so";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const arm = opt("--arm"); // "ge_v_stock" | "ge_v_m1_vtable" | "ge_v_m1_upstream_h3" | "ge_v_m1_upstream_c1"
const kernelPath = resolve(opt("--kernel"));
const bundleDir = resolve(opt("--bundle"));
const protonDataBase = resolve(opt("--proton-data"));
const upstreamDir = resolve(opt("--upstream"));
const workDir = resolve(opt("--work"));
const outDir = resolve(opt("--out"));
const win32uSo = resolve(opt("--win32u-so"));
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const pePath = resolve(opt("--vtable-pe"));
const cowProbePath = opt("--cow-probe") ? resolve(opt("--cow-probe")) : null;
const timeoutSecs = Number(opt("--timeout", "360"));

mkdirSync(outDir, { recursive: true });
mkdirSync(workDir, { recursive: true });

const win32uSha = createHash("sha256").update(readFileSync(win32uSo)).digest("hex");
if (arm === "ge_v_stock" && win32uSha !== EXPECTED_GE_STOCK_SHA) {
  throw new Error(`GE-Proton stock win32u.so SHA mismatch: got ${win32uSha}, expected ${EXPECTED_GE_STOCK_SHA}`);
}

const bundleMod = new WebAssembly.Module(readFileSync(join(bundleDir, "components/unkernel.wasm")));
const initrd = new Uint8Array(WebAssembly.Module.customSections(bundleMod, "unkernel.initrd")[0]);
const cmdlineSections = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
const cmdline = cmdlineSections.length
  ? new TextDecoder().decode(new Uint8Array(cmdlineSections[0])).trim()
  : "console=hvc0 rdinit=/init";

const modeData = join(workDir, `proton-data-vtable-m1-${arm}.img`);
rmSync(modeData, { force: true });
if (spawnSync("cp", ["--reflink=auto", "--sparse=always", protonDataBase, modeData], { stdio: "inherit" }).status !== 0) {
  throw new Error(`failed to sparse-copy ${protonDataBase}`);
}

const mountDir = join(workDir, `guest-assets-ge-vtable-m1-${arm}`);
rmSync(mountDir, { recursive: true, force: true });
mkdirSync(mountDir, { recursive: true });
const cpAsset = (src, dst) => {
  if (spawnSync("cp", ["-f", src, join(mountDir, dst)], { stdio: "inherit" }).status !== 0) {
    throw new Error(`failed to stage ${src}`);
  }
};
cpAsset(pePath, "gdi_vtable_m1_probe.exe");
cpAsset(win32uSo, "ge_proton_win32u_vtable_m1.so");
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
  log: (m) => console.error(`[vm:ge-vtable-m1:${arm}] ${m}`),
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
    "if [ ! -e /opt/wine/proton-x86_64/files/bin/wine ]; then",
    "  d=$(blkid -L kwwine 2>/dev/null || true)",
    "  [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true",
    "fi",
    "test -d /opt/wine/proton-x86_64/files/lib/wine/x86_64-unix",
    "test -d /home/user/.kw-wine/proton-x86_64",
    "test ! -e /home/user/.kw-wine/proton-arm64",
    "mkdir -p /tmp/z2-ge-vt",
    "cp /mnt/z2/ge_proton_win32u_vtable_m1.so /tmp/z2-ge-vt/win32u.so && chmod +x /tmp/z2-ge-vt/win32u.so",
    "if [ -f /mnt/z2/win32u_vtable_c2_provider.so ]; then cp /mnt/z2/win32u_vtable_c2_provider.so /tmp/z2-ge-vt/provider.so && chmod +x /tmp/z2-ge-vt/provider.so; fi",
    "if [ -f /mnt/z2/wine_vtable_m1_cow_fork_probe ]; then cp /mnt/z2/wine_vtable_m1_cow_fork_probe /tmp/z2-ge-vt/cow_probe && chmod +x /tmp/z2-ge-vt/cow_probe; fi",
    `mount --bind /tmp/z2-ge-vt/win32u.so ${TARGET_SO}`,
    `echo "Z2_GE_VT_MOUNTED_WIN32U_SHA=$(sha256sum ${TARGET_SO} | awk '{print $1}')"`,
  ].join("\n"), { user: "root", timeout: 90 });
  writeFileSync(join(outDir, `${arm}-prep.log`), `code=${prep.code}\n${prep.out}\n${prep.err}\n`);
  if (prep.code !== 0 || !prep.out.includes(win32uSha)) {
    throw new Error(`GE-Proton vtable-m1 prep failed for ${arm}: code=${prep.code}\n${prep.out}\n${prep.err}`);
  }

  const isAccel = arm !== "ge_v_stock";
  const envHeader = [
    "set -euo pipefail",
    "set +u; . /usr/local/bin/kw-wine-env proton-x86_64; set -u",
    "export WINEDEBUG=-all",
  ];
  if (isAccel) {
    envHeader.push(
      "export KWFEX_WINE_DIB_VTABLE_THUNK=1",
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-ge-vt/provider.so",
    );
  }
  const initCmd = [
    ...envHeader,
    "wineserver -p60 >/dev/null 2>&1 || true",
    "wine /mnt/z2/gdi_vtable_m1_probe.exe --init-only",
  ];
  const ir = await runCmd(initCmd.join("\n"), { user: "user", timeout: timeoutSecs });
  writeFileSync(join(outDir, `${arm}-startup-stdout.txt`), ir.out);
  writeFileSync(join(outDir, `${arm}-startup-stderr.txt`), ir.err);
  if (ir.code !== 0 || !ir.out.includes("Z2_VTABLE_M1_INIT_ONLY=PASS")) {
    throw new Error(`GE-Proton gdi_vtable_m1_probe --init-only failed for ${arm}: code=${ir.code}\n${ir.out}\n${ir.err}`);
  }
  if (isAccel) {
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_startup`, join(outDir, `${arm}-startup-stats.json`));
  }
  console.log(`Z2_GE_VTABLE_M1_STARTUP_INIT=PASS arm=${arm} ms=${ir.ms}`);

  if (isAccel) {
    globalThis.__kwfexFastmemHost?.setAutoSplitOnFirstBlend?.(true);
  }
  const probeCmd = [
    ...envHeader,
    "wine /mnt/z2/gdi_vtable_m1_probe.exe",
    "rc=$?",
    "wineserver -k || true",
    "exit $rc",
  ];
  const mr = await runCmd(probeCmd.join("\n"), { user: "user", timeout: timeoutSecs });
  if (isAccel) {
    globalThis.__kwfexFastmemHost?.setAutoSplitOnFirstBlend?.(false);
  }
  writeFileSync(join(outDir, `${arm}-stdout.txt`), mr.out);
  writeFileSync(join(outDir, `${arm}-stderr.txt`), mr.err);
  if (mr.code !== 0 || !mr.out.includes("Z2_VTABLE_M1_PROBE_PASS cases=14")) {
    throw new Error(`GE-Proton gdi_vtable_m1_probe failed for ${arm}: code=${mr.code}\n${mr.out}\n${mr.err}`);
  }
  if (isAccel) {
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_probe`, join(outDir, `${arm}-stats.json`));
  }
  console.log(`Z2_GE_VTABLE_M1_WINE_RUN=PASS arm=${arm} ms=${mr.ms}`);

  if (cowProbePath && isAccel) {
    const vtArm = process.env.KWFEX_WINE_VTABLE_ARM || "manual_v128";
    const cr = await runCmd(`KWFEX_WINE_VTABLE_ARM=${vtArm} /tmp/z2-ge-vt/cow_probe`, { user: "user", timeout: 60 });
    writeFileSync(join(outDir, `${arm}-cow-probe.log`), `code=${cr.code}\n${cr.out}\n${cr.err}\n`);
    if (cr.code !== 0 || !cr.out.includes("Z2_LIVE_VTABLE_M1_COW_FORK_PASS=1")) {
      throw new Error(`GE-Proton cow_probe failed for ${arm}: code=${cr.code}\n${cr.out}\n${cr.err}`);
    }
    globalThis.__kwfexFastmemHost?.snapshotAndReset?.(`${arm}_cow`, join(outDir, `${arm}-cow-stats.json`));
    console.log(`Z2_GE_VTABLE_M1_COW_PROBE=PASS arm=${arm} ms=${cr.ms}`);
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
  writeFileSync(join(outDir, `${arm}-exit.json`), `${JSON.stringify(exitTuple, null, 2)}\n`);
  writeFileSync(join(outDir, `${arm}-console.log`), consoleOut);
  rmSync(modeData, { force: true });
  if (exitTuple?.code !== 0 || exitTuple?.kind !== "halt" || exitTuple?.reason !== "halt") {
    await vm.stop?.().catch(() => {});
    throw new Error(`GE-Proton vtable-m1 VM did not halt cleanly for ${arm}: ${JSON.stringify(exitTuple)}`);
  }
  console.log(`Z2_GE_VTABLE_M1_VM_CLOSE=PASS arm=${arm} code=0 kind=halt reason=halt`);
}
