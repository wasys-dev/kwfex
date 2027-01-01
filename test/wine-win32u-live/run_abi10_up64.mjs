#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Live unkernel ABI 10 UP64 Linux 3-mode Wine 11.0 wow64 runner.
 * Extracts unkernel.initrd (base.cpio) + unkernel.cmdline directly from #91's
 * pinned components/unkernel.wasm custom sections (ZERO initramfs rebuild!).
 * Runs one isolated VM per mode (fresh sparse copy of #91 wine-data.img each),
 * verifies clean poweroff halt tuple { code: 0, kind: "halt", reason: "halt" }.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opt = (n, d) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const mode = opt("--mode"); // "stock" | "mixed" | "fastmem_probe"
const kernelPath = resolve(opt("--kernel"));
const bundleDir = resolve(opt("--bundle"));
const upstreamDir = resolve(opt("--upstream"));
const workDir = resolve(opt("--work"));
const outDir = resolve(opt("--out"));
const overlayWin32u = opt("--overlay-win32u") ? resolve(opt("--overlay-win32u")) : null;
const providerSo = opt("--provider-so") ? resolve(opt("--provider-so")) : null;
const pePath = resolve(opt("--pe"));
const gvaProbePath = opt("--gva-probe") ? resolve(opt("--gva-probe")) : null;
const timeoutSecs = Number(opt("--timeout", "360"));

mkdirSync(outDir, { recursive: true });
mkdirSync(workDir, { recursive: true });

// Extract unkernel.initrd and unkernel.cmdline from #91's components/unkernel.wasm.
const bundleWasm = readFileSync(join(bundleDir, "components/unkernel.wasm"));
const bundleMod = new WebAssembly.Module(bundleWasm);
const initrdSections = WebAssembly.Module.customSections(bundleMod, "unkernel.initrd");
const cmdlineSections = WebAssembly.Module.customSections(bundleMod, "unkernel.cmdline");
if (initrdSections.length !== 1) {
  throw new Error(`expected 1 unkernel.initrd section in #91 unkernel.wasm, got ${initrdSections.length}`);
}
const initrd = new Uint8Array(initrdSections[0]);
const cmdline = cmdlineSections.length
  ? new TextDecoder().decode(new Uint8Array(cmdlineSections[0])).trim()
  : "console=hvc0 rdinit=/init";

// Copy #91 wine-data.img sparsely so each mode gets a pristine disk state.
const baseData = join(bundleDir, "components/wine-data.img");
const modeData = join(workDir, `wine-data-${mode}.img`);
rmSync(modeData, { force: true });
const cp = spawnSync("cp", ["--reflink=auto", "--sparse=always", baseData, modeData], { stdio: "inherit" });
if (cp.status !== 0) throw new Error(`failed to copy ${baseData} to ${modeData}`);

// Mount host assets read-only into the guest via 9p.
const mountDir = join(workDir, `guest-assets-${mode}`);
rmSync(mountDir, { recursive: true, force: true });
mkdirSync(mountDir, { recursive: true });
const cpAsset = (src, dst) => {
  const r = spawnSync("cp", ["-f", src, join(mountDir, dst)], { stdio: "inherit" });
  if (r.status !== 0) throw new Error(`failed to stage ${src}`);
};
cpAsset(pePath, "alphablend_probe.exe");
if (overlayWin32u) cpAsset(overlayWin32u, "win32u.so");
if (providerSo) cpAsset(providerSo, "win32u_blend_abi10_provider.so");
if (gvaProbePath) cpAsset(gvaProbePath, "gva_fault_probe");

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
vm.onOutput((b) => {
  consoleOut += Buffer.from(b).toString("latin1");
});

async function runCmd(cmd, { user = "user", timeout = timeoutSecs } = {}) {
  const t0 = performance.now();
  const p = await vm.spawn("bash", ["-c", cmd], { user, pty: false });
  let out = "", err = "", timedOut = false;
  const drain = async (stream, cb) => {
    const dec = new TextDecoder();
    for await (const chunk of stream) cb(dec.decode(chunk, { stream: true }));
  };
  const timer = setTimeout(() => {
    timedOut = true;
    p.kill("SIGKILL");
    p.close();
  }, timeout * 1000);
  await Promise.all([
    drain(p.stdout, (s) => { out += s; }),
    drain(p.stderr, (s) => { err += s; }),
  ]).catch(() => {});
  const end = await p.ended.catch((e) => ({ type: String(e?.code ?? e) }));
  clearTimeout(timer);
  const code = timedOut ? "timeout" : end.type === "exit" ? end.code : end.type === "signal" ? `signal ${end.signal}` : end.type;
  return { code, out, err, ms: Math.round(performance.now() - t0) };
}

try {
  // 1. Mount /opt/wine (kwwine) if not already mounted and verify wow64 vs proton-x86_64 inventory once.
  const prep = await runCmd([
    "set -euo pipefail",
    "if [ ! -e /opt/wine/wow64/bin/wine ]; then",
    "  d=$(blkid -L kwwine 2>/dev/null || true)",
    "  [ -n \"$d\" ] && mount -o ro \"$d\" /opt/wine || true",
    "fi",
    "echo \"Z2_GUEST_ARCH=$(uname -m) KERNEL=$(uname -r)\"",
    "ls -l /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
    "sha256sum /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
    "ls -d /opt/wine/* 2>/dev/null || true",
    "if [ -f /opt/wine/proton-x86_64/version ]; then echo \"Z2_PROTON_X64_VER=$(cat /opt/wine/proton-x86_64/version)\"; fi",
    "echo \"Z2_WOW64_VER=$(/opt/wine/wow64/bin/wine --version)\"",
    "chmod -R a+rx /tmp/z2-run 2>/dev/null || true",
    "mkdir -p /tmp/z2-run",
    "if [ -f /mnt/z2/gva_fault_probe ]; then cp /mnt/z2/gva_fault_probe /tmp/z2-run/gva_fault_probe && chmod +x /tmp/z2-run/gva_fault_probe; fi",
    "if [ -f /mnt/z2/win32u_blend_abi10_provider.so ]; then cp /mnt/z2/win32u_blend_abi10_provider.so /tmp/z2-run/provider.so && chmod +x /tmp/z2-run/provider.so; fi",
    "if [ -f /mnt/z2/win32u.so ]; then",
    "  cp /mnt/z2/win32u.so /tmp/z2-run/win32u.so && chmod +x /tmp/z2-run/win32u.so",
    "  mount --bind /tmp/z2-run/win32u.so /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so",
    "  echo \"Z2_OVL_WIN32U_SHA=$(sha256sum /opt/wine/wow64/lib/wine/x86_64-unix/win32u.so | awk '{print $1}')\"",
    "fi",
  ].join("\n"), { user: "root", timeout: 90 });
  writeFileSync(join(outDir, `${mode}-prep.log`), `code=${prep.code}\n---stdout---\n${prep.out}\n---stderr---\n${prep.err}\n`);
  if (prep.code !== 0) {
    throw new Error(`prep failed for mode=${mode}: code=${prep.code}\n${prep.out}\n${prep.err}`);
  }

  // 2. For mixed mode, run the live Linux MM negative-safety & clipped-row probe first,
  //    then snapshot & reset host stats so probe counts NEVER mix with real PE counts!
  if (mode === "mixed" && gvaProbePath) {
    const gr = await runCmd("/tmp/z2-run/gva_fault_probe", { user: "user", timeout: 60 });
    writeFileSync(join(outDir, `${mode}-gva-probe.log`), `code=${gr.code}\n---stdout---\n${gr.out}\n---stderr---\n${gr.err}\n`);
    if (gr.code !== 0 || !gr.out.includes("Z2_ABI10_GVA_PROBE_PASS")) {
      throw new Error(`gva_fault_probe failed: code=${gr.code}\n${gr.out}\n${gr.err}`);
    }
    globalThis.__kwfexWineBlendHost?.snapshotAndReset?.("mixed_wine_pe", join(outDir, "mixed-gva-probe-stats.json"));
    console.log(`Z2_ABI10_GVA_PROBE=PASS mode=${mode} ms=${gr.ms}`);
  }

  // 3. Run the EXACT unchanged alphablend_probe.exe under #91 wow64 Wine 11.0.
  const wineEnv = [
    "export PATH=/opt/wine/wow64/bin:$PATH",
    "export WINEARCH=win64",
    "export WINEPREFIX=/tmp/z2-wineprefix",
    "export WINEDEBUG=-all",
    "export WINEDLLOVERRIDES=mscoree,mshtml,winemenubuilder.exe=d",
  ];
  if (mode === "mixed") {
    wineEnv.push(
      "export KWFEX_WINE_DIB_BLEND_TRACE=1",
      "export KWFEX_WINE_DIB_BLEND_THUNK=1",
      "export KWFEX_WINE_DIB_BLEND_FASTMEM=0",
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-run/provider.so",
    );
  } else if (mode === "fastmem_probe") {
    wineEnv.push(
      "export KWFEX_WINE_DIB_BLEND_TRACE=1",
      "export KWFEX_WINE_DIB_BLEND_THUNK=1",
      "export KWFEX_WINE_DIB_BLEND_FASTMEM=1",
      "export KWFEX_WINE_DIB_BLEND_PROVIDER=/tmp/z2-run/provider.so",
    );
  }

  const probeCmd = [
    "set -euo pipefail",
    ...wineEnv,
    "if [ -d \"$HOME/.kw-wine/wow64\" ] && [ ! -e \"$WINEPREFIX\" ]; then",
    "  cp -a \"$HOME/.kw-wine/wow64\" \"$WINEPREFIX\"",
    "fi",
    "wine /mnt/z2/alphablend_probe.exe",
    "rc=$?",
    "wineserver -k || true",
    "exit $rc",
  ].join("\n");

  const wr = await runCmd(probeCmd, { user: "user", timeout: timeoutSecs });
  writeFileSync(join(outDir, `${mode}-stdout.txt`), wr.out);
  writeFileSync(join(outDir, `${mode}-stderr.txt`), wr.err);
  if (wr.code !== 0 || !wr.out.includes("Z2_ALPHABLEND_PROBE_PASS cases=6")) {
    throw new Error(`alphablend_probe failed for mode=${mode}: code=${wr.code}\nstdout:\n${wr.out}\nstderr:\n${wr.err}`);
  }
  console.log(`Z2_ABI10_WINE_RUN=PASS mode=${mode} ms=${wr.ms}`);
} finally {
  // Cleanly unmount overlay win32u.so and power off, asserting exact halt tuple.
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
  writeFileSync(join(outDir, `${mode}-exit.json`), `${JSON.stringify(exitTuple, null, 2)}\n`);
  writeFileSync(join(outDir, `${mode}-console.log`), consoleOut);
  if (exitTuple?.code !== 0 || exitTuple?.kind !== "halt" || exitTuple?.reason !== "halt") {
    await vm.stop?.().catch(() => {});
    rmSync(modeData, { force: true });
    throw new Error(`VM did not exit cleanly with halt 0 for mode=${mode}: ${JSON.stringify(exitTuple)}`);
  }
  rmSync(modeData, { force: true });
  console.log(`Z2_ABI10_VM_CLOSE=PASS mode=${mode} code=${exitTuple.code} kind=${exitTuple.kind} reason=${exitTuple.reason}`);
}
